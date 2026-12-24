package sign_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/verify"
	"github.com/digitorus/pdf"
	"golang.org/x/image/font/gofont/goregular"
)

// fieldOpts are the options these tests vary.
type fieldOpts struct {
	field      string
	appearance *sign.Appearance
}

// sign signs in as p's leaf.
func (o fieldOpts) sign(t *testing.T, p *pdftest.PKI, in []byte) ([]byte, error) {
	t.Helper()
	return sign.SignBytes(context.Background(), in, sign.Options{
		Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int},
		Field: o.field, Appearance: o.appearance,
	})
}

// catalog returns the catalog of the file b.
func catalog(t *testing.T, b []byte) pdf.Value {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return r.Trailer().Key("Root")
}

func TestExistingField(t *testing.T) {
	p := pdftest.NewPKI(t)
	for name, objs := range map[string][]string{"merged": pdftest.SigField, "split": pdftest.SplitSigField} {
		t.Run(name, func(t *testing.T) {
			in := pdftest.BuildSigField(objs...)
			out, err := fieldOpts{field: "Approver"}.sign(t, p, in)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(out, in) {
				t.Fatal("earlier bytes rewritten")
			}
			p.VerifyOurs(t, out, 1)
			sigs := signatures(t, out)
			if len(sigs) != 1 || sigs[0].Field != "Approver" {
				t.Fatalf("signatures %+v, want one in field Approver", sigs)
			}
			root := catalog(t, out)
			fields := root.Key("AcroForm").Key("Fields")
			if fields.Len() != 2 || root.Key("AcroForm").Key("SigFlags").Int64() != 3 {
				t.Errorf("form %s, want its two fields and /SigFlags 3", root.Key("AcroForm").String())
			}
			f := fields.Index(0)
			if f.Key("V").Key("SubFilter").Name() != "ETSI.CAdES.detached" || f.Key("T").Text() != "Approver" {
				t.Errorf("field %s", f.String())
			}
			if n := root.Key("Pages").Key("Kids").Index(0).Key("Annots").Len(); n != 2 {
				t.Errorf("%d annotations on the page, want the 2 it had", n)
			}
			if s := ourSignature(t, p, lta(t, p, out), time.Now()); s.Indication != verify.TotalPassed {
				t.Errorf("after LTA: %s/%s %v", s.Indication, s.SubIndication, s.Problems)
			}

			if _, err := (fieldOpts{field: "Approver"}).sign(t, p, out); !errors.Is(err, sign.ErrFieldSigned) {
				t.Errorf("signing the signed field: err = %v, want ErrFieldSigned", err)
			}
			if _, err := (fieldOpts{field: "Name"}).sign(t, p, in); err == nil {
				t.Error("a text field signed")
			}

			// An appearance takes the size of the field's widget.
			shown, err := fieldOpts{field: "Approver", appearance: &sign.Appearance{Text: []string{"Approved"}}}.sign(t, p, in)
			if err != nil {
				t.Fatal(err)
			}
			p.VerifyOurs(t, shown, 1)
			w := catalog(t, shown).Key("AcroForm").Key("Fields").Index(0)
			if name == "split" {
				w = w.Key("Kids").Index(0)
			}
			if got := w.Key("AP").Key("N").Key("BBox").String(); got != "[0 0 160 60]" {
				t.Errorf("appearance /BBox %s of %s, want the widget's 160 by 60", got, w.String())
			}
			if w.Key("Rect").Index(2).Float64() != 180 || w.Key("F").Int64() != 4 {
				t.Errorf("widget changed: %s", w.String())
			}
		})
	}
}

func TestNamedField(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.BuildSigField(pdftest.SigField...)
	out, err := fieldOpts{field: "Witness"}.sign(t, p, in)
	if err != nil {
		t.Fatal(err)
	}
	p.VerifyOurs(t, out, 1)
	if sigs := signatures(t, out); len(sigs) != 1 || sigs[0].Field != "Witness" {
		t.Errorf("signatures %+v, want one in a new field Witness", sigs)
	}
	if n := catalog(t, out).Key("AcroForm").Key("Fields").Len(); n != 3 {
		t.Errorf("%d fields, want 3", n)
	}
	// Then the empty field the document had.
	both, err := fieldOpts{field: "Approver"}.sign(t, p, out)
	if err != nil {
		t.Fatal(err)
	}
	p.VerifyOurs(t, both, 2)
	if _, err := (fieldOpts{field: "a.b"}).sign(t, p, in); err == nil {
		t.Error("a new field with a period in its name accepted")
	}
}

// TestFieldLock checks that a field's lock dictionary becomes the
// signature's FieldMDP reference.
func TestFieldLock(t *testing.T) {
	p := pdftest.NewPKI(t)
	locked := strings.Replace(pdftest.SigField[0], "/F 4", "/F 4 /Lock <</Type /SigFieldLock /Action /Include /Fields [(Name)]>>", 1)
	out, err := fieldOpts{field: "Approver"}.sign(t, p, pdftest.BuildSigField(locked))
	if err != nil {
		t.Fatal(err)
	}
	p.VerifyOurs(t, out, 1)
	ref := signatures(t, out)[0].Dict.Key("Reference").Index(0)
	params := ref.Key("TransformParams")
	if ref.Key("TransformMethod").Name() != "FieldMDP" || params.Key("Action").Name() != "Include" ||
		params.Key("Fields").Index(0).Text() != "Name" || ref.Key("Data").Key("Type").Name() != "Catalog" {
		t.Errorf("signature reference %s", ref.String())
	}
	bad := strings.Replace(locked, "/Include", "/Sometimes", 1)
	if _, err := (fieldOpts{field: "Approver"}).sign(t, p, pdftest.BuildSigField(bad)); err == nil {
		t.Error("a lock with an unknown action accepted")
	}
}

// streamOf returns the data of a stream.
func streamOf(t *testing.T, v pdf.Value) string {
	t.Helper()
	var b bytes.Buffer
	if _, err := b.ReadFrom(v.Reader()); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// mark is a 40 by 20 image, half of it transparent.
func mark() image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, 40, 20))
	for y := range 20 {
		for x := range 40 {
			a := uint8(0xff)
			if x >= 20 {
				a = 0
			}
			img.SetNRGBA(x, y, color.NRGBA{R: 0x10, G: 0x20, B: 0x90, A: a})
		}
	}
	return img
}

func TestAppearance(t *testing.T) {
	p := pdftest.NewPKI(t)
	inputs := map[string][]byte{
		"table": pdftest.Read(t, "testfile20.pdf"), "stream": pdftest.Read(t, "testfile17.pdf"),
		"hybrid": pdftest.BuildHybrid(), "mixed": pdftest.BuildMixed(),
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			out, err := fieldOpts{appearance: &sign.Appearance{
				Rect: [4]float64{240, 40, 40, 100}, Image: mark(), Text: []string{"Signed by Zoë Müller", "10 € – 2026-12-10"},
			}}.sign(t, p, in)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(out, in) {
				t.Fatal("earlier bytes rewritten")
			}
			// PDFUN_SIGN_OUT keeps the files, to look at them in a viewer.
			if dir := os.Getenv("PDFUN_SIGN_OUT"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, "appearance-"+name+".pdf"), out, 0o644); err != nil {
					t.Error(err)
				}
			}
			if s := ourSignature(t, p, lta(t, p, out), time.Now()); s.Indication != verify.TotalPassed {
				t.Errorf("after LTA: %s/%s %v", s.Indication, s.SubIndication, s.Problems)
			}
			root := catalog(t, out)
			fields := root.Key("AcroForm").Key("Fields")
			w := fields.Index(fields.Len() - 1)
			if got := w.Key("Rect").String(); got != "[40 40 240 100]" {
				t.Errorf("/Rect %s, want it in order", got)
			}
			if w.Key("P").Key("Type").Name() != "Page" {
				t.Errorf("widget %s has no page", w.String())
			}
			ap := w.Key("AP").Key("N")
			if ap.Key("Subtype").Name() != "Form" || ap.Key("BBox").String() != "[0 0 200 60]" {
				t.Errorf("appearance %s", ap.String())
			}
			images := ap.Key("Resources").Key("XObject")
			if len(images.Keys()) != 1 {
				t.Fatalf("resources %s, want one image", ap.Key("Resources").String())
			}
			im := images.Key(images.Keys()[0])
			if im.Key("Width").Int64() != 40 || im.Key("Height").Int64() != 20 || im.Key("SMask").Key("ColorSpace").Name() != "DeviceGray" {
				t.Errorf("image %s", im.String())
			}
			if ap.Key("Resources").Key("Font").Key("F0").Key("BaseFont").Name() != "Helvetica" {
				t.Errorf("resources %s", ap.Key("Resources").String())
			}
			content := streamOf(t, ap)
			// The image fills the left half's width: 100 by 50, centred; the
			// text is two lines in the right half.
			for _, want := range []string{"q 100 0 0 50 0 5 cm /" + images.Keys()[0] + " Do Q", "/F0 ", "> Tj\n0 -"} {
				if !strings.Contains(content, want) {
					t.Errorf("content stream lacks %q:\n%s", want, content)
				}
			}
		})
	}
}

func TestAppearanceRefuses(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.Read(t, "testfile20.pdf")
	rect := [4]float64{40, 40, 240, 100}
	for name, a := range map[string]*sign.Appearance{
		"text the font cannot show": {Rect: rect, Text: []string{"署名"}},
		"no rectangle":              {Text: []string{"Signed"}},
		"page out of range":         {Rect: rect, Page: 99},
		"negative page":             {Rect: rect, Page: -1},
		"empty image":               {Rect: rect, Image: image.NewNRGBA(image.Rectangle{})},
	} {
		if _, err := (fieldOpts{appearance: a}).sign(t, p, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestAppearanceTurned checks that a visible signature lies where it was
// placed as the page is shown, and is drawn upright there, on pages that
// are turned and cropped.
func TestAppearanceTurned(t *testing.T) {
	p := pdftest.NewPKI(t)
	shown := [4]float64{10, 20, 110, 50} // 100 wide and 30 high, near the lower-left corner
	for _, tc := range []struct {
		page   string
		rect   string // of the widget, in user space
		matrix string
		mk     string
	}{
		{"/MediaBox [0 0 300 200]", "[10 20 110 50]", "", ""},
		{"/MediaBox [0 0 300 200] /Rotate 90", "[250 10 280 110]", "[0 1 -1 0 0 0]", "<</R 90>>"},
		{"/MediaBox [0 0 300 200] /Rotate 180", "[190 150 290 180]", "[-1 0 0 -1 0 0]", "<</R 180>>"},
		{"/MediaBox [0 0 300 200] /Rotate 270", "[20 90 50 190]", "[0 -1 1 0 0 0]", "<</R 270>>"},
		{"/MediaBox [0 0 300 200] /CropBox [50 40 250 160]", "[60 60 160 90]", "", ""},
		{"/MediaBox [0 0 300 200] /CropBox [50 40 250 160] /Rotate 90", "[200 50 230 150]", "[0 1 -1 0 0 0]", "<</R 90>>"},
	} {
		t.Run(tc.page, func(t *testing.T) {
			in := pdftest.Build("1.7", "",
				"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Page /Parent 2 0 R "+tc.page+">>")
			out, err := fieldOpts{appearance: &sign.Appearance{Rect: shown, Text: []string{"Signed"}}}.sign(t, p, in)
			if err != nil {
				t.Fatal(err)
			}
			p.VerifyOurs(t, out, 1)
			w := catalog(t, out).Key("AcroForm").Key("Fields").Index(0)
			if got := w.Key("Rect").String(); got != tc.rect {
				t.Errorf("/Rect %s, want %s", got, tc.rect)
			}
			ap := w.Key("AP").Key("N")
			if got := ap.Key("BBox").String(); got != "[0 0 100 30]" {
				t.Errorf("/BBox %s, want the size as shown", got)
			}
			if got := ap.Key("Matrix"); tc.matrix == "" && !got.IsNull() || tc.matrix != "" && got.String() != tc.matrix {
				t.Errorf("/Matrix %s, want %q", got.String(), tc.matrix)
			}
			if got := w.Key("MK"); tc.mk == "" && !got.IsNull() || tc.mk != "" && got.String() != tc.mk {
				t.Errorf("/MK %s, want %q", got.String(), tc.mk)
			}
		})
	}
}

// TestAppearanceArabic: a visible signature in Arabic on a turned page is
// shaped, runs right to left and keeps its characters.
func TestAppearanceArabic(t *testing.T) {
	p := pdftest.NewPKI(t)
	arabic, err := font.Parse(testfonts.Arabic())
	if err != nil {
		t.Fatal(err)
	}
	in := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Rotate 90>>")
	const name = "محمد"
	out, err := fieldOpts{appearance: &sign.Appearance{Rect: [4]float64{10, 20, 110, 50}, Text: []string{name}, Font: arabic}}.sign(t, p, in)
	if err != nil {
		t.Fatal(err)
	}
	p.VerifyOurs(t, out, 1)
	ap := catalog(t, out).Key("AcroForm").Key("Fields").Index(0).Key("AP").Key("N")
	if got := ap.Key("Matrix").String(); got != "[0 1 -1 0 0 0]" {
		t.Errorf("/Matrix %s, want the appearance turned back", got)
	}
	fonts := ap.Key("Resources").Key("Font")
	f := fonts.Key(fonts.Keys()[0])
	if f.Key("Encoding").Name() != "Identity-H" || !strings.HasSuffix(f.Key("BaseFont").Name(), "+"+arabic.Name()) {
		t.Errorf("font %s", f.String())
	}
	content := streamOf(t, ap)
	if got, want := pdftest.Copied(t, content, streamOf(t, f.Key("ToUnicode"))), "دمحم"; got != want {
		t.Errorf("the glyphs stand for %q from the left, want %q", got, want)
	}
}

// TestAppearanceFont checks text set in an embedded font, with a fallback
// for the characters it lacks.
func TestAppearanceFont(t *testing.T) {
	p := pdftest.NewPKI(t)
	script, err := font.Parse(pdftest.Read(t, "fonts/GreatVibes-Regular.ttf"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := font.Parse(goregular.TTF)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := script.Glyph('→'); ok {
		t.Fatal("the script font has an arrow; the test needs a character it lacks")
	}
	in := pdftest.Read(t, "testfile20.pdf")
	out, err := fieldOpts{appearance: &sign.Appearance{
		Rect: [4]float64{40, 40, 240, 100}, Text: []string{"Zoë Müller →"}, Font: script, Fallback: []*font.Font{plain},
	}}.sign(t, p, in)
	if err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("PDFUN_SIGN_OUT"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "appearance-font.pdf"), out, 0o644); err != nil {
			t.Error(err)
		}
	}
	if s := ourSignature(t, p, lta(t, p, out), time.Now()); s.Indication != verify.TotalPassed {
		t.Errorf("after LTA: %s/%s %v", s.Indication, s.SubIndication, s.Problems)
	}
	fields := catalog(t, out).Key("AcroForm").Key("Fields")
	fonts := fields.Index(fields.Len() - 1).Key("AP").Key("N").Key("Resources").Key("Font")
	if len(fonts.Keys()) != 2 {
		t.Fatalf("fonts %s, want the script font and the fallback", fonts.String())
	}
	var names []string
	for _, k := range fonts.Keys() {
		f := fonts.Key(k)
		d := f.Key("DescendantFonts").Index(0)
		file := d.Key("FontDescriptor").Key("FontFile2")
		if f.Key("Subtype").Name() != "Type0" || f.Key("Encoding").Name() != "Identity-H" || d.Key("Subtype").Name() != "CIDFontType2" || file.Kind() != pdf.Stream {
			t.Errorf("font %s", f.String())
			continue
		}
		// The file embedded is a TrueType file, and a small part of the
		// original.
		sub := streamOf(t, file)
		if !strings.HasPrefix(sub, "\x00\x01\x00\x00") || int64(len(sub)) != file.Key("Length1").Int64() || len(sub) > 60<<10 {
			t.Errorf("embedded font file: %d bytes, /Length1 %d, starts %q", len(sub), file.Key("Length1").Int64(), sub[:min(4, len(sub))])
		}
		if cmap := streamOf(t, f.Key("ToUnicode")); !strings.Contains(cmap, "beginbfchar") {
			t.Errorf("/ToUnicode:\n%s", cmap)
		}
		names = append(names, f.Key("BaseFont").Name()[7:])
	}
	slices.Sort(names)
	if want := []string{"GoRegular", "GreatVibes-Regular"}; !slices.Equal(names, want) {
		t.Errorf("fonts %q, want %q after their subset tags", names, want)
	}

	// Text that would be shown wrongly, or not at all, is refused.
	_, err = fieldOpts{appearance: &sign.Appearance{Rect: [4]float64{40, 40, 240, 100}, Text: []string{"שלום"}, Font: plain}}.sign(t, p, in)
	if err == nil || errors.Is(err, sign.ErrScript) {
		t.Errorf("Hebrew no font has: err = %v", err)
	}
	unshapable, err := font.Parse(testfonts.Unshapable())
	if err != nil {
		t.Fatal(err)
	}
	_, err = fieldOpts{appearance: &sign.Appearance{Rect: [4]float64{40, 40, 240, 100}, Text: []string{"नमस्ते"}, Font: unshapable}}.sign(t, p, in)
	if !errors.Is(err, sign.ErrScript) {
		t.Errorf("Devanagari without tables: err = %v, want ErrScript", err)
	}
	_, err = fieldOpts{appearance: &sign.Appearance{Rect: [4]float64{40, 40, 240, 100}, Text: []string{"署名"}, Font: plain}}.sign(t, p, in)
	if err == nil {
		t.Error("characters the font lacks accepted")
	}
}
