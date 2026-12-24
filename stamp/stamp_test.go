package stamp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/inspect"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/signtest"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/ltv"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/stamp"
	"github.com/christopherdavenport/pdfun/verify"
	"github.com/digitorus/pdf"
	"golang.org/x/image/font/gofont/goregular"
)

// open reads the file b.
func open(t *testing.T, b []byte) *pdf.Reader {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return r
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

// keep writes a file to the directory PDFUN_STAMP_OUT names, to look at
// it in a viewer.
func keep(t *testing.T, name string, b []byte) {
	t.Helper()
	if dir := os.Getenv("PDFUN_STAMP_OUT"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, name+".pdf"), b, 0o644); err != nil {
			t.Error(err)
		}
	}
}

// passes reports whether the signature p's leaf made validates in full
// once the file has its validation material.
func passes(t *testing.T, p *pdftest.PKI, b []byte) bool {
	t.Helper()
	out, _, err := ltv.Augment(context.Background(), b, ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LTA, TSAURL: p.TSA2URL, AllowIncomplete: true,
	})
	if err != nil {
		t.Fatalf("augment: %v", err)
	}
	r, err := verify.Verify(bytes.NewReader(out), int64(len(out)), verify.Options{Roots: p.RootPool, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Signatures {
		if s.Signer != nil && s.Signer.Equal(p.Leaf) {
			if !s.Passed() {
				t.Logf("%s/%s %v", s.Indication, s.SubIndication, s.Problems)
			}
			return s.Passed()
		}
	}
	t.Fatal("signature not found")
	return false
}

// seal is a small image, part of it transparent.
func seal() image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, 30, 30))
	for y := range 30 {
		for x := range 30 {
			if (x-15)*(x-15)+(y-15)*(y-15) < 200 {
				img.SetNRGBA(x, y, color.NRGBA{R: 0x90, G: 0x10, B: 0x20, A: 0xff})
			}
		}
	}
	return img
}

// marks are marks of every kind, for a page at least 300 by 200.
func marks(t *testing.T, page int) []stamp.Mark {
	t.Helper()
	plain, err := font.Parse(goregular.TTF)
	if err != nil {
		t.Fatal(err)
	}
	blue := color.NRGBA{B: 0xa0, A: 0xff}
	return []stamp.Mark{
		{Page: page, Rect: [4]float64{20, 150, 180, 180}, Fill: color.NRGBA{R: 0xf0, G: 0xf0, B: 0xd0, A: 0xff}, Border: blue,
			Text: &stamp.Text{Lines: []string{"Zoë Müller – 2026-12-10"}, Font: plain, Color: blue}},
		{Page: page, Rect: [4]float64{20, 100, 60, 140}, Image: seal()},
		{Page: page, Rect: [4]float64{70, 110, 90, 130}, Shape: stamp.Tick, Border: color.Black},
		{Page: page, Rect: [4]float64{100, 110, 120, 130}, Shape: stamp.Cross, Color: blue, Border: color.Black},
		{Page: page, Rect: [4]float64{130, 110, 150, 130}, Shape: stamp.Dot, Border: color.Black, BorderWidth: 0.5},
		{Page: page, Rect: [4]float64{20, 20, 180, 90}, Border: color.Gray{Y: 0x80},
			Text: &stamp.Text{Lines: []string{"A longer note that does not fit on one line of its box and is wrapped.", "Second paragraph."}, Wrap: true, Align: stamp.Center}},
	}
}

func TestContent(t *testing.T) {
	p := pdftest.NewPKI(t)
	inputs := map[string][]byte{
		"table": pdftest.Read(t, "testfile20.pdf"), "stream": pdftest.Read(t, "testfile17.pdf"),
		"form": pdftest.Read(t, "testfile_form.pdf"), "old": pdftest.Read(t, "testfile12.pdf"),
		"hybrid": pdftest.BuildHybrid(), "mixed": pdftest.BuildMixed(),
		"no content": pdftest.Build("1.7", "", pdftest.Minimal...),
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			before := open(t, in).Page(1).V
			out, err := stamp.ApplyBytes(in, marks(t, 1), stamp.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(out, in) {
				t.Fatal("earlier bytes rewritten")
			}
			keep(t, "content-"+strings.ReplaceAll(name, " ", "-"), out)
			page := open(t, out).Page(1).V

			// The page's content is kept, between a q and a Q with the form.
			was := 0
			switch c := before.Key("Contents"); c.Kind() {
			case pdf.Stream:
				was = 1
			case pdf.Array:
				was = c.Len()
			}
			c := page.Key("Contents")
			if c.Kind() != pdf.Array || c.Len() != was+2 {
				t.Fatalf("/Contents %s, want the %d it had and two more", c.String(), was)
			}
			if got := streamOf(t, c.Index(0)); got != "q\n" {
				t.Errorf("first content stream %q", got)
			}
			last := streamOf(t, c.Index(c.Len()-1))
			if !strings.HasPrefix(last, "\nQ\nq 1 0 0 1 ") || !strings.HasSuffix(last, " Do Q\n") {
				t.Errorf("last content stream %q", last)
			}
			// Its resources are kept, with the form among them.
			forms := page.Key("Resources").Key("XObject")
			var form pdf.Value
			for _, k := range forms.Keys() {
				if strings.HasPrefix(k, "Pdfun") && strings.Contains(last, "/"+k+" Do") {
					form = forms.Key(k)
				}
			}
			if form.Key("Subtype").Name() != "Form" {
				t.Fatalf("resources %s have no form that the content draws", page.Key("Resources").String())
			}
			old := before.Key("Resources")
			for _, kind := range old.Keys() {
				for _, k := range old.Key(kind).Keys() {
					if page.Key("Resources").Key(kind).Key(k).IsNull() {
						t.Errorf("resource /%s /%s lost", kind, k)
					}
				}
			}
			for _, k := range before.Keys() {
				if k != "Contents" && k != "Resources" && page.Key(k).String() != before.Key(k).String() {
					t.Errorf("page /%s changed from %s to %s", k, before.Key(k).String(), page.Key(k).String())
				}
			}
			res := form.Key("Resources")
			if len(res.Key("XObject").Keys()) != 1 || len(res.Key("Font").Keys()) != 2 {
				t.Errorf("form resources %s, want an image and two fonts", res.String())
			}
			content := streamOf(t, form)
			for _, want := range []string{" re f\n", " re S Q\n", " Do Q\n", "/F0 ", " l S Q\n", " c f Q\n"} {
				if !strings.Contains(content, want) {
					t.Errorf("form content lacks %q", want)
				}
			}
			if n := strings.Count(content[strings.LastIndex(content, "BT"):], " Tj"); n < 3 {
				t.Errorf("the note is on %d lines, want it wrapped", n)
			}

			// A stamped file is signed as any other.
			signed := signtest.Sign(t, p, out, true, 0)
			if !passes(t, p, signed) {
				t.Error("signature of the stamped file does not validate")
			}
			if _, err := stamp.ApplyBytes(signed, marks(t, 1), stamp.Options{}); !errors.Is(err, stamp.ErrSigned) {
				t.Errorf("content on a signed file: err = %v, want ErrSigned", err)
			}
		})
	}
}

// TestTurned checks where a mark lands on pages that are turned and
// cropped: the form is as large as the page is shown, and placed by the
// page's matrix.
func TestTurned(t *testing.T) {
	for _, tc := range []struct{ page, bbox, cm string }{
		{"/MediaBox [0 0 300 200]", "[0 0 300 200]", "q 1 0 0 1 0 0 cm"},
		{"/MediaBox [0 0 300 200] /Rotate 90", "[0 0 200 300]", "q 0 1 -1 0 300 0 cm"},
		{"/MediaBox [0 0 300 200] /Rotate 180", "[0 0 300 200]", "q -1 0 0 -1 300 200 cm"},
		{"/MediaBox [0 0 300 200] /Rotate 270", "[0 0 200 300]", "q 0 -1 1 0 0 200 cm"},
		{"/MediaBox [0 0 300 200] /CropBox [50 40 250 160] /Rotate 90", "[0 0 120 200]", "q 0 1 -1 0 250 40 cm"},
		{"/MediaBox [0 0 300 200] /UserUnit 2", "[0 0 600 400]", "q 0.5 0 0 0.5 0 0 cm"},
	} {
		t.Run(tc.page, func(t *testing.T) {
			in := pdftest.Build("1.7", "",
				"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Page /Parent 2 0 R "+tc.page+">>")
			out, err := stamp.ApplyBytes(in, []stamp.Mark{{Page: 1, Rect: [4]float64{10, 20, 110, 50}, Text: &stamp.Text{Lines: []string{"Upright"}}}}, stamp.Options{})
			if err != nil {
				t.Fatal(err)
			}
			keep(t, "turned-"+strings.NewReplacer("/", "", " ", "-", "[", "", "]", "").Replace(tc.page), out)
			page := open(t, out).Page(1).V
			c := page.Key("Contents")
			if last := streamOf(t, c.Index(c.Len()-1)); !strings.Contains(last, tc.cm+" /") {
				t.Errorf("content %q, want %q", last, tc.cm)
			}
			forms := page.Key("Resources").Key("XObject")
			if got := forms.Key(forms.Keys()[0]).Key("BBox").String(); got != tc.bbox {
				t.Errorf("form /BBox %s, want %s", got, tc.bbox)
			}
		})
	}
}

func TestAnnotations(t *testing.T) {
	p := pdftest.NewPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	for _, tc := range []struct {
		name    string
		certify sign.Permission
		want    error
	}{
		{"approval", 0, nil},
		{"certified, annotations permitted", sign.FormFillingAndAnnotations, nil},
		{"certified, form filling", sign.FormFilling, stamp.ErrNotPermitted},
		{"certified, no changes", sign.NoChanges, stamp.ErrNotPermitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed := signtest.Sign(t, p, src, true, tc.certify)
			out, err := stamp.ApplyBytes(signed, marks(t, 1), stamp.Options{Annotations: true})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			if !bytes.HasPrefix(out, signed) {
				t.Fatal("earlier bytes rewritten")
			}
			keep(t, "annotations-"+strings.NewReplacer(",", "", " ", "-").Replace(tc.name), out)
			p.VerifyOurs(t, out, 1)
			if !passes(t, p, out) {
				t.Error("signature does not validate after the annotations")
			}
			before, page := open(t, signed).Page(1).V, open(t, out).Page(1).V
			annots := page.Key("Annots")
			if annots.Len() != before.Key("Annots").Len()+6 {
				t.Fatalf("%d annotations, want 6 more than the %d before", annots.Len(), before.Key("Annots").Len())
			}
			if page.Key("Contents").String() != before.Key("Contents").String() {
				t.Error("page content changed")
			}
			a := annots.Index(annots.Len() - 6)
			if a.Key("Subtype").Name() != "Stamp" || a.Key("F").Int64() != 708 || a.Key("Rect").String() != "[20 150 180 180]" ||
				a.Key("AP").Key("N").Key("BBox").String() != "[0 0 160 30]" || a.Key("P").Key("Type").Name() != "Page" {
				t.Errorf("annotation %s", a.String())
			}
			// And a second signer signs after them.
			twice := signtest.Sign(t, p, out, true, 0)
			p.VerifyOurs(t, twice, 2)
		})
	}

	// On a turned page the stamp lies where it was put as shown, and its
	// appearance is turned back.
	in := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Rotate 90>>")
	out, err := stamp.ApplyBytes(in, []stamp.Mark{{Page: 1, Rect: [4]float64{10, 20, 110, 50}, Shape: stamp.Tick}}, stamp.Options{Annotations: true})
	if err != nil {
		t.Fatal(err)
	}
	a := open(t, out).Page(1).V.Key("Annots").Index(0)
	if a.Key("Rect").String() != "[250 10 280 110]" || a.Key("AP").Key("N").Key("Matrix").String() != "[0 1 -1 0 0 0]" || a.Key("AP").Key("N").Key("BBox").String() != "[0 0 100 30]" {
		t.Errorf("annotation %s with appearance %s", a.String(), a.Key("AP").Key("N").String())
	}
}

func TestAddPages(t *testing.T) {
	p := pdftest.NewPKI(t)
	for name, in := range map[string][]byte{
		"table": pdftest.Read(t, "testfile20.pdf"), "many pages": pdftest.Read(t, "testfile16.pdf"), "hybrid": pdftest.BuildHybrid(),
		// The tree's root turns and crops its pages; an added page is neither.
		"inherited": pdftest.Build("1.7", "",
			"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 300 200] /CropBox [10 10 100 100] /Rotate 90>>", "<</Type /Page /Parent 2 0 R>>"),
	} {
		t.Run(name, func(t *testing.T) {
			was, err := inspect.Read(bytes.NewReader(in), int64(len(in)), inspect.Options{})
			if err != nil {
				t.Fatal(err)
			}
			n := len(was.Pages)
			out, err := stamp.ApplyBytes(in, append(marks(t, n+1), stamp.Mark{Page: 1, Rect: [4]float64{5, 5, 25, 25}, Shape: stamp.Dot}),
				stamp.Options{AddPages: [][2]float64{{595, 842}, {300, 200}}})
			if err != nil {
				t.Fatal(err)
			}
			keep(t, "pages-"+strings.ReplaceAll(name, " ", "-"), out)
			doc, err := inspect.Read(bytes.NewReader(out), int64(len(out)), inspect.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Pages) != n+2 {
				t.Fatalf("%d pages, want %d", len(doc.Pages), n+2)
			}
			for i := range was.Pages {
				if doc.Pages[i] != was.Pages[i] {
					t.Errorf("page %d changed from %+v to %+v", i+1, was.Pages[i], doc.Pages[i])
				}
			}
			if a, b := doc.Pages[n], doc.Pages[n+1]; a.Width != 595 || a.Height != 842 || a.Rotate != 0 || b.Width != 300 || b.Height != 200 {
				t.Errorf("added pages %+v and %+v", a, b)
			}
			r := open(t, out)
			if r.NumPage() != n+2 {
				t.Errorf("/Count %d, want %d", r.NumPage(), n+2)
			}
			first, blank := r.Page(n+1).V, r.Page(n+2).V
			if !strings.Contains(streamOf(t, first.Key("Contents")), " Do") || first.Key("Resources").Key("XObject").Key("Pdfun").Key("Subtype").Name() != "Form" {
				t.Errorf("added page %s", first.String())
			}
			if !blank.Key("Contents").IsNull() || blank.Key("Parent").Key("Type").Name() != "Pages" {
				t.Errorf("blank page %s", blank.String())
			}
			if !passes(t, p, signtest.Sign(t, p, out, true, 0)) {
				t.Error("signature of the file with added pages does not validate")
			}
		})
	}
	signed := signtest.Sign(t, p, pdftest.Read(t, "testfile20.pdf"), false, 0)
	if _, err := stamp.ApplyBytes(signed, nil, stamp.Options{Annotations: true, AddPages: [][2]float64{{300, 200}}}); !errors.Is(err, stamp.ErrSigned) {
		t.Errorf("a page added to a signed file: err = %v, want ErrSigned", err)
	}
}

func TestRefuses(t *testing.T) {
	in := pdftest.Read(t, "testfile20.pdf")
	rect := [4]float64{20, 20, 120, 60}
	for name, tc := range map[string]struct {
		marks []stamp.Mark
		opts  stamp.Options
	}{
		"nothing":            {},
		"page 0":             {marks: []stamp.Mark{{Rect: rect, Shape: stamp.Tick}}},
		"page out of range":  {marks: []stamp.Mark{{Page: 99, Rect: rect, Shape: stamp.Tick}}},
		"no area":            {marks: []stamp.Mark{{Page: 1, Rect: [4]float64{20, 20, 20, 60}, Shape: stamp.Tick}}},
		"nothing to draw":    {marks: []stamp.Mark{{Page: 1, Rect: rect}}},
		"unknown shape":      {marks: []stamp.Mark{{Page: 1, Rect: rect, Shape: 9}}},
		"character no font":  {marks: []stamp.Mark{{Page: 1, Rect: rect, Text: &stamp.Text{Lines: []string{"署名"}}}}},
		"control character":  {marks: []stamp.Mark{{Page: 1, Rect: rect, Text: &stamp.Text{Lines: []string{"a\x00b"}}}}},
		"page size":          {opts: stamp.Options{AddPages: [][2]float64{{0, 200}}}},
		"page size too big":  {opts: stamp.Options{AddPages: [][2]float64{{20000, 200}}}},
		"negative border":    {marks: []stamp.Mark{{Page: 1, Rect: rect, Border: color.Black, BorderWidth: -1}}},
		"empty image":        {marks: []stamp.Mark{{Page: 1, Rect: rect, Image: image.NewNRGBA(image.Rectangle{})}}},
		"right to left text": {marks: []stamp.Mark{{Page: 1, Rect: rect, Text: &stamp.Text{Lines: []string{"مرحبا"}}}}},
	} {
		if _, err := stamp.ApplyBytes(in, tc.marks, tc.opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := stamp.ApplyBytes(pdftest.Read(t, "encrypted/aes256_r6.pdf"), marks(t, 1), stamp.Options{}); !errors.Is(err, stamp.ErrEncrypted) {
		t.Errorf("encrypted file: err = %v, want ErrEncrypted", err)
	}
	_, err := stamp.ApplyBytes(in, []stamp.Mark{{Page: 1, Rect: rect, Text: &stamp.Text{Lines: []string{"שלום"}}}}, stamp.Options{})
	if err == nil || errors.Is(err, stamp.ErrScript) {
		t.Errorf("Hebrew no font has: err = %v", err)
	}
	unshapable, err := font.Parse(testfonts.Unshapable())
	if err != nil {
		t.Fatal(err)
	}
	_, err = stamp.ApplyBytes(in, []stamp.Mark{{Page: 1, Rect: rect, Text: &stamp.Text{Lines: []string{"नमस्ते"}, Font: unshapable}}}, stamp.Options{})
	if !errors.Is(err, stamp.ErrScript) {
		t.Errorf("Devanagari without tables: err = %v, want ErrScript", err)
	}
}

// TestShared checks that an image and a font used by many marks are
// written once.
func TestShared(t *testing.T) {
	in := pdftest.Read(t, "testfile16.pdf")
	plain, err := font.Parse(goregular.TTF)
	if err != nil {
		t.Fatal(err)
	}
	img := seal()
	var ms []stamp.Mark
	for page := 1; page <= 3; page++ {
		ms = append(ms,
			stamp.Mark{Page: page, Rect: [4]float64{20, 20, 60, 60}, Image: img},
			stamp.Mark{Page: page, Rect: [4]float64{70, 20, 200, 60}, Text: &stamp.Text{Lines: []string{"Initials ZM"}, Font: plain}})
	}
	out, err := stamp.ApplyBytes(in, ms, stamp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	upd := out[len(in):]
	if n := bytes.Count(upd, []byte("/Subtype /Image")); n != 2 { // the image and its mask
		t.Errorf("%d image objects, want 2", n)
	}
	if n := bytes.Count(upd, []byte("/FontFile2")); n != 1 {
		t.Errorf("%d font files, want 1", n)
	}
}

// TestAddPagesCounts checks that pages are added only to a page tree whose
// counts readers can find them by.
func TestAddPagesCounts(t *testing.T) {
	const catalog, page = "<</Type /Catalog /Pages 2 0 R>>", "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]>>"
	const inner = "<</Type /Page /Parent 3 0 R /MediaBox [0 0 200 200]>>"
	flat := func(count string) []byte {
		return pdftest.Build("1.7", "", catalog, "<</Type /Pages /Kids [3 0 R 4 0 R]"+count+">>", page, page)
	}
	// The root holds a node of two pages and a page.
	nested := func(root, node string) []byte {
		return pdftest.Build("1.7", "", catalog, "<</Type /Pages /Kids [3 0 R 4 0 R]"+root+">>",
			"<</Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R]"+node+">>", page, inner, inner)
	}
	add := stamp.Options{AddPages: [][2]float64{{300, 200}}}
	mark := []stamp.Mark{{Page: 1, Rect: [4]float64{5, 5, 25, 25}, Shape: stamp.Dot}}

	for _, tt := range []struct {
		name  string
		in    []byte
		pages int // the pages the document has
		says  string
	}{
		{"root counts too few", flat(" /Count 1"), 2, "/Count 1 and 2 pages"},
		{"root counts too many", flat(" /Count 3"), 2, "/Count 3 and 2 pages"},
		{"root without /Count", flat(""), 2, "no whole number as /Count and 2 pages"},
		{"root's /Count is no integer", flat(" /Count 2.0"), 2, "no whole number as /Count"},
		{"inner node counts too few", nested(" /Count 3", " /Count 1"), 3, "object 3 has /Count 1 and 2 pages"},
		{"inner node counts too many", nested(" /Count 3", " /Count 5"), 3, "object 3 has /Count 5 and 2 pages"},
		{"inner node without /Count", nested(" /Count 3", ""), 3, "object 3 has no whole number as /Count"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := stamp.ApplyBytes(tt.in, nil, add)
			if !errors.Is(err, stamp.ErrPageCount) || !strings.Contains(err.Error(), tt.says) {
				t.Errorf("err = %v, want ErrPageCount saying %q", err, tt.says)
			}
			// Without pages to add, such a document is marked as before,
			// unless it seems to have none.
			if _, err := stamp.ApplyBytes(tt.in, mark, stamp.Options{}); err != nil && tt.name != "root without /Count" && tt.name != "root's /Count is no integer" {
				t.Errorf("a mark alone: %v", err)
			}
		})
	}

	t.Run("honest nested tree", func(t *testing.T) {
		out, err := stamp.ApplyBytes(nested(" /Count 3", " /Count 2"), []stamp.Mark{{Page: 4, Rect: [4]float64{5, 5, 25, 25}, Shape: stamp.Dot}}, add)
		if err != nil {
			t.Fatal(err)
		}
		r := open(t, out)
		if r.NumPage() != 4 || r.Page(4).V.Key("Resources").Key("XObject").Key("Pdfun").IsNull() {
			t.Errorf("/Count %d, last page %s", r.NumPage(), r.Page(4).V.String())
		}
	})

	for name, objs := range map[string][]string{
		"kids hold the root":  {catalog, "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Pages /Parent 2 0 R /Kids [4 0 R 2 0 R] /Count 1>>", inner},
		"a node holds itself": {catalog, "<</Type /Pages /Kids [3 0 R 2 0 R] /Count 1>>", page},
		"a page held twice":   {catalog, "<</Type /Pages /Kids [3 0 R 3 0 R] /Count 2>>", page},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := stamp.ApplyBytes(pdftest.Build("1.7", "", objs...), nil, add)
			if err == nil || errors.Is(err, stamp.ErrPageCount) || !strings.HasPrefix(err.Error(), "page tree: ") {
				t.Errorf("err = %v, want the loop refused", err)
			}
		})
	}
}

// TestArabic draws Arabic on a turned page, as content and as an annotation:
// the letters are shaped, the line runs right to left and its characters are
// there for those who copy it.
func TestArabic(t *testing.T) {
	arabic, err := font.Parse(testfonts.Arabic())
	if err != nil {
		t.Fatal(err)
	}
	const name = "محمد"
	in := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Rotate 90>>")
	mark := stamp.Mark{Page: 1, Rect: [4]float64{10, 20, 110, 50}, Text: &stamp.Text{Lines: []string{name}, Font: arabic, Size: 12}}
	for label, annotate := range map[string]bool{"content": false, "annotation": true} {
		t.Run(label, func(t *testing.T) {
			out, err := stamp.ApplyBytes(in, []stamp.Mark{mark}, stamp.Options{Annotations: annotate})
			if err != nil {
				t.Fatal(err)
			}
			keep(t, "arabic-"+label, out)
			page := open(t, out).Page(1).V
			var form pdf.Value
			if annotate {
				form = page.Key("Annots").Index(0).Key("AP").Key("N")
				if got := form.Key("Matrix").String(); got != "[0 1 -1 0 0 0]" {
					t.Errorf("/Matrix %s, want the appearance turned back", got)
				}
			} else {
				forms := page.Key("Resources").Key("XObject")
				form = forms.Key(forms.Keys()[0])
				c := page.Key("Contents")
				if last := streamOf(t, c.Index(c.Len()-1)); !strings.Contains(last, "q 0 1 -1 0 300 0 cm /") {
					t.Errorf("content %q, want the turned page's matrix", last)
				}
			}
			content := streamOf(t, form)
			fonts := form.Key("Resources").Key("Font")
			f := fonts.Key(fonts.Keys()[0])
			if f.Key("Encoding").Name() != "Identity-H" || !strings.HasSuffix(f.Key("BaseFont").Name(), "+"+arabic.Name()) {
				t.Errorf("font %s", f.String())
			}
			// The last letter lies first, and each letter is another glyph than
			// the one its character has alone.
			if got, want := pdftest.Copied(t, content, streamOf(t, f.Key("ToUnicode"))), "دمحم"; got != want {
				t.Errorf("the glyphs stand for %q from the left, want %q", got, want)
			}
			for _, r := range name {
				gid, _ := arabic.Glyph(r)
				if strings.Contains(content, fmt.Sprintf("<%04x>", gid)) {
					t.Errorf("the glyph of %q alone is shown", r)
				}
			}
		})
	}
}

// TestCJK draws Japanese, Chinese and Korean in a font with CFF outlines, as
// content and as an annotation: the characters are there for those who copy
// them.
func TestCJK(t *testing.T) {
	cjk, err := font.Parse(testfonts.CJK())
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{"こんにちは、中村太郎です。", "我是王小明", "김민수 한글"}
	in := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", "<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200]>>")
	mark := stamp.Mark{Page: 1, Rect: [4]float64{10, 20, 210, 120}, Text: &stamp.Text{Lines: lines, Font: cjk, Size: 12}}
	for label, annotate := range map[string]bool{"content": false, "annotation": true} {
		t.Run(label, func(t *testing.T) {
			out, err := stamp.ApplyBytes(in, []stamp.Mark{mark}, stamp.Options{Annotations: annotate})
			if err != nil {
				t.Fatal(err)
			}
			keep(t, "cjk-"+label, out)
			page := open(t, out).Page(1).V
			var form pdf.Value
			if annotate {
				form = page.Key("Annots").Index(0).Key("AP").Key("N")
			} else {
				forms := page.Key("Resources").Key("XObject")
				form = forms.Key(forms.Keys()[0])
			}
			fonts := form.Key("Resources").Key("Font")
			f := fonts.Key(fonts.Keys()[0])
			cid := f.Key("DescendantFonts").Index(0)
			if cid.Key("Subtype").Name() != "CIDFontType0" || cid.Key("FontDescriptor").Key("FontFile3").IsNull() {
				t.Errorf("font %s", cid.String())
			}
			if got, want := pdftest.Copied(t, streamOf(t, form), streamOf(t, f.Key("ToUnicode"))), strings.Join(lines, ""); got != want {
				t.Errorf("the glyphs stand for %q, want %q", got, want)
			}
		})
	}
}
