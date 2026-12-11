package stamp_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/inspect"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/signtest"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/stamp"
	"github.com/digitorus/pdf"
)

// formObject is the body of a form XObject with the given entries and
// content.
func formObject(entries, content string) string {
	return fmt.Sprintf("<</Type /XObject /Subtype /Form %s /Length %d>>\nstream\n%s\nendstream", entries, len(content), content)
}

// streamObject is the body of a stream with the given content.
func streamObject(content string) string {
	return fmt.Sprintf("<</Length %d>>\nstream\n%s\nendstream", len(content), content)
}

// filled is a one-page document with a filled-in form: fields of each
// kind Flatten tells apart, their widgets objects 6 to 22. resources are
// entries of the page tree's root, page entries of the page, and annots is
// object 23.
func filled(form, resources, page, annots string) []byte {
	const helv = "/Resources <</Font <</F1 5 0 R>>>>"
	return pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R /Lang (en) /AcroForm <</Fields [6 0 R 7 0 R 8 0 R 9 0 R 11 0 R 13 0 R 19 0 R 20 0 R] /DA (/Helv 0 Tf 0 g) "+form+">>>>",
		"<</Type /Pages /Kids [3 0 R] /Count 1 "+resources+">>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Tabs /S "+page+">>",
		streamObject("BT /F1 14 Tf 50 760 Td (Application) Tj ET 1 w"),
		"<</Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding>>",
		// 6: a text field that is its own widget, twice the size of its appearance.
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (Hello) /Rect [50 700 250 740] /F 4 /AP <</N 14 0 R>>>>",
		// 7 and 8: a check box that is on, and one that is off.
		"<</Type /Annot /Subtype /Widget /FT /Btn /T (Agree) /V /Yes /AS /Yes /Rect [50 650 70 670] /F 4 /AP <</N <</Yes 15 0 R /Off 16 0 R>>>>>>",
		"<</Type /Annot /Subtype /Widget /FT /Btn /T (News) /V /Off /AS /Off /Rect [80 650 100 670] /F 4 /AP <</N <</Yes 15 0 R /Off 16 0 R>>>>>>",
		// 9: a hidden field: its value shows nowhere, and it has no appearance.
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Secret) /V (hidden) /Rect [300 650 400 670] /F 6>>",
		// 10: not a widget.
		"<</Type /Annot /Subtype /Link /Rect [50 750 150 775] /Border [0 0 0] /A <</S /URI /URI (https://example.com/)>>>>",
		// 11 and 12: a field apart from its widget, the value on the field.
		"<</FT /Tx /T (Date) /V (2026-12-10) /Kids [12 0 R]>>",
		"<</Type /Annot /Subtype /Widget /Parent 11 0 R /Rect [300 700 400 720] /F 4 /AP <</N 14 0 R>>>>",
		// 13: a widget whose appearance is turned by a quarter.
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Turned) /V (x) /Rect [50 300 150 320] /F 4 /AP <</N 17 0 R>>>>",
		formObject("/BBox [0 0 100 20] "+helv, "0.9 0.95 1 rg 0 0 100 20 re f 0 g BT /F1 12 Tf 3 6 Td (Hello) Tj ET"),
		formObject("/BBox [0 0 30 30]", "0 0 30 30 re S 5 5 m 25 25 l 5 25 m 25 5 l S"),
		formObject("/BBox [10 10 30 30]", "10 10 20 20 re S"),
		formObject("/BBox [0 0 20 100] /Matrix [0 1 -1 0 0 0] "+helv, "1 0.9 0.8 rg 0 0 20 100 re f 0 g BT /F1 12 Tf 3 6 Td (Up) Tj ET"),
		// 18: an XObject of the page, under the name object 14 would get.
		formObject("/BBox [0 0 1 1]", ""),
		// 19: a field with a value whose widget has no area.
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Flat) /V (unseen) /Rect [10 10 10 30]>>",
		// 20 to 22: radio buttons, one on; the other has no appearance for off.
		"<</FT /Btn /Ff 32768 /T (Pick) /V /A /Kids [21 0 R 22 0 R]>>",
		"<</Type /Annot /Subtype /Widget /Parent 20 0 R /AS /A /Rect [50 600 60 610] /F 4 /AP <</N <</A 15 0 R>>>>>>",
		"<</Type /Annot /Subtype /Widget /Parent 20 0 R /AS /Off /Rect [80 600 90 610] /F 4 /AP <</N <</B 15 0 R>>>>>>",
		annots,
	)
}

const (
	filledAnnots    = "[6 0 R 7 0 R 8 0 R 9 0 R 10 0 R 12 0 R 13 0 R 19 0 R 21 0 R 22 0 R]"
	filledResources = "/Resources <</Font <</F1 5 0 R>> /XObject <</PdfunF14 18 0 R>> /ProcSet [/PDF /Text]>>"
)

// filledDraws is what Flatten draws for filled, a widget a line, in the
// order of /Annots. Each matrix is Algorithm 8.1's (ISO 32000-2, 12.5.5):
// the appearance's /BBox, transformed by its /Matrix, is scaled and moved
// onto the widget's /Rect.
//
//	Name    box [0 0 100 20] on [50 700 250 740]: scaled 200/100 and 40/20, moved to 50 700.
//	Agree   box [0 0 30 30] on [50 650 70 670]: scaled 20/30, which is rounded to six decimals.
//	News    box [10 10 30 30] on [80 650 100 670], the form for /Off: not scaled, moved by
//	        80-10 and 650-10.
//	Date    the widget of object 11: box [0 0 100 20] on [300 700 400 720], the form Name has.
//	Turned  box [0 0 20 100] with /Matrix [0 1 -1 0 0 0], which takes x y to -y x: the corners
//	        0,0 20,0 0,100 20,100 go to 0,0 0,20 -100,0 -100,20, bounded by [-100 0 0 20],
//	        100 wide and 20 high as the /Rect [50 300 150 320] is: not scaled, moved by
//	        50-(-100) and 300-0.
//	Pick    the button that is on: box [0 0 30 30] on [50 600 60 610], scaled 10/30.
//
// Secret is hidden, Flat has no area, and the button that is off has no
// appearance for that: none is drawn.
const filledDraws = "\nQ\n" +
	"q 2 0 0 2 50 700 cm /PdfunF14x Do Q\n" +
	"q 0.666667 0 0 0.666667 50 650 cm /PdfunF15 Do Q\n" +
	"q 1 0 0 1 70 640 cm /PdfunF16 Do Q\n" +
	"q 1 0 0 1 300 700 cm /PdfunF14x Do Q\n" +
	"q 1 0 0 1 150 300 cm /PdfunF17 Do Q\n" +
	"q 0.333333 0 0 0.333333 50 600 cm /PdfunF15 Do Q\n"

func TestFlatten(t *testing.T) {
	p := pdftest.NewPKI(t)
	for _, tc := range []struct {
		name string
		in   []byte
		opts stamp.FlattenOptions
	}{
		{"page resources", filled("", "", filledResources+" /Annots "+filledAnnots, "null"), stamp.FlattenOptions{}},
		{"inherited resources", filled("", filledResources, "/Annots "+filledAnnots, "null"), stamp.FlattenOptions{}},
		{"annotations object", filled("/NeedAppearances false", "", filledResources+" /Annots 23 0 R", filledAnnots), stamp.FlattenOptions{}},
		// Without a signature field, nothing of the form is kept.
		{"keeping signature fields", filled("", "", filledResources+" /Annots "+filledAnnots, "null"), stamp.FlattenOptions{KeepSignatureFields: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := open(t, tc.in).Page(1).V
			out, err := stamp.FlattenBytes(tc.in, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(out, tc.in) {
				t.Fatal("earlier bytes rewritten")
			}
			keep(t, "flatten-"+strings.ReplaceAll(tc.name, " ", "-"), out)
			if again, err := stamp.FlattenBytes(tc.in, tc.opts); err != nil || !bytes.Equal(again, out) {
				t.Errorf("a second run differs (err = %v)", err)
			}
			r := open(t, out)
			root, page := r.Trailer().Key("Root"), r.Page(1).V

			// The form is gone, and of the annotations the link is left.
			if !root.Key("AcroForm").IsNull() || root.Key("Lang").Text() != "en" || root.Key("Pages").Key("Count").Int64() != 1 {
				t.Errorf("catalog %s", root.String())
			}
			annots := page.Key("Annots")
			if annots.Len() != 1 || annots.Index(0).GetPtr().GetID() != 10 || annots.Index(0).Key("Subtype").Name() != "Link" {
				t.Errorf("/Annots %s, want the link, object 10", annots.String())
			}

			// The page's content is kept, between a q and a Q with the draws.
			c := page.Key("Contents")
			if c.Kind() != pdf.Array || c.Len() != 3 {
				t.Fatalf("/Contents %s, want the stream it had and two more", c.String())
			}
			if got := streamOf(t, c.Index(0)); got != "q\n" {
				t.Errorf("first content stream %q", got)
			}
			if c.Index(1).GetPtr().GetID() != 4 {
				t.Errorf("/Contents %s, want object 4 in the middle", c.String())
			}
			if got := streamOf(t, c.Index(2)); got != filledDraws {
				t.Errorf("last content stream\n%s\nwant\n%s", got, filledDraws)
			}

			// The names drawn are the appearances, beside what the page had.
			res := page.Key("Resources")
			forms := res.Key("XObject")
			want := map[string]uint32{"PdfunF14": 18, "PdfunF14x": 14, "PdfunF15": 15, "PdfunF16": 16, "PdfunF17": 17}
			if len(forms.Keys()) != len(want) {
				t.Errorf("XObjects %v, want %d", forms.Keys(), len(want))
			}
			for name, id := range want {
				if x := forms.Key(name); x.Kind() != pdf.Stream || x.GetPtr().GetID() != id {
					t.Errorf("XObject /%s is object %d, a %v; want the stream %d", name, x.GetPtr().GetID(), x.Kind(), id)
				}
			}
			if res.Key("Font").Key("F1").GetPtr().GetID() != 5 || res.Key("ProcSet").Len() != 2 {
				t.Errorf("resources %s lost what they had", res.String())
			}
			for _, k := range before.Keys() {
				if k != "Contents" && k != "Resources" && k != "Annots" && page.Key(k).String() != before.Key(k).String() {
					t.Errorf("page /%s changed from %s to %s", k, before.Key(k).String(), page.Key(k).String())
				}
			}

			doc, err := inspect.Read(bytes.NewReader(out), int64(len(out)), inspect.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if doc.Fields != 0 || len(doc.Pages) != 1 || doc.Pages[0].Width != 612 || doc.Pages[0].Height != 792 {
				t.Errorf("%d fields on pages %+v, want none on a page of 612 by 792", doc.Fields, doc.Pages)
			}

			// A flattened file is stamped and signed as any other, and is
			// not flattened twice.
			stamped, err := stamp.ApplyBytes(out, marks(t, 1), stamp.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !passes(t, p, signtest.Sign(t, p, stamped, true, 0)) {
				t.Error("signature of the flattened file does not validate")
			}
			if _, err := stamp.FlattenBytes(out, tc.opts); !errors.Is(err, stamp.ErrNoFields) {
				t.Errorf("flattened again: err = %v, want ErrNoFields", err)
			}
		})
	}
}

// TestFlattenKeepsSignatureFields checks that an empty signature field is
// left in a form that is otherwise flattened, and can be signed after.
func TestFlattenKeepsSignatureFields(t *testing.T) {
	p := pdftest.NewPKI(t)
	const (
		entries = " /SigFlags 1 /NeedAppearances false /DA (/Helv 0 Tf 0 g)>>"
		text    = "<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (Hello) /Rect [20 150 180 170] /P 3 0 R /F 4 /AP <</N 7 0 R>>>>"
	)
	// The form and its /Fields are direct objects or objects of their own:
	// 4 and 8. The signature field is object 5.
	build := func(form, obj4, obj8 string) []byte {
		return pdftest.Build("1.7", "",
			"<</Type /Catalog /Pages 2 0 R /AcroForm "+form+">>",
			"<</Type /Pages /Kids [3 0 R] /Count 1>>",
			"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [5 0 R 6 0 R]>>",
			obj4, strings.ReplaceAll(pdftest.SigField[0], "/P 3 0 R", "/P 3 0 R /Lock <</Type /SigFieldLock /Action /All>>"), text,
			formObject("/BBox [0 0 100 20]", "0 0 100 20 re S"),
			obj8)
	}
	for _, tc := range []struct {
		name         string
		in           []byte
		form, fields uint32 // the objects they are in after, 1 for the catalog
		field        uint32 // the signature field
		left         uint32 // the object left in /Annots
		drawn        bool   // the text field has an appearance
	}{
		{name: "direct", in: build("<</Fields [5 0 R 6 0 R]"+entries, "null", "null"), form: 1, fields: 1, field: 5, left: 5, drawn: true},
		{name: "form object", in: build("4 0 R", "<</Fields [5 0 R 6 0 R]"+entries, "null"), form: 4, fields: 4, field: 5, left: 5, drawn: true},
		{name: "fields object", in: build("<</Fields 8 0 R"+entries, "null", "[5 0 R 6 0 R]"), form: 1, fields: 8, field: 5, left: 5, drawn: true},
		{name: "form and fields objects", in: build("4 0 R", "<</Fields 8 0 R"+entries, "[5 0 R 6 0 R]"), form: 4, fields: 8, field: 5, left: 5, drawn: true},
		// Its text field has no value and no appearance: nothing is drawn,
		// and the page's content is left alone. Its /Annots has a null
		// object and not the signature field.
		{name: "nothing to draw", in: pdftest.BuildSigField(pdftest.SigField...), form: 1, fields: 1, field: 4, left: 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := stamp.FlattenBytes(tc.in, stamp.FlattenOptions{KeepSignatureFields: true})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(out, tc.in) {
				t.Fatal("earlier bytes rewritten")
			}
			keep(t, "flatten-keep-"+strings.ReplaceAll(tc.name, " ", "-"), out)
			r := open(t, out)
			root, page := r.Trailer().Key("Root"), r.Page(1).V

			form := root.Key("AcroForm")
			fields := form.Key("Fields")
			if form.GetPtr().GetID() != tc.form || fields.GetPtr().GetID() != tc.fields {
				t.Errorf("the form is in object %d and its fields in %d, want %d and %d", form.GetPtr().GetID(), fields.GetPtr().GetID(), tc.form, tc.fields)
			}
			if fields.Len() != 1 || fields.Index(0).GetPtr().GetID() != tc.field || fields.Index(0).Key("FT").Name() != "Sig" {
				t.Errorf("/Fields %s, want the signature field", fields.String())
			}
			if !form.Key("NeedAppearances").IsNull() {
				t.Errorf("form %s still says who makes appearances", form.String())
			}
			annots := page.Key("Annots")
			if annots.Len() != 1 || annots.Index(0).GetPtr().GetID() != tc.left {
				t.Errorf("/Annots %s, want object %d alone", annots.String(), tc.left)
			}
			if tc.drawn {
				if form.Key("SigFlags").Int64() != 1 || form.Key("DA").RawString() != "/Helv 0 Tf 0 g" {
					t.Errorf("form %s lost entries", form.String())
				}
				c := page.Key("Contents")
				if got := streamOf(t, c.Index(c.Len()-1)); got != "\nQ\nq 1.6 0 0 1 20 150 cm /PdfunF7 Do Q\n" {
					t.Errorf("last content stream %q", got)
				}
			} else if !page.Key("Contents").IsNull() || !page.Key("Resources").IsNull() {
				t.Errorf("page %s got content though nothing was to draw", page.String())
			}

			doc, err := inspect.Read(bytes.NewReader(out), int64(len(out)), inspect.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if doc.Fields != 1 || !slices.Equal(doc.EmptySignatureFields, []string{"Approver"}) {
				t.Errorf("%d fields, to sign %v; want the one to sign", doc.Fields, doc.EmptySignatureFields)
			}
			signed, err := sign.SignBytes(context.Background(), out, sign.Options{
				Field: "Approver", Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int},
			})
			if err != nil {
				t.Fatal(err)
			}
			p.VerifyOurs(t, signed, 1)
			f := open(t, signed).Trailer().Key("Root").Key("AcroForm").Key("Fields")
			if f.Len() != 1 || f.Index(0).Key("V").Key("Type").Name() != "Sig" {
				t.Errorf("/Fields %s after signing, want the signed field alone", f.String())
			}
			if _, err := stamp.FlattenBytes(signed, stamp.FlattenOptions{KeepSignatureFields: true}); !errors.Is(err, stamp.ErrSigned) {
				t.Errorf("flattening the signed file: err = %v, want ErrSigned", err)
			}

			// Without the option the signature field goes with the rest.
			all, err := stamp.FlattenBytes(tc.in, stamp.FlattenOptions{})
			if err != nil {
				t.Fatal(err)
			}
			r = open(t, all)
			left := 0 // the signature field's widget goes too, where a page has it
			if !tc.drawn {
				left = 1
			}
			if root := r.Trailer().Key("Root"); !root.Key("AcroForm").IsNull() || r.Page(1).V.Key("Annots").Len() != left {
				t.Errorf("without the option: catalog %s, page %s", root.String(), r.Page(1).V.String())
			}
		})
	}

	// A top-level field with a signature field and a text field below it
	// is kept whole, and the text field's widget is flattened all the same.
	in := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [4 0 R 8 0 R]>>>>",
		"<</Type /Pages /Kids [3 0 R] /Count 1>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [5 0 R 6 0 R 8 0 R]>>",
		"<</T (Group) /Kids [5 0 R 6 0 R]>>",
		"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Parent 4 0 R /Rect [20 20 180 80] /P 3 0 R /F 4>>",
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (Hello) /Parent 4 0 R /Rect [20 150 180 170] /P 3 0 R /F 4 /AP <</N 7 0 R>>>>",
		formObject("/BBox [0 0 100 20]", "0 0 100 20 re S"),
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Other) /Rect [20 100 180 120] /P 3 0 R /F 4 /AP <</N 7 0 R>>>>")
	out, err := stamp.FlattenBytes(in, stamp.FlattenOptions{KeepSignatureFields: true})
	if err != nil {
		t.Fatal(err)
	}
	r := open(t, out)
	fields, annots := r.Trailer().Key("Root").Key("AcroForm").Key("Fields"), r.Page(1).V.Key("Annots")
	if fields.Len() != 1 || fields.Index(0).GetPtr().GetID() != 4 || annots.Len() != 1 || annots.Index(0).GetPtr().GetID() != 5 {
		t.Errorf("/Fields %s and /Annots %s, want the group and the signature field's widget", fields.String(), annots.String())
	}
	c := r.Page(1).V.Key("Contents")
	if got := streamOf(t, c.Index(c.Len()-1)); strings.Count(got, " Do Q\n") != 2 {
		t.Errorf("last content stream %q, want both text fields drawn", got)
	}
	signed, err := sign.SignBytes(context.Background(), out, sign.Options{
		Field: "Group.Approver", Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.VerifyOurs(t, signed, 1)
}

// TestFlattenFixture flattens a form made by a word processor. As it is,
// it leaves its appearances to the viewer; with that taken back, the
// appearances it has are what a viewer shows.
func TestFlattenFixture(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.Read(t, "testfile_form.pdf")
	if _, err := stamp.FlattenBytes(in, stamp.FlattenOptions{}); !errors.Is(err, stamp.ErrAppearances) {
		t.Fatalf("a form with /NeedAppearances true: err = %v, want ErrAppearances", err)
	}

	u, err := incr.Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	form := u.Reader().Trailer().Key("Root").Key("AcroForm")
	body, err := incr.AppendDictEntries([]byte("<<"), form, form.GetPtr(), "NeedAppearances")
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Set(form.GetPtr(), append(body, ">>"...)); err != nil {
		t.Fatal(err)
	}
	upd := bytes.NewBuffer(bytes.Clone(in))
	if _, err := u.WriteTo(upd); err != nil {
		t.Fatal(err)
	}
	in = upd.Bytes()
	was, err := inspect.Read(bytes.NewReader(in), int64(len(in)), inspect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	before := open(t, in).Page(1).V
	widgets, others, shown := 0, 0, 0
	for i := range before.Key("Annots").Len() {
		a := before.Key("Annots").Index(i)
		if a.Key("Subtype").Name() != "Widget" {
			others++
			continue
		}
		widgets++
		// Its empty text fields have appearances with an empty /BBox,
		// which show nothing.
		ap := a.Key("AP").Key("N")
		if ap.Kind() == pdf.Dict {
			ap = ap.Key(a.Key("AS").Name())
		}
		if box := ap.Key("BBox"); box.Index(2).Float64() > box.Index(0).Float64() && box.Index(3).Float64() > box.Index(1).Float64() {
			shown++
		}
	}
	if was.Fields != 17 || widgets != 17 || others != 2 || shown != 4 {
		t.Fatalf("the fixture has %d fields, %d widgets of which %d show something, and %d other annotations", was.Fields, widgets, shown, others)
	}

	out, err := stamp.FlattenBytes(in, stamp.FlattenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out, in) {
		t.Fatal("earlier bytes rewritten")
	}
	keep(t, "flatten-fixture", out)
	doc, err := inspect.Read(bytes.NewReader(out), int64(len(out)), inspect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Fields != 0 || !slices.Equal(doc.Pages, was.Pages) {
		t.Errorf("%d fields on pages %+v, want none on %+v", doc.Fields, doc.Pages, was.Pages)
	}
	r := open(t, out)
	page := r.Page(1).V
	if !r.Trailer().Key("Root").Key("AcroForm").IsNull() {
		t.Error("the catalog still has a form")
	}
	annots := page.Key("Annots")
	if annots.Len() != others || annots.Index(0).Key("Subtype").Name() != "Caret" || annots.Index(1).Key("Subtype").Name() != "Popup" {
		t.Errorf("/Annots %s, want the caret and its popup", annots.String())
	}
	c := page.Key("Contents")
	last := streamOf(t, c.Index(c.Len()-1))
	if n := strings.Count(last, " Do Q\n"); n != shown {
		t.Errorf("%d appearances drawn, want %d:\n%s", n, shown, last)
	}
	// The appearances are as large as their widgets: placed, not scaled.
	if !strings.Contains(last, "q 1 0 0 1 165.7 315.9 cm /PdfunF181 Do Q\n") {
		t.Errorf("the combo box is not drawn where it was:\n%s", last)
	}
	for _, k := range before.Key("Resources").Keys() {
		for _, name := range before.Key("Resources").Key(k).Keys() {
			if page.Key("Resources").Key(k).Key(name).IsNull() {
				t.Errorf("resource /%s /%s lost", k, name)
			}
		}
	}

	stamped, err := stamp.ApplyBytes(out, marks(t, 1), stamp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !passes(t, p, signtest.Sign(t, p, stamped, true, 0)) {
		t.Error("signature of the flattened and stamped file does not validate")
	}
}

func TestFlattenRefuses(t *testing.T) {
	p := pdftest.NewPKI(t)
	// one is a document whose form has the field of object 4, its widget;
	// more are the objects from 5 on.
	one := func(form, pages, widget string, more ...string) []byte {
		return pdftest.Build("1.7", "", append([]string{
			"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [4 0 R] " + form + ">>>>",
			"<</Type /Pages /Count 1 " + pages + ">>",
			"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [4 0 R]>>",
			"<</Type /Annot /Subtype /Widget /Rect [20 150 180 170] " + widget + ">>",
		}, more...)...)
	}
	const (
		kids = "/Kids [3 0 R]"
		text = "/FT /Tx /T (Name) /V (Hello) /AP <</N 5 0 R>>"
		box  = "/BBox [0 0 100 20]"
	)
	appearance := formObject(box, "0 0 100 20 re S")
	signed := signtest.Sign(t, p, filled("", "", filledResources+" /Annots "+filledAnnots, "null"), false, 0)
	for _, tc := range []struct {
		name string
		in   []byte
		opts stamp.FlattenOptions
		want error
	}{
		{name: "flattens", in: one("", kids, text, appearance)},
		{name: "signed", in: signed, want: stamp.ErrSigned},
		{name: "signed, keeping signature fields", in: signed, opts: stamp.FlattenOptions{KeepSignatureFields: true}, want: stamp.ErrSigned},
		// A signature the form's field tree has lost is still on its page.
		{name: "signed widget outside the form", want: stamp.ErrSigned, in: pdftest.Build("1.7", "",
			"<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>",
			"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [4 0 R]>>",
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Lost) /Rect [0 0 0 0] /V <</Type /Sig>>>>")},
		{name: "appearances left to the viewer", in: one("/NeedAppearances true", kids, text, appearance), want: stamp.ErrAppearances},
		{name: "XFA", in: one("/XFA 6 0 R", kids, text, appearance, streamObject("")), want: stamp.ErrAppearances},
		{name: "value without appearance", in: one("", kids, "/FT /Tx /T (Name) /V (Hello)"), want: stamp.ErrAppearances},
		{name: "inherited value without appearance", in: one("", kids, "/Parent 5 0 R", "<</FT /Ch /T (Country) /V (Norway) /Kids [4 0 R]>>"), want: stamp.ErrAppearances},
		{name: "check box on without that appearance", in: one("", kids, "/FT /Btn /T (Agree) /V /Yes /AS /Yes /AP <</N <</Off 5 0 R>>>>", appearance), want: stamp.ErrAppearances},
		{name: "check box on without a state", in: one("", kids, "/FT /Btn /T (Agree) /V /Yes /AP <</N <</Yes 5 0 R>>>>", appearance), want: stamp.ErrAppearances},
		{name: "appearance without a box", in: one("", kids, text, formObject("", "0 0 100 20 re S")), want: stamp.ErrAppearances},
		{name: "appearance with a bad matrix", in: one("", kids, text, formObject(box+" /Matrix [1 0 0 1]", "")), want: stamp.ErrAppearances},
		{name: "appearance that is an image", in: one("", kids, text, "<</Type /XObject /Subtype /Image /BBox [0 0 1 1] /Length 0>>\nstream\n\nendstream"), want: stamp.ErrAppearances},
		// Nothing to show: no value, an empty one, or a button that is off.
		{name: "no value, no appearance", in: one("", kids, "/FT /Tx /T (Name)")},
		{name: "empty value, no appearance", in: one("", kids, "/FT /Tx /T (Name) /V ()")},
		{name: "check box off, no appearance", in: one("", kids, "/FT /Btn /T (Agree) /V /Off")},
		{name: "empty signature field, no appearance", in: one("", kids, "/FT /Sig /T (Approver)")},
		{name: "appearance without area", in: one("", kids, text, formObject("/BBox [0 0 0 20]", ""))},
		{name: "no form", in: pdftest.Build("1.7", "", pdftest.Minimal...), want: stamp.ErrNoFields},
		{name: "no form in a fixture", in: pdftest.Read(t, "testfile20.pdf"), want: stamp.ErrNoFields},
		{name: "empty form", want: stamp.ErrNoFields, in: pdftest.Build("1.7", "",
			"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [] /NeedAppearances true>>>>", pdftest.Minimal[1], pdftest.Minimal[2])},
		{name: "only a signature field to keep", in: one("", kids, "/FT /Sig /T (Approver)"), opts: stamp.FlattenOptions{KeepSignatureFields: true}, want: stamp.ErrNoFields},
		{name: "encrypted", in: pdftest.Read(t, "encrypted/aes256_r6.pdf"), want: stamp.ErrEncrypted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := stamp.FlattenBytes(tc.in, tc.opts)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err != nil {
				return
			}
			r := open(t, out)
			if !r.Trailer().Key("Root").Key("AcroForm").IsNull() || !r.Page(1).V.Key("Annots").IsNull() {
				t.Errorf("catalog %s and page %s, want neither form nor annotations", r.Trailer().Key("Root").String(), r.Page(1).V.String())
			}
		})
	}

	// A page tree that loops is refused, however the loop is written: it
	// ends at a bound, not when memory does.
	for name, pages := range map[string]string{
		"a kid that is its parent":           "/Kids [2 0 R 3 0 R]",
		"two kids that are their parent":     "/Kids [3 0 R 2 0 R 2 0 R]",
		"a kid that is its parent, by array": "/Kids 6 0 R",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := stamp.FlattenBytes(one("", pages, text, appearance, "[2 0 R 3 0 R]"), stamp.FlattenOptions{})
			if err == nil || errors.Is(err, stamp.ErrNoFields) {
				t.Errorf("err = %v, want the page tree refused", err)
			}
		})
	}
}
