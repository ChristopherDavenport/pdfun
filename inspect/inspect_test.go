package inspect_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/inspect"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/signtest"
	"github.com/ChristopherDavenport/pdfun/sign"
)

// readOK reads b and fails the test on an error.
func readOK(t testing.TB, b []byte) *inspect.Document {
	t.Helper()
	doc, err := inspect.Read(bytes.NewReader(b), int64(len(b)), inspect.Options{})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return doc
}

// threePages is a document with three pages of different sizes: the first
// inherits its box and rotation from the root of the page tree; the second
// is turned 90 degrees, with a crop box, under a nested page tree node; the
// third has /UserUnit 2.
func threePages() []byte {
	return pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>",
		"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 3 /MediaBox [0 0 300 200] /Rotate 90>>",
		"<</Type /Page /Parent 2 0 R>>",
		"<</Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R] /Count 2 /Rotate 0>>",
		"<</Type /Page /Parent 4 0 R /MediaBox [0 0 400 500] /CropBox [50 50 350 450] /Rotate 90>>",
		"<</Type /Page /Parent 4 0 R /MediaBox [0 0 100 150] /UserUnit 2>>",
	)
}

// minimal is the one-page document of pdftest.Minimal with another catalog.
func minimal(catalog string) []string {
	return append([]string{catalog}, pdftest.Minimal[1:]...)
}

func TestPages(t *testing.T) {
	doc := readOK(t, threePages())
	want := []inspect.Page{
		{Number: 1, Width: 200, Height: 300, Rotate: 90},
		{Number: 2, Width: 400, Height: 300, Rotate: 90},
		{Number: 3, Width: 200, Height: 300, Rotate: 0},
	}
	if !slices.Equal(doc.Pages, want) {
		t.Errorf("Pages = %+v, want %+v", doc.Pages, want)
	}
}

func TestVersion(t *testing.T) {
	tests := []struct {
		name, header, catalog, want string
	}{
		{"header only", "1.7", "", "1.7"},
		{"catalog later", "1.4", "2.0", "2.0"},
		{"catalog later in minor", "1.4", "1.7", "1.7"},
		{"catalog earlier", "1.7", "1.3", "1.7"},
		{"catalog not a version", "1.7", "bogus", "1.7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			catalog := "<</Type /Catalog /Pages 2 0 R"
			if tt.catalog != "" {
				catalog += " /Version /" + tt.catalog
			}
			b := pdftest.Build(tt.header, "", minimal(catalog+">>")...)
			if got := readOK(t, b).Version; got != tt.want {
				t.Errorf("Version = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestXFA(t *testing.T) {
	tests := []struct {
		name    string
		catalog string
		want    bool
	}{
		{"no form", "<</Type /Catalog /Pages 2 0 R>>", false},
		{"AcroForm without XFA", "<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields []>>>>", false},
		{"XFA", "<</Type /Catalog /Pages 2 0 R /AcroForm <</XFA (config)>>>>", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := readOK(t, pdftest.Build("1.7", "", minimal(tt.catalog)...)).XFA; got != tt.want {
				t.Errorf("XFA = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFields(t *testing.T) {
	tests := []struct {
		name  string
		field []string
	}{
		{"widget is the field", pdftest.SigField},
		{"widget is a kid", pdftest.SplitSigField},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := readOK(t, pdftest.BuildSigField(tt.field...))
			if doc.Fields != 2 {
				t.Errorf("Fields = %d, want 2", doc.Fields)
			}
			if want := []string{"Approver"}; !slices.Equal(doc.EmptySignatureFields, want) {
				t.Errorf("EmptySignatureFields = %v, want %v", doc.EmptySignatureFields, want)
			}
			if len(doc.Signatures) != 0 {
				t.Errorf("Signatures = %v, want none", doc.Signatures)
			}
		})
	}
}

func TestSignatures(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := threePages()
	tests := []struct {
		name string
		file []byte
		sigs int
		ts   bool // the one signature is a document timestamp
		cert int
	}{
		{"unsigned", in, 0, false, 0},
		{"approval", signtest.Sign(t, p, in, false, 0), 1, false, 0},
		{"certified", signtest.Sign(t, p, in, false, sign.NoChanges), 1, false, 1},
		{"document timestamp", p.DocTimestamp(t, in), 1, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := readOK(t, tt.file)
			if len(doc.Signatures) != tt.sigs {
				t.Fatalf("Signatures = %v, want %d", doc.Signatures, tt.sigs)
			}
			if tt.sigs == 1 && doc.Signatures[0].DocTimestamp != tt.ts {
				t.Errorf("DocTimestamp = %v, want %v", doc.Signatures[0].DocTimestamp, tt.ts)
			}
			if doc.Certified != tt.cert {
				t.Errorf("Certified = %d, want %d", doc.Certified, tt.cert)
			}
			if len(doc.Pages) != 3 {
				t.Errorf("Pages = %d, want 3", len(doc.Pages))
			}
		})
	}
}

// TestSignedFieldNoLongerEmpty signs into the empty field Approver, which
// then has a value and is listed as signed.
func TestSignedFieldNoLongerEmpty(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.BuildSigField(pdftest.SigField...)
	out, err := sign.SignBytes(context.Background(), in, sign.Options{
		Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, Field: "Approver",
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	doc := readOK(t, out)
	if len(doc.EmptySignatureFields) != 0 {
		t.Errorf("EmptySignatureFields = %v, want none", doc.EmptySignatureFields)
	}
	if len(doc.Signatures) != 1 || doc.Signatures[0].Field != "Approver" {
		t.Errorf("Signatures = %v, want one in Approver", doc.Signatures)
	}
	if doc.Fields != 2 {
		t.Errorf("Fields = %d, want 2", doc.Fields)
	}
}

func TestFromTop(t *testing.T) {
	page := inspect.Page{Width: 300, Height: 200}
	tests := []struct {
		name                string
		x, y, width, height float64
		want                [4]float64
	}{
		{"box at top left", 10, 20, 40, 10, [4]float64{10, 170, 50, 180}},
		{"whole page", 0, 0, 300, 200, [4]float64{0, 0, 300, 200}},
		{"bottom right corner", 250, 150, 50, 50, [4]float64{250, 0, 300, 50}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := page.FromTop(tt.x, tt.y, tt.width, tt.height); got != tt.want {
				t.Errorf("FromTop = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMaxPages(t *testing.T) {
	in := threePages()
	_, err := inspect.Read(bytes.NewReader(in), int64(len(in)), inspect.Options{MaxPages: 2})
	if !errors.Is(err, inspect.ErrTooManyPages) {
		t.Errorf("MaxPages 2: err = %v, want ErrTooManyPages", err)
	}
	if _, err := inspect.Read(bytes.NewReader(in), int64(len(in)), inspect.Options{MaxPages: 3}); err != nil {
		t.Errorf("MaxPages 3: %v", err)
	}
}

func TestEncrypted(t *testing.T) {
	b := pdftest.Read(t, "encrypted/aes256_r6.pdf")
	_, err := inspect.Read(bytes.NewReader(b), int64(len(b)), inspect.Options{})
	if !errors.Is(err, inspect.ErrEncrypted) {
		t.Errorf("err = %v, want ErrEncrypted", err)
	}
}

func TestFixtures(t *testing.T) {
	for _, fx := range pdftest.Fixtures {
		t.Run(fx.File, func(t *testing.T) {
			checkUsable(t, readOK(t, pdftest.Read(t, fx.File)))
		})
	}
	for name, b := range map[string][]byte{"hybrid": pdftest.BuildHybrid(), "mixed": pdftest.BuildMixed()} {
		t.Run(name, func(t *testing.T) {
			checkUsable(t, readOK(t, b))
		})
	}
}

// checkUsable fails unless some page of doc has a positive size.
func checkUsable(t *testing.T, doc *inspect.Document) {
	t.Helper()
	for _, p := range doc.Pages {
		if p.Width > 0 && p.Height > 0 {
			return
		}
	}
	t.Errorf("no page with a positive size in %+v", doc.Pages)
}

func TestNotPDF(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", []byte{}},
		{"text", []byte("hello, this is not a PDF file at all")},
		{"header only", []byte("%PDF-1.7\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := inspect.Read(bytes.NewReader(tt.in), int64(len(tt.in)), inspect.Options{})
			if err == nil {
				t.Fatal("no error")
			}
			if tt.name == "empty" || tt.name == "text" {
				if !strings.Contains(err.Error(), "not a PDF") {
					t.Errorf("err = %v, want a not-a-PDF error", err)
				}
			}
		})
	}
}

func TestPageGeometryError(t *testing.T) {
	b := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>",
		"<</Type /Pages /Kids [3 0 R] /Count 1>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 0 0]>>",
	)
	_, err := inspect.Read(bytes.NewReader(b), int64(len(b)), inspect.Options{})
	if err == nil || !strings.Contains(err.Error(), "page 1") {
		t.Errorf("err = %v, want one naming page 1", err)
	}
}

// TestBadPageTrees covers page trees that must not hang or pass as pages.
func TestBadPageTrees(t *testing.T) {
	page := "<</Type /Page /Parent 2 0 R>>"
	catalog := "<</Type /Catalog /Pages 2 0 R>>"
	tests := []struct {
		name string
		objs []string
	}{
		{"no pages", []string{catalog, "<</Type /Pages /Kids [] /Count 0>>"}},
		{"self loop", []string{catalog, "<</Type /Pages /Kids [2 0 R] /Count 1>>"}},
		{"self loop with two kids", []string{catalog, "<</Type /Pages /Kids [2 0 R 2 0 R] /Count 2>>"}},
		{"loop through parent", []string{
			catalog,
			"<</Type /Pages /Kids [3 0 R] /Count 1>>",
			"<</Type /Pages /Parent 2 0 R /Kids [2 0 R 4 0 R] /Count 2>>",
			page,
		}},
		{"page listed twice", []string{
			catalog,
			"<</Type /Pages /Kids [3 0 R 3 0 R] /Count 2>>",
			page,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := pdftest.Build("1.7", "", tt.objs...)
			done := make(chan error, 1)
			go func() {
				_, err := inspect.Read(bytes.NewReader(b), int64(len(b)), inspect.Options{})
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Error("no error")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Read did not return")
			}
		})
	}
}
