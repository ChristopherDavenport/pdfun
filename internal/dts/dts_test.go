package dts_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/dts"
	"github.com/ChristopherDavenport/pdfun/internal/incr"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/ChristopherDavenport/pdfun/tsa"
	"github.com/digitorus/pdf"
	psverify "github.com/digitorus/pdfsign/verify"
)

func stamp(t *testing.T, p *pdftest.PKI, in []byte) []byte {
	t.Helper()
	tsa := tsa.New(nil, p.TSA2URL)
	var upd bytes.Buffer
	err := dts.Append(&upd, bytes.NewReader(in), int64(len(in)), func(d []byte) ([]byte, error) {
		return tsa(context.Background(), d)
	}, 0)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return append(bytes.Clone(in), upd.Bytes()...)
}

// check reads out with the complete view and verifies every signature
// field with pdfsign. It returns the catalog.
func check(t *testing.T, p *pdftest.PKI, out []byte, wantSigs int) pdf.Value {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	root := r.Trailer().Key("Root")
	form := root.Key("AcroForm")
	if form.Key("SigFlags").Int64()&3 != 3 {
		t.Errorf("/SigFlags = %d", form.Key("SigFlags").Int64())
	}
	fields := form.Key("Fields")
	sigs := 0
	for i := range fields.Len() {
		f := fields.Index(i)
		if f.Key("FT").Name() != "Sig" {
			continue
		}
		sigs++
		s, err := psverify.VerifySignature(f.Key("V"), bytes.NewReader(out), int64(len(out)), &psverify.VerifyOptions{
			TrustedRoots: p.RootPool, SkipRevocationCheck: true,
		})
		if err != nil || !s.ValidSignature {
			t.Errorf("field %q: %v %v", f.Key("T").Text(), err, s.ValidationErrors)
		}
	}
	if sigs != wantSigs {
		t.Errorf("%d signature fields, want %d", sigs, wantSigs)
	}
	if esic := root.Key("Extensions").Key("ESIC"); incr.Version(r, root) < 2.0 && esic.Key("ExtensionLevel").Int64() < 5 {
		t.Errorf("ESIC not declared: %s", root.Key("Extensions").String())
	}
	if incr.Version(r, root) < 1.7 {
		t.Errorf("version %v below the ESIC base version", incr.Version(r, root))
	}
	annots := r.Page(1).V.Key("Annots")
	if annots.Len() == 0 || annots.Index(annots.Len()-1).Key("FT").Name() != "Sig" {
		t.Errorf("widget not in the first page's /Annots: %s", annots.String())
	}
	return root
}

func TestStructures(t *testing.T) {
	p := pdftest.NewPKI(t)
	page := "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]%s>>"
	tests := []struct {
		name string
		objs []string
		keep string // a field that must survive
	}{
		{"no form, no annots", pdftest.Minimal, ""},
		{"indirect form, indirect fields, indirect annots", []string{
			"<</Type /Catalog /Pages 2 0 R /AcroForm 4 0 R>>",
			pdftest.Minimal[1],
			sprintf(page, " /Annots 6 0 R"),
			"<</Fields 5 0 R /DA (/Helv 0 Tf 0 g)>>",
			"[7 0 R]",
			"[7 0 R]",
			"<</Type /Annot /Subtype /Widget /FT /Tx /T (name) /Rect [10 10 50 30] /P 3 0 R>>",
		}, "name"},
		{"direct form in catalog, direct annots", []string{
			"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [4 0 R] /SigFlags 1>>>>",
			pdftest.Minimal[1],
			sprintf(page, " /Annots [4 0 R]"),
			"<</Type /Annot /Subtype /Widget /FT /Tx /T (name) /Rect [10 10 50 30] /P 3 0 R>>",
		}, "name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := pdftest.Build("1.7", "", tt.objs...)
			once := stamp(t, p, in)
			twice := stamp(t, p, once)
			root := check(t, p, twice, 2)
			if tt.keep != "" {
				found := false
				fields := root.Key("AcroForm").Key("Fields")
				for i := range fields.Len() {
					found = found || fields.Index(i).Key("T").Text() == tt.keep
				}
				if !found {
					t.Errorf("field %q lost", tt.keep)
				}
				if root.Key("AcroForm").Key("DA").IsNull() && tt.name[0] == 'i' {
					t.Error("/DA lost from the form")
				}
			}
		})
	}
}

// TestHybridAndMixed stamps files pdfsign would damage, and checks the
// references they hold survive.
func TestHybridAndMixed(t *testing.T) {
	p := pdftest.NewPKI(t)
	for name, tc := range map[string]struct {
		in  []byte
		key string
	}{
		"hybrid": {pdftest.BuildHybrid(), "StructTreeRoot"},
		"mixed":  {pdftest.BuildMixed(), "Marker"},
	} {
		t.Run(name, func(t *testing.T) {
			out := stamp(t, p, stamp(t, p, tc.in))
			root := check(t, p, out, 2)
			if root.Key(tc.key).Kind() != pdf.Dict {
				t.Errorf("/%s lost: %s", tc.key, root.String())
			}
		})
	}
}

func TestTooLarge(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	err := dts.Append(&bytes.Buffer{}, bytes.NewReader(in), int64(len(in)), func([]byte) ([]byte, error) {
		return make([]byte, 200), nil
	}, 100)
	if err == nil {
		t.Error("oversized token accepted")
	}
}

func sprintf(format, s string) string {
	return string(bytes.Replace([]byte(format), []byte("%s"), []byte(s), 1))
}
