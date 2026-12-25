package pdftest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign"
	"github.com/digitorus/pdfsign/verify"
)

// Fixture is one of pdfsign's test files.
type Fixture struct {
	File string // relative to pdfsign's testfiles directory
	Xref string // what its cross-reference sections are, for test names
}

// Fixtures are the unencrypted test files of pdfsign v1.0.0. They cover
// classic tables and cross-reference streams, single and multiple sections,
// PDF 1.2 to 2.0, forms, and files with expired signatures of their own.
var Fixtures = []Fixture{
	{"testfile12.pdf", "table, PDF 1.2"},
	{"testfile14.pdf", "table"},
	{"testfile16.pdf", "table, two sections"},
	{"testfile17.pdf", "stream"},
	{"testfile20.pdf", "table, PDF 2.0"},
	{"testfile_form.pdf", "table, AcroForm"},
	{"testfile_multi.pdf", "stream"},
	{"compatibility/testfile30.pdf", "stream, two sections, signed"},
}

// TestfilesDir returns pdfsign's testfiles directory in the module cache,
// for the version go.mod requires. It skips the test when it cannot.
func TestfilesDir(t testing.TB) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/digitorus/pdfsign").Output()
	if err != nil {
		t.Skipf("cannot locate the pdfsign module: %v", err)
	}
	return filepath.Join(strings.TrimSpace(string(out)), "testfiles")
}

// Read reads one of pdfsign's test files.
func Read(t testing.TB, file string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(TestfilesDir(t), file))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Write runs a pdfsign builder on in and returns the whole new file.
func Write(t testing.TB, in []byte, build func(*pdfsign.Document)) []byte {
	t.Helper()
	doc, err := pdfsign.Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatalf("pdfsign open: %v", err)
	}
	build(doc)
	var out bytes.Buffer
	if _, err := doc.Write(&out); err != nil {
		t.Fatalf("pdfsign write: %v", err)
	}
	return out.Bytes()
}

// SignBT signs in as PAdES B-T with the leaf certificate, embedding the
// intermediate.
func (p *PKI) SignBT(t testing.TB, in []byte) []byte {
	t.Helper()
	return Write(t, in, func(d *pdfsign.Document) {
		d.Sign(p.LeafKey, p.Leaf, p.Int).Format(pdfsign.PAdES_B_T).Timestamp(p.TSAURL)
	})
}

// SignBTLeafOnly signs as SignBT but embeds only the leaf, so its issuer
// must be found through AIA.
func (p *PKI) SignBTLeafOnly(t testing.TB, in []byte) []byte {
	t.Helper()
	return Write(t, in, func(d *pdfsign.Document) {
		d.Sign(p.LeafKey, p.Leaf).Format(pdfsign.PAdES_B_T).Timestamp(p.TSAURL)
	})
}

// SignBB signs in as PAdES B-B, with no timestamp.
func (p *PKI) SignBB(t testing.TB, in []byte) []byte {
	t.Helper()
	return Write(t, in, func(d *pdfsign.Document) {
		d.Sign(p.LeafKey, p.Leaf, p.Int).Format(pdfsign.PAdES_B_B)
	})
}

// CertifyBT signs in as a PAdES B-T certification signature with DocMDP
// permission perm.
func (p *PKI) CertifyBT(t testing.TB, in []byte, perm pdfsign.Permission) []byte {
	t.Helper()
	return Write(t, in, func(d *pdfsign.Document) {
		d.Sign(p.LeafKey, p.Leaf, p.Int).Format(pdfsign.PAdES_B_T).Timestamp(p.TSAURL).
			Type(pdfsign.CertificationSignature).Permission(perm)
	})
}

// DocTimestamp adds a document timestamp from the archive TSA.
func (p *PKI) DocTimestamp(t testing.TB, in []byte) []byte {
	t.Helper()
	return Write(t, in, func(d *pdfsign.Document) { d.Timestamp(p.TSA2URL) })
}

// VerifyOurs checks with pdfsign that the file holds want signatures made by
// this PKI (by the leaf, or document timestamps by a TSA), and that each
// is valid and trusted. Signatures the fixture had already are ignored.
func (p *PKI) VerifyOurs(t testing.TB, b []byte, want int) {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Errorf("pdfsign verify: %v", err)
		return
	}
	signers, _ := verify.VerifySignatures(r, bytes.NewReader(b), int64(len(b)), &verify.VerifyOptions{
		TrustedRoots:                  p.RootPool,
		ValidateTimestampCertificates: true,
		SkipRevocationCheck:           true,
	})
	n := 0
	for i, s := range signers {
		if len(s.Certificates) == 0 {
			continue
		}
		c := s.Certificates[0].Certificate
		if c == nil || !c.Equal(p.Leaf) && !c.Equal(p.TSA) && !c.Equal(p.TSA2) {
			continue
		}
		n++
		if !s.ValidSignature || !s.TrustedIssuer {
			t.Errorf("pdfsign signature %d: valid=%v trusted=%v: %v", i, s.ValidSignature, s.TrustedIssuer, s.ValidationErrors)
		}
	}
	if n != want {
		t.Errorf("pdfsign found %d of our signatures, want %d", n, want)
	}
}

// XrefForms names the form of each cross-reference section a startxref
// points at, oldest first: "table", "stream", or "hybrid" (a table whose
// trailer has /XRefStm).
func XrefForms(b []byte) []string {
	var forms []string
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte("startxref"))
		if j < 0 {
			return forms
		}
		i += j + len("startxref")
		var off int
		if _, err := fmt.Sscan(string(b[i:min(i+24, len(b))]), &off); err != nil || off <= 0 || off >= len(b) {
			forms = append(forms, "?")
			continue
		}
		section := b[off:min(off+4096, len(b))]
		switch {
		case bytes.HasPrefix(section, []byte("xref")):
			end := bytes.Index(section, []byte("startxref"))
			if end > 0 && bytes.Contains(section[:end], []byte("/XRefStm")) {
				forms = append(forms, "hybrid")
			} else {
				forms = append(forms, "table")
			}
		default:
			forms = append(forms, "stream")
		}
	}
}

// Build returns a PDF with a classic cross-reference table holding the
// given object bodies as objects 1, 2, ...; object 1 is the catalog.
// extraTrailer is added to the trailer dictionary.
func Build(version, extraTrailer string, objs ...string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%%PDF-%s\n%%\xe2\xe3\xcf\xd3\n", version)
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	start := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f\r\n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n\r\n", off)
	}
	fmt.Fprintf(&b, "trailer\n<</Size %d /Root 1 0 R%s>>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, extraTrailer, start)
	return b.Bytes()
}

// Minimal is a one-page document for Build, catalog first.
var Minimal = []string{
	"<</Type /Catalog /Pages 2 0 R>>",
	"<</Type /Pages /Kids [3 0 R] /Count 1>>",
	"<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]>>",
}

// SigField is an empty signature field named Approver for BuildSigField,
// which is its own widget; SplitSigField is one with the widget as its kid.
var (
	SigField      = []string{"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [20 20 180 80] /P 3 0 R /F 4>>"}
	SplitSigField = []string{
		"<</FT /Sig /T (Approver) /Kids [5 0 R]>>",
		"<</Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [20 20 180 80] /P 3 0 R /F 4>>",
	}
)

// BuildSigField returns a one-page document whose form has a text field
// named Name (object 9) and a signature field, which is given as the
// bodies of the objects from 4 on, the field first.
func BuildSigField(field ...string) []byte {
	objs := []string{
		"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [4 0 R 9 0 R]>>>>",
		"<</Type /Pages /Kids [3 0 R] /Count 1>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [8 0 R 9 0 R]>>",
	}
	objs = append(objs, field...)
	for len(objs) < 8 {
		objs = append(objs, "null")
	}
	objs = append(objs, "<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [20 150 180 170] /P 3 0 R>>")
	return Build("1.7", "", objs...)
}
