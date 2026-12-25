package stamp_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/sign"
	"github.com/ChristopherDavenport/pdfun/stamp"
)

// onePage returns a document with the given page, and objects after it.
func onePage(page string, more ...string) []byte {
	return pdftest.Build("1.7", "", append([]string{
		"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [5 0 R]>>>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", page,
	}, more...)...)
}

func content(data string) string {
	return fmt.Sprintf("<</Length %d>>\nstream\n%s\nendstream", len(data), data)
}

var tick = []stamp.Mark{{Page: 1, Rect: [4]float64{10, 10, 30, 30}, Shape: stamp.Tick}}

// TestLinkToOwnPage checks pages with a link, written in the page itself,
// to a place on the same page, as some writers make them: the page refers
// to itself, and is stamped, flattened and signed all the same.
func TestLinkToOwnPage(t *testing.T) {
	const link = "<</Subtype /Link /Rect [0 0 9 9] /Dest [3 0 R /XYZ 0 700 null]>>"
	in := onePage("<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Annots ["+link+" 5 0 R]>>",
		content("0 0 m 9 9 l S"),
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (x) /Rect [20 150 180 170] /P 3 0 R /AP <</N 6 0 R>>>>",
		"<</Type /XObject /Subtype /Form /BBox [0 0 160 20] /Length 0>>\nstream\n\nendstream")
	check := func(step string, out []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		dest := open(t, out).Page(1).V.Key("Annots").Index(0).Key("Dest")
		if got := dest.String(); got != "[3 0 R /XYZ 0 700 null]" {
			t.Errorf("%s: the link's destination is %s", step, got)
		}
	}
	out, err := stamp.ApplyBytes(in, tick, stamp.Options{})
	check("stamp", out, err)
	out, err = stamp.ApplyBytes(in, tick, stamp.Options{Annotations: true})
	check("annotate", out, err)
	out, err = stamp.FlattenBytes(in, stamp.FlattenOptions{})
	check("flatten", out, err)
	p := pdftest.NewPKI(t)
	out, err = sign.SignBytes(context.Background(), in, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}})
	check("sign", out, err)
	p.VerifyOurs(t, out, 1)
}

// TestDamaged checks that what cannot be read of a page is an error, and
// never taken for something the page does not have and written away.
func TestDamaged(t *testing.T) {
	page := "<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources 7 0 R /Annots [5 0 R]>>"
	objs := []string{
		content("0 0 m 9 9 l S"),
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (x) /Rect [20 150 180 170] /P 3 0 R /AP <</N 6 0 R>>>>",
		"<</Type /XObject /Subtype /Form /BBox [0 0 160 20] /Length 0>>\nstream\n\nendstream",
		"<</XObject 8 0 R>>",
		"<<>>",
	}
	whole := onePage(page, objs...)
	if _, err := stamp.ApplyBytes(whole, tick, stamp.Options{}); err != nil {
		t.Fatalf("undamaged: %v", err)
	}
	// An object whose number is not the one the cross-reference table
	// has for its place cannot be read.
	for _, n := range []int{4, 7, 8} {
		in := bytes.Replace(whole, fmt.Appendf(nil, "\n%d 0 obj\n", n), []byte("\n9 9 obj\n"), 1)
		if bytes.Equal(in, whole) {
			t.Fatalf("object %d not found", n)
		}
		if out, err := stamp.ApplyBytes(in, tick, stamp.Options{}); err == nil {
			t.Errorf("object %d unreadable: stamped, the page now %s", n, open(t, out).Page(1).V.String())
		}
		if _, err := stamp.FlattenBytes(in, stamp.FlattenOptions{}); err == nil {
			t.Errorf("object %d unreadable: flattened", n)
		}
	}

	// A page written inside its parent has no object to replace.
	in := pdftest.Build("1.7", "", "<</Type /Catalog /Pages 2 0 R>>",
		"<</Type /Pages /Count 1 /Kids [<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200]>>]>>")
	for _, annotations := range []bool{false, true} {
		if _, err := stamp.ApplyBytes(in, tick, stamp.Options{Annotations: annotations}); err == nil || !strings.Contains(err.Error(), "indirect") {
			t.Errorf("direct page, annotations %v: err = %v", annotations, err)
		}
	}
	p := pdftest.NewPKI(t)
	if _, err := sign.SignBytes(context.Background(), in, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf}); err == nil {
		t.Error("direct page: signed")
	}

	// A widget placed absurdly far off is refused, not written out.
	far := strings.Repeat("9", 300)
	in = onePage("<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [5 0 R]>>",
		"<</Length 0>>\nstream\n\nendstream",
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (x) /Rect [-"+far+".0 0 "+far+".0 20] /P 3 0 R /AP <</N 6 0 R>>>>",
		"<</Type /XObject /Subtype /Form /BBox [0 0 1 1] /Length 0>>\nstream\n\nendstream")
	if _, err := stamp.FlattenBytes(in, stamp.FlattenOptions{}); err == nil {
		t.Error("a widget 1e300 wide flattened")
	}
}
