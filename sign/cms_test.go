package sign

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// TestSignedAttributesDER checks that the signed attributes are a DER SET
// OF, their elements in the order of their encodings, as EN 319 142-1
// requires of the whole SignedData.
func TestSignedAttributesDER(t *testing.T) {
	p := pdftest.NewPKI(t)
	s := &signer{cert: p.Leaf}
	d := sha256.Sum256([]byte("content"))
	attrs, err := s.signedAttributes(d[:])
	if err != nil {
		t.Fatal(err)
	}
	in := cryptobyte.String(attrs)
	var set cryptobyte.String
	if !in.ReadASN1(&set, cbasn1.SET) || !in.Empty() {
		t.Fatal("not a SET")
	}
	var prev []byte
	n := 0
	for !set.Empty() {
		var elem cryptobyte.String
		if !set.ReadASN1Element(&elem, cbasn1.SEQUENCE) {
			t.Fatal("attribute is not a SEQUENCE")
		}
		if prev != nil && bytes.Compare(prev, elem) > 0 {
			t.Error("attributes not in DER order")
		}
		prev = elem
		n++
	}
	if n != 3 {
		t.Errorf("%d signed attributes, want 3", n)
	}
}
