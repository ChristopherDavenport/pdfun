package pdfsig_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/ChristopherDavenport/pdfun/sign"
	"github.com/ChristopherDavenport/pdfun/tsa"
)

// signed signs testfile20.pdf as p's leaf with a signature timestamp and
// returns the file and its last signature.
func signed(t *testing.T, p *pdftest.PKI, pss bool) ([]byte, pdfsig.Signature) {
	t.Helper()
	b, err := sign.SignBytes(context.Background(), pdftest.Read(t, "testfile20.pdf"), sign.Options{
		Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, PSS: pss,
		Timestamp: tsa.New(nil, p.TSAURL),
	})
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := pdfsig.Signatures(r, int64(len(b)))
	if err != nil || len(sigs) == 0 {
		t.Fatalf("signatures: %d, %v", len(sigs), err)
	}
	return b, sigs[len(sigs)-1]
}

func sum(h crypto.Hash, parts ...[]byte) []byte {
	d := h.New()
	for _, p := range parts {
		d.Write(p)
	}
	return d.Sum(nil)
}

// sigDict is the body of a signature dictionary that covers the first 10
// bytes of a file and n bytes from offset 20, with contents as its /Contents
// in hexadecimal.
func sigDict(n int, contents string) string {
	return fmt.Sprintf("<</Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 10 20 %d] /Contents <%s>>>", n, contents)
}

// TestSignaturesFieldTree checks which fields of a form Signatures visits.
// The objects of each file are the catalog, with the form, then the pages,
// two signature dictionaries (4 and 5), and any fields.
func TestSignaturesFieldTree(t *testing.T) {
	type found struct {
		field    string
		contents string
	}
	for _, tc := range []struct {
		name    string
		fields  string   // the /Fields array
		objs    []string // objects from 6 on
		want    []found  // in the order of the bytes covered
		wantErr string
	}{
		{
			// The parser gives both the catalog's pointer, the object they
			// are written in.
			name:   "two direct fields",
			fields: "[<</FT /Sig /T (first) /V 4 0 R>> <</FT /Sig /T (second) /V 5 0 R>>]",
			want:   []found{{"first", "\xaa\x01"}, {"second", "\xbb\x02"}},
		},
		{
			name:   "a direct field after an indirect one",
			fields: "[6 0 R <</FT /Sig /T (second) /V 5 0 R>>]",
			objs:   []string{"<</FT /Sig /T (first) /V 4 0 R>>"},
			want:   []found{{"first", "\xaa\x01"}, {"second", "\xbb\x02"}},
		},
		{
			name:   "direct kids of an indirect field",
			fields: "[6 0 R]",
			objs:   []string{"<</T (form) /FT /Sig /Kids [<</T (first) /V 4 0 R>> <</T (second) /V 5 0 R>>]>>"},
			want:   []found{{"form.first", "\xaa\x01"}, {"form.second", "\xbb\x02"}},
		},
		{
			name:   "direct kids of a direct field",
			fields: "[<</T (form) /Kids [<</FT /Sig /T (first) /V 4 0 R>> <</FT /Sig /T (second) /V 5 0 R>>]>>]",
			want:   []found{{"form.first", "\xaa\x01"}, {"form.second", "\xbb\x02"}},
		},
		{
			name:   "an indirect field referenced twice",
			fields: "[6 0 R 6 0 R 7 0 R]",
			objs: []string{
				"<</FT /Sig /T (first) /V 4 0 R>>",
				"<</FT /Sig /T (second) /V 5 0 R>>",
			},
			want: []found{{"first", "\xaa\x01"}, {"second", "\xbb\x02"}},
		},
		{
			// Without the set of fields seen this would not end before the
			// depth limit.
			name:   "indirect fields that are each other's kids",
			fields: "[6 0 R]",
			objs: []string{
				"<</FT /Sig /T (first) /V 4 0 R /Kids [7 0 R]>>",
				"<</T (second) /V 5 0 R /Kids [6 0 R]>>",
			},
			want: []found{{"first", "\xaa\x01"}, {"first.second", "\xbb\x02"}},
		},
		{
			// A field that is its own kid cannot be told from a direct one
			// in its /Kids, so the depth limit ends the walk.
			name:    "an indirect field that is its own kid",
			fields:  "[6 0 R]",
			objs:    []string{"<</FT /Sig /T (first) /V 4 0 R /Kids [6 0 R]>>"},
			wantErr: "nested too deeply",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := append([]string{
				"<</Type /Catalog /Pages 2 0 R /AcroForm <</SigFlags 3 /Fields " + tc.fields + ">>>>",
				pdftest.Minimal[1],
				pdftest.Minimal[2],
				sigDict(30, "AA01"),
				sigDict(40, "BB02"),
			}, tc.objs...)
			b := pdftest.Build("1.7", "", objs...)
			r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			sigs, err := pdfsig.Signatures(r, int64(len(b)))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%d signatures, %v; want an error with %q", len(sigs), err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []found
			for _, s := range sigs {
				got = append(got, found{s.Field, string(s.Contents)})
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("signatures %q, want %q", got, tc.want)
			}
		})
	}
}

// TestParseCMSSignerBytes checks that ParseCMS gives what the signer's
// signature is verified with: the signature verifies over SignedAttrsDER,
// MessageDigest is the digest of the signed bytes, and the signature
// timestamp's imprint is the hash of SignatureValue.
func TestParseCMSSignerBytes(t *testing.T) {
	rsaPKI := pdftest.NewPKIWith(t, pdftest.RSA2048("leaf"))
	null := []byte{5, 0}
	for _, tc := range []struct {
		name   string
		p      *pdftest.PKI
		pss    bool
		params func([]byte) bool
		verify func(pub crypto.PublicKey, digest, sig []byte) bool
	}{
		{"ECDSA", pdftest.NewPKI(t), false,
			func(b []byte) bool { return b == nil },
			func(pub crypto.PublicKey, digest, sig []byte) bool {
				return ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest, sig)
			}},
		{"RSA PKCS #1 v1.5", rsaPKI, false,
			func(b []byte) bool { return bytes.Equal(b, null) },
			func(pub crypto.PublicKey, digest, sig []byte) bool {
				return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, digest, sig) == nil
			}},
		{"RSASSA-PSS", rsaPKI, true,
			func(b []byte) bool { return len(b) > 2 && b[0] == 0x30 && int(b[1]) == len(b)-2 },
			func(pub crypto.PublicKey, digest, sig []byte) bool {
				return rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, digest, sig,
					&rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}) == nil
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, sig := signed(t, tc.p, tc.pss)
			cms, err := pdfsig.ParseCMS(sig.Contents)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.params(cms.SigParams) {
				t.Errorf("signature algorithm parameters % X", cms.SigParams)
			}
			if len(cms.SignedAttrsDER) == 0 || cms.SignedAttrsDER[0] != 0x31 {
				t.Fatalf("signed attributes do not start with the SET OF tag: % X", cms.SignedAttrsDER)
			}
			if !tc.verify(cms.Signer.PublicKey, sum(crypto.SHA256, cms.SignedAttrsDER), cms.SignatureValue) {
				t.Error("signature does not verify over SignedAttrsDER")
			}
			br := sig.ByteRange
			covered := sum(crypto.SHA256, file[br[0]:br[0]+br[1]], file[br[2]:br[2]+br[3]])
			if !bytes.Equal(cms.MessageDigest, covered) {
				t.Errorf("message digest % X, want % X", cms.MessageDigest, covered)
			}
			tok, err := pdfsig.ParseToken(cms.Token, cms.Certs)
			if err != nil {
				t.Fatal(err)
			}
			if tok.HashAlg != crypto.SHA256 {
				t.Fatalf("token imprint hash %v, want SHA-256", tok.HashAlg)
			}
			if !bytes.Equal(tok.Hash, sum(tok.HashAlg, cms.SignatureValue)) {
				t.Error("token imprint is not the hash of SignatureValue")
			}
		})
	}
}

// TestParseCMSNotDER gives ParseCMS a BER encoding, which pkcs7 reads: it
// parses as before, without the signer's own bytes.
func TestParseCMSNotDER(t *testing.T) {
	_, sig := signed(t, pdftest.NewPKI(t), false)
	var contentInfo asn1.RawValue
	if _, err := asn1.Unmarshal(sig.Contents, &contentInfo); err != nil { // drops the padding
		t.Fatal(err)
	}
	// The same ContentInfo with an indefinite length.
	ber := join(0x30, 0x80, contentInfo.Bytes, 0, 0)

	der, err := pdfsig.ParseCMS(contentInfo.FullBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(der.SignedAttrsDER) == 0 || len(der.SignatureValue) == 0 || len(der.MessageDigest) == 0 {
		t.Fatal("DER: the signer's bytes are missing")
	}
	got, err := pdfsig.ParseCMS(ber)
	if err != nil {
		t.Fatalf("BER: %v", err)
	}
	if !got.Signer.Equal(der.Signer) || !got.Alg.Signature.Equal(der.Alg.Signature) ||
		len(got.SignedAttrs) != len(der.SignedAttrs) || len(got.Token) == 0 {
		t.Errorf("BER: parsed differently: %+v", got)
	}
	if got.SignedAttrsDER != nil || got.MessageDigest != nil || got.SignatureValue != nil || got.SigParams != nil {
		t.Error("BER: the signer's bytes are set")
	}
}

// join concatenates bytes and byte slices.
func join(parts ...any) []byte {
	var out []byte
	for _, p := range parts {
		switch p := p.(type) {
		case int:
			out = append(out, byte(p))
		case []byte:
			out = append(out, p...)
		}
	}
	return out
}
