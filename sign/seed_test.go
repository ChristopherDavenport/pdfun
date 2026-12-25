package sign_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/sigfield"
	"github.com/ChristopherDavenport/pdfun/sign"
	"github.com/ChristopherDavenport/pdfun/tsa"
)

// seeded returns a document whose signature field Approver has the seed
// value dictionary sv.
func seeded(sv string) []byte {
	return pdftest.BuildSigField(strings.Replace(pdftest.SigField[0], "/F 4", "/F 4 /SV <</Type /SV "+sv+">>", 1))
}

func TestSeedValues(t *testing.T) {
	p := pdftest.NewPKI(t)
	der := func(c *x509.Certificate) string { return "<" + hex.EncodeToString(c.Raw) + ">" }
	usage := "" // the leaf's key usage as seed values write it
	for i := range 9 {
		usage += fmt.Sprint(int(p.Leaf.KeyUsage>>i) & 1)
	}
	flipped := strings.Map(func(r rune) rune { return '0' + '1' - r }, usage)
	type change func(*sign.Options)
	for _, tc := range []struct {
		name string
		sv   string
		opts change
		ok   bool
	}{
		{"none", "", nil, true},
		{"format required, ours among them", "/Ff 2 /SubFilter [/adbe.pkcs7.detached /ETSI.CAdES.detached]", nil, true},
		{"format required, another", "/Ff 2 /SubFilter [/adbe.pkcs7.detached]", nil, false},
		{"format preferred, another", "/SubFilter [/adbe.pkcs7.detached]", nil, true},
		{"handler required, another", "/Ff 1 /Filter /Entrust.PPKEF", nil, false},
		{"handler required, ours", "/Ff 1 /Filter /Adobe.PPKLite", nil, true},
		{"version not known", "/Ff 4 /V 9", nil, false},
		{"reason required, given", "/Ff 8 /Reasons [(Approved) (Reviewed)]", func(o *sign.Options) { o.Reason = "Reviewed" }, true},
		{"reason required, another", "/Ff 8 /Reasons [(Approved) (Reviewed)]", func(o *sign.Options) { o.Reason = "Seen" }, false},
		{"reason required, none given", "/Ff 8 /Reasons [(Approved)]", nil, false},
		{"no reason allowed, none given", "/Ff 8 /Reasons [(.)]", nil, true},
		{"no reason allowed, one given", "/Ff 8 /Reasons [(.)]", func(o *sign.Options) { o.Reason = "Approved" }, false},
		{"reason preferred", "/Reasons [(Approved)]", func(o *sign.Options) { o.Reason = "Seen" }, true},
		{"digest required, chosen", "/Ff 64 /DigestMethod [/SHA1 /SHA512]", nil, true},
		{"digest required, the one asked for", "/Ff 64 /DigestMethod [/SHA384]", func(o *sign.Options) { o.Digest = crypto.SHA384 }, true},
		{"digest required, another asked for", "/Ff 64 /DigestMethod [/SHA384]", func(o *sign.Options) { o.Digest = crypto.SHA256 }, false},
		{"digest required, none supported", "/Ff 64 /DigestMethod [/SHA1 /RIPEMD160]", nil, false},
		{"legal attestation required", "/Ff 16 /LegalAttestation [(None)]", nil, false},
		{"revocation information required", "/Ff 32 /AddRevInfo true", nil, false},
		{"certification asked for", "/MDP <</P 2>>", nil, true},
		{"certification asked for, the same given", "/MDP <</P 2>>", func(o *sign.Options) { o.Certify = sign.FormFilling }, true},
		{"certification asked for, another given", "/MDP <</P 2>>", func(o *sign.Options) { o.Certify = sign.NoChanges }, false},
		{"approval asked for, certification given", "/MDP <</P 0>>", func(o *sign.Options) { o.Certify = sign.NoChanges }, false},
		{"timestamp required, given", "/TimeStamp <</URL (http://tsa.example) /Ff 1>>", func(o *sign.Options) { o.Timestamp = tsa.New(nil, p.TSAURL) }, true},
		{"timestamp required, none", "/TimeStamp <</URL (http://tsa.example) /Ff 1>>", nil, false},
		{"timestamp preferred, none", "/TimeStamp <</URL (http://tsa.example)>>", nil, true},
		{"certificate required, ours", "/Cert <</Ff 1 /Subject [" + der(p.TSA) + " " + der(p.Leaf) + "]>>", nil, true},
		{"certificate required, another", "/Cert <</Ff 1 /Subject [" + der(p.TSA) + "]>>", nil, false},
		{"issuer required, ours", "/Cert <</Ff 2 /Issuer [" + der(p.Int) + "]>>", nil, true},
		{"issuer required, the root by way of the chain", "/Cert <</Ff 2 /Issuer [" + der(p.Root) + "]>>", nil, true},
		{"issuer required, another", "/Cert <</Ff 2 /Issuer [" + der(p.TSA) + "]>>", nil, false},
		{"key usage required, ours", "/Cert <</Ff 32 /KeyUsage [(" + flipped + ") (" + usage[:2] + "XXXXXXX)]>>", nil, true},
		{"key usage required, another", "/Cert <</Ff 32 /KeyUsage [(" + flipped + ")]>>", nil, false},
		{"subject name required, ours", "/Cert <</Ff 8 /SubjectDN [<</CN (Someone)>> <</CN (pdfun test signer) /O (pdfun test)>>]>>", nil, true},
		{"subject name required, another", "/Cert <</Ff 8 /SubjectDN [<</CN (pdfun test signer) /O (Other)>>]>>", nil, false},
		{"subject name required, attribute not known", "/Cert <</Ff 8 /SubjectDN [<</Shoe (9)>>]>>", nil, false},
		{"policy required, not had", "/Cert <</Ff 6 /Issuer [" + der(p.Int) + "] /OID [(2.16.840.1.113733.1.7.1.1)]>>", nil, false},
		{"certificate preferred, another", "/Cert <</Subject [" + der(p.TSA) + "]>>", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := sign.Options{Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, Field: "Approver"}
			if tc.opts != nil {
				tc.opts(&opts)
			}
			in := seeded(tc.sv)
			out, err := sign.SignBytes(context.Background(), in, opts)
			if !tc.ok {
				if !errors.Is(err, sign.ErrSeedValue) {
					t.Fatalf("err = %v, want ErrSeedValue", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			p.VerifyOurs(t, out, 1)

			sig := signatures(t, out)[0]
			c, err := pdfsig.ParseCMS(sig.Contents)
			if err != nil {
				t.Fatal(err)
			}
			wantDigest := "2.16.840.1.101.3.4.2.1" // SHA-256
			switch {
			case strings.Contains(tc.sv, "/SHA512"):
				wantDigest = "2.16.840.1.101.3.4.2.3"
			case strings.Contains(tc.sv, "/SHA384"):
				wantDigest = "2.16.840.1.101.3.4.2.2"
			}
			if got := c.Alg.Digest.String(); got != wantDigest {
				t.Errorf("digest algorithm %s, want %s", got, wantDigest)
			}
			wantMDP := 0
			if strings.Contains(tc.sv, "/MDP <</P 2>>") {
				wantMDP = 2
			}
			if got := sigfield.DocMDP(catalog(t, out)); got != wantMDP {
				t.Errorf("certification permission %d, want %d", got, wantMDP)
			}
		})
	}

	// A new field has no seed values, and those of another field do not
	// count.
	in := seeded("/Ff 2 /SubFilter [/adbe.pkcs7.detached]")
	if _, err := sign.SignBytes(context.Background(), in, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf}); err != nil {
		t.Errorf("a new field beside a seeded one: %v", err)
	}

	// In two steps the requirement of a timestamp is kept for the second.
	in = seeded("/TimeStamp <</URL (http://tsa.example) /Ff 1>>")
	pending, err := sign.Prepare(bytes.NewReader(in), int64(len(in)), sign.Options{Certificate: p.Leaf, Field: "Approver"})
	if err != nil {
		t.Fatal(err)
	}
	if !pending.TimestampRequired {
		t.Error("the prepared signature does not require a timestamp")
	}
}
