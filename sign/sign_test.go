package sign_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/sigfield"
	"github.com/ChristopherDavenport/pdfun/internal/signtest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/ChristopherDavenport/pdfun/ltv"
	"github.com/ChristopherDavenport/pdfun/sign"
	"github.com/ChristopherDavenport/pdfun/verify"
	"github.com/digitorus/pdf"
)

func lta(t *testing.T, p *pdftest.PKI, in []byte) []byte {
	t.Helper()
	out, rep, err := ltv.Augment(context.Background(), in, ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LTA, TSAURL: p.TSA2URL, AllowIncomplete: true,
	})
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, rep)
	}
	return out
}

// ourSignature returns the verify result of the signature the leaf made.
func ourSignature(t *testing.T, p *pdftest.PKI, b []byte, at time.Time) verify.Signature {
	t.Helper()
	r, err := verify.Verify(bytes.NewReader(b), int64(len(b)), verify.Options{Roots: p.RootPool, Now: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Signatures {
		if s.Signer != nil && s.Signer.Equal(p.Leaf) {
			return s
		}
	}
	t.Fatalf("our signature not found among %d", len(r.Signatures))
	return verify.Signature{}
}

func TestFixtures(t *testing.T) {
	p := pdftest.NewPKI(t)
	inputs := map[string][]byte{"hybrid": pdftest.BuildHybrid(), "mixed": pdftest.BuildMixed()}
	for _, fx := range pdftest.Fixtures {
		inputs[filepath.Base(fx.File)] = pdftest.Read(t, fx.File)
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			bt := signtest.Sign(t, p, in, true, 0)
			if !bytes.HasPrefix(bt, in) {
				t.Fatal("earlier bytes rewritten")
			}
			// pdfsign agrees, where it can read the file: digitorus/pdf cannot
			// open mixed chains at all.
			if _, err := pdf.NewReader(bytes.NewReader(in), int64(len(in))); err == nil {
				p.VerifyOurs(t, bt, 1)
			}
			if s := ourSignature(t, p, bt, time.Now()); s.Level != verify.BT {
				t.Errorf("level %q, want B-T", s.Level)
			}
			out := lta(t, p, bt)
			s := ourSignature(t, p, out, time.Now().Add(2*365*24*time.Hour))
			if s.Level != verify.BLTA || s.Indication != verify.TotalPassed {
				t.Errorf("after LTA, two years on: %s %s/%s %v", s.Level, s.Indication, s.SubIndication, s.Problems)
			}
			// Nothing the file referred to is lost.
			before, _, err := xref.Open(bytes.NewReader(in), int64(len(in)))
			if err != nil {
				t.Fatal(err)
			}
			after, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
			if err != nil {
				t.Fatal(err)
			}
			b, a := before.Trailer().Key("Root"), after.Trailer().Key("Root")
			for _, k := range b.Keys() {
				if k == "AcroForm" || k == "Extensions" || k == "Version" || k == "DSS" {
					continue
				}
				if a.Key(k).String() != b.Key(k).String() {
					t.Errorf("catalog /%s changed: %s -> %s", k, b.Key(k).String(), a.Key(k).String())
				}
				if v := a.Key(k); v.Kind() == pdf.Null {
					t.Errorf("catalog /%s lost", k)
				}
			}
		})
	}
}

func TestBB(t *testing.T) {
	p := pdftest.NewPKI(t)
	bb := signtest.Sign(t, p, pdftest.Read(t, "testfile20.pdf"), false, 0)
	if s := ourSignature(t, p, bb, time.Now()); s.Level != verify.BB {
		t.Errorf("level %q, want B-B", s.Level)
	}
}

// TestCMS checks the CAdES attributes PAdES requires and forbids.
func TestCMS(t *testing.T) {
	p := pdftest.NewPKI(t)
	b := signtest.Sign(t, p, pdftest.Read(t, "testfile20.pdf"), true, 0)
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := pdfsig.Signatures(r, int64(len(b)))
	if err != nil || len(sigs) != 1 {
		t.Fatalf("%d signatures, %v", len(sigs), err)
	}
	c, err := pdfsig.ParseCMS(sigs[0].Contents)
	if err != nil {
		t.Fatal(err)
	}
	for _, oid := range [](struct {
		name string
		want bool
		has  bool
	}){
		{"content-type", true, c.HasSigned(pdfsig.OIDContentType)},
		{"message-digest", true, c.HasSigned(pdfsig.OIDMessageDigest)},
		{"signing-certificate-v2", true, c.HasSigned(pdfsig.OIDSigningCertV2)},
		{"signing-time", false, c.HasSigned(pdfsig.OIDSigningTime)},
		{"signature timestamp", true, c.Token != nil},
	} {
		if oid.has != oid.want {
			t.Errorf("%s present = %v, want %v", oid.name, oid.has, oid.want)
		}
	}
	if sigs[0].SubFilter != "ETSI.CAdES.detached" {
		t.Errorf("signature dictionary: %s", sigs[0].Dict.String())
	}
	m, err := time.Parse("D:20060102150405Z", sigs[0].Dict.Key("M").Text())
	if err != nil || time.Since(m) > time.Minute || time.Until(m) > time.Minute {
		t.Errorf("/M = %q (%v), want the signing time", sigs[0].Dict.Key("M").Text(), err)
	}
	if _, err := pdfsig.ParseToken(c.Token, c.Certs); err != nil {
		t.Errorf("signature timestamp: %v", err)
	}
}

func TestCertification(t *testing.T) {
	p := pdftest.NewPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")

	certified := signtest.Sign(t, p, src, true, sign.NoChanges)
	p.VerifyOurs(t, certified, 1)
	r, _, err := xref.Open(bytes.NewReader(certified), int64(len(certified)))
	if err != nil {
		t.Fatal(err)
	}
	if got := sigfield.DocMDP(r.Trailer().Key("Root")); got != 1 {
		t.Errorf("catalog /Perms /DocMDP permission %d, want 1", got)
	}
	_, err = sign.SignBytes(context.Background(), certified, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf})
	if !errors.Is(err, sign.ErrNoChangesAllowed) {
		t.Errorf("approval after P=1: err = %v, want ErrNoChangesAllowed", err)
	}
	// A DSS and document timestamps are permitted.
	out := lta(t, p, certified)
	if s := ourSignature(t, p, out, time.Now()); s.Indication != verify.TotalPassed || s.Level != verify.BLTA {
		t.Errorf("certified P=1 after LTA: %s %s/%s %v", s.Level, s.Indication, s.SubIndication, s.Problems)
	}

	// P=2 permits a further approval signature.
	formFill := signtest.Sign(t, p, src, true, sign.FormFilling)
	twice := signtest.Sign(t, p, formFill, true, 0)
	p.VerifyOurs(t, twice, 2)

	// A certification signature must come first.
	signed := signtest.Sign(t, p, src, false, 0)
	if _, err := sign.SignBytes(context.Background(), signed, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf, Certify: sign.FormFilling}); err == nil {
		t.Error("certification after an approval signature accepted")
	}
}

func TestRSA(t *testing.T) {
	p := pdftest.NewPKIWith(t, pdftest.RSA2048("leaf"))
	if _, ok := p.LeafKey.(*rsa.PrivateKey); !ok {
		t.Fatal("leaf is not RSA")
	}
	bt := signtest.Sign(t, p, pdftest.Read(t, "testfile14.pdf"), true, 0)
	p.VerifyOurs(t, bt, 1)
	if s := ourSignature(t, p, lta(t, p, bt), time.Now()); s.Indication != verify.TotalPassed {
		t.Errorf("RSA: %s/%s %v", s.Indication, s.SubIndication, s.Problems)
	}
}

func TestRefuses(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.Read(t, "testfile20.pdf")
	if _, err := sign.SignBytes(context.Background(), in, sign.Options{Signer: p.TSAKey, Certificate: p.Leaf}); err == nil {
		t.Error("key of another certificate accepted")
	}
	if _, err := sign.SignBytes(context.Background(), in, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf, Reserve: 100}); err == nil {
		t.Error("CMS larger than the reserve accepted")
	}
	enc := pdftest.Read(t, "encrypted/aes256_r6.pdf")
	if _, err := sign.SignBytes(context.Background(), enc, sign.Options{Signer: p.LeafKey, Certificate: p.Leaf}); err == nil {
		t.Error("encrypted file signed")
	}
}

func TestTextEntries(t *testing.T) {
	p := pdftest.NewPKI(t)
	b, err := sign.SignBytes(context.Background(), pdftest.Read(t, "testfile20.pdf"), sign.Options{
		Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int},
		Reason: "Genehmigt – ok", Location: "Zürich", Name: "Signer",
	})
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sigs, _ := pdfsig.Signatures(r, int64(len(b)))
	d := sigs[0].Dict
	if d.Key("Reason").Text() != "Genehmigt – ok" || d.Key("Location").Text() != "Zürich" || d.Key("Name").Text() != "Signer" {
		t.Errorf("text entries: %s", d.String())
	}
}
