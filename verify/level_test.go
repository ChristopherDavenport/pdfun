package verify

import (
	"bytes"
	"context"
	"encoding/asn1"
	"net/http"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/dss"
	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/ChristopherDavenport/pdfun/ltv"
	"golang.org/x/crypto/ocsp"
)

// TestBaselineBAttributes checks the CMS rules of B-B: a signing-time
// attribute or a countersignature takes a signature out of the baseline.
func TestBaselineBAttributes(t *testing.T) {
	p := pdftest.NewPKI(t)
	b := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := pdfsig.Signatures(r, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*pdfsig.CMS)
		want   Level
	}{
		"as signed":        {func(*pdfsig.CMS) {}, BT},
		"signing-time":     {func(c *pdfsig.CMS) { c.SignedAttrs = append(c.SignedAttrs, pdfsig.OIDSigningTime) }, NotPAdES},
		"countersignature": {func(c *pdfsig.CMS) { c.CounterSigned = true }, NotPAdES},
		"no signing-cert":  {func(c *pdfsig.CMS) { c.SignedAttrs = without(c.SignedAttrs) }, NotPAdES},
	} {
		cms, err := pdfsig.ParseCMS(sigs[0].Contents)
		if err != nil {
			t.Fatal(err)
		}
		tc.change(cms)
		o := &object{sig: sigs[0], cms: cms, signer: cms.Signer, res: &Signature{}}
		v := &verifier{roots: p.RootPool, size: int64(len(b))}
		if got := v.level(o, []*object{o}); got != tc.want {
			t.Errorf("%s: level %q, want %q", name, got, tc.want)
		}
	}
}

func without(attrs []asn1.ObjectIdentifier) []asn1.ObjectIdentifier {
	var out []asn1.ObjectIdentifier
	for _, a := range attrs {
		if !a.Equal(pdfsig.OIDSigningCertV2) && !a.Equal(pdfsig.OIDSigningCert) {
			out = append(out, a)
		}
	}
	return out
}

// TestLTANeedsSignerCoverage holds back the signer's OCSP response until
// after the document timestamp: the file is B-LT, as the timestamp does
// not cover the signer's revocation data.
func TestLTANeedsSignerCoverage(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	m, _, err := ltv.Collect(context.Background(), bytes.NewReader(bt), int64(len(bt)), &ltv.Options{Client: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	var leafOCSP []byte
	first := m
	first.OCSPs = nil
	for _, b := range m.OCSPs {
		if r, err := ocsp.ParseResponse(b, nil); err == nil && r.SerialNumber.Cmp(p.Leaf.SerialNumber) == 0 {
			leafOCSP = b
			continue
		}
		first.OCSPs = append(first.OCSPs, b)
	}
	add := func(in []byte, m dss.Material) []byte {
		var upd bytes.Buffer
		if _, err := dss.Update(&upd, bytes.NewReader(in), int64(len(in)), m); err != nil {
			t.Fatal(err)
		}
		return append(bytes.Clone(in), upd.Bytes()...)
	}
	out := add(p.DocTimestamp(t, add(bt, first)), dss.Material{OCSPs: [][]byte{leafOCSP}})
	if s := ours(p, run(t, p, out, time.Now()))[0]; s.Level != BLT {
		t.Errorf("level %q, want %q", s.Level, BLT)
	}
}

// TestExpiredSignerWithoutRevocation signs with a certificate that had
// expired: no revocation data can be had for it, so, as in EU DSS, the
// result is a general chain failure.
func TestExpiredSignerWithoutRevocation(t *testing.T) {
	p := pdftest.NewPKI(t)
	b, _, err := ltv.Augment(context.Background(), expiredSigner(t, p, pdftest.Read(t, "testfile20.pdf")), ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LT, AllowIncomplete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := run(t, p, b, time.Now())
	s := r.Signatures[len(r.Signatures)-1]
	if s.Indication != Indeterminate || s.SubIndication != CertificateChainGeneralFailure {
		t.Errorf("%s/%s, want %s/%s", s.Indication, s.SubIndication, Indeterminate, CertificateChainGeneralFailure)
	}
}
