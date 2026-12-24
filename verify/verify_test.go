package verify

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/dss"
	"github.com/christopherdavenport/pdfun/internal/dts"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/ltv"
	"github.com/christopherdavenport/pdfun/tsa"
	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign"
	"golang.org/x/crypto/ocsp"
)

const year = 365 * 24 * time.Hour

func augment(t *testing.T, p *pdftest.PKI, in []byte, level ltv.Level, tsaURL string) []byte {
	t.Helper()
	out, report, err := ltv.Augment(context.Background(), in, ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{Timeout: 5 * time.Second}},
		Level:   level,
		TSAURL:  tsaURL,
	})
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	return out
}

func run(t *testing.T, p *pdftest.PKI, b []byte, now time.Time) *Report {
	t.Helper()
	r, err := Verify(bytes.NewReader(b), int64(len(b)), Options{Roots: p.RootPool, Now: now})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return r
}

// ours returns the results for the signatures and timestamps this PKI made.
func ours(p *pdftest.PKI, r *Report) []Signature {
	var out []Signature
	for _, s := range r.Signatures {
		if s.Signer != nil && (s.Signer.Equal(p.Leaf) || s.Signer.Equal(p.TSA) || s.Signer.Equal(p.TSA2)) {
			out = append(out, s)
		}
	}
	return out
}

// verdict is an indication without the signature/timestamp distinction.
type verdict string

const (
	pass  verdict = "pass"
	fail  verdict = "fail"
	indet verdict = "indeterminate"
)

func verdictOf(s Signature) verdict {
	switch s.Indication {
	case TotalPassed, Passed:
		return pass
	case TotalFailed, Failed:
		return fail
	}
	return indet
}

type want struct {
	status   verdict
	level    Level
	provenBy int // relative: -1 now, -2 not proven, k >= 0 the k-th of ours
}

func check(t *testing.T, p *pdftest.PKI, r *Report, wants ...want) {
	t.Helper()
	got := ours(p, r)
	if len(got) != len(wants) {
		t.Fatalf("%d of our signatures, want %d: %+v", len(got), len(wants), r)
	}
	offset := len(r.Signatures) - len(got) // fixtures' own signatures come first
	for i, w := range wants {
		g := got[i]
		pb := w.provenBy
		if pb >= 0 {
			pb += offset
		}
		if verdictOf(g) != w.status || g.Level != w.level || g.ProvenBy != pb {
			t.Errorf("#%d (%s): status %v, level %q, proven by %d; want %v, %q, %d\n  problems: %v",
				i, g.Signer.Subject.CommonName, g.Indication+"/"+Indication(g.SubIndication), g.Level, g.ProvenBy, w.status, w.level, pb, g.Problems)
		}
	}
}

func TestLevels(t *testing.T) {
	p := pdftest.NewPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	now := time.Now()

	bt := p.SignBT(t, src)
	check(t, p, run(t, p, bt, now), want{indet, BT, NotProven})

	lt := augment(t, p, bt, ltv.LT, "")
	check(t, p, run(t, p, lt, now), want{pass, BLT, ProvenNow})

	lta := augment(t, p, bt, ltv.LTA, p.TSA2URL)
	check(t, p, run(t, p, lta, now), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})

	bb := p.SignBB(t, src)
	check(t, p, run(t, p, bb, now), want{indet, BB, NotProven})
	check(t, p, run(t, p, augment(t, p, bb, ltv.LT, ""), now), want{pass, BB, ProvenNow})
	// One document timestamp gives B-T and, covering the DSS before it, as
	// EU DSS reads EN 319 142-1, B-LTA.
	check(t, p, run(t, p, augment(t, p, bb, ltv.LTA, p.TSA2URL), now), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})
}

// TestLongTerm validates after the signer's and the signature TSA's
// certificates have expired.
func TestLongTerm(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt := augment(t, p, bt, ltv.LT, "")
	lta := augment(t, p, bt, ltv.LTA, p.TSA2URL)
	later := time.Now().Add(2 * year) // past LeafLife and TSALife, within TSA2Life

	r := run(t, p, lt, later)
	check(t, p, r, want{indet, BLT, NotProven})
	if s := ours(p, r)[0]; s.SubIndication != OutOfBoundsNoPOE {
		t.Errorf("subindication %s, want %s", s.SubIndication, OutOfBoundsNoPOE)
	}
	if !strings.Contains(strings.Join(ours(p, r)[0].Problems, " "), "expired") {
		t.Errorf("B-LT after expiry: problems %v, want an expiry", ours(p, r)[0].Problems)
	}

	check(t, p, run(t, p, lta, later), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})

	// Once the archive TSA has expired too, nothing proves it.
	check(t, p, run(t, p, lta, time.Now().Add(4*year)), want{indet, BLTA, NotProven}, want{indet, NotPAdES, NotProven})
}

// TestRenewalChain timestamps with the short-lived TSA first, then renews
// with the archive TSA, and validates after the first has expired: the
// renewal proves the first document timestamp, which proves the signature.
func TestRenewalChain(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	first := augment(t, p, bt, ltv.LTA, p.TSAURL)
	renewed := augment(t, p, first, ltv.LTA, p.TSA2URL)
	later := time.Now().Add(2 * year)

	check(t, p, run(t, p, first, later), want{indet, BLTA, NotProven}, want{indet, NotPAdES, NotProven})
	check(t, p, run(t, p, renewed, later),
		want{pass, BLTA, 1}, want{pass, NotPAdES, 2}, want{pass, NotPAdES, ProvenNow})
}

// TestLatestTimestampNeedsItsMaterial adds a document timestamp without the
// DSS for its own chain: it cannot be validated, so it proves nothing.
func TestLatestTimestampNeedsItsMaterial(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt := augment(t, p, bt, ltv.LT, "")
	bare := p.DocTimestamp(t, lt)
	// Structurally B-LTA (EN 319 142-1 asks for no material for the latest
	// timestamp), but the timestamp proves nothing yet.
	check(t, p, run(t, p, bare, time.Now()), want{pass, BLTA, ProvenNow}, want{indet, NotPAdES, NotProven})
	check(t, p, run(t, p, bare, time.Now().Add(2*year)), want{indet, BLTA, NotProven}, want{indet, NotPAdES, NotProven})
}

func TestRevocation(t *testing.T) {
	t.Run("before signing", func(t *testing.T) {
		p := pdftest.NewPKI(t)
		p.Revoke(p.Leaf, time.Now().Add(-time.Minute))
		bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
		lt, _, err := ltv.Augment(context.Background(), bt, ltv.AugmentOptions{
			Options:         ltv.Options{Client: &http.Client{}},
			Level:           ltv.LT,
			AllowIncomplete: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		r := run(t, p, lt, time.Now())
		check(t, p, r, want{indet, BLT, NotProven})
		if s := ours(p, r)[0]; s.SubIndication != RevokedNoPOE {
			t.Errorf("subindication %s, want %s", s.SubIndication, RevokedNoPOE)
		}
		if !strings.Contains(strings.Join(ours(p, r)[0].Problems, " "), "revoked") {
			t.Errorf("problems %v", ours(p, r)[0].Problems)
		}
	})
	t.Run("after signing", func(t *testing.T) {
		p := pdftest.NewPKI(t)
		bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
		// Later by more than the clock may be set back by meanwhile, as WSL's is.
		p.Revoke(p.Leaf, time.Now().Add(time.Minute))
		lt := augment(t, p, bt, ltv.LT, "")
		check(t, p, run(t, p, lt, time.Now()), want{pass, BLT, ProvenNow})
	})
}

func TestDelegatedResponderAndCRL(t *testing.T) {
	for name, setup := range map[string]func(*pdftest.PKI){
		"delegated OCSP":                 func(p *pdftest.PKI) { p.SetDelegated(true) },
		"delegated OCSP without nocheck": func(p *pdftest.PKI) { p.SetPlainResponder(true) },
		"CRL only":                       func(p *pdftest.PKI) { p.SetOCSPDown(true) },
	} {
		t.Run(name, func(t *testing.T) {
			p := pdftest.NewPKI(t)
			setup(p)
			bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
			lta := augment(t, p, bt, ltv.LTA, p.TSA2URL)
			check(t, p, run(t, p, lta, time.Now().Add(2*year)), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})
		})
	}
}

func TestTampered(t *testing.T) {
	p := pdftest.NewPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	lta := augment(t, p, p.SignBT(t, src), ltv.LTA, p.TSA2URL)
	// Change a byte of the original content, which every signature covers.
	i := bytes.Index(lta, []byte("/MediaBox"))
	bad := bytes.Clone(lta)
	bad[i+1] = 'm'
	r := run(t, p, bad, time.Now())
	for _, s := range ours(p, r) {
		if verdictOf(s) != fail || s.SubIndication != HashFailure {
			t.Errorf("%s: %s/%s, want failed with %s", s.Signer.Subject.CommonName, s.Indication, s.SubIndication, HashFailure)
		}
	}
	if len(ours(p, r)) == 0 {
		// The signer is unknown when integrity fails early; check all.
		for _, s := range r.Signatures {
			if verdictOf(s) != fail {
				t.Errorf("%q: %s, want failed", s.Field, s.Indication)
			}
		}
	}
}

func TestUntrustedRoot(t *testing.T) {
	p := pdftest.NewPKI(t)
	lta := augment(t, p, p.SignBT(t, pdftest.Read(t, "testfile20.pdf")), ltv.LTA, p.TSA2URL)
	r, err := Verify(bytes.NewReader(lta), int64(len(lta)), Options{Roots: x509.NewCertPool()})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Signatures {
		if s.Indication != Indeterminate || s.SubIndication != NoCertificateChainFound {
			t.Errorf("%q: %s/%s, want %s/%s", s.Field, s.Indication, s.SubIndication, Indeterminate, NoCertificateChainFound)
		}
	}
}

// TestOffline checks that verification makes no lookups.
func TestOffline(t *testing.T) {
	p := pdftest.NewPKI(t)
	lta := augment(t, p, p.SignBT(t, pdftest.Read(t, "testfile20.pdf")), ltv.LTA, p.TSA2URL)
	before := p.Hits("/ocsp/int") + p.Hits("/crl/int.crl") + p.Hits("/aia/int.cer")
	p.SetOffline(true)
	check(t, p, run(t, p, lta, time.Now()), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})
	if after := p.Hits("/ocsp/int") + p.Hits("/crl/int.crl") + p.Hits("/aia/int.cer"); after != before {
		t.Errorf("%d lookups during verification", after-before)
	}
}

func TestFixtures(t *testing.T) {
	p := pdftest.NewPKI(t)
	for _, fx := range pdftest.Fixtures {
		t.Run(filepath.Base(fx.File), func(t *testing.T) {
			bt := p.SignBT(t, pdftest.Read(t, fx.File))
			out, _, err := ltv.Augment(context.Background(), bt, ltv.AugmentOptions{
				Options:         ltv.Options{Client: &http.Client{}},
				Level:           ltv.LTA,
				TSAURL:          p.TSA2URL,
				AllowIncomplete: true, // testfile30 has a 2009 signature of its own
			})
			if err != nil {
				t.Fatal(err)
			}
			r := run(t, p, out, time.Now().Add(2*year))
			check(t, p, r, want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})
			for _, s := range r.Signatures[:len(r.Signatures)-2] {
				t.Logf("fixture's own signature %q: %s/%s, %q", s.Field, s.Indication, s.SubIndication, s.Level)
			}
			if len(r.Problems) > 0 {
				t.Errorf("document problems: %v", r.Problems)
			}
		})
	}
}

// TestMaterialAfterTimestampIsNotProven puts the document timestamp before
// any DSS: the material added after it exists only from then on, so once
// the signature's TSA has expired the timestamp cannot vouch for it.
func TestMaterialAfterTimestampIsNotProven(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	out := augment(t, p, p.DocTimestamp(t, bt), ltv.LT, "")
	check(t, p, run(t, p, out, time.Now()), want{pass, BLT, ProvenNow}, want{pass, NotPAdES, ProvenNow})
	check(t, p, run(t, p, out, time.Now().Add(2*year)), want{indet, BLT, NotProven}, want{pass, NotPAdES, ProvenNow})
}

// TestHybridAndMixedPipeline runs files pdfsign cannot write to safely
// through the whole pipeline: a document timestamp from the short-lived
// TSA, LTA with the archive TSA, and validation after the first TSA has
// expired. Their references must survive every step.
func TestHybridAndMixedPipeline(t *testing.T) {
	p := pdftest.NewPKI(t)
	for name, tc := range map[string]struct {
		in  []byte
		key string
	}{
		"hybrid": {pdftest.BuildHybrid(), "StructTreeRoot"},
		"mixed":  {pdftest.BuildMixed(), "Marker"},
	} {
		t.Run(name, func(t *testing.T) {
			tsa := tsa.New(nil, p.TSAURL)
			var upd bytes.Buffer
			if err := dts.Append(&upd, bytes.NewReader(tc.in), int64(len(tc.in)), func(d []byte) ([]byte, error) {
				return tsa(context.Background(), d)
			}, 0); err != nil {
				t.Fatal(err)
			}
			first := append(bytes.Clone(tc.in), upd.Bytes()...)
			lta := augment(t, p, first, ltv.LTA, p.TSA2URL)

			r := run(t, p, lta, time.Now().Add(2*year))
			if len(r.Signatures) != 2 {
				t.Fatalf("%d signatures, want 2", len(r.Signatures))
			}
			for i, s := range r.Signatures {
				if !s.Passed() {
					t.Errorf("#%d: %s %v", i, s.Indication, s.Problems)
				}
			}
			if r.Signatures[0].ProvenBy != 1 {
				t.Errorf("first timestamp proven by %d, want 1", r.Signatures[0].ProvenBy)
			}
			rd, _, err := xref.Open(bytes.NewReader(lta), int64(len(lta)))
			if err != nil {
				t.Fatal(err)
			}
			if root := rd.Trailer().Key("Root"); root.Key(tc.key).Kind() != pdf.Dict {
				t.Errorf("/%s lost: %s", tc.key, root.String())
			}
		})
	}
}

// TestNotBaseline signs with pdfsign's legacy profile (adbe.pkcs7.detached,
// with a signing-time attribute): not a PAdES baseline signature.
func TestNotBaseline(t *testing.T) {
	p := pdftest.NewPKI(t)
	b := pdftest.Write(t, pdftest.Read(t, "testfile20.pdf"), func(d *pdfsign.Document) {
		d.Sign(p.LeafKey, p.Leaf, p.Int).Format(pdfsign.DefaultFormat)
	})
	r := run(t, p, b, time.Now())
	if s := ours(p, r)[0]; s.Level != NotPAdES {
		t.Errorf("level %q, want not PAdES", s.Level)
	}
}

// TestRevokedWithoutPOE revokes the signer before signing, without a
// timestamp: nothing proves the signature came before the revocation.
func TestRevokedWithoutPOE(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.Revoke(p.Leaf, time.Now().Add(-time.Minute))
	bb := p.SignBB(t, pdftest.Read(t, "testfile20.pdf"))
	out, _, err := ltv.Augment(context.Background(), bb, ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LT, AllowIncomplete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := ours(p, run(t, p, out, time.Now()))[0]
	if s.Indication != Indeterminate || s.SubIndication != RevokedNoPOE {
		t.Errorf("%s/%s, want %s/%s", s.Indication, s.SubIndication, Indeterminate, RevokedNoPOE)
	}
}

// TestLTNeedsTimestampMaterial leaves the signature timestamp's TSA out of
// the DSS: the signer's material alone is not B-LT.
func TestLTNeedsTimestampMaterial(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	m, _, err := ltv.Collect(context.Background(), bytes.NewReader(bt), int64(len(bt)), &ltv.Options{Client: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	without := m
	without.OCSPs = nil
	for _, b := range m.OCSPs {
		if r, err := ocsp.ParseResponse(b, nil); err == nil && r.SerialNumber.Cmp(p.TSA.SerialNumber) != 0 {
			without.OCSPs = append(without.OCSPs, b)
		}
	}
	for _, tc := range []struct {
		m    dss.Material
		want Level
	}{{without, BT}, {m, BLT}} {
		var upd bytes.Buffer
		if _, err := dss.Update(&upd, bytes.NewReader(bt), int64(len(bt)), tc.m); err != nil {
			t.Fatal(err)
		}
		out := append(bytes.Clone(bt), upd.Bytes()...)
		if s := ours(p, run(t, p, out, time.Now()))[0]; s.Level != tc.want {
			t.Errorf("%d OCSP responses: level %q, want %q", len(tc.m.OCSPs), s.Level, tc.want)
		}
	}
}
