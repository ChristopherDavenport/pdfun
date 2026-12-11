package ltv

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/dss"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/suite"
	"golang.org/x/crypto/ocsp"
)

func opts(p *pdftest.PKI, level Level) AugmentOptions {
	return AugmentOptions{
		Options: Options{Client: &http.Client{Timeout: 5 * time.Second}},
		Level:   level,
		TSAURL:  p.TSA2URL,
	}
}

func readDSS(t *testing.T, b []byte) dss.Material {
	t.Helper()
	m, err := dss.Read(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func hasCert(m dss.Material, c *x509.Certificate) bool {
	return slices.ContainsFunc(m.Certs, func(b []byte) bool { return bytes.Equal(b, c.Raw) })
}

// ocspSerials returns the serial numbers the DSS's OCSP responses are about.
func ocspSerials(t *testing.T, m dss.Material) []int64 {
	t.Helper()
	var s []int64
	for _, b := range m.OCSPs {
		r, err := ocsp.ParseResponse(b, nil)
		if err != nil {
			t.Fatal(err)
		}
		s = append(s, r.SerialNumber.Int64())
	}
	slices.Sort(s)
	return s
}

func serials(cs ...*x509.Certificate) []int64 {
	var s []int64
	for _, c := range cs {
		s = append(s, c.SerialNumber.Int64())
	}
	slices.Sort(s)
	return s
}

func TestAugmentLTA(t *testing.T) {
	p := pdftest.NewPKI(t)
	for _, file := range []string{"testfile20.pdf", "testfile17.pdf", "compatibility/testfile30.pdf"} {
		t.Run(file, func(t *testing.T) {
			bt := p.SignBT(t, pdftest.Read(t, file))
			lta, report, err := Augment(context.Background(), bt, opts(p, LTA))
			if err != nil {
				if strings.Contains(file, "testfile30") {
					// Its own 2009 signature's chain is long gone.
					t.Logf("as expected for a file with an old foreign signature: %v", err)
					return
				}
				t.Fatalf("augment: %v", err)
			}
			if !report.Complete() {
				t.Errorf("report: %+v", report)
			}
			if !bytes.HasPrefix(lta, bt) {
				t.Fatal("earlier bytes rewritten")
			}
			m := readDSS(t, lta)
			for _, c := range []*x509.Certificate{p.Leaf, p.Int, p.Root, p.TSA, p.TSA2} {
				if !hasCert(m, c) {
					t.Errorf("DSS lacks %s", c.Subject.CommonName)
				}
			}
			// OCSP for every certificate but the root: the intermediate's from
			// the root, the rest from the intermediate.
			if got, want := ocspSerials(t, m), serials(p.Leaf, p.Int, p.TSA, p.TSA2); !slices.Equal(got, want) {
				t.Errorf("OCSP about serials %v, want %v", got, want)
			}
			if len(m.CRLs) != 0 {
				t.Errorf("%d CRLs, want none (OCSP preferred)", len(m.CRLs))
			}
			p.VerifyOurs(t, lta, 2)
		})
	}
}

func TestAugmentFetchesIssuerFromAIA(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.SetBareTSA(true)
	bt := p.SignBTLeafOnly(t, pdftest.Read(t, "testfile20.pdf"))
	before := p.Hits("/aia/int.cer")
	lt, report, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	if p.Hits("/aia/int.cer") == before {
		t.Error("intermediate not fetched from its AIA address")
	}
	if !hasCert(readDSS(t, lt), p.Int) {
		t.Error("DSS lacks the intermediate")
	}
}

func TestAugmentCRLFallback(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.SetOCSPDown(true)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt, report, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	m := readDSS(t, lt)
	if len(m.OCSPs) != 0 || len(m.CRLs) != 2 {
		t.Errorf("%d OCSP responses, %d CRLs; want 0 and 2 (root's and intermediate's)", len(m.OCSPs), len(m.CRLs))
	}
}

func TestAugmentDelegatedResponder(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.SetDelegated(true)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt, report, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	if !hasCert(readDSS(t, lt), p.Responder) {
		t.Error("DSS lacks the delegated responder's certificate")
	}
}

func TestAugmentOffline(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	p.SetOffline(true)
	out, report, err := Augment(context.Background(), bt, opts(p, LTA))
	if !errors.Is(err, ErrIncomplete) || out != nil {
		t.Fatalf("err = %v, %d bytes; want ErrIncomplete and no file", err, len(out))
	}
	if len(report.Problems) == 0 {
		t.Error("no problems reported")
	}

	o := opts(p, LT)
	o.AllowIncomplete = true
	out, _, err = Augment(context.Background(), bt, o)
	if err != nil {
		t.Fatal(err)
	}
	if m := readDSS(t, out); len(m.Certs) == 0 || len(m.OCSPs)+len(m.CRLs) != 0 {
		t.Errorf("incomplete DSS: %d certs, %d answers; want certs only", len(m.Certs), len(m.OCSPs)+len(m.CRLs))
	}
}

func TestAugmentRevoked(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.Revoke(p.Leaf, time.Now().Add(-time.Minute))
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	_, report, err := Augment(context.Background(), bt, opts(p, LT))
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("err = %v, want ErrIncomplete", err)
	}
	if len(report.Revoked) != 1 || !strings.Contains(report.Revoked[0], "pdfun test signer") {
		t.Errorf("revoked = %v", report.Revoked)
	}
}

// TestAugmentAgain checks that material the DSS holds is not fetched or
// added again.
func TestAugmentAgain(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt, _, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatal(err)
	}
	before := p.Hits("/ocsp/int") + p.Hits("/ocsp/root")
	again, _, err := Augment(context.Background(), lt, opts(p, LT))
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(lt) {
		t.Errorf("second LT added %d bytes", len(again)-len(lt))
	}
	if after := p.Hits("/ocsp/int") + p.Hits("/ocsp/root"); after != before {
		t.Errorf("%d OCSP requests made again", after-before)
	}
}

func TestDefaultClientRefusesPrivateAddresses(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	_, report, err := Collect(context.Background(), bytes.NewReader(bt), int64(len(bt)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Problems) == 0 || !strings.Contains(strings.Join(report.Problems, " "), ErrPrivateAddress.Error()) {
		t.Errorf("problems = %v, want private address refusals", report.Problems)
	}
	if p.Hits("/ocsp/int") != 0 {
		t.Error("request reached the loopback server")
	}
}

// TestAugmentPlainResponder uses a delegated responder without
// id-pkix-ocsp-nocheck: its certificate and its own status, from the
// intermediate's CRL, must be in the DSS.
func TestAugmentPlainResponder(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.SetPlainResponder(true)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt, report, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	m := readDSS(t, lt)
	if !hasCert(m, p.PlainResponder) {
		t.Error("DSS lacks the responder's certificate")
	}
	if len(m.CRLs) != 1 {
		t.Errorf("%d CRLs, want 1 (the intermediate's, for the responder)", len(m.CRLs))
	}
}

func TestAugmentPlainResponderRevoked(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.SetPlainResponder(true)
	p.Revoke(p.PlainResponder, time.Now().Add(-time.Hour))
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lt, report, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	// The responder's answers are refused, so the CRL answers for each
	// certificate it would have.
	m := readDSS(t, lt)
	if hasCert(m, p.PlainResponder) {
		t.Error("a revoked responder's certificate was added")
	}
	if got := ocspSerials(t, m); slices.ContainsFunc(got, func(s int64) bool { return s == p.Leaf.SerialNumber.Int64() }) {
		t.Errorf("OCSP answers from the revoked responder kept: %v", got)
	}
}

// TestAugmentArchiveFails checks that when the document timestamp cannot
// be had, the B-LT file is returned with ErrArchive.
func TestAugmentArchiveFails(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	o := opts(p, LTA)
	o.TSAURL = p.URL + "/no-such-tsa"
	out, report, err := Augment(context.Background(), bt, o)
	if !errors.Is(err, ErrArchive) {
		t.Fatalf("err = %v, want ErrArchive", err)
	}
	if report.Level != LT {
		t.Errorf("level = %v, want LT", report.Level)
	}
	if out == nil || !bytes.HasPrefix(out, bt) || len(readDSS(t, out).OCSPs) == 0 {
		t.Fatal("B-LT file not returned")
	}
	lt, _, err := Augment(context.Background(), bt, opts(p, LT))
	if err != nil {
		t.Fatal(err)
	}
	if len(readDSS(t, lt).Certs) != len(readDSS(t, out).Certs) {
		t.Error("fallback file differs from a plain B-LT")
	}
}

// hang blocks every request until its context ends.
type hang struct{}

func (hang) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestAugmentBudget(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	start := time.Now()
	_, report, err := Augment(context.Background(), bt, AugmentOptions{
		Options: Options{Client: &http.Client{Transport: hang{}}, Budget: 200 * time.Millisecond},
		Level:   LT,
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("took %v with a 200ms budget", elapsed)
	}
	if !errors.Is(err, ErrIncomplete) || len(report.Problems) == 0 {
		t.Errorf("err = %v, problems %v", err, report.Problems)
	}
}

// TestSharedCache signs two documents with the same certificates: with a
// shared cache the second makes no lookups.
func TestSharedCache(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.SetBareTSA(true) // so the intermediate is fetched through AIA
	cache := NewCache()
	o := opts(p, LT)
	o.Cache = cache
	hits := func() int {
		return p.Hits("/ocsp/int") + p.Hits("/ocsp/root") + p.Hits("/aia/int.cer")
	}
	for i, file := range []string{"testfile20.pdf", "testfile14.pdf"} {
		before := hits()
		bt := p.SignBTLeafOnly(t, pdftest.Read(t, file))
		if _, report, err := Augment(context.Background(), bt, o); err != nil {
			t.Fatalf("%s: %v (%+v)", file, err, report)
		}
		made := hits() - before
		switch {
		case i == 0 && made == 0:
			t.Errorf("%s: no lookups on an empty cache", file)
		case i == 1 && made != 0:
			t.Errorf("%s: %d lookups with a warm cache", file, made)
		}
	}
}

// TestAlgorithmPolicy refuses every ECDSA-signed answer, which is all the
// test PKI makes: nothing can be collected.
func TestAlgorithmPolicy(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	o := opts(p, LT)
	o.Algorithms = func(a suite.Algorithm, _ time.Time) error {
		if a.Key == x509.ECDSA {
			return errors.New("no ECDSA")
		}
		return nil
	}
	_, report, err := Augment(context.Background(), bt, o)
	if !errors.Is(err, ErrIncomplete) || !strings.Contains(strings.Join(report.Problems, " "), "no ECDSA") {
		t.Errorf("err = %v, problems %v", err, report.Problems)
	}
}
