package ltv

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/dss"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/suite"
	"github.com/ChristopherDavenport/pdfun/tsa"
	"github.com/ChristopherDavenport/pdfun/verify"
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

// coversAll reports whether the file's last signature covers the file to its
// end: nothing was added after it.
func coversAll(t *testing.T, b []byte) bool {
	t.Helper()
	all := regexp.MustCompile(`/ByteRange \[0 \d+ (\d+) (\d+)\]`).FindAllSubmatch(b, -1)
	if len(all) == 0 {
		t.Fatal("no /ByteRange")
	}
	last := all[len(all)-1]
	from, err1 := strconv.Atoi(string(last[1]))
	n, err2 := strconv.Atoi(string(last[2]))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return from+n == len(b)
}

// TestTimestampIsLast checks that the document timestamp's own material goes
// before it, at the price of a second token when the file lacked some, and
// after it only when there is no other way. Whatever the way, the file holds
// all it needs.
func TestTimestampIsLast(t *testing.T) {
	p := pdftest.NewPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	ask, askOther := tsa.New(nil, p.TSA2URL), tsa.New(nil, p.TSAURL)
	down := func(context.Context, []byte) ([]byte, error) { return nil, errors.New("down") }
	lta := func(in []byte) []byte {
		b, _, err := Augment(context.Background(), in, opts(p, LTA))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tt := range []struct {
		name  string
		in    []byte
		asked []tsa.Func // the answers, in turn
		last  bool
		all   int // signatures in the result
	}{
		{"the signature's service", p.SignBT(t, src), []tsa.Func{askOther}, true, 2},
		{"another service", p.SignBT(t, src), []tsa.Func{ask, ask}, true, 2},
		{"no signature timestamp", p.SignBB(t, src), []tsa.Func{ask, ask}, true, 2},
		{"renewal", lta(p.SignBT(t, src)), []tsa.Func{ask}, true, 3},
		{"renewal by another service", lta(p.SignBB(t, src)), []tsa.Func{askOther, askOther}, true, 3},
		{"two certificates in turn", p.SignBB(t, src), []tsa.Func{ask, askOther}, false, 2},
		{"no second token", p.SignBT(t, src), []tsa.Func{ask, down}, false, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			asked := 0
			o := opts(p, LTA)
			o.TSAURL = ""
			o.Timestamp = func(ctx context.Context, digest []byte) ([]byte, error) {
				if asked++; asked > len(tt.asked) {
					return nil, errors.New("asked too often")
				}
				return tt.asked[asked-1](ctx, digest)
			}
			out, report, err := Augment(context.Background(), tt.in, o)
			if err != nil {
				t.Fatal(err)
			}
			if !report.Complete() || report.Level != LTA {
				t.Errorf("report: %+v", report)
			}
			if !bytes.HasPrefix(out, tt.in) {
				t.Error("earlier bytes rewritten")
			}
			if asked != len(tt.asked) {
				t.Errorf("%d tokens asked for, want %d", asked, len(tt.asked))
			}
			if got := coversAll(t, out); got != tt.last {
				t.Errorf("timestamp last: %v, want %v", got, tt.last)
			}
			r, err := verify.Verify(bytes.NewReader(out), int64(len(out)), verify.Options{Roots: p.RootPool, Now: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Signatures) != tt.all {
				t.Errorf("%d signatures, want %d", len(r.Signatures), tt.all)
			}
			for _, s := range r.Signatures {
				if s.DocTimestamp && s.Indication != verify.Passed || !s.DocTimestamp && (s.Indication != verify.TotalPassed || s.Level != verify.BLTA) {
					t.Errorf("%s: %s/%s %s %v", s.Field, s.Indication, s.SubIndication, s.Level, s.Problems)
				}
			}
			// All is there: collecting again finds nothing to add.
			m, r2, err := Collect(context.Background(), bytes.NewReader(out), int64(len(out)), &o.Options)
			if err != nil || !r2.Complete() || m.Len() != 0 {
				t.Errorf("still lacks %d items: %v %+v", m.Len(), err, r2)
			}
		})
	}
}

// TestSecondTokenIncomplete checks that a second token whose material cannot
// be found does not take the place of a first that has all of its own.
func TestSecondTokenIncomplete(t *testing.T) {
	for _, allow := range []bool{false, true} {
		p := pdftest.NewPKI(t)
		o := opts(p, LTA)
		o.AllowIncomplete, o.TSAURL = allow, ""
		asked := 0
		o.Timestamp = func(ctx context.Context, digest []byte) ([]byte, error) {
			if asked++; asked == 1 {
				return tsa.New(nil, p.TSA2URL)(ctx, digest)
			}
			p.SetOffline(true) // OCSP and CRLs, not the TSAs
			return tsa.New(nil, p.TSAURL)(ctx, digest)
		}
		out, report, err := Augment(context.Background(), p.SignBB(t, pdftest.Read(t, "testfile20.pdf")), o)
		if err != nil {
			t.Fatal(err)
		}
		if asked != 2 || !report.Complete() || report.Level != LTA {
			t.Errorf("allow %v: %d tokens, %+v", allow, asked, report)
		}
		r, err := verify.Verify(bytes.NewReader(out), int64(len(out)), verify.Options{Roots: p.RootPool, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Signatures {
			if !s.Passed() || !s.DocTimestamp && s.Level != verify.BLTA {
				t.Errorf("allow %v: %s: %s/%s %s %v", allow, s.Field, s.Indication, s.SubIndication, s.Level, s.Problems)
			}
		}
	}
}

// TestIncompleteLTA checks that with AllowIncomplete a file whose status
// services are down still gets its timestamp, last, and the report says what
// is missing.
func TestIncompleteLTA(t *testing.T) {
	p := pdftest.NewPKI(t)
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	p.SetOffline(true)
	o := opts(p, LTA)
	o.AllowIncomplete = true
	out, report, err := Augment(context.Background(), bt, o)
	if err != nil {
		t.Fatal(err)
	}
	if report.Level != LTA || !strings.Contains(strings.Join(report.Problems, " "), "archive TSA") {
		t.Errorf("report: %+v", report)
	}
	if !coversAll(t, out) || !hasCert(readDSS(t, out), p.TSA2) {
		t.Error("the timestamp is not last, or the DSS lacks its certificate")
	}
	if n := p.Hits("/tsa2"); n != 2 {
		t.Errorf("%d tokens asked for, want 2", n)
	}
}

// TestRenewOldLayout renews a file with a DSS after its document timestamp:
// the new timestamp comes last.
func TestRenewOldLayout(t *testing.T) {
	p := pdftest.NewPKI(t)
	lt, _, err := Augment(context.Background(), p.SignBT(t, pdftest.Read(t, "testfile20.pdf")), opts(p, LT))
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := Augment(context.Background(), p.DocTimestamp(t, lt), opts(p, LT))
	if err != nil {
		t.Fatal(err)
	}
	if coversAll(t, old) {
		t.Fatal("no DSS after the timestamp")
	}
	out, _, err := Augment(context.Background(), old, opts(p, LTA))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out, old) || !coversAll(t, out) {
		t.Error("earlier bytes rewritten, or the new timestamp is not last")
	}
	p.VerifyOurs(t, out, 3)
}

// TestArchiveTSARevoked checks that a document timestamp whose TSA is
// revoked is not added, and that the report says so.
func TestArchiveTSARevoked(t *testing.T) {
	p := pdftest.NewPKI(t)
	p.Revoke(p.TSA2, time.Now().Add(-time.Minute))
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	out, report, err := Augment(context.Background(), bt, opts(p, LTA))
	if !errors.Is(err, ErrArchive) || !errors.Is(err, ErrIncomplete) || out == nil || report.Level != LT {
		t.Fatalf("err = %v, %d bytes, %+v; want ErrArchive for ErrIncomplete, and the B-LT file", err, len(out), report)
	}
	if len(report.Revoked) != 1 || !strings.Contains(report.Revoked[0], "archive TSA") {
		t.Errorf("revoked = %v", report.Revoked)
	}
}
