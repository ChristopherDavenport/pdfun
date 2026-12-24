package verify

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/ltv"
	"github.com/christopherdavenport/pdfun/suite"
)

func acceptAll(suite.Algorithm, time.Time) error { return nil }

// suiteClock maps the time the test runs to a fixed day of the default
// suite's calendar, so that its dates keep their distance from the test
// PKI's certificates, which are issued when the test runs.
type suiteClock struct{ shift time.Duration }

func newSuiteClock() suiteClock {
	return suiteClock{time.Until(suite.Date(2026, 12, 10))}
}

// policy is suite.Default read on the suite's calendar.
func (c suiteClock) policy(a suite.Algorithm, at time.Time) error {
	return suite.Default(a, at.Add(c.shift))
}

// date is the time at which the suite's calendar shows the given day.
func (c suiteClock) date(y int, m time.Month, d int) time.Time {
	return suite.Date(y, m, d).Add(-c.shift)
}

// february2029 is after RSA PKCS #1 v1.5 stops being suitable and the
// one-year certificates expire, within the archive TSA's three years.
func (c suiteClock) february2029() time.Time { return c.date(2029, 2, 1) }

func (c suiteClock) run(t *testing.T, p *pdftest.PKI, b []byte, now time.Time) *Report {
	t.Helper()
	return runWith(t, p, b, Options{Roots: p.RootPool, Now: now, Algorithms: c.policy})
}

// TestRSAArchiveTimestampExpires uses an RSA-2048 PKCS #1 v1.5 archive TSA.
// From 2029 its document timestamp proves nothing, so the signature, whose
// certificates have expired, is indeterminate; a policy that accepts every
// algorithm shows that the algorithm is the cause.
func TestRSAArchiveTimestampExpires(t *testing.T) {
	c := newSuiteClock()
	p := pdftest.NewPKIWith(t, pdftest.RSA2048("tsa2"))
	lta := augment(t, p, p.SignBT(t, pdftest.Read(t, "testfile20.pdf")), ltv.LTA, p.TSA2URL)

	check(t, p, c.run(t, p, lta, time.Now()), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})

	r := c.run(t, p, lta, c.february2029())
	check(t, p, r, want{indet, BLTA, NotProven}, want{indet, NotPAdES, NotProven})
	if !strings.Contains(strings.Join(ours(p, r)[1].Problems, " "), "not suitable after 2029-01-01") {
		t.Errorf("archive timestamp problems: %v", ours(p, r)[1].Problems)
	}

	r = runWith(t, p, lta, Options{Roots: p.RootPool, Now: c.february2029(), Algorithms: acceptAll})
	check(t, p, r, want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})
}

// TestRSASignatureProtectedByArchive signs with RSA-2048 PKCS #1 v1.5, and
// archives with ECDSA: the signature's algorithms only had to be suitable
// when the archive timestamp proved them, so it stays valid in 2029.
func TestRSASignatureProtectedByArchive(t *testing.T) {
	c := newSuiteClock()
	p := pdftest.NewPKIWith(t, pdftest.RSA2048("leaf", "tsa"))
	bt := p.SignBT(t, pdftest.Read(t, "testfile20.pdf"))
	lta := augment(t, p, bt, ltv.LTA, p.TSA2URL)
	check(t, p, c.run(t, p, lta, c.february2029()), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})

	// Without the archive timestamp, nothing proves the RSA signature
	// timestamp before 2029.
	lt := augment(t, p, bt, ltv.LT, "")
	r := c.run(t, p, lt, c.date(2029, 1, 2))
	if s := ours(p, r)[0]; s.Passed() {
		t.Errorf("B-LT with an RSA PKCS #1 v1.5 timestamp valid in 2029: %+v", s)
	}
}

func runWith(t *testing.T, p *pdftest.PKI, b []byte, o Options) *Report {
	t.Helper()
	r, err := Verify(bytesReader(b), int64(len(b)), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

// rejectRSA rejects RSA from cutoff on, and accepts everything else.
func rejectRSA(cutoff time.Time) suite.Policy {
	return func(a suite.Algorithm, at time.Time) error {
		if a.Key == x509.RSA && !at.Before(cutoff) {
			return fmt.Errorf("%s: rejected from %s", a, cutoff.Format(time.RFC3339))
		}
		return nil
	}
}

// TestSignatureAlgorithmAtTimestampTime signs with RSA (everything else is
// ECDSA) and rejects RSA from a minute after signing: validated an hour
// later, the signature is still valid, because its timestamp proves it
// existed while RSA was suitable.
func TestSignatureAlgorithmAtTimestampTime(t *testing.T) {
	p := pdftest.NewPKIWith(t, pdftest.RSA2048("leaf"))
	lt := augment(t, p, p.SignBT(t, pdftest.Read(t, "testfile20.pdf")), ltv.LT, "")
	cutoff := time.Now().Add(time.Minute)
	r := runWith(t, p, lt, Options{Roots: p.RootPool, Now: time.Now().Add(time.Hour), Algorithms: rejectRSA(cutoff)})
	check(t, p, r, want{pass, BLT, ProvenNow})

	// Without a signature timestamp, the signature's time is the
	// validation time, and RSA is rejected then.
	bb := augment(t, p, p.SignBB(t, pdftest.Read(t, "testfile20.pdf")), ltv.LT, "")
	r = runWith(t, p, bb, Options{Roots: p.RootPool, Now: time.Now().Add(time.Hour), Algorithms: rejectRSA(cutoff)})
	if s := ours(p, r)[0]; s.Passed() || !strings.Contains(strings.Join(s.Problems, " "), "signature: RSA") {
		t.Errorf("B-B with RSA after the cutoff: %s %v", s.Indication, s.Problems)
	}
}

// TestChainAlgorithms gives the intermediate an RSA key, so it signs the
// signer's certificate with RSA, and rejects RSA: the certificate's
// signature must be reported.
func TestChainAlgorithms(t *testing.T) {
	p := pdftest.NewPKIWith(t, pdftest.RSA2048("int"))
	lt := augment(t, p, p.SignBT(t, pdftest.Read(t, "testfile20.pdf")), ltv.LT, "")
	check(t, p, run(t, p, lt, time.Now()), want{pass, BLT, ProvenNow})
	r := runWith(t, p, lt, Options{Roots: p.RootPool, Algorithms: rejectRSA(time.Time{})})
	s := ours(p, r)[0]
	if s.Indication != Indeterminate || s.SubIndication != CryptoConstraintsFailureNoPOE || !strings.Contains(strings.Join(s.Problems, " "), "certificate CN=pdfun test signer") {
		t.Errorf("RSA-signed signer certificate: %s/%s %v", s.Indication, s.SubIndication, s.Problems)
	}
}
