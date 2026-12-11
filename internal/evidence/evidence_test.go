package evidence

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"golang.org/x/crypto/ocsp"
)

func TestCurrent(t *testing.T) {
	ref := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	h := time.Hour
	tests := []struct {
		name       string
		this, next time.Time
		want       bool
	}{
		{"made after", ref.Add(h), ref.Add(2 * h), true},
		{"made just before, no next update", ref.Add(-time.Minute), time.Time{}, false},
		{"made at ref", ref, time.Time{}, true},
		{"valid at ref", ref.Add(-2 * h), ref.Add(h), true},
		{"expired before ref", ref.Add(-2 * h), ref.Add(-h), false},
		{"old, no next update", ref.Add(-2 * h), time.Time{}, false},
	}
	for _, tt := range tests {
		if got := Current(tt.this, tt.next, ref); got != tt.want {
			t.Errorf("%s: Current = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestCheckOCSP(t *testing.T) {
	p := pdftest.NewPKI(t)
	now := time.Now()
	good, err := ocsp.CreateResponse(p.Int, p.Int, ocsp.Response{Status: ocsp.Good, SerialNumber: p.Leaf.SerialNumber, ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, p.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := CheckOCSP(p.Leaf, p.Int, good, now); err != nil || a.State != Good {
		t.Errorf("good response: %v, %v", a.State, err)
	}
	if _, err := CheckOCSP(p.Leaf, p.Int, good, now.Add(3*time.Hour)); err == nil {
		t.Error("response accepted for a time after its next update")
	}
	if _, err := CheckOCSP(p.Leaf, p.Root, good, now); err == nil {
		t.Error("response accepted with the wrong issuer")
	}

	// A certificate the intermediate issued with id-pkix-ocsp-nocheck but
	// without id-kp-OCSPSigning: not an authorized responder.
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(9999),
		Subject:         pkix.Name{CommonName: "not a responder"},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        now.Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: oidOCSPNoCheck, Value: []byte{5, 0}}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.Int, p.TSA2Key.Public(), p.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	notResponder, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := ocsp.CreateResponse(p.Int, notResponder, ocsp.Response{Status: ocsp.Good, SerialNumber: p.Leaf.SerialNumber, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Certificate: notResponder}, p.TSA2Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckOCSP(p.Leaf, p.Int, forged, now); err == nil || !strings.Contains(err.Error(), "OCSPSigning") {
		t.Errorf("response from an unauthorized responder: err = %v", err)
	}

	delegated, err := ocsp.CreateResponse(p.Int, p.Responder, ocsp.Response{Status: ocsp.Good, SerialNumber: p.Leaf.SerialNumber, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Certificate: p.Responder}, p.ResponderKey)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := CheckOCSP(p.Leaf, p.Int, delegated, now); err != nil || a.Responder == nil {
		t.Errorf("delegated response: %v, responder %v", err, a.Responder)
	}

	revoked, err := ocsp.CreateResponse(p.Int, p.Int, ocsp.Response{Status: ocsp.Revoked, RevokedAt: now.Add(-time.Hour), SerialNumber: p.Leaf.SerialNumber, ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, p.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := CheckOCSP(p.Leaf, p.Int, revoked, now); a.State != Revoked {
		t.Errorf("revoked an hour ago, checked now: %v", a.State)
	}
	if a, _ := CheckOCSP(p.Leaf, p.Int, revoked, now.Add(-2*time.Hour)); a.State != RevokedLater {
		t.Errorf("revoked an hour ago, checked two hours ago: %v", a.State)
	}
}

func TestCheckCRL(t *testing.T) {
	p := pdftest.NewPKI(t)
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now,
		NextUpdate: now.Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: p.Leaf.SerialNumber, RevocationTime: now.Add(-time.Hour)},
		},
	}, p.Int, p.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		cert *x509.Certificate
		ref  time.Time
		want State
	}{
		{p.Leaf, now, Revoked},
		{p.Leaf, now.Add(-2 * time.Hour), RevokedLater},
		{p.TSA, now, Good},
	} {
		if a, err := CheckCRL(tt.cert, p.Int, crl, tt.ref); err != nil || a.State != tt.want {
			t.Errorf("%s at %v: %v, %v; want %v", tt.cert.Subject.CommonName, tt.ref, a.State, err, tt.want)
		}
	}
	if _, err := CheckCRL(p.Int, p.Root, crl, now); err == nil {
		t.Error("CRL accepted for a certificate of another issuer")
	}
	if _, err := CheckCRL(p.Leaf, p.Int, crl, now.Add(48*time.Hour)); err == nil {
		t.Error("CRL accepted after its next update")
	}
}

func TestPoolUntil(t *testing.T) {
	p := pdftest.NewPKI(t)
	var pool Pool
	pool.AddCert(p.Int, 100)
	pool.AddCert(p.Int, 50) // same certificate seen earlier: the earlier offset wins
	if got := len(pool.Until(60).Certs()); got != 1 {
		t.Errorf("Until(60) has %d certificates, want 1", got)
	}
	if got := len(pool.Until(49).Certs()); got != 0 {
		t.Errorf("Until(49) has %d certificates, want 0", got)
	}
}

// TestWeakAlgorithmsJudgedByPolicy checks that SHA-1 revocation data is
// read, with its algorithm reported for the policy to judge at its proof
// of existence, instead of being refused outright.
func TestWeakAlgorithmsJudgedByPolicy(t *testing.T) {
	p := pdftest.NewPKI(t)
	now := time.Now()
	resp, err := ocsp.CreateResponse(p.Int, p.Int, ocsp.Response{
		Status: ocsp.Good, SerialNumber: p.Leaf.SerialNumber, ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA1,
	}, p.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	a, err := CheckOCSP(p.Leaf, p.Int, resp, now)
	if err != nil || a.SigAlg != x509.ECDSAWithSHA1 {
		t.Errorf("SHA-1 OCSP response: %v, alg %v", err, a.SigAlg)
	}
}

// TestResponderWithoutNoCheck checks that an answer from a delegated
// responder without id-pkix-ocsp-nocheck counts only when the pool proves
// the responder was not revoked when it signed.
func TestResponderWithoutNoCheck(t *testing.T) {
	p := pdftest.NewPKI(t)
	now := time.Now()
	answer := func(about *x509.Certificate) []byte {
		t.Helper()
		b, err := ocsp.CreateResponse(p.Int, p.PlainResponder, ocsp.Response{
			Status: ocsp.Good, SerialNumber: about.SerialNumber, ThisUpdate: now, NextUpdate: now.Add(time.Hour),
			Certificate: p.PlainResponder,
		}, p.PlainResponderKey)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	crl := func(revoked ...*x509.Certificate) []byte {
		t.Helper()
		var entries []x509.RevocationListEntry
		for _, c := range revoked {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: now.Add(-time.Hour)})
		}
		b, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries,
		}, p.Int, p.IntKey)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	if a, err := CheckOCSP(p.Leaf, p.Int, answer(p.Leaf), now); err != nil || a.Responder == nil {
		t.Fatalf("CheckOCSP: %v, responder %v", err, a.Responder)
	}

	// The CRL also answers for the leaf, so the kind of answer used shows
	// whether the delegated answer was accepted.
	tests := []struct {
		name string
		ocsp [][]byte
		crl  []byte
		want string // kind of the answer used, "" for none
	}{
		{"responder unchecked", [][]byte{answer(p.Leaf)}, nil, ""},
		{"responder vouching for itself", [][]byte{answer(p.Leaf), answer(p.PlainResponder)}, nil, ""},
		{"responder on a CRL, not revoked", [][]byte{answer(p.Leaf)}, crl(), "OCSP"},
		{"responder revoked", [][]byte{answer(p.Leaf)}, crl(p.PlainResponder), "CRL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pool Pool
			for _, b := range tt.ocsp {
				pool.AddOCSP(b, 0)
			}
			if tt.crl != nil {
				if err := pool.AddCRL(tt.crl, 0); err != nil {
					t.Fatal(err)
				}
			}
			a, why := pool.Status(p.Leaf, p.Int, now)
			if a.Kind != tt.want {
				t.Errorf("answer used: %q (%v), want %q; why %v", a.Kind, a.State, tt.want, why)
			}
		})
	}
}
