// Package pdftest holds test helpers: an in-process PKI with AIA, OCSP, CRL
// and TSA services, pdfsign's test files, and signing and verification
// shortcuts.
package pdftest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ocsp"
)

// Lifetimes of the PKI's certificates, from when it is made.
const (
	RootLife = 10 * 365 * 24 * time.Hour
	IntLife  = 5 * 365 * 24 * time.Hour
	LeafLife = 365 * 24 * time.Hour
	TSALife  = 365 * 24 * time.Hour     // the signature timestamp's TSA
	TSA2Life = 3 * 365 * 24 * time.Hour // the archive TSA, for document timestamps
)

// PKI is a root CA, an intermediate CA, and certificates the intermediate
// issued: a document signer, two TSAs and a delegated OCSP responder. An
// HTTP server publishes the CA certificates (AIA), OCSP and CRLs for both
// CAs, and both TSAs. Modelled on pdfsign's internal/testpki
// (BSD-2-Clause).
type PKI struct {
	RootKey, IntKey, LeafKey, TSAKey, TSA2Key, ResponderKey, PlainResponderKey crypto.Signer
	Root, Int, Leaf, TSA, TSA2, Responder, PlainResponder                      *x509.Certificate

	RootPool *x509.CertPool

	// Static material for tests that only store it: OCSP responses for
	// Leaf and TSA, and the intermediate's CRL, made at creation.
	OCSPs [][]byte
	CRL   []byte

	URL, TSAURL, TSA2URL string

	org       string // the organization in its certificates' names
	mu        sync.Mutex
	serial    int64
	offline   bool // AIA, OCSP and CRL refuse
	ocspDown  bool // OCSP refuses
	delegated bool // OCSP answers for the intermediate come from Responder
	plain     bool // OCSP answers for the intermediate come from PlainResponder
	bareTSA   bool // timestamp tokens carry only the TSA's certificate
	revoked   map[string]time.Time
	hits      map[string]int
}

// NewPKI creates a PKI with ECDSA P-256 keys and starts its server for the
// duration of the test.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	return NewPKIWith(t, nil)
}

// RSA2048 is a key function for NewPKIWith that gives the named roles
// RSA-2048 keys, and the others ECDSA P-256. Roles are root, int, leaf,
// tsa, tsa2, responder and plain-responder.
func RSA2048(roles ...string) func(testing.TB, string) crypto.Signer {
	return func(t testing.TB, role string) crypto.Signer {
		if !slices.Contains(roles, role) {
			return newKey(t)
		}
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
}

// NewPKIWith creates a PKI whose keys key gives by role, or ECDSA P-256
// keys when key is nil.
func NewPKIWith(t testing.TB, key func(testing.TB, string) crypto.Signer) *PKI {
	t.Helper()
	return newPKI(t, key, false)
}

//go:embed testdata/fixed-root.pem
var fixedRootPEM []byte

//go:embed testdata/fixed-root.key
var fixedRootKey []byte

// FixedRootPEM is the fixed root of NewPKIFixedRoot, for a validator that
// must be told to trust it before the test runs.
func FixedRootPEM() []byte { return fixedRootPEM }

// NewPKIFixedRoot creates a PKI under a fixed, committed test root (valid
// 2026 to 2046) instead of a fresh one; everything below it is fresh.
func NewPKIFixedRoot(t testing.TB) *PKI {
	t.Helper()
	return newPKI(t, nil, true)
}

// NewPKIFixedRootWith is NewPKIFixedRoot with the keys key gives by role,
// the root's apart.
func NewPKIFixedRootWith(t testing.TB, key func(testing.TB, string) crypto.Signer) *PKI {
	t.Helper()
	return newPKI(t, key, true)
}

// NewPKIFixedRootOrg is NewPKIFixedRoot with org as the organization in
// its certificates' names, for a second PKI under the root: authorities of
// the same name and different keys are not told apart by every validator.
func NewPKIFixedRootOrg(t testing.TB, org string) *PKI {
	t.Helper()
	return newPKIOrg(t, nil, true, org)
}

func newPKI(t testing.TB, key func(testing.TB, string) crypto.Signer, fixed bool) *PKI {
	t.Helper()
	return newPKIOrg(t, key, fixed, "pdfun test")
}

func newPKIOrg(t testing.TB, key func(testing.TB, string) crypto.Signer, fixed bool, org string) *PKI {
	t.Helper()
	if key == nil {
		key = func(t testing.TB, _ string) crypto.Signer { return newKey(t) }
	}
	p := &PKI{org: org, revoked: map[string]time.Time{}, hits: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	p.TSAURL = srv.URL + "/tsa"
	p.TSA2URL = srv.URL + "/tsa2"

	now := time.Now()
	p.RootKey, p.IntKey, p.LeafKey = key(t, "root"), key(t, "int"), key(t, "leaf")
	p.TSAKey, p.TSA2Key = key(t, "tsa"), key(t, "tsa2")
	p.ResponderKey, p.PlainResponderKey = key(t, "responder"), key(t, "plain-responder")

	if fixed {
		p.Root, p.RootKey = loadFixedRoot(t)
		p.serial = 1000 + time.Now().UnixNano()%1_000_000_000 // fresh serials under the shared root
	} else {
		rootTmpl := p.template("pdfun test root", now, RootLife)
		rootTmpl.IsCA, rootTmpl.BasicConstraintsValid = true, true
		rootTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		p.Root = issue(t, rootTmpl, rootTmpl, p.RootKey.Public(), p.RootKey)
	}

	intTmpl := p.template("pdfun test intermediate", now, IntLife)
	intTmpl.IsCA, intTmpl.BasicConstraintsValid = true, true
	intTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	p.services(intTmpl, "root")
	p.Int = issue(t, intTmpl, p.Root, p.IntKey.Public(), p.RootKey)

	leaf := p.template("pdfun test signer", now, LeafLife)
	leaf.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	p.services(leaf, "int")
	p.Leaf = issue(t, leaf, p.Int, p.LeafKey.Public(), p.IntKey)

	for _, tsa := range []struct {
		name string
		life time.Duration
		key  crypto.Signer
		out  **x509.Certificate
	}{{"pdfun test TSA", TSALife, p.TSAKey, &p.TSA}, {"pdfun test archive TSA", TSA2Life, p.TSA2Key, &p.TSA2}} {
		tmpl := p.template(tsa.name, now, tsa.life)
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		// id-kp-timeStamping alone, and critical (RFC 3161, 2.3), which
		// ExtKeyUsage would not be.
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true,
			Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08}}}
		p.services(tmpl, "int")
		*tsa.out = issue(t, tmpl, p.Int, tsa.key.Public(), p.IntKey)
	}

	resp := p.template("pdfun test OCSP responder", now, IntLife)
	resp.KeyUsage = x509.KeyUsageDigitalSignature
	resp.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	resp.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}
	p.Responder = issue(t, resp, p.Int, p.ResponderKey.Public(), p.IntKey)

	// A delegated responder without id-pkix-ocsp-nocheck: its own status
	// must be checked, through the intermediate's CRL.
	plain := p.template("pdfun test OCSP responder without nocheck", now, IntLife)
	plain.KeyUsage = x509.KeyUsageDigitalSignature
	plain.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	p.services(plain, "int")
	p.PlainResponder = issue(t, plain, p.Int, p.PlainResponderKey.Public(), p.IntKey)

	p.RootPool = x509.NewCertPool()
	p.RootPool.AddCert(p.Root)

	for _, c := range []*x509.Certificate{p.Leaf, p.TSA} {
		b, err := p.ocspResponse(c, p.Int, p.Int, p.IntKey)
		if err != nil {
			t.Fatal(err)
		}
		p.OCSPs = append(p.OCSPs, b)
	}
	crl, err := p.crl(p.Int, p.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	p.CRL = crl
	return p
}

func (p *PKI) template(cn string, now time.Time, life time.Duration) *x509.Certificate {
	p.serial++
	return &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{p.org}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(life),
	}
}

// services points a certificate at its issuer's AIA, OCSP and CRL.
func (p *PKI) services(c *x509.Certificate, issuer string) {
	c.IssuingCertificateURL = []string{p.URL + "/aia/" + issuer + ".cer"}
	c.OCSPServer = []string{p.URL + "/ocsp/" + issuer}
	c.CRLDistributionPoints = []string{p.URL + "/crl/" + issuer + ".crl"}
}

// SetOffline makes the AIA, OCSP and CRL services refuse, or answer again.
func (p *PKI) SetOffline(off bool) { p.mu.Lock(); p.offline = off; p.mu.Unlock() }

// SetOCSPDown makes only the OCSP responders refuse, or answer again.
func (p *PKI) SetOCSPDown(down bool) { p.mu.Lock(); p.ocspDown = down; p.mu.Unlock() }

// SetDelegated makes the intermediate's OCSP answers come from Responder.
func (p *PKI) SetDelegated(d bool) { p.mu.Lock(); p.delegated = d; p.mu.Unlock() }

// SetPlainResponder makes the intermediate's OCSP answers come from
// PlainResponder, whose own status must be checked.
func (p *PKI) SetPlainResponder(d bool) { p.mu.Lock(); p.plain = d; p.mu.Unlock() }

// SetBareTSA makes timestamp tokens carry only the TSA's own certificate,
// not the intermediate.
func (p *PKI) SetBareTSA(b bool) { p.mu.Lock(); p.bareTSA = b; p.mu.Unlock() }

// Revoke records c as revoked at the given time.
func (p *PKI) Revoke(c *x509.Certificate, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revoked[revKey(c.RawIssuer, c.SerialNumber)] = at
}

// Hits returns how many requests the path has had.
func (p *PKI) Hits(path string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.hits[path] }

func revKey(issuer []byte, serial *big.Int) string { return string(issuer) + "/" + serial.String() }

func (p *PKI) ca(name string) (*x509.Certificate, crypto.Signer) {
	switch name {
	case "root":
		return p.Root, p.RootKey
	case "int":
		return p.Int, p.IntKey
	}
	return nil, nil
}

func (p *PKI) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.hits[r.URL.Path]++
	offline, ocspDown, delegated, plain := p.offline, p.ocspDown, p.delegated, p.plain
	p.mu.Unlock()

	var name string
	switch {
	case r.URL.Path == "/tsa":
		p.serveTSA(w, r, p.TSA, p.TSAKey)
		return
	case r.URL.Path == "/tsa2":
		p.serveTSA(w, r, p.TSA2, p.TSA2Key)
		return
	case offline:
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	case sscan(r.URL.Path, "/aia/%s", &name):
		c, _ := p.ca(trimExt(name))
		if c == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		_, _ = w.Write(c.Raw)
	case sscan(r.URL.Path, "/crl/%s", &name):
		c, k := p.ca(trimExt(name))
		if c == nil {
			http.NotFound(w, r)
			return
		}
		b, err := p.crl(c, k)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(b)
	case sscan(r.URL.Path, "/ocsp/%s", &name):
		if ocspDown {
			http.Error(w, "OCSP down", http.StatusServiceUnavailable)
			return
		}
		issuer, key := p.ca(name)
		body, err := io.ReadAll(r.Body)
		if issuer == nil || err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		signer, signerKey := issuer, key
		switch {
		case delegated && name == "int":
			signer, signerKey = p.Responder, p.ResponderKey
		case plain && name == "int":
			signer, signerKey = p.PlainResponder, p.PlainResponderKey
		}
		b, err := p.ocspResponse(&x509.Certificate{SerialNumber: req.SerialNumber, RawIssuer: issuer.RawSubject}, issuer, signer, signerKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

func (p *PKI) ocspResponse(c, issuer, signer *x509.Certificate, key crypto.Signer) ([]byte, error) {
	now := time.Now()
	tmpl := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: c.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   now.Add(time.Hour),
	}
	if !signer.Equal(issuer) {
		tmpl.Certificate = signer
	}
	p.mu.Lock()
	at, revoked := p.revoked[revKey(issuer.RawSubject, c.SerialNumber)]
	p.mu.Unlock()
	if revoked {
		tmpl.Status, tmpl.RevokedAt, tmpl.RevocationReason = ocsp.Revoked, at, ocsp.KeyCompromise
	}
	return ocsp.CreateResponse(issuer, signer, tmpl, key)
}

func (p *PKI) crl(issuer *x509.Certificate, key crypto.Signer) ([]byte, error) {
	now := time.Now()
	var entries []x509.RevocationListEntry
	p.mu.Lock()
	for k, at := range p.revoked {
		var serial string
		if len(k) > len(issuer.RawSubject) && k[:len(issuer.RawSubject)] == string(issuer.RawSubject) {
			serial = k[len(issuer.RawSubject)+1:]
		}
		n, ok := new(big.Int).SetString(serial, 10)
		if ok {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: at})
		}
	}
	p.mu.Unlock()
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(now.UnixNano()),
		ThisUpdate:                now,
		NextUpdate:                now.Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, issuer, key)
}

// serveTSA answers RFC 3161 requests, embedding the TSA's certificate and
// the intermediate.
func (p *PKI) serveTSA(w http.ResponseWriter, r *http.Request, cert *x509.Certificate, key crypto.Signer) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := timestamp.ParseRequest(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	chain := []*x509.Certificate{p.Int}
	p.mu.Lock()
	if p.bareTSA {
		chain = nil
	}
	p.mu.Unlock()
	ts := &timestamp.Timestamp{
		HashAlgorithm:     req.HashAlgorithm,
		HashedMessage:     req.HashedMessage,
		Time:              time.Now(),
		Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 5},
		Nonce:             req.Nonce,
		AddTSACertificate: true,
		Certificates:      chain,
	}
	resp, err := ts.CreateResponseWithOpts(cert, key, crypto.SHA256)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/timestamp-reply")
	_, _ = w.Write(resp)
}

func sscan(path, format string, name *string) bool {
	n, err := fmt.Sscanf(path, format, name)
	return err == nil && n == 1
}

func trimExt(s string) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return s[:i]
		}
	}
	return s
}

func newKey(t testing.TB) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func loadFixedRoot(t testing.TB) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	cb, _ := pem.Decode(fixedRootPEM)
	kb, _ := pem.Decode(fixedRootKey)
	if cb == nil || kb == nil {
		t.Fatal("fixed root: bad PEM")
	}
	c, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c, k.(crypto.Signer)
}
