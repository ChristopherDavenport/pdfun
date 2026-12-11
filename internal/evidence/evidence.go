// Package evidence holds validation material, certificates, OCSP responses
// and CRLs, and decides what it proves: certificate chains at a given time,
// and whether a certificate was revoked at a given time.
//
// Each item records where in the file it first appears (its proof of
// existence, as an offset), so a caller can restrict validation to the
// material a document timestamp covers.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Skew is the clock difference tolerated before a timestamp counts as in
// the future. Revocation freshness allows none.
const Skew = 5 * time.Minute

// Always is the offset of material available as soon as the signature it
// came with: certificates in the CMS, for example.
const Always int64 = 0

var (
	oidOCSPNoCheck     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
	oidIssuingDistPt   = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidDeltaCRLIndicat = asn1.ObjectIdentifier{2, 5, 29, 27}
)

type item[T any] struct {
	v      T
	raw    []byte
	digest [sha256.Size]byte
	since  int64
}

// Pool is a set of validation material. The zero value is empty and usable.
type Pool struct {
	certs []item[*x509.Certificate]
	ocsps []item[[]byte]
	crls  []item[*x509.RevocationList]
}

func add[T any](list []item[T], v T, raw []byte, since int64) []item[T] {
	d := sha256.Sum256(raw)
	for i := range list {
		if list[i].digest == d {
			list[i].since = min(list[i].since, since)
			return list
		}
	}
	return append(list, item[T]{v: v, raw: raw, digest: d, since: since})
}

// AddCert adds a certificate available from offset since.
func (p *Pool) AddCert(c *x509.Certificate, since int64) {
	p.certs = add(p.certs, c, c.Raw, since)
}

// AddCertDER parses and adds a certificate.
func (p *Pool) AddCertDER(der []byte, since int64) error {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	p.AddCert(c, since)
	return nil
}

// AddOCSP adds a DER OCSPResponse. It is parsed when used, since parsing
// needs the certificate and issuer it is about.
func (p *Pool) AddOCSP(der []byte, since int64) {
	p.ocsps = add(p.ocsps, der, der, since)
}

// AddCRL parses and adds a DER CRL.
func (p *Pool) AddCRL(der []byte, since int64) error {
	c, err := x509.ParseRevocationList(der)
	if err != nil {
		return err
	}
	p.crls = add(p.crls, c, der, since)
	return nil
}

// Until returns the material available at offset end.
func (p *Pool) Until(end int64) *Pool {
	keep := func(since int64) bool { return since <= end }
	q := &Pool{}
	for _, it := range p.certs {
		if keep(it.since) {
			q.certs = append(q.certs, it)
		}
	}
	for _, it := range p.ocsps {
		if keep(it.since) {
			q.ocsps = append(q.ocsps, it)
		}
	}
	for _, it := range p.crls {
		if keep(it.since) {
			q.crls = append(q.crls, it)
		}
	}
	return q
}

// With returns a copy of p with certs added, available always.
func (p *Pool) With(certs ...*x509.Certificate) *Pool {
	q := &Pool{certs: slices.Clone(p.certs), ocsps: p.ocsps, crls: p.crls}
	for _, c := range certs {
		q.AddCert(c, Always)
	}
	return q
}

// Certs returns the certificates in p.
func (p *Pool) Certs() []*x509.Certificate {
	out := make([]*x509.Certificate, len(p.certs))
	for i, it := range p.certs {
		out[i] = it.v
	}
	return out
}

// Issuer returns a certificate in p that issued c, or nil.
func (p *Pool) Issuer(c *x509.Certificate) *x509.Certificate {
	for _, it := range p.certs {
		if IsIssuer(it.v, c) {
			return it.v
		}
	}
	return nil
}

// IsIssuer reports whether issuer's key signed c.
func IsIssuer(issuer, c *x509.Certificate) bool {
	return bytes.Equal(issuer.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(issuer) == nil
}

// SelfSigned reports whether c is signed by its own key.
func SelfSigned(c *x509.Certificate) bool { return IsIssuer(c, c) }

// Chains returns the chains from leaf to a certificate in roots, valid at
// time at, using the certificates in p as intermediates. usage is the
// extended key usage the leaf must allow; x509.ExtKeyUsageAny accepts any.
func (p *Pool) Chains(leaf *x509.Certificate, roots *x509.CertPool, at time.Time, usage x509.ExtKeyUsage) ([][]*x509.Certificate, error) {
	inter := x509.NewCertPool()
	for _, it := range p.certs {
		inter.AddCert(it.v)
	}
	return leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	})
}

// State is a certificate's revocation state at a reference time.
type State int

const (
	// Unknown means no acceptable revocation answer was found.
	Unknown State = iota
	// Good means an acceptable answer says the certificate was not revoked.
	Good
	// RevokedLater means it was revoked, but after the reference time.
	RevokedLater
	// Revoked means it was revoked at or before the reference time.
	Revoked
)

func (s State) String() string {
	return [...]string{"unknown", "good", "revoked after the reference time", "revoked"}[s]
}

// Answer is a revocation answer about one certificate.
type Answer struct {
	State State
	Kind  string // "OCSP" or "CRL"
	Raw   []byte
	ThisUpdate,
	NextUpdate time.Time
	RevokedAt time.Time
	// Responder is the delegated OCSP responder that signed the answer, or
	// nil when the issuer signed it. Unless it has id-pkix-ocsp-nocheck, its
	// own status must be checked at ProducedAt; Pool.Status does that.
	Responder  *x509.Certificate
	ProducedAt time.Time
	// SigAlg and SignerKey are how the answer was signed, for an
	// algorithm policy.
	SigAlg    x509.SignatureAlgorithm
	SignerKey any
}

// Current reports whether an answer made at thisUpdate, valid until
// nextUpdate (zero if open), tells the state of a certificate at ref: it
// was made at or after ref, or ref falls within its validity.
func Current(thisUpdate, nextUpdate, ref time.Time) bool {
	if !thisUpdate.Before(ref) {
		return true
	}
	return !nextUpdate.IsZero() && !ref.After(nextUpdate)
}

// CheckOCSP checks a DER OCSPResponse about c, issued by issuer, for the
// state at ref. The response must be signed by the issuer, or by a responder
// the issuer authorized (id-kp-OCSPSigning) that was valid when it signed;
// be current for ref; and have been made while c was valid. Whether its
// signature algorithm was suitable is for an algorithm policy to judge, at
// the time the response is proven to exist (SigAlg, SignerKey). It does not check a delegated responder's own status: see
// Answer.Responder.
func CheckOCSP(c, issuer *x509.Certificate, der []byte, ref time.Time) (Answer, error) {
	r, err := ocsp.ParseResponseForCert(der, c, issuer)
	if err != nil {
		return Answer{}, err
	}
	a := Answer{Kind: "OCSP", Raw: der, ThisUpdate: r.ThisUpdate, NextUpdate: r.NextUpdate, ProducedAt: r.ProducedAt,
		SigAlg: r.SignatureAlgorithm, SignerKey: issuer.PublicKey}
	if rc := r.Certificate; rc != nil && !rc.Equal(issuer) {
		// ParseResponseForCert checked that issuer signed rc.
		if !slices.Contains(rc.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
			return a, errors.New("OCSP responder not authorized for id-kp-OCSPSigning")
		}
		if r.ProducedAt.Before(rc.NotBefore) || r.ProducedAt.After(rc.NotAfter) {
			return a, errors.New("OCSP responder certificate not valid when the response was produced")
		}
		a.Responder = rc
		a.SignerKey = rc.PublicKey
	}
	if r.ThisUpdate.After(c.NotAfter) {
		return a, errors.New("OCSP response made after the certificate expired")
	}
	if !Current(r.ThisUpdate, r.NextUpdate, ref) {
		return a, fmt.Errorf("OCSP response of %s is not current for %s", r.ThisUpdate.UTC().Format(time.RFC3339), ref.UTC().Format(time.RFC3339))
	}
	switch r.Status {
	case ocsp.Good:
		a.State = Good
	case ocsp.Revoked:
		a.RevokedAt = r.RevokedAt
		a.State = Revoked
		if r.RevokedAt.After(ref) {
			a.State = RevokedLater
		}
	default:
		return a, errors.New("OCSP status unknown")
	}
	return a, nil
}

// CheckCRL checks a CRL issued by issuer for c's state at ref. The CRL must
// be signed by the issuer; be a complete CRL (no
// delta, no issuing distribution point); be current for ref; and have been
// issued while c was valid.
func CheckCRL(c, issuer *x509.Certificate, crl *x509.RevocationList, ref time.Time) (Answer, error) {
	a := Answer{Kind: "CRL", Raw: crl.Raw, ThisUpdate: crl.ThisUpdate, NextUpdate: crl.NextUpdate,
		SigAlg: crl.SignatureAlgorithm, SignerKey: issuer.PublicKey}
	if !bytes.Equal(crl.RawIssuer, c.RawIssuer) {
		return a, errors.New("CRL issuer is not the certificate's issuer")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return a, fmt.Errorf("CRL signature: %w", err)
	}
	for _, e := range crl.Extensions {
		if e.Id.Equal(oidIssuingDistPt) || e.Id.Equal(oidDeltaCRLIndicat) {
			return a, errors.New("partial or delta CRLs are not supported")
		}
	}
	if crl.ThisUpdate.After(c.NotAfter) {
		return a, errors.New("CRL issued after the certificate expired")
	}
	if !Current(crl.ThisUpdate, crl.NextUpdate, ref) {
		return a, fmt.Errorf("CRL of %s is not current for %s", crl.ThisUpdate.UTC().Format(time.RFC3339), ref.UTC().Format(time.RFC3339))
	}
	a.State = Good
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(c.SerialNumber) == 0 {
			a.RevokedAt = e.RevocationTime
			a.State = Revoked
			if e.RevocationTime.After(ref) {
				a.State = RevokedLater
			}
			break
		}
	}
	return a, nil
}

// Status returns the best answer in p about c's state at ref, preferring a
// revocation at or before ref, then a good answer from OCSP, then from a
// CRL. It returns an Unknown answer and the reasons when none is
// acceptable.
//
// An answer from a delegated responder without id-pkix-ocsp-nocheck is
// acceptable only when p also proves the responder was not revoked when it
// signed, by an answer the issuer signed itself or a CRL (RFC 6960,
// 4.2.2.2.1).
func (p *Pool) Status(c, issuer *x509.Certificate, ref time.Time) (Answer, []string) {
	return p.status(c, issuer, ref, true)
}

// ResponderVerdict turns the answer about a delegated OCSP responder rc, at
// the time it signed, into an error unless it shows rc was not revoked.
func ResponderVerdict(rc *x509.Certificate, ra Answer, why []string) error {
	switch ra.State {
	case Unknown:
		return fmt.Errorf("no revocation status for OCSP responder %s: %v", rc.Subject, why)
	case Revoked:
		return fmt.Errorf("OCSP responder %s revoked at %s", rc.Subject, ra.RevokedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// status is Status; delegated says whether answers from delegated
// responders count, which they do not for a responder's own status.
func (p *Pool) status(c, issuer *x509.Certificate, ref time.Time, delegated bool) (Answer, []string) {
	var found []Answer
	var why []string
	for _, it := range p.ocsps {
		// Most answers in a pool are about other certificates.
		if _, err := ocsp.ParseResponseForCert(it.v, c, nil); err != nil {
			continue
		}
		a, err := CheckOCSP(c, issuer, it.v, ref)
		if err == nil && a.Responder != nil {
			switch {
			case !delegated:
				err = errors.New("a delegated responder cannot vouch for a delegated responder")
			case !NeedsNoCheck(a.Responder):
				ra, rwhy := p.status(a.Responder, issuer, a.ProducedAt, false)
				err = ResponderVerdict(a.Responder, ra, rwhy)
			}
		}
		if err != nil {
			why = append(why, err.Error())
			continue
		}
		found = append(found, a)
	}
	for _, it := range p.crls {
		if !bytes.Equal(it.v.RawIssuer, c.RawIssuer) {
			continue
		}
		a, err := CheckCRL(c, issuer, it.v, ref)
		if err != nil {
			why = append(why, err.Error())
			continue
		}
		found = append(found, a)
	}
	if i := slices.IndexFunc(found, func(a Answer) bool { return a.State == Revoked }); i >= 0 {
		return found[i], nil
	}
	if len(found) > 0 {
		return found[0], nil
	}
	if len(why) == 0 {
		why = []string{"no OCSP response or CRL for it"}
	}
	return Answer{}, why
}

// HasRevocationData reports whether p holds an OCSP response or a CRL about
// c that issuer, or a responder it authorized, signed, whatever it says and
// whenever it was made. It is the structural test of ETSI EN 319 142-1 for
// B-LT, which does not judge the data.
func (p *Pool) HasRevocationData(c, issuer *x509.Certificate) bool {
	for _, it := range p.ocsps {
		if _, err := ocsp.ParseResponseForCert(it.v, c, issuer); err == nil {
			return true
		}
	}
	for _, it := range p.crls {
		if bytes.Equal(it.v.RawIssuer, c.RawIssuer) && it.v.CheckSignatureFrom(issuer) == nil {
			return true
		}
	}
	return false
}

// NeedsNoCheck reports whether c is exempt from revocation checking: an OCSP
// responder certificate with id-pkix-ocsp-nocheck.
func NeedsNoCheck(c *x509.Certificate) bool { return hasExtension(c, oidOCSPNoCheck) }

func hasExtension(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oid) })
}
