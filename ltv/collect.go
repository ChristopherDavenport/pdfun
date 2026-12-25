// Package ltv adds long-term validation to signed PDF files: it collects
// the certificates, OCSP responses and CRLs that the signatures and
// timestamps of a file need (Collect), and adds them as a Document Security
// Store, followed by a document timestamp for PAdES B-LTA (Augment).
package ltv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/ChristopherDavenport/pdfun/dss"
	"github.com/ChristopherDavenport/pdfun/internal/evidence"
	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/ChristopherDavenport/pdfun/suite"
	"golang.org/x/crypto/ocsp"
)

// Options configure collection.
type Options struct {
	// Client makes the lookups. Nil means NewClient(false), which refuses
	// non-public addresses.
	Client *http.Client
	// MaxResponseBytes bounds each response; 0 means 8 MiB.
	MaxResponseBytes int64
	// MaxFetches bounds the lookups of one call to Collect or Augment,
	// redirects excepted; 0 means 64.
	MaxFetches int
	// Budget bounds the time of one call to Collect or Augment, its
	// lookups and the document timestamp together; 0 means 30 seconds. A
	// deadline on the context applies as well.
	Budget time.Duration
	// Cache, if set, shares issuers and revocation answers across calls.
	Cache *Cache
	// Algorithms decides which revocation answers are signed with
	// algorithms suitable now; nil means suite.Default. An answer that is
	// not is not collected.
	Algorithms suite.Policy
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

// session is the state shared by the collections of one call: the lookup
// limits and what was fetched.
type session struct {
	f      *fetcher
	now    func() time.Time
	budget time.Duration
	algs   suite.Policy
}

func newSession(o *Options) *session {
	if o == nil {
		o = &Options{}
	}
	s := &session{
		f: &fetcher{
			client:   o.Client,
			maxBytes: o.MaxResponseBytes,
			left:     o.MaxFetches,
			cache:    map[string]result{},
			shared:   o.Cache,
		},
		now:    o.Now,
		budget: o.Budget,
		algs:   o.Algorithms,
	}
	if s.algs == nil {
		s.algs = suite.Default
	}
	if s.f.client == nil {
		s.f.client = NewClient(false)
	}
	if s.f.maxBytes <= 0 {
		s.f.maxBytes = 8 << 20
	}
	if s.f.left <= 0 {
		s.f.left = 64
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.budget <= 0 {
		s.budget = 30 * time.Second
	}
	return s
}

// Report says what a collection could not do.
type Report struct {
	// Level is the level Augment reached; zero for Collect.
	Level Level
	// Problems are certificates whose issuer or revocation status could not
	// be found, with the reasons.
	Problems []string
	// Revoked are certificates revoked at or before the time they had to be
	// valid.
	Revoked []string
}

// Complete reports whether every certificate's chain and status were
// found, and none was revoked.
func (r *Report) Complete() bool { return r.missing() == 0 }

func (r *Report) missing() int { return len(r.Problems) + len(r.Revoked) }

func (r *Report) merge(o *Report) {
	r.Problems = append(r.Problems, o.Problems...)
	r.Revoked = append(r.Revoked, o.Revoked...)
}

const maxChain = 16

// Collect gathers the validation material for every signature and timestamp
// in the PDF file src: the certificate chains of the signers and the TSAs,
// fetching missing issuers from their AIA addresses, and for each
// certificate but the root an OCSP response, or a CRL when OCSP fails.
// Answers must be current for the time each certificate had to be valid:
// the signature timestamp's time, or the document timestamp's, or now.
// Material the file's DSS already holds and that is still acceptable is not
// fetched again.
//
// The material returned is what the DSS needs beyond what it holds; give
// it to dss.Update. The report lists what could not be found.
func Collect(ctx context.Context, src io.ReaderAt, size int64, opts *Options) (dss.Material, *Report, error) {
	s := newSession(opts)
	ctx, cancel := context.WithTimeout(ctx, s.budget)
	defer cancel()
	return s.collect(ctx, src, size)
}

func (s *session) collect(ctx context.Context, src io.ReaderAt, size int64) (dss.Material, *Report, error) {
	c := &collector{
		f:     s.f,
		now:   s.now,
		algs:  s.algs,
		added: map[[sha256.Size]byte]bool{},
		done:  map[string]bool{},
	}
	r, _, err := xref.Open(src, size)
	if err != nil {
		return dss.Material{}, nil, fmt.Errorf("read PDF: %w", err)
	}
	sigs, err := pdfsig.Signatures(r, size)
	if err != nil {
		return dss.Material{}, nil, err
	}
	if len(sigs) == 0 {
		return dss.Material{}, nil, ErrNoSignatures
	}
	have, err := dss.Read(src, size)
	if err != nil {
		return dss.Material{}, nil, err
	}
	for _, b := range have.Certs {
		_ = c.dssPool.AddCertDER(b, 0) // unreadable entries are just not used
	}
	for _, b := range have.OCSPs {
		c.dssPool.AddOCSP(b, 0)
	}
	for _, b := range have.CRLs {
		_ = c.dssPool.AddCRL(b, 0)
	}
	c.pool.certs = c.dssPool.Certs()

	for _, sig := range sigs {
		if err := ctx.Err(); err != nil {
			// Out of time: what is left is reported, not fetched.
			c.problem("stopped before collecting for %s: %v", q(sig.Field), err)
			continue
		}
		for _, t := range c.targets(sig) {
			c.collect(ctx, t)
		}
	}
	return c.out, &c.report, nil
}

// target is a certificate to collect for, with the certificates that came
// with it and the time it had to be valid.
type target struct {
	what  string
	cert  *x509.Certificate
	extra []*x509.Certificate
	ref   time.Time
}

type collector struct {
	f       *fetcher
	now     func() time.Time
	algs    suite.Policy
	dssPool evidence.Pool // what the file's DSS holds
	pool    certSet       // every certificate known
	out     dss.Material
	added   map[[sha256.Size]byte]bool
	report  Report
	done    map[string]bool // certificate and reference time already handled
}

func (c *collector) problem(format string, args ...any) {
	c.report.Problems = append(c.report.Problems, fmt.Sprintf(format, args...))
}

// targets returns what signature s needs material for.
func (c *collector) targets(s pdfsig.Signature) []target {
	name := s.Field
	if s.DocTimestamp {
		tok, err := pdfsig.ParseToken(s.Contents, c.pool.certs)
		if err != nil {
			c.problem("document timestamp %q: %v", name, err)
			return nil
		}
		return []target{{"document timestamp " + q(name), tok.Signer, tok.Certs, tok.Time}}
	}
	cms, err := pdfsig.ParseCMS(s.Contents)
	if err != nil {
		c.problem("signature %q: %v", name, err)
		return nil
	}
	signer := target{"signature " + q(name), cms.Signer, cms.Certs, c.now()}
	if cms.Token == nil {
		return []target{signer}
	}
	tok, err := pdfsig.ParseToken(cms.Token, append(slices.Clone(cms.Certs), c.pool.certs...))
	if err != nil {
		c.problem("signature %q timestamp: %v", name, err)
		return []target{signer}
	}
	signer.ref = tok.Time
	return []target{signer, {"signature timestamp of " + q(name), tok.Signer, tok.Certs, tok.Time}}
}

func q(s string) string { return fmt.Sprintf("%q", s) }

func (c *collector) collect(ctx context.Context, t target) {
	for _, x := range t.extra {
		c.pool.add(x)
	}
	chain := c.chain(ctx, t)
	for _, x := range chain {
		c.addCert(x)
	}
	for i := 0; i+1 < len(chain); i++ {
		c.status(ctx, t, chain[i], chain[i+1])
	}
}

// chain returns the chain from t.cert up to a self-signed certificate, as
// far as it can be found.
func (c *collector) chain(ctx context.Context, t target) []*x509.Certificate {
	chain := []*x509.Certificate{t.cert}
	for cur := t.cert; !evidence.SelfSigned(cur); {
		if len(chain) >= maxChain {
			c.problem("%s: chain longer than %d certificates", t.what, maxChain)
			return chain
		}
		issuer := c.pool.issuer(cur)
		if issuer == nil {
			issuer = c.fetchIssuer(ctx, t, cur)
		}
		if issuer == nil {
			return chain
		}
		if slices.ContainsFunc(chain, issuer.Equal) {
			c.problem("%s: certificate chain loops at %s", t.what, issuer.Subject)
			return chain
		}
		chain = append(chain, issuer)
		cur = issuer
	}
	return chain
}

func (c *collector) fetchIssuer(ctx context.Context, t target, cur *x509.Certificate) *x509.Certificate {
	var why []string
	for _, u := range cur.IssuingCertificateURL {
		b, err := c.f.get(ctx, u)
		if err != nil {
			why = append(why, err.Error())
			continue
		}
		certs, err := parseCerts(b)
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", u, err))
			continue
		}
		for _, x := range certs {
			c.pool.add(x)
		}
		if issuer := c.pool.issuer(cur); issuer != nil {
			c.f.keep(http.MethodGet, u, nil, b, issuerTTL)
			return issuer
		}
		why = append(why, u+": not the issuer")
	}
	if len(why) == 0 {
		why = []string{"no AIA caIssuers address"}
	}
	c.problem("%s: issuer of %s not found: %v", t.what, cur.Subject, why)
	return nil
}

// status finds a revocation answer for cert at t.ref, and reports it.
func (c *collector) status(ctx context.Context, t target, cert, issuer *x509.Certificate) {
	if evidence.NeedsNoCheck(cert) {
		return
	}
	key := string(cert.Raw) + t.ref.String()
	if c.done[key] {
		return
	}
	c.done[key] = true
	a, why := c.answer(ctx, cert, issuer, t.ref, true)
	if a.State == evidence.Unknown {
		c.problem("%s: no revocation status for %s: %v", t.what, cert.Subject, why)
		return
	}
	c.verdict(t, cert, a)
}

// answer finds an acceptable revocation answer for cert at ref: from the
// DSS if it holds one, else from OCSP, else from a CRL, and adds what it
// used to the output. delegated says whether a delegated OCSP responder may
// answer; it may not about a delegated responder's own status. A delegated
// responder without id-pkix-ocsp-nocheck is accepted once its own status
// is found.
func (c *collector) answer(ctx context.Context, cert, issuer *x509.Certificate, ref time.Time, delegated bool) (evidence.Answer, []string) {
	if a, _ := c.dssPool.Status(cert, issuer, ref); a.State != evidence.Unknown && c.suitable(a) == nil {
		return a, nil
	}
	var why []string
	req, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		why = append(why, err.Error())
	}
	for _, u := range cert.OCSPServer {
		if err != nil {
			break
		}
		b, ferr := c.f.postOCSP(ctx, u, req)
		if ferr != nil {
			why = append(why, ferr.Error())
			continue
		}
		a, cerr := evidence.CheckOCSP(cert, issuer, b, ref)
		if cerr == nil {
			cerr = c.suitable(a)
		}
		if cerr == nil && a.Responder != nil {
			switch {
			case !delegated:
				cerr = errors.New("a delegated responder cannot vouch for a delegated responder")
			case !evidence.NeedsNoCheck(a.Responder):
				ra, rwhy := c.answer(ctx, a.Responder, issuer, a.ProducedAt, false)
				cerr = evidence.ResponderVerdict(a.Responder, ra, rwhy)
			}
		}
		if cerr != nil {
			why = append(why, fmt.Sprintf("%s: %v", u, cerr))
			continue
		}
		c.f.keep(http.MethodPost, u, req, b, answerTTL(a.NextUpdate, c.now()))
		c.addOCSP(b)
		if a.Responder != nil {
			c.addCert(a.Responder)
		}
		return a, nil
	}
	for _, u := range cert.CRLDistributionPoints {
		b, ferr := c.f.get(ctx, u)
		if ferr != nil {
			why = append(why, ferr.Error())
			continue
		}
		crl, perr := x509.ParseRevocationList(b)
		if perr != nil {
			why = append(why, fmt.Sprintf("%s: %v", u, perr))
			continue
		}
		a, cerr := evidence.CheckCRL(cert, issuer, crl, ref)
		if cerr == nil {
			cerr = c.suitable(a)
		}
		if cerr != nil {
			why = append(why, fmt.Sprintf("%s: %v", u, cerr))
			continue
		}
		c.f.keep(http.MethodGet, u, nil, b, answerTTL(a.NextUpdate, c.now()))
		c.addCRL(b)
		return a, nil
	}
	if len(why) == 0 {
		why = []string{"no OCSP or CRL address"}
	}
	return evidence.Answer{}, why
}

// suitable checks the answer's signature algorithm against the policy, now.
func (c *collector) suitable(a evidence.Answer) error {
	return c.algs(suite.FromX509(a.SigAlg, a.SignerKey), c.now())
}

func (c *collector) verdict(t target, cert *x509.Certificate, a evidence.Answer) {
	if a.State == evidence.Revoked {
		c.report.Revoked = append(c.report.Revoked, fmt.Sprintf("%s: %s revoked at %s (%s)",
			t.what, cert.Subject, a.RevokedAt.UTC().Format(time.RFC3339), a.Kind))
	}
}

func (c *collector) fresh(b []byte) bool {
	d := sha256.Sum256(b)
	if c.added[d] {
		return false
	}
	c.added[d] = true
	return true
}

func (c *collector) addCert(x *x509.Certificate) {
	if slices.ContainsFunc(c.dssPool.Certs(), x.Equal) {
		return
	}
	if c.fresh(x.Raw) {
		c.out.Certs = append(c.out.Certs, x.Raw)
	}
}

func (c *collector) addOCSP(b []byte) {
	if c.fresh(b) {
		c.out.OCSPs = append(c.out.OCSPs, b)
	}
}

func (c *collector) addCRL(b []byte) {
	if c.fresh(b) {
		c.out.CRLs = append(c.out.CRLs, b)
	}
}

// certSet is the certificates known to a collection.
type certSet struct{ certs []*x509.Certificate }

func (s *certSet) add(c *x509.Certificate) {
	if !slices.ContainsFunc(s.certs, c.Equal) {
		s.certs = append(s.certs, c)
	}
}

func (s *certSet) issuer(c *x509.Certificate) *x509.Certificate {
	for _, x := range s.certs {
		if evidence.IsIssuer(x, c) && !bytes.Equal(x.Raw, c.Raw) {
			return x
		}
	}
	return nil
}
