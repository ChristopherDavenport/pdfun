package ltv

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/digitorus/pkcs7"
)

// ErrPrivateAddress is returned for a lookup that would connect to a
// loopback, private, link-local or otherwise non-public address.
var ErrPrivateAddress = errors.New("refusing to connect to a non-public address")

// NewClient returns an HTTP client for validation lookups. The addresses in
// certificates (AIA, OCSP, CRL distribution points) are chosen by whoever
// made the certificate, so unless allowPrivate is set the client refuses
// to connect to addresses that are not public. The check is made on the
// address actually dialled, after DNS resolution and on every redirect.
func NewClient(allowPrivate bool) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !allowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !public(ap.Addr()) {
				return fmt.Errorf("%w: %s", ErrPrivateAddress, ap.Addr())
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext:           d.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to %s scheme", req.URL.Scheme)
			}
			return nil
		},
	}
}

func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a) && // carrier-grade NAT
		!netip.MustParsePrefix("64:ff9b::/96").Contains(a) // NAT64, which reaches IPv4 inside
}

// Cache keeps fetched issuer certificates and revocation answers across
// calls, so a service handling many documents does not ask the same CA
// again for each. It is safe for concurrent use; the zero value is not
// usable, use NewCache. Issuers are kept for a day. Revocation answers are
// kept for at most ten minutes and never past their next update, and are
// checked again each time they are used.
type Cache struct {
	mu  sync.Mutex
	m   map[string]cacheEntry
	now func() time.Time
}

type cacheEntry struct {
	body  []byte
	until time.Time
}

const (
	issuerTTL    = 24 * time.Hour
	maxAnswerTTL = 10 * time.Minute
	maxCached    = 4096
)

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{m: map[string]cacheEntry{}, now: time.Now} }

func (c *Cache) get(key string) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || !c.now().Before(e.until) {
		delete(c.m, key)
		return nil, false
	}
	return e.body, true
}

func (c *Cache) put(key string, body []byte, ttl time.Duration) {
	if c == nil || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if len(c.m) >= maxCached {
		for k, e := range c.m {
			if !now.Before(e.until) {
				delete(c.m, k)
			}
		}
	}
	if len(c.m) >= maxCached {
		for k := range c.m { // full of live entries: drop one
			delete(c.m, k)
			break
		}
	}
	c.m[key] = cacheEntry{body: body, until: now.Add(ttl)}
}

// answerTTL is how long a revocation answer may be cached.
func answerTTL(nextUpdate, now time.Time) time.Duration {
	if nextUpdate.IsZero() {
		return 0
	}
	return min(maxAnswerTTL, nextUpdate.Sub(now))
}

// fetcher makes the lookups of one call, within its limits, and remembers
// what it fetched.
type fetcher struct {
	client   *http.Client
	maxBytes int64
	left     int
	cache    map[string]result // this call's lookups, failures included
	shared   *Cache            // accepted answers, across calls
}

type result struct {
	body []byte
	err  error
}

var errBudget = errors.New("lookup budget spent")

func (f *fetcher) get(ctx context.Context, rawURL string) ([]byte, error) {
	return f.do(ctx, http.MethodGet, rawURL, "", nil)
}

func (f *fetcher) postOCSP(ctx context.Context, rawURL string, req []byte) ([]byte, error) {
	return f.do(ctx, http.MethodPost, rawURL, "application/ocsp-request", req)
}

func fetchKey(method, rawURL string, body []byte) string {
	return method + " " + rawURL + " " + string(body)
}

// keep records in the shared cache a response that was accepted.
func (f *fetcher) keep(method, rawURL string, body, resp []byte, ttl time.Duration) {
	f.shared.put(fetchKey(method, rawURL, body), resp, ttl)
}

func (f *fetcher) do(ctx context.Context, method, rawURL, contentType string, body []byte) ([]byte, error) {
	key := fetchKey(method, rawURL, body)
	if r, ok := f.cache[key]; ok {
		return r.body, r.err
	}
	if b, ok := f.shared.get(key); ok {
		return b, nil
	}
	b, err := f.fetch(ctx, method, rawURL, contentType, body)
	if !errors.Is(err, errBudget) && ctx.Err() == nil {
		f.cache[key] = result{b, err}
	}
	return b, err
}

func (f *fetcher) fetch(ctx context.Context, method, rawURL, contentType string, body []byte) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s: only http and https are fetched", rawURL)
	}
	if f.left <= 0 {
		return nil, errBudget
	}
	f.left--
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%s: HTTP %s", rawURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rawURL, err)
	}
	if int64(len(b)) > f.maxBytes {
		return nil, fmt.Errorf("%s: response larger than %d bytes", rawURL, f.maxBytes)
	}
	return b, nil
}

// parseCerts parses what an AIA caIssuers address serves: a DER
// certificate, a certs-only PKCS #7 (.p7c), or PEM.
func parseCerts(b []byte) ([]*x509.Certificate, error) {
	if c, err := x509.ParseCertificate(b); err == nil {
		return []*x509.Certificate{c}, nil
	}
	if p7, err := pkcs7.Parse(b); err == nil && len(p7.Certificates) > 0 {
		return p7.Certificates, nil
	}
	var out []*x509.Certificate
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate in response")
	}
	return out, nil
}
