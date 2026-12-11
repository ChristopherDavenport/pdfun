package verify

import (
	"crypto/x509"
	"slices"
	"strings"
	"time"

	"github.com/christopherdavenport/pdfun/internal/evidence"
	"github.com/christopherdavenport/pdfun/internal/pdfsig"
)

// level returns the PAdES baseline level of signature o from the structure
// of the file (ETSI EN 319 142-1, 6.3), not from whether it validates. The
// requirements are read as EU DSS 6.3, the EU's reference implementation,
// reads them (PAdESBaselineRequirementsChecker):
//
//   - B-B: SubFilter ETSI.CAdES.detached and /M in the signature
//     dictionary; signed content-type, message-digest and ESS
//     signing-certificate(-v2) attributes; no signing-time attribute and no
//     countersignature.
//   - B-T: a signature timestamp attribute, or a document timestamp in a
//     later revision.
//   - B-LT: the file holds the certificates and revocation data for the
//     signer's chain and for the TSA chain of every timestamp but the last
//     archive timestamp. When there is no signature timestamp and no
//     document timestamp covers another, every timestamp counts.
//   - B-LTA: a document timestamp after a DSS that covers revocation data
//     for each certificate of the signer's chain, and covers either another
//     of the signature's timestamps or some of its own revocation data.
func (v *verifier) level(o *object, objs []*object) Level {
	c := o.cms
	if c == nil || o.sig.SubFilter != "ETSI.CAdES.detached" || !strings.HasPrefix(o.sig.Dict.Key("M").Text(), "D:") ||
		!c.HasSigned(pdfsig.OIDContentType) || !c.HasSigned(pdfsig.OIDMessageDigest) ||
		!(c.HasSigned(pdfsig.OIDSigningCertV2) || c.HasSigned(pdfsig.OIDSigningCert)) ||
		c.HasSigned(pdfsig.OIDSigningTime) || c.CounterSigned {
		return NotPAdES
	}

	// The signature's document timestamps, in order.
	var docTS []*object
	for _, d := range objs {
		if d.sig.DocTimestamp && d.sig.End() > o.sig.End() {
			docTS = append(docTS, d)
		}
	}
	if c.Token == nil && len(docTS) == 0 {
		return BB
	}

	// The timestamps whose material B-LT needs.
	var need []*pdfsig.Token
	if c.Token != nil {
		need = append(need, o.token) // nil when it cannot be read
	}
	needed := docTS
	if len(docTS) > 0 && (c.Token != nil || len(docTS) > 1) {
		needed = docTS[:len(docTS)-1] // all but the last archive timestamp
	}
	for _, d := range needed {
		need = append(need, d.token)
	}

	all := v.pool.With(c.Certs...)
	for _, t := range need {
		if t != nil {
			all = all.With(t.Certs...)
		}
	}
	if !v.hasMaterial(all, o.signer) {
		return BT
	}
	for _, t := range need {
		if t == nil || !v.hasMaterial(all, t.Signer) {
			return BT
		}
	}

	for i, d := range docTS {
		if d.token == nil || !v.afterDSS(d) {
			continue
		}
		covered := v.pool.Until(d.sig.End()).With(all.Certs()...)
		if !v.coversAll(covered, o.signer) {
			continue
		}
		if c.Token != nil || i > 0 || v.coversSome(covered, d.token.Signer) {
			return BLTA
		}
	}
	return BLT
}

// afterDSS reports whether a revision before document timestamp d holds a
// DSS.
func (v *verifier) afterDSS(d *object) bool {
	return slices.ContainsFunc(v.dssAt, func(e int64) bool { return e < d.sig.End() })
}

// link is a certificate that needs revocation data, and its issuer.
type link struct{ cert, issuer *x509.Certificate }

// chainOf returns the certificates of leaf's chain in pool that need
// revocation data: up to a self-signed certificate, or to a trust anchor
// the file need not hold, leaving out those with id-pkix-ocsp-nocheck. It
// returns false when the chain cannot be completed.
func (v *verifier) chainOf(pool *evidence.Pool, leaf *x509.Certificate) ([]link, bool) {
	var links []link
	cur := leaf
	for range 16 {
		if evidence.SelfSigned(cur) {
			return links, true
		}
		issuer, last := pool.Issuer(cur), false
		if issuer == nil {
			if issuer = anchorOf(cur, v.roots); issuer == nil {
				return nil, false
			}
			last = true
		}
		if !evidence.NeedsNoCheck(cur) {
			links = append(links, link{cur, issuer})
		}
		if last {
			return links, true
		}
		cur = issuer
	}
	return nil, false
}

// hasMaterial reports whether pool holds leaf's chain and revocation data
// for each certificate in it that needs some.
func (v *verifier) hasMaterial(pool *evidence.Pool, leaf *x509.Certificate) bool {
	links, ok := v.chainOf(pool, leaf)
	return ok && !slices.ContainsFunc(links, func(l link) bool { return !pool.HasRevocationData(l.cert, l.issuer) })
}

// coversAll is hasMaterial for the material a timestamp covers.
func (v *verifier) coversAll(covered *evidence.Pool, leaf *x509.Certificate) bool {
	return v.hasMaterial(covered, leaf)
}

// coversSome reports whether covered holds revocation data for some
// certificate of leaf's chain, or the chain needs none.
func (v *verifier) coversSome(covered *evidence.Pool, leaf *x509.Certificate) bool {
	links, ok := v.chainOf(v.pool.With(covered.Certs()...), leaf)
	if !ok {
		return false
	}
	return len(links) == 0 || slices.ContainsFunc(links, func(l link) bool { return covered.HasRevocationData(l.cert, l.issuer) })
}

// anchorOf returns the trust anchor that issued c, or nil. It is checked
// while c was valid: expiry is not structure.
func anchorOf(c *x509.Certificate, roots *x509.CertPool) *x509.Certificate {
	chains, err := c.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: c.NotBefore.Add(time.Second),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil || len(chains[0]) != 2 {
		return nil
	}
	return chains[0][1]
}
