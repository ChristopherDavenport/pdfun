// Package signtest signs test files with this library's signer (package
// sign) and pdftest's PKI. It is apart from pdftest, which the packages
// sign is built on test with.
package signtest

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/tsa"
)

// Sign signs in as p's leaf, embedding the intermediate: B-T when
// timestamp is set, else B-B, and a certification signature when certify
// is set.
func Sign(t testing.TB, p *pdftest.PKI, in []byte, timestamp bool, certify sign.Permission) []byte {
	t.Helper()
	opts := sign.Options{Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, Certify: certify}
	if timestamp {
		opts.Timestamp = tsa.New(nil, p.TSAURL)
	}
	out, err := sign.SignBytes(context.Background(), in, opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return out
}
