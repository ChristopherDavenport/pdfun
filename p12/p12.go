// Package p12 loads a signing key and its certificates from PKCS#12 (.p12 or
// .pfx) data. It reads both legacy and modern files.
package p12

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ErrIncorrectPassword is returned, wrapped, when the password does not open
// the PKCS#12 data. Test for it with errors.Is.
var ErrIncorrectPassword = pkcs12.ErrIncorrectPassword

// Decode reads the private key, its certificate and the other certificates from PKCS#12 data.
//
// The key must be a crypto.Signer. cert is the certificate whose public key
// equals the key's: the first one in the file, as most writers put it, or
// else the first of the others that matches. chain holds the other
// certificates in file order, without cert.
func Decode(data []byte, password string) (key crypto.Signer, cert *x509.Certificate, chain []*x509.Certificate, err error) {
	var priv any
	priv, cert, chain, err = pkcs12.DecodeChain(data, password)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("p12: decode: %w", err)
	}

	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, nil, nil, fmt.Errorf("p12: private key of type %T is not a crypto.Signer", priv)
	}

	eq, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return nil, nil, nil, fmt.Errorf("p12: public key of type %T cannot be compared", signer.Public())
	}
	cert, chain, ok = keyCertificate(eq.Equal, cert, chain)
	if !ok {
		return nil, nil, nil, errors.New("p12: private key does not match any certificate")
	}

	return signer, cert, chain, nil
}

// keyCertificate picks the key's certificate from those of a file, of which
// the library takes the first as the leaf whatever the key is: first, then
// rest. matches reports whether a public key is the key's. It returns that
// certificate and the others in file order, and false when none matches.
func keyCertificate(matches func(crypto.PublicKey) bool, first *x509.Certificate, rest []*x509.Certificate) (*x509.Certificate, []*x509.Certificate, bool) {
	if matches(first.PublicKey) {
		return first, rest, true
	}
	i := slices.IndexFunc(rest, func(c *x509.Certificate) bool { return matches(c.PublicKey) })
	if i < 0 {
		return nil, nil, false
	}
	return rest[i], slices.Concat([]*x509.Certificate{first}, rest[:i], rest[i+1:]), true
}
