package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/christopherdavenport/pdfun/suite"
)

// ErrUnsuitable is returned by Suitable, wrapped with the reason.
var ErrUnsuitable = errors.New("certificate is not suitable for signing documents")

// Extensions and key purposes Suitable looks for.
var (
	oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

	// Key purposes for signing documents that crypto/x509 has no name for.
	oidDocumentSigning   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}       // id-kp-documentSigning, RFC 9336
	oidMSDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 12} // Microsoft document signing
	oidAdobeAuthenticDoc = asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 5}       // Adobe authentic documents trust
)

// Suitable reports whether cert can be used to sign a document at the time
// at. It returns nil when
//
//   - cert is an end-entity certificate: not a CA by its basic
//     constraints, and without the keyCertSign usage;
//   - at is within its validity period;
//   - its key usage, when it has the extension, includes digitalSignature
//     or contentCommitment (nonRepudiation), as ETSI EN 319 412-2, 4.3.2,
//     requires of a certificate for signatures;
//   - its extended key usage, when it has the extension, does not exclude
//     signing documents: it lists anyExtendedKeyUsage, emailProtection,
//     clientAuth, id-kp-documentSigning (1.3.6.1.5.5.7.3.36, RFC 9336),
//     Microsoft's document signing (1.3.6.1.4.1.311.10.3.12) or Adobe's
//     authentic documents trust (1.2.840.113583.1.1.5). A certificate that
//     lists only other purposes, such as serverAuth, codeSigning,
//     timeStamping or OCSPSigning, is refused;
//   - policy accepts its public key at that time: for an ECDSA key with
//     the digest package sign chooses for its curve (SHA-256, or SHA-384
//     and SHA-512 for P-384 and P-521), for an RSA key with SHA-256 and
//     either PKCS #1 v1.5 or RSASSA-PSS. A nil policy is suite.Default.
//
// Otherwise the error wraps ErrUnsuitable and says which of these failed.
//
// An RSA key may be accepted for RSASSA-PSS alone, as suite.Default does
// for keys of 3000 bits and more from 2029: check the algorithm the
// signature will use with the same policy.
//
// Suitable does not build a chain or check revocation: packages ltv and
// verify do. It reads no qualified certificate statements either: see
// Read.
func Suitable(cert *x509.Certificate, at time.Time, policy suite.Policy) error {
	if cert == nil {
		return unsuitable("no certificate")
	}
	if policy == nil {
		policy = suite.Default
	}
	if cert.BasicConstraintsValid && cert.IsCA {
		return unsuitable("it is a CA certificate")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		return unsuitable("its key usage includes keyCertSign, which is a CA's")
	}
	if at.Before(cert.NotBefore) {
		return unsuitable("it is not valid before %s (checked at %s)", stamp(cert.NotBefore), stamp(at))
	}
	if at.After(cert.NotAfter) {
		return unsuitable("it expired at %s (checked at %s)", stamp(cert.NotAfter), stamp(at))
	}

	// crypto/x509 does not say whether the extension is there; a
	// certificate assembled by hand has no Extensions, only the bits.
	hasUsage := cert.KeyUsage != 0
	for _, ext := range cert.Extensions {
		hasUsage = hasUsage || ext.Id.Equal(oidKeyUsage)
	}
	if hasUsage && cert.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return unsuitable("its key usage includes neither digitalSignature nor contentCommitment (nonRepudiation)")
	}

	if len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) > 0 && !signsDocuments(cert) {
		return unsuitable("its extended key usage does not include signing documents")
	}

	key, bits := suite.KeyOf(cert.PublicKey)
	alg := suite.Algorithm{Digest: digestFor(cert.PublicKey), Key: key, Bits: bits}
	err := policy(alg, at)
	if err != nil && key == x509.RSA {
		pss := alg
		pss.PSS = true
		if policy(pss, at) == nil {
			err = nil
		}
	}
	if err != nil {
		return fmt.Errorf("%w: its public key: %w", ErrUnsuitable, err)
	}
	return nil
}

// signsDocuments reports whether one of the certificate's extended key
// usages allows signing documents.
func signsDocuments(cert *x509.Certificate) bool {
	for _, u := range cert.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageAny, x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageClientAuth:
			return true
		}
	}
	for _, u := range cert.UnknownExtKeyUsage {
		if u.Equal(oidDocumentSigning) || u.Equal(oidMSDocumentSigning) || u.Equal(oidAdobeAuthenticDoc) {
			return true
		}
	}
	return false
}

// digestFor is the digest package sign uses with a key when its options
// name none.
func digestFor(pub any) crypto.Hash {
	if k, ok := pub.(*ecdsa.PublicKey); ok {
		switch k.Curve.Params().BitSize {
		case 384:
			return crypto.SHA384
		case 521:
			return crypto.SHA512
		}
	}
	return crypto.SHA256
}

func unsuitable(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsuitable, fmt.Sprintf(format, args...))
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
