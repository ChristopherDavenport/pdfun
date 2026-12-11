package sign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// The CAdES signature PAdES uses (ETSI EN 319 142-1, 6.3; EN 319 122-1):
// a DER-encoded, detached CMS SignedData (RFC 5652) with one signer, whose
// signed attributes are content-type (id-data), message-digest and ESS
// signing-certificate-v2, and no signing-time, which the signature
// dictionary's /M gives instead. A signature timestamp, for B-T, is an
// unsigned attribute over the signature value.

var (
	oidData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningCertV2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidTimestampToken  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidRSAPSS          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
)

// randReader is the randomness for signing.
var randReader io.Reader = rand.Reader

// algorithms returns the digest algorithm's OID and the DER-encoded
// AlgorithmIdentifier of the signature algorithm for a key and digest. pss
// selects RSASSA-PSS for an RSA key (RFC 4055), with MGF1 over the same
// digest and a salt as long as it.
func algorithms(pub crypto.PublicKey, h crypto.Hash, pss bool) (digest asn1.ObjectIdentifier, sigAlg []byte, err error) {
	digests := map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA256: oidSHA256, crypto.SHA384: oidSHA384, crypto.SHA512: oidSHA512}
	digest, ok := digests[h]
	if !ok {
		return nil, nil, fmt.Errorf("digest %v not supported; use SHA-256, SHA-384 or SHA-512", h)
	}
	var b cryptobyte.Builder
	switch pub.(type) {
	case *ecdsa.PublicKey:
		if pss {
			return nil, nil, errors.New("RSASSA-PSS needs an RSA key")
		}
		algID(&b, map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA256: oidECDSAWithSHA256, crypto.SHA384: oidECDSAWithSHA384, crypto.SHA512: oidECDSAWithSHA512}[h], false)
	case *rsa.PublicKey:
		if !pss {
			algID(&b, map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA256: oidSHA256WithRSA, crypto.SHA384: oidSHA384WithRSA, crypto.SHA512: oidSHA512WithRSA}[h], true)
			break
		}
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oidRSAPSS)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // RSASSA-PSS-params
				explicit := func(tag uint8, f func(*cryptobyte.Builder)) {
					b.AddASN1(cbasn1.Tag(tag).Constructed().ContextSpecific(), f)
				}
				explicit(0, func(b *cryptobyte.Builder) { algID(b, digest, true) })
				explicit(1, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1ObjectIdentifier(oidMGF1)
						algID(b, digest, true)
					})
				})
				explicit(2, func(b *cryptobyte.Builder) { b.AddASN1Int64(int64(h.Size())) })
			})
		})
	default:
		return nil, nil, fmt.Errorf("key type %T not supported; use ECDSA or RSA", pub)
	}
	sigAlg, err = b.Bytes()
	return digest, sigAlg, err
}

// algID appends an AlgorithmIdentifier.
func algID(b *cryptobyte.Builder, oid asn1.ObjectIdentifier, null bool) {
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oid)
		if null {
			b.AddASN1NULL()
		}
	})
}

// attribute returns a DER Attribute with one value.
func attribute(oid asn1.ObjectIdentifier, value func(*cryptobyte.Builder)) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oid)
		b.AddASN1(cbasn1.SET, value)
	})
	return b.Bytes()
}

// derSet returns the contents of a DER SET OF: its elements sorted by
// their encodings (X.690, 11.6).
func derSet(elems [][]byte) []byte {
	sorted := slices.Clone(elems)
	slices.SortFunc(sorted, bytes.Compare)
	return bytes.Join(sorted, nil)
}

// signer is what makes one CAdES signature.
type signer struct {
	cert  *x509.Certificate
	chain []*x509.Certificate
}

// signedAttributes returns the DER-encoded signed attributes, as the SET OF
// that is signed.
func (s *signer) signedAttributes(digest []byte) ([]byte, error) {
	ct, err := attribute(oidContentType, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidData) })
	if err != nil {
		return nil, err
	}
	md, err := attribute(oidMessageDigest, func(b *cryptobyte.Builder) { b.AddASN1OctetString(digest) })
	if err != nil {
		return nil, err
	}
	certHash := sha256.Sum256(s.cert.Raw)
	sc, err := attribute(oidSigningCertV2, func(b *cryptobyte.Builder) {
		// SigningCertificateV2 { certs SEQUENCE OF ESSCertIDv2 }; ESSCertIDv2
		// { hashAlgorithm DEFAULT SHA-256 (omitted), certHash, issuerSerial }.
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1OctetString(certHash[:])
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // IssuerSerial
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // GeneralNames
							b.AddASN1(cbasn1.Tag(4).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { // directoryName
								b.AddBytes(s.cert.RawIssuer)
							})
						})
						b.AddASN1BigInt(s.cert.SerialNumber)
					})
				})
			})
		})
	})
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) { b.AddBytes(derSet([][]byte{ct, md, sc})) })
	return b.Bytes()
}

// assemble encodes the ContentInfo. attrs is the signed attributes' SET
// OF, which goes in as [0] IMPLICIT, and sigAlg the signature algorithm's
// AlgorithmIdentifier.
func (s *signer) assemble(attrs, value, token []byte, digestOID asn1.ObjectIdentifier, sigAlg []byte) ([]byte, error) {
	var unsigned []byte
	if token != nil {
		a, err := attribute(oidTimestampToken, func(b *cryptobyte.Builder) { b.AddBytes(token) })
		if err != nil {
			return nil, err
		}
		unsigned = a
	}
	certs := [][]byte{s.cert.Raw}
	for _, c := range s.chain {
		if !c.Equal(s.cert) && !slices.ContainsFunc(certs, func(b []byte) bool { return bytes.Equal(b, c.Raw) }) {
			certs = append(certs, c.Raw)
		}
	}
	signedAttrs := cryptobyte.String(attrs)
	var inner cryptobyte.String
	if !signedAttrs.ReadASN1(&inner, cbasn1.SET) {
		return nil, errors.New("signed attributes are not a SET")
	}

	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // ContentInfo
		b.AddASN1ObjectIdentifier(oidSignedData)
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // SignedData
				b.AddASN1Int64(1)
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) { algID(b, digestOID, false) })
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidData) })
				b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
					b.AddBytes(derSet(certs))
				})
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // SignerInfo
						b.AddASN1Int64(1)
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // IssuerAndSerialNumber
							b.AddBytes(s.cert.RawIssuer)
							b.AddASN1BigInt(s.cert.SerialNumber)
						})
						algID(b, digestOID, false)
						b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
							b.AddBytes(inner)
						})
						b.AddBytes(sigAlg)
						b.AddASN1OctetString(value)
						if unsigned != nil {
							b.AddASN1(cbasn1.Tag(1).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
								b.AddBytes(unsigned)
							})
						}
					})
				})
			})
		})
	})
	return b.Bytes()
}
