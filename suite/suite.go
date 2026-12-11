// Package suite decides whether cryptographic algorithms are suitable at a
// given time (ETSI TS 119 312, TS 119 322), as long-term validation needs:
// a signature counts only if its algorithms were suitable when its
// existence was proven.
package suite

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"
)

// Algorithm is how something was signed: a CMS signature, a timestamp
// token, a certificate, an OCSP response or a CRL.
type Algorithm struct {
	Digest crypto.Hash // 0 when unknown
	Key    x509.PublicKeyAlgorithm
	Bits   int  // RSA modulus, or the curve's size
	PSS    bool // RSASSA-PSS rather than PKCS #1 v1.5
}

func (a Algorithm) String() string {
	key := a.Key.String()
	if a.PSS {
		key = "RSA-PSS"
	}
	d := "unknown digest"
	if a.Digest != 0 {
		d = a.Digest.String()
	}
	return fmt.Sprintf("%s with %s, %d-bit key", key, d, a.Bits)
}

// Policy returns nil when a is suitable at time at, and why not
// otherwise. An algorithm only has to be suitable when its use is proven:
// at the signature timestamp's time for a signature, and for a timestamp
// or revocation data at the time of the document timestamp that covers
// it, or now.
type Policy func(a Algorithm, at time.Time) error

func date(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// Date returns midnight UTC on the given day.
func Date(y int, m time.Month, d int) time.Time { return date(y, m, d) }

// Never and forever, for the tables below.
var (
	never   = time.Time{}.Add(1)
	forever = time.Time{}
)

// digestEnds is when each digest stops being suitable (forever: no end).
var digestEnds = map[crypto.Hash]time.Time{
	crypto.MD5:      date(2004, 8, 1),
	crypto.SHA1:     date(2012, 8, 1),
	crypto.SHA224:   date(2029, 1, 1),
	crypto.SHA256:   forever,
	crypto.SHA384:   forever,
	crypto.SHA512:   forever,
	crypto.SHA3_256: forever,
	crypto.SHA3_384: forever,
	crypto.SHA3_512: forever,
}

// keyEnd is one row of a key-size table: keys of at least Bits are
// suitable until End.
type keyEnd struct {
	Bits int
	End  time.Time
}

var (
	rsaPKCS1Ends = []keyEnd{{1900, date(2029, 1, 1)}, {1024, date(2019, 10, 1)}, {786, date(2010, 8, 1)}}
	rsaPSSEnds   = []keyEnd{{3000, forever}, {1900, date(2029, 1, 1)}, {1024, date(2019, 10, 1)}, {786, date(2010, 8, 1)}}
	ecdsaEnds    = []keyEnd{{256, forever}, {224, date(2021, 10, 1)}, {160, date(2012, 8, 1)}}
)

// Default is the cryptographic suite of EU DSS 6.3
// (dss-crypto-suite.xml, from ETSI TS 119 312 and 119 322, issued
// 2024-10-13), for the algorithms Go verifies: a signature is suitable
// until the earlier of its digest's and its key's end. Algorithms the
// suite does not list, such as Ed25519 and ML-DSA, are not suitable, as in
// DSS; supply a policy of your own to accept them.
func Default(a Algorithm, at time.Time) error {
	dEnd, ok := digestEnds[a.Digest]
	if !ok {
		return fmt.Errorf("%s: digest not in the algorithm policy", a)
	}
	var table []keyEnd
	switch {
	case a.Key == x509.RSA && a.PSS:
		table = rsaPSSEnds
	case a.Key == x509.RSA:
		table = rsaPKCS1Ends
	case a.Key == x509.ECDSA:
		table = ecdsaEnds
	default:
		return fmt.Errorf("%s: not in the algorithm policy", a)
	}
	kEnd := never
	for _, row := range table {
		if a.Bits >= row.Bits {
			kEnd = row.End
			break
		}
	}
	if kEnd.Equal(never) {
		return fmt.Errorf("%s: key too small for the algorithm policy", a)
	}
	for _, end := range []time.Time{dEnd, kEnd} {
		if !end.Equal(forever) && !at.Before(end) {
			return fmt.Errorf("%s: not suitable after %s (checked at %s)", a, end.Format(time.DateOnly), at.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// KeyOf describes a public key: its algorithm and size in bits.
func KeyOf(pub any) (x509.PublicKeyAlgorithm, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return x509.RSA, k.N.BitLen()
	case *ecdsa.PublicKey:
		return x509.ECDSA, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return x509.Ed25519, 256
	}
	return x509.UnknownPublicKeyAlgorithm, 0
}

// FromX509 describes a signature made with sig by the key pub.
func FromX509(sig x509.SignatureAlgorithm, pub any) Algorithm {
	key, bits := KeyOf(pub)
	a := Algorithm{Key: key, Bits: bits}
	switch sig {
	case x509.MD5WithRSA:
		a.Digest = crypto.MD5
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		a.Digest = crypto.SHA1
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.DSAWithSHA256:
		a.Digest = crypto.SHA256
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384:
		a.Digest = crypto.SHA384
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512:
		a.Digest = crypto.SHA512
	case x509.SHA256WithRSAPSS:
		a.Digest, a.PSS = crypto.SHA256, true
	case x509.SHA384WithRSAPSS:
		a.Digest, a.PSS = crypto.SHA384, true
	case x509.SHA512WithRSAPSS:
		a.Digest, a.PSS = crypto.SHA512, true
	}
	return a
}

var (
	digestOIDs = map[string]crypto.Hash{
		"1.2.840.113549.2.5":      crypto.MD5,
		"1.3.14.3.2.26":           crypto.SHA1,
		"2.16.840.1.101.3.4.2.4":  crypto.SHA224,
		"2.16.840.1.101.3.4.2.1":  crypto.SHA256,
		"2.16.840.1.101.3.4.2.2":  crypto.SHA384,
		"2.16.840.1.101.3.4.2.3":  crypto.SHA512,
		"2.16.840.1.101.3.4.2.8":  crypto.SHA3_256,
		"2.16.840.1.101.3.4.2.9":  crypto.SHA3_384,
		"2.16.840.1.101.3.4.2.10": crypto.SHA3_512,
	}
	// Signature algorithms that name the digest they sign with.
	signatureDigests = map[string]crypto.Hash{
		"1.2.840.113549.1.1.4":  crypto.MD5,    // md5WithRSAEncryption
		"1.2.840.113549.1.1.5":  crypto.SHA1,   // sha1WithRSAEncryption
		"1.3.14.3.2.29":         crypto.SHA1,   // sha-1WithRSAEncryption (OIW)
		"1.2.840.113549.1.1.14": crypto.SHA224, // sha224WithRSAEncryption
		"1.2.840.113549.1.1.11": crypto.SHA256, // sha256WithRSAEncryption
		"1.2.840.113549.1.1.12": crypto.SHA384, // sha384WithRSAEncryption
		"1.2.840.113549.1.1.13": crypto.SHA512, // sha512WithRSAEncryption
		"1.2.840.10045.4.1":     crypto.SHA1,   // ecdsa-with-SHA1
		"1.2.840.10045.4.3.1":   crypto.SHA224, // ecdsa-with-SHA224
		"1.2.840.10045.4.3.2":   crypto.SHA256, // ecdsa-with-SHA256
		"1.2.840.10045.4.3.3":   crypto.SHA384, // ecdsa-with-SHA384
		"1.2.840.10045.4.3.4":   crypto.SHA512, // ecdsa-with-SHA512
	}
	oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

// FromCMS describes a CMS signer's signature by the key pub, from the OIDs
// of its SignerInfo digestAlgorithm and signatureAlgorithm. A signature
// algorithm naming a digest (sha256WithRSAEncryption) must name the same
// one: when it names another, the signature is made with a digest the
// digestAlgorithm does not tell of, and Digest is 0, which no policy
// should accept.
func FromCMS(digest, signature asn1.ObjectIdentifier, pub any) Algorithm {
	key, bits := KeyOf(pub)
	d := digestOIDs[digest.String()] // 0 when unknown
	if named, ok := signatureDigests[signature.String()]; ok && named != d {
		d = 0
	}
	return Algorithm{Digest: d, Key: key, Bits: bits, PSS: signature.Equal(oidRSAPSS)}
}
