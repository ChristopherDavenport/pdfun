package suite

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	before, after := date(2028, 12, 31), date(2029, 1, 1)
	tests := []struct {
		a      Algorithm
		at     time.Time
		wantOK bool
	}{
		{Algorithm{Digest: crypto.SHA256, Key: x509.ECDSA, Bits: 256}, date(2100, 1, 1), true},
		{Algorithm{Digest: crypto.SHA256, Key: x509.ECDSA, Bits: 224}, date(2021, 9, 30), true},
		{Algorithm{Digest: crypto.SHA256, Key: x509.ECDSA, Bits: 224}, date(2021, 10, 1), false},
		{Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 4096}, before, true},
		{Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 4096}, after, false},
		{Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 3072, PSS: true}, date(2100, 1, 1), true},
		{Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 2048, PSS: true}, after, false},
		{Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 1024}, date(2019, 9, 30), true},
		{Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 512}, date(2000, 1, 1), false},
		{Algorithm{Digest: crypto.SHA1, Key: x509.RSA, Bits: 2048}, date(2012, 7, 31), true},
		{Algorithm{Digest: crypto.SHA1, Key: x509.RSA, Bits: 2048}, date(2012, 8, 1), false},
		{Algorithm{Digest: crypto.SHA224, Key: x509.ECDSA, Bits: 384}, after, false},
		{Algorithm{Digest: crypto.SHA512, Key: x509.Ed25519, Bits: 256}, before, false},
		{Algorithm{Digest: 0, Key: x509.ECDSA, Bits: 256}, before, false},
	}
	for _, tt := range tests {
		if err := Default(tt.a, tt.at); (err == nil) != tt.wantOK {
			t.Errorf("%s at %s: err = %v, want ok %v", tt.a, tt.at.Format(time.DateOnly), err, tt.wantOK)
		}
	}
}

func TestDescribe(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		pub  any
		key  x509.PublicKeyAlgorithm
		bits int
	}{
		{&ec.PublicKey, x509.ECDSA, 384},
		{&rk.PublicKey, x509.RSA, 2048},
		{ed, x509.Ed25519, 256},
		{"no key", x509.UnknownPublicKeyAlgorithm, 0},
		{nil, x509.UnknownPublicKeyAlgorithm, 0},
	} {
		if key, bits := KeyOf(tt.pub); key != tt.key || bits != tt.bits {
			t.Errorf("KeyOf(%T) = %v, %d; want %v, %d", tt.pub, key, bits, tt.key, tt.bits)
		}
	}

	for _, tt := range []struct {
		sig  x509.SignatureAlgorithm
		pub  any
		want Algorithm
	}{
		{x509.ECDSAWithSHA384, &ec.PublicKey, Algorithm{Digest: crypto.SHA384, Key: x509.ECDSA, Bits: 384}},
		{x509.SHA256WithRSA, &rk.PublicKey, Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 2048}},
		{x509.SHA512WithRSAPSS, &rk.PublicKey, Algorithm{Digest: crypto.SHA512, Key: x509.RSA, Bits: 2048, PSS: true}},
		{x509.SHA1WithRSA, &rk.PublicKey, Algorithm{Digest: crypto.SHA1, Key: x509.RSA, Bits: 2048}},
		{x509.MD5WithRSA, &rk.PublicKey, Algorithm{Digest: crypto.MD5, Key: x509.RSA, Bits: 2048}},
		// No digest to name: the policy refuses a digest of 0.
		{x509.PureEd25519, ed, Algorithm{Key: x509.Ed25519, Bits: 256}},
		{x509.UnknownSignatureAlgorithm, &ec.PublicKey, Algorithm{Key: x509.ECDSA, Bits: 384}},
	} {
		got := FromX509(tt.sig, tt.pub)
		if got != tt.want {
			t.Errorf("FromX509(%v) = %+v, want %+v", tt.sig, got, tt.want)
		}
		if got.Digest == 0 && Default(got, date(2026, 1, 1)) == nil {
			t.Errorf("FromX509(%v): suitable without a known digest", tt.sig)
		}
	}

	var (
		sha256OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
		sha1OID    = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
		rsaOID     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
		pssOID     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
		ecdsa256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
		unknownOID = asn1.ObjectIdentifier{1, 2, 3, 4}
	)
	for _, tt := range []struct {
		digest, sig asn1.ObjectIdentifier
		pub         any
		want        Algorithm
	}{
		{sha256OID, ecdsa256, &ec.PublicKey, Algorithm{Digest: crypto.SHA256, Key: x509.ECDSA, Bits: 384}},
		{sha256OID, rsaOID, &rk.PublicKey, Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 2048}},
		{sha256OID, pssOID, &rk.PublicKey, Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 2048, PSS: true}},
		{sha1OID, rsaOID, &rk.PublicKey, Algorithm{Digest: crypto.SHA1, Key: x509.RSA, Bits: 2048}},
		{unknownOID, rsaOID, &rk.PublicKey, Algorithm{Key: x509.RSA, Bits: 2048}},
		{nil, nil, nil, Algorithm{}},
		// The signature is made with SHA-1 whatever digestAlgorithm says.
		{sha256OID, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, &rk.PublicKey, Algorithm{Key: x509.RSA, Bits: 2048}},
		{sha1OID, ecdsa256, &ec.PublicKey, Algorithm{Key: x509.ECDSA, Bits: 384}},
		{sha256OID, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, &rk.PublicKey, Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: 2048}},
	} {
		if got := FromCMS(tt.digest, tt.sig, tt.pub); got != tt.want {
			t.Errorf("FromCMS(%v, %v) = %+v, want %+v", tt.digest, tt.sig, got, tt.want)
		}
	}
}
