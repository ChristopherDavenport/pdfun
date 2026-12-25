package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/internal/incr"
	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/ChristopherDavenport/pdfun/ltv"
	"github.com/ChristopherDavenport/pdfun/sign"
	"github.com/ChristopherDavenport/pdfun/tsa"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// rsaPKI is a PKI whose signer has an RSA key.
func rsaPKI(t *testing.T) *pdftest.PKI {
	t.Helper()
	return pdftest.NewPKIWith(t, pdftest.RSA2048("leaf"))
}

// signRSA signs in as p's leaf with this library's signer: with RSASSA-PSS
// or PKCS #1 v1.5, and with a signature timestamp when timestamp is set.
func signRSA(t *testing.T, p *pdftest.PKI, in []byte, pss bool, digest crypto.Hash, timestamp bool) []byte {
	t.Helper()
	opts := sign.Options{Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, PSS: pss, Digest: digest}
	if timestamp {
		opts.Timestamp = tsa.New(nil, p.TSAURL)
	}
	out, err := sign.SignBytes(context.Background(), in, opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return out
}

// lastCMS returns the parsed CMS of the file's last signature.
func lastCMS(t *testing.T, b []byte) *pdfsig.CMS {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := pdfsig.Signatures(r, int64(len(b)))
	if err != nil || len(sigs) == 0 {
		t.Fatalf("signatures: %d, %v", len(sigs), err)
	}
	cms, err := pdfsig.ParseCMS(sigs[len(sigs)-1].Contents)
	if err != nil {
		t.Fatal(err)
	}
	return cms
}

// TestPSS validates RSASSA-PSS signatures at each level. Without
// revocation data a signature is indeterminate, as any other is; that it is
// not failed, with a level, shows its integrity was accepted.
func TestPSS(t *testing.T) {
	p := rsaPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	now := time.Now()
	for _, tc := range []struct {
		name   string
		digest crypto.Hash
	}{
		{"default digest", 0},
		{"SHA-384", crypto.SHA384},
		{"SHA-512", crypto.SHA512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bb := signRSA(t, p, src, true, tc.digest, false)
			cms := lastCMS(t, bb)
			if got := cms.Alg.Signature; !got.Equal(oidRSASSAPSS) {
				t.Fatalf("signature algorithm %v, want RSASSA-PSS", got)
			}
			r := run(t, p, bb, now)
			check(t, p, r, want{indet, BB, NotProven})
			if s := ours(p, r)[0]; s.SubIndication != CertificateChainGeneralFailure {
				t.Errorf("B-B: subindication %s %v, want %s", s.SubIndication, s.Problems, CertificateChainGeneralFailure)
			}
			check(t, p, run(t, p, augment(t, p, bb, ltv.LT, ""), now), want{pass, BB, ProvenNow})

			bt := signRSA(t, p, src, true, tc.digest, true)
			r = run(t, p, bt, now)
			check(t, p, r, want{indet, BT, NotProven})
			if s := ours(p, r)[0]; s.Time.IsZero() {
				t.Error("B-T: no signature timestamp time")
			}
			check(t, p, run(t, p, augment(t, p, bt, ltv.LT, ""), now), want{pass, BLT, ProvenNow})

			lta := augment(t, p, bt, ltv.LTA, p.TSA2URL)
			check(t, p, run(t, p, lta, now.Add(2*year)), want{pass, BLTA, 1}, want{pass, NotPAdES, ProvenNow})
		})
	}
}

// flipContent changes a byte of the original content, which the signature
// covers.
func flipContent(t *testing.T, b []byte) []byte {
	t.Helper()
	i := bytes.Index(b, []byte("/MediaBox"))
	if i < 0 {
		t.Fatal("no /MediaBox")
	}
	bad := bytes.Clone(b)
	bad[i+1] = 'm'
	return bad
}

// flipSignatureValue changes a hex digit in the middle of the last
// signature's CMS signature value, in /Contents.
func flipSignatureValue(t *testing.T, b []byte) []byte {
	t.Helper()
	value := hex.EncodeToString(lastCMS(t, b).SignatureValue)
	if value == "" {
		t.Fatal("no signature value")
	}
	i := bytes.Index(b, []byte(value))
	if i < 0 {
		i = bytes.Index(b, []byte(strings.ToUpper(value)))
	}
	if i < 0 {
		t.Fatal("signature value not found in the file")
	}
	bad := bytes.Clone(b)
	if i += len(value) / 2; bad[i] == '0' {
		bad[i] = '1'
	} else {
		bad[i] = '0'
	}
	return bad
}

// TestPSSTampered changes signed files and checks that RSASSA-PSS
// signatures, verified here, fail as PKCS #1 v1.5 signatures, verified by
// pdfsign, do. With a signature timestamp a changed signature value is a
// hash failure on both paths: the timestamp's imprint, checked first, no
// longer matches.
func TestPSSTampered(t *testing.T) {
	p := rsaPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	for _, tc := range []struct {
		name      string
		timestamp bool
		tamper    func(*testing.T, []byte) []byte
		want      SubIndication
	}{
		{"content", false, flipContent, HashFailure},
		{"content, B-T", true, flipContent, HashFailure},
		{"signature value", false, flipSignatureValue, SigCryptoFailure},
		{"signature value, B-T", true, flipSignatureValue, HashFailure},
	} {
		for _, pss := range []bool{true, false} {
			name := tc.name + ", PKCS #1 v1.5"
			if pss {
				name = tc.name + ", PSS"
			}
			t.Run(name, func(t *testing.T) {
				signed := signRSA(t, p, src, pss, 0, tc.timestamp)
				if got := lastCMS(t, signed).Alg.Signature.Equal(oidRSASSAPSS); got != pss {
					t.Fatalf("RSASSA-PSS: %v, want %v", got, pss)
				}
				r := run(t, p, tc.tamper(t, signed), time.Now())
				s := r.Signatures[len(r.Signatures)-1]
				if s.Indication != TotalFailed || s.SubIndication != tc.want {
					t.Errorf("%s/%s %v, want %s/%s", s.Indication, s.SubIndication, s.Problems, TotalFailed, tc.want)
				}
				if s.Signer == nil || !s.Signer.Equal(p.Leaf) {
					t.Error("not the leaf's signature")
				}
			})
		}
	}
}

var (
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA224 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidPSpec  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9} // id-pSpecified: not a mask generation function
)

// pssDER describes RSASSA-PSS-params to encode; a nil or zero field is left
// out.
type pssDER struct {
	hash    asn1.ObjectIdentifier
	noNULL  bool // hash algorithms without NULL parameters
	mgf     asn1.ObjectIdentifier
	mgfHash asn1.ObjectIdentifier
	salt    *int64
	trailer int64
	extra   []byte // appended after the SEQUENCE
}

func (d pssDER) encode(t *testing.T) []byte {
	t.Helper()
	algID := func(b *cryptobyte.Builder, oid asn1.ObjectIdentifier, inner func(*cryptobyte.Builder)) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
			if inner != nil {
				inner(b)
			}
		})
	}
	hashParams := func(b *cryptobyte.Builder) {
		if !d.noNULL {
			b.AddASN1NULL()
		}
	}
	explicit := func(b *cryptobyte.Builder, n uint8, f func(*cryptobyte.Builder)) {
		b.AddASN1(cbasn1.Tag(n).Constructed().ContextSpecific(), f)
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		if d.hash != nil {
			explicit(b, 0, func(b *cryptobyte.Builder) { algID(b, d.hash, hashParams) })
		}
		if d.mgf != nil {
			explicit(b, 1, func(b *cryptobyte.Builder) {
				algID(b, d.mgf, func(b *cryptobyte.Builder) { algID(b, d.mgfHash, hashParams) })
			})
		}
		if d.salt != nil {
			explicit(b, 2, func(b *cryptobyte.Builder) { b.AddASN1Int64(*d.salt) })
		}
		if d.trailer != 0 {
			explicit(b, 3, func(b *cryptobyte.Builder) { b.AddASN1Int64(d.trailer) })
		}
	})
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return append(out, d.extra...)
}

// TestPSSParams parses RSASSA-PSS-params and decides whether a signature
// with them can be verified, over a SHA-256 digest unless digest is set.
func TestPSSParams(t *testing.T) {
	salt := func(n int64) *int64 { return &n }
	sha256 := pssDER{hash: oidSHA256, mgf: oidMGF1, mgfHash: oidSHA256, salt: salt(32)}
	with := func(f func(*pssDER)) pssDER {
		d := sha256
		f(&d)
		return d
	}
	for _, tc := range []struct {
		name     string
		der      pssDER
		digest   crypto.Hash
		parseErr string    // parsePSSParams refuses, saying this
		want     pssParams // else it returns this
		useErr   string    // and check refuses, saying this
	}{
		{name: "SHA-256", der: sha256, want: pssParams{crypto.SHA256, crypto.SHA256, 32}},
		{name: "SHA-384", der: pssDER{hash: oidSHA384, mgf: oidMGF1, mgfHash: oidSHA384, salt: salt(48)},
			digest: crypto.SHA384, want: pssParams{crypto.SHA384, crypto.SHA384, 48}},
		{name: "SHA-512", der: pssDER{hash: oidSHA512, mgf: oidMGF1, mgfHash: oidSHA512, salt: salt(64)},
			digest: crypto.SHA512, want: pssParams{crypto.SHA512, crypto.SHA512, 64}},
		{name: "hash algorithms without NULL", der: with(func(d *pssDER) { d.noNULL = true }),
			want: pssParams{crypto.SHA256, crypto.SHA256, 32}},
		{name: "trailerField 1 written out", der: with(func(d *pssDER) { d.trailer = 1 }),
			want: pssParams{crypto.SHA256, crypto.SHA256, 32}},
		{name: "another salt length", der: with(func(d *pssDER) { d.salt = salt(20) }),
			want: pssParams{crypto.SHA256, crypto.SHA256, 20}},

		{name: "all defaults", der: pssDER{},
			want: pssParams{crypto.SHA1, crypto.SHA1, 20}, useErr: "SHA-1 is not supported"},
		{name: "default salt length", der: with(func(d *pssDER) { d.salt = nil }),
			want: pssParams{crypto.SHA256, crypto.SHA256, 20}},
		{name: "default MGF1 hash", der: pssDER{hash: oidSHA256, salt: salt(32)},
			want: pssParams{crypto.SHA256, crypto.SHA1, 32}, useErr: "MGF1 with SHA-1"},
		{name: "SHA-1 written out", der: pssDER{hash: oidSHA1, mgf: oidMGF1, mgfHash: oidSHA1},
			digest: crypto.SHA1, want: pssParams{crypto.SHA1, crypto.SHA1, 20}, useErr: "SHA-1 is not supported"},

		{name: "MGF1 with another hash", der: with(func(d *pssDER) { d.mgfHash = oidSHA384 }),
			want: pssParams{crypto.SHA256, crypto.SHA384, 32}, useErr: "MGF1 with SHA-384"},
		{name: "hash is not the digest algorithm", der: sha256, digest: crypto.SHA384,
			want: pssParams{crypto.SHA256, crypto.SHA256, 32}, useErr: "not the signer's digest algorithm"},
		{name: "empty salt", der: with(func(d *pssDER) { d.salt = salt(0) }),
			want: pssParams{crypto.SHA256, crypto.SHA256, 0}},

		{name: "trailerField 2", der: with(func(d *pssDER) { d.trailer = 2 }), parseErr: "trailerField 2"},
		{name: "negative salt length", der: with(func(d *pssDER) { d.salt = salt(-1) }), parseErr: "negative"},
		{name: "not MGF1", der: with(func(d *pssDER) { d.mgf = oidPSpec }), parseErr: "not MGF1"},
		{name: "unknown hash", der: with(func(d *pssDER) { d.hash = oidSHA224 }), parseErr: "hashAlgorithm: hash algorithm 2.16.840.1.101.3.4.2.4"},
		{name: "unknown MGF1 hash", der: with(func(d *pssDER) { d.mgfHash = oidSHA224 }), parseErr: "maskGenAlgorithm: hash algorithm"},
		{name: "trailing bytes", der: with(func(d *pssDER) { d.extra = []byte{5, 0} }), parseErr: "not the DER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePSSParams(tc.der.encode(t))
			if tc.parseErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.parseErr) {
					t.Fatalf("parse: %+v, %v; want an error with %q", got, err, tc.parseErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("parse: %+v, %v; want %+v", got, err, tc.want)
			}
			digest := tc.digest
			if digest == 0 {
				digest = crypto.SHA256
			}
			err = got.check(digest)
			if tc.useErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.useErr) {
					t.Fatalf("check: %v; want an error with %q", err, tc.useErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("check: %v", err)
			}
		})
	}

	for name, der := range map[string][]byte{
		"absent":         nil,
		"NULL":           {5, 0},
		"not a SEQUENCE": {4, 0},
	} {
		if p, err := parsePSSParams(der); err == nil {
			t.Errorf("%s: parsed as %+v, want an error", name, p)
		}
	}
}

// pssEncode is EMSA-PSS-ENCODE (RFC 8017, 9.1.1) of mHash with the given
// salt, to emBits bits. crypto/rsa makes no encoding with an empty salt.
func pssEncode(h crypto.Hash, mHash, salt []byte, emBits int) []byte {
	emLen := (emBits + 7) / 8
	d := h.New()
	d.Write(make([]byte, 8))
	d.Write(mHash)
	d.Write(salt)
	hash := d.Sum(nil)
	db := make([]byte, emLen-len(hash)-1)
	db[len(db)-len(salt)-1] = 0x01
	copy(db[len(db)-len(salt):], salt)
	for i, m := range mgf1(h, hash, len(db)) {
		db[i] ^= m
	}
	db[0] &= 0xff >> (8*emLen - emBits)
	return append(append(db, hash...), 0xbc)
}

// rsaRaw is RSASP1 (RFC 8017, 5.2.1): m to the power of key's private
// exponent, as a signature of the modulus's length. m must be less than the
// modulus.
func rsaRaw(t *testing.T, key *rsa.PrivateKey, m *big.Int) []byte {
	t.Helper()
	if m.Cmp(key.N) >= 0 {
		t.Fatal("message representative out of range")
	}
	return new(big.Int).Exp(m, key.D, key.N).FillBytes(make([]byte, key.Size()))
}

// signPSS signs mHash with RSASSA-PSS and the given salt, and checks with
// crypto/rsa that the signature is one: with a salt of that length, or of
// any length when the salt is empty, which is all crypto/rsa can say then.
func signPSS(t *testing.T, key *rsa.PrivateKey, h crypto.Hash, mHash, salt []byte) []byte {
	t.Helper()
	em := pssEncode(h, mHash, salt, key.N.BitLen()-1)
	sig := rsaRaw(t, key, new(big.Int).SetBytes(em))
	opts := &rsa.PSSOptions{SaltLength: len(salt)} // 0 is rsa.PSSSaltLengthAuto
	if err := rsa.VerifyPSS(&key.PublicKey, h, mHash, sig, opts); err != nil {
		t.Fatalf("crypto/rsa refuses the test's own signature: %v", err)
	}
	return sig
}

// pssKeys returns RSA keys of 2048 and of 2049 bits. With the second the
// encoded message is 2048 bits, a whole number of octets and one octet less
// than the modulus.
func pssKeys(t *testing.T) []*rsa.PrivateKey {
	t.Helper()
	var keys []*rsa.PrivateKey
	for _, bits := range []int{2048, 2049} {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		if key.N.BitLen() != bits {
			t.Fatalf("key of %d bits, want %d", key.N.BitLen(), bits)
		}
		keys = append(keys, key)
	}
	return keys
}

func digestOf(h crypto.Hash, msg string) []byte {
	d := h.New()
	d.Write([]byte(msg))
	return d.Sum(nil)
}

// TestPSSNoSalt verifies RSASSA-PSS signatures against a salt length of 0,
// which crypto/rsa cannot enforce: only signatures with an empty salt pass.
func TestPSSNoSalt(t *testing.T) {
	for _, key := range pssKeys(t) {
		pub := &key.PublicKey
		k := key.Size()
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
			t.Run(fmt.Sprintf("%d bits, %v", key.N.BitLen(), h), func(t *testing.T) {
				mHash := digestOf(h, "message")
				noSalt := pssParams{h, h, 0}
				hashSalt := pssParams{h, h, h.Size()}

				sig := signPSS(t, key, h, mHash, nil)
				if len(sig) != k {
					t.Fatalf("signature of %d bytes, want %d", len(sig), k)
				}
				if err := noSalt.verify(pub, mHash, sig); err != nil {
					t.Errorf("empty salt: %v", err)
				}
				if err := hashSalt.verify(pub, mHash, sig); err == nil {
					t.Errorf("empty salt: accepted for a salt length of %d", h.Size())
				}
				// An empty salt makes the signature deterministic.
				if again := signPSS(t, key, h, mHash, nil); !bytes.Equal(again, sig) {
					t.Error("empty salt: a second signature differs")
				}

				// A salted signature is what a salt length of 0 given to
				// crypto/rsa would let through.
				salted, err := rsa.SignPSS(rand.Reader, key, h, mHash, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
				if err != nil {
					t.Fatal(err)
				}
				if err := rsa.VerifyPSS(pub, h, mHash, salted, &rsa.PSSOptions{SaltLength: 0}); err != nil {
					t.Fatalf("crypto/rsa with salt length 0 refuses a salted signature: %v", err)
				}
				if err := hashSalt.verify(pub, mHash, salted); err != nil {
					t.Errorf("salt of %d bytes: %v", h.Size(), err)
				}

				flip := func(i int) []byte {
					bad := bytes.Clone(sig)
					bad[i] ^= 0x04
					return bad
				}
				other := digestOf(h, "another message")
				for _, tc := range []struct {
					name  string
					sig   []byte
					mHash []byte
				}{
					{"a salt of the hash's length", salted, mHash},
					{"a salt of one byte", signPSS(t, key, h, mHash, []byte{0}), mHash},
					{"a flipped bit at the start", flip(1), mHash},
					{"a flipped bit in the middle", flip(k / 2), mHash},
					{"a flipped bit at the end", flip(k - 1), mHash},
					{"another digest", sig, other},
					{"a shorter digest", sig, mHash[:len(mHash)-1]},
					{"no digest", sig, nil},
					{"the signature of another digest", signPSS(t, key, h, other, nil), mHash},
					{"a signature one byte short", sig[1:], mHash},
					{"a signature one byte long", append([]byte{0}, sig...), mHash},
					{"no signature", nil, mHash},
					{"a signature of zero", make([]byte, k), mHash},
					{"a signature equal to the modulus", key.N.FillBytes(make([]byte, k)), mHash},
				} {
					if err := noSalt.verify(pub, tc.mHash, tc.sig); !errors.Is(err, rsa.ErrVerification) {
						t.Errorf("%s: %v, want %v", tc.name, err, rsa.ErrVerification)
					}
				}

				// The signature plus the modulus is the same number to the
				// key, and not a signature. It is one when it still fits
				// the signature's length, as it does for the longer key.
				if plus := new(big.Int).Add(new(big.Int).SetBytes(sig), key.N); plus.BitLen() <= 8*k {
					if err := noSalt.verify(pub, mHash, plus.FillBytes(make([]byte, k))); !errors.Is(err, rsa.ErrVerification) {
						t.Errorf("the signature plus the modulus: %v, want %v", err, rsa.ErrVerification)
					}
				} else if key.N.BitLen()%8 != 0 {
					t.Error("the signature plus the modulus does not fit the signature's length")
				}
			})
		}
	}
}

// TestPSSNoSaltEncoding signs encoded messages that break one rule of
// EMSA-PSS-VERIFY each, which no signer makes.
func TestPSSNoSaltEncoding(t *testing.T) {
	const h = crypto.SHA256
	for _, key := range pssKeys(t) {
		pub := &key.PublicKey
		emBits := key.N.BitLen() - 1
		emLen := (emBits + 7) / 8
		verify := func(mHash []byte, m *big.Int) error {
			return verifyPSSNoSalt(pub, h, mHash, rsaRaw(t, key, m))
		}
		t.Run(fmt.Sprintf("%d bits", key.N.BitLen()), func(t *testing.T) {
			mHash := digestOf(h, "message")
			good := pssEncode(h, mHash, nil, emBits)
			if err := verify(mHash, new(big.Int).SetBytes(good)); err != nil {
				t.Fatalf("the encoding itself: %v", err)
			}

			for name, change := range map[string]func(em []byte){
				"trailer field":       func(em []byte) { em[emLen-1] = 0xcc },
				"hash":                func(em []byte) { em[emLen-2] ^= 1 },
				"padding, first byte": func(em []byte) { em[0] ^= 1 },
				"padding, last byte":  func(em []byte) { em[emLen-h.Size()-3] ^= 1 },
				"separator":           func(em []byte) { em[emLen-h.Size()-2] ^= 1 },
			} {
				em := bytes.Clone(good)
				change(em)
				if err := verify(mHash, new(big.Int).SetBytes(em)); !errors.Is(err, rsa.ErrVerification) {
					t.Errorf("%s changed: %v, want %v", name, err, rsa.ErrVerification)
				}
			}

			// A message representative of one bit more than the encoding
			// has: the unused top bit of its first octet, or, when the
			// encoding fills its octets, an octet before them. Only a
			// representative under the modulus can be signed, so look
			// for a digest whose encoding gives one.
			top := new(big.Int).Lsh(big.NewInt(1), uint(emBits))
			for i := 0; ; i++ {
				if i == 1000 {
					t.Fatal("no encoding is small enough to add a bit to")
				}
				mHash := digestOf(h, fmt.Sprint("message ", i))
				m := new(big.Int).SetBytes(pssEncode(h, mHash, nil, emBits))
				if err := verify(mHash, m); err != nil {
					t.Fatalf("encoding %d: %v", i, err)
				}
				if m.Add(m, top).Cmp(key.N) >= 0 {
					continue
				}
				if err := verify(mHash, m); !errors.Is(err, rsa.ErrVerification) {
					t.Errorf("a bit beyond the encoding's: %v, want %v", err, rsa.ErrVerification)
				}
				break
			}
		})
	}
}

// TestPSSNoSaltKey checks that the keys crypto/rsa refuses are refused.
func TestPSSNoSaltKey(t *testing.T) {
	key := pssKeys(t)[0]
	mHash := digestOf(crypto.SHA256, "message")
	sig := signPSS(t, key, crypto.SHA256, mHash, nil)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]*rsa.PublicKey{
		"no modulus":        {E: key.E},
		"even modulus":      {N: new(big.Int).Add(key.N, big.NewInt(1)), E: key.E},
		"negative modulus":  {N: new(big.Int).Neg(key.N), E: key.E},
		"modulus too short": {N: new(big.Int).Rsh(small.N, 1), E: key.E},
		"exponent 1":        {N: key.N, E: 1},
		"even exponent":     {N: key.N, E: 65536},
		"negative exponent": {N: key.N, E: -65537},
	} {
		err := verifyPSSNoSalt(pub, crypto.SHA256, mHash, sig)
		if err == nil || errors.Is(err, rsa.ErrVerification) {
			t.Errorf("%s: %v, want the key refused", name, err)
		}
	}
}

// TestPSSNoSaltOpenSSL verifies signatures OpenSSL makes with an empty
// salt, and refuses the ones it makes with a salt.
func TestPSSNoSaltOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found on PATH")
	}
	dir := t.TempDir()
	for _, key := range pssKeys(t) {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(dir, fmt.Sprintf("key%d.pem", key.N.BitLen()))
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, h := range []struct {
			hash crypto.Hash
			name string
		}{{crypto.SHA256, "sha256"}, {crypto.SHA512, "sha512"}} {
			t.Run(fmt.Sprintf("%d bits, %s", key.N.BitLen(), h.name), func(t *testing.T) {
				mHash := digestOf(h.hash, "message")
				digestPath := filepath.Join(dir, "digest.bin")
				if err := os.WriteFile(digestPath, mHash, 0o600); err != nil {
					t.Fatal(err)
				}
				sign := func(saltLength int) []byte {
					sigPath := filepath.Join(dir, "signature.bin")
					out, err := exec.Command(openssl, "pkeyutl", "-sign", "-inkey", keyPath, "-in", digestPath, "-out", sigPath,
						"-pkeyopt", "digest:"+h.name, "-pkeyopt", "rsa_padding_mode:pss",
						"-pkeyopt", fmt.Sprint("rsa_pss_saltlen:", saltLength)).CombinedOutput()
					if err != nil {
						t.Fatalf("openssl pkeyutl: %v\n%s", err, out)
					}
					sig, err := os.ReadFile(sigPath)
					if err != nil {
						t.Fatal(err)
					}
					return sig
				}
				noSalt := pssParams{h.hash, h.hash, 0}
				if err := noSalt.verify(&key.PublicKey, mHash, sign(0)); err != nil {
					t.Errorf("empty salt: %v", err)
				}
				for _, n := range []int{1, h.hash.Size()} {
					salted := sign(n)
					if err := noSalt.verify(&key.PublicKey, mHash, salted); !errors.Is(err, rsa.ErrVerification) {
						t.Errorf("salt of %d bytes: %v, want %v", n, err, rsa.ErrVerification)
					}
					if err := (pssParams{h.hash, h.hash, n}).verify(&key.PublicKey, mHash, salted); err != nil {
						t.Errorf("salt of %d bytes, verified as that: %v", n, err)
					}
				}
			})
		}
	}
}

// replaceHex replaces the one place in b where old is written in
// hexadecimal with replacement, of the same length.
func replaceHex(t *testing.T, b, old, replacement []byte) []byte {
	t.Helper()
	if len(old) != len(replacement) {
		t.Fatalf("replacement of %d bytes for %d", len(replacement), len(old))
	}
	from, to := hex.EncodeToString(old), hex.EncodeToString(replacement)
	if !bytes.Contains(b, []byte(from)) {
		from, to = strings.ToUpper(from), strings.ToUpper(to)
	}
	if n := bytes.Count(b, []byte(from)); n != 1 {
		t.Fatalf("%d places hold the bytes to replace, want 1", n)
	}
	return bytes.Replace(b, []byte(from), []byte(to), 1)
}

// TestPSSNoSaltDocument validates a document signed with RSASSA-PSS and an
// empty salt. This library's signer makes none, so the test rewrites one of
// its signatures: the salt length in the parameters, which are not signed,
// and the signature value, which is over the same signed attributes. A
// signature whose salt is not what its parameters say fails.
func TestPSSNoSaltDocument(t *testing.T) {
	p := rsaPKI(t)
	key, ok := p.LeafKey.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("leaf key is %T, want RSA", p.LeafKey)
	}
	signed := signRSA(t, p, pdftest.Read(t, "testfile20.pdf"), true, 0, false)
	cms := lastCMS(t, signed)

	// saltLength is the parameters' third field, and so their end.
	salt32 := []byte{0xa2, 3, 2, 1, 32}
	if !bytes.HasSuffix(cms.SigParams, salt32) {
		t.Fatalf("parameters % X do not end with a salt length of 32", cms.SigParams)
	}
	params0 := bytes.Clone(cms.SigParams)
	params0[len(params0)-1] = 0
	if got, err := parsePSSParams(params0); err != nil || got != (pssParams{crypto.SHA256, crypto.SHA256, 0}) {
		t.Fatalf("rewritten parameters: %+v, %v", got, err)
	}
	value0 := signPSS(t, key, crypto.SHA256, digestOf(crypto.SHA256, string(cms.SignedAttrsDER)), nil)

	now := time.Now()
	t.Run("empty salt", func(t *testing.T) {
		b := replaceHex(t, replaceHex(t, signed, cms.SigParams, params0), cms.SignatureValue, value0)
		got := lastCMS(t, b)
		if !bytes.Equal(got.SigParams, params0) || !bytes.Equal(got.SignatureValue, value0) {
			t.Fatal("the file does not hold the rewritten signature")
		}
		r := run(t, p, b, now)
		check(t, p, r, want{indet, BB, NotProven})
		if s := ours(p, r)[0]; s.SubIndication != CertificateChainGeneralFailure {
			t.Errorf("subindication %s %v, want %s", s.SubIndication, s.Problems, CertificateChainGeneralFailure)
		}
		check(t, p, run(t, p, augment(t, p, b, ltv.LT, ""), now), want{pass, BB, ProvenNow})
	})
	for name, b := range map[string][]byte{
		"salted, parameters say empty":  replaceHex(t, signed, cms.SigParams, params0),
		"empty salt, parameters say 32": replaceHex(t, signed, cms.SignatureValue, value0),
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, p, b, now)
			s := r.Signatures[len(r.Signatures)-1]
			if s.Indication != TotalFailed || s.SubIndication != SigCryptoFailure {
				t.Errorf("%s/%s %v, want %s/%s", s.Indication, s.SubIndication, s.Problems, TotalFailed, SigCryptoFailure)
			}
			if s.Signer == nil || !s.Signer.Equal(p.Leaf) {
				t.Error("not the leaf's signature")
			}
		})
	}
}

// TestPSSCertification checks that the rules of a certification signature
// hold for an RSASSA-PSS signature as for another: an update its
// permission forbids fails it, and a DSS and document timestamps do not.
func TestPSSCertification(t *testing.T) {
	p := rsaPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	for name, pss := range map[string]bool{"PKCS #1 v1.5": false, "RSASSA-PSS": true} {
		t.Run(name, func(t *testing.T) {
			certified, err := sign.SignBytes(context.Background(), src, sign.Options{
				Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, PSS: pss,
				Certify: sign.NoChanges, Timestamp: tsa.New(nil, p.TSAURL),
			})
			if err != nil {
				t.Fatal(err)
			}
			allowed := augment(t, p, certified, ltv.LTA, p.TSA2URL)
			if s := ours(p, run(t, p, allowed, time.Now()))[0]; !s.Passed() {
				t.Errorf("after LTA: %s/%s %v", s.Indication, s.SubIndication, s.Problems)
			}

			// An update that replaces the first page.
			u, err := incr.Open(bytes.NewReader(certified), int64(len(certified)))
			if err != nil {
				t.Fatal(err)
			}
			page := u.Reader().Page(1).V
			body, err := incr.AppendDictEntries([]byte("<<"), page, page.GetPtr(), "MediaBox")
			if err != nil {
				t.Fatal(err)
			}
			if err := u.Set(page.GetPtr(), append(body, "/MediaBox [0 0 10 10]>>"...)); err != nil {
				t.Fatal(err)
			}
			changed := bytes.NewBuffer(bytes.Clone(certified))
			if _, err := u.WriteTo(changed); err != nil {
				t.Fatal(err)
			}
			s := ours(p, run(t, p, changed.Bytes(), time.Now()))[0]
			if s.Indication != TotalFailed || !strings.Contains(strings.Join(s.Problems, " "), "DocMDP") {
				t.Errorf("after a forbidden update: %s/%s %v, want TOTAL-FAILED for DocMDP", s.Indication, s.SubIndication, s.Problems)
			}
		})
	}
}
