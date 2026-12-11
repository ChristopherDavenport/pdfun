package p12_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/p12"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const testPassword = "pässwörd"

// keyKind names a kind of leaf key and generates one.
type keyKind struct {
	name string
	gen  func(t *testing.T) crypto.Signer
}

var keyKinds = []keyKind{
	{"ecdsa-p256", func(t *testing.T) crypto.Signer {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}},
	{"rsa-2048", func(t *testing.T) crypto.Signer {
		t.Helper()
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}},
}

// encoders are the PKCS#12 writers from go-pkcs12: modern PBES2 with an
// HMAC-SHA-256 MAC, modern PBES2 with PBMAC1, and legacy 3DES with a SHA-1 MAC.
var encoders = []struct {
	name string
	enc  *pkcs12.Encoder
}{
	{"modern", pkcs12.Modern},
	{"modern2026", pkcs12.Modern2026},
	{"legacy", pkcs12.Legacy},
}

// newCA returns a self-signed ECDSA P-256 CA certificate and its key.
func newCA(t *testing.T, cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// fixture is a leaf certificate issued by a CA, with the leaf's key.
type fixture struct {
	key  crypto.Signer
	leaf *x509.Certificate
	ca   *x509.Certificate
}

func newFixture(t *testing.T, kind keyKind) fixture {
	t.Helper()
	ca, caKey := newCA(t, "p12 test CA", 1)
	leafKey := kind.gen(t)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "p12 test leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{key: leafKey, leaf: leaf, ca: ca}
}

// encode writes a PKCS#12 file with enc and fails the test on error.
func encode(t *testing.T, enc *pkcs12.Encoder, key any, cert *x509.Certificate, chain []*x509.Certificate, password string) []byte {
	t.Helper()
	data, err := enc.Encode(key, cert, chain, password)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return data
}

// checkSigns signs a digest with key and verifies it with pub.
func checkSigns(t *testing.T, key crypto.Signer, pub crypto.PublicKey) {
	t.Helper()
	digest := sha256.Sum256([]byte("message"))
	sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Error("ECDSA signature does not verify with the certificate key")
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			t.Errorf("RSA signature does not verify with the certificate key: %v", err)
		}
	default:
		t.Fatalf("unexpected certificate key type %T", pub)
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	for _, kind := range keyKinds {
		fx := newFixture(t, kind)
		chains := []struct {
			name      string
			chain     []*x509.Certificate
			wantChain []*x509.Certificate
		}{
			{"with-ca", []*x509.Certificate{fx.ca}, []*x509.Certificate{fx.ca}},
			{"leaf-only", nil, nil},
		}
		for _, e := range encoders {
			for _, c := range chains {
				t.Run(kind.name+"/"+e.name+"/"+c.name, func(t *testing.T) {
					data := encode(t, e.enc, fx.key, fx.leaf, c.chain, testPassword)
					key, cert, chain, err := p12.Decode(data, testPassword)
					if err != nil {
						t.Fatalf("Decode: %v", err)
					}
					checkSigns(t, key, cert.PublicKey)
					if !bytes.Equal(cert.Raw, fx.leaf.Raw) {
						t.Error("certificate is not the leaf")
					}
					if len(chain) != len(c.wantChain) {
						t.Fatalf("chain has %d certificates, want %d", len(chain), len(c.wantChain))
					}
					for i := range chain {
						if !bytes.Equal(chain[i].Raw, c.wantChain[i].Raw) {
							t.Errorf("chain[%d] is not the expected certificate", i)
						}
					}
				})
			}
		}
	}
}

func TestDecodeChainOrder(t *testing.T) {
	first, _ := newCA(t, "first CA", 10)
	second, _ := newCA(t, "second CA", 11)
	fx := newFixture(t, keyKinds[0])
	for _, e := range encoders {
		t.Run(e.name, func(t *testing.T) {
			data := encode(t, e.enc, fx.key, fx.leaf, []*x509.Certificate{second, first}, testPassword)
			_, _, chain, err := p12.Decode(data, testPassword)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if len(chain) != 2 || !bytes.Equal(chain[0].Raw, second.Raw) || !bytes.Equal(chain[1].Raw, first.Raw) {
				t.Errorf("chain is not in file order: got %d certificates", len(chain))
			}
		})
	}
}

// selfSigned returns a certificate for key's public key, signed with key.
func selfSigned(t *testing.T, key crypto.Signer, cn string, serial int64) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestDecodeLeafNotFirst reads files whose first certificate is not the
// key's, which the library takes as the leaf. OpenSSL's pkcs12 -export moves
// the key's certificate to the front, so the files are written with
// go-pkcs12, which writes its certificate argument first without comparing
// it to the key.
func TestDecodeLeafNotFirst(t *testing.T) {
	first, _ := newCA(t, "first CA", 10)
	second, _ := newCA(t, "second CA", 11)
	for _, kind := range keyKinds {
		fx := newFixture(t, kind)
		renewed := selfSigned(t, fx.key, "p12 test leaf, renewed", 3)
		type certs = []*x509.Certificate
		for _, tc := range []struct {
			name      string
			file      certs // in file order
			wantCert  *x509.Certificate
			wantChain certs
		}{
			{"second", certs{fx.ca, fx.leaf}, fx.leaf, certs{fx.ca}},
			{"middle", certs{first, fx.leaf, second}, fx.leaf, certs{first, second}},
			{"last", certs{first, second, fx.leaf}, fx.leaf, certs{first, second}},
			{"two match, neither first", certs{fx.ca, fx.leaf, renewed}, fx.leaf, certs{fx.ca, renewed}},
			{"two match, one first", certs{renewed, fx.ca, fx.leaf}, renewed, certs{fx.ca, fx.leaf}},
		} {
			for _, e := range encoders {
				t.Run(kind.name+"/"+e.name+"/"+tc.name, func(t *testing.T) {
					data := encode(t, e.enc, fx.key, tc.file[0], tc.file[1:], testPassword)
					// The file is what the test says it is.
					_, libFirst, libRest, err := pkcs12.DecodeChain(data, testPassword)
					if err != nil {
						t.Fatalf("DecodeChain: %v", err)
					}
					if !bytes.Equal(libFirst.Raw, tc.file[0].Raw) || len(libRest) != len(tc.file)-1 {
						t.Fatalf("the file's certificates are not in the order given: first is %q", libFirst.Subject.CommonName)
					}

					key, cert, chain, err := p12.Decode(data, testPassword)
					if err != nil {
						t.Fatalf("Decode: %v", err)
					}
					checkSigns(t, key, cert.PublicKey)
					if !bytes.Equal(cert.Raw, tc.wantCert.Raw) {
						t.Errorf("certificate is %q, want %q", cert.Subject.CommonName, tc.wantCert.Subject.CommonName)
					}
					if len(chain) != len(tc.wantChain) {
						t.Fatalf("chain has %d certificates, want %d", len(chain), len(tc.wantChain))
					}
					for i := range chain {
						if !bytes.Equal(chain[i].Raw, tc.wantChain[i].Raw) {
							t.Errorf("chain[%d] is %q, want %q", i, chain[i].Subject.CommonName, tc.wantChain[i].Subject.CommonName)
						}
					}
				})
			}
		}
	}
}

func TestDecodeWrongPassword(t *testing.T) {
	fx := newFixture(t, keyKinds[0])
	for _, e := range encoders {
		for _, wrong := range []string{"wrong password", ""} {
			t.Run(e.name+"/"+wrong, func(t *testing.T) {
				data := encode(t, e.enc, fx.key, fx.leaf, []*x509.Certificate{fx.ca}, testPassword)
				_, _, _, err := p12.Decode(data, wrong)
				if !errors.Is(err, p12.ErrIncorrectPassword) {
					t.Fatalf("Decode error = %v, want ErrIncorrectPassword", err)
				}
			})
		}
	}
}

func TestDecodeInvalidInput(t *testing.T) {
	fx := newFixture(t, keyKinds[0])
	good := encode(t, pkcs12.Modern, fx.key, fx.leaf, []*x509.Certificate{fx.ca}, testPassword)
	cases := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"text", []byte("this is not PKCS#12")},
		{"truncated", good[:len(good)/2]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := p12.Decode(tc.data, testPassword); err == nil {
				t.Fatal("Decode succeeded on invalid input")
			}
		})
	}
}

func TestDecodeMismatchedKey(t *testing.T) {
	for i, kind := range keyKinds {
		fx := newFixture(t, kind)
		other := keyKinds[(i+1)%len(keyKinds)].gen(t)
		t.Run(kind.name, func(t *testing.T) {
			// Encode the certificates with a key that belongs to none of them.
			data := encode(t, pkcs12.Modern, other, fx.leaf, []*x509.Certificate{fx.ca}, testPassword)
			if _, _, _, err := p12.Decode(data, testPassword); err == nil {
				t.Fatal("Decode accepted a key that matches no certificate")
			}
		})
	}
}

func TestDecodeNotSigner(t *testing.T) {
	fx := newFixture(t, keyKinds[0])
	ecdhKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// An ECDH key is a private key but not a crypto.Signer.
	data := encode(t, pkcs12.Modern, ecdhKey, fx.leaf, nil, testPassword)
	if _, _, _, err := p12.Decode(data, testPassword); err == nil {
		t.Fatal("Decode accepted a key that is not a crypto.Signer")
	}
}

func TestDecodeOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found on PATH")
	}
	const cn = "p12 openssl test"
	cases := []struct {
		name       string
		keyArgs    []string
		exportArgs []string
	}{
		{"ec-p256", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"}, nil},
		{"rsa-2048", []string{"-newkey", "rsa:2048"}, nil},
		{"ec-p256-3des-sha1", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"},
			[]string{"-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keyPath := filepath.Join(dir, "key.pem")
			certPath := filepath.Join(dir, "cert.pem")
			p12Path := filepath.Join(dir, "bundle.p12")

			req := append([]string{"req", "-x509", "-nodes", "-days", "1", "-subj", "/CN=" + cn,
				"-keyout", keyPath, "-out", certPath}, tc.keyArgs...)
			runOpenSSL(t, openssl, req)

			export := append([]string{"pkcs12", "-export", "-inkey", keyPath, "-in", certPath,
				"-out", p12Path, "-passout", "pass:" + testPassword}, tc.exportArgs...)
			runOpenSSL(t, openssl, export)

			data, err := os.ReadFile(p12Path)
			if err != nil {
				t.Fatal(err)
			}
			key, cert, chain, err := p12.Decode(data, testPassword)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			checkSigns(t, key, cert.PublicKey)
			if cert.Subject.CommonName != cn {
				t.Errorf("certificate CN = %q, want %q", cert.Subject.CommonName, cn)
			}
			if len(chain) != 0 {
				t.Errorf("chain has %d certificates, want 0", len(chain))
			}
		})
	}
}

// runOpenSSL runs openssl with args and fails the test if it exits with an error.
func runOpenSSL(t *testing.T, openssl string, args []string) {
	t.Helper()
	out, err := exec.Command(openssl, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s: %v\n%s", args[0], err, out)
	}
}
