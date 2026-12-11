package sign_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/internal/pdfsig"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/tsa"
	"github.com/christopherdavenport/pdfun/verify"
)

// signatures returns the signatures of the file b.
func signatures(t *testing.T, b []byte) []pdfsig.Signature {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := pdfsig.Signatures(r, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return sigs
}

// rawECDSA returns a DER-encoded ECDSA signature as r and s side by side,
// each as long as the curve's order.
func rawECDSA(t *testing.T, der []byte, pub crypto.PublicKey) []byte {
	t.Helper()
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	n := (pub.(*ecdsa.PublicKey).Curve.Params().BitSize + 7) / 8
	return append(sig.R.FillBytes(make([]byte, n)), sig.S.FillBytes(make([]byte, n))...)
}

// TestPrepareComplete signs in two steps, as with a key that is elsewhere:
// the prepared signature is stored between them, and the key signs only
// the digest.
func TestPrepareComplete(t *testing.T) {
	p := pdftest.NewPKI(t)
	ctx := context.Background()
	for name, in := range map[string][]byte{"table": pdftest.Read(t, "testfile20.pdf"), "hybrid": pdftest.BuildHybrid()} {
		t.Run(name, func(t *testing.T) {
			pending, err := sign.Prepare(bytes.NewReader(in), int64(len(in)), sign.Options{
				Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, Reason: "Approved",
			})
			if err != nil {
				t.Fatal(err)
			}
			stored, err := json.Marshal(pending)
			if err != nil {
				t.Fatal(err)
			}
			var back sign.Pending
			if err := json.Unmarshal(stored, &back); err != nil {
				t.Fatal(err)
			}

			der, err := p.LeafKey.Sign(rand.Reader, back.Digest(), back.SignerOpts())
			if err != nil {
				t.Fatal(err)
			}
			for form, value := range map[string][]byte{"DER": der, "r and s": rawECDSA(t, der, p.Leaf.PublicKey)} {
				upd, err := back.Complete(ctx, value, tsa.New(nil, p.TSAURL))
				if err != nil {
					t.Fatalf("%s: %v", form, err)
				}
				out := append(bytes.Clone(in), upd...)
				p.VerifyOurs(t, out, 1)
				if s := ourSignature(t, p, out, time.Now()); s.Level != verify.BT {
					t.Errorf("%s: level %q, want B-T", form, s.Level)
				}
				if s := ourSignature(t, p, lta(t, p, out), time.Now()); s.Level != verify.BLTA || s.Indication != verify.TotalPassed {
					t.Errorf("%s, after LTA: %s %s/%s %v", form, s.Level, s.Indication, s.SubIndication, s.Problems)
				}
				if got := signatures(t, out)[0].Dict.Key("Reason").Text(); got != "Approved" {
					t.Errorf("%s: /Reason %q", form, got)
				}
			}

			// Another key's signature, and one over other bytes, are refused.
			other, err := p.TSAKey.Sign(rand.Reader, back.Digest(), back.SignerOpts())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := back.Complete(ctx, other, nil); !errors.Is(err, sign.ErrSignature) {
				t.Errorf("another key's signature: err = %v, want ErrSignature", err)
			}
			changed := back
			changed.SignedAttributes = append(bytes.Clone(back.SignedAttributes), 0)
			if _, err := changed.Complete(ctx, der, nil); !errors.Is(err, sign.ErrSignature) {
				t.Errorf("changed attributes: err = %v, want ErrSignature", err)
			}
			moved := back
			moved.ContentsOffset++
			if _, err := moved.Complete(ctx, der, nil); err == nil {
				t.Error("a wrong contents offset accepted")
			}
		})
	}
}

func TestPrepareRefuses(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.Read(t, "testfile20.pdf")
	if _, err := sign.Prepare(bytes.NewReader(in), int64(len(in)), sign.Options{}); err == nil {
		t.Error("no certificate accepted")
	}
	if _, err := sign.Prepare(bytes.NewReader(in), int64(len(in)), sign.Options{Certificate: p.Leaf, PSS: true}); err == nil {
		t.Error("RSASSA-PSS with an ECDSA key accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pending, err := sign.Prepare(bytes.NewReader(in), int64(len(in)), sign.Options{Certificate: p.Leaf})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pending.Complete(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: err = %v", err)
	}
}

// TestPSS checks an RSASSA-PSS signature against OpenSSL, which reads the
// algorithm's parameters on its own.
func TestPSS(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	p := pdftest.NewPKIWith(t, pdftest.RSA2048("leaf"))
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		t.Run(h.String(), func(t *testing.T) {
			in := pdftest.Read(t, "testfile20.pdf")
			out, err := sign.SignBytes(context.Background(), in, sign.Options{
				Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, Digest: h, PSS: true,
				Timestamp: tsa.New(nil, p.TSAURL),
			})
			if err != nil {
				t.Fatal(err)
			}
			sig := signatures(t, out)[0]
			c, err := pdfsig.ParseCMS(sig.Contents)
			if err != nil {
				t.Fatal(err)
			}
			if want := (asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}); !c.Alg.Signature.Equal(want) {
				t.Fatalf("signature algorithm %v, want RSASSA-PSS", c.Alg.Signature)
			}

			dir := t.TempDir()
			write := func(name string, data []byte) string {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			br := sig.ByteRange
			covered := slices.Concat(out[br[0]:br[0]+br[1]], out[br[2]:br[2]+br[3]])
			// /Contents is padded with zeros after the DER.
			var raw asn1.RawValue
			if _, err := asn1.Unmarshal(sig.Contents, &raw); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(openssl, "cms", "-verify", "-binary", "-inform", "DER",
				"-in", write("sig.der", raw.FullBytes), "-content", write("covered.bin", covered),
				"-CAfile", write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Root.Raw})),
				"-purpose", "any", "-out", os.DevNull)
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("openssl cms -verify: %v\n%s", err, msg)
			}
		})
	}
}
