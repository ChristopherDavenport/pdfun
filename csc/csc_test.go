package csc_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/csc"
	"github.com/ChristopherDavenport/pdfun/internal/csctest"
)

// --- keys and certificates --------------------------------------------------

var (
	rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		return k
	})
	p256Key = sync.OnceValue(func() *ecdsa.PrivateKey { return newECKey(elliptic.P256()) })
	p384Key = sync.OnceValue(func() *ecdsa.PrivateKey { return newECKey(elliptic.P384()) })

	// A tiny CA: a self-signed certificate that issues the leaves.
	testCA = sync.OnceValues(func() (*x509.Certificate, *ecdsa.PrivateKey) {
		key := newECKey(elliptic.P256())
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "csc test CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			panic(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		return cert, key
	})
	serial atomic.Int64
)

func newECKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// chain returns a certificate for the key and its issuer's, leaf first.
func chain(t testing.TB, key crypto.Signer) []*x509.Certificate {
	t.Helper()
	ca, caKey := testCA()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100 + serial.Add(1)),
		Subject:      pkix.Name{CommonName: "A Signer", Organization: []string{"csc test"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return []*x509.Certificate{leaf, ca}
}

func credential(t testing.TB, id string, key crypto.Signer) csctest.Credential {
	t.Helper()
	return csctest.Credential{ID: id, Key: key, Chain: chain(t, key)}
}

func digest(h crypto.Hash, message string) []byte {
	d := h.New()
	d.Write([]byte(message))
	return d.Sum(nil)
}

// verify checks a signature value against the certificate's key, the way
// whoever completes a signature with it has to: the client does not.
func verify(t testing.TB, cert *x509.Certificate, h crypto.Hash, pss bool, digest, sig []byte) {
	t.Helper()
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		var err error
		if pss {
			err = rsa.VerifyPSS(pub, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			err = rsa.VerifyPKCS1v15(pub, h, digest, sig)
		}
		if err != nil {
			t.Errorf("the signature does not verify: %v", err)
		}
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(pub, digest, sig) {
			return
		}
		// r and s side by side.
		n := (pub.Curve.Params().N.BitLen() + 7) / 8
		if len(sig) != 2*n {
			t.Fatalf("the signature is neither DER nor %d bytes of r and s", 2*n)
		}
		r, s := new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])
		if !ecdsa.Verify(pub, digest, r, s) {
			t.Error("the signature does not verify")
		}
	default:
		t.Fatalf("key type %T", pub)
	}
}

// --- helpers ------------------------------------------------------------------

func client(s *csctest.Server) *csc.Client {
	return &csc.Client{
		BaseURL: s.URL,
		Token:   func(context.Context) (string, error) { return s.Token, nil },
	}
}

// serviceError asserts that err wraps an error of the service with that
// status and code.
func serviceError(t testing.TB, err error, status int, code string) *csc.Error {
	t.Helper()
	var e *csc.Error
	if !errors.As(err, &e) {
		t.Fatalf("got %v, want an error of the service (%d %s)", err, status, code)
	}
	if e.Status != status || e.Code != code {
		t.Fatalf("got %d %q (%s), want %d %q", e.Status, e.Code, e.Description, status, code)
	}
	return e
}

// stub is a service that answers every request as answer says. It returns a
// client for it and the number of requests it got.
func stub(t testing.TB, answer func(w http.ResponseWriter, endpoint string, body map[string]any)) (*csc.Client, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost {
			t.Errorf("%s %s: the method is not POST", r.Method, r.URL.Path)
		}
		var body map[string]any
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("%s: the body is not JSON: %v", r.URL.Path, err)
			}
		}
		answer(w, strings.TrimPrefix(r.URL.Path, "/csc/v2/"), body)
	}))
	t.Cleanup(srv.Close)
	return &csc.Client{BaseURL: srv.URL + "/csc/v2"}, &requests
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// --- info, list, credential ---------------------------------------------------

func TestInfo(t *testing.T) {
	s := csctest.New(t)
	c := &csc.Client{BaseURL: s.URL, Token: func(context.Context) (string, error) {
		t.Error("info asked for the access token")
		return "", nil
	}}
	info, err := c.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if info.Specs != "2.0.0.2" || info.Name != "csctest" || info.Region != "DE" || info.Lang != "en-US" {
		t.Errorf("got %+v", info)
	}
	if !slices.Contains(info.AuthTypes, "oauth2client") || !slices.Contains(info.Methods, "signatures/signHash") {
		t.Errorf("auth types %v, methods %v", info.AuthTypes, info.Methods)
	}
	if info.OAuth2 != s.OAuthURL {
		t.Errorf("OAuth2 %q, want %q", info.OAuth2, s.OAuthURL)
	}
}

func TestBaseURL(t *testing.T) {
	s := csctest.New(t)
	for _, tc := range []struct {
		name, base string
		ok         bool
	}{
		{"as given", s.URL, true},
		{"trailing slash", s.URL + "/", true},
		{"trailing slashes", s.URL + "///", true},
		{"empty", "", false},
		{"relative", "/csc/v2", false},
		{"no scheme", strings.TrimPrefix(s.URL, "http://"), false},
		{"other scheme", "ftp" + strings.TrimPrefix(s.URL, "http"), false},
		{"query", s.URL + "?x=1", false},
		{"fragment", s.URL + "#x", false},
		{"not a URL", "http://[::1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&csc.Client{BaseURL: tc.base}).Info(t.Context())
			if (err == nil) != tc.ok {
				t.Errorf("got %v, want success %v", err, tc.ok)
			}
			var e *csc.Error
			if errors.As(err, &e) {
				t.Errorf("a request was made: %v", err)
			}
		})
	}
}

func TestList(t *testing.T) {
	key := p256Key()
	var creds []csctest.Credential
	var want []string
	for i := range 5 {
		id := fmt.Sprintf("cred-%d", i)
		creds = append(creds, credential(t, id, key))
		want = append(want, id)
	}
	// The service gives two at a time: five take three pages.
	s := csctest.New(t, creds...)
	got, err := client(s).List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	t.Run("none", func(t *testing.T) {
		got, err := client(csctest.New(t)).List(t.Context(), "")
		if err != nil || len(got) != 0 {
			t.Errorf("got %v, %v", got, err)
		}
	})
	t.Run("user and page token", func(t *testing.T) {
		var bodies []map[string]any
		c, _ := stub(t, func(w http.ResponseWriter, endpoint string, body map[string]any) {
			if endpoint != "credentials/list" {
				t.Errorf("endpoint %q", endpoint)
			}
			bodies = append(bodies, body)
			if body["pageToken"] == nil {
				writeJSON(w, 200, map[string]any{"credentialIDs": []string{"a"}, "nextPageToken": "next"})
				return
			}
			writeJSON(w, 200, map[string]any{"credentialIDs": []string{"b"}})
		})
		got, err := c.List(t.Context(), "alice")
		if err != nil || !slices.Equal(got, []string{"a", "b"}) {
			t.Fatalf("got %v, %v", got, err)
		}
		if len(bodies) != 2 || bodies[0]["userID"] != "alice" || bodies[1]["userID"] != "alice" || bodies[1]["pageToken"] != "next" {
			t.Errorf("requests %v", bodies)
		}
		if _, has := bodies[0]["pageToken"]; has {
			t.Errorf("the first request has a page token: %v", bodies[0])
		}
	})
	t.Run("no user", func(t *testing.T) {
		c, _ := stub(t, func(w http.ResponseWriter, _ string, body map[string]any) {
			if _, has := body["userID"]; has {
				t.Errorf("userID sent: %v", body)
			}
			writeJSON(w, 200, map[string]any{"credentialIDs": []string{}})
		})
		if _, err := c.List(t.Context(), ""); err != nil {
			t.Error(err)
		}
	})
	for _, tc := range []struct {
		name     string
		answer   func(n int32) map[string]any
		requests int32
	}{
		{"endless pages", func(n int32) map[string]any {
			return map[string]any{"credentialIDs": []string{"x"}, "nextPageToken": fmt.Sprint(n)}
		}, 100},
		{"a page repeated", func(int32) map[string]any {
			return map[string]any{"credentialIDs": []string{"x"}, "nextPageToken": "same"}
		}, 2},
		{"too many credentials", func(n int32) map[string]any {
			return map[string]any{"credentialIDs": make([]string, 5001), "nextPageToken": fmt.Sprint(n)}
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c *csc.Client
			var requests *atomic.Int32
			c, requests = stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
				writeJSON(w, 200, tc.answer(requests.Load()))
			})
			got, err := c.List(t.Context(), "")
			if err == nil {
				t.Fatalf("got %d credentials and no error", len(got))
			}
			if requests.Load() != tc.requests {
				t.Errorf("%d requests, want %d (%v)", requests.Load(), tc.requests, err)
			}
		})
	}
}

func TestCredential(t *testing.T) {
	rsaCred := credential(t, "rsa", rsaKey())
	rsaCred.PIN, rsaCred.SCAL = "1234", 2
	ecCred := credential(t, "ec", p384Key())
	oauthCred := credential(t, "oauth", p256Key())
	oauthCred.OAuth = true
	offCred := credential(t, "off", p256Key())
	offCred.Disabled = true
	offCred.Algorithms = []string{"1.2.840.10045.2.1", "not an OID"}
	s := csctest.New(t, rsaCred, ecCred, oauthCred, offCred)
	c := client(s)

	for _, tc := range []struct {
		cred      csctest.Credential
		enabled   bool
		algos     []string
		keyLen    int
		curve     string
		authMode  string
		scal      int
		pin       bool
		authCount int
	}{
		{rsaCred, true, []string{"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.10"}, 2048, "", "explicit", 2, true, 1},
		{ecCred, true, []string{"1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"}, 384, "1.3.132.0.34", "implicit", 1, false, 0},
		{oauthCred, true, []string{"1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"}, 256, "1.2.840.10045.3.1.7", "oauth2code", 1, false, 0},
		{offCred, false, []string{"1.2.840.10045.2.1"}, 256, "1.2.840.10045.3.1.7", "implicit", 1, false, 0},
	} {
		t.Run(tc.cred.ID, func(t *testing.T) {
			got, err := c.Credential(t.Context(), tc.cred.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.ID != tc.cred.ID {
				t.Errorf("ID %q", got.ID)
			}
			if !got.Certificate.Equal(tc.cred.Chain[0]) {
				t.Error("the certificate is not the leaf")
			}
			if len(got.Chain) != 1 || !got.Chain[0].Equal(tc.cred.Chain[1]) {
				t.Errorf("the chain has %d certificates, want the CA's", len(got.Chain))
			}
			var algos []string
			for _, a := range got.Algorithms {
				algos = append(algos, a.String())
			}
			curve := ""
			if got.Curve != nil {
				curve = got.Curve.String()
			}
			if got.KeyEnabled != tc.enabled || got.CertStatus != "valid" || !slices.Equal(algos, tc.algos) ||
				got.KeyLen != tc.keyLen || curve != tc.curve {
				t.Errorf("key: enabled %v, cert %q, algorithms %v, %d bits, curve %q", got.KeyEnabled, got.CertStatus, algos, got.KeyLen, curve)
			}
			if got.AuthMode != tc.authMode || got.SCAL != tc.scal || got.PIN != tc.pin || got.OTP ||
				got.MultiSign != csctest.MultiSign || len(got.AuthObjects) != tc.authCount {
				t.Errorf("authorization: mode %q, SCAL %d, PIN %v, OTP %v, multisign %d, objects %v", got.AuthMode, got.SCAL, got.PIN, got.OTP, got.MultiSign, got.AuthObjects)
			}
			if tc.pin && (got.AuthObjects[0].ID != "PIN" || got.AuthObjects[0].Type != "Password" || got.AuthExpression != "PIN") {
				t.Errorf("authentication objects %+v, expression %q", got.AuthObjects, got.AuthExpression)
			}
		})
	}

	t.Run("unknown", func(t *testing.T) {
		_, err := c.Credential(t.Context(), "nobody")
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("no ID", func(t *testing.T) {
		if _, err := c.Credential(t.Context(), ""); err == nil {
			t.Error("no error")
		}
	})
	t.Run("request", func(t *testing.T) {
		// A credential ID goes in the body, whatever is in it.
		id := "../../x?y#z"
		c, _ := stub(t, func(w http.ResponseWriter, endpoint string, body map[string]any) {
			if endpoint != "credentials/info" {
				t.Errorf("endpoint %q", endpoint)
			}
			want := map[string]any{"credentialID": id, "certificates": "chain", "certInfo": true, "authInfo": true}
			if fmt.Sprint(body) != fmt.Sprint(want) {
				t.Errorf("body %v, want %v", body, want)
			}
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		})
		c.Credential(t.Context(), id)
	})
}

func TestCredentialResponses(t *testing.T) {
	leaf := b64(chain(t, p256Key())[0].Raw)
	for _, tc := range []struct {
		name     string
		response string // JSON, with %s for the certificate
		check    func(t *testing.T, c *csc.Credential)
		fails    string
	}{
		{name: "only certificates", response: `{"cert":{"certificates":["%s"]}}`, check: func(t *testing.T, c *csc.Credential) {
			if c.Certificate == nil || len(c.Chain) != 0 || c.KeyEnabled || c.CertStatus != "" || c.Algorithms != nil ||
				c.SCAL != 1 || c.MultiSign != 0 || c.AuthMode != "" || c.PIN || c.OTP {
				t.Errorf("got %+v", c)
			}
		}},
		{name: "SCAL as a number", response: `{"cert":{"certificates":["%s"]},"SCAL":2,"multisign":"7","key":{"status":"enabled","len":"256"}}`, check: func(t *testing.T, c *csc.Credential) {
			if c.SCAL != 2 || c.MultiSign != 7 || c.KeyLen != 256 || !c.KeyEnabled {
				t.Errorf("SCAL %d, multisign %d, %d bits, enabled %v", c.SCAL, c.MultiSign, c.KeyLen, c.KeyEnabled)
			}
		}},
		{name: "SCAL as a string", response: `{"cert":{"certificates":["%s"],"status":"revoked"},"SCAL":"2"}`, check: func(t *testing.T, c *csc.Credential) {
			if c.SCAL != 2 || c.CertStatus != "revoked" {
				t.Errorf("SCAL %d, cert %q", c.SCAL, c.CertStatus)
			}
		}},
		{name: "PIN and OTP", response: `{"cert":{"certificates":["%s"]},"auth":{"mode":"explicit","expression":"PIN AND OTP","objects":[
			{"type":"Password","id":"PIN","format":"N","label":"PIN","description":"Enter the PIN"},
			{"type":"Password","id":"OTP","format":"N","generator":"totp","label":"Mobile OTP"}]}}`, check: func(t *testing.T, c *csc.Credential) {
			want := []csc.AuthObject{
				{Type: "Password", ID: "PIN", Label: "PIN", Description: "Enter the PIN", Format: "N"},
				{Type: "Password", ID: "OTP", Label: "Mobile OTP", Format: "N", Generator: "totp"},
			}
			if c.AuthMode != "explicit" || !c.PIN || !c.OTP || c.AuthExpression != "PIN AND OTP" || !slices.Equal(c.AuthObjects, want) {
				t.Errorf("got %+v", c)
			}
		}},
		{name: "other objects", response: `{"cert":{"certificates":["%s"]},"auth":{"mode":"explicit","objects":[{"type":"PasswordOOB","id":"SMS"}]}}`, check: func(t *testing.T, c *csc.Credential) {
			if c.AuthMode != "explicit" || c.PIN || c.OTP || len(c.AuthObjects) != 1 || c.AuthObjects[0].ID != "SMS" {
				t.Errorf("got %+v", c)
			}
		}},
		{name: "objects in braces", response: `{"cert":{"certificates":["%s"]},"auth":{"mode":"explicit","objects":{"type":"Password","id":"PIN"}}}`, check: func(t *testing.T, c *csc.Credential) {
			if c.AuthMode != "implicit" || len(c.AuthObjects) != 0 {
				t.Errorf("got %+v", c)
			}
		}},
		{name: "version 1 mode", response: `{"cert":{"certificates":["%s"]},"authMode":"oauth2code"}`, check: func(t *testing.T, c *csc.Credential) {
			if c.AuthMode != "oauth2code" {
				t.Errorf("mode %q", c.AuthMode)
			}
		}},
		{name: "unpadded base64", response: `{"cert":{"certificates":["` + strings.TrimRight(leaf, "=") + `"]},"unknown":{"x":[1]}}`, check: func(t *testing.T, c *csc.Credential) {
			if c.Certificate == nil {
				t.Error("no certificate")
			}
		}},
		{name: "no certificates", response: `{"key":{"status":"enabled"}}`, fails: "no certificate"},
		{name: "empty certificates", response: `{"cert":{"certificates":[]}}`, fails: "no certificate"},
		{name: "not base64", response: `{"cert":{"certificates":["%s","***"]}}`, fails: "certificate 1 is not base64"},
		{name: "not a certificate", response: `{"cert":{"certificates":["AAAA"]}}`, fails: "certificate 0"},
		{name: "SCAL 3", response: `{"cert":{"certificates":["%s"]},"SCAL":"3"}`, fails: "SCAL"},
		{name: "not an object", response: `["%s"]`, fails: "JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, strings.ReplaceAll(tc.response, "%s", leaf))
			})
			got, err := c.Credential(t.Context(), "id")
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) || !strings.Contains(err.Error(), "credentials/info") {
					t.Errorf("got %v, want an error with %q", err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, got)
		})
	}
}

// --- authorize and sign -------------------------------------------------------

func TestSign(t *testing.T) {
	const (
		rsaEncryption = "1.2.840.113549.1.1.1"
		ecPublicKey   = "1.2.840.10045.2.1"
	)
	for _, tc := range []struct {
		name  string
		key   crypto.Signer
		hash  crypto.Hash
		pss   bool
		pin   string
		scal  int
		raw   bool
		algos []string
	}{
		{name: "P-256", key: p256Key(), hash: crypto.SHA256},
		{name: "P-256 PIN", key: p256Key(), hash: crypto.SHA256, pin: "123456"},
		{name: "P-256 SCAL 2", key: p256Key(), hash: crypto.SHA256, pin: "123456", scal: 2},
		{name: "P-256 r and s", key: p256Key(), hash: crypto.SHA256, raw: true, scal: 2},
		{name: "P-256 SHA-512", key: p256Key(), hash: crypto.SHA512},
		{name: "P-384", key: p384Key(), hash: crypto.SHA384, pin: "abc", scal: 2},
		{name: "P-384 r and s", key: p384Key(), hash: crypto.SHA384, raw: true},
		{name: "P-384 id-ecPublicKey only", key: p384Key(), hash: crypto.SHA384, algos: []string{ecPublicKey}},
		{name: "RSA", key: rsaKey(), hash: crypto.SHA256},
		{name: "RSA PIN", key: rsaKey(), hash: crypto.SHA256, pin: "0000"},
		{name: "RSA SCAL 2", key: rsaKey(), hash: crypto.SHA384, pin: "0000", scal: 2},
		{name: "RSA SHA-512", key: rsaKey(), hash: crypto.SHA512},
		{name: "RSA rsaEncryption only", key: rsaKey(), hash: crypto.SHA256, algos: []string{rsaEncryption}},
		{name: "RSA PSS", key: rsaKey(), hash: crypto.SHA256, pss: true},
		{name: "RSA PSS SHA-384 SCAL 2", key: rsaKey(), hash: crypto.SHA384, pss: true, pin: "0000", scal: 2},
		{name: "RSA PSS SHA-512", key: rsaKey(), hash: crypto.SHA512, pss: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred := credential(t, "signer", tc.key)
			cred.PIN, cred.SCAL, cred.RawECDSA, cred.Algorithms = tc.pin, tc.scal, tc.raw, tc.algos
			s := csctest.New(t, cred)
			c := client(s)
			ctx := t.Context()

			got, err := c.Credential(ctx, "signer")
			if err != nil {
				t.Fatal(err)
			}
			if !got.KeyEnabled || got.PIN != (tc.pin != "") || got.SCAL != max(tc.scal, 1) {
				t.Fatalf("credential %+v", got)
			}
			digests := [][]byte{digest(tc.hash, "one"), digest(tc.hash, "two")}
			auth, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: got.ID, Digests: digests, Hash: tc.hash, PIN: tc.pin})
			if err != nil {
				t.Fatal(err)
			}
			if auth.SAD == "" || auth.Expires != 5*time.Minute {
				t.Errorf("authorization %+v", auth)
			}
			sigs, err := c.SignHash(ctx, csc.SignRequest{Credential: got, SAD: auth.SAD, Digests: digests, Hash: tc.hash, PSS: tc.pss})
			if err != nil {
				t.Fatal(err)
			}
			if len(sigs) != len(digests) {
				t.Fatalf("%d signatures for %d digests", len(sigs), len(digests))
			}
			for i, sig := range sigs {
				verify(t, got.Certificate, tc.hash, tc.pss, digests[i], sig)
			}
			if _, isEC := tc.key.(*ecdsa.PrivateKey); isEC {
				if isDER := ecdsa.VerifyASN1(got.Certificate.PublicKey.(*ecdsa.PublicKey), digests[0], sigs[0]); isDER == tc.raw {
					t.Errorf("the signature is DER: %v, want %v", isDER, !tc.raw)
				}
			}
			if s.Signed() != len(digests) {
				t.Errorf("the service signed %d hashes", s.Signed())
			}
		})
	}
}

func TestAuthorization(t *testing.T) {
	const pin = "the signer's PIN 4711"
	scal1 := credential(t, "scal1", p256Key())
	scal1.PIN = pin
	scal2 := credential(t, "scal2", p256Key())
	scal2.PIN, scal2.SCAL = pin, 2
	off := credential(t, "off", p256Key())
	off.Disabled = true
	s := csctest.New(t, scal1, scal2, off)
	c := client(s)
	ctx := t.Context()
	h := crypto.SHA256
	one, two, other := digest(h, "one"), digest(h, "two"), digest(h, "other")

	get := func(t *testing.T, id string) *csc.Credential {
		t.Helper()
		cred, err := c.Credential(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	authorize := func(t *testing.T, id string, n int, digests ...[]byte) string {
		t.Helper()
		auth, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: id, Digests: digests, Hash: h, PIN: pin, NumSignatures: n})
		if err != nil {
			t.Fatal(err)
		}
		return auth.SAD
	}

	t.Run("wrong PIN", func(t *testing.T) {
		const wrong = "not the PIN 0815"
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal1", PIN: wrong, OTP: "an OTP 2342"})
		e := serviceError(t, err, 400, "invalid_authentication_data")
		if e.Description != "The authentication data is invalid" {
			t.Errorf("description %q", e.Description)
		}
		if msg := err.Error(); strings.Contains(msg, wrong) || strings.Contains(msg, "2342") || !strings.Contains(msg, "credentials/authorize") {
			t.Errorf("error %q", msg)
		}
	})
	t.Run("no PIN", func(t *testing.T) {
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal1"})
		serviceError(t, err, 400, "invalid_authentication_data")
	})
	t.Run("PIN among the authentication data", func(t *testing.T) {
		if _, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal1", AuthData: map[string]string{"PIN": pin}}); err != nil {
			t.Error(err)
		}
	})
	t.Run("SCAL 2 needs the hashes", func(t *testing.T) {
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal2", PIN: pin})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("SCAL 2 refuses another hash", func(t *testing.T) {
		cred := get(t, "scal2")
		sad := authorize(t, cred.ID, 0, one)
		_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{other}, Hash: h})
		e := serviceError(t, err, 400, "invalid_request")
		if !strings.Contains(e.Description, "not authorized") {
			t.Errorf("description %q", e.Description)
		}
		// The authorization still holds for its own.
		if _, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{one}, Hash: h}); err != nil {
			t.Error(err)
		}
	})
	t.Run("SCAL 2 signs a hash once", func(t *testing.T) {
		cred := get(t, "scal2")
		sad := authorize(t, cred.ID, 0, one, two)
		if _, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{one}, Hash: h}); err != nil {
			t.Fatal(err)
		}
		_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{one}, Hash: h})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("SCAL 1 signs any hash", func(t *testing.T) {
		cred := get(t, "scal1")
		sad := authorize(t, cred.ID, 0, one)
		if _, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{other}, Hash: h}); err != nil {
			t.Error(err)
		}
	})
	t.Run("SAD used up", func(t *testing.T) {
		cred := get(t, "scal1")
		sad := authorize(t, cred.ID, 0)
		req := csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{one}, Hash: h}
		if _, err := c.SignHash(ctx, req); err != nil {
			t.Fatal(err)
		}
		_, err := c.SignHash(ctx, req)
		e := serviceError(t, err, 400, "invalid_request")
		if e.Description != "Invalid parameter SAD" {
			t.Errorf("description %q", e.Description)
		}
	})
	t.Run("SAD for several signatures", func(t *testing.T) {
		cred := get(t, "scal1")
		sad := authorize(t, cred.ID, 3)
		req := csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{one, two}, Hash: h}
		if _, err := c.SignHash(ctx, req); err != nil {
			t.Fatal(err)
		}
		// One is left: two are too many, one is not.
		_, err := c.SignHash(ctx, req)
		serviceError(t, err, 400, "invalid_request")
		req.Digests = [][]byte{other}
		if _, err := c.SignHash(ctx, req); err != nil {
			t.Error(err)
		}
	})
	t.Run("SAD of another credential", func(t *testing.T) {
		sad := authorize(t, "scal1", 0)
		_, err := c.SignHash(ctx, csc.SignRequest{Credential: get(t, "scal2"), SAD: sad, Digests: [][]byte{one}, Hash: h})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("SAD expired", func(t *testing.T) {
		cred := get(t, "scal1")
		sad := authorize(t, cred.ID, 0)
		s.Expire()
		_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: sad, Digests: [][]byte{one}, Hash: h})
		e := serviceError(t, err, 400, "invalid_request")
		if e.Description != "SAD expired" {
			t.Errorf("description %q", e.Description)
		}
	})
	t.Run("no SAD", func(t *testing.T) {
		_, err := c.SignHash(ctx, csc.SignRequest{Credential: get(t, "scal1"), Digests: [][]byte{one}, Hash: h})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("disabled key", func(t *testing.T) {
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "off"})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("too many signatures", func(t *testing.T) {
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal1", PIN: pin, NumSignatures: csctest.MultiSign + 1})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("wrong access token", func(t *testing.T) {
		bad := &csc.Client{BaseURL: s.URL, Token: func(context.Context) (string, error) { return "not the token", nil }}
		_, err := bad.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal1", PIN: pin})
		serviceError(t, err, 401, "invalid_token")
	})
	t.Run("no access token", func(t *testing.T) {
		_, err := (&csc.Client{BaseURL: s.URL}).List(ctx, "")
		serviceError(t, err, 400, "invalid_request")
	})
}

// TestRequests checks what Authorize and SignHash send, against the
// specification's parameter tables.
func TestRequests(t *testing.T) {
	h := crypto.SHA256
	one, two := digest(h, "one"), digest(h, "two")
	leaf := chain(t, rsaKey())[0]
	var got map[string]any
	var endpoint string
	c, requests := stub(t, func(w http.ResponseWriter, e string, body map[string]any) {
		endpoint, got = e, body
		switch e {
		case "credentials/authorize":
			writeJSON(w, 200, map[string]any{"SAD": "sad"})
		case "signatures/signHash":
			writeJSON(w, 200, map[string]any{"signatures": []string{b64([]byte("sig"))}})
		}
	})
	ctx := t.Context()
	same := func(t *testing.T, wantEndpoint string, want map[string]any) {
		t.Helper()
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if endpoint != wantEndpoint || string(a) != string(b) {
			t.Errorf("%s got\n%s, want %s\n%s", endpoint, a, wantEndpoint, b)
		}
	}

	t.Run("authorize, bare", func(t *testing.T) {
		auth, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id"})
		if err != nil || auth.SAD != "sad" || auth.Expires != 0 {
			t.Fatalf("got %+v, %v", auth, err)
		}
		same(t, "credentials/authorize", map[string]any{"credentialID": "id", "numSignatures": 1})
	})
	t.Run("authorize, everything", func(t *testing.T) {
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{
			CredentialID: "id", Digests: [][]byte{one, two}, Hash: h, PIN: "1234", OTP: "987654",
			AuthData: map[string]string{"SMS": "", "Card": "x"}, ClientData: "tx-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		same(t, "credentials/authorize", map[string]any{
			"credentialID": "id", "numSignatures": 2,
			"hashes": []string{b64(one), b64(two)}, "hashAlgorithmOID": "2.16.840.1.101.3.4.2.1",
			"authData":   []map[string]string{{"id": "Card", "value": "x"}, {"id": "SMS"}, {"id": "PIN", "value": "1234"}, {"id": "OTP", "value": "987654"}},
			"clientData": "tx-1",
		})
	})
	t.Run("authorize, more signatures than hashes", func(t *testing.T) {
		if _, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id", Digests: [][]byte{one}, Hash: crypto.SHA256, NumSignatures: 4}); err != nil {
			t.Fatal(err)
		}
		if got["numSignatures"] != float64(4) {
			t.Errorf("numSignatures %v", got["numSignatures"])
		}
	})
	t.Run("sign", func(t *testing.T) {
		cred := &csc.Credential{ID: "id", Certificate: leaf}
		_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{one}, Hash: h, ClientData: "tx-1"})
		if err != nil {
			t.Fatal(err)
		}
		same(t, "signatures/signHash", map[string]any{
			"credentialID": "id", "SAD": "sad", "hashes": []string{b64(one)},
			"hashAlgorithmOID": "2.16.840.1.101.3.4.2.1", "signAlgo": "1.2.840.113549.1.1.11", "clientData": "tx-1",
		})
	})

	// What cannot be right is refused before anything is sent.
	before := requests.Load()
	cred := &csc.Credential{ID: "id", Certificate: leaf}
	sha1 := crypto.SHA1.New()
	for name, call := range map[string]func() error{
		"authorize without a credential": func() error {
			_, err := c.Authorize(ctx, csc.AuthorizeRequest{})
			return err
		},
		"authorize with SHA-1": func() error {
			_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id", Digests: [][]byte{sha1.Sum(nil)}, Hash: crypto.SHA1})
			return err
		},
		"authorize with no hash algorithm": func() error {
			_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id", Digests: [][]byte{one}})
			return err
		},
		"authorize with a short digest": func() error {
			_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id", Digests: [][]byte{one[:20]}, Hash: h})
			return err
		},
		"authorize for a negative number": func() error {
			_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id", NumSignatures: -1})
			return err
		},
		"sign without a credential": func() error {
			_, err := c.SignHash(ctx, csc.SignRequest{SAD: "sad", Digests: [][]byte{one}, Hash: h})
			return err
		},
		"sign without a certificate": func() error {
			_, err := c.SignHash(ctx, csc.SignRequest{Credential: &csc.Credential{ID: "id"}, SAD: "sad", Digests: [][]byte{one}, Hash: h})
			return err
		},
		"sign nothing": func() error {
			_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: "sad", Hash: h})
			return err
		},
		"sign with SHA-1": func() error {
			_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{sha1.Sum(nil)}, Hash: crypto.SHA1})
			return err
		},
		"sign a digest of another algorithm": func() error {
			_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{one}, Hash: crypto.SHA384})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if n := requests.Load() - before; n != 0 {
		t.Errorf("%d requests were made for what was to be refused before", n)
	}
}

func TestAuthorizeResponses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		response string
		fails    string
		expires  time.Duration
	}{
		{name: "SAD", status: 200, response: `{"SAD":"x"}`},
		{name: "lifetime", status: 200, response: `{"SAD":"x","expiresIn":120}`, expires: 2 * time.Minute},
		{name: "lifetime as a string", status: 200, response: `{"SAD":"x","expiresIn":"3600"}`, expires: time.Hour},
		{name: "lifetime that is none", status: 200, response: `{"SAD":"x","expiresIn":"soon"}`},
		{name: "no SAD", status: 200, response: `{}`, fails: "no SAD"},
		{name: "pending", status: 202, response: `{"handle":"h"}`, fails: "another channel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.response)
			})
			auth, err := c.Authorize(t.Context(), csc.AuthorizeRequest{CredentialID: "id"})
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Errorf("got %v, want an error with %q", err, tc.fails)
				}
				return
			}
			if err != nil || auth.SAD != "x" || auth.Expires != tc.expires {
				t.Errorf("got %+v, %v", auth, err)
			}
		})
	}
}

// --- algorithms -----------------------------------------------------------------

func TestSignAlgorithm(t *testing.T) {
	const (
		rsaEncryption = "1.2.840.113549.1.1.1"
		rsaPSS        = "1.2.840.113549.1.1.10"
		sha256RSA     = "1.2.840.113549.1.1.11"
		sha384RSA     = "1.2.840.113549.1.1.12"
		sha512RSA     = "1.2.840.113549.1.1.13"
		ecPublicKey   = "1.2.840.10045.2.1"
		ecdsaSHA256   = "1.2.840.10045.4.3.2"
		ecdsaSHA384   = "1.2.840.10045.4.3.3"
		ecdsaSHA512   = "1.2.840.10045.4.3.4"
		sha256OID     = "2.16.840.1.101.3.4.2.1"
		sha384OID     = "2.16.840.1.101.3.4.2.2"
		sha512OID     = "2.16.840.1.101.3.4.2.3"
	)
	rsaCert, ecCert := chain(t, rsaKey())[0], chain(t, p256Key())[0]
	edCert := &x509.Certificate{PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))}
	oids := func(dotted ...string) (out []asn1.ObjectIdentifier) {
		for _, d := range dotted {
			var oid asn1.ObjectIdentifier
			for _, arc := range strings.Split(d, ".") {
				var n int
				fmt.Sscan(arc, &n)
				oid = append(oid, n)
			}
			out = append(out, oid)
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		cert     *x509.Certificate
		hash     crypto.Hash
		pss      bool
		listed   []string
		algo     string // "" means ErrAlgorithm
		hashAlgo string
		params   bool
	}{
		{"ECDSA SHA-256", ecCert, crypto.SHA256, false, nil, ecdsaSHA256, sha256OID, false},
		{"ECDSA SHA-384", ecCert, crypto.SHA384, false, nil, ecdsaSHA384, sha384OID, false},
		{"ECDSA SHA-512", ecCert, crypto.SHA512, false, nil, ecdsaSHA512, sha512OID, false},
		{"ECDSA listed", ecCert, crypto.SHA256, false, []string{ecPublicKey, ecdsaSHA256}, ecdsaSHA256, sha256OID, false},
		{"ECDSA key's own only", ecCert, crypto.SHA384, false, []string{ecPublicKey}, ecPublicKey, sha384OID, false},
		{"ECDSA other digest only", ecCert, crypto.SHA384, false, []string{ecdsaSHA256}, "", "", false},
		{"ECDSA with RSA's", ecCert, crypto.SHA256, false, []string{rsaEncryption, sha256RSA}, "", "", false},
		{"ECDSA PSS", ecCert, crypto.SHA256, true, nil, "", "", false},
		{"RSA SHA-256", rsaCert, crypto.SHA256, false, nil, sha256RSA, sha256OID, false},
		{"RSA SHA-384", rsaCert, crypto.SHA384, false, nil, sha384RSA, sha384OID, false},
		{"RSA SHA-512", rsaCert, crypto.SHA512, false, nil, sha512RSA, sha512OID, false},
		{"RSA listed", rsaCert, crypto.SHA512, false, []string{rsaEncryption, sha512RSA}, sha512RSA, sha512OID, false},
		{"RSA key's own only", rsaCert, crypto.SHA512, false, []string{rsaEncryption}, rsaEncryption, sha512OID, false},
		{"RSA key's own and another digest", rsaCert, crypto.SHA512, false, []string{sha256RSA, rsaEncryption}, rsaEncryption, sha512OID, false},
		{"RSA other digest only", rsaCert, crypto.SHA512, false, []string{sha256RSA}, "", "", false},
		{"RSA with ECDSA's", rsaCert, crypto.SHA256, false, []string{ecdsaSHA256}, "", "", false},
		{"RSA with something else", rsaCert, crypto.SHA256, false, []string{"0.4.0.127.0.7.1.1.4.1.3"}, "", "", false},
		{"RSA PSS only", rsaCert, crypto.SHA256, false, []string{rsaPSS}, "", "", false},
		{"PSS", rsaCert, crypto.SHA256, true, nil, rsaPSS, sha256OID, true},
		{"PSS listed", rsaCert, crypto.SHA384, true, []string{rsaEncryption, rsaPSS}, rsaPSS, sha384OID, true},
		{"PSS not listed", rsaCert, crypto.SHA256, true, []string{rsaEncryption, sha256RSA}, "", "", false},
		{"Ed25519", edCert, crypto.SHA512, false, nil, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			c, requests := stub(t, func(w http.ResponseWriter, _ string, body map[string]any) {
				got = body
				writeJSON(w, 200, map[string]any{"signatures": []string{"AAAA"}})
			})
			cred := &csc.Credential{ID: "id", Certificate: tc.cert, Algorithms: oids(tc.listed...)}
			_, err := c.SignHash(t.Context(), csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{digest(tc.hash, "x")}, Hash: tc.hash, PSS: tc.pss})
			if tc.algo == "" {
				if !errors.Is(err, csc.ErrAlgorithm) {
					t.Errorf("got %v, want ErrAlgorithm", err)
				}
				if requests.Load() != 0 {
					t.Error("a request was made")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, hasParams := got["signAlgoParams"]
			if got["signAlgo"] != tc.algo || got["hashAlgorithmOID"] != tc.hashAlgo || hasParams != tc.params {
				t.Errorf("signAlgo %v, hashAlgorithmOID %v, params %v; want %s, %s, %v", got["signAlgo"], got["hashAlgorithmOID"], hasParams, tc.algo, tc.hashAlgo, tc.params)
			}
		})
	}
}

// TestPSSParams compares the signAlgoParams sent for RSASSA-PSS with the
// RSASSA-PSS-params built here with encoding/asn1, and with those the
// standard library writes into a certificate signed that way: the encoding
// package sign writes into the CMS.
func TestPSSParams(t *testing.T) {
	type algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	type params struct {
		Hash algorithm `asn1:"explicit,tag:0"`
		MGF  algorithm `asn1:"explicit,tag:1"`
		Salt int       `asn1:"explicit,tag:2"`
	}
	for _, tc := range []struct {
		hash crypto.Hash
		oid  asn1.ObjectIdentifier
		x509 x509.SignatureAlgorithm
	}{
		{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, x509.SHA256WithRSAPSS},
		{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, x509.SHA384WithRSAPSS},
		{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, x509.SHA512WithRSAPSS},
	} {
		t.Run(tc.hash.String(), func(t *testing.T) {
			hashAlg := algorithm{tc.oid, asn1.NullRawValue}
			inner, err := asn1.Marshal(hashAlg)
			if err != nil {
				t.Fatal(err)
			}
			want, err := asn1.Marshal(params{
				Hash: hashAlg,
				MGF:  algorithm{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, asn1.RawValue{FullBytes: inner}},
				Salt: tc.hash.Size(),
			})
			if err != nil {
				t.Fatal(err)
			}

			var sent string
			c, _ := stub(t, func(w http.ResponseWriter, _ string, body map[string]any) {
				sent, _ = body["signAlgoParams"].(string)
				writeJSON(w, 200, map[string]any{"signatures": []string{"AAAA"}})
			})
			cred := &csc.Credential{ID: "id", Certificate: chain(t, rsaKey())[0]}
			if _, err := c.SignHash(t.Context(), csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{digest(tc.hash, "x")}, Hash: tc.hash, PSS: true}); err != nil {
				t.Fatal(err)
			}
			got, err := base64.StdEncoding.DecodeString(sent)
			if err != nil {
				t.Fatalf("signAlgoParams %q: %v", sent, err)
			}
			if string(got) != string(want) {
				t.Errorf("signAlgoParams\n%x, want\n%x", got, want)
			}

			// The same parameters, from a certificate the key signs so.
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), SignatureAlgorithm: tc.x509, NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, rsaKey().Public(), rsaKey())
			if err != nil {
				t.Fatal(err)
			}
			var cert struct {
				TBS       asn1.RawValue
				Algorithm algorithm
				Signature asn1.BitString
			}
			if _, err := asn1.Unmarshal(der, &cert); err != nil {
				t.Fatal(err)
			}
			if string(got) != string(cert.Algorithm.Parameters.FullBytes) {
				t.Errorf("signAlgoParams\n%x, the certificate's\n%x", got, cert.Algorithm.Parameters.FullBytes)
			}
		})
	}
}

func TestSignResponses(t *testing.T) {
	sig := b64([]byte("signature"))
	for _, tc := range []struct {
		name     string
		response string
		fails    string
		want     []string
	}{
		{name: "two", response: `{"signatures":["` + sig + `","` + sig + `"]}`, want: []string{"signature", "signature"}},
		{name: "unpadded", response: `{"signatures":["c2ln","c2lnMQ"],"responseID":"x"}`, want: []string{"sig", "sig1"}},
		{name: "one too few", response: `{"signatures":["` + sig + `"]}`, fails: "1 signatures for 2 digests"},
		{name: "one too many", response: `{"signatures":["` + sig + `","` + sig + `","` + sig + `"]}`, fails: "3 signatures for 2 digests"},
		{name: "none", response: `{}`, fails: "0 signatures for 2 digests"},
		{name: "asynchronous", response: `{"responseID":"later"}`, fails: "0 signatures for 2 digests"},
		{name: "not base64", response: `{"signatures":["` + sig + `","*not base64*"]}`, fails: "signature 1 is not base64"},
		{name: "base64url", response: `{"signatures":["` + sig + `","_-_-"]}`, fails: "signature 1 is not base64"},
		{name: "empty", response: `{"signatures":["","` + sig + `"]}`, fails: "signature 0 is empty"},
		{name: "not strings", response: `{"signatures":[1,2]}`, fails: "JSON"},
		{name: "not JSON", response: `<html>ok</html>`, fails: "JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tc.response)
			})
			h := crypto.SHA256
			cred := &csc.Credential{ID: "id", Certificate: chain(t, p256Key())[0]}
			got, err := c.SignHash(t.Context(), csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{digest(h, "1"), digest(h, "2")}, Hash: h})
			if tc.fails != "" {
				if err == nil || got != nil || !strings.Contains(err.Error(), tc.fails) || !strings.Contains(err.Error(), "signatures/signHash") {
					t.Errorf("got %q, %v; want an error with %q", got, err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var values []string
			for _, s := range got {
				values = append(values, string(s))
			}
			if !slices.Equal(values, tc.want) {
				t.Errorf("got %q, want %q", values, tc.want)
			}
		})
	}
}

// --- OAuth ----------------------------------------------------------------------

func pkce() (verifier, challenge string) {
	b := make([]byte, 32)
	rand.Read(b)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestAuthCodeURL(t *testing.T) {
	h := crypto.SHA256
	// Digests whose base64 has every character base64url changes.
	one, two := digest(h, "one"), append([]byte{0xfb, 0xff, 0xfe}, digest(h, "two")[3:]...)
	c := &csc.Client{BaseURL: "https://service.example/csc/v2/"}

	query := func(t *testing.T, r csc.OAuthRequest) (string, url.Values) {
		t.Helper()
		raw, err := c.AuthCodeURL(r)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		for key, values := range q {
			if len(values) != 1 {
				t.Errorf("%s given %d times", key, len(values))
			}
		}
		u.RawQuery = ""
		return u.String(), q
	}
	same := func(t *testing.T, q url.Values, want map[string]string) {
		t.Helper()
		for key, value := range want {
			if q.Get(key) != value {
				t.Errorf("%s = %q, want %q", key, q.Get(key), value)
			}
		}
		for key := range q {
			if _, ok := want[key]; !ok {
				t.Errorf("%s = %q is not expected", key, q.Get(key))
			}
		}
	}

	t.Run("everything", func(t *testing.T) {
		_, challenge := pkce()
		base, q := query(t, csc.OAuthRequest{
			ClientID: "app", RedirectURI: "https://app.example/back?x=1", State: "st&ate",
			CredentialID: "cred/1 &=?", Digests: [][]byte{one, two}, Hash: h,
			CodeChallenge: challenge, Lang: "de-DE", ClientData: "tx-1",
		})
		if base != "https://service.example/csc/v2/oauth2/authorize" {
			t.Errorf("endpoint %s", base)
		}
		// The hashes are base64url, separated by commas.
		var decoded [][]byte
		for _, e := range strings.Split(q.Get("hashes"), ",") {
			if strings.ContainsAny(e, "+/=") {
				t.Errorf("hash %q is not unpadded base64url", e)
			}
			d, err := base64.RawURLEncoding.DecodeString(e)
			if err != nil {
				t.Fatalf("hash %q: %v", e, err)
			}
			decoded = append(decoded, d)
		}
		if len(decoded) != 2 || string(decoded[0]) != string(one) || string(decoded[1]) != string(two) {
			t.Errorf("hashes %q do not decode to the digests", q.Get("hashes"))
		}
		same(t, q, map[string]string{
			"response_type": "code", "scope": "credential", "client_id": "app",
			"redirect_uri": "https://app.example/back?x=1", "state": "st&ate",
			"credentialID": "cred/1 &=?", "numSignatures": "2",
			"hashes": q.Get("hashes"), "hashAlgorithmOID": "2.16.840.1.101.3.4.2.1",
			"code_challenge": challenge, "code_challenge_method": "S256",
			"lang": "de-DE", "clientData": "tx-1",
		})
	})
	t.Run("least", func(t *testing.T) {
		_, q := query(t, csc.OAuthRequest{ClientID: "app", CredentialID: "cred"})
		same(t, q, map[string]string{
			"response_type": "code", "scope": "credential", "client_id": "app", "credentialID": "cred", "numSignatures": "1",
		})
	})
	t.Run("number of signatures", func(t *testing.T) {
		_, q := query(t, csc.OAuthRequest{ClientID: "app", CredentialID: "cred", Digests: [][]byte{digest(crypto.SHA512, "x")}, Hash: crypto.SHA512, NumSignatures: 5})
		if q.Get("numSignatures") != "5" || q.Get("hashAlgorithmOID") != "2.16.840.1.101.3.4.2.3" {
			t.Errorf("query %v", q)
		}
	})
	t.Run("another base", func(t *testing.T) {
		// As info gives it: the endpoints are at oauth2/ under it.
		for _, base := range []string{"https://login.example/", "https://login.example"} {
			got, _ := query(t, csc.OAuthRequest{ClientID: "app", CredentialID: "cred", BaseURL: base})
			if got != "https://login.example/oauth2/authorize" {
				t.Errorf("base %s: endpoint %s", base, got)
			}
		}
	})
	for name, r := range map[string]csc.OAuthRequest{
		"no client":          {CredentialID: "cred"},
		"no credential":      {ClientID: "app"},
		"SHA-1":              {ClientID: "app", CredentialID: "cred", Digests: [][]byte{make([]byte, 20)}, Hash: crypto.SHA1},
		"no hash algorithm":  {ClientID: "app", CredentialID: "cred", Digests: [][]byte{one}},
		"short digest":       {ClientID: "app", CredentialID: "cred", Digests: [][]byte{one[:16]}, Hash: h},
		"negative number":    {ClientID: "app", CredentialID: "cred", NumSignatures: -2},
		"base without host":  {ClientID: "app", CredentialID: "cred", BaseURL: "login.example"},
		"base with a query":  {ClientID: "app", CredentialID: "cred", BaseURL: "https://login.example/?next=x"},
		"https to http base": {ClientID: "app", CredentialID: "cred", BaseURL: "http://login.example/"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := c.AuthCodeURL(r); err == nil {
				t.Errorf("got %s", got)
			}
		})
	}
	t.Run("no base", func(t *testing.T) {
		if _, err := (&csc.Client{}).AuthCodeURL(csc.OAuthRequest{ClientID: "app", CredentialID: "cred"}); err == nil {
			t.Error("no error")
		}
	})
}

func TestOAuth(t *testing.T) {
	h := crypto.SHA256
	one, two, other := digest(h, "one"), digest(h, "two"), digest(h, "other")
	scal1 := credential(t, "scal1", rsaKey())
	scal1.OAuth = true
	scal2 := credential(t, "scal2", p256Key())
	scal2.OAuth, scal2.SCAL = true, 2
	pinned := credential(t, "pin", p256Key())
	pinned.PIN = "1234"
	s := csctest.New(t, scal1, scal2, pinned)
	c := client(s)
	ctx := t.Context()
	const redirect = "https://app.example/signed?doc=7"

	// approve is the signer's browser at the service's page: it follows
	// the URL and returns what the service sends it back with.
	approve := func(t *testing.T, authURL string) url.Values {
		t.Helper()
		browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := browser.Get(authURL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("the service answered %d: %s", resp.StatusCode, body)
		}
		back, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if got := back.Scheme + "://" + back.Host + back.Path; got != "https://app.example/signed" || back.Query().Get("doc") != "7" {
			t.Fatalf("sent back to %s", back)
		}
		return back.Query()
	}
	get := func(t *testing.T, id string) *csc.Credential {
		t.Helper()
		cred, err := c.Credential(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if cred.AuthMode != "oauth2code" {
			t.Fatalf("mode %q", cred.AuthMode)
		}
		return cred
	}

	for _, id := range []string{"scal1", "scal2"} {
		t.Run("flow "+id, func(t *testing.T) {
			cred := get(t, id)
			info, err := c.Info(ctx)
			if err != nil {
				t.Fatal(err)
			}
			verifier, challenge := pkce()
			authURL, err := c.AuthCodeURL(csc.OAuthRequest{
				ClientID: s.ClientID, RedirectURI: redirect, State: "state-1", CredentialID: cred.ID,
				Digests: [][]byte{one, two}, Hash: h, CodeChallenge: challenge, BaseURL: info.OAuth2,
			})
			if err != nil {
				t.Fatal(err)
			}
			back := approve(t, authURL)
			if back.Get("state") != "state-1" || back.Get("code") == "" {
				t.Fatalf("sent back with %v", back)
			}
			exchange := csc.ExchangeRequest{
				Code: back.Get("code"), ClientID: s.ClientID, ClientSecret: s.ClientSecret,
				RedirectURI: redirect, CodeVerifier: verifier, BaseURL: info.OAuth2,
			}
			auth, err := c.Exchange(ctx, exchange)
			if err != nil {
				t.Fatal(err)
			}
			if auth.SAD == "" || auth.Expires != 5*time.Minute {
				t.Errorf("authorization %+v", auth)
			}
			if id == "scal2" {
				_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: auth.SAD, Digests: [][]byte{other}, Hash: h})
				serviceError(t, err, 400, "invalid_request")
			}
			// In the order the service did not get them in.
			digests := [][]byte{two, one}
			sigs, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: auth.SAD, Digests: digests, Hash: h})
			if err != nil {
				t.Fatal(err)
			}
			for i, sig := range sigs {
				verify(t, cred.Certificate, h, false, digests[i], sig)
			}
			// The authorization is used up, and the code was good once.
			_, err = c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: auth.SAD, Digests: [][]byte{one}, Hash: h})
			serviceError(t, err, 400, "invalid_request")
			_, err = c.Exchange(ctx, exchange)
			serviceError(t, err, 400, "invalid_grant")
		})
	}

	t.Run("approved", func(t *testing.T) {
		cred := get(t, "scal2")
		code := s.Approve(cred.ID, [][]byte{one})
		// The endpoints under the API's base, and no PKCE.
		auth, err := c.Exchange(ctx, csc.ExchangeRequest{Code: code, ClientID: s.ClientID, ClientSecret: s.ClientSecret})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: auth.SAD, Digests: [][]byte{other}, Hash: h})
		serviceError(t, err, 400, "invalid_request")
		sigs, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: auth.SAD, Digests: [][]byte{one}, Hash: h})
		if err != nil {
			t.Fatal(err)
		}
		verify(t, cred.Certificate, h, false, one, sigs[0])
	})
	t.Run("token in the header", func(t *testing.T) {
		// The access token for the credential does for the service's too.
		code := s.Approve("scal1", [][]byte{one})
		auth, err := c.Exchange(ctx, csc.ExchangeRequest{Code: code, ClientID: s.ClientID, ClientSecret: s.ClientSecret})
		if err != nil {
			t.Fatal(err)
		}
		own := &csc.Client{BaseURL: s.URL, Token: func(context.Context) (string, error) { return auth.SAD, nil }}
		cred, err := own.Credential(ctx, "scal1")
		if err != nil {
			t.Fatal(err)
		}
		sigs, err := own.SignHash(ctx, csc.SignRequest{Credential: cred, Digests: [][]byte{one}, Hash: h, PSS: true})
		if err != nil {
			t.Fatal(err)
		}
		verify(t, cred.Certificate, h, true, one, sigs[0])
		if _, err := own.Credential(ctx, "scal2"); err == nil {
			t.Error("the token gave another credential")
		}
	})
	t.Run("PKCE", func(t *testing.T) {
		verifier, challenge := pkce()
		for _, tc := range []struct {
			name, verifier string
			ok             bool
		}{
			{"wrong verifier", "not" + verifier, false},
			{"no verifier", "", false},
			{"verifier", verifier, true},
		} {
			code := s.ApprovePKCE("scal1", nil, challenge)
			_, err := c.Exchange(ctx, csc.ExchangeRequest{Code: code, ClientID: s.ClientID, ClientSecret: s.ClientSecret, CodeVerifier: tc.verifier})
			if tc.ok && err != nil {
				t.Errorf("%s: %v", tc.name, err)
			} else if !tc.ok {
				serviceError(t, err, 400, "invalid_grant")
			}
		}
	})
	t.Run("wrong secret", func(t *testing.T) {
		const wrong = "a wrong secret 31337"
		code := s.Approve("scal1", nil)
		_, err := c.Exchange(ctx, csc.ExchangeRequest{Code: code, ClientID: s.ClientID, ClientSecret: wrong})
		serviceError(t, err, 400, "invalid_request")
		if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), code) {
			t.Errorf("error %q", err)
		}
	})
	t.Run("another redirect URI", func(t *testing.T) {
		_, challenge := pkce()
		authURL, err := c.AuthCodeURL(csc.OAuthRequest{ClientID: s.ClientID, RedirectURI: redirect, CredentialID: "scal1", CodeChallenge: challenge})
		if err != nil {
			t.Fatal(err)
		}
		code := approve(t, authURL).Get("code")
		_, err = c.Exchange(ctx, csc.ExchangeRequest{Code: code, ClientID: s.ClientID, ClientSecret: s.ClientSecret, RedirectURI: "https://evil.example/"})
		serviceError(t, err, 400, "invalid_grant")
	})
	t.Run("SCAL 2 without hashes", func(t *testing.T) {
		_, challenge := pkce()
		authURL, err := c.AuthCodeURL(csc.OAuthRequest{ClientID: s.ClientID, RedirectURI: redirect, State: "s", CredentialID: "scal2", CodeChallenge: challenge})
		if err != nil {
			t.Fatal(err)
		}
		if back := approve(t, authURL); back.Get("error") != "invalid_request" || back.Get("code") != "" || back.Get("state") != "s" {
			t.Errorf("sent back with %v", back)
		}
	})
	t.Run("code expired", func(t *testing.T) {
		code := s.Approve("scal1", nil)
		s.Expire()
		_, err := c.Exchange(ctx, csc.ExchangeRequest{Code: code, ClientID: s.ClientID, ClientSecret: s.ClientSecret})
		serviceError(t, err, 400, "invalid_grant")
	})
	t.Run("authorize refuses the credential", func(t *testing.T) {
		_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "scal1"})
		serviceError(t, err, 400, "invalid_request")
	})
	t.Run("nothing to exchange", func(t *testing.T) {
		for _, r := range []csc.ExchangeRequest{{ClientID: s.ClientID}, {Code: "x"}} {
			_, err := c.Exchange(ctx, r)
			var e *csc.Error
			if err == nil || errors.As(err, &e) {
				t.Errorf("got %v, want a refusal before the request", err)
			}
		}
	})
}

func TestExchange(t *testing.T) {
	var form url.Values
	var header http.Header
	respond := `{"access_token":"at","token_type":"Bearer","expires_in":300}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/base/oauth2/token" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		r.ParseForm()
		form, header = r.PostForm, r.Header
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, respond)
	}))
	t.Cleanup(srv.Close)
	c := &csc.Client{BaseURL: "http://unused.invalid/csc/v2", Token: func(context.Context) (string, error) {
		t.Error("the token request asked for the access token")
		return "service", nil
	}}
	ctx := t.Context()

	auth, err := c.Exchange(ctx, csc.ExchangeRequest{
		Code: "c o+d/e", ClientID: "app", ClientSecret: "s&cret", RedirectURI: "https://app.example/back?x=1",
		CodeVerifier: "verifier", BaseURL: srv.URL + "/base/",
	})
	if err != nil {
		t.Fatal(err)
	}
	if auth.SAD != "at" || auth.Expires != 5*time.Minute {
		t.Errorf("authorization %+v", auth)
	}
	want := url.Values{
		"grant_type": {"authorization_code"}, "code": {"c o+d/e"}, "client_id": {"app"}, "client_secret": {"s&cret"},
		"redirect_uri": {"https://app.example/back?x=1"}, "code_verifier": {"verifier"},
	}
	if form.Encode() != want.Encode() {
		t.Errorf("form %v, want %v", form, want)
	}
	if ct := header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Errorf("content type %q", ct)
	}
	if header.Get("Authorization") != "" {
		t.Errorf("Authorization %q", header.Get("Authorization"))
	}

	t.Run("least", func(t *testing.T) {
		if _, err := c.Exchange(ctx, csc.ExchangeRequest{Code: "code", ClientID: "app", BaseURL: srv.URL + "/base"}); err != nil {
			t.Fatal(err)
		}
		want := url.Values{"grant_type": {"authorization_code"}, "code": {"code"}, "client_id": {"app"}}
		if form.Encode() != want.Encode() {
			t.Errorf("form %v, want %v", form, want)
		}
	})
	for _, tc := range []struct {
		name, response string
		fails          string
		expires        time.Duration
	}{
		{name: "no lifetime", response: `{"access_token":"at","token_type":"Bearer"}`},
		{name: "no token type", response: `{"access_token":"at","expires_in":60}`, expires: time.Minute},
		{name: "bearer", response: `{"access_token":"at","token_type":"bearer","expires_in":"60"}`, expires: time.Minute},
		{name: "SAD", response: `{"access_token":"at","token_type":"SAD","credentialID":"x","refresh_token":"r"}`},
		{name: "no access token", response: `{"token_type":"Bearer","expires_in":300}`, fails: "no access token"},
		{name: "empty access token", response: `{"access_token":"","token_type":"Bearer"}`, fails: "no access token"},
		{name: "another token type", response: `{"access_token":"at","token_type":"DPoP"}`, fails: "token type"},
		{name: "not JSON", response: `access_token=at`, fails: "JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			respond = tc.response
			auth, err := c.Exchange(ctx, csc.ExchangeRequest{Code: "code", ClientID: "app", BaseURL: srv.URL + "/base"})
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) || !strings.Contains(err.Error(), "oauth2/token") {
					t.Errorf("got %v, want an error with %q", err, tc.fails)
				}
				return
			}
			if err != nil || auth.SAD != "at" || auth.Expires != tc.expires {
				t.Errorf("got %+v, %v", auth, err)
			}
		})
	}
}

// --- errors and transport -------------------------------------------------------

func TestTokenError(t *testing.T) {
	c, requests := stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
		writeJSON(w, 200, map[string]any{})
	})
	failed := errors.New("the token source is down")
	c.Token = func(context.Context) (string, error) { return "", failed }
	ctx := t.Context()
	cred := &csc.Credential{ID: "id", Certificate: chain(t, p256Key())[0]}
	for name, call := range map[string]func() error{
		"credentials/list": func() error { _, err := c.List(ctx, ""); return err },
		"credentials/info": func() error { _, err := c.Credential(ctx, "id"); return err },
		"credentials/authorize": func() error {
			_, err := c.Authorize(ctx, csc.AuthorizeRequest{CredentialID: "id"})
			return err
		},
		"signatures/signHash": func() error {
			_, err := c.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: "sad", Digests: [][]byte{digest(crypto.SHA256, "x")}, Hash: crypto.SHA256})
			return err
		},
	} {
		if err := call(); !errors.Is(err, failed) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if requests.Load() != 0 {
		t.Errorf("%d requests were made without a token", requests.Load())
	}
}

func TestBearer(t *testing.T) {
	var header, accept, contentType string
	c, _ := stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
		writeJSON(w, 200, map[string]any{})
	})
	c.HTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		header, accept, contentType = r.Header.Get("Authorization"), r.Header.Get("Accept"), r.Header.Get("Content-Type")
		return http.DefaultTransport.RoundTrip(r)
	})}
	for _, tc := range []struct {
		name  string
		token func(context.Context) (string, error)
		want  string
	}{
		{"none", nil, ""},
		{"empty", func(context.Context) (string, error) { return "", nil }, ""},
		{"token", func(context.Context) (string, error) { return "abc/DEF_123", nil }, "Bearer abc/DEF_123"},
	} {
		c.Token = tc.token
		if _, err := c.List(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		if header != tc.want || accept != "application/json" || contentType != "application/json" {
			t.Errorf("%s: Authorization %q, Accept %q, Content-Type %q", tc.name, header, accept, contentType)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestServiceErrors(t *testing.T) {
	long := strings.Repeat("An error page that goes on. ", 40)
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		code        string
		description string
	}{
		{"the API's", 400, `{"error":"invalid_request","error_description":"Invalid parameter SAD"}`, "invalid_request", "Invalid parameter SAD"},
		{"code only", 401, `{"error":"invalid_token"}`, "invalid_token", ""},
		{"a message", 500, `{"timestamp":1,"status":500,"error":"Internal Server Error","message":"Boom"}`, "Internal Server Error", "Boom"},
		{"not JSON", 500, "<html>\r\n<h1>Internal Server Error</h1>\n</html>", "", "<html>  <h1>Internal Server Error</h1> </html>"},
		{"long", 502, long, "", long[:200]},
		{"cut within a character", 500, strings.Repeat("x", 199) + "é", "", strings.Repeat("x", 199)},
		{"empty", 503, "", "", ""},
		{"other JSON", 404, `{"detail":"not here"}`, "", `{"detail":"not here"}`},
		{"JSON of other types", 400, `{"error":{"code":7},"error_description":["x"]}`, "", `{"error":{"code":7},"error_description":["x"]}`},
		{"a JSON array", 400, `["invalid_request"]`, "", `["invalid_request"]`},
		{"a redirect", 307, "", "", ""},
		{"a long description", 400, `{"error":"invalid_request","error_description":"` + strings.Repeat("d", 5000) + `"}`, "invalid_request", strings.Repeat("d", 1000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c *csc.Client
			var requests *atomic.Int32
			c, requests = stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
				if tc.status == 307 {
					w.Header().Set("Location", c.BaseURL+"/elsewhere")
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			_, err := c.Authorize(t.Context(), csc.AuthorizeRequest{CredentialID: "id", PIN: "1234"})
			e := serviceError(t, err, tc.status, tc.code)
			if e.Description != tc.description {
				t.Errorf("description %q, want %q", e.Description, tc.description)
			}
			if len(e.Description) > 1000 || !strings.Contains(err.Error(), "credentials/authorize") {
				t.Errorf("error %q", err)
			}
			if requests.Load() != 1 {
				t.Errorf("%d requests: the PIN went on to where a redirect pointed", requests.Load())
			}
		})
	}

	t.Run("from the service", func(t *testing.T) {
		s := csctest.New(t)
		c := client(s)
		s.Fail("credentials/list", 500, "", "<html><body>Bad Gateway</body></html>")
		_, err := c.List(t.Context(), "")
		if e := serviceError(t, err, 500, ""); e.Description != "<html><body>Bad Gateway</body></html>" {
			t.Errorf("description %q", e.Description)
		}
		s.Fail("credentials/list", 429, "too_many_requests", "Slow down")
		_, err = c.List(t.Context(), "")
		if e := serviceError(t, err, 429, "too_many_requests"); e.Description != "Slow down" || e.Error() != "the service answered 429 too_many_requests: Slow down" {
			t.Errorf("error %q", e)
		}
		// The failure was the next call's only.
		if _, err := c.List(t.Context(), ""); err != nil {
			t.Error(err)
		}
	})
}

func TestOversizedResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		ok   bool
	}{
		{"within", 1<<20 - 100, true},
		{"over", 1<<20 + 1, false},
		{"far over", 8 << 20, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := stub(t, func(w http.ResponseWriter, _ string, _ map[string]any) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"specs":"2.0.0.2","name":"`)
				io.WriteString(w, strings.Repeat("a", tc.size-len(`{"specs":"2.0.0.2","name":""}`)))
				io.WriteString(w, `"}`)
			})
			info, err := c.Info(t.Context())
			if tc.ok {
				if err != nil || info.Specs != "2.0.0.2" {
					t.Errorf("got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "larger than") {
				t.Errorf("got %v, want a refusal for its size", err)
			}
		})
	}
}

func TestContext(t *testing.T) {
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	c := &csc.Client{BaseURL: srv.URL}

	t.Run("cancelled while waiting", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-arrived
			cancel()
		}()
		_, err := c.Info(ctx)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "csc: info") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("cancelled before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := c.Exchange(ctx, csc.ExchangeRequest{Code: "c", ClientID: "app"})
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "csc: oauth2/token") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err := c.List(ctx, "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("nobody there", func(t *testing.T) {
		gone := httptest.NewServer(http.NotFoundHandler())
		gone.Close()
		_, err := (&csc.Client{BaseURL: gone.URL}).Info(t.Context())
		var e *csc.Error
		if err == nil || errors.As(err, &e) || !strings.Contains(err.Error(), "csc: info") {
			t.Errorf("got %v", err)
		}
	})
}

// TestConcurrent uses one Client from many goroutines; the race detector
// watches.
func TestConcurrent(t *testing.T) {
	cred := credential(t, "signer", p256Key())
	s := csctest.New(t, cred)
	c := client(s)
	h := crypto.SHA256
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := digest(h, fmt.Sprint(i))
			got, err := c.Credential(t.Context(), "signer")
			if err != nil {
				t.Error(err)
				return
			}
			auth, err := c.Authorize(t.Context(), csc.AuthorizeRequest{CredentialID: got.ID, Digests: [][]byte{d}, Hash: h})
			if err != nil {
				t.Error(err)
				return
			}
			sigs, err := c.SignHash(t.Context(), csc.SignRequest{Credential: got, SAD: auth.SAD, Digests: [][]byte{d}, Hash: h})
			if err != nil {
				t.Error(err)
				return
			}
			verify(t, got.Certificate, h, false, d, sigs[0])
		}()
	}
	wg.Wait()
	if s.Signed() != 8 {
		t.Errorf("the service signed %d hashes", s.Signed())
	}
}
