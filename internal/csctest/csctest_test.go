package csctest_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/internal/csctest"
)

// The requests here are written out by hand, from the specification's
// tables and samples, and sent with net/http: nothing of package csc.

const (
	sha256OID     = "2.16.840.1.101.3.4.2.1"
	sha384OID     = "2.16.840.1.101.3.4.2.2"
	rsaEncryption = "1.2.840.113549.1.1.1"
	rsaPSS        = "1.2.840.113549.1.1.10"
	sha256RSA     = "1.2.840.113549.1.1.11"
	sha384RSA     = "1.2.840.113549.1.1.12"
	ecPublicKey   = "1.2.840.10045.2.1"
	ecdsaSHA256   = "1.2.840.10045.4.3.2"

	// DER RSASSA-PSS-params (RFC 4055) for SHA-256, MGF1 with SHA-256 and
	// a salt of 32 bytes, in base64.
	pssSHA256 = "MDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEg"
	// The same with every default: SHA-1.
	pssDefaults = "MAA="
)

// selfSigned returns a certificate for the key, as a chain of one.
func selfSigned(t testing.TB, key crypto.Signer) []*x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xABCDEF),
		Subject:      pkix.Name{CommonName: "A Signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return []*x509.Certificate{cert}
}

func sum(message string) []byte {
	d := sha256.Sum256([]byte(message))
	return d[:]
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// answer is a response: its status and its JSON body, if it is JSON.
type answer struct {
	status int
	body   map[string]any
	raw    string
}

func (a answer) text(key string) string {
	s, _ := a.body[key].(string)
	return s
}

// post sends a JSON request with a bearer token; an empty token sends no
// Authorization header.
func post(t testing.TB, s *csctest.Server, endpoint, token string, body any) answer {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, s.URL+"/"+endpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return send(t, req)
}

func send(t testing.TB, req *http.Request) answer {
	t.Helper()
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, raw: string(raw)}
	if resp.StatusCode == http.StatusFound {
		a.raw = resp.Header.Get("Location")
	}
	json.Unmarshal(raw, &a.body)
	return a
}

// refused asserts an error body of the API.
func refused(t testing.TB, a answer, status int, code, description string) {
	t.Helper()
	if a.status != status || a.text("error") != code || (description != "" && a.text("error_description") != description) {
		t.Errorf("got %d %s, want %d %s: %s", a.status, a.raw, status, code, description)
	}
}

type object = map[string]any

// authorize returns a SAD.
func authorize(t testing.TB, s *csctest.Server, request object) string {
	t.Helper()
	a := post(t, s, "credentials/authorize", s.Token, request)
	if a.status != 200 || a.text("SAD") == "" || a.body["expiresIn"] != float64(300) {
		t.Fatalf("credentials/authorize: %d %s", a.status, a.raw)
	}
	return a.text("SAD")
}

// signatures returns the decoded signatures of a successful signHash.
func signatures(t testing.TB, a answer) [][]byte {
	t.Helper()
	if a.status != 200 {
		t.Fatalf("signatures/signHash: %d %s", a.status, a.raw)
	}
	list, _ := a.body["signatures"].([]any)
	var out [][]byte
	for _, e := range list {
		sig, err := base64.StdEncoding.DecodeString(e.(string))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sig)
	}
	return out
}

func newServer(t *testing.T) (s *csctest.Server, rsaKey *rsa.PrivateKey, ecKey *ecdsa.PrivateKey) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaChain, ecChain := selfSigned(t, rsaKey), selfSigned(t, ecKey)
	s = csctest.New(t,
		csctest.Credential{ID: "rsa", Key: rsaKey, Chain: rsaChain, PIN: "1234"},
		csctest.Credential{ID: "rsa2", Key: rsaKey, Chain: rsaChain, PIN: "1234", SCAL: 2},
		csctest.Credential{ID: "ec", Key: ecKey, Chain: ecChain},
		csctest.Credential{ID: "ec-raw", Key: ecKey, Chain: ecChain, RawECDSA: true, Algorithms: []string{ecPublicKey}},
		csctest.Credential{ID: "ec-oauth", Key: ecKey, Chain: ecChain, OAuth: true, SCAL: 2},
		csctest.Credential{ID: "off", Key: ecKey, Chain: ecChain, Disabled: true},
	)
	return s, rsaKey, ecKey
}

func TestService(t *testing.T) {
	s, _, _ := newServer(t)
	if !strings.HasSuffix(s.URL, "/csc/v2") || s.Token == "" {
		t.Fatalf("URL %q, token %q", s.URL, s.Token)
	}

	t.Run("info", func(t *testing.T) {
		a := post(t, s, "info", "", object{})
		if a.status != 200 || a.text("specs") != "2.0.0.2" || a.text("oauth2") != s.OAuthURL {
			t.Errorf("got %d %s", a.status, a.raw)
		}
		for _, key := range []string{"specs", "name", "logo", "region", "lang", "description", "authType", "methods", "signAlgorithms", "signature_formats", "conformance_levels"} {
			if _, ok := a.body[key]; !ok {
				t.Errorf("info lacks %s, which is required", key)
			}
		}
	})
	t.Run("access token", func(t *testing.T) {
		for _, endpoint := range []string{"credentials/list", "credentials/info", "credentials/authorize", "signatures/signHash"} {
			refused(t, post(t, s, endpoint, "", object{}), 400, "invalid_request", "Malformed authorization header.")
			refused(t, post(t, s, endpoint, "not-the-token", object{}), 401, "invalid_token", "")
		}
		req, _ := http.NewRequest(http.MethodPost, s.URL+"/credentials/list", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Basic "+s.Token)
		refused(t, send(t, req), 400, "invalid_request", "Malformed authorization header.")
	})
	t.Run("requests that are none", func(t *testing.T) {
		get, _ := http.NewRequest(http.MethodGet, s.URL+"/info", nil)
		refused(t, send(t, get), 405, "invalid_request", "")
		form, _ := http.NewRequest(http.MethodPost, s.URL+"/info", strings.NewReader("lang=en"))
		form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		refused(t, send(t, form), 400, "invalid_request", "")
		bad, _ := http.NewRequest(http.MethodPost, s.URL+"/info", strings.NewReader("{not JSON"))
		bad.Header.Set("Content-Type", "application/json")
		refused(t, send(t, bad), 400, "invalid_request", "")
		refused(t, post(t, s, "credentials/remove", s.Token, object{}), 404, "invalid_request", "")
		refused(t, post(t, s, "credentials/list", s.Token, object{"userID": 7}), 400, "invalid_request", "")
	})
	t.Run("list", func(t *testing.T) {
		var ids []string
		token, pages := "", 0
		for {
			request := object{}
			if token != "" {
				request["pageToken"] = token
			}
			a := post(t, s, "credentials/list", s.Token, request)
			if a.status != 200 {
				t.Fatalf("got %d %s", a.status, a.raw)
			}
			page, _ := a.body["credentialIDs"].([]any)
			if len(page) == 0 || len(page) > 2 {
				t.Fatalf("a page of %d", len(page))
			}
			for _, id := range page {
				ids = append(ids, id.(string))
			}
			pages++
			if token = a.text("nextPageToken"); token == "" {
				break
			}
		}
		if want := []string{"rsa", "rsa2", "ec", "ec-raw", "ec-oauth", "off"}; !slices.Equal(ids, want) || pages != 3 {
			t.Errorf("got %v in %d pages", ids, pages)
		}
		for _, token := range []string{"x", "page-1", "page-6", "page--2"} {
			refused(t, post(t, s, "credentials/list", s.Token, object{"pageToken": token}), 400, "invalid_request", "Invalid parameter pageToken")
		}
	})
	t.Run("credential", func(t *testing.T) {
		refused(t, post(t, s, "credentials/info", s.Token, object{}), 400, "invalid_request", "Missing (or invalid type) string parameter credentialID")
		refused(t, post(t, s, "credentials/info", s.Token, object{"credentialID": "nobody"}), 400, "invalid_request", "Invalid parameter credentialID")
		refused(t, post(t, s, "credentials/info", s.Token, object{"credentialID": "rsa", "certificates": "all"}), 400, "invalid_request", "Invalid parameter certificates")

		// By default: the end entity certificate and nothing asked for.
		a := post(t, s, "credentials/info", s.Token, object{"credentialID": "rsa2"})
		cert, _ := a.body["cert"].(object)
		key, _ := a.body["key"].(object)
		if a.status != 200 || len(cert["certificates"].([]any)) != 1 || cert["subjectDN"] != nil || a.body["auth"] != nil ||
			a.text("SCAL") != "2" || a.body["multisign"] != float64(csctest.MultiSign) ||
			key["status"] != "enabled" || key["len"] != float64(2048) || key["curve"] != nil {
			t.Errorf("got %d %s", a.status, a.raw)
		}
		a = post(t, s, "credentials/info", s.Token, object{"credentialID": "rsa2", "certificates": "none", "certInfo": true, "authInfo": true})
		cert, _ = a.body["cert"].(object)
		auth, _ := a.body["auth"].(object)
		objects, _ := auth["objects"].([]any)
		if cert["certificates"] != nil || cert["subjectDN"] != "CN=A Signer" || cert["serialNumber"] != "ABCDEF" || cert["status"] != "valid" ||
			len(cert["validTo"].(string)) != len("20060102150405Z") || auth["mode"] != "explicit" || len(objects) != 1 {
			t.Errorf("got %s", a.raw)
		}
		if o, _ := objects[0].(object); o["type"] != "Password" || o["id"] != "PIN" {
			t.Errorf("authentication objects %v", objects)
		}
		for id, mode := range map[string]string{"ec": "explicit", "ec-oauth": "oauth2code"} {
			a := post(t, s, "credentials/info", s.Token, object{"credentialID": id, "authInfo": true})
			auth, _ := a.body["auth"].(object)
			objects, listed := auth["objects"].([]any)
			key, _ := a.body["key"].(object)
			if auth["mode"] != mode || len(objects) != 0 || listed != (mode == "explicit") || key["curve"] != "1.2.840.10045.3.1.7" {
				t.Errorf("%s: %s", id, a.raw)
			}
		}
		a = post(t, s, "credentials/info", s.Token, object{"credentialID": "off"})
		if key, _ := a.body["key"].(object); key["status"] != "disabled" {
			t.Errorf("got %s", a.raw)
		}
	})
}

func TestAuthorizeRejects(t *testing.T) {
	s, _, _ := newServer(t)
	pin := []object{{"id": "PIN", "value": "1234"}}
	one, two := b64(sum("one")), b64(sum("two"))
	const invalidData = "invalid_authentication_data"
	for _, tc := range []struct {
		name        string
		request     object
		code        string
		description string
	}{
		{"no credential", object{"numSignatures": 1}, "invalid_request", "Missing (or invalid type) string parameter credentialID"},
		{"unknown credential", object{"credentialID": "nobody", "numSignatures": 1}, "invalid_request", "Invalid parameter credentialID"},
		{"disabled key", object{"credentialID": "off", "numSignatures": 1}, "invalid_request", "The credential identified by credentialID is disabled"},
		{"OAuth credential", object{"credentialID": "ec-oauth", "numSignatures": 1, "hashes": []string{one}, "hashAlgorithmOID": sha256OID}, "invalid_request", ""},
		{"no number", object{"credentialID": "ec"}, "invalid_request", "Missing (or invalid type) integer parameter numSignatures"},
		{"number as a string", object{"credentialID": "ec", "numSignatures": "1"}, "invalid_request", ""},
		{"zero", object{"credentialID": "ec", "numSignatures": 0}, "invalid_request", "Invalid value for parameter numSignatures"},
		{"too many", object{"credentialID": "ec", "numSignatures": 11}, "invalid_request", "Numbers of signatures is too high"},
		{"no PIN", object{"credentialID": "rsa", "numSignatures": 1}, invalidData, "The authentication data is invalid"},
		{"wrong PIN", object{"credentialID": "rsa", "numSignatures": 1, "authData": []object{{"id": "PIN", "value": "1235"}}}, invalidData, ""},
		{"PIN under another id", object{"credentialID": "rsa", "numSignatures": 1, "authData": []object{{"id": "pin", "value": "1234"}}}, invalidData, ""},
		{"PIN as version 1 had it", object{"credentialID": "rsa", "numSignatures": 1, "PIN": "1234"}, invalidData, ""},
		{"SCAL 2 without hashes", object{"credentialID": "rsa2", "numSignatures": 1, "authData": pin}, "invalid_request", ""},
		{"SCAL 2 with a hash short", object{"credentialID": "rsa2", "numSignatures": 2, "authData": pin, "hashes": []string{one}, "hashAlgorithmOID": sha256OID}, "invalid_request", ""},
		{"hashes without their algorithm", object{"credentialID": "rsa", "numSignatures": 1, "authData": pin, "hashes": []string{one}}, "invalid_request", "Missing (or invalid type) string parameter hashAlgorithmOID"},
		{"SHA-1", object{"credentialID": "rsa", "numSignatures": 1, "authData": pin, "hashes": []string{one}, "hashAlgorithmOID": "1.3.14.3.2.26"}, "invalid_request", "Invalid parameter hashAlgorithmOID"},
		{"hash not base64", object{"credentialID": "rsa", "numSignatures": 1, "authData": pin, "hashes": []string{"*"}, "hashAlgorithmOID": sha256OID}, "invalid_request", "Invalid Base64 hash string parameter"},
		{"hash base64url", object{"credentialID": "rsa", "numSignatures": 1, "authData": pin, "hashes": []string{base64.RawURLEncoding.EncodeToString(sum("one"))}, "hashAlgorithmOID": sha256OID}, "invalid_request", "Invalid Base64 hash string parameter"},
		{"hash of another length", object{"credentialID": "rsa", "numSignatures": 1, "authData": pin, "hashes": []string{one}, "hashAlgorithmOID": sha384OID}, "invalid_request", "Invalid digest value length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused(t, post(t, s, "credentials/authorize", s.Token, tc.request), 400, tc.code, tc.description)
		})
	}
	// What it takes.
	authorize(t, s, object{"credentialID": "ec", "numSignatures": 10})
	authorize(t, s, object{"credentialID": "rsa", "numSignatures": 1, "authData": pin})
	authorize(t, s, object{"credentialID": "rsa2", "numSignatures": 2, "authData": pin, "hashes": []string{one, two}, "hashAlgorithmOID": sha256OID})
}

func TestSignHashRejects(t *testing.T) {
	s, rsaKey, ecKey := newServer(t)
	pin := []object{{"id": "PIN", "value": "1234"}}
	one, two := b64(sum("one")), b64(sum("two"))
	rsaSAD := authorize(t, s, object{"credentialID": "rsa", "numSignatures": 2, "authData": pin})
	boundSAD := authorize(t, s, object{"credentialID": "rsa2", "numSignatures": 2, "authData": pin, "hashes": []string{one, one}, "hashAlgorithmOID": sha256OID})
	ecSAD := authorize(t, s, object{"credentialID": "ec", "numSignatures": 1})
	rawSAD := authorize(t, s, object{"credentialID": "ec-raw", "numSignatures": 1})

	sign := func(sad string, with object) object {
		request := object{"credentialID": "rsa", "SAD": sad, "hashes": []string{one}, "hashAlgorithmOID": sha256OID, "signAlgo": sha256RSA}
		for key, value := range with {
			if value == nil {
				delete(request, key)
			} else {
				request[key] = value
			}
		}
		return request
	}
	for _, tc := range []struct {
		name        string
		request     object
		description string
	}{
		{"no credential", sign(rsaSAD, object{"credentialID": nil}), "Missing (or invalid type) string parameter credentialID"},
		{"unknown credential", sign(rsaSAD, object{"credentialID": "nobody"}), "Invalid parameter credentialID"},
		{"disabled key", sign(rsaSAD, object{"credentialID": "off"}), "The credential identified by credentialID is disabled"},
		{"no SAD", sign(rsaSAD, object{"SAD": nil}), "Missing (or invalid type) string parameter SAD"},
		{"SAD made up", sign("made-up", nil), "Invalid parameter SAD"},
		{"SAD of another credential", sign(ecSAD, nil), "Invalid parameter SAD"},
		{"the service token as SAD", sign(s.Token, nil), "Invalid parameter SAD"},
		{"no hashes", sign(rsaSAD, object{"hashes": nil}), "Missing (or invalid type) array parameter hash"},
		{"empty hashes", sign(rsaSAD, object{"hashes": []string{}}), "Empty hash array"},
		{"hash not base64", sign(rsaSAD, object{"hashes": []string{one, "?"}}), "Invalid Base64 hash string parameter"},
		{"hash of another length", sign(rsaSAD, object{"hashes": []string{b64(sum("one")[:20])}}), "Invalid digest value length"},
		{"hash shorter than the signAlgo's", sign(rsaSAD, object{"signAlgo": sha384RSA}), "Invalid digest value length"},
		{"more hashes than authorized", sign(rsaSAD, object{"hashes": []string{one, two, one}}), "The SAD authorizes fewer signatures"},
		{"no signAlgo", sign(rsaSAD, object{"signAlgo": nil}), "Missing (or invalid type) string parameter signAlgo"},
		{"signAlgo of another key type", sign(rsaSAD, object{"signAlgo": ecdsaSHA256}), "Invalid parameter signAlgo"},
		{"signAlgo unknown", sign(rsaSAD, object{"signAlgo": "1.2.3"}), "Invalid parameter signAlgo"},
		{"signAlgo the key does not list", object{"credentialID": "ec-raw", "SAD": rawSAD, "hashes": []string{one}, "hashAlgorithmOID": sha256OID, "signAlgo": ecdsaSHA256}, "Invalid parameter signAlgo"},
		{"RSA's signAlgo for an ECDSA key", object{"credentialID": "ec", "SAD": ecSAD, "hashes": []string{one}, "hashAlgorithmOID": sha256OID, "signAlgo": sha256RSA}, "Invalid parameter signAlgo"},
		{"rsaEncryption without the hash algorithm", sign(rsaSAD, object{"signAlgo": rsaEncryption, "hashAlgorithmOID": nil}), "Missing (or invalid type) string parameter hashAlgorithmOID"},
		{"rsaEncryption with SHA-1", sign(rsaSAD, object{"signAlgo": rsaEncryption, "hashAlgorithmOID": "1.3.14.3.2.26"}), "Invalid parameter hashAlgorithmOID"},
		{"id-ecPublicKey without the hash algorithm", object{"credentialID": "ec-raw", "SAD": rawSAD, "hashes": []string{one}, "signAlgo": ecPublicKey}, "Missing (or invalid type) string parameter hashAlgorithmOID"},
		{"PSS without parameters", sign(rsaSAD, object{"signAlgo": rsaPSS}), "Missing (or invalid type) string parameter signAlgoParams"},
		{"PSS with parameters that are none", sign(rsaSAD, object{"signAlgo": rsaPSS, "signAlgoParams": b64([]byte("params"))}), "Invalid parameter signAlgoParams"},
		{"PSS with parameters not base64", sign(rsaSAD, object{"signAlgo": rsaPSS, "signAlgoParams": "*"}), "Invalid parameter signAlgoParams"},
		{"PSS with SHA-1 by default", sign(rsaSAD, object{"signAlgo": rsaPSS, "signAlgoParams": pssDefaults}), "Invalid parameter signAlgoParams"},
		{"PSS with another hash algorithm", sign(rsaSAD, object{"signAlgo": rsaPSS, "signAlgoParams": pssSHA256, "hashAlgorithmOID": sha384OID}), "Invalid parameter hashAlgorithmOID"},
		{"asynchronous", sign(rsaSAD, object{"operationMode": "A"}), "Invalid parameter operationMode"},
		{"SCAL 2: a hash not authorized", sign(boundSAD, object{"credentialID": "rsa2", "hashes": []string{two}}), "Hash is not authorized by the SAD."},
		{"SCAL 2: one of two not authorized", sign(boundSAD, object{"credentialID": "rsa2", "hashes": []string{one, two}}), "Hash is not authorized by the SAD."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused(t, post(t, s, "signatures/signHash", s.Token, tc.request), 400, "invalid_request", tc.description)
		})
	}
	if s.Signed() != 0 {
		t.Fatalf("%d hashes were signed", s.Signed())
	}

	// None of that used anything up, and each algorithm signs as it says.
	rsaPub, ecPub := &rsaKey.PublicKey, &ecKey.PublicKey
	t.Run("rsaEncryption", func(t *testing.T) {
		sigs := signatures(t, post(t, s, "signatures/signHash", s.Token, sign(rsaSAD, object{"signAlgo": rsaEncryption, "operationMode": "S"})))
		if len(sigs) != 1 || rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum("one"), sigs[0]) != nil {
			t.Error("the signature does not verify")
		}
	})
	t.Run("RSASSA-PSS", func(t *testing.T) {
		sigs := signatures(t, post(t, s, "signatures/signHash", s.Token, sign(rsaSAD, object{"signAlgo": rsaPSS, "signAlgoParams": pssSHA256, "hashAlgorithmOID": nil})))
		if len(sigs) != 1 || rsa.VerifyPSS(rsaPub, crypto.SHA256, sum("one"), sigs[0], &rsa.PSSOptions{SaltLength: 32}) != nil {
			t.Error("the signature does not verify")
		}
		// Two were authorized and two are made.
		refused(t, post(t, s, "signatures/signHash", s.Token, sign(rsaSAD, nil)), 400, "invalid_request", "Invalid parameter SAD")
	})
	t.Run("a signAlgo that names its hash", func(t *testing.T) {
		// The hashAlgorithmOID is then ignored, as the specification says.
		request := sign(boundSAD, object{"credentialID": "rsa2", "hashes": []string{one, one}, "hashAlgorithmOID": sha384OID})
		sigs := signatures(t, post(t, s, "signatures/signHash", s.Token, request))
		if len(sigs) != 2 || rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum("one"), sigs[1]) != nil {
			t.Error("the signatures do not verify")
		}
		refused(t, post(t, s, "signatures/signHash", s.Token, request), 400, "invalid_request", "Invalid parameter SAD")
	})
	t.Run("ECDSA", func(t *testing.T) {
		request := object{"credentialID": "ec", "SAD": ecSAD, "hashes": []string{one}, "signAlgo": ecdsaSHA256}
		sigs := signatures(t, post(t, s, "signatures/signHash", s.Token, request))
		if len(sigs) != 1 || !ecdsa.VerifyASN1(ecPub, sum("one"), sigs[0]) {
			t.Error("the signature does not verify as DER")
		}
	})
	t.Run("ECDSA as r and s", func(t *testing.T) {
		request := object{"credentialID": "ec-raw", "SAD": rawSAD, "hashes": []string{one}, "hashAlgorithmOID": sha256OID, "signAlgo": ecPublicKey}
		sigs := signatures(t, post(t, s, "signatures/signHash", s.Token, request))
		if len(sigs) != 1 || len(sigs[0]) != 64 {
			t.Fatalf("got %x", sigs)
		}
		r, sv := new(big.Int).SetBytes(sigs[0][:32]), new(big.Int).SetBytes(sigs[0][32:])
		if !ecdsa.Verify(ecPub, sum("one"), r, sv) {
			t.Error("the signature does not verify")
		}
	})
	if s.Signed() != 6 {
		t.Errorf("%d hashes were signed, want 6", s.Signed())
	}
	t.Run("expired", func(t *testing.T) {
		sad := authorize(t, s, object{"credentialID": "ec", "numSignatures": 1})
		s.Expire()
		request := object{"credentialID": "ec", "SAD": sad, "hashes": []string{one}, "signAlgo": ecdsaSHA256}
		refused(t, post(t, s, "signatures/signHash", s.Token, request), 400, "invalid_request", "SAD expired")
	})
}

func TestOAuthRejects(t *testing.T) {
	s, _, ecKey := newServer(t)
	one := sum("one")
	const redirect = "https://app.example/back?doc=7"
	challengeFor := func(verifier string) string {
		d := sha256.Sum256([]byte(verifier))
		return base64.RawURLEncoding.EncodeToString(d[:])
	}
	const verifier = "a-verifier-of-at-least-43-characters-as-RFC-7636-has-it"

	// visit is the signer's browser at oauth2/authorize.
	visit := func(t *testing.T, base string, with url.Values) answer {
		t.Helper()
		q := url.Values{
			"response_type": {"code"}, "client_id": {s.ClientID}, "redirect_uri": {redirect}, "scope": {"credential"},
			"code_challenge": {challengeFor(verifier)}, "code_challenge_method": {"S256"}, "state": {"st"},
			"credentialID": {"ec-oauth"}, "numSignatures": {"1"},
			"hashes": {base64.RawURLEncoding.EncodeToString(one)}, "hashAlgorithmOID": {sha256OID},
		}
		for key, values := range with {
			if values == nil {
				q.Del(key)
			} else {
				q[key] = values
			}
		}
		req, _ := http.NewRequest(http.MethodGet, base+"oauth2/authorize?"+q.Encode(), nil)
		return send(t, req)
	}
	// back reads the redirect the signer is sent back with.
	back := func(t *testing.T, a answer) url.Values {
		t.Helper()
		u, err := url.Parse(a.raw)
		if a.status != http.StatusFound || err != nil || !strings.HasPrefix(a.raw, "https://app.example/back?") {
			t.Fatalf("got %d %s", a.status, a.raw)
		}
		q := u.Query()
		if q.Get("doc") != "7" || q.Get("state") != "st" {
			t.Errorf("sent back with %v", q)
		}
		return q
	}
	token := func(t *testing.T, form url.Values) answer {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, s.OAuthURL+"oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return send(t, req)
	}
	redeem := func(code string, with url.Values) url.Values {
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "client_id": {s.ClientID}, "client_secret": {s.ClientSecret},
			"redirect_uri": {redirect}, "code_verifier": {verifier},
		}
		for key, values := range with {
			if values == nil {
				form.Del(key)
			} else {
				form[key] = values
			}
		}
		return form
	}

	t.Run("authorize", func(t *testing.T) {
		// Nowhere to send the signer back to: an answer, not a redirect.
		refused(t, visit(t, s.OAuthURL, url.Values{"client_id": {"another"}}), 400, "invalid_request", "Invalid parameter client_id")
		refused(t, visit(t, s.OAuthURL, url.Values{"redirect_uri": nil}), 400, "invalid_request", "Invalid parameter redirect_uri")
		for _, tc := range []struct {
			name  string
			with  url.Values
			error string
		}{
			{"response type", url.Values{"response_type": {"token"}}, "unsupported_response_type"},
			{"scope", url.Values{"scope": {"service"}}, "invalid_scope"},
			{"no scope", url.Values{"scope": nil}, "invalid_scope"},
			{"no challenge", url.Values{"code_challenge": nil}, "invalid_request"},
			{"plain challenge", url.Values{"code_challenge_method": nil}, "invalid_request"},
			{"unknown credential", url.Values{"credentialID": {"nobody"}}, "invalid_request"},
			{"credential not for OAuth", url.Values{"credentialID": {"ec"}}, "invalid_request"},
			{"no number", url.Values{"numSignatures": nil}, "invalid_request"},
			{"SCAL 2 without hashes", url.Values{"hashes": nil}, "invalid_request"},
			{"hashes without their algorithm", url.Values{"hashAlgorithmOID": nil}, "invalid_request"},
			{"hash in base64", url.Values{"hashes": {"+/+/" + b64(one)[4:]}}, "invalid_request"},
			{"fewer hashes than signatures", url.Values{"numSignatures": {"2"}}, "invalid_request"},
		} {
			q := back(t, visit(t, s.OAuthURL, tc.with))
			if q.Get("error") != tc.error || q.Get("code") != "" {
				t.Errorf("%s: sent back with %v", tc.name, q)
			}
		}
		// Under the API's base as well, with padded base64url and two hashes.
		padded := base64.URLEncoding.EncodeToString(one)
		q := back(t, visit(t, s.URL+"/", url.Values{"hashes": {padded + "," + padded}, "numSignatures": {"2"}}))
		if q.Get("code") == "" || q.Get("error") != "" {
			t.Errorf("sent back with %v", q)
		}
	})
	t.Run("token", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			with        url.Values
			code        string
			description string
		}{
			{"no grant type", url.Values{"grant_type": nil}, "invalid_request", "Missing parameter grant_type"},
			{"another grant type", url.Values{"grant_type": {"client_credentials"}}, "invalid_request", "Invalid parameter grant_type"},
			{"no client", url.Values{"client_id": nil}, "invalid_request", "Missing parameter client_id"},
			{"another client", url.Values{"client_id": {"another"}}, "invalid_request", "Invalid parameter client_id"},
			{"no secret", url.Values{"client_secret": nil}, "invalid_request", "Client authorization required"},
			{"wrong secret", url.Values{"client_secret": {"wrong"}}, "invalid_request", "Invalid parameter client_secret"},
			{"no code", url.Values{"code": nil}, "invalid_request", "Missing parameter code"},
			{"code made up", url.Values{"code": {"made-up"}}, "invalid_grant", "Invalid parameter code"},
			{"another redirect URI", url.Values{"redirect_uri": {"https://evil.example/"}}, "invalid_grant", ""},
			{"no redirect URI", url.Values{"redirect_uri": nil}, "invalid_grant", ""},
			{"wrong verifier", url.Values{"code_verifier": {verifier + "x"}}, "invalid_grant", ""},
			{"no verifier", url.Values{"code_verifier": nil}, "invalid_grant", ""},
			{"the challenge as verifier", url.Values{"code_verifier": {challengeFor(verifier)}}, "invalid_grant", ""},
		} {
			code := back(t, visit(t, s.OAuthURL, nil)).Get("code")
			refused(t, token(t, redeem(code, tc.with)), 400, tc.code, tc.description)
		}
		json, _ := http.NewRequest(http.MethodPost, s.OAuthURL+"oauth2/token", strings.NewReader(`{"grant_type":"authorization_code"}`))
		json.Header.Set("Content-Type", "application/json")
		refused(t, send(t, json), 400, "invalid_request", "")

		// A failed attempt spends the code.
		code := back(t, visit(t, s.OAuthURL, nil)).Get("code")
		refused(t, token(t, redeem(code, url.Values{"code_verifier": {"wrong"}})), 400, "invalid_grant", "")
		refused(t, token(t, redeem(code, nil)), 400, "invalid_grant", "Invalid parameter code")

		code = back(t, visit(t, s.OAuthURL, nil)).Get("code")
		s.Expire()
		refused(t, token(t, redeem(code, nil)), 400, "invalid_grant", "Authorization code is invalid or expired")
	})
	t.Run("access token", func(t *testing.T) {
		code := back(t, visit(t, s.OAuthURL, nil)).Get("code")
		// The secret by HTTP Basic authentication.
		form := redeem(code, url.Values{"client_secret": nil, "client_id": nil})
		req, _ := http.NewRequest(http.MethodPost, s.URL+"/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(s.ClientID, s.ClientSecret)
		a := send(t, req)
		access := a.text("access_token")
		if a.status != 200 || access == "" || a.text("token_type") != "Bearer" || a.body["expires_in"] != float64(300) {
			t.Fatalf("got %d %s", a.status, a.raw)
		}
		refused(t, token(t, redeem(code, nil)), 400, "invalid_grant", "Invalid parameter code")

		// It is for its credential: its info and its signatures.
		refused(t, post(t, s, "credentials/list", access, object{}), 401, "invalid_token", "")
		refused(t, post(t, s, "credentials/authorize", access, object{"credentialID": "ec", "numSignatures": 1}), 401, "invalid_token", "")
		refused(t, post(t, s, "credentials/info", access, object{"credentialID": "ec"}), 400, "invalid_request", "Invalid parameter credentialID")
		if a := post(t, s, "credentials/info", access, object{"credentialID": "ec-oauth"}); a.status != 200 {
			t.Errorf("got %d %s", a.status, a.raw)
		}
		request := object{"credentialID": "ec-oauth", "hashes": []string{b64(sum("two"))}, "signAlgo": ecdsaSHA256}
		refused(t, post(t, s, "signatures/signHash", access, request), 400, "invalid_request", "Hash is not authorized by the SAD.")
		request["credentialID"] = "ec"
		refused(t, post(t, s, "signatures/signHash", access, request), 400, "invalid_request", "Invalid parameter credentialID")
		// In the header alone, without a SAD.
		request = object{"credentialID": "ec-oauth", "hashes": []string{b64(one)}, "signAlgo": ecdsaSHA256}
		sigs := signatures(t, post(t, s, "signatures/signHash", access, request))
		if len(sigs) != 1 || !ecdsa.VerifyASN1(&ecKey.PublicKey, one, sigs[0]) {
			t.Error("the signature does not verify")
		}
		// And used up with that.
		refused(t, post(t, s, "signatures/signHash", access, request), 401, "invalid_token", "")
	})
	t.Run("approved", func(t *testing.T) {
		// Approve is the same without the browser; the token as the SAD.
		code := s.ApprovePKCE("ec-oauth", [][]byte{one}, challengeFor(verifier))
		refused(t, token(t, redeem(code, url.Values{"code_verifier": {"wrong"}, "redirect_uri": nil})), 400, "invalid_grant", "")
		code = s.Approve("ec-oauth", [][]byte{one})
		a := token(t, redeem(code, url.Values{"code_verifier": nil, "redirect_uri": nil}))
		if a.status != 200 {
			t.Fatalf("got %d %s", a.status, a.raw)
		}
		request := object{"credentialID": "ec-oauth", "SAD": a.text("access_token"), "hashes": []string{b64(one)}, "signAlgo": ecdsaSHA256}
		if sigs := signatures(t, post(t, s, "signatures/signHash", s.Token, request)); len(sigs) != 1 {
			t.Errorf("got %d signatures", len(sigs))
		}
		refused(t, post(t, s, "signatures/signHash", s.Token, request), 400, "invalid_request", "Invalid parameter SAD")
	})
}

func TestFail(t *testing.T) {
	s, _, _ := newServer(t)
	s.Fail("credentials/list", 503, "temporarily_unavailable", "Back soon")
	s.Fail("info", 502, "", "<html>Bad Gateway</html>")
	refused(t, post(t, s, "credentials/list", s.Token, object{}), 503, "temporarily_unavailable", "Back soon")
	if a := post(t, s, "info", "", object{}); a.status != 502 || a.raw != "<html>Bad Gateway</html>" || a.body != nil {
		t.Errorf("got %d %s", a.status, a.raw)
	}
	// Once each.
	for _, endpoint := range []string{"credentials/list", "info"} {
		if a := post(t, s, endpoint, s.Token, object{}); a.status != 200 {
			t.Errorf("%s: got %d %s", endpoint, a.status, a.raw)
		}
	}
}
