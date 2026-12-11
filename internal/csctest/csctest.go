// Package csctest is a remote signing service for tests: an HTTP server
// that speaks the Cloud Signature Consortium API v2.0.0.2 as its
// specification has it, with keys the test gives it. It stands in for the
// service package csc is a client of, and is written from the specification
// rather than from that client, so that each checks the other.
//
// It implements info, credentials/list, credentials/info,
// credentials/authorize, signatures/signHash and the OAuth endpoints
// oauth2/authorize and oauth2/token for credential authorization, and
// answers errors as the specification's tables do.
package csctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Credential is a key the service signs with for its owner.
type Credential struct {
	// ID identifies it.
	ID string
	// Key signs: an RSA or ECDSA key.
	Key crypto.Signer
	// Chain is its certificate chain, leaf first.
	Chain []*x509.Certificate
	// PIN, when set, is what credentials/authorize requires as the
	// authentication object "PIN". Empty means authorization takes nothing
	// from the signer, which version 1 of the API called implicit.
	PIN string
	// SCAL is 1 or 2; 0 means 1. Under 2 an authorization requires the
	// hashes and holds for them only.
	SCAL int
	// OAuth makes its authorization mode "oauth2code": credentials/authorize
	// refuses it, and the signer approves at oauth2/authorize instead.
	OAuth bool
	// RawECDSA makes an ECDSA signature r and s side by side instead of
	// DER. Services do either.
	RawECDSA bool
	// Algorithms overrides key.algo, the signature algorithms the key
	// accepts, as dotted OIDs. Nil means the usual for the key: for RSA
	// rsaEncryption, sha256/384/512WithRSAEncryption and RSASSA-PSS, for
	// ECDSA ecdsa-with-SHA256/384/512.
	Algorithms []string
	// Disabled makes key.status "disabled": nothing is authorized or signed.
	Disabled bool
}

// MultiSign is the number of signatures one authorization covers at most.
const MultiSign = 10

// Server is a running service.
type Server struct {
	// URL is its base URI, ending in /csc/v2.
	URL string
	// Token is the bearer token it requires: a service access token.
	Token string
	// OAuthURL is the base URI of its OAuth endpoints as info gives it: the
	// server's root, unlike URL. They answer under URL as well.
	OAuthURL string
	// ClientID and ClientSecret are the OAuth client its authorization
	// server knows.
	ClientID, ClientSecret string

	t      testing.TB
	creds  []*Credential
	mu     sync.Mutex
	grants map[string]*grant
	codes  map[string]*authCode
	fails  map[string]failure
	signed int
}

// grant is what a SAD or a credential access token authorizes.
type grant struct {
	cred      *Credential
	remaining int
	hashes    map[string]int // the hashes it holds for, under SCAL 2
	expires   time.Time
	token     bool // an OAuth access token rather than a SAD
}

// authCode is an authorization code of the OAuth flow.
type authCode struct {
	cred        *Credential
	num         int
	hashes      map[string]int
	challenge   string
	redirectURI string
	expires     time.Time
}

type failure struct {
	status            int
	code, description string
}

var endpoints = []string{
	"info", "credentials/list", "credentials/info", "credentials/authorize",
	"signatures/signHash", "oauth2/authorize", "oauth2/token",
}

// New starts a service holding the credentials. It is closed when the test
// ends.
func New(t testing.TB, creds ...Credential) *Server {
	t.Helper()
	s := &Server{
		Token:        "service-" + random(),
		ClientID:     "csctest-client",
		ClientSecret: "secret-" + random(),
		t:            t,
		grants:       map[string]*grant{},
		codes:        map[string]*authCode{},
		fails:        map[string]failure{},
	}
	for i := range creds {
		c := creds[i]
		switch {
		case c.ID == "" || c.Key == nil || len(c.Chain) == 0:
			t.Fatalf("csctest: credential %d needs an ID, a key and a certificate", i)
		case s.credential(c.ID) != nil:
			t.Fatalf("csctest: credential %q given twice", c.ID)
		case c.SCAL < 0 || c.SCAL > 2:
			t.Fatalf("csctest: credential %q: SCAL %d", c.ID, c.SCAL)
		}
		switch c.Key.Public().(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey:
		default:
			t.Fatalf("csctest: credential %q: key type %T; use RSA or ECDSA", c.ID, c.Key.Public())
		}
		if pub, ok := c.Key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(c.Chain[0].PublicKey) {
			t.Fatalf("csctest: credential %q: the first certificate is not the key's", c.ID)
		}
		if c.SCAL == 0 {
			c.SCAL = 1
		}
		s.creds = append(s.creds, &c)
	}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	s.URL = srv.URL + "/csc/v2"
	s.OAuthURL = srv.URL + "/"
	return s
}

// Signed returns the number of hashes signed so far.
func (s *Server) Signed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signed
}

// Approve is what a signer approving at the service's OAuth page results
// in: an authorization code to redeem at oauth2/token, for as many
// signatures as there are digests, at least one, and under SCAL 2 for
// those digests only. The code is bound to no redirect URI and no PKCE
// challenge.
func (s *Server) Approve(credentialID string, digests [][]byte) (code string) {
	s.t.Helper()
	return s.ApprovePKCE(credentialID, digests, "")
}

// ApprovePKCE is Approve with the S256 code challenge the authorization
// request carried: redeeming the code then takes its verifier.
func (s *Server) ApprovePKCE(credentialID string, digests [][]byte, challenge string) (code string) {
	s.t.Helper()
	cred := s.credential(credentialID)
	switch {
	case cred == nil:
		s.t.Fatalf("csctest: no credential %q", credentialID)
	case !cred.OAuth:
		s.t.Fatalf("csctest: credential %q is not authorized by OAuth", credentialID)
	case cred.SCAL == 2 && len(digests) == 0:
		s.t.Fatalf("csctest: credential %q is SCAL 2: approval needs the digests", credentialID)
	}
	hashes := map[string]int{}
	for _, d := range digests {
		hashes[string(d)]++
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issueCode(&authCode{cred: cred, num: max(len(digests), 1), hashes: hashes, challenge: challenge})
}

// Fail makes the next call to an endpoint, named as in the API
// ("credentials/info", "oauth2/token"), fail with that HTTP status and
// error body. With an empty code the body is not JSON but the description
// as plain text, as a proxy in front of a service answers.
func (s *Server) Fail(endpoint string, status int, code, description string) {
	s.t.Helper()
	if !slices.Contains(endpoints, endpoint) {
		s.t.Fatalf("csctest: no endpoint %q", endpoint)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails[endpoint] = failure{status, code, description}
}

// Expire ends the life of every SAD, access token and authorization code
// issued so far, as time does.
func (s *Server) Expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.grants {
		g.expires = time.Time{}
	}
	for _, c := range s.codes {
		c.expires = time.Time{}
	}
}

// How long authorizations and codes live.
const (
	sadLifetime  = 5 * time.Minute
	codeLifetime = time.Minute
)

func (s *Server) credential(id string) *Credential {
	for _, c := range s.creds {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// issueCode stores an authorization code; s.mu is held.
func (s *Server) issueCode(c *authCode) string {
	c.expires = time.Now().Add(codeLifetime)
	code := random()
	s.codes[code] = c
	return code
}

func random() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// serve routes a request. The API is under /csc/v2; the OAuth endpoints are
// there and at the root.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	endpoint, ok := strings.CutPrefix(r.URL.Path, "/csc/v2/")
	if !ok && strings.HasPrefix(r.URL.Path, "/oauth2/") {
		endpoint, ok = r.URL.Path[1:], true
	}
	if !ok || !slices.Contains(endpoints, endpoint) {
		refuse(w, http.StatusNotFound, "invalid_request", "No such method")
		return
	}
	s.mu.Lock()
	f, failing := s.fails[endpoint]
	delete(s.fails, endpoint)
	s.mu.Unlock()
	if failing {
		if f.code == "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(f.status)
			w.Write([]byte(f.description))
			return
		}
		refuse(w, f.status, f.code, f.description)
		return
	}
	if endpoint == "oauth2/authorize" {
		s.oauthAuthorize(w, r)
		return
	}
	if r.Method != http.MethodPost {
		refuse(w, http.StatusMethodNotAllowed, "invalid_request", "The method is POST")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if endpoint == "oauth2/token" {
		s.oauthToken(w, r)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		refuse(w, http.StatusBadRequest, "invalid_request", "The content type is application/json")
		return
	}
	switch endpoint {
	case "info":
		s.info(w, r)
	case "credentials/list":
		s.list(w, r)
	case "credentials/info":
		s.credentialInfo(w, r)
	case "credentials/authorize":
		s.authorize(w, r)
	case "signatures/signHash":
		s.signHash(w, r)
	}
}

// refuse writes an error as the API has it (10.1).
func refuse(w http.ResponseWriter, status int, code, description string) {
	respond(w, status, map[string]string{"error": code, "error_description": description})
}

func invalid(w http.ResponseWriter, description string) {
	refuse(w, http.StatusBadRequest, "invalid_request", description)
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// read decodes a JSON request body, refusing one that is not the object
// expected.
func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		invalid(w, "The request body is not the JSON object expected")
		return false
	}
	return true
}

// bearer checks the Authorization header: the service token, or, where
// credentialToken allows it, an access token for a credential, which is
// then returned. s.mu is held.
func (s *Server) bearer(w http.ResponseWriter, r *http.Request, credentialToken bool) (g *grant, ok bool) {
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found || token == "" {
		invalid(w, "Malformed authorization header.")
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(s.Token)) == 1 {
		return nil, true
	}
	if g := s.grants[token]; g != nil && g.token && credentialToken {
		if time.Now().After(g.expires) {
			delete(s.grants, token)
			refuse(w, http.StatusUnauthorized, "expired_token", "The access token is expired")
			return nil, false
		}
		return g, true
	}
	refuse(w, http.StatusUnauthorized, "invalid_token", "The access token is not valid")
	return nil, false
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Lang string `json:"lang"`
	}
	if !read(w, r, &in) {
		return
	}
	respond(w, http.StatusOK, map[string]any{
		"specs":       "2.0.0.2",
		"name":        "csctest",
		"logo":        s.URL + "/logo.png",
		"region":      "DE",
		"lang":        "en-US",
		"description": "A remote signing service for tests",
		"authType":    []string{"oauth2client"},
		"oauth2":      s.OAuthURL,
		"methods":     []string{"credentials/list", "credentials/info", "credentials/authorize", "signatures/signHash"},
		"signAlgorithms": map[string]any{
			"algos": append(slices.Clone(rsaAlgorithms), ecdsaAlgorithms...),
		},
		"signature_formats":  map[string]any{"formats": []string{}, "envelope_properties": [][]string{}},
		"conformance_levels": []string{},
	})
}

// pageSize is how many credentials one page of credentials/list holds.
// Version 2 of the API has no paging; this is version 1's (pageToken,
// nextPageToken), which services keep, and small so that it happens.
const pageSize = 2

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID    string `json:"userID"`
		PageToken string `json:"pageToken"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bearer(w, r, false); !ok || !read(w, r, &in) {
		return
	}
	from := 0
	if in.PageToken != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(in.PageToken, "page-"))
		if err != nil || n <= 0 || n >= len(s.creds) || n%pageSize != 0 {
			invalid(w, "Invalid parameter pageToken")
			return
		}
		from = n
	}
	to := min(from+pageSize, len(s.creds))
	out := map[string]any{}
	ids := []string{}
	for _, c := range s.creds[from:to] {
		ids = append(ids, c.ID)
	}
	out["credentialIDs"] = ids
	if to < len(s.creds) {
		out["nextPageToken"] = "page-" + strconv.Itoa(to)
	}
	respond(w, http.StatusOK, out)
}

func (s *Server) credentialInfo(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CredentialID string `json:"credentialID"`
		Certificates string `json:"certificates"`
		CertInfo     bool   `json:"certInfo"`
		AuthInfo     bool   `json:"authInfo"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.bearer(w, r, true)
	if !ok || !read(w, r, &in) {
		return
	}
	if in.CredentialID == "" {
		invalid(w, "Missing (or invalid type) string parameter credentialID")
		return
	}
	cred := s.credential(in.CredentialID)
	if cred == nil || (token != nil && token.cred != cred) {
		invalid(w, "Invalid parameter credentialID")
		return
	}
	leaf := cred.Chain[0]
	key := map[string]any{"status": "enabled", "algo": cred.algorithms()}
	if cred.Disabled {
		key["status"] = "disabled"
	}
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		key["len"] = pub.N.BitLen()
	case *ecdsa.PublicKey:
		key["len"] = pub.Curve.Params().BitSize
		key["curve"] = map[string]string{
			"P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34", "P-521": "1.3.132.0.35",
		}[pub.Curve.Params().Name]
	}
	cert := map[string]any{"status": "valid"}
	if now := time.Now(); now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		cert["status"] = "expired"
	}
	var certs []string
	switch in.Certificates {
	case "none":
	case "", "single":
		certs = []string{base64.StdEncoding.EncodeToString(leaf.Raw)}
	case "chain":
		for _, c := range cred.Chain {
			certs = append(certs, base64.StdEncoding.EncodeToString(c.Raw))
		}
	default:
		invalid(w, "Invalid parameter certificates")
		return
	}
	if certs != nil {
		cert["certificates"] = certs
	}
	if in.CertInfo {
		const generalizedTime = "20060102150405Z"
		cert["issuerDN"] = leaf.Issuer.String()
		cert["subjectDN"] = leaf.Subject.String()
		cert["serialNumber"] = strings.ToUpper(leaf.SerialNumber.Text(16))
		cert["validFrom"] = leaf.NotBefore.UTC().Format(generalizedTime)
		cert["validTo"] = leaf.NotAfter.UTC().Format(generalizedTime)
	}
	out := map[string]any{
		"description": "csctest credential " + cred.ID,
		"key":         key,
		"cert":        cert,
		"SCAL":        strconv.Itoa(cred.SCAL),
		"multisign":   MultiSign,
		"lang":        "en-US",
	}
	if in.AuthInfo {
		auth := map[string]any{"mode": "oauth2code"}
		if !cred.OAuth {
			objects := []map[string]string{}
			if cred.PIN != "" {
				objects = append(objects, map[string]string{
					"type": "Password", "id": "PIN", "label": "PIN",
					"description": "Please enter the signature PIN",
				})
			}
			auth = map[string]any{"mode": "explicit", "objects": objects}
			if cred.PIN != "" {
				auth["expression"] = "PIN"
			}
		}
		out["auth"] = auth
	}
	respond(w, http.StatusOK, out)
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CredentialID  string   `json:"credentialID"`
		NumSignatures *int     `json:"numSignatures"`
		Hashes        []string `json:"hashes"`
		HashAlgorithm string   `json:"hashAlgorithmOID"`
		AuthData      []struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		} `json:"authData"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bearer(w, r, false); !ok || !read(w, r, &in) {
		return
	}
	cred, ok := s.usable(w, in.CredentialID)
	if !ok {
		return
	}
	if cred.OAuth {
		invalid(w, "The credential is authorized with OAuth 2.0, not with this method")
		return
	}
	if in.NumSignatures == nil {
		invalid(w, "Missing (or invalid type) integer parameter numSignatures")
		return
	}
	hashes, ok := s.authorizedHashes(w, cred, *in.NumSignatures, in.Hashes, in.HashAlgorithm, base64.StdEncoding.DecodeString)
	if !ok {
		return
	}
	if cred.PIN != "" {
		given := false
		for _, o := range in.AuthData {
			if o.ID == "PIN" && subtle.ConstantTimeCompare([]byte(o.Value), []byte(cred.PIN)) == 1 {
				given = true
			}
		}
		if !given {
			refuse(w, http.StatusBadRequest, "invalid_authentication_data", "The authentication data is invalid")
			return
		}
	}
	sad := random()
	s.grants[sad] = &grant{cred: cred, remaining: *in.NumSignatures, hashes: hashes, expires: time.Now().Add(sadLifetime)}
	respond(w, http.StatusOK, map[string]any{"SAD": sad, "expiresIn": int(sadLifetime.Seconds())})
}

// usable returns the credential of a request that is to authorize or sign.
func (s *Server) usable(w http.ResponseWriter, id string) (*Credential, bool) {
	if id == "" {
		invalid(w, "Missing (or invalid type) string parameter credentialID")
		return nil, false
	}
	cred := s.credential(id)
	if cred == nil {
		invalid(w, "Invalid parameter credentialID")
		return nil, false
	}
	if cred.Disabled {
		invalid(w, "The credential identified by credentialID is disabled")
		return nil, false
	}
	return cred, true
}

// authorizedHashes checks what an authorization is asked for, by
// credentials/authorize or oauth2/authorize, and returns the hashes it
// will hold for: those given, under SCAL 2, which requires one for each
// signature. Without that level the hashes are checked and not kept.
func (s *Server) authorizedHashes(w http.ResponseWriter, cred *Credential, num int, encoded []string, hashOID string, decode func(string) ([]byte, error)) (map[string]int, bool) {
	if num < 1 {
		invalid(w, "Invalid value for parameter numSignatures")
		return nil, false
	}
	if num > MultiSign {
		invalid(w, "Numbers of signatures is too high")
		return nil, false
	}
	hashes := map[string]int{}
	if len(encoded) > 0 {
		size, ok := hashSizes[hashOID]
		if hashOID == "" {
			invalid(w, "Missing (or invalid type) string parameter hashAlgorithmOID")
			return nil, false
		}
		if !ok {
			invalid(w, "Invalid parameter hashAlgorithmOID")
			return nil, false
		}
		for _, e := range encoded {
			d, err := decode(e)
			if err != nil {
				invalid(w, "Invalid Base64 hash string parameter")
				return nil, false
			}
			if len(d) != size {
				invalid(w, "Invalid digest value length")
				return nil, false
			}
			hashes[string(d)]++
		}
	}
	if cred.SCAL != 2 {
		return nil, true
	}
	if len(encoded) != num {
		invalid(w, "The credential is SCAL 2: a hash is required for each signature")
		return nil, false
	}
	return hashes, true
}

func (s *Server) signHash(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CredentialID   string   `json:"credentialID"`
		SAD            string   `json:"SAD"`
		Hashes         []string `json:"hashes"`
		HashAlgorithm  string   `json:"hashAlgorithmOID"`
		SignAlgo       string   `json:"signAlgo"`
		SignAlgoParams string   `json:"signAlgoParams"`
		OperationMode  string   `json:"operationMode"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.bearer(w, r, true)
	if !ok || !read(w, r, &in) {
		return
	}
	cred, ok := s.usable(w, in.CredentialID)
	if !ok {
		return
	}
	if token != nil && token.cred != cred {
		invalid(w, "Invalid parameter credentialID")
		return
	}
	// The authorization: the SAD, or the access token for the credential
	// that came in its place or in the header.
	g, sad := token, r.Header.Get("Authorization")[len("Bearer "):]
	if in.SAD != "" {
		g, sad = s.grants[in.SAD], in.SAD
		if g == nil || g.cred != cred {
			invalid(w, "Invalid parameter SAD")
			return
		}
	}
	if g == nil {
		invalid(w, "Missing (or invalid type) string parameter SAD")
		return
	}
	if time.Now().After(g.expires) {
		delete(s.grants, sad)
		invalid(w, "SAD expired")
		return
	}
	if in.OperationMode != "" && in.OperationMode != "S" {
		invalid(w, "Invalid parameter operationMode")
		return
	}
	if in.Hashes == nil {
		invalid(w, "Missing (or invalid type) array parameter hash")
		return
	}
	if len(in.Hashes) == 0 {
		invalid(w, "Empty hash array")
		return
	}
	var digests [][]byte
	for _, e := range in.Hashes {
		d, err := base64.StdEncoding.DecodeString(e)
		if err != nil {
			invalid(w, "Invalid Base64 hash string parameter")
			return
		}
		digests = append(digests, d)
	}
	opts, ok := cred.signerOpts(w, in.SignAlgo, in.SignAlgoParams, in.HashAlgorithm)
	if !ok {
		return
	}
	for _, d := range digests {
		if len(d) != opts.HashFunc().Size() {
			invalid(w, "Invalid digest value length")
			return
		}
	}
	if len(digests) > g.remaining {
		invalid(w, "The SAD authorizes fewer signatures")
		return
	}
	if g.hashes != nil {
		left := map[string]int{}
		for h, n := range g.hashes {
			left[h] = n
		}
		for _, d := range digests {
			if left[string(d)] == 0 {
				invalid(w, "Hash is not authorized by the SAD.")
				return
			}
			left[string(d)]--
		}
		g.hashes = left
	}
	signatures := []string{}
	for _, d := range digests {
		sig, err := cred.Key.Sign(rand.Reader, d, opts)
		if err == nil && cred.RawECDSA {
			sig, err = rawECDSA(cred.Key.Public(), sig)
		}
		if err != nil {
			refuse(w, http.StatusInternalServerError, "server_error", "The key did not sign")
			return
		}
		signatures = append(signatures, base64.StdEncoding.EncodeToString(sig))
	}
	if g.remaining -= len(digests); g.remaining == 0 {
		delete(s.grants, sad)
	}
	s.signed += len(digests)
	respond(w, http.StatusOK, map[string]any{"signatures": signatures})
}

// Object identifiers of the algorithms, as the API expresses them (7.6).
const (
	oidRSAEncryption = "1.2.840.113549.1.1.1"
	oidRSAPSS        = "1.2.840.113549.1.1.10"
	oidECPublicKey   = "1.2.840.10045.2.1"
)

var (
	oidMGF1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}

	hashes = map[string]crypto.Hash{
		"2.16.840.1.101.3.4.2.1": crypto.SHA256,
		"2.16.840.1.101.3.4.2.2": crypto.SHA384,
		"2.16.840.1.101.3.4.2.3": crypto.SHA512,
	}
	hashSizes = map[string]int{
		"2.16.840.1.101.3.4.2.1": 32,
		"2.16.840.1.101.3.4.2.2": 48,
		"2.16.840.1.101.3.4.2.3": 64,
	}
	// The algorithms that name their hash.
	rsaWithHash = map[string]crypto.Hash{
		"1.2.840.113549.1.1.11": crypto.SHA256,
		"1.2.840.113549.1.1.12": crypto.SHA384,
		"1.2.840.113549.1.1.13": crypto.SHA512,
	}
	ecdsaWithHash = map[string]crypto.Hash{
		"1.2.840.10045.4.3.2": crypto.SHA256,
		"1.2.840.10045.4.3.3": crypto.SHA384,
		"1.2.840.10045.4.3.4": crypto.SHA512,
	}
	rsaAlgorithms   = []string{oidRSAEncryption, "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", oidRSAPSS}
	ecdsaAlgorithms = []string{"1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"}
)

// algorithms returns key.algo.
func (c *Credential) algorithms() []string {
	if c.Algorithms != nil {
		return c.Algorithms
	}
	if _, ok := c.Key.Public().(*rsa.PublicKey); ok {
		return rsaAlgorithms
	}
	return ecdsaAlgorithms
}

// signerOpts reads the algorithm of a signHash request: the signAlgo, which
// is to be one the key lists and of its type, its parameters, and the hash
// algorithm, which hashAlgorithmOID gives unless the signAlgo names it.
func (c *Credential) signerOpts(w http.ResponseWriter, signAlgo, params, hashOID string) (crypto.SignerOpts, bool) {
	if signAlgo == "" {
		invalid(w, "Missing (or invalid type) string parameter signAlgo")
		return nil, false
	}
	if !slices.Contains(c.algorithms(), signAlgo) {
		invalid(w, "Invalid parameter signAlgo")
		return nil, false
	}
	_, isRSA := c.Key.Public().(*rsa.PublicKey)
	// given reads hashAlgorithmOID where the signAlgo leaves the hash open.
	given := func() (crypto.Hash, bool) {
		if hashOID == "" {
			invalid(w, "Missing (or invalid type) string parameter hashAlgorithmOID")
			return 0, false
		}
		h, ok := hashes[hashOID]
		if !ok {
			invalid(w, "Invalid parameter hashAlgorithmOID")
		}
		return h, ok
	}
	switch {
	case isRSA && signAlgo == oidRSAEncryption, !isRSA && signAlgo == oidECPublicKey:
		h, ok := given()
		return h, ok
	case isRSA && rsaWithHash[signAlgo] != 0:
		return rsaWithHash[signAlgo], true
	case !isRSA && ecdsaWithHash[signAlgo] != 0:
		return ecdsaWithHash[signAlgo], true
	case isRSA && signAlgo == oidRSAPSS:
		if params == "" {
			invalid(w, "Missing (or invalid type) string parameter signAlgoParams")
			return nil, false
		}
		opts, ok := pssOptions(params)
		if !ok {
			invalid(w, "Invalid parameter signAlgoParams")
			return nil, false
		}
		// The parameters name the hash; a hashAlgorithmOID is to agree.
		if hashOID != "" {
			if h, ok := given(); !ok {
				return nil, false
			} else if h != opts.Hash {
				invalid(w, "Invalid parameter hashAlgorithmOID")
				return nil, false
			}
		}
		return opts, true
	}
	invalid(w, "Invalid parameter signAlgo")
	return nil, false
}

// pssOptions parses base64 DER RSASSA-PSS-params (RFC 4055): a SHA-2 hash,
// MGF1 over the same, a salt length. Parameters that leave any of them to
// its default, which is SHA-1, are refused.
func pssOptions(encoded string) (*rsa.PSSOptions, bool) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, false
	}
	var params struct {
		Hash         pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF          pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		SaltLength   int                      `asn1:"explicit,tag:2"`
		TrailerField int                      `asn1:"optional,explicit,tag:3,default:1"`
	}
	if rest, err := asn1.Unmarshal(der, &params); err != nil || len(rest) != 0 {
		return nil, false
	}
	var mgfHash pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(params.MGF.Parameters.FullBytes, &mgfHash); err != nil || len(rest) != 0 {
		return nil, false
	}
	h, ok := hashes[params.Hash.Algorithm.String()]
	if !ok || !params.MGF.Algorithm.Equal(oidMGF1) || !mgfHash.Algorithm.Equal(params.Hash.Algorithm) ||
		params.SaltLength <= 0 || params.SaltLength > 512 || params.TrailerField != 1 {
		return nil, false
	}
	return &rsa.PSSOptions{SaltLength: params.SaltLength, Hash: h}, true
}

// rawECDSA turns a DER ECDSA signature into r and s side by side, each as
// long as the curve's order.
func rawECDSA(pub crypto.PublicKey, der []byte) ([]byte, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return der, nil
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, err
	}
	n := (k.Curve.Params().N.BitLen() + 7) / 8
	raw := make([]byte, 2*n)
	sig.R.FillBytes(raw[:n])
	sig.S.FillBytes(raw[n:])
	return raw, nil
}

// oauthAuthorize is the authorization endpoint (8.4.2) for the scope
// "credential", with a signer who approves at once: it answers with the
// redirect back to the application. As the specification has it, a PKCE
// challenge is required, and here it is to be S256.
func (s *Server) oauthAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		refuse(w, http.StatusMethodNotAllowed, "invalid_request", "The method is GET")
		return
	}
	q := r.URL.Query()
	// Without a client and a redirect URI to trust there is nowhere to
	// send the signer.
	if q.Get("client_id") != s.ClientID {
		invalid(w, "Invalid parameter client_id")
		return
	}
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !back.IsAbs() {
		invalid(w, "Invalid parameter redirect_uri")
		return
	}
	answer := func(params url.Values) {
		for key, values := range back.Query() {
			if !params.Has(key) {
				params[key] = values
			}
		}
		if state := q.Get("state"); state != "" {
			params.Set("state", state)
		}
		to := *back
		to.RawQuery = params.Encode()
		http.Redirect(w, r, to.String(), http.StatusFound)
	}
	deny := func(code, description string) {
		answer(url.Values{"error": {code}, "error_description": {description}})
	}
	if q.Get("response_type") != "code" {
		deny("unsupported_response_type", "The response type is code")
		return
	}
	if q.Get("scope") != "credential" {
		deny("invalid_scope", "The scope is credential")
		return
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		deny("invalid_request", "An S256 code challenge is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cred := s.credential(q.Get("credentialID"))
	if cred == nil || !cred.OAuth || cred.Disabled {
		deny("invalid_request", "Invalid parameter credentialID")
		return
	}
	num, err := strconv.Atoi(q.Get("numSignatures"))
	if err != nil {
		deny("invalid_request", "Missing (or invalid type) integer parameter numSignatures")
		return
	}
	var encoded []string
	if h := q.Get("hashes"); h != "" {
		encoded = strings.Split(h, ",")
	}
	// The hashes are base64url here; padding is taken or left.
	decode := func(e string) ([]byte, error) {
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(e, "="))
	}
	failed := httptest.NewRecorder()
	hashes, ok := s.authorizedHashes(failed, cred, num, encoded, q.Get("hashAlgorithmOID"), decode)
	if !ok {
		var e struct {
			Description string `json:"error_description"`
		}
		json.Unmarshal(failed.Body.Bytes(), &e)
		deny("invalid_request", e.Description)
		return
	}
	code := s.issueCode(&authCode{
		cred: cred, num: num, hashes: hashes,
		challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri"),
	})
	answer(url.Values{"code": {code}})
}

// oauthToken is the token endpoint (8.4.4) for the authorization code
// grant. The client authenticates with its secret, in the body or by HTTP
// Basic authentication.
func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.ParseForm() != nil {
		invalid(w, "The content type is application/x-www-form-urlencoded")
		return
	}
	form := r.PostForm
	clientID, secret := form.Get("client_id"), form.Get("client_secret")
	if id, pw, ok := r.BasicAuth(); ok && secret == "" {
		clientID, secret = id, pw
	}
	switch {
	case form.Get("grant_type") == "":
		invalid(w, "Missing parameter grant_type")
		return
	case form.Get("grant_type") != "authorization_code":
		invalid(w, "Invalid parameter grant_type")
		return
	case clientID == "":
		invalid(w, "Missing parameter client_id")
		return
	case clientID != s.ClientID:
		invalid(w, "Invalid parameter client_id")
		return
	case secret == "":
		invalid(w, "Client authorization required")
		return
	case subtle.ConstantTimeCompare([]byte(secret), []byte(s.ClientSecret)) != 1:
		invalid(w, "Invalid parameter client_secret")
		return
	case form.Get("code") == "":
		invalid(w, "Missing parameter code")
		return
	}
	grantError := func(description string) {
		refuse(w, http.StatusBadRequest, "invalid_grant", description)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	code := s.codes[form.Get("code")]
	// A code is good once, whatever becomes of the attempt.
	delete(s.codes, form.Get("code"))
	if code == nil {
		grantError("Invalid parameter code")
		return
	}
	if time.Now().After(code.expires) {
		grantError("Authorization code is invalid or expired")
		return
	}
	if code.redirectURI != "" && form.Get("redirect_uri") != code.redirectURI {
		grantError("redirect_uri parameter does not match redirect_uri parameter of authorization request")
		return
	}
	if code.challenge != "" {
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != code.challenge {
			grantError("The code verifier does not match the code challenge")
			return
		}
	}
	token := random()
	var bound map[string]int
	if code.cred.SCAL == 2 {
		bound = code.hashes
	}
	s.grants[token] = &grant{cred: code.cred, remaining: code.num, hashes: bound, expires: time.Now().Add(sadLifetime), token: true}
	respond(w, http.StatusOK, map[string]any{
		"access_token": token, "token_type": "Bearer", "expires_in": int(sadLifetime.Seconds()),
	})
}
