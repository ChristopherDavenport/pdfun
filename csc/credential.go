package csc

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Info is what a service says of itself (CSC API 11.1).
type Info struct {
	// Specs is the version of the API the service implements, e.g.
	// "2.0.0.2"; Name its commercial name, Region the country it is
	// established in and Lang the language of its responses.
	Specs, Name, Region, Lang string
	// AuthTypes are the ways it authorizes access to the API ("authType":
	// "external", "TLS", "basic", "digest", "oauth2code", "oauth2client"),
	// and Methods the API methods it implements.
	AuthTypes, Methods []string
	// OAuth2 is the base URI of the OAuth endpoints, when the service gives
	// one: the BaseURL of an OAuthRequest and ExchangeRequest.
	OAuth2 string
	// OAuth2Issuer is the issuer of its authorization server, which a
	// service gives instead of OAuth2 when the endpoints are to be found
	// through its metadata (RFC 8414). This package does not look them up.
	OAuth2Issuer string
}

// Info asks the service what it is and supports. It sends no access token:
// the method takes none, and a Token function may need its answer.
func (c *Client) Info(ctx context.Context) (*Info, error) {
	var out struct {
		Specs        string   `json:"specs"`
		Name         string   `json:"name"`
		Region       string   `json:"region"`
		Lang         string   `json:"lang"`
		AuthType     []string `json:"authType"`
		Methods      []string `json:"methods"`
		OAuth2       string   `json:"oauth2"`
		OAuth2Issuer string   `json:"oauth2Issuer"`
	}
	if _, err := c.call(ctx, "info", false, struct{}{}, &out); err != nil {
		return nil, err
	}
	return &Info{
		Specs: out.Specs, Name: out.Name, Region: out.Region, Lang: out.Lang,
		AuthTypes: out.AuthType, Methods: out.Methods,
		OAuth2: out.OAuth2, OAuth2Issuer: out.OAuth2Issuer,
	}, nil
}

// What List reads at most.
const (
	maxPages = 100
	maxIDs   = 10000
)

// List returns the identifiers of a user's credentials. userID is left
// empty when the access token is the user's own, which then says whose they
// are (CSC API 11.4).
//
// Version 2 of the API returns them all at once. A service that pages them
// as version 1 did, with a nextPageToken, is followed for at most 100 pages
// and 10000 identifiers; more is an error rather than a list cut short.
func (c *Client) List(ctx context.Context, userID string) ([]string, error) {
	const endpoint = "credentials/list"
	var ids []string
	token := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("csc: %s: more than %d pages", endpoint, maxPages)
		}
		in := struct {
			UserID    string `json:"userID,omitempty"`
			PageToken string `json:"pageToken,omitempty"`
		}{userID, token}
		var out struct {
			CredentialIDs []string `json:"credentialIDs"`
			NextPageToken string   `json:"nextPageToken"`
		}
		if _, err := c.call(ctx, endpoint, true, in, &out); err != nil {
			return nil, err
		}
		ids = append(ids, out.CredentialIDs...)
		if len(ids) > maxIDs {
			return nil, fmt.Errorf("csc: %s: more than %d credentials", endpoint, maxIDs)
		}
		if out.NextPageToken == "" {
			return ids, nil
		}
		if out.NextPageToken == token {
			return nil, fmt.Errorf("csc: %s: the service repeats a page", endpoint)
		}
		token = out.NextPageToken
	}
}

// Credential is a signing key at the service with its certificate, and how
// its use is authorized (CSC API 11.5).
type Credential struct {
	// ID identifies it at the service.
	ID string
	// Certificate is the signer's: the first of cert.certificates.
	Certificate *x509.Certificate
	// Chain are the others, in the order given.
	Chain []*x509.Certificate
	// KeyEnabled says the key can sign: key.status is "enabled".
	KeyEnabled bool
	// CertStatus is cert.status: "valid", "expired", "revoked",
	// "suspended", or "" when the service does not say.
	CertStatus string
	// Algorithms are the signature algorithms the key supports (key.algo).
	// Entries that are not object identifiers are left out.
	Algorithms []asn1.ObjectIdentifier
	// KeyLen is the key's length in bits, and Curve its curve, for an
	// elliptic-curve key.
	KeyLen int
	Curve  asn1.ObjectIdentifier
	// AuthMode is how the credential is authorized: "explicit", with
	// Authorize and what the signer enters; "oauth2code", by the signer at
	// the service (AuthCodeURL, Exchange); or "implicit", with Authorize
	// and nothing from the signer, which is what version 1 of the API calls
	// it and what version 2 expresses as "explicit" without authentication
	// objects.
	AuthMode string
	// SCAL is the sole control assurance level, 1 or 2; 2 means an
	// authorization is bound to the hashes it is asked for.
	SCAL int
	// MultiSign is the number of signatures one authorization can cover;
	// 0 when the service does not say.
	MultiSign int
	// PIN and OTP say whether explicit authorization takes them: the
	// credential has an authentication object with the identifier "PIN" or
	// "OTP", which is how AuthorizeRequest sends its PIN and OTP.
	PIN, OTP bool
	// AuthExpression is how the authentication objects combine
	// (auth.expression, e.g. "PIN AND OTP"); empty means all of them.
	AuthExpression string
	// AuthObjects are the authentication objects explicit authorization
	// takes (auth.objects), for a service whose objects are other than a
	// PIN and an OTP: see AuthorizeRequest.AuthData.
	AuthObjects []AuthObject
}

// AuthObject is one factor of an explicit authorization (CSC API 8.3.1).
type AuthObject struct {
	// Type is "Password", "PasswordOOB", "ChallengeResponse" or
	// "ChallengeResponseOOB". The OOB types take no value: the signer
	// answers the service over another channel.
	Type string
	// ID identifies the object in an authorization request.
	ID string
	// Label and Description are for the signer to read.
	Label, Description string
	// Format is "A" for an alphanumeric value, "N" for a numeric one, or
	// empty for any.
	Format string
	// Generator names the device or algorithm that derives the value, when
	// there is one.
	Generator string
}

// Credential fetches a credential with its certificate chain and
// authorization details. It reports the key's and the certificate's status
// as the service gives them and judges neither: check KeyEnabled and
// CertStatus before signing.
func (c *Client) Credential(ctx context.Context, id string) (*Credential, error) {
	const endpoint = "credentials/info"
	if id == "" {
		return nil, fmt.Errorf("csc: %s: no credential ID", endpoint)
	}
	in := struct {
		CredentialID string `json:"credentialID"`
		Certificates string `json:"certificates"`
		CertInfo     bool   `json:"certInfo"`
		AuthInfo     bool   `json:"authInfo"`
	}{id, "chain", true, true}
	var out credentialInfo
	if _, err := c.call(ctx, endpoint, true, in, &out); err != nil {
		return nil, err
	}
	cred, err := out.credential(id)
	if err != nil {
		return nil, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	return cred, nil
}

// credentialInfo is the response of credentials/info.
type credentialInfo struct {
	Key struct {
		Status string   `json:"status"`
		Algo   []string `json:"algo"`
		Len    number   `json:"len"`
		Curve  string   `json:"curve"`
	} `json:"key"`
	Cert struct {
		Status       string   `json:"status"`
		Certificates []string `json:"certificates"`
	} `json:"cert"`
	Auth struct {
		Mode       string          `json:"mode"`
		Expression string          `json:"expression"`
		Objects    json.RawMessage `json:"objects"`
	} `json:"auth"`
	// AuthMode is where version 1 of the API has auth.mode.
	AuthMode  string          `json:"authMode"`
	SCAL      json.RawMessage `json:"SCAL"`
	Multisign number          `json:"multisign"`
}

func (in *credentialInfo) credential(id string) (*Credential, error) {
	cred := &Credential{
		ID:             id,
		KeyEnabled:     in.Key.Status == "enabled",
		CertStatus:     in.Cert.Status,
		KeyLen:         int(in.Key.Len.v),
		AuthMode:       in.Auth.Mode,
		AuthExpression: in.Auth.Expression,
		MultiSign:      int(in.Multisign.v),
	}
	if len(in.Cert.Certificates) == 0 {
		return nil, errors.New("the service gave no certificate")
	}
	for i, s := range in.Cert.Certificates {
		der, err := decodeBase64(s)
		if err != nil {
			return nil, fmt.Errorf("certificate %d is not base64", i)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", i, err)
		}
		if i == 0 {
			cred.Certificate = cert
		} else {
			cred.Chain = append(cred.Chain, cert)
		}
	}
	for _, s := range in.Key.Algo {
		if oid, ok := parseOID(s); ok {
			cred.Algorithms = append(cred.Algorithms, oid)
		}
	}
	cred.Curve, _ = parseOID(in.Key.Curve)

	// SCAL is a string in the specification, and a number from services
	// that read it otherwise; it defaults to 1.
	switch s := strings.Trim(strings.TrimSpace(string(in.SCAL)), `"`); s {
	case "", "null", "1":
		cred.SCAL = 1
	case "2":
		cred.SCAL = 2
	default:
		return nil, fmt.Errorf("SCAL %s is neither 1 nor 2", strconv.QuoteToASCII(excerpt(s, 20)))
	}

	// The specification's own sample gives the objects in braces; what is
	// not an array is taken as none.
	var objects []struct {
		Type        string `json:"type"`
		ID          string `json:"id"`
		Label       string `json:"label"`
		Description string `json:"description"`
		Format      string `json:"format"`
		Generator   string `json:"generator"`
	}
	_ = json.Unmarshal(in.Auth.Objects, &objects)
	for _, o := range objects {
		cred.AuthObjects = append(cred.AuthObjects, AuthObject(o))
		switch o.ID {
		case "PIN":
			cred.PIN = true
		case "OTP":
			cred.OTP = true
		}
	}
	if cred.AuthMode == "" {
		cred.AuthMode = in.AuthMode
	}
	if cred.AuthMode == "explicit" && len(cred.AuthObjects) == 0 {
		cred.AuthMode = "implicit"
	}
	return cred, nil
}

// decodeBase64 decodes standard base64, padded or not.
func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// parseOID parses an object identifier in dotted notation.
func parseOID(s string) (asn1.ObjectIdentifier, bool) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) < 2 {
		return nil, false
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			return nil, false
		}
		oid[i] = int(n)
	}
	return oid, true
}
