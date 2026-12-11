package csc

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// OAuthRequest describes the authorization of signatures the signer is sent
// to the service for, with a credential whose AuthMode is "oauth2code".
type OAuthRequest struct {
	// ClientID is the application's OAuth client identifier at the service,
	// and RedirectURI where the service sends the signer back to: one
	// registered with it. Empty leaves it to the service's default.
	ClientID, RedirectURI string
	// State comes back with the signer. Make it unguessable and tie it to
	// their session, and refuse a return without it.
	State string
	// CredentialID is the credential's ID.
	CredentialID string
	// Digests are the digests to sign, made with Hash. A credential of
	// SCAL 2 requires them, and the authorization then holds for these
	// only; they are sent whenever given.
	Digests [][]byte
	Hash    crypto.Hash
	// NumSignatures is the number of signatures to authorize; 0 means
	// len(Digests), at least 1.
	NumSignatures int
	// CodeChallenge is an S256 PKCE challenge (RFC 7636): the base64url
	// SHA-256 of the verifier Exchange is given. This package treats it as
	// optional; version 2 of the API requires one.
	CodeChallenge string
	// Lang asks for the service's page in a language (RFC 5646), and
	// ClientData is passed to the service as it is.
	Lang, ClientData string
	// BaseURL is the OAuth base when it differs from Client.BaseURL, e.g.
	// Info.OAuth2.
	BaseURL string
}

// AuthCodeURL returns the URL to send the signer's browser to, where they
// approve the signatures at the service (CSC API 8.4.2). The service sends
// them back to RedirectURI with State and either a "code" for Exchange or
// an "error".
//
// The digests are the "hashes" parameter, base64url without padding and
// separated by commas, as version 2 of the API has it; version 1 named it
// "hash".
func (c *Client) AuthCodeURL(r OAuthRequest) (string, error) {
	const endpoint = "oauth2/authorize"
	u, err := c.oauthURL(r.BaseURL, endpoint)
	if err != nil {
		return "", fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	if r.ClientID == "" || r.CredentialID == "" {
		return "", fmt.Errorf("csc: %s: no client ID or credential ID", endpoint)
	}
	n, err := numSignatures(r.NumSignatures, len(r.Digests))
	if err != nil {
		return "", fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	q := url.Values{
		"response_type": {"code"},
		"scope":         {"credential"},
		"client_id":     {r.ClientID},
		"credentialID":  {r.CredentialID},
		"numSignatures": {strconv.Itoa(n)},
	}
	if len(r.Digests) > 0 {
		hashes, oid, err := encodeHashes(r.Digests, r.Hash, base64.RawURLEncoding)
		if err != nil {
			return "", fmt.Errorf("csc: %s: %w", endpoint, err)
		}
		q.Set("hashes", strings.Join(hashes, ","))
		q.Set("hashAlgorithmOID", oid)
	}
	if r.CodeChallenge != "" {
		q.Set("code_challenge", r.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	for key, value := range map[string]string{
		"redirect_uri": r.RedirectURI, "state": r.State, "lang": r.Lang, "clientData": r.ClientData,
	} {
		if value != "" {
			q.Set(key, value)
		}
	}
	return u + "?" + q.Encode(), nil
}

// ExchangeRequest is what turns the code the signer came back with into an
// authorization.
type ExchangeRequest struct {
	// Code is the "code" of the return.
	Code string
	// ClientID and ClientSecret are the application's at the service. The
	// secret is sent in the request body; leave it empty for a client that
	// has none.
	ClientID, ClientSecret string
	// RedirectURI is the one the OAuthRequest had, and CodeVerifier the
	// PKCE verifier its CodeChallenge was made from.
	RedirectURI, CodeVerifier string
	// BaseURL is the OAuth base when it differs from Client.BaseURL: the
	// one the OAuthRequest had.
	BaseURL string
}

// Exchange redeems the code of the signer's return for the authorization
// (CSC API 8.4.4): an access token for the credential, which SignHash takes
// as the SAD. The Client's Token is not sent; the request is the
// application's own.
func (c *Client) Exchange(ctx context.Context, r ExchangeRequest) (*Authorization, error) {
	const endpoint = "oauth2/token"
	u, err := c.oauthURL(r.BaseURL, endpoint)
	if err != nil {
		return nil, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	if r.Code == "" || r.ClientID == "" {
		return nil, fmt.Errorf("csc: %s: no code or client ID", endpoint)
	}
	form := url.Values{
		"grant_type": {"authorization_code"},
		"code":       {r.Code},
		"client_id":  {r.ClientID},
	}
	for key, value := range map[string]string{
		"client_secret": r.ClientSecret, "redirect_uri": r.RedirectURI, "code_verifier": r.CodeVerifier,
	} {
		if value != "" {
			form.Set(key, value)
		}
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   number `json:"expires_in"`
	}
	if _, err := c.send(ctx, endpoint, u, "application/x-www-form-urlencoded", []byte(form.Encode()), "", &out); err != nil {
		return nil, err
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("csc: %s: the service gave no access token", endpoint)
	}
	// A token of another kind than a bearer token, which is the default,
	// needs more than being sent, and cannot be used here. "SAD" is what
	// some services call the bearer token of a credential.
	if t := out.TokenType; t != "" && !strings.EqualFold(t, "Bearer") && !strings.EqualFold(t, "SAD") {
		return nil, fmt.Errorf("csc: %s: token type %s is not supported", endpoint, strconv.QuoteToASCII(excerpt(t, 40)))
	}
	return &Authorization{SAD: out.AccessToken, Expires: out.ExpiresIn.seconds()}, nil
}

// oauthURL returns the URL of an OAuth endpoint under base, or under the
// Client's BaseURL when base is empty. A base may come from the service
// (Info.OAuth2); one that would take the signer and the client secret from
// https to plain http is refused.
func (c *Client) oauthURL(base, endpoint string) (string, error) {
	if base == "" {
		return endpointURL(c.BaseURL, endpoint)
	}
	if strings.HasPrefix(strings.ToLower(base), "http:") {
		if api, err := parseBase(c.BaseURL); err == nil && api.Scheme == "https" {
			return "", errors.New("the OAuth base URL is http and the service's https")
		}
	}
	return endpointURL(base, endpoint)
}
