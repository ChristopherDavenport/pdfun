// Package csc is a client for remote signing services that speak the Cloud
// Signature Consortium API, version 2 (CSC API v2.0.0.2): services that
// keep a signer's key and sign hashes with it once the signer has approved.
//
// It supplies the middle of a signature made in two steps, as package sign
// of this module makes one: Credential fetches the signer's certificate and
// chain to prepare the signature with, Authorize (or, for a credential the
// signer approves at the service, AuthCodeURL and Exchange) obtains the
// authorization for the digest to sign, and SignHash returns the signature
// value to complete it with.
//
// The client speaks version 2 of the API: authentication objects in
// credentials/authorize, "hashes" with a "hashAlgorithmOID" wherever hashes
// are given. It keeps nothing between calls.
package csc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ErrAlgorithm is returned, wrapped, by SignHash when the credential's key
// supports no signature algorithm for the request: its type, the digest,
// and PSS or not.
var ErrAlgorithm = errors.New("the credential's key supports no signature algorithm for the request")

// Client talks to one CSC service. It holds no state of its own and is safe
// for concurrent use as long as its fields are not changed.
type Client struct {
	// BaseURL is the service's base URI including the version path, e.g.
	// "https://service.example/csc/v2".
	BaseURL string
	// HTTPClient makes the requests. Nil means a client with a 30 s timeout
	// that follows no redirects, so that a PIN or an authorization is never
	// sent on to where a redirect points.
	HTTPClient *http.Client
	// Token returns the service access token sent as "Authorization:
	// Bearer"; nil sends none. It is called for every request but Info and
	// the OAuth token request, which take none.
	Token func(ctx context.Context) (string, error)
}

// Error is an error the service returned: its HTTP status and the "error"
// and "error_description" of the body. For a body that is not the JSON the
// API defines, Code is empty and Description is the start of the body.
// Errors of this package wrap it; use errors.As.
type Error struct {
	Status      int
	Code        string
	Description string
}

// Error describes it without the endpoint, which the wrapping error names.
func (e *Error) Error() string {
	s := "the service answered " + strconv.Itoa(e.Status)
	if e.Code != "" {
		s += " " + e.Code
	}
	if e.Description != "" {
		s += ": " + e.Description
	}
	return s
}

const (
	// maxResponse bounds what is read of a response.
	maxResponse = 1 << 20
	// maxExcerpt bounds what is kept of an error body that is not JSON, and
	// maxDescription an error description.
	maxExcerpt     = 200
	maxDescription = 1000
)

// defaultClient serves a Client without an HTTPClient.
var defaultClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return defaultClient
}

// call makes an API request: in as the JSON body, the response decoded into
// out. It returns the HTTP status of a successful response.
func (c *Client) call(ctx context.Context, endpoint string, auth bool, in, out any) (int, error) {
	u, err := endpointURL(c.BaseURL, endpoint)
	if err != nil {
		return 0, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	body, err := json.Marshal(in)
	if err != nil {
		return 0, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	token := ""
	if auth && c.Token != nil {
		if token, err = c.Token(ctx); err != nil {
			return 0, fmt.Errorf("csc: %s: access token: %w", endpoint, err)
		}
	}
	return c.send(ctx, endpoint, u, "application/json", body, token, out)
}

// send posts body to u and decodes the JSON response into out.
func (c *Client) send(ctx context.Context, endpoint, u, contentType string, body []byte, token string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Whatever was read of the body describes the failure.
		return 0, fmt.Errorf("csc: %s: %w", endpoint, serviceError(resp.StatusCode, data))
	}
	if err != nil {
		return 0, fmt.Errorf("csc: %s: reading the response: %w", endpoint, err)
	}
	if len(data) > maxResponse {
		return 0, fmt.Errorf("csc: %s: the response is larger than %d bytes", endpoint, maxResponse)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return 0, fmt.Errorf("csc: %s: the response is not the JSON expected: %w", endpoint, err)
	}
	return resp.StatusCode, nil
}

// serviceError reads an error response (CSC API 10.1). Services in front of
// or instead of the API answer otherwise: a "message" is taken where there
// is no "error_description", and the start of any other body.
func serviceError(status int, body []byte) *Error {
	e := &Error{Status: status}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) == nil {
		text := func(key string) string {
			var s string
			if json.Unmarshal(fields[key], &s) != nil {
				return ""
			}
			return s
		}
		e.Code = excerpt(text("error"), maxExcerpt)
		e.Description = text("error_description")
		if e.Description == "" {
			e.Description = text("message")
		}
		e.Description = excerpt(e.Description, maxDescription)
		if e.Code != "" || e.Description != "" {
			return e
		}
	}
	e.Description = excerpt(string(body), maxExcerpt)
	return e
}

// excerpt returns at most max bytes of s as one line of valid UTF-8.
func excerpt(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// endpointURL joins a base URI and an endpoint of the API with one slash.
// The endpoint is always one of this package's constants: nothing a caller
// or the service gives becomes part of the path.
func endpointURL(base, endpoint string) (string, error) {
	u, err := parseBase(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + endpoint
	u.RawPath = ""
	return u.String(), nil
}

// parseBase parses a base URI: absolute, http or https, without a query or
// fragment.
func parseBase(base string) (*url.URL, error) {
	if base == "" {
		return nil, errors.New("no base URL")
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, errors.New("the base URL is not a URL")
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("the base URL is not an absolute http or https URL")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("the base URL has a query or fragment")
	}
	return u, nil
}

// number is a JSON number, or a string holding one, as some services send
// their numbers. Anything else leaves it unset rather than failing the
// response it is an optional part of.
type number struct {
	v  int64
	ok bool
}

func (n *number) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		*n = number{v, true}
	} else if f, err := strconv.ParseFloat(s, 64); err == nil && f == float64(int64(f)) {
		*n = number{int64(f), true}
	}
	return nil
}

// seconds returns a lifetime the service stated, or 0.
func (n number) seconds() time.Duration {
	if !n.ok || n.v <= 0 || n.v > 100*365*24*3600 {
		return 0
	}
	return time.Duration(n.v) * time.Second
}
