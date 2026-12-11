// Package tsa asks an RFC 3161 time-stamping service for timestamp tokens,
// for signature timestamps and document timestamps.
package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"

	"github.com/digitorus/timestamp"
)

// Func returns an RFC 3161 timestamp token (a CMS ContentInfo)
// over a SHA-256 digest. Use it to reach a TSA that needs authentication,
// a client certificate or a signing service of its own.
type Func func(ctx context.Context, digest []byte) ([]byte, error)

// maxTSAResponse bounds a TSA's response.
const maxTSAResponse = 1 << 20

// New returns a Func that asks the RFC 3161 service at url over
// HTTP, with a nonce, and checks that the token answers the request. The
// token's signature is checked as well when it carries the TSA's
// certificate; the request asks for it. A nil client means
// http.DefaultClient; the URL is the caller's choice, so no address is
// refused.
func New(client *http.Client, url string) Func {
	if client == nil {
		client = http.DefaultClient
	}
	return func(ctx context.Context, digest []byte) ([]byte, error) {
		nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
		if err != nil {
			return nil, err
		}
		q := timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: digest, Certificates: true, Nonce: nonce}
		body, err := q.Marshal()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/timestamp-query")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("TSA: HTTP %s", resp.Status)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxTSAResponse+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxTSAResponse {
			return nil, errors.New("TSA response too large")
		}
		ts, err := parseResponse(b)
		if err != nil {
			return nil, fmt.Errorf("TSA response: %w", err)
		}
		switch {
		case ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, digest):
			return nil, errors.New("TSA token is for another digest")
		case ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0:
			return nil, errors.New("TSA token does not answer this request's nonce")
		}
		return ts.RawToken, nil
	}
}

// parseResponse reads a TimeStampResp. timestamp.ParseResponse refuses
// every status but granted; grantedWithMods comes with a token as well
// (RFC 3161, 2.4.2), and what the token says is checked by the caller.
func parseResponse(b []byte) (*timestamp.Timestamp, error) {
	var resp struct {
		Status struct {
			Status       int
			StatusString []string       `asn1:"optional,utf8"`
			FailInfo     asn1.BitString `asn1:"optional"`
		}
		Token asn1.RawValue `asn1:"optional"`
	}
	const grantedWithMods = 1
	if rest, err := asn1.Unmarshal(b, &resp); err == nil && len(rest) == 0 &&
		resp.Status.Status == grantedWithMods && len(resp.Token.Bytes) > 0 {
		return timestamp.Parse(resp.Token.FullBytes)
	}
	return timestamp.ParseResponse(b)
}
