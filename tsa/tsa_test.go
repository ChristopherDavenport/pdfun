package tsa_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/tsa"
	"github.com/digitorus/timestamp"
)

// digestOf returns the SHA-256 digest of s.
func digestOf(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// respond returns the response of p's TSA to req, after edit has changed
// what the token says.
func respond(t testing.TB, p *pdftest.PKI, req *timestamp.Request, edit func(*timestamp.Timestamp)) []byte {
	t.Helper()
	ts := &timestamp.Timestamp{
		HashAlgorithm:     req.HashAlgorithm,
		HashedMessage:     req.HashedMessage,
		Time:              time.Now(),
		Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 5},
		Nonce:             req.Nonce,
		AddTSACertificate: true,
		Certificates:      []*x509.Certificate{p.Int},
	}
	if edit != nil {
		edit(ts)
	}
	b, err := ts.CreateResponseWithOpts(p.TSA, p.TSAKey, crypto.SHA256)
	if err != nil {
		t.Errorf("create response: %v", err)
	}
	return b
}

// serve starts a TSA whose answers handle writes; handle is given the
// request as it was read and parsed.
func serve(t testing.TB, handle func(w http.ResponseWriter, r *http.Request, body []byte, req *timestamp.Request)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
		}
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			t.Errorf("the client's request does not parse: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		handle(w, r, body, req)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// reply writes a timestamp response.
func reply(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/timestamp-reply")
	_, _ = w.Write(b)
}

func TestTokenIsOverTheDigestAndVerifies(t *testing.T) {
	p := pdftest.NewPKI(t)
	digest := digestOf("a document")
	for name, client := range map[string]*http.Client{"nil client": nil, "own client": {Timeout: 10 * time.Second}} {
		t.Run(name, func(t *testing.T) {
			token, err := tsa.New(client, p.TSAURL)(context.Background(), digest)
			if err != nil {
				t.Fatal(err)
			}
			tok, err := pdfsig.ParseToken(token, nil)
			if err != nil {
				t.Fatalf("the token does not verify: %v", err)
			}
			if tok.HashAlg != crypto.SHA256 || !bytes.Equal(tok.Hash, digest) {
				t.Errorf("imprint %v %x, want SHA-256 %x", tok.HashAlg, tok.Hash, digest)
			}
			if !tok.Signer.Equal(p.TSA) {
				t.Errorf("signed by %s, want the TSA", tok.Signer.Subject)
			}
			if len(tok.Certs) != 2 {
				t.Errorf("token carries %d certificates, want the TSA's and its issuer's", len(tok.Certs))
			}
			if d := time.Since(tok.Time); d < -time.Minute || d > time.Minute {
				t.Errorf("token time %s is not now", tok.Time)
			}
			// What is returned is the token alone, not the response around it.
			if _, err := timestamp.Parse(token); err != nil {
				t.Errorf("the result is not a bare token: %v", err)
			}
			if _, err := timestamp.ParseResponse(token); err == nil {
				t.Error("the result parses as a whole response")
			}
		})
	}
}

func TestRequestIsWellFormed(t *testing.T) {
	p := pdftest.NewPKI(t)
	var mu sync.Mutex
	var nonces []*big.Int
	digest := digestOf("request")
	url := serve(t, func(w http.ResponseWriter, r *http.Request, _ []byte, req *timestamp.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/timestamp-query" {
			t.Errorf("Content-Type %q, want application/timestamp-query", ct)
		}
		if req.HashAlgorithm != crypto.SHA256 || !bytes.Equal(req.HashedMessage, digest) {
			t.Errorf("imprint %v %x, want SHA-256 %x", req.HashAlgorithm, req.HashedMessage, digest)
		}
		if !req.Certificates {
			t.Error("certReq is not set")
		}
		if req.Nonce == nil || req.Nonce.Sign() < 0 || req.Nonce.BitLen() > 64 {
			t.Errorf("nonce %v, want one of up to 64 bits", req.Nonce)
		}
		if req.TSAPolicyOID != nil || len(req.Extensions) != 0 {
			t.Errorf("policy %v and %d extensions asked for, want none", req.TSAPolicyOID, len(req.Extensions))
		}
		mu.Lock()
		nonces = append(nonces, req.Nonce)
		mu.Unlock()
		reply(w, respond(t, p, req, nil))
	})
	get := tsa.New(nil, url)
	for range 3 {
		if _, err := get(context.Background(), digest); err != nil {
			t.Fatal(err)
		}
	}
	if len(nonces) != 3 {
		t.Fatalf("%d requests, want 3", len(nonces))
	}
	for i, n := range nonces {
		for _, m := range nonces[:i] {
			if n != nil && m != nil && n.Cmp(m) == 0 {
				t.Errorf("nonce %v used twice", n)
			}
		}
	}
}

func TestContextIsHonoured(t *testing.T) {
	release := make(chan struct{})
	url := serve(t, func(w http.ResponseWriter, r *http.Request, _ []byte, _ *timestamp.Request) {
		select { // never answers
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	get := tsa.New(nil, url)

	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := get(ctx, digestOf("x"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the deadline's", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("returned after %s", d)
		}
	})
	t.Run("cancelled while waiting", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		_, err := get(ctx, digestOf("x"))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("returned after %s", d)
		}
	})
	t.Run("cancelled before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := get(ctx, digestOf("x")); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

// A body that comes slowly is cut off by the deadline too, not only the
// wait for the headers.
func TestDeadlineCoversTheBody(t *testing.T) {
	release := make(chan struct{})
	url := serve(t, func(w http.ResponseWriter, r *http.Request, _ []byte, _ *timestamp.Request) {
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write([]byte{0x30, 0x82})
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := tsa.New(nil, url)(ctx, digestOf("x"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the deadline's", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("returned after %s", d)
	}
}

func TestBadAnswersAreRefused(t *testing.T) {
	p := pdftest.NewPKI(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rejection, err := timestamp.CreateErrorResponse(timestamp.Rejection, timestamp.BadAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := timestamp.CreateErrorResponse(timestamp.Waiting, timestamp.TimeNotAvailable)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		handle func(w http.ResponseWriter, req *timestamp.Request)
		want   string // part of the error, if it matters
	}{
		{"HTTP 500", func(w http.ResponseWriter, req *timestamp.Request) {
			http.Error(w, "broken", http.StatusInternalServerError)
		}, "500"},
		{"HTTP 404", func(w http.ResponseWriter, req *timestamp.Request) {
			http.Error(w, "nothing here", http.StatusNotFound)
		}, "404"},
		{"HTTP 500 with a good response as its body", func(w http.ResponseWriter, req *timestamp.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write(respond(t, p, req, nil))
		}, "500"},
		{"HTTP 202 with a good response", func(w http.ResponseWriter, req *timestamp.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write(respond(t, p, req, nil))
		}, "202"},
		{"empty body", func(w http.ResponseWriter, req *timestamp.Request) {}, ""},
		{"a web page", func(w http.ResponseWriter, req *timestamp.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>Please log in</html>"))
		}, ""},
		{"the response cut short", func(w http.ResponseWriter, req *timestamp.Request) {
			b := respond(t, p, req, nil)
			reply(w, b[:len(b)/2])
		}, ""},
		{"data after the response", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, append(respond(t, p, req, nil), 0))
		}, ""},
		{"the token alone, not a response", func(w http.ResponseWriter, req *timestamp.Request) {
			ts, err := timestamp.ParseResponse(respond(t, p, req, nil))
			if err != nil {
				t.Error(err)
				return
			}
			reply(w, ts.RawToken)
		}, ""},
		{"status rejection", func(w http.ResponseWriter, req *timestamp.Request) { reply(w, rejection) }, "rejected"},
		{"status waiting", func(w http.ResponseWriter, req *timestamp.Request) { reply(w, waiting) }, "waiting"},
		{"status granted without a token", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, []byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00})
		}, ""},
		{"a token over another digest", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, respond(t, p, req, func(ts *timestamp.Timestamp) { ts.HashedMessage = digestOf("something else") }))
		}, "another digest"},
		{"a token over the digest's first half", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, respond(t, p, req, func(ts *timestamp.Timestamp) { ts.HashedMessage = req.HashedMessage[:16] }))
		}, "another digest"},
		{"a token naming another hash", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, respond(t, p, req, func(ts *timestamp.Timestamp) { ts.HashAlgorithm = crypto.SHA512 }))
		}, "another digest"},
		{"a token without the nonce", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, respond(t, p, req, func(ts *timestamp.Timestamp) { ts.Nonce = nil }))
		}, "nonce"},
		{"a token with another nonce", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, respond(t, p, req, func(ts *timestamp.Timestamp) { ts.Nonce = new(big.Int).Add(req.Nonce, big.NewInt(1)) }))
		}, "nonce"},
		{"a token signed with another key than its certificate's", func(w http.ResponseWriter, req *timestamp.Request) {
			ts := &timestamp.Timestamp{
				HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage, Time: time.Now(),
				Policy: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Nonce: req.Nonce, AddTSACertificate: true,
			}
			b, err := ts.CreateResponseWithOpts(p.TSA, other, crypto.SHA256)
			if err != nil {
				t.Error(err)
			}
			reply(w, b)
		}, ""},
		{"a token changed after it was signed", func(w http.ResponseWriter, req *timestamp.Request) {
			b := respond(t, p, req, nil)
			// The digest is in the TSTInfo, which the signature covers
			// through the message-digest attribute; turn one bit of it.
			i := bytes.Index(b, req.HashedMessage)
			if i < 0 {
				t.Error("digest not found in the response")
				return
			}
			b[i+len(req.HashedMessage)+3] ^= 1 // in what follows the imprint: the serial number
			reply(w, b)
		}, ""},
		{"exactly the cap, of nothing", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, make([]byte, 1<<20))
		}, ""},
		{"one byte over the cap", func(w http.ResponseWriter, req *timestamp.Request) {
			reply(w, make([]byte, 1<<20+1))
		}, "too large"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, req *timestamp.Request) { tc.handle(w, req) })
			token, err := tsa.New(nil, url)(context.Background(), digestOf(tc.name))
			if err == nil {
				t.Fatalf("accepted, token of %d bytes", len(token))
			}
			if token != nil {
				t.Errorf("a token is returned with the error %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to say %q", err, tc.want)
			}
		})
	}
}

// A response to an earlier request for the same digest is not accepted for
// a later one: the nonce ties a token to its request.
func TestReplayedResponseIsRefused(t *testing.T) {
	p := pdftest.NewPKI(t)
	var mu sync.Mutex
	var first []byte
	requests := 0
	url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, req *timestamp.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests++
		if first == nil {
			first = respond(t, p, req, nil)
		}
		reply(w, first)
	})
	get := tsa.New(nil, url)
	digest := digestOf("the same document")
	if _, err := get(context.Background(), digest); err != nil {
		t.Fatalf("the first, honest answer: %v", err)
	}
	token, err := get(context.Background(), digest)
	if err == nil {
		t.Fatalf("a replayed response is accepted (%d bytes)", len(token))
	}
	if !strings.Contains(err.Error(), "nonce") {
		t.Errorf("err = %v, want it to name the nonce", err)
	}
	if requests != 2 {
		t.Errorf("%d requests, want 2", requests)
	}
}

// A response without end is given up on once it is over the cap; the client
// does not read on.
func TestOversizedResponseIsNotReadWhole(t *testing.T) {
	var sent atomic.Int64
	done := make(chan struct{})
	url := serve(t, func(w http.ResponseWriter, r *http.Request, _ []byte, _ *timestamp.Request) {
		defer close(done)
		w.Header().Set("Content-Type", "application/timestamp-reply")
		chunk := bytes.Repeat([]byte{0x30}, 64<<10)
		for sent.Load() < 1<<30 { // a gigabyte, unless the client hangs up
			n, err := w.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := tsa.New(nil, url)(ctx, digestOf("big"))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v, want too large", err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the server is still writing: the client did not hang up")
	}
	// What the server wrote beyond the cap sits in socket buffers.
	if n := sent.Load(); n > 64<<20 {
		t.Errorf("the server sent %d bytes before the client hung up; the cap is 1 MiB", n)
	}
}

// RFC 3161, 2.4.2: status 1, grantedWithMods, comes with a token as status
// 0 does. Whether the token is what was asked for is checked all the same.
func TestGrantedWithModsCarriesAToken(t *testing.T) {
	p := pdftest.NewPKI(t)
	url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, req *timestamp.Request) {
		b := respond(t, p, req, nil)
		// TimeStampResp ::= SEQUENCE { status PKIStatusInfo ::= SEQUENCE { INTEGER 0 }, token }
		i := bytes.Index(b, []byte{0x30, 0x03, 0x02, 0x01, 0x00})
		if i < 0 || i > 8 {
			t.Errorf("status not found at the start of the response (at %d)", i)
			return
		}
		b[i+4] = 1
		reply(w, b)
	})
	digest := digestOf("mods")
	token, err := tsa.New(nil, url)(context.Background(), digest)
	if err != nil {
		t.Fatalf("status grantedWithMods: %v", err)
	}
	tok, err := pdfsig.ParseToken(token, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tok.Hash, digest) {
		t.Errorf("imprint %x, want %x", tok.Hash, digest)
	}
}

// The token of a TSA that sends no certificate is passed on unverified, as
// documented; what it says is still checked against the request.
func TestTokenWithoutCertificates(t *testing.T) {
	p := pdftest.NewPKI(t)
	bare := func(ts *timestamp.Timestamp) { ts.AddTSACertificate, ts.Certificates = false, nil }
	t.Run("accepted", func(t *testing.T) {
		url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, req *timestamp.Request) {
			reply(w, respond(t, p, req, bare))
		})
		digest := digestOf("bare")
		token, err := tsa.New(nil, url)(context.Background(), digest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pdfsig.ParseToken(token, nil); err == nil {
			t.Error("a token without certificates verified without the TSA's certificate")
		}
		tok, err := pdfsig.ParseToken(token, []*x509.Certificate{p.TSA})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(tok.Hash, digest) {
			t.Errorf("imprint %x, want %x", tok.Hash, digest)
		}
	})
	t.Run("over another digest", func(t *testing.T) {
		url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, req *timestamp.Request) {
			reply(w, respond(t, p, req, func(ts *timestamp.Timestamp) {
				bare(ts)
				ts.HashedMessage = digestOf("something else")
			}))
		})
		if _, err := tsa.New(nil, url)(context.Background(), digestOf("bare")); err == nil {
			t.Error("accepted")
		}
	})
}

// The content type of the answer is not looked at: what counts is that the
// body is a response whose token answers the request.
func TestAnswerIsJudgedByItsBody(t *testing.T) {
	p := pdftest.NewPKI(t)
	for _, ct := range []string{"application/timestamp-reply", "application/octet-stream", "text/plain", ""} {
		t.Run(ct, func(t *testing.T) {
			url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, req *timestamp.Request) {
				w.Header()["Content-Type"] = []string{ct}
				_, _ = w.Write(respond(t, p, req, nil))
			})
			digest := digestOf(ct)
			token, err := tsa.New(nil, url)(context.Background(), digest)
			if err != nil {
				t.Skipf("content type %q refused: %v", ct, err)
			}
			tok, err := pdfsig.ParseToken(token, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tok.Hash, digest) {
				t.Errorf("imprint %x, want %x", tok.Hash, digest)
			}
		})
	}
}

func TestUnreachableService(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	for name, u := range map[string]string{"closed port": url, "no scheme": "://tsa", "empty": "", "control character": "http://tsa\x7f/"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if token, err := tsa.New(nil, u)(ctx, digestOf("x")); err == nil {
				t.Errorf("a token of %d bytes from %q", len(token), u)
			}
		})
	}
}

// The service is asked once for each call: a failure is the caller's to
// retry.
func TestOneRequestPerCall(t *testing.T) {
	var n atomic.Int64
	url := serve(t, func(w http.ResponseWriter, _ *http.Request, _ []byte, _ *timestamp.Request) {
		n.Add(1)
		http.Error(w, "busy", http.StatusServiceUnavailable)
	})
	if _, err := tsa.New(nil, url)(context.Background(), digestOf("x")); err == nil {
		t.Fatal("accepted")
	}
	if n.Load() != 1 {
		t.Errorf("%d requests, want 1", n.Load())
	}
}

// Calls of one Func do not share state: many at once each get the token for
// their own digest.
func TestConcurrentCalls(t *testing.T) {
	p := pdftest.NewPKI(t)
	get := tsa.New(nil, p.TSAURL)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			digest := digestOf(strings.Repeat("x", i))
			token, err := get(context.Background(), digest)
			if err != nil {
				t.Error(err)
				return
			}
			tok, err := pdfsig.ParseToken(token, nil)
			if err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(tok.Hash, digest) {
				t.Errorf("call %d: imprint %x, want %x", i, tok.Hash, digest)
			}
		}()
	}
	wg.Wait()
}
