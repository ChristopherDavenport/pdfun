package csc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidECPublicKey     = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}

	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
)

// hashOID returns the object identifier of a digest algorithm the API is
// used with here: SHA-256, SHA-384 or SHA-512.
func hashOID(h crypto.Hash) (asn1.ObjectIdentifier, error) {
	switch h {
	case crypto.SHA256:
		return oidSHA256, nil
	case crypto.SHA384:
		return oidSHA384, nil
	case crypto.SHA512:
		return oidSHA512, nil
	}
	return nil, errors.New("digest algorithm not supported; use SHA-256, SHA-384 or SHA-512")
}

// encodeHashes returns the digests as the API takes them, and the object
// identifier of their algorithm. A digest of another length than the
// algorithm's is refused: the service would sign it as what it is not.
func encodeHashes(digests [][]byte, h crypto.Hash, enc *base64.Encoding) (hashes []string, oid string, err error) {
	id, err := hashOID(h)
	if err != nil {
		return nil, "", err
	}
	for i, d := range digests {
		if len(d) != h.Size() {
			return nil, "", fmt.Errorf("digest %d has %d bytes, %v has %d", i, len(d), h, h.Size())
		}
		hashes = append(hashes, enc.EncodeToString(d))
	}
	return hashes, id.String(), nil
}

// numSignatures returns the number of signatures to ask an authorization
// for: n, or as many as there are digests, and at least one.
func numSignatures(n, digests int) (int, error) {
	if n < 0 {
		return 0, errors.New("negative number of signatures")
	}
	if n == 0 {
		n = max(digests, 1)
	}
	return n, nil
}

// AuthorizeRequest asks for the authorization of signatures with a
// credential whose AuthMode is "explicit" or "implicit".
type AuthorizeRequest struct {
	// CredentialID is the credential's ID.
	CredentialID string
	// Digests are the digests to sign, made with Hash. A credential of
	// SCAL 2 requires them, and its authorization then holds for these
	// only; they are sent whenever given.
	Digests [][]byte
	Hash    crypto.Hash
	// PIN and OTP are what the signer entered, sent when not empty as the
	// authentication objects "PIN" and "OTP".
	PIN, OTP string
	// AuthData are values for authentication objects with other
	// identifiers, by Credential.AuthObjects' ID. An empty value sends the
	// object without one, as the out-of-band types take it.
	AuthData map[string]string
	// NumSignatures is the number of signatures to authorize; 0 means
	// len(Digests), at least 1.
	NumSignatures int
	// ClientData is passed to the service as it is, e.g. a transaction
	// identifier. The service may log it.
	ClientData string
}

// Authorization is what authorizes signatures: the signature activation
// data SignHash is given.
type Authorization struct {
	// SAD is the signature activation data, or, from Exchange, the access
	// token that serves as it. It is a secret until used up.
	SAD string
	// Expires is how long it is good for; 0 when the service does not say,
	// which by the specification means an hour.
	Expires time.Duration
}

// authObject is an authentication object as credentials/authorize takes it.
type authObject struct {
	ID    string `json:"id"`
	Value string `json:"value,omitempty"`
}

// Authorize obtains the authorization to sign with a credential, giving the
// service what the signer entered (CSC API 11.6). An authorization the
// service leaves pending, for the signer to confirm over another channel,
// is an error: this package does not wait for it.
func (c *Client) Authorize(ctx context.Context, r AuthorizeRequest) (*Authorization, error) {
	const endpoint = "credentials/authorize"
	if r.CredentialID == "" {
		return nil, fmt.Errorf("csc: %s: no credential ID", endpoint)
	}
	n, err := numSignatures(r.NumSignatures, len(r.Digests))
	if err != nil {
		return nil, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	in := struct {
		CredentialID  string       `json:"credentialID"`
		NumSignatures int          `json:"numSignatures"`
		Hashes        []string     `json:"hashes,omitempty"`
		HashAlgorithm string       `json:"hashAlgorithmOID,omitempty"`
		AuthData      []authObject `json:"authData,omitempty"`
		ClientData    string       `json:"clientData,omitempty"`
	}{CredentialID: r.CredentialID, NumSignatures: n, ClientData: r.ClientData}
	if len(r.Digests) > 0 {
		if in.Hashes, in.HashAlgorithm, err = encodeHashes(r.Digests, r.Hash, base64.StdEncoding); err != nil {
			return nil, fmt.Errorf("csc: %s: %w", endpoint, err)
		}
	}
	// Named objects first, in a fixed order; PIN and OTP unless named.
	ids := make([]string, 0, len(r.AuthData))
	for id := range r.AuthData {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		in.AuthData = append(in.AuthData, authObject{id, r.AuthData[id]})
	}
	for _, o := range []authObject{{"PIN", r.PIN}, {"OTP", r.OTP}} {
		if _, named := r.AuthData[o.ID]; o.Value != "" && !named {
			in.AuthData = append(in.AuthData, o)
		}
	}
	var out struct {
		SAD       string `json:"SAD"`
		ExpiresIn number `json:"expiresIn"`
	}
	status, err := c.call(ctx, endpoint, true, in, &out)
	if err != nil {
		return nil, err
	}
	if out.SAD == "" {
		if status == 202 {
			return nil, fmt.Errorf("csc: %s: the service awaits the signer's confirmation over another channel, which is not supported", endpoint)
		}
		return nil, fmt.Errorf("csc: %s: the service gave no SAD", endpoint)
	}
	return &Authorization{SAD: out.SAD, Expires: out.ExpiresIn.seconds()}, nil
}

// SignRequest asks for signatures over digests.
type SignRequest struct {
	// Credential says which key signs, and what it supports: as Credential
	// returned it.
	Credential *Credential
	// SAD is the authorization: Authorization.SAD. It may be empty when
	// the access token the Client sends is one for this credential.
	SAD string
	// Digests are the digests to sign, made with Hash. For a PDF signature
	// of package sign there is one, Pending.Digest, with Pending.Hash.
	Digests [][]byte
	Hash    crypto.Hash
	// PSS asks an RSA key for RSASSA-PSS with MGF1 over the same digest
	// algorithm and a salt as long as the digest, instead of PKCS #1 v1.5:
	// Pending.PSS.
	PSS bool
	// ClientData is passed to the service as it is.
	ClientData string
}

// SignHash has the service sign digests and returns the signature values in
// their order (CSC API 11.10): for RSA the signature, for ECDSA whatever
// the service makes of it, DER or r and s side by side.
//
// It checks that there is one value for each digest, and not that the
// values are signatures of them: verify them against the certificate, as
// sign.Pending.Complete does, before relying on them.
//
// The algorithm asked for follows the certificate's key, Hash and PSS, and
// is one the credential lists; when it lists none that fits, the error
// wraps ErrAlgorithm.
//
// The access token of an Authorization from Exchange is sent as the SAD,
// which the API allows. A service that wants it in the Authorization
// header instead takes it from a Client whose Token returns it.
func (c *Client) SignHash(ctx context.Context, r SignRequest) ([][]byte, error) {
	const endpoint = "signatures/signHash"
	if r.Credential == nil || r.Credential.ID == "" || r.Credential.Certificate == nil {
		return nil, fmt.Errorf("csc: %s: no credential, or one without an ID or certificate", endpoint)
	}
	if len(r.Digests) == 0 {
		return nil, fmt.Errorf("csc: %s: no digest", endpoint)
	}
	hashes, hashAlgo, err := encodeHashes(r.Digests, r.Hash, base64.StdEncoding)
	if err != nil {
		return nil, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	algo, params, err := signAlgorithm(r.Credential.Certificate.PublicKey, r.Hash, r.PSS, r.Credential.Algorithms)
	if err != nil {
		return nil, fmt.Errorf("csc: %s: %w", endpoint, err)
	}
	in := struct {
		CredentialID   string   `json:"credentialID"`
		SAD            string   `json:"SAD,omitempty"`
		Hashes         []string `json:"hashes"`
		HashAlgorithm  string   `json:"hashAlgorithmOID"`
		SignAlgo       string   `json:"signAlgo"`
		SignAlgoParams string   `json:"signAlgoParams,omitempty"`
		ClientData     string   `json:"clientData,omitempty"`
	}{
		CredentialID: r.Credential.ID, SAD: r.SAD, Hashes: hashes, HashAlgorithm: hashAlgo,
		SignAlgo: algo.String(), ClientData: r.ClientData,
	}
	if params != nil {
		in.SignAlgoParams = base64.StdEncoding.EncodeToString(params)
	}
	var out struct {
		Signatures []string `json:"signatures"`
	}
	if _, err := c.call(ctx, endpoint, true, in, &out); err != nil {
		return nil, err
	}
	if len(out.Signatures) != len(r.Digests) {
		return nil, fmt.Errorf("csc: %s: the service returned %d signatures for %d digests", endpoint, len(out.Signatures), len(r.Digests))
	}
	signatures := make([][]byte, len(out.Signatures))
	for i, s := range out.Signatures {
		sig, err := decodeBase64(s)
		if err != nil {
			return nil, fmt.Errorf("csc: %s: signature %d is not base64", endpoint, i)
		}
		if len(sig) == 0 {
			return nil, fmt.Errorf("csc: %s: signature %d is empty", endpoint, i)
		}
		signatures[i] = sig
	}
	return signatures, nil
}

// signAlgorithm chooses the signAlgo, and its signAlgoParams if it has any,
// for a key, a digest algorithm and RSASSA-PSS or not, from those the
// credential lists.
//
// Each case has the algorithm that says everything, e.g.
// sha256WithRSAEncryption, and but for PSS the key's own, e.g.
// rsaEncryption, which leaves the digest to hashAlgorithmOID. The first is
// used when the credential lists it or lists nothing, the second when it
// lists only that.
func signAlgorithm(pub crypto.PublicKey, h crypto.Hash, pss bool, listed []asn1.ObjectIdentifier) (algo asn1.ObjectIdentifier, params []byte, err error) {
	if _, err := hashOID(h); err != nil {
		return nil, nil, err
	}
	var full, bare asn1.ObjectIdentifier
	switch pub.(type) {
	case *ecdsa.PublicKey:
		if pss {
			return nil, nil, fmt.Errorf("%w: RSASSA-PSS needs an RSA key", ErrAlgorithm)
		}
		full = map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA256: oidECDSAWithSHA256, crypto.SHA384: oidECDSAWithSHA384, crypto.SHA512: oidECDSAWithSHA512}[h]
		bare = oidECPublicKey
	case *rsa.PublicKey:
		if pss {
			full = oidRSAPSS
			if params, err = pssParams(h); err != nil {
				return nil, nil, err
			}
			break
		}
		full = map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA256: oidSHA256WithRSA, crypto.SHA384: oidSHA384WithRSA, crypto.SHA512: oidSHA512WithRSA}[h]
		bare = oidRSAEncryption
	default:
		return nil, nil, fmt.Errorf("%w: key type %T; ECDSA and RSA are supported", ErrAlgorithm, pub)
	}
	has := func(oid asn1.ObjectIdentifier) bool {
		return slices.ContainsFunc(listed, oid.Equal)
	}
	switch {
	case len(listed) == 0 || has(full):
		return full, params, nil
	case bare != nil && has(bare):
		return bare, nil, nil
	}
	return nil, nil, fmt.Errorf("%w: it lists neither %v nor a more general one", ErrAlgorithm, full)
}

// pssParams returns the DER-encoded RSASSA-PSS-params (RFC 4055) for a
// digest algorithm, MGF1 over the same and a salt as long as the digest:
// the parameters of the AlgorithmIdentifier package sign writes for such a
// signature, byte for byte, so that what the service is asked for is what
// the CMS will say.
func pssParams(h crypto.Hash) ([]byte, error) {
	digest, err := hashOID(h)
	if err != nil {
		return nil, err
	}
	algID := func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(digest)
			b.AddASN1NULL()
		})
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		explicit := func(tag uint8, f func(*cryptobyte.Builder)) {
			b.AddASN1(cbasn1.Tag(tag).Constructed().ContextSpecific(), f)
		}
		explicit(0, algID)
		explicit(1, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidMGF1)
				algID(b)
			})
		})
		explicit(2, func(b *cryptobyte.Builder) { b.AddASN1Int64(int64(h.Size())) })
	})
	return b.Bytes()
}
