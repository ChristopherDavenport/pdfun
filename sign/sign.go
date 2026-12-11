// Package sign adds PAdES baseline signatures (ETSI EN 319 142-1) to PDF
// files as incremental updates: B-B, or B-T with a signature timestamp. Use
// package ltv afterwards for B-LT and B-LTA.
//
// The signature is approval or certification (ISO 32000-2, 12.8.1), with
// SubFilter ETSI.CAdES.detached. Its field is a new one, invisible on the
// first page or shown where an Appearance places it, or an empty signature
// field the document has. It is written through the same incremental
// writer as the DSS and document timestamps, so every cross-reference form
// is read whole, hybrid-reference files included, and nothing the file
// holds is lost.
//
// Sign signs with a key at hand. For a key that signs elsewhere, or later,
// such as a remote signing service the signer has to approve at, Prepare
// returns what is to be signed and Pending.Complete takes the signature.
package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/sigfield"
	"github.com/christopherdavenport/pdfun/tsa"
	"github.com/digitorus/pdf"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	// ErrNoChangesAllowed is returned for a document whose certification
	// signature permits no changes (DocMDP P=1).
	ErrNoChangesAllowed = errors.New("the document's certification signature permits no changes")
	// ErrFieldSigned is returned when the field named to sign holds a
	// signature.
	ErrFieldSigned = sigfield.ErrFieldSigned
	// ErrSeedValue is returned when the field to sign has seed values the
	// signature would not meet (ISO 32000-2, 12.7.5.5): a requirement on
	// its digest, reason, certificate, permission or timestamp.
	ErrSeedValue = errors.New("the signature field's seed values are not met")
	// ErrSignature is returned for a signature value that the
	// certificate's key did not make over the prepared signed attributes.
	ErrSignature = errors.New("the signature is not the certificate's key's over the signed attributes")
)

// Permission is a certification signature's DocMDP access permission
// (ISO 32000-2, Table 257).
type Permission int

const (
	// NoChanges permits no changes, but a DSS and document timestamps.
	NoChanges Permission = 1
	// FormFilling permits filling in forms and signing.
	FormFilling Permission = 2
	// FormFillingAndAnnotations also permits annotations.
	FormFillingAndAnnotations Permission = 3
)

// Options describe a signature.
type Options struct {
	// Signer and Certificate are the signing key and its certificate.
	// Prepare needs the certificate only.
	Signer      crypto.Signer
	Certificate *x509.Certificate
	// Chain are certificates to embed with it: its intermediates.
	Chain []*x509.Certificate
	// Digest is the digest algorithm: SHA-256, SHA-384 or SHA-512. Zero
	// means SHA-384 for a P-384 key, SHA-512 for P-521, else SHA-256.
	Digest crypto.Hash
	// PSS makes an RSA key sign with RSASSA-PSS (MGF1 over the same digest,
	// a salt as long as the digest) rather than PKCS #1 v1.5.
	PSS bool
	// Timestamp, if set, adds a signature timestamp (PAdES B-T). Prepare
	// does not use it; Pending.Complete is given one.
	Timestamp tsa.Func
	// Time is the signing time claimed in /M; zero means now. It is the
	// signer's claim; only a timestamp proves a time.
	Time time.Time
	// Name, Reason, Location and ContactInfo fill the signature
	// dictionary's entries of those names, when set.
	Name, Reason, Location, ContactInfo string
	// Certify, when set, makes it a certification signature with that
	// permission. It must be the document's first signature.
	Certify Permission
	// Field, when set, is the fully qualified name of the signature field
	// to sign: an empty one the document has, which keeps its place and is
	// refused with ErrFieldSigned when signed, or else the name of the new
	// one. A new field without a name gets one no other field has.
	//
	// A field of the document may carry seed values. Those it requires
	// are met or the signature is refused with ErrSeedValue; a digest or
	// certification permission it asks for is taken when Digest or Certify
	// is left zero.
	Field string
	// Appearance, if set, shows the signature on a page. Without it a new
	// field is invisible and an existing one keeps the look it has.
	Appearance *Appearance
	// Reserve is the space for the CMS in the file, in bytes; 0 means
	// 32 KiB.
	Reserve int
}

// Sign writes to w an update that adds a signature to the PDF file src;
// appended to src, it makes the signed file.
func Sign(ctx context.Context, w io.Writer, src io.ReaderAt, size int64, opts Options) error {
	if opts.Signer == nil || opts.Certificate == nil {
		return errors.New("no signer or certificate")
	}
	if !samePublicKey(opts.Signer.Public(), opts.Certificate.PublicKey) {
		return errors.New("the signer's key is not the certificate's")
	}
	p, err := Prepare(src, size, opts)
	if err != nil {
		return err
	}
	value, err := opts.Signer.Sign(randReader, p.Digest(), p.SignerOpts())
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if err := p.finish(ctx, value, opts.Timestamp); err != nil {
		return err
	}
	_, err = w.Write(p.Update)
	return err
}

// SignBytes signs the PDF file in and returns the signed file, of which in
// is a prefix.
func SignBytes(ctx context.Context, in []byte, opts Options) ([]byte, error) {
	var upd bytes.Buffer
	if err := Sign(ctx, &upd, bytes.NewReader(in), int64(len(in)), opts); err != nil {
		return nil, err
	}
	return append(bytes.Clone(in), upd.Bytes()...), nil
}

// Pending is a signature that is prepared and not yet made: the first half
// of signing with a key that is elsewhere. It holds everything Complete
// needs, in fields that encoding/json and encoding/gob store, so it can be
// kept while the signer is away. Whoever can change a stored Pending can
// change what gets signed, so keep it where the signer cannot.
type Pending struct {
	// Update is the update that adds the signature, its /Contents still
	// empty. The file followed by Update is what the signature covers.
	Update []byte
	// SignedAttributes is what the key signs: the DER-encoded signed
	// attributes of the CMS, which hold the digest of the covered bytes
	// and of the certificate.
	SignedAttributes []byte
	// Hash is the digest algorithm, and PSS whether an RSA key signs with
	// RSASSA-PSS.
	Hash crypto.Hash
	PSS  bool
	// Certificates are the signer's certificate and the chain to embed,
	// DER-encoded.
	Certificates [][]byte
	// ContentsOffset is the offset in Update of the /Contents string, and
	// Reserve the number of bytes it has room for.
	ContentsOffset, Reserve int
	// TimestampRequired is set when the field signed asks for a signature
	// timestamp; Complete then refuses to finish without one.
	TimestampRequired bool
}

// Prepare returns a signature of the PDF file src that is ready for its
// key: the update that adds it and the attributes to sign. Sign
// SignedAttributes, or Digest with a key that signs digests, and give the
// result to Complete. opts.Signer and opts.Timestamp are not used.
func Prepare(src io.ReaderAt, size int64, opts Options) (*Pending, error) {
	if opts.Certificate == nil {
		return nil, errors.New("no certificate")
	}
	hash := opts.Digest
	if hash == 0 {
		hash = defaultDigest(opts.Certificate.PublicKey)
	}
	if _, _, err := algorithms(opts.Certificate.PublicKey, hash, opts.PSS); err != nil {
		return nil, err
	}
	if opts.Certify < 0 || opts.Certify > FormFillingAndAnnotations {
		return nil, fmt.Errorf("certification permission %d out of range", opts.Certify)
	}
	reserve := opts.Reserve
	if reserve <= 0 {
		reserve = 32 << 10
	}
	at := opts.Time
	if at.IsZero() {
		at = time.Now()
	}

	entries := []byte("/Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached\n/M ")
	entries = incr.AppendString(entries, at.UTC().Format("D:20060102150405Z"))
	for _, e := range []struct{ key, val string }{
		{"Name", opts.Name}, {"Reason", opts.Reason}, {"Location", opts.Location}, {"ContactInfo", opts.ContactInfo},
	} {
		if e.val != "" {
			entries = incr.AppendName(append(entries, '\n'), e.key)
			entries = incr.AppendText(append(entries, ' '), e.val)
		}
	}
	spec := sigfield.Spec{
		Entries:     entries,
		Reserve:     reserve,
		Hash:        hash,
		FieldPrefix: "Signature",
		Field:       opts.Field,
		DocMDP:      int(opts.Certify),
		Check: func(r *pdf.Reader) error {
			if sigfield.DocMDP(r.Trailer().Key("Root")) == int(NoChanges) {
				return ErrNoChangesAllowed
			}
			return nil
		},
	}
	if a := opts.Appearance; a != nil {
		spec.Page, spec.Rect, spec.Appearance = a.Page, a.Rect, a.build
	}
	timestamp := false
	spec.Seed = func(field pdf.Value, s *sigfield.Spec) (err error) {
		timestamp, err = opts.seed(field.Key("SV"), s)
		return err
	}
	prep, err := sigfield.Prepare(src, size, spec)
	if err != nil {
		return nil, err
	}
	hash = prep.Hash
	attrs, err := (&signer{cert: opts.Certificate}).signedAttributes(prep.Digest)
	if err != nil {
		return nil, err
	}
	p := &Pending{
		Update: prep.Update, SignedAttributes: attrs, Hash: hash, PSS: opts.PSS,
		Certificates:   [][]byte{opts.Certificate.Raw},
		ContentsOffset: prep.ContentsAt, Reserve: prep.Reserve, TimestampRequired: timestamp,
	}
	for _, c := range opts.Chain {
		p.Certificates = append(p.Certificates, c.Raw)
	}
	return p, nil
}

// Digest returns the digest of SignedAttributes under Hash: what a key
// that signs digests is given, and the digest argument of a crypto.Signer.
func (p *Pending) Digest() []byte {
	if !p.Hash.Available() {
		return nil
	}
	h := p.Hash.New()
	h.Write(p.SignedAttributes)
	return h.Sum(nil)
}

// SignerOpts returns the options a crypto.Signer signs Digest with.
func (p *Pending) SignerOpts() crypto.SignerOpts {
	if p.PSS {
		return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: p.Hash}
	}
	return p.Hash
}

// Complete returns the finished update for the signature the key made:
// appended to the file Prepare was given, it makes the signed file. An
// ECDSA signature is taken DER-encoded or as r and s side by side, as
// signing services return it. A signature that is not the certificate's
// key's over SignedAttributes is refused with ErrSignature. timestamp, if
// set, adds a signature timestamp (PAdES B-T). p is not changed.
func (p *Pending) Complete(ctx context.Context, signature []byte, timestamp tsa.Func) ([]byte, error) {
	q := *p
	q.Update = bytes.Clone(p.Update)
	if err := q.finish(ctx, signature, timestamp); err != nil {
		return nil, err
	}
	return q.Update, nil
}

// finish writes the CMS into p.Update.
func (p *Pending) finish(ctx context.Context, signature []byte, timestamp tsa.Func) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(p.Certificates) == 0 {
		return errors.New("no certificate")
	}
	var certs []*x509.Certificate
	for i, der := range p.Certificates {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("certificate %d: %w", i, err)
		}
		certs = append(certs, c)
	}
	s := &signer{cert: certs[0], chain: certs[1:]}
	digestOID, sigAlg, err := algorithms(s.cert.PublicKey, p.Hash, p.PSS)
	if err != nil {
		return err
	}
	value, err := checkSignature(s.cert.PublicKey, p.Hash, p.PSS, p.Digest(), signature)
	if err != nil {
		return err
	}
	if p.TimestampRequired && timestamp == nil {
		return fmt.Errorf("%w: the field requires a signature timestamp", ErrSeedValue)
	}
	var token []byte
	if timestamp != nil {
		imprint := sha256.Sum256(value)
		if token, err = timestamp(ctx, imprint[:]); err != nil {
			return fmt.Errorf("signature timestamp: %w", err)
		}
	}
	cms, err := s.assemble(p.SignedAttributes, value, token, digestOID, sigAlg)
	if err != nil {
		return err
	}
	return sigfield.Embed(p.Update, p.ContentsOffset, p.Reserve, cms)
}

// checkSignature verifies a signature over digest and returns it as the CMS
// takes it: an ECDSA signature given as r and s side by side is DER-encoded.
func checkSignature(pub crypto.PublicKey, h crypto.Hash, pss bool, digest, sig []byte) ([]byte, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		var err error
		if pss {
			err = rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			err = rsa.VerifyPKCS1v15(k, h, digest, sig)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSignature, err)
		}
		return sig, nil
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest, sig) {
			return sig, nil
		}
		if n := (k.Curve.Params().BitSize + 7) / 8; len(sig) == 2*n {
			var b cryptobyte.Builder
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1BigInt(new(big.Int).SetBytes(sig[:n]))
				b.AddASN1BigInt(new(big.Int).SetBytes(sig[n:]))
			})
			if der, err := b.Bytes(); err == nil && ecdsa.VerifyASN1(k, digest, der) {
				return der, nil
			}
		}
		return nil, ErrSignature
	}
	return nil, fmt.Errorf("key type %T not supported; use ECDSA or RSA", pub)
}

func defaultDigest(pub crypto.PublicKey) crypto.Hash {
	if k, ok := pub.(*ecdsa.PublicKey); ok {
		switch k.Curve.Params().BitSize {
		case 384:
			return crypto.SHA384
		case 521:
			return crypto.SHA512
		}
	}
	return crypto.SHA256
}

func samePublicKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}
