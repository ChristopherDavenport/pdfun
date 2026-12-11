// Package pdfsig finds the signatures and revisions of a PDF file and parses
// the CMS structures inside them.
package pdfsig

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Signature is a signature dictionary reached from the document's field tree.
type Signature struct {
	Dict         pdf.Value // the signature dictionary
	Field        string    // fully qualified field name
	SubFilter    string
	DocTimestamp bool     // /SubFilter /ETSI.RFC3161
	ByteRange    [4]int64 // offsets and lengths of the two signed parts
	Contents     []byte   // the CMS, with any padding the placeholder left
}

// End returns the end of the bytes the signature covers.
func (s Signature) End() int64 { return s.ByteRange[2] + s.ByteRange[3] }

// maxFields bounds the field tree walk.
const maxFields = 1 << 16

// Signatures returns the signatures of the current document's field tree, in
// the order of the bytes they cover; a signature written into several
// fields is returned once.
func Signatures(r *pdf.Reader, size int64) ([]Signature, error) {
	fields := r.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	if fields.IsNull() {
		return nil, nil
	}
	w := walker{size: size, seen: map[pdf.Ptr]bool{}, contents: map[string]bool{}}
	if err := w.walk(fields, "", "", 0); err != nil {
		return nil, err
	}
	slices.SortStableFunc(w.found, func(a, b Signature) int { return int(a.End() - b.End()) })
	return w.found, nil
}

type walker struct {
	size     int64
	seen     map[pdf.Ptr]bool
	contents map[string]bool
	visited  int
	found    []Signature
}

// walk visits the fields in kids, a /Fields or /Kids array. A field that is
// an object of its own is visited once, however often it is referenced. A
// field written directly in the array has no identity to remember: the
// parser gives it the pointer of the object the array is in, which its
// siblings share, so it is always visited. The depth and maxFields bound
// the walk either way.
func (w *walker) walk(kids pdf.Value, prefix, ft string, depth int) error {
	if kids.Kind() != pdf.Array {
		return nil
	}
	if depth > 32 {
		return errors.New("field tree nested too deeply")
	}
	container := kids.GetPtr()
	for i := range kids.Len() {
		f := kids.Index(i)
		if f.Kind() != pdf.Dict {
			continue
		}
		if p := f.GetPtr(); p.GetID() != 0 && p != container {
			if w.seen[p] {
				continue
			}
			w.seen[p] = true
		}
		if w.visited++; w.visited > maxFields {
			return errors.New("too many form fields")
		}
		name := prefix
		if t := f.Key("T").Text(); t != "" {
			name = strings.TrimPrefix(prefix+"."+t, ".")
		}
		fieldType := ft
		if t := f.Key("FT").Name(); t != "" {
			fieldType = t
		}
		if fieldType == "Sig" {
			if err := w.add(f.Key("V"), name); err != nil {
				return fmt.Errorf("field %q: %w", name, err)
			}
		}
		if err := w.walk(f.Key("Kids"), name, fieldType, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (w *walker) add(v pdf.Value, field string) error {
	if v.Kind() != pdf.Dict {
		return nil // an unsigned signature field
	}
	contents := v.Key("Contents").RawString()
	if contents == "" || w.contents[contents] {
		return nil
	}
	w.contents[contents] = true
	br := v.Key("ByteRange")
	if br.Kind() != pdf.Array || br.Len() != 4 {
		return errors.New("/ByteRange is not an array of four integers")
	}
	var r [4]int64
	for i := range 4 {
		if br.Index(i).Kind() != pdf.Integer {
			return errors.New("/ByteRange is not an array of four integers")
		}
		r[i] = br.Index(i).Int64()
	}
	if r[0] != 0 || r[1] < 0 || r[2] < r[1] || r[3] < 0 || r[2]+r[3] > w.size {
		return fmt.Errorf("/ByteRange %v does not describe a part of the file", r)
	}
	sub := v.Key("SubFilter").Name()
	w.found = append(w.found, Signature{
		Dict:         v,
		Field:        field,
		SubFilter:    sub,
		DocTimestamp: sub == "ETSI.RFC3161",
		ByteRange:    r,
		Contents:     []byte(contents),
	})
	return nil
}

// RevisionEnds returns the offsets just past each %%EOF marker of the file,
// in order. Each one ends a revision that can be read on its own, unless the
// marker is part of a stream's data; callers reading a prefix must expect
// that to fail.
func RevisionEnds(src io.ReaderAt, size int64) ([]int64, error) {
	const chunk = 1 << 20
	marker := []byte("%%EOF")
	var ends []int64
	buf := make([]byte, chunk+len(marker)-1)
	keep := 0
	for pos := int64(0); pos < size; {
		n, err := src.ReadAt(buf[keep:min(len(buf), keep+int(size-pos))], pos)
		if n == 0 && err != nil {
			return nil, fmt.Errorf("read file: %w", err)
		}
		window := buf[:keep+n]
		base := pos - int64(keep)
		for i := 0; ; {
			j := bytes.Index(window[i:], marker)
			if j < 0 {
				break
			}
			ends = append(ends, base+int64(i+j+len(marker)))
			i += j + len(marker)
		}
		pos += int64(n)
		keep = min(len(marker)-1, len(window))
		copy(buf, window[len(window)-keep:])
	}
	return slices.Compact(ends), nil
}

// RevisionOf returns the index in ends of the revision that the signed
// bytes ending at end make up: the one whose %%EOF marker they end with,
// allowing for the end-of-line after it. It returns -1 when they end
// elsewhere, so they are not a whole revision.
func RevisionOf(ends []int64, end int64) int {
	for i, e := range ends {
		if end >= e && end <= e+2 {
			return i
		}
	}
	return -1
}

// oidTimestampToken is id-aa-signatureTimeStampToken (RFC 3161, Appendix A).
var oidTimestampToken = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}

// CMS is what validation needs from a signature's CMS SignedData.
type CMS struct {
	Signer *x509.Certificate
	Certs  []*x509.Certificate // all certificates the CMS carries
	Token  []byte              // the signature timestamp token, if any
	Alg    Alg
	// SignedAttrs are the types of the signer's signed attributes.
	SignedAttrs []asn1.ObjectIdentifier
	// CounterSigned reports an unsigned countersignature attribute.
	CounterSigned bool

	// What verifying the signer's signature takes, in the CMS's own bytes.
	// All four are empty when the CMS cannot be read as DER.

	// SignedAttrsDER is the DER that was signed: the signed attributes with
	// the SET OF tag in place of their [0] (RFC 5652, 5.4). Nil without
	// signed attributes.
	SignedAttrsDER []byte
	// MessageDigest is the value of the message-digest attribute; nil
	// unless there is one such attribute, with one value.
	MessageDigest []byte
	// SignatureValue is the signature.
	SignatureValue []byte
	// SigParams is the DER of signatureAlgorithm's parameters; nil when
	// absent.
	SigParams []byte
}

// Signed attribute types that ETSI EN 319 142-1 sets rules for.
var (
	OIDContentType      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDMessageDigest    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDSigningTime      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	OIDSigningCert      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	OIDSigningCertV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	OIDCounterSignature = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 6}
)

// HasSigned reports whether the signer has a signed attribute of type oid.
func (c *CMS) HasSigned(oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(c.SignedAttrs, oid.Equal)
}

// Alg is how a CMS signer signed: the OIDs of its digest and signature
// algorithms (SignerInfo digestAlgorithm and signatureAlgorithm).
type Alg struct {
	Digest, Signature asn1.ObjectIdentifier
}

func signerAlg(p7 *pkcs7.PKCS7) Alg {
	s := p7.Signers[0]
	return Alg{Digest: s.DigestAlgorithm.Algorithm, Signature: s.DigestEncryptionAlgorithm.Algorithm}
}

// ParseCMS parses a CAdES signature. It does not verify it.
func ParseCMS(der []byte) (*CMS, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("parse CMS: %w", err)
	}
	if len(p7.Signers) != 1 {
		return nil, fmt.Errorf("CMS has %d signers, want 1", len(p7.Signers))
	}
	c := &CMS{Signer: p7.GetOnlySigner(), Certs: p7.Certificates, Alg: signerAlg(p7)}
	if c.Signer == nil {
		return nil, errors.New("CMS signer certificate not included")
	}
	// pkcs7 reads BER too, and gives the signed attributes parsed, not as
	// signed: a CMS that is not DER is left without the signer's own bytes.
	if si, ok := readSignerInfo(der); ok {
		c.SignedAttrsDER, c.MessageDigest, c.SignatureValue, c.SigParams = si.attrs, si.digest, si.value, si.params
	}
	for _, a := range p7.Signers[0].AuthenticatedAttributes {
		c.SignedAttrs = append(c.SignedAttrs, a.Type)
	}
	for _, a := range p7.Signers[0].UnauthenticatedAttributes {
		switch {
		case a.Type.Equal(oidTimestampToken) && c.Token == nil:
			c.Token = a.Value.Bytes
		case a.Type.Equal(OIDCounterSignature):
			c.CounterSigned = true
		}
	}
	return c, nil
}

// signerInfo is the parts of a SignerInfo (RFC 5652, 5.3) its signature is
// verified with; see the fields of CMS.
type signerInfo struct{ attrs, digest, value, params []byte }

// readSignerInfo walks the DER of a CMS ContentInfo to its one SignerInfo
// and returns those parts as they are encoded there. Bytes after the
// ContentInfo, the padding of a PDF signature's /Contents, are ignored. It
// reports false when the input is not DER of that shape.
func readSignerInfo(der []byte) (signerInfo, bool) {
	ctx0 := cbasn1.Tag(0).Constructed().ContextSpecific()
	ctx1 := cbasn1.Tag(1).Constructed().ContextSpecific()
	var contentInfo, content, signedData, signers, si cryptobyte.String
	in := cryptobyte.String(der)
	if !in.ReadASN1(&contentInfo, cbasn1.SEQUENCE) ||
		!contentInfo.SkipASN1(cbasn1.OBJECT_IDENTIFIER) ||
		!contentInfo.ReadASN1(&content, ctx0) ||
		!content.ReadASN1(&signedData, cbasn1.SEQUENCE) ||
		!signedData.SkipASN1(cbasn1.INTEGER) || // version
		!signedData.SkipASN1(cbasn1.SET) || // digestAlgorithms
		!signedData.SkipASN1(cbasn1.SEQUENCE) || // encapContentInfo
		!signedData.SkipOptionalASN1(ctx0) || // certificates
		!signedData.SkipOptionalASN1(ctx1) || // crls
		!signedData.ReadASN1(&signers, cbasn1.SET) ||
		!signers.ReadASN1(&si, cbasn1.SEQUENCE) || !signers.Empty() {
		return signerInfo{}, false
	}
	var out signerInfo
	var sid, sigAlg, value cryptobyte.String
	var sidTag cbasn1.Tag
	if !si.SkipASN1(cbasn1.INTEGER) || // version
		!si.ReadAnyASN1(&sid, &sidTag) || // issuerAndSerialNumber, or [0] subjectKeyIdentifier
		!si.SkipASN1(cbasn1.SEQUENCE) { // digestAlgorithm
		return signerInfo{}, false
	}
	if si.PeekASN1Tag(ctx0) {
		var attrs cryptobyte.String
		if !si.ReadASN1Element(&attrs, ctx0) {
			return signerInfo{}, false
		}
		// Only the tag differs from what was signed: the length and the
		// contents stay the signer's, in whatever order it wrote them.
		out.attrs = bytes.Clone(attrs)
		out.attrs[0] = byte(cbasn1.SET)
		var ok bool
		if out.digest, ok = messageDigest(out.attrs); !ok {
			return signerInfo{}, false
		}
	}
	if !si.ReadASN1(&sigAlg, cbasn1.SEQUENCE) ||
		!sigAlg.SkipASN1(cbasn1.OBJECT_IDENTIFIER) ||
		!si.ReadASN1(&value, cbasn1.OCTET_STRING) {
		return signerInfo{}, false
	}
	if !sigAlg.Empty() {
		out.params = bytes.Clone(sigAlg)
	}
	out.value = bytes.Clone(value)
	return out, true
}

// messageDigest returns the value of the message-digest attribute in attrs,
// the DER of a SET OF Attribute: nil unless there is one such attribute
// with one value, as RFC 5652, 11.2 requires. It reports false when attrs
// is not that DER.
func messageDigest(attrs []byte) ([]byte, bool) {
	var set cryptobyte.String
	in := cryptobyte.String(attrs)
	if !in.ReadASN1(&set, cbasn1.SET) {
		return nil, false
	}
	var digests [][]byte
	for !set.Empty() {
		var attr, values cryptobyte.String
		var oid asn1.ObjectIdentifier
		if !set.ReadASN1(&attr, cbasn1.SEQUENCE) ||
			!attr.ReadASN1ObjectIdentifier(&oid) ||
			!attr.ReadASN1(&values, cbasn1.SET) {
			return nil, false
		}
		if !oid.Equal(OIDMessageDigest) {
			continue
		}
		for !values.Empty() {
			var v cryptobyte.String
			if !values.ReadASN1(&v, cbasn1.OCTET_STRING) {
				return nil, false
			}
			digests = append(digests, v)
		}
	}
	if len(digests) != 1 {
		return nil, true
	}
	return bytes.Clone(digests[0]), true
}

// Token is a verified RFC 3161 timestamp token.
type Token struct {
	Signer   *x509.Certificate
	Certs    []*x509.Certificate // carried by the token
	Time     time.Time
	Hash     []byte      // the message imprint
	HashAlg  crypto.Hash // the algorithm of the message imprint
	Raw      []byte
	Accuracy time.Duration
	Alg      Alg
}

// ParseToken parses a timestamp token and verifies its signature, looking
// for the TSA's certificate in the token and then in extra. It does not
// check what the imprint covers, or the TSA's certificate.
func ParseToken(der []byte, extra []*x509.Certificate) (*Token, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("parse timestamp token: %w", err)
	}
	if len(p7.Signers) != 1 {
		return nil, fmt.Errorf("timestamp token has %d signers, want 1", len(p7.Signers))
	}
	own := p7.Certificates
	p7.Certificates = append(slices.Clip(own), extra...)
	signer := p7.GetOnlySigner()
	if signer == nil {
		return nil, errors.New("timestamp token signer certificate not found")
	}
	if err := p7.Verify(); err != nil {
		return nil, fmt.Errorf("timestamp token signature: %w", err)
	}
	// timestamp.Parse reads TSTInfo. It verifies the signature again when
	// the token carries certificates, which is harmless.
	ts, err := parseTSTInfo(der)
	if err != nil {
		return nil, err
	}
	return &Token{Signer: signer, Certs: own, Time: ts.Time, Hash: ts.HashedMessage, HashAlg: ts.HashAlgorithm, Raw: der, Accuracy: ts.Accuracy, Alg: signerAlg(p7)}, nil
}

func parseTSTInfo(der []byte) (*timestamp.Timestamp, error) {
	ts, err := timestamp.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("parse timestamp token: %w", err)
	}
	return ts, nil
}
