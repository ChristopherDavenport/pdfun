// Package verify validates the signatures and document timestamps of a PDF
// file for the long term, from the material in the file alone: the CMS
// structures, timestamp tokens, and every revision of its Document Security
// Store.
//
// It reports two things, as the standards keep them apart:
//
//   - The PAdES baseline level of each signature (ETSI EN 319 142-1), from
//     what the file holds: B-B, B-T, B-LT or B-LTA, whether or not the
//     signature validates.
//   - The validation result (ETSI TS 119 102-1): an indication, TOTAL-PASSED,
//     TOTAL-FAILED or INDETERMINATE for a signature, PASSED, FAILED or
//     INDETERMINATE for a document timestamp, with a subindication saying
//     why when it did not pass.
//
// Integrity, each signature's bytes, CMS signature and DocMDP rules, is
// checked by pdfsign's verifier; the CMS signature of an RSASSA-PSS
// signature, which it cannot verify, is checked here. On top of it this
// package validates the certificates, at the right times, which pdfsign
// does not do from a DSS:
//
//   - A certificate must have been valid, and not revoked, at the time its
//     key was used: the signature timestamp's time for a signature, or the
//     token's own time for a timestamp, when that timestamp validates.
//     Otherwise that time is the validation time.
//   - Revocation answers (OCSP, or complete CRLs) must be current for that
//     time: made at or after it, or valid at it.
//   - Each timestamp must still be trusted: its TSA's chain unexpired either
//     at the validation time, or at the time of a valid later document
//     timestamp that covers both it and the material used to validate it.
//     That later timestamp is validated the same way, so a chain of document
//     timestamps renewed before each TSA certificate expires keeps the
//     oldest signature valid.
//   - Algorithms must have been suitable (package suite) when their use is
//     proven.
//
// Not covered: signature policies, certificate qualifier statements, the
// latest timestamp's current revocation status (it is checked at the
// token's time), and online lookups for missing material.
package verify

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/christopherdavenport/pdfun/dss"
	"github.com/christopherdavenport/pdfun/internal/evidence"
	"github.com/christopherdavenport/pdfun/internal/pdfsig"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/suite"
	psverify "github.com/digitorus/pdfsign/verify"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Options configure verification.
type Options struct {
	// Roots are the trust anchors. Required.
	Roots *x509.CertPool
	// Now is the validation time; zero means time.Now().
	Now time.Time
	// Algorithms decides which algorithms are suitable when; nil means
	// suite.Default.
	Algorithms suite.Policy
}

// Indication is a validation result (ETSI TS 119 102-1, 5.1.3).
type Indication string

// Signatures end TOTAL-PASSED, TOTAL-FAILED or INDETERMINATE; document
// timestamps, validated as time-stamps (5.4), PASSED, FAILED or
// INDETERMINATE.
const (
	TotalPassed   Indication = "TOTAL-PASSED"
	TotalFailed   Indication = "TOTAL-FAILED"
	Passed        Indication = "PASSED"
	Failed        Indication = "FAILED"
	Indeterminate Indication = "INDETERMINATE"
)

// SubIndication says why a result is not a pass (ETSI TS 119 102-1, Table
// 5 and 6).
type SubIndication string

// The subindications this package reports.
const (
	// With TOTAL-FAILED or FAILED.
	FormatFailure    SubIndication = "FORMAT_FAILURE"     // not conformant to the format
	HashFailure      SubIndication = "HASH_FAILURE"       // the signed data does not match its hash
	SigCryptoFailure SubIndication = "SIG_CRYPTO_FAILURE" // the signature value does not verify
	NotYetValid      SubIndication = "NOT_YET_VALID"      // signed before the signing certificate was valid

	// With INDETERMINATE.
	NoCertificateChainFound        SubIndication = "NO_CERTIFICATE_CHAIN_FOUND"
	ChainConstraintsFailure        SubIndication = "CHAIN_CONSTRAINTS_FAILURE"
	CertificateChainGeneralFailure SubIndication = "CERTIFICATE_CHAIN_GENERAL_FAILURE" // includes missing revocation data, as EU DSS reports it
	RevokedNoPOE                   SubIndication = "REVOKED_NO_POE"
	RevokedCANoPOE                 SubIndication = "REVOKED_CA_NO_POE"
	OutOfBoundsNoPOE               SubIndication = "OUT_OF_BOUNDS_NO_POE"
	CryptoConstraintsFailureNoPOE  SubIndication = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
	TimestampOrderFailure          SubIndication = "TIMESTAMP_ORDER_FAILURE" // a timestamp later than the validation time
)

// Level is a PAdES baseline level (ETSI EN 319 142-1, 6).
type Level string

// The PAdES baseline levels. NotPAdES is a document timestamp, or a
// signature that does not meet B-B: another SubFilter, such as
// adbe.pkcs7.detached, or a CMS whose attributes the baseline forbids or
// lacks.
const (
	NotPAdES Level = ""
	BB       Level = "B-B"
	BT       Level = "B-T"
	BLT      Level = "B-LT"
	BLTA     Level = "B-LTA"
)

// Values of Signature.ProvenBy that are not a timestamp's index.
const (
	ProvenNow = -1 // validated at the validation time
	NotProven = -2 // not validated
)

// Signature is the result for one signature or document timestamp.
type Signature struct {
	Field        string
	SubFilter    string
	DocTimestamp bool
	Signer       *x509.Certificate // the signer, or the TSA of a document timestamp
	ByteRange    [4]int64
	// Revision is the index of the revision the signed bytes make up, or -1
	// when they do not end at a revision's end.
	Revision int
	// Time is the claimed time: the signature timestamp's, or the document
	// timestamp's own. Zero when there is none.
	Time time.Time
	// Level is the PAdES baseline level, from the structure of the file.
	Level         Level
	Indication    Indication
	SubIndication SubIndication // empty when it passed
	// ProvenBy is the index in Report.Signatures of the document timestamp
	// at whose time the signature was validated, or ProvenNow or NotProven.
	ProvenBy int
	Problems []string // why it did not pass
	Warnings []string // what does not change the indication
}

// Passed reports whether the indication is TOTAL-PASSED or PASSED.
func (s Signature) Passed() bool { return s.Indication == TotalPassed || s.Indication == Passed }

// Report is the result for a file.
type Report struct {
	Signatures []Signature // in the order of the bytes they cover
	Revisions  int
	Problems   []string // about the document rather than one signature
}

// Passed reports whether the file has signatures, all passed, and nothing
// is wrong with the document.
func (r *Report) Passed() bool {
	return len(r.Signatures) > 0 && len(r.Problems) == 0 &&
		!slices.ContainsFunc(r.Signatures, func(s Signature) bool { return !s.Passed() })
}

type object struct {
	sig       pdfsig.Signature
	res       *Signature
	cms       *pdfsig.CMS   // a signature's CMS, when it parses
	token     *pdfsig.Token // signature timestamp, or the document timestamp itself
	integrity bool
	signer    *x509.Certificate
	proofs    []proof // the times this object was validated at
}

// proof is a time something is proven at, and the material available then.
type proof struct {
	time time.Time
	upTo int64 // material first appearing at or before this offset
	by   int   // index of the document timestamp, or ProvenNow
}

// finding is one reason an object does not pass.
type finding struct {
	sub    SubIndication
	failed bool // a failure, not indeterminate
	msg    string
}

type outcome struct{ findings []finding }

func (o outcome) ok() bool { return len(o.findings) == 0 }

func (o *outcome) add(prefix string, inner outcome) {
	for _, f := range inner.findings {
		f.msg = prefix + f.msg
		o.findings = append(o.findings, f)
	}
}

func (o *outcome) note(sub SubIndication, failed bool, format string, args ...any) {
	o.findings = append(o.findings, finding{sub, failed, fmt.Sprintf(format, args...)})
}

// worst returns the first failure, or else the first finding.
func (o outcome) worst() finding {
	if i := slices.IndexFunc(o.findings, func(f finding) bool { return f.failed }); i >= 0 {
		return o.findings[i]
	}
	return o.findings[0]
}

// settle records a final result that is not a pass.
func (o *object) settle(f finding, msgs ...string) {
	switch {
	case !f.failed:
		o.res.Indication = Indeterminate
	case o.sig.DocTimestamp:
		o.res.Indication = Failed
	default:
		o.res.Indication = TotalFailed
	}
	o.res.SubIndication = f.sub
	if len(msgs) == 0 {
		msgs = []string{f.msg}
	}
	o.res.Problems = append(o.res.Problems, msgs...)
}

type verifier struct {
	src   io.ReaderAt
	size  int64
	ends  []int64
	dssAt []int64 // ends of the revisions that hold a DSS
	roots *x509.CertPool
	now   time.Time
	algs  suite.Policy
	pool  evidence.Pool
}

// Verify validates every signature and document timestamp in the PDF file
// src.
func Verify(src io.ReaderAt, size int64, opts Options) (*Report, error) {
	if opts.Roots == nil {
		return nil, errors.New("no trust anchors")
	}
	v := &verifier{src: src, size: size, roots: opts.Roots, now: opts.Now, algs: opts.Algorithms}
	if v.algs == nil {
		v.algs = suite.Default
	}
	if v.now.IsZero() {
		v.now = time.Now()
	}
	r, _, err := xref.Open(src, size)
	if err != nil {
		return nil, fmt.Errorf("read PDF: %w", err)
	}
	sigs, err := pdfsig.Signatures(r, size)
	if err != nil {
		return nil, err
	}
	if v.ends, err = pdfsig.RevisionEnds(src, size); err != nil {
		return nil, err
	}
	rep := &Report{Revisions: len(v.ends)}
	rep.Problems = v.history(sigs)

	rep.Signatures = make([]Signature, len(sigs))
	objs := make([]*object, len(sigs))
	for i, s := range sigs {
		rep.Signatures[i] = Signature{
			Field: s.Field, SubFilter: s.SubFilter, DocTimestamp: s.DocTimestamp,
			ByteRange: s.ByteRange, Revision: pdfsig.RevisionOf(v.ends, s.End()), ProvenBy: NotProven,
		}
		objs[i] = &object{sig: s, res: &rep.Signatures[i]}
		v.integrity(objs[i])
	}

	// Document timestamps, newest first: each may prove older objects.
	for i := len(objs) - 1; i >= 0; i-- {
		if o := objs[i]; o.sig.DocTimestamp {
			v.validate(o, v.candidates(objs, i), v.checkDocTimestamp)
		}
	}
	for i, o := range objs {
		if !o.sig.DocTimestamp {
			v.validate(o, v.candidates(objs, i), v.checkSignature)
			o.res.Level = v.level(o, objs)
		}
	}
	return rep, nil
}

// history reads the DSS of every revision into the pool, recording where
// each item first appears, and reports signatures that earlier revisions
// had and the current field tree lost.
func (v *verifier) history(current []pdfsig.Signature) []string {
	var problems []string
	have := map[string]bool{}
	for _, s := range current {
		have[string(s.Contents)] = true
	}
	lost := map[string]bool{}
	for _, e := range append(slices.Clone(v.ends), v.size) {
		sec := io.NewSectionReader(v.src, 0, e)
		m, err := dss.Read(sec, e)
		if err != nil {
			continue // a %%EOF inside a stream, or a broken revision
		}
		if m.Len() > 0 {
			v.dssAt = append(v.dssAt, e)
		}
		for _, b := range m.Certs {
			_ = v.pool.AddCertDER(b, e)
		}
		for _, b := range m.OCSPs {
			v.pool.AddOCSP(b, e)
		}
		for _, b := range m.CRLs {
			_ = v.pool.AddCRL(b, e)
		}
		if e == v.size {
			continue
		}
		r, _, err := xref.Open(sec, e)
		if err != nil {
			continue
		}
		earlier, err := pdfsig.Signatures(r, e)
		if err != nil {
			continue
		}
		for _, s := range earlier {
			if c := string(s.Contents); !have[c] && !lost[c] {
				lost[c] = true
				problems = append(problems, fmt.Sprintf("signature in field %q of revision ending at %d is no longer in the field tree", s.Field, e))
			}
		}
	}
	return problems
}

// integrity parses the object and checks its integrity: with pdfsign, or
// here when the signature is RSASSA-PSS, which pdfsign's CMS library does
// not verify.
func (v *verifier) integrity(o *object) {
	res := o.res
	extra := v.pool.Certs()
	if o.sig.DocTimestamp {
		tok, err := pdfsig.ParseToken(o.sig.Contents, extra)
		if err != nil {
			o.settle(finding{tokenSub(err), true, err.Error()})
			return
		}
		o.token, o.signer = tok, tok.Signer
	} else {
		cms, err := pdfsig.ParseCMS(o.sig.Contents)
		if err != nil {
			o.settle(finding{FormatFailure, true, err.Error()})
			return
		}
		o.cms, o.signer = cms, cms.Signer
		if cms.Token != nil {
			tok, err := pdfsig.ParseToken(cms.Token, append(slices.Clone(cms.Certs), extra...))
			if err != nil {
				o.settle(finding{tokenSub(err), true, "signature timestamp: " + err.Error()})
				return
			}
			o.token = tok
		}
	}
	res.Signer = o.signer

	if !v.integrityPdfsign(o) {
		return
	}
	if res.Revision < 0 {
		res.Warnings = append(res.Warnings, "signed bytes do not end at the end of a revision")
	}
	if o.token != nil {
		res.Time = o.token.Time
		if o.token.Time.After(v.now.Add(evidence.Skew)) {
			o.settle(finding{TimestampOrderFailure, false, "timestamp is later than the validation time"})
			return
		}
	}
	o.integrity = true
}

// integrityPdfsign checks the object's integrity with pdfsign: that the
// signature dictionary is the one the signed revision holds, that later
// updates are ones a certification signature permits, what a timestamp's
// imprint covers, and the CMS signature. It settles the object and reports
// false when a check fails.
//
// pdfsign's CMS library does not verify RSASSA-PSS, so such a signature
// fails its last step, the CMS signature, and no other; integrityPSS then
// makes that step.
func (v *verifier) integrityPdfsign(o *object) bool {
	ps, err := psverify.VerifySignature(o.sig.Dict, v.src, v.size, &psverify.VerifyOptions{
		TrustedRoots:        v.roots,
		AllowUntrustedRoots: true,
		SkipRevocationCheck: true,
	})
	if err != nil {
		o.settle(finding{FormatFailure, true, err.Error()})
		return false
	}
	if ps.ValidSignature {
		return true
	}
	if o.cms != nil && o.cms.Alg.Signature.Equal(oidRSASSAPSS) && len(ps.ValidationErrors) == 1 &&
		errors.As(ps.ValidationErrors[0], new(*psverify.InvalidSignatureError)) {
		return v.integrityPSS(o)
	}
	var msgs []string
	sub := FormatFailure
	for _, e := range ps.ValidationErrors {
		msgs = append(msgs, e.Error())
		if sub == FormatFailure { // the first specific reason wins
			sub = integritySub(e)
		}
	}
	if len(msgs) == 0 {
		msgs = []string{"signature does not verify"}
		sub = SigCryptoFailure
	}
	o.settle(finding{sub: sub, failed: true}, msgs...)
	return false
}

// integritySub classifies an error pdfsign reports.
func integritySub(err error) SubIndication {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "digest mismatch") || strings.Contains(msg, "hash does not match"):
		return HashFailure
	case errors.As(err, new(*psverify.InvalidSignatureError)):
		return SigCryptoFailure
	}
	return FormatFailure
}

// tokenSub classifies an error ParseToken reports.
func tokenSub(err error) SubIndication {
	if strings.Contains(err.Error(), "timestamp token signature") {
		return SigCryptoFailure
	}
	return FormatFailure
}

// RSASSA-PSS (RFC 4055): the signature algorithm, whose parameters name the
// hash, and the mask generation function it is used with.
var (
	oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
)

// integrityPSS checks the CMS of a signature made with RSASSA-PSS, after
// pdfsign's checks of the document: the signature timestamp's imprint, the
// digest of the signed bytes, then the signature, which is over the signed
// attributes. It settles the object and reports false when a check fails.
func (v *verifier) integrityPSS(o *object) bool {
	fail := func(sub SubIndication, format string, args ...any) bool {
		o.settle(finding{sub, true, fmt.Sprintf(format, args...)})
		return false
	}
	cms := o.cms
	pub, ok := o.signer.PublicKey.(*rsa.PublicKey)
	switch {
	case !ok:
		return fail(FormatFailure, "RSASSA-PSS signature, but the signer's key is not RSA (%T)", o.signer.PublicKey)
	case len(cms.SignedAttrs) == 0:
		return fail(FormatFailure, "CMS has no signed attributes, which PAdES requires")
	case len(cms.SignedAttrsDER) == 0:
		return fail(FormatFailure, "CMS is not DER-encoded: its signed attributes cannot be read as they were signed")
	case cms.MessageDigest == nil:
		return fail(FormatFailure, "CMS does not have one message-digest attribute with one value")
	}
	params, err := parsePSSParams(cms.SigParams)
	if err != nil {
		return fail(FormatFailure, "RSASSA-PSS parameters: %v", err)
	}
	digest := suite.FromCMS(cms.Alg.Digest, cms.Alg.Signature, pub).Digest
	if err := params.check(digest); err != nil {
		return fail(FormatFailure, "RSASSA-PSS parameters: %v", err)
	}

	if o.token != nil && !imprintOf(o.token, cms.SignatureValue) {
		return fail(HashFailure, "signature timestamp: its imprint is not the hash of the signature value")
	}
	signed, err := v.signedDigest(o.sig.ByteRange, digest)
	if err != nil {
		return fail(FormatFailure, "%v", err)
	}
	if !bytes.Equal(signed, cms.MessageDigest) {
		return fail(HashFailure, "message digest mismatch: the signed bytes hash to %X, the message-digest attribute is %X", signed, cms.MessageDigest)
	}
	h := digest.New()
	h.Write(cms.SignedAttrsDER)
	if err := params.verify(pub, h.Sum(nil), cms.SignatureValue); err != nil {
		return fail(SigCryptoFailure, "RSASSA-PSS signature does not verify: %v", err)
	}
	return true
}

// signedDigest hashes with h the bytes a signature's /ByteRange covers,
// reading them part by part.
func (v *verifier) signedDigest(byteRange [4]int64, h crypto.Hash) ([]byte, error) {
	d := h.New()
	for i := 0; i < len(byteRange); i += 2 {
		n, err := io.Copy(d, io.NewSectionReader(v.src, byteRange[i], byteRange[i+1]))
		if err == nil && n != byteRange[i+1] {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, fmt.Errorf("read signed bytes: %w", err)
		}
	}
	return d.Sum(nil), nil
}

// imprintOf reports whether the token's message imprint is the hash of
// data.
func imprintOf(tok *pdfsig.Token, data []byte) bool {
	if !tok.HashAlg.Available() {
		return false
	}
	h := tok.HashAlg.New()
	h.Write(data)
	return bytes.Equal(h.Sum(nil), tok.Hash)
}

// pssParams is RSASSA-PSS-params (RFC 4055, 3.1), with the defaults for
// what it leaves out. The trailer field has one legal value and is not
// kept.
type pssParams struct {
	hash       crypto.Hash // of the message
	mgfHash    crypto.Hash // of MGF1, the mask generation function
	saltLength int
}

// pssHashes are the hash functions RSASSA-PSS parameters are read with, by
// OID: the ones accepted, and SHA-1, which is the default.
var pssHashes = map[string]crypto.Hash{
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

// parsePSSParams parses the DER of RSASSA-PSS-params. It refuses a mask
// generation function other than MGF1 and a trailer field other than 1, and
// leaves the choice of hashes to check.
func parsePSSParams(der []byte) (pssParams, error) {
	p := pssParams{hash: crypto.SHA1, mgfHash: crypto.SHA1, saltLength: 20}
	if len(der) == 0 {
		return p, errors.New("absent")
	}
	tag := func(n uint8) cbasn1.Tag { return cbasn1.Tag(n).Constructed().ContextSpecific() }
	var seq, hashAlg, mgf cryptobyte.String
	var hasHash, hasMGF bool
	var trailer int
	in := cryptobyte.String(der)
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !in.Empty() ||
		!seq.ReadOptionalASN1(&hashAlg, &hasHash, tag(0)) ||
		!seq.ReadOptionalASN1(&mgf, &hasMGF, tag(1)) ||
		!seq.ReadOptionalASN1Integer(&p.saltLength, tag(2), 20) ||
		!seq.ReadOptionalASN1Integer(&trailer, tag(3), 1) || !seq.Empty() {
		return p, errors.New("not the DER of RSASSA-PSS-params")
	}
	var err error
	if hasHash {
		if p.hash, err = readHashAlgorithm(&hashAlg); err != nil {
			return p, fmt.Errorf("hashAlgorithm: %w", err)
		}
	}
	if hasMGF {
		var alg cryptobyte.String
		var oid asn1.ObjectIdentifier
		if !mgf.ReadASN1(&alg, cbasn1.SEQUENCE) || !mgf.Empty() || !alg.ReadASN1ObjectIdentifier(&oid) {
			return p, errors.New("maskGenAlgorithm: malformed")
		}
		if !oid.Equal(oidMGF1) {
			return p, fmt.Errorf("maskGenAlgorithm %v is not MGF1", oid)
		}
		if p.mgfHash, err = readHashAlgorithm(&alg); err != nil {
			return p, fmt.Errorf("maskGenAlgorithm: %w", err)
		}
	}
	if p.saltLength < 0 {
		return p, fmt.Errorf("saltLength %d is negative", p.saltLength)
	}
	if trailer != 1 {
		return p, fmt.Errorf("trailerField %d, want 1", trailer)
	}
	return p, nil
}

// readHashAlgorithm reads the AlgorithmIdentifier of a hash function that
// is all of in, with NULL or no parameters (RFC 4055, 2.1).
func readHashAlgorithm(in *cryptobyte.String) (crypto.Hash, error) {
	var alg cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !in.ReadASN1(&alg, cbasn1.SEQUENCE) || !in.Empty() || !alg.ReadASN1ObjectIdentifier(&oid) ||
		!alg.SkipOptionalASN1(cbasn1.NULL) || !alg.Empty() {
		return 0, errors.New("malformed")
	}
	h, ok := pssHashes[oid.String()]
	if !ok {
		return 0, fmt.Errorf("hash algorithm %v is not supported", oid)
	}
	return h, nil
}

// check reports whether a signature with these parameters, over a digest
// made with the SignerInfo's digest algorithm, is one verify can check. The
// hash must be SHA-256, SHA-384 or SHA-512 and that digest algorithm, since
// the signed attributes are hashed once, and MGF1 must use the same hash,
// since crypto/rsa verifies nothing else. Any salt length is accepted.
func (p pssParams) check(digest crypto.Hash) error {
	switch {
	case p.hash != crypto.SHA256 && p.hash != crypto.SHA384 && p.hash != crypto.SHA512:
		return fmt.Errorf("hash %v is not supported; SHA-256, SHA-384 and SHA-512 are", p.hash)
	case p.hash != digest:
		return fmt.Errorf("hash %v is not the signer's digest algorithm", p.hash)
	case p.mgfHash != p.hash:
		return fmt.Errorf("MGF1 with %v under a %v signature is not supported", p.mgfHash, p.hash)
	}
	return nil
}

// verify checks sig as pub's signature, with these parameters, of hashed,
// a digest made with the parameters' hash. The parameters must be ones
// check accepts.
//
// The salt length is enforced to the letter. crypto/rsa does that for every
// length but 0, which it takes as a request to accept any, so a signature
// with an empty salt, which is legal and makes it deterministic, is
// verified here.
func (p pssParams) verify(pub *rsa.PublicKey, hashed, sig []byte) error {
	if p.saltLength == 0 {
		return verifyPSSNoSalt(pub, p.hash, hashed, sig)
	}
	return rsa.VerifyPSS(pub, p.hash, hashed, sig, &rsa.PSSOptions{SaltLength: p.saltLength, Hash: p.hash})
}

// verifyPSSNoSalt is RSASSA-PSS-VERIFY (RFC 8017, 8.1.2) for a signature
// with an empty salt, with hash as both the message's hash and MGF1's. It
// refuses the keys crypto/rsa refuses by default: a modulus that is even or
// shorter than 1024 bits, and an exponent that is even, 1, or longer than
// 31 bits.
//
// Only the public key is used, so nothing here is kept constant-time.
func verifyPSSNoSalt(pub *rsa.PublicKey, hash crypto.Hash, hashed, sig []byte) error {
	n := pub.N
	if n == nil || n.Sign() <= 0 || n.Bit(0) == 0 || n.BitLen() < 1024 || pub.E < 3 || pub.E%2 == 0 || pub.E > math.MaxInt32 {
		return errors.New("the RSA public key is not usable")
	}
	// Step 1: the signature is as long as the modulus.
	if len(sig) != (n.BitLen()+7)/8 {
		return rsa.ErrVerification
	}
	// Step 2: m = s^e mod n (RSAVP1), then EM = I2OSP(m, emLen). emLen is
	// one octet less than the modulus when its length in bits is one more
	// than a multiple of 8, and m must still fit.
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(n) >= 0 {
		return rsa.ErrVerification
	}
	m := new(big.Int).Exp(s, big.NewInt(int64(pub.E)), n)
	emBits := n.BitLen() - 1
	emLen := (emBits + 7) / 8
	if m.BitLen() > 8*emLen {
		return rsa.ErrVerification
	}
	// Step 3.
	return emsaPSSVerifyNoSalt(hash, hashed, m.FillBytes(make([]byte, emLen)), emBits)
}

// emsaPSSVerifyNoSalt is EMSA-PSS-VERIFY (RFC 8017, 9.1.2) with a salt
// length of 0: it checks that em, of emBits bits, is the encoding of
// mHash, the message's hash made with hash. The step numbers are the
// RFC's.
func emsaPSSVerifyNoSalt(hash crypto.Hash, mHash, em []byte, emBits int) error {
	hLen := hash.Size()
	emLen := (emBits + 7) / 8
	// Steps 2 to 4: the lengths, and the trailer field.
	if len(mHash) != hLen || len(em) != emLen || emLen < hLen+2 || em[emLen-1] != 0xbc {
		return rsa.ErrVerification
	}
	// Step 5.
	maskedDB, h := em[:emLen-hLen-1], em[emLen-hLen-1:emLen-1]
	// Step 6: the bits of EM beyond emBits are zero.
	unused := byte(0xff) << (8 - (8*emLen - emBits))
	if maskedDB[0]&unused != 0 {
		return rsa.ErrVerification
	}
	// Steps 7 to 9.
	db := mgf1(hash, h, len(maskedDB))
	subtle.XORBytes(db, db, maskedDB)
	db[0] &^= unused
	// Step 10: DB is zero octets, then 01, then the salt, which is empty.
	for _, b := range db[:len(db)-1] {
		if b != 0 {
			return rsa.ErrVerification
		}
	}
	if db[len(db)-1] != 0x01 {
		return rsa.ErrVerification
	}
	// Steps 12 to 14: H is the hash of eight zero octets, mHash and the salt.
	d := hash.New()
	d.Write(make([]byte, 8))
	d.Write(mHash)
	if !bytes.Equal(d.Sum(nil), h) {
		return rsa.ErrVerification
	}
	return nil
}

// mgf1 is the mask generation function MGF1 (RFC 8017, B.2.1): n octets
// made from seed with hash.
func mgf1(hash crypto.Hash, seed []byte, n int) []byte {
	d := hash.New()
	mask := make([]byte, 0, n+hash.Size())
	for counter := uint32(0); len(mask) < n; counter++ {
		d.Reset()
		d.Write(seed)
		d.Write(binary.BigEndian.AppendUint32(nil, counter))
		mask = d.Sum(mask)
	}
	return mask[:n]
}

// candidates returns the proofs object i can be validated at: each passed
// later document timestamp covering it, oldest first, then the validation
// time.
func (v *verifier) candidates(objs []*object, i int) []proof {
	var ps []proof
	for j := i + 1; j < len(objs); j++ {
		d := objs[j]
		if d.sig.DocTimestamp && d.res.Passed() && d.sig.End() >= objs[i].sig.End() {
			ps = append(ps, proof{time: d.token.Time, upTo: d.sig.End(), by: j})
		}
	}
	return append(ps, proof{time: v.now, upTo: v.size, by: ProvenNow})
}

// validate runs check at each proof and records the outcome: passed at the
// first that succeeds, and every proof that succeeds. Otherwise the result
// is the one at the validation time, the last proof, which has all the
// material.
func (v *verifier) validate(o *object, proofs []proof, check func(*object, proof) outcome) {
	if !o.integrity {
		return
	}
	var last outcome
	for _, p := range proofs {
		out := check(o, p)
		last = out
		if out.ok() {
			if !o.res.Passed() {
				o.res.Indication, o.res.ProvenBy = TotalPassed, p.by
				if o.sig.DocTimestamp {
					o.res.Indication = Passed
				}
			}
			o.proofs = append(o.proofs, p)
		}
	}
	if o.res.Passed() {
		return
	}
	msgs := make([]string, len(last.findings))
	for i, f := range last.findings {
		msgs[i] = f.msg
	}
	if len(proofs) > 1 {
		msgs = append(msgs, fmt.Sprintf("not valid at the time of any of %d later document timestamps either", len(proofs)-1))
	}
	o.settle(last.worst(), msgs...)
}

func (v *verifier) checkDocTimestamp(o *object, p proof) outcome {
	return v.checkToken(o.token, p)
}

// checkToken validates a timestamp token at proof p: its TSA's chain at
// the token's time, unexpired at p's time, and its algorithms suitable then.
func (v *verifier) checkToken(tok *pdfsig.Token, p proof) outcome {
	out := v.algorithm("timestamp token", suite.FromCMS(tok.Alg.Digest, tok.Alg.Signature, tok.Signer.PublicKey), p.time)
	out.add("", v.chain(tok.Signer, tok.Certs, x509.ExtKeyUsageTimeStamping, tok.Time, true, p, p.time, p.time))
	return out
}

// checkSignature validates a signature at proof p. Its signature timestamp,
// when it validates, proves the time the signature existed; otherwise the
// signature is validated at p's time.
func (v *verifier) checkSignature(o *object, p proof) outcome {
	var out outcome
	ref, proven := p.time, false
	if o.token != nil {
		ts := v.checkToken(o.token, p)
		out.add("signature timestamp: ", ts)
		if ts.ok() {
			ref, proven = o.token.Time, true
		}
	}
	out.add("", v.algorithm("signature", suite.FromCMS(o.cms.Alg.Digest, o.cms.Alg.Signature, o.signer.PublicKey), ref))
	out.add("", v.chain(o.signer, o.cms.Certs, x509.ExtKeyUsageAny, ref, proven, p, time.Time{}, ref))
	return out
}

// algorithm checks that a, used for what, is suitable at time at.
func (v *verifier) algorithm(what string, a suite.Algorithm, at time.Time) outcome {
	var out outcome
	if err := v.algs(a, at); err != nil {
		out.note(CryptoConstraintsFailureNoPOE, false, "%s: %v", what, err)
	}
	return out
}

// chain validates leaf at time ref with the material of proof p: a chain to
// a root valid at ref, and for each certificate but the root an acceptable
// revocation answer for ref. proven says whether ref is a proven time,
// which turns a leaf not yet valid at it into a failure. With
// until set, every certificate of the chain must also be unexpired then.
// The certificates' signatures but the root's must use algorithms suitable
// at algAt; the revocation answers', at p's time.
func (v *verifier) chain(leaf *x509.Certificate, extra []*x509.Certificate, usage x509.ExtKeyUsage, ref time.Time, proven bool, p proof, until, algAt time.Time) outcome {
	pool := v.pool.Until(p.upTo).With(extra...)
	at := fmt.Sprintf(" at %s", ref.UTC().Format(time.RFC3339))
	chains, err := pool.Chains(leaf, v.roots, ref, usage)
	if err != nil {
		var out outcome
		sub, failed := chainSub(err, leaf, ref, proven, pool)
		out.note(sub, failed, "no chain for %s%s: %v", leaf.Subject, at, err)
		return out
	}
	var first outcome
	for i, ch := range chains {
		var out outcome
		for k := 0; k+1 < len(ch); k++ {
			c, issuer := ch[k], ch[k+1]
			out.add("", v.algorithm("certificate "+c.Subject.String(), suite.FromX509(c.SignatureAlgorithm, issuer.PublicKey), algAt))
			if evidence.NeedsNoCheck(c) {
				continue
			}
			a, why := pool.Status(c, issuer, ref)
			switch a.State {
			case evidence.Unknown:
				out.note(CertificateChainGeneralFailure, false, "no revocation status for %s%s: %v", c.Subject, at, why)
				continue
			case evidence.Revoked:
				msg := fmt.Sprintf("%s revoked at %s (%s), before its use%s", c.Subject, a.RevokedAt.UTC().Format(time.RFC3339), a.Kind, at)
				// The revocation is not after the best signature time
				// (EN 319 102-1, 5.5): indeterminate, as EU DSS reports it,
				// even when a timestamp proves that time.
				if k > 0 {
					out.note(RevokedCANoPOE, false, "%s", msg)
				} else {
					out.note(RevokedNoPOE, false, "%s", msg)
				}
			}
			out.add("", v.algorithm(a.Kind+" for "+c.Subject.String(), suite.FromX509(a.SigAlg, a.SignerKey), p.time))
		}
		if !until.IsZero() {
			for _, c := range ch {
				if c.NotAfter.Before(until) {
					out.note(OutOfBoundsNoPOE, false, "%s expired at %s, before %s, and no later timestamp proves it",
						c.Subject, c.NotAfter.UTC().Format(time.RFC3339), until.UTC().Format(time.RFC3339))
				}
			}
		}
		if out.ok() {
			return out
		}
		if i == 0 {
			first = out
		}
	}
	return first
}

// chainSub classifies a failure to build a chain at ref, in the order of
// EN 319 102-1 as EU DSS applies it: a leaf not yet valid at a proven time
// fails; an expired leaf without revocation data is a general chain
// failure, and with it has no proof of existence before expiry.
func chainSub(err error, leaf *x509.Certificate, ref time.Time, proven bool, pool *evidence.Pool) (SubIndication, bool) {
	var inv x509.CertificateInvalidError
	switch {
	case errors.As(err, &inv) && inv.Reason == x509.Expired && inv.Cert != nil && inv.Cert.Equal(leaf):
		if ref.Before(leaf.NotBefore) {
			return NotYetValid, proven
		}
		if issuer := pool.Issuer(leaf); issuer == nil || !pool.HasRevocationData(leaf, issuer) {
			return CertificateChainGeneralFailure, false
		}
		return OutOfBoundsNoPOE, false
	case errors.As(err, &inv) && inv.Reason == x509.Expired:
		return OutOfBoundsNoPOE, false
	case errors.As(err, &inv):
		return ChainConstraintsFailure, false
	case errors.As(err, new(x509.UnknownAuthorityError)):
		return NoCertificateChainFound, false
	}
	return CertificateChainGeneralFailure, false
}
