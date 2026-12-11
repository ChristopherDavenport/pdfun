package identity

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"math"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Statements are the certificate's qualified certificate statements
// (RFC 3739, 3.2.6; ETSI EN 319 412-5). They are what the issuer declares
// in the certificate; only a trusted list says whether the issuer is
// entitled to declare it.
type Statements struct {
	// Compliance is QcCompliance, 0.4.0.1862.1.1 (EN 319 412-5, 4.2.1):
	// the certificate was issued as an EU qualified certificate, or, when
	// Legislation names countries, as a qualified certificate under their
	// law.
	Compliance bool
	// QSCD is QcSSCD, 0.4.0.1862.1.4 (EN 319 412-5, 4.2.2): the private
	// key is in a qualified signature creation device.
	QSCD bool
	// Types is QcType, 0.4.0.1862.1.6 (EN 319 412-5, 4.2.3): what the
	// certificate is qualified for. Types this package does not know are
	// left out.
	Types []Type
	// Legislation is QcCClegislation, 0.4.0.1862.1.7 (EN 319 412-5,
	// 4.2.4): the ISO 3166-1 alpha-2 codes, in upper case, of the countries
	// under whose law the certificate is qualified. Empty means EU
	// (Regulation 910/2014).
	Legislation []string
	// Semantics is the semanticsIdentifier of id-qcs-pkixQCSyntax-v2,
	// 1.3.6.1.5.5.7.11.2 (RFC 3739, 3.2.6.1), which says how to read the
	// subject's identifier: natural person 0.4.0.194121.1.1 (EN 319 412-1,
	// 5.1.3), legal person 0.4.0.194121.1.2 (5.1.4), and the eIDAS
	// variants 0.4.0.194121.1.3 and 0.4.0.194121.1.4. It is nil when
	// absent, and the first one when the certificate states several.
	Semantics asn1.ObjectIdentifier
	// RetentionYears is QcRetentionPeriod, 0.4.0.1862.1.3 (EN 319 412-5,
	// 4.3.2): for how many years after the certificate expires the issuer
	// keeps the registration records. 0 when absent.
	RetentionYears int
	// Limit is QcLimitValue, 0.4.0.1862.1.2 (EN 319 412-5, 4.3.1): the
	// highest value of a transaction the certificate may be used for. nil
	// when absent.
	Limit *Limit
	// Disclosures is QcPDS, 0.4.0.1862.1.5 (EN 319 412-5, 4.3.3): where
	// the issuer's PKI disclosure statements are.
	Disclosures []Disclosure
}

// Type is what a certificate is qualified for (EN 319 412-5, 4.2.3).
type Type int

// The types of Regulation 910/2014, Annexes I, III and IV.
const (
	// ESign is id-etsi-qct-esign, 0.4.0.1862.1.6.1: electronic signatures,
	// by a natural person.
	ESign Type = iota + 1
	// ESeal is id-etsi-qct-eseal, 0.4.0.1862.1.6.2: electronic seals, by a
	// legal person.
	ESeal
	// Web is id-etsi-qct-web, 0.4.0.1862.1.6.3: website authentication.
	Web
	// Other stands for the types not known here, and for a QcType that
	// names no type at all, so that a certificate with such a statement
	// is not taken for one without it.
	Other
)

// Limit is a QcLimitValue (EN 319 412-5, 4.3.1): the value is
// Amount * 10^Exponent in Currency.
type Limit struct {
	// Currency is the ISO 4217 code: the alphabetic one in upper case
	// ("EUR"), or, when the certificate gives the numeric one, its three
	// digits ("978").
	Currency string
	// Amount is never negative.
	Amount int64
	// Exponent is the power of ten Amount is multiplied by; it may be
	// negative.
	Exponent int
}

// Disclosure is one location of a PKI disclosure statement
// (EN 319 412-5, 4.3.3).
type Disclosure struct {
	// URL is where the statement is, as the certificate gives it. It is
	// the issuer's text: treat it as untrusted before fetching it.
	URL string
	// Language is the statement's ISO 639-1 code, in lower case.
	Language string
}

// ForSignatures reports whether the statements claim a qualified
// certificate for electronic signatures: QcCompliance, and a QcType of
// ESign or, as certificates issued before the types existed have, none. A
// QcType statement that names only types unknown to this package is not
// none.
//
// The claim is under EU law only when Legislation is empty. A qualified
// electronic signature also needs QSCD.
func (s Statements) ForSignatures() bool {
	if !s.Compliance {
		return false
	}
	return len(s.Types) == 0 || s.has(ESign)
}

// ForSeals reports whether the statements claim a qualified certificate
// for electronic seals: QcCompliance and QcType ESeal.
func (s Statements) ForSeals() bool { return s.Compliance && s.has(ESeal) }

func (s Statements) has(t Type) bool {
	for _, have := range s.Types {
		if have == t {
			return true
		}
	}
	return false
}

// The extension and its statements.
var (
	oidQCStatements = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}

	oidPKIXSyntaxV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 11, 2}
	oidCompliance   = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}
	oidLimitValue   = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 2}
	oidRetention    = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 3}
	oidSSCD         = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 4}
	oidPDS          = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 5}
	oidType         = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}
	oidLegislation  = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 7}

	oidTypeESign = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 1}
	oidTypeESeal = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 2}
	oidTypeWeb   = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 3}

	oidSemanticsNatural      = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 1}
	oidSemanticsLegal        = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 2}
	oidSemanticsEIDASNatural = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 3}
	oidSemanticsEIDASLegal   = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 4}
)

// Bounds on what a certificate may make this package hold.
const (
	maxEntries = 64   // statements, and the entries of any list in one
	maxURL     = 2048 // bytes of a disclosure statement's URL
)

// semantics is which kinds of subject the certificate's semantics
// identifiers name.
type semantics struct{ natural, legal bool }

// parseStatements reads the value of a qcStatements extension:
//
//	QCStatements ::= SEQUENCE OF QCStatement
//	QCStatement  ::= SEQUENCE {
//	    statementId   OBJECT IDENTIFIER,
//	    statementInfo ANY DEFINED BY statementId OPTIONAL }
//
// Statements it does not know are skipped, whatever their info. One it
// knows must have the info its definition gives it and nothing else.
func parseStatements(der []byte) (Statements, semantics, error) {
	var (
		st    Statements
		kinds semantics
	)
	in := cryptobyte.String(der)
	var list cryptobyte.String
	if !in.ReadASN1(&list, cbasn1.SEQUENCE) {
		return Statements{}, kinds, errors.New("not a SEQUENCE")
	}
	if !in.Empty() {
		return Statements{}, kinds, errors.New("bytes after the SEQUENCE")
	}
	retention, limit := false, false
	for n := 1; !list.Empty(); n++ {
		if n > maxEntries {
			return Statements{}, kinds, fmt.Errorf("more than %d statements", maxEntries)
		}
		var (
			stmt cryptobyte.String
			id   asn1.ObjectIdentifier
		)
		if !list.ReadASN1(&stmt, cbasn1.SEQUENCE) || !stmt.ReadASN1ObjectIdentifier(&id) {
			return Statements{}, kinds, fmt.Errorf("statement %d: not a SEQUENCE starting with an OBJECT IDENTIFIER", n)
		}
		// info is the whole element, tag and length included; nil when
		// the statement has none.
		var info cryptobyte.String
		if !stmt.Empty() {
			var tag cbasn1.Tag
			if !stmt.ReadAnyASN1Element(&info, &tag) || !stmt.Empty() {
				return Statements{}, kinds, fmt.Errorf("statement %d (%s): malformed statementInfo", n, id)
			}
		}

		var err error
		name := ""
		switch {
		case id.Equal(oidCompliance):
			name = "QcCompliance"
			if err = noInfo(info); err == nil {
				st.Compliance = true
			}
		case id.Equal(oidSSCD):
			name = "QcSSCD"
			if err = noInfo(info); err == nil {
				st.QSCD = true
			}
		case id.Equal(oidType):
			name = "QcType"
			var types []Type
			if types, err = parseTypes(info); err == nil {
				for _, t := range types {
					if !st.has(t) {
						st.Types = append(st.Types, t)
					}
				}
			}
		case id.Equal(oidLegislation):
			name = "QcCClegislation"
			var codes []string
			if codes, err = parseLegislation(info); err == nil {
				for _, c := range codes {
					if !contains(st.Legislation, c) {
						st.Legislation = append(st.Legislation, c)
					}
				}
				if len(st.Legislation) > maxEntries {
					err = fmt.Errorf("more than %d countries", maxEntries)
				}
			}
		case id.Equal(oidRetention):
			name = "QcRetentionPeriod"
			var years int
			if years, err = parseRetention(info); err == nil {
				if retention && years != st.RetentionYears {
					err = errors.New("stated twice with different values")
				}
				st.RetentionYears, retention = years, true
			}
		case id.Equal(oidLimitValue):
			name = "QcLimitValue"
			var l Limit
			if l, err = parseLimit(info); err == nil {
				if limit && l != *st.Limit {
					err = errors.New("stated twice with different values")
				}
				st.Limit, limit = &l, true
			}
		case id.Equal(oidPDS):
			name = "QcPDS"
			var ds []Disclosure
			if ds, err = parseDisclosures(info); err == nil {
				for _, d := range ds {
					dup := false
					for _, have := range st.Disclosures {
						dup = dup || have == d
					}
					if !dup {
						st.Disclosures = append(st.Disclosures, d)
					}
				}
				if len(st.Disclosures) > maxEntries {
					err = fmt.Errorf("more than %d locations", maxEntries)
				}
			}
		case id.Equal(oidPKIXSyntaxV2):
			name = "id-qcs-pkixQCSyntax-v2"
			var sem asn1.ObjectIdentifier
			if sem, err = parseSemantics(info); err == nil && sem != nil {
				if st.Semantics == nil {
					st.Semantics = sem
				}
				switch {
				case sem.Equal(oidSemanticsNatural), sem.Equal(oidSemanticsEIDASNatural):
					kinds.natural = true
				case sem.Equal(oidSemanticsLegal), sem.Equal(oidSemanticsEIDASLegal):
					kinds.legal = true
				}
			}
		}
		if err != nil {
			return Statements{}, kinds, fmt.Errorf("%s: %w", name, err)
		}
	}
	return st, kinds, nil
}

// noInfo checks a statement that is its identifier alone.
func noInfo(info cryptobyte.String) error {
	if info != nil {
		return errors.New("has a statementInfo, and takes none")
	}
	return nil
}

// sequence opens the SEQUENCE that info is.
func sequence(info cryptobyte.String) (cryptobyte.String, error) {
	if info == nil {
		return nil, errors.New("no statementInfo")
	}
	var seq cryptobyte.String
	if !info.ReadASN1(&seq, cbasn1.SEQUENCE) || !info.Empty() {
		return nil, errors.New("statementInfo is not a SEQUENCE")
	}
	return seq, nil
}

// parseTypes reads QcType ::= SEQUENCE OF OBJECT IDENTIFIER.
func parseTypes(info cryptobyte.String) ([]Type, error) {
	seq, err := sequence(info)
	if err != nil {
		return nil, err
	}
	var types []Type
	for n := 1; !seq.Empty(); n++ {
		if n > maxEntries {
			return nil, fmt.Errorf("more than %d types", maxEntries)
		}
		var id asn1.ObjectIdentifier
		if !seq.ReadASN1ObjectIdentifier(&id) {
			return nil, errors.New("a type is not an OBJECT IDENTIFIER")
		}
		switch {
		case id.Equal(oidTypeESign):
			types = append(types, ESign)
		case id.Equal(oidTypeESeal):
			types = append(types, ESeal)
		case id.Equal(oidTypeWeb):
			types = append(types, Web)
		default:
			types = append(types, Other)
		}
	}
	if len(types) == 0 {
		types = append(types, Other)
	}
	return types, nil
}

// parseLegislation reads
//
//	QcCClegislation ::= SEQUENCE OF CountryName
//	CountryName     ::= PrintableString (SIZE (2))  -- ISO 3166-1 alpha-2
func parseLegislation(info cryptobyte.String) ([]string, error) {
	seq, err := sequence(info)
	if err != nil {
		return nil, err
	}
	var codes []string
	for n := 1; !seq.Empty(); n++ {
		if n > maxEntries {
			return nil, fmt.Errorf("more than %d countries", maxEntries)
		}
		code, err := letters(&seq, 2)
		if err != nil {
			return nil, fmt.Errorf("country: %w", err)
		}
		codes = append(codes, strings.ToUpper(code))
	}
	return codes, nil
}

// parseRetention reads QcRetentionPeriod ::= INTEGER, a number of years.
func parseRetention(info cryptobyte.String) (int, error) {
	if info == nil {
		return 0, errors.New("no statementInfo")
	}
	var years int64
	if !info.ReadASN1Integer(&years) || !info.Empty() {
		return 0, errors.New("statementInfo is not an INTEGER, or too large")
	}
	if years < 0 || years > math.MaxInt32 {
		return 0, fmt.Errorf("%d years", years)
	}
	return int(years), nil
}

// parseLimit reads
//
//	QcEuLimitValue ::= MonetaryValue
//	MonetaryValue  ::= SEQUENCE {
//	    currency Iso4217CurrencyCode,
//	    amount   INTEGER,
//	    exponent INTEGER }  -- value = amount * 10^exponent
//	Iso4217CurrencyCode ::= CHOICE {
//	    alphabetic PrintableString (SIZE (3)),
//	    numeric    INTEGER (1..999) }
func parseLimit(info cryptobyte.String) (Limit, error) {
	seq, err := sequence(info)
	if err != nil {
		return Limit{}, err
	}
	var l Limit
	switch {
	case seq.PeekASN1Tag(cbasn1.PrintableString):
		code, err := letters(&seq, 3)
		if err != nil {
			return Limit{}, fmt.Errorf("currency: %w", err)
		}
		l.Currency = strings.ToUpper(code)
	case seq.PeekASN1Tag(cbasn1.INTEGER):
		var code int64
		if !seq.ReadASN1Integer(&code) || code < 1 || code > 999 {
			return Limit{}, errors.New("currency: the numeric code is not within 1 to 999")
		}
		l.Currency = fmt.Sprintf("%03d", code)
	default:
		return Limit{}, errors.New("currency: neither a PrintableString nor an INTEGER")
	}
	var exponent int64
	if !seq.ReadASN1Integer(&l.Amount) || !seq.ReadASN1Integer(&exponent) {
		return Limit{}, errors.New("amount and exponent are not two INTEGERs, or too large")
	}
	if !seq.Empty() {
		return Limit{}, errors.New("bytes after the exponent")
	}
	if l.Amount < 0 {
		return Limit{}, errors.New("negative amount")
	}
	if exponent < math.MinInt32 || exponent > math.MaxInt32 {
		return Limit{}, errors.New("exponent out of range")
	}
	l.Exponent = int(exponent)
	return l, nil
}

// parseDisclosures reads
//
//	PdsLocations ::= SEQUENCE SIZE (1..MAX) OF PdsLocation
//	PdsLocation  ::= SEQUENCE {
//	    url      IA5String,
//	    language PrintableString (SIZE (2)) }  -- ISO 639-1
func parseDisclosures(info cryptobyte.String) ([]Disclosure, error) {
	seq, err := sequence(info)
	if err != nil {
		return nil, err
	}
	if seq.Empty() {
		return nil, errors.New("no locations")
	}
	var out []Disclosure
	for n := 1; !seq.Empty(); n++ {
		if n > maxEntries {
			return nil, fmt.Errorf("more than %d locations", maxEntries)
		}
		var loc, url cryptobyte.String
		if !seq.ReadASN1(&loc, cbasn1.SEQUENCE) || !loc.ReadASN1(&url, cbasn1.IA5String) {
			return nil, errors.New("a location is not a SEQUENCE starting with an IA5String")
		}
		if len(url) == 0 || len(url) > maxURL {
			return nil, fmt.Errorf("a URL of %d bytes", len(url))
		}
		for _, c := range url {
			if c < 0x21 || c > 0x7e {
				return nil, errors.New("a URL with a space, a control character or a byte outside ASCII")
			}
		}
		lang, err := letters(&loc, 2)
		if err != nil {
			return nil, fmt.Errorf("language: %w", err)
		}
		if !loc.Empty() {
			return nil, errors.New("bytes after the language")
		}
		out = append(out, Disclosure{URL: string(url), Language: strings.ToLower(lang)})
	}
	return out, nil
}

// parseSemantics reads the info of id-qcs-pkixQCSyntax-v2, which a
// statement may also lack (RFC 3739, 3.2.6.1):
//
//	SemanticsInformation ::= SEQUENCE {
//	    semanticsIdentifier         OBJECT IDENTIFIER OPTIONAL,
//	    nameRegistrationAuthorities SEQUENCE SIZE (1..MAX) OF GeneralName OPTIONAL }
//
// with at least one of the two present. The name registration authorities
// are checked for form and not kept.
func parseSemantics(info cryptobyte.String) (asn1.ObjectIdentifier, error) {
	if info == nil {
		return nil, nil
	}
	seq, err := sequence(info)
	if err != nil {
		return nil, err
	}
	if seq.Empty() {
		return nil, errors.New("neither a semanticsIdentifier nor nameRegistrationAuthorities")
	}
	var id asn1.ObjectIdentifier
	if seq.PeekASN1Tag(cbasn1.OBJECT_IDENTIFIER) {
		if !seq.ReadASN1ObjectIdentifier(&id) {
			return nil, errors.New("malformed semanticsIdentifier")
		}
	}
	if !seq.Empty() {
		var names cryptobyte.String
		if !seq.ReadASN1(&names, cbasn1.SEQUENCE) || !seq.Empty() {
			return nil, errors.New("nameRegistrationAuthorities is not a SEQUENCE ending the statementInfo")
		}
		if names.Empty() {
			return nil, errors.New("no nameRegistrationAuthorities in their SEQUENCE")
		}
		for n := 1; !names.Empty(); n++ {
			if n > maxEntries {
				return nil, fmt.Errorf("more than %d nameRegistrationAuthorities", maxEntries)
			}
			var (
				name cryptobyte.String
				tag  cbasn1.Tag
			)
			// GeneralName is a CHOICE of the context-specific tags 0 to 8.
			if !names.ReadAnyASN1(&name, &tag) || tag&0xc0 != 0x80 || tag&0x1f > 8 {
				return nil, errors.New("a nameRegistrationAuthority is not a GeneralName")
			}
		}
	}
	return id, nil
}

// letters reads a PrintableString of exactly n ASCII letters.
func letters(s *cryptobyte.String, n int) (string, error) {
	var v cryptobyte.String
	if !s.ReadASN1(&v, cbasn1.PrintableString) {
		return "", errors.New("not a PrintableString")
	}
	if len(v) != n {
		return "", fmt.Errorf("%d characters, not %d", len(v), n)
	}
	for _, c := range v {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return "", errors.New("not letters")
		}
	}
	return string(v), nil
}

func contains(list []string, v string) bool {
	for _, have := range list {
		if have == v {
			return true
		}
	}
	return false
}
