package identity_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/christopherdavenport/pdfun/identity"
	"github.com/christopherdavenport/pdfun/suite"
)

// --- Certificates -----------------------------------------------------------

var (
	oidCN         = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSurname    = asn1.ObjectIdentifier{2, 5, 4, 4}
	oidSerial     = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidCountry    = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidO          = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOU         = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidGivenName  = asn1.ObjectIdentifier{2, 5, 4, 42}
	oidPseudonym  = asn1.ObjectIdentifier{2, 5, 4, 65}
	oidOrgID      = asn1.ObjectIdentifier{2, 5, 4, 97}
	oidEmail      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	oidQC         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	oidSyntaxV2   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 11, 2}
	oidCompliance = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}
	oidLimit      = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 2}
	oidRetention  = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 3}
	oidSSCD       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 4}
	oidPDS        = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 5}
	oidType       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}
	oidLegis      = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 7}
	oidESign      = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 1}
	oidESeal      = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 2}
	oidWeb        = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 3}
	oidNatural    = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 1}
	oidLegal      = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 2}
	oidEIDASLegal = asn1.ObjectIdentifier{0, 4, 0, 194121, 1, 4}
)

var pki struct {
	once sync.Once
	err  error
	ca   *x509.Certificate
	key  *ecdsa.PrivateKey // the CA's
	leaf *ecdsa.PrivateKey // the key of certificates issued without one
}

func setup(t testing.TB) {
	t.Helper()
	pki.once.Do(func() {
		pki.key, pki.err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if pki.err != nil {
			return
		}
		pki.leaf, pki.err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if pki.err != nil {
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Test CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(40, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		var der []byte
		if der, pki.err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pki.key.PublicKey, pki.key); pki.err == nil {
			pki.ca, pki.err = x509.ParseCertificate(der)
		}
	})
	if pki.err != nil {
		t.Fatal(pki.err)
	}
}

// issue returns the certificate the test CA issues from tmpl for the key
// pub, as a relying party parses it. Without a validity period it is valid
// from an hour ago for thirty years; without pub it has a P-256 key.
func issue(t testing.TB, tmpl *x509.Certificate, pub any) *x509.Certificate {
	t.Helper()
	setup(t)
	c := *tmpl
	c.SerialNumber = big.NewInt(time.Now().UnixNano())
	if c.NotBefore.IsZero() {
		c.NotBefore = time.Now().Add(-time.Hour)
	}
	if c.NotAfter.IsZero() {
		c.NotAfter = time.Now().AddDate(30, 0, 0)
	}
	if pub == nil {
		pub = &pki.leaf.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, &c, pki.ca, pub, pki.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type attr = pkix.AttributeTypeAndValue

// subject is a name with exactly these attributes, in this order.
func subject(attrs ...attr) pkix.Name { return pkix.Name{ExtraNames: attrs} }

// read issues a certificate with the subject and the qcStatements value,
// when there is one, and reads it.
func read(t testing.TB, name pkix.Name, qc []byte) (*identity.Identity, error) {
	t.Helper()
	tmpl := &x509.Certificate{Subject: name}
	if qc != nil {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidQC, Value: qc}}
	}
	return identity.Read(issue(t, tmpl, nil))
}

func mustRead(t testing.TB, name pkix.Name, qc []byte) *identity.Identity {
	t.Helper()
	id, err := read(t, name, qc)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// --- DER --------------------------------------------------------------------

type node func(*cryptobyte.Builder)

func der(t testing.TB, n node) []byte {
	t.Helper()
	var b cryptobyte.Builder
	n(&b)
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func seq(children ...node) node {
	return func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, c := range children {
				c(b)
			}
		})
	}
}

func oid(id asn1.ObjectIdentifier) node {
	return func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(id) }
}

func integer(v int64) node { return func(b *cryptobyte.Builder) { b.AddASN1Int64(v) } }

func text(tag cbasn1.Tag, s string) node {
	return func(b *cryptobyte.Builder) { b.AddASN1(tag, func(b *cryptobyte.Builder) { b.AddBytes([]byte(s)) }) }
}

func printable(s string) node { return text(cbasn1.PrintableString, s) }
func ia5(s string) node       { return text(cbasn1.IA5String, s) }
func null() node              { return func(b *cryptobyte.Builder) { b.AddASN1NULL() } }
func uri(s string) node       { return text(cbasn1.Tag(6).ContextSpecific(), s) } // GeneralName

// statement is a QCStatement with the id and, when given, the info.
func statement(id asn1.ObjectIdentifier, info ...node) node {
	return seq(append([]node{oid(id)}, info...)...)
}

func repeat(n int, x node) []node {
	out := make([]node, n)
	for i := range out {
		out[i] = x
	}
	return out
}

func pds(url, lang string) node { return seq(ia5(url), printable(lang)) }

// --- Read -------------------------------------------------------------------

func TestReadNaturalPerson(t *testing.T) {
	name := subject(
		attr{Type: oidCountry, Value: "DE"},
		attr{Type: oidO, Value: "Example AG"},
		attr{Type: oidO, Value: "Second Organisation"},
		attr{Type: oidOU, Value: "Legal"},
		attr{Type: oidOU, Value: "Contracts"},
		attr{Type: oidSerial, Value: "PNODE-12345678"},
		attr{Type: oidSurname, Value: "Mustermann"},
		attr{Type: oidGivenName, Value: "Erika"},
		attr{Type: oidCN, Value: "Erika Mustermann"},
		attr{Type: oidCN, Value: "A second common name"},
		attr{Type: oidEmail, Value: "Erika@Example.org"},
		attr{Type: oidEmail, Value: "office@example.org"},
	)
	for _, tc := range []struct {
		name     string
		currency node
		want     identity.Limit
	}{
		{"alphabetic currency", printable("eur"), identity.Limit{Currency: "EUR", Amount: 5, Exponent: 3}},
		{"numeric currency", integer(978), identity.Limit{Currency: "978", Amount: 5, Exponent: 3}},
		{"numeric currency below 100", integer(8), identity.Limit{Currency: "008", Amount: 5, Exponent: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qc := der(t, seq(
				statement(oidSyntaxV2, seq(oid(oidNatural))),
				statement(oidCompliance),
				statement(oidSSCD),
				statement(oidType, seq(oid(oidESign))),
				statement(oidPDS, seq(pds("https://example.org/pds_en.pdf", "en"), pds("https://example.org/pds_de.pdf", "DE"))),
				statement(oidLegis, seq(printable("CH"), printable("li"))),
				statement(oidRetention, integer(10)),
				statement(oidLimit, seq(tc.currency, integer(5), integer(3))),
			))
			tmpl := &x509.Certificate{
				Subject:         name,
				EmailAddresses:  []string{"erika.mustermann@example.org", "ERIKA@example.org"},
				ExtraExtensions: []pkix.Extension{{Id: oidQC, Value: qc}},
			}
			id, err := identity.Read(issue(t, tmpl, nil))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []struct{ field, got, want string }{
				{"CommonName", id.CommonName, "Erika Mustermann"},
				{"GivenName", id.GivenName, "Erika"},
				{"Surname", id.Surname, "Mustermann"},
				{"Pseudonym", id.Pseudonym, ""},
				{"Organization", id.Organization, "Example AG"},
				{"OrganizationalUnit", id.OrganizationalUnit, "Legal"},
				{"OrganizationIdentifier", id.OrganizationIdentifier, ""},
				{"SerialNumber", id.SerialNumber, "PNODE-12345678"},
				{"Country", id.Country, "DE"},
			} {
				if f.got != f.want {
					t.Errorf("%s = %q, want %q", f.field, f.got, f.want)
				}
			}
			if want := []string{"erika.mustermann@example.org", "erika@example.org", "office@example.org"}; !reflect.DeepEqual(id.Emails, want) {
				t.Errorf("Emails = %q, want %q", id.Emails, want)
			}
			if id.Legal {
				t.Error("Legal is set for a natural person")
			}
			q := id.Qualified
			if !q.Compliance || !q.QSCD {
				t.Errorf("Compliance %v, QSCD %v, want both", q.Compliance, q.QSCD)
			}
			if want := []identity.Type{identity.ESign}; !reflect.DeepEqual(q.Types, want) {
				t.Errorf("Types = %v, want %v", q.Types, want)
			}
			if want := []string{"CH", "LI"}; !reflect.DeepEqual(q.Legislation, want) {
				t.Errorf("Legislation = %q, want %q", q.Legislation, want)
			}
			if !q.Semantics.Equal(oidNatural) {
				t.Errorf("Semantics = %v, want %v", q.Semantics, oidNatural)
			}
			if q.RetentionYears != 10 {
				t.Errorf("RetentionYears = %d, want 10", q.RetentionYears)
			}
			if q.Limit == nil || *q.Limit != tc.want {
				t.Errorf("Limit = %+v, want %+v", q.Limit, tc.want)
			}
			want := []identity.Disclosure{{URL: "https://example.org/pds_en.pdf", Language: "en"}, {URL: "https://example.org/pds_de.pdf", Language: "de"}}
			if !reflect.DeepEqual(q.Disclosures, want) {
				t.Errorf("Disclosures = %+v, want %+v", q.Disclosures, want)
			}
			if !q.ForSignatures() || q.ForSeals() {
				t.Errorf("ForSignatures %v, ForSeals %v, want true and false", q.ForSignatures(), q.ForSeals())
			}
		})
	}
}

func TestReadLegalPersonSeal(t *testing.T) {
	id := mustRead(t, subject(
		attr{Type: oidCountry, Value: "DE"},
		attr{Type: oidO, Value: "ACME GmbH"},
		attr{Type: oidOrgID, Value: "VATDE-123456789"},
		attr{Type: oidCN, Value: "ACME Seal"},
	), der(t, seq(
		statement(oidCompliance),
		statement(oidType, seq(oid(oidESeal))),
		statement(oidSyntaxV2, seq(oid(oidLegal))),
	)))
	if id.Organization != "ACME GmbH" || id.OrganizationIdentifier != "VATDE-123456789" || id.CommonName != "ACME Seal" || id.Country != "DE" {
		t.Errorf("subject: %+v", id)
	}
	if !id.Legal {
		t.Error("Legal is not set")
	}
	q := id.Qualified
	if !q.Compliance || q.QSCD || !q.ForSeals() || q.ForSignatures() {
		t.Errorf("Compliance %v, QSCD %v, ForSeals %v, ForSignatures %v", q.Compliance, q.QSCD, q.ForSeals(), q.ForSignatures())
	}
	if !q.Semantics.Equal(oidLegal) {
		t.Errorf("Semantics = %v", q.Semantics)
	}
	if q.Limit != nil || q.RetentionYears != 0 || q.Disclosures != nil || q.Legislation != nil {
		t.Errorf("statements the certificate lacks: %+v", q)
	}
}

func TestStatements(t *testing.T) {
	unknown := asn1.ObjectIdentifier{1, 2, 3, 4, 5}
	futureType := asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 99}
	for _, tc := range []struct {
		name       string
		qc         node // nil: no extension
		compliance bool
		types      []identity.Type
		signatures bool
		seals      bool
		semantics  asn1.ObjectIdentifier
	}{
		{name: "no extension"},
		{name: "no statements", qc: seq()},
		{name: "before the types: QcCompliance alone", qc: seq(statement(oidCompliance), statement(oidSSCD)),
			compliance: true, signatures: true},
		{name: "esign", qc: seq(statement(oidCompliance), statement(oidType, seq(oid(oidESign)))),
			compliance: true, types: []identity.Type{identity.ESign}, signatures: true},
		{name: "eseal", qc: seq(statement(oidCompliance), statement(oidType, seq(oid(oidESeal)))),
			compliance: true, types: []identity.Type{identity.ESeal}, seals: true},
		{name: "web only", qc: seq(statement(oidCompliance), statement(oidType, seq(oid(oidWeb)))),
			compliance: true, types: []identity.Type{identity.Web}},
		{name: "esign and eseal", qc: seq(statement(oidCompliance), statement(oidType, seq(oid(oidESeal), oid(oidESign), oid(oidESeal)))),
			compliance: true, types: []identity.Type{identity.ESeal, identity.ESign}, signatures: true, seals: true},
		{name: "types in two statements", qc: seq(statement(oidType, seq(oid(oidESign))), statement(oidCompliance), statement(oidType, seq(oid(oidESign), oid(oidWeb)))),
			compliance: true, types: []identity.Type{identity.ESign, identity.Web}, signatures: true},
		{name: "type without QcCompliance", qc: seq(statement(oidType, seq(oid(oidESign), oid(oidESeal)))),
			types: []identity.Type{identity.ESign, identity.ESeal}},
		{name: "an unknown type beside a known one", qc: seq(statement(oidCompliance), statement(oidType, seq(oid(futureType), oid(oidESign)))),
			compliance: true, types: []identity.Type{identity.Other, identity.ESign}, signatures: true},
		{name: "only an unknown type is not the absence of a type", qc: seq(statement(oidCompliance), statement(oidType, seq(oid(futureType)))),
			compliance: true, types: []identity.Type{identity.Other}},
		{name: "an empty QcType is not the absence of a type", qc: seq(statement(oidCompliance), statement(oidType, seq())),
			compliance: true, types: []identity.Type{identity.Other}},
		{name: "unknown statements are skipped", qc: seq(
			statement(unknown),
			statement(unknown, integer(7)),
			statement(unknown, seq(null(), seq(printable("anything")))),
			statement(oidCompliance)),
			compliance: true, signatures: true},
		{name: "the syntax statement without info", qc: seq(statement(oidSyntaxV2))},
		{name: "semantics with name registration authorities", qc: seq(statement(oidSyntaxV2, seq(oid(oidNatural), seq(uri("https://example.org/a"), uri("https://example.org/b"))))),
			semantics: oidNatural},
		{name: "name registration authorities alone", qc: seq(statement(oidSyntaxV2, seq(seq(uri("https://example.org/a")))))},
		{name: "a semantics identifier unknown here", qc: seq(statement(oidSyntaxV2, seq(oid(unknown)))),
			semantics: unknown},
		{name: "the first of two semantics identifiers", qc: seq(statement(oidSyntaxV2, seq(oid(oidNatural))), statement(oidSyntaxV2, seq(oid(oidLegal)))),
			semantics: oidNatural},
		{name: "64 statements", qc: seq(repeat(64, statement(oidCompliance))...),
			compliance: true, signatures: true},
		{name: "the same retention and limit twice", qc: seq(
			statement(oidRetention, integer(7)), statement(oidRetention, integer(7)),
			statement(oidLimit, seq(printable("EUR"), integer(1), integer(0))), statement(oidLimit, seq(printable("EUR"), integer(1), integer(0))))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var qc []byte
			if tc.qc != nil {
				qc = der(t, tc.qc)
			}
			id, err := read(t, subject(attr{Type: oidCN, Value: "Test"}), qc)
			if err != nil {
				t.Fatal(err)
			}
			q := id.Qualified
			if q.Compliance != tc.compliance {
				t.Errorf("Compliance = %v, want %v", q.Compliance, tc.compliance)
			}
			if !reflect.DeepEqual(q.Types, tc.types) {
				t.Errorf("Types = %v, want %v", q.Types, tc.types)
			}
			if q.ForSignatures() != tc.signatures {
				t.Errorf("ForSignatures = %v, want %v", q.ForSignatures(), tc.signatures)
			}
			if q.ForSeals() != tc.seals {
				t.Errorf("ForSeals = %v, want %v", q.ForSeals(), tc.seals)
			}
			if !q.Semantics.Equal(tc.semantics) {
				t.Errorf("Semantics = %v, want %v", q.Semantics, tc.semantics)
			}
			if tc.qc == nil && !reflect.DeepEqual(q, identity.Statements{}) {
				t.Errorf("statements without the extension: %+v", q)
			}
		})
	}
}

// Statements an application fills in itself follow the same rules.
func TestStatementsByHand(t *testing.T) {
	for _, tc := range []struct {
		s                 identity.Statements
		signatures, seals bool
	}{
		{identity.Statements{}, false, false},
		{identity.Statements{Compliance: true}, true, false},
		{identity.Statements{QSCD: true, Types: []identity.Type{identity.ESign}}, false, false},
		{identity.Statements{Compliance: true, Types: []identity.Type{identity.ESign}}, true, false},
		{identity.Statements{Compliance: true, Types: []identity.Type{identity.ESeal}}, false, true},
		{identity.Statements{Compliance: true, Types: []identity.Type{identity.Web}}, false, false},
		{identity.Statements{Compliance: true, Types: []identity.Type{identity.Web, identity.ESeal, identity.ESign}}, true, true},
	} {
		if got := tc.s.ForSignatures(); got != tc.signatures {
			t.Errorf("%+v: ForSignatures = %v", tc.s, got)
		}
		if got := tc.s.ForSeals(); got != tc.seals {
			t.Errorf("%+v: ForSeals = %v", tc.s, got)
		}
	}
	if identity.ESign != 1 || identity.ESeal != 2 || identity.Web != 3 {
		t.Error("the types changed their values")
	}
}

func TestReadMalformed(t *testing.T) {
	valid := func(t *testing.T) []byte {
		return der(t, seq(statement(oidCompliance), statement(oidType, seq(oid(oidESign)))))
	}
	raw := func(b ...byte) func(*testing.T) []byte { return func(*testing.T) []byte { return b } }
	of := func(n node) func(*testing.T) []byte { return func(t *testing.T) []byte { return der(t, n) } }
	limit := func(fields ...node) func(*testing.T) []byte { return of(seq(statement(oidLimit, seq(fields...)))) }
	long := strings.Repeat("a", 2049-len("https://example.org/"))

	for _, tc := range []struct {
		name string
		qc   func(*testing.T) []byte
		want string // in the error
	}{
		{"empty value", func(*testing.T) []byte { return []byte{} }, "not a SEQUENCE"},
		{"one byte", raw(0x30), "not a SEQUENCE"},
		{"truncated", func(t *testing.T) []byte { v := valid(t); return v[:len(v)-1] }, "not a SEQUENCE"},
		{"truncated inside", func(t *testing.T) []byte { v := valid(t); v[1]--; return v[:len(v)-1] }, "statement 2"},
		{"trailing bytes", func(t *testing.T) []byte { return append(valid(t), 0x05, 0x00) }, "bytes after"},
		{"indefinite length", raw(0x30, 0x80, 0x00, 0x00), "not a SEQUENCE"},
		{"not a sequence", of(text(cbasn1.OCTET_STRING, "x")), "not a SEQUENCE"},
		{"a statement that is not a sequence", of(seq(oid(oidCompliance))), "statement 1"},
		{"a statement without an identifier", of(seq(statement(oidCompliance), seq(integer(1)))), "statement 2"},
		{"an empty statement", of(seq(seq())), "statement 1"},
		{"two infos", of(seq(statement(asn1.ObjectIdentifier{1, 2, 3}, null(), null()))), "statementInfo"},
		{"65 statements", of(seq(repeat(65, statement(oidCompliance))...)), "more than 64"},
		{"65 unknown statements", of(seq(repeat(65, statement(asn1.ObjectIdentifier{1, 2, 3}))...)), "more than 64"},

		{"QcCompliance with info", of(seq(statement(oidCompliance, null()))), "QcCompliance"},
		{"QcSSCD with info", of(seq(statement(oidSSCD, seq()))), "QcSSCD"},

		{"QcType without info", of(seq(statement(oidType))), "QcType"},
		{"QcType of the wrong type", of(seq(statement(oidType, oid(oidESign)))), "QcType"},
		{"QcType holding a string", of(seq(statement(oidType, seq(oid(oidESign), printable("esign"))))), "QcType"},
		{"QcType with 65 types", of(seq(statement(oidType, seq(repeat(65, oid(oidESign))...)))), "QcType"},

		{"QcCClegislation without info", of(seq(statement(oidLegis))), "QcCClegislation"},
		{"QcCClegislation with three letters", of(seq(statement(oidLegis, seq(printable("DEU"))))), "QcCClegislation"},
		{"QcCClegislation with a digit", of(seq(statement(oidLegis, seq(printable("D1"))))), "QcCClegislation"},
		{"QcCClegislation as UTF8String", of(seq(statement(oidLegis, seq(text(cbasn1.UTF8String, "DE"))))), "QcCClegislation"},
		{"QcCClegislation that is a string", of(seq(statement(oidLegis, printable("DE")))), "QcCClegislation"},

		{"QcRetentionPeriod without info", of(seq(statement(oidRetention))), "QcRetentionPeriod"},
		{"QcRetentionPeriod as a string", of(seq(statement(oidRetention, printable("10")))), "QcRetentionPeriod"},
		{"QcRetentionPeriod negative", of(seq(statement(oidRetention, integer(-1)))), "QcRetentionPeriod"},
		{"QcRetentionPeriod too large", of(seq(statement(oidRetention, integer(1<<40)))), "QcRetentionPeriod"},
		{"QcRetentionPeriod twice, differing", of(seq(statement(oidRetention, integer(7)), statement(oidRetention, integer(10)))), "stated twice"},

		{"QcLimitValue without info", of(seq(statement(oidLimit))), "QcLimitValue"},
		{"QcLimitValue with a boolean currency", limit(func(b *cryptobyte.Builder) { b.AddASN1Boolean(true) }, integer(1), integer(0)), "QcLimitValue"},
		{"QcLimitValue with a two-letter currency", limit(printable("EU"), integer(1), integer(0)), "QcLimitValue"},
		{"QcLimitValue with digits as letters", limit(printable("978"), integer(1), integer(0)), "QcLimitValue"},
		{"QcLimitValue with currency 0", limit(integer(0), integer(1), integer(0)), "QcLimitValue"},
		{"QcLimitValue with currency 1000", limit(integer(1000), integer(1), integer(0)), "QcLimitValue"},
		{"QcLimitValue with a negative amount", limit(printable("EUR"), integer(-5), integer(0)), "negative amount"},
		{"QcLimitValue without an exponent", limit(printable("EUR"), integer(5)), "QcLimitValue"},
		{"QcLimitValue with a fourth field", limit(printable("EUR"), integer(5), integer(0), integer(0)), "QcLimitValue"},
		{"QcLimitValue with a huge exponent", limit(printable("EUR"), integer(5), integer(1<<40)), "QcLimitValue"},
		{"QcLimitValue with a huge amount", limit(printable("EUR"), func(b *cryptobyte.Builder) { b.AddASN1BigInt(new(big.Int).Lsh(big.NewInt(1), 80)) }, integer(0)), "QcLimitValue"},
		{"QcLimitValue twice, differing", of(seq(
			statement(oidLimit, seq(printable("EUR"), integer(1), integer(0))),
			statement(oidLimit, seq(printable("EUR"), integer(2), integer(0))))), "stated twice"},

		{"QcPDS without info", of(seq(statement(oidPDS))), "QcPDS"},
		{"QcPDS without locations", of(seq(statement(oidPDS, seq()))), "QcPDS"},
		{"QcPDS with a UTF8String URL", of(seq(statement(oidPDS, seq(seq(text(cbasn1.UTF8String, "https://example.org/"), printable("en")))))), "QcPDS"},
		{"QcPDS with an empty URL", of(seq(statement(oidPDS, seq(pds("", "en"))))), "QcPDS"},
		{"QcPDS with a URL outside ASCII", of(seq(statement(oidPDS, seq(pds("https://example.org/\xff", "en"))))), "QcPDS"},
		{"QcPDS with a line break in the URL", of(seq(statement(oidPDS, seq(pds("https://example.org/\nx", "en"))))), "QcPDS"},
		{"QcPDS with a URL too long", of(seq(statement(oidPDS, seq(pds("https://example.org/"+long, "en"))))), "QcPDS"},
		{"QcPDS with a three-letter language", of(seq(statement(oidPDS, seq(pds("https://example.org/", "eng"))))), "QcPDS"},
		{"QcPDS without a language", of(seq(statement(oidPDS, seq(seq(ia5("https://example.org/")))))), "QcPDS"},
		{"QcPDS with a third field", of(seq(statement(oidPDS, seq(seq(ia5("https://example.org/"), printable("en"), null()))))), "QcPDS"},
		{"QcPDS with 65 locations", of(seq(statement(oidPDS, seq(repeat(65, pds("https://example.org/", "en"))...)))), "QcPDS"},

		{"semantics info that is an integer", of(seq(statement(oidSyntaxV2, integer(1)))), "id-qcs-pkixQCSyntax-v2"},
		{"semantics info that is empty", of(seq(statement(oidSyntaxV2, seq()))), "id-qcs-pkixQCSyntax-v2"},
		{"semantics identifier that is a string", of(seq(statement(oidSyntaxV2, seq(printable("natural"))))), "id-qcs-pkixQCSyntax-v2"},
		{"no name registration authorities in their sequence", of(seq(statement(oidSyntaxV2, seq(oid(oidNatural), seq())))), "id-qcs-pkixQCSyntax-v2"},
		{"a name registration authority that is no GeneralName", of(seq(statement(oidSyntaxV2, seq(oid(oidNatural), seq(integer(1)))))), "GeneralName"},
		{"bytes after the name registration authorities", of(seq(statement(oidSyntaxV2, seq(oid(oidNatural), seq(uri("https://example.org/")), null())))), "id-qcs-pkixQCSyntax-v2"},
		{"65 name registration authorities", of(seq(statement(oidSyntaxV2, seq(seq(repeat(65, uri("https://example.org/"))...))))), "id-qcs-pkixQCSyntax-v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := read(t, subject(attr{Type: oidCN, Value: "Test"}), tc.qc(t))
			if err == nil {
				t.Fatalf("no error; statements %+v", id.Qualified)
			}
			if id != nil {
				t.Errorf("an identity with the error %v", err)
			}
			if !strings.Contains(err.Error(), "qcStatements") || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name qcStatements and %q", err, tc.want)
			}
		})
	}

	if _, err := identity.Read(nil); err == nil {
		t.Error("no error for a nil certificate")
	}
}

func TestEmails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		san     []string
		subject []string
		want    []string
	}{
		{"none", nil, nil, nil},
		{"alternative names first", []string{"b@example.org", "a@example.org"}, []string{"c@example.org"}, []string{"b@example.org", "a@example.org", "c@example.org"}},
		{"duplicates across both", []string{"A@Example.org", "a@example.org"}, []string{"a@EXAMPLE.org", "B@example.org"}, []string{"a@example.org", "b@example.org"}},
		{"subject only", nil, []string{"X@example.org", "x@example.org"}, []string{"x@example.org"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := []attr{{Type: oidCN, Value: "Test"}}
			for _, e := range tc.subject {
				attrs = append(attrs, attr{Type: oidEmail, Value: e})
			}
			id, err := identity.Read(issue(t, &x509.Certificate{Subject: subject(attrs...), EmailAddresses: tc.san}, nil))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(id.Emails, tc.want) {
				t.Errorf("Emails = %q, want %q", id.Emails, tc.want)
			}
		})
	}
}

func TestSubjectValues(t *testing.T) {
	// One attribute per given name, a value that is no string, and
	// repeated attributes.
	id := mustRead(t, subject(
		attr{Type: oidCN, Value: 42},
		attr{Type: oidCN, Value: "  Mari-Liis Männik  "},
		attr{Type: oidGivenName, Value: "Mari"},
		attr{Type: oidGivenName, Value: "Liis"},
		attr{Type: oidSurname, Value: "Männik"},
		attr{Type: oidPseudonym, Value: "ML"},
		attr{Type: oidPseudonym, Value: "Other"},
		attr{Type: oidSerial, Value: "PNOEE-47101010033"},
		attr{Type: oidSerial, Value: "second"},
		attr{Type: oidCountry, Value: "EE"},
		attr{Type: asn1.ObjectIdentifier{2, 5, 4, 7}, Value: "Tallinn"},
	), nil)
	want := identity.Identity{
		CommonName: "Mari-Liis Männik", GivenName: "Mari Liis", Surname: "Männik", Pseudonym: "ML",
		SerialNumber: "PNOEE-47101010033", Country: "EE",
	}
	if !reflect.DeepEqual(*id, want) {
		t.Errorf("identity:\n got %+v\nwant %+v", *id, want)
	}

	empty := mustRead(t, pkix.Name{}, nil)
	if !reflect.DeepEqual(*empty, identity.Identity{}) {
		t.Errorf("identity of an empty subject: %+v", *empty)
	}
}

func TestLegal(t *testing.T) {
	org := []attr{{Type: oidO, Value: "ACME GmbH"}, {Type: oidOrgID, Value: "NTRDE-HRB12345"}}
	person := []attr{{Type: oidGivenName, Value: "Erika"}, {Type: oidSurname, Value: "Mustermann"}}
	sem := func(ids ...asn1.ObjectIdentifier) node {
		var st []node
		for _, id := range ids {
			st = append(st, statement(oidSyntaxV2, seq(oid(id))))
		}
		return seq(st...)
	}
	for _, tc := range []struct {
		name  string
		attrs []attr
		qc    node
		want  bool
	}{
		{"organizationIdentifier and no person", org, nil, true},
		{"organization without an identifier", org[:1], nil, false},
		{"a person", person, nil, false},
		{"a person of an organization", append(append([]attr{}, org...), person...), nil, false},
		{"an identifier and a surname", append(append([]attr{}, org...), person[1]), nil, false},
		{"an identifier and a pseudonym", append(append([]attr{}, org...), attr{Type: oidPseudonym, Value: "Owl"}), nil, false},
		{"common name only", []attr{{Type: oidCN, Value: "Someone"}}, nil, false},
		{"legal semantics without an identifier", org[:1], sem(oidLegal), true},
		{"eIDAS legal semantics on a person's subject", person, sem(oidEIDASLegal), true},
		{"natural semantics on an organization's subject", org, sem(oidNatural), false},
		{"both semantics: the subject decides, an organization", org, sem(oidNatural, oidLegal), true},
		{"both semantics: the subject decides, a person", append(append([]attr{}, org...), person...), sem(oidLegal, oidNatural), false},
		{"unknown semantics: the subject decides", org, sem(asn1.ObjectIdentifier{1, 2, 3}), true},
		{"other statements: the subject decides", org, seq(statement(oidCompliance), statement(oidType, seq(oid(oidESeal)))), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var qc []byte
			if tc.qc != nil {
				qc = der(t, tc.qc)
			}
			if id := mustRead(t, subject(tc.attrs...), qc); id.Legal != tc.want {
				t.Errorf("Legal = %v, want %v", id.Legal, tc.want)
			}
		})
	}
}

// --- Matches ----------------------------------------------------------------

func person(given, surname, cn string) pkix.Name {
	var attrs []attr
	if given != "" {
		attrs = append(attrs, attr{Type: oidGivenName, Value: given})
	}
	if surname != "" {
		attrs = append(attrs, attr{Type: oidSurname, Value: surname})
	}
	if cn != "" {
		attrs = append(attrs, attr{Type: oidCN, Value: cn})
	}
	return subject(attrs...)
}

func TestMatches(t *testing.T) {
	subjects := map[string]pkix.Name{
		"john":     person("John Robert", "Smith", "John Robert Smith"),
		"zoe":      person("Zoë", "Müller", "Zoë Müller"),
		"hans":     person("Hans", "Mueller", "Hans Mueller"),
		"juergen":  person("Jürgen", "Groß", "Jürgen Groß"),
		"anne":     person("Anne-Marie", "Dupont", "Anne-Marie Dupont"),
		"sean":     person("Sean", "O'Brien", "Sean O'Brien"),
		"mari":     person("MARI-LIIS", "MÄNNIK", "MÄNNIK,MARI-LIIS,47101010033"),
		"jan":      person("", "", "Jan Peeters (Signature)"),
		"juan":     person("", "", "GARCIA LOPEZ JUAN - 12345678Z"),
		"bob":      person("Robert", "Smith", "Bob Smith"),
		"lukasz":   person("Łukasz", "Wójcik", ""),
		"soren":    person("Søren", "Ågård", ""),
		"ibrahim":  person("İbrahim", "Yıldız", ""),
		"ivan":     person("Иван", "Петров", "Иван Петров"),
		"semyon":   person("Семён", "Королёв", ""),
		"giorgos":  person("ΓΕΩΡΓΙΟΣ", "ΠΑΠΑΔΟΠΟΥΛΟΣ", ""),
		"wang":     person("伟", "王", "王伟"),
		"yamada":   person("", "", "山田 太郎"),
		"kato":     person("", "", "カトウ ケン"),
		"kim":      person("민준", "김", ""),
		"madonna":  person("", "", "Madonna"),
		"initials": person("", "", "J. R. Smith"),
		"owl": subject(
			attr{Type: oidPseudonym, Value: "Night Owl"},
			attr{Type: oidCN, Value: "Night Owl 7"}),
		"acme": subject(
			attr{Type: oidO, Value: "ACME GmbH"},
			attr{Type: oidOrgID, Value: "VATDE-123456789"},
			attr{Type: oidCN, Value: "ACME Seal 1"}),
		"soehne": subject(
			attr{Type: oidO, Value: "Müller & Söhne KG"},
			attr{Type: oidOrgID, Value: "NTRDE-HRA1"}),
		"3m": subject(
			attr{Type: oidO, Value: "3M Deutschland GmbH"},
			attr{Type: oidOrgID, Value: "NTRDE-HRB2"}),
	}
	ids := map[string]*identity.Identity{}
	for key, name := range subjects {
		ids[key] = mustRead(t, name, nil)
	}
	for _, key := range []string{"acme", "soehne", "3m"} {
		if !ids[key].Legal {
			t.Fatalf("%s is not a legal person", key)
		}
	}

	for _, tc := range []struct {
		cert, name string
		want       bool
	}{
		// The same name: case, spaces, order, punctuation.
		{"john", "John Robert Smith", true},
		{"john", "john robert smith", true},
		{"john", "JOHN ROBERT SMITH", true},
		{"john", "  John \t Robert   Smith ", true},
		{"john", "Smith John Robert", true},
		{"john", "Smith, John Robert", true},
		{"john", "John_Robert.Smith", true},

		// Middle names, in either name.
		{"john", "John Smith", true},
		{"john", "Smith John", true},
		{"john", "Robert Smith", true},
		{"john", "John Robert William Smith", true},
		{"john", "John Smith Jr.", false}, // neither name holds the other
		{"bob", "Bob James Smith", true},
		{"bob", "Robert Smith", true},
		{"bob", "Robert James Smith", true},

		// Initials.
		{"john", "John R. Smith", true},
		{"john", "John R Smith", true},
		{"john", "J. Robert Smith", true},
		{"john", "John X. Smith", false},
		{"john", "J Smith", false},
		{"john", "J. R. Smith", false},
		{"john", "J R S", false},
		{"initials", "J. R. Smith", true},
		{"initials", "J R Smith", true},
		{"initials", "John Robert Smith", false}, // one whole word in common
		{"initials", "J. Smith", false},

		// Names that are someone else's.
		{"john", "John Robert", false}, // the given names without the surname
		{"john", "Smith", false},
		{"john", "John", false},
		{"john", "Jane Smith", false},        // shared surname only
		{"john", "John Robert Jones", false}, // different surname
		{"john", "John Richard Smith", false},
		{"john", "Johnny Smith", false},
		{"john", "John Smyth", false},
		{"john", "John Smithson", false},
		{"bob", "Bob Jones", false},

		// Diacritics and the two transliterations.
		{"zoe", "Zoë Müller", true},
		{"zoe", "Zoe Muller", true},
		{"zoe", "Zoe Mueller", true},
		{"zoe", "ZOE MUELLER", true},
		{"zoe", "Zoe\u0308 Mu\u0308ller", true}, // decomposed
		{"zoe", "Zoee Mueller", false},
		{"zoe", "Zoe Miller", false},
		{"zoe", "Zoe Moller", false},
		{"hans", "Hans Müller", true},
		{"hans", "Hans Mueller", true},
		{"hans", "Hans Muller", false}, // "ue" in the certificate is not "u"
		{"juergen", "Juergen Gross", true},
		{"juergen", "Jurgen Gross", true},
		{"juergen", "Jürgen Gross", true},
		{"juergen", "JÜRGEN GROSS", true},
		{"juergen", "Juergen Groß", true},
		{"juergen", "Jurgen Gros", false},
		{"lukasz", "Lukasz Wojcik", true},
		{"lukasz", "ŁUKASZ WÓJCIK", true},
		{"soren", "Soren Agard", true},
		{"soren", "Soeren Aagaard", true},
		{"soren", "Søren Aagaard", true},
		{"soren", "Soren Aagaard", false}, // one transliteration for each name, not both
		{"ibrahim", "Ibrahim Yildiz", true},
		{"ibrahim", "IBRAHIM YILDIZ", true},

		// Hyphens separate, apostrophes join.
		{"anne", "Anne Marie Dupont", true},
		{"anne", "Anne-Marie Dupont", true},
		{"anne", "Dupont Anne-Marie", true},
		{"anne", "Anne Dupont", true},
		{"anne", "Annemarie Dupont", false},
		{"anne", "Anne Marie", false},
		{"sean", "Sean O'Brien", true},
		{"sean", "Sean O’Brien", true},
		{"sean", "sean obrien", true},
		{"sean", "O`Brien Sean", true},
		{"sean", "Sean O Brien", false}, // the price of the next line
		{"sean", "Sean Brien", false},

		// A commonName that carries more than the name.
		{"mari", "Mari-Liis Männik", true},
		{"mari", "Mari Liis Mannik", true},
		{"mari", "Männik Mari-Liis", true},
		{"mari", "Mari Männik", true},
		{"mari", "Kadri Männik", false},
		{"mari", "Mari-Liis Männik 47101010033", true},
		{"jan", "Jan Peeters", true},
		{"jan", "Peeters Jan", true},
		{"jan", "Jan Signature", false},
		{"jan", "Jan Peeters Signature", true}, // a third word, like a middle name
		{"juan", "Juan García López", true},
		{"juan", "Juan García", true},
		{"juan", "Juan Pérez", false},
		{"juan", "12345678Z", false},

		// Single words.
		{"madonna", "Madonna", true},
		{"madonna", "MADONNA", true},
		{"madonna", "Madonna Ciccone", false},
		{"madonna", "Madona", false},

		// Nothing to compare.
		{"john", "", false},
		{"john", "   ", false},
		{"john", ".,-", false},
		{"madonna", "'", false},

		// Other scripts match themselves, not a transliteration.
		{"ivan", "Иван Петров", true},
		{"ivan", "ИВАН ПЕТРОВ", true},
		{"ivan", "Петров Иван", true},
		{"ivan", "Иван Иванович Петров", true},
		{"ivan", "Ivan Petrov", false},
		{"ivan", "Иван Сидоров", false},
		{"semyon", "Семен Королев", true},
		{"giorgos", "Γεώργιος Παπαδόπουλος", true},
		{"giorgos", "Georgios Papadopoulos", false},
		{"wang", "王伟", true},
		{"wang", "王 伟", true},
		{"wang", "伟 王", true},
		{"wang", "Wang Wei", false},
		{"wang", "王芳", false},
		{"wang", "王", false},
		{"yamada", "山田 太郎", true},
		{"yamada", "山田太郎", true},
		{"yamada", "山田 花子", false},
		{"yamada", "Yamada Taro", false},
		{"kato", "カトウ ケン", true},
		{"kato", "ｶﾄｳ ｹﾝ", true},  // half-width forms
		{"kato", "ガトウ ケン", false}, // a voiced kana is another sound
		{"kim", "김민준", true},
		{"kim", "김 민준", true},
		{"kim", "김민서", false},
		{"zoe", "Ζoe Muller", false}, // a Greek Ζ is not a Latin Z

		// A pseudonym matches exactly.
		{"owl", "Night Owl", true},
		{"owl", "night  owl", true},
		{"owl", "Night-Owl", true},
		{"owl", "Night Owl 7", true},
		{"owl", "Owl Night", false},
		{"owl", "Night", false},
		{"owl", "Night Owl Jr", false},
		{"owl", "Night Owl 8", false},

		// A legal person matches exactly.
		{"acme", "ACME GmbH", true},
		{"acme", "Acme GmbH", true},
		{"acme", "acme gmbh", true},
		{"acme", "ACME G.m.b.H.", true},
		{"acme", "ACME Seal 1", true},
		{"acme", "ACME", false},
		{"acme", "ACME AG", false},
		{"acme", "GmbH ACME", false},
		{"acme", "ACME GmbH Holding", false},
		{"acme", "ACME Seal 2", false},
		{"acme", "VATDE-123456789", false},
		{"soehne", "Müller & Söhne KG", true},
		{"soehne", "Mueller und Soehne KG", false},
		{"soehne", "Mueller & Soehne KG", true},
		{"soehne", "Muller Sohne KG", true},
		{"soehne", "Müller & Söhne", false},
		{"3m", "3M Deutschland GmbH", true},
		{"3m", "M Deutschland GmbH", false},
	} {
		id, ok := ids[tc.cert]
		if !ok {
			t.Fatalf("no certificate %q", tc.cert)
		}
		if got := id.Matches(tc.name); got != tc.want {
			t.Errorf("%s: Matches(%q) = %v, want %v", tc.cert, tc.name, got, tc.want)
		}
	}

	var none *identity.Identity
	if none.Matches("John Smith") || (&identity.Identity{}).Matches("John Smith") {
		t.Error("a name matches no identity")
	}
	long := strings.Repeat("a", 600)
	if (&identity.Identity{CommonName: long}).Matches(long) {
		t.Error("a name over the length bound matches")
	}
}

// --- Suitable ---------------------------------------------------------------

// rsaKey is an RSA public key of the given size: Suitable looks at the
// size alone, and a modulus that is no product of primes costs nothing to
// make.
func rsaKey(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return &rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 65537}
}

// rsaSuitable is what suite.Default says of an RSA key of the given size
// signing with SHA-256, under either scheme.
func rsaSuitable(bits int, at time.Time) bool {
	a := suite.Algorithm{Digest: crypto.SHA256, Key: x509.RSA, Bits: bits}
	pss := a
	pss.PSS = true
	return suite.Default(a, at) == nil || suite.Default(pss, at) == nil
}

func TestSuitable(t *testing.T) {
	now := time.Now()
	docSigning := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	msDocSigning := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 12}
	adobe := asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 5}
	unknownEKU := asn1.ObjectIdentifier{1, 2, 3, 4}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := suite.Default(suite.Algorithm{Digest: crypto.SHA256, Key: x509.ECDSA, Bits: 256}, now); err != nil {
		t.Fatalf("the default policy refuses P-256 today: %v", err)
	}

	for _, tc := range []struct {
		name string
		tmpl x509.Certificate
		pub  any
		at   time.Time // zero: now
		want string    // part of the reason; empty: suitable
	}{
		{name: "plain leaf"},
		{name: "P-384 leaf", pub: &p384.PublicKey},
		{name: "basic constraints of an end entity", tmpl: x509.Certificate{BasicConstraintsValid: true}},

		{name: "CA", tmpl: x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}, want: "CA certificate"},
		{name: "CA without key usage", tmpl: x509.Certificate{IsCA: true, BasicConstraintsValid: true}, want: "CA certificate"},
		{name: "keyCertSign without basic constraints", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}, want: "keyCertSign"},

		{name: "expired", tmpl: x509.Certificate{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-24 * time.Hour)}, want: "expired"},
		{name: "not yet valid", tmpl: x509.Certificate{NotBefore: now.Add(24 * time.Hour), NotAfter: now.Add(48 * time.Hour)}, want: "not valid before"},
		{name: "checked after its end", at: now.AddDate(31, 0, 0), want: "expired"},
		{name: "checked before its start", at: now.Add(-2 * time.Hour), want: "not valid before"},

		{name: "digitalSignature", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}},
		{name: "contentCommitment", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageContentCommitment}},
		{name: "both, with keyEncipherment", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment}},
		{name: "keyEncipherment only", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment}, want: "key usage"},
		{name: "keyAgreement and dataEncipherment", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageKeyAgreement | x509.KeyUsageDataEncipherment}, want: "key usage"},
		{name: "cRLSign only", tmpl: x509.Certificate{KeyUsage: x509.KeyUsageCRLSign}, want: "key usage"},

		{name: "emailProtection", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}}},
		{name: "clientAuth", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}},
		{name: "anyExtendedKeyUsage", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}},
		{name: "id-kp-documentSigning", tmpl: x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{docSigning}}},
		{name: "Microsoft document signing", tmpl: x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{msDocSigning}}},
		{name: "Adobe authentic documents", tmpl: x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{adobe}}},
		{name: "serverAuth with documentSigning", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, UnknownExtKeyUsage: []asn1.ObjectIdentifier{docSigning}}},
		{name: "serverAuth with emailProtection", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageEmailProtection}}},
		{name: "serverAuth only", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, want: "extended key usage"},
		{name: "codeSigning only", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, want: "extended key usage"},
		{name: "timeStamping only", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}, want: "extended key usage"},
		{name: "OCSPSigning only", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}, want: "extended key usage"},
		{name: "an unknown purpose only", tmpl: x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{unknownEKU}}, want: "extended key usage"},
		{name: "serverAuth and an unknown purpose", tmpl: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, UnknownExtKeyUsage: []asn1.ObjectIdentifier{unknownEKU}}, want: "extended key usage"},

		{name: "RSA 1024", pub: rsaKey(1024), want: "public key"},
		{name: "Ed25519", pub: edPub, want: "public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := issue(t, &tc.tmpl, tc.pub)
			at := tc.at
			if at.IsZero() {
				at = now
			}
			err := identity.Suitable(cert, at, nil)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("accepted, want a refusal naming %q", tc.want)
			case tc.want != "":
				if !errors.Is(err, identity.ErrUnsuitable) {
					t.Errorf("error %q does not wrap ErrUnsuitable", err)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error %q does not name %q", err, tc.want)
				}
			}
		})
	}

	if err := identity.Suitable(nil, now, nil); !errors.Is(err, identity.ErrUnsuitable) {
		t.Errorf("a nil certificate: %v", err)
	}
}

// The key sizes are judged by the policy, at the time asked about: the
// test asks suite.Default what it holds of each size today and after the
// first date it turns a size down, and expects Suitable to agree.
func TestSuitableKeySizes(t *testing.T) {
	now := time.Now()
	times := map[string]time.Time{"today": now}
	// The first of the coming years in which the default policy refuses
	// a key size it accepts today, if it has such a cut-off.
	for _, bits := range []int{2048, 3072} {
		for y := 1; y <= 25 && rsaSuitable(bits, now); y++ {
			if at := now.AddDate(y, 0, 0); !rsaSuitable(bits, at) {
				times["after the cut-off for RSA "+big.NewInt(int64(bits)).String()] = at
				break
			}
		}
	}
	if len(times) == 1 {
		t.Log("the default policy has no cut-off for RSA 2048 or 3072 in the next 25 years")
	}

	if rsaSuitable(1024, now) {
		t.Error("the default policy accepts RSA 1024 today")
	}
	for _, bits := range []int{2048, 3072} {
		if !rsaSuitable(bits, now) {
			t.Errorf("the default policy refuses RSA %d today", bits)
		}
	}

	for _, bits := range []int{1024, 2048, 3072, 4096} {
		cert := issue(t, &x509.Certificate{KeyUsage: x509.KeyUsageContentCommitment}, rsaKey(bits))
		for when, at := range times {
			want := rsaSuitable(bits, at)
			err := identity.Suitable(cert, at, nil)
			t.Logf("RSA %d %s (%s): policy %v, Suitable: %v", bits, when, at.Format(time.DateOnly), want, err)
			if (err == nil) != want {
				t.Errorf("RSA %d %s: Suitable returned %v, and the default policy says suitable = %v", bits, when, err, want)
			}
			if err != nil && (!errors.Is(err, identity.ErrUnsuitable) || !strings.Contains(err.Error(), "public key") || !strings.Contains(err.Error(), "RSA")) {
				t.Errorf("RSA %d %s: error %q does not wrap ErrUnsuitable and name the key", bits, when, err)
			}
		}
	}

	// A real RSA key, for once.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := issue(t, &x509.Certificate{}, &key.PublicKey)
	if err := identity.Suitable(cert, now, nil); (err == nil) != rsaSuitable(2048, now) {
		t.Errorf("a generated RSA 2048 key today: %v", err)
	}
}

func TestSuitablePolicy(t *testing.T) {
	now := time.Now()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := issue(t, &x509.Certificate{}, edPub)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// A policy of the application's own is asked, with the key, the
	// digest the signer would use, and the time.
	var asked []suite.Algorithm
	var askedAt time.Time
	accept := func(a suite.Algorithm, at time.Time) error {
		asked, askedAt = append(asked, a), at
		return nil
	}
	if err := identity.Suitable(ed, now, accept); err != nil {
		t.Errorf("Ed25519 under a policy that accepts it: %v", err)
	}
	if err := identity.Suitable(issue(t, &x509.Certificate{}, &p384.PublicKey), now, accept); err != nil {
		t.Errorf("P-384: %v", err)
	}
	want := []suite.Algorithm{
		{Digest: crypto.SHA256, Key: x509.Ed25519, Bits: 256},
		{Digest: crypto.SHA384, Key: x509.ECDSA, Bits: 384},
	}
	if !reflect.DeepEqual(asked, want) || !askedAt.Equal(now) {
		t.Errorf("the policy was asked about %+v at %v, want %+v at %v", asked, askedAt, want, now)
	}

	// RSA is refused only when both schemes are.
	reason := errors.New("not today")
	pssOnly := func(a suite.Algorithm, _ time.Time) error {
		if a.Key == x509.RSA && !a.PSS {
			return reason
		}
		return nil
	}
	rsaCert := issue(t, &x509.Certificate{}, rsaKey(3072))
	if err := identity.Suitable(rsaCert, now, pssOnly); err != nil {
		t.Errorf("RSA under a policy that accepts RSASSA-PSS only: %v", err)
	}
	refuse := func(suite.Algorithm, time.Time) error { return reason }
	for name, cert := range map[string]*x509.Certificate{"RSA": rsaCert, "P-256": issue(t, &x509.Certificate{}, nil)} {
		err := identity.Suitable(cert, now, refuse)
		if !errors.Is(err, identity.ErrUnsuitable) || !errors.Is(err, reason) {
			t.Errorf("%s under a policy that refuses: %v", name, err)
		}
	}
}
