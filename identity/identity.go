// Package identity reads what a signer's X.509 certificate says about who
// the signer is, and decides whether the certificate is fit to sign
// documents with.
//
// An application uses it when a signer brings a certificate of their own,
// from a remote signing service or a file, before it lets them sign, and on
// the certificates found in signed documents: Read gives the subject's name
// and the qualified certificate statements (RFC 3739, ETSI EN 319 412),
// Identity.Matches compares the name with the one the signer was invited
// under, and Suitable checks validity, usage and key.
//
// Everything read here is the certificate's own claim. Whether the claim
// holds depends on who issued the certificate: build and validate the chain
// with packages ltv and verify, and decide whether the issuer is a qualified
// trust service provider from a trusted list (the EU LOTL), which this
// module does not read.
package identity

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

// Identity is what a certificate states about its subject. Every field is
// the certificate's claim: it is worth what the issuing CA is, which this
// package does not judge. Whether a CA is a qualified trust service
// provider is decided by a trusted list (EU LOTL), which is outside this
// package.
//
// The attributes are those of ETSI EN 319 412-2 (natural persons) and
// EN 319 412-3 (legal persons), as the subject gives them. GivenName and
// Surname hold every value of the attribute, joined with spaces; the other
// attributes hold the first value. An attribute the subject lacks is empty.
type Identity struct {
	// CommonName is the subject's commonName (2.5.4.3): for a natural
	// person a name in a form the subject or the CA chose, which may carry
	// more than the name (EN 319 412-2, 4.2.4); for a legal person a name
	// it is commonly known by (EN 319 412-3, 4.2.1).
	CommonName string
	// GivenName is the subject's givenName (2.5.4.42).
	GivenName string
	// Surname is the subject's surname (2.5.4.4).
	Surname string
	// Pseudonym is the subject's pseudonym (2.5.4.65), which a certificate
	// has in place of a given name and surname.
	Pseudonym string
	// Organization is the first organizationName (2.5.4.10): a legal
	// person's full registered name, or the organization a natural person
	// is associated with.
	Organization string
	// OrganizationalUnit is the first organizationalUnitName (2.5.4.11).
	OrganizationalUnit string
	// OrganizationIdentifier is the organizationIdentifier (2.5.4.97), for
	// example "VATDE-123456789" (EN 319 412-1, 5.1.4).
	OrganizationIdentifier string
	// SerialNumber is the subject's serialNumber attribute (2.5.4.5), not
	// the certificate's serial number: for example "PNODE-12345678" or
	// "IDCFR-..." (EN 319 412-1, 5.1.3).
	SerialNumber string
	// Country is the subject's countryName (2.5.4.6).
	Country string
	// Emails are the rfc822Name subject alternative names, then the
	// emailAddress attributes of the subject (1.2.840.113549.1.9.1),
	// lower-cased and without duplicates.
	Emails []string
	// Legal reports a legal person: the QC statement's semantics
	// identifier says so, or else the subject has an organizationIdentifier
	// and no givenName, surname or pseudonym. A semantics identifier for
	// natural persons makes it false whatever the subject holds; when the
	// certificate states identifiers of both kinds, the subject decides.
	Legal bool
	// Qualified holds the qualified certificate statements; it is zero for
	// a certificate without the extension.
	Qualified Statements
}

// Subject attribute types (X.520, RFC 5280 and RFC 2985).
var (
	oidCommonName             = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSurname                = asn1.ObjectIdentifier{2, 5, 4, 4}
	oidSerialNumber           = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidCountry                = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidOrganization           = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOrganizationalUnit     = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidGivenName              = asn1.ObjectIdentifier{2, 5, 4, 42}
	oidPseudonym              = asn1.ObjectIdentifier{2, 5, 4, 65}
	oidOrganizationIdentifier = asn1.ObjectIdentifier{2, 5, 4, 97}
	oidEmailAddress           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
)

// Read returns what cert states. It fails only when an extension it reads
// is present and malformed, or present twice.
//
// The certificate must come from x509.ParseCertificate or the like: the
// subject is read from cert.Subject.Names and the statements from
// cert.Extensions, which a certificate assembled by hand does not have.
func Read(cert *x509.Certificate) (*Identity, error) {
	if cert == nil {
		return nil, errors.New("identity: no certificate")
	}
	id := &Identity{}
	var subjectEmails []string
	for _, a := range cert.Subject.Names {
		v, ok := a.Value.(string)
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		switch {
		case a.Type.Equal(oidCommonName):
			first(&id.CommonName, v)
		case a.Type.Equal(oidGivenName):
			join(&id.GivenName, v)
		case a.Type.Equal(oidSurname):
			join(&id.Surname, v)
		case a.Type.Equal(oidPseudonym):
			first(&id.Pseudonym, v)
		case a.Type.Equal(oidOrganization):
			first(&id.Organization, v)
		case a.Type.Equal(oidOrganizationalUnit):
			first(&id.OrganizationalUnit, v)
		case a.Type.Equal(oidOrganizationIdentifier):
			first(&id.OrganizationIdentifier, v)
		case a.Type.Equal(oidSerialNumber):
			first(&id.SerialNumber, v)
		case a.Type.Equal(oidCountry):
			first(&id.Country, v)
		case a.Type.Equal(oidEmailAddress):
			subjectEmails = append(subjectEmails, v)
		}
	}
	seen := map[string]bool{}
	for _, list := range [][]string{cert.EmailAddresses, subjectEmails} {
		for _, e := range list {
			e = strings.ToLower(strings.TrimSpace(e))
			if e != "" && !seen[e] {
				seen[e] = true
				id.Emails = append(id.Emails, e)
			}
		}
	}

	var kinds semantics
	found := false
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidQCStatements) {
			continue
		}
		if found {
			return nil, errors.New("identity: qcStatements: the extension is present twice")
		}
		found = true
		st, k, err := parseStatements(ext.Value)
		if err != nil {
			return nil, fmt.Errorf("identity: qcStatements: %w", err)
		}
		id.Qualified, kinds = st, k
	}

	switch {
	case kinds.legal && !kinds.natural:
		id.Legal = true
	case kinds.natural && !kinds.legal:
		id.Legal = false
	default:
		id.Legal = id.OrganizationIdentifier != "" && id.GivenName == "" && id.Surname == "" && id.Pseudonym == ""
	}
	return id, nil
}

// first sets *dst to v unless it has a value already.
func first(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

// join adds v to *dst after a space.
func join(dst *string, v string) {
	if *dst != "" {
		*dst += " "
	}
	*dst += v
}
