package sign

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"
	"slices"

	"github.com/ChristopherDavenport/pdfun/internal/sigfield"
	"github.com/digitorus/pdf"
)

// Flags of a seed value dictionary (ISO 32000-2, Table 237), each making
// the entry it is for a requirement rather than a preference, and of a
// certificate seed value dictionary (Table 238).
const (
	svFilter = 1 << iota
	svSubFilter
	svV
	svReasons
	svLegalAttestation
	svAddRevInfo
	svDigestMethod
	svAppearanceFilter
)

const (
	certSubject   = 1 << 0
	certIssuer    = 1 << 1
	certOID       = 1 << 2
	certSubjectDN = 1 << 3
	certKeyUsage  = 1 << 5
)

// digestName is a digest algorithm by the name seed values give it.
type digestName struct {
	name string
	hash crypto.Hash
}

// digestNames are the digest algorithms this package signs with, in the
// order it prefers them.
var digestNames = []digestName{{"SHA256", crypto.SHA256}, {"SHA384", crypto.SHA384}, {"SHA512", crypto.SHA512}}

// unmet returns ErrSeedValue with what was not met.
func unmet(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSeedValue, fmt.Sprintf(format, args...))
}

// seed holds the signature to the seed value dictionary sv of the field it
// is made in: it refuses what a required entry rules out, and sets the
// digest and the certification permission asked for in s when the options
// leave them open. It reports whether a signature timestamp is required.
//
// Entries that are preferences are not followed, and requirements that
// cannot be judged here are refused: a legal attestation, an appearance
// filter, and revocation information in the signature, which PAdES keeps
// in the DSS instead.
func (o *Options) seed(sv pdf.Value, s *sigfield.Spec) (timestamp bool, err error) {
	if sv.IsNull() {
		return false, nil
	}
	if sv.Kind() != pdf.Dict {
		return false, unmet("/SV is not a dictionary")
	}
	ff := sv.Key("Ff").Int64()
	required := func(flag int64, key string) bool { return ff&flag != 0 && !sv.Key(key).IsNull() }

	switch {
	case required(svFilter, "Filter") && sv.Key("Filter").Name() != "Adobe.PPKLite":
		return false, unmet("the handler %s is required", sv.Key("Filter").Name())
	case required(svSubFilter, "SubFilter") && !slices.Contains(names(sv.Key("SubFilter")), "ETSI.CAdES.detached"):
		return false, unmet("the signature format must be one of %v, not ETSI.CAdES.detached", names(sv.Key("SubFilter")))
	case required(svV, "V") && sv.Key("V").Int64() > 3:
		return false, unmet("seed values of version %d are not known", sv.Key("V").Int64())
	case required(svLegalAttestation, "LegalAttestation"):
		return false, unmet("a legal attestation is required")
	case required(svAppearanceFilter, "AppearanceFilter"):
		return false, unmet("the appearance %q is required", sv.Key("AppearanceFilter").Text())
	case required(svAddRevInfo, "AddRevInfo") && sv.Key("AddRevInfo").Bool():
		return false, unmet("revocation information in the signature is required")
	}

	if required(svReasons, "Reasons") {
		reasons := texts(sv.Key("Reasons"))
		// A single period means that no reason is to be given.
		if none := len(reasons) == 0 || len(reasons) == 1 && reasons[0] == "."; none && o.Reason != "" {
			return false, unmet("no reason may be given")
		} else if !none && !slices.Contains(reasons, o.Reason) {
			return false, unmet("the reason must be one of %q", reasons)
		}
	}

	if required(svDigestMethod, "DigestMethod") {
		allowed := names(sv.Key("DigestMethod"))
		ok := func(h crypto.Hash) bool {
			return slices.ContainsFunc(digestNames, func(d digestName) bool { return d.hash == h && slices.Contains(allowed, d.name) })
		}
		switch i := slices.IndexFunc(digestNames, func(d digestName) bool { return ok(d.hash) }); {
		case ok(s.Hash):
		case o.Digest != 0:
			return false, unmet("the digest must be one of %v", allowed)
		case i < 0:
			return false, unmet("the digest must be one of %v, none of which is supported", allowed)
		default:
			s.Hash = digestNames[i].hash
		}
	}

	// /MDP says which kind of signature the field takes: 0 an approval
	// signature, 1 to 3 a certification with that permission.
	if mdp := sv.Key("MDP"); mdp.Kind() == pdf.Dict && mdp.Key("P").Kind() == pdf.Integer {
		switch p := mdp.Key("P").Int64(); {
		case p < 0 || p > 3:
			return false, unmet("/MDP /P is %d", p)
		case o.Certify != 0 && int64(o.Certify) != p:
			return false, unmet("the field takes a signature of permission %d, not a certification of permission %d", p, o.Certify)
		default:
			s.DocMDP = int(p)
		}
	}

	if c := sv.Key("Cert"); !c.IsNull() {
		if err := o.seedCert(c); err != nil {
			return false, err
		}
	}
	ts := sv.Key("TimeStamp")
	return ts.Kind() == pdf.Dict && ts.Key("Ff").Int64()&1 != 0, nil
}

// seedCert holds the signer's certificate to a certificate seed value
// dictionary.
func (o *Options) seedCert(c pdf.Value) error {
	if c.Kind() != pdf.Dict {
		return unmet("/SV /Cert is not a dictionary")
	}
	ff := c.Key("Ff").Int64()
	required := func(flag int64, key string) bool { return ff&flag != 0 && !c.Key(key).IsNull() }
	cert := o.Certificate

	if required(certSubject, "Subject") && !slices.ContainsFunc(raws(c.Key("Subject")), func(der []byte) bool { return bytes.Equal(der, cert.Raw) }) {
		return unmet("the certificate is not one of those the field names")
	}
	if required(certIssuer, "Issuer") {
		// The certificate must chain to one of the issuers, directly or by
		// way of the certificates given with it.
		chained := slices.ContainsFunc(raws(c.Key("Issuer")), func(der []byte) bool {
			issuer, err := x509.ParseCertificate(der)
			if err != nil {
				return false
			}
			return slices.ContainsFunc(append([]*x509.Certificate{cert}, o.Chain...), func(x *x509.Certificate) bool {
				return bytes.Equal(x.Raw, der) && x != cert || x.CheckSignatureFrom(issuer) == nil
			})
		})
		if !chained {
			return unmet("the certificate does not chain to an issuer the field names")
		}
	}
	if required(certOID, "OID") {
		var have []string
		for _, p := range cert.PolicyIdentifiers {
			have = append(have, p.String())
		}
		if !slices.ContainsFunc(texts(c.Key("OID")), func(oid string) bool { return slices.Contains(have, oid) }) {
			return unmet("the certificate has none of the policies %q", texts(c.Key("OID")))
		}
	}
	if required(certKeyUsage, "KeyUsage") {
		// Each string has a character for each key usage bit, in the
		// order of the standard: 1 for set, 0 for not set, X for either.
		matches := func(want string) bool {
			if len(want) > 9 {
				return false
			}
			for i, ch := range []byte(want) {
				if set := cert.KeyUsage&(1<<i) != 0; ch == '1' && !set || ch == '0' && set {
					return false
				}
			}
			return true
		}
		if !slices.ContainsFunc(texts(c.Key("KeyUsage")), matches) {
			return unmet("the certificate's key usage is not one the field takes")
		}
	}
	if required(certSubjectDN, "SubjectDN") {
		dns := c.Key("SubjectDN")
		matched := false
		for i := 0; i < dns.Len() && !matched; i++ {
			ok, err := hasAttributes(cert, dns.Index(i))
			if err != nil {
				return err
			}
			matched = ok
		}
		if !matched {
			return unmet("the certificate's subject has none of the names the field takes")
		}
	}
	return nil
}

// attributeOIDs are the attribute types of a distinguished name by the
// names seed values use (RFC 4514).
var attributeOIDs = map[string]string{
	"CN": "2.5.4.3", "SN": "2.5.4.4", "SERIALNUMBER": "2.5.4.5", "C": "2.5.4.6", "L": "2.5.4.7", "ST": "2.5.4.8",
	"STREET": "2.5.4.9", "O": "2.5.4.10", "OU": "2.5.4.11", "T": "2.5.4.12", "TITLE": "2.5.4.12", "GN": "2.5.4.42",
	"E": "1.2.840.113549.1.9.1", "EMAIL": "1.2.840.113549.1.9.1", "DC": "0.9.2342.19200300.100.1.25", "UID": "0.9.2342.19200300.100.1.1",
}

// hasAttributes reports whether the certificate's subject has every
// attribute of the dictionary dn, whose keys are attribute types by name
// or dotted number.
func hasAttributes(cert *x509.Certificate, dn pdf.Value) (bool, error) {
	if dn.Kind() != pdf.Dict {
		return false, nil
	}
	for _, k := range dn.Keys() {
		oid, ok := attributeOIDs[k]
		if !ok {
			if oid = k; len(k) == 0 || k[0] < '0' || k[0] > '9' {
				return false, unmet("the subject attribute %q that the field requires is not known", k)
			}
		}
		want := dn.Key(k).Text()
		found := false
		for _, a := range cert.Subject.Names {
			if v, isString := a.Value.(string); isString && a.Type.String() == oid && v == want {
				found = true
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

// maxSeedEntries bounds the entries read of an array in seed values.
const maxSeedEntries = 256

// names returns the names of an array.
func names(v pdf.Value) []string {
	var out []string
	for i := 0; i < v.Len() && i < maxSeedEntries; i++ {
		out = append(out, v.Index(i).Name())
	}
	return out
}

// texts returns the text strings of an array.
func texts(v pdf.Value) []string {
	var out []string
	for i := 0; i < v.Len() && i < maxSeedEntries; i++ {
		out = append(out, v.Index(i).Text())
	}
	return out
}

// raws returns the byte strings of an array.
func raws(v pdf.Value) [][]byte {
	var out [][]byte
	for i := 0; i < v.Len() && i < maxSeedEntries; i++ {
		out = append(out, []byte(v.Index(i).RawString()))
	}
	return out
}
