// Package dss reads and writes the Document Security Store of a PDF file
// (ISO 32000-2, 12.8.4.3; ETSI EN 319 142-1, 5.4): the certificates, OCSP
// responses and CRLs a verifier needs to validate the file's signatures
// after the CAs' online services are gone. A DSS added after a signature
// takes it from PAdES B-T to B-LT; a document timestamp after the DSS takes
// it to B-LTA.
//
// The store is written as an incremental update, so earlier revisions and
// their signatures are untouched. Entries are deduplicated by content, and
// no /VRI is written: it is optional in PAdES, and verifiers find the
// material without it.
package dss

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/ChristopherDavenport/pdfun/internal/incr"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
	"golang.org/x/crypto/ocsp"
)

// Material is validation material, each item DER-encoded.
type Material struct {
	Certs [][]byte // X.509 certificates
	OCSPs [][]byte // OCSPResponse (RFC 6960), as returned by the responder
	CRLs  [][]byte // CertificateList (RFC 5280)
}

// Len returns the number of items in m.
func (m Material) Len() int { return len(m.Certs) + len(m.OCSPs) + len(m.CRLs) }

// kinds pairs each DSS key with the items of m it holds.
func (m *Material) kinds() []kind {
	return []kind{{"Certs", &m.Certs}, {"OCSPs", &m.OCSPs}, {"CRLs", &m.CRLs}}
}

type kind struct {
	key   string
	items *[][]byte
}

// Check parses every item of m, so malformed input is refused before it is
// written into a document.
func (m Material) Check() error {
	for i, c := range m.Certs {
		if _, err := x509.ParseCertificate(c); err != nil {
			return fmt.Errorf("certificate %d: %w", i, err)
		}
	}
	for i, o := range m.OCSPs {
		// The issuer is not known here; the response's own signature is
		// checked when it is used.
		if _, err := ocsp.ParseResponse(o, nil); err != nil {
			return fmt.Errorf("OCSP response %d: %w", i, err)
		}
	}
	for i, c := range m.CRLs {
		if _, err := x509.ParseRevocationList(c); err != nil {
			return fmt.Errorf("CRL %d: %w", i, err)
		}
	}
	return nil
}

// Read returns the material in the DSS of the PDF file src, or empty
// material when it has none.
func Read(src io.ReaderAt, size int64) (Material, error) {
	r, _, err := xref.Open(src, size)
	if err != nil {
		return Material{}, fmt.Errorf("read PDF: %w", err)
	}
	s, err := readStore(r.Trailer().Key("Root"))
	if err != nil {
		return Material{}, err
	}
	return s.material, nil
}

// store is a DSS as found in a file.
type store struct {
	dict     pdf.Value // the /DSS dictionary, null when absent
	ptr      pdf.Ptr   // its object, zero when it is direct in the catalog
	refs     map[string][]pdf.Ptr
	digests  map[string]map[[sha256.Size]byte]bool
	material Material
}

func readStore(root pdf.Value) (*store, error) {
	if root.Kind() != pdf.Dict {
		return nil, errors.New("document catalog is not a dictionary")
	}
	s := &store{
		dict:    root.Key("DSS"),
		refs:    map[string][]pdf.Ptr{},
		digests: map[string]map[[sha256.Size]byte]bool{},
	}
	for _, k := range s.material.kinds() {
		s.digests[k.key] = map[[sha256.Size]byte]bool{}
	}
	if s.dict.IsNull() {
		return s, nil
	}
	if s.dict.Kind() != pdf.Dict {
		return nil, fmt.Errorf("/DSS is %v, not a dictionary", s.dict.Kind())
	}
	if p := s.dict.GetPtr(); p != root.GetPtr() {
		s.ptr = p
	}
	for _, k := range s.material.kinds() {
		arr := s.dict.Key(k.key)
		if arr.IsNull() {
			continue
		}
		if arr.Kind() != pdf.Array {
			return nil, fmt.Errorf("/DSS /%s is %v, not an array", k.key, arr.Kind())
		}
		for i := range arr.Len() {
			v := arr.Index(i)
			if v.Kind() != pdf.Stream {
				return nil, fmt.Errorf("/DSS /%s [%d] is %v, not a stream", k.key, i, v.Kind())
			}
			data, err := streamData(v)
			if err != nil {
				return nil, fmt.Errorf("/DSS /%s [%d]: %w", k.key, i, err)
			}
			s.refs[k.key] = append(s.refs[k.key], v.GetPtr())
			s.digests[k.key][sha256.Sum256(data)] = true
			*k.items = append(*k.items, data)
		}
	}
	return s, nil
}

func streamData(v pdf.Value) ([]byte, error) {
	rc := v.Reader()
	defer rc.Close()
	return io.ReadAll(rc)
}

// Update writes to w an incremental update that adds m to the DSS of the
// PDF file src; appended to src, it makes the updated file. Items the DSS
// already holds are skipped, and when nothing is left Update writes nothing
// and returns 0. It returns the number of items added.
func Update(w io.Writer, src io.ReaderAt, size int64, m Material) (int, error) {
	if err := m.Check(); err != nil {
		return 0, err
	}
	u, err := incr.Open(src, size)
	if err != nil {
		return 0, err
	}
	root := u.Reader().Trailer().Key("Root")
	s, err := readStore(root)
	if err != nil {
		return 0, err
	}

	added := 0
	for _, k := range m.kinds() {
		for _, data := range *k.items {
			d := sha256.Sum256(data)
			if s.digests[k.key][d] {
				continue
			}
			s.digests[k.key][d] = true
			s.refs[k.key] = append(s.refs[k.key], u.Add(incr.StreamBody(nil, data)))
			added++
		}
	}
	if added == 0 {
		return 0, nil
	}

	// The DSS dictionary: its other entries (/VRI, /TS, ...) kept as they are.
	body := []byte("<<")
	if s.dict.IsNull() {
		body = append(body, "/Type /DSS\n"...)
	} else {
		self := s.ptr
		if self == (pdf.Ptr{}) {
			self = root.GetPtr()
		}
		if body, err = incr.AppendDictEntries(body, s.dict, self, "Certs", "OCSPs", "CRLs"); err != nil {
			return 0, fmt.Errorf("copy /DSS: %w", err)
		}
	}
	for _, k := range m.kinds() {
		if refs := s.refs[k.key]; len(refs) > 0 {
			body = incr.AppendName(body, k.key)
			body = append(body, " ["...)
			for i, p := range refs {
				if i > 0 {
					body = append(body, ' ')
				}
				body = incr.AppendRef(body, p)
			}
			body = append(body, "]\n"...)
		}
	}
	body = append(body, ">>"...)

	skip, entries, err := u.DeclarePAdES(root)
	if err != nil {
		return 0, fmt.Errorf("declare the PAdES extension: %w", err)
	}
	if s.ptr != (pdf.Ptr{}) {
		// An indirect DSS is replaced in place; the catalog changes only to
		// declare the extension.
		if err := u.Set(s.ptr, body); err != nil {
			return 0, err
		}
	} else {
		skip = append(skip, "DSS")
		entries = incr.AppendRef(append(entries, "/DSS "...), u.Add(body))
	}
	if len(entries) > 0 {
		catalog, err := incr.AppendDictEntries([]byte("<<"), root, u.Root(), skip...)
		if err != nil {
			return 0, fmt.Errorf("copy catalog: %w", err)
		}
		catalog = append(append(catalog, entries...), "\n>>"...)
		if err := u.Set(u.Root(), catalog); err != nil {
			return 0, err
		}
	}
	if _, err := u.WriteTo(w); err != nil {
		return 0, err
	}
	return added, nil
}
