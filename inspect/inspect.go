// Package inspect reads a PDF file and reports what an application that takes
// uploads for signing needs to know before it accepts one and to place things
// on its pages: the pages as a viewer shows them, whether the form is an XFA
// form, its fields, and the signatures the file already has.
//
// The file is read through internal/xref, so every cross-reference form,
// hybrid files included, is seen whole. The page count in /Count is not
// trusted: the page tree is walked.
package inspect

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/ChristopherDavenport/pdfun/internal/pdfsig"
	"github.com/ChristopherDavenport/pdfun/internal/sigfield"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
)

// ErrEncrypted is returned for an encrypted file, which this library does not open.
var ErrEncrypted = xref.ErrEncrypted

// errNotPDF is returned for a file that does not start with a PDF header.
var errNotPDF = errors.New("not a PDF file: no %PDF-x.y header at its start")

// Options bound what Read does. The zero value is usable.
type Options struct {
	// MaxPages is the most pages Read reports before it fails with
	// ErrTooManyPages; zero or less means 10000.
	MaxPages int
}

// Document is what Read found.
type Document struct {
	// Version is the PDF version: the catalog's /Version when it is later
	// than the header's, else the header's (ISO 32000-2, 7.2.2).
	Version string
	// Pages are the pages, in order.
	Pages []Page
	// XFA reports an XFA form. Viewers other than Adobe's do not show one,
	// and this library does not fill or stamp it.
	XFA bool
	// Fields is the number of terminal form fields: named fields with no
	// named kids. A widget-only kid has no name.
	Fields int
	// Signatures are the signed signature fields, in the order of the bytes
	// they cover.
	Signatures []Signature
	// EmptySignatureFields are the fully qualified names of the signature
	// fields without a value, in field-tree order: the names that
	// sign.Options.Field can take.
	EmptySignatureFields []string
	// Certified is the DocMDP permission, 1 to 3, of the certification
	// signature; 0 without one.
	Certified int
}

// Signature is a signed signature field.
type Signature struct {
	Field        string // fully qualified field name
	DocTimestamp bool   // a document timestamp rather than a signature
}

var (
	headerRE  = regexp.MustCompile(`^%PDF-[0-9]\.[0-9]`)
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
)

// Read inspects the PDF file src of the given size.
func Read(src io.ReaderAt, size int64, opts Options) (*Document, error) {
	header, err := headerVersion(src, size)
	if err != nil {
		return nil, err
	}
	r, _, err := xref.Open(src, size)
	if err != nil {
		return nil, fmt.Errorf("read PDF: %w", err)
	}
	root := r.Trailer().Key("Root")
	if root.Kind() != pdf.Dict {
		return nil, errors.New("read PDF: the document has no catalog")
	}
	doc := &Document{
		Version: laterVersion(header, root.Key("Version").Name()),
		XFA:     !root.Key("AcroForm").Key("XFA").IsNull(),
	}

	limit := opts.MaxPages
	if limit <= 0 {
		limit = defaultMaxPages
	}
	w := &pageWalk{limit: limit, seen: map[pdf.Ptr]bool{}}
	if err := w.walk(root.Key("Pages"), root.GetPtr(), 0); err != nil {
		return nil, fmt.Errorf("page tree: %w", err)
	}
	if len(w.pages) == 0 {
		return nil, errors.New("the document has no pages")
	}
	doc.Pages = w.pages

	if err := readFields(doc, root.Key("AcroForm").Key("Fields")); err != nil {
		return nil, fmt.Errorf("form fields: %w", err)
	}
	sigs, err := pdfsig.Signatures(r, size)
	if err != nil {
		return nil, fmt.Errorf("signatures: %w", err)
	}
	for _, s := range sigs {
		doc.Signatures = append(doc.Signatures, Signature{Field: s.Field, DocTimestamp: s.DocTimestamp})
	}

	doc.Certified = sigfield.DocMDP(root)
	if doc.Certified > 3 || doc.Certified < 0 {
		return nil, fmt.Errorf("/Perms /DocMDP: /P %d is not 1 to 3", doc.Certified)
	}
	return doc, nil
}

// headerVersion returns the version in the header: "%PDF-x.y" at the start
// of the file, which is where a reader of it must find it.
func headerVersion(src io.ReaderAt, size int64) (string, error) {
	buf := make([]byte, 8)
	if size < int64(len(buf)) {
		return "", errNotPDF
	}
	n, err := src.ReadAt(buf, 0)
	if n < len(buf) {
		if err == nil || errors.Is(err, io.EOF) {
			return "", errNotPDF
		}
		return "", fmt.Errorf("read header: %w", err)
	}
	if !headerRE.Match(buf) {
		return "", errNotPDF
	}
	return string(buf[5:8]), nil
}

// laterVersion returns the later of the header's version and the catalog's
// /Version, which counts only when it is a version number (ISO 32000-2,
// 7.2.2).
func laterVersion(header, catalog string) string {
	hMaj, hMin, _ := versionNumbers(header)
	cMaj, cMin, ok := versionNumbers(catalog)
	if ok && (cMaj > hMaj || cMaj == hMaj && cMin > hMin) {
		return catalog
	}
	return header
}

// versionNumbers splits a version such as "1.7" into its numbers.
func versionNumbers(v string) (major, minor int, ok bool) {
	if !versionRE.MatchString(v) {
		return 0, 0, false
	}
	a, b, _ := strings.Cut(v, ".")
	maj, err1 := strconv.Atoi(a)
	mnr, err2 := strconv.Atoi(b)
	return maj, mnr, err1 == nil && err2 == nil
}
