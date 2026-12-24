// Package audit lays out the record of a signing, a certificate of
// completion, as pages of a PDF file: what was signed, who signed it or
// declined to, and what happened when. Append adds the record to a document
// that is not signed yet, Create makes a file of the record alone, and
// Layout gives the pages and marks for package stamp.
//
// The record holds what the caller says, and nothing of it is checked: the
// signatures that vouch for it are those made on the finished file.
//
// # Text from strangers
//
// Names, user agents and reasons for declining come from strangers. Every
// string is split into lines at CR LF, LF and CR. Other control characters,
// the line and paragraph separators U+2028 and U+2029 and bytes that are not
// UTF-8 become a space. Zero-width characters (U+200B to U+200D, U+2060,
// U+FEFF), the soft hyphen (U+00AD) and the characters that direct
// bidirectional text (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to
// U+2069) are dropped, since they can make text read differently than it is
// recorded. Spaces at the ends of a line are dropped, and so are blank lines
// at the ends of a string.
//
// Every other format character (Unicode's category Cf), a character that no
// font has and a script that needs shaping or runs right to left are each an
// error that names where it is ("signer 2, name: ..."); they are never
// replaced or left out. Errors count from 1. A format character is refused
// whether or not a font has it, since it is not seen for what it is.
//
// # Limits
//
// Text is set as package stamp sets it: one glyph for each character,
// without kerning. Lines are broken between words, and within a word that is
// wider than its column; where a line is broken, spaces between its words
// become single ones. Without Options.Font the text is in Helvetica, which
// has the characters of Windows-1252 only and, not being embedded, no bold:
// give Bold, or Font and Bold, for one.
//
// Every value is set in full, however long, over as many pages as it takes.
// Only the footer and the title above the later pages are each one line,
// shortened with an ellipsis. The page label is never shortened: the footer
// has what the widest of them leaves, and one wider than half the page's text
// is refused. The time and memory it takes grow in proportion to the length
// of the text; a caller bounds what strangers send, since a million
// characters are hundreds of pages.
//
// An image is scaled to its place; one so narrow or so flat that a side of it
// would be under a point is refused.
//
// Tagged PDF structure and PDF/A conformance are not made.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"strings"
	"time"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/inspect"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/stamp"
	"github.com/christopherdavenport/pdfun/verify"
)

// Record is what the pages record. A section without entries is left out,
// with its heading; a record with nothing at all is refused.
type Record struct {
	Title    string      // "Signing record" when empty
	Subtitle string      // such as the document's title
	Logo     image.Image // top right of the first page
	Facts    []Fact      // about the document and the transaction, in order
	Signers  []Signer
	Events   []Event
	Notes    []string // closing paragraphs, such as how to check the record
}

// Fact is a labelled value.
type Fact struct{ Label, Value string }

// Outcome is what became of a signer's part.
type Outcome int

const (
	// Pending is a signer who has neither signed nor declined.
	Pending Outcome = iota
	// Completed is a signer who has done what was asked.
	Completed
	// Declined is a signer who refused.
	Declined
)

// Signer is one person who was asked to sign.
type Signer struct {
	Name, Contact, Role string
	Outcome             Outcome
	Status              string      // such as "Signed 2026-12-24 10:12 UTC"
	Image               image.Image // the signature as drawn
	Details             []Fact
}

// Event is one thing that happened. Events are listed in the order given.
type Event struct {
	Time    time.Time // left out when zero
	What    string
	Who     string
	Details []string
}

// Options say how the record looks. The zero value is usable.
type Options struct {
	// PageSize is the width and height of the pages in points; A4 when zero,
	// at least 300 by 400 and at most 14400 a side.
	PageSize [2]float64
	// Font is the font of the text, Helvetica when nil. Bold is the font of
	// the title, the headings, the names and the table's header, Font when
	// nil. Fallback are used for the characters those lack.
	Font, Bold *font.Font
	Fallback   []*font.Font
	Accent     color.Color    // of the rule and the headings; a dark blue when nil
	Location   *time.Location // of the events' times; UTC when nil
	TimeFormat string         // of the events' times; "2006-01-02 15:04:05 MST" when empty
	Labels     Labels
	Footer     string // on every page, left, such as an envelope id
	// Created is the creation date of the document Create makes; left out
	// when zero.
	Created time.Time
	// Language is the language of the document Create makes, such as "en";
	// left out when empty.
	Language string
}

// Labels are the record's own words, for other languages. An empty one is
// the English default.
type Labels struct {
	Title, Signers, Events, Time, Event, Who, Notes string
	Page                                            func(n, of int) string // "Page 1 of 3"
}

// maxSide is the largest page side, in points (ISO 32000-2, Annex C).
const maxSide = 14400

// The smallest page the layout fits, and the default, A4.
const (
	minWidth, minHeight = 300, 400
	a4Width, a4Height   = 595.28, 841.89
)

// Append adds the pages of the record after the last page of the PDF file in,
// and returns the new file, of which in is a prefix. A signed document takes
// no pages: the error is stamp.ErrSigned, so records are added before the
// first signature. A document whose page tree miscounts its pages takes none
// either (stamp.ErrPageCount), and one of more than the 10000 pages package
// inspect reads by default is refused (inspect.ErrTooManyPages).
func Append(in []byte, r Record, opts Options) ([]byte, error) {
	doc, err := inspect.Read(bytes.NewReader(in), int64(len(in)), inspect.Options{})
	if err != nil {
		return nil, fmt.Errorf("read the document: %w", err)
	}
	pages, marks, err := Layout(r, opts)
	if err != nil {
		return nil, err
	}
	for i := range marks {
		marks[i].Page += len(doc.Pages)
	}
	out, err := stamp.ApplyBytes(in, marks, stamp.Options{AddPages: pages})
	if err != nil {
		return nil, fmt.Errorf("add the record's pages: %w", err)
	}
	return out, nil
}

// idLength is the length of each string of the /ID of a created document.
const idLength = 16

// Create returns a PDF 1.7 file of the record alone. It is made in two
// revisions: a file of blank pages, then their content, as stamp draws it, in
// an incremental update. The same record and options give the same bytes; the
// document's /ID is a digest of them.
func Create(r Record, opts Options) ([]byte, error) {
	pages, marks, err := Layout(r, opts)
	if err != nil {
		return nil, err
	}
	base, idAt, err := blank(r, opts, pages)
	if err != nil {
		return nil, err
	}
	out, err := stamp.ApplyBytes(base, marks, stamp.Options{})
	if err != nil {
		return nil, fmt.Errorf("write the record: %w", err)
	}

	// The file was made with an /ID of zeros, which both its trailers hold:
	// its digest takes their place.
	zeros := []byte(trailerID(make([]byte, idLength)))
	last := bytes.LastIndex(out, zeros)
	if last < len(base) || !bytes.HasPrefix(out[idAt:], zeros) {
		return nil, errors.New("write the record: the document's /ID is not where it was put")
	}
	sum := sha256.Sum256(out)
	id := trailerID(sum[:idLength])
	copy(out[idAt:], id)
	copy(out[last:], id)
	return out, nil
}

// trailerID returns the /ID array of the two strings id, as incr writes it
// again in the trailer of an update.
func trailerID(id []byte) string {
	h := hex.EncodeToString(id)
	return "[<" + h + "><" + h + ">]"
}

// blank returns a file with blank pages of the given sizes, what the record
// says about itself, and where its /ID, all zeros, is.
func blank(r Record, opts Options, pages [][2]float64) (file []byte, idAt int, err error) {
	title := infoTitle(r, opts)
	language, err := clean(opts.Language)
	if err != nil {
		return nil, 0, fmt.Errorf("language: %w", err)
	}
	catalog := []byte("<</Type /Catalog /Pages 2 0 R /ViewerPreferences <</DisplayDocTitle true>>")
	if lang := strings.Join(language, " "); lang != "" {
		catalog = incr.AppendText(append(catalog, " /Lang "...), lang)
	}
	catalog = append(catalog, ">>"...)

	info := incr.AppendText([]byte("<</Title "), title)
	if !opts.Created.IsZero() {
		t := opts.Created.UTC()
		if t.Year() < 0 || t.Year() > 9999 {
			return nil, 0, fmt.Errorf("creation date: the year %d is not one of four digits", t.Year())
		}
		info = incr.AppendString(append(info, " /CreationDate "...), "D:"+t.Format("20060102150405")+"Z")
	}
	info = append(info, ">>"...)

	// The catalog, the page tree and the information are objects 1 to 3; the
	// pages follow.
	const first = 4
	tree := []byte("<</Type /Pages /Kids [")
	for i := range pages {
		tree = fmt.Appendf(tree, "%d 0 R ", first+i)
	}
	tree = fmt.Appendf(tree, "] /Count %d>>", len(pages))
	objs := [][]byte{catalog, tree, info}
	for _, p := range pages {
		objs = append(objs, fmt.Appendf(nil, "<</Type /Page /Parent 2 0 R /MediaBox [0 0 %g %g] /Resources <<>>>>", p[0], p[1]))
	}

	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	start := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f\r\n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n\r\n", off)
	}
	fmt.Fprintf(&b, "trailer\n<</Size %d /Root 1 0 R /Info 3 0 R /ID ", len(objs)+1)
	idAt = b.Len()
	b.WriteString(trailerID(make([]byte, idLength)))
	fmt.Fprintf(&b, ">>\nstartxref\n%d\n%%%%EOF\n", start)
	return b.Bytes(), idAt, nil
}

// infoTitle is the title of a created document: the record's title, and its
// subtitle after a dash. Layout has refused what cannot be shown of them.
func infoTitle(r Record, opts Options) string {
	oneLine := func(s string) string {
		lines, _ := clean(s)
		return strings.Join(lines, " ")
	}
	title := oneLine(r.Title)
	if title == "" {
		title = oneLine(opts.Labels.withDefaults().Title)
	}
	if sub := oneLine(r.Subtitle); sub != "" {
		title += " — " + sub
	}
	return title
}

// Evidence returns what a validation found of a signature, as details of a
// Signer: its certificate's subject, issuer and serial number, the time its
// timestamp gives, its PAdES level and the result, in English. Of a document
// timestamp it gives the timestamp authority, its certificate's issuer and
// serial number, the time and the result. What the signature does not have is
// left out.
//
// The time is what the timestamp claims; "Validation" tells whether it holds.
func Evidence(s verify.Signature) []Fact {
	var out []Fact
	add := func(label, value string) {
		if value != "" {
			out = append(out, Fact{Label: label, Value: value})
		}
	}
	if c := s.Signer; c != nil {
		subject, issuer := c.Subject.CommonName, c.Issuer.CommonName
		if subject == "" {
			subject = c.Subject.String()
		}
		if issuer == "" {
			issuer = c.Issuer.String()
		}
		holder := "Certificate"
		if s.DocTimestamp {
			holder = "Timestamp authority"
		}
		add(holder, subject)
		add("Issuer", issuer)
		if c.SerialNumber != nil {
			add("Serial number", fmt.Sprintf("%X", c.SerialNumber))
		}
	}
	if !s.Time.IsZero() {
		at := "Signature time"
		if s.DocTimestamp {
			at = "Time"
		}
		add(at, s.Time.UTC().Format(time.RFC3339))
	}
	if !s.DocTimestamp && s.Level != verify.NotPAdES {
		add("Level", "PAdES "+string(s.Level))
	}
	validation := string(s.Indication)
	if validation != "" && s.SubIndication != "" {
		validation += "/" + string(s.SubIndication)
	}
	add("Validation", validation)
	return out
}
