// Package audit lays out the record of a signing, a certificate of
// completion, as pages of a PDF file: what was signed, who signed it or
// declined to, and what happened when. Append adds the record to a document
// that is not signed yet, Create makes a file of the record alone, and
// Layout gives the pages and marks for package stamp.
//
// The record holds what the caller says, and nothing of it is checked: the
// signatures that vouch for it are those made on the finished file.
//
// # Scripts and fonts
//
// A record is set in Options.Font, Options.Bold for titles and names, and, a
// character those cannot show, the first of Options.Fallback that can. An
// application supplies a font for each script its signers, documents and
// labels use: fonts with TrueType or CFF outlines, .ttf or .otf, such as the
// Noto families (Noto Naskh Arabic, Noto Sans Hebrew, Noto Sans CJK and so
// on), or one font of a collection (.ttc), which font.ParseIndex reads, but not
// variable fonts with CFF2 outlines. Without
// Options.Font the text is in Helvetica, which has the characters of
// Windows-1252 only and, not being embedded, no bold: give Bold, or Font and
// Bold, for one.
//
// Right-to-left text and scripts whose letters join or move are ordered and
// shaped as their fonts say. A character that no font has is an error that
// names where it is and the character ("signer 2, name: no font of the text
// can show '中' (U+4E2D)"); a script whose letters a font has, but not the
// layout tables to set it, is stamp.ErrScript. Nothing is replaced, and
// nothing that is seen is left out, so an application that lays out a signer's name and words with Layout
// when the signer is invited finds out then, not at the signing. So are more
// than 64 characters that make one, such as a letter under thousands of
// marks, in text that is not set one glyph a character.
//
// # Direction
//
// Each line runs as its first strong character does, and a line with none,
// such as a number, a date or a telephone number, left to right, in both
// layouts. The application's own sentences, Event.What, Event.Details and
// Signer.Status, run as the layout does when they hold a letter that does:
// "محمد delegated to Ada" is an English sentence, whoever it starts with. In a
// left-to-right layout text stays on the left whatever its direction, and in a
// right-to-left one, Options.RightToLeft, on the right. A signer's role and
// contact share a line, which runs as the layout does; where they might
// disturb each other, each is isolated from the other, or has its own lines.
//
// By the bidirectional algorithm (UAX #9) alone, the number in "viewed by محمد
// 3 times" would be shown before the name, and a date after Arabic letters
// from the right, as another date. So the words of a line that run against it
// are isolated: they are ordered among themselves, and lie in the line where
// they are written. In a left-to-right line each number stays after the name
// it follows, and names with commas between them keep their order. In a
// right-to-left one a date with its time, a telephone number, an address or a
// file name is shown as it is written, while the ends of a range, "2026-05-04 -
// 2026-05-06", and dates and numbers with commas between them follow each
// other as the line is read. The text of Layout's marks holds the characters
// U+2066 to U+2069 that do this; what is copied from the file does not.
//
// # Text from strangers
//
// Names, user agents and reasons for declining come from strangers. Every
// string is split into lines at CR LF, LF and CR. Other control characters,
// the line and paragraph separators U+2028 and U+2029 and bytes that are not
// UTF-8 become a space. Zero-width characters (U+200B, U+2060, U+FEFF), the
// soft hyphen (U+00AD) and the characters that direct bidirectional text
// (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) are dropped,
// since they can make text read differently than it is recorded. Spaces at
// the ends of a line are dropped, and so are blank lines at the ends of a
// string.
//
// The zero-width non-joiner and joiner (U+200C, U+200D) are spelling in
// Persian, Urdu, Sinhala, the scripts of India and others: they say which
// letters join. One is kept after a virama, also at the end of a word, as old
// spellings of Malayalam and half forms need, and between two characters of
// the same such script, marks counting as characters; of several the first.
// Everywhere else they are dropped like the rest.
//
// Every other format character (Unicode's category Cf) is an error that names
// where it is, whether or not a font has it, since most are not seen for what
// they are. Errors count from 1.
//
// # Limits
//
// Lines are broken between words, and within a word that is wider than its
// column between its characters, never within one; text of a script written
// without spaces, such as Thai, is broken where the line ends. Where a line
// is broken, spaces between its words become single ones.
//
// Each line broken off keeps its paragraph's direction but is otherwise
// ordered and shaped as a paragraph of its own, where the bidirectional
// algorithm (UAX #9, section 3.4) would order it as part of the whole. So
// punctuation or a number left at a line's end or start may lie on the other
// side of its neighbour: of a reference written "AB-12 / 34" in a Hebrew
// value broken after the slash, the slash is shown to the left of AB-12.
//
// Every value is set in full, however long, over as many pages as it takes.
// Only the footer and the title above the later pages are each one line,
// shortened with an ellipsis. The page label is never shortened: the footer
// has what the widest of them leaves, and one wider than half the page's text
// is refused. The time and memory it takes grow in proportion to the length
// of the text; a caller bounds what strangers send, since a million
// characters are hundreds of pages.
//
// An image is scaled to its place; a JPEG file, read with package jpg, is
// embedded as it is. One so narrow or so flat that a side of it would be under
// a point is refused.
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

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/inspect"
	"github.com/ChristopherDavenport/pdfun/internal/incr"
	"github.com/ChristopherDavenport/pdfun/stamp"
	"github.com/ChristopherDavenport/pdfun/verify"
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
	Status              string      // a sentence, such as "Signed 2026-12-24 10:12 UTC"
	Image               image.Image // the signature as drawn
	Details             []Fact
}

// Event is one thing that happened. Events are listed in the order given.
type Event struct {
	Time    time.Time // left out when zero
	What    string    // a sentence, such as "Ada Lovelace opened the document"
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
	// RightToLeft mirrors the pages, for a record in a language written right
	// to left, such as Arabic, Hebrew, Persian or Urdu: what is on the left is
	// on the right, the table's columns run from the right and text keeps to
	// the right. Which way a line runs its own characters say; see Direction
	// in the package comment. The words are still the caller's: see Labels and
	// TimeFormat.
	RightToLeft bool
	// Created is the creation date of the document Create makes; left out
	// when zero.
	Created time.Time
	// Language is the language of the document Create makes, such as "en";
	// left out when empty.
	Language string
}

// Labels are the record's own words, for other languages. An empty one is
// the English default, and Page's numbers are written as the function writes
// them.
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
	catalog := []byte("<</Type /Catalog /Pages 2 0 R /ViewerPreferences <</DisplayDocTitle true")
	if opts.RightToLeft {
		catalog = append(catalog, " /Direction /R2L"...)
	}
	catalog = append(catalog, ">>"...)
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
//
// The two are not isolated from each other as text on a page is (see
// Options.RightToLeft): this is data a reader shows in its window's title or
// its file list, with its own ordering and fonts, where an invisible control
// may well show as a box, and would be found by those who search or compare
// titles. The worst without one is that the dash and subtitle of a
// right-to-left title stand on the other side.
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
