// Package stamp draws on the pages of a PDF file, as an incremental
// update: images, text, check marks and boxes, such as the name, date and
// initials a signer puts on a document, and it adds pages, such as a
// certificate of who signed.
//
// What it draws becomes part of the pages' content while the document is
// unsigned. Once a document is signed its content may no longer change, so
// marks are then added as annotations instead (Options.Annotations): locked
// stamps, each with what it shows as its appearance, which a signature's
// DocMDP permission may allow and validators report as annotations rather
// than as changed pages.
//
// Flatten makes a filled-in form part of the pages' content in the same
// way, so that what was filled in is fixed before the document is signed.
//
// Places are given as the page is shown: in points of 1/72 inch from the
// lower-left corner of the visible page, after its crop box and rotation,
// x to the right and y up. Package inspect gives the pages' sizes, and
// converts from the top-left coordinates of a browser. Marks are drawn
// upright as the page is shown.
//
// Latin, Greek, Cyrillic and Chinese, Japanese and Korean text is set one
// glyph for each character, left to right, without kerning or ligatures.
// Right-to-left text and scripts whose letters join or move are ordered and
// shaped as their fonts say. Tagged PDF structure and PDF/A conformance are
// not kept up.
package stamp

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/draw"
	"github.com/christopherdavenport/pdfun/internal/geom"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/sigfield"
	"github.com/digitorus/pdf"
)

var (
	// ErrSigned is returned when page content or pages are to be added to
	// a document that holds a signature or a document timestamp. Marks
	// can still be added as annotations.
	ErrSigned = errors.New("the document is signed: its pages can no longer change")
	// ErrNotPermitted is returned when annotations are to be added to a
	// document whose certification signature does not permit them.
	ErrNotPermitted = errors.New("the document's certification signature does not permit annotations")
	// ErrScript is returned for text whose characters a font given has, but
	// for which no font given has the layout tables to set the script, as
	// Arabic and the scripts of India need them. Text is also refused for a
	// character no font shows, a control character, and more than 64
	// characters that make one, such as a letter under thousands of marks.
	ErrScript = draw.ErrScript
	// ErrEncrypted is returned for encrypted files.
	ErrEncrypted = incr.ErrEncrypted
	// ErrPageCount is returned when pages are to be added to a document
	// whose page tree miscounts its pages: a node's /Count is missing, or
	// is not the number of pages under it. Readers find pages by these
	// counts, so the added pages might never be shown.
	ErrPageCount = errors.New("the page tree miscounts its pages, so added pages might not be found")
)

// Align is where the lines of a text lie in its rectangle.
type Align int

const (
	Left Align = iota
	Center
	Right
)

// Direction is which way the lines of a text run: where a line with text of
// both directions starts, and on which side of right-to-left text its
// punctuation goes.
type Direction int

const (
	// Auto takes each line's direction from its first strong character,
	// left to right when it has none.
	Auto Direction = iota
	LeftToRight
	RightToLeft
)

// Shape is a mark drawn with lines.
type Shape int

const (
	// Tick is a check mark.
	Tick Shape = iota + 1
	// Cross is two diagonals.
	Cross
	// Dot is a filled circle, as a chosen radio button has.
	Dot
)

// Text is lines of text, centred vertically in a mark's rectangle.
type Text struct {
	Lines []string
	// Font is the text's font, embedded with the glyphs used. Without one
	// the text is set in Helvetica, a standard font that is not embedded
	// and shows the characters of Windows-1252 only. A character Font
	// lacks is set in the first of Fallback that has it; a character none
	// has is refused.
	Font     *font.Font
	Fallback []*font.Font
	// Size is the font size in points; 0 fits the text to the rectangle,
	// at MaxSize at most, which is 12 when it is 0.
	Size, MaxSize float64
	// Color is the text's colour; nil means black.
	Color color.Color
	Align Align
	// Wrap breaks lines wider than the rectangle between words. Each line
	// broken off keeps its paragraph's direction but is otherwise ordered as
	// a paragraph of its own, where the bidirectional algorithm (UAX #9,
	// section 3.4) would order it as part of the whole: punctuation or a
	// number left at a line's end or start may lie on the other side, and a
	// direction control does not reach past the end of a line.
	Wrap bool
	// Direction is that of the lines. Align is apart from it: Left is left
	// in a right-to-left line too.
	Direction Direction
}

// Mark is one thing drawn on a page. Of what it has it draws, in this
// order, the fill, the image, the text, the shape and the border.
type Mark struct {
	// Page is the page, counted from 1; pages that Options.AddPages adds
	// follow the document's.
	Page int
	// Rect is the mark's rectangle as the page is shown: the x and y of
	// its lower-left and of its upper-right corner.
	Rect [4]float64
	// Fill paints the rectangle.
	Fill color.Color
	// Image is drawn scaled to fit and centred, its transparency kept. Give
	// a JPEG file as package jpg reads it, and it is embedded as it is.
	Image image.Image
	Text  *Text
	// Shape is drawn in the middle, as large as fits, in Color, which is
	// black when nil.
	Shape Shape
	Color color.Color
	// Border draws a line inside the rectangle's edge, BorderWidth points
	// wide, or 1 when that is 0.
	Border      color.Color
	BorderWidth float64
}

// Options say how marks are added.
type Options struct {
	// Annotations adds each mark as a locked stamp annotation rather than
	// to its page's content: the way to mark a signed document.
	Annotations bool
	// AddPages adds blank pages after the document's last, each of the
	// given width and height in points. A signed document takes none, nor
	// does one whose page tree miscounts its pages (ErrPageCount).
	AddPages [][2]float64
}

// maxSide is the largest page side, in points (ISO 32000-2, Annex C).
const maxSide = 14400

// Apply writes to w an update that draws the marks on the PDF file src;
// appended to src, it makes the stamped file.
func Apply(w io.Writer, src io.ReaderAt, size int64, marks []Mark, opts Options) error {
	u, err := incr.Open(src, size)
	if err != nil {
		return err
	}
	r := u.Reader()
	root := r.Trailer().Key("Root")
	signed, err := sigfield.HasSignatures(root)
	if err != nil {
		return fmt.Errorf("/AcroForm: %w", err)
	}
	switch p := sigfield.DocMDP(root); {
	case signed && (!opts.Annotations || len(opts.AddPages) > 0):
		return ErrSigned
	case opts.Annotations && (p == 1 || p == 2):
		return ErrNotPermitted
	}
	if len(opts.AddPages) > 0 {
		if err := checkPageCounts(root); err != nil {
			return fmt.Errorf("page tree: %w", err)
		}
	}
	have := r.NumPage()
	if have <= 0 {
		return errors.New("document has no pages")
	}
	for i, s := range opts.AddPages {
		if !(s[0] > 0 && s[0] <= maxSide && s[1] > 0 && s[1] <= maxSide) {
			return fmt.Errorf("added page %d: %v by %v points is not a page size", i+1, s[0], s[1])
		}
	}
	byPage := map[int][]Mark{}
	for i, m := range marks {
		if err := m.check(have + len(opts.AddPages)); err != nil {
			return fmt.Errorf("mark %d: %w", i+1, err)
		}
		byPage[m.Page] = append(byPage[m.Page], m)
	}
	if len(marks) == 0 && len(opts.AddPages) == 0 {
		return errors.New("nothing to stamp")
	}

	s := &stamper{u: u, c: draw.New(u), annotate: opts.Annotations}
	for _, n := range slices.Sorted(maps.Keys(byPage)) {
		if n > have {
			continue
		}
		if err := s.page(r, n, byPage[n]); err != nil {
			return fmt.Errorf("page %d: %w", n, err)
		}
	}
	if len(opts.AddPages) > 0 {
		pages := root.Key("Pages")
		var added []pdf.Ptr
		for i, size := range opts.AddPages {
			p, err := s.newPage(pages.GetPtr(), size, byPage[have+i+1])
			if err != nil {
				return fmt.Errorf("added page %d: %w", i+1, err)
			}
			added = append(added, p)
		}
		if err := addPages(u, root, added); err != nil {
			return fmt.Errorf("page tree: %w", err)
		}
	}
	if err := s.c.Finish(); err != nil {
		return err
	}
	_, err = u.WriteTo(w)
	return err
}

// ApplyBytes stamps the PDF file in and returns the stamped file, of which
// in is a prefix.
func ApplyBytes(in []byte, marks []Mark, opts Options) ([]byte, error) {
	var upd bytes.Buffer
	if err := Apply(&upd, bytes.NewReader(in), int64(len(in)), marks, opts); err != nil {
		return nil, err
	}
	return append(bytes.Clone(in), upd.Bytes()...), nil
}

// check validates a mark for a document of the given number of pages.
func (m *Mark) check(pages int) error {
	switch r := geom.Normal(m.Rect); {
	case m.Page < 1 || m.Page > pages:
		return fmt.Errorf("page %d out of range: there are %d", m.Page, pages)
	case !geom.Finite(m.Rect) || !(r[2] > r[0]) || !(r[3] > r[1]):
		return errors.New("the rectangle has no area")
	case m.Fill == nil && m.Image == nil && m.Text == nil && m.Shape == 0 && m.Border == nil:
		return errors.New("nothing to draw")
	case math.IsNaN(m.BorderWidth) || m.BorderWidth < 0:
		return errors.New("the border's width is not a length")
	}
	return nil
}

// draw draws the mark in the box of a form.
func (m *Mark) draw(f *draw.Form, box [4]float64) error {
	if m.Fill != nil {
		f.Fill(box, m.Fill)
	}
	if m.Image != nil {
		if err := f.Image(m.Image, box); err != nil {
			return err
		}
	}
	if t := m.Text; t != nil {
		err := f.Text(draw.Text{
			Lines: t.Lines, Font: t.Font, Fallback: t.Fallback, Size: t.Size, MaxSize: t.MaxSize,
			Color: t.Color, Align: draw.Align(t.Align), Wrap: t.Wrap, Direction: draw.Direction(t.Direction),
		}, box)
		if err != nil {
			return err
		}
	}
	if m.Shape != 0 {
		if err := f.Mark(draw.Shape(m.Shape), box, m.Color); err != nil {
			return err
		}
	}
	if m.Border != nil {
		width := m.BorderWidth
		if width == 0 {
			width = 1
		}
		f.Border(box, m.Border, width)
	}
	return nil
}

// stamper stamps the pages of one update.
type stamper struct {
	u        *incr.Update
	c        *draw.Context
	annotate bool
}

// page stamps a page of the document.
func (s *stamper) page(r *pdf.Reader, n int, marks []Mark) error {
	page, err := geom.Find(r, n)
	if err != nil {
		return err
	}
	view, err := geom.Of(page)
	if err != nil {
		return err
	}
	if s.annotate {
		annots, err := s.annotations(page.GetPtr(), view, marks)
		if err != nil {
			return err
		}
		return s.u.Extend(page, "Annots", annots...)
	}
	form, err := s.content(view, marks)
	if err != nil {
		return err
	}
	return s.addContent(page, view, form)
}

// content draws marks into one form the size of the page as shown.
func (s *stamper) content(view geom.Page, marks []Mark) (pdf.Ptr, error) {
	f := s.c.Form(view.Size())
	for _, m := range marks {
		if err := m.draw(f, geom.Normal(m.Rect)); err != nil {
			return pdf.Ptr{}, err
		}
	}
	return f.Add(geom.Turn(0)), nil
}

// Annotation flags: Print, ReadOnly, Locked and LockedContents (ISO
// 32000-2, Table 167).
const stampFlags = 4 | 64 | 128 | 512

// annotations makes a stamp annotation of each mark, its appearance the
// mark, turned with the page.
func (s *stamper) annotations(page pdf.Ptr, view geom.Page, marks []Mark) ([]pdf.Ptr, error) {
	var out []pdf.Ptr
	for _, m := range marks {
		shown := geom.Normal(m.Rect)
		f := s.c.Form(shown[2]-shown[0], shown[3]-shown[1])
		if err := m.draw(f, [4]float64{0, 0, shown[2] - shown[0], shown[3] - shown[1]}); err != nil {
			return nil, err
		}
		ap := f.Add(geom.Turn(view.Rotate))
		ref := s.u.Reserve()
		b := []byte("<</Type /Annot /Subtype /Stamp /Rect [")
		for i, v := range view.Rect(shown) {
			if i > 0 {
				b = append(b, ' ')
			}
			b = strconv.AppendFloat(b, v, 'f', -1, 64)
		}
		b = fmt.Appendf(b, "] /F %d /Border [0 0 0] /NM ", stampFlags)
		b = incr.AppendString(b, "pdfun-"+strconv.Itoa(int(ref.GetID())))
		b = incr.AppendRef(append(b, " /P "...), page)
		b = append(incr.AppendRef(append(b, " /AP <</N "...), ap), ">>>>"...)
		if err := s.u.Set(ref, b); err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

// addContent draws the form over the page's content, placed as the page
// is shown.
func (s *stamper) addContent(page pdf.Value, view geom.Page, form pdf.Ptr) error {
	_, err := rewritePage(s.u, page, pageChange{
		prefix: "Pdfun",
		forms:  []pdf.Ptr{form},
		draws: func(names []string) []byte {
			b := []byte("q")
			for _, v := range view.Matrix(0, 0) {
				b = append(append(b, ' '), strconv.FormatFloat(v, 'f', -1, 64)...)
			}
			return append(incr.AppendName(append(b, " cm "...), names[0]), " Do Q\n"...)
		},
	})
	return err
}

// pageChange is what one rewrite of a page does to it.
type pageChange struct {
	// forms are the form XObjects the page's resources get, each under a
	// name that starts with prefix and that no XObject of the page has.
	// draws returns the content that draws them, given their names in the
	// order of forms; it is run in the page's own coordinates.
	prefix string
	forms  []pdf.Ptr
	draws  func(names []string) []byte
	// entries replace the page's entries of the keys in skip.
	skip    []string
	entries []byte
}

// rewritePage writes the page anew, once for all of a change. What it
// draws comes over the page's content: the content there is kept and
// closed off between q and Q, so that the drawing is placed in the page's
// own coordinates whatever state that content leaves, as long as it
// restores every state it saves, which the standard requires of it (ISO
// 32000-2, 8.4.2). A change without forms leaves the content and the
// resources as they are. It returns the size of what it wrote: the page's
// new body and the content that draws.
//
// What the page has is read before it is written anew; an entry that
// cannot be read is an error, never taken for one that is not there.
func rewritePage(u *incr.Update, page pdf.Value, ch pageChange) (int, error) {
	self := page.GetPtr()
	if len(ch.forms) == 0 {
		body, err := incr.AppendDictEntries([]byte("<<"), page, self, ch.skip...)
		if err != nil {
			return 0, err
		}
		body = append(append(body, ch.entries...), ">>"...)
		return len(body), u.Set(self, body)
	}
	var contents []pdf.Ptr
	switch c := page.Key("Contents"); {
	case c.Err() != nil:
		return 0, fmt.Errorf("/Contents: %w", c.Err())
	case c.Kind() == pdf.Null:
	case c.Kind() == pdf.Stream:
		contents = append(contents, c.GetPtr())
	case c.Kind() == pdf.Array:
		for i := range c.Len() {
			switch e := c.Index(i); {
			case e.Err() != nil:
				return 0, fmt.Errorf("/Contents [%d]: %w", i, e.Err())
			case e.Kind() == pdf.Null:
			case e.Kind() == pdf.Stream:
				contents = append(contents, e.GetPtr())
			default:
				return 0, fmt.Errorf("/Contents holds a %v, not a stream", e.Kind())
			}
		}
	default:
		return 0, fmt.Errorf("/Contents is a %v, not a stream or an array of them", c.Kind())
	}

	if err := page.Key("Resources").Err(); err != nil {
		return 0, fmt.Errorf("/Resources: %w", err)
	}
	res := geom.Inherited(page, "Resources")
	if err := res.Err(); err != nil {
		return 0, fmt.Errorf("/Resources: %w", err)
	}
	if !res.IsNull() && res.Kind() != pdf.Dict {
		return 0, fmt.Errorf("/Resources is a %v, not a dictionary", res.Kind())
	}
	forms := res.Key("XObject")
	if err := forms.Err(); err != nil {
		return 0, fmt.Errorf("/Resources /XObject: %w", err)
	}
	if !forms.IsNull() && forms.Kind() != pdf.Dict {
		return 0, fmt.Errorf("/Resources /XObject is a %v, not a dictionary", forms.Kind())
	}
	taken := map[string]bool{}
	for _, k := range forms.Keys() {
		taken[k] = true
	}
	names := make([]string, len(ch.forms))
	for i, f := range ch.forms {
		name := ch.prefix + strconv.Itoa(int(f.GetID()))
		for taken[name] {
			name += "x"
		}
		names[i], taken[name] = name, true
	}

	body, err := incr.AppendDictEntries([]byte("<<"), page, self, append([]string{"Contents", "Resources"}, ch.skip...)...)
	if err != nil {
		return 0, err
	}
	body = append(body, ch.entries...)
	draws := append([]byte("\nQ\n"), ch.draws(names)...)
	body = incr.AppendRef(append(body, "/Contents ["...), u.Add(incr.StreamBody(nil, []byte("q\n"))))
	for _, c := range contents {
		body = incr.AppendRef(append(body, ' '), c)
	}
	body = incr.AppendRef(append(body, ' '), u.Add(incr.StreamBody(nil, draws)))

	// The page gets resources of its own: those it has or inherits, and
	// the forms.
	body = append(body, "]\n/Resources <<"...)
	if !res.IsNull() {
		if body, err = incr.AppendDictEntries(body, res, res.GetPtr(), "XObject"); err != nil {
			return 0, fmt.Errorf("/Resources: %w", err)
		}
	}
	body = append(body, "/XObject <<"...)
	if !forms.IsNull() {
		if body, err = incr.AppendDictEntries(body, forms, forms.GetPtr()); err != nil {
			return 0, fmt.Errorf("/Resources /XObject: %w", err)
		}
	}
	for i, f := range ch.forms {
		if i > 0 {
			body = append(body, '\n')
		}
		body = incr.AppendRef(append(incr.AppendName(body, names[i]), ' '), f)
	}
	body = append(body, ">>>>>>"...)
	return len(body) + len(draws), u.Set(self, body)
}

// newPage makes a blank page of the given size under the page tree node
// parent, with the marks on it.
func (s *stamper) newPage(parent pdf.Ptr, size [2]float64, marks []Mark) (pdf.Ptr, error) {
	ref := s.u.Reserve()
	view := geom.Page{Box: [4]float64{0, 0, size[0], size[1]}, Unit: 1}
	// What other pages inherit from the tree is set here, so that this
	// page does not: its boxes, no turn, its own resources.
	b := incr.AppendRef([]byte("<</Type /Page /Parent "), parent)
	b = fmt.Appendf(b, " /MediaBox [0 0 %[1]s %[2]s] /CropBox [0 0 %[1]s %[2]s] /Rotate 0",
		strconv.FormatFloat(size[0], 'f', -1, 64), strconv.FormatFloat(size[1], 'f', -1, 64))
	switch {
	case len(marks) == 0:
		b = append(b, " /Resources <<>>"...)
	case s.annotate:
		annots, err := s.annotations(ref, view, marks)
		if err != nil {
			return pdf.Ptr{}, err
		}
		b = append(b, " /Resources <<>> /Annots ["...)
		for i, a := range annots {
			if i > 0 {
				b = append(b, ' ')
			}
			b = incr.AppendRef(b, a)
		}
		b = append(b, ']')
	default:
		form, err := s.content(view, marks)
		if err != nil {
			return pdf.Ptr{}, err
		}
		b = append(incr.AppendRef(append(b, " /Resources <</XObject <</Pdfun "...), form), ">>>> /Contents "...)
		b = incr.AppendRef(b, s.u.Add(incr.StreamBody(nil, []byte("/Pdfun Do\n"))))
	}
	return ref, s.u.Set(ref, append(b, ">>"...))
}

// addPages adds pages at the end of the page tree: as kids of its root.
func addPages(u *incr.Update, root pdf.Value, added []pdf.Ptr) error {
	pages := root.Key("Pages")
	self := pages.GetPtr()
	if pages.Kind() != pdf.Dict || self.GetID() == 0 || self == u.Root() {
		return errors.New("the catalog's /Pages is not an indirect dictionary")
	}
	kids := pages.Key("Kids")
	if kids.Kind() != pdf.Array {
		return errors.New("/Kids is not an array")
	}
	body, err := incr.AppendDictEntries([]byte("<<"), pages, self, "Kids", "Count")
	if err != nil {
		return err
	}
	body = append(body, "/Kids ["...)
	for i := range kids.Len() {
		k := kids.Index(i).GetPtr()
		if k.GetID() == 0 || k == self || k == kids.GetPtr() {
			return fmt.Errorf("/Kids [%d] is not an indirect reference", i)
		}
		body = append(incr.AppendRef(body, k), ' ')
	}
	for _, p := range added {
		body = append(incr.AppendRef(body, p), ' ')
	}
	body = fmt.Appendf(body, "] /Count %d>>", pages.Key("Count").Int64()+int64(len(added)))
	return u.Set(self, body)
}
