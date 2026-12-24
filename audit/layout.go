package audit

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/draw"
	"github.com/christopherdavenport/pdfun/stamp"
	"golang.org/x/text/unicode/norm"
)

// withDefaults returns the labels with the English words for those not set.
func (l Labels) withDefaults() Labels {
	or := func(s *string, def string) {
		if *s == "" {
			*s = def
		}
	}
	or(&l.Title, "Signing record")
	or(&l.Signers, "Signers")
	or(&l.Events, "Events")
	or(&l.Time, "Time")
	or(&l.Event, "Event")
	or(&l.Who, "Who")
	or(&l.Notes, "Notes")
	if l.Page == nil {
		l.Page = func(n, of int) string { return fmt.Sprintf("Page %d of %d", n, of) }
	}
	return l
}

// clean splits a string that may come from anyone into lines that are safe
// to show, as the package comment says. Each line is trimmed, and blank
// lines at the ends are dropped; nil is a string with nothing to show. A
// format character that is not dropped is an error.
func clean(s string) ([]string, error) {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	var lines []string
	var format rune
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.Map(func(r rune) rune {
			switch {
			case joiner(r):
				return r // spelled keeps it or not
			case r == 0xad, r == 0x61c, r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x2060, r == 0xfeff:
				return -1
			// A byte that is not UTF-8 is read as utf8.RuneError.
			case r == utf8.RuneError, r == 0x2028, r == 0x2029, unicode.IsControl(r):
				return ' '
			case unicode.Is(unicode.Cf, r) && format == 0:
				format = r
			}
			return r
		}, line)
		lines = append(lines, strings.TrimSpace(spelled(line)))
	}
	if format != 0 {
		return nil, fmt.Errorf("text holds the format character %U, which is not seen for what it is", format)
	}
	for len(lines) > 0 && lines[0] == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil, nil
	}
	return lines, nil
}

// joiner reports whether r is the zero-width non-joiner or joiner, U+200C or
// U+200D.
func joiner(r rune) bool { return r == 0x200c || r == 0x200d }

// joiningScripts are the scripts that spell with joiners: their letters join,
// or form conjuncts.
var joiningScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Mongolian, unicode.Nko, unicode.Adlam, unicode.Hanifi_Rohingya,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil,
	unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar,
	unicode.Tibetan, unicode.Balinese, unicode.Javanese, unicode.Sundanese, unicode.Tai_Tham, unicode.Meetei_Mayek,
	unicode.Limbu, unicode.Lepcha, unicode.Chakma, unicode.Brahmi, unicode.Grantha, unicode.Newa, unicode.Tirhuta,
	unicode.Sharada, unicode.Modi, unicode.Kaithi,
}

// joiningScript returns which of joiningScripts r belongs to, or nil.
func joiningScript(r rune) *unicode.RangeTable {
	for _, t := range joiningScripts {
		if unicode.Is(t, r) {
			return t
		}
	}
	return nil
}

// spelled drops the joiners of a line that do not spell anything. It keeps
// one, the first of a run of them, after a virama, whatever follows (RFC
// 5892, appendix A), and between two characters of one script that joins. A
// mark that takes its script from its base counts as that script.
func spelled(line string) string {
	if !strings.ContainsFunc(line, joiner) {
		return line
	}
	var (
		out     strings.Builder
		last    rune                // the character before
		script  *unicode.RangeTable // and its script
		pending rune                // the first joiner since
	)
	keep := func(between bool) {
		if pending != 0 && (virama(last) || between) {
			out.WriteRune(pending)
		}
		pending = 0
	}
	for _, r := range line {
		if joiner(r) {
			if pending == 0 {
				pending = r
			}
			continue
		}
		of := script
		if !unicode.Is(unicode.Inherited, r) {
			of = joiningScript(r)
		}
		keep(of != nil && of == script)
		last, script = r, of
		out.WriteRune(r)
	}
	keep(false)
	return out.String()
}

// virama reports whether r is a virama: a mark of canonical combining class
// 9.
func virama(r rune) bool {
	return r != 0 && norm.NFD.PropertiesString(string(r)).CCC() == 9
}

// nothing reports whether s has nothing to show, and nothing to refuse.
func nothing(s string) bool {
	lines, err := clean(s)
	return lines == nil && err == nil
}

// style is how a text is set.
type style struct {
	font     *font.Font
	fallback []*font.Font
	size     float64
	color    color.Color
	// base is the direction of the layout.
	base draw.Direction
}

func (s style) text(lines ...string) draw.Text {
	return draw.Text{Lines: lines, Font: s.font, Fallback: s.fallback, Size: s.size}
}

// direction returns the direction the paragraph p is set in: that of its
// first strong character, and left to right without one, as a number is
// read.
func direction(p string) draw.Direction { return draw.FirstStrong(p, draw.LeftToRight) }

// width returns the width of p set on one line in direction dir.
func (s style) width(dir draw.Direction, p string) (float64, error) {
	t := s.text()
	t.Direction = dir
	return draw.Width(t, p)
}

// height is the height of a line that holds p, set in direction dir; with ""
// that of a plain line.
func (s style) height(dir draw.Direction, p string) float64 {
	t := s.text(p)
	t.Direction = dir
	return draw.LineHeight(t)
}

// with returns the style in another colour.
func (s style) with(c color.Color) style {
	s.color = c
	return s
}

// wrap returns the lines of src, broken to width; where names src in errors.
// Each of its paragraphs runs as its first strong character does.
func (s style) wrap(where string, width float64, src string) ([]draw.Line, error) {
	return s.wrapped(where, width, src, direction)
}

// sentence is wrap for the application's own sentences, which may start with
// the name of someone in another script: a paragraph with a strong character
// of the layout's direction runs as the layout does.
func (s style) sentence(where string, width float64, src string) ([]draw.Line, error) {
	return s.wrapped(where, width, src, func(p string) draw.Direction {
		for _, r := range p {
			if draw.FirstStrong(string(r), draw.Auto) == s.base {
				return s.base
			}
		}
		return direction(p)
	})
}

func (s style) wrapped(where string, width float64, src string, direction func(string) draw.Direction) ([]draw.Line, error) {
	lines, err := clean(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	var out []draw.Line
	for _, p := range lines {
		broken, err := s.broken(where, width, direction(p), p)
		if err != nil {
			return nil, err
		}
		out = append(out, broken...)
	}
	return out, nil
}

// broken breaks the cleaned paragraph p, set in direction dir, to width. What
// runs against it is isolated before it is broken, so that the pieces of a
// number that is broken are too.
func (s style) broken(where string, width float64, dir draw.Direction, p string) ([]draw.Line, error) {
	marked := ordered(p, dir)
	t := s.text(marked)
	t.Direction = dir
	out, err := draw.Break(t, width)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if marked != p {
		var open []rune
		for i := range out {
			out[i].Text, open = settle(out[i].Text, dir, open)
		}
	}
	return out, nil
}

// isolate returns p, ordered, between the marks that keep its order to itself,
// in the direction of its first strong character: FSI and PDI, or, where an
// isolate would hide that character from FSI, the mark of that direction.
func isolate(p string) string {
	dir := direction(p)
	marked, open := ordered(p, dir), fsi
	switch {
	case marked == p:
	case dir == draw.RightToLeft:
		open = rli
	default:
		open = lri
	}
	return string(open) + marked + string(pdi)
}

// about returns the lines of a signer's role and contact, either of which may
// be empty; together they share a line, which runs as the layout does. When
// one of them runs right to left, or the layout does, each is isolated, so
// that neither disturbs the order of the other. An isolate does not reach
// past the end of a line, so two that do not fit one take their own lines.
func (s style) about(where string, width float64, role, contact, separator string) ([]draw.Line, error) {
	var parts []string
	for _, p := range []string{role, contact} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	apart := len(parts) == 2 && (s.base == draw.RightToLeft || draw.HasRightToLeft(role) || draw.HasRightToLeft(contact))
	if !apart {
		return s.wrap(where, width, strings.Join(parts, separator))
	}
	line := isolate(role) + separator + isolate(contact)
	w, err := s.width(s.base, line)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if w <= width {
		return []draw.Line{{Text: line, Direction: s.base}}, nil
	}
	out, err := s.wrap(where, width, role)
	if err != nil {
		return nil, err
	}
	broken, err := s.wrap(where, width, contact)
	if err != nil {
		return nil, err
	}
	return append(out, broken...), nil
}

// maxOneLine bounds the characters tried for a line that is shortened: more
// than the widest page holds.
const maxOneLine = 8192

// line returns src as one line, ordered, its direction and its width. All of
// it must be text the fonts can show.
func (s style) line(where, src string) (string, draw.Direction, float64, error) {
	lines, err := clean(src)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%s: %w", where, err)
	}
	text := strings.Join(lines, " ")
	dir := direction(text)
	text = ordered(text, dir)
	width, err := s.width(dir, text)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%s: %w", where, err)
	}
	return text, dir, width, nil
}

// oneLine returns src as one line no wider than width, shortened with an
// ellipsis when it is wider, and its direction, which a shortened line keeps,
// so that the ellipsis stands where reading ends. It is cut between graphemes.
// All of src must be text the fonts can show.
func (s style) oneLine(where string, width float64, src string) (string, draw.Direction, error) {
	text, dir, w, err := s.line(where, src)
	if err != nil {
		return "", 0, err
	}
	runes := []rune(text)
	if len(runes) <= maxOneLine && w <= width {
		return text, dir, nil
	}
	// Where it may be cut: the character after the bound says whether a
	// grapheme ends at it.
	ends := draw.Graphemes(runes[:min(len(runes), maxOneLine+1)])
	for len(ends) > 0 && ends[len(ends)-1] > maxOneLine {
		ends = ends[:len(ends)-1]
	}
	fits := func(x string) bool {
		w, err := s.width(dir, x)
		return err == nil && w <= width
	}
	ellipsis := "…"
	if _, err := s.width(dir, ellipsis); err != nil {
		ellipsis = "..."
	}
	best := ellipsis
	for lo, hi := 0, len(ends)-1; lo <= hi; {
		mid := (lo + hi) / 2
		cut, _ := settle(trimCut(runes[:ends[mid]]), dir, nil)
		if x := cut + ellipsis; fits(x) {
			best, lo = x, mid+1
		} else {
			hi = mid - 1
		}
	}
	return best, dir, nil
}

// trimCut returns the start of a line that is cut off, without what would
// stand alone before the ellipsis: spaces, a joiner that no virama holds, and
// the marks of an isolate, which settle puts back where they are needed.
func trimCut(rs []rune) string {
	for n := len(rs); n > 0; n-- {
		r := rs[n-1]
		if unicode.IsSpace(r) || opens(r) || r == pdi || joiner(r) && !(n > 1 && virama(rs[n-2])) {
			rs = rs[:n-1]
			continue
		}
		break
	}
	return strings.TrimSpace(string(rs))
}

// sheet is what is on one page.
type sheet struct{ marks []stamp.Mark }

// add puts a mark on the sheet; its page is set when all are laid out.
func (s *sheet) add(m stamp.Mark) { s.marks = append(s.marks, m) }

// fill paints a rectangle.
func (s *sheet) fill(x0, y0, x1, y1 float64, c color.Color) {
	s.add(stamp.Mark{Rect: [4]float64{x0, y0, x1, y1}, Fill: c})
}

// cell is one line of a column of text: it starts at x, or ends at x+width
// when aligned right, with its top at the top of its row. A cell without a
// style takes no room.
type cell struct {
	x, width float64
	style    *style
	text     string
	dir      draw.Direction // of the paragraph the line was broken off
	align    stamp.Align
}

func (c cell) height() float64 {
	if c.style == nil {
		return 0
	}
	return c.style.height(c.dir, c.text)
}

// put sets the cell's line in the row with its top at top and height h. The
// mark's rectangle is the row's height, so that the cells beside each other
// stand on one baseline, and wider than the column by what text keeps from
// the sides of its box, so that the text starts, or ends, where the column
// does.
func (c cell) put(s *sheet, top, h float64) {
	if c.style == nil || c.text == "" {
		return
	}
	in := draw.Inset(1.25*c.width, h)
	t := c.style
	s.add(stamp.Mark{
		Rect: [4]float64{c.x - in, top - h, c.x + c.width + in, top},
		Text: &stamp.Text{Lines: []string{c.text}, Font: t.font, Fallback: t.fallback, Size: t.size, Color: t.color, Align: c.align, Direction: stamp.Direction(c.dir)},
	})
}

// column makes cells of lines, one below the other.
func column(x, width float64, s style, lines []draw.Line) []cell {
	out := make([]cell, len(lines))
	for i, l := range lines {
		out[i] = cell{x: x, width: width, style: &s, text: l.Text, dir: l.Direction}
	}
	return out
}

// row is a piece of a block that is never divided: its height, and what puts
// it on a sheet with its top at top. A row without put is space.
type row struct {
	h   float64
	put func(s *sheet, top float64)
}

// rowsOf makes rows of columns side by side: row i holds cell i of each.
func rowsOf(columns ...[]cell) []row {
	n := 0
	for _, c := range columns {
		n = max(n, len(c))
	}
	rows := make([]row, n)
	for i := range rows {
		var cells []cell
		for _, c := range columns {
			if i < len(c) {
				cells = append(cells, c[i])
				rows[i].h = max(rows[i].h, c[i].height())
			}
		}
		h := rows[i].h
		rows[i].put = func(s *sheet, top float64) {
			for _, c := range cells {
				c.put(s, top, h)
			}
		}
	}
	return rows
}

func space(h float64) row { return row{h: h} }

func heightOf(rows []row) float64 {
	h := 0.0
	for _, r := range rows {
		h += r.h
	}
	return h
}

// block is rows that belong together. One that fits a page is kept on one; a
// longer one is divided between rows.
type block struct {
	gap, pad float64 // space before it, and above and below each piece of it
	rows     []row
	// behind draws what lies behind a piece, from top to bottom.
	behind func(s *sheet, top, bottom float64, first bool)
	// table is the header that each page holding the block starts it with.
	table *block
	// heading keeps the block on the page of the one after it.
	heading bool
	least   float64 // the least room a divided block starts in
}

func (b *block) height() float64 { return 2*b.pad + heightOf(b.rows) }

// start is the room the first piece of a divided block needs.
func (b *block) start() float64 {
	h := 2 * b.pad
	if len(b.rows) > 0 {
		h += b.rows[0].h
	}
	return max(h, b.least)
}

func (b *block) headerHeight() float64 {
	if b.table == nil {
		return 0
	}
	return b.table.height()
}

// slack allows for the rounding of sums of heights.
const slack = 1e-6

// pager puts blocks on pages.
type pager struct {
	sheets []*sheet
	// The first page starts at top; later ones lower, under their header.
	top, later, bottom float64
	y                  float64 // where the next block starts
	fresh              bool    // nothing is on the page yet
	headed             int     // the number of pages when a table's header was last put
}

func (p *pager) newPage() {
	top := p.later
	if len(p.sheets) == 0 {
		top = p.top
	}
	p.sheets = append(p.sheets, &sheet{})
	p.y, p.fresh = top, true
}

func (p *pager) room() float64 { return p.y - p.bottom }

// header is the room the block's table header takes on this page.
func (p *pager) header(b *block) float64 {
	if p.headed == len(p.sheets) {
		return 0
	}
	return b.headerHeight()
}

func (p *pager) place(blocks []*block) {
	p.newPage()
	capacity := p.later - p.bottom
	for i, b := range blocks {
		gap := b.gap
		// A heading goes where the start of what follows it goes: all of the
		// next block if a page can hold both, else its first piece.
		if b.heading && i+1 < len(blocks) && !p.fresh {
			n := blocks[i+1]
			need := b.height() + n.gap + n.height() + n.headerHeight()
			if need > capacity+slack {
				need = b.height() + n.gap + n.start() + n.headerHeight()
			}
			if gap+need > p.room()+slack {
				p.newPage()
			}
		}
		kept := i > 0 && blocks[i-1].heading
		if !p.fresh && !kept && gap+p.header(b)+b.height() > p.room()+slack {
			if b.headerHeight()+b.height() <= capacity+slack || gap+p.header(b)+b.start() > p.room()+slack {
				p.newPage()
			}
		}
		if !p.fresh {
			p.y -= gap
		}
		p.put(b)
	}
}

// put puts the block at y, going on to further pages when it does not fit.
func (p *pager) put(b *block) {
	rows, first := b.rows, true
	for {
		atTop := p.fresh
		if b.table != nil && p.headed != len(p.sheets) {
			p.headed = len(p.sheets)
			p.put(b.table)
		}
		avail := p.room() - 2*b.pad
		n, used := 0, 0.0
		for n < len(rows) && used+rows[n].h <= avail+slack {
			used += rows[n].h
			n++
		}
		if n == 0 && len(rows) > 0 {
			if !atTop {
				p.newPage()
				continue
			}
			n, used = 1, rows[0].h // a row no page holds is put all the same
		}
		s := p.sheets[len(p.sheets)-1]
		top, bottom := p.y, p.y-used-2*b.pad
		if b.behind != nil {
			b.behind(s, top, bottom, first)
		}
		y := top - b.pad
		for _, r := range rows[:n] {
			if r.put != nil {
				r.put(s, y)
			}
			y -= r.h
		}
		p.y, p.fresh, first = bottom, false, false
		if rows = rows[n:]; len(rows) == 0 {
			return
		}
		p.newPage()
	}
}

// The colours of the record.
var (
	textColor      color.Color = color.Gray{Y: 0x22}
	secondaryColor color.Color = color.Gray{Y: 0x66}
	hairline       color.Color = color.Gray{Y: 0xd0}
	cardColor      color.Color = color.Gray{Y: 0xf6}
	pendingColor   color.Color = color.Gray{Y: 0x80}
	completedColor color.Color = color.NRGBA{R: 0x1b, G: 0x7f, B: 0x3b, A: 0xff}
	declinedColor  color.Color = color.NRGBA{R: 0xb3, G: 0x26, B: 0x1e, A: 0xff}
	accentColor    color.Color = color.NRGBA{R: 0x1f, G: 0x3a, B: 0x68, A: 0xff}
)

// The measures of the record, in points.
const (
	cardPad     = 8
	barWidth    = 3
	iconSide    = 9
	iconIndent  = 14
	labelShare  = 0.28 // of the width, for the labels of facts
	labelLeast  = 70   // for them in a narrow column, up to labelMost of it
	labelMost   = 0.45
	gutter      = 8 // between columns
	cellPad     = 4 // at the sides of a table's cell
	rowPad      = 3 // above and below a table's row
	logoWidth   = 120
	logoHeight  = 40
	imageWidth  = 150
	imageHeight = 50
	footerShare = 0.7  // of the width, at most, for the footer's text
	imageShare  = 0.32 // of a card, for the signature in a narrow one
)

// The shares of the width of the event table's columns.
const timeShare, eventShare, whoShare = 0.26, 0.42, 0.32

// maxImagePixels is the size of an image package stamp takes.
const maxImagePixels = 1 << 24

// labelWidth is the width of the labels' column in a column of the given
// width: its share, or more where that would break words such as "Serial
// number" holds.
func labelWidth(width float64) float64 {
	return max(labelShare*width, min(labelLeast, labelMost*width))
}

// fit returns the size of an image scaled to fit in width by height.
func fit(where string, img image.Image, width, height float64) (w, h float64, err error) {
	// A nil pointer in the interface has no bounds to ask for.
	v := reflect.ValueOf(img)
	null := v.Kind() == reflect.Pointer && v.IsNil()
	var b image.Rectangle
	if !null {
		b = img.Bounds()
	}
	if b.Dx() <= 0 || b.Dy() <= 0 {
		return 0, 0, fmt.Errorf("%s: the image is empty", where)
	}
	if b.Dx() > maxImagePixels/b.Dy() {
		return 0, 0, fmt.Errorf("%s: the image has more than %d pixels", where, maxImagePixels)
	}
	scale := min(width/float64(b.Dx()), height/float64(b.Dy()))
	w, h = float64(b.Dx())*scale, float64(b.Dy())*scale
	if w < 1 || h < 1 {
		return 0, 0, fmt.Errorf("%s: too narrow or too flat to be seen", where)
	}
	return w, h, nil
}

// layout is the state of one Layout.
type layout struct {
	opts                      Options
	left, right, width        float64 // of what is between the margins
	title, subtitle, heading  style
	body, label, name, strong style
	detail, note, running     style
	blocks                    []*block
}

// Layout lays out the record: the sizes of its pages, for
// stamp.Options.AddPages, and the marks on them, their pages counted from 1.
func Layout(r Record, opts Options) (pages [][2]float64, marks []stamp.Mark, err error) {
	if r.Title == "" && r.Subtitle == "" && r.Logo == nil && len(r.Facts) == 0 && len(r.Signers) == 0 && len(r.Events) == 0 && len(r.Notes) == 0 {
		return nil, nil, errors.New("the record is empty")
	}
	if opts.PageSize == [2]float64{} {
		opts.PageSize = [2]float64{a4Width, a4Height}
	}
	w, h := opts.PageSize[0], opts.PageSize[1]
	if !(w >= minWidth && w <= maxSide && h >= minHeight && h <= maxSide) {
		return nil, nil, fmt.Errorf("page size %v by %v points is not from %d by %d to %d a side", w, h, minWidth, minHeight, maxSide)
	}
	if opts.Bold == nil {
		opts.Bold = opts.Font
	}
	if opts.Accent == nil {
		opts.Accent = accentColor
	}
	if opts.Location == nil {
		opts.Location = time.UTC
	}
	if opts.TimeFormat == "" {
		opts.TimeFormat = "2006-01-02 15:04:05 MST"
	}
	opts.Labels = opts.Labels.withDefaults()

	margin := 48.0
	if w < 400 {
		margin = 36
	}
	base := draw.LeftToRight
	if opts.RightToLeft {
		base = draw.RightToLeft
	}
	regular := func(size float64, c color.Color) style {
		return style{font: opts.Font, fallback: opts.Fallback, size: size, color: c, base: base}
	}
	bold := func(size float64, c color.Color) style {
		return style{font: opts.Bold, fallback: opts.Fallback, size: size, color: c, base: base}
	}
	l := &layout{
		opts: opts, left: margin, right: w - margin, width: w - 2*margin,
		title: bold(18, textColor), subtitle: regular(11, secondaryColor), heading: bold(11, opts.Accent),
		body: regular(9, textColor), label: regular(9, secondaryColor), name: bold(10, textColor), strong: bold(9, textColor),
		detail: regular(8, secondaryColor), note: regular(8, secondaryColor), running: regular(8, secondaryColor),
	}
	for _, add := range []func(Record) error{l.head, l.facts, l.signers, l.events, l.notes} {
		if err := add(r); err != nil {
			return nil, nil, err
		}
	}

	// What every page has: a footer, and on later pages the title above.
	title := r.Title
	if nothing(title) {
		title = opts.Labels.Title
	}
	running, runningDir, err := l.running.oneLine("title", l.width, title)
	if err != nil {
		return nil, nil, err
	}

	// The running title and the footer have the room their scripts take, a
	// plain line's at least.
	line := l.running.height(draw.LeftToRight, "")
	runH := max(line, l.running.height(runningDir, running))

	// The footer's height, and the page labels', show only when the pages are
	// counted; a taller one than was allowed for lays the pages out again.
	var (
		p       *pager
		numbers []cell
		footer  cell
		footH   = line
		rule    float64
	)
	for {
		rule = margin + footH + 4 // the footer's hairline
		p = &pager{top: h - margin, later: h - margin - runH - 4.5 - 10, bottom: rule + 0.5 + 10}
		p.place(l.blocks)

		// The page labels are set in full, and the footer's text has what the
		// widest of them leaves, the same on every page.
		of := len(p.sheets)
		numbers = make([]cell, of)
		widest, tallest := 0.0, line
		for i := range numbers {
			number, dir, w, err := l.running.line("page label", opts.Labels.Page(i+1, of))
			if err != nil {
				return nil, nil, err
			}
			numbers[i] = cell{style: &l.running, text: number, dir: dir, align: stamp.Right}
			widest, tallest = max(widest, w), max(tallest, numbers[i].height())
		}
		if widest > l.width/2 {
			return nil, nil, fmt.Errorf("page label: %.0f points wide, more than half of the %.0f between the margins", widest, l.width)
		}
		for i := range numbers {
			numbers[i].x, numbers[i].width = l.right-widest, widest
		}
		footer = cell{x: l.left, width: min(footerShare*l.width, l.width-widest-gutter), style: &l.running}
		if footer.text, footer.dir, err = l.running.oneLine("footer", footer.width, opts.Footer); err != nil {
			return nil, nil, err
		}
		if tallest = max(tallest, footer.height()); tallest <= footH {
			break
		}
		footH = tallest
	}

	for i, s := range p.sheets {
		if i > 0 {
			cell{x: l.left, width: l.width, style: &l.running, text: running, dir: runningDir}.put(s, h-margin, runH)
			y := h - margin - runH - 4
			s.fill(l.left, y-0.5, l.right, y, hairline)
		}
		s.fill(l.left, rule, l.right, rule+0.5, hairline)
		footer.put(s, margin+footH, footH)
		numbers[i].put(s, margin+footH, footH)

		pages = append(pages, [2]float64{w, h})
		for _, m := range s.marks {
			m.Page = i + 1
			marks = append(marks, m)
		}
	}
	if opts.RightToLeft {
		mirror(marks, w)
	}
	return pages, marks, nil
}

// mirror turns a layout of pages of the given width into its right-to-left
// one: every mark moves to the other side of the page's middle, and text
// keeps to the other side of its rectangle. Pictures and shapes are not
// themselves flipped.
func mirror(marks []stamp.Mark, width float64) {
	for i := range marks {
		m := &marks[i]
		m.Rect[0], m.Rect[2] = width-m.Rect[2], width-m.Rect[0]
		if t := m.Text; t != nil {
			switch t.Align {
			case stamp.Left:
				t.Align = stamp.Right
			case stamp.Right:
				t.Align = stamp.Left
			}
		}
	}
}

// head is the title, the subtitle, the logo and the rule under them.
func (l *layout) head(r Record) error {
	width := l.width
	var logo stamp.Mark
	var logoH float64
	if r.Logo != nil {
		w, h, err := fit("logo", r.Logo, min(logoWidth, 0.35*l.width), logoHeight)
		if err != nil {
			return err
		}
		logo = stamp.Mark{Rect: [4]float64{l.right - w, 0, l.right, h}, Image: r.Logo}
		logoH, width = h, l.width-w-12
	}
	source := r.Title
	if nothing(source) {
		source = l.opts.Labels.Title
	}
	title, err := l.title.wrap("title", width, source)
	if err != nil {
		return err
	}
	subtitle, err := l.subtitle.wrap("subtitle", width, r.Subtitle)
	if err != nil {
		return err
	}
	rows := rowsOf(slices.Concat(column(l.left, width, l.title, title), column(l.left, width, l.subtitle, subtitle)))
	if short := logoH - heightOf(rows); short > 0 {
		rows = append(rows, space(short))
	}
	rows = append(rows, space(8), row{h: 2, put: func(s *sheet, top float64) { s.fill(l.left, top-2, l.right, top, l.opts.Accent) }})
	b := &block{rows: rows}
	if r.Logo != nil {
		b.behind = func(s *sheet, top, _ float64, first bool) {
			if first {
				m := logo
				m.Rect[1], m.Rect[3] = top-logoH, top
				s.add(m)
			}
		}
	}
	l.blocks = append(l.blocks, b)
	return nil
}

// fact makes the rows of a labelled value, the label in a column of width
// labelWidth with a gutter after it.
func (l *layout) fact(where string, f Fact, x, width, labelWidth float64, labels, values style) ([]row, error) {
	label, err := labels.wrap(where+", label", labelWidth-gutter, f.Label)
	if err != nil {
		return nil, err
	}
	value, err := values.wrap(where+", value", width-labelWidth, f.Value)
	if err != nil {
		return nil, err
	}
	return rowsOf(column(x, labelWidth-gutter, labels, label), column(x+labelWidth, width-labelWidth, values, value)), nil
}

// section adds a heading and the blocks under it, or nothing when there are
// none. The first block follows the heading closely.
func (l *layout) section(where, title string, blocks []*block) error {
	if len(blocks) == 0 {
		return nil
	}
	lines, err := l.heading.wrap(where, l.width, title)
	if err != nil {
		return err
	}
	blocks[0].gap = 6
	l.blocks = append(l.blocks, &block{gap: 16, rows: rowsOf(column(l.left, l.width, l.heading, lines)), heading: true})
	l.blocks = append(l.blocks, blocks...)
	return nil
}

func (l *layout) facts(r Record) error {
	gap := 14.0
	for i, f := range r.Facts {
		rows, err := l.fact(fmt.Sprintf("fact %d", i+1), f, l.left, l.width, labelWidth(l.width), l.label, l.body)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			continue
		}
		l.blocks = append(l.blocks, &block{gap: gap, rows: rows})
		gap = 3
	}
	return nil
}

func (l *layout) signers(r Record) error {
	var cards []*block
	for i, s := range r.Signers {
		card, err := l.card(fmt.Sprintf("signer %d", i+1), s)
		if err != nil {
			return err
		}
		cards = append(cards, card)
	}
	return l.section("label Signers", l.opts.Labels.Signers, cards)
}

// card is the block of one signer.
func (l *layout) card(where string, s Signer) (*block, error) {
	var colour color.Color
	var shape stamp.Shape
	switch s.Outcome {
	case Pending:
		colour, shape = pendingColor, stamp.Dot
	case Completed:
		colour, shape = completedColor, stamp.Tick
	case Declined:
		colour, shape = declinedColor, stamp.Cross
	default:
		return nil, fmt.Errorf("%s: outcome %d is not one", where, s.Outcome)
	}
	icon := l.left + barWidth + cardPad
	x := icon + iconIndent
	right := l.right - cardPad
	var imgW, imgH float64
	if s.Image != nil {
		var err error
		inner := l.width - barWidth - 2*cardPad
		if imgW, imgH, err = fit(where+", image", s.Image, min(imageWidth, imageShare*inner), imageHeight); err != nil {
			return nil, err
		}
		right -= imgW + gutter
	}
	width := right - x

	name, err := l.name.wrap(where+", name", width, s.Name)
	if err != nil {
		return nil, err
	}
	if name == nil {
		name = []draw.Line{{Direction: draw.LeftToRight}}
	}
	rows := rowsOf(column(x, width, l.name, name))
	first := rows[0]
	rows[0].put = func(sh *sheet, top float64) {
		y := top - first.h/2
		sh.add(stamp.Mark{Rect: [4]float64{icon, y - iconSide/2.0, icon + iconSide, y + iconSide/2.0}, Shape: shape, Color: colour})
		first.put(sh, top)
	}

	// The role and the contact share a line.
	var about [2]string
	for i, part := range []struct{ where, text string }{{", role", s.Role}, {", contact", s.Contact}} {
		lines, err := clean(part.text)
		if err != nil {
			return nil, fmt.Errorf("%s%s: %w", where, part.where, err)
		}
		about[i] = strings.Join(lines, " ")
		// Each is measured by itself first, so that an error names it.
		if _, err := l.label.wrap(where+part.where, width, about[i]); err != nil {
			return nil, err
		}
	}
	separator := " · "
	if _, err := l.label.width(l.label.base, separator); err != nil {
		separator = " - "
	}
	lines, err := l.label.about(where+", role and contact", width, about[0], about[1], separator)
	if err != nil {
		return nil, err
	}
	rows = append(rows, rowsOf(column(x, width, l.label, lines))...)
	status := l.body.with(colour)
	if lines, err = status.sentence(where+", status", width, s.Status); err != nil {
		return nil, err
	}
	rows = append(rows, rowsOf(column(x, width, status, lines))...)

	gap := 3.0
	for i, f := range s.Details {
		detail, err := l.fact(fmt.Sprintf("%s, detail %d", where, i+1), f, x, width, labelWidth(width), l.detail, l.detail.with(textColor))
		if err != nil {
			return nil, err
		}
		if len(detail) > 0 {
			rows = append(append(rows, space(gap)), detail...)
			gap = 1
		}
	}

	b := &block{gap: cardPad, pad: cardPad}
	if s.Image != nil {
		if short := imgH - heightOf(rows); short > 0 {
			rows = append(rows, space(short))
		}
		b.least = imgH + 40
	}
	b.rows = rows
	b.behind = func(sh *sheet, top, bottom float64, first bool) {
		sh.fill(l.left, bottom, l.right, top, cardColor)
		sh.fill(l.left, bottom, l.left+barWidth, top, colour)
		if first && s.Image != nil {
			x1, y1 := l.right-cardPad, top-cardPad
			sh.add(stamp.Mark{Rect: [4]float64{x1 - imgW, y1 - imgH, x1, y1}, Image: s.Image})
		}
	}
	return b, nil
}

func (l *layout) events(r Record) error {
	if len(r.Events) == 0 {
		return nil
	}
	// The columns: where the text of each starts, and its width.
	timeX, timeW := l.left+cellPad, timeShare*l.width-2*cellPad
	eventX, eventW := l.left+timeShare*l.width+cellPad, eventShare*l.width-2*cellPad
	whoX, whoW := l.left+(timeShare+eventShare)*l.width+cellPad, whoShare*l.width-2*cellPad

	var head [3][]cell
	for i, c := range []struct {
		where, text string
		x, width    float64
	}{
		{"label Time", l.opts.Labels.Time, timeX, timeW},
		{"label Event", l.opts.Labels.Event, eventX, eventW},
		{"label Who", l.opts.Labels.Who, whoX, whoW},
	} {
		lines, err := l.strong.wrap(c.where, c.width, c.text)
		if err != nil {
			return err
		}
		head[i] = column(c.x, c.width, l.strong, lines)
	}
	header := &block{pad: rowPad, rows: rowsOf(head[:]...), behind: func(s *sheet, _, bottom float64, _ bool) {
		s.fill(l.left, bottom, l.right, bottom+0.5, hairline)
	}}

	var blocks []*block
	for i, e := range r.Events {
		where := fmt.Sprintf("event %d", i+1)
		var when []draw.Line
		if !e.Time.IsZero() {
			var err error
			if when, err = l.body.wrap(where+", time", timeW, e.Time.In(l.opts.Location).Format(l.opts.TimeFormat)); err != nil {
				return err
			}
		}
		what, err := l.body.sentence(where+", what", eventW, e.What)
		if err != nil {
			return err
		}
		who, err := l.body.wrap(where+", who", whoW, e.Who)
		if err != nil {
			return err
		}
		// The details span the last two columns, under both.
		middle := column(eventX, eventW, l.body, what)
		if len(e.Details) > 0 {
			for len(middle) < len(who) {
				middle = append(middle, cell{})
			}
		}
		for _, d := range e.Details {
			width := whoX + whoW - eventX
			lines, err := l.detail.sentence(where+", details", width, d)
			if err != nil {
				return err
			}
			middle = append(middle, column(eventX, width, l.detail, lines)...)
		}
		rows := rowsOf(column(timeX, timeW, l.body, when), middle, column(whoX, whoW, l.body, who))
		if len(rows) == 0 {
			rows = []row{space(l.body.height(draw.LeftToRight, ""))}
		}
		b := &block{pad: rowPad, rows: rows, table: header}
		if i%2 == 1 {
			b.behind = func(s *sheet, top, bottom float64, _ bool) { s.fill(l.left, bottom, l.right, top, cardColor) }
		}
		blocks = append(blocks, b)
	}
	return l.section("label Events", l.opts.Labels.Events, blocks)
}

func (l *layout) notes(r Record) error {
	var blocks []*block
	for i, n := range r.Notes {
		lines, err := l.note.wrap(fmt.Sprintf("note %d", i+1), l.width, n)
		if err != nil {
			return err
		}
		if len(lines) > 0 {
			blocks = append(blocks, &block{gap: 6, rows: rowsOf(column(l.left, l.width, l.note, lines))})
		}
	}
	return l.section("label Notes", l.opts.Labels.Notes, blocks)
}
