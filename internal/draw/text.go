package draw

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image/color"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/digitorus/pdf"
)

// ErrScript is returned for text in a script that is written right to
// left, or whose letters join and reorder. Glyphs are set one for each
// character, left to right, which shows such text wrongly.
var ErrScript = errors.New("text in a script that needs shaping or runs right to left is not supported")

// shaped are the scripts ErrScript refuses.
var shaped = []*unicode.RangeTable{
	unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana, unicode.Nko,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil,
	unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar,
	unicode.Tibetan, unicode.Mongolian,
}

// Align is where the lines of a text lie in its box.
type Align int

const (
	Left Align = iota
	Center
	Right
)

// Text is lines of text for a box. They are centred vertically.
type Text struct {
	Lines []string
	// Font is the font; nil means Helvetica, which is not embedded and has
	// the characters of Windows-1252 only. A character the font lacks is
	// set in the first of Fallback that has it.
	Font     *font.Font
	Fallback []*font.Font
	// Size is the font size in points; 0 fits the text to the box, at
	// MaxSize at most, which is 12 when it is 0.
	Size, MaxSize float64
	// Color is the text's colour, black when nil.
	Color color.Color
	Align Align
	// Wrap breaks lines that are wider than the box between words.
	Wrap bool
}

// leading is the least distance between baselines, in font sizes; minSize
// is the smallest size wrapped text is fitted at before it is shrunk as a
// whole.
const (
	leading = 1.2
	minSize = 4.0
)

// embedded is a font being embedded: its object, and the glyphs used of
// it with a character each stands for.
type embedded struct {
	font *font.Font
	ref  pdf.Ptr
	used map[uint16]rune
}

func (e *embedded) name() string { return "F" + strconv.Itoa(int(e.ref.GetID())) }

// face returns the embedding of f, starting it at f's first use. A context
// that only measures has no update and reserves no object.
func (c *Context) face(f *font.Font) *embedded {
	e := c.fonts[f]
	if e == nil {
		e = &embedded{font: f, used: map[uint16]rune{}}
		if c.u != nil {
			e.ref = c.u.Reserve()
		}
		c.fonts[f] = e
		c.order = append(c.order, e)
	}
	return e
}

// helvetica returns the font dictionary of Helvetica, an object of its own
// as some readers expect of a font.
func (c *Context) helvetica() pdf.Ptr {
	if c.std.GetID() == 0 {
		c.std = c.u.Add([]byte(helveticaFont))
	}
	return c.std
}

// run is a stretch of a line in one font: its codes, one byte each for
// Helvetica (face nil) and a glyph index of two for an embedded font.
type run struct {
	face  *embedded
	codes []byte
}

// line is a line of text; its width is in thousandths of the font size.
type line struct {
	text  string // what it was set from
	runs  []run
	width float64
}

// glyph is how one character of a text is set: the font that shows it (nil
// for Helvetica), its code there, a byte or a glyph index, and its width in
// thousandths of the font size.
type glyph struct {
	font  *font.Font
	code  uint16
	width float64
}

// glyph returns how the text's fonts set r, or why none can.
func (t *Text) glyph(r rune) (glyph, error) {
	if r == '\t' {
		r = ' '
	}
	switch {
	case r == utf8.RuneError, unicode.IsControl(r):
		return glyph{}, fmt.Errorf("text holds the control or invalid character %U", r)
	case unicode.In(r, shaped...):
		return glyph{}, fmt.Errorf("%w: %q", ErrScript, r)
	}
	for i := -1; i < len(t.Fallback); i++ {
		f := t.Font
		if i >= 0 {
			f = t.Fallback[i]
		}
		if f == nil {
			if code, ok := winAnsi(r); ok {
				return glyph{code: uint16(code), width: float64(helveticaWidth(code))}, nil
			}
			continue
		}
		if gid, ok := f.Glyph(r); ok {
			return glyph{font: f, code: gid, width: float64(f.Advance(gid)) * 1000 / float64(f.UnitsPerEm())}, nil
		}
	}
	return glyph{}, errNoGlyph(r)
}

// encode sets s in the text's fonts.
func (c *Context) encode(t *Text, s string) (line, error) {
	l := line{text: s}
	add := func(e *embedded, width float64, codes ...byte) {
		if n := len(l.runs); n == 0 || l.runs[n-1].face != e {
			l.runs = append(l.runs, run{face: e})
		}
		r := &l.runs[len(l.runs)-1]
		r.codes = append(r.codes, codes...)
		l.width += width
	}
	for _, r := range s {
		g, err := t.glyph(r)
		if err != nil {
			return line{}, err
		}
		if g.font == nil {
			add(nil, g.width, byte(g.code))
			continue
		}
		e := c.face(g.font)
		if _, seen := e.used[g.code]; !seen {
			if r == '\t' {
				r = ' '
			}
			e.used[g.code] = r
		}
		add(e, g.width, byte(g.code>>8), byte(g.code))
	}
	return l, nil
}

// wrap sets the text's lines, breaking those wider than limit, in
// thousandths of the font size, between words, and within a word that is
// wider by itself. The widths of characters are added one by one from the
// start of a line, as encode adds them, so that a line is measured once and
// comes out as wide as it is then set.
func (c *Context) wrap(t *Text, limit float64) ([]line, error) {
	var out []line
	for _, s := range t.Lines {
		// Setting the whole line also finds what cannot be shown, so that
		// every character below has a glyph.
		whole, err := c.encode(t, s)
		if err != nil {
			return nil, err
		}
		if whole.width <= limit {
			out = append(out, whole)
			continue
		}
		var (
			cur   strings.Builder // the line being filled
			width float64         // its width
		)
		flush := func(s string) error {
			l, err := c.encode(t, s)
			out = append(out, l)
			return err
		}
		// Words are joined by a space, which the fonts may lack when the
		// line has other white space only; then no words are joined.
		space, noSpace := t.glyph(' ')
		for _, word := range strings.Fields(s) {
			if cur.Len() > 0 && noSpace == nil {
				joined := width + space.width
				for _, r := range word {
					if !(joined <= limit) {
						break
					}
					g, err := t.glyph(r)
					if err != nil {
						return nil, err
					}
					joined += g.width
				}
				if joined <= limit {
					cur.WriteByte(' ')
					cur.WriteString(word)
					width = joined
					continue
				}
			}
			if cur.Len() > 0 {
				if err := flush(cur.String()); err != nil {
					return nil, err
				}
				cur.Reset()
			}
			// A word wider than the line is broken where it must be.
			start := 0
			width = 0
			for i, r := range word {
				g, err := t.glyph(r)
				if err != nil {
					return nil, err
				}
				if !(width+g.width <= limit) {
					if i > start {
						if err := flush(word[start:i]); err != nil {
							return nil, err
						}
						start, width = i, 0
					}
					if !(g.width <= limit) { // not even one character fits: one a line
						start = i + utf8.RuneLen(r)
						if err := flush(word[i:start]); err != nil {
							return nil, err
						}
						continue
					}
				}
				width += g.width
			}
			cur.WriteString(word[start:])
		}
		if cur.Len() > 0 {
			if err := flush(cur.String()); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// Break returns the lines of t.Lines broken at t.Size, which must be set,
// to width points, as drawing with Wrap breaks them; an empty line stays one.
// It draws nothing, and refuses what drawing would refuse.
func Break(t Text, width float64) ([]string, error) {
	if !(t.Size > 0) || math.IsInf(t.Size, 0) {
		return nil, fmt.Errorf("font size %v is not a size to measure at", t.Size)
	}
	if !(width > 0) {
		return nil, fmt.Errorf("width %v is not a width to break lines at", width)
	}
	c := &Context{fonts: map[*font.Font]*embedded{}}
	lines, err := c.wrap(&t, width*1000/t.Size)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.text
	}
	return out, nil
}

// Width returns the width of s in points at t.Size, which must be set, as
// drawing sets it on one line. It draws nothing, and refuses what drawing
// would refuse.
func Width(t Text, s string) (float64, error) {
	if !(t.Size > 0) || math.IsInf(t.Size, 0) {
		return 0, fmt.Errorf("font size %v is not a size to measure at", t.Size)
	}
	c := &Context{fonts: map[*font.Font]*embedded{}}
	l, err := c.encode(&t, s)
	if err != nil {
		return 0, err
	}
	return l.width * t.Size / 1000, nil
}

// LineHeight returns the distance between the baselines of t at t.Size.
func LineHeight(t Text) float64 { return t.lead() * t.Size }

// Inset returns how far text keeps from the sides of a box of the given
// width and height.
func Inset(w, h float64) float64 { return min(2, w/10, h/10) }

// lead is the distance between baselines, in font sizes.
func (t *Text) lead() float64 {
	ascent, descent := t.metrics()
	return max(leading, ascent-descent)
}

// metrics returns the ascent and descent of the text's first font, in
// font sizes.
func (t *Text) metrics() (ascent, descent float64) {
	if f := t.Font; f != nil {
		em := float64(f.UnitsPerEm())
		return float64(f.Ascent()) / em, float64(f.Descent()) / em
	}
	return helveticaAscent / 1000.0, helveticaDescent / 1000.0
}

// Text draws the text in the box.
func (f *Form) Text(t Text, box [4]float64) error {
	if len(t.Lines) == 0 {
		return nil
	}
	w, h := box[2]-box[0], box[3]-box[1]
	inset := Inset(w, h)
	availW, availH := w-2*inset, h-2*inset
	if !(availW > 0) || !(availH > 0) {
		return errors.New("the box of the text has no area")
	}
	ascent, descent := t.metrics()
	lead := t.lead()
	fixed := t.Size > 0 && !math.IsInf(t.Size, 0)
	limit := math.Inf(1)

	size := t.Size
	var lines []line
	var err error
	switch {
	case !t.Wrap:
		lines, err = f.c.wrap(&t, limit)
	case fixed:
		lines, err = f.c.wrap(&t, availW*1000/size)
	default:
		// The largest size at which the wrapped lines fit the height.
		for size = t.maxSize(); ; size = max(size-0.5, minSize) {
			if lines, err = f.c.wrap(&t, availW*1000/size); err != nil || lead*size*float64(len(lines)) <= availH || size <= minSize {
				break
			}
		}
	}
	if err != nil {
		return err
	}
	if !fixed {
		widest := 0.0
		for _, l := range lines {
			widest = max(widest, l.width)
		}
		size = min(t.maxSize(), availH/(lead*float64(len(lines))))
		if widest > 0 {
			size = min(size, availW*1000/widest)
		}
	}

	// The first baseline, for lines whose block is centred in the box.
	y := box[3] - (h-lead*size*float64(len(lines)))/2 - ((lead-(ascent-descent))/2+ascent)*size
	f.content = append(rgb(append(f.content, "q "...), t.Color), " rg BT\n"...)
	at := box[0] // the x the text line matrix is at
	for i, l := range lines {
		x := box[0] + inset
		switch t.Align {
		case Center:
			x = box[0] + (w-l.width*size/1000)/2
		case Right:
			x = box[2] - inset - l.width*size/1000
		}
		if i == 0 {
			f.content = fmt.Appendf(f.content, "%s %s Td", num(x), num(y))
		} else {
			f.content = fmt.Appendf(f.content, "%s %s Td", num(x-at), num(-lead*size))
		}
		at = x
		for _, r := range l.runs {
			name := "F0"
			if r.face != nil {
				name = r.face.name()
				use(&f.fonts, resource{name: name, ref: r.face.ref})
			} else {
				use(&f.fonts, resource{name: name, ref: f.c.helvetica()})
			}
			f.content = fmt.Appendf(f.content, " /%s %s Tf <%s> Tj", name, num(size), hex.EncodeToString(r.codes))
		}
		f.content = append(f.content, '\n')
	}
	f.content = append(f.content, "ET Q\n"...)
	return nil
}

func (t *Text) maxSize() float64 {
	if t.MaxSize > 0 && !math.IsInf(t.MaxSize, 0) {
		return t.MaxSize
	}
	return 12
}

// Finish writes the fonts the forms use, each with the glyphs used of it.
func (c *Context) Finish() error {
	for _, e := range c.order {
		if err := c.embed(e); err != nil {
			return fmt.Errorf("embed font %s: %w", e.font.Name(), err)
		}
	}
	c.order = nil
	return nil
}

// embed writes a font as a Type 0 font with a TrueType descendant, its
// codes the glyph indices (ISO 32000-2, 9.7), and a map from them to the
// characters, for those who copy or search the text.
func (c *Context) embed(e *embedded) error {
	f := e.font
	gids := slices.Sorted(maps.Keys(e.used))
	file, err := f.Subset(gids)
	if err != nil {
		return err
	}
	packed, err := deflate(file)
	if err != nil {
		return err
	}
	// A subset's name starts with a tag of six letters, here one that the
	// same glyphs of the same font always get (9.9.2).
	sum := sha256.New()
	sum.Write([]byte(f.Name()))
	for _, g := range gids {
		sum.Write([]byte{byte(g >> 8), byte(g)})
	}
	tag := make([]byte, 6)
	for i, b := range sum.Sum(nil)[:6] {
		tag[i] = 'A' + b%26
	}
	base := incr.AppendName(nil, string(tag)+"+"+f.Name())
	em := float64(f.UnitsPerEm())
	units := func(v int) string { return num(float64(v) * 1000 / em) }

	stream := c.u.Add(incr.StreamBody(fmt.Appendf(nil, "/Length1 %d /Filter /FlateDecode\n", len(file)), packed))
	flags := 4 // symbolic: its characters are not the standard Latin set's
	if f.FixedPitch() {
		flags |= 1
	}
	if f.ItalicAngle() != 0 {
		flags |= 64
	}
	bbox := f.BBox()
	desc := fmt.Appendf(nil, "<</Type /FontDescriptor /FontName %s /Flags %d /FontBBox [%s %s %s %s] /ItalicAngle %s /Ascent %s /Descent %s /CapHeight %s /StemV 80 /FontFile2 ",
		base, flags, units(bbox[0]), units(bbox[1]), units(bbox[2]), units(bbox[3]), num(f.ItalicAngle()), units(f.Ascent()), units(f.Descent()), units(f.CapHeight()))
	descriptor := c.u.Add(append(incr.AppendRef(desc, stream), ">>"...))

	// Widths, as runs of consecutive glyphs.
	widths := []byte("[")
	for i := 0; i < len(gids); {
		widths = fmt.Appendf(widths, "%d [", gids[i])
		j := i
		for ; j < len(gids) && (j == i || gids[j] == gids[j-1]+1); j++ {
			if j > i {
				widths = append(widths, ' ')
			}
			widths = append(widths, units(f.Advance(gids[j]))...)
		}
		widths = append(widths, "] "...)
		i = j
	}
	widths = append(widths, ']')
	cid := fmt.Appendf(nil, "<</Type /Font /Subtype /CIDFontType2 /BaseFont %s /CIDSystemInfo <</Registry (Adobe) /Ordering (Identity) /Supplement 0>> /CIDToGIDMap /Identity /DW 1000 /W %s /FontDescriptor ", base, widths)
	descendant := c.u.Add(append(incr.AppendRef(cid, descriptor), ">>"...))

	cmap, err := deflate(toUnicode(gids, e.used))
	if err != nil {
		return err
	}
	unicodes := c.u.Add(incr.StreamBody([]byte("/Filter /FlateDecode\n"), cmap))

	top := fmt.Appendf(nil, "<</Type /Font /Subtype /Type0 /BaseFont %s /Encoding /Identity-H /DescendantFonts [", base)
	top = incr.AppendRef(append(incr.AppendRef(top, descendant), "] /ToUnicode "...), unicodes)
	return c.u.Set(e.ref, append(top, ">>"...))
}

// toUnicode returns the CMap that maps glyph indices to the characters
// they were used for (9.10.3).
func toUnicode(gids []uint16, used map[uint16]rune) []byte {
	b := []byte("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo <</Registry (Adobe) /Ordering (UCS) /Supplement 0>> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n" +
		"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for chunk := range slices.Chunk(gids, 100) { // a section holds 100 at most
		b = fmt.Appendf(b, "%d beginbfchar\n", len(chunk))
		for _, g := range chunk {
			b = fmt.Appendf(b, "<%04X> <", g)
			for _, u := range utf16.Encode([]rune{used[g]}) {
				b = fmt.Appendf(b, "%04X", u)
			}
			b = append(b, ">\n"...)
		}
		b = append(b, "endbfchar\n"...)
	}
	return append(b, "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n"...)
}
