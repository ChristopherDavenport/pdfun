package draw

import (
	"crypto/sha256"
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

// ErrScript is returned for text whose characters a font given has, but for
// which no font given has the layout tables to set the script, as Arabic and
// the scripts of India need them.
var ErrScript = errors.New("no font given has the layout tables to set the script")

// Align is where the lines of a text lie in its box.
type Align int

const (
	Left Align = iota
	Center
	Right
)

// Text is lines of text for a box. They are centred vertically.
//
// A line of Latin, Greek, Cyrillic, Armenian, Georgian, Han, kana, Bopomofo,
// precomposed Hangul and common characters is set one glyph a character, in
// their order. Any other line, and every line of a right-to-left paragraph, is
// ordered by the bidirectional algorithm (UAX #9), and the parts of it that
// need it are shaped by their font's layout tables.
type Text struct {
	Lines []string
	// Font is the font; nil means Helvetica, which is not embedded and has
	// the characters of Windows-1252 only. A character the font lacks is
	// set in the first of Fallback that has it. In a composed line a whole
	// grapheme is, in the first that can also set its script.
	Font     *font.Font
	Fallback []*font.Font
	// Size is the font size in points; 0 fits the text to the box, at
	// MaxSize at most, which is 12 when it is 0.
	Size, MaxSize float64
	// Color is the text's colour, black when nil.
	Color color.Color
	Align Align
	// Wrap breaks lines that are wider than the box between words, and a
	// word wider than the box between its characters: in a composed line
	// between graphemes, never within one or within a cluster of glyphs.
	// Words are what white space separates, so text of a script written
	// without it is broken where the line ends. Each line broken off is
	// ordered as a paragraph of its own: see Line.
	Wrap bool
	// Direction is that of the lines; Align is apart from it, so that Left
	// is left in a right-to-left line too.
	Direction Direction
}

// Line is a line that Break broke off, with the direction of its paragraph:
// setting Text in that Direction, unwrapped, shows what drawing with Wrap
// shows.
//
// Each line is resolved by itself, in its paragraph's direction, where the
// bidirectional algorithm (UAX #9, section 3.4) resolves the paragraph as a
// whole and only then orders each line. So punctuation or a number that
// stood between text of one direction, and is left at the end or the start of
// a line, takes its direction from that line alone: of "אסמכתא AB-12 / 34"
// broken after the slash, the first line shows the slash to the left of
// AB-12, not to its right. Nor does a direction control, or the joining of
// letters, reach past the end of a line.
type Line struct {
	Text      string
	Direction Direction // LeftToRight or RightToLeft
}

// leading is the least distance between baselines, in font sizes; minSize
// is the smallest size wrapped text is fitted at before it is shrunk as a
// whole.
const (
	leading = 1.2
	minSize = 4.0
)

// embedded is a font being embedded: its object, and the glyphs used of
// it with the characters each stands for.
type embedded struct {
	font *font.Font
	ref  pdf.Ptr
	used map[uint16]binding
}

func (e *embedded) name() string { return "F" + strconv.Itoa(int(e.ref.GetID())) }

// face returns the embedding of f, starting it at f's first use. A context
// that only measures has no update and reserves no object.
func (c *Context) face(f *font.Font) *embedded {
	e := c.fonts[f]
	if e == nil {
		e = &embedded{font: f, used: map[uint16]binding{}}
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

// line is a line of text set; its width is in thousandths of the font size.
// A plain line has runs; a composed one has clusters, with its characters
// and where their graphemes start.
type line struct {
	text  string // what it was set from
	dir   Direction
	width float64
	runs  []run

	clusters []cluster // left to right; nil for a plain line
	chars    []rune
	starts   []bool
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
	if r == utf8.RuneError || unicode.IsControl(r) {
		return glyph{}, fmt.Errorf("text holds the control or invalid character %U", r)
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

// encode sets the plain line s in the text's fonts.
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
		if e.used[g.code].text == "" {
			if r == '\t' {
				r = ' '
			}
			e.used[g.code] = binding{text: string(r)}
		}
		add(e, g.width, byte(g.code>>8), byte(g.code))
	}
	return l, nil
}

// wrap sets the text's lines, breaking those wider than limit, in
// thousandths of the font size, between words, and within a word that is
// wider by itself.
func (c *Context) wrap(t *Text, limit float64) ([]line, error) {
	var out []line
	var err error
	for _, s := range t.Lines {
		if dir := resolve(t.Direction, s); t.isPlain(s, dir) {
			out, err = c.wrapPlain(out, t, s, limit)
		} else {
			out, err = c.wrapComposed(out, t, s, dir, limit)
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// wrapPlain appends the lines of the plain paragraph s. The widths of its
// characters are added one by one from the start of a line, as encode adds
// them, so that a line is measured once and comes out as wide as it is then
// set.
func (c *Context) wrapPlain(out []line, t *Text, s string, limit float64) ([]line, error) {
	// Setting the whole line also finds what cannot be shown, so that
	// every character below has a glyph.
	whole, err := c.set(t, s, LeftToRight)
	if err != nil {
		return nil, err
	}
	if whole.width <= limit {
		return append(out, whole), nil
	}
	var (
		cur   strings.Builder // the line being filled
		width float64         // its width
	)
	flush := func(s string) error {
		l, err := c.set(t, s, LeftToRight)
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
	return out, nil
}

// Break returns the lines of t.Lines broken at t.Size, which must be set,
// to width points, as drawing with Wrap breaks them; an empty line stays one.
// It draws nothing, and refuses what drawing would refuse.
func Break(t Text, width float64) ([]Line, error) {
	if !(t.Size > 0) || math.IsInf(t.Size, 0) {
		return nil, fmt.Errorf("font size %v is not a size to measure at", t.Size)
	}
	if !(width > 0) {
		return nil, fmt.Errorf("width %v is not a width to break lines at", width)
	}
	c := measurer()
	lines, err := c.wrap(&t, width*1000/t.Size)
	if err != nil {
		return nil, err
	}
	out := make([]Line, len(lines))
	for i, l := range lines {
		out[i] = Line{Text: l.text, Direction: l.dir}
	}
	return out, nil
}

// Width returns the width of s in points at t.Size, which must be set, as
// drawing sets it on one line in t.Direction. It draws nothing, and refuses
// what drawing would refuse.
func Width(t Text, s string) (float64, error) {
	if !(t.Size > 0) || math.IsInf(t.Size, 0) {
		return 0, fmt.Errorf("font size %v is not a size to measure at", t.Size)
	}
	l, err := measurer().set(&t, s, resolve(t.Direction, s))
	if err != nil {
		return 0, err
	}
	return l.width * t.Size / 1000, nil
}

// measurer is a context that sets text and draws nothing.
func measurer() *Context { return &Context{fonts: map[*font.Font]*embedded{}} }

// LineHeight returns the distance between the baselines of t.Lines at
// t.Size: 1.2 times the size, or what the first font needs, or what the
// fonts need that shape parts of the lines, which may be taller. A line that
// cannot be set counts for nothing here; Break, Width and drawing say why.
func LineHeight(t Text) float64 { return t.lead() * t.Size }

// Inset returns how far text keeps from the sides of a box of the given
// width and height.
func Inset(w, h float64) float64 { return min(2, w/10, h/10) }

// lead is the distance between baselines, in font sizes. A line's baseline
// lies below the middle of its height by the mean of the first font's ascent
// and descent, and the height holds what every shaping font reaches from
// there.
func (t *Text) lead() float64 {
	ascent, descent := t.metrics()
	lead := max(leading, ascent-descent)
	middle := (ascent + descent) / 2
	c := measurer()
	for _, s := range t.Lines {
		dir := resolve(t.Direction, s)
		if t.isPlain(s, dir) {
			continue
		}
		rs, err := runes(s)
		if err != nil {
			continue
		}
		segments, _, err := c.itemize(t, rs, dir)
		if err != nil {
			continue
		}
		for _, sg := range segments {
			if f := sg.font; f != nil && !sg.direct {
				em := float64(f.UnitsPerEm())
				lead = max(lead, 2*(float64(f.Ascent())/em-middle), 2*(middle-float64(f.Descent())/em))
			}
		}
	}
	return lead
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
		var least float64
		if least, err = f.c.leastWidth(&t); err != nil {
			break
		}
		for size = t.maxSize(); ; size = max(size-0.5, minSize) {
			// A size at which a long text takes many times the lines there
			// is room for is not tried: wrapping it takes a while.
			if size > minSize && least*size/(availW*1000) > 4*availH/(lead*size)+4 {
				continue
			}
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
		f.show(l, size)
		f.content = append(f.content, '\n')
	}
	f.content = append(f.content, "ET Q\n"...)
	return nil
}

// longText is how many bytes of text make the fit of it skip sizes.
const longText = 1 << 14

// leastWidth returns, in thousandths of the font size, less than the lines of
// a long text are wide together, however they are broken; 0 for a short one.
func (c *Context) leastWidth(t *Text) (float64, error) {
	long := 0
	for _, s := range t.Lines {
		long += len(s)
	}
	if long < longText {
		return 0, nil
	}
	least := 0.0
	for _, s := range t.Lines {
		l, err := c.set(t, s, resolve(t.Direction, s))
		if err != nil {
			return 0, err
		}
		// White space may go where a line is broken.
		all, white := 0, 0
		for _, r := range s {
			all++
			if unicode.IsSpace(r) {
				white++
			}
		}
		if all > 0 {
			least += l.width * float64(all-white) / float64(all) / 2
		}
	}
	return least, nil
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

// embed writes a font as a Type 0 font whose codes are the glyph indices (ISO
// 32000-2, 9.7), with a map from them to the characters, for those who copy
// or search the text. Its descendant is a CIDFontType2 with the TrueType
// subset as /FontFile2 and an identity /CIDToGIDMap or, for a font with CFF
// outlines, a CIDFontType0 with the CID-keyed subset as /FontFile3, whose
// charset gives the CIDs.
func (c *Context) embed(e *embedded) error {
	f := e.font
	// Glyph 0 stands for a character the font does not have: whatever chose
	// it, a file that shows it is not written.
	if _, shown := e.used[0]; shown {
		return errors.New("glyph 0, which stands for a missing character, would be shown")
	}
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
	name := string(tag) + "+" + f.Name()
	base := incr.AppendName(nil, name)
	// The Type 0 font of a CIDFontType0 is named for it and its CMap too
	// (ISO 32000-2, 9.7.6.1).
	whole := base
	if f.CFF() {
		whole = incr.AppendName(nil, name+"-Identity-H")
	}
	em := float64(f.UnitsPerEm())
	units := func(v int) string { return num(float64(v) * 1000 / em) }

	subtype, fileKey, cidToGID := "CIDFontType2", "/FontFile2", " /CIDToGIDMap /Identity"
	dict := fmt.Appendf(nil, "/Length1 %d /Filter /FlateDecode\n", len(file))
	if f.CFF() {
		subtype, fileKey, cidToGID = "CIDFontType0", "/FontFile3", ""
		dict = []byte("/Subtype /CIDFontType0C /Filter /FlateDecode\n")
	}
	stream := c.u.Add(incr.StreamBody(dict, packed))
	flags := 4 // symbolic: its characters are not the standard Latin set's
	if f.FixedPitch() {
		flags |= 1
	}
	if f.ItalicAngle() != 0 {
		flags |= 64
	}
	bbox := f.BBox()
	desc := fmt.Appendf(nil, "<</Type /FontDescriptor /FontName %s /Flags %d /FontBBox [%s %s %s %s] /ItalicAngle %s /Ascent %s /Descent %s /CapHeight %s /StemV 80 %s ",
		base, flags, units(bbox[0]), units(bbox[1]), units(bbox[2]), units(bbox[3]), num(f.ItalicAngle()), units(f.Ascent()), units(f.Descent()), units(f.CapHeight()), fileKey)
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
	cid := fmt.Appendf(nil, "<</Type /Font /Subtype /%s /BaseFont %s /CIDSystemInfo <</Registry (Adobe) /Ordering (Identity) /Supplement 0>>%s /DW 1000 /W %s /FontDescriptor ", subtype, base, cidToGID, widths)
	descendant := c.u.Add(append(incr.AppendRef(cid, descriptor), ">>"...))

	cmap, err := deflate(toUnicode(gids, e.used))
	if err != nil {
		return err
	}
	unicodes := c.u.Add(incr.StreamBody([]byte("/Filter /FlateDecode\n"), cmap))

	top := fmt.Appendf(nil, "<</Type /Font /Subtype /Type0 /BaseFont %s /Encoding /Identity-H /DescendantFonts [", whole)
	top = incr.AppendRef(append(incr.AppendRef(top, descendant), "] /ToUnicode "...), unicodes)
	return c.u.Set(e.ref, append(top, ">>"...))
}

// toUnicode returns the CMap that maps glyph indices to the characters
// they stand for (9.10.3). A glyph that no text is bound to, being shown only
// where /ActualText says what it shows, has no entry.
func toUnicode(gids []uint16, used map[uint16]binding) []byte {
	b := []byte("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo <</Registry (Adobe) /Ordering (UCS) /Supplement 0>> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n" +
		"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	bound := slices.DeleteFunc(slices.Clone(gids), func(g uint16) bool { return used[g].text == "" })
	for chunk := range slices.Chunk(bound, 100) { // a section holds 100 at most
		b = fmt.Appendf(b, "%d beginbfchar\n", len(chunk))
		for _, g := range chunk {
			b = fmt.Appendf(b, "<%04X> <", g)
			for _, u := range utf16.Encode([]rune(used[g].text)) {
				b = fmt.Appendf(b, "%04X", u)
			}
			b = append(b, ">\n"...)
		}
		b = append(b, "endbfchar\n"...)
	}
	return append(b, "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n"...)
}
