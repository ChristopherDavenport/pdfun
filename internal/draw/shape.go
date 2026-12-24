package draw

import (
	"fmt"
	"unicode"

	"github.com/christopherdavenport/pdfun/font"
	gtbidi "github.com/go-text/typesetting/bidi"
	"github.com/go-text/typesetting/language"
	"golang.org/x/text/unicode/bidi"
	"golang.org/x/text/unicode/norm"
)

// This file says which lines need more than a glyph a character, and cuts
// such a line into the pieces that are each set in one way.

// Direction is which way the paragraphs of a text run: where a line starts
// that has text of both directions, and on which side of right-to-left text
// its punctuation goes. It does not say where the lines lie in their box.
type Direction int

const (
	// Auto takes each paragraph's direction from its first strong character
	// (UAX #9, rules P2 and P3), left to right when it has none.
	Auto Direction = iota
	LeftToRight
	RightToLeft
)

// resolve returns the direction of the paragraph s: left to right or right
// to left.
func resolve(d Direction, s string) Direction {
	if d != Auto {
		return d
	}
	return FirstStrong(s, LeftToRight)
}

// FirstStrong returns the direction of the paragraph s by its first strong
// character (UAX #9, rules P2 and P3), or other when it has none.
func FirstStrong(s string, other Direction) Direction {
	isolates := 0 // whose contents say nothing of the paragraph
	for _, r := range s {
		if r < 0x80 {
			if isolates == 0 && ('A' <= r && r <= 'Z' || 'a' <= r && r <= 'z') {
				return LeftToRight
			}
			continue
		}
		p, _ := bidi.LookupRune(r)
		switch p.Class() {
		case bidi.LRI, bidi.RLI, bidi.FSI:
			isolates++
		case bidi.PDI:
			isolates = max(isolates-1, 0)
		case bidi.L:
			if isolates == 0 {
				return LeftToRight
			}
		case bidi.R, bidi.AL:
			if isolates == 0 {
				return RightToLeft
			}
		}
	}
	return other
}

// HasRightToLeft reports whether s holds a character that runs right to
// left: a Hebrew, Arabic or other such letter, or an Arabic number.
func HasRightToLeft(s string) bool {
	for _, r := range s {
		if r < 0x590 {
			continue
		}
		p, _ := bidi.LookupRune(r)
		switch p.Class() {
		case bidi.R, bidi.AL, bidi.AN:
			return true
		}
	}
	return false
}

// Graphemes returns where each grapheme of rs ends: what a reader takes for
// one character (UAX #29), which nothing divides.
func Graphemes(rs []rune) []int {
	var ends []int
	for _, g := range measurer().graphemes(rs) {
		ends = append(ends, g.to)
	}
	return ends
}

// simple reports whether r is shown by its own glyph, after the one before
// it: a letter of a script whose letters neither join nor move, or a common
// character, that is no combining mark, conjoining Hangul jamo, right-to-left
// character or explicit direction control.
func simple(r rune) bool {
	if r < 0x300 { // ASCII and Latin-1 and the Latin letters after them
		return true
	}
	if unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me) {
		return false
	}
	switch language.LookupScript(r) {
	case language.Latin, language.Greek, language.Cyrillic, language.Armenian, language.Georgian,
		language.Han, language.Hiragana, language.Katakana, language.Bopomofo,
		language.Common, language.Unknown:
	case language.Hangul:
		if r >= 0x1100 && r <= 0x11ff || r >= 0xa960 && r <= 0xa97f || r >= 0xd7b0 && r <= 0xd7ff {
			return false
		}
	default:
		return false
	}
	p, _ := bidi.LookupRune(r)
	switch p.Class() {
	case bidi.R, bidi.AL, bidi.AN, bidi.LRE, bidi.RLE, bidi.LRO, bidi.RLO, bidi.PDF, bidi.LRI, bidi.RLI, bidi.FSI, bidi.PDI:
		return false
	}
	return true
}

// plain reports whether a line of a left-to-right paragraph is set one glyph
// a character, in the order of its characters.
func plain(s string) bool {
	for _, r := range s {
		if !simple(r) {
			return false
		}
	}
	return true
}

// ignorable reports whether r is a default ignorable character, such as a
// joiner, a direction control or a variation selector: it has no glyph to
// show and takes no width.
func ignorable(r rune) bool {
	if r < 0xad || r >= 0xfff9 && r <= 0xfffb || r >= 0x13430 && r <= 0x1345f {
		return false
	}
	return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) &&
		!unicode.In(r, unicode.White_Space, unicode.Prepended_Concatenation_Mark)
}

// directionControl reports whether r only says which way text runs.
func directionControl(r rune) bool {
	return r == 0x61c || r == 0x200e || r == 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

// grapheme is what a reader takes for one character, which one font sets:
// the characters from to to of a line.
type grapheme struct {
	from, to int
	own      language.Script // of its characters; 0 when they are common ones
	script   language.Script // of the run it is in
	font     *font.Font      // nil for Helvetica
}

// segment is a stretch of a line of one bidi level, script and font.
type segment struct {
	from, to int
	level    gtbidi.Level
	script   language.Script
	font     *font.Font // nil for Helvetica
	// direct says that the segment is set one glyph a character, in order, as
	// a plain line is: it runs left to right, its characters are simple and
	// its script is not a complex one, whose font may set even digits and
	// punctuation otherwise. Else its font shapes it, or, for Helvetica,
	// which cannot, its graphemes are put in the order they are shown in.
	direct bool
}

// rtl reports whether the segment runs right to left.
func (s segment) rtl() bool { return s.level%2 == 1 }

// maxGrapheme is the most characters that may make one grapheme: what is
// taken for one character, such as a letter and its marks or a sequence of
// emoji, is a few of them. Thousands are no text, though they take time to
// set, and may add much to a file that no reader sees.
const maxGrapheme = 64

// itemize cuts the line rs, of a paragraph of direction dir, into segments in
// the order of their characters. starts says at which characters, and at the
// end, a grapheme starts.
func (c *Context) itemize(t *Text, rs []rune, dir Direction) (segments []segment, starts []bool, err error) {
	graphemes := c.graphemes(rs)
	for _, g := range graphemes {
		if n := g.to - g.from; n > maxGrapheme {
			return nil, nil, fmt.Errorf("%d characters from %q (%U) on make one, more than the %d that are set as one", n, rs[g.from], rs[g.from], maxGrapheme)
		}
	}
	joinScripts(rs, graphemes)
	if err := c.chooseFonts(t, rs, graphemes); err != nil {
		return nil, nil, err
	}
	levels := c.levels(rs, dir)
	starts = make([]bool, len(rs)+1)
	starts[len(rs)] = true
	for _, g := range graphemes {
		starts[g.from] = true
		// A grapheme is never divided, so it takes its first character's level.
		s := segment{from: g.from, to: g.to, level: levels[g.from], script: g.script, font: g.font}
		s.direct = !s.rtl() && !complexScript(s.script)
		for _, r := range rs[g.from:g.to] {
			s.direct = s.direct && simple(r)
		}
		if n := len(segments); n > 0 {
			if p := &segments[n-1]; p.level == s.level && p.script == s.script && p.font == s.font {
				p.to, p.direct = s.to, p.direct && s.direct
				continue
			}
		}
		segments = append(segments, s)
	}
	return segments, starts, nil
}

// levels returns the bidi level of each character of a line, which holds no
// paragraph separator.
func (c *Context) levels(rs []rune, dir Direction) []gtbidi.Level {
	d := gtbidi.LeftToRight
	if dir == RightToLeft {
		d = gtbidi.RightToLeft
	}
	levels := make([]gtbidi.Level, len(rs))
	runs := c.para.Segment(rs, d)
	for i := range runs.NumRuns() {
		r := runs.Run(i)
		for j := r.Start; j < r.End; j++ {
			levels[j] = r.Level
		}
	}
	return levels
}

// graphemes returns the graphemes of a line, each with the script its
// characters give it.
func (c *Context) graphemes(rs []rune) []grapheme {
	if len(rs) == 0 {
		return nil
	}
	c.seg.Init(rs)
	var out []grapheme
	for it := c.seg.GraphemeIterator(); it.Next(); {
		g := it.Grapheme()
		add := grapheme{from: g.Offset, to: g.Offset + len(g.Text)}
		for _, r := range g.Text {
			if s := language.LookupScript(r); s != language.Common && s != language.Inherited && s != language.Unknown {
				add.own = s
				break
			}
		}
		out = append(out, add)
	}
	return out
}

// joinScripts gives every grapheme the script of the run it is in: a common
// one that of the grapheme before it, or at the start of the line that of the
// first after it, and a closing bracket that of its opening one (UAX #24).
func joinScripts(rs []rune, graphemes []grapheme) {
	var last, first language.Script
	for i := range graphemes {
		g := &graphemes[i]
		if g.own != 0 {
			last = g.own
			if first == 0 {
				first = g.own
			}
		}
		g.script = last
	}
	if first == 0 {
		first = language.Common
	}
	var open []language.Script
	for i := range graphemes {
		g := &graphemes[i]
		if g.script == 0 {
			g.script = first
		}
		switch r := rs[g.from]; {
		case g.own != 0:
		case unicode.Is(unicode.Ps, r):
			open = append(open, g.script)
		case unicode.Is(unicode.Pe, r) && len(open) > 0:
			g.script, open = open[len(open)-1], open[:len(open)-1]
		}
	}
}

// complexScript reports whether text of the script is never set plainly, so
// that the common characters in a run of it are best taken from the run's
// font.
func complexScript(s language.Script) bool {
	switch s {
	case language.Latin, language.Greek, language.Cyrillic, language.Armenian, language.Georgian,
		language.Han, language.Hiragana, language.Katakana, language.Bopomofo, language.Hangul,
		language.Common:
		return false
	}
	return true
}

// chooseFonts gives every grapheme the first of the text's fonts that can
// show it. In a run of a complex script, a grapheme of common characters
// keeps the font of its neighbour when that has it, so that the run is not
// cut to pieces.
func (c *Context) chooseFonts(t *Text, rs []rune, graphemes []grapheme) error {
	// The letters first, whose fonts the others may then follow.
	for i := range graphemes {
		g := &graphemes[i]
		if g.own == 0 {
			continue
		}
		f, ok := c.fontFor(t, rs[g.from:g.to], g.own)
		if !ok {
			return c.refusal(t, rs[g.from:g.to], g.own)
		}
		g.font = f
	}
	// The nearest letter after each grapheme.
	next := make([]int, len(graphemes))
	for i, after := len(graphemes)-1, -1; i >= 0; i-- {
		next[i] = after
		if graphemes[i].own != 0 {
			after = i
		}
	}
	before := -1
	for i := range graphemes {
		g := &graphemes[i]
		if g.own != 0 {
			before = i
			continue
		}
		cs := rs[g.from:g.to]
		var candidates []*font.Font
		if complexScript(g.script) {
			for _, j := range []int{before, next[i]} {
				if j >= 0 && graphemes[j].script == g.script {
					candidates = append(candidates, graphemes[j].font)
				}
			}
		}
		chosen := false
		for _, f := range candidates {
			if c.takes(f, cs, language.Common) {
				g.font, chosen = f, true
				break
			}
		}
		if !chosen && complexScript(g.script) {
			// A font that can set the run's script.
			g.font, chosen = c.fontFor(t, cs, g.script)
		}
		if !chosen {
			g.font, chosen = c.fontFor(t, cs, language.Common)
		}
		if !chosen {
			return c.refusal(t, cs, language.Common)
		}
	}
	return nil
}

// fontFor returns the first of the text's fonts that takes the grapheme.
func (c *Context) fontFor(t *Text, cs []rune, script language.Script) (*font.Font, bool) {
	for i := -1; i < len(t.Fallback); i++ {
		if f := t.at(i); c.takes(f, cs, script) {
			return f, true
		}
	}
	return nil, false
}

// at returns the text's font i, counted from -1 for Font.
func (t *Text) at(i int) *font.Font {
	if i < 0 {
		return t.Font
	}
	return t.Fallback[i]
}

// shapingKey names what a font can set.
type shapingKey struct {
	font   *font.Font
	script language.Script
}

// canShape is Font.CanShape, asked once.
func (c *Context) canShape(f *font.Font, script language.Script) bool {
	k := shapingKey{f, script}
	can, known := c.shapes[k]
	if !known {
		can = f.CanShape(script.String())
		if c.shapes == nil {
			c.shapes = map[shapingKey]bool{}
		}
		c.shapes[k] = can
	}
	return can
}

// has reports whether a font, nil for Helvetica, has the character.
func has(f *font.Font, r rune) bool {
	if f == nil {
		_, ok := winAnsi(r)
		return ok
	}
	_, ok := f.Glyph(r)
	return ok
}

// lacking returns the first character of cs that shows something and that the
// font lacks.
func lacking(f *font.Font, cs []rune) (rune, bool) {
	for _, r := range cs {
		if !ignorable(r) && !has(f, r) {
			return r, true
		}
	}
	return 0, false
}

// covers reports whether a font has the grapheme's characters, or those of
// its composed form (NFC), which is what is then shown.
func covers(f *font.Font, cs []rune) bool {
	if _, lacks := lacking(f, cs); !lacks {
		return true
	}
	composed := norm.NFC.String(string(cs))
	if composed == string(cs) {
		return false
	}
	_, lacks := lacking(f, []rune(composed))
	return !lacks
}

// takes reports whether a font can set the grapheme cs: it has its
// characters and can set the script. Helvetica sets no script that takes
// shaping: it has none of their letters.
func (c *Context) takes(f *font.Font, cs []rune, script language.Script) bool {
	if !covers(f, cs) {
		return false
	}
	if f == nil {
		return true
	}
	if script != language.Common && !c.canShape(f, script) {
		return false
	}
	if _, lacks := lacking(f, cs); !lacks {
		return true
	}
	// The shaper composes the characters the font lacks, or it does not.
	return composes(f, cs, script)
}

// composes reports whether shaping the grapheme finds a glyph for all of it.
func composes(f *font.Font, cs []rune, script language.Script) bool {
	glyphs, err := f.Shape(cs, 0, len(cs), script.String(), false)
	if err != nil {
		return false
	}
	for _, g := range glyphs {
		if g.GID == 0 {
			return false
		}
	}
	return true
}

// refusal says why no font takes the grapheme cs.
func (c *Context) refusal(t *Text, cs []rune, script language.Script) error {
	var missing rune
	found := false
	for i := -1; i < len(t.Fallback); i++ {
		if covers(t.at(i), cs) {
			return fmt.Errorf("%w: script %s, %q", ErrScript, script, cs[0])
		}
	}
	// The first character no font has; when each has some, the first that
	// the first font lacks.
	for _, r := range cs {
		if ignorable(r) {
			continue
		}
		anywhere := false
		for i := -1; i < len(t.Fallback); i++ {
			anywhere = anywhere || has(t.at(i), r)
		}
		if !anywhere {
			missing, found = r, true
			break
		}
	}
	if !found {
		missing, _ = lacking(t.Font, cs)
	}
	return errNoGlyph(missing)
}
