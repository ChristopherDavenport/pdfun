package draw

import (
	"fmt"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/christopherdavenport/pdfun/font"
	"golang.org/x/text/unicode/norm"
)

// This file sets one line that needs more than a glyph a character: in
// clusters, each the glyphs of some of its characters, in the order they are
// shown in.

// drawn is a glyph of a line: the font that shows it (nil for Helvetica),
// its code there, a byte or a glyph index, where it lies from the pen and how
// far the pen then moves, all in thousandths of the font size.
type drawn struct {
	font          *font.Font
	code          uint16
	x, y, advance float64
}

// cluster is the characters from to to of a line, and the glyphs that show
// them, left to right. A cluster is never divided.
type cluster struct {
	from, to int
	glyphs   []drawn
	rtl      bool // the direction of its bidi level
}

// width returns how far the cluster moves the pen.
func (c cluster) width() float64 {
	w := 0.0
	for _, g := range c.glyphs {
		w += g.advance
	}
	return w
}

// isPlain reports whether a line of a paragraph of direction dir is set one
// glyph a character. A plain line with a character that shows nothing and
// that no font has is composed, which leaves it out rather than refusing it.
func (t *Text) isPlain(s string, dir Direction) bool {
	if dir == RightToLeft || !plain(s) {
		return false
	}
	for _, r := range s {
		if ignorable(r) {
			if _, err := t.glyph(r); err != nil {
				return false
			}
		}
	}
	return true
}

// set sets s, a line of a paragraph of direction dir, which is left to right
// or right to left.
func (c *Context) set(t *Text, s string, dir Direction) (line, error) {
	if t.isPlain(s, dir) {
		l, err := c.encode(t, s)
		l.dir = LeftToRight
		return l, err
	}
	return c.compose(t, s, dir)
}

// runes returns the characters of a line to compose, a tab read as a space,
// refusing what is refused in any line.
func runes(s string) ([]rune, error) {
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r == '\t':
			rs[i] = ' '
		case r == utf8.RuneError, unicode.IsControl(r), r == 0x2029:
			return nil, fmt.Errorf("text holds the control or invalid character %U", r)
		}
	}
	return rs, nil
}

// compose sets a line by its bidi levels, scripts and fonts (UAX #9, with the
// whole line resolved by itself in its paragraph's direction).
func (c *Context) compose(t *Text, s string, dir Direction) (line, error) {
	rs, err := runes(s)
	if err != nil {
		return line{}, err
	}
	segments, starts, err := c.itemize(t, rs, dir)
	if err != nil {
		return line{}, err
	}
	// The clusters of all segments, in the order of their characters.
	var clusters []cluster
	ends := make([]int, len(segments)) // of each segment's clusters
	for i, sg := range segments {
		if clusters, err = c.clusters(clusters, rs, starts, sg); err != nil {
			return line{}, err
		}
		ends[i] = len(clusters)
	}
	absorb(clusters)

	l := line{text: s, dir: dir, chars: rs, starts: starts}
	l.clusters = make([]cluster, 0, len(clusters))
	for _, i := range visualOrder(segments) {
		from := 0
		if i > 0 {
			from = ends[i-1]
		}
		part := clusters[from:ends[i]]
		for j := range part {
			cl := part[j]
			if segments[i].rtl() {
				cl = part[len(part)-1-j]
			}
			cl.rtl = segments[i].rtl()
			if len(cl.glyphs) > 0 {
				l.clusters = append(l.clusters, cl)
				l.width += cl.width()
			}
		}
	}
	return l, nil
}

// absorb gives the characters of each cluster without a glyph, such as a
// joiner's, to the cluster before it that has one, or else to the one after.
func absorb(clusters []cluster) {
	shown, pending := -1, -1
	for i := range clusters {
		switch cl := &clusters[i]; {
		case len(cl.glyphs) > 0:
			if pending >= 0 {
				cl.from, pending = pending, -1
			}
			shown = i
		case shown >= 0:
			clusters[shown].to = cl.to
		case pending < 0:
			pending = cl.from
		}
	}
}

// visualOrder returns the order in which the segments of a line stand, left
// to right (UAX #9, rule L2).
func visualOrder(segments []segment) []int {
	order := make([]int, len(segments))
	highest, lowestOdd := 0, 127
	for i, s := range segments {
		order[i] = i
		level := int(s.level)
		highest = max(highest, level)
		if level%2 == 1 {
			lowestOdd = min(lowestOdd, level)
		}
	}
	for level := highest; level >= lowestOdd; level-- {
		for i := 0; i < len(order); i++ {
			j := i
			for j < len(order) && int(segments[order[j]].level) >= level {
				j++
			}
			slices.Reverse(order[i:j])
			i = j
		}
	}
	return order
}

// clusters appends the segment's clusters, in the order of their characters,
// some of which may have no glyph.
func (c *Context) clusters(out []cluster, rs []rune, starts []bool, sg segment) ([]cluster, error) {
	if sg.font == nil || sg.direct {
		return byCharacter(out, rs, starts, sg)
	}
	return byShaping(out, rs, sg)
}

// mirrored pairs the characters of Windows-1252 that show their mirror image
// in right-to-left text.
var mirrored = map[rune]rune{
	'(': ')', ')': '(', '[': ']', ']': '[', '{': '}', '}': '{', '<': '>', '>': '<',
	'«': '»', '»': '«', '‹': '›', '›': '‹',
}

// byCharacter sets a segment one glyph a character: a direct one, and any of
// Helvetica's, whose right-to-left characters are mirrored here.
func byCharacter(out []cluster, rs []rune, starts []bool, sg segment) ([]cluster, error) {
	for from := sg.from; from < sg.to; {
		to := from + 1
		for to < sg.to && !starts[to] {
			to++
		}
		cs := rs[from:to]
		if _, lacks := lacking(sg.font, cs); lacks {
			// The composed form is what the font has: one cluster.
			var cl cluster
			cl.from, cl.to = from, to
			for _, r := range norm.NFC.String(string(cs)) {
				if g, ok := oneGlyph(sg, r); ok {
					cl.glyphs = append(cl.glyphs, g)
				} else if !ignorable(r) {
					return nil, errNoGlyph(r)
				}
			}
			out = append(out, cl)
		} else {
			for i, r := range cs {
				cl := cluster{from: from + i, to: from + i + 1}
				if g, ok := oneGlyph(sg, r); ok {
					cl.glyphs = []drawn{g}
				}
				out = append(out, cl)
			}
		}
		from = to
	}
	return out, nil
}

// oneGlyph returns the glyph that shows r in the segment: none for a
// character that shows nothing.
func oneGlyph(sg segment, r rune) (drawn, bool) {
	if ignorable(r) {
		return drawn{}, false
	}
	if sg.rtl() && sg.font == nil {
		if m, ok := mirrored[r]; ok {
			r = m
		}
	}
	if sg.font == nil {
		code, ok := winAnsi(r)
		return drawn{code: uint16(code), advance: float64(helveticaWidth(code))}, ok
	}
	gid, ok := sg.font.Glyph(r)
	return drawn{font: sg.font, code: gid, advance: float64(sg.font.Advance(gid)) * 1000 / float64(sg.font.UnitsPerEm())}, ok
}

// byShaping sets a segment as its font's layout tables say, with the rest of
// the line as context.
func byShaping(out []cluster, rs []rune, sg segment) ([]cluster, error) {
	glyphs, err := sg.font.Shape(rs, sg.from, sg.to, sg.script.String(), sg.rtl())
	if err != nil {
		return nil, fmt.Errorf("shaping with %s: %w", sg.font.Name(), err)
	}
	// The clusters start where the glyphs say, the first at the start.
	heads := make([]int, sg.to-sg.from) // 1 + the cluster starting at a character
	for _, g := range glyphs {
		heads[g.Cluster-sg.from] = 1
	}
	base := len(out)
	for i, head := range heads {
		if head > 0 || i == 0 {
			if n := len(out); n > base {
				out[n-1].to = sg.from + i
			}
			out = append(out, cluster{from: sg.from + i, to: sg.to})
			heads[i] = len(out)
		}
	}
	space, hasSpace := sg.font.Glyph(' ')
	scale := 1000 / float64(sg.font.UnitsPerEm())
	for _, g := range glyphs {
		cl := &out[heads[g.Cluster-sg.from]-1]
		cs := rs[cl.from:cl.to]
		// The shaper shows the space, without an advance, for a character
		// that shows nothing; that is left out.
		if hasSpace && g.GID == space && g.Advance == 0 && slices.ContainsFunc(cs, ignorable) {
			continue
		}
		if g.GID == 0 {
			if !slices.ContainsFunc(cs, func(r rune) bool { return !ignorable(r) }) {
				continue
			}
			r, lacks := lacking(sg.font, cs)
			if !lacks {
				r = cs[0]
			}
			return nil, errNoGlyph(r)
		}
		cl.glyphs = append(cl.glyphs, drawn{
			font: sg.font, code: g.GID,
			x: float64(g.X) * scale, y: float64(g.Y) * scale, advance: float64(g.Advance) * scale,
		})
	}
	return out, nil
}
