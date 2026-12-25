package draw

import (
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/ChristopherDavenport/pdfun/font"
	"golang.org/x/text/unicode/norm"
)

// This file writes the operators that show a line, and keeps what a reader
// who copies or searches the text gets for it. A glyph that always stands for
// the same characters is mapped to them by the font's ToUnicode map (ISO
// 32000-2, 9.10.3); where that cannot say what is shown, the glyphs are
// marked with the characters as their /ActualText (14.9.4). The clusters are
// shown in the order they lie in, left to right, and the characters that mark
// content are in their own order.

// binding is what a used glyph of an embedded font stands for.
type binding struct {
	text string // its characters; "" while no ToUnicode entry says
	// shaped says that a composed line bound it, so that a plain line that
	// means something else by the glyph has to say so.
	shaped bool
}

// maxBound bounds the characters one glyph is mapped to.
const maxBound = 32

// show appends the operators that show the line, from where the text line
// matrix is.
func (f *Form) show(l line, size float64) {
	if l.clusters == nil && f.c.conflicts(l) {
		l = l.asClusters()
	}
	if l.clusters == nil {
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
		return
	}
	s := shower{f: f, size: size, rise: "0"}
	clusters := l.clusters
	// A line turned right to left that has no right-to-left character, as
	// Latin in a forced direction, is read from the left by those who take it
	// apart, who would get its words and brackets in the order they lie in.
	// It is marked as a whole with the text it was set from.
	if slices.ContainsFunc(clusters, func(c cluster) bool { return c.rtl }) && !HasRightToLeft(meant(l.chars)) {
		s.leftToRight(l, clusters, 0, true)
		clusters = nil
	}
	origin := 0.0 // where the next cluster starts
	for i := 0; i < len(clusters); {
		if cl := clusters[i]; cl.rtl {
			s.rightToLeft(l, cl, origin)
			origin += cl.width()
			i++
			continue
		}
		// A word of left-to-right clusters, or one space.
		j := i + 1
		for !l.space(clusters[i]) && j < len(clusters) && !clusters[j].rtl && !l.space(clusters[j]) {
			j++
		}
		s.leftToRight(l, clusters[i:j], origin, false)
		for _, cl := range clusters[i:j] {
			origin += cl.width()
		}
		i = j
	}
	s.flush()
	if s.rise != "0" {
		f.content = append(f.content, " 0 Ts"...)
	}
}

// space reports whether the cluster shows white space.
func (l *line) space(cl cluster) bool {
	for _, r := range l.chars[cl.from:cl.to] {
		if !unicode.IsSpace(r) && !ignorable(r) {
			return false
		}
	}
	return true
}

// moved reports whether a glyph of the cluster lies away from the pen.
func moved(cl cluster) bool {
	return slices.ContainsFunc(cl.glyphs, func(g drawn) bool { return g.x != 0 || g.y != 0 })
}

// The operators are chosen for what pdftotext and mutool make of them, which
// the specification does not settle. Both take the characters of a marked
// left-to-right word as they are. In right-to-left text they disagree on the
// order of several characters that share a place (pdftotext takes them in the
// order shown, mutool in their own), so there nothing is marked with more than
// one character; and they place marked characters by the glyphs, mutool by
// the first and pdftotext from the first to the end of the last.

// leftToRight shows a word of left-to-right clusters. When the font's map says
// what each of its glyphs stands for, and they lie one after another, that is
// all; else the word as a whole is marked with its characters, since readers
// who take text apart by the places of its glyphs would break it where
// glyphs move. It is marked too when the caller says so.
func (s *shower) leftToRight(l line, word []cluster, origin float64, marked bool) {
	for _, cl := range word {
		_, needs := s.actual(l, cl)
		marked = marked || needs || moved(cl)
	}
	s.want = origin
	if marked {
		var text strings.Builder
		byStart := slices.Clone(word)
		slices.SortFunc(byStart, func(a, b cluster) int { return a.from - b.from })
		for _, cl := range byStart {
			text.WriteString(meant(l.chars[cl.from:cl.to]))
		}
		s.begin(text.String())
	}
	end := origin
	for _, cl := range word {
		for _, g := range cl.glyphs {
			s.glyph(g)
		}
		end += cl.width()
	}
	if marked {
		// pdftotext takes marked content to reach to the end of its last
		// glyph, which a mark placed back over its letter does not: it
		// would then break the word there.
		if math.Abs(s.pen-end) >= 0.5 {
			space, spaceWidth := s.spaceOf(word[len(word)-1].glyphs[0].font)
			s.want = end - spaceWidth
			s.glyph(space)
		}
		s.end()
	}
}

// rightToLeft shows a right-to-left cluster. When it is one glyph that stands
// for one character, the font's map says so. Else it is marked a character at
// a time, from its last to its first as they lie, each over its share of the
// cluster's width, with the glyphs in the first share shown.
func (s *shower) rightToLeft(l line, cl cluster, origin float64) {
	text, needs := s.actual(l, cl)
	rs := []rune(text)
	whole := len(cl.glyphs) == 1 && !moved(cl) && cl.glyphs[0].advance > 0 // fills its place
	if len(rs) == 0 || len(rs) == 1 && whole && !needs {
		s.want = origin
		for _, g := range cl.glyphs {
			s.glyph(g)
		}
		return
	}
	space, spaceWidth := s.spaceOf(cl.glyphs[0].font)
	share := cl.width() / float64(len(rs))
	for k := range rs {
		s.begin(string(rs[len(rs)-1-k]))
		if k == 0 {
			s.baseFirst(cl, origin, space)
		} else {
			s.want = origin + float64(k)*share
			s.glyph(space)
		}
		// A space that takes no room marks where the share ends.
		if len(rs) > 1 || !whole {
			s.want = origin + float64(k+1)*share - spaceWidth
			s.glyph(space)
		}
		s.end()
	}
}

// baseFirst shows the glyphs of a cluster that starts at origin, the widest
// first, after a space when that one does not lie at the cluster's start.
func (s *shower) baseFirst(cl cluster, origin float64, space drawn) {
	base := 0
	at := make([]float64, len(cl.glyphs))
	pen := origin
	for i, g := range cl.glyphs {
		at[i] = pen
		pen += g.advance
		if g.advance > cl.glyphs[base].advance {
			base = i
		}
	}
	if g := cl.glyphs[base]; g.x != 0 || g.y != 0 || at[base] != origin {
		s.want = origin
		s.glyph(space)
	}
	s.want = at[base]
	s.glyph(cl.glyphs[base])
	for i, g := range cl.glyphs {
		if i != base {
			s.want = at[i]
			s.glyph(g)
		}
	}
}

// spaceOf returns the space of a font as a glyph that takes no room, and its
// width: Helvetica's for Helvetica and for a font without a space.
func (s *shower) spaceOf(f *font.Font) (drawn, float64) {
	var gid uint16
	ok := false
	if f != nil {
		gid, ok = f.Glyph(' ')
	}
	if !ok {
		return drawn{code: ' '}, float64(helveticaWidth(' '))
	}
	e := s.f.c.face(f)
	if e.used[gid].text == "" {
		e.used[gid] = binding{text: " "}
	}
	return drawn{font: f, code: gid}, float64(f.Advance(gid)) * 1000 / float64(f.UnitsPerEm())
}

// begin starts content that stands for the text.
func (s *shower) begin(text string) {
	s.flush()
	s.f.content = fmt.Appendf(s.f.content, " /Span <</ActualText <%s>>> BDC", textString(text))
}

// end ends content that begin started.
func (s *shower) end() {
	s.flush()
	s.f.content = append(s.f.content, " EMC"...)
}

// conflicts reports whether a plain line shows a glyph that a composed line
// has mapped to other characters.
func (c *Context) conflicts(l line) bool {
	rs := []rune(l.text)
	i := 0
	for _, r := range l.runs {
		if r.face == nil {
			i += len(r.codes)
			continue
		}
		for j := 0; j+1 < len(r.codes); j, i = j+2, i+1 {
			b := r.face.used[uint16(r.codes[j])<<8|uint16(r.codes[j+1])]
			if b.shaped && i < len(rs) && b.text != string(rs[i]) && !(rs[i] == '\t' && b.text == " ") {
				return true
			}
		}
	}
	return false
}

// asClusters returns a plain line as a composed one of one character a
// cluster.
func (l line) asClusters() line {
	l.chars = []rune(strings.ReplaceAll(l.text, "\t", " "))
	i := 0
	for _, r := range l.runs {
		var f *font.Font
		step := 1
		if r.face != nil {
			f, step = r.face.font, 2
		}
		for j := 0; j < len(r.codes); j, i = j+step, i+1 {
			g := drawn{font: f, code: uint16(r.codes[j])}
			if f != nil {
				g.code = g.code<<8 | uint16(r.codes[j+1])
				g.advance = float64(f.Advance(g.code)) * 1000 / float64(f.UnitsPerEm())
			} else {
				g.advance = float64(helveticaWidth(r.codes[j]))
			}
			l.clusters = append(l.clusters, cluster{from: i, to: i + 1, glyphs: []drawn{g}})
		}
	}
	return l
}

// meant returns the characters a cluster stands for: its own, composed (NFC),
// without those that only say which way text runs.
func meant(rs []rune) string {
	s := string(rs)
	if strings.ContainsFunc(s, directionControl) {
		s = strings.Map(func(r rune) rune {
			if directionControl(r) {
				return -1
			}
			return r
		}, s)
	}
	return norm.NFC.String(s)
}

// shower writes the glyphs of one composed line, keeping track of the pen:
// where the font's widths have taken it and where the glyphs are to be, both
// in thousandths of the size from the start of the line, so that rounding
// never adds up.
type shower struct {
	f         *Form
	size      float64
	name      string // of the font that is set
	rise      string // the text rise that is set
	pen, want float64
	codes     []byte // of the string being collected
	items     []byte // of the TJ array being collected
	adjusted  bool   // items holds a number
}

// actual records what the cluster's glyphs stand for, and returns the
// cluster's characters when they have to be written with them.
func (s *shower) actual(l line, cl cluster) (string, bool) {
	text := meant(l.chars[cl.from:cl.to])
	// The characters of Windows-1252 say what Helvetica shows.
	if cl.glyphs[0].font == nil {
		var shown strings.Builder
		for _, g := range cl.glyphs {
			shown.WriteRune(winAnsiRune(byte(g.code)))
		}
		return text, shown.String() != text
	}
	e := s.f.c.face(cl.glyphs[0].font)
	for _, g := range cl.glyphs {
		if _, seen := e.used[g.code]; !seen {
			e.used[g.code] = binding{}
		}
	}
	if len(cl.glyphs) != 1 {
		return text, true
	}
	gid := cl.glyphs[0].code
	switch b := e.used[gid]; {
	case b.text == text:
		return text, false
	case b.text == "" && bindable(e.font, gid, text):
		nominal, ok := nominalOf(e.font, text)
		e.used[gid] = binding{text: text, shaped: !ok || nominal != gid}
		return text, false
	}
	return text, true
}

// nominalOf returns the glyph the font's character map gives the text, when
// it is one character.
func nominalOf(f *font.Font, text string) (uint16, bool) {
	rs := []rune(text)
	if len(rs) != 1 {
		return 0, false
	}
	return f.Glyph(rs[0])
}

// bindable reports whether the glyph may stand for the text wherever it is
// shown. A glyph the character map gives a character must not be taken to
// mean another, as the space, a mirrored bracket or a part of a ligature
// would be: only a letter, mark or digit that takes another form, and the
// characters a glyph joins, are its own.
func bindable(f *font.Font, gid uint16, text string) bool {
	rs := []rune(text)
	if len(rs) == 0 || len(rs) > maxBound || slices.ContainsFunc(rs, ignorable) {
		return false
	}
	if space, ok := f.Glyph(' '); ok && gid == space && text != " " {
		return false
	}
	if len(rs) == 1 {
		nominal, ok := f.Glyph(rs[0])
		return ok && nominal == gid || unicode.In(rs[0], unicode.L, unicode.M, unicode.N)
	}
	for _, r := range rs {
		if nominal, ok := f.Glyph(r); ok && nominal == gid {
			return false
		}
	}
	return true
}

// glyph shows the next glyph of the line.
func (s *shower) glyph(g drawn) {
	name := "F0"
	var e *embedded
	if g.font != nil {
		e = s.f.c.face(g.font)
		name = e.name()
	}
	rise := num(g.y * s.size / 1000)
	if name != s.name || rise != s.rise {
		s.flush()
		if name != s.name {
			if e != nil {
				use(&s.f.fonts, resource{name: name, ref: e.ref})
			} else {
				use(&s.f.fonts, resource{name: name, ref: s.f.c.helvetica()})
			}
			s.f.content = fmt.Appendf(s.f.content, " /%s %s Tf", name, num(s.size))
			s.name = name
		}
		if rise != s.rise {
			s.f.content = fmt.Appendf(s.f.content, " %s Ts", rise)
			s.rise = rise
		}
	}
	// A number of a TJ array moves the pen back by that many thousandths.
	if back := s.pen - (s.want + g.x); math.Abs(back) >= 0.5 {
		back = math.Round(back*100) / 100
		s.items = fmt.Appendf(s.closeString(), "%s", num(back))
		s.adjusted = true
		s.pen -= back
	}
	if g.font != nil {
		s.codes = append(s.codes, byte(g.code>>8), byte(g.code))
		// The width the font's /W entry gives.
		w := float64(g.font.Advance(g.code)) * 1000 / float64(g.font.UnitsPerEm())
		s.pen += math.Round(w*1e4) / 1e4
	} else {
		s.codes = append(s.codes, byte(g.code))
		s.pen += float64(helveticaWidth(byte(g.code)))
	}
	s.want += g.advance
}

// closeString ends the string being collected and returns the array's items.
func (s *shower) closeString() []byte {
	if len(s.codes) > 0 {
		s.items = fmt.Appendf(s.items, "<%s>", hex.EncodeToString(s.codes))
		s.codes = s.codes[:0]
	}
	return s.items
}

// flush writes the glyphs collected.
func (s *shower) flush() {
	items := s.closeString()
	switch {
	case len(items) == 0:
		return
	case s.adjusted:
		s.f.content = fmt.Appendf(s.f.content, " [%s] TJ", items)
	default:
		s.f.content = fmt.Appendf(s.f.content, " %s Tj", items)
	}
	s.items, s.adjusted = s.items[:0], false
}

// textString returns s as the hexadecimal digits of a PDF text string in
// UTF-16BE, with its byte order mark.
func textString(s string) []byte {
	b := []byte("FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		b = fmt.Appendf(b, "%04X", u)
	}
	return b
}
