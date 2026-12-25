package draw

import (
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/testfonts"
	"github.com/go-text/typesetting/language"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/text/unicode/norm"
)

// allFonts are Go Regular and the test fonts of the complex scripts, parsed.
type allFonts struct {
	latin, arabic, hebrew, devanagari, tamil, thai, sinhala, khmer, myanmar *font.Font
}

func parseAll(t testing.TB) allFonts {
	t.Helper()
	parse := func(b []byte) *font.Font {
		f, err := font.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	return allFonts{
		parse(goregular.TTF), parse(testfonts.Arabic()), parse(testfonts.Hebrew()), parse(testfonts.Devanagari()),
		parse(testfonts.Tamil()), parse(testfonts.Thai()), parse(testfonts.Sinhala()), parse(testfonts.Khmer()), parse(testfonts.Myanmar()),
	}
}

func (a allFonts) fallbacks() []*font.Font {
	return []*font.Font{a.arabic, a.hebrew, a.devanagari, a.tamil, a.thai, a.sinhala, a.khmer, a.myanmar}
}

// samples are lines of every script, alone and mixed.
var samples = []string{
	"محمد", "مُحَمَّد", "لا", "السلام عليكم", "علی\u200cرضا", "پروین گلچین", "إبراهيم الأسد", "(علي)", "بتاريخ ٢٠٢٦", "العقد رقم 2026/12", "مـــحمد",
	"שלום", "שָׁלוֹם עֲלֵיכֶם", "משה לוי (מנהל)", "בן־גוריון",
	"श्रीनिवास कृष्णमूर्ति", "हर्षवर्धन", "र्\u200dया क्\u200cष", "हिन्दी में लिखा",
	"கார்த்திக் பொன்னம்பலம்", "கொலம்போ ஸ்ரீ", "ශ්\u200dරී ලංකා", "น้ำ ที่นี่ ยิ่งลักษณ์", "ខ្មែរ ស្រី ភ្នំពេញ", "မြန်မာ သင်္ဘော",
	"Zoë محمد (2026) שלום", "שלום Ada 42 عالم", "Zoe\u0301 Mu\u0308ller", "Ada (שלום) Lovelace",
}

// compose sets s as a composed line, whether it needs it or not.
func compose(t testing.TB, tx Text, s string) line {
	t.Helper()
	l, err := measurer().compose(&tx, s, resolve(tx.Direction, s))
	if err != nil {
		t.Fatalf("%+q: %v", s, err)
	}
	return l
}

// visual returns the characters the glyphs of a line stand for, left to
// right, for fonts that give a character one glyph of its own.
func visual(t testing.TB, s string, l line) string {
	t.Helper()
	candidates := []rune(s)
	for _, r := range s {
		if m, ok := mirrored[r]; ok {
			candidates = append(candidates, m)
		}
	}
	var out []rune
	for _, cl := range l.clusters {
		for _, g := range cl.glyphs {
			i := slices.IndexFunc(candidates, func(r rune) bool {
				gid, ok := g.font.Glyph(r)
				return ok && gid == g.code
			})
			if i < 0 {
				t.Fatalf("%q: glyph %d stands for none of its characters", s, g.code)
			}
			out = append(out, candidates[i])
		}
	}
	return string(out)
}

func TestVisualOrder(t *testing.T) {
	a := parseAll(t)
	tx := Text{Font: a.latin, Fallback: []*font.Font{a.hebrew}}
	for _, tt := range []struct {
		name, s, want string
		dir           Direction
	}{
		{"left to right", "abc אבג def", "abc גבא def", Auto},
		{"right to left", "abc אבג def", "def גבא abc", RightToLeft},
		{"auto right to left", "אב abc", "abc בא", Auto},
		{"a number between", "abc אבג 123 דה xyz", "abc הד 123 גבא xyz", LeftToRight},
		{"a number in right to left", "אב 12.5 גד", "דג 12.5 בא", Auto},
		{"brackets of the paragraph", "a (אבג) b", "a (גבא) b", LeftToRight},
		{"brackets mirrored", "אב (גד)", "(דג) בא", Auto},
		{"an isolate", "a \u2067b! אב\u2069 c", "a בא !b c", LeftToRight},
		{"an isolate does not say the direction", "\u2068אב\u2069 abc", "בא abc", Auto},
		{"an override", "a\u202eabc\u202cd", "acbad", Auto},
		{"trailing space", "abc אבג ", "abc גבא ", Auto},
		{"a forced plain line", "Hi!", "!Hi", RightToLeft},
		{"neutrals between", "אב - גד", "דג - בא", Auto},
	} {
		tx.Direction = tt.dir
		if got := visual(t, tt.s, compose(t, tx, tt.s)); got != tt.want {
			t.Errorf("%s: %+q shows %q, want %q", tt.name, tt.s, got, tt.want)
		}
	}
}

// fontsOf returns, for each cluster of a line in visual order, its
// characters and font.
func fontsOf(t testing.TB, tx Text, s string) (chars []string, fonts []*font.Font) {
	t.Helper()
	l := compose(t, tx, s)
	for _, cl := range l.clusters {
		chars = append(chars, string(l.chars[cl.from:cl.to]))
		fonts = append(fonts, cl.glyphs[0].font)
	}
	return chars, fonts
}

func TestFallbackChain(t *testing.T) {
	a := parseAll(t)
	tx := Text{Font: a.latin, Fallback: []*font.Font{a.arabic, a.hebrew, a.devanagari}, Direction: LeftToRight}
	chars, fonts := fontsOf(t, tx, "Ada محمد שלום नमस्ते 42")
	for i, c := range chars {
		var want *font.Font
		switch r := []rune(c)[0]; {
		case unicode.Is(unicode.Arabic, r):
			want = a.arabic
		case unicode.Is(unicode.Hebrew, r):
			want = a.hebrew
		case unicode.Is(unicode.Devanagari, r):
			want = a.devanagari
		case unicode.IsLetter(r):
			want = a.latin
		default:
			continue // common characters follow their neighbours
		}
		if fonts[i] != want {
			t.Errorf("%q is set in %s, want %s", c, fonts[i].Name(), want.Name())
		}
	}
}

func TestCommonCharactersKeepTheRunsFont(t *testing.T) {
	a := parseAll(t)
	tx := Text{Font: a.latin, Fallback: []*font.Font{a.arabic}}
	// Go Regular has the space, the digits and the full stop too, and alone
	// the brackets.
	chars, fonts := fontsOf(t, tx, "محمد (12) سلام.")
	for i, f := range fonts {
		want := a.arabic
		if _, ok := a.arabic.Glyph([]rune(chars[i])[0]); !ok {
			want = a.latin
		}
		if f != want {
			t.Errorf("%q in an Arabic line is set in %s", chars[i], f.Name())
		}
	}
	// In a Latin run they stay where a Latin line takes them.
	chars, fonts = fontsOf(t, tx, "Ada (b) محمد")
	for i, c := range chars {
		arabic := strings.ContainsFunc(c, func(r rune) bool { return unicode.Is(unicode.Arabic, r) })
		if !arabic && c != " " && fonts[i] != a.latin {
			t.Errorf("%q is set in %s", c, fonts[i].Name())
		}
	}
}

func TestFontByGrapheme(t *testing.T) {
	a := parseAll(t)
	// Go Regular has the digit and not the Arabic mark on it: the whole
	// grapheme comes from the font that has both.
	tx := Text{Font: a.latin, Fallback: []*font.Font{a.arabic}}
	_, fonts := fontsOf(t, tx, "1\u064e")
	for _, f := range fonts {
		if f != a.arabic {
			t.Errorf("part of a grapheme is set in %s", f.Name())
		}
	}
	tx.Fallback = nil
	_, err := Break(Text{Lines: []string{"1\u064e"}, Font: a.latin, Size: 10}, 100)
	if err == nil || !strings.Contains(err.Error(), "'\u064e'") {
		t.Errorf("error = %v, want one that names the mark", err)
	}
}

func TestComposedForm(t *testing.T) {
	a := parseAll(t)
	gid, _ := a.latin.Glyph('é')
	for _, tt := range []struct {
		name string
		font *font.Font
		want uint16
	}{{"Helvetica", nil, 0xe9}, {"a font", a.latin, gid}} {
		tx := Text{Font: tt.font}
		l := compose(t, tx, "e\u0301")
		if len(l.clusters) != 1 || len(l.clusters[0].glyphs) != 1 || l.clusters[0].glyphs[0].code != tt.want {
			t.Errorf("%s: %+v, want the one glyph %d", tt.name, l.clusters, tt.want)
		}
		plain, err := measurer().set(&tx, "é", LeftToRight)
		if err != nil {
			t.Fatal(err)
		}
		if math.Abs(plain.width-l.width) > 1e-9 {
			t.Errorf("%s: width %v decomposed, %v composed", tt.name, l.width, plain.width)
		}
	}
}

func TestIgnorablesShowNothing(t *testing.T) {
	a := parseAll(t)
	// None of these has a glyph in Helvetica; most have none in Go Regular.
	const marks = "\u200c\u200d\u2067\u2069\u034f\ufe0f\u202b\u202c"
	for _, f := range []*font.Font{nil, a.latin, a.arabic} {
		s := "1" + marks + "2"
		tx := Text{Font: f}
		got := compose(t, tx, s)
		want := compose(t, tx, "12")
		if got.width != want.width || len(got.clusters) != len(want.clusters) {
			t.Errorf("width %v in %d clusters, want %v in %d", got.width, len(got.clusters), want.width, len(want.clusters))
		}
		if only := compose(t, tx, marks); only.width != 0 || len(only.clusters) != 0 {
			t.Errorf("marks alone: width %v, %d clusters", only.width, len(only.clusters))
		}
	}
}

func TestControlsRefused(t *testing.T) {
	a := parseAll(t)
	for _, s := range []string{"אב\ncd", "אב\x01", "אב\u2029cd", "אב\ufffd"} {
		_, err := Break(Text{Lines: []string{s}, Font: a.hebrew, Size: 10}, 100)
		if err == nil || !strings.Contains(err.Error(), "control or invalid character") {
			t.Errorf("%+q: %v", s, err)
		}
	}
}

// shownGlyph is a glyph as a content stream places it: x from the start of
// its line and y above its baseline, in thousandths of the size.
type shownGlyph struct {
	font *embedded // nil for Helvetica
	code uint16
	x, y float64
}

// shownUnit is a glyph, or content marked with its text.
type shownUnit struct {
	marked bool
	text   string
	glyphs []shownGlyph
}

var token = regexp.MustCompile(`/Span <</ActualText <([0-9A-F]+)>>> BDC|<([0-9a-f]*)>|\[|\]|/\S+|-?[0-9.]+|\S+`)

// units reads the lines of the text content of a form drawn by c, taking the
// pen where the fonts' widths take it.
func units(t testing.TB, c *Context, content []byte) [][]shownUnit {
	t.Helper()
	byName := map[string]*embedded{}
	for _, e := range c.fonts {
		byName["/"+e.name()] = e
	}
	var (
		out   [][]shownUnit
		cur   *shownUnit
		face  *embedded
		pen   float64
		rise  float64 // in points
		size  float64
		array bool
		last  []string
		items []string
	)
	show := func(s string) {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		step := 2
		if face == nil {
			step = 1
		}
		for i := 0; i+step <= len(b); i += step {
			g := shownGlyph{font: face, code: uint16(b[i]), x: pen, y: rise * 1000 / size}
			if face == nil {
				pen += float64(helveticaWidth(b[i]))
			} else {
				g.code = g.code<<8 | uint16(b[i+1])
				pen += float64(face.font.Advance(g.code)) * 1000 / float64(face.font.UnitsPerEm())
			}
			line := &out[len(out)-1]
			if cur != nil {
				cur.glyphs = append(cur.glyphs, g)
			} else {
				*line = append(*line, shownUnit{glyphs: []shownGlyph{g}})
			}
		}
	}
	for _, m := range token.FindAllStringSubmatch(string(content), -1) {
		switch tok := m[0]; {
		case m[1] != "":
			b, _ := hex.DecodeString(m[1])
			u := make([]uint16, len(b)/2-1)
			for i := range u {
				u[i] = uint16(b[2*i+2])<<8 | uint16(b[2*i+3])
			}
			cur = &shownUnit{marked: true, text: string(utf16.Decode(u))}
		case tok == "EMC":
			out[len(out)-1] = append(out[len(out)-1], *cur)
			cur = nil
		case tok == "[":
			array, items = true, nil
		case tok == "]":
			array = false
		case array:
			items = append(items, tok)
		case tok == "TJ":
			for _, item := range items {
				if s, ok := strings.CutPrefix(item, "<"); ok {
					show(strings.TrimSuffix(s, ">"))
					continue
				}
				v, err := strconv.ParseFloat(item, 64)
				if err != nil {
					t.Fatal(err)
				}
				pen -= v
			}
		case tok == "Tj":
			show(strings.Trim(last[len(last)-1], "<>"))
		case tok == "Tf":
			face = byName[last[len(last)-2]]
			size, _ = strconv.ParseFloat(last[len(last)-1], 64)
		case tok == "Ts":
			rise, _ = strconv.ParseFloat(last[len(last)-1], 64)
		case tok == "Td":
			out, pen = append(out, nil), 0
		default:
			last = append(last, tok)
		}
	}
	return out
}

// extracted returns what each unit of a line stands for, checking that every
// glyph that is not marked is mapped.
func extracted(t testing.TB, line []shownUnit) []string {
	t.Helper()
	var out []string
	for _, u := range line {
		switch {
		case u.marked:
			out = append(out, u.text)
		case u.glyphs[0].font == nil:
			out = append(out, string(winAnsiRune(byte(u.glyphs[0].code))))
		default:
			b := u.glyphs[0].font.used[u.glyphs[0].code]
			if b.text == "" {
				t.Fatalf("glyph %d is shown without a mapping or marked content", u.glyphs[0].code)
			}
			out = append(out, b.text)
		}
	}
	return out
}

// drawText draws tx in a form of c and returns the content.
func drawText(t testing.TB, c *Context, tx Text, box [4]float64) ([]byte, error) {
	f := c.Form(box[2], box[3])
	err := f.Text(tx, box)
	return f.content, err
}

// drawnLine draws one line and returns its units.
func drawnLine(t testing.TB, c *Context, tx Text, s string) []shownUnit {
	t.Helper()
	tx.Lines, tx.Size = []string{s}, 10
	content, err := drawText(t, c, tx, textBox)
	if err != nil {
		t.Fatalf("%+q: %v", s, err)
	}
	lines := units(t, c, content)
	if len(lines) != 1 {
		t.Fatalf("%+q: %d lines", s, len(lines))
	}
	return lines[0]
}

// TestExtraction checks what the glyphs and marked content of each sample
// stand for: all its characters, in their order where the line runs one way.
func TestExtraction(t *testing.T) {
	a := parseAll(t)
	clean := func(s string) string {
		return norm.NFC.String(strings.Map(func(r rune) rune {
			if directionControl(r) {
				return -1
			}
			return r
		}, s))
	}
	sorted := func(s string) string {
		r := []rune(s)
		slices.Sort(r)
		return string(r)
	}
	_, u := document(t)
	c := New(u)
	tx := Text{Font: a.latin, Fallback: a.fallbacks()}
	for _, s := range samples {
		parts := extracted(t, drawnLine(t, c, tx, s))
		rtl := resolve(Auto, s) == RightToLeft
		if rtl {
			slices.Reverse(parts)
		}
		got := norm.NFC.String(strings.Join(parts, ""))
		mixed := rtl && strings.ContainsFunc(s, func(r rune) bool { return unicode.IsDigit(r) || unicode.Is(unicode.Latin, r) }) ||
			!rtl && strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Arabic, r) || unicode.Is(unicode.Hebrew, r) })
		want := clean(s)
		if mixed {
			// Parts of the other direction lie in another order.
			got, want = sorted(got), sorted(want)
		}
		if got != want {
			t.Errorf("%+q stands for %+q", s, got)
		}
	}
}

func TestExtractionChoices(t *testing.T) {
	a := parseAll(t)
	_, u := document(t)
	c := New(u)
	tx := Text{Font: a.latin, Fallback: []*font.Font{a.hebrew, a.thai, a.arabic}}
	describe := func(s string) string {
		var out []string
		line := drawnLine(t, c, tx, s)
		for i, text := range extracted(t, line) {
			kind := "mapped"
			if line[i].marked {
				kind = "marked"
			}
			out = append(out, fmt.Sprintf("%s %+q", kind, text))
		}
		return strings.Join(out, ", ")
	}
	for _, tt := range []struct{ s, want string }{
		// One glyph a letter: the font's map says it all.
		{"אב", `mapped "\u05d1", mapped "\u05d0"`},
		// A mark on a letter: a character at a time, the mark first as it lies.
		{"בָ", `marked "\u05b8", marked "\u05d1"`},
		// Parentheses are mirrored: the glyph of the other one does not
		// stand for this one.
		{"(א)", `marked ")", mapped "\u05d0", marked "("`},
		// A left-to-right word with a mark that moves is marked whole.
		{"ที่", `marked "\u0e17\u0e35\u0e48"`},
		// Plain words in a composed line are mapped.
		{"Ab א", `mapped "A", mapped "b", mapped " ", mapped "\u05d0"`},
	} {
		if got := describe(tt.s); got != tt.want {
			t.Errorf("%+q: %s, want %s", tt.s, got, tt.want)
		}
	}
	// The mirrored glyph was not bound to the bracket it showed.
	gid, _ := a.hebrew.Glyph(')')
	if b := c.fonts[a.hebrew].used[gid]; b.text != "" {
		t.Errorf("the glyph of ) stands for %q", b.text)
	}
}

// TestShapedBindingThenPlain: a glyph a composed line has mapped to other
// characters is marked where a plain line shows it.
func TestShapedBindingThenPlain(t *testing.T) {
	a := parseAll(t)
	_, u := document(t)
	c := New(u)
	gid, _ := a.latin.Glyph('b')
	c.face(a.latin).used[gid] = binding{text: "zz", shaped: true}
	line := drawnLine(t, c, Text{Font: a.latin}, "abc")
	// The word it is in is marked whole.
	if got := extracted(t, line); len(got) != 1 || got[0] != "abc" || !line[0].marked {
		t.Errorf("units %q, want the word abc marked", got)
	}
}

// checkPlaces checks that the content puts every glyph where the clusters of
// the line have it.
func checkPlaces(t testing.TB, c *Context, l line, content []byte) {
	t.Helper()
	var want []float64
	x := 0.0
	for _, cl := range l.clusters {
		for _, g := range cl.glyphs {
			want = append(want, x+g.x)
			x += g.advance
		}
	}
	if math.Abs(x-l.width) > 1e-6 {
		t.Errorf("%q: the glyphs are %v wide, the line %v", l.text, x, l.width)
	}
	var got []float64
	spaces := 0
	for _, u := range units(t, c, content)[0] {
		for _, g := range u.glyphs {
			got = append(got, g.x)
		}
	}
	// The content shows the glyphs, in another order within a cluster, and
	// spaces that only mark places.
	slices.Sort(got)
	for _, w := range want {
		i, _ := slices.BinarySearch(got, w-0.6)
		if i == len(got) || got[i] > w+0.6 {
			t.Errorf("%q: no glyph at %v of %v", l.text, w, got)
			return
		}
		got = slices.Delete(got, i, i+1)
		spaces++
	}
}

// checkLine checks what holds of every composed line: each character is in
// one cluster, unless nothing shows.
func checkLine(t testing.TB, l line) {
	t.Helper()
	if len(l.clusters) == 0 {
		return
	}
	seen := make([]int, len(l.chars))
	for _, cl := range l.clusters {
		if len(cl.glyphs) == 0 || cl.from >= cl.to {
			t.Fatalf("%+q: cluster %+v", l.text, cl)
		}
		for i := cl.from; i < cl.to; i++ {
			seen[i]++
		}
	}
	for i, n := range seen {
		// Direction controls in a run of their own may be in none.
		if n > 1 || n == 0 && !ignorable(l.chars[i]) {
			t.Fatalf("%+q: character %d is in %d clusters", l.text, i, n)
		}
	}
}

func TestPlaces(t *testing.T) {
	a := parseAll(t)
	_, u := document(t)
	c := New(u)
	tx := Text{Font: a.latin, Fallback: a.fallbacks(), Size: 10}
	for _, s := range samples {
		l, err := c.set(&tx, s, resolve(Auto, s))
		if err != nil {
			t.Fatal(err)
		}
		if l.clusters == nil {
			continue
		}
		checkLine(t, l)
		tx.Lines = []string{s}
		content, err := drawText(t, c, tx, textBox)
		if err != nil {
			t.Fatal(err)
		}
		checkPlaces(t, c, l, content)
	}
}

// sameLine reports whether two lines show the same.
func sameLine(a, b line) bool {
	return a.width == b.width &&
		slices.EqualFunc(a.runs, b.runs, func(x, y run) bool { return (x.face == nil) == (y.face == nil) && string(x.codes) == string(y.codes) }) &&
		slices.EqualFunc(a.clusters, b.clusters, func(x, y cluster) bool { return slices.Equal(x.glyphs, y.glyphs) })
}

// checkWrap wraps tx at limit and checks every line against setting it alone,
// its width, and where the paragraph was broken.
func checkWrap(t testing.TB, tx Text, limit float64) (lines int) {
	t.Helper()
	c := measurer()
	for _, s := range tx.Lines {
		one := tx
		one.Lines = []string{s}
		got, err := c.wrap(&one, limit)
		if err != nil {
			t.Fatalf("%+q: %v", s, err)
		}
		dir := resolve(tx.Direction, s)
		whole, err := c.compose(&tx, s, dir)
		if err != nil {
			t.Fatalf("%+q: %v", s, err)
		}
		m := measureLine(whole)
		rest, at := []rune(s), 0
		for _, l := range got {
			alone := tx
			alone.Direction = l.dir
			again, err := measurer().set(&alone, l.text, l.dir)
			if err != nil || !sameLine(l, again) || l.dir != dir {
				t.Fatalf("%+q at %v: line %+q alone differs (%v)", s, limit, l.text, err)
			}
			units := 0
			for _, r := range l.clusters {
				if len(r.glyphs) > 0 {
					units++
				}
			}
			if l.width > limit && units > 1 && strings.ContainsFunc(l.text, unicode.IsSpace) {
				t.Fatalf("%+q at %v: line %+q is %v wide", s, limit, l.text, l.width)
			}
			if l.width > limit && graphemeCount(c, l.text) > 1 {
				// Only what cannot be divided may be too wide.
				inner := measureLine(mustCompose(t, c, tx, l.text, l.dir))
				if i := slices.Index(inner.breaks[1:len(inner.breaks)-1], true); i >= 0 {
					t.Fatalf("%+q at %v: line %+q is %v wide and can be broken", s, limit, l.text, l.width)
				}
			}
			// Where the line lies in the paragraph: its characters in order,
			// white space aside.
			first := true
			for _, r := range l.text {
				for at < len(rest) && rest[at] != r && unicode.IsSpace(rest[at]) {
					at++
				}
				if r == ' ' && (at == len(rest) || !unicode.IsSpace(rest[at])) {
					continue
				}
				if at == len(rest) || rest[at] != r && !unicode.IsSpace(r) {
					t.Fatalf("%+q at %v: line %+q is not the paragraph's text", s, limit, l.text)
				}
				if first && len(got) > 1 && at > 0 && !unicode.IsSpace(rest[at-1]) && !m.breaks[at] {
					t.Fatalf("%+q at %v: broken before character %d, within a cluster", s, limit, at)
				}
				first = false
				at++
			}
		}
		if strings.TrimSpace(string(rest[at:])) != "" {
			t.Fatalf("%+q at %v: %+q is left out", s, limit, string(rest[at:]))
		}
		lines += len(got)
	}
	return lines
}

func mustCompose(t testing.TB, c *Context, tx Text, s string, dir Direction) line {
	t.Helper()
	l, err := c.compose(&tx, s, dir)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func graphemeCount(c *Context, s string) int { return len(c.graphemes([]rune(s))) }

// pieces are what random text is made of.
var pieces = []string{
	"a", "Wm", "i", ".", ",", "(", ")", "12", "é", "e\u0301", " ", " ", " ", " ", "  ", "\t", "\u00a0",
	"محمد", "س", "لا", "\u064e", "\u200c", "\u200d", "ـ", "٤", "،",
	"שלום", "א", "\u05b8", "־",
	"श्री", "कृ", "ष", "\u094d",
	"கொ", "ශ්\u200dරී", "ที่", "น้ำ", "ខ្មែ", "မြန်",
	"\u2067", "\u2068", "\u2069", "\u202b", "\u202c", "\u200f",
}

func randomText(rng *rand.Rand, most int) string {
	var b strings.Builder
	for range rng.IntN(most) {
		b.WriteString(pieces[rng.IntN(len(pieces))])
	}
	return b.String()
}

func TestBreakMatchesWrapComposed(t *testing.T) {
	a := parseAll(t)
	texts := []Text{
		{Font: a.latin, Fallback: a.fallbacks()},
		{Fallback: a.fallbacks()},
		{Font: a.arabic, Fallback: append(a.fallbacks(), a.latin)},
	}
	// Each takes only what its fonts can show.
	rng := rand.New(rand.NewPCG(5, 6))
	broken := 0
	for i := range 900 {
		tx := texts[i%len(texts)]
		tx.Direction = Direction(rng.IntN(3))
		s := randomText(rng, 30)
		if _, err := measurer().set(&tx, s, resolve(tx.Direction, s)); err != nil {
			continue
		}
		tx.Lines = []string{s}
		limit := 200 + rng.Float64()*9000
		if checkWrap(t, tx, limit) > 1 {
			broken++
		}
	}
	if broken < 300 {
		t.Errorf("only %d cases broke a line", broken)
	}
}

func TestWrapBreaksLongWords(t *testing.T) {
	a := parseAll(t)
	tx := Text{Font: a.latin, Fallback: a.fallbacks()}
	for _, s := range []string{
		strings.Repeat("محمد", 40), strings.Repeat("س", 100), strings.Repeat("कृष्ण", 40), strings.Repeat("שָׁ", 80),
		"ab " + strings.Repeat("سلام", 30) + " cd ef",
	} {
		for _, limit := range []float64{100, 700, 2500, 8000} {
			tx.Lines = []string{s}
			if n := checkWrap(t, tx, limit); n < 2 {
				t.Errorf("%q at %v: %d lines", s, limit, n)
			}
		}
	}
}

func TestComposedBreakIsLinear(t *testing.T) {
	a := parseAll(t)
	for _, tt := range []struct {
		name, s string
		font    *font.Font
	}{
		{"Arabic words", "محمد سلام ", a.arabic},
		{"one Arabic word", "محمدسلام", a.arabic},
		{"Devanagari words", "कृष्ण शर्मा ", a.devanagari},
		{"one Devanagari word", "कृष्णशर्मा", a.devanagari},
	} {
		s := strings.Repeat(tt.s, 200_000/len([]rune(tt.s)))
		from := time.Now()
		lines, err := Break(Text{Lines: []string{s}, Font: tt.font, Size: 10}, 500)
		if err != nil {
			t.Fatal(err)
		}
		took := time.Since(from)
		t.Logf("%s: %d lines in %v", tt.name, len(lines), took)
		// Generous: the race detector takes many times as long.
		if took > 60*time.Second || len(lines) < 100 {
			t.Errorf("%s: %d lines in %v", tt.name, len(lines), took)
		}
	}
}

func TestLineHeightHoldsShapingFonts(t *testing.T) {
	a := parseAll(t)
	const size = 10.0
	plain := LineHeight(Text{Lines: []string{"Ada"}, Font: a.latin, Fallback: a.fallbacks(), Size: size})
	if plain != LineHeight(Text{Font: a.latin, Size: size}) {
		t.Errorf("a plain line changes the height")
	}
	em := float64(a.latin.UnitsPerEm())
	middle := float64(a.latin.Ascent()+a.latin.Descent()) / em / 2
	taller := 0
	for _, s := range samples {
		tx := Text{Lines: []string{"Ada", s}, Font: a.latin, Fallback: a.fallbacks(), Size: size}
		lead := LineHeight(tx) / size
		l := compose(t, tx, s)
		for _, cl := range l.clusters {
			for _, g := range cl.glyphs {
				if g.font == a.latin {
					continue
				}
				f := float64(g.font.UnitsPerEm())
				up, down := float64(g.font.Ascent())/f-middle, middle-float64(g.font.Descent())/f
				if up > lead/2+1e-9 || down > lead/2+1e-9 {
					t.Fatalf("%q: %s reaches %v up and %v down in a line of %v", s, g.font.Name(), up, down, lead)
				}
			}
		}
		if LineHeight(tx) > plain {
			taller++
		}
		// Drawing keeps the lines that far apart.
		_, u := document(t)
		content, err := drawText(t, New(u), tx, [4]float64{0, 0, 300, 300})
		if err != nil {
			t.Fatal(err)
		}
		if want := " " + num(-LineHeight(tx)) + " Td"; !strings.Contains(string(content), want) {
			t.Fatalf("%q: lines not %v apart: %s", s, LineHeight(tx), content)
		}
	}
	if taller == 0 {
		t.Error("no sample needs more than the plain height")
	}
	if got := LineHeight(Text{Lines: []string{"中"}, Size: size}); got != 12 {
		t.Errorf("text that cannot be set: %v, want the plain height", got)
	}
}

// TestLongTextIsFitted: the sizes a long text cannot fit at are passed over.
func TestLongTextIsFitted(t *testing.T) {
	a := parseAll(t)
	s := strings.Repeat("محمد سلام ", 2000)
	_, u := document(t)
	content, err := drawText(t, New(u), Text{Lines: []string{s}, Font: a.arabic, Wrap: true}, [4]float64{0, 0, 500, 700})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), " Tf") {
		t.Fatal("nothing drawn")
	}
}

// TestFontWithoutSpace: a font with no space has its places marked with
// Helvetica's, and never glyph 0.
func TestFontWithoutSpace(t *testing.T) {
	a := parseAll(t)
	bare := mustFont(t, testfonts.Without(testfonts.Hebrew(), ' '))
	if _, ok := bare.Glyph(' '); ok {
		t.Fatal("the font has a space")
	}
	const word = "שָׁלוֹם"
	for name, tx := range map[string]Text{
		"alone":         {Font: bare},
		"as a fallback": {Font: a.latin, Fallback: []*font.Font{bare}},
	} {
		t.Run(name, func(t *testing.T) {
			_, u := document(t)
			c := New(u)
			s := word
			if tx.Font == a.latin {
				s = "Ada " + word
			}
			line := drawnLine(t, c, tx, s)
			parts := extracted(t, line)
			slices.Reverse(parts)
			if got := norm.NFC.String(strings.Join(parts, "")); !strings.Contains(got, norm.NFC.String(word)) {
				t.Errorf("stands for %+q", got)
			}
			spaces := 0
			for _, unit := range line {
				for _, g := range unit.glyphs {
					if g.font != nil && g.code == 0 {
						t.Errorf("glyph 0 is shown in %s", g.font.font.Name())
					}
					if unit.marked && g.font == nil && g.code == ' ' {
						spaces++
					}
				}
			}
			if spaces == 0 {
				t.Error("no place is marked with Helvetica's space")
			}
			if e := c.fonts[bare]; e == nil || len(e.used) == 0 {
				t.Fatal("the font is not used")
			} else if _, ok := e.used[0]; ok {
				t.Error("glyph 0 is used")
			}
			l, err := c.set(&tx, s, resolve(Auto, s))
			if err != nil {
				t.Fatal(err)
			}
			tx.Lines, tx.Size = []string{s}, 10
			content, err := drawText(t, c, tx, textBox)
			if err != nil {
				t.Fatal(err)
			}
			checkPlaces(t, c, l, content)
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Text with a space, which no font then has, is refused.
	if _, err := Break(Text{Lines: []string{"א ב"}, Font: bare, Size: 10}, 100); err == nil {
		t.Error("a space no font has: no error")
	}
}

// TestGlyphZeroIsNeverWritten is the last check before a font is embedded.
func TestGlyphZeroIsNeverWritten(t *testing.T) {
	a := parseAll(t)
	_, u := document(t)
	c := New(u)
	if _, err := setText(c, Text{Lines: []string{"Hi"}, Font: a.latin, Size: 10}, textBox); err != nil {
		t.Fatal(err)
	}
	c.face(a.latin).used[0] = binding{}
	if err := c.Finish(); err == nil || !strings.Contains(err.Error(), "glyph 0") {
		t.Errorf("Finish: %v, want glyph 0 refused", err)
	}
}

// TestMarkedWordEnds: a marked left-to-right word reaches its end, where
// pdftotext takes it to end at its last glyph.
func TestMarkedWordEnds(t *testing.T) {
	a := parseAll(t)
	_, u := document(t)
	c := New(u)
	tx := Text{Font: a.latin, Fallback: a.fallbacks()}
	marked := 0
	for _, s := range []string{"ශ්\u200dරී ලංකා", "ที่นี่ ยิ่ง", "မြန်မာ သင်္ဘော", "हिन्दी में", "கொலம்போ"} {
		l, err := c.set(&tx, s, LeftToRight)
		if err != nil {
			t.Fatal(err)
		}
		// Where each word ends, by the widths of its clusters.
		var ends []float64
		x, inWord := 0.0, false
		for _, cl := range l.clusters {
			if !l.space(cl) {
				inWord = true
			} else if inWord {
				ends, inWord = append(ends, x), false
			}
			x += cl.width()
		}
		ends = append(ends, x)
		word := 0
		for _, unit := range drawnLine(t, c, tx, s) {
			if !unit.marked {
				continue
			}
			last := unit.glyphs[len(unit.glyphs)-1]
			end := last.x + float64(last.font.font.Advance(last.code))*1000/float64(last.font.font.UnitsPerEm())
			for word < len(ends)-1 && unit.glyphs[0].x >= ends[word]-1 {
				word++
			}
			if math.Abs(end-ends[word]) > 0.6 {
				t.Errorf("%q: marked content ends at %v, its word at %v", s, end, ends[word])
			}
			marked++
		}
	}
	if marked < 5 {
		t.Errorf("only %d marked words", marked)
	}
}

// TestComplexScriptRunsAreShaped: digits and punctuation in a run of a
// complex script are shaped as the script's, though they run left to right;
// in a Latin run they are set as a plain line sets them.
func TestComplexScriptRunsAreShaped(t *testing.T) {
	a := parseAll(t)
	// Noto Naskh Arabic has another glyph for the riyal sign in Arabic text.
	rs := []rune("1\u20c12")
	glyphs, err := a.arabic.Shape(rs, 0, len(rs), "Arab", false)
	if err != nil {
		t.Fatal(err)
	}
	nominal, ok := a.arabic.Glyph('\u20c1')
	if !ok || glyphs[1].GID == nominal {
		t.Fatalf("the font shapes the sign as it sets it: %d", nominal)
	}
	tx := Text{Font: a.arabic}
	// Before any Arabic letter the digits are European, and the sign between
	// them runs left to right with them.
	l := compose(t, tx, "1\u20c12 \u0641\u064a")
	if !slices.ContainsFunc(l.clusters, func(c cluster) bool { return c.glyphs[0].code == glyphs[1].GID }) {
		t.Errorf("the sign is not shaped as Arabic text")
	}
	c := measurer()
	for _, tt := range []struct {
		tx Text
		s  string
	}{
		{tx, "\u0641\u064a 192.168"},
		{tx, "192.168 \u0641\u064a"},
		{Text{Font: a.thai, Fallback: []*font.Font{a.latin}}, "\u0e17\u0e35\u0e48 12 ab"},
		{Text{Font: a.arabic, Fallback: []*font.Font{nil}}, "IP 192.168 \u0641\u064a"},
	} {
		rs := []rune(tt.s)
		segments, _, err := c.itemize(&tt.tx, rs, resolve(Auto, tt.s))
		if err != nil {
			t.Fatal(err)
		}
		for _, sg := range segments {
			latin := sg.script == language.Latin || sg.script == language.Common
			if sg.direct != (latin && !sg.rtl()) {
				t.Errorf("%q: %q, script %s, direct %v", tt.s, string(rs[sg.from:sg.to]), sg.script, sg.direct)
			}
		}
	}
}

// TestShapedToNothing: a font whose tables put glyph 0 in a letter's place
// is refused, not drawn.
func TestShapedToNothing(t *testing.T) {
	bad := mustFont(t, testfonts.Substituting(testfonts.Hebrew(), 'א', 0))
	tx := Text{Lines: []string{"בא"}, Font: bad, Size: 10}
	_, broken := Break(tx, 100)
	_, width := Width(tx, tx.Lines[0])
	for what, err := range map[string]error{"Break": broken, "Width": width} {
		if err == nil || !strings.Contains(err.Error(), "no font of the text can show 'א'") {
			t.Errorf("%s: %v, want the letter refused", what, err)
		}
	}
	// The other letters are drawn.
	if _, err := Width(tx, "בג"); err != nil {
		t.Errorf("a letter the rule leaves alone: %v", err)
	}
}

// TestHugeGrapheme: more characters in one than any text has are refused,
// marks and characters that show nothing alike.
func TestHugeGrapheme(t *testing.T) {
	a := parseAll(t)
	for _, tt := range []struct {
		name, s string
		font    *font.Font
	}{
		{"marks", "a" + strings.Repeat("\u0301", 80_000), a.latin},
		{"Arabic marks", "\u0645" + strings.Repeat("\u064e", 80_000), a.arabic},
		{"tags", "a" + strings.Repeat("\U000e0041", 20_000), a.latin},
		{"one too many", "a" + strings.Repeat("\u0301", maxGrapheme), a.latin},
	} {
		tx := Text{Lines: []string{tt.s}, Font: tt.font, Size: 10}
		from := time.Now()
		_, broken := Break(tx, 100)
		_, width := Width(tx, tt.s)
		_, u := document(t)
		_, drawn := setText(New(u), tx, textBox)
		for what, err := range map[string]error{"Break": broken, "Width": width, "drawing": drawn} {
			if err == nil || !strings.Contains(err.Error(), "make one") {
				t.Errorf("%s: %s: %v", tt.name, what, err)
			}
		}
		if took := time.Since(from); took > 10*time.Second {
			t.Errorf("%s: took %v", tt.name, took)
		}
	}
	most := "\u0645" + strings.Repeat("\u064e", maxGrapheme-1)
	if _, err := Width(Text{Font: a.arabic, Size: 10}, most); err != nil {
		t.Errorf("%d characters in one: %v", maxGrapheme, err)
	}
}

// TestLatinTurnedRightToLeft: brackets are mirrored, in Helvetica as in a
// font, and a line with no right-to-left character is marked as a whole with
// the text it was set from.
func TestLatinTurnedRightToLeft(t *testing.T) {
	a := parseAll(t)
	for name, tx := range map[string]Text{
		"Helvetica": {Direction: RightToLeft},
		"a font":    {Direction: RightToLeft, Font: a.latin},
	} {
		t.Run(name, func(t *testing.T) {
			_, u := document(t)
			c := New(u)
			const s = "(a) [b] {c}"
			line := drawnLine(t, c, tx, s)
			if len(line) != 1 || !line[0].marked || line[0].text != s {
				t.Fatalf("units %+v, want the whole line marked %q", extracted(t, line), s)
			}
			var shown []rune
			for _, g := range line[0].glyphs {
				r := rune(g.code)
				if g.font != nil {
					for x := ' '; x <= '~'; x++ {
						if gid, ok := g.font.font.Glyph(x); ok && gid == g.code {
							r = x
						}
					}
				}
				shown = append(shown, r)
			}
			// What lies on the page, from the left.
			if got := string(shown); got != "{c} [b] (a)" {
				t.Errorf("the glyphs show %q", got)
			}
			// With a right-to-left letter in the line, each is marked by
			// itself as before.
			if line := drawnLine(t, c, Text{Font: a.latin, Fallback: []*font.Font{a.hebrew}}, "(\u05d0)"); len(line) != 3 {
				t.Errorf("units %q", extracted(t, line))
			}
		})
	}
}

// FuzzText draws random text in all the fonts: nothing panics, every
// character of a composed line is in one cluster, and the glyphs lie where the
// width says.
func FuzzText(f *testing.F) {
	for i, s := range samples {
		f.Add(s, uint8(i), uint16(3000))
	}
	f.Add("a\u2067b\u2069 \u064e\u200d", uint8(4), uint16(1))
	a := parseAll(f)
	f.Fuzz(func(t *testing.T, s string, choice uint8, limit uint16) {
		if len(s) > 2000 {
			return
		}
		texts := []Text{
			{Font: a.latin, Fallback: a.fallbacks()},
			{Fallback: a.fallbacks()},
			{Font: a.arabic, Fallback: []*font.Font{a.hebrew, nil}},
			{Font: a.devanagari},
			{},
		}
		tx := texts[int(choice)%len(texts)]
		tx.Direction = Direction(int(choice) / len(texts) % 3)
		tx.Lines, tx.Size = []string{s}, 10
		_, u := document(t)
		c := New(u)
		l, err := c.set(&tx, s, resolve(tx.Direction, s))
		if err != nil {
			if _, breakErr := Break(tx, 100); breakErr == nil {
				t.Fatalf("set refuses %+q, Break does not: %v", s, err)
			}
			return
		}
		if l.clusters != nil {
			checkLine(t, l)
			content, err := drawText(t, c, tx, textBox)
			if err != nil {
				t.Fatal(err)
			}
			if len(l.clusters) > 0 {
				checkPlaces(t, c, l, content)
				extracted(t, units(t, c, content)[0])
			}
		}
		tx.Wrap = true
		if _, err := drawText(t, c, tx, [4]float64{0, 0, 4 + float64(limit)/100, 500}); err != nil {
			t.Fatalf("wrapping %+q: %v", s, err)
		}
		if err := c.Finish(); err != nil {
			t.Fatal(err)
		}
	})
}
