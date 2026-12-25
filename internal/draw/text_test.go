package draw

import (
	"encoding/hex"
	"errors"
	"image/color"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/testfonts"
	"github.com/digitorus/pdf"
	"golang.org/x/image/font/gofont/goregular"
)

// textBox is the box of most text tests: 200 by 50 points, so the first
// baseline of one 10-point line is at 22.445.
var textBox = [4]float64{0, 0, 200, 50}

// mustFont parses a font file, or fails the test.
func mustFont(t *testing.T, data []byte) *font.Font {
	t.Helper()
	f, err := font.Parse(data)
	if err != nil {
		t.Fatalf("parse font: %v", err)
	}
	return f
}

// number reads a number of a content stream.
func number(t *testing.T, s string) float64 {
	t.Helper()
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatalf("%q is not a number", s)
	}
	return v
}

// setText sets tx in a new form of c, in a box of the given size, and
// returns the form's reference.
func setText(c *Context, tx Text, box [4]float64) (pdf.Ptr, error) {
	f := c.Form(box[2], box[3])
	if err := f.Text(tx, box); err != nil {
		return pdf.Ptr{}, err
	}
	return f.Add(identity), nil
}

// renderText sets tx alone in a form of a new file, finishes it, and
// returns the file, the form's reference and the form's content.
func renderText(t *testing.T, tx Text, box [4]float64) (*pdf.Reader, pdf.Ptr, string) {
	t.Helper()
	in, u := document(t)
	c := New(u)
	ref, err := setText(c, tx, box)
	if err != nil {
		t.Fatalf("text: %v", err)
	}
	if err := c.Finish(); err != nil {
		t.Fatalf("finish: %v", err)
	}
	r := written(t, in, u)
	return r, ref, data(t, formObj(t, r, ref))
}

// textLine is a line of a text, as its content stream places it.
type textLine struct {
	x, y float64 // where the line starts, from the form's origin
	size float64 // the font size its text is set in
	text string  // the codes it shows; for Helvetica, the bytes
}

// textLines reads the lines of a text content stream: each Td moves to
// the start of a line, and each Tj shows codes at the size of the last
// Tf.
func textLines(t *testing.T, content string) []textLine {
	t.Helper()
	var out []textLine
	var x, y, size float64
	f := strings.Fields(content)
	for i, tok := range f {
		switch tok {
		case "Td":
			x += number(t, f[i-2])
			y += number(t, f[i-1])
			out = append(out, textLine{x: x, y: y})
		case "Tf":
			size = number(t, f[i-1])
		case "Tj":
			b, err := hex.DecodeString(strings.Trim(f[i-1], "<>"))
			if err != nil || len(out) == 0 {
				t.Fatalf("Tj at %d without a line or with bad codes %q", i, f[i-1])
			}
			out[len(out)-1].text += string(b)
			out[len(out)-1].size = size
		}
	}
	return out
}

// helveticaFontObjects returns the font dictionaries of r that are
// Helvetica.
func helveticaFontObjects(t *testing.T, r *pdf.Reader) []obj {
	t.Helper()
	var out []obj
	for _, o := range objects(t, r, "Type1") {
		if o.v.Key("BaseFont").Name() == "Helvetica" {
			out = append(out, o)
		}
	}
	return out
}

func TestTextExactContent(t *testing.T) {
	// The first baseline: the block of one 10-point line is centred in the
	// 50-point box, and the line's height is 1.2 times its size.
	_, _, got := renderText(t, Text{Lines: []string{"Hi"}, Size: 10}, textBox)
	want := "q 0 0 0 rg BT\n2 22.445 Td /F0 10 Tf <4869> Tj\nET Q\n"
	if got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func TestTextColour(t *testing.T) {
	_, _, got := renderText(t, Text{Lines: []string{"Hi"}, Size: 10, Color: color.NRGBA{B: 255, A: 255}}, textBox)
	if !strings.HasPrefix(got, "q 0 0 1 rg BT\n") {
		t.Errorf("content = %q, want the colour blue", got)
	}
}

func TestTextAlign(t *testing.T) {
	// "Hello" is 22.78 points wide at 10 points; the box is 200 wide and
	// its text keeps 2 points from each side.
	tests := []struct {
		align Align
		x     float64
	}{
		{Left, 2},
		{Center, 88.61},
		{Right, 175.22},
	}
	for _, tt := range tests {
		t.Run([]string{"left", "center", "right"}[tt.align], func(t *testing.T) {
			_, _, content := renderText(t, Text{Lines: []string{"Hello"}, Size: 10, Align: tt.align}, textBox)
			lines := textLines(t, content)
			if len(lines) != 1 {
				t.Fatalf("%d lines, want 1", len(lines))
			}
			if math.Abs(lines[0].x-tt.x) > 1e-3 {
				t.Errorf("line starts at %v, want %v", lines[0].x, tt.x)
			}
		})
	}
}

func TestTextLines(t *testing.T) {
	// Three lines, one of them empty, centred in the box. The block is 36
	// points high, so its top is 7 points below the box's top, and the
	// first baseline is 8.555 below that. An empty line keeps its place.
	_, _, content := renderText(t, Text{Lines: []string{"a", "", "Hello"}, Size: 10, Align: Center}, textBox)
	lines := textLines(t, content)
	if len(lines) != 3 {
		t.Fatalf("%d lines, want 3:\n%s", len(lines), content)
	}
	wantY := []float64{34.445, 22.445, 10.445}
	wantX := []float64{97.22, 100, 88.61}
	wantText := []string{"a", "", "Hello"}
	for i, l := range lines {
		if math.Abs(l.y-wantY[i]) > 1e-3 {
			t.Errorf("line %d at y %v, want %v", i, l.y, wantY[i])
		}
		if math.Abs(l.x-wantX[i]) > 1e-3 {
			t.Errorf("line %d at x %v, want %v", i, l.x, wantX[i])
		}
		if l.text != wantText[i] {
			t.Errorf("line %d shows %q, want %q", i, l.text, wantText[i])
		}
	}
}

func TestTextEmptyString(t *testing.T) {
	// An empty line takes its place, and shows nothing: it needs no font.
	r, ref, content := renderText(t, Text{Lines: []string{""}, Size: 10}, textBox)
	if strings.Contains(content, "Tj") {
		t.Errorf("an empty line shows text: %q", content)
	}
	if n := len(resourceIDs(formObj(t, r, ref), "Font")); n != 0 {
		t.Errorf("an empty line names %d fonts, want none", n)
	}
	if n := len(helveticaFontObjects(t, r)); n != 0 {
		t.Errorf("%d Helvetica objects written for an empty line, want none", n)
	}
}

func TestTextNoLinesDrawsNothing(t *testing.T) {
	_, _, content := renderText(t, Text{Size: 10}, textBox)
	if content != "" {
		t.Errorf("content = %q, want none", content)
	}
}

func TestTextBoxNoArea(t *testing.T) {
	_, u := document(t)
	c := New(u)
	if _, err := setText(c, Text{Lines: []string{"Hi"}, Size: 10}, [4]float64{5, 5, 5, 20}); err == nil {
		t.Error("text in a box of no width: no error")
	}
}

func TestTextWrap(t *testing.T) {
	// A 60-point box leaves 56 points of text at 10 points: 5600
	// thousandths of an em. The lines are broken greedily, between words.
	tests := []struct {
		name  string
		text  string
		wrap  bool
		lines []string
	}{
		{
			"words are kept whole and filled greedily",
			"the quick brown fox jumps over the lazy dog", true,
			[]string{"the quick", "brown fox", "jumps over", "the lazy dog"},
		},
		{
			"without Wrap the line is not broken",
			"the quick brown fox jumps over the lazy dog", false,
			[]string{"the quick brown fox jumps over the lazy dog"},
		},
		{
			// A word wider than the line is broken where the line ends: five
			// capitals of 944 thousandths fit, six do not.
			"a word wider than the line is broken",
			"WWWWWWWWWWWWWWWWWWWW", true,
			[]string{"WWWWW", "WWWWW", "WWWWW", "WWWWW"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, content := renderText(t, Text{Lines: []string{tt.text}, Size: 10, Wrap: tt.wrap}, [4]float64{0, 0, 60, 100})
			lines := textLines(t, content)
			var got []string
			for _, l := range lines {
				got = append(got, l.text)
			}
			if strings.Join(got, "|") != strings.Join(tt.lines, "|") {
				t.Fatalf("lines = %q, want %q", got, tt.lines)
			}
		})
	}
}

// widthOf returns the width of s in Helvetica, in thousandths of its size.
func widthOf(s string) int {
	w := 0
	for i := 0; i < len(s); i++ {
		w += helveticaWidth(s[i])
	}
	return w
}

func TestTextWrapCharacterWiderThanLine(t *testing.T) {
	// In an 11-point box the line is 8.8 points, 880 thousandths: a capital
	// W, at 944, does not fit even alone, so each W is a line of its own.
	const text = "WWWW"
	_, _, content := renderText(t, Text{Lines: []string{text}, Size: 10, Wrap: true}, [4]float64{0, 0, 11, 100})
	lines := textLines(t, content)
	if len(lines) != 4 {
		t.Fatalf("%d lines, want 4 single characters", len(lines))
	}
	for i, l := range lines {
		if l.text != "W" {
			t.Errorf("line %d shows %q, want W", i, l.text)
		}
	}
}

func TestTextWrapFitsAndIsGreedy(t *testing.T) {
	// Each line fits the width, and the first word of the next would not
	// have fitted on it.
	const text = "the quick brown fox jumps over the lazy dog and runs far away"
	_, _, content := renderText(t, Text{Lines: []string{text}, Size: 10, Wrap: true}, [4]float64{0, 0, 60, 100})
	lines := textLines(t, content)
	if len(lines) < 2 {
		t.Fatalf("%d lines, want several", len(lines))
	}
	var words []string
	for i, l := range lines {
		if widthOf(l.text) > 5600 {
			t.Errorf("line %d %q is %d thousandths wide, more than 5600", i, l.text, widthOf(l.text))
		}
		words = append(words, strings.Fields(l.text)...)
		if i+1 < len(lines) {
			next := strings.Fields(lines[i+1].text)[0]
			if widthOf(l.text+" "+next) <= 5600 {
				t.Errorf("line %d could take %q: not greedy", i, next)
			}
		}
	}
	if strings.Join(words, " ") != text {
		t.Errorf("the lines hold %q, want %q", strings.Join(words, " "), text)
	}
}

func TestTextFit(t *testing.T) {
	// Size 0 fits the text to the box: at 12 points at most, unless MaxSize
	// says otherwise, and at the size the width or the height allows.
	tests := []struct {
		name  string
		lines []string
		box   [4]float64
		max   float64
		wrap  bool
		size  float64 // the size, within 1e-3
	}{
		{"cap of 12 points", []string{"Hi"}, textBox, 0, false, 12},
		{"MaxSize lower than the cap", []string{"Hi"}, textBox, 8, false, 8},
		{"width limits the size", []string{"Hello world"}, [4]float64{0, 0, 50, 20}, 0, false, 46 * 1000 / 4945.0},
		{"height limits the size", []string{"a", "b", "c"}, [4]float64{0, 0, 300, 20}, 0, false, 16 / (1.2 * 3)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, content := renderText(t, Text{Lines: tt.lines, MaxSize: tt.max}, tt.box)
			lines := textLines(t, content)
			if len(lines) == 0 {
				t.Fatal("no lines drawn")
			}
			if math.Abs(lines[0].size-tt.size) > 1e-3 {
				t.Errorf("size = %v, want %v", lines[0].size, tt.size)
			}
		})
	}
}

func TestTextFitManyLines(t *testing.T) {
	// Thirty lines in a 40-point box cannot be set at any size that is
	// legible; they are shrunk until their block fits the height.
	lines := make([]string, 30)
	for i := range lines {
		lines[i] = "x"
	}
	box := [4]float64{0, 0, 100, 40}
	_, _, content := renderText(t, Text{Lines: lines, Wrap: true}, box)
	got := textLines(t, content)
	if len(got) != 30 {
		t.Fatalf("%d lines, want 30", len(got))
	}
	size := got[0].size
	if h := 1.2 * size * float64(len(got)); h > 40-4+1e-3 {
		t.Errorf("block is %v points high, the box has %v", h, 40-4)
	}
}

func TestTextFixedSizeOverflowIsDrawn(t *testing.T) {
	// A fixed size is kept even when the text runs out of the box: no
	// error, and all the lines are drawn.
	lines := []string{"one", "two", "three"}
	_, _, content := renderText(t, Text{Lines: lines, Size: 10}, [4]float64{0, 0, 100, 5})
	got := textLines(t, content)
	if len(got) != 3 {
		t.Fatalf("%d lines, want 3", len(got))
	}
	for _, l := range got {
		if l.size != 10 {
			t.Errorf("size = %v, want 10", l.size)
		}
	}
}

func TestHelveticaIsAnIndirectFont(t *testing.T) {
	in, u := document(t)
	c := New(u)
	ref1, err := setText(c, Text{Lines: []string{"Hi"}, Size: 10}, textBox)
	if err != nil {
		t.Fatal(err)
	}
	ref2, err := setText(c, Text{Lines: []string{"Ho"}, Size: 10}, textBox)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)
	fonts := helveticaFontObjects(t, r)
	if len(fonts) != 1 {
		t.Fatalf("%d Helvetica objects, want 1 shared by both forms", len(fonts))
	}
	hel := fonts[0]
	if got := hel.v.Key("Encoding").Name(); got != "WinAnsiEncoding" {
		t.Errorf("encoding = %q", got)
	}
	if got := hel.v.Key("Subtype").Name(); got != "Type1" {
		t.Errorf("subtype = %q", got)
	}
	for i, p := range []pdf.Ptr{ref1, ref2} {
		// A font in a resource dictionary is an object of its own: the
		// resource refers to it, so its number is that of the object.
		fonts := resourceIDs(formObj(t, r, p), "Font")
		if fonts["F0"] != hel.id {
			t.Errorf("form %d: F0 is object %d, want the font object %d", i, fonts["F0"], hel.id)
		}
	}
}

func TestWinAnsi(t *testing.T) {
	// Characters of Windows-1252 are shown as their codes. Others are
	// refused, and so are control characters.
	tests := []struct {
		name string
		text string
		want string // the codes shown, if not refused
	}{
		{"ASCII", "A~ ", "A~ "},
		{"e acute", "é", "\xe9"},
		{"euro", "€", "\x80"},
		{"curly quotes", "“x”", "\x93x\x94"},
		{"OE ligature", "Œ", "\x8c"},
		{"en dash", "–", "\x96"},
		{"y diaeresis", "ÿ", "\xff"},
		{"latin letters beside them", "Café Ünïcödé", "Caf\xe9 \xdcn\xefc\xf6d\xe9"},
		{"Greek is not in Windows-1252", "α", ""},
		{"CJK is not in Windows-1252", "中", ""},
		{"undefined 0x81 is not", "\u0081", ""},
		{"a control character", "\x01", ""},
		{"DEL is a control character", "\x7f", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, u := document(t)
			c := New(u)
			_, err := setText(c, Text{Lines: []string{tt.text}, Size: 10}, textBox)
			refused := tt.want == ""
			if refused {
				if err == nil {
					t.Errorf("%q: no error", tt.text)
				}
				return
			}
			if err != nil {
				t.Fatalf("%q: %v", tt.text, err)
			}
			_, _, content := renderText(t, Text{Lines: []string{tt.text}, Size: 10}, textBox)
			if got := textLines(t, content)[0].text; got != tt.want {
				t.Errorf("codes = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHelveticaWidths(t *testing.T) {
	// A character of Windows-1252 has the width of the ASCII letter it
	// stands for, or 1000 when no letter does, so that text is measured
	// no narrower than it is drawn.
	tests := []struct {
		c    byte
		want int
	}{
		{'A', 667}, {'~', 584}, {' ', 278},
		{0xe9, 556}, // é as e
		{0xc9, 667}, // É as E
		{0xe7, 500}, // ç as c
		{0xc7, 722}, // Ç as C
		{0xdf, 611}, // ß as T, of the same width
		{0x80, 1000},
		{0xa0, 1000},
	}
	for _, tt := range tests {
		if got := helveticaWidth(tt.c); got != tt.want {
			t.Errorf("width of %#x = %d, want %d", tt.c, got, tt.want)
		}
	}
	// '@' is the widest glyph of the table, at 1015; no width is zero.
	for c := 0x20; c <= 0xff; c++ {
		if w := helveticaWidth(byte(c)); w < 1 || w > 1015 {
			t.Errorf("width of %#x = %d", c, w)
		}
	}
}

func TestScriptRefused(t *testing.T) {
	// A font that has a script's characters and not the tables to set them,
	// against fonts that do not have the characters at all.
	gr := mustFont(t, goregular.TTF)
	bare := mustFont(t, testfonts.Unshapable())
	tests := []struct {
		name   string
		text   string
		font   *font.Font
		wrap   bool
		script bool
	}{
		{"Devanagari without tables", "नमस्ते", bare, false, true},
		{"beside Latin, wrapped", "Hi नमस्ते there", bare, true, true},
		{"Arabic in Helvetica", "مرحبا", nil, false, false},
		{"Arabic in a font", "مرحبا", gr, false, false},
		{"Hebrew", "שלום", nil, false, false},
		{"Devanagari", "नमस्ते", gr, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, u := document(t)
			_, err := setText(New(u), Text{Lines: []string{tt.text}, Font: tt.font, Fallback: []*font.Font{gr}, Size: 10, Wrap: tt.wrap}, textBox)
			if err == nil || errors.Is(err, ErrScript) != tt.script {
				t.Fatalf("error = %v, ErrScript wanted: %v", err, tt.script)
			}
			if !tt.script && !strings.Contains(err.Error(), "no font of the text can show") {
				t.Errorf("error = %v, want one about the glyph", err)
			}
		})
	}
}

func TestScriptAllowed(t *testing.T) {
	// Latin, Greek and Cyrillic are not refused by the script check. A
	// character no font has is refused for its glyph, not its script.
	gr := mustFont(t, goregular.TTF)
	tests := []struct {
		name string
		text string
		font *font.Font
		ok   bool
	}{
		{"Latin in Helvetica", "Café Ünïcödé", nil, true},
		{"Greek in a font", "αβγ", gr, true},
		{"Cyrillic in a font", "Жив", gr, true},
		{"Greek in Helvetica", "α", nil, false},
		{"CJK no font has", "中文", gr, false},
		{"CJK in Helvetica", "中", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, u := document(t)
			_, err := setText(New(u), Text{Lines: []string{tt.text}, Font: tt.font, Size: 10}, textBox)
			if errors.Is(err, ErrScript) {
				t.Fatalf("refused as a script: %v", err)
			}
			if tt.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("accepted, but no font has the characters")
			}
		})
	}
}

func TestNoFontHasCharacter(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	_, u := document(t)
	_, err := setText(New(u), Text{Lines: []string{"中"}, Font: gr, Fallback: []*font.Font{gr}, Size: 10}, textBox)
	if err == nil || !strings.Contains(err.Error(), "no font of the text can show") {
		t.Errorf("error = %v, want the character refused", err)
	}
}

func TestBreakMatchesWrap(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	vibes := greatVibes(t)
	lines := []string{"the quick brown fox jumps over the lazy dog", "", "Supercalifragilisticexpialidocious and more", "a  b"}
	box := [4]float64{0, 0, 60, 400}
	tests := []struct {
		name  string
		text  Text
		extra string
	}{
		{"Helvetica", Text{}, "WWWWWWWWWWWWWWWWWWWW"},
		{"goregular", Text{Font: gr}, "Ελληνικά Кириллица"},
		{"with a fallback", Text{Font: vibes, Fallback: []*font.Font{gr}}, "Signed Ελληνικά by hand"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := tt.text
			tx.Size = 10
			tx.Lines = append(append([]string(nil), lines...), tt.extra)
			inset := Inset(box[2], box[3])
			broken, err := Break(tx, box[2]-2*inset)
			if err != nil {
				t.Fatal(err)
			}
			if len(broken) <= len(tx.Lines) {
				t.Fatalf("%d lines, want the long ones broken", len(broken))
			}
			if !slices.Contains(broken, Line{"", LeftToRight}) {
				t.Errorf("the empty line is gone: %v", broken)
			}
			wrapped := tx
			wrapped.Wrap = true
			_, _, want := renderText(t, wrapped, box)
			drawn := tx
			drawn.Lines = texts(broken)
			_, _, got := renderText(t, drawn, box)
			if got != want {
				t.Errorf("content of the broken lines = %q, wrapped = %q", got, want)
			}
		})
	}
}

func TestBreakErrors(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	tests := []struct {
		name   string
		text   Text
		width  float64
		script bool
	}{
		{"no size", Text{Lines: []string{"a"}}, 100, false},
		{"an infinite size", Text{Lines: []string{"a"}, Size: math.Inf(1)}, 100, false},
		{"no width", Text{Lines: []string{"a"}, Size: 10}, 0, false},
		{"a width that is no number", Text{Lines: []string{"a"}, Size: 10}, math.NaN(), false},
		{"Devanagari without tables", Text{Lines: []string{"नम"}, Font: mustFont(t, testfonts.Unshapable()), Size: 10}, 100, true},
		{"Arabic no font has", Text{Lines: []string{"مرحبا"}, Size: 10}, 100, false},
		{"no glyph in Helvetica", Text{Lines: []string{"α"}, Size: 10}, 100, false},
		{"no glyph in the fonts", Text{Lines: []string{"中"}, Font: gr, Size: 10}, 100, false},
		{"a control character", Text{Lines: []string{"a\x01"}, Size: 10}, 100, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Break(tt.text, tt.width)
			if err == nil {
				t.Fatal("no error")
			}
			if errors.Is(err, ErrScript) != tt.script {
				t.Errorf("error = %v, ErrScript wanted: %v", err, tt.script)
			}
		})
	}
}

func TestLineHeightAndInset(t *testing.T) {
	if got := LineHeight(Text{Size: 10}); got != 12 {
		t.Errorf("line height of 10-point Helvetica = %v, want 12", got)
	}
	for _, tt := range []struct{ w, h, want float64 }{{200, 50, 2}, {10, 50, 1}, {200, 9.6, 0.96}} {
		if got := Inset(tt.w, tt.h); math.Abs(got-tt.want) > 1e-12 {
			t.Errorf("Inset(%v, %v) = %v, want %v", tt.w, tt.h, got, tt.want)
		}
	}
}

// quadraticWrap is wrap as it was before it kept a running width: it sets
// each candidate line anew. It says where lines must break.
func quadraticWrap(c *Context, t *Text, limit float64) ([]line, error) {
	var out []line
	for _, s := range t.Lines {
		whole, err := c.encode(t, s)
		if err != nil {
			return nil, err
		}
		if whole.width <= limit {
			out = append(out, whole)
			continue
		}
		cur := ""
		flush := func() error {
			l, err := c.encode(t, cur)
			out, cur = append(out, l), ""
			return err
		}
		fits := func(s string) bool {
			l, err := c.encode(t, s)
			return err == nil && l.width <= limit
		}
		for _, word := range strings.Fields(s) {
			if cur != "" && fits(cur+" "+word) {
				cur += " " + word
				continue
			}
			if cur != "" {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			for !fits(word) {
				n := 0
				for i := range word {
					if i > 0 && !fits(word[:i]) {
						break
					}
					n = i
				}
				if n == 0 {
					_, n = utf8.DecodeRuneInString(word)
				}
				cur = word[:n]
				if err := flush(); err != nil {
					return nil, err
				}
				word = word[n:]
			}
			cur = word
		}
		if cur != "" {
			if err := flush(); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func TestWrapBreaksAsBefore(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	vibes := greatVibes(t)
	fonts := []struct {
		name  string
		text  Text
		chars string
	}{
		{"Helvetica", Text{}, "aaeiiilmMW.,-@é€\u00a0  \t"},
		{"Helvetica with a fallback", Text{Fallback: []*font.Font{gr}}, "abiW.é αβγЖ\u00a0\u2003  "},
		{"goregular", Text{Font: gr}, "aaeiiilmMW.,-@é€αЖ\u00a0\u3000  \t"},
		{"with a fallback", Text{Font: vibes, Fallback: []*font.Font{gr}}, "aeilmMW.TfAV αβγЖи\u00a0\u2009   "},
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for _, tt := range fonts {
		t.Run(tt.name, func(t *testing.T) {
			alphabet := []rune(tt.chars)
			// Characters the fonts lack would only be refused.
			alphabet = slices.DeleteFunc(alphabet, func(r rune) bool {
				_, err := tt.text.glyph(r)
				return err != nil
			})
			broken := 0
			for range 1500 {
				tx := tt.text
				for range 1 + rng.IntN(3) {
					s := make([]rune, rng.IntN(60))
					for i := range s {
						s[i] = alphabet[rng.IntN(len(alphabet))]
						if rng.IntN(6) == 0 {
							s[i] = ' '
						}
					}
					tx.Lines = append(tx.Lines, string(s))
				}
				c := New(nil)
				// The width of a piece of a line, so that a line that just
				// fits is met, rounding and all; or any width.
				limit := 100 + rng.Float64()*12000
				if s := []rune(tx.Lines[0]); len(s) > 1 && rng.IntN(3) > 0 {
					from := rng.IntN(len(s) - 1)
					piece := strings.TrimSpace(string(s[from : from+1+rng.IntN(len(s)-from-1)]))
					if rng.IntN(2) == 0 {
						piece = strings.Join(strings.Fields(piece), " ")
					}
					l, err := c.encode(&tx, piece)
					if err != nil {
						t.Fatal(err)
					}
					if l.width > 0 {
						limit = l.width
					}
				}
				want, err := quadraticWrap(c, &tx, limit)
				if err != nil {
					t.Fatal(err)
				}
				got, err := c.wrap(&tx, limit)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.EqualFunc(got, want, func(a, b line) bool {
					return a.text == b.text && a.width == b.width && slices.EqualFunc(a.runs, b.runs, func(x, y run) bool {
						return x.face == y.face && string(x.codes) == string(y.codes)
					})
				}) {
					texts := func(ls []line) (out []string) {
						for _, l := range ls {
							out = append(out, l.text)
						}
						return out
					}
					t.Fatalf("%q at %v: lines %q, want %q", tx.Lines, limit, texts(got), texts(want))
				}
				if len(want) > len(tx.Lines) {
					broken++
				}
			}
			if broken < 500 {
				t.Errorf("only %d of the cases broke a line", broken)
			}
		})
	}
}

// TestBreakIsLinear sets a million characters, which took many seconds and
// more when each candidate line was set anew.
func TestBreakIsLinear(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	word := strings.Repeat("abcdefghij", 100_000)
	words := strings.Repeat("abcd efgh ", 100_000)
	for _, tt := range []struct {
		name  string
		s     string
		font  *font.Font
		width float64
	}{
		{"one word", word, nil, 500},
		{"words", words, nil, 500},
		{"one word in long lines", word, gr, 1e6},
		{"words in long lines", words, gr, 1e6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			from := time.Now()
			lines, err := Break(Text{Lines: []string{tt.s}, Font: tt.font, Size: 10}, tt.width)
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(from); took > 10*time.Second {
				t.Errorf("took %v", took)
			}
			letters := 0
			for _, l := range lines {
				letters += len(l.Text) - strings.Count(l.Text, " ")
			}
			if want := len(tt.s) - strings.Count(tt.s, " "); letters != want || len(lines) < 2 {
				t.Errorf("%d letters on %d lines, want %d", letters, len(lines), want)
			}
		})
	}
}

func TestWidth(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	// "Hello" is 2278 thousandths of Helvetica's size.
	if w, err := Width(Text{Size: 10}, "Hello"); err != nil || math.Abs(w-22.78) > 1e-9 {
		t.Errorf("Width = %v, %v; want 22.78", w, err)
	}
	for _, tx := range []Text{{Size: 9}, {Font: gr, Size: 18}} {
		// As drawing sets it: right-aligned text starts its width short of
		// the box's right edge, less the inset.
		tx.Lines, tx.Align = []string{"Zoë Müller\t– 1"}, Right
		w, err := Width(tx, tx.Lines[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _, content := renderText(t, tx, textBox)
		if x := textLines(t, content)[0].x; math.Abs(x-(200-2-w)) > 1e-4 {
			t.Errorf("drawn at %v, want %v", x, 200-2-w)
		}
	}
	if w, err := Width(Text{Size: 10}, ""); err != nil || w != 0 {
		t.Errorf("Width of nothing = %v, %v", w, err)
	}
	for _, tt := range []struct {
		text Text
		s    string
	}{{Text{}, "a"}, {Text{Size: math.NaN()}, "a"}, {Text{Size: 10}, "α"}, {Text{Size: 10}, "a\nb"}} {
		if _, err := Width(tt.text, tt.s); err == nil {
			t.Errorf("Width(size %v, %q): no error", tt.text.Size, tt.s)
		}
	}
	if _, err := Width(Text{Size: 10}, "שלום"); err == nil || errors.Is(err, ErrScript) {
		t.Errorf("Hebrew no font has: %v", err)
	}
}

// texts returns the text of each line.
func texts(lines []Line) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.Text
	}
	return out
}
