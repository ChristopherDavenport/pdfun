package font_test

import (
	"math"
	"sync"
	"testing"

	"github.com/christopherdavenport/pdfun/font"
	xfont "golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
)

// oracle answers the questions of this package with x/image's sfnt reader,
// which shares no code with it.
type oracle struct {
	t    testing.TB
	f    *sfnt.Font
	buf  sfnt.Buffer
	ppem fixed.Int26_6 // one font unit to the pixel
}

func newOracle(t testing.TB, data []byte) *oracle {
	t.Helper()
	f, err := sfnt.Parse(data)
	if err != nil {
		t.Fatalf("sfnt.Parse: %v", err)
	}
	return &oracle{t: t, f: f, ppem: fixed.I(int(f.UnitsPerEm()))}
}

// units converts a length sfnt gives at o.ppem to font units, which it must
// be a whole number of.
func (o *oracle) units(v fixed.Int26_6) int {
	o.t.Helper()
	if v&63 != 0 {
		o.t.Fatalf("sfnt: %v is not a whole number of font units", v)
	}
	return int(v >> 6)
}

func (o *oracle) glyph(r rune) int {
	o.t.Helper()
	gid, err := o.f.GlyphIndex(&o.buf, r)
	if err != nil {
		o.t.Fatalf("sfnt.GlyphIndex(%U): %v", r, err)
	}
	return int(gid)
}

func (o *oracle) advance(gid int) int {
	o.t.Helper()
	adv, err := o.f.GlyphAdvance(&o.buf, sfnt.GlyphIndex(gid), o.ppem, xfont.HintingNone)
	if err != nil {
		o.t.Fatalf("sfnt.GlyphAdvance(%d): %v", gid, err)
	}
	return o.units(adv)
}

// checkGlyphs compares Glyph with the oracle for the runes from lo to hi.
func checkGlyphs(t *testing.T, f *font.Font, o *oracle, lo, hi rune) (found int) {
	t.Helper()
	for r := lo; r <= hi; r++ {
		gid, ok := f.Glyph(r)
		want := o.glyph(r)
		if int(gid) != want || ok != (want != 0) {
			t.Errorf("Glyph(%U) = %d, %v; sfnt has %d", r, gid, ok, want)
		}
		if ok {
			found++
		}
	}
	return found
}

func TestGlyphAgainstSfnt(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		f, o := mustParse(t, tf.data), newOracle(t, tf.data)
		// The ranges the task names lie in the first; it is as cheap to
		// compare the whole Basic Multilingual Plane.
		found := checkGlyphs(t, f, o, 0, 0xFFFF)
		if found < 200 {
			t.Errorf("the font has glyphs for %d characters of the BMP only", found)
		}
		for _, r := range []rune{0x10000, 0x1D11E, 0x1F600, 0x20000, 0xE0001, 0x10FFFD, 0x10FFFF} {
			checkGlyphs(t, f, o, r, r)
		}
		for _, r := range []rune{-1, math.MinInt32, 0x110000, math.MaxInt32} {
			if gid, ok := f.Glyph(r); gid != 0 || ok {
				t.Errorf("Glyph(%#x) = %d, %v for a rune outside Unicode", r, gid, ok)
			}
		}
	})
}

func TestAdvanceAgainstSfnt(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		f, o := mustParse(t, tf.data), newOracle(t, tf.data)
		if got, want := f.UnitsPerEm(), int(o.f.UnitsPerEm()); got != want {
			t.Errorf("UnitsPerEm = %d, sfnt has %d", got, want)
		}
		if got, want := f.NumGlyphs(), o.f.NumGlyphs(); got != want {
			t.Fatalf("NumGlyphs = %d, sfnt has %d", got, want)
		}
		widths := map[int]bool{}
		for gid := range f.NumGlyphs() {
			got, want := f.Advance(uint16(gid)), o.advance(gid)
			if got != want {
				t.Errorf("Advance(%d) = %d, sfnt has %d", gid, got, want)
			}
			widths[got] = true
		}
		if tf.name != "GoMono" && len(widths) < 10 {
			t.Errorf("the glyphs have %d different advances only", len(widths))
		}
		for _, gid := range []int{f.NumGlyphs(), f.NumGlyphs() + 1, 0xFFFF} {
			if got := f.Advance(uint16(gid)); got != 0 {
				t.Errorf("Advance(%d) = %d for a glyph the font does not have", gid, got)
			}
		}
	})
}

func TestMeasure(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		f, o := mustParse(t, tf.data), newOracle(t, tf.data)
		// U+4E2D is in none of the fonts and counts as glyph 0.
		for _, s := range []string{"", "Hello, Wörld! ÄÖÜ fi", "a\u4e2db", "\u4e2d", "\xff"} {
			want := 0
			for _, r := range s {
				want += o.advance(o.glyph(r))
			}
			if got := f.Measure(s); got != want {
				t.Errorf("Measure(%q) = %d, the advances sfnt has sum to %d", s, got, want)
			}
		}
		if got, want := f.Measure("\u4e2d"), f.Advance(0); got != want || want == 0 {
			t.Errorf("Measure of a character without a glyph = %d, glyph 0 is %d wide", got, want)
		}
	})
}

func TestMetricsAgainstSfnt(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		f, o := mustParse(t, tf.data), newOracle(t, tf.data)
		name, err := o.f.Name(&o.buf, sfnt.NameIDPostScript)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Name(); got != name || got == "" {
			t.Errorf("Name = %q, sfnt has %q", got, name)
		}
		post := o.f.PostTable()
		if got := f.ItalicAngle(); got != post.ItalicAngle {
			t.Errorf("ItalicAngle = %v, sfnt has %v", got, post.ItalicAngle)
		}
		if got := f.FixedPitch(); got != post.IsFixedPitch {
			t.Errorf("FixedPitch = %v, sfnt has %v", got, post.IsFixedPitch)
		}
		// sfnt has y grow downwards.
		box, err := o.f.Bounds(&o.buf, o.ppem, xfont.HintingNone)
		if err != nil {
			t.Fatal(err)
		}
		want := [4]int{o.units(box.Min.X), o.units(-box.Max.Y), o.units(box.Max.X), o.units(-box.Min.Y)}
		if got := f.BBox(); got != want {
			t.Errorf("BBox = %v, sfnt has %v", got, want)
		}
		metrics, err := o.f.Metrics(&o.buf, o.ppem, xfont.HintingNone)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := f.CapHeight(), o.units(metrics.CapHeight); got != want {
			t.Errorf("CapHeight = %d, sfnt has %d", got, want)
		}

		// sfnt gives hhea's ascent and descent only; the typographic ones
		// are read from the OS/2 table here.
		os2 := tablesOf(tf.data)["OS/2"]
		if got, want := f.Ascent(), i16(os2, 68); got != want || got <= 0 {
			t.Errorf("Ascent = %d, sTypoAscender is %d", got, want)
		}
		if got, want := f.Descent(), i16(os2, 70); got != want || got >= 0 {
			t.Errorf("Descent = %d, sTypoDescender is %d", got, want)
		}
		if f.CapHeight() <= 0 || f.CapHeight() > f.Ascent() {
			t.Errorf("CapHeight = %d with an ascent of %d", f.CapHeight(), f.Ascent())
		}
	})
}

func TestFixedPitch(t *testing.T) {
	if !mustParse(t, gomono.TTF).FixedPitch() {
		t.Error("Go Mono is not of fixed pitch")
	}
	if mustParse(t, goregular.TTF).FixedPitch() {
		t.Error("Go Regular is of fixed pitch")
	}
}

// TestMetricsFallbacks checks where the metrics come from when the OS/2 and
// post tables are missing, old or empty. Go Regular has an ascender of 1935
// and a descender of -432 in hhea, and other values in OS/2.
func TestMetricsFallbacks(t *testing.T) {
	orig := tablesOf(goregular.TTF)
	hheaAscent, hheaDescent := i16(orig["hhea"], 4), i16(orig["hhea"], 6)
	typoAscent, typoDescent, capHeight := i16(orig["OS/2"], 68), i16(orig["OS/2"], 70), i16(orig["OS/2"], 88)
	if hheaAscent == typoAscent || hheaDescent == typoDescent || capHeight == typoAscent {
		t.Fatal("Go Regular's hhea and OS/2 agree, so the test would tell nothing")
	}
	tests := []struct {
		name                       string
		edit                       func(tables map[string][]byte)
		ascent, descent, capHeight int
	}{
		{"unchanged", func(map[string][]byte) {}, typoAscent, typoDescent, capHeight},
		{"no OS/2", func(tb map[string][]byte) { delete(tb, "OS/2") }, hheaAscent, hheaDescent, hheaAscent},
		{"typographic ascender zero", func(tb map[string][]byte) { w16(tb["OS/2"], 68, 0) }, hheaAscent, typoDescent, capHeight},
		{"typographic descender zero", func(tb map[string][]byte) { w16(tb["OS/2"], 70, 0) }, typoAscent, hheaDescent, capHeight},
		{"cap height zero", func(tb map[string][]byte) { w16(tb["OS/2"], 88, 0) }, typoAscent, typoDescent, typoAscent},
		{"version 1", func(tb map[string][]byte) { w16(tb["OS/2"], 0, 1) }, typoAscent, typoDescent, typoAscent},
		{"version 1 length", func(tb map[string][]byte) { tb["OS/2"] = tb["OS/2"][:86]; w16(tb["OS/2"], 0, 1) }, typoAscent, typoDescent, typoAscent},
		{"version 2 cut before the cap height", func(tb map[string][]byte) { tb["OS/2"] = tb["OS/2"][:88] }, typoAscent, typoDescent, typoAscent},
		{"Apple's 68 bytes", func(tb map[string][]byte) { tb["OS/2"] = tb["OS/2"][:68]; w16(tb["OS/2"], 0, 0) }, hheaAscent, hheaDescent, hheaAscent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := mustParse(t, rebuild(goregular.TTF, tt.edit))
			if got := [3]int{f.Ascent(), f.Descent(), f.CapHeight()}; got != [3]int{tt.ascent, tt.descent, tt.capHeight} {
				t.Errorf("Ascent, Descent, CapHeight = %v, want %d, %d, %d", got, tt.ascent, tt.descent, tt.capHeight)
			}
		})
	}
}

func TestItalicAngle(t *testing.T) {
	tests := []struct {
		fixed int64 // 16.16
		want  float64
	}{
		{0, 0},
		{0xFFF40000, -12},
		{0xFFF48000, -11.5},
		{0x00094000, 9.25},
	}
	for _, tt := range tests {
		data := rebuild(goregular.TTF, func(tb map[string][]byte) { w32(tb["post"], 4, tt.fixed) })
		f, o := mustParse(t, data), newOracle(t, data)
		if got := f.ItalicAngle(); got != tt.want || got != o.f.PostTable().ItalicAngle {
			t.Errorf("ItalicAngle of %#08x = %v, want %v; sfnt has %v", tt.fixed, got, tt.want, o.f.PostTable().ItalicAngle)
		}
	}
	f := mustParse(t, rebuild(gomono.TTF, func(tb map[string][]byte) { delete(tb, "post") }))
	if f.ItalicAngle() != 0 || f.FixedPitch() {
		t.Errorf("without a post table: ItalicAngle %v, FixedPitch %v", f.ItalicAngle(), f.FixedPitch())
	}
}

func TestName(t *testing.T) {
	long := "A123456789B123456789C123456789D123456789E123456789F123456789G123456789"
	outside := nameTable(nameRec{3, 1, 6, utf16be("Outside")})
	w16(outside, 6+10, 1000) // the string's offset
	tests := []struct {
		name  string
		table []byte // nil for no name table
		want  string
	}{
		{"no table", nil, "Font"},
		{"no records", nameTable(), "Font"},
		{"no PostScript name", nameTable(nameRec{3, 1, 4, utf16be("Full Name")}), "Font"},
		{"Windows", nameTable(nameRec{3, 1, 6, utf16be("Sans-Bold_1.0+x")}), "Sans-Bold_1.0+x"},
		{"Windows full Unicode", nameTable(nameRec{3, 10, 6, utf16be("A\U0001F600B")}), "AB"},
		{"Unicode platform", nameTable(nameRec{0, 3, 6, utf16be("Uni")}), "Uni"},
		{"Macintosh", nameTable(nameRec{1, 0, 6, []byte("My Font/Bold#1 (x)\x8a")}), "MyFontBold1x"},
		{"characters dropped", nameTable(nameRec{3, 1, 6, utf16be("Ärger [Sans] / <1>%{2}\x00")}), "rgerSans12"},
		{"Windows before Macintosh", nameTable(nameRec{1, 0, 6, []byte("Mac")}, nameRec{3, 1, 6, utf16be("Win")}), "Win"},
		{"Windows name empties", nameTable(nameRec{1, 0, 6, []byte("Nihon")}, nameRec{3, 1, 6, utf16be("日本")}), "Nihon"},
		{"nothing left", nameTable(nameRec{3, 1, 6, utf16be("日本 語")}), "Font"},
		{"other encodings", nameTable(nameRec{1, 1, 6, []byte("Japanese")}, nameRec{3, 0, 6, utf16be("Symbol")}, nameRec{2, 0, 6, []byte("ISO")}), "Font"},
		{"odd length", nameTable(nameRec{3, 1, 6, append(utf16be("Odd"), 'x')}), "Odd"},
		{"too long", nameTable(nameRec{3, 1, 6, utf16be(long)}), long[:63]},
		{"string outside the table", outside, "Font"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := rebuild(goregular.TTF, func(tb map[string][]byte) {
				delete(tb, "name")
				if tt.table != nil {
					tb["name"] = tt.table
				}
			})
			if got := mustParse(t, data).Name(); got != tt.want {
				t.Errorf("Name = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestCmapFormat4 reads a subtable with segments mapped by delta, one of them
// wrapping around 65536, and two mapped through the glyph array, one of them
// with a delta on top: forms the test fonts do not all have.
func TestCmapFormat4(t *testing.T) {
	data := withCmap(cmapTable(cmapSub{3, 1, cmap4(
		seg4{start: 'A', end: 'C', delta: 10 - 'A'},
		seg4{start: 'a', end: 'd', glyphs: []int{5, 0, 7, 8}},
		seg4{start: 0x100, end: 0x102, delta: 3, glyphs: []int{20, 0, 0xFFFF}},
		seg4{start: 0x2000, end: 0x2001, delta: 0x10000 - 0x2000 + 30},
		seg4{start: 0x3000, end: 0x3000, delta: 0x10000 - 0x3000 + 712},
	)}))
	f, o := mustParse(t, data), newOracle(t, data)
	want := map[rune]int{
		'A': 10, 'B': 11, 'C': 12,
		'a': 5, 'c': 7, 'd': 8, // 'b' maps to 0: no glyph
		0x100: 23, 0x102: 2, // 0x101 maps to 0; 0xFFFF+3 wraps to 2
		0x2000: 30, 0x2001: 31,
		// 0x3000 maps to 712, one beyond the font's glyphs
	}
	for r := rune(0); r <= 0xFFFF; r++ {
		gid, ok := f.Glyph(r)
		if int(gid) != want[r] || ok != (want[r] != 0) {
			t.Errorf("Glyph(%U) = %d, %v; want %d", r, gid, ok, want[r])
		}
		// sfnt is no oracle for two of the segments. It does not look at
		// the number of glyphs, and it leaves out the delta that OpenType
		// has added to a glyph taken from the glyph array.
		if r != 0x3000 && (r < 0x100 || r > 0x102) && int(gid) != o.glyph(r) {
			t.Errorf("Glyph(%U) = %d, sfnt has %d", r, gid, o.glyph(r))
		}
	}
}

func TestCmapFormat12(t *testing.T) {
	sub := cmap12(
		[3]int64{'A', 'Z', 36},
		[3]int64{0x1F600, 0x1F64F, 100},
		[3]int64{0x20000, 0x2FFFF, 700}, // runs past the font's 712 glyphs
		[3]int64{0x30000, 0x10FFFF, 0xFFFFFF00},
	)
	data := withCmap(cmapTable(cmapSub{3, 10, sub}))
	f, o := mustParse(t, data), newOracle(t, data)
	tests := []struct {
		r   rune
		gid uint16
	}{
		{'A', 36}, {'M', 48}, {'Z', 61}, {'@', 0}, {'[', 0}, {0, 0},
		{0x1F5FF, 0}, {0x1F600, 100}, {0x1F64F, 179}, {0x1F650, 0},
		{0x20000, 700}, {0x2000B, 711}, {0x2000C, 0}, {0x2FFFF, 0},
		{0x30000, 0}, {0x30100, 0}, {0x10FFFF, 0},
	}
	for _, tt := range tests {
		gid, ok := f.Glyph(tt.r)
		if gid != tt.gid || ok != (tt.gid != 0) {
			t.Errorf("Glyph(%U) = %d, %v; want %d", tt.r, gid, ok, tt.gid)
		}
	}
	for r := rune(0); r < 0x20000; r++ {
		if gid, _ := f.Glyph(r); int(gid) != o.glyph(r) {
			t.Errorf("Glyph(%U) = %d, sfnt has %d", r, gid, o.glyph(r))
		}
	}
}

// TestCmapChoice checks which subtable is read when a font has several.
func TestCmapChoice(t *testing.T) {
	four := func(gid int) []byte { return cmap4(seg4{start: 'A', end: 'A', delta: gid - 'A'}) }
	twelve := func(gid int64) []byte { return cmap12([3]int64{'A', 'A', gid}) }
	tests := []struct {
		name string
		subs []cmapSub
		want uint16
	}{
		{"full Unicode before BMP", []cmapSub{{3, 1, four(1)}, {3, 10, twelve(2)}}, 2},
		{"full Unicode before BMP, listed first", []cmapSub{{0, 4, twelve(2)}, {3, 1, four(1)}}, 2},
		{"Unicode platform, full", []cmapSub{{0, 3, four(1)}, {0, 6, twelve(2)}}, 2},
		{"Windows BMP", []cmapSub{{1, 0, four(9)}, {3, 1, four(1)}}, 1},
		{"Unicode platform, BMP", []cmapSub{{0, 0, four(1)}, {3, 0, four(9)}}, 1},
		{"Unicode 2.0 BMP", []cmapSub{{0, 3, four(1)}}, 1},
		{"format 4 where 12 is due", []cmapSub{{3, 10, four(1)}}, 1},
		{"format 12 where 4 is due", []cmapSub{{3, 1, twelve(1)}}, 1},
		{"BMP in format 4 before a misplaced format 12", []cmapSub{{0, 3, twelve(9)}, {3, 1, four(1)}}, 1},
		{"variation sequences passed over", []cmapSub{{0, 5, twelve(9)}, {3, 1, four(1)}}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := mustParse(t, withCmap(cmapTable(tt.subs...)))
			if gid, _ := f.Glyph('A'); gid != tt.want {
				t.Errorf("Glyph('A') = %d, want %d", gid, tt.want)
			}
		})
	}
}

// TestConcurrentUse reads one Font from several goroutines, for the race
// detector to watch.
func TestConcurrentUse(t *testing.T) {
	f := mustParse(t, goregular.TTF)
	want, err := f.Subset(gidsOf(f, "concurrent"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				got, err := f.Subset(gidsOf(f, "concurrent"))
				if err != nil || len(got) != len(want) || f.Measure("concurrent") == 0 || f.Name() == "" {
					t.Error("a concurrent reader saw another font")
				}
			}
		})
	}
	wg.Wait()
}
