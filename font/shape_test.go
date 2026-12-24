package font_test

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"golang.org/x/image/font/gofont/goregular"
)

// scriptFonts are the test fonts of complex scripts, by the script each sets.
var scriptFonts = map[string]struct {
	file string
	data func() []byte
	rtl  bool
}{
	"Hebr": {"NotoSansHebrew-Regular.ttf", testfonts.Hebrew, true},
	"Arab": {"NotoNaskhArabic-Regular.ttf", testfonts.Arabic, true},
	"Deva": {"NotoSansDevanagari-Regular.ttf", testfonts.Devanagari, false},
	"Taml": {"NotoSansTamil-Regular.ttf", testfonts.Tamil, false},
	"Thai": {"NotoSansThai-Regular.ttf", testfonts.Thai, false},
	"Sinh": {"NotoSansSinhala-Regular.ttf", testfonts.Sinhala, false},
	"Khmr": {"NotoSansKhmer-Regular.ttf", testfonts.Khmer, false},
	"Mymr": {"NotoSansMyanmar-Regular.ttf", testfonts.Myanmar, false},
}

// shapeCase is a case of testdata/hb-cases.txt: a run of text, with the
// context around it.
type shapeCase struct {
	file, script, direction string
	text, before, after     string
}

// parseCase reads the fields of a case, those of a golden line without the
// output among them.
func parseCase(fields []string) shapeCase {
	c := shapeCase{file: fields[0], script: fields[1], direction: fields[2], text: fields[3]}
	if len(fields) > 4 && fields[4] != "-" {
		c.before = fields[4]
	}
	if len(fields) > 5 && fields[5] != "-" {
		c.after = fields[5]
	}
	return c
}

// shape shapes the case's text with its context.
func (c shapeCase) shape(t testing.TB, f *font.Font) []font.ShapedGlyph {
	t.Helper()
	text := []rune(c.before + c.text + c.after)
	start := len([]rune(c.before))
	glyphs, err := f.Shape(text, start, start+len([]rune(c.text)), c.script, c.direction == "rtl")
	if err != nil {
		t.Fatalf("Shape(%q): %v", c.text, err)
	}
	// hb-shape counts clusters from the start of the run.
	for i := range glyphs {
		glyphs[i].Cluster -= start
	}
	return glyphs
}

// hbFormat writes glyphs as hb-shape writes them without glyph names.
func hbFormat(glyphs []font.ShapedGlyph) string {
	parts := make([]string, len(glyphs))
	for i, g := range glyphs {
		s := fmt.Sprintf("%d=%d", g.GID, g.Cluster)
		if g.X != 0 || g.Y != 0 {
			s += fmt.Sprintf("@%d,%d", g.X, g.Y)
		}
		parts[i] = s + fmt.Sprintf("+%d", g.Advance)
	}
	return "[" + strings.Join(parts, "|") + "]"
}

// readLines returns the tab-separated fields of the lines of a file under
// testdata that are neither empty nor comments.
func readLines(t testing.TB, name string) [][]string {
	t.Helper()
	file, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var lines [][]string
	for s := bufio.NewScanner(file); s.Scan(); {
		if line := s.Text(); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, strings.Split(line, "\t"))
		}
	}
	return lines
}

// TestShapeAsHarfBuzz shapes every case as HarfBuzz's hb-shape did, and
// compares each glyph id, cluster, offset and advance. No difference is known.
// github.com/go-text/typesetting v0.3.5 gave one in eight of the Arabic words:
// its filter of the glyphs a lookup covers missed some, so the lookup was
// skipped. go.mod requires a later commit, which has the fix.
func TestShapeAsHarfBuzz(t *testing.T) {
	cases := readLines(t, "hb-cases.txt")
	golden := readLines(t, "hb-golden.txt")
	if len(cases) != len(golden) {
		t.Fatalf("%d cases and %d golden lines: run scripts/hb-golden.sh", len(cases), len(golden))
	}
	// Not a script's font of its own: Hebrew again, with CFF outlines.
	fonts := map[string]*font.Font{"NotoSansHebrew-Regular.otf": mustParse(t, testfonts.HebrewCFF())}
	for _, sf := range scriptFonts {
		fonts[sf.file] = mustParse(t, sf.data())
	}
	count := map[string]int{}
	for i, fields := range golden {
		c, want := parseCase(fields), fields[len(fields)-1]
		if c != parseCase(cases[i]) {
			t.Fatalf("golden line %d is not of case %q: run scripts/hb-golden.sh", i+1, cases[i])
		}
		count[c.script]++
		f := fonts[c.file]
		if f == nil {
			t.Fatalf("no font %q", c.file)
		}
		if got := hbFormat(c.shape(t, f)); got != want {
			t.Errorf("%s %q %+q:\n got %s\nwant %s", c.script, c.text, c.text, got, want)
		}
	}
	for script := range scriptFonts {
		if count[script] < 15 {
			t.Errorf("%d cases of %s, want at least 15", count[script], script)
		}
	}
}

// TestShapeContext shapes each part of a word with the rest as context, and
// wants the glyphs the whole word gives that part.
func TestShapeContext(t *testing.T) {
	f := mustParse(t, testfonts.Arabic())
	// No two of these letters make a ligature, so every cut is between
	// glyphs.
	text := []rune("محمد بن سعيد")
	whole := shape(t, f, text, 0, len(text), "Arab", true)
	for start := range text {
		for end := start + 1; end <= len(text); end++ {
			got := shape(t, f, text, start, end, "Arab", true)
			want := slices.DeleteFunc(slices.Clone(whole), func(g font.ShapedGlyph) bool {
				return g.Cluster < start || g.Cluster >= end
			})
			if !slices.Equal(got, want) {
				t.Errorf("%d to %d:\n got %s\nwant %s", start, end, hbFormat(got), hbFormat(want))
			}
		}
	}
	// Without the context the letter in the middle of a word stands alone.
	alone := shape(t, f, text[1:2], 0, 1, "Arab", true)
	inside := shape(t, f, text, 1, 2, "Arab", true)
	if alone[0].GID == inside[0].GID {
		t.Errorf("context changes nothing: glyph %d both ways", alone[0].GID)
	}
}

// shape is Shape, which must work.
func shape(t testing.TB, f *font.Font, text []rune, start, end int, script string, rtl bool) []font.ShapedGlyph {
	t.Helper()
	glyphs, err := f.Shape(text, start, end, script, rtl)
	if err != nil {
		t.Fatalf("Shape(%+q, %d, %d, %s): %v", string(text), start, end, script, err)
	}
	return glyphs
}

func TestShapeArguments(t *testing.T) {
	f := mustParse(t, testfonts.Arabic())
	text := []rune("abc")
	for _, r := range [][2]int{{-1, 2}, {2, 1}, {0, 4}, {4, 4}} {
		if _, err := f.Shape(text, r[0], r[1], "Latn", false); err == nil {
			t.Errorf("Shape of range %v: no error", r)
		}
	}
	for _, script := range []string{"", "arab", "ARAB", "Arabic", "Qqqq", "dev2"} {
		if _, err := f.Shape(text, 0, 3, script, false); err == nil {
			t.Errorf("Shape of script %q: no error", script)
		}
		if f.CanShape(script) {
			t.Errorf("CanShape(%q) = true", script)
		}
	}
	for _, text := range [][]rune{nil, []rune("abc")} {
		glyphs, err := f.Shape(text, len(text), len(text), "Latn", false)
		if err != nil || len(glyphs) != 0 {
			t.Errorf("Shape of an empty range: %v, %v", glyphs, err)
		}
	}
}

// TestShapeIgnorables checks that joiners and direction controls show nothing
// and take no room, in a font with glyphs for them and in one without.
func TestShapeIgnorables(t *testing.T) {
	ignorables := []rune{
		0x00AD, 0x034F, 0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0x2066, 0x2067,
		0x2068, 0x2069, 0xFE0F, 0xFEFF,
	}
	fonts := []struct {
		script string
		data   []byte
	}{
		{"Arab", testfonts.Arabic()},
		{"Deva", testfonts.Devanagari()},
		{"Latn", goregular.TTF},
	}
	for _, tf := range fonts {
		f := mustParse(t, tf.data)
		space, ok := f.Glyph(' ')
		if !ok {
			t.Fatal("no space glyph")
		}
		tables := tablesOf(tf.data)
		for _, r := range ignorables {
			glyphs := shape(t, f, []rune{r}, 0, 1, tf.script, false)
			for _, g := range glyphs {
				if g.Advance != 0 || len(glyphsOf(tables).data(int(g.GID))) != 0 {
					t.Errorf("%s: %U: glyph %d of advance %d shows", tf.script, r, g.GID, g.Advance)
				}
				if g.GID != space {
					t.Errorf("%s: %U: glyph %d, want the space %d", tf.script, r, g.GID, space)
				}
			}
		}
	}
}

// TestShapeAdvances checks that a glyph the font does not position is as wide
// as Font.Advance says, and that the font's own character map is used.
func TestShapeAdvances(t *testing.T) {
	for script, sf := range scriptFonts {
		f := mustParse(t, sf.data())
		for r := rune(0x20); r < 0x2000; r++ {
			gid, ok := f.Glyph(r)
			if !ok || !unicode.IsLetter(r) {
				continue
			}
			glyphs := shape(t, f, []rune{r}, 0, 1, script, sf.rtl)
			// Some letters are decomposed or made another glyph.
			if len(glyphs) != 1 || glyphs[0].GID != gid {
				continue
			}
			if got, want := glyphs[0].Advance, f.Advance(gid); got != want && glyphs[0].X == 0 {
				t.Errorf("%s: %U: advance %d, Font.Advance %d", script, r, got, want)
			}
		}
	}
}

// TestShapeWithoutLayoutTables shapes with fonts that have no GSUB, GPOS or
// GDEF: the scripts that need none are still set.
func TestShapeWithoutLayoutTables(t *testing.T) {
	strip := func(data []byte) []byte {
		return rebuild(data, func(tables map[string][]byte) {
			delete(tables, "GSUB")
			delete(tables, "GPOS")
			delete(tables, "GDEF")
		})
	}
	hebrew := mustParse(t, strip(testfonts.Hebrew()))
	// The points must sit on their letters by the fallback positioning.
	glyphs := shape(t, hebrew, []rune("שָׁ"), 0, 3, "Hebr", true)
	if len(glyphs) == 0 {
		t.Fatal("no glyphs")
	}
	for _, g := range glyphs {
		if g.GID == 0 {
			t.Errorf("Hebrew: %s has a missing glyph", hbFormat(glyphs))
		}
	}
	thai := mustParse(t, strip(testfonts.Thai()))
	if glyphs := shape(t, thai, []rune("ที่นี่"), 0, 6, "Thai", false); len(glyphs) != 6 {
		t.Errorf("Thai: %s", hbFormat(glyphs))
	}
	latin := mustParse(t, goregular.TTF)
	glyphs = shape(t, latin, []rune("Ame\u0301lie"), 0, 7, "Latn", false)
	// The accent composes with its letter.
	if e, _ := latin.Glyph('é'); len(glyphs) != 6 || glyphs[2].GID != e || glyphs[2].Cluster != 2 || glyphs[3].Cluster != 4 {
		t.Errorf("Latin: %s", hbFormat(glyphs))
	}
}

// TestShapeBrokenSyllables: with a font not shaped with before, go-text
// panicked on these.
func TestShapeBrokenSyllables(t *testing.T) {
	for _, text := range []string{"\u1039\u1039\u1031\u1031\u102c", " \u102c\u1031b\u1039\u102c\u1031\u1031"} {
		r := []rune(text)
		shape(t, mustParse(t, testfonts.Myanmar()), r, 0, len(r), "Mymr", false)
	}
}

// TestShapeArabicFallback shapes Arabic with a font that has no GSUB and the
// presentation forms in its character map.
func TestShapeArabicFallback(t *testing.T) {
	f := mustParse(t, rebuild(testfonts.Arabic(), func(tables map[string][]byte) { delete(tables, "GSUB") }))
	if !f.CanShape("Arab") {
		t.Fatal("CanShape = false")
	}
	// Letters the presentation forms have no ligature of.
	glyphs := shape(t, f, []rune("سعد"), 0, 3, "Arab", true)
	// In visual order: dal final, ain medial, seen initial.
	var got, want []uint16
	for _, g := range glyphs {
		got = append(got, g.GID)
	}
	for _, r := range []rune{0xFEAA, 0xFECC, 0xFEB3} {
		gid, ok := f.Glyph(r)
		if !ok {
			t.Fatalf("no glyph for %U", r)
		}
		want = append(want, gid)
	}
	if !slices.Equal(got, want) {
		t.Errorf("glyphs %v, want the presentation forms %v", got, want)
	}
}

func TestCanShape(t *testing.T) {
	plain := []string{"Latn", "Grek", "Cyrl", "Armn", "Geor", "Hani", "Hira", "Kana", "Bopo", "Hang", "Hebr", "Thaa", "Thai", "Laoo", "Zyyy", "Zinh", "Zzzz"}
	complexScripts := []string{"Arab", "Syrc", "Nkoo", "Deva", "Beng", "Guru", "Gujr", "Orya", "Taml", "Telu", "Knda", "Mlym", "Sinh", "Khmr", "Mymr", "Tibt", "Mong", "Adlm"}
	check := func(t *testing.T, data []byte, can ...string) {
		t.Helper()
		f := mustParse(t, data)
		for _, s := range plain {
			if !f.CanShape(s) {
				t.Errorf("CanShape(%s) = false", s)
			}
		}
		for _, s := range complexScripts {
			if got, want := f.CanShape(s), slices.Contains(can, s); got != want {
				t.Errorf("CanShape(%s) = %v, want %v", s, got, want)
			}
		}
	}
	own := map[string][]string{
		"Arab": {"Arab"}, "Deva": {"Deva"}, "Taml": {"Taml"}, "Sinh": {"Sinh"},
		"Khmr": {"Khmr"}, "Mymr": {"Mymr"}, "Hebr": nil, "Thai": nil,
	}
	for script, sf := range scriptFonts {
		t.Run(script, func(t *testing.T) { check(t, sf.data(), own[script]...) })
	}
	t.Run("GoRegular", func(t *testing.T) { check(t, goregular.TTF) })
	t.Run("Devanagari without GSUB", func(t *testing.T) {
		check(t, rebuild(testfonts.Devanagari(), func(tb map[string][]byte) { delete(tb, "GSUB") }))
	})
	t.Run("garbage GSUB", func(t *testing.T) {
		check(t, rebuild(testfonts.Devanagari(), func(tb map[string][]byte) { tb["GSUB"] = []byte("garbage") }))
	})
	// 'DFLT' alone does not count, and neither does the old Myanmar tag.
	retag := func(data []byte, from, to string) []byte {
		return rebuild(data, func(tb map[string][]byte) {
			gsub := tb["GSUB"]
			list := u16(gsub, 4)
			for i := range u16(gsub, list) {
				if rec := list + 2 + 6*i; string(gsub[rec:rec+4]) == from {
					copy(gsub[rec:], to)
				}
			}
		})
	}
	t.Run("Myanmar with mymr", func(t *testing.T) { check(t, retag(testfonts.Myanmar(), "mym2", "mymr")) })
	// The script records stay in order.
	t.Run("Devanagari with deva alone", func(t *testing.T) {
		check(t, retag(testfonts.Devanagari(), "dev2", "cyrl"), "Deva")
	})
	t.Run("Sinhala with DFLT alone", func(t *testing.T) { check(t, retag(testfonts.Sinhala(), "sinh", "latn")) })
	// Without GSUB or a 'arab' record the presentation forms serve.
	t.Run("Arabic without GSUB", func(t *testing.T) {
		check(t, rebuild(testfonts.Arabic(), func(tb map[string][]byte) { delete(tb, "GSUB") }), "Arab")
	})
}

// TestShapeConcurrent shapes with one font from many goroutines, which the
// race detector watches, and wants what one alone gets.
func TestShapeConcurrent(t *testing.T) {
	f := mustParse(t, testfonts.Devanagari())
	words := []string{"श्रीनिवास", "कृष्णमूर्ति", "हर्षवर्धन", "Ada", "लक्ष्मी"}
	scripts := []string{"Deva", "Deva", "Deva", "Latn", "Deva"}
	want := make([]string, len(words))
	lone := mustParse(t, testfonts.Devanagari())
	for i, w := range words {
		r := []rune(w)
		want[i] = hbFormat(shape(t, lone, r, 0, len(r), scripts[i], false))
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range 200 {
				i := (g + n) % len(words)
				r := []rune(words[i])
				glyphs, err := f.Shape(r, 0, len(r), scripts[i], false)
				if err != nil {
					t.Errorf("Shape: %v", err)
					return
				}
				if got := hbFormat(glyphs); got != want[i] {
					t.Errorf("%q: %s, want %s", words[i], got, want[i])
					return
				}
				f.CanShape(scripts[i])
			}
		}()
	}
	wg.Wait()
}

// TestShapeSubset checks that a subset for shaped text holds the outline of
// every glyph of it, with the parts of composite ones.
func TestShapeSubset(t *testing.T) {
	cases := readLines(t, "hb-cases.txt")
	for script, sf := range scriptFonts {
		t.Run(script, func(t *testing.T) {
			f := mustParse(t, sf.data())
			var gids []uint16
			for _, fields := range cases {
				if c := parseCase(fields); c.file == sf.file {
					for _, g := range c.shape(t, f) {
						gids = append(gids, g.GID)
					}
				}
			}
			sub, err := f.Subset(gids)
			if err != nil {
				t.Fatal(err)
			}
			checkSubset(t, sf.data(), sub, gids)
		})
	}
}

// TestShapeSubstitutesMissingGlyph gives Shape a font whose GSUB substitutes
// a glyph the font does not have.
func TestShapeSubstitutesMissingGlyph(t *testing.T) {
	data := testfonts.Arabic()
	gid, _ := mustParse(t, data).Glyph('a')
	// A GSUB with one lookup, a single substitution of the glyph of 'a' by
	// glyph 60000, in the 'ccmp' feature of 'DFLT'.
	gsub := []byte{
		0, 1, 0, 0, 0, 10, 0, 30, 0, 44, // header: scripts, features, lookups
		0, 1, 'D', 'F', 'L', 'T', 0, 8, // ScriptList
		0, 4, 0, 0, // Script: default LangSys at 4
		0, 0, 0xFF, 0xFF, // LangSys, whose features follow
		0, 0, // (patched below)
		0, 1, 'c', 'c', 'm', 'p', 0, 8, // FeatureList
		0, 0, 0, 1, 0, 0, // Feature: lookup 0
		0, 1, 0, 4, // LookupList
		0, 1, 0, 0, 0, 1, 0, 8, // Lookup: single substitution
		0, 2, 0, 8, 0, 1, 0xEA, 0x60, // format 2: coverage at 8, glyph 60000
		0, 1, 0, 1, byte(gid >> 8), byte(gid), // coverage
	}
	// The LangSys is lookupOrder, required feature, count and indices.
	gsub = slices.Concat(gsub[:18],
		[]byte{0, 4, 0, 0, 0, 0, 0xFF, 0xFF, 0, 1, 0, 0},
		gsub[28:])
	w16(gsub, 6, 30)
	w16(gsub, 8, 44)
	f := mustParse(t, rebuild(data, func(tb map[string][]byte) { tb["GSUB"] = gsub }))
	_, err := f.Shape([]rune("a"), 0, 1, "Latn", false)
	if err == nil || !strings.Contains(err.Error(), "glyph 60000") {
		t.Errorf("Shape: %v, want an error naming glyph 60000", err)
	}
}

func BenchmarkShape(b *testing.B) {
	for _, bc := range []struct {
		script, text string
	}{
		{"Arab", "محمد عبد الله"},
		{"Deva", "कृष्णमूर्ति"},
		{"Hebr", "יְהוּדָה"},
	} {
		sf := scriptFonts[bc.script]
		text := []rune(bc.text)
		f := mustParse(b, sf.data())
		b.Run(bc.script, func(b *testing.B) {
			for b.Loop() {
				shape(b, f, text, 0, len(text), bc.script, sf.rtl)
			}
		})
		// The first call of a font reads its tables.
		b.Run(bc.script+"/first", func(b *testing.B) {
			for b.Loop() {
				shape(b, mustParse(b, sf.data()), text, 0, len(text), bc.script, sf.rtl)
			}
		})
	}
}
