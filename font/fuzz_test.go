package font_test

import (
	"bytes"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"golang.org/x/image/font/gofont/goregular"
)

// smallFont returns a font file of a few kilobytes: a subset of Go Regular
// with the given cmap table and the font's name, OS/2 and post tables. The
// fuzzer gets further with it than with a whole font, where a changed byte
// is most often one of an outline.
func smallFont(t testing.TB, cmap []byte) []byte {
	t.Helper()
	f := mustParse(t, goregular.TTF)
	sub, err := f.Subset(gidsOf(f, "AZaz"))
	if err != nil {
		t.Fatal(err)
	}
	orig := tablesOf(goregular.TTF)
	tables := tablesOf(sub)
	tables["cmap"] = cmap
	for _, tag := range []string{"name", "OS/2", "post"} {
		tables[tag] = orig[tag]
	}
	return buildSFNT(tables)
}

// fuzzSeeds returns font files for the fuzzer to start from: the test
// fonts, and small ones with each kind of cmap subtable and with composite
// glyphs.
func fuzzSeeds(t testing.TB) [][]byte {
	t.Helper()
	four := cmap4(seg4{start: 'A', end: 'Z', delta: 1}, seg4{start: 'a', end: 'd', glyphs: []int{1, 2, 3, 4}})
	twelve := cmap12([3]int64{'A', 'Z', 1}, [3]int64{'a', 'z', 30}, [3]int64{0x1F600, 0x1F64F, 3})
	composites := glyphFont(simpleGlyph(), compositeGlyph(part{2, argWords | twoByTwo}, part{3, scale}, part{4, 0}),
		compositeGlyph(part{3, xyScale}), simpleGlyph(), compositeGlyph(part{1, argWords}))
	seeds := [][]byte{
		smallFont(t, cmapTable(cmapSub{3, 1, four})),
		smallFont(t, cmapTable(cmapSub{0, 3, four}, cmapSub{3, 10, twelve})),
		rebuild(composites, func(tb map[string][]byte) {
			tb["cmap"] = cmapTable(cmapSub{3, 1, cmap4(seg4{start: 'A', end: 'D', delta: 0x10000 - 'A' + 1})})
		}),
	}
	for _, tf := range goFonts() {
		seeds = append(seeds, tf.data)
	}
	if gv := greatVibes(); gv != nil {
		seeds = append(seeds, gv)
	}
	// A CFF font.
	seeds = append(seeds, testfonts.CJK())
	return seeds
}

// TestFuzzSeeds checks that the seeds are fonts Parse reads, so that the
// fuzzer starts from files that reach every reader.
func TestFuzzSeeds(t *testing.T) {
	for i, seed := range fuzzSeeds(t) {
		f, err := font.Parse(seed)
		if err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		exercise(t, f, seed)
		if _, ok := f.Glyph('A'); !ok {
			t.Errorf("seed %d: no glyph for 'A'", i)
		}
	}
}

// corruptions is the number of damaged files TestParseCorrupted reads of
// each seed.
const corruptions = 20000

// TestParseCorrupted overwrites a few bytes of the tables of the small seeds
// with values that are often limits, and leaves the directory alone, so that
// the damage reaches the readers of the tables. It is the fuzzer's work in
// small, done on every run: nothing may panic, and a font that is read must
// work.
func TestParseCorrupted(t *testing.T) {
	values := []byte{0x00, 0x01, 0x7F, 0x80, 0xFF}
	rng := rand.New(rand.NewPCG(1, 2))
	for i, seed := range fuzzSeeds(t)[:3] {
		body := 12 + 16*u16(seed, 4)
		parsed := 0
		for range corruptions {
			data := bytes.Clone(seed)
			for range 1 + rng.IntN(4) {
				at := body + rng.IntN(len(data)-body)
				if rng.IntN(4) == 0 {
					data[at] = byte(rng.IntN(256))
				} else {
					data[at] = values[rng.IntN(len(values))]
				}
			}
			f, err := font.Parse(data)
			if (f == nil) == (err == nil) {
				t.Fatalf("Parse: font %v, error %v", f != nil, err)
			}
			if err == nil {
				parsed++
				exercise(t, f, data)
			}
		}
		if parsed == 0 || parsed == corruptions {
			t.Errorf("seed %d: %d of %d damaged files are read", i, parsed, corruptions)
		}
	}
}

// FuzzParse reads whatever the fuzzer makes of the seeds. Parse must refuse
// it or return a font whose every method, Subset among them, works without
// a panic.
func FuzzParse(f *testing.F) {
	// The last are CFF fonts without the letters TestFuzzSeeds asks for.
	for _, seed := range append(fuzzSeeds(f), cffSeeds()[:3]...) {
		f.Add(seed)
	}
	small := smallFont(f, cmapTable(cmapSub{3, 1, cmap4(seg4{start: 'A', end: 'Z', delta: 1})}))
	f.Add(buildTTC(small, renamed(small, "Second"), cffSeeds()[0]))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := font.Parse(data)
		if (parsed == nil) == (err == nil) {
			t.Fatalf("Parse: font %v, error %v", parsed != nil, err)
		}
		if err == nil {
			exercise(t, parsed, data)
		}
		names, err := font.Names(data)
		if (names == nil) == (err == nil) {
			t.Fatalf("Names: %d, error %v", len(names), err)
		}
		if parsed != nil && (len(names) != 1 || names[0] != parsed.Name()) {
			t.Fatalf("Names = %q of a font named %q", names, parsed.Name())
		}
		if !bytes.HasPrefix(data, []byte("ttcf")) {
			return
		}
		for i := range min(len(names), 3) {
			if parsed, err := font.ParseIndex(data, i); err == nil {
				if parsed.Name() != names[i] {
					t.Fatalf("font %d is %q, and Names has %q", i, parsed.Name(), names[i])
				}
				exercise(t, parsed, nil)
			}
		}
	})
}

// layoutSeeds are the test fonts whose layout tables are damaged, each with
// text that runs through them.
var layoutSeeds = []struct {
	script, text string
	data         func() []byte
}{
	{"Arab", "\u0645\u064f\u062d\u064e\u0645\u0651\u064e\u062f \u0644\u0627", testfonts.Arabic},
	{"Deva", "\u0936\u094d\u0930\u0940\u0928\u093f\u0935\u093e\u0938 \u0930\u094d\u0937", testfonts.Devanagari},
	{"Khmr", "\u1781\u17d2\u1798\u17c2\u179a \u179f\u17d2\u178f\u17d2\u179a\u17b8", testfonts.Khmer},
	{"Mymr", "\u1019\u103c\u1014\u103a\u1019\u102c \u1004\u103a\u1039\u1002", testfonts.Myanmar},
}

// layoutCorruptions is the number of damaged files TestShapeCorrupted shapes
// with of each font.
const layoutCorruptions = 400

// TestShapeCorrupted overwrites a few bytes of GSUB, GPOS and GDEF and shapes
// with what is read: nothing may panic, and no file may take long.
func TestShapeCorrupted(t *testing.T) {
	values := []byte{0x00, 0x01, 0x7F, 0x80, 0xFF}
	rng := rand.New(rand.NewPCG(3, 4))
	for _, seed := range layoutSeeds {
		orig := seed.data()
		var slowest time.Duration
		for range layoutCorruptions {
			data := rebuild(orig, func(tables map[string][]byte) {
				for range 1 + rng.IntN(8) {
					b := tables[[]string{"GSUB", "GPOS", "GDEF"}[rng.IntN(3)]]
					at := rng.IntN(len(b))
					// Offsets and counts are near the start of most tables.
					if rng.IntN(2) == 0 {
						at = rng.IntN(min(len(b), 512))
					}
					if rng.IntN(4) == 0 {
						b[at] = byte(rng.IntN(256))
					} else {
						b[at] = values[rng.IntN(len(values))]
					}
				}
			})
			f := mustParse(t, data)
			start := time.Now()
			exerciseShape(t, f, seed.script, seed.text)
			slowest = max(slowest, time.Since(start))
		}
		if slowest > 10*time.Second {
			t.Errorf("%s: a damaged file took %v", seed.script, slowest)
		}
		t.Logf("%s: the slowest damaged file took %v", seed.script, slowest)
	}
}

// FuzzShape shapes with whatever the fuzzer makes of the layout tables.
func FuzzShape(f *testing.F) {
	for i, seed := range layoutSeeds {
		tables := tablesOf(seed.data())
		f.Add(i, tables["GSUB"], tables["GPOS"], tables["GDEF"])
	}
	f.Fuzz(func(t *testing.T, n int, gsub, gpos, gdef []byte) {
		seed := layoutSeeds[uint(n)%uint(len(layoutSeeds))]
		data := rebuild(seed.data(), func(tables map[string][]byte) {
			tables["GSUB"], tables["GPOS"], tables["GDEF"] = gsub, gpos, gdef
		})
		parsed, err := font.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		exerciseShape(t, parsed, seed.script, seed.text)
	})
}
