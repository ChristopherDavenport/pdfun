package font_test

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/christopherdavenport/pdfun/font"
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
	for _, seed := range fuzzSeeds(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := font.Parse(data)
		if (parsed == nil) == (err == nil) {
			t.Fatalf("Parse: font %v, error %v", parsed != nil, err)
		}
		if err == nil {
			exercise(t, parsed, data)
		}
	})
}
