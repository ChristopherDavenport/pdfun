package font_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/testfonts"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
)

// buildTTC writes a collection of font files, in which tables that are the same
// are there once.
func buildTTC(fonts ...[]byte) []byte {
	out := make([]byte, 12+4*len(fonts))
	copy(out, "ttcf\x00\x01\x00\x00")
	w32(out, 8, int64(len(fonts)))
	at := map[string]int{}
	for i, f := range fonts {
		start := len(out)
		w32(out, 12+4*i, int64(start))
		n := u16(f, 4)
		out = append(out, f[:12+16*n]...)
		for k := range n {
			rec := 12 + 16*k
			table := string(f[u32(f, rec+8):][:u32(f, rec+12)])
			if _, ok := at[table]; !ok {
				at[table] = len(out)
				out = append(out, table...)
				out = append(out, make([]byte, -len(out)&3)...)
			}
			w32(out, start+rec+8, int64(at[table]))
		}
	}
	return out
}

// renamed returns the font file with another PostScript name.
func renamed(data []byte, name string) []byte {
	out := rebuild(data, func(tb map[string][]byte) {
		tb["name"] = nameTable(nameRec{3, 1, 6, utf16be(name)})
	})
	copy(out, data[:4])
	return out
}

// collected are font files that make a collection: of both kinds of outlines,
// two of them with the same but another character map.
func collected() [][]byte {
	return [][]byte{
		renamed(goregular.TTF, "First"),
		renamed(testfonts.CJK(), "Japanese"),
		renamed(testfonts.Without(testfonts.CJK(), 'A'), "Other"),
		testfonts.Devanagari(),
		renamed(gobold.TTF, "Last"),
	}
}

// TestParseIndex: a font of a collection is what it is in a file of its own.
func TestParseIndex(t *testing.T) {
	files := collected()
	data := buildTTC(files...)
	if alone := len(slices.Concat(files...)); len(data) > alone-len(testfonts.CJK())/2 {
		t.Fatalf("%d bytes: the fonts share nothing", len(data))
	}
	names, err := font.Names(data)
	if want := []string{"First", "Japanese", "Other", mustParse(t, files[3]).Name(), "Last"}; err != nil || !slices.Equal(names, want) {
		t.Fatalf("Names = %q, %v; want %q", names, err, want)
	}
	oracle, err := sfnt.ParseCollection(data)
	if err != nil {
		t.Fatal(err)
	}
	for i, file := range files {
		t.Run(names[i], func(t *testing.T) {
			f, err := font.ParseIndex(data, i)
			if err != nil {
				t.Fatal(err)
			}
			want := mustParse(t, file)
			other, err := oracle.Font(i)
			if err != nil {
				t.Fatal(err)
			}
			exercise(t, f, nil)
			if f.Name() != names[i] || f.CFF() != want.CFF() || f.NumGlyphs() != want.NumGlyphs() || f.BBox() != want.BBox() || f.Ascent() != want.Ascent() {
				t.Errorf("%s: CFF %v, %d glyphs", f.Name(), f.CFF(), f.NumGlyphs())
			}
			var gids []uint16
			var buf sfnt.Buffer
			for r := rune(1); r < 0x10000; r++ {
				gid, _ := f.Glyph(r)
				if g, _ := want.Glyph(r); gid != g || f.Advance(gid) != want.Advance(g) {
					t.Fatalf("glyph %d for %U, want %d", gid, r, g)
				}
				if g, _ := other.GlyphIndex(&buf, r); uint16(g) != gid {
					t.Fatalf("glyph %d for %U, and x/image has %d", gid, r, g)
				}
				if gid != 0 {
					gids = append(gids, gid)
				}
			}
			sub, err := f.Subset(gids)
			alone, err2 := want.Subset(gids)
			if err != nil || err2 != nil || !bytes.Equal(sub, alone) {
				t.Errorf("Subset: %d bytes, want %d; errors %v, %v", len(sub), len(alone), err, err2)
			}
			for script, text := range map[string]string{"Latn": "AVA Te fi", "Deva": "\u0936\u094d\u0930\u0940\u0928\u093f", "Hani": "\u6f22\u5b57\u3002"} {
				runes := []rune(text)
				got, err := f.Shape(runes, 0, len(runes), script, false)
				glyphs, err2 := want.Shape(runes, 0, len(runes), script, false)
				if err != nil || err2 != nil || !reflect.DeepEqual(got, glyphs) {
					t.Errorf("Shape %s: %v, want %v; errors %v, %v", script, got, glyphs, err, err2)
				}
			}
		})
	}
}

// TestParseIndexOneFont: a file that is no collection is as one of one font.
func TestParseIndexOneFont(t *testing.T) {
	names, err := font.Names(goregular.TTF)
	if err != nil || !slices.Equal(names, []string{mustParse(t, goregular.TTF).Name()}) {
		t.Errorf("Names = %q, %v", names, err)
	}
	if f, err := font.ParseIndex(goregular.TTF, 0); err != nil || f.Name() != names[0] {
		t.Errorf("ParseIndex: %v", err)
	}
	if f, err := font.ParseIndex(buildTTC(goregular.TTF), 0); err != nil || f.Name() != names[0] {
		t.Errorf("ParseIndex of a collection of one: %v", err)
	}
	for _, i := range []int{-1, 1} {
		if f, err := font.ParseIndex(goregular.TTF, i); f != nil || err == nil || !strings.Contains(err.Error(), "no font") {
			t.Errorf("ParseIndex %d: %v", i, err)
		}
	}
}

// TestCollectionNoSubsetting: a font that must be embedded whole is a file of
// its own, not the collection.
func TestCollectionNoSubsetting(t *testing.T) {
	whole := rebuild(goregular.TTF, func(tb map[string][]byte) {
		w16(tb["OS/2"], 8, 0x0100)
		w32(tb["head"], 8, 0x12345678) // the checksum of the file
		tb["DSIG"] = []byte("\x00\x00\x00\x01\x00\x00\x00\x00")
	})
	data := buildTTC(testfonts.CJK(), whole)
	f, err := font.ParseIndex(data, 1)
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(data)
	sub, err := f.Subset(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, before) {
		t.Error("Subset changed the file it was given")
	}
	if sum32(sub) != 0xB1B0AFBA {
		t.Errorf("sums to %#x", sum32(sub))
	}
	got, want := tablesOf(sub), tablesOf(whole)
	delete(want, "DSIG") // it signs another file
	for _, tb := range []map[string][]byte{got, want} {
		w32(tb["head"], 8, 0) // the checksum of the file
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%d tables, want %d", len(got), len(want))
	}
	if mustParse(t, sub).NumGlyphs() != f.NumGlyphs() {
		t.Error("not all glyphs")
	}
}

func TestCollectionErrors(t *testing.T) {
	restricted := rebuild(goregular.TTF, func(tb map[string][]byte) { w16(tb["OS/2"], 8, 0x0002) })
	sound := buildTTC(goregular.TTF, gobold.TTF)
	second := u32(sound, 16)
	edit := func(edit func(b []byte)) []byte {
		b := bytes.Clone(sound)
		edit(b)
		return b
	}
	for _, tt := range []struct {
		name  string
		data  []byte
		index int
		want  string
		is    error // nil for neither of the package's
		named bool  // Names has no error
	}{
		{"before the first", sound, -1, "no font -1 in a file of 2", nil, true},
		{"after the last", sound, 2, "no font 2 in a file of 2", nil, true},
		{"licence", buildTTC(goregular.TTF, restricted), 1, "font 1 of the collection", font.ErrNotEmbeddable, true},
		{"tag alone", []byte("ttcf"), 0, "too short", nil, false},
		{"header cut short", sound[:15], 0, "too short", nil, false},
		{"offsets cut short", sound[:19], 0, "too short", nil, false},
		{"another version", edit(func(b []byte) { b[5] = 3 }), 0, "version 0x00030000", font.ErrUnsupported, false},
		{"no fonts", edit(func(b []byte) { w32(b, 8, 0) }), 0, "of 0 fonts", nil, false},
		{"too many fonts", edit(func(b []byte) { w32(b, 8, 0xFFFFFFFF) }), 0, "of 4294967295 fonts", nil, false},
		{"font in the header", edit(func(b []byte) { w32(b, 16, 8) }), 0, "font 1 of the collection: not in the file", nil, false},
		{"font beyond the file", edit(func(b []byte) { w32(b, 16, 0xFFFFFFFF) }), 0, "font 1 of the collection: not in the file", nil, false},
		{"font at the end", edit(func(b []byte) { w32(b, 16, int64(len(b)-11)) }), 0, "font 1 of the collection: not in the file", nil, false},
		{"collection in it", edit(func(b []byte) { copy(b[second:], "ttcf") }), 0, "font 1 of the collection: a collection", nil, false},
		{"WOFF in it", edit(func(b []byte) { copy(b[second:], "wOFF") }), 1, "font 1 of the collection", font.ErrUnsupported, false},
		{"tables beyond the file", edit(func(b []byte) { w32(b, second+12+12, 0x7FFFFFFF) }), 1, "beyond the file", nil, false},
		{"table in the font's directory", edit(func(b []byte) { w32(b, second+12+8, int64(second+4)) }), 1, "overlap", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, err := font.ParseIndex(tt.data, tt.index)
			if f != nil || err == nil || !strings.HasPrefix(err.Error(), "font: ") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseIndex: %v, want %q", err, tt.want)
			}
			for _, is := range []error{font.ErrUnsupported, font.ErrNotEmbeddable} {
				if errors.Is(err, is) != (tt.is == is) {
					t.Errorf("%v: is %q: %v", err, is, tt.is != is)
				}
			}
			if names, err := font.Names(tt.data); (err == nil) != tt.named || (names == nil) == tt.named {
				t.Errorf("Names = %q, %v", names, err)
			}
		})
	}
	// A font that is damaged leaves the others.
	if _, err := font.ParseIndex(edit(func(b []byte) { copy(b[second:], "wOFF") }), 0); err != nil {
		t.Error(err)
	}
	if _, err := font.Parse(sound); !errors.Is(err, font.ErrUnsupported) || !strings.Contains(err.Error(), "ParseIndex") {
		t.Errorf("Parse: %v", err)
	}
}

// TestCollectionCorrupted damages a small collection, half of the time in its
// header and directories: nothing may panic, and a font that is read must work.
func TestCollectionCorrupted(t *testing.T) {
	small := smallFont(t, cmapTable(cmapSub{3, 1, cmap4(seg4{start: 'A', end: 'Z', delta: 1})}))
	sound := buildTTC(small, renamed(small, "Second"), cffSeeds()[0])
	var places []int // of the header and the directories
	for at := range 12 + 4*3 {
		places = append(places, at)
	}
	for i := range 3 {
		start := u32(sound, 12+4*i)
		for at := range 12 + 16*u16(sound, start+4) {
			places = append(places, start+at)
		}
	}
	values := []byte{0x00, 0x01, 0x7F, 0x80, 0xFF}
	rng := rand.New(rand.NewPCG(5, 6))
	read, refused := 0, 0
	for range corruptions {
		data := bytes.Clone(sound)
		for range 1 + rng.IntN(3) {
			at := rng.IntN(len(data))
			if rng.IntN(2) == 0 {
				at = places[rng.IntN(len(places))]
			}
			data[at] = values[rng.IntN(len(values))]
			if rng.IntN(4) == 0 {
				data[at] = byte(rng.IntN(256))
			}
		}
		names, namesErr := font.Names(data)
		for i := range 3 {
			f, err := font.ParseIndex(data, i)
			if (f == nil) == (err == nil) {
				t.Fatalf("ParseIndex: font %v, error %v", f != nil, err)
			}
			if err != nil {
				refused++
				continue
			}
			read++
			if namesErr == nil && f.Name() != names[i] {
				t.Fatalf("font %d is %q, and Names has %q", i, f.Name(), names[i])
			}
			exercise(t, f, nil)
		}
	}
	if read == 0 || refused == 0 {
		t.Errorf("%d fonts read and %d refused", read, refused)
	}
	t.Logf("%d fonts read and %d refused", read, refused)
}

// TestCollectionForms: a collection of version 2, which has where its signature
// is after the offsets, one that lists a font twice, and one of a font that has
// both kinds of outlines.
func TestCollectionForms(t *testing.T) {
	first, second := renamed(goregular.TTF, "First"), renamed(gobold.TTF, "Second")
	names := func(data []byte, want ...string) {
		t.Helper()
		got, err := font.Names(data)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("Names = %q, %v; want %q", got, err, want)
		}
		for i := range got {
			if f, err := font.ParseIndex(data, i); err != nil || f.Name() != want[i] {
				t.Errorf("ParseIndex %d: %v", i, err)
			}
		}
	}

	one := buildTTC(first, second)
	two := slices.Concat(one[:20], []byte("DSIG"), make([]byte, 8), one[20:])
	two[5] = 2
	for i := range 2 {
		start := u32(two, 12+4*i) + 12
		w32(two, 12+4*i, int64(start))
		for k := range u16(two, start+4) {
			rec := start + 12 + 16*k
			w32(two, rec+8, int64(u32(two, rec+8)+12))
		}
	}
	names(two, "First", "Second")

	twice := buildTTC(first, second, second)
	copy(twice[20:24], twice[12:16])
	names(twice, "First", "Second", "First")

	both := rebuild(testfonts.CJK(), func(tb map[string][]byte) { tb["glyf"], tb["loca"] = []byte{1}, []byte{2} })
	copy(both, "OTTO")
	if f, err := font.ParseIndex(buildTTC(first, both), 1); err != nil || !f.CFF() {
		t.Errorf("a font of version OTTO with a glyf table: %v", err)
	}
}

// TestNamesBounded: names made to be read for ever are not.
func TestNamesBounded(t *testing.T) {
	blank := func(n int) string { return strings.Repeat(" ", n) }
	many := slices.Repeat([]nameRec{{3, 1, 6, utf16be(blank(9))}}, 32)
	late := nameRec{3, 1, 6, utf16be("Late")}
	for _, tt := range []struct {
		name string
		recs []nameRec
		want string
	}{
		{"the last that is read", append(slices.Clone(many[1:]), late), "Late"},
		{"one too many", append(slices.Clone(many), late), "Font"},
		{"at the start of a long one", []nameRec{{3, 1, 6, utf16be("Name" + blank(20000))}}, "Name"},
		{"far into a long one", []nameRec{{3, 1, 6, utf16be(blank(200) + "Name")}}, "Font"},
	} {
		file := edited(func(tb map[string][]byte) { tb["name"] = nameTable(tt.recs...) })
		if names, err := font.Names(file); err != nil || !slices.Equal(names, []string{tt.want}) {
			t.Errorf("%s: Names = %q, %v; want %q", tt.name, names, err, tt.want)
		}
	}
}

func ExampleParseIndex() {
	data := buildTTC(collected()...) // of a .ttc file
	names, err := font.Names(data)
	if err != nil {
		panic(err)
	}
	f, err := font.ParseIndex(data, slices.Index(names, "Japanese"))
	if err != nil {
		panic(err)
	}
	fmt.Println(f.Name())
	// Output: Japanese
}
