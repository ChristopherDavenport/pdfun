package font_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
)

// sample is the text the subsets are made for. Great Vibes gets a name on
// top, the use it is made for.
const sample = "Hello, Wörld! ÄÖÜ fi"

func sampleFor(tf testFont) string {
	if tf.name == "GreatVibes" {
		return sample + " Ada Lovelace-Désirée"
	}
	return sample
}

// closureOf returns the glyphs a subset for gids must hold: those, glyph 0,
// and their components. It follows components by recursion, where the
// package goes level by level.
func closureOf(g glyphTable, gids []uint16) map[int]bool {
	keep := map[int]bool{}
	var add func(gid int)
	add = func(gid int) {
		if gid >= g.count() || keep[gid] {
			return
		}
		keep[gid] = true
		for _, part := range g.components(gid) {
			add(part)
		}
	}
	add(0)
	for _, gid := range gids {
		add(int(gid))
	}
	return keep
}

// checkSubset checks a subset of the font file orig for the glyphs gids
// against the file, table by table and glyph by glyph, and returns it.
func checkSubset(t *testing.T, orig, sub []byte, gids []uint16) subsetFile {
	t.Helper()
	ot := tablesOf(orig)
	og := glyphsOf(ot)
	s := readSubset(t, sub, subsetTags(ot))
	keep := closureOf(og, gids)

	count := 0
	for gid := range keep {
		count = max(count, gid+1)
	}
	if s.count() != count {
		t.Fatalf("the subset has %d glyphs, want %d: the highest kept glyph and those below it", s.count(), count)
	}
	for gid := range count {
		got, want := s.data(gid), og.data(gid)
		switch {
		case !keep[gid]:
			if len(got) != 0 {
				t.Errorf("glyph %d is not kept and has an outline of %d bytes", gid, len(got))
			}
		case len(got) != (len(want)+3)&^3 || !bytes.Equal(got[:len(want)], want) || bytes.Trim(got[len(want):], "\x00") != nil:
			t.Errorf("glyph %d: the outline differs from the font's", gid)
		}
		if got, want := advanceOf(s.tables, gid), advanceOf(ot, gid); got != want {
			t.Errorf("glyph %d: advance %d, the font has %d", gid, got, want)
		}
	}
	checkOtherTables(t, s.tables, ot, count)
	return s
}

// checkOtherTables checks the tables of a subset of count glyphs that are
// copied from the font, whole or but for a field.
func checkOtherTables(t *testing.T, sub, orig map[string][]byte, count int) {
	t.Helper()
	for _, tag := range []string{"cvt ", "fpgm", "prep"} {
		if !bytes.Equal(sub[tag], orig[tag]) {
			t.Errorf("%s differs from the font's", tag)
		}
	}
	long := min(u16(orig["hhea"], 34), count)
	if got := u16(sub["hhea"], 34); got != long {
		t.Errorf("numberOfHMetrics = %d, want %d", got, long)
	}
	if !bytes.Equal(sub["hmtx"][:4*long], orig["hmtx"][:4*long]) {
		t.Error("the long metrics differ from the font's")
	}
	// The left side bearings of the glyphs after the long metrics.
	if rest, at := sub["hmtx"][4*long:], 4*u16(orig["hhea"], 34); len(rest) > 0 && !bytes.Equal(rest, orig["hmtx"][at:at+len(rest)]) {
		t.Error("the left side bearings differ from the font's")
	}
	// What is left of head, hhea and maxp when the fields a subset sets are
	// taken out.
	blank := func(tables map[string][]byte) [3][]byte {
		head, hhea, maxp := bytes.Clone(tables["head"]), bytes.Clone(tables["hhea"]), bytes.Clone(tables["maxp"])
		w32(head, 8, 0)
		w16(head, 50, 0)
		w16(hhea, 34, 0)
		w16(maxp, 4, 0)
		return [3][]byte{head, hhea, maxp}
	}
	got, want := blank(sub), blank(orig)
	for i, tag := range []string{"head", "hhea", "maxp"} {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("%s differs from the font's in more than the fields a subset sets", tag)
		}
	}
}

// checkOutlines has x/image's sfnt load each glyph of the subset and of the
// font and compares what it draws: the same for a kept glyph, components and
// all, and nothing for the others. sfnt does not read a font without cmap
// and post tables, so the subset is given the font's for the purpose.
func checkOutlines(t *testing.T, orig []byte, s subsetFile, keep map[int]bool) {
	t.Helper()
	ot := tablesOf(orig)
	tables := map[string][]byte{"cmap": ot["cmap"], "post": ot["post"]}
	for tag, data := range s.tables {
		tables[tag] = data
	}
	want, got := newOracle(t, orig), newOracle(t, buildSFNT(tables))
	if got.f.NumGlyphs() != s.count() {
		t.Fatalf("sfnt counts %d glyphs in the subset, want %d", got.f.NumGlyphs(), s.count())
	}
	drawn := 0
	for gid := range s.count() {
		segs, err := got.f.LoadGlyph(&got.buf, sfnt.GlyphIndex(gid), got.ppem, nil)
		if err != nil {
			t.Fatalf("sfnt.LoadGlyph(%d) of the subset: %v", gid, err)
		}
		if !keep[gid] {
			if len(segs) != 0 {
				t.Errorf("glyph %d is not kept and sfnt draws it", gid)
			}
			continue
		}
		wantSegs, err := want.f.LoadGlyph(&want.buf, sfnt.GlyphIndex(gid), want.ppem, nil)
		if err != nil {
			t.Fatalf("sfnt.LoadGlyph(%d) of the font: %v", gid, err)
		}
		if !slices.Equal(segs, wantSegs) {
			t.Errorf("glyph %d: sfnt draws the subset's unlike the font's", gid)
		}
		if len(segs) > 0 {
			drawn++
		}
		if a, b := got.advance(gid), want.advance(gid); a != b {
			t.Errorf("glyph %d: sfnt has the advance %d in the subset, %d in the font", gid, a, b)
		}
	}
	if drawn < 10 {
		t.Errorf("sfnt draws %d glyphs of the subset only", drawn)
	}
}

func TestSubset(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		f := mustParse(t, tf.data)
		text := sampleFor(tf)
		gids := gidsOf(f, text)
		if len(gids) != len([]rune(text)) {
			t.Fatalf("the font has glyphs for %d of the %d characters of %q", len(gids), len([]rune(text)), text)
		}
		sub, err := f.Subset(gids)
		if err != nil {
			t.Fatal(err)
		}
		s := checkSubset(t, tf.data, sub, gids)
		keep := closureOf(glyphsOf(tablesOf(tf.data)), gids)
		checkOutlines(t, tf.data, s, keep)
		t.Logf("subset of %d glyphs, glyph count %d of %d: %d bytes of %d (%.1f%%)",
			len(keep), s.count(), f.NumGlyphs(), len(sub), len(tf.data), 100*float64(len(sub))/float64(len(tf.data)))
		if len(sub) > len(tf.data)/4 {
			t.Errorf("the subset has %d bytes, the font %d", len(sub), len(tf.data))
		}

		// The same glyphs in another order, some twice, with numbers the
		// font does not have among them.
		again := append([]uint16{0xFFFF, uint16(f.NumGlyphs())}, gids...)
		slices.Reverse(again)
		again = append(again, gids...)
		again = append(again, 0, 60000)
		sub2, err := f.Subset(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sub, sub2) {
			t.Error("the subset differs when the glyphs are listed in another order, twice")
		}
	})
}

// TestSubsetEdges makes the smallest subset, one that reaches the last glyph
// of the font, and one of every glyph.
func TestSubsetEdges(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		f := mustParse(t, tf.data)
		last := uint16(f.NumGlyphs() - 1)
		all := make([]uint16, f.NumGlyphs())
		for i := range all {
			all[i] = uint16(i)
		}
		tests := []struct {
			name  string
			gids  []uint16
			count int
		}{
			{"none", nil, 1},
			{"none in the font", []uint16{last + 1, 0xFFFF}, 1},
			{"glyph 0", []uint16{0}, 1},
			{"glyph 1", []uint16{1}, 2},
			{"last", []uint16{last}, f.NumGlyphs()},
			{"all", all, f.NumGlyphs()},
		}
		for _, tt := range tests {
			sub, err := f.Subset(tt.gids)
			if err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}
			s := checkSubset(t, tf.data, sub, tt.gids)
			// A composite glyph may pull in a higher one.
			if s.count() < tt.count || tt.name != "glyph 1" && s.count() != tt.count {
				t.Errorf("%s: %d glyphs, want %d", tt.name, s.count(), tt.count)
			}
		}
	})
}

// TestSubsetMetrics subsets a font with five long metrics below and above
// that number of glyphs.
func TestSubsetMetrics(t *testing.T) {
	const long = 5
	data := rebuild(goregular.TTF, func(tb map[string][]byte) {
		n := u16(tb["maxp"], 4)
		hmtx := bytes.Clone(tb["hmtx"][:4*long])
		for gid := range long {
			w16(hmtx, 4*gid, 500+gid) // the advance
		}
		for gid := long; gid < n; gid++ {
			hmtx = append(hmtx, byte(gid>>8), byte(gid)) // the left side bearing
		}
		tb["hmtx"] = hmtx
		w16(tb["hhea"], 34, long)
	})
	f := mustParse(t, data)
	if got, want := [4]int{f.Advance(2), f.Advance(long - 1), f.Advance(long), f.Advance(711)}, [4]int{502, 504, 504, 504}; got != want {
		t.Fatalf("advances of glyphs 2, 4, 5 and 711 = %v, want %v: the glyphs after the long metrics have the last one's", got, want)
	}
	for _, tt := range []struct{ highest, long, hmtx int }{
		{0, 1, 4}, {3, 4, 16}, {4, 5, 20}, {5, 5, 22}, {10, 5, 32}, {711, 5, 20 + 2*707},
	} {
		sub, err := f.Subset([]uint16{uint16(tt.highest)})
		if err != nil {
			t.Fatal(err)
		}
		s := checkSubset(t, data, sub, []uint16{uint16(tt.highest)})
		if got := u16(s.tables["hhea"], 34); got != tt.long || len(s.tables["hmtx"]) != tt.hmtx {
			t.Errorf("highest glyph %d: %d long metrics in %d bytes, want %d in %d", tt.highest, got, len(s.tables["hmtx"]), tt.long, tt.hmtx)
		}
		if got, want := advanceOf(s.tables, tt.highest), f.Advance(uint16(tt.highest)); got != want {
			t.Errorf("highest glyph %d: advance %d in the subset, %d in the font", tt.highest, got, want)
		}
	}
}

// TestSubsetComposite subsets Great Vibes for 'é' alone, which the font
// draws with the glyphs of 'e' and of the accent. The Go fonts have no
// composite glyphs.
func TestSubsetComposite(t *testing.T) {
	data := needGreatVibes(t)
	f := mustParse(t, data)
	og := glyphsOf(tablesOf(data))
	gid, ok := f.Glyph('é')
	if !ok || !og.composite(int(gid)) {
		t.Fatalf("glyph %d for 'é' is not a composite glyph", gid)
	}
	parts := og.components(int(gid))
	if len(parts) < 2 {
		t.Fatalf("glyph %d has the components %v", gid, parts)
	}
	sub, err := f.Subset([]uint16{gid})
	if err != nil {
		t.Fatal(err)
	}
	s := checkSubset(t, data, sub, []uint16{gid})
	for _, part := range parts {
		if part >= s.count() || len(s.data(part)) == 0 || !bytes.HasPrefix(s.data(part), og.data(part)) {
			t.Errorf("component %d of glyph %d is not in the subset", part, gid)
		}
	}
	keep := closureOf(og, []uint16{gid})
	if e, _ := f.Glyph('e'); !keep[int(e)] {
		t.Errorf("the glyph of 'e', %d, is not among the components %v", e, parts)
	}
	kept := 0
	for g := range s.count() {
		if len(s.data(g)) > 0 {
			kept++
		}
	}
	// Glyph 0 may be empty; nothing else may be there.
	if kept > len(keep) || kept < len(parts)+1 {
		t.Errorf("%d glyphs have outlines, want those of %v", kept, keep)
	}
}

// Flags of a component, as the OpenType specification names them.
const (
	argWords  = 0x0001
	scale     = 0x0008
	xyScale   = 0x0040
	twoByTwo  = 0x0080
	otherBits = 0x1200 // USE_MY_METRICS, UNSCALED_COMPONENT_OFFSET
)

// keptGlyphs returns the glyphs with an outline in a subset of the font file
// for the glyphs gids.
func keptGlyphs(t *testing.T, data []byte, gids ...uint16) []int {
	t.Helper()
	sub, err := mustParse(t, data).Subset(gids)
	if err != nil {
		t.Fatalf("Subset: %v", err)
	}
	s := checkSubset(t, data, sub, gids)
	var kept []int
	for gid := range s.count() {
		if len(s.data(gid)) > 0 {
			kept = append(kept, gid)
		}
	}
	return kept
}

// TestSubsetComponentRecords reads components of every size. A size taken
// wrong lands the reader in bytes of 0xFF, and the glyphs that follow are
// lost.
func TestSubsetComponentRecords(t *testing.T) {
	glyphs := [][]byte{
		0: simpleGlyph(),
		1: compositeGlyph(part{3, 0}, part{4, argWords}, part{5, scale}, part{6, argWords | scale}, part{7, xyScale},
			part{8, argWords | xyScale}, part{9, twoByTwo}, part{10, argWords | twoByTwo}, part{11, otherBits}, part{12, 0}),
		2: simpleGlyph(),
		3: simpleGlyph(), 4: simpleGlyph(), 5: simpleGlyph(), 6: simpleGlyph(), 7: simpleGlyph(),
		8: simpleGlyph(), 9: simpleGlyph(), 10: simpleGlyph(), 11: simpleGlyph(),
		12: compositeGlyph(part{14, argWords | twoByTwo}),
		13: simpleGlyph(),
		14: simpleGlyph(),
		15: simpleGlyph(),
	}
	data := glyphFont(glyphs...)
	if got, want := keptGlyphs(t, data, 1), []int{0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14}; !slices.Equal(got, want) {
		t.Errorf("subset for glyph 1 holds %v, want %v", got, want)
	}
	if got, want := keptGlyphs(t, data, 12, 2), []int{0, 2, 12, 14}; !slices.Equal(got, want) {
		t.Errorf("subset for glyphs 2 and 12 holds %v, want %v", got, want)
	}
}

// chain returns the glyphs of a font in which glyph 1 is made of glyph 2,
// that of glyph 3, and so on to glyph n, which is simple.
func chain(n int) [][]byte {
	glyphs := [][]byte{simpleGlyph()}
	for gid := 1; gid < n; gid++ {
		glyphs = append(glyphs, compositeGlyph(part{gid + 1, 0}))
	}
	return append(glyphs, simpleGlyph())
}

func TestSubsetCompositeCycles(t *testing.T) {
	tests := []struct {
		name   string
		glyphs [][]byte
		want   []int
	}{
		{"itself", [][]byte{simpleGlyph(), compositeGlyph(part{1, 0})}, []int{0, 1}},
		{"each other", [][]byte{simpleGlyph(), compositeGlyph(part{2, 0}), compositeGlyph(part{1, 0}), simpleGlyph()}, []int{0, 1, 2}},
		{"ring", [][]byte{simpleGlyph(), compositeGlyph(part{2, 0}, part{4, 0}), compositeGlyph(part{3, 0}), compositeGlyph(part{1, 0}), simpleGlyph()}, []int{0, 1, 2, 3, 4}},
		{"glyph 0 composite", [][]byte{compositeGlyph(part{3, 0}), simpleGlyph(), simpleGlyph(), simpleGlyph()}, []int{0, 1, 3}},
		{"component not in the font", [][]byte{simpleGlyph(), compositeGlyph(part{9, 0}, part{2, 0}), simpleGlyph()}, []int{0, 1, 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := keptGlyphs(t, glyphFont(tt.glyphs...), 1); !slices.Equal(got, tt.want) {
				t.Errorf("subset for glyph 1 holds %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSubsetCompositeDepth nests composite glyphs 16 deep, which is read,
// and 17 deep, which is refused.
func TestSubsetCompositeDepth(t *testing.T) {
	// Glyph 1 is at depth 0, so glyph 17 is at depth 16.
	data := glyphFont(chain(17)...)
	if got := keptGlyphs(t, data, 1); len(got) != 18 {
		t.Errorf("a chain 16 deep: subset holds %v", got)
	}
	f := mustParse(t, glyphFont(chain(18)...))
	if _, err := f.Subset([]uint16{1}); err == nil || !strings.Contains(err.Error(), "font: glyf:") {
		t.Errorf("a chain 17 deep: error %v", err)
	}
	// From glyph 2 on the same chain is 16 deep.
	if _, err := f.Subset([]uint16{2}); err != nil {
		t.Errorf("a chain 16 deep, from glyph 2: %v", err)
	}
	if _, err := mustParse(t, glyphFont(chain(1000)...)).Subset([]uint16{500}); err == nil {
		t.Error("a chain 500 deep is read")
	}
}

// TestSubsetBrokenComposite checks that a composite glyph that ends before
// its components do is an error for a subset that holds it, and for no
// other.
func TestSubsetBrokenComposite(t *testing.T) {
	whole := compositeGlyph(part{2, argWords | twoByTwo}, part{3, 0})
	for cut := 10; cut < len(whole); cut++ {
		f := mustParse(t, glyphFont(simpleGlyph(), whole[:cut], simpleGlyph(), simpleGlyph()))
		_, err := f.Subset([]uint16{1})
		// Cut in the arguments of the last component, the glyph still
		// names all its components.
		if wantErr := cut < len(whole)-2; (err != nil) != wantErr {
			t.Errorf("composite glyph cut to %d of %d bytes: error %v", cut, len(whole), err)
		}
		if err != nil && !strings.Contains(err.Error(), "font: glyf: glyph 1:") {
			t.Errorf("error %q does not name the glyph", err)
		}
		if _, err := f.Subset([]uint16{2, 3}); err != nil {
			t.Errorf("subset without the broken glyph: %v", err)
		}
	}
	// A glyph too short for a header is kept as it is.
	f := mustParse(t, glyphFont(simpleGlyph(), []byte{0xFF, 0xFF, 0, 0}))
	if _, err := f.Subset([]uint16{1}); err != nil {
		t.Errorf("glyph of 4 bytes: %v", err)
	}
}

// TestSubsetShortLoca subsets a font with the short form of loca, in which
// glyphs lie on 2-byte boundaries, to the long form.
func TestSubsetShortLoca(t *testing.T) {
	glyphs := [][]byte{simpleGlyph(), append(simpleGlyph(), 1, 2), compositeGlyph(part{1, 0}), append(simpleGlyph(), 3, 4)}
	data := rebuild(glyphFont(glyphs...), func(tb map[string][]byte) {
		long := tb["loca"]
		short := make([]byte, len(long)/2)
		for i := range len(short) / 2 {
			w16(short, 2*i, u32(long, 4*i)/2)
		}
		tb["loca"] = short
		w16(tb["head"], 50, 0)
	})
	if got, want := keptGlyphs(t, data, 2), []int{0, 1, 2}; !slices.Equal(got, want) {
		t.Errorf("subset for glyph 2 holds %v, want %v", got, want)
	}
	if got, want := keptGlyphs(t, data, 3), []int{0, 3}; !slices.Equal(got, want) {
		t.Errorf("subset for glyph 3 holds %v, want %v", got, want)
	}
}

// TestSubsetTrueVersion reads a font with Apple's 'true' in place of the
// version number.
func TestSubsetTrueVersion(t *testing.T) {
	data := bytes.Clone(goregular.TTF)
	copy(data, "true")
	f := mustParse(t, data)
	sub, err := f.Subset(gidsOf(f, sample))
	if err != nil {
		t.Fatal(err)
	}
	checkSubset(t, data, sub, gidsOf(f, sample))
}

// TestSubsetHintingTables subsets fonts that have all, some and none of the
// cvt, fpgm and prep tables: a subset has those its font has, and a
// directory of six to nine tables.
func TestSubsetHintingTables(t *testing.T) {
	for _, drop := range [][]string{{}, {"cvt "}, {"fpgm"}, {"prep", "cvt "}, {"fpgm", "prep"}, {"cvt ", "fpgm", "prep"}} {
		data := rebuild(goregular.TTF, func(tb map[string][]byte) {
			for _, tag := range drop {
				delete(tb, tag)
			}
		})
		f := mustParse(t, data)
		sub, err := f.Subset(gidsOf(f, sample))
		if err != nil {
			t.Fatal(err)
		}
		s := checkSubset(t, data, sub, gidsOf(f, sample))
		if got, want := len(s.tables), 9-len(drop); got != want {
			t.Errorf("without %q: %d tables, want %d", drop, got, want)
		}
	}
	// A hinting table of no length is a table the font has.
	data := rebuild(goregular.TTF, func(tb map[string][]byte) { tb["cvt "] = nil })
	sub, err := mustParse(t, data).Subset(nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := checkSubset(t, data, sub, nil); len(s.tables) != 9 || len(s.tables["cvt "]) != 0 {
		t.Errorf("with an empty cvt table: %d tables", len(s.tables))
	}
}

// TestSubsetOpensInFontconfig has fc-scan, which reads fonts with FreeType,
// open the subsets. It is skipped where fc-scan is not installed.
func TestSubsetOpensInFontconfig(t *testing.T) {
	fcScan, err := exec.LookPath("fc-scan")
	if err != nil {
		t.Skip("fc-scan is not installed")
	}
	eachFont(t, func(t *testing.T, tf testFont) {
		f := mustParse(t, tf.data)
		sub, err := f.Subset(gidsOf(f, sampleFor(tf)))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "subset.ttf")
		if err := os.WriteFile(path, sub, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(fcScan, "--format", "%{fontformat} %{outline} %{scalable}", path).CombinedOutput()
		if err != nil || string(out) != "TrueType True True" {
			t.Errorf("fc-scan: %q, %v", out, err)
		}
	})
}
