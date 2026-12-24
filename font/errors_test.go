package font_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/font"
	"golang.org/x/image/font/gofont/goregular"
)

// exercise calls everything a Font has and checks what must hold for any
// font Parse accepts. It is run on fonts made of damaged files, where the
// first thing to learn is that nothing panics.
func exercise(t testing.TB, f *font.Font, data []byte) {
	t.Helper()
	n := f.NumGlyphs()
	if n < 1 || n > 65535 || f.UnitsPerEm() < 16 || f.UnitsPerEm() > 16384 {
		t.Fatalf("NumGlyphs %d, UnitsPerEm %d", n, f.UnitsPerEm())
	}
	if name := f.Name(); name == "" || len(name) > 63 || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+.") != "" {
		t.Fatalf("Name %q", name)
	}
	_, _, _, _, _, _ = f.Ascent(), f.Descent(), f.CapHeight(), f.BBox(), f.ItalicAngle(), f.FixedPitch()

	gids := make([]uint16, 0, 80)
	for gid := range min(n, 50) {
		gids = append(gids, uint16(gid))
	}
	for _, r := range []rune{-1, 0, ' ', 'A', 'z', 'é', 0x3A9, 0x2014, 0x20AC, 0xD800, 0xFFFD, 0xFFFF, 0x10000, 0x1F600, 0x10FFFF, 0x110000} {
		gid, ok := f.Glyph(r)
		if ok != (gid != 0) || int(gid) >= n {
			t.Fatalf("Glyph(%U) = %d, %v with %d glyphs", r, gid, ok, n)
		}
		gids = append(gids, gid)
	}
	for _, gid := range append(gids, uint16(n-1), uint16(n), 0xFFFF) {
		if adv := f.Advance(gid); adv < 0 || adv > 0xFFFF || int(gid) >= n && adv != 0 {
			t.Fatalf("Advance(%d) = %d with %d glyphs", gid, adv, n)
		}
	}
	if w := f.Measure("Hello, Wörld! \U0001F600\xff"); w < 0 {
		t.Fatalf("Measure = %d", w)
	}
	exerciseSubset(t, f, data, gids)
	exerciseSubset(t, f, data, []uint16{uint16(n - 1), 0xFFFF})
	exerciseShape(t, f, "Latn", "Ame\u0301 fi")
}

// exerciseShape shapes text with the font, which may give an error and must
// give only glyphs the font has, in clusters of the text.
func exerciseShape(t testing.TB, f *font.Font, script, text string) {
	t.Helper()
	f.CanShape(script)
	runes := []rune(text)
	for _, rtl := range []bool{false, true} {
		glyphs, err := f.Shape(runes, 0, len(runes), script, rtl)
		if err != nil {
			if !strings.HasPrefix(err.Error(), "font: ") {
				t.Fatalf("Shape: error %q", err)
			}
			continue
		}
		for _, g := range glyphs {
			if int(g.GID) >= f.NumGlyphs() || g.Cluster < 0 || g.Cluster >= len(runes) {
				t.Fatalf("Shape: glyph %d of cluster %d, with %d glyphs and %d characters", g.GID, g.Cluster, f.NumGlyphs(), len(runes))
			}
		}
	}
}

// exerciseSubset makes a subset of the font read from data. When the glyphs
// allow one, it must come out the same a second time. Of a TrueType font it
// sums to the number a font file sums to, unless it is the whole file of a
// font that forbids subsetting; of a CFF font it is a CFF font that x/image
// or this package's test reader need not like, but that starts as one.
func exerciseSubset(t testing.TB, f *font.Font, data []byte, gids []uint16) {
	t.Helper()
	sub, err := f.Subset(gids)
	if err != nil {
		if !strings.HasPrefix(err.Error(), "font: ") {
			t.Fatalf("Subset: error %q", err)
		}
		return
	}
	switch {
	case f.CFF():
		if !bytes.HasPrefix(sub, []byte{1, 0, 4, 4}) {
			t.Fatalf("Subset: %d bytes that start with % x", len(sub), sub[:min(len(sub), 4)])
		}
	case !bytes.Equal(sub, data) && (len(sub)%4 != 0 || sum32(sub) != 0xB1B0AFBA):
		t.Fatalf("Subset: %d bytes that sum to %#x", len(sub), sum32(sub))
	}
	again, err := f.Subset(gids)
	if err != nil || !bytes.Equal(sub, again) {
		t.Fatalf("Subset differs the second time: %v", err)
	}
}

// tableAt returns the offset in the font file of the table with the tag.
func tableAt(t testing.TB, data []byte, tag string) int {
	t.Helper()
	for i := range u16(data, 4) {
		if rec := 12 + 16*i; string(data[rec:rec+4]) == tag {
			return u32(data, rec+8)
		}
	}
	t.Fatalf("no %s table", tag)
	return 0
}

// recordOf returns the offset in the font file of the directory record of
// the table with the tag.
func recordOf(t testing.TB, data []byte, tag string) int {
	t.Helper()
	for i := range u16(data, 4) {
		if rec := 12 + 16*i; string(data[rec:rec+4]) == tag {
			return rec
		}
	}
	t.Fatalf("no %s table", tag)
	return 0
}

// patched returns Go Regular with edit applied to a copy of its bytes.
func patched(edit func(data []byte)) []byte {
	data := bytes.Clone(goregular.TTF)
	edit(data)
	return data
}

// edited returns Go Regular with edit applied to its tables.
func edited(edit func(tb map[string][]byte)) []byte {
	return rebuild(goregular.TTF, edit)
}

func TestParseUnsupported(t *testing.T) {
	header := func(version string) []byte {
		return append([]byte(version), make([]byte, 200)...)
	}
	tests := []struct {
		name        string
		data        []byte
		unsupported bool
	}{
		{"empty", nil, false},
		{"one byte", []byte{0}, false},
		{"version alone", []byte{0, 1, 0, 0}, false},
		{"header alone, no tables", []byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, false},
		{"OTTO", header("OTTO"), true},
		{"OTTO, header alone", []byte("OTTO\x00\x00\x00\x00\x00\x00\x00\x00"), true},
		{"ttcf", header("ttcf"), true},
		{"wOFF", header("wOFF"), true},
		{"wOF2", header("wOF2"), true},
		{"typ1", header("typ1"), false},
		{"PDF", header("%PDF"), false},
		{"zeros", make([]byte, 4096), false},
		{"a CFF table that is none in place of glyf", edited(func(tb map[string][]byte) { tb["CFF "] = tb["glyf"]; delete(tb, "glyf") }), false},
		{"CFF2 in place of glyf", edited(func(tb map[string][]byte) { tb["CFF2"] = tb["glyf"]; delete(tb, "glyf"); delete(tb, "loca") }), true},
		{"OTTO with all tables", patched(func(data []byte) { copy(data, "OTTO") }), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := font.Parse(tt.data)
			if err == nil || f != nil {
				t.Fatalf("Parse: font %v, error %v", f != nil, err)
			}
			if got := errors.Is(err, font.ErrUnsupported); got != tt.unsupported {
				t.Errorf("error %q: is ErrUnsupported = %v, want %v", err, got, tt.unsupported)
			}
			if errors.Is(err, font.ErrNotEmbeddable) || !strings.HasPrefix(err.Error(), "font: ") {
				t.Errorf("error %q", err)
			}
		})
	}
	// A font with both kinds of outlines is read by its glyf table.
	mustParse(t, edited(func(tb map[string][]byte) { tb["CFF "] = []byte{1, 0, 4, 1} }))
}

// TestParseLicence patches the fsType of Go Regular's OS/2 table, which is
// of version 3, and nothing else.
func TestParseLicence(t *testing.T) {
	tests := []struct {
		name       string
		version    int // 0 leaves the table's version
		fsType     int
		embeddable bool
		subsets    bool
	}{
		{"installable", 0, 0x0000, true, true},
		{"restricted", 0, 0x0002, false, false},
		{"preview and print", 0, 0x0004, true, true},
		{"editable", 0, 0x0008, true, true},
		// Tables before version 3 could set several permissions, and the
		// least restrictive holds; version 3 forbids it and says the same
		// of what restricted needs to take effect.
		{"restricted and preview, version 2", 2, 0x0006, true, true},
		{"restricted and editable, version 1", 1, 0x000A, true, true},
		{"restricted and preview", 0, 0x0006, true, true},
		{"restricted, version 0", 0, 0x0002, false, false},
		{"restricted, version 1", 1, 0x0002, false, false},
		{"restricted, reserved bit 0", 0, 0x0003, false, false},
		{"restricted, no subsetting", 0, 0x0102, false, false},
		{"no subsetting", 0, 0x0100, true, false},
		{"editable, no subsetting", 0, 0x0108, true, false},
		{"bitmaps only", 0, 0x0200, false, false},
		{"editable, bitmaps only", 0, 0x0208, false, false},
		{"bitmaps only, version 5", 5, 0x0200, false, false},
		// Bits 4 to 15 had no meaning before version 3.
		{"bitmaps only, version 2", 2, 0x0200, true, true},
		{"no subsetting, version 2", 2, 0x0100, true, true},
		{"restricted, bitmaps only, version 2", 2, 0x0202, false, false},
		{"reserved bits", 0, 0xFCF0, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := patched(func(data []byte) {
				os2 := tableAt(t, data, "OS/2")
				if tt.version != 0 || strings.Contains(tt.name, "version 0") {
					w16(data, os2, tt.version)
				}
				w16(data, os2+8, tt.fsType)
			})
			f, err := font.Parse(data)
			if !tt.embeddable {
				if !errors.Is(err, font.ErrNotEmbeddable) || f != nil || !strings.HasPrefix(err.Error(), "font: OS/2:") {
					t.Fatalf("Parse: font %v, error %v; want ErrNotEmbeddable", f != nil, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			sub, err := f.Subset(gidsOf(f, sample))
			if err != nil {
				t.Fatal(err)
			}
			if tt.subsets {
				checkSubset(t, data, sub, gidsOf(f, sample))
				return
			}
			// The font may be embedded, but not in part: Subset gives
			// the whole file, and a copy that is the caller's to change.
			if !bytes.Equal(sub, data) {
				t.Fatalf("Subset of a font that forbids subsetting: %d bytes, the font has %d", len(sub), len(data))
			}
			sub[0] ^= 0xFF
			if again, _ := f.Subset(nil); !bytes.Equal(again, data) {
				t.Error("Subset gave away the bytes the font reads")
			}
		})
	}
}

// TestParseDamaged damages one thing at a time in Go Regular. Parse must
// refuse each file with an error that names the table.
func TestParseDamaged(t *testing.T) {
	four := cmap4(seg4{start: 'A', end: 'Z', delta: 1}, seg4{start: 'a', end: 'd', glyphs: []int{1, 2, 3, 4}})
	twelve := cmap12([3]int64{'A', 'Z', 1}, [3]int64{'a', 'z', 30})
	cmapOf := func(platform, encoding int, sub []byte, edit func(sub []byte)) func(map[string][]byte) {
		sub = bytes.Clone(sub)
		if edit != nil {
			edit(sub)
		}
		return func(tb map[string][]byte) { tb["cmap"] = cmapTable(cmapSub{platform, encoding, sub}) }
	}
	set16 := func(tag string, off, v int) func(map[string][]byte) {
		return func(tb map[string][]byte) { w16(tb[tag], off, v) }
	}
	cut := func(tag string, n int) func(map[string][]byte) {
		return func(tb map[string][]byte) { tb[tag] = tb[tag][:n] }
	}
	// Go Regular has the short form of loca.
	const lastLoca = 2 * 712

	tests := []struct {
		name string
		data []byte
		want string // in the error
	}{
		// The directory.
		{"more tables than the file holds", patched(func(d []byte) { w16(d, 4, 0xFFFF) }), "directory"},
		{"table beyond the file", patched(func(d []byte) { w32(d, recordOf(t, d, "prep")+12, int64(len(d))) }), "prep"},
		{"table offset beyond the file", patched(func(d []byte) { w32(d, recordOf(t, d, "prep")+8, 0xFFFFFFF0) }), "prep"},
		{"table length wraps around", patched(func(d []byte) { w32(d, recordOf(t, d, "gasp")+12, 0xFFFFFFFF) }), "gasp"},
		{"table listed twice", patched(func(d []byte) { copy(d[recordOf(t, d, "gasp"):], "fpgm") }), "fpgm"},
		{"tables overlap", patched(func(d []byte) { w32(d, recordOf(t, d, "hmtx")+8, int64(tableAt(t, d, "glyf")+4)) }), "overlap"},
		{"tables at the same place", patched(func(d []byte) { w32(d, recordOf(t, d, "loca")+8, int64(tableAt(t, d, "hmtx"))) }), "overlap"},
		{"table in the directory", patched(func(d []byte) { w32(d, recordOf(t, d, "gasp")+8, 8) }), "overlap"},

		// Tables missing.
		{"no head", edited(func(tb map[string][]byte) { delete(tb, "head") }), "head"},
		{"no hhea", edited(func(tb map[string][]byte) { delete(tb, "hhea") }), "hhea"},
		{"no maxp", edited(func(tb map[string][]byte) { delete(tb, "maxp") }), "maxp"},
		{"no hmtx", edited(func(tb map[string][]byte) { delete(tb, "hmtx") }), "hmtx"},
		{"no cmap", edited(func(tb map[string][]byte) { delete(tb, "cmap") }), "cmap"},
		{"no loca", edited(func(tb map[string][]byte) { delete(tb, "loca") }), "loca"},
		{"no glyf", edited(func(tb map[string][]byte) { delete(tb, "glyf") }), "glyf"},

		// Tables too short for their fields.
		{"head short", edited(cut("head", 53)), "head"},
		{"hhea short", edited(cut("hhea", 35)), "hhea"},
		{"maxp short", edited(cut("maxp", 5)), "maxp"},
		{"OS/2 short", edited(cut("OS/2", 9)), "OS/2"},
		{"post short", edited(cut("post", 15)), "post"},
		{"name short", edited(cut("name", 5)), "name"},
		{"name records beyond the table", edited(set16("name", 2, 0xFFFF)), "name"},
		{"cmap short", edited(cut("cmap", 3)), "cmap"},
		{"empty tables", edited(func(tb map[string][]byte) {
			for tag := range tb {
				tb[tag] = nil
			}
		}), "table too short"},

		// head.
		{"wrong magic number", edited(set16("head", 12, 0)), "head"},
		{"0 units per em", edited(set16("head", 18, 0)), "head"},
		{"15 units per em", edited(set16("head", 18, 15)), "head"},
		{"16385 units per em", edited(set16("head", 18, 16385)), "head"},
		{"65535 units per em", edited(set16("head", 18, 0xFFFF)), "head"},
		{"indexToLocFormat 2", edited(set16("head", 50, 2)), "head"},
		{"indexToLocFormat -1", edited(set16("head", 50, 0xFFFF)), "head"},
		{"long loca claimed for a short one", edited(set16("head", 50, 1)), "loca"},

		// Glyph counts against the tables that go by them.
		{"no glyphs", edited(set16("maxp", 4, 0)), "maxp"},
		{"65535 glyphs", edited(set16("maxp", 4, 0xFFFF)), "hmtx"},
		{"65535 glyphs, 10 bytes of hmtx", edited(func(tb map[string][]byte) {
			w16(tb["maxp"], 4, 0xFFFF)
			tb["hmtx"] = tb["hmtx"][:10]
		}), "hmtx"},
		{"65535 glyphs and metrics", edited(func(tb map[string][]byte) {
			w16(tb["maxp"], 4, 0xFFFF)
			w16(tb["hhea"], 34, 0xFFFF)
		}), "hmtx"},
		{"one glyph more than loca has", edited(func(tb map[string][]byte) {
			w16(tb["maxp"], 4, 713)
			tb["hmtx"] = append(tb["hmtx"], 0, 0, 0, 0)
		}), "loca"},
		{"no horizontal metrics", edited(set16("hhea", 34, 0)), "hhea"},
		{"more horizontal metrics than glyphs", edited(set16("hhea", 34, 713)), "hhea"},
		{"hmtx short by a byte", edited(func(tb map[string][]byte) { tb["hmtx"] = tb["hmtx"][:len(tb["hmtx"])-1] }), "hmtx"},
		{"hmtx empty", edited(cut("hmtx", 0)), "hmtx"},

		// loca against glyf.
		{"loca short by a byte", edited(cut("loca", lastLoca+1)), "loca"},
		{"loca beyond glyf", edited(set16("loca", lastLoca, 0xFFFF)), "loca"},
		{"loca decreases", edited(set16("loca", 2*100, 0)), "loca"},
		{"loca decreases at the end", edited(set16("loca", lastLoca, 0)), "loca"},
		{"glyf cut", edited(cut("glyf", 1000)), "loca"},
		{"glyf empty", edited(cut("glyf", 0)), "loca"},

		// cmap.
		{"cmap records beyond the table", edited(set16("cmap", 2, 0xFFFF)), "cmap"},
		{"cmap subtable beyond the table", edited(func(tb map[string][]byte) { w32(tb["cmap"], 8, int64(len(tb["cmap"])-1)) }), "cmap"},
		{"cmap subtable offset wraps around", edited(func(tb map[string][]byte) { w32(tb["cmap"], 8, 0xFFFFFFFF) }), "cmap"},
		{"no subtables", edited(func(tb map[string][]byte) { tb["cmap"] = cmapTable() }), "cmap"},
		{"Macintosh subtable only", edited(cmapOf(1, 0, four, nil)), "cmap"},
		{"symbol subtable only", edited(cmapOf(3, 0, four, nil)), "cmap"},
		{"format 6 only", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 0, 6) })), "cmap"},
		{"format 14 only", edited(cmapOf(0, 5, twelve, func(sub []byte) { w16(sub, 0, 14) })), "cmap"},

		{"format 4: header cut", edited(func(tb map[string][]byte) { tb["cmap"] = cmapTable(cmapSub{3, 1, four[:15]}) }), "format 4"},
		{"format 4: length beyond the table", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 2, len(sub)+1) })), "format 4"},
		{"format 4: length 0xFFFF", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 2, 0xFFFF) })), "format 4"},
		{"format 4: length before the segments end", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 2, 16+8*3-1) })), "format 4"},
		{"format 4: length 0", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 2, 0) })), "format 4"},
		{"format 4: no segments", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 6, 0) })), "format 4"},
		{"format 4: odd segCountX2", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 6, 5) })), "format 4"},
		{"format 4: more segments than the subtable holds", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 6, 0xFFFE) })), "format 4"},
		{"format 4: segment ends before it starts", edited(cmapOf(3, 1, cmap4(seg4{start: 'B', end: 'A'}), nil)), "format 4"},
		{"format 4: segments out of order", edited(cmapOf(3, 1, cmap4(seg4{start: 'a', end: 'z'}, seg4{start: 'A', end: 'Z'}), nil)), "format 4"},
		{"format 4: no closing segment", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 14+2*2, 0x100) })), "format 4"},
		{"format 4: glyph array short by an entry", edited(cmapOf(3, 1, cmap4(seg4{start: 'a', end: 'e', glyphs: []int{1, 2, 3, 4}}), nil)), "idRangeOffset"},
		{"format 4: idRangeOffset beyond the subtable", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 16+6*3+2, 0xFFF0) })), "idRangeOffset"},
		{"format 4: glyph array cut off by the length", edited(cmapOf(3, 1, four, func(sub []byte) { w16(sub, 2, len(sub)-2) })), "idRangeOffset"},

		{"format 12: header cut", edited(func(tb map[string][]byte) { tb["cmap"] = cmapTable(cmapSub{3, 10, twelve[:15]}) }), "format 12"},
		{"format 12: length beyond the table", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 4, int64(len(sub)+1)) })), "format 12"},
		{"format 12: length 0xFFFFFFFF", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 4, 0xFFFFFFFF) })), "format 12"},
		{"format 12: length 0", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 4, 0) })), "format 12"},
		{"format 12: length before the groups end", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 4, int64(len(sub)-1)) })), "format 12"},
		{"format 12: one group too many", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 12, 3) })), "format 12"},
		{"format 12: 0xFFFFFFFF groups", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 12, 0xFFFFFFFF) })), "format 12"},
		{"format 12: 0x15555557 groups", edited(cmapOf(3, 10, twelve, func(sub []byte) { w32(sub, 12, 0x15555557) })), "format 12"},
		{"format 12: groups out of order", edited(cmapOf(3, 10, cmap12([3]int64{'a', 'z', 1}, [3]int64{'A', 'Z', 30}), nil)), "format 12"},
		{"format 12: groups overlap", edited(cmapOf(3, 10, cmap12([3]int64{'A', 'Z', 1}, [3]int64{'Z', 'z', 30}), nil)), "format 12"},
		{"format 12: group ends before it starts", edited(cmapOf(3, 10, cmap12([3]int64{'Z', 'A', 1}), nil)), "format 12"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := font.Parse(tt.data)
			if err == nil || f != nil {
				t.Fatalf("Parse: font %v, error %v", f != nil, err)
			}
			if !strings.HasPrefix(err.Error(), "font: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want one that starts with \"font: \" and names %q", err, tt.want)
			}
			if errors.Is(err, font.ErrUnsupported) || errors.Is(err, font.ErrNotEmbeddable) {
				t.Errorf("error %q is ErrUnsupported or ErrNotEmbeddable", err)
			}
		})
	}
}

// TestParseTolerated lists oddities that fonts in use have and Parse reads.
func TestParseTolerated(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"format 12 without groups", withCmap(cmapTable(cmapSub{3, 10, cmap12()}, cmapSub{3, 1, cmap4(seg4{start: 'Z', end: 'Z', delta: 1})}))},
		{"unknown table of no length at the end of the file", edited(func(tb map[string][]byte) { tb["zzzz"] = nil })},
		{"closing cmap segment with an idRangeOffset that points nowhere", withCmap(func() []byte {
			sub := cmap4(seg4{start: 'A', end: 'Z', delta: 1})
			w16(sub, 16+6*2+2, 0xFFFF)
			return cmapTable(cmapSub{3, 1, sub})
		}())},
		{"cmap segments that overlap", withCmap(cmapTable(cmapSub{3, 1, cmap4(seg4{start: 'A', end: 'Z', delta: 1}, seg4{start: 'M', end: 'Z', delta: 2})}))},
		{"cmap record of a subtable that is not read and cut short", withCmap(func() []byte {
			return cmapTable(cmapSub{3, 1, cmap4(seg4{start: 'A', end: 'Z', delta: 1})}, cmapSub{1, 0, []byte{0, 6}})
		}())},
		{"format 12 group that runs to the end of uint32", withCmap(cmapTable(cmapSub{3, 10, cmap12([3]int64{'A', 'Z', 1}, [3]int64{0x10000, 0xFFFFFFFF, 0xFFFFFFFF})}))},
		{"name string beyond the table", edited(func(tb map[string][]byte) { w16(tb["name"], 4, 0xFFFF) })},
		{"maxp of version 0.5 length", edited(func(tb map[string][]byte) { tb["maxp"] = tb["maxp"][:6] })},
		{"bytes after the last table", append(bytes.Clone(goregular.TTF), "trailing"...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := mustParse(t, tt.data)
			exercise(t, f, tt.data)
			for _, r := range []rune{0xFFFF, 0x10000, 0x10FFFF} {
				if gid, ok := f.Glyph(r); ok {
					t.Errorf("Glyph(%U) = %d", r, gid)
				}
			}
			// The empty format 12 subtable is the one that is read, by
			// its rank: the font has no glyph for any character.
			if gid, ok := f.Glyph('Z'); ok == (tt.name == "format 12 without groups") {
				t.Errorf("Glyph('Z') = %d, %v", gid, ok)
			}
		})
	}
}

// TestParseTruncated cuts Go Regular short at every 97th byte. A file that
// has lost part of a table is refused.
func TestParseTruncated(t *testing.T) {
	data := goregular.TTF
	end := 0 // of the last table
	for i := range u16(data, 4) {
		end = max(end, u32(data, 12+16*i+8)+u32(data, 12+16*i+12))
	}
	if end > len(data) || end < len(data)-3 {
		t.Fatalf("the tables end at %d of %d bytes", end, len(data))
	}
	for n := 0; n < len(data); n += 97 {
		f, err := font.Parse(data[:n:n])
		if n >= end {
			if err != nil {
				t.Errorf("%d of %d bytes, all tables whole: %v", n, len(data), err)
			}
			continue
		}
		if err == nil || f != nil {
			t.Fatalf("%d of %d bytes: font %v, error %v", n, len(data), f != nil, err)
		}
		if _, err2 := font.Parse(data[:n:n]); err2 == nil || err2.Error() != err.Error() {
			t.Fatalf("%d of %d bytes: error %q, then %v", n, len(data), err, err2)
		}
	}
	for n := end; n <= len(data); n++ {
		exercise(t, mustParse(t, data[:n:n]), data[:n:n])
	}
}

// TestParseTruncatedTables cuts each test font short at every 97th byte and
// then cuts the tables in the directory to what is left of them, so that
// the damage gets past the directory to the readers of the tables. Whatever
// Parse makes of it, nothing may panic.
func TestParseTruncatedTables(t *testing.T) {
	eachFont(t, func(t *testing.T, tf testFont) {
		parsed := 0
		for n := 12 + 16*u16(tf.data, 4); n < len(tf.data); n += 97 {
			data := bytes.Clone(tf.data[:n])
			for i := range u16(data, 4) {
				rec := 12 + 16*i
				off, length := u32(data, rec+8), u32(data, rec+12)
				off = min(off, n)
				w32(data, rec+8, int64(off))
				w32(data, rec+12, int64(min(length, n-off)))
			}
			f, err := font.Parse(data)
			if (f == nil) == (err == nil) {
				t.Fatalf("%d bytes: font %v, error %v", n, f != nil, err)
			}
			if err == nil {
				parsed++
				exercise(t, f, data)
			}
		}
		t.Logf("%d of the truncated files are read", parsed)
	})
}

// TestParseKeepsData checks that Parse neither changes the file nor copies
// it: a subset is made of the bytes that were passed in.
func TestParseKeepsData(t *testing.T) {
	data := bytes.Clone(goregular.TTF)
	f := mustParse(t, data)
	gids := gidsOf(f, sample)
	if _, err := f.Subset(gids); err != nil {
		t.Fatal(err)
	}
	exercise(t, f, data)
	if !bytes.Equal(data, goregular.TTF) {
		t.Error("Parse or Subset changed the font file")
	}
}
