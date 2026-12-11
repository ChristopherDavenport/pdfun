package font_test

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/christopherdavenport/pdfun/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
)

// testFont is a font file the tests read.
type testFont struct {
	name string
	data []byte
}

// greatVibes reads GreatVibes-Regular.ttf from pdfsign's test files in the
// module cache, once. It is nil when the file cannot be found.
var greatVibes = sync.OnceValue(func() []byte {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/digitorus/pdfsign").Output()
	if err != nil {
		return nil
	}
	dir := strings.TrimSpace(string(out))
	data, err := os.ReadFile(filepath.Join(dir, "testfiles", "fonts", "GreatVibes-Regular.ttf"))
	if err != nil {
		return nil
	}
	return data
})

// goFonts returns the Go fonts, which are always there.
func goFonts() []testFont {
	return []testFont{
		{"GoRegular", goregular.TTF},
		{"GoMono", gomono.TTF},
		{"GoBold", gobold.TTF},
	}
}

// eachFont runs test as a subtest for each of the Go fonts and for Great
// Vibes. The Great Vibes subtest is skipped, visibly, when the file cannot be
// found.
func eachFont(t *testing.T, test func(t *testing.T, tf testFont)) {
	t.Helper()
	for _, tf := range goFonts() {
		t.Run(tf.name, func(t *testing.T) { test(t, tf) })
	}
	t.Run("GreatVibes", func(t *testing.T) {
		test(t, testFont{"GreatVibes", needGreatVibes(t)})
	})
}

// needGreatVibes returns the Great Vibes font file, and skips the test when
// it cannot be found.
func needGreatVibes(t testing.TB) []byte {
	t.Helper()
	data := greatVibes()
	if data == nil {
		t.Skip("GreatVibes-Regular.ttf not found in the pdfsign module")
	}
	return data
}

// mustParse parses a font file that is expected to be sound.
func mustParse(t testing.TB, data []byte) *font.Font {
	t.Helper()
	f, err := font.Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return f
}

func u16(b []byte, off int) int    { return int(binary.BigEndian.Uint16(b[off:])) }
func i16(b []byte, off int) int    { return int(int16(binary.BigEndian.Uint16(b[off:]))) }
func u32(b []byte, off int) int    { return int(binary.BigEndian.Uint32(b[off:])) }
func w16(b []byte, off int, v int) { binary.BigEndian.PutUint16(b[off:], uint16(v)) }

// w32 takes an int64, so that a test can write 0xFFFFFFFF where int has 32
// bits.
func w32(b []byte, off int, v int64) { binary.BigEndian.PutUint32(b[off:], uint32(v)) }

// tablesOf returns copies of the tables of a font file by tag. It is for
// files known to be sound: it panics on one that is not.
func tablesOf(data []byte) map[string][]byte {
	tables := map[string][]byte{}
	for i := range u16(data, 4) {
		rec := 12 + 16*i
		off, length := u32(data, rec+8), u32(data, rec+12)
		tables[string(data[rec:rec+4])] = append([]byte(nil), data[off:off+length]...)
	}
	return tables
}

// buildSFNT writes a font file of the tables. It leaves the checksums zero,
// which neither Parse nor x/image's sfnt reads.
func buildSFNT(tables map[string][]byte) []byte {
	tags := make([]string, 0, len(tables))
	for tag := range tables {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	out := make([]byte, 12+16*len(tags))
	w32(out, 0, 0x00010000)
	w16(out, 4, len(tags))
	for i, tag := range tags {
		rec := 12 + 16*i
		copy(out[rec:], tag)
		w32(out, rec+8, int64(len(out)))
		w32(out, rec+12, int64(len(tables[tag])))
		out = append(out, tables[tag]...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	return out
}

// rebuild returns the font file with its tables changed by edit, which may
// change them in place, replace them and delete them.
func rebuild(data []byte, edit func(tables map[string][]byte)) []byte {
	tables := tablesOf(data)
	edit(tables)
	return buildSFNT(tables)
}

// glyphTable reads glyph outlines from the loca and glyf tables of a sound
// font file: the test's own reader, apart from the package's.
type glyphTable struct {
	loca []int
	glyf []byte
}

func glyphsOf(tables map[string][]byte) glyphTable {
	n := u16(tables["maxp"], 4)
	g := glyphTable{glyf: tables["glyf"], loca: make([]int, n+1)}
	long := i16(tables["head"], 50) == 1
	for i := range g.loca {
		if long {
			g.loca[i] = u32(tables["loca"], 4*i)
		} else {
			g.loca[i] = 2 * u16(tables["loca"], 2*i)
		}
	}
	return g
}

// count returns the number of glyphs.
func (g glyphTable) count() int { return len(g.loca) - 1 }

// data returns the glyf entry of a glyph.
func (g glyphTable) data(gid int) []byte { return g.glyf[g.loca[gid]:g.loca[gid+1]] }

// composite reports whether the glyph is made of other glyphs.
func (g glyphTable) composite(gid int) bool {
	d := g.data(gid)
	return len(d) >= 10 && i16(d, 0) < 0
}

// components returns the glyphs a composite glyph is made of, one level
// deep.
func (g glyphTable) components(gid int) []int {
	if !g.composite(gid) {
		return nil
	}
	d := g.data(gid)
	var parts []int
	for off := 10; ; {
		flags := u16(d, off)
		parts = append(parts, u16(d, off+2))
		off += 6
		if flags&0x0001 != 0 {
			off += 2
		}
		switch {
		case flags&0x0008 != 0:
			off += 2
		case flags&0x0040 != 0:
			off += 4
		case flags&0x0080 != 0:
			off += 8
		}
		if flags&0x0020 == 0 {
			return parts
		}
	}
}

// advanceOf returns the advance of a glyph from the hhea and hmtx tables.
func advanceOf(tables map[string][]byte, gid int) int {
	long := u16(tables["hhea"], 34)
	return u16(tables["hmtx"], 4*min(gid, long-1))
}

// A seg4 is a segment of a format 4 cmap subtable. With glyphs, the segment
// maps its characters through the glyph array; without, by delta alone.
type seg4 struct {
	start, end, delta int
	glyphs            []int
}

// cmap4 builds a format 4 subtable of the segments, to which it adds the
// closing segment for U+FFFF.
func cmap4(segs ...seg4) []byte {
	segs = append(segs, seg4{start: 0xFFFF, end: 0xFFFF, delta: 1})
	n := len(segs)
	b := make([]byte, 16+8*n)
	w16(b, 0, 4)
	w16(b, 6, 2*n)
	for i, s := range segs {
		w16(b, 14+2*i, s.end)
		w16(b, 16+2*n+2*i, s.start)
		w16(b, 16+4*n+2*i, s.delta)
		if s.glyphs != nil {
			at := 16 + 6*n + 2*i
			w16(b, at, len(b)-at)
			for _, g := range s.glyphs {
				b = binary.BigEndian.AppendUint16(b, uint16(g))
			}
		}
	}
	w16(b, 2, len(b))
	return b
}

// cmap12 builds a format 12 subtable of the groups: first character, last
// character, glyph of the first.
func cmap12(groups ...[3]int64) []byte {
	b := make([]byte, 16+12*len(groups))
	w16(b, 0, 12)
	w32(b, 4, int64(len(b)))
	w32(b, 12, int64(len(groups)))
	for i, g := range groups {
		w32(b, 16+12*i, g[0])
		w32(b, 20+12*i, g[1])
		w32(b, 24+12*i, g[2])
	}
	return b
}

// A cmapSub is a subtable of a cmap table with its platform and encoding.
type cmapSub struct {
	platform, encoding int
	data               []byte
}

// cmapTable builds a cmap table of the subtables.
func cmapTable(subs ...cmapSub) []byte {
	b := make([]byte, 4+8*len(subs))
	w16(b, 2, len(subs))
	for i, s := range subs {
		w16(b, 4+8*i, s.platform)
		w16(b, 6+8*i, s.encoding)
		w32(b, 8+8*i, int64(len(b)))
		b = append(b, s.data...)
	}
	return b
}

// withCmap returns the Go Regular font with its cmap table replaced.
func withCmap(cmap []byte) []byte {
	return rebuild(goregular.TTF, func(tables map[string][]byte) { tables["cmap"] = cmap })
}

// A nameRec is a record of a name table.
type nameRec struct {
	platform, encoding, id int
	text                   []byte
}

// nameTable builds a name table of the records.
func nameTable(recs ...nameRec) []byte {
	b := make([]byte, 6+12*len(recs))
	w16(b, 2, len(recs))
	w16(b, 4, len(b))
	storage := len(b)
	for i, r := range recs {
		rec := 6 + 12*i
		w16(b, rec, r.platform)
		w16(b, rec+2, r.encoding)
		w16(b, rec+6, r.id)
		w16(b, rec+8, len(r.text))
		w16(b, rec+10, len(b)-storage)
		b = append(b, r.text...)
	}
	return b
}

// utf16be encodes s as a Windows name record holds it.
func utf16be(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	return b
}

// A part is a component of a composite glyph in a font made by glyphFont:
// the glyph, and the flags that say how its arguments are stored.
type part struct {
	gid, flags int
}

// simpleGlyph is a glyf entry without contours and without components.
func simpleGlyph() []byte {
	return make([]byte, 12)
}

// compositeGlyph builds a glyf entry of the components. Arguments and
// transformations are filled with 0xFF, so that a reader that gets a length
// wrong takes them for a glyph the font does not have.
func compositeGlyph(parts ...part) []byte {
	b := make([]byte, 10)
	w16(b, 0, 0xFFFF)
	for i, p := range parts {
		flags := p.flags
		if i < len(parts)-1 {
			flags |= 0x0020
		}
		b = binary.BigEndian.AppendUint16(b, uint16(flags))
		b = binary.BigEndian.AppendUint16(b, uint16(p.gid))
		n := 2
		if flags&0x0001 != 0 {
			n = 4
		}
		switch {
		case flags&0x0008 != 0:
			n += 2
		case flags&0x0040 != 0:
			n += 4
		case flags&0x0080 != 0:
			n += 8
		}
		b = append(b, bytes.Repeat([]byte{0xFF}, n)...)
	}
	return b
}

// glyphFont returns a font file with the given glyf entries as its glyphs,
// and the other tables of Go Regular. Glyph i has the advance 100+i.
func glyphFont(glyphs ...[]byte) []byte {
	return rebuild(goregular.TTF, func(tables map[string][]byte) {
		n := len(glyphs)
		var glyf []byte
		loca := make([]byte, 4*(n+1))
		hmtx := make([]byte, 4*n)
		for i, g := range glyphs {
			w32(loca, 4*i, int64(len(glyf)))
			w16(hmtx, 4*i, 100+i)
			glyf = append(glyf, g...)
		}
		w32(loca, 4*n, int64(len(glyf)))
		tables["glyf"], tables["loca"], tables["hmtx"] = glyf, loca, hmtx
		w16(tables["head"], 50, 1)
		w16(tables["maxp"], 4, n)
		w16(tables["hhea"], 34, n)
	})
}

// subsetFile is a font file made by Subset, read strictly.
type subsetFile struct {
	tables map[string][]byte
	glyphTable
}

// readSubset checks the structure of a font file made by Subset, down to
// each padding byte and checksum, and returns its tables. want lists the
// tags the file must have, and it must have no others.
func readSubset(t testing.TB, data []byte, want []string) subsetFile {
	t.Helper()
	if len(data) < 12 || len(data)%4 != 0 {
		t.Fatalf("subset: %d bytes", len(data))
	}
	if v := u32(data, 0); v != 0x00010000 {
		t.Fatalf("subset: sfnt version %#x", v)
	}
	n := u16(data, 4)
	if len(data) < 12+16*n {
		t.Fatalf("subset: %d bytes do not hold a directory of %d tables", len(data), n)
	}
	selector := bits.Len(uint(n)) - 1
	if got, want := [3]int{u16(data, 6), u16(data, 8), u16(data, 10)}, [3]int{16 << selector, selector, 16*n - 16<<selector}; got != want {
		t.Errorf("subset: searchRange, entrySelector, rangeShift = %v, want %v", got, want)
	}
	if sum := sum32(data); sum != 0xB1B0AFBA {
		t.Errorf("subset: the file sums to %#x, want 0xB1B0AFBA", sum)
	}

	s := subsetFile{tables: map[string][]byte{}}
	var tags []string
	next := 12 + 16*n
	for i := range n {
		rec := 12 + 16*i
		tag, sum, off, length := string(data[rec:rec+4]), uint32(u32(data, rec+4)), u32(data, rec+8), u32(data, rec+12)
		if i > 0 && tag <= tags[i-1] {
			t.Errorf("subset: table %q after %q", tag, tags[i-1])
		}
		tags = append(tags, tag)
		if off != next {
			t.Fatalf("subset: %s: at offset %d, want %d", tag, off, next)
		}
		next = off + (length+3)&^3
		if next > len(data) {
			t.Fatalf("subset: %s: reaches beyond the file", tag)
		}
		for _, c := range data[off+length : next] {
			if c != 0 {
				t.Errorf("subset: %s: padding is not zero", tag)
			}
		}
		padded := bytes.Clone(data[off:next])
		if tag == "head" {
			w32(padded, 8, 0)
		}
		if got := sum32(padded); got != sum {
			t.Errorf("subset: %s: checksum %#x in the directory, the table sums to %#x", tag, sum, got)
		}
		s.tables[tag] = data[off : off+length]
	}
	if next != len(data) {
		t.Errorf("subset: %d bytes after the last table", len(data)-next)
	}
	sort.Strings(want)
	if !slices.Equal(tags, want) {
		t.Fatalf("subset: tables %q, want %q", tags, want)
	}
	s.checkTables(t)
	return s
}

// checkTables checks that the glyph tables of the subset agree with each
// other, and reads its loca.
func (s *subsetFile) checkTables(t testing.TB) {
	t.Helper()
	head, hhea, maxp, hmtx, loca := s.tables["head"], s.tables["hhea"], s.tables["maxp"], s.tables["hmtx"], s.tables["loca"]
	if len(head) < 54 || len(hhea) < 36 || len(maxp) < 6 {
		t.Fatalf("subset: head, hhea, maxp of %d, %d, %d bytes", len(head), len(hhea), len(maxp))
	}
	if i16(head, 50) != 1 {
		t.Errorf("subset: indexToLocFormat %d, want 1", i16(head, 50))
	}
	n, long := u16(maxp, 4), u16(hhea, 34)
	if n == 0 || long == 0 || long > n {
		t.Fatalf("subset: %d glyphs, %d long metrics", n, long)
	}
	if len(hmtx) != 4*long+2*(n-long) {
		t.Errorf("subset: hmtx of %d bytes for %d glyphs, %d long metrics", len(hmtx), n, long)
	}
	if len(loca) != 4*(n+1) {
		t.Fatalf("subset: loca of %d bytes for %d glyphs", len(loca), n)
	}
	s.glyphTable = glyphsOf(s.tables)
	for i, off := range s.loca {
		if off%4 != 0 || i > 0 && off < s.loca[i-1] {
			t.Fatalf("subset: loca[%d] = %d", i, off)
		}
	}
	if last := s.loca[n]; last != len(s.glyf) {
		t.Fatalf("subset: loca ends at %d, glyf at %d", last, len(s.glyf))
	}
}

// sum32 returns the sum of the big-endian uint32 values of b.
func sum32(b []byte) uint32 {
	var sum uint32
	for ; len(b) >= 4; b = b[4:] {
		sum += binary.BigEndian.Uint32(b)
	}
	return sum
}

// subsetTags returns the tags a subset of the font file must have.
func subsetTags(tables map[string][]byte) []string {
	tags := []string{"head", "hhea", "maxp", "hmtx", "loca", "glyf"}
	for _, tag := range []string{"cvt ", "fpgm", "prep"} {
		if _, ok := tables[tag]; ok {
			tags = append(tags, tag)
		}
	}
	return tags
}

// gidsOf returns the glyphs the font has for the characters of s.
func gidsOf(f *font.Font, s string) []uint16 {
	var gids []uint16
	for _, r := range s {
		if gid, ok := f.Glyph(r); ok {
			gids = append(gids, gid)
		}
	}
	return gids
}
