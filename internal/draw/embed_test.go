package draw

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/testfonts"
	"github.com/digitorus/pdf"
	"github.com/go-text/typesetting/font/cff"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
)

// greatVibes is pdfsign's script font: it has the Latin letters and not
// all of the Greek ones.
func greatVibes(t *testing.T) *font.Font {
	t.Helper()
	return mustFont(t, pdftest.Read(t, "fonts/GreatVibes-Regular.ttf"))
}

// bfchar matches one entry of a ToUnicode CMap's bfchar section.
var bfchar = regexp.MustCompile(`<([0-9A-F]{4})> <([0-9A-F]+)>`)

// subsetName is the BaseFont of an embedded GoRegular: a tag of six
// capitals, then the name.
var subsetName = regexp.MustCompile(`^[A-Z]{6}\+GoRegular$`)

// unicodeMap returns the characters a ToUnicode CMap maps glyph numbers
// to.
func unicodeMap(t *testing.T, cmap string) map[uint16]string {
	t.Helper()
	out := map[uint16]string{}
	for _, sec := range strings.Split(cmap, "beginbfchar")[1:] {
		for _, m := range bfchar.FindAllStringSubmatch(strings.Split(sec, "endbfchar")[0], -1) {
			gid, err := strconv.ParseUint(m[1], 16, 16)
			if err != nil {
				t.Fatalf("glyph %q: %v", m[1], err)
			}
			b, err := hex.DecodeString(m[2])
			if err != nil || len(b)%2 != 0 {
				t.Fatalf("characters %q: not UTF-16", m[2])
			}
			units := make([]uint16, len(b)/2)
			for i := range units {
				units[i] = binary.BigEndian.Uint16(b[2*i:])
			}
			out[uint16(gid)] = string(utf16.Decode(units))
		}
	}
	return out
}

// fontObjects returns the Type 0 fonts of r.
func fontObjects(t *testing.T, r *pdf.Reader) []obj {
	t.Helper()
	return objects(t, r, "Type0")
}

// ofFont returns the Type 0 font of r that embeds f.
func ofFont(t *testing.T, r *pdf.Reader, f *font.Font) obj {
	t.Helper()
	var found []obj
	for _, o := range fontObjects(t, r) {
		if strings.HasSuffix(strings.TrimSuffix(o.v.Key("BaseFont").Name(), "-Identity-H"), "+"+f.Name()) {
			found = append(found, o)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d embeddings of %s, want 1", len(found), f.Name())
	}
	return found[0]
}

// linesText returns the codes of the lines, joined.
func linesText(lines []textLine) string {
	var s string
	for _, l := range lines {
		s += l.text
	}
	return s
}

// tableTags returns the tags of the tables of a TrueType file.
func tableTags(t *testing.T, file []byte) []string {
	t.Helper()
	if len(file) < 12 || !bytes.Equal(file[:4], []byte{0, 1, 0, 0}) {
		t.Fatalf("the embedded file is not TrueType")
	}
	var tags []string
	n := int(binary.BigEndian.Uint16(file[4:]))
	for i := range n {
		tags = append(tags, string(file[12+16*i:12+16*i+4]))
	}
	return tags
}

// embeddedChars returns the characters of a Type 0 font's ToUnicode map,
// in order.
func embeddedChars(t *testing.T, o obj) string {
	t.Helper()
	var rs []rune
	for _, s := range unicodeMap(t, data(t, o.v.Key("ToUnicode"))) {
		rs = append(rs, []rune(s)...)
	}
	slices.Sort(rs)
	return string(rs)
}

// TestEmbeddedFont checks the font a text in a TrueType font writes: a
// Type 0 font with Identity-H, its CIDFontType2 descendant, a subset of
// the file, widths for the glyphs used, and a map back to characters.
func TestEmbeddedFont(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	const text = "Héllo €"
	in, u := document(t)
	c := New(u)
	ref, err := setText(c, Text{Lines: []string{text}, Font: gr, Size: 10}, textBox)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)

	top := ofFont(t, r, gr)
	if got := top.v.Key("Encoding").Name(); got != "Identity-H" {
		t.Errorf("encoding = %q, want Identity-H", got)
	}
	cid := top.v.Key("DescendantFonts").Index(0)
	if got := cid.Key("Subtype").Name(); got != "CIDFontType2" {
		t.Errorf("descendant subtype = %q", got)
	}
	if got := cid.Key("CIDToGIDMap").Name(); got != "Identity" {
		t.Errorf("CIDToGIDMap = %q, want Identity", got)
	}
	if got := cid.Key("BaseFont").Name(); got != top.v.Key("BaseFont").Name() {
		t.Errorf("descendant BaseFont %q differs from the font's %q", got, top.v.Key("BaseFont").Name())
	}
	if base := top.v.Key("BaseFont").Name(); !subsetName.MatchString(base) {
		t.Errorf("BaseFont = %q, want a six-letter tag and the name", base)
	}

	// The font file is a subset of the font, and holds the tables a
	// reader needs to draw its glyphs.
	ff := cid.Key("FontDescriptor").Key("FontFile2")
	file := []byte(data(t, ff))
	if n := ff.Key("Length1").Int64(); n != int64(len(file)) {
		t.Errorf("Length1 = %d, the file has %d bytes", n, len(file))
	}
	if len(file) >= len(goregular.TTF) {
		t.Errorf("subset of %d bytes is not smaller than the font's %d", len(file), len(goregular.TTF))
	}
	for _, tag := range []string{"head", "hhea", "maxp", "hmtx", "loca", "glyf"} {
		if !slices.Contains(tableTags(t, file), tag) {
			t.Errorf("subset has no %s table", tag)
		}
	}

	// The glyphs used, each with the width it has in the font.
	used := map[uint16]bool{}
	chars := map[uint16]string{}
	for _, ch := range text {
		gid, ok := gr.Glyph(ch)
		if !ok {
			t.Fatalf("GoRegular lacks %q", ch)
		}
		used[gid] = true
		if _, seen := chars[gid]; !seen {
			chars[gid] = string(ch)
		}
	}
	widths := map[uint16]float64{}
	w := cid.Key("W")
	for i := 0; i+1 < w.Len(); i += 2 {
		first := uint16(w.Index(i).Int64())
		for j := 0; j < w.Index(i+1).Len(); j++ {
			widths[first+uint16(j)] = w.Index(i + 1).Index(j).Float64()
		}
	}
	if len(widths) != len(used) {
		t.Errorf("W has %d glyphs, the text uses %d", len(widths), len(used))
	}
	for gid := range used {
		want := float64(gr.Advance(gid)) * 1000 / float64(gr.UnitsPerEm())
		got, ok := widths[gid]
		if !ok {
			t.Errorf("glyph %d has no width in W", gid)
			continue
		}
		if d := got - want; d > 1e-3 || d < -1e-3 {
			t.Errorf("glyph %d has width %v in W, want %v", gid, got, want)
		}
	}

	// The map back to characters, for copying the text.
	cmap := unicodeMap(t, data(t, top.v.Key("ToUnicode")))
	if len(cmap) != len(chars) {
		t.Errorf("ToUnicode maps %d glyphs, want %d", len(cmap), len(chars))
	}
	for gid, want := range chars {
		if got := cmap[gid]; got != want {
			t.Errorf("ToUnicode maps glyph %d to %q, want %q", gid, got, want)
		}
	}

	// The text shows the glyphs of its characters, two bytes each, as
	// Identity-H codes.
	var want []byte
	for _, ch := range text {
		gid, _ := gr.Glyph(ch)
		want = binary.BigEndian.AppendUint16(want, gid)
	}
	lines := textLines(t, data(t, formObj(t, r, ref)))
	if len(lines) != 1 || lines[0].text != string(want) {
		t.Errorf("text shows %x, want the glyphs %x", linesText(lines), want)
	}
}

// TestEmbeddedCFF checks the font a text in a font with CFF outlines writes:
// a Type 0 font with a CIDFontType0 descendant, whose font file is a bare
// CID-keyed CFF of the glyphs used, with widths for them and a map back to
// the characters.
func TestEmbeddedCFF(t *testing.T) {
	for _, tt := range []struct {
		name, text string
		data       []byte
	}{
		{"not CID-keyed", "שלום עולם", testfonts.HebrewCFF()},
		{"CID-keyed", "中村太郎、王小明。김민수 ABC", testfonts.CJK()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := mustFont(t, tt.data)
			r, ref, content := renderText(t, Text{Lines: []string{tt.text}, Font: f, Size: 10}, textBox)
			top := ofFont(t, r, f)
			if got := top.v.Key("Encoding").Name(); got != "Identity-H" {
				t.Errorf("encoding = %q, want Identity-H", got)
			}
			cid := top.v.Key("DescendantFonts").Index(0)
			if got := cid.Key("Subtype").Name(); got != "CIDFontType0" {
				t.Errorf("descendant subtype = %q", got)
			}
			// The Type 0 font is named for its descendant and its CMap,
			// the descendant and its descriptor for the font alone.
			base := cid.Key("BaseFont").Name()
			if !strings.HasSuffix(base, "+"+f.Name()) || top.v.Key("BaseFont").Name() != base+"-Identity-H" || cid.Key("FontDescriptor").Key("FontName").Name() != base {
				t.Errorf("names %q, %q and %q", top.v.Key("BaseFont").Name(), base, cid.Key("FontDescriptor").Key("FontName").Name())
			}
			if !cid.Key("CIDToGIDMap").IsNull() {
				t.Error("a CIDFontType0 has no CIDToGIDMap")
			}
			desc := cid.Key("FontDescriptor")
			ff := desc.Key("FontFile3")
			if got := ff.Key("Subtype").Name(); got != "CIDFontType0C" || !ff.Key("Length1").IsNull() || !desc.Key("FontFile2").IsNull() {
				t.Errorf("font file of subtype %q, Length1 %v, FontFile2 %v", got, ff.Key("Length1"), desc.Key("FontFile2"))
			}
			used := map[uint16]string{}
			for _, ch := range tt.text {
				gid, ok := f.Glyph(ch)
				if !ok {
					t.Fatalf("the font lacks %q", ch)
				}
				used[gid] = string(ch)
			}
			program, err := cff.Parse([]byte(data(t, ff)))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(program.Charstrings); got != len(used)+1 {
				t.Errorf("the font file holds %d glyphs, want the %d used and glyph 0", got, len(used))
			}
			widths := 0
			w := cid.Key("W")
			for i := 0; i+1 < w.Len(); i += 2 {
				first := uint16(w.Index(i).Int64())
				for j := range w.Index(i + 1).Len() {
					gid := first + uint16(j)
					want := float64(f.Advance(gid)) * 1000 / float64(f.UnitsPerEm())
					if got := w.Index(i + 1).Index(j).Float64(); used[gid] == "" || math.Abs(got-want) > 1e-3 {
						t.Errorf("glyph %d has width %v in W, want %v", gid, got, want)
					}
					widths++
				}
			}
			if widths != len(used) {
				t.Errorf("W has %d glyphs, the text uses %d", widths, len(used))
			}
			if got := unicodeMap(t, data(t, top.v.Key("ToUnicode"))); !maps.Equal(got, used) {
				t.Errorf("ToUnicode %v, want %v", got, used)
			}
			want := tt.text
			if resolve(Auto, want) == RightToLeft { // the glyphs lie left to right
				rs := []rune(want)
				slices.Reverse(rs)
				want = string(rs)
			}
			if got := pdftest.Copied(t, content, data(t, top.v.Key("ToUnicode"))); got != want {
				t.Errorf("the glyphs stand for %+q, want %+q", got, want)
			}
			if got := len(resourceIDs(formObj(t, r, ref), "Font")); got != 1 {
				t.Errorf("the form names %d fonts", got)
			}
		})
	}
}

// TestEmbeddedFontOnce checks that a font used by two forms is embedded once,
// with the glyphs of both.
func TestEmbeddedFontOnce(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	in, u := document(t)
	c := New(u)
	ref1, err := setText(c, Text{Lines: []string{"ab"}, Font: gr, Size: 10}, textBox)
	if err != nil {
		t.Fatal(err)
	}
	ref2, err := setText(c, Text{Lines: []string{"bc"}, Font: gr, Size: 10}, textBox)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)

	if n := len(fontObjects(t, r)); n != 1 {
		t.Fatalf("%d Type 0 fonts, want the one font", n)
	}
	top := ofFont(t, r, gr)
	f1 := resourceIDs(formObj(t, r, ref1), "Font")
	f2 := resourceIDs(formObj(t, r, ref2), "Font")
	if len(f1) != 1 || len(f2) != 1 {
		t.Fatalf("forms name %d and %d fonts, want one each", len(f1), len(f2))
	}
	for _, id := range append(objIDs(f1), objIDs(f2)...) {
		if id != top.id {
			t.Errorf("a form names object %d, want the font %d", id, top.id)
		}
	}
	if got := embeddedChars(t, top); got != "abc" {
		t.Errorf("the font maps %q, want the glyphs of both forms, abc", got)
	}
}

// objIDs returns the object numbers of a resource map, in no order.
func objIDs(m map[string]uint32) []uint32 {
	var out []uint32
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestFontFallback(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	gm := mustFont(t, gomono.TTF)
	gv := greatVibes(t)
	tests := []struct {
		name     string
		font     *font.Font
		fallback []*font.Font
		text     string
		// want is the characters each embedded font shows; a font not
		// listed is not embedded.
		want map[*font.Font]string
	}{
		{
			"the first font has the character",
			gv, []*font.Font{gr}, "é",
			map[*font.Font]string{gv: "é"},
		},
		{
			"the second font has a character the first lacks",
			gv, []*font.Font{gr}, "Hα",
			map[*font.Font]string{gv: "H", gr: "α"},
		},
		{
			"the first of the fallbacks that has it is used",
			gv, []*font.Font{gr, gm}, "α",
			map[*font.Font]string{gr: "α"},
		},
		{
			"the fallbacks are tried in order",
			gv, []*font.Font{gm, gr}, "α",
			map[*font.Font]string{gm: "α"},
		},
		{
			// Without a font, Helvetica shows the WinAnsi characters, and
			// the fallbacks the rest.
			"Helvetica takes the characters it has",
			nil, []*font.Font{gr}, "é",
			map[*font.Font]string{},
		},
		{
			"Helvetica leaves the rest to the fallback",
			nil, []*font.Font{gr}, "α",
			map[*font.Font]string{gr: "α"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			if _, err := setText(c, Text{Lines: []string{tt.text}, Font: tt.font, Fallback: tt.fallback, Size: 10}, textBox); err != nil {
				t.Fatal(err)
			}
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
			r := written(t, in, u)
			if n := len(fontObjects(t, r)); n != len(tt.want) {
				t.Fatalf("%d Type 0 fonts embedded, want %d", n, len(tt.want))
			}
			for f, want := range tt.want {
				if got := embeddedChars(t, ofFont(t, r, f)); got != sorted(want) {
					t.Errorf("%s shows %q, want %q", f.Name(), got, want)
				}
			}
		})
	}
}

// sorted returns the characters of s in order, as the map of a font
// lists them.
func sorted(s string) string {
	rs := []rune(s)
	slices.Sort(rs)
	return string(rs)
}

// TestFinishWritesFonts checks that a font is written only by Finish: an
// update drawn with a font and not finished is refused.
func TestFinishWritesFonts(t *testing.T) {
	gr := mustFont(t, goregular.TTF)
	_, u := document(t)
	c := New(u)
	if _, err := setText(c, Text{Lines: []string{"Hi"}, Font: gr, Size: 10}, textBox); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err := u.WriteTo(&b); err == nil {
		t.Fatal("the update writes with a font that Finish has not written")
	} else if !strings.Contains(err.Error(), "reserved") {
		t.Errorf("error = %v, want one about the reserved font", err)
	}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if _, err := u.WriteTo(&b); err != nil {
		t.Fatalf("after Finish: %v", err)
	}
}
