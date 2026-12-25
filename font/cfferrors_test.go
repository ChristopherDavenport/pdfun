package font_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/testfonts"
)

// fd3 is an FDSelect of format 3: pairs of first glyph and font DICT, then
// the sentinel.
func fd3(sentinel int, ranges ...[2]int) []byte {
	b := []byte{3, byte(len(ranges) >> 8), byte(len(ranges))}
	for _, r := range ranges {
		b = append(b, byte(r[0]>>8), byte(r[0]), byte(r[1]))
	}
	return append(b, byte(sentinel>>8), byte(sentinel))
}

// plain and keyed are sound fonts of three glyphs to damage.
func plain() cffSpec {
	return cffSpec{chars: [][]byte{cs(endchar), cs(sub(0), callsubr, endchar), cs(endchar)}, local: [][]byte{cs(ret)}}
}

func keyed() cffSpec {
	s := plain()
	s.local = nil
	s.fds = [][][]byte{{cs(ret)}, {cs(1, 2, rmoveto, ret)}}
	s.fdSelect = fd3(3, [2]int{0, 0}, [2]int{1, 1}, [2]int{2, 0})
	return s
}

func TestCFFSoundSeeds(t *testing.T) {
	format0 := keyed()
	format0.fdSelect = []byte{0, 0, 1, 0}
	for _, s := range []cffSpec{plain(), keyed(), format0} {
		data := cffFont(s)
		f := mustParse(t, data)
		exercise(t, f, data)
		sub := subsetCFF(t, f, allGlyphs(f))
		want := cs(endchar)
		if s.fds != nil {
			want = cs(1, 2, rmoveto, endchar)
		}
		if got := parseCFF(sub).chars[1]; !bytes.Equal(got, want) {
			t.Errorf("glyph 1: % x, want % x", got, want)
		}
	}
}

// with returns the sound font s with edit applied.
func with(s cffSpec, edit func(s *cffSpec)) []byte {
	edit(&s)
	return cffFont(s)
}

// tableWith returns the CFF font of the sound font s with its table edited.
func tableWith(s cffSpec, edit func(table []byte) []byte) []byte {
	return otfFile(len(s.chars), edit(s.table()))
}

// TestParseDamagedCFF damages one thing at a time in small CFF tables. Parse
// must refuse each with an error of the CFF table.
func TestParseDamagedCFF(t *testing.T) {
	// dictOf gives a sound font's Top DICT another end.
	dictOf := func(s cffSpec, ops ...any) []byte {
		return with(s, func(s *cffSpec) { s.after = cs(ops...) })
	}
	// raw replaces what a DICT operand is in: bytes as they are.
	raw := func(b ...byte) []byte { return b }
	byteAt := func(at int, v byte) []byte {
		return tableWith(plain(), func(b []byte) []byte { b[at] = v; return b })
	}
	// The header takes 4 bytes, the Name INDEX 11: count, offSize, two
	// offsets of two bytes, "Hand".
	const nameIndex = 4
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"empty table", otfFile(3, nil), "too short"},
		{"version 2", byteAt(0, 2), "version 2.0"},
		{"header of 3 bytes", byteAt(2, 3), "header"},
		{"header beyond the table", byteAt(2, 255), "INDEX"},
		{"offSize 0", byteAt(3, 0), "header"},
		{"offSize 5", byteAt(3, 5), "header"},
		{"INDEX offSize 0", byteAt(nameIndex+2, 0), "offsets of 0 bytes"},
		{"INDEX offSize 5", byteAt(nameIndex+2, 5), "offsets of 5 bytes"},
		{"INDEX that starts at 2", byteAt(nameIndex+4, 2), "start at 1"},
		{"INDEX beyond the table", byteAt(nameIndex+5, 0xFF), "Name INDEX: INDEX beyond"},
		{"INDEX of 65535 items", tableWith(plain(), func(b []byte) []byte { w16(b, nameIndex, 0xFFFF); return b }), "Name INDEX"},
		{"INDEX offsets decrease", tableWith(plain(), func(b []byte) []byte {
			// The second offset of the CharStrings INDEX.
			at := bytes.Index(b, putIndex(plain().chars...))
			w16(b, at+5, 0)
			return b
		}), "CharStrings: INDEX whose offsets decrease"},
		{"two fonts", with(plain(), func(s *cffSpec) { s.names = [][]byte{[]byte("A"), []byte("B")} }), "want one font"},
		{"no names", with(plain(), func(s *cffSpec) { s.names = [][]byte{} }), "want one font"},
		{"fewer charstrings than glyphs", otfFile(4, plain().table()), "3 charstrings for 4 glyphs"},
		{"no CharStrings", tableWith(plain(), func(b []byte) []byte {
			at := bytes.Index(b, []byte{17, 29})
			b[at] = 1 // Notice in its place
			return b
		}), "no CharStrings"},
		{"CharStrings beyond the table", dictOf(plain(), off(1<<20), raw(17)), "CharStrings: INDEX beyond"},
		{"CharStrings at a negative offset", dictOf(plain(), off(-5), raw(17)), "no CharStrings"},
		{"CharStrings with two operands", dictOf(plain(), 1, 2, raw(17)), "2 operands"},
		{"CharStrings at a real", dictOf(plain(), raw(30, 0x1f), raw(17)), "real"},
		{"reserved byte in a DICT", dictOf(plain(), raw(22)), "reserved byte 22"},
		{"reserved byte 255", dictOf(plain(), raw(255, 0, 0, 0, 0)), "reserved byte 255"},
		{"DICT ends in operands", dictOf(plain(), 1), "ends in operands"},
		{"DICT ends in an escape", dictOf(plain(), raw(12)), "cut short"},
		{"integer cut", dictOf(plain(), raw(29, 0)), "cut short"},
		{"short integer cut", dictOf(plain(), raw(28)), "cut short"},
		{"number of two bytes cut", dictOf(plain(), raw(247)), "cut short"},
		{"real without end", dictOf(plain(), raw(30, 0x12)), "cut short"},
		{"49 operands", dictOf(plain(), numbers(49), raw(5)), "more than 48 operands"},
		{"FontBBox of 3 numbers", dictOf(plain(), 1, 2, 3, raw(5)), "FontBBox of 3"},
		{"FontMatrix of 1 number", dictOf(plain(), 1, raw(12, 7)), "FontMatrix of 1"},
		{"Private beyond the table", dictOf(plain(), off(10), off(1<<20), raw(18)), "Private DICT of 10 bytes"},
		{"Private of negative size", dictOf(plain(), off(-1), off(10), raw(18)), "Private DICT of -1 bytes"},
		{"Private at a negative offset", dictOf(plain(), off(1), off(-1), raw(18)), "Private DICT"},
		{"Private too long", tableWith(cffSpec{chars: plain().chars, after: cs(off(1<<16+1), off(0), raw(18))}, func(b []byte) []byte {
			return append(b, make([]byte, 1<<17)...)
		}), "Private DICT of 65537"},
		{"Subrs beyond the table", with(plain(), func(s *cffSpec) { s.local, s.private = nil, cs(off(1<<20), raw(19)) }), "Subrs at"},
		{"Subrs before the Private DICT", with(plain(), func(s *cffSpec) { s.local, s.private = nil, cs(off(-1), raw(19)) }), "Subrs at"},
		{"Subrs at the end", with(plain(), func(s *cffSpec) { s.local, s.private = nil, cs(off(6), raw(19)) }), "Subrs: INDEX"},
		{"damaged Private DICT", with(plain(), func(s *cffSpec) { s.private = raw(22) }), "Private DICT: DICT"},
		{"global subroutines damaged", tableWith(plain(), func(b []byte) []byte {
			at := bytes.Index(b, putIndex(plain().chars...)) - 2
			w16(b, at, 0xFFFF)
			return b
		}), "Global Subr INDEX"},

		{"no FDArray", tableWith(keyed(), func(b []byte) []byte {
			b[bytes.Index(b, []byte{12, 36})+1] = 0 // Copyright in its place
			return b
		}), "without FDArray"},
		{"no FDSelect", tableWith(keyed(), func(b []byte) []byte {
			b[bytes.Index(b, []byte{12, 37})+1] = 0
			return b
		}), "without FDArray"},
		{"FDArray beyond the table", dictOf(keyed(), off(1<<20), raw(12, 36)), "FDArray: INDEX"},
		{"FDSelect beyond the table", dictOf(keyed(), off(1<<20), raw(12, 37)), "FDSelect: beyond"},
		{"empty FDArray", with(keyed(), func(s *cffSpec) { s.fds = [][][]byte{} }), "0 font DICTs"},
		{"257 font DICTs", with(keyed(), func(s *cffSpec) { s.fds = make([][][]byte, 257) }), "257 font DICTs"},
		{"font DICT FontMatrix", with(keyed(), func(s *cffSpec) { s.fdAfter = [][]byte{cs(1, raw(12, 7))} }), "font DICT 0: FontMatrix"},
		{"font DICT Private", with(keyed(), func(s *cffSpec) { s.fdAfter = [][]byte{cs(off(5), off(1<<20), raw(18))} }), "font DICT 0: a Private"},
		{"FDSelect format 1", with(keyed(), func(s *cffSpec) { s.fdSelect = []byte{1, 0, 0, 0} }), "format 1"},
		{"FDSelect format 0 short", tableWith(cffSpec{chars: plain().chars, fds: keyed().fds, after: nil, fdSelect: []byte{0}}, func(b []byte) []byte {
			return b[:bytes.LastIndexByte(b, 0)]
		}), ""},
		{"FDSelect format 0: no such font DICT", with(keyed(), func(s *cffSpec) { s.fdSelect = []byte{0, 0, 2, 0} }), "glyph 1 has font DICT 2 of 2"},
		{"FDSelect without ranges", with(keyed(), func(s *cffSpec) { s.fdSelect = fd3(3) }), "without ranges"},
		{"FDSelect of 65535 ranges", with(keyed(), func(s *cffSpec) { s.fdSelect = []byte{3, 0xFF, 0xFF} }), "cut short"},
		{"FDSelect from glyph 1", with(keyed(), func(s *cffSpec) { s.fdSelect = fd3(3, [2]int{1, 0}) }), "range 0 starts at glyph 1"},
		{"FDSelect ranges out of order", with(keyed(), func(s *cffSpec) { s.fdSelect = fd3(3, [2]int{0, 0}, [2]int{2, 0}, [2]int{2, 1}) }), "range 2 starts at glyph 2"},
		{"FDSelect: no such font DICT", with(keyed(), func(s *cffSpec) { s.fdSelect = fd3(3, [2]int{0, 2}) }), "font DICT 2 of 2"},
		{"FDSelect ends early", with(keyed(), func(s *cffSpec) { s.fdSelect = fd3(2, [2]int{0, 0}) }), "end at glyph 2 of 3"},
		{"FDSelect ends before its last range", with(keyed(), func(s *cffSpec) { s.fdSelect = fd3(3, [2]int{0, 0}, [2]int{5, 1}) }), "end at glyph 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := font.Parse(tt.data)
			if tt.want == "" {
				// Cut where it happens to be: refused or read, without a panic.
				if err == nil {
					exercise(t, f, tt.data)
				}
				return
			}
			if err == nil || f != nil {
				t.Fatalf("Parse: font %v, error %v", f != nil, err)
			}
			if !strings.HasPrefix(err.Error(), "font: CFF: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want one of the CFF table that says %q", err, tt.want)
			}
			if errors.Is(err, font.ErrUnsupported) || errors.Is(err, font.ErrNotEmbeddable) {
				t.Errorf("error %q is ErrUnsupported or ErrNotEmbeddable", err)
			}
		})
	}
}

func TestParseUnsupportedCFF(t *testing.T) {
	data := with(plain(), func(s *cffSpec) { s.after = cs(1, []byte{12, 6}) })
	if _, err := font.Parse(data); !errors.Is(err, font.ErrUnsupported) || !strings.HasPrefix(err.Error(), "font: CFF: ") {
		t.Errorf("charstrings of type 1: %v", err)
	}
	mustParse(t, with(plain(), func(s *cffSpec) { s.after = cs(2, []byte{12, 6}) }))
}

// cffSeeds are the CFF fonts the damage tests and the fuzzer start from.
func cffSeeds() [][]byte {
	return [][]byte{cffFont(plain()), cffFont(keyed()), testfonts.HebrewCFF(), testfonts.CJK()}
}

// TestParseTruncatedCFF cuts the CFF table of the test fonts short at many
// places. Whatever Parse makes of it, nothing may panic.
func TestParseTruncatedCFF(t *testing.T) {
	for _, seed := range cffSeeds() {
		table := tablesOf(seed)["CFF "]
		step := max(1, len(table)/400)
		parsed := 0
		for n := 0; n < len(table); n += step {
			data := rebuild(seed, func(tb map[string][]byte) { tb["CFF "] = table[:n] })
			copy(data, "OTTO")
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
	}
}

// TestParseCorruptedCFF overwrites a few bytes of the CFF table: nothing may
// panic, and a font that is read must work.
func TestParseCorruptedCFF(t *testing.T) {
	values := []byte{0x00, 0x01, 0x0A, 0x1C, 0x1D, 0x7F, 0x80, 0xFF}
	rng := rand.New(rand.NewPCG(7, 8))
	for i, seed := range cffSeeds() {
		orig := tablesOf(seed)["CFF "]
		at := tableAt(t, seed, "CFF ")
		n, parsed := 4000, 0
		for range n {
			data := bytes.Clone(seed)
			for range 1 + rng.IntN(4) {
				off := rng.IntN(len(orig))
				// The DICTs and offsets are near the start and the end.
				switch rng.IntN(4) {
				case 0:
					off = rng.IntN(min(len(orig), 200))
				case 1:
					off = len(orig) - 1 - rng.IntN(min(len(orig), 1500))
				}
				data[at+off] = values[rng.IntN(len(values))]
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
		if parsed == 0 || parsed == n {
			t.Errorf("seed %d: %d of %d damaged files are read", i, parsed, n)
		}
	}
}
