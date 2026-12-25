package font_test

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/font"
	gtcff "github.com/go-text/typesetting/font/cff"
)

// realNumber is a DICT's real number written as s, of digits, '.', 'E', 'e' for
// "E-", '-' and '?' for the reserved nibble.
func realNumber(s string) []byte {
	var nibbles []byte
	for _, c := range s {
		nibbles = append(nibbles, byte(strings.IndexRune("0123456789.Ee?-", c)))
	}
	nibbles = append(nibbles, 0xF)
	if len(nibbles)%2 != 0 {
		nibbles = append(nibbles, 0xF)
	}
	b := []byte{30}
	for i := 0; i < len(nibbles); i += 2 {
		b = append(b, nibbles[i]<<4|nibbles[i+1])
	}
	return b
}

// fontMatrix is the FontMatrix operator of the six numbers, each written as
// realNumber writes it.
func fontMatrix(numbers string) []byte {
	var b []byte
	for _, n := range strings.Fields(numbers) {
		b = append(b, realNumber(n)...)
	}
	return append(b, 12, 7)
}

// withUpem returns the font file with that many units per em.
func withUpem(data []byte, upem int) []byte {
	out := rebuild(data, func(tb map[string][]byte) { w16(tb["head"], 18, upem) })
	copy(out, "OTTO")
	return out
}

// scaled is a font of upem units per em whose glyphs draw, with the matrices
// top and, for a CID-keyed font with a font DICT for each, fds.
func scaled(upem int, top []byte, fds ...[]byte) []byte {
	glyph := cs(10, 20, rmoveto, 300, 40, rlineto, -50, 600, rlineto, endchar)
	s := cffSpec{chars: [][]byte{cs(endchar)}, after: top}
	ranges := [][2]int{{0, 0}}
	for i, matrix := range fds {
		s.fds = append(s.fds, [][]byte{})
		s.fdAfter = append(s.fdAfter, matrix)
		ranges = append(ranges, [2]int{i + 1, i})
		s.chars = append(s.chars, glyph)
	}
	if fds == nil {
		s.chars = append(s.chars, glyph)
	} else {
		s.fdSelect = fd3(len(s.chars), ranges[1:]...)
		s.fdSelect[3+1] = 0 // the first range is of glyph 0 on
	}
	return withUpem(cffFont(s), upem)
}

const (
	thousandth = "0.001 0 0 0.001 0 0"
	of2048     = "0.00048828125 0 0 0.00048828125 0 0"
	identity   = "1 0 0 1 0 0"
)

// TestFontMatrix reads fonts whose matrices agree with their units per em,
// and checks that the subset draws each glyph at the font's size.
func TestFontMatrix(t *testing.T) {
	m := fontMatrix
	tests := []struct {
		name string
		data []byte
	}{
		{"no matrix, 1000", scaled(1000, nil)},
		{"no matrix, 2048", scaled(2048, nil)},
		{"no matrix, 64", scaled(64, nil)},
		{"top, 1000", scaled(1000, m(thousandth))},
		{"top, 1000 with an exponent", scaled(1000, m("1e3 0 0 1e3 0 0"))},
		{"top, 2048", scaled(2048, m(of2048))},
		{"top, 2048 rounded", scaled(2048, m("0.0004883 0 0 0.0004883 0 0"))},
		{"top, 16384", scaled(16384, m("0.00006103515625 0 0 0.00006103515625 0 0"))},
		{"top, 16", scaled(16, m("0.0625 0 0 0.0625 0 0"))},
		{"nearly upright", scaled(1000, m("0.001 0.0000009 0 0.0010009 0 0.0000009"))},
		{"font DICT alone, 2048", scaled(2048, nil, m(of2048))},
		{"font DICT alone, 1000", scaled(1000, nil, m(thousandth))},
		{"identity times the font DICT's", scaled(1000, m(identity), m(thousandth))},
		{"identity times the font DICT's, 2048", scaled(2048, m(identity), m(of2048))},
		{"the top's times identity", scaled(1000, m(thousandth), m(identity))},
		{"a thousandth twice", scaled(1000, m(thousandth), m(thousandth))},
		{"1/2048 twice", scaled(2048, m(of2048), m(of2048))},
		{"font DICTs that differ and agree", scaled(1000, m(thousandth), nil, m(thousandth), m(identity))},
		{"no matrix, CID-keyed, 2048", scaled(2048, nil, nil, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := mustParse(t, tt.data)
			sub := subsetCFF(t, f, allGlyphs(f))
			checkCFFSubset(t, f, tt.data, sub, glyphSet(f, allGlyphs(f)))

			written := 0.001 // what a bare CFF without a matrix has
			if e := dictGet(parseCFF(sub).top, 1207); e != nil {
				written = e.nums[0]
			}
			src, err := gtcff.Parse(tablesOf(tt.data)["CFF "])
			if err != nil {
				t.Fatal(err)
			}
			out, err := gtcff.Parse(sub)
			if err != nil {
				t.Fatal(err)
			}
			for gid := range f.NumGlyphs() {
				want, _, err1 := src.LoadGlyph(uint16(gid))
				got, _, err2 := out.LoadGlyph(uint16(gid))
				if err1 != nil || err2 != nil || len(got) != len(want) || gid > 0 && len(got) < 3 {
					t.Fatalf("glyph %d: %d segments, the font's %d; %v, %v", gid, len(got), len(want), err1, err2)
				}
				for i := range want {
					for j, p := range want[i].Args {
						q := got[i].Args[j]
						em := float64(f.UnitsPerEm())
						if dx, dy := float64(q.X)*written-float64(p.X)/em, float64(q.Y)*written-float64(p.Y)/em; math.Abs(dx) > 1e-9 || math.Abs(dy) > 1e-9 {
							t.Fatalf("glyph %d: a point is drawn %v, %v em from where the font has it", gid, dx, dy)
						}
					}
				}
			}
		})
	}
}

func TestFontMatrixRefused(t *testing.T) {
	m := fontMatrix
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"slanted", scaled(1000, m("0.001 0 0.0002 0.001 0 0")), "font matrix that slants"},
		{"turned", scaled(1000, m("0.001 0.00001 0 0.001 0 0")), "font matrix that slants"},
		{"moved", scaled(1000, m("0.001 0 0 0.001 0.01 0")), "moves the glyphs"},
		{"raised", scaled(1000, m("0.001 0 0 0.001 0 0.01")), "moves the glyphs"},
		{"stretched", scaled(1000, m("0.001 0 0 0.002 0 0")), "stretches"},
		{"mirrored", scaled(1000, m("-0.001 0 0 -0.001 0 0")), "mirrors"},
		{"upside down", scaled(1000, m("0.001 0 0 -0.001 0 0")), "mirrors"},
		{"flat", scaled(1000, m("0 0 0 0 0 0")), "flattens"},
		{"too small", scaled(1000, m(of2048)), "font matrix of 1/2048 in a font of 1000 units per em"},
		{"too large", scaled(2048, m(thousandth)), "font matrix of 1/1000 in a font of 2048 units per em"},
		{"off by two hundredths", scaled(1000, m("0.00102 0 0 0.00102 0 0")), "units per em"},
		{"identity alone", scaled(1000, m(identity)), "font matrix of 1 in"},
		{"font DICT alone", scaled(1000, nil, m(of2048)), "font DICT 0: font matrix of 1/2048"},
		{"font DICT slanted", scaled(1000, m(identity), m("0.001 0 0.001 0.001 0 0")), "font DICT 0: font matrix that slants"},
		{"neither product nor both", scaled(1000, m(thousandth), m(of2048)), "font matrices of 1/1000 and 1/2048"},
		{"identity twice", scaled(1000, m(identity), m(identity)), "font matrices of 1 and 1"},
		{"font DICTs that differ", scaled(1000, nil, m(thousandth), m(of2048)), "font DICT 1: font matrix of 1/2048"},
		{"one font DICT of three", scaled(1000, m(identity), m(thousandth), m(thousandth), m(identity)), "font DICT 2: font matrices"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := font.Parse(tt.data)
			if f != nil || !errors.Is(err, font.ErrUnsupported) {
				t.Fatalf("Parse: font %v, error %v", f != nil, err)
			}
			if !strings.HasPrefix(err.Error(), "font: CFF: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want one that says %q", err, tt.want)
			}
		})
	}
}

// TestMalformedReals refuses real numbers a DICT cannot mean, wherever the
// DICT is.
func TestMalformedReals(t *testing.T) {
	for _, tt := range []struct{ name, real, want string }{
		{"reserved nibble", "1?2", "reserved nibble"},
		{"two points", "0.0.1", "malformed real"},
		{"two exponents", "1E2E3", "malformed real"},
		{"a minus alone", "-", "malformed real"},
		{"nothing", "", "malformed real"},
		{"an exponent alone", "E5", "malformed real"},
		{"a minus inside", "1-2", "malformed real"},
		{"too large", "1E999", "malformed real"},
		{"too long", strings.Repeat("1", 65), "more than 64 characters"},
	} {
		for where, data := range map[string][]byte{
			"Top DICT":     scaled(1000, append(realNumber(tt.real), 12, 3)),
			"font DICT":    scaled(1000, nil, append(realNumber(tt.real), 12, 3)),
			"Private DICT": with(plain(), func(s *cffSpec) { s.private = append(realNumber(tt.real), 12, 9) }),
		} {
			_, err := font.Parse(data)
			if err == nil || !strings.Contains(err.Error(), tt.want) || errors.Is(err, font.ErrUnsupported) {
				t.Errorf("%s in a %s: error %v, want one that says %q", tt.name, where, err, tt.want)
			}
		}
	}
	// What can be meant is read: BlueScale of -.5E-3.
	mustParse(t, with(plain(), func(s *cffSpec) { s.private = append(realNumber("-.5e3"), 12, 9) }))
}

// TestPaintType refuses stroked fonts, which a filled outline would not show.
func TestPaintType(t *testing.T) {
	_, err := font.Parse(with(plain(), func(s *cffSpec) { s.after = cs(2, []byte{12, 5}) }))
	if !errors.Is(err, font.ErrUnsupported) || !strings.Contains(err.Error(), "PaintType 2") {
		t.Errorf("PaintType 2: %v", err)
	}
	mustParse(t, with(plain(), func(s *cffSpec) { s.after = cs(0, []byte{12, 5}) }))
}

// TestSubroutineBias calls the first, second and last of as many subroutines
// as put the bias of their numbers on each side of where it changes.
func TestSubroutineBias(t *testing.T) {
	for _, tt := range []struct{ count, bias int }{
		{1239, 107}, {1240, 1131}, {33899, 1131}, {33900, 32768},
	} {
		// Each of the three draws a line of its own; the others draw
		// another, so that no wrong number passes.
		subrs := slices.Repeat([][]byte{cs(9, 9, rlineto, ret)}, tt.count)
		called := []int{0, 1, tt.count - 1}
		for i, n := range called {
			subrs[n] = cs(i+1, i+1, rlineto, ret)
		}
		want := cs(1, 1, rlineto, 2, 2, rlineto, 3, 3, rlineto, endchar)
		var local, global []byte
		for _, n := range called {
			local = append(local, cs(n-tt.bias, callsubr)...)
			global = append(global, cs(n-tt.bias, callgsubr)...)
		}
		for name, s := range map[string]cffSpec{
			"local":  {chars: [][]byte{cs(endchar), append(local, cs(endchar)...)}, local: subrs},
			"global": {chars: [][]byte{cs(endchar), append(global, cs(endchar)...)}, global: subrs},
		} {
			f := mustParse(t, cffFont(s))
			sub, err := f.Subset([]uint16{1})
			if err != nil {
				t.Errorf("%d %s subroutines: %v", tt.count, name, err)
				continue
			}
			if got := parseCFF(sub).chars[1]; !slices.Equal(got, want) {
				t.Errorf("%d %s subroutines: % x, want % x", tt.count, name, got, want)
			}
		}
	}
}

// TestSubsetCFFSize stops at the size a subset's charstrings may have, which
// a small file reaches whose glyphs call a long subroutine.
func TestSubsetCFFSize(t *testing.T) {
	// Each glyph is 57600 bytes flat.
	chars := slices.Repeat([][]byte{cs(slices.Repeat([]any{sub(0), callsubr}, 60)...)}, 600)
	chars[0] = cs(endchar)
	local := [][]byte{cs(slices.Repeat([]any{1, 2, rlineto}, 320)...)}
	data := cffFont(cffSpec{chars: chars, local: local})
	f := mustParse(t, data)
	_, err := f.Subset(allGlyphs(f))
	if err == nil || !strings.HasPrefix(err.Error(), "font: CFF: glyph ") || !strings.Contains(err.Error(), "longer than 32 MB") {
		t.Errorf("a %d byte font, all of it: %v", len(data), err)
	}
	// Under the limit, at some 29 MB, it is made.
	out := subsetCFF(t, f, allGlyphs(f)[:530])
	if len(out) < 29<<20 || len(out) > 32<<20 {
		t.Errorf("530 glyphs: %d bytes", len(out))
	}
}
