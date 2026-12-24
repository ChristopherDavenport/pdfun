package font_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/font"
	"golang.org/x/image/font/gofont/goregular"
)

// cffSpec is a CFF table to build. Without fds it is not CID-keyed, and has
// one Private DICT with the local subroutines.
type cffSpec struct {
	chars, local, global [][]byte
	private              []byte // operators of the Private DICT, but Subrs
	top                  []byte // operators added to the Top DICT
	// after and fdAfter are added at the end of the Top DICT and of each font
	// DICT, where they take the place of what came before.
	after   []byte
	fdAfter [][]byte // by font DICT; those beyond it have nothing added
	names   [][]byte // of the Name INDEX, one by default
	// fds makes a CID-keyed font of these local subroutines a font DICT, and
	// fdSelect is its FDSelect structure.
	fds      [][][]byte
	fdSelect []byte
}

// off is a DICT offset of five bytes.
func off(v int) []byte { return binary.BigEndian.AppendUint32([]byte{29}, uint32(v)) }

// table builds the CFF table.
func (s cffSpec) table() []byte {
	head := []byte{1, 0, 4, 4}
	names := s.names
	if names == nil {
		names = [][]byte{[]byte("Hand")}
	}
	head = append(head, putIndex(names...)...)
	cid := s.fds != nil
	locals := s.fds
	if !cid {
		locals = [][][]byte{s.local}
	}
	global := putIndex(s.global...)
	chars := putIndex(s.chars...)

	// The Top DICT's length does not depend on the offsets in it.
	top := func(charsAt, fdArrayAt, fdSelectAt, privateAt, privateLen int) []byte {
		var d []byte
		if cid {
			d = append(d, 139, 139, 139, 12, 30) // 0 0 0 ROS
		}
		d = append(d, s.top...)
		d = append(append(d, off(charsAt)...), 17)
		if cid {
			d = append(append(d, off(fdArrayAt)...), 12, 36)
			d = append(append(d, off(fdSelectAt)...), 12, 37)
		} else {
			d = append(append(append(d, off(privateLen)...), off(privateAt)...), 18)
		}
		return putIndex(append(d, s.after...))
	}
	charsAt := len(head) + len(top(0, 0, 0, 0, 0)) + 2 + len(global)
	fdSelectAt := charsAt + len(chars)
	fdArrayAt := fdSelectAt + len(s.fdSelect)
	fdAfter := make([][]byte, len(locals))
	copy(fdAfter, s.fdAfter)
	privateAt := fdArrayAt
	if cid {
		sizes := make([][]byte, len(locals))
		for i := range sizes {
			sizes[i] = make([]byte, 11+len(fdAfter[i])) // a font DICT
		}
		privateAt += len(putIndex(sizes...))
	}

	// Each Private DICT is followed by its local subroutines.
	var privates []byte
	var dicts [][]byte
	firstLen := 0
	for i, subrs := range locals {
		p := bytes.Clone(s.private)
		if len(subrs) > 0 {
			p = append(append(p, off(len(s.private)+6)...), 19)
		}
		if i == 0 {
			firstLen = len(p)
		}
		dict := append(append(off(len(p)), off(privateAt+len(privates))...), 18)
		dicts = append(dicts, append(dict, fdAfter[i]...))
		privates = append(privates, p...)
		if len(subrs) > 0 {
			privates = append(privates, putIndex(subrs...)...)
		}
	}

	out := head
	out = append(out, top(charsAt, fdArrayAt, fdSelectAt, privateAt, firstLen)...)
	out = append(out, 0, 0) // String INDEX
	out = append(out, global...)
	out = append(out, chars...)
	out = append(out, s.fdSelect...)
	if cid {
		out = append(out, putIndex(dicts...)...)
	}
	return append(out, privates...)
}

// otfFile returns an OpenType file of the CFF table with n glyphs and the
// other tables of Go Regular. Glyph i has the advance 100+i.
func otfFile(n int, table []byte) []byte {
	out := rebuild(goregular.TTF, func(tables map[string][]byte) {
		hmtx := make([]byte, 4*n)
		for i := range n {
			w16(hmtx, 4*i, 100+i)
		}
		delete(tables, "glyf")
		delete(tables, "loca")
		tables["CFF "], tables["hmtx"] = table, hmtx
		w16(tables["maxp"], 4, n)
		w16(tables["hhea"], 34, n)
	})
	copy(out, "OTTO")
	return out
}

func cffFont(s cffSpec) []byte { return otfFile(len(s.chars), s.table()) }

// op is a charstring operator; cs builds a charstring of numbers, operators
// and bytes as they are.
type op int

const (
	hstem      op = 1
	rlineto    op = 5
	callsubr   op = 10
	ret        op = 11
	endchar    op = 14
	hstemhm    op = 18
	hintmask   op = 19
	cntrmask   op = 20
	rmoveto    op = 21
	vstemhm    op = 23
	callgsubr  op = 29
	dotsection op = 1200
	abs        op = 1209
	add        op = 1210
	drop       op = 1218
	put        op = 1220
	get        op = 1221
	ifelse     op = 1222
	random     op = 1223
	dup        op = 1227
	exch       op = 1228
	index      op = 1229
	roll       op = 1230
	hflex      op = 1234
	flex       op = 1235
)

func cs(items ...any) []byte {
	var b []byte
	for _, item := range items {
		switch v := item.(type) {
		case int:
			switch {
			case v >= -107 && v <= 107:
				b = append(b, byte(v+139))
			case v >= 108 && v <= 1131:
				b = append(b, byte(247+(v-108)>>8), byte(v-108))
			case v >= -1131 && v <= -108:
				b = append(b, byte(251+(-v-108)>>8), byte(-v-108))
			default:
				b = append(b, 28, byte(v>>8), byte(v))
			}
		case op:
			if v >= 1200 {
				b = append(b, 12, byte(v-1200))
			} else {
				b = append(b, byte(v))
			}
		case []byte:
			b = append(b, v...)
		}
	}
	return b
}

// numbers returns the numbers 1 to n.
func numbers(n int) []byte {
	var b []byte
	for i := 1; i <= n; i++ {
		b = append(b, cs(i)...)
	}
	return b
}

// sub is the number that calls subroutine i of fewer than 1240.
func sub(i int) int { return i - 107 }

// flattenOne returns what a subset makes of the charstring code.
func flattenOne(t *testing.T, code []byte, local, global [][]byte) ([]byte, error) {
	t.Helper()
	data := cffFont(cffSpec{chars: [][]byte{cs(endchar), code}, local: local, global: global})
	f := mustParse(t, data)
	out, err := f.Subset([]uint16{1})
	if err != nil {
		return nil, err
	}
	return parseCFF(out).chars[1], nil
}

func TestFlatten(t *testing.T) {
	// nine declares eight horizontal stems and leaves a vertical one to the
	// mask, which makes two bytes of mask.
	nine := cs(numbers(16), hstemhm, 1, 2)
	mask := []byte{byte(callsubr), byte(ret)} // that must be copied as they are
	tests := []struct {
		name          string
		code          []byte
		local, global [][]byte
		want          []byte
	}{
		{"no subroutines", cs(500, 1, 2, rmoveto, endchar), nil, nil, cs(500, 1, 2, rmoveto, endchar)},
		{"a subroutine", cs(sub(0), callsubr, endchar), [][]byte{cs(1, 2, rmoveto, ret)}, nil, cs(1, 2, rmoveto, endchar)},
		{
			"nested, local and global", cs(sub(0), callsubr, endchar),
			[][]byte{cs(1, 2, rmoveto, sub(0), callgsubr, ret), cs(5, 6, rlineto, ret)},
			[][]byte{cs(3, 4, rlineto, sub(1), callsubr, ret)},
			cs(1, 2, rmoveto, 3, 4, rlineto, 5, 6, rlineto, endchar),
		},
		{
			"a number from one subroutine for a call in another", cs(sub(0), callsubr, callgsubr, endchar),
			[][]byte{cs(1, 2, rmoveto, sub(0), ret)},
			[][]byte{cs(3, 4, rlineto, ret)},
			cs(1, 2, rmoveto, 3, 4, rlineto, endchar),
		},
		{
			"a number from the caller", cs(sub(0), sub(1), callsubr, endchar),
			[][]byte{cs(3, 4, rlineto, ret), cs(callsubr, ret)}, nil,
			cs(3, 4, rlineto, endchar),
		},
		{
			"a number of two bytes", cs(sub(0), callsubr, 1000, -1000, rmoveto, endchar),
			[][]byte{cs(ret)}, nil, cs(1000, -1000, rmoveto, endchar),
		},
		{
			"endchar in a subroutine", cs(sub(0), callsubr, 9, 9, rlineto, endchar),
			[][]byte{cs(1, 2, rmoveto, endchar, 9, 9)}, nil, cs(1, 2, rmoveto, endchar),
		},
		{
			"hint masks with implied vstems", cs(nine, hintmask, mask, cntrmask, mask, 1, 2, rmoveto, endchar), nil, nil,
			cs(nine, hintmask, mask, cntrmask, mask, 1, 2, rmoveto, endchar),
		},
		{
			"a hint mask with a width", cs(300, 1, 2, hstemhm, 3, 4, vstemhm, hintmask, []byte{0x0A}, endchar), nil, nil,
			cs(300, 1, 2, hstemhm, 3, 4, vstemhm, hintmask, []byte{0x0A}, endchar),
		},
		{
			"a width before the first mask", cs(300, hintmask, endchar), nil, nil, cs(300, hintmask, endchar),
		},
		{
			"stems of a subroutine size the mask of the caller", cs(sub(0), callsubr, hintmask, mask, endchar),
			[][]byte{cs(nine, ret)}, nil, cs(nine, hintmask, mask, endchar),
		},
		{
			"flex", cs(numbers(13), flex, numbers(7), hflex, endchar), nil, nil,
			cs(numbers(13), flex, numbers(7), hflex, endchar),
		},
		{
			"arithmetic",
			cs(1, 2, add, abs, dup, exch, 0, index, 2, 1, roll, drop, drop, 5, 0, put, 0, get, 1, 2, 3, ifelse, random, drop, rmoveto, sub(0), callsubr, endchar),
			[][]byte{cs(ret)}, nil,
			cs(1, 2, add, abs, dup, exch, 0, index, 2, 1, roll, drop, drop, 5, 0, put, 0, get, 1, 2, 3, ifelse, random, drop, rmoveto, endchar),
		},
		{"no endchar", cs(1, 2, rmoveto), nil, nil, cs(1, 2, rmoveto, endchar)},
		{"nothing at all", nil, nil, nil, cs(endchar)},
		{
			"subroutines without return", cs(sub(0), callsubr, 5, 6, rlineto, endchar),
			[][]byte{cs(1, 2, rmoveto, sub(0), callgsubr)}, [][]byte{cs(3, 4, rlineto)},
			cs(1, 2, rmoveto, 3, 4, rlineto, 5, 6, rlineto, endchar),
		},
		{
			"a number left by a subroutine without return", cs(sub(1), callsubr, callsubr, endchar),
			[][]byte{cs(1, 2, rmoveto, ret), cs(sub(0))}, nil, cs(1, 2, rmoveto, endchar),
		},
		{"dotsection", cs(dotsection, 1, 2, rmoveto, dotsection, 3, 4, rlineto, dotsection, endchar), nil, nil, cs(1, 2, rmoveto, 3, 4, rlineto, endchar)},
		{
			"dotsection leaves the stack", cs(sub(0), dotsection, callsubr, endchar), [][]byte{cs(1, 2, rmoveto, ret)}, nil,
			cs(1, 2, rmoveto, endchar),
		},
		{"ten deep", cs(sub(0), callsubr, endchar), calls(10), nil, cs(1, 2, rmoveto, endchar)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := flattenOne(t, tt.code, tt.local, tt.global)
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Errorf("flattened % x, error %v\nwant      % x", got, err, tt.want)
			}
		})
	}
}

// calls returns n local subroutines, each calling the next, the last drawing.
func calls(n int) [][]byte {
	subrs := make([][]byte, n)
	for i := range n - 1 {
		subrs[i] = cs(sub(i+1), callsubr, ret)
	}
	subrs[n-1] = cs(1, 2, rmoveto, ret)
	return subrs
}

// bomb returns ten subroutines, each calling the next times times; the last
// holds body.
func bomb(times int, body []byte) [][]byte {
	subrs := make([][]byte, 10)
	for i := range 9 {
		subrs[i] = cs(bytes.Repeat(cs(sub(i+1), callsubr), times), ret)
	}
	subrs[9] = cs(body, ret)
	return subrs
}

func TestFlattenErrors(t *testing.T) {
	one := [][]byte{cs(ret)}
	call := cs(sub(0), callsubr, endchar)
	tests := []struct {
		name  string
		code  []byte
		local [][]byte
		want  string
	}{
		{"calls itself", call, [][]byte{cs(sub(0), callsubr, ret)}, "nested deeper"},
		{"eleven deep", call, calls(11), "nested deeper"},
		{"doubles at each level", call, bomb(2, bytes.Repeat(cs(1, 2, rlineto), 100)), "longer than"},
		{"calls without output", call, bomb(1000, nil), "take too long"},
		{"calls that make a long charstring", cs(bytes.Repeat(cs(sub(0), callsubr), 70), endchar), [][]byte{cs(bytes.Repeat(cs(1, 2, rlineto), 320), ret)}, "longer than"},
		{"too many operands", cs(numbers(100), numbers(100), numbers(100), numbers(100), numbers(100), numbers(14), endchar), nil, "operands"},
		{"dup without end", cs(1, bytes.Repeat(cs(dup), 600), endchar), nil, "operands"},
		{"unknown operator", cs([]byte{2}, endchar), nil, "unknown operator 2"},
		{"the CFF2 operator blend", cs([]byte{16}, endchar), nil, "unknown operator 16"},
		{"unknown escaped operator", cs([]byte{12, 1}, endchar), nil, "unknown operator 12 1"},
		{"escape at the end", cs([]byte{12}), nil, "cut short"},
		{"too few operands to add", cs(1, add, endchar), nil, "too few operands"},
		{"nothing to drop", cs(drop, endchar), nil, "too few operands"},
		{"call without a number", cs(callsubr, endchar), one, "without a number"},
		{"global call without a number", cs(callgsubr, endchar), one, "without a number"},
		{"no such subroutine", cs(sub(1), callsubr, endchar), one, "subroutine 1 of 1"},
		{"subroutine before the first", cs(sub(-1), callsubr, endchar), one, "subroutine -1 of 1"},
		{"no subroutines at all", call, nil, "of 0"},
		{"no global subroutines", cs(sub(0), callgsubr, endchar), one, "of 0"},
		{"computed number", cs(sub(0), 0, add, callsubr, endchar), one, "computed"},
		{"copied number", cs(sub(0), dup, callsubr, endchar), one, "computed"},
		{"number that may have moved", cs(sub(0), 1, 0, roll, callsubr, endchar), one, "computed"},
		{"number that is not the last thing written", cs(sub(0), 5, drop, callsubr, endchar), one, "not the last"},
		{"fraction", cs([]byte{255, 0, 0, 0x80, 0}, callsubr, endchar), one, "computed"},
		{"short integer cut", cs([]byte{28, 0}), nil, "cut short"},
		{"two byte number cut", cs([]byte{247}), nil, "cut short"},
		{"fixed number cut", cs([]byte{255, 0, 0, 0}), nil, "cut short"},
		{"hint mask cut", cs(numbers(18), hstemhm, hintmask, []byte{0}), nil, "hint mask"},
		{"hint mask that would run into the caller", cs(sub(0), callsubr, []byte{0}, endchar), [][]byte{cs(1, 2, hstem, hintmask)}, "hint mask"},
		{"return at the top", cs(ret), nil, "return outside"},
		{"seac", cs(1, 2, 3, 4, endchar), nil, "seac"},
		{"seac with a width", cs(1, 2, 3, 4, 5, endchar), nil, "seac"},
		{"seac in a subroutine", cs(1, 2, 3, sub(0), callsubr), [][]byte{cs(4, endchar)}, "seac"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now()
			got, err := flattenOne(t, tt.code, tt.local, nil)
			if err == nil {
				t.Fatalf("flattened to %d bytes", len(got))
			}
			if !strings.HasPrefix(err.Error(), "font: CFF: glyph 1: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want one of glyph 1 that says %q", err, tt.want)
			}
			if seac := tt.want == "seac"; errors.Is(err, font.ErrUnsupported) != seac {
				t.Errorf("error %q: is ErrUnsupported = %v", err, !seac)
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

// TestSubsetCFFTooLarge stops at the total a subset may walk, with glyphs
// that are each within their own limit.
func TestSubsetCFFTooLarge(t *testing.T) {
	// 2000 glyphs, each of which walks some 200 KB of calls.
	chars := slices.Repeat([][]byte{cs(sub(0), callsubr, endchar)}, 2000)
	chars[0] = cs(endchar)
	local := [][]byte{
		cs(bytes.Repeat(cs(sub(1), callsubr), 250), ret),
		cs(bytes.Repeat(cs(sub(2), callsubr), 250), ret),
		cs(ret),
	}
	f := mustParse(t, cffFont(cffSpec{chars: chars, local: local}))
	start := time.Now()
	if _, err := f.Subset(allGlyphs(f)); err == nil || !strings.Contains(err.Error(), "of the subset take too long") {
		t.Errorf("error %v", err)
	}
	t.Logf("refused after %v", time.Since(start))
}
