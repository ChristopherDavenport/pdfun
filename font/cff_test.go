package font_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	gtcff "github.com/go-text/typesetting/font/cff"
	"golang.org/x/image/font/sfnt"
)

// cffFonts are the test fonts with CFF outlines: one that is not CID-keyed,
// and one that is, with several font DICTs.
func cffFonts() []testFont {
	return []testFont{
		{"HebrewCFF", testfonts.HebrewCFF()},
		{"CJK", testfonts.CJK()},
	}
}

// The test's own reader of CFF: apart from the package's, and for data known
// to be sound, on which alone it does not panic.

// dictOp is an operator of a DICT with its operands.
type dictOp struct {
	op       int   // 1200+b for an escaped operator
	args     []int // reals are 0 here
	nums     []float64
	operands []byte
	entry    []byte // operands and operator
}

func parseDict(b []byte) []dictOp {
	var out []dictOp
	var args []int
	var nums []float64
	start := 0
	for i := 0; i < len(b); {
		switch c := int(b[i]); {
		case c <= 21:
			op, size := c, 1
			if c == 12 {
				op, size = 1200+int(b[i+1]), 2
			}
			out = append(out, dictOp{op, args, nums, b[start:i], b[start : i+size]})
			i += size
			start, args, nums = i, nil, nil
			continue
		case c == 28:
			args, i = append(args, i16(b, i+1)), i+3
		case c == 29:
			args, i = append(args, int(int32(u32(b, i+1)))), i+5
		case c == 30:
			var s string
			for done := false; !done; {
				i++
				for _, n := range []byte{b[i] >> 4, b[i] & 15} {
					if done = done || n == 15; !done {
						s += []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", ".", "E", "E-", "?", "-"}[n]
					}
				}
			}
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				panic(err)
			}
			args, i = append(args, 0), i+1
			nums = append(nums, v)
			continue
		case c <= 246:
			args, i = append(args, c-139), i+1
		case c <= 250:
			args, i = append(args, (c-247)*256+int(b[i+1])+108), i+2
		default:
			args, i = append(args, -(c-251)*256-int(b[i+1])-108), i+2
		}
		nums = append(nums, float64(args[len(args)-1]))
	}
	return out
}

func dictGet(d []dictOp, op int) *dictOp {
	for i := range d {
		if d[i].op == op {
			return &d[i]
		}
	}
	return nil
}

// parseIdx returns the items of the INDEX at, the width of its offsets and
// where it ends.
func parseIdx(b []byte, at int) (items [][]byte, size, end int) {
	n := u16(b, at)
	if n == 0 {
		return nil, 0, at + 2
	}
	size = int(b[at+2])
	offset := func(i int) int {
		v := 0
		for _, c := range b[at+3+i*size:][:size] {
			v = v<<8 | int(c)
		}
		return v
	}
	data := at + 3 + (n+1)*size - 1
	for i := range n {
		items = append(items, b[data+offset(i):data+offset(i+1)])
	}
	return items, size, data + offset(n)
}

type testFD struct {
	dict    []dictOp
	private []byte
	subrs   [][]byte
}

type testCFF struct {
	name     []byte
	top      []dictOp
	strings  [][]byte
	globals  [][]byte
	chars    [][]byte
	fds      []testFD
	fdSelect []int // by glyph
}

func readPrivate(b []byte, dict []dictOp) testFD {
	fd := testFD{dict: dict}
	p := dictGet(dict, 18)
	if p == nil {
		return fd
	}
	size, at := p.args[0], p.args[1]
	fd.private = b[at : at+size]
	if s := dictGet(parseDict(fd.private), 19); s != nil {
		fd.subrs, _, _ = parseIdx(b, at+s.args[0])
	}
	return fd
}

func parseCFF(b []byte) testCFF {
	var c testCFF
	names, _, at := parseIdx(b, int(b[2]))
	c.name = names[0]
	tops, _, at := parseIdx(b, at)
	c.top = parseDict(tops[0])
	c.strings, _, at = parseIdx(b, at)
	c.globals, _, _ = parseIdx(b, at)
	c.chars, _, _ = parseIdx(b, dictGet(c.top, 17).args[0])
	c.fdSelect = make([]int, len(c.chars))
	if dictGet(c.top, 1230) == nil {
		c.fds = []testFD{readPrivate(b, c.top)}
		return c
	}
	dicts, _, _ := parseIdx(b, dictGet(c.top, 1236).args[0])
	for _, d := range dicts {
		c.fds = append(c.fds, readPrivate(b, parseDict(d)))
	}
	at = dictGet(c.top, 1237).args[0]
	switch b[at] {
	case 0:
		for i := range c.fdSelect {
			c.fdSelect[i] = int(b[at+1+i])
		}
	case 3:
		for i := range u16(b, at+1) {
			r := at + 3 + 3*i
			for g := u16(b, r); g < min(u16(b, r+3), len(c.chars)); g++ {
				c.fdSelect[g] = int(b[r+2])
			}
		}
	default:
		panic("FDSelect format")
	}
	return c
}

// privateWithout returns a Private DICT without its Subrs operator.
func privateWithout(p []byte) []byte {
	var out []byte
	for _, e := range parseDict(p) {
		if e.op != 19 {
			out = append(out, e.entry...)
		}
	}
	return out
}

// width returns the width operand of the charstring of glyph gid, and whether
// it has one: the number beyond those the first operator that clears the
// stack takes. It follows subroutines.
func (c testCFF) width(t testing.TB, gid int) (width float64, ok bool) {
	t.Helper()
	var stack []float64
	locals := c.fds[c.fdSelect[gid]].subrs
	var run func(code []byte) bool
	run = func(code []byte) bool {
		for i := 0; i < len(code); {
			b := int(code[i])
			switch {
			case b == 28:
				stack, i = append(stack, float64(i16(code, i+1))), i+3
			case b == 255:
				stack, i = append(stack, float64(int32(u32(code, i+1)))/65536), i+5
			case b >= 251:
				stack, i = append(stack, float64(-(b-251)*256-int(code[i+1])-108)), i+2
			case b >= 247:
				stack, i = append(stack, float64((b-247)*256+int(code[i+1])+108)), i+2
			case b >= 32:
				stack, i = append(stack, float64(b-139)), i+1
			case b == 10 || b == 29:
				subrs := locals
				if b == 29 {
					subrs = c.globals
				}
				bias := 107
				if len(subrs) >= 33900 {
					bias = 32768
				} else if len(subrs) >= 1240 {
					bias = 1131
				}
				n := int(stack[len(stack)-1]) + bias
				stack = stack[:len(stack)-1]
				if run(subrs[n]) {
					return true
				}
				i++
			case b == 11:
				return false
			default:
				extra := false
				switch b {
				case 1, 3, 18, 23, 19, 20:
					extra = len(stack)%2 == 1
				case 21:
					extra = len(stack) > 2
				case 4, 22:
					extra = len(stack) > 1
				case 14:
					extra = len(stack) == 1 || len(stack) == 5
				}
				if extra {
					width, ok = stack[0], true
				}
				return true
			}
		}
		return false
	}
	run(c.chars[gid])
	return width, ok
}

// callsOrReturns reports whether a flattened charstring still calls a
// subroutine or returns from one.
func callsOrReturns(code []byte) bool {
	stems, n := 0, 0
	for i := 0; i < len(code); {
		switch b := code[i]; {
		case b == 28:
			i, n = i+3, n+1
		case b == 255:
			i, n = i+5, n+1
		case b >= 247:
			i, n = i+2, n+1
		case b >= 32:
			i, n = i+1, n+1
		case b == 10 || b == 11 || b == 29:
			return true
		case b == 1 || b == 3 || b == 18 || b == 23:
			stems, n, i = stems+n/2, 0, i+1
		case b == 19 || b == 20:
			stems, n = stems+n/2, 0
			i += 1 + (stems+7)/8
		case b == 12:
			i, n = i+2, 0
		default:
			i, n = i+1, 0
		}
	}
	return false
}

// checkCFFSubset checks a subset of the font file for the glyphs gids, down
// to each byte of its structure, against the font's CFF table. want lists the
// glyphs it must hold, in order.
func checkCFFSubset(t testing.TB, f *font.Font, orig, sub []byte, want []int) testCFF {
	t.Helper()
	src := parseCFF(tablesOf(orig)["CFF "])

	if !bytes.Equal(sub[:4], []byte{1, 0, 4, 4}) {
		t.Fatalf("header % x", sub[:4])
	}
	// index reads the INDEX that must start at at, with offsets no wider
	// than they need be.
	index := func(what string, at int) ([][]byte, int) {
		items, size, end := parseIdx(sub, at)
		total := 1
		for _, item := range items {
			total += len(item)
		}
		if len(items) > 0 && (size > 1 && total < 1<<(8*(size-1)) || size < 4 && total >= 1<<(8*size)) {
			t.Errorf("%s INDEX: offsets of %d bytes for %d bytes", what, size, total)
		}
		return items, end
	}
	names, at := index("Name", 4)
	if len(names) != 1 || string(names[0]) != f.Name() {
		t.Fatalf("Name INDEX %q, want %q", names, f.Name())
	}
	tops, at := index("Top DICT", at)
	if len(tops) != 1 {
		t.Fatalf("%d Top DICTs", len(tops))
	}
	strs, at := index("String", at)
	if len(strs) != 2 || string(strs[0]) != "Adobe" || string(strs[1]) != "Identity" {
		t.Fatalf("String INDEX %q", strs)
	}
	if !bytes.Equal(sub[at:at+2], []byte{0, 0}) {
		t.Fatalf("the Global Subr INDEX is not empty")
	}
	at += 2

	top := parseDict(tops[0])
	ops := []int{1230}
	if src := dictGet(src.top, 5); src != nil {
		ops = append(ops, 5)
		if got := dictGet(top, 5); got == nil || !bytes.Equal(got.operands, src.operands) {
			t.Errorf("FontBBox differs from the font's")
		}
	}
	// A matrix of the font's units per em, which a bare CFF of 1000 needs
	// not say.
	if upem := f.UnitsPerEm(); upem != 1000 {
		ops = append(ops, 1207)
		s := 1 / float64(upem)
		if got := dictGet(top, 1207); got == nil || !slices.Equal(got.nums, []float64{s, 0, 0, s, 0, 0}) {
			t.Errorf("FontMatrix %v, want 1/%d", got, upem)
		}
	}
	ops = append(ops, 1234, 15, 1237, 17, 1236)
	got := make([]int, len(top))
	for i, e := range top {
		got[i] = e.op
	}
	if !slices.Equal(got, ops) {
		t.Fatalf("Top DICT operators %v, want %v", got, ops)
	}
	if ros := dictGet(top, 1230).args; !slices.Equal(ros, []int{391, 392, 0}) {
		t.Errorf("ROS %v", ros)
	}
	if n := dictGet(top, 1234).args[0]; n != want[len(want)-1]+1 {
		t.Errorf("CIDCount %d, the highest CID is %d", n, want[len(want)-1])
	}
	offsetOf := func(op int) int {
		e := dictGet(top, op)
		if len(e.operands) != 5 || e.operands[0] != 29 {
			t.Errorf("operator %d: offset % x, want five bytes", op, e.operands)
		}
		return e.args[0]
	}

	// The charset follows, and gives each glyph its number in the font.
	if off := offsetOf(15); off != at || sub[at] != 2 {
		t.Fatalf("charset at %d in format %d, want %d in format 2", off, sub[off], at)
	}
	at++
	cids := []int{0}
	for len(cids) < len(want) {
		first, left := u16(sub, at), u16(sub, at+2)
		for i := range left + 1 {
			cids = append(cids, first+i)
		}
		if first == cids[len(cids)-left-2]+1 && len(cids) > left+2 {
			t.Errorf("charset: the range from %d continues the one before", first)
		}
		at += 4
	}
	if !slices.Equal(cids, want) {
		t.Fatalf("CIDs %v, want %v", cids, want)
	}

	if off := offsetOf(1237); off != at || sub[at] != 3 {
		t.Fatalf("FDSelect at %d, want %d in format 3", off, at)
	}
	nRanges := u16(sub, at+1)
	fdOf := make([]int, len(want))
	for i := range nRanges {
		r := at + 3 + 3*i
		if first, next := u16(sub, r), u16(sub, r+3); first >= next || i == 0 && first != 0 || next > len(want) {
			t.Fatalf("FDSelect range %d: %d to %d", i, first, next)
		}
		if i > 0 && sub[r+2] == sub[r-1] {
			t.Errorf("FDSelect range %d continues the one before", i)
		}
		for g := u16(sub, r); g < u16(sub, r+3); g++ {
			fdOf[g] = int(sub[r+2])
		}
	}
	at += 3 + 3*nRanges + 2
	if sentinel := u16(sub, at-2); sentinel != len(want) {
		t.Errorf("FDSelect sentinel %d, want %d", sentinel, len(want))
	}

	if off := offsetOf(17); off != at {
		t.Fatalf("CharStrings at %d, want %d", off, at)
	}
	chars, at := index("CharStrings", at)
	if len(chars) != len(want) {
		t.Fatalf("%d charstrings, want %d", len(chars), len(want))
	}
	for i, c := range chars {
		if len(c) == 0 || c[len(c)-1] != 14 || callsOrReturns(c) {
			t.Fatalf("charstring %d is not flat or does not end in endchar: % x", i, c)
		}
	}

	if off := offsetOf(1236); off != at {
		t.Fatalf("FDArray at %d, want %d", off, at)
	}
	dicts, at := index("FDArray", at)
	var used []int // the font's DICTs that glyphs have
	for _, gid := range want {
		if !slices.Contains(used, src.fdSelect[gid]) {
			used = append(used, src.fdSelect[gid])
		}
	}
	slices.Sort(used)
	if len(dicts) != len(used) {
		t.Fatalf("%d font DICTs, the glyphs have %v", len(dicts), used)
	}
	for i, gid := range want {
		if n := slices.Index(used, src.fdSelect[gid]); fdOf[i] != n {
			t.Errorf("glyph %d has font DICT %d, want %d", gid, fdOf[i], n)
		}
	}
	for i, d := range dicts {
		fd, from := parseDict(d), src.fds[used[i]]
		wantOps := []int{18}
		gotOps := make([]int, len(fd))
		for j, e := range fd {
			gotOps[j] = e.op
		}
		if !slices.Equal(gotOps, wantOps) {
			t.Fatalf("font DICT %d: operators %v, want %v", i, gotOps, wantOps)
		}
		size, off := dictGet(fd, 18).args[0], dictGet(fd, 18).args[1]
		if off != at {
			t.Fatalf("Private DICT %d at %d, want %d", i, off, at)
		}
		if p := sub[off : off+size]; !bytes.Equal(p, privateWithout(from.private)) {
			t.Errorf("Private DICT %d: % x, want % x", i, p, privateWithout(from.private))
		}
		at += size
	}
	if at != len(sub) {
		t.Fatalf("%d bytes of %d are accounted for", at, len(sub))
	}
	return parseCFF(sub)
}

// wrapCFF returns an OpenType file of the subset for x/image's sfnt to load,
// which reads no bare CFF: the subset's glyphs numbered from 0, with the
// metrics of the font's glyphs cids.
func wrapCFF(orig, sub []byte, cids []int) []byte {
	ot := tablesOf(orig)
	n := len(cids)
	hmtx := make([]byte, 4*n)
	for i, gid := range cids {
		w16(hmtx, 4*i, advanceOf(ot, gid))
	}
	w16(ot["maxp"], 4, n)
	w16(ot["hhea"], 34, n)
	ot["hmtx"], ot["CFF "] = hmtx, sub
	for _, tag := range []string{"GSUB", "GPOS", "GDEF", "kern"} {
		delete(ot, tag)
	}
	out := buildSFNT(ot)
	copy(out, "OTTO")
	return out
}

// cffOracle holds the two independent readers of a font's outlines.
type cffOracle struct {
	gt   *gtcff.CFF
	sfnt *oracle
}

// checkCFFOutlines has go-text's cff and x/image's sfnt load each glyph of the
// subset and of the font, and compares what they draw and the widths the
// charstrings give.
func checkCFFOutlines(t testing.TB, f *font.Font, orig, sub []byte, cids []int, src cffOracle) {
	t.Helper()
	gt, err := gtcff.Parse(sub)
	if err != nil {
		t.Fatalf("go-text does not read the subset: %v", err)
	}
	wrapped := newOracle(t, wrapCFF(orig, sub, cids))
	in, out := parseCFF(tablesOf(orig)["CFF "]), parseCFF(sub)
	for i, gid := range cids {
		want, _, err := src.gt.LoadGlyph(uint16(gid))
		if err != nil {
			t.Fatalf("go-text: glyph %d of the font: %v", gid, err)
		}
		got, _, err := gt.LoadGlyph(uint16(i))
		if err != nil {
			t.Fatalf("go-text: glyph %d of the subset: %v", gid, err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("glyph %d: go-text draws the subset's unlike the font's", gid)
		}
		wantSegs, err := src.sfnt.f.LoadGlyph(&src.sfnt.buf, sfnt.GlyphIndex(gid), src.sfnt.ppem, nil)
		if err != nil {
			t.Fatalf("sfnt: glyph %d of the font: %v", gid, err)
		}
		wantSegs = slices.Clone(wantSegs)
		gotSegs, err := wrapped.f.LoadGlyph(&wrapped.buf, sfnt.GlyphIndex(i), wrapped.ppem, nil)
		if err != nil {
			t.Fatalf("sfnt: glyph %d of the subset: %v", gid, err)
		}
		if !slices.Equal(gotSegs, wantSegs) {
			t.Fatalf("glyph %d: sfnt draws the subset's unlike the font's", gid)
		}
		w, ok := in.width(t, gid)
		if w2, ok2 := out.width(t, i); w2 != w || ok2 != ok {
			t.Errorf("glyph %d: width %v, %v in the subset, %v, %v in the font", gid, w2, ok2, w, ok)
		}
		// Widths are nominalWidthX and defaultWidthX with these operands,
		// and the Private DICTs that hold those are checked apart.
		private := parseDict(in.fds[in.fdSelect[gid]].private)
		cffWidth := 0.0
		if ok {
			if e := dictGet(private, 21); e != nil {
				cffWidth = float64(e.args[0])
			}
			cffWidth += w
		} else if e := dictGet(private, 20); e != nil {
			cffWidth = float64(e.args[0])
		}
		if int(cffWidth) != f.Advance(uint16(gid)) {
			t.Errorf("glyph %d: the charstring's width is %v, its advance %d", gid, cffWidth, f.Advance(uint16(gid)))
		}
	}
}

func oracleOf(t testing.TB, data []byte) cffOracle {
	t.Helper()
	gt, err := gtcff.Parse(tablesOf(data)["CFF "])
	if err != nil {
		t.Fatal(err)
	}
	return cffOracle{gt, newOracle(t, data)}
}

// glyphSet returns the glyphs a subset for gids holds, in order.
func glyphSet(f *font.Font, gids []uint16) []int {
	set := []int{0}
	for _, g := range gids {
		if int(g) < f.NumGlyphs() {
			set = append(set, int(g))
		}
	}
	slices.Sort(set)
	return slices.Compact(set)
}

func subsetCFF(t testing.TB, f *font.Font, gids []uint16) []byte {
	t.Helper()
	sub, err := f.Subset(gids)
	if err != nil {
		t.Fatalf("Subset: %v", err)
	}
	return sub
}

func allGlyphs(f *font.Font) []uint16 {
	all := make([]uint16, f.NumGlyphs())
	for i := range all {
		all[i] = uint16(i)
	}
	return all
}

// TestSubsetCFF subsets the CFF fonts in several ways, and checks every byte
// of the structure and every glyph's outline and width.
func TestSubsetCFF(t *testing.T) {
	for _, tf := range cffFonts() {
		t.Run(tf.name, func(t *testing.T) {
			f := mustParse(t, tf.data)
			if !f.CFF() {
				t.Fatal("CFF() is false")
			}
			src := oracleOf(t, tf.data)
			last := uint16(f.NumGlyphs() - 1)
			groups := map[string][]uint16{
				"none": nil, "one": {1}, "last": {last}, "outside": {last + 1, 0xFFFF},
				"sample": gidsOf(f, "Ab1 שלום中村山田太郎王小明李김이박민수。、！"),
				"all":    allGlyphs(f),
			}
			rng := rand.New(rand.NewPCG(5, 6))
			for _, name := range []string{"random 1", "random 2", "random 3", "random 4"} {
				var gids []uint16
				for range 1 + rng.IntN(60) {
					gids = append(gids, uint16(rng.IntN(f.NumGlyphs())))
				}
				groups[name] = gids
			}
			for name, gids := range groups {
				sub := subsetCFF(t, f, gids)
				want := glyphSet(f, gids)
				checkCFFSubset(t, f, tf.data, sub, want)
				checkCFFOutlines(t, f, tf.data, sub, want, src)

				again := append(slices.Clone(gids), gids...)
				again = append(again, 0, 0xFFFF)
				slices.Reverse(again)
				if !bytes.Equal(sub, subsetCFF(t, f, again)) {
					t.Errorf("%s: the subset differs when the glyphs are listed in another order, twice", name)
				}
				if name == "all" || name == "one" {
					t.Logf("%s: %d glyphs, %d bytes; the font %d", name, len(want), len(sub), len(tf.data))
				}
			}
		})
	}
}

// TestSubsetCFFNoSubsetting gives a font whose licence forbids subsetting
// every glyph, however few are asked for.
func TestSubsetCFFNoSubsetting(t *testing.T) {
	for _, tf := range cffFonts() {
		data := bytes.Clone(tf.data)
		w16(data, tableAt(t, data, "OS/2")+8, 0x0100)
		f := mustParse(t, data)
		sub := subsetCFF(t, f, []uint16{1})
		checkCFFSubset(t, f, data, sub, glyphSet(f, allGlyphs(f)))
		if !bytes.Equal(sub, subsetCFF(t, mustParse(t, tf.data), allGlyphs(f))) {
			t.Errorf("%s: differs from a subset of all glyphs", tf.name)
		}
	}
}

// TestCFFMeasures checks what a CFF font says of itself against x/image.
func TestCFFMeasures(t *testing.T) {
	for _, tf := range cffFonts() {
		f := mustParse(t, tf.data)
		o := newOracle(t, tf.data)
		if f.NumGlyphs() != o.f.NumGlyphs() || f.UnitsPerEm() != int(o.f.UnitsPerEm()) {
			t.Errorf("%s: %d glyphs, %d units per em", tf.name, f.NumGlyphs(), f.UnitsPerEm())
		}
		for gid := range f.NumGlyphs() {
			if got, want := f.Advance(uint16(gid)), o.advance(gid); got != want {
				t.Fatalf("%s: glyph %d: advance %d, sfnt has %d", tf.name, gid, got, want)
			}
		}
		if f.Ascent() <= 0 || f.Descent() >= 0 || f.CapHeight() <= 0 || f.Measure("a") <= 0 {
			t.Errorf("%s: ascent %d, descent %d, cap height %d, width of a %d", tf.name, f.Ascent(), f.Descent(), f.CapHeight(), f.Measure("a"))
		}
	}
	cjk := mustParse(t, testfonts.CJK())
	if got := cjk.Measure("中村 김"); got <= 2000 || cjk.Name() != "NotoSansCJKjp-Regular" {
		t.Errorf("width %d, name %q", got, cjk.Name())
	}
	for _, r := range "中村山田太郎王小明李김이박민수あア。！Ａ" {
		if _, ok := cjk.Glyph(r); !ok {
			t.Errorf("the CJK font has no %q", r)
		}
	}
}

// putIndex builds an INDEX with offsets of two bytes, or of four when the
// items are too long for those.
func putIndex(items ...[]byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(items)))
	if len(items) == 0 {
		return b
	}
	data := bytes.Join(items, nil)
	size := 2
	if len(data) >= 0xFFFF {
		size = 4
	}
	b = append(b, byte(size))
	offset := func(v int) {
		if size == 4 {
			b = binary.BigEndian.AppendUint32(b, uint32(v))
		} else {
			b = binary.BigEndian.AppendUint16(b, uint16(v))
		}
	}
	at := 1
	for _, item := range items {
		offset(at)
		at += len(item)
	}
	offset(at)
	return append(b, data...)
}

// TestSubsetCFFSeac refuses the old way of building an accented character, in
// the one glyph that is built so and in no subset without it.
func TestSubsetCFFSeac(t *testing.T) {
	for _, chars := range [][]byte{
		{139, 139, 139, 139, 14},      // adx ady bchar achar endchar
		{139, 139, 139, 139, 139, 14}, // with a width
		{139, 139, 139, 139},          // and without endchar
	} {
		f := mustParse(t, cffFont(cffSpec{chars: [][]byte{{14}, chars, {14}}}))
		_, err := f.Subset([]uint16{1})
		if !errors.Is(err, font.ErrUnsupported) || !bytes.Contains([]byte(err.Error()), []byte("glyph 1:")) {
			t.Errorf("% x: error %v", chars, err)
		}
		subsetCFF(t, f, []uint16{2})
	}
}
