package font

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
)

// This file writes the subset of a font with CFF outlines: a CID-keyed CFF of
// the glyphs asked for, their charstrings (Adobe's Technical Note 5177, The
// Type 2 Charstring Format) with every subroutine call replaced by what the
// subroutine holds.

// Operators of a charstring; an escaped one has 12 in its high byte.
const (
	csHstem      = 1
	csVstem      = 3
	csVmoveto    = 4
	csRlineto    = 5
	csHlineto    = 6
	csVlineto    = 7
	csRrcurveto  = 8
	csCallsubr   = 10
	csReturn     = 11
	csEndchar    = 14
	csHstemhm    = 18
	csHintmask   = 19
	csCntrmask   = 20
	csRmoveto    = 21
	csHmoveto    = 22
	csVstemhm    = 23
	csRcurveline = 24
	csRlinecurve = 25
	csVvcurveto  = 26
	csHhcurveto  = 27
	csCallgsubr  = 29
	csVhcurveto  = 30
	csHvcurveto  = 31
)

// arithmetic gives, for the second byte of each escaped operator that
// computes or stores, how many operands it takes and how many it leaves.
var arithmetic = map[byte][2]int{
	3: {2, 1}, 4: {2, 1}, 5: {1, 1}, // and, or, not
	9: {1, 1}, 10: {2, 1}, 11: {2, 1}, 12: {2, 1}, 14: {1, 1}, 15: {2, 1}, // abs, add, sub, div, neg, eq
	18: {1, 0}, 20: {2, 0}, 21: {1, 1}, 22: {4, 1}, 23: {0, 1}, // drop, put, get, ifelse, random
	24: {2, 1}, 26: {1, 1}, 27: {1, 2}, 28: {2, 2}, // mul, sqrt, dup, exch
	29: {1, 1}, 30: {2, 0}, // index, roll
}

// Limits of flattening.
const (
	maxSubrDepth  = 10  // the nesting Type 2 allows
	maxCharStack  = 513 // Type 2 says 48; CFF2 allows as many as this
	maxCharString = 1<<16 - 1
	maxGlyphRead  = 1 << 18 // bytes walked for one glyph, calls and returns included
	maxSubsetRead = 1 << 27 // and for all the glyphs of a subset
	// maxSubsetSize is the most the charstrings of a subset may take, flat.
	// Those of every glyph of Noto Sans CJK take 17 MB; without a limit a
	// small file whose glyphs call long subroutines makes a huge one.
	maxSubsetSize = 32 << 20
)

// firstSID is the number of the first string of the String INDEX; those below
// it are predefined.
const firstSID = 391

// operand is a number on a charstring's stack.
type operand struct {
	at, end int // where its bytes are in the output
	value   int
	known   bool // an integer written as such, not computed
}

// flattener copies charstrings, putting each subroutine in the place of its
// call.
type flattener struct {
	globals, locals cffIndex
	out             []byte // the flattened charstrings, one after another
	start           int    // where the glyph's starts
	stack           []operand
	stems           int // stem hints declared, which size a hint mask
	read            int // bytes walked for the glyph
	total           int // bytes walked for all glyphs
}

// glyph appends the flattened form of the charstring code to f.out.
func (f *flattener) glyph(code []byte) error {
	f.start, f.stack, f.stems, f.read = len(f.out), f.stack[:0], 0, 0
	ended, err := f.run(code, 0)
	if err != nil || ended {
		return err
	}
	// Readers take a charstring that just ends to end there.
	return f.endchar()
}

// endchar writes the operator that ends a charstring.
func (f *flattener) endchar() error {
	if n := len(f.stack); n == 4 || n == 5 {
		return fmt.Errorf("accented character by endchar (seac): %w", ErrUnsupported)
	}
	return f.write(csEndchar)
}

// write appends bytes to the glyph's charstring.
func (f *flattener) write(b ...byte) error {
	f.out = append(f.out, b...)
	if len(f.out)-f.start > maxCharString {
		return fmt.Errorf("charstring longer than %d bytes without its subroutines", maxCharString)
	}
	if len(f.out) > maxSubsetSize {
		return fmt.Errorf("the charstrings of the subset are longer than %d MB", maxSubsetSize>>20)
	}
	return nil
}

// walked counts bytes read of a charstring or subroutine.
func (f *flattener) walked(n int) error {
	f.read += n
	f.total += n
	if f.read > maxGlyphRead {
		return errors.New("charstring whose subroutines take too long")
	}
	if f.total > maxSubsetRead {
		return errors.New("the charstrings of the subset take too long")
	}
	return nil
}

// push puts an operand on the stack.
func (f *flattener) push(o operand) error {
	if len(f.stack) == maxCharStack {
		return fmt.Errorf("more than %d operands", maxCharStack)
	}
	f.stack = append(f.stack, o)
	return nil
}

// run copies code, which is a charstring at depth 0 and a subroutine beyond.
// ended reports that it came to endchar.
func (f *flattener) run(code []byte, depth int) (ended bool, err error) {
	for i := 0; i < len(code); {
		b := code[i]
		size := 1
		switch {
		case b == 28:
			size = 3
		case b >= 247 && b <= 254:
			size = 2
		case b == 255:
			size = 5
		case b == 12:
			size = 2
		}
		if size > len(code)-i {
			return false, errors.New("charstring cut short")
		}
		token := code[i : i+size]
		i += size
		if err := f.walked(size); err != nil {
			return false, err
		}

		if b == 28 || b >= 32 {
			if err := f.number(token); err != nil {
				return false, err
			}
			continue
		}
		switch b {
		case csCallsubr, csCallgsubr:
			subrs := f.locals
			if b == csCallgsubr {
				subrs = f.globals
			}
			sub, err := f.call(subrs, depth)
			if err != nil {
				return false, err
			}
			if ended, err := f.run(sub, depth+1); err != nil || ended {
				return ended, err
			}
			continue
		case csReturn:
			if depth == 0 {
				return false, errors.New("return outside a subroutine")
			}
			return false, nil
		case csEndchar:
			return true, f.endchar()
		case csHstem, csVstem, csHstemhm, csVstemhm:
			f.stems += len(f.stack) / 2
		case csHintmask, csCntrmask:
			// Operands left here are vertical stems.
			f.stems += len(f.stack) / 2
			n := (f.stems + 7) / 8
			if n > len(code)-i {
				return false, errors.New("hint mask cut short")
			}
			if err := f.walked(n); err != nil {
				return false, err
			}
			token = code[i-1 : i+n]
			i += n
		case csRmoveto, csHmoveto, csVmoveto, csRlineto, csHlineto, csVlineto, csRrcurveto,
			csRcurveline, csRlinecurve, csVvcurveto, csHhcurveto, csVhcurveto, csHvcurveto:
		case 12:
			if token[1] == 0 {
				continue // dotsection, of Type 1 fonts, which does nothing
			}
			if token[1] >= 34 && token[1] <= 37 { // the flex operators
				break
			}
			if err := f.compute(token); err != nil {
				return false, err
			}
			continue
		default:
			return false, fmt.Errorf("charstring with the unknown operator %d", b)
		}
		// Hints and paths clear the stack.
		f.stack = f.stack[:0]
		if err := f.write(token...); err != nil {
			return false, err
		}
	}
	// A subroutine that just ends returns there, as FreeType has it.
	return false, nil
}

// number copies a number and puts it on the stack.
func (f *flattener) number(token []byte) error {
	o := operand{at: len(f.out), known: true}
	switch b := token[0]; {
	case b == 28:
		o.value = bei16(token, 1)
	case b <= 246:
		o.value = int(b) - 139
	case b <= 250:
		o.value = (int(b)-247)*256 + int(token[1]) + 108
	case b <= 254:
		o.value = -(int(b)-251)*256 - int(token[1]) - 108
	default: // 16.16
		v := int32(be32(token, 1))
		o.value, o.known = int(v>>16), v&0xFFFF == 0
	}
	if err := f.write(token...); err != nil {
		return err
	}
	o.end = len(f.out)
	return f.push(o)
}

// call takes the number of a subroutine off the stack and out of the output,
// and returns the subroutine.
func (f *flattener) call(subrs cffIndex, depth int) ([]byte, error) {
	if len(f.stack) == 0 {
		return nil, errors.New("subroutine called without a number")
	}
	top := f.stack[len(f.stack)-1]
	// Only a number that is the last thing written can be taken back.
	if !top.known || top.end != len(f.out) {
		return nil, errors.New("subroutine called by a number that is computed or not the last one")
	}
	bias := 32768
	switch {
	case subrs.count < 1240:
		bias = 107
	case subrs.count < 33900:
		bias = 1131
	}
	n := top.value + bias
	if n < 0 || n >= subrs.count {
		return nil, fmt.Errorf("call of subroutine %d of %d", n, subrs.count)
	}
	if depth == maxSubrDepth {
		return nil, fmt.Errorf("subroutines nested deeper than %d", maxSubrDepth)
	}
	f.stack = f.stack[:len(f.stack)-1]
	f.out = f.out[:top.at]
	return subrs.item(n), nil
}

// compute copies an arithmetic or storage operator. What it leaves on the
// stack is unknown, and so is all it may have moved.
func (f *flattener) compute(token []byte) error {
	arity, ok := arithmetic[token[1]]
	if !ok {
		return fmt.Errorf("charstring with the unknown operator 12 %d", token[1])
	}
	take, leave := arity[0], arity[1]
	if len(f.stack) < take {
		return fmt.Errorf("operator 12 %d with too few operands", token[1])
	}
	f.stack = f.stack[:len(f.stack)-take]
	if token[1] == 30 { // roll turns operands anywhere below
		for i := range f.stack {
			f.stack[i].known = false
		}
	}
	for range leave {
		if err := f.push(operand{}); err != nil {
			return err
		}
	}
	return f.write(token...)
}

// subsetCFF returns a CID-keyed CFF font of glyph 0 and the given glyphs, or
// of every glyph when the licence forbids subsetting. The CID of a glyph is
// its index in f.
func (f *Font) subsetCFF(glyphs []uint16) ([]byte, error) {
	keep := make([]bool, f.numGlyphs)
	keep[0] = true
	for _, gid := range glyphs {
		if int(gid) < len(keep) {
			keep[gid] = true
		}
	}
	var (
		gids     []int
		fdSelect []byte // ranges of FDSelect
		ranges   int
		fds      []int // the font DICTs used, by their new number
		newFD    = make([]int, len(f.cff.fds))
		used     = make([]bool, len(f.cff.fds))
	)
	for gid, kept := range keep {
		if kept || f.noSubset {
			gids = append(gids, gid)
			used[f.cff.fdOf(gid)] = true
		}
	}
	for i, u := range used {
		if u {
			newFD[i] = len(fds)
			fds = append(fds, i)
		}
	}

	flat := flattener{globals: f.cff.globals}
	ends := make([]int, len(gids))
	last := -1 // the font DICT of the open range
	for i, gid := range gids {
		fd := f.cff.fdOf(gid)
		flat.locals = f.cff.fds[fd].subrs
		if err := flat.glyph(f.cff.chars.item(gid)); err != nil {
			return nil, fmt.Errorf("font: CFF: glyph %d: %w", gid, err)
		}
		ends[i] = len(flat.out)
		if newFD[fd] != last {
			last = newFD[fd]
			fdSelect = binary.BigEndian.AppendUint16(fdSelect, uint16(i))
			fdSelect = append(fdSelect, byte(last))
			ranges++
		}
	}
	charStrings := make([][]byte, len(gids))
	for i, start := 0, 0; i < len(gids); i++ {
		charStrings[i], start = flat.out[start:ends[i]], ends[i]
	}

	fdSelect = append(binary.BigEndian.AppendUint16([]byte{3}, uint16(ranges)), fdSelect...)
	fdSelect = binary.BigEndian.AppendUint16(fdSelect, uint16(len(gids)))

	// Format 2 of the charset: runs of consecutive CIDs, glyph 0 left out.
	charset := []byte{2}
	for i := 1; i < len(gids); {
		j := i + 1
		for j < len(gids) && gids[j] == gids[j-1]+1 {
			j++
		}
		charset = binary.BigEndian.AppendUint16(charset, uint16(gids[i]))
		charset = binary.BigEndian.AppendUint16(charset, uint16(j-i-1))
		i = j
	}

	head := []byte{1, 0, 4, 4} // version 1.0, header of 4 bytes, offSize 4
	head = appendIndex(head, [][]byte{[]byte(f.name)})
	names := appendIndex(nil, [][]byte{[]byte("Adobe"), []byte("Identity")})
	noSubrs := appendIndex(nil, nil)

	// The offsets in the DICTs take five bytes each, whatever they are, so
	// that the DICTs' lengths are known before what they point to is placed.
	top := func(charsetAt, fdSelectAt, charStringsAt, fdArrayAt int) []byte {
		d := appendInt(appendInt(appendInt(nil, firstSID), firstSID+1), 0)
		d = appendOp(d, opROS)
		if f.cff.bbox != nil {
			d = appendOp(append(d, f.cff.bbox...), opFontBBox)
		}
		// A bare CFF is taken to have 1000 units per em; an OpenType file
		// says in its head table.
		if f.unitsPerEm != 1000 {
			scale := appendReal(nil, 1/float64(f.unitsPerEm))
			d = appendInt(appendInt(append(d, scale...), 0), 0)
			d = appendInt(appendInt(append(d, scale...), 0), 0)
			d = appendOp(d, opFontMatrix)
		}
		d = appendOp(appendInt(d, gids[len(gids)-1]+1), opCIDCount)
		d = appendOp(appendOffset(d, charsetAt), opCharset)
		d = appendOp(appendOffset(d, fdSelectAt), opFDSelect)
		d = appendOp(appendOffset(d, charStringsAt), opCharStrings)
		d = appendOp(appendOffset(d, fdArrayAt), opFDArray)
		return appendIndex(nil, [][]byte{d})
	}
	chars := appendIndex(nil, charStrings)
	fdArray := func(privateAt int) []byte {
		dicts := make([][]byte, len(fds))
		for i, n := range fds {
			size := len(f.cff.fds[n].private)
			dicts[i] = appendOp(appendOffset(appendOffset(nil, size), privateAt), opPrivate)
			privateAt += size
		}
		return appendIndex(nil, dicts)
	}

	charsetAt := len(head) + len(top(0, 0, 0, 0)) + len(names) + len(noSubrs)
	fdSelectAt := charsetAt + len(charset)
	charStringsAt := fdSelectAt + len(fdSelect)
	fdArrayAt := charStringsAt + len(chars)
	privateAt := fdArrayAt + len(fdArray(0))

	out := head
	for _, part := range [][]byte{
		top(charsetAt, fdSelectAt, charStringsAt, fdArrayAt),
		names, noSubrs, charset, fdSelect, chars, fdArray(privateAt),
	} {
		out = append(out, part...)
	}
	for _, n := range fds {
		out = append(out, f.cff.fds[n].private...)
	}
	return out, nil
}

// appendIndex appends an INDEX of the items, with offsets as short as hold
// them.
func appendIndex(b []byte, items [][]byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(items)))
	if len(items) == 0 {
		return b
	}
	end := 1
	for _, item := range items {
		end += len(item)
	}
	size := 1
	for size < 4 && end >= 1<<(8*size) {
		size++
	}
	b = append(b, byte(size))
	offset := func(v int) {
		for i := size - 1; i >= 0; i-- {
			b = append(b, byte(v>>(8*i)))
		}
	}
	at := 1
	offset(at)
	for _, item := range items {
		at += len(item)
		offset(at)
	}
	for _, item := range items {
		b = append(b, item...)
	}
	return b
}

// appendInt appends a DICT operand, an integer in its shortest form; v is at
// most an int32.
func appendInt(b []byte, v int) []byte {
	switch {
	case v >= -107 && v <= 107:
		return append(b, byte(v+139))
	case v >= 108 && v <= 1131:
		v -= 108
		return append(b, byte(247+v>>8), byte(v))
	case v >= -1131 && v <= -108:
		v = -v - 108
		return append(b, byte(251+v>>8), byte(v))
	case v >= -32768 && v <= 32767:
		return append(b, 28, byte(v>>8), byte(v))
	}
	return appendOffset(b, v)
}

// appendReal appends a DICT operand, a positive real, as the shortest decimal
// that reads back as v.
func appendReal(b []byte, v float64) []byte {
	var nibbles []byte
	for _, c := range strconv.FormatFloat(v, 'f', -1, 64) {
		if c == '.' {
			nibbles = append(nibbles, 0xA)
		} else {
			nibbles = append(nibbles, byte(c-'0'))
		}
	}
	// 0xF ends the number, and fills the last byte.
	nibbles = append(nibbles, 0xF)
	if len(nibbles)%2 != 0 {
		nibbles = append(nibbles, 0xF)
	}
	b = append(b, 30)
	for i := 0; i < len(nibbles); i += 2 {
		b = append(b, nibbles[i]<<4|nibbles[i+1])
	}
	return b
}

// appendOffset appends a DICT operand of five bytes.
func appendOffset(b []byte, v int) []byte {
	return binary.BigEndian.AppendUint32(append(b, 29), uint32(v))
}

// appendOp appends a DICT operator.
func appendOp(b []byte, op int) []byte {
	if op > 0xFF {
		return append(b, byte(op>>8), byte(op))
	}
	return append(b, byte(op))
}
