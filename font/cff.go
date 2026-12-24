package font

import (
	"errors"
	"fmt"
	"slices"
	"sort"
)

// This file reads the CFF table of an OpenType font with CFF outlines, as
// Adobe's Technical Note 5176, The Compact Font Format, lays it out. Offsets
// are from the start of the table. Charstrings are not looked into here: a
// subset walks those of the glyphs it holds.

// Operators of CFF DICTs; an escaped one has 12 in its high byte.
const (
	opFontBBox       = 5
	opCharset        = 15
	opCharStrings    = 17
	opPrivate        = 18
	opSubrs          = 19
	opCharstringType = 12<<8 | 6
	opFontMatrix     = 12<<8 | 7
	opROS            = 12<<8 | 30
	opCIDCount       = 12<<8 | 34
	opFDArray        = 12<<8 | 36
	opFDSelect       = 12<<8 | 37
)

const (
	// maxDictOperands is the most operands an operator of a DICT may have.
	maxDictOperands = 48
	// maxFontDicts is the most font DICTs an FDArray may hold: FDSelect
	// numbers them in a byte.
	maxFontDicts = 256
	// maxPrivateLen is the longest Private DICT read. Those of fonts are a few
	// hundred bytes; the limit keeps a file whose font DICTs all claim one
	// long one from being copied for each.
	maxPrivateLen = 1 << 16
)

// cffTable is what a subset needs of a CFF table, as slices of it.
type cffTable struct {
	chars   cffIndex // the charstrings, by glyph
	globals cffIndex // the global subroutines
	// fds holds the font DICTs of a CID-keyed font, in order, and one for a
	// font that is not CID-keyed.
	fds []cffFD
	// fdSelect is the FDSelect structure of a CID-keyed font, nil for another.
	fdSelect []byte
	// bbox and matrix are the operands of the Top DICT's FontBBox and
	// FontMatrix, nil for those it does not have.
	bbox, matrix []byte
}

// cffFD is one font DICT with its Private DICT.
type cffFD struct {
	matrix  []byte   // the operands of its FontMatrix, nil without one
	private []byte   // the Private DICT without its Subrs operator
	subrs   cffIndex // the local subroutines
}

// cffIndex is an INDEX: a list of byte strings, read where it lies.
type cffIndex struct {
	count   int
	offSize int
	offsets []byte // count+1 offsets of offSize bytes
	data    []byte // from the byte before the first item to the last's end
}

// offset returns entry i of the offsets, which count from 1.
func (x cffIndex) offset(i int) uint64 {
	var v uint64
	for _, c := range x.offsets[i*x.offSize:][:x.offSize] {
		v = v<<8 | uint64(c)
	}
	return v
}

// item returns string i, which readIndex has checked to lie in the data.
func (x cffIndex) item(i int) []byte {
	return x.data[x.offset(i):x.offset(i+1)]
}

// readIndex reads the INDEX at offset at of b and returns it and where it
// ends. Its offsets start at 1, do not decrease and lie in b.
func readIndex(b []byte, at int) (cffIndex, int, error) {
	if at < 0 || at > len(b)-2 {
		return cffIndex{}, 0, errors.New("INDEX beyond the table")
	}
	x := cffIndex{count: int(be16(b, at))}
	if x.count == 0 {
		return x, at + 2, nil
	}
	if at > len(b)-3 {
		return cffIndex{}, 0, errors.New("INDEX cut short")
	}
	x.offSize = int(b[at+2])
	if x.offSize < 1 || x.offSize > 4 {
		return cffIndex{}, 0, fmt.Errorf("INDEX with offsets of %d bytes", x.offSize)
	}
	start := at + 3 + (x.count+1)*x.offSize
	if start > len(b) {
		return cffIndex{}, 0, errors.New("INDEX cut short")
	}
	x.offsets = b[at+3 : start]
	prev := x.offset(0)
	if prev != 1 {
		return cffIndex{}, 0, errors.New("INDEX whose offsets do not start at 1")
	}
	for i := 1; i <= x.count; i++ {
		off := x.offset(i)
		if off < prev {
			return cffIndex{}, 0, errors.New("INDEX whose offsets decrease")
		}
		prev = off
	}
	if prev-1 > uint64(len(b)-start) {
		return cffIndex{}, 0, errors.New("INDEX beyond the table")
	}
	end := start + int(prev-1)
	x.data = b[start-1 : end]
	return x, end, nil
}

// cffNum is an operand of a DICT: an integer, or a real, whose value nothing
// here asks for.
type cffNum struct {
	n    int
	real bool
}

// readDict calls visit with each operator of the DICT b, its operands, the
// bytes of the operands, and the bytes of operands and operator together.
func readDict(b []byte, visit func(op int, args []cffNum, operands, entry []byte) error) error {
	var args []cffNum
	start := 0 // of the operands of the next operator
	for i := 0; i < len(b); {
		c, size, num := b[i], 1, cffNum{}
		switch {
		case c <= 21:
			op := int(c)
			if c == 12 {
				if i+1 >= len(b) {
					return errors.New("DICT cut short")
				}
				op, size = 12<<8|int(b[i+1]), 2
			}
			if err := visit(op, args, b[start:i], b[start:i+size]); err != nil {
				return err
			}
			i += size
			start, args = i, args[:0]
			continue
		case c == 28:
			size, num.n = 3, bei16(b, i+1)
		case c == 29:
			size, num.n = 5, int(int32(be32(b, i+1)))
		case c == 30: // a real, in nibbles that end with 0xF
			num.real = true
			for ; ; size++ {
				if i+size >= len(b) {
					return errors.New("DICT cut short")
				}
				if d := b[i+size]; d>>4 == 0xF || d&0xF == 0xF {
					break
				}
			}
			size++
		case c >= 32 && c <= 246:
			num.n = int(c) - 139
		case c >= 247 && c <= 254:
			size = 2
			if i+1 >= len(b) {
				break // the check below says so
			}
			if c <= 250 {
				num.n = (int(c)-247)*256 + int(b[i+1]) + 108
			} else {
				num.n = -(int(c)-251)*256 - int(b[i+1]) - 108
			}
		default:
			return fmt.Errorf("DICT with the reserved byte %d", c)
		}
		if i+size > len(b) {
			return errors.New("DICT cut short")
		}
		if len(args) == maxDictOperands {
			return fmt.Errorf("DICT operator with more than %d operands", maxDictOperands)
		}
		args = append(args, num)
		i += size
	}
	if len(args) != 0 {
		return errors.New("DICT ends in operands")
	}
	return nil
}

// ints returns the operands of an operator that takes n integers.
func ints(args []cffNum, n int) ([]int, error) {
	if len(args) != n {
		return nil, fmt.Errorf("DICT operator with %d operands, want %d", len(args), n)
	}
	out := make([]int, n)
	for i, a := range args {
		if a.real {
			return nil, errors.New("DICT operator with a real operand, want an integer")
		}
		out[i] = a.n
	}
	return out, nil
}

// cffTop is what the Top DICT says of where the rest lies.
type cffTop struct {
	charStrings, fdArray, fdSelect int // offsets, 0 when not given
	private                        []int
	cid                            bool
}

// readCFF reads the CFF table b of a font of numGlyphs glyphs.
func readCFF(b []byte, numGlyphs int) (*cffTable, error) {
	if len(b) < 4 {
		return nil, errors.New("table too short")
	}
	if b[0] != 1 {
		return nil, fmt.Errorf("version %d.%d", b[0], b[1])
	}
	if b[2] < 4 || b[3] < 1 || b[3] > 4 {
		return nil, errors.New("damaged header")
	}
	names, at, err := readIndex(b, int(b[2]))
	if err != nil {
		return nil, fmt.Errorf("Name INDEX: %w", err)
	}
	tops, at, err := readIndex(b, at)
	if err != nil {
		return nil, fmt.Errorf("Top DICT INDEX: %w", err)
	}
	if names.count != 1 || tops.count != 1 {
		return nil, fmt.Errorf("%d names and %d Top DICTs, want one font", names.count, tops.count)
	}
	_, at, err = readIndex(b, at)
	if err != nil {
		return nil, fmt.Errorf("String INDEX: %w", err)
	}
	c := &cffTable{}
	if c.globals, _, err = readIndex(b, at); err != nil {
		return nil, fmt.Errorf("Global Subr INDEX: %w", err)
	}

	top, err := c.readTop(tops.item(0))
	if err != nil {
		return nil, err
	}
	if top.charStrings <= 0 {
		return nil, errors.New("no CharStrings")
	}
	if c.chars, _, err = readIndex(b, top.charStrings); err != nil {
		return nil, fmt.Errorf("CharStrings: %w", err)
	}
	if c.chars.count < numGlyphs {
		return nil, fmt.Errorf("%d charstrings for %d glyphs", c.chars.count, numGlyphs)
	}

	if !top.cid {
		var fd cffFD
		if err := fd.readPrivate(b, top.private); err != nil {
			return nil, err
		}
		c.fds = []cffFD{fd}
		return c, nil
	}
	if top.fdArray <= 0 || top.fdSelect <= 0 {
		return nil, errors.New("CID-keyed font without FDArray or FDSelect")
	}
	if err := c.readFDArray(b, top.fdArray); err != nil {
		return nil, err
	}
	if err := c.readFDSelect(b, top.fdSelect, numGlyphs); err != nil {
		return nil, fmt.Errorf("FDSelect: %w", err)
	}
	return c, nil
}

// readTop reads the Top DICT.
func (c *cffTable) readTop(b []byte) (cffTop, error) {
	var top cffTop
	err := readDict(b, func(op int, args []cffNum, operands, _ []byte) error {
		var n []int
		var err error
		switch op {
		case opCharStrings, opFDArray, opFDSelect, opCharstringType:
			if n, err = ints(args, 1); err != nil {
				return err
			}
		}
		switch op {
		case opCharStrings:
			top.charStrings = n[0]
		case opFDArray:
			top.fdArray = n[0]
		case opFDSelect:
			top.fdSelect = n[0]
		case opCharstringType:
			if n[0] != 2 {
				return fmt.Errorf("charstrings of type %d: %w", n[0], ErrUnsupported)
			}
		case opPrivate:
			top.private, err = ints(args, 2)
		case opROS:
			top.cid = true
		case opFontBBox:
			if len(args) != 4 {
				return fmt.Errorf("FontBBox of %d numbers", len(args))
			}
			c.bbox = operands
		case opFontMatrix:
			if len(args) != 6 {
				return fmt.Errorf("FontMatrix of %d numbers", len(args))
			}
			c.matrix = operands
		}
		return err
	})
	if err != nil {
		return top, fmt.Errorf("Top DICT: %w", err)
	}
	return top, nil
}

// readPrivate reads the Private DICT the operands of a Private operator give
// the size and offset of, and its local subroutines. Without the operator
// both are empty.
func (fd *cffFD) readPrivate(b []byte, private []int) error {
	if private == nil {
		return nil
	}
	size, at := private[0], private[1]
	if size < 0 || size > maxPrivateLen || at < 0 || at > len(b)-size {
		return fmt.Errorf("Private DICT of %d bytes at %d", size, at)
	}
	subrs := 0
	err := readDict(b[at:at+size], func(op int, args []cffNum, _, entry []byte) error {
		if op != opSubrs {
			fd.private = append(fd.private, entry...)
			return nil
		}
		n, err := ints(args, 1)
		if err != nil {
			return err
		}
		// The offset is from the start of the Private DICT.
		if n[0] <= 0 || n[0] > len(b)-at {
			return fmt.Errorf("Subrs at %d", n[0])
		}
		subrs = n[0]
		return nil
	})
	if err != nil {
		return fmt.Errorf("Private DICT: %w", err)
	}
	if subrs != 0 {
		if fd.subrs, _, err = readIndex(b, at+subrs); err != nil {
			return fmt.Errorf("Subrs: %w", err)
		}
	}
	return nil
}

// readFDArray reads the font DICTs.
func (c *cffTable) readFDArray(b []byte, at int) error {
	dicts, _, err := readIndex(b, at)
	if err != nil {
		return fmt.Errorf("FDArray: %w", err)
	}
	if dicts.count < 1 || dicts.count > maxFontDicts {
		return fmt.Errorf("FDArray of %d font DICTs", dicts.count)
	}
	c.fds = make([]cffFD, dicts.count)
	for i := range c.fds {
		fd := &c.fds[i]
		var private []int
		err := readDict(dicts.item(i), func(op int, args []cffNum, operands, _ []byte) error {
			var err error
			switch op {
			case opPrivate:
				private, err = ints(args, 2)
			case opFontMatrix:
				if len(args) != 6 {
					return fmt.Errorf("FontMatrix of %d numbers", len(args))
				}
				fd.matrix = slices.Clip(operands)
			}
			return err
		})
		if err == nil {
			err = fd.readPrivate(b, private)
		}
		if err != nil {
			return fmt.Errorf("font DICT %d: %w", i, err)
		}
	}
	return nil
}

// readFDSelect reads the FDSelect structure and checks that it gives every
// glyph a font DICT there is.
func (c *cffTable) readFDSelect(b []byte, at, numGlyphs int) error {
	if at >= len(b) {
		return errors.New("beyond the table")
	}
	switch b[at] {
	case 0:
		if len(b)-at-1 < numGlyphs {
			return errors.New("cut short")
		}
		c.fdSelect = b[at : at+1+numGlyphs]
		for gid, fd := range c.fdSelect[1:] {
			if int(fd) >= len(c.fds) {
				return fmt.Errorf("glyph %d has font DICT %d of %d", gid, fd, len(c.fds))
			}
		}
	case 3:
		n := int(be16(b, at+1))
		end := at + 3 + 3*n + 2
		if n == 0 || end > len(b) {
			return errors.New("cut short or without ranges")
		}
		c.fdSelect = b[at:end]
		prev := -1
		for i := range n {
			first, fd := int(be16(c.fdSelect, 3+3*i)), int(c.fdSelect[3+3*i+2])
			if i == 0 && first != 0 || first <= prev {
				return fmt.Errorf("range %d starts at glyph %d", i, first)
			}
			if fd >= len(c.fds) {
				return fmt.Errorf("glyph %d has font DICT %d of %d", first, fd, len(c.fds))
			}
			prev = first
		}
		if sentinel := int(be16(c.fdSelect, 3+3*n)); sentinel <= prev || sentinel < numGlyphs {
			return fmt.Errorf("ranges end at glyph %d of %d", sentinel, numGlyphs)
		}
	default:
		return fmt.Errorf("format %d", b[at])
	}
	return nil
}

// fdOf returns the number of the font DICT of glyph gid, which is a glyph of
// the font.
func (c *cffTable) fdOf(gid int) int {
	switch {
	case c.fdSelect == nil:
		return 0
	case c.fdSelect[0] == 0:
		return int(c.fdSelect[1+gid])
	}
	n := int(be16(c.fdSelect, 1))
	i := sort.Search(n, func(i int) bool { return int(be16(c.fdSelect, 3+3*i)) > gid })
	return int(c.fdSelect[3+3*(i-1)+2])
}
