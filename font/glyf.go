package font

import (
	"errors"
	"fmt"
)

// readOutlines checks that every offset in loca lies in glyf and that the
// offsets do not decrease, so a glyph's data can be sliced without a check.
func (f *Font) readOutlines(d directory) error {
	var err error
	if f.glyf, err = d.required("glyf", 0); err != nil {
		return err
	}
	width := 2
	if f.longLoca {
		width = 4
	}
	if f.loca, err = d.required("loca", width*(f.numGlyphs+1)); err != nil {
		return err
	}
	var prev uint32
	for i := 0; i <= f.numGlyphs; i++ {
		off := f.locaOffset(i)
		if off < prev {
			return errors.New("font: loca: offsets decrease")
		}
		if uint64(off) > uint64(len(f.glyf)) {
			return errors.New("font: loca: offset beyond the glyf table")
		}
		prev = off
	}
	return nil
}

// locaOffset returns entry i of loca: the offset in glyf where glyph i
// starts and glyph i-1 ends.
func (f *Font) locaOffset(i int) uint32 {
	if f.longLoca {
		return be32(f.loca, 4*i)
	}
	return 2 * uint32(be16(f.loca, 2*i))
}

// glyphData returns the glyf entry of glyph gid: empty for a glyph without
// an outline, and for an index the font does not have.
func (f *Font) glyphData(gid int) []byte {
	if gid < 0 || gid >= f.numGlyphs {
		return nil
	}
	start, stop := uint64(f.locaOffset(gid)), uint64(f.locaOffset(gid+1))
	if start > stop || stop > uint64(len(f.glyf)) {
		return nil
	}
	return f.glyf[start:stop]
}

// Flags of a component of a composite glyph.
const (
	argsAreWords  = 0x0001
	haveScale     = 0x0008
	moreComponent = 0x0020
	haveXYScale   = 0x0040
	haveTwoByTwo  = 0x0080
)

// components calls visit with the glyph index of each component of the glyph
// whose glyf entry is g. A simple glyph has none.
func components(g []byte, visit func(gid uint16)) error {
	// A glyph starts with numberOfContours, negative for a composite, and
	// its bounding box.
	if len(g) < 10 || bei16(g, 0) >= 0 {
		return nil
	}
	for off := 10; ; {
		if off+4 > len(g) {
			return errors.New("composite glyph cut short")
		}
		flags := be16(g, off)
		visit(be16(g, off+2))
		off += 4 + componentArgsLen(flags)
		if flags&moreComponent == 0 {
			return nil
		}
	}
}

// componentArgsLen returns the length in bytes of the arguments and the
// transformation that follow a component's flags and glyph index.
func componentArgsLen(flags uint16) int {
	n := 2
	if flags&argsAreWords != 0 {
		n = 4
	}
	switch {
	case flags&haveScale != 0:
		n += 2
	case flags&haveXYScale != 0:
		n += 4
	case flags&haveTwoByTwo != 0:
		n += 8
	}
	return n
}

// maxComponentDepth is how deep composite glyphs may be nested: a glyph that
// is asked for is at depth 0, its components at depth 1.
const maxComponentDepth = 16

// closure returns, by glyph index, which glyphs a subset for the given ones
// holds: those of them the font has, glyph 0, and the components of all of
// these, however deep. A glyph is looked at once, so composites that contain
// each other end the search rather than prolong it.
func (f *Font) closure(glyphs []uint16) ([]bool, error) {
	keep := make([]bool, f.numGlyphs)
	var level []uint16
	add := func(gid uint16) {
		if int(gid) < len(keep) && !keep[gid] {
			keep[gid] = true
			level = append(level, gid)
		}
	}
	add(0)
	for _, gid := range glyphs {
		add(gid)
	}
	for depth := 0; len(level) > 0; depth++ {
		if depth > maxComponentDepth {
			return nil, fmt.Errorf("font: glyf: composite glyphs nested deeper than %d", maxComponentDepth)
		}
		parents := level
		level = nil
		for _, gid := range parents {
			if err := components(f.glyphData(int(gid)), add); err != nil {
				return nil, fmt.Errorf("font: glyf: glyph %d: %w", gid, err)
			}
		}
	}
	return keep, nil
}
