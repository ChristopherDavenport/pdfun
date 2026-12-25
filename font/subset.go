package font

import (
	"bytes"
	"errors"
	"math"
)

// Subset returns a font program to embed that holds the outlines of the given
// glyphs and of glyph 0, and in which text encoded by glyph index for the
// whole font shows the same: a glyph keeps its number. Glyph numbers that are
// not in the font are ignored. The same set of glyphs gives the same bytes,
// in whatever order and however often they are listed.
//
// For a font with glyf outlines it is a TrueType font file, to embed as
// /FontFile2 in a CIDFontType2 with an identity CIDToGIDMap. It also holds
// every glyph the given ones are composed of. The file has the tables such a
// font needs: head, hhea, maxp, hmtx, loca, glyf and the font's hinting
// tables. It ends after the highest glyph it holds. A font whose licence
// forbids subsetting (OS/2 fsType bit 8) is returned whole: the result is a
// copy of the file it was read from or, of a font in a collection, a file of
// all its tables.
//
// For a font with CFF outlines (see [Font.CFF]) it is not an OpenType file but
// a bare CFF font, to embed as /FontFile3 of /Subtype /CIDFontType0C in a
// CIDFontType0. It is CID-keyed, whether the font is or not, the CID of each
// glyph its number in the font, and holds these glyphs only, without
// subroutines. Its FontMatrix scales by 1/[Font.UnitsPerEm] each way, and is
// left out when that is 1/1000. For a font whose licence forbids subsetting it holds every
// glyph of the font, so written. A glyph built the old way of an accented
// character (endchar as seac) is refused with [ErrUnsupported].
func (f *Font) Subset(glyphs []uint16) ([]byte, error) {
	if f.cff != nil {
		return f.subsetCFF(glyphs)
	}
	if f.noSubset {
		return f.alone()
	}
	keep, err := f.closure(glyphs)
	if err != nil {
		return nil, err
	}
	n := 1
	for gid, kept := range keep {
		if kept {
			n = gid + 1
		}
	}
	glyf, loca, err := f.subsetGlyf(keep[:n])
	if err != nil {
		return nil, err
	}
	long := min(f.numHMetrics, n)
	if len(f.hmtx) < hmtxLen(long, n) {
		return nil, errors.New("font: hmtx: table too short")
	}

	head := bytes.Clone(f.head)
	put32(head, 8, 0) // checkSumAdjustment, which buildFile fills in
	put16(head, 50, 1)
	hhea := bytes.Clone(f.hhea)
	put16(hhea, 34, uint16(long))
	maxp := bytes.Clone(f.maxp)
	put16(maxp, 4, uint16(n))

	tables := []sfntTable{
		{"head", head}, {"hhea", hhea}, {"maxp", maxp},
		// Glyphs keep their numbers, so the metrics of the first n glyphs
		// are the start of the table.
		{"hmtx", f.hmtx[:hmtxLen(long, n)]},
		{"loca", loca}, {"glyf", glyf},
	}
	return buildFile(append(tables, f.hinting...))
}

// subsetGlyf returns a glyf table with the outlines of the glyphs marked in
// keep, each padded to a 4-byte boundary, and the long-format loca table for
// it. A glyph that is not kept has no outline.
func (f *Font) subsetGlyf(keep []bool) (glyf, loca []byte, err error) {
	size := 0
	for gid, kept := range keep {
		if kept {
			size += pad4(len(f.glyphData(gid)))
		}
	}
	if uint64(size) > math.MaxUint32 {
		return nil, nil, errors.New("font: glyf: subset too large for a font file")
	}
	glyf = make([]byte, 0, size)
	loca = make([]byte, 4*(len(keep)+1))
	for gid, kept := range keep {
		put32(loca, 4*gid, uint32(len(glyf)))
		if kept {
			glyf = append(glyf, f.glyphData(gid)...)
			glyf = glyf[:pad4(len(glyf))]
		}
	}
	put32(loca, 4*len(keep), uint32(len(glyf)))
	return glyf, loca, nil
}
