package font

import (
	"bytes"
	"errors"
	"math"
)

// Subset returns a TrueType font file that holds the outlines of the given
// glyphs, of glyph 0, and of every glyph those are composed of, and no
// others. Glyph indices are unchanged: a glyph keeps its number, so text
// encoded by glyph index for the whole font shows the same with the subset.
// Glyph numbers that are not in the font are ignored.
//
// The file has the tables a PDF CIDFontType2 with an identity CIDToGIDMap
// needs: head, hhea, maxp, hmtx, loca, glyf and the font's hinting tables. It
// ends after the highest glyph it holds, and the same set of glyphs gives the
// same bytes, in whatever order and however often they are listed.
//
// A font whose licence forbids subsetting (OS/2 fsType bit 8) is returned
// whole: the result is a copy of the file Parse read.
func (f *Font) Subset(glyphs []uint16) ([]byte, error) {
	if f.noSubset {
		return bytes.Clone(f.data), nil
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
