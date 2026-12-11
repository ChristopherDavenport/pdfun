package font

import (
	"errors"
	"fmt"
	"sort"
)

// charMap is the cmap subtable the font's characters are looked up in. It is
// read where it lies in the file: a lookup is a binary search over the
// subtable's segments or groups, and nothing is expanded into memory.
type charMap struct {
	format uint16 // 4 or 12
	b      []byte // the subtable, cut to the length it declares
	n      int    // number of segments (format 4) or groups (format 12)
}

// lookup returns the glyph index the subtable gives the character c, and 0
// when it has none. The index may lie beyond the font's glyphs.
func (m charMap) lookup(c uint32) uint32 {
	switch m.format {
	case 4:
		if c > 0xFFFF {
			return 0
		}
		return uint32(m.lookup4(uint16(c)))
	case 12:
		return m.lookup12(c)
	}
	return 0
}

// Offsets in a format 4 subtable of n segments: endCode starts at 14, and
// the other three arrays follow it after a reserved uint16.
func (m charMap) endCode(i int) uint16   { return be16(m.b, 14+2*i) }
func (m charMap) startCode(i int) uint16 { return be16(m.b, 16+2*m.n+2*i) }
func (m charMap) idDelta(i int) uint16   { return be16(m.b, 16+4*m.n+2*i) }
func (m charMap) rangeOffsetAt(i int) int {
	return 16 + 6*m.n + 2*i
}

// lookup4 looks c up in a format 4 subtable: in the first segment that ends
// at or after it.
func (m charMap) lookup4(c uint16) uint16 {
	i := sort.Search(m.n, func(i int) bool { return m.endCode(i) >= c })
	if i == m.n {
		return 0
	}
	start := m.startCode(i)
	if start > c {
		return 0
	}
	at := m.rangeOffsetAt(i)
	rangeOffset := int(be16(m.b, at))
	if rangeOffset == 0 {
		return c + m.idDelta(i)
	}
	// The offset is counted from the place it is stored at.
	g := be16(m.b, at+rangeOffset+2*int(c-start))
	if g == 0 {
		return 0
	}
	return g + m.idDelta(i)
}

// A format 12 group is three uint32 values from offset 16 on: the first
// character, the last character, and the glyph of the first.
func (m charMap) groupStart(i int) uint32 { return be32(m.b, 16+12*i) }
func (m charMap) groupEnd(i int) uint32   { return be32(m.b, 20+12*i) }
func (m charMap) groupGlyph(i int) uint32 { return be32(m.b, 24+12*i) }

// lookup12 looks c up in a format 12 subtable: in the first group that ends
// at or after it.
func (m charMap) lookup12(c uint32) uint32 {
	i := sort.Search(m.n, func(i int) bool { return m.groupEnd(i) >= c })
	if i == m.n {
		return 0
	}
	start := m.groupStart(i)
	if start > c {
		return 0
	}
	g := uint64(m.groupGlyph(i)) + uint64(c-start)
	if g > 0xFFFF {
		return 0
	}
	return uint32(g)
}

// readCmap picks the best Unicode subtable of the cmap table and checks it.
func (f *Font) readCmap(d directory) error {
	b, err := d.required("cmap", 4)
	if err != nil {
		return err
	}
	n := int(be16(b, 2))
	if len(b) < 4+8*n {
		return errors.New("font: cmap: table too short")
	}
	best, bestRank := 0, 0
	for i := range n {
		rec := 4 + 8*i
		off := be32(b, rec+4)
		if uint64(off)+2 > uint64(len(b)) {
			return errors.New("font: cmap: subtable lies beyond the table")
		}
		rank := cmapRank(be16(b, rec), be16(b, rec+2), be16(b, int(off)))
		if rank > bestRank {
			best, bestRank = int(off), rank
		}
	}
	if bestRank == 0 {
		return errors.New("font: cmap: no Unicode subtable of format 4 or 12")
	}
	if be16(b, best) == 12 {
		f.cmap, err = readCmap12(b[best:])
	} else {
		f.cmap, err = readCmap4(b[best:])
	}
	return err
}

// cmapRank ranks a subtable by its platform, encoding and format: higher is
// better, and 0 is one that is not used. A full-Unicode encoding in format 12
// comes first and a BMP encoding in format 4 second; the same encodings in
// the other of the two formats come after those.
func cmapRank(platform, encoding, format uint16) int {
	full := platform == 3 && encoding == 10 || platform == 0 && (encoding == 4 || encoding == 6)
	bmp := platform == 3 && encoding == 1 || platform == 0 && encoding <= 3
	switch {
	case full && format == 12:
		return 4
	case bmp && format == 4:
		return 3
	case bmp && format == 12:
		return 2
	case full && format == 4:
		return 1
	}
	return 0
}

// readCmap4 checks a format 4 subtable, which starts at b[0]: that it lies in
// the table, and that its segments are in order and point into it.
func readCmap4(b []byte) (charMap, error) {
	if len(b) < 16 {
		return charMap{}, errors.New("font: cmap: format 4 subtable too short")
	}
	length := int(be16(b, 2))
	if length > len(b) {
		return charMap{}, errors.New("font: cmap: format 4 subtable reaches beyond the table")
	}
	m := charMap{format: 4, b: b[:length]}
	doubled := int(be16(b, 6))
	m.n = doubled / 2
	if doubled == 0 || doubled%2 != 0 || 16+8*m.n > length {
		return charMap{}, fmt.Errorf("font: cmap: format 4 subtable of %d bytes with segCountX2 %d", length, doubled)
	}
	for i := range m.n {
		if err := m.checkSegment(i); err != nil {
			return charMap{}, err
		}
	}
	return m, nil
}

// checkSegment checks segment i of a format 4 subtable against the one
// before it.
func (m charMap) checkSegment(i int) error {
	start, end := m.startCode(i), m.endCode(i)
	if start > end || i > 0 && end < m.endCode(i-1) {
		return errors.New("font: cmap: format 4 segments out of order")
	}
	at := m.rangeOffsetAt(i)
	rangeOffset := int(be16(m.b, at))
	// Many fonts give the closing segment, which maps U+FFFF alone, an
	// offset that points nowhere; lookup reads that as no glyph.
	if rangeOffset == 0 || start == 0xFFFF {
		return nil
	}
	if at+rangeOffset+2*int(end-start)+2 > len(m.b) {
		return errors.New("font: cmap: format 4 idRangeOffset points outside the subtable")
	}
	return nil
}

// readCmap12 checks a format 12 subtable, which starts at b[0]: that it lies
// in the table, holds the groups it counts, and has them in order.
func readCmap12(b []byte) (charMap, error) {
	if len(b) < 16 {
		return charMap{}, errors.New("font: cmap: format 12 subtable too short")
	}
	length := uint64(be32(b, 4))
	if length < 16 || length > uint64(len(b)) {
		return charMap{}, errors.New("font: cmap: format 12 subtable reaches beyond the table")
	}
	m := charMap{format: 12, b: b[:length]}
	groups := uint64(be32(b, 12))
	if groups > (length-16)/12 {
		return charMap{}, fmt.Errorf("font: cmap: format 12 subtable of %d bytes with %d groups", length, groups)
	}
	m.n = int(groups)
	for i := range m.n {
		if m.groupStart(i) > m.groupEnd(i) || i > 0 && m.groupStart(i) <= m.groupEnd(i-1) {
			return charMap{}, errors.New("font: cmap: format 12 groups out of order")
		}
	}
	return m, nil
}
