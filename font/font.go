// Package font reads TrueType and OpenType fonts for a PDF writer. It parses a
// font file, tells which glyph a character has and how wide that glyph is,
// gives the metrics a PDF font descriptor needs, shapes text, and makes a
// subset of the font to embed.
//
// Fonts with TrueType outlines (a glyf table) and with CFF outlines (a "CFF "
// table, as in most .otf files) are read, not variable fonts whose outlines
// are CFF2, WOFF or WOFF2. [Parse] reads a file of one font, and [ParseIndex]
// one font of a collection (.ttc or .otc). Lengths are in font units, of which
// [Font.UnitsPerEm] make one em. Font files are taken to be untrusted: every
// offset and length in a file is checked before this package uses it, and a
// file that is cut short or contradicts itself is refused.
//
// Scripts such as Arabic and Devanagari take more than one glyph a character:
// letters change with their neighbours and move around them, as the font's
// layout tables say. [Font.Shape] does that with
// github.com/go-text/typesetting, a port of HarfBuzz, since a shaper of our
// own would be a large thing to write and to get right; it is what the
// package depends on beyond the standard library. The library reads the file
// again, the first time a font is shaped with. Its panics become errors, but
// it does not bound what a table made to abuse it costs in time and memory,
// so shape only with fonts from a source that is not hostile.
package font

import (
	"errors"
	"fmt"
	"sync"
)

// ErrUnsupported is returned, wrapped, for a font this package does not
// read. Parse returns it for font collections, which [ParseIndex] reads, and
// both return it for WOFF and WOFF2; for
// CFF2 outlines (variable OpenType fonts) and an OpenType file without a CFF
// table; and for a CFF table with charstrings of another type than 2, with
// stroked glyphs (a PaintType other than 0), or with a FontMatrix that does
// anything but scale the glyphs by the font's units per em: one that slants,
// stretches, mirrors or moves them, or gives another size. Subset returns it
// for a glyph of a CFF font built the old way of an accented character
// (endchar as seac).
var ErrUnsupported = errors.New("font format not supported")

// ErrNotEmbeddable is returned by Parse and ParseIndex, wrapped, for a font whose licence
// forbids embedding its outlines: the OS/2 table's fsType has "Restricted
// License embedding" as its only embedding permission, or, in a version 3 or
// later table, has "Bitmap embedding only" set.
var ErrNotEmbeddable = errors.New("the font's licence does not permit embedding")

// Font is a parsed font with glyf or CFF outlines. It is safe for concurrent
// use, and nothing it says changes.
type Font struct {
	data  []byte // the whole file
	start int    // where in it the font's table directory is

	layout func() (*layout, error) // reads the file for shaping, once

	name        string
	unitsPerEm  int
	numGlyphs   int
	numHMetrics int
	ascent      int
	descent     int
	capHeight   int
	bbox        [4]int
	italicAngle float64
	fixedPitch  bool
	noSubset    bool // fsType forbids subsetting
	longLoca    bool // loca holds uint32 offsets, not uint16 halves

	cff *cffTable // the CFF outlines, nil for a font with glyf outlines

	cmap charMap

	// Tables of the file, as slices of data.
	head, hhea, maxp, hmtx, loca, glyf []byte
	hinting                            []sfntTable // cvt, fpgm and prep, those there are
}

// Parse reads a TrueType or OpenType font file. A file with the TrueType
// version number and a glyf table is read by that table, whatever else it
// has; any other by its "CFF " table. It keeps a reference to data, which must
// not be changed afterwards.
//
// A font collection (.ttc) is refused, with [ErrUnsupported]: which of its
// fonts to read is for the caller to say, with [ParseIndex].
func Parse(data []byte) (*Font, error) { return parse(data, 0) }

// parse reads the font whose table directory is at start in the file.
func parse(data []byte, start int) (*Font, error) {
	d, err := readDirectory(data, start)
	if err != nil {
		return nil, err
	}
	cff, err := chooseCFF(be32(data, start), d)
	if err != nil {
		return nil, err
	}
	f := &Font{data: data, start: start}
	f.layout = sync.OnceValues(f.readLayout)
	outlines := f.readGlyf
	if cff {
		f.cff = &cffTable{} // readHead must know
		outlines = f.readCFFOutlines
	}
	steps := []func(directory) error{
		f.readHead, f.readMaxp, f.readHorizontal, outlines,
		f.readOS2, f.readPost, f.readCmap, f.readName,
	}
	for _, step := range steps {
		if err := step(d); err != nil {
			return nil, err
		}
	}
	for _, tag := range []string{"cvt ", "fpgm", "prep"} {
		if d.has(tag) {
			f.hinting = append(f.hinting, sfntTable{tag: tag, data: d[tag]})
		}
	}
	return f, nil
}

// chooseCFF says whether the outlines of a file of that version and with
// those tables are read from its CFF table, and refuses outlines of a kind
// this package does not read.
func chooseCFF(version uint32, d directory) (bool, error) {
	switch {
	case d.has("glyf") && version != otto:
		return false, nil
	case d.has("CFF "):
		return true, nil
	case d.has("CFF2"):
		return false, fmt.Errorf("font: CFF2 outlines: %w", ErrUnsupported)
	case version == otto:
		return false, fmt.Errorf("font: OpenType without a CFF table: %w", ErrUnsupported)
	}
	return false, nil // readGlyf says what is missing
}

// readCFFOutlines reads the CFF table.
func (f *Font) readCFFOutlines(d directory) error {
	c, err := readCFF(d["CFF "], f.numGlyphs, f.unitsPerEm)
	if err != nil {
		return fmt.Errorf("font: CFF: %w", err)
	}
	f.cff = c
	return nil
}

// CFF reports whether the font's outlines are CFF, which says how what
// Subset returns is embedded in a PDF.
func (f *Font) CFF() bool { return f.cff != nil }

// readHead reads the units per em, the bounding box and, for a font with a
// loca table, its format.
func (f *Font) readHead(d directory) error {
	b, err := d.required("head", 54)
	if err != nil {
		return err
	}
	if be32(b, 12) != 0x5F0F3CF5 {
		return errors.New("font: head: wrong magic number")
	}
	f.unitsPerEm = int(be16(b, 18))
	if f.unitsPerEm < 16 || f.unitsPerEm > 16384 {
		return fmt.Errorf("font: head: %d units per em", f.unitsPerEm)
	}
	f.bbox = [4]int{bei16(b, 36), bei16(b, 38), bei16(b, 40), bei16(b, 42)}
	if f.cff == nil {
		switch format := bei16(b, 50); format {
		case 0:
		case 1:
			f.longLoca = true
		default:
			return fmt.Errorf("font: head: indexToLocFormat %d", format)
		}
	}
	f.head = b
	return nil
}

// readMaxp reads the number of glyphs.
func (f *Font) readMaxp(d directory) error {
	b, err := d.required("maxp", 6)
	if err != nil {
		return err
	}
	f.numGlyphs = int(be16(b, 4))
	if f.numGlyphs == 0 {
		return errors.New("font: maxp: the font has no glyphs")
	}
	f.maxp = b
	return nil
}

// readHorizontal reads hhea and checks that hmtx holds what hhea and maxp
// say it does. The ascent and descent are hhea's until readOS2 knows better.
func (f *Font) readHorizontal(d directory) error {
	b, err := d.required("hhea", 36)
	if err != nil {
		return err
	}
	f.ascent, f.descent = bei16(b, 4), bei16(b, 6)
	f.numHMetrics = int(be16(b, 34))
	if f.numHMetrics == 0 || f.numHMetrics > f.numGlyphs {
		return fmt.Errorf("font: hhea: %d horizontal metrics for %d glyphs", f.numHMetrics, f.numGlyphs)
	}
	f.hhea = b
	f.hmtx, err = d.required("hmtx", hmtxLen(f.numHMetrics, f.numGlyphs))
	return err
}

// hmtxLen returns the length in bytes of an hmtx table of long metrics
// followed by left side bearings, for glyphs glyphs in all.
func hmtxLen(long, glyphs int) int {
	return 4*long + 2*(glyphs-long)
}

// readOS2 applies the licence in the OS/2 table, and prefers its typographic
// ascent, descent and cap height to hhea's. A font need not have the table.
func (f *Font) readOS2(d directory) error {
	f.capHeight = f.ascent
	if !d.has("OS/2") {
		return nil
	}
	b, err := d.required("OS/2", 10)
	if err != nil {
		return err
	}
	version, fsType := be16(b, 0), be16(b, 8)
	if !embeddable(version, fsType) {
		return fmt.Errorf("font: OS/2: fsType %#04x: %w", fsType, ErrNotEmbeddable)
	}
	f.noSubset = version >= 3 && fsType&fsNoSubsetting != 0
	// The first Apple form of the table ends before the typographic fields.
	if len(b) >= 72 {
		if v := bei16(b, 68); v != 0 {
			f.ascent = v
		}
		if v := bei16(b, 70); v != 0 {
			f.descent = v
		}
	}
	f.capHeight = f.ascent
	if version >= 2 && len(b) >= 90 {
		if v := bei16(b, 88); v != 0 {
			f.capHeight = v
		}
	}
	return nil
}

// Bits of OS/2 fsType.
const (
	fsPermissions  = 0x000E // the embedding permissions; bit 0 is reserved
	fsRestricted   = 0x0002 // Restricted License embedding
	fsNoSubsetting = 0x0100
	fsBitmapOnly   = 0x0200
)

// embeddable reports whether an OS/2 table of the given version and fsType
// lets a document embed the font's outlines.
//
// Of the permissions, Restricted License embedding counts only when it is the
// one bit set: tables before version 3 could set several, and the least
// restrictive of them holds. Bits 4 to 15 mean nothing before version 3.
func embeddable(version, fsType uint16) bool {
	if fsType&fsPermissions == fsRestricted {
		return false
	}
	return version < 3 || fsType&fsBitmapOnly == 0
}

// readPost reads the italic angle and the pitch. A font need not have the
// table.
func (f *Font) readPost(d directory) error {
	if !d.has("post") {
		return nil
	}
	b, err := d.required("post", 16)
	if err != nil {
		return err
	}
	f.italicAngle = float64(int32(be32(b, 4))) / 65536
	f.fixedPitch = be32(b, 12) != 0
	return nil
}

// Name returns the font's PostScript name, reduced to the characters that are
// legal and need no escape in a PDF name: ASCII letters, digits, '-', '_',
// '+' and '.'. It is at most 63 characters long, and "Font" when the font
// gives no name or none of it is left.
func (f *Font) Name() string { return f.name }

// UnitsPerEm returns the number of font units in one em.
func (f *Font) UnitsPerEm() int { return f.unitsPerEm }

// NumGlyphs returns the number of glyphs in the font. Glyph indices run from
// 0 to NumGlyphs-1.
func (f *Font) NumGlyphs() int { return f.numGlyphs }

// Glyph returns the index of the glyph the font has for the character r. ok
// is false, and gid 0, when the font has no glyph for r.
func (f *Font) Glyph(r rune) (gid uint16, ok bool) {
	if r < 0 || r > 0x10FFFF {
		return 0, false
	}
	g := f.cmap.lookup(uint32(r))
	if g == 0 || g >= uint32(f.numGlyphs) {
		return 0, false
	}
	return uint16(g), true
}

// Advance returns the advance width of the glyph gid in font units, and 0 for
// a glyph index the font does not have.
func (f *Font) Advance(gid uint16) int {
	i := int(gid)
	if i >= f.numGlyphs {
		return 0
	}
	// Glyphs after the long metrics share the advance of the last of them.
	i = min(i, f.numHMetrics-1)
	return int(be16(f.hmtx, 4*i))
}

// Ascent returns the height of the font above the baseline in font units, a
// positive number: the OS/2 table's typographic ascender, or hhea's ascender
// when the font has no OS/2 table or its value is zero.
func (f *Font) Ascent() int { return f.ascent }

// Descent returns the depth of the font below the baseline in font units, a
// negative number: the OS/2 table's typographic descender, or hhea's
// descender when the font has no OS/2 table or its value is zero.
func (f *Font) Descent() int { return f.descent }

// CapHeight returns the height of a flat capital letter in font units, from
// an OS/2 table of version 2 or later. Without one, or when its value is
// zero, it is Ascent.
func (f *Font) CapHeight() int { return f.capHeight }

// BBox returns the box that holds every glyph of the font, in font units:
// xMin, yMin, xMax and yMax of the head table.
func (f *Font) BBox() [4]int { return f.bbox }

// ItalicAngle returns the slant of the font in degrees counter-clockwise from
// the vertical, so negative for a font that leans to the right. It is 0 for
// an upright font and for one without a post table.
func (f *Font) ItalicAngle() float64 { return f.italicAngle }

// FixedPitch reports whether the font says all its glyphs have the same
// advance. It is false for a font without a post table.
func (f *Font) FixedPitch() bool { return f.fixedPitch }

// Measure returns the width of s in font units: the sum of the advances of
// the glyphs of its characters. A character without a glyph counts as glyph
// 0. Kerning is not applied.
func (f *Font) Measure(s string) int {
	width := 0
	for _, r := range s {
		gid, _ := f.Glyph(r)
		width += f.Advance(gid)
	}
	return width
}
