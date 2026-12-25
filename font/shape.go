package font

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	gtfont "github.com/go-text/typesetting/font"
	ot "github.com/go-text/typesetting/font/opentype"
	"github.com/go-text/typesetting/harfbuzz"
	"github.com/go-text/typesetting/language"
)

// ShapedGlyph is one glyph of shaped text and where it goes. Lengths are in
// font units, of which [Font.UnitsPerEm] make one em; x grows to the right
// and y upwards.
type ShapedGlyph struct {
	// GID is the glyph to show, always a glyph the font has.
	GID uint16
	// Cluster is the index in text of the first character of the cluster the
	// glyph is part of. Glyphs that came from the same characters share it,
	// and a cluster holds whole graphemes: every place where it changes is a
	// place where characters map to glyphs.
	Cluster int
	// Advance is how far the pen moves after the glyph. Kerning, and marks
	// that take no room, make it differ from Font.Advance(GID).
	Advance int
	// X and Y move the glyph from where the pen is, without moving the pen.
	X, Y int
}

// Shape sets text[start:end], a run of one script and one direction, as
// HarfBuzz does with the font's default features. The rest of text is context
// and yields no glyph: Arabic letters join across the ends of the run, though
// no more than five characters on either side are looked at.
//
// script is the ISO 15924 tag of the run's script, such as "Arab" or "Deva",
// written as Unicode writes it; rtl is its direction, right to left or left
// to right. No language is set, so the font's default forms are used.
//
// The glyphs are in visual order, left to right, whatever the direction: in a
// right to left run their clusters decrease. A character whose mirror image
// belongs in right to left text, a parenthesis for one, is mirrored here when
// the font has the image, so the caller must not mirror it. A default
// ignorable character, such as a joiner or a direction control, that the font
// does not turn into something else shows the space glyph with no advance,
// and no glyph when the font has no space. A character the font lacks shows
// glyph 0.
//
// Shape does not ask whether the font can set the script: see
// [Font.CanShape]. It returns an error for a range outside text, a script tag
// Unicode does not have, a font whose tables cannot be read for shaping, and
// a font that substitutes a glyph it does not have. An empty range gives no
// glyphs.
func (f *Font) Shape(text []rune, start, end int, script string, rtl bool) (glyphs []ShapedGlyph, err error) {
	if start < 0 || end < start || end > len(text) {
		return nil, fmt.Errorf("font: shape: range %d to %d of %d characters", start, end, len(text))
	}
	sc, ok := scriptOf(script)
	if !ok {
		return nil, fmt.Errorf("font: shape: %q is not a script tag", script)
	}
	if start == end {
		return nil, nil
	}
	l, err := f.layout()
	if err != nil {
		return nil, fmt.Errorf("font: shape: %w", err)
	}
	// The shaping library reads tables this package does not check, and may
	// panic on a font that contradicts itself.
	defer func() {
		if p := recover(); p != nil {
			glyphs, err = nil, fmt.Errorf("font: shape: the font's tables cannot be used: %v", p)
		}
	}()
	// A shaper that panicked is in an unknown state, so it goes back to the
	// pool only after it returned.
	s := l.shapers.Get().(*shaper)
	direction := harfbuzz.LeftToRight
	if rtl {
		direction = harfbuzz.RightToLeft
	}
	s.shape(text, start, end, harfbuzz.SegmentProperties{
		Direction: direction,
		Script:    sc,
		// Without one the library would be free to guess from the process's
		// locale; "und" is the language that says none.
		Language: language.NewLanguage("und"),
	})
	glyphs, err = f.shaped(s.buf)
	s.buf.Clear() // lets go of text
	l.shapers.Put(s)
	return glyphs, err
}

// shaped returns the glyphs in the buffer, checking that the font has them.
func (f *Font) shaped(buf *harfbuzz.Buffer) ([]ShapedGlyph, error) {
	glyphs := make([]ShapedGlyph, len(buf.Info))
	for i, info := range buf.Info {
		// numGlyphs is at most 0xFFFF, so what passes fits a uint16.
		if int64(info.Glyph) >= int64(f.numGlyphs) {
			return nil, fmt.Errorf("font: shape: the font substitutes glyph %d, and has %d glyphs", info.Glyph, f.numGlyphs)
		}
		pos := buf.Pos[i]
		glyphs[i] = ShapedGlyph{
			GID:     uint16(info.Glyph),
			Cluster: info.Cluster,
			Advance: int(pos.XAdvance),
			X:       int(pos.XOffset),
			Y:       int(pos.YOffset),
		}
	}
	return glyphs, nil
}

// layout is what shaping needs of a font: the file as the shaping library
// reads it, which is safe for concurrent use, and shapers, which are not.
type layout struct {
	font    *gtfont.Font
	shapers sync.Pool // of *shaper
}

// readLayout reads the font file for shaping.
func (f *Font) readLayout() (l *layout, err error) {
	defer func() {
		if p := recover(); p != nil {
			l, err = nil, fmt.Errorf("reading the layout tables: %v", p)
		}
	}()
	file, err := f.resource()
	if err != nil {
		return nil, fmt.Errorf("reading the layout tables: %w", err)
	}
	loader, err := ot.NewLoader(file)
	if err != nil {
		return nil, fmt.Errorf("reading the layout tables: %w", err)
	}
	parsed, err := gtfont.NewFont(loader)
	if err != nil {
		return nil, fmt.Errorf("reading the layout tables: %w", err)
	}
	if parsed.Cmap == nil {
		return nil, errors.New("reading the layout tables: no character map")
	}
	// The shaper must find the glyphs that Glyph finds, and no others.
	parsed.Cmap = ownCmap{parsed.Cmap, f}
	l = &layout{font: parsed}
	l.shapers.New = func() any {
		return &shaper{
			font: harfbuzz.NewFont(gtfont.NewFace(parsed)),
			buf:  harfbuzz.NewBuffer(),
		}
	}
	return l, nil
}

// ownCmap is the shaping library's character map with its lookups answered by
// Font.Glyph.
type ownCmap struct {
	gtfont.Cmap
	f *Font
}

// Lookup returns what Font.Glyph returns for r.
func (c ownCmap) Lookup(r rune) (gtfont.GID, bool) {
	gid, ok := c.f.Glyph(r)
	return gtfont.GID(gid), ok
}

// shaper holds what one shaping at a time works with: the face's caches and
// the accelerators of its lookups, and a buffer with its shaping plans, all
// worth keeping from one call to the next.
type shaper struct {
	font *harfbuzz.Font
	buf  *harfbuzz.Buffer
}

// shape shapes text[start:end] into the buffer, at one unit per font unit and,
// for a variable font, at its default instance.
func (s *shaper) shape(text []rune, start, end int, props harfbuzz.SegmentProperties) {
	s.buf.Clear()
	s.buf.ClusterLevel = harfbuzz.MonotoneGraphemes
	s.buf.Props = props
	// The library reorders the positions along with the glyphs before it has
	// made as many as there are glyphs, and panics when a syllable it has
	// added a dotted circle to outgrows them (its Buffer.reverseRange, seen
	// with Myanmar). Room for them beforehand avoids that; what is in them
	// is cleared before glyphs are placed.
	s.buf.Pos = slices.Grow(s.buf.Pos, 4*(end-start)+32)
	s.buf.AddRunes(text, start, end-start)
	s.buf.Shape(s.font, nil)
}
