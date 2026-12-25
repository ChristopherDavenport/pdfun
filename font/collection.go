package font

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	ot "github.com/go-text/typesetting/font/opentype"
)

const (
	ttcf         = 0x74746366 // 'ttcf', the version of a collection
	ttcHeaderLen = 12
	// maxFonts bounds the fonts of a collection. The largest there are, which
	// hold every style of a family for several regions, have some hundreds.
	maxFonts = 4096
)

// Names returns the PostScript names of the fonts in a font file, as
// [Font.Name] gives them: of those in a collection in the order of the file,
// or the one of a file that is no collection. The place of a name is the index
// that [ParseIndex] takes. Little more than the names is read, so ParseIndex may
// refuse a font that is named here. When the name of one font cannot be read for
// damage, Names returns an error, though ParseIndex may read the others.
//
// Fonts of a collection mostly share their glyphs, and differ in which they
// use. Those of Noto Sans CJK, for one, are for Japanese, Korean and Chinese
// as each region writes it, and show some characters differently: choose by
// name, not by what a font has glyphs for.
//
//	names, err := font.Names(data)
//	...
//	f, err := font.ParseIndex(data, slices.Index(names, "NotoSansCJKjp-Regular"))
func Names(data []byte) ([]string, error) {
	starts, err := fontStarts(data)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(starts))
	for i, start := range starts {
		// A font that is listed again is not read again.
		if j := slices.Index(starts[:i], start); j >= 0 {
			names[i] = names[j]
			continue
		}
		var f Font
		d, err := readDirectory(data, start)
		if err == nil {
			err = f.readName(d)
		}
		if err != nil {
			return nil, inCollection(data, i, err)
		}
		names[i] = f.name
	}
	return names, nil
}

// ParseIndex reads one font of a font file, that of the index, from 0, in the
// order of [Names]; the only one of a file that is no collection has index 0.
// It is otherwise as [Parse], and what the font keeps a reference to is the
// whole of data.
func ParseIndex(data []byte, index int) (*Font, error) {
	starts, err := fontStarts(data)
	if err != nil {
		return nil, err
	}
	if index < 0 || index >= len(starts) {
		return nil, fmt.Errorf("font: no font %d in a file of %d", index, len(starts))
	}
	f, err := parse(data, starts[index])
	if err != nil {
		return nil, inCollection(data, index, err)
	}
	return f, nil
}

// inCollection adds to an error which font of a collection it is about.
func inCollection(data []byte, index int, err error) error {
	if be32(data, 0) != ttcf {
		return err
	}
	return fmt.Errorf("font: font %d of the collection: %w", index, err)
}

// fontStarts returns where in the file the table directory of each of its fonts
// is.
func fontStarts(data []byte) ([]int, error) {
	if be32(data, 0) != ttcf {
		return []int{0}, nil
	}
	if len(data) < ttcHeaderLen {
		return nil, errors.New("font: file too short")
	}
	// Version 2 adds a signature, after the offsets.
	if v := be32(data, 4); v != 0x00010000 && v != 0x00020000 {
		return nil, fmt.Errorf("font: collection of version %#08x: %w", v, ErrUnsupported)
	}
	n := be32(data, 8)
	if n == 0 || n > maxFonts {
		return nil, fmt.Errorf("font: collection of %d fonts", n)
	}
	header := ttcHeaderLen + 4*int(n)
	if len(data) < header {
		return nil, errors.New("font: file too short")
	}
	starts := make([]int, n)
	for i := range starts {
		start := be32(data, ttcHeaderLen+4*i)
		if uint64(start) < uint64(header) || uint64(start) > uint64(len(data)-sfntHeaderLen) {
			return nil, fmt.Errorf("font: font %d of the collection: not in the file", i)
		}
		if be32(data, int(start)) == ttcf {
			return nil, fmt.Errorf("font: font %d of the collection: a collection", i)
		}
		starts[i] = int(start)
	}
	return starts, nil
}

// alone returns the font as a file of its own: the file Parse read or, of a
// font in a collection, a new file of its tables.
func (f *Font) alone() ([]byte, error) {
	if f.start == 0 {
		return bytes.Clone(f.data), nil
	}
	d, err := readDirectory(f.data, f.start)
	if err != nil {
		return nil, err
	}
	tables := make([]sfntTable, 0, len(d))
	for tag, data := range d {
		switch tag {
		case "DSIG": // signs the collection
			continue
		case "head":
			data = bytes.Clone(data)
			put32(data, 8, 0) // checkSumAdjustment, which buildFile fills in
		}
		tables = append(tables, sfntTable{tag: tag, data: data})
	}
	return buildFile(tables)
}

// resource returns the font as a file for the shaping library, which reads all
// fonts of a collection or none. That of a font in a collection is its
// directory followed by the whole collection, so nothing is copied.
func (f *Font) resource() (ot.Resource, error) {
	if f.start == 0 {
		return bytes.NewReader(f.data), nil
	}
	n := int(be16(f.data, f.start+4))
	dir := bytes.Clone(f.data[f.start : f.start+sfntHeaderLen+sfntRecordLen*n])
	for i := range n {
		at := sfntHeaderLen + sfntRecordLen*i + 8
		off := uint64(be32(dir, at)) + uint64(len(dir))
		if off > math.MaxUint32 {
			return nil, errors.New("the collection is too large")
		}
		binary.BigEndian.PutUint32(dir[at:], uint32(off))
	}
	return io.NewSectionReader(joined{dir, f.data}, 0, int64(len(dir)+len(f.data))), nil
}

// joined reads two slices as one.
type joined struct{ first, second []byte }

// ReadAt implements io.ReaderAt.
func (j joined) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	n := 0
	if off < int64(len(j.first)) {
		n = copy(p, j.first[off:])
	}
	if at := max(off-int64(len(j.first)), 0); at < int64(len(j.second)) {
		n += copy(p[n:], j.second[at:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
