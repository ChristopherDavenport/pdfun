package font

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

// be16 returns the big-endian uint16 at off in b, and 0 when b does not reach
// that far. Callers check a table's length before they read its fields; the
// check here keeps a mistake from being a panic.
func be16(b []byte, off int) uint16 {
	if off < 0 || off > len(b)-2 {
		return 0
	}
	return binary.BigEndian.Uint16(b[off:])
}

// bei16 returns the big-endian int16 at off in b, and 0 when b does not reach
// that far.
func bei16(b []byte, off int) int {
	return int(int16(be16(b, off)))
}

// be32 returns the big-endian uint32 at off in b, and 0 when b does not reach
// that far.
func be32(b []byte, off int) uint32 {
	if off < 0 || off > len(b)-4 {
		return 0
	}
	return binary.BigEndian.Uint32(b[off:])
}

// put16 writes v big-endian at off in b, and nothing when b does not reach
// that far.
func put16(b []byte, off int, v uint16) {
	if off >= 0 && off <= len(b)-2 {
		binary.BigEndian.PutUint16(b[off:], v)
	}
}

// put32 writes v big-endian at off in b, and nothing when b does not reach
// that far.
func put32(b []byte, off int, v uint32) {
	if off >= 0 && off <= len(b)-4 {
		binary.BigEndian.PutUint32(b[off:], v)
	}
}

// directory holds the tables of a font file by tag, each a slice of the file.
type directory map[string][]byte

// has reports whether the file has the table, of whatever length.
func (d directory) has(tag string) bool {
	_, ok := d[tag]
	return ok
}

// required returns the table, and an error when the file does not have it or
// it is shorter than size bytes.
func (d directory) required(tag string, size int) ([]byte, error) {
	b, ok := d[tag]
	if !ok {
		return nil, fmt.Errorf("font: %s: table missing", tag)
	}
	if len(b) < size {
		return nil, fmt.Errorf("font: %s: table too short", tag)
	}
	return b, nil
}

const (
	sfntHeaderLen = 12
	sfntRecordLen = 16
)

// readDirectory reads the table directory of a TrueType or OpenType font, which
// starts at start in the file: 0 but for a font in a collection. It refuses a
// table that reaches beyond the file, a tag that comes twice, and tables that
// share bytes with each other or with the directory. Fonts of a collection may
// share tables, so what the others have is not looked at.
func readDirectory(data []byte, start int) (directory, error) {
	if len(data)-start < sfntHeaderLen {
		return nil, errors.New("font: file too short")
	}
	if err := checkVersion(be32(data, start)); err != nil {
		return nil, err
	}
	n := int(be16(data, start+4))
	records := start + sfntHeaderLen
	if n > (len(data)-records)/sfntRecordLen {
		return nil, errors.New("font: table directory too short")
	}
	end := records + sfntRecordLen*n
	d := make(directory, n)
	spans := append(make([][2]uint64, 0, n+1), [2]uint64{uint64(start), uint64(end)})
	for i := range n {
		rec := records + sfntRecordLen*i
		tag := string(data[rec : rec+4])
		from := uint64(be32(data, rec+8))
		to := from + uint64(be32(data, rec+12))
		if to > uint64(len(data)) {
			return nil, fmt.Errorf("font: %q: table reaches beyond the file", tag)
		}
		if d.has(tag) {
			return nil, fmt.Errorf("font: %q: table listed twice", tag)
		}
		d[tag] = data[from:to]
		if to > from {
			spans = append(spans, [2]uint64{from, to})
		}
	}
	if err := checkApart(spans); err != nil {
		return nil, err
	}
	return d, nil
}

// otto is the version of an OpenType file with CFF outlines.
const otto = 0x4F54544F // 'OTTO'

// checkVersion tells a TrueType or OpenType file from the kinds this package
// refuses.
func checkVersion(version uint32) error {
	switch version {
	case 0x00010000, 0x74727565, otto: // 1.0, 'true'
		return nil
	case ttcf:
		return fmt.Errorf("font: a font collection, whose fonts ParseIndex reads: %w", ErrUnsupported)
	case 0x774F4646: // 'wOFF'
		return fmt.Errorf("font: WOFF: %w", ErrUnsupported)
	case 0x774F4632: // 'wOF2'
		return fmt.Errorf("font: WOFF2: %w", ErrUnsupported)
	}
	return errors.New("font: not a TrueType font file")
}

// checkApart checks that the spans, each a start and an end offset, share no
// byte with each other.
func checkApart(spans [][2]uint64) error {
	floor := uint64(0)
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	for _, s := range spans {
		if s[0] < floor {
			return errors.New("font: tables overlap")
		}
		floor = s[1]
	}
	return nil
}

// sfntTable is a table to write to a font file.
type sfntTable struct {
	tag  string
	data []byte
}

// pad4 rounds n up to a multiple of 4.
func pad4(n int) int {
	return (n + 3) &^ 3
}

// checksum returns the sum of the big-endian uint32 values of b, whose
// length is a multiple of 4.
func checksum(b []byte) uint32 {
	var sum uint32
	for ; len(b) >= 4; b = b[4:] {
		sum += binary.BigEndian.Uint32(b)
	}
	return sum
}

// buildFile writes a TrueType file of the given tables: the directory sorted
// by tag, each table on a 4-byte boundary and padded with zeros, the tables'
// checksums, and the checksum adjustment of the whole file in the head table.
func buildFile(tables []sfntTable) ([]byte, error) {
	sort.Slice(tables, func(i, j int) bool { return tables[i].tag < tables[j].tag })
	n := len(tables)
	size := uint64(sfntHeaderLen + sfntRecordLen*n)
	for _, t := range tables {
		size += uint64(pad4(len(t.data)))
	}
	if size > math.MaxUint32 {
		return nil, errors.New("font: subset too large for a font file")
	}
	out := make([]byte, size)
	put32(out, 0, 0x00010000)
	put16(out, 4, uint16(n))
	selector := 0
	for 2<<selector <= n {
		selector++
	}
	put16(out, 6, uint16(sfntRecordLen<<selector))
	put16(out, 8, uint16(selector))
	put16(out, 10, uint16(sfntRecordLen*n-sfntRecordLen<<selector))

	off, head := sfntHeaderLen+sfntRecordLen*n, -1
	for i, t := range tables {
		stop := off + pad4(len(t.data))
		copy(out[off:], t.data)
		rec := sfntHeaderLen + sfntRecordLen*i
		copy(out[rec:], t.tag)
		put32(out, rec+4, checksum(out[off:stop]))
		put32(out, rec+8, uint32(off))
		put32(out, rec+12, uint32(len(t.data)))
		if t.tag == "head" {
			head = off
		}
		off = stop
	}
	if head >= 0 {
		put32(out, head+8, 0xB1B0AFBA-checksum(out))
	}
	return out, nil
}
