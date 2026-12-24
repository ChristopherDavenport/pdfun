// Package testfonts holds the fonts that tests of complex scripts use: the
// Noto fonts listed with their sources and licence in README.md. It is for
// tests only.
package testfonts

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"slices"

	"github.com/christopherdavenport/pdfun/font"
)

var (
	//go:embed NotoSansHebrew-Regular.ttf
	hebrew []byte
	//go:embed NotoNaskhArabic-Regular.ttf
	arabic []byte
	//go:embed NotoSansDevanagari-Regular.ttf
	devanagari []byte
	//go:embed NotoSansTamil-Regular.ttf
	tamil []byte
	//go:embed NotoSansThai-Regular.ttf
	thai []byte
	//go:embed NotoSansSinhala-Regular.ttf
	sinhala []byte
	//go:embed NotoSansKhmer-Regular.ttf
	khmer []byte
	//go:embed NotoSansMyanmar-Regular.ttf
	myanmar []byte
)

// Hebrew returns Noto Sans Hebrew. Like the others' it is not to be changed.
func Hebrew() []byte { return hebrew }

// Arabic returns Noto Naskh Arabic.
func Arabic() []byte { return arabic }

// Devanagari returns Noto Sans Devanagari.
func Devanagari() []byte { return devanagari }

// Tamil returns Noto Sans Tamil.
func Tamil() []byte { return tamil }

// Thai returns Noto Sans Thai.
func Thai() []byte { return thai }

// Sinhala returns Noto Sans Sinhala.
func Sinhala() []byte { return sinhala }

// Khmer returns Noto Sans Khmer.
func Khmer() []byte { return khmer }

// Unshapable returns Noto Sans Devanagari with its GSUB table renamed: a
// font that has the letters of a script and not the tables to set it.
func Unshapable() []byte {
	out := bytes.Clone(devanagari)
	for i := range int(binary.BigEndian.Uint16(out[4:])) {
		if tag := out[12+16*i:][:4]; string(tag) == "GSUB" {
			copy(tag, "XSUB")
		}
	}
	return out
}

// Without returns the font file data with the characters taken out of its
// character map: a font that lacks them.
func Without(data []byte, missing ...rune) []byte {
	f, err := font.Parse(data)
	if err != nil {
		panic(err)
	}
	// A format 12 subtable of the characters left: groups of characters that
	// follow each other with glyphs that do.
	var groups [][3]uint32
	for r := rune(1); r <= 0x2ffff; r++ {
		gid, ok := f.Glyph(r)
		if !ok || slices.Contains(missing, r) {
			continue
		}
		c, g := uint32(r), uint32(gid)
		if n := len(groups); n > 0 && groups[n-1][1] == c-1 && groups[n-1][2]+c-groups[n-1][0] == g {
			groups[n-1][1] = c
			continue
		}
		groups = append(groups, [3]uint32{c, c, g})
	}
	be := binary.BigEndian
	cmap := []byte{0, 0, 0, 1, 0, 3, 0, 10, 0, 0, 0, 12, 0, 12, 0, 0}
	cmap = be.AppendUint32(cmap, uint32(16+12*len(groups)))
	cmap = be.AppendUint32(cmap, 0)
	cmap = be.AppendUint32(cmap, uint32(len(groups)))
	for _, g := range groups {
		for _, v := range g {
			cmap = be.AppendUint32(cmap, v)
		}
	}
	// The file anew with that table, its checksums left as they were, which
	// nothing here reads.
	n := int(be.Uint16(data[4:]))
	out := bytes.Clone(data[:12+16*n])
	for i := range n {
		rec := out[12+16*i:]
		off, length := be.Uint32(rec[8:]), be.Uint32(rec[12:])
		table := data[off : off+length]
		if string(rec[:4]) == "cmap" {
			table = cmap
		}
		be.PutUint32(rec[8:], uint32(len(out)))
		be.PutUint32(rec[12:], uint32(len(table)))
		out = append(out, table...)
		out = append(out, make([]byte, -len(out)&3)...)
	}
	return out
}

// Myanmar returns Noto Sans Myanmar.
func Myanmar() []byte { return myanmar }
