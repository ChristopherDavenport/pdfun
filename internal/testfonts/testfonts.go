// Package testfonts holds the fonts that tests of complex scripts and of CFF
// outlines use: the Noto fonts listed with their sources and licence in
// README.md. It is for tests only.
package testfonts

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"slices"

	"github.com/ChristopherDavenport/pdfun/font"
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
	//go:embed NotoSansHebrew-Regular.otf
	hebrewCFF []byte
	//go:embed NotoSansCJKjp-Regular-subset.otf
	cjk []byte
)

// Hebrew returns Noto Sans Hebrew. Like the others' it is not to be changed.
func Hebrew() []byte { return hebrew }

// HebrewCFF returns Noto Sans Hebrew with CFF outlines, not CID-keyed.
func HebrewCFF() []byte { return hebrewCFF }

// CJK returns a cut of Noto Sans CJK JP: CFF outlines, CID-keyed, with kana,
// some Han characters and Hangul syllables, punctuation and ASCII.
func CJK() []byte { return cjk }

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
// character map: a font that lacks them. Its glyphs and tables are otherwise
// the same.
func Without(data []byte, missing ...rune) []byte {
	f := parse(data)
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
	return replace(data, "cmap", cmap)
}

// Substituting returns the font file data with a GSUB table of one rule, which
// puts the glyph numbered to in the place of the glyph of from, in every
// script. A to of 0, or of a number the font has no glyph for, makes a font
// that is wrong.
func Substituting(data []byte, from rune, to uint16) []byte {
	gid, ok := parse(data).Glyph(from)
	if !ok {
		panic("testfonts: no glyph to substitute")
	}
	var gsub []byte
	add := func(values ...uint16) {
		for _, v := range values {
			gsub = binary.BigEndian.AppendUint16(gsub, v)
		}
	}
	tag := func(t string) { gsub = append(gsub, t...) }
	add(1, 0, 10, 30, 44) // version, and where the three lists are
	add(1)                // ScriptList
	tag("DFLT")
	add(8, 4, 0, 0, 0xffff, 1, 0) // Script, then its default LangSys
	add(1)                        // FeatureList
	tag("ccmp")
	add(8, 0, 1, 0)        // Feature: lookup 0
	add(1, 4, 1, 0, 1, 8)  // LookupList, and a Lookup of single substitution
	add(2, 8, 1, to)       // format 2, its Coverage at 8
	add(1, 1, uint16(gid)) // Coverage
	return replace(data, "GSUB", gsub)
}

func parse(data []byte) *font.Font {
	f, err := font.Parse(data)
	if err != nil {
		panic(err)
	}
	return f
}

// replace returns the font file with the table of that tag replaced, the
// checksums left as they were, which nothing here reads.
func replace(data []byte, tag string, table []byte) []byte {
	be := binary.BigEndian
	n := int(be.Uint16(data[4:]))
	out := bytes.Clone(data[:12+16*n])
	for i := range n {
		rec := out[12+16*i:]
		off, length := be.Uint32(rec[8:]), be.Uint32(rec[12:])
		t := data[off : off+length]
		if string(rec[:4]) == tag {
			t = table
		}
		be.PutUint32(rec[8:], uint32(len(out)))
		be.PutUint32(rec[12:], uint32(len(t)))
		out = append(out, t...)
		out = append(out, make([]byte, -len(out)&3)...)
	}
	return out
}

// Myanmar returns Noto Sans Myanmar.
func Myanmar() []byte { return myanmar }
