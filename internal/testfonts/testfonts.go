// Package testfonts holds the fonts that tests of complex scripts use: the
// Noto fonts listed with their sources and licence in README.md. It is for
// tests only.
package testfonts

import (
	"bytes"
	_ "embed"
	"encoding/binary"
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

// Myanmar returns Noto Sans Myanmar.
func Myanmar() []byte { return myanmar }
