package pdftest

import (
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

// Copied returns what the glyphs and marked content of a line stand for, left
// to right: the /ActualText of marked content, else what the font's ToUnicode
// map gives each glyph.
func Copied(t testing.TB, content, toUnicode string) string {
	t.Helper()
	decode := func(digits string) string {
		b, err := hex.DecodeString(strings.TrimPrefix(digits, "FEFF"))
		if err != nil || len(b)%2 != 0 {
			t.Fatalf("%q is not UTF-16", digits)
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
		return string(utf16.Decode(u))
	}
	glyphs := map[string]string{}
	for _, m := range regexp.MustCompile(`<([0-9A-F]{4})> <([0-9A-F]+)>`).FindAllStringSubmatch(toUnicode, -1) {
		glyphs[strings.ToLower(m[1])] = decode(m[2])
	}
	var out strings.Builder
	marked := false
	for _, m := range regexp.MustCompile(`/ActualText <([0-9A-F]+)>|<([0-9a-f]+)>|EMC`).FindAllStringSubmatch(content, -1) {
		switch {
		case m[1] != "":
			out.WriteString(decode(m[1]))
			marked = true
		case m[0] == "EMC":
			marked = false
		case !marked:
			for i := 0; i+4 <= len(m[2]); i += 4 {
				out.WriteString(glyphs[m[2][i:i+4]])
			}
		}
	}
	return out.String()
}
