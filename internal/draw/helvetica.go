package draw

import "fmt"

// Helvetica is the font of text without a font of its own: a standard font
// that viewers supply, so nothing is embedded, and only the characters of
// Windows-1252 can be shown.

// cp1252 are the characters Windows-1252 has at 0x80 to 0x9F.
var cp1252 = map[rune]byte{
	'\u20ac': 0x80, '\u201a': 0x82, '\u0192': 0x83, '\u201e': 0x84, '\u2026': 0x85, '\u2020': 0x86, '\u2021': 0x87,
	'\u02c6': 0x88, '\u2030': 0x89, '\u0160': 0x8a, '\u2039': 0x8b, '\u0152': 0x8c, '\u017d': 0x8e,
	'\u2018': 0x91, '\u2019': 0x92, '\u201c': 0x93, '\u201d': 0x94, '\u2022': 0x95, '\u2013': 0x96, '\u2014': 0x97,
	'\u02dc': 0x98, '\u2122': 0x99, '\u0161': 0x9a, '\u203a': 0x9b, '\u0153': 0x9c, '\u017e': 0x9e, '\u0178': 0x9f,
}

// winAnsi returns the code of r in Windows-1252, which /WinAnsiEncoding
// is.
func winAnsi(r rune) (byte, bool) {
	if r >= 0x20 && r <= 0x7e || r >= 0xa0 && r <= 0xff {
		return byte(r), true
	}
	c, ok := cp1252[r]
	return c, ok
}

// winAnsiRune returns the character of the Windows-1252 code c.
func winAnsiRune(c byte) rune {
	if c >= 0x80 && c <= 0x9f {
		for r, code := range cp1252 {
			if code == c {
				return r
			}
		}
	}
	return rune(c)
}

// helvetica are the widths of Helvetica's glyphs for 0x20 to 0x7E, in
// thousandths of the font size (Adobe's Helvetica.afm).
var helvetica = [...]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, // space to /
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, // 0 to ?
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, // @ to O
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, // P to _
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, // ` to o
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, // p to ~
}

// latin1 are the letters of 0xC0 to 0xFF by an ASCII letter of the same
// width, which is not always their base letter; a space stands for the
// others.
const latin1 = "AAAAAA CEEEEIIIIDNOOOOO OUUUUYPTaaaaaa ceeeeIIIIonooooo Tuuuuyby"

// helveticaWidth returns the width of a Windows-1252 character in
// Helvetica, or a width no glyph exceeds for those not in the tables, so
// that text fitted by it fits.
func helveticaWidth(c byte) int {
	switch {
	case c >= 0x20 && c <= 0x7e:
		return helvetica[c-0x20]
	case c >= 0xc0:
		if l := latin1[c-0xc0]; l != ' ' {
			return helvetica[l-0x20]
		}
	}
	return 1000
}

// Helvetica's ascent and descent, in thousandths of its size.
const helveticaAscent, helveticaDescent = 718, -207

// helveticaFont is the font dictionary.
const helveticaFont = "<</Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding>>"

// errNoGlyph is the error for a character no font of the text can show.
func errNoGlyph(r rune) error {
	return fmt.Errorf("no font of the text can show %q (%U)", r, r)
}
