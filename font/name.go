package font

import (
	"errors"
	"strings"
	"unicode/utf16"
)

const (
	postScriptNameID = 6
	maxNameLen       = 63 // OpenType's limit for a PostScript name
	fallbackName     = "Font"
	// A font names itself in a few records, once for a platform and language.
	// What a damaged one can have this package decode, for each font of a
	// collection, is bounded: so many records, and so many bytes of each,
	// which is twice what the longest name takes.
	maxNameRecords = 32
	maxNameBytes   = 256
)

// readName finds the PostScript name in the name table: the first Windows or
// Unicode record that leaves a name, else the first Macintosh Roman one. A
// font need not have the table, and a record whose string lies outside it is
// passed over, as are those after maxNameRecords.
func (f *Font) readName(d directory) error {
	f.name = fallbackName
	if !d.has("name") {
		return nil
	}
	b, err := d.required("name", 6)
	if err != nil {
		return err
	}
	count, storage := int(be16(b, 2)), int(be16(b, 4))
	if len(b) < 6+12*count {
		return errors.New("font: name: table too short")
	}
	mac, tried := "", 0
	for i := range count {
		rec := 6 + 12*i
		if be16(b, rec+6) != postScriptNameID {
			continue
		}
		start := storage + int(be16(b, rec+10))
		stop := start + int(be16(b, rec+8))
		if stop > len(b) {
			continue
		}
		if tried++; tried > maxNameRecords {
			break
		}
		stop = min(stop, start+maxNameBytes)
		name, isMac := decodeName(be16(b, rec), be16(b, rec+2), b[start:stop])
		switch {
		case name == "":
		case !isMac:
			f.name = name
			return nil
		case mac == "":
			mac = name
		}
	}
	if mac != "" {
		f.name = mac
	}
	return nil
}

// decodeName decodes the string of a name record by its platform and
// encoding and reduces it to a PDF name. It returns "" for an encoding it
// does not read.
func decodeName(platform, encoding uint16, b []byte) (name string, mac bool) {
	switch {
	case platform == 0, platform == 3 && (encoding == 1 || encoding == 10):
		units := make([]uint16, len(b)/2)
		for i := range units {
			units[i] = be16(b, 2*i)
		}
		return pdfName(utf16.Decode(units)), false
	case platform == 1 && encoding == 0:
		// Macintosh Roman is ASCII below 0x80, and its other characters
		// have no place in the name: they decode to themselves here only
		// to be dropped.
		runes := make([]rune, len(b))
		for i, c := range b {
			runes[i] = rune(c)
		}
		return pdfName(runes), true
	}
	return "", false
}

// pdfName keeps the characters of s that a PDF name holds without an escape,
// up to maxNameLen of them.
func pdfName(s []rune) string {
	var sb strings.Builder
	for _, r := range s {
		if sb.Len() == maxNameLen {
			break
		}
		if nameRune(r) {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// nameRune reports whether r stays in a name: an ASCII letter or digit, or
// one of '-', '_', '+' and '.'.
func nameRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return r == '-' || r == '_' || r == '+' || r == '.'
}
