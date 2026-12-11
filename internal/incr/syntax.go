package incr

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf16"

	"github.com/digitorus/pdf"
)

// maxDepth bounds the nesting of direct objects copied by AppendValue.
const maxDepth = 32

// AppendName appends name as a PDF name object, escaping with #xx every byte
// that is not a regular character (ISO 32000-2, 7.3.5).
func AppendName(dst []byte, name string) []byte {
	dst = append(dst, '/')
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x21 || c > 0x7e || isDelimiter(c) || c == '#' {
			dst = append(dst, '#', hexDigit(c>>4), hexDigit(c&0xf))
			continue
		}
		dst = append(dst, c)
	}
	return dst
}

// AppendString appends s as a hexadecimal string, which round-trips any
// bytes exactly.
func AppendString(dst []byte, s string) []byte {
	dst = append(dst, '<')
	dst = hex.AppendEncode(dst, []byte(s))
	return append(dst, '>')
}

// AppendText appends s as a text string (ISO 32000-2, 7.9.2.2): as is when
// it is printable ASCII, else UTF-16BE with a byte order mark. A reader
// takes other bytes for PDFDocEncoding, so UTF-8 must not be written.
func AppendText(dst []byte, s string) []byte {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			ascii = false
			break
		}
	}
	if ascii {
		return AppendString(dst, s)
	}
	u := []byte{0xfe, 0xff}
	for _, r := range utf16.Encode([]rune(s)) {
		u = append(u, byte(r>>8), byte(r))
	}
	return AppendString(dst, string(u))
}

// AppendRef appends an indirect reference.
func AppendRef(dst []byte, p pdf.Ptr) []byte {
	return fmt.Appendf(dst, "%d %d R", p.GetID(), p.GetGen())
}

// AppendValue appends v, a value read from the object self, in PDF syntax.
// Values that were indirect references in self are written as references;
// direct dictionaries and arrays are written out in full. Streams cannot be
// direct and are refused.
//
// A reference to an object that does not exist reads, and is written, as
// null, which is what it means (ISO 32000-2, 7.3.10). Objects that exist but
// that the reader cannot see, as in hybrid files, are kept out by Open.
func AppendValue(dst []byte, v pdf.Value, self pdf.Ptr) ([]byte, error) {
	return appendValue(dst, v, self, 0, nil)
}

// appendValue appends v, which was read from the value whose printed
// length within gives, at depth below the value the caller named.
func appendValue(dst []byte, v pdf.Value, self pdf.Ptr, depth int, within func() int) ([]byte, error) {
	if err := v.Err(); err != nil {
		return nil, err
	}
	if depth > 0 {
		p := v.GetPtr()
		if p.GetID() != 0 && p != self {
			return AppendRef(dst, p), nil
		}
		// What is left is a direct object of self, or a reference in self
		// to self, such as the destination of a link on its own page. The
		// reader gives both the same pointer. Printed, with references
		// kept as such, a direct object is shorter than what holds it,
		// and self is not shorter than any part of itself.
		switch v.Kind() {
		case pdf.Stream:
			return AppendRef(dst, self), nil
		case pdf.Dict, pdf.Array:
			if p == self && within != nil && len(v.String()) >= within() {
				return AppendRef(dst, self), nil
			}
		}
	}
	if depth > maxDepth {
		return nil, fmt.Errorf("objects nested deeper than %d, or a reference to object %d itself", maxDepth, self.GetID())
	}
	switch v.Kind() {
	case pdf.Null:
		return append(dst, "null"...), nil
	case pdf.Bool:
		return strconv.AppendBool(dst, v.Bool()), nil
	case pdf.Integer:
		return strconv.AppendInt(dst, v.Int64(), 10), nil
	case pdf.Real:
		// PDF has no exponent notation.
		return strconv.AppendFloat(dst, v.Float64(), 'f', -1, 64), nil
	case pdf.String:
		return AppendString(dst, v.RawString()), nil
	case pdf.Name:
		return AppendName(dst, v.Name()), nil
	case pdf.Array:
		dst = append(dst, '[')
		size := printed(v)
		for i := range v.Len() {
			if i > 0 {
				dst = append(dst, ' ')
			}
			var err error
			if dst, err = appendValue(dst, v.Index(i), self, depth+1, size); err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
		}
		return append(dst, ']'), nil
	case pdf.Dict:
		dst = append(dst, "<<"...)
		size := printed(v)
		for _, k := range v.Keys() {
			dst = AppendName(dst, k)
			dst = append(dst, ' ')
			var err error
			if dst, err = appendValue(dst, v.Key(k), self, depth+1, size); err != nil {
				return nil, fmt.Errorf("/%s: %w", k, err)
			}
		}
		return append(dst, ">>"...), nil
	case pdf.Stream:
		return nil, errors.New("a stream cannot be a direct object")
	default:
		return nil, fmt.Errorf("unexpected object kind %v", v.Kind())
	}
}

// printed returns a function that gives the length of v as the reader
// prints it, references kept as such; it is worked out when first asked
// for.
func printed(v pdf.Value) func() int {
	n := -1
	return func() int {
		if n < 0 {
			n = len(v.String())
		}
		return n
	}
}

// AppendDictEntries appends the entries of the dictionary v, read from the
// object self, without the enclosing << >>, skipping the keys in skip. It
// lets a caller copy a dictionary and add or replace entries.
func AppendDictEntries(dst []byte, v pdf.Value, self pdf.Ptr, skip ...string) ([]byte, error) {
	if v.Kind() != pdf.Dict {
		return nil, fmt.Errorf("object %d is %v, not a dictionary", self.GetID(), v.Kind())
	}
	size := printed(v)
	for _, k := range v.Keys() {
		if slices.Contains(skip, k) {
			continue
		}
		dst = AppendName(dst, k)
		dst = append(dst, ' ')
		var err error
		if dst, err = appendValue(dst, v.Key(k), self, 1, size); err != nil {
			return nil, fmt.Errorf("/%s: %w", k, err)
		}
		dst = append(dst, '\n')
	}
	return dst, nil
}

// StreamBody returns the body of a stream object with the given dictionary
// entries (without << >> and without /Length) and data, stored unfiltered
// unless the entries name a filter the data is already encoded with.
func StreamBody(entries []byte, data []byte) []byte {
	b := make([]byte, 0, len(entries)+len(data)+48)
	b = append(b, "<<"...)
	b = append(b, entries...)
	b = fmt.Appendf(b, "/Length %d>>\nstream\n", len(data))
	b = append(b, data...)
	return append(b, "\nendstream"...)
}

func isDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func hexDigit(n byte) byte { return "0123456789ABCDEF"[n] }
