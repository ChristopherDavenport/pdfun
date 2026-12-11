package xref

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

// The object syntax this package needs: what trailers and cross-reference
// stream dictionaries hold (ISO 32000-2, 7.3).

// Ref is an indirect reference.
type Ref struct {
	Num uint32
	Gen uint16
}

// Name is a name object, without the solidus and with #xx decoded.
type Name string

// String is a string object's bytes.
type String []byte

// Dict is a dictionary object.
type Dict map[Name]any

// Array is an array object.
type Array []any

// Int returns d[k] as an integer.
func (d Dict) Int(k Name) (int64, bool) {
	v, ok := d[k].(int64)
	return v, ok
}

const maxNesting = 32

var errSyntax = errors.New("PDF syntax error")

type lexer struct {
	b   []byte
	pos int
}

func isSpace(c byte) bool {
	return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '
}

func isDelim(c byte) bool {
	return bytes.IndexByte([]byte("()<>[]{}/%"), c) >= 0
}

func (l *lexer) skip() {
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		switch {
		case isSpace(c):
			l.pos++
		case c == '%':
			for l.pos < len(l.b) && l.b[l.pos] != '\n' && l.b[l.pos] != '\r' {
				l.pos++
			}
		default:
			return
		}
	}
}

// word reads a run of regular characters.
func (l *lexer) word() string {
	start := l.pos
	for l.pos < len(l.b) && !isSpace(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
		l.pos++
	}
	return string(l.b[start:l.pos])
}

// keyword reports whether the next token is the keyword kw, and consumes it.
func (l *lexer) keyword(kw string) bool {
	l.skip()
	save := l.pos
	if l.word() == kw {
		return true
	}
	l.pos = save
	return false
}

func (l *lexer) uint() (int64, bool) {
	l.skip()
	save := l.pos
	w := l.word()
	n, err := strconv.ParseInt(w, 10, 64)
	if err != nil || n < 0 || w[0] == '+' || w[0] == '-' {
		l.pos = save
		return 0, false
	}
	return n, true
}

// object reads one object. References "n g R" are read as Ref.
func (l *lexer) object(depth int) (any, error) {
	if depth > maxNesting {
		return nil, fmt.Errorf("%w: nested too deeply", errSyntax)
	}
	l.skip()
	if l.pos >= len(l.b) {
		return nil, fmt.Errorf("%w: unexpected end", errSyntax)
	}
	switch c := l.b[l.pos]; {
	case c == '/':
		l.pos++
		return l.name()
	case c == '(':
		l.pos++
		return l.literal()
	case c == '<' && l.pos+1 < len(l.b) && l.b[l.pos+1] == '<':
		l.pos += 2
		return l.dict(depth)
	case c == '<':
		l.pos++
		end := bytes.IndexByte(l.b[l.pos:], '>')
		if end < 0 {
			return nil, fmt.Errorf("%w: unterminated hex string", errSyntax)
		}
		h := bytes.Map(func(r rune) rune {
			if r < 0x80 && isSpace(byte(r)) {
				return -1
			}
			return r
		}, l.b[l.pos:l.pos+end])
		l.pos += end + 1
		if len(h)%2 == 1 {
			h = append(h, '0')
		}
		s := make([]byte, hex.DecodedLen(len(h)))
		if _, err := hex.Decode(s, h); err != nil {
			return nil, fmt.Errorf("%w: hex string: %v", errSyntax, err)
		}
		return String(s), nil
	case c == '[':
		l.pos++
		var a Array
		for {
			l.skip()
			if l.pos < len(l.b) && l.b[l.pos] == ']' {
				l.pos++
				return a, nil
			}
			v, err := l.object(depth + 1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
	case isDelim(c):
		return nil, fmt.Errorf("%w: unexpected %q", errSyntax, c)
	}
	// A number, a reference, or a keyword.
	save := l.pos
	if n, ok := l.uint(); ok {
		after := l.pos
		if g, ok := l.uint(); ok && l.keyword("R") {
			if n > 1<<32-1 || g > 65535 {
				return nil, fmt.Errorf("%w: reference %d %d out of range", errSyntax, n, g)
			}
			return Ref{uint32(n), uint16(g)}, nil
		}
		l.pos = after
		return n, nil
	}
	l.pos = save
	w := l.word()
	switch w {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	case "":
		return nil, fmt.Errorf("%w: empty token", errSyntax)
	}
	if n, err := strconv.ParseInt(w, 10, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(w, 64); err == nil {
		return f, nil
	}
	return nil, fmt.Errorf("%w: unexpected keyword %q", errSyntax, w)
}

func (l *lexer) name() (Name, error) {
	w := l.word()
	var out []byte
	for i := 0; i < len(w); i++ {
		if w[i] == '#' && i+2 < len(w) {
			v, err := strconv.ParseUint(w[i+1:i+3], 16, 8)
			if err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, w[i])
	}
	return Name(out), nil
}

func (l *lexer) literal() (String, error) {
	var s []byte
	depth := 1
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		l.pos++
		switch c {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return s, nil
			}
		case '\\':
			if l.pos >= len(l.b) {
				return nil, fmt.Errorf("%w: unterminated string", errSyntax)
			}
			e := l.b[l.pos]
			l.pos++
			switch e {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case '\r':
				if l.pos < len(l.b) && l.b[l.pos] == '\n' {
					l.pos++
				}
				continue
			case '\n':
				continue
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && l.pos < len(l.b) && l.b[l.pos] >= '0' && l.b[l.pos] <= '7'; k++ {
						v = v*8 + int(l.b[l.pos]-'0')
						l.pos++
					}
					c = byte(v)
				} else {
					c = e
				}
			}
		}
		s = append(s, c)
	}
	return nil, fmt.Errorf("%w: unterminated string", errSyntax)
}

func (l *lexer) dict(depth int) (Dict, error) {
	d := Dict{}
	for {
		l.skip()
		if l.pos+1 < len(l.b) && l.b[l.pos] == '>' && l.b[l.pos+1] == '>' {
			l.pos += 2
			return d, nil
		}
		if l.pos >= len(l.b) || l.b[l.pos] != '/' {
			return nil, fmt.Errorf("%w: dictionary key is not a name", errSyntax)
		}
		l.pos++
		k, err := l.name()
		if err != nil {
			return nil, err
		}
		v, err := l.object(depth + 1)
		if err != nil {
			return nil, err
		}
		if v != nil {
			d[k] = v
		}
	}
}

// AppendObject appends v in PDF syntax. Strings are written in hex.
func AppendObject(dst []byte, v any) []byte {
	switch v := v.(type) {
	case nil:
		return append(dst, "null"...)
	case bool:
		return strconv.AppendBool(dst, v)
	case int64:
		return strconv.AppendInt(dst, v, 10)
	case float64:
		return strconv.AppendFloat(dst, v, 'f', -1, 64)
	case Name:
		dst = append(dst, '/')
		for i := 0; i < len(v); i++ {
			c := v[i]
			if c < 0x21 || c > 0x7e || isDelim(c) || c == '#' {
				dst = fmt.Appendf(dst, "#%02X", c)
			} else {
				dst = append(dst, c)
			}
		}
		return dst
	case String:
		dst = append(dst, '<')
		dst = hex.AppendEncode(dst, v)
		return append(dst, '>')
	case Ref:
		return fmt.Appendf(dst, "%d %d R", v.Num, v.Gen)
	case Array:
		dst = append(dst, '[')
		for i, x := range v {
			if i > 0 {
				dst = append(dst, ' ')
			}
			dst = AppendObject(dst, x)
		}
		return append(dst, ']')
	case Dict:
		dst = append(dst, "<<"...)
		for _, k := range slices.Sorted(maps.Keys(v)) {
			dst = AppendObject(dst, k)
			dst = append(dst, ' ')
			dst = AppendObject(dst, v[k])
		}
		return append(dst, ">>"...)
	}
	panic(fmt.Sprintf("xref: cannot write %T", v))
}
