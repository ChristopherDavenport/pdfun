// Package xref reads the whole cross-reference chain of a PDF file: classic
// tables, cross-reference streams, hybrid-reference sections (a table whose
// trailer names a stream with /XRefStm), and chains that mix the forms.
//
// github.com/digitorus/pdf, the parser pdfsign uses, follows /Prev only
// through sections of one form and ignores /XRefStm, so in such files it
// cannot see some objects and reads references to them as null. Open gives
// it a view of the file in which it sees every object: the file's bytes
// followed by one synthetic cross-reference stream listing them all. The
// view is for reading only; updates are written against the real file.
package xref

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"

	"github.com/digitorus/pdf"
)

// ErrEncrypted is returned for encrypted files.
var ErrEncrypted = errors.New("encrypted PDFs are not supported")

// Form is the form of a cross-reference section.
type Form int

const (
	Table  Form = iota + 1 // a classic table and trailer
	Stream                 // a cross-reference stream (PDF 1.5)
)

func (f Form) String() string {
	switch f {
	case Table:
		return "table"
	case Stream:
		return "stream"
	}
	return fmt.Sprintf("Form(%d)", int(f))
}

// Entry is where an object is.
type Entry struct {
	Type   uint8  // 0 free, 1 at Offset, 2 in object stream Stream at Index
	Offset int64  // type 1
	Gen    uint16 // type 1
	Stream uint32 // type 2
	Index  uint32 // type 2
}

// Section is one cross-reference section of the chain.
type Section struct {
	Offset  int64
	Form    Form
	Hybrid  bool // a table whose trailer has /XRefStm
	Trailer Dict // the trailer, or the stream's dictionary
}

// Chain is a file's cross-reference information.
type Chain struct {
	Sections []Section // newest first
	Entries  map[uint32]Entry
	Size     int64 // the newest /Size, at least one more than any object
}

// Last returns the newest section, which an update chains to with /Prev.
func (c *Chain) Last() Section { return c.Sections[0] }

// Trailer returns the newest trailer.
func (c *Chain) Trailer() Dict { return c.Sections[0].Trailer }

// Plain reports whether digitorus/pdf can read the chain as it is: one form
// throughout, and no hybrid section.
func (c *Chain) Plain() bool {
	for _, s := range c.Sections {
		if s.Hybrid || s.Form != c.Sections[0].Form {
			return false
		}
	}
	return true
}

const (
	maxSections = 1024
	maxObjects  = 8388607 // ISO 32000-2, Annex C
	maxXrefData = 64 << 20
)

// Read reads the cross-reference chain of the PDF file src of the given
// size.
func Read(src io.ReaderAt, size int64) (*Chain, error) {
	start, err := startxref(src, size)
	if err != nil {
		return nil, err
	}
	c := &Chain{Entries: map[uint32]Entry{}}
	seen := map[int64]bool{}
	for off := start; ; {
		if len(c.Sections) >= maxSections {
			return nil, errors.New("too many cross-reference sections")
		}
		if seen[off] {
			return nil, errors.New("cross-reference /Prev loop")
		}
		seen[off] = true
		sec, local, err := readSection(src, size, off)
		if err != nil {
			return nil, fmt.Errorf("cross-reference section at %d: %w", off, err)
		}
		c.Sections = append(c.Sections, sec)
		for n, e := range local { // newer sections win
			if _, ok := c.Entries[n]; !ok {
				c.Entries[n] = e
			}
		}
		if _, ok := sec.Trailer["Encrypt"]; ok {
			return nil, ErrEncrypted
		}
		prev, ok := sec.Trailer.Int("Prev")
		if !ok {
			break
		}
		off = prev
	}
	c.Size, _ = c.Trailer().Int("Size")
	for n := range c.Entries {
		c.Size = max(c.Size, int64(n)+1)
	}
	if c.Size > maxObjects+1 {
		return nil, fmt.Errorf("/Size %d over the limit", c.Size)
	}
	if _, ok := c.Trailer()["Root"].(Ref); !ok {
		return nil, errors.New("trailer has no /Root reference")
	}
	return c, nil
}

// startxref returns the offset the last startxref gives.
func startxref(src io.ReaderAt, size int64) (int64, error) {
	tail := make([]byte, min(size, 2048))
	if _, err := src.ReadAt(tail, size-int64(len(tail))); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	i := bytes.LastIndex(tail, []byte("startxref"))
	if i < 0 {
		return 0, errors.New("no startxref")
	}
	l := lexer{b: tail, pos: i + len("startxref")}
	off, ok := l.uint()
	if !ok || off >= size {
		return 0, errors.New("startxref offset missing or outside the file")
	}
	return off, nil
}

// window reads up to n bytes at off.
func window(src io.ReaderAt, size, off int64, n int) ([]byte, error) {
	if off < 0 || off >= size {
		return nil, fmt.Errorf("offset %d outside the file", off)
	}
	b := make([]byte, min(int64(n), size-off))
	k, err := src.ReadAt(b, off)
	if k == 0 && err != nil {
		return nil, err
	}
	return b[:k], nil
}

func readSection(src io.ReaderAt, size, off int64) (Section, map[uint32]Entry, error) {
	head, err := window(src, size, off, 16)
	if err != nil {
		return Section{}, nil, err
	}
	if bytes.HasPrefix(bytes.TrimLeft(head, "\x00\t\n\f\r "), []byte("xref")) {
		return readTable(src, size, off)
	}
	sec := Section{Offset: off, Form: Stream}
	d, entries, err := readStream(src, size, off)
	sec.Trailer = d
	return sec, entries, err
}

// readTable reads a classic section. It reads 1 MiB after off, and more,
// up to maxXrefData, when the table and trailer do not fit.
func readTable(src io.ReaderAt, size, off int64) (Section, map[uint32]Entry, error) {
	for n := 1 << 20; ; n *= 4 {
		b, err := window(src, size, off, n)
		if err != nil {
			return Section{}, nil, err
		}
		sec, entries, err := parseTable(b, off)
		whole := len(b) < n || n >= maxXrefData
		if err == nil || whole {
			if err != nil {
				return sec, nil, err
			}
			if sec.Hybrid {
				x, _ := sec.Trailer.Int("XRefStm")
				_, extra, err := readStream(src, size, x)
				if err != nil {
					return sec, nil, fmt.Errorf("/XRefStm at %d: %w", x, err)
				}
				// The stream supplies what the table leaves free or out
				// (ISO 32000-2, 7.5.8.4).
				for n, e := range extra {
					if cur, ok := entries[n]; !ok || cur.Type == 0 {
						entries[n] = e
					}
				}
			}
			return sec, entries, nil
		}
	}
}

func parseTable(b []byte, off int64) (Section, map[uint32]Entry, error) {
	sec := Section{Offset: off, Form: Table}
	entries := map[uint32]Entry{}
	l := lexer{b: b}
	l.keyword("xref")
	for !l.keyword("trailer") {
		first, ok1 := l.uint()
		n, ok2 := l.uint()
		if !ok1 || !ok2 {
			return sec, nil, errors.New("malformed table")
		}
		if first+n > maxObjects+1 {
			return sec, nil, errors.New("table lists objects over the limit")
		}
		for i := range n {
			o, ok1 := l.uint()
			g, ok2 := l.uint()
			l.skip()
			kind := l.word()
			if !ok1 || !ok2 || (kind != "n" && kind != "f") || g > 65535 {
				return sec, nil, errors.New("malformed table entry")
			}
			num := uint32(first + i)
			if _, dup := entries[num]; dup {
				continue
			}
			if kind == "n" && o > 0 { // offset 0 is the header: treated as free, as readers do
				entries[num] = Entry{Type: 1, Offset: o, Gen: uint16(g)}
			} else {
				entries[num] = Entry{Type: 0}
			}
		}
	}
	t, err := l.object(0)
	if err != nil {
		return sec, nil, fmt.Errorf("trailer: %w", err)
	}
	d, ok := t.(Dict)
	if !ok {
		return sec, nil, errors.New("trailer is not a dictionary")
	}
	sec.Trailer = d
	_, sec.Hybrid = d.Int("XRefStm")
	return sec, entries, nil
}

// readStream reads the cross-reference stream object at off.
func readStream(src io.ReaderAt, size, off int64) (Dict, map[uint32]Entry, error) {
	b, err := window(src, size, off, 4096)
	if err != nil {
		return nil, nil, err
	}
	l := lexer{b: b}
	_, ok1 := l.uint()
	_, ok2 := l.uint()
	if !ok1 || !ok2 || !l.keyword("obj") {
		return nil, nil, errors.New("no object header")
	}
	v, err := l.object(0)
	if err != nil {
		return nil, nil, err
	}
	d, ok := v.(Dict)
	if !ok || d["Type"] != Name("XRef") {
		return nil, nil, errors.New("not a cross-reference stream")
	}
	if !l.keyword("stream") {
		return nil, nil, errors.New("no stream keyword")
	}
	if l.pos < len(b) && b[l.pos] == '\r' {
		l.pos++
	}
	if l.pos < len(b) && b[l.pos] == '\n' {
		l.pos++
	}
	length, ok := d.Int("Length")
	if !ok || length < 0 || length > maxXrefData {
		return nil, nil, errors.New("/Length missing, indirect or too large")
	}
	raw := make([]byte, length)
	if n, err := src.ReadAt(raw, off+int64(l.pos)); int64(n) != length {
		return nil, nil, fmt.Errorf("stream data: %w", err)
	}
	data, err := decode(d, raw)
	if err != nil {
		return nil, nil, err
	}
	entries, err := parseStreamEntries(d, data)
	return d, entries, err
}

func decode(d Dict, raw []byte) ([]byte, error) {
	var filter Name
	var parms Dict
	switch f := d["Filter"].(type) {
	case nil:
		return raw, nil
	case Name:
		filter = f
		parms, _ = d["DecodeParms"].(Dict)
	case Array:
		if len(f) != 1 {
			return nil, fmt.Errorf("unsupported filter chain %v", f)
		}
		filter, _ = f[0].(Name)
		if p, ok := d["DecodeParms"].(Array); ok && len(p) == 1 {
			parms, _ = p[0].(Dict)
		}
	}
	if filter != "FlateDecode" {
		return nil, fmt.Errorf("unsupported filter %q", filter)
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxXrefData+1))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if len(out) > maxXrefData {
		return nil, errors.New("cross-reference stream too large")
	}
	pred, _ := parms.Int("Predictor")
	if pred < 10 {
		if pred > 1 {
			return nil, fmt.Errorf("unsupported predictor %d", pred)
		}
		return out, nil
	}
	cols, ok := parms.Int("Columns")
	if !ok {
		cols = 1
	}
	return unpredictPNG(out, int(cols))
}

// unpredictPNG reverses PNG predictors for 8-bit, one-colour rows.
func unpredictPNG(data []byte, cols int) ([]byte, error) {
	if cols <= 0 || cols > 1<<16 {
		return nil, fmt.Errorf("bad /Columns %d", cols)
	}
	row := cols + 1
	if len(data)%row != 0 {
		return nil, errors.New("predicted data is not whole rows")
	}
	out := make([]byte, 0, len(data)/row*cols)
	prev := make([]byte, cols)
	for i := 0; i < len(data); i += row {
		cur := bytes.Clone(data[i+1 : i+row])
		for j := range cur {
			var left, up, ul byte
			if j > 0 {
				left, ul = cur[j-1], prev[j-1]
			}
			up = prev[j]
			switch data[i] {
			case 0:
			case 1:
				cur[j] += left
			case 2:
				cur[j] += up
			case 3:
				cur[j] += byte((int(left) + int(up)) / 2)
			case 4:
				cur[j] += paeth(left, up, ul)
			default:
				return nil, fmt.Errorf("bad PNG filter type %d", data[i])
			}
		}
		out = append(out, cur...)
		prev = cur
	}
	return out, nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func parseStreamEntries(d Dict, data []byte) (map[uint32]Entry, error) {
	wa, ok := d["W"].(Array)
	if !ok || len(wa) != 3 {
		return nil, errors.New("bad /W")
	}
	var w [3]int
	for i, x := range wa {
		n, ok := x.(int64)
		if !ok || n < 0 || n > 8 {
			return nil, errors.New("bad /W")
		}
		w[i] = int(n)
	}
	width := w[0] + w[1] + w[2]
	if width == 0 {
		return nil, errors.New("bad /W")
	}
	size, _ := d.Int("Size")
	index := Array{int64(0), size}
	if a, ok := d["Index"].(Array); ok {
		index = a
	}
	if len(index)%2 != 0 {
		return nil, errors.New("bad /Index")
	}
	field := func(b []byte, def int64) int64 {
		if len(b) == 0 {
			return def
		}
		var v int64
		for _, c := range b {
			v = v<<8 | int64(c)
		}
		return v
	}
	entries := map[uint32]Entry{}
	pos := 0
	for k := 0; k < len(index); k += 2 {
		first, ok1 := index[k].(int64)
		n, ok2 := index[k+1].(int64)
		if !ok1 || !ok2 || first < 0 || n < 0 || first+n > maxObjects+1 {
			return nil, errors.New("bad /Index")
		}
		for i := range n {
			if pos+width > len(data) {
				return nil, errors.New("cross-reference stream data too short")
			}
			row := data[pos : pos+width]
			pos += width
			t := field(row[:w[0]], 1)
			f2 := field(row[w[0]:w[0]+w[1]], 0)
			f3 := field(row[w[0]+w[1]:], 0)
			num := uint32(first + i)
			if _, dup := entries[num]; dup {
				continue
			}
			switch t {
			case 0:
				entries[num] = Entry{Type: 0}
			case 1:
				if f2 == 0 {
					entries[num] = Entry{Type: 0}
					continue
				}
				if f3 > 65535 {
					return nil, errors.New("generation out of range")
				}
				entries[num] = Entry{Type: 1, Offset: f2, Gen: uint16(f3)}
			case 2:
				if f2 > maxObjects || f3 > maxObjects {
					return nil, errors.New("compressed entry out of range")
				}
				entries[num] = Entry{Type: 2, Stream: uint32(f2), Index: uint32(f3)}
			default:
				// Unknown types are references to the null object (7.5.8.3).
			}
		}
	}
	return entries, nil
}

// View is a file as digitorus/pdf should read it.
type View struct {
	io.ReaderAt
	Size  int64
	Chain *Chain
}

// Open reads the chain of src and returns a digitorus/pdf reader that sees
// every object, with the view it reads. For a plain chain the view is src
// itself; otherwise it is src followed by a synthetic, complete
// cross-reference stream.
func Open(src io.ReaderAt, size int64) (*pdf.Reader, *View, error) {
	c, err := Read(src, size)
	if err != nil {
		return nil, nil, err
	}
	v := &View{ReaderAt: src, Size: size, Chain: c}
	if !c.Plain() {
		tail := c.synthetic(size)
		v.ReaderAt = concat{src, size, tail}
		v.Size = size + int64(len(tail))
	}
	r, err := pdf.NewReader(v.ReaderAt, v.Size)
	if errors.Is(err, pdf.ErrInvalidPassword) {
		return nil, nil, ErrEncrypted
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read PDF: %w", err)
	}
	return r, v, nil
}

// synthetic returns a cross-reference stream, placed at offset at, that
// lists every object of the chain and itself, with its trailer entries.
func (c *Chain) synthetic(at int64) []byte {
	self := uint32(c.Size)
	at++ // the newline before it
	w2, w3 := byteWidth(at), 2
	for _, e := range c.Entries {
		w2 = max(w2, byteWidth(e.Offset), byteWidth(int64(e.Stream)))
		w3 = max(w3, byteWidth(int64(e.Index)))
	}
	var rows []byte
	put := func(v int64, w int) {
		for k := w - 1; k >= 0; k-- {
			rows = append(rows, byte(v>>(8*k)))
		}
	}
	for n := uint32(0); n <= self; n++ {
		e, ok := c.Entries[n]
		switch {
		case n == self:
			rows = append(rows, 1)
			put(at, w2)
			put(0, w3)
		case !ok || e.Type == 0:
			rows = append(rows, 0)
			put(0, w2)
			put(0, w3)
		case e.Type == 1:
			rows = append(rows, 1)
			put(e.Offset, w2)
			put(int64(e.Gen), w3)
		default:
			rows = append(rows, 2)
			put(int64(e.Stream), w2)
			put(int64(e.Index), w3)
		}
	}
	t := c.Trailer()
	d := Dict{"Type": Name("XRef"), "Size": int64(self) + 1, "W": Array{int64(1), int64(w2), int64(w3)}, "Length": int64(len(rows))}
	for _, k := range []Name{"Root", "Info", "ID"} {
		if v, ok := t[k]; ok {
			d[k] = v
		}
	}
	b := fmt.Appendf(nil, "\n%d 0 obj\n", self)
	b = AppendObject(b, d)
	b = append(b, "\nstream\n"...)
	b = append(b, rows...)
	b = fmt.Appendf(b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", at)
	return b
}

func byteWidth(v int64) int {
	w := 1
	for v>>(8*w) > 0 {
		w++
	}
	return w
}

// concat reads src for [0, size) and tail after it.
type concat struct {
	src  io.ReaderAt
	size int64
	tail []byte
}

func (c concat) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	if off < c.size {
		k := min(int64(len(p)), c.size-off)
		m, err := c.src.ReadAt(p[:k], off)
		n += m
		if m < int(k) {
			return n, err
		}
		p, off = p[k:], c.size
	}
	if len(p) == 0 {
		return n, nil
	}
	t := off - c.size
	if t >= int64(len(c.tail)) {
		return n, io.EOF
	}
	m := copy(p, c.tail[t:])
	n += m
	if m < len(p) {
		return n, io.EOF
	}
	return n, nil
}
