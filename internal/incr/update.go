// Package incr appends incremental updates to PDF files (ISO 32000-2,
// 7.5.6): new and replaced objects, a cross-reference section in the same
// form as the file's last one, and a trailer chained to it with /Prev. The
// bytes of the original file are never touched, so signatures over them
// stay valid.
//
// The file is read with github.com/digitorus/pdf, the parser pdfsign uses,
// through the complete view internal/xref gives it, so hybrid-reference
// files and chains that mix tables and streams are read whole. The new
// section takes the form of the last one: a classic table after a table or
// a hybrid section, a stream after a stream.
package incr

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
)

// ErrEncrypted is returned for encrypted files, whose new objects would
// have to be encrypted too. Not supported yet.
var ErrEncrypted = xref.ErrEncrypted

// Form is the form of a cross-reference section.
type Form = xref.Form

const (
	Table  = xref.Table  // a classic table and trailer
	Stream = xref.Stream // a cross-reference stream
)

// Update collects the objects of one incremental update to a PDF file.
type Update struct {
	src  io.ReaderAt
	size int64
	r    *pdf.Reader
	view *xref.View
	form Form
	next uint32 // next free object number
	objs map[uint32]object
	at   map[uint32]int // where WriteTo put each object's body in the update
}

type object struct {
	gen  uint16
	body []byte // nil while only reserved
}

// Open reads the PDF file src of the given size to prepare an update to it.
func Open(src io.ReaderAt, size int64) (*Update, error) {
	r, v, err := xref.Open(src, size)
	if err != nil {
		return nil, err
	}
	if r.IsEncrypted() {
		return nil, ErrEncrypted
	}
	n := v.Chain.Size
	if n <= 0 || n >= 1<<23 { // ISO 32000-2, Annex C: at most 8,388,607 objects
		return nil, fmt.Errorf("trailer /Size %d out of range", n)
	}
	return &Update{
		src: src, size: size, r: r, view: v,
		form: v.Chain.Last().Form,
		next: uint32(n),
		objs: map[uint32]object{},
	}, nil
}

// Reader returns a reader of the original file that sees every object.
func (u *Update) Reader() *pdf.Reader { return u.r }

// View returns what Reader reads: the file, or the file and a synthetic
// cross-reference stream. Offsets below the file's size are the file's.
func (u *Update) View() *xref.View { return u.view }

// Form returns the form the new cross-reference section will take.
func (u *Update) Form() Form { return u.form }

// Root returns the reference to the document catalog.
func (u *Update) Root() pdf.Ptr { return u.r.Trailer().Key("Root").GetPtr() }

// Reserve allocates a new object number, so objects can refer to each other
// before their bodies are known. Each reserved object must be given a body
// with Set before WriteTo.
func (u *Update) Reserve() pdf.Ptr {
	p := pdf.NewPtr(u.next, 0)
	u.objs[u.next] = object{}
	u.next++
	return p
}

// Add adds a new object with the given body (without "obj" and "endobj").
func (u *Update) Add(body []byte) pdf.Ptr {
	p := u.Reserve()
	u.objs[p.GetID()] = object{body: body}
	return p
}

// Set sets the body of a reserved object, or replaces an object of the
// original file.
func (u *Update) Set(p pdf.Ptr, body []byte) error {
	id := p.GetID()
	if id == 0 || id >= u.next {
		return fmt.Errorf("object %d is neither in the file nor reserved", id)
	}
	if body == nil {
		body = []byte{}
	}
	u.objs[id] = object{gen: p.GetGen(), body: body}
	return nil
}

// Len returns the number of objects in the update.
func (u *Update) Len() int { return len(u.objs) }

// WriteTo writes the update: its objects, a cross-reference section and a
// trailer. Appended to the original file, they make the updated file.
func (u *Update) WriteTo(w io.Writer) (int64, error) {
	if len(u.objs) == 0 {
		return 0, errors.New("empty update")
	}
	var b bytes.Buffer
	last := make([]byte, 1)
	if _, err := u.src.ReadAt(last, u.size-1); err != nil {
		return 0, fmt.Errorf("read end of file: %w", err)
	}
	if last[0] != '\n' && last[0] != '\r' {
		b.WriteByte('\n')
	}

	offsets := map[uint32]int64{}
	u.at = map[uint32]int{}
	for _, id := range slices.Sorted(maps.Keys(u.objs)) {
		o := u.objs[id]
		if o.body == nil {
			return 0, fmt.Errorf("object %d reserved but not set", id)
		}
		offsets[id] = u.size + int64(b.Len())
		fmt.Fprintf(&b, "%d %d obj\n", id, o.gen)
		u.at[id] = b.Len()
		b.Write(o.body)
		b.WriteString("\nendobj\n")
	}

	var err error
	switch u.form {
	case Table:
		err = u.writeTable(&b, offsets)
	case Stream:
		err = u.writeStream(&b, offsets)
	}
	if err != nil {
		return 0, err
	}
	n, err := w.Write(b.Bytes())
	return int64(n), err
}

// BodyAt returns where the last WriteTo put the body of the object p,
// counted from the start of the update, and whether it wrote the object.
// Searching the update for an object is no substitute: the bytes sought
// may stand in a string of another object.
func (u *Update) BodyAt(p pdf.Ptr) (int, bool) {
	at, ok := u.at[p.GetID()]
	return at, ok
}

// trailerEntries returns the trailer entries carried over from the last
// section, and /Size and /Prev for the new one.
func (u *Update) trailerEntries(size uint32) ([]byte, error) {
	t := u.r.Trailer()
	b := fmt.Appendf(nil, "/Size %d\n/Root ", size)
	b = AppendRef(b, u.Root())
	if info := t.Key("Info"); !info.IsNull() {
		p := info.GetPtr()
		if p.GetID() == 0 {
			return nil, errors.New("trailer /Info is not an indirect reference")
		}
		b = AppendRef(append(b, "\n/Info "...), p)
	}
	if id := t.Key("ID"); !id.IsNull() {
		if id.Kind() != pdf.Array || id.Len() != 2 {
			return nil, errors.New("trailer /ID is not an array of two strings")
		}
		b = append(b, "\n/ID ["...)
		b = AppendString(b, id.Index(0).RawString())
		b = AppendString(b, id.Index(1).RawString())
		b = append(b, ']')
	}
	return fmt.Appendf(b, "\n/Prev %d\n", u.view.Chain.Last().Offset), nil
}

func (u *Update) writeTable(b *bytes.Buffer, offsets map[uint32]int64) error {
	start := u.size + int64(b.Len())
	b.WriteString("xref\n")
	ids := slices.Sorted(maps.Keys(offsets))
	for i := 0; i < len(ids); {
		j := i + 1
		for j < len(ids) && ids[j] == ids[j-1]+1 {
			j++
		}
		fmt.Fprintf(b, "%d %d\n", ids[i], j-i)
		for _, id := range ids[i:j] {
			// Each entry is exactly 20 bytes (ISO 32000-2, 7.5.4).
			fmt.Fprintf(b, "%010d %05d n\r\n", offsets[id], u.objs[id].gen)
		}
		i = j
	}
	entries, err := u.trailerEntries(u.next)
	if err != nil {
		return err
	}
	b.WriteString("trailer\n<<")
	b.Write(entries)
	fmt.Fprintf(b, ">>\nstartxref\n%d\n%%%%EOF\n", start)
	return nil
}

func (u *Update) writeStream(b *bytes.Buffer, offsets map[uint32]int64) error {
	self := u.next
	u.next++
	defer func() { u.next-- }()
	start := u.size + int64(b.Len())
	offsets[self] = start

	ids := slices.Sorted(maps.Keys(offsets))
	width := 1
	for start>>(8*width) > 0 {
		width++
	}
	var rows bytes.Buffer
	var index []byte
	for i := 0; i < len(ids); {
		j := i + 1
		for j < len(ids) && ids[j] == ids[j-1]+1 {
			j++
		}
		index = fmt.Appendf(index, " %d %d", ids[i], j-i)
		for _, id := range ids[i:j] {
			rows.WriteByte(1)
			off := offsets[id]
			for k := width - 1; k >= 0; k-- {
				rows.WriteByte(byte(off >> (8 * k)))
			}
			gen := u.objs[id].gen
			rows.WriteByte(byte(gen >> 8))
			rows.WriteByte(byte(gen))
		}
		i = j
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write(rows.Bytes()); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}

	entries, err := u.trailerEntries(u.next)
	if err != nil {
		return err
	}
	dict := fmt.Appendf(nil, "/Type /XRef\n/W [1 %d 2]\n/Index [%s]\n/Filter /FlateDecode\n", width, index[1:])
	fmt.Fprintf(b, "%d 0 obj\n", self)
	b.Write(StreamBody(append(dict, entries...), z.Bytes()))
	fmt.Fprintf(b, "\nendobj\nstartxref\n%d\n%%%%EOF\n", start)
	return nil
}
