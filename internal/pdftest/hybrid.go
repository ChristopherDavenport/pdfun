package pdftest

import (
	"bytes"
	"compress/zlib"
	"fmt"
)

// BuildHybrid returns a hybrid-reference PDF (ISO 32000-2, 7.5.8.4), laid
// out like a Word export: the catalog and page tree are in a classic table;
// the structure tree (objects 4 and 5) is in an object stream (6) that only
// the /XRefStm cross-reference stream (7) lists, so the table shows them as
// free. The stream is Flate-encoded with the PNG Up predictor.
func BuildHybrid() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	off := make([]int, 8)
	obj := func(n int, body string) {
		off[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	obj(1, "<</Type /Catalog /Pages 2 0 R /StructTreeRoot 4 0 R /MarkInfo <</Marked true>> /Lang (en-GB)>>")
	obj(2, "<</Type /Pages /Kids [3 0 R] /Count 1>>")
	obj(3, "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /StructParents 0>>")

	o4 := "<</Type /StructTreeRoot /K 5 0 R>>"
	o5 := "<</Type /StructElem /S /Document /P 4 0 R>>"
	header := fmt.Sprintf("4 0 5 %d ", len(o4)+1)
	body := header + o4 + " " + o5
	off[6] = b.Len()
	fmt.Fprintf(&b, "6 0 obj\n<</Type /ObjStm /N 2 /First %d /Length %d>>\nstream\n%s\nendstream\nendobj\n", len(header), len(body), body)

	// The /XRefStm stream for objects 4 to 7, rows of W [1 4 2].
	off[7] = b.Len()
	var rows []byte
	row := func(t byte, f2 uint32, f3 uint16) {
		rows = append(rows, t, byte(f2>>24), byte(f2>>16), byte(f2>>8), byte(f2), byte(f3>>8), byte(f3))
	}
	row(2, 6, 0)
	row(2, 6, 1)
	row(1, uint32(off[6]), 0)
	row(1, uint32(off[7]), 0)
	data := pngUp(rows, 7)
	fmt.Fprintf(&b, "7 0 obj\n<</Type /XRef /Size 8 /Index [4 4] /W [1 4 2] /Filter /FlateDecode /DecodeParms <</Predictor 12 /Columns 7>> /Length %d>>\nstream\n", len(data))
	b.Write(data)
	b.WriteString("\nendstream\nendobj\n")

	start := b.Len()
	b.WriteString("xref\n0 8\n0000000000 65535 f\r\n")
	for n := 1; n <= 3; n++ {
		fmt.Fprintf(&b, "%010d 00000 n\r\n", off[n])
	}
	for range 4 {
		b.WriteString("0000000000 00000 f\r\n")
	}
	fmt.Fprintf(&b, "trailer\n<</Size 8 /Root 1 0 R /XRefStm %d /ID [<0102030405060708> <0102030405060708>]>>\nstartxref\n%d\n%%%%EOF\n", off[7], start)
	return b.Bytes()
}

// BuildMixed returns a PDF whose classic table is followed by an update
// with a cross-reference stream, which /Prev points from the stream to the
// table. The update replaces the catalog with one naming object 4 as
// /Marker.
func BuildMixed() []byte {
	base := Build("1.7", "", Minimal...)
	prev := bytes.LastIndex(base, []byte("\nxref\n")) + 1
	var b bytes.Buffer
	b.Write(base)
	o1 := b.Len()
	b.WriteString("1 0 obj\n<</Type /Catalog /Pages 2 0 R /Marker 4 0 R>>\nendobj\n")
	o4 := b.Len()
	b.WriteString("4 0 obj\n<</Marker (mixed)>>\nendobj\n")
	o5 := b.Len()
	var rows []byte
	row := func(off int) {
		rows = append(rows, 1, byte(off>>24), byte(off>>16), byte(off>>8), byte(off), 0, 0)
	}
	row(o1)
	row(o4)
	row(o5)
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write(rows)
	_ = zw.Close()
	fmt.Fprintf(&b, "5 0 obj\n<</Type /XRef /Size 6 /Index [1 1 4 2] /W [1 4 2] /Root 1 0 R /Prev %d /Filter /FlateDecode /Length %d>>\nstream\n", prev, z.Len())
	b.Write(z.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", o5)
	return b.Bytes()
}

// pngUp encodes rows of the given width with the PNG Up predictor and
// compresses them.
func pngUp(data []byte, cols int) []byte {
	var out []byte
	prev := make([]byte, cols)
	for i := 0; i < len(data); i += cols {
		out = append(out, 2)
		for j := range cols {
			out = append(out, data[i+j]-prev[j])
		}
		prev = data[i : i+cols]
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write(out)
	_ = zw.Close()
	return z.Bytes()
}
