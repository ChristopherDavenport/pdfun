package incr

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
)

// addMarker appends an update with a new object and a copy of the catalog
// that refers to it under /Marker, and returns the whole new file.
func addMarker(t *testing.T, in []byte, n int) []byte {
	t.Helper()
	u, err := Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	marker := u.Add(fmt.Appendf(nil, "<</Marker %d>>", n))
	root := u.Reader().Trailer().Key("Root")
	body, err := AppendDictEntries([]byte("<<"), root, u.Root(), "Marker")
	if err != nil {
		t.Fatalf("copy catalog: %v", err)
	}
	body = append(AppendRef(append(body, "/Marker "...), marker), ">>"...)
	if err := u.Set(u.Root(), body); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err := u.WriteTo(&b); err != nil {
		t.Fatalf("write: %v", err)
	}
	return append(bytes.Clone(in), b.Bytes()...)
}

func catalogKeys(t *testing.T, b []byte) map[string]string {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("reread: %v", err)
	}
	root := r.Trailer().Key("Root")
	m := map[string]string{}
	for _, k := range root.Keys() {
		m[k] = root.Key(k).String()
	}
	return m
}

func TestUpdateFixtures(t *testing.T) {
	for _, fx := range pdftest.Fixtures {
		t.Run(filepath.Base(fx.File), func(t *testing.T) {
			in := pdftest.Read(t, fx.File)
			before := catalogKeys(t, in)
			formsBefore := pdftest.XrefForms(in)

			out := in
			for n := 1; n <= 3; n++ {
				prev := out
				out = addMarker(t, out, n)
				if !bytes.HasPrefix(out, prev) {
					t.Fatalf("update %d rewrote earlier bytes", n)
				}
				after := catalogKeys(t, out)
				for k, v := range before {
					if k != "Marker" && after[k] != v {
						t.Errorf("update %d: catalog /%s changed: %s -> %s", n, k, v, after[k])
					}
				}
				r, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
				if err != nil {
					t.Fatal(err)
				}
				if got := r.Trailer().Key("Root").Key("Marker").Key("Marker").Int64(); got != int64(n) {
					t.Errorf("update %d: marker reads %d", n, got)
				}
				if r.NumPage() == 0 {
					t.Errorf("update %d: no pages", n)
				}
			}

			forms := pdftest.XrefForms(out)
			last := formsBefore[len(formsBefore)-1]
			for _, f := range forms[len(formsBefore):] {
				if f != last {
					t.Errorf("new sections %v do not keep the form %q", forms[len(formsBefore):], last)
					break
				}
			}
		})
	}
}

func TestUpdateTableLayout(t *testing.T) {
	in := pdftest.Build("1.7", " /Info 3 0 R /ID [<0102> <0304>]", pdftest.Minimal...)
	u, err := Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	if u.Form() != Table {
		t.Fatalf("form = %v", u.Form())
	}
	a := u.Add([]byte("(a)"))
	b := u.Add([]byte("(b)"))
	if a.GetID() != 4 || b.GetID() != 5 {
		t.Fatalf("new objects %d, %d; want 4, 5", a.GetID(), b.GetID())
	}
	if err := u.Set(pdf.NewPtr(2, 0), []byte("<</Type /Pages /Kids [3 0 R] /Count 1>>")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := u.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{
		"xref\n2 1\n", "4 2\n", "/Size 6\n", "/Root 1 0 R", "/Info 3 0 R", "/ID [<0102><0304>]",
		fmt.Sprintf("/Prev %d\n", bytes.LastIndex(in, []byte("\nxref\n"))+1),
	} {
		if !strings.Contains(s, want) {
			t.Errorf("update lacks %q:\n%s", want, s)
		}
	}
	// Every offset in the table points at its object.
	out := append(bytes.Clone(in), buf.Bytes()...)
	r, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{2, 4, 5} {
		if v, err := r.GetObject(id); err != nil || v.IsNull() {
			t.Errorf("object %d unreadable: %v", id, err)
		}
	}
}

func TestUpdateStreamEntries(t *testing.T) {
	in := pdftest.Read(t, "testfile17.pdf")
	u, err := Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	if u.Form() != Stream {
		t.Fatalf("form = %v", u.Form())
	}
	size := u.next
	p := u.Add([]byte("<</Hello (world)>>"))
	var buf bytes.Buffer
	if _, err := u.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	out := append(bytes.Clone(in), buf.Bytes()...)
	r, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Trailer().Key("Size").Int64(); got != int64(size)+2 {
		t.Errorf("/Size = %d, want %d (new object and the xref stream)", got, size+2)
	}
	v, err := r.GetObject(p.GetID())
	if err != nil || v.Key("Hello").RawString() != "world" {
		t.Errorf("new object reads %v, %v", v, err)
	}
	if r.Trailer().Key("Type").Name() != "XRef" {
		t.Errorf("last section is not an xref stream")
	}
}

func TestOpenRefusesEncrypted(t *testing.T) {
	dir := filepath.Join(pdftest.TestfilesDir(t), "encrypted")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(bytes.NewReader(b), int64(len(b))); !errors.Is(err, ErrEncrypted) {
			t.Errorf("%s: err = %v, want ErrEncrypted", f.Name(), err)
		}
	}
}

func TestWriteToChecks(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	u, err := Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.WriteTo(&bytes.Buffer{}); err == nil {
		t.Error("empty update written")
	}
	u.Reserve()
	if _, err := u.WriteTo(&bytes.Buffer{}); err == nil {
		t.Error("update with an unset reserved object written")
	}
	if err := u.Set(pdf.NewPtr(99, 0), nil); err == nil {
		t.Error("Set accepted an unknown object")
	}
}

// TestHybridAndMixed updates files digitorus/pdf cannot read whole on its
// own, and checks that no reference is lost and the new section keeps the
// form of the last one.
func TestHybridAndMixed(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []byte
		form string
		key  string
	}{
		"hybrid": {pdftest.BuildHybrid(), "table", "StructTreeRoot"},
		"mixed":  {pdftest.BuildMixed(), "stream", "Marker"},
	} {
		t.Run(name, func(t *testing.T) {
			out := tc.in
			for n := 1; n <= 2; n++ {
				prev := out
				out = addMarkerKeeping(t, out, n)
				if !bytes.HasPrefix(out, prev) {
					t.Fatal("earlier bytes rewritten")
				}
			}
			forms := pdftest.XrefForms(out)
			if got := forms[len(forms)-1]; got != tc.form {
				t.Errorf("new sections %v, want %s", forms, tc.form)
			}
			r, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
			if err != nil {
				t.Fatal(err)
			}
			root := r.Trailer().Key("Root")
			if root.Key(tc.key).IsNull() || root.Key(tc.key).Kind() != pdf.Dict {
				t.Errorf("/%s lost: %s", tc.key, root.String())
			}
			if root.Key("Mark").Key("Marker").Int64() != 2 {
				t.Errorf("marker: %s", root.String())
			}
			if bytes.Contains(out[len(tc.in):], []byte("null")) {
				t.Errorf("update wrote null:\n%s", out[len(tc.in):])
			}
		})
	}
}

// addMarkerKeeping is addMarker with the marker under /Mark, so a /Marker
// the file has is kept.
func addMarkerKeeping(t *testing.T, in []byte, n int) []byte {
	t.Helper()
	u, err := Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	marker := u.Add(fmt.Appendf(nil, "<</Marker %d>>", n))
	root := u.Reader().Trailer().Key("Root")
	body, err := AppendDictEntries([]byte("<<"), root, u.Root(), "Mark")
	if err != nil {
		t.Fatal(err)
	}
	body = append(AppendRef(append(body, "/Mark "...), marker), ">>"...)
	if err := u.Set(u.Root(), body); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err := u.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(in), b.Bytes()...)
}
