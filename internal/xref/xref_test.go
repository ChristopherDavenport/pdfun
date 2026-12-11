package xref

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/digitorus/pdf"
)

func TestReadFixtures(t *testing.T) {
	for _, fx := range pdftest.Fixtures {
		t.Run(filepath.Base(fx.File), func(t *testing.T) {
			b := pdftest.Read(t, fx.File)
			c, err := Read(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			if !c.Plain() {
				t.Errorf("plain file read as hybrid or mixed: %+v", c.Sections)
			}
			r, v, err := Open(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			if v.Size != int64(len(b)) {
				t.Error("plain file given a synthetic view")
			}
			// Every in-use object the chain lists is one digitorus/pdf finds.
			for n, e := range c.Entries {
				if e.Type == 0 {
					continue
				}
				if e.Type == 1 && !bytes.HasPrefix(b[e.Offset:], fmt.Appendf(nil, "%d %d obj", n, e.Gen)) {
					t.Logf("object %d: the fixture's entry does not point at it", n)
					continue
				}
				o, err := r.GetObject(n)
				if err == nil && o.IsNull() && e.Type == 1 {
					// An object may be null itself, as testfile_multi's 198 is.
					hdr := fmt.Appendf(nil, "%d %d obj", n, e.Gen)
					if bytes.HasPrefix(bytes.TrimLeft(b[e.Offset+int64(len(hdr)):], " \r\n"), []byte("null")) {
						continue
					}
				}
				if err != nil || o.IsNull() {
					t.Errorf("object %d (%+v): %v", n, e, err)
				}
			}
		})
	}
}

func TestHybrid(t *testing.T) {
	b := pdftest.BuildHybrid()
	c, err := Read(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if c.Plain() || !c.Last().Hybrid {
		t.Fatalf("not seen as hybrid: %+v", c.Sections)
	}
	if e := c.Entries[5]; e.Type != 2 || e.Stream != 6 || e.Index != 1 {
		t.Errorf("object 5 = %+v, want in stream 6 at 1", e)
	}

	// digitorus/pdf alone loses the structure tree.
	plain, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if !plain.Trailer().Key("Root").Key("StructTreeRoot").IsNull() {
		t.Log("digitorus/pdf now reads /XRefStm; the view may no longer be needed")
	}

	r, v, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	str := r.Trailer().Key("Root").Key("StructTreeRoot")
	if str.Key("Type").Name() != "StructTreeRoot" || str.Key("K").Key("S").Name() != "Document" {
		t.Errorf("structure tree through the view: %s", str.String())
	}
	if !bytes.HasPrefix(readAll(t, v), b) {
		t.Error("view does not start with the file")
	}
	if got := r.Trailer().Key("ID").Index(0).RawString(); got != "\x01\x02\x03\x04\x05\x06\x07\x08" {
		t.Errorf("/ID through the view: %x", got)
	}
}

func TestMixed(t *testing.T) {
	b := pdftest.BuildMixed()
	if _, err := pdf.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
		t.Log("digitorus/pdf now reads mixed chains")
	}
	r, _, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	root := r.Trailer().Key("Root")
	if root.Key("Marker").Key("Marker").RawString() != "mixed" || r.NumPage() != 1 {
		t.Errorf("mixed chain misread: %s, %d pages", root.String(), r.NumPage())
	}
}

func TestEncryptedRefused(t *testing.T) {
	b := pdftest.Read(t, "encrypted/aes256_r6.pdf")
	if _, err := Read(bytes.NewReader(b), int64(len(b))); err != ErrEncrypted {
		t.Errorf("err = %v", err)
	}
}

func TestLexer(t *testing.T) {
	l := lexer{b: []byte(`<</A#20B (x\)y\101\
z) /H <41 4>/N -1.5/R 12 0 R/Arr[1 2 /x]/Nul null>>`)}
	v, err := l.object(0)
	if err != nil {
		t.Fatal(err)
	}
	d := v.(Dict)
	if string(d["A B"].(String)) != "x)yAz" || string(d["H"].(String)) != "A@" ||
		d["N"].(float64) != -1.5 || d["R"].(Ref) != (Ref{12, 0}) || len(d["Arr"].(Array)) != 3 {
		t.Errorf("parsed %#v", d)
	}
	if _, ok := d["Nul"]; ok {
		t.Error("null entry kept")
	}
	if got := string(AppendObject(nil, Dict{"A B": String("x"), "R": Ref{1, 0}})); got != "<</A#20B <78>/R 1 0 R>>" {
		t.Errorf("AppendObject = %s", got)
	}
}

func readAll(t *testing.T, v *View) []byte {
	t.Helper()
	b := make([]byte, v.Size)
	if _, err := v.ReadAt(b, 0); err != nil {
		t.Fatal(err)
	}
	return b
}
