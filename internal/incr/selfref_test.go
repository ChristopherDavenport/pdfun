package incr_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
)

// TestSelfReference checks that a reference in an object to the object
// itself is copied as a reference: the reader gives it the pointer a
// direct object has. A link to a place on its own page is written so.
func TestSelfReference(t *testing.T) {
	for name, page := range map[string]string{
		"in a direct annotation": "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [<</Subtype /Link /Rect [0 0 9 9] /Dest [3 0 R /XYZ 0 700 null]>>]>>",
		"in the page itself":     "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Self 3 0 R /B [3 0 R [3 0 R]] /C <</D <</E 3 0 R>>>>>>",
		// Direct objects that say the same as each other are not it.
		"twins": "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /A <</K 1>> /B <</K 1>> /C [<</K 1>> [] []]>>",
	} {
		t.Run(name, func(t *testing.T) {
			in := pdftest.Build("1.7", "", "<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>", page)
			u, err := incr.Open(bytes.NewReader(in), int64(len(in)))
			if err != nil {
				t.Fatal(err)
			}
			p := u.Reader().Page(1).V
			body, err := incr.AppendDictEntries([]byte("<<"), p, p.GetPtr())
			if err != nil {
				t.Fatal(err)
			}
			if err := u.Set(p.GetPtr(), append(body, ">>"...)); err != nil {
				t.Fatal(err)
			}
			out := bytes.NewBuffer(bytes.Clone(in))
			if _, err := u.WriteTo(out); err != nil {
				t.Fatal(err)
			}
			again, err := incr.Open(bytes.NewReader(out.Bytes()), int64(out.Len()))
			if err != nil {
				t.Fatal(err)
			}
			// As the reader prints them, references kept, the copy says what
			// the page said.
			if got, want := again.Reader().Page(1).V.String(), p.String(); got != want {
				t.Errorf("copy  %s\nwant  %s", got, want)
			}
			if n, want := strings.Count(string(body), "3 0 R"), strings.Count(page, "3 0 R"); n != want {
				t.Errorf("%d references to the page in %s, want %d", n, body, want)
			}
		})
	}

	// A value inside the object, copied by itself, refers to the object too.
	in := pdftest.Build("1.7", "", "<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [<</Dest [3 0 R /Fit]>>]>>")
	u, err := incr.Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	p := u.Reader().Page(1).V
	got, err := incr.AppendArray(nil, p.Key("Annots"), p.GetPtr(), p.GetPtr())
	if err != nil || string(got) != "[<</Dest [3 0 R /Fit]>> 3 0 R]" {
		t.Errorf("AppendArray = %s, %v", got, err)
	}
}
