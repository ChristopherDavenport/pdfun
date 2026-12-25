package inspect_test

import (
	"bytes"
	"math"
	"testing"

	"github.com/ChristopherDavenport/pdfun/inspect"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
)

// FuzzRead checks that Read never panics, and that what it accepts has pages
// a viewer could show.
func FuzzRead(f *testing.F) {
	f.Add(pdftest.Build("1.7", "", pdftest.Minimal...))
	f.Add(pdftest.BuildSigField(pdftest.SplitSigField...))
	f.Add(pdftest.BuildHybrid())
	f.Add(pdftest.BuildMixed())
	f.Add(threePages())
	f.Add(pdftest.Read(f, "testfile20.pdf"))
	f.Add(pdftest.Read(f, "testfile_form.pdf"))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := inspect.Read(bytes.NewReader(data), int64(len(data)), inspect.Options{})
		if err != nil {
			return
		}
		if len(doc.Pages) == 0 {
			t.Fatal("no error and no pages")
		}
		for _, p := range doc.Pages {
			if !(p.Width > 0 && p.Height > 0) || math.IsInf(p.Width, 0) || math.IsInf(p.Height, 0) {
				t.Fatalf("page %d has size %g by %g", p.Number, p.Width, p.Height)
			}
		}
	})
}
