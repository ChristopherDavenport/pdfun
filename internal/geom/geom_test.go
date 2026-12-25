package geom_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/geom"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
)

// page returns the first page of a document whose page tree root has the
// entries inherited and whose page has the entries own.
func page(t *testing.T, inherited, own string) pdf.Value {
	t.Helper()
	b := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>",
		"<</Type /Pages /Kids [3 0 R] /Count 1 "+inherited+">>",
		"<</Type /Page /Parent 2 0 R "+own+">>")
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	p, err := geom.Find(r, 1)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOf(t *testing.T) {
	for _, tc := range []struct {
		name, inherited, own string
		want                 geom.Page
		width, height        float64
	}{
		{"media box", "", "/MediaBox [0 0 300 200]", geom.Page{Box: [4]float64{0, 0, 300, 200}, Unit: 1}, 300, 200},
		{"inherited", "/MediaBox [0 0 300 200] /Rotate 90", "", geom.Page{Box: [4]float64{0, 0, 300, 200}, Rotate: 90, Unit: 1}, 200, 300},
		{"own over inherited", "/MediaBox [0 0 300 200] /Rotate 90", "/Rotate 0", geom.Page{Box: [4]float64{0, 0, 300, 200}, Unit: 1}, 300, 200},
		{"crop box", "", "/MediaBox [0 0 300 200] /CropBox [10 20 110 80]", geom.Page{Box: [4]float64{10, 20, 110, 80}, Unit: 1}, 100, 60},
		{"crop box clipped", "", "/MediaBox [0 0 300 200] /CropBox [-10 20 400 80]", geom.Page{Box: [4]float64{0, 20, 300, 80}, Unit: 1}, 300, 60},
		{"crop box outside", "", "/MediaBox [0 0 300 200] /CropBox [400 400 500 500]", geom.Page{Box: [4]float64{0, 0, 300, 200}, Unit: 1}, 300, 200},
		{"corners out of order", "", "/MediaBox [300 200 0 0]", geom.Page{Box: [4]float64{0, 0, 300, 200}, Unit: 1}, 300, 200},
		{"negative turn", "", "/MediaBox [0 0 300 200] /Rotate -90", geom.Page{Box: [4]float64{0, 0, 300, 200}, Rotate: 270, Unit: 1}, 200, 300},
		{"full turns", "", "/MediaBox [0 0 300 200] /Rotate 540", geom.Page{Box: [4]float64{0, 0, 300, 200}, Rotate: 180, Unit: 1}, 300, 200},
		{"user unit", "", "/MediaBox [0 0 300 200] /UserUnit 2", geom.Page{Box: [4]float64{0, 0, 300, 200}, Unit: 2}, 600, 400},
		{"no media box", "", "", geom.Page{Box: [4]float64{0, 0, 612, 792}, Unit: 1}, 612, 792},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := geom.Of(page(t, tc.inherited, tc.own))
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
			if w, h := got.Size(); w != tc.width || h != tc.height {
				t.Errorf("shown %v by %v, want %v by %v", w, h, tc.width, tc.height)
			}
		})
	}
	for name, own := range map[string]string{
		"turn of 45":        "/MediaBox [0 0 300 200] /Rotate 45",
		"media box of 3":    "/MediaBox [0 0 300]",
		"media box of name": "/MediaBox [0 0 /a 1]",
		"no area":           "/MediaBox [0 0 0 200]",
		"user unit 0":       "/MediaBox [0 0 300 200] /UserUnit 0",
	} {
		if p, err := geom.Of(page(t, "", own)); err == nil {
			t.Errorf("%s: accepted as %+v", name, p)
		}
	}
}

// TestPlacement checks, for each turn, where a rectangle shown near the
// lower-left corner lies in user space, and that a drawing's matrix puts
// its corners there.
func TestPlacement(t *testing.T) {
	shown := [4]float64{10, 20, 50, 30} // 40 wide, 10 high
	for _, tc := range []struct {
		rotate int
		unit   float64
		want   [4]float64
	}{
		{0, 1, [4]float64{110, 220, 150, 230}},
		{90, 1, [4]float64{370, 210, 380, 250}},  // from the lower-right corner, x shown runs up
		{180, 1, [4]float64{350, 370, 390, 380}}, // from the upper-right corner
		{270, 1, [4]float64{120, 350, 130, 390}}, // from the upper-left corner, x shown runs down
		{0, 2, [4]float64{105, 210, 125, 215}},
	} {
		t.Run(fmt.Sprint(tc.rotate, "x", tc.unit), func(t *testing.T) {
			p := geom.Page{Box: [4]float64{100, 200, 400, 400}, Rotate: tc.rotate, Unit: tc.unit}
			if got := p.Rect(shown); got != tc.want {
				t.Errorf("Rect = %v, want %v", got, tc.want)
			}
			if w, h := p.Shown(tc.want); w != 40 || h != 10 {
				t.Errorf("Shown = %v by %v, want 40 by 10", w, h)
			}
			// The whole page as shown is the box.
			w, h := p.Size()
			if got := p.Rect([4]float64{0, 0, w, h}); got != p.Box {
				t.Errorf("the page as shown is %v, want %v", got, p.Box)
			}
			// A drawing 40 by 10 placed at the rectangle's corner covers it.
			m := p.Matrix(shown[0], shown[1])
			at := func(x, y float64) (float64, float64) {
				return m[0]*x + m[2]*y + m[4], m[1]*x + m[3]*y + m[5]
			}
			x0, y0 := at(0, 0)
			x1, y1 := at(40, 10)
			if got := geom.Normal([4]float64{x0, y0, x1, y1}); got != tc.want {
				t.Errorf("Matrix places the drawing at %v, want %v", got, tc.want)
			}
			// The appearance's turn is the matrix's, without scale and place.
			turn := geom.Turn(tc.rotate)
			for i := range 4 {
				if turn[i] != m[i]*tc.unit {
					t.Errorf("Turn = %v, Matrix = %v", turn, m)
					break
				}
			}
		})
	}
}

func TestFind(t *testing.T) {
	b := pdftest.Build("1.7", "", pdftest.Minimal...)
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, -1, 2} {
		if _, err := geom.Find(r, n); err == nil {
			t.Errorf("page %d found", n)
		}
	}
	if p, err := geom.Find(r, 1); err != nil || p.Key("Type").Name() != "Page" {
		t.Errorf("page 1: %v, %v", p, err)
	}
}
