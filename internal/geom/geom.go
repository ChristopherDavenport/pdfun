// Package geom relates a page as a viewer shows it to the page's default
// user space, in which its content and annotations are placed (ISO 32000-2,
// 8.3.2 and 7.7.3.3).
//
// A viewer shows the part of a page inside its crop box, turned clockwise
// by the page's /Rotate, at /UserUnit points to a unit. Coordinates "as
// shown" are in points of 1/72 inch from the lower-left corner of that
// view, x to the right and y up: where someone looking at the page would
// say a thing is.
package geom

import (
	"errors"
	"fmt"
	"math"

	"github.com/digitorus/pdf"
)

// Page is the visible part of a page.
type Page struct {
	// Box is the visible part in default user space: the crop box, or the
	// media box without one, as lower-left and upper-right corner.
	Box [4]float64
	// Rotate is the clockwise turn the page is shown with: 0, 90, 180 or
	// 270 degrees.
	Rotate int
	// Unit is the size of a user space unit in points.
	Unit float64
}

// letter is the page size viewers assume for a page without a media box.
var letter = [4]float64{0, 0, 612, 792}

// maxDepth bounds the walk up the page tree for inherited attributes.
const maxDepth = 64

// Find returns page n of the document, counted from 1. The page must be an
// indirect object, which the standard requires and an update needs.
func Find(r *pdf.Reader, n int) (pdf.Value, error) {
	pages := r.NumPage()
	if pages <= 0 {
		return pdf.Value{}, errors.New("document has no pages")
	}
	if n < 1 || n > pages {
		return pdf.Value{}, fmt.Errorf("page %d out of range: the document has %d", n, pages)
	}
	page := r.Page(n).V
	if page.Kind() != pdf.Dict {
		return pdf.Value{}, fmt.Errorf("page %d not found in the page tree", n)
	}
	// A page written inside its parent's /Kids has no object of its own,
	// and reports its parent's.
	if p := page.GetPtr(); p.GetID() == 0 || p == page.Key("Parent").GetPtr() {
		return pdf.Value{}, fmt.Errorf("page %d is not an indirect object", n)
	}
	return page, nil
}

// Inherited returns the value of an inheritable page attribute: the
// page's own, or else its nearest ancestor's (ISO 32000-2, 7.7.3.4).
func Inherited(page pdf.Value, key string) pdf.Value {
	v := page
	for range maxDepth {
		if v.Kind() != pdf.Dict {
			break
		}
		if a := v.Key(key); !a.IsNull() {
			return a
		}
		v = v.Key("Parent")
	}
	return pdf.Value{}
}

// Of returns the visible part of a page.
func Of(page pdf.Value) (Page, error) {
	p := Page{Box: letter, Unit: 1}
	if b := Inherited(page, "MediaBox"); !b.IsNull() {
		box, err := rect(b)
		if err != nil {
			return Page{}, fmt.Errorf("/MediaBox: %w", err)
		}
		p.Box = box
	}
	if b := Inherited(page, "CropBox"); !b.IsNull() {
		crop, err := rect(b)
		if err != nil {
			return Page{}, fmt.Errorf("/CropBox: %w", err)
		}
		// The crop box is clipped to the media box (14.11.2.1); one
		// outside it is ignored.
		c := [4]float64{max(crop[0], p.Box[0]), max(crop[1], p.Box[1]), min(crop[2], p.Box[2]), min(crop[3], p.Box[3])}
		if c[2] > c[0] && c[3] > c[1] {
			p.Box = c
		}
	}
	if p.Box[2] <= p.Box[0] || p.Box[3] <= p.Box[1] {
		return Page{}, errors.New("the page has no area")
	}
	if r := Inherited(page, "Rotate"); !r.IsNull() {
		if r.Kind() != pdf.Integer || r.Int64()%90 != 0 {
			return Page{}, fmt.Errorf("/Rotate is %s, not a multiple of 90", r.String())
		}
		p.Rotate = int((r.Int64()%360 + 360) % 360)
	}
	// /UserUnit is not inherited (Table 31).
	if u := page.Key("UserUnit"); !u.IsNull() {
		p.Unit = u.Float64()
		if (u.Kind() != pdf.Integer && u.Kind() != pdf.Real) || !(p.Unit > 0) || math.IsInf(p.Unit, 0) || math.IsInf(1/p.Unit, 0) {
			return Page{}, fmt.Errorf("/UserUnit is %s, not a positive number", u.String())
		}
	}
	if w, h := p.Size(); math.IsInf(w, 0) || math.IsInf(h, 0) {
		return Page{}, errors.New("the page's size is not finite")
	}
	return p, nil
}

// rect reads a rectangle, its corners put in order.
func rect(v pdf.Value) ([4]float64, error) {
	var r [4]float64
	if v.Kind() != pdf.Array || v.Len() != 4 {
		return r, errors.New("not an array of four numbers")
	}
	for i := range r {
		e := v.Index(i)
		if e.Kind() != pdf.Integer && e.Kind() != pdf.Real {
			return r, errors.New("not an array of four numbers")
		}
		r[i] = e.Float64()
		if math.IsNaN(r[i]) || math.IsInf(r[i], 0) {
			return r, errors.New("not finite")
		}
	}
	return Normal(r), nil
}

// Normal returns r with its corners in order: lower-left, upper-right.
func Normal(r [4]float64) [4]float64 {
	return [4]float64{min(r[0], r[2]), min(r[1], r[3]), max(r[0], r[2]), max(r[1], r[3])}
}

// Finite reports whether every number of r is finite.
func Finite(r [4]float64) bool {
	for _, v := range r {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	return true
}

// Size returns the width and height of the page as shown, in points.
func (p Page) Size() (width, height float64) {
	w, h := (p.Box[2]-p.Box[0])*p.Unit, (p.Box[3]-p.Box[1])*p.Unit
	if p.Rotate == 90 || p.Rotate == 270 {
		return h, w
	}
	return w, h
}

// base returns the matrix that takes a point as shown to user space.
func (p Page) base() [6]float64 {
	k := 1 / p.Unit
	b := p.Box
	switch p.Rotate {
	case 90:
		return [6]float64{0, k, -k, 0, b[2], b[1]}
	case 180:
		return [6]float64{-k, 0, 0, -k, b[2], b[3]}
	case 270:
		return [6]float64{0, -k, k, 0, b[0], b[3]}
	}
	return [6]float64{k, 0, 0, k, b[0], b[1]}
}

// Point returns the point of user space that is shown at x, y.
func (p Page) Point(x, y float64) (ux, uy float64) {
	m := p.base()
	return m[0]*x + m[2]*y + m[4], m[1]*x + m[3]*y + m[5]
}

// Rect returns the rectangle of user space that is shown as r.
func (p Page) Rect(r [4]float64) [4]float64 {
	x0, y0 := p.Point(r[0], r[1])
	x1, y1 := p.Point(r[2], r[3])
	return Normal([4]float64{x0, y0, x1, y1})
}

// Matrix returns the matrix that places in user space a drawing made
// upright in points, its origin shown at x, y: the operand of cm for a form
// drawn in the page's content.
func (p Page) Matrix(x, y float64) [6]float64 {
	m := p.base()
	m[4], m[5] = p.Point(x, y)
	return m
}

// Turn returns the matrix that turns a drawing made upright so that it is
// shown upright on a page with the given /Rotate: the /Matrix of an
// annotation's appearance, which the viewer fits to the annotation's
// rectangle (12.5.5).
func Turn(rotate int) [6]float64 {
	switch rotate {
	case 90:
		return [6]float64{0, 1, -1, 0, 0, 0}
	case 180:
		return [6]float64{-1, 0, 0, -1, 0, 0}
	case 270:
		return [6]float64{0, -1, 1, 0, 0, 0}
	}
	return [6]float64{1, 0, 0, 1, 0, 0}
}

// Shown returns the width and height, as shown and in points, of a
// rectangle of user space.
func (p Page) Shown(r [4]float64) (width, height float64) {
	r = Normal(r)
	w, h := (r[2]-r[0])*p.Unit, (r[3]-r[1])*p.Unit
	if p.Rotate == 90 || p.Rotate == 270 {
		return h, w
	}
	return w, h
}
