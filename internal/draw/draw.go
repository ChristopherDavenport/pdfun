// Package draw makes the form XObjects that show what this library puts on
// pages: images, text, check marks and boxes (ISO 32000-2, 8.10). A
// signature's appearance and a page stamp are both such forms.
//
// A Context belongs to one incremental update and shares among its forms
// what they have in common: each image is written once, and each font once,
// with the glyphs of all the text set in it. Finish writes the fonts, so it
// must be called after the last form and before the update is written.
//
// Coordinates are in points from the form's lower-left corner, y up.
package draw

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math"
	"reflect"
	"strconv"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/jpg"
	"github.com/digitorus/pdf"
	"github.com/go-text/typesetting/bidi"
	"github.com/go-text/typesetting/segmenter"
)

// Context is the drawing of one update.
type Context struct {
	u      *incr.Update
	images map[image.Image]placed
	fonts  map[*font.Font]*embedded
	order  []*embedded // fonts, in the order of their first use
	std    pdf.Ptr     // Helvetica, once it is used

	// Kept for composed lines: what cuts them up, and what fonts can shape.
	para   bidi.Paragraph
	seg    segmenter.Segmenter
	shapes map[shapingKey]bool
}

// placed is an image written to the update.
type placed struct {
	ref  pdf.Ptr
	w, h float64    // in pixels, as shown
	turn [6]float64 // takes the unit square to itself, the image upright
}

// New returns a context that writes to u.
func New(u *incr.Update) *Context {
	return &Context{u: u, images: map[image.Image]placed{}, fonts: map[*font.Font]*embedded{}}
}

// Form is a form XObject being drawn.
type Form struct {
	c       *Context
	w, h    float64
	content []byte
	xobj    []resource
	fonts   []resource
}

// resource is a named resource of a form.
type resource struct {
	name string
	ref  pdf.Ptr
}

// Form starts a form whose box is width by height.
func (c *Context) Form(width, height float64) *Form {
	return &Form{c: c, w: width, h: height}
}

// Size returns the width and height of the form's box.
func (f *Form) Size() (width, height float64) { return f.w, f.h }

// Add writes the form with the given /Matrix and returns it.
func (f *Form) Add(matrix [6]float64) pdf.Ptr {
	dict := fmt.Appendf(nil, "/Type /XObject /Subtype /Form /BBox [0 0 %s %s]", num(f.w), num(f.h))
	if matrix != [6]float64{1, 0, 0, 1, 0, 0} {
		dict = append(dict, " /Matrix ["...)
		for i, v := range matrix {
			if i > 0 {
				dict = append(dict, ' ')
			}
			dict = append(dict, num(v)...)
		}
		dict = append(dict, ']')
	}
	dict = append(dict, " /Resources <<"...)
	dict = appendResources(dict, "XObject", f.xobj)
	dict = appendResources(dict, "Font", f.fonts)
	dict = append(dict, ">>\n"...)
	return f.c.u.Add(incr.StreamBody(dict, f.content))
}

func appendResources(dst []byte, kind string, rs []resource) []byte {
	if len(rs) == 0 {
		return dst
	}
	dst = append(incr.AppendName(dst, kind), " <<"...)
	for _, r := range rs {
		dst = append(incr.AppendRef(append(incr.AppendName(dst, r.name), ' '), r.ref), ' ')
	}
	return append(dst, ">>"...)
}

// use names a resource in a list, once.
func use(list *[]resource, r resource) {
	for _, have := range *list {
		if have.name == r.name {
			return
		}
	}
	*list = append(*list, r)
}

// num formats a number for a content stream.
func num(v float64) string {
	return strconv.FormatFloat(math.Round(v*1e4)/1e4, 'f', -1, 64)
}

// rgb appends a colour's components, without its transparency; nil is
// black.
func rgb(dst []byte, c color.Color) []byte {
	if c == nil {
		return append(dst, "0 0 0"...)
	}
	n := color.NRGBAModel.Convert(c).(color.NRGBA)
	return fmt.Appendf(dst, "%s %s %s", num(float64(n.R)/255), num(float64(n.G)/255), num(float64(n.B)/255))
}

// Fill paints the box with a colour.
func (f *Form) Fill(box [4]float64, c color.Color) {
	f.content = append(rgb(f.content, c), " rg "...)
	f.content = fmt.Appendf(f.content, "%s %s %s %s re f\n", num(box[0]), num(box[1]), num(box[2]-box[0]), num(box[3]-box[1]))
}

// Border draws a line of the given width just inside the box's edge.
func (f *Form) Border(box [4]float64, c color.Color, width float64) {
	if !(width > 0) {
		return
	}
	width = min(width, (box[2]-box[0])/2, (box[3]-box[1])/2)
	f.content = append(rgb(append(f.content, "q "...), c), " RG "...)
	f.content = fmt.Appendf(f.content, "%s w %s %s %s %s re S Q\n", num(width),
		num(box[0]+width/2), num(box[1]+width/2), num(box[2]-box[0]-width), num(box[3]-box[1]-width))
}

// Shape is a mark drawn with lines.
type Shape int

const (
	// Tick is a check mark.
	Tick Shape = iota + 1
	// Cross is two diagonals.
	Cross
	// Dot is a filled circle, as a chosen radio button has.
	Dot
)

// Mark draws a shape in the middle of the box, as large as fits.
func (f *Form) Mark(s Shape, box [4]float64, c color.Color) error {
	if s != Tick && s != Cross && s != Dot {
		return fmt.Errorf("shape %d not known", s) // before anything is drawn
	}
	side := min(box[2]-box[0], box[3]-box[1])
	x, y := (box[0]+box[2]-side)/2, (box[1]+box[3]-side)/2
	at := func(px, py float64) string { return num(x+px*side) + " " + num(y+py*side) }
	f.content = append(f.content, "q "...)
	switch s {
	case Tick:
		f.content = append(rgb(f.content, c), " RG "...)
		f.content = fmt.Appendf(f.content, "%s w 1 J 1 j %s m %s l %s l S", num(side/10), at(0.2, 0.5), at(0.42, 0.26), at(0.8, 0.76))
	case Cross:
		f.content = append(rgb(f.content, c), " RG "...)
		f.content = fmt.Appendf(f.content, "%s w 1 J %s m %s l S %s m %s l S", num(side/10), at(0.22, 0.22), at(0.78, 0.78), at(0.22, 0.78), at(0.78, 0.22))
	case Dot:
		// A circle of four curves; k is the distance of their control points.
		const r, k = 0.28, 0.28 * 0.5523
		f.content = append(rgb(f.content, c), " rg "...)
		f.content = fmt.Appendf(f.content, "%s m %s %s %s c %s %s %s c %s %s %s c %s %s %s c f",
			at(0.5+r, 0.5),
			at(0.5+r, 0.5+k), at(0.5+k, 0.5+r), at(0.5, 0.5+r),
			at(0.5-k, 0.5+r), at(0.5-r, 0.5+k), at(0.5-r, 0.5),
			at(0.5-r, 0.5-k), at(0.5-k, 0.5-r), at(0.5, 0.5-r),
			at(0.5+k, 0.5-r), at(0.5+r, 0.5-k), at(0.5+r, 0.5))
	}
	f.content = append(f.content, " Q\n"...)
	return nil
}

// Image draws an image in the box, scaled to fit and centred, its
// transparency kept.
func (f *Form) Image(img image.Image, box [4]float64) error {
	p, err := f.c.image(img)
	if err != nil {
		return err
	}
	bw, bh := box[2]-box[0], box[3]-box[1]
	scale := min(bw/p.w, bh/p.h)
	dw, dh := p.w*scale, p.h*scale
	x, y := box[0]+(bw-dw)/2, box[1]+(bh-dh)/2
	m := p.turn
	name := "Im" + strconv.Itoa(int(p.ref.GetID()))
	use(&f.xobj, resource{name: name, ref: p.ref})
	f.content = fmt.Appendf(f.content, "q %s %s %s %s %s %s cm /%s Do Q\n",
		num(m[0]*dw), num(m[1]*dh), num(m[2]*dw), num(m[3]*dh), num(x+m[4]*dw), num(y+m[5]*dh), name)
	return nil
}

// turns are the matrices that show a picture upright, by its Exif
// orientation, on the unit square an image is drawn on.
var turns = [9][6]float64{
	1: {1, 0, 0, 1, 0, 0},
	2: {-1, 0, 0, 1, 1, 0},  // mirrored
	3: {-1, 0, 0, -1, 1, 1}, // upside down
	4: {1, 0, 0, -1, 0, 1},  // mirrored, upside down
	5: {0, -1, -1, 0, 1, 1}, // mirrored, on its side
	6: {0, -1, 1, 0, 0, 1},  // to be turned right
	7: {0, 1, 1, 0, 0, 0},   // mirrored, on its other side
	8: {0, 1, -1, 0, 1, 0},  // to be turned left
}

// maxImagePixels bounds the size of an image that is written as its pixels.
const maxImagePixels = 1 << 24

// ImageSize returns the width and height of an image in pixels, and an error
// for one that cannot be drawn: none, an empty one or one too large. A JPEG
// picture is as large as package jpg takes.
func ImageSize(img image.Image) (w, h int, err error) {
	// A nil pointer in the interface, as a failed decode leaves, is none either.
	if v := reflect.ValueOf(img); img == nil || v.Kind() == reflect.Pointer && v.IsNil() {
		return 0, 0, errors.New("no image")
	}
	b := img.Bounds()
	w, h = b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return 0, 0, errors.New("the image is empty")
	}
	if _, ok := img.(*jpg.Image); !ok && w > maxImagePixels/h {
		return 0, 0, fmt.Errorf("the image has more than %d pixels", maxImagePixels)
	}
	return w, h, nil
}

// image writes img as an image XObject; an image drawn before is not written
// again.
func (c *Context) image(img image.Image) (placed, error) {
	w, h, err := ImageSize(img)
	if err != nil {
		return placed{}, err
	}
	// Images are compared as map keys, which panics for a type that cannot be.
	comparable := reflect.TypeOf(img).Comparable()
	if comparable {
		if p, ok := c.images[img]; ok {
			return p, nil
		}
	}
	p := placed{w: float64(w), h: float64(h), turn: turns[1]}
	if photo, ok := img.(*jpg.Image); ok {
		p.ref, p.turn = c.jpeg(photo), turns[photo.Orientation()]
	} else if p.ref, err = c.pixels(img, w, h); err != nil {
		return placed{}, err
	}
	if comparable {
		c.images[img] = p
	}
	return p, nil
}

// jpeg writes a JPEG picture as it is (ISO 32000-2, 7.4.8).
func (c *Context) jpeg(m *jpg.Image) pdf.Ptr {
	w, h := m.Stored()
	space := "/DeviceRGB"
	switch m.Components() {
	case 1:
		space = "/DeviceGray"
	case 4:
		space = "/DeviceCMYK /Decode [1 0 1 0 1 0 1 0]" // the samples are inverted
	}
	return c.u.Add(incr.StreamBody(fmt.Appendf(nil, "/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent 8 /Filter /DCTDecode\n", w, h, space), m.Data()))
}

// pixels writes the w by h pixels of img, 8-bit RGB with their alpha as a soft
// mask when there is any.
func (c *Context) pixels(img image.Image, w, h int) (pdf.Ptr, error) {
	n := image.NewNRGBA(image.Rect(0, 0, w, h))
	draw.Draw(n, n.Bounds(), img, img.Bounds().Min, draw.Src)
	rgb := make([]byte, 0, 3*w*h)
	alpha := make([]byte, 0, w*h)
	opaque := true
	for i := 0; i < len(n.Pix); i += 4 {
		rgb = append(rgb, n.Pix[i:i+3]...)
		alpha = append(alpha, n.Pix[i+3])
		opaque = opaque && n.Pix[i+3] == 0xff
	}
	dict := fmt.Appendf(nil, "/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode\n", w, h)
	if !opaque {
		z, err := deflate(alpha)
		if err != nil {
			return pdf.Ptr{}, err
		}
		mask := c.u.Add(incr.StreamBody(fmt.Appendf(nil, "/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode\n", w, h), z))
		dict = append(incr.AppendRef(append(dict, "/SMask "...), mask), '\n')
	}
	z, err := deflate(rgb)
	if err != nil {
		return pdf.Ptr{}, err
	}
	return c.u.Add(incr.StreamBody(dict, z)), nil
}

func deflate(data []byte) ([]byte, error) {
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
