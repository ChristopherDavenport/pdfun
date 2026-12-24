package draw

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/jpg"
	"github.com/digitorus/pdf"
)

// identity is the matrix of a form that is drawn as it is.
var identity = [6]float64{1, 0, 0, 1, 0, 0}

// document returns a one-page file and an update to it.
func document(t *testing.T) ([]byte, *incr.Update) {
	t.Helper()
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	u, err := incr.Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return in, u
}

// written writes the update after in, and reads the whole file back.
func written(t *testing.T, in []byte, u *incr.Update) *pdf.Reader {
	t.Helper()
	var b bytes.Buffer
	if _, err := u.WriteTo(&b); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := append(bytes.Clone(in), b.Bytes()...)
	r, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	return r
}

// obj is an object of a file: its number and its value.
type obj struct {
	id uint32
	v  pdf.Value
}

// objects returns the objects of r whose /Subtype is subtype, in number
// order.
func objects(t *testing.T, r *pdf.Reader, subtype string) []obj {
	t.Helper()
	var out []obj
	n := uint32(r.Trailer().Key("Size").Int64())
	for id := uint32(1); id < n; id++ {
		v, err := r.GetObject(id)
		if err != nil {
			continue // a number the file does not use
		}
		if v.Key("Subtype").Name() == subtype {
			out = append(out, obj{id, v})
		}
	}
	return out
}

// at returns the object number id of r.
func at(t *testing.T, r *pdf.Reader, id uint32) pdf.Value {
	t.Helper()
	v, err := r.GetObject(id)
	if err != nil {
		t.Fatalf("object %d: %v", id, err)
	}
	return v
}

// formObj returns the form XObject a Form.Add returned.
func formObj(t *testing.T, r *pdf.Reader, p pdf.Ptr) pdf.Value {
	t.Helper()
	return at(t, r, p.GetID())
}

// data returns the decoded data of a stream.
func data(t *testing.T, v pdf.Value) string {
	t.Helper()
	var b bytes.Buffer
	if _, err := b.ReadFrom(v.Reader()); err != nil {
		t.Fatalf("read stream: %v", err)
	}
	return b.String()
}

// resourceIDs returns the object numbers of the resources of a kind
// ("XObject" or "Font") that a form names, by name.
func resourceIDs(v pdf.Value, kind string) map[string]uint32 {
	m := map[string]uint32{}
	res := v.Key("Resources").Key(kind)
	for _, k := range res.Keys() {
		m[k] = res.Key(k).GetPtr().GetID()
	}
	return m
}

// sample is a 3 by 2 image with the given alpha for each pixel, which is
// opaque for nil.
func sample(alpha []uint8) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, 3, 2))
	pix := []color.NRGBA{
		{255, 0, 0, 255}, {0, 255, 0, 128}, {0, 0, 255, 0},
		{10, 20, 30, 40}, {200, 100, 50, 255}, {1, 2, 3, 4},
	}
	for i, c := range pix {
		if alpha == nil {
			c.A = 255
		} else {
			c.A = alpha[i]
		}
		img.SetNRGBA(i%3, i/3, c)
	}
	return img
}

// TestFillOperators checks the content Fill writes for a box: the colour
// as its components, and the rectangle as its origin and size.
func TestFillOperators(t *testing.T) {
	tests := []struct {
		name string
		c    color.Color
		want string
	}{
		{"nil is black", nil, "0 0 0 rg 10 5 50 20 re f\n"},
		{"red", color.NRGBA{R: 255, A: 255}, "1 0 0 rg 10 5 50 20 re f\n"},
		{"components rounded to four places", color.NRGBA{R: 128, G: 64, B: 32, A: 255}, "0.502 0.251 0.1255 rg 10 5 50 20 re f\n"},
		{"transparency is not painted", color.NRGBA{B: 255, A: 128}, "0 0 1 rg 10 5 50 20 re f\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			f := c.Form(100, 50)
			f.Fill([4]float64{10, 5, 60, 25}, tt.c)
			ref := f.Add(identity)
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
			r := written(t, in, u)
			if got := data(t, formObj(t, r, ref)); got != tt.want {
				t.Errorf("content = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFillFractionalBox(t *testing.T) {
	in, u := document(t)
	c := New(u)
	f := c.Form(100, 50)
	f.Fill([4]float64{10.5, 5, 60, 25.25}, nil)
	ref := f.Add(identity)
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)
	if got, want := data(t, formObj(t, r, ref)), "0 0 0 rg 10.5 5 49.5 20.25 re f\n"; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func TestBorderOperators(t *testing.T) {
	tests := []struct {
		name  string
		box   [4]float64
		c     color.Color
		width float64
		want  string
	}{
		{"inside the edge", [4]float64{10, 5, 60, 25}, nil, 2, "q 0 0 0 RG 2 w 11 6 48 18 re S Q\n"},
		{"blue", [4]float64{10, 5, 60, 25}, color.NRGBA{B: 255, A: 255}, 2, "q 0 0 1 RG 2 w 11 6 48 18 re S Q\n"},
		{"width clamped to half the smaller side", [4]float64{0, 0, 10, 4}, nil, 3, "q 0 0 0 RG 2 w 1 1 8 2 re S Q\n"},
		{"zero width draws nothing", [4]float64{0, 0, 10, 4}, nil, 0, ""},
		{"negative width draws nothing", [4]float64{0, 0, 10, 4}, nil, -1, ""},
		{"NaN width draws nothing", [4]float64{0, 0, 10, 4}, nil, math.NaN(), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			f := c.Form(100, 50)
			f.Border(tt.box, tt.c, tt.width)
			ref := f.Add(identity)
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
			r := written(t, in, u)
			if got := data(t, formObj(t, r, ref)); got != tt.want {
				t.Errorf("content = %q, want %q", got, tt.want)
			}
		})
	}
}

// markBox is the box of the Mark tests: wider than high, so the mark is
// as large as its height and lies in the middle, 25 points in from the
// left.
var markBox = [4]float64{0, 0, 100, 50}

func TestMarkOperators(t *testing.T) {
	tests := []struct {
		name  string
		shape Shape
		c     color.Color
		want  string
	}{
		{
			"tick", Tick, nil,
			"q 0 0 0 RG 5 w 1 J 1 j 35 25 m 46 13 l 65 38 l S Q\n",
		},
		{
			"cross", Cross, nil,
			"q 0 0 0 RG 5 w 1 J 36 11 m 64 39 l S 36 39 m 64 11 l S Q\n",
		},
		{
			// A circle of radius 14 about (50, 25): four curves, from the
			// rightmost point round, with control points at k = 0.28 * 0.5523
			// of the radius from each end.
			"dot", Dot, color.NRGBA{R: 255, A: 255},
			"q 1 0 0 rg 64 25 m 64 32.7322 57.7322 39 50 39 c 42.2678 39 36 32.7322 36 25 c " +
				"36 17.2678 42.2678 11 50 11 c 57.7322 11 64 17.2678 64 25 c f Q\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			f := c.Form(100, 50)
			if err := f.Mark(tt.shape, markBox, tt.c); err != nil {
				t.Fatal(err)
			}
			ref := f.Add(identity)
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
			r := written(t, in, u)
			if got := data(t, formObj(t, r, ref)); got != tt.want {
				t.Errorf("content = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMarkUnknownShape(t *testing.T) {
	_, u := document(t)
	f := New(u).Form(100, 50)
	if err := f.Mark(Shape(9), markBox, nil); err == nil {
		t.Fatal("no error for an unknown shape")
	}
	if len(f.content) != 0 {
		t.Errorf("content after the error = %q, want none", f.content)
	}
}

func TestFormBox(t *testing.T) {
	tests := []struct {
		name   string
		matrix [6]float64
		want   []float64 // the /Matrix entries, nil for none
	}{
		{"identity has no matrix", identity, nil},
		{"scaled and moved", [6]float64{2, 0, 0, 2, 5, 6}, []float64{2, 0, 0, 2, 5, 6}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			f := c.Form(100, 50)
			if w, h := f.Size(); w != 100 || h != 50 {
				t.Fatalf("Size = %v, %v", w, h)
			}
			ref := f.Add(tt.matrix)
			r := written(t, in, u)
			v := formObj(t, r, ref)
			if v.Key("Subtype").Name() != "Form" {
				t.Errorf("subtype = %q, want Form", v.Key("Subtype").Name())
			}
			box := v.Key("BBox")
			if box.Len() != 4 || box.Index(2).Float64() != 100 || box.Index(3).Float64() != 50 || box.Index(0).Float64() != 0 {
				t.Errorf("BBox = %v", box)
			}
			m := v.Key("Matrix")
			if tt.want == nil {
				if m.Kind() != pdf.Null {
					t.Errorf("Matrix = %v, want none", m)
				}
				return
			}
			if m.Len() != 6 {
				t.Fatalf("Matrix has %d entries", m.Len())
			}
			for i, want := range tt.want {
				if got := m.Index(i).Float64(); got != want {
					t.Errorf("Matrix[%d] = %v, want %v", i, got, want)
				}
			}
		})
	}
}

func TestImageGeometry(t *testing.T) {
	// A 2 by 1 image is scaled to the largest size that fits its box, and
	// centred in it.
	tests := []struct {
		name string
		box  [4]float64
		want string // the operands of cm, before the resource name
	}{
		{"width limits", [4]float64{0, 0, 100, 100}, "100 0 0 50 0 25"},
		{"height limits", [4]float64{0, 0, 40, 100}, "40 0 0 20 0 40"},
		{"moved and centred", [4]float64{10, 10, 30, 30}, "20 0 0 10 10 15"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			img := image.NewNRGBA(image.Rect(0, 0, 2, 1))
			f := c.Form(100, 100)
			if err := f.Image(img, tt.box); err != nil {
				t.Fatal(err)
			}
			ref := f.Add(identity)
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
			r := written(t, in, u)
			v := formObj(t, r, ref)
			xo := resourceIDs(v, "XObject")
			if len(xo) != 1 {
				t.Fatalf("resources name %d XObjects, want 1", len(xo))
			}
			var name string
			for k := range xo {
				name = k
			}
			if want := "q " + tt.want + " cm /" + name + " Do Q\n"; data(t, v) != want {
				t.Errorf("content = %q, want %q", data(t, v), want)
			}
		})
	}
}

func TestImageWrittenOnce(t *testing.T) {
	tests := []struct {
		name  string
		img   *image.NRGBA
		alpha bool // whether the image has a soft mask
	}{
		{"opaque image", sample(nil), false},
		{"translucent image", sample([]uint8{255, 128, 0, 40, 255, 4}), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			// The same image is drawn in three forms, each at its own place,
			// so the second and third must not write it again.
			var refs []pdf.Ptr
			for i := range 3 {
				f := c.Form(120, 20)
				x := float64(i * 40)
				if err := f.Image(tt.img, [4]float64{x, 0, x + 30, 20}); err != nil {
					t.Fatal(err)
				}
				refs = append(refs, f.Add(identity))
			}
			if err := c.Finish(); err != nil {
				t.Fatal(err)
			}
			r := written(t, in, u)
			images := objects(t, r, "Image")
			if want := 1 + boolInt(tt.alpha); len(images) != want {
				t.Fatalf("%d image objects, want 1 image and %d soft mask", len(images), boolInt(tt.alpha))
			}
			var image0 uint32
			for _, o := range images {
				if o.v.Key("ColorSpace").Name() == "DeviceRGB" {
					image0 = o.id
				}
			}
			for i, p := range refs {
				xo := resourceIDs(formObj(t, r, p), "XObject")
				if len(xo) != 1 {
					t.Fatalf("form %d names %d XObjects", i, len(xo))
				}
				for _, id := range xo {
					if id != image0 {
						t.Errorf("form %d draws object %d, want the image %d", i, id, image0)
					}
				}
			}
		})
	}
}

func TestImageDistinctImagesAreWrittenSeparately(t *testing.T) {
	in, u := document(t)
	c := New(u)
	for _, img := range []*image.NRGBA{sample(nil), sample([]uint8{0, 1, 2, 3, 4, 5})} {
		f := c.Form(10, 10)
		if err := f.Image(img, [4]float64{0, 0, 10, 10}); err != nil {
			t.Fatal(err)
		}
		f.Add(identity)
	}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)
	// One opaque image, and a second with its soft mask.
	if n := len(objects(t, r, "Image")); n != 3 {
		t.Errorf("%d image objects, want 3", n)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestImageSamples checks the stream of an image: its colour and alpha are
// the ones given, not premultiplied or changed in any other way.
func TestImageSamples(t *testing.T) {
	alpha := []uint8{255, 128, 0, 40, 255, 4}
	in, u := document(t)
	c := New(u)
	img := sample(alpha)
	f := c.Form(10, 10)
	if err := f.Image(img, [4]float64{0, 0, 10, 10}); err != nil {
		t.Fatal(err)
	}
	f.Add(identity)
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)

	var wantRGB, wantAlpha []byte
	for y := 0; y < 2; y++ {
		for x := 0; x < 3; x++ {
			p := img.NRGBAAt(x, y)
			wantRGB = append(wantRGB, p.R, p.G, p.B)
			wantAlpha = append(wantAlpha, p.A)
		}
	}
	images := objects(t, r, "Image")
	if len(images) != 2 {
		t.Fatalf("%d image objects, want an image and its soft mask", len(images))
	}
	var rgbObj, maskObj obj
	for _, o := range images {
		if o.v.Key("ColorSpace").Name() == "DeviceRGB" {
			rgbObj = o
		} else {
			maskObj = o
		}
	}
	if rgbObj.id == 0 || maskObj.id == 0 {
		t.Fatalf("image %d and mask %d not found", rgbObj.id, maskObj.id)
	}
	if w, h := rgbObj.v.Key("Width").Int64(), rgbObj.v.Key("Height").Int64(); w != 3 || h != 2 {
		t.Errorf("image is %dx%d, want 3x2", w, h)
	}
	if bpc := rgbObj.v.Key("BitsPerComponent").Int64(); bpc != 8 {
		t.Errorf("BitsPerComponent = %d", bpc)
	}
	if got := rgbObj.v.Key("SMask").GetPtr().GetID(); got != maskObj.id {
		t.Errorf("/SMask is object %d, want %d", got, maskObj.id)
	}
	if got := data(t, rgbObj.v); got != string(wantRGB) {
		t.Errorf("RGB samples = %v, want %v", []byte(got), wantRGB)
	}
	if got := maskObj.v.Key("ColorSpace").Name(); got != "DeviceGray" {
		t.Errorf("soft mask colour space = %q", got)
	}
	if got := data(t, maskObj.v); got != string(wantAlpha) {
		t.Errorf("alpha samples = %v, want %v", []byte(got), wantAlpha)
	}
}

func TestImageOpaqueHasNoSoftMask(t *testing.T) {
	in, u := document(t)
	c := New(u)
	f := c.Form(10, 10)
	if err := f.Image(sample(nil), [4]float64{0, 0, 10, 10}); err != nil {
		t.Fatal(err)
	}
	f.Add(identity)
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)
	images := objects(t, r, "Image")
	if len(images) != 1 {
		t.Fatalf("%d image objects, want 1", len(images))
	}
	if k := images[0].v.Key("SMask"); k.Kind() != pdf.Null {
		t.Errorf("opaque image has /SMask")
	}
}

// rowImage is an image of a type that cannot be a map key: its value holds
// a slice.
type rowImage struct{ pix []color.NRGBA }

func (r rowImage) ColorModel() color.Model { return color.NRGBAModel }
func (r rowImage) Bounds() image.Rectangle { return image.Rect(0, 0, len(r.pix), 1) }
func (r rowImage) At(x, y int) color.Color { return r.pix[x] }

func TestImageOfUncomparableType(t *testing.T) {
	in, u := document(t)
	c := New(u)
	img := rowImage{pix: []color.NRGBA{{R: 9, G: 8, B: 7, A: 255}, {R: 1, G: 2, B: 3, A: 255}}}
	var refs []pdf.Ptr
	for range 2 {
		f := c.Form(10, 10)
		if err := f.Image(img, [4]float64{0, 0, 10, 10}); err != nil {
			t.Fatalf("image of an uncomparable type: %v", err)
		}
		refs = append(refs, f.Add(identity))
	}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	r := written(t, in, u)
	want := "\x09\x08\x07\x01\x02\x03"
	for i, p := range refs {
		xo := resourceIDs(formObj(t, r, p), "XObject")
		for _, id := range xo {
			if got := data(t, at(t, r, id)); got != want {
				t.Errorf("form %d: samples %q, want %q", i, got, want)
			}
		}
	}
}

// bigImage claims more pixels than an image may have. Its pixels are never
// read, because the size is refused first.
type bigImage struct{}

func (bigImage) ColorModel() color.Model { return color.NRGBAModel }
func (bigImage) Bounds() image.Rectangle { return image.Rect(0, 0, 5000, 5000) }
func (bigImage) At(x, y int) color.Color { panic("read of an image refused for its size") }

func TestImageRefused(t *testing.T) {
	tests := []struct {
		name string
		img  image.Image
		want string
	}{
		{"nil", nil, "no image"},
		{"nil pointer", (*image.NRGBA)(nil), "no image"},
		{"empty", image.NewNRGBA(image.Rect(0, 0, 0, 0)), "the image is empty"},
		{"too many pixels", bigImage{}, "more than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, u := document(t)
			f := New(u).Form(10, 10)
			err := f.Image(tt.img, [4]float64{0, 0, 10, 10})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one with %q", err, tt.want)
			}
		})
	}
}

// photo returns a test JPEG file, with an Exif orientation unless it is 0.
func photo(t *testing.T, name string, orientation byte) *jpg.Image {
	t.Helper()
	b, err := os.ReadFile("../../jpg/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if orientation != 0 {
		exif := "\xFF\xE1\x00\x22Exif\x00\x00II*\x00\x08\x00\x00\x00\x01\x00\x12\x01\x03\x00\x01\x00\x00\x00" + string(orientation) + "\x00\x00\x00\x00\x00\x00\x00"
		b = slices.Concat(b[:2], []byte(exif), b[2:])
	}
	m, err := jpg.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestJPEG: a JPEG picture is written once, with its own data, and described
// as it is stored.
func TestJPEG(t *testing.T) {
	for _, tt := range []struct{ name, space string }{
		{"video-001.q50.420.jpeg", "DeviceRGB"},
		{"video-001.q50.420.progressive.jpeg", "DeviceRGB"},
		{"video-001.rgb.jpeg", "DeviceRGB"},
		{"video-005.gray.q50.2x2.jpeg", "DeviceGray"},
		{"video-001.cmyk.jpeg", "DeviceCMYK"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in, u := document(t)
			c := New(u)
			m := photo(t, tt.name, 6)
			for range 2 {
				f := c.Form(10, 10)
				if err := f.Image(m, [4]float64{0, 0, 10, 10}); err != nil {
					t.Fatal(err)
				}
				f.Add(identity)
			}
			var b bytes.Buffer
			b.Write(in)
			if _, err := u.WriteTo(&b); err != nil {
				t.Fatal(err)
			}
			if n := bytes.Count(b.Bytes(), m.Data()); n != 1 {
				t.Errorf("the data are in the file %d times", n)
			}
			r, _, err := xref.Open(bytes.NewReader(b.Bytes()), int64(b.Len()))
			if err != nil {
				t.Fatal(err)
			}
			images := objects(t, r, "Image")
			if len(images) != 1 {
				t.Fatalf("%d images", len(images))
			}
			v := images[0].v
			w, h := m.Stored()
			if v.Key("Width").Int64() != int64(w) || v.Key("Height").Int64() != int64(h) || v.Key("BitsPerComponent").Int64() != 8 ||
				v.Key("Filter").Name() != "DCTDecode" || v.Key("ColorSpace").Name() != tt.space || v.Key("Length").Int64() != int64(len(m.Data())) {
				t.Errorf("image %v", v)
			}
			want := ""
			if tt.space == "DeviceCMYK" {
				want = "[1 0 1 0 1 0 1 0]"
			}
			if d := v.Key("Decode"); (d.Kind() != pdf.Null) != (want != "") || want != "" && d.String() != want {
				t.Errorf("Decode %v, want %s", d, want)
			}
		})
	}
}

// TestJPEGTurned: the matrix of a picture takes each of its pixels to where the
// picture has it when upright, in the middle of the box.
func TestJPEGTurned(t *testing.T) {
	box := [4]float64{10, 20, 210, 120}
	for orientation := byte(1); orientation <= 8; orientation++ {
		in, u := document(t)
		c := New(u)
		m := photo(t, "video-001.q50.420.jpeg", orientation)
		if m.Orientation() != int(orientation) {
			t.Fatalf("orientation %d, want %d", m.Orientation(), orientation)
		}
		f := c.Form(300, 300)
		if err := f.Image(m, box); err != nil {
			t.Fatal(err)
		}
		ref := f.Add(identity)
		content := data(t, formObj(t, written(t, in, u), ref))
		var a [6]float64
		if _, err := fmt.Sscanf(content, "q %g %g %g %g %g %g cm", &a[0], &a[1], &a[2], &a[3], &a[4], &a[5]); err != nil {
			t.Fatalf("%q: %v", content, err)
		}
		if strings.Contains(content, "-0 ") {
			t.Errorf("a zero with a sign in %q", content)
		}
		sw, sh := m.Stored()
		size := m.Bounds().Size()
		scale := min(200/float64(size.X), 100/float64(size.Y))
		left, top := 110-scale*float64(size.X)/2, 70+scale*float64(size.Y)/2
		stored := photo(t, "video-001.q50.420.jpeg", 0)
		for _, p := range []image.Point{{0, 0}, {sw - 1, 0}, {0, sh - 1}, {sw - 1, sh - 1}, {40, 70}, {101, 13}} {
			// The middle of the pixel on the unit square, whose top is 1.
			px, py := (float64(p.X)+0.5)/float64(sw), 1-(float64(p.Y)+0.5)/float64(sh)
			x := int(math.Floor((a[0]*px + a[2]*py + a[4] - left) / scale))
			y := int(math.Floor((top - (a[1]*px + a[3]*py + a[5])) / scale))
			if got, want := m.At(x, y), stored.At(p.X, p.Y); got != want {
				t.Errorf("orientation %d: pixel %v is drawn at %d, %d, where the picture has %v, not %v", orientation, p, x, y, got, want)
			}
		}
	}
}

// TestLargeJPEG: a picture may be larger than one written as its pixels.
func TestLargeJPEG(t *testing.T) {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 4100, 4100)), nil); err != nil {
		t.Fatal(err)
	}
	m, err := jpg.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	_, u := document(t)
	if err := New(u).Form(10, 10).Image(m, [4]float64{0, 0, 10, 10}); err != nil {
		t.Error(err)
	}
}
