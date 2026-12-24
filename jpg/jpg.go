// Package jpg reads JPEG files so that they can be put in a PDF file as they
// are. An image decoded with image/jpeg is written as its pixels, compressed
// without loss, which makes a photograph several times larger; an [Image] of
// this package is written with its JPEG data, and loses nothing.
//
// An *Image is an image.Image, so it goes wherever the library takes one: the
// image of a stamp.Mark or a sign.Appearance, the logo or a signer's image of
// an audit.Record.
//
//	photo, err := jpg.Parse(data)
//	...
//	mark := stamp.Mark{Page: 1, Rect: rect, Image: photo}
//
// What is written is the compressed picture and what is needed to decode it.
// The rest of the file stays out of the document: Exif, which can hold the
// place and time a photograph was taken and the camera's serial number, its
// thumbnail, XMP, comments, and whatever follows the picture, such as a phone's
// second picture or film. Exif's orientation is applied: a photograph taken
// with the camera on its side is shown upright, and Bounds is its size so
// shown. A colour profile stays out too, so colours are the device's, as they
// are for an image decoded with image/jpeg.
//
// Files are taken to come from strangers. Parse decodes the picture once, so
// that a file that is damaged or cut short is an error then and not a hole in
// a signed document. That takes time and memory by the number of pixels, up to
// about 8 bytes for each, and 16 for those of a progressive file, however short
// the file is; so Parse refuses more than 2^26 pixels (67 million), or 2^24 of
// a progressive one, and a caller bounds how many files it reads at once.
package jpg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"slices"
	"sync"
)

// ErrUnsupported is returned, wrapped, for a JPEG file of a kind PDF readers
// or image/jpeg do not decode: lossless, hierarchical or arithmetic coding,
// samples of other than 8 bits, two components, four without the Adobe marker
// that says what they are, and unusual sampling.
var ErrUnsupported = errors.New("kind of JPEG file not supported")

const (
	maxPixels            = 1 << 26
	maxProgressivePixels = 1 << 24 // decoding holds every coefficient
	// maxScans bounds the passes over the picture, each of which may take few
	// bytes in a progressive file. Encoders make about ten.
	maxScans = 100
)

// Image is a JPEG picture, which [Parse] makes. It is safe for concurrent use,
// and nothing it says changes.
type Image struct {
	data        []byte
	w, h        int // as stored
	components  int
	orientation int
	model       color.Model
	pixels      func() image.Image // decodes the data, once
}

// Parse reads a JPEG file: baseline, extended or progressive, with one
// component (grey), three (YCbCr or RGB) or four (CMYK or YCCK, as Adobe's
// programs write them). It keeps no reference to file.
func Parse(file []byte) (*Image, error) {
	m, err := read(file)
	if err != nil {
		return nil, fmt.Errorf("jpg: %w", err)
	}
	pixels, err := jpeg.Decode(bytes.NewReader(m.data))
	if err != nil {
		var unsupported jpeg.UnsupportedError
		if errors.As(err, &unsupported) {
			return nil, fmt.Errorf("jpg: %s: %w", string(unsupported), ErrUnsupported)
		}
		return nil, fmt.Errorf("jpg: %w", err)
	}
	m.model = pixels.ColorModel()
	// The pixels are not kept: most images are only written.
	m.pixels = sync.OnceValue(func() image.Image {
		again, err := jpeg.Decode(bytes.NewReader(m.data))
		if err != nil { // the same bytes have been decoded before
			return image.NewUniform(color.Transparent)
		}
		return again
	})
	return m, nil
}

// Data returns the JPEG data to embed, without metadata; it must not be
// changed. Its pixels are as stored: see Orientation. Those of four components
// are inverted, as Adobe's programs write them: 255 is no ink.
func (m *Image) Data() []byte { return m.data }

// Stored returns the width and height of the picture in Data, before it is
// turned.
func (m *Image) Stored() (width, height int) { return m.w, m.h }

// Components returns the number of colour components: 1 for grey, 3 for RGB,
// which Data may hold as YCbCr, and 4 for CMYK.
func (m *Image) Components() int { return m.components }

// Orientation returns how the picture in Data is turned to be upright, as Exif
// numbers it, from 1, not at all, to 8.
func (m *Image) Orientation() int { return m.orientation }

// ColorModel implements image.Image.
func (m *Image) ColorModel() color.Model { return m.model }

// Bounds implements image.Image: the size of the picture when upright.
func (m *Image) Bounds() image.Rectangle {
	if m.orientation >= 5 {
		return image.Rect(0, 0, m.h, m.w)
	}
	return image.Rect(0, 0, m.w, m.h)
}

// At implements image.Image: the pixels of the picture when upright. The first
// call decodes the picture, which is then kept.
func (m *Image) At(x, y int) color.Color {
	b := m.Bounds()
	if !(image.Point{X: x, Y: y}).In(b) {
		return m.model.Convert(color.Transparent)
	}
	right, down := b.Dx()-1-x, b.Dy()-1-y // from the other sides
	switch m.orientation {
	case 2:
		x = right
	case 3:
		x, y = right, down
	case 4:
		y = down
	case 5:
		x, y = y, x
	case 6:
		x, y = y, right
	case 7:
		x, y = down, right
	case 8:
		x, y = down, x
	}
	return m.pixels().At(x, y)
}

// Markers, the second byte of each after 0xFF.
const (
	sof0  = 0xC0 // baseline
	sof1  = 0xC1 // extended sequential
	sof2  = 0xC2 // progressive
	dht   = 0xC4
	jpgn  = 0xC8 // reserved
	dac   = 0xCC // arithmetic coding
	sof15 = 0xCF
	rst0  = 0xD0
	rst7  = 0xD7
	soi   = 0xD8
	eoi   = 0xD9
	sos   = 0xDA
	dqt   = 0xDB
	dri   = 0xDD
	app0  = 0xE0
	app1  = 0xE1
	app14 = 0xEE
	app15 = 0xEF
	com   = 0xFE
)

var errShort = errors.New("the file is cut short")

// reader takes a JPEG file apart into the segments that are kept.
type reader struct {
	kept        []byte // the segments of the picture, without SOI and EOI
	w, h        int
	ids         []byte // of the components; nil before the frame header
	scanned     []bool // which of them a scan has held
	scans       int
	progressive bool
	jfif, adobe bool
	transform   byte // of the Adobe marker
	orientation int  // 0 until Exif says
}

// read finds the picture in the file and copies it, with an Adobe marker of
// its own in place of the marks that say how its colours are stored, on which
// readers do not agree when two of them differ.
func read(file []byte) (*Image, error) {
	if len(file) < 2 || file[0] != 0xFF || file[1] != soi {
		return nil, errors.New("not a JPEG file")
	}
	r := &reader{kept: make([]byte, 0, len(file))}
	if err := r.segments(file[2:]); err != nil {
		return nil, err
	}
	if r.scans == 0 {
		return nil, errors.New("no picture in the file")
	}
	for i, done := range r.scanned {
		if !done {
			return nil, fmt.Errorf("no data for component %d", i+1)
		}
	}

	data := []byte{0xFF, soi}
	switch len(r.ids) {
	case 3:
		// As libjpeg decides, and image/jpeg.
		ycc := byte(1)
		if !r.jfif && (r.adobe && r.transform == 0 || !r.adobe && string(r.ids) == "RGB") {
			ycc = 0
		}
		data = appendAdobe(data, ycc)
	case 4:
		if !r.adobe {
			return nil, fmt.Errorf("four components without an Adobe marker: %w", ErrUnsupported)
		}
		data = appendAdobe(data, min(r.transform, 1)*2)
	}
	data = append(append(data, r.kept...), 0xFF, eoi)
	return &Image{
		data: slices.Clip(data), w: r.w, h: r.h,
		components: len(r.ids), orientation: max(r.orientation, 1),
	}, nil
}

// appendAdobe appends the APP14 segment that says how colours are stored: 0
// for RGB and CMYK as they are, 1 for YCbCr, 2 for YCCK.
func appendAdobe(b []byte, transform byte) []byte {
	b = append(b, 0xFF, app14, 0, 14)
	b = append(b, "Adobe"...)
	return append(b, 0, 100, 0, 0, 0, 0, transform)
}

// segments reads the segments of the file after its first marker, up to the
// marker that ends the picture.
func (r *reader) segments(b []byte) error {
	for {
		// Bytes between segments, and markers without one that should not be
		// there, are passed over, as decoders do.
		i := bytes.IndexByte(b, 0xFF)
		if i < 0 {
			return errShort
		}
		for i < len(b) && b[i] == 0xFF { // more than one may precede a marker
			i++
		}
		if i == len(b) {
			return errShort
		}
		marker := b[i]
		b = b[i+1:]
		switch {
		case marker == 0 || marker >= rst0 && marker <= rst7:
			continue
		case marker == eoi:
			return nil
		}
		if len(b) < 2 {
			return errShort
		}
		n := int(binary.BigEndian.Uint16(b))
		if n < 2 {
			return errors.New("a segment of less than its length")
		}
		if n > len(b) {
			return errShort
		}
		segment, body := b[:n], b[2:n]
		b = b[n:]

		switch {
		case marker >= app0 && marker <= app15:
			r.application(marker, body)
			continue
		case marker == com:
			continue
		case marker == dqt, marker == dht, marker == dri:
		case marker == sof0, marker == sof1, marker == sof2:
			if err := r.frame(marker, body); err != nil {
				return err
			}
		case marker == sos:
			if err := r.scan(body); err != nil {
				return err
			}
			end, err := scanEnd(b)
			if err != nil {
				return err
			}
			r.keep(marker, segment)
			r.kept = append(r.kept, b[:end]...)
			b = b[end:]
			continue
		case marker > sof2 && marker <= sof15 && marker != jpgn, marker == dac:
			return fmt.Errorf("lossless, hierarchical or arithmetic coding (marker %#x): %w", marker, ErrUnsupported)
		default:
			return fmt.Errorf("unexpected marker %#x", marker)
		}
		r.keep(marker, segment)
	}
}

func (r *reader) keep(marker byte, segment []byte) {
	r.kept = append(append(r.kept, 0xFF, marker), segment...)
}

// application reads what matters of an application's segment: how colours are
// stored and which way is up. The first that says so counts.
func (r *reader) application(marker byte, b []byte) {
	switch {
	case marker == app0 && bytes.HasPrefix(b, []byte("JFIF\x00")):
		r.jfif = true
	case marker == app14 && len(b) >= 12 && bytes.HasPrefix(b, []byte("Adobe")) && !r.adobe:
		r.adobe, r.transform = true, b[11]
	case marker == app1 && bytes.HasPrefix(b, []byte("Exif\x00\x00")) && r.orientation == 0:
		r.orientation = exifOrientation(b[6:])
	}
}

// frame reads the frame header.
func (r *reader) frame(marker byte, b []byte) error {
	if r.ids != nil {
		return errors.New("more than one frame")
	}
	if len(b) < 6 || len(b) != 6+3*int(b[5]) {
		return errors.New("damaged frame header")
	}
	if b[0] != 8 {
		return fmt.Errorf("samples of %d bits: %w", b[0], ErrUnsupported)
	}
	r.h, r.w = int(binary.BigEndian.Uint16(b[1:])), int(binary.BigEndian.Uint16(b[3:]))
	if r.w == 0 || r.h == 0 {
		return errors.New("the picture is empty, or does not say its height")
	}
	r.progressive = marker == sof2
	limit := maxPixels
	if r.progressive {
		limit = maxProgressivePixels
	}
	if r.w*r.h > limit {
		return fmt.Errorf("the picture has more than %d pixels", limit)
	}
	if n := b[5]; n != 1 && n != 3 && n != 4 {
		return fmt.Errorf("%d components: %w", n, ErrUnsupported)
	}
	for c := b[6:]; len(c) > 0; c = c[3:] {
		r.ids = append(r.ids, c[0])
	}
	r.scanned = make([]bool, len(r.ids))
	return nil
}

// scan reads a scan header.
func (r *reader) scan(b []byte) error {
	if r.ids == nil {
		return errors.New("a scan before the frame header")
	}
	if r.scans++; r.scans > maxScans {
		return fmt.Errorf("more than %d scans", maxScans)
	}
	if len(b) < 1 || len(b) != 4+2*int(b[0]) {
		return errors.New("damaged scan header")
	}
	for c := b[1 : len(b)-3]; len(c) > 0; c = c[2:] {
		i := bytes.IndexByte(r.ids, c[0])
		if i < 0 {
			return errors.New("a scan of a component the frame does not have")
		}
		r.scanned[i] = true
	}
	return nil
}

// scanEnd returns where the coded data that b starts with ends: at the first
// marker that is not of a restart.
func scanEnd(b []byte) (int, error) {
	for i := 0; ; i++ {
		n := bytes.IndexByte(b[i:], 0xFF)
		if n < 0 || i+n+1 >= len(b) {
			return 0, errShort
		}
		i += n
		switch next := b[i+1]; {
		case next == 0 || next >= rst0 && next <= rst7:
			i++
		case next != 0xFF:
			return i, nil
		}
	}
}

// exifOrientation returns the orientation that Exif data gives, a TIFF file
// whose first directory may have it, and 1 when it gives none that is known.
func exifOrientation(b []byte) int {
	const (
		tag   = 0x0112
		short = 3
	)
	if len(b) < 8 {
		return 1
	}
	var order binary.ByteOrder
	switch string(b[:4]) {
	case "II*\x00":
		order = binary.LittleEndian
	case "MM\x00*":
		order = binary.BigEndian
	default:
		return 1
	}
	at := uint64(order.Uint32(b[4:]))
	if at+2 > uint64(len(b)) {
		return 1
	}
	entries := b[at+2:]
	for range order.Uint16(b[at:]) {
		if len(entries) < 12 {
			break
		}
		if order.Uint16(entries) == tag {
			v := order.Uint16(entries[8:])
			if order.Uint16(entries[2:]) == short && order.Uint32(entries[4:]) == 1 && v >= 1 && v <= 8 {
				return int(v)
			}
			break
		}
		entries = entries[12:]
	}
	return 1
}
