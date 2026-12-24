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
// What is written is the compressed picture and the tables that decode it. No
// metadata is: not Exif, which can hold the place and time a photograph was
// taken and the camera's serial number, nor its thumbnail, XMP, comments, or
// what follows the picture, such as a phone's second picture or film. Bytes
// that someone has hidden within the coded picture itself are not looked for.
// Exif's orientation is applied: a photograph taken with the camera on its side
// is shown upright, and Bounds is its size so shown.
//
// A colour profile stays out too, so colours are the device's, as they are for
// an image decoded with image/jpeg. For CMYK pictures that matters: PDF readers
// turn CMYK into the screen's colours each in its own way, and none as At does.
//
// Parse refuses a file whose segments decoders are known to read in different
// ways, and decodes the picture once, so that one that is damaged or cut short
// is an error then and not a hole in a signed document. It does not look for
// coded data made to be read differently: someone who sets out to can make a
// file that is one picture in one PDF reader and another in the next. Where
// that matters, as with a picture from someone who may later dispute what was
// signed, decode it with image/jpeg and use that image: its pixels are the same
// to every reader, for a larger file.
//
// Decoding takes time and memory by the number of pixels, up to
// about 8 bytes for each, and 24 for those of a progressive file, however short
// the file is; so Parse refuses more than 2^26 pixels (67 million), or 2^24 of
// a progressive one, and a caller bounds how many files it reads at once. The
// largest photographs of some phones, of 108 or 200 million pixels, have to be
// made smaller first.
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
// that says what they are, unusual sampling, and restart intervals in some files
// that are progressive or hold their components one after another.
var ErrUnsupported = errors.New("kind of JPEG file not supported")

const (
	maxPixels            = 1 << 26
	maxProgressivePixels = 1 << 24 // decoding holds every coefficient
	maxSide              = 65500   // libjpeg's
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

// component is a colour component of the frame.
type component struct {
	id       byte // in the file; it is written as its place, from 1
	sampling byte
	quant    byte // the number of its quantisation table
	scanned  bool
	// lacks is how many low bits of each coefficient the scans of a
	// progressive file have not given yet, -1 before the first.
	lacks [64]int8
}

// tables are the tables that decode a picture, by number, each as it is in a
// segment. A later one replaces that of its number.
type tables struct {
	quant   [4][]byte
	huffman [2][4][]byte // DC and AC
	restart []byte       // the restart interval
}

// reader takes a JPEG file apart and puts the picture together again.
type reader struct {
	out         []byte // the segments of the picture, without SOI and EOI
	have        tables // as the file has defined them so far
	written     tables // as out has
	w, h        int
	components  []component // nil before the frame header
	frameMarker byte
	scans       int
	jfif, adobe bool
	transform   byte // of the Adobe marker
	orientation int  // 0 until Exif says
}

func (r *reader) progressive() bool { return r.frameMarker == sof2 }

// read finds the picture in the file and writes it anew: the coded data as they
// are, with the tables each scan uses, and an Adobe marker in place of the
// marks that say how colours are stored, on which readers do not agree when
// two of them differ.
func read(file []byte) (*Image, error) {
	if len(file) < 2 || file[0] != 0xFF || file[1] != soi {
		return nil, errors.New("not a JPEG file")
	}
	r := &reader{out: make([]byte, 0, len(file))}
	if err := r.segments(file[2:]); err != nil {
		return nil, err
	}
	if r.scans == 0 {
		return nil, errors.New("no picture in the file")
	}
	for i, c := range r.components {
		if !c.scanned {
			return nil, fmt.Errorf("no data for component %d", i+1)
		}
		// Decoders guess at what is missing, each in its own way.
		if r.progressive() && c.lacks != [64]int8{} {
			return nil, errors.New("a progressive picture without its last scans")
		}
	}

	data := []byte{0xFF, soi}
	switch len(r.components) {
	case 3:
		// As libjpeg decides.
		ycc := byte(1)
		named := r.components[0].id == 'R' && r.components[1].id == 'G' && r.components[2].id == 'B'
		if !r.jfif && (r.adobe && r.transform == 0 || !r.adobe && named) {
			ycc = 0
		}
		data = appendAdobe(data, ycc)
	case 4:
		if !r.adobe {
			return nil, fmt.Errorf("four components without an Adobe marker: %w", ErrUnsupported)
		}
		data = appendAdobe(data, min(r.transform, 1)*2)
	}
	data = append(append(data, r.out...), 0xFF, eoi)
	return &Image{
		data: slices.Clip(data), w: r.w, h: r.h,
		components: len(r.components), orientation: max(r.orientation, 1),
	}, nil
}

// appendAdobe appends the APP14 segment that says how colours are stored: 0
// for RGB and CMYK as they are, 1 for YCbCr, 2 for YCCK.
func appendAdobe(b []byte, transform byte) []byte {
	return appendSegment(b, app14, append([]byte("Adobe\x00\x64\x00\x00\x00\x00"), transform))
}

// appendSegment appends a segment. No body here is longer than a segment holds.
func appendSegment(b []byte, marker byte, body []byte) []byte {
	b = binary.BigEndian.AppendUint16(append(b, 0xFF, marker), uint16(len(body)+2))
	return append(b, body...)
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
		body := b[2:n]
		b = b[n:]

		var err error
		switch {
		case marker >= app0 && marker <= app15:
			r.application(marker, body)
		case marker == com:
		case marker == dqt:
			err = r.quantTables(body)
		case marker == dht:
			err = r.huffmanTables(body)
		case marker == dri:
			if len(body) != 2 {
				return errors.New("damaged restart interval")
			}
			r.have.restart = body
		case marker == sof0, marker == sof1, marker == sof2:
			err = r.frame(marker, body)
		case marker == sos:
			if err := r.scan(body); err != nil {
				return err
			}
			end, err := scanEnd(b)
			if err != nil {
				return err
			}
			r.out = append(r.out, b[:end]...)
			b = b[end:]
		case marker > sof2 && marker <= sof15 && marker != jpgn, marker == dac:
			err = fmt.Errorf("lossless, hierarchical or arithmetic coding (marker %#x): %w", marker, ErrUnsupported)
		default:
			err = fmt.Errorf("unexpected marker %#x", marker)
		}
		if err != nil {
			return err
		}
	}
}

// application reads what matters of an application's segment: how colours are
// stored and which way is up. Decoders have made up their minds by the first
// scan; of two Adobe markers they take the last, and of two of Exif the first.
func (r *reader) application(marker byte, b []byte) {
	switch {
	case r.scans > 0:
	case marker == app0 && len(b) >= 14 && bytes.HasPrefix(b, []byte("JFIF\x00")):
		r.jfif = true
	case marker == app14 && len(b) >= 12 && bytes.HasPrefix(b, []byte("Adobe")):
		r.adobe, r.transform = true, b[11]
	case marker == app1 && bytes.HasPrefix(b, []byte("Exif\x00\x00")) && r.orientation == 0:
		r.orientation = exifOrientation(b[6:])
	}
}

// quantTables reads quantisation tables, each of 64 numbers of 8 or 16 bits.
func (r *reader) quantTables(b []byte) error {
	for len(b) > 0 {
		n := 1 + 64*(1+int(b[0]>>4))
		if b[0]>>4 > 1 || b[0]&0xF > 3 || n > len(b) {
			return errors.New("damaged quantisation table")
		}
		r.have.quant[b[0]&0xF] = b[:n]
		b = b[n:]
	}
	return nil
}

// huffmanTables reads Huffman tables: how many codes there are of each length
// up to 16 bits, and what they stand for.
func (r *reader) huffmanTables(b []byte) error {
	for len(b) > 0 {
		if len(b) < 17 || b[0]>>4 > 1 || b[0]&0xF > 3 {
			return errors.New("damaged Huffman table")
		}
		// Codes are given in order, and none is all ones: a table that needs
		// more than there are is one that libjpeg refuses.
		n, code, fits := 17, 0, true
		for i, count := range b[1:17] {
			code = code<<1 + int(count)
			n += int(count)
			fits = fits && code < 2<<i
		}
		if !fits || n == 17 || n > 17+256 || n > len(b) {
			return errors.New("damaged Huffman table")
		}
		if class := b[0] >> 4; class == 0 && slices.Max(b[17:n]) > 15 {
			return errors.New("damaged Huffman table")
		}
		r.have.huffman[b[0]>>4][b[0]&0xF] = b[:n]
		b = b[n:]
	}
	return nil
}

// frame reads the frame header.
func (r *reader) frame(marker byte, b []byte) error {
	if r.components != nil {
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
	r.frameMarker = marker
	limit := maxPixels
	if r.progressive() {
		limit = maxProgressivePixels
	}
	if r.w*r.h > limit {
		return fmt.Errorf("the picture has more than %d pixels", limit)
	}
	if max(r.w, r.h) > maxSide {
		return fmt.Errorf("the picture has more than %d pixels on a side", maxSide)
	}
	if n := b[5]; n != 1 && n != 3 && n != 4 {
		return fmt.Errorf("%d components: %w", n, ErrUnsupported)
	}
	for c := range slices.Chunk(b[6:], 3) {
		if r.component(c[0]) >= 0 || c[2] > 3 {
			return errors.New("damaged frame header")
		}
		r.components = append(r.components, component{id: c[0], sampling: c[1], quant: c[2]})
	}
	for i := range r.components {
		for k := range r.components[i].lacks {
			r.components[i].lacks[k] = -1
		}
	}
	return nil
}

// component returns the place of the component with an id, or -1.
func (r *reader) component(id byte) int {
	return slices.IndexFunc(r.components, func(c component) bool { return c.id == id })
}

// writeFrame writes the frame header.
func (r *reader) writeFrame() {
	b := binary.BigEndian.AppendUint16([]byte{8}, uint16(r.h))
	b = append(binary.BigEndian.AppendUint16(b, uint16(r.w)), byte(len(r.components)))
	for i, c := range r.components {
		b = append(b, byte(i+1), c.sampling, c.quant)
	}
	r.out = appendSegment(r.out, r.frameMarker, b)
}

// scan reads a scan header, and writes it after the tables it needs.
func (r *reader) scan(b []byte) error {
	if r.components == nil {
		return errors.New("a scan before the frame header")
	}
	if r.scans++; r.scans > maxScans {
		return fmt.Errorf("more than %d scans", maxScans)
	}
	if len(b) < 1 || len(b) != 4+2*int(b[0]) || b[0] < 1 || int(b[0]) > len(r.components) {
		return errors.New("damaged scan header")
	}
	header := []byte{b[0]}
	var which []int // the components it holds
	for c := range slices.Chunk(b[1:len(b)-3], 2) {
		i := r.component(c[0])
		if i < 0 || len(which) > 0 && i <= which[len(which)-1] {
			return errors.New("a scan of components the frame does not have, or not in its order")
		}
		if c[1]>>4 > 3 || c[1]&0xF > 3 {
			return errors.New("damaged scan header")
		}
		which = append(which, i)
		header = append(header, byte(i+1), c[1])
	}
	dc, ac := true, true // whether it holds such coefficients in Huffman codes
	if r.progressive() {
		first, last, high, low := b[len(b)-3], b[len(b)-2], b[len(b)-1]>>4, b[len(b)-1]&0xF
		if err := r.refine(which, first, last, high, low); err != nil {
			return err
		}
		dc, ac = first == 0 && high == 0, first > 0
		header = append(header, b[len(b)-3:]...)
	} else {
		for _, i := range which {
			if r.components[i].scanned {
				// Some decoders show the first, others the last.
				return errors.New("more than one scan of a component")
			}
		}
		header = append(header, 0, 63, 0)
	}

	for _, i := range which {
		c := &r.components[i]
		if c.scanned {
			continue // decoders keep to the table of its first scan
		}
		c.scanned = true
		table, written := r.have.quant[c.quant], &r.written.quant[c.quant]
		switch {
		case table == nil:
			return fmt.Errorf("no quantisation table %d", c.quant)
		case bytes.Equal(table, *written):
			continue
		case *written != nil:
			// Some decoders use the first for all, others the last.
			return fmt.Errorf("quantisation table %d changes within the picture", c.quant)
		}
		r.out = appendSegment(r.out, dqt, table)
		*written = table
	}
	if r.scans == 1 {
		r.writeFrame()
	}
	for k, i := range which {
		uses := header[2+2*k]
		if dc {
			if err := r.useHuffman(0, uses>>4); err != nil {
				return fmt.Errorf("component %d: %w", i+1, err)
			}
		}
		if ac {
			if err := r.useHuffman(1, uses&0xF); err != nil {
				return fmt.Errorf("component %d: %w", i+1, err)
			}
		}
	}
	if c := r.components[which[0]]; len(which) == 1 && len(r.components) > 1 && c.sampling != 0x11 &&
		len(r.have.restart) > 0 && [2]byte(r.have.restart) != [2]byte{} {
		return fmt.Errorf("restart intervals in a scan of one component that is not subsampled: %w", ErrUnsupported) // by image/jpeg
	}
	if !bytes.Equal(r.have.restart, r.written.restart) {
		r.out = appendSegment(r.out, dri, r.have.restart)
		r.written.restart = r.have.restart
	}
	r.out = appendSegment(r.out, sos, header)
	return nil
}

// useHuffman writes a Huffman table that a scan uses, unless it is written.
func (r *reader) useHuffman(class, number byte) error {
	table, written := r.have.huffman[class][number], &r.written.huffman[class][number]
	if table == nil {
		return fmt.Errorf("no Huffman table %d", number)
	}
	if !bytes.Equal(table, *written) {
		r.out = appendSegment(r.out, dht, table)
		*written = table
	}
	return nil
}

// refine records what a scan of a progressive picture gives of the coefficients
// from first to last of the components: their bits down to low, of which those
// above high have been given before.
func (r *reader) refine(which []int, first, last, high, low byte) error {
	if last > 63 || first > last || first == 0 && last != 0 || first > 0 && len(which) != 1 || high != 0 && high != low+1 || low > 13 {
		return errors.New("damaged scan header")
	}
	before := int8(high)
	if high == 0 {
		before = -1
	}
	for _, i := range which {
		if first > 0 && r.components[i].lacks[0] < 0 {
			return errors.New("a progressive picture that does not start with its DC values")
		}
		lacks := r.components[i].lacks[first : last+1]
		for k := range lacks {
			if lacks[k] != before {
				return errors.New("a progressive picture whose scans do not follow each other")
			}
			lacks[k] = int8(low)
		}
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
