package jpg_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/jpg"
)

func file(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t testing.TB, b []byte) *jpg.Image {
	t.Helper()
	m, err := jpg.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func decode(t testing.TB, b []byte) image.Image {
	t.Helper()
	m, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// segment is a segment of a JPEG file.
func segment(marker byte, body string) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0xFF, marker}, uint16(len(body)+2))
	return append(b, body...)
}

// after puts parts after the first marker of a file.
func after(b []byte, parts ...[]byte) []byte {
	return slices.Concat(b[:2], slices.Concat(parts...), b[2:])
}

// without returns a file without its segments of a marker.
func without(b []byte, marker byte) []byte {
	out := slices.Clone(b[:2])
	for b = b[2:]; b[1] != 0xDA; {
		n := 2 + int(binary.BigEndian.Uint16(b[2:]))
		if b[1] != marker {
			out = append(out, b[:n]...)
		}
		b = b[n:]
	}
	return append(out, b...)
}

// before puts parts before the last marker of a kind.
func before(b []byte, marker byte, parts ...[]byte) []byte {
	i := bytes.LastIndex(b, []byte{0xFF, marker})
	return slices.Concat(b[:i], slices.Concat(parts...), b[i:])
}

// first returns the first segment of a file of a kind.
func first(b []byte, marker byte) []byte {
	b = b[bytes.Index(b, []byte{0xFF, marker}):]
	return b[:2+int(binary.BigEndian.Uint16(b[2:]))]
}

// exif is an Exif segment that gives an orientation, among other things.
func exif(order binary.AppendByteOrder, orientation uint16) []byte {
	b := []byte("II*\x00")
	if order.String() == "BigEndian" {
		b = []byte("MM\x00*")
	}
	b = order.AppendUint32(b, 8)
	b = order.AppendUint16(b, 2)
	b = append(order.AppendUint32(order.AppendUint16(order.AppendUint16(b, 0x010F), 2), 4), "GPS\x00"...)
	b = order.AppendUint32(order.AppendUint16(order.AppendUint16(b, 0x0112), 3), 1)
	b = order.AppendUint16(order.AppendUint16(b, orientation), 0)
	return segment(0xE1, "Exif\x00\x00"+string(order.AppendUint32(b, 0)))
}

func adobe(transform byte) []byte {
	return segment(0xEE, "Adobe\x00\x64\x00\x00\x00\x00"+string(transform))
}

var jfif = segment(0xE0, "JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")

func same(t *testing.T, got, want image.Image) {
	t.Helper()
	if got.Bounds().Size() != want.Bounds().Size() {
		t.Fatalf("%v, want %v", got.Bounds(), want.Bounds())
	}
	for y := range want.Bounds().Dy() {
		for x := range want.Bounds().Dx() {
			if g, w := got.At(x, y), want.At(x, y); g != w {
				t.Fatalf("pixel %d, %d is %v, want %v", x, y, g, w)
			}
		}
	}
}

// TestPictures: the picture is the file's, whatever kind it is of, and what is
// to be embedded decodes to it.
func TestPictures(t *testing.T) {
	names, err := filepath.Glob("testdata/*.jpeg")
	if err != nil || len(names) < 8 {
		t.Fatal(names, err)
	}
	for _, name := range names {
		t.Run(filepath.Base(name), func(t *testing.T) {
			b := file(t, filepath.Base(name))
			m, want := parse(t, b), decode(t, b)
			same(t, m, want)
			same(t, decode(t, m.Data()), want)
			components := 3
			switch {
			case strings.Contains(name, "gray"):
				components = 1
			case strings.Contains(name, "cmyk"):
				components = 4
			}
			if m.Components() != components || m.Orientation() != 1 || m.ColorModel() != want.ColorModel() {
				t.Errorf("%d components, orientation %d", m.Components(), m.Orientation())
			}
			if again := parse(t, m.Data()); !bytes.Equal(again.Data(), m.Data()) {
				t.Error("the data read again is other data")
			}
		})
	}
}

// TestOnlyThePicture: nothing of the file but the picture is in the data.
func TestOnlyThePicture(t *testing.T) {
	b := file(t, "video-001.q50.420.jpeg")
	clean := parse(t, b).Data()
	secret := "52.5200 N 13.4050 E"
	full := after(b, exif(binary.BigEndian, 1), segment(0xE1, "http://ns.adobe.com/xap/1.0/\x00"+secret),
		segment(0xE2, "ICC_PROFILE\x00\x01\x01"+secret), segment(0xED, secret), segment(0xFE, secret), segment(0xEF, secret),
		[]byte{0xFF, 0xFF, 0xFF}, segment(0xFE, "\xFF\xD9"), []byte(secret), []byte{0xFF, 0x00, 0xFF, 0xD3})
	full = append(append(full, secret...), b...) // a second picture
	if got := parse(t, full).Data(); !bytes.Equal(got, clean) {
		t.Errorf("%d bytes, want the %d of the picture alone", len(got), len(clean))
	}
	if len(clean) > len(b)+16 {
		t.Errorf("%d bytes of a file of %d", len(clean), len(b))
	}
	// The picture's own bytes are not touched.
	at := bytes.Index(b, []byte{0xFF, 0xDA})
	if !bytes.HasSuffix(clean, b[at:]) {
		t.Error("the picture's data are not the file's")
	}
}

// TestColours: how colours are stored is decided as libjpeg does, and said in
// the data in a way that leaves nothing to decide.
func TestColours(t *testing.T) {
	bare := without(without(file(t, "video-001.q50.420.jpeg"), 0xE0), 0xEE)
	rgb := without(without(file(t, "video-001.rgb.jpeg"), 0xE0), 0xEE)
	cmyk := without(file(t, "video-001.cmyk.jpeg"), 0xEE)
	jfxx := segment(0xE0, "JFXX\x00\x10")
	for _, tt := range []struct {
		name      string
		file      []byte
		transform byte
	}{
		{"nothing said", bare, 1},
		{"JFIF", after(bare, jfif), 1},
		{"Adobe YCbCr", after(bare, adobe(1)), 1},
		{"Adobe RGB", after(bare, adobe(0)), 0},
		{"JFIF and Adobe RGB", after(bare, jfif, adobe(0)), 1},
		{"JFIF, extended, and Adobe RGB", after(bare, jfif, jfxx, adobe(0)), 1},
		{"named R, G and B", rgb, 0},
		{"named so, with JFIF", after(rgb, jfif), 1},
		{"named so, but Adobe YCbCr", after(rgb, adobe(1)), 1},
		{"Adobe twice", after(bare, adobe(1), adobe(0)), 0},
		{"short JFIF", after(bare, segment(0xE0, "JFIF\x00\x01\x01"), adobe(0)), 0},
		{"JFIF after the picture", before(after(bare, adobe(0)), 0xD9, jfif), 0},
		{"YCCK by another number", after(cmyk, adobe(1)), 2},
		{"CMYK", after(cmyk, adobe(0)), 0},
		{"YCCK", after(cmyk, adobe(2)), 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := parse(t, tt.file).Data()
			if want := adobe(tt.transform); !bytes.HasPrefix(data[2:], want) || bytes.Count(data, []byte("Adobe")) != 1 || bytes.Contains(data, []byte("JFIF")) {
				t.Errorf("starts with %q, want %q", data[:18], want)
			}
			// At shows what the marker says.
			if _, ycc := decode(t, data).(*image.YCbCr); ycc != (tt.transform == 1) {
				t.Errorf("decoded as YCbCr: %v", ycc)
			}
		})
	}
	if _, err := jpg.Parse(cmyk); !errors.Is(err, jpg.ErrUnsupported) {
		t.Errorf("CMYK without a marker: %v", err)
	}
}

// corners is a picture of 32 by 16 pixels whose quarters are of four greys.
func corners(t testing.TB) []byte {
	t.Helper()
	m := image.NewGray(image.Rect(0, 0, 32, 16))
	for i := range m.Pix {
		m.Pix[i] = 40
		if i%32 >= 16 {
			m.Pix[i] = 100
		}
		if i/32 >= 8 {
			m.Pix[i] += 120
		}
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, m, &jpeg.Options{Quality: 100}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestOrientation(t *testing.T) {
	plain := corners(t)
	// The quarters as shown: a, b above c, d in the file. Exif: where the
	// file's first row and first column are.
	for i, want := range []string{"abcd", "badc", "dcba", "cdab", "acbd", "cadb", "dbca", "bdac"} {
		for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
			m := parse(t, after(plain, exif(order, uint16(i+1))))
			size := image.Pt(32, 16)
			if i >= 4 {
				size = image.Pt(16, 32)
			}
			if m.Orientation() != i+1 || m.Bounds() != (image.Rectangle{Max: size}) {
				t.Errorf("%d: orientation %d, %v", i+1, m.Orientation(), m.Bounds())
			}
			if w, h := m.Stored(); w != 32 || h != 16 {
				t.Errorf("%d: stored as %d by %d", i+1, w, h)
			}
			got := ""
			for _, p := range []image.Point{{1, 1}, {size.X - 2, 1}, {1, size.Y - 2}, {size.X - 2, size.Y - 2}} {
				grey := m.At(p.X, p.Y).(color.Gray).Y
				got += string("abcd"[(int(grey)+10-40)/60])
			}
			if got != want {
				t.Errorf("%d: shows %s, want %s", i+1, got, want)
			}
			m.At(-1, 0) // outside
			m.At(size.X, size.Y)
		}
	}
}

func TestOrientationNotGiven(t *testing.T) {
	plain := corners(t)
	good := exif(binary.LittleEndian, 6)
	set := func(at int, v ...byte) []byte {
		b := slices.Clone(good)
		copy(b[at:], v)
		return b
	}
	const tiff = 10 // where the TIFF file starts in the segment
	for name, s := range map[string][]byte{
		"0":                  exif(binary.LittleEndian, 0),
		"9":                  exif(binary.BigEndian, 9),
		"other order":        set(tiff, 'M', 'M'),
		"directory beyond":   set(tiff+4, 0xFF, 0xFF, 0xFF, 0xFF),
		"directory at end":   set(tiff+4, byte(len(good)-tiff-2)),
		"another type":       set(tiff+8+2+12+2, 4),
		"two values":         set(tiff+8+2+12+4, 2),
		"cut short":          segment(0xE1, string(good[4:tiff+26])),
		"empty":              segment(0xE1, "Exif\x00\x00"),
		"a second one of it": slices.Concat(exif(binary.LittleEndian, 1), good),
	} {
		if got := parse(t, after(plain, s)).Orientation(); got != 1 {
			t.Errorf("%s: orientation %d", name, got)
		}
	}
}

// edited returns the file with bytes set at an offset from the first marker of
// a kind.
func edited(b []byte, marker byte, at int, v ...byte) []byte {
	b = slices.Clone(b)
	copy(b[bytes.Index(b, []byte{0xFF, marker})+at:], v)
	return b
}

func TestErrors(t *testing.T) {
	b, progressive := file(t, "video-001.q50.420.jpeg"), file(t, "video-001.q50.420.progressive.jpeg")
	frame := bytes.Index(b, []byte{0xFF, 0xC0})
	frameLen := 2 + int(binary.BigEndian.Uint16(b[frame+2:]))
	sos := bytes.Index(b, []byte{0xFF, 0xDA})
	scan := bytes.Index(progressive, []byte{0xFF, 0xDA})
	next := scan + 4 + bytes.IndexByte(progressive[scan+4:], 0xFF)
	// One coefficient of one component in each scan.
	acTable := first(progressive[scan:], 0xC4)
	many := slices.Concat(progressive[:next], acTable)
	for i := range 100 {
		k := byte(i%50 + 1)
		id := progressive[bytes.Index(progressive, []byte{0xFF, 0xC2})+10+3*(i/50)]
		many = append(append(many, segment(0xDA, string([]byte{1, id, acTable[4] & 0xF, k, k, 0}))...), 0)
	}
	// Components one after another, each scan of the same coded data: what is
	// wrong is found before they are decoded. All use quantisation table 0.
	apart := edited(edited(b, 0xC0, 15, 0), 0xC0, 18, 0)
	apart = apart[:bytes.Index(apart, []byte{0xFF, 0xDA})]
	second := 0
	for i := range 3 {
		second = [3]int{second, len(apart), second}[i]
		id := b[frame+10+3*i]
		apart = append(append(apart, segment(0xDA, string([]byte{1, id, 0, 0, 63, 0}))...), 0)
	}
	apart = append(apart, 0xFF, 0xD9)
	for _, tt := range []struct {
		name        string
		file        []byte
		want        string
		unsupported bool
	}{
		{"nothing", nil, "not a JPEG", false},
		{"a PNG file", []byte("\x89PNG\r\n\x1a\n"), "not a JPEG", false},
		{"markers alone", []byte{0xFF, 0xD8, 0xFF, 0xD9}, "no picture", false},
		{"no frame", slices.Concat(b[:frame], b[frame+frameLen:]), "before the frame", false},
		{"two frames", slices.Concat(b[:frame+frameLen], b[frame:]), "more than one frame", false},
		{"lossless", edited(b, 0xC0, 1, 0xC3), "lossless", true},
		{"arithmetic", edited(b, 0xC0, 1, 0xC9), "arithmetic", true},
		{"reserved marker", edited(b, 0xC0, 1, 0xC8), "unexpected marker", false},
		{"12 bits", edited(b, 0xC0, 4, 12), "12 bits", true},
		{"no height", edited(b, 0xC0, 5, 0, 0), "height", false},
		{"no width", edited(b, 0xC0, 7, 0, 0), "empty", false},
		{"too large", edited(b, 0xC0, 5, 0xFF, 0xFF, 0xFF, 0xFF), "more than 67108864 pixels", false},
		{"too large for a progressive one", edited(progressive, 0xC2, 5, 0x10, 0x01, 0x10, 0x00), "more than 16777216 pixels", false},
		{"frame of another length", edited(b, 0xC0, 9, 4), "damaged frame", false},
		{"two components", slices.Concat(b[:frame], segment(0xC0, "\x08\x00\x08\x00\x08\x02\x01\x11\x00\x02\x11\x00"), b[frame+frameLen:]), "2 components", true},
		{"unusual sampling", edited(b, 0xC0, 11, 0x31), "subsampling", true},
		{"scan of another length", edited(b, 0xDA, 4, 2), "damaged scan", false},
		{"scan of an unknown component", edited(b, 0xDA, 5, 77), "does not have", false},
		{"segment too short", edited(b, 0xDB, 2, 0, 1), "less than its length", false},
		{"a component without data", append(slices.Clone(b[:bytes.Index(b, []byte{0xFF, 0xDA})]), "\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00\x00\xFF\xD9"...), "no data for component 2", false},
		{"no quantisation tables", without(b, 0xDB), "no quantisation table", false},
		{"no Huffman tables", without(b, 0xC4), "no Huffman table", false},
		{"one picture after another", before(b, 0xD9, b[bytes.Index(b, []byte{0xFF, 0xDA}):len(b)-2]), "more than one scan", false},
		{"a progressive picture without its last scan", append(slices.Clone(progressive[:bytes.LastIndex(progressive, []byte{0xFF, 0xDA})]), 0xFF, 0xD9), "without its last scans", false},
		{"a progressive picture with one scan alone", append(slices.Clone(progressive[:next]), 0xFF, 0xD9), "without its last scans", false},
		{"a scan again", slices.Concat(progressive[:next], progressive[scan:]), "do not follow", false},
		{"a Huffman table of too many codes", edited(b, 0xC4, 5, 3), "damaged Huffman", false},
		{"restart intervals of blocks", after(progressive, segment(0xDD, "\x00\x04")), "restart intervals", true},
		{"a quantisation table that changes", slices.Concat(apart[:second], segment(0xDB, "\x00"+strings.Repeat("\x07", 64)), apart[second:]), "changes within", false},
		{"a Huffman table with a code of all ones", after(b, segment(0xC4, "\x03\x02"+strings.Repeat("\x00", 15)+"\x00\x01")), "damaged Huffman", false},
		{"a Huffman table of DC values over 15", after(b, segment(0xC4, "\x03\x01"+strings.Repeat("\x00", 15)+"\x10")), "damaged Huffman", false},
		{"too wide", edited(b, 0xC0, 5, 0, 16, 0xFF, 0xFF), "more than 65500 pixels on a side", false},
		{"components of a scan in another order", edited(b, 0xDA, 5, b[sos+7], b[sos+6], b[sos+5], b[sos+8]), "not in its order", false},
		{"bits beyond those there are", edited(progressive, 0xDA, 13, 14), "damaged scan", false},
		{"AC values before DC", slices.Concat(progressive[:scan], acTable, segment(0xDA, string([]byte{1, progressive[scan+5], acTable[4] & 0xF, 1, 63, 0})), []byte{0}, progressive[scan:]), "does not start with its DC", false},
		{"a quantisation table cut short", after(b, segment(0xDB, "\x00\x01")), "damaged quantisation", false},
		{"two components of one name", edited(b, 0xC0, 13, b[bytes.Index(b, []byte{0xFF, 0xC0})+10]), "damaged frame", false},
		{"many scans", append(many, 0xFF, 0xD9), "more than 100 scans", false},
		{"a scan many times", slices.Concat(progressive[:next], bytes.Repeat(progressive[scan:next], 100), progressive[next:]), "do not follow", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := jpg.Parse(tt.file)
			if err == nil || m != nil || !strings.HasPrefix(err.Error(), "jpg: ") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v, want %q", err, tt.want)
			}
			if errors.Is(err, jpg.ErrUnsupported) != tt.unsupported {
				t.Errorf("%v: is ErrUnsupported %v", err, !tt.unsupported)
			}
		})
	}
}

// TestTables: of the tables the file defines the data have those that are used,
// as they are when they are.
func TestTables(t *testing.T) {
	for _, name := range []string{"video-001.q50.420.jpeg", "video-001.q50.420.progressive.jpeg"} {
		b := file(t, name)
		clean := parse(t, b).Data()
		quant, huffman := first(b, 0xDB)[4:], first(b, 0xC4)[4:]
		spoilt := func(table []byte, number byte) string {
			c := slices.Clone(table[:65])
			c[0] = number
			c[9] ^= 0x55
			return string(c)
		}
		unused := slices.Clone(huffman[:17+sum(huffman[1:17])])
		unused[0] |= 3
		full := after(b, segment(0xDB, spoilt(quant, 3)+spoilt(quant, 0)), segment(0xC4, string(unused)))
		full = before(full, 0xDA, segment(0xDB, spoilt(quant, 2)), segment(0xC4, string(unused)))
		full = before(full, 0xD9, segment(0xDB, spoilt(quant, 0)+spoilt(quant, 1)))
		if strings.Contains(name, "progressive") { // after the first scan of all
			full = before(full, 0xDA, segment(0xDB, spoilt(quant, 0)))
		}
		if got := parse(t, full).Data(); !bytes.Equal(got, clean) {
			t.Errorf("%s: %d bytes, want %d", name, len(got), len(clean))
		}
	}
}

// TestScans: what a scan's header says that means nothing is not kept, and a
// restart interval is where it changes.
func TestScans(t *testing.T) {
	grey := corners(t)
	if got := parse(t, edited(grey, 0xDA, 7, 1, 2, 3)).Data(); !bytes.Equal(got, parse(t, grey).Data()) {
		t.Error("a sequential scan's bounds are kept")
	}
	b := file(t, "video-005.gray.q50.2x2.progressive.jpeg")
	// Longer than the picture, so that there are no restarts.
	one, two := segment(0xDD, "\xFF\xFF"), segment(0xDD, "\xFF\xFE")
	data := parse(t, before(after(b, one), 0xDA, two)).Data()
	if i, j := bytes.Index(data, one), bytes.Index(data, two); i < 0 || j < i || bytes.LastIndex(data, []byte{0xFF, 0xDA}) != j+len(two) {
		t.Errorf("restart intervals at %d and %d", i, j)
	}
}

func sum(b []byte) int {
	n := 0
	for _, c := range b {
		n += int(c)
	}
	return n
}

// TestCutShort: a file that ends anywhere before the picture does is refused.
func TestCutShort(t *testing.T) {
	for _, name := range []string{"video-001.q50.420.jpeg", "video-001.q50.420.progressive.jpeg"} {
		b := file(t, name)
		for n := range len(b) {
			if _, err := jpg.Parse(b[:n]); err == nil {
				t.Fatalf("%s: %d bytes of %d are taken for a picture", name, n, len(b))
			}
		}
	}
}

// TestLarge: the largest pictures are read in reasonable time.
func TestLarge(t *testing.T) {
	if testing.Short() {
		t.Skip("large")
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 8192, 8192)), nil); err != nil {
		t.Fatal(err)
	}
	from := time.Now()
	parse(t, b.Bytes())
	if took := time.Since(from); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

func FuzzParse(f *testing.F) {
	names, _ := filepath.Glob("testdata/*.jpeg")
	for _, name := range names {
		f.Add(file(f, filepath.Base(name)))
	}
	f.Add(after(corners(f), exif(binary.LittleEndian, 6), jfif, adobe(0)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := jpeg.DecodeConfig(bytes.NewReader(b)); err != nil || c.Width*c.Height > 1<<20 {
			return
		}
		m, err := jpg.Parse(b)
		if err != nil {
			return
		}
		s := m.Bounds().Size()
		m.At(s.X-1, s.Y-1)
		again, err := jpg.Parse(m.Data())
		if err != nil || !bytes.Equal(again.Data(), m.Data()) {
			t.Fatalf("the data do not read again: %v", err)
		}
	})
}

func ExampleParse() {
	data, err := os.ReadFile("testdata/video-001.q50.420.jpeg")
	if err != nil {
		panic(err)
	}
	photo, err := jpg.Parse(data)
	if err != nil {
		panic(err)
	}
	fmt.Println(photo.Bounds().Size())
	// Output: (150,103)
}
