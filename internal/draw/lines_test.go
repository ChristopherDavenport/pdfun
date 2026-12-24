package draw

import (
	"bufio"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
)

// lineFonts are the test fonts by the file names testdata/lines-golden.txt
// has for them.
var lineFonts = map[string]func() []byte{
	"NotoNaskhArabic-Regular.ttf":        testfonts.Arabic,
	"NotoSansHebrew-Regular.ttf":         testfonts.Hebrew,
	"NotoSansDevanagari-Regular.ttf":     testfonts.Devanagari,
	"NotoSansThai-Regular.ttf":           testfonts.Thai,
	"NotoSansMyanmar-Regular.ttf":        testfonts.Myanmar,
	"NotoSansKhmer-Regular.ttf":          testfonts.Khmer,
	"NotoSansSinhala-Regular.ttf":        testfonts.Sinhala,
	"NotoNaskhArabic-Regular.ttf-U+0645": func() []byte { return testfonts.Without(testfonts.Arabic(), 0x645) },
}

// goldenLine is a composed line as HarfBuzz sets its runs: the line, and the
// glyphs of the runs from the left.
type goldenLine struct {
	direction, fonts, text string
	glyphs                 []goldenGlyph
}

type goldenGlyph struct {
	font          string
	gid           uint16
	x, y, advance int // in font units
}

var hbGlyph = regexp.MustCompile(`^(\d+)=\d+(?:@(-?\d+),(-?\d+))?\+(-?\d+)$`)

func readLines(t testing.TB) []goldenLine {
	t.Helper()
	file, err := os.Open("testdata/lines-golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var out []goldenLine
	for s := bufio.NewScanner(file); s.Scan(); {
		f := strings.Split(s.Text(), "\t")
		switch {
		case strings.HasPrefix(f[0], "#"):
		case f[0] == "line":
			out = append(out, goldenLine{direction: f[1], fonts: f[2], text: f[3]})
		default:
			line := &out[len(out)-1]
			for _, g := range strings.Split(strings.Trim(f[len(f)-1], "[]"), "|") {
				m := hbGlyph.FindStringSubmatch(g)
				if m == nil {
					t.Fatalf("glyph %q of %q", g, line.text)
				}
				n := func(i int) int {
					v, _ := strconv.Atoi(m[i])
					return v
				}
				line.glyphs = append(line.glyphs, goldenGlyph{f[0], uint16(n(1)), n(2), n(3), n(4)})
			}
		}
	}
	return out
}

// TestLinesAsHarfBuzz draws whole lines, of several runs, and finds every
// glyph in the content where HarfBuzz's shaping of each run, with the line as
// its context, puts it: its place across and up, and by the places of those
// after it, its advance.
func TestLinesAsHarfBuzz(t *testing.T) {
	lines := readLines(t)
	if len(lines) < 10 {
		t.Fatalf("%d lines", len(lines))
	}
	var xs, ys, advances int // that make the lines a test
	for _, want := range lines {
		t.Run(want.text, func(t *testing.T) {
			fonts := map[string]*font.Font{}
			var tx Text
			for i, name := range strings.Split(want.fonts, ",") {
				fonts[name] = mustFont(t, lineFonts[name]())
				if i == 0 {
					tx.Font = fonts[name]
				} else {
					tx.Fallback = append(tx.Fallback, fonts[name])
				}
			}
			tx.Direction = map[string]Direction{"auto": Auto, "ltr": LeftToRight, "rtl": RightToLeft}[want.direction]
			_, u := document(t)
			c := New(u)
			var got []shownGlyph
			for _, unit := range drawnLine(t, c, tx, want.text) {
				got = append(got, unit.glyphs...)
			}
			pen := 0.0
			for _, g := range want.glyphs {
				f := fonts[g.font]
				scale := 1000 / float64(f.UnitsPerEm())
				x, y := pen+float64(g.x)*scale, float64(g.y)*scale
				pen += float64(g.advance) * scale
				if g.x != 0 {
					xs++
				}
				if g.y != 0 {
					ys++
				}
				if g.advance != f.Advance(g.gid) {
					advances++
				}
				found := false
				for i, h := range got {
					if h.font.font == f && h.code == g.gid && math.Abs(h.x-x) <= 0.6 && math.Abs(h.y-y) <= 0.1 {
						got = append(got[:i], got[i+1:]...)
						found = true
						break
					}
				}
				if !found {
					t.Errorf("no glyph %d of %s at %v, %v", g.gid, g.font, x, y)
				}
			}
			// What else is shown marks places.
			for _, h := range got {
				if space, ok := h.font.font.Glyph(' '); !ok || h.code != space {
					t.Errorf("glyph %d of %s at %v, %v is not HarfBuzz's", h.code, h.font.font.Name(), h.x, h.y)
				}
			}
			width, err := Width(Text{Font: tx.Font, Fallback: tx.Fallback, Direction: tx.Direction, Size: 1000}, want.text)
			if err != nil || math.Abs(width-pen) > 1e-6 {
				t.Errorf("the line is %v wide, want %v (%v)", width, pen, err)
			}
		})
	}
	if xs < 5 || ys < 5 || advances < 5 {
		t.Errorf("%d offsets across, %d up and %d advances that are not the font's", xs, ys, advances)
	}
}
