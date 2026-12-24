package audit_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/christopherdavenport/pdfun/audit"
	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/internal/draw"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/ltv"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/stamp"
	"github.com/christopherdavenport/pdfun/tsa"
	"github.com/christopherdavenport/pdfun/verify"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/text/unicode/norm"
)

// scriptOptions are the options of a record in every script: Go Regular and
// Go Bold, and a Noto font a script to fall back on.
func scriptOptions(t testing.TB) audit.Options {
	t.Helper()
	opts := audit.Options{Font: parse(t, goregular.TTF), Bold: parse(t, gobold.TTF), Created: start}
	for _, b := range [][]byte{testfonts.Arabic(), testfonts.Hebrew(), testfonts.Devanagari(), testfonts.Tamil(),
		testfonts.Sinhala(), testfonts.Thai(), testfonts.Khmer(), testfonts.Myanmar()} {
		opts.Fallback = append(opts.Fallback, parse(t, b))
	}
	return opts
}

// signerNames are signers of many scripts: Arabic with its vowel marks,
// Persian with a non-joiner, Hebrew, Hindi, Tamil, Sinhala with a joiner,
// Thai, Khmer, Burmese, and Latin with accents that are characters of their
// own.
var signerNames = []string{
	"مُحَمَّد عَبْد الله", "علی\u200cرضا محمدی", "יְהוּדָה לֵוִי", "श्रीनिवास कृष्णमूर्ति", "கார்த்திக் பொன்னம்பலம்",
	"ප්\u200dරියන්ත විජේසිංහ", "สมชาย ใจดี", "សុខ ស្រីមុំ", "အောင်ဆန်းစုကြည်", "Zoe\u0301 Mu\u0308ller",
}

// scriptRecord has the names in every place a record has.
func scriptRecord() audit.Record {
	r := audit.Record{
		Title:    "Agreement signed by " + signerNames[0],
		Subtitle: signerNames[3] + " and " + signerNames[6],
		Notes:    []string{"Signed by " + strings.Join(signerNames, ", ") + "."},
	}
	for i, name := range signerNames {
		r.Facts = append(r.Facts, audit.Fact{Label: fmt.Sprintf("Party %d", i+1), Value: name})
		r.Signers = append(r.Signers, audit.Signer{
			Name: name, Role: "Director", Contact: fmt.Sprintf("s%d@example.org", i), Outcome: audit.Completed,
			Status: "Signed by " + name, Details: []audit.Fact{{Label: "Certificate", Value: name}},
		})
		r.Events = append(r.Events, audit.Event{Time: start.Add(time.Duration(i) * time.Minute), What: name + " signed", Who: name, Details: []string{"Signing as " + name}})
	}
	return r
}

// shownText is a line of text of a file: the page it is on, where its
// baseline starts, and what its glyphs and marked content stand for, left to
// right.
type shownText struct {
	page  int
	x, y  float64
	units []string
}

var (
	contentToken = regexp.MustCompile(`/Span <</ActualText <([0-9A-F]+)>>> BDC|<([0-9a-f]*)>|\[|\]|/\S+|-?[0-9.]+|\S+`)
	bfchar       = regexp.MustCompile(`<([0-9A-F]{4})> <([0-9A-F]+)>`)
)

// fromUTF16 reads the hexadecimal digits of UTF-16BE.
func fromUTF16(t testing.TB, digits string) string {
	t.Helper()
	b, err := hex.DecodeString(digits)
	if err != nil || len(b)%2 != 0 {
		t.Fatalf("%q is not UTF-16", digits)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return string(utf16.Decode(u))
}

// shownTexts reads the lines of text of a created file, as a reader that
// copies it would take them apart.
func shownTexts(t testing.TB, b []byte) []shownText {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	read := func(v interface{ Read([]byte) (int, error) }) string {
		var out bytes.Buffer
		if _, err := out.ReadFrom(v); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	var out []shownText
	for n := 1; n <= r.NumPage(); n++ {
		forms := r.Page(n).V.Key("Resources").Key("XObject")
		for _, k := range forms.Keys() {
			form := forms.Key(k)
			if form.Key("Subtype").Name() != "Form" {
				continue
			}
			maps := map[string]map[uint16]string{}
			fonts := form.Key("Resources").Key("Font")
			for _, name := range fonts.Keys() {
				if u := fonts.Key(name).Key("ToUnicode"); !u.IsNull() {
					m := map[uint16]string{}
					for _, e := range bfchar.FindAllStringSubmatch(read(u.Reader()), -1) {
						gid, err := strconv.ParseUint(e[1], 16, 16)
						if err != nil {
							t.Fatal(err)
						}
						m[uint16(gid)] = fromUTF16(t, e[2])
					}
					maps["/"+name] = m
				}
			}
			var (
				cur    shownText
				glyphs map[uint16]string
				marked bool
				last   []string
				items  []string
				array  bool
			)
			show := func(s string) {
				if marked {
					return
				}
				codes, err := hex.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i+1 < len(codes); i += 2 {
					cur.units = append(cur.units, glyphs[uint16(codes[i])<<8|uint16(codes[i+1])])
				}
			}
			for _, m := range contentToken.FindAllStringSubmatch(read(form.Reader()), -1) {
				switch tok := m[0]; {
				case m[1] != "":
					cur.units = append(cur.units, strings.TrimPrefix(fromUTF16(t, m[1]), "\ufeff"))
					marked = true
				case tok == "EMC":
					marked = false
				case tok == "[":
					array, items = true, nil
				case tok == "]":
					array = false
				case array:
					items = append(items, tok)
				case tok == "TJ":
					for _, item := range items {
						if s, ok := strings.CutPrefix(item, "<"); ok {
							show(strings.TrimSuffix(s, ">"))
						}
					}
				case tok == "Tj":
					show(strings.Trim(last[len(last)-1], "<>"))
				case tok == "Tf":
					glyphs = maps[last[len(last)-2]]
				case tok == "Td":
					x, _ := strconv.ParseFloat(last[len(last)-2], 64)
					y, _ := strconv.ParseFloat(last[len(last)-1], 64)
					cur = shownText{page: n, x: x, y: y}
				case tok == "ET":
					out = append(out, cur)
				default:
					last = append(last, tok)
				}
			}
		}
	}
	return out
}

// reads returns the line's characters read from the left and from the right,
// composed: one of them holds a text in its own order.
func (s shownText) reads() [2]string {
	back := slices.Clone(s.units)
	slices.Reverse(back)
	return [2]string{norm.NFC.String(strings.Join(s.units, "")), norm.NFC.String(strings.Join(back, ""))}
}

// lineWith returns the first line that holds want.
func lineWith(t testing.TB, texts []shownText, want string) shownText {
	t.Helper()
	want = norm.NFC.String(want)
	for _, s := range texts {
		if r := s.reads(); strings.Contains(r[0], want) || strings.Contains(r[1], want) {
			return s
		}
	}
	var all []string
	for _, s := range texts {
		all = append(all, s.reads()[0])
	}
	t.Fatalf("no line shows %+q: %q", want, all)
	return shownText{}
}

// compact returns the text of the marks without white space, composed.
func compact(pages [][2]float64, marks []stamp.Mark) string {
	return norm.NFC.String(strings.Join(strings.Fields(all(texts(pages, marks))), ""))
}

func TestEveryScript(t *testing.T) {
	for _, rtl := range []bool{false, true} {
		for _, size := range [][2]float64{{}, {300, 400}} {
			t.Run(fmt.Sprintf("rtl %v %v", rtl, size), func(t *testing.T) {
				opts := scriptOptions(t)
				opts.RightToLeft, opts.PageSize = rtl, size
				opts.Footer = "Envelope of " + signerNames[0]
				pages, marks := layout(t, scriptRecord(), opts)
				headingsKept(t, marks)
				shown := compact(pages, marks)
				for _, name := range signerNames {
					for _, word := range strings.Fields(name) {
						if !strings.Contains(shown, norm.NFC.String(word)) {
							t.Errorf("no %+q", word)
						}
					}
				}
				out, err := audit.Create(scriptRecord(), opts)
				if err != nil {
					t.Fatal(err)
				}
				if size != [2]float64{} {
					return
				}
				// What a reader of the file copies holds every name.
				read := shownTexts(t, out)
				for _, name := range signerNames {
					lineWith(t, read, name)
				}
			})
		}
	}
}

// TestBaselines: what stands side by side in a row stands on one baseline,
// however tall its script.
func TestBaselines(t *testing.T) {
	const arabic, hindi, burmese = "مُحَمَّد", "श्रीनिवास", "အောင်ဆန်း"
	r := audit.Record{
		Facts:   []audit.Fact{{Label: "first label", Value: arabic}, {Label: "second label", Value: burmese}},
		Signers: []audit.Signer{{Name: burmese, Details: []audit.Fact{{Label: "third label", Value: hindi}}}},
		Events:  []audit.Event{{Time: start, What: hindi, Who: burmese}},
	}
	opts := scriptOptions(t)
	out, err := audit.Create(r, opts)
	if err != nil {
		t.Fatal(err)
	}
	read := shownTexts(t, out)
	for _, row := range [][]string{
		{"first label", arabic}, {"second label", burmese}, {"third label", hindi}, {"2026-12-24", hindi},
	} {
		label := lineWith(t, read, row[0])
		found := false
		for _, s := range read {
			if v := s.reads(); s.y == label.y && s.page == label.page && s.x != label.x && (strings.Contains(v[0], row[1]) || strings.Contains(v[1], row[1])) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q does not stand on the baseline of %q", row[1], row[0])
		}
	}
	// The row is as high as its tallest cell, and the icon is on its middle.
	_, marks := layout(t, r, opts)
	i := slices.IndexFunc(marks, func(m stamp.Mark) bool { return m.Shape != 0 })
	icon := marks[i].Rect
	if !slices.ContainsFunc(marks, func(m stamp.Mark) bool {
		return m.Text != nil && m.Text.Lines[0] == burmese && math.Abs((m.Rect[1]+m.Rect[3])-(icon[1]+icon[3])) < 1e-6
	}) {
		t.Errorf("the icon at %v is not beside the name's middle", icon)
	}
}

// TestTallRunningLines: a footer, a title above and a page label in a tall
// script have their room and touch no hairline, which checkLayout checks.
func TestTallRunningLines(t *testing.T) {
	long := audit.Record{Title: "ဤစာချုပ်ကို သဘောတူပါသည်", Events: events(120)}
	for _, rtl := range []bool{false, true} {
		for _, size := range [][2]float64{{}, {300, 400}} {
			opts := scriptOptions(t)
			opts.RightToLeft, opts.PageSize = rtl, size
			opts.Footer = "المغلف ဤစာချုပ် स्वीकृति"
			opts.Labels.Page = func(n, of int) string { return fmt.Sprintf("စာမျက်နှာ %d / %d", n, of) }
			pages, marks := layout(t, long, opts)
			if len(pages) < 3 {
				t.Fatalf("%d pages", len(pages))
			}
			headingsKept(t, marks)
			plain, _ := layout(t, audit.Record{Title: "t", Events: long.Events}, audit.Options{PageSize: size})
			if len(pages) < len(plain) {
				t.Errorf("%d pages, %d without the tall lines", len(pages), len(plain))
			}
			// The lines are taller than a plain one, and the rules apart from
			// them.
			for _, m := range marks {
				if m.Text == nil || !strings.HasPrefix(m.Text.Lines[0], "စာမျက်နှာ") {
					continue
				}
				if h := m.Rect[3] - m.Rect[1]; h <= 1.3*m.Text.Size {
					t.Errorf("the page label's line is %v high", h)
				}
			}
		}
	}
}

// arabicNumber and devanagariNumber write n in the digits of their scripts.
func digits(n int, zero rune) string {
	return strings.Map(func(r rune) rune { return zero + r - '0' }, strconv.Itoa(n))
}

// TestLongScriptValues: long values flow over pages without loss and in
// their order.
func TestLongScriptValues(t *testing.T) {
	for _, tt := range []struct {
		name, word, letters string
		zero                rune
	}{{"Arabic", "كلمة", "محمد", '٠'}, {"Devanagari", "शब्द", "कृष्ण", '०'}} {
		var words []string
		for i := range 1600 {
			words = append(words, tt.word+digits(i, tt.zero))
		}
		value, unbroken := strings.Join(words, " "), strings.Repeat(tt.letters, 500)
		places := map[string]func(string) audit.Record{
			"fact": func(s string) audit.Record { return audit.Record{Facts: []audit.Fact{{Label: "l", Value: s}}} },
			"signer detail": func(s string) audit.Record {
				return audit.Record{Signers: []audit.Signer{{Name: "n", Image: scrawl(0), Details: []audit.Fact{{Label: "l", Value: s}}}}}
			},
			"event detail": func(s string) audit.Record {
				return audit.Record{Events: []audit.Event{{What: "x", Details: []string{s}}}}
			},
			"note": func(s string) audit.Record { return audit.Record{Notes: []string{s}} },
		}
		for place, record := range places {
			for _, rtl := range []bool{false, true} {
				t.Run(fmt.Sprint(tt.name, " ", place, " ", rtl), func(t *testing.T) {
					opts := scriptOptions(t)
					opts.RightToLeft = rtl
					pages, marks := layout(t, record(value), opts)
					if len(pages) < 2 {
						t.Errorf("%d page", len(pages))
					}
					headingsKept(t, marks)
					var got []string
					for _, w := range strings.Fields(all(texts(pages, marks))) {
						if strings.HasPrefix(w, tt.word) {
							got = append(got, w)
						}
					}
					if !slices.Equal(got, words) {
						t.Errorf("%d words of %d, in their order: %v", len(got), len(words), slices.Equal(got, words[:min(len(got), len(words))]))
					}

					// One word without a break is divided between its clusters
					// and keeps every character.
					pages, marks = layout(t, record(unbroken), opts)
					n := 0
					for _, lines := range texts(pages, marks) {
						for _, l := range lines {
							if strings.ContainsAny(l, tt.letters) && !strings.HasPrefix(l, "l") {
								n += len([]rune(l))
							}
						}
					}
					if n != len([]rune(unbroken)) {
						t.Errorf("%d of %d characters of a long word", n, len([]rune(unbroken)))
					}
				})
			}
		}
	}
}

func TestJoiners(t *testing.T) {
	const zwnj, zwj = "\u200c", "\u200d"
	for _, tt := range []struct{ name, in, want string }{
		{"Persian", "علی" + zwnj + "رضا", "علی" + zwnj + "رضا"},
		{"Sinhala", "ශ්" + zwj + "රී", "ශ්" + zwj + "රී"},
		{"after a virama", "क्" + zwj + "ष क्" + zwnj + "ष", "क्" + zwj + "ष क्" + zwnj + "ष"},
		{"before a virama", "र" + zwj + "\u094dय", "र" + zwj + "\u094dय"},
		{"a mark takes its base's script", "بَ" + zwnj + "ر", "بَ" + zwnj + "ر"},
		{"before an inherited mark", "ی" + zwnj + "\u064eر", "ی" + zwnj + "\u064eر"},
		{"the first of a run", "ی" + zwnj + zwj + zwnj + "ر", "ی" + zwnj + "ر"},
		{"over what is dropped", "ی\u200b" + zwj + "\u202e\u200f" + zwnj + "ر", "ی" + zwj + "ر"},
		{"a half form at the end", "क्" + zwj, "क्" + zwj},
		{"after a virama before a space and a stop", "क्" + zwj + " क्" + zwnj + "।", "क्" + zwj + " क्" + zwnj + "।"},
		{"Latin", "pay" + zwnj + "pal" + zwj + ".com", "paypal.com"},
		{"a Latin mark", "a\u0301" + zwnj + "ب", "a\u0301ب"},
		{"two scripts", "ی" + zwnj + "क", "یक"},
		{"at the ends", zwnj + "علی" + zwj, "علی"},
		{"beside spaces", "علی " + zwnj + "رضا" + zwj + " x", "علی رضا x"},
		{"beside digits and punctuation", "علی" + zwnj + "1 علی" + zwnj + "، रा" + zwj + "।", "علی1 علی، रा।"},
		{"beside a control", "علی" + zwnj + "\x00رضا", "علی رضا"},
		{"alone", zwnj + zwj, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pages, marks := layout(t, audit.Record{Title: "t", Notes: []string{tt.in}}, scriptOptions(t))
			lines := texts(pages, marks)[0]
			i := slices.Index(lines, "Notes")
			got := ""
			if i >= 0 {
				got = unisolated(strings.Join(lines[i+1:len(lines)-1], "|"))
			}
			if got != tt.want {
				t.Errorf("%+q shows %+q, want %+q", tt.in, got, tt.want)
			}
		})
	}
}

// find returns the first text mark whose line holds token.
func find(t testing.TB, marks []stamp.Mark, token string) stamp.Mark {
	t.Helper()
	i := slices.IndexFunc(marks, func(m stamp.Mark) bool { return m.Text != nil && strings.Contains(m.Text.Lines[0], token) })
	if i < 0 {
		t.Fatalf("no line with %+q", token)
	}
	return marks[i]
}

// TestRoleAndContact: a role and a contact of two directions share a line
// without disturbing each other.
func TestRoleAndContact(t *testing.T) {
	const role, contact, phone = "مدير عام", "ada@example.org", "+44 20 7946 0000"
	signer := func(role, contact string) audit.Record {
		return audit.Record{Signers: []audit.Signer{{Name: "n", Role: role, Contact: contact}}}
	}
	for _, rtl := range []bool{false, true} {
		for _, other := range []string{contact, phone} {
			opts := scriptOptions(t)
			opts.RightToLeft = rtl
			_, marks := layout(t, signer(role, other), opts)
			m := find(t, marks, other)
			if want := "\u2068" + role + "\u2069 · \u2068" + other + "\u2069"; m.Text.Lines[0] != want {
				t.Errorf("rtl %v: line %+q, want %+q", rtl, m.Text.Lines[0], want)
			}
			if want := map[bool]stamp.Direction{false: stamp.LeftToRight, true: stamp.RightToLeft}[rtl]; m.Text.Direction != want {
				t.Errorf("rtl %v: direction %d", rtl, m.Text.Direction)
			}
			out, err := audit.Create(signer(role, other), opts)
			if err != nil {
				t.Fatal(err)
			}
			// The contact reads left to right, the role right to left beside
			// it, on the side the layout starts from.
			line := lineWith(t, shownTexts(t, out), other)
			read := line.reads()
			if !strings.Contains(read[0], other) || !strings.Contains(read[1], role) {
				t.Errorf("rtl %v: the line reads %q", rtl, read)
			}
			if first := strings.HasPrefix(read[0], other); first != rtl {
				t.Errorf("rtl %v: the contact comes first: %v (%q)", rtl, first, read[0])
			}
		}
	}

	// Too long for one line, each takes its own, with no isolate across the
	// end of a line.
	long := strings.Repeat(role+" ", 20)
	_, marks := layout(t, signer(long, strings.Repeat("a", 50)+"@example.org"), scriptOptions(t))
	for _, m := range marks {
		if m.Text != nil && strings.ContainsAny(m.Text.Lines[0], "\u2068\u2069") {
			t.Errorf("an isolate in %+q", m.Text.Lines[0])
		}
	}
	if find(t, marks, "مدير").Text.Direction != stamp.RightToLeft || find(t, marks, "@example").Text.Direction != stamp.LeftToRight {
		t.Error("the lines of a role and a contact have each other's direction")
	}

	// A number alone keeps its order in a right-to-left layout.
	opts := scriptOptions(t)
	opts.RightToLeft = true
	out, err := audit.Create(signer("", phone), opts)
	if err != nil {
		t.Fatal(err)
	}
	if read := lineWith(t, shownTexts(t, out), "7946").reads(); read[0] != phone {
		t.Errorf("the number reads %q", read[0])
	}
}

func TestRightToLeft(t *testing.T) {
	ltr, rtl := goFonts(t), goFonts(t)
	rtl.RightToLeft = true
	r := sample()
	r.Facts = append(r.Facts, audit.Fact{Label: "Pages", Value: "12 000"})
	pages, marks := layout(t, r, ltr)
	mirrored, turned := layout(t, r, rtl)
	if len(mirrored) != len(pages) || len(turned) != len(marks) {
		t.Fatalf("%d pages with %d marks, mirrored %d with %d", len(pages), len(marks), len(mirrored), len(turned))
	}
	const eps = 1e-6
	for i, m := range marks {
		o := turned[i]
		width := pages[m.Page-1][0]
		// The role and contact are isolated, which shows nothing.
		if m.Text == nil || !strings.ContainsAny(o.Text.Lines[0], "\u2068") {
			if math.Abs(o.Rect[0]-(width-m.Rect[2])) > eps || math.Abs(o.Rect[2]-(width-m.Rect[0])) > eps || o.Rect[1] != m.Rect[1] || o.Rect[3] != m.Rect[3] {
				t.Errorf("%s at %v is at %v mirrored", describe(m), m.Rect, o.Rect)
			}
		}
		if m.Image != o.Image && (m.Image == nil) != (o.Image == nil) || m.Shape != o.Shape {
			t.Errorf("%s became %s", describe(m), describe(o))
		}
		if m.Text == nil {
			continue
		}
		if want := map[stamp.Align]stamp.Align{stamp.Left: stamp.Right, stamp.Right: stamp.Left, stamp.Center: stamp.Center}[m.Text.Align]; o.Text.Align != want {
			t.Errorf("%q: alignment %d, want %d", m.Text.Lines, o.Text.Align, want)
		}
	}
	// A line runs as its characters say in either layout, and one with no
	// strong character left to right.
	for _, line := range []string{"12 000", "Alan Turing", "Envelope"} {
		for _, m := range []stamp.Mark{find(t, turned, line), find(t, marks, line)} {
			if m.Text.Direction != stamp.LeftToRight {
				t.Errorf("%q: direction %d", line, m.Text.Direction)
			}
		}
	}
	for _, opts := range []audit.Options{ltr, rtl} {
		out, err := audit.Create(r, opts)
		if err != nil {
			t.Fatal(err)
		}
		f, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
		if err != nil {
			t.Fatal(err)
		}
		got := f.Trailer().Key("Root").Key("ViewerPreferences").Key("Direction").Name()
		if want := map[bool]string{false: "", true: "R2L"}[opts.RightToLeft]; got != want {
			t.Errorf("/Direction %q, want %q", got, want)
		}
	}
	// Text keeps to its side whatever its direction: a Hebrew note stays on
	// the left of a left-to-right layout.
	note := audit.Record{Title: "t", Notes: []string{"שלום"}}
	_, marks = layout(t, note, scriptOptions(t))
	if m := find(t, marks, "שלום"); m.Text.Align != stamp.Left || m.Text.Direction != stamp.RightToLeft {
		t.Errorf("align %d, direction %d", m.Text.Align, m.Text.Direction)
	}
}

// TestShortenedBetweenGraphemes: a one-line text is cut between what a
// reader takes for characters and keeps its direction.
func TestShortenedBetweenGraphemes(t *testing.T) {
	for _, tt := range []struct {
		name, footer string
		rtl          bool
		dir          stamp.Direction
	}{
		{"Devanagari", strings.Repeat("क्षत्रिय ", 80), false, stamp.LeftToRight},
		{"Devanagari, one word", strings.Repeat("क्षि", 400), false, stamp.LeftToRight},
		{"Arabic", strings.Repeat("مُحَمَّد ", 80), false, stamp.RightToLeft},
		{"Arabic then Latin", "المغلف " + strings.Repeat("abc ", 200), false, stamp.RightToLeft},
		{"Persian", strings.Repeat("می\u200cشود", 200), true, stamp.RightToLeft},
		{"Thai", strings.Repeat("ที่นี่", 300), false, stamp.LeftToRight},
		{"Latin in a right-to-left layout", strings.Repeat("envelope ", 80), true, stamp.LeftToRight},
		{"accents", strings.Repeat("e\u0301", 800), false, stamp.LeftToRight},
		{"very long", strings.Repeat("क्षि ", 20000), false, stamp.LeftToRight},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := scriptOptions(t)
			opts.Footer, opts.RightToLeft = tt.footer, tt.rtl
			from := time.Now()
			pages, marks := layout(t, audit.Record{Title: "t"}, opts)
			if took := time.Since(from); took > 30*time.Second {
				t.Errorf("took %v", took)
			}
			lines := texts(pages, marks)[0]
			i := slices.IndexFunc(lines, func(l string) bool { return strings.HasSuffix(l, "…") })
			if i < 0 {
				t.Fatalf("the footer is not shortened: %q", lines)
			}
			cut := []rune(strings.TrimSuffix(unisolated(lines[i]), "…"))
			whole := []rune(strings.TrimSpace(tt.footer))
			if len(cut) == 0 || string(whole[:len(cut)]) != string(cut) {
				t.Fatalf("%+q is not the footer's start", string(cut))
			}
			// The cut is where a grapheme ends, the space after it aside.
			end := len(cut)
			ends := draw.Graphemes(whole[:min(len(whole), end+20)])
			if !slices.Contains(ends, end) {
				t.Errorf("cut within a grapheme: %+q then %+q", string(cut), string(whole[end:min(len(whole), end+3)]))
			}
			if got := find(t, marks, "…").Text.Direction; got != tt.dir {
				t.Errorf("direction %d, want %d", got, tt.dir)
			}
		})
	}
}

func TestScriptErrors(t *testing.T) {
	signer := audit.Record{Signers: []audit.Signer{{Name: "ok"}, {Name: "中村"}}}
	_, _, err := audit.Layout(signer, scriptOptions(t))
	if err == nil || !strings.HasPrefix(err.Error(), "signer 2, name: ") || !strings.Contains(err.Error(), "U+4E2D") || errors.Is(err, stamp.ErrScript) {
		t.Errorf("a missing glyph: %v", err)
	}
	signer.Signers[1].Name = "नमस्ते"
	_, _, err = audit.Layout(signer, audit.Options{Font: parse(t, testfonts.Unshapable()), Fallback: []*font.Font{parse(t, goregular.TTF)}})
	if err == nil || !strings.HasPrefix(err.Error(), "signer 2, name: ") || !errors.Is(err, stamp.ErrScript) {
		t.Errorf("a font without tables: %v", err)
	}
}

// visibly signs the file with a visible signature of the text on a page.
func visibly(t *testing.T, p *pdftest.PKI, in []byte, opts audit.Options, page int, rect [4]float64, text string) []byte {
	t.Helper()
	out, err := sign.SignBytes(context.Background(), in, sign.Options{
		Signer: p.LeafKey, Certificate: p.Leaf, Chain: []*x509.Certificate{p.Int}, Timestamp: tsa.New(nil, p.TSAURL),
		Appearance: &sign.Appearance{Page: page, Rect: rect, Text: []string{text}, Font: opts.Font, Fallback: opts.Fallback},
	})
	if err != nil {
		t.Fatalf("sign %q: %v", text, err)
	}
	return out
}

// TestSealedScripts: a record in many scripts, alone and after a document,
// takes visible signatures in Arabic and Hindi and validates as B-LTA.
func TestSealedScripts(t *testing.T) {
	p := pdftest.NewPKI(t)
	opts := scriptOptions(t)
	created, err := audit.Create(scriptRecord(), opts)
	if err != nil {
		t.Fatal(err)
	}
	document := pdftest.Read(t, "testfile20.pdf")
	appended, err := audit.Append(document, scriptRecord(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]struct {
		file []byte
		page int
	}{"created": {created, 1}, "appended": {appended, len(pagesOf(t, document)) + 1}} {
		t.Run(name, func(t *testing.T) {
			// Below the footer.
			signed := visibly(t, p, in.file, opts, in.page, [4]float64{48, 8, 248, 44}, "محمد عبد الله")
			signed = visibly(t, p, signed, opts, in.page, [4]float64{300, 8, 500, 44}, "श्रीनिवास कृष्णमूर्ति")
			out, _, err := ltv.Augment(context.Background(), signed, ltv.AugmentOptions{
				Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LTA, TSAURL: p.TSA2URL,
			})
			if err != nil {
				t.Fatalf("augment: %v", err)
			}
			if !bytes.HasPrefix(out, in.file) {
				t.Fatal("earlier bytes rewritten")
			}
			keep(t, "scripts-signed-"+name, out)
			r, err := verify.Verify(bytes.NewReader(out), int64(len(out)), verify.Options{Roots: p.RootPool, Now: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			passed := 0
			for _, s := range r.Signatures {
				if s.DocTimestamp {
					continue
				}
				if s.Indication != verify.TotalPassed || s.Level != verify.BLTA {
					t.Errorf("%s/%s %s %v", s.Indication, s.SubIndication, s.Level, s.Problems)
				}
				passed++
			}
			if passed != 2 {
				t.Errorf("%d signatures, want 2", passed)
			}
		})
	}
}

// fuzzPieces are what the fuzzer's random strings are made of, beside its
// own.
var fuzzPieces = []string{
	"a", "Ada", " ", " ", " ", "\n", ".", "(", ")", "12", "@", "-", "…", "é", "e\u0301", "\u200c", "\u200d", "\u200b", "\u202e", "\u2067", "\u00ad",
	"محمد", "بِ", "ـ", "٤", "،", "שלום", "שָׁ", "श्री", "क्", "ष", "ி", "கொ", "ශ්", "රී", "ที่", "น้ำ", "ខ្មែ", "္", "ေ", "မြန်",
}

// FuzzLayout lays out records of random strings in every place: an error, or
// a layout that holds what every layout holds.
func FuzzLayout(f *testing.F) {
	rng := rand.New(rand.NewPCG(1, 1))
	for i := range 24 {
		var b strings.Builder
		for range rng.IntN(60) {
			b.WriteString(fuzzPieces[rng.IntN(len(fuzzPieces))])
		}
		f.Add(b.String(), signerNames[i%len(signerNames)], uint8(i))
	}
	options := scriptOptions(f)
	f.Fuzz(func(t *testing.T, a, b string, choice uint8) {
		if len(a) > 600 || len(b) > 600 {
			return
		}
		r := audit.Record{
			Title: a, Subtitle: b,
			Facts:   []audit.Fact{{Label: a, Value: b}},
			Signers: []audit.Signer{{Name: a, Role: b, Contact: a, Status: b, Details: []audit.Fact{{Label: b, Value: a}}}, {Name: b, Contact: b}},
			Events:  []audit.Event{{Time: start, What: a, Who: b, Details: []string{a + b}}},
			Notes:   []string{b + " " + a},
		}
		opts := options
		opts.Footer = a + b
		opts.RightToLeft = choice&1 != 0
		if choice&2 != 0 {
			opts.PageSize = [2]float64{300, 400}
		}
		if choice&4 != 0 {
			opts.Labels = audit.Labels{Signers: b, Who: a, Page: func(n, of int) string { return fmt.Sprint(n, " ", cut(b, 8)) }}
		}
		pages, marks, err := audit.Layout(r, opts)
		if err != nil {
			return
		}
		checkLayout(t, pages, marks)
	})
}

// cut returns the first n characters of s that are no white space.
func cut(s string, n int) string {
	var out []rune
	for _, r := range s {
		if len(out) < n && !unicode.IsSpace(r) {
			out = append(out, r)
		}
	}
	return string(out)
}

// TestCJKNames: signers of Japan, China and Korea, in a font with CFF
// outlines, are shown and are there for those who copy them.
func TestCJKNames(t *testing.T) {
	names := []string{"中村太郎", "王小明", "김민수"}
	r := audit.Record{Title: "Agreement"}
	for _, name := range names {
		r.Signers = append(r.Signers, audit.Signer{Name: name, Outcome: audit.Completed, Status: "Signed"})
		r.Events = append(r.Events, audit.Event{Time: start, What: "Signed", Who: name})
	}
	opts := audit.Options{
		Font: parse(t, goregular.TTF), Bold: parse(t, gobold.TTF),
		Fallback: []*font.Font{parse(t, testfonts.CJK())}, Created: start,
	}
	pages, marks := layout(t, r, opts)
	headingsKept(t, marks)
	if len(pages) != 1 {
		t.Errorf("%d pages", len(pages))
	}
	out, err := audit.Create(r, opts)
	if err != nil {
		t.Fatal(err)
	}
	keep(t, "sample-cjk", out)
	read := shownTexts(t, out)
	for _, name := range names {
		lineWith(t, read, name)
	}
}

// TestScriptSamples keeps samples to look at: PDFUN_AUDIT_OUT names where.
func TestScriptSamples(t *testing.T) {
	opts := scriptOptions(t)
	opts.Footer = "Envelope 7f3c1a9e-52b4-4c1d-9a68-0e2d5b7c4f10"
	for name, tt := range map[string]struct {
		r    audit.Record
		opts audit.Options
	}{
		"sample-scripts": {scriptRecord(), opts},
		"sample-arabic":  {arabicSample(), arabicOptions(t)},
	} {
		out, err := audit.Create(tt.r, tt.opts)
		if err != nil {
			t.Fatal(err)
		}
		layout(t, tt.r, tt.opts)
		keep(t, name, out)
	}
}

// arabicDigits writes n in Arabic-Indic digits.
func arabicDigits(n int) string { return digits(n, '٠') }

// arabicOptions are those of a record in Arabic.
func arabicOptions(t testing.TB) audit.Options {
	t.Helper()
	opts := scriptOptions(t)
	opts.RightToLeft, opts.Language = true, "ar"
	opts.TimeFormat = "2006-01-02 15:04 MST"
	opts.Footer = "رقم المغلف 7f3c1a9e-52b4"
	opts.Labels = audit.Labels{
		Title: "سجل التوقيع", Signers: "الموقّعون", Events: "الأحداث", Time: "الوقت", Event: "الحدث", Who: "المنفّذ", Notes: "ملاحظات",
		Page: func(n, of int) string { return "صفحة " + arabicDigits(n) + " من " + arabicDigits(of) },
	}
	return opts
}

// arabicSample is a record a user of Arabic would have.
func arabicSample() audit.Record {
	r := audit.Record{
		Title: "شهادة إتمام التوقيع", Subtitle: "اتفاقية الخدمات الرئيسية بين شركة النور للتجارة ومؤسسة الأفق، النسخة الرابعة",
		Logo: logo(),
		Facts: []audit.Fact{
			{Label: "رقم المغلف", Value: "7f3c1a9e-52b4-4c1d-9a68-0e2d5b7c4f10"},
			{Label: "المستند", Value: "اتفاقية-الخدمات.pdf (١٢ صفحة)"},
			{Label: "بصمة المستند", Value: "SHA-256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
			{Label: "تاريخ الإنشاء", Value: "٢٠ ديسمبر ٢٠٢٦، أنشأها أحمد الخطيب"},
			{Label: "الحالة", Value: "مرفوضة"},
		},
		Signers: []audit.Signer{
			{Name: "مُحَمَّد عَبْد الله", Role: "المدير العام، شركة النور", Contact: "mohammed@example.ae", Outcome: audit.Completed,
				Status: "وقّع في 2026-12-24 10:12 UTC", Image: scrawl(0.3), Details: []audit.Fact{
					{Label: "الشهادة", Value: "Mohammed Abdullah"}, {Label: "جهة الإصدار", Value: "Example Qualified CA 2"},
					{Label: "الرقم التسلسلي", Value: "4A1F09C2D7E35B88A0C1"}, {Label: "المستوى", Value: "PAdES B-LTA"},
					{Label: "التحقق", Value: "TOTAL-PASSED"}}},
			{Name: "فاطمة الزهراء", Role: "المستشارة القانونية", Contact: "+971 50 123 4567", Outcome: audit.Declined,
				Status: "رفضت في 2026-12-24 11:40 UTC", Image: scrawl(2.1), Details: []audit.Fact{
					{Label: "السبب", Value: "بند المسؤولية في المادة (٩) ليس هو البند المتفق عليه. يُرجى إرسال نسخة جديدة بالحد الذي ناقشناه يوم الثلاثاء."}}},
			{Name: "علی\u200cرضا محمدی", Role: "گواه", Status: "در انتظار از 2026-12-20"},
		},
		Notes: []string{
			"هذا السجل جزء من الملف الموقّع، وتُتحقَّق سلامته بتوقيعات المستند: افتحه في قارئ PDF يتحقق منها.",
			"الأوقات هي أوقات الخدمة التي حفظت هذا السجل، ما لم يُذكر خلاف ذلك.",
		},
	}
	what := []string{"أُرسل المستند للتوقيع", "فُتح المستند", "أُدخل رمز التحقق", "وُقّع المستند"}
	who := []string{"أحمد الخطيب", "مُحَمَّد عَبْد الله", "فاطمة الزهراء"}
	for i := range 30 {
		e := audit.Event{Time: start.Add(time.Duration(i) * 7 * time.Minute), What: what[i%len(what)], Who: who[i%len(who)]}
		if i%3 == 0 {
			e.Details = []string{"عنوان IP: 192.0.2." + strconv.Itoa(17+i)}
		}
		r.Events = append(r.Events, e)
	}
	return r
}
