package audit_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/christopherdavenport/pdfun/audit"
	"github.com/christopherdavenport/pdfun/internal/draw"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"github.com/christopherdavenport/pdfun/internal/xref"
)

// beside returns the line that stands beside the line of the label, on its
// baseline.
func beside(t testing.TB, read []shownText, label string) shownText {
	t.Helper()
	l := lineWith(t, read, label)
	for _, s := range read {
		if s.page == l.page && s.y == l.y && s.x != l.x {
			return s
		}
	}
	t.Fatalf("nothing beside %q", label)
	return shownText{}
}

// noIsolates checks that what is copied from a file holds no mark of an
// isolate.
func noIsolates(t testing.TB, read []shownText) {
	t.Helper()
	for _, s := range read {
		if i := strings.IndexFunc(s.reads()[0], func(r rune) bool { return r >= 0x2066 && r <= 0x2069 }); i >= 0 {
			t.Errorf("an isolate is copied: %+q", s.reads()[0])
		}
	}
}

// TestNumbersKeepTheirOrder: a number written in parts is shown in its own
// order wherever it stands in an Arabic, a Hebrew or an English line that
// holds Arabic.
func TestNumbersKeepTheirOrder(t *testing.T) {
	numbers := []string{"2026-12-24", "10:12:30", "2026-12-24 10:12", "192.0.2.17", "+971 50 123 4567", "1,234.56", "INV-2026-001"}
	// %s is where the number stands.
	lines := []string{
		"%s وقّع محمد", "وقّع محمد %s المستند", "وقّع محمد %s",
		"%s אישר משה", "אישר משה %s היום", "אישר משה %s",
		"%s by محمد", "محمد %s signed", "Signed by محمد %s today", "Signed by محمد %s",
	}
	var r audit.Record
	var want []string
	for _, n := range numbers {
		for _, l := range lines {
			value := fmt.Sprintf(l, n)
			// Two numbers, as a date and a time, follow each other as the
			// line runs.
			shows := n
			if date, clock, two := strings.Cut(n, " "); two && !strings.HasPrefix(n, "+") && draw.FirstStrong(value, draw.LeftToRight) == draw.RightToLeft {
				shows = clock + " " + date
			}
			r.Facts = append(r.Facts, audit.Fact{Label: fmt.Sprintf("f%03d", len(want)), Value: value})
			want = append(want, shows)
		}
	}
	for _, rtl := range []bool{false, true} {
		t.Run(fmt.Sprint("rtl ", rtl), func(t *testing.T) {
			opts := scriptOptions(t)
			opts.RightToLeft = rtl
			layout(t, r, opts)
			out, err := audit.Create(r, opts)
			if err != nil {
				t.Fatal(err)
			}
			read := shownTexts(t, out)
			noIsolates(t, read)
			for i, f := range r.Facts {
				if got := beside(t, read, f.Label).reads()[0]; !strings.Contains(got, want[i]) {
					t.Errorf("%+q shows %+q, want %q in it", f.Value, got, want[i])
				}
			}
		})
	}
}

// TestIsolatesOnlyWithRightToLeft: the marks' text holds the isolates, in
// lines with right-to-left characters only; a title of a file has none.
func TestIsolatesOnlyWithRightToLeft(t *testing.T) {
	const lri, pdi = "\u2066", "\u2069"
	r := audit.Record{Title: "محمد 2026-12-24", Notes: []string{"on 2026-12-24", "محمد 2026-12-24"}}
	opts := scriptOptions(t)
	pages, marks := layout(t, r, opts)
	lines := texts(pages, marks)[0]
	for _, w := range []string{"on 2026-12-24", "محمد " + lri + "2026-12-24" + pdi} {
		if !slices.Contains(lines, w) {
			t.Errorf("no line %+q in %+q", w, lines)
		}
	}
	out, err := audit.Create(r, opts)
	if err != nil {
		t.Fatal(err)
	}
	noIsolates(t, shownTexts(t, out))
	if title := infoTitleOf(t, out); title != r.Title {
		t.Errorf("/Title %+q", title)
	}
}

// TestBrokenTelephoneNumber: the pieces of a telephone number that is broken
// between lines each keep their order.
func TestBrokenTelephoneNumber(t *testing.T) {
	const phone = "+971 50 123 4567"
	digitsOf := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r == '+' || unicode.IsDigit(r) && r < 0x80 {
				return r
			}
			return -1
		}, s)
	}
	// The column of who did it is narrow on a small page.
	for _, who := range []string{"محمد " + phone, "محمد عبد الله " + phone, "אישר משה " + phone, "Signed by محمد " + phone} {
		for _, rtl := range []bool{false, true} {
			t.Run(fmt.Sprint(who, " ", rtl), func(t *testing.T) {
				opts := scriptOptions(t)
				opts.RightToLeft, opts.PageSize = rtl, [2]float64{300, 400}
				r := audit.Record{Events: []audit.Event{{Who: who}}}
				_, marks := layout(t, r, opts)
				var pieces []string
				for _, m := range marks {
					if m.Text != nil && digitsOf(m.Text.Lines[0]) != "" && !strings.HasPrefix(m.Text.Lines[0], "Page ") {
						pieces = append(pieces, strings.Trim(m.Text.Lines[0], "\u2066\u2069"))
					}
				}
				if len(pieces) < 2 {
					t.Fatalf("the number is not broken: %+q", pieces)
				}
				if got := digitsOf(strings.Join(pieces, "")); got != digitsOf(phone) {
					t.Errorf("the lines hold %q", got)
				}
				out, err := audit.Create(r, opts)
				if err != nil {
					t.Fatal(err)
				}
				read := shownTexts(t, out)
				noIsolates(t, read)
				// Each piece is shown as it is written.
				for _, p := range pieces {
					i := strings.IndexAny(p, "+0123456789")
					part := strings.TrimRight(p[i:], "\u2066\u2069")
					if !slices.ContainsFunc(read, func(s shownText) bool { return strings.Contains(s.reads()[0], part) }) {
						var all []string
						for _, s := range read {
							all = append(all, s.reads()[0])
						}
						t.Errorf("no line shows %q from the left: %+q", part, all)
					}
				}
			})
		}
	}
}

// TestShortenedNumbers: a footer cut within a number keeps its isolates in
// pairs, the ellipsis after them.
func TestShortenedNumbers(t *testing.T) {
	for _, footer := range []string{
		"محمد " + strings.Repeat("+971 50 123 4567 ", 40),
		"محمد " + strings.Repeat("2026-12-24 ", 80),
		"Envelope محمد " + strings.Repeat("INV-2026-001, ", 60),
	} {
		for extra := range 12 {
			opts := scriptOptions(t)
			opts.Footer = strings.Repeat("م", extra) + footer
			pages, marks := layout(t, audit.Record{Title: "t"}, opts)
			m := find(t, marks, "…")
			if !strings.HasSuffix(m.Text.Lines[0], "…") {
				t.Errorf("%+q does not end with the ellipsis", m.Text.Lines[0])
			}
			if len(pages) != 1 || strings.Contains(all(texts(pages, marks)), "\u2066\u2069") {
				t.Errorf("an isolate of nothing: %+q", m.Text.Lines[0])
			}
		}
	}
}

// TestHalfForm: a joiner after a virama at the end of a word is kept, and the
// letter is drawn in its half form.
func TestHalfForm(t *testing.T) {
	devanagari := parse(t, testfonts.Devanagari())
	gids := func(s string) []string {
		rs := []rune(s)
		glyphs, err := devanagari.Shape(rs, 0, len(rs), "Deva", false)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range glyphs {
			if g.Advance != 0 {
				out = append(out, fmt.Sprintf("%04x", g.GID))
			}
		}
		return out
	}
	half, dead := gids("क्\u200d"), gids("क्")
	if len(half) != 1 || slices.Equal(half, dead) {
		t.Fatalf("the font's half form %v, without the joiner %v", half, dead)
	}
	opts := scriptOptions(t)
	drawn := func(note string) string {
		out, err := audit.Create(audit.Record{Notes: []string{note}}, opts)
		if err != nil {
			t.Fatal(err)
		}
		read := shownTexts(t, out)
		if got := lineWith(t, read, "क्").reads()[0]; got != note {
			t.Errorf("%+q is copied as %+q", note, got)
		}
		return contentOf(t, out)
	}
	if !strings.Contains(drawn("क्\u200d"), "<"+half[0]+">") {
		t.Errorf("the half form %s is not drawn", half[0])
	}
	if strings.Contains(drawn("क्"), half[0]) {
		t.Errorf("the half form %s is drawn without a joiner", half[0])
	}
}

// infoTitleOf returns the /Title of a file.
func infoTitleOf(t testing.TB, b []byte) string {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return r.Trailer().Key("Info").Key("Title").Text()
}

// contentOf returns the content of the forms of a file's first page.
func contentOf(t testing.TB, b []byte) string {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	forms := r.Page(1).V.Key("Resources").Key("XObject")
	for _, k := range forms.Keys() {
		if _, err := out.ReadFrom(forms.Key(k).Reader()); err != nil {
			t.Fatal(err)
		}
	}
	return out.String()
}
