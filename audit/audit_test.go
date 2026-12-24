package audit_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/audit"
	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/inspect"
	"github.com/christopherdavenport/pdfun/internal/draw"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/signtest"
	"github.com/christopherdavenport/pdfun/internal/testfonts"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/christopherdavenport/pdfun/jpg"
	"github.com/christopherdavenport/pdfun/ltv"
	"github.com/christopherdavenport/pdfun/stamp"
	"github.com/christopherdavenport/pdfun/verify"
	"github.com/digitorus/pdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/text/encoding/charmap"
)

// keep writes a file to the directory PDFUN_AUDIT_OUT names, to look at it
// in a viewer.
func keep(t *testing.T, name string, b []byte) {
	t.Helper()
	if dir := os.Getenv("PDFUN_AUDIT_OUT"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, name+".pdf"), b, 0o644); err != nil {
			t.Error(err)
		}
	}
}

func parse(t testing.TB, data []byte) *font.Font {
	t.Helper()
	f, err := font.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// logo is a mark of two bars, part of it transparent.
func logo() image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, 240, 80))
	for y := range 80 {
		for x := range 240 {
			switch {
			case x < 80 && (x-40)*(x-40)+(y-40)*(y-40) < 1500:
				img.SetNRGBA(x, y, color.NRGBA{R: 0x1f, G: 0x3a, B: 0x68, A: 0xff})
			case x > 95 && (y > 18 && y < 34 || y > 46 && y < 62 && x < 200):
				img.SetNRGBA(x, y, color.NRGBA{R: 0x40, G: 0x60, B: 0x90, A: 0xff})
			}
		}
	}
	return img
}

// scrawl is a drawn line, as a signature looks.
func scrawl(phase float64) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, 450, 150))
	for i := range 4000 {
		u := float64(i) / 4000
		x := 20 + 400*u + 30*math.Sin(23*u+phase)
		y := 75 + 45*math.Sin(31*u+2*phase)*(1-u/2)
		for dx := -2; dx <= 2; dx++ {
			for dy := -2; dy <= 2; dy++ {
				img.SetNRGBA(int(x)+dx, int(y)+dy, color.NRGBA{B: 0x70, A: 0xff})
			}
		}
	}
	return img
}

var start = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

// events makes n events, each naming itself.
func events(n int) []audit.Event {
	out := make([]audit.Event, n)
	for i := range out {
		out[i] = audit.Event{Time: start.Add(time.Duration(i) * time.Minute), What: fmt.Sprintf("Opened the document e%04d", i), Who: "Ada Lovelace"}
		if i%3 == 0 {
			out[i].Details = []string{"IP address 192.0.2.17", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"}
		}
	}
	return out
}

// sample is a realistic record.
func sample() audit.Record {
	return audit.Record{
		Title: "Certificate of completion", Subtitle: "Master services agreement between Analytical Engines Ltd and Difference Works GmbH, revision 4",
		Logo: logo(),
		Facts: []audit.Fact{
			{Label: "Envelope", Value: "7f3c1a9e-52b4-4c1d-9a68-0e2d5b7c4f10"},
			{Label: "Document", Value: "master-services-agreement.pdf (12 pages)"},
			{Label: "Document digest", Value: "SHA-256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
			{Label: "Created", Value: "2026-12-20 08:14 UTC by Grace Hopper"},
			{Label: "Status", Value: "Declined"},
		},
		Signers: []audit.Signer{
			{Name: "Ada Lovelace", Contact: "ada@example.org", Role: "Director, Analytical Engines Ltd", Outcome: audit.Completed,
				Status: "Signed 2026-12-24 10:12 UTC", Image: scrawl(0.3), Details: []audit.Fact{
					{Label: "Certificate", Value: "Ada Lovelace"}, {Label: "Issuer", Value: "Example Qualified CA 2"},
					{Label: "Serial number", Value: "4A1F09C2D7E35B88A0C1"}, {Label: "Level", Value: "PAdES B-LTA"},
					{Label: "Validation", Value: "TOTAL-PASSED"}}},
			{Name: "Zoë Müller-Lüdenscheidt", Contact: "zoe.mueller@example.de", Role: "Geschäftsführerin", Outcome: audit.Declined,
				Status: "Declined 2026-12-24 11:40 UTC", Image: scrawl(2.1), Details: []audit.Fact{
					{Label: "Reason", Value: "The liability clause in section 9 is not the one we agreed on.\nPlease send a new version with the cap we discussed on Tuesday."}}},
			{Name: "Alan Turing", Contact: "+44 20 7946 0000", Role: "Witness", Status: "Waiting since 2026-12-20 08:15 UTC", Image: scrawl(4)},
		},
		Events: events(45),
		Notes: []string{
			"This record is part of the signed file. Its integrity is checked with the signatures of the document: open it in a PDF reader that validates them.",
			"Times are those of the service that kept this record, unless a signature's timestamp is named.",
		},
	}
}

func goFonts(t *testing.T) audit.Options {
	t.Helper()
	return audit.Options{Font: parse(t, goregular.TTF), Bold: parse(t, gobold.TTF), Footer: "Envelope 7f3c1a9e-52b4-4c1d-9a68-0e2d5b7c4f10", Created: start, Language: "en"}
}

// layout lays out a record and checks what holds of every layout.
func layout(t *testing.T, r audit.Record, opts audit.Options) ([][2]float64, []stamp.Mark) {
	t.Helper()
	pages, marks, err := audit.Layout(r, opts)
	if err != nil {
		t.Fatalf("layout: %v", err)
	}
	checkLayout(t, pages, marks)
	return pages, marks
}

func margin(width float64) float64 {
	if width < 400 {
		return 36
	}
	return 48
}

// checkLayout checks that the marks are on their pages within the margins,
// that every line of text fits its rectangle, across and, with all its
// fonts reach, up and down, and that no text lies on another text, on an
// image or on a hairline.
func checkLayout(t *testing.T, pages [][2]float64, marks []stamp.Mark) {
	t.Helper()
	const eps = 1e-6
	byPage := make([][]stamp.Mark, len(pages))
	for _, m := range marks {
		if m.Page < 1 || m.Page > len(pages) {
			t.Fatalf("mark on page %d of %d", m.Page, len(pages))
		}
		byPage[m.Page-1] = append(byPage[m.Page-1], m)
		if text := m.Text; text != nil {
			one := draw.Text{Lines: text.Lines, Font: text.Font, Fallback: text.Fallback, Size: text.Size, Direction: draw.Direction(text.Direction)}
			width, err := draw.Width(one, text.Lines[0])
			if err != nil {
				t.Fatalf("page %d: %q: %v", m.Page, text.Lines, err)
			}
			rw, rh := m.Rect[2]-m.Rect[0], m.Rect[3]-m.Rect[1]
			if room := rw - 2*draw.Inset(rw, rh); len(text.Lines) != 1 || width > room+eps {
				t.Errorf("page %d: %q is %v points wide, in %v", m.Page, text.Lines, width, room)
			}
			if !isolatesPair(text.Lines[0]) {
				t.Errorf("page %d: isolates that do not pair in %+q", m.Page, text.Lines[0])
			}
			// A line's height holds every font that shapes a part of it.
			if high := draw.LineHeight(one); high > rh+eps {
				t.Errorf("page %d: %q is %v points high, in %v", m.Page, text.Lines, high, rh)
			}
		}
		w, h := pages[m.Page-1][0], pages[m.Page-1][1]
		x, y := margin(w), margin(w)
		if m.Text != nil {
			x -= 2 // what text keeps from the sides of its box
		}
		if r := m.Rect; r[0] < x-eps || r[1] < y-eps || r[2] > w-x+eps || r[3] > h-y+eps || !(r[2] > r[0]) || !(r[3] > r[1]) {
			t.Errorf("page %d: mark %v outside the margins %s", m.Page, r, describe(m))
		}
	}
	for n, page := range byPage {
		var content []stamp.Mark
		for _, m := range page {
			hairline := m.Fill != nil && m.Rect[3]-m.Rect[1] < 1
			if m.Text != nil || m.Image != nil || m.Shape != 0 || hairline {
				content = append(content, m)
			}
		}
		for i, a := range content {
			for _, b := range content[i+1:] {
				if a.Rect[0] < b.Rect[2]-eps && b.Rect[0] < a.Rect[2]-eps && a.Rect[1] < b.Rect[3]-eps && b.Rect[1] < a.Rect[3]-eps {
					t.Fatalf("page %d: %s at %v overlaps %s at %v", n+1, describe(a), a.Rect, describe(b), b.Rect)
				}
			}
		}
	}
}

// isolatesPair reports whether every isolate of a line is opened and closed
// on it.
func isolatesPair(line string) bool {
	open := 0
	for _, r := range line {
		switch {
		case r >= 0x2066 && r <= 0x2068:
			open++
		case r == 0x2069:
			if open--; open < 0 {
				return false
			}
		}
	}
	return open == 0
}

func describe(m stamp.Mark) string {
	switch {
	case m.Text != nil:
		return fmt.Sprintf("%q", m.Text.Lines)
	case m.Image != nil:
		return "an image"
	case m.Shape != 0:
		return "a shape"
	}
	return "a fill"
}

// texts returns the lines of each page's text marks, in order.
func texts(pages [][2]float64, marks []stamp.Mark) [][]string {
	out := make([][]string, len(pages))
	for _, m := range marks {
		if m.Text != nil {
			out[m.Page-1] = append(out[m.Page-1], m.Text.Lines...)
		}
	}
	return out
}

func all(pages [][]string) string {
	var b strings.Builder
	for _, p := range pages {
		b.WriteString(strings.Join(p, "\n") + "\n")
	}
	return b.String()
}

var shown = regexp.MustCompile(`<([0-9a-f]*)> Tj`)

// readBack returns the Helvetica text that the forms on each page of a
// created file show, one line of them a line.
func readBack(t *testing.T, b []byte) []string {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for n := 1; n <= r.NumPage(); n++ {
		forms := r.Page(n).V.Key("Resources").Key("XObject")
		var page strings.Builder
		for _, k := range forms.Keys() {
			var content bytes.Buffer
			if _, err := content.ReadFrom(forms.Key(k).Reader()); err != nil {
				t.Fatal(err)
			}
			for _, m := range shown.FindAllStringSubmatch(content.String(), -1) {
				codes, err := hex.DecodeString(m[1])
				if err != nil {
					t.Fatal(err)
				}
				text, err := charmap.Windows1252.NewDecoder().Bytes(codes)
				if err != nil {
					t.Fatal(err)
				}
				page.Write(text)
				page.WriteByte('\n')
			}
		}
		out = append(out, page.String())
	}
	return out
}

// full is a record with a short string of its own in every place.
func full() audit.Record {
	return audit.Record{
		Title: "the title", Subtitle: "the subtitle",
		Facts:   []audit.Fact{{Label: "fact label", Value: "fact value"}},
		Signers: []audit.Signer{{Name: "signer name", Contact: "signer contact", Role: "signer role", Outcome: audit.Completed, Status: "signer status", Image: scrawl(0), Details: []audit.Fact{{Label: "detail label", Value: "detail value"}}}},
		Events:  []audit.Event{{Time: start, What: "event what", Who: "event who", Details: []string{"event detail", "second detail"}}},
		Notes:   []string{"a closing note"},
		Logo:    logo(),
	}
}

func TestEveryStringIsShown(t *testing.T) {
	want := []string{"the title", "the subtitle", "fact label", "fact value", "signer name", "signer role · signer contact",
		"signer status", "detail label", "detail value", "2026-12-24 09:00:00 UTC", "event what", "event who", "event detail", "second detail",
		"a closing note", "the footer", "Signers", "Events", "Time", "Event", "Who", "Notes", "Page 1 of 1"}
	opts := audit.Options{Footer: "the footer"}
	pages, marks := layout(t, full(), opts)
	lines := texts(pages, marks)[0]
	for _, w := range want {
		if !slices.Contains(lines, w) {
			t.Errorf("no line %q in %q", w, lines)
		}
	}
	images := 0
	for _, m := range marks {
		if m.Image != nil {
			images++
		}
	}
	if images != 2 {
		t.Errorf("%d images, want the logo and the signature", images)
	}

	out, err := audit.Create(full(), opts)
	if err != nil {
		t.Fatal(err)
	}
	read := strings.Split(readBack(t, out)[0], "\n")
	for _, w := range want {
		if !slices.Contains(read, w) {
			t.Errorf("the file does not show %q: %q", w, read)
		}
	}
}

func TestDefaultsAndLabels(t *testing.T) {
	r := full()
	r.Title, r.Logo = "", nil
	loc := time.FixedZone("CET", 3600)
	tests := []struct {
		name string
		opts audit.Options
		want []string
	}{
		{"English", audit.Options{}, []string{"Signing record", "Signers", "Events", "Time", "Event", "Who", "Notes", "Page 1 of 1", "2026-12-24 09:00:00 UTC"}},
		{"German", audit.Options{Location: loc, TimeFormat: "02.01.2006 15:04 MST", Labels: audit.Labels{
			Title: "Protokoll", Signers: "Unterzeichner", Events: "Ereignisse", Time: "Zeit", Event: "Ereignis", Who: "Wer", Notes: "Hinweise",
			Page: func(n, of int) string { return fmt.Sprintf("Seite %d von %d", n, of) },
		}}, []string{"Protokoll", "Unterzeichner", "Ereignisse", "Zeit", "Ereignis", "Wer", "Hinweise", "Seite 1 von 1", "24.12.2026 10:00 CET"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pages, marks := layout(t, r, tt.opts)
			for i, w := range pages {
				if w != [2]float64{595.28, 841.89} {
					t.Errorf("page %d is %v, want A4", i+1, w)
				}
			}
			lines := texts(pages, marks)[0]
			for _, w := range tt.want {
				if !slices.Contains(lines, w) {
					t.Errorf("no line %q in %q", w, lines)
				}
			}
		})
	}
}

func TestEmptySections(t *testing.T) {
	headings := []string{"Signers", "Events", "Notes", "Time"}
	for name, r := range map[string]audit.Record{
		"title only":   {Title: "t"},
		"logo only":    {Logo: logo()},
		"facts only":   {Facts: []audit.Fact{{Label: "a", Value: "b"}}},
		"blank notes":  {Notes: []string{"", " \n "}},
		"blank a fact": {Facts: []audit.Fact{{}}},
	} {
		t.Run(name, func(t *testing.T) {
			pages, marks := layout(t, r, audit.Options{})
			for _, h := range headings {
				if slices.Contains(texts(pages, marks)[0], h) {
					t.Errorf("heading %q of an empty section", h)
				}
			}
		})
	}
	if _, _, err := audit.Layout(audit.Record{}, audit.Options{}); err == nil {
		t.Error("an empty record: no error")
	}
	// Entries with nothing in them still have their place.
	pages, marks := layout(t, audit.Record{Signers: []audit.Signer{{}}, Events: []audit.Event{{}, {}}}, audit.Options{})
	lines := texts(pages, marks)[0]
	if !slices.Contains(lines, "Signers") || !slices.Contains(lines, "Events") {
		t.Errorf("headings missing: %q", lines)
	}
}

func TestOutcomes(t *testing.T) {
	_, marks := layout(t, audit.Record{Signers: []audit.Signer{
		{Name: "a", Status: "waiting"}, {Name: "b", Outcome: audit.Completed, Status: "signed"}, {Name: "c", Outcome: audit.Declined, Status: "refused"},
	}}, audit.Options{})
	gray := color.Color(color.Gray{Y: 0x80})
	green := color.Color(color.NRGBA{R: 0x1b, G: 0x7f, B: 0x3b, A: 0xff})
	red := color.Color(color.NRGBA{R: 0xb3, G: 0x26, B: 0x1e, A: 0xff})
	var shapes []stamp.Shape
	var icons, bars, status []color.Color
	for _, m := range marks {
		switch {
		case m.Shape != 0:
			shapes, icons = append(shapes, m.Shape), append(icons, m.Color)
		case m.Fill != nil && m.Rect[2]-m.Rect[0] == 3:
			bars = append(bars, m.Fill)
		case m.Text != nil && slices.Contains([]string{"waiting", "signed", "refused"}, m.Text.Lines[0]):
			status = append(status, m.Text.Color)
		}
	}
	if want := []stamp.Shape{stamp.Dot, stamp.Tick, stamp.Cross}; !slices.Equal(shapes, want) {
		t.Errorf("shapes %v, want %v", shapes, want)
	}
	for what, got := range map[string][]color.Color{"icons": icons, "bars": bars, "statuses": status} {
		if want := []color.Color{gray, green, red}; !slices.Equal(got, want) {
			t.Errorf("colours of the %s %v, want %v", what, got, want)
		}
	}
}

// pagesWith returns the pages that hold text with token in it.
func pagesWith(marks []stamp.Mark, token string) []int {
	var out []int
	for _, m := range marks {
		if m.Text != nil && strings.Contains(m.Text.Lines[0], token) && !slices.Contains(out, m.Page) {
			out = append(out, m.Page)
		}
	}
	return out
}

// blocks is a record of cards and events of several lines each, every line
// of which holds a token of its card or event, after facts and extra lines
// that move them down the page.
func blocks(facts, lines int) (r audit.Record, cards, events []string) {
	r.Title = "t"
	for i := range facts {
		r.Facts = append(r.Facts, audit.Fact{Label: "l", Value: fmt.Sprint(i)})
	}
	r.Facts = append(r.Facts, audit.Fact{Label: "l", Value: "v" + strings.Repeat("\nv", lines)})
	lined := func(token string, n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("%s line %d", token, i))
		}
		return out
	}
	for i := range 5 {
		token := fmt.Sprintf("card%d", i)
		s := audit.Signer{Name: token + " name", Status: token + " status"}
		for _, l := range lined(token, 6) {
			s.Details = append(s.Details, audit.Fact{Label: "d", Value: l})
		}
		if i%2 == 0 {
			s.Image = scrawl(float64(i))
		}
		r.Signers, cards = append(r.Signers, s), append(cards, token)
	}
	for i := range 30 {
		token := fmt.Sprintf("event%02d", i)
		d := lined(token, 4)
		r.Events, events = append(r.Events, audit.Event{What: d[0], Details: d[1:]}), append(events, token)
	}
	r.Notes = []string{"note first"}
	return r, cards, events
}

// TestBlocksKeptWhole checks that a card or an event that a page holds is
// moved whole when the rest of a page does not, not divided.
func TestBlocksKeptWhole(t *testing.T) {
	for lines := range 80 {
		r, cards, events := blocks(0, lines)
		pages, marks := layout(t, r, audit.Options{})
		for _, token := range slices.Concat(cards, events) {
			if on := pagesWith(marks, token); len(on) != 1 {
				t.Errorf("%s is on pages %v", token, on)
			}
		}
		fills := 0
		for _, m := range marks {
			if m.Fill != nil && m.Rect[2]-m.Rect[0] == 3 {
				fills++
			}
		}
		if fills != len(cards) {
			t.Errorf("%d pieces of %d cards on %d pages", fills, len(cards), len(pages))
		}
		if t.Failed() {
			t.Fatalf("with %d lines before", lines)
		}
	}
}

// TestHeadingsMoveAlong checks that a heading is on the page of the whole of
// what comes first under it: the first card, the table's header and the first
// event, or the first note. Each section stands alone after the facts, so
// that its heading comes to every place down a page: after cards, which move
// whole, it would not.
func TestHeadingsMoveAlong(t *testing.T) {
	for _, section := range []struct {
		heading, first string
		header         string // of the table
	}{
		{heading: "Signers", first: "card0"},
		{heading: "Events", first: "event00", header: "Time"},
		{heading: "Notes", first: "note first"},
	} {
		t.Run(section.heading, func(t *testing.T) {
			moved := 0
			for facts := range 4 {
				for lines := range 80 {
					r, _, _ := blocks(facts, lines)
					if section.heading != "Signers" {
						r.Signers = nil
					}
					if section.heading != "Events" {
						r.Events = nil
					}
					if section.heading != "Notes" {
						r.Notes = nil
					}
					_, marks := layout(t, r, audit.Options{})
					i := slices.IndexFunc(marks, func(m stamp.Mark) bool {
						return m.Text != nil && m.Text.Lines[0] == section.heading && m.Text.Size == 11
					})
					if i < 0 {
						t.Fatalf("no heading %q", section.heading)
					}
					page := marks[i].Page
					if on := pagesWith(marks, section.first); !slices.Equal(on, []int{page}) {
						t.Errorf("the heading is on page %d, %s on pages %v", page, section.first, on)
					}
					if section.header != "" && !slices.ContainsFunc(marks, func(m stamp.Mark) bool {
						return m.Page == page && m.Text != nil && m.Text.Lines[0] == section.header
					}) {
						t.Errorf("the table's header is not on page %d, under its heading", page)
					}
					if t.Failed() {
						t.Fatalf("with %d facts and %d lines before", facts, lines)
					}
					if lines > 40 && page == 2 && marks[i].Rect[3] > 750 {
						moved++
					}
				}
			}
			if moved == 0 {
				t.Error("no heading came to the foot of a page and moved")
			}
		})
	}
}

// TestTextOrder checks that the record's texts come in its order, over the
// pages and down each.
func TestTextOrder(t *testing.T) {
	var want []string
	token := func(format string, a ...any) string {
		s := "<" + fmt.Sprintf(format, a...) + ">"
		want = append(want, s)
		return s
	}
	r := audit.Record{Title: token("title"), Subtitle: token("subtitle")}
	for i := range 20 {
		r.Facts = append(r.Facts, audit.Fact{Label: token("label %d", i), Value: token("value %d", i)})
	}
	for i := range 6 {
		r.Signers = append(r.Signers, audit.Signer{
			Name: token("name %d", i), Role: token("role %d", i), Status: token("status %d", i),
			Details: []audit.Fact{{Label: token("detail label %d", i), Value: token("detail %d", i)}},
		})
	}
	for i := range 60 {
		r.Events = append(r.Events, audit.Event{What: token("what %d", i), Who: token("who %d", i), Details: []string{token("first %d", i), token("second %d", i)}})
	}
	r.Notes = []string{token("note %d", 1), token("note %d", 2)}
	pages, marks := layout(t, r, audit.Options{})
	if len(pages) < 3 {
		t.Fatalf("%d pages", len(pages))
	}
	page, top, before := 1, math.Inf(1), ""
	for _, w := range want {
		// The first mark with the token: the running title repeats it.
		i := slices.IndexFunc(marks, func(m stamp.Mark) bool { return m.Text != nil && strings.Contains(m.Text.Lines[0], w) })
		if i < 0 {
			t.Fatalf("no %s", w)
		}
		m := marks[i]
		if m.Page < page || m.Page == page && m.Rect[3] > top+1e-6 {
			t.Errorf("%s on page %d at %v comes before %s on page %d at %v", w, m.Page, m.Rect[3], before, page, top)
		}
		page, top, before = m.Page, m.Rect[3], w
	}
}

// TestPageLabel checks that the page label is set in full, and that the
// footer's text has what the widest one leaves, the same on every page.
func TestPageLabel(t *testing.T) {
	footer := strings.Repeat("footer ", 100)
	many := audit.Record{Title: "t", Notes: []string{"n" + strings.Repeat("\nn", 30000)}}
	for _, tt := range []struct {
		name string
		r    audit.Record
		page func(n, of int) string
	}{
		{"a thousand pages", many, nil},
		{"a long label", many, func(n, of int) string { return fmt.Sprintf("page number %d of %d", n, of) }},
		{"a short label", audit.Record{Title: "t"}, func(int, int) string { return "1" }},
		{"no label", audit.Record{Title: "t"}, func(int, int) string { return "" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := audit.Options{PageSize: [2]float64{300, 400}, Footer: footer, Labels: audit.Labels{Page: tt.page}}
			pages, marks := layout(t, tt.r, opts)
			label := tt.page
			if label == nil {
				label = func(n, of int) string { return fmt.Sprintf("Page %d of %d", n, of) }
				if len(pages) < 1000 {
					t.Fatalf("%d pages", len(pages))
				}
			}
			lines := texts(pages, marks)
			shortened := map[string]bool{}
			for i, page := range lines {
				if want := label(i+1, len(pages)); want != "" && !slices.Contains(page, want) {
					t.Fatalf("page %d has no %q: %q", i+1, want, page[len(page)-2:])
				}
				for _, l := range page {
					if strings.HasPrefix(l, "footer") {
						shortened[l] = true
					}
				}
			}
			if len(shortened) != 1 {
				t.Errorf("%d footers, want one the same on every page: %v", len(shortened), shortened)
			}
		})
	}
}

// TestHugeText lays out a million characters, in a time in proportion.
func TestHugeText(t *testing.T) {
	huge := strings.Repeat("abcd efgh ", 100_000)
	for name, tt := range map[string]struct {
		r    audit.Record
		opts audit.Options
	}{
		"footer": {audit.Record{Title: "t"}, audit.Options{Footer: huge}},
		"title":  {audit.Record{Title: huge}, audit.Options{}},
		"note":   {audit.Record{Notes: []string{huge}}, audit.Options{}},
	} {
		t.Run(name, func(t *testing.T) {
			from := time.Now()
			pages, marks, err := audit.Layout(tt.r, tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(from); took > 20*time.Second {
				t.Errorf("took %v", took)
			}
			checkLayout(t, pages, marks)
		})
	}
}

// headingsKept checks that under each heading there is text on its page.
func headingsKept(t *testing.T, marks []stamp.Mark) {
	t.Helper()
	for _, h := range marks {
		if h.Text == nil || h.Text.Size != 11 || h.Text.Color == (color.Gray{Y: 0x66}) {
			continue
		}
		if !slices.ContainsFunc(marks, func(m stamp.Mark) bool {
			// The footer's text ends below 70 points.
			return m.Page == h.Page && m.Text != nil && m.Rect[3] <= h.Rect[1]+1e-6 && m.Rect[1] > 60
		}) {
			t.Errorf("heading %q is alone at the foot of page %d", h.Text.Lines, h.Page)
		}
	}
}

// TestHeadingsBeforeLongBlocks checks that a heading is on the page where
// what follows it starts when that is longer than a page, and so divided.
func TestHeadingsBeforeLongBlocks(t *testing.T) {
	long := strings.Repeat("lorem ipsum ", 1200)
	for _, section := range []struct {
		heading string
		want    []string // the first text under the heading, each a line's start
		add     func(*audit.Record)
	}{
		{"Signers", []string{"Ada Lovelace"}, func(r *audit.Record) {
			r.Signers = []audit.Signer{{Name: "Ada Lovelace", Details: []audit.Fact{{Label: "Reason", Value: long}}}}
		}},
		{"Events", []string{"Time", "Opened"}, func(r *audit.Record) {
			r.Events = []audit.Event{{What: "Opened", Who: "Ada Lovelace", Details: []string{long}}}
		}},
		{"Notes", []string{"First"}, func(r *audit.Record) { r.Notes = []string{"First " + long} }},
	} {
		t.Run(section.heading, func(t *testing.T) {
			for facts := range 80 {
				r := audit.Record{Facts: slices.Repeat([]audit.Fact{{Label: "Fact", Value: "value"}}, facts)}
				section.add(&r)
				pages, marks := layout(t, r, audit.Options{})
				headingsKept(t, marks)
				for i, lines := range texts(pages, marks) {
					at := slices.Index(lines, section.heading)
					if at < 0 {
						continue
					}
					for _, want := range section.want {
						if !slices.ContainsFunc(lines[at+1:], func(l string) bool { return strings.HasPrefix(l, want) }) {
							t.Fatalf("with %d facts: %q is not under the heading on page %d", facts, want, i+1)
						}
					}
				}
			}
		})
	}
}

var eventName = regexp.MustCompile(`e[0-9]{4}`)

func TestPaging(t *testing.T) {
	for _, n := range []int{1, 40, 400} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			r := sample()
			r.Events = events(n)
			pages, marks := layout(t, r, goFonts(t))
			if n == 400 && len(pages) < 10 {
				t.Errorf("%d pages for %d events", len(pages), n)
			}
			headingsKept(t, marks)
			var found []string
			for i, lines := range texts(pages, marks) {
				if want := fmt.Sprintf("Page %d of %d", i+1, len(pages)); !slices.Contains(lines, want) {
					t.Errorf("page %d has no %q", i+1, want)
				}
				names := eventName.FindAllString(strings.Join(lines, "\n"), -1)
				found = append(found, names...)
				if header := slices.Contains(lines, "Time") && slices.Contains(lines, "Who"); header != (len(names) > 0) {
					t.Errorf("page %d: header row %v, %d events", i+1, header, len(names))
				}
				if i > 0 && lines[len(lines)-3] != r.Title {
					t.Errorf("page %d: no title above: %q", i+1, lines)
				}
			}
			if len(found) != n || !slices.IsSorted(found) {
				t.Errorf("%d events found, want %d in order", len(found), n)
			}
		})
	}
}

// TestPagingPositions moves every section over the foot of a page.
func TestPagingPositions(t *testing.T) {
	long := strings.Repeat("a reason that goes on for a while ", 8)
	for _, size := range [][2]float64{{}, {300, 400}} {
		for n := range 60 {
			r := audit.Record{Title: "t", Events: events(3), Notes: []string{"last note"}}
			for i := range n {
				r.Facts = append(r.Facts, audit.Fact{Label: "l", Value: fmt.Sprint(i)})
			}
			r.Signers = []audit.Signer{
				{Name: "one", Image: scrawl(0), Status: "s"},
				{Name: "two", Details: []audit.Fact{{Label: "why", Value: long}}},
				{Name: "three", Image: scrawl(1), Details: []audit.Fact{{Label: "why", Value: strings.Repeat(long, 1+n%9)}}},
			}
			pages, marks := layout(t, r, audit.Options{PageSize: size, Footer: long})
			headingsKept(t, marks)
			checkImages(t, pages, marks)
			if t.Failed() {
				t.Fatalf("with %d facts on %v", n, size)
			}
		}
	}
}

// checkImages checks that each signature lies in the fill of a card. The
// logo, which reaches the right margin, is none.
func checkImages(t *testing.T, pages [][2]float64, marks []stamp.Mark) {
	t.Helper()
	for _, img := range marks {
		if w := pages[img.Page-1][0]; img.Image == nil || img.Rect[2] == w-margin(w) {
			continue
		}
		if !slices.ContainsFunc(marks, func(m stamp.Mark) bool {
			return m.Page == img.Page && m.Fill == color.Color(color.Gray{Y: 0xf6}) && m.Rect[1] <= img.Rect[1]+1e-6 && m.Rect[3] >= img.Rect[3]-1e-6
		}) {
			t.Errorf("page %d of %d: a signature %v is not on its card", img.Page, len(pages), img.Rect)
		}
	}
}

func TestLongValues(t *testing.T) {
	var words []string
	for i := range 3000 {
		words = append(words, fmt.Sprintf("w%06d", i))
	}
	value := strings.Join(words, " ")[:20000]
	words = strings.Fields(value)
	word := strings.Repeat("q", 5000)
	places := map[string]func(string) audit.Record{
		"title":    func(s string) audit.Record { return audit.Record{Title: s} },
		"subtitle": func(s string) audit.Record { return audit.Record{Subtitle: s, Logo: logo()} },
		"fact":     func(s string) audit.Record { return audit.Record{Facts: []audit.Fact{{Label: "l", Value: s}}} },
		"label":    func(s string) audit.Record { return audit.Record{Facts: []audit.Fact{{Label: s, Value: "v"}}} },
		"name": func(s string) audit.Record {
			return audit.Record{Signers: []audit.Signer{{Name: s, Image: scrawl(0)}}}
		},
		"signer detail": func(s string) audit.Record {
			return audit.Record{Signers: []audit.Signer{{Name: "n", Image: scrawl(0), Details: []audit.Fact{{Label: "l", Value: s}}}}}
		},
		"event": func(s string) audit.Record { return audit.Record{Events: []audit.Event{{What: s}}} },
		"event detail": func(s string) audit.Record {
			return audit.Record{Events: []audit.Event{{What: "x", Details: []string{s}}}}
		},
		"note": func(s string) audit.Record { return audit.Record{Notes: []string{s}} },
	}
	for name, make := range places {
		for _, size := range [][2]float64{{}, {300, 400}} {
			t.Run(fmt.Sprint(name, size), func(t *testing.T) {
				pages, marks := layout(t, make(value), audit.Options{PageSize: size})
				if len(pages) < 2 {
					t.Errorf("%d page", len(pages))
				}
				headingsKept(t, marks)
				checkImages(t, pages, marks)
				seen := map[string]bool{}
				for _, w := range strings.Fields(all(texts(pages, marks))) {
					seen[w] = true
				}
				// A column too narrow for a word breaks it.
				joined := strings.Join(strings.Fields(all(texts(pages, marks))), "")
				missing := 0
				for _, w := range words {
					if !seen[w] && !strings.Contains(joined, w) {
						missing++
					}
				}
				if missing > 0 {
					t.Errorf("%d of %d words lost", missing, len(words))
				}

				pages, marks = layout(t, make(word), audit.Options{PageSize: size})
				n := 0
				for i, lines := range texts(pages, marks) {
					for _, l := range lines {
						// Not the title above a later page, which is cut short.
						if i > 0 && name == "title" && strings.HasSuffix(l, "…") {
							continue
						}
						n += strings.Count(l, "q")
					}
				}
				if n != len(word) {
					t.Errorf("%d of %d characters of a long word", n, len(word))
				}
			})
		}
	}
}

func TestOneLine(t *testing.T) {
	long := strings.Repeat("footer ", 100)
	for name, opts := range map[string]audit.Options{"Helvetica": {Footer: long}, "goregular": {Footer: long, Font: parse(t, goregular.TTF)}, "one word": {Footer: strings.Repeat("f", 5000)}} {
		t.Run(name, func(t *testing.T) {
			pages, marks := layout(t, audit.Record{Title: "t"}, opts)
			i := slices.IndexFunc(marks, func(m stamp.Mark) bool {
				return m.Text != nil && strings.HasPrefix(m.Text.Lines[0], "f")
			})
			if i < 0 || !strings.HasSuffix(marks[i].Text.Lines[0], "…") {
				t.Fatalf("footer not shortened: %q", texts(pages, marks))
			}
			if w := marks[i].Rect[2] - marks[i].Rect[0]; w > 0.7*(595.28-96)+4 {
				t.Errorf("footer %v wide", w)
			}
		})
	}
}

func TestUntrustedText(t *testing.T) {
	tests := []struct {
		name, in string
		want     []string
	}{
		{"line ends", "a\r\nb\nc\rd", []string{"a", "b", "c", "d"}},
		{"controls", "a\tb\x00c\x1bd\u0085e\vf", []string{"a b c d e f"}},
		{"separators", "a\u2028b\u2029c", []string{"a b c"}},
		{"not UTF-8", "a\xffb\xc3", []string{"a b"}},
		{"zero width", "pay\u200bpal\u200c\u200d\u2060\ufeff.com", []string{"paypal.com"}},
		{"bidi", "gpj\u202e.exe\u202a\u202b\u202c\u202d\u2066\u2067\u2068\u2069\u200e\u200f", []string{"gpj.exe"}},
		{"soft hyphen and letter mark", "pay\u00adpal\u061c.com", []string{"paypal.com"}},
		{"blank ends", "\n\n  a  \n\n  b\n \n", []string{"a", "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pages, marks := layout(t, audit.Record{Notes: []string{tt.in}}, audit.Options{})
			lines := texts(pages, marks)[0]
			i := slices.Index(lines, "Notes")
			if got := lines[i+1 : len(lines)-1]; !slices.Equal(got, tt.want) {
				t.Errorf("lines %q, want %q", got, tt.want)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	plain := parse(t, goregular.TTF)
	const arabic, cjk = "مرحبا", "中"
	signer := func(s audit.Signer) audit.Record {
		return audit.Record{Signers: []audit.Signer{{Name: "ok"}, s}}
	}
	many := events(14)
	many[13].Details = []string{"fine", arabic}
	tests := []struct {
		name   string
		r      audit.Record
		opts   audit.Options
		place  string
		script bool
	}{
		{"title", audit.Record{Title: arabic}, audit.Options{}, "title: ", false},
		{"subtitle", audit.Record{Subtitle: cjk}, audit.Options{}, "subtitle: ", false},
		{"fact label", audit.Record{Facts: []audit.Fact{{Label: cjk}}}, audit.Options{}, "fact 1, label: ", false},
		{"fact value", audit.Record{Facts: []audit.Fact{{}, {Value: arabic}}}, audit.Options{}, "fact 2, value: ", false},
		{"signer name", signer(audit.Signer{Name: arabic}), audit.Options{}, "signer 2, name: ", false},
		{"signer role", signer(audit.Signer{Role: cjk}), audit.Options{Font: plain}, "signer 2, role: ", false},
		{"signer contact", signer(audit.Signer{Contact: arabic}), audit.Options{}, "signer 2, contact: ", false},
		{"signer status", signer(audit.Signer{Status: cjk}), audit.Options{}, "signer 2, status: ", false},
		{"signer detail", signer(audit.Signer{Details: []audit.Fact{{Label: "a", Value: cjk}}}), audit.Options{}, "signer 2, detail 1, value: ", false},
		{"signer image", signer(audit.Signer{Image: image.NewGray(image.Rectangle{})}), audit.Options{}, "signer 2, image: ", false},
		{"outcome", signer(audit.Signer{Outcome: 3}), audit.Options{}, "signer 2: outcome", false},
		{"logo", audit.Record{Logo: image.NewGray(image.Rectangle{})}, audit.Options{}, "logo: ", false},
		{"event what", audit.Record{Events: []audit.Event{{What: cjk}}}, audit.Options{}, "event 1, what: ", false},
		{"event who", audit.Record{Events: []audit.Event{{Who: arabic}}}, audit.Options{}, "event 1, who: ", false},
		{"event details", audit.Record{Events: many}, audit.Options{}, "event 14, details: ", false},
		{"event time", audit.Record{Events: []audit.Event{{Time: start}}}, audit.Options{TimeFormat: cjk}, "event 1, time: ", false},
		{"note", audit.Record{Notes: []string{"a", cjk}}, audit.Options{}, "note 2: ", false},
		{"footer", audit.Record{Title: "t"}, audit.Options{Footer: strings.Repeat("long ", 200) + cjk}, "footer: ", false},
		{"label", audit.Record{Notes: []string{"a"}}, audit.Options{Labels: audit.Labels{Notes: arabic}}, "label Notes: ", false},
		{"page label", audit.Record{Title: "t"}, audit.Options{Labels: audit.Labels{Page: func(int, int) string { return cjk }}}, "page label: ", false},
		{"format character in the title", audit.Record{Title: "a\u2061b"}, audit.Options{}, "title: text holds the format character U+2061", false},
		{"format character alone", audit.Record{Title: "\u180e"}, audit.Options{}, "title: text holds the format character U+180E", false},
		{"tag character", signer(audit.Signer{Name: "a\U000e0041"}), audit.Options{Font: plain}, "signer 2, name: text holds the format character U+E0041", false},
		{"Arabic number sign", signer(audit.Signer{Contact: "\u0600"}), audit.Options{}, "signer 2, contact: text holds the format character U+0600", false},
		{"format character in a detail", audit.Record{Events: []audit.Event{{Details: []string{"a\ufff9"}}}}, audit.Options{}, "event 1, details: text holds the format character U+FFF9", false},
		{"format character in the footer", audit.Record{Title: "t"}, audit.Options{Footer: "\u206a"}, "footer: text holds the format character U+206A", false},
		{"format character in the page label", audit.Record{Title: "t"}, audit.Options{Labels: audit.Labels{Page: func(int, int) string { return "\u2062" }}}, "page label: text holds the format character U+2062", false},
		{"page label too wide", audit.Record{Title: "t"}, audit.Options{Labels: audit.Labels{Page: func(int, int) string { return strings.Repeat("W", 40) }}}, "page label: ", false},
		{"image too flat", signer(audit.Signer{Image: image.NewGray(image.Rect(0, 0, 1000, 2))}), audit.Options{}, "signer 2, image: too narrow or too flat to be seen", false},
		{"image too narrow", signer(audit.Signer{Image: image.NewGray(image.Rect(0, 0, 2, 1000))}), audit.Options{}, "signer 2, image: too narrow or too flat to be seen", false},
		{"logo too flat", audit.Record{Logo: image.NewGray(image.Rect(0, 0, 1000, 2))}, audit.Options{}, "logo: too narrow or too flat to be seen", false},
		{"logo too narrow", audit.Record{Logo: image.NewGray(image.Rect(0, 0, 2, 1000))}, audit.Options{}, "logo: too narrow or too flat to be seen", false},
		{"image a nil pointer", signer(audit.Signer{Image: (*image.NRGBA)(nil)}), audit.Options{}, "signer 2, image: no image", false},
		{"logo a nil pointer", audit.Record{Logo: (*image.Gray)(nil)}, audit.Options{}, "logo: no image", false},
		{"page too narrow", audit.Record{Title: "t"}, audit.Options{PageSize: [2]float64{299, 800}}, "page size", false},
		{"page too low", audit.Record{Title: "t"}, audit.Options{PageSize: [2]float64{600, 399}}, "page size", false},
		{"page too large", audit.Record{Title: "t"}, audit.Options{PageSize: [2]float64{600, 14401}}, "page size", false},
		{"a script the font cannot set", audit.Record{Title: "नमस्ते"}, audit.Options{Font: parse(t, testfonts.Unshapable())}, "title: ", true},
		{"page not a size", audit.Record{Title: "t"}, audit.Options{PageSize: [2]float64{math.NaN(), 800}}, "page size", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := audit.Layout(tt.r, tt.opts)
			if err == nil || !strings.HasPrefix(err.Error(), tt.place) {
				t.Fatalf("error %v, want one that starts %q", err, tt.place)
			}
			if errors.Is(err, stamp.ErrScript) != tt.script {
				t.Errorf("error %v, ErrScript wanted: %v", err, tt.script)
			}
			if _, err := audit.Create(tt.r, tt.opts); err == nil {
				t.Error("Create: no error")
			}
		})
	}
}

// pagesOf returns the pages of a file.
func pagesOf(t *testing.T, b []byte) []inspect.Page {
	t.Helper()
	d, err := inspect.Read(bytes.NewReader(b), int64(len(b)), inspect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return d.Pages
}

// passes signs a file, augments it to B-LTA and checks that it validates.
func passes(t *testing.T, p *pdftest.PKI, b []byte) []byte {
	t.Helper()
	signed := signtest.Sign(t, p, b, true, 0)
	out, _, err := ltv.Augment(context.Background(), signed, ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LTA, TSAURL: p.TSA2URL,
	})
	if err != nil {
		t.Fatalf("augment: %v", err)
	}
	r, err := verify.Verify(bytes.NewReader(out), int64(len(out)), verify.Options{Roots: p.RootPool, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	stamps := 0
	for _, s := range r.Signatures {
		if !s.DocTimestamp {
			continue
		}
		stamps++
		var labels []string
		for _, f := range audit.Evidence(s) {
			labels = append(labels, f.Label)
		}
		if want := []string{"Timestamp authority", "Issuer", "Serial number", "Time", "Validation"}; !slices.Equal(labels, want) {
			t.Errorf("evidence of a document timestamp: %q", labels)
		}
	}
	if stamps == 0 {
		t.Error("no document timestamp")
	}
	for _, s := range r.Signatures {
		if s.Signer != nil && s.Signer.Equal(p.Leaf) {
			if s.Indication != verify.TotalPassed || s.Level != verify.BLTA {
				t.Errorf("%s/%s %s %v", s.Indication, s.SubIndication, s.Level, s.Problems)
			}
			facts := audit.Evidence(s)
			if len(facts) != 6 || facts[5] != (audit.Fact{Label: "Validation", Value: "TOTAL-PASSED"}) {
				t.Errorf("evidence %q", facts)
			}
			return out
		}
	}
	t.Fatal("signature not found")
	return nil
}

func TestAppend(t *testing.T) {
	turned := pdftest.Build("1.7", "", "<</Type /Catalog /Pages 2 0 R>>",
		"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /Rotate 90 /MediaBox [0 0 400 600] /CropBox [10 10 390 590]>>",
		"<</Type /Page /Parent 2 0 R>>", "<</Type /Page /Parent 2 0 R /UserUnit 2>>")
	inputs := map[string][]byte{
		"stream": pdftest.Read(t, "testfile17.pdf"), "table": pdftest.Read(t, "testfile20.pdf"),
		"turned": turned, "hybrid": pdftest.BuildHybrid(),
	}
	p := pdftest.NewPKI(t)
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			before := pagesOf(t, in)
			pages, _ := layout(t, sample(), goFonts(t))
			out, err := audit.Append(in, sample(), goFonts(t))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(out, in) {
				t.Fatal("earlier bytes rewritten")
			}
			keep(t, "append-"+name, out)
			after := pagesOf(t, out)
			if len(after) != len(before)+len(pages) || !slices.Equal(after[:len(before)], before) {
				t.Fatalf("pages %v after %v, want %d more", after, before, len(pages))
			}
			for _, a := range after[len(before):] {
				if a.Rotate != 0 || math.Abs(a.Width-595.28) > 0.01 || math.Abs(a.Height-841.89) > 0.01 {
					t.Errorf("added page %+v", a)
				}
			}
			// The document's pages are not drawn on.
			r, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
			if err != nil {
				t.Fatal(err)
			}
			old, _, err := xref.Open(bytes.NewReader(in), int64(len(in)))
			if err != nil {
				t.Fatal(err)
			}
			for n := 1; n <= len(before); n++ {
				if got, want := r.Page(n).V.String(), old.Page(n).V.String(); got != want {
					t.Errorf("page %d changed from %s to %s", n, want, got)
				}
			}
			signed := passes(t, p, out)
			if _, err := audit.Append(signed, sample(), goFonts(t)); !errors.Is(err, stamp.ErrSigned) {
				t.Errorf("appending to a signed file: %v, want ErrSigned", err)
			}
		})
	}
	t.Run("a count that lies", func(t *testing.T) {
		const page = "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]>>"
		const inner = "<</Type /Page /Parent 3 0 R /MediaBox [0 0 200 200]>>"
		for name, objs := range map[string][]string{
			"root, too few":  {"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 1>>", page, page},
			"root, too many": {"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 3>>", page, page},
			// The root is right; a node under it is not.
			"inner node": {"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 3>>", "<</Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R] /Count 1>>", page, inner, inner},
		} {
			in := pdftest.Build("1.7", "", append([]string{"<</Type /Catalog /Pages 2 0 R>>"}, objs...)...)
			if _, err := audit.Append(in, sample(), audit.Options{}); !errors.Is(err, stamp.ErrPageCount) {
				t.Errorf("%s: %v, want ErrPageCount", name, err)
			}
		}
	})
	t.Run("too many pages", func(t *testing.T) {
		const n = 10001
		kids := make([]string, n)
		objs := []string{"<</Type /Catalog /Pages 2 0 R>>", ""}
		for i := range kids {
			kids[i] = fmt.Sprintf("%d 0 R", i+3)
			objs = append(objs, "<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]>>")
		}
		objs[1] = fmt.Sprintf("<</Type /Pages /Kids [%s] /Count %d>>", strings.Join(kids, " "), n)
		if _, err := audit.Append(pdftest.Build("1.7", "", objs...), sample(), audit.Options{}); !errors.Is(err, inspect.ErrTooManyPages) {
			t.Errorf("%v, want ErrTooManyPages", err)
		}
	})
	t.Run("not a PDF file", func(t *testing.T) {
		if _, err := audit.Append([]byte("hello, world"), sample(), audit.Options{}); err == nil {
			t.Error("no error")
		}
	})
}

func TestCreate(t *testing.T) {
	p := pdftest.NewPKI(t)
	for name, opts := range map[string]audit.Options{
		"sealed":   goFonts(t),
		"defaults": {Created: start, Language: "en", Footer: "Envelope 7f3c1a9e"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := audit.Create(sample(), opts)
			if err != nil {
				t.Fatal(err)
			}
			keep(t, "sample-"+name, out)
			again, err := audit.Create(sample(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, again) {
				t.Error("the same record gives different bytes")
			}
			pages, _ := layout(t, sample(), opts)
			if got := pagesOf(t, out); len(got) != len(pages) {
				t.Errorf("%d pages, want %d", len(got), len(pages))
			}

			r, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
			if err != nil {
				t.Fatal(err)
			}
			root, info := r.Trailer().Key("Root"), r.Trailer().Key("Info")
			if got, want := info.Key("Title").Text(), "Certificate of completion — "+sample().Subtitle; got != want {
				t.Errorf("/Title %q, want %q", got, want)
			}
			if got := info.Key("CreationDate").RawString(); got != "D:20261224090000Z" {
				t.Errorf("/CreationDate %q", got)
			}
			if got := root.Key("Lang").Text(); got != "en" {
				t.Errorf("/Lang %q", got)
			}
			if root.Key("ViewerPreferences").Key("DisplayDocTitle").Kind() != pdf.Bool || !root.Key("ViewerPreferences").Key("DisplayDocTitle").Bool() {
				t.Error("/DisplayDocTitle not set")
			}
			// Both trailers hold the same /ID, a digest.
			ids := regexp.MustCompile(`/ID\s*\[<([0-9a-f]+)><([0-9a-f]+)>\]`).FindAllSubmatch(out, -1)
			if len(ids) != 2 || !bytes.Equal(ids[0][0][4:], ids[1][0][4:]) || len(ids[0][1]) != 32 || string(ids[0][1]) == strings.Repeat("0", 32) {
				t.Errorf("/ID %q", ids)
			}

			other := sample()
			other.Events[0].Who = "Someone else"
			changed, err := audit.Create(other, opts)
			if err != nil {
				t.Fatal(err)
			}
			r2, _, err := xref.Open(bytes.NewReader(changed), int64(len(changed)))
			if err != nil {
				t.Fatal(err)
			}
			if r2.Trailer().Key("ID").String() == r.Trailer().Key("ID").String() {
				t.Error("another record has the same /ID")
			}

			signed := passes(t, p, out)
			if !bytes.HasPrefix(signed, out) {
				t.Error("signing rewrote the file")
			}
			keep(t, "signed-"+name, signed)
		})
	}
	t.Run("plain", func(t *testing.T) {
		out, err := audit.Create(audit.Record{Title: "a\nb"}, audit.Options{})
		if err != nil {
			t.Fatal(err)
		}
		r, _, err := xref.Open(bytes.NewReader(out), int64(len(out)))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Trailer().Key("Info").Key("Title").Text(); got != "a b" {
			t.Errorf("/Title %q", got)
		}
		if !r.Trailer().Key("Info").Key("CreationDate").IsNull() || !r.Trailer().Key("Root").Key("Lang").IsNull() {
			t.Error("/CreationDate or /Lang without one given")
		}
		keep(t, "plain", out)
	})
}

func TestEvidence(t *testing.T) {
	cert := &x509.Certificate{
		Subject: pkix.Name{CommonName: "Ada Lovelace"}, Issuer: pkix.Name{Organization: []string{"Example"}},
		SerialNumber: big.NewInt(0xbeef01),
	}
	at := time.Date(2026, 12, 24, 11, 12, 13, 500, time.FixedZone("CET", 3600))
	tests := []struct {
		name string
		in   verify.Signature
		want []audit.Fact
	}{
		{"all", verify.Signature{Signer: cert, Time: at, Level: verify.BLTA, Indication: verify.TotalPassed}, []audit.Fact{
			{Label: "Certificate", Value: "Ada Lovelace"}, {Label: "Issuer", Value: "O=Example"}, {Label: "Serial number", Value: "BEEF01"},
			{Label: "Signature time", Value: "2026-12-24T10:12:13Z"}, {Label: "Level", Value: "PAdES B-LTA"}, {Label: "Validation", Value: "TOTAL-PASSED"}}},
		{"no common name", verify.Signature{Signer: &x509.Certificate{Subject: pkix.Name{Organization: []string{"Org"}}}, Indication: verify.Indeterminate, SubIndication: verify.RevokedNoPOE},
			[]audit.Fact{{Label: "Certificate", Value: "O=Org"}, {Label: "Validation", Value: "INDETERMINATE/REVOKED_NO_POE"}}},
		{"document timestamp", verify.Signature{DocTimestamp: true, Signer: cert, Time: at, Indication: verify.Passed}, []audit.Fact{
			{Label: "Timestamp authority", Value: "Ada Lovelace"}, {Label: "Issuer", Value: "O=Example"}, {Label: "Serial number", Value: "BEEF01"},
			{Label: "Time", Value: "2026-12-24T10:12:13Z"}, {Label: "Validation", Value: "PASSED"}}},
		{"nothing", verify.Signature{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := audit.Evidence(tt.in); !slices.Equal(got, tt.want) {
				t.Errorf("evidence %q, want %q", got, tt.want)
			}
		})
	}
}

// TestBrokenLinesKeepTheirDirection: the lines broken off a right-to-left
// paragraph are set right to left, though they may start with Latin letters.
func TestBrokenLinesKeepTheirDirection(t *testing.T) {
	note := "\u05e9\u05dc\u05d5\u05dd " + strings.Repeat("Ada ", 80)
	_, marks, err := audit.Layout(audit.Record{Notes: []string{note}}, audit.Options{Font: parse(t, goregular.TTF), Fallback: []*font.Font{parse(t, testfonts.Hebrew())}})
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, m := range marks {
		if m.Text != nil && strings.Contains(m.Text.Lines[0], "Ada") {
			lines++
			if m.Text.Direction != stamp.RightToLeft {
				t.Errorf("%q is set in direction %d", m.Text.Lines[0], m.Text.Direction)
			}
		}
	}
	if lines < 2 {
		t.Fatalf("the note is on %d lines, want it broken", lines)
	}
}

// TestPhotographs: a JPEG file is in the certificate as it is, once, in a place
// of the shape it has when upright.
func TestPhotographs(t *testing.T) {
	b, err := os.ReadFile("../jpg/testdata/video-001.q50.420.jpeg")
	if err != nil {
		t.Fatal(err)
	}
	onItsSide := "\xFF\xE1\x00\x22Exif\x00\x00II*\x00\x08\x00\x00\x00\x01\x00\x12\x01\x03\x00\x01\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00"
	photo, err := jpg.Parse(slices.Concat(b[:2], []byte(onItsSide), b[2:]))
	if err != nil {
		t.Fatal(err)
	}
	r := audit.Record{Logo: photo, Signers: []audit.Signer{{Name: "Ada", Image: photo}}}
	_, marks := layout(t, r, audit.Options{})
	images := 0
	for _, m := range marks {
		if m.Image == nil {
			continue
		}
		images++
		if w, h := m.Rect[2]-m.Rect[0], m.Rect[3]-m.Rect[1]; math.Abs(w/h-103.0/150) > 1e-9 {
			t.Errorf("a place of %v by %v", w, h)
		}
	}
	out, err := audit.Create(r, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(out, photo.Data()); images != 2 || n != 1 {
		t.Errorf("%d images, the file's data %d times", images, n)
	}
}
