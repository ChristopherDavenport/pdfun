package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/draw"
)

// TestJoinerAfterVirama: a joiner after a virama stays, whatever follows: the
// old spelling of the Malayalam chillu letters ends words with one, as a
// Devanagari half form does.
func TestJoinerAfterVirama(t *testing.T) {
	const zwnj, zwj = "\u200c", "\u200d"
	// Anil, its last letter a chillu written as LA, virama and joiner.
	const anil = "\u0d05\u0d28\u0d3f\u0d32\u0d4d" + zwj
	for _, tt := range []struct{ name, in, want string }{
		{"Malayalam chillu", anil, anil},
		{"before a space", anil + " x", anil + " x"},
		{"before punctuation and a digit", anil + ", " + anil + "1", anil + ", " + anil + "1"},
		{"before Latin", "\u0915\u094d" + zwj + "a", "\u0915\u094d" + zwj + "a"},
		{"a non-joiner", "\u0915\u094d" + zwnj, "\u0915\u094d" + zwnj},
		{"the first of a run", "\u0915\u094d" + zwnj + zwj, "\u0915\u094d" + zwnj},
		{"over what is dropped", "\u0915\u094d\u200b\u202c" + zwj, "\u0915\u094d" + zwj},
		{"Sinhala", "\u0d9a\u0dca" + zwj, "\u0d9a\u0dca" + zwj},
		{"Khmer coeng", "\u1780\u17d2" + zwj, "\u1780\u17d2" + zwj},
		{"no virama: a nukta", "\u0915\u093c" + zwj, "\u0915\u093c"},
		{"no virama: a vowel sign", "\u0915\u093f" + zwj, "\u0915\u093f"},
		{"a space between", "\u0915\u094d " + zwj, "\u0915\u094d"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := clean(tt.in)
			if err != nil || !slices.Equal(got, []string{tt.want}) {
				t.Errorf("clean(%+q) = %+q, %v; want %+q", tt.in, got, err, tt.want)
			}
		})
	}
}

// marked puts the marks of isolates for the brackets that stand for them:
// {left to right} and <right to left>.
var marked = strings.NewReplacer("{", string(lri), "}", string(pdi), "<", string(rli), ">", string(pdi))

func TestOrdered(t *testing.T) {
	for _, tt := range []struct{ name, in, want string }{
		{"no right-to-left text", "Ada 2026-12-24", "Ada 2026-12-24"},
		{"a name", "Signed by אב 3 times", "Signed by <אב> 3 times"},
		{"names and dates", "x אב 2026-12-24, גד 2026-12-25", "x <אב> 2026-12-24, <גד> 2026-12-25"},
		{"names and numbers", "paid אב 100 גד 200", "paid <אב> 100 <גד> 200"},
		{"names and Arabic-Indic numbers", "paid אב ٣ ٤ גד", "paid <אב> <٣> <٤> <גד>"},
		{"a list of names", "by אב גד, הו; זח، טי.", "by <אב גד>, <הו>; <זח>، <טי>."},
		{"a title", "by ד. אב", "by <ד. אב>"},
		{"a file name that starts with a name", "x אב-r-2026.pdf y", "x <אב>-r-2026.pdf y"},
		{"a number stuck to a name", "x אב-5 y", "x <אב>-5 y"},
		{"an arrow", "x אב → גד", "x <אב> → <גד>"},
		{"brackets of the name", "x (אב גד), y", "x <(אב גד)>, y"},
		{"brackets of the line", "x (אב y)", "x (<אב> y)"},
		{"a file name", "x-אב-3.pdf", "x-<אב>-3.pdf"},
		{"Arabic-Indic digits", "x ٢٠٢٦/١٢ y", "x <٢٠٢٦/١٢> y"},
		{"a mark at the end", "x אבּ y", "x <אבּ> y"},

		{"date and time", "אב 2026-12-24 10:12 UTC", "אב {2026-12-24 10:12 UTC}"},
		{"sentence", "אב Windows 11. גד", "אב {Windows 11}. גד"},
		{"a range", "אב 10:12 AM - 11:30 AM", "אב {10:12 AM} - {11:30 AM}"},
		{"a list of dates", "אב 2026-05-04، 2026-05-06, 7; 8", "אב {2026-05-04}، {2026-05-06}, {7}; {8}"},
		{"a comma of words", "אב Acme, Inc. גד", "אב {Acme, Inc}. גד"},
		{"signs apart", "אב 100 $ גד € 5 הו 5 % וז $", "אב {100 $} גד {€ 5} הו {5 %} וז {$}"},
		{"a dash of words", "אב Boeing 747 - 800", "אב {Boeing 747 - 800}"},
		{"bracketed", "אב (555) 123-4567 (גד)", "אב {(555) 123-4567} (גד)"},
		{"bracket of the line", "אב (גד 12)", "אב (גד {12})"},
		{"quoted", "אב \"Acme 5\", \"גד 7\"", "אב {\"Acme 5\"}, \"גד {7}\""},
		{"addresses", "אב 2001:db8:: גד ::1", "אב {2001:db8::} גד {::1}"},
		{"stuck to a letter", "ב2026-12-24, ב$5 ב-5%", "ב{2026-12-24}, ב{$5} ב-{5%}"},
		{"a file name in it", "אב 2026-05-גד.pdf", "אב {2026-05}-גד.pdf"},
		{"a left-to-right file name in it", "אב x-גד-3.pdf", "אב {x-<גד>-3.pdf}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := ordered(tt.in, direction(tt.in)), marked.Replace(tt.want); got != want {
				t.Errorf("ordered(%+q) = %+q, want %+q", tt.in, got, want)
			}
		})
	}
}

func TestSettle(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []string // the pieces of one paragraph
		want []string
	}{
		{"nothing to do", []string{"א"}, []string{"א"}},
		{"a broken isolate", []string{"א {+971 50", "123", "45} ב"}, []string{"א {+971 50}", "{123}", "{45} ב"}},
		{"nested", []string{"א {x-<ב", "ג>-3} ד"}, []string{"א {x-<ב>}", "{<ג>-3} ד"}},
		{"empty at the ends", []string{"א {", "12", "} ב"}, []string{"א ", "{12}", " ב"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var open []rune
			for i, piece := range tt.in {
				var got string
				got, open = settle(marked.Replace(piece), draw.RightToLeft, open)
				if want := marked.Replace(tt.want[i]); got != want {
					t.Errorf("piece %d: %+q, want %+q", i, got, want)
				}
			}
			if len(open) != 0 {
				t.Errorf("left open: %+q", open)
			}
		})
	}
	if got, _ := settle(marked.Replace("a {b} c"), draw.LeftToRight, nil); got != "a b c" {
		t.Errorf("a line without right-to-left characters: %+q", got)
	}
}
