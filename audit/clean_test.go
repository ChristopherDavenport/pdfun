package audit

import (
	"slices"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/draw"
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

func TestIsolateNumbers(t *testing.T) {
	// {} stands for an isolate's marks around a number.
	const name = "محمد "
	for _, tt := range []struct{ in, want string }{
		{"2026-12-24", "{2026-12-24}"},
		{"2026‐05‐04 2026–05", "{2026‐05‐04} {2026–05}"},
		{"24/12/2026.", "{24/12/2026}."},
		{"10:12, 10:12:30 10:12Z", "{10:12}, {10:12:30} {10:12Z}"},
		{"2026-12-24 10:12", "{2026-12-24} {10:12}"},
		{"192.0.2.17 v1.2.3", "{192.0.2.17} {v1.2.3}"},
		{"1,234.56 -1,5 −2.5 +3.5", "{1,234.56} {-1,5} {−2.5} {+3.5}"},
		{"(2026-A-17) INV-2026-001", "({2026-A-17}) {INV-2026-001}"},
		{"+971 50 123 4567", "{+971 50 123 4567}"},
		{"00971 50 123 4567", "{00971 50 123 4567}"},
		{"+44 (0)20 7946-0000 x", "{+44 (0)20 7946-0000} x"},
		{"(+1 555 123) +97150123456", "({+1 555 123}) {+97150123456}"},
		{"+971.50.123", "{+971.50.123}"},
		// A telephone number ends before another number, and at the digits
		// one can have.
		{"+971 50 123 4567 10:12", "{+971 50 123 4567} {10:12}"},
		{"+971 50 123 4567 2026-12-24", "{+971 50 123 4567} {2026-12-24}"},
		{"+971 50  123 456", "{+971 50}  123 456"},
		// The letters of the line are no part of a number.
		{"و2026-12-24", "و{2026-12-24}"},
		// Single numbers, words and Arabic-Indic digits are left alone.
		{"2026 12 A-17 e.g. 5. +5 -5 007 1 000", "2026 12 A-17 e.g. 5. +5 -5 007 1 000"},
		{"٢٠٢٦-١٢-٢٤ ۱۴۰۳/۰۵", "٢٠٢٦-١٢-٢٤ ۱۴۰۳/۰۵"},
		{"1- 2 3 -4 5--6", "1- 2 3 -4 5--6"},
		{"+5 -5 +1 - 555 1234", "+5 -5 +1 - 555 1234"},
	} {
		want := ""
		for _, r := range name + tt.want {
			switch r {
			case '{':
				want += string(lri)
			case '}':
				want += string(pdi)
			default:
				want += string(r)
			}
		}
		if got := isolateNumbers(name + tt.in); got != want {
			t.Errorf("isolateNumbers(%+q) = %+q, want %+q", name+tt.in, got, want)
		}
		if got := isolateNumbers("Ada " + tt.in); !draw.HasRightToLeft(tt.in) && got != "Ada "+tt.in {
			t.Errorf("a line without right-to-left characters: %+q", got)
		}
	}
}

func TestPaired(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"a", "a"},
		{"\u2066+971 50", "\u2066+971 50\u2069"},
		{"123 4567\u2069 b", "\u2066123 4567\u2069 b"},
		{"\u2069 a \u2066", " a "},
		{"1\u2069 \u20662", "\u20661\u2069 \u20662\u2069"},
		{"\u2066", ""},
	} {
		if got := paired(tt.in); got != tt.want {
			t.Errorf("paired(%+q) = %+q, want %+q", tt.in, got, tt.want)
		}
	}
}
