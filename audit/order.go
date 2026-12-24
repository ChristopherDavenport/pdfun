package audit

import (
	"slices"
	"strings"
	"unicode"

	"github.com/christopherdavenport/pdfun/internal/draw"
)

// This file keeps what a line says in the order it is read. Left to itself,
// the bidirectional algorithm (UAX #9) takes the digits after a right-to-left
// name along to the name's other side, and shows the parts of a date after
// Arabic letters from the right, as another date. So in a line that runs one
// way, the words that run the other way are isolated: each run of them is
// ordered within itself, and lies in the line where it is written. The marks
// of the isolates have no glyph, and are not part of what is copied from the
// file.

// The marks that begin an isolate, running left to right, right to left and as
// its first strong character does, and the one that ends it.
const (
	lri = '\u2066'
	rli = '\u2067'
	fsi = '\u2068'
	pdi = '\u2069'
)

func opens(r rune) bool { return r == lri || r == rli || r == fsi }

func digit(r rune) bool { return r >= '0' && r <= '9' }

// side returns the direction a word runs in: that of its first strong
// character; without one, right to left for Arabic-Indic digits, left to right
// for European ones, and Auto for a word that is neither, such as a dash.
func side(word []rune) draw.Direction {
	s := string(word)
	if d := draw.FirstStrong(s, draw.Auto); d != draw.Auto {
		return d
	}
	switch {
	case draw.HasRightToLeft(s):
		return draw.RightToLeft
	case slices.ContainsFunc(word, digit):
		return draw.LeftToRight
	}
	return draw.Auto
}

// mark is a mark to be put before the character at an index.
type mark struct {
	at int
	r  rune
}

// span is a part of a text: the characters from start to before end.
type span struct{ start, end int }

// words returns where the words of rs are, which white space divides.
func words(rs []rune) []span {
	var out []span
	for i := 0; i < len(rs); i++ {
		if unicode.IsSpace(rs[i]) {
			continue
		}
		start := i
		for i < len(rs) && !unicode.IsSpace(rs[i]) {
			i++
		}
		out = append(out, span{start, i})
	}
	return out
}

// ordered returns the paragraph p, which runs in direction dir, with what
// runs the other way isolated.
//
// In a right-to-left paragraph that is every run of left-to-right words and
// European numbers, with dashes and the like between them: "2026-05-04 10:12
// UTC", "Windows 11", a telephone number. The two ends of a range with a dash
// standing between them are two runs, which follow each other as the line is
// read.
//
// In a left-to-right one it is every run of right-to-left words, with a number
// of up to three digits between two of them, as that of a clause is. What
// stands between them otherwise is the line's own: of two names with a date
// after each, each date stays after its name.
//
// Within a word that holds both, such as a file name, the characters that run
// against the word are isolated in the same way.
func ordered(p string, dir draw.Direction) string {
	if dir != draw.RightToLeft && !draw.HasRightToLeft(p) {
		return p
	}
	other, open := draw.RightToLeft, rli
	if dir == draw.RightToLeft {
		other, open = draw.LeftToRight, lri
	}
	rs := []rune(p)
	ws := words(rs)
	sides := make([]draw.Direction, len(ws))
	for i, w := range ws {
		sides[i] = side(rs[w.start:w.end])
	}
	var marks []mark
	for i := 0; i < len(ws); i++ {
		if sides[i] != other {
			marks = append(marks, within(rs, ws[i], dir)...)
			continue
		}
		last := i
	run:
		for k := i + 1; k < len(ws); k++ {
			word := rs[ws[k].start:ws[k].end]
			switch {
			case sides[k] == other:
				if other == draw.LeftToRight && dash(rs[ws[k-1].start:ws[k-1].end]) && numeral(rs[ws[i].start:ws[i].end]) && numeral(word) {
					break run
				}
				last = k
			case other == draw.LeftToRight && sides[k] == draw.Auto:
			case other == draw.RightToLeft && len(word) <= 3 && !slices.ContainsFunc(word, func(r rune) bool { return !digit(r) }):
			default:
				break run
			}
		}
		whole := trim(rs, span{ws[i].start, ws[last].end})
		marks = append(marks, mark{whole.start, open})
		for _, w := range ws[i : last+1] {
			marks = append(marks, within(rs, span{max(w.start, whole.start), min(w.end, whole.end)}, other)...)
		}
		marks = append(marks, mark{whole.end, pdi})
		i = last
	}
	var b strings.Builder
	done := 0
	for _, m := range marks {
		b.WriteString(string(rs[done:m.at]))
		b.WriteRune(m.r)
		done = m.at
	}
	b.WriteString(string(rs[done:]))
	return b.String()
}

func dash(word []rune) bool {
	return len(word) == 1 && strings.ContainsRune("-‐–—", word[0])
}

// numeral reports whether a word starts with a number, signs aside.
func numeral(word []rune) bool {
	i := slices.IndexFunc(word, func(r rune) bool { return digit(r) || unicode.IsLetter(r) })
	return i >= 0 && digit(word[i])
}

// brackets are those that pair, and the quotation marks that do.
var brackets = map[rune]rune{')': '(', ']': '[', '}': '{', '>': '<', '»': '«', '”': '“', '"': '"'}

// trim takes from the ends of a run what belongs to the line around it: the
// punctuation of its sentence, and a bracket whose partner is not in the run.
func trim(rs []rune, s span) span {
	paired := map[int]bool{}
	var open []int
	for i := s.start; i < s.end; i++ {
		if from, closes := brackets[rs[i]]; closes && len(open) > 0 && rs[open[len(open)-1]] == from {
			paired[i], paired[open[len(open)-1]] = true, true
			open = open[:len(open)-1]
		} else if strings.ContainsRune("([{<«“\"", rs[i]) {
			open = append(open, i)
		}
	}
	for ; s.end > s.start+1; s.end-- {
		r := rs[s.end-1]
		if _, closes := brackets[r]; closes && !paired[s.end-1] {
			continue
		}
		// Two colons are the end of a network address.
		if !strings.ContainsRune(".,;:!?…", r) || r == ':' && rs[s.end-2] == ':' {
			break
		}
	}
	for ; s.start < s.end-1 && !unicode.IsMark(rs[s.start+1]); s.start++ {
		if r := rs[s.start]; !strings.ContainsRune("([{<«“\"", r) || paired[s.start] {
			break
		}
	}
	return s
}

// within returns the marks that isolate, in a word in a text that runs in
// direction dir, the characters that run the other way: right-to-left ones, or
// left-to-right ones with a digit among them.
func within(rs []rune, w span, dir draw.Direction) []mark {
	if w.start >= w.end || !draw.HasRightToLeft(string(rs[w.start:w.end])) {
		return nil
	}
	var marks []mark
	first, last, number := -1, 0, false // of the part that runs the other way
	end := func() {
		if first >= 0 && (dir == draw.LeftToRight || number) {
			open := rli
			if dir == draw.RightToLeft {
				open = lri
			}
			marks = append(marks, mark{first, open}, mark{last, pdi})
		}
		first, number = -1, false
	}
	for i := w.start; i < w.end; i++ {
		r := rs[i]
		switch d := side(rs[i : i+1]); {
		case d != draw.Auto && d != dir:
			if first < 0 {
				first = i
				// A sign belongs to its number.
				if i > w.start && digit(r) && (unicode.Is(unicode.Sc, rs[i-1]) || rs[i-1] == '+' || rs[i-1] == '#') {
					first--
				}
			}
			last, number = i+1, number || digit(r)
		case d == dir:
			end()
		case first >= 0 && last == i && (unicode.IsMark(r) || joiner(r) || number && (r == '%' || unicode.Is(unicode.Sc, r))):
			last = i + 1
		}
	}
	end()
	return marks
}

// unisolate returns a line without the marks of isolates.
func unisolate(s string) string {
	return strings.Map(func(r rune) rune {
		if opens(r) || r == pdi {
			return -1
		}
		return r
	}, s)
}

// settle returns a piece of an ordered paragraph with its isolates in pairs:
// those of open, which the pieces before it left open, begin anew, and those it
// leaves open, which it returns, end. An isolate of nothing is dropped, and so
// are all the marks of a piece that runs left to right and holds nothing that
// does not.
func settle(s string, dir draw.Direction, open []rune) (string, []rune) {
	out := slices.Clone(open)
	stack := slices.Clone(open)
	end := func() {
		if n := len(out); n > 0 && opens(out[n-1]) {
			out = out[:n-1]
			return
		}
		out = append(out, pdi)
	}
	for _, r := range s {
		switch {
		case r == pdi && len(stack) > 0:
			stack = stack[:len(stack)-1]
			end()
		case r == pdi:
		case opens(r):
			stack = append(stack, r)
			out = append(out, r)
		default:
			out = append(out, r)
		}
	}
	for range stack {
		end()
	}
	line := string(out)
	if dir != draw.RightToLeft && !draw.HasRightToLeft(s) {
		line = unisolate(line)
	}
	return line, stack
}
