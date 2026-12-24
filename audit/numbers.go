package audit

import (
	"slices"
	"strings"
	"unicode"

	"github.com/christopherdavenport/pdfun/internal/draw"
)

// This file keeps the parts of numbers in their order. After right-to-left
// letters, the bidirectional algorithm takes the digits of a date such as
// 2026-05-04 for separate Arabic numbers and shows them from the right, as
// another date. In a line that holds right-to-left characters each number
// written in parts is therefore isolated as left to right. The isolates have
// no glyph, and are not part of what is copied from the file.

// The marks of an isolate that runs left to right, and the one that ends an
// isolate (UAX #9).
const (
	lri = '\u2066'
	pdi = '\u2069'
)

// isolateNumbers returns p with each of its numbers written in parts between
// LRI and PDI, when p holds right-to-left characters; else p as it is.
//
// Such a number is European digits joined by single separators, with the
// letters of left-to-right scripts inside or stuck to it, and a sign; or a
// telephone number. A single number, and Arabic-Indic digits, are left to the
// algorithm.
func isolateNumbers(p string) string {
	if !draw.HasRightToLeft(p) {
		return p
	}
	rs := []rune(p)
	var b strings.Builder
	done := 0 // what of rs is written
	for i := 0; i < len(rs); {
		end := telephone(rs, i)
		if end == 0 {
			end = inParts(rs, i)
		}
		switch {
		case end > 0:
			b.WriteString(string(rs[done:i]))
			b.WriteRune(lri)
			b.WriteString(string(rs[i:end]))
			b.WriteRune(pdi)
			done, i = end, end
		case inWord(rs[i]):
			// Nothing within a run that is no such number is one.
			i, _ = run(rs, i)
		default:
			i++
		}
	}
	if done == 0 {
		return p
	}
	b.WriteString(string(rs[done:]))
	return b.String()
}

func digit(r rune) bool { return r >= '0' && r <= '9' }

// inWord reports whether r is a digit, or a letter of a left-to-right script.
func inWord(r rune) bool {
	return digit(r) || unicode.IsLetter(r) && !draw.HasRightToLeft(string(r))
}

// separator reports whether r joins the parts of a number.
func separator(r rune) bool { return strings.ContainsRune("-‐–/.:,", r) }

// startsAt reports whether a number can start at i: not right after a letter,
// a mark or a digit of any script.
func startsAt(rs []rune, i int) bool {
	return i == 0 || !unicode.In(rs[i-1], unicode.L, unicode.M, unicode.N)
}

// run returns where the words joined by single separators that start at i
// end, and how many of the words hold a digit.
func run(rs []rune, i int) (end, numbers int) {
	for {
		held := false
		for i < len(rs) && (inWord(rs[i]) || unicode.IsMark(rs[i])) {
			held = held || digit(rs[i])
			i++
		}
		if held {
			numbers++
		}
		if i+1 >= len(rs) || !separator(rs[i]) || !inWord(rs[i+1]) {
			return i, numbers
		}
		i++
	}
}

// inParts returns where the number in parts that starts at i ends, or 0 when
// none does: words joined by single separators, two of them with digits, and
// a sign before them.
func inParts(rs []rune, i int) int {
	from := i
	if (rs[i] == '+' || rs[i] == '-' || rs[i] == '−') && startsAt(rs, i) {
		from++
	}
	if from >= len(rs) || !inWord(rs[from]) {
		return 0
	}
	end, numbers := run(rs, from)
	if numbers < 2 {
		return 0
	}
	return end
}

func hyphen(r rune) bool { return r == '-' || r == '‐' || r == '–' }

// maxTelephone is the most digits a telephone number has (ITU-T E.164), its
// international prefix aside.
const maxTelephone = 15

// telephone returns where the telephone number that starts at i ends, or 0
// when none does: + or 00, then groups of digits with a space, a hyphen or
// parentheses between them. After + a single group is one when it is as long
// as a number with its country code.
func telephone(rs []rune, i int) int {
	var j int
	switch {
	case rs[i] == '+' && startsAt(rs, i):
		j = i + 1
	case rs[i] == '0' && i+1 < len(rs) && rs[i+1] == '0' && startsAt(rs, i) && (i == 0 || !separator(rs[i-1])):
		j = i + 2
	default:
		return 0
	}
	plus := rs[i] == '+'
	end, digits, groups, open := 0, 0, 0, 0
scan:
	for j < len(rs) {
		switch r := rs[j]; {
		case digit(r):
			k := j
			for k < len(rs) && digit(rs[k]) {
				k++
			}
			// Digits that a dot, a colon, a slash or a comma joins to more are
			// the start of another number.
			if digits+k-j > maxTelephone || k+1 < len(rs) && strings.ContainsRune("./:,", rs[k]) && digit(rs[k+1]) {
				break scan
			}
			digits, groups, j = digits+k-j, groups+1, k
			end = j
		// One space or hyphen between groups, not one after another.
		case (unicode.Is(unicode.Zs, r) || hyphen(r)) && !unicode.Is(unicode.Zs, rs[j-1]) && !hyphen(rs[j-1]):
			j++
		case r == '(':
			open++
			j++
		case r == ')' && open > 0:
			open--
			j++
			if digits > 0 {
				end = j
			}
		default:
			break scan
		}
	}
	if plus && (groups >= 2 || digits >= 7) || !plus && groups >= 2 && digits >= 6 {
		return end
	}
	return 0
}

// unisolate returns a line without the marks of isolates.
func unisolate(s string) string {
	return strings.Map(func(r rune) rune {
		if r == lri || r == pdi {
			return -1
		}
		return r
	}, s)
}

// paired makes the isolates of a piece of a line pair again: one broken off a
// number's end opens it anew, and one broken off before it closes.
func paired(s string) string {
	if !strings.ContainsAny(s, string([]rune{lri, pdi})) {
		return s
	}
	open, unopened := 0, 0
	for _, r := range s {
		switch {
		case r == lri:
			open++
		case r != pdi:
		case open > 0:
			open--
		default:
			unopened++
		}
	}
	out := slices.Concat(slices.Repeat([]rune{lri}, unopened), []rune(s), slices.Repeat([]rune{pdi}, open))
	// An isolate that holds nothing does nothing.
	for i := 0; i+1 < len(out); {
		if out[i] == lri && out[i+1] == pdi {
			out = slices.Delete(out, i, i+2)
			i = max(i-1, 0)
			continue
		}
		i++
	}
	return string(out)
}

// settled returns a line broken or cut from a paragraph whose numbers are
// isolated, of direction dir: paired, or, when it runs left to right and
// nothing in it does not, without the marks, which then do nothing.
func settled(s string, dir draw.Direction) string {
	if dir == draw.LeftToRight && !draw.HasRightToLeft(s) {
		return unisolate(s)
	}
	return paired(s)
}
