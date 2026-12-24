package draw

import (
	"sort"
	"strings"
	"unicode"
)

// This file breaks the composed lines that are too wide. Their widths are not
// the sum of their characters', so the paragraph is set once, the widths of
// its clusters say where to break it, and each line is then set for itself:
// what was too wide gives back words, or clusters, until it fits.

// span is the characters from to to of a paragraph.
type span struct{ from, to int }

// words returns the spans of rs that white space separates, as
// strings.Fields does.
func words(rs []rune) []span {
	var out []span
	from := -1
	for i, r := range rs {
		switch {
		case !unicode.IsSpace(r):
			if from < 0 {
				from = i
			}
		case from >= 0:
			out, from = append(out, span{from, i}), -1
		}
	}
	if from >= 0 {
		out = append(out, span{from, len(rs)})
	}
	return out
}

// measure is what a paragraph set on one line says of its pieces.
type measure struct {
	upto   []float64 // the width of the clusters before each character
	breaks []bool    // where a word may be broken: no cluster or grapheme is
}

func measureLine(l line) measure {
	n := len(l.chars)
	m := measure{upto: make([]float64, n+1), breaks: make([]bool, n+1)}
	for _, cl := range l.clusters {
		m.upto[cl.to] += cl.width()
		m.breaks[cl.from] = l.starts[cl.from]
	}
	for i := 1; i <= n; i++ {
		m.upto[i] += m.upto[i-1]
	}
	return m
}

// width estimates the width of the characters of s.
func (m measure) width(s span) float64 { return m.upto[s.to] - m.upto[s.from] }

// wrapper breaks one composed paragraph.
type wrapper struct {
	c     *Context
	t     *Text
	dir   Direction
	limit float64
	chars []rune // of the paragraph, tabs as they were
	m     measure
	out   []line
}

// wrapComposed appends the lines of the paragraph s, broken as wrap breaks a
// plain one: between words, and within a word only that is wider by itself,
// between clusters. Each line is resolved by itself, with the paragraph's
// direction.
func (c *Context) wrapComposed(out []line, t *Text, s string, dir Direction, limit float64) ([]line, error) {
	whole, err := c.compose(t, s, dir)
	if err != nil {
		return nil, err
	}
	if whole.width <= limit {
		return append(out, whole), nil
	}
	w := &wrapper{c: c, t: t, dir: dir, limit: limit, chars: []rune(s), m: measureLine(whole), out: out}
	// Words are joined by a space, which the fonts may lack when the line has
	// other white space only; then no words are joined.
	space, noSpace := c.set(t, " ", dir)
	rest := words(w.chars)
	for len(rest) > 0 {
		n, estimate := 1, w.m.width(rest[0])
		for noSpace == nil && n < len(rest) {
			if estimate += space.width + w.m.width(rest[n]); !(estimate <= limit) {
				break
			}
			n++
		}
		var l line
		for {
			if l, err = c.set(t, w.join(rest[:n]), dir); err != nil {
				return nil, err
			}
			if l.width <= limit || n == 1 {
				break
			}
			// Give back words worth what is too much, one at least.
			for excess := l.width - limit; n > 1 && excess > 0; {
				n--
				excess -= space.width + w.m.width(rest[n])
			}
		}
		if l.width <= limit {
			w.out = append(w.out, l)
			rest = rest[n:]
			// A word that was broken is followed on its line by those that
			// fit; the loop sees to that, as the rest of it is rest[0].
			continue
		}
		// One word wider than the line: broken where it must be, and what
		// is left of it starts the next line.
		left, err := w.split(rest[0])
		if err != nil {
			return nil, err
		}
		if left.from < left.to {
			rest[0] = left
		} else {
			rest = rest[1:]
		}
	}
	return w.out, nil
}

// join returns the words as a line shows them.
func (w *wrapper) join(ws []span) string {
	var b strings.Builder
	for i, s := range ws {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(string(w.chars[s.from:s.to]))
	}
	return b.String()
}

// split breaks off the word as many lines as it fills and returns what is
// left, which fits a line: nothing when its last piece did not.
func (w *wrapper) split(word span) (span, error) {
	var at []int // where it may be broken, and its end
	for i := word.from + 1; i < word.to; i++ {
		if w.m.breaks[i] {
			at = append(at, i)
		}
	}
	at = append(at, word.to)
	from, first := word.from, 0 // at[first] is the first break after from
	for first < len(at) {
		start := w.m.upto[from]
		// The last break that the estimate allows, or the next one.
		j := first + sort.Search(len(at)-first, func(k int) bool { return !(w.m.upto[at[first+k]]-start <= w.limit) })
		j = max(j-1, first)
		var l line
		for tries := 0; ; tries++ {
			var err error
			if l, err = w.c.set(w.t, string(w.chars[from:at[j]]), w.dir); err != nil {
				return span{}, err
			}
			if l.width <= w.limit || j == first {
				break
			}
			// Give back what the excess is worth, or, when the estimates keep
			// being wrong, half.
			target := w.m.upto[at[j]] - (l.width - w.limit)
			for j--; j > first && w.m.upto[at[j]] > target; j-- {
			}
			if tries >= 3 {
				j = first + (j-first)/2
			}
		}
		if at[j] == word.to && l.width <= w.limit {
			return span{from, word.to}, nil
		}
		w.out = append(w.out, l)
		from, first = at[j], j+1
	}
	return span{}, nil
}
