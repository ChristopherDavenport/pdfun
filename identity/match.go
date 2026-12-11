package identity

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// maxName is the longest name, in bytes, that Matches compares; a longer
// one, typed or in the certificate, matches nothing.
const maxName = 512

// Matches reports whether name is the subject's name as the certificate
// gives it. An application calls it with the name a signer typed or was
// invited under, to decide whether the certificate is that person's. It is
// conservative: a name it is unsure of does not match.
//
// # Comparing
//
// Both names are split into words of letters and digits. Case does not
// count, nor do the diacritics of Latin, Greek and Cyrillic letters ("Zoë"
// is "Zoe"), nor the difference between a letter and its compatibility
// form (Unicode NFKD). Apostrophes join the letters around them
// ("O'Brien" is "OBrien", and is not "O Brien"); all other punctuation and
// white space separate words ("Anne-Marie" is "Anne Marie"). Letters
// without a decomposition are written as ICAO Doc 9303-3 transliterates
// them: ß as ss, æ as ae, œ as oe, þ as th, and ð, đ, ħ, ł, ŋ, ŧ and ı as
// the plain letter.
//
// The names are compared twice, and match when either comparison does:
// once with ä, ö, ü, å and ø as a, o, u, a and o, and once with them as
// ae, oe, ue, aa and oe, the other transliteration Doc 9303 gives. So
// "Müller" in the certificate matches "Muller" and "Mueller", while
// "Mueller" in the certificate does not match "Muller". One comparison
// uses one transliteration throughout: "Jurgen Mueller" does not match
// "Jürgen Müller".
//
// Other scripts are compared as written: a name in Cyrillic, Greek, Han,
// Kana, Hangul or any other script matches the same name in that script
// and never its transliteration.
//
// # A natural person
//
// The certificate's names are its givenName with its surname, when it has
// both, and its commonName. A commonName may carry more than the name
// (EN 319 412-2, 4.2.4, lets the CA choose its form), so text in
// parentheses and words holding a digit are left out of it: "Jan Peeters
// (Signature)" and "MÄNNIK,MARI-LIIS,47101010033" give "Jan Peeters" and
// "Männik Mari Liis".
//
// name matches one of them when
//
//   - they have the same words, in any order; or
//   - both have at least two words, every word of the one with fewer is a
//     word of the other, and at least two of the shared words are longer
//     than an initial. That lets a middle name, a second surname or a
//     title be in one and not in the other: "John Smith" matches "John
//     Robert Smith". An initial, which is a single Latin, Greek or
//     Cyrillic letter, may stand for a word that begins with it, in
//     either name: "John R. Smith" matches "John Robert Smith". It does
//     not count as a shared word, so "J. Smith" does not match "John
//     Smith". When the certificate's name holds words of its surname, one
//     of them must be shared, and likewise for its given name: "John
//     Robert" does not match "John Robert Smith" with the surname Smith.
//
// A name of one word matches only a certificate's name of that one word.
// A name written wholly in Han, Kana or Hangul, where no space separates
// the parts of a name, also matches when it is the surname and given name
// run together, in either order, or the commonName without its spaces.
//
// A certificate with a pseudonym and neither a givenName nor a surname
// matches only its pseudonym or its commonName, exactly: the same letters
// and digits in the same order.
//
// # A legal person
//
// For a certificate with Legal set, name matches only the organization
// name or the commonName, exactly: the same letters and digits in the same
// order, so that punctuation and spacing do not count ("ACME G.m.b.H." is
// "Acme GmbH") and every word does: neither "ACME" nor "ACME AG" matches
// "ACME GmbH".
//
// An empty name, or one without a letter or digit, never matches.
func (id *Identity) Matches(name string) bool {
	if id == nil {
		return false
	}
	for _, f := range []folding{plain, expanded} {
		if id.matches(name, f) {
			return true
		}
	}
	return false
}

func (id *Identity) matches(name string, f folding) bool {
	n := words(name, f)
	if len(n) == 0 {
		return false
	}
	switch {
	case id.Legal:
		return same(n, words(id.Organization, f)) || same(n, words(id.CommonName, f))
	case id.Pseudonym != "" && id.GivenName == "" && id.Surname == "":
		return same(n, words(id.Pseudonym, f)) || same(n, words(id.CommonName, f))
	}

	given, surname := words(id.GivenName, f), words(id.Surname, f)
	cn := words(parenthesised(id.CommonName), f)
	cn = without(cn, hasDigit)
	var candidates [][]string
	if len(given) > 0 && len(surname) > 0 {
		candidates = append(candidates, append(append([]string{}, given...), surname...))
	}
	if len(cn) > 0 {
		candidates = append(candidates, cn)
	}
	for _, c := range candidates {
		if person(n, c, given, surname) {
			return true
		}
	}

	if run := strings.Join(n, ""); unspaced(run) {
		g, s := strings.Join(given, ""), strings.Join(surname, "")
		if g != "" && s != "" && (run == s+g || run == g+s) {
			return true
		}
		return run == strings.Join(cn, "")
	}
	return false
}

// same reports whether two names have the same letters and digits in the
// same order.
func same(a, b []string) bool {
	return len(b) > 0 && strings.Join(a, "") == strings.Join(b, "")
}

// person reports whether the words n of a name match the words c of a name
// the certificate gives a natural person, whose given name and surname are
// the words given and surname.
func person(n, c, given, surname []string) bool {
	n, c = distinct(n), distinct(c)
	short, long := n, c
	if len(short) > len(long) {
		short, long = long, short
	}
	in := make(map[string]bool, len(long))
	for _, w := range long {
		in[w] = true
	}
	shared := make(map[string]bool, len(short))
	var rest []string
	for _, w := range short {
		if in[w] {
			shared[w] = true
		} else {
			rest = append(rest, w)
		}
	}
	if len(rest) == 0 && len(short) == len(long) {
		return true // the same words
	}
	if len(short) < 2 {
		return false
	}
	full := 0
	for w := range shared {
		if !initial(w) {
			full++
		}
	}
	if full < 2 {
		return false
	}
	// Each word that is not shared must be an initial of a word the other
	// name has left, or have its initial there.
	used := make(map[string]bool, len(rest))
	for _, w := range rest {
		found := false
		for _, o := range long {
			if shared[o] || used[o] {
				continue
			}
			if abbreviates(w, o) || abbreviates(o, w) {
				used[o], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	// When the certificate's name holds words of the surname, one of them
	// must be shared; likewise for the given name.
	inC := make(map[string]bool, len(c))
	for _, w := range c {
		inC[w] = true
	}
	for _, part := range [][]string{given, surname} {
		have, met := false, false
		for _, w := range part {
			if inC[w] && !initial(w) {
				have = true
				met = met || shared[w]
			}
		}
		if have && !met {
			return false
		}
	}
	return true
}

// abbreviates reports whether a is the initial of the word b.
func abbreviates(a, b string) bool {
	return initial(a) && !initial(b) && strings.HasPrefix(b, a)
}

// initial reports whether w is a single letter of a script that
// abbreviates names to their first letter.
func initial(w string) bool {
	r, size := utf8.DecodeRuneInString(w)
	return size == len(w) && alphabetic(r)
}

// alphabetic reports whether r is a Latin, Greek or Cyrillic letter: the
// scripts whose diacritics do not count and whose single letters are
// initials.
func alphabetic(r rune) bool {
	return unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic)
}

// unspaced reports whether s is written wholly in scripts that put no
// space between the parts of a name.
func unspaced(s string) bool {
	for _, r := range s {
		if !unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.M) && r != 'ー' {
			return false
		}
	}
	return s != ""
}

func hasDigit(w string) bool { return strings.IndexFunc(w, unicode.IsDigit) >= 0 }

// distinct returns the words of a without repeats, in order.
func distinct(a []string) []string {
	seen := make(map[string]bool, len(a))
	out := make([]string, 0, len(a))
	for _, w := range a {
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// without returns a without the words drop holds for.
func without(a []string, drop func(string) bool) []string {
	out := a[:0]
	for _, w := range a {
		if !drop(w) {
			out = append(out, w)
		}
	}
	return out
}

// parenthesised returns s without its text in parentheses; an opening
// parenthesis that is never closed takes the rest of s with it.
func parenthesised(s string) string {
	if !strings.ContainsAny(s, "(（") {
		return s
	}
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch r {
		case '(', '（':
			depth++
			b.WriteByte(' ')
		case ')', '）':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// folding is how the letters with two transliterations are written.
type folding int

const (
	plain    folding = iota // ä, ö, ü, å, ø as a, o, u, a, o
	expanded                // as ae, oe, ue, aa, oe
)

// transliterated holds the letters that have no decomposition, as ICAO
// Doc 9303-3, section 6, transliterates them. ø depends on the folding and
// ı becomes i by case folding: see words.
var transliterated = map[rune]string{
	'ß': "ss", 'æ': "ae", 'œ': "oe", 'þ': "th",
	'ð': "d", 'đ': "d", 'ħ': "h", 'ł': "l", 'ŋ': "n", 'ŧ': "t",
}

const (
	diaeresis = '\u0308'
	ringAbove = '\u030a'
)

// words returns the words of s, normalised under folding f: nil for a
// string with no letter or digit, or longer than maxName.
func words(s string, f folding) []string {
	if len(s) > maxName {
		return nil
	}
	// Apostrophes go first: NFKD turns some of them into a space and a
	// combining mark.
	s = strings.Map(func(r rune) rune {
		if apostrophe(r) {
			return -1
		}
		return r
	}, s)
	s = norm.NFKD.String(s)

	var (
		out   []string
		word  strings.Builder
		base  rune // the letter a following mark belongs to, when alphabetic
		strip bool // whether marks on the last letter are dropped
	)
	flush := func() {
		if word.Len() > 0 {
			out = append(out, word.String())
			word.Reset()
		}
		base, strip = 0, false
	}
	for _, r := range s {
		switch {
		case unicode.Is(unicode.M, r):
			switch {
			case word.Len() == 0:
				// A mark with no letter to sit on.
			case !strip:
				word.WriteRune(r)
			case f == expanded && r == diaeresis && (base == 'a' || base == 'o' || base == 'u'):
				word.WriteByte('e')
				base = 0
			case f == expanded && r == ringAbove && base == 'a':
				word.WriteByte('a')
				base = 0
			}
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			// Simple case folding: through upper case, so that ς is σ
			// and ı is i.
			r = unicode.ToLower(unicode.ToUpper(r))
			base, strip = r, alphabetic(r)
			switch t, ok := transliterated[r]; {
			case ok:
				word.WriteString(t)
				base = 0
			case r == 'ø' && f == expanded:
				word.WriteString("oe")
				base = 0
			case r == 'ø':
				word.WriteByte('o')
				base = 0
			default:
				word.WriteRune(r)
			}
		case unicode.Is(unicode.Cf, r):
			// Format characters, such as the zero-width joiners and the
			// soft hyphen, are not there.
		default:
			flush()
		}
	}
	flush()
	return out
}

// apostrophe reports whether r is one of the characters written for an
// apostrophe.
func apostrophe(r rune) bool {
	switch r {
	case '\'', '`', '´', '‘', '’', 'ʼ', 'ʹ', '′', '＇':
		return true
	}
	return false
}
