package font

import (
	"slices"
	"strings"
	"sync"

	ot "github.com/go-text/typesetting/font/opentype"
	"github.com/go-text/typesetting/language"
)

// plainScripts are the scripts a font sets without layout tables of its own:
// their letters are neither reordered nor joined, or, for Hebrew, Thai and
// Lao, the shaper does what is needed from the characters alone. Zyyy, Zinh
// and Zzzz are Unicode's common, inherited and unknown.
var plainScripts = map[string]bool{
	"Zyyy": true, "Zinh": true, "Zzzz": true,
	"Latn": true, "Grek": true, "Cyrl": true, "Armn": true, "Geor": true,
	"Hani": true, "Hira": true, "Kana": true, "Bopo": true, "Hang": true,
	"Hebr": true, "Thaa": true, "Thai": true, "Laoo": true,
	"Ethi": true, "Cher": true, "Cans": true, "Copt": true, "Goth": true,
	"Ogam": true, "Runr": true, "Yiii": true, "Vaii": true, "Brai": true,
}

// CanShape reports whether the font has the layout tables that setting the
// script takes. It says nothing about which characters the font has: see
// [Font.Glyph]. script is an ISO 15924 tag as for [Font.Shape]; a tag that
// Unicode does not have gives false.
//
// Latin, Greek, Cyrillic, Armenian, Georgian, Han, the kana, Bopomofo,
// Hangul, Hebrew, Thaana, Thai, Lao, a few other alphabets that are neither
// reordered nor joined, and the common characters need no tables.
//
// Arabic needs a GSUB script record 'arab' with initial, medial or final
// forms, or else every character of the Arabic Presentation Forms-B block,
// which the shaper then uses.
//
// Every other script needs a GSUB script record of its own, under any of the
// tags the shaper looks for; 'DFLT' does not count. For Myanmar the tag is
// 'mym2': the shaper does not reorder for a font with the older 'mymr' alone.
func (f *Font) CanShape(script string) bool {
	if _, ok := scriptOf(script); !ok {
		return false
	}
	if plainScripts[script] {
		return true
	}
	l, err := f.layout()
	if err != nil {
		return false // Shape could not use the font either
	}
	if script == "Arab" {
		return l.joinsArabic() || f.hasArabicForms()
	}
	return slices.ContainsFunc(scriptTags(script), func(tag ot.Tag) bool {
		return l.font.GSUB.FindScript(tag) >= 0
	})
}

// joinsArabic reports whether GSUB has, for the default language of the
// Arabic script, a feature that gives letters their joined forms.
func (l *layout) joinsArabic() bool {
	gsub := l.font.GSUB
	i := gsub.FindScript(ot.MustNewTag("arab"))
	if i < 0 || gsub.Scripts[i].DefaultLangSys == nil {
		return false
	}
	joining := []ot.Tag{ot.MustNewTag("init"), ot.MustNewTag("medi"), ot.MustNewTag("fina")}
	return slices.ContainsFunc(gsub.Scripts[i].DefaultLangSys.FeatureIndices, func(n uint16) bool {
		return int(n) < len(gsub.Features) && slices.Contains(joining, gsub.Features[n].Tag)
	})
}

// hasArabicForms reports whether the font has every character from U+FE80 to
// U+FEFC: the isolated, final, initial and medial forms of the Arabic letters
// and the lam-alef ligatures.
func (f *Font) hasArabicForms() bool {
	for r := rune(0xFE80); r <= 0xFEFC; r++ {
		if _, ok := f.Glyph(r); !ok {
			return false
		}
	}
	return true
}

// scriptTags returns the OpenType tags the shaper looks for in a font's
// script list for the script, newest first.
func scriptTags(script string) []ot.Tag {
	var names []string
	switch script {
	case "Beng":
		names = []string{"bng3", "bng2", "beng"}
	case "Deva":
		names = []string{"dev3", "dev2", "deva"}
	case "Gujr":
		names = []string{"gjr3", "gjr2", "gujr"}
	case "Guru":
		names = []string{"gur3", "gur2", "guru"}
	case "Knda":
		names = []string{"knd3", "knd2", "knda"}
	case "Mlym":
		names = []string{"mlm3", "mlm2", "mlym"}
	case "Orya":
		names = []string{"ory3", "ory2", "orya"}
	case "Taml":
		names = []string{"tml3", "tml2", "taml"}
	case "Telu":
		names = []string{"tel3", "tel2", "telu"}
	case "Mymr":
		names = []string{"mym2"}
	case "Nkoo":
		names = []string{"nko "}
	default:
		names = []string{strings.ToLower(script)}
	}
	tags := make([]ot.Tag, len(names))
	for i, name := range names {
		tags[i] = ot.MustNewTag(name)
	}
	return tags
}

// knownScripts holds Unicode's scripts by their ISO 15924 tags.
var knownScripts = sync.OnceValue(func() map[string]language.Script {
	m := map[string]language.Script{language.Unknown.String(): language.Unknown}
	for _, r := range language.ScriptRanges {
		m[r.Script.String()] = r.Script
	}
	return m
})

// scriptOf returns the shaping library's script for an ISO 15924 tag.
func scriptOf(tag string) (language.Script, bool) {
	s, ok := knownScripts()[tag]
	return s, ok
}
