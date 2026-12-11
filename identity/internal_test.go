package identity

import (
	"encoding/asn1"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// seedStatements is a qcStatements value with every statement the parser
// knows, and one it does not.
func seedStatements(t testing.TB) []byte {
	t.Helper()
	var b cryptobyte.Builder
	statement := func(b *cryptobyte.Builder, id asn1.ObjectIdentifier, info func(*cryptobyte.Builder)) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(id)
			if info != nil {
				info(b)
			}
		})
	}
	text := func(tag cbasn1.Tag, s string) func(*cryptobyte.Builder) {
		return func(b *cryptobyte.Builder) { b.AddASN1(tag, func(b *cryptobyte.Builder) { b.AddBytes([]byte(s)) }) }
	}
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		statement(b, oidPKIXSyntaxV2, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidSemanticsNatural)
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					text(cbasn1.Tag(6).ContextSpecific(), "https://example.org/registry")(b)
				})
			})
		})
		statement(b, oidCompliance, nil)
		statement(b, oidSSCD, nil)
		statement(b, oidType, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidTypeESign)
				b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 9})
			})
		})
		statement(b, oidLegislation, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, text(cbasn1.PrintableString, "CH"))
		})
		statement(b, oidRetention, func(b *cryptobyte.Builder) { b.AddASN1Int64(10) })
		statement(b, oidLimitValue, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				text(cbasn1.PrintableString, "EUR")(b)
				b.AddASN1Int64(5)
				b.AddASN1Int64(3)
			})
		})
		statement(b, oidPDS, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					text(cbasn1.IA5String, "https://example.org/pds.pdf")(b)
					text(cbasn1.PrintableString, "en")(b)
				})
			})
		})
		statement(b, asn1.ObjectIdentifier{1, 2, 3, 4}, text(cbasn1.UTF8String, "unknown"))
	})
	der, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSeedStatements(t *testing.T) {
	st, kinds, err := parseStatements(seedStatements(t))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Compliance || !st.QSCD || !st.ForSignatures() || st.ForSeals() {
		t.Errorf("statements: %+v", st)
	}
	if !kinds.natural || kinds.legal {
		t.Errorf("kinds: %+v", kinds)
	}
}

// FuzzStatements feeds arbitrary bytes to the parser as the value of the
// qcStatements extension: it must not panic, must return nothing with an
// error, and must keep what it returns within its bounds.
func FuzzStatements(f *testing.F) {
	seed := seedStatements(f)
	f.Add(seed)
	f.Add(seed[:len(seed)-1])
	f.Add(append(append([]byte{}, seed...), 0))
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x80, 0x00, 0x00})
	f.Add([]byte{0x30, 0x0a, 0x30, 0x08, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x01})
	f.Add([]byte{0x30, 0x0c, 0x30, 0x0a, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x03, 0x02, 0x00})

	f.Fuzz(func(t *testing.T, der []byte) {
		st, _, err := parseStatements(der)
		if err != nil {
			if !reflect.DeepEqual(st, Statements{}) {
				t.Fatalf("statements returned with the error %v: %+v", err, st)
			}
			if err.Error() == "" {
				t.Fatal("an error without text")
			}
			return
		}
		if len(st.Types) > 4 || len(st.Legislation) > maxEntries || len(st.Disclosures) > maxEntries {
			t.Fatalf("lists over their bounds: %+v", st)
		}
		for _, ty := range st.Types {
			if ty < ESign || ty > Other {
				t.Fatalf("type %d", ty)
			}
		}
		for _, c := range st.Legislation {
			if len(c) != 2 || c != strings.ToUpper(c) {
				t.Fatalf("country %q", c)
			}
		}
		for _, d := range st.Disclosures {
			if d.URL == "" || len(d.URL) > maxURL || len(d.Language) != 2 {
				t.Fatalf("disclosure %+v", d)
			}
		}
		if st.RetentionYears < 0 {
			t.Fatalf("retention of %d years", st.RetentionYears)
		}
		if l := st.Limit; l != nil && (len(l.Currency) != 3 || l.Amount < 0) {
			t.Fatalf("limit %+v", *l)
		}
		if st.ForSeals() && !st.Compliance {
			t.Fatal("for seals without QcCompliance")
		}
		again, _, err := parseStatements(der)
		if err != nil || !reflect.DeepEqual(st, again) {
			t.Fatalf("a second parse differs: %+v, %v", again, err)
		}
	})
}

// FuzzMatches compares arbitrary names: it must not panic, and a name
// without a letter or digit must not match.
func FuzzMatches(f *testing.F) {
	f.Add("John Smith", "John Robert", "Smith", "John Robert Smith (Signature)", "", false)
	f.Add("ACME G.m.b.H.", "", "", "ACME Seal", "ACME GmbH", true)
	f.Add("王伟", "伟", "王", "", "", false)
	f.Add("\u0308\u030a´ʼ(", "a\u0308", "o\u0308", "((", ")", false)
	f.Fuzz(func(t *testing.T, name, given, surname, cn, org string, legal bool) {
		id := &Identity{GivenName: given, Surname: surname, CommonName: cn, Organization: org, Legal: legal}
		got := id.Matches(name)
		for _, fold := range []folding{plain, expanded} {
			for _, w := range words(name, fold) {
				if w == "" || !utf8.ValidString(w) {
					t.Fatalf("word %q of %q", w, name)
				}
			}
		}
		if got && len(words(name, plain)) == 0 {
			t.Fatalf("%q, which has no words, matches", name)
		}
		pseudonym := &Identity{Pseudonym: given, CommonName: cn}
		pseudonym.Matches(name)
	})
}

func TestWords(t *testing.T) {
	for _, tc := range []struct {
		in       string
		plain    string
		expanded string
	}{
		{"", "", ""},
		{" \t.,-_ ", "", ""},
		{"John  Smith", "john smith", "john smith"},
		{"Zoë Müller", "zoe muller", "zoe mueller"},
		{"ZOE\u0308 MU\u0308LLER", "zoe muller", "zoe mueller"},
		{"Jürgen Groß", "jurgen gross", "juergen gross"},
		{"GROẞ", "gross", "gross"},
		{"O'Brien-Smith, Jr.", "obrien smith jr", "obrien smith jr"},
		{"O’Brien", "obrien", "obrien"},
		{"O´Brien", "obrien", "obrien"},
		{"Søren Ågård", "soren agard", "soeren aagaard"},
		{"Łukasz Wójcik", "lukasz wojcik", "lukasz wojcik"},
		{"İbrahim Yıldız", "ibrahim yildiz", "ibrahim yildiz"},
		{"Þór Ðagur Æsa", "thor dagur aesa", "thor dagur aesa"},
		{"ΓΕΩΡΓΙΟΣ", "γεωργιοσ", "γεωργιοσ"},
		{"Γεώργιος", "γεωργιοσ", "γεωργιοσ"},
		{"Семён", "семен", "семен"},
		{"Ｊｏｈｎ　Ｓｍｉｔｈ", "john smith", "john smith"},
		{"ﬁona", "fiona", "fiona"},
		{"山田 太郎", "山田 太郎", "山田 太郎"},
		{"ガトウ", "カ\u3099トウ", "カ\u3099トウ"},
		{"Jean\u00adPierre", "jeanpierre", "jeanpierre"},
		{"a\u200db", "ab", "ab"},
		{"John Smith 12345678", "john smith 12345678", "john smith 12345678"},
		{strings.Repeat("a", maxName+1), "", ""},
	} {
		if got := strings.Join(words(tc.in, plain), " "); got != tc.plain {
			t.Errorf("words(%q, plain) = %q, want %q", tc.in, got, tc.plain)
		}
		if got := strings.Join(words(tc.in, expanded), " "); got != tc.expanded {
			t.Errorf("words(%q, expanded) = %q, want %q", tc.in, got, tc.expanded)
		}
	}
}

func TestParenthesised(t *testing.T) {
	for in, want := range map[string]string{
		"Jan Peeters (Signature)":      "Jan Peeters  ",
		"Jan (a (b)) Peeters":          "Jan    Peeters",
		"Jan Peeters (Signature":       "Jan Peeters  ",
		"Jan) Peeters":                 "Jan) Peeters",
		"Jan Peeters":                  "Jan Peeters",
		"ANA SILVA （Assinatura）":       "ANA SILVA  ",
		"(R: B12345678) GARCIA LOPEZ ": "  GARCIA LOPEZ ",
	} {
		if got := parenthesised(in); got != want {
			t.Errorf("parenthesised(%q) = %q, want %q", in, got, want)
		}
	}
}
