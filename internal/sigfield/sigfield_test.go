package sigfield_test

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/pdfsig"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/internal/sigfield"
	"github.com/christopherdavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
)

// entries are the signature dictionary's entries of these tests.
const entries = "/Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached"

// reserve is the space these tests reserve for /Contents.
const reserve = 64

// spec returns a specification of a signature in a new, invisible field.
func spec() sigfield.Spec {
	return sigfield.Spec{Entries: []byte(entries), Reserve: reserve, Hash: crypto.SHA256, FieldPrefix: "Signature"}
}

// stdPage are the entries of a plain page, after its type and parent.
const stdPage = " /MediaBox [0 0 200 200]"

// doc returns a one-page document of PDF 1.7: the catalog (object 1) has
// the entries given, the page (object 3) those after its type and parent,
// and objs are the objects from 4 on.
func doc(catalog, page string, objs ...string) []byte {
	all := []string{
		"<</Type /Catalog /Pages 2 0 R" + catalog + ">>",
		"<</Type /Pages /Kids [3 0 R] /Count 1>>",
		"<</Type /Page /Parent 2 0 R" + page + ">>",
	}
	return pdftest.Build("1.7", "", append(all, objs...)...)
}

// open reads the file b.
func open(t testing.TB, b []byte) *pdf.Reader {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("the file does not open: %v", err)
	}
	return r
}

// root returns the catalog of the file b.
func root(t testing.TB, b []byte) pdf.Value {
	t.Helper()
	return open(t, b).Trailer().Key("Root")
}

// newest returns the signature of b that covers all of it.
func newest(t testing.TB, b []byte) pdfsig.Signature {
	t.Helper()
	sigs, err := pdfsig.Signatures(open(t, b), int64(len(b)))
	if err != nil {
		t.Fatalf("signatures: %v", err)
	}
	for _, s := range sigs {
		if s.End() == int64(len(b)) {
			return s
		}
	}
	t.Fatalf("none of the %d signatures of the field tree covers the whole file", len(sigs))
	return pdfsig.Signature{}
}

// verify checks what holds of every prepared update, and returns the file
// it makes of in.
func verify(t testing.TB, in []byte, p *sigfield.Prepared, s sigfield.Spec) []byte {
	t.Helper()
	if p.Reserve != s.Reserve {
		t.Errorf("Prepared.Reserve = %d, want %d", p.Reserve, s.Reserve)
	}
	out := append(bytes.Clone(in), p.Update...)
	gap := 2*p.Reserve + 2
	a := len(in) + p.ContentsAt
	if p.ContentsAt < 0 || p.ContentsAt+gap > len(p.Update) {
		t.Fatalf("ContentsAt %d with %d reserved is not within the update of %d bytes", p.ContentsAt, p.Reserve, len(p.Update))
	}
	if out[a] != '<' || out[a+gap-1] != '>' || strings.Trim(string(out[a+1:a+gap-1]), "0") != "" {
		t.Fatalf("at ContentsAt: %.40q ... %q, want <, %d zeros and >", out[a:a+gap], out[a+gap-1], 2*p.Reserve)
	}
	if !bytes.HasSuffix(out[:a], []byte("/Contents ")) {
		t.Errorf("before ContentsAt: %q, want /Contents", out[a-12:a])
	}
	want := [4]int64{0, int64(a), int64(a + gap), int64(len(out) - a - gap)}
	if raw := fmt.Sprintf("/ByteRange [0 %010d %010d %010d]", want[1], want[2], want[3]); bytes.Count(p.Update, []byte(raw)) != 1 {
		t.Errorf("the update does not hold %s once", raw)
	}
	sig := newest(t, out)
	if sig.ByteRange != want {
		t.Errorf("/ByteRange %v, want %v", sig.ByteRange, want)
	}
	if p.Hash != s.Hash && s.Seed == nil {
		t.Errorf("Prepared.Hash = %v, want %v", p.Hash, s.Hash)
	}
	h := p.Hash.New()
	h.Write(out[:a])
	h.Write(out[a+gap:])
	if got := h.Sum(nil); !bytes.Equal(p.Digest, got) {
		t.Errorf("Digest %x, want %x: the %v of the bytes around /Contents", p.Digest, got, p.Hash)
	}
	return out
}

// prepare prepares the signature, checks the update and returns the new
// file.
func prepare(t testing.TB, in []byte, s sigfield.Spec) ([]byte, *sigfield.Prepared) {
	t.Helper()
	p, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), s)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	return verify(t, in, p, s), p
}

// refuse wants Prepare to fail, with an error that says what.
func refuse(t testing.TB, in []byte, s sigfield.Spec, what string) error {
	t.Helper()
	p, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), s)
	if err == nil {
		t.Fatalf("prepared an update of %d bytes, want an error about %q", len(p.Update), what)
	}
	if p != nil {
		t.Errorf("an update is returned with the error %v", err)
	}
	if !strings.Contains(err.Error(), what) {
		t.Errorf("err = %v, want it to say %q", err, what)
	}
	return err
}

// sign returns in with a signature whose contents are filled in.
func sign(t testing.TB, in []byte, s sigfield.Spec) []byte {
	t.Helper()
	var out bytes.Buffer
	out.Write(in)
	err := sigfield.Append(&out, bytes.NewReader(in), int64(len(in)), s, func(digest []byte) ([]byte, error) {
		return append([]byte("signed:"), digest...), nil
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return out.Bytes()
}

// fields returns the form's fields.
func fields(t testing.TB, b []byte) pdf.Value {
	t.Helper()
	return root(t, b).Key("AcroForm").Key("Fields")
}

// lastField returns the last field of the form, where a new one is put.
func lastField(t testing.TB, b []byte) pdf.Value {
	t.Helper()
	f := fields(t, b)
	if f.Kind() != pdf.Array || f.Len() == 0 {
		t.Fatalf("/Fields is %s", f.String())
	}
	return f.Index(f.Len() - 1)
}

// noPanic runs fn and reports a panic as a failure.
func noPanic(t testing.TB, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panic: %v", what, r)
		}
	}()
	fn()
}

func TestPrepareAppendsAnUpdate(t *testing.T) {
	type input struct {
		name, form string
		build      func(t *testing.T) []byte
		had        int // fields the form had
	}
	inputs := []input{
		{"minimal", "table", func(*testing.T) []byte { return pdftest.Build("1.7", "", pdftest.Minimal...) }, 0},
		{"PDF 1.4", "table", func(*testing.T) []byte { return pdftest.Build("1.4", "", pdftest.Minimal...) }, 0},
		{"PDF 2.0", "table", func(*testing.T) []byte { return pdftest.Build("2.0", "", pdftest.Minimal...) }, 0},
		{"direct form", "table", func(*testing.T) []byte { return pdftest.BuildSigField(pdftest.SigField...) }, 2},
		{"indirect form", "table", func(*testing.T) []byte {
			return doc(" /AcroForm 4 0 R", stdPage+" /Annots [5 0 R]", "<</Fields [5 0 R] /DA (/Helv 0 Tf 0 g)>>",
				"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [20 150 180 170] /P 3 0 R>>")
		}, 1},
		{"fields an object of their own", "table", func(*testing.T) []byte {
			return doc(" /AcroForm <</Fields 4 0 R>>", stdPage+" /Annots [5 0 R]", "[5 0 R]",
				"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [20 150 180 170] /P 3 0 R>>")
		}, 1},
		{"indirect form with fields of their own", "table", func(*testing.T) []byte {
			return doc(" /AcroForm 4 0 R", stdPage+" /Annots [6 0 R]", "<</Fields 5 0 R>>", "[6 0 R]",
				"<</Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [20 150 180 170] /P 3 0 R>>")
		}, 1},
		{"form without fields", "table", func(*testing.T) []byte { return doc(" /AcroForm <</DA (/Helv 0 Tf 0 g)>>", stdPage) }, 0},
		{"no newline at the end", "table", func(*testing.T) []byte {
			return bytes.TrimRight(pdftest.Build("1.7", "", pdftest.Minimal...), "\n")
		}, 0},
		{"hybrid", "table", func(*testing.T) []byte { return pdftest.BuildHybrid() }, 0},
		{"mixed", "stream", func(*testing.T) []byte { return pdftest.BuildMixed() }, 0},
	}
	for _, f := range pdftest.Fixtures {
		form := "table"
		if strings.HasPrefix(f.Xref, "stream") {
			form = "stream"
		}
		inputs = append(inputs, input{f.File, form, func(t *testing.T) []byte { return pdftest.Read(t, f.File) }, -1})
	}
	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.build(t)
			before := open(t, in)
			out, p := prepare(t, in, spec())

			again, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), spec())
			if err != nil || !bytes.Equal(again.Update, p.Update) || !bytes.Equal(again.Digest, p.Digest) {
				t.Errorf("a second run gives another update (err %v)", err)
			}
			if forms := pdftest.XrefForms(out); forms[len(forms)-1] != tc.form {
				t.Errorf("cross-reference sections %v, want the last a %s", forms, tc.form)
			}

			after := open(t, out)
			cat := after.Trailer().Key("Root")
			if got, want := after.NumPage(), before.NumPage(); got != want {
				t.Errorf("%d pages, want the %d it had", got, want)
			}
			form := cat.Key("AcroForm")
			if got := form.Key("SigFlags").Int64(); got&3 != 3 {
				t.Errorf("/SigFlags %d, want both bits set", got)
			}
			had := tc.had
			if had < 0 {
				had = before.Trailer().Key("Root").Key("AcroForm").Key("Fields").Len()
			}
			if got := form.Key("Fields").Len(); got != had+1 {
				t.Fatalf("%d fields, want %d and the new one", got, had)
			}
			for i := range had {
				was, is := before.Trailer().Key("Root").Key("AcroForm").Key("Fields").Index(i), form.Key("Fields").Index(i)
				if was.GetPtr() != is.GetPtr() || was.String() != is.String() {
					t.Errorf("field %d changed: %s, was %s", i, is.String(), was.String())
				}
			}
			field := lastField(t, out)
			sig := newest(t, out)
			if field.Key("FT").Name() != "Sig" || field.Key("V").GetPtr() != sig.Dict.GetPtr() || field.Key("Subtype").Name() != "Widget" {
				t.Errorf("new field %s, want a signature field and widget with the signature as its value", field.String())
			}
			if want := fmt.Sprintf("Signature%d", field.GetPtr().GetID()); field.Key("T").Text() != want || sig.Field != want {
				t.Errorf("field named %q (signature in %q), want %q", field.Key("T").Text(), sig.Field, want)
			}
			if got := field.Key("Rect").String(); got != "[0 0 0 0]" || field.Key("F").Int64() != 132 || !field.Key("AP").IsNull() {
				t.Errorf("widget %s, want an invisible, printed and locked one", field.String())
			}
			for _, k := range []string{"Type", "Filter", "SubFilter"} {
				if sig.Dict.Key(k).IsNull() {
					t.Errorf("signature dictionary without /%s: %s", k, sig.Dict.String())
				}
			}
			if !sig.Dict.Key("Reference").IsNull() {
				t.Errorf("an approval signature with /Reference %s", sig.Dict.Key("Reference").String())
			}
			if len(sig.Contents) != reserve || strings.Trim(string(sig.Contents), "\x00") != "" {
				t.Errorf("/Contents of %d bytes, want %d zero bytes", len(sig.Contents), reserve)
			}
			// The widget is on the first page.
			page := after.Page(1).V
			if field.Key("P").GetPtr() != page.GetPtr() {
				t.Errorf("widget /P %v, want the first page %v", field.Key("P").GetPtr(), page.GetPtr())
			}
			annots := page.Key("Annots")
			if n := annots.Len(); n == 0 || annots.Index(n-1).GetPtr() != field.GetPtr() {
				t.Errorf("the page's /Annots %s do not end with the widget", annots.String())
			}
			if n, was := annots.Len(), before.Page(1).V.Key("Annots").Len(); n != was+1 {
				t.Errorf("%d annotations on the page, want the %d it had and the widget", n, was)
			}
			// Before PDF 2.0 the PAdES extension is declared.
			if incr.Version(before, before.Trailer().Key("Root")) < 2 {
				if got := cat.Key("Extensions").Key("ESIC").Key("ExtensionLevel").Int64(); got < 5 {
					t.Errorf("/Extensions %s, want ESIC level 5", cat.Key("Extensions").String())
				}
				if incr.Version(after, cat) < 1.7 {
					t.Errorf("version %v after the update, want 1.7 at least", incr.Version(after, cat))
				}
			} else if !cat.Key("Extensions").Key("ESIC").IsNull() {
				t.Errorf("PDF 2.0 with /Extensions %s", cat.Key("Extensions").String())
			}
			// The catalog keeps what it had.
			was := before.Trailer().Key("Root")
			for _, k := range was.Keys() {
				switch k {
				case "AcroForm", "Extensions", "Version":
					continue
				}
				if a, b := was.Key(k), cat.Key(k); a.GetPtr() != b.GetPtr() || a.Kind() != b.Kind() {
					t.Errorf("catalog /%s is %s, was %s", k, b.String(), a.String())
				}
			}
		})
	}
}

func TestPrepareRefusesASpecWithoutSpaceOrHash(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	for name, edit := range map[string]func(*sigfield.Spec){
		"no reserve":       func(s *sigfield.Spec) { s.Reserve = 0 },
		"negative reserve": func(s *sigfield.Spec) { s.Reserve = -8 },
		"no hash":          func(s *sigfield.Spec) { s.Hash = 0 },
		"hash not linked":  func(s *sigfield.Spec) { s.Hash = crypto.MD4 },
		"unknown hash":     func(s *sigfield.Spec) { s.Hash = crypto.Hash(999) },
	} {
		t.Run(name, func(t *testing.T) {
			s := spec()
			edit(&s)
			noPanic(t, name, func() { refuse(t, in, s, "") })
		})
	}
	t.Run("not a PDF", func(t *testing.T) {
		refuse(t, []byte("hello"), spec(), "")
		refuse(t, nil, spec(), "")
	})
}

func TestSecondSignatureLeavesTheFirstAlone(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	one := sign(t, in, spec())
	two, _ := prepare(t, one, spec())
	if !bytes.HasPrefix(two, one) {
		t.Fatal("earlier bytes rewritten")
	}
	sigs, err := pdfsig.Signatures(open(t, two), int64(len(two)))
	if err != nil || len(sigs) != 2 {
		t.Fatalf("%d signatures (err %v), want 2", len(sigs), err)
	}
	if sigs[0].End() != int64(len(one)) || !bytes.HasPrefix(sigs[0].Contents, []byte("signed:")) {
		t.Errorf("the first signature covers up to %d with contents %.10q, want the first file's %d", sigs[0].End(), sigs[0].Contents, len(one))
	}
	if sigs[0].Field == sigs[1].Field || sigs[0].Field == "" || sigs[1].Field == "" {
		t.Errorf("fields %q and %q, want two names", sigs[0].Field, sigs[1].Field)
	}
	if n := fields(t, two).Len(); n != 2 {
		t.Errorf("%d fields, want 2", n)
	}
	if n := open(t, two).Page(1).V.Key("Annots").Len(); n != 2 {
		t.Errorf("%d annotations, want 2", n)
	}
}

func TestEmbed(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	_, p := prepare(t, in, spec())
	at := p.ContentsAt
	contents := []byte("\x30\x82 a signature, as it were")

	t.Run("writes the contents in hexadecimal at the offset", func(t *testing.T) {
		for _, n := range []int{0, 1, len(contents), reserve} {
			c := bytes.Repeat(contents, 4)[:n]
			u := bytes.Clone(p.Update)
			if err := sigfield.Embed(u, at, reserve, c); err != nil {
				t.Fatalf("%d bytes: %v", n, err)
			}
			want := bytes.Clone(p.Update)
			copy(want[at+1:], hex.EncodeToString(c))
			if !bytes.Equal(u, want) {
				t.Errorf("%d bytes: the update differs from the placeholder overwritten from its start", n)
			}
			out := append(bytes.Clone(in), u...)
			sig := newest(t, out)
			if !bytes.Equal(sig.Contents[:n], c) || strings.Trim(string(sig.Contents[n:]), "\x00") != "" || len(sig.Contents) != reserve {
				t.Errorf("%d bytes: /Contents reads %x", n, sig.Contents)
			}
		}
	})

	filled := bytes.Clone(p.Update)
	if err := sigfield.Embed(filled, at, reserve, contents); err != nil {
		t.Fatal(err)
	}
	// One whose last digit alone is not zero.
	tail := bytes.Clone(p.Update)
	tail[at+2*reserve] = '1'

	refusals := []struct {
		name     string
		update   []byte
		at, res  int
		contents []byte
		tooLarge bool
	}{
		{"one byte too many", p.Update, at, reserve, make([]byte, reserve+1), true},
		{"far too many", p.Update, at, reserve, make([]byte, 10*reserve), true},
		{"one before the offset", p.Update, at - 1, reserve, contents, false},
		{"one after the offset", p.Update, at + 1, reserve, contents, false},
		{"offset of the first digit", p.Update, at + 1, reserve - 1, contents[:8], false},
		{"offset 0", p.Update, 0, reserve, contents, false},
		{"offset of the last byte", p.Update, len(p.Update) - 1, reserve, contents, false},
		{"offset at the end", p.Update, len(p.Update), reserve, contents, false},
		{"offset past the end", p.Update, len(p.Update) + 100, reserve, contents, false},
		{"negative offset", p.Update, -1, reserve, contents, false},
		{"very negative offset", p.Update, math.MinInt, reserve, contents, false},
		{"smaller reserve than was prepared", p.Update, at, reserve - 1, contents[:8], false},
		{"larger reserve than was prepared", p.Update, at, reserve + 1, contents, false},
		{"no reserve", p.Update, at, 0, nil, false},
		{"placeholder already filled", filled, at, reserve, contents, false},
		{"placeholder with a digit at its end", tail, at, reserve, contents, false},
		{"empty update", nil, 0, reserve, contents, false},
		{"update cut short within the placeholder", p.Update[:at+reserve], at, reserve, contents, false},
	}
	// A negative reserve is refused as well; that the error for it is
	// ErrTooLarge ("0 > -1 bytes") is not held against it here.
	for _, res := range []int{-1, -reserve, math.MinInt} {
		u := bytes.Clone(p.Update)
		noPanic(t, "negative reserve", func() {
			if err := sigfield.Embed(u, at, res, nil); err == nil {
				t.Errorf("embedded with a reserve of %d", res)
			}
		})
		if !bytes.Equal(u, p.Update) {
			t.Errorf("reserve %d: the update is changed", res)
		}
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			u := bytes.Clone(tc.update)
			var err error
			noPanic(t, tc.name, func() { err = sigfield.Embed(u, tc.at, tc.res, tc.contents) })
			if err == nil {
				t.Fatal("embedded")
			}
			if errors.Is(err, sigfield.ErrTooLarge) != tc.tooLarge {
				t.Errorf("err = %v; ErrTooLarge wanted: %v", err, tc.tooLarge)
			}
			if !bytes.Equal(u, tc.update) {
				t.Error("the update is changed although Embed failed")
			}
		})
	}
}

// Offset and reserve come back from wherever a pending signature was kept;
// numbers near the limits of int must be refused like any other wrong one.
func TestEmbedRefusesNumbersThatOverflow(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	_, p := prepare(t, in, spec())
	for _, tc := range []struct {
		name    string
		at, res int
	}{
		{"offset MaxInt", math.MaxInt, reserve},
		{"offset MaxInt-1, reserve 1", math.MaxInt - 1, 1},
		{"offset MaxInt less the placeholder", math.MaxInt - 2*reserve - 1, reserve},
		{"reserve MaxInt", p.ContentsAt, math.MaxInt},
		{"reserve half of MaxInt", p.ContentsAt, math.MaxInt / 2},
		{"reserve over half of MaxInt", 0, math.MaxInt/2 + 1},
		{"reserve that wraps to the placeholder's", p.ContentsAt, reserve + math.MaxInt/2 + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := bytes.Clone(p.Update)
			var err error
			noPanic(t, tc.name, func() { err = sigfield.Embed(u, tc.at, tc.res, nil) })
			if err == nil && !t.Failed() {
				t.Error("embedded")
			}
			if !bytes.Equal(u, p.Update) {
				t.Error("the update is changed")
			}
		})
	}
}

// failing is a writer that counts what it is given and can refuse it.
type failing struct {
	bytes.Buffer
	writes int
	err    error
}

func (f *failing) Write(p []byte) (int, error) {
	f.writes++
	if f.err != nil {
		return 0, f.err
	}
	return f.Buffer.Write(p)
}

func TestAppend(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	src := bytes.NewReader(in)
	size := int64(len(in))
	_, p := prepare(t, in, spec())

	t.Run("gives the digest and writes the signed update", func(t *testing.T) {
		var w failing
		var got []byte
		err := sigfield.Append(&w, src, size, spec(), func(digest []byte) ([]byte, error) {
			got = bytes.Clone(digest)
			return []byte("contents"), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, p.Digest) {
			t.Errorf("the callback is given %x, want the digest %x", got, p.Digest)
		}
		want := bytes.Clone(p.Update)
		copy(want[p.ContentsAt+1:], hex.EncodeToString([]byte("contents")))
		if !bytes.Equal(w.Bytes(), want) {
			t.Error("what is written is not the prepared update with the contents in it")
		}
		out := append(bytes.Clone(in), w.Bytes()...)
		if sig := newest(t, out); !bytes.HasPrefix(sig.Contents, []byte("contents")) {
			t.Errorf("/Contents %.20q", sig.Contents)
		}
	})
	t.Run("a failing callback leaves nothing written", func(t *testing.T) {
		var w failing
		boom := errors.New("the key is locked")
		err := sigfield.Append(&w, src, size, spec(), func([]byte) ([]byte, error) { return []byte("partial"), boom })
		if !errors.Is(err, boom) {
			t.Errorf("err = %v, want the callback's", err)
		}
		if w.writes != 0 || w.Len() != 0 {
			t.Errorf("%d writes of %d bytes", w.writes, w.Len())
		}
	})
	t.Run("contents over the reserve leave nothing written", func(t *testing.T) {
		var w failing
		err := sigfield.Append(&w, src, size, spec(), func([]byte) ([]byte, error) { return make([]byte, reserve+1), nil })
		if !errors.Is(err, sigfield.ErrTooLarge) {
			t.Errorf("err = %v, want ErrTooLarge", err)
		}
		if w.writes != 0 {
			t.Errorf("%d writes", w.writes)
		}
	})
	t.Run("a refused document leaves nothing written and the callback uncalled", func(t *testing.T) {
		var w failing
		s := spec()
		s.DocMDP = 7
		called := false
		err := sigfield.Append(&w, src, size, s, func([]byte) ([]byte, error) { called = true; return nil, nil })
		if err == nil || called || w.writes != 0 {
			t.Errorf("err = %v, callback called: %v, %d writes", err, called, w.writes)
		}
	})
	t.Run("the writer's error is returned", func(t *testing.T) {
		w := failing{err: errors.New("disk full")}
		err := sigfield.Append(&w, src, size, spec(), func([]byte) ([]byte, error) { return []byte("x"), nil })
		if !errors.Is(err, w.err) {
			t.Errorf("err = %v, want the writer's", err)
		}
	})
	t.Run("the update is written in one piece", func(t *testing.T) {
		var w failing
		if err := sigfield.Append(&w, src, size, spec(), func([]byte) ([]byte, error) { return []byte("x"), nil }); err != nil {
			t.Fatal(err)
		}
		if w.writes != 1 {
			t.Errorf("%d writes, want 1", w.writes)
		}
	})
}

// textField is the body of a text field with the given /T, as written.
func textField(t string) string {
	return "<</Type /Annot /Subtype /Widget /FT /Tx /T " + t + " /Rect [20 150 180 170] /P 3 0 R>>"
}

func TestNewFieldNameIsNotTaken(t *testing.T) {
	// The objects are 1 to 3 and the fields from 4; the signature is the
	// first new object and its field the second.
	build := func(names ...string) ([]byte, int) {
		form := " /AcroForm <</Fields ["
		var objs []string
		for i, n := range names {
			form += fmt.Sprintf("%d 0 R ", 4+i)
			objs = append(objs, textField(n))
		}
		return doc(form+"]>>", stdPage, objs...), 4 + len(names) + 1
	}
	utf16 := func(s string) string {
		b := []byte{0xfe, 0xff}
		for _, r := range s {
			b = append(b, byte(r>>8), byte(r))
		}
		return "<" + hex.EncodeToString(b) + ">"
	}
	tests := []struct {
		name   string
		prefix string
		taken  func(n int) []string // by the number the field will have
		want   func(n int) string
	}{
		{"free", "Signature", func(n int) []string { return []string{"(Name)"} }, func(n int) string { return fmt.Sprintf("Signature%d", n) }},
		{"taken", "Signature", func(n int) []string { return []string{fmt.Sprintf("(Signature%d)", n)} },
			func(n int) string { return fmt.Sprintf("Signature%d_1", n) }},
		{"taken twice", "Signature", func(n int) []string {
			return []string{fmt.Sprintf("(Signature%d)", n), fmt.Sprintf("(Signature%d_1)", n)}
		}, func(n int) string { return fmt.Sprintf("Signature%d_2", n) }},
		{"taken in UTF-16", "Signature", func(n int) []string { return []string{utf16(fmt.Sprintf("Signature%d", n))} },
			func(n int) string { return fmt.Sprintf("Signature%d_1", n) }},
		{"taken as a hexadecimal string", "Signature", func(n int) []string {
			return []string{"<" + hex.EncodeToString(fmt.Appendf(nil, "Signature%d", n)) + ">"}
		}, func(n int) string { return fmt.Sprintf("Signature%d_1", n) }},
		{"other prefix", "DocTimeStamp", func(n int) []string { return []string{fmt.Sprintf("(Signature%d)", n)} },
			func(n int) string { return fmt.Sprintf("DocTimeStamp%d", n) }},
		{"no prefix", "", func(n int) []string { return []string{fmt.Sprintf("(%d)", n)} }, func(n int) string { return fmt.Sprintf("%d_1", n) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, n := build(tc.taken(0)...)
			in, n := build(tc.taken(n)...)
			s := spec()
			s.FieldPrefix = tc.prefix
			out, _ := prepare(t, in, s)
			f := lastField(t, out)
			if int(f.GetPtr().GetID()) != n {
				t.Fatalf("the field is object %d; the test expects %d", f.GetPtr().GetID(), n)
			}
			if got, want := f.Key("T").Text(), tc.want(n); got != want {
				t.Errorf("field named %q, want %q", got, want)
			}
			seen := map[string]int{}
			all := fields(t, out)
			for i := range all.Len() {
				seen[all.Index(i).Key("T").Text()]++
			}
			for name, count := range seen {
				if count > 1 {
					t.Errorf("%d fields named %q", count, name)
				}
			}
		})
	}
	t.Run("all hundred taken", func(t *testing.T) {
		_, n := build(make([]string, 100)...)
		names := []string{fmt.Sprintf("(Signature%d)", n)}
		for i := 1; i < 100; i++ {
			names = append(names, fmt.Sprintf("(Signature%d_%d)", n, i))
		}
		in, _ := build(names...)
		refuse(t, in, spec(), "name")
	})
}

// nested is a document whose form has a field Group with the empty
// signature field Approver (object 5) under it.
func nested(kid string) []byte {
	return doc(" /AcroForm <</Fields [4 0 R]>>", stdPage+" /Annots [5 0 R]",
		"<</T (Group) /Kids [5 0 R]>>", kid)
}

const nestedKid = "<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Parent 4 0 R /Rect [20 20 180 80] /P 3 0 R /F 4>>"

func TestFieldNamesANewField(t *testing.T) {
	in := pdftest.BuildSigField(pdftest.SigField...)
	s := spec()
	s.Field = "Witness"
	out, _ := prepare(t, in, s)
	f := lastField(t, out)
	if f.Key("T").Text() != "Witness" || fields(t, out).Len() != 3 {
		t.Errorf("fields %s, want a third named Witness", fields(t, out).String())
	}
	if sig := newest(t, out); sig.Field != "Witness" {
		t.Errorf("signature in field %q", sig.Field)
	}
	if !fields(t, out).Index(0).Key("V").IsNull() {
		t.Error("the empty field Approver has a value now")
	}

	t.Run("no form yet", func(t *testing.T) {
		s := spec()
		s.Field = "First"
		out, _ := prepare(t, pdftest.Build("1.7", "", pdftest.Minimal...), s)
		if got := lastField(t, out).Key("T").Text(); got != "First" {
			t.Errorf("field named %q", got)
		}
	})
	t.Run("a period in the name", func(t *testing.T) {
		for _, name := range []string{"Group.New", ".New", "New.", "."} {
			s := spec()
			s.Field = name
			refuse(t, in, s, "period")
		}
	})
	t.Run("a name under an existing group", func(t *testing.T) {
		s := spec()
		s.Field = "Group.Witness"
		refuse(t, nested(nestedKid), s, "period")
	})
	t.Run("characters with a meaning in PDF syntax", func(t *testing.T) {
		for _, name := range []string{"a(b", "a)b", `a\b`, "a b", "<x>", "a/b", "tab\tname", "100%"} {
			s := spec()
			s.Field = name
			out, _ := prepare(t, in, s)
			if got := lastField(t, out).Key("T").Text(); got != name {
				t.Errorf("field named %q, want %q", got, name)
			}
		}
	})
}

// A name beyond ASCII is written so that a reader gets the same name back,
// and so that the field is found by it again.
func TestFieldNameBeyondASCII(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	for _, name := range []string{"Zoë", "Unterschrift Müller", "署名", "Ω"} {
		t.Run(name, func(t *testing.T) {
			s := spec()
			s.Field = name
			out := sign(t, in, s)
			if got := lastField(t, out).Key("T").Text(); got != name {
				t.Errorf("field named %q, want %q", got, name)
			}
			if got := newest(t, out).Field; got != name {
				t.Errorf("signature in field %q, want %q", got, name)
			}
			_, err := sigfield.Prepare(bytes.NewReader(out), int64(len(out)), s)
			if !errors.Is(err, sigfield.ErrFieldSigned) {
				t.Errorf("signing the field again: err = %v, want ErrFieldSigned", err)
			}
		})
	}
}

func TestFieldNamesAnExistingField(t *testing.T) {
	utf16Zoe := "<feff005a006f00eb>"
	tests := []struct {
		name   string
		in     []byte
		field  string
		object uint32 // the field's
		nf, na int    // fields and annotations the document has
	}{
		{"merged with its widget", pdftest.BuildSigField(pdftest.SigField...), "Approver", 4, 2, 2},
		{"with a widget kid", pdftest.BuildSigField(pdftest.SplitSigField...), "Approver", 4, 2, 2},
		{"nested", nested(nestedKid), "Group.Approver", 5, 1, 1},
		{"type inherited", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage+" /Annots [5 0 R]",
			"<</T (Group) /FT /Sig /Kids [5 0 R 6 0 R]>>",
			"<</Type /Annot /Subtype /Widget /T (Approver) /Parent 4 0 R /Rect [20 20 180 80] /P 3 0 R>>",
			"<</Type /Annot /Subtype /Widget /T (Witness) /Parent 4 0 R /Rect [20 90 180 150] /P 3 0 R>>"), "Group.Witness", 6, 1, 1},
		{"named in UTF-16", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage+" /Annots [4 0 R]",
			"<</Type /Annot /Subtype /Widget /FT /Sig /T "+utf16Zoe+" /Rect [20 20 180 80] /P 3 0 R>>"), "Zoë", 4, 1, 1},
		{"in a form that is an object", doc(" /AcroForm 5 0 R", stdPage+" /Annots [4 0 R]",
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [20 20 180 80] /P 3 0 R>>",
			"<</Fields [4 0 R] /SigFlags 3>>"), "Approver", 4, 1, 1},
		{"without a widget's entries", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (Approver)>>"), "Approver", 4, 1, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := open(t, tc.in)
			s := spec()
			s.Field = tc.field
			out, p := prepare(t, tc.in, s)
			sig := newest(t, out)
			if sig.Field != tc.field {
				t.Errorf("signature in field %q, want %q", sig.Field, tc.field)
			}
			after := open(t, out)
			if n := fields(t, out).Len(); n != tc.nf {
				t.Errorf("%d fields, want the %d it had", n, tc.nf)
			}
			if n := after.Page(1).V.Key("Annots").Len(); n != tc.na {
				t.Errorf("%d annotations, want the %d it had", n, tc.na)
			}
			if bytes.Contains(p.Update, []byte("\n3 0 obj\n")) || bytes.HasPrefix(p.Update, []byte("3 0 obj\n")) {
				t.Error("the page is rewritten for a field that has its place")
			}
			if got := root(t, out).Key("AcroForm").Key("SigFlags").Int64(); got != 3 {
				t.Errorf("/SigFlags %d, want 3", got)
			}
			// The field is the object it was, with the value added.
			find := func(r *pdf.Reader) pdf.Value {
				var found pdf.Value
				var walk func(kids pdf.Value, depth int)
				walk = func(kids pdf.Value, depth int) {
					for i := range kids.Len() {
						if k := kids.Index(i); k.GetPtr().GetID() == tc.object {
							found = k
						} else if depth < 4 {
							walk(k.Key("Kids"), depth+1)
						}
					}
				}
				walk(r.Trailer().Key("Root").Key("AcroForm").Key("Fields"), 0)
				return found
			}
			was, is := find(before), find(after)
			if is.Key("V").GetPtr() != sig.Dict.GetPtr() {
				t.Fatalf("field %s, want the signature as its /V", is.String())
			}
			for _, k := range was.Keys() {
				if a, b := was.Key(k), is.Key(k); a.GetPtr() != b.GetPtr() || a.Kind() != b.Kind() || (k != "Parent" && k != "P" && k != "Kids" && a.String() != b.String()) {
					t.Errorf("field /%s is %s, was %s", k, b.String(), a.String())
				}
			}
			if got, want := len(is.Keys()), len(was.Keys())+1; got != want {
				t.Errorf("field has %d entries %v, want the %d it had and /V", got, is.Keys(), want-1)
			}

			// Signed, it is not signed again.
			filled := bytes.Clone(p.Update)
			if err := sigfield.Embed(filled, p.ContentsAt, p.Reserve, []byte("signature")); err != nil {
				t.Fatal(err)
			}
			signed := append(bytes.Clone(tc.in), filled...)
			err := refuse(t, signed, s, tc.field)
			if !errors.Is(err, sigfield.ErrFieldSigned) {
				t.Errorf("signing the signed field: err = %v, want ErrFieldSigned", err)
			}
			// Another signature finds a new field.
			again, _ := prepare(t, signed, spec())
			if n := fields(t, again).Len(); n != tc.nf+1 {
				t.Errorf("%d fields after a second signature, want %d", n, tc.nf+1)
			}
		})
	}
}

func TestFieldThatCannotBeSigned(t *testing.T) {
	widget := "<</Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [20 20 180 80] /P 3 0 R>>"
	tests := []struct {
		name  string
		in    []byte
		field string
		want  string
	}{
		{"a text field", pdftest.BuildSigField(pdftest.SigField...), "Name", "not a signature field"},
		{"a group of fields", nested(nestedKid), "Group", "not a signature field"},
		{"a field without a type", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</T (Approver)>>"), "Approver", "not a signature field"},
		{"a field written in the array of fields", doc(" /AcroForm <</Fields [<</FT /Sig /T (Approver)>>]>>", stdPage), "Approver", "indirect"},
		{"a field with two widgets", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</FT /Sig /T (Approver) /Kids [5 0 R 6 0 R]>>", widget, widget), "Approver", "one widget"},
		{"a field with no widget among its kids", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</FT /Sig /T (Approver) /Kids []>>"), "Approver", "one widget"},
		{"a field whose kids are not an array", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</FT /Sig /T (Approver) /Kids 5 0 R>>", widget), "Approver", "one widget"},
		{"a field whose widget is written in it", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</FT /Sig /T (Approver) /Kids [<</Type /Annot /Subtype /Widget /Rect [20 20 180 80]>>]>>"), "Approver", "indirect"},
		{"a field with a value that is not a signature", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</FT /Sig /T (Approver) /V (soon)>>"), "Approver", "already signed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := spec()
			s.Field = tc.field
			refuse(t, tc.in, s, tc.want)
		})
	}
	t.Run("a signed field", func(t *testing.T) {
		in := doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</FT /Sig /T (Approver) /V 5 0 R>>", "<</Type /Sig /Contents <00> /ByteRange [0 1 2 3]>>")
		s := spec()
		s.Field = "Approver"
		if err := refuse(t, in, s, "Approver"); !errors.Is(err, sigfield.ErrFieldSigned) {
			t.Errorf("err = %v, want ErrFieldSigned", err)
		}
	})
}

func TestFormEntriesSurvive(t *testing.T) {
	font := "<</Type /Font /Subtype /Type1 /BaseFont /Helvetica>>"
	tests := []struct {
		name    string
		catalog string
		objs    []string
		flags   int64
	}{
		{"direct entries", " /AcroForm <</Fields [] /DA (/Helv 0 Tf 0 g) /DR <</Font <</Helv 4 0 R>>>> /SigFlags 1 /NeedAppearances false /Q 2 /CO [4 0 R]>>",
			[]string{font}, 3},
		{"referenced entries", " /AcroForm <</Fields [] /DA 5 0 R /DR 6 0 R /SigFlags 2>>",
			[]string{font, "(/Helv 0 Tf 0 g)", "<</Font <</Helv 4 0 R>>>>"}, 3},
		{"a form that is an object", " /AcroForm 5 0 R",
			[]string{font, "<</Fields [] /DA (/Helv 0 Tf 0 g) /DR <</Font <</Helv 4 0 R>>>> /SigFlags 1>>"}, 3},
		{"a form that is an object, with referenced entries", " /AcroForm 5 0 R",
			[]string{font, "<</Fields 8 0 R /DA 6 0 R /DR 7 0 R>>", "(/Helv 0 Tf 0 g)", "<</Font <</Helv 4 0 R>>>>", "[]"}, 3},
		{"flags beyond the two", " /AcroForm <</Fields [] /SigFlags 5 /DA (/Helv 0 Tf 0 g)>>", nil, 7},
		{"flags set already", " /AcroForm <</Fields [] /SigFlags 3 /DA (/Helv 0 Tf 0 g)>>", nil, 3},
		{"XFA and a binary string", " /AcroForm <</Fields [] /XFA [(template) 4 0 R] /DA <00ff28295c> /Odd#20Key /A#2FB>>",
			[]string{"<</Length 3>>\nstream\nxfa\nendstream"}, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := doc(tc.catalog, stdPage, tc.objs...)
			was := root(t, in).Key("AcroForm")
			out, _ := prepare(t, in, spec())
			is := root(t, out).Key("AcroForm")
			if got := is.Key("SigFlags").Int64(); got != tc.flags {
				t.Errorf("/SigFlags %d, want %d", got, tc.flags)
			}
			if was.GetPtr() != is.GetPtr() {
				t.Errorf("the form is object %v, was %v", is.GetPtr(), was.GetPtr())
			}
			for _, k := range was.Keys() {
				if k == "SigFlags" || k == "Fields" {
					continue
				}
				a, b := was.Key(k), is.Key(k)
				if a.GetPtr() != b.GetPtr() && a.GetPtr() != was.GetPtr() {
					t.Errorf("/%s is object %v, was %v", k, b.GetPtr(), a.GetPtr())
				}
				if a.Kind() != b.Kind() || a.String() != b.String() || (a.Kind() == pdf.String && a.RawString() != b.RawString()) {
					t.Errorf("/%s is %s, was %s", k, b.String(), a.String())
				}
			}
			if got, want := len(is.Keys()), len(was.Keys()); got != want && !(was.Key("SigFlags").IsNull() && got == want+1) {
				t.Errorf("the form has entries %v, had %v", is.Keys(), was.Keys())
			}
			if a, b := was.Key("Fields").GetPtr(), is.Key("Fields").GetPtr(); a != was.GetPtr() && a != b {
				t.Errorf("/Fields is object %v, was %v", b, a)
			}
			if n := is.Key("Fields").Len(); n != 1 {
				t.Errorf("%d fields, want 1", n)
			}
		})
	}
}

// A form that is not what it should be is refused, or read as if the wrong
// entry were not there; either way what is written is a sound file.
func TestMalformedForm(t *testing.T) {
	for name, form := range map[string]string{
		"form a number":    " /AcroForm 7",
		"form an array":    " /AcroForm []",
		"form a name":      " /AcroForm /None",
		"fields a number":  " /AcroForm <</Fields 5>>",
		"fields a bool":    " /AcroForm <</Fields true>>",
		"fields a name":    " /AcroForm <</Fields /None>>",
		"fields a string":  " /AcroForm <</Fields (abc)>>",
		"fields a dict":    " /AcroForm <</Fields <</A 1>>>>",
		"fields a real":    " /AcroForm <</Fields 1.5>>",
		"flags a name":     " /AcroForm <</Fields [] /SigFlags /Three>>",
		"fields of nulls":  " /AcroForm <</Fields [null null 99 0 R]>>",
		"fields of scraps": " /AcroForm <</Fields [1 (two) /three [4]]>>",
	} {
		if strings.HasPrefix(name, "fields a") {
			// See TestFieldsThatAreNoArray.
			continue
		}
		t.Run(name, func(t *testing.T) {
			in := doc(form, stdPage)
			noPanic(t, name, func() {
				p, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), spec())
				if err != nil {
					return
				}
				verify(t, in, p, spec())
			})
		})
	}
}

func TestFieldsThatAreNoArray(t *testing.T) {
	for name, form := range map[string]string{
		"a number": " /AcroForm <</Fields 5>>",
		"a name":   " /AcroForm <</Fields /None>>",
		"a bool":   " /AcroForm <</Fields true>>",
		"a string": " /AcroForm <</Fields (abc)>>",
		"a dict":   " /AcroForm <</Fields <</A 1>>>>",
		"a real":   " /AcroForm <</Fields 1.5>>",
	} {
		t.Run(name, func(t *testing.T) {
			in := doc(form, stdPage)
			noPanic(t, name, func() {
				p, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), spec())
				if err != nil {
					return // refused, which is fine
				}
				out := verify(t, in, p, spec())
				f := fields(t, out)
				if f.Kind() != pdf.Array || f.Len() != 1 || f.Index(0).Key("FT").Name() != "Sig" {
					t.Errorf("/Fields %s, want the new field alone", f.String())
				}
			})
		})
	}
}

func TestCertification(t *testing.T) {
	plain := pdftest.Build("1.7", "", pdftest.Minimal...)
	for perm := 1; perm <= 3; perm++ {
		t.Run(fmt.Sprintf("P %d", perm), func(t *testing.T) {
			s := spec()
			s.DocMDP = perm
			out, _ := prepare(t, plain, s)
			cat := root(t, out)
			sig := newest(t, out)
			if cat.Key("Perms").Key("DocMDP").GetPtr() != sig.Dict.GetPtr() {
				t.Errorf("/Perms %s, want /DocMDP the signature %v", cat.Key("Perms").String(), sig.Dict.GetPtr())
			}
			refs := sig.Dict.Key("Reference")
			if refs.Kind() != pdf.Array || refs.Len() != 1 {
				t.Fatalf("/Reference %s, want one", refs.String())
			}
			ref := refs.Index(0)
			params := ref.Key("TransformParams")
			if ref.Key("Type").Name() != "SigRef" || ref.Key("TransformMethod").Name() != "DocMDP" ||
				params.Key("Type").Name() != "TransformParams" || params.Key("P").Int64() != int64(perm) || params.Key("V").Name() != "1.2" {
				t.Errorf("/Reference %s", ref.String())
			}
			if got := sigfield.DocMDP(cat); got != perm {
				t.Errorf("DocMDP reads %d, want %d", got, perm)
			}
			if signed, err := sigfield.HasSignatures(cat); !signed || err != nil {
				t.Errorf("HasSignatures = %v, %v for the certified document", signed, err)
			}
		})
	}
	t.Run("without, nothing of it is written", func(t *testing.T) {
		out, _ := prepare(t, plain, spec())
		cat := root(t, out)
		if !cat.Key("Perms").IsNull() || sigfield.DocMDP(cat) != 0 {
			t.Errorf("/Perms %s on an approval signature", cat.Key("Perms").String())
		}
	})
	t.Run("out of range", func(t *testing.T) {
		for _, perm := range []int{-1, 4, 100, math.MinInt, math.MaxInt} {
			s := spec()
			s.DocMDP = perm
			refuse(t, plain, s, "DocMDP")
		}
	})
	t.Run("other permissions are kept", func(t *testing.T) {
		ur := "<</Type /Sig /Filter /Adobe.PPKLite /Contents <00>>>"
		for name, in := range map[string][]byte{
			"direct":           doc(" /Perms <</UR3 4 0 R /Other (x)>>", stdPage, ur),
			"an object":        doc(" /Perms 5 0 R", stdPage, ur, "<</UR3 4 0 R /Other (x)>>"),
			"with an old mark": doc(" /Perms <</UR3 4 0 R /Other (x) /DocMDP null>>", stdPage, ur),
		} {
			t.Run(name, func(t *testing.T) {
				s := spec()
				s.DocMDP = 2
				out, _ := prepare(t, in, s)
				perms := root(t, out).Key("Perms")
				if perms.Key("UR3").GetPtr().GetID() != 4 || perms.Key("Other").Text() != "x" || len(perms.Keys()) != 3 {
					t.Errorf("/Perms %s, want /UR3 4 0 R and /Other kept beside /DocMDP", perms.String())
				}
				if perms.Key("DocMDP").GetPtr() != newest(t, out).Dict.GetPtr() {
					t.Errorf("/Perms /DocMDP %v is not the signature", perms.Key("DocMDP").GetPtr())
				}
			})
		}
	})
	t.Run("refused when a signature exists", func(t *testing.T) {
		signed := sign(t, plain, spec())
		for perm := 1; perm <= 3; perm++ {
			s := spec()
			s.DocMDP = perm
			refuse(t, signed, s, "first")
		}
		// An approval signature is still added.
		prepare(t, signed, spec())
	})
	t.Run("refused after a certification", func(t *testing.T) {
		s := spec()
		s.DocMDP = 2
		certified := sign(t, plain, s)
		refuse(t, certified, s, "first")
	})
	t.Run("an empty signature field is no signature", func(t *testing.T) {
		s := spec()
		s.DocMDP = 1
		in := pdftest.BuildSigField(pdftest.SigField...)
		prepare(t, in, s)
		s.Field = "Approver"
		out, _ := prepare(t, in, s)
		if got := sigfield.DocMDP(root(t, out)); got != 1 {
			t.Errorf("DocMDP reads %d, want 1", got)
		}
	})
}

func TestHasSignatures(t *testing.T) {
	sig := "<</Type /Sig /Contents <00> /ByteRange [0 1 2 3]>>"
	tests := []struct {
		name string
		in   []byte
		want bool // or, when false, "cannot tell": see broken below
	}{
		{"no form", doc("", stdPage), false},
		{"no fields", doc(" /AcroForm <<>>", stdPage), false},
		{"fields not an array", doc(" /AcroForm <</Fields 4 0 R>>", stdPage, "<</FT /Sig /V 5 0 R>>", sig), false},
		{"form not a dictionary", doc(" /AcroForm [4 0 R]", stdPage, "<</FT /Sig /V 5 0 R>>", sig), false},
		{"an empty signature field", pdftest.BuildSigField(pdftest.SigField...), false},
		{"a signed field", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /V 5 0 R>>", sig), true},
		{"a signature written in the field", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /V "+sig+">>"), true},
		{"a field written in the array", doc(" /AcroForm <</Fields [<</FT /Sig /T (A) /V 4 0 R>>]>>", stdPage, sig), true},
		{"a signed field after others", doc(" /AcroForm <</Fields [4 0 R 5 0 R 6 0 R]>>", stdPage,
			textField("(Name)"), "<</FT /Sig /T (Empty)>>", "<</FT /Sig /T (A) /V 7 0 R>>", sig), true},
		{"nested", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</T (Group) /Kids [5 0 R]>>",
			"<</T (Sub) /Parent 4 0 R /Kids [6 0 R]>>", "<</FT /Sig /T (A) /Parent 5 0 R /V 7 0 R>>", sig), true},
		{"type inherited", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</T (Group) /FT /Sig /Kids [5 0 R]>>",
			"<</T (A) /Parent 4 0 R /V 6 0 R>>", sig), true},
		{"kids an object of their own", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</T (Group) /Kids 5 0 R>>",
			"[6 0 R]", "<</FT /Sig /T (A) /Parent 4 0 R /V 7 0 R>>", sig), true},
		{"a text field with a dictionary for a value", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Tx /T (A) /V 5 0 R>>", sig), false},
		{"a value that is a string", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /V (later)>>"), false},
		{"a value that does not exist", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /V 99 0 R>>"), false},
		{"a field that lists itself, kids an object", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /Kids 5 0 R>>", "[4 0 R]"), false},
		{"a field that lists itself", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /Kids [4 0 R]>>"), false},
		{"two fields that list each other", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</T (A) /Kids [5 0 R]>>", "<</T (B) /Kids [4 0 R]>>"), false},
		{"a field listed twice", doc(" /AcroForm <</Fields [4 0 R 4 0 R 4 0 R]>>", stdPage, "<</FT /Sig /T (A)>>"), false},
		{"a signed field in a loop", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage,
			"<</T (A) /Kids [5 0 R 6 0 R]>>", "<</T (B) /Kids [4 0 R]>>", "<</FT /Sig /T (C) /V 7 0 R>>", sig), true},
		{"a signed field that lists itself", doc(" /AcroForm <</Fields [4 0 R]>>", stdPage, "<</FT /Sig /T (A) /V 5 0 R /Kids [4 0 R]>>", sig), true},
	}
	// A field that lists itself in kids written in it cannot be told from
	// a kid written there, so the walk ends at its depth limit: an error,
	// not "no signatures".
	broken := map[string]bool{"a field that lists itself": true}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got bool
			var err error
			noPanic(t, tc.name, func() { got, err = sigfield.HasSignatures(root(t, tc.in)) })
			if got != tc.want || (err != nil) != broken[tc.name] {
				t.Errorf("HasSignatures = %v, %v; want %v, error %v", got, err, tc.want, broken[tc.name])
			}
		})
	}
	t.Run("a wide tree is walked to its end or given up", func(t *testing.T) {
		// 300 fields, each listing all the others: no hang.
		var kids strings.Builder
		for i := range 300 {
			fmt.Fprintf(&kids, "%d 0 R ", 4+i)
		}
		objs := make([]string, 300)
		for i := range objs {
			objs[i] = "<</T (F) /Kids [" + kids.String() + "]>>"
		}
		in := doc(" /AcroForm <</Fields ["+kids.String()+"]>>", stdPage, objs...)
		if signed, _ := sigfield.HasSignatures(root(t, in)); signed {
			t.Error("a signature found where there is none")
		}
	})
}

// A field tree that cannot be walked to its end hides nothing: a signed
// field may come after the broken one, so the answer is an error, never
// "no signatures".
func TestHasSignaturesBehindABrokenField(t *testing.T) {
	sig := "<</Type /Sig /Contents <00> /ByteRange [0 1 2 3]>>"
	in := doc(" /AcroForm <</Fields [4 0 R 5 0 R]>>", stdPage,
		"<</T (Loop) /Kids [4 0 R]>>", "<</FT /Sig /T (A) /V 6 0 R>>", sig)
	if signed, err := sigfield.HasSignatures(root(t, in)); !signed && err == nil {
		t.Error("HasSignatures is false without an error: the signed field A comes after one that lists itself")
	}
	s := spec()
	s.DocMDP = 1
	if p, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), s); err == nil {
		t.Errorf("a certification of %d bytes is prepared for a file that has a signature", len(p.Update))
	}
}

func TestDocMDPRead(t *testing.T) {
	ref := func(method, params string) string {
		return "<</Type /SigRef /TransformMethod /" + method + " /TransformParams " + params + ">>"
	}
	tests := []struct {
		name  string
		perms string
		objs  []string
		want  int
	}{
		{"no permissions", "", nil, 0},
		{"permissions without a certification", " /Perms <</UR3 4 0 R>>", []string{"<</Type /Sig>>"}, 0},
		{"P 1", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [" + ref("DocMDP", "<</P 1 /V /1.2>>") + "]>>"}, 1},
		{"P 2", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [" + ref("DocMDP", "<</P 2 /V /1.2>>") + "]>>"}, 2},
		{"P 3", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [" + ref("DocMDP", "<</P 3 /V /1.2>>") + "]>>"}, 3},
		{"no P means 2", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [" + ref("DocMDP", "<</V /1.2>>") + "]>>"}, 2},
		{"no parameters means 2", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [<</TransformMethod /DocMDP>>]>>"}, 2},
		{"after a field lock", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [" +
			ref("FieldMDP", "<</Action /All /P 3>>") + " " + ref("DocMDP", "<</P 1>>") + "]>>"}, 1},
		{"only a field lock", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference [" + ref("FieldMDP", "<</Action /All>>") + "]>>"}, 0},
		{"references and parameters objects of their own", " /Perms 5 0 R", []string{
			"<</Type /Sig /Reference 6 0 R>>", "<</DocMDP 4 0 R>>", "[7 0 R]", ref("DocMDP", "8 0 R"), "<</P 1>>"}, 1},
		{"no references", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig>>"}, 0},
		{"references not an array", " /Perms <</DocMDP 4 0 R>>", []string{"<</Type /Sig /Reference 7>>"}, 0},
		{"the signature missing", " /Perms <</DocMDP 99 0 R>>", nil, 0},
		{"the signature a string", " /Perms <</DocMDP (yes)>>", nil, 0},
		{"permissions not a dictionary", " /Perms [4 0 R]", []string{"<</Type /Sig>>"}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := doc(tc.perms, stdPage, tc.objs...)
			var got int
			noPanic(t, tc.name, func() { got = sigfield.DocMDP(root(t, in)) })
			if got != tc.want {
				t.Errorf("DocMDP = %d, want %d", got, tc.want)
			}
		})
	}
}

// lockDoc is a document with the empty signature field Approver, which has
// the lock given, and the text field Name.
func lockDoc(lock string, objs ...string) []byte {
	all := append([]string{
		"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [20 20 180 80] /P 3 0 R /Lock " + lock + ">>",
		textField("(Name)"),
	}, objs...)
	return doc(" /AcroForm <</Fields [4 0 R 5 0 R]>>", stdPage+" /Annots [4 0 R 5 0 R]", all...)
}

func TestLockBecomesAFieldMDPReference(t *testing.T) {
	tests := []struct {
		name   string
		lock   string
		objs   []string
		action string
		fields []string
		p      int64
	}{
		{"all", "<</Type /SigFieldLock /Action /All>>", nil, "All", nil, 0},
		{"all, fields ignored", "<</Type /SigFieldLock /Action /All /Fields [(Name)]>>", nil, "All", nil, 0},
		{"include", "<</Type /SigFieldLock /Action /Include /Fields [(Name) (Approver)]>>", nil, "Include", []string{"Name", "Approver"}, 0},
		{"exclude", "<</Type /SigFieldLock /Action /Exclude /Fields [(Name)]>>", nil, "Exclude", []string{"Name"}, 0},
		{"include none", "<</Action /Include /Fields []>>", nil, "Include", []string{}, 0},
		{"the lock an object", "6 0 R", []string{"<</Type /SigFieldLock /Action /Include /Fields [(Name)]>>"}, "Include", []string{"Name"}, 0},
		{"the fields an object", "<</Action /Exclude /Fields 6 0 R>>", []string{"[(Name) (Approver)]"}, "Exclude", []string{"Name", "Approver"}, 0},
		{"lock and fields objects", "6 0 R", []string{"<</Action /Include /Fields 7 0 R>>", "[(Name)]"}, "Include", []string{"Name"}, 0},
		{"with a permission", "<</Action /All /P 2>>", nil, "All", nil, 2},
		{"with a permission out of range", "<</Action /All /P 9>>", nil, "All", nil, 0},
		{"names with odd bytes", "<</Action /Include /Fields [(a\\(b\\)) <feff00e9> (x y)]>>", nil, "Include", []string{"a(b)", "é", "x y"}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := lockDoc(tc.lock, tc.objs...)
			s := spec()
			s.Field = "Approver"
			out, _ := prepare(t, in, s)
			sig := newest(t, out)
			refs := sig.Dict.Key("Reference")
			if refs.Kind() != pdf.Array || refs.Len() != 1 {
				t.Fatalf("/Reference %s, want one", refs.String())
			}
			ref := refs.Index(0)
			params := ref.Key("TransformParams")
			if ref.Key("Type").Name() != "SigRef" || ref.Key("TransformMethod").Name() != "FieldMDP" ||
				params.Key("Type").Name() != "TransformParams" || params.Key("V").Name() != "1.2" {
				t.Errorf("/Reference %s", ref.String())
			}
			if got := params.Key("Action").Name(); got != tc.action {
				t.Errorf("/Action %q, want %q", got, tc.action)
			}
			if ref.Key("Data").GetPtr() != root(t, out).GetPtr() || ref.Key("Data").Key("Type").Name() != "Catalog" {
				t.Errorf("/Data %v, want the catalog", ref.Key("Data").GetPtr())
			}
			fs := params.Key("Fields")
			if tc.fields == nil {
				if !fs.IsNull() {
					t.Errorf("/Fields %s, want none", fs.String())
				}
			} else {
				if fs.Kind() != pdf.Array || fs.Len() != len(tc.fields) {
					t.Fatalf("/Fields %s, want %q", fs.String(), tc.fields)
				}
				for i, want := range tc.fields {
					if got := fs.Index(i).Text(); got != want {
						t.Errorf("/Fields [%d] %q, want %q", i, got, want)
					}
				}
			}
			if got := params.Key("P").Int64(); got != tc.p {
				t.Errorf("/P %d, want %d", got, tc.p)
			}
			// The field keeps its lock.
			if f := fields(t, out).Index(0); f.Key("Lock").Key("Action").Name() != tc.action {
				t.Errorf("the signed field's /Lock is %s", f.Key("Lock").String())
			}
		})
	}
	t.Run("after the certification's reference", func(t *testing.T) {
		in := lockDoc("<</Action /All>>")
		s := spec()
		s.Field, s.DocMDP = "Approver", 2
		out, _ := prepare(t, in, s)
		refs := newest(t, out).Dict.Key("Reference")
		if refs.Len() != 2 || refs.Index(0).Key("TransformMethod").Name() != "DocMDP" || refs.Index(1).Key("TransformMethod").Name() != "FieldMDP" {
			t.Errorf("/Reference %s, want DocMDP then FieldMDP", refs.String())
		}
		if got := sigfield.DocMDP(root(t, out)); got != 2 {
			t.Errorf("DocMDP reads %d, want 2", got)
		}
	})
	t.Run("a new field takes no lock", func(t *testing.T) {
		out, _ := prepare(t, lockDoc("<</Action /All>>"), spec())
		if refs := newest(t, out).Dict.Key("Reference"); !refs.IsNull() {
			t.Errorf("/Reference %s", refs.String())
		}
	})
}

func TestMalformedLockIsRefused(t *testing.T) {
	for name, lock := range map[string]string{
		"a number":                 "7",
		"an array":                 "[/All]",
		"a name":                   "/All",
		"a string":                 "(All)",
		"no action":                "<</Type /SigFieldLock>>",
		"unknown action":           "<</Action /Some>>",
		"action in lower case":     "<</Action /all>>",
		"action a string":          "<</Action (All)>>",
		"include without fields":   "<</Action /Include>>",
		"exclude without fields":   "<</Action /Exclude>>",
		"fields a string":          "<</Action /Include /Fields (Name)>>",
		"fields a dictionary":      "<</Action /Include /Fields <</Name true>>>>",
		"fields that do not exist": "<</Action /Include /Fields 99 0 R>>",
	} {
		t.Run(name, func(t *testing.T) {
			s := spec()
			s.Field = "Approver"
			err := refuse(t, lockDoc(lock), s, "Lock")
			if !strings.Contains(err.Error(), "Approver") {
				t.Errorf("err = %v, want it to name the field", err)
			}
		})
	}
}

// Whatever a lock's /Fields hold is copied into the signature dictionary
// ahead of /Contents; the placeholder is still the signature's own.
func TestLockFieldsCannotPoseAsTheContents(t *testing.T) {
	for name, lock := range map[string]string{
		"a short string": "<</Action /Include /Fields [<</Contents (x)>>]>>",
		"a placeholder of the same size": "<</Action /Include /Fields [<</Contents <" +
			strings.Repeat("00", reserve) + ">>>]>>",
	} {
		t.Run(name, func(t *testing.T) {
			in := lockDoc(lock)
			s := spec()
			s.Field = "Approver"
			p, err := sigfield.Prepare(bytes.NewReader(in), int64(len(in)), s)
			if err != nil {
				return // refused, which is fine: the names of fields are strings
			}
			out := verify(t, in, p, s)
			u := bytes.Clone(p.Update)
			if err := sigfield.Embed(u, p.ContentsAt, p.Reserve, []byte("signature")); err != nil {
				t.Fatalf("embed: %v", err)
			}
			out = append(out[:len(in)], u...)
			if sig := newest(t, out); !bytes.HasPrefix(sig.Contents, []byte("signature")) {
				t.Errorf("the signature's /Contents read %.20q", sig.Contents)
			}
		})
	}
}

func TestSeedAndCheck(t *testing.T) {
	in := pdftest.BuildSigField(pdftest.SigField...)
	t.Run("seed is called for an existing field only", func(t *testing.T) {
		for field, want := range map[string]int{"": 0, "Witness": 0, "Approver": 1} {
			calls := 0
			s := spec()
			s.Field = field
			s.Seed = func(f pdf.Value, sp *sigfield.Spec) error {
				calls++
				if f.Key("T").Text() != "Approver" || f.GetPtr().GetID() != 4 {
					t.Errorf("seed is given %s", f.String())
				}
				if sp.Field != field || sp.Reserve != reserve {
					t.Errorf("seed is given the spec %+v", *sp)
				}
				return nil
			}
			prepare(t, in, s)
			if calls != want {
				t.Errorf("field %q: %d calls of Seed, want %d", field, calls, want)
			}
		}
	})
	t.Run("seed changes the hash", func(t *testing.T) {
		s := spec()
		s.Field = "Approver"
		s.Seed = func(_ pdf.Value, sp *sigfield.Spec) error { sp.Hash = crypto.SHA384; return nil }
		_, p := prepare(t, in, s) // verify checks the digest with Prepared.Hash
		if p.Hash != crypto.SHA384 || len(p.Digest) != 48 {
			t.Errorf("Prepared.Hash %v with a digest of %d bytes, want SHA-384", p.Hash, len(p.Digest))
		}
		if s.Hash != crypto.SHA256 {
			t.Error("the caller's spec is changed")
		}
	})
	t.Run("seed makes it a certification", func(t *testing.T) {
		s := spec()
		s.Field = "Approver"
		s.Seed = func(_ pdf.Value, sp *sigfield.Spec) error { sp.DocMDP = 1; return nil }
		out, _ := prepare(t, in, s)
		if got := sigfield.DocMDP(root(t, out)); got != 1 {
			t.Errorf("DocMDP reads %d, want 1", got)
		}
	})
	t.Run("seed asks for a certification of a signed file", func(t *testing.T) {
		signed := sign(t, in, spec())
		s := spec()
		s.Field = "Approver"
		s.Seed = func(_ pdf.Value, sp *sigfield.Spec) error { sp.DocMDP = 1; return nil }
		refuse(t, signed, s, "first")
	})
	t.Run("seed leaves the spec unusable", func(t *testing.T) {
		for name, seed := range map[string]func(*sigfield.Spec){
			"no hash":         func(sp *sigfield.Spec) { sp.Hash = 0 },
			"hash not linked": func(sp *sigfield.Spec) { sp.Hash = crypto.MD4 },
			"permission 4":    func(sp *sigfield.Spec) { sp.DocMDP = 4 },
			"permission -1":   func(sp *sigfield.Spec) { sp.DocMDP = -1 },
		} {
			s := spec()
			s.Field = "Approver"
			s.Seed = func(_ pdf.Value, sp *sigfield.Spec) error { seed(sp); return nil }
			noPanic(t, name, func() { refuse(t, in, s, "") })
		}
	})
	t.Run("seed refuses", func(t *testing.T) {
		boom := errors.New("the field wants another filter")
		s := spec()
		s.Field = "Approver"
		s.Seed = func(pdf.Value, *sigfield.Spec) error { return boom }
		if err := refuse(t, in, s, "Approver"); !errors.Is(err, boom) {
			t.Errorf("err = %v, want the seed's", err)
		}
	})
	t.Run("check is given the file and can refuse", func(t *testing.T) {
		boom := errors.New("no")
		calls := 0
		s := spec()
		s.Field = "Approver"
		s.Check = func(r *pdf.Reader) error {
			calls++
			if r.Trailer().Key("Root").Key("AcroForm").Key("Fields").Len() != 2 {
				t.Error("check is not given the file's reader")
			}
			return boom
		}
		s.Seed = func(pdf.Value, *sigfield.Spec) error { t.Error("seed is called although check refused"); return nil }
		if err := refuse(t, in, s, "no"); !errors.Is(err, boom) || calls != 1 {
			t.Errorf("err = %v after %d calls, want the check's after one", err, calls)
		}
		s.Check = func(*pdf.Reader) error { return nil }
		s.Seed = nil
		prepare(t, in, s)
	})
}

// seen records what an appearance was asked for.
type seen struct {
	calls  int
	w, h   float64
	rotate int
	ref    pdf.Ptr
}

// appearance returns a Spec.Appearance that records its call in s and adds
// an empty form.
func appearance(s *seen) func(u *incr.Update, w, h float64, rotate int) (pdf.Ptr, error) {
	return func(u *incr.Update, w, h float64, rotate int) (pdf.Ptr, error) {
		s.calls++
		s.w, s.h, s.rotate = w, h, rotate
		s.ref = u.Add(incr.StreamBody([]byte("/Type /XObject /Subtype /Form /BBox [0 0 1 1] /Marker (appearance)\n"), nil))
		return s.ref, nil
	}
}

// rectOf reads a rectangle.
func rectOf(t testing.TB, v pdf.Value) [4]float64 {
	t.Helper()
	if v.Kind() != pdf.Array || v.Len() != 4 {
		t.Fatalf("rectangle %s", v.String())
	}
	return [4]float64{v.Index(0).Float64(), v.Index(1).Float64(), v.Index(2).Float64(), v.Index(3).Float64()}
}

func near(a, b [4]float64) bool {
	for i := range a {
		if math.Abs(a[i]-b[i]) > 1e-6 {
			return false
		}
	}
	return true
}

func TestVisibleWidgetIsPlacedAsShown(t *testing.T) {
	// The rectangle as shown is 100 by 50, 10 from the left and 20 from the
	// bottom of what the viewer shows; the expected rectangles are worked
	// out by hand.
	shown := [4]float64{10, 20, 110, 70}
	tests := []struct {
		name   string
		pages  string // entries of the page tree's root
		page   string // entries of the page
		rect   [4]float64
		want   [4]float64
		rotate int
	}{
		{"upright", "", " /MediaBox [0 0 200 400]", shown, [4]float64{10, 20, 110, 70}, 0},
		{"rotate 90", "", " /MediaBox [0 0 200 400] /Rotate 90", shown, [4]float64{130, 10, 180, 110}, 90},
		{"rotate 180", "", " /MediaBox [0 0 200 400] /Rotate 180", shown, [4]float64{90, 330, 190, 380}, 180},
		{"rotate 270", "", " /MediaBox [0 0 200 400] /Rotate 270", shown, [4]float64{20, 290, 70, 390}, 270},
		{"rotate -90", "", " /MediaBox [0 0 200 400] /Rotate -90", shown, [4]float64{20, 290, 70, 390}, 270},
		{"rotate 450", "", " /MediaBox [0 0 200 400] /Rotate 450", shown, [4]float64{130, 10, 180, 110}, 90},
		{"rotate 360", "", " /MediaBox [0 0 200 400] /Rotate 360", shown, [4]float64{10, 20, 110, 70}, 0},
		{"crop box", "", " /MediaBox [0 0 200 400] /CropBox [50 100 150 300]", shown, [4]float64{60, 120, 160, 170}, 0},
		{"crop box, rotate 90", "", " /MediaBox [0 0 200 400] /CropBox [50 100 150 300] /Rotate 90", shown, [4]float64{80, 110, 130, 210}, 90},
		{"crop box beyond the media box", "", " /MediaBox [0 0 200 400] /CropBox [-50 100 500 300]", shown, [4]float64{10, 120, 110, 170}, 0},
		{"media box off the origin", "", " /MediaBox [-100 -100 100 300]", shown, [4]float64{-90, -80, 10, -30}, 0},
		{"media box with its corners swapped", "", " /MediaBox [200 400 0 0]", shown, [4]float64{10, 20, 110, 70}, 0},
		{"user unit 2", "", " /MediaBox [0 0 200 400] /UserUnit 2", shown, [4]float64{5, 10, 55, 35}, 0},
		{"user unit 2, rotate 90", "", " /MediaBox [0 0 200 400] /UserUnit 2 /Rotate 90", shown, [4]float64{165, 5, 190, 55}, 90},
		{"box and rotation inherited", " /MediaBox [0 0 200 400] /Rotate 90", "", shown, [4]float64{130, 10, 180, 110}, 90},
		{"the page's own rotation over the inherited", " /MediaBox [0 0 200 400] /Rotate 90", " /Rotate 0", shown, [4]float64{10, 20, 110, 70}, 0},
		{"no media box: letter", "", "", shown, [4]float64{10, 20, 110, 70}, 0},
		{"no media box, rotate 180: letter", "", " /Rotate 180", shown, [4]float64{502, 722, 602, 772}, 180},
		{"corners of the rectangle swapped", "", " /MediaBox [0 0 200 400]", [4]float64{110, 70, 10, 20}, [4]float64{10, 20, 110, 70}, 0},
		{"fractions", "", " /MediaBox [0 0 200 400]", [4]float64{10.25, 20.5, 110.125, 70.0625}, [4]float64{10.25, 20.5, 110.125, 70.0625}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := pdftest.Build("1.7", "",
				"<</Type /Catalog /Pages 2 0 R>>",
				"<</Type /Pages /Kids [3 0 R] /Count 1"+tc.pages+">>",
				"<</Type /Page /Parent 2 0 R"+tc.page+">>")
			var got seen
			s := spec()
			s.Rect = tc.rect
			s.Appearance = appearance(&got)
			out, _ := prepare(t, in, s)
			w := lastField(t, out)
			if r := rectOf(t, w.Key("Rect")); !near(r, tc.want) {
				t.Errorf("/Rect %v, want %v", r, tc.want)
			}
			wantW, wantH := math.Abs(tc.rect[2]-tc.rect[0]), math.Abs(tc.rect[3]-tc.rect[1])
			if got.calls != 1 || got.w != wantW || got.h != wantH || got.rotate != tc.rotate {
				t.Errorf("appearance asked for %d times, last %v by %v turned %d; want once, %v by %v turned %d",
					got.calls, got.w, got.h, got.rotate, wantW, wantH, tc.rotate)
			}
			ap := w.Key("AP").Key("N")
			if ap.GetPtr() != got.ref || ap.Key("Marker").Text() != "appearance" {
				t.Errorf("/AP %s, want /N the form the callback added (%v)", w.Key("AP").String(), got.ref)
			}
			if r := w.Key("MK").Key("R"); (tc.rotate == 0) != r.IsNull() || r.Int64() != int64(tc.rotate) {
				t.Errorf("/MK %s on a page turned %d", w.Key("MK").String(), tc.rotate)
			}
			if w.Key("F").Int64() != 132 || w.Key("Subtype").Name() != "Widget" || w.Key("P").GetPtr().GetID() != 3 {
				t.Errorf("widget %s", w.String())
			}
		})
	}
}

func TestWidgetPageAndAppearance(t *testing.T) {
	two := pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R>>",
		"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 2>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Rotate 90>>")
	t.Run("page", func(t *testing.T) {
		for page, object := range map[int]uint32{0: 3, 1: 3, 2: 4} {
			s := spec()
			s.Page = page
			out, _ := prepare(t, two, s)
			w := lastField(t, out)
			if got := w.Key("P").GetPtr().GetID(); got != object {
				t.Errorf("page %d: widget on object %d, want %d", page, got, object)
			}
			r := open(t, out)
			for n, id := range map[int]uint32{1: 3, 2: 4} {
				annots := r.Page(n).V.Key("Annots")
				if on := annots.Len() == 1 && annots.Index(0).GetPtr() == w.GetPtr(); on != (id == object) {
					t.Errorf("page %d: /Annots of page %d are %s", page, n, annots.String())
				}
			}
		}
	})
	t.Run("page out of range", func(t *testing.T) {
		for _, page := range []int{-1, 3, 1000, math.MaxInt, math.MinInt} {
			s := spec()
			s.Page = page
			refuse(t, two, s, "page")
		}
	})
	t.Run("visible on the second page", func(t *testing.T) {
		var got seen
		s := spec()
		s.Page, s.Rect, s.Appearance = 2, [4]float64{0, 0, 30, 10}, appearance(&got)
		out, _ := prepare(t, two, s)
		// Turned 90: the lower-left of what is shown is the lower-right of
		// user space.
		if r := rectOf(t, lastField(t, out).Key("Rect")); !near(r, [4]float64{290, 0, 300, 30}) || got.rotate != 90 {
			t.Errorf("/Rect %v turned %d, want [290 0 300 30] turned 90", r, got.rotate)
		}
	})
	t.Run("a rectangle without an appearance", func(t *testing.T) {
		s := spec()
		s.Rect = [4]float64{10, 20, 110, 70}
		out, _ := prepare(t, two, s)
		w := lastField(t, out)
		if r := rectOf(t, w.Key("Rect")); !near(r, s.Rect) || !w.Key("AP").IsNull() || !w.Key("MK").IsNull() {
			t.Errorf("widget %s, want the rectangle and no appearance", w.String())
		}
	})
	t.Run("an appearance needs an area", func(t *testing.T) {
		for _, rect := range [][4]float64{{}, {10, 10, 10, 50}, {10, 10, 50, 10}, {5, 5, 5, 5}} {
			var got seen
			s := spec()
			s.Rect, s.Appearance = rect, appearance(&got)
			refuse(t, two, s, "area")
			if got.calls != 0 {
				t.Errorf("rectangle %v: the appearance is asked for", rect)
			}
		}
	})
	t.Run("a rectangle without area and no appearance is invisible", func(t *testing.T) {
		s := spec()
		s.Rect = [4]float64{10, 10, 10, 50}
		out, _ := prepare(t, two, s)
		if got := lastField(t, out).Key("Rect").String(); got != "[0 0 0 0]" {
			t.Errorf("/Rect %s, want [0 0 0 0]", got)
		}
	})
	t.Run("a rectangle that is not finite", func(t *testing.T) {
		for _, rect := range [][4]float64{{math.NaN(), 0, 10, 10}, {0, 0, math.Inf(1), 10}, {0, math.Inf(-1), 10, 10}, {0, 0, 10, math.NaN()}} {
			for _, ap := range []bool{false, true} {
				s := spec()
				s.Rect = rect
				if ap {
					s.Appearance = appearance(&seen{})
				}
				refuse(t, two, s, "finite")
			}
		}
	})
	t.Run("the appearance fails", func(t *testing.T) {
		boom := errors.New("no such font")
		s := spec()
		s.Rect = [4]float64{10, 20, 110, 70}
		s.Appearance = func(*incr.Update, float64, float64, int) (pdf.Ptr, error) { return pdf.Ptr{}, boom }
		if err := refuse(t, two, s, "appearance"); !errors.Is(err, boom) {
			t.Errorf("err = %v, want the appearance's", err)
		}
	})
}

func TestExistingWidgetGetsTheAppearance(t *testing.T) {
	turned := func(field ...string) []byte {
		objs := []string{
			"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [4 0 R]>>>>",
			"<</Type /Pages /Kids [3 0 R] /Count 1>>",
			"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Rotate 90 /Annots [4 0 R]>>",
		}
		return pdftest.Build("1.7", "", append(objs, field...)...)
	}
	old := "<</Type /XObject /Subtype /Form /BBox [0 0 1 1] /Marker (old) /Length 0>>\nstream\n\nendstream"
	tests := []struct {
		name    string
		in      []byte
		widget  uint32
		w, h    float64
		rotate  int
		noLooks bool
	}{
		{"merged", pdftest.BuildSigField(pdftest.SigField...), 4, 160, 60, 0, false},
		{"widget kid", pdftest.BuildSigField(pdftest.SplitSigField...), 5, 160, 60, 0, false},
		{"merged, page turned", turned(pdftest.SigField...), 4, 60, 160, 90, false},
		{"widget kid, page turned", turned(pdftest.SplitSigField...), 5, 60, 160, 90, false},
		{"merged, with an appearance to replace", pdftest.BuildSigField(
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [20 20 180 80] /P 3 0 R /AP <</N 5 0 R>>>>", old), 4, 160, 60, 0, false},
		{"widget kid, with an appearance to replace", pdftest.BuildSigField(
			"<</FT /Sig /T (Approver) /Kids [5 0 R]>>",
			"<</Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [20 20 180 80] /P 3 0 R /AP <</N 6 0 R>>>>", old), 5, 160, 60, 0, false},
		{"no page named: upright", pdftest.BuildSigField(
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [180 80 20 20]>>"), 4, 160, 60, 0, false},
		{"no rectangle", pdftest.BuildSigField("<</FT /Sig /T (Approver)>>"), 4, 0, 0, 0, true},
		{"rectangle without area", pdftest.BuildSigField(
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [0 0 0 0] /P 3 0 R>>"), 4, 0, 0, 0, true},
		{"rectangle of three numbers", pdftest.BuildSigField(
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [0 0 10] /P 3 0 R>>"), 4, 0, 0, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got seen
			s := spec()
			s.Field, s.Appearance = "Approver", appearance(&got)
			// The place a new field would get is not this one's.
			s.Page, s.Rect = 1, [4]float64{1, 2, 3, 4}
			before := open(t, tc.in)
			out, _ := prepare(t, tc.in, s)
			after := open(t, out)
			find := func(r *pdf.Reader) pdf.Value {
				f := r.Trailer().Key("Root").Key("AcroForm").Key("Fields").Index(0)
				if f.GetPtr().GetID() != tc.widget {
					f = f.Key("Kids").Index(0)
				}
				return f
			}
			was, w := find(before), find(after)
			if tc.noLooks {
				if got.calls != 0 || !w.Key("AP").IsNull() {
					t.Errorf("appearance asked for %d times; widget %s", got.calls, w.String())
				}
				return
			}
			if got.calls != 1 || got.w != tc.w || got.h != tc.h || got.rotate != tc.rotate {
				t.Errorf("appearance asked for %d times, last %v by %v turned %d; want once, %v by %v turned %d",
					got.calls, got.w, got.h, got.rotate, tc.w, tc.h, tc.rotate)
			}
			if ap := w.Key("AP").Key("N"); ap.GetPtr() != got.ref || ap.Key("Marker").Text() != "appearance" {
				t.Errorf("/AP %s, want /N the form the callback added", w.Key("AP").String())
			}
			if w.Key("Rect").String() != was.Key("Rect").String() || w.Key("P").GetPtr() != was.Key("P").GetPtr() ||
				w.Key("Parent").GetPtr() != was.Key("Parent").GetPtr() || w.Key("Subtype").Name() != "Widget" {
				t.Errorf("widget %s, was %s", w.String(), was.String())
			}
			f := fields(t, out).Index(0)
			if f.Key("V").GetPtr() != newest(t, out).Dict.GetPtr() || f.Key("T").Text() != "Approver" {
				t.Errorf("field %s", f.String())
			}
			if f.GetPtr() != w.GetPtr() && (!f.Key("AP").IsNull() || !w.Key("V").IsNull()) {
				t.Errorf("field %s and widget %s: want /V on the field, /AP on the widget", f.String(), w.String())
			}
		})
	}
}

func TestPageWithABrokenBox(t *testing.T) {
	for name, box := range map[string]string{
		"a string among the numbers": " /MediaBox [0 0 (x) 200]",
		"three numbers":              " /MediaBox [0 0 200]",
		"a name":                     " /MediaBox /A4",
		"no area":                    " /MediaBox [0 0 0 200]",
		"a broken crop box":          " /MediaBox [0 0 200 200] /CropBox [0 0 /x 1]",
		"rotation of 45":             " /MediaBox [0 0 200 200] /Rotate 45",
		"rotation a name":            " /MediaBox [0 0 200 200] /Rotate /Left",
		"user unit 0":                " /MediaBox [0 0 200 200] /UserUnit 0",
	} {
		t.Run(name, func(t *testing.T) {
			in := doc("", box)
			// Invisible, the field needs nothing of the page's geometry.
			out, _ := prepare(t, in, spec())
			if got := lastField(t, out).Key("Rect").String(); got != "[0 0 0 0]" {
				t.Errorf("/Rect %s", got)
			}
			// Visible, it cannot be placed.
			for _, ap := range []bool{false, true} {
				var got seen
				s := spec()
				s.Rect = [4]float64{10, 20, 110, 70}
				if ap {
					s.Appearance = appearance(&got)
				}
				err := refuse(t, in, s, "page 1")
				if msg := err.Error(); !strings.Contains(msg, "MediaBox") && !strings.Contains(msg, "CropBox") &&
					!strings.Contains(msg, "Rotate") && !strings.Contains(msg, "UserUnit") && !strings.Contains(msg, "area") {
					t.Errorf("err = %v, want it to say what is wrong with the page", err)
				}
				if got.calls != 0 {
					t.Error("the appearance is asked for")
				}
			}
		})
	}
}

func TestWidgetIsAddedToThePagesAnnotations(t *testing.T) {
	link := "<</Type /Annot /Subtype /Link /Rect [0 0 10 10] /Marker (link)>>"
	text := "<</Type /Annot /Subtype /Text /Rect [20 20 30 30] /Contents (note) /Marker (text)>>"
	inline := "<</Type /Annot /Subtype /Square /Rect [1 2 3 4] /Marker (inline)>>"
	extra := " /Contents 4 0 R /Resources <</ProcSet [/PDF]>> /Tabs /S"
	content := "<</Length 0>>\nstream\n\nendstream"
	tests := []struct {
		name    string
		page    string
		objs    []string
		markers []string
		array   uint32 // the object /Annots is, if it is one
	}{
		{"none", extra, []string{content}, nil, 0},
		{"null", extra + " /Annots null", []string{content}, nil, 0},
		{"an empty array", extra + " /Annots []", []string{content}, nil, 0},
		{"a direct array", extra + " /Annots [5 0 R 6 0 R]", []string{content, link, text}, []string{"link", "text"}, 0},
		{"a direct array with an annotation written in it", extra + " /Annots [5 0 R " + inline + " 6 0 R]",
			[]string{content, link, text}, []string{"link", "inline", "text"}, 0},
		{"an object of its own", extra + " /Annots 7 0 R", []string{content, link, text, "[5 0 R 6 0 R]"}, []string{"link", "text"}, 7},
		{"an empty object of its own", extra + " /Annots 5 0 R", []string{content, "[]"}, nil, 5},
		{"an object that does not exist", extra + " /Annots 99 0 R", []string{content}, nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := doc("", stdPage+tc.page, tc.objs...)
			was := open(t, in).Page(1).V
			out, p := prepare(t, in, spec())
			page := open(t, out).Page(1).V
			annots := page.Key("Annots")
			if annots.Kind() != pdf.Array || annots.Len() != len(tc.markers)+1 {
				t.Fatalf("/Annots %s, want %d and the widget", annots.String(), len(tc.markers))
			}
			for i, m := range tc.markers {
				a := annots.Index(i)
				if a.Key("Marker").Text() != m {
					t.Errorf("annotation %d is %s, want the one marked %q", i, a.String(), m)
				}
				if b := was.Key("Annots").Index(i); a.GetPtr() != b.GetPtr() && b.GetPtr() != was.GetPtr() && b.GetPtr().GetID() != tc.array {
					t.Errorf("annotation %d is object %v, was %v", i, a.GetPtr(), b.GetPtr())
				}
			}
			if last := annots.Index(len(tc.markers)); last.GetPtr() != lastField(t, out).GetPtr() {
				t.Errorf("the last annotation is %s, want the widget", last.String())
			}
			rewritten := bytes.Contains(p.Update, []byte("\n3 0 obj\n")) || bytes.HasPrefix(p.Update, []byte("3 0 obj\n"))
			if tc.array != 0 {
				if annots.GetPtr().GetID() != tc.array {
					t.Errorf("/Annots is object %v, was %d", annots.GetPtr(), tc.array)
				}
				if rewritten {
					t.Error("the page is rewritten although its /Annots are an object of their own")
				}
			} else if !rewritten {
				t.Error("the page is not rewritten")
			}
			for _, k := range was.Keys() {
				if k == "Annots" {
					continue
				}
				if a, b := was.Key(k), page.Key(k); a.GetPtr() != b.GetPtr() || a.Kind() != b.Kind() || (k != "Parent" && a.String() != b.String()) {
					t.Errorf("page /%s is %s, was %s", k, b.String(), a.String())
				}
			}
			if page.Key("Contents").Kind() != pdf.Stream {
				t.Errorf("the page's /Contents are %s", page.Key("Contents").String())
			}
		})
	}
	t.Run("annotations that are no array are refused", func(t *testing.T) {
		for _, annots := range []string{"7", "(none)", "<</A 1>>", "/None", "4 0 R"} {
			in := doc("", stdPage+" /Annots "+annots, link)
			noPanic(t, annots, func() { refuse(t, in, spec(), "Annots") })
		}
	})
}

// FuzzPrepare changes the bytes of files this package's tests sign: Prepare
// may refuse, but it does not panic, and an update it returns has its
// placeholder where it says.
func FuzzPrepare(f *testing.F) {
	sig := "<</Type /Sig /Contents <00> /ByteRange [0 1 2 3]>>"
	seeds := [][]byte{
		pdftest.Build("1.7", "", pdftest.Minimal...),
		pdftest.Build("2.0", "", pdftest.Minimal...),
		pdftest.BuildSigField(pdftest.SigField...),
		pdftest.BuildSigField(pdftest.SplitSigField...),
		pdftest.BuildHybrid(),
		pdftest.BuildMixed(),
		nested(nestedKid),
		lockDoc("<</Action /Include /Fields [(Name)] /P 2>>"),
		lockDoc("6 0 R", "<</Action /Exclude /Fields 7 0 R>>", "[(Name)]"),
		doc(" /AcroForm 4 0 R /Perms <</UR3 6 0 R>> /Extensions <</ADBE <</BaseVersion /1.7 /ExtensionLevel 3>>>>",
			stdPage+" /Annots 5 0 R /Rotate 90 /CropBox [10 10 190 190]", "<</Fields 5 0 R /SigFlags 1 /DA (/Helv 0 Tf)>>", "[7 0 R]", sig,
			"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [20 20 180 80] /P 3 0 R /V 6 0 R>>"),
		doc(" /AcroForm <</Fields [4 0 R 5 0 R]>>", stdPage, "<</T (Loop) /Kids [4 0 R]>>", "<</FT /Sig /T (Approver) /Kids [6 0 R]>>",
			"<</Type /Annot /Subtype /Widget /Parent 5 0 R /Rect [20 20 180 80] /P 3 0 R>>"),
	}
	for _, s := range seeds {
		for mode := range uint8(8) {
			f.Add(s, mode)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > 1<<16 {
			return
		}
		s := spec()
		if mode&1 != 0 {
			s.Field = "Approver"
		}
		if mode&2 != 0 {
			s.Rect = [4]float64{10, 20, 110, 70}
			s.Appearance = func(u *incr.Update, w, h float64, rotate int) (pdf.Ptr, error) {
				return u.Add(incr.StreamBody([]byte("/Type /XObject /Subtype /Form /BBox [0 0 1 1]\n"), nil)), nil
			}
		}
		s.DocMDP = int(mode >> 2 & 3)
		if mode&16 != 0 {
			s.Page = 2
		}
		if mode&32 != 0 {
			s.Field = "Group.Approver"
		}
		p, err := sigfield.Prepare(bytes.NewReader(data), int64(len(data)), s)
		if err != nil {
			return
		}
		end := p.ContentsAt + 2 + 2*p.Reserve
		if p.Reserve != reserve || p.ContentsAt < 0 || end > len(p.Update) {
			t.Fatalf("ContentsAt %d, Reserve %d in an update of %d bytes", p.ContentsAt, p.Reserve, len(p.Update))
		}
		if !bytes.HasSuffix(p.Update[:p.ContentsAt], []byte("/Contents ")) {
			t.Fatalf("before ContentsAt: %.20q", p.Update[max(0, p.ContentsAt-12):p.ContentsAt])
		}
		raw := fmt.Sprintf("/ByteRange [0 %010d %010d %010d]", len(data)+p.ContentsAt, len(data)+end, len(p.Update)-end)
		if !bytes.Contains(p.Update, []byte(raw)) {
			t.Fatalf("the update does not hold %s", raw)
		}
		h := p.Hash.New()
		h.Write(data)
		h.Write(p.Update[:p.ContentsAt])
		h.Write(p.Update[end:])
		if !bytes.Equal(h.Sum(nil), p.Digest) {
			t.Fatal("the digest is not that of the bytes around the placeholder")
		}
		if err := sigfield.Embed(p.Update, p.ContentsAt, p.Reserve, []byte("signature")); err != nil {
			t.Fatalf("embed: %v", err)
		}
		// The file that results is read again without a panic.
		out := append(bytes.Clone(data), p.Update...)
		if r, _, err := xref.Open(bytes.NewReader(out), int64(len(out))); err == nil {
			cat := r.Trailer().Key("Root")
			_, _ = sigfield.HasSignatures(cat)
			sigfield.DocMDP(cat)
		}
	})
}
