package dss

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/xref"
	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign"
)

// update appends a DSS update with m to in and returns the whole new file
// and the number of items added.
func update(t *testing.T, in []byte, m Material) ([]byte, int) {
	t.Helper()
	var incr bytes.Buffer
	n, err := Update(&incr, bytes.NewReader(in), int64(len(in)), m)
	if err != nil {
		t.Fatalf("dss update: %v", err)
	}
	if n == 0 && incr.Len() > 0 {
		t.Fatalf("nothing added but %d bytes written", incr.Len())
	}
	return append(bytes.Clone(in), incr.Bytes()...), n
}

func read(t *testing.T, b []byte) Material {
	t.Helper()
	m, err := Read(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("dss read: %v", err)
	}
	return m
}

func catalog(t *testing.T, b []byte) pdf.Value {
	t.Helper()
	r, _, err := xref.Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return r.Trailer().Key("Root")
}

// sameCatalog checks that the catalog's entries other than /DSS,
// /Extensions and /Version read the same in both files, and that a changed
// /Version is 1.7.
func sameCatalog(t *testing.T, before, after []byte) {
	t.Helper()
	a, b := catalog(t, before), catalog(t, after)
	keys := slices.Compact(slices.Sorted(slices.Values(append(a.Keys(), b.Keys()...))))
	for _, k := range keys {
		if k == "Version" && a.Key(k).String() != b.Key(k).String() && b.Key(k).Name() != "1.7" {
			t.Errorf("catalog /Version changed to %s, want /1.7", b.Key(k).String())
		}
		if k == "DSS" || k == "Extensions" || k == "Version" {
			continue
		}
		if a.Key(k).String() != b.Key(k).String() {
			t.Errorf("catalog /%s changed: %s -> %s", k, a.Key(k).String(), b.Key(k).String())
		}
	}
}

func equalMaterial(a, b Material) bool {
	eq := func(x, y [][]byte) bool { return slices.EqualFunc(x, y, bytes.Equal) }
	return eq(a.Certs, b.Certs) && eq(a.OCSPs, b.OCSPs) && eq(a.CRLs, b.CRLs)
}

// TestBLTAChain builds B-T, + DSS (B-LT), + document timestamp (B-LTA),
// + DSS for the timestamp (the renewal shape) on every fixture, and checks
// after each step that earlier bytes are kept, the catalog only gains /DSS,
// the DSS reads back, and pdfsign still verifies every signature we made.
func TestBLTAChain(t *testing.T) {
	p := pdftest.NewPKI(t)
	for _, fx := range pdftest.Fixtures {
		t.Run(filepath.Base(fx.File), func(t *testing.T) {
			src := pdftest.Read(t, fx.File)

			bt := p.SignBT(t, src)
			p.VerifyOurs(t, bt, 1)

			m1 := Material{Certs: [][]byte{p.Leaf.Raw, p.Root.Raw}, OCSPs: p.OCSPs[:1], CRLs: [][]byte{p.CRL}}
			lt, n := update(t, bt, m1)
			if n != 4 {
				t.Errorf("added %d items, want 4", n)
			}
			if !bytes.HasPrefix(lt, bt) {
				t.Fatal("DSS update rewrote earlier bytes")
			}
			sameCatalog(t, bt, lt)
			if got := read(t, lt); !equalMaterial(got, m1) {
				t.Errorf("DSS reads back %d items, want %d", got.Len(), m1.Len())
			}
			p.VerifyOurs(t, lt, 1)

			lta := p.DocTimestamp(t, lt)
			if !bytes.HasPrefix(lta, lt) {
				t.Fatal("document timestamp rewrote earlier bytes")
			}
			if got := read(t, lta); !equalMaterial(got, m1) {
				t.Error("DSS lost or changed by pdfsign's document timestamp")
			}
			p.VerifyOurs(t, lta, 2)

			// The timestamp's chain; the root is there already.
			m2 := Material{Certs: [][]byte{p.TSA2.Raw, p.Root.Raw}, OCSPs: p.OCSPs[1:]}
			renewed, n := update(t, lta, m2)
			if n != 2 {
				t.Errorf("renewal added %d items, want 2 (root deduplicated)", n)
			}
			if !bytes.HasPrefix(renewed, lta) {
				t.Fatal("second DSS update rewrote earlier bytes")
			}
			sameCatalog(t, lta, renewed)
			want := Material{
				Certs: [][]byte{p.Leaf.Raw, p.Root.Raw, p.TSA2.Raw},
				OCSPs: p.OCSPs,
				CRLs:  [][]byte{p.CRL},
			}
			if got := read(t, renewed); !equalMaterial(got, want) {
				t.Errorf("DSS after renewal reads back %d items, want %d", got.Len(), want.Len())
			}
			p.VerifyOurs(t, renewed, 2)

			t.Logf("%s (%s): %d -> B-T %d -> B-LT %d -> B-LTA %d -> renewed %d bytes; sections %v",
				fx.File, fx.Xref, len(src), len(bt), len(lt), len(lta), len(renewed), pdftest.XrefForms(renewed))
		})
	}
}

func TestUpdateNothingNew(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	m := Material{Certs: [][]byte{p.Leaf.Raw, p.Leaf.Raw}}
	once, n := update(t, in, m)
	if n != 1 {
		t.Errorf("added %d, want 1 (duplicate in input)", n)
	}
	twice, n := update(t, once, m)
	if n != 0 || len(twice) != len(once) {
		t.Errorf("second update added %d items, %d bytes", n, len(twice)-len(once))
	}
}

// TestIndirectDSSReplacedInPlace checks that a second update replaces the
// DSS object and leaves the catalog alone.
func TestIndirectDSSReplacedInPlace(t *testing.T) {
	p := pdftest.NewPKI(t)
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	first, _ := update(t, in, Material{Certs: [][]byte{p.Leaf.Raw}})
	second, _ := update(t, first, Material{Certs: [][]byte{p.Root.Raw}})
	inc := string(second[len(first):])
	if strings.Contains(inc, "\n1 0 obj") || strings.HasPrefix(inc, "1 0 obj") {
		t.Errorf("catalog rewritten by the second update:\n%s", inc)
	}
	if got := read(t, second); len(got.Certs) != 2 {
		t.Errorf("%d certificates, want 2", len(got.Certs))
	}
}

// TestDirectDSSKeepsOtherEntries starts from a direct DSS with a /VRI and
// checks the new, indirect DSS keeps it and the old streams.
func TestDirectDSSKeepsOtherEntries(t *testing.T) {
	p := pdftest.NewPKI(t)
	cert := fmt.Sprintf("<</Length %d>>\nstream\n%s\nendstream", len(p.Root.Raw), p.Root.Raw)
	objs := []string{
		"<</Type /Catalog /Pages 2 0 R /DSS <</Certs [4 0 R] /VRI <</ABCD <</Cert [4 0 R]>>>>>>>>",
		pdftest.Minimal[1], pdftest.Minimal[2], cert,
	}
	in := pdftest.Build("1.7", "", objs...)
	out, n := update(t, in, Material{Certs: [][]byte{p.Root.Raw, p.Leaf.Raw}})
	if n != 1 {
		t.Errorf("added %d, want 1", n)
	}
	dss := catalog(t, out).Key("DSS")
	if dss.GetPtr() == catalog(t, out).GetPtr() {
		t.Error("DSS still direct")
	}
	if got := dss.Key("VRI").Key("ABCD").Key("Cert").Index(0).GetPtr().GetID(); got != 4 {
		t.Errorf("/VRI not kept: %s", dss.Key("VRI").String())
	}
	if got := read(t, out); len(got.Certs) != 2 || !bytes.Equal(got.Certs[0], p.Root.Raw) {
		t.Errorf("certificates not kept in order")
	}
}

func TestExtensionsDeclared(t *testing.T) {
	p := pdftest.NewPKI(t)
	m := Material{Certs: [][]byte{p.Leaf.Raw}}
	tests := []struct {
		name, version, catalog string
		wantESIC               bool
		wantOther              string
		extraObjs              []string
	}{
		{"1.4 raised to 1.7", "1.4", "<</Type /Catalog /Pages 2 0 R>>", true, "", nil},
		{"indirect extensions", "1.7", "<</Type /Catalog /Pages 2 0 R /Extensions 4 0 R>>", true, "ADBE",
			[]string{"<</ADBE <</BaseVersion /1.7 /ExtensionLevel 8>>>>"}},
		{"ESIC level 2 raised", "1.7", "<</Type /Catalog /Pages 2 0 R /Extensions <</ESIC <</BaseVersion /1.7 /ExtensionLevel 2>>>>>>", true, "", nil},
		{"1.7", "1.7", "<</Type /Catalog /Pages 2 0 R>>", true, "", nil},
		{"2.0", "2.0", "<</Type /Catalog /Pages 2 0 R>>", false, "", nil},
		{"catalog /Version 2.0", "1.7", "<</Type /Catalog /Pages 2 0 R /Version /2.0>>", false, "", nil},
		{"other extension kept", "1.7",
			"<</Type /Catalog /Pages 2 0 R /Extensions <</ADBE <</BaseVersion /1.7 /ExtensionLevel 8>>>>>>", true, "ADBE", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := pdftest.Build(tt.version, "", append(append([]string{tt.catalog}, pdftest.Minimal[1:]...), tt.extraObjs...)...)
			out, _ := update(t, in, m)
			if v := catalog(t, out).Key("Version").Name(); tt.wantESIC && tt.version < "1.7" && v != "1.7" {
				t.Errorf("/Version = %q, want 1.7", v)
			}
			ext := catalog(t, out).Key("Extensions")
			esic := ext.Key("ESIC")
			if got := !esic.IsNull(); got != tt.wantESIC {
				t.Errorf("ESIC declared = %v, want %v (%s)", got, tt.wantESIC, ext.String())
			}
			if tt.wantESIC && (esic.Key("BaseVersion").Name() != "1.7" || esic.Key("ExtensionLevel").Int64() < 5) {
				t.Errorf("ESIC = %s", esic.String())
			}
			if tt.wantOther != "" && ext.Key(tt.wantOther).IsNull() {
				t.Errorf("/Extensions lost /%s: %s", tt.wantOther, ext.String())
			}
		})
	}
}

// TestCertifiedNoChanges checks a DSS and document timestamp after a
// certification signature that permits no changes. ISO 32000-2 allows them;
// pdfsign's verifier is checked here, other validators still need testing.
func TestCertifiedNoChanges(t *testing.T) {
	p := pdftest.NewPKI(t)
	src := pdftest.Read(t, "testfile20.pdf")
	certified := p.CertifyBT(t, src, pdfsign.NoChanges)
	p.VerifyOurs(t, certified, 1)
	lt, _ := update(t, certified, Material{Certs: [][]byte{p.Leaf.Raw, p.Root.Raw}, OCSPs: p.OCSPs[:1]})
	p.VerifyOurs(t, lt, 1)
	lta := p.DocTimestamp(t, lt)
	p.VerifyOurs(t, lta, 2)
}

func TestCheckRefusesGarbage(t *testing.T) {
	in := pdftest.Build("1.7", "", pdftest.Minimal...)
	for name, m := range map[string]Material{
		"cert": {Certs: [][]byte{[]byte("nope")}},
		"ocsp": {OCSPs: [][]byte{[]byte("nope")}},
		"crl":  {CRLs: [][]byte{[]byte("nope")}},
	} {
		var b bytes.Buffer
		if _, err := Update(&b, bytes.NewReader(in), int64(len(in)), m); err == nil || b.Len() > 0 {
			t.Errorf("%s: err = %v, %d bytes written", name, err, b.Len())
		}
	}
}
