package incr

import (
	"bytes"
	"testing"

	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/digitorus/pdf"
)

func TestAppendName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Type", "/Type"},
		{"A B", "/A#20B"},
		{"a#b", "/a#23b"},
		{"x/y(z)", "/x#2Fy#28z#29"},
		{"\xe9", "/#E9"},
		{"", "/"},
	}
	for _, tt := range tests {
		if got := string(AppendName(nil, tt.in)); got != tt.want {
			t.Errorf("AppendName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestAppendString(t *testing.T) {
	if got := string(AppendString(nil, "a)\x00\xff")); got != "<612900ff>" {
		t.Errorf("AppendString = %s, want <612900ff>", got)
	}
}

// catalogOf reads b and returns its catalog and the catalog's reference.
func catalogOf(t *testing.T, b []byte) (pdf.Value, pdf.Ptr) {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	root := r.Trailer().Key("Root")
	return root, root.GetPtr()
}

// TestAppendValueRoundTrip copies a catalog holding every kind of value and
// checks that it reads back the same.
func TestAppendValueRoundTrip(t *testing.T) {
	objs := append([]string{
		`<</Type /Catalog /Pages 2 0 R /Lang (en\(GB\)) /Bin <00ff10>` +
			` /Odd#20Name true /N -12 /R 0.125 /Neg -3.5` +
			` /Nested <</A [1 2 [3 /x] <</B 4 0 R>>] /C false>> /Ref 4 0 R>>`,
	}, pdftest.Minimal[1:]...)
	objs = append(objs, "<</Kind /Fourth>>")
	in := pdftest.Build("1.7", "", objs...)

	root, self := catalogOf(t, in)
	body, err := AppendValue(nil, root, self)
	if err != nil {
		t.Fatal(err)
	}
	u, err := Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Set(self, body); err != nil {
		t.Fatal(err)
	}
	var incr bytes.Buffer
	if _, err := u.WriteTo(&incr); err != nil {
		t.Fatal(err)
	}
	out := append(bytes.Clone(in), incr.Bytes()...)

	got, _ := catalogOf(t, out)
	if got.String() != root.String() {
		t.Errorf("catalog changed:\n got %s\nwant %s", got.String(), root.String())
	}
	if !bytes.Contains(body, []byte("/Ref 4 0 R")) || !bytes.Contains(body, []byte("/B 4 0 R")) {
		t.Errorf("references not kept as references: %s", body)
	}
	if v := got.Key("Nested").Key("A").Index(3).Key("B").Key("Kind").Name(); v != "Fourth" {
		t.Errorf("nested reference resolves to %q", v)
	}
}

func TestAppendValueNull(t *testing.T) {
	for name, tc := range map[string]struct{ value, want string }{
		"literal null":  {"null", "/X null"},
		"dangling ref":  {"99 0 R", "/X null"},
		"null in array": {"[1 null]", "/X [1 null]"},
		"wrong gen ref": {"3 7 R", "/X null"},
	} {
		t.Run(name, func(t *testing.T) {
			catalog := "<</Type /Catalog /Pages 2 0 R /X " + tc.value + ">>"
			in := pdftest.Build("1.7", "", append([]string{catalog}, pdftest.Minimal[1:]...)...)
			root, self := catalogOf(t, in)
			got, err := AppendValue(nil, root, self)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(got, []byte(tc.want)) {
				t.Errorf("got %s, want it to hold %s", got, tc.want)
			}
		})
	}
}
