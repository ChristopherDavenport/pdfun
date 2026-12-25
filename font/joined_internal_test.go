package font

import (
	"io"
	"testing"
)

// TestJoined reads every range of two joined slices, and beyond.
func TestJoined(t *testing.T) {
	const all = "directory, then file"
	for split := range len(all) + 1 {
		j := joined{[]byte(all[:split]), []byte(all[split:])}
		for off := range len(all) + 3 {
			for size := range len(all) + 3 {
				p := make([]byte, size)
				n, err := j.ReadAt(p, int64(off))
				from := min(off, len(all))
				if want := all[from:min(from+size, len(all))]; string(p[:n]) != want {
					t.Fatalf("split %d: %d bytes at %d are %q, want %q", split, size, off, p[:n], want)
				}
				if (n < size) != (err == io.EOF) || err != nil && err != io.EOF {
					t.Fatalf("split %d: %d of %d bytes at %d: %v", split, n, size, off, err)
				}
			}
		}
		if _, err := j.ReadAt(nil, -1); err == nil {
			t.Error("no error for a negative offset")
		}
	}
}
