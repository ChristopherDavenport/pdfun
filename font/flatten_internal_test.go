package font

import (
	"bytes"
	"testing"
)

// FuzzFlatten flattens whatever the fuzzer makes of a charstring and of one
// local and one global subroutine. It must end without a panic, and what it
// writes must be within its limit and flatten to itself.
func FuzzFlatten(f *testing.F) {
	// -107 calls subroutine 0 of one.
	call := []byte{32, 10, 14}
	f.Add(call, []byte{140, 141, 21, 11}, []byte{11})
	f.Add(call, []byte{32, 29, 11}, []byte{140, 141, 5, 11})
	f.Add([]byte{32, 10, 32, 10, 14}, []byte{32, 10, 11}, []byte{})
	f.Add([]byte{140, 141, 1, 140, 19, 0xC0, 32, 29, 14}, []byte{11}, []byte{255, 0, 1, 0, 0, 12, 23, 12, 27, 11})
	f.Add([]byte{140, 141, 12, 10, 12, 30, 139, 12, 29, 28, 1, 0, 247, 0, 251, 0, 12, 35, 14}, []byte{}, []byte{})
	// dotsection, and subroutines without return.
	f.Add([]byte{32, 12, 0, 10, 12, 0, 14}, []byte{140, 141, 21, 32, 29}, []byte{140, 141, 5})
	f.Fuzz(func(t *testing.T, code, local, global []byte) {
		index := func(item []byte) cffIndex {
			b := appendIndex(nil, [][]byte{item})
			x, _, err := readIndex(b, 0)
			if err != nil {
				t.Fatalf("readIndex: %v", err)
			}
			return x
		}
		fl := flattener{locals: index(local), globals: index(global)}
		if err := fl.glyph(code); err != nil {
			return
		}
		out := fl.out
		if len(out) == 0 || len(out) > maxCharString || out[len(out)-1] != csEndchar {
			t.Fatalf("% x flattened to %d bytes", code, len(out))
		}
		again := flattener{}
		if err := again.glyph(out); err != nil || !bytes.Equal(again.out, out) {
			t.Fatalf("% x flattened to % x, which flattens to % x, %v", code, out, again.out, err)
		}
	})
}
