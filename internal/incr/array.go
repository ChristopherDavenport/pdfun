package incr

import (
	"fmt"

	"github.com/digitorus/pdf"
)

// Extend adds refs to the array under key in the dictionary d of the
// file, which is an indirect object: in place when the array is an object
// of its own, else by rewriting d. A missing array is made. It reads d
// from the file, so a second change to d in the same update must be made
// in the same call.
func (u *Update) Extend(d pdf.Value, key string, refs ...pdf.Ptr) error {
	self := d.GetPtr()
	arr := d.Key(key)
	if ap := arr.GetPtr(); arr.Kind() == pdf.Array && ap.GetID() != 0 && ap != self {
		body, err := AppendArray(nil, arr, ap, refs...)
		if err != nil {
			return err
		}
		return u.Set(ap, body)
	}
	if !arr.IsNull() && arr.Kind() != pdf.Array {
		return fmt.Errorf("/%s is %v, not an array", key, arr.Kind())
	}
	body, err := AppendDictEntries([]byte("<<"), d, self, key)
	if err != nil {
		return err
	}
	body = AppendName(body, key)
	body = append(body, ' ')
	if body, err = AppendArray(body, arr, self, refs...); err != nil {
		return err
	}
	return u.Set(self, append(body, ">>"...))
}

// AppendArray appends arr, read from the object self (arr's own object, or
// the one it is direct in), with refs added at its end. A null arr is an
// empty array; anything else that is no array is refused.
func AppendArray(dst []byte, arr pdf.Value, self pdf.Ptr, refs ...pdf.Ptr) ([]byte, error) {
	if !arr.IsNull() && arr.Kind() != pdf.Array {
		return nil, fmt.Errorf("is %v, not an array", arr.Kind())
	}
	dst = append(dst, '[')
	sep := false
	if !arr.IsNull() {
		// At depth 0 AppendValue writes the array itself, not a reference.
		v, err := AppendValue(nil, arr, self)
		if err != nil {
			return nil, err
		}
		if inner := v[1 : len(v)-1]; len(inner) > 0 {
			dst, sep = append(dst, inner...), true
		}
	}
	for _, ref := range refs {
		if sep {
			dst = append(dst, ' ')
		}
		dst, sep = AppendRef(dst, ref), true
	}
	return append(dst, ']'), nil
}
