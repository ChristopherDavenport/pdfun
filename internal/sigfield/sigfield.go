// Package sigfield appends a signature to a PDF file as an incremental
// update (ISO 32000-2, 12.8): a signature dictionary whose /Contents is
// reserved and then filled in over the /ByteRange it leaves, and a
// signature field for it. The field is a new one, invisible on the first
// page or with a widget and an appearance where the caller places it, or
// an empty one the document has. The form gets /SigFlags 3 and, before PDF
// 2.0, the PAdES extension is declared. It writes through internal/incr,
// so every cross-reference form, hybrid files included, is read whole.
//
// Prepare and Embed are the two halves of Append, for a signature that is
// made elsewhere. Both signatures (package sign) and document timestamps
// (internal/dts) are written with it.
//
// A seed value dictionary (/SV) of an existing field is the caller's to
// honour: Spec.Seed is given the field.
package sigfield

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/christopherdavenport/pdfun/internal/geom"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/digitorus/pdf"
)

// ErrTooLarge is returned when the contents do not fit the reserved space.
var ErrTooLarge = errors.New("signature contents larger than the space reserved for them")

// ErrFieldSigned is returned when the field to sign holds a signature.
var ErrFieldSigned = errors.New("the signature field is already signed")

// Spec describes the signature to append.
type Spec struct {
	// Entries are the signature dictionary's entries other than /ByteRange,
	// /Contents and /Reference, e.g. "/Type /Sig /Filter /Adobe.PPKLite
	// /SubFilter /ETSI.CAdES.detached /M (D:...)".
	Entries []byte
	// Reserve is the space for /Contents, in bytes.
	Reserve int
	// Hash digests the bytes the signature covers.
	Hash crypto.Hash
	// FieldPrefix starts the name of a new field that Field does not name.
	FieldPrefix string
	// Field, when set, is the fully qualified name of the field to sign: an
	// empty signature field the document has, or else the name of the new
	// one.
	Field string
	// Page and Rect place a new field's widget: the page, counted from 1 (0
	// means the first), and the rectangle as the page is shown (package
	// geom). A Rect without area makes the field invisible. A field the
	// document has keeps its own place.
	Page int
	Rect [4]float64
	// Appearance, if set, adds the normal appearance of a widget that has
	// an area: a form XObject whose box is the given width and height, the
	// widget's as shown, and whose matrix is geom.Turn(rotate), the turn of
	// the widget's page.
	Appearance func(u *incr.Update, width, height float64, rotate int) (pdf.Ptr, error)
	// DocMDP, when 1 to 3, makes it a certification signature with that
	// access permission (12.8.2.2): a /Reference to the DocMDP transform,
	// and the catalog's /Perms naming the signature.
	DocMDP int
	// Check, if set, is called with the reader of the file before anything
	// is written, to refuse a document the signature may not be added to.
	Check func(r *pdf.Reader) error
	// Seed, if set, is called with the field to sign when the document has
	// it, before anything is written: to refuse a signature the field's
	// seed values rule out, or to change Hash and DocMDP to what they ask
	// for.
	Seed func(field pdf.Value, s *Spec) error
}

// Prepared is an update that adds a signature whose /Contents is still
// empty.
type Prepared struct {
	// Update, appended to the file, makes the file to sign.
	Update []byte
	// Digest is the digest of the bytes the signature covers.
	Digest []byte
	// ContentsAt is the offset in Update of the /Contents string, and
	// Reserve the number of bytes it has room for.
	ContentsAt, Reserve int
	// Hash is the digest algorithm of Digest: the Spec's, or the one its
	// Seed chose.
	Hash crypto.Hash
}

// Append writes to w an update that adds the signature spec describes to
// the PDF file src. contents is given the digest of the covered bytes and
// returns what goes in /Contents.
func Append(w io.Writer, src io.ReaderAt, size int64, spec Spec, contents func(digest []byte) ([]byte, error)) error {
	p, err := Prepare(src, size, spec)
	if err != nil {
		return err
	}
	c, err := contents(p.Digest)
	if err != nil {
		return err
	}
	if err := Embed(p.Update, p.ContentsAt, p.Reserve, c); err != nil {
		return err
	}
	_, err = w.Write(p.Update)
	return err
}

// Embed writes contents into the empty /Contents string at offset at of
// update, which has room for reserve bytes.
func Embed(update []byte, at, reserve int, contents []byte) error {
	if len(contents) > reserve {
		return fmt.Errorf("%w: %d > %d bytes", ErrTooLarge, len(contents), reserve)
	}
	// Compared this way round, numbers near the limits of int cannot wrap.
	if at < 0 || reserve <= 0 || reserve > (len(update)-2)/2 || at > len(update)-2-2*reserve {
		return errors.New("no signature placeholder at the offset")
	}
	end := at + 2 + 2*reserve // < hex >
	if update[at] != '<' || update[end-1] != '>' {
		return errors.New("no signature placeholder at the offset")
	}
	for _, c := range update[at+1 : end-1] {
		if c != '0' {
			return errors.New("the signature placeholder is not empty")
		}
	}
	hex.Encode(update[at+1:], contents)
	return nil
}

// Prepare returns the update that adds the signature spec describes to the
// PDF file src, its /Contents empty, and the digest of the bytes the
// signature covers.
func Prepare(src io.ReaderAt, size int64, spec Spec) (*Prepared, error) {
	if spec.Reserve <= 0 || !spec.Hash.Available() {
		return nil, errors.New("no space reserved, or no hash")
	}
	if spec.DocMDP < 0 || spec.DocMDP > 3 {
		return nil, fmt.Errorf("DocMDP permission %d out of range", spec.DocMDP)
	}
	u, err := incr.Open(src, size)
	if err != nil {
		return nil, err
	}
	r := u.Reader()
	root := r.Trailer().Key("Root")
	if spec.Check != nil {
		if err := spec.Check(r); err != nil {
			return nil, err
		}
	}
	var existing *field
	if spec.Field != "" {
		if existing, err = findField(root, spec.Field); err != nil {
			return nil, err
		}
	}
	if existing != nil && spec.Seed != nil {
		if err := spec.Seed(existing.v, &spec); err != nil {
			return nil, fmt.Errorf("field %q: %w", spec.Field, err)
		}
		if spec.DocMDP < 0 || spec.DocMDP > 3 || !spec.Hash.Available() {
			return nil, errors.New("seed values left no usable hash or permission")
		}
	}
	if spec.DocMDP > 0 {
		signed, err := HasSignatures(root)
		if err != nil {
			return nil, err
		}
		if signed {
			return nil, errors.New("a certification signature must be the document's first signature")
		}
	}

	sig := u.Reserve()
	var added pdf.Ptr // the new field, to add to the form
	var refs []byte   // the signature's /Reference entries
	if spec.DocMDP > 0 {
		refs = fmt.Appendf(refs, "<</Type /SigRef /TransformMethod /DocMDP /TransformParams <</Type /TransformParams /P %d /V /1.2>>>>", spec.DocMDP)
	}
	if existing != nil {
		lock, err := signField(u, existing, sig, spec)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", spec.Field, err)
		}
		refs = append(refs, lock...)
	} else if added, err = addWidget(u, r, root, sig, spec); err != nil {
		return nil, err
	}

	// The signature dictionary, with fixed-width placeholders.
	const brHolder = "/ByteRange [0 0000000000 0000000000 0000000000]"
	sigBody := append([]byte("<<"), spec.Entries...)
	if len(refs) > 0 {
		sigBody = append(append(append(sigBody, "\n/Reference ["...), refs...), ']')
	}
	sigBody = append(sigBody, '\n')
	brIn := len(sigBody) // where the placeholders are in the body
	sigBody = append(sigBody, brHolder+"\n/Contents "...)
	cIn := len(sigBody)
	sigBody = append(sigBody, '<')
	sigBody = append(sigBody, bytes.Repeat([]byte("0"), 2*spec.Reserve)...)
	sigBody = append(sigBody, ">>>"...)
	if err := u.Set(sig, sigBody); err != nil {
		return nil, err
	}

	formEntry, err := addField(u, root, added)
	if err != nil {
		return nil, fmt.Errorf("/AcroForm: %w", err)
	}
	skip, entries, err := u.DeclarePAdES(root)
	if err != nil {
		return nil, fmt.Errorf("declare the PAdES extension: %w", err)
	}
	if formEntry != nil {
		skip = append(skip, "AcroForm")
		entries = append(entries, formEntry...)
	}
	if spec.DocMDP > 0 {
		perms, err := permsWith(u, root, sig)
		if err != nil {
			return nil, fmt.Errorf("/Perms: %w", err)
		}
		skip = append(skip, "Perms")
		entries = append(entries, perms...)
	}
	if len(entries) > 0 {
		cb, err := incr.AppendDictEntries([]byte("<<"), root, u.Root(), skip...)
		if err != nil {
			return nil, fmt.Errorf("copy catalog: %w", err)
		}
		if err := u.Set(u.Root(), append(append(cb, entries...), "\n>>"...)); err != nil {
			return nil, err
		}
	}

	var upd bytes.Buffer
	if _, err := u.WriteTo(&upd); err != nil {
		return nil, err
	}
	b := upd.Bytes()

	// The placeholders in the update. They are not searched for: entries
	// before them, such as a lock's field names, may hold the same bytes.
	at, ok := u.BodyAt(sig)
	if !ok {
		return nil, errors.New("signature object not found in the update")
	}
	brAt, cAt := at+brIn, at+cIn
	cEnd := cAt + 2 + 2*spec.Reserve // < hex >
	total := size + int64(len(b))
	a, z := size+int64(cAt), size+int64(cEnd)
	br := fmt.Sprintf("/ByteRange [0 %010d %010d %010d]", a, z, total-z)
	if len(br) != len(brHolder) {
		return nil, errors.New("file too large for the byte range placeholder")
	}
	copy(b[brAt:], br)

	h := spec.Hash.New()
	if _, err := io.Copy(h, io.NewSectionReader(src, 0, size)); err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	h.Write(b[:cAt])
	h.Write(b[cEnd:])
	return &Prepared{Update: b, Digest: h.Sum(nil), ContentsAt: cAt, Reserve: spec.Reserve, Hash: spec.Hash}, nil
}

// addWidget adds a new signature field, merged with its widget annotation,
// to a page, and returns it.
func addWidget(u *incr.Update, r *pdf.Reader, root pdf.Value, sig pdf.Ptr, spec Spec) (pdf.Ptr, error) {
	n := spec.Page
	if n == 0 {
		n = 1
	}
	page, err := geom.Find(r, n)
	if err != nil {
		return pdf.Ptr{}, err
	}
	if !geom.Finite(spec.Rect) {
		return pdf.Ptr{}, errors.New("the rectangle is not finite")
	}
	shown := geom.Normal(spec.Rect)
	width, height := shown[2]-shown[0], shown[3]-shown[1]
	visible := width > 0 && height > 0
	if !visible && spec.Appearance != nil {
		return pdf.Ptr{}, errors.New("an appearance needs a rectangle with an area")
	}
	// An invisible field needs nothing of the page's geometry.
	var rect [4]float64
	var view geom.Page
	if visible {
		if view, err = geom.Of(page); err != nil {
			return pdf.Ptr{}, fmt.Errorf("page %d: %w", n, err)
		}
		rect = view.Rect(shown)
	}

	field := u.Reserve()
	name := spec.Field
	if name == "" {
		if name, err = fieldName(root, spec.FieldPrefix, field); err != nil {
			return pdf.Ptr{}, err
		}
	} else if strings.Contains(name, ".") {
		return pdf.Ptr{}, fmt.Errorf("no field %q, and a new field's name cannot hold a period", name)
	}
	// Print and Locked (ISO 32000-2, Table 167).
	fb := []byte("<</Type /Annot /Subtype /Widget /FT /Sig /F 132 /Rect [")
	for i, v := range rect {
		if i > 0 {
			fb = append(fb, ' ')
		}
		fb = strconv.AppendFloat(fb, v, 'f', -1, 64)
	}
	fb = incr.AppendText(append(fb, "] /T "...), name)
	fb = incr.AppendRef(append(fb, " /V "...), sig)
	fb = incr.AppendRef(append(fb, " /P "...), page.GetPtr())
	if visible && spec.Appearance != nil {
		ap, err := spec.Appearance(u, width, height, view.Rotate)
		if err != nil {
			return pdf.Ptr{}, fmt.Errorf("appearance: %w", err)
		}
		fb = append(incr.AppendRef(append(fb, " /AP <</N "...), ap), ">>"...)
		if view.Rotate != 0 {
			// The widget is turned against the page (Table 192).
			fb = fmt.Appendf(fb, " /MK <</R %d>>", view.Rotate)
		}
	}
	if err := u.Set(field, append(fb, ">>"...)); err != nil {
		return pdf.Ptr{}, err
	}
	if err := u.Extend(page, "Annots", field); err != nil {
		return pdf.Ptr{}, fmt.Errorf("page /Annots: %w", err)
	}
	return field, nil
}

// field is a field of the document's form.
type field struct {
	v   pdf.Value
	ft  string // its type, its own or inherited
	own bool   // it is an indirect object of its own
}

// maxFields bounds the walk of the field tree.
const maxFields = 1 << 16

// eachField calls fn with the fields of the document's form and their
// fully qualified names, widgets of a field included under its name, until
// fn returns false.
func eachField(root pdf.Value, fn func(f field, name string) bool) error {
	seen := map[pdf.Ptr]bool{}
	visited := 0
	var walk func(kids pdf.Value, prefix, ft string, depth int) (bool, error)
	walk = func(kids pdf.Value, prefix, ft string, depth int) (bool, error) {
		if kids.Kind() != pdf.Array {
			return true, nil
		}
		if depth > 32 {
			return false, errors.New("field tree nested too deeply")
		}
		for i := range kids.Len() {
			v := kids.Index(i)
			if v.Kind() != pdf.Dict {
				continue
			}
			p := v.GetPtr()
			own := p.GetID() != 0 && p != kids.GetPtr()
			if own {
				if seen[p] {
					continue
				}
				seen[p] = true
			}
			if visited++; visited > maxFields {
				return false, errors.New("too many form fields")
			}
			name := prefix
			if t := v.Key("T").Text(); t != "" {
				name = strings.TrimPrefix(prefix+"."+t, ".")
			}
			fieldType := ft
			if t := v.Key("FT").Name(); t != "" {
				fieldType = t
			}
			if !fn(field{v: v, ft: fieldType, own: own}, name) {
				return false, nil
			}
			if more, err := walk(v.Key("Kids"), name, fieldType, depth+1); err != nil || !more {
				return false, err
			}
		}
		return true, nil
	}
	_, err := walk(root.Key("AcroForm").Key("Fields"), "", "", 0)
	return err
}

// findField returns the empty signature field of that fully qualified
// name, or nil when the document has no field of the name.
func findField(root pdf.Value, name string) (*field, error) {
	var found *field
	err := eachField(root, func(f field, n string) bool {
		if n != name || f.v.Key("T").IsNull() {
			return true
		}
		found = &f
		return false
	})
	if err != nil || found == nil {
		return nil, err
	}
	switch {
	case found.ft != "Sig":
		return nil, fmt.Errorf("field %q is not a signature field", name)
	case !found.v.Key("V").IsNull():
		return nil, fmt.Errorf("field %q: %w", name, ErrFieldSigned)
	case !found.own:
		return nil, fmt.Errorf("field %q is not an indirect object", name)
	}
	return found, nil
}

// signField sets sig as the value of an empty signature field of the
// document, gives its widget the appearance, and returns the signature
// reference the field's /Lock asks for, if any.
func signField(u *incr.Update, f *field, sig pdf.Ptr, spec Spec) ([]byte, error) {
	fp := f.v.GetPtr()
	widget := f.v
	if kids := f.v.Key("Kids"); !kids.IsNull() {
		if kids.Kind() != pdf.Array || kids.Len() != 1 || kids.Index(0).Kind() != pdf.Dict {
			return nil, errors.New("want one widget")
		}
		widget = kids.Index(0)
		if wp := widget.GetPtr(); wp.GetID() == 0 || wp == fp || wp == kids.GetPtr() {
			return nil, errors.New("its widget is not an indirect object")
		}
	}
	var ap []byte
	if spec.Appearance != nil {
		if width, height, rotate, ok := widgetSize(widget); ok {
			p, err := spec.Appearance(u, width, height, rotate)
			if err != nil {
				return nil, fmt.Errorf("appearance: %w", err)
			}
			ap = append(incr.AppendRef([]byte("/AP <</N "), p), ">>\n"...)
		}
	}
	lock, err := fieldMDP(f.v.Key("Lock"), u.Root())
	if err != nil {
		return nil, err
	}

	merged := widget.GetPtr() == fp
	skip := []string{"V"}
	if merged && ap != nil {
		skip = append(skip, "AP")
	}
	body, err := incr.AppendDictEntries([]byte("<<"), f.v, fp, skip...)
	if err != nil {
		return nil, err
	}
	body = append(incr.AppendRef(append(body, "/V "...), sig), '\n')
	if merged {
		body = append(body, ap...)
	}
	if err := u.Set(fp, append(body, ">>"...)); err != nil {
		return nil, err
	}
	if !merged && ap != nil {
		wp := widget.GetPtr()
		wb, err := incr.AppendDictEntries([]byte("<<"), widget, wp, "AP")
		if err != nil {
			return nil, err
		}
		if err := u.Set(wp, append(append(wb, ap...), ">>"...)); err != nil {
			return nil, err
		}
	}
	return lock, nil
}

// widgetSize returns the width and height of a widget as it is shown, and
// the turn of its page; ok is false for a widget without an area. A widget
// that does not name its page with /P is taken to be on one that is not
// turned.
func widgetSize(widget pdf.Value) (width, height float64, rotate int, ok bool) {
	r := widget.Key("Rect")
	if r.Kind() != pdf.Array || r.Len() != 4 {
		return 0, 0, 0, false
	}
	var rect [4]float64
	for i := range rect {
		rect[i] = r.Index(i).Float64()
	}
	if !geom.Finite(rect) {
		return 0, 0, 0, false
	}
	view := geom.Page{Unit: 1}
	if page := widget.Key("P"); page.Kind() == pdf.Dict {
		if v, err := geom.Of(page); err == nil {
			view = v
		}
	}
	width, height = view.Shown(rect)
	return width, height, view.Rotate, width > 0 && height > 0
}

// fieldMDP returns the signature reference dictionary for a signature
// field's lock dictionary (ISO 32000-2, 12.7.5.5 and 12.8.2.4): the fields
// the signature locks. It returns nil when the field has none.
func fieldMDP(lock pdf.Value, root pdf.Ptr) ([]byte, error) {
	if lock.IsNull() {
		return nil, nil
	}
	if lock.Kind() != pdf.Dict {
		return nil, errors.New("/Lock is not a dictionary")
	}
	action := lock.Key("Action").Name()
	b := []byte("<</Type /SigRef /TransformMethod /FieldMDP /TransformParams <</Type /TransformParams /Action ")
	b = incr.AppendName(b, action)
	switch action {
	case "All":
	case "Include", "Exclude":
		fields := lock.Key("Fields")
		if fields.Kind() != pdf.Array {
			return nil, errors.New("/Lock has no /Fields")
		}
		var err error
		if b, err = incr.AppendValue(append(b, " /Fields "...), fields, fields.GetPtr()); err != nil {
			return nil, fmt.Errorf("/Lock /Fields: %w", err)
		}
	default:
		return nil, fmt.Errorf("/Lock /Action is %q", action)
	}
	if p := lock.Key("P"); p.Kind() == pdf.Integer && p.Int64() >= 1 && p.Int64() <= 3 {
		b = fmt.Appendf(b, " /P %d", p.Int64())
	}
	b = incr.AppendRef(append(b, " /V /1.2>> /Data "...), root)
	return append(b, ">>"...), nil
}

// HasSignatures reports whether a field of the document is a signed
// signature field. A field tree that cannot be walked to its end is an
// error unless a signature was found before: a signed field may come after
// the damage, so "none" is not an answer to give.
func HasSignatures(root pdf.Value) (bool, error) {
	signed := false
	err := eachField(root, func(f field, _ string) bool {
		signed = f.ft == "Sig" && f.v.Key("V").Kind() == pdf.Dict
		return !signed
	})
	if signed {
		return true, nil
	}
	return false, err
}

// DocMDP returns the access permission of the document's certification
// signature, or 0 when it has none (ISO 32000-2, 12.8.2.2; a missing /P
// means 2).
func DocMDP(root pdf.Value) int {
	sig := root.Key("Perms").Key("DocMDP")
	if sig.Kind() != pdf.Dict {
		return 0
	}
	refs := sig.Key("Reference")
	for i := range refs.Len() {
		ref := refs.Index(i)
		if ref.Key("TransformMethod").Name() != "DocMDP" {
			continue
		}
		p := ref.Key("TransformParams").Key("P")
		if p.IsNull() {
			return 2
		}
		return int(p.Int64())
	}
	return 0
}

// permsWith returns the catalog entry /Perms with /DocMDP set to sig,
// keeping its other entries.
func permsWith(u *incr.Update, root pdf.Value, sig pdf.Ptr) ([]byte, error) {
	b := []byte("/Perms <<")
	if perms := root.Key("Perms"); perms.Kind() == pdf.Dict {
		owner := u.Root()
		if p := perms.GetPtr(); p.GetID() != 0 && p != owner {
			owner = p
		}
		var err error
		if b, err = incr.AppendDictEntries(b, perms, owner, "DocMDP"); err != nil {
			return nil, err
		}
	}
	b = incr.AppendRef(append(b, "/DocMDP "...), sig)
	return append(b, ">>\n"...), nil
}

// fieldName returns a name no top-level field has.
func fieldName(root pdf.Value, prefix string, field pdf.Ptr) (string, error) {
	taken := map[string]bool{}
	fields := root.Key("AcroForm").Key("Fields")
	for i := range fields.Len() {
		taken[fields.Index(i).Key("T").Text()] = true
	}
	base := prefix + strconv.Itoa(int(field.GetID()))
	for i := 0; i < 100; i++ {
		name := base
		if i > 0 {
			name += "_" + strconv.Itoa(i)
		}
		if !taken[name] {
			return name, nil
		}
	}
	return "", errors.New("no free field name")
}

// addField adds the field, if there is one, to /AcroForm /Fields and sets
// /SigFlags to say the document has signatures and is to be changed only by
// appending. An indirect form dictionary is replaced in the update;
// otherwise the catalog entry for the new one is returned.
func addField(u *incr.Update, root pdf.Value, field pdf.Ptr) ([]byte, error) {
	catalog := u.Root()
	form := root.Key("AcroForm")
	if !form.IsNull() && form.Kind() != pdf.Dict {
		return nil, fmt.Errorf("is %v, not a dictionary", form.Kind())
	}
	add := field.GetID() != 0
	flags := form.Key("SigFlags").Int64() | 3
	if !add && flags == form.Key("SigFlags").Int64() {
		return nil, nil
	}
	fp := form.GetPtr()
	formIndirect := !form.IsNull() && fp.GetID() != 0 && fp != catalog
	owner := catalog
	if formIndirect {
		owner = fp
	}

	// The form dictionary's new body.
	fb := []byte("<<")
	skip := []string{"SigFlags"}
	if add {
		skip = append(skip, "Fields")
	}
	if !form.IsNull() {
		var err error
		if fb, err = incr.AppendDictEntries(fb, form, owner, skip...); err != nil {
			return nil, err
		}
	}
	fields := form.Key("Fields")
	switch fptr := fields.GetPtr(); {
	case !add:
	case fields.Kind() == pdf.Array && fptr.GetID() != 0 && fptr != owner:
		// /Fields is its own object: replace it, refer to it as before.
		body, err := incr.AppendArray(nil, fields, fptr, field)
		if err != nil {
			return nil, err
		}
		if err := u.Set(fptr, body); err != nil {
			return nil, err
		}
		fb = incr.AppendRef(append(fb, "/Fields "...), fptr)
	default:
		var err error
		if fb, err = incr.AppendArray(append(fb, "/Fields "...), fields, owner, field); err != nil {
			return nil, fmt.Errorf("/Fields %w", err)
		}
	}
	fb = fmt.Appendf(fb, "\n/SigFlags %d>>", flags)

	if formIndirect {
		return nil, u.Set(fp, fb)
	}
	return append(append([]byte("/AcroForm "), fb...), '\n'), nil
}
