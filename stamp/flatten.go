package stamp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/christopherdavenport/pdfun/internal/geom"
	"github.com/christopherdavenport/pdfun/internal/incr"
	"github.com/christopherdavenport/pdfun/internal/sigfield"
	"github.com/digitorus/pdf"
)

var (
	// ErrAppearances is returned by Flatten for a form whose fields cannot
	// be drawn as they would be shown: the form asks the viewer to make
	// the appearances (/NeedAppearances true), is an XFA form, or a
	// visible widget of a field that has a value has no appearance
	// stream, or one that is not a form with a box.
	ErrAppearances = errors.New("the form's fields cannot be drawn as they would be shown")
	// ErrNoFields is returned by Flatten for a document that has no form
	// fields to flatten.
	ErrNoFields = errors.New("the document has no form fields to flatten")
)

// FlattenOptions say what Flatten leaves alone.
type FlattenOptions struct {
	// KeepSignatureFields leaves signature fields, and the form with only
	// them, in place, so that an empty one can still be signed
	// (sign.Options.Field).
	KeepSignatureFields bool
}

// Bounds of the walks of the page tree and of the field tree, which guard
// against loops: inspect's and sigfield's.
const (
	maxPageDepth  = 64
	maxPageNodes  = 1 << 20
	maxAnnots     = 1 << 20
	maxFields     = 1 << 16
	maxFieldDepth = 32
)

// Annotation flags Hidden and NoView (ISO 32000-2, Table 167): the
// annotation is not shown.
const notShown = 2 | 32

// Flatten writes to w an update that makes the PDF file src's form fields
// page content: the appearance each field's widget has, which shows the
// field's value, is drawn into the page's content where the widget lies,
// the widgets are taken off the pages and the form out of the catalog.
// What was filled in is then fixed, as a document is wanted before it is
// signed. Appended to src, the update makes the flattened file.
//
// Flatten draws the appearances the document has and makes none; a form
// that leaves them to the viewer is refused with ErrAppearances. Widgets
// that are hidden (the Hidden or NoView flag) are removed without being
// drawn; the other flags, among them Print and NoRotate, and optional
// content are not regarded. A document without
// form fields is an error (ErrNoFields), a signed one is refused with
// ErrSigned.
func Flatten(w io.Writer, src io.ReaderAt, size int64, opts FlattenOptions) error {
	u, err := incr.Open(src, size)
	if err != nil {
		return err
	}
	root := u.Reader().Trailer().Key("Root")
	if signed, err := sigfield.HasSignatures(root); err != nil {
		return fmt.Errorf("/AcroForm: %w", err)
	} else if signed {
		return ErrSigned
	}
	form := root.Key("AcroForm")
	if err := form.Err(); err != nil {
		return fmt.Errorf("/AcroForm: %w", err)
	}
	if !form.IsNull() && form.Kind() != pdf.Dict {
		return fmt.Errorf("/AcroForm is a %v, not a dictionary", form.Kind())
	}
	// An XFA form is shown from its XML; the fields and pages here are at
	// most a stand-in for it.
	if !form.Key("XFA").IsNull() {
		return fmt.Errorf("%w: it is an XFA form", ErrAppearances)
	}

	// The copies of pages may grow the file by this much: a page tree that
	// hands large resources down to many small pages would otherwise have
	// them written once for each page.
	f := &flattener{u: u, keepSig: opts.KeepSignatureFields, seen: map[pdf.Ptr]bool{}, room: 32<<20 + 16*min(size, 1<<40)}
	if err := f.walk(root.Key("Pages"), root.GetPtr(), 0); err != nil {
		return err
	}

	// The form's top-level fields: which stay, and how many go.
	fields := form.Key("Fields")
	keep := make([]bool, fields.Len())
	if opts.KeepSignatureFields {
		if keep, err = signatureFields(fields); err != nil {
			return fmt.Errorf("/AcroForm: %w", err)
		}
	}
	kept, dropped := 0, 0
	for i := range fields.Len() {
		switch {
		case keep[i]:
			kept++
		case fields.Index(i).Kind() == pdf.Dict:
			dropped++
		}
	}
	if len(f.pages) == 0 && dropped == 0 {
		return ErrNoFields
	}
	if form.Key("NeedAppearances").Bool() {
		return fmt.Errorf("%w: the form leaves them to the viewer (/NeedAppearances)", ErrAppearances)
	}

	for _, p := range f.pages {
		if err := f.flatten(p); err != nil {
			return fmt.Errorf("page %d: %w", p.number, err)
		}
	}

	var entry []byte // the catalog's new /AcroForm, if it has one
	switch {
	case form.IsNull():
	case kept == 0:
		// The form goes; the catalog is written without it below.
	case dropped > 0:
		if entry, err = rewriteForm(u, form, keep); err != nil {
			return fmt.Errorf("/AcroForm: %w", err)
		}
	}
	if !form.IsNull() && (kept == 0 || entry != nil) {
		body, err := incr.AppendDictEntries([]byte("<<"), root, u.Root(), "AcroForm")
		if err != nil {
			return fmt.Errorf("copy catalog: %w", err)
		}
		if err := u.Set(u.Root(), append(append(body, entry...), ">>"...)); err != nil {
			return err
		}
	}
	_, err = u.WriteTo(w)
	return err
}

// FlattenBytes flattens the form of the PDF file in and returns the
// flattened file, of which in is a prefix.
func FlattenBytes(in []byte, opts FlattenOptions) ([]byte, error) {
	var upd bytes.Buffer
	if err := Flatten(&upd, bytes.NewReader(in), int64(len(in)), opts); err != nil {
		return nil, err
	}
	return append(bytes.Clone(in), upd.Bytes()...), nil
}

// flattener flattens the widgets of one update.
type flattener struct {
	u       *incr.Update
	keepSig bool

	seen   map[pdf.Ptr]bool // the indirect page tree nodes reached so far
	nodes  int              // page tree nodes visited
	annots int              // annotations looked at
	count  int              // pages found
	pages  []flatPage       // the pages with widgets to flatten, in order
	room   int64            // bytes the pages' copies and drawing may still take
}

// flatPage is a page with widgets to flatten.
type flatPage struct {
	v      pdf.Value
	number int    // counted from 1
	drop   []bool // for each entry of /Annots: it is a widget to flatten
}

// walk finds the pages under node, a page tree node that container holds,
// that have widgets to flatten. It does not go by /Count, which a file may
// have wrong. A node reached twice is an error: a loop, or a subtree
// shared by two parents, whose pages would be flattened twice.
func (f *flattener) walk(node pdf.Value, container pdf.Ptr, depth int) error {
	if node.Kind() != pdf.Dict {
		return nil
	}
	// A loop the pointers do not show (a reference to the node holding it
	// looks like a direct kid) is stopped by the number of nodes.
	if f.nodes++; f.nodes > maxPageNodes {
		return errors.New("the page tree has too many nodes, or loops")
	}
	p := node.GetPtr()
	own := p.GetID() != 0 && p != container
	if own {
		if f.seen[p] {
			return fmt.Errorf("object %d is reached twice: the page tree loops or shares a node", p.GetID())
		}
		f.seen[p] = true
	}
	kids := node.Key("Kids")
	if node.Key("Type").Name() != "Pages" && kids.IsNull() {
		f.count++
		return f.find(node, own)
	}
	if kids.Kind() != pdf.Array {
		return nil
	}
	if depth >= maxPageDepth {
		return fmt.Errorf("page tree nested deeper than %d", maxPageDepth)
	}
	for i := range kids.Len() {
		if err := f.walk(kids.Index(i), kids.GetPtr(), depth+1); err != nil {
			return err
		}
	}
	return nil
}

// find notes the page if it has widgets to flatten. It returns ErrSigned
// for a signed signature field's widget, which the form's field tree may
// have lost.
func (f *flattener) find(page pdf.Value, own bool) error {
	annots := page.Key("Annots")
	if annots.Kind() != pdf.Array || annots.Len() == 0 {
		return nil
	}
	// Pages may share an array, so the file's size does not bound this.
	if f.annots += annots.Len(); f.annots > maxAnnots {
		return errors.New("the pages have too many annotations")
	}
	drop := make([]bool, annots.Len())
	some := false
	for i := range drop {
		a := annots.Index(i)
		if a.Kind() != pdf.Dict || a.Key("Subtype").Name() != "Widget" {
			continue
		}
		// A widget is its field, or the field is up its /Parent chain,
		// which hands down the type and the value as a page tree does
		// its attributes.
		if geom.Inherited(a, "FT").Name() == "Sig" {
			if geom.Inherited(a, "V").Kind() == pdf.Dict {
				return ErrSigned
			}
			if f.keepSig {
				continue
			}
		}
		drop[i], some = true, true
	}
	if !some {
		return nil
	}
	if !own {
		return fmt.Errorf("page %d has form fields and is not an indirect object", f.count)
	}
	f.pages = append(f.pages, flatPage{v: page, number: f.count, drop: drop})
	return nil
}

// flatten draws the page's widgets to flatten into its content and takes
// them out of its /Annots, in one rewrite of the page.
func (f *flattener) flatten(p flatPage) error {
	annots := p.v.Key("Annots")
	// A direct array or annotation reports the pointer of the object that
	// holds it.
	container := annots.GetPtr()
	type drawn struct {
		form int // the index of its form
		m    [6]float64
	}
	var (
		forms []pdf.Ptr
		index = map[pdf.Ptr]int{}
		draws []drawn
		err   error
	)
	rest, left := []byte("/Annots ["), 0
	for i := range p.drop {
		a := annots.Index(i)
		if !p.drop[i] {
			// What stays, stays as it was: a reference, or a direct object.
			if left > 0 {
				rest = append(rest, ' ')
			}
			if ptr := a.GetPtr(); ptr.GetID() != 0 && ptr != container {
				rest = incr.AppendRef(rest, ptr)
			} else if rest, err = incr.AppendValue(rest, a, container); err != nil {
				return fmt.Errorf("/Annots [%d]: %w", i, err)
			}
			left++
			continue
		}
		ap, m, err := shown(a)
		if err != nil {
			return err
		}
		if ap.GetID() == 0 {
			continue
		}
		// Widgets often share an appearance; the page names it once.
		at, ok := index[ap]
		if !ok {
			at = len(forms)
			index[ap], forms = at, append(forms, ap)
		}
		draws = append(draws, drawn{at, m})
	}

	// An /Annots array that is an object of its own is no longer referred
	// to: the page holds the new one.
	ch := pageChange{prefix: "PdfunF", forms: forms, skip: []string{"Annots"}}
	if left > 0 {
		ch.entries = append(rest, "]\n"...)
	}
	ch.draws = func(names []string) []byte {
		var b []byte
		for _, d := range draws {
			b = append(b, 'q')
			for _, v := range d.m {
				b = strconv.AppendFloat(append(b, ' '), v, 'f', -1, 64)
			}
			b = append(incr.AppendName(append(b, " cm "...), names[d.form]), " Do Q\n"...)
		}
		return b
	}
	n, err := rewritePage(f.u, p.v, ch)
	if err != nil {
		return err
	}
	if f.room -= int64(n); f.room < 0 {
		return errors.New("the pages' resources are too large to copy to each page with form fields")
	}
	return nil
}

// shown returns what a widget shows: its normal appearance, and the
// matrix that places it in the page's coordinates. The reference is zero
// for a widget that shows nothing. A widget that would show its field's
// value and has no appearance to show it with is an error.
func shown(w pdf.Value) (pdf.Ptr, [6]float64, error) {
	var none [6]float64
	rect, ok := numbers(w.Key("Rect"), 4)
	if !ok || w.Key("F").Int64()&notShown != 0 {
		return pdf.Ptr{}, none, nil
	}
	r := geom.Normal([4]float64(rect))
	if !(r[2] > r[0] && r[3] > r[1]) {
		return pdf.Ptr{}, none, nil
	}

	// The normal appearance is a form, or for a field with states, as a
	// check box has, a form for each, of which /AS names the one shown
	// (ISO 32000-2, 12.5.5).
	ap := w.Key("AP").Key("N")
	if ap.Kind() == pdf.Dict {
		ap = ap.Key(w.Key("AS").Name())
	}
	if ap.Kind() != pdf.Stream {
		ft := geom.Inherited(w, "FT").Name()
		switch {
		case ft == "Sig", !hasValue(geom.Inherited(w, "V"), ft):
		case ft == "Btn" && w.Key("AS").Name() == "Off":
			// A button that is off shows nothing, whatever the value of
			// its field: of a group of radio buttons, one is on.
		default:
			return pdf.Ptr{}, none, fmt.Errorf("%w: field %q has a value, and its widget no appearance", ErrAppearances, fieldName(w))
		}
		return pdf.Ptr{}, none, nil
	}
	ref := ap.GetPtr()
	if sub := ap.Key("Subtype"); ref.GetID() == 0 || !sub.IsNull() && sub.Name() != "Form" {
		return pdf.Ptr{}, none, fmt.Errorf("%w: the appearance of field %q is not a form", ErrAppearances, fieldName(w))
	}
	box, ok := numbers(ap.Key("BBox"), 4)
	if !ok {
		return pdf.Ptr{}, none, fmt.Errorf("%w: the appearance of field %q has no /BBox of four numbers", ErrAppearances, fieldName(w))
	}
	matrix := []float64{1, 0, 0, 1, 0, 0}
	if m := ap.Key("Matrix"); !m.IsNull() {
		if matrix, ok = numbers(m, 6); !ok {
			return pdf.Ptr{}, none, fmt.Errorf("%w: the /Matrix of the appearance of field %q is not six numbers", ErrAppearances, fieldName(w))
		}
	}
	m, ok := fit([4]float64(box), [6]float64(matrix), r)
	if !ok {
		return pdf.Ptr{}, none, nil
	}
	if !placeable(m) {
		return pdf.Ptr{}, none, fmt.Errorf("%w: the appearance of field %q does not fit its rectangle", ErrAppearances, fieldName(w))
	}
	return ref, m, nil
}

// fit returns the matrix that places an appearance with the given /BBox
// and /Matrix in the rectangle rect of the page (ISO 32000-2, 12.5.5,
// Algorithm 8.1): the box is transformed by the form's matrix, and what
// bounds the result is scaled and moved onto the rectangle. The form's
// own matrix is not part of it; drawing the form applies that. ok is false
// when the transformed box has no area, so that nothing can be shown.
func fit(box [4]float64, matrix [6]float64, rect [4]float64) (m [6]float64, ok bool) {
	var t [4]float64
	for i, c := range [4][2]float64{{box[0], box[1]}, {box[2], box[1]}, {box[0], box[3]}, {box[2], box[3]}} {
		x := matrix[0]*c[0] + matrix[2]*c[1] + matrix[4]
		y := matrix[1]*c[0] + matrix[3]*c[1] + matrix[5]
		if i == 0 {
			t = [4]float64{x, y, x, y}
		}
		t = [4]float64{min(t[0], x), min(t[1], y), max(t[2], x), max(t[3], y)}
	}
	// Not greater also when a number is not one.
	if !(t[2] > t[0] && t[3] > t[1]) {
		return m, false
	}
	sx, sy := (rect[2]-rect[0])/(t[2]-t[0]), (rect[3]-rect[1])/(t[3]-t[1])
	m = [6]float64{sx, 0, 0, sy, rect[0] - sx*t[0], rect[1] - sy*t[1]}
	// Six decimals place a mark more finely than it can be seen, and keep
	// the numbers short.
	for i, v := range m {
		if v = math.Round(v*1e6) / 1e6; v == 0 {
			v = 0 // not -0
		}
		m[i] = v
	}
	return m, true
}

// maxPlace bounds the numbers of a matrix that places an appearance: no
// page is as large (ISO 32000-2, Annex C), and a number far beyond it
// would be written with hundreds of digits.
const maxPlace = 1e9

// placeable reports whether a matrix's numbers are finite and within
// maxPlace.
func placeable(m [6]float64) bool {
	for _, v := range m {
		if math.IsNaN(v) || math.Abs(v) > maxPlace {
			return false
		}
	}
	return true
}

// numbers returns the n numbers of an array, or false when v is not an
// array of n finite numbers.
func numbers(v pdf.Value, n int) ([]float64, bool) {
	if v.Kind() != pdf.Array || v.Len() != n {
		return nil, false
	}
	out := make([]float64, n)
	for i := range out {
		e := v.Index(i)
		out[i] = e.Float64()
		if e.Kind() != pdf.Integer && e.Kind() != pdf.Real || math.IsNaN(out[i]) || math.IsInf(out[i], 0) {
			return nil, false
		}
	}
	return out, true
}

// hasValue reports whether v, the value of a field of type ft, is one its
// widgets show: not for a field without one, a button that is off, an
// empty text or a choice of nothing.
func hasValue(v pdf.Value, ft string) bool {
	switch v.Kind() {
	case pdf.Null:
		return false
	case pdf.Name:
		return ft != "Btn" || v.Name() != "Off"
	case pdf.String:
		return v.RawString() != ""
	case pdf.Array:
		return v.Len() > 0
	}
	return true
}

// fieldName returns the fully qualified name of a widget's field, for an
// error to name it by.
func fieldName(w pdf.Value) string {
	var parts []string
	for range maxFieldDepth {
		if w.Kind() != pdf.Dict {
			break
		}
		if t := w.Key("T").Text(); t != "" {
			parts = append(parts, t)
		}
		w = w.Key("Parent")
	}
	slices.Reverse(parts)
	name := strings.Join(parts, ".")
	if r := []rune(name); len(r) > 120 {
		name = string(r[:120]) + "..."
	}
	return name
}

// signatureFields reports, for each of the form's top-level fields,
// whether it is a signature field or has one below it.
func signatureFields(fields pdf.Value) ([]bool, error) {
	seen := map[pdf.Ptr]bool{}
	visited := 0
	var has func(v pdf.Value, container pdf.Ptr, ft string, depth int) (bool, error)
	has = func(v pdf.Value, container pdf.Ptr, ft string, depth int) (bool, error) {
		if v.Kind() != pdf.Dict {
			return false, nil
		}
		if depth > maxFieldDepth {
			return false, errors.New("field tree nested too deeply")
		}
		if visited++; visited > maxFields {
			return false, errors.New("too many form fields")
		}
		if p := v.GetPtr(); p.GetID() != 0 && p != container {
			if seen[p] {
				return false, nil
			}
			seen[p] = true
		}
		if t := v.Key("FT").Name(); t != "" {
			ft = t
		}
		if ft == "Sig" {
			return true, nil
		}
		kids := v.Key("Kids")
		for i := range kids.Len() {
			if sig, err := has(kids.Index(i), kids.GetPtr(), ft, depth+1); sig || err != nil {
				return sig, err
			}
		}
		return false, nil
	}
	keep := make([]bool, fields.Len())
	for i := range keep {
		var err error
		if keep[i], err = has(fields.Index(i), fields.GetPtr(), "", 0); err != nil {
			return nil, err
		}
	}
	return keep, nil
}

// rewriteForm writes the form with, of its top-level fields, only those
// to keep, and without /NeedAppearances, which nothing needs any more. An
// indirect form dictionary is replaced in the update; otherwise the
// catalog entry for the new one is returned.
//
// A top-level field is kept whole: one that has a signature field below it
// and other fields too keeps those in the field tree, though their widgets
// are drawn into the pages and taken off them like any other.
func rewriteForm(u *incr.Update, form pdf.Value, keep []bool) ([]byte, error) {
	catalog := u.Root()
	fp := form.GetPtr()
	indirect := fp.GetID() != 0 && fp != catalog
	owner := catalog
	if indirect {
		owner = fp
	}
	fb, err := incr.AppendDictEntries([]byte("<<"), form, owner, "Fields", "NeedAppearances")
	if err != nil {
		return nil, err
	}
	fields := form.Key("Fields")
	fptr := fields.GetPtr() // its own, or the owner's for a direct array
	arr, n := []byte{'['}, 0
	for i := range keep {
		if !keep[i] {
			continue
		}
		if n > 0 {
			arr = append(arr, ' ')
		}
		e := fields.Index(i)
		if p := e.GetPtr(); p.GetID() != 0 && p != fptr {
			arr = incr.AppendRef(arr, p)
		} else if arr, err = incr.AppendValue(arr, e, fptr); err != nil {
			return nil, fmt.Errorf("/Fields [%d]: %w", i, err)
		}
		n++
	}
	arr = append(arr, ']')
	fb = append(fb, "/Fields "...)
	if fptr.GetID() != 0 && fptr != owner {
		// /Fields is its own object: replace it, refer to it as before.
		if err := u.Set(fptr, arr); err != nil {
			return nil, err
		}
		fb = incr.AppendRef(fb, fptr)
	} else {
		fb = append(fb, arr...)
	}
	fb = append(fb, ">>"...)
	if indirect {
		return nil, u.Set(fp, fb)
	}
	return append(append([]byte("/AcroForm "), fb...), '\n'), nil
}
