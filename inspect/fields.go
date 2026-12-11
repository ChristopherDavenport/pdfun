package inspect

import (
	"errors"
	"strings"

	"github.com/digitorus/pdf"
)

// Bounds of the walk of the form's field tree, as sigfield's are.
const (
	maxFields     = 1 << 16
	maxFieldDepth = 32
)

// field is a node of the form's field tree.
type field struct {
	v        pdf.Value
	name     string // fully qualified: its own /T appended to its parent's name
	named    bool   // it has a /T, so it is a field and not only a widget
	ft       string // its field type, its own or inherited
	own      bool   // it is an indirect object of its own
	terminal bool   // it is named and none of its kids is
}

// fieldWalk visits the form's field tree depth first, in order.
type fieldWalk struct {
	doc     *Document
	seen    map[pdf.Ptr]bool
	visited int
}

// readFields counts the terminal fields of the form and lists the signature
// fields that are empty into doc. fields is the form's /Fields array.
func readFields(doc *Document, fields pdf.Value) error {
	w := &fieldWalk{doc: doc, seen: map[pdf.Ptr]bool{}}
	return w.walk(fields, "", "", 0)
}

func (w *fieldWalk) walk(kids pdf.Value, prefix, ft string, depth int) error {
	if kids.Kind() != pdf.Array {
		return nil
	}
	if depth > maxFieldDepth {
		return errors.New("field tree nested too deeply")
	}
	for i := range kids.Len() {
		v := kids.Index(i)
		if v.Kind() != pdf.Dict {
			continue
		}
		p := v.GetPtr()
		own := p.GetID() != 0 && p != kids.GetPtr()
		if own {
			if w.seen[p] {
				continue
			}
			w.seen[p] = true
		}
		if w.visited++; w.visited > maxFields {
			return errors.New("too many form fields")
		}
		f := field{v: v, name: prefix, ft: ft, own: own, named: !v.Key("T").IsNull()}
		if t := v.Key("T").Text(); t != "" {
			f.name = strings.TrimPrefix(prefix+"."+t, ".")
		}
		if t := v.Key("FT").Name(); t != "" {
			f.ft = t
		}
		kidsOf := v.Key("Kids")
		f.terminal = f.named && !anyNamed(kidsOf)
		w.visit(f)
		if err := w.walk(kidsOf, f.name, f.ft, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// visit counts a terminal field and lists a signature field that is empty.
func (w *fieldWalk) visit(f field) {
	if !f.named {
		return
	}
	if f.terminal {
		w.doc.Fields++
	}
	if f.ft == "Sig" && f.own && f.name != "" && f.v.Key("V").IsNull() && signable(f) {
		w.doc.EmptySignatureFields = append(w.doc.EmptySignatureFields, f.name)
	}
}

// signable reports whether sign.Options.Field can sign the field: a field
// with no kids, or with one widget kid that is an indirect object of its own,
// as sign requires.
func signable(f field) bool {
	kids := f.v.Key("Kids")
	if kids.IsNull() {
		return true
	}
	if kids.Kind() != pdf.Array || kids.Len() != 1 {
		return false
	}
	k := kids.Index(0)
	wp := k.GetPtr()
	return k.Kind() == pdf.Dict && wp.GetID() != 0 && wp != f.v.GetPtr() && wp != kids.GetPtr()
}

// anyNamed reports whether one of kids is a field, that is has a /T.
func anyNamed(kids pdf.Value) bool {
	for i := range kids.Len() {
		if !kids.Index(i).Key("T").IsNull() {
			return true
		}
	}
	return false
}
