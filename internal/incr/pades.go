package incr

import (
	"strconv"

	"github.com/digitorus/pdf"
)

// esic is the declaration of the extension that defines the DSS and
// document timestamps for PDF 1.7 (ETSI EN 319 142-1, 5.4.1; ISO 32000-1,
// 7.12, developer prefix ESIC, extension level 5).
const esic = "<</BaseVersion /1.7 /ExtensionLevel 5>>"

// DeclarePAdES makes the update declare what a DSS or a document timestamp
// needs before PDF 2.0: the ESIC extension, on base version 1.7, and a
// /Version of at least 1.7 in the catalog, as the base version must be
// consistent with the document's version (ISO 32000-1, Table 50). A file
// of PDF 2.0 needs nothing.
//
// An indirect /Extensions dictionary is replaced in the update. What the
// catalog needs is returned: keys to leave out when copying it, and entries
// to add; both are empty when the catalog can stay as it is.
func (u *Update) DeclarePAdES(root pdf.Value) (skip []string, entries []byte, err error) {
	v := Version(u.r, root)
	if v >= 2.0 {
		return nil, nil, nil
	}
	if v < 1.7 {
		skip = append(skip, "Version")
		entries = append(entries, "/Version /1.7\n"...)
	}
	ext := root.Key("Extensions")
	if declared(ext.Key("ESIC")) {
		return skip, entries, nil
	}
	self := u.Root()
	body := []byte("<<")
	if ext.Kind() == pdf.Dict {
		owner := self
		if p := ext.GetPtr(); p.GetID() != 0 && p != self {
			owner = p
		}
		if body, err = AppendDictEntries(body, ext, owner, "ESIC"); err != nil {
			return nil, nil, err
		}
	}
	body = append(append(body, "/ESIC "...), esic...)
	body = append(body, ">>"...)
	if p := ext.GetPtr(); ext.Kind() == pdf.Dict && p.GetID() != 0 && p != self {
		return skip, entries, u.Set(p, body)
	}
	skip = append(skip, "Extensions")
	entries = append(append(append(entries, "/Extensions "...), body...), '\n')
	return skip, entries, nil
}

// declared reports whether an ESIC entry, a dictionary or (PDF 2.0) an
// array of them, declares extension level 5 or later.
func declared(v pdf.Value) bool {
	level := func(d pdf.Value) bool { return d.Kind() == pdf.Dict && d.Key("ExtensionLevel").Int64() >= 5 }
	if v.Kind() == pdf.Array {
		for i := range v.Len() {
			if level(v.Index(i)) {
				return true
			}
		}
		return false
	}
	return level(v)
}

// Version returns the document's PDF version: the later of the header's
// and the catalog's /Version (ISO 32000-2, 7.2.2). An unreadable header
// counts as 0.
func Version(r *pdf.Reader, root pdf.Value) float64 {
	v, _ := strconv.ParseFloat(r.PDFVersion, 64)
	if c, err := strconv.ParseFloat(root.Key("Version").Name(), 64); err == nil && c > v {
		v = c
	}
	return v
}
