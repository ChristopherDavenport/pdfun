package stamp

import (
	"errors"
	"fmt"

	"github.com/digitorus/pdf"
)

// Bounds of a walk of the page tree, which guard against loops: inspect's.
const (
	maxPageDepth = 64
	maxPageNodes = 1 << 20
)

// pageTree is one walk of a page tree. It does not go by /Count, which a
// file may have wrong. A node reached twice is an error: a loop, or a
// subtree shared by two parents, whose pages would be found twice.
type pageTree struct {
	seen  map[pdf.Ptr]bool // the indirect nodes reached so far
	nodes int              // nodes visited
	// page is called, when set, for each page: own says that it is an
	// indirect object of its own.
	page func(node pdf.Value, own bool) error
	// inner is called, when set, for each node above pages, after what it
	// holds, with the number of pages under it.
	inner func(node pdf.Value, pages int) error
}

// walk walks the tree under node, a page tree node that container holds,
// and returns the number of pages there.
func (t *pageTree) walk(node pdf.Value, container pdf.Ptr, depth int) (int, error) {
	if node.Kind() != pdf.Dict {
		return 0, nil
	}
	// A loop the pointers do not show (a reference to the node holding it
	// looks like a direct kid) is stopped by the number of nodes.
	if t.nodes++; t.nodes > maxPageNodes {
		return 0, errors.New("the page tree has too many nodes, or loops")
	}
	p := node.GetPtr()
	own := p.GetID() != 0 && p != container
	if own {
		if t.seen[p] {
			return 0, fmt.Errorf("object %d is reached twice: the page tree loops or shares a node", p.GetID())
		}
		if t.seen == nil {
			t.seen = map[pdf.Ptr]bool{}
		}
		t.seen[p] = true
	}
	kids := node.Key("Kids")
	if node.Key("Type").Name() != "Pages" && kids.IsNull() {
		if t.page != nil {
			return 1, t.page(node, own)
		}
		return 1, nil
	}
	pages := 0
	if kids.Kind() == pdf.Array {
		if depth >= maxPageDepth {
			return 0, fmt.Errorf("page tree nested deeper than %d", maxPageDepth)
		}
		for i := range kids.Len() {
			n, err := t.walk(kids.Index(i), kids.GetPtr(), depth+1)
			if err != nil {
				return 0, err
			}
			pages += n
		}
	}
	if t.inner != nil {
		return pages, t.inner(node, pages)
	}
	return pages, nil
}

// checkPageCounts reports, with ErrPageCount, a node of the page tree whose
// /Count is not the number of pages under it. Readers find a page by these
// counts, so pages added to such a tree may never be shown.
func checkPageCounts(root pdf.Value) error {
	t := &pageTree{inner: func(node pdf.Value, pages int) error {
		count := node.Key("Count")
		if count.Kind() == pdf.Integer && count.Int64() == int64(pages) {
			return nil
		}
		has := "no whole number as /Count"
		if count.Kind() == pdf.Integer {
			has = fmt.Sprintf("/Count %d", count.Int64())
		}
		return fmt.Errorf("%w: a node in object %d has %s and %d pages under it", ErrPageCount, node.GetPtr().GetID(), has, pages)
	}}
	_, err := t.walk(root.Key("Pages"), root.GetPtr(), 0)
	return err
}
