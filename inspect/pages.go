package inspect

import (
	"errors"
	"fmt"
	"math"

	"github.com/christopherdavenport/pdfun/internal/geom"
	"github.com/digitorus/pdf"
)

// defaultMaxPages is the page limit when Options.MaxPages is not set.
const defaultMaxPages = 10000

// maxPageDepth bounds the nesting of the page tree.
const maxPageDepth = 64

// maxPageNodes bounds the nodes visited. A loop the pointers do not show (an
// indirect reference to the node holding it looks like a direct kid) would
// otherwise branch out for as long as the depth bound allows.
const maxPageNodes = 1 << 20

// ErrTooManyPages is returned for a document with more pages than
// Options.MaxPages allows.
var ErrTooManyPages = errors.New("the document has more pages than Options.MaxPages allows")

// Page is one page as a viewer shows it.
type Page struct {
	Number        int     // counted from 1
	Width, Height float64 // as shown, in points of 1/72 inch: inside the crop box, after /Rotate, times /UserUnit
	Rotate        int     // 0, 90, 180 or 270: the page's /Rotate, already applied to Width and Height
}

// FromTop returns the rectangle of a box given as browsers and PDF.js
// viewports give one: by its top-left corner, x to the right and y down from
// the page's top-left corner, and its width and height, in points. The result
// is in the coordinates this library places things with: points from the
// page's lower-left corner as shown, y up, as sign.Appearance.Rect takes them.
func (p Page) FromTop(x, y, width, height float64) [4]float64 {
	return [4]float64{x, p.Height - (y + height), x + width, p.Height - y}
}

// pageWalk collects the pages of the page tree in order.
type pageWalk struct {
	limit   int
	seen    map[pdf.Ptr]bool // the indirect nodes reached so far
	visited int
	pages   []Page
}

// walk adds the pages under node, a page tree node that container holds. A
// node reached twice is an error: a loop, or a subtree shared by two parents,
// either of which would be read as pages twice.
func (w *pageWalk) walk(node pdf.Value, container pdf.Ptr, depth int) error {
	if node.Kind() != pdf.Dict {
		return errors.New("a page tree node is not a dictionary")
	}
	if w.visited++; w.visited > maxPageNodes {
		return errors.New("the page tree has too many nodes, or loops")
	}
	// A direct dictionary reports the pointer of the object that holds it,
	// so only an indirect node of its own is recorded.
	if p := node.GetPtr(); p.GetID() != 0 && p != container {
		if w.seen[p] {
			return fmt.Errorf("object %d is reached twice: the page tree loops or shares a node", p.GetID())
		}
		w.seen[p] = true
	}
	kids := node.Key("Kids")
	if node.Key("Type").Name() != "Pages" && kids.IsNull() {
		return w.addPage(node)
	}
	if kids.IsNull() {
		return nil
	}
	if kids.Kind() != pdf.Array {
		return errors.New("/Kids is not an array")
	}
	if depth >= maxPageDepth {
		return fmt.Errorf("page tree nested deeper than %d", maxPageDepth)
	}
	for i := range kids.Len() {
		if err := w.walk(kids.Index(i), kids.GetPtr(), depth+1); err != nil {
			return err
		}
	}
	return nil
}

// addPage adds the page, failing if it would pass the limit or has no
// visible area a viewer could show.
func (w *pageWalk) addPage(node pdf.Value) error {
	if len(w.pages) >= w.limit {
		return fmt.Errorf("%w: more than %d", ErrTooManyPages, w.limit)
	}
	n := len(w.pages) + 1
	g, err := geom.Of(node)
	if err != nil {
		return fmt.Errorf("page %d: %w", n, err)
	}
	width, height := g.Size()
	if !(width > 0 && height > 0) || math.IsInf(width, 0) || math.IsInf(height, 0) {
		return fmt.Errorf("page %d: size %g by %g points is not a usable size", n, width, height)
	}
	w.pages = append(w.pages, Page{Number: n, Width: width, Height: height, Rotate: g.Rotate})
	return nil
}
