package sign

import (
	"image"
	"image/color"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/draw"
	"github.com/ChristopherDavenport/pdfun/internal/geom"
	"github.com/ChristopherDavenport/pdfun/internal/incr"
	"github.com/digitorus/pdf"
)

// ErrScript is returned for appearance text whose characters a font given
// has, but for which no font given has the layout tables to set the script,
// as Arabic and the scripts of India need them. Text is also refused for a
// character no font shows, a control character, and more than 64 characters
// that make one, such as a letter under thousands of marks.
var ErrScript = draw.ErrScript

// Appearance is how a visible signature looks: an image, lines of text, or
// both, the image in the left half and the text in the right. With neither
// the field is a blank area.
//
// It is drawn upright as the page is shown, whatever the page's /Rotate.
type Appearance struct {
	// Page is the page of a new field, counted from 1; 0 means the first.
	Page int
	// Rect is the rectangle of a new field as the page is shown: the x and
	// y of its lower-left and of its upper-right corner, in points of 1/72
	// inch from the lower-left corner of the visible page, after its crop
	// box and rotation; package inspect gives the pages' sizes. A field
	// the document has keeps its own page and rectangle.
	Rect [4]float64
	// Image is drawn scaled to fit and centred, its transparency kept. Give
	// a JPEG file as package jpg reads it, and it is embedded as it is.
	Image image.Image
	// Text are the lines of text, centred vertically and set from the left.
	// Right-to-left text and scripts whose letters join or move are ordered
	// and shaped as their fonts say, each line in the direction of its first
	// strong character.
	Text []string
	// Font is the text's font, embedded with the glyphs used. Without one
	// the text is set in Helvetica, a standard font that is not embedded:
	// it shows the characters of Windows-1252 only, and the file is no
	// longer PDF/A if it was. A character Font lacks is set in the first
	// of Fallback that has it; a character none has is refused. A font has
	// TrueType or CFF outlines (.ttf or .otf, or one of a .ttc collection,
	// not a variable font with CFF2 outlines); give one for each script of
	// the text.
	Font     *font.Font
	Fallback []*font.Font
	// FontSize is the text's size in points; 0 fits it to the rectangle,
	// at 12 points at most.
	FontSize float64
	// Color is the text's colour; nil means black.
	Color color.Color
}

// build adds the appearance's form XObject for a widget that is shown
// width by height on a page turned by rotate.
func (a *Appearance) build(u *incr.Update, width, height float64, rotate int) (pdf.Ptr, error) {
	c := draw.New(u)
	f := c.Form(width, height)
	imageBox, textBox := [4]float64{0, 0, width, height}, [4]float64{0, 0, width, height}
	if a.Image != nil && len(a.Text) > 0 {
		imageBox[2], textBox[0] = width/2, width/2
	}
	if a.Image != nil {
		if err := f.Image(a.Image, imageBox); err != nil {
			return pdf.Ptr{}, err
		}
	}
	if len(a.Text) > 0 {
		t := draw.Text{Lines: a.Text, Font: a.Font, Fallback: a.Fallback, Size: a.FontSize, Color: a.Color}
		if err := f.Text(t, textBox); err != nil {
			return pdf.Ptr{}, err
		}
	}
	ref := f.Add(geom.Turn(rotate))
	return ref, c.Finish()
}
