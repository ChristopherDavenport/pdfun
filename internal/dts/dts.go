// Package dts appends a document timestamp (ISO 32000-2, 12.8.5; ETSI EN
// 319 142-1, 5.4.3) to a PDF file as an incremental update: a signature
// dictionary of type /DocTimeStamp with /SubFilter /ETSI.RFC3161 whose
// /Contents is an RFC 3161 token over the file's bytes, and an invisible
// signature field for it on the first page.
package dts

import (
	"crypto"
	"errors"
	"fmt"
	"io"

	"github.com/ChristopherDavenport/pdfun/internal/sigfield"
)

// Stamper returns an RFC 3161 timestamp token over a SHA-256 digest.
type Stamper func(digest []byte) ([]byte, error)

// DefaultReserve is the space reserved for the token, in bytes.
const DefaultReserve = 16 << 10

// ErrTooLarge is returned when the token does not fit the reserved space.
var ErrTooLarge = sigfield.ErrTooLarge

// Append writes to w an update that adds a document timestamp to the PDF
// file src. reserve is the space for the token; 0 means DefaultReserve.
func Append(w io.Writer, src io.ReaderAt, size int64, stamp Stamper, reserve int) error {
	if reserve <= 0 {
		reserve = DefaultReserve
	}
	return sigfield.Append(w, src, size, sigfield.Spec{
		Entries:     []byte("/Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161"),
		Reserve:     reserve,
		Hash:        crypto.SHA256,
		FieldPrefix: "DocTimeStamp",
	}, func(digest []byte) ([]byte, error) {
		tok, err := stamp(digest)
		if err != nil {
			return nil, fmt.Errorf("timestamp: %w", err)
		}
		if len(tok) == 0 {
			return nil, errors.New("timestamp: empty token")
		}
		return tok, nil
	})
}
