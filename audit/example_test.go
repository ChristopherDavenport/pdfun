package audit_test

import (
	"bytes"
	"crypto/x509"
	"log"
	"os"

	"github.com/christopherdavenport/pdfun/audit"
	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/sign"
)

// A record of signers with Latin, Arabic and Devanagari names, added to a
// document which is then signed. A name is set in the first of Options.Font
// and Fallback that has its letters and can shape them, so there is a font
// for each script the signers use: here from the Noto families.
func Example() {
	load := func(path string) *font.Font {
		data, err := os.ReadFile(path)
		if err != nil {
			log.Fatal(err)
		}
		f, err := font.Parse(data)
		if err != nil {
			log.Fatal(err)
		}
		return f
	}
	opts := audit.Options{
		Font: load("NotoSans-Regular.ttf"), Bold: load("NotoSans-Bold.ttf"),
		Fallback: []*font.Font{load("NotoNaskhArabic-Regular.ttf"), load("NotoSansDevanagari-Regular.ttf")},
	}
	record := audit.Record{
		Title: "Certificate of completion",
		Signers: []audit.Signer{
			{Name: "Ada Lovelace", Outcome: audit.Completed},
			{Name: "محمد عبد الله", Outcome: audit.Completed},
			{Name: "श्रीनिवास कृष्णमूर्ति"},
		},
	}
	document, err := os.ReadFile("agreement.pdf")
	if err != nil {
		log.Fatal(err)
	}
	// A character that no font shows is an error here, which names its place:
	// an application may lay the record out with a signer's name when the
	// signer is invited, long before anything is signed.
	withRecord, err := audit.Append(document, record, opts)
	if err != nil {
		log.Fatal(err)
	}

	var certificate *x509.Certificate // the signer's
	pending, err := sign.Prepare(bytes.NewReader(withRecord), int64(len(withRecord)), sign.Options{Certificate: certificate})
	if err != nil {
		log.Fatal(err)
	}
	_ = pending.Digest() // for the signer's key; Complete takes its signature
}
