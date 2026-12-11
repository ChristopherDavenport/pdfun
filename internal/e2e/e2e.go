// Package e2e runs a document through everything this library does to one
// on its way to being signed by two people, the way an application would:
// the upload is inspected, its form flattened and the sender's marks drawn;
// one signer signs with a key at a remote signing service, the other with
// a key from a file, into the field the document brought; and the result
// is given what it needs to be validated for years.
//
// The flow is here, apart from its test, so that other tests can put its
// files before validators of their own.
package e2e

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"image/color"
	"net/http"
	"testing"
	"time"

	"github.com/christopherdavenport/pdfun/csc"
	"github.com/christopherdavenport/pdfun/font"
	"github.com/christopherdavenport/pdfun/identity"
	"github.com/christopherdavenport/pdfun/inspect"
	"github.com/christopherdavenport/pdfun/internal/csctest"
	"github.com/christopherdavenport/pdfun/internal/pdftest"
	"github.com/christopherdavenport/pdfun/ltv"
	"github.com/christopherdavenport/pdfun/p12"
	"github.com/christopherdavenport/pdfun/sign"
	"github.com/christopherdavenport/pdfun/stamp"
	"github.com/christopherdavenport/pdfun/tsa"
	"golang.org/x/image/font/gofont/goregular"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Stages are the file after each step. Each is a prefix of the next:
// nothing written is ever rewritten.
type Stages struct {
	Source    []byte // as uploaded: a form with a filled-in field and an empty signature field
	Flattened []byte // the form's fields made page content, the signature field kept
	Prepared  []byte // with the sender's marks and a page added
	First     []byte // signed by the first signer, whose key is at a remote service
	Annotated []byte // with the second signer's marks, as annotations
	Second    []byte // signed by the second signer, in the document's own field
	Final     []byte // with validation material and an archive timestamp (B-LTA)

	// RemoteSigned is the number of hashes the remote service signed.
	RemoteSigned int
}

// All returns the stages in order, with their names.
func (s *Stages) All() []struct {
	Name string
	File []byte
} {
	return []struct {
		Name string
		File []byte
	}{
		{"source", s.Source}, {"flattened", s.Flattened}, {"prepared", s.Prepared}, {"first", s.First},
		{"annotated", s.Annotated}, {"second", s.Second}, {"final", s.Final},
	}
}

func stream(dict, data string) string {
	return fmt.Sprintf("<<%s /Length %d>>\nstream\n%s\nendstream", dict, len(data), data)
}

// Source returns the document the flow starts from: two pages, the second
// one turned, and a form with a text field that has a value and its
// appearance, and an empty signature field named Approver.
func Source() []byte {
	const fonts = "/Resources <</Font <</F1 9 0 R>>>>"
	return pdftest.Build("1.7", "",
		"<</Type /Catalog /Pages 2 0 R /AcroForm <</Fields [5 0 R 6 0 R] /DA (/Helv 0 Tf 0 g)>>>>",
		"<</Type /Pages /Kids [3 0 R 4 0 R] /Count 2>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 8 0 R "+fonts+" /Annots [5 0 R 6 0 R]>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Rotate 90 /Contents 8 0 R "+fonts+">>",
		"<</Type /Annot /Subtype /Widget /FT /Tx /T (Company) /V (ACME GmbH) /Rect [72 700 300 720] /P 3 0 R /F 4 /AP <</N 7 0 R>>>>",
		"<</Type /Annot /Subtype /Widget /FT /Sig /T (Approver) /Rect [72 100 272 160] /P 3 0 R /F 4>>",
		stream("/Type /XObject /Subtype /Form /BBox [0 0 228 20] "+fonts, "BT /F1 12 Tf 2 5 Td (ACME GmbH) Tj ET"),
		stream("", "BT /F1 18 Tf 72 760 Td (Agreement) Tj ET"),
		"<</Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding>>",
	)
}

// Run takes Source through the flow. The first signer's key and
// certificate are remote's, held by a signing service; the second's are
// local's, read from a PKCS #12 file. It fails the test when a step does.
func Run(t testing.TB, remote, local *pdftest.PKI) *Stages {
	t.Helper()
	ctx := context.Background()
	must := func(step string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	s := &Stages{Source: Source()}

	// The upload: what it is, and where things can go on its pages.
	doc, err := inspect.Read(bytes.NewReader(s.Source), int64(len(s.Source)), inspect.Options{MaxPages: 100})
	must("inspect", err)
	if len(doc.Pages) != 2 || doc.XFA || len(doc.Signatures) != 0 {
		t.Fatalf("inspect: %+v", doc)
	}
	turned := doc.Pages[1]

	// What was filled in becomes page content; the signature field stays.
	s.Flattened, err = stamp.FlattenBytes(s.Source, stamp.FlattenOptions{KeepSignatureFields: true})
	must("flatten", err)

	// The sender's marks, placed as a browser gives them, and a page for
	// the record of the signing.
	plain, err := font.Parse(goregular.TTF)
	must("font", err)
	s.Prepared, err = stamp.ApplyBytes(s.Flattened, []stamp.Mark{
		{Page: 2, Rect: turned.FromTop(72, 72, 320, 24), Text: &stamp.Text{Lines: []string{"Vertrag 2026-0042 – Zoë Müller"}, Font: plain}},
		{Page: 3, Rect: [4]float64{72, 730, 523, 770}, Text: &stamp.Text{Lines: []string{"Signing record"}, Font: plain, Size: 18}},
		{Page: 3, Rect: [4]float64{72, 640, 523, 720}, Text: &stamp.Text{
			Lines: []string{"This page was added before the first signature, so both signatures cover it.", "Signers: two."}, Wrap: true,
		}},
	}, stamp.Options{AddPages: [][2]float64{{595, 842}}})
	must("stamp", err)

	// The first signer's key is at a signing service, which states who the
	// signer is with the certificate.
	service := csctest.New(t, csctest.Credential{
		ID: "credential-1", Key: remote.LeafKey, Chain: []*x509.Certificate{remote.Leaf, remote.Int}, PIN: "1234", SCAL: 2, RawECDSA: true,
	})
	client := &csc.Client{BaseURL: service.URL, Token: func(context.Context) (string, error) { return service.Token, nil }}
	ids, err := client.List(ctx, "")
	must("list credentials", err)
	if len(ids) != 1 {
		t.Fatalf("credentials: %q", ids)
	}
	cred, err := client.Credential(ctx, ids[0])
	must("credential", err)
	who, err := identity.Read(cred.Certificate)
	must("identity", err)
	if !who.Matches("PDFUN Test Signer") || who.Matches("Someone Else") {
		t.Fatalf("identity: %+v does not match as expected", who)
	}
	must("suitable", identity.Suitable(cred.Certificate, time.Now(), nil))

	// Prepared now, and signed when the signer has approved at the
	// service: the prepared signature is stored in between.
	pending, err := sign.Prepare(bytes.NewReader(s.Prepared), int64(len(s.Prepared)), sign.Options{
		Certificate: cred.Certificate, Chain: cred.Chain, Name: who.CommonName, Reason: "Agreed",
		Appearance: &sign.Appearance{Page: 2, Rect: turned.FromTop(72, 620, 240, 60), Text: []string{"Signed by " + who.CommonName, "at a remote service"}, Font: plain},
	})
	must("prepare", err)
	stored, err := json.Marshal(pending)
	must("store", err)
	var resumed sign.Pending
	must("resume", json.Unmarshal(stored, &resumed))
	digests := [][]byte{resumed.Digest()}
	auth, err := client.Authorize(ctx, csc.AuthorizeRequest{CredentialID: cred.ID, Digests: digests, Hash: resumed.Hash, PIN: "1234"})
	must("authorize", err)
	values, err := client.SignHash(ctx, csc.SignRequest{Credential: cred, SAD: auth.SAD, Digests: digests, Hash: resumed.Hash, PSS: resumed.PSS})
	must("sign hash", err)
	update, err := resumed.Complete(ctx, values[0], tsa.New(nil, remote.TSAURL))
	must("complete", err)
	s.First = append(bytes.Clone(s.Prepared), update...)
	s.RemoteSigned = service.Signed()

	// The second signer's key comes from a file. The document is signed
	// by now, so this signer's marks are annotations.
	file, err := pkcs12.Modern.Encode(local.LeafKey, local.Leaf, []*x509.Certificate{local.Int}, "secret")
	must("write PKCS #12", err)
	key, cert, chain, err := p12.Decode(file, "secret")
	must("read PKCS #12", err)
	must("suitable", identity.Suitable(cert, time.Now(), nil))
	s.Annotated, err = stamp.ApplyBytes(s.First, []stamp.Mark{
		{Page: 1, Rect: [4]float64{72, 170, 90, 188}, Shape: stamp.Tick, Border: color.Black},
		{Page: 1, Rect: [4]float64{96, 170, 272, 188}, Text: &stamp.Text{Lines: []string{"Read and approved"}, Font: plain}},
	}, stamp.Options{Annotations: true})
	must("annotate", err)
	s.Second, err = sign.SignBytes(ctx, s.Annotated, sign.Options{
		Signer: key, Certificate: cert, Chain: chain, Field: "Approver", Reason: "Approved",
		Appearance: &sign.Appearance{Text: []string{"Approved", "with a key from a file"}, Font: plain},
		Timestamp:  tsa.New(nil, local.TSAURL),
	})
	must("sign", err)

	// What validators will need, and a timestamp over it.
	final, report, err := ltv.Augment(ctx, s.Second, ltv.AugmentOptions{
		Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LTA, TSAURL: remote.TSA2URL,
	})
	if err != nil {
		t.Fatalf("augment: %v (%+v)", err, report)
	}
	s.Final = final
	return s
}
