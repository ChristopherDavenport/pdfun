package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/font"
	"github.com/ChristopherDavenport/pdfun/internal/dts"
	"github.com/ChristopherDavenport/pdfun/internal/e2e"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/internal/signtest"
	"github.com/ChristopherDavenport/pdfun/ltv"
	"github.com/ChristopherDavenport/pdfun/sign"
	"github.com/ChristopherDavenport/pdfun/stamp"
	"github.com/ChristopherDavenport/pdfun/tsa"
	"github.com/digitorus/pdfsign"
	"golang.org/x/image/font/gofont/goregular"
)

// The EU DSS validator, run against what this library writes. Skipped
// unless PDFUN_DSS_URL names the REST validation endpoint of a DSS demo
// webapp that trusts pdftest's fixed root; see scripts/eu-dss.sh. Set
// PDFUN_DSS_OUT to a directory to keep the files and DSS's reports.

type dssReport struct {
	SimpleReport struct {
		SignaturesCount int
		Entries         []struct {
			Signature *dssSignature
			Timestamp *dssTimestamp
		} `json:"signatureOrTimestampOrEvidenceRecord"`
	}
}

type dssSignature struct {
	SignedBy        string
	SignatureFormat string
	Indication      string
	SubIndication   *string
	Timestamps      struct{ Timestamp []dssTimestamp }
	AdESValidation  *dssDetails `json:"AdESValidationDetails"`
}

type dssTimestamp struct {
	ProducedBy     string
	Indication     string
	SubIndication  *string
	AdESValidation *dssDetails `json:"AdESValidationDetails"`
}

type dssDetails struct {
	Error, Warning []struct{ Value string }
}

func (d *dssDetails) String() string {
	if d == nil {
		return ""
	}
	var s []string
	for _, e := range d.Error {
		s = append(s, "error: "+e.Value)
	}
	for _, w := range d.Warning {
		s = append(s, "warning: "+w.Value)
	}
	return strings.Join(s, "; ")
}

func sub(s *string) string {
	if s == nil {
		return ""
	}
	return "/" + *s
}

func validateDSS(t *testing.T, url, name string, b []byte) dssReport {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"signedDocument": map[string]string{
		"bytes": base64.StdEncoding.EncodeToString(b), "name": name,
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DSS: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("DSS: HTTP %d: %v %.300s", resp.StatusCode, err, raw)
	}
	if dir := os.Getenv("PDFUN_DSS_OUT"); dir != "" {
		_ = os.WriteFile(filepath.Join(dir, name), b, 0o644)
		_ = os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o644)
	}
	var r dssReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("DSS report: %v", err)
	}
	return r
}

// agrees reports whether our indication and subindication are DSS's, which
// spells TOTAL-PASSED as TOTAL_PASSED.
func agrees(s Signature, indication string, subindication *string) bool {
	if strings.ReplaceAll(string(s.Indication), "-", "_") != indication {
		return false
	}
	return subindication == nil && s.SubIndication == "" || subindication != nil && string(s.SubIndication) == *subindication
}

// format is our level as DSS names it.
func format(l Level) string {
	if l == NotPAdES {
		return "not PAdES"
	}
	return "PAdES-BASELINE-" + strings.TrimPrefix(string(l), "B-")
}

func TestEUDSS(t *testing.T) {
	url := os.Getenv("PDFUN_DSS_URL")
	if url == "" {
		t.Skip("PDFUN_DSS_URL not set")
	}
	p := pdftest.NewPKIFixedRoot(t)
	src := pdftest.Read(t, "testfile20.pdf")
	bt := p.SignBT(t, src)
	lt := augment(t, p, bt, ltv.LT, "")
	ltaShort := augment(t, p, bt, ltv.LTA, p.TSAURL)
	certified := p.CertifyBT(t, src, pdfsign.NoChanges)

	pkiOf := map[string]*pdftest.PKI{}
	type scenario struct {
		name       string
		b          []byte
		wantFormat string // "" for files without a signature
	}
	scenarios := []scenario{
		{"b-b", p.SignBB(t, src), "PAdES-BASELINE-B"},
		{"b-t", bt, "PAdES-BASELINE-T"},
		{"b-lt", lt, "PAdES-BASELINE-LT"},
		{"b-lta", augment(t, p, bt, ltv.LTA, p.TSA2URL), "PAdES-BASELINE-LTA"},
		{"renewed", augment(t, p, ltaShort, ltv.LTA, p.TSA2URL), "PAdES-BASELINE-LTA"},
		{"bare-doc-timestamp", p.DocTimestamp(t, lt), "PAdES-BASELINE-LTA"},
		{"b-b-lta", augment(t, p, p.SignBB(t, src), ltv.LTA, p.TSA2URL), "PAdES-BASELINE-LTA"},
		{"certified-p1-lta", augment(t, p, certified, ltv.LTA, p.TSA2URL), "PAdES-BASELINE-LTA"},
	}
	// This library's own signer, on ordinary, hybrid and mixed files.
	for _, sc := range []struct {
		name string
		in   []byte
		ts   bool
		cert sign.Permission
		lta  bool
		want string
	}{
		{"ours-b-b", src, false, 0, false, "PAdES-BASELINE-B"},
		{"ours-b-t", src, true, 0, false, "PAdES-BASELINE-T"},
		{"ours-b-lta", src, true, 0, true, "PAdES-BASELINE-LTA"},
		{"ours-certified-p1-lta", src, true, sign.NoChanges, true, "PAdES-BASELINE-LTA"},
		{"ours-hybrid-b-lta", pdftest.BuildHybrid(), true, 0, true, "PAdES-BASELINE-LTA"},
		{"ours-mixed-b-lta", pdftest.BuildMixed(), true, 0, true, "PAdES-BASELINE-LTA"},
		{"ours-form-b-lta", pdftest.Read(t, "testfile_form.pdf"), true, 0, true, "PAdES-BASELINE-LTA"},
	} {
		b := signtest.Sign(t, p, sc.in, sc.ts, sc.cert)
		if sc.lta {
			b = augment(t, p, b, ltv.LTA, p.TSA2URL)
		}
		scenarios = append(scenarios, scenario{sc.name, b, sc.want})
	}

	// What the signer can do besides: a visible signature, an empty field
	// of the document with a lock, and RSASSA-PSS.
	pssPKI := pdftest.NewPKIFixedRootWith(t, pdftest.RSA2048("leaf"))
	locked := strings.Replace(pdftest.SigField[0], "/F 4", "/F 4 /Lock <</Type /SigFieldLock /Action /Include /Fields [(Name)]>>", 1)
	plain, err := font.Parse(goregular.TTF)
	if err != nil {
		t.Fatal(err)
	}
	note := []stamp.Mark{
		{Page: 1, Rect: [4]float64{20, 150, 220, 180}, Border: color.Black, Text: &stamp.Text{Lines: []string{"Zoë Müller, 2026-12-10"}, Font: plain}},
		{Page: 1, Rect: [4]float64{230, 150, 260, 180}, Shape: stamp.Tick},
	}
	// stamped draws the note on a file: as annotations, or else as page
	// content with a page added.
	stamped := func(annotations bool) func([]byte) []byte {
		return func(in []byte) []byte {
			opts := stamp.Options{Annotations: annotations}
			if !annotations {
				opts.AddPages = [][2]float64{{595, 842}}
			}
			out, err := stamp.ApplyBytes(in, note, opts)
			if err != nil {
				t.Fatalf("stamp: %v", err)
			}
			return out
		}
	}
	turned := pdftest.Build("1.7", "", "<</Type /Catalog /Pages 2 0 R>>", "<</Type /Pages /Kids [3 0 R] /Count 1>>",
		"<</Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /CropBox [20 20 280 180] /Rotate 90>>")
	seeded := strings.Replace(pdftest.SigField[0], "/F 4", "/F 4 /SV <</Type /SV /Ff 72 /DigestMethod [/SHA512] /Reasons [(Approved)] /MDP <</P 2>>>>", 1)
	for _, sc := range []struct {
		name string
		pki  *pdftest.PKI
		in   []byte
		opts sign.Options
		// before and after change the file before it is signed and after.
		before, after func([]byte) []byte
	}{
		{name: "ours-stamped-b-lta", pki: p, in: src, before: stamped(false)},
		{name: "ours-annotated-b-lta", pki: p, in: src, after: stamped(true)},
		{name: "ours-certified-p3-annotated", pki: p, in: src, opts: sign.Options{Certify: sign.FormFillingAndAnnotations}, after: stamped(true)},
		{name: "ours-turned-font-b-lta", pki: p, in: turned, opts: sign.Options{Appearance: &sign.Appearance{
			Rect: [4]float64{10, 10, 150, 50}, Text: []string{"Zoë Müller"}, Font: plain,
		}}},
		{name: "ours-seeded-field-b-lta", pki: p, in: pdftest.BuildSigField(seeded), opts: sign.Options{Field: "Approver", Reason: "Approved"}},
		{name: "ours-visible-b-lta", pki: p, in: src, opts: sign.Options{Appearance: &sign.Appearance{
			Rect: [4]float64{40, 40, 240, 100}, Image: image.NewNRGBA(image.Rect(0, 0, 8, 4)), Text: []string{"Signed", "pdfun test signer"},
		}}},
		{name: "ours-field-lock-b-lta", pki: p, in: pdftest.BuildSigField(locked), opts: sign.Options{
			Field: "Approver", Appearance: &sign.Appearance{Text: []string{"Approved"}},
		}},
		{name: "ours-pss-b-lta", pki: pssPKI, in: src, opts: sign.Options{PSS: true}},
	} {
		sc.opts.Signer, sc.opts.Certificate, sc.opts.Chain = sc.pki.LeafKey, sc.pki.Leaf, []*x509.Certificate{sc.pki.Int}
		sc.opts.Timestamp = tsa.New(nil, sc.pki.TSAURL)
		if sc.before != nil {
			sc.in = sc.before(sc.in)
		}
		b, err := sign.SignBytes(context.Background(), sc.in, sc.opts)
		if err != nil {
			t.Fatalf("%s: %v", sc.name, err)
		}
		if sc.after != nil {
			b = sc.after(b)
		}
		scenarios = append(scenarios, scenario{sc.name, augment(t, sc.pki, b, ltv.LTA, sc.pki.TSA2URL), "PAdES-BASELINE-LTA"})
		pkiOf[sc.name] = sc.pki
	}

	// The whole flow: a flattened form, stamps, a signer at a remote
	// service and one in the document's own field after annotations.
	scenarios = append(scenarios, scenario{"ours-flow-two-signers", e2e.Run(t, p, pdftest.NewPKIFixedRootOrg(t, "pdfun second test")).Final, "PAdES-BASELINE-LTA"})

	// Failures: a signer revoked before its signature timestamp, the same
	// without a timestamp, and changed bytes.
	rp := pdftest.NewPKIFixedRoot(t)
	rp.Revoke(rp.Leaf, time.Now().Add(-time.Minute))
	incomplete := func(in []byte) []byte {
		out, _, err := ltv.Augment(context.Background(), in, ltv.AugmentOptions{
			Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LT, AllowIncomplete: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	revokedT := incomplete(rp.SignBT(t, src))
	expiredT := incomplete(expiredSigner(t, rp, src))
	revokedB := incomplete(rp.SignBB(t, src))
	tampered := bytes.Clone(lt)
	tampered[bytes.Index(tampered, []byte("/MediaBox"))+1] = 'm'
	for _, f := range []struct {
		name string
		b    []byte
		pki  *pdftest.PKI
		want string
	}{
		{"revoked-before-signing", revokedT, rp, "PAdES-BASELINE-LT"},
		{"revoked-no-timestamp", revokedB, rp, "PAdES-BASELINE-B"},
		{"tampered", tampered, p, "PAdES-BASELINE-LT"},
		{"expired-before-signing", expiredT, rp, "PAdES-BASELINE-T"},
	} {
		scenarios = append(scenarios, scenario{f.name, f.b, f.want})
		pkiOf[f.name] = f.pki
	}

	for _, fx := range pdftest.Fixtures {
		out, _, err := ltv.Augment(context.Background(), p.SignBT(t, pdftest.Read(t, fx.File)), ltv.AugmentOptions{
			Options: ltv.Options{Client: &http.Client{}}, Level: ltv.LTA, TSAURL: p.TSA2URL, AllowIncomplete: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		scenarios = append(scenarios, scenario{"fixture-" + filepath.Base(fx.File), out, "PAdES-BASELINE-LTA"})
	}
	for name, in := range map[string][]byte{"hybrid": pdftest.BuildHybrid(), "mixed": pdftest.BuildMixed()} {
		tsa := tsa.New(nil, p.TSAURL)
		var upd bytes.Buffer
		if err := dts.Append(&upd, bytes.NewReader(in), int64(len(in)), func(d []byte) ([]byte, error) {
			return tsa(context.Background(), d)
		}, 0); err != nil {
			t.Fatal(err)
		}
		scenarios = append(scenarios, scenario{name + "-timestamps-only", augment(t, p, append(bytes.Clone(in), upd.Bytes()...), ltv.LTA, p.TSA2URL), ""})
	}

	var table []string
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			rep := validateDSS(t, url, sc.name+".pdf", sc.b)
			pk := p
			if q := pkiOf[sc.name]; q != nil {
				pk = q
			}
			our := run(t, pk, sc.b, time.Now())
			var mine []Signature
			for _, x := range our.Signatures {
				if !x.DocTimestamp && x.Signer != nil && x.Signer.Subject.CommonName == "pdfun test signer" {
					mine = append(mine, x)
				}
			}

			for _, e := range rep.SimpleReport.Entries {
				switch {
				case e.Signature != nil && e.Signature.SignedBy == "pdfun test signer":
					s := e.Signature
					o := mine[0]
					line := fmt.Sprintf("%-28s DSS %-18s %-13s%-34s | ours %-18s %-13s/%s", sc.name, s.SignatureFormat, s.Indication, sub(s.SubIndication), format(o.Level), o.Indication, o.SubIndication)
					table = append(table, line)
					if s.SignatureFormat != sc.wantFormat || format(o.Level) != sc.wantFormat {
						t.Errorf("format: DSS %s, ours %s, want %s", s.SignatureFormat, format(o.Level), sc.wantFormat)
					}
					if !agrees(o, s.Indication, s.SubIndication) {
						t.Errorf("we say %s/%s (%v), DSS says %s%s: %s", o.Indication, o.SubIndication, o.Problems, s.Indication, sub(s.SubIndication), s.AdESValidation)
					}
					if d := s.AdESValidation.String(); d != "" {
						t.Logf("DSS details: %s", d)
					}
					for _, ts := range s.Timestamps.Timestamp {
						if ts.Indication != "PASSED" {
							t.Logf("DSS timestamp by %s: %s%s %s", ts.ProducedBy, ts.Indication, sub(ts.SubIndication), ts.AdESValidation)
						}
					}
				case e.Timestamp != nil && sc.wantFormat == "":
					ts := e.Timestamp
					table = append(table, fmt.Sprintf("%-28s DSS timestamp by %-22s %s%s", sc.name, ts.ProducedBy, ts.Indication, sub(ts.SubIndication)))
					if ts.Indication != "PASSED" {
						t.Errorf("DSS timestamp by %s: %s%s %s", ts.ProducedBy, ts.Indication, sub(ts.SubIndication), ts.AdESValidation)
					}
				}
			}
			if sc.wantFormat == "" {
				for _, s := range our.Signatures {
					if !s.Passed() {
						t.Errorf("ours: %q %s %v", s.Field, s.Indication, s.Problems)
					}
				}
			}
		})
	}
	t.Logf("\n%s", strings.Join(table, "\n"))
}

// expiredSigner signs src as B-T with a certificate from rp's intermediate
// that expired a minute ago.
func expiredSigner(t *testing.T, rp *pdftest.PKI, src []byte) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "pdfun test signer", Organization: []string{"pdfun test"}},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     time.Now().Add(-time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		OCSPServer:   rp.Leaf.OCSPServer,
	}, rp.Int, key.Public(), rp.IntKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pdftest.Write(t, src, func(d *pdfsign.Document) {
		d.Sign(key, cert, rp.Int).Format(pdfsign.PAdES_B_T).Timestamp(rp.TSAURL)
	})
}
