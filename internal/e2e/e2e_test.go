package e2e_test

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ChristopherDavenport/pdfun/inspect"
	"github.com/ChristopherDavenport/pdfun/internal/e2e"
	"github.com/ChristopherDavenport/pdfun/internal/pdftest"
	"github.com/ChristopherDavenport/pdfun/verify"
)

func read(t *testing.T, b []byte) *inspect.Document {
	t.Helper()
	d, err := inspect.Read(bytes.NewReader(b), int64(len(b)), inspect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// signers returns the results for the signatures of the file, document
// timestamps apart.
func signers(t *testing.T, roots *x509.CertPool, b []byte, at time.Time) (sigs, stamps []verify.Signature) {
	t.Helper()
	r, err := verify.Verify(bytes.NewReader(b), int64(len(b)), verify.Options{Roots: roots, Now: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Signatures {
		if s.DocTimestamp {
			stamps = append(stamps, s)
		} else {
			sigs = append(sigs, s)
		}
	}
	return sigs, stamps
}

func TestFlow(t *testing.T) {
	remote, local := pdftest.NewPKI(t), pdftest.NewPKI(t)
	s := e2e.Run(t, remote, local)
	roots := x509.NewCertPool()
	roots.AddCert(remote.Root)
	roots.AddCert(local.Root)

	// PDFUN_E2E_OUT keeps the files, to look at them in a viewer.
	if dir := os.Getenv("PDFUN_E2E_OUT"); dir != "" {
		for _, st := range s.All() {
			if err := os.WriteFile(filepath.Join(dir, "e2e-"+st.Name+".pdf"), st.File, 0o644); err != nil {
				t.Error(err)
			}
		}
	}

	stages := s.All()
	for i := 1; i < len(stages); i++ {
		if !bytes.HasPrefix(stages[i].File, stages[i-1].File) || len(stages[i].File) == len(stages[i-1].File) {
			t.Fatalf("stage %q does not add to stage %q", stages[i].Name, stages[i-1].Name)
		}
	}
	if s.RemoteSigned != 1 {
		t.Errorf("the remote service signed %d hashes, want 1", s.RemoteSigned)
	}

	// What an application sees of the document at each stage.
	for _, tc := range []struct {
		name               string
		file               []byte
		pages, fields      int
		empty              []string
		signatures, stamps int
	}{
		{"source", s.Source, 2, 2, []string{"Approver"}, 0, 0},
		{"flattened", s.Flattened, 2, 1, []string{"Approver"}, 0, 0},
		{"prepared", s.Prepared, 3, 1, []string{"Approver"}, 0, 0},
		{"first", s.First, 3, 2, []string{"Approver"}, 1, 0},
		{"annotated", s.Annotated, 3, 2, []string{"Approver"}, 1, 0},
		{"second", s.Second, 3, 2, nil, 2, 0},
		{"final", s.Final, 3, 3, nil, 2, 1},
	} {
		d := read(t, tc.file)
		stamps := 0
		for _, sig := range d.Signatures {
			if sig.DocTimestamp {
				stamps++
			}
		}
		if len(d.Pages) != tc.pages || d.Fields != tc.fields || len(d.EmptySignatureFields) != len(tc.empty) ||
			len(d.Signatures)-stamps != tc.signatures || stamps != tc.stamps || d.Certified != 0 {
			t.Errorf("%s: %d pages, %d fields, empty signature fields %q, signatures %+v; want %d, %d, %q, %d and %d timestamps",
				tc.name, len(d.Pages), d.Fields, d.EmptySignatureFields, d.Signatures, tc.pages, tc.fields, tc.empty, tc.signatures, tc.stamps)
		}
		if p := d.Pages[1]; p.Width != 595 || p.Height != 842 || p.Rotate != 90 {
			t.Errorf("%s: the turned page is %+v", tc.name, p)
		}
	}

	// Before the validation material is added the signatures are B-T.
	sigs, _ := signers(t, roots, s.Second, time.Now())
	if len(sigs) != 2 || sigs[0].Level != verify.BT || sigs[1].Level != verify.BT {
		t.Errorf("before augmenting: %+v", sigs)
	}

	// With it they validate, now and when the signers' certificates have
	// long expired, each by its own signer, the second in the field the
	// document had.
	for name, at := range map[string]time.Time{"now": time.Now(), "in two years": time.Now().AddDate(2, 0, 0)} {
		sigs, stamps := signers(t, roots, s.Final, at)
		if len(sigs) != 2 || len(stamps) != 1 {
			t.Fatalf("%s: %d signatures and %d timestamps, want 2 and 1", name, len(sigs), len(stamps))
		}
		for i, sig := range sigs {
			if sig.Indication != verify.TotalPassed || sig.Level != verify.BLTA {
				t.Errorf("%s: signature %d (%q): %s %s/%s %v", name, i+1, sig.Field, sig.Level, sig.Indication, sig.SubIndication, sig.Problems)
			}
		}
		if !sigs[0].Signer.Equal(remote.Leaf) || !sigs[1].Signer.Equal(local.Leaf) || sigs[1].Field != "Approver" {
			t.Errorf("%s: signers %q in %q and %q in %q", name, sigs[0].Signer.Subject, sigs[0].Field, sigs[1].Signer.Subject, sigs[1].Field)
		}
		if !stamps[0].Passed() {
			t.Errorf("%s: archive timestamp: %s/%s %v", name, stamps[0].Indication, stamps[0].SubIndication, stamps[0].Problems)
		}
	}

	// A change to what was signed fails both signatures.
	changed := bytes.Replace(s.Final, []byte("(ACME GmbH) Tj"), []byte("(ACNE GmbH) Tj"), 1)
	if bytes.Equal(changed, s.Final) {
		t.Fatal("nothing to change")
	}
	sigs, _ = signers(t, roots, changed, time.Now())
	for i, sig := range sigs {
		if sig.Indication != verify.TotalFailed || sig.SubIndication != verify.HashFailure {
			t.Errorf("changed file: signature %d: %s/%s", i+1, sig.Indication, sig.SubIndication)
		}
	}
}
