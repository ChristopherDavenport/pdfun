# pdfun

[![Go Reference](https://pkg.go.dev/badge/github.com/ChristopherDavenport/pdfun.svg)](https://pkg.go.dev/github.com/ChristopherDavenport/pdfun)
[![CI](https://github.com/ChristopherDavenport/pdfun/actions/workflows/ci.yml/badge.svg)](https://github.com/ChristopherDavenport/pdfun/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Go libraries for signing PDF files so that the signatures can still be
validated years later: PAdES signatures from B-B to B-LTA, their
validation, and what an application that has people sign documents needs
around them.

- **Sign** with a key at hand, from a PKCS #12 file, or at a remote signing
  service, invisibly or with an image and text on the page.
- **Keep it valid**: add the certificates, revocation answers and
  timestamps that a validator needs once the CAs' services are gone.
- **Validate** signatures and timestamps from the file alone, at the right
  times, with the indications of ETSI TS 119 102-1.
- **Prepare the document**: check uploads, stamp marks, flatten forms, and
  add a certificate of completion.
- **Any script**: text is shaped and ordered with your fonts, so names in
  Arabic, Devanagari or Japanese come out right.

Every change is an incremental update: the bytes that were there stay as
they are, so earlier signatures keep covering what they covered.

## Install

```sh
go get github.com/ChristopherDavenport/pdfun
```

Requires Go 1.27. The library is early: before v1.0.0 any version may change
the API, and [CHANGELOG.md](CHANGELOG.md) records every break.

## Packages

| Package | What it does |
|---|---|
| [`sign`](sign) | PAdES B-B and B-T signatures, approval or certification, in one step or two |
| [`ltv`](ltv) | collects validation material and brings signatures to B-LT or B-LTA |
| [`verify`](verify) | validates signatures and document timestamps for the long term |
| [`tsa`](tsa) | RFC 3161 timestamp client |
| [`p12`](p12) | loads a key and its certificates from a PKCS #12 file |
| [`csc`](csc) | client for remote signing services (Cloud Signature Consortium API v2) |
| [`identity`](identity) | reads who a certificate names, and whether its key usage, dates and algorithm allow signing documents |
| [`inspect`](inspect) | reports an upload's pages, form fields and signatures |
| [`stamp`](stamp) | draws text, images and marks on pages, adds pages, flattens forms |
| [`audit`](audit) | lays out a record of the signing, a certificate of completion |
| [`font`](font) | reads TrueType and OpenType fonts and collections, shapes and subsets them |
| [`jpg`](jpg) | embeds JPEG files as they are, without their metadata |
| [`dss`](dss) | reads and writes the Document Security Store |
| [`suite`](suite) | decides which algorithms are suitable at which time |

## Sign

```go
key, cert, chain, err := p12.Decode(p12File, password)
if err != nil {
	return err
}
signed, err := sign.SignBytes(ctx, document, sign.Options{
	Signer: key, Certificate: cert, Chain: chain,
	Reason:    "Agreed",
	Timestamp: tsa.New(nil, tsaURL),
	Appearance: &sign.Appearance{
		Page: 1,
		Rect: [4]float64{72, 72, 272, 132}, // points from the page's lower left
		Text: []string{"Signed by " + cert.Subject.CommonName},
	},
})
```

Without a `Timestamp` the signature is B-B. Without an `Appearance` it is
invisible. `Field` signs an empty signature field that the document has.

When the key is elsewhere, or the signer has to approve first, sign in two
steps. A `Pending` can be stored as JSON in between:

```go
pending, err := sign.Prepare(bytes.NewReader(document), int64(len(document)),
	sign.Options{Certificate: cert, Chain: chain})
if err != nil {
	return err
}
signature, err := signElsewhere(pending.Digest()) // an HSM, or a service through package csc
if err != nil {
	return err
}
update, err := pending.Complete(ctx, signature, tsa.New(nil, tsaURL))
if err != nil {
	return err
}
signed := slices.Concat(document, update)
```

## Keep it valid

```go
archived, report, err := ltv.Augment(ctx, signed, ltv.AugmentOptions{
	Level:  ltv.LTA,
	TSAURL: tsaURL,
})
```

It finds issuers, OCSP responses and CRLs at the addresses in the
certificates, and refuses to connect to addresses that are not public. A
file never claims a level that its material does not support: what could
not be found is an error, and `report` says what it was.

PDF viewers judge changes after a signature by rules of their own. This is
what Microsoft Edge 159 says of files that `verify` and the EU's DSS find
valid. Adobe Acrobat agrees on B-LTA; the other two were not tried in it:

- **B-LTA** signatures and their timestamps are unmodified.
- **B-LT** signatures are invalid, because validation material comes last in
  the file. Go on to B-LTA where people will open the file in Edge.
- **Certified** documents (`sign.Options.Certify`) are changed, or invalid,
  once validation material or a timestamp is added. Use an approval signature
  if that matters.

It says the same of files made with pyHanko.

## Validate

```go
report, err := verify.Verify(bytes.NewReader(archived), int64(len(archived)),
	verify.Options{Roots: roots})
if err != nil {
	return err
}
for _, s := range report.Signatures {
	fmt.Println(s.Field, s.Level, s.Indication, s.SubIndication, s.Problems)
}
```

`Roots` are the certificates you trust. There is no default, and the EU
trusted lists are not read.

## What it does not do

- Encrypted PDF files are refused.
- It does not keep a file's PDF/A or tagged-PDF conformance up to date.
- It does not render pages or fill in form fields, and flattens only fields
  that already have an appearance.
- `verify` makes no online lookups; `ltv` puts the material in the file.
- Fonts in WOFF, and variable fonts with CFF2 outlines, are refused.

Each package's documentation has its own limits in more detail.

## No legal claims

This project makes no claim about the legal status or effect of its code, or
of anything made with it: signatures, timestamps, validation results,
certificates of completion or documents. In particular, it does not claim
that they are legally binding, that they are admissible as evidence, or that
they meet the requirements of any law or regulation, such as eIDAS, ESIGN or
UETA.

The standards named here say what the code is written to follow. No body has
certified or approved it, and agreement with other software in tests is not
such an approval. `TOTAL-PASSED` is a technical result, not a legal one.

Nothing here is legal advice. Whether a signature does what you need is a
question for a lawyer who knows your case. The software comes without
warranty, as the [license](LICENSE) says.

## How it is tested

The tests run a certificate authority, OCSP and CRL services and a
timestamp service in the process, and need no network beyond Go's modules.
Files are also put before other software: the European Commission's
[DSS](https://github.com/esig/dss) 6.3 validates 38 scenarios and agrees with
`verify` on the indication of each, and OpenSSL checks the CMS signatures.

```sh
make check                  # formatting, vet, staticcheck, govulncheck, race tests
scripts/eu-dss.sh up        # the DSS comparison; needs Docker
scripts/eu-dss.sh test
scripts/eu-dss.sh down
```

The code has had no independent security audit. To report a problem
privately, see [SECURITY.md](SECURITY.md); to change something,
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE). The files under `internal/testfonts` and
`jpg/testdata` are for the tests only and have licences of their own, which
are beside them.

`internal/pdftest/testdata/fixed-root.key` is the published key of a test
certificate authority. Never trust its certificate.
