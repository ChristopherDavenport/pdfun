# pdfun

Go libraries for signing PDF files so that the signatures can be validated
years later. [README.md](README.md) lists the packages; each package's
documentation says what it does and does not do.

- Module path: `github.com/ChristopherDavenport/pdfun`, a single module.
- Go 1.27.0 is the floor. The `toolchain` line is for work on the module, and
  follows Go's security releases.
- Dependencies are listed in `make deps`. A new one is a decision, with its
  reason in the commit.
- go-text/typesetting is pinned to a commit after v0.3.5, which breaks
  Arabic. Move to a tagged release when there is a later one.

## Everyday commands

```sh
make check                   # everything CI runs
go test ./...                # the tests without the race detector, much quicker
scripts/eu-dss.sh up|test|down   # compare with EU DSS 6.3; needs Docker
```

CI runs one target a step rather than `make check`, so a target added to
`check` needs a step in `.github/workflows/ci.yml`.

## Rules every change keeps

- **Nothing written is ever rewritten.** Every change to a file is an
  incremental update through `internal/incr`; the input is a prefix of the
  output. A signature that was valid stays valid.
- **Follow the standards**, ISO 32000-2 and ETSI EN 319 142, EN 319 102 and
  TS 119 312, and cite the clause where the code turns on one. Where they
  leave room, read them as EU DSS does. A level or a verdict is never
  claimed beyond what the material supports.
- **Refuse rather than guess.** A file that readers would show differently,
  a character no font has, material that could not be found: each is an error
  that says what and where, never a silent replacement.
- **Input is hostile.** Check every offset, length and count before using it,
  also where int has 32 bits; bound recursion, time and memory, and document
  the bound. A new parser comes with a fuzz test and tests on damaged files.
- **Addresses in certificates are chosen by whoever made them.** Lookups go
  through `ltv`'s client, which refuses addresses that are not public.
- **Places on a page are as shown**: points from the lower-left corner of the
  visible page, after its crop box and rotation (`internal/geom`).
- **Tests use nothing real.** The PKI, TSA and signing service are in
  `internal/pdftest` and `internal/csctest`. The key in
  `internal/pdftest/testdata` is published and must never be trusted.

## Releases

`make release VERSION=vX.Y.Z`, described in [CONTRIBUTING.md](CONTRIBUTING.md).
The maintainer runs it: prepare the changelog and hand over the command. A
pushed tag is permanent.
