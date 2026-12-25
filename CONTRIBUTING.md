# Contributing

Issues and pull requests are welcome.

## Before you start

For anything larger than a bug fix, open an issue first so the shape of
the change can be discussed before you spend time on it. For a security
problem, see [SECURITY.md](SECURITY.md) instead.

[AGENTS.md](AGENTS.md) has the rules that every change keeps. They hold for
people as much as for agents.

## Development

Go 1.27 or later is required. The full local check is what CI runs:

```sh
make check
```

It takes some minutes, most of them in the font tests under the race
detector; `go test ./...` is much quicker while you work. Some tests need
`openssl` or `fc-scan` and are skipped without them.

A change to what `sign`, `ltv`, `dss` or `verify` write or decide should also
agree with the European Commission's DSS, which needs Docker and takes a
while to build the first time:

```sh
scripts/eu-dss.sh up
scripts/eu-dss.sh test
scripts/eu-dss.sh down
```

To look at what is drawn, have the tests keep their files:
`PDFUN_STAMP_OUT=dir go test ./stamp`, and likewise `PDFUN_SIGN_OUT`,
`PDFUN_AUDIT_OUT` and `PDFUN_E2E_OUT`.

## Pull requests

- Keep each pull request focused on one change.
- Add or update tests; they run offline.
- Use documents, names and keys made for the test, never real ones. A new
  file from elsewhere needs a licence that allows it, noted beside it.
- Run `make check` before pushing.
- Note user-visible changes under *Unreleased* in `CHANGELOG.md`.

## Releases

With the changelog's *Unreleased* section written:

```sh
make release VERSION=v0.0.1
```

That dates the changelog, runs `make check`, commits, checks the tag with
`scripts/release-guard.sh`, tags with the changelog section as the message,
and pushes both. The release workflow then publishes the GitHub release.
Nothing is public until the push. A pushed version is permanent, since the
module proxy and the checksum database keep it, so a bad one is superseded
and `retract`ed, never deleted.
