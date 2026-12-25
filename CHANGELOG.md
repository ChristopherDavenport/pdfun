# Changelog

All user-visible changes to this library. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/); before v1.0.0 any version
may break the API.

## v0.0.1 - 2026-12-24

The first release, an early one: the API is not settled.

### Added

- `sign`: PAdES B-B and B-T signatures, approval or certification, visible or
  not, in one step or in two for a key that is elsewhere.
- `ltv`: validation material and archive timestamps, to B-LT and B-LTA.
- `verify`: long-term validation from the file alone, with the PAdES levels
  and the indications of ETSI TS 119 102-1.
- `dss`, `tsa` and `suite`: the Document Security Store, RFC 3161 timestamps
  and the suitability of algorithms.
- `p12`, `csc` and `identity`: keys from PKCS #12 files, remote signing
  services that speak the CSC API v2, and what a certificate says of its
  holder.
- `inspect`, `stamp` and `audit`: checks of uploads, marks on pages and
  flattened forms, and certificates of completion.
- `font` and `jpg`: TrueType, OpenType and collection files with shaping for
  complex scripts, and JPEG files embedded as they are.
