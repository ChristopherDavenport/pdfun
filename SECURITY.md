# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it
privately through GitHub's vulnerability reporting form:

https://github.com/ChristopherDavenport/pdfun/security/advisories/new

Include the affected version, a description of the issue and, if you
have one, a minimal reproduction. Never attach a real signer's document
or key. You will get an acknowledgement within a week. Once a fix is
available it ships as a new patch version and the advisory is published
with credit to the reporter, unless you prefer to stay anonymous.

## Supported versions

Only the latest release receives security fixes.

## Scope

This library decides whether signatures are valid, and reads PDF, font,
JPEG and PKCS #12 files, certificates and network answers that may come
from someone hostile. In scope is anything that:

- makes `verify` pass a signature or timestamp that it should not, or
  report a level the file does not have;
- makes `sign`, `stamp`, `audit` or `ltv` sign, or keep, something other
  than what the caller gave, or damage an earlier signature;
- crashes a process, or takes time or memory out of proportion to the
  input, beyond the limits a package documents;
- makes `ltv`'s default client connect to an address that is not public;
- leaks a key, a password, a PIN or an authorization of a signing service.

Known limits, which the packages document, are not vulnerabilities by
themselves:

- a JPEG file whose coded data is made to show different pictures in
  different readers (package `jpg` says what to do about it);
- what a hostile font costs to shape text with (package `font`): shape only
  with fonts you trust;
- certificates' statements about the signer, which `identity` reads and does
  not verify.

The key in `internal/pdftest/testdata` is a published test key, and not a
leak.
