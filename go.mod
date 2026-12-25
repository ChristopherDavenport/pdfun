module github.com/christopherdavenport/pdfun

go 1.27.0

toolchain go1.27.5

require (
	github.com/digitorus/pdf v0.3.0
	github.com/digitorus/pdfsign v1.0.0
	github.com/digitorus/pkcs7 v0.0.0-20260914070511-d678ea5ea03f
	github.com/digitorus/timestamp v0.0.0-20250524132541-c45532741eea
	// A commit after v0.3.5, whose filter of the glyphs a lookup covers
	// (harfbuzz's setDigest) misses some, so that Arabic lookups are not
	// applied. Go back to a tagged release with the next one.
	github.com/go-text/typesetting v0.3.6-0.20261216161946-8e486eb17925
	golang.org/x/crypto v0.61.0
	golang.org/x/image v0.47.0
	golang.org/x/text v0.45.0
	software.sslmate.com/src/go-pkcs12 v0.8.0
)

require github.com/mattetti/filebuffer v1.0.1 // indirect
