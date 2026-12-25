GO ?= go
STATICCHECK ?= $(GO) run honnef.co/go/tools/cmd/staticcheck@latest
GOVULNCHECK ?= $(GO) run golang.org/x/vuln/cmd/govulncheck@latest

.PHONY: build deps test vet fmt tidy tidy-check lint vuln check \
	guard-test release-guard release

build:
	$(GO) build ./...

# What the public packages reach, tests apart. A signing library is trusted with
# keys and with files from strangers, so a new dependency is a decision: it
# shows up here, and is added with the reason in the commit.
deps:
	@public=$$($(GO) list ./... | grep -v /internal/) || exit 1; \
	  deps=$$($(GO) list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}' $$public | sort -u \
	  | grep -vxE 'github.com/digitorus/(pdf|pdfsign|pkcs7|timestamp)' \
	  | grep -vxE 'github.com/go-text/typesetting' \
	  | grep -vxE 'golang.org/x/(crypto|image|text)' \
	  | grep -vxE 'software.sslmate.com/src/go-pkcs12' || true); \
	  test -z "$$deps" || { echo "module depends on: $$deps"; exit 1; }

# The tests of damaged fonts take minutes under the race detector, and a CI
# runner may need more than the ten that go test allows a package.
test:
	$(GO) test -race -timeout 20m ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l . && test -z "$$(gofmt -l .)"

tidy:
	$(GO) mod tidy

# Fails when go mod tidy would change go.mod or go.sum, without writing.
tidy-check:
	$(GO) mod tidy -diff

lint:
	$(STATICCHECK) ./...

vuln:
	$(GOVULNCHECK) ./...

# Everything CI runs. scripts/eu-dss.sh, which needs Docker, is apart.
check: fmt tidy-check build vet deps lint vuln test guard-test

# The release guard's own tests, against throwaway repositories.
guard-test:
	@scripts/release-guard-test.sh

# Checks one tag is safe to push, before it is pushed. A pushed tag is
# permanent, since the proxy and the checksum database keep the version
# forever, so this is the last point at which a mistake is free:
#   make release-guard TAG=v0.1.0
release-guard:
	@test -n "$(TAG)" || { echo "usage: make release-guard TAG=<tag>"; exit 1; }
	@scripts/release-guard.sh "$(TAG)"

# Cut a release: the changelog's Unreleased section is dated, everything
# is checked, one commit is made, the tag is guarded and then written
# with the changelog section as its message, and the branch and tag are
# pushed. TRAILER, when set, is appended to the commit message.
#
# The guard runs after the commit and before the tag, which is the last
# moment everything is still local: if it refuses, undo with git reset
# --hard HEAD~1. Nothing is public until the push, and --atomic lands the
# branch and the tag together.
#
# The changelog is dated through a temp file rather than sed -i, whose
# argument BSD sed reads differently.
release:
	@test -n "$(VERSION)" || { echo "usage: make release VERSION=vX.Y.Z"; exit 1; }
	@grep -q '^## Unreleased$$' CHANGELOG.md || { echo "CHANGELOG.md has no Unreleased section"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "working tree is not clean"; exit 1; }
	sed 's/^## Unreleased$$/## $(VERSION) - '"$$(date +%F)"'/' CHANGELOG.md > CHANGELOG.md.tmp \
	  && mv CHANGELOG.md.tmp CHANGELOG.md \
	  || { rm -f CHANGELOG.md.tmp; exit 1; }
	$(MAKE) tidy
	$(MAKE) check
	git add -A && git commit -q -m "Release $(VERSION)" $(if $(TRAILER),-m "$(TRAILER)")
	@scripts/release-guard.sh "$(VERSION)"
	@notes="$$(scripts/release-notes.sh $(VERSION))" || exit 1; \
	 git tag -a $(VERSION) --cleanup=whitespace -m "$$notes"
	git push origin --atomic HEAD $(VERSION)
