GO ?= go
STATICCHECK ?= $(GO) run honnef.co/go/tools/cmd/staticcheck@latest
GOVULNCHECK ?= $(GO) run golang.org/x/vuln/cmd/govulncheck@latest

.PHONY: build test vet fmt tidy tidy-check lint vuln check

build:
	$(GO) build ./...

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
check: fmt tidy-check build vet lint vuln test
