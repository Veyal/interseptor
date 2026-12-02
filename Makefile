.PHONY: build test race vet lint check fmt-check ui-smoke audit-digest notices vulncheck run clean macos-app

# Mirrors the "Green before commit" gate in CONTRIBUTING.md:
#   gofmt + go test ./... + go test -race ./... + go vet ./... + CGO_ENABLED=0 build
# Use `make check` before every commit.

# Local CLI builds identify themselves separately from published releases.
# Source archives have no Git tags, so use the declared fallback version there.
LOCAL_BASE_VERSION := $(shell if test -e .git; then git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null; fi)
ifeq ($(strip $(LOCAL_BASE_VERSION)),)
LOCAL_BASE_VERSION := $(shell sed -nE 's/^[[:space:]]*(const|var)[[:space:]]+Version[[:space:]]*=[[:space:]]*"([^"]*)".*$$/\2/p' internal/version/version.go)
endif
LOCAL_VERSION := $(patsubst v%,%,$(LOCAL_BASE_VERSION))-local
LOCAL_LDFLAGS := -X github.com/Veyal/interseptor/internal/version.Version=$(LOCAL_VERSION)

build:
	CGO_ENABLED=0 go build -ldflags "$(LOCAL_LDFLAGS)" ./cmd/interseptor

test:
	go test ./...

race:
	go test -race -timeout 30m ./...

vet:
	go vet ./...

# staticcheck's bug checks (the SA group). Unused code, deprecated API and
# style are not gated yet.
lint:
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -checks 'SA*,-SA1019' ./...

check: fmt-check vet lint test race build

# gofmt on every tracked Go file (see scripts/gofmt_check.sh).
fmt-check:
	scripts/gofmt_check.sh

# Headless-Chrome UI boot smoke (needs Chrome and Node >= 22); same script CI runs.
ui-smoke:
	scripts/ui_smoke.sh

# Recompute the UI audit manifest runtime identity after changing runtime code.
# Without this, TestUIVisualAuditEvidenceMatchesCurrentRuntime fails.
audit-digest:
	go run ./tools/auditdigest -write

# Rewrite THIRD_PARTY_NOTICES.md from the linked module graph after a dependency
# change; `go run ./tools/notices -check` (and its test) fails while it is stale.
notices:
	go run ./tools/notices

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...

run:
	CGO_ENABLED=0 go run -ldflags "$(LOCAL_LDFLAGS)" ./cmd/interseptor

# Build dist/macos/Interseptor.app (macOS only). Signing and notarization are
# opt-in via CODESIGN_IDENTITY / NOTARY_PROFILE — see packaging/macos/README.md.
macos-app:
	./packaging/macos/build-app.sh

clean:
	go clean
	rm -rf dist
