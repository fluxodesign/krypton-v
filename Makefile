PROTO_DIR := proto
GEN_DIR := gen

.PHONY: proto
proto:
	protoc \
	  --proto_path=$(PROTO_DIR) \
	  --go_out=$(GEN_DIR) --go_opt=paths=source_relative \
	  --go-grpc_out=$(GEN_DIR) --go-grpc_opt=paths=source_relative \
	  $(PROTO_DIR)/kryptonkv/v1/kryptonkv.proto

.PHONY: proto-sentinel
proto-sentinel:
	protoc \
	  --proto_path=$(PROTO_DIR) \
	  --go_out=$(GEN_DIR) --go_opt=paths=source_relative \
	  --go-grpc_out=$(GEN_DIR) --go-grpc_opt=paths=source_relative \
	  $(PROTO_DIR)/kryptonkv-sentinel/v1/sentinel.proto

# The full suite, with the race detector. The kryptonkv package alone takes a few
# minutes under -race, mostly in the tests that load large datasets.
.PHONY: test
test:
	go test -race ./...

# The same without those large-dataset tests — the quick check for CI and
# pre-commit use.
.PHONY: test-short
test-short:
	go test -short -race ./...

# Release version stamped into every binary (see internal/version): the nearest
# tag, else the commit, with -dirty for uncommitted changes. Override with
# `make build VERSION=v1.2.3`.
#
# The version is handed to the recipes as an environment variable and used there
# as "$$VERSION", never as $(VERSION). make pastes $(...) into the recipe text
# before the shell parses it, so a git tag such as v1$(touch${IFS}PWNED), which
# anyone who can push a tag to a remote you fetch from can create, would have run
# on `make build`. A variable the shell expands is data and is not parsed again.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
export VERSION
VERSION_PKG := github.com/fluxodesign/krypton-v/internal/version

# Refuses a version that is not made of the characters a version is made of, so
# nothing odd reaches the linker or an image label either.
.PHONY: check-version
check-version:
	@case "$$VERSION" in ''|*[!A-Za-z0-9._+~/-]*) echo "refusing to build: VERSION must be letters, digits and . _ + ~ / - only" >&2; exit 1;; esac

# All three binaries into bin/, version-stamped. GOWORK=off: a go.work in this directory or any
# parent (they are gitignored, so developers have them) would otherwise replace modules with
# directories, and what is built would not be what go.sum pins.
# There is no -workfile flag; GOWORK is how the go command is told not to use one.
.PHONY: build
build: check-version
	CGO_ENABLED=0 GOWORK=off go build -mod=readonly -buildvcs=false -trimpath -ldflags "-s -w -X $(VERSION_PKG).Version=$$VERSION" -o bin/ ./cmd/...

# The container image, stamped with the same version and the commit (the image
# is built without .git, so it cannot find them itself).
.PHONY: image
image: check-version
	docker build --build-arg VERSION="$$VERSION" --build-arg COMMIT="$$(git rev-parse HEAD 2>/dev/null)" -t krypton-v:latest .

# What CI runs, runnable locally: formatting, vet, and the quick race-detector
# suite. Add `go test -race ./...` (make test) for the full one.
.PHONY: ci
ci:
	@test -z "$$(gofmt -l $$(git ls-files '*.go'))" || { echo "gofmt needed on:"; gofmt -l $$(git ls-files '*.go'); exit 1; }
	go vet ./...
	go test -short -race ./...
