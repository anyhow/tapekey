# tapekey build + release helpers.
#
#   make build   – compile for THIS machine into ./bin (for local use)
#   make check   – the same gates CI runs (gofmt, vet, test)
#   make release – cross-compile downloadable binaries into ./dist
#   make clean   – remove ./bin and ./dist

BINARY  := tapekey
PKG     := ./cmd/tapekey
DIST    := dist
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Platforms worth shipping. tapekey drives SCSI tape hardware, so only
# Linux and FreeBSD are useful (macOS has no SCSI passthrough).
PLATFORMS := linux/amd64 linux/arm64 freebsd/amd64

.PHONY: build check test vet fmt release clean

build:
	go build -trimpath -o bin/$(BINARY) $(PKG)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

check:
	@test -z "$$(gofmt -l .)" || { echo "unformatted files:"; gofmt -l .; exit 1; }
	go vet ./...
	go test ./...

release: clean
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		out=$(DIST)/$(BINARY)-$(VERSION)-$$os-$$arch; \
		echo "building $$out"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -o $$out $(PKG) || exit 1; \
	done
	@echo; echo "Release binaries in $(DIST)/ — upload these to a GitHub Release."

clean:
	rm -rf bin $(DIST)
