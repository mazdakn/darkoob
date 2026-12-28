VERSION  ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || true)
LDFLAGS  := -X main.version=$(VERSION) -X main.commit=$(COMMIT)
FUZZTIME ?= 10s

.PHONY: build static-check test fuzz e2e clean all

build:
	go build -ldflags "$(LDFLAGS)" -o bin/darkoob ./cmd/darkoob

static-check:
	go vet ./...
	golangci-lint run
	cd e2e && go vet ./... && golangci-lint run ./...

test: static-check
	go test ./... -vet=all -race -cover -coverprofile=coverage.out
	cd e2e && go test . -vet=all -race

fuzz: static-check
	@set -e; \
	for target in \
		./internal/netutil:FuzzDecodeRawIP \
		./modules/transform/inspect:FuzzParseTLSClientHello \
		./modules/transform/inspect:FuzzParseHTTPRequest \
		./modules/transform/inspect:FuzzParseDNS \
		./modules/transform/inspect:FuzzParseSSHBanner \
		./modules/io/pcap:FuzzReader; \
	do \
		pkg=$${target%%:*}; \
		fn=$${target#*:}; \
		echo "=== $$pkg :: $$fn ($(FUZZTIME)) ==="; \
		go test -run=^$$ -fuzz=^$$fn$$ -fuzztime=$(FUZZTIME) $$pkg; \
	done

e2e: static-check
	cd e2e && go test -v -race ./tests/...

clean:
	rm -rf bin/ coverage.out

all: clean test build
