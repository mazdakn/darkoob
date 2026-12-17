VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || true)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: build static-check test fv clean all

build:
	go build -ldflags "$(LDFLAGS)" -o bin/darkoob ./cmd/darkoob

static-check:
	go vet ./...
	golangci-lint run
	cd fv && go vet ./... && golangci-lint run ./...

test: static-check
	go test ./... -vet=all -race -cover -coverprofile=coverage.out
	cd fv && go test ./lab/... -vet=all -race

fv: static-check
	cd fv && go test -v -race ./scenarios/...

clean:
	rm -rf bin/ coverage.out fv/artifacts/ fv/scenarios/artifacts/

all: clean static-check test build
