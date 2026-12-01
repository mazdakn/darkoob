build:
	go build -o bin/darkoob ./cmd/darkoob

static-check:
	go vet ./...
	golangci-lint run

test: static-check
	go test ./... -vet=all -race -cover -coverprofile=coverage.out

clean:
	rm -rf bin/ coverage.out

all: clean static-check test build
