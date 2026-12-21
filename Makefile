.PHONY: build test vet clean

build:
	go build -o claude-hook-guard ./cmd/claude-hook-guard

test:
	go test -race -v ./...

vet:
	go vet ./...

clean:
	rm -f claude-hook-guard coverage.out
