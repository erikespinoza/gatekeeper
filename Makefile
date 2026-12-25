.PHONY: build test vet

CGO_ENABLED := 0
GOFLAGS := -trimpath

build:
	CGO_ENABLED=$(CGO_ENABLED) go build $(GOFLAGS) ./...

test:
	go test -race ./...

vet:
	go vet ./...
