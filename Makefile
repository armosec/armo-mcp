.PHONY: build test run system-test contract-test
build:
	go build -o bin/armo-mcp ./cmd/armo-mcp
test:
	go test ./...
run:
	go run ./cmd/armo-mcp
system-test:
	go test -tags systemtest ./test/system/... -v
contract-test:
	go test -tags contracttest ./test/contract/... -v -count=1
