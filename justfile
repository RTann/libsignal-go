set working-directory := 'protocol'

# List the available recipes
default:
    @just --list

# Run the tests, for example: just test -run TestPreKey
test *args:
    go test {{ args }} ./...

# Run the tests with the race detector, which takes over a minute
test-race *args:
    go test -race {{ args }} ./...

# Format the code and apply go fix
fmt:
    go fix ./...
    go fmt ./...

# Check formatting, go fix, go vet, golangci-lint and go.mod without changing anything
check:
    test -z "$(gofmt -l . | tee /dev/stderr)"
    go fix -diff ./...
    go vet ./...
    golangci-lint run
    go mod tidy -diff

# Regenerate the protobuf and stringer code
generate:
    buf generate
    go generate ./...
