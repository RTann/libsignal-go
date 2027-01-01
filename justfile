set working-directory := 'protocol'
set positional-arguments

# List the available recipes
default:
    @just --list

# Run the tests, for example: just test -run TestPreKey
test *args:
    go test "$@" ./...

# Run the tests with the race detector, which takes about a minute
test-race *args:
    go test -race "$@" ./...

# Format the code and apply go fix
fmt:
    go fix ./...
    go fmt ./...

# Check formatting, go fix, go vet, golangci-lint and go.mod without changing anything
check:
    gofmt -d .
    go fix -diff ./...
    go vet ./...
    golangci-lint run
    go mod tidy -diff

# Regenerate the protobuf and stringer code
generate:
    buf generate
    go generate ./...
