# libsignal-go

A pure Go implementation of [libsignal](https://github.com/signalapp/libsignal). Only the protocol library exists today. The API is unstable, so breaking changes are allowed, but call them out in the PR.

## Layout

The Go module is `protocol/`, not the repo root. Run every `go` command from there.

- `session`: 1:1 and group sessions, encryption and decryption. Most of the protocol logic is here.
- `ratchet`, `senderkey`: key derivation for 1:1 and group messages.
- `curve`, `curve/curve25519`, `crypto/aes`: cryptographic primitives.
- `message`: wire message types, serialization and MACs.
- `identity`, `prekey`, `session`: each defines its own store interface and an in-memory version. `protocol/protocol` combines them.
- `perrors`: errors shared across packages.
- `tests`: end to end tests that cross package boundaries. Unit tests sit next to the code.

## Commands

From `protocol/`:

```bash
go build ./... && go vet ./...
go test ./...          # seconds; use while iterating
go test -race ./...    # over a minute, mostly ./tests; run before calling work done
go fmt ./...           # CI fails on any formatting diff
```

CI runs `make style` and `make unit-tests`. Prefer the `go test` commands locally: `make unit-tests` also downloads `protoc` and regenerates the protobuf code, which can leave unrelated changes in `generated/`.

## Generated code

Never edit these by hand:

- `generated/v1/*.pb.go`: edit `proto/v1/*.proto`, then run `make proto-gen`.
- `message/ciphertexttype_string.go`: run `make go-gen`. It needs `stringer` on your `PATH`: `go install golang.org/x/tools/cmd/stringer@latest`. The version pinned in `go.mod` can fail on newer Go releases.

## Go Style

Follow the [Google Go Style Guide](https://google.github.io/styleguide/go/), including its decisions and best practices. Where this section differs, this section wins.

Write Go for the version in `go.mod`, using its current syntax and standard library. Run `go fix ./...` on finished work: it applies most of the syntax updates. When unsure whether an API exists, check `go doc`.

Prefer the best current approach over what the repo already does. Older code and tooling here are not a precedent.

**Language and library**

- `any`, not `interface{}`. `for range n`, not a three-clause counter. `new(expr)`, not a pointer helper.
- `min`, `max`, `clear`, `slices` and `maps`, not hand-written loops or `sort.Slice`.
- `errors.Is` and `errors.AsType[T]`, not `==` or a type assertion on an error. Wrap with `%w` when the added context helps the caller.
- Prefer the standard library to a dependency, such as `crypto/hkdf` over `golang.org/x/crypto/hkdf`.

**Tests**

- Use `testify`, an exception to the Google guide: `require` when the test can't continue, `assert` otherwise. Name table cases with `t.Run`.
- `t.Context()`, not `context.Background()`. `t.Cleanup` and `t.TempDir`, not manual teardown.
- `testing/synctest` for goroutines, timers and timeouts. Never `time.Sleep` to wait for something.
- `net/http/httptest` for HTTP clients and handlers. Never call a real server.
- `testing/cryptotest.SetGlobalRandom` when a test needs repeatable randomness. It can't be used in parallel tests. Don't assert exact output that depends on it: use a published test vector.
- `for b.Loop()` in benchmarks, not `b.N`.
- Fuzz functions that parse untrusted bytes, such as message deserialization.

## Rules for protocol and crypto code

- **Match upstream.** Check behavior against the libsignal source or the [Signal specs](https://signal.org/docs/), and link the source in the PR. Tests that only talk to this library can't catch an incompatibility, so use known test vectors where they exist.
- **Check every error.** `go vet` does not catch an `err` that is assigned and then overwritten. A dropped error here can make a failed decryption look like a success.
- **Test the failure path.** Cover bad MACs, bad signatures, duplicate messages and untrusted identities, not only the round trip.
- **Compare secrets and MACs in constant time**, with `hmac.Equal` or `crypto/subtle`.
- **Never log private keys, shared secrets, message keys or plaintext.**
- **Pass randomness in as an `io.Reader`.** Production callers use `crypto/rand.Reader`.
- **Don't write new primitives** when the standard library, `golang.org/x/crypto` or `filippo.io/edwards25519` has one.

## Conventions

- Commit subjects are `<area>: <change>`, such as `curve: clean curve implementation`. Use `chore:` for cleanup.
