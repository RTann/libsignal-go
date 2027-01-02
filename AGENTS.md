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

From the repo root, `brew bundle` installs `just`, `buf` and `golangci-lint`. Run `just` to list the recipes, which work from any directory in the repo:

```bash
just test         # seconds; use while iterating
just test-race    # about a minute, mostly ./tests; run before calling work done
just fmt          # apply go fix and go fmt
just check        # formatting, go fix, go vet, golangci-lint and go.mod; changes nothing
just generate     # regenerate the protobuf and stringer code
```

Pass `go test` flags after the recipe name, such as `just test -run TestPreKey`. CI runs `check`, `generate` and `test-race`, and fails if `generate` changes anything.

## Generated code

Never edit these by hand. Change the source, then run `just generate`:

- `generated/v1/*.pb.go` comes from `proto/v1/*.proto`.
- `message/ciphertexttype_string.go` comes from `message/ciphertext.go`.

The generators are pinned in `go.mod` and run with `go tool`.

## Go Style

Follow the [Google Go Style Guide](https://google.github.io/styleguide/go/), including its decisions and best practices. Where this section differs, this section wins.

Write Go for the version in `go.mod`, using its current syntax and standard library. Run `just fmt` on finished work: it applies most of the syntax updates. When unsure whether an API exists, check `go doc`.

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

- **Match upstream.** The goal is parity with the current `main` of [libsignal](https://github.com/signalapp/libsignal) in features and behavior, written as idiomatic Go. Don't copy an API shape that suits Rust but not Go.
  - Read upstream's code before changing protocol behavior. In the PR, link the lines you relied on at a specific commit.
  - When upstream's code and the [Signal specs](https://signal.org/docs/) disagree, follow the code. The specs can lag behind it.
  - Before adding, changing or removing an exported name, check whether upstream exposes it to callers: it is `pub`, not `pub(crate)`, and reachable from the crate's `lib.rs`. Explain in the PR if only one of us exposes it. Names and types can differ.
  - Differing on purpose is fine when ours is better. Say why in a code comment that links the upstream line at a specific commit.
- **Use known test vectors where they exist.** Tests that only talk to this library can't catch an incompatibility.
- **Check every error.** `golangci-lint` catches most dropped errors, but not one assigned to `_`. A dropped error here can make a failed decryption look like a success.
- **Test the failure path.** Cover bad MACs, bad signatures, duplicate messages and untrusted identities, not only the round trip.
- **Compare secrets and MACs in constant time**, with `hmac.Equal` or `crypto/subtle`.
- **Never log private keys, shared secrets, message keys or plaintext.**
- **Pass randomness in as an `io.Reader`.** Production callers use `crypto/rand.Reader`.
- **Don't write new primitives** when the standard library, `golang.org/x/crypto` or `filippo.io/edwards25519` has one.

## Conventions

- Commit subjects are `<area>: <change>`, such as `curve: clean curve implementation`. Use `chore:` for cleanup.
