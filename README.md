# libsignal-go

A pure Go implementation of https://github.com/signalapp/libsignal.

This repository is meant to be broken down into different
APIs similar to the source repository.

Only libsignal-protocol is implemented at this time.

This repository is still under development, so
breaking changes should be expected.

## Development

Install Go and [Homebrew](https://brew.sh), then install the other tools:

```bash
brew bundle
```

Run `just` to list the available commands. Before opening a PR, run `just fmt`, `just check` and `just test-race`. After changing a `.proto` file or the `CiphertextType` constants, run `just generate`.

## Roadmap

* Add and refactor tests
* Implement other APIs available in the source repository.
