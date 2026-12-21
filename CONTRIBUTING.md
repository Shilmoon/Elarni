# Contributing

Bug reports and pull requests are welcome. For larger changes, open an issue first.
Report security problems privately (see [SECURITY.md](SECURITY.md)).

## Layout

- `lib/`, `test/`: Flutter desktop app; `bin/elarni.dart` is `elarni-cli`.
- `native/`: the rules every app shares in Rust (`elarni-domain`), the Apple
  packet bridge and the ShadowQUIC client.
- `Vendor/`: forks of Xray-core, libXray, quic-go (two), wireguard-go, shadowquic
  and tun2proxy, edited in place; see [docs/VENDORING.md](docs/VENDORING.md).
- `macos/`, `ios/`, `android/`, `windows/`, `linux/`: platform code.
- `scripts/`: build, check and packaging scripts.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) shows how these parts work together
and where new code goes.

## Setup

Toolchains are pinned in `mise.toml` and `rust-toolchain.toml`:

```sh
mise install
rustup show
git config core.hooksPath scripts/git-hooks
```

Platform builds also need their SDKs: Xcode, the Android SDK and NDK, or Visual
Studio with the C++ workload.

## Checks

```sh
python scripts/check-changed          # checks affected by your changes
python scripts/check-changed --all    # everything CI runs on this OS
```

See [docs/TESTING.md](docs/TESTING.md) for each suite. Tests use loopback
fixtures and must inject short timeouts instead of sleeping.

## Pull requests

- One change per pull request, with tests for new behavior and fixes.
- Conventional Commits, e.g. `fix(android): keep the tile state after a reconnect`.
- Add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
- Contributions are licensed under GPL-3.0-or-later.
- CI runs on a pull request from a fork after a maintainer approves it.

## AI tools

AI help is fine. You answer for what you submit:

- Name the tool in the pull request and say what it did.
- Understand every line and be able to explain it without the tool.
- Run the checks yourself before opening the pull request.
- Reproduce a bug or security report yourself before filing it; unverified
  generated reports are closed.
