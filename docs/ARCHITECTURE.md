# Architecture

Elarni is one set of rules in Rust, one network core in Go and a native app on each platform. The apps ask Rust what to
do, give the result to Go to run, and keep only what the platform itself decides: windows, permissions, the VPN
interface, key storage, timers.

| | Interface | Backend | Rust | Core |
| --- | --- | --- | --- | --- |
| Windows, Linux | Flutter, `lib/elarni_app*.dart` | `lib/desktop_*.dart` | `lib/domain_ffi.dart` (`dart:ffi`) | `elarni-core` process, JSON lines over stdin and stdout |
| macOS | the same Flutter code | `macos/Runner` | `DomainBridge.swift` | linked into the extension in `macos/ElarniPacketTunnel` |
| iOS | SwiftUI, `ios/Elarni/Elarni` | the same folder, with sources from `macos/` | `DomainBridge.swift` | linked into the extension in `ios/Elarni/ElarniPacketTunnel` |
| Android | Compose, `AppUI.kt` and the screens beside it | `Repository.kt`, `Catalog.kt`, `Automation.kt`, `Engine.kt` | `Native.kt` over `cpp/domain_jni.c` | the library gomobile builds from libXray |

- `native/elarni-domain` (Rust) has no network or disk access and one entry point, `elarni_request`: an operation name
  with a JSON request. `reply` in `native/elarni-domain/src/ffi.rs` lists the operations.
- `Vendor/libXray` (Go) wraps the `Vendor/Xray-core` fork; `Invoke` takes the methods of `invoke_model.go`. Its
  `cmd/elarni-core` is the same code as a program for Windows and Linux, which also holds what needs administrator
  rights there. The forks are edited in place: [VENDORING.md](VENDORING.md).
- `native/elarni-shadowquic` is linked into the core on Apple systems and Android and runs as a child process on Windows
  and Linux. `native/elarni-packet-bridge` carries packets between Apple's tunnel API and the core's local SOCKS port.
- **One Flutter interface, two backends.** `TunnelControl` (`lib/tunnel_channel.dart`) sends named methods.
  `DesktopProxy` answers them in Dart on Windows and Linux; on macOS they cross the `com.elarni/tunnel` channel to
  `TunnelMethodChannel.swift`.
- **macOS and iOS share Swift.** The `Shared` folders and some other files under `ios/Elarni` are symlinks into
  `macos/`: a change to one changes both apps.

## Where new code goes

- **A rule** ("which server is next", "is this route valid"): Rust. If two hosts need the same answer, neither host
  should work it out. Older rules still live in the hosts; when you change one of them on every platform, move it to
  Rust instead.
- **Traffic, protocols, link formats:** Go.
- **System API, permissions, screens:** the host.

## Contracts between the languages

A shared rule has a JSON file of cases, and each language replays it: `native/elarni-domain/tests/fixtures/*.json`
(rules), `Vendor/libXray/share/testdata/*.json` (links and subscriptions) and `design/*.json` (colors, link schemes,
what diagnostics may contain). The replays are `test/*_contract_test.dart`, `*ContractTest.kt` in
`android/app/src/test`, `macos/Checks/*Checks.swift` and `ios/Elarni/ElarniTests`, beside the Rust and Go tests.

## Adding a feature to every platform

1. Add the operation, or a field of an existing one, in `native/elarni-domain/src` and list the operation in `ffi.rs`.
2. Add cases to its fixture and make the Rust test replay them.
3. Call it from Dart, Kotlin and Swift, and replay the fixture in each.
4. Build the screens in Flutter, SwiftUI and Compose. Colors come from `design/palette.json`; texts from
   `lib/l10n/*.arb`, the `.xcstrings` files and Android's `res/values*/strings.xml`.
5. Add a line to `CHANGELOG.md` and run `python scripts/check-changed`.

If one platform cannot have the feature, say so in the pull request and in the document of the feature.
