# Architecture

Elarni is one set of rules in Rust, one network core in Go and a native app on
each platform. The apps ask Rust what to do, give the result to Go to run, and
keep only what the platform itself decides: windows, permissions, the VPN
interface, key storage, timers.

```
   Windows, Linux            macOS                  iOS              Android
   Flutter UI                Flutter UI             SwiftUI          Compose
   Dart backend              Swift backend          Swift backend    Kotlin backend
      |      \                  |      \               |    \           |    \
      |    elarni-core          |   packet tunnel      |   packet       |   VpnService
      |    (Go process)         |   extension          |   tunnel       |   (same process)
      |       |                 |      |               |     |          |     |
   elarni-domain (Rust): profiles, routing, subscriptions, recovery, settings
              |                        |                     |                |
           libXray (Go): import, probes, reload, failover, updates
              |                        |                     |                |
           Xray-core fork (Go): protocols, DNS, routing, TUN
```

## Shared code

### Rules: `native/elarni-domain`

A Rust library without network or disk access. It has one entry point,
`elarni_request` (`include/elarni_ffi.h`), which takes an operation name with a
JSON request and answers with JSON. The operations are listed in `reply` in
`native/elarni-domain/src/ffi.rs`. The main ones:

| Area | Operations |
| --- | --- |
| Server profile to Xray config | `compileProfile`, `compileDigests`, `compileOutbound`, `prepareConfig` |
| Routing | `decodeRouting`, `routingDraft`, `routingOverview`, `routePlan`, `geodataRequirements` |
| Per-app rules | `perAppRouting`, `perAppTargetEligibility` |
| DNS | `customDns`, `dnsDraft`, `dnsCompose` |
| Subscriptions and catalog | `subscriptionMerge`, `subscriptionSchedule`, `catalogMutation`, `catalogBackup` |
| Recovery | `recoveryDecision`, `recoveryLifecycle` |
| Settings | `settingsPlan` |

### Core: `Vendor/`

The Go modules are joined by `go.work`; every fork is edited in place. See
[VENDORING.md](VENDORING.md).

- `Vendor/Xray-core` carries the traffic: protocols, transports, DNS, routing
  and, except on Apple systems, the TUN interface.
- `Vendor/libXray` wraps it. `Invoke` (`invoke.go`) takes a JSON request with a
  method from `invoke_model.go`. `share/` reads and writes links and
  subscriptions, `xray/` runs, probes, reloads and fails over, `update/` checks
  and downloads updates.
- `Vendor/libXray/cmd/elarni-core` is the same code as a program for Windows and
  Linux. It also holds what needs administrator rights there: the TUN adapter,
  routes, DNS, the firewall and the kill switch.
- `native/elarni-shadowquic` is the ShadowQUIC client, over the fork in
  `Vendor/shadowquic`. Xray-core links it on Apple systems and Android and starts it as
  a child process on Windows and Linux.
- `native/elarni-packet-bridge` carries packets between Apple's tunnel API and
  the core's local SOCKS port, over the fork in `Vendor/tun2proxy`.

## Platforms

| | Interface | Backend | Rust | Core |
| --- | --- | --- | --- | --- |
| Windows, Linux | `lib/elarni_app*.dart` | `lib/desktop_proxy*.dart`, `lib/desktop_catalog.dart`, `lib/desktop_automation.dart` | `lib/domain_ffi.dart` (`dart:ffi`) | `elarni-core` process, JSON lines over stdin and stdout |
| macOS | the same Flutter code | `macos/Runner` | `DomainBridge.swift` | linked into the extension in `macos/ElarniPacketTunnel` |
| iOS | `ios/Elarni/Elarni` | the same folder, with sources from `macos/` | `DomainBridge.swift` | linked into the extension in `ios/Elarni/ElarniPacketTunnel` |
| Android | `AppUI.kt` and the screens beside it | `Repository.kt`, `Catalog.kt`, `Automation.kt`, `Engine.kt` | `Native.kt` over `cpp/domain_jni.c` | the library gomobile builds from libXray |

- **One Flutter interface, two backends.** The interface talks to `TunnelControl`
  (`lib/tunnel_channel.dart`), which sends named methods. On Windows and Linux
  `DesktopProxy` answers them in Dart; on macOS they cross the
  `com.elarni/tunnel` channel to `TunnelMethodChannel.swift`.
- **macOS and iOS share Swift.** The `Shared` folders in `ios/Elarni/Elarni` and
  `ios/Elarni/ElarniPacketTunnel` hold symlinks into `macos/`. A change to a
  linked file changes both apps.
- **`elarni-cli`** (`bin/elarni.dart`) runs the Windows and Linux backend without
  a window; on macOS it talks to the app. See [HEADLESS.md](HEADLESS.md).
- Android and iOS do not contain Flutter.

## From a link to a connection

1. The user pastes a link or adds a subscription. libXray downloads it and turns
   it into profiles (`importClientProfiles`, `fetchSubscription`).
2. On a refresh Rust pairs the fetched servers with the saved ones
   (`subscriptionMerge`), so that a server the provider renamed or changed stays
   the same entry. The host saves the catalog encrypted.
3. On Connect the host collects the server, the routing profile and the
   settings. Rust compiles them into one Xray config and says which networks go
   into the tunnel (`compileProfile`, `prepareConfig`, `routePlan`).
4. The host brings the tunnel up the way its system requires and starts the core
   with that config.
5. While connected, the host reports probes, network changes and sleep. Rust
   decides when to retry or change servers (`recoveryLifecycle`,
   `recoveryDecision`); failover between prepared servers happens inside the
   core (`Vendor/libXray/xray/failover.go`), without a new tunnel.

## Where new code goes

- **A rule** ("which server is next", "is this route valid"): Rust. If two hosts
  need the same answer, neither host should work it out.
- **Traffic, protocols, link formats:** Go.
- **System API, permissions, screens:** the host.

Older rules still live in the hosts. When you change one of them on every
platform, move it to Rust instead.

## Contracts between the languages

A shared rule has a JSON file of cases, and each language replays it:

- `native/elarni-domain/tests/fixtures/*.json`: the rules.
- `Vendor/libXray/share/testdata/*.json`: links and subscriptions.
- `design/palette.json`, `design/url_schemes.json` and
  `design/diagnostics_allowlists.json`: colors, link schemes and what
  diagnostics may contain.

The replays are `test/*_contract_test.dart`, `*ContractTest.kt` in
`android/app/src/test`, `macos/Checks/*Checks.swift` and
`ios/Elarni/ElarniTests`, beside the Rust and Go tests.
`scripts/check_changed_test.py` checks that a changed fixture selects the suites
that read it.

## Adding a feature to every platform

1. Add the operation, or a field of an existing one, in
   `native/elarni-domain/src` and list the operation in `ffi.rs`.
2. Add cases to its fixture and make the Rust test replay them.
3. Call it from Dart, Kotlin and Swift, and replay the fixture in each.
4. Build the screens: Flutter (Windows, Linux, macOS), SwiftUI (iOS) and Compose
   (Android). Colors come from `design/palette.json`; texts from
   `lib/l10n/*.arb`, the `.xcstrings` files and `Strings.kt`.
5. Add a line to `CHANGELOG.md` and run `python scripts/check-changed`.

If one platform cannot have the feature, say so in the pull request and in the
document of the feature.
