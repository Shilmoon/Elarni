# Testing

While iterating, run the suites of what you changed (below). When the change is done, `python scripts/check-changed`
runs the checks it affects and exits non-zero when a file has no local check (only CI covers it). Each run writes
`.build/check-results/<UTC time>-<id>/summary.json` and `output.log`. `git config core.hooksPath scripts/git-hooks` adds
a fast pre-push format and analyze check.

A failed Go, Rust, Flutter or desktop-flow test runs once more, alone. One that then passes prints a `FLAKY` line and
does not fail the check. `python scripts/flaky-report --ci 40` ranks those of the local results and the last 40 CI runs.

## Host checks

These use loopback fixtures and never change routes, DNS or adapters.

| Changed | Command |
|---|---|
| Go under `Vendor/` | `sh scripts/check-tests go`; for concurrency changes also `sh scripts/check-tests race` (needs cgo) |
| Rust under `native/`, `Vendor/tun2proxy` or `Vendor/shadowquic` | `sh scripts/check-tests rust` (the ShadowQUIC client also `go`) |
| Dart under `lib/`, `bin/`, `test/` | `sh scripts/check-tests flutter` |
| Swift under `macos/` (macOS only) | `sh scripts/check-tests swift`, and the iPhone build below: the iPhone app links these sources |
| Swift under `ios/` (macOS only) | `sh scripts/check-ios --build` compiles the app, its extensions and its tests; `scripts/check-ios <simulator-udid>` runs them |
| Kotlin logic under `android/` | `python3 scripts/build-android-native --host`, then `android/gradlew -p android :app:testDebugUnitTest` |
| Tooling in `scripts/` | `sh scripts/check-tests scripts`; named tests only: `python scripts/script-tests <module>[.<Class>[.<test>]]` |
| Windows local proxy | `python scripts/check-windows` |
| `windows/runner` | after a release build, `python scripts/check-windows-console` |
| Formatting and lint, as CI runs them | `sh scripts/check-tests lint` |
| Everything CI runs on this OS | `python scripts/check-changed --all`; `--only go,rust` runs the named checks |
| Any check on a Mac, over SSH | `python scripts/check-mac --host user@mac [-- <command>]` |

- Before a bare `flutter test`, run `cargo build --locked -p elarni-domain`: the real library answers the tests. After a
  clone or an `.arb` change, run `flutter gen-l10n`: `flutter test` and `flutter analyze` read
  `lib/l10n/app_localizations*.dart` but do not write it, and `flutter pub get` can miss an added `.arb` file.
- The Go tests of `Vendor/Xray-core/proxy/shadowquic` need the client and test server that `scripts/check-tests go`
  builds first: `cargo build --locked -p elarni-shadowquic --lib --bins --examples`.

## CI

- `python scripts/ci-wait [run-id]` waits for a run (the newest on the current branch without an ID) and prints each
  job's result and the end of every failed job's log. Exit code 3: a job stays queued for a self-hosted runner that is
  offline.
- A pull request runs only the checks its files can affect (`ci_needs` in `scripts/check-changed`). To see what a branch
  gets: `git diff --name-only --no-renames origin/main | python scripts/check-changed --ci-checks`.
- Only `main` and manual runs have the Android emulators, the iPhone UI tests and the Flutter tests on macOS. `main`
  leaves out the checks that passed on the same git tree in a pull request's or manual run, but for release builds and
  server cores. To check a branch in full before merging it, put it on `main`'s tip and start a manual run:
  `gh workflow run checks.yml --ref <branch>`.
- The `changes` job picks each job's runner (`scripts/ci_plan.py`) from a snapshot taken as the run starts. A queued job
  never moves: if its runner went offline, cancel the run and re-run all its jobs, which reads the list again. To use
  only GitHub-hosted runners, set the repository variable `ELARNI_HOSTED=true` or start a manual run with
  `-f hosted=true`.
- Pull requests from forks use only GitHub-hosted runners. A fork's run needs approval, and its own workflow file runs:
  check that it leaves `.github/` alone first.
- `runner-health.yml` fails every hour while a self-hosted runner is offline or unregistered, naming it.

| Runner | Takes |
|---|---|
| `elarni-linux-server` | Linux checks when the WSL runner is busy; always the Linux and Android release builds; the Android emulators |
| `elarni-linux-wsl` (LAN PC) | Linux checks; when idle on `main` and manual runs, the API 36 emulators on its Windows host. Removing its label `elarni-android-windows-host` sends them back to the server |
| `elarni-windows-vm` (on the server) | Windows checks and release; on pull requests the Go and desktop tests, which need administrator rights |
| `elarni-windows-pc` (LAN PC, a limited account) | a pull request's other Windows checks; never `main`, manual runs or forks |
| `elarni-mac` (the owner's Mac) | all Apple parts while it is online; otherwise hosted macOS runners take them |

## Fuzzing

The normal suites replay the fuzz seeds. To fuzz longer, for example after changing a parser:

```sh
cd Vendor/libXray && go test -run='^$' -fuzz='^FuzzImportClientProfiles$' -fuzztime=90s ./share/
ELARNI_FUZZ_ITERATIONS=200000 cargo test -p elarni-domain fuzz_ -- --nocapture
```

`grep -rn 'func Fuzz' Vendor/libXray` lists the other Go targets. Keep the input Go writes to `testdata/fuzz/` for a
failure as a regression seed; a Rust failure prints its input.

## Server cores

`python scripts/check-server-cores` downloads the newest Xray-core, 3x-ui and Remnawave cores, verifies their checksums
and checks that imported clients, and the fork's XDNS client, carry TCP and UDP through each. On macOS only
`supply-chain.yml` runs it, where it blocks nothing.

## XDNS fixtures

Client policy still refuses XDNS profiles; the tests build Xray configs directly. `TestXDNSThroughRecursiveResolvers`
runs only when a lab names recursive resolvers that delegate the tunnel zone to the test's authority:

```sh
ELARNI_XDNS_AUTHORITY=127.0.0.1:25353 ELARNI_XDNS_DOMAIN=t.example.com \
ELARNI_XDNS_RESOLVERS=127.0.0.1:25354,127.0.0.1:25355 \
go test -count=1 -run '^TestXDNSThroughRecursiveResolvers$' ./Vendor/libXray/share
```

For a loopback lab, run Unbound (`module-config: "iterator"`, `do-not-query-localhost: no`) with a `stub-zone` for
`t.example.com.` at `127.0.0.1@25353` on port 25354, and `dnsmasq --server=/t.example.com/127.0.0.1#25353` on port
25355. Use only resolvers you run or are allowed to load.

All examples in `Vendor/libXray/share/testdata/xdns_panels.json` are synthetic. To add a real capture, on a panel you
run at a pinned release with a test user:

1. Fetch the subscription with the Elarni User-Agent, then with another one to check that the conventional response
   leaves XDNS out: `curl -sS -D headers.txt -o body.txt -A 'Elarni/<version> (Xray; Linux)' "$SUB_URL"`.
2. Sanitize a copy. Replace UUIDs with `00000000-0000-4000-8000-00000000000N`, addresses with 192.0.2.0/24,
   198.51.100.0/24, 203.0.113.0/24 or 2001:db8::/32, names with `example.com` or `example.net` names, and routing
   payloads with placeholders. Keep field names, order, number spellings, unknown fields and the `fm` escaping. Keep the
   subscription URL and its tokens out.
3. Add it as a template with `"source": "captured"`, the panel and release in its name, the header names in lowercase,
   and expectations taken from `docs/PROVIDERS.md`, not from what the code returns.
4. Run `go test -count=1 -run '^TestXDNSPanelTemplate' ./Vendor/libXray/share`.

## TUIC fixture

TUIC checks need a pinned sing-box server at `.build/tuic/tools/sing-box` (or `ELARNI_TUIC_SERVER`):

```sh
GOBIN="$PWD/.build/tuic/tools" go install -tags=with_quic github.com/sagernet/sing-box/cmd/sing-box@v1.14.0
```

## Disposable test hosts

These change routes, DNS or adapters. **Run them only on a test machine without another VPN**, against a release build.

`.github/workflows/vpn-acceptance.yml` runs the Linux checks, but for `check-linux-desktop`, and the Windows one on
GitHub-hosted runners: on the packages of every release build, on pull requests that change the tunnel's helper or these
checks, and by hand (`gh workflow run vpn-acceptance.yml --ref <branch>`).

- Linux: `scripts/check-headless`, `check-linux-vpn`, `check-linux-elevation --user <user>` (as root),
  `check-linux-storage` and `check-linux-desktop` (as a normal user).
- Windows: `python scripts/check-windows-vpn` from an elevated terminal.
- `--protocol shadowquic` needs a core built by the app's build, which pins the client program next to it; a core built
  by hand has no ShadowQUIC in its elevated helper.
- Per-rule servers and groups run only when named: `--case policy-fixed` with a core built with
  `ELARNI_POLICY_RELEASE=fixed`, `--case policy-ipc` with one built with `groups`
  ([POLICY_ROUTING.md](POLICY_ROUTING.md)).
- macOS: `python3 scripts/check-extension --disposable-machine --fixture <file>` on a disposable Mac account, with
  `macos/Checks/AcceptanceResponder.py` serving the network fixture (`--list` shows the cases, `--build-only` only
  compiles). The `standard-protection` case also needs `network.directRoutedIPv4` and `directRoutedIPv6`, a second
  responder pair on the same ports that the fixture's routing profile sends Direct, and wildcard DNS zones that resolve
  with no tunnel up.
- Android: `scripts/check-android`, see [android/README.md](../android/README.md).
- iOS: `scripts/check-ios <simulator-udid>`, see [ios/README.md](../ios/README.md).

Nothing here runs beside another VPN. Repeat the cases of [OTHER_VPNS.md](OTHER_VPNS.md) by hand when the DNS guard, the
routes or the name rules of Windows or Linux change.
