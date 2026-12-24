# Testing

While iterating, `python scripts/check-changed` runs the checks your changes
affect, and exits non-zero when a change has no local check (only CI covers it). Each
run writes `.build/check-results/<UTC time>-<id>/summary.json` and `output.log`.
`git config core.hooksPath scripts/git-hooks` adds a fast pre-push format and
analyze check.

`python scripts/ci-wait [run-id]` waits for a CI run (the newest one on the current branch
without an ID) and prints each job's result and the end of every failed job's log. It stops
with exit code 3 when a job stays queued for a self-hosted runner that is offline (it looks
every 5 minutes; listing runners needs admin rights on the repository).
The Go, Rust and Flutter checks run a test that failed once more, alone (`scripts/go-test-retry`,
`scripts/cargo-test-retry`, `scripts/flutter-test-retry`; the desktop flow too): one that then passes prints a `FLAKY`
line and does not fail the check, one that fails twice does.
`python scripts/flaky-report --ci 40` ranks the tests that failed and then passed, from
the local check results and those of the last 40 CI runs; a failure on a revision whose
check never passed is listed apart.

A pull request runs only the checks its files can affect, in each CI job: a Dart change runs no Go tests, and a change in
`android/` starts no Mac or Windows. `ci_needs` in `scripts/check-changed` holds the rules; a file none of them knows runs
everything. To see what a branch gets:
`git diff --name-only --no-renames origin/main | python scripts/check-changed --ci-checks`. The script tests run on Linux for
any code, because they read files of every folder.

`main` checks everything, but nothing twice on the same files. A pull request's or manual run keeps its plan in an artifact
named after the git tree it tested, and a commit on `main` with that same tree leaves out the checks whose job passed there.
A job with nothing left reports as passed at once and names that run. Release builds, server cores, and whatever the pull
request skipped still run. When `main` moved on before the merge, the trees differ and everything runs. A manual run always
runs everything.

CI runs on these self-hosted runners, picked by the `changes` job of `checks.yml` (the rules are in
`scripts/ci_plan.py`) from one list of the runners, idle, busy or offline (read with the `RUNNER_HEALTH_TOKEN`
secret; without it, or when the list cannot be read, each job takes its fallback runner):

| Runner | Labels | Takes |
|---|---|---|
| Linux server | `elarni-linux`, `elarni-linux-docker` | Linux checks in the Docker container when the WSL runner is busy; always the Linux and Android release builds and, on `main` and manual runs, the Android emulators (API 30 alone when the PC takes API 36) |
| WSL on the LAN PC | `elarni-linux-native`, `elarni-android-windows-host` | Linux checks, natively (`ELARNI_LINUX_NATIVE` and `ELARNI_LINUX_NATIVE_LOCKS` in its `.env`; see `scripts/check-linux-container`). When idle on `main` and manual runs, with the second label, and while the PC's Windows runner is not busy: the API 36 Android emulators, which run on its Windows host (`ELARNI_ANDROID_WINDOWS_SDK`, `ANDROID_HOME` and `JAVA_HOME`, a JDK 17, in its `.env`; see `android/README.md`). Removing the label sends them back to the server |
| Windows VM on the server | `elarni-windows`, `elarni-windows-pr` | Windows checks and release. When a PR uses the pool, the VM runs Go and shared desktop tests separately, because Go has administrator-only tests and the desktop tests have only run with these rights. A GitHub-hosted Windows runner takes that part if the VM is offline |
| Windows on the LAN PC | `elarni-windows-pc`, `elarni-windows-pr` | a pull request's script, Flutter and Rust checks and Windows release build, while it is online, no run has the API 36 emulators on this PC and the VM carries the pool label. Idle with nothing waiting for the pool, it gets them directly; otherwise whichever of the two frees first takes them. Never `main` or manual runs, forks or server cores. It runs as a limited local account of its own; its jobs trim only their own temporary folder and keep 30 GB free (the VM: 8) |
| The owner's Mac | `elarni-mac` | while online, busy or not: the Swift and iPhone part (with the iPhone UI tests on `main` and manual runs), the macOS release build and the macOS checks, queued behind its current job. Offline or unregistered: hosted macOS runners take all three |

A pull request does not join a long queue. The `changes` job counts the jobs that wait for each self-hosted runner in
the other unfinished runs, and sends a part to a GitHub-hosted runner when at least this many wait: 4 for the Linux
checks and the Linux release, 2 for the Windows pool, 1 for the VM alone. The Apple parts always wait for the Mac while
it is online, as a hosted one may never come. `main` and manual runs keep their runners. The step's log lists the
runners and, on a pull request, the queue it saw.

Pull requests from forks, and runs with the repository variable `ELARNI_HOSTED=true`, use only GitHub-hosted
runners. A fork's run needs approval, and its own workflow file runs: check that it leaves `.github/` alone first.
The runner list is a snapshot taken as the run starts: a job waits for the runner picked then, even when another
frees first, and no runner is reserved. A job queued for a runner that went offline waits until it is back
(`scripts/ci-wait` exits with code 3); to move it, cancel the run and re-run all its jobs, which reads the list
again (set `ELARNI_HOSTED=true` first if the runner still shows online). Queued jobs never move by themselves.
Runs that start together see the same list, so the PC's Windows jobs and its API 36 emulators can still overlap.
`runner-health.yml` fails every hour while `elarni-linux-server`, `elarni-windows-vm`, `elarni-linux-wsl`,
`elarni-mac` or `elarni-windows-pc` is offline or unregistered, naming them; a busy runner counts as online.
The iPhone UI tests and the Flutter tests on macOS run on `main` and manual runs, not on pull requests.

## Host checks

These use loopback fixtures and never change routes, DNS or adapters.

| Changed | Command |
|---|---|
| Go under `Vendor/` | `sh scripts/check-tests go` |
| Rust under `native/`, `Vendor/tun2proxy` or `Vendor/shadowquic` | `sh scripts/check-tests rust` (the ShadowQUIC client also `go`) |
| Dart under `lib/`, `bin/`, `test/` | `sh scripts/check-tests flutter` (builds `elarni-domain`, whose real library answers the tests; before a bare `flutter test`, run `cargo build --locked -p elarni-domain`, and after a clone or an `.arb` change, `flutter gen-l10n`: it writes `lib/l10n/app_localizations*.dart`, which `flutter test` and `flutter analyze` read but do not write. `flutter pub get` and `flutter build` write them too, but miss an added `.arb` file when they ran here before) |
| Swift under `macos/` (macOS only) | `sh scripts/check-tests swift`, and the iPhone build below: the iPhone app links these sources |
| Swift under `ios/` (macOS only) | `sh scripts/check-ios --build` compiles the app, its extensions and its tests; a simulator runs them (below) |
| Kotlin logic under `android/` (needs the Android SDK and native build) | `android/gradlew -p android :app:testDebugUnitTest` (the tests ask the real `elarni-domain` library: `python3 scripts/build-android-native` builds it for this machine too, `--host` only that) |
| Tooling in `scripts/` | `sh scripts/check-tests scripts` runs every test in several processes; `python scripts/script-tests <module>[.<Class>[.<test>]]` only the named ones |
| Windows local proxy | `python scripts/check-windows` |
| `windows/runner` | after a release build, `python scripts/check-windows-console`: a closed console, Ctrl+Break and a logoff end the app normally |
| Everything CI runs on this OS | `python scripts/check-changed --all`; `--only go,rust` runs the named checks. On Windows and macOS with less than 12 GB of memory they run one after another |
| Any check on a Mac, over SSH | `python scripts/check-mac --host user@mac [-- <command>]` |

Lint, as CI runs it:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
gofmt -l Vendor
```

For Go concurrency changes, also run `sh scripts/check-tests race` (needs cgo).

## Fuzzing

Subscription and link parsing reads provider bytes. The normal suites replay the
fuzz seeds: `go test` runs the `Fuzz*` targets in `Vendor/libXray/share` over the
package's test fixtures and `testdata/fuzz`, and `cargo test` runs a short
mutation pass over the hy2, routing and profile parsers (`fuzz_tests.rs`). To
fuzz longer, for example after changing a parser:

```sh
cd Vendor/libXray && go test -run='^$' -fuzz='^FuzzImportClientProfiles$' -fuzztime=90s ./share/
ELARNI_FUZZ_ITERATIONS=200000 cargo test -p elarni-domain fuzz_ -- --nocapture
```

The other Go targets are `FuzzClientLink`, `FuzzSubscriptionMigration`,
`FuzzSubscriptionFetchOptions` and `FuzzProviderReply`. Keep the input Go writes
to `testdata/fuzz/` for a failure as a regression seed; a Rust failure prints its
input.

The macOS acceptance fixture has a loopback self-test: `scripts/check-macos-harness`.

## Server cores

`python scripts/check-server-cores` downloads the newest Xray-core, 3x-ui and
Remnawave cores, verifies their checksums and checks that imported clients carry
TCP and UDP through each. Development checks runs it on Linux and Windows. On macOS
`supply-chain.yml` runs it, daily and on every `main` commit, where it blocks nothing: GitHub
has had too few Macs since November 2026 and drops many jobs that ask for one.
It also runs the fork's XDNS client against each server core
(`TestXDNSClientReachesUpstreamServerCores`).

## XDNS fixtures

`Vendor/libXray/share/xdns_traffic_test.go` carries VLESS with verified TLS over
mKCP and the XDNS mask through a loopback authority in the same process: an
8 KiB TCP and a 768-byte UDP echo, the same echo over plain mKCP, and a wrong TLS
name, a wrong UUID and a silent resolver that must return no bytes. Client policy
still refuses XDNS profiles; the tests build Xray configs directly.

`TestXDNSThroughRecursiveResolvers` runs only when a lab names recursive
resolvers that delegate the tunnel zone to the test's authority:

```sh
ELARNI_XDNS_AUTHORITY=127.0.0.1:25353 ELARNI_XDNS_DOMAIN=t.example.com \
ELARNI_XDNS_RESOLVERS=127.0.0.1:25354,127.0.0.1:25355 \
go test -count=1 -run '^TestXDNSThroughRecursiveResolvers$' ./Vendor/libXray/share
```

For a loopback lab, run Unbound (`module-config: "iterator"`, `do-not-query-localhost: no`)
with a `stub-zone` for `t.example.com.` at `127.0.0.1@25353` on port 25354, and a
second implementation, such as `dnsmasq --server=/t.example.com/127.0.0.1#25353`,
on port 25355. Use only resolvers you run or are allowed to load.

### XDNS panel replay (pending)

`Vendor/libXray/share/xdns_panels_test.go` replays provider responses from
`testdata/xdns_panels.json` through `ImportFeedProfiles` and
`ReadProviderReply`. It checks conventional nodes including plain mKCP,
notices, routing and the name of every skipped XDNS member. URI feeds also
run in Base64. Each template has its own refusal and link round-trip checks.
Only the synthetic JSON member marked `"paired": true` requires a matching
link in the synthetic URI feed. Independent captures do not need a companion
feed. All examples so far are synthetic.

To add a real capture, on a panel you run at a pinned release with a test user:

1. Fetch the subscription with the Elarni User-Agent, then with another one to
   check that the conventional response leaves XDNS out:
   `curl -sS -D headers.txt -o body.txt -A 'Elarni/<version> (Xray; Linux)' "$SUB_URL"`.
2. Sanitize a copy. Replace UUIDs with `00000000-0000-4000-8000-00000000000N`,
   addresses with 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 or
   2001:db8::/32, names with `example.com` or `example.net` names, and routing
   payloads with placeholders. Keep field names, order, number spellings, unknown
   fields and the `fm` escaping. Keep the subscription URL and its tokens out.
3. Add it as a template with `"source": "captured"`, the panel and release in its
   name, the header names in lowercase, and expectations taken from
   `docs/PROVIDERS.md`, not from what the code returns.
4. Run `go test -count=1 -run '^TestXDNSPanelTemplate' ./Vendor/libXray/share`.

A capture shows what one renderer release sends; it qualifies nothing alone.

## TUIC fixture

TUIC checks need a pinned sing-box server at `.build/tuic/tools/sing-box` (or
`ELARNI_TUIC_SERVER`):

```sh
GOBIN="$PWD/.build/tuic/tools" go install -tags=with_quic github.com/sagernet/sing-box/cmd/sing-box@v1.14.0
```

## ShadowQUIC fixture

The Go tests of `Vendor/Xray-core/proxy/shadowquic` and the tunnel checks' `--protocol
shadowquic` (`check-linux-vpn`, `check-linux-elevation`, `check-windows-vpn`) use the client
and the test server built from `native/elarni-shadowquic`:

```sh
cargo build --locked -p elarni-shadowquic --lib --bins --examples
```

`scripts/check-tests go` builds them itself. `ELARNI_SHADOWQUIC_ARTIFACTS` names another
directory for the Go tests, `ELARNI_SHADOWQUIC_SERVER` another test server for the tunnel
checks. The tunnel checks need a core built by the app's build, which pins the client program
next to it; a core built by hand has no ShadowQUIC in its elevated helper.

## Disposable test hosts

These change routes, DNS or adapters. Run them only on a test machine without
another VPN, against a release build.

`.github/workflows/vpn-acceptance.yml` runs the Linux checks, but for `check-linux-desktop`, and the
Windows one on GitHub-hosted runners: on the packages of every release build, on pull requests that change
the tunnel's helper or these checks, and by hand for a branch
(`gh workflow run vpn-acceptance.yml --ref <branch>`).

Beside another VPN nothing here runs: [OTHER_VPNS.md](OTHER_VPNS.md) says what was measured by
hand, with a second VPN (Tailscale, WireGuard, OpenVPN) started before and after Elarni on a
Windows and a Linux test machine. Repeat those cases when the DNS guard, the routes or the name
rules of either platform change.

- Linux: `scripts/check-headless`, `check-linux-vpn`, `check-linux-elevation`
  (as root), `check-linux-storage` and `check-linux-desktop` (as a normal user).
  `check-linux-elevation` also runs the VPN service case: with polkit answering no, a root
  acceptor on `/run/elarni-vpn.sock` stands in for systemd's socket and a unit in a private
  mount over `/etc/systemd/system` lists the user, so Connect needs no prompt and reuses
  its root supervisor; without the user in the unit it ends in `elevation_denied`.
- Windows: `python scripts/check-windows-vpn` from an elevated terminal.
- Linux and Windows, per-rule servers and groups: `--case policy-fixed` with a core built with
  `ELARNI_POLICY_RELEASE=fixed`, `--case policy-ipc` with one built with `groups`. Ordinary builds have both off,
  so these cases run only when named; `vpn-acceptance.yml` builds the two cores for them.
- macOS: `python3 scripts/check-extension --disposable-machine --fixture <file>` on a disposable Mac
  account, with `macos/Checks/AcceptanceResponder.py` serving the network
  fixture (`--list` shows the cases including `policy-routing`, `--build-only` / `--compile-only` only compiles).
  The `standard-protection` case selects the Standard kill switch (Include all networks off,
  `protectOnFailure` on) on both backends, holds a stopped core and contrasts Strict. Its fixture
  adds `network.directRoutedIPv4` and `directRoutedIPv6`: a second responder pair on the same
  ports that the fixture's routing profile sends Direct (`DirectIp`) while `ipv4`/`ipv6` stay
  proxied. The case asks each responder (`seen <nonce>` on its TCP port) whether a datagram sent
  while traffic was blocked arrived, and prints what Standard does not cover as `RECORD` lines.
  The wildcard DNS zones must also resolve with no tunnel up: the case reads a failed lookup during
  the failure as a query that met no resolver. It does not see a query whose answer was lost.
- Android: `scripts/check-android`, see [android/README.md](../android/README.md).
- iOS: `scripts/check-ios <simulator-udid>`, see [ios/README.md](../ios/README.md).
- Per-rule policy routing release checkpoints (`legacy`, `fixed`, `groups`), build flags, and unmeasured
  hardware/host combinations (including the signed iOS device memory gate) are documented in
  [POLICY_ROUTING.md](POLICY_ROUTING.md).
