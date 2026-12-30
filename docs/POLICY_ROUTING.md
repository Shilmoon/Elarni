# Per-Rule Policy Routing and Staged Release

Elarni supports per-rule server targeting and shared server groups across Windows, macOS, Linux,
iOS, and Android using a single Rust domain compiler (`elarni-domain`) paired with a closed
`PolicyManifest` v1 runtime contract in `libXray` / Xray-core.

## Architecture and v2 policy model

- **Catalog v2 (lazy migration):** catalogs remain on schema `version: 1` until the user saves a
  v2-only feature (a profile-local `policy` or a shared `PolicyGroup`). Unopened or untouched v1
  catalogs and legacy `TunnelPlan` v1 files are never rewritten eagerly.
- **Destinations:** alongside `Block`, `Direct`, and `Default proxy`, rules may target a standalone
  fixed `Server` (without requiring a group) or a shared `Server group` (`select`, `fallback`, or
  `url-test`). Unavailable targets, empty/blocked groups, and unprepared members fail closed to the
  reserved blackhole (`elarni-policy-block`) rather than falling back to `Direct` or Default proxy.
- **Ownership separation and DNS isolation:** fixed policy targets, group members, Per-App targets,
  and Recovery backups use disjoint outbound roles and isolated per-exit DNS contexts (`DNSContextKey`),
  preventing cross-owner flow reaping, silent default takeover, or resolver leaks.
- **Open connections:** choosing another server in a group, or a failover, leaves healthy connections
  on the server they have. An edit of the rules ends the connections that it gives to another server,
  group, `Direct` or `Block`, also when the other group uses the same server; the others go on.
- **Precedence:** Per-App routing (where supported) still runs before site rules; see
  [PER_APP_ROUTING.md](PER_APP_ROUTING.md). Apps set to **Follow routing rules** continue into the
  profile's ordered v2 policy sequence.

## Build-time release checkpoints

Feature availability is compiled strictly at build time into three immutable release checkpoints.
A provider header or body, user preference, environment variable, IPC payload, or CLI argument can
never override the compiled checkpoint. Any unknown build value fails closed to `legacy`.

| Surface | `legacy` (default) | `fixed` (Checkpoint 1) | `groups` (Checkpoint 2) |
|---|---|---|---|
| Existing Happ and supported `select` imports | Existing semantics | Existing semantics | Compatible with live control where supported |
| Local fixed rules and managed targets | Closed | Enabled | Enabled |
| Local server groups and live selection | Closed | Closed | Enabled |
| Automatic Clash group admission (F7) | Closed (`0`) | Closed (`0`) | Enabled (`1`) only after capability intersection and validation |
| Unsupported installed policy or backup | No silent activation; reject before write | Reject group features before write; prior catalog & session stay intact | Reject unknown versions and capabilities |

### Exact build flags per platform

- **Flutter / Dart (`lib/routing_policy.dart`):**
  `--dart-define=ELARNI_POLICY_RELEASE=legacy|fixed|groups` (default `legacy`; unknown fails closed to `legacy`).
- **Apple / Swift (`macos/Runner/SubscriptionStore.swift`, shared by macOS and iOS):**
  Swift active compilation condition `-D ELARNI_POLICY_RELEASE_FIXED` (Checkpoint 1) or
  `-D ELARNI_POLICY_RELEASE_GROUPS` (Checkpoint 2); default builds without either flag compile as `.legacy`.
- **Android (`android/app/build.gradle.kts`, `PolicyRouting.kt`):**
  environment variable `ELARNI_POLICY_RELEASE=legacy|fixed|groups` of the Gradle build, written to
  `BuildConfig.POLICY_RELEASE_CHECKPOINT` (default `legacy`; unknown fails closed to `legacy`).
  `scripts/build-android-native` reads the same variable for the core. `scripts/check-android` sets it to
  `groups` unless it is set.
- **Go core (`Vendor/libXray/invoke.go`, `Vendor/libXray/xray/policy.go`):**
  `-ldflags "-X github.com/xtls/libxray.policyReleaseStage=legacy|fixed|groups"`
  (unset `""` keeps the default dev/test vector with `ClashGroupImport == 0`; any unknown non-empty
  stage fails closed to `legacy` with all capabilities `0`).

### F7 capability intersection

Automatic Clash/Mihomo group admission (`fallback` and `url-test` YAML or raw JSON `elarniGroups`)
computes its effective capability strictly as:

```text
effective = min(releaseCheckpointCap, hostCap, domainCap, coreCap, helperCap)
```

Old libraries, stale helpers, or extensions that omit or report `clashGroupImport: 0` remain closed
even in a `groups` release build.

## Cross-platform qualification matrix

### Deterministic automated suites (loopback / unit / simulator)

| Stack | Command | Verified coverage |
|---|---|---|
| Go core | `go test ./Vendor/libXray/...` + `-ldflags` `legacy`/`fixed`/`groups` | `policyCapabilities`, `selectPolicyMember`/`checkPolicyGroup` refusal in `legacy`/`fixed`, fixed-only vs group manifest gating, F7 import/backup gating |
| Rust domain | `cargo test --workspace --locked` | `RouteModelV2`, `PolicyManifest`, F1–F7 compilation, budgets, direct sources, safe portable export, backup v2 |
| Flutter / Dart | `flutter test` + `test/windows_proxy_integration.dart` | Build-time checkpoints, `fixed`-only rejection without catalog mutation, old-helper F7 closure, live switch without restart, v1/v2 rollback |
| macOS checks | `sh scripts/check-core`, `sh scripts/check-subscriptions`, `sh scripts/check-live-tunnel`, `python3 scripts/check-extension --compile-only` | Controlled loopback exits (A, B, Direct), blocked unavailable path, live G1 switch preserving Direct & G2, Swift `-D ELARNI_POLICY_RELEASE_FIXED`/`_GROUPS` typecheck, acceptance compilation |
| iOS unit tests | `sh scripts/check-ios --unit <simulator-udid>` | `legacy`/`fixed`/`groups` checkpoints, old core/helper F7 closure, live selection, `StorageFailure.unsupportedVersion`, v1/v2 catalog rollback |
| Android JVM + AndroidTest compile | `android/gradlew -p android :app:testDebugUnitTest :app:compileDebugAndroidTestKotlin --no-daemon` | `PolicyQualificationTest` (`LEGACY`/`FIXED`/`GROUPS`, old-library closure, live controller gating, v1/v2 rollback) and `AndroidVpnE2E` compilation |

### Measured on devices (December 2026, `groups` build of 6760d1de1)

- **iPhone 17 Pro Max, iOS 27.3.1:** the extension's memory with the largest allowed policy set and full rule files stayed at
  43-45 MB with 200 connections, against 47-48 MB without a policy, and iOS never ended it. Group switches, edits, dead servers,
  Wi-Fi off and on, and 5 minutes locked passed. Another VPN app takes the tunnel over completely, and Elarni takes it back.
- **OnePlus 12:** rules and groups passed; another VPN app takes the tunnel over completely.
- **macOS 27.3 beside a WireGuard split tunnel:** rules and groups passed in both start orders, on both backends, with the kill
  switch at Standard. Strict blocks the other VPN ([OTHER_VPNS.md](OTHER_VPNS.md)).

### Unmeasured external-host combinations

The following hardware- or privilege-gated checks require dedicated hosts and are **not** certified
by deterministic CI or simulator runs alone:

- **Physical iOS device memory gate (Plan §5.4):** the measured footprint above is over the plan's `phys_footprint <= 40 MiB`
  above about 175 held connections, with and without a policy, so the bound needs a decision. Wi-Fi ↔ cellular handoff is still unmeasured.
- **Disposable macOS system extension suite:** `python3 scripts/check-extension --disposable-machine --fixture <file> --case policy-routing`
  on an Apple Silicon test Mac with signed PacketTunnel (`nativeTun2Proxy` and `xrayTun`).
- **Elevated Windows VPN suite:** `python scripts/check-windows-vpn --case policy-fixed --case policy-ipc`
  on an elevated Windows host (Wintun, WFP, UAC, split VPN coexistence).
- **Root Linux VPN and headless service suites:** `sudo python3 scripts/check-linux-vpn --case policy-fixed --case policy-ipc`
  and `scripts/check-headless` on a disposable Linux test host.
- **Android emulator / physical device VPN E2E:** `scripts/check-android --case vpn` runs
  `com.elarni.AndroidVpnE2E`, with the group switch, the socket protection and the backup rollback.
  Doze, network handoff, lockdown and UID overlap under policy routing need a device.
- **Split-VPN coexistence under policy routing on macOS:** Tailscale and OpenVPN; see [OTHER_VPNS.md](OTHER_VPNS.md).

## Forward migration and safe binary rollback

### Forward migration

1. Leave v1 catalogs, legacy plans, and revisions untouched until a v2-only edit is saved.
2. Validate targets, references, device-class budgets, and required assets before staging.
3. Journal the previous catalog, secret references, and target revision; publish atomically and
   acknowledge before releasing old state. A failure before acknowledgement rolls back to the last
   working pair, leaving running protected tunnels intact.

### Safe binary rollback

- Users who never wrote v2 policy features can return directly to a v1-compatible build.
- **Do not use Reset to downgrade a newer catalog.** An older build that cannot read catalog schema
  `version: 2` may report `storage_corrupt` and offer **Reset**, which archives the file and starts
  an empty catalog rather than migrating data.
- On macOS and iOS, 0.8.0 and older cannot open the encrypted catalog of a newer build either. On iPhone and
  iPad 0.8.0 says that a newer version saved the data; on the Mac it only says that the subscriptions could not
  be loaded. 0.7 and older report `storage_corrupt`. The newer build opens it again as long as it was not reset.
- To roll back safely from v2 to a v1-compatible build:
  1. Export an encrypted backup from the current build first.
  2. Preview affected rules and explicitly remove or replace v2 server/group targets (or export a
     portable v1 routing profile with explicit loss consent where representable).
  3. Restore a validated v1 catalog/backup (regenerating v1 Apple `TunnelPlan` files) before
     installing the older binary.
- Never feed an active v2 `PolicyManifest` or v2 `TunnelPlan` to an older helper/extension, silently
  strip unsupported fields, or fall back to `Direct`.

## Secrets and redaction

- Portable routing exports (`exportRoutingProfile`), QR codes, CLI outputs, diagnostics summaries,
  `readConnections`, `ReadLogs`, and flightrecorder traces never expose server credentials,
  restricted (`Hide-Url`) provider URLs/names, or raw internal `elarni-policy-*` outbound/rule tags.
- Encrypted backup v2 (`elarni.backup.v2`, PBKDF2-SHA256 600,000 rounds + AES-256-GCM) sanitizes
  restricted and unconfirmed sources before sealing, replaces excluded fixed targets with anonymous
  `unavailable`, and remaps all identifiers fresh on restore.
