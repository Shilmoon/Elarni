# Per-rule policy routing and its staged release

Routing rules may send sites to a fixed server or to a shared server group (`select`, `fallback`, `url-test`) besides
Block, Direct and the default proxy. `elarni-domain` compiles them into a closed `PolicyManifest` v1 that libXray runs.

- **Fail closed:** an unavailable target, an empty or blocked group and an unprepared member go to the blackhole
  `elarni-policy-block`, never to Direct or the default proxy.
- **Lazy migration:** a catalog stays at schema `version: 1` until the user saves a v2-only feature (a profile's
  `policy` or a shared `PolicyGroup`). Never rewrite an untouched v1 catalog or `TunnelPlan`.
- **Separate owners:** fixed targets, group members, per-app targets and recovery backups use their own outbounds and
  DNS contexts. Sharing one lets an owner close another's connections or leak its lookups.
- **Open connections:** another server chosen in a group, or a failover, leaves healthy connections where they are. An
  edit of the rules ends the connections it moves to another server, group, Direct or Block, also when the other group
  uses the same server.
- **Precedence:** [per-app routing](PER_APP_ROUTING.md) runs before site rules. Apps set to **Follow routing rules** go
  on to them.

## Release checkpoints

What a build offers is fixed at compile time. No provider header, setting, environment variable, IPC message or argument
may override it at run time, and an unknown value counts as `legacy`.

| | `legacy` (default) | `fixed` | `groups` |
|---|---|---|---|
| Happ and `select` imports that worked before | Yes | Yes | Yes, with live selection |
| Local rules with a fixed server | No | Yes | Yes |
| Local server groups and live selection | No | No | Yes |
| Import of Clash `fallback` and `url-test` groups | No | No | Yes, when every part reports `clashGroupImport` |
| A saved policy or backup the build does not support | Refused before any write | Groups refused before any write | Unknown versions refused |

Build every part of an app with the same checkpoint:

| Part | Flag |
|---|---|
| Flutter | `--dart-define=ELARNI_POLICY_RELEASE=fixed` or `=groups` |
| Swift (macOS, iOS) | `-D ELARNI_POLICY_RELEASE_FIXED` or `-D ELARNI_POLICY_RELEASE_GROUPS` |
| Android app and core | environment `ELARNI_POLICY_RELEASE=fixed` or `=groups` for `scripts/build-android-native` and Gradle; `scripts/check-android` sets `groups` unless it is set |
| Core on the other platforms | the same environment variable for the app's build; for a plain `go build`, `-ldflags "-X github.com/xtls/libxray.policyReleaseStage=fixed"` or `=groups` (unset is the development default, without Clash group import) |

## Checks that need a host of their own

CI and simulators do not cover these:

```sh
# Apple Silicon test Mac with the signed extension
python3 scripts/check-extension --disposable-machine --fixture <file> --case policy-routing
# Windows test host, elevated: policy-fixed needs a `fixed` core, policy-ipc a `groups` one
python scripts/check-windows-vpn --case policy-fixed
python scripts/check-windows-vpn --case policy-ipc
# Disposable Linux host, the same two cores; also scripts/check-headless there
sudo python3 scripts/check-linux-vpn --case policy-fixed
sudo python3 scripts/check-linux-vpn --case policy-ipc
# Android emulator
python3 scripts/check-android --avd <name> --case vpn
```

Measured on devices in December 2026 with a `groups` build of 6760d1de1:

- **iPhone 17 Pro Max, iOS 27.3.1:** with the largest allowed policy set, full rule files and 200 connections the
  extension held 43-45 MB (47-48 MB without a policy), and iOS never ended it. Group switches, edits, dead servers,
  Wi-Fi off and on and 5 minutes locked passed.
- **OnePlus 12:** rules and groups passed. On both phones another VPN app takes the tunnel over completely.
- **macOS 27.3 beside a WireGuard split tunnel:** passed in both start orders, on both backends, with the kill switch at
  Standard.

Still open: the iPhone is over the planned 40 MiB `phys_footprint` above about 175 connections, with and without a
policy, so that bound needs a decision. Not measured: Wi-Fi to mobile data on the iPhone; Doze, network handoff,
lockdown and shared UIDs on an Android device; Tailscale and OpenVPN beside a policy on macOS
([OTHER_VPNS.md](OTHER_VPNS.md)).

## Rollback to an older build

A user who never saved a v2 feature can go straight back. Otherwise:

1. Export an encrypted backup from the current build.
2. Remove or replace the rules that target a server or a group, or export a portable v1 routing profile and accept the
   loss it names.
3. Restore a validated v1 catalog or backup, which also regenerates the v1 `TunnelPlan` files on Apple, and only then
   install the older build.

**Do not use Reset to downgrade.** An older build may report the newer catalog as `storage_corrupt` and offer **Reset**,
which archives the file and starts an empty catalog. On macOS and iOS, 0.8.0 and older cannot open a newer build's
encrypted catalog either: 0.8.0 on the iPhone says that a newer version saved the data, on the Mac only that the
subscriptions could not be loaded, and 0.7 and older report `storage_corrupt`. The newer build opens it again as long as
nobody reset it.

Never give an active v2 `PolicyManifest` or `TunnelPlan` to an older helper or extension, strip the fields it does not
know, or fall back to Direct.

## Secrets

- Routing exports, QR codes, CLI output, diagnostics, `readConnections`, `readLogs` and recordings never show server
  credentials, the URL or name of a provider that hides them (`Hide-Url`), or raw `elarni-policy-*` tags.
- An encrypted backup (`elarni.backup.v2`) leaves out restricted and unconfirmed sources before it is sealed, writes an
  excluded fixed target as an anonymous `unavailable`, and gets new identifiers on restore.
