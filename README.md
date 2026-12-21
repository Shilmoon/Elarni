<div align="center">

<img src="assets/branding/elarni-mark.png" alt="Elarni" width="112">

# Elarni

A VPN and proxy client for Windows, macOS, Linux, Android and iPhone, built on a forked Xray core.

[Website](https://elarni.app) · [Download](https://github.com/Shilmoon/elarni/releases/latest) · [Changelog](CHANGELOG.md)

[![Checks](https://github.com/Shilmoon/elarni/actions/workflows/checks.yml/badge.svg)](https://github.com/Shilmoon/elarni/actions/workflows/checks.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

<img src="docs/images/elarni-desktop-android.webp" alt="Elarni connected to a server, on macOS and on Android, each with its server list grouped by country" width="900">

</div>

## Features

- VLESS, VMess, Trojan, Shadowsocks, SOCKS, Hysteria2, TUIC, ShadowQUIC and WireGuard: links, subscriptions, QR codes and config files
- System VPN (TUN) or local SOCKS/HTTP proxy, with per-app routing
- Routing profiles with rules, DNS and Happ-compatible provider routing
- Encrypted profile storage and portable encrypted backups
- `elarni-cli` for headless control, and a boot service for Linux servers

## Download

Windows, Linux and Android builds are on the
[Releases](https://github.com/Shilmoon/elarni/releases) page, each with a `SHA256SUMS` file.
macOS and iPhone have no published build yet: build them from source with the guides below.
Desktop and Android release builds check that page once a day. An install from the
MSI, the `.deb`, the AppImage or the APK then updates itself with the signed release
(turn **Install updates automatically** off in Settings to be asked first); the
portable builds show a notice. Clear **Update feed** in Settings to turn the check off.
Only the app's window checks: a headless install (`elarni-cli daemon`, the Linux boot
service) does not update itself. Update a server with its package, for example
`sudo apt install ./elarni_*_amd64.deb`.

| Platform | Requires | Guide |
|---|---|---|
| macOS | Apple Silicon, macOS 13+ | [docs/RELEASING.md](docs/RELEASING.md) |
| Windows | x64 | [docs/RELEASING.md](docs/RELEASING.md) |
| Linux | Ubuntu 22.04+, x86-64 | [linux/README.md](linux/README.md) |
| iPhone | iOS 18+ | [ios/README.md](ios/README.md) |
| Android | Android 11+, ARM64 | [android/README.md](android/README.md) |

## Build from source

See [CONTRIBUTING.md](CONTRIBUTING.md) for the layout, toolchains and checks.

## Documentation

[Headless control](docs/HEADLESS.md) ·
[Per-app routing](docs/PER_APP_ROUTING.md) ·
[Kill switch levels](docs/KILL_SWITCH.md) ·
[Beside another VPN](docs/OTHER_VPNS.md) ·
[Subscription providers](docs/PROVIDERS.md) ·
[Diagnostics](docs/DIAGNOSTICS.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Forks](docs/VENDORING.md) ·
[Testing](docs/TESTING.md) ·
[Releasing](docs/RELEASING.md)

## License

[GPL-3.0-or-later](LICENSE). Vendored components keep their own licenses; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
Report vulnerabilities privately: [SECURITY.md](SECURITY.md).
