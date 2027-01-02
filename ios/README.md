# Elarni for iPhone

SwiftUI app with a packet-tunnel Network Extension, for iOS 18 or newer.

## Build

Requirements: Xcode 26.4 or newer with the iOS SDK and a Simulator runtime, and the Go and Rust versions pinned in the
repository root.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
CONFIGURATION=Debug scripts/build-ios-native iphonesimulator   # or iphoneos for a device
```

Open `ios/Elarni/Elarni.xcodeproj`, choose the **Elarni** scheme and Run. Rebuild the native libraries after changing
Rust, Go or their headers. Set `ELARNI_GO` if the pinned Go isn't the `go` on `PATH`.

- Use `CONFIGURATION=Debug` for Xcode's Debug scheme, and leave it out (or use `Release`) for a Release build on a
  phone.
- `scripts/go-ios-cpu-features.patch` is upstream Go commit 8058a577: without it AES-GCM and SHA-256 run without the
  CPU's own instructions on iOS. The script applies it to a copy, not to the toolchain, says when the pinned Go has the
  fix, and fails when the patch no longer applies.
- Shared sources are relative symlinks to `macos/`: keep symlinks when copying the checkout.

## Test

```sh
scripts/check-ios <simulator-udid>   # from `xcrun simctl list devices available`
```

It runs the native and UI suites with synthetic profiles and loopback traffic, and never starts a system VPN.

- `scripts/check-ios --unit <simulator-udid>` runs only the unit tests, `scripts/check-ios --build` only compiles,
  without a simulator. `scripts/check-changed` does the latter for a change under `ios/` or `macos/`: run the suites on
  a simulator before a pull request.
- It shuts the simulator down and tests on clones of it: three, about 9 GB, or two with less than 10 GB of memory
  available. Keep the six UI test classes about equally long (4 minutes each) when you add a test.
- Simulator runs need ad-hoc signing for Keychain access. Shared Swift changes also need `scripts/check-tests swift`.

Simulator tests don't cover tunnel traffic. On a device, check TCP/UDP and DNS over IPv4/IPv6, routes, reconnects across
Wi-Fi/cellular, background and lock, and the Control Center and Shortcuts actions. With On Demand on, also stop the VPN
with the iOS VPN switch: the restart must bring a notification whose Turn Off action stops it.

## Signing

To sign with your own team, select it for all three targets and keep these identifiers consistent across targets,
entitlements and the `ElarniAppGroup`/`ElarniKeychainGroup` Info values:

| Item | Value |
| --- | --- |
| App | `com.elarni.ios.Elarni` |
| Packet tunnel | `com.elarni.ios.Elarni.ElarniPacketTunnel` |
| Control Center widget | `com.elarni.ios.Elarni.ElarniWidgets` |
| App Group | `group.com.elarni.ios` |
| Shared Keychain | `$(AppIdentifierPrefix)com.elarni.ios.shared` |

The app and packet tunnel need the App Group and Network Extension (`packet-tunnel-provider`) capabilities; the widget
needs the App Group.

## Differences from desktop

- No per-app routing: iOS apps can't see other apps' traffic.
- Background refresh and health checks run only while the app is open; on-demand rules handle background reconnects.
- A new install's local proxy listeners require a generated login; set your own in Settings › Connection › Proxy login.
  Settings saved before keep their choice.
- **iOS ends the packet tunnel above 50 MiB.** Its Go heap targets 30 MiB while the core starts and 40 MiB while it
  runs. With less than 8 MiB left the core resets the app connections idle longest (at least a minute), below 4 MiB also
  used ones.
- Backups carry servers, credentials and routing, not app settings.
