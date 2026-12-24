# Elarni for Android

Native Kotlin and Jetpack Compose app on the same Go/Xray engine and Rust profile
compiler as the desktop app. Requires Android 11 (API 30) or newer on ARM64.
Application IDs: `com.elarni` (release) and `com.elarni.debug`.

## Build

Requirements: JDK 17, Android SDK platform 37.1 with build-tools 36.0.0, NDK
28.2.13676358, and the Go and Rust versions pinned in the repository root. Set
`JAVA_HOME` and `ANDROID_HOME`, then from the repository root:

```sh
rustup target add aarch64-linux-android
GOBIN="$PWD/.build/android-tools" go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20260709172247-6129f5bee9d5
GOBIN="$PWD/.build/android-tools" go install golang.org/x/mobile/cmd/gobind@v0.0.0-20260709172247-6129f5bee9d5
export GOMOBILE="$PWD/.build/android-tools/gomobile"
python3 scripts/build-android-native
android/gradlew -p android :app:assembleDebug
```

The debug APK lands in `android/app/build/outputs/apk/debug/`. Install it with
`adb install -r <apk>`; Android asks for VPN consent on the first connection.

`:app:assembleRelease` builds an **unsigned** release APK. No signing key or
configuration is included in the repository; keep the signing certificate stable
across releases so updates install.

## Test

`android/gradlew -p android :app:testDebugUnitTest` runs the JVM unit tests in
`app/src/test` (recovery policy, subscription headers, the catalog file format,
the control key); it needs the native build above, but no device. The tests ask the
real `elarni-domain` library, which that build also makes for this machine (macOS or
Linux); `python3 scripts/build-android-native --host` remakes only that.

`scripts/check-android` runs the native, catalog, UI and VPN suites on disposable
emulators named `Elarni_API_30` and `Elarni_API_36_16K` (16 KB pages). It refuses
physical devices and only uses synthetic local servers.

```sh
python3 scripts/check-android --avd Elarni_API_36_16K --avd Elarni_API_30
```

- `--serial <id>` uses an emulator that is already running.
- Naming an AVD twice boots two instances that take pieces of its suites from one queue, so the
  one with slow tests takes fewer. An emulator starts on it as soon as it is ready.
- `--case native|catalog|ui|vpn` and `--test-method <name>` narrow the run.
- A failed test is rerun once alone and reported as `FLAKY` or `FAILED`. Both fail the run, so that a
  failure that depends on the order of the tests is not hidden; `scripts/flaky-report` ranks them.
- Each emulator's log ends with its slowest tests.

The VPN suite needs the TUIC test server described in
[docs/TESTING.md](../docs/TESTING.md). On x86_64 Linux with KVM,
`python scripts/prepare-android-linux --emulators` creates x86_64 AVDs with the
same names. `scripts/check-android-release --serial <id> --apk <signed apk>` checks
a release build signed with a development key.

Where WSL has no working KVM, it can use emulators on its Windows host: run
`scripts/prepare-android-windows-host.ps1` once in an elevated PowerShell, then in WSL set
`ELARNI_ANDROID_WINDOWS_SDK` to that SDK (`/mnt/c/Android/Sdk`). `scripts/check-android` builds in WSL as before and
starts the Windows emulator and adb through `scripts/android-windows-host/`. The VPN suite's peers then listen on WSL's
own address, which the tests get as `hostAddress`: the emulator's `10.0.2.2` is the Windows loopback, and UDP sent
there does not reach WSL. WSL's interface needs an MTU of 1500 for the QUIC peers: WSL copies the smallest MTU of the
host's adapters (1280 beside Tailscale), and the script then stops and names the command, which a restart of WSL undoes.
An emulator's run writes almost 2 GB to the Windows drive; with less than 2 GB free for each the script stops before it builds.
There it starts each emulator once the one before it is ready, as cold starts side by side hung there, and on a
restart or cancellation it also stops the owned qemu process, which outlives an emulator stopped from WSL. Disposable
Windows guests must pass positive readiness checks beyond `sys.boot_completed` (responsive Android services, SystemUI,
an unlocked foreground launcher or app window, and no active ANR dialog) both after boot and immediately before test
dispatch; an unhealthy guest is restarted at most once in total across all startup stages. Windows launches use host
Vulkan with Guest ANGLE (`-gpu host -feature VulkanNativeSwapchain -feature GuestAngle`) without editing the AVDs'
`config.ini` and fall back automatically to `-gpu swiftshader_indirect` on the retry (or directly when
`ELARNI_ANDROID_WINDOWS_GPU=software` is set). Multi-instance Windows runs keep fresh `-no-snapshot` cold launches
because restoring multiple read-only clones from one snapshot shares `netsim` Wi-Fi state across guests. The five pairs
of `AndroidProcessDeathE2E` and the catalog restart, journal and large-geofile chain are each one piece of the queue, so
one emulator runs a whole chain in order. Bounded, sanitized boot, focus, SystemUI, and crash diagnostics are preserved per serial and attempt under
`<check-report>/android-diagnostics/` alongside monotonic stage timings and the observed renderer.

CI runs the acceptance on `main` and on a manually started "Development checks" run, not on a
pull request. The Linux server runs it, and shares it with the PC when the PC's runner is idle: API 36 there on
the Windows host's emulators, API 30 on the server (`docs/TESTING.md`). Start a run on a branch that holds
`main`'s tip before merging it: `main` then does not repeat the acceptance for the same files.

Emulators don't cover the camera, OEM battery management, long Doze periods,
Wi-Fi/cellular handoff or always-on VPN after reboot; check those on a device.

## Automation

With **Let other apps control the connection** on in Settings › General, apps
such as Tasker can send an explicit broadcast to the receiver
`com.elarni.RemoteControl` with the action `com.elarni.action.CONNECT`,
`com.elarni.action.DISCONNECT` or `com.elarni.action.TOGGLE`. Each broadcast must
carry the string extra `key` set to the control key shown under that setting;
broadcasts without the current key are ignored. **New key** replaces it, and apps
that hold the old one stop working until they get the new one.

A Tasker **Send Intent** action:

```text
Action:  com.elarni.action.TOGGLE
Extra:   key:<control key>
Package: com.elarni
Class:   com.elarni.RemoteControl
Target:  Broadcast Receiver
```

From a computer: `adb shell am broadcast -a com.elarni.action.CONNECT -n com.elarni/.RemoteControl --es key <control key>`.
Connecting this way needs a chosen server and, for System VPN, the VPN permission
already granted in Elarni.

## Notes

- Per-app routing and network routes need system VPN mode. Apps that share a UID
  share a rule, and work profiles are separate VPNs.
- The app requests `QUERY_ALL_PACKAGES` to list apps without a launcher; Google
  Play requires a declaration for it.
- License notices are bundled from the root `LICENSE`, `NOTICE`,
  `THIRD_PARTY_NOTICES` and `android/OPEN_SOURCE_NOTICES`, and shown in Settings.
