# Elarni for Android

Kotlin and Jetpack Compose app for Android 11 (API 30) or newer on ARM64. Application IDs: `com.elarni` (release) and
`com.elarni.debug`.

## Build

Requirements: JDK 17, Android SDK platform 37.1 with build-tools 36.0.0, NDK 28.2.13676358, and the Go and Rust versions
pinned in the repository root. Set `JAVA_HOME` and `ANDROID_HOME`, then from the repository root:

```sh
rustup target add aarch64-linux-android
GOBIN="$PWD/.build/android-tools" go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20260709172247-6129f5bee9d5
GOBIN="$PWD/.build/android-tools" go install golang.org/x/mobile/cmd/gobind@v0.0.0-20260709172247-6129f5bee9d5
export GOMOBILE="$PWD/.build/android-tools/gomobile"
python3 scripts/build-android-native
android/gradlew -p android :app:assembleDebug
```

The debug APK lands in `android/app/build/outputs/apk/debug/`. Install it with `adb install -r <apk>`; Android asks for
VPN consent on the first connection.

`:app:assembleRelease` builds an **unsigned** APK; the repository has no signing key. Keep the signing certificate the
same across releases, or updates do not install.

## Test

```sh
android/gradlew -p android :app:testDebugUnitTest        # JVM unit tests, no device
python3 scripts/check-android --avd Elarni_API_36_16K --avd Elarni_API_30
```

The unit tests need the native build above, which also makes the `elarni-domain` library for this machine;
`python3 scripts/build-android-native --host` remakes only that.

`scripts/check-android` runs the native, catalog, UI and VPN suites on disposable emulators with those names (the second
has 16 KB pages). It refuses physical devices and only uses synthetic local servers.

- `--serial <id>` uses an emulator that is already running. Naming an AVD twice shares its suites between two instances.
- `--case native|catalog|ui|vpn` and `--test-method <name>` narrow the run.
- A failed test is rerun once alone and reported as `FLAKY` or `FAILED`. **Both fail the run**; `scripts/flaky-report`
  ranks them.
- The VPN suite needs the TUIC server of [docs/TESTING.md](../docs/TESTING.md#tuic-fixture).
- On x86_64 Linux with KVM, `python scripts/prepare-android-linux --emulators` creates x86_64 AVDs with the same names.
- `scripts/check-android-release --serial <id> --apk <signed apk>` checks a release build signed with a development key.

Emulators don't cover the camera, OEM battery management, long Doze periods, Wi-Fi/cellular handoff or always-on VPN
after reboot: check those on a device.

### Emulators on a Windows host, from WSL

For WSL without a working KVM. Run `scripts/prepare-android-windows-host.ps1` once in an elevated PowerShell, then in
WSL set `ELARNI_ANDROID_WINDOWS_SDK=/mnt/c/Android/Sdk` and use `scripts/check-android` as before.

- The test servers listen on WSL's own address, which the tests get as `hostAddress`: the emulator's `10.0.2.2` is the
  Windows loopback, and UDP sent there does not reach WSL.
- WSL's interface needs an MTU of 1500 for QUIC. WSL copies the smallest MTU of the host's adapters (1280 beside
  Tailscale); the script then stops and names the command (`ip link set dev <interface> mtu 1500`), which a restart of
  WSL undoes.
- Each emulator needs 2 GB free on the Windows drive.
- `ELARNI_ANDROID_WINDOWS_GPU=software` skips host Vulkan; a retry falls back to software by itself.
- Do not start these emulators side by side or from one snapshot: cold starts hung, and clones of a snapshot share Wi-Fi
  state.
- Boot and crash diagnostics are in `<check-report>/android-diagnostics/`.

## Automation

With **Let other apps control the connection** on in Settings › General, apps such as Tasker can send an explicit
broadcast. It must carry the control key shown under that setting; without the current key it is ignored. **New key**
replaces it, and apps that hold the old one stop working. The actions are `com.elarni.action.CONNECT`, `DISCONNECT` and
`TOGGLE`.

A Tasker **Send Intent** action:

```text
Action:  com.elarni.action.TOGGLE
Extra:   key:<control key>
Package: com.elarni
Class:   com.elarni.RemoteControl
Target:  Broadcast Receiver
```

From a computer: `adb shell am broadcast -a com.elarni.action.CONNECT -n com.elarni/.RemoteControl --es key <control
key>`. Connecting this way needs a chosen server and, for System VPN, the VPN permission already granted in Elarni.

## Notes

- Per-app routing and network routes need system VPN mode. Apps that share a UID share a rule, and work profiles are
  separate VPNs.
- The app requests `QUERY_ALL_PACKAGES` to list apps without a launcher; Google Play requires a declaration for it.
