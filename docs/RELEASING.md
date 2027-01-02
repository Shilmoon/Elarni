# Releasing

Releases are direct downloads: an unsigned Windows ZIP and MSI, a Linux `.deb`,
AppImage and portable archive, a signed Android APK and the source archives, among them
`elarni-<version>-linux-bundled-sources.tar`. Their
integrity comes from build provenance and a signed `SHA256SUMS`, not from platform
code signing. No macOS or iOS build is published; the macOS and Windows signing
commands below are for builds signed by hand.

## Release flow

Release files are built by `.github/workflows/release.yml` on GitHub-hosted runners, which start without
any cache from earlier builds. The self-hosted CI runners also run pull request and Dependabot code, so
nothing they build is published.

1. Choose the release commit on `main` after checking [Before you package](#before-you-package),
   then run the workflow with stage `build` on `refs/heads/main`. It refuses non-`main` refs and
   refuses any commit without a completed `Development checks` run whose platform, server-core and
   aggregate jobs all passed without skips. It then builds the Linux packages, the Windows ZIP and
   MSI, the source archives and the unsigned APK (checking APK `versionName`/`versionCode` against
   `pubspec.yaml`), connects the real VPN with the Linux and Windows packages (the "vpn acceptance"
   jobs, [TESTING.md](TESTING.md#disposable-test-hosts)), and records build provenance for each file.
   A failed acceptance leaves the build without provenance, and `publish` refuses it; after a flaky
   failure, re-run the failed jobs.
2. [On the release machine](#on-the-release-machine), which holds the Android signing key, sign the APK,
   write `SHA256SUMS`, sign it with the release key and upload a draft release at the run's commit with
   every file of the run plus `SHA256SUMS` and `SHA256SUMS.sig`. Keep the updater-expected filenames
   (`elarni_<version>-<build>_amd64.deb`, `Elarni-<version>-<build>-x86_64.AppImage`,
   `Elarni-<version>-<build>-windows-x64[-UNSIGNED].msi`, `Elarni-<version>-<build>-android-arm64.apk`)
   and the single detached provenance bundle `Elarni-<version>-<build>.intoto.jsonl`. Write the
   draft's notes as [Release notes](#release-notes) says.
3. Run the workflow with stage `publish` and the tag on `refs/heads/main`. Configure the repository
   variable `ELARNI_APK_CERT_SHA256` with the 64-hex SHA-256 fingerprint of the trusted Android
   release signing certificate; `publish` refuses to run if it is missing or blank. It publishes
   only a draft that is one build's whole set of files (`scripts/release_draft.py`): the draft's
   target is a commit on `main`; `SHA256SUMS.sig` verifies cryptographically against the pinned
   Ed25519 key in `Vendor/libXray/update/update.go`; every file is in `SHA256SUMS` and matches it;
   every package has build provenance from this workflow at that commit and from the same run
   attempt; no file that run attested is left out; the tag names the version it built; updater
   filenames and the lone `Elarni-<version>-<build>.intoto.jsonl` bundle match the version, build,
   exact run attempt, commit and subject inventory (verified structurally and via
   `gh attestation verify --bundle`); and the signed APK passes `apksigner` v2/v3 verification
   against `ELARNI_APK_CERT_SHA256`, matches `versionName`/`versionCode`, and holds, entry by entry,
   what the run's unsigned APK holds, plus its signature. Non-updater archives (such as source
   tarballs) may still keep their kind suffix while matching by digest. Then it signs `SHA256SUMS`
   (Sigstore, keyless) and publishes the release. The unsigned APK is read from the build run's
   artifacts, which are kept for 30 days: publish within that time.

Users can check a download:

```sh
gh attestation verify Elarni-0.4.1-12-x86_64.AppImage --repo Shilmoon/elarni
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Shilmoon/Elarni/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS
```

## On the release machine

A Linux machine where `sudo docker` asks for no password, with the Android keystore
`elarni-release.p12` in `~/elarni-release-keys` (or `ELARNI_RELEASE_KEYS`). In a checkout of `main`,
`python3 scripts/check-linux-container -- python scripts/prepare-android-linux` builds the image
the APK is signed in and fills its `elarni-android-sdk` volume. Both run with the key in reach, so
whoever can change them, or use that machine's Docker, can take it: keep CI jobs off the machine.
Copy `scripts/release-machine/` there and run its scripts in a folder of their own with some 2 GB free.
The GitHub token and the keystore password only pass through stdin.

```sh
# Download the build run, check its checksums, sign the APK, write out/SHA256SUMS.
printf '%s\n%s\n' "$TOKEN" "$KEYSTORE_PASSWORD" | sh assemble.sh <build run id> out
# Sign out/SHA256SUMS with the release key where that key is kept (see Updates), and put
# SHA256SUMS.sig next to it. Then upload the draft:
printf '%s\n' "$TOKEN" | python3 gh_release.py draft v<version> notes.md <build run id> out/*
```

A run that stopped on a checksum or the signature starts again with a new output folder; the
download in `run-<build run id>` is kept and used again, and one cut short is not.

## Release notes

The notes on a GitHub release are written for the people who use the app. They are not a copy
of `CHANGELOG.md`: the changelog keeps every change in full, the notes say what a user will
notice, in about 30 to 50 lines. Take the latest release as the model.

In this order:

1. **Summary.** One or two sentences that name the two to four changes that matter most. No
   version, build number, commit or signing detail.
2. **`### Before you upgrade`**, only when the user has to do something or something they rely
   on behaves differently.
3. **`### New`, `### Improved` (or `### Faster`), `### Fixed`.** Leave out an empty one.
4. A link to the version's section of `CHANGELOG.md` at the release tag.
5. **`### Download`.** One line per platform with direct links to the files, the version the
   APK installs over, and the SmartScreen hint for Windows.
6. **Verify a download**, folded in `<details>`: the commit and build run, the checksum,
   provenance and signature checks, the APK certificate SHA-256 and the line about the GPL
   source archives.

Each entry:

- One sentence, two at most, about what the user now sees or can do. Start with the platform
  when it is not all of them: `Windows, Linux: …`.
- Use the names the app shows, in bold (**Test all**). Leave out the names of internal parts.
- Do not tell how the bug worked or how it was fixed. Give a number only when the number is
  the news (478 to 112 MB), and then only one comparison.
- At most six entries under New and ten under Fixed. Pick the ones most users will notice and
  join related ones; the rest stay in the full list.
- Changes to source-only platforms (macOS, iPhone), tests, CI and recording builds stay in
  `CHANGELOG.md`.
- Dependency and advisory updates share one line: `Security updates: Go 1.27.4, …`.

To change the notes of a published release, save the current text first
(`gh release view <tag> --json body -q .body`), then `gh release edit <tag> --notes-file <file>`.
The app's update check reads the tag and the files, not the notes.

## Updates

Desktop and Android release builds read
`https://api.github.com/repos/Shilmoon/elarni/releases/latest` once a day (hourly while it
cannot be read) and show a notice when it names a newer version; pre-release tags never do.
Settings › General › Update feed changes it to another HTTPS address, serving a GitHub
`releases/latest` reply or `{"version": "0.4.1", "url": "https://…"}`, or clears it to turn the
check off; debug builds start with it off. The default feed needs the repository to be public.
A headless daemon (`elarni-cli daemon`, the Linux boot service) never checks; a server is
updated with its package ([HEADLESS.md](HEADLESS.md)).

An install from the MSI, the `.deb`, the AppImage or the APK also replaces itself with the
release the feed names (Settings › General › Install updates automatically, on by default). It
downloads the package in the background and installs it only when that asks for nothing and
interrupts nothing: Windows at the app's next start, through the ElarniVPN service; the AppImage
in place, used from its next start; Android while the VPN is off, once the user has allowed
Elarni to install apps. Otherwise the Home notice offers Install, behind the consent prompt,
the administrator password or Android's confirmation. A connected tunnel is never cut for an
update the user did not start. The portable ZIP and archive, macOS and iPhone keep the notice
with the link. The feed must list the release's files: a GitHub reply does, and the short form
may carry `"assets": [{"name": "…", "url": "https://…"}]`.

What may install is decided by the release key, not by the feed or the server it names. The
installers run with more rights than the app (SYSTEM, root), so they copy the download to a
place only they can write and accept it only when

- `SHA256SUMS.sig` is the release key's Ed25519 signature of `SHA256SUMS` (the public half is
  in `Vendor/libXray/update/update.go`),
- the package has the digest `SHA256SUMS` lists, under the name the packagers give this form, and
- the version in that name is newer than the installed build.

Android relies on the system instead, which installs only an APK signed like the installed one
and never an older one.

Sign `SHA256SUMS` after the last file is in it; a release without `SHA256SUMS.sig` is refused by
the publish stage, and no installed build would update to it:

```sh
cd Vendor/libXray
go run ./cmd/elarni-sign-update -key ~/.config/elarni-release/update-signing-key /path/SHA256SUMS
```

The tool refuses a key the build does not trust. The key is a 32-byte seed in a file only its
owner can read; keep a copy offline. Losing it means installed builds stay on the notice until
their users install a release by hand that trusts a new key. To replace it, generate one
(`-generate FILE`), add its public half to `keys` in `update.go` and keep signing with the old
key until builds without the new one are out of use. Never sign a test package with it: a
signed package of a made-up high version would install over every older build.

Builds that test updates against their own releases add a key at link time
(`-ldflags "-X github.com/xtls/libxray/update.extraKey=<base64 public key>"`); release builds
never set it.

## Before you package

Before choosing the release commit, run `git fetch --prune origin` in the development checkout
and review, beside every open pull request (`gh pr list --state open --limit 500`), the work that
`main` may lack: local and remote branches not merged into it (`git branch --no-merged origin/main`
and `git branch -r --no-merged origin/main`), commits no remote branch has
(`git log --branches --not --remotes --oneline`), detached worktree heads and uncommitted changes
in every worktree (`git worktree list`, then `git -C <path> status --short` for each path), and
stashes (`git stash list`). These are candidates: a branch whose change landed under other commits
still shows, so compare its change with `main`. With Git 2.38+, `git merge-tree --write-tree
origin/main <branch>` prints the same tree OID as `git rev-parse 'origin/main^{tree}'` when
nothing is missing; if it exits 1 with conflict output, `main` may have edited the same lines
after the change landed rather than missed it, so inspect the diff directly. On older Git (or on
conflict), inspect `git diff origin/main...<branch>`. A change meant for this release must be in
the release commit; flag any that is not before starting the build.

1. Set the version with `python3 scripts/bump-version <version>`, higher than the last published one;
   the build number goes up by one (`<version>+<build>` names it). It writes `pubspec.yaml` and the
   copies in the Android build, the core and the iPhone project, and dates the changelog's Unreleased
   entries. CI fails when a copy differs (`scripts/bump-version --check`).
2. Merge that commit and wait for its Development checks run to pass. It runs the suites on Linux,
   Windows and macOS, and `python scripts/check-server-cores` on Linux and Windows.

The sections below are for packages built by hand; the release's own come from the release workflow.
Build them with the pinned toolchains (`mise.toml`, `rust-toolchain.toml`) from a clean checkout,
using `lib/main.dart`.

Each packager refuses a non-empty output directory and writes
`release-manifest.json`, `project-source-manifest.json` and `SHA256SUMS`.

Source archives for the GPL obligations:

```sh
python3 scripts/package-source --output .build/release-source
python3 scripts/package-dependencies --output .build/release-dependency-source
```

`flutter pub get` and `flutter build` write `lib/l10n/app_localizations*.dart` from
`lib/l10n/*.arb`; the project source needs only the `.arb` files.

`scripts/package-linux` writes the third, `elarni-<version>-linux-bundled-sources.tar`: the
AppImage carries five tray libraries (`THIRD_PARTY_NOTICES`) under GPL and LGPL terms, which
require their exact source packages to be published with it.

## macOS

Needs a Developer ID identity with the app's Network Extension, App Group and
Keychain entitlements, and a `notarytool` keychain profile.

```sh
flutter build macos --release --config-only --target=lib/main.dart
xcodebuild -workspace macos/Runner.xcworkspace -scheme Runner -configuration Release \
  -archivePath .build/release/Elarni.xcarchive ARCHS=arm64 archive
python3 scripts/package-macos --archive .build/release/Elarni.xcarchive \
  --export-options /path/ExportOptions.plist --notary-profile PROFILE \
  --output /path/release [--dmg]
```

The script notarizes, staples and runs a Gatekeeper check. `--unsigned` and
`--development` build packages for testing only.

## Windows

```powershell
flutter build windows --release --target=lib/main.dart
python scripts/package-windows --bundle build/windows/x64/runner/Release `
  --output C:\release\new --signtool C:\path\to\signtool.exe `
  --certificate-thumbprint THUMBPRINT --timestamp-url RFC3161_URL --msi
```

The script signs and verifies every EXE and DLL and keeps Wintun's own signature.
`--msi` needs WiX 5 (`dotnet tool install --global wix --version 5.0.2`). The MSI
installs to `%ProgramFiles%\Elarni`; a fresh install also sets up the VPN helper
service for the installing account, so connecting needs no UAC prompt. An upgrade
sets it up too when no service exists and no installer offered it to that account
before (installs upgraded from 0.3.6 or earlier); otherwise upgrades keep each
account's setting (Settings › Connection › Connect without administrator approval).
An install run as SYSTEM (Intune, SCCM) sets up no account. Uninstalling removes the
service, and with it Block internet until connected.

The portable ZIP asks for administrator approval to install the helper on the
first connection. To remove it: run `elarni.exe --unregister`, then
`elarni-core.exe --uninstall-helper` from an elevated prompt (it also closes a running
Elarni), and delete the folder.

## Linux

On Ubuntu 22.04 with `patchelf` installed. The build container of
`scripts/check-linux-container` keeps the source packages of the AppImage's libraries
(`/usr/src/elarni-bundled-sources`), fetched when its image is built; elsewhere
`package-linux` fetches them with `apt-get source`, which needs the `deb-src` entries enabled
and a current `sudo apt-get update`. It stops when `THIRD_PARTY_NOTICES` names other versions
of those libraries than the system has: update the notices first.

```sh
flutter build linux --release --target=lib/main.dart
python3 scripts/package-linux --output .build/linux-release
```

See [linux/README.md](../linux/README.md) for installation.

## Checklist

- Install the previous release, add data, upgrade, then connect and disconnect.
  Check that settings, servers and routing survive and no routes or DNS changes
  are left behind.
- Check that uninstall keeps user data.
- Connect the real VPN on the platforms the release workflow does not cover, when the release changes
  their tunnel, DNS or kill switch code (`git diff --stat v<last release> -- ios macos android native Vendor`):
  - macOS: `scripts/check-extension` on a disposable account
    ([TESTING.md](TESTING.md#disposable-test-hosts)).
  - iPhone: install the TestFlight build, connect, switch between Wi-Fi and mobile data, disconnect.
    The simulator has no packet tunnel.
  - Android: install the signed APK over the last release and do the same. The emulators cover the
    tunnel itself on every `main` commit.
  - Linux desktop: `scripts/check-linux-desktop`, for the camera and the window under X11 and Wayland.
  Name each run, its commit and its result in the pull request that sets the version.
- Read the notes against [Release notes](#release-notes): short, for users, the full list linked.
