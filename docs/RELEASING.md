# Releasing

Releases are direct downloads: an unsigned Windows ZIP and MSI, a Linux `.deb`, AppImage and portable archive, a signed
Android APK and the source archives. Their integrity comes from build provenance and a signed `SHA256SUMS`, not from
platform code signing. No macOS or iOS build is published.

## Release flow

`.github/workflows/release.yml` builds the files on GitHub-hosted runners without caches. The self-hosted CI runners
also run pull request code, so nothing they build is published.

1. Choose the release commit on `main` after [Before you package](#before-you-package), then
   `gh workflow run release.yml --ref main -f stage=build`. It refuses a commit without a `Development checks` run in
   which every platform, server-core and aggregate job passed without skips. It builds the packages, connects the real
   VPN with the Linux and Windows ones ([TESTING.md](TESTING.md#disposable-test-hosts)) and records provenance. A failed
   acceptance leaves the build without provenance; after a flaky failure, re-run the failed jobs.
2. [On the release machine](#on-the-release-machine), sign the APK, write and sign `SHA256SUMS`, and upload a draft
   release at the run's commit with every file of the run. Keep the file names: the updater expects them. Write the
   draft's notes as [Release notes](#release-notes) says.
3. `gh workflow run release.yml --ref main -f stage=publish -f tag=v<version>`, within 30 days: the unsigned APK it
   compares with is kept no longer. `scripts/release_draft.py` publishes only a draft that is one build's whole set of
   files. The repository variable `ELARNI_APK_CERT_SHA256` holds the SHA-256 fingerprint of the Android release
   certificate; `publish` refuses to run without it.

Users can check a download:

```sh
gh attestation verify Elarni-0.8.1-25-x86_64.AppImage --repo Shilmoon/elarni
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Shilmoon/Elarni/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS --ignore-missing
```

The APK has no provenance, as it is signed after the build; `SHA256SUMS` covers it.

## On the release machine

A Linux machine where `sudo docker` asks for no password, with the Android keystore `elarni-release.p12` in
`~/elarni-release-keys` (or `ELARNI_RELEASE_KEYS`). In a checkout of `main`,
`python3 scripts/check-linux-container -- python scripts/prepare-android-linux` builds the image the APK is signed in
and fills its `elarni-android-sdk` volume. **Keep CI jobs off the machine**: whoever can use its Docker can take the
key. Copy `scripts/release-machine/` there and run its scripts in a folder of their own with some 2 GB free. The GitHub
token and the keystore password only pass through stdin.

```sh
# Download the build run, check its checksums, sign the APK, write out/SHA256SUMS.
printf '%s\n%s\n' "$TOKEN" "$KEYSTORE_PASSWORD" | sh assemble.sh <build run id> out
# Sign out/SHA256SUMS with the release key where that key is kept (see Updates), and put
# SHA256SUMS.sig next to it. Then upload the draft:
printf '%s\n' "$TOKEN" | python3 gh_release.py draft v<version> notes.md <build run id> out/*
```

A run that stopped on a checksum or the signature starts again with a new output folder; the download is kept.

## Release notes

For the people who use the app, not a copy of `CHANGELOG.md`: what a user will notice, in about 30 to 50 lines. Take the
latest release as the model. In this order:

1. One or two sentences that name the two to four changes that matter most. No version, build number or commit.
2. `### Before you upgrade`, only when the user has to do something or something they rely on behaves differently.
3. `### New`, `### Improved` (or `### Faster`), `### Fixed`. Leave out an empty one.
4. A link to the version's section of `CHANGELOG.md` at the release tag.
5. `### Download`: one line per platform with direct links, the version the APK installs over, and the SmartScreen hint.
6. `<details>` with **Verify a download**: the commit and build run, the checksum, provenance and signature checks, the
   APK certificate SHA-256 and the line about the GPL source archives.

Each entry is one sentence, two at most, about what the user now sees or can do:

- Start with the platform when it is not all of them: `Windows, Linux: …`. Use the names the app shows, in bold (**Test
  all**), not those of internal parts.
- Do not tell how the bug worked or was fixed. Give a number only when it is the news, and then only one comparison.
- At most six entries under New and ten under Fixed; join related ones. Changes to source-only platforms (macOS,
  iPhone), tests, CI and recording builds stay in `CHANGELOG.md`.
- Dependency and advisory updates share one line: `Security updates: Go 1.27.4, …`.

To change the notes of a published release, save the current text first (`gh release view <tag> --json body -q .body`),
then `gh release edit <tag> --notes-file <file>`. The app's update check reads the tag and the files, not the notes.

## Updates

Desktop and Android release builds read `https://api.github.com/repos/Shilmoon/elarni/releases/latest` once a day;
pre-release tags never count, and the repository must be public. Settings › General › Update feed takes another HTTPS
address that serves a GitHub `releases/latest` reply or
`{"version": "0.8.1", "url": "https://…", "assets": [{"name": "…", "url": "https://…"}]}`.

What may install is decided by the release key, not by the feed: the installers accept a package only when
`SHA256SUMS.sig` is the key's Ed25519 signature of `SHA256SUMS`, the package has the digest listed there under its
expected name, and that name's version is newer. Android itself accepts only an APK signed like the installed one, never
an older one.

Sign `SHA256SUMS` after the last file is in it; a release without `SHA256SUMS.sig` is refused by the publish stage, and
no installed build would update to it:

```sh
cd Vendor/libXray
go run ./cmd/elarni-sign-update -key ~/.config/elarni-release/update-signing-key /path/SHA256SUMS
```

The tool refuses a key the build does not trust (`keys` in `Vendor/libXray/update/update.go`). The key is a 32-byte seed
in a file only its owner can read; **keep a copy offline**. Losing it means installed builds stay on the notice until
their users install a release by hand that trusts a new key. To replace it, generate one (`-generate FILE`), add its
public half to `keys` and keep signing with the old key until builds without the new one are out of use.

**Never sign a test package with it**: a signed package of a made-up high version would install over every older build.
Builds that test updates add a key of their own at link time
(`-ldflags "-X github.com/xtls/libxray/update.extraKey=<base64 public key>"`).

## Before you package

Look for work that `main` may lack, beside every open pull request (`gh pr list --state open --limit 500`):

```sh
git fetch --prune origin
git branch -a --no-merged origin/main
git log --branches --not --remotes --oneline   # commits no remote branch has
git worktree list                              # then git -C <path> status --short for each
git stash list
```

A branch whose change landed under other commits still shows: nothing is missing when
`git merge-tree --write-tree origin/main <branch>` prints the tree of `git rev-parse 'origin/main^{tree}'`; otherwise
read `git diff origin/main...<branch>`. A change meant for this release must be in the release commit.

1. Set the version with `python3 scripts/bump-version <version>` (the build number goes up by one; `<version>+<build>`
   names it). It writes every copy and dates the changelog's Unreleased entries. CI fails when a copy differs
   (`--check`).
2. Merge that commit and wait for its Development checks run to pass.

The sections below are for packages built by hand. Build them with the pinned toolchains (`mise.toml`,
`rust-toolchain.toml`) from a clean checkout, using `lib/main.dart`. Each packager refuses a non-empty output directory.

Source archives for the GPL obligations:

```sh
python3 scripts/package-source --output .build/release-source
python3 scripts/package-dependencies --output .build/release-dependency-source
```

`scripts/package-linux` writes the third, `elarni-<version>-linux-bundled-sources.tar`: the sources of the GPL and LGPL
tray libraries the AppImage carries (`THIRD_PARTY_NOTICES`), which must be published with it.

## macOS

Needs a Developer ID identity with the app's Network Extension, App Group and Keychain entitlements, and a `notarytool`
keychain profile.

```sh
flutter build macos --release --config-only --target=lib/main.dart
xcodebuild -workspace macos/Runner.xcworkspace -scheme Runner -configuration Release \
  -archivePath .build/release/Elarni.xcarchive ARCHS=arm64 archive
python3 scripts/package-macos --archive .build/release/Elarni.xcarchive \
  --export-options /path/ExportOptions.plist --notary-profile PROFILE \
  --output /path/release [--dmg]
```

`--unsigned` and `--development` build packages for testing only.

## Windows

```powershell
flutter build windows --release --target=lib/main.dart
python scripts/package-windows --bundle build/windows/x64/runner/Release `
  --output C:\release\new --signtool C:\path\to\signtool.exe `
  --certificate-thumbprint THUMBPRINT --timestamp-url RFC3161_URL --msi
```

`--msi` needs WiX 5 (`dotnet tool install --global wix --version 5.0.2`). The MSI installs to `%ProgramFiles%\Elarni`
and sets up the VPN helper service for the installing account, so connecting needs no UAC prompt; an install run as
SYSTEM (Intune, SCCM) sets up no account. Uninstalling removes the service, and with it Block internet until connected.

The portable ZIP asks for administrator approval to install the helper on the first connection. To remove it: run
`elarni.exe --unregister`, then `elarni-core.exe --uninstall-helper` from an elevated prompt, and delete the folder.

## Linux

On Ubuntu 22.04 with `patchelf` installed, or in the container of `scripts/check-linux-container`. Outside it,
`package-linux` fetches the AppImage's library sources with `apt-get source`, which needs the `deb-src` entries enabled
and a current `sudo apt-get update`. It stops when `THIRD_PARTY_NOTICES` names other versions of those libraries: update
the notices first.

```sh
flutter build linux --release --target=lib/main.dart
python3 scripts/package-linux --output .build/linux-release
```

## Checklist

- Install the previous release, add data, upgrade, then connect and disconnect: settings, servers and routing survive,
  and no routes or DNS changes are left behind. Uninstalling keeps user data.
- Connect the real VPN where the release workflow does not, when the release changes that platform's tunnel, DNS or kill
  switch code (`git diff --stat v<last release> -- ios macos android native Vendor`). Name each run, its commit and its
  result in the pull request that sets the version.
  - macOS: `scripts/check-extension` on a disposable account ([TESTING.md](TESTING.md#disposable-test-hosts)).
  - iPhone: the TestFlight build; connect, switch between Wi-Fi and mobile data, disconnect.
  - Android: the signed APK over the last release, the same steps.
  - Linux desktop: `scripts/check-linux-desktop`, for the camera and the window under X11 and Wayland.
