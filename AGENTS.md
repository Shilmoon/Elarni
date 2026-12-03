# Elarni

A cross-platform routing client: a Flutter UI over a forked Xray core.
Human contributors: see [CONTRIBUTING.md](CONTRIBUTING.md); these notes are for coding agents.

## Toolchains

Versions are pinned in `mise.toml` and `rust-toolchain.toml`. Run `mise install` and
`rustup show` once; the mise shims directory must be on PATH.

## Checks

Run `python scripts/check-changed` after every change. It selects the checks your
uncommitted changes affect (on Linux, with the lint CI runs for Go and Rust), runs them and
prints the failing output; `--base <commit>` also covers committed work and `--all` runs
everything CI runs on this OS. It exits non-zero when a changed file has no local check
(`android/`, `.github/`, ...): only CI covers those. A `FLAKY` line means a check passed only
on its retry; report it (`python scripts/flaky-report --ci 40` ranks the tests that failed and
then passed, locally and in the last CI runs). Each run writes `.build/check-results/<UTC time>-<id>/summary.json`
and `output.log`. [docs/TESTING.md](docs/TESTING.md) lists each suite.

- Dart: analyze only the touched files (`flutter analyze --no-pub <files>`).
- Rust: `cargo fmt --all` and `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- Go: `gofmt -l Vendor` must print nothing.
- Tests must not sleep through production timeouts; inject shorter ones
  (`DesktopProxy(replyTimeout:, helperExitGrace:, automationProbeSeconds:)` in Dart,
  `splithttp.SetSetupTimeout` in Go).
- Do not weaken assertions or skip failing tests to get a pass.
- While fixing, rerun only the tests the change can affect (one Go package with `-run`, one
  `flutter test` file, `xcodebuild -only-testing:`, `gradlew --tests`, one emulator test on a
  running emulator). Run the whole suite (`check-changed`, `check-ios`, `check-android`) once,
  when the change is done: one `check-ios` run took 18 minutes on the Mac (2026-12-03).

## Concurrency and remote runs

- Several agents may share one checkout. Check `git status`, `git log` and `git reflog` right
  before committing, and never switch branches or reset files you did not change. Work in a
  git worktree inside the session's folder (for example `claude -w`), one per task, removed
  when its pull request merges.
- Local check runs share machine-wide slots, one per 16 GB of memory (`ELARNI_CHECK_SLOTS` sets
  the number, 0 for no limit): `check-changed` or a check started alone waits, printing which runs
  hold them, and its own checks run side by side inside its slot.
- With `ELARNI_LINUX_HOST` set, `check-android --avd ...` started while every slot is taken and
  CI does not work on that server (its self-hosted runners idle, no job waiting for them) runs in
  its Linux container instead; a self-hosted CI job that starts meanwhile stops it and it falls
  back to the Mac. `ELARNI_ANDROID_OFFLOAD=0` keeps it local.
- `scripts/check-linux-container` (Linux CI in a warm Ubuntu 22.04 container, local Docker or
  `--host`) and `scripts/check-mac --host` (a kept workspace on a Mac) run one at a time per
  host: a second run is refused, not queued (only a CI job waits, up to 45 minutes, for a manual
  run on its runner's host). Start one in the background and wait for it to exit; do not poll
  with `sleep`.
- The CI runs on one self-hosted Linux runner and one Windows VM, so pull requests queue behind
  main. Wait for a run with `python scripts/ci-wait [run-id]` in the background, not with
  repeated `gh run list` or `gh run view`: it exits when the run ends and prints each job's
  result and the end of every failed job's log. Exit code 3 means a job stayed queued for a
  self-hosted runner that is offline: the run goes nowhere until someone starts that runner.

## Changes

- Keep a change to one purpose; follow a changed interface through every platform that uses it.
- Conventional Commits; add a line under "Unreleased" in `CHANGELOG.md`.
- GitHub release notes are short and written for users, not a copy of `CHANGELOG.md`: follow
  "Release notes" in [docs/RELEASING.md](docs/RELEASING.md).
- Never commit keys, signing material, real server addresses or subscription URLs; tests use
  loopback fixtures.
- Pull requests state the AI tool used and what it did (see CONTRIBUTING.md).
- In the final handoff, report where the change landed: for work still on a branch, give the
  branch and commit (or say it is uncommitted) and link its pull request. A local commit with no
  pushed branch and no pull request is not delivered: say so. Report a change as merged only after
  checking that it reached `main`.
