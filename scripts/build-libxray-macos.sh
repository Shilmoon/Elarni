#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
GO="${ELARNI_GO:-$ROOT/.toolchains/go/bin/go}"
TOOLCHAIN=auto
[ -z "${ELARNI_GO:-}" ] || TOOLCHAIN=local
SOURCE="$ROOT/Vendor/libXray"
BUILD="$ROOT/.build/libxray-macos-arm64"
OUTPUT="$ROOT/artifacts/libxray/LibXray.xcframework"
DEV_MODE=0
# elarni_shadowquic_static: the app and its network extension link the ShadowQUIC client
# (libelarni_shadowquic.a) next to this archive.
TAGS=darwin,elarni_shadowquic_static
case "${1:-}" in
  --dev) DEV_MODE=1 ;;
  --diagnostics) DEV_MODE=1; BUILD="$BUILD-diagnostics"; TAGS="$TAGS,elarni_diagnostics" ;;
  # scripts/check-live-tunnel checks policy groups. Its folder is apart from the one the app and the other checks
  # link, so that they can run beside it.
  --live-checks) DEV_MODE=1; BUILD="$BUILD-live-checks"; ELARNI_POLICY_RELEASE=groups ;;
  "") ;;
  *) printf '%s\n' "usage: $0 [--dev|--diagnostics|--live-checks]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || exit 2
# A build made with the connection recording option (ELARNI_RECORDING=1) compiles the recorder.
[ "${ELARNI_RECORDING:-}" != 1 ] || TAGS="$TAGS,elarni_recording"
# Build-time policy release stage (Plan §5.1): unset or unknown values fail closed to legacy.
case "${ELARNI_POLICY_RELEASE:-legacy}" in
  legacy|fixed|groups) POLICY_RELEASE="${ELARNI_POLICY_RELEASE:-legacy}" ;;
  *) POLICY_RELEASE=legacy ;;
esac
GO_LDFLAGS="-s -w -buildid= -X github.com/xtls/libxray.policyReleaseStage=$POLICY_RELEASE"

if [ "$DEV_MODE" -eq 0 ] && [ -d "$OUTPUT" ]; then
  printf '%s\n' "existing immutable artifact: $OUTPUT"
  exit 0
fi

mkdir -p "$BUILD"
LOCK="$ROOT/.build/.libxray-macos.lock"
# The pid in the lock tells a running build from one that was killed. The system frees the guard, held while the pid is
# checked and replaced, so that builds that find a dead owner together cannot both take the lock.
exec 9> "$LOCK.guard"
python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX)'
if kill -0 "$(cat "$LOCK/pid" 2>/dev/null)" 2>/dev/null; then
  printf '%s\n' "development Go build is already running (lock: $LOCK)" >&2
  exit 2
fi
rm -rf "$LOCK"
mkdir "$LOCK"
printf '%s\n' "$$" > "$LOCK/pid"
exec 9>&-
STAGING=""
cleanup() {
  [ -z "$STAGING" ] || rm -rf "$STAGING"
  # Renamed first, so that the next build's lock is not the one deleted.
  { mv "$LOCK" "$LOCK.$$" && rm -rf "$LOCK.$$"; } || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
STAGING=$(mktemp -d "$BUILD/.build.XXXXXX")
SDK=$(xcrun --sdk macosx --show-sdk-path)
FLAGS="-isysroot $SDK -mmacosx-version-min=13.0 -arch arm64"

(
  cd "$SOURCE"
  GOWORK="$ROOT/go.work" \
  GOTOOLCHAIN="$TOOLCHAIN" \
  GOOS=darwin \
  GOARCH=arm64 \
  GOFLAGS="-tags=$TAGS" \
  CC='xcrun --sdk macosx --toolchain macosx clang' \
  CXX='xcrun --sdk macosx --toolchain macosx clang++' \
  CGO_CFLAGS="$FLAGS" \
  CGO_CXXFLAGS="$FLAGS" \
  CGO_LDFLAGS="$FLAGS -Wl,-Bsymbolic-functions" \
  CGO_ENABLED=1 \
  DARWIN_SDK=macosx \
  "$GO" build -mod=readonly -trimpath -ldflags "$GO_LDFLAGS" \
    -buildmode=c-archive -o "$STAGING/libXray.a" ./cgo_bridge
)

GOWORK="$ROOT/go.work" GOTOOLCHAIN="$TOOLCHAIN" GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 GOFLAGS="-tags=$TAGS" \
  "$GO" build -mod=readonly -trimpath -ldflags "$GO_LDFLAGS" \
    -o "$STAGING/elarni-core" "$SOURCE/cmd/elarni-core"

for file in libXray.a libXray.h elarni-core; do
  if ! cmp -s "$STAGING/$file" "$BUILD/$file"; then
    mv "$STAGING/$file" "$BUILD/$file"
  fi
done

if [ "$DEV_MODE" -eq 1 ]; then
  printf '%s\n' "built $BUILD/libXray.a"
  exit 0
fi

mkdir -p "$ROOT/artifacts/libxray"

xcodebuild -create-xcframework \
  -library "$BUILD/libXray.a" \
  -headers "$BUILD" \
  -output "$OUTPUT"

printf '%s\n' "built $OUTPUT"
