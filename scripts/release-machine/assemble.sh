#!/bin/sh
# usage: assemble.sh <run id> <out dir>, with the GitHub token on stdin line 1 and the Android
# keystore password on line 2. <run id> is a build run of release.yml (GitHub-hosted, with provenance).
# Downloads the run's unsigned candidates into run-<run id> here, checks their checksums, signs the APK
# and collects the release files with a fresh SHA256SUMS. Neither secret is stored. SHA256SUMS still
# needs the release key's signature (docs/RELEASING.md, "On the release machine").
set -eu
here=$(cd "$(dirname "$0")" && pwd)
run=$1 out=$2
IFS= read -r token
# The password file has no trailing newline.
IFS= read -r pass || [ -n "$pass" ]
work=run-$run
[ -d "$work" ] || printf '%s\n' "$token" | python3 "$here/gh_release.py" download "$run" "$work"
L=$work/unsigned-candidate-linux W=$work/unsigned-candidate-windows-2022
for d in "$L/release-candidate" "$L/release-source" "$L/release-dependencies" "$W/release-candidate"; do
  (cd "$d" && tr -d '\r' < SHA256SUMS | sha256sum --quiet -c -) || { echo "checksum mismatch in $d"; exit 1; }
done
deb=$(basename "$L"/release-candidate/elarni_*_amd64.deb)
v=$(echo "$deb" | sed 's/^elarni_\(.*\)_amd64\.deb$/\1/')
mkdir "$out"
printf '%s\n' "$pass" | sh "$here/sign-android.sh" "$L/android-release/app-release-unsigned.apk" "$out/Elarni-$v-android-arm64.apk"
rm "$out/Elarni-$v-android-arm64.apk.idsig"
cp "$L"/release-candidate/*.deb "$L"/release-candidate/*.AppImage "$L"/release-candidate/*.tar.gz "$L"/release-candidate/*.tar \
   "$W"/release-candidate/*.msi "$W"/release-candidate/*.zip \
   "$L"/release-source/*-project-source.tar.gz "$out/"
cp "$L/release-dependencies/elarni-go-module-sources.tar.gz" "$out/Elarni-$v-go-module-sources.tar.gz"
cp "$work"/unsigned-candidate-provenance/*.intoto.jsonl "$out/"
(cd "$out" && sums=$(sha256sum -- *) && printf '%s\n' "$sums" | tee SHA256SUMS)
ls -la "$out"
