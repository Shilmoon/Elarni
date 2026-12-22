#!/bin/sh
# usage: sign-android.sh <unsigned apk> <signed apk>, with the keystore password on stdin.
# Signs with the Android release key in the CI image, without network; the password is never written to disk.
# ELARNI_RELEASE_KEYS is the folder that holds elarni-release.p12.
set -eu
keys=${ELARNI_RELEASE_KEYS:-$HOME/elarni-release-keys}
in=$(realpath "$1"); out=$(realpath -m "$2")
mkdir -p "$(dirname "$out")"
# An image of scripts/check-linux-container; older ones lack the JDK that apksigner needs.
image=
for candidate in $(sudo -n docker image ls elarni-linux-ci --format '{{.Repository}}:{{.Tag}}'); do
  if sudo -n docker run --rm --network none "$candidate" sh -c 'command -v java' > /dev/null; then image=$candidate; break; fi
done
[ -n "$image" ] || { echo "no elarni-linux-ci image with Java"; exit 1; }
# The certificate every published APK is signed with, as in the repository variable ELARNI_APK_CERT_SHA256.
cert=6cba4af06c473b0c1caabf41de1b62f85abeedba9ef93ac49231b3fc8074756d
sudo -n docker run --rm -i --network none --user "$(id -u):$(id -g)" \
  -v elarni-android-sdk:/opt/android-sdk:ro \
  -v "$keys:/keys:ro" \
  -v "$(dirname "$in"):/in:ro" -v "$(dirname "$out"):/out" \
  "$image" sh -euc '
    bt=$(ls -d /opt/android-sdk/build-tools/* | sort -V | tail -n 1)
    "$bt/zipalign" -P 16 -f 4 "/in/$1" /tmp/aligned.apk
    "$bt/apksigner" sign --ks /keys/elarni-release.p12 --ks-key-alias elarni --ks-pass stdin \
      --out "/out/$2" /tmp/aligned.apk
    "$bt/apksigner" verify --print-certs "/out/$2" | grep -q "SHA-256 digest: $3" \
      || { echo "not signed with the release key"; exit 1; }
    "$bt/zipalign" -c -P 16 4 "/out/$2"
    "$bt/aapt2" dump badging "/out/$2" | sed -n 1p
  ' sh "$(basename "$in")" "$(basename "$out")" "$cert"
