# Forks in `Vendor/`

Elarni keeps the source of eight upstream projects in the repository and edits
it in place. There are no submodules and no patch files: the folder is what gets
built.

| Folder | Upstream | Used for |
| --- | --- | --- |
| `Vendor/Xray-core` | https://github.com/XTLS/Xray-core | the network core |
| `Vendor/libXray` | https://github.com/XTLS/libXray | the core's interface, imports, the desktop helper |
| `Vendor/quic-go` | https://github.com/apernet/quic-go | Hysteria2 and XHTTP/3 |
| `Vendor/sagernet-quic-go` | https://github.com/SagerNet/quic-go | TUIC |
| `Vendor/wireguard-go` | https://github.com/WireGuard/wireguard-go | WireGuard |
| `Vendor/shadowquic` | https://github.com/spongebob888/shadowquic | ShadowQUIC |
| `Vendor/tun2proxy` | https://github.com/tun2proxy/tun2proxy | the Apple packet bridge |
| `Vendor/tun2proxy/ipstack` | https://github.com/narrowlink/ipstack | its network stack |

## What records the changes

- `third_party/modifications.json` names the upstream revision of each fork and
  every file Elarni changed or added.
- `ELARNI_PATCHES.md` in each folder says what changed and why. Read it before
  you touch a fork.

`scripts/modifications_test.py` fails when a listed file is missing, and, for
Xray-core, libXray and tun2proxy, when a listed file is not described. It cannot
see a changed file nobody listed: compare with upstream for that (below).

## Changing a fork

1. Make the change in place, with a test beside it.
2. Add each new or newly changed file to its component in
   `third_party/modifications.json`. The lists are sorted.
3. Describe the change in the fork's `ELARNI_PATCHES.md`, in the section of its
   area: what differs from upstream, why, and the test that pins it.
4. If the bug is upstream's too, send it there. Note the upstream commit or pull
   request in `ELARNI_PATCHES.md`, so that the next update can drop the change.
5. Run `python scripts/check-changed`.

## Comparing with upstream

This prints every file that differs from the recorded revisions (`M` changed,
`A` added by Elarni). It reads committed files and needs the network. Files
upstream has and Elarni does not copy are left out.

```sh
UPSTREAM=$(mktemp -d)
while read -r name url folder; do
  revision=$(python3 -c 'import json, sys; print(next(c["upstreamRevision"] for c in json.load(open("third_party/modifications.json"))["components"] if c["name"] == sys.argv[1]))' "$name")
  git clone --quiet --bare --filter=blob:none "$url" "$UPSTREAM/$name.git" </dev/null
  echo "== $name $revision"
  GIT_ALTERNATE_OBJECT_DIRECTORIES="$(cd "$(git rev-parse --git-path objects)" && pwd)" \
    git --git-dir="$UPSTREAM/$name.git" diff-tree -r --no-renames --diff-filter=AMT --name-status \
    "$revision" "$(git rev-parse "HEAD:$folder")" -- . ':(exclude)ipstack'
done <<'EOF'
Xray-core https://github.com/XTLS/Xray-core Vendor/Xray-core
libXray https://github.com/XTLS/libXray Vendor/libXray
tun2proxy https://github.com/tun2proxy/tun2proxy Vendor/tun2proxy
ipstack https://github.com/narrowlink/ipstack Vendor/tun2proxy/ipstack
quic-go https://github.com/apernet/quic-go Vendor/quic-go
sagernet-quic-go https://github.com/SagerNet/quic-go Vendor/sagernet-quic-go
wireguard-go https://github.com/WireGuard/wireguard-go Vendor/wireguard-go
shadowquic https://github.com/spongebob888/shadowquic Vendor/shadowquic
EOF
```

To see the changes themselves, run `git diff` instead of `git diff-tree` with the
same two trees and a path.

## Updating a fork

Update one fork per pull request, and only to a revision you can name.

1. Read upstream's commits between the two revisions. Note what users will see
   and which of Elarni's changes upstream now has.
2. Merge outside the repository, with the old revision as the common base. From
   the root of the Elarni checkout, for Xray-core:

   ```sh
   ELARNI=$PWD FOLDER=Vendor/Xray-core OLD=<recorded revision> NEW=<new revision>
   WORK=$(mktemp -d)
   git clone https://github.com/XTLS/Xray-core "$WORK" && cd "$WORK"
   git switch --detach "$OLD" && git rm -rq .
   git -C "$ELARNI" archive "HEAD:$FOLDER" | tar -x
   git add -A -f && git commit -m "Elarni"
   git merge "$NEW"
   ```

3. Resolve the conflicts with `ELARNI_PATCHES.md` at hand:
   - "deleted in HEAD and modified": a file Elarni does not copy. Delete it.
   - A file upstream added is staged without a conflict. Keep it only if the
     build needs it.
   - A change upstream took over: use upstream's version and drop ours.
4. Commit the merge and copy the result back:

   ```sh
   git commit && git -C "$ELARNI" rm -rq "$FOLDER" && mkdir -p "$ELARNI/$FOLDER"
   git archive HEAD | tar -x -C "$ELARNI/$FOLDER"
   git -C "$ELARNI" add -A -f "$FOLDER"
   ```

5. Set the new `upstreamRevision` in `third_party/modifications.json`, bring its
   file list in line with the comparison above and update `ELARNI_PATCHES.md`,
   `THIRD_PARTY_NOTICES` and `CHANGELOG.md`.
6. Look for other copies of the version: `go.mod` files and `go.work` for a Go
   fork, `Cargo.toml` and `Cargo.lock` for a Rust one.
7. Run `python scripts/check-changed`. After an Xray-core update also run
   `python scripts/check-server-cores` and connect once on each platform the
   update touches.

`shadowquic` holds two crates of the upstream workspace, with manifests written
for Elarni; its `ELARNI_PATCHES.md` has its own update steps.
