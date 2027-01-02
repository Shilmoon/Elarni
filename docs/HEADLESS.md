# Headless control

`elarni-cli` controls Elarni on Linux, macOS and Windows. It ships next to the app (inside `Elarni.app/Contents/MacOS`
on macOS); from source, run `dart run bin/elarni.dart`. Run it as the same user as the app.

## Usage

With the app running, commands work right away:

```sh
elarni-cli status
elarni-cli profiles
elarni-cli connect
elarni-cli disconnect
```

Without the app, `elarni-cli daemon` runs it without a window; stop it with `elarni-cli shutdown` or Ctrl+C. It also
stops when its terminal closes, on Linux and macOS also with its SSH session, unless it was started there with `nohup`.
On macOS and Windows, `--app <path>` picks the app bundle. A Linux daemon needs no desktop session; see
[linux/HEADLESS.md](../linux/HEADLESS.md) for its keyring and boot service. Linux and Windows daemons reconnect on the
next start unless you ran `disconnect`. They write `notice: <code>` and `state: <state>` lines to stderr.

A daemon never checks for or installs updates; only the app's window does. Update a server with its package: on Linux,
`sudo apt install ./elarni_*_amd64.deb`.

```sh
elarni-cli import profile.txt          # - reads stdin
elarni-cli select <profile id or name>
elarni-cli probe <profile id or name> [check url]
elarni-cli settings [changes.json]     # read, or merge a partial object
elarni-cli refresh <subscription id> [challenge]
elarni-cli failover <primary> <backup> [targets.json]
elarni-cli groups list
elarni-cli groups show <group id>
elarni-cli groups create <group.json|->
elarni-cli groups update <group id> <group.json|->
elarni-cli groups delete <group id> [options.json|-]
elarni-cli groups select <group id> <member id>
elarni-cli groups status
elarni-cli groups check <group id>
elarni-cli routing show <profile id>
elarni-cli routing policy <profile id>
elarni-cli routing update-policy <profile id> <policy.json|->
elarni-cli routing validate <profile id> [policy.json|-]
elarni-cli routing check <profile id> <host>
elarni-cli routing impact <profile id|mutation.json|->
elarni-cli routing confirm-target <confirmation.json|->
elarni-cli routing export <profile id>
elarni-cli connections [args.json|-]
elarni-cli commands                    # all method names
elarni-cli call <method> [args.json]   # - reads a JSON object from stdin
```

Responses are JSON: `{"success":true,"data":{...}}` or `{"success":false,"error":"code"}`, with optional `diagnostics`,
`impact`, `approval` or `budget`; the exit status is 0 or 1. Pass credentials in files or stdin, not as arguments.
`elarni-cli` reads files itself: a local path inside the JSON (`path`, `file`, `files`, `destination` outside
`exportRecording`, ...) is rejected.

A new subscription source returns `riskCodes`, the `destinations` it downloads from and a `challenge`; review them, then
`refresh <id> <challenge>`. A geofile or list of a routing profile on a local or plain-HTTP address fails with
`approval_required` and an `approval`; to approve it, repeat the refresh with that `approval`'s `url` and `chain` as
`approved`.

### Policies, groups and export

- Mutations need `expectedRevision`. The `groups` and `routing` shortcuts read a fresh one when the input has none; a
  direct `call` without it, or with a stale one, fails with `policy_revision_conflict`.
- Group mutations fail with `policy_runtime_unsupported` unless `policyCapabilities` reports `policyGroupsEnabled`
  ([POLICY_ROUTING.md](POLICY_ROUTING.md)).
- Deleting a group or server that is in use needs a `policyResolution`: `{"action":"block"}`, `{"action":"repair"}` or
  `{"action":"replaceWith","target":{...}}`. Without one it fails and returns the dependencies in `impact`.
- `routing policy <id>` reads the private local policy; `routing export <id>` makes a shareable Happ profile. When the
  export would lose something, it returns `status: "consentRequired"` with the `loss` and no bytes. Accept with
  `elarni-cli call exportRoutingProfile -` and `{"id":"<id>","mode":"export","acceptLoss":true}` (plus
  `"allowManagedSnapshot":true` if asked). A profile that cannot be expressed fails with
  `routing_export_not_representable`.

### Unreadable saved data

A catalog that can never be read again (`storage_corrupt`: a damaged file, a Windows profile whose keys changed, a reset
Linux keyring) can be set aside. With the app running, `elarni-cli call storageStatus` says why it did not load and
whether it is `resettable`; `elarni-cli call resetStorage` renames the file to `<name>.unreadable-<UTC time>` in the
same folder and starts empty. Restore a backup or add the subscriptions again afterward. A locked keyring, a missing
`secret-tool` or a file that cannot be read at the moment (`storage_unavailable`) is never reset.

On macOS and iOS the key stays in the Keychain of the device: a device backup restored elsewhere has the files but not
the key, and the app starts empty.

A daemon exits at start instead. Stop it, move the catalog out of its data folder, then start it again:

- Linux: `catalog.enc` in `$XDG_DATA_HOME/Elarni`, by default `~/.local/share/Elarni` (`/var/lib/elarni/data/Elarni` for
  the root service). A damaged key item refuses even an empty catalog; remove it with
  `secret-tool clear application com.elarni.Elarni catalog <data folder>`, without a trailing slash.
- Windows: `catalog.dpapi` in `%LOCALAPPDATA%\Elarni`.

## Endpoint

| System | Default endpoint |
|---|---|
| Linux (root service) | `/run/elarni/control.sock` |
| Linux (user) | `$XDG_RUNTIME_DIR/elarni/control.sock`, without that variable `~/.local/state/Elarni/control/control.sock` |
| macOS | `~/Library/Containers/com.elarni.mac/Data/.elarni/control.sock` |
| Windows | `%LOCALAPPDATA%\Elarni\control\endpoint.json` |

`--socket <path>` (or `ELARNI_CONTROL_SOCKET` for the app) changes it. Unix uses a 0600 socket; Windows uses a loopback
port with a random token readable only by your user. Nothing listens on the network.

## Methods

`call` exposes the same operations as the app, with JSON object arguments. `elarni-cli commands` lists them.

| Methods | Arguments |
|---|---|
| `state`, `subscriptions`, `tunnelSettings`, `automationStatus`, `runtimeMetrics`, `systemInfo`, `routeTable`, `connect`, `disconnect`, `repairTunnel` | None |
| `routingProfiles` | Optional `id` |
| `inboundCredentials` | None; returns the saved SOCKS/HTTP `username` and `password`, or `{}` |
| `readLogs` | Optional `after`, the last `seq` you read. Linux and Windows keep the last 1000 lines and return the newest `seq` as `last`. |
| `readConnections` | Optional `epoch`, `after` |
| `setLaunchAtLogin` | `enabled`, optional `hidden` (start with only the tray or menu bar icon). Not in the Linux standalone service: use systemd. |
| `importClientProfiles` | `content` (profile text or subscription URL) |
| `addSubscription` | `url`; anything but a subscription link fails with `not_subscription_url` |
| `refreshSubscription` | `id`, optional `challenge`, `format` |
| `selectNode` | `id` |
| `setNodeFavorite` | `nodeId`, `favorite` (boolean) |
| `setNodeIPPreference` | `nodeId`, `preference` (`ipv4`, `ipv6`, or null for app default) |
| `selectProfileGroup` | `nodeId`, `group`, `choice` |
| `deleteNode` | `nodeId`, optional `expectedRevision`, `policyResolution` / `approvedImpact` |
| `renameSubscription` | `id`, `name` (null restores its automatic name) |
| `deleteSubscription` | `id`, optional `expectedRevision`, `policyResolution` / `approvedImpact` |
| `updateSubscriptionFetchOptions` | `id`, `options` containing `fallbackHosts`, and optional `connectAddress`, `httpHost`, `fragmentLength`, `fragmentInterval`, `deviceData` (only `off`: send no device ID, system or model headers) |
| `updateTunnelSettings` | The fields of `tunnelSettings` to change, as in the `settings` shortcut |
| `updateInboundCredentials` | `username`, `password` |
| `importRouting` | `content` (routing text) |
| `createRoutingProfile` | `content`; adds one more local profile, assigns none, returns `createdId` |
| `updateRoutingProfile` | `id`, `content` (routing text) |
| `duplicateRoutingProfile`, `deleteRoutingProfile`, `resetRoutingProfile` | `id` |
| `setRoutingProfileEnabled` | `id`, `enabled` (boolean) |
| `assignRoutingProfile` | `subscriptionId`, `profileId` (null removes the assignment) |
| `refreshRoutingGeofiles` | `id`, optional `file` (`geosite` or `geoip`), `approved` |
| `refreshManagedLists` | `id`, optional `sourceId`, `approved` |
| `policyCapabilities`, `policyGroupStatus`, `policyRepairState` | None |
| `policyGroups` | Optional `id` |
| `createPolicyGroup` | `expectedRevision`, `name`, `strategy` (`select`, `fallback`, `url-test`), `members`, optional `selectedMemberId` |
| `updatePolicyGroup` | `expectedRevision`, `id`, optional `name`, `strategy`, `members`, `selectedMemberId`, `clearSelectedMember` |
| `deletePolicyGroup` | `expectedRevision`, `id`, optional `policyResolution` |
| `selectPolicyMember` | `expectedRevision`, `id`, `memberId`, optional `expectedLiveRevision`, `session`, `expectedGroupGeneration`, `requestId` |
| `checkPolicyGroup` | `id`, `session`, `expectedRevision`, `expectedGroupGeneration`; refuses `url` and `target` |
| `routingPolicy` | `id` |
| `updateRoutingPolicy` | `id`, `policy`, `expectedRevision` |
| `validateRoutingPolicy` | `id`, optional `policy` draft |
| `routingPolicyImpact` | `id`, or `mutation` (`deleteServer`, `hideServer`, `removeSubscription`, `deleteGroup`), or a list of `mutations` |
| `confirmRoutingTarget` | `confirmation` or `confirmations`, each with `locator`, `expectedRevision`, `candidateServer`, `candidateIdentityDigest` and `decision` (`acceptCandidate`, `replaceWith`, `block`) |
| `routingOverview` | `id`, or `profile` JSON text |
| `routingCheck` | `id` or `profile`, and `target` (host or IP) |
| `exportRoutingProfile` | `id`, optional `mode` (`export` or `preview`), `format` (`json` or `base64`), `acceptLoss`, `allowManagedSnapshot` |
| `configureAutomation` | `schemaVersion:1`, `enabled`, `policy` (`fixed`, `lowestLatency`, `orderedFallback`), `subscriptionID`, `nodeIDs`, `targets` (each with `id`, `url`, `expectedStatus`, `expectedBody`). Select a member node first. |
| `pingNode` | `nodeId`, `protocol`, `method`, `mode`, `timeout`, `url`, `expectedStatus`, `expectedBody`. An ICMP probe may stop and restore a system VPN. |
| `shareClient` | `id`, optional `subscription:true` |
| `exportCatalogBackup` | `password`; returns the encrypted backup in `data.text` and the subscriptions it left out in `data.excluded` |
| `restoreCatalogBackup` | `password`, `content`. Disconnect first: it answers `busy` until the connection is down. |
| `storageStatus`, `resetStorage` | None (see [Unreadable saved data](#unreadable-saved-data)) |
| `exportEvidence` | Optional `issueCodes` array; returns redacted diagnostics in `data.text` |
| `markRecording` | None. Recording builds only ([DIAGNOSTICS.md](DIAGNOSTICS.md)) |
| `exportRecording` | Recording builds only. `destination`: absolute path of a new ZIP. macOS ignores it and returns `path`. |
