# Headless control

`elarni-cli` controls Elarni on Linux, macOS and Windows. It ships next to the app
(inside `Elarni.app/Contents/MacOS` on macOS); from source, run
`dart run bin/elarni.dart`. Run it as the same user as the app.

## Usage

With the app running, commands work right away:

```sh
elarni-cli status
elarni-cli profiles
elarni-cli connect
elarni-cli disconnect
```

Without the app, `elarni-cli daemon` runs it without a window; stop it with
`elarni-cli shutdown` or Ctrl+C. It also stops when its terminal closes, on Linux and
macOS also with its SSH session, unless it was started there with `nohup`. On macOS and Windows,
`--app <path>` picks the app bundle. A Linux daemon needs no desktop session; see
[linux/HEADLESS.md](../linux/HEADLESS.md) for its keyring and boot service.
Linux and Windows daemons reconnect on the next start unless you ran `disconnect`.
They write what the window would show to stderr, one line each: `notice: <code>`
(for example `connection_stopped` or `scheduled_refresh_failed`), and
`state: <state>` when a notice, a connect or a catalog change leaves the connection
in a new state. `call readLogs` reads the core's log.

A daemon never checks for or installs updates; only the app's window does. Update
a server with its package: on Linux, `sudo apt install ./elarni_*_amd64.deb`.

```sh
elarni-cli import profile.txt          # - reads stdin
elarni-cli select <profile id or name>
elarni-cli probe <profile id or name>
elarni-cli settings [changes.json]     # read, or merge a partial object
elarni-cli refresh <subscription id> [challenge]
elarni-cli failover <primary> <backup>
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

Responses are JSON: `{"success":true,"data":{...}}` or
`{"success":false,"error":"code"}` (with optional allowlisted `diagnostics`,
`impact`, `approval`, or `budget` metadata when applicable); the exit status is 0 or 1.
Files and `-` (stdin) are read client-side by `elarni-cli`; local file paths
are never sent to the daemon and arbitrary path keys (`files`, `path`,
`filePath`, `destination` outside `exportRecording`, etc.) are rejected.
A daemon that cannot start prints the same form with its cause, for example
`storage_corrupt` (the saved catalog cannot be read; it is left untouched),
`keyring_unavailable` or `socket_unavailable`. Pass credentials in files or
stdin, not as arguments. A new subscription source returns `riskCodes`, the
`destinations` it downloads from and a `challenge`; review them, then
`refresh <id> <challenge>`. A geofile or list of a routing profile on a local
or plain-HTTP address fails with `approval_required` and an `approval` that
names the same; to approve it, repeat the refresh with that `approval`'s `url`
and `chain` as `approved`.

Daemons also emit policy repair notices on stderr (`notice: using_previous_config`,
`notice: policy_repair_pending`, `notice: policy_identity_changed`,
`notice: policy_reference_missing`, `notice: policy_assets_missing`) and
surface `usingPreviousConfig`, `runningSnapshotDiverged`, and `policyRepairCount`
in `state` / `status` and `call policyRepairState`.

### Routing policies, server groups and portable export

Reading a profile's private local policy (`routing policy <id>`) and exporting a
shareable portable Happ profile (`routing export <id>`) are strictly separate
operations:

- Mutating shortcuts (`groups create`, `groups update`, `groups delete`,
  `groups select`, `routing update-policy`) carry an `expectedRevision`
  (supplied in the JSON input or resolved from a fresh catalog read). Direct
  `call` mutations (`createPolicyGroup`, `updatePolicyGroup`,
  `deletePolicyGroup`, `selectPolicyMember`, `updateRoutingPolicy`,
  `confirmRoutingTarget`) require an explicit non-negative integer
  `expectedRevision` and fail closed with `policy_revision_conflict` (exit 1)
  when omitted or racing against a concurrent GUI edit.
- Policy group mutations (`createPolicyGroup`, `updatePolicyGroup`,
  `deletePolicyGroup`) remain gated behind the host release capability
  (`policyGroupsEnabled` in `policyCapabilities`) and fail closed with
  `policy_runtime_unsupported` without migrating a v1 catalog when disabled.
- Arbitrary local path keys (`path`, `filePath`, `localPath`, `geoipPath`,
  `geositePath`, `assetDirectory`, `assetsDir`, `configPath`, `sourcePath`,
  `outputPath`, `files`, `sites`, `networks`, nested `file`, and `destination`
  outside top-level `exportRecording`) are rejected recursively across all
  headless RPCs.
- Deleting an in-use group (`groups delete <id>`) or referenced server without
  an explicit `policyResolution` fails closed with `policy_group_in_use` (or
  `policy_reference_missing`) and returns the structured dependency preview in
  `impact`.
- Confirming changed server identities (`routing confirm-target <file|->`)
  binds `locator`, `candidateServer`, `candidateIdentityDigest`,
  `expectedRevision`, and `decision` (`acceptCandidate`, `replaceWith`, or
  `block`). Multi-item batches validate and commit atomically against one
  revision; stale confirmations and duplicate locators fail closed without
  partial persistence.
- `groups select <groupId> <memberId>` forwards live concurrency guards
  (`session`, `expectedRevision`, `expectedLiveRevision`,
  `expectedGroupGeneration`, `requestId`) when the group is active in a running
  session. `groups check <groupId>` forwards `session`, `expectedRevision`, and
  `expectedGroupGeneration` and never accepts caller-supplied `url` or `target`
  arguments. `groups status` surfaces `active`, `unknown`, `stale`,
  `usingPreviousConfig`, and `runningSnapshotDiverged`.
- `routing export <id>` never silently downgrades local bindings: when lossy
  projection or a managed snapshot is required, it returns `status: "consentRequired"`
  with the `loss` summary and no exported bytes. Explicit loss acceptance is
  only permitted via `elarni-cli call exportRoutingProfile -` with
  `{"id":"<id>","mode":"export","acceptLoss":true}` (and
  `"allowManagedSnapshot":true` if required). Unrepresentable profiles fail
  closed with `routing_export_not_representable` (exit 1).

### Unreadable saved data

A catalog that can never be read again (`storage_corrupt`: a damaged file, a
Windows profile whose keys changed, a reset Linux keyring) can be set aside. With
the app running, `elarni-cli call storageStatus` says why the catalog did not load
and whether it is `resettable`; `elarni-cli call resetStorage` then renames the
file to `catalog.unreadable-<UTC time>.enc` (Linux) or `.dpapi` (Windows) in the
same folder and starts with an empty catalog. On macOS it renames only what does
not open, each in its own folder: `subscriptions-v1.json` with its journal
`refresh-transaction-v1.json`, or `routing-v1.json`, to
`<name>.unreadable-<UTC time>.json`. What still reads stays: after a damaged
`routing-v1.json` the subscriptions are kept, and a change that was interrupted is
undone from its journal as on any start. Restore a backup or add the subscriptions
again afterward. A busy store, a file that cannot be read for another reason, a
locked keyring or a missing `secret-tool` is never reset.

On macOS and iOS these files are encrypted with a key that stays in the Keychain of
the device. A backup restored on another device has the files but not the key: the
app starts with an empty catalog and keeps the files as
`<name>.unreadable-<UTC time>.json`. A Keychain that cannot be read at the moment is
`storage_unavailable`, and the files stay as they are.

A daemon exits at start instead. Stop it, move the catalog out of its data folder,
then start it again:

- Linux: `catalog.enc` in `$XDG_DATA_HOME/Elarni`, by default
  `~/.local/share/Elarni` (`/var/lib/elarni/data/Elarni` for the root service).
  A damaged key item refuses even an empty catalog; remove it with
  `secret-tool clear application com.elarni.Elarni catalog <data folder>`, where
  the data folder is the one above, without a trailing slash.
- Windows: `catalog.dpapi` in `%LOCALAPPDATA%\Elarni`.

## Endpoint

| System | Default endpoint |
|---|---|
| Linux (root service) | `/run/elarni/control.sock` |
| Linux (user) | `$XDG_RUNTIME_DIR/elarni/control.sock` |
| macOS | `~/Library/Containers/com.elarni.mac/Data/.elarni/control.sock` |
| Windows | `%LOCALAPPDATA%\Elarni\control\endpoint.json` |

`--socket <path>` (or `ELARNI_CONTROL_SOCKET` for the app) changes it. Unix uses
a 0600 socket; Windows uses a loopback port with a random token readable only by
your user. Nothing listens on the network.

## Methods

`call` exposes the same operations as the app, with JSON object arguments.

| Methods | Arguments |
|---|---|
| `state`, `subscriptions`, `tunnelSettings`, `automationStatus`, `runtimeMetrics` | None |
| `routingProfiles` | None, or optional `id` to inspect a single routing profile. |
| `inboundCredentials` | None; returns the saved SOCKS/HTTP `username` and `password`, or `{}` |
| `readLogs` | Optional `after`, the last `seq` you read; returns the log `level` and the `entries` after it, each with its `seq`. Linux and Windows keep the last 1000 lines and return the newest `seq` as `last`. |
| `readConnections` | Optional `epoch`, `after`; returns recent routed connections with immutable dispatch-time ownership fields (`policyRevision`, `policyGroupLabel`, `policyMemberLabel`, `policyRuleLabel`, `policyServerLabel`, `policyLabelUnavailable`, plus `policyGroupName` on macOS). |
| `connect`, `disconnect`, `repairTunnel` | None |
| `systemInfo`, `routeTable` | None |
| `setLaunchAtLogin` | `enabled` (boolean); controls desktop login registration. Optional `hidden` (boolean) starts the app at login with only its tray icon (its menu bar item on macOS); without it the current choice stays. Returns what `systemInfo` does: `launchAtLoginStatus` and `launchHidden`. Not exposed by the Linux standalone service: manage it with systemd. |
| `importClientProfiles` | `content` (profile text or subscription URL); imports always use supplied text, without a picker/camera. |
| `addSubscription` | `url`; only a subscription link. A server's link, an HTTP proxy link (no path) or a routing link fails with `not_subscription_url`: import those with `importClientProfiles`. |
| `refreshSubscription` | `id`, optional `challenge`, `format` |
| `selectNode` | `id` |
| `setNodeFavorite` | `nodeId`, `favorite` (boolean) |
| `setNodeIPPreference` | `nodeId`, `preference` (`ipv4`, `ipv6`, or null for app default) |
| `selectProfileGroup` | `nodeId`, `group`, `choice` |
| `deleteNode` | `nodeId`, optional `expectedRevision`, `policyResolution` / `approvedImpact`; in-use deletions fail with a dependency `impact` preview. |
| `renameSubscription` | `id`, `name` (null restores its automatic name) |
| `deleteSubscription` | `id`, optional `expectedRevision`, `policyResolution` / `approvedImpact` |
| `updateSubscriptionFetchOptions` | `id`, `options` containing `fallbackHosts`, and optional `connectAddress`, `httpHost`, `fragmentLength`, `fragmentInterval`, `deviceData` (only `off`: send no device ID, system or model headers) |
| `updateTunnelSettings` | The fields of `tunnelSettings` to change; the others keep their saved values. The `settings` shortcut does the same. |
| `updateInboundCredentials` | `username`, `password` |
| `importRouting` | `content` (routing text) |
| `createRoutingProfile` | `content` (a routing profile); always adds one more local profile, under a free name when another has its name, and assigns none. Returns the routing snapshot with `createdId`. |
| `updateRoutingProfile` | `id`, `content` (routing text) |
| `duplicateRoutingProfile`, `deleteRoutingProfile`, `resetRoutingProfile` | `id` |
| `setRoutingProfileEnabled` | `id`, `enabled` (boolean) |
| `assignRoutingProfile` | `subscriptionId`, `profileId` (null removes the assignment) |
| `refreshRoutingGeofiles` | `id`, optional `file` (`geosite` or `geoip`), `approved` |
| `refreshManagedLists` | `id`, optional `sourceId`, `approved` |
| `policyCapabilities` | None; reports negotiated manifest, selection, reload, DNS, import capability versions, and `policyGroupsEnabled`. |
| `policyGroups` | None (list all groups with `revision`), or optional `id` (single group; fails with `policy_reference_missing` if absent). |
| `createPolicyGroup` | `expectedRevision` (required), `name`, `strategy` (`select`, `fallback`, `url-test`), `members`, optional `selectedMemberId` (or nested `group`); always generates a fresh unique group ID. |
| `updatePolicyGroup` | `expectedRevision` (required), `id`, optional `name`, `strategy`, `members`, `selectedMemberId`, `clearSelectedMember` (or nested `group`); fails with `policy_reference_missing` if `id` does not exist. |
| `deletePolicyGroup` | `expectedRevision` (required), `id`, optional `policyResolution` (`block`, `repair`, or `replaceWith`); fails with `policy_group_in_use` and `impact` when referenced without resolution. |
| `selectPolicyMember` | `expectedRevision` (required), `id`, `memberId`, optional `expectedLiveRevision`, `session`, `expectedGroupGeneration`, `requestId`. |
| `policyGroupStatus` | None; returns live session group status (`active`, `unknown`, `stale`, `usingPreviousConfig`, `runningSnapshotDiverged`, `groups`). |
| `checkPolicyGroup` | `id`, `session`, `expectedRevision`, `expectedGroupGeneration`; triggers a coalesced check on an automatic group. Rejects `url`, `target`, and any extra keys. |
| `policyRepairState` | None; reports pending identity confirmations, unavailable rules, blocked groups, `usingPreviousConfig`, and `runningSnapshotDiverged`. |
| `routingPolicy` | `id`; reads the profile's private local routing policy and catalog `revision`. |
| `updateRoutingPolicy` | `id`, `policy`, `expectedRevision`; validates and commits the profile's local policy atomically. |
| `validateRoutingPolicy` | `id`, optional `policy` draft; validates the draft or stored profile against catalog metadata and managed lists. |
| `routingPolicyImpact` | `id` (profile dependency preview), `mutation` (`deleteServer`, `hideServer`, `removeSubscription`, `deleteGroup`), or `mutations` (batch list). |
| `confirmRoutingTarget` | `confirmation` / `confirmations` (or flat confirmation object) with `locator`, `expectedRevision`, `candidateServer`, `candidateIdentityDigest`, `decision`. Rejects stale revisions. |
| `routingOverview` | `id` (catalog-resolved overview using stored trusted assets/snapshot) or `profile` JSON text. Arbitrary local path keys (`files`, `path`, etc.) are rejected. |
| `routingCheck` | `id` (or `profile`) and `target` host/IP. Arbitrary local path keys (`files`, `path`, etc.) are rejected. |
| `exportRoutingProfile` | `id`, optional `mode` (`export` or `preview`), `format` (`json` or `base64`), `acceptLoss` (boolean), `allowManagedSnapshot` (boolean). |
| `configureAutomation` | `schemaVersion:1`, `enabled`, `policy` (`fixed`, `lowestLatency`, `orderedFallback`), `subscriptionID`, `nodeIDs`, `targets`; each target has `id`, `url`, `expectedStatus`, `expectedBody`. Select a member node first. |
| `pingNode` | `nodeId`, `protocol`, `method`, `mode`, `timeout`, `url`, `expectedStatus`, `expectedBody`; same options as the GUI. An ICMP probe may stop and restore a system VPN. |
| `shareClient` | `id`, optional `subscription:true`; returns export text and QR data subject to provider restrictions. |
| `exportCatalogBackup` | `password`; returns encrypted backup in `data.text`, and in `data.excluded` the subscriptions it left out, each a `name` and a `reason`: `sharing_disabled` (the provider forbids backups) or `sharing_refresh_required` (never updated, so unknown). Fails with that reason only when nothing else is left to save. |
| `restoreCatalogBackup` | `password`, `content` (the encrypted text returned above). Disconnect before restoring: it answers `busy` until the connection is down. |
| `storageStatus` | None. `code` (why the catalog did not load; null once it loads) and `resettable`. |
| `resetStorage` | None. Only while `storageStatus` says `resettable`: sets the unreadable catalog aside and starts empty; returns `setAside`, `name` and `state`. |
| `exportEvidence` | Optional `issueCodes` array; returns redacted diagnostics directly. |
| `markRecording` | Recording builds only ([DIAGNOSTICS.md](DIAGNOSTICS.md)). None; notes "problem seen now" in the connection recording (setting `recordDiagnostics`). |
| `exportRecording` | Recording builds only. `destination`: absolute path of a new ZIP, written on the controller's host as the controller's user. macOS ignores it and returns `path`, a ZIP in the sandboxed app's temporary folder. |

Backups and diagnostics are returned in `data.text`; nothing opens a file dialog.

## Policy Error Codes

| Error class | Stable codes |
|---|---|
| Draft and identity | `policy_invalid`, `policy_reference_missing`, `policy_identity_changed`, `policy_target_chained`, `policy_target_ambiguous` |
| Groups | `policy_group_cycle`, `policy_group_empty`, `policy_group_in_use`, `policy_member_unavailable`, `policy_strategy_unsupported` |
| Activation | `policy_budget_exceeded`, `policy_assets_missing`, `policy_dns_conflict`, `policy_runtime_unsupported`, `connection_failed` |
| Concurrency and export | `policy_revision_conflict`, `policy_session_changed`, `routing_export_not_representable` |
