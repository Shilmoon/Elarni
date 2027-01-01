# Elarni patches

Upstream: github.com/XTLS/libXray at commit 80263da83e96b2972455b0a94b13ee1a10e51391, the revision
`third_party/modifications.json` names. The folder holds the Go packages the apps link and the
desktop helper program built on them. Upstream's workflows, README files, build scripts, the
`download_geo` program, the desktop socket controllers, `nodep/file.go`, `xray/ping_batch.go`,
`xray/validation.go` and the tests that go with them are not copied.
`third_party/modifications.json` lists the files changed or added here, and `docs/VENDORING.md` says
how to update the copy. Most files are new; "Elarni" in a comment marks a change or a new part. The
core itself is described in `Vendor/Xray-core/ELARNI_PATCHES.md`.

Paths are relative to this folder. `{a,b}` stands for either name, `*` for any part of a file name,
and a path that ends with `/` for the whole folder.

- [Building and dependencies](#building-and-dependencies)
- [Import and share formats](#import-and-share-formats)
- [Subscriptions and fetching](#subscriptions-and-fetching)
- [Provider policy](#provider-policy)
- [Config preparation and building](#config-preparation-and-building)
- [Running, reload and failover](#running-reload-and-failover)
- [Probes](#probes)
- [Backups and catalog](#backups-and-catalog)
- [Updates](#updates)
- [FFI and mobile bindings](#ffi-and-mobile-bindings)
- [elarni-core, all platforms](#elarni-core-all-platforms)
- [elarni-core on Windows](#elarni-core-on-windows)
- [elarni-core on Linux](#elarni-core-on-linux)
- [elarni-core on macOS](#elarni-core-on-macos)
- [Tests and tooling](#tests-and-tooling)

## Building and dependencies

- `go.mod`, `go.sum`: dependency security updates, a newer Go, and the modules the new parts need:
  the official INCY codec, sing-quic for TUIC, gozxing for QR codes, netlink and the Windows
  WireGuard bindings.
- `go.mod`, `go.sum`: `github.com/gorilla/websocket` carries the pin of `Vendor/Xray-core/go.mod`
  (v1.5.4-0.20240701034025-d67f41855da4) for GO-2026-6278, which no tagged release fixes. Keep it
  when `go.mod` is synced with upstream; the Xray-core document says what else the pin brings.
- `share/elarni_integration_bridge.go`: links the Rust library into the integration tests. On macOS
  the library comes from `CGO_LDFLAGS`, because Go 1.27.4 and later refuse a static library with LTO
  sections that a `#cgo LDFLAGS` line names.

## Import and share formats

- `share/{client_profiles,parse_share,xray_json,transport_build}.go`: import is strict and complete.
  A profile keeps every setting of its source or is refused, and a list names the members it
  skipped. Messages a provider sends as servers ("10GB left") become notices, not servers. A profile
  records whether the app made up its name and whether its DNS would ask the system resolver. The
  protocol and transport settings that 3x-ui writes are preserved, mKCP's `mtu` and `tti` included.
  IPv6 server addresses are stored without brackets, and a `sendThrough` that holds a bind address
  is not taken for the server's name. Test: `share/client_import_test.go`,
  `share/client_compatibility_test.go`, `share/fuzz_test.go` with the seeds in
  `share/testdata/fuzz/`.
- `share/parse_share.go`: base64 feeds import when their text starts with a BOM, or when they are
  unpadded and wrapped into lines. Test: `share/client_compatibility_test.go`.
- `share/client_input.go`: one reader normalizes what a user pastes, scans or opens and says whether
  it is a subscription or a link, so every app follows the same answer. It reads INCY links with the
  official crypt1 codec and keeps their provider's sharing restrictions. The Rust reader in
  elarni-domain must match the cases of the shared corpus. Test: `share/client_input_cases_test.go`
  with `share/testdata/client_input_cases.json`.
- `share/client_qr.go`: QR codes are encoded locally, and decoded from an image or a camera frame
  within size limits. Exported monochrome codes are read without perspective detection, because some
  QR masks confuse the finder scan meant for photographs. Test: `share/client_qr_test.go`.
- `share/{clash_meta,clash_profiles}.go`: Clash files import with their proxy groups, rules and
  global mode (in any letter case) as compatible Xray profiles, and a proxy the core refuses is
  skipped instead of failing the file. The whole YAML tree is checked before it is decoded: the
  alias walk charges queued nodes against its budget, so self-referencing anchors cannot exhaust
  memory. Test: `share/client_import_test.go`, `share/client_profile_traffic_test.go`.
- `share/clash_meta.go`: `ws-opts` read the Host header in any case, so it becomes the TLS SNI as in
  Mihomo. Mihomo's simple-obfs HTTP mode maps as it does from a link.
- `share/{clash_meta,hysteria_mask}.go`: Clash Hysteria2 `up`, `down` and `hop-interval` follow
  Mihomo: a bare number is Mbps, B is bytes, prefixes are decimal, a rate that cannot be parsed is
  ignored, and hop ranges N-M have a floor of 5 s. Links and Clash files share one builder for
  bandwidth, port hopping, salamander and gecko masks; packet sizes a source leaves out are
  Hysteria's defaults. Test: `share/client_compatibility_test.go`, `share/generate_share_test.go`.
- `share/vmess.go`: v2rayN VMess QR codes keep the gRPC authority from `host` and the certificate
  policy of `insecure`, `vcn` and `pcs`. The forms other panels write for the insecure flag and for
  REALITY are read too. An `fm` that asks for XDNS is refused, because it would import as a plain
  mKCP server. Test: `share/client_compatibility_test.go`.
- `share/stream.go`: a fingerprint named with its browser version ("chrome_120") stands for that
  browser's preset, since Xray does not know the versioned name. The certificate pin and ECH
  spellings that links use are read. Test: `share/client_compatibility_test.go`.
- `share/wireguard_profile.go`: WireGuard and AmneziaWG configuration files import and export, with
  repeated Address, DNS and AllowedIPs lines added up as wg-quick and wg do, v2rayN's reserved bytes
  (1,2,3) in links and configurations, and an IPv6 endpoint without brackets as 3x-ui writes it.
  Test: `share/wireguard_profile_test.go`.
- `share/{tuic,generate_share,catalog_backup}.go`: TUIC v5 has a strict import, share and backup
  contract: an option the client cannot carry is refused, never dropped. The aliases that NekoBox,
  v2rayN, sing-box and Clash write are read. Test: `share/tuic_test.go`,
  `share/tuic_traffic_test.go`.
- `share/{shadowquic,clash_meta,generate_share}.go`: ShadowQUIC servers import from `sq://` links
  and Clash proxies and are shared as links. What the source leaves out stays out, so the ShadowQUIC
  client's own default holds. A server that sets what a link has no parameter for is shared as its
  profile. Test: `share/shadowquic_test.go`.
- `share/generate_share.go`: sharing is lossless. A link is written only when it carries the whole
  server; otherwise the full profile is shared, as for a server with `multiplex` settings. A server
  nested in `vnext` or `servers` is read with the core's own `FlattenLegacy`. Test:
  `share/generate_share_test.go`.
- `share/xray_json.go`: an imported server keeps the settings keys it always had, whatever fields
  Xray adds or drops (`convertJsonToRawMessage`), because the app recognizes a server after a
  refresh and in a routing policy by all of its JSON. Test: `share/client_import_test.go`.
- `share/{xdns_link,parse_share,generate_share,transport_build}.go`: share links keep a FinalMask
  exactly or are refused, and the bounded VLESS form of an XDNS server converts to a profile and
  back. Test: `share/link_finalmask_test.go`, `share/xdns_link_test.go`.
- `share/validate_outbound.go`: servers, rules, noises and `firewall` entries that provider JSON
  leaves null make a profile invalid before Xray's builders read them (`hasNullEntry`): Go cannot
  always recover from a nil dereference on Windows (golang/go#81238), so the recover is only the
  last resort. Test: `share/client_compatibility_test.go`, `share/fuzz_test.go`. A VLESS or Trojan
  server without encryption at a public address, which Xray refuses, has an error of its own
  (`ErrUnencryptedServer`) so the app can name the cause. Test: `cmd/elarni-core/main_test.go`,
  `invoke_test.go`.
- `share/compose_server.go`: New server composes the share link of one server typed field by field,
  so it is stored and edited like an imported one. Advanced text is accepted only when importing it
  adds exactly one server with no subscription, routing directive or skipped line. The request is
  `composeServer` in `invoke.go` and the helper program. Test: `share/compose_server_test.go` with
  `share/testdata/compose_server_cases.json`.
- `share/client_profiles.go`: a Telegram proxy link is validated and handed to Telegram, never
  imported as a server. Test: `share/client_compatibility_test.go`.
- `share/client_profiles.go`, `cmd/elarni-core/main.go`: a refused import keeps a fixed `clash` or
  `wireguard` category beside `unsupported_profile`. Test:
  `cmd/elarni-core/platform_darwin_test.go`.

## Subscriptions and fetching

- `share/subscription_fetch.go`, `subscription_fetch.go`, `cmd/elarni-core/fetch.go`: all apps use
  one bounded subscription download. It pins the addresses it resolved, asks for approval before
  private or cleartext addresses and other origins, tries the fallback addresses in order, still
  verifies TLS when it connects to another address or sends another Host header (fronting), can
  fragment the ClientHello, and can be cancelled on the desktop. A stored copy's ETag and
  Last-Modified are sent, so an unchanged feed is not downloaded again. When a core runs, fetches go
  through its loopback SOCKS inbound, because Android excludes the app's own sockets from its VPN.
  Test: `share/subscription_fetch_test.go`, `subscription_fetch_test.go`,
  `cmd/elarni-core/fetch_test.go`.
- `share/subscription_fetch.go`, `cmd/elarni-core/fetch.go`: the User-Agent of a subscription
  request carries the app version. Test: `cmd/elarni-core/fetch_test.go` compares it with
  `pubspec.yaml`.
- `share/subscription_fetch.go`: a host in other letters is looked up by its network form (xn--),
  which HTTP and TLS already used, so DNS is asked about the host that is contacted and that the
  question before an import names. Test: `share/import_question_cases_test.go` with
  `share/testdata/import_question_cases.json`, which also holds what the importer reads from each
  link to elarni-domain's question.
- `share/subscription_account.go`: a 3x-ui account page served as JSON is read, and a link to that
  page is followed to the feed it names. Only the links on an approved origin count.
- `share/provider_reply.go`: what a provider says beside its servers (title, banner, traffic, backup
  and new addresses, routing links, a wish to hide the URL) is read once for every app, from headers
  and body directives. Test: `share/provider_reply_test.go` with
  `share/testdata/provider_reply_cases.json`.
- `share/client_input.go`: `SubscriptionMigrationURL` resolves a provider's hint about a new domain
  without a fetch. A change of host only keeps the path, token, scheme and port.

## Provider policy

- `share/client_policy.go`: decides what an imported profile may do. JSON is read as a token stream,
  so duplicate keys (also when they differ only in case or Unicode folding) are refused before one
  can overwrite another. Values of the form `env:NAME`, file paths and settings outside the
  allowlists are refused, and `ValidateClientFileAccess` checks again right before a core is built
  from raw text. Test: `share/client_policy_parity_test.go`, `share/client_import_test.go`,
  `share/r2_security_test.go`.
- `share/provider_policy_lists.json`, `share/client_policy.go`: the allowlists and the `env:` fields
  are embedded from this one file, which the Rust crate `elarni-domain` reads as well. A shared
  corpus pins both readers, and tests of `ValidateClientFileAccess` and `WindowsTunnelConfig` check
  the execution boundary apart from it. Test: `share/client_policy_parity_test.go` with
  `share/testdata/provider_policy_cases.json`.
- `share/{provider_reserve,provider_reply,client_profiles,subscription_fetch}.go`: a provider's
  reserve policy names the ordinary servers of its automatic entry and the metered reserve ones. It
  comes as the `Elarni-Reserve` header or one `#elarni-reserve:` feed line with unpadded base64url
  JSON `{v:1, primary, reserve}`. It is read once, from the final HTTPS response of a subscription
  feed, never from cleartext, a redirect or another download, and resolved against the provider's
  own server names into feed positions. The whole policy is refused when it is ambiguous, malformed,
  non-canonical or oversized, or when it names a generated, duplicate, unsupported or same-endpoint
  server, or one whose endpoints cannot be read. IP addresses are compared in canonical form,
  WireGuard and AmneziaWG servers by peer endpoint. Test: `share/provider_reserve_test.go`.
- `share/provider_per_app.go`: Happ's `per-app-proxy` parameters for the platform the core runs on, as
  one offer (mode, names, whether they replace the user's list). Only plain names are read, never a
  path or Elarni's rule syntax, and iOS gets none. The apps show the offer and never apply it
  themselves. Test: `share/provider_per_app_test.go`.
- `share/xdns_policy.go`: a closed grammar for one XDNS provider profile. Neither import nor the
  running core reaches it yet; every entry point still refuses the mask outside the bounded link
  form. elarni-domain returns the same refusal categories, pinned by a shared corpus. Test:
  `share/xdns_policy_test.go` with `share/testdata/{xdns_cases,xdns_capacity_cases}.json`.
  Synthetic panel templates replay XDNS feeds through import and the provider reply while the app
  still refuses them. Test: `share/xdns_panels_test.go` with `share/testdata/xdns_panels.json`.
- `share/doh_spelling_test.go`: every spelling of a DNS over HTTPS address that a saved setting may
  hold makes the core ask the server the user meant, through the rule that keeps it in the VPN.
- `share/closed_json.go`: strict reading of closed requests, without unknown, repeated or missing
  fields. Test: `share/closed_json_test.go`.
- `share/{clash_profiles,client_profiles,client_policy}.go`: automatic groups of a Clash or Mihomo
  subscription are imported as server groups when the app asks for them. Nothing in the feed can ask
  for it (`share/provider_reply.go`). Test:
  `share/{client_import,client_policy_parity,r2_security}_test.go`.

## Config preparation and building

- `geo/{assets,assets_unix,assets_other}.go`, `cmd/elarni-core/assets.go`, `invoke.go`: geodata
  files are prepared and retired as immutable revisions, so a failed download never damages the
  files in use. The requests are `prepareRoutingAssets` and `retireRoutingAssets`. Paths stay inside
  their root, symlinks are refused, directories are synced, and cancellation is checked between
  steps. Unchanged originals are hard-linked and an identical revision is reused. Test:
  `geo/assets_test.go`, `geo/assets_unix_test.go`, `cmd/elarni-core/assets_test.go`.
- `geo/assets.go`: every downloaded file gets a `.source.json` with its URL, and an original whose
  URL no longer matches is discarded. Test: `geo/assets_test.go`.
- `geo/{count,reduce}.go`: geodata is read one record at a time instead of as a whole list, which
  held about eight times the file size, and a downloaded original may be far larger than the core's
  limit. The size of a record is capped before memory is allocated for it. `Reduce` keeps only the
  records the rules name and reports missing codes, with status names (`reductionStatus`) that are
  the same on every platform. Test: `geo/reduce_test.go`.
- `share/windows_tun_config.go`: `WindowsTunnelConfig` checks a tunnel configuration again inside
  the elevated process, independent of the app that sent it, and sets the desktop tunnel's own
  addresses. They come from a documentation range, because Tailscale uses 100.64.0.0/10 and LANs and
  Docker use the private ranges. Test: `share/windows_tun_config_test.go`.
- `share/windows_tun_config.go`: the SOCKS and HTTP listeners of the desktop tunnel take a user name
  and password, and one that listens on every interface must have them. Test:
  `share/windows_tun_config_test.go`.
- `share/windows_tun_config.go`: the Windows TUN has an MTU of 9000, which means six times fewer
  packets through Wintun and Windows' TCP per megabyte. The app's own sockets bypass the TUN, so the
  MTU of the real path is unchanged.
- `share/windows_tun_config.go`: IPv6 is checked (`checkIPv6`) when the compiled DNS outbound does
  it. Test: `share/windows_tun_config_test.go`.
- `share/windows_tun_config.go`: the TUN's DNS outbound forwards query types other than A and AAAA
  to the profile's first IP resolver along the profile's DNS route instead of answering them empty.
  HTTPS and SVCB queries are the exception. Test: `share/windows_tun_config_test.go`.
- `share/windows_routes.go`: `WindowsRoutes` subtracts exclusions from the user's routes first,
  rejects routes that become empty by it, derives IPv6 routing from what remains, and always
  protects the ranges of FakeDNS and the desktop tunnel's DNS. Each included prefix stays its own
  route instead of merging into a covering one, so a host listed beside a default route still
  outranks a longer physical route. Test: `share/windows_routes_test.go`.

## Running, reload and failover

- `xray/xray.go`: `GetXrayState` takes a core whose TUN inbound stopped reading by itself as not
  running, so the Linux and Windows workers, the Android tick and the Apple provider end or restart
  it. A late failure of a stopped core leaves the one that replaced it running. Test:
  `xray/xray_test.go`, `xray/listener_test.go`.
- `xray/xray.go`: runtime metrics are bounded and read the heap from `runtime/metrics`, which does
  not stop the world as `ReadMemStats` did every second. Test: `xray/xray_test.go`,
  `cmd/elarni-core/metrics_test.go`.
- `xray/xray.go`, `cmd/elarni-core/main.go`: the metrics add an `xdns` object of numbers, the counts
  of the running core's XDNS handlers, and leave it out without one. The helper sends them along
  with other changes, never in a frame of their own. Test: `xray/xdns_metrics_test.go`.
- `xray/{logs,xray,reload,failover,switch}.go`: an error of a core that does not load, start or
  reload starts with its code, and its cause goes through the redaction of the logs. Test:
  `xray/logs_test.go`.
- `xray/switch.go`, `xray/xray.go`: `SwitchXrayFromJSON` replaces the running core by a new one in
  the same process over the TUN device it holds, so the desktop changes servers without a gap in
  which apps' traffic leaves outside the tunnel. The new core takes over the FakeDNS tables and the
  QUIC names. It refuses with `ErrRestartNeeded`, the running core untouched, when no healthy core
  runs, the per-app gate differs or the configuration does not load, and ends the tunnel when the
  new core fails. A core whose start fails forgets its system dialer. Test:
  `xray/{switch,switch_tun,switch_tun_linux,switch_tun_windows}_test.go`.
- `xray/procs.go`: macOS runs the core on two Ps and Windows on up to four unless `GOMAXPROCS` is
  set. On macOS this cut the CPU per GB of WireGuard and Hysteria2 by more than half, because idle
  Ps spun for each packet's handoff. On Windows two Ps limited TUN transfers over several streams,
  and four let them scale.
- `xray/listener.go`, `invoke.go`: `SetCoreListener` tells the host, on a goroutine of its own, that
  the running core changed by itself: its inbound failed, or the failover selector's server in use
  or exhausted state changed. The apps asked every 2 s before, which kept an idle phone awake; now
  they read `getXrayState` and `readFailover` when told. Test: `xray/listener_test.go`.
- `xray/logs.go`: the core's log lines go into a bounded ring in memory and are redacted as they are
  recorded, so no reader ever holds a key, host or address. The tap tells the core its level, so
  lines below it are not built. Test: `xray/logs_test.go`.
- `xray/connections.go`: recent connections for the connections view, read by sequence number so a
  reader gets only what changed. Test: `connections_test.go`, `connections_children_test.go`,
  `connections_identity_linux_test.go`.
- `xray/reload.go`: a change of per-app routing is taken by the running core without a restart when
  only routing rules and their outbounds changed; a restart cut every connection for about two
  seconds. A reload that changes the per-app rules ends the open connections whose decision changes,
  so their apps reconnect by the new rule, and one that leaves the rules as they were asks no open
  connection again. One that changes ordinary rules ends every open connection whose route changes, with server groups
  too (`endMoved`). `ReloadRouting` refuses a core whose TUN inbound stopped. Test:
  `xray/reload_test.go`, `xray/reload_moved_test.go`, `xray/reload_rules_test.go`.
- `xray/{failover,reload}.go`: a restore or a reload first builds every outbound it adds or restores
  and then publishes them in one `ReplaceHandlers` step through `Router.ReloadPublishing`. A reserve
  policy that does not run leaves a reserve only for an ordinary server the core holds open. Test:
  `xray/reload_test.go`, `xray/failover_reserve_guard_test.go`.
- `xray/failover.go`, `cmd/elarni-core/failover.go`: the running core keeps the backup servers as
  outbounds and moves new connections by itself when the server in use dies. Before, the apps
  restarted the core about 50 s after the first failed check, which cut every connection. The
  selector judges a server by its own traffic, confirms with a probe, and finds servers that freeze
  larger downloads with a transfer check. Test: `xray/failover_test.go`,
  `cmd/elarni-core/failover_test.go`.
- `xray/failover.go`: a round asks the next backup when the last one asked has not answered for
  0.7 s, and lets the probes under way go on: each dead backup cost a whole probe, 4 s. The probe
  scheduler's limits and spacing hold. A metered reserve and an XDNS server wait until every server
  before them failed, and nothing starts beside them. The servers that failed lately wait until all
  the others failed; among themselves they are asked 0.7 s apart like any backup. Where the
  scheduler has no room, first pages go before second ones, and every other server but a reserve or
  an XDNS server begins with another page. Test: `xray/failover_round_test.go`.
- `xray/probe_scheduler.go`: a dial whose context outlived its probe, whose slot is released, goes
  on uncounted. An outbound that keeps the context of its first flow for its later sockets
  (WireGuard, TUIC, port hopping, the XDNS resolvers) was refused every one of them when that flow
  was a probe's. A late dial of the probe itself, and one that waited as the slot was released, are
  refused as before. Test:
  `xray/probe_carrier_test.go`, `xray/probe_scheduler_test.go`.
- `xray/failover.go`: a server in use whose confirming probe failed, but that was heard meanwhile
  (`session.ProbeHeard`), is asked once more before a round. On a slow line that loses packets one
  probe may miss its limit, and a round now finds a backup in 2 s. Test:
  `xray/failover_slow_line_test.go`.
- `xray/failover.go`: while no server answers, a retry that has no other server to ask asks one
  backup that only failed a probe, the one asked longest ago. A failed early request keeps the time
  of the backup's failure, and so its next regular turn. Test: `xray/failover_test.go`.
- `xray/failover.go`: the cleanup of a failed server the traffic left ends its unfinished dials past
  the stall limit too. Test: `xray/failover_dials_test.go`.
- `xray/{failover,reload,xray}.go`: the selector applies what a check found under `routingCommitMu`,
  wholly before or after a routing reload. An XDNS member passes only on a 2xx answer read to its
  end, its fetches are never hedged, and a check of it that a reload outlived says nothing. A reload
  may not remove a running selector's XDNS member. Test: `xray/failover_test.go`,
  `xray/reload_test.go`.
- `xray/failover.go`: a provider's reserve (`FailoverSpec.reserve`) with strict targets: status 204,
  HTTPS, verified certificates, no redirects. The selector qualifies the first server at the start
  and the host waits for that verdict (`FailoverStartWorks`); the start fails when no server works.
  It asks every ordinary server before a reserve and moves between the two kinds only after a
  transfer that passed. From a reserve it checks one ordinary server at a time beside its loop
  (after 30, 60, then 180 s, at once on a network change) and moves new connections back after two
  checks in a row and a transfer. A check that a network change, a round or a stop made stale is
  discarded. A group with a server left out drops its reserve. Test:
  `xray/failover_reserve_test.go`, `xray/failover_reserve_proxy_test.go`,
  `xray/failover_reserve_guard_test.go`.
- `xray/{failover,reload}.go`, `cmd/elarni-core/{failover,main,vpn_linux,vpn_windows}.go`,
  `invoke.go`: a policy member whose name had no address at the start stays in the group as missing
  (`FailoverSpec.missing`). The selector starts on the first ordinary member with an address, or on
  a qualified reserve when none has one, asks the host to look the names up again (30, 60, then 180
  s, at once on a network change), and takes the prepared outbound in place of the closed one
  without a restart: by `restoreFailover`, by a reload that opens only missing members, or over the
  input of a running local proxy core. A start whose verdict does not come within its budget fails.
  Test: `xray/reserve_prepared_test.go`, `xray/failover_reserve_test.go`,
  `cmd/elarni-core/failover_test.go`.
- `xray/failover.go`, `cmd/elarni-core/socket_path.go`: a path loss that a desktop watcher sees
  reaches the selector at once (`FailoverPathLost`). It voids the pending checks and the restore
  token, checks again after the settled network change, and refuses a commit once the core's path
  generation moved before its listener ran. Test: `xray/failover_reserve_guard_test.go`,
  `cmd/elarni-core/socket_path_test.go`.
- `xray/rule_sets.go`: a configuration may carry the routing and DNS of each backup server under
  `elarniRuleSets`, so a backup with other rules can take over without a restart. The core installs
  them before it starts. Test:
  `xray/{rule_sets,rule_sets_compiled,rule_sets_path,rule_sets_release}_test.go`.
- `xray/{opened,opened_listening_linux,opened_listening_other}.go`, `cmd/elarni-core/opened.go`:
  after the tunnel is up, connections opened outside it are reset, so their programs reconnect
  through it; the connections view lists them and those the system would not reset. This holds on
  Windows and, while a per-app gate is on (`xray.HasPerAppGate`) and the kernel lets the core reset
  another program's TCP connection, on Linux. There a connection the host accepted is left alone:
  one on a port a socket listens on, or on a local port outside `ip_local_port_range`. A connection
  whose program is not found, or that could not be reset, goes into the tunnel and is counted as
  reset. Test: `xray/opened_test.go`, `cmd/elarni-core/opened_test.go`.
- `process_rules{,_darwin,_other,_windows}.go`: the per-app editor asks which rules match running
  programs and why a rule may match nothing. It counts rules through links as routing matches them,
  reports a link that leads nowhere as missing, warns of a link only where routing does not follow
  it, and reports the Xcode command shims of macOS (an `__xcrun_shim` section in `__DATA`) as
  launchers. Test: `process_rules_test.go`, `cmd/elarni-core/process_rules_test.go`.
- `xray/policy.go`, `xray/{reload,rule_sets,switch,xray,failover}.go`: a tunnel may bring a
  `PolicyManifest`: the outbounds of the rules' own servers and the groups with their members. It is
  read strictly, checked against the configuration and installed with it in one step, for each rule
  set. The outbound that a closed rule leads to has to block everything: a blackhole, which Xray
  builds as a freedom outbound whose firewall blocks (`blocksAll`); the failover restores no server
  to one. Hosts read the state of the groups by number, never by tag or address, and may pick
  another server of a group live. `getXrayState` says which of this the build supports, by the stage
  it was built with. Test: `xray/{policy,policy_reasons,reload}_test.go`, `invoke_policy_test.go`.
- `xray/policy_command.go`: every host sends the live commands for groups and checks through this
  one function.
- `xray/policy_fallback.go`, `xray/policy_latency.go`: groups that choose by themselves, the first
  server that works in the user's order or the fastest one. They judge a server by the traffic of
  the group and confirm with a check. Test: `xray/policy_{fallback,latency}_test.go`.

## Probes

- `xray/probe.go`, `probe_assets_{android,other}.go`: JSON probes run in parallel, each with a core
  of its own. Starting one and loading its assets is serialized (`WithAssetScope`), because building
  a configuration uses environment and asset readers of the whole process. A probe core that does
  not close in time is kept in quarantine until it does. Results hold only a stage and a status,
  never an endpoint. DNS controls belong to one probe. On Android the readers of the running core
  are restored before the requests run. A probe that was cancelled or ran out of time reports that,
  not the connection the core closed then. Test: `xray/probe_test.go`,
  `probe_assets_android_test.go`.
- `probe_assets_android.go`, `android_data.go`, `invoke.go`: a probe holds the geofiles of its route
  from before it waits for its start until 6 s after it ends, so a batch reads them and builds their
  matchers once instead of once for each server while the timeouts run. Routes with equal geofiles
  share them. Test: `probe_assets_android_test.go`.
- `invoke.go`, `invoke_model.go`: probes are registered before they are dispatched, so a cancel
  cannot race a future start, and an enclosing deadline bounds each one. At most 96 are registered at
  a time: 32 that hold a place of a server test, and those still waiting for a server that does not
  answer. Test: `invoke_test.go`.
- `xray/ping.go`, `nodep/measure.go`: probes go through the running core's routing or the active
  packet path, the way app traffic goes, and expect an exact HTTP response. A failed DNS lookup on
  the packet path is an error of its own. Test: `nodep/measure_test.go`, `invoke_test.go`.
- `xray/ping.go`, `share/xdns_policy.go`, `invoke.go`: a check through the running core may name the
  outbound it is forced through (`outboundTag`), and `getXrayState` says that the core supports it.
  A core with an XDNS outbound refuses a check that names none. A check with a tag is stale when it
  outlives a reload, stop or restart of the core, and reports a transport failure by its kind. Test:
  `xray/ping_test.go`.
- `nodep/measure.go`, `xray/{ping,probe}.go`, `invoke.go`: a probe may take 1 to 5 samples over one
  kept connection after a warm-up request, for probe cores, the packet path and the running core.
  The reply has the delays and their median, or only the samples the connection carried when the
  target closes it. Each request keeps the probe's timeout, the whole probe gets the timeout times
  the samples plus one, and a body is read to its end (up to 64 KiB) so the connection is reused.
  Test: `ping_samples_test.go`, `nodep/measure_test.go`.
- `nodep/measure.go`: double mode waits 500 ms before its second dial, so a server test makes fewer
  handshakes in a row; two within milliseconds are a burst that a censor's rule can count. Test:
  `nodep/measure_test.go`.
- `nodep/transfer.go`, `xray/ping.go`: a transfer check downloads through a server and says ok,
  stalled or inconclusive. It finds servers that answer small probes while larger downloads hang.
  Test: `transfer_test.go`.
- `xray/probe_scheduler.go`, `xray/{ping,failover}.go`, `nodep/transfer.go`: one scheduler starts
  all checks of servers that the running core or the app makes. It keeps 500 ms between two checks
  that share a server address, limits how many run, answers equal checks with one result, and never
  counts a check that waited or was cancelled as a failure. Test: `xray/probe_scheduler_test.go`,
  `xray/ping_test.go`.

## Backups and catalog

- `share/catalog_backup.go`: password-encrypted portable backups of the catalog, validated by one
  shared reader. System credentials, source approvals, runtime state and downloaded assets are never
  part of one. Test: `share/catalog_backup_test.go`.
- `cmd/elarni-core/catalog_envelope.go`: Windows and Linux share the catalog envelope: bounded
  reading, checks of the save payload, the comparison of revisions, clearing the plain text from
  memory, and a durable replacement through a temporary file. A catalog may take 32 MiB, 16,384
  servers of 2 KiB; only `saveCatalog` and the reply to `loadCatalog` may pass the 16 MiB of a
  message, and a larger catalog is refused with `catalog_limit`. Test:
  `cmd/elarni-core/catalog_envelope_test.go`.
- `cmd/elarni-core/catalog_aside.go`: a stored catalog that cannot be decrypted or parsed, or that
  the app rejects, is set aside under a free name instead of being overwritten. A busy store or a
  locked keyring keeps its error, since a later read may work. Test:
  `cmd/elarni-core/catalog_aside_test.go`.
- `cmd/elarni-core/{main,platform_windows}.go`: the Windows catalog is encrypted, and the process
  that holds the catalog lease serves `loadCatalog` and `saveCatalog` for its owner. Test:
  `cmd/elarni-core/catalog_windows_test.go`.
- `share/catalog_backup.go`, `share/testdata/backup_v2.sealed.json`: format 2, for apps with server
  groups on, also holds rules and groups. The domain library checks it; the core checks that it can
  import every server. Format 1 is still read. Test: `share/catalog_backup_test.go`.

## Updates

- `update/{update,download,feed}.go`: decides whether a downloaded release may replace this build. A
  release publishes `SHA256SUMS` and its Ed25519 signature. The installers run with more rights than
  the app that downloaded the files, so they trust only what this package verified: the signature,
  the digest, and that the version in the signed package name is newer. `ParseFeed` and `Check`
  share the strict X.Y.Z parser and the limit of 200 assets with `Select` and `Download`, and
  `Permanent` marks a refusal that asking again would not change. Test:
  `update/{update,download,feed}_test.go` with `update/testdata/feed_cases.json`.
- `update/{source_unix,source_windows}.go`: a downloaded file is opened without following a link
  that the user could have placed in its path. Test: `update/{update_unix,update_windows}_test.go`.
- `share/{update_download,subscription_fetch}.go`, `subscription_fetch.go`: the update feed is
  fetched over HTTPS only, with the User-Agent Elarni, without X-HWID, and with the pinning of
  private addresses and redirects that subscriptions have (`share.CheckUpdate`). Test:
  `share/update_download_test.go`.
- `subscription_fetch.go`, `invoke.go`, `invoke_model.go`: `checkUpdate` is a prepared, cancellable
  fetch in the FFI. `downloadUpdate` returns a permanent refusal (`update.Permanent` or
  `approval_required`) as a success with a `refused` code and keeps transient failures as errors, so
  the app can tell them apart. Test: `subscription_fetch_test.go`.
- `cmd/elarni-core/update.go`: in the helper program `checkUpdate` comes before the gate for builds
  that replace themselves, `downloadUpdate` reports refusals the same way, `updateStatus` reports a
  failed install only when its version is newer than the running one and discards stale markers, and
  `discardUpdate` clears staged packages and failure markers. The installer copies the files to a
  place only it can write and verifies the copies before it runs anything. Test:
  `cmd/elarni-core/update_test.go`.
- `cmd/elarni-core/update_{linux,windows,other}.go`: a Debian package updates with the
  administrator's password, an AppImage is replaced by its user, and an MSI installation updates in
  three processes, none of which runs from the folder the MSI replaces. macOS has no published
  package, so nothing replaces itself there. apt-get waits up to two minutes for the dpkg lock. When
  another installation is still running, the answer is `update_busy` and the download stays for the
  next try. Test: `cmd/elarni-core/{update_linux,update_windows}_test.go`.
- `cmd/elarni-sign-update/`: signs a release's `SHA256SUMS` on the release machine
  (`docs/RELEASING.md`) and never overwrites a key. Test: `cmd/elarni-sign-update/main_test.go`.

## FFI and mobile bindings

- `invoke.go`, `invoke_model.go`: the requests of the apps. Each has a typed payload and a size
  limit, a panic becomes an error reply, and a broken move hint does not lose the servers imported
  beside it. Test: `invoke_test.go`, `invoke_recording_test.go`.
- `cgo_bridge/main.go`: exports `CGoSetCoreListener(core_listener)` to the Apple C bridge; NULL
  removes the listener.
- `android_wrapper.go`: the Android binding. `SetTunFD` duplicates the descriptor that VpnService
  owns, and -1 releases a duplicate the core did not take. `SetAndroidSocketController` installs one
  required hook, so a socket that VpnService does not protect ends the dial instead of leaving
  unprotected. `SetAndroidProtectDirectory` names the private directory where the ShadowQUIC client
  asks for the same. `SetCoreListener(CoreListener)` is the listener of `xray/listener.go`. Test:
  `android_socket_test.go`.
- `android_data.go`: serves the geodata of a revision directory to the core on Android, and decodes
  QR codes from images and camera frames with the shared decoder. Test:
  `probe_assets_android_test.go`.
- `controller/controller_android.go`: nil unregisters the process finder. The SDK version is unused,
  because the app's minSdk is 30, where `getConnectionOwnerUid()` exists and apps cannot read
  /proc/net.
- `dns/{install,resolver,cache,dns_android}.go`: the core's bootstrap resolver on Android. Go's
  resolver is replaced once and its server list is swapped atomically, so a network change neither
  races with running lookups nor keeps answers of the old network. The next server is asked when one
  is slow, a truncated reply is asked again over TCP, and the server that answered last is asked
  first. Replies are cached, because Xray's localhost server has no cache, and because Go asks each
  of its default servers twice, so an unreachable server cost 20 s per name. A cached reply is given
  with its TTLs lowered by its age. Test: `dns/resolver_test.go`, `dns/system_test.go`.
- `dns/{msgsize_windows,msgsize_other,resolver}.go`: a UDP DNS reply longer than the read buffer
  counts as truncated on Windows too, where it arrives as the error WSAEMSGSIZE. Test:
  `dns/resolver_test.go`, `dns/system_test.go`.
- `dns/{system,network_system,dns_android}.go`, `android_wrapper.go`: System DNS for the ordered DNS
  lookups asks the resolver of the network the device is on. Android asks that network's own
  resolver with `DnsResolver.rawQuery`, which applies its Private DNS. `SystemDNSNetwork` carries
  the messages asynchronously, and replacing it cancels its open questions outside the adapter's
  lock. The helper program's part is described below. Test: `dns/network_system_test.go`,
  `dns/system_test.go`.
- `dns/{scoped_darwin,scoped_darwin_nocgo}.go`, `system_dns_darwin.go`: Apple platforms ask
  `DNSServiceQueryRecord` scoped to the interface of the physical default route, with bounded copies
  of the records, so the query never reaches the tunnel's own DNS. Of the point-to-point interfaces
  only the cellular `pdp_ip<N>`, whose default route has no gateway, is one, and only when the
  device has no other network. Without cgo there is no System DNS. Test:
  `dns/scoped_darwin_test.go`.
- `memory/{memory_free,memory_ios,memory_other}.go`: buffers go back to the system once the core is
  idle, after a burst or when connections close, instead of on a timer. iOS forced a release every
  second under load, which only cost CPU, because its memory limit already returns memory. Test:
  `memory/idle_release_test.go`.
- `memory/{pressure,opening,available_ios}.go`, `xray/{pressure,pressure_ios}.go`: iOS ends an extension
  that takes more than 50 MiB, and all its connections with it. While less than 8 MiB are left, the
  core collects its garbage and then ends the connections of apps that had no traffic for the
  longest time, at least a minute. One with traffic in the last minute goes only when less than 4
  MiB are left and no other remains. While collections do not help, the pause between them grows to
  a second, but ends early when memory falls further. It looks when a connection opens and when the
  idle check above runs, so it wakes the phone for nothing else. A change of server ends the old
  core's connections in parts that half of the free memory carries, before the core itself stops
  (`xray/xray.go`). New connections of apps open at most 5 ms apart while there may be no memory for
  more at once, as hundreds come back in the moment after that change (`memory/opening.go`). Other
  platforms do not run it. Test: `memory/{pressure,opening}_test.go`, `xray/pressure_test.go`.

## elarni-core, all platforms

`cmd/elarni-core` is the program the desktop apps start. It answers one request, runs a local proxy,
or owns a tunnel through a privileged copy of itself.

- `cmd/elarni-core/main.go`: requests and replies are bounded lines on stdin and stdout, and only
  listed operations are accepted. The end of the parent's pipe ends the process, also during
  startup, so a crashed app leaves no core behind. Test: `cmd/elarni-core/main_test.go`,
  `cmd/elarni-core/rpc_contract_test.go` with `cmd/elarni-core/testdata/rpc_contract.json`.
- `cmd/elarni-core/main.go`: a stream of runtime metrics is opt-in. The relays of the desktop VPN
  send a frame only when traffic, sessions or logs changed, or every 10 s. Test:
  `cmd/elarni-core/metrics_test.go`.
- `cmd/elarni-core/platform_dispatch.go`: Windows and Linux share the dispatch of VPN, service,
  probe and catalog requests, the checks of `pingEndpoint` and the routing asset requests. Test:
  `cmd/elarni-core/platform_dispatch_test.go`.
- `cmd/elarni-core/ping_pool.go`, `invoke.go`: `servePings` runs up to 96 tests of servers in one
  process, a core each, until the input closes. Each `ping` has an ID, by which `cancelPing` ends it.
  Test: `cmd/elarni-core/ping_pool_test.go`.
- `cmd/elarni-core/vpn_ipc.go`: Windows and Linux share the framing and the messages between the
  app's process and the privileged one. Test: `cmd/elarni-core/vpn_ipc_test.go`.
- `cmd/elarni-core/data.go`: answers requests that need no running core, such as a configuration
  check or a host lookup, in a process of its own, because loading a configuration can set
  environment variables. No core starts there and no port opens. Test:
  `cmd/elarni-core/data_test.go`.
- `cmd/elarni-core/reload.go`: `reloadVPN` hands a new configuration to the running tunnel, and
  `vpn_reload_restart` tells the app when only a restart can apply it. Test:
  `cmd/elarni-core/main_test.go`, `cmd/elarni-core/vpn_ipc_test.go`.
- `cmd/elarni-core/{switch,main,vpn_linux,vpn_windows}.go`: `switchVPN` runs another server's core
  in the running Linux worker or Windows child, whose network, firewall, guard and path stay. It
  does so only when nothing but the configuration and the failover servers differs, the kill switch
  is off and no reserve policy needs the wait of a start. A switch that hangs ends the tunnel as a
  start would. The reply reaches the app before the new core's first event. Test:
  `cmd/elarni-core/switch_test.go`.
- `cmd/elarni-core/{main,vpn_linux,vpn_windows}.go`, `android_wrapper.go`: the user's limits on TCP
  and UDP sessions and on memory reach the core, through `tun.SetSessionLimits` and
  `xray.SetMemoryLimit`.
- `cmd/elarni-core/connections.go`: entries of the connections view travel in the event stream; a
  tunnel's privileged owner sends its core's entries in its frames. Test:
  `cmd/elarni-core/connections_test.go`.
- `cmd/elarni-core/helper.go`: the copy that runs with more rights sits in a folder only an
  administrator can write, named by the build's digest, because a portable app folder can be changed
  by any program of the same user. The pinned ShadowQUIC client program is copied beside it. Test:
  `cmd/elarni-core/helper_test.go`.
- `cmd/elarni-core/socket_path.go`: watches the physical network path, moves the core's sockets when
  it changed or the machine woke, and reports a lost default route or address at once. A loss on
  another interface, gateway or routing table counts for nothing. Test:
  `cmd/elarni-core/socket_path_test.go`.
- `cmd/elarni-core/{awake,awake_windows,awake_other}.go`: startup waits count only the time the
  machine was awake. Go's timers on Windows count sleep, so a wait that straddled one expired at
  resume. Test: `cmd/elarni-core/awake_test.go`.
- `cmd/elarni-core/other_vpn{,_windows,_report,_report_linux}.go`,
  `cmd/elarni-core/other_vpn_names{,_linux,_windows}.go`: find the other VPNs that are up. The DNS
  guard lets their resolvers through, the system proxy leaves their names direct, and the app names
  a VPN that takes all traffic. Test:
  `cmd/elarni-core/{other_vpn,other_vpn_names,other_vpn_report}_test.go`.
- `cmd/elarni-core/{diagnostics,diagnostics_disabled,diagnostics_enabled}.go`: the Settings switch
  starts the flight recorder in the core that carries traffic; a diagnostic build records from the
  start. Directories come from the process, never from a request. Test:
  `cmd/elarni-core/{diagnostics,diagnostics_enabled,recording_disabled}_test.go`.
- `cmd/elarni-core/{main,platform_dispatch,vpn_ipc,vpn_linux,vpn_windows}.go`,
  `cmd/elarni-core/{linux_tun_config,network_linux,platform_linux,platform_windows}.go`: the policy
  of a tunnel and its live commands reach the core in the privileged process, bounded and checked
  there again. Test:
  `cmd/elarni-core/{main,vpn_ipc,vpn_windows}_test.go`,
  `cmd/elarni-core/{network_linux,linux_tun_config,supervisor_linux}_test.go`.

## elarni-core on Windows

- `cmd/elarni-core/helper_windows.go`: the helper is hashed while it is copied, the installed copy
  is started suspended and ended at once, also by the MSI. Windows Defender scans a new program on
  its first launch, about 4 s for the core, and this takes the scan before the first connect. Only
  administrators and SYSTEM may change its folder. A broker hashes its own program once; the helper
  hashes itself and the broker at the same time. Test: `cmd/elarni-core/helper_windows_test.go`.
- `cmd/elarni-core/{main,helper_windows,platform_other,vpn_linux}.go`: a core that got no request for
  0.3 s hashes its own program on Windows. The app keeps one such core for its first connect, which
  then waits for neither the process nor the digest. The service and the helper still hash both
  programs themselves. Test: `cmd/elarni-core/{main,helper_windows}_test.go`.
- `cmd/elarni-core/{vpn_windows,helper_windows}.go`: `--uninstall-helper`, which the MSI runs on
  uninstall, stops running helper copies, clears a stale DNS guard and deletes the helper folder.
  Copies and apps started through a short 8.3 path are found by their long one.
  Test: `cmd/elarni-core/helper_windows_test.go`.
- `cmd/elarni-core/vpn_windows.go`: the elevated process that owns the tunnel checks each request
  again. The adapter's name and GUID are fixed for each Windows session: Windows keeps a network
  profile for every adapter it sees, and another user's helper needs an adapter of its own. The
  geodata it holds is released from memory when a stopped VPN is not started again. It has the
  adapter created while it checks the geodata and loads the core; a start that fails before the core
  took it closes it before the guard's claim ends. Before it ends
  because the core no longer runs or its adapter is down, it sends the core's pending log lines.
  Test: `cmd/elarni-core/vpn_windows_test.go`.
- `cmd/elarni-core/{dns_guard,dns_windows}.go`: WFP filters stop DNS and the protected routes from
  leaving outside the tunnel, with exemptions for loopback resolvers, the helper itself and other
  VPNs' resolvers. The same holds for the encrypted DNS of Windows' DNS Client service, matched by
  its service SID and let out only while System DNS asks it (`tunnelDNSGuard`,
  `system_dns_windows.go`). The filters follow the current routes. An unelevated `staleVPNGuard`
  check lets a connect or the app's start clear the guard of a crashed helper. The permits for the
  core and its ShadowQUIC client hold their long paths, by which WFP knows a program however it was
  started. Test: `cmd/elarni-core/{dns_guard,dns_windows}_test.go`.
- `cmd/elarni-core/vpn_windows.go`: the guard is installed from `tun.SetBeforeStart`, before
  Wintun's routes, the DNS settings and the cache flush take effect. A failure is still reported as
  `dns`, and an error after the guard cleans it up or holds it as the kill switch asks. Test:
  `cmd/elarni-core/vpn_windows_test.go`.
- `cmd/elarni-core/{boot_block,boot_block_windows,boot_block_linux,dns_windows,vpn_windows,vpn_linux,helper_windows,service_windows,service_linux}.go`:
  Block internet until connected (`--boot-block on|off|lift`). Windows: persistent and boot-time WFP
  filters let only the helper's programs, loopback and the local network out, and the demand-start
  service `ElarniBootBlock` holds the permit that lifts them until it ends with the last signed-in
  user, because fast startup hibernates whatever still runs. Linux: `elarni-boot-block.service` loads
  an nftables table before the network comes up, and the lift deletes it. A tunnel that is up, Repair
  and turning the option off lift it; a helper's update and removal take it along. Test:
  `cmd/elarni-core/{boot_block,boot_block_windows,boot_block_linux}_test.go`.
- `cmd/elarni-core/fallback_routes.go`: with the kill switch the tunnel's routes also exist on the
  loopback interface with a worse metric, so traffic has nowhere else to go when the adapter
  disappears. Test: `cmd/elarni-core/fallback_routes_test.go`.
- `cmd/elarni-core/{routes_windows,path_watch_windows}.go`: the core's sockets are bound to the
  physical network. A default route that moved to another interface, gateway or address is reported,
  so WireGuard leaves the old adapter. Dials keep the last good snapshot while one refresh runs
  beside them. Test: `cmd/elarni-core/{routes_windows,adapter_move_windows}_test.go`.
- `cmd/elarni-core/{path_watch_windows,main}.go`: a local proxy without a tunnel tells its core that
  the network moved or the PC woke, so the failover does not go on counting failures of a network
  that is gone. Test: `cmd/elarni-core/{routes_windows,main}_test.go`.
- `cmd/elarni-core/{windows_system_dns,system_dns_windows,vpn_windows,main}.go`, `dns/system.go`:
  System DNS in the VPN worker asks Windows' own resolver with `DnsQueryRaw` pinned to the physical
  interface, so its DoH, DoT and name rules apply. The network's own servers are asked over the
  worker's bound sockets only where every encrypted DNS setting shows that Windows would send plain
  text. Otherwise the app is told why System DNS is unavailable. A local proxy uses the operating
  system's resolver. Test: `cmd/elarni-core/{windows_system_dns,system_dns_windows}_test.go`.
- `cmd/elarni-core/service_windows.go`: the ElarniVPN service starts this build's helper without a
  consent prompt for the accounts an administrator allowed. It serves only brokers of the same
  build. Its pipe refuses other accounts. It lets a broker in while it still hashes its own program,
  and starts nothing before both digests are known and equal. A slow digest does not use up the time
  to answer. Test:
  `cmd/elarni-core/service_windows_test.go`.
- `cmd/elarni-core/recording_windows.go`: the VPN process may run as SYSTEM or another
  administrator, so it records into a folder in the helper's directory that only the user's account
  can read. Test: `cmd/elarni-core/recording_windows_test.go`.
- `cmd/elarni-core/wintun_windows.go`: the elevated helper loads only the pinned Wintun DLL, from an
  absolute path that is locked while it is checked. CI names the pinned `wintun.dll`, so the load
  test cannot skip. Test: `cmd/elarni-core/wintun_windows_test.go`.

## elarni-core on Linux

- `cmd/elarni-core/network_linux.go`: the policy routes and the nftables table of the tunnel:
  capture, the DNS redirect, the guard, and the replies of connections that arrived from outside.
  Without IPv6 on the server IPv6 is rejected instead of leaking. Test:
  `cmd/elarni-core/network_linux_test.go`.
- `cmd/elarni-core/{network_linux,vpn_linux,firewall_keeper}.go`: tables of the `arp`, `ip` and
  `ip6` families keep the computer from answering other interfaces for the tunnel's addresses, from
  before the core has them until they are gone; the firewall keeper puts them back when they alone
  are removed. No sysctl changes. Test:
  `cmd/elarni-core/{hidden_address_linux,firewall_keeper}_test.go`.
- `cmd/elarni-core/network_linux.go`: the lookups the DNS redirect leaves alone for who sends them
  have a conntrack zone of their own, so a source port does not bring its last lookup's path along.
  When nft refuses the zone, the firewall goes in without it and the log says so. Test:
  `cmd/elarni-core/dns_zone_linux_test.go`.
- `cmd/elarni-core/{network_linux,vpn_linux,opened}.go`: with a per-app gate and a kernel that lets
  the core reset another program's TCP connection, the tunnel keeps the TCP connections the host
  opened before its firewall on their network (the `older` and `older_in` chains, conntrack tag
  `linuxOlderFlow`), and the connection mover resets those of the programs the tunnel takes. Only
  the connections the mover leaves outside take the core's mark: the sets `older4` and `older6` are
  filled from `xray.OpenedOutside` before the firewall goes in and replaced by each pass's list.
  This stays off (`KeepOlder`) under a strict IPv4 reverse-path filter, which is when the higher
  `rp_filter` of `all` and the physical interface is 1. Test:
  `cmd/elarni-core/network_linux_test.go`.
- `cmd/elarni-core/network_linux.go`: the reply rules of `answerInbound` take a connection with that
  tag as older than the firewall, because the tag outlives the table. Test:
  `cmd/elarni-core/network_linux_test.go`.
- `cmd/elarni-core/{firewall_keeper,firewall_watch_linux,vpn_linux}.go`: a keeper puts the tunnel's
  firewall back when another program removed it, for example a firewall service that flushes the
  ruleset, and then starts a mover pass for the connections opened meanwhile. It watches the
  kernel's nftables notifications (NETLINK_NETFILTER, NFNLGRP_NFTABLES), so `nft` lists the table
  only after a change or every 10 s, and every second when the subscription is down. Test:
  `cmd/elarni-core/{firewall_keeper,firewall_watch_linux}_test.go`.
- `cmd/elarni-core/{path_watch_linux,vpn_linux}.go`: the signature of the physical path is built
  from sorted, stable addresses of the link. Temporary (RFC 4941), deprecated, tentative, DAD-failed
  and link-local addresses count neither for the signature nor as a lost address. Test:
  `cmd/elarni-core/path_watch_linux_test.go`.
- `cmd/elarni-core/{path_watch_linux,main}.go`: a local proxy without a tunnel tells its core that
  the network moved. Test: `cmd/elarni-core/{path_watch_linux,main}_test.go`.
- `cmd/elarni-core/{linux_resolver,vpn_linux}.go`, `dns/system.go`: the tunnel's DNS redirect works
  beside systemd-resolved and other VPNs, whose names go to their own resolvers. System DNS uses the
  operating system's resolver. Test: `cmd/elarni-core/linux_resolver_test.go`.
- `cmd/elarni-core/vpn_linux.go`: a root supervisor starts a worker for each tunnel, so the kill
  switch can stay in place between two tunnels or after a lost one. Before a worker ends because the
  core no longer runs, it sends the core's pending log lines. Both take SIGPIPE, so a write to an
  app that is gone fails and the cleanup still runs. A failed write ends the supervisor as the end
  of its input does, after it has read a quit's stop that was on its way. Test:
  `cmd/elarni-core/{supervisor,supervisor_gone}_linux_test.go`.
- `cmd/elarni-core/{main,vpn_linux}.go`: the core and its Linux helpers take the Ctrl+C and the
  hang-up of a daemon's terminal and end with their input, so the daemon's stop can still lift the
  kill switch. While they own a tunnel they take SIGTERM as well, which a service manager and a
  logout send to all of them at once, and end by themselves only when no stop came for 20 s. Test:
  `cmd/elarni-core/{main,supervisor_gone_linux}_test.go`,
  `scripts/check-linux-vpn --case service-stop`, `scripts/check-linux-elevation`.
- `cmd/elarni-core/vpn_windows.go`: at a logoff Windows ends the core and its helper after the app,
  whose stop needs them.
- `cmd/elarni-core/helper_linux.go`: `pkexec` starts only a core that root alone can replace: an
  installed package, or the protected copy of this build with its pinned ShadowQUIC client. Test:
  `cmd/elarni-core/helper_linux_test.go`.
- `cmd/elarni-core/service_linux.go`: a systemd socket service starts the supervisor without a
  prompt for the accounts an administrator listed. Test: `cmd/elarni-core/service_linux_test.go`.
- `cmd/elarni-core/{probe_linux,probe_deadlines}.go`: a root service runs the probes that must
  bypass the tunnel, with limits on their number and memory. It serves only the cores of the app
  that started the supervisor, known by their parent process, its start time and their program; any
  other program is denied and probes by itself. Its deadlines grow with the samples of a probe.
  It tests the server that the compiler's rule for the test's listener names, not always the first.
  Test: `cmd/elarni-core/{probe_linux,probe_caller_linux,probe_deadlines}_test.go`.
- `cmd/elarni-core/platform_linux.go`: the encrypted catalog on Linux, recording directories and the
  lookup of system tools in fixed root-owned places, never through PATH. Test:
  `cmd/elarni-core/platform_linux_test.go`.

## elarni-core on macOS

- `cmd/elarni-core/{platform_other,data,diagnostics,fetch}.go`: the Mac app starts the program for
  one request at a time: `xrayVersion`, the diagnostics status with `ELARNI_DIAGNOSTICS_DIR`,
  `fetchResource`, `prepareRoutingAssets` and `retireRoutingAssets`. `fetchFeed` keeps the device
  identity its caller sent. Test: `cmd/elarni-core/platform_darwin_test.go`.
- `cmd/elarni-core/{main,platform_other}.go`: a batch request answers the `importClientProfiles` and
  `convertXrayJsonToShareLinks` requests of one operation in one launch, each with the reply it
  would get alone. Test: `cmd/elarni-core/platform_darwin_test.go`.

## Tests and tooling

- `share/client_traffic_test.go`, `share/client_profile_traffic_test.go`,
  `share/reality_mlkem_test.go`: imported servers carry TCP and UDP through paired cores, for every
  protocol with TLS, REALITY, ECH and VLESS encryption, and whole profiles route through the FFI.
  Hosts listed in the profile's DNS bootstrap match.
- `share/client_traffic_test.go`: after repeated starts and stops with gRPC, Hysteria and XHTTP the
  sockets and goroutines are back at their baseline and the stopped cores can be collected.
- `share/tuic_traffic_test.go`: TUIC against another implementation, including required socket
  ownership, TLS and its end with the core.
- `share/compiled_routing_test.go` with `share/testdata/compiled_routing.json`: output of the Rust
  compiler is loaded into Xray's router, including re-entry through the loopback outbound. The Mac
  and iPhone tunnel's own subnets are blocked except for DNS, at the TUN inbound and, with the
  native packet backend, at the SOCKS inbound that tun2proxy feeds.
- `xray/reload_test.go`: the Rust compiler's own per-app changes are taken by the running core
  without a restart, as compiled and through `WindowsTunnelConfig`.
- `xray/reserve_prepared_test.go`: a reserve group that elarni-domain prepares while the name of its
  anchor has no address loads into the real core with its closed selector and moves to its reserve.
- `xray/sniffed_name_test.go`: the address a server is given for a sniffed name.
- `share/xdns_traffic_test.go`: VLESS with verified TLS over mKCP and the XDNS mask carries TCP and
  UDP through a loopback authority. A wrong TLS name, a wrong UUID and a silent resolver return no
  bytes, and the logical VLESS address receives nothing. A matrix through lab recursive resolvers is
  opt-in, and `scripts/check-server-cores` runs the client against upstream server cores.
- `share/server_cores_test.go`: imported clients against upstream server cores, run by
  `scripts/check-server-cores`.
- `cmd/elarni-core/{recording_isolation_other,recording_isolation_windows}_test.go`: keep the
  recordings of tests out of the user's own folder.
