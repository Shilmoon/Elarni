# Elarni patches

Upstream: github.com/XTLS/Xray-core at commit cb0b20ee851d7fd68a903756b0c6ae3cd6486349, the revision
`third_party/modifications.json` names. The folder holds the core as a library: upstream's
workflows, README files, main program, code generators and most of its tests are not copied, and
neither is the MASQUE proxy (inbound and outbound). Nor are the parts no Elarni configuration can
reach: the commands of the xray program with the external loader of configuration files, the gRPC
API services, the metrics server, the version check, the geodata updater, the XDRIVE transport, the
TURN mask, and the files for systems Elarni does not build for. `third_party/modifications.json`
lists the files changed or added here, and `docs/VENDORING.md` says how to update the copy. "Elarni"
in a code comment marks a change.

Paths are relative to this folder. `{a,b}` stands for either name, `*` for any part of a file name,
and a path that ends with `/` for the whole folder.

- [Building and dependencies](#building-and-dependencies)
- [Core lifecycle and embedding](#core-lifecycle-and-embedding)
- [Dispatcher and sniffing](#dispatcher-and-sniffing)
- [Routing and rule sets](#routing-and-rule-sets)
- [Per-app rules and process lookup](#per-app-rules-and-process-lookup)
- [Outbound handlers and server health](#outbound-handlers-and-server-health)
- [DNS](#dns)
- [TUN, all platforms](#tun-all-platforms)
- [TUN on Windows](#tun-on-windows)
- [TUN on Linux and Android](#tun-on-linux-and-android)
- [Direct outbound](#direct-outbound)
- [Sockets and network changes](#sockets-and-network-changes)
- [TLS, REALITY and uTLS](#tls-reality-and-utls)
- [XHTTP](#xhttp)
- [WebSocket, gRPC, HTTPUpgrade, RAW and mKCP](#websocket-grpc-httpupgrade-raw-and-mkcp)
- [FinalMask and XDNS](#finalmask-and-xdns)
- [Hysteria2](#hysteria2)
- [TUIC](#tuic)
- [WireGuard and AmneziaWG](#wireguard-and-amneziawg)
- [ShadowQUIC](#shadowquic)
- [VLESS, VMess, Trojan and Shadowsocks](#vless-vmess-trojan-and-shadowsocks)
- [HTTP, SOCKS and loopback](#http-socks-and-loopback)
- [Mux and XUDP](#mux-and-xudp)
- [Buffers, pipes and helpers](#buffers-pipes-and-helpers)
- [Configuration](#configuration)
- [Metrics and diagnostics](#metrics-and-diagnostics)
- [Tests and tooling](#tests-and-tooling)

## Building and dependencies

- `go.mod`, `go.sum`: dependency security updates, a newer Go, newer uTLS and root certificates,
  amneziawg-go v3 for AmneziaWG 3.1 and sing-quic with SagerNet's quic-go for TUIC. gVisor is a
  direct dependency. The requirements of upstream's own tools and tests are gone with them.
- `go.mod`: `github.com/apernet/quic-go` stays at v0.61.1-0.20260806010916-184d081eef3e, older than
  upstream's, because the patched copy `Vendor/quic-go`, which `go.work` puts in its place, is made
  of that version.
- `go.mod`, `go.sum`: `github.com/gorilla/websocket` is pinned at the untagged commit d67f41855da4
  (v1.5.4-0.20240701034025-d67f41855da4) while upstream stays on v1.5.3. The fix for GO-2026-6278
  (client frame mask keys from math/rand instead of crypto/rand) is in no tagged release. Keep the
  pin when `go.mod` is synced with upstream, until a tagged release contains that commit. The pin
  brings 13 other commits after v1.5.3:
  - the upgrader of the WebSocket inbound and the browser dialer answers a request without the
    websocket token in its Upgrade header with 426 Upgrade Required and an `Upgrade: websocket`
    header instead of 400 Bad Request (6426a30);
  - it hijacks the connection through `http.ResponseController` and prefixes a failed hijack's error
    with "websocket: hijack: " (c750209, 8890e3e, 7e5e9b5);
  - it picks the first subprotocol in the client's order (17f4072); Xray sets no Subprotocols;
  - the dialer's choice of dial function is reworked and golang.org/x/net/proxy is imported instead
    of a bundled copy (1d54655, 70bf509); Xray sets no Dialer.Proxy;
  - go.mod, ioutil, test and README changes (227456c, ac1b326, a70cea5, 688592e, efaec3c, f78ed9f).
- `core/{creators,transports}.go`: the TUIC and ShadowQUIC outbounds are registered. The MASQUE
  proxy, the gRPC command services and the XDRIVE transport, which are not copied, are not.
- `main/confloader/confloader.go`: `EffectiveConfigFileLoader` starts unset, as the external loader
  that upstream puts there is not copied.

## Core lifecycle and embedding

- `core/runtime/{elarni,instance}.go`, `core/xray.go`: `Instance.ReportInboundFailure` lets an
  inbound that ended by itself say so, and `Instance.IsHealthy` is `IsRunning` without such a
  failure. `Instance.OnInboundFailure` sets a hook that the first report calls once, so the embedder
  is told instead of asking `IsHealthy` on a timer. The system dialer holds the core by a weak
  pointer. It forgets a core that could not be made, and one that stopped once the embedder calls
  `Instance.ForgetSystemDialer`. `core/xray.go` also leaves out the features that are not copied.
- `core/runtime/elarni.go`: `contextWithDialerFeatures` gives a dial the DNS and the outbounds of
  the core through a weak pointer. Transport dialers keep that context after the core closed (gRPC
  for up to 30 minutes) and must not keep the core alive.
- `transport/internet/{dialer,system_dialer}.go`: each core has its own DNS client and outbound
  manager for dials, taken from the context of the dial. Upstream keeps the ones of the last core
  started, which is wrong for the parallel probe cores of the mobile apps.
- `common/platform/filesystem/file.go`: an optional logical asset reader (`NewAssetReader`), set
  before the core starts, serves geofiles by name from memory for the Windows embedded runtime.
  `AssetVersion` names the content an asset has now, for the caches of parsed geodata, because the
  apps replace reduced geofiles under the same names.
- `common/errors/multi_error.go`: `errors.Is` and `errors.As` see the errors that `Combine` joined. A
  core that does not start joins the cause with the errors of its closing, and Elarni reads the
  Windows error and the failed TUN adapter from it. Test:
  `Vendor/libXray/cmd/elarni-core/vpn_windows_test.go`.
- `common/log/log.go`: a log tap for an embedder that keeps its own filtered copy of the log
  whatever handler the configuration registers. The tap names the level it keeps, so messages
  neither it nor the handler wants are not built.
- `common/utils/access_field.go`: `AccessField` checks the object, the field and its type and
  returns nil when one is wrong, instead of a panic.
- `common/session/{context,session}.go`: markers a connection carries through the core: the inbound
  it first came in by, a client that stayed silent while its first bytes were waited for, and a dial
  that is a probe of the server.

## Dispatcher and sniffing

- `app/dispatcher/{sniffer,default}.go`: the HTTP, TLS, BitTorrent and uTP sniffers reject a short
  first payload from the bytes they have, so a connection that starts with a few bytes of another
  protocol is routed at once instead of after the 200 ms sniffing deadline. The bytes kept for
  sniffing are capped at 64 KiB and reach the outbound in their order, datagram by datagram for UDP.
  Test: `app/dispatcher/{sniffer,sniffer_bounds}_test.go`.
- `common/protocol/{http,tls}/sniff.go`, `common/protocol/bittorrent/bittorrent.go`: the early
  rejections those sniffers use. The TLS sniffer also waits for the rest of a ClientHello that
  arrives in several segments. Test: `common/protocol/tls/sniff_test.go`.
- `common/protocol/server_first.go`: the ports where the server speaks first (FTP, SMTP, POP3, IMAP,
  submission, MySQL, VNC). Connections to them skip the 200 ms sniffing wait and the outbounds' wait
  for a first payload (500 ms for VLESS and HTTP, 100 ms for Trojan, VMess, Shadowsocks and TUIC),
  because their client sends nothing until the greeting. A client that sent nothing during the
  sniffing wait is marked too, and no outbound waits for it a second time.
- `app/dispatcher/default.go`: a target that already is a name is not routed by the sniffed name.
  Test: `app/dispatcher/named_target_test.go`.
- `app/dispatcher/default.go`, `app/router/router.go`: with IPOnDemand, rules see the real address
  of a FakeDNS name and only names are resolved. Test: `app/dispatcher/ip_on_demand_test.go`.
- `app/dispatcher/quic_names.go`: remembers the name of a QUIC flow by its pair of sockets, so a
  flow that goes on after an idle pause, when no ClientHello comes any more, is routed as before.
  A change of the rules that ends a flow remembers its name again (`open_connections.go`).
  Tests: `app/dispatcher/quic_names_test.go`, `app/dispatcher/rule_change_test.go`.
- `app/dispatcher/{quic_names,default}.go`: `DefaultDispatcher.TakeQUICNames` copies these names
  from the core that a switch replaces, after the new one started. A resumed QUIC flow also carries
  the protocol `quic`, for the rules that ask for it. Test: `app/dispatcher/quic_switch_test.go`.
- `app/dispatcher/{flow_route,default,quic_names}.go`: a QUIC connection whose flow has ended, as
  when Vision refuses it, joins another flow of its socket only when the rules send its remembered
  name and the protocol `quic` there. A FakeDNS address and a SOCKS domain keep their name and get
  the protocol back. A full table drops the quietest. Upstream (XTLS/Xray-core#7467) keeps the
  refused flow open for 30 to 90 s to swallow the rest; here the socket's other peers for that
  server would join it and be swallowed too. Test: `proxy/tun/udp_refused_quic_test.go`.
- `app/dispatcher/{quic_peers,flow_route}.go`, `common/protocol/{quic,tls}/sniff.go`,
  `proxy/tun/{udp_moves,udp_fullcone,handler,socket_flows}.go`, `app/routing/{udp,udp_moves}.go`: a
  QUIC connection to a new peer of a socket that has a flow already is compared with that flow by
  the name and the protocol in its first datagrams, not by its address alone. It still shares the
  flow, and its port, when the rules send it there. A new peer that speaks no QUIC is not compared
  as QUIC because the socket's first one was. Another protocol, such as BitTorrent, is still taken
  from the first peer: that app has one socket for all its peers and the later ones are not sniffed,
  so without it they would miss the rule and the port they share. Only a datagram that can be a QUIC
  Initial or 0-RTT data is read. Datagrams that begin a ClientHello are held until its rest has
  come, at most 32 of them and 200 ms, and are dropped after that: the client sends it again whole.
  0-RTT data that comes before the ClientHello is held with it in the same way, also at an address
  that the socket knows by an earlier connection's name. A Retry or Handshake packet is not held: a
  QUIC server behind the tunnel may send one first. A ClientHello without a server name, as
  peer-to-peer apps send, is QUIC for the rules, and is no longer waited on for the 200 ms, here and
  at the start of a flow. Tests: `proxy/tun/udp_new_quic_peer_test.go`,
  `app/routing/udp_dispatcher_hello_test.go`, `common/protocol/quic/sniff_test.go`.
- `app/dispatcher/open_connections.go`, `app/dispatcher/default.go`: the dispatcher keeps every open
  connection the router routed, by a copy of its first decision, until both ends of its link close
  or its session ends; an outbound such as Mux.Cool returns before that. It then cancels the context
  it gave the outbound, which a long-lived parent such as the caller of `core.Dial` would otherwise
  keep with the core. It ends every connection it keeps when the core stops. When a live rule change
  alters a route it ends the connections where a per-app rule gave the old route or gives the new
  one, also a connection routed by the old rules that the change missed before it was listed: a rule
  generation is checked after the insert. Test: `app/dispatcher/open_connections_test.go`.
- `app/dispatcher/{idlest,open_connections}.go`, `common/signal/timer.go`: `CloseIdlest` ends the open
  connections of apps that had no traffic for the longest time, but no DNS, no health check and none
  whose traffic it does not know, for the iOS extension that runs out of memory (libXray's
  `memory/pressure.go`). The activity timer of the outbound tells when the last traffic was, and
  `OnOpen` tells of each new connection, which waits for its outbound until `OnOpen` returns;
  without it no activity is kept. They end after the lock of the dispatcher is released. `EndAll`
  ends all connections before the core stops, in parts as large as `EndPart` allows, and refuses new
  ones from then on (`app/dispatcher/default.go`): together they took the iOS extension past its
  limit. Test: `app/dispatcher/idlest_test.go`.
- `app/dispatcher/{open_connections,flow_route}.go`, `app/router/dns_context.go`,
  `app/router/session/context.go`, `app/routing/flow_route.go`: `CloseMovedConnections`, for a live
  change of the ordinary rules, ends every open connection that the new rules send elsewhere or
  block, whichever rule decides, and waits up to a second until their outbounds are done with them.
  Each decision of a connection is asked again, also the one after a per-app rule's loopback, with
  the addresses its name had when it was routed. Ended too is a connection whose new route nothing
  tells, as when the rules ask for addresses that were not looked up before. A connection of a server
  group stays on its server while the rules leave it to that group, and is ended when they give it to
  another group, also one that uses the same server. Test: `app/dispatcher/rule_change_test.go`.
- `app/routing/{flow_route,udp_moves}.go`, `app/dispatcher/{flow_route,open_connections}.go`,
  `proxy/tun/udp_moves.go`: the flow of an app's UDP socket keeps what the rules were told of each
  peer it took (`FlowRoute.Join`, about 200 bytes a peer), and a change of the ordinary rules ends
  it only when one of them moves. A peer that the inbound gives another flow after all is taken off
  (`Leave`). Tests: `app/dispatcher/rule_change_test.go`, `proxy/tun/udp_rule_change_test.go`.
- `app/dispatcher/open_connections.go`, `app/router/router.go`: that check asks the router with
  `Router.MatchRoute`, which picks the rule and the outbound as `PickRoute` does without telling the
  rule's webhook.
- `app/dispatcher/recent.go`: a bounded list of the latest connections with the program, the target,
  the rule and the outbound of each, which the app's connections view reads. Test:
  `app/dispatcher/recent_test.go`.
- `app/dispatcher/flow_route.go`, `app/routing/flow_route.go`: a TUN or SOCKS UDP socket asks
  whether the rules send a new destination to the outbound its flow already uses, and hears of each
  move of the tunnel to another server. One app socket so stays one flow while the rules treat its
  destinations alike. Test: `app/dispatcher/{flow_route,udp_association}_test.go`.
- `app/dispatcher/default.go`: a flow that began before a move to another server keeps the rules it
  began with, also when it re-enters the rules. Test: `app/dispatcher/rule_sets_test.go`.
- `common/buf/stats.go`: `SizeStatWriter` passes on what the writer it counts for can do: `Draining`
  and `Drained` tell whether the TUN writer still sends what it queued, `Whole`, `Fail` and `Cancel`
  how a reply ended.
- `app/dispatcher/{default,flow_route,open_connections}.go`: a connection keeps who owns its route
  (the default proxy, a rule's server or a group), noted at its first decision, and a failover or a
  change of a group's server ends only the connections of that owner. Recent connections name the
  group and the server they took. Test:
  `app/dispatcher/{open_connections,flow_route,recent}_test.go`.
- `app/dispatcher/default.go`, `app/proxyman/outbound/handler.go`: a connection that ends at an
  outbound which only blocks (`Handler.Blocks`) does not count as a direct one. Test:
  `app/proxyman/outbound/handler_test.go`.
- `common/buf/io.go`, `app/dispatcher/default.go`: `TimeoutWrapperReader` and `cachedReader` pass
  the outbound's `Interrupt` on to a pipe that they wrap, not to a connection, which it would close.
  Behind a loopback outbound the inbound's pipe is wrapped so, and an upload to a blocked host
  waited for room in it for good. Test: `app/dispatcher/wrapped_link_test.go`.
- `proxy/http/server.go`: a plain HTTP request whose outbound ends before it took the whole body (a
  blocked host, a server that refuses an upload) still delivers the reply. The failed write ended
  the handler and cut a reply under way, or kept it for as long as the client held back the rest of
  its body. The rest is now read for at most 30 s once the reply is written, and a connection with
  an unread rest is not used again. Test: `proxy/http/upload_end_test.go`.

## Routing and rule sets

- `app/router/{router,config}.go`, `app/router/config.{proto,pb.go}`: a rule can stand for "no rule
  matched" (field `fallback`): it waits for the second pass of IPIfNonMatch, so the IP rules after
  the lookup get their turn. For a connection from the TUN with a sniffed name, the name is routed
  before the dialed address. An invalid attribute pattern fails the build instead of stopping the
  process. Test: `app/router/{fallback_rule,config_regression,ip_on_demand_bench}_test.go`.
- `app/router/balancing.go`: a reload of the rules keeps an override that was set while the balancer
  runs, and a change made during the reload is not lost. Test: `app/router/override_reload_test.go`.
- `app/router/rule_sets.go`, `app/routing/pinned.go`: the router holds the rules of several tunnels,
  one rule set for each backup server that needs its own. A move to a backup changes the server, the
  rules and the DNS in one step, and a decision made earlier keeps the three it began with. This
  lets the core change servers without a restart. Test:
  `app/router/{rule_sets,system_dns_route}_test.go`.
- `app/router/{router,rule_sets}.go`: `Router.ReloadPublishing` runs the publish step of a reload,
  which puts in place the outbounds the new rules name, once every rule is built and before any is
  in use. It then guards the new process rules against the outbounds it published, so the program
  behind a restored loopback proxy is not sent back to itself.
- `app/router/session/context.go`: the process lookup of a routing decision runs once, and every
  rule of that decision reads its result.
- `app/router/{router,rule_sets,balancing}.go`, `app/routing/pinned.go`,
  `app/proxyman/outbound/outbound.go`: server groups of the user's rules. Every selection sits in
  one immutable snapshot, so a flow, its DNS and its later decisions see one state, and picking
  another server for a group needs no reload. The router hears from the outbound manager when a
  server of a group comes or goes (`AddHandlerChangeListener`). A group without a usable server
  blocks its traffic; it never falls back to another outbound. Test:
  `app/router/{policy_selection,policy_dispatch,own_proxy}_test.go`.
- `app/router/dns_context.go`: a lookup made while a rule is matched ends with the connection that
  asks and goes to the DNS of its rule set, not to that of an outbound the connection took before.

## Per-app rules and process lookup

- `app/router/condition.go`: Windows process names, executable paths and folder paths compare
  without letter case. Rules can also name a Flatpak app, an AppImage, a Windows service, a
  Microsoft Store package, the programs another program starts (`children:`), one exact path
  (`exact:`) or a connection whose program is unknown (`-1`). Test:
  `app/router/process_{children,identity,lookup,unknown}_test.go`,
  `app/router/process_package{,_windows}_test.go`.
- `app/router/condition.go`: path rules compare without the parts of a path that name a build, so a
  rule follows its app's updates. A key keeps a year (1900-2099) that ends a folder's name and a
  user's home folder (`/home/<x>`, `/Users/<x>`, `<drive>:/users/<x>`). `appimage:<file>` rules
  follow a renamed image by its key and, once their own file is gone, through a file of the same
  shape, while `exact:appimage:<file>` pins one image. Test: `app/router/process_versions_test.go`.
- `app/router/process_follow.go`: when no build of what a rule names is left, the rule follows the
  folder that replaced its own, with the same name but for its numbers. Apps that macOS runs from a
  translocated path and Nix store hashes are known. `RuleNamesBuild` and `SameProcessRule`, which
  the rule editor asks, treat an AppImage file rule as a path rule.
- `app/router/process_link{,_other,_windows}.go`: a path rule also matches the program at the path
  its links lead to: `filepath.EvalSymlinks`, and on Windows the final path of the opened file,
  since EvalSymlinks leaves directory junctions. The disk is asked when the rule is built and again
  in the background, at most every 15 s per rule, while routing takes the answer that stands. This
  holds only for absolute local paths and, on Windows, for local fixed drives, where each reparse
  point on the path is read before the path is opened and one leading off those drives is not opened
  (at most 40 hops). A rule that is exact, or whose path names no build, takes the target as
  written, not by its key. Test: `app/router/process_link{,_walk,_windows}_test.go`.
- `app/router/own_proxy.go`: a process rule whose outbound is a SOCKS or HTTP client with its one
  server on a loopback address, or whose balancer can pick only such outbounds, is skipped for a
  connection whose owner serves that port, so a proxy listed with its own port as its target is not
  sent back to itself. The outbound handler asks its proxy for that server (`LoopbackServer`), as
  the proxy packages import the dispatcher. The balancer's selected outbounds and fallback are
  settled when rules load and when the router starts. A probe connection and the process finder find
  the process, which counts while the owner's path matches it, or a child of it with the same
  executable. The answer stands 15 s and is then refreshed in the background while decisions use it.
  A refresh that finds nobody keeps the known process and asks again after 1 s; a second one in a
  row means nobody.
  Test: `app/router/own_proxy{,_probe}_test.go`.
- `common/net/find_process_darwin.{go,s}`: the owner of a socket is found through the kernel's
  socket table, which the App Sandbox allows, with libproc as the second way. Scoped IPv6 addresses
  of the table (link-local, interface- and link-local multicast) match without their embedded
  interface index, on any interface. Test: `common/net/find_process{,_sandbox}_darwin_test.go`.
- `common/net/find_process_nettop_darwin.go`: macOS 27 shows a signed program only its own sockets in
  that table, and the App Sandbox denies libproc's way. There the owner of a socket, and the
  connections opened before the tunnel (`tcp_connections_darwin.go`), come from Apple's `nettop`.
  Test: `common/net/find_process_nettop_darwin_test.go`, and the sandbox test on macOS 27.
- `common/net/find_process_windows.go`: TCP lookups match the full pair of addresses, so two
  programs on one local port are told apart, and one keyed question to the kernel (NSI) replaces a
  read of the whole table where Windows takes it. Windows reports a program under the path that
  started it, so a path with short 8.3 names (`~`) on a local fixed drive is replaced by the long
  one (`ProgramPath`), which rules hold; no other path costs a disk access. Links and other
  computers' shares are not followed, as an elevated process also asks about other accounts'
  programs. Test: `common/net/find_process_windows_test.go`,
  `app/router/process_link_windows_test.go`.
- `common/net/find_process_linux.go`: the lookup asks netlink for one socket and tries the last 128
  socket owners before scanning every process, those of the socket's user first. Each must still hold
  the socket. A burst shares its walks also on one CPU. Test: `common/net/find_process_linux_test.go`.
- `common/net/{find_process_android,socket_owner,socket_owner_other}.go`,
  `common/session/session.go`, `app/dispatcher/open_connections.go`, `app/router/condition.go`,
  `proxy/dns/{dns,ipv6_check}.go`: Android names the owner of a socket only while the socket exists,
  and routing asks after sniffing, so the TUN asks for it when the flow begins, but only while the
  router has process rules. The answer goes with the flow (`Inbound.Owner`) and is never another
  flow's from the same port. An owner that was not found is asked for once more when a rule needs
  it. Test: `common/net/socket_owner_test.go`, `app/router/process_lookup_test.go`.
- `common/net/process_table.go`: lookups that wait at the same time share the next read of the
  system's table, while each later caller sees a fresh one. Test:
  `common/net/{process_table,find_process,find_process_bench}_test.go`.
- `common/net/process_identity{,_linux,_windows,_others}.go`: what a process is beside its path: its
  Flatpak app, its AppImage, its Windows services and its Store package family. Test:
  `common/net/process_identity_{linux,windows}_test.go`.
- `common/net/process_list{,_darwin,_linux,_windows,_others}.go`,
  `common/net/process_parent_{darwin,linux,windows,others}.go`: the running programs, for the rule
  editor, and the program that started one, for `children:` rules. Both work from the App Sandbox.
  Test:
  `common/net/process_{list_sandbox_darwin,parent,parent_linux,parent_sandbox_darwin}_test.go`.
- `common/net/tcp_connections{,_darwin,_linux,_windows,_others}.go`: lists the open TCP connections
  with their programs and resets one, for the mover that ends connections opened before the tunnel.
  On Linux `ListeningTCPAddresses` also lists the addresses of the listening sockets from the same
  /proc/net/tcp tables, so the mover keeps the connections the host accepted. Test:
  `common/net/tcp_connections{,_linux}_test.go`.
- `common/geodata/domain_matcher.go`, `common/geodata/ip_matcher.go`: the caches of parsed geodata
  are keyed by the version of the asset, so a swapped file is read again. The IP matcher keeps the
  order of the addresses it filters and does not lose one when coarse and fine prefixes are mixed.
  Test: `common/geodata/{asset_cache,ip_matcher_regression}_test.go`.
- `common/geodata/{geodat_loader,ip_matcher}.go`,
  `common/geodata/strmatcher/{collect,indexmatcher_mph,valuematcher_mph}.go`: upstream forces a
  garbage collection two or three times for every matcher, to keep the peak of the memory low. Each
  goes through all that the process holds, so 2,000 rules of one address each took 4.5 s to start.
  `strmatcher.CollectGarbage` collects at the same places, but only when the process has allocated
  1 MiB since the collection before the last one, on iOS 64 KiB, where 1 MiB raised the peak of a
  reload. Not since the last one: what a step drops may have been alive then. Test:
  `common/geodata/collect_test.go`.
- `common/geodata/domain_{matcher,registry}.go`,
  `common/geodata/strmatcher/{valuematcher_linear,matchergroup_mph}.go`, `app/dns/{dns,matched_rules}.go`:
  a rule for a domain that the configuration lists itself takes 53 bytes instead of 320 on iOS and
  Android, and 53 instead of 250 on the desktops. iOS and Android keep these names in the compact
  table of the geosites, with the matches in the same order. The parsed rules are kept only on the
  desktops and only where one of them names a geosite, for the reload. The DNS keeps the rules for
  its debug log as they are encoded and writes their text when it logs. Test:
  `common/geodata/inline_rules_test.go`, `app/dns/matched_rules_test.go`.

## Outbound handlers and server health

- `app/proxyman/outbound/outbound.go`: outbounds can be added, removed and selected while
  connections are routed: the cache of a balancer's selection is not filled from an older set, and
  handlers close outside the lock. `Manager.ReplaceHandlers` puts several outbounds in place under
  one lock, each in the place of its tag's or added, so the dispatcher (`app/dispatcher/default.go`,
  `app/router/router.go`) matches rules and resolves the handler in one revision across additions,
  restorations and removals. Test: `app/proxyman/outbound/replace_test.go`.
- `app/proxyman/outbound/outbound.go`: exact provider balancer selectors: a selector that starts
  with `elarni-exact:` picks the outbound with that tag, where upstream's selectors pick every tag
  with that prefix, so a provider's group holds exactly the servers it names. Test:
  `app/proxyman/outbound/select_test.go`.
- `app/proxyman/outbound/health.go`, `app/proxyman/outbound/handler.go`: an account of each server
  from its own traffic: dials that fail or hang, connections that sent bytes and wait for an answer,
  and the last time the server was heard. The failover selector in libXray reads it. It is kept only
  once somebody asked for it. Test: `app/proxyman/outbound/health_test.go`.
- `app/proxyman/outbound/{health,handler}.go`, `common/retry/retry.go`: when the failover leaves a
  failed server, its cleanup also ends that server's dials (not probes) in flight past the stall
  limit, with an error that no retry repeats. A dial that connected first keeps its connection, and
  its context until the connection closes. Test: `app/proxyman/outbound/health_test.go`,
  `common/retry/retry_test.go`.
- `app/proxyman/outbound/handler.go`: a server gets the sniffed name of a TCP connection instead of
  the address, as its own path may not reach the address the app picked, but only when the DNS of
  the profile gave the app that address for the name. An address from the static hosts is not such
  an answer. Direct outbounds and UDP keep the address.
- `app/proxyman/outbound/handler.go`: datagrams for a server that runs an unpatched Xray are limited
  to one 8 KiB buffer, `targetStrategy` resolves with this core's own DNS, and an invalid
  `sendThrough` range fails instead of dialing from another address. Test:
  `app/proxyman/outbound/handler_test.go`.
- `app/proxyman/outbound/{health,handler}.go`, `transport/internet/stat/connection.go`,
  `proxy/proxy.go`: the account watches a connection through a `CounterConnection`, which tells of
  its end (`Closed`) and has its write counter told before and after each write (`BeginWrite`,
  `AddAfter`). The unwrapping that lets Vision and the TUN writer move large batches works through
  it. While a read counter asks for `EachRead`, `CopyRawConnIfExist` does not splice, because the
  kernel counts spliced bytes only a megabyte at a time.
- `app/proxyman/outbound/{health,handler}.go`, `proxy/{tuic,shadowquic,wireguard}/client.go`,
  `transport/internet/stat/connection.go`: these three proxies open the sockets to their servers
  themselves, so the account did not see what waited there, and only the failover's own probe, every
  30 s, noticed a dead server. They now report each flow's dial (`WatchDial`) and bytes
  (`WatchFlow`). Test: `proxy/{tuic,shadowquic,wireguard}/account_test.go` with
  `internal/outboundtest/account.go`.
- `common/session/context.go`, `app/proxyman/outbound/handler.go`: a probe's context can carry a flag
  (`ContextWithProbeHeard`) that is set when the server itself was heard: its TLS or REALITY
  handshake over raw TCP ended, or a site took a connection through WireGuard. Test:
  `proxy/wireguard/account_test.go`, `Vendor/libXray/xray/failover_slow_line_test.go`.
- `app/observatory/burst/{ping,healthping}.go`, `app/observatory/observer.go`: sample counts,
  intervals and the number of checks in one round are bounded (256, 24 h and 1,024), and a round
  continues where the last one stopped. The observer waits at least 10 s between rounds. A direct
  ping follows no redirect, its timeout also covers the header of the reply, and at most 64 KiB of
  the reply are read. Test: `app/observatory/burst/{ping,healthping}_test.go`,
  `app/observatory/observer_test.go`.
- `app/proxyman/outbound/{health,handler}.go`: the account of a server is kept for each owner of its
  traffic, so a rule's own server or a group cannot spoil the failover's verdict. Test:
  `app/proxyman/outbound/health_test.go`.
- `app/proxyman/outbound/handler.go`: every proxy dials through `Handler.Dial`, which adds what
  Elarni keeps for each connection: the end of a probe with its caller, the account and the
  statistics. The context that the transport keeps holds the core only weakly, because HTTP/2 and
  gRPC keep a closed connection's timers for up to 30 minutes.
- `app/proxyman/outbound/handler.go`: when an outbound fails, what its server had already sent still
  reaches the app before the connection is cut (`pipe.FailReply`), and the error of a server whose
  address is only a name for its mask, as with XDNS (`internet.LogicalDestination`), is logged
  without its text, which can name hosts. Test: `app/proxyman/outbound/handler_test.go`.
- `app/proxyman/outbound/handler.go`, `proxy/freedom/freedom.go`: the replies of a UDP flow whose
  inbound maps addresses back itself, as the TUN does, keep their real sender; the outbound does not
  translate them a second time. Test: `proxy/tun/udp_fullcone_test.go`.
- `app/proxyman/outbound/handler.go`: `HasPerFlowGateway` tells that `sendThrough` takes the source
  address from each flow (`origin`, `srcip`), so VLESS gives such a flow no connection opened in
  advance. Test: `proxy/vless/outbound/preconn_core_test.go`.
- `internal/outboundtest/outboundtest.go`: makes the outbound handler that a proxy under test dials
  through.

## DNS

- `app/dns/dns.go`, `app/dns/config.{proto,pb.go}`, `app/dns/system.go`, `app/dns/types/system.go`,
  `infra/conf/dns.go`: ordered lookups. An optional System DNS step comes after the hosts and before
  FakeDNS and the servers. It is asked only for listed exact names and `*.` subdomain wildcards,
  through a platform resolver set with `dns.SetSystemResolver`, returns all its A and AAAA answers
  and falls through to the usual servers on a miss (config.proto field `systemLookup`, number 100).
  `proxy/dns/dns.go` does the same for the other record types. One platform exchange runs per name
  and type at a time, for forwarded types as for addresses, so a platform resolver whose question
  comes back through the tunnel waits for itself until the step's time ends instead of asking again.
  When the caller that asks goes away, those that wait ask again, so a listed name does not go to
  the usual servers because another connection closed. Test: `app/dns/system{,_native}_test.go`,
  `infra/conf/dns_system_test.go`.
- `app/dns/hosts.go`: fixed addresses take `*.` wildcards at any depth below the name, never the
  name itself. Exact names come first, then the longest wildcard, and there is one answer set.
- `app/dns/nameserver.go`, `app/dns/dnscommon.go`: an IPv6-only lookup ends at the first resolver
  that answers cleanly without records (NOERROR, not truncated, its answer section read to the end),
  in serial and in parallel query mode, instead of waiting for the next one. Test:
  `app/dns/empty_answer_test.go`.
- `app/dns/answers.go`, `app/dns/types/client.go`: the DNS remembers for which names it gave an
  address, for as long as the answer lives and at least an hour. The outbound handler and the direct
  outbound ask it whether a sniffed name belongs to the address. Lookups that only check a server
  standing by are not remembered. Test: `app/dns/answers_test.go`.
- `app/dns/views.go`, `app/dns/types/flow.go`: each rule set has a DNS of its own, and a flow asks
  the one it began with. `IsOwnLink` knows a query of the core's own DNS by the DNS that sent it,
  not by an inbound tag. Test: `app/dns/views_test.go`.
- `app/dns/nameserver{,_cached,_doh,_udp}.go`, `app/dns/cache_controller.go`: after a socket path
  change new queries leave a connection that may be dead, while queries in flight get 10 s to
  finish. A UDP query without an answer is sent once more after 1 s. A DoH connection has 16 s for
  its setup and outlives the query that asked for it, as others use it too. After a move to another
  server a lookup does not join a query that was sent before the move, and a failed answer is asked
  for anew. Test: `app/dns/{path_change,nameserver_retired,views}_test.go`.
- `app/dns/nameserver.go`, `app/dns/dns.go`: `ServerFor` tells the plain address of the server that
  the domain rules name for a name, for the DNS outbound. Test: `app/dns/dns_test.go`.
- `app/dns/fakedns/fake.go`: addresses keep the full width of their family for pools that begin with
  zero bytes, which `big.Int.Bytes` leaves out, and a cache size that is not positive is an error.
  Test: `app/dns/fakedns/fake_test.go`.
- `app/dns/fakedns/fake.go`: `TakeOver` gives a new core's FakeDNS pool of the same range and size
  the table and the lock of the old core's, which it keeps when it starts, so the addresses apps
  already hold stay valid through a switch.
- `proxy/dns/dns.go`: UDP answers keep the address records that fit 512 bytes, or the query's EDNS
  size within 512 to 1,232, instead of up to 8 KiB that the asker dropped. TCP answers larger than
  one 8 KiB buffer go out whole in several buffers, up to the 65,535 bytes TCP's length counts,
  instead of being dropped. A query for addresses with more than one question is refused with a
  format error. A lookup that fails is answered with SERVFAIL at once, after one more try when the
  tunnel moved to another server meanwhile. Queries for a name with a server of its own go to that
  server. Test: `proxy/dns/{dns,system_dns}_test.go`; `proxy/dns/export_test.go` opens internals to
  them.
- `proxy/dns/ipv6_check.go`, `proxy/dns/config.{proto,pb.go}`: the option `checkIPv6`. The outbound
  finds out with a TLS hello to two public services whether the outbound that the route of the
  asking inbound ends at (through loopbacks, whose outbound tells its inbound tag for this) reaches
  public IPv6. Only a TLS handshake record counts as an answer. While only IPv4 answers, the public
  addresses that routing would send to that same outbound, by their name or address, are left out of
  AAAA answers, never those of the static hosts, so apps stop sending IPv6 to a server that has
  none. The results are forgotten when the socket path changes, and the check ends with the handler.
  Test: `proxy/dns/ipv6_check{,_core}_test.go`.
- `proxy/dns/ipv6_check.go`: public AAAA records stay for an asker that a process rule sends to a
  freedom outbound or to an outbound the check found reaching IPv6. The query's own inbound is the
  asker's when no loopback re-entered it (the Windows and Linux TUN).
- `proxy/dns/ipv6_check.go`: a server group's check in one rule set replaces its check in the one
  before, so that moves between rule sets do not fill the table. Test:
  `proxy/dns/ipv6_check_test.go`.
- `proxy/dns/dns.go`: the answers for a name respect the address family its server is set to
  (`PreferredIPStrategy`): with IPv4, AAAA is answered empty, except for the static hosts, and with
  IPv6 the AAAA records stay without the check above. Test: `proxy/dns/ipv6_check_test.go`.
- `proxy/dns/rule_sets.go`: each rule set has its own settings of the DNS outbound, and every query
  on a connection uses the ones in use when it comes. Test: `proxy/dns/rule_sets_test.go`.
- `infra/conf/dns_proxy.go`, `proxy/dns/{config.proto,config.pb.go,dns.go,rule_sets.go}`: a range in
  a rule's `qType` stays a range (`q_type_ranges`), not a list of every type in it. Test:
  `infra/conf/dns_nil_test.go`, `proxy/dns/rule_sets_test.go`.
- `common/protocol/dns/io.go`: `WriteMultiMessage` writes a TCP message that spans several buffers,
  up to 65,535 bytes, as one. Test: `common/protocol/dns/io_test.go`.
- `app/dns/{views,dns,nameserver,cache_controller}.go`, `app/dns/types/flow.go`: names of a flow
  that a rule sends to its own server or group are resolved through that server, with a cache and
  connections of their own. At most 16 such DNS contexts exist, and a changed group retires only its
  own. A lookup that finds no room or whose context is gone fails with `ErrContextLimitExceeded` or
  `ErrStaleContext`, and a direct dial does not ask the system instead. Test:
  `app/dns/{views,nameserver_retired}_test.go`, `proxy/freedom/freedom_regression_test.go`,
  `transport/internet/flow_dns_test.go`.
- `app/dns/nameserver_{quic,tcp,doh,udp}.go`: such a DNS can be retired: its connections get a grace
  period and are then closed, together with the handshakes under way. Each query has a deadline on
  its stream or connection, a QUIC handshake does not hold the lock of the server, and a closed
  cache keeps no record. Test: `app/dns/nameserver_retired_test.go`.

## TUN, all platforms

- `proxy/tun/{handler,stack}.go`: `StackOptions.OnReadFailure` is called once when the tun ends the
  reading by itself, because it is closed or gone, not when the stack was closed first. The handler
  points it at the core instance that started it (`runtime.Instance.ReportInboundFailure`). Test:
  `proxy/tun/{handler,stack,stack_read}_test.go`.
- `proxy/tun/stack.go`: closing the stack ends the wait of its reader. A closed stack writes nothing
  more, also when a hold keeps the device open, but a packet it began to write in fragments goes out
  whole. Test: `proxy/tun/{stack_read,hold}_test.go`.
- `proxy/tun/stack.go`, `proxy/tun/stack_gone_{linux,unix,windows}.go`: the reader ends on
  EBADF, EBADFD, ENXIO and ENODEV, and on Windows on a corrupt ring. Any other read error is read
  past after a wait that doubles, and a repeating one is warned of once a minute with a count.
  Upstream ends the reading on any error, and with it every connection. Test:
  `proxy/tun/stack_read_test.go`.
- `proxy/tun/session_limits.go`: optional admission limits for the session table, which an embedder
  sets with `SetSessionLimits` (the Windows, Linux and Android cores do); without them sessions are
  unlimited. A full table evicts a session that is over, else the one idle longest, and refuses a
  new one when every session is busy. DNS flows have a table of their own, because the packets that
  Windows sends at a network change filled the UDP table and refused every lookup for 10 s. An idle
  DNS flow ends after 5 s and any other idle UDP flow after two minutes, the least a NAT may keep a
  mapping (RFC 4787). The open sessions are counted for the embedder
  (`inbound>>>tag>>>sessions>>>tcp` and `udp`). Test:
  `proxy/tun/{session_limits,udp_lifetime}_test.go`.
- `proxy/tun/tcp_lightweight.go`, `proxy/tun/stack.go`: a full table refuses a SYN before the
  handshake, when the app has not sent anything yet. The app gets a FIN when the response ends, not
  when the session closes, and a RST when the outbound was cut in the middle, which a FIN would pass
  off as the end of the reply. Test: `proxy/tun/{stack_app,mux_end}_test.go`.
- `proxy/tun/handler.go`, `proxy/tun/udp_fullcone.go`: every path loss that the system dialer
  reports for a flow's socket resets the app's TCP connection or ends its UDP flow, so the app
  connects again at once instead of waiting for its own timeout. Test:
  `proxy/tun/path_loss_test.go`.
- `proxy/tun/udp_fullcone.go`: all datagrams of one app socket share one flow and one outbound
  socket, so an app that asks STUN servers for its address and then talks to a peer shows them all
  the same port. A DNS datagram's flow also depends on its server, and a FakeDNS name that the rules
  send another way gets a flow of its own. FakeDNS addresses are mapped to real ones and replies
  come from the address the app used. A server that looked up the first name of a flow gives every
  answer from that host the name; when this core finds a later name at the same address, the answers
  from its port are that name's. At one port the two names cannot be told apart, and an address that
  the app uses for the host has its answers under the first name. A flow hands its whole backlog to
  the outbound in one read. Test: `proxy/tun/udp_{fullcone,flows,fake_names}_test.go`,
  `proxy/socks/udp_flow_ids_test.go`.
- `proxy/tun/udp_moves.go`: after the tunnel moved to another server the peers a socket already
  talks to keep their flow. The first new peer is routed by the rules now in use and starts a new
  flow when they send it another way. Test: `proxy/tun/udp_moves_test.go`.
- `proxy/tun/udp_owner.go`, `proxy/tun/{udp_fullcone,udp_moves,handler}.go`: on Android, while the
  router has process rules, a UDP port has its owner asked for again before it sends to a new peer,
  goes on after a second's pause or adds a query to a DNS flow, and each second beside its traffic.
  Another app on the port, or one that is not known, gets flows of its own. Datagrams that waited a
  second for a name or a route have it asked for again, and are dropped when the port changed hands.
  Test: `proxy/tun/udp_owner_test.go`.
- `proxy/tun/socket_flows.go`: `SocketFlows` gives app sockets that reach the core through another
  inbound the same treatment. The Apple packet bridge uses it: it opens one SOCKS5 UDP association
  for each app socket. Test: `proxy/tun/socket_flows_test.go`.
- `proxy/tun/stack.go`: `input` also drops packets, whatever their protocol, that come from an
  unspecified address or from the limited broadcast: nothing could answer them. Test:
  `proxy/tun/stack_test.go`.
- `proxy/tun/{tun,stack,packet,tcp_lightweight,handler}.go`: a tun can write the slices of a payload
  directly (`WritePacketParts`), so segments of an MTU of 9,000 bytes carry a full 8,960-byte MSS,
  with an unrolled little-endian checksum sum. On a tun with a large window (Windows) `TCPWriter`
  hands bulk downlink data (64 KiB or more) to a pipeline that starts when it is needed. The
  pipeline keeps its buffers, holds the sender back when it is full, splits large batches and gives
  up when the context ends or the app's window stays at zero. `TCPWriter.Draining` tells
  `pipe.CloseReply` and the session table that output is still being written. Test:
  `proxy/tun/perf_parts_test.go`.
- `proxy/tun/{handler,tcp_lightweight}.go`, `app/dispatcher/open_connections.go`,
  `common/buf/stats.go`: a reply that came whole stays for a slow app. The outbound is done with it
  once it is in the pipeline above, gives the connection up after policy `uplinkOnly` and cancels
  what it did not finish, which took the end of the reply from an app that needed longer. After
  `Close`, `Cancel` and `Fail` now leave the reply alone; `pipe.CloseReply` tells the writer that
  the reply is whole (`Whole`) before the time of `uplinkOnly` starts, which can be 0. `Close` gives
  up an app that took nothing for policy `connIdle`, and the dispatcher keeps the connection open
  until then (`Drained`), so a rule change, a server change and Stop still cut it. A reply that was
  cut is reset, as before. Test: `proxy/tun/slow_app_test.go`.
- `proxy/tun/{session_limits,tcp_lightweight}.go`: for a full session table, what an app
  acknowledges counts as activity, and a connection whose app ended its side is not over while a
  reply still waits for the app. An app that takes nothing for 10 s can be replaced, as before.
  Test: `proxy/tun/slow_app_test.go`.
- `proxy/tun/hold.go`, `proxy/tun/{handler,stack,tun_linux,tun_windows}.go`: a switch of the
  tunnel's core keeps the TUN device. While the hold of `HoldDevice` exists, the stopping core's
  handler gives its device to the hold instead of closing it. Its reads end without a close: by a
  read deadline in the past on Linux, by a flag and the read event of the Wintun session on Windows,
  which also flushes the DNS cache as `Close` does. The stack's reader is joined within 2 s. The
  next core's handler of the same configuration takes the device without setting it up again and
  reads it only after `Resume`. `End` closes a device that no handler took, once. Test:
  `proxy/tun/hold{,_linux,_windows}_test.go`.
- `proxy/tun/{udp_fullcone,udp_moves,socket_flows,handler}.go`, `app/routing/{udp,udp_moves}.go`: a
  UDP socket has one outbound flow for each owner its destinations are routed to, so one app socket
  can reach two servers, and a change of a group moves only the flows of that group. Test:
  `proxy/tun/{udp_fullcone,udp_moves,udp_fake_names}_test.go`,
  `app/routing/udp_dispatcher_moves_test.go`.
- `common/xudp/{flow_numbers,xudp}.go`, `common/session/context.go`,
  `proxy/tun/{udp_fullcone,udp_moves,socket_flows}.go`, `app/routing/{udp,udp_moves}.go`: each flow
  of an app socket behind `SocketFlows` or the UDP dispatcher has an XUDP id of its own. Of two
  flows with one id a server ends the first. The first flow of a socket has the id made of the
  socket's address, as upstream. Another one adds a number that no other flow of the process had,
  and a flow that starts again takes the number of the ended flow its peer was in last, unless a
  flow that lives has it. With the number it can get the socket the server kept, and what the ended
  flows' peers still send there. Each such answer keeps its sender, the peer as the app knows it: an
  ended flow knows its first peer by what the outbound called it, its later ones by their addresses,
  also those that this core looked up for a name. An address is asked for only at a port where it
  could be taken for the new flow's named peer. `GetGlobalID` notes in the flow that a server has
  its id, so behind an outbound without ids the ended flows are never asked. Known limits: the peers
  of the last 8 ended flows are remembered, and an answer by the name of an older one has the sender
  it had before, the new flow's first peer; an address that the app sent to in an ended flow stays
  itself when it is also that of the new flow's name. Test: `proxy/tun/flow_numbers_test.go`,
  `app/routing/udp_dispatcher_moves_test.go`, `common/xudp/xudp_test.go`,
  `proxy/socks/udp_flow_ids_test.go`.

## TUN on Windows

- `proxy/tun/tun_windows_wfp.go`: `ProgramAppID` makes the permit for this process from its long
  path, by which WFP knows a program also when a short 8.3 one started it. Test:
  `proxy/tun/tun_windows_test.go`.
- `proxy/tun/tun_windows.go`: the receive mutex is apart from the write lock, which lets writes run
  in parallel, and the adapter advertises a 2 MiB TCP window (window shift 6, earlier wakeups on an
  ACK). These changes raise the throughput of several streams at once. Test:
  `proxy/tun/perf_parts_test.go`.
- `proxy/tun/tun_windows.go`: the adapter is parked between connects, which saves Wintun's create
  and remove of about 1 s each. A parked adapter that was disabled, or whose start failed, is
  replaced by a fresh one, a device left disabled under the adapter's GUID is removed on a second
  attempt, and the start waits up to 3 s until an orphaned adapter is gone. `AdapterGUID` tells the
  embedder the GUID that a name stands for. `PrepareAdapter` opens the adapter while the embedder
  still prepares its core; `NewTun` waits for it, and an embedder whose core never took it closes it
  again. Test: `proxy/tun/tun_windows_test.go`.
- `proxy/tun/tun_windows.go`: `Close` does not end a Wintun session that the driver has ended
  because its adapter was disabled or removed: the driver has then closed the session's handle in
  this process, and closing the number again could hit another handle and crash the helper. The
  driver takes the adapter down before it marks the ring, so `Close` ends only the session of an
  adapter that is up; any other adapter it closes instead of parking, and the driver ends the
  session. Tests: `proxy/tun/tun_windows_test.go` and the `adapter-loss` case of
  `scripts/check-windows-vpn`.
- `proxy/tun/tun_windows.go`: every failure of `NewTun` (Wintun could not open or create the
  adapter, or start its session) wraps `tun.ErrAdapter`, so the Windows helper reports it as the
  driver's failure instead of the core's. Test: `proxy/tun/tun_windows_test.go`.
- `proxy/tun/tun_windows.go`: `tun.SetBeforeStart` sets a hook that `WindowsTun.Start` runs once
  with the adapter's LUID before routes, addresses, DNS settings or the flush of the DNS cache take
  effect. Test: `proxy/tun/tun_windows_test.go`.
- `proxy/tun/dns_flush.go`, `proxy/tun/tun_windows.go`: the start flushes the resolver cache of
  Windows in the background, with at most one more flush waiting behind the running one, while
  `Close` flushes before it returns, so no FakeDNS answers linger. Test:
  `proxy/tun/dns_flush_test.go`.
- `proxy/tun/route_next_hop.go`, `proxy/tun/tun_windows.go`: IPv4 routes go through another address
  of the adapter's own subnet instead of on-link, because mirrored WSL copies on-link routes to
  Linux as scope link and Docker then finds no free subnet under them (moby/moby#51863). On-link
  stay IPv6, routes wholly in multicast or to the limited broadcast, and routes inside the adapter's
  subnets. The adapter's addresses are set before its routes are added. Test:
  `proxy/tun/route_next_hop_test.go`.
- `proxy/tun/discovery.go`, `proxy/tun/tun_windows.go`: LAN discovery (multicast and the limited
  broadcast) stays on the physical network unless a route of the tunnel covers it. Windows gives
  every interface its own routes to these addresses, so the TUN's get a metric that loses. Test:
  `proxy/tun/discovery_test.go`.
- `proxy/tun/guest_mss.go`: the MSS of a SYN that the Windows stack did not send is capped at what a
  1,500-byte frame carries, because mirrored WSL gives its guest the TUN's MTU but drops larger
  replies (microsoft/WSL#41419). Test: `proxy/tun/guest_mss_test.go`.

## TUN on Linux and Android

- `proxy/tun/tun_fd.go`: a Linux or Android tun whose read fails with another error than EBADFD (the
  runtime poller says "not pollable" once it took the tun's EPOLLERR between two reads) reads as
  closed when TUNGETIFF answers EBADFD, the kernel's answer for a tun without its interface. A test
  that needs root deletes a real interface while the stack reads and between reads. Test:
  `proxy/tun/tun_fd_test.go`, `proxy/tun/tun_linux_gone_test.go`.
- `proxy/tun/tun_android.go`: `SetAndroidTunFD` duplicates the descriptor of the VpnService at once,
  so the service may close its own copy at any time. Without a descriptor the start fails, where fd
  0 would be taken for the TUN, and `Close` closes the descriptor once. Test:
  `proxy/tun/tun_android_test.go`.

## Direct outbound

- `proxy/freedom/freedom.go`, `common/buf/packet_from{,_unix,_windows}.go`: a direct UDP flow
  waits for a datagram without a buffer and borrows a pooled 64 KiB one to read it whole, on Unix
  and Windows. Each waiting flow held 64 KiB. Test: `common/buf/packet_from_test.go`,
  `proxy/freedom/udp_read_test.go`.
- `proxy/freedom/freedom.go`, `transport/internet/system_listener.go`: on Windows that read goes to
  the socket below the wrapper that a listener puts around it (`SystemUDPConn`). Test:
  `transport/internet/system_listener_udp_test.go`.
- `proxy/freedom/freedom.go`: when an IPv6 address cannot be reached the flow tries the sniffed name
  over IPv4, because on a host without IPv6 the app already has its connection. This holds only for
  a name that the core's DNS gave the app this address for, and never for a redirected target. A
  refused dial fails at once. Test: `proxy/freedom/freedom_test.go`.
- `proxy/freedom/freedom.go`: `AsIs` looks a name up in the core's static hosts first, which the
  system resolver cannot see. The final rules also check an address from the hosts before the dial,
  the blackhole delay ends with its context, a target with an empty name is refused before the dial,
  and negative fragment and noise sizes no longer panic. Test:
  `proxy/freedom/freedom_regression_test.go`.
- `proxy/freedom/freedom.go`: `Blocks` tells that the first final rule blocks everything, which is
  what a `blackhole` outbound builds. Without a delay such an outbound ends a TCP connection at once
  and cleanly, after its reply if it has one, not with the reset of a cut reply. A UDP flow is
  swallowed until it was silent for 30 to 90 s: ended at once, it would start again with each
  datagram. Test: `proxy/freedom/{blackhole,freedom}_test.go`.
- `proxy/refused_upload.go`: a TCP server that refuses an upload answers and closes without reading
  the rest. The upload fails then, and the outbounds returned at once, closed the connection and
  lost an answer that was not read yet. `Exchange.Run` runs the upload and the reply of every
  outbound (Direct, VLESS, VMess, Trojan, Shadowsocks, HTTP, SOCKS, Hysteria, TUIC, ShadowQUIC,
  WireGuard) and reads on until the answer ends, the connection is cut, or the server has said
  nothing for a second (`RefusedUploadReplyIdle`; not the policy's `downlinkOnly`, which Elarni sets
  to 0). The error is the one of the upload. Any other end of the upload, and UDP, are as before. A
  cut of the app's connection ends the wait.
  - It also starts the policy's times for one side alone, and closes a whole reply before the time
    for the app's side starts (`pipe.CloseReply`): that time can be 0, and the reply would pass for
    one that was cut. A reply that fails starts no time: its error ends the run, and a time of 0
    would cancel the connection first, so the cut reply passed for a whole one behind the SOCKS and
    HTTP inbounds.
  - A server can refuse the upload in its first write already, which holds all that the app sent
    while the outbound dialed. `buf.CopyOnceTimeout`, `buf.BufferedWriter.SetBuffered` and the
    outbounds that write it themselves mark its failure as one of writing (`buf.WriteError`), and
    `buf.IsWriteError` also knows a wrapped one (`common/buf/{copy,writer}.go`). VMess marks the end
    of the upload that it writes after the app's last byte the same way
    (`proxy/vmess/outbound/outbound.go`). `proxy/http/client.go` wrote all of it before it read
    anything; now only the first 8 KB, and the rest while it reads the reply.
  - A copy takes `io.EOF` for the end of what it reads, also when it comes from the write, and the
    upload passed for a whole one. gRPC's `Send` returns it once the server has ended the stream, so
    the write fails with `io.ErrClosedPipe` now
    (`transport/internet/grpc/encoding/{hunkconn,multiconn}.go`). A WebSocket with early data and
    the XMC mask shake hands with the first write, and a server that ends the connection meanwhile
    gave the app an empty reply with a clean end. That is `io.ErrUnexpectedEOF` now
    (`transport/internet/websocket/dialer.go`, `transport/internet/finalmask/xmc/client.go`).
  - Linux moves a reply between two sockets inside the kernel (splice) and the timer does not see
    it, so there the rest has that second in all. A splice that starts after the refusal does not
    lift this limit: `ActivityTimer.EndWithin` sets it, and `proxy/proxy.go` starts a splice with
    `ActivityTimer.Relax`, which does nothing from then on (`common/signal/timer.go`).

  Tests: `proxy/{refused_upload,cut_reply}_test.go`,
  `proxy/{freedom,tuic,shadowquic,wireguard}/refused_upload_test.go`,
  `proxy/freedom/refused_upload_linux_test.go`, `transport/internet/grpc/encoding/hunkconn_test.go`;
  `proxy/internal/refusaltest/refusaltest.go` holds what they share.

## Sockets and network changes

- `transport/internet/system_dialer.go`: `RequiredSocketController` is an embedding hook, set before
  the core starts, that binds each socket to the physical interface. Its errors abort the dial,
  unlike those of upstream's advisory controllers. Test:
  `transport/internet/required_controller_test.go`.
- `transport/internet/system_dialer.go`: an embedder reports through `internet.SocketPathChanged`
  that its required binding moved. Whatever holds long-lived sockets registers with
  `OnSocketPathChange` and opens them again there.
- `transport/internet/path_sockets{,_darwin,_linux,_unix,_windows}.go`: after a network
  change the TCP sockets whose source address is gone end at once; they would otherwise wait for a
  timeout of up to 15 minutes. A socket on an address that remains is checked for a dead peer and
  then gets its own settings back. The check does not end a live server that is slow or stops
  reading. Test: `transport/internet/path_sockets{,_linux,_unix,_windows,_samesource}_test.go`.
- `transport/internet/packet_sockets.go`: where the embedder binds sockets to an interface
  (Windows), a UDP socket whose interface no longer reaches its server is bound to the one that does
  when its owner can move (QUIC, WireGuard), and is closed otherwise. Test:
  `transport/internet/packet_sockets_test.go`.
- `transport/internet/{carrier_watch,route_state}.go`: a connection that carries many flows (QUIC,
  HTTP/2) is checked after a network change: one that answers keeps its flows, one that is dead is
  closed at once, and one without any route waits for the next network. Test:
  `transport/internet/carrier_watch_test.go`.
- `transport/internet/carrier_doubt.go`: a pooled connection can stop passing packets with no network
  change (a frozen flow, a lost NAT entry, a restarted server). When something was sent on it and
  nothing at all arrived for 2 s, it is asked with the probe of the check above; one that answers
  nothing for 2 s more is frozen. Both times grow with a long round trip, an idle connection has no
  timer, and without a route or across a network change there is no verdict. New flows go to another
  connection. The frozen one is not closed: it is asked for 30 s more, its flows go on if it is heard
  again, and new ones take it again if no other could be had. A QUIC one that is heard again gets a
  run of 24 PINGs within 1.2 s (`resume`, `CarrierProbe.Quic`), because its server learns only from an
  acknowledgement that it may go on sending, and asks for one with every 20th answer. The
  replacements for one server keep a growing distance, as a censor cuts off an address after a burst
  of handshakes. Upstream has no such check. Test: `transport/internet/carrier_doubt_test.go`.
- `transport/internet/udp_candidates.go`: Hysteria2, TUIC and XHTTP/3 race up to four addresses of a
  server name within their existing dial budget, capped at the caller's deadline. The next address
  starts when an attempt fails or after 2 s, earlier attempts keep running, and the first success
  cancels and closes the others. The addresses are ordered by `sortIPs` with the `happyEyeballs`
  settings, each family shuffled, and the dial starts with the address that answered last for the
  name, port and network (after a 0-RTT dial only once its handshake completes), which a socket path
  change forgets. A final mask keeps the one destination unless it says that it may be tried at each
  address (`SendsToDialedAddress`: salamander, gecko and udphop). A Hysteria2 password refusal ends
  the race with its own error, and TUIC's lookup of the name counts as probe work. The tests use a
  silent [::1] address. Test: `transport/internet/udp_candidates{,_mask}_test.go`,
  `transport/internet/{hysteria,splithttp}/next_address_test.go`, `proxy/tuic/next_address_test.go`.
- `transport/internet/redial_backoff.go`: `RedialBackoff` waits 0.5, 1, 2, 4 and then 8 s after
  failed dials in a row, because a censor's rule cuts an address off after a burst of handshakes. A
  successful dial or a socket path change ends the wait. Hysteria2 and TUIC use it (see their
  sections). Test: `transport/internet/redial_backoff_test.go`.
- `transport/internet/dialer.go`: a flow asks the DNS it began with, also when its outbound dials
  after the tunnel moved to another server. SRV and TXT address strategies check their labels, empty
  records and invalid targets, have 5 s, and fail the dial when the lookup fails. The lookup goes to
  the name server that the domain rules name, through the protected dial of the core where one is
  needed. Test: `transport/internet/{flow_dns,dialer_strategy}_test.go`.
- `transport/internet/config.go`: each outbound has its own state of its masks, such as the XDNS
  query budget (`Owned`). Test: `transport/internet/finalmask/xdns/counters_test.go`.
- `transport/internet/system_listener.go`: a larger UDP send buffer on Apple systems, whose default
  rejects valid large datagrams. A listener on any free port, which is that of a SOCKS UDP
  association, does not set `SO_REUSEPORT`: Linux may give such a socket the port of another one,
  and then divides the datagrams between the two. Test:
  `transport/internet/system_listener_udp_test.go`.
- `transport/internet/udp_port_{darwin,other}.go`: on Apple systems a dialed UDP socket takes a port
  that an IPv4 socket picked. The system gives a socket of both families a port without a look at
  the IPv4 sockets, and on a port one of them holds, in any process, that one gets the IPv4 answers.
  Upstream's own guard against such a port (`avoidDarwinTunUDPPort` in
  `transport/internet/system_dialer.go`) runs on iOS too. Test:
  `transport/internet/udp_port_test.go`.
- `app/routing/{udp,udp_moves}.go`: a flow of the UDP dispatcher ends after an idle time, by replies
  alone where every datagram asks for an answer (`KeptByReplies`), so a silent relay is left behind.
  After the tunnel moved to another server, new destinations of an open association follow the rules
  now in use. A flow whose outbound ended takes no more datagrams, but still hands over the replies
  it holds; a send in that moment closed it with them. Test:
  `app/routing/udp_dispatcher_{idle,moves,ended}_test.go`.
- `common/net/net.go`: a miss in the cached list of local addresses reads the list again, as a TUN
  adapter or an IPv6 address may have appeared, and per-app routing would be skipped for its
  connections.
- `transport/internet/{dialer,system_dialer,udp_candidates}.go`, `common/session/context.go`: a
  scheduled check reports the address of every dial it makes and may be told to wait, so checks of
  servers that share an address keep their distance (`xray/probe_scheduler.go` in libXray). Such a
  check dials one address instead of racing several, but what outlives it, as a tunnel that its flow
  opened, dials like any other afterwards (`DialsForProbe`). A `dialerProxy` hop ends with the
  connection over it when that is a probe's, so that a probe that was given up dials nothing more.
  The name of a server is resolved with the DNS of its flow. Test:
  `transport/internet/{flow_dns,udp_candidates,redirect}_test.go`.

## TLS, REALITY and uTLS

- `transport/internet/tls/config.go`, `transport/internet/tls/config.{proto,pb.go}`,
  `infra/conf/transport_security.go`: an explicit policy for certificate checks: `allowInsecure` is
  kept as an opt-out of old profiles that 3x-ui still exports, a null certificate is rejected, and a
  custom CA that cannot be read fails instead of falling back to the system's. Session resumption is
  off where a certificate is pinned or checked by another name, because a resumed session would skip
  the check, and other sessions are cached per policy. Test: `infra/conf/client_tls_test.go`,
  `transport/internet/tls/config_security_test.go`.
- `transport/internet/tls/config.go`: the pool of bundled roots is built by a function of its own
  (`rootPool`), so that a test can check that it keeps the distrust date of a root. Another test
  fails when the bundle has no such date for a root that Mozilla trusts only for older
  certificates. Test: `transport/internet/tls/bundled_roots_test.go`.
- `transport/internet/tls/config_{other,windows}.go`: a certificate that cannot be added returns an
  empty pool with the error; without a pool Go would trust every CA of the system.
- `transport/internet/tls/tls.go`: the versions and ciphers of the configuration are checked against
  what a uTLS hello negotiated, as the presets overwrite them, and a resumed uTLS session checks the
  certificate again. Client handshakes have a time limit (`HandshakeTimeout`).
- `transport/internet/tls/tls.go`: "random" picks a hello that current REALITY servers accept. A
  test pins that the "firefox" fingerprint completes a handshake with a server that picks P-256.
  Test: `transport/internet/tls/fingerprint_{keyshare,mlkem}_test.go`.
- `transport/internet/tls/tls.go`, `transport/internet/reality/reality.go`: uTLS and REALITY client
  connections pack small buffers into full ones before writing, since each write is a TLS record and
  a system call.
- `transport/internet/tls/tls.go`, `transport/internet/reality/reality.go`: a uTLS client connection
  over TLS 1.3 frees the state of its finished handshake (`DropHandshakeState`): hello, extensions
  and private keys, 17 KB for each open connection. REALITY does so after it verified the server,
  which reads the hellos. A TLS 1.2 connection keeps the state, as a browser's hello allows one
  renegotiation and uTLS reads it then. Test:
  `transport/internet/{tls,reality}/handshake_state_test.go`.
- `transport/internet/tls/ech.go`: the caches of ECH configurations and DNS clients are bounded, as
  is the body of a DNS-over-HTTPS answer. Test: `transport/internet/tls/ech_test.go`.
- `transport/internet/reality/reality.go`: a fingerprint without an X25519MLKEM768 key share is
  swapped for the nearest one that has it, because REALITY servers since Xray 26.9.8 hand such
  hellos to the cover site (XTLS/Xray-core#7259). The `randomizednoalpn` hello goes out without
  ALPN, the swap of a randomized fingerprint is logged once, and the auth key is made with the
  X25519 key that the server reads. Test: `transport/internet/reality/fingerprint_test.go`.
- `transport/internet/reality/reality.go`: the spider that visits the cover site has limits for its
  time, the size of a page, the paths it keeps, its ranges and its workers. One crawl at a time runs
  for a server name, and the connection of another is closed. A failed handshake closes its socket
  unless a crawl goes on over it. Test: `transport/internet/reality/spider_test.go`.

## XHTTP

- `transport/internet/splithttp/request_lifetime.go`, `transport/internet/splithttp/client.go`: a
  shared connection is retired only on a transport failure or when its own setup or response limit
  passes, not when a caller gives up. The setup limit can be shortened in tests. Test:
  `transport/internet/splithttp/request_lifetime_test.go`.
- `transport/internet/splithttp/client.go`: the work of a probe is joined before the probe ends, the
  end of a download is synchronized with its reader, and uploaded bytes are counted before a buffer
  passes to the transport. Test: `transport/internet/splithttp/probe_close_linux_test.go`.
- `transport/internet/splithttp/connection.go`: `splitConn.Close` reports the error of closing the
  reader. Test: `transport/internet/splithttp/connection_test.go`.
- `transport/internet/splithttp/mux.go`: XMUX steers new streams away from connections busy
  downloading, whose queue at the server a new stream would wait behind. A latency harness on
  loopback behind a build tag measures it. Test:
  `transport/internet/splithttp/{mux,loaded_latency}_test.go`.
- `transport/internet/splithttp/mux.go`: UDP flows other than QUIC get a connection of their own
  within `maxConnections`, and TCP streams keep the rest. The megabytes of a download's HTTP/2
  window, queued at the server in front of a call or game, would delay it by seconds. The test runs
  on an emulated line of 20 Mbps and 50 ms, whose emulator the latency harness shares. Test:
  `transport/internet/splithttp/{realtime,line}_test.go`.
- `transport/internet/splithttp/{mux,client,dialer}.go`: on a path of 150 ms or more the second of
  several streams that start within 250 ms of each other opens another connection, as far as
  `maxConnections` allows, instead of all sharing the congestion window of the warm one. On a shorter
  path that gains little, and a call beside downloads waits longer. A stream on its own takes the
  warm connection and none is dialed ahead for it: that one closed unused after 2 s. A connection
  that does not come up is tried once a minute, also one opened because the warm one is busy, on any
  path: flows take the warm one meanwhile. One dialed with 0-RTT has come up once its server answered.
  The round trip is that of the TCP dial or the least one of QUIC. Test:
  `transport/internet/splithttp/{mux,rotation,path_change}_test.go`.
- `transport/internet/splithttp/dialer.go`: a handshake that may end in HTTP/2, by configuration or
  by the server's ALPN, is hedged with a second one after 1 s, as all requests of a client wait for
  the same connection attempt.
- `transport/internet/splithttp/{dialer,mux}.go`: the XMUX clients close with their outbound (the
  dialer's `Close`), also rotated ones that still carry streams. Dials in flight end, and a closed
  dialer refuses new ones. Test: `transport/internet/splithttp/{mux,connection}_test.go`.
- `transport/internet/splithttp/{dialer,mux}.go`: packet-up finishes the TLS handshake of the next
  connection before it moves its posts there and goes on posting on the old one meanwhile, for at
  most 64 requests past its limit. A rotation by request count so does not hold uploads for a TCP
  and TLS handshake. A connection made ahead that no request takes within 2 s is closed, before
  Xray's server drops it. Test: `transport/internet/splithttp/rotation_test.go`.
- `transport/internet/splithttp/{client,mux}.go`: posts and the current upload connection of a
  session hold their XMUX connection open, so retiring an HTTP/3 connection does not close it under
  posts in flight.
- `transport/internet/splithttp/rotation_test.go`: also pins that the posts a front server left
  unprocessed at a graceful GOAWAY are sent again (`TestPacketUpSurvivesFrontServerGoAway`).
- `transport/internet/splithttp/{h1_conn,client}.go`: with HTTP/1.1, also where the server's ALPN
  chose it, packet-up pipelines posts on a pool that reuses its connections. A post counts as
  written once it is on a connection, and every response is read in order, so a rejected post fails
  the session. Only posts that a server provably did not read (after `Connection: close` or a clean
  close) are sent again. Idle and retired connections are closed, also one that a post returns after
  its client closed, and `Close` ends the pool's dials in flight. Test:
  `transport/internet/splithttp/{h1_conn,h1_upload,connection}_test.go`.
- `transport/internet/splithttp/dialer.go`: the stream window of the HTTP/2 client is at most 2 MiB
  on Android, because each stalled download keeps its window full, and 1 MiB on iOS, where the
  memory of the packet tunnel is limited. The `h2Params` of a profile can lower it there but not
  raise it. Computers take the window of `common/http2` or of `h2Params`. `h2Params` that cannot be
  read fail every dial. The tests also pin that uploads keep to the smallest frame size of the
  specification. Test: `transport/internet/splithttp/{h2window,h2_frame_size,h2_ping}_test.go`.
- `transport/internet/splithttp/dialer.go`: an HTTP/2 connection follows the frames its client
  writes, so the PING that checks it after a network change goes between two of them. A connection
  whose ALPN chose HTTP/1.1 gets no PING and takes no part in that check. Test:
  `transport/internet/splithttp/{h2_ping,alpn}_test.go`.
- `common/http2/alpn.go`: a dial that several requests wait for outlives the one that started it,
  and each request leaves with its own context. A negotiation that ended with its starter is
  repeated for a request that still has time. The connection used for ALPN closes when no request
  takes it within 2 s, as Xray's server drops one that stays silent for 4 s. Test:
  `common/http2/elarni_test.go`.
- `transport/internet/splithttp/dialer.go`: XHTTP/3 uses the address race of `udp_candidates.go`,
  path-MTU discovery on Android, and no more sessions per connection than the server's stream limit
  takes, so a request does not wait for a free stream until its limit retires the whole connection.
  Test: `transport/internet/splithttp/{next_address,h3_stall}_test.go`.
- `transport/internet/splithttp/dialer.go`: after a network change a connection that does not answer
  is closed, one without any route waits, and a burst of changes is handled once. Test:
  `transport/internet/splithttp/{path_change,setup_path_change,gap}_test.go`.
- `transport/internet/splithttp/{dialer,client,mux,request_lifetime}.go`: new sessions keep off a
  connection that stops passing packets (`carrier_doubt.go`) instead of joining it until the setup
  bound of 16 s. It leaves the pool once another one is up. Limit: a client that opened a second
  HTTP/2 connection, past the server's stream limit, watches the latest only, and new sessions may
  join the earlier one until the setup bound as before. Over HTTP/3 the other connection dials for
  that whole bound (`persist`), as HTTP/2 does: a handshake ends after 5 s, and its sessions ended
  with it in an outage that the old connection outlived. Test:
  `transport/internet/splithttp/frozen_test.go`.
- `transport/internet/splithttp/dialer.go`: a REALITY handshake that the cover site answered leaves
  the socket to the spider, as RAW and gRPC do, instead of closing it at once; a disconnect still
  closes it. Test: `transport/internet/splithttp/reality_spider_test.go`.
- `transport/internet/splithttp/dialer.go`: redirects are not followed. Test:
  `transport/internet/splithttp/redirect_test.go`.
- `transport/internet/splithttp/hub.go`: the HTTP/3 server allows 1,024 streams, as Hysteria's does,
  and uses path-MTU discovery on Android. With quic-go's 100 the 101st request of a client waited
  into its timeout.
- `transport/internet/splithttp/upload_queue.go`: a post that arrives again while the first copy is
  half read is not read from its start. Test: `transport/internet/splithttp/upload_queue_test.go`.
- `infra/conf/transport_method.go`, `transport/internet/splithttp/dialer.go`: a null `extra` counts
  as unset. `scMaxEachPostBytes` has to be positive and its range in order, and a dial with a size
  of 0 or less is an error instead of a panic that stops the process. Test:
  `infra/conf/xhttp_{extra,post_size}_test.go`, `transport/internet/splithttp/post_size_test.go`.

## WebSocket, gRPC, HTTPUpgrade, RAW and mKCP

- `transport/internet/websocket/connection.go`: a heartbeat ping has a deadline of 5 s. Tests pin
  that the heartbeat ends with the connection, and that the responses still queued are delivered
  when a stream completes. Test: `transport/internet/websocket/{connection,delay_dial}_test.go`.
- `transport/internet/websocket/dialer.go`: the dial, TLS and upgrade handshakes share one time
  limit, and a failed TLS handshake closes its socket. Closing a connection whose delayed dial is
  still running ends that dial, and deadlines set before it hold for its connection. Test:
  `transport/internet/websocket/{dialer,delay_dial}_test.go`.
- `transport/internet/grpc/encoding/{hunkconn,multiconn}.go`: received hunks are copied into pooled
  buffers. Releasing the slices that protobuf owns into the pool raised the heap goal during
  downloads. Test: `transport/internet/grpc/encoding/hunkconn_test.go`.
- `transport/internet/grpc/dial.go`: the dialer's `Close` closes every client of the outbound, also
  retired ones and ones with streams. A probe has a client of its own with one attempt to dial. The
  dials use this core's own DNS and outbounds, and a TLS handshake has a time limit, since gRPC
  gives a dial up to 23 s. Test: `transport/internet/grpc/dial_test.go`.
- `transport/internet/grpc/dial.go`: after a network change new flows go to a new connection and the
  old one closes once its flows end, or at once when it does not answer a health check. Test:
  `transport/internet/grpc/path_test.go`.
- `transport/internet/grpc/dial.go`: a connection that stops passing packets is replaced for new
  flows (`carrier_doubt.go`) instead of taking them until TCP gives up after 16 minutes. The question
  is a health check, asked only after a silence, because a server closes a connection that pings
  often. Test: `transport/internet/grpc/frozen_test.go`.
- `transport/internet/grpc/{crowded,dial}.go`: on a path of 150 ms or more, once every connection to a
  server carries two flows that have downloaded for 3 s, another one is dialed for the flows to come,
  up to three. The limit is for these: beside connections that a network change or a freeze left with
  their flows, the one that takes over is always dialed. All flows shared one congestion window
  before. Pages open none, and a flow never moves. Test: `transport/internet/grpc/crowded_test.go`.
- `transport/internet/httpupgrade/dialer.go`, `transport/internet/raw/dialer.go`: the TLS and
  upgrade handshakes have a time limit and release their socket on failure, since a handshake that a
  censor swallows waits for the kernel to give up. HTTPUpgrade keeps the bytes that came with the
  reply. Test: `transport/internet/{httpupgrade,raw}/dialer_test.go`.
- `transport/internet/kcp/{receiving,connection}.go`: closing a receiver is synchronized with its
  readers and releases its segments.
- `transport/internet/kcp/{dialer,connection}.go`: outgoing segments are sized to fit what one XDNS
  question carries. Test: `transport/internet/kcp/xdns_limits_test.go`.
- `transport/internet/kcp/{output,sending}.go`: a write that FinalMask refuses for want of credit
  (`internet.ErrBackpressure`) leaves the segment as not yet sent. Test:
  `transport/internet/kcp/xdns_limits_test.go`.
- `transport/internet/kcp/{dialer,connection}.go`: the dialer of an outbound keeps its XDNS
  connections. Once it is closed, those that are closed end at once, also one whose dial ends later.
  Their closing exchange with a server that nobody reaches would hold the questions that the next
  one needs. Test: `transport/internet/kcp/xdns_orphan_test.go`.
- `transport/internet/kcp/connection.go`: a packet that arrives, or a state that changes, while a flush
  runs is later than the time the flush took. The flush took it for 49 days of silence and ended the
  connection. Upstream has the bug (v26.12.22). Test: `transport/internet/kcp/flush_test.go`.
- `transport/internet/stat/connection.go`: the counting connection tells the health account of each
  server about its writes and when it closes.
- `transport/internet/masque/dialer.go`: a comment says why the packet connection closes before the
  QUIC transport. `transport/internet/masque/connectip/proxy.go`: `HTTPStream` of our quic-go
  returns no error.

## FinalMask and XDNS

- `transport/internet/finalmask/xdns/resolver_tcp.go`: `Close` waits for the workers of a TCP
  resolver, their number stays within 1 to 64, and a worker gives up an answer after 5 s, as a
  resolver that drops a query would take its worker out for good. Test:
  `transport/internet/finalmask/xdns/resolver_{tcp,regression}_test.go`.
- `transport/internet/finalmask/xdns/resolver_doh.go`: the dial and TLS handshake of a
  DNS-over-HTTPS resolver have a time limit, an unknown congestion control is an error instead of a
  panic, and a resolver has at most 64 workers. A test pins that a failed QUIC dial closes its
  packet connection. Test: `transport/internet/finalmask/xdns/resolver_{doh,regression}_test.go`.
- `transport/internet/finalmask/xdns/{config,domain}.go`, `infra/conf/transport_finalmask.go`: XDNS
  opens sockets only to its resolvers. Its configuration tells FinalMask that it handles the dial
  (`HandleDial`), so the logical server address of the outbound is never looked up or given a
  socket. The log names the capacity of a question without the tunnel suffix. Test:
  `transport/internet/finalmask/xdns/ownership_test.go`, `infra/conf/r2_config_security_test.go`.
- `transport/internet/finalmask/xdns/{client,pending,resolver_udp,resp}.go`: XDNS accepts only an
  answer to a question it sent and still waits for (DNS ID, exact question, class, 10 s expiry, a
  bounded number per resolver), and only from the resolver's address. Decoded answers are capped at
  the buffer. `Close` cancels a blocked send or a UDP redial and joins the goroutines. A client ends
  with its outbound, and its reader ends only once every credit is back. Test:
  `transport/internet/finalmask/xdns/{pending,ownership,deadline}_test.go`.
- `transport/internet/finalmask/xdns/{limits,client,resolver,resolver_udp}.go`,
  `transport/internet/finalmask/xdns/resolver_{tcp,doh}.go`, `transport/internet/finalmask.go`:
  every question is paced under an account of the whole process: rate, burst, unanswered questions
  and clients, with half the clients on a phone. A question takes its turn inside `Resolver.Send`
  right before it leaves (after a UDP redial, at a free TCP or DoH worker), and the next turn counts
  from the end of its write. A question past its deadline is never sent; a UDP write still under way
  at the deadline ends with its socket. The credit of a question that expired, or that its resolver
  did not send, returns once: `Send` has a deadline and reports it. A write whose questions would
  not leave within `MaxWait` is refused with `internet.ErrBackpressure`, which mKCP treats as not
  yet sent. Test: `transport/internet/finalmask/xdns/{limits,pacer}_test.go`.
- `transport/internet/finalmask/xdns/{limits,config,domain,client,server,resolver_udp}.go`,
  `transport/internet/finalmask/xdns/config.{proto,pb.go}`, `transport/internet/config.go`,
  `infra/conf/transport_finalmask.go`: the sockets of one outbound share the query budget its
  provider sets (`queries_per_second`, 1 to 1,000), and negotiated UDP answers may be up to 16 KiB.
  The traffic fixtures of libXray allow for closing mKCP clients while the default query limits
  hold. Test: `transport/internet/finalmask/xdns/provider_test.go`.
- `transport/internet/finalmask/xdns/{counters,client,pending,resp,config}.go`,
  `transport/internet/finalmask/xdns/resolver_{tcp,doh}.go`, `transport/internet/config.go`,
  `app/proxyman/outbound/handler.go`: XDNS counts for each outbound handler what became of its
  questions and replies, each once: refused, delayed, written, handed to a worker, failed, unsent
  and expired questions, valid answers, empty ones too, and the replies it rejected.
  `ToMemoryStreamConfig` gives the mask of each stream config an owner of the counts
  (`Config.Owned`, which keeps `HandleDial`), and `Handler.UDPMasks` lists the masks. Test:
  `transport/internet/finalmask/xdns/counters_test.go`,
  `transport/internet/kcp/xdns_counters_test.go`.
- `transport/internet/finalmask/xdns/{client,resolver_tcp,resolver_doh}.go`,
  `transport/internet/finalmask.go`, `transport/internet/kcp/dialer.go`,
  `transport/internet/system_dialer.go`, `proxy/vless/outbound/outbound.go`,
  `app/proxyman/outbound/handler.go`: errors and logs of an XDNS stream name neither its resolvers
  nor its logical server (`LogicalDestination`, `Unnamed`). The DoH resolver reports a refused query
  by its status code, and an answer it could not read by its kind, without its URL or headers.
  VLESS, also in the errors of a multiplexed carrier, and the outbound handler hide the raw error
  text of such a stream and keep `Unwrap` and `Cause`. Test:
  `proxy/vless/outbound/logical_server_test.go`,
  `transport/internet/finalmask/xdns/resolver_doh_test.go`.
- `transport/internet/finalmask.go`, `transport/internet/finalmask/{salamander,udphop}/config.go`:
  `UDPMasks` names the masks around the datagrams of a dial, and `SendsToDialedAddress` marks those
  that send to the dialed address. The UDP transports check both before they try the addresses of a
  name in turn.
- `transport/internet/finalmask/noise/{conn,lua}.go`, `transport/internet/finalmask/udphop/conn.go`:
  their random ranges follow `RandBetween`, which includes the upper end, and noise sizes are
  limited to one datagram. Test: `transport/internet/finalmask/noise/conn_test.go`.
- `transport/internet/finalmask/udphop/{config.proto,config.pb.go,conn.go}`,
  `infra/conf/transport_finalmask.go`: the ports to hop between stay ranges (`remote_ports` is a
  `PortList` in a new field), not a list of every port. Test:
  `transport/internet/finalmask/udphop/ports_test.go`, `infra/conf/udphop_test.go`.
- `infra/conf/transport_finalmask.go`: `udphop` refuses a port past 65535 written as a number, as it
  did one in a text, instead of cutting it to 16 bits. Test:
  `Vendor/libXray/share/client_compatibility_test.go`.
- `transport/internet/finalmask/fragment/conn.go`: sizes are checked before use. Test:
  `transport/internet/finalmask/fragment/conn_test.go`.
- `transport/internet/finalmask/header/custom/udp.go`: a full delivery queue drops its oldest
  datagram instead of blocking the reader, which has to see handshake replies and socket errors.
  Several writes can wait for the reply of one address, `Close` ends them, and the variables they
  share are synchronized. Test: `transport/internet/finalmask/header/custom/udp_regression_test.go`.
- `transport/internet/finalmask/xicmp/client.go`: an invalid address is an error instead of a panic,
  after the sockets are closed. Tests pin that a failed or closed client of `realm` and `xicmp`
  closes every socket it opened. Test: `transport/internet/finalmask/{realm,xicmp}/client_test.go`.
- `transport/internet/finalmask/proxyprotocol/config.go`: without the source address of an inbound a
  PROXY header is an error, where it would name this machine. Test:
  `transport/internet/finalmask/proxyprotocol/client_test.go`.
- `transport/internet/finalmask/xmc/{client,protocol_probe}.go`: the time that the last data has to
  go out in, and that of the question for the server's version, end by closing the connection. One
  that goes through another outbound (`dialerProxy`) has no deadlines, so both waited for as long as
  that outbound did, and the change to another server with them. Test:
  `transport/internet/finalmask/xmc/chained_test.go`.
- `infra/conf/transport_finalmask.go`: the `yggdrasil` account of the `minecraft` mask is refused.
  Its login opens connections past the dialer and the socket protection of the outbound, so they
  would go into the tunnel that waits for them. The TURN mask is not copied.

## Hysteria2

- `transport/internet/hysteria/dialer.go`: the dial and its authentication request have a time limit
  of 10 s, since the reply may never come.
- `transport/internet/hysteria/dialer.go`: a stream past the server's stream limit waits for credit
  instead of failing, without holding the client's lock. Test:
  `transport/internet/hysteria/streams_test.go`.
- `transport/internet/hysteria/{dialer,conn}.go`: the dialer's `Close` closes its connections, also
  those in use, and ends a dial under way. Test:
  `transport/internet/hysteria/{dialer,conn}_test.go`.
- `transport/internet/hysteria/dialer.go`: `newQuicConfig` builds the client's QUIC configuration,
  so tests can use it, with path-MTU discovery on Android and a keep-alive of 10 s unless the
  profile sets one. The tests of stalled downloads for Hysteria2 and XHTTP/3 run it against the
  patched quic-go. Test: `transport/internet/hysteria/{stalled_streams,path}_test.go`,
  `transport/internet/splithttp/h3_stall_test.go`.
- `transport/internet/hysteria/dialer.go`: the client races the addresses of its server name
  (`udp_candidates.go`), remembers the one that answered and stops at a password refusal with that
  error. Test: `transport/internet/hysteria/next_address_test.go`.
- `transport/internet/hysteria/dialer.go`: after a failed dial, which is one whole race of a name's
  addresses or a refused password, the client waits as `RedialBackoff` says. A flow that comes
  meanwhile takes a usable connection from before a socket path change at once, asking it no longer
  than the step, else waits within its own deadline. The flows that wait for one step share the one
  dial after it and get its result, even when it fails at once; its timeout starts then. A flow that
  gave up starts no dial. Test: `transport/internet/hysteria/redial_test.go`.
- `transport/internet/hysteria/dialer.go`: a flow whose dial failed also asks such a connection. It
  waits for another flow to free a stream there no longer than the step, or than `probeBound` when
  no step runs, and then gets the dial's error instead of waiting until its own end. Test:
  `transport/internet/hysteria/failed_dial_test.go`.
- `transport/internet/hysteria/dialer.go`: after a network change a connection that answers keeps
  its streams, a dead one is closed and one without a route waits for the next network. Test:
  `transport/internet/hysteria/{path,gap,unreachable_unix,unreachable_windows}_test.go`.
- `transport/internet/hysteria/{dialer,conn}.go`: a connection that stops passing packets is replaced
  for new streams (`carrier_doubt.go`) instead of taking them until its idle timeout of 30 s. The
  dial is one like any other, with the same spacing after failures. Limit: a stream that waits for the
  server's stream credit has sent nothing, so it starts no question; if no other flow sends either, the
  idle timeout decides as before. Test: `transport/internet/hysteria/frozen_test.go`.
- `transport/internet/hysteria/dialer.go`, `proxy/tuic/client.go`: when the dial after a network
  change fails, new flows go on over the old connection only if no address of the server's name
  refused it and one was out of reach (`UDPDialFailures` in `transport/internet/udp_candidates.go`).
  The error of a dial over several addresses wraps only the last failure, which hides a certificate
  refused at another address. The flows that wait for the next dial after a refusal keep off the old
  connection too. Test: `transport/internet/hysteria/{next_address,path}_test.go`,
  `proxy/tuic/{next_address,path,redial}_test.go`.
- `transport/internet/hysteria/hub.go`: the server uses path-MTU discovery on Android.
  `infra/conf/transport_method.go` has only a comment on the rates of Hysteria.
- `transport/internet/hysteria/congestion/bbr/bbr_sender.go`,
  `transport/internet/hysteria/congestion/brutal/brutal.go`: packets that only acknowledge are not
  charged to the pacer (RFC 9002, section 7.7). A masked socket is read one datagram at a time, so
  the client acknowledges far more often; the acknowledgements used up the budget, the flow control
  update waited 115 to 140 ms and the server stood still. Test:
  `transport/internet/hysteria/congestion/pacing_test.go`.
- `transport/internet/{udp_buffers,udp_buffers_linux,udp_buffers_other}.go`,
  `transport/internet/finalmask.go`: every UDP dial of a stream, masked or not, asks for the large
  socket buffers itself, because quic-go cannot reach the socket behind a mask and bursts overflow
  the system default. WireGuard's bind uses the same code. Test:
  `transport/internet/udp_buffers_test.go`.
- `proxy/hysteria/{client,protocol}.go`: a datagram that would need more than 255 fragments, or
  whose header leaves no room for data, is refused. Tests also pin that each buffer gets an address
  of its own, as later handlers rewrite it. Test: `proxy/hysteria/{client,protocol}_test.go`.

## TUIC

- `proxy/tuic/client.go`, `proxy/tuic/config.{proto,pb.go}`, `infra/conf/tuic.go`: a TUIC v5 client
  on a pinned sing-quic. It opens its UDP sockets through `RequiredSocketController` and always uses
  TLS. Its settings are read strictly: unknown and repeated fields are errors, so that import, share
  links and backups lose nothing. Test: `infra/conf/tuic_test.go`, `proxy/tuic/client_test.go`.
- `proxy/tuic/client.go`: the CONNECT goes out alone after 100 ms without a first payload, or once
  the client half-closes without one, so servers that speak first (SMTP, IMAP, MySQL) are reached.
  Test: `proxy/tuic/client_test.go`.
- `proxy/tuic/client.go`: the client enlarges its UDP socket buffers, which quic-go cannot reach
  behind the wrapper that owns the socket, and starts with a 16 MiB connection window, so two
  stalled downloads do not block new streams. Another test pins stalled downloads against the
  patched SagerNet quic-go. Test:
  `proxy/tuic/{client,stalled_streams}_test.go`.
- `proxy/tuic/client.go`: the client races the addresses of its server name (`udp_candidates.go`),
  and its lookup of the name is admitted as probe work. Test: `proxy/tuic/next_address_test.go`.
- `proxy/tuic/client.go`: `RedialBackoff` spaces the handshakes, one for each TUIC upstream. Each
  handshake of sing-quic's shared dial is admitted in the socket dialer, a failed lookup counts, and
  one that would start within a step is refused, so its flows get the failure before it. A 0-RTT
  connection that ended unanswered is settled before its replacement is admitted, a refusal
  published just after that still counts, and an older result never overrides a newer one. The tests
  time the steps from the recorded failure and tell dials apart by their first QUIC connection ID.
  Test: `proxy/tuic/redial_test.go`.
- `proxy/tuic/client.go`: after a network change new flows go to a new connection, and the old ones
  are checked: a dead one is closed, one that answers closes after its last flow, one without a
  route waits. The client and its sessions end with the outbound. Test:
  `proxy/tuic/{path,gap}_test.go`.
- `proxy/tuic/client.go`: a connection that stops passing packets is replaced for new flows
  (`transport/internet/carrier_doubt.go`) instead of taking them until its idle timeout of 30 s.
  The new client dials before a flow uses it. Limit: without stream credit as in
  `transport/internet/hysteria`. Test: `proxy/tuic/frozen_test.go`.

## WireGuard and AmneziaWG

- `proxy/wireguard/amnezia.go`, `infra/conf/amnezia.go`, `proxy/wireguard/config.{proto,pb.go}`: a
  client engine for AmneziaWG 3.1 (protocol `amneziawg`) beside the standard one, which stays
  unchanged. Settings that the engine cannot run are refused when the profile is built. Test:
  `infra/conf/amnezia_test.go`, `proxy/wireguard/amnezia_test.go`.
- `infra/conf/amnezia.go`: a profile that names only Jmin builds with Jmax equal to Jmin, as
  amneziawg-go v3.1.20261116 refuses a Jmin above a missing (0) Jmax. Import, the stored profile and
  the connection so agree. Test: `infra/conf/amnezia_test.go`.
- `infra/conf/wireguard.go`, `proxy/wireguard/client.go`: the endpoint, addresses, allowed IPs,
  keys, MTU and DNS servers of a profile are checked when it is built. Names are resolved inside the
  tunnel by the profile's own DNS servers (`dns`, with `domainStrategy`). Test:
  `proxy/wireguard/client_test.go`.
- `proxy/wireguard/client.go`: a failed start is tried again by the next dial instead of closing the
  TUN. Test: `proxy/wireguard/client_test.go`.
- `proxy/wireguard/{client,bind}.go`: after a socket path change WireGuard opens its socket again
  there and brings an engine back that the change took down. A listening socket
  (`proxy/wireguard/server.go`) is not moved. A masked bind counts as one whose interface is
  unknown, so a change opens it again too. Test: `proxy/wireguard/path_restore_test.go`.
- `proxy/wireguard/{bind,client}.go`: a client's socket is opened again, on another port, when the
  server has answered nothing for 12.5 s to datagrams it answers within 10 s (`KeepaliveTimeout`).
  Both engines send every further handshake from the same port, so a tunnel whose port a censor or a
  NAT froze stayed dead until the network changed. The keys stay. `CarrierReplacement` spaces the
  sockets. AmneziaWG's keepalives, which are owed no answer, are told by their sizes, with
  S4 and `content_padding_addition`. With `random_trailers` they can have any size from there up,
  and the socket is seldom opened again for silence. Test: `proxy/wireguard/frozen_test.go`.
- `proxy/wireguard/sleep.go`, `proxy/wireguard/{bind,client,amnezia}.go`: both engines expire a
  peer's send keys, so that its next packet starts a handshake, when the wall clock shows that the
  device slept 60 s or more since the peer's last handshake (or the last expiry) and the key is
  younger than RekeyAfterTime by monotonic time. The clocks are compared as the bind sends and
  before a dial, not on a timer. The engines age keys by Go's monotonic clock, which stops during
  sleep, and would send with a key the server has dropped for 15 s of awake time. Test:
  `proxy/wireguard/sleep_test.go`.
- `proxy/wireguard/{client,netstack}.go`: a lookup inside the tunnel ends with the flow that asks,
  instead of after 10 s for each DNS server that does not answer. Test:
  `proxy/wireguard/client_test.go`.
- `proxy/wireguard/client.go`: the device lives with its outbound, not with the flow that started
  it. The name of its server is looked up under the outbound's own context: the DNS would answer a
  flow's context through the outbound of that flow, which waits for the answer to start. Test:
  `proxy/wireguard/client_test.go`.
- `proxy/wireguard/netstack.go`: each UDP reply is read whole instead of being cut at 8 KiB. Test:
  `proxy/wireguard/netstack_test.go`.
- `proxy/wireguard/{netstack,client,tun}.go`: buffers of injected packets return to gVisor's pools,
  tunnel DNS answers are cached for their TTL (XTLS/Xray-core#6878) but not those of a lookup cut
  short, queued packets pass to wireguard-go in batches, and a tunnel MTU above the standard
  engine's smaller message buffers is lowered. A TCP receive buffer is capped at 2 MiB, as a stalled
  reader would hold 4 MiB.
- `proxy/wireguard/netstack.go`: the cap is 1 MiB on iOS, whose packet tunnel is killed above about
  50 MB: 40 stalled downloads held 120 MB at 2 MiB. A stalled download holds about 1.1 times the
  cap.
- `proxy/wireguard/netstack.go`: a fast download may grow past the cap into a room that all
  connections of the tunnel share: 12 MiB, at most 6 MiB each, and 3 MiB in all on iOS. gVisor
  offers half of the buffer as the window, so the cap alone stopped one stream at 84 Mbit/s at 100
  ms. The connection gives its part back when it closes. Growth and its accounting are one step
  under a lock, so the room is a hard limit. The connections of a WireGuard server keep the cap.
- `proxy/wireguard/netstack.go`: TCP source ports are taken in turn instead of at random, because a
  server's gVisor stack drops a SYN for a port it still holds in TIME_WAIT, which hung connections
  of a busy tunnel for up to 60 s.
- `proxy/wireguard/clock_{windows,other}.go`: on Windows the netstack reads time from the
  performance counter. Go's monotonic clock moves there in steps of the system timer, so gVisor
  measured short round trips as zero and its RACK loss detection sent segments in flight again.
  Test: `proxy/wireguard/clock_test.go`.
- `proxy/wireguard/bind.go`: datagrams are read and written in batches with recvmmsg and sendmmsg on
  Linux, while AmneziaWG keeps batches of one, because its engine holds a 64 KiB buffer for each
  slot. Test: `proxy/wireguard/bind_test.go`.
- `proxy/wireguard/bind.go`, `transport/internet/udp_buffers.go`: the bind asks for 7 MiB UDP socket
  buffers, as wireguard-go's own does, forced on Linux when permitted. The defaults overflow under
  several streams, and 8 downloads at 40 ms round trip ran slower than one. Test:
  `proxy/wireguard/bind_test.go`.
- `proxy/wireguard/bind.go`, `proxy/wireguard/recv_errors_{unix,windows}.go`: the bind waits
  between reads of a socket that keeps failing (none after the first error, then 5 ms doubling up to
  1 s, limits a test can set) but reads again at once after an error that answers one datagram,
  ECONNREFUSED or WSAECONNRESET. Test: `proxy/wireguard/bind_test.go`.
- `proxy/wireguard/{netstack,server,tun}.go`: WireGuard runs on gVisor's TCP/IP stack with a TCP and
  UDP forwarder of its own, where upstream uses the stack of `proxy/tun`. The netstack changes in
  this section are changes to gVisor's use, so they have no counterpart in upstream's version.
- `proxy/wireguard/tun_linux.go`: an own allocator picks the IPv6 routing table of a kernel TUN.
- `proxy/wireguard/diagnostics.go`: the state of a peer's handshake for the traces of a probe.

## ShadowQUIC

- `proxy/shadowquic/client.go`, `proxy/shadowquic/config.{proto,pb.go}`, `infra/conf/shadowquic.go`:
  an outbound that runs the Rust ShadowQUIC client (Vendor/shadowquic in this repository). The
  client listens for SOCKS5 on a loopback port, and the outbound hands every flow to it, naming its
  own UDP port in the association. The client ends with its outbound. The connection to the server
  belongs to the client, so the outbound takes no stream settings. A failed start is not tried again
  at once. After a network change new flows get a new client, while flows on the old one end in
  their time unless its interface is gone. Test:
  `proxy/shadowquic/{lifecycle,traffic,udp_peer_bind}_test.go`, `infra/conf/shadowquic_test.go`;
  `proxy/shadowquic/export_test.go` opens internals to them.
- `proxy/shadowquic/linked.{c,h}`, `proxy/shadowquic/linked_{cgo,static,none}.go`,
  `proxy/shadowquic/linked_static.c`: the client runs in the process where the core is built with
  cgo: from a shared library on Android, and linked as a static library into the Apple apps. Test:
  `proxy/shadowquic/linked_{cgo,static}_test.go`.
- `proxy/shadowquic/program{,_windows,_other}.go`: elsewhere the client is the program
  `elarni-shadowquic` next to the core, a child that ends when its input closes. On Windows it opens
  no console. Test: `proxy/shadowquic/program_test.go`.
- `proxy/shadowquic/binding_{linux,windows,other}.go`: the client's own socket gets what the core's
  sockets get from `RequiredSocketController`: the routing mark on Linux, the interface on Windows.
  It would otherwise go into the tunnel. Test: `proxy/shadowquic/binding_windows_test.go`.
- `proxy/shadowquic/protect{,_android}.go`: on Android a small server in the process protects the
  client's sockets as `VpnService.protect` does for the core's. Test:
  `proxy/shadowquic/protect{,_linux}_test.go`.

## VLESS, VMess, Trojan and Shadowsocks

- `proxy/{vless,vmess}/outbound/outbound.go`, `proxy/{trojan,shadowsocks}/client.go`,
  `proxy/shadowsocks_2022/outbound.go`: the outbounds do not wait for a first payload where the
  server speaks first (`common/protocol/server_first.go`), still wait for the server when a client
  half-closed without data, and stop dialing when the flow's context ends.
- `proxy/proxy.go`: Vision's reader hands on up to 8 buffers of `c.input` that are already
  decrypted, without reading ahead into ciphertext, where a padded empty record could block. Only on
  Windows, and only once bulk traffic started and while `c.input` is empty, TLS `rawInput` grows to
  128 KiB. The state that both directions share is synchronized. A short or zero `testseed` and a
  server hello whose session ID runs past the buffer do not panic. Test:
  `proxy/vision_regression_test.go`.
- `proxy/proxy.go`: `LargePacketCarrier` marks the outbounds that carry datagrams above 8 KiB whole;
  the others only get datagrams up to that size. The raw copy does not splice a connection whose
  health account has to see each read (`EachRead`).
- `proxy/vless/vless.go`, `proxy/vless/{inbound/inbound,outbound/outbound}.go`: Vision checks that
  it could reach the private buffers of the TLS connection before it uses them.
- `proxy/vless/outbound/outbound.go`: with Vision, UDP to port 443 is refused before the dial, which
  saves the server a TLS or REALITY handshake for each QUIC attempt of an app. Connections made in
  advance are at most 16, are spaced after failures (0.2 s, doubling to 10 s) and close with the
  outbound; a flow with a gateway of its own does not take one. A flow that ends also ends its
  handshake. Test: `proxy/vless/outbound/{udp443,preconn,preconn_core,handshake}_test.go`.
- `proxy/vless/account.go`: `XudpMaxInnerConns` below 0, from the `mux` of an older profile, says
  that UDP is not multiplexed; with 0 it shares the pool of TCP. Test:
  `infra/conf/legacy_outbound_test.go`.
- `proxy/one_peer.go`, `proxy/{vless,vmess}/outbound/outbound.go`: a UDP flow whose first peer is on
  port 443 or 53 has a plain request, whose packets carry no address, so the server would send every
  datagram of the socket to that peer. Those to other peers have one connection of their own, with
  XUDP, opened by the first of them that is not empty, and again once the server has ended it; the
  flow with one peer is the same on the wire. Test: `proxy/one_peer_test.go`,
  `proxy/socks/udp_port_443_test.go`.
- `proxy/vless/encoding/addons.go`: a UDP packet from the server is read whole into one buffer, and
  one above 8 KiB is not sent, because standard servers would split it.
- `proxy/vless/encryption/{common,client}.go`: a padding probability of 0 percent means never,
  ranges include their upper end, negative or overflowing padding values are refused, and a failed
  decryption in the handshake is an error. Test: `proxy/vless/encryption/encryption_test.go`.
- `proxy/vmess/encoding/{client,server}.go`, `common/crypto/auth.go`: the option AuthenticatedLength
  is refused because it uses an AEAD nonce twice, and a stream ends with `ErrNonceExhausted` before
  its 16-bit chunk counter wraps. Test: `proxy/vmess/encoding/nonce_test.go`,
  `proxy/vmess/outbound/outbound_test.go`.
- `proxy/vmess/encoding/commands.go`: the encoder and decoder of commands know no command and return
  `ErrUnknownCommand`; upstream's code around them, which nothing reaches, is gone.
- `proxy/shadowsocks/protocol.go`: a datagram that leaves no room for the AEAD tag is dropped alone,
  while the session goes on.
- `proxy/shadowsocks_2022/packet_test.go` pins that the session of a server's UDP reply changes only
  after the packet was authenticated.

## HTTP, SOCKS and loopback

- `proxy/http/client.go`, `infra/conf/xray.go`: an HTTP proxy over TLS is asked for HTTP/1.1 unless
  the profile names an ALPN, because Xray's own HTTP inbound speaks only that while its TLS defaults
  offer h2 too.
- `proxy/http/client.go`: HTTP/2 connections are kept for each destination and owner of a flow, a
  probe has a connection of its own, and a network change retires the shared ones. An error of one
  stream does not end the others, a PING finds a dead connection, and one whose ALPN is unknown is
  closed. Test: `proxy/http/client_test.go`.
- `proxy/{http,socks}/client.go`: `LoopbackServer` names the server of the outbound when it is on a
  loopback address, for the own-proxy rule of the router.
- `proxy/reply_writer.go`, `proxy/{http,socks}/server.go`: a reply that was cut in the middle resets
  the client's connection, where a FIN would pass it off as finished. A whole one keeps its FIN,
  also when it came before the end of the upload: what the client still sends is read for a short
  time. When a Mux connection breaks while a part of the reply still waits for the app, or the
  outbound is removed while it carries a reply, `app/proxyman/outbound/handler.go` cuts the reply
  before it returns, as the inbound closes the client's connection right after. Test:
  `proxy/reply_writer_test.go`,
  `proxy/{http,socks}/interrupt_test.go`, `proxy/http/mux_interrupt_test.go`,
  `app/proxyman/outbound/handler_test.go`.
- `proxy/http/server.go`: a plain HTTP request whose outbound ended before it took the whole body
  still gets the reply, and the rest of the body is read for at most 30 s. Test:
  `proxy/http/upload_end_test.go`.
- `proxy/socks/server.go`, `proxy/socks/config.{proto,pb.go}`, `infra/conf/socks.go`: the option
  `udpSocketFlows` serves each UDP association as one app socket, as the TUN does; the Apple packet
  bridge uses it. Test: `proxy/socks/udp_socket_flows_test.go`, `infra/conf/socks_test.go`.
- `proxy/socks/{client,protocol,server}.go`: UDP datagrams are read whole, and a waiting flow keeps
  no 64 KiB buffer. `ClientHandshakeWithUDPClient` names the client's own UDP port in the
  association, so a server can hold the relay to it; the ShadowQUIC outbound uses it. Test:
  `proxy/socks/{client,protocol}_test.go`.
- `proxy/socks/temp_udp_listen.go`: the relay learns the port only from a datagram of its own
  client, and keeps no 64 KiB buffer while it waits. Test: `proxy/socks/temp_udp_listen_test.go`.
- `proxy/loopback/loopback.go`: a flow that enters routing again keeps its origin's `SkipDNSResolve`
  instead of forcing it, so the second pass can resolve names for IP rules. It keeps what the first
  pass sniffed, the mark of a silent client and the tag of its first inbound, and can loop at most 8
  times. Test: `proxy/loopback/loopback_test.go`.

## Mux and XUDP

- `proxy/vless/multiplex/client.go`: the client skips its 100 ms wait for a first payload on ports
  where the server speaks first, and for a client known to be silent. Test:
  `proxy/vless/multiplex/first_payload_test.go`.
- `proxy/vless/multiplex/{client,carrier}.go`: after a network change carriers, also ones still
  opening, take no new session and close when their last one has ended and its end is written. A
  carrier dials to the server and the gateway of the flow it was made for. Test:
  `proxy/vless/multiplex/{path_retire,client_pinned}_test.go`.
- `proxy/vless/multiplex/{session,client,carrier}.go`: a session that its carrier or the server cut
  ends with an error, so the app reads what came and then a cut reply, not an end (`Session.cut`). A
  reply that is still being written fails after it. An end of the server with its error option
  counts as cut. Test: `proxy/vless/multiplex/carrier_end_test.go`.
- `proxy/vless/multiplex/reader.go`, `common/xudp/xudp.go`: a large UDP frame is read whole, while
  frames for the server stay within the 8 KiB that standard servers accept. Test:
  `proxy/vless/multiplex/reader_test.go`.
- `proxy/vless/multiplex/writer.go`, `common/xudp/xudp.go`: a frame that opens a UDP flow and
  carries a datagram names the target of that datagram, as the frames after it do, not the one the
  flow was opened for: the datagram the flow was opened for may have been dropped, as empty or too
  large. Test: `app/proxyman/outbound/mux_rejoin_test.go`, `common/xudp/xudp_test.go`.
- `proxy/vless/multiplex/client.go`: connections of different owners and checks never share a
  carrier or wait for the other's, and a probe has a carrier of its own that ends with it. No more
  flows wait for an opening than its carrier takes; the next one opens another at the same time. A
  failed opening fails only its own flows. Test: `proxy/vless/multiplex/client_pinned_test.go`.
- `proxy/vless/multiplex/client.go`: UDP to port 443 that the profile rejects is refused at once,
  and a negative number of XUDP connections means that UDP is not multiplexed. Test:
  `proxy/vless/multiplex/client_pinned_test.go`.
- `proxy/vless/multiplex/{server_end,xudp_status}_test.go` pin that the end of a server worker
  reaches its downlink, and that an XUDP session gets its status under the lock with which the
  cleanup reads it (the second fails only with the race detector).

## Buffers, pipes and helpers

- `common/buf/{writer,io}.go`: a writer that takes nothing and reports no error ends the write,
  which would otherwise repeat forever, and the account of a server's health sees each write. A test
  pins that a buffered write larger than the free space goes out whole. Test:
  `common/buf/writer_test.go`.
- `common/buf/{buffer,io,reader}.go`: a UDP datagram of any size is read whole into a buffer of its
  own size, data that comes together with an error is delivered first, and a read with a timeout
  uses a timer instead of a goroutine that sleeps through the whole time. `PacketSizeLimitReader`
  drops datagrams above a limit. Test: `common/buf/{reader,io}_test.go`.
- `common/buf/{override,reader,io}.go`: the readers and writers that replace the address of a
  datagram, limit its size or add a timeout pass `Interrupt` on to what they wrap, and the writer
  also `Close`. The embedded interface would hide both, so a UDP flow with a replaced target would
  go on after its outbound had refused or ended it. Test: `app/proxyman/outbound/handler_test.go`,
  `proxy/tun/udp_refused_quic_test.go`.
- `common/buf/override.go`: `NewEndpointOverrideReader` keeps the timeout of the reader it wraps,
  for the outbound handler and the VLESS reverse proxy (`proxy/vless/reverse/public.go`). Without it
  an outbound could not wait for the first datagram of a UDP flow with a replaced target and would
  send the flow's header alone. In a multiplexed flow that first frame then has no XUDP id, so the
  server gives the flow a new port when its carrier is lost. Test: `common/buf/reader_test.go`,
  `app/proxyman/outbound/{handler,mux_rejoin}_test.go`, `proxy/socks/udp_flow_ids_test.go`.
- `common/crypto/crypto.go`: `RandBetween` draws a range narrower than 2^63 from crypto/rand without
  big.Int, and a range includes its upper end, as the ranges of a configuration mean it. Test:
  `common/crypto/crypto_test.go`.
- `common/signal/timer.go`: a consumed `ActivityTimer` drops its cancel callback. Stopped runtime
  timers still point to it and kept the session context and the stopped core reachable for up to the
  idle timeout. Activity is recorded without setting the timer again for each packet. Test:
  `common/signal/timer_test.go`.
- `common/retry/{retry,backoff}.go`: `OnContext` gives up a dial when its context ends or another
  attempt cannot help (a timeout, a refused port): a blackholed server would cost five times 16 s
  for each flow. A probe makes one attempt. `Backoff` spaces the attempts of a read loop that keeps
  failing. Test: `common/retry/retry_test.go`.
- `common/pipe/{pipe,reader,writer}.go`: `Done` is closed once the pipe is closed or interrupted
  from either end, for the dispatcher's list of open connections. After a failure it waits until
  what is left has been taken out of the pipe, so a rule change, a server change or Stop still
  discards what is in it. Test: `common/pipe/fail_test.go`,
  `app/dispatcher/open_connections_test.go`.
- `common/pipe/{impl,pipe,reader,writer}.go`: `Writer.Fail` ends a reply whose outbound failed. What
  was written is still read, and then the read fails, as from a socket that was reset after its last
  bytes; `Interrupt`, which discards it, stays for connections that are cut. A server that answers
  and closes with the upload unread resets the connection at once, and its answer would be lost.
  `pipe.Fail` is used by `app/proxyman/outbound/handler.go` and passed on by
  `common/buf/{stats,override}.go`. Test: `common/pipe/fail_test.go`,
  `app/proxyman/outbound/handler_test.go`, `proxy/vless/multiplex/carrier_end_test.go`.
- `pipe.FailReply`, which interrupts the reply when the connection's own context has ended, is used
  by `app/proxyman/outbound/handler.go`, `proxy/wireguard/client.go`, `proxy/tuic/client.go` and
  `proxy/vless/reverse/public.go`. WireGuard and TUIC so keep a reply that has ended when the app's
  side is idle; TUIC decides that before `Process` returns, as the dispatcher ends the connection's
  context after it. A whole reply is closed before the wait for the upload starts (`pipe.CloseReply`
  in `proxy/refused_upload.go`), which a policy can set to 0; that wait does not cover a reply that
  still drains to the app (`proxy/tun`). Test: `proxy/{wireguard/client,tuic/reply}_test.go`.
- `proxy/http/server.go` lets go of the reply's pipe after a plain HTTP response, and resets the
  client's connection when a response without a length or chunks was cut short. Test:
  `proxy/http/{interrupt,upload_end}_test.go`.
- `common/buf/stats.go`: `SizeStatWriter`, which counts the bytes written, passes on the failure of
  a reply and the state of its drain to the writer it wraps.
- `common/buf/{io,reader,readv_reader,readv_windows,readable_unix,readable_other}.go`,
  `transport/internet/tls/{idle_records,tls}.go`, `transport/internet/reality/reality.go`,
  `proxy/proxy.go`: a connection that waits for data holds no buffer, because iOS ends the extension
  at 52 MB and most of its connections wait. On Unix a TCP read takes its buffers only for the
  attempt and gives them back when nothing is there. A TLS or REALITY read waits for the socket
  before it takes a buffer, and the record buffer, 48 KB after a download, goes back to the pool for
  the wait. Once a read of the connection returned an error, also one that nobody looked at, every
  reader of it reads at once, as TLS remembers its end. Vision lets go of that buffer when it
  changes to a direct copy. Windows, whose reads complete instead of reporting data, keeps
  its TCP read buffers. Test: `common/buf/idle_reader_test.go`,
  `transport/internet/tls/idle_records_test.go`.

## Configuration

- `infra/conf/xray.go`: the outbound protocols `tuic`, `shadowquic` and `amneziawg` are known,
  protocol names compare without letter case, and a `sendThrough` range is checked when the
  configuration is built. A refusal of an unencrypted server has an error of its own
  (`ErrUnencryptedOutbound`), which an importer can tell apart. Test:
  `infra/conf/r2_config_security_test.go`.
- `infra/conf/router.go`, `infra/conf/dns_proxy.go`: the fields `fallback` of a rule and `checkIPv6`
  of the DNS outbound. Ranges of query types in its rules stay ranges. Test:
  `infra/conf/dns_nil_test.go`.
- `infra/conf/dns.go`, `infra/conf/{common,fakedns,http,hysteria}.go`: null entries and missing
  addresses are errors instead of a panic. Test: `infra/conf/dns_nil_test.go`.
- `infra/conf/legacy_outbound.go`, `infra/conf/{vless,vmess,trojan,shadowsocks,socks,http}.go`: the
  older forms of an outbound, which older profiles have, keep working. A nested `vnext` or `servers`
  with one server and one user is read into the flat fields, which win when both are there. A nested
  user of SOCKS or HTTP is an account also without a name, as before; a flat one is not. The
  `mux` of a VLESS or VMess outbound becomes `multiplex` of its settings with its old meaning: a
  `concurrency` of 0 is 8 and a negative one means no TCP in it, an `xudpConcurrency` of 0 shares
  the carriers of TCP and a negative one means no UDP. Other protocols have no multiplexing, and
  their `mux` only logs a warning. Test: `infra/conf/legacy_outbound_test.go`.
- `infra/conf/blackhole.go`: no warning that the `blackhole` outbound is deprecated. The apps write
  it into every configuration, so the line would be in the log of each connection. Test:
  `Vendor/libXray/xray/logs_test.go`.
- `infra/conf/transport_internet.go`, `infra/conf/transport_method.go`: the XDRIVE transport is not
  copied, and a configuration that names it is refused. The proxy of MASQUE is not copied either, so
  `infra/conf/xray.go` refuses its transport. Test: `infra/conf/r2_config_security_test.go`.
- `infra/conf/{transport_security,transport_finalmask,freedom}.go`,
  `infra/conf/{observatory,router_strategy,vless}.go`: limits for values from untrusted profiles:
  REALITY's `spiderX`, the ranges and workers of FinalMask, fragment and noise sizes and delays, the
  URL, method, interval and sampling of an observatory, and VLESS `testpre` and `testseed`. `debug`
  of `quicParams` does not change the process's environment. Test:
  `infra/conf/r2_config_security_test.go`.

## Metrics and diagnostics

- `common/flightrecorder/{connections,enabled,disabled,event}.go`: session metrics: an optional
  recording of typed events without addresses, names or payloads, kept in size-limited segments.
  Only builds with the tag `elarni_recording` or `elarni_diagnostics` have it. It is idle until a
  client starts it. Test: `common/flightrecorder/{enabled,disabled}_test.go`.
- `common/probe/diagnostics.go`: traces of temporary server probes without endpoints: the stages of
  a dial, an error code and a status. The probe owns the sockets it opened, and its end closes them
  and joins the work that it tracks.

## Tests and tooling

- `*_test.go`: the test files stand next to the code they test.
- `common/buf/cpu_{unix,windows}_test.go`: the CPU time of a process, for the benchmarks of packet
  reading.
- `transport/internet/splithttp/export_test.go`, `proxy/vless/outbound/export_test.go`,
  `proxy/wireguard/fixture_test.go`: helpers for the tests of their packages.
- `internal/coretest/coretest.go`: a free port below the ephemeral range, and a whole core from
  JSON, for the tests of several packages.
- `internal/outboundtest/outboundtest.go`: the outbound handler that a proxy under test dials with,
  in an instance of its own, as the tests of a proxy cannot import the core.
- `internal/handshaketest/handshaketest.go`: a server whose handshake fails and the check that a
  dial to it ends in time and closes its socket, for the tests of the RAW, WebSocket and HTTPUpgrade
  clients.
- `internal/freezetest/{freezetest,checks}.go`: a network that stops passing the packets of the
  connections open at one moment, and what each pooled transport must do then.
- `internal/udptest/{udptest,sockopt_unix,sockopt_windows}.go`: silent UDP sockets, names of
  loopback addresses, a log of dials and the receive buffer of a socket, for the tests of the QUIC
  and WireGuard clients.
