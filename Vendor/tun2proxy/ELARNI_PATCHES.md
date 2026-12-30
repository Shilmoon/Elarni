# Elarni patches

Upstream: github.com/tun2proxy/tun2proxy at commit e271de19683937f23d3f8f0eb4df0a61fc4a6e50
(v0.8.3), the revision `third_party/modifications.json` names. The folder holds the library the
Apple packet bridge (`native/elarni-packet-bridge`) runs: SOCKS5 sessions and DNS over TCP.
`third_party/modifications.json` lists the files changed or added here, and `docs/VENDORING.md` says
how to update the copy. "Elarni" in a comment marks most of the changes. The network stack under it
is a separate fork, described in `Vendor/tun2proxy/ipstack/ELARNI_PATCHES.md`.

Paths are relative to this folder, except those that start with `native/`, `third_party/`, `docs/`,
`scripts/` or `Vendor/`. `{a,b}` stands for either name. The unit tests in `src/` run with
`scripts/check-tests rust`, as do those of the packet bridge.

## Removed parts

- The packet bridge is the only caller, so what it never runs is gone: the command-line programs,
  the HTTP and SOCKS4 proxies and the mode without a proxy, virtual DNS, the UDP gateway, socket
  transfer between namespaces, the Android and Windows service entry points, the C API with its
  traffic counters, and the build script. Upstream's workflows, README, Docker files, build scripts and test scripts are not copied
  either.
- `Cargo.toml`: the programs, the `udpgw` feature and the dependencies of the removed parts are
  gone. `ipstack` is the copy in `ipstack/`, `tokio` is 1.53.3 for RUSTSEC-2026-0386, and
  `tproxy-config` is only a dev-dependency, for the test that compares `is_private_ip` with it.
- `src/args.rs`: `Args` keeps the options the bridge sets, without the command-line parser. A proxy
  URL must be `socks5://`. DNS always goes over TCP, and IPv6 is always on.
- `src/{dns,error,proxy_handler,socks}.rs`: the code for virtual DNS answers, the errors of the
  removed crates, the domain names virtual DNS supplied and SOCKS4 are gone.

## Sessions

- `src/args.rs`, `src/lib.rs`: `tcp_max_sessions` and `udp_max_sessions` replace the one
  `max_sessions`, and `SessionMetrics` counts the active and the refused sessions of each protocol
  for the bridge to report, because a log line alone hid stalled DNS. Test:
  `native/elarni-packet-bridge/src/tests.rs`.
- `src/lib.rs`: 128 sessions past the UDP limit are kept for DNS. A burst of new UDP flows filled
  the limit and every lookup was refused with it. Test: `native/elarni-packet-bridge/src/tests.rs`.
- `src/lib.rs`: sessions run in one task set, and `run` ends them all and waits for them before it
  returns. Upstream left them running on their own after a shutdown.

## TCP

- `src/lib.rs`: the connection to the proxy uses TCP_NODELAY, because Nagle's algorithm held a small
  write behind an unacknowledged one.
- `src/lib.rs`, `src/socks.rs`: bytes the proxy sends right behind its last SOCKS reply reach the
  app. A server that speaks first (SSH, SMTP) may have its greeting arrive in the same read. Tests:
  `src/socks.rs`, `native/elarni-packet-bridge/src/tests.rs`.
- `src/lib.rs`: when the proxy resets the connection in the middle of a reply, the app gets a RST
  and the upload ends too. A FIN would pass a cut reply without a length for a complete one. A reply
  that ended normally still ends with a FIN. Test: `src/lib.rs`.
- `src/lib.rs`: an idle session holds no copy buffers, 16 KB before, nor the 4 KB that the SOCKS
  handshake reads into: iOS ends the extension at 52 MB. The copy reads into the stack and keeps
  only what the writer does not take at once. Test: `src/lib.rs`.

## DNS

- `src/lib.rs`: a DNS-over-TCP answer split over several reads is put together before it is passed
  on. Upstream looked at each read alone and lost an answer that did not fit one.
- `src/lib.rs`: a DNS-over-TCP session ends with the answer to its last open query, or after 10
  seconds without traffic. It held a proxy connection for the whole UDP timeout. Test:
  `native/elarni-packet-bridge/src/tests.rs`.
- `src/lib.rs`: a DNS answer is forwarded as received. It is parsed and rebuilt only for the trace
  log. Rebuilding every answer ended the session without a reply when the parser rejected one.
- `src/lib.rs`: `is_private_ip` uses standard library checks instead of `tproxy_config`, which
  compiled nine regular expressions per call, a cost of every DNS session to an IPv6 or a public
  IPv4 server. Test: `src/lib.rs`.

## UDP

- `src/udp_socket.rs`, `src/lib.rs`: one SOCKS5 UDP association serves an app socket (source address
  and port) for all its destinations but DNS. An association per destination gave each one another
  public port, so a peer-to-peer app (STUN, WebRTC) could not reach its peer through the port the
  STUN server had reported. A reply reaches the app from the sender the relay names, and is dropped
  when that cannot be the source of a packet to the socket. The association ends when the proxy
  closes its control connection, or after the UDP timeout without a datagram either way; the next
  datagram opens a new one. It stays counted against `udp_max_sessions` until it ends, so sockets
  that only receive count too. Tests: `src/udp_socket.rs`,
  `native/elarni-packet-bridge/src/tests.rs`.
- `src/udp_socket.rs`: an empty datagram, which some apps send as a keepalive, is relayed instead of
  ending the stream. Test: `native/elarni-packet-bridge/src/tests.rs`.
- `src/lib.rs`: the relay socket is a connected tokio socket instead of a `udp-stream` one, whose 17
  KiB buffer cut or lost larger datagrams. On Apple systems its send buffer is raised to 65,535
  bytes, because the default rejects large datagrams with EMSGSIZE. Test:
  `native/elarni-packet-bridge/src/tests.rs`.
- `src/lib.rs`: the relay socket is bound to loopback when the relay is on loopback. In an iOS
  packet tunnel, a socket bound to the unspecified address and connected to a loopback relay fails
  every send with EADDRNOTAVAIL.
- `src/{lib,udp_socket}.rs`: datagram buffers take memory only for the bytes received, so an idle
  session does not hold 64 KiB.
- `src/socks.rs`: when the proxy names its UDP relay with an unspecified address, the relay is
  reached at the proxy's own address. No reason recorded.

## ICMP

- `src/lib.rs`: ICMP and ICMPv6 echo requests are answered in the tunnel, as the Xray TUN does on
  the other platforms: SOCKS carries no ICMP, and a dropped ping reads as "offline". The reply does
  not show that the host is reachable. A request to a multicast, broadcast or unspecified address
  gets no reply, since that is nobody's source address, nor does one longer than 1,240 bytes, which
  may not fit one packet of the tunnel. Tests: `src/lib.rs`,
  `native/elarni-packet-bridge/src/tests.rs`.

## Large packets

- `src/lib.rs`: a reply is copied in pieces that fill whole segments. Upstream's 8,192 bytes leave a
  short third packet behind two of 4,064 bytes, the MTU of the Apple tunnels. Test:
  `a_waiting_reply_goes_on_in_full_segments`.
- `src/lib.rs`: a connection may send 32 KiB ahead of the proxy instead of 64, since large packets fill
  that buffer and an iOS extension has 52 MB for all of them. Test in `native/elarni-packet-bridge`:
  `a_connection_may_send_32_kib_ahead_of_the_proxy`.
