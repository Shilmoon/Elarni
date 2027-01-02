# Subscription providers

Elarni fetches subscriptions with the User-Agent `Elarni/<version> (Xray; <OS>)`, where the OS is `Windows`, `macOS`,
`Linux`, `Android` or `iOS`, for example `Elarni/1.2.3 (Xray; Android)`. Panel rules that pick a response by client,
such as Remnawave response rules, can match the `Elarni/` prefix. A subscription's User agent setting replaces the
header. It also sends `X-HWID`, a device ID of its own for each provider, `X-Device-OS`, `X-Ver-OS` and
`X-Device-Model`. The user can turn these four off for a subscription (Send device ID and model in its details), so a
request may come without them.

Elarni applies Happ-style routing from the `Routing` header and from routing lines in the body. When a response carries
`elarni://routing/` links, only those apply and `happ://` or `incy://` links are ignored, so one response can carry
routing for Happ and for Elarni side by side. Some panels, such as 3x-ui, send their Happ routing to every client.

## Per-app routing

Elarni reads Happ's per-app parameters, as response headers or as `#name: value` lines in a link-list body (a header
wins over a line of the same name):

| Platform | Mode | Adds apps | Replaces the list | Every app except |
|---|---|---|---|---|
| Android | `per-app-proxy-mode` | `per-app-proxy-list` | `per-app-proxy-list-set` | `per-app-proxy-list-invert` |
| Windows | `per-app-proxy-mode-windows` | `per-app-proxy-list-windows-add` | `per-app-proxy-list-windows-set` | |
| macOS | `per-app-proxy-mode-macos` | `per-app-proxy-list-macos-add` | `per-app-proxy-list-macos-set` | |
| Linux | `per-app-proxy-mode-linux` | `per-app-proxy-list-linux-add` | `per-app-proxy-list-linux-set` | |

```
per-app-proxy-mode: bypass
per-app-proxy-list: com.example.bank,com.example.shop
```

- `on` sends only the listed apps through the VPN, `bypass` every other app. With `off`, without a mode or without a
  list Elarni offers nothing, and it never turns the user's per-app routing off.
- Lists are comma-separated, up to 256 apps: package names on Android, program names such as `discord.exe` or `firefox`
  on desktops. Paths and Elarni's own rule syntax are left out. On macOS a name is matched to an installed app's bundle,
  whatever its letter case.
- **The list is a suggestion.** Home names it, and the user reviews it in the per-app editor and saves it, or hides it.
  A refresh with the same list does not ask again; another list does. A list the provider withdraws leaves saved rules
  as they are.
- Added apps join the user's list only when it has the same mode; otherwise the suggested list takes its place in the
  editor, so an app listed to use the VPN never turns into one that bypasses it.
- iPhone and iPad have no per-app routing and ignore these parameters.

## DNS tunnel profiles (XDNS): pending

**Released clients refuse every XDNS profile** on all five platforms: the app lists such members as skipped and imports
the rest of the feed. This is the proposed contract under test; no panel renderer, provider tier, device protection mode
or release is approved for XDNS. `validateXDNSCandidate` (`Vendor/libXray/share/xdns_policy.go`) and
`testdata/xdns_cases.json` hold the exact grammar.

- One VLESS server with one lowercase UUID, `encryption: none` and no flow; verified TLS to a DNS `serverName` (no
  `allowInsecure`, no session resumption, no other TLS option); mKCP (`network` or `method` `kcp`/`mkcp`).
- One FinalMask UDP mask of type `xdns` with one to four public tunnel names that do not overlap, TXT only (`types`
  omitted or `[16]`), `edns0` 0 or 512-16384, `extraPoll` 0 and no `alphabet`. Each question must carry at least 64
  bytes and an mKCP segment may take at most 32 questions.
- One or two resolvers you are authorized to use for tunnel traffic: public IP literals over UDP port 53, `worker`
  omitted, 0 or 32. No TCP, DoH, `tlsConfig` or `quicConfig`. Both must reach the same tunnel service. The tunnel uses
  only these resolvers, with no fallback; application lookups still follow the user's DNS and routing.
- `kcpSettings` within MTU 512-1350, TTI 50-250 ms, uplink 1-5, downlink 1-20, `cwndMultiplier` 1, `maxSendingWindow`
  one MTU to 2 MiB, `congestion` absent or false. A value outside the limits refuses the node; nothing is clamped.
- In a full profile the other outbounds may only be `freedom`, `blackhole` or `dns`; nothing may chain to, balance over
  or observe the XDNS outbound.

```json
{
  "type": "xdns",
  "settings": {
    "domains": [{"names": ["t.example.com"], "types": [16], "edns0": 16384}],
    "queriesPerSecond": 500,
    "resolvers": [{"addrs": ["udp://192.0.2.53:53", "udp://192.0.2.54:53"]}]
  }
}
```

- `queriesPerSecond` (1-1000, 100 when omitted) is shared by all connections to this outbound, polls and
  acknowledgements included. Low rates can leave too little room for a full mKCP segment. No rate is qualified yet:
  confirm what your resolvers allow.
- `edns0` advertises the largest UDP DNS reply per tunnel domain; 0 or omitted is classic DNS (512 bytes). The authority
  must support the size, and large replies can fragment or be dropped: start with 1232 on untested paths.
- The server's mKCP MTU, window and admission are its own settings: publish the server preset beside the client profile
  and test the pair.

Serve a node as one full Xray client object (JSON template, preferred) or as
`vless://ID@HOST:PORT?encryption=none&security=tls&sni=NAME&type=kcp&mtu=N&tti=N&fm=MASK#Name`, where `encryption`,
`mtu` and `tti` may be absent and `fm` is the percent-encoded mask JSON. Another field (`headerType`, `seed`, `fp`,
`alpn`), a repeated one, or a mask without resolvers refuses the link. A JSON body has no routing lines: use the
`Routing` header or the profile's own `routing`.

Give the XDNS node its own name beside an unchanged conventional node, and serve it only to Elarni versions that accept
XDNS (none yet) by a minimum version in the User-Agent. That is a compatibility hint, not a security boundary. To
withdraw a node, publish a feed without it: a malformed or empty response is not a withdrawal.

For support, share the Elarni version and platform, the panel and its version, the template and the message shown for
the skipped node. Never share subscription URLs, UUIDs, server or resolver addresses, tunnel or TLS server names, the
`fm` value or profile JSON.

Measured on loopback only (26 December 2026): the client passed through Xray v26.12.22, 3x-ui v3.13.0 and Remnawave
cores on Linux, and through Unbound and dnsmasq on macOS. External delegation, panel rendering, devices and protection
modes remain unverified.

## Reserve servers

A provider can name a few ordinary servers and one or two reserve servers, such as metered mobile-network exits, that
clients should use only when no ordinary server works. Older Elarni versions and other clients ignore the policy and
show the same servers as before.

### Where the policy goes

Send the policy with the final HTTPS subscription response. Cleartext HTTP responses cannot activate a reserve. Choose
one of these two places:

- one `Elarni-Reserve` HTTP header, or
- one line `#elarni-reserve: <value>` in the body, plain or base64-encoded.

A header wins over a body line, even when the header is invalid. Two headers or two lines count as no policy. Redirects,
account pages and single pasted links never carry one.

The value is the UTF-8 JSON object below, base64url-encoded without padding, at most 4096 encoded bytes:

```json
{"v":1,"primary":["Auto","NL","FI"],"reserve":["Mobile A","Mobile B"]}
```

- `v` is `1`. Any other version, an unknown field, a repeated key or trailing data makes the whole policy count as
  absent.
- `primary` lists one to three ordinary servers. The first is the automatic entry. Give it a stable, recognizable name
  such as "Auto". Its position in the subscription list does not matter. `reserve` lists one or two reserve servers.
- Names are the exact server names in the same response, such as a link's `#name`. Each must name exactly one server. A
  name may be up to 128 bytes, with no control characters, and may appear only once in the policy. A server without a
  name of its own, a Telegram proxy, or a reserve that shares an address and port with an ordinary server makes the
  policy absent.

To encode it:

```python
import base64, json
policy = {"v": 1, "primary": ["Auto", "NL", "FI"], "reserve": ["Mobile A", "Mobile B"]}
data = json.dumps(policy, separators=(",", ":"), sort_keys=True).encode()
print(base64.urlsafe_b64encode(data).rstrip(b"=").decode())
```

The libXray test `TestProviderReserveGuideRoundTrip` reads this result back:

```text
Elarni-Reserve: eyJwcmltYXJ5IjpbIkF1dG8iLCJOTCIsIkZJIl0sInJlc2VydmUiOlsiTW9iaWxlIEEiLCJNb2JpbGUgQiJdLCJ2IjoxfQ
```

When the policy changes, also change the response's `ETag` or `Last-Modified`. A `304 Not Modified` answer keeps the
stored copy, including its old policy.

### What clients do

- On a fresh install, importing the subscription selects the automatic entry. An existing selection is kept, and a
  background refresh never fills an empty one.
- The policy applies while the automatic entry is selected and the user's own connection recovery is off. Hiding or
  deleting any server of the group turns it off. When a refresh names a new automatic entry and the old group is active,
  the selection follows it.
- It works with the [kill switch](KILL_SWITCH.md) at any level and changes neither that setting nor the user's routes.
  On macOS the optional Xray TUN backend does not support these groups.
- Elarni checks each server with its own HTTPS pages, never with pages a provider or user supplies. Every ordinary
  server is tried before a reserve, and moving between the two also needs a download check of at least 128 KB.
- On a reserve, Elarni checks one ordinary server at a time after 30 seconds, 1 minute and then every 3 minutes, and at
  once after a network change. It moves back after two successful checks and a download check.
- Only new connections move: a long call or download can keep consuming reserve traffic, and so do the checks.
- A server whose name does not resolve for now stays in the group and is looked up again on the same schedule.
- If no server passes within 62 seconds at connect time, the connection fails.

The policy is a preference, not a quota: Elarni does not cap, meter or bill reserve traffic.

## Server groups

Provider headers, Clash YAML and raw JSON cannot enable or override Elarni's build-time policy checkpoints: Clash
`fallback` and `url-test` groups are imported only by a `groups` build ([POLICY_ROUTING.md](POLICY_ROUTING.md)).
