# Subscription providers

Elarni fetches subscriptions with the User-Agent `Elarni/<version> (Xray; <OS>)`,
where the OS is `Windows`, `macOS`, `Linux`, `Android` or `iOS`, for example
`Elarni/1.2.3 (Xray; Android)`. Panel rules that pick a response by client, such
as Remnawave response rules, can match the `Elarni/` prefix. A subscription's
User agent setting replaces the header.

It also sends `X-HWID`, a device ID of its own for each provider, and
`X-Device-OS`, `X-Ver-OS` and `X-Device-Model`. The user can turn these four off
for a subscription (Send device ID and model in its details), so a request may
come without them.

Elarni applies Happ-style routing from the `Routing` header and from routing
lines in the body. When a response carries `elarni://routing/` links, only those
apply and `happ://` or `incy://` links are ignored, so one response can carry
routing for Happ and for Elarni side by side. Some panels, such as 3x-ui, send
their Happ routing to every client.

## Per-app routing

Elarni reads Happ's per-app parameters, as response headers or as `#name: value`
lines in a link-list body (a header wins over a line of the same name):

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

- `on` sends only the listed apps through the VPN, `bypass` every other app. With
  `off`, without a mode or without a list Elarni offers nothing, and it never turns
  the user's per-app routing off.
- Lists are comma-separated, up to 256 apps: package names on Android, program
  names such as `discord.exe` or `firefox` on desktops. Paths and Elarni's own rule
  syntax are left out. On macOS a name is matched to an installed app's bundle,
  whatever its letter case.
- **The list is a suggestion.** Home names it, and the user reviews it in the per-app
  editor and saves it, or hides it. A refresh with the same list does not ask again;
  another list does. A list the provider withdraws leaves saved rules as they are.
- Added apps join the user's list only when it has the same mode; otherwise the
  suggested list takes its place in the editor, so an app listed to use the VPN never
  turns into one that bypasses it.
- iPhone and iPad have no per-app routing and ignore these parameters.

## DNS tunnel profiles (XDNS): pending

**Pending until activation.** Elarni refuses every XDNS profile on all five
platforms; the app lists such members as skipped and imports the rest of the
feed. This section is the proposed contract under test, not a supported setup:
no panel renderer version, provider tier, device protection mode or release is
approved for XDNS.

### Proposed minimum profile

- One VLESS server with one lowercase UUID, `encryption: none` and no flow;
  verified TLS to a DNS `serverName` (no `allowInsecure`, no session
  resumption, no other TLS option); mKCP (`network` or `method` `kcp`/`mkcp`).
- One FinalMask UDP mask of type `xdns` with one to four public tunnel names
  that do not overlap, TXT only (`types` omitted or `[16]`), `edns0` 0 or
  512-16384, `extraPoll` 0 and no `alphabet`. Each question must carry at least
  64 bytes and an mKCP segment may take at most 32 questions.
- `queriesPerSecond` omitted (the shared 100 questions per second) or 1-1000;
  see "XDNS query rate and response size" below.
- One or two resolvers you authorize for tunnel traffic: public IP literals over
  UDP port 53, `worker` omitted, 0 or 32. No TCP, DoH, `tlsConfig` or
  `quicConfig`.
- `kcpSettings` within MTU 512-1350, TTI 50-250 ms, uplink 1-5, downlink 1-20,
  `cwndMultiplier` 1, `maxSendingWindow` one MTU to 2 MiB, `congestion` absent
  or false. Nothing is clamped: a value outside these limits refuses the node.
- In a full profile the other outbounds may only be `freedom`, `blackhole` or
  `dns`; nothing may chain to, balance over or observe the XDNS outbound.

The server's mKCP MTU, window and admission are its own settings: publish the
server preset beside the client profile and test the pair. No query rate is
qualified yet; confirm what your resolvers allow before offering a profile.
`validateXDNSCandidate` (`Vendor/libXray/share/xdns_policy.go`) and its corpus
`testdata/xdns_cases.json` hold the exact grammar.

### Templates

- **JSON template** (preferred): one full Xray client object per node, such as a
  Remnawave response rule with an Xray JSON template or a 3x-ui JSON
  subscription. It can carry routes and fields a link cannot.
- **URI template with `fm`**: only
  `vless://ID@HOST:PORT?encryption=none&security=tls&sni=NAME&type=kcp&mtu=N&tti=N&fm=MASK#Name`,
  each field once, where `encryption`, `mtu` and `tti` may be absent and `fm` is
  the percent-encoded mask JSON. Another field (such as `headerType`, `seed`,
  `fp` or `alpn`), a repeated field or a second `fm` refuses the link. Serve a
  node whose settings a link cannot hold as JSON.
- Raw and Base64 bodies are read the same way.
- The client mask needs its resolvers: a server mask with names alone is
  refused, and so is a server mask added again by a global override.

`Vendor/libXray/share/testdata/xdns_panels.json` holds synthetic examples of both
templates. No real panel output has been captured or qualified.

### Older clients and conventional alternatives

Give the XDNS node its own name beside an unchanged conventional node. Serve it
only to Elarni versions that accept XDNS (none yet) by matching a minimum
version in the User-Agent; the `Elarni/` prefix alone also matches older
versions. Other and unknown clients get conventional nodes only. The User-Agent
is a compatibility hint, not a security boundary. Elarni never converts a
refused XDNS node into plain mKCP or another node.

### Routing choices

Routing for a feed with XDNS nodes follows the rules above: the `Routing` header
first, then routing lines in the body; when any `elarni://routing/` link is
present only those apply, and the app applies the last one it accepts.
`Routing-Enable: 0` turns provider routing off. A JSON body has no routing
lines: use the header, or the profile's own `routing` for that node.

### DNS for apps and the tunnel carrier

The resolvers in the mask carry the tunnel itself. The carrier may use only
these resolvers, with no fallback to the system resolver or another public
resolver. Application lookups still follow the user's DNS, routing and
protection settings. For example, names selected for System DNS can use the
network resolver when the current protection mode permits it.

### Restrictions and rollback

Other resolver transports, record types, chains and balancers stay refused
until each is qualified separately, and each platform and
protection mode needs its own device tests before the gate opens. Until then
nothing needs rolling back. After activation, withdraw a node or publish its
replacement through the feed as usual and keep the conventional node; a
malformed or empty response is not a withdrawal, and offline clients see the
change at their next refresh.

### What to share with support

Share the Elarni version and platform, panel name and version, the template
(JSON or URI), the message Elarni shows for the skipped node and whether the
conventional node works. Never share subscription URLs, UUIDs, server or
resolver addresses, tunnel or TLS server names, the `fm` value or profile JSON.

### Measured server cores (26 December 2026)

`TestXDNSClientReachesUpstreamServerCores` (`scripts/check-server-cores`, see
`docs/TESTING.md`) passed once per core on loopback, each core acting as its own
authority with no recursive resolver:

| Host | Core | Result |
|---|---|---|
| Linux amd64 | Xray v26.12.22 (cb0b20e, go1.27.5) | Pass |
| Linux amd64 | 3x-ui v3.13.0, core Xray 26.12.22 (cb0b20e) | Pass |
| Linux amd64 | Remnawave `sha256:3d5fde656a36`, core Xray 26.11.9 (676eaf6) | Pass |
| macOS arm64 | Xray v26.12.22 (cb0b20e, go1.27.5) | Pass |

`check-server-cores` has no 3x-ui or Remnawave core for macOS.
`TestXDNSThroughRecursiveResolvers` passed on macOS through Unbound 1.26.3
(iterator with a stub zone) and dnsmasq 2.93 (forwarder), both on loopback.
The server checks exercised the binaries listed above. External delegation,
panel subscription rendering, devices and protection modes remain unverified.

## XDNS query rate and response size (preview)

Released clients still skip XDNS profiles. These settings describe the
provider contract under test.

For a compatible preview build, put these settings in the XDNS entry of
`streamSettings.finalmask.udp`. Replace the documentation addresses with
one or two distinct public IP addresses of UDP resolvers on port 53
authorized for this traffic. Both must reach the same tunnel service.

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

- `queriesPerSecond` accepts an integer from 1 to 1000. All connections to
  this outbound share that many questions per second, including polls and
  acknowledgements. Profiles without this field share the original 100
  questions per second. The process ceiling is 1000. Low rates can leave
  too little room for a full mKCP segment.
- With two usable addresses the client distributes questions across both
  and can wait for answers from both at once. Each question goes to one
  address. The split need not be equal. One remaining usable address can
  carry the tunnel alone. At most 64 questions per resolver and 128 in
  total may be outstanding.
- `edns0` advertises the maximum UDP DNS reply size per tunnel domain.
  Omit it or use 0 for classic DNS without EDNS (512 bytes). The authority
  must also support the chosen size. Large replies can fragment or be
  dropped. Start with 1232 bytes on untested paths. Use higher values and
  rates only on infrastructure that permits them.

Older clients may skip profiles with these settings. Both JSON and the
encoded `fm` in a VLESS link carry the same mask.

## Reserve servers

A provider can name a few ordinary servers and one or two reserve servers, such
as metered mobile-network exits, that clients should use only when no ordinary
server works. Older Elarni versions and other clients ignore the policy and
show the same servers as before.

### Where the policy goes

Send the policy with the final HTTPS subscription response. Cleartext HTTP
responses cannot activate a reserve. Choose one of these two places:

- one `Elarni-Reserve` HTTP header, or
- one line `#elarni-reserve: <value>` in the body, plain or base64-encoded.

A header wins over a body line, even when the header is invalid. Two headers or
two lines count as no policy. Redirects, account pages and single pasted links
never carry one.

The value is the UTF-8 JSON object below, base64url-encoded without padding,
at most 4096 encoded bytes:

```json
{"v":1,"primary":["Auto","NL","FI"],"reserve":["Mobile A","Mobile B"]}
```

- `v` is `1`. Any other version, an unknown field, a repeated key or trailing
  data makes the whole policy count as absent.
- `primary` lists one to three ordinary servers. The first is the automatic
  entry. Give it a stable, recognizable name such as "Auto". Its position
  in the subscription list does not matter.
  `reserve` lists one or two reserve servers.
- Names are the exact server names in the same response, such as a link's
  `#name`. Each must name exactly one server. A name may be up to 128 bytes, with
  no control characters, and may appear only once in the policy. A server
  without a name of its own, a Telegram proxy, or a reserve that shares an
  address and port with an ordinary server makes the policy absent.

To encode, for example in Python:

```python
import base64, json
policy = {"v": 1, "primary": ["Auto", "NL", "FI"], "reserve": ["Mobile A", "Mobile B"]}
data = json.dumps(policy, separators=(",", ":"), sort_keys=True).encode()
print(base64.urlsafe_b64encode(data).rstrip(b"=").decode())
```

This prints the value that the libXray test `TestProviderReserveGuideRoundTrip`
serves from a loopback feed and reads back:

```text
Elarni-Reserve: eyJwcmltYXJ5IjpbIkF1dG8iLCJOTCIsIkZJIl0sInJlc2VydmUiOlsiTW9iaWxlIEEiLCJNb2JpbGUgQiJdLCJ2IjoxfQ
```

When the policy changes, also change the response's `ETag` or `Last-Modified`.
A `304 Not Modified` answer keeps the stored copy, including its old policy.

### What clients do

On a fresh install, importing the subscription selects the automatic entry.
The user just presses Connect. Importing another subscription preserves an
existing selection. A background refresh never fills an empty selection.

The policy applies while the automatic entry is selected and the user's own
connection recovery is off. A user's own recovery, even a fixed server, wins.
Hiding or deleting any server of the group turns the policy
off until the server is shown again. When a refresh names a
new automatic entry and the old group is active, the selection follows the new
entry. A manual selection stays in place. If a member is blocked by configuration
or the group exceeds the client's limits, the client leaves out the reserves.

On iOS and macOS, the core can switch servers inside the running tunnel with
the [kill switch](KILL_SWITCH.md) set to Off, Standard or Strict. The subscription
does not change that setting or the user's route choices. On macOS, use the
default native tun2proxy backend. The optional Xray TUN backend does not
support these groups.

- Elarni checks each server through itself with its own HTTPS pages, which must
  answer `204` with a verified certificate and no redirect. Pages a provider or
  user supplies are not used for the group.
- Every ordinary server is tried before a reserve. Moving between ordinary and
  reserve servers also needs a successful download check of a public file of at
  least 128 KB.
- On a reserve, Elarni checks one ordinary server at a time after 30 seconds,
  1 minute and then every 3 minutes, and at once after a network change. It moves
  back after two successful checks a few seconds apart and a download check.
- Only new connections move. Connections already open on a reserve keep using
  it until they close, so a long call or download can still consume reserve
  traffic.
- Checks of a reserve server, when Elarni tries it and while it is in use,
  consume some of its data.
- A server whose name does not resolve for now stays in the group. Elarni
  starts on the next ordinary server, or on a reserve when no ordinary server's
  name resolves, and looks the name up again after 30 seconds, 1 minute and
  then every 3 minutes. A network change triggers an immediate check. macOS
  also checks on wake. iOS and Android treat at least ten minutes asleep as a
  network change. The server must pass the same checks before Elarni returns.
- After resolving the servers, Elarni waits up to 62 seconds for the first
  verdict. If no server passes at connect time, the connection fails.

The policy is a preference, not a quota: Elarni does not cap, meter or bill
reserve traffic.

## Per-rule policy release checkpoints

Provider headers, Clash YAML directives, and raw JSON payloads cannot enable or override
Elarni's build-time policy release checkpoints. Automatic Clash/Mihomo group admission
(`fallback` and `url-test`) stays closed until a `groups` release build passes full F7
capability negotiation and validation; forged capability keys are rejected fail-closed
(see [POLICY_ROUTING.md](POLICY_ROUTING.md)).
