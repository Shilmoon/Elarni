# Subscription providers

Elarni fetches subscriptions with the User-Agent `Elarni/<version> (Xray; <OS>)`,
where the OS is `Windows`, `macOS`, `Linux`, `Android` or `iOS`, for example
`Elarni/0.7.0 (Xray; Android)`. It also sends `X-Device-OS`. Panel rules that
pick a response by client, such as Remnawave response rules, can match the
`Elarni/` prefix. A subscription's User agent setting replaces the header.

Elarni applies Happ-style routing from the `Routing` header and from routing
lines in the body. When a response carries `elarni://routing/` links, only those
apply and `happ://` or `incy://` links are ignored, so one response can carry
routing for Happ and for Elarni side by side. Some panels, such as 3x-ui, send
their Happ routing to every client.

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
