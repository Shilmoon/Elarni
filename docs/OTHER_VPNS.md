# Running beside another VPN

Elarni's VPN mode can stay connected next to Tailscale, WireGuard, OpenVPN or a company VPN
client, as long as the other VPN carries only its own network (a split tunnel). This page says
what to expect on Windows, Linux and macOS, where it was measured with the second VPN started before
and after Elarni. Android and iPhone run one VPN at a time: connecting one disconnects the other.
On Android, a start you did not ask for (Connect on untrusted Wi-Fi, at boot or after an update)
leaves another app's VPN alone.

## What works

With a second VPN that carries only its own network:

- **Its addresses** are reached through it, and everything else goes through Elarni, in either
  start order. Neither VPN removes the other's routes when it connects or disconnects.
- **Its names** (`git.corp.internal`, Tailscale's MagicDNS names) resolve through its own DNS
  servers; every other name resolves through Elarni.
- **Connections already open through it** survive Elarni connecting and disconnecting.
- **System proxy mode** changes no routes and no DNS, so the other VPN is untouched. The names
  that Windows or systemd-resolved hold for the other VPN's network, and the addresses
  100.64.0.0/10, stay direct for programs that follow the system proxy.

## What cannot work

Elarni shows a notice in both cases on Windows and Linux, with the other VPN's name, and on macOS
for the kill switch, without the name: macOS does not give it to an app from a sandbox.

- **The kill switch.** It blocks everything that does not leave through Elarni's adapter, and
  that includes the other VPN's. Turn the kill switch off to use both. On macOS this is
  the Strict [kill switch level](KILL_SWITCH.md): connections to the other VPN's network go to
  Elarni's server instead and fail. Standard and Off were measured beside a WireGuard split tunnel,
  which kept working.
- **Two VPNs that take all traffic.** A WireGuard tunnel with `AllowedIPs = 0.0.0.0/0`, OpenVPN
  with `redirect-gateway`, a Tailscale exit node or a company client without a split tunnel
  wants every connection, and so does Elarni. Which one gets them depends on the programs and
  the order they started in; sites or the other VPN's network stop opening while both say
  "connected". Set the other VPN to carry only its own network, or use one at a time.

## Good to know

- Connections that are open to public sites are reset when Elarni connects and when it
  disconnects: their route changes.
- Windows: a name that does not exist takes about 12 seconds to fail while Elarni is connected,
  with or without another VPN. Windows asks the DNS servers of the other adapters after the
  tunnel's server said no, and Elarni blocks those lookups so that no name leaks outside the VPN.
- Windows, OpenVPN: each new name of its network takes about 12 seconds to resolve, for the
  same reason: Windows asks the network card's DNS server first and only then OpenVPN's. Names
  of a WireGuard or Tailscale network resolve at once.
- Windows, OpenVPN started while Elarni is connected: it reaches its server through Elarni's
  adapter. When Elarni disconnects, OpenVPN carries nothing until its keepalive restarts the
  connection, about a minute with the common `keepalive 10 60`. Reconnecting OpenVPN is faster.
- Windows: the adapter of a virtual machine network on this PC (Hyper-V, WSL, VMware) is
  treated like a split-tunnel VPN's: DNS servers on it stay reachable.
- Linux: with DNS over TLS or strict DNSSEC set in systemd-resolved, and the kill switch off,
  the lookups systemd-resolved makes itself leave through the local network's resolver.
- Linux: a program that binds its sockets to a network device skips Elarni's routes while the
  kill switch is off. With the kill switch on, such connections are blocked.
- Linux: without systemd-resolved, Elarni cannot tell which names belong to the other VPN, so
  System proxy mode keeps only the private address ranges and 100.64.0.0/10 direct.
- Per-rule policy routing beside another VPN keeps the same split-tunnel and kill-switch limits.
  On macOS it was measured beside a WireGuard split tunnel
  ([POLICY_ROUTING.md](POLICY_ROUTING.md)).
