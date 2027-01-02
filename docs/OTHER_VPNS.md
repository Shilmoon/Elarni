# Running beside another VPN

Elarni's VPN mode can stay connected next to Tailscale, WireGuard, OpenVPN or a company VPN client that carries only its
own network (a split tunnel). Measured on Windows, Linux and macOS, with the other VPN started before and after Elarni.
Android and iPhone run one VPN at a time; on Android a start the user did not ask for (untrusted Wi-Fi, boot, an update)
leaves another app's VPN alone.

## What works

- **Its addresses** go through it and everything else through Elarni, in either start order. Neither removes the other's
  routes.
- **Its names** (`git.corp.internal`, MagicDNS) resolve through its own DNS servers, all others through Elarni.
- **Connections open through it** survive Elarni connecting and disconnecting.
- **System proxy mode** changes no routes and no DNS. Names that Windows or systemd-resolved hold for the other VPN's
  network, and 100.64.0.0/10, stay direct for programs that follow the system proxy.

## What cannot work

Elarni shows a notice in both cases on Windows and Linux, with the other VPN's name, and on macOS for the kill switch
only, without the name: macOS does not give it to an app from a sandbox.

- **The kill switch** blocks everything that does not leave through Elarni's adapter, the other VPN included: turn it
  off to use both. On macOS only the [Strict level](KILL_SWITCH.md) does this; Standard and Off work beside a WireGuard
  split tunnel.
- **Two VPNs that take all traffic**: WireGuard with `AllowedIPs = 0.0.0.0/0`, OpenVPN with `redirect-gateway`, a
  Tailscale exit node, a company client without a split tunnel. Sites or the other VPN's network stop opening while both
  say "connected". Set the other VPN to carry only its own network, or use one at a time.

## Good to know

- Open connections to public sites are reset when Elarni connects and disconnects: their route changes.
- Windows: a name that does not exist takes about 12 seconds to fail while Elarni is connected, with or without another
  VPN. Windows then asks the other adapters' DNS servers, and Elarni blocks those lookups so that no name leaks.
- Windows, OpenVPN: each new name of its network takes about 12 seconds for the same reason. WireGuard and Tailscale
  names resolve at once.
- Windows, OpenVPN started while Elarni is connected reaches its server through Elarni. When Elarni disconnects, it
  carries nothing until its keepalive restarts it, about a minute with `keepalive 10 60`; reconnecting OpenVPN is
  faster.
- Windows: the adapter of a virtual machine network (Hyper-V, WSL, VMware) counts as a split tunnel: its DNS servers
  stay reachable.
- Linux, kill switch off: with DNS over TLS or strict DNSSEC in systemd-resolved, the lookups it makes itself leave
  through the local network's resolver, and a program that binds its sockets to a network device skips Elarni's routes.
  The kill switch blocks the latter.
- Linux without systemd-resolved: Elarni cannot tell which names belong to the other VPN, so System proxy mode keeps
  only the private address ranges and 100.64.0.0/10 direct.
- [Per-rule routing](POLICY_ROUTING.md) has the same limits.
