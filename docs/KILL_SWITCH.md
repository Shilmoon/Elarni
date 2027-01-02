# Kill switch

On macOS (Settings › Connection) and iPhone (Settings › Apps & routes) the kill switch has three levels: Off, Standard
and Strict. Windows and Linux have one switch and [Block internet until
connected](#block-internet-until-connected-windows-and-linux). On Android the system's "Always-on VPN" and "Block
connections without VPN" do this job.

## The levels

| Level | When the VPN fails | Direct rules |
|-------|--------------------|--------------|
| Off | Elarni may stop and restart the tunnel; traffic can leave outside it meanwhile. | Work. |
| Standard | The tunnel keeps its routes and Elarni does not stop it by itself: what those routes cover is blocked. The system starts the tunnel again if it is gone. | Work. |
| Strict | The system sends every connection into the tunnel, also while it reconnects (Apple's "include all networks"). | Do not work: the system drops them. |

"Direct" is everything Elarni dials from the device itself: rules and a default route that are Direct, DNS servers
reached directly, per-app rules (macOS) and a provider profile's own rules. A kill switch that was on before the levels
existed is Strict.

**Standard does not cover:**

- Traffic outside the tunnel's routes: excluded routes, apps that bind to a network interface and, with **Enforce tunnel
  routes** on, the addresses of the VPN servers in use, backup servers included.
- A reconnect the user starts: switching servers, changing settings, Reconnect.
- A tunnel that is not up: before the first start, after a failed one, between the death of its process and the system's
  restart, and with Disconnect on sleep on.
- A core in an unknown state: when Elarni cannot tell whether it stopped, it may still carry traffic, Direct rules
  included.

**Strict costs:**

- Direct rules, directly dialled DNS and route exclusions. Devices on the local network (printers, AirPlay, file shares)
  may be unreachable, and so is the network of another VPN ([OTHER_VPNS.md](OTHER_VPNS.md)).
- The system still leaves some of its own traffic outside: from macOS 13.3 push notifications and iMessage.
- On the iPhone it cannot be combined with **Enforce tunnel routes**.

The user's own connection recovery picks a backup server by itself only under Strict. A [provider's reserve
group](PROVIDERS.md) works at every level, as its checks and server changes run inside the tunnel.

## The warning under Strict

When something goes Direct under Strict, Elarni names where from, with one action, **Switch to Standard**. It never
refuses to connect and never changes the level by itself.

- The check errs on the side of warning: what it could not decide (an unselected `DIRECT` choice, an inactive backup's
  rules, geodata it did not read) is marked "(possibly)".
- A rule that targets a server or a server group stays inside the VPN, and one without an available target is blocked:
  neither counts as Direct.
- Strict sends System DNS lookups to the profile's resolvers, so System DNS does not warn; an explicit `localhost` or
  `+local` resolver, or one routed Direct, does.

## Block internet until connected (Windows and Linux)

The kill switch there begins with a tunnel. This option, off by default, covers the time before the first one: the
computer starts with the internet blocked until the VPN is up. It needs System-wide VPN with the kill switch on: turning
either off turns this option off with it, and fails when that does. On Linux it needs systemd.

- **Blocked:** every internet address, and DNS to any address but this computer's own, whichever program asks; on Linux
  also what this computer forwards.
- **Open:** the local network, replies to connections from outside (Linux), and Elarni's VPN helper.
- **When it goes:** when a tunnel is up, with **Lift block** on Home, with **Repair VPN setup**, or when the option is
  turned off. It stays away until the computer's next start, also after a Disconnect. Windows blocks again once the last
  user has signed out.
- **Turning it on** blocks nothing until the next start and asks for approval once.
- **A server given by name** connects behind the block only when it was the last one connected: Elarni keeps its
  address.
- **Local proxy and System proxy** modes do not connect behind the block: lift it first.
- **Locked or unreadable app data** does not hold it: Repair VPN setup and the option still work.

## Downgrading

- Turn **Block internet until connected** off before going back to a build without it: that build cannot lift the block.
- An older version reads Standard as Off and drops it the next time it saves settings. Strict survives.
- Catalogs with per-rule targets: [POLICY_ROUTING.md](POLICY_ROUTING.md#rollback-to-an-older-build).

## What was measured

Strict dropping Direct connections was reproduced on a Mac, and Standard was measured beside a WireGuard split tunnel
there. Not yet measured: Standard holding a failed tunnel of a real VPN connection, and either level on an iPhone.
