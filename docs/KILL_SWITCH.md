# Kill switch levels on macOS and iPhone

On macOS and iPhone the kill switch has three levels: Off, Standard and Strict. On macOS it is in
Settings › Connection, on iPhone in Settings › Apps & routes. Windows and Linux have one on/off
switch and [Block internet until connected](#block-internet-until-connected-windows-and-linux). On
Android the system's "Always-on VPN" and "Block connections without VPN" do this job.

## The levels

| Level | When the VPN fails | Direct rules |
|-------|--------------------|--------------|
| Off | Elarni may stop and restart the tunnel; traffic can leave outside it meanwhile. | Work. |
| Standard | The tunnel keeps its routes and Elarni does not stop it by itself, so traffic those routes cover is blocked instead of leaving outside the tunnel. The system starts the tunnel again if it is gone. | Work. |
| Strict | The system itself sends every connection into the tunnel, also while it reconnects (Apple's "include all networks"). | Do not work: the system drops them. |

"Direct" is everything Elarni dials from the device itself instead of through the server: routing
rules that send sites Direct, a default route that is Direct, DNS servers reached directly, per-app
rules (macOS) and a provider profile's own rules.

A kill switch that was on before the levels existed is Strict.

## What Standard does not cover

Standard keeps the tunnel's routes in place. It does not promise that nothing ever leaves:

- **Traffic outside the tunnel's routes**: your excluded routes, apps that bind to a network
  interface, and, with Enforce tunnel routes on, the addresses of the VPN servers in use, backup
  servers included.
- **A reconnect you start yourself**: switching servers, changing settings, Reconnect.
- **A tunnel that is not up**: before the first start, after a failed start, between the tunnel's
  process dying and the system starting it again, and with Disconnect on sleep on.
- **A core in an unknown state**: when Elarni cannot tell whether its core stopped, the core may
  still carry traffic, Direct rules included.

## What Strict costs

- Direct rules and directly dialled DNS do not work, and route exclusions do not apply.
- Devices on the local network (printers, AirPlay, file shares) may not be found or reached.
- The system leaves some of its own traffic outside the tunnel anyway; from macOS 13.3 that is
  push notifications and iMessage.
- iPhone: Enforce routes cannot be combined with Strict.

Connection recovery configured by the user still requires Strict for automatic
backup selection. A [provider reserve group](PROVIDERS.md) works with Off,
Standard and Strict. Its checks and server changes run inside the tunnel.
The selected level still determines what happens if the tunnel itself stops.

## The warning under Strict

When the level is Strict and something goes Direct, Elarni says so and names where from: in
Settings beside the level, on the Routing page, and once after the update that brought the levels
(a dialog on macOS, a notice on Home on iPhone). Each has one action, **Switch to Standard**.

Elarni never refuses to connect and never changes the level by itself. The check errs on the side
of warning: a source it could not decide is marked "(possibly)".

- **Per-rule server targets and server groups**: routing rules that target a fixed server or a
  server-only policy group stay inside the VPN and do not count as Direct.
- **Forced blackhole**: an unavailable policy target, an empty or unprepared group, or a blocked
  member fails closed to a blackhole and is never reported as Direct.
- **Active vs. inactive alternatives**: reachable active Direct paths (explicit Direct rules, a
  Direct default route, an active imported manual `DIRECT` choice, directly dialled DNS, or
  per-app Direct) are reported as definite. Inactive alternatives (an unselected manual `DIRECT`
  choice, an inactive Recovery backup rule set, unread geodata lists, opaque matchers, or unknown
  selection state) are reported as "(possibly)".
- **System DNS under Strict**: Strict suppresses System DNS (`systemLookup`) so those lookups go to
  the profile's resolvers instead of leaving the tunnel; suppressed System DNS does not trigger a
  Direct DNS warning, while explicit `localhost` / `+local` or Direct-routed resolvers still do.

## Block internet until connected (Windows and Linux)

The kill switch of Windows and Linux begins with a tunnel. This option, off by default, covers the
time before the first one: the computer starts with the internet blocked, and the block goes when
the VPN is up. It needs System-wide VPN with the kill switch on: turning either off turns this option
off with it, and fails when that does. On Linux it needs systemd.

- **Blocked**: every internet address, and DNS to any address but this computer's own, whichever
  program asks; on Linux also what this computer forwards.
- **Open**: the local network, replies to connections from outside (Linux), and Elarni's VPN helper.
- **When it goes**: when a tunnel is up, with **Lift block** on Home, with Repair VPN setup, or when
  the option is turned off. It then stays away until the computer's next start, also after a
  Disconnect. Windows blocks again as soon as the last user has signed out.
- **Turning it on** blocks nothing until the next start and asks for approval once.
- **A server given by name** connects behind the block when it was the last one connected: Elarni
  keeps its address. Another name cannot be looked up, and Connect says so.
- **Local proxy and System proxy** modes do not connect behind the block: lift it first.
- **Locked or unreadable app data** does not hold it: Repair VPN setup and the option still work.

A build older than this option knows nothing of the block, so turn the option off before going back.

## Downgrading

An older version of Elarni reads Standard as Off and drops it the next time it saves settings.
Strict survives a downgrade. For per-rule policy routing catalogs (schema v2) and safe binary
rollback without using Reset on `storage_corrupt`, see [POLICY_ROUTING.md](POLICY_ROUTING.md).

## What was measured

Strict dropping Direct connections was reproduced on a Mac. Standard holding a failed tunnel was
not yet measured against a real VPN connection, and neither level was measured on an iPhone.
Beside a WireGuard split tunnel on a Mac, Standard left it working and Strict blocked its network
([OTHER_VPNS.md](OTHER_VPNS.md)).
