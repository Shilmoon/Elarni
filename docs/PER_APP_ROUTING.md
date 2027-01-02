# Per-app routing

Desktop: Routing › Per-app routing. Android: Settings › Apps & routes. iPhone and iPad have none.

- **Bypass selected** (Android: **Bypass listed apps**): listed apps connect directly; everything else uses normal
  routing.
- **Only selected** (Android: **Only listed apps**): listed apps use normal routing; everything else connects directly.
- **Off:** normal routing for all apps.

Each listed app can also take a target of its own: Direct, Follow routing rules, Block, a server from any subscription,
or a local SOCKS5 or HTTP proxy without a login (for example ByeByeDPI).

This is routing, not a firewall or kill switch. Rules match the program's path or name, which any program can copy: with
Bypass selected, list only apps you trust, by exact path in folders other users can't write.

## Limits

- It needs system VPN mode. On desktop, leaving VPN mode turns it off and keeps the list, targets and mode for the
  return. On Android, System VPN cannot be turned off while per-app routing is on.
- It covers only traffic that enters the VPN. With a narrowed **Included routes** list, Block and server targets apply
  only to destinations inside it. Apps that use Elarni's own SOCKS or HTTP listener follow normal routing.
- DNS queries are not per-app: every app's queries that enter the VPN go to the resolver your routing profile sets. On
  Android, apps kept out of the VPN use the system resolver.
- An HTTP proxy target carries no UDP, so that app's calls and QUIC are dropped.
- A proxy program listed with its own port as its target is not sent back to itself: its connections follow the rule for
  apps that are not listed, and the log says so.
- A server that connects through another server (a chained profile) cannot be an app's target.
- On Android a proxy target cannot use Elarni's own SOCKS or HTTP port.
- Per-app settings are not part of a catalog backup. Restoring one keeps an app's server target only when the backup
  shows the same server.

## What a rule matches

| Platform | Rules match |
|---|---|
| macOS | `.app/` bundles, including their helpers |
| Windows | exact `.exe` paths, case-insensitive; Squirrel apps such as Discord by install folder; Microsoft Store apps by package; services by name |
| Linux | resolved binary paths, case-sensitive; Snap apps by `/snap/<name>/`; Flatpak apps by app ID; AppImages by image file |
| Android | package names; apps sharing a UID share a rule |

| Rule | Matches |
|---|---|
| `curl` | the program of that name in any folder |
| `<folder>/` | everything below the folder |
| `exact:<path>` | that path and nothing else; follows no update. Also `exact:<folder>/` and `exact:appimage:<file>` |
| `children:<rule>` | the app and every program it starts, and the programs those start (**Include programs it starts**; not on Android) |
| `flatpak:<app id>` | every program in that Flatpak's sandbox (Linux) |
| `appimage:<file>` | the programs in that image's mount, not programs it starts from elsewhere; `appimage:<folder>/` takes every image in the folder (Linux) |
| `service:<name>` | the process that runs that Windows service; services that share one process are routed together |
| `-1` | **Unidentified traffic** (see below) |

A path through a link (Scoop's `current`, Homebrew's `/opt/homebrew/bin/node`) also matches the program the link leads
to, and follows the link within 15 seconds. On Windows a link that leads off the local fixed drives is not followed.

`children:` does not take a program started through the system (macOS **Open**, a browser that was already running) or
one whose starter has exited.

Apps that show web pages through WebView2 on Windows run `msedgewebview2.exe`, which the browsers preset does not
include.

## Rules and app updates

On Windows, macOS and Linux, paths are compared without what names a build, so a rule saved for one version matches
every version:

- numbers joined by dots: `app-1.0.9265`, `Application\131.0.2903.86`, `jdk-21.0.2`;
- a number of three or more digits that ends a folder's name after a dot, dash or underscore (`Battle.net.15173`), but
  not a year from 1900 to 2099 (`Office-2024`);
- a build's hash of eight or more hexadecimal characters that ends a folder's name or is the whole name;
- a Microsoft Store package folder (compared as its package family), a Snap's revision, a Nix store hash, and the folder
  macOS runs a quarantined app from.

A user's home folder is never read as a build. Two versions installed side by side, such as `Python\3.12\python.exe` and
`Python\3.13\python.exe`, are one app to a rule for either: write `exact:` (or **Only this version**) to tell them
apart.

Other numbers in a name (`jdk-21`, `Python312`, `Anno 1800`) count as part of the name while the rule's own folder
exists. Once it is gone, the rule moves to the one folder whose name differs only in its numbers, pre-release suffix or
hash. An update that keeps the old program beside the new one in another layout, or a program on a network share, is not
followed: pick the app again, or list the folder that holds its versions.

## When two rules match one program

The more specific rule decides; the order of the list does not matter.

1. A rule that matches the program itself beats a `children:` rule that matches it through its starter.
2. A named app (service, Flatpak, AppImage, Store package) beats a path, a path beats a bare name, and all beat a
   folder.
3. A deeper folder beats the folder around it. Of two equal paths or folders, `exact:` wins.

An app without a target of its own takes the mode's, and still beats a broader rule with one: under Bypass selected,
with `C:\Games\` set to Block and `C:\Games\Game\game.exe` listed as well, the game connects directly.

Per-app routing runs before site rules. Apps on **Follow routing rules** continue into the profile's rules; see
[POLICY_ROUTING.md](POLICY_ROUTING.md).

## Changing the rules while connected

- **Windows, Linux:** the change goes to the running tunnel. Open connections of apps whose target changed are closed
  and reconnect under the new rules; the others stay. A server left without any rule is closed, with the connections
  that shared one session to it. Changing only a server's password restarts the tunnel, as does any change of the
  server, routes, DNS, listeners or geofiles.
- **macOS:** a change restarts the tunnel. It is refused while the tunnel connects or disconnects.
- **Android:** when a listed app is installed, removed or reinstalled, Elarni builds the tunnel again a few seconds
  later, which resets open connections. An app update changes nothing.

When a refresh removes the server an app is routed through, a running connection keeps its old settings until it ends.
The next Connect, or a change that would restart the tunnel, fails and names the app until you choose another server.
When you delete or hide that server yourself, its apps follow your routing rules from then on. On Windows and Linux, a
server whose address cannot be found at start leaves that app without network; a notice says so.

## Connections opened before Elarni connected

They can keep their old route, outside the VPN. When the tunnel starts, Elarni closes them so the apps reconnect:

- **Windows:** IPv4 connections whose destination now goes into the tunnel, with or without per-app routing. Windows
  cannot close IPv6 ones.
- **Linux:** TCP connections the tunnel now takes, with per-app routing on. Sessions that came in to a service on this
  computer stay open. Keeping a connection outside needs the kernel's reverse-path filter in loose mode or off
  (`rp_filter` 2 or 0, the default on Debian, Ubuntu and Fedora). With it strict, without per-app routing, and for UDP,
  connections move into the tunnel at their next packet, which ends a TCP one.
- **Linux with the kill switch on:** such a connection is closed right after the tunnel starts, so for that moment it
  can still carry data on its old path.
- **macOS:** no program may close another's connections. They stay open.
- **Android** closes them itself when a VPN starts.

Connections to this computer, to local networks and to excluded routes, and those of apps that skip the tunnel, are left
alone. **Recent connections** lists those of listed apps and asks you to restart an app whose connection could not be
closed.

## Android specifics

- **Block connections without VPN** (an Android setting) blocks every app a VPN leaves out. While it is on, Elarni takes
  every app into the VPN and sends the excluded ones directly itself. Turning it on or off while connected rebuilds the
  tunnel.
- **Only listed apps** with none of the listed apps installed: Connect fails and says so. When the last one is removed
  while connected, the connection stays up and no other app enters the VPN.
- Apps that share a user ID share one rule, and the first listed one with a target of its own decides. An app's SDK
  sandbox and its cloned copy (dual apps, user 999) follow the app's rule; not checked on a phone with dual apps.
- Apps in a work profile or Private Space are outside this VPN in every mode.

## Checking rules

On desktop each rule shows how many running programs it matches now and warns when it may match nothing: a path that is
gone, a folder without its trailing separator, a script or launcher (`.lnk`, `.bat`, `/usr/bin/git`,
`/snap/bin/firefox`) whose connections another program makes, or the wrong letter case (macOS, Linux). **Use suggested
rule** replaces it and keeps the target. On Windows only local fixed drives are checked.

**Recent connections** lists the last 500 connections, newest first, with the app found for each and where it went;
**Add to list** adds that program. The list is in memory only and names no app while per-app routing is off.

## Traffic without an app

Some traffic has no app Elarni can find: connections that closed before they were looked up, and traffic forwarded for
WSL, virtual machines or containers. On desktop it follows normal routing in both modes; add **Unidentified traffic**
(rule `-1`) to give it a target. Rules for `wsl.exe`, `vmmem` or a distribution's launcher do not catch WSL's traffic
(measured in NAT mode); this rule does.

On Android traffic without an app is blocked while per-app routing is on, DNS included. In **Only listed apps**, a
Private DNS provider may still resolve its own name through the VPN's DNS and connect to that provider alone.

## Sharing

**Copy routing profile** and **Paste routing profile** use this JSON; nothing applies before Save. It holds app paths
(which may include your username) but no servers or credentials. A provider can suggest a list the same way
([PROVIDERS.md](PROVIDERS.md#per-app-routing)).

```json
{
  "format": "elarni-per-app",
  "version": 1,
  "platform": "macos",
  "mode": "bypass",
  "processes": ["/Applications/Example.app/", "curl"]
}
```

`platform` is `macos`, `windows`, `linux` or `android`; `mode` is `off`, `bypass` or `proxyOnly`. Imports accept up to
256 rules of 1024 bytes each and reject paths from another platform.
