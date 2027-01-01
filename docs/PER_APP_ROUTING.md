# Per-app routing

Desktop: Routing › Per-app routing. Android: Settings › Apps & routes. It needs
system VPN mode. On desktop, leaving VPN mode (for System proxy or Local proxy only, or
turning Xray TUN off on macOS) turns it off and keeps the app list and targets; returning to
VPN mode turns it on again with the mode it had. On Windows, Linux and macOS, outside VPN mode
the editor still takes the list, the targets and the mode, and saves them the same way without
changing the connection mode: they start to apply when you switch to VPN mode. On Android,
System VPN cannot be turned off while per-app routing is on, and the message says to set
Per-app routing to Off first. The editor never turns System VPN on: while it is off, the editor
says to turn it on in Settings › Connection and saves only Off.

- **Bypass:** listed apps connect directly; everything else uses normal routing.
- **Only listed:** listed apps use normal routing; everything else connects directly.
- **Off:** normal routing for all apps.

Each listed app can also take a target of its own: Direct, Follow routing rules, Block,
a server from any subscription, or a local SOCKS5 or HTTP proxy without a login (for
example ByeByeDPI). An HTTP proxy carries no UDP, so that app's UDP traffic (calls, QUIC)
is dropped. A proxy program listed with its own port as its target is not sent
back to itself: its connections, and those of the worker processes it starts from the same
program, follow the rule for apps that are not listed, and the log says so. Other processes of
the same program (another script of the same Python) keep the app's rule. On Android, a server whose name another
subscription's server shares shows its subscription's name, and a proxy cannot use Elarni's own
SOCKS or HTTP port: moving that port onto an app's proxy, or loading a profile whose proxy uses
it, is refused and says so. A server that connects through another server (a chained profile)
cannot be an app's target: Connect and the change that would use it are refused with a message
that says so and, on Windows, Linux and macOS, names the apps. Per-app routing covers only
traffic that enters the VPN:

- DNS queries are not per-app: every app's queries that enter the VPN go to the
  resolver your routing profile sets. On Android, apps kept out of the VPN use the
  system resolver. With the IP type Automatic, a listed app that connects directly (Bypass,
  or the target Direct) and asks DNS itself keeps IPv6 answers. One listed with another
  server or a local proxy gets them as normal routing does, unless Elarni found IPv6 working
  through that target. Queries the system resolver makes are judged by normal routing.
- Apps that use Elarni's own SOCKS or HTTP listener follow normal routing.
- With a narrowed **Included routes** list, only destinations inside it enter the VPN, so
  Block and server targets apply only to those; the editor says so under the targets, with a
  link to the **Network routes** page of the desktop Routing page, where the routes are set.

Rules match the program's path or name, which any program can copy. In Bypass
mode, list only apps you trust, by exact path in folders other users can't write.
This is routing, not a firewall or kill switch.

| Platform | Rules match |
|---|---|
| macOS | `.app/` bundles, including their helpers |
| Windows | exact `.exe` paths, case-insensitive; Squirrel apps such as Discord by install folder; Microsoft Store apps such as Claude by package; services by name |
| Linux | resolved binary paths, case-sensitive; Snap apps by `/snap/<name>/`; Flatpak apps by app ID; AppImages by image file |
| Android | package names; apps sharing a UID share a rule |

A bare name matches in any folder, and a path ending in `/` matches everything
below it. A path through a link, such as Scoop's `current` folder or Homebrew's
`/opt/homebrew/bin/node`, also matches the program the link leads to, and follows the link
within 15 seconds when an update points it elsewhere: the link is read again in the
background, so no connection waits for the disk. Where the link leads is compared as the rule
is (see below): by its build for a rule whose path names one, as written for an `exact:` rule
and for one whose path names no build, so `/usr/bin/python3`, a link to `python3.12`, does not
take `python3.11`. On Windows the links on a rule's path are read one at a time before it is
opened, and one that leads off the local fixed drives, to a network share or a mapped drive,
is not followed; the rule follows it again once the link is pointed back to a local drive.

## Rules and app updates

An update moves many apps to a new path, each installer in its own way, so a rule for a path
would stop matching. On Windows, macOS and Linux, paths are compared without what names a
build, in rules and in running programs alike:

- numbers joined by dots, anywhere in the path: `app-1.0.9265` (Discord and other Squirrel
  apps), `Application\131.0.2903.86` (Edge WebView2), `jdk-21.0.2`, `rufus-4.6.exe`;
- a number of three or more digits that ends a folder's name after a dot, dash or underscore:
  `Battle.net.15173`, but not a year from 1900 to 2099, which is part of the name
  (`Office-2024`). The trade: a real build number in that range is read as a year too, so a
  rule takes another such folder only once its own is gone, as below;
- a build's hash that ends a folder's name or is the whole name, eight or more hexadecimal
  characters: Roblox's `version-<hash>`, Visual Studio Code's `<commit>` folder;
- a Microsoft Store app's package folder, compared as its package family (Windows), a Snap's
  revision (Linux), the hash that starts a Nix store path, and the folder macOS runs a
  quarantined app from (see below).

A user's home folder, the name after `/home/`, `/Users/` or `C:\Users\` (any letter case), is
never read as a build, whatever its digits: `emp-1234` and `emp-5678` are two users.

So a rule saved for one version of an app matches every version, whichever way it was added:
from the app list, a file, **Recent connections**, a preset or a pasted profile. A rule saved
before an update needs no change. Two versions installed side by side, such as
`Python\3.12\python.exe` and `Python\3.13\python.exe`, are one app to a rule for either. Bare
names are compared as they are.

A number that is part of a name tells nothing by itself: `jdk-21` and `jdk-22`, `Python312`
and `Python313`, `Adobe Photoshop 2025` and `2026` are the next version, while `Anno 1800` and
`Anno 2070` are two games. The disk tells them apart. While what a rule names is on this
computer, in the rule's own build or another, the rule names only that. Once none is left,
the rule matches a program that runs from the same folders but one, when that one folder's
name differs only in its numbers, a pre-release's suffix (`-beta1`, `-rc.1`) or a build's
hash. So the rule moves with an update that replaces the folder, and two products installed
side by side stay two apps, also when each keeps its builds in folders of their own (two
channels of one editor, two Store apps). A folder that an uninstaller left without the
program does not hold the rule back. An update that keeps the old program beside the new
one, in a layout not listed above, is not followed: pick the app again, or list the folder
that holds its versions. A rule for a program on a network share is not followed.

To name one path and nothing else, write `exact:` before it (**Add apps** › **Edit
executable rules**):
`exact:C:\Python\3.12\python.exe`, or `exact:C:\Python\3.12\` for a folder, and on Linux
`exact:appimage:<file>` for one AppImage. Such a rule is compared as it is written (Windows
still ignores the letter case) and follows no update.

On desktop the list shows this choice. A rule's **Details** has **Follow updates** when the
rule follows: its path names a build, or it took the folder that replaced its own. Turned
off, the rule becomes the `exact:` rule of the path that is on this computer now; turned on,
an `exact:` rule is its path again. Under the switch, "Matches now" lists what the rule names
on this computer when that is more than its own path. When programs run from two versions
at once, as with two Pythons, the rule's row says so ("Also matches
`Python\3.13\python.exe`"), and **Only this version** makes it the `exact:` rule of its own
path. A version with nothing running from it, such as the build an updater left on the disk,
is in Details only.

On macOS an app that is still quarantined, opened where it was downloaded or from its disk
image, runs from a copy in `.../AppTranslocation/<random>/d/`, a new folder at each start. A
rule for an app's bundle, such as `~/Downloads/Example.app/`, matches the copy by the bundle's
name, and a rule saved from the copy's path matches its next start.

The app list shows running programs and installed apps: on Windows the Start menu's
programs and installed Microsoft Store apps, such as Claude, on macOS the Applications
folders, and on Linux the apps with a desktop entry. **Choose app file** adds any other program.
The list shows one group at a time and opens on **Apps**, the installed apps; **Running** holds
the programs that run but are not installed apps, and on Windows **Services** holds the services.
Each tab shows how many apps it has. A search looks in every group: when the chosen tab has no
match, the list shows the first tab that has one, and it is back on the chosen tab once that
matches again or the search is cleared.

**Presets** under the app list add a group of apps at once: Discord, Telegram, Claude
(the app with the programs it starts, and Claude Code), Steam with the games it starts,
and browsers. A preset finds its apps in the app list, by name or by Flatpak app ID or
Snap, so each gets the same rule as when picked from the list; an app it does not find is
shown as not found. Apps that show web pages through WebView2 on Windows run
`msedgewebview2.exe`, which the browsers preset does not include.

Apps picked from the list get the rule that names the whole app where the list knows its
layout, so the app's other programs match too. On
desktop platforms an app that keeps each version in its own folder beside the
previous one matches that folder of versions, when it holds nothing else. Claude
Code, which the Claude app installs as `claude-code/<version>/<build>/`, is one; on
Linux, so is `~/.local/share/claude/versions/`. On Windows, a Microsoft Store app's
folder `WindowsApps\<name>_<version>_<arch>_<resource>_<publisher>\` matches as
`WindowsApps\<name>_<publisher>\`, its package family, so rules saved for an earlier
version match too. That rule also takes the app's processes that run from Windows's own
folder, found by the package Windows runs them as: `WWAHost.exe`, which hosts some Store
apps, and `backgroundTaskHost.exe`, which runs their background tasks. **Recent connections**
names such a process by its app.

The app list marks an app as listed when a saved rule is that app's rule: the same rule, one
saved for another version, or one with the programs the app starts. The core that routes
tells the editor so; the editor compares no paths itself.

## Apps a path does not name

Some apps run from a path that says nothing about them. Their rules name the app instead,
and the app list gives them these rules:

- `flatpak:<app id>` (Linux), such as `flatpak:org.mozilla.firefox`: a Flatpak app's
  programs run inside its sandbox, from paths like `/app/bin/...`. The rule matches every
  program in that app's sandbox, found as the desktop portal finds it.
- `appimage:<file>` (Linux): an AppImage mounts itself at a new `/tmp/.mount_...` folder each
  time it starts. The rule names the image file and matches the programs in its mount,
  not programs it starts from elsewhere, such as a browser it opens. An update that renames
  the image is followed as for a path rule: `App-1.2.0.AppImage` to `App-1.3.0.AppImage` at
  once, `App-5.AppImage` to `App-6.AppImage` once the rule's own file is gone, and the app
  list shows the renamed image as the app already listed. **Follow updates** shows on a rule
  whose file name names a build; turned off, the rule becomes `exact:appimage:<file>`, that one
  image. `appimage:<folder>/` matches every AppImage in that folder.
- `service:<name>` (Windows), such as `service:DoSvc` for Delivery Optimization: svchost runs
  most Windows services, so a rule for `svchost.exe` would take all of them. The rule matches
  the process that runs the service. Most PCs run each service in its own process; where
  services share one, they are routed together. The app list shows running services by
  their display names.

## Programs an app starts

On Windows, macOS and Linux, an app's details have **Include programs it starts**. Its rule
becomes `children:<rule>`, such as `children:C:\Program Files\Example\example.exe`, and it
also matches every program that app starts, and the programs those start: helpers,
updaters, a terminal's shells and command-line tools, a game launcher's games. A connection
it takes shows **Started by** with the listed app in **Recent connections**.

- A program listed on its own keeps its own target, whatever started it.
- A program started through the system is not the app's: an app the macOS app opens with
  **Open**, or a browser that was already running when the app opened a link. A browser the
  app starts on Windows or Linux is included.
- A program whose starter has exited is no longer included, nor is one started by a
  program that did.
- Android routes by package, so it has no such option.

## When two rules match one program

A program can match more than one listed rule, such as a program inside a listed folder. The
more specific rule decides:

- A named app (a service, a Flatpak, an AppImage, or on Windows a Microsoft Store app's package
  folder) beats a program's path, a path beats a bare name, and all of them beat a folder. In
  Bypass, with `C:\Games\` set to Block and `C:\Games\Game\game.exe` listed as well, the game
  connects directly. A Store app's package folder set to Block also blocks the app where
  Windows runs it in `WWAHost.exe` or `backgroundTaskHost.exe`, even when those are listed as
  Direct.
- A deeper folder beats the folder around it. Of two paths, or of two folders equally deep, the
  `exact:` one wins over the one that follows updates.
- A rule that matches the program itself, even a folder, beats a `children:` rule, which
  matches it through the app that started it. An app listed beside its own `children:` rule
  keeps its own target; the `children:` rule takes only the programs the app starts.

The order of the list does not matter, nor does the order in which targets were set. An app
without a target of its own takes the mode's and still beats a broader rule with one.

## Changing the rules while connected

On Windows and Linux a change of the mode, the app list or an app's target goes to the
running tunnel, which is not restarted: other apps' connections are not cut. That includes
giving an app another server or local proxy, taking an app's server away, switching **Include
programs it starts**, and changing a local proxy's port: each server and local proxy the apps
use is named after its settings, so the running tunnel adds the new ones and closes the ones
no app uses any more, and the others stay as they are. The name leaves out passwords and keys,
since logs and the connections data show it, so a server whose password alone changed
restarts the tunnel.

A connection that is already open is closed when the change gives its app another target: for
example an app set to Block or moved from Direct to a server, or the apps that are not listed
when the mode changes. Turning per-app routing on closes the connections of the apps it gives
another target, such as an app set to Block; turning it off closes most connections open in the
tunnel. The app reconnects, and its new connection follows the new rules. The connections of apps
whose target the change leaves as it is stay open. An app the change puts into the tunnel also
has the connections it opened outside the tunnel closed, as when the tunnel starts (see
below). A server that the change leaves without any rule is closed, and with it the
connections that shared one session to it (WireGuard, TUIC, ShadowQUIC, XHTTP or a
multiplexed transport). A change of a routing profile's rules goes to the running tunnel too, and
closes the open connections that the new rules send elsewhere or block, with server groups as well
(see [POLICY_ROUTING.md](POLICY_ROUTING.md)). A change of anything else
(the server, routes, DNS, listeners, new geofiles) restarts the tunnel.

On macOS a change restarts the tunnel. While an app's server no longer exists, a change that
keeps that server is refused and the connection is left as it is; a change made while the
tunnel is reconnecting is applied by restarting it, and the old settings come back if it does
not connect on them. A change made while the tunnel connects is refused with a message to wait
until it connects or to disconnect first, and one made while it disconnects is refused until it
has stopped.

## A server that leaves its subscription

On Windows, macOS, Linux and Android, when a subscription refresh removes the server an app
is routed through, the refresh still applies, and a running connection keeps its old settings
until it ends; a notice says to choose another server for that app (on Windows and Linux also
when you are not connected; on Android after a refresh you started, and it names the app). On
macOS, when the same refresh also removes the selected server, the server that replaces it is
selected without touching the connection, and the notice says both; deleting the subscription
the removed server came from then disconnects first. A change that would restart
the tunnel without that server fails before the connection stops, and so does the next Connect,
whose message names the app. On Android, a restart of the tunnel for another network or for a
listed app installed or removed fails the same way: the running connection stays, and Home says
why.

When you delete or hide a server an app is routed through, or delete its subscription, the
confirmation names those apps, and they follow your routing rules from then on. On Android,
showing the server again does not route them through it again, a server target is saved only for
a server that is shown, and an app that is listed but not installed keeps its target picker, so
its target can be changed without removing it. On Windows and Linux, when the address of such a
server cannot be found as the tunnel starts, the tunnel starts without it: that app has no
network until you reconnect or choose another server, and a notice says so.

Per-app settings are not part of a catalog backup; they stay on the device. Restoring a backup
keeps an app's server target on its server: the backup's copy of it, or else the backup's server
with the same configuration, which also finds it in a backup made on another device. Only a
server the backup shows counts: when the backup has no such server, or only hides it, the app
follows your routing rules, and the message after the restore names it.

## Apps that were running before you connected

A connection an app opened before Elarni connected can keep its old route: Windows keeps
a connection on the network it was opened on, and so does Linux for TCP while per-app routing
is on. A listed app's such connections would skip per-app routing until the app reconnects.
When the tunnel starts, Elarni looks for them:

- On Windows (IPv4) and Linux it closes them, and the app reconnects through per-app
  routing. Connections to this computer and to local networks are left alone, as are apps
  whose target is Direct.
- Windows cannot close IPv6 connections, and macOS lets no program close another's. Those
  stay open, and **Recent connections** asks you to restart those apps.
- Some Linux kernels are built without a way to close another program's connection. There the
  connection moves into the tunnel at its next packet, which closes it, and **Recent
  connections** lists it as closed: the app reconnects through per-app routing.

**Recent connections** lists each such connection as open before Elarni connected, and
whether it was closed. Android needs nothing: it closes the apps' connections itself when
a VPN starts.

On Windows the same is true of every app, with or without per-app routing: a connection
opened before Elarni connected, or in the moment between two tunnels (a server switch, a
changed setting), would stay outside the VPN for as long as it lives. When the tunnel is up,
Elarni closes the IPv4 connections whose destination Windows now sends into the tunnel, so
the apps reconnect through it; **Recent connections** lists only those of listed apps. Left
alone are connections to an excluded route, to this computer and to local networks, and those
of apps that skip the tunnel (target Direct, or unlisted while only listed apps use it).

Linux does the same for TCP while per-app routing is on: a TCP connection opened before Elarni
connected, by an app that skips the tunnel, keeps working, so a call, a download or an SSH
session does not drop, and Elarni closes those of the apps the tunnel takes whose destination
Linux now sends into it. A session that came in to a service on this computer stays open even
when the tunnel takes that app: one on a port an app listens on, or on a port outside the range
Linux picks a connection's own port from (`ip_local_port_range`). Its peer could not reconnect
through the tunnel. Only the connections Elarni chose to leave outside the tunnel stay there:
one whose app it cannot find (such as a network drive's, which the kernel itself holds) or that
it could not close moves into the tunnel at its next packet, which closes it. With the kill
switch on, a connection that an app the tunnel takes had open before Connect is closed right
after the tunnel starts, not before, so for that moment it can still carry data on its old path.
When another program removes Elarni's firewall rules and Elarni puts them back, it looks at the
open connections again, as when the tunnel starts. A UDP flow moves into the tunnel at its next
packet. Without per-app routing, on a kernel that does not let Elarni close another program's
connection, or with the kernel's reverse-path filter in strict mode (`rp_filter` 1), where a
kept connection would stop getting answers, every connection opened before Elarni connected
moves into the tunnel at its next packet, which closes a TCP one, and the app reconnects through
the tunnel. Keeping a connection needs the reverse-path filter in loose mode or off (`rp_filter`
2 or 0, the default on Debian, Ubuntu and Fedora), for all interfaces and for the one the
computer reaches the internet through.

## Apps installed while connected

Android takes the VPN's apps by user ID when the tunnel starts, and so do the per-app
rules. When a listed app is installed, removed or reinstalled while connected, Elarni
builds the tunnel again a few seconds later, so the app takes its route at once. This
resets the tunnel's open connections, as reconnecting does. An app update keeps the
app's user ID and changes nothing. When the last installed app of **Only listed** is
removed while connected, the connection stays up and no other app enters the VPN; Home
says that none of the chosen apps is installed, and the app takes its route as soon as
it is installed again. Recovery and automatic server switching restart that connection as
it is. Only Elarni is in that VPN then, so its own checks go around it: a Ping test set to
ICMP uses the TCP check, and a restart that fails does not keep the VPN up without its core.
With Android's **Block connections without VPN** on, every app enters the VPN as before,
because Android blocks whatever a VPN leaves out (see below).

## Block connections without VPN on Android

Android's **Block connections without VPN** blocks every app a VPN leaves out. While it is
on, Elarni builds the VPN with every app in it and routes each app by its rule: an app that
per-app routing keeps out of the VPN (listed in **Bypass**, not listed in **Only listed**)
passes through Elarni, which sends it directly. When the setting is turned on or off while
connected, Elarni builds the tunnel again within a few seconds, which resets the tunnel's
open connections, and says that the setting changed. Turned off, per-app routing keeps its
apps out of the VPN again. A **Bypass** list whose apps all take the VPN keeps no app out, so
the setting changes nothing for it. The message that the setting is on goes away on
Disconnect, or once the tunnel keeps apps out again.

## Second copies, shared user IDs and profiles on Android

- An app's SDK sandbox, and a second copy of an app made by the phone's app cloner (dual apps,
  user 999) when it enters this VPN, follow the app's rule in every mode and target, and
  **Recent connections** names them as the app. Whether such a copy enters the VPN depends on
  the phone; this was not checked on a phone with dual apps.
- Apps that share one user ID are one app to Android, so they share one rule: listing one
  takes them all, and the target of the first one listed with a target of its own applies to
  all of them. The row of such an app names the others, listed or not, and the row of a listed
  one whose rule takes another listed app's target names that target and that app instead of
  offering its own.
- Apps in a work profile or in Private Space are outside this VPN in every mode: Android gives
  each profile its own VPN. Per-app routing cannot list or route them, and the editor says so
  under the installed apps list in **Add apps**.

## Checking rules

On desktop, each listed rule shows how many running programs it matches now, counted
with the same matcher routing uses, and warns when it may match nothing:

- the file or folder is not on this computer, in any version, nor in a folder that replaced
  the rule's own (see Rules and app updates). A rule that matches a running program is never
  reported as not found, and neither is one in a folder the check may not list, such as
  `WindowsApps`. An `exact:` rule is checked as the one path it names;
- the program is gone, and the only running program with its file name runs from the same
  folders but one that routing does not follow by itself, such as a folder with another name:
  the rule is offered that path;
- a folder rule lacks its trailing separator, or names a file;
- the file is a script or a launcher (`.lnk`, `.bat`, a Squirrel app's root `.exe`, a macOS
  command such as `/usr/bin/git`, which runs the tool of that name inside Xcode or the Command
  Line Tools, or on macOS and Linux a link to `snap`, `flatpak` or `env`, such as Snap's
  `/snap/bin/firefox`), so another program makes the connections. A rule through a link counts the
  program the link leads to; a link that leads nowhere is not found, and one is reported where
  routing does not follow it: an AppImage rule that names a link, or on Windows a link off the
  local fixed drives;
- the letter case differs from the disk (macOS and Linux compare it);
- a bare `Example.app` on macOS, which names no program;
- a Flatpak app or Windows service that is not installed, or an AppImage file that is gone.

Where a better rule exists, **Use suggested rule** replaces it, keeping its target.
The check also answers which paths a rule names on this computer, each with the programs
running from it, and whether its path names a build: the row's "Also matches" line and
**Follow updates** in Details come from it (see Rules and app updates).
On Windows only rules on local fixed drives are checked, so a network path in an
imported profile is never opened. On Android, a listed app that is not installed is
shown as such. With **Only listed** and none of the listed apps installed, Connect fails
and says so: no app would enter the VPN. A settings change that would restart a running
tunnel that way fails the same way, before the tunnel stops. A subscription refresh, and the
rebuild when a listed app is removed while connected (see Apps installed while connected),
start the tunnel as before. Saved settings from an earlier version whose list held only
Elarni itself open with per-app routing off, since Elarni is never listed.

## Recent connections

**Recent connections** in the per-app editor (on Android, the second tab of **Add apps** or the top bar menu) lists the connections apps opened while
Elarni is connected, newest first: the app per-app routing found for each, its address,
and where it went (direct, through a server, blocked or DNS), with **Per-app rule** when a
listed app's rule took it and **Not listed** when it was passed on. On Android, a connection
through a listed app's own server or local proxy names it ("Through the proxy 127.0.0.1:1080")
by the saved targets. It shows which program
makes an app's connections, such as a helper, updater or a new version's folder, and
**Add to list** adds that program with the same update-proof rule as the app list gives it,
including a Flatpak, AppImage or service rule. A svchost process that runs several services
has no service rule to add.

The app is the one routing already looked up, so the list adds no lookups: with per-app
routing off, or for connections through the local SOCKS or HTTP listener, no app is named.
It keeps the last 500 connections in memory and empties when the tunnel stops; nothing is
written to disk. On Android, apps are named by their user ID.

## Traffic without an app

Some traffic reaches the VPN without an app Elarni can find: connections that closed
before routing looked them up, and traffic the computer forwards for WSL, virtual
machines or containers under its own address. Such traffic may come from a listed app, so in **Only listed** it follows normal
routing; in **Bypass** it does too. To send it elsewhere, add **Unidentified traffic**
from the app list (rule `-1`) and give it a target, such as Direct. Traffic from other
devices on the network is not an app on this computer and is not affected.
On Windows, traffic of Linux programs in WSL has no Windows program behind it (measured with WSL
in NAT mode). Rules for `wsl.exe`, `wslhost.exe`, `wslrelay.exe`, the `vmmem` and `vmmemWSL`
processes, WSL's `bash.exe` in Windows' system folder or a distribution's launcher (such as
`ubuntu.exe` or `debian.exe`) do not catch it. The editor says so on such a rule, after what
it finds about the rule's path (a path that is gone is still reported), and **Unidentified
traffic** is the way to route it.
On Android there is nothing to choose: Android names the app of every open connection of the apps in
the VPN, so while per-app routing is on, traffic without an app is blocked, its DNS queries included.
It comes from a socket that an app outside the VPN bound to the VPN's interface, or from one that
closed right after it sent. In **Only listed**, Android's own resolver is outside the VPN too. When a
Private DNS provider is set in Android, it may ask the VPN's DNS for that provider's address, and
for no other name, and connect to that provider alone.

## Sharing

**Copy routing profile** copies the rules as JSON; **Paste routing profile** loads them into the
editor for review before Save. Profiles contain app paths (which may include your
username) but no servers or credentials. Each platform has its own profile.

A subscription's provider can suggest a list too ([PROVIDERS.md](PROVIDERS.md#per-app-routing)):
**Review** on Home or in the subscription's details fills the editor with it, and only Save applies it.

```json
{
  "format": "elarni-per-app",
  "version": 1,
  "platform": "macos",
  "mode": "bypass",
  "processes": ["/Applications/Example.app/", "curl"]
}
```

## Interaction with per-rule policy routing

Per-app routing runs before site/domain rules: an app pinned to a specific server, Direct, or Block
always follows its per-app target rather than a site rule's server or server group. Apps left on
**Follow routing rules** continue into the active profile's ordered per-rule policy sequence. See
[POLICY_ROUTING.md](POLICY_ROUTING.md) for build-time release checkpoints, server groups, and
v1/v2 catalog rollback rules.

`platform` is `macos`, `windows`, `linux` or `android`; `mode` is `off`, `bypass`
or `proxyOnly`. Imports accept up to 256 rules of 1024 bytes each and reject paths
from another platform.
