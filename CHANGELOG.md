# Changelog

Notable changes to Elarni. Versions follow `pubspec.yaml`.

## Unreleased

### Added

- A provider can suggest per-app routing with Happ's `per-app-proxy` headers or `#` lines, on Windows, macOS, Linux and Android. Home
  says so; Review opens the per-app editor filled with the suggested apps, and nothing changes until you save. Hide keeps the
  suggestion in the subscription's details. See `docs/PROVIDERS.md`.
- Windows and Linux: Settings > Connection > Block internet until connected. With it on, the computer starts with the internet
  blocked until the VPN is up; the local network stays open. Off by default; it needs System-wide VPN with the kill switch on. See
  `docs/KILL_SWITCH.md`.
- macOS: Elarni says when another VPN is connected and the Strict kill switch blocks it. Standard and Off leave the other VPN working.

### Changed

- Direct TCP and ICMP tests of servers that share a TLS name no longer wait for each other: such a test does not send the name. 300
  servers with one name are tested in seconds instead of two and a half minutes, also at launch. Tests of one address, and all
  proxy tests, stay 0.5 s apart. iPhone and Mac: a server saved before needs one refresh of its subscription first.
- Windows: the first VPN connection after the app starts is ready about a third sooner, also right after the computer started.
- Windows and Linux: a proxy test of many servers starts one core process for all of them instead of one for each server.
- Windows, macOS and Linux: renaming a server, or another change that leaves the servers under test as they are, no longer ends a
  running test of many servers. A server the change does alter is tested again.
- Windows, macOS and Linux: testing many servers no longer waits long for dead ones. A server that has not answered after a second gives its
  place to the next one and still gets its whole time. On a Mac this holds for Direct TCP tests.
- Windows and Linux: testing many servers is much faster and no longer makes the window stutter. Each server used to be prepared with a
  copy of all the others.
- A change of a routing profile, or of a setting that every server uses, is saved sooner with many servers or long rule lists, as is
  the first change after a start: Elarni compiles the shared rules once, not once for each server.
- Windows and Linux: a change of routing rules while connected no longer rebuilds the VPN. Connections whose route stays the same go
  on, and only those that the new rules send elsewhere or block are closed. Android closes those too now. A call, game or torrent
  that talks to several addresses from one socket goes on as well, unless the new rules move one of them.
- Windows, macOS and Linux: Elarni stays quick with hundreds or thousands of servers. Changes no longer take longer on a long
  Subscriptions page, a far jump in Home's long server list holds the window for much less time, and server groups that did not
  change no longer redraw the window every five seconds.
- Windows and Linux: choosing, renaming, marking or deleting a server, and changing a setting, take a third of the time with hundreds
  of servers and a quarter with thousands. Such a change no longer works through every other server again.
- Windows and Linux: after sleep or a long time off, all subscriptions, routing lists and geofiles that are due are updated one after
  another in seconds, no longer one every 30 seconds. One that failed last time waits for the others. Each update also costs less.
- Windows and Linux: the first change after a start is nearly as quick as the next ones. Elarni remembers that this version already checked the
  saved servers, and checks them all again when the app, its settings, the rules or the servers are not the ones it checked.
- Windows and Linux: an account can hold about 16,000 servers instead of about 8,000.
- Windows, macOS and Linux: with monitoring on, new counters redraw only their own lines on Home, not the whole window every two seconds.
- Windows, macOS and Linux: the routing editor stays quick with thousands of sites in a profile.
- Windows, macOS and Linux: Per-app routing opens and answers at once with hundreds of apps in the list.
- Android: with thousands of servers, choosing a server and every other small change take a fraction of the time and memory they took, and
  a change that does not fit the memory is refused instead of ending the app and its connection.
- iPhone: "Test visible servers" is much faster with many servers in the proxy modes: Elarni no longer saves the whole server list after
  each answer. What was measured is still kept when you leave the app in the middle.
- Android: the first change after the app starts no longer checks every server again. With 3,000 servers it took seconds. Such a list also
  opens sooner, and testing all servers no longer waits for the ones that do not answer.
- iPhone: with 150 to 225 open connections the VPN no longer keeps the processor busy freeing memory. On an iPhone 17 Pro Max with 200
  open connections, 20 new ones per second and a download at 10 MB/s it uses half a CPU core instead of one and a half.
- Linux: with per-app routing on, new connections open sooner and use less CPU while many programs run. Elarni remembers more of the
  programs that opened connections, and looks for a new one among the programs of its user first.
- iPhone: "Test visible servers" with TCP and proxy tests no longer waits for servers that do not answer: the others are tested
  meanwhile, and each server still gets its full time.
- iPhone and Mac: updating a subscription with hundreds of servers no longer stops the window for a moment.
- iPhone and Mac: adding servers to a group with hundreds of them is faster.
- Mac: while no server changed, the open window no longer reads the whole server list again every five seconds.
- Connecting, changing rules while connected and proxy tests are faster with routing rules, most of all with many separate IP rules: with
  2,000 of them a connection starts in less than 0.1 s instead of 4 s and more, and a changed rule applies as fast.
- iPhone, iPad and Mac: downloads and uploads through the VPN take less processor time, since the tunnel now carries packets of up to
  4,064 bytes instead of 1,500. A VPN that was connected during the update changes over at its next connect.
- XHTTP servers on a path of 150 ms or more: several downloads that start together are up to 1.8 times as fast, most of all when the line
  loses packets. They use a second connection to the server instead of sharing one. A call beside them can get more delay.
- gRPC servers on a path of 150 ms or more: with two downloads running, those started after them are faster, and all together up to 1.7
  times as fast. They use a second connection to the server, and at most a third, instead of sharing one. A call beside them can get
  more delay.
- iPhone, Android: each open connection takes less memory, so more of them fit before iOS ends the VPN. Windows, macOS and Linux use
  less too.
- Long lists of domains written into routing rules take a third of the memory they took, most noticeably on iPhone and Android, where
  such a list left less room for open connections. The VPN also starts sooner with them.
- iPhone: when the VPN is about to run out of the memory iOS allows it, it closes the connections that apps have not used for the
  longest time. iOS used to end the VPN and every connection with it.

### Fixed

- iPhone: choosing another server with hundreds of connections open no longer ends the VPN. Closing them all at once, or all apps
  coming back at once, took more memory than iOS allows, and the VPN stood still until the next connect.
- With server groups, an edit of the routing rules while connected closes the open connections that it sends elsewhere or blocks. They
  used to stay on their old route.
- Automatic server switching finds a working server sooner when several backups are down too: it no longer waits out each dead backup
  before it asks the next one. With seven dead backups the traffic goes on after 14 seconds instead of 37. A server that still
  answers, but too late, as over a slow line that loses packets, is asked once more before the traffic leaves it.
- Automatic server switching leaves a dead TUIC, ShadowQUIC or WireGuard server about as soon as any other one. It noticed only
  with its own check, up to 30 seconds later.
- A server that automatic switching or a test while connected had reached first can connect again after its first connection is lost:
  TUIC, WireGuard and AmneziaWG servers, and servers with port hopping or XDNS. They stayed dead until the next connect.
- WireGuard and AmneziaWG: a connection whose traffic a provider or a router froze comes back on its own. It stayed dead until the
  network changed.
- Testing servers with a proxy test, on every platform: a routing profile that sends unlisted sites directly, or lists the address of the
  test page as direct, no longer makes dead servers pass. The test goes through the server it tests. Only the test of the server you
  are connected to still goes through the connection and its rules.
- Windows, Linux: while connected, testing many servers no longer shows working servers as unavailable. Their tests waited for each
  other, 0.5 s apart, although they share no address and no name, or stood behind the tests of servers that do not answer.
- Windows, Linux, Android, iPhone, iPad: Connect, choosing a server and every other change no longer wait while the app updates a
  subscription, a routing list or geofiles by itself. With a provider that did not answer, that took up to 30 seconds. On iPhone, iPad
  and Mac, your own refresh or edit of a subscription no longer waits for that update or fails because of it: it replaces the update.
- Mac: Reset device ID while the app updated that subscription by itself kept the provider's answer to the old ID, so the new ID was not
  sent at once. And a subscription, list or geofile you had just refreshed or switched off could be asked for once more in the same
  update pass.
- Pages open again within about 5 seconds when the connection to the server silently stops working while the server itself is fine,
  for example after a provider froze it or the server restarted. Hysteria2 and TUIC waited 30 seconds, XHTTP 16 and gRPC up to 16
  minutes. Downloads on the old connection are not cut.
- ShadowQUIC: the same within about 5 seconds. It waited 30 seconds after a server restart, and pages did not open again at all while
  the network dropped the old connection's packets.
- macOS and iPhone: connecting with a routing profile that has rules for a chosen server or server group, in a version of Elarni that
  does not support them, ended with a general start error. Elarni now names the cause and the way out, as on the other platforms, and
  the message is clearer on all of them.
- Android: Connect on untrusted Wi-Fi, launch at boot and the reconnect after an update leave another app's active VPN alone, also one
  that comes up in the same moment. They used to end it, because Android runs one VPN at a time. Local Proxy mode starts as before.

## 0.8.1 - 2026-12-26

### Changed

- Elarni says when a connection does not use the server: if the server's configuration sends all traffic directly and you did not
  choose that, Home, the tray, the menu bar, the Android tile, notification and widget, and the iPhone widget say that the server is
  not used. A routing profile of the provider counts as your choice only once you edited it. The Routing page shows that such a server
  sends everything else directly, also before you connect.
- When a provider moves a subscription to another host, Home names both hosts until you hide the notice, and the subscription's details
  keep the last move.
- The question before a link adds something says what it adds and from which address, on a line of its own and never cut: a
  subscription's address, a server's address, protocol and name, how many servers, or the routing profile. The name a
  subscription link gives itself is not shown. An address that mixes alphabets, such as a Latin name with a Cyrillic letter, is
  shown in its network form (xn--) with a warning. A link that adds nothing is refused without a question. A link that turns the
  routing profile off asks about that.
- iPhone: this question is an ordinary alert with Cancel in sight.
- For contributors: no merge and no release waits for a Mac of GitHub any more while the owner's Mac is online. It has had too few of them since
  November 2026 and dropped about half of our jobs after 15 minutes. The macOS checks queue on the owner's Mac, and the newest server cores run
  on macOS in `supply-chain.yml`, daily and on every `main` commit.
- For contributors: the checks are faster. A pull request runs only the checks its files can affect, and `main` does not repeat
  those that passed on the same files in the pull request. `scripts/check-tests` ends sooner: Go in
  94 s instead of 113 s, race in 110 s instead of 265 s, Flutter in 90 s instead of 148 s (16 CPUs), Swift in 76 s instead of 285 s
  (M-series Mac), and the script tests (`scripts/check-tests scripts`) in under a minute instead of four. A Rust, Flutter or
  desktop-flow test that failed runs once more, alone, and is reported as `FLAKY` when it then passes, as in Go. The iPhone UI
  tests run in six even classes, on three simulator clones when the Mac has 10 GB of memory available (10 minutes instead of 14).
  `scripts/check-android` starts an emulator's tests as soon as it is ready, lets emulators of the same name share the suites from
  a queue, and names the slowest tests (12 minutes instead of 18 for three API 30 emulators on the Linux server).
  `scripts/native-build` waits for a build already running instead of failing.
- Windows, Linux, macOS, Android: a change that has to wait for the app's own work, such as a search for a working server, says "Waiting…"
  at the bottom of the screen after a second. Before, the tap seemed to have done nothing until that work ended.
- iPhone, macOS, Android: when a new version cannot take a saved setting and resets it, Home names the setting until you set
  it again or hide the notice.
- The Xray core is updated to upstream v26.12.22, and its connections are harder to tell from a browser's. With Vision and with plain TLS
  the app's second record was 1,208 bytes long in nine of ten connections; its size now varies. Closing a TLS connection no longer sends
  a last record that Chrome does not send. A 30 MB download over XHTTP is acknowledged with about 50 small records instead of 3,900.
  A Vision server sent the same 1,208 bytes, so it has to be updated to 26.12.22 as well.
- XHTTP over TLS also reaches a server that speaks only HTTP/1.1.
- A server with the XMC mask (Minecraft) has to run Xray 26.12.22 or newer: the mask changed its format and does not reach older ones. The
  mask's account login (`yggdrasil`) is not supported.
- Mux is no longer used with Trojan, Shadowsocks, SOCKS and HTTP servers, whatever their settings say: Xray servers from 26.12.22
  refuse such connections. VLESS and VMess keep it.
- A server imported as a complete Xray configuration connects without its `api`, `metrics`, `version` and `geodata` sections: the core no
  longer contains these parts.
- For contributors: the repository is about 100,000 lines smaller. Upstream code that Elarni never runs (among it the XDRIVE transport) is
  not copied into `Vendor/` any more, and duplicated or unneeded code, tests and helpers of our own are gone.

### Fixed

- Mac: per-app routing works on macOS 27 again. macOS now hides other apps' connections from Elarni, so no listed app was recognized:
  each went where the apps that are not listed go. **Recent connections** again names the app, and lists the connections it opened
  before Elarni connected.
- Windows, Linux, Mac, iPhone: a routing profile's geofile or list on a local server, or on a plain HTTP address, can be downloaded. The
  refresh asks to approve its address, as on Android, and remembers the answer. It used to fail every time. `elarni-cli` answers with what
  to approve, and takes the approval with the next refresh.
- Per-app routing with **Only listed**: when the server's address cannot be found, connecting now fails and a backup server is tried, as in the
  other modes. The VPN used to show as connected while the listed apps had no server. It still starts when no listed app uses the server.
- Mac: with **On Demand** or **Connect on untrusted Wi-Fi**, logging out no longer leaves the Mac's other accounts without internet
  until Elarni is opened there. Elarni, if it is running, takes the rule away at the log out and puts it back when it next starts
  in your account. A kill switch, **Standard** too, keeps blocking the other accounts.
- Mac: the help for the **Standard** kill switch no longer says that the VPN server's own address stays outside the tunnel: since
  0.8.0 other apps reach it through the tunnel, except with **Enforce tunnel routes**.
- Windows: when the VPN's network adapter was disabled or removed, the VPN's helper process could crash, and the reconnect then failed.
- Windows: a ping or a connect no longer fails, very rarely and mostly on a busy computer, because Elarni's core ended by itself while it
  started.
- Windows with User Account Control turned off: the VPN connects to VMess, Trojan and Shadowsocks servers, and to servers over WebSocket,
  gRPC or HTTPUpgrade. It used to fail every time.
- mKCP and XDNS: a connection no longer closes by itself, very rarely and mostly on a busy device, when a packet arrives at the wrong
  moment.
- A server test that you cancel, or that runs out of time, is no longer reported, very rarely, as one the server failed.
- iPhone, iPad, Mac: a device backup no longer shows the names of your servers and subscriptions, or your routing rules. Elarni
  now encrypts the files that hold them with a key that never leaves the device; saved ones are encrypted at the first start.
  On a new device restored from a backup the server list starts empty: the servers' own keys never came along either. An
  older Elarni cannot open the encrypted files.
- A subscription address in other letters, such as Cyrillic ones, is looked up in DNS under the same network name (xn--) the download
  then uses.
- iPhone: a routing profile's link inside an import link (`incy://import/…`) is imported instead of refused.
- macOS: a routing profile's JSON inside an import link is imported instead of refused.
- For contributors: `scripts/check-extension --build-only` builds with `xcodebuild` on every Mac. `xcodebuildmcp` kept another copy of each
  test build, about 0.5 GB, for three days: 68 GB on the owner's Mac.
- Closing one connection no longer breaks another one that was looking up the same site at that moment, and no longer sends a name
  listed for System DNS to a remote DNS server.
- WireGuard and AmneziaWG: a connection that is closed while the server does not answer DNS ends at once, instead of up to 40 seconds
  later.
- XHTTP with REALITY: when someone intercepts the connection and the cover site answers instead of your server, Elarni goes on like a
  browser visiting that site, as it already did with RAW and gRPC. It used to drop the connection at once, which made it easier to
  recognise.
- Hysteria2, TUIC and XHTTP over HTTP/3: while the network is gone, the check of a connection no longer sends its test packet over a
  thousand times in a fraction of a second, which could delay the recovery once the network was back.
- ShadowQUIC: connections no longer fail when very many are opened at the same moment.
- A site rule with nested repeats that the core cannot read, such as `regexp:([a-z]{1,63}\.){1,20}example`, is refused when it is saved
  or imported. It used to be accepted, and then every connection with that profile failed.
- A Clash subscription or file that writes its mode with a capital letter, such as `mode: Rule`, is imported instead of refused.
- A server named "Bonaire, Sint Eustatius and Saba" shows its flag and country.
- Windows, Linux: an update no longer counts as failed when the system is installing something else at that moment. On Linux it waits
  up to two minutes; if the other installation is still running, Install stays available.
- Windows: an address looked up through System DNS is no longer used for up to five minutes after it should have expired.
- Windows: after the main display's scale changes, the tray icon keeps showing the current state, and closing the window still hides
  Elarni to the tray instead of quitting and ending the VPN.
- Windows, Linux, macOS: Undo in the routing editor takes back exactly the last change, also on the DNS and Advanced tabs and in text
  fields, and lists added together by link go back in one step. Undoing a DNS change no longer moves site text you typed but did not
  add to another resolver.
- Windows, Linux, macOS: the tray can disconnect while the window that shares a server or subscription is open.
- Windows, Linux, macOS: Save in the network routes says that a mistyped IPv6 address such as `1:2:3:4:5:6:7::8` is wrong; it did
  nothing.
- Windows, Linux, macOS: a search that hides your favorite servers says "No matching servers" instead of "No favorite servers".
- iPhone, iPad, Mac: a download no longer breaks off when the app starts to receive again after the tunnel stood still for several
  seconds, no longer hangs when its last data was lost inside the tunnel, and continues when the message that the app is ready again
  was lost.
- iPhone, iPad, Mac: changing the server right after the network changed, for example from Wi-Fi to mobile data, no longer fails.
- iPhone, iPad, Mac: a backup server whose address could not be found is looked up again after the network was lost or changed, and
  after a short DNS failure. Elarni could stop trying until the next reconnect.
- iPhone, iPad, Mac: after a server of a subscription's reserve group came back, the next network change no longer restarts the
  connection for nothing.
- iPhone, iPad: on mobile data, the names listed under System DNS are looked up at the carrier's own DNS. They used to go to the
  profile's DNS servers.
- iPhone, macOS: when the VPN takes too long to stop for a settings change, Elarni connects again with the old settings instead of
  staying disconnected. On macOS this also covers the ICMP test, automatic restarts, and switching or deleting servers.
- iPhone, macOS: exported diagnostics name the cause, such as a routing profile that is too large, instead of "operation failed", and a
  check page address may start with `HTTPS://` in capital letters.
- iPhone: Cancel, Disconnect and leaving the app end the update of all subscriptions. Only the current download stopped, and the next
  subscription was fetched, after a Disconnect outside the VPN.
- iPhone: Undo in the routing editor takes back one change at a time, including DNS, fixed addresses, the name, list links and
  Everything else, and the editor says on every tab why a profile cannot be saved.
- iPhone: the Routing tab no longer stays on a spinner when you leave it while it loads and come back, or when a profile you opened
  earlier finishes loading late.
- iPhone, Android: the Routing page no longer names a destination for all other traffic before it has read the profile, or when it
  cannot read it.
- iPhone, macOS: messages that were in English on a Russian device are in Russian, such as the question before a connect link and those
  about saved data that cannot be read.
- macOS: restoring a backup from the command line while connected is refused as `busy` instead of disconnecting first.
- macOS: a subscription update is no longer thrown away because another subscription changed at the same moment, and updating several
  lists of one routing profile at once updates all of them.
- macOS: a connection recording is no longer unavailable until restart after one failed check of the helper.
- Command line: an unknown routing profile, server or subscription answers `not_found` on macOS; `routingPolicy` answers it on Windows
  and Linux too.
- Android: cancelling a subscription update no longer interrupts a connection that is starting or restarting, which could leave the app
  on Connecting without a working VPN.
- Android: resetting your own routing profile to its original keeps its System DNS names.
- Android: subscriptions whose address is written in Cyrillic or other non-Latin letters can be added and restored from a backup.
- Android: "Select unreachable" no longer ticks servers whose test never ran because too many tests were waiting.
- Android: an update that Android refused is not offered again after Elarni's process was closed in between, and the daily update check
  no longer comes up to a day late.
- Android: refreshing one domain list, or connecting while one is missing, no longer hides the warning that another list of the
  profile failed.
- Android: the QR scanner shows its camera message when another app takes the camera, instead of freezing.
- Android: the licence notices name the Kotlin version the app is built with.
- Builds with per-rule routing, which ordinary builds leave off: a new custom rule goes above the downloaded lists; a rule that is both
  a site and a network rule keeps both parts when it moves; custom rules keep a `regexp:` pattern and an `ext:` file name as typed; the
  routing check finds custom rules and lists by name; Delete in the group editor says why it failed; backups with full IPv6 addresses
  or unused DNS fields restore; "Discard local rules" saves on macOS; and the notice about the previous configuration goes away once
  the current one runs.
- For contributors: a development build that was killed no longer blocks the next one, `scripts/check-mac` cannot start two runs at
  once, and source packages contain `design/`.
- All platforms: a specially made geofile of under 1 MB can no longer make Elarni use gigabytes of memory while it lists the
  file's categories; the file is refused.

## 0.8.0 - 2026-12-24

### Changed

- iPhone: on first launch Elarni shows what it sends and to whom, with a link to the [privacy policy](https://elarni.app/privacy/), before it can be used. The app and its extensions now carry Apple privacy manifests, as App Store review requires.
- Windows, Linux: checking the servers at launch starts no core process per server when the routing maps unrelated host names.
- iPhone, iPad, Mac: a subscription refresh or a routing change no longer freezes the app while it checks hundreds of servers.
- Windows, Linux, macOS: one fast download through XHTTP over HTTP/2 is about a third faster over a long distance (184 instead of 138 Mbit/s at 100 ms).
- WireGuard: one fast download over a long distance is no longer held at 84 Mbit/s at 100 ms; it reaches 224 Mbit/s there.
- Windows Android acceptance tests use the host GPU with a software fallback and balance work across three emulators.
  The runner checks guest readiness, records stage timings and failure diagnostics, rejects duplicate devices and
  reports a failure if it cannot stop an emulator it started.
- Each routing rule can use its own server or a shared group of servers (your choice, the first one that works, or the
  fastest) beside Direct, Block and the default proxy, on every platform. You can write your own domain and IP rules,
  reorder all rules, change a group's server without reconnecting and see which server a site goes through and why. A rule
  whose server disappears blocks its traffic until you pick another, and a blocked group says why. Off in builds without
  `ELARNI_POLICY_RELEASE`: see `docs/POLICY_ROUTING.md`.
- With server groups enabled, encrypted backups also hold rules and groups (older backups still open), and automatic groups
  of Clash/Mihomo subscriptions are imported.
- A routing profile can be exported for other apps; Elarni says first what such a copy cannot hold.
- Headless CLI: `groups`, `routing` and `connections` commands (`docs/HEADLESS.md`).
- Every exit server keeps its own DNS answers and DNS connections, and each new UDP destination is routed by the rules, also
  inside an open UDP session.
- For contributors: the rule logic of all apps is in `elarni-domain` (edits, repair, compiling, limits, explanations) and
  `libXray` (the `PolicyManifest` of a tunnel, live groups, one scheduler for all checks of servers).
- For contributors: `scripts/bump-version <version>` sets the version, and the next build number, in every file that holds it, and a test fails when one differs from `pubspec.yaml`. The release machine's scripts are in `scripts/release-machine`; a download cut short no longer leaves a folder the next run takes for whole.
- For contributors: the Flutter tests run on the real `elarni-domain` library instead of Dart copies of its rules. `scripts/check-tests flutter` builds it.
- For contributors: the checks workflow picks its jobs and their runners in `scripts/ci_plan.py`, tested by `scripts/ci_routing_test.py`, instead of shell inside `checks.yml`.
- For contributors: the generated `lib/l10n/app_localizations*.dart` are no longer tracked. `flutter pub get` and `flutter build` write them from the `.arb` files; run `flutter gen-l10n` after an `.arb` change before a bare `flutter test` or `flutter analyze`, and after adding an `.arb` file before anything else.
- For contributors: the desktop sharing, system information and tools commands left `desktop_proxy_commands.dart` for `desktop_sharing.dart`, `desktop_system_info.dart` and `desktop_proxy_tools.dart`.
- For contributors: which servers a running core may change to by itself is decided once, by the `failoverPlan` operation of `elarni-domain`; the copies in Dart, Kotlin and Swift are gone. `native/elarni-domain/tests/fixtures/recovery_decisions.json` holds its cases for all three.
- For contributors: the desktop Settings categories are built in `lib/settings_sections.dart` instead of inside `_ElarniHomeState.build`, a third of its former length. The page frame and the message banner are widgets of their own.
- For contributors: `.github/workflows/vpn-acceptance.yml` connects the real VPN on Linux and Windows for every release build, and for pull requests that change the tunnel's helper. A build that fails it cannot be published.
- For contributors: the shared subscription merge (`subscriptionMerge` in `native/elarni-domain/src/subscription.rs`) keeps servers that send through XDNS apart from the rest. A server sends through XDNS when one of its outbounds carries the mask; a mask only in a provider's inbounds, which the app drops, does not count. A plain server of the same name no longer continues an XDNS server's ID or selection, nor the other way round, and in a merge involving an XDNS server, another server under an existing name—an XDNS sibling or an unrelated replacement for a listed conventional or XDNS backup—continues it only when its server, transport and resolvers match. When a refresh removes the selected XDNS server, only a usable server on the recovery list takes over. With recovery off or nothing listed, the selection ends as it does when a feed has no replacement. Without a listing, an XDNS server never takes over a removed selection. A rotated credential still keeps a server's ID and selection or backup listing. Merges of feeds without XDNS servers are unchanged, and the app still refuses XDNS profiles.
- For contributors: on macOS and iPhone, the store recomputes the handover for a selection a refresh removes when it publishes the refresh (`replacementSelection` in `macos/Runner/SubscriptionStore.swift`), with the selection and recovery as they are then: a server selected after the merge, or recovery turned off or its list edited while the refresh waited, follows the same XDNS rule. The store reads a server's transport from the endpoints `profileEndpoints` reports for its stored profile. A removed XDNS server goes only to a server on the recovery list, and a removed plain server goes to an XDNS server only through that list. A removed server whose Keychain item is missing, or whose profile cannot be read, also goes only to a listed server.
- For contributors: if an XDNS server's Keychain item is missing after a restore on Mac or iPhone, the shared refresh uses the stored transport flag to prevent a namesake from inheriting its ID or backup permission. Only previously approved alternatives can take over. Ordinary server restores still match by name.
- For contributors: the Apple loopback check exercises the linked core with a working and a stopped server. Neither ping nor transfer may use Direct to stand in for the stopped member.
- For contributors: Windows tests pin the elevated helper's side of XDNS before the app admits it. The helper refuses an XDNS tunnel at start and reload under every spelling Xray reads. Each resolver socket is bound to its physical route in both address families, and a dial fails closed without one. After an adapter loss the old socket is closed and its replacement is bound to the new route. The DNS guard keeps resolver queries to the helper's own permit.
- For contributors: Linux helper tests pin XDNS ahead of its admission (`Vendor/libXray/cmd/elarni-core`): the broker, root supervisor, worker and probe refuse every profile the grammar accepts (a refused start leaves a lost tunnel's kill switch in place), and the mask's resolver sockets carry the worker's mark (a socket that cannot take it sends nothing) and leave by the uplink while applications' DNS stays captured, also after the firewall is restored.
- For contributors: synthetic JSON and URI panel responses for XDNS (`Vendor/libXray/share/testdata/xdns_panels.json`) exercise independent feeds, equivalent links, conventional mKCP siblings, notices and routing. Imports still skip every XDNS member. See `docs/PROVIDERS.md` and `docs/TESTING.md` for the pending provider contract and replay procedure.
- For contributors: `getRuntimeMetrics` reports an optional `xdns` object of numbers for the running core's live XDNS outbounds only (clients open and refused, questions refused, delayed, written to a UDP socket, handed to a TCP or HTTPS worker, failed, unsent, written and expired unanswered, valid answers and rejected replies, including EDNS errors, non-IN records and malformed fragments), counted per outbound handler, so another core, a probe or a replaced handler does not add to it; it is left out without XDNS and does not wake the desktop metrics stream by itself. The XDNS client no longer logs each answer's resolver, its start and resolver errors leave out addresses, the system dial of its resolvers does not name them, the mKCP dial and the VLESS request log no longer name an XDNS outbound's logical server, and VLESS and outbound-handler failures on an XDNS stream hide raw error text (such as lazy TLS hostname errors) while preserving unwrapping and cancellation. The counts describe the DNS transport, not whether apps work; the app still refuses XDNS profiles.
- For contributors: `docs/ARCHITECTURE.md` explains how the apps, the Rust rules and the Go core fit together, and `docs/VENDORING.md` how to compare and update the forks in `Vendor/`. Xray-core, libXray and tun2proxy now describe their changes in `ELARNI_PATCHES.md`; a test fails when a changed file is not described.
- Routing on Mac and iPhone: a new routing profile from your provider turns on only when the provider's link asks for it, as on Android, Windows and Linux. A profile you already use stays on.

### Fixed

- Linux: the VPN's helper runs connection tests outside the VPN only for the app that started it. Any program of the same user
  could ask it for one, also with Block traffic without VPN on.
- Linux: with the VPN on, this computer no longer answers other devices on the local network that ask for the tunnel's own
  address (ARP, or a packet sent to it), which is the same on every install.
- Linux: with the VPN on, a program's name lookup no longer fails now and then with "Operation not permitted" because it
  got a port that Elarni had just used for a lookup of its own. Elarni's lookup of a server's address no longer goes into
  the tunnel for the same reason.
- All platforms: when a server refuses or ends a UDP flow whose address Elarni had replaced (FakeDNS, a sniffed name), an app
  behind the SOCKS proxy is told at once. The flow took its packets for up to a minute more and sent them nowhere.
- Windows and Linux: with server groups enabled, a sleep while the tunnel restarts for a server whose name resolves again no
  longer leaves Elarni connected with no tunnel running; it reports a failure and reconnects after the wake.
- iPhone and iPad: Connect, Stop and the tunnel no longer wait for the system's notification service. When it did not answer,
  the app froze as it cleared the "Elarni disconnected" alert. An alert about a VPN that On Demand started, or that failed
  meanwhile, is no longer cleared with the older ones.
- Windows and Linux: Disconnect or a quit while a connect checks its local ports no longer starts the tunnel first. After a
  quit, that tunnel's kill switch could stay in place.
- Windows and Linux: when the tunnel's helper refuses a stop or never answers it, as before a sleep, the kill switch it
  leaves is lifted by the next Disconnect, and by a quit where that needs no approval.
- Windows and Linux: a quit while a connection takes long to start lifts the kill switch instead of leaving the computer
  without internet, and a Disconnect then lifts it without a second approval.
- Linux: a quit while a settings change hangs lifts the kill switch, and with the kill switch off an app that dies leaves
  no DNS or firewall rules behind. The tunnel's helper ended before its cleanup when it wrote to the closed app.
- Linux: `elarni-cli daemon` no longer ends without its cleanup when the program that read its log is gone.
- Linux: Ctrl+C lifts the kill switch of `elarni-cli daemon` instead of leaving the computer without internet, and so does
  the end of its terminal or SSH session. A daemon started with `nohup` keeps its connection then.
- Linux: `elarni-cli daemon` run by a user account lifts the kill switch when systemd stops its service, and when the user
  is logged out or the system does a soft reboot. The computer had no internet then until the next start of Elarni.
- Linux: the window app quits as from its menu when its terminal gets Ctrl+C or closes, or when it is told to end: it
  lifts the kill switch and puts the system proxy back instead of leaving the computer without internet.
- Windows: signing out, or shutting the PC down, disconnects and lifts the kill switch, and so do a closed console window
  and Ctrl+Break for `elarni-cli daemon`. The app started from a terminal keeps running when that closes.
- macOS: `elarni-cli daemon` disconnects when its terminal or SSH session ends, as with Ctrl+C.
- Windows and Linux: Disconnect or a quit while a settings change turns the kill switch on no longer leaves the block in
  place, and a change that fails goes back to the old tunnel past the kill switch of the new one.
- Windows and Linux: a server check without a clear result, such as an error page from the check address, is repeated after
  30 seconds instead of every second, and so cancels far fewer of the latency tests you start.
- Local HTTP proxy: a request for `http://v1.mux.cool`, an address the core keeps for itself, no longer stays open for
  good with its memory. It ends at once.
- All platforms: Hysteria2 and TUIC no longer go on over the connection from before a network change when one address of
  the server refuses the new one (a wrong certificate) and another address of its name does not answer. The refusal went
  unnoticed whenever the silent address failed last. Connections opened in the seconds after a refusal, by a wrong
  password too, no longer take the old one either.
- Apps behind the SOCKS proxy, all platforms: the last UDP answer of a session that the server ends is no longer lost when
  the app sends once more in that moment.
- XDNS, all platforms: after you leave a server whose DNS resolvers do not answer, the next XDNS server connects at once.
  It got no DNS question of its own for up to 18 seconds.
- Windows and Linux: changing the recovery settings while another change was still being saved, or when the save failed, no
  longer stops the automatic server checks until the next network change.
- Windows: a slow or paused download no longer ends early when the server closes the connection right after sending it.
- Local HTTP proxy with per-app or provider routing: an upload to a blocked or closed address no longer stays open for good
  with its memory after the answer.
- Local HTTP proxy: the answer to an upload that the server or a rule refuses before it was sent whole (such as "too large")
  is no longer cut short, and a stopped upload no longer keeps its connection open for good.
- Windows, Linux, Mac: an `http://` request through the system proxy keeps the answer of a server that replies and closes before it has read the whole upload (413, for example). Elarni often gave the app a 503 instead, most of all through a server with Mux.
- Windows, Linux, Mac: an `http://` download through the system proxy that breaks off, from a server that did not say its size, now fails in the app instead of looking complete.
- Mac, iPhone, iPad, Android, Linux: a direct connection, one that does not go through the server, keeps the answer of a site that refuses an upload ("too large", for example). A few in a hundred such uploads ended without it.
- A connection through a server, too, now reads the answer of a site that refuses an upload to its end, and keeps the end of a download when the imported profile gives a finished connection no time (`uplinkOnly` 0). How often such an answer was lost depended on the protocol: most often with Shadowsocks 2022, TUIC and Hysteria2. A server that drops the answer itself still can. When a server ends a WebSocket connection with early data, or one with the XMC mask, before it is set up, the app now gets an error instead of an empty answer.
- ShadowQUIC: the built-in client no longer drops such an answer. Most of them were lost, and are until the server has the same fix.
- WireGuard, TUIC on Windows, Linux and Mac: an `http://` download through the system proxy no longer loses its last part when the app pauses for more than a second near the end.
- Windows and Linux: a server you pick, a setting or another change you make while Elarni itself recovers the connection,
  refreshes a subscription or saves the server it moved to waits for that instead of being refused with "Another
  operation is in progress."
- Windows and Linux: when Connect fails because Elarni cannot save that you want to be connected, as on a full disk, it no
  longer connects by itself later.
- Windows and Linux, with server groups in the routing rules: a provider's server whose name had no address at the start and
  that came back since is still there after the connection restarts for a server of a group that came back too.
- Windows and Linux: a change of the routing rules no longer restarts a tunnel only because such a server came back.
- Mac: when two programs change different settings with `elarni-cli settings` at the same time, both changes are kept. On
  Windows and Linux they are when both wait for work Elarni began itself.
- iPhone, iPad, Mac: with Mux on, a call or game over UDP keeps its port at the server when the connection to the server is
  lost and made again, also when it sends to a name (FakeDNS). Not with the Xray TUN of the Mac.
- All platforms: with VLESS, VMess or Mux, when the first UDP packet of an app is too large for the server and dropped, the
  next one reaches the port the app sent it to. It went to the port of the dropped one.
- Linux, Android: two apps that send UDP through Elarni's local SOCKS proxy could now and then get the same port of it, and
  one of them lost its datagrams. Each has a port of its own now.
- iPhone: Disconnect ends the VPN also when Elarni cannot save its own record of the recovery attempts, as on a full
  disk; before, it showed an error and the VPN stayed on. A recovery retry goes on then, too, and Connection recovery no
  longer jumps back to its old setting.
- iPhone: a server's configuration no longer closes by itself, losing your edits, while Elarni asks whether to discard them.
- iPhone, iPad and the macOS extension: after a network change, a backup server whose name resolves again rejoins the running tunnel; the tunnel no longer restarts for it.
- iPhone, iPad, Mac: a UDP connection of the core, as of a call, a game or a QUIC server, now and then got no answers at all,
  because the system gave it a port that another app already used.
- iPhone, iPad, Mac: with the kill switch Off or Standard, other apps' connections to the VPN server's own address now go
  through the tunnel instead of beside it. With Enforce tunnel routes on, the address keeps its own route: the tunnel
  reaches the server no other way.
- Mac: the TCP latency test now also reaches servers other than the connected one while the VPN is on.
- iPhone, iPad and the macOS extension: a backup server that came back while the tunnel looked for another server's address
  stays in use when the restart for that address fails, instead of being left out until the next restart.
- Windows and Linux: after the connection moves to a backup server, a change of routing rules gives that server its own rules
  and geofiles, not those of the server it replaced.
- A backup server's own address is no longer replaced by a wildcard entry of the profile's DNS hosts, and on iPhone and Mac
  another server with the same name keeps its own address.
- Mac: an encrypted backup that does not open, as with a wrong password, says so instead of "operation failed".
- The command in `docs/RELEASING.md` that checks the signature of `SHA256SUMS` refused every real release: it named the repository in lower case. The publish stage now runs the same command on the signature it has just made.
- All platforms: a QUIC connection that a VLESS server with Vision refuses is refused until the app falls back to TCP. Its
  next packets could leave Direct when the same app socket also had a Direct connection, or when a rule asks for QUIC by
  protocol. A QUIC connection that carries on after an idle pause keeps its route in the same cases.
- All platforms: when an app's UDP socket already has a connection, a QUIC connection that it opens to another server
  follows the rule for that server's name, and other traffic does not follow a rule for QUIC. Both went the way of the
  first connection. A rule for QUIC also matches a QUIC connection that names no server.
- ShadowQUIC: UDP and DNS work again through a server that sends its traffic on through a SOCKS5 server. Since 0.7.0
  only TCP passed there, on every platform.
- Windows and Linux: picking another server, Connect or a settings change no longer waits up to 16 s for the background check that the server can carry downloads; the check stops and runs again shortly after.
- Automatic server switching: when every server of a group stops answering, each new attempt also checks one backup that failed a check moments ago, so a recovered backup can take the traffic within the next few attempts.
- Automatic server switching: when a server first refuses connections and then stops answering, calls and games that were still connecting to it move to the working server after about 3 seconds instead of 16.
- Windows and Linux VPN with the Kill switch off: changing to another server (your pick, failover, the next server after a failed check, and the way back) keeps the tunnel up and starts the new server inside it, so no app traffic leaves outside the VPN during the change. With the Kill switch on, or when the tunnel cannot take the change, Elarni restarts the tunnel as before.
- Windows: a program started through a short path (`C:\PROGRA~1\...`), as some shortcuts and older programs start others, is
  recognised by its real path. Before, an app rule saved by that path missed it, and its connections were routed as those of
  an unlisted app. Elarni started that way now also finds its open window, its updates and its start-at-login setting.
- Windows VPN with the Kill switch off: when Windows is set to encrypt its DNS (DNS over HTTPS or TLS), its lookups no
  longer go to that DNS server past the VPN. Windows may connect to it only while System DNS asks for a name you listed.
  On such a network a name that does not exist now takes about 12 seconds to fail, as on any other.
- A routing rule that asks for QUIC by protocol also matches a QUIC connection that carries on after an idle pause. Before, such a connection was recognised by its name only, so the rule passed it by.
- Routing on Android: when a provider changes the address of a downloaded list, its rules keep working until the new list arrives. They were dropped at once.
- Routing on Mac and iPhone: importing a routing profile again leaves it off if you had turned it off.
- Android: testing many servers while disconnected no longer shows working servers as failed when the routing uses geofiles. Every test read the geofiles again, one test after another, while the time limit of the waiting tests was running. A batch now reads them once.
- Hysteria2: after a network change, an app's connection no longer hangs when the new connection to the server fails and the old one already carries as many streams as the server allows. It ends within a few seconds, so the app can try again.
- Hysteria2 with obfuscation and other masked QUIC servers: a fast download over a long distance no longer stands still for a round trip at a time or loses packets in a full socket buffer. At 100 ms one stream reaches about 470 Mbit/s instead of 250.
- Desktop discards connection, server and exit checks that finish after the active server changes.
- All platforms: an error from a core that could not load, start or reload its configuration no longer carries the server names, addresses or keys of that configuration into the app's messages and records; they are redacted as in the logs.
- On Windows and Linux, a subscription refresh can keep the VPN running on an older server. Its checks no longer verify a newly selected server. Checks that finish after a switch no longer count as failures of the previous server.
- On Windows and Linux, ICMP tests leave the VPN connected if the server cannot be prepared, its host is blocked or no address matches the selected IP family.
- For contributors: Android reports an unavailable per-app server only when preparation closes its outbound. An XDNS server with another usable resolver stays available, also as a member of a provider group, which keeps its reserve.
- For contributors: a check of the running core can no longer pass for an XDNS server it did not go through. A running-core ping or transfer check may name its outbound (`outboundTag`) and is then forced through it; a core with an XDNS outbound refuses a check that names none (`outbound_tag_required`), a tag that leads to no server is refused (`outbound_not_a_server`, `unknown_outbound`), and a check that outlives a reload, stop or restart of the core is `stale_core`. A tagged check reports a failure of the request by its kind (`failed`, `timeout`, ...), never with the URL or a header it could not read. The failover selector passes an XDNS member only on a page that answered with a 2xx status and its whole body, never on bytes alone, asks its pages one at a time, and takes nothing from a check of an XDNS member that a routing reload came during; a reload that removes an XDNS member of a running selector needs a restart. The XDNS DoH resolver logs a refused query by its status code, and a request or answer it could not read by its kind, without the resolver URL or any response header. The app still refuses XDNS profiles.
- For contributors: Git keeps both generated XDNS test files in LF format on Windows so their byte comparisons also work with automatic line ending conversion.
- For contributors: on Windows and Linux a server whose first outbound sends to `xdnsResolver` endpoints is snapshotted with `dnsTunnel: true`, which adds "DNS tunnel" to its transport summary. While such a server is selected, Home says checks can't verify the connection where a passing check or liveness, neither of which names an outbound, would claim the connection works, and a skipped direct TCP or ICMP test of it says those tests can't measure a DNS tunnel server. The app still refuses XDNS profiles.
- For contributors: Android presents an XDNS session as far as its facts go. A server whose own profile has a resolver `profileEndpoints` reports on the outbound its summary describes shows "DNS tunnel" after its transport on Home, its subscription, the share list and its details, whether or not it runs; ordinary mKCP, another outbound's resolver and a backup's give no other server the label, and each server is read once per configuration revision, not at each publication. While the running core carries the selected server over XDNS, or the selection is such a server the core was not started with, Home keeps the VPN's "Connected" and adds that the server cannot be checked, troubleshooting shows "Cannot check" instead of "Healthy", no check through that core runs, and a test refused because no check names its outbound shows "Cannot check" instead of "Failed", in English and Russian. The app still refuses XDNS profiles.
- For contributors: macOS and iOS present an XDNS server as far as their facts go. Import, refresh and edit store whether the outbound a server's transport summary describes has a resolver `profileEndpoints` reports (`xdns`, from the same reply as its probe lanes), and the snapshot carries `"dnsTunnel": true` for that server alone; ordinary mKCP and another outbound's resolver do not count. The iPhone shows "DNS tunnel" after its transport in rows and details, and while the tunnel runs that selected server with no verdict from the extension, Home keeps the VPN's "Connected", leaves the connected glyph off and says traffic is not confirmed. A user's Connect, also from a link or Shortcuts, or switch to such a server under the Strict kill switch is refused with its reason (`unsupported_protection` on macOS) before anything starts or changes: the connection intent, recovery and Strict stay as they were. English and Russian. The app still refuses XDNS profiles.
- For contributors: `elarni-domain`'s copy of the closed XDNS grammar now holds the rest of a candidate profile to Go's `validateClientPolicy` (`validate_closed_provider_profile`): it checks top-level keys such as `keyFile`, `certificateFile`, `xdriveSettings`, `noKernelTun`, `useSystemHosts`, `echConfigList`, `finalmask`, `address` and `method`, and refuses a Lua `script`, a routing `webhook` and observatory sections below the top level as Go does, except under `remarks` and `inbounds` where Go skips them, and reads a probe URL host as a number once every trailing dot is gone (`http://127.1../`). It accepted these before. New cases in `xdns_cases.json` pin them with inert controls; import and compile are unchanged.
- For contributors: Windows and Linux read an XDNS server's resolver endpoints as `elarni-domain` reports them. A direct TCP or ICMP probe of such a server is skipped (`unsupported_ping_method`) before it dials a resolver or stops the tunnel, a resolver left out by its address family no longer reports the per-app server unresolved while another resolver is left, and a check that names no outbound (the automatic health, traffic and latency checks, a manual proxy test, and the core's own check behind a failover move) no longer verifies, measures, observes or counts as a pass for such a server, nor for one whose endpoints the domain could not report or reported without a non-empty host; a manual proxy test falls back to the compiled config's endpoint discovery when the stored one gives no answer and skips (`unsupported_ping_method`) if discovery still fails or is malformed. A provider group keeps its reserve while each XDNS member has a resolver left. The app still refuses XDNS profiles.
- For contributors: the macOS and iOS tunnel dials an XDNS server's resolvers as written: no lookup, host mapping, pin or route exclusion for them, and an IP preference drops resolvers of the other family, closing the server only when none is left; a provider group does not start on its reserve in place of a server closed that way. With the kill switch (Strict) on it refuses an XDNS server instead of exposing its resolvers, and it refuses a profile whose ordinary server's route exclusion is at a resolver's address, however written or named. Its health and transfer checks name the server's outbound, and are made only when the core library says at start that it binds them to it (`getXrayState` `supportsOutboundTag`); until then they stay unverified. A check or verdict from another path, a lost path or the core before a switch is dropped; a wake, a path change or a switch to or from an XDNS server hides what was shown; and no check goes out once its monitor ends or to a core whose start has not yet confirmed this. Direct TCP/ICMP tests and connected iPhone checks refuse XDNS servers. The app still refuses XDNS profiles.
- For contributors: the macOS window reads the same `dnsTunnel` key from its subscription store. While a DNS tunnel server is selected there, Home also says checks can't verify the connection while the tunnel reports no liveness result. On every desktop a Check connection the backend refuses for such a server (`unsupported_ping_method`) no longer reads as a failed check or records an issue, and a refused server test of it no longer suggests Proxy testing; a macOS Connect or switch to it under the Strict kill switch (`unsupported_protection`) says the server cannot run while Strict is on, which stays on, and to choose another server. The app still refuses XDNS profiles.
- For contributors: Android reads XDNS resolver endpoints as `elarni-domain` reports them. A start never reads a resolver URL back as an address it wrote, looks up no resolver or logical server name, and records which servers the core carries over XDNS. Direct, probe-core and running-core checks of such a server are refused (`unsupported_ping_method`) before anything is sent, because none of them names the XDNS outbound; its health stays unchecked instead of failing, and the failover round neither counts it as a failure nor picks it. A start leaves out a resolver the network has no route for (an IPv4 literal on IPv6-only data without 464XLAT; a NAT64 prefix alone does not count) and keeps the outbound's others, and a network move restarts the core only when none it uses routes there and one it left out does; so does a change of the link of the network the core keeps using (Wi-Fi that loses IPv4), and a move to a network whose link Android has yet to report waits for that link. A check through the running core reports the configuration revision the core started with, and the liveness and stall-restart bookkeeping count that revision, so after a refresh and the core's failover to the refreshed server neither its result nor a restart for it stands for the new configuration. A new selection or revision discards pending evidence even if an editor keeps the tunnel running. Checks that never run for a server the core carries over XDNS no longer keep the monitor waking every 2 seconds. A new Android Go test (`TestAndroidXDNSResolverSocketsNeedProtection`) shows resolver sockets, and the replacement of one that failed, are protected and a denied protection sends nothing. The app still refuses XDNS profiles.
- Routing on Mac and iPhone: when a provider turns its routing off and later on again, the profile turns on again. It stayed off.
- Android: with per-app routing on, an app kept out of the VPN can no longer send through it. A socket such an app bound to the VPN's interface has no app Android names, and the server or the VPN's DNS answered it; it is blocked now. A UDP port that one app closed and another took is routed as the new app's. In "Only listed apps", Android's Private DNS keeps working, and the VPN carries it to the provider you set alone.
- Go 1.27.5 and golang.org/x/net 0.64.0 fix six published vulnerabilities in the core (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052).
- The list of certificate authorities inside the core, used for TLS servers on every platform, is Mozilla's current one.
  Certificates of emSign Root CA - G1 that are valid from after 2026-11-16 are now refused; two other authorities have such
  a date and six retired ones are gone.
- Windows, Linux, Mac: a copied password, share link, server configuration or device ID is marked as a secret. Windows keeps
  it out of the clipboard history and the cloud clipboard, a Mac does not pass it to your other devices, and clipboard
  managers that know the mark skip or hide it. Pasting works as before.
- For contributors: Windows and Linux builds use the Go, Rust and Dart now on `PATH`. A build folder made before a toolchain update kept the old ones, and an old Go could download the pinned version again, which failed a build when the download broke off.
- Linux: connecting the VPN could fail now and then because another program's UDP socket had the port Elarni picked for the tunnel's DNS. It now picks a port that is free for all of the tunnel's DNS listeners.
- For contributors: `scripts/check-windows-vpn` no longer fails with `vpn_core_failed_10013` when Windows reserves or gives away a port the check uses again in a later case: it takes its ports from outside Windows' dynamic range, if that leaves any. If the core still cannot start, it prints what has the port.
- Hysteria2 with port hopping takes less memory: the ports to hop between stay ranges instead of a list of every port.
- Windows: a subscription with an empty (`null`) server or rule in a profile no longer closes the connection core on computers with newer processors. That profile is skipped, as on other platforms.
- All platforms: a server profile or subscription with very long selector lists in its observatory or balancers no longer freezes the import or the connection, and balancers that would expand past any usable size are refused at once instead of filling memory.
- All platforms: a Clash file with very many keys in one section, or a long chain of groups that name skipped servers, no longer freezes the import. Such a section is refused, and groups are cleaned up in one pass.
- All platforms: a Clash file that merges a mapping (`<<`) beside a key that is a list or a mapping is refused as an unreadable profile instead of failing with an internal error.
- All platforms: a subscription of AmneziaVPN keys may unpack to 32 MiB in total. One of 3 MB could take a gigabyte of memory before.
- All platforms: a profile with hundreds of nested server groups no longer takes seconds each time the app works out which traffic goes direct.
- All platforms: a server link, QR code or Clash file that writes its transport in capital letters (`type=WS`, `gRPC`) keeps its path, host and service name. The server was imported without them and could not connect.
- For contributors: `prepareConfig` and saving a routing policy no longer answer "internal panic contained" when a field has the wrong JSON type.
- All platforms: a profile or subscription with very many nested groups, chained servers, WireGuard peers, rules or fixed addresses no longer freezes the import, the refresh or the connection for minutes, or fills the memory. A profile whose groups expand past any usable size is refused at once.
- DNS rules with wide ranges of query types take less memory.
- All platforms: the routing overview no longer fills the memory when many rules name the same large network list, and a site list whose entries each have their own attributes no longer takes seconds to open.
- All platforms: a DNS server over QUIC (`quic://`) in a subscription's own DNS is left out, as the core can't ask one through the tunnel. Lookups sent to it failed. When the subscription names no other server, Elarni's own DNS is used.
- All platforms: a Hysteria2 server that hops to a port above 65535 is refused also when the port is written as a number. It was imported, and hopped to a wrong port.
- All platforms: a DNS server that a subscription writes as `udp://1.1.1.1` or `1.1.1.1:53` works. Lookups sent to the first failed, and with the second the connection did not start. A server with a scheme the core does not know, such as `tls://`, is left out like `quic://`.
- Mac: when an update refuses one saved tunnel setting, such as an app rule written for Windows, only that setting returns to its default, and the saved ones are kept aside. All of them were lost before, the kill switch included.
- VLESS without Vision, and VMess: a call or a game that first reaches a server on UDP port 443 and then others from the same socket now reaches them all. Everything it sent went to the first server.
- iPhone, iPad, Mac: after the connection to a VLESS or VMess server was lost, an app that uses one UDP socket for several peers, as calls and games do, could get what one peer sent as if it came from another. Each packet keeps its sender now, also behind the local SOCKS proxy on every platform.
- An app that uses one UDP socket for two servers with different names on one machine got what the second sent as if the first had sent it. Each packet has its own sender now.
- For contributors: behind the packet bridge of iPhone, iPad and Mac, and behind the local proxy, each UDP flow of an app socket has an XUDP id of its own. Since flows are split by rule, the flows of a socket had one id, and a VLESS or VMess server ended one of them when another sent: answers were lost, or each packet opened a new connection. No release had this.
- iPhone and iPad: when an update refuses one saved tunnel setting, only that setting returns to its default, and the saved ones are kept aside. Elarni did not open before, and a reset lost all of them. A broken note of the last automatic reconnect no longer keeps the app closed either.
- Android: when an update refuses one saved setting, only that setting returns to its default, and the saved data are kept aside. The saved servers did not open before, and Elarni offered no way out.
- Android: Reset opens the saved data again when that works by then. Data that can't be read stay under a new name beside the new ones, as on the other systems. Reset deleted them before, together with the downloaded files and the app's other data. Its question says so, in the words of the iPhone app.
- iPhone, iPad, Mac and the system proxy of Windows and Linux: a download that breaks off in the middle no longer looks complete to the app, with an imported JSON profile whose policy sets `uplinkOnly` to 0.
- All platforms: a DNS server or destination without a name ends that one request instead of the whole core.
- All platforms: with server groups on, an `h2c://` DNS server of a profile whose address names no port is asked through the VPN, whatever the profile's own rules say. Elarni kept port 80 in the VPN, while the core asks on port 443. The same holds for such a server with an international name, which the core asks by its ASCII form.
- All platforms: a routing profile that 0.7.0 or an older version saved with a fixed address for a name such as `*` or `a.*.lan` can be edited, restored and refreshed again, and it connects also when a wildcard such as `*.lan` stands beside that name. Such a name never had an effect and is left out. A name saved as `.a.lan` again gives its address to every name below `a.lan`, and of one name saved in two spellings the last counts. For a DNS server's own name, also one saved in another spelling such as `full:dns.example`, the address set with that server counts; beside a wildcard the connection did not start.
- All platforms: the DNS editors refuse a DNS over HTTPS address that the connection can't use, such as `https://192.0.2.010/dns-query`. Such an address could be typed, and the refusal came only later, without naming it.
- All platforms: with server groups on, a profile's DNS server is asked through the VPN also when a Direct rule of the profile's own writes its IPv6 address in another way, such as `2001:0db8::53` or `[2001:db8::53]` for `2001:db8::53`.
- Per-app routing: on a busy device, the connections of a local proxy listed with its own port as its target could now and then be sent back to it for about a second. They no longer are when Elarni once fails to see in time which app runs the proxy.
- Updated the packet library of the tunnel (etherparse 0.20.5) for RUSTSEC-2026-0720 and RUSTSEC-2026-0721. Elarni gives each
  fragmented packet a buffer of its own and passes on only complete ones.

## 0.7.1 - 2026-12-16

### Changed

- Desktop: the tray icon shows the connection: dimmed when off, pulsing while connecting, the full mark when connected, and "!" in place of the dot when traffic stalls or the connection fails (on Windows and Linux in amber and red tiles). The macOS menu bar mark is larger and no longer sits in a padded square.
- For contributors: the privileged Linux and Windows VPN helpers in `Vendor/libXray/cmd/elarni-core` now share `vpnRequest`, `vpnReplyBase`, incremental length-prefixed framing (`readIPCFrame`/`writeIPCFrame`), strict JSON decoding (`decodeStrictJSON`), and request bounds validation in `vpn_ipc.go`, preserving platform reply extensions, error mapping, authorization, and process ownership.
- The XDNS preview profile validators accept a shared rate of 1–1000 queries per second and UDP answers up to 16 KiB for one or two resolvers. Released clients still skip XDNS profiles.
- HTTPS subscriptions can offer automatic switching between up to three ordinary servers and two reserves. On a fresh install Elarni selects the provider’s automatic entry, even if a reserve appears first. On iPhone and Mac this works with the default settings and leaves your kill switch unchanged. Elarni tries ordinary servers first and checks that one works again before returning. Existing connections can keep using reserve data until they close. See the [provider guide](docs/PROVIDERS.md) for the `Elarni-Reserve` format.
- For contributors: connection-recovery retry budgeting (`continueSelected` on Windows/Linux vs `stopAtExhaustion` on Android/Apple with host-supplied jitter), stall/health failure classification, and network/sleep/stop/core-switch/stale-completion invalidation now share one Rust `elarni-domain` operation (`recoveryLifecycle`, pinned by `native/elarni-domain/tests/fixtures/recovery_lifecycle.json`) across Desktop, Android, and Apple while keeping live core failover in Go.
- For contributors: connection-recovery decisions (`round`, `observe`, `recoveryOrder`, `recoveryCandidates`, `choose`, `tcp443`) and editor backup/target plan derivation (`planEditor`) now share one Rust `elarni-domain` operation (`recoveryDecision`, pinned by `native/elarni-domain/tests/fixtures/recovery_decisions.json`) across Desktop, Android, and Apple, and macOS/iOS share one `AutomationConfiguration.afterManualChoice` implementation.
- For contributors: Apple Swift `elarni_request` calls (`RoutingStore`, `RoutingExplain`, `NativeAdapters`, `TunnelMethodChannel+Probes`) and routing asset revision checks (`RoutingStore`, `TunnelPlan`) now share `DomainBridge.swift` and `AssetRevision.swift` across the macOS and iOS app and PacketTunnel targets without pulling the rest of the PacketTunnel provider into the macOS GUI.
- For contributors: macOS and iOS now share `DarwinNetworkProbe.swift` for TCP, datagram ICMP, and `freePort` (removing `IOSNetworkProbe.swift`, `IOSICMP.swift`, and duplicated macOS probe/checksum helpers while keeping interface policy and return floors explicit), and `native/elarni-domain/tests/fixtures/probe_schedule.json` pins probe lane spacing, concurrency, deadline budgets, and per-caller request limits across Go, Dart, Android Kotlin, macOS Swift, and iOS XCTests.
- For contributors: macOS and iOS now share FFI-free `AppleProtectionPolicy.swift` beside `TunnelCommandCoordinator.swift` for kill switch level derivation/flag mapping, `NEVPNProtocol` protection projection, automatic restart guards, On Demand rule selection, and Wi-Fi trust decisions, pinned by `native/elarni-domain/tests/fixtures/protection_and_wifi.json` and replayed across Dart (`TunnelSettings` / `DesktopProxy`), Android JVM (`WiFiRule`), macOS (`NativeControlChecks`), and iOS (`ElarniTests`).
- For contributors: Windows and Linux encrypted catalog envelope parsing, save validation, revision comparison, plaintext clearing, and durable temp-file writes now share `Vendor/libXray/cmd/elarni-core/catalog_envelope.go` beside `catalog_aside.go`, preserving each platform's locking, encryption, key lifecycle, and atomic replacement.
- For contributors: Windows and Linux `elarni-core` helper dispatch (`platform_windows.go`, `platform_linux.go`) now share common VPN/service/probe/catalog routing, `pingEndpoint` validation, and routing asset request handling through OS-agnostic `platform_dispatch.go`.
- For contributors: added cross-platform routing-explain contract replay tests (`RoutingExplainFixtureTest.kt`, `RoutingExplainFixtureTests.swift`, and expanded `test/routing_explain_test.dart`) replaying all 55 `native/elarni-domain/tests/fixtures/routing_explain.json` cases and boundary/error contracts across Android, iOS, and Dart.
- For contributors: pinned the `elarni-core` stdio JSON-line RPC contract (`apiVersion: 1`, error mapping, 16 MiB message bounds, malformed/partial output, non-zero exit, and cancellation) in a shared fixture (`Vendor/libXray/cmd/elarni-core/testdata/rpc_contract.json`) verified across Go (`rpc_contract_test.go`), Dart (`test/helper_rpc_contract_test.dart`), and macOS Swift (`macos/Checks/ProbeChecks.swift`).
- For contributors: unified the desktop snapshot wire contract across Windows/Linux (`DesktopCatalog`), macOS (`SubscriptionStore`/`RoutingStore`), Flutter (`tunnel_channel.dart`), and headless CLI (`headless.dart`), emitting canonical subscription statuses, routing origins (`subscription`/`manual`), per-list `managedStatus`, and canonical `managedErrorCode`/`managedError` pinned by `test/fixtures/desktop_snapshot_contract.json` while keeping on-disk catalog storage and legacy adapter parsing unchanged.
- For contributors: pinned the shared `composeServer` form schema, field IDs, and acceptance/rejection contract in `Vendor/libXray/share/testdata/compose_server_cases.json`, verified across Go, Flutter, Android JVM tests, and live iOS `NativeAPI` tests.
- For contributors: desktop URL schemes and deep-link bounds (4 MiB UTF-8, 16 queued links) are declared in `design/url_schemes.json` and verified across Flutter desktop, Windows, Linux, and macOS by `scripts/url_schemes_test.py`, `test/desktop_link_bounds_test.dart`, and `macos/Checks/NativeControlChecks.swift`.
- For contributors: consolidated shared diagnostics allowlists into `design/diagnostics_allowlists.json` with offline-usable generated Dart (`lib/diagnostics_allowlists.g.dart`) and Swift (`macos/Runner/DiagnosticsAllowlists.generated.swift`) constants, unified the Linux GUI and headless route-table readers into pure-Dart `lib/bounded_process.dart` (reusing SIGKILL process cleanup with `LinuxSystemProxy` and removing the C++ `routeTable` duplicate from `linux/runner/desktop_host.cc`), and added synthetic macOS `DiagnosticLog` parity checks against `flightrecorder` without linking Go into the GUI.
- For contributors: shared the version-folder predicate and parent-walk logic across Windows, Linux, and macOS via C++14 `native/shared/version_folder.h` (included directly by `windows/runner/routing_applications.cpp` and `linux/runner/desktop_host.cc`), pure Rust `versionFolderRule` v1 FFI in `elarni-domain` (consumed by macOS `RoutingApplicationRule`), and the pinned `version_folder_cases.json` fixture replayed across Rust, C++ (`char` and `wchar_t`), and Swift while preserving App Sandbox Library, Squirrel, and Snap behavior.
- For contributors: shared the update-check schedule/retry/held-version policy and operation-scoped URL validation corpus (`native/elarni-domain/tests/fixtures/update_and_url_checks.json`) across Go, Dart, Android JVM, and macOS Swift without widening any consumer, moved desktop tray labels and expiry-reminder ICU plurals to Flutter localization while preserving native pre-startup fallbacks, centralized Windows/Linux platform channel selection (`desktopPlatformChannelName`), and added file-dialog cancellation and export-limit contract tests.
- For contributors: desktop (Windows, Linux, macOS Flutter UI) and Android route validation, canonicalization, preview, and tunnel route installation now delegate to Rust `elarni-domain`'s `routePlan` v1 operation with `schemaVersion == 1` checks, deleting `lib/cidr.dart`, `effectiveRoutes`, Android `Settings.Cidr`, and `RoutingPath.kt` CIDR subtraction while keeping Go `WindowsRoutes` and Apple `TunnelSettingsFactory` independent.
- For contributors: Apple PacketTunnel (`TunnelSettingsFactory`), macOS host settings (`AppTunnelSettings`), iOS settings (`IOSTunnelSettings`), and iOS routing explain (`RoutingNetworkRoutes`) now delegate all CIDR parsing, prefix subtraction, IPv6 reachability, and DNS/FakeDNS route protection to Rust `elarni-domain` `routePlan` v1 (extended backward-compatibly with `extraProtectedDns` and Apple `keepDiscovery`), removing the duplicated Swift CIDR parsers and subtraction implementations.
- For contributors: `elarni-domain` gains pure CIDR parsing, binary prefix subtraction, and the `routePlan` v1 FFI operation (`native/elarni-domain/src/cidr.rs`), pinned by `native/elarni-domain/tests/fixtures/route_plans.json` and cross-checked without switching runtime callers against Dart, Android Kotlin, macOS/iOS Swift (`TunnelSettingsFactory`, `RoutingNetworkRoutes`, `AppTunnelSettings`), and Go `WindowsRoutes` (exact `netipx.IPSet` equivalence).
- For contributors: batched per-app target chain eligibility (`perAppTargetEligibility` v1 in `elarni-domain`, backed by `outbound_dependency_paths`/`has_invalid_dialer_proxy` and pinned in `native/elarni-domain/tests/fixtures/per_app_target_eligibility.json`) replaces the three duplicated host-side `dialsThrough`/`downloadSettings` walkers across Desktop Dart (`lib/desktop_catalog.dart`), Android Kotlin (`Catalog.kt`), and macOS Swift (`TunnelMethodChannel+Settings.swift`).
- For contributors: shared per-app profile validation, loopback proxy parsing, `elarni-per-app` v1/v2 import/export, target deletion, and backup target remapping are consolidated in Rust `elarni-domain` (`perAppRouting`, reusing `parse_per_app_proxy` and `valid_per_app_process` with `compiler.rs`), pinned by `native/elarni-domain/tests/fixtures/per_app_routing.json` and wired across Desktop, Android, and macOS (excluding iOS).
- For contributors: shared portable settings defaults, migrations (`probeMode: "activeProxy"`, macOS legacy 40–50 MiB initial-load migration), validation, and runtime/compiler projection now live in Rust `elarni-domain` (`settingsPlan`), pinned by `native/elarni-domain/tests/fixtures/settings_plan.json` and wired across Desktop, Android, macOS, and iOS while keeping credentials, OS-only fields, fresh-install On Demand defaults, and `TunnelPlan.swift` legacy plan reading local.
- For contributors: command-link classification (`elarni://`, `incy://`, `happ://`) moved into a shared v1 Rust `elarni-domain` operation (`classifyLinkAction`) pinned by `native/elarni-domain/tests/fixtures/link_actions.json` across desktop, Android, macOS, and iOS, deleting the three host URL parsers (`ConnectionAction.fromLink`, `Controls.kt` URI parsing, and `TunnelCommandCoordinator.connectionAction(from:)`).
- For contributors: overlapping static provider-policy lists (`safeTcpFinalMasks`, `safeUdpFinalMasks`, `allowedClientTransports`, `clientProxyProtocols`, `envFields`) now load from one shared `Vendor/libXray/share/provider_policy_lists.json` source in both Go (`Vendor/libXray/share`) and Rust (`elarni-domain`), pinned alongside `client_input.rs` by a shared `provider_policy_cases.json` parity corpus (tightening Rust's sub-millisecond `burstObservatory.pingConfig.timeout` check to match Go's `1ms..=60s` / `0` range), independent Go `ValidateClientFileAccess`/`WindowsTunnelConfig` execution-boundary tests on compiled fixtures, and `scripts/check-changed` rules that trigger both `go` and `rust` when shared fixtures change.
- For contributors: retired the duplicated Dart country-location fallback parser in `lib/server_locations.dart` (relying on Rust `elarni-domain` metadata and its cache, with the retired cases pinned in `native/elarni-domain/src/server_location.rs`) and pinned cross-platform server list sorting/grouping and traffic rate parity (including Kotlin's counter-decrease clamp-to-zero vs Dart/Swift `null`) in `test/fixtures/server_list_and_traffic.json` across Dart, Kotlin, and Swift.
- For contributors: subscription download option field sets, refresh-hour overrides (`1`–`168` without leading zeroes), and fallback-host validation now share Rust `elarni-domain`'s `subscriptionFetchOptions` v1 operation across Desktop, macOS/iOS, and Android (deleting `SubscriptionStore.validFallbackHost` and `Catalog.validRefreshHours`), pinned by `native/elarni-domain/tests/fixtures/subscription_fetch_options.json` across Rust, Go, Dart, Android JVM, and Apple while keeping transport option checks in Go.
- For contributors: managed-list and geofile retry scheduling, approval wait, and clock-set-back correction now share a dedicated Rust `elarni-domain` v1 operation (`managedRefreshSchedule`, kept separate from `subscriptionSchedule`) pinned by `native/elarni-domain/tests/fixtures/managed_refresh_schedule.json` and replayed across Rust, Desktop (`DesktopCatalog`), Android (`Catalog`), and Apple (`RefreshSchedule`), preserving existing per-list/per-profile state, jitter, and the fourth-consecutive-failure cap vs Apple reset distinction.
- For contributors: sharing, configuration-view, local share-link and backup eligibility are consolidated in Rust `elarni-domain` (`sharingEligibility`, pinned by `native/elarni-domain/tests/fixtures/sharing_eligibility.json` and replayed across Rust, Desktop, Android JVM and Apple), removing the duplicated 9-protocol lists and repeated inline `hideURL` / `sharing_refresh_required` checks across Dart, Kotlin and Swift while keeping QR, share-link and backup encoding in Go.
- For contributors: approval expiry and one-time consumption eligibility now share the Rust `elarni-domain` `approvalEligibility` v1 operation over non-secret match flags and timestamps (pinned by `native/elarni-domain/tests/fixtures/approval_eligibility.json`) across Desktop, Android, and Apple while keeping token generation, secret lookup, atomic consumption, and host error codes local.
- For contributors: catalog mutation planning around `subscriptionMerge` (`catalogMutation` v1: `refreshPlan`, `deleteNodes`, `showNode`, `reconcileCatalog`) now lives in Rust `elarni-domain`, backed by the golden fixture `native/elarni-domain/tests/fixtures/catalog_mutations.json` and shared across desktop Dart (`lib/desktop_catalog.dart`, `lib/desktop_proxy_commands.dart`), Android Kotlin (`Catalog.kt`, `Repository.kt`), and Apple Swift (`SubscriptionStore.swift`) with strict `schemaVersion == 1` validation and cancelled/stale-revision refresh guards.
- For contributors: backup export inclusion/exclusion filtering and restore ID/reference/per-app-target remapping now live in the shared Rust `elarni-domain` `catalogBackup` v1 operation across Desktop Dart, Android Kotlin, and Apple Swift (fixing hidden-selection restore drift and the Apple hidden-direct-ID per-app identity fallback order bug), while Go `share/catalog_backup.go` retains backup validation/encryption and each host keeps atomic staging/commit/rollback.
- For contributors: switched Android (`RoutingDraft.kt`, `RoutingRulesEditor.kt`, `RoutingChanges`) to Rust `elarni-domain`'s `dnsDraft` and `dnsCompose` (with lazy per-revision `dnsCompose` caching and Custom DNS routing), deleted `DnsLookups.kt`, updated `divergences.kotlin` in `dns_editor.json`, and added a Rust-pinned JNI-free JVM replay fixture (`dns_android_replay.json`).
- For contributors: switched iOS (`RoutingDraft.swift`, `RoutingEditor.swift`, `RoutingChanges`) to Rust `elarni-domain`'s live `dnsDraft` and `dnsCompose` FFI operations, deleted `ios/Elarni/Elarni/DNSLookups.swift`, updated `DNSEditorContractTests` and `RoutingDraftTests` to run live against `libelarni_domain.a`, and updated `divergences.swift` in `native/elarni-domain/tests/fixtures/dns_editor.json`.
- For contributors: switched desktop Flutter (`lib/routing_editor.dart`, Windows, Linux, and macOS) to Rust `elarni-domain`'s `dnsDraft` and `dnsCompose` (adding opt-in `previewPatch` and `deduplicateSystem` flags), deleted `lib/routing_dns_lookups.dart` and `_dnsProblem()`, and added live Rust FFI (`scripts/check-windows`) and Rust-pinned replay (`dns_flutter_replay.json`) test coverage.
- For contributors: implemented pure Rust DNS editor operations (`dnsDraft` and `dnsCompose`) in `native/elarni-domain/src/dns_editor.rs` wired through the v1 FFI envelope, resolving all 15 cross-platform divergences from `dns_editor.json` with a pinned golden FFI fixture (`native/elarni-domain/tests/fixtures/dns_domain_ops.json`).
- For contributors: added a shared DNS editor contract fixture (`native/elarni-domain/tests/fixtures/dns_editor.json`) replayed across Rust, Dart, Android JVM, and iOS XCTest with explicit cross-platform divergence tracking, and updated `scripts/check-changed` so shared domain fixture edits select Flutter checks locally.
- For contributors: Rust `elarni-domain` now defines canonical routing presets, default profile/Custom DNS values, `apply_site_preset`, and the v1 `routingPresets` FFI operation (`native/elarni-domain/tests/fixtures/routing_presets.json`); Desktop (Flutter + macOS Swift), Android (Kotlin), and iOS (Swift) all read presets and defaults from `routingPresets`, with their duplicated hardcoded tables deleted and cross-platform parity tests pinned to the Rust fixture.
- For contributors: Desktop (Windows/Linux), Android, and Apple (macOS/iOS) now compute routing geodata requirements via Rust `elarni-domain`'s v1 `geodataRequirements` operation, deleting the duplicated selector walkers (`DesktopAutomation.geodataNames`/`geodataList`, `Automation.geodataNames`/`geodataList`, and `RoutingStore.geodataLists`/`collectAssetSelectors`) while preserving iOS's strict exclusion of related profiles' selectors.
- For contributors: `elarni-domain` gains the pure v1 `geodataRequirements` operation (`geodata_requirements` and `geodata_list` in `native/elarni-domain/src/geodata.rs`) with a golden fixture (`native/elarni-domain/tests/fixtures/geodata_requirements.json`) and cross-platform + Go `geo.Reduce` parity contract tests across Rust, Go, Dart, Android JVM, and iOS XCTest before runtime caller cutover.
- For contributors: desktop Flutter, Android Kotlin, and Apple Swift routing editors now delegate draft normalization, change diffing, independent per-change undo, and pending-resolver matching to Rust `elarni-domain` `routingDraft` v1, removing the three duplicated host implementations and all `preCutoverDiffs` contract-test workarounds.
- For contributors: `elarni-domain` gains the pure Rust `routingDraft` v1 FFI operation (`normalize`, `describe`, `undo`, `matchPending`) with a shared cross-platform parity corpus (`native/elarni-domain/tests/fixtures/routing_changes.json`) replayed against Dart, Android JVM, and iOS XCTest; runtime callers stay unchanged until Step 2 cutover.
- For contributors: Android routing asset preparation and retirement (`RoutingAssets.kt`) now delegate to the shared `libXray` `invoke` handlers (`prepareRoutingAssets` and `retireRoutingAssets`), removing the Kotlin staging/hashing copy and `ReduceAndroidGeoFile`.
- For contributors: QR image and camera luma decoding (`DecodeQRImage`, `DecodeQRLuma`) is shared in `Vendor/libXray/share` across the desktop helper and Android instead of being duplicated in each entry point.
- For contributors: the retired Dart routing modules are gone (`rule_check.dart`, `geodata.dart`, `profile_lists.dart`, `idna_nfc.dart`, their tests, and the legacy `RoutingRules`/`ruleLabel`/`ruleName` helpers in `routing_overview.dart`); routing explain and geodata indexing live in Rust `elarni-domain`, covered by `routing_explain_tests.rs`, `geodata_tests.rs` and `test/routing_explain_test.dart`.
- For contributors: removed the unused `measure-idle`, `measure-wake` and live-server protocol benchmark scripts (`benchmark-protocols`, `check-protocol-benchmark` and their browser helpers); `check-windows-diagnostics` keeps the helpers it used. The docs drop the release steps CI now covers.
- For contributors: Android's generated `server-locations.json` and its exporter `scripts/export-android-locations.dart` are removed (nothing has read them since server locations moved to `elarni-domain`); `scripts/export-android-flags` takes the region codes from `native/elarni-domain/src/server_location.rs`.
- macOS: the kill switch has three levels, Off, Standard and Strict (Settings › Connection), each with its own help. Standard keeps the tunnel's routes after a failure and never stops the tunnel by itself, so traffic those routes cover is blocked instead of leaving outside the tunnel, while Direct rules keep working; Strict is the old switch (Include all networks), under which macOS blocks Direct connections. With Strict on and something going Direct, Settings and the Routing page say what goes Direct and offer Standard, and the app says it once after the update. A failed connection under Standard says that traffic the tunnel's routes cover is blocked. An older version reads Standard as Off and drops it on its next save; Strict survives a downgrade.
- Docs: `docs/KILL_SWITCH.md` describes the kill switch levels on macOS and iPhone: what Off, Standard and Strict do when the VPN fails, what Standard does not cover, what Strict costs, the warning under Strict, and what a downgrade keeps.
- iOS: the kill switch in Settings › Apps & routes has three levels. Off; Standard: after a failure the tunnel keeps its routes and the app never stops it by itself, so traffic inside the tunnel's routes stays blocked until it reconnects while Direct rules keep working; Strict: iOS also forces every connection into the tunnel, which drops Direct. With Strict and something going Direct (routing rules, DNS, the default route or the provider profile's own rules), Settings, the Routing page and, once after the update, Home warn and offer Switch to Standard. An older version reads Standard as Off and drops it on its next save; Strict survives a downgrade.
- Every app now draws its colors from one palette (`design/palette.json`, generated into each app by `scripts/palette`), so the same role looks the same on desktop, iPhone and Android. Visible changes: route tags Block, Direct and Proxy keep their red, blue and green on every accent; errors and Delete use one red; one amber marks warnings and overlapping rules; the desktop's dark-theme accent and progress bar follow the chosen accent; the Blue accent is darker in the light theme (it was too faint on cards); Android's light Purple and Orange accents and settings tiles match the desktop; the iPhone's Details swipe follows the chosen accent and the widget no longer uses system colors. A script test fails on a color written outside the palette.
- Routing › DNS now supports up to four DoH or UDP resolvers. Add, remove and reorder them, and choose which domains and downloaded lists each one handles. Fixed addresses accept wildcards such as `*.internal.lan` for subdomains at any depth. An exact name wins, followed by the longest matching wildcard. System DNS optionally asks your network first for selected names. If it cannot answer, your profile’s resolvers may see those names. Connections still follow the profile’s rules. In Windows VPN mode it asks Windows itself, with Windows’ encrypted DNS settings, and on Android it follows Private DNS. Apple Strict skips System DNS and keeps your list, as does Windows VPN mode when Windows encrypts the network’s DNS and the kill switch, Include all networks or Enforce tunnel routes keeps all of the network’s DNS servers inside the VPN; the DNS editor says why. Imported profiles cannot enable it. Older releases read a two-resolver fallback.
- For contributors: the full iPhone suite (`scripts/check-ios <simulator>`, on `main` and manual runs) runs its test classes on two clones of the simulator at once, except on GitHub-hosted runners, so its tests take about 10.5 instead of 19 minutes on the self-hosted Mac. The UI tests are split into two classes of about equal length, and the check also fails when a test ran more than once. The unit-only run on pull requests is unchanged.
- Android's Per-app routing page now uses a three-segment mode switch with a live summary card and a single grouped list of apps, moving search, presets, and Recent connections into an Add apps bottom sheet and Package & profile tools into a top-bar menu; the Routing tab also dims the steps beneath "No routing profiles" while keeping Network routes and Apps clickable.
- Windows VPN mode now processes uploads and downloads in parallel and batches large transfers. When one app is slow to receive the last bytes of a download, other downloads sharing the connection can still finish.
- macOS: unlinked `libXray.a` and `libelarni_shadowquic.a` from the `Elarni` GUI process (while keeping them in `ElarniPacketTunnel.appex`), porting `normalizeClientInput` to Rust `elarni-domain`, moving `freePort` to POSIX socket binding, and routing remaining one-shot native calls through the bundled `elarni-core` helper to eliminate Go runtime startup memory, idle threads, and ~48 MB of GUI binary size. Importing, joining, refreshing, restoring and sharing a local group's servers start one helper per step instead of one per server, off the main thread (120 servers: 1–2 launches instead of 120); Clash and WireGuard import errors keep their own explanation; and the Rust input reader matches the core on escaped hosts, IPv6 literals and labels with control characters. iOS keeps reading input with its linked core.
- Windows: flush the DNS resolver cache in the background when the TUN starts so connecting and reconnecting report ready without waiting ~0.6–1.2 s on Windows' DNS Client service, while keeping the disconnect flush synchronous so FakeDNS answers do not linger.
- macOS and iOS: saved subscriptions, routing profiles, or settings that can no longer be read now say why and offer Reset (on Home / in the message and in Settings › Backup and repair), which keeps the unreadable file under a new name and starts empty, as on Windows and Linux.
- Routing page (desktop and Android): while the app list is in use, the Apps step shows the mode and the number of apps, lists the apps by where their traffic goes, and a line after it says which apps go on to the rules.
- Desktop Per-app routing: while edits are not saved, a bar pinned to the bottom of the window (also in Add apps and Recent connections) names them, says what saving does to the running connection, and holds Discard all and Save changes; Add apps has no Done button any more. Unsaved apps, targets and the mode are marked, an app taken off stays in the list with Restore until you save, and leaving the page asks whether to save instead of saving silently.
- Desktop Network routes: a flipped switch (Enforce tunnel routes, Include all networks, Compatibility route exclusions) no longer saves itself a second later and restarts the connection; it waits, marked Not saved, in the same bar as Per-app routing until Save changes or Discard all, and leaving the page asks first.
- For contributors: CI keeps the Swift and iPhone part and the macOS release build on the Mac's runner while it is online, even busy, instead of sending them to slow hosted macOS runners; the macOS checks still go to a hosted runner while the Mac is busy, and the run logs the runner list it routed by.
- For contributors: when the PC is online and WSL is idle, Windows PR builds and script, Flutter and Rust checks can run on the PC under a limited account. Go and shared desktop tests run separately on the Windows VM or a hosted Windows runner if the VM is offline. Main, manual, fork and hosted runs keep their runners. A busy PC runner leaves the API 36 emulators to the server, its jobs trim only their own temporary folder and keep 30 GB free, the hourly runner health check watches it, and `scripts/check_android_offload.py` no longer counts its jobs as work on the server.

### Added

- Custom DNS (desktop, iPhone and Android): a fourth choice in Settings › DNS beside the provider profile, 1.1.1.1 and the routing profile. Its editor, with the routing editor's resolver, bootstrap, site, fixed address and Fake DNS controls, opens from Settings › DNS and from the Routing tab's DNS card with no server or routing profile, names its scope before Save, and Save stores it and chooses it for every server and profile without changing rules or assignments. Another choice keeps it as a draft, and resolvers the tunnel could not read are refused with the saved settings kept. The Routing tab's DNS card always offers an action: Custom DNS, and the shown profile's DNS, also for a profile that is off.
- New server (Import menu, the empty Home and the empty Subscriptions page on desktop, iPhone and Android): type a server's address, port and credentials for SOCKS5, HTTP(S), VLESS, VMess, Trojan or Shadowsocks, with its transport and TLS or REALITY settings, or paste one server link or Xray configuration under Advanced. Nothing is downloaded: the server is added as the same link pasted through Import would add it, secrets are masked, and a field that cannot make a server stays named with the draft. A subscription link, a routing link or a list of servers is refused there.
- New routing profile: desktop's Routing page (its empty state, beside the picker and Rules while no profile is shown), a subscription's empty routing choice and Settings › DNS with no profile open a new profile in the editor; Save adds one more profile, even under a name another has, shows it on Routing and assigns it to nothing. Android and iPhone offer New profile from a subscription's empty routing choice and Settings › DNS as well.
- New profile (desktop, Android and iPhone) now asks only for the profile's name. Create adds the profile and shows it on the Routing page, which stays open, instead of opening the rule editor on its Rules tab, where the name was two tabs away. A subscription's empty routing choice asks the same way and stays on the subscription. On desktop, Rules' Edit with no profile shown asks for the name and then opens the new profile's rules. Settings › DNS still opens a new profile on its DNS.
- Enter subscription URL (Import menu, the empty Home and the empty Subscriptions page on desktop, iPhone and Android): type or paste your provider's link into a field and press Add. Only a subscription link is accepted; a link the app takes for an HTTP proxy, a server or a routing profile is refused below the field, which keeps what you typed. The clipboard is never read. `addSubscription` in headless control likewise refuses anything but a subscription link with `not_subscription_url`.
- For contributors: `elarni-domain` gains `directSources`, which takes the payload of `compileOutbound` or `compileProfile` (plus optional geodata `files`) and says whether the config it compiles to sends anything Direct and from where (route rules, the default route, DNS, per-app routing, the provider profile's own routing), each `certain` or `possible`. Nothing uses it yet; the macOS and iOS kill switch warning will.
- For contributors: the macOS app (`directSources` on the `com.elarni/tunnel` channel, `TunnelControl.directSources` in Dart) and the iOS app (`IOSAppModel.directSources`) ask `directSources` for the selected server under the saved settings and its subscription's routing, per-app targets included on macOS; the answer is null when it is not known, and the last one is kept. No screen shows it yet.
- For contributors: the installed macOS suite has a `standard-protection` case (`scripts/check-extension --case standard-protection`) for the Standard kill switch on both backends: Direct and proxied traffic work, a stopped core held failed lets no TCP, UDP or DNS through, the core restarts as the recovery matrix says, and Strict blocks the same Direct address. Its fixture names a second responder pair that the routing profile sends Direct, and the responder answers whether a datagram arrived.
- Home has a Refresh all subscriptions button on every platform: in the Servers header on macOS, Windows and Linux, and in the top bar beside Import on iPhone and Android. It shows once a subscription has a link.
- macOS: Settings > General can hide Elarni from the Dock while its window is closed (it keeps running in the menu bar) and turn the menu bar icon off; a Command-drag out of the menu bar also removes the icon.
- macOS: "Start hidden in the menu bar" under "Launch app at login" starts Elarni at login with only its menu bar item, as Windows and Linux start in the tray (and out of the Dock with Hide from the Dock on); the menu bar item, the Dock or opening Elarni again shows the window, and a start by the user, or one with the menu bar icon off, always shows it.
- Windows and Linux: the Trusted Wi-Fi networks editor shows the network this computer has joined ("Connected now") and whether it is trusted, with a Trust button that adds it to the list.
- Linux: **Connect without administrator approval** (Settings > Connection, with systemd) lets an administrator approve once so this account connects System-wide VPN without a password, as on Windows.
- For contributors: XDNS fixtures (`Vendor/libXray/share/xdns_traffic_test.go`) pin what the unchanged DNS tunnel transport does before the app accepts it: TCP and UDP through a loopback authority with verified TLS, no bytes with a wrong TLS name, UUID or a silent resolver, and an opt-in run through lab recursive resolvers. `scripts/check-server-cores` also runs the XDNS client against the upstream server cores. Imports still refuse XDNS profiles.
- For contributors: a closed grammar for one provider XDNS profile (`validateXDNSCandidate` in `Vendor/libXray/share/xdns_policy.go`) with a case corpus the Rust side will share (`share/testdata/xdns_cases.json`): VLESS with verified TLS over mKCP, one to four tunnel names, one or two public UDP resolvers, and a stable category for each refusal. Nothing calls it yet, so XDNS profiles stay unavailable in the app.
- For contributors: `elarni-domain` has its own copy of the closed XDNS grammar (`validate_xdns_candidate` in `native/elarni-domain/src/xdns_policy.rs`) over a strict JSON reader that refuses what Go's does (`strict_json.rs`). A Rust test holds it to every case of `Vendor/libXray/share/testdata/xdns_cases.json`, which now also carries the detail of each refusal, and to the engine's question capacities in `xdns_capacity_cases.json`; the Go tests fail when either file lags the Go code. Nothing calls the Rust grammar yet, so the app still refuses XDNS profiles.
- For contributors: `elarni-domain` reads an XDNS outbound's endpoints as what it sends to. `profileEndpoints` reports each resolver address (with the new optional `role: "xdnsResolver"` key, absent on every other endpoint) and no longer the logical server; pinning leaves resolver addresses as written; `prepareConfig` takes an unavailable resolver out and closes the outbound only when none is left; resolvers open no probe lane. A resolver that is not an IP literal over UDP port 53 is an invalid outbound. The app still refuses XDNS profiles, so nothing reaches these paths outside tests.

### Fixed

- The XDNS transport can share a provider's query limit across connections and two resolvers and receive UDP answers up to 16 KiB. Existing profiles keep the shared default rate.
- For contributors: the XDNS client now sends every DNS question (data, mKCP ACKs and pings, polls) under one account for the whole process: 100 questions a second in total and per resolver with a burst of one, at most 64 unanswered questions per resolver and 128 in total, and at most 8 live clients (4 on a phone); `xdns.SetLimits` changes them. A write waits for nothing: its questions join a queue and a pacer sends them, each taking its turn right before it leaves its resolver (after a UDP redial, not before), so questions that were held up leave at the same rate and in no batch. The account counts the questions that left, so a write whose questions would not leave within 1 s (0.75 s for data) returns `finalmask.ErrBackpressure` and sends nothing, and the queue stays that short when the sends run late. A poll waits 0.25 s at most, so the polls each answer asks for never fill the queue ahead of the ACKs of the data they brought. A question that waited 10 s is dropped and never sent. A question returns its credit with its answer, after 10 s without one, or at once when its resolver could not send it. mKCP takes a data segment refused this way as not yet sent and tries it at the next flush without sleeping; mKCP without XDNS is unchanged. The app still refuses XDNS profiles.
- For contributors: the XDNS client now takes a DNS answer only when it answers a question it sent to that resolver and still waits for (DNS ID, exact question, class IN, within 10 s, at most 2048 waiting per resolver), a UDP resolver takes datagrams from its resolver's address only, an answer that decodes to more than the 4 KiB buffer is dropped instead of crashing the process, and closing the client ends a send blocked on a busy resolver or a UDP redial and returns when its goroutines have ended. The app still refuses XDNS profiles.
- A server link whose FinalMask (`fm`) is given twice, cannot be decoded, or is not one well-formed JSON object is now refused instead of being imported without its mask or with only part of it. This covers VLESS, VMess, Trojan, Shadowsocks, Hysteria 2 and WireGuard links.
- For contributors: the bounded VLESS share form of an XDNS profile (`xdnsLinkProfile` and `xdnsShareLink` in `Vendor/libXray/share/xdns_link.go`) converts to the profile and back with the mask exactly as the link sends it. An XDNS mask on any other link is refused where the link is converted, and an XDNS profile the link form cannot say in full is shared as its JSON. Imports still refuse XDNS profiles.
- For contributors: the XDNS transport no longer looks up or opens a UDP socket toward the logical server address of its outbound, which it never used or closed; it opens sockets to its resolvers only, and its config build no longer logs the tunnel suffix. The app still refuses XDNS profiles.
- Windows: a DNS answer too large for one UDP packet, sent without the truncation flag, is asked again over TCP instead of failing the lookup.
- All platforms: clearing out old routing geofile downloads no longer stops at the first folder it cannot delete (for example one an antivirus holds open), so the other unused downloads are still removed and stop taking disk space.
- All platforms: the Routing page refuses a damaged geofile whose number field runs past 64 bits, as Xray does, instead of reading wrong list sizes and entries from it.
- Android: a new subscription whose first download fails, approved or not, now stays in Subscriptions with its link and the error and opens with Refresh and Download options, instead of disappearing; retrying or entering the same link again updates that one subscription, and a rejected, expired or cancelled import still adds nothing. Android and iPhone no longer say "The last working servers were kept" for a subscription that never downloaded. A subscription link with a port outside 1–65535, which can never download, is refused instead of kept on every platform.
- macOS: with the kill switch on, an automatic reconnect no longer stops and starts a failed tunnel that On Demand started meanwhile; the tunnel keeps blocking traffic until you reconnect or stop it.
- iOS: after the app takes over a connection that iOS started on untrusted Wi-Fi, the kill switch or On Demand reconnects it on any network, not only on untrusted Wi-Fi.
- iOS: settings saved one after another no longer undo each other. A save that waited behind another, such as a switch flipped while "Switch to Standard" was still reconnecting, keeps what that one saved, in Settings and for a pin or a list order saved meanwhile; a switch or a kill switch level picked back while it was being saved is saved too, instead of the page showing one value over another saved one; and a change refused while its page was being left goes back, instead of staying shown and saving itself on return.
- Action icons beside each other now share one color on every platform: grey on desktop and Android, the text color in iPhone toolbars (Routing refresh and menu beside Import, share, close, QR image), while the accent stays on main buttons, selection, switches and links. Android icons follow their button, so they dim when it is disabled, and Delete in server selection dims until something is chosen.
- For contributors: the Android per-app targets UI test waits for the reopened editor to list its apps before picking one, so a slow app list no longer fails it.
- For contributors: CI restarts a stalled iPhone simulator once after two minutes on the self-hosted Mac or ten minutes on GitHub runners. Shutdown has a two-minute limit. Only the selected CI device is restarted, and failed tests are never retried.
- Desktop: resolved routing, settings, and dialog UX bugs — added "Stop using" unassign action on the Routing tab, refreshed managed domain lists alongside geofiles and added move-up/down reordering with undo, fixed duplicate-key crashes in Routing overview, showed inline errors in modal dialogs (routing JSON, server config, rename, share, and trusted Wi-Fi) without leaving stale banners, added actionable update controls in Settings > General > Updates that undo "Not now" dismissal, returned to the main Per-App screen on validation failure from sub-views, allowed turning Kill switch off while in Local proxy only mode without losing it across mode switches, removed the false open-proxy Home banner in System proxy mode, added a Copy username button with accurate Proxy login help text, displayed desktop preference errors in General and Server tests settings, and made Trusted Wi-Fi networks always editable before enabling auto-connect.
- iOS and macOS: duplicating a routing profile now updates `"Name"` inside the stored profile JSON so subsequent edits preserve `"<Name> Copy"`.
- iOS: added unassigning a routing profile from the Routing tab, refreshed downloaded domain lists alongside geofiles (including from problem banners), added Move up/down reordering for downloaded domain lists in the routing editor with undoable change descriptions, fixed Settings switch auto-save catch-22 loops and hidden invalid fields locking the Back button across Connection, Advanced, and Server tests, attached error alerts to the routing changes sheet, protected modal JSON and text editors from accidental swipe-to-dismiss data loss (and disabled smart punctuation in the routing JSON editor), and replaced unsupported VPN actions on Telegram proxy details with Open in Telegram.
- Android: added routing profile unassignment on the Routing tab and Profile details, combined managed domain list and geofile refresh from the Routing tab, managed list reordering in the routing rules editor, Import actions on the Subscriptions tab and empty state, file import for per-app `.json` profiles, automatic dismissal of expired approval dialogs, staying on Home when re-importing a duplicate server, inline validation for server/subscription rename dialogs, and clear localized error messages for invalid input and fallback host targets.
- macOS and iOS: eliminated spurious 5-second idle UI rebuilds caused by non-deterministic Swift dictionary key order and moving unscheduled `nextRefreshAt` timestamps, bounded sidebar brand icon decoding to 84×84 px, skipped maintenance rescheduling on read-only channel calls, negative-cached absent VPN manager state until configuration change or mutation, and slowed visible disconnected macOS state fallback polling to 5 seconds.
- Desktop (Windows, Linux, macOS) and iOS: connecting right after restoring an encrypted backup (or after an initial geofile download failure) now prepares missing routing geofiles before starting Xray instead of failing every server with `connection_failed`, reports `assets_missing` when offline, and joins an in-flight background geofile download cleanly on Apple platforms.
- Windows and Linux: automatic subscription refreshes no longer disconnect or disarm an active Kill Switch when the selected server is removed with no replacement, and ICMP latency tests now refuse to stop the tunnel while Kill Switch is active.
- Windows, Linux, macOS, and iOS: protect FakeDNS (`198.18.0.0/15`, `fc00::/18`) and desktop tunnel DNS (`198.51.100.252/30`, `fd76:6f75:7465::/126`) routes from `excludedRoutes` on Windows/Linux, compute IPv6 routing from post-exclusion user routes, mirror those protected ranges in Desktop "Check a site", and reject settings whose `includedRoutes` are completely covered by `excludedRoutes` across Go, Desktop, macOS, and iOS.
- Desktop (Windows, Linux, macOS): route update feed checks through the Go core (`checkUpdate`) with private-IP, loopback, link-local, and redirect protections instead of a direct Dart HTTP client, and discard any staged update package and failed-install marker on disk when the update feed URL changes, is cleared, finishes downloading after a feed change, or reports no newer release.
- iOS: pre-validated and built candidate tunnel plans before disconnecting on settings changes, added bounded live core restarts while Recovery is off and explicit Connect recovery for failed providers, restored On Demand and retried after failed bridge restarts, journaled routing edits with reconciliation preserved on mid-switch or kill-switch rollback bridge loss, filtered physical network path changes from Elarni's own VPN interface, and ignored stale transfer verdicts from rolled-back candidate plans.
- Per-app routing: aligned chained `dialerProxy` pre-checks on macOS, Windows, Linux, and Android with the Rust compiler (accepting empty `dialerProxy`, checking `echSockopt` and `xhttp`/`splithttp` `downloadSettings` including `echSockopt` under `penetrate`, and leaving non-string values to the compiler); on Windows, Linux, and Android, subscription refreshes that turn a per-app target server into a chained server now publish cleanly, keep the running tunnel active until Disconnect, and emit a notice naming the affected apps (and Android `per_app_target_chained` errors now name the affected apps).
- Desktop: switching Connection recovery off now preserves configured backup servers, selection policy, and custom check address instead of clearing them (matching iOS and Android), while pruning removed servers and falling back to saved check targets if a draft custom URL is invalid.
- Android: waking from a long sleep (10 minutes or more) or Doze on the same network while connected with "Pause when screen turns off" disabled now notifies the core immediately so stale pooled sockets are recycled instead of waiting for liveness checks to fail.
- Probes: preserve the 500 ms double-mode inter-dial gap across iOS `prepareProbe` and Windows/Linux `DesktopProxy` and bulk-test timeouts, share one `ProbeStartSpacing` ledger across macOS and iOS active health checks, recovery rounds, and manual probes, fall back to outbound address+SNI pacing keys for legacy iOS profiles, and recheck iOS probe deadlines after spacing sleeps before stamping `probeStarts`.
- Linux: excluded rotating IPv6 privacy/temporary, deprecated, tentative, DAD-failed, and link-local addresses from the physical path signature and address-loss filter so temporary IPv6 rotation no longer triggers spurious connection resets.
- Windows: install the WFP DNS and protected-routes guard before Wintun routes, TUN DNS settings, and the DNS cache flush take effect on VPN startup.
- Windows, Linux, and Android: the TUN stack drops ICMP echo requests with multicast, broadcast, or unspecified source or destination addresses instead of replying to them.
- Windows, Linux and Android: Connect no longer re-fetches managed routing lists awaiting user approval or resets their retry backoff.
- Windows and Linux: changing a routing geofile URL now downloads from the new URL on a subsequent rule edit or single-file refresh of the other geofile instead of reusing the previous URL's stored original.
- macOS, iOS, Windows, and Linux: refuse editing a remote subscription server's Xray configuration with `sharing_refresh_required` until the subscription has been refreshed once to learn `hideURL`, matching Android.
- iOS and Android: subscription details now refresh the shown Device ID after download format changes, provider URL updates, or transient read errors instead of keeping a stale or "Unavailable" value.
- Per-app routing: macOS now notifies once when a disconnected subscription refresh removes or chains a per-app target server; Windows, Linux, and macOS backend `deleteNode`, `deleteNodes`, and `deleteSubscription` calls now atomically rewrite deleted per-app server targets to follow routing rules; and listener port or HTTP inbound conflicts with a per-app local proxy now return `per_app_proxy_own_port` naming the conflicting app(s).
- macOS and Android: surface a one-shot notice (`per_app_target_unresolved`) when a per-app target server's hostname fails DNS resolution during tunnel start or live switch, matching Windows and Linux.
- macOS: fixed a crash when saving included or excluded network routes with a non-byte-aligned CIDR prefix (such as `172.16.0.0/12` or `fc00::/7`).
- Desktop: fixed disabled `IconButton` styling inside `ListTile` (such as Connection recovery reorder arrows), dimmed empty/inactive Routing steps and DNS panel (while keeping Step 3 Edit available for turned-off profiles), added a live mode summary banner on Per-app routing while dimming/hiding inactive Off-mode app targets and disabling Save/Cancel until dirty, reset Routing scroll position and stale Per-app sub-view/preset/search state when navigating, disabled inactive filter/settings controls on empty Home, empty Subscriptions, Settings > Advanced (Fragmentation options), General (Updates auto-update and Connection recovery without a server), Network routes outside System-wide VPN, and Backup restore while connected, showed the "Logging is off" notice over buffered log lines, and added empty-state copy for the route table and routing list search.
- iOS: dimmed inactive Routing steps when no profile is active, removed duplicate profile error text in the Routing picker, disabled inactive filters, pickers, recovery enablement, HEAD response body, and conflicting Enforce tunnel routes, fixed the Connection recovery navigation bar title, labeled fragmentation and custom-check/DNS host fields, added deleted-item and empty-list states, and fixed Logs off-state wording and polling.
- Android: dimmed inactive steps on the Routing tab (when a profile is off, unassigned, or System VPN is off) and inactive groups on Routing details, disabled mode-invalid settings (automatic updates without a feed, open proxy with System VPN on, Kill switch with System VPN off, Included CIDRs under Capture all IP routes, Expected response body for HEAD requests, Connection recovery and Troubleshooting actions without a selected server, and Assign to subscription when all subscriptions are assigned), moved Subscription expiry reminders into Subscriptions, modernized Ping and Logs screens into grouped cards (keeping the "Logging is off" notice visible over buffered lines and stopping log polling while off), fixed Russian truncation in the Routing Apps card and long app names in Per-app routing, gave Export JSON/diagnostics a distinct export icon, and stabilized the Subscriptions refreshing header key.
- Windows System Proxy mode no longer writes trailing IP prefix wildcards (`10.*`, `127.*`, `100.64.*`–`100.127.*`, `172.16.*`–`172.31.*`, `192.168.*`) into the WinINet bypass list, preventing public hostnames such as `10.example` from bypassing the proxy or the System Proxy kill switch; exact loopback literals (`127.0.0.1`, `[::1]`) and CIDR blocks are written instead.
- Automatic subscription refreshes on iOS and macOS no longer disconnect an active kill-switch tunnel (`includeAllNetworks`) or disarm its On Demand rules when a provider removes the selected server with no eligible replacement; the catalog rolls back to keep the protected tunnel intact until the user manually intervenes.
- Imported provider DNS configurations normalize bracketed, whitespace-padded, and empty-fragment spellings (such as `"[localhost]"`, `" localhost "`, `"localhost#"`, `"[https+local://...]"`, and `"[fakedns]"`) the same way Xray's `net.ParseAddress` and `url.Parse` do, preventing provider profiles from bypassing the system-resolver exclusion or omitting FakeDNS sniffing.
- For contributors: `scripts/check-android` now gives each emulator start its own boot allowance instead of a fresh five minutes after each earlier one, restarts a start that exits at once, and stops the emulators it started when a start fails twice. On a Windows host it starts one emulator after the one before it has booted, as side-by-side cold starts hung in most CI runs, and stops a restarted start's qemu, which outlived it for days.
- For contributors: `SubscriptionStore(directory:)` now isolates its default `RoutingStore` under `<directory>/routing` instead of opening the TCC-protected App Group container (`group.com.elarni.mac`), and `macos/Checks/SubscriptionChecks.swift` passes explicit isolated routing stores, fixing `NSCocoaErrorDomain#257` failures on macOS 27.
- Windows and Linux: running manual server tests while connected no longer blocks liveness, transfer-stall, scheduled-refresh, or failover checks (active recovery preempts in-flight bulk probes), and sleep cancels a manual test still waiting to start instead of letting it run afterwards; idle background polling and hidden-window polling now slow to 10–30 s and react immediately to state transitions.
- For contributors: `scripts/release_draft.py` accepts Android build-tools 37's `V3.0 Signer:` certificate digest format from `apksigner verify --verbose --print-certs`, and `.github/workflows/release.yml` filters `.status == "completed"` in `jq` so rerun attempts (`run_attempt >= 2`) of `Development checks` are recognized.
- For contributors: the hourly runner health check now also fails, naming them, when the Mac's runner or the runner in WSL is offline or unregistered.
- For contributors: the macOS live tunnel check no longer hangs until its 120-second watchdog after the core failover check. Its fixture servers now report their exit through a termination handler instead of `Process.waitUntilExit()`, which never returns in async code when the waiting pool thread once launched a freed `Process` whose address a new one reused. `scripts/check-live-tunnel` rejects `waitUntilExit()` in those checks.

## 0.7.0 - 2026-12-08

### Changed

- Desktop Settings > Server tests now uses standard settings rows and a Server list action row, Routing sub-pages use a single top back link and title, the Troubleshoot dialog caps at 548 px with a two-column action grid, and dropdown menus cap at nine rows with a Servers heading in per-app target menus.
- Desktop dark-theme selected controls now use higher-contrast fills and text, tooltips match the theme, side navigation uses an outlined Home icon, transient messages appear at top centre, and the Routing viewing banner uses a neutral info box.
- Desktop labels now use one consistent name for the same action or dialog across English and Russian ("Contact provider", "Paste from clipboard", "Download options", "Proxy login", "SOCKS5 and HTTP ports", "Edit", "Close", and "Save and enable").
- Desktop headings and icons use one set of sizes; the routing editor's tabs and the per-app presets use the same choice control as the rest of the app.
- Desktop dialogs, labels and monospace text follow the single element style (confirmations are no wider than 480 px; labels sit above their fields; JSON, logs and the route table use one monospace font).
- Desktop on/off settings now consistently use a single compact switch control (`ElarniSwitch`) across Settings, Routing, App rule details, and Connection recovery, keeping checkboxes for multi-item pickers only.
- Desktop single-choice selectors now share one look: the server list filter and per-app picker groups use the restyled `SegmentSwitch`, all radio option lists use compact `ElarniRadioTile`, the log level selector uses `ElarniSelect`, and the Settings sidebar selection tint matches navigation and menus (14%).
- Desktop buttons now share one regular size (36 px), medium font weight, a compact row button style, red filled buttons for destructive confirmations, and consistent dialog action ordering (dismiss first, secondary actions outlined, main action last).
- Desktop text fields now share one 40 px bordered box style with above-field labels (`ElarniField`), and search fields use hint text with a leading search icon instead of floating labels.
- Desktop pages and dialogs now share unified heading styles, card fills, notice and tag radii, warning/failure status colors, and a compact 24x24 help icon button.
- Connection recovery settings on desktop now use a switch and ordered plan list with a searchable backup picker, reorder/remove controls, and automatic check targets by default (with an expandable custom-address option).
- Desktop dialogs for Subscription downloads, App rule details, and Create/Restore backup now move long help text into `?` tooltips, hide field character counters, show the fallback-host token warning only when hosts are entered, and collapse advanced subscription download options until used; intro paragraphs for Recent connections, subscription device IDs, and app presets also move into `?` tooltips.
- Android's Connection recovery page now lays out its sections in grouped cards with compact move and remove buttons on each backup server and a dialog picker to add backups.
- Android's Connection recovery settings editor now shows a numbered recovery plan with automatic default check targets (or a single custom check address) instead of a policy picker and manual target list.
- Android: shortened long always-visible help texts across settings, subscriptions, backup, per-app routing, troubleshooting and onboarding to one or two lines.
- Android: redesigned subscription Download options with a refresh schedule choice, fallback hosts help, and a collapsible Advanced section.
- On Android, labels across Home, Subscriptions, Server details, Routing, Backup, and Settings use consistent names, local groups say group instead of subscription, numeric timeout and memory settings show units, and plain raw/TCP servers omit the transport label.
- On Android, editors for settings and configuration drafts pin a shared Cancel / Save bar above the bottom edge and keyboard, showing it only while there are unsaved changes.
- On Android, action rows use tinted icons and labels (red for destructive actions), the selected server's details show a Selected indicator instead of a button, favourite servers show a filled star, section headings and help text use consistent muted styling, and Shortcuts lists Tasker broadcast fields as individual copyable rows.
- On Android, the dark theme uses richer accent fills with white labels on filled buttons and switches, brighter accent tints on text, icons, and selected navigation items, a subtle border on selected server and routing profile rows, and elevated outlined dropdown menus.
- iOS: Connection recovery settings now show a step-by-step plan list with backups, an optional fastest-backup switch, and automatic or custom health checks without a separate policy picker.
- iPhone: redesigned the subscription Download options page with an explicit refresh schedule choice and a collapsible Advanced section for transport overrides.
- iPhone: shortened always-visible help texts across Settings, Subscriptions, Routing, and Support views to one or two lines, moving the On Demand, Connect on untrusted Wi-Fi, and Kill switch descriptions under their toggles.
- iPhone: dark mode now uses separate fill and tint accent shades with cards lighter than the page, top-bar
  confirmation buttons use a filled accent button with white text, and server selection marks show a white
  checkmark on the accent fill without animating through grey.
- iPhone uses one name for each action across screens (Paste from clipboard, Open file, Repair VPN configuration, Troubleshooting, Proxy login, IP type, Pin, Share), calls local-group deletion "Delete group" and its default routing "App default", drops "Enable" from Advanced switches, and shortens Russian titles that were clipped beside Cancel and Save.
- iPhone rows that do something (Use server, Refresh, Share, Delete and others) share one look: an icon and the title in the accent colour, red for destructive ones; values on the right are grey; Settings > Server tests has its fields in label-left rows and "Expected status" instead of "Expected HTTP status".
- For contributors: CI runs the Linux checks apart from the Linux and Android release builds, so a runner in WSL
  on the LAN PC can take them beside the Linux server; a pull request's Swift and iPhone part runs on the
  owner's Mac when its runner is idle. Pull requests no longer run the iPhone UI tests or the Flutter tests on
  macOS (main and manual runs still do), and the hosted macOS Rust cache matches again across image updates.
- For contributors: Go tests that run a core on loopback pick ports below the ephemeral ranges, so another
  test process can no longer take a port between the check and the core's start.
- For contributors: the Go checks (`scripts/check-tests go` and `race`, and `scripts/check-windows`) run a
  test that failed once more, alone, through `scripts/go-test-retry`; a test that then passes is reported as
  `FLAKY` instead of failing the whole CI job, and a test that fails twice still fails it.
- For contributors: the Windows desktop-flow tests split across shards one test at a time, not in runs of
  neighbours, so the slow failover tests no longer share one shard; its longest shard went from 3:40 to 1:33.
- macOS and iOS now prepare, reduce, and retire routing geodata assets through `libXray`'s shared
  `prepareRoutingAssets` and `retireRoutingAssets` invoke methods using the single-directory 64-hex
  asset layout (`<rev>/geo*.original.dat`) and canonical `reductionStatus` values, migrating legacy
  UUID asset directories lazily on first preparation without re-downloading. Downgrading from the
  new layout to older builds is unsupported.
- Reusing a stored geofile original across routing asset revisions now hard-links the file into the
  staged revision (falling back to a synced copy when the filesystem does not allow hard links) and
  short-circuits `sameFile` when both paths share an inode, avoiding copying and re-reading large
  originals on rule edits.
- For contributors: geodata asset preparation and retirement now live in `Vendor/libXray/geo`
  and are exposed through `libXray` `invoke` (`prepareRoutingAssets` and `retireRoutingAssets`),
  with root containment, symlink refusal, pre-allocation record bounds, cancellation checks and
  canonical `reductionStatus` constants.
- Server location parsing from provider names now runs in `elarni-domain`'s shared
  `serverLocation` operation (with batching and caching) across Desktop, iOS, and Android,
  removing the duplicate platform parsers; Android now localizes country names to the app's
  language instead of showing English only.
- For contributors: the core reads and compares update feeds (`update.ParseFeed`, `update.Check`,
  `update.Permanent`, `share.CheckUpdate`, `checkUpdate` on the FFI and `elarni-core` protocols)
  over HTTPS with private-address and redirect checks, canonical `X.Y.Z` versions shared with
  `update.Select`, and a 200-asset cap.
- For contributors: desktop Routing Editor (`lib/routing_rules_editor.dart`, `lib/routing_editor.dart`,
  `lib/routing_rule_text.dart`) completes migration to `RoutingExplainClient` / `LatestRequest`:
  typed-rule explain, async `_addTyped`, chip details popovers (`routingEntries`/`routingDescribe`),
  list picker (`routingLists`), and `RuleCheckPanel` (`routingCheck`), removing the last live uses
  of `ProfileLists`, `GeodataSource`, `ListEntries`, `isNetworkRule`, and `isPlainRule`.
- For contributors: desktop Routing Editor (`lib/routing_editor.dart`, `lib/routing_rules_editor.dart`,
  `lib/elarni_app_editors.dart`) now reads draft overviews asynchronously via settled
  `LatestRequest<RoutingOverviewData>` on `RoutingExplainClient`, rendering rule chips from an
  accumulated `(RuleField, String)` labels map, overlaps via `OverlapBadge.view`, DNS resolver
  routes/second-resolver from `overview.dns`, and `describeChanges` via `nameOf` without sync
  `findOverlaps`, `resolverRoute`, or `RoutingRules.tryParse` on draft edits.
- For contributors: desktop Routing Overview (`lib/routing_overview.dart`, `lib/elarni_app.dart`)
  now reads rules, overlaps, DNS, picker rule counts, and site/address checks asynchronously
  through an app-lifetime `RoutingExplainClient` and `LatestRequest` using `elarni-domain` DTOs
  (dropping `ProfileListsLoader`, `ListEntries`, `GeodataSource`, `checkRoute`, and `findOverlaps`
  from the overview page, with graceful `checkReading`/`checkUnreadable` degradation).
- For contributors: desktop gains `RoutingExplainClient` (32-entry LRU cache with synchronous
  `peek*`, in-flight deduplication, single-flight FIFO serialization, and `invalid_routing`-only
  error caching), `LatestRequest<V>` (settle debounce, parked latest-wins, generation/key guards),
  DTO rule-text helpers and `effectiveRoutes` in `lib/routing_rule_text.dart`, and the
  `checkUnreadable` localization (en/ru) ahead of wiring the Routing UI.
- For contributors: desktop `TunnelControl` implements the pure-Dart `RoutingExplain` transport
  (`routingOverview`, `routingCheck`, `routingLists`, `routingEntries`, `routingDescribe`) wired
  to `elarni-domain` on Windows, Linux (`DesktopProxy`) and macOS (`TunnelMethodChannel`), ahead
  of catalog initialization and with golden-fixture replay in `FakeTunnelControl`.
- The DTLS library that the core's STUN code brings along is updated to pion/dtls 3.1.14. All
  platforms.
- **Server tests make fewer connections to one server in a row.** Choosing the fastest server
  opens one connection per server and times three requests over it instead of three separate
  tests, and each request still gets the whole test timeout, so a slow server that answers is not
  dropped. Testing all servers starts tests that share a server name or address at least 0.5 s
  apart, at most two at a time, also across test batches and failover attempts; the spacing
  follows the address the device dials (a chain's first hop, each WireGuard peer). Android tries
  the second test address only when the first fails. A round of tests cut short by its time limit
  starts the next round at the first server it left untested, and that server does not count as
  failed.
- On the desktop Subscriptions page, a line under the subscription's name shows what the provider
  reports: data used of the allowance with a bar, days left or the expiry date, and when the
  subscription last updated, in amber when the data or time runs low and in red when it has run
  out. **Details** opens a side panel with the plan (including live online/disabled status for
  3x-ui subscriptions), the provider's notices, the refresh interval and the device ID. The
  details used to be plain rows under the server table, closed until opened. The server search is
  now as tall as the buttons beside it, on Home too, and the provider's message, the routing
  profile row and the Latency heading line up with the server table's edges.
- For contributors: the core reads what a subscription's provider says beside its servers
  (traffic, expiry, title, refresh hours, announcements, links, routing) when the app passes the
  feed's headers to `importClientProfiles`; `fetchSubscription` with `followAccountPage` loads the
  feed a 3x-ui account page names (JSON, then the plain list, then Clash) through the same safety
  approvals; `subscriptionAccountInfo` asks a 3x-ui subscription's account page live.
  `elarni-domain` gains `subscriptionSchedule` (when to refresh next) and `subscriptionMerge`
  (which stored server each fetched one continues). Windows, Linux, Android, macOS and iOS use
  them instead of their own copies, so a subscription behaves the same on every platform:
- A refresh that removes the selected server picks the next one in one order everywhere: with
  connection recovery on, its list first, then the subscription's own servers in feed order; with
  none left, the selection is cleared and Elarni stops trying to connect. A refresh no longer
  selects a server when none was selected; adding a subscription or importing a server does.
- A refresh that fails for a passing reason (network, timeout, provider error) is retried after
  1 and 5 minutes, then every 30 minutes until it succeeds. A subscription that is gone, denied,
  encrypted or unreadable, and a device-limit answer, wait the regular interval. Updating it by
  hand starts over.
- A subscription whose answer waits for approval is asked again after two hours (or its refresh
  interval, when shorter), also after a restart. On Android it no longer holds back the other
  subscriptions' refreshes, and a subscription restored from a backup refreshes on its own instead
  of waiting for a manual update.
- Servers this app cannot use are left out before the refresh matches the rest, so they never
  take over a stored server's place, health or favorite. A server whose provider only rewrites its
  name or one of its REALITY values keeps its last successful check (Android).
- Only the last provider routing Elarni can read applies; the subscription says when one was
  refused. Links to a subscription's other formats stay until its provider names others.
- A 3x-ui account page served as the subscription leads to its feed. macOS and iOS no longer ask
  each provider a second time (`?format=info`) on every refresh; instead the subscription's
  details ask the account page whether the account is on and online when they open, on every
  platform. Only the links to other formats it names on the subscription's own address, and a
  request to hide the subscription's URL, are kept: a 3x-ui behind a reverse proxy names its
  internal port. A provider's request to hide the URL is never lifted by a later answer.
- The desktop Routing page now opens on the path a connection takes, in the order Elarni checks
  it: network routes, apps, the rules of the routing profile the chosen server's subscription uses
  (block, direct and proxy groups in the profile's own order), then everything else, with the DNS
  the profile sets beside it: each resolver and whether its own lookups go through the server or
  directly under the rules, the fixed addresses behind their count, and Fake DNS. Each app with its
  own route shows as a chip with where it goes. A list shows its own name, whether it holds sites or networks, and
  its size when known; only names with a fixed meaning are worded (`domain:ru` is "All .ru sites",
  `geoip:ng` is "Nigeria", `private` is "Local network", `youtube` is "YouTube"). Each step's Edit
  opens its page, and the profile a subscription uses can be changed on the page.
- The network routes (included and excluded routes, Enforce tunnel routes, Include all networks and
  Compatibility route exclusions), which act on every app, have a page of their own instead of
  "Advanced network routes" at the end of the per-app list. A route list now saves with its
  dialog's Save instead of the per-app Save changes. A checkbox the routes cannot take, such as
  Enforce tunnel routes with 0.0.0.0/0, stays off and the page says why.
- On the desktop per-app routing page, what an app's target can be moved from under the app list
  into the question-mark help beside the Per-app routing heading, and the line above it ("Choose
  which apps use the VPN") is gone, as is the line under Other apps.
- The desktop routing profile editor is a page of the Routing page instead of a dialog. Its Rules
  tab shows the block, direct and proxy groups in the order the profile checks them (drag a group
  to change it; the order is no longer on the Advanced tab), each rule as a chip with the list's
  name and size. A click on a chip opens a small box over the page with examples from the list, a
  Block | Direct | Proxy switch that moves the rule, and Remove; a rule without a prefix, which matches every name that contains it, is marked and
  can become `domain:`. A typed rule is explained before it is added, Add a list picks from the
  lists in the profile's downloaded files, and Edit as text keeps the one-rule-per-line box. Beside
  the tabs, Check a site says which rule takes a name or an address under the rules as edited,
  and Changes lists what Save will change; leaving with changes not saved asks first. The sizes
  also show on the Routing page.
- In the desktop rules editor and on the Routing page, a rule whose sites or networks a group
  checked earlier already takes is marked with a count, and its box names a few of them and the
  rule that takes them (`youtube.ru` → Direct, by All .ru sites); a rule all of whose entries go
  elsewhere first is marked as never applying. Each line in Changes has an undo button that
  reverts only that change.
- The DNS tab of the desktop routing profile editor shows the two resolvers in the order they are
  asked, each with a DoH | UDP switch and where its own lookups go; the sites the second one
  answers are chips with Add and Add a list; fixed addresses are a site and address table; Fake
  DNS has its own switch. The Advanced tab names the three network list modes in words, and a
  downloaded list's destination and match mode are switches instead of menus.
- The desktop Routing page picks its profile the way the Subscriptions page picks a subscription:
  a picker under the title shows each profile with where it comes from, its rule count and the
  subscriptions that use it, and marks the one the chosen server's subscription runs as In use.
  Picking a profile only shows it; while it is not the one in use, a strip says which one runs and
  Use for <subscription> assigns it. Before, the menu in the rules step assigned the profile at once.
- The desktop Routing page no longer has a separate profile list behind Manage profiles: what it
  did is on the page, laid out like the Subscriptions page. The profile count is under the title
  and the refresh at the top right reloads the profiles; beside the picker, a switch turns the
  shown profile on or off, a refresh downloads its routing data again and a menu edits it (routing
  and DNS, or JSON), shows its details, shares, exports or duplicates it (the page then shows the
  copy), resets it to the subscription version and deletes it. The picker lists each subscription's
  profiles under its name, then the others, dims turned-off ones and marks edited ones; a profile
  whose lists failed to download says so under the picker, with Refresh routing data.
- The desktop Routing page has a field over the path: a site or an address typed there gets one
  answer with one tag, the step where its connection stops and the rule that takes it, and the
  path marks that rule and fades the steps and groups it passes by. The field also finds the apps
  of the Apps list by name or path ("iterm"): an app with a route of its own stops the path at
  step 2 with that route. A word without a dot ("telegram") is taken as an app or a service, not a
  site: it stops at the first rule named like it, instead of being checked as a host name (which
  the Local network list takes).
- On the desktop Routing page and in the rules editor, downloaded lists are a section of their own
  after the rules, in the order the core checks them. A profile a subscription is assigned but that
  is turned off is marked Off, and its strip offers Turn on and use. With a server whose
  configuration carries its own routing and no profile, the last step says that configuration's
  rules decide. The second DNS server of a profile whose site list is empty says it is used for no
  site. In the rules editor, a group can be moved with the arrow keys from its handle, and the
  editor fits a 400-pixel window. Edit DNS in Settings returns to Settings. Check a site reads an
  address with a port, a name in another script and inverted networks (`!192.0.2.0/24`,
  `geoip:!ru`) as the core does, and a rule is marked as never applying only when earlier rules
  take all of it. A list with attributes (`geosite:google@cn`) shows the size and examples of
  those entries only.
- On iOS and Android, the Routing tab opens on the path a connection takes, as on the desktop:
  network routes, the apps step (Android), the rules of the shown routing profile in its own
  order, then everything else, with the profile's DNS under them. A picker over the path chooses
  the profile and marks the one in use, a switch turns it on or off, and its menu holds what the
  profile list did (edit, JSON, details, share, duplicate, new profile, reset, delete). Check a
  site (on Android also an app) gives one answer and marks the rule that takes it.
- On iOS and Android, the routing profile editor has the desktop's Rules, DNS and Advanced tabs:
  rules are chips in their groups in the order they are checked, a chip's sheet shows examples,
  the rule in words, the rules checked earlier that take its entries, a group switch and Remove;
  Add explains a typed rule and offers the profile's lists; a bar counts the changes Save will
  make and lists them with an undo for each. Leaving with changes not saved asks first; on Android
  the editor used to save them.
- For contributors: what the phone apps show about a routing profile (the path, Check a site, the
  lists, their examples, a rule in words and overlaps) comes from the Rust `elarni-domain`
  operations `routingOverview`, `routingCheck`, `routingLists`, `routingEntries` and
  `routingDescribe`, which read the profile's geosite and geoip files. The desktop keeps its Dart
  code for now.
- Failover to an allowed backup server no longer starts the tunnel again, on every platform and
  in the Linux headless daemon. The core is started with up to 8 of the allowed backups beside the
  selected server and moves new connections to the next one that answers. It learns of a failed
  server from the traffic: a connection that cannot open, or that gets no answer for 3 seconds, is
  checked by one request through that server, and a server that fails it is left. A server that
  answers small requests while downloads hang is found by the transfer check, which the core now
  makes itself. Connections that hang on the server that was left are closed, so apps open them
  again through the new one; direct connections, DNS, the kill switch and the local listeners
  stay as they are. A name that was asked while the server was failing is looked up again
  through the new one instead of being answered as failed, an answer that macOS keeps for about
  a minute. When the server the traffic moved to fails and no other answers, the core goes back
  to one it left earlier, 10 seconds after that one's failure at the soonest. The selected
  server follows the core, and `elarni-cli status` shows the
  core's view under `automation.core`. Once every server the core has fails, or the app's own
  check of the connection keeps failing while the core finds its server alive, recovery is the
  app's again, by a restart as before. A backup stands in only when it runs under the selected
  server's rules, and what the rules say decides, not which routing profile gives them: two
  routing profiles with the same rules, DNS and geofile links are the same rules, a server's own
  IP preference is the same as the one the settings give the others, and of a server's own Xray
  profile only what the tunnel reads counts (its routing, the DNS and fake DNS pool when the
  profile's DNS is in use, the tags its rules name). Others are reached by a restart. So is a
  profile whose own rules choose among its servers, by a balancer or a rule to another of them. A change of the
  allowed servers, or a deleted one, reaches a running tunnel at once: by a live switch on macOS
  and iOS, by a new start elsewhere. On macOS and iOS this needs the default tunnel with Include
  all networks on. Recovery with backups can be turned on there for a server whose routing
  profile has rules, which was refused before ("Automatic checks unavailable for this routing
  setup"): the app still checks no server and moves to none by itself under such rules, and the
  core moves between the servers that share them.
- On every platform, the headless daemon included, a backup under other rules
  stands in without a restart too: a server under another routing profile, of another subscription, or
  with another IP preference. The core is started with the routing rules and the DNS each such
  server's own tunnel would have, and changes them together with the server. Connections open at
  the move keep the route they were given. A backup is still reached by a restart when its
  tunnel differs in what a running core has one of: fake DNS on or off or its address pool,
  geofiles from other links, an observatory or a routing script, the listeners. A routing
  profile's reduced geofiles now keep the lists of the other enabled profiles over the same
  links; files made before this version get them at their next weekly refresh, and until then a
  backup whose rules read those lists is reached by a restart. So is one whose rules name a list
  that only one of the two profiles' files have. A change of a backup's routing profile starts
  a running tunnel that holds that backup again; on macOS the tunnel takes it by a live switch. The backups are given to the core together
  with their routing profiles, 8 MiB at most: one whose profile no longer fits beside the ones
  before it is reached by a restart. Android reduces a profile's geofiles when a
  tunnel under it starts: files made for other lists are reduced again then, from the download
  they came with, and a backup whose own profile has no geofiles yet (no tunnel was started
  under it, and they were not refreshed) is reached by a restart when its rules read them.
  macOS does both the same way, at Connect and at a change of a routing profile. On iOS the
  extension's memory sets the bound: the selected server's routing profile and those of the
  backups under other rules take 768 KiB together at most, and a backup past that is reached by
  a restart, as is one whose rules read a geofile list the selected server's files lack. Backups
  under the selected server's own rules do not count toward it.
- A backup whose subscription brings its own DNS, without a tag of its own, now stands in without
  a restart for a server under Elarni's DNS, and the other way round; it needed a restart before.
  A subscription DNS with its own tag still does.
- A core that stopped is released at once. The process kept it until the next core had started,
  and for ten seconds after a failover move: a change of server that restarts the core held both
  while the new one was built. On iOS that was the peak of the extension's memory, now about a
  quarter lower (simulator).
- When the server the traffic moved to fails within 10 seconds of the one it left, the core asks
  the server it left again as soon as that one's failure is 10 seconds old, not at its next
  spaced retry, seconds later.
- For contributors: release preparation reviews local branches and commits that never reached
  `main` or GitHub beside the open pull requests, and AI-only agent configuration files
  (`AGENTS.md`, `CLAUDE.md`, `.claude/settings.json`) are no longer tracked in the repository.
- For contributors: the Go checks (`scripts/check-tests go` and `race`) build with `-trimpath`, so
  a new git worktree reuses the Go packages another worktree compiled instead of compiling all of
  `Vendor/` again. Go's build cache keyed each package on its directory before.
- For contributors: local check runs wait for a free machine-wide slot, one per 16 GB of memory
  (`ELARNI_CHECK_SLOTS` changes it), so checks started from several git worktrees at once no
  longer build and test side by side until the machine runs out of memory. A waiting run says
  which runs hold the slots; the checks of one `check-changed` run still run together.
- For contributors: `scripts/check-android --avd ...` started on the Mac while every check slot is
  taken runs on the Linux server (`ELARNI_LINUX_HOST`) in its container instead of waiting, when
  CI does not work on that server: its self-hosted runners are idle and no job waits for them
  (jobs on GitHub's hosted runners do not count). A self-hosted CI job that starts meanwhile stops
  it, and it waits for a Mac slot as before; `ELARNI_ANDROID_OFFLOAD=0` turns this off.
- For contributors: `scripts/native-build` reuses the Mac's last Rust and Go libraries again in a
  shell that has `GOROOT` and `GOBIN` (mise sets them) or `CARGO_TERM_QUIET` (`check-changed` sets
  it). It took any `GO*`, `CARGO_*` or `RUST*` variable for a compiler override and rebuilt every
  time; `GOROOT` now counts by value, and variables that only move caches or quiet output are
  ignored.
- For contributors: Rust tests and other development builds keep only line tables for debugging
  (`debug = "line-tables-only"`), so backtraces still give file and line. On the Mac a clean build
  of the test targets took 25 s instead of 32 s and `target/debug` was 1.8 GB instead of 2.4 GB.
- For contributors: `elarni-domain`'s `profileEndpoints` response now returns normalized
  `probeLanes` directly, and Desktop (Dart), macOS/iOS (Swift), and Android (Kotlin) consume it
  instead of maintaining separate RFC-6901 JSON Pointer and SNI extraction helpers.
- For contributors: `elarni-domain` now pins a golden routing-explain fixture
  (`native/elarni-domain/tests/fixtures/routing_explain.json`, regenerable with
  `ELARNI_UPDATE_FIXTURES=1`) covering all five explain operations, ports the remaining Dart
  `rule_check_test` IDNA, trailing-dot, prefix-case and uncertainty cases to Rust, and aligns
  `check_target` (`wire_name`) with `punycode_site`'s UTS #46 case folding.
- For contributors: hardened release publication, CI supply-chain pinning, and test gates —
  `scripts/release_draft.py` cryptographically verifies `SHA256SUMS.sig` against the pinned Ed25519
  public keys in `Vendor/libXray/update/update.go`, validates updater filenames and APK
  `versionName`/`versionCode`, requires a pinned `ELARNI_APK_CERT_SHA256` fingerprint, and verifies
  the detached `.intoto.jsonl` bundle structurally and via `gh attestation verify --bundle` for the
  exact build attempt; `.github/workflows/release.yml` enforces `refs/heads/main` and non-skipped
  success across every required platform and server-core check job; `scripts/check-linux-container`
  pins `ubuntu:22.04` by digest and verifies `mise` and `rustup` downloads by SHA-256 instead of
  piping `curl` to `sh`; upstream server-core compatibility checks run on ephemeral GitHub-hosted
  runners with cached executables rehashed and `GITHUB_TOKEN`/`GH_TOKEN` stripped from execution
  environments; CI runs `ElarniTests` (plus `ElarniUITests` on `main`, manual runs, and `ios/` PRs)
  on iOS Simulator, scans `govulncheck` across `linux`, `windows`, and `darwin` via a host-built
  scanner, expands Go and race suites (including `libXray/update`, `app/observatory`, and `quic-go`
  `internal/ackhandler`), validates `third_party/modifications.json` (including `ipstack`) via
  `scripts/modifications_test.py`, and tracks GitHub Actions updates in `.github/dependabot.yml`.

### Fixed

- For contributors: on macOS 27+, unsandboxed `FindProcess` and `EstablishedTCPConnections` fall back to `libproc` when `pcblist_n` omits foreign sockets (keeping App Sandbox strictly on `pcblist_n`), `TestFindProcessFromAppSandbox` launches its signed fixture through LaunchServices (`open`), and `macos/Runner.xcodeproj` sets project-level `MACOSX_DEPLOYMENT_TARGET = 13.0` for Xcode 27.2.
- iPhone and Mac: the tunnel's monitor used to wake every 2 s while connected; it now waits up to 30 s while nothing is in progress and the core tells it when it stopped carrying traffic or changed servers.
- Android: with the app in the background and nothing in progress, the connection monitor now runs every 30 s instead of every 2 s, which was about half of the app's idle processor time; it still runs at once when the core stops or changes servers by itself (the core now says so), the network changes, the screen turns on or the app is opened. One cost: Block connections without VPN switched in Android's settings is followed within 30 s while Elarni is in the background (2 s before).
- Linux: the connected VPN started an `nft` process every second to check its firewall rules; it now checks when the kernel reports a ruleset change, and every 10 s.
- Android: after a settings change that could not start and was undone (for example a local proxy port already
  in use), Elarni said Connected about 0.2 s before Android had routed the apps back into the tunnel.
- Desktop UI: side navigation labels stay on one line, Troubleshoot and Routing profile details localize status, file sizes, and dates, the Xray core version no longer repeats "Xray", Russian listener port subtitles drop the extra period, long toast actions stack below the message, rename hints and per-app overview chips wrap instead of truncating, the DNS tab Add button disables when empty, server test timeouts show seconds cleanly, and the Route table Refresh button matches System info.
- Desktop UI: refreshing and pending subscriptions no longer show red error text or warning icons, raw English backend/state identifiers and accent names in the Russian interface are now localized, the update notice omits "null" when the app version is absent, error texts and destructive server-delete items use error styling, rename and fragmentation dialogs hide character counters and match labels, and the unsafe-subscription approval dialog scrolls in smaller windows.
- Android: licence texts (GPL, Apache and the component notices) flow to the screen width instead of keeping the files' line breaks, and short lines such as "Elarni" and its copyright line are no longer run together.
- Android: pinned the Share servers confirm button and subscription selection bar, matched snackbar and routing change-bar colours to the active theme, prefilled the saved Proxy login, titled share dialogs by content, unwrapped prose in open-source notices, formatted JSON editors in monospace without escaped slashes, highlighted destructive confirmation buttons in red, fixed row spacing, input dialog labels, DNS baseline alignment, clipped Russian and narrow-screen labels, and refined Russian settings wording.
- Android: localized raw connection, recovery, geofile, approval-risk and shortcut labels, aligned Troubleshooting's Reset connection confirmation and routing profile wording, prevented provider link and DNS host fields from clipping, made long settings choice dialogs scrollable, added loading, failure and empty states for routing cards, server lists and the route table, and added accessibility roles and expand state on clickable rows.
- iPhone: every page has the same grey background with white groups; Home, Subscriptions and a few pages under
  them were white while Routing and Settings were grey, and the licence texts and the two JSON editors had the
  system's own background.
- iOS: stacked the empty-Home import buttons vertically on single lines; restored red tint on destructive
  list, form and toolbar actions; labeled Connection recovery and showed a disconnected note in
  Troubleshooting Traffic; formatted server Security values (`None`, `TLS`, `REALITY`) and empty
  network-path Gateways (`None`); shortened Server tests timeout choices to `N s`; added opaque
  backgrounds to partial-height routing sheets; and formatted subscription Updated and Troubleshooting
  Last check as relative "... ago" timestamps.
- iOS: fixed raw and untranslated labels in Routing profile details, System info, Shortcuts, provider links,
  and deep-link dialogs; formatted geofile timestamps; showed "Unavailable" when reading a device ID fails,
  "None" for empty included routes, and "Open Settings" only when camera permission is denied; dropped the
  leading bullet when Home server counts wrap; aligned Routing labels and profile card padding.
- iPhone: shortened and corrected Russian copy across Settings, Backup, Route table, Routing, and Server details, hid the Advanced network routes footer while collapsed, and dimmed the fallback hosts placeholder in Download options.
- macOS: Cmd+W now closes the window (Window › Close); Elarni keeps running in the menu bar and the Dock.
- macOS: closing the window no longer polls the tunnel every second, waking the VPN extension each time; with the window closed it now checks a calm connection every 10 s and updates at once when the connection status changes.
- Android: the connection notification could stay, ongoing, after the VPN service had stopped, for example
  after deleting the connected server. An update built off the main thread could land just after the stop.
- For contributors: the Android test that the tunnel's own network is no network change runs a round
  again when Android itself moved the physical path meanwhile, as CI's API 30 emulators do now and then.
- For contributors: Android emulator tests that still expected the behaviour from before the audit fixes
  now check the new one: a share confirms in its dialog, a save whose key is gone reports
  `storage_locked`, the Quick Settings tile names the server only while it is listened to, Android 11's
  notification has no Disconnect, and System info and Route table load without marking the app busy.
- Security and supply-chain alerts: updated `Vendor/libXray` to `github.com/pion/dtls/v3` `v3.1.14`
  (clearing `CVE-2026-135389` and `CVE-2026-135390`), aligned all Go vendor module manifests on Go
  1.27.4 with `golang.org/x/crypto` `v0.60.0`, `golang.org/x/net` `v0.63.0`, `golang.org/x/text`
  `v0.44.0`, and `github.com/klauspost/compress` `v1.20.2`, replaced yanked `pin-project-lite`
  `0.2.17` with `0.2.19` in `Cargo.lock`, and sanitized response headers in
  `macos/Checks/SubscriptionFixture.py` against HTTP response splitting.
- Android: update feed checks now run through the core (`checkUpdate`) instead of the subscription
  fetcher, using the core's strict `X.Y.Z` version comparison and HTTPS/private-address rules;
  permanent update download refusals (`update_*` and `approval_required`) are now returned as
  refusals instead of being masked into generic errors, so a refused release keeps its release-page
  link and is no longer re-downloaded every hour.
- Routing explain (`elarni-domain`, iOS, Android): inverted `geoip:` rules (`!geoip:ru`, `geoip:!ru`)
  now label the underlying country or list as "Not <name>" instead of raw text, `routingCheck`
  strips a trailing IDNA full stop (`。`, `．`, `｡`), `routingDescribe` reports `kind` on `ext:` /
  `ext-ip:` rules, and `routingOverview` reports `plain` using Xray's case-sensitive prefixes.
- Xray-core runtime and transports: bounded TLS/dispatcher sniffer caching to 64 KiB even on a
  single oversized batch while preserving FIFO overflow and data-with-EOF reads; failed closed when
  `disableSystemRoot` or custom roots fail to load, isolated persistent per-policy session caches
  (disabling resumption for pinned or alternate-name profiles), and enforced uTLS version and TLS 1.2
  cipher-suite policies post-handshake without altering browser ClientHello fingerprints; rejected
  VMess `AuthenticatedLength` on both outbound and inbound paths and returned `ErrNonceExhausted`
  without panicking on invalid/exhausted AEAD nonces; fixed HTTPUpgrade buffered reader
  slicing/concurrency, WebSocket early-data single-flight writes and pre-dial deadlines, VLESS
  `testpre` context/shutdown deadlocks, VLESS encryption padding overflow, `geodata.FilterIPs` index
  mismatches, loopback hop overflow, SS-2022 UDP pre-auth purity, FinalMask/FakeDNS/Freedom/REALITY
  bounds and cleanup (dropping oversized custom UDP mask packets cleanly), `sendThrough` CIDR
  validation, SRV/TXT resolver/error handling, and monotonic flight-recorder GC CPU timing.
- `libXray`: scoped opened-connection reset/cut passes (including multi-pass desktop settling) to an
  active `TunnelGeneration` (aborting with nil `outside` on mid-pass stop, restart, or per-app gate
  reload) and eliminated `keptOpened` map races and Linux executable basename spoofing.
- ShadowQUIC: enforced strict JLS authentication across 1-RTT, 0-RTT early data, and `request_reply`
  transitions; pre-bound Go's loopback UDP socket before SOCKS5 `UDP ASSOCIATE` with peer-port
  filtering on both sides; bounded iOS QUIC transport memory, atomic per-frame UDP stream budgets
  held through delivery, shared per-message nested `SDecode` budgets, derived/configurable QUIC
  connect timeout, and generation-checked RAII context-ID claim cleanup without dropping overflow
  prelude datagrams.
- iOS and macOS: require local device authentication on iOS AppIntents (`ConnectionControlIntent`,
  `ConnectIntent`, `DisconnectIntent`, `ToggleConnectionIntent`) and require user confirmation for
  external `elarni://connect`, `open`, and `toggle` URLs while keeping authenticated AppIntents
  direct; publish iOS live connection state with boot-session UUID and monotonic heartbeat leases in
  the App Group so widgets and Control Center read shared state without `loadAllFromPreferences()`
  and expire stale sessions to "Status unavailable" after an unclean provider exit or reboot.
- iOS and macOS: protect tunnel DNS and FakeDNS prefixes from user `excludedRoutes`, omit IPv6
  tunnel settings and `2001:2::1` when IPv6 is unrouted, and reject plans with no reachable DNS
  resolver; exclude App Group `Logs/`, `Diagnostics/`, `Routing/Assets/`, and `Routing/Revisions/`
  from backups while reconciling missing geofiles back to pending after restore and regenerating
  missing Keychain inbound credentials (`errSecItemNotFound`) without clobbering locked Keychains;
  preserve empty `DomesticDNSDomains` in `RoutingDraft.composed()`, stream bounded file imports,
  scope QR caches to view state, serialize and generation-fence macOS `moveOpenedConnections()`
  across teardown, add backoff and incremental persistence to iOS expiry reminders, harden ICMP and
  network probe cancellation, and remove unused iOS ATS exceptions and legacy macOS plist copy.
- Android: route external `ACTION_SEND` text and stream imports behind the confirmation dialog;
  harden lock-screen controls by gating Quick Settings tile taps behind `unlockAndRun`, scrubbing
  the cached server name on lock and stop-listening transitions, honoring `connectsWithoutApp()` for
  Local-Proxy tiles, requiring authentication on API 31+ notification Disconnect actions, omitting
  the direct notification Disconnect action on API 30, and rejecting direct `DISCONNECT` service
  intents while a secure keyguard is locked.
- Android: hand off contended `BroadcastReceiver` `goAsync()` work to durable
  `BroadcastWorkJobService` (`JobScheduler`) jobs before finishing `PendingResult` (keeping the
  post-update reconnect marker intact until connect handoff completes); stage update APKs in
  `filesDir/update`, scope cached update state to the configured feed URL, and treat missing staged
  APKs as re-downloadable; mark copied device IDs and shared configs sensitive, mask
  `externalControlKey` behind a Show/Hide toggle with reference-counted `FLAG_SECURE`, prefer the
  active physical or VPN underlay Wi-Fi network over secondary Dual-STA callbacks while
  re-evaluating on default-network changes, guard malformed subscription URLs and `replaceNodeConfig`
  refusals, and release the Camera2 preview `Surface` when `QRScanner` tears down.
- Untrusted client profiles, share-link conversion, and raw core startup/probe/reload now reject
  duplicate JSON object keys at the token layer before struct merging, disable and reject `xdrive`
  and unsafe `finalmask` transports (`realm`, `xicmp`, `xdns`, UDP `header-custom`, and `noise`
  scripts), require valid RFC 9460 static Base64 `echConfigList` payloads (rejecting dynamic
  resolver URIs), track `echSockopt.dialerProxy` across dependency and per-app chaining checks, and
  enforce cross-platform parity on `customSockopt`, `sockopt.interface`, `tproxy`,
  `useSystemHosts`, external geodata, Unix sockets, and explicit WireGuard `noKernelTun: true`.
- Observatory and burst observatory configurations now reject untrusted direct `connectivity`
  checks, non-`HEAD`/`GET` methods, non-public probe URLs, non-client outbound selectors, excessive
  sampling/overflowing intervals, and nil-request or sub-10s probe loops across Go and Rust.
- Provider profile compilation now binds remote plain-IP DNS, IP-literal DoH (including forwarded
  MX/TXT port-53 lookups), and DoH bootstrap queries directly to the effective proxy or balancer
  in first-match order before provider `DIRECT`/`MATCH,DIRECT` rules while preserving inherited
  provider DNS.
- Hardened Xray config and share/Clash import-export parsers: rejected IPv4-mapped IPv6
  `sendThrough` CIDRs, bounded REALITY `spiderX`/`spiderY`, VLESS `testseed`/`testpre`, XDNS
  workers/congestion, and `Int32Range` values, removed `os.Setenv` mutation for Hysteria debug
  flags, enforced Clash `DOMAIN-KEYWORD` prefixes, whole-AST YAML node/section/overflow caps, and
  in-loop import limits, stripped brackets on IPv6 DoH bootstrap hosts, cleaned failed members from
  `elarniRuleSets`, and preserved custom routing/DNS sections when exporting multi-outbound
  profiles.
- Windows and Linux updater: stage Windows updates inside a protected admin-only `.updates`
  directory (`SYSTEM`/`Administrators` DACL, no `BUILTIN\Users` access), resolve source paths
  strictly relative to retained non-reparse directory handles (`NtCreateFile` on Windows,
  `O_DIRECTORY|O_NOFOLLOW` + `openat(..., O_NONBLOCK)` on Linux) while impersonating the verified
  calling process token on both service and UAC paths, preserve staged packages on `elevation_denied`
  and transient fetch errors, serialize silent startup install admission with Connect, route update
  feed checks through the active local proxy listener across redirects with bounded total deadlines,
  and match `--hidden` entries in `linux/install-desktop`.
- Windows WFP, guard ownership, and `ElarniVPN` service: scope WFP program permit filters to
  `SYSTEM` and elevated `Administrators` via `FWPM_CONDITION_ALE_USER_ID`, place guard coordination
  files inside an admin-only `.guard` subdirectory with bounded lock waits, treat unreadable or
  corrupt fallback guard owner markers as indeterminate and retain them until cleanup succeeds,
  propagate guard marker write errors before committing WFP transactions, dispatch service clients
  on a bounded worker pool with per-SID VPN and global update caps (omitting `PROCESS_TERMINATE`
  from update handles, propagating `vpn_service_busy` without UAC fallback, and binding limiter
  rollbacks to per-reservation tokens), cancel connection-move passes on tunnel stop, and ignore
  `ELARNI_DIAGNOSTICS_DIR` when running elevated.
- Desktop app, system proxy, and Linux runner: ignore `WM_COPYDATA` when headless and require
  localized confirmation for external connect links; bypass the 30 s proxy-restore throttle on
  explicit teardown, bound hung Linux proxy subprocesses, persist per-backend GNOME/KDE restore and
  reload progress across partial failures, and run VPN teardown in `DesktopProxy.dispose`
  independently of a hung proxy-release queue; fix Wi-Fi busy handling, hidden-node backup
  restoration, empty/nested `dialerProxy` checks, editor mounted/busy guards, `UseChunkFiles` string
  serialization, domain FFI disposal, geodata 64-bit varint bounds, headless Linux sleep/route
  watchers, and cancellable Linux application listing.
- For contributors: fixed CI, check-selection, and packaging verification bugs —
  `scripts/check-changed` no longer drops `CMakeLists.txt`, `windows/*_LICENSE.txt`, packaged Linux
  docs, root `LICENSE`/`NOTICE`/`THIRD_PARTY_NOTICES`, or non-test helpers under `test/` as quiet
  docs, and maps Apple localization edits to `flutter` and `native/` edits to `ios`;
  `scripts/package-source` packages only `git ls-files --cached` tracked files and blocks private
  key/secret material repo-wide; `scripts/check-android` keeps isolated reruns for `FLAKY` diagnosis
  without turning suite failures green and emits shard counts only after execution;
  `scripts/check_report.py` no longer hangs when a surviving grandchild holds stdout open;
  `scripts/check-ios` sets Xcode test timeouts and verifies `ElarniTests`/`ElarniUITests` target
  membership; and `scripts/build-android-native` checks exported symbols without silently falling
  back on missing tools.
- iOS: automatic recovery now builds the replacement plan first and recovers a kill-switch-protected
  tunnel (`Include all networks`) via live in-provider switch instead of disconnecting and dropping
  On Demand, while keeping full restart recovery for wedged providers when the kill switch is off.
- macOS: explicit Disconnect and Repair now treat pre-stop provider IPC as bounded best-effort so an
  unresponsive or rejected packet tunnel extension can no longer block disabling On Demand and stopping
  the tunnel.
- macOS and iOS: Repair now enumerates and removes all Elarni VPN configurations (recovering from
  duplicate `NETunnelProviderManager` profiles) and verifies none remain; iOS preserves an active
  manager and blocks creating a third profile while duplicates exist, and macOS invalidates a
  cached `.invalid` VPN manager on reload.
- macOS: ICMP ping refuses while connected with `Include all networks` enabled instead of tearing
  down the kill switch; intentional restarts for ICMP and settings edits invalidate in-flight
  automation and clear stale `coreFailover` across `providerRestartDepth`, rescheduling afterward;
  newly chosen occupied listener ports and oversized (> 64 KiB) tunnel plans (including override
  failover members) are rejected before stopping or saving.
- iOS: policy-only settings edits (On Demand, untrusted Wi-Fi rules, and monitoring toggle) update
  preferences and On-Demand rules without disconnecting an active VPN.
- Apple packet tunnel provider: path-restart yield tracking records yields per monotonic restart
  ID, switch cancellation resets per session epoch and retires matched pre-admission cancels into
  the finished FIFO without saturating, cleanup cancels pending path settle timers and clears stale
  plan digest and compiled manifest caches (while keeping manifests cached across live switches),
  and native JSON compilation releases temporary Foundation objects promptly via `autoreleasepool`.
- Untrusted profiles and elevated tunnel configurations now reject Xray Lua `script` fields across
  both Go and Rust validators, and the elevated desktop tunnel validator now rejects top-level and
  VLESS `reverse` fields.
- Windows: the elevated helper installer now opens the live mapped executable image once via
  `K32GetMappedFileNameW` (`FILE_SHARE_READ`) and verifies its NTFS file identity (volume serial
  and file index), hashing and copying from that single handle to prevent portable-bundle
  rename-and-replace TOCTOU without failing on 8.3 short-name paths.
- Linux: root physical probes (`probe.sock` / `--linux-probe`) now reject privileged loopback ports
  (`< 1024`), direct-exit primary outbounds (`freedom`), and mismatched proxy targets, strip
  `observatory`/`burstObservatory` and unreferenced secondary outbounds while forcing traffic to
  the primary proxy, and inject child-private ephemeral credentials so same-UID processes cannot
  reuse a marked probe listener.
- macOS and iOS: `libXray.Invoke` and `CGoInvoke` now recover panics on the calling goroutine and
  return a structured `internal_error` response instead of aborting the host process.
- Subscription fetches without a proxy no longer send `.local` or single-label LAN hostnames to
  the public DNS-over-TLS fallback (`1.1.1.1:853`) when FakeDNS returns a placeholder.
- Linux: cancelling or quitting while a replacement tunnel is starting no longer strands the
  previous kill-switch network; when releasing (`Block traffic without VPN` off), both networks
  are cleaned up, and when keeping the kill switch, only the half-started replacement is cleaned
  up so the previous record stays single-owner (leaving both on disk for Repair only if cleanup
  itself fails). If a replacement tunnel starts cleanly but removing the previous network fails,
  the healthy new kill switch stays intact instead of being torn down.
- Windows and Linux: quitting while `runVPN` or `reloadVPN` is in flight with `Block traffic
  without VPN` enabled now waits briefly for the reply to send `stopVPN {release: true}` over the
  live session. If a hung in-flight session had to be reaped, quit attempts a non-interactive
  fallback `clearVPNGuard` within the shared quit release budget (clearing silently via the
  installed Windows VPN service or root on Linux without popping a consent prompt; when
  interactive consent is required, the app still exits cleanly and Repair clears the guard on the
  next launch). The desktop quit `close()` deadline is raised to 15 s (exceeding the 10 s helper
  exit grace) while keeping the 8 s `beforeQuit` timeout separate.
- Windows and Linux: a failed `runVPN` before installing a guard (such as `vpn_guard_busy` or
  `elevation_denied`) no longer marks the kill-switch guard as kept or held, and sleep-triggered
  disconnects serialize through `_disconnecting` without overwriting post-wake status back to
  `sleeping`.
- Windows: `sendVPNStart` now bounds both pipe writes (15 s) and startup replies (95 s) with
  awake-time deadlines, and physical route and DNS enumeration exclude both the active TUN
  adapter by its `InterfaceLUID` (even if renamed) and any `elarni-` capture adapter.
- Android: external `elarni://connect`, `open`, and `toggle` links now ask for confirmation before
  connecting, `com.elarni.OPEN_CONNECT` requires Elarni's own internal token (falling back to
  confirmation for pre-upgrade widgets or untrusted callers), and Connect validates storage and
  server selection before calling `VpnService.prepare` so an invalid selection never displaces
  another active VPN.
- Android: custom `excludedRoutes` (such as `fc00::/7` or `198.18.0.0/15`) can no longer carve
  tunnel DNS or FakeDNS ranges out of VPN routes; Android Lockdown ("Block connections without
  VPN") also rebuilds local discovery routes when per-app routing is off (reporting per-app notices
  only when per-app splits changed); and cold-start sticky service restarts in Local-Proxy mode no
  longer abort with `vpn_revoked` beside another VPN.
- Android: fixed wake-from-sleep reconnect stalling in `failed`/`retrying` when auto-reconnect and
  failover are off, serialized `ElarniVpnService.finish()` on the Main Thread with originating
  `startId` ownership, isolated 32-worker connection-critical DNS lookups from bulk server probes,
  propagated only real coroutine cancellation in background ticks, handled `keptAfter`/`ResourceReview`
  and service cleanup on terminal restart failures (reporting exhausted retry failures once),
  deferred `automation.stop()` in `apply()` until persistence succeeds, persisted managed lists and
  retired old routing assets after restarts, preserved `storage_locked` in `EncryptedStore.save()`,
  and cleared only snapshot-bound resource approvals on Connect while keeping subscription approvals
  open.
- Scoped split-DNS forwarding in the core now keys cached upstreams by both routing state and
  resolver address, tracks per-query ID expiry so dropped UDP answers do not pin entries busy, and
  retires evicted upstreams gracefully when the 4-entry pool is full so in-flight answers drain
  instead of dropping or silently falling back to the default public resolver. All platforms.
- HTTP/2 outbound proxy connections are now isolated per outbound client instead of shared across
  a process-wide map, evict broken connections on connection-level `CONNECT` errors (preserving
  healthy connections across per-stream `RST_STREAM` errors), retire cleanly on network path
  changes and client close, and close the socket when TLS negotiates an unsupported ALPN protocol.
  All platforms.
- Core transport and lifecycle hardening: XHTTP HTTP/1.1 upload connections close the underlying
  socket on terminal write failure when idle; mux worker selection returns the swapped available
  worker and propagates system dialer features; ShadowQUIC bounds `locate` and `keepsServer`
  lookups to a client-owned cancellable context so `Close()` does not stall; TUN full-cone UDP
  re-checks stale confirmation state under lock before evicting a confirmed flow; retired gRPC and
  XHTTP/3 clients and pending HTTP/3 dials are tracked and closed on core stop; and Android's
  process DNS installer uses one immutable wrapper resolver to eliminate `DefaultResolver` data
  races while preserving post-swap singleflight isolation. All platforms.
- Packet bridge and ShadowQUIC native safety: `ipstack` validates TCP `ACK` flags and sequence
  bounds before mutating duplicate-ACK or in-flight retransmit state, handles piggybacked
  `DATA+FIN` and simultaneous close in `FIN_WAIT_1`, and bounds per-flow UDP queues to 64
  tail-dropping datagrams while `tun2proxy` grows UDP relay buffers dynamically instead of
  reserving 64 KiB per flow; `elarni-packet-bridge` wraps all C FFI entry points in
  `catch_unwind`, enforces `mtu <= max_packet_bytes`, and uses atomic transitions in `stop_bridge`
  to preserve sticky `Failed` state; and ShadowQUIC synchronizes dynamic-load symbol reads,
  closes failed `dlopen` handles, and drops the stop signal before runtime shutdown on startup
  error. All platforms.
- Server names from a provider lose control characters and text-direction overrides, and line
  breaks and tabs in them become spaces. A server without a name, or with one over 256 characters, is named
  after its protocol, transport and security ("VLESS · tcp · reality") on every platform, instead
  of "Profile 1", its bare protocol or the overlong name; such a name no longer changes when the
  provider reorders its list. macOS and iOS no longer replace a name that contains other invisible
  formatting characters, such as those inside some emoji.
- macOS and iOS: a server whose saved settings went missing from the Keychain no longer stops its
  subscription from refreshing; the refresh keeps the server and saves its settings again.
- macOS: manual subscription refreshes and imports now report device-limit, device-registration,
  unsupported-feed, oversized-feed and invalid-URL errors accurately instead of a generic operation
  failure.
- A routing profile with FakeDNS, Android, Windows and Linux, traffic that leaves outside the
  tunnel: when an app sent UDP from one socket to a name and to another port of the same host, by
  a second name or by the host's address, the answer from that port reached the app as coming
  from the first name's address, which the app had not sent to there, so it dropped the answer (a
  STUN or media server that serves several names on one address). Each answer now comes from the
  address the app sent to at that port.
- iPhone and Mac (default backend): a UDP datagram that reached an app's socket from another
  port or another host than the one the app sent to was delivered as coming from the address the
  app sent to. A peer-to-peer app could not tell its peer from its server, and a datagram from
  anyone who reached the socket's public port passed as the server's. It now arrives from the
  sender the proxy reports. DNS answers and replies for a FakeDNS address keep the address the app
  used.
- iPhone and Mac (default backend): everything an app sends from one UDP socket now leaves from
  one port, as on the other platforms. Each destination of a socket had a port of its own, so
  the port a STUN server reported was not the one a peer saw, and peer-to-peer connections
  (calls, games, screen sharing) failed or fell back to a relay. Destinations that the rules
  route to another outbound or block (whether by name or by IP) still keep their own route.
- DNS, all platforms: a lookup that is not for an address (SRV, TXT, MX and others) went to the
  default resolver also for a name that the DNS settings give a resolver of its own (the resolver
  for domestic domains, or a server with `domains` in the profile's own DNS section). Where only
  that resolver knows the name, the lookup failed while the address lookups worked: a TeamSpeak
  server joined by a name whose `_ts3._udp` record its own resolver holds was not found. Such a
  lookup now goes to the name's resolver, like the address lookups; every other name keeps the
  default resolver.
- Linux, per-app routing: on a computer with no IPv4 default route (IPv6 only, or only routes to
  some networks) the connections opened before Elarni started were moved into the tunnel too,
  instead of keeping their network as everywhere else. Elarni took the missing route for a strict
  reverse-path filter; it now reads the filter of the interfaces the computer's IPv4 routes use.
- Linux: a program that sends its DNS lookups from one socket kept asking the network's resolver
  after Connect, past the tunnel (also after a firewall service reloaded, or another VPN's device
  went away), and after a reconnect or Disconnect it got no answers until it stopped asking for 30
  seconds. Elarni now clears the system's record of these lookups whenever the redirect changes,
  and blocks a lookup that still kept its old path instead of letting it out.
- For contributors: tests that picked a free port and opened it later, the Linux supervisor tests,
  two timing races in `scripts/check-linux-vpn`, and the stale path-loss step and busy-probe race
  in `scripts/check-headless` no longer fail under load (found in a stress run of the suites).
- On Windows the app list of Per-app routing comes without waiting for the apps' icons, which
  follow it, the rows on screen first. On a PC with about 180 programs, Windows took 1.6 s to send
  the list and now takes about 0.6 s; in the same test the first nine rows' icons took 0.05-0.1 s
  more. Elarni keeps up to 8 MB of the icons it has read until it quits.
- "Add to list" in Recent connections asks for the one program's rule instead of reading the
  whole app list again. On Windows, while the list was still loading, it saved the program's
  path of that one version, which an update replaces.
- A subscription served as a plain file (GitHub, a CDN) can set its title, update interval,
  traffic and expiry, support link and announcement with `#profile-title:`-style lines in the feed
  itself; a header of the same name still wins.
- **The app showed the tunnel connected after its network interface was gone**, and nothing went
  through it, on Android, Windows, Linux and with the Xray TUN backend on macOS and iOS: when the
  system deleted or revoked the interface, or Windows' Wintun ring broke, the core stopped reading
  it but still reported itself running. It now reports itself stopped, so the app restarts or ends
  the tunnel as for a core that stopped, and shows the log line that says why; on macOS and iOS
  the core is also stopped then, so its local proxies no longer answer while the app shows the
  failure.
- iPhone and Mac: when the packet bridge stops on its own, the tunnel reports the failure at once and
  both apps restart the tunnel in full (at most twice in ten minutes, with Recovery on or off, and
  during interrupted server switches; when the kill switch is on, the tunnel stays blocking until
  you reconnect) instead of pausing Recovery; before, the tunnel could show Connected with no
  traffic passing, and network changes retried every minute in vain. Incoming packets also no longer
  wait behind outgoing ones while the outgoing queue is full.
- macOS: the window and `elarni-cli` no longer wait up to 15 seconds for the connection state while
  connection recovery measures a server that does not answer. Reading the state, the servers, the
  settings, the logs and the diagnostics used to wait for the whole background check; they now wait
  only for a command that is running, such as Connect or a change of server. The check also stops
  measuring a server at its first failed sample, as on Windows, Linux and iPhone, instead of taking
  all three, 5 seconds each.
- macOS: a switch to another server that fails, by hand or by connection recovery, no longer ends
  with the VPN disconnected. While the app put the previous server back, any request to it, such as
  the window's own state read, was taken for a switch that a crash had interrupted: the app stopped
  the tunnel and remembered a Disconnect. Such a request now waits until the previous server is back.
- Android: **System info** and **Route table** open at once while a refresh, a Connect or a
  recovery check is running. They used to show "Loading…" until it ended, up to a minute.
- **Android: the speed on Home and on the widget stood still while Elarni checked servers**,
  switched to another one after a failure or ran a server test, for up to a minute. It now keeps
  updating every 2 seconds meanwhile.
- The desktop rules editor showed "Connect directly" for what no rule takes when a profile did not
  set it, while the core sends that traffic through the server; it now shows Use proxy.
- On the desktop, updating or deleting a subscription did not reload the routing profiles, so a
  profile the update brought, changed or dropped showed as before until Elarni restarted.
- On macOS, a downloaded list of a routing profile that failed to download was not reported in the
  profile's details. On the desktop, after a failed Refresh routing data or another failed routing
  change, the profile showed its state from before until the profiles were read again.
- A backup server's own address for its server name (the hosts of its Xray profile) no longer
  answers other apps' lookups of that name while the selected server runs: a backup from another
  subscription that named its server after, say, a bank's site could send those apps to its own
  address. The backup still connects to that address itself.
- Geodata selectors in DNS `hosts` keys and mixed-case `geoip:`/`geosite:`/`ext:` prefixes are
  now kept when reducing geofiles and checked when sharing geofiles with backup rule sets; on
  Apple, a backup whose rules name an external geodata selector (`ext:`/`ext-ip:`/`ext-site:`/`ext-domain:`)
  no longer shares reduced geofiles.
- Core failover and backup rule sets:
  - On macOS and iOS, backups with differing untagged provider DNS now compile as rule sets instead
    of being dropped on the shared-only path, newly materialized rule sets are charged against the
    platform rule-model memory budget (leaving truly shared-rule backups uncharged), and the
    8-backup limit is applied in the user's configured order across shared and ruled backups.
  - Expiring failover probes now cancel and close their underlying physical outbound socket without
    sharing HTTP/2 proxy connections with application traffic, so stalled handshakes cannot leak
    sockets/goroutines or reset live HTTP/2 streams.
  - Geofiles fetched independently from the same URL are shared across different asset revisions
    only when their downloaded source SHA-256 digests match (Desktop, Android, Apple).
  - Backup DNS host-mapping lookups now resolve against the selected routing assets, isolate
    matcher failures to the affected backup instead of aborting primary startup (Desktop, Android,
    Apple), skip failed backup DNS sections during desktop restart pre-resolution, and preserve
    each Android backup's own server owner/IP preference in a shared rule set.
  - Standby backup DNS views no longer cause incoming queries from a local listener sharing a
    standby nameserver tag to bypass the active DNS policy.
  - Backup rule-set compilation now preserves DNS aliases and blocked answers (`#3`) on shared-route
    backups, compares full effective DNS-host views (IPs, aliases, blocked answers, and pattern
    keys) before reusing physical helper outbounds or deduplicating servers, and checks geodata
    references inside DNS outbound rules when geofiles differ.
- iPhone: when the phone wakes after sleeping 10 minutes or more on the same Wi-Fi, Elarni has the
  core check its pooled connections at once, as on a Mac, so those that died during the sleep no
  longer wait for up to two minutes of failed checks.
- Android: starting or stopping the VPN no longer counts as a network change, which made each start
  check the server once more and stop subscription downloads in progress.
- Android 12+: while a VPN is the default network, the core now follows Android's own choice of
  underlying network (including a Wi-Fi network you chose to stay on without internet validation,
  or Android's Wi-Fi avoidance) instead of always preferring validated mobile data.
- After a network change (Wi-Fi to mobile data, a cable unplugged) a call or game over UDP comes
  back in about a second instead of two minutes, and a download that the change cut ends with an
  error at once instead of hanging for minutes or looking finished. Connections that still work on
  a network that stays up are kept; those on a network that stopped answering end within about
  6 seconds.
- Hysteria2 and TUIC: connections opened in the seconds between losing one network and getting the
  next (Wi-Fi to mobile data) failed at once; they now wait and go through once the new network is
  up, as ShadowQUIC's did. Connections that were open already moved to the new network before.
- Hysteria2, TUIC and XHTTP over HTTP/3: a connection now lives through the seconds without any
  network (Wi-Fi gone, mobile data not up yet) and goes on with the next network, instead of being
  closed with every download and call on it. One whose network is up but no longer reaches the
  server still ends within about 5 seconds, also after a later network change, and new connections
  no longer wait on it.
- Hysteria2 and TUIC: fewer connection attempts in a row to a server that does not answer. Each new
  connection in an app tried the server again at once, and some networks block an address that
  gets many attempts in a short time. After a failed attempt the next one now waits 0.5 s, then 1,
  2, 4 and 8 s; connections opened meanwhile use the connection from before a network change if it
  still works, else wait for that attempt. A working connection or a network change starts over at
  once.
- Windows (VPN mode): when the network adapter in use goes away (Wi-Fi off, cable unplugged),
  Hysteria2, TUIC, XHTTP over HTTP/3 and WireGuard connections move to the adapter that now has the
  network instead of sending into the lost one until they time out, and a direct UDP flow (a call,
  a game) starts again on the new adapter with its next packet. A connection on an adapter that
  still works stays where it is.
- Windows and Linux: the connection now notices a new router or a new address on the same Wi-Fi or
  cable, and a network that dropped and came back within a second, also with the system proxy
  instead of the VPN; it used to notice only a move to another adapter, and with the system proxy
  nothing at all. A check that failed while the network changed no longer counts toward restarting
  the connection, so a network change cannot restart a working one, while a server that stopped
  still does.
- VLESS, Trojan and other TCP connections, and XHTTP over HTTP/2, now wait through the seconds
  without any network and go on when the same network comes back, instead of being ended in the
  gap. On Windows, Linux and Android, a connection that a network change left dead behind the same
  address (a router that restarted, a provider that switched its public address) ends within
  seconds instead of minutes; a working one is never cut, even when its server is slow to read.
- ShadowQUIC: a network change that moved the way to the server (another adapter, a new server
  address, IPv4 to IPv6) restarted the client and cut every download and call on it. Connections
  that still work now go on until they end, while new ones go through a client on the new path;
  on Windows, connections whose adapter no longer reaches the server end at once.
- Android: with per-app routing set to only apps that are not installed, the app's own ShadowQUIC
  connection to the server could enter its own VPN. It now always goes outside it, as the app's
  other connections do.
- A WireGuard or AmneziaWG server whose connection could not move to a new network at once comes
  back with the next network change, and calls, games and downloads already going through it
  continue. Before, they stayed dead until an app opened a new connection.
- Windows (VPN mode): on a network change, a working WireGuard or AmneziaWG tunnel keeps its
  socket on the current adapter while that adapter still routes the server instead of rebinding
  onto a newly preferred adapter.
- Android: going from Wi-Fi to mobile data no longer restarts the connection with "Reconnect
  automatically" on, which cut every call, download and game in progress; they now go on over
  mobile data. It restarts only when a server address cannot work on the new network, such as one
  your Wi-Fi's own DNS gave, or when a server that could not be found at connect now can, also with
  that setting off. A transfer stall seen on Wi-Fi no longer counts against the server on mobile data.
- Android: the core's own DNS lookups, such as a server's name, now also ask your network's DNS
  servers, in plain text outside the tunnel, and then 1.1.1.1, so a network that blocks 1.1.1.1 no
  longer makes them fail. While Android's Private DNS is on they ask only the bootstrap server, as
  before. At first any other bootstrap server you set is asked before the network's servers and the
  default 1.1.1.1 after them; from then on the server that answered last is asked first. Home also
  tells you when Android's Private DNS is set to a provider, which sends apps' lookups past Elarni's
  DNS settings and rules.
- The iPhone no longer restarts the connection when it moves between Wi-Fi and mobile data, which
  cut every open connection: those that can go on over the new network are kept. On macOS and the
  iPhone the app now reacts to a new network after 1 second instead of 6.
- Apps that use the system proxy now see a connection that a network change cut as dropped, not as
  finished, so a cut download ends with an error instead of looking complete. With multiplexing on,
  a reply the server reports as failed also ends with an error.
- With mux turned on for a server, new connections after a network change open a new server
  connection instead of waiting on the old one, which the change may have left dead; connections
  already open stay on the old one until they end.

## 0.6.6 - 2026-11-30

### Changed

- A new page, [docs/OTHER_VPNS.md](docs/OTHER_VPNS.md), says what to expect when Elarni runs
  beside Tailscale, WireGuard, OpenVPN or a company VPN on Windows and Linux: what works with a
  split tunnel, the two cases that cannot work (the kill switch, two VPNs that take all traffic)
  and the known delays.
- Elarni has a website, <https://elarni.app>. The README links it, shows the desktop and Android
  apps in one screenshot, says in its first line what Elarni is, and names the platforms that have
  a published build.
- The app list of desktop per-app routing shows one group at a time, with a tab and a count for
  each: **Apps**, the installed apps, which it opens on; **Running**, programs that run but are not
  installed apps; and on Windows **Services**. It used to mix them in one A to Z list, with every
  running Windows service among the apps. A search looks in every group and shows the first one
  with a match. On Windows an installed app that is running is listed under its Start menu name.
- For contributors: the Supply chain checks run on a pull request only when it changes the locked
  dependencies, the Go version or the Gradle wrapper, and daily on `main` instead of weekly. A
  newly published advisory used to fail every open pull request, whatever it changed.
- For contributors: a CI job that finds the Linux container in use by a manual
  `scripts/check-linux-container` run waits for it to end, up to 45 minutes, instead of failing
  within seconds. Such a failed job could only be rerun together with its whole workflow run. It
  also waits the moment Docker takes to remove the ended container, and removes an ended one that
  is still there after 5 seconds.
- For contributors: under a memory cap below 12 GB, as in the Linux CI container (8 GB),
  `scripts/check-changed` starts the desktop flow (`scripts/check-windows`) only once the Flutter,
  Go race, Rust and lint checks have ended. Run beside them, its test shards filled the 8 GB and
  the kernel killed a Go race test. Under a cap below 8 GB (`ELARNI_LINUX_MEMORY`) the flow also
  runs fewer shards, one per GB above 2.
- For contributors: an Android acceptance run (`scripts/check-android`) no longer fails for a
  test that failed in its suite and passed when rerun alone. The test is still reported as
  `FLAKY`, the CI run's summary names it, and `scripts/flaky-report` ranks it. A test that fails
  again, a crash or a suite that ran too few tests fails the run as before.
- For contributors: `main` does not repeat the Android emulator acceptance (about 20 minutes on
  the one Linux runner) for files that already passed it in a manually started run of the
  branch. The runner keeps a record per tree.
- For contributors: the Swift checks run in the macOS 26 job beside the iPhone build instead of
  in the macOS 15 checks job, which took 18 minutes and ended every pull request's run last. Each
  macOS job now takes about 12 minutes, and no check was dropped.
- For contributors: a pull request that changes only one platform's own folder (`android/`,
  `ios/`, `macos/`, `windows/`, `linux/`) runs only the CI jobs it can affect, so an Android or
  iPhone change no longer waits for the Windows VM. `main` still runs every job.
- For contributors: `python scripts/ci-wait` no longer waits for days on a run whose runner is
  down. When a job stays queued for a self-hosted runner that is offline, it names the job and
  the runner and stops with exit code 3. It also no longer reports a run as not finished when
  GitHub fails to answer one request: it goes on waiting.
- For contributors: the Windows CI job frees disk space on its VM before it builds
  (`scripts/free-runner-disk`). With less than 8 GB free it removes old temporary files, Go
  build cache entries unused for 2 days and the Rust incremental caches, and only then the Rust
  build outputs. The VM's disk had filled up and failed the job.
- For contributors: the Windows CI VM gets a 96 GB disk instead of 64 GB and the same CPU weight as
  the Linux CI container instead of a quarter of it. While the Linux job loaded the server, a 1 ms
  sleep in the VM took 4.5-7 ms, and that is when the Windows timing tests failed.

### Fixed

- **A routing profile with FakeDNS: a peer-to-peer call or stream could not connect** (a TeamSpeak
  screen stream, a WebRTC call, a game that finds its peers through STUN servers) on Android,
  Windows and Linux since 0.6.4, also for an app routed outside the tunnel. An app that sent UDP
  from one socket to several names got a flow for each name, and so an outbound socket and a
  public port for each: every STUN server reported another port, and the app's peers were sent to
  from yet another. The names that the rules send the same way share the socket's flow and its one
  port again: the first is handled as before, each further one is looked up by the profile's DNS,
  and its answers still reach the app from the address the app sent to. A name that the rules
  block or send another way keeps a flow of its own, with its own route.
- Windows, Linux: Elarni says when another VPN cannot work beside it. With the kill switch on,
  nothing gets through another VPN's adapter (Tailscale, WireGuard, OpenVPN, a company client),
  and beside a second VPN that also takes all traffic, sites or that VPN's network stop opening;
  both programs kept showing "connected". In VPN mode a notice now names the other VPN and what
  to change, once while the cause lasts. A VPN that is started later is noticed within a minute.
- Windows, Linux: in System proxy mode the names of another VPN's network open. Beside Tailscale
  or a company VPN, a name such as `git.corp.internal` got "503 Service Unavailable" in the
  browser: the request went to Elarni's server, which cannot look that name up. The names that
  Windows and systemd-resolved hold for another VPN's network (its name rules and DNS suffix, a
  device's search and routing domains) and the addresses 100.64.0.0/10 now stay direct, and the
  list follows a VPN that comes or goes within 30 seconds.
- Linux: the names of another VPN's network resolve while Elarni is connected. Beside Tailscale,
  WireGuard or OpenVPN with a split tunnel, a company name such as `git.corp.internal` failed,
  because every lookup on port 53 was redirected into Elarni's tunnel. A lookup that leaves
  through another VPN's device (WireGuard, TUN or TAP, IPsec) is now left to that VPN. With
  Block traffic without VPN nothing changes: there nothing leaves outside the tunnel.
- Linux: lookups through systemd-resolved, which most desktop programs use, go through the
  tunnel. Its own questions to the network's DNS server were let past the tunnel, so the
  provider saw every name. This holds while systemd-resolved uses neither DNS over TLS nor
  strict DNSSEC validation; with either, its lookups leave directly as before.
- Windows: the names of another VPN's network resolve while Elarni is connected. Beside
  Tailscale, WireGuard or OpenVPN with a split tunnel, a company name such as
  `git.corp.internal` failed after 12 seconds, because the DNS leak guard blocked port 53 on
  every adapter but Elarni's. The guard now lets a lookup leave through another VPN's adapter:
  one that is up, is not a network card, has an address and holds no default route. With
  Block traffic without VPN nothing changes: there nothing leaves outside the tunnel.
- Windows and Linux: with the Kill switch on, traffic no longer leaves outside the tunnel while
  Elarni starts again after an update, after the app or the Linux service was killed, or after
  the service was restarted. Every start cleared the block the earlier run had left before its
  own tunnel was up: for 0.75 to 3.6 seconds apps reached the network directly. The block now
  stays until the saved connection is back (the window shows "Traffic blocked until you
  reconnect" meanwhile, with Reconnect and Lift block), and a server given by name connects under
  it with the addresses its last connection used. A start with no connection to return to clears
  a leftover block as before.
- **Per-app routing: the more specific rule wins.** A program listed inside a listed folder
  took the folder's target unless its own target had been set first, so in Bypass a program
  listed inside a folder set to Block was blocked. A `children:` rule set to Block also blocked
  its app when the app was listed on its own with Direct, and macOS, which takes the targets in
  another order, could route one profile differently. Now a named app (on Windows also a
  Microsoft Store app's package folder, which beats `WWAHost.exe`) or a program beats a
  folder, a deeper folder beats the folder around it, and the program itself beats the rule of
  what started it, however it is spelled, whatever the order of the list and of setting
  targets. See "When two rules match one program" in `docs/PER_APP_ROUTING.md`.
- **Per-app routing: more changes apply without a restart.** On Windows and Linux, giving an
  app that had a server another one, taking an app's server away while a later app in the list
  had one, switching **Include programs it starts** on an app with a server, or changing a local
  proxy's port restarted the tunnel and cut every app's connections (9.7 s on Ubuntu), because
  the servers and proxies the apps use were numbered in the list's order. They are now named
  after their settings without their passwords and keys, so these changes go to the running
  tunnel like other per-app changes.
- **Desktop: a per-app rule through a link matches the program.** Windows, macOS and Linux
  report a program at the path its links lead to, so a rule through Scoop's `current` folder,
  Homebrew's `/opt/homebrew/bin/node`, `/usr/bin/python3` on Linux or a Snap's `current`
  matched nothing: in Bypass the app went through the VPN, in Only listed it went direct. Such a
  rule now also matches where the link leads, and follows the link within 15 s when an update
  points it elsewhere; the link is asked about again in the background, so no connection waits
  for the disk. A rule whose path names no build, such as `/usr/bin/python3`, matches only the
  program its link leads to (`python3.12`), not `python3.11` beside it. On Windows a link on the
  rule's path that leads off the local fixed drives is not opened. The rule check counts those
  programs, says a link that leads nowhere is not found, and marks a macOS command such as
  `/usr/bin/git`, which runs the tool inside Xcode, and a link to a launcher such as Snap's
  `/snap/bin/firefox`, which leads to `snap`, as a launcher.
- **Desktop: a per-app rule no longer takes another user's or another year's folder.** A number
  that ends a folder's name was read as a build number, so a rule for
  `C:\Users\student-2024\tools\app.exe` also took the same program of the user `student-2025`.
  A user's home folder (`/home/<name>`, `/Users/<name>`, `C:\Users\<name>`) is now never read as
  a build, whatever its digits, and elsewhere a year from 1900 to 2099 after `-`, `.` or `_` is
  part of the name. The trade: a real build number in that range, such as `app-2024`, is read as
  a year too, so the rule takes another such folder only once its own is gone, and then any
  folder of the same shape, not only the next year's.
- **Linux: an AppImage rule keeps matching after the app updates itself.** An update renames the
  image, `App-1.2.0.AppImage` to `App-1.3.0.AppImage`, and the rule the app list saved matched
  nothing: in Bypass the app went through the VPN, in Only listed it went direct. The rule now
  follows a new version number at once, and another renamed image (`App-5` to `App-6`) once its
  own file is gone, as a path rule does; the app list shows the renamed image as the app already
  listed. **Follow updates** shows on such a rule: switched off, it keeps to that one image.
- **Windows: a per-app rule for WSL says that it catches none of WSL's traffic.** Linux programs
  in WSL send their traffic as no Windows program, so a rule for `wsl.exe`, `wslhost.exe`,
  `wslrelay.exe`, the `vmmem` and `vmmemWSL` processes, WSL's `bash.exe` or a distribution's
  launcher (`ubuntu.exe`, `debian.exe` and the like) matched nothing, without a word. The editor
  now says so on such a rule, after what it finds about the path (one that is gone is still not
  found), and points to the Unidentified traffic row, which routes that traffic.
- **Windows and Linux: a per-app change while connected also moves the connections already
  open.** An app set to Block, or moved from Direct to a server, kept what it had open on the
  old route until it was restarted. Its open connections are now closed and it reconnects by
  the new rule, also when the change turns per-app routing on (an app set to Block in the new
  mode); the connections of apps whose target did not change stay open.
- **Linux: Connect with per-app routing on no longer cuts other apps' open connections.** In
  "Only selected apps" mode an app that is not listed, or one set to Direct, lost the TCP
  connections it had open before Connect (a call, a download, an SSH session); Windows kept
  them. Linux now keeps them on the network they were opened on, as Windows does, and closes only
  those of the apps the tunnel takes, which reconnect through it; a session that came in to a
  service on this computer stays open for those apps too. A connection whose app Elarni cannot
  find, or that it could not close, still moves into the tunnel, and so do UDP flows. On a
  kernel that does not let Elarni close another program's connection, or with the reverse-path
  filter in strict mode (`rp_filter` 1), where a kept connection would get no answers, Connect
  closes them as before.
- **A listed app that connects directly keeps IPv6 in DNS answers.** With the IP type
  "Automatic", Elarni's DNS leaves public IPv6 addresses out of its answers while the server
  has no IPv6. It did so also for an app that per-app routing sends direct, so such an app lost
  the IPv6 its own network could reach. An app that a per-app rule sends direct (Bypass, or the
  target Direct) and that asks DNS itself now keeps those addresses. An app listed with another
  server or a local proxy still gets answers without them, unless Elarni found IPv6 working
  through that target: Elarni cannot tell whether it has IPv6. Queries the system resolver
  makes for apps are judged by normal routing as before.
- **Per-app routing: a local proxy listed with its own port as its target no longer loops.**
  Every connection the proxy opened was sent back to it, about 700 a second, until something ran
  out. Its connections, and those of the worker processes it starts from the same program, now
  follow the rule for apps that are not listed, and the log says so. Other processes of the same
  program, such as other scripts run by the same Python, keep the app's rule.
- Windows and Linux name the local proxy port that cannot be used, and why: Windows refuses ports
  in the ranges Hyper-V, WSL or Docker reserve, which can include the default ports, and ports
  another program holds. Connect, saved connections that start with Elarni, Troubleshoot
  connection and the log now say which port, that closing the program that uses it helps, and
  where to change it, instead of only that a port is unavailable. Each port is said once while
  recovery retries it, also after your own Connect said it. In System proxy mode with Block
  without VPN, a Connect that fails for another reason after a port failure keeps the block: the
  system proxy was given back and apps went direct.
- Desktop per-app routing keeps an app's target when two spellings of its rule become one. On
  Windows, where rules ignore letter case, a pasted routing profile that listed `Browser.exe` and
  `browser.exe` kept the first and dropped a Block written for the second, so in "Bypass selected"
  the app went direct; "Edit executable rules", "Choose app file" and a suggested rule dropped
  such a target too. A copied routing profile also loads back now: up to 2 MB is read, where 256
  long rules with their targets passed 512 KB and were refused. Android's "Load into draft" reads
  per-app profiles of up to 2 MB too.
- **The desktop per-app editor says why it does not take a list, next to the list.** Save, Update
  draft and a pasted routing profile check a local proxy against the ports Elarni listens on and
  name the app whose proxy is on one of them: with SOCKS moved to 1080, Save refused a proxy on
  10890, while one on the new port passed the editor and was refused afterwards. A list over 256
  rules is said when it grows past the limit and for as long as it stays there, and the rule
  checks shown stay, where they vanished without a word; a file choice the system refused says
  which files can be added; and a save that was refused, also one made before the settings were
  read, says why in the editor, once, instead of "The operation failed. Try again" there and a
  second message over the page. The proxy dialog says that an HTTP proxy carries no UDP, and on
  Windows and Linux Export diagnostics keeps the codes of missing routing data and of a missing
  per-app server instead of "operation failed".
- Import, Quit and an update that restarts the app no longer lose unsaved per-app routing edits on
  the desktop. They save the list first, as leaving the page does; a list that cannot be saved
  stops them and keeps the page open with the reason, the window is shown when a Quit from the
  tray or menu bar is stopped, and the update waits for Install or Restart. An import opened Home,
  and a quit or an update ended the app, and the edits were gone without a word. On Linux, closing
  the window after such a stopped Quit hides it to the tray again instead of quitting. A save that
  does not finish, as with a core that does not answer, does not hold up a Quit on Windows and
  Linux, and on macOS log out, restart and shut down quit without asking the page.
- The desktop per-app editor keeps up while its lists change. It waits up to a minute for an app
  list that Windows is still reading instead of calling it unavailable, checks the rules again
  after a check failed, keeps the names of apps added from a file or a connection when the app
  list arrives, and an open Details shows a check that ends and holds its switches during a save.
  A removed app, also one taken off in Edit executable rules, no longer gets its old target back
  when it is added again; an active mode without an app is said at once and for as long as it is
  so; and Details of Unidentified traffic no longer shows help meant for programs.
- On Windows, Linux and macOS, deleting or hiding a server that per-app routing sends an app
  through, or deleting its subscription, no longer breaks Connect. Every later Connect failed
  with "uses a server that no longer exists" and did not say which app; the confirmation now
  names those apps, and they follow your routing rules from then on. A delete that is refused
  says why in words about the delete (the selected server stays, another operation runs, or
  another action stopped it), where it only said "Delete failed." or "Hide failed.". If the apps
  cannot be given their server back after a failed delete, the message names them.
- On Windows and Linux, the message for a per-app server that no longer exists names the app,
  and a subscription refresh that removes such a server says so also when you are not
  connected. A per-app server whose address cannot be found when the tunnel starts is now
  reported: the tunnel starts, but that app has no network.
- A notice that arrives while connecting or switching servers, such as one for a domain list
  that is not downloaded yet, is no longer cleared when the connection is up.
- On Windows, Linux and macOS, restoring a backup made on another device keeps an app's per-app
  server target when the backup has the same server. The target kept this device's old server
  ID, and every Connect failed with "uses a server that no longer exists". An app whose server the
  backup does not have, or has only among hidden servers, follows the routing rules, and the
  message after the restore names it; on Windows and Linux, only while Per-app routing is on.
- On desktop, saving Per-app routing in System proxy or Local proxy only mode, or with Xray TUN
  off on macOS, no longer switches the whole connection to System-wide VPN without a word. A
  connected tunnel restarted as a VPN, which on Windows needs the elevated helper. The editor
  now says that per-app routing works only in System-wide VPN mode (on macOS, with Xray TUN on);
  what you save there starts to apply when you switch to it, as after leaving it; a save whose
  mode could not be kept for that says it did not complete. Recent connections no longer ask to
  turn per-app routing on and save there, which would name no app.
- On Windows, Recent connections in Per-app routing no longer offer "Add to list" for a shared
  Windows service host (`svchost.exe`) whose service is not named. The rule it added was the
  host's path, which took every Windows service; the row now says to add the service itself
  from Add apps. A host named after its one service still adds that service. Add apps lists such
  a host only by its services, and a row that a saved rule for the host's program takes says the
  same. A program named `svchost.exe` outside the Windows folder is added like any other.
- Desktop per-app routing names the server or local proxy that an app's saved target sent a
  connection through in Recent connections, where it said only "Through a server", also for a
  program that a listed app started under its "children:" rule. A connection routed before its
  app's target last changed keeps the plain wording, as the list does not know where the earlier
  target sent it. Servers of one name show their subscription in the target menu, then their
  protocol and their place when those repeat too, where they were the same choice twice. The
  editor says when Included or Excluded routes keep addresses outside the VPN, where Block,
  server and local proxy targets do not act; with Block traffic without VPN or Include all
  networks the VPN takes every address.
- **Android: Per-app routing opens when its list names an app twice.** A list that repeated an
  app not installed on the phone, from "Load into draft" or an app listed twice and uninstalled
  later, closed Elarni each time the editor opened. Each app is now listed once, a saved list
  with repeats opens without them, and one tap unticks an app. "Use package list" keeps the apps
  ticked since the editor opened. It refuses more than 256 apps, or a line that is not a package
  name or names Elarni itself, and says which line, instead of taking a list that saving then
  refused; "Load into draft" says the same of a profile and replaces the text typed in the
  package field. Saved settings whose list held only Elarni itself open with per-app routing off.
  Search ignores a trailing space, and when the installed apps cannot be read, the listed ones
  are no longer called unavailable.
- **Android: An app's SDK sandbox and second copy follow the app's per-app rule.** An app's SDK
  sandbox, and a copy made by the phone's app cloner (dual apps) when it enters the VPN with the
  app, matched none of the app's rules: with the app blocked the copy was not, with the app on
  another server the copy used the main one, and with Only listed apps it went direct. Recent
  connections called it "UID 99910285". Both now take the app's rule and its name. Whether a
  cloned copy enters the VPN depends on the phone; this was not checked on a phone with dual
  apps. An app that shares its user ID, and so its rule, with other apps names them in its row,
  listed or not, and a listed one whose rule takes another listed app's target names that
  target instead of offering its own. The editor says, also with nothing listed, that apps in a
  work profile or Private Space are outside this VPN.
- **Android: Only listed apps keeps the other apps out when no listed app is installed.** After
  the only listed app was uninstalled while connected, every app on the phone entered the VPN
  and went direct through it, while Home said Connected. Now no other app enters, the connection
  stays up, Home says that none of the chosen apps is installed, and the app takes its route as
  soon as it is installed again. Recovery and automatic server switching restart that connection
  instead of stopping at the message, a Ping test set to ICMP uses the TCP check while only
  Elarni is in the VPN, and a restart that fails no longer keeps that VPN up without its core.
- **Android: Per-app routing follows "Block connections without VPN" within seconds, both ways.**
  Turned on while connected, the setting cut the apps per-app routing kept out of the VPN off the
  network for up to 30 seconds; turned off, they stayed in the VPN until the next reconnect. Neither
  was said. Elarni now builds the tunnel again within a few seconds of either switch and says what
  changed: with the setting on, those apps pass through Elarni, which sends them directly. A
  Bypass list that keeps no app out is left as it is, and the message that the setting is on goes
  away on Disconnect.
- **Android: An app routed through a server that is deleted, hidden or gone is named.** Deleting
  or hiding a server that Per-app routing sent an app through, or deleting its subscription, left
  the app's target pointing at nothing, and every Connect then failed with a message that named
  no app. The confirmation now names those apps, and they follow the routing rules afterwards. A
  refresh you start that takes such a server says so, Connect's message names the app, and an app
  that is listed but not installed keeps its target picker. A target for a server that is gone
  or hidden is refused when saved. Restoring a backup from another device keeps an app's target on
  the same server; an app whose server the backup lacks or hides follows the routing rules, and the
  message after the restore names it. Each such message counts the apps and names them as they
  were then, and Troubleshooting's recent issues keep those names. A tunnel restart for another
  network, an app installed or removed, or a server that stopped answering that fails this way
  keeps the connection up, which Home showed as Failed. Following "Block connections without
  VPN" when an app's server is gone says Failed once instead of trying again every 2 seconds, and
  tries again after the next change. Deleting or hiding such a server restarts the tunnel only
  when the tunnel used it.
- **Android: Per-app routing says why it refuses a change, and no longer turns System VPN on.**
  Turning System VPN off with per-app routing on, moving Elarni's SOCKS or HTTP port onto an
  app's local proxy, or saving a mode without apps all said "Select installed Android apps and a
  valid routing mode"; each now says what to change. Saving per-app routing while System VPN was
  off turned it on without a word: the editor now says to turn it on in Settings › Connection
  and saves only Off. Leaving the editor with such a change (Back, a tab or the back arrow) asks
  whether to turn System VPN on and save, discard the change or keep editing. "Load into draft"
  checks a proxy against your own ports, not the default ones. A refused change's message still
  shows once, but no longer stays in Troubleshooting after the next action that works, while a
  real failure stays there. Servers of one name show their subscription in the target menu, then
  their protocol and address, then their place, and Recent connections names an app's own server
  or local proxy the same way instead of "Through a server".
- **Android: Per-app routing lists the installed apps during a subscription update.** Opened while
  a subscription updated, it said "Loading app list…" until the update ended, and while it read
  the apps, Connect and Stop waited for it. The list now loads at once, and Connect and Stop no
  longer wait for it; Recent connections and the presets wait for the list.
- macOS: a settings change no longer cuts the connection when an app in Per-app routing uses a
  server that no longer exists; it is refused and the tunnel runs on. A change made while the
  tunnel reconnects after a network change now restarts it on the new settings instead of being
  left for the next Connect, and the old settings come back if it does not connect on them. A
  change made while the tunnel connects is refused with a message to wait until it connects or
  to disconnect first; one made while it disconnects is refused until it has stopped. A change of
  On Demand or of Connect on untrusted Wi-Fi in either state is still saved, and no longer fails
  on a port the tunnel holds.
- macOS: a subscription refresh that removes both the selected server and a server an app in
  Per-app routing is routed through no longer disconnects. The connection keeps its old
  settings, the replacement server is selected, and a notice says to choose another server for
  that app. Deleting the subscription of the server the connection still runs on then
  disconnects first, as deleting the selected server's subscription does.
- macOS: the message for an app in Per-app routing whose server no longer exists can name the
  app: Connect and a refused settings change now report every such app's rule. A server that
  still exists but cannot be an app's target, or a catalog that cannot be read, is no longer
  reported as one that no longer exists.
- A server that connects through another server, chosen as an app's target in Per-app routing,
  is refused with a message that says so and to choose another server for that app, on every
  platform, before the connection is touched. Windows, Linux and Android called it an unusable
  profile, and on macOS the tunnel failed to start without saying why. On Windows, Linux and
  macOS the message names those apps.
- For contributors: the path-change burst tests of Hysteria, gRPC and TUIC
  (`TestBurstOfPathChangesRetiresOnceMore`) no longer fail on a runner whose timers run late.
  They sent ten signals over 90% of one check whatever the time taken, and a signal sent after
  the check rightly started a third pass; the burst now ends by the clock, as WireGuard's does.
- For contributors: the required "checks passed" check no longer passes when GitHub cancelled a
  job it found no runner for. It now reads each job's own result, because GitHub reports such a
  job matrix as passed.
- For contributors: two Android emulator tests no longer fail by timing. "Disconnect before the
  service starts" waited for the VPN notification to go and then read it again, while Android
  shows that notification for about a millisecond at a moment of its own; it now waits for one
  state, the service gone and no notification. The Wi-Fi tests join the emulator's network by
  name after airplane mode instead of waiting for Android to do it (Android 11 held back for
  minutes).
- For contributors: a TUIC emulator test that fails now says when its request began and how far
  it got, and `check-android` prints the TUIC peer's whole log, with times. The reply that came
  back empty six times in CI is not explained yet.
- For contributors: the DNS test "an empty AAAA answer ends a parallel lookup" no longer fails
  the race check (it did in two of nine Linux runs on 2026-11-26). The delay before a UDP query
  is sent again was a package variable that tests changed and restored while a query of the
  finished lookup was still being sent; it now belongs to each name server.
- For contributors: the TUIC test "stalled downloads leave the connection usable" no longer fails on a
  slow runner (four Windows runs from 2026-11-18 to 11-26, each with "a fresh download got 348920
  bytes"). It waited one second for twelve stalled downloads to fill and then gave a fresh one five
  seconds for a megabyte; when the link was slow, the twelve were still filling and took most of it.
  The test now waits until the server has sent all the stalled downloads may hold, and stops when
  the server sends nothing for ten seconds.
- macOS: per-app routing finds the app that owns a connection on a link-local IPv6 address
  (`fe80::…%en0`, as devices on the local network use). It missed every such TCP connection and
  every UDP socket bound to such an address, because macOS keeps the interface number inside the
  address, and routed them as an unknown app. The core's list of open TCP connections also gave
  such an address with that number in it (`fe80:1::1` for `fe80::1`).
- The DTLS library that the core's STUN code brings along is updated to pion/dtls 3.1.13
  (GHSA-7c2r-jhm9-43vf, a DTLS peer could pass for another). Elarni does not use it for DTLS:
  the core only reads and writes STUN messages, so no connection was exposed. All platforms.

## 0.6.5 - 2026-11-26

### Added

- **Windows and Linux: start at login hidden in the tray.** Under "Launch app at login", "Start
  hidden in the tray" starts Elarni at login with only its tray icon; the tray icon, opening
  Elarni again or a link shows the window. On Linux, when no tray has shown the icon within
  20 seconds of the login, the window starts minimized instead.
- **Linux: a server keeps answering incoming connections while the VPN is on.** With the new
  `answerInbound` setting (`elarni-cli settings`, off by default), a connection that reaches the
  machine from outside (SSH, a web server, a published container port) is answered through the
  network it came from instead of the tunnel, and sessions opened before the tunnel keep working.
  A UDP service is answered outside only when it replies from the address the request reached
  (bound to that address, or per packet as dnsmasq and unbound do with interface binding). Under
  the kill switch the machine's own services answer; ports forwarded to containers stay blocked.
  What the machine opens itself, and its answers to what came in through the tunnel, still go
  through the VPN. `linux/HEADLESS.md` has the command.

### Fixed

- **Windows: "Block traffic without VPN" now also holds WSL2, Hyper-V and Mobile Hotspot traffic.**
  What this PC passed on for them left outside the VPN for a few seconds while Elarni switched
  servers or after the tunnel was lost; it is now dropped until the tunnel is back.
- **Hysteria2, TUIC and XHTTP over HTTP/3 servers given by name try the name's other
  addresses.** When the first address did not answer, for example an IPv6 address on a network
  without IPv6, the connection waited for it until the time ran out. Now the next of up to four
  addresses starts when one fails or after 2 seconds, while the earlier ones keep waiting, and
  the first that answers is used and tried first next time, until the network changes.
- **Linux: the AppImage starts on Debian 13, Fedora, Arch and openSUSE.** It stopped at once
  on systems without the ayatana tray libraries or GStreamer. The AppImage now carries the
  tray libraries (their source code is a
  separate download of each release), and without GStreamer only scanning QR codes with a
  camera is unavailable. The AppImage and the portable archive need glibc 2.34 or newer.
- **A server whose network cuts transfers off no longer looks healthy.** Some hosting networks
  stop each connection after its first 16 KB or so: the quick server checks passed while pages
  never loaded. Elarni now also downloads about 100 KB through the connected server after
  connecting, every 15 minutes while you use it or after a download stalled, and when it stops
  passing traffic. When two
  such downloads in a row stall, the app shows "Connected, but this server's network cuts
  transfers off", and automatic recovery and "lowest latency" move to another server; a backup
  whose downloads stall is skipped. With no other server to move to, recovery reconnects the
  stalled one once and then keeps it until a download passes or the network changes.
- **Servers keep favorites, names and the selection when a 3x-ui panel rotates REALITY
  values.** A refresh in which the panel changed a server's remark (the traffic left) together
  with its REALITY short ID or SNI made every server new: favorites, renamed and hidden servers,
  the automation list and the selected server were lost. Such a server is now found again by
  its address, credentials and keys, on every platform; a server the panel lists more than once
  is told apart by a name of its own, otherwise by its place in the previous list.
- **A provider's messages are no longer servers.** Some providers put the traffic left, a device
  limit or "Package Ended" into the name of a line that points nowhere (a local or documentation
  address, a public DNS resolver, port 0 or 1). From a subscription's own public address these
  lines now show as "Provider: ..." under the subscription's name instead of as servers that
  fail every test, and a subscription that sends only such lines is added without an error and
  shows just those lines. Every platform applies the same rule, including Android for addresses
  with `_` in the host name.
- **Android: "Connect after device restart" waits for the network.** A server given by name
  was looked up once as the phone started, often before Wi-Fi or mobile data worked; the
  start failed and, with "Reconnect automatically" off, the phone stayed without VPN. A start
  at boot or by Always-on VPN that fails because the name has no answer or no network is up
  now tries again after 2, 4, 8 and 16 s, then every 30 s and at once when a network comes,
  for 2 minutes. Other failures, such as a refused setting, still end the start at once.
- **Android: per-app routing on Xiaomi (HyperOS, MIUI) and Honor phones.** Their systems show
  an app no other installed apps until their own permission allows it, so the list said "No
  other installed apps." Elarni now declares that permission, so its app settings can allow
  it. While it is denied, the list says so with a button to those settings, also when the
  system still shows some of its own apps, and the list is read again on return.
- **Android: no crash where Android has no file picker or settings screen.** Opening or saving
  a file on a device without a document picker (some TV boxes), and opening Android's VPN,
  location or app settings, the share sheet or the VPN permission dialog where the system has
  none, closed the app. Elarni now says that the device has no app or screen for it.
- **Android: a Keystore that fails for a moment offers Retry before a reset.** Any failure to
  decrypt the saved data read as damaged data, and the offered reset deletes the
  subscriptions. A failing Keystore now keeps the data and offers **Retry**, which opens it
  again and then makes the connection the failure stopped: at boot, by Always-on VPN, or one
  Android ended along with the app. For a fault that does not clear, Troubleshooting keeps
  **Reset Elarni** below Retry. A file that does not match its key, or a key Android removed,
  offers the reset as before.
- **REALITY with a randomized fingerprint could not connect on about half of the app starts.**
  The randomized hello carried the post-quantum key share that REALITY servers since Xray 26.9.8
  require only half the time; it now takes the hello that "random" picks, which always has it.
  With `randomizednoalpn` that hello carries no ALPN, and the log names the hello once.
- **The "Firefox" fingerprint failed with "invalid server key share" against servers that pick
  the P-256 key exchange**; uTLS now keeps a key for each share the hello offers.
- **AmneziaWG no longer loses a handshake retry or a keepalive timer change.** It moves to
  amneziawg-go v3.1.20261116, and a profile that names Jmin without Jmax still connects: it now
  imports, also with junk packets (Jc above 0), and is stored with Jmax equal to Jmin.
  WireGuard and AmneziaWG take gVisor's fix for TCP connections that retried a busy connection
  without yielding the processor.
- **The tunnel could stop carrying traffic after one read error of its network adapter**, while
  the app still showed it connected. Elarni reads on after such an error and stops reading only
  when the tunnel stops or its adapter is gone. An error that repeats is logged once a minute,
  with how many times it came.
- **WireGuard could keep a CPU core busy while its socket kept failing.** It now waits longer
  after each error, up to a second, instead of retrying at once. An error that only reports a
  packet the server did not take, as while it is briefly down, does not delay its next answer.
- **Hysteria2 uses the upload speed you set, as the official client does.** Brutal congestion
  control starts whenever the up speed is set, capped by the server's limit if it has one; it
  needed a server limit too. "100 mbps" now means 100,000,000 bits per second, not 104,857,600.
  For server operators: a Hysteria2 inbound of this core without `brutalUp` now sends to each
  client with Brutal at the download speed that client asks for, with no limit, as official
  Hysteria does without `ignoreClientBandwidth`; set `brutalUp` to cap it, or
  `"congestion": "bbr"` to keep BBR.
- **A Hysteria2, MASQUE, XDRIVE or HTTP/3 XHTTP server, or an XDNS resolver over DNS over
  HTTP/3, chained through another one could freeze when a connection closed.** The socket under
  it is closed first now, so the close no longer waits for the outer connection to end. A failed
  XDNS connection over HTTP/3 no longer leaves its socket open.
- **An XHTTP `scMaxEachPostBytes` of 0 or less, such as `"0-1000000"`, crashed the core** at
  the first connection. The profile is refused with an error that names the setting.
- **Mux uses its configured concurrency again (8 by default).** Every outbound had been raised
  to 128 connections per mux; only XDRIVE, which needs it, still is.
- **Server tests left a connection open for every server that accepted but stalled in TLS.**
  The test's own timeout now ends the TLS handshake and the wait for an answer too.
- **XDNS with a TCP resolver did not work**: its queries went out without the length that DNS
  over TCP needs. The resolver now sends and answers them on a pool of connections; a query left
  without an answer gives its connection up after 5 s.
- **DNS answers over TCP could arrive broken when several were sent at once**, and an answer read
  while the DNS cache was cleaned could lose its addresses.
- **Connections of a stopped tunnel no longer run on in the background**: stopping the tunnel
  cancels the connections it handed to the core.
- **Ranges in profiles now include their upper end.** Fragment, noise, padding and XHTTP size
  ranges never took their largest value, so "1-2" was always 1.
- **A Hysteria2, TUIC, XHTTP/3, MASQUE, XDRIVE or DNS over HTTP/3 connection no longer closes
  over one packet it could not send.** A full send buffer, frequent on Mac and iPhone, closed any
  of these but TUIC, and a moment without a network, route or local address while the device
  moved between Wi-Fi and mobile data closed all of them, so every app on them reconnected. Such
  a packet is now resent like a lost one. When sends keep failing for 5 seconds, the connection
  closes as before, so apps reconnect instead of waiting for the idle timeout; a connection
  attempt to a server the device has no route to (an IPv6 address without IPv6) still fails at
  once. All platforms.
- **A long-lived Hysteria2, TUIC, XHTTP/3, MASQUE or XDRIVE connection no longer runs out of
  streams.** A stream
  that either side stopped while an app was still sending on it never gave its slot back, so
  after many such streams (a video or download closed mid-transfer) the connection refused new
  ones with "too many open streams". All platforms.
- **Servers with a long certificate chain or a post-quantum key exchange connect over
  Hysteria2, TUIC, XHTTP/3, MASQUE, XDRIVE and DNS over HTTP/3.** A server's first handshake reply larger than 16 KiB failed the
  connection with CRYPTO_BUFFER_EXCEEDED. All platforms.
- **A UDP packet over Hysteria2, TUIC or MASQUE is no longer delivered twice on a path that
  reorders packets.** After more than 64 gaps in what had arrived, a late copy of an old packet was taken
  as new. All platforms.
- **Hysteria2, TUIC, XHTTP/3, XDRIVE and DNS over HTTP/3 connect on networks that do not take
  1,280-byte packets** (some tunnels and mobile networks): the connection attempt ran into its
  timeout and now falls back to 1,200-byte packets. On these connections and MASQUE, game and
  call traffic no longer delays flow-control updates and resent data, UDP packets are no longer
  dropped while lost data is resent, and sending no longer pauses when the send buffer frees up
  at the wrong moment. TUIC with BBR takes SagerNet's changes to how periods with nothing to
  send reach BBR. All platforms.
- **WireGuard drops a malformed IPv6 packet instead of passing on part of it**: a packet whose
  length field was near 65,535 bytes went to the tunnel cut short. A handshake reply that
  arrived twice at once while a new handshake started could also set up keys of the old
  handshake. All platforms.
- **A DNS resolver running on the computer works in VPN mode.** On Windows the DNS guard blocked
  every lookup to port 53 that did not go through the tunnel, including lookups to 127.0.0.1
  and ::1, so apps that used a local resolver (dnscrypt-proxy, Acrylic, AdGuard Home) got no
  answers. On Linux such lookups went to Elarni's DNS instead of the resolver. Lookups to
  loopback now reach the resolver. Its own plain lookups to its upstream servers still go
  through the tunnel (Linux) or are blocked (Windows), as are lookups to the router or another
  resolver on the local network. On Linux, systemd-resolved (127.0.0.53, 127.0.0.54) is still
  answered by Elarni, because its own lookups would leave outside the tunnel.
- **Linux: the VPN puts its firewall rules back when another program removes them.** A program
  that ran `nft flush ruleset` removed Elarni's DNS redirect and kill switch rules, so DNS
  lookups went around the tunnel until the next Connect. Elarni checks once a second, also for a
  flushed table or a removed chain, puts the rules back and logs it. If it cannot put them back,
  it logs why and the VPN disconnects.
- **Windows: a Wintun failure says what went wrong.** When the Windows network driver (Wintun)
  could not be loaded or could not create its network adapter, Elarni showed a generic
  connection failure and switched to backup servers, which failed the same way. The message now
  names the driver, says that antivirus software or a device installation policy can cause this,
  and suggests reinstalling Elarni or using System proxy mode; no backup server is tried. The
  diagnostics export keeps the Windows error code.
- **Not now on an update keeps that version from installing by itself.** With automatic updates
  on, a release you put off with **Not now** was still downloaded and installed at the next
  check or start. Now it waits until you press **Update**. A newer release is offered and
  downloaded as usual.
- **More panel and app links import.** Hysteria2 links with `obfs=salamander` next to a
  FinalMask (`fm`) that says the same, `mports` port hopping and an old `fm` with
  `quicParams.udpHop`; Hysteria2 Gecko without packet sizes (Hysteria's 512 and 1200), in links
  and Clash profiles; Shadowsocks with `plugin=obfs-local;obfs=http` (simple-obfs HTTP mode;
  client-only options such as `fast-open` are left out) and Clash `plugin: obfs`;
  WireGuard links with a `/` before the query, `privatekey`, a UDP `fm` and `ifp=0`, and keys
  written with a bare `+` (also in an `ech` config list); WireGuard configurations with an IPv6
  `Endpoint` written without brackets; TUIC links with `congestion_control=BBR`, `reduce_rtt`
  or `fp`; versioned fingerprints such as `fp=chrome_120` (the browser's preset); mKCP `mtu` and
  `tti`, which a shared link now keeps; VMess QR JSON with `"tls":"reality"`. What still cannot work says why: simple-obfs TLS mode,
  a link whose `obfs` says Salamander and its `fm` Gecko (or the other way round), WireGuard
  noise packets (`ifp`), TUIC `disable_sni=1`, VMess REALITY without a public key.
- **Server names no longer end in `?serverDescription=…`.** 3x-ui appends a server's
  description to its name this way for Happ; Elarni leaves it out in every link and profile
  format.
- **A subscription at a panel's root named in its link, `https://host/#Name`, is added under
  that name** on every platform, instead of failing or importing as an HTTP proxy. An
  `http://` link at a root path stays an HTTP proxy, as before.
- **A subscription encrypted for Happ says so.** A feed that only Happ can decrypt (an
  `Encrypt-Tag` header and `?key=` in its link) failed as an invalid or unsupported feed; the
  message now says it is encrypted for another app and to ask the provider for another link.
- **WireGuard and AmneziaWG carry traffic again right after the device wakes**, instead of
  after about 15 s: after a sleep of a minute or more since the last key exchange, the next
  packet starts a new one. A tunnel that sends nothing does nothing on waking.
  Names with many addresses resolve again in apps that take small DNS answers or ask over TCP,
  a name without an IPv6 address no longer waits for the next DNS server, and on the Mac and
  iPhone a probe to the tunnel's own addresses ends at once instead of hanging until its timeout.
- **iPhone: encryption uses the phone's AES and SHA instructions.** The iPhone core ran
  AES-GCM and SHA-256 without them, costing battery and heat on every connection that uses
  them. In the iPhone simulator, AES-128-GCM went from 146 to 9,115 MB/s and SHA-256 from 458
  to 3,247 MB/s; the phone itself was not measured. A Release build also compiles its packet
  path and ShadowQUIC client with full optimization.
- **Windows: Docker in WSL can create networks while Elarni is connected.** With WSL in mirrored
  networking mode, `docker network create` and `docker compose up` failed with "all predefined
  address pools have been fully subnetted". The tunnel's routes had no next hop, WSL showed them
  to Linux as directly connected networks, and Docker gives no network a subnet inside one. The
  routes now go through an address of the tunnel adapter's own subnet, which routes the same
  traffic and leaves Docker's address pools free.
- **Windows: ShadowQUIC did not connect on a network adapter with IPv6 switched off.** With
  "Internet Protocol Version 6 (TCP/IPv6)" unticked in the adapter's properties, every
  connection through a ShadowQUIC server failed at once, and the log repeated "bind socket to
  interface (IPv6 Unicast) failed ... os error 10022". The client opened its socket for IPv4
  and IPv6 together and Windows refused to bind it to an adapter without IPv6, although the
  server address was IPv4. When the adapter refuses that socket, the client now opens one for
  the server's address family alone. The log still shows the refused IPv6 binding, followed by
  a line saying that the client uses a socket for IPv4 only. Since 0.6.2.
- **A server without IPv6 no longer gets apps' IPv6 traffic through DNS answers.** With the IP
  type "Automatic" (the default for subscription profiles) Elarni's DNS handed apps IPv6
  addresses whatever the server could reach. A server without IPv6 resets such TCP connections
  a round trip later and drops such UDP without a word, so an app with no IPv4 fallback waited
  out its own timeout, 5 s for QUIC. Elarni now finds out whether the server reaches public
  IPv6 (a TLS hello to Cloudflare's and Google's resolvers over IPv6, and over IPv4 to tell a
  missing IPv6 from a tunnel that is down), on the first IPv6 answer, again when the result is
  old, and on Android, the iPhone and the Mac after a change of network. While the server has no
  IPv6, IPv6 answers for names that go through it hold no public address and apps use IPv4;
  names that routing sends elsewhere (direct or to another server), LAN addresses, addresses
  set in hosts, and the IP types "IPv4" and "IPv6" are not affected. This also applies on
  Windows and Linux in TUN mode. Apps that resolve names themselves (DNS over HTTPS in a
  browser) or dial IPv6 addresses directly still reach the server with IPv6.

### Security

- **Two dependencies with published security advisories are updated**: the packet parser of
  the tunnel stack (etherparse 0.20.4, RUSTSEC-2026-0596) and the WebSocket library
  (gorilla/websocket, GO-2026-6278: the mask key now comes from the system's random source).
  No release of the WebSocket library has the fix yet, so Elarni uses the upstream commit that
  has it, with the library's other changes since v1.5.3; among them, a WebSocket inbound
  answers a request that is not a WebSocket upgrade with "426 Upgrade Required" instead of
  "400 Bad Request". All platforms.

## 0.6.4 - 2026-11-23

### Added

- **Desktop: a per-app rule shows what else it matches, and can keep to one version.** A rule
  follows its app through updates, so with two versions in use at once, such as Python 3.12
  and 3.13, one rule takes both. Its row now says "Also matches `Python\3.13\python.exe`"
  while programs run from both, with **Only this version** beside it. **Details** has
  **Follow updates** for a rule that follows, with the paths it matches now: turned off, the
  rule is the one path that is there (`exact:<path>`).

### Changed

- **A quiet connection is kept for 30 minutes instead of 5 on a new installation.** Elarni ended
  a connection with no data for the idle timeout, 300 seconds by default, so an idle SSH
  session dropped and push, mail and messenger connections reconnected every five minutes.
  The default is 1800 seconds; an installation that already saved its settings keeps its value
  (Settings, Advanced, "Connection idle timeout"). On iPhone and Mac a connection without data
  still ends after 10 minutes.
- **Help texts say what a mode does not cover.** System proxy mode: only the apps that follow
  the system proxy go through Elarni; games, calls and other UDP traffic connect directly.
  iPhone kill switch: iOS itself leaves push notifications and iMessage, carrier
  services (Wi-Fi Calling, MMS) and local-network devices (AirPlay, CarPlay) outside the tunnel.
  Mac kill switch: devices on the local network may not be found or reached, and macOS (from
  13.3) leaves push notifications and iMessage outside. Mac "Enforce tunnel routes": an included route that
  contains the local network takes its devices into the tunnel.

### Fixed

- **Telegram stuck on "Connecting" or "Updating", media that never loads.** Telegram disguises
  some connections to its data centers and to MTProto proxies as TLS to an unrelated site.
  Since 0.5.0 Elarni handed the server the site name it saw in such a connection instead of
  the address Telegram dialed, so the server connected to that site and Telegram kept
  retrying. The server now gets the name only when Elarni's DNS gave the app that very address
  for that name, for as long as that answer lives and at least an hour; otherwise it gets the
  address the app dialed. The same rule now guards a direct IPv6 connection that fails and is
  retried over IPv4 by name. So a connection whose first bytes name another host (a disguised
  one, or a request to an app's own HTTP proxy) reaches the address the app dialed. A name that
  did not come through Elarni's DNS is not handed over: an app with its own DNS over HTTPS,
  Android's Private DNS, a program that resolves names itself before it uses the proxy port,
  and for a while any app after Elarni's core process restarts. Behind a server without IPv6 the IPv6
  connections of those fail, as before 0.5.0. All platforms.
- **A site was routed by the addresses of the name in its first bytes, not by where it
  connects.** With the "IP if no domain matched" strategy (Happ's default), a VPN-mode connection
  that matched no rule had that name looked up and the answers tried against the IP lists. A
  connection disguised as TLS to another site (a Telegram proxy with a Russian cover name) then
  took that site's route, for example Direct by `geoip:ru`. The address the app dialed is used
  now and the name is not looked up, which also removes one DNS query per such connection.
- **A domain list now wins over an IP list of another action under "IP if no domain matched".**
  In VPN mode the lists were read in the route order, each action's sites and then its
  addresses, so an address list of an earlier action took a site listed for a later one: a
  Russian service on an address inside a "blocked" range was proxied, and a video cache on a
  Russian address went direct although its site was listed for the proxy. Sites are matched
  first and addresses second, as with FakeDNS and in proxy mode. A connection to a private
  address keeps the written order, and a rule that reads no name (a catch-all, a port or an
  app rule) still waits for the address rules above it. The name is the one in the
  connection's first bytes, so an address list that blocks does not stop a connection that
  names a site listed for another action, as it does not in proxy mode. "As is" and "IP on
  demand" are unchanged.
- **Sites with a long TLS hello missed their domain rule.** A hello with post-quantum keys
  that arrived in three or more pieces was not read, so the connection was routed by address.
  It is waited for within the same 200 ms.
- **HTTP/3 stalled after a pause on a site proxied by name.** A QUIC connection idle for longer
  than the UDP flow (2 minutes) continued in a new flow that carries no name, so it left
  through the route of its address. The flow keeps the name of the connection between the
  same two ports for 10 minutes. Android, Windows, Linux.
- **Proxy mode: a request was routed by the name inside it instead of the host it asked the
  proxy for.** The CONNECT or SOCKS host decides now.
- **Android: no progress line and Cancel at the bottom while subscriptions update.** A line
  with Cancel came up over the last servers on Home and Subscriptions, once for each
  subscription, while the spinner at the top showed the same update. The update now shows
  at the top alone: "Updating subscriptions…" with its Cancel, on Home and on Subscriptions.
  Cancel ends the whole update; it used to end only the download it interrupted and go on to
  the next subscription. While an update runs, Connect waits for it instead of turning into
  Stop. For other operations the line at the bottom has its own background, so the page under
  it no longer shows through.
- **ShadowQUIC: every open connection dropped after 30 seconds of silence.** The client sent no
  keep-alive, so the server connection timed out as soon as nothing was talking, and a quiet SSH
  session or push connection went with it. It now pings the server every 20 seconds, as the
  Hysteria2 and TUIC clients do.
- **AmneziaWG: large transfers hung while small requests worked** with a profile that sets `S4`
  and no `MTU`. The padding in front of every packet did not fit beside a full-size packet;
  the tunnel's default MTU is now 1420 minus `S4`, not below 1280.
- **UDP that only sends was cut every minute** on iPhone, Mac and in proxy mode: a flow was kept
  alive by replies only, so an upload or a log stream with no answers continued from a new
  port each minute.
- **A routing profile with a value in another letter case, or with a DNS type Elarni does not
  have, was refused as invalid.** `RouteOrder`, `DomainStrategy` and the DNS types are read in
  any case (`BLOCK_DIRECT_PROXY`, `doh`), and `udp` means DoU. A side whose DNS type is
  something else (DoT, DoQ, TCP) uses the default resolver of that side, as a profile without
  DNS settings does.
- **A routing profile with FakeDNS: Windows showed "No internet", and names of the local network
  went to the server.** FakeDNS answered every name with an address from 198.18.0.0/15. Windows
  compares the answer for `dns.msftncsi.com` with a fixed address, so it reported no internet and
  Office and Store sign-in failed. The Windows connectivity names, names of the user's own
  machine and LAN (`.lan`, `.local`, `.home.arpa`, `.internal`, a name without a dot, a local
  helper's `localhost.` name) and the carrier's Wi-Fi calling gateway now go to the profile's
  resolver; a name it does not know is "not found", so the system can still ask the LAN.
- **FakeDNS: an app that sends UDP from one socket to several names reached only the first**
  (a STUN check of several servers, a game's region probes) on Android, Windows and Linux. The
  later names' packets were sent to their 198.18.x.x address. Each name is now its own flow.
- **Custom "Included routes" with FakeDNS sent every connection by name outside the tunnel**,
  where nothing answers. A custom list now always carries 198.18.0.0/15 (and `fc00::/18` when
  it routes IPv6), and on Android, iPhone and Mac the tunnel's own DNS address.
- **iPhone, Mac: a server that speaks first no longer hangs now and then.** When the first bytes
  of a connection (the greeting of SSH, SMTP, FTP or a database) arrived together with the local
  proxy's reply, they were dropped and the app waited for a greeting that never came.
- **iPhone, Mac: ping is answered.** A ping through the VPN got no reply, so network tools and
  apps that check the connection with one reported "offline". It is answered by Elarni itself
  for every address, as on Android, Windows and Linux; it still does not measure the remote host.
- **Windows, macOS, Linux: per-app rules follow an app through its updates, whatever
  installed it.** An update moves many apps to a new path, and a rule for the old path stopped
  matching, one installer layout after another: Elarni knew Squirrel apps, Store apps and
  folders of versions, and only for apps picked from the app list. Paths are now compared
  without what names a build, in every rule and every running program: numbers joined by dots
  (`app-1.0.9265`, `Application\131.0.2903.86`, `jdk-21.0.2`), a build number that ends a
  folder's name after a dot, dash or underscore (`Battle.net.15173`), a folder named by a
  build's hash (Roblox, Visual Studio Code), a Store app's package folder, a Snap's revision
  and a Nix store path's hash. A number that is part of a name (`Photoshop 2025`, `jdk-21`,
  `Python312`) is followed another way, so that two products installed side by side, such as
  `Anno 1800` and `Anno 2070`, stay two apps: a rule that names nothing on the disk anymore,
  in any build, matches the program in the folder that replaced its own. Rules saved earlier
  match again without a change, however they were added, and `exact:<path>` names one path as
  it is written. See "Rules and app updates" in
  [docs/PER_APP_ROUTING.md](docs/PER_APP_ROUTING.md).
- **Desktop: the per-app app list shows an app as listed when a rule saved for another
  version of it routes it.** The editor compared the rules' text while routing compared apps,
  so after an update a routed app showed as not listed, ticking it added a second rule that
  the first one overruled, and the saved rule lost the app's name and icon. An app listed with
  the programs it starts showed as not listed too. The core now tells the editor which saved
  rule each app is.
- **Windows: a Microsoft Store app's rule takes the app's processes that run from Windows's
  own folder.** Some Store apps run inside `WWAHost.exe`, and their background tasks inside
  `backgroundTaskHost.exe`; a rule for the app's package did not match them. Windows is now
  asked which package a process runs as, and **Recent connections** names such a process by
  its app, and adds the app's rule, not the host's path.
- **macOS: a rule for an app that macOS runs from a temporary copy matches it.** An app
  opened where it was downloaded, or from its disk image, runs from a folder with a new name
  at each start (App Translocation); its rule, and one saved from **Recent connections**,
  stopped matching.
- **Desktop: a per-app rule that matches running programs is no longer shown as "Not found
  on this computer".** The rule check looked for the exact path on disk while routing
  compared Store apps by package, so a Store app saved by the path of one version, as "Add to
  list" in Recent connections saved ChatGPT, showed the warning after its next update, beside
  "13 programs running". The check now looks for the app as
  routing compares it, reports nothing for a folder it may not list, and no longer warns that
  a rule "names one version". When a program is gone and the same one runs from a sibling
  folder that routing does not follow by itself, the rule is offered that path.
- **Windows: "Add to list" in Recent connections gives a Microsoft Store app the same package
  rule as the app list**, not the path of its current version.

### Security

- **`url` 2.5.9.** 2.5.8 overflowed the stack in `Url::origin()` on nested `blob:` URLs
  (RUSTSEC-2026-0592). Elarni's own code does not call it; the update clears the advisory check.

## 0.6.3 - 2026-11-22

### Added

- **Android and iPhone: a subscription's actions on touch and hold.** Touching and holding a
  subscription on Subscriptions, or its header on Home, opens Refresh, Pin or Unpin, Rename,
  Share and Delete subscription; a local group has no Refresh. A tap acts as before.
- **iPhone: a landscape layout.** With the iPhone on its side, the tabs move to a rail at the
  leading edge and Home shows the connection beside the server list, as Android does.
- **Desktop: search in Settings.** A "Search settings" field sits above the category menu in
  a narrow window and at the top of the category list in a wide one. Typing shows the matching
  settings from every category, grouped by category, as the working controls themselves: a
  setting is found by its label, its help text, the text under it, the heading it stands under
  or its category's name. Clearing the field or choosing a category ends the search.
- **Windows, Linux: the kill switch works in System proxy mode.** It was available only with
  System-wide VPN. With it on in System proxy mode, the computer's proxy setting stays on
  Elarni when the connection stops by itself, fails to start or restarts, so the apps that
  follow the system proxy get no connection instead of a direct one. Reconnecting, disconnecting,
  "Lift block" on Home, turning the kill switch off or quitting gives your own proxy setting
  back. Apps that ignore the system proxy are not covered in this mode, as they were not
  while connected; "Local proxy only" has no kill switch. A port that another program holds is
  never made the system proxy.

### Changed

- **Android: the subscriptions' update time sits at the top of Home.** The line that says when
  the subscriptions were updated is now the first thing on Home, above the connection, where a
  pull shows its spinner. A tap on it still updates them.
- **Home shows every server.** On every platform Home lists the servers by subscription and,
  under it, by country (Android and iPhone had the countries alone), and every subscription
  and country starts open. A group you close stays closed the next time the app starts, until
  you open it. On Windows, macOS and Linux a start therefore tests the servers of every group
  left open, not only the selected country's; on Android and iPhone **Test visible servers**
  tests the servers of the open groups.
- **By country in place of Recent.** The third list on Home is By country: the servers of all
  subscriptions under one header for each country, each with its subscription's name. All
  stays the list a start opens. The Recent list is gone on every platform; **Use last
  successful server** on Android and iPhone and the tooltip of a server's test button on
  desktop still lead to the last connection.
- **Favorites as one list.** The Favorites filter on Home shows the favorite servers of every
  subscription in one list, without subscription and country groups to open. Each server names
  its subscription and shows its country's flag: after its name on desktop and Android, before
  it on iPhone, where every server row has one. On desktop, showing the list tests the servers
  not tested lately.
- **Server rows under a subscription** show the transport and security after the protocol, not
  the subscription's name again. All platforms.
- **Android and iPhone: a compact Home.** Home drops the server search field and the server
  options menu, and its server rows are shorter, so more servers fit on a screen. A
  subscription's server list keeps the search (on Android also the country filter, the sort and
  favorites first); the sort and favorites first are in Settings › General as before.
- Desktop: adding a subscription stays on Home, even when it brings a routing profile; until
  now such an import opened the Routing page.
- **The "Current rules / active tunnel" test type is gone** from Settings › Server tests.
  It tested only the selected server, so with it chosen **Test all** showed a result for one
  server and nothing for the rest, and for that server it measured what **Proxy** measures
  (on Android it only worked while connected). A saved choice of it becomes **Proxy**. The
  connection health check and connection recovery still test the running tunnel. All platforms.
- **Desktop: a narrow window has its pages at the bottom.** Below 700 px the Home,
  Subscriptions, Routing and Settings icons are a bar along the bottom edge, where the phone
  apps have their tabs, instead of a row under the title bar. The back arrow in the title bar
  is gone: every page is one click away. A wider window keeps the sidebar.
- **Desktop: the Subscriptions page is a server table.** The page shows one subscription at
  a time, chosen in a menu that lists each with its server count and state, with Refresh and
  the "…" menu beside it. Under it are the server search, a Favorites filter, the order (the
  one Home uses) and "Test all", then the servers as a table: flag, name, protocol, latency,
  a star and a "…" menu per row. The cards that had to be opened one by one are gone.
  - A row now selects its server, as on Home; the selected one has a mark beside its name.
  - "Check exit" and "Server config" moved from buttons on the row into its "…" menu, which
    also has Rename, Share, Server IP type and Hide or Delete.
  - "Select servers" moved into the subscription's "…" menu, which also has "Details" and
    "Routing profile": both are under the table, and the menu scrolls to them.
  - The page opens on the subscription of the selected server. Home's server list is unchanged.
- **"Block traffic without VPN" is now "Kill switch"** on Windows, Linux, macOS, Android and
  iPhone, in English and Russian. It does what it did; the text under it and the messages that
  name it say "kill switch" too. Android's System info lists it under the same name.
- **Closing the window no longer quits Elarni.** On Windows, and on Linux desktops that show
  tray icons, the window hides to the tray, and the first time a notification says so; **Show
  Elarni** in the tray menu (on Windows also a click on the icon) brings it back. On macOS the
  app keeps running in the Dock and the menu bar, and a click on its Dock icon shows the window.
  The VPN, **Connect on untrusted Wi-Fi**, reconnecting, subscription refresh and expiry
  reminders go on with the window closed. **Quit Elarni** in the tray menu (Ctrl+Q on Linux, Cmd+Q on macOS)
  quits; on a Linux desktop without a tray closing the window still quits. Quitting on Windows
  and Linux now waits for the disconnect, for up to 8 seconds, before the app ends. Windows,
  Linux, macOS.
- **Trusted Wi-Fi networks are picked, not typed, on Android.** The list has a page of its own:
  it shows the Wi-Fi network the phone is on with a **Trust** button, each trusted network with a
  button that removes it, and **Add by name** for a network that is out of range. Each change is
  saved at once. Android shows an app neither the phone's saved networks nor, without location
  access, the name of the one it is on.
- **Trusted Wi-Fi networks are picked, not typed, on iPhone and iPad.** The list has a page of
  its own: it shows the Wi-Fi network the device is on with a **Trust** button, each trusted
  network with a button that removes it, and **Add by name** for a network that is out of range.
  Each change is saved at once. iOS tells an app the name of the joined network once the app has
  a VPN configuration, so the joined network appears after the first connection; the app now
  carries the Access Wi-Fi Information capability for it.

### Fixed

- **Android: one failing provider no longer keeps Home at "Updated 6 days ago".** The line
  showed the oldest subscription, so after an update in which one provider could not be reached
  it still gave that provider's old time. It now gives the time of the subscriptions that did
  update and counts the rest next to it ("Updated just now · 1 not updated").
- **iPhone: no lost-connection notice after you switch the VPN off in iOS.** Switching Elarni
  off in Settings or Control Center is your own stop, as Stop in the app is, so Home no longer
  reports "Elarni disconnected without a Stop from you" after it. A connection that iOS or a
  failure ends is still reported.
- **Desktop: Routing › Per-app routing in a narrow window.** A selected app's name was squeezed
  to one letter per line by its target menu, "Details" and the remove button. Below 620 px the
  name keeps one line (cut with an ellipsis, whole in its tooltip) with "Details" and remove
  beside it and the target menu across the width under it; the "Selected apps" heading has its
  own line above "Add apps" and "Recent connections". The Subscriptions and Routing pages use
  16 px side margins below 700 px instead of 24, and the per-app editor loses its extra 20.
- **System proxy mode** keeps the computer's proxy setting on Elarni while a running
  connection restarts for a server switch, a settings change or failover, with or without the
  kill switch. Before, the setting went back to your own for those seconds, so browsers went
  direct while the window said Reconnecting. A first connect still sets it once Elarni is
  listening, and a connection that stopped by itself gives your setting back unless the kill
  switch holds it. A failed attempt to set the proxy is tried again every 30 seconds instead of
  only at the next connect. Elarni also reads the setting back every 30 seconds: when another
  program (a second VPN client, a company agent, or you in the system settings) changed it,
  Elarni sets it again and says so; after the third change in one connection it leaves the
  setting to that program and says that apps may not use the VPN. Disconnecting gives back the
  setting you had before connecting, as before, or leaves the one another program was left.
  Windows, Linux.
- **Connect on untrusted Wi-Fi** now connects when the Wi-Fi name cannot be read, as it does on a
  network that is not on the trusted list. Before, an unreadable name turned the rule off without
  a word: on Android without location allowed all the time, on Windows 11 24H2 and later without
  Location access, and on Linux when neither NetworkManager's `nmcli` nor `iw` gave the name.
  Linux now also asks `iw` when NetworkManager does not manage the Wi-Fi, and finds it in
  `/usr/sbin` when PATH lacks it (as on Debian). Settings says what to allow. Such a network still
  connects once per join; on Windows and Linux the computer's addresses tell it from the next
  one, so a new address counts as a new join. With no trusted networks Android no longer reads
  the name at all. Android, Windows and Linux.
- **Connect on untrusted Wi-Fi was late on Android without mobile data.** Android told the app
  that Wi-Fi had changed only by mobile data taking over, so with mobile data off (roaming, a
  tablet) or on a move from one Wi-Fi network straight to another, a new network was noticed
  only by a check every 15 to 26 minutes, later with the screen off. The app now hears of every
  Wi-Fi change at once: while the rule is on and the VPN is off, a small watcher process of
  its own keeps running, with a **Watching for untrusted Wi-Fi** notification that has its own
  channel and can be hidden. It starts the app only when Wi-Fi changes. The earlier reports
  remain for when Android stops the watcher all the same.
- Subscription expiry reminders could be on and never show. Turning them on now asks for the
  notification permission, Settings › General says when Elarni's notifications are off and opens
  the permission request or Android's notification settings, and a reminder that could not be
  shown is no longer counted as shown, so it comes once notifications are allowed. Android.
- When the core stopped by itself while connected, Android closed the VPN, and nothing brought
  the connection back unless **Reconnect automatically** or failover was on. Without Android's
  own **Block connections without VPN**, every app's traffic then went on outside the VPN
  without a word. Now the VPN stays up and the core is started again inside it at once, twice
  in ten minutes at most; when that fails as well, the VPN closes and the connection shows as
  failed, as before. And a connection whose server passed traffic and then fails two checks in
  a row (**Connected · no traffic**) gets a new core, as on Windows and Linux; a server that
  never passed the check is still only reported. Android.
- **Select unreachable** in a subscription's server list ticks only servers whose latest test is
  still current and failed to reach the server. It also ticked servers whose test never reached
  them (another test was running, it was cancelled, the active-connection test ran without a
  connection, the server does not support the test type), was cut short by the 7-second limit
  of a whole-list test under a longer timeout, or was hours old. Windows, Linux, macOS, Android
  and iPhone.
- A subscription no longer stops updating for good after a network answered unexpectedly once
  (retried every two hours; Windows, Linux, macOS, iPhone) or after a device-limit reply
  (retried at its regular interval, and right after Reset device ID; all platforms).
- **Headless control:** the log can be read with `elarni-cli call readLogs` (pass
  `{"after": <seq>}` for only newer lines), and a daemon writes the notices the window would
  show, such as a connection that stopped or a scheduled refresh that failed, and the
  connection state they leave, to its output, so the Linux boot service has them in its journal
  (`journalctl -u elarni`). Before, the service logged one line at start. `elarni-cli shutdown`
  now stops the Linux boot service until `systemctl start elarni` or the next boot: before,
  systemd started it again five seconds later and it reconnected. A crash or a keyring failure
  still restarts it. The README said the `.deb` updates itself; that is so only where the app's
  window runs. A headless install never checks for updates: update a server with its package
  (`sudo apt install ./elarni_*_amd64.deb`). The log over `elarni-cli` works on Linux, Windows
  and macOS; the notices on Linux and Windows.
- A subscription refresh that removes the server an app is routed through no longer drops the
  connection. Before, the refresh stopped the tunnel, could not start it without that server,
  started the old one again and failed, so every scheduled retry cut every app's connections
  for a moment and the subscription never updated. The refresh now applies, the running
  connection keeps its old settings and a notice says to choose another server for that app.
  A change that would restart the tunnel without that server fails before the connection
  stops, and the next Connect names the app's rule. Windows and Linux; Android already did this.
- Leaving VPN mode (for System proxy or Local proxy only, or turning Xray TUN off on macOS) and
  coming back turns per-app routing on again with the mode it had. Before, leaving VPN mode
  turned it off for good, so after the return every app took the default route until per-app
  routing was turned on by hand. The app list and its targets were kept, and still are.
  Windows, Linux and macOS.
- With **Only listed apps** and none of the listed apps installed, Connect now says so instead
  of connecting. Before, the VPN then took every app, all of them went direct, and Elarni showed
  Connected. A settings change that would restart a running tunnel that way fails the same way,
  before the tunnel stops. Android.
- When a subscription update removes the selected server, macOS now moves to another server of
  that subscription (recovery's first allowed server when recovery is on) instead of
  disconnecting, and Windows, Linux, macOS and Android say that the server changed (iPhone
  already did). On Android only an update you start says so; a scheduled one changes the
  server without a word, as before.
- A subscription update that removes the server an app is routed through in Per-app routing
  now applies while connected: the connection keeps its settings, and a notice says to choose
  another server for that app. Until now every update of that subscription, manual or
  scheduled, failed until the per-app rule was changed. macOS; Windows, Linux and Android
  already applied it.
- Android: DNS is one choice, as on the other platforms. Settings › DNS no longer has a separate
  **Use profile DNS** switch, which could be off while **DNS override** named the provider
  profile or the routing profile; the connection then used 1.1.1.1 whatever the override said.
  A saved pair is read once: the switch off with **Provider profile** becomes **1.1.1.1**, which
  is what the connection used; the switch off with **Routing profile** keeps the routing
  profile's DNS, which the connection now uses.
- Windows, Linux, macOS, iPhone: a routing profile's managed domain list that was never
  downloaded is downloaded when connecting, for up to 10 seconds, so the first connection already
  follows its rules. Before, a list that had not been downloaded yet, for example right after an
  import, left its rules out until a later refresh. A download that fails does not stop the
  connection: the list is downloaded again over the connection, and on Windows and Linux Elarni
  says that its rules do not apply yet.
- A VPN core that stops by itself now shows as **Connection failed** ("Connection stopped
  unexpectedly") instead of **Reconnecting…** without end, and the app starts it again, twice
  in ten minutes at most. The tunnel keeps its routes, so nothing leaks until the core runs
  again. Connect restarts a failed core too, and Disconnect stops it. With Recovery on, its own
  retries restart the core; with **Xray TUN** on, only Connect does. macOS.
- Recovery that gave up no longer waits for Connect: it starts over by itself after 2.5, then 5,
  then 10 minutes, the waits Android and the headless Windows and Linux client use, and when
  the network comes back after it was gone. A connection that passes its check starts the waits
  over. On iPhone this runs while the app is open. macOS and iPhone.
- **A backup is no longer refused because of one subscription.** A subscription whose provider
  forbids backups, or one never updated (so whether its provider allows them is unknown), used
  to stop the whole backup. It is now left out, together with its provider's routing and the
  assignments and selection that point at it, and the message after saving names it and why.
  Nothing of such a subscription is saved, as before; the backup still fails when nothing else
  is left to save. Windows, Linux, macOS, Android and iPhone; `exportCatalogBackup` in headless
  mode returns the left-out subscriptions in `data.excluded`.
- **Android:** when Elarni's saved data could no longer be decrypted because its key was gone (as
  when a backup tool brings back its files without the key), it said to restart the app and
  offered no way out but clearing its storage in Android Settings. It now offers **Reset
  Elarni** and says to restore a backup or add the subscriptions again afterwards. A Keystore
  that only fails to answer still keeps the data and offers no reset.
- When Elarni's saved data can no longer be read (a damaged file, a Windows profile whose keys
  changed, a reset Linux keyring), Settings › Backup and repair offers **Reset**, which sets the
  unreadable file aside and starts empty so a backup can be restored; another running copy and a
  locked keyring now say what they are instead of advising a restore that could not work.
  Windows, Linux.
- With the **Kill switch** on, **Disconnect** and quitting Elarni now lift the block
  that a VPN which stopped by itself left, as Settings says. Before, Elarni showed Disconnected
  while nothing could leave the device until the next Connect, **Repair VPN setup** or a
  restart, and quitting while connected kept the block with no Elarni running. When the VPN
  helper itself crashed, Disconnect clears its block too, asking for consent where the system
  needs it; declined, it points at Repair VPN setup. Quitting for an update still keeps the
  block until the new version is back. Windows, Linux.

## 0.6.2 - 2026-11-18

### Added

- **ShadowQUIC servers.** `sq://` and `shadowquic://` links, subscriptions that carry them and
  Clash `type: shadowquic` proxies are imported, and a ShadowQUIC server is shared as an
  `sq://` link. A server has a user name and password, the server name its TLS hello shows,
  ALPN, UDP over streams or datagrams, 0-RTT, the congestion control (BBR, CUBIC or New Reno)
  and the packet size; without a packet size the client keeps its own (1300 bytes at first,
  1290 at least). The client is ShadowQUIC v0.4.12 with fixes that change nothing on the wire
  (`Vendor/shadowquic/ELARNI_PATCHES.md`), so it works with a stock server. A ShadowQUIC server
  connects directly, not through another server, and has no TLS fingerprint, multiplexing or
  fragmentation settings. All platforms: on Windows
  and Linux the client is a program next to the core (`elarni-shadowquic`), which the
  elevated helper starts only when it is the build its core was made with; on Android,
  iPhone and in the macOS tunnel it runs inside the core.
- **TLS fingerprint** in Settings › Advanced chooses which browser a connection to a server
  looks like: Chrome, Firefox, Safari, a random browser, or a randomized hello. The default,
  **From the server**, keeps what each server's link names (Chrome when it names none), as
  before. Until now the fingerprint came only from the link, so when a network began to block
  one browser's hello, a server from a provider could not be switched to another. The choice
  applies to TLS and Reality servers over TCP, to a provider profile's backup servers and to a
  per-app server; Hysteria2, TUIC, ShadowQUIC and WireGuard servers have no such fingerprint. All platforms.
- **Live speed.** Home shows the download and upload speed under the Connect button while
  connected, whatever the Monitoring setting. The counters are read only while the app is on
  screen. All platforms; on iPhone the speed is that of the tunnel interface, packet headers
  and directly routed traffic included.
- **Windows, Linux and macOS: what the phone apps already had.** The server list has sort and
  location menus next to its title and **Use last successful server**. A server's menu shares
  that server as a link or QR code and sets its IP type (before, only the selected server's).
  The routing editor edits the GeoIP and GeoSite addresses, managed domain lists and static
  DNS hosts, which until now needed the JSON. A routing profile's menu shares it as text and
  a QR code and exports its JSON to a file, and its details refresh its managed domain lists
  on demand. The share dialog saves its text and its QR image to a file, and the selected
  servers of a group without a subscription link are shared as links. A running latency test
  can be cancelled. Subscriptions have **Refresh all**, the latency test settings are kept
  between launches, and Settings › System opens the licenses.
- **macOS: Shortcuts actions** Connect Elarni, Disconnect Elarni and Toggle Elarni, as on
  iPhone. They ask for no confirmation and tell Shortcuts when they fail, for example with no
  server selected.
- **Android, iPhone and macOS: a server's configuration** can be viewed and replaced, as on
  Windows and Linux; the edit must still be one Xray server, and a provider that hides its
  servers hides this too.
- **Android:** per-app routing gains presets for Discord, Telegram, Claude, Steam, browsers,
  and social and video apps next to Russian apps; the routing editor gains the **Russian sites
  direct** preset; Home offers **Use last successful server**.
- **iPhone: a widget** for the Home Screen and the Lock Screen shows whether Elarni is
  connected and to which server; the Home Screen one connects and disconnects. **Hide VPN
  icon** is now in Settings, under Advanced network routes, as on macOS and Windows.
- Elarni updates itself. An install from the Windows MSI, the Linux `.deb` or AppImage, or the
  Android APK downloads the release its update feed names, in the background, and installs it
  when that asks for nothing and interrupts nothing: on Windows at the app's next start (through
  the ElarniVPN service, so without a consent prompt), for the AppImage in place (used from its
  next start), on Android while the VPN is off once Elarni is allowed to install apps. Otherwise
  the Home notice has **Install** instead of the link, and a tunnel that was connected comes back
  after the update. A connected tunnel is never cut for an update nobody started. Turn it off with
  Settings › General › **Install updates automatically**; the notice then asks first. The portable
  ZIP and archive, macOS and iPhone keep the notice with the link. This starts with the release
  after this one: an older build has to be updated by hand once.
- Releases are signed with a release key (`SHA256SUMS.sig`). A build installs only a package
  whose checksum list carries that signature and whose version is newer than its own, whatever
  the update feed or the server behind it says; the installers check this again themselves
  before they run anything with administrator rights. See docs/RELEASING.md.

### Changed

- **iPhone:** a new install requires a generated login on its local SOCKS and HTTP listeners,
  as the other platforms do, so other apps on the phone cannot use them unasked. An install
  that never saved its settings counts as new. Set your own login, or turn it off, in
  Settings › Connection.
- For contributors who use coding agents: the checked-in Claude Code settings no longer refuse the
  VPN acceptance scripts and the route, DNS and adapter commands, and `AGENTS.md` no longer tells
  agents to leave them alone. The rules matched any command that named one of the scripts, so
  they also refused reading or searching them.
- For contributors: `scripts/flaky-report` ranks the tests that failed and then passed, from
  local check results and from the results CI uploads, and `scripts/ci-wait` waits for a CI run
  and prints only each job's result and the end of the failed jobs' logs.

- **Windows and Linux: testing many servers no longer copies the whole server list for each
  one.** Every server test through its own proxy made a full copy of the catalog first, so a
  **Test all** of a large subscription did work that grew with the square of its size and
  held up the window. A test now reads the one server it needs.

- **A release is published only when its draft is one build's whole set of files.** The publish
  stage checked the files that were in the draft, each on its own, so a draft with a package
  left out, or with an authentic package of another build, passed. It now requires every file
  the build attested, all from one run at the draft's commit, the tag of the version that was
  built, and a signed APK whose contents are the build's unsigned one.

- **`elarni-cli status` no longer builds the server list to read the selected server.** A
  monitor that asks for the status every few seconds repeated that work for every server.

### Fixed

- iPhone: when the VPN switch of iOS itself (Settings, or the VPN button in Control Center) stops
  Elarni while On Demand is on, iOS starts the VPN again at once, and nothing said why. iOS gives
  an app no way to prevent that restart, so Elarni now posts a notification after it with a
  **Turn Off** action that stops the VPN and On Demand together, and Settings › General says
  which controls keep the VPN off (the app, its own Control Center control, a shortcut).
- **Android, app in Russian:** the routing editor showed the domain and address lists of
  Direct, Proxy and Block as empty and lost what was typed into them, because it looked the
  lists up by the translated name. They show and save now.
- A change of per-app routing while connected no longer restarts the tunnel on Windows and
  Linux. Before, adding or removing an app, changing its target or switching the mode stopped
  the tunnel and started it again, which cut every connection of every app for about two
  seconds (a voice call dropped, for one). The running tunnel now takes the new rules as it
  is: connections that are open stay open on the route they have, and new ones follow the new
  rules. A change the running tunnel cannot take (another server, the routing profile, routes,
  DNS, a listener, or another server for an app that already had one) is restarted as before.
- Automatic failover now leaves a server that refuses or closes connections even when that
  server never passed a health check since the last change. Before, a server that was already
  down at Connect, or that went down right after failover was turned on, stayed selected and
  shown as connected, and the backup was never used. A server that never passed a check is
  still not restarted in place, and a fixed server is not touched. With no other allowed server
  to move to (a list of one, or the others just tried) such a server is kept as it is, not
  retried until the retry limit ends the connection. Windows, Linux, macOS and iPhone; Android
  already did this.
- The **Review download destination** prompt lists the addresses of the download. Android
  showed `null://null` and iPhone showed "Invalid destination", because the core sent
  fingerprints where the apps expected addresses; the Windows, Linux and Mac prompt named only
  the risk, and `elarni-cli` returned no `destinations`. When a connect address overrides the
  URL's host, the prompt names it beside the URL.
- A subscription on this device's own network refreshes while Elarni is connected: a URL with a
  loopback, private, link-local or unique-local address, or a `.local` or dot-less name. The
  name is looked up by the system, a `.local` name also by mDNS when the system cannot answer
  (FakeDNS in VPN mode, Linux), and the address is tried from this device first, then through
  the tunnel. Before, both went through the tunnel and the refresh failed. A name that a
  resolver in the tunnel answered with a private address stays in the tunnel, as it was: that
  is the server's network. Android, Windows and Linux.
- An address with an IPv6 zone (`fe80::1%eth0`) is classed as a local address in the download
  review, like the same address without the zone.
- The `elarni-cli` daemon names why it could not start: `storage_corrupt` for a damaged catalog,
  `keyring_unavailable` for a keyring it cannot open, `socket_unavailable` for a socket it
  cannot bind, instead of `operation_failed` or `daemon_unavailable` for each. Text that is
  not a code is still never printed.
- A VLESS or Trojan link without TLS, REALITY or VLESS encryption that points at a public
  address is refused with that reason. Before, the message said the profile was unsupported
  and suggested another format, also for a new subscription, on the refresh failure card and
  for a Clash file. The rule itself (the core accepts such a server only on a private network)
  is unchanged. All platforms.
- Android asks to run without battery optimization. Doze cut the VPN while the phone slept,
  because the app was not exempt and never asked. With System VPN on, Home shows the request
  once and **Settings > General** has a **Run in the background** tile; both open Android's
  own dialog.
- Refresh times written while the device clock was far ahead come due once the clock is set
  right, on Android, macOS and iPhone as on desktop. Before, the subscription, managed lists
  and geofiles were not refreshed again until that date, and the Mac's maintenance timer slept
  until it.
- A pasted or file-imported list with a server the compiler refuses imports the rest and counts
  the one left out, as a subscription refresh does. Before, the whole import failed. Windows,
  Linux and Android; on macOS and iPhone a list that joins the local group keeps its count of
  skipped lines.
- A Clash file with a rule that points at a proxy the import skipped, or with `no-resolve` on
  an `IP-CIDR`, `IP-CIDR6` or `GEOIP` rule, imports. The rule to the skipped proxy blocks what it
  matched, so a later rule such as `MATCH,DIRECT` does not send that traffic another way, and a
  file whose `MATCH` rule points at a skipped proxy is refused with that reason; when
  every IP rule has `no-resolve` the profile does not resolve names for IP rules, otherwise it
  keeps resolving them.
- A share link is not written for a server whose link would lose settings (mux, a target
  strategy, pinned certificates, extra WebSocket headers, socket options, a VLESS reverse
  proxy): that link imported as another server. **Share links** says so and the server is
  shared from its own page, as JSON. A WebSocket `Host` header is written as the link's host.
- Android: a subscription refresh while connected no longer fails for good when the feed
  dropped both the selected server and a server an app is pinned to. The running tunnel stays
  as it is and the next Connect names the app's rule.
- Android: when the saved catalog cannot be read, the failure offers **Reset Elarni** behind a
  confirmation. Before, the only way out was clearing the app's data in Android settings.
- Recent connections shows an IPv6 destination as `[2001:db8::1]:443`, not with doubled
  brackets. Android, Windows and Linux.
- Windows and Linux: notices and stored failures are in the interface language: links that
  failed to import, a connection that stopped, the system proxy, a scheduled refresh, the
  system settings and occupied-port errors, a routing profile's geofile and managed-list
  failures, a per-app paste that is not JSON. Before, they were English in a Russian interface.
- Tests: changes to four tests that failed in CI and passed on a rerun, and more output from a
  fifth. The heap check of waiting UDP reads counted buffers that were on their way back
  to the pool (Linux, race build). The split-HTTP keep-alive close test's relay reset the
  connection where a network path would only close its half, which on Windows discarded the
  server's last response. The Android untrusted Wi-Fi test waited 10 seconds for Wi-Fi to turn
  on and did not wait for the leave watch before its last join. When an Android catalog test
  failed and was rerun alone, the rerun wiped the catalog the restart tests read, so they
  failed too; the test that leaves it now always runs apart, right before them. The Android
  TUIC test's empty first reply is not explained yet: the failure now says which connection it
  was, and the run prints the TUIC peer's log.

- **Apps sent to the same server or local proxy share one connection handler.** Per-app routing
  made a separate outbound and rule for every app, even when several apps had the same target,
  because it compared a new target with ones it had already tagged. Desktop and Android.
- **A provider's routing rule named like a per-app rule no longer stops the connection.** A
  provider profile may name its rules (`ruleTag`). One named `elarni-per-app-listed-0`, or any
  other name per-app routing gives its own rules, made the core refuse the whole configuration
  once per-app routing was on, and was shown as a per-app decision in recent connections. Such
  a rule is renamed when the profile is compiled. All platforms.
- **A Clash profile in global mode follows the server chosen in it.** Such a profile (Remnawave's
  default Mihomo template is one) was imported without its rules and with nothing in their
  place, so the first server of the file carried everything, whatever was chosen in its
  groups. It now has the **GLOBAL** group Clash gives global mode: the file's own, or one that
  offers every group, every server and DIRECT and starts on the file's first group. A
  subscription gets it at its next refresh; a file or pasted profile has to be imported again.
  All platforms.
- **A reset device ID stays reset on macOS and iOS.** The refresh right after a reset sent the
  new ID and then dropped it, so every later refresh sent the old ID again; choosing a server in
  a profile's group dropped it too. The new ID now stays with the subscription.
- **A subscription that could not be deleted keeps its connection on macOS and iOS.** Deleting
  the subscription of the connected server stopped the tunnel, removed its saved plan and
  turned reconnecting off before the deletion was written; when the write failed, the
  subscription stayed and the connection was gone. The tunnel is now stopped once the deletion
  is on disk, and comes back if the deletion fails after that.
- **Desktop: testing with "Current rules / active tunnel" no longer marks other servers
  unavailable.** That test measures the selected server's tunnel, but **Test all** asked for
  every server, got the selected one's result each time, and showed the rest as failed. It now
  tests the selected server once and leaves the other rows alone; a row's own test button
  tests the selected server too.
- **Desktop: a subscription's page shows and copies the device ID its next download sends.**
  The ID depends on the address the subscription is downloaded from, but the page kept the
  one it looked up first: after the provider moved the subscription, or after a switch to a
  download format served from another address, **Copy** gave the old ID. A lookup that failed
  stayed "Unavailable" until the app was restarted; it is now tried again.

- **iPhone: a pasted or file import says which servers it left out.** The notice about servers
  Elarni does not support, and the ones about routing rules or DNS it could not apply, were
  shown only for subscriptions with a link. A local import now shows them on its page too.

- **"Resolve if no rule matches" no longer lets an IP rule take a name that a later domain rule
  matches.** The compiled rules end in a catch-all, which would have ended the first pass for
  every connection, so this setting was compiled as "resolve when needed": a name was resolved
  at the first IP rule, and a direct rule for an address range won over a proxy rule for the
  name itself further down. The setting now does what it says, in a routing profile and in a
  provider's own profile: the rules are read by name first, then with the name's addresses,
  and only then does the catch-all apply. All platforms.

### Security

- Go 1.27.4 (GO-2026-6859 in `net/http`), hickory-proto 0.26.3 (RUSTSEC-2026-0487 to
  RUSTSEC-2026-0491) and rustix 1.1.6 (RUSTSEC-2026-0486).

## 0.6.1 - 2026-11-14

### Changed

- Settings no longer wait for **Save changes** to take effect. A switch saves itself about a
  second after you flip it (several flipped in a row make one save), and the page title shows
  **Saving…** then **Saved** on Android and iPhone. What you type or pick is saved when you
  leave the page (Back, another tab, or a page opened from it) as well as by **Save changes**;
  **Cancel** drops it, and iPhone settings pages gain a **Cancel** for that. A value the app
  refuses keeps its page open with the reason instead of being dropped. On desktop this
  applies to the per-app routing page and its route checkboxes; other desktop settings already
  saved at once. Routing-profile editors on iPhone and desktop keep their Cancel and Save.
- Removed the core's batch latency test and its start from a config file: no platform calls
  them.
- A subscription no longer fails as a whole because of one server Elarni cannot read. A link,
  Clash proxy or Xray JSON entry that is unsupported or malformed, or that Elarni reads but
  cannot run, is left out, the others are added, and the subscription's page shows how many
  were left out and of which kind (**Servers not added**). Before, one such line cost every
  server: a 12-server subscription with one unusual TUIC link added nothing. A reply with
  nothing Elarni can use still fails and keeps the servers from the last refresh. All
  platforms.
- A routing profile from a provider that Elarni cannot apply no longer fails the subscription
  it came with: the servers are added or refreshed without it, and the subscription's page
  says so. All platforms.
- **TLS fragmentation** applies to the servers that can carry it (VLESS over TCP or XHTTP with
  TLS or Reality); every other server now connects without it. Before, the setting could not
  be turned on while the list held a Trojan, Hysteria2, TUIC or similar server, a refresh that
  brought one failed while it was on, and such a server could not be connected. All platforms.
- A subscription address that starts with `http://` and names a domain is accepted after the
  same "not encrypted" approval as one with an IP address; it was refused as invalid. Panels
  such as 3x-ui serve subscriptions over plain HTTP unless a certificate is set.

### Fixed

- Links and files written by other clients and panels now import: TUIC links from v2rayN
  (`uuid%3Apassword`) and NekoBox (`/` before `?`), and TUIC links that write the
  skip-verification flag as `insecure` or `allowInsecure`; AmneziaVPN `vpn://` keys;
  `happ://add/<address>` subscription links, which Remnawave's **Add subscription** button
  writes; VMess links with `allowInsecure`; WireGuard files with repeated `Address`, `DNS` or
  `AllowedIPs` lines or a `ListenPort`; Hysteria2 links with `obfs=gecko` and packet sizes;
  the old all-base64 `ss://` form; and Remnawave's default Clash (Mihomo) file. All platforms.
- Happ routing profiles that leave the DNS fields or the name empty (Happ's own documented
  example and the default output of its routing builders do) were refused; missing DNS now
  takes Happ's defaults. Fields that other clients add are ignored, and the header forms
  `off`, `...?data=` and, again, a link without a scheme (`://routing/...`, which INCY
  documents for providers) are accepted. On Android a `routing` header that is not a link
  (bare base64 or JSON, `off`) was ignored. All platforms.
- An Xray JSON subscription with extra top-level sections (`meta` in Happ JSON, Xray's
  `version` and `geodata`) passed the importer and was then refused: a new subscription
  vanished and a refresh failed without a recorded reason. Such sections are ignored. On
  Windows and Linux a refresh whose servers cannot be used is now recorded on the subscription.
- A server whose address is an IPv6 literal imported but could not connect on Windows and
  Linux.
- A subscription Elarni could not read was reported as a failed download ("Refresh to retry",
  "The last working servers were kept" beside 0 servers). The message now says the content is
  not supported; Remnawave's device limit, which arrives as an empty successful reply, shows
  the device-limit message. A failed Connect names missing or incomplete routing data, an
  oversized routing profile and conflicting route settings instead of "retry the server", and
  an import says when the file is too large or the image has no QR code.
- **Excluded routes** and **Included routes** take entries separated by commas or spaces and a
  bare address (`192.168.1.10`); these were saved and then refused. A per-app rule pasted with
  Explorer's quotes (`"C:\…\app.exe"`) is saved without them. Windows, Linux and macOS.
- macOS and iPhone: after a move to a new device, where the server list arrives without the
  Keychain items, every add, refresh and routing change failed until the old subscriptions
  were deleted. Such servers are passed over until their subscription refreshes. Closing the
  file or QR image panel on macOS no longer shows "Could not import".
- Android: with per-app routing on and the VPN connected, a refresh that dropped a server an
  app was pinned to failed for as long as the VPN stayed up. A subscription address written
  as `Https://` is accepted. The message for a catalog that cannot be opened names the way out.
- System info and diagnostics on Windows 11 named the system "Windows 10".
- Windows: an MSI upgrade to a build whose bundled Visual C++ runtime is older than the
  installed build's removed the runtime files, and Elarni no longer started. The installer now
  copies every file whatever version is installed.
- Windows: uninstalling while Elarni was running left the app and its core running, with the
  network still captured for half a minute or more and their files locked. Uninstall now closes
  the app first.
- Windows 10: the first Connect after an install, an update, an app restart or a crash of the
  VPN helper often failed after about 20 seconds, and only the automatic retry connected. The
  network adapter of the previous helper stays behind as a device that is gone; the new adapter
  was created while Wintun was still removing it, which Windows 10 answers after 15 seconds
  with an error. The helper now waits for the removal, which takes a fraction of a second.
- Automatic failover never left a server whose service had stopped: only check timeouts counted
  against the selected server, so one that refused or reset connections stayed selected, shown
  as connected, with nothing passing. A server whose check passed before and whose requests are
  now refused, reset or closed counts as failed. Windows, Linux, macOS and iPhone.
- With **Block traffic without VPN** on (Windows, Linux), traffic no longer leaves outside the
  VPN while the app restarts the tunnel: on a server switch, a per-app or route change,
  failover, or the reconnect after the tunnel ended by itself. It left for 60-240 ms on each
  change and about a second after a lost tunnel. The block now stays in place between the two
  tunnels, and a reconnect under it uses the server address it last resolved, so a server
  named by a domain reconnects without a lookup the block would refuse. Disconnect lifts it.
  On Windows the reconnect after a crashed VPN helper also keeps the block the helper left,
  instead of clearing it first (up to 19 s outside the VPN on a slow PC).
- Windows, with **Block traffic without VPN** off: a connection an app opened before Elarni
  connected, or in the fraction of a second between two tunnels (a server switch, a changed
  setting), stayed outside the VPN for as long as it lived, as Windows keeps a connection on
  the network it was opened on. When the tunnel is up, Elarni now closes such IPv4 connections
  whose destination the tunnel takes, so the apps reconnect through it. Connections to excluded
  routes and local networks, and those of apps that skip the tunnel, are left alone.
- **Share** of an XHTTP server imported from a link or subscription wrote a link no client could
  import (its `extra` listed every unset option, with ranges in a form the importer rejects), and
  for a server from Xray JSON or Clash it left out the options a link has no parameter for
  (connection reuse, padding, a separate download server). The link now carries the options the
  server sets in `extra`, and nothing else. Android, iOS and macOS.
- A link whose `extra` names a separate XHTTP download server lost that server's own options
  (padding, connection reuse, headers) on import. All platforms.
- **Share** changed the server in a few more cases, and now keeps it: a Hysteria2 server lost its
  congestion settings, the upper bound of a port-hopping interval and the hop mode (what the
  link's own parameters cannot say now travels in `fm`); a Trojan server without TLS came back
  with TLS; a SOCKS user name with a colon was cut at it; a WebSocket server behind a front name
  without an SNI got its Host header as the SNI; and a server from Xray JSON with `sendThrough`
  was named after that address. Android, iOS and macOS.
- A Hysteria2 link's `hop-interval` may be a range of seconds (`30-60`), as Clash writes it; it
  was refused. All platforms.
- `elarni-cli call inboundCredentials`, which the headless guide names as the way to read the
  listener login in proxy-only mode, was refused as `unsupported_method`.
- System proxy mode: when setting the proxy failed and undoing it failed as well, disconnecting
  or quitting left the system proxy pointing at the closed listener until the next start. The
  disconnect now restores the saved setting. Windows and Linux.
- System proxy mode: starting a second copy of Elarni while the first was connected put the
  system proxy back to the user's setting, so the first copy showed "connected" with the proxy
  off. A copy that is refused now leaves the setting alone. A saved setting that cannot be read
  (a damaged file) no longer refuses every later connection: it is reported once and dropped.
  Windows and Linux.
- Subscriptions, managed lists and routing data stopped refreshing by themselves, for as long as
  years, after one refresh under a system clock that was set far ahead and then corrected.
  Windows and Linux.
- A damaged copy of a route's geofile in the routing data cache failed every connection and every
  **Refresh routing data** with "invalid geodata" until the provider published a new file: the
  server only answered that the file had not changed. The file is now downloaded again. A cache
  that lost a prepared file is prepared again at Connect. Windows and Linux.
- A catalog that could be decrypted but was not a catalog failed with an internal error
  instead of the "catalog is damaged" message. Windows and Linux.
- Per-app routing on Linux: a connection that a listed app had opened before Connect could be
  reset and shown twice in **Recent connections** when the system's connection table changed
  while it was being read.
- Logs and diagnostic reports kept host names written in a non-Latin script (`пример.рф`); they
  are now redacted like other host names. All platforms.
- After a network change (Wi-Fi to mobile data, a new default route), an XHTTP or TUIC connection
  on the dead path could stay open with its apps stalled until the idle timeout, 30 s or more:
  data the old network had still delivered counted as the server's answer to the check. The
  check now ignores what arrives in its first second. All platforms.
- Android: with the keyboard open, screens lost the height of the navigation bar a second time,
  and the per-app app search showed nothing it found: the results were below the visible list,
  after the selected apps. The results now come right under the search field.

## 0.6.0 - 2026-11-10

### Added

- The per-app rule list shows, on Windows, macOS and Linux, how many running programs each rule
  matches, and warns when a rule may match nothing: a missing file, a folder without its
  trailing separator, a script, link or launcher, the wrong letter case, or a rule for one
  version of an app. **Use suggested rule** fixes it where it can, including rules for one
  Squirrel or Claude Code version saved before. On Android, listed apps that are not installed
  are shown and can be removed.
- **Recent connections** in the per-app editor, on Windows, macOS, Linux and Android, lists the
  connections apps opened while connected: which program made each one, its address, and
  whether a per-app rule took it and where it went. **Add to list** adds a program that is not
  listed, such as an app's helper or updater. The list stays in memory until you disconnect.
- Per-app rules for Flatpak apps and AppImages on Linux, and for services on Windows. A Flatpak
  app matches by its app ID, with every program in its sandbox; an AppImage by its image file,
  although each start mounts it at a new path; a service by name, in the svchost process that
  runs it, so Delivery Optimization or Windows Update can take a target of its own. The app list
  offers them and **Recent connections** adds them. Before, a running AppImage was listed by its
  mount path, which the next start changes, and Flatpak apps could not be listed until running.
- **Include programs it starts** for a listed app on Windows, macOS and Linux: its rule also
  matches the programs the app starts, and theirs, such as helpers, updaters or a terminal's
  command-line tools. A program listed on its own keeps its own target, and **Recent
  connections** shows which listed app started a program.
- Listed apps that were running before Elarni connected no longer keep connections that skip
  per-app routing: on Windows (IPv4) and Linux, Elarni closes them when the tunnel starts, so
  the app reconnects through it. Where the system does not allow that (IPv6 on Windows,
  macOS), **Recent connections** lists them and asks you to restart the app.
- The Windows app list also offers the Start menu's apps and installed Microsoft Store apps,
  such as Claude, when they are not running. On Linux the list loads without freezing the
  window.
- **Presets** in the desktop per-app app list add Discord, Telegram, Claude with Claude Code,
  Steam with its games, or browsers at once, each with the rule the app list gives it.

### Changed

- The Xray core is updated to upstream v26.11.9. Its default TLS fingerprint ("chrome") now
  imitates Chrome 155, which upstream reports Russia's TSPU does not target yet. Multiplexed
  (mux) connections no longer write to their server connection from two streams at once and
  carry up to 128 streams each by default, an inbound that fails to start is closed instead of
  left half-registered, and on Windows the VPN adapter's IPv6 setup errors are only logged
  when the registry's DisabledComponents turns IPv6 off, with IPv6 outside the tunnel blocked
  when leak blocking is on.
- Per-app routing finds each new connection's app faster. Windows and Linux ask the system for
  that one connection instead of reading every socket on the computer (Windows: 0.64 ms to
  25 µs per connection), and macOS reads its socket table once for connections that open
  together, as a browser's do (64 at once: 70 ms to 2.6 ms).
- Editing a large catalog no longer compiles every server again. On Windows and Linux a favorite,
  rename, selection, settings toggle or refresh compiles only the servers it changes: with 300
  servers on a route of 20,000 rules, a favorite or a rename went from 9.4 s to 0.11 s. Android,
  macOS and iOS likewise validate and hash a server again only after its configuration, its
  routes or the settings changed.
- A TCP or ICMP ping on Windows, Linux and Android no longer compiles the server's whole
  configuration to learn its address; the address is kept until the server changes.
- macOS and iOS read, compare and reduce geofiles off the main thread, so the window stays
  responsive during a geofile refresh. Android no longer copies the stored geofiles for each
  rule edit that keeps them.
- The Subscriptions page builds the server rows of open cards only, the Settings page builds
  only the open category, and the Windows Settings page asks for the VPN service state at
  most once in 30 seconds instead of starting a core process on every reload.
- Android scans QR codes from the camera's brightness plane instead of encoding each frame
  as JPEG and decoding it again.
- The macOS and iOS tunnel resolves a profile's server hosts together when it starts.
- Removed code no platform runs: the tun2proxy command-line programs, its HTTP and SOCKS4
  proxies, virtual DNS and UDP gateway, with 90 crates from the Rust lockfile, and libXray
  methods no app calls. A routing link that starts with `://routing/`, without a scheme, is no
  longer imported on Windows, Linux, macOS and iOS; nothing writes such links and Android
  never took them.
- The per-app app list opens faster the second time on macOS and Linux: app icons are drawn
  once and kept until the app or the icon theme changes, and macOS builds the list off the
  main thread, so the window no longer freezes while it loads.

### Fixed

- On iPhone, iPad and Mac, apps' UDP traffic now reaches the server. The packet bridge's relay
  socket to the core was not bound to loopback, and iOS and macOS dropped every datagram sent
  on it, so each UDP session ended at its first datagram: games such as Brawl Stars fell back
  to TCP and lagged in battles, and QUIC fell back to TCP.
- Traffic to the VPN adapter's own subnet, other than DNS, now ends at once instead of
  following routing rules for private ranges. On Android, each connect set off 2,000-4,000
  Private DNS connections (port 853 on the VPN's resolver) in about 3 s, and the check hung
  for 16 s or more before it fell back to plain DNS; Windows sent subnet broadcasts (NetBIOS,
  Spotify device discovery) out the direct route.
- A Windows connect that the PC slept through no longer fails when it wakes. The helper's
  30 s startup wait and the app's 120 s connect wait counted the time asleep, so both ran out
  at resume, the helper exited and the app started over, although the core was ready seconds
  later. Helper and app waits on Windows now count only the time the PC is awake.
- A server test whose XHTTP connection was still connecting when the test ended no longer
  holds its cleanup for up to 16 s. The app reported "An earlier server test is still
  closing" meanwhile (iOS refused further tests until restarted), and macOS paused automatic
  server switching. The XHTTP dial now ends with the test, and with the connection it served.
- Android now names the app of short-lived connections, so per-app rules match them. About
  16% of QUIC flows to Vision servers and about 5% of TCP connections had no app, because the
  app had closed its socket by the time routing asked Android who owned it. With per-app rules
  on, the VPN now asks when the connection arrives and remembers a socket's app for 30 s after
  it closes.
- Automatic server tests on Windows, macOS and Linux start 50 ms apart instead of 40 ms, so
  uneven dial times no longer put three handshakes to one server name within 50 ms. Russia's
  TSPU freezes a server name after more than three handshakes that close together.
- Per-app rules for the Claude app on Windows, and for other Microsoft Store apps, stopped
  matching after each app update: the app runs from a folder named after its version. Rules now
  match the package in any version, including rules saved before. Claude Code, which the Claude
  app keeps in a new `claude-code\<version>\` folder with each update, is listed as one app that
  matches every version, on Windows, macOS and Linux; so are Snap apps on Linux, whose path
  changes with each refresh. Pick Claude Code and Snap apps again from the list to get the new
  rule; Store app rules need nothing.
- On Android, an app listed for per-app routing that was installed or reinstalled while
  connected missed its route until the next connect: in **Only listed** it stayed out of the
  VPN, and in **Bypass** its traffic went through it. Elarni now builds the tunnel again when a
  listed app is installed, removed or reinstalled; app updates change nothing.
- In per-app **Only listed** mode on Windows, macOS and Linux, a connection whose app could not
  be found went direct, so a listed app's connection could leave outside the VPN. It now follows
  normal routing, as on Android. Such traffic can include WSL, virtual machines and containers:
  to send it direct as before, add **Unidentified traffic** to the app list and set it to Direct.
- On Linux, per-app rules missed IPv4 connections made from IPv6 sockets, which Java apps
  (Minecraft, JetBrains IDEs) and many servers use, and rules stopped matching a program whose
  package was upgraded while it ran, until it restarted.
- macOS and iOS: an app whose connection the packet stack had given up, as during a server
  switch or at the session limit, waited for its own timeout. The stack now resets such a
  connection, so the app reconnects at once.
- macOS: an automatic switch that the provider refused (missing credentials, an invalid
  configuration, failed resolution) disconnected the VPN although the previous server was
  still running. The VPN now stays up, and the app waits 20 s for a switch reply instead of 15.
- macOS and iOS: after one failed geofile refresh, such as being offline at the weekly
  refresh, a routing profile's geofiles were never refreshed automatically again. A failed
  refresh is retried after 15 minutes.
- **Share** wrote a dead link (`<nil>:0`) for a server imported from Xray JSON in the usual
  `vnext` or `servers` form, and dropped a REALITY `publicKey` and the path, host, mode and
  seed of transports named `websocket`, `splithttp`, `mkcp` or `tcp` with an HTTP header.
- Android and iOS: saving a second new routing profile overwrote the first one's rules,
  because both started as "My routing". A new profile now takes a free name.
- Android: with **Disconnect on sleep**, a tunnel started while the screen was off (tile,
  boot, an external request) was restarted when the screen turned on.
- A subscription's connect address and HTTP Host override were also used for its mirrors and
  the provider's fallback URL, which are other hosts, so none could take over.
- A UDP flow in VPN mode could start again from a new source port after its full queue
  refused a datagram.
- Windows and Linux: a system proxy restore that failed was retried and reported every
  second, and the proxy was never set.
- macOS: the log level dropdown stayed disabled after a change.

## 0.5.1 - 2026-11-08

### Changed

- Reduce routing-data size is on for new routing profiles and for imported ones that do not
  set `UseChunkFiles`, as in Happ's routing builder: the core loads only the geofile records the
  rules use. With the full Russian geofiles this cut the Windows helper's peak memory from 478 to
  112 MB, and on macOS and iOS it lets geofiles over 64 MB load at all.
  A profile that sets `"UseChunkFiles": "false"` keeps full files.

### Fixed

- The VPN no longer relays LAN discovery (mDNS, SSDP, LLMNR, WS-Discovery) or other multicast
  and broadcast packets that Windows sends out of the VPN adapter. Windows sends a burst of them
  at each network change, enough to fill the 1024-slot UDP session table with new sessions; the
  VPN then refused every new UDP flow, DNS lookups included, for about 10 s. On a recorded
  session this happened about half the time, and pages waited up to 14 s for DNS.
  The same applies on every platform: Linux and Android share that packet stack, and the
  macOS and iOS tunnels now drop such packets as well instead of opening a UDP session for
  each, which once their table was full refused every new one.
- VLESS with XTLS Vision refuses QUIC (UDP/443) before connecting to the server, rather than
  after a full connection and TLS/REALITY handshake. Browsers retry QUIC often: one recorded
  10-minute session made 2,611 such handshakes for nothing.
- LAN discovery (mDNS, SSDP, LLMNR, WS-Discovery, DHCP-style broadcast) stays on the local
  network instead of entering the VPN, where it reached no device: apps that send it without
  choosing an interface now send it on the local network. The tunnel's routes leave out
  multicast and the limited broadcast on Windows, Linux, Android, macOS and iOS; on Windows
  the VPN adapter's own discovery routes also lose to every other interface. Block traffic
  without VPN (and Android's lockdown) keeps them in the tunnel; on Windows the adapter now
  gets its own routes to them, which Windows did not always create, so mDNS no longer left
  through the physical network there.
- Windows: after the Elarni adapter was disabled, which ends the connection, the next connect failed with
  "vpn_core_failed_2": the helper reused the disabled adapter it keeps between connects. It now replaces it.
- DNS lookups get through when the VPN's UDP session table is full (every platform). A burst of new
  UDP flows, such as the discovery packets Windows sends at each network change, refused every
  lookup for about 10 s; lookups now have up to 128 sessions of their own.
- Windows: a recording build recorded no VPN traffic when the ElarniVPN service started the
  helper (Connect without administrator approval), or when another administrator approved
  it: the helper wrote into that account's profile, which Save recording as ZIP cannot read.
  It now records under the helper's admin-only folder, readable only by the connecting account.
- Windows, Linux and macOS: in the routing editor, opening a collapsed section (Direct DNS,
  Choose DNS by domain, Proxy rules, Block rules) or reopening one showed grey boxes instead of
  its text fields.

## 0.5.0 - 2026-11-07

### Security

- Imported profiles can no longer read the core's environment through a field name
  that only matches under Unicode case folding, such as `addreſs`.
- The core's brotli and zstd decoders are updated (brotli 1.2.7, klauspost/compress 1.20.2): a crafted brotli stream
  could allocate excessive memory (GO-2026-6888) and a crafted zstd frame could crash the core (GO-2026-6865).
  The vendored quic-go forks' own module files now ask for the same versions.

### Added

- Windows and Linux: Settings › Connection › Connection mode picks System-wide VPN (the default),
  System proxy or Local proxy only. System proxy points the Windows proxy setting, or
  GNOME's and KDE Plasma's, at Elarni's HTTP listener while connected and puts the
  previous setting back on disconnect, on quit, and at the next start after a crash.
- macOS: the app warns when the VPN extension that runs is another build's (a leftover
  development build's extension used 6.6 GB).
- Android: a line above the servers on Home says when the subscriptions were last updated and that
  pulling the list down updates them; tapping it updates them too, which TalkBack users need.

### Changed

- A release is built only from a commit whose checks passed, and every main commit
  is checked (a newer push no longer cancels a pending run).
- Windows and Linux: a dropped connection is retried on the selected server without
  automation turned on: after 1, 2, 4, 8, 16 and 30 s, then every minute for as long as
  you stay connected and online. Failover to other servers still needs automation. A
  connection left on when Elarni quits comes back at the next start; Disconnect ends it.
  The On Demand switch, which did nothing there, is gone.
- Windows and Linux: the elevated helper outlives a tunnel that failed or ended by
  itself, so reconnecting asks for administrator approval only once per session.
- Windows and Linux: with automation on, a failed server check is repeated after 10 s
  instead of 30 s, so failover leaves a dead server within about 80 s instead of 120 s.
  Each backup is tried in turn without saving the catalog again or restarting the
  failed server in between; the original comes back only if no backup works.
- iOS: On Demand is on for new installs; a saved choice is kept.
- Android: apps that need no tunnel (bypassed apps going direct, and unlisted apps in
  Only listed mode) stay out of the VPN entirely while lockdown is off, and use the
  system's DNS.
- Android: after a crash the VPN comes back by itself, at most once in 10 minutes, and
  the watchdog also runs while the phone dozes.
- Android: the background refresh job runs hourly, and only when a subscription, route
  list or expiry reminder is due. Server checks run only while traffic flows.
- The bundled Xray core is upstream main a52db8f6 (v26.10.31 and later), which adds Windows
  TUN fixes (starting with IPv6 disabled, reusing an adapter by name), MPTCP off on listeners
  by default, and fixes for QUIC sniffing and HTTP 100-continue.

### Fixed

- A TLS, REALITY or HTTPUpgrade handshake that DPI swallows gives up after 16 s and frees
  its socket; a failed handshake no longer leaks it. A refused or timed-out server fails
  at once instead of after five tries.
- DNS: a lookup that fails is answered with SERVFAIL, so apps try again at once instead
  of waiting out their own timeout; a lost query is sent again after 1 s; a remote
  resolver that stalls gives up after 2 s, and expired answers are served while they
  refresh. A DoH server that stalls while connecting gives up after 16 s instead of
  holding every lookup. A plain-UDP remote resolver now goes through the proxy, and
  `+local` resolvers in imported profiles, which bypassed the tunnel, are dropped.
- After a network change, pooled XHTTP, gRPC, Hysteria, TUIC and DNS connections are
  checked and only dead ones are closed; new connections use the new network (Windows,
  Linux, Android, macOS, iOS). Android and macOS keep the core running instead of
  restarting it, and Linux and Windows also do this after sleep.
- XHTTP/3: a failed dial no longer leaks its socket, more than 100 sessions no longer
  stall for 16 s, and closing the first app no longer aborts the shared dial.
- Routing with IP rules uses the connection's own address instead of looking its domain
  up again.
- Android: an error in a background task no longer ends the app and its VPN; a failed
  save no longer undoes a connect.
- Android: in Only listed mode, a connection whose app Android cannot identify stays in
  the tunnel.
- Android: the Quick Settings tile shows a VPN paused for sleep as off.
- iOS and macOS: a stalled core is restarted after two failed checks, and packet writes
  refused while settings change no longer end the tunnel.
- Linux: a failed nft cleanup keeps the marker, so Repair VPN setup still finds the
  leftover redirect.
- Windows: a DNS setting that could not be restored on disconnect is reported, and
  retried.
- Testing many servers at once no longer fails a server now and then: two probes could be
  given the same local port and fail each other's login (Windows, Linux, macOS, Android).
- A server now gets the site name it routes by, not the app's IP, when the app
  connected to a real address (for example over IPv6). Servers that send YouTube
  through an IPv4-only exit no longer stall YouTube on IPv6 phones. Direct
  connections, UDP and names the profile pins in its DNS hosts still use the
  app's address.
- With a Fake DNS routing profile, refreshing a subscription, geofile or managed list
  while connected asked to approve a "private network address", or failed, and paused
  automatic refresh, on every platform. Downloads now look such names up over DNS over
  TLS through the VPN, which does not answer with Fake DNS addresses, and fall back to
  the VPN's own DNS where DNS over TLS is blocked.
- Windows, Linux: with a Fake DNS routing profile, testing servers other than the
  connected one failed while connected, so failover found no backup.
- Android: the update notice never appeared; the daily check failed before it fetched.
- Windows, Linux: SRV, TXT and other lookups that aren't for addresses went to a
  resolver the routing profile lists for its own domains only.
- SRV, TXT and other lookups that aren't for addresses, asked over TCP through the VPN,
  came back truncated whenever the answer passed 512 bytes, so they failed; they now
  stay on TCP.
- macOS: while connected, Direct TCP showed 1-5 ms for every server, dead ones too, because
  the tunnel itself answered; it now tests outside the tunnel. Tests the tunnel cannot run
  while connected (Direct TCP and other servers' proxy tests with Include all networks
  on, and other servers' "Current rules / active tunnel" tests) are marked Skipped with a
  hint to disconnect, instead of failing and marking the server Unavailable.
- Windows and Linux: importing a subscription or routing profile while the VPN is
  connected with FakeDNS no longer fails with "This source needs approval before it
  can be contacted." Geofile and managed-list downloads now resolve and connect
  through the VPN's SOCKS listener, as on Android.

### Performance

- iOS and macOS: faster downloads through the packet tunnel (TCP window scaling, one copy
  per segment, half the ACKs); a burst of packets waits up to 10 ms instead of being
  dropped; DNS sessions end with their answers.
- Fewer copies and allocations per UDP datagram in the TUN stack, Hysteria, TUIC and
  WireGuard; TUIC uses batched reads and GSO.
- Idle UDP flows in the TUN stack end after 2 minutes instead of 5; a full table refuses
  new connections before their handshake; near the memory limit, idle sessions are
  replaced first.
- Hysteria keeps its connection alive (10 s keepalive) and shares one dial between
  flows; XHTTP gives new flows a connection that is already up.
- Android: the core's DNS answers are cached for their TTL, routing data is not read
  again for the same route, and logs are capped at 200 lines a second.
- The core returns memory after light traffic at most once a minute instead of every
  5 s, and still at once after a large download or when many connections close.
- iOS: lower peak memory for XHTTP and QUIC downloads, and the core is not compiled
  again for a restart with the same settings.
- Desktop: no window rebuilds or catalog saves on unchanged state, direct TCP tests use
  sockets instead of a core per server, and the helper returns memory after each start.
- Windows: reconnecting with unchanged routing data no longer sends and checks the
  geofiles again (80 ms and about 100 MB of copies for 18 MiB of geodata).
- Linux: per-app routing looks up the owners of a burst of new connections in one
  pass (64 connections: 9 ms instead of 36 ms).
- Windows: an idle direct UDP flow no longer holds a 64 KiB read buffer.
- A connection closes as soon as the app closes it, instead of up to a second later (Xray's default `downlinkOnly`). A
  burst of short connections no longer holds hundreds of TLS sessions: on the test phone the app peaked at 88 instead
  of 231 MB during 2000 short connections and opened 739 instead of 633 per second; the desktop daemon peaked at 82
  instead of 225 MB on Linux and 102 instead of 265 MB on Windows. An app that half-closes a connection and then waits
  for the reply loses the reply, as with the mihomo-based clients; a profile's own `policy` value still wins.
- Android: the core now uses the CPU's AES and carry-less multiply instructions. Go, loaded as a library, could not
  read the CPU features in a release build, so TLS ran on software AES. On a Snapdragon 8 Gen 3 test phone one
  download now runs at 136 instead of 37 MB/s and eight at 907 instead of 201, at a third to a seventh of the CPU
  per MB; uploads and new connections per second gain too.
- UDP in VPN (TUN) mode: datagrams waiting on a flow go to the server together, packed into
  full TLS records, instead of one record and one write each. On the test phone UDP bulk
  rises from 4.5 to 10.7 MB/s at half the CPU per MB; on desktops by 8-12%.
- The VPN (TUN) mode on Windows, Linux and Android runs on Xray's own TCP/IP stack instead
  of gVisor. One connection downloads up to 2.5x faster (VLESS: 2.75 vs 1.08 GB/s on the
  test host) at less than half the CPU per MB, now level with upstream Xray on every protocol.
- Linux: without a GPU (virtual machines, remote desktops), the window draws with Flutter's own
  CPU renderer instead of Mesa's software OpenGL: 80 MB less memory and a quarter of the CPU
  while it repaints. Set `FLUTTER_LINUX_RENDERER=opengl` to keep OpenGL.
- The window no longer redraws every second while the connection status is unavailable.
- Windows and Linux: a connected but idle VPN uses about 40% less CPU (Linux test namespace: 65 instead of 112 ms
  per minute across the app and its core processes). The core passes its traffic counters on only when they change,
  or every 10 s, instead of every second through each process; it reads its heap size without pausing the program;
  and the Linux network check reads link state without a thread handoff.
- Android: the 2-second status refresh no longer asks the system for home screen widgets each time.
- Android: the 2-second status refresh no longer reloads every settings title, and the screen's clock stops while
  the app is in the background. Idle CPU in the minute after heavy traffic drops by about a fifth (1020 vs 1260 ms
  per minute on the test phone); settled idle is unchanged.

## 0.4.1 - 2026-11-04

### Changed

- Release files are built on GitHub-hosted runners and come with build provenance
  (`gh attestation verify`) and a Sigstore-signed `SHA256SUMS`; see docs/RELEASING.md.
- Android: server tests run while connected, as on desktop. Other servers, direct
  TCP and ICMP are tested outside the tunnel; the selected server's proxy test still
  goes through it. While connected, a test runs 8 servers at a time with a health
  check between them, so failover isn't held up.

### Security

- Android: broadcasts from automation apps such as Tasker must carry the control
  key shown under Settings › General › Let other apps control the connection, as
  the string extra `key`; others are ignored. Existing automations need the key
  added (android/README.md has a Tasker example).
- Imported profiles can no longer name an address or port as `env:NAME`, which made
  the core substitute that local environment variable into server hosts and DNS
  lookups. Names, tags and passwords may still contain `env:`.

### Fixed

- RU routing from runetfreedom's geofiles works again: its geosite.dat passed the
  64 MiB limit. Downloaded geofiles (up to 256 MiB) are streamed to disk and trimmed
  to the categories your rules use; with Reduce routing-data size off, a file over
  64 MiB fails the refresh with a clear message.
- Android: connections no longer hang when the phone reuses a port the tunnel still
  held in TIME_WAIT, and connection bursts are no longer refused.
- iOS: the VPN recovers after a switch between Wi-Fi and cellular, or between two Wi-Fi
  networks. The tunnel restarts its core in place once the new network has held for
  6 s, and retries if the new network isn't ready yet.
- iOS and macOS: the packet tunnel no longer keeps every packet it wrote until it stops;
  download-heavy apps made iOS end the VPN at its 50 MB memory limit.
- iOS: diagnostics report the memory footprint iOS counts against that limit.
- A subscription refresh no longer reconnects when the active server changed only its
  REALITY shortId or SNI, which 3x-ui picks at random on every fetch. The stored values
  are kept for 24 hours after the server's last connect, so a shortId the panel retired
  is replaced at the next refresh after that.
- A JSON or Clash profile whose server has no port, or a host name with a space,
  slash or colon, is refused on import, as its share link already was, instead of
  failing to connect.
- `elarni-cli` without `HOME` (a systemd unit without `User=`) finds the root service's
  socket, or `$XDG_RUNTIME_DIR/elarni/control.sock`, instead of failing.
- Linux: a tunnel killed while it started can no longer leave a DNS redirect that the
  next start does not detect.
- Routing: a `regexp:` rule Go cannot compile (unbalanced groups or classes, a trailing
  backslash, a repeat with nothing to repeat, nested repeats, unknown escapes) is
  rejected on import instead of failing at connect.
- Windows: upgrading an install that never had the ElarniVPN service sets it up for the
  installing account once, so connecting stops asking for administrator approval. An
  install run as SYSTEM (Intune, SCCM) sets up no account.

### Performance

- Faster downloads and connects on every platform: WireGuard, QUIC (Hysteria2,
  XHTTP/3, TUIC), XHTTP and the TUN stacks got larger, bounded buffers, and a stalled
  QUIC stream no longer freezes its connection. On Windows, 8-stream downloads are
  1.2-3.3x faster on 22 of 24 protocols, with 1.5-5x less CPU per GB.
- Server-first protocols (SMTP, IMAP, MySQL, SSH and others) get their greeting at
  once instead of after up to 0.7 s.
- Per-app routing looks a connection's process up once instead of once per rule.
- The core returns memory after traffic stops (desktop) and returns freed memory to
  the system (Android).

## 0.4.0 - 2026-11-01

First open-source release.

### Added

- Release builds check this repository's releases once a day and show a notice
  when a newer version exists (Settings › General › Update feed; nothing installs).
- Settings › General has a language choice, English or Russian.
- Android: the Quick Settings tile names the connected server.

### Changed

- Every platform uses Elarni identifiers: `com.elarni.*` bundle, package and
  desktop IDs, `Elarni` data folders and registry keys, `/var/lib/elarni`,
  `/run/elarni` and `/etc/elarni` for the Linux service, and `elarni://` links.
  Builds from before this change are a separate app: remove the earlier build
  first, then install this release and re-add subscriptions. On Windows, the
  earlier build's uninstaller, or `elarni.exe --unregister` for its portable ZIP,
  releases its link handlers and login item. Backups from earlier builds cannot
  be restored.
- Desktop: per-app routing is its own Routing tab, subscriptions open with their
  servers expanded, and the Home server card is shorter.
- Connection recording is left out of release builds; it ships only in builds
  made with `ELARNI_RECORDING`.

### Security

- tokio 1.53.3 (RUSTSEC-2026-0386) and golang.org/x/net 0.62.0 (GO-2026-6860,
  GO-2026-6866).
