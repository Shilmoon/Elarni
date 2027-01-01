import 'dart:async';
import 'dart:convert';
import 'dart:io' show InternetAddress, InternetAddressType, Platform;
import 'dart:math' as math;

import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show RenderAbstractViewport;
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';

import 'desktop_integration.dart';
import 'elarni_widgets.dart';
import 'per_app_presets.dart';
import 'routing_policy.dart';
import 'routing_rule_text.dart';
import 'tunnel_channel.dart';
import 'strings.dart';

/// The rule inside "children:<rule>", which also takes the programs that its
/// program starts; else the rule itself.
String innerRule(String rule) =>
    rule.startsWith('children:') ? rule.substring(9) : rule;

/// The path or name a rule holds: without "children:", and without "exact:",
/// which names a path as written, not the versions beside it.
String rulePath(String rule) {
  final inner = innerRule(rule);
  return inner.startsWith('exact:') ? inner.substring(6) : inner;
}

/// The name Per-app routing shows for a rule that no app on this computer
/// answers: its file or package without the path.
String perAppRuleName(String process) {
  if (process == unknownOwnerRule) return l10n.perAppUnknownOwner;
  if (process != rulePath(process)) return perAppRuleName(rulePath(process));
  for (final kind in ['flatpak:', 'service:']) {
    if (process.startsWith(kind)) return process.substring(kind.length);
  }
  if (process.startsWith('appimage:')) {
    // An image, or a folder of images, is named after its file.
    final parts = process
        .substring(9)
        .split('/')
        .where((part) => part.isNotEmpty)
        .toList();
    final file = parts.lastOrNull ?? process;
    return file.toLowerCase().endsWith('.appimage') && file.length > 9
        ? file.substring(0, file.length - 9)
        : file;
  }
  final parts = process
      .replaceAll('\\', '/')
      .split('/')
      .where((part) => part.isNotEmpty)
      .toList();
  // A folder of versions, such as Claude Code's .../claude/versions/, is named after its owner.
  if (parts.length > 1 && parts.last == 'versions') parts.removeLast();
  final name = parts.lastOrNull ?? process;
  return name.endsWith('.app') ? name.substring(0, name.length - 4) : name;
}

/// The labels that tell [servers], given as (ID, name, subscription name,
/// protocol), apart, by ID: a server's name; with its subscription when
/// another server has that name; with its protocol too when another of them
/// is also in that subscription; and with its place among those when their
/// protocol is the same as well.
Map<String, String> serverLabels(
  List<(String, String, String, String)> servers,
) {
  final names = <String, int>{};
  final sources = <(String, String), int>{};
  final protocols = <(String, String, String), int>{};
  int add<K>(Map<K, int> counts, K key) =>
      counts.update(key, (count) => count + 1, ifAbsent: () => 1);
  for (final (_, name, subscription, protocol) in servers) {
    add(names, name);
    add(sources, (name, subscription));
    add(protocols, (name, subscription, protocol));
  }
  final places = <(String, String, String), int>{};
  final labels = <String, String>{};
  for (final (id, name, subscription, protocol) in servers) {
    final same = (name, subscription, protocol);
    final details = [
      if (names[name]! > 1 && subscription.isNotEmpty) subscription,
      if (sources[(name, subscription)]! > 1 && protocol.isNotEmpty) protocol,
      if (protocols[same]! > 1) l10n.serverPlace(add(places, same)),
    ];
    labels[id] = details.isEmpty
        ? name
        : l10n.serverInSubscription(name, details.join(', '));
  }
  return labels;
}

/// Disambiguated labels for [PolicyServerOption] entries keyed by [ServerRef],
/// reusing [serverLabels] so repeated labels across subscriptions stay distinct.
Map<ServerRef, String> policyServerLabels(List<PolicyServerOption> servers) {
  String key(ServerRef ref) => '${ref.subscriptionId}\x00${ref.nodeId}';
  final raw = serverLabels([
    for (final s in servers)
      (key(s.ref), s.name, s.subscriptionName, s.protocol),
  ]);
  return {
    for (final s in servers) s.ref: raw[key(s.ref)] ?? s.name,
  };
}

/// Shared searchable server picker dialog reused across Windows, macOS, and
/// Linux for fixed rule targets, group membership, and replacement repair.
Future<PolicyServerOption?> pickPolicyServer(
  BuildContext context, {
  required List<PolicyServerOption> servers,
  ServerRef? selected,
  Set<ServerRef> excluded = const {},
  String? title,
}) => showDialog<PolicyServerOption>(
  context: context,
  builder: (context) => _PolicyServerPickerDialog(
    title: title ?? l10n.policyPickServer,
    servers: servers,
    selected: selected,
    excluded: excluded,
  ),
);

class _PolicyServerPickerDialog extends StatefulWidget {
  const _PolicyServerPickerDialog({
    required this.title,
    required this.servers,
    required this.selected,
    required this.excluded,
  });

  final String title;
  final List<PolicyServerOption> servers;
  final ServerRef? selected;
  final Set<ServerRef> excluded;

  @override
  State<_PolicyServerPickerDialog> createState() =>
      _PolicyServerPickerDialogState();
}

class _PolicyServerPickerDialogState extends State<_PolicyServerPickerDialog> {
  final _search = TextEditingController();

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final selectedColors = elarniSelectedColors(context);
    final labels = policyServerLabels(widget.servers);
    final query = _search.text.trim().toLowerCase();
    final filtered = [
      for (final server in widget.servers)
        if (query.isEmpty ||
            server.name.toLowerCase().contains(query) ||
            (labels[server.ref] ?? '').toLowerCase().contains(query) ||
            server.subscriptionName.toLowerCase().contains(query) ||
            server.protocol.toLowerCase().contains(query))
          server,
    ];
    return AlertDialog(
      key: const Key('policy-server-picker-dialog'),
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
      title: Text(widget.title),
      content: SizedBox(
        width: 460,
        height: 420,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (widget.servers.isNotEmpty) ...[
              TextField(
                key: const Key('policy-server-picker-search'),
                controller: _search,
                autofocus: true,
                decoration: InputDecoration(
                  hintText: l10n.searchServers,
                  prefixIcon: const Icon(CupertinoIcons.search, size: 18),
                ),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 10),
            ],
            Expanded(
              child: widget.servers.isEmpty
                  ? Padding(
                      padding: const EdgeInsets.only(top: 8),
                      child: Text(
                        l10n.policyEmptyCatalog,
                        key: const Key('policy-server-picker-empty'),
                        style: TextStyle(color: scheme.onSurfaceVariant),
                      ),
                    )
                  : filtered.isEmpty
                  ? Padding(
                      padding: const EdgeInsets.only(top: 8),
                      child: Text(
                        l10n.policyNoMatchingServers,
                        key: const Key('policy-server-picker-no-match'),
                        style: TextStyle(color: scheme.onSurfaceVariant),
                      ),
                    )
                  : ListView.builder(
                      itemCount: filtered.length,
                      itemBuilder: (context, index) {
                        final server = filtered[index];
                        final label = labels[server.ref] ?? server.name;
                        final excluded = widget.excluded.contains(server.ref);
                        final selectable = server.isEligible && !excluded;
                        final isSelected = server.ref == widget.selected;
                        final reason = excluded
                            ? l10n.policyServerAlreadyInGroup
                            : !server.isEligible
                            ? policyEligibilityReason(
                                server.eligibility,
                                hidden: server.hidden,
                              )
                            : null;
                        final details = [
                          if (server.subscriptionName.isNotEmpty)
                            server.subscriptionName,
                          if (server.protocol.isNotEmpty) server.protocol,
                        ].join(' · ');
                        final subtitle = reason ?? details;
                        return Opacity(
                          opacity: selectable
                              ? 1.0
                              : ElarniPalette.disabledOpacity,
                          child: ListTile(
                            key: ValueKey(
                              'policy-server-option:${server.ref.subscriptionId}:${server.ref.nodeId}',
                            ),
                            dense: true,
                            enabled: selectable,
                            selected: isSelected,
                            selectedTileColor: selectedColors.fill,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(8),
                            ),
                            title: Text(
                              label,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                            subtitle: subtitle.isEmpty
                                ? null
                                : Text(
                                    subtitle,
                                    maxLines: 2,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                            trailing: isSelected
                                ? Icon(
                                    CupertinoIcons.check_mark,
                                    size: 16,
                                    color: scheme.primary,
                                  )
                                : null,
                            onTap: selectable
                                ? () => Navigator.pop(context, server)
                                : null,
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
      ],
    );
  }
}

/// A routing-only exchange format. Runtime settings and credentials never enter it.
final class PerAppProfile {
  const PerAppProfile(
    this.platform,
    this.mode,
    this.processes, [
    this.targets = const <String, String>{},
  ]);

  final String platform, mode;
  final List<String> processes;
  final Map<String, String> targets;

  // Server IDs belong to this device's catalog.
  Map<String, String> get portableTargets => {
    for (final MapEntry(:key, :value) in targets.entries)
      if (!value.startsWith('node:')) key: value,
  };

  static String platformLabel(String platform) => switch (platform) {
    'macos' => 'macOS',
    'windows' => 'Windows',
    'linux' => 'Linux',
    'android' => 'Android',
    _ => platform,
  };

  String get platformName => platformLabel(platform);

  /// Why the profile cannot be used as data, copied or read: no port is
  /// Elarni's own until it is saved into settings.
  String? get validationError => validationErrorFor(null);

  /// Why the profile cannot be used, or null. With [settings], the settings
  /// it is saved into, a local proxy on one of their own proxy ports is
  /// refused, named by [name], else by its rule. Without them that check is
  /// left to the settings it is saved into; every other check stays.
  /// [edited] marks the editor's own draft, whose mode the editor sets: an
  /// active mode without an app asks for one there. A loaded or pasted
  /// profile brings its own mode, and is refused as invalid.
  String? validationErrorFor(
    TunnelSettings? settings, {
    String Function(String rule)? name,
    bool edited = false,
  }) {
    if (!{'macos', 'windows', 'linux', 'android'}.contains(platform)) {
      return l10n.perAppUnsupportedPlatform;
    }
    final invalid = (settings ?? const TunnelSettings())
        .copyWith(
          xrayTunEnabled: true,
          perAppMode: mode,
          perAppProcesses: processes,
          perAppTargets: targets,
        )
        .perAppError;
    switch (invalid) {
      case null:
        break;
      case (cause: 'empty', rule: _) when edited:
        return l10n.perAppNeedsOneApp;
      case (cause: 'count', rule: _):
        return l10n.perAppTooManyRules(processes.length);
      case (cause: 'ownPort', :final rule?):
        if (settings != null) {
          return l10n.perAppTargetOwnPort(name?.call(rule) ?? rule);
        }
      default:
        return l10n.perAppInvalidProfile;
    }
    // A "children:" or "exact:" rule is checked as the rule it wraps.
    final rules = processes.map(rulePath).toList();
    // Flatpak and AppImage rules name Linux apps, service rules Windows services.
    if (platform != 'linux' &&
        rules.any(
          (rule) => rule.startsWith('flatpak:') || rule.startsWith('appimage:'),
        )) {
      return l10n.perAppLinuxRulesElsewhere(platformName);
    }
    if (platform != 'windows' &&
        rules.any((rule) => rule.startsWith('service:'))) {
      return l10n.perAppServiceRulesElsewhere(platformName);
    }
    // Android routes by package; its apps' processes share the package's user ID.
    if (platform == 'android' &&
        processes.any(
          (package) => !RegExp(
            r'^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$',
          ).hasMatch(package),
        )) {
      return l10n.perAppAndroidPackages;
    }
    // Names can be shared deliberately; absolute paths belong to their OS.
    final windowsPath = RegExp(r'^[A-Za-z]:[\\/]');
    if (platform != 'windows' &&
        rules.any(
          (path) => windowsPath.hasMatch(path) || path.startsWith(r'\\'),
        )) {
      return l10n.perAppWindowsPathsElsewhere(platformName);
    }
    if (platform == 'linux' &&
        rules.any(
          (path) => path.split('/').any((part) => part.endsWith('.app')),
        )) {
      return l10n.perAppMacBundlesOnLinux;
    }
    if (platform == 'windows' &&
        rules.any((path) => path.startsWith('/') && !path.startsWith('//'))) {
      return l10n.perAppUnixPathsOnWindows;
    }
    return null;
  }

  String encode() {
    final error = validationError;
    if (error != null) throw FormatException(error);
    final shared = portableTargets;
    // Without targets the profile keeps the format older versions read.
    return const JsonEncoder.withIndent('  ').convert({
      'format': 'elarni-per-app',
      'version': shared.isEmpty ? 1 : 2,
      'platform': platform,
      'mode': mode,
      'processes': processes,
      if (shared.isNotEmpty) 'targets': shared,
    });
  }

  /// The longest profile [decode] reads, in UTF-8 bytes; JSON escaping at most
  /// doubles a rule, and each rule is listed and keys its target.
  // 256 × (2 × 1024 escaped + 8 listed + 2 × 1024 escaped + 12 as a key) = 1,053,696 bytes; 2 MiB leaves ~4 KB per target.
  static const maxBytes = 2 * 1024 * 1024;

  static PerAppProfile decode(
    String text, {
    required String platform,
    TunnelSettings? settings,
    String Function(String rule)? name,
  }) {
    if (!{'macos', 'windows', 'linux', 'android'}.contains(platform)) {
      throw FormatException(l10n.perAppUnsupportedPlatform);
    }
    if (text.length > maxBytes || utf8.encode(text).length > maxBytes) {
      throw FormatException(l10n.perAppProfileTooLarge);
    }
    final Object? value;
    try {
      value = jsonDecode(text);
    } on FormatException {
      // The parser's message is English and would be shown as it is.
      throw FormatException(l10n.perAppUnsupportedProfile);
    }
    final targets = value is Map ? value['targets'] : null;
    if (value is! Map<String, dynamic> ||
        value.length != (value['version'] == 2 ? 6 : 5) ||
        value['format'] != 'elarni-per-app' ||
        !{1, 2}.contains(value['version']) ||
        value['platform'] is! String ||
        value['mode'] is! String ||
        value['processes'] is! List ||
        !(value['processes'] as List).every((item) => item is String) ||
        value['version'] == 2 &&
            (targets is! Map ||
                !targets.values.every(
                  (target) => target is String && !target.startsWith('node:'),
                ))) {
      throw FormatException(l10n.perAppUnsupportedProfile);
    }
    final profile = PerAppProfile(
      value['platform'] as String,
      value['mode'] as String,
      List<String>.from(value['processes'] as List),
      Map<String, String>.from(targets as Map? ?? const <String, String>{}),
    );
    if (profile.platform != platform) {
      throw FormatException(
        l10n.perAppOtherPlatformProfile(
          profile.platformName,
          platformLabel(platform),
        ),
      );
    }
    final error = profile.validationErrorFor(settings, name: name);
    if (error != null) throw FormatException(error);
    return profile;
  }
}

// The dialog owns its field, which its closing animation still builds.
class _ProxyDialog extends StatefulWidget {
  const _ProxyDialog({required this.initial, required this.settings});
  final String initial;
  final TunnelSettings settings;

  @override
  State<_ProxyDialog> createState() => _ProxyDialogState();
}

class _ProxyDialogState extends State<_ProxyDialog> {
  late final address = TextEditingController(text: widget.initial);
  String? error;

  @override
  void dispose() {
    address.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(l10n.localProxy),
    content: SizedBox(
      width: 420,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(l10n.localProxyHelp),
          const SizedBox(height: 12),
          ElarniField(
            label: l10n.proxyAddress,
            child: TextField(
              controller: address,
              autofocus: true,
              // Xray's HTTP client takes no UDP. An edit clears the last
              // refusal, which would hide that hint and may no longer hold.
              onChanged: (_) => setState(() => error = null),
              decoration: InputDecoration(
                errorText: error,
                helperText: Uri.tryParse(address.text.trim())?.scheme == 'http'
                    ? l10n.proxyHttpNoUdp
                    : null,
                helperMaxLines: 3,
              ),
            ),
          ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: Text(l10n.cancel),
      ),
      FilledButton(
        onPressed: () {
          final text = address.text.trim();
          final problem = TunnelSettings.perAppProxyError(
            text,
            widget.settings,
          );
          if (problem != null) {
            setState(
              () => error = switch (problem) {
                'scheme' => l10n.proxyNeedsScheme,
                'notLocal' => l10n.proxyNotLocal,
                'noPort' => l10n.proxyNeedsPort,
                'extra' => l10n.proxyAddressOnly,
                _ => l10n.proxyIsOwnPort,
              },
            );
          } else {
            Navigator.pop(context, 'proxy:$text');
          }
        },
        child: Text(l10n.useProxy),
      ),
    ],
  );
}

/// Native metadata is optional. Rules remain usable when an app is not running
/// or its icon cannot be read, and metadata never enters a routing profile.
final class _RoutingApp {
  const _RoutingApp(
    this.name,
    this.process, [
    this.icon,
    this.suggested,
    this.running = false,
    this.iconId,
  ]);
  final String name, process;
  final Uint8List? icon;

  /// The id of the icon the host sends after its list, for a host that does
  /// not put the icons in the list (Windows).
  final int? iconId;

  /// Whether the host has artwork for this app, sent or still to come. The app
  /// a host found has it; a saved rule the host lists by its file's name has
  /// none. Decided by the list, so a row stays the same app while its icon
  /// loads, and when it never comes.
  bool get hasArtwork => icon != null || iconId != null;

  /// The rule the host's app list gives this saved rule's program, when it is
  /// another one, such as the app's folder: "Add to list" saves it.
  final String? suggested;

  /// Whether the host found this program only among the running ones, not
  /// among the installed apps.
  final bool running;
}

/// Icons a host sends after its app list, by the id the list gave each app.
/// The rows that show a deferred icon ask for it while they are on the page;
/// the rows in view go first, top to bottom, then the ones nearest to it, so
/// the rows on screen get their icons before the rows scrolled past or built
/// below. One request is out at a time, so a slow icon holds back at most its
/// own batch, and a row that left the page is no longer asked for. Only the ids
/// of the list in use are asked for: rows still showing the list before it
/// wait until they are built again.
final class _HostIcons extends ChangeNotifier {
  _HostIcons(this._read);

  final Future<Map<Object?, Object?>?> Function(List<int> ids) _read;
  static const _batch = 24;
  static const _maxUnreadRetries = 3;
  static const _maxErrorRetries = 3;
  static const _errorRetryDelay = Duration(seconds: 1);
  final _bytes = <int, Uint8List>{};
  final _rows = <_HostIconState>{};
  final _sent = <int>{};
  var _ids = const <int>{};
  // Left out of a reply once: the host may read them the next time. An id it
  // did not begin in time ("unread") is retried up to _maxUnreadRetries times
  // so a permanently stuck host does not loop forever.
  final _missed = <int>{};
  final _unreadRetries = <int, int>{};
  var _errorRetries = 0;
  Timer? _retryTimer;
  var _list = 0;
  var _reading = false, _scheduled = false, _closed = false;

  Uint8List? operator [](int id) => _bytes[id];

  void _attach(_HostIconState row) {
    _rows.add(row);
    _schedule();
  }

  void _detach(_HostIconState row) => _rows.remove(row);

  void _schedule() {
    if (_scheduled || _closed) return;
    _scheduled = true;
    // Rows are attached while they are built: the frame lays them out, so
    // their places are known after it.
    SchedulerBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      unawaited(_next());
    });
  }

  /// Forgets the icons of the previous list: the new list has [ids].
  void reset(Set<int> ids) {
    _list++;
    _ids = ids;
    _bytes.clear();
    _sent.clear();
    _missed.clear();
    _unreadRetries.clear();
    _errorRetries = 0;
    _retryTimer?.cancel();
    _retryTimer = null;
    _schedule();
  }

  Future<void> _next() async {
    if (_reading || _closed || _retryTimer != null) return;
    final places = <int, (double, double)>{};
    final views = <RenderObject, (double, double)?>{};
    for (final row in _rows) {
      final id = row.widget.id;
      if (!_ids.contains(id) || _bytes.containsKey(id) || _sent.contains(id)) {
        continue;
      }
      final place = row._place(views);
      final known = places[id];
      if (known == null || _before(place, known)) places[id] = place;
    }
    if (places.isEmpty) return;
    final ids =
        (places.keys.toList()..sort(
              (a, b) => _before(places[a]!, places[b]!)
                  ? -1
                  : _before(places[b]!, places[a]!)
                  ? 1
                  : 0,
            ))
            .take(_batch)
            .toList();
    _sent.addAll(ids);
    final list = _list;
    _reading = true;
    Map<Object?, Object?>? reply;
    var failed = false;
    try {
      reply = await _read(ids);
    } on MissingPluginException {
      _closed = true;
    } on Object {
      failed = true;
    }
    _reading = false;
    if (_closed) return;
    if (failed) {
      if (list == _list) {
        _errorRetries++;
        if (_errorRetries <= _maxErrorRetries) {
          // A transient host failure does not count as the file having no icon:
          // retry after a delay rather than marking ids as missed.
          _sent.removeAll(ids);
          _retryTimer = Timer(_errorRetryDelay * _errorRetries, () {
            _retryTimer = null;
            if (!_closed) unawaited(_next());
          });
        }
      }
      return;
    }
    var added = false;
    if (list == _list) {
      _errorRetries = 0;
      final unread = <int>{};
      for (final MapEntry(:key, :value) in (reply ?? const {}).entries) {
        if (key is int &&
            ids.contains(key) &&
            value is Uint8List &&
            value.isNotEmpty &&
            value.length <= 65536) {
          _bytes[key] = value;
          added = true;
        } else if (key == 'unread' && value is List) {
          unread.addAll(value.whereType<int>().where(ids.contains));
        }
      }
      for (final id in ids) {
        if (_bytes.containsKey(id)) continue;
        // The host answers "unread" only after waiting its full time, and
        // retries are bounded so a permanently stuck host does not loop forever.
        if (unread.contains(id)) {
          final retries = (_unreadRetries[id] ?? 0) + 1;
          _unreadRetries[id] = retries;
          if (retries <= _maxUnreadRetries) _sent.remove(id);
        } else if (_missed.add(id)) {
          _sent.remove(id);
        }
      }
    }
    if (added) notifyListeners();
    unawaited(_next());
  }

  // Nearer to the view first, then higher on the page.
  static bool _before((double, double) a, (double, double) b) =>
      a.$1 < b.$1 || (a.$1 == b.$1 && a.$2 < b.$2);

  @override
  void dispose() {
    _closed = true;
    _retryTimer?.cancel();
    _retryTimer = null;
    _rows.clear();
    super.dispose();
  }
}

/// A row's icon that its host sends after the list, by [id]; [fallback] until
/// it comes, or when it does not.
final class _HostIcon extends StatefulWidget {
  const _HostIcon(this.icons, this.id, this.image, this.fallback);

  final _HostIcons icons;
  final int id;
  final Widget Function(Uint8List bytes) image;
  final Widget Function() fallback;

  @override
  State<_HostIcon> createState() => _HostIconState();
}

final class _HostIconState extends State<_HostIcon> {
  var _screen = double.infinity;

  @override
  void initState() {
    super.initState();
    widget.icons._attach(this);
  }

  @override
  void didUpdateWidget(_HostIcon old) {
    super.didUpdateWidget(old);
    if (old.icons != widget.icons) {
      old.icons._detach(this);
      widget.icons._attach(this);
    } else if (old.id != widget.id) {
      widget.icons._schedule();
    }
  }

  @override
  void dispose() {
    widget.icons._detach(this);
    super.dispose();
  }

  /// How far the icon is from the part of the page in view, 0 when in it, and
  /// its top on the screen. [views] keeps the spans of the views measured for
  /// the batch.
  (double, double) _place(Map<RenderObject, (double, double)?> views) {
    const unknown = (double.infinity, double.infinity);
    final box = context.findRenderObject();
    if (box is! RenderBox || !box.attached || !box.hasSize) return unknown;
    final top = box.localToGlobal(Offset.zero).dy;
    if (!top.isFinite) return unknown;
    final bottom = top + box.size.height;
    var start = 0.0, end = _screen;
    // Each view the row scrolls in clips it: a list inside a scrolling page is
    // seen only where both are.
    for (
      var view = RenderAbstractViewport.maybeOf(box.parent);
      view != null;
      view = RenderAbstractViewport.maybeOf(view.parent)
    ) {
      final span = views.putIfAbsent(view, () => _span(view!));
      if (span == null) continue;
      start = math.max(start, span.$1);
      end = math.min(end, span.$2);
    }
    final distance = bottom < start
        ? start - bottom
        : top > end
        ? top - end
        : 0.0;
    return (distance, top);
  }

  static (double, double)? _span(RenderObject view) {
    if (view is! RenderBox || !view.attached || !view.hasSize) return null;
    final top = view.localToGlobal(Offset.zero).dy;
    return top.isFinite ? (top, top + view.size.height) : null;
  }

  @override
  Widget build(BuildContext context) {
    _screen = MediaQuery.maybeSizeOf(context)?.height ?? double.infinity;
    // Only the icons repaint when theirs come: the list is not built or
    // checked again.
    return ListenableBuilder(
      listenable: widget.icons,
      builder: (context, _) {
        final bytes = widget.icons[widget.id];
        return bytes != null ? widget.image(bytes) : widget.fallback();
      },
    );
  }
}

/// The rule for traffic whose app the lookup could not find: WSL, virtual
/// machines and containers, and connections that closed before routing.
const unknownOwnerRule = '-1';

/// The name of a macOS bundle's [rule] ("/Applications/Firefox.app/") as names
/// compare, "firefox", also behind "exact:"; null for another rule, "children:"
/// of a bundle too.
String? _bundleName(String rule) =>
    (rule.startsWith('/') || rule.startsWith('exact:/')) &&
        rule.endsWith('.app/')
    ? rule
          .substring(
            rule.lastIndexOf('/', rule.length - 2) + 1,
            rule.length - 5,
          )
          .toLowerCase()
    : null;

/// [settings] with a provider's [offer]. The user's list stays beside it only
/// under the mode it was made for: an app listed to use the VPN must not turn
/// into one that bypasses it.
TunnelSettings withPerAppOffer(
  TunnelSettings settings,
  PerAppOffer offer, {
  required bool windows,
}) {
  String same(String rule) => windows ? rule.toLowerCase() : rule;
  final before = settings.perAppProcesses;
  final keep = !offer.replace && settings.perAppMode == offer.mode;
  // The user's spelling of an app stays, and its target with it.
  final spelled = {for (final rule in before) same(rule): rule};
  final processes = {
    if (keep) ...before,
    for (final name in offer.processes) spelled[same(name)] ?? name,
  }.toList();
  return settings.copyWith(
    perAppMode: offer.mode,
    perAppProcesses: processes,
    perAppTargets: {
      for (final MapEntry(:key, :value) in settings.perAppTargets.entries)
        if (processes.contains(key)) key: value,
    },
  );
}

/// [draft] with the names of a provider's [offer] as macOS bundles' own rules.
/// A name takes every bundle that has it, among [saved] and the [apps] (their
/// shown names and rules): a saved path can be one the app has left. Each
/// keeps its saved target. A name of no bundle stays as written.
TunnelSettings withOfferedBundles(
  TunnelSettings draft,
  TunnelSettings saved,
  PerAppOffer offer, {
  Iterable<(String, String)> apps = const [],
}) {
  final bundles = <String, Set<String>>{};
  void add(String name, String rule) => (bundles[name] ??= {}).add(rule);
  for (final rule in saved.perAppProcesses) {
    if (_bundleName(rule) case final name?) add(name, rule);
  }
  for (final (shown, rule) in apps) {
    if (_bundleName(rule) case final name?) {
      // The saved "exact:" rule of a bundle is that app's rule already.
      final exact = 'exact:$rule';
      final own = saved.perAppProcesses.contains(exact) ? exact : rule;
      add(name, own);
      add(shown.toLowerCase(), own);
    }
  }
  final names = offer.processes.toSet();
  final targets = Map.of(draft.perAppTargets);
  final processes = <String>{};
  for (final rule in draft.perAppProcesses) {
    final own = names.contains(rule) ? bundles[rule.toLowerCase()] : null;
    processes.addAll(own ?? {rule});
    if (own == null) continue;
    final chosen = targets.remove(rule);
    for (final bundle in own) {
      if (chosen ?? saved.perAppTargets[bundle] case final target?) {
        targets.putIfAbsent(bundle, () => target);
      }
    }
  }
  return draft.copyWith(
    perAppProcesses: processes.toList(),
    perAppTargets: targets,
  );
}

/// Whether [offer] would change [settings].
bool perAppOfferChanges(
  TunnelSettings settings,
  PerAppOffer offer, {
  required bool windows,
}) {
  final next = withOfferedBundles(
    withPerAppOffer(settings, offer, windows: windows),
    settings,
    offer,
  );
  return next.perAppMode != settings.perAppMode ||
      !setEquals(
        next.perAppProcesses.toSet(),
        settings.perAppProcesses.toSet(),
      );
}

enum _AppView { selected, picker, rules, paste, help, connections }

/// The groups of the app list, one shown at a time: installed apps, programs
/// that are only running, and Windows services.
enum _AppGroup { apps, running, services }

// Owned by the settings screen, so switching pages does not discard edits.
// Only this form's fields are merged into the latest saved settings.
class PerAppRoutingDraft {
  PerAppRoutingDraft(TunnelSettings saved) : _saved = saved {
    reset(saved);
  }

  late TunnelSettings settings;
  TunnelSettings _saved;
  String search = '', input = '', inputOpened = '';
  _AppView view = _AppView.selected;
  bool toolsExpanded = false;

  // When each rule's saved target last changed, by rule: another target, or
  // the rule added to the list or taken off it. A save applies to the running
  // tunnel at once, and Recent connections does not know where the rules
  // saved before sent the connections they routed. Kept with the draft, which
  // the page keeps while the app runs.
  final _targetsChanged = <String, DateTime>{};

  void _noteTargets(TunnelSettings before, TunnelSettings after) {
    String? target(TunnelSettings settings, String rule) =>
        settings.perAppProcesses.contains(rule)
        ? settings.perAppTargets[rule] ?? ''
        : null;
    final now = DateTime.now();
    for (final rule in {...before.perAppProcesses, ...after.perAppProcesses}) {
      if (target(before, rule) != target(after, rule)) {
        _targetsChanged[rule] = now;
      }
    }
  }

  void resetView() {
    view = _AppView.selected;
    input = '';
    inputOpened = '';
  }

  /// Whether an open text editor sub-view (`rules` or `paste`) has edits that
  /// have not been applied to the draft yet.
  bool get hasUnsavedTextEdit =>
      (view == _AppView.rules || view == _AppView.paste) &&
      input != inputOpened;

  // The rule each rule replaced in Details stands for, by the rule now: the
  // save bar says the rule of that app changed, not that one app went and
  // another came.
  final _replaced = <String, String>{};

  void reset(TunnelSettings saved) {
    _noteTargets(_saved, saved);
    _saved = saved;
    _replaced.clear();
    offered = null;
    settings = saved.copyWith(
      perAppProcesses: List.of(saved.perAppProcesses),
      perAppTargets: Map.of(saved.perAppTargets),
    );
  }

  /// Drops the edits: the form shows the saved settings again.
  void discard() => reset(_saved);

  /// The subscription and its suggested app routing the form was filled with,
  /// until the edits are saved or dropped.
  (String, PerAppOffer)? offered;

  /// Fills the form with what the provider of [subscription] suggests; Save
  /// applies it as it does the user's own edits.
  void offer(String subscription, PerAppOffer offer, {required bool windows}) {
    discard();
    settings = withPerAppOffer(settings, offer, windows: windows);
    offered = (subscription, offer);
  }

  void rebase(TunnelSettings saved) {
    if (identical(_saved, saved)) return;
    settings = applyTo(saved);
    _noteTargets(_saved, saved);
    _saved = saved;
  }

  /// Whether the form holds edits that are not saved yet.
  bool get dirty =>
      settings.perAppMode != _saved.perAppMode ||
      !listEquals(settings.perAppProcesses, _saved.perAppProcesses) ||
      !mapEquals(settings.perAppTargets, _saved.perAppTargets);

  /// Set by the editor while it is on screen: saves the draft as "Save
  /// changes" does and tells whether it was saved. Leaving the page asks
  /// first, then calls it.
  Future<bool> Function()? save;

  /// The save running now, which tells whether it saved; leaving the page
  /// waits for it instead of asking.
  Future<bool>? saving;

  /// Set by the editor while it is on screen: what the save bar says the
  /// edits change, which leaving the page asks about.
  String Function()? summary;

  /// Set by the editor while it is on screen: returns from a sub-view to the
  /// main selected-apps view without clearing the validation error.
  VoidCallback? returnToSelected;

  TunnelSettings applyTo(TunnelSettings saved) {
    final mode = settings.perAppMode == _saved.perAppMode
        ? saved.perAppMode
        : settings.perAppMode;
    final processes = List.of(
      listEquals(settings.perAppProcesses, _saved.perAppProcesses)
          ? saved.perAppProcesses
          : settings.perAppProcesses,
    );
    final targets = mapEquals(settings.perAppTargets, _saved.perAppTargets)
        ? saved.perAppTargets
        : settings.perAppTargets;
    return saved.copyWith(
      perAppMode: mode,
      perAppProcesses: processes,
      // A removed app takes its target with it.
      perAppTargets: {
        for (final MapEntry(:key, :value) in targets.entries)
          if (processes.contains(key)) key: value,
      },
      // The connection mode stays: outside VPN mode the app saves per-app
      // routing paused, as leaving VPN mode does. The network routes, on
      // their own tab, save on their own and stay as saved.
    );
  }
}

class PerAppRoutingEditor extends StatefulWidget {
  const PerAppRoutingEditor({
    super.key,
    required this.settings,
    required this.windows,
    required this.onSave,
    this.linux = false,
    this.enabled = true,
    this.settingsLoaded = true,
    this.connected = false,
    this.pinnedLayout,
    this.pinnedBarPadding = PerAppSaveBar.defaultPadding,
    this.onShowNetworkRoutes,
    this.onSubView,
    this.draft,
    this.onCancel,
    this.servers = const [],
    this.policyRevisionLabels,
    this.checkRules,
    this.readConnections,
    this.appListRetryDelay = const Duration(seconds: 1),
    this.appListWait = const Duration(seconds: 60),
    this.checkRetryDelay = const Duration(seconds: 2),
  });

  final TunnelSettings settings;
  final bool windows, linux, enabled;

  /// Whether [settings] were read; before that they are defaults, which say
  /// nothing of the connection mode.
  final bool settingsLoaded;

  /// Whether the tunnel is up, so that a save applies to it at once; the
  /// save bar then says what saving costs.
  final bool connected;

  /// Puts the editor, a sliver that makes only the apps near the window, on a
  /// page that pins [saveBar], while there is one, under its scrolling list,
  /// so it stays on screen at any scroll offset. Without it the editor is a
  /// box, and the bar follows its content.
  final Widget Function(Widget editor, Widget? saveBar)? pinnedLayout;

  /// The pinned save bar's padding, which lines its text up with the list.
  final EdgeInsetsGeometry pinnedBarPadding;

  /// The servers an app can be sent through, as (ID, name, subscription
  /// name, protocol).
  final List<(String, String, String, String)> servers;

  /// Immutable dispatch-time labels keyed strictly by `policyRevision` so
  /// historical connection rows keep their original group/server names across
  /// renames, reorders, and deletions without falling back to newer revisions.
  final PolicyRevisionLabelStore? policyRevisionLabels;
  final Future<void> Function(TunnelSettings) onSave;

  /// Opens the tab where the included and excluded routes are set.
  final VoidCallback? onShowNetworkRoutes;

  /// Tells the parent when a sub-view (Add apps, Recent connections, tools) opens or closes.
  final ValueChanged<bool>? onSubView;
  final PerAppRoutingDraft? draft;
  final VoidCallback? onCancel;

  /// Counts running programs per rule, explains rules that match nothing and
  /// tells which saved rule each of the app list's rules is.
  final Future<ProcessRuleChecks> Function(
    List<String> rules, {
    List<String> apps,
  })?
  checkRules;

  /// The running core's recent connections, for the connections view.
  final Future<RecentConnections> Function({int epoch, int after})?
  readConnections;

  /// How long the editor waits before it asks again for an app list that
  /// the host is still scanning; tests pass a shorter one.
  final Duration appListRetryDelay;

  /// How long after its first ask the editor still waits for an app list
  /// that the host is scanning, such as a first scan on Windows that draws
  /// every icon; tests pass a shorter one.
  final Duration appListWait;

  /// How long the editor waits before it checks a list again whose check
  /// failed; tests pass a shorter one.
  final Duration checkRetryDelay;

  @override
  State<PerAppRoutingEditor> createState() => _PerAppRoutingEditorState();
}

/// What a save does with an app of the selected-apps view.
enum _RowState { added, kept, removed }

class _PerAppRoutingEditorState extends State<PerAppRoutingEditor> {
  late final draft = widget.draft ?? PerAppRoutingDraft(widget.settings);
  String get mode => draft.settings.perAppMode;
  set mode(String value) =>
      draft.settings = draft.settings.copyWith(perAppMode: value);
  List<String> get selections => draft.settings.perAppProcesses;
  set selections(List<String> value) =>
      draft.settings = draft.settings.copyWith(perAppProcesses: value);
  Map<String, String> get targets => draft.settings.perAppTargets;
  set targets(Map<String, String> value) =>
      draft.settings = draft.settings.copyWith(perAppTargets: value);
  late final search = TextEditingController(text: draft.search);
  late final input = TextEditingController(text: draft.input);
  List<_RoutingApp> apps = [];
  _AppView get view => draft.view;
  set view(_AppView value) {
    final before = draft.view != _AppView.selected;
    draft.view = value;
    final after = value != _AppView.selected;
    if (after != before) widget.onSubView?.call(after);
  }
  String? notice;
  bool loading = true, working = false, appListFailed = false;
  ProcessRuleChecks? checks;
  // The saved rule that the core says an app-list rule is, both as written
  // without "children:".
  Map<String, String> _same = const {};
  List<String>? _checkedRules;
  bool _checking = false;
  // The list whose check failed, checked again once after a while, by a
  // refresh, or when the list changes.
  List<String>? _failedRules;
  Timer? _checkRetry;
  // Asks again for an app list the host is still reading, while the wait
  // that started with its first ask lasts. A timer, not the wall clock, ends
  // the wait: tests run timers on their own clock.
  Timer? _appsRetry, _appsWait;
  // Apps added from a file or a connection; a reload keeps those the host
  // does not list.
  final _added = <_RoutingApp>[];
  // The icons a host sends after its list, for the rows that are built.
  late final _icons = _HostIcons(
    (ids) => DesktopIntegration.channel.invokeMapMethod<Object?, Object?>(
      'routingApplicationIcons',
      {'ids': ids},
    ),
  );
  // The editor's state an open Details dialog follows, set where it changes.
  final _detailsShown = ValueNotifier<(bool, ProcessRuleChecks?)>((true, null));
  // The connections view's list by key, in the order of their last change.
  final _connections = <int, RecentConnection>{};
  final connectionSearch = TextEditingController();
  int _connectionsEpoch = 0, _connectionsSeq = 0;
  bool _connectionsRead = false, _readingConnections = false;
  Timer? _connectionsTimer;
  // The open preset and the rules chosen from it.
  String? _preset;
  Set<String>? _presetChosen;
  // The app list's chosen group; a search can show another one.
  _AppGroup _group = _AppGroup.apps;
  // Saved from this editor, with no edit since: the heading says so.
  bool _justSaved = false;

  String get platform => widget.linux
      ? 'linux'
      : widget.windows
      ? 'windows'
      : 'macos';
  String get platformName => PerAppProfile.platformLabel(platform);
  bool get enabled => widget.enabled && !working;
  String _written(String process) =>
      widget.windows ? process.toLowerCase() : process;

  /// A rule as rules compare. The core decides which rules name the same app,
  /// as it decides routing: a rule saved for one version of an app is the
  /// app list's rule for its next. Before the core answered, the text
  /// compares. "children:" stays: it is another rule of that app.
  String identity(String process) {
    final inner = innerRule(process);
    final written = _written(inner);
    final same = _same[written] ?? written;
    return inner == process ? same : 'children:$same';
  }

  PerAppProfile get profile => PerAppProfile(platform, mode, selections, {
    for (final MapEntry(:key, :value) in targets.entries)
      if (selections.contains(key)) key: value,
  });

  @override
  void initState() {
    super.initState();
    search.addListener(() => draft.search = search.text);
    input.addListener(() => draft.input = input.text);
    draft.save = _save;
    draft.summary = _summaryText;
    draft.returnToSelected = _returnToSelected;
    _detailsChanged();
    _loadApps();
    if (view == _AppView.connections) _watchConnections();
    if (view != _AppView.selected) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) widget.onSubView?.call(view != _AppView.selected);
      });
    }
  }

  @override
  void didUpdateWidget(covariant PerAppRoutingEditor oldWidget) {
    super.didUpdateWidget(oldWidget);
    // The page is built now; an open Details follows after this frame.
    if (oldWidget.enabled != widget.enabled) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _detailsChanged();
      });
    }
  }

  /// Tells an open Details dialog that [enabled] or [checks] changed. Call
  /// where they change, outside a build.
  void _detailsChanged() => _detailsShown.value = (enabled, checks);

  @override
  void dispose() {
    if (draft.save == _save) draft.save = null;
    if (draft.summary == _summaryText) draft.summary = null;
    if (draft.returnToSelected == _returnToSelected) {
      draft.returnToSelected = null;
    }
    _connectionsTimer?.cancel();
    _checkRetry?.cancel();
    _appsRetry?.cancel();
    _appsWait?.cancel();
    _detailsShown.dispose();
    _icons.dispose();
    search.dispose();
    input.dispose();
    connectionSearch.dispose();
    super.dispose();
  }

  /// The rules of [text], one a line, each once as rules compare here, and
  /// their [targets] keyed by the spelling that stays, as the core takes
  /// them. The first spelling stays with its own target, else the first, in
  /// list order, of the spellings merged into it, else one written for
  /// another spelling of it: on Windows a Block under "browser.exe" stays
  /// with "Browser.exe" instead of leaving it to the mode. A target of a rule
  /// taken off the list is left out.
  ({List<String> rules, Map<String, String> targets}) _rules(
    String text,
    Map<String, String> targets,
  ) {
    // Explorer's "Copy as path" wraps the path in double quotes, which no
    // process path has.
    String unquoted(String rule) =>
        rule.length > 1 && rule.startsWith('"') && rule.endsWith('"')
        ? rule.substring(1, rule.length - 1).trim()
        : rule;
    // By identity: the spelling that stays and its target.
    final kept = <String, String>{}, chosen = <String, String>{};
    for (final line in text.split('\n')) {
      final rule = unquoted(line.trim());
      if (rule.isEmpty) continue;
      final same = identity(rule);
      kept.putIfAbsent(same, () => rule);
      if (targets[rule] ?? targets[line] case final target?) {
        chosen.putIfAbsent(same, () => target);
      }
    }
    for (final MapEntry(:key, :value) in targets.entries) {
      final same = identity(key);
      if (kept.containsKey(same)) chosen.putIfAbsent(same, () => value);
    }
    return (
      rules: kept.values.toList(),
      targets: {
        for (final MapEntry(key: same, value: rule) in kept.entries)
          if (chosen[same] case final target?) rule: target,
      },
    );
  }

  // Unidentified traffic leads the list; apps follow by name.
  static int _byName(_RoutingApp a, _RoutingApp b) =>
      a.process == unknownOwnerRule || b.process == unknownOwnerRule
      ? (b.process == unknownOwnerRule ? 1 : 0) -
            (a.process == unknownOwnerRule ? 1 : 0)
      : a.name.toLowerCase().compareTo(b.name.toLowerCase());

  // A rule's app in the app list, with that app's name and icon: the app a
  // "children:" or "exact:" rule holds, and the app that a rule written for
  // another version names now.
  _RoutingApp _app(String process) {
    final inner = innerRule(process);
    final named = identity(inner), path = _written(rulePath(process));
    _RoutingApp? hosted;
    for (final app in apps) {
      if (identity(app.process) != named && _written(app.process) != path) {
        continue;
      }
      // Hosts list a saved rule by its file's name; the app has the icon.
      if (hosted == null || !hosted.hasArtwork && app.hasArtwork) {
        hosted = app;
      }
    }
    if (hosted == null) return _RoutingApp(perAppRuleName(process), process);
    if (hosted.process == process) return hosted;
    final suggested = _written(hosted.process) == _written(inner)
        ? hosted.suggested
        : null;
    return _RoutingApp(
      hosted.name,
      process,
      hosted.icon,
      suggested == null || inner == process ? suggested : 'children:$suggested',
      false,
      hosted.iconId,
    );
  }

  /// The app list's group of [app]. Unidentified traffic, a chosen file and a
  /// saved rule that the host did not mark as running are apps.
  _AppGroup _groupOf(_RoutingApp app) =>
      innerRule(app.process).startsWith('service:')
      ? _AppGroup.services
      : app.running
      ? _AppGroup.running
      : _AppGroup.apps;

  /// What kind of app a rule names, when its path does not.
  String? _kind(String process) => process.startsWith('flatpak:')
      ? 'Flatpak'
      : process.startsWith('appimage:')
      ? 'AppImage'
      : process.startsWith('service:')
      ? l10n.perAppKindService
      : null;

  String _ruleKind(String rule) => rule == innerRule(rule)
      ? _innerRuleKind(rulePath(rule))
      : '${_innerRuleKind(rulePath(rule))} · ${l10n.perAppWithChildren}';

  String _innerRuleKind(String process) => process.startsWith('flatpak:')
      ? l10n.perAppFlatpakRule
      : process.startsWith('appimage:')
      ? l10n.perAppAppImageRule
      : process.startsWith('service:')
      ? l10n.perAppServiceRule
      : process.endsWith('.app/')
      ? l10n.appBundleIncludesHelpers
      : l10n.executableRule;

  Future<List<_RoutingApp>> _nativeApps(String method) async {
    final raw = await DesktopIntegration.channel.invokeListMethod<Object?>(
      method,
      method == 'routingApplications'
          // Hosts know programs: a "children:" rule is asked as its program's.
          ? {'processes': selections.map(rulePath).toSet().toList()}
          : null,
    );
    final result = <_RoutingApp>[];
    for (final item in raw ?? []) {
      if (item is! Map || item['process'] is! String) continue;
      final process = item['process'] as String;
      if (process.isEmpty) continue;
      final bytes = item['iconPng'];
      final suggested = item['suggested'];
      final iconId = item['iconId'];
      final icon =
          bytes is Uint8List && bytes.isNotEmpty && bytes.length <= 65536
          ? bytes
          : null;
      result.add(
        _RoutingApp(
          item['name'] is String && (item['name'] as String).isNotEmpty
              ? item['name'] as String
              : perAppRuleName(process),
          process,
          icon,
          suggested is String && suggested.isNotEmpty && suggested != process
              ? suggested
              : null,
          item['running'] == true,
          icon == null && iconId is int ? iconId : null,
        ),
      );
    }
    return result;
  }

  /// Reads the host's app list. While the host is still reading its apps it
  /// answers "busy": the list stays loading and is asked for [again] until
  /// [PerAppRoutingEditor.appListWait] has passed since the first ask, however
  /// many asks that takes.
  Future<void> _loadApps({bool again = false}) async {
    _appsRetry?.cancel();
    if (!again) {
      _appsWait?.cancel();
      _appsWait = Timer(widget.appListWait, () {});
      setState(() {
        loading = true;
        notice = null;
        appListFailed = false;
        _checkAgain(); // a refresh counts the running programs again
      });
    }
    final unknown = _RoutingApp(l10n.perAppUnknownOwner, unknownOwnerRule);
    var waiting = false;
    try {
      // Hosts list saved rules too, "-1" among them.
      final values = (await _nativeApps(
        'routingApplications',
      )).where((app) => app.process != unknownOwnerRule).toList();
      if (mounted) {
        setState(() {
          // The new list's icons have new ids.
          _icons.reset({
            for (final app in values)
              if (app.iconId case final id?) id,
          });
          final hosted = {for (final app in values) identity(app.process)};
          apps = [
            unknown,
            ...values,
            ..._added.where((app) => !hosted.contains(identity(app.process))),
          ]..sort(_byName);
          _spellOffered();
          _checkAgain(); // the core is asked about these apps
        });
      }
    } on Object catch (error) {
      if (error is PlatformException &&
          error.code == 'busy' &&
          (_appsWait?.isActive ?? false) &&
          mounted) {
        waiting = true;
        _appsRetry = Timer(
          widget.appListRetryDelay,
          () => _loadApps(again: true),
        );
      } else if (mounted) {
        setState(() {
          _icons.reset(const {});
          apps = [unknown, ..._added]..sort(_byName);
          appListFailed = true;
        });
      }
    } finally {
      if (mounted && !waiting) {
        setState(() {
          loading = false;
          if (notice == l10n.loadingApps) notice = null;
        });
      }
    }
  }

  /// Gives the apps a provider named the app list's own rules on macOS, where
  /// a program's name is compared by letter case and "firefox" would match
  /// nothing; the bundle's rule also takes its helpers. A name of no app here
  /// stays as written. Call within setState, once [apps] are read.
  void _spellOffered() {
    if (draft.offered case (_, final offer)? when platform == 'macos') {
      draft.settings = withOfferedBundles(
        draft.settings,
        draft._saved,
        offer,
        apps: [for (final app in apps) (app.name, app.process)],
      );
    }
  }

  /// Checks the list again at once, also one whose check failed. Call within
  /// setState.
  void _checkAgain() {
    _checkedRules = null;
    _failedRules = null;
    _checkRetry?.cancel();
  }

  // Checks follow the list after each change; one runs at a time. A list
  // whose check failed waits for its one retry unless it changes.
  void _ensureChecks() {
    if (_failedRules != null && !listEquals(_failedRules, selections)) {
      _checkRetry?.cancel();
      _failedRules = null;
    }
    if (widget.checkRules == null ||
        _checking ||
        _failedRules != null ||
        listEquals(_checkedRules, selections))
      return;
    WidgetsBinding.instance.addPostFrameCallback((_) => _runChecks());
    // Called as a check ends, outside a frame, the next one waits for one.
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  Future<void> _runChecks({bool retry = false}) async {
    final check = widget.checkRules;
    final rules = List.of(selections);
    if (check == null || _checking || !mounted) return;
    if (_failedRules != null && !retry) return;
    if (listEquals(rules, _checkedRules)) return;
    _checkedRules = rules;
    // The core checks no more rules than routing takes. The line under the
    // editor says so while the list is over the limit, and the last list's
    // checks stay until it is within it.
    if (rules.length > 256) return;
    _checking = true;
    try {
      final asked = rules.where((rule) => rule != unknownOwnerRule).toList();
      final listed = {
        for (final app in apps)
          if (app.process != unknownOwnerRule) innerRule(app.process),
      }.take(4096).toList();
      final result = asked.isEmpty
          ? const ProcessRuleChecks({})
          : await check(asked, apps: listed);
      _failedRules = null;
      if (mounted && listEquals(rules, _checkedRules)) {
        setState(() {
          checks = result;
          _same = {
            for (final MapEntry(key: app, value: rule) in result.same.entries)
              _written(innerRule(app)): _written(innerRule(rule)),
          };
        });
        _detailsChanged();
      }
    } on Object {
      if (mounted) {
        setState(() {
          checks = null;
          _same = const {};
        });
        _detailsChanged();
      }
      // Unless a refresh asked again meanwhile, this list is checked once
      // more after a while; the build that shows a change checks it at once.
      if (mounted && listEquals(rules, _checkedRules)) {
        _checkedRules = null;
        _failedRules = rules;
        if (!retry) {
          _checkRetry = Timer(widget.checkRetryDelay, () {
            if (mounted && listEquals(_failedRules, selections)) {
              _runChecks(retry: true);
            }
          });
        }
      }
    } finally {
      _checking = false;
      if (mounted) _ensureChecks();
    }
  }

  /// Follows a change of the list; call within setState. A
  /// rule taken off the list, by any of the ways to take one off, takes its
  /// target with it, so added again it follows the mode.
  void _countChanged() {
    targets = {
      for (final MapEntry(:key, :value) in targets.entries)
        if (selections.contains(key)) key: value,
    };
  }

  /// Why Save refuses the list as it is: more rules than routing takes, or
  /// no app while the mode is active. Worked out on each build, it is said
  /// for as long as it holds, whatever else is said or cleared meanwhile.
  String? get _listProblem => selections.length > 256
      ? l10n.perAppTooManyRules(selections.length)
      : selections.isEmpty && mode != 'off'
      ? l10n.perAppNeedsOneApp
      : null;

  /// Replaces a rule in place; its target moves with it.
  void _replaceRule(String old, String rule) {
    var index = selections.indexOf(old);
    if (index < 0) {
      index = selections.indexWhere(
        (value) => identity(value) == identity(old),
      );
    }
    if (index < 0) return;
    // Another rule for the same app, not the one being replaced: the core
    // answers that a path's rule and its "exact:" rule name one app. That
    // rule stays, as it is written, with its own target, else this one's.
    final present = [
      for (var i = 0; i < selections.length; i++)
        if (i != index) selections[i],
    ].where((value) => identity(value) == identity(rule)).firstOrNull;
    setState(() {
      final next = List.of(selections);
      final replaced = next[index], kept = present ?? rule;
      if (present != null) {
        next.removeAt(index);
      } else {
        next[index] = rule;
        draft._replaced[rule] = draft._replaced.remove(replaced) ?? replaced;
      }
      final target = targets[replaced];
      targets = {
        for (final MapEntry(:key, :value) in targets.entries)
          if (key != replaced || key == kept) key: value,
        if (target != null && !targets.containsKey(kept)) kept: target,
      };
      selections = next;
    });
  }

  /// The rule for one path only ("exact:"): its own path when that is on this
  /// computer, else the version that is, the one most programs run from.
  String _exactRule(String rule) {
    final inner = innerRule(rule);
    if (inner.startsWith('exact:')) return rule;
    final versions =
        checks?.rules[rule]?.versions ?? const <ProcessRuleVersion>[];
    final path = versions.isEmpty || versions.any((version) => version.own)
        ? inner
        : versions.reduce((a, b) => b.running > a.running ? b : a).path;
    return '${inner == rule ? '' : 'children:'}exact:$path';
  }

  /// A rule's versions as they differ from the rule's own path: from the
  /// folder before the first that differs, "Python\3.13\python.exe".
  List<String> _versionLabels(String rule, List<String> paths) {
    final separator = widget.windows ? RegExp(r'[\\/]') : RegExp('/');
    final own = rule.split(separator);
    var start = own.length;
    for (final path in paths) {
      final parts = path.split(separator);
      if (parts.length != own.length) return paths;
      final differs = [
        for (var i = 0; i < own.length; i++)
          if (_written(parts[i]) != _written(own[i])) i,
      ];
      if (differs.isNotEmpty && differs.first < start) start = differs.first;
    }
    if (start == own.length) return paths;
    if (start > 0) start--;
    return [
      for (final path in paths)
        path.split(separator).sublist(start).join(widget.windows ? r'\' : '/'),
    ];
  }

  String _warningText(String code) => switch (code) {
    'missing' => l10n.perAppWarningMissing,
    'folder' => l10n.perAppWarningFolder,
    'notFolder' => l10n.perAppWarningNotFolder,
    'script' => l10n.perAppWarningScript,
    'symlink' => l10n.perAppWarningSymlink,
    'case' => l10n.perAppWarningCase,
    'launcher' => l10n.perAppWarningLauncher,
    'wsl' => l10n.perAppWarningWsl,
    'bundleName' => l10n.perAppWarningBundleName,
    'moved' => l10n.perAppWarningMoved,
    _ => l10n.perAppWarningUnknown,
  };

  Widget _ruleStatus(_RoutingApp app) {
    final muted = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    if (app.process == unknownOwnerRule) {
      return Text(l10n.perAppUnknownOwnerHelp, style: muted);
    }
    final check = checks?.rules[app.process];
    final running = checks?.listed == true && check != null
        ? check.running > 0
              ? l10n.perAppRunningNow(check.running)
              : l10n.perAppNotRunning
        : null;
    final warnings = check?.warnings ?? const <(String, String?)>[];
    // Programs run from two of the rule's versions at once: it takes both. A
    // build that an updater left on the disk, with nothing running from it,
    // is no second app.
    final versions = check?.versions ?? const <ProcessRuleVersion>[];
    final hasOwn = versions.any((version) => version.own);
    final used = versions.where((version) => version.running > 0);
    final also = used.length < 2
        ? const <String>[]
        : _versionLabels(rulePath(app.process), [
            for (final version in used.skip(hasOwn ? 0 : 1))
              if (!version.own) version.path,
          ]);
    final warningColor = statusToneColors(context, StatusTone.warning).$1;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text([_ruleKind(app.process), ?running].join(' · ')),
        if (also.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Wrap(
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Padding(
                      padding: const EdgeInsets.only(top: 2),
                      child: Icon(
                        CupertinoIcons.info,
                        size: 16,
                        color: muted.color,
                      ),
                    ),
                    const SizedBox(width: 6),
                    Flexible(
                      child: Text(
                        also.length == 1
                            ? l10n.perAppAlsoMatches(also.first)
                            : l10n.perAppAlsoMatchesMore(
                                also.first,
                                also.length - 1,
                              ),
                        key: Key('per-app-also:${app.process}'),
                        style: muted,
                      ),
                    ),
                  ],
                ),
                if (hasOwn)
                  TextButton(
                    key: Key('per-app-only-this:${app.process}'),
                    onPressed: enabled
                        ? () =>
                              _replaceRule(app.process, _exactRule(app.process))
                        : null,
                    child: Text(l10n.perAppOnlyThisVersion),
                  ),
              ],
            ),
          ),
        for (final (code, suggestion) in warnings)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Padding(
                  padding: const EdgeInsets.only(top: 2),
                  child: Icon(
                    CupertinoIcons.exclamationmark_triangle,
                    size: 14,
                    color: warningColor,
                  ),
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        _warningText(code),
                        key: Key('per-app-warning:${app.process}:$code'),
                        style: TextStyle(color: warningColor),
                      ),
                      if (suggestion != null)
                        Wrap(
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              l10n.perAppSuggestedRule(suggestion),
                              style: muted,
                            ),
                            TextButton(
                              key: Key('per-app-use:${app.process}:$code'),
                              onPressed: enabled
                                  ? () => _replaceRule(app.process, suggestion)
                                  : null,
                              child: Text(l10n.perAppUseSuggested),
                            ),
                          ],
                        ),
                    ],
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }

  /// Tells whether [action] finished; a failure shows its reason here.
  Future<bool> _operation(Future<void> Function() action) async {
    setState(() {
      working = true;
      notice = null;
    });
    // An open Details holds its switches from this frame on.
    _detailsChanged();
    try {
      await action();
      return true;
    } on FormatException catch (error) {
      // The line on the list already says that one, and goes with it.
      if (mounted && error.message != _listProblem) {
        setState(() => notice = error.message);
      }
    } on PlatformException catch (error) {
      if (mounted)
        setState(
          () => notice = switch (error.code) {
            'launcher_application' => l10n.perAppLauncherRule,
            // The file picker took none of the chosen files: too many, a
            // path too long, or no program.
            'invalid_applications' ||
            'picker_failed' => l10n.perAppPickerRefused,
            _ => l10n.perAppOperationFailed,
          },
        );
    } on Object {
      if (mounted) setState(() => notice = l10n.perAppOperationFailed);
    } finally {
      if (mounted) {
        setState(() => working = false);
        _detailsChanged();
      }
    }
    return false;
  }

  void _returnToSelected() {
    if (view == _AppView.selected) return;
    setState(() => view = _AppView.selected);
    _connectionsTimer?.cancel();
    _connectionsTimer = null;
  }

  void _show(_AppView next) {
    if (view == _AppView.connections && next != _AppView.connections) {
      connectionSearch.clear();
    }
    if (next != _AppView.picker) {
      _preset = null;
      _presetChosen = null;
    }
    setState(() {
      view = next;
      notice = null;
    });
    if (next == _AppView.connections) {
      _watchConnections();
    } else {
      _connectionsTimer?.cancel();
      _connectionsTimer = null;
    }
  }

  // The list follows the core once a second while it is shown.
  void _watchConnections() {
    _connectionsTimer?.cancel();
    _readConnections();
    _connectionsTimer = Timer.periodic(
      const Duration(seconds: 1),
      (_) => _readConnections(),
    );
  }

  Future<void> _readConnections() async {
    final read = widget.readConnections;
    if (read == null || _readingConnections) return;
    _readingConnections = true;
    try {
      final result = await read(
        epoch: _connectionsEpoch,
        after: _connectionsSeq,
      );
      if (!mounted) return;
      setState(() {
        if (result.epoch != _connectionsEpoch) _connections.clear();
        _connectionsEpoch = result.epoch;
        _connectionsSeq = result.seq;
        for (final connection in result.connections) {
          _connections.remove(connection.key);
          _connections[connection.key] = connection;
        }
        while (_connections.length > 500) {
          _connections.remove(_connections.keys.first);
        }
        _connectionsRead = true;
      });
    } on Object {
      // No running tunnel answers on macOS and Android.
      if (mounted) {
        setState(() {
          _connections.clear();
          _connectionsEpoch = _connectionsSeq = 0;
          _connectionsRead = true;
        });
      }
    } finally {
      _readingConnections = false;
    }
  }

  String _connectionApp(RecentConnection connection) =>
      switch (connection.owner) {
        // A sandbox, a mount or a shared service host names its app by rule.
        'found' when connection.app.isNotEmpty => _app(connection.app).name,
        // A program in a folder of versions, such as Claude Code's
        // .../claude/versions/2.1.300, is named after the folder's owner.
        'found' when connection.path.isNotEmpty => perAppRuleName(
          RegExp(r'[\\/]versions[\\/][^\\/]+$').hasMatch(connection.path)
              ? connection.path.substring(
                  0,
                  connection.path.lastIndexOf(RegExp(r'[\\/]')) + 1,
                )
              : connection.path,
        ),
        'found' => connection.name,
        'unknown' => l10n.perAppUnknownOwner,
        _ => l10n.perAppConnectionNoApp,
      };

  // A Windows path as Windows compares it: either separator, any case.
  static String _foldedPath(String path) =>
      path.replaceAll(RegExp(r'[\\/]+'), r'\').toLowerCase();

  // The folder Windows runs from, which holds its shared service host.
  static final _systemRoot = _foldedPath(
    Platform.environment['SystemRoot'] ??
        Platform.environment['windir'] ??
        r'C:\Windows',
  ).replaceAll(RegExp(r'\\$'), '');

  // Windows's shared service host: %SystemRoot%\System32\svchost.exe or its
  // SysWOW64 copy. By name, with or without ".exe" as the core takes it,
  // only when the core gave no path: an svchost.exe elsewhere is a program
  // of its own.
  static bool _systemServiceHost(String path, String name) {
    if (path.isEmpty) {
      final file = name.toLowerCase();
      return file == 'svchost' || file == 'svchost.exe';
    }
    final folded = _foldedPath(path);
    return folded == '$_systemRoot\\system32\\svchost.exe' ||
        folded == '$_systemRoot\\syswow64\\svchost.exe';
  }

  // A shared Windows service host whose services the core did not name: the
  // core names one only when the host runs just that one, and the host's
  // program rule would take every Windows service.
  bool _serviceHost(RecentConnection connection) =>
      widget.windows &&
      connection.app.isEmpty &&
      _systemServiceHost(connection.path, connection.name);

  // A rule for that host's program, by its path or its name alone, which
  // takes every Windows service it runs.
  bool _serviceHostRule(String rule) {
    final program = rulePath(rule);
    return program.contains(RegExp(r'[\\/]'))
        ? _systemServiceHost(program, '')
        : _systemServiceHost('', program);
  }

  // The rule a connection's program gets: the app's rule when its path does
  // not name it, the host's update-proof rule, as for a picked app, else the
  // program's bundle on macOS, else its path. A shared service host gets none.
  Future<String?> _connectionRule(RecentConnection connection) async {
    if (_serviceHost(connection)) return null;
    if (connection.app.isNotEmpty) return connection.app;
    final path = connection.path;
    final rule = widget.windows ? path.replaceAll('/', r'\') : path;
    try {
      // The host reads this one path, not the whole app list.
      final suggested = await DesktopIntegration.channel.invokeMethod<Object?>(
        'routingApplicationRule',
        {'path': rule},
      );
      if (suggested is String && suggested.isNotEmpty && suggested != rule) {
        return suggested;
      }
    } on Object {
      // The path still names the program.
    }
    if (platform == 'macos') {
      final bundle = rule.indexOf('.app/');
      if (bundle > 0) return rule.substring(0, bundle + 5);
    }
    return rule;
  }

  Future<void> _addConnectionApp(RecentConnection connection) =>
      _operation(() async {
        final rule = await _connectionRule(connection);
        if (rule == null || !mounted) return;
        setState(() {
          final listed = _rules([...selections, rule].join('\n'), targets);
          selections = listed.rules;
          targets = listed.targets;
          if (!apps.any((app) => identity(app.process) == identity(rule))) {
            apps = [...apps, _RoutingApp(perAppRuleName(rule), rule)]
              ..sort(_byName);
            _added.add(_RoutingApp(perAppRuleName(rule), rule));
          }
          notice = l10n.perAppConnectionAdded(perAppRuleName(rule));
        });
      });

  // Whether a listed rule already names the program: its app's rule, its
  // path, a folder holding it, or its file name; a "children:" rule also the
  // program that the one it names started. The core's own matcher decides
  // routing.
  bool _covers(String listed, RecentConnection connection) {
    final rule = innerRule(listed);
    if (rule != listed && _coversPath(rule, connection.via)) return true;
    final app = connection.app;
    if (app.isNotEmpty) {
      if (identity(rule) == identity(app)) return true;
      // A folder of AppImages holds the image.
      if (app.startsWith('appimage:') &&
          rule.startsWith('appimage:') &&
          rule.endsWith('/') &&
          app.startsWith(rule)) {
        return true;
      }
    }
    return _coversPath(rule, connection.path);
  }

  bool _coversPath(String rule, String path) {
    if (path.isEmpty) return false;
    final windows = widget.windows;
    String normal(String value) =>
        _written(windows ? value.replaceAll('/', r'\') : value);
    final program = normal(path), named = normal(rulePath(rule));
    if (named == program) return true;
    if (named.endsWith('/') || named.endsWith(r'\')) {
      return program.startsWith(named);
    }
    if (named.contains('/') || named.contains(r'\')) return false;
    final file = program.substring(
      program.lastIndexOf(windows ? r'\' : '/') + 1,
    );
    return file == named || windows && file == '$named.exe';
  }

  // The listed app whose program started a connection's program.
  String _startedBy(String via) =>
      selections
          .map(_app)
          .where((app) => _coversPath(innerRule(app.process), via))
          .firstOrNull
          ?.name ??
      perAppRuleName(via);

  String _connectionRoute(RecentConnection connection) {
    final policyLabel = _policyRouteLabel(connection);
    if (policyLabel != null) return policyLabel;
    return switch (connection.kind) {
      'direct' => l10n.perAppConnectionDirect,
      'block' => l10n.perAppConnectionBlocked,
      'dns' => l10n.perAppConnectionDns,
      'routing' => l10n.perAppConnectionRouting,
      'proxy' => _chosenThrough(connection) ?? l10n.perAppConnectionProxy,
      _ => l10n.perAppConnectionProxy,
    };
  }

  String? _policyRouteLabel(RecentConnection connection) {
    if (!connection.hasPolicyOwnership) return null;
    final resolved =
        widget.policyRevisionLabels?.resolve(connection) ??
        (connection.policyGroupLabel != null ||
                connection.policyServerLabel != null
            ? ResolvedConnectionPolicyLabel(
                groupName: connection.policyGroupLabel,
                memberName: connection.policyMemberLabel,
                serverName: connection.policyServerLabel,
              )
            : null);
    if (resolved == null) {
      return connection.kind == 'block'
          ? l10n.perAppConnectionBlocked
          : l10n.policyConnectionHistoricalUnavailable;
    }
    if (resolved.groupName case final group?) {
      if (connection.kind == 'block') {
        return l10n.connectionPolicyGroupBlocked(group);
      }
      if (resolved.memberName case final member?) {
        return l10n.connectionPolicyGroupExit(group, member);
      }
      return group;
    }
    if (resolved.serverName case final server?) {
      return connection.kind == 'block'
          ? l10n.connectionPolicyServerBlocked(server)
          : l10n.perAppConnectionServer(server);
    }
    return null;
  }

  // The outbound of a per-app server or local proxy target: elarni-app-...,
  // or elarni<N>-app-... beside a routing profile's own elarni- tags.
  static final _perAppOutbound = RegExp(r'^elarni\d*-app-');

  // What a per-app outbound took a connection through, as the saved rules
  // covering its program chose; null unless they name one known server or a
  // proxy. The main server's outbound says nothing of a target, and neither
  // do the rules for a connection routed before a covering rule's target
  // last changed: the rules saved then chose it.
  String? _chosenThrough(RecentConnection connection) {
    if (!_perAppOutbound.hasMatch(connection.outbound)) return null;
    for (final MapEntry(key: rule, value: changed)
        in draft._targetsChanged.entries) {
      if (connection.time.isBefore(changed) && _covers(rule, connection)) {
        return null;
      }
    }
    final saved = widget.settings;
    final chosen = {
      for (final rule in saved.perAppProcesses)
        if (_covers(rule, connection)) saved.perAppTargets[rule] ?? '',
    };
    if (chosen.length != 1) return null;
    final target = chosen.single;
    if (target.startsWith('proxy:')) {
      return l10n.perAppConnectionLocalProxy(_proxyAddress(target));
    }
    if (!target.startsWith('node:')) return null;
    final name = _serverLabels[target.substring(5)];
    return name == null ? null : l10n.perAppConnectionServer(name);
  }

  Widget _connectionRow(RecentConnection connection) {
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    final time = connection.time;
    String two(int value) => value.toString().padLeft(2, '0');
    final outsideList =
        connection.owner == 'found' &&
        !connection.listed &&
        !selections.any((rule) => _covers(rule, connection));
    // It says why it has no Add button, or why a listed rule for the host's
    // program takes this connection: that rule takes every Windows service.
    final serviceHost =
        outsideList && _serviceHost(connection) ||
        widget.windows &&
            _systemServiceHost(connection.path, connection.name) &&
            selections.any(
              (rule) => _serviceHostRule(rule) && _covers(rule, connection),
            );
    final canAdd =
        outsideList &&
        !serviceHost &&
        (connection.path.isNotEmpty || connection.app.isNotEmpty);
    final address = connection.host.contains(':')
        ? '[${connection.host}]:${connection.port}'
        : '${connection.host}:${connection.port}';
    return Column(
      children: [
        ListTile(
          key: Key('per-app-connection-${connection.key}'),
          contentPadding: const EdgeInsets.symmetric(horizontal: 4),
          leading: Icon(switch (connection.owner) {
            'found' => CupertinoIcons.app,
            'unknown' => CupertinoIcons.question_square,
            _ => CupertinoIcons.globe,
          }, size: 22),
          title: Text(_connectionApp(connection)),
          subtitle: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                '$address · ${connection.network.toUpperCase()}',
                style: subtle,
              ),
              Text(switch (connection.before) {
                'reset' => l10n.perAppConnectionOpenedReset,
                'kept' => l10n.perAppConnectionOpenedKept,
                _ => [
                  _connectionRoute(connection),
                  if (connection.listed) l10n.perAppConnectionListed,
                  if (connection.unlisted) l10n.perAppConnectionNotListed,
                ].join(' · '),
              }, style: subtle),
              if (serviceHost)
                Text(l10n.perAppConnectionServiceHost, style: subtle),
              if (connection.via.isNotEmpty)
                Text(
                  l10n.perAppConnectionStartedBy(_startedBy(connection.via)),
                  style: subtle,
                ),
              if (connection.path.isNotEmpty)
                Text(
                  connection.path,
                  style: subtle.copyWith(fontSize: 12),
                  overflow: TextOverflow.ellipsis,
                ),
            ],
          ),
          trailing: Wrap(
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            children: [
              Text(
                '${two(time.hour)}:${two(time.minute)}:${two(time.second)}',
                style: subtle,
              ),
              if (canAdd)
                TextButton(
                  key: Key('per-app-add-connection-${connection.key}'),
                  onPressed: enabled
                      ? () => _addConnectionApp(connection)
                      : null,
                  child: Text(l10n.perAppConnectionAdd),
                ),
            ],
          ),
        ),
        const Divider(height: 1),
      ],
    );
  }

  Widget _connectionsView() {
    final query = connectionSearch.text.trim().toLowerCase();
    final visible =
        _connections.values
            .where(
              (connection) =>
                  '${_connectionApp(connection)} ${connection.path} ${connection.host}'
                      .toLowerCase()
                      .contains(query),
            )
            .toList()
          ..sort((a, b) => b.key.compareTo(a.key));
    final subtle = TextStyle(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    // Listed apps whose connections from before connecting skip per-app
    // routing: on macOS all of them, elsewhere those the system kept.
    final restart = {
      for (final connection in _connections.values)
        if (connection.before == 'kept')
          selections
                  .where((rule) => _covers(rule, connection))
                  .map((rule) => _app(rule).name)
                  .firstOrNull ??
              _connectionApp(connection),
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _heading(l10n.perAppConnections, help: l10n.perAppConnectionsHelp),
        if (restart.isNotEmpty) ...[
          const SizedBox(height: 8),
          Text(
            l10n.perAppConnectionsRestart(restart.join(', ')),
            key: const Key('per-app-connections-restart'),
          ),
        ],
        // Outside VPN mode turning per-app routing on and saving names no app.
        // Settings not read yet are defaults, which say nothing of either.
        if (widget.settingsLoaded && !widget.settings.xrayTunEnabled) ...[
          const SizedBox(height: 8),
          Text(
            l10n.perAppConnectionsNotApplied,
            key: const Key('per-app-connections-not-applied'),
            style: subtle,
          ),
        ] else if (widget.settingsLoaded &&
            widget.settings.perAppMode == 'off') ...[
          const SizedBox(height: 8),
          Text(
            l10n.perAppConnectionsOff,
            key: const Key('per-app-connections-off'),
            style: subtle,
          ),
        ],
        const SizedBox(height: 12),
        TextField(
          key: const Key('per-app-connections-search'),
          controller: connectionSearch,
          onChanged: (_) => setState(() {}),
          decoration: InputDecoration(
            hintText: l10n.perAppConnectionsSearch,
            prefixIcon: const Icon(CupertinoIcons.search, size: 18),
          ),
        ),
        const SizedBox(height: 8),
        if (!_connectionsRead)
          const LinearProgressIndicator()
        else if (_connectionsEpoch == 0)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 24),
            child: Text(l10n.perAppConnectionsDisconnected, style: subtle),
          )
        else if (visible.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 24),
            child: Text(l10n.perAppConnectionsEmpty, style: subtle),
          )
        else
          SizedBox(
            height: 420,
            child: ListView(
              children: [
                for (final connection in visible.take(200))
                  _connectionRow(connection),
              ],
            ),
          ),
        _footer([
          FilledButton(
            onPressed: () => _show(_AppView.selected),
            child: Text(l10n.done),
          ),
        ]),
      ],
    );
  }

  Future<void> _chooseFile() => _operation(() async {
    final values = await _nativeApps('pickRoutingApplications');
    if (!mounted) return;
    setState(() {
      final listed = _rules(
        [...selections, ...values.map((app) => app.process)].join('\n'),
        targets,
      );
      selections = listed.rules;
      targets = listed.targets;
      final known = apps.map((app) => identity(app.process)).toSet();
      final chosen = values
          .where((app) => known.add(identity(app.process)))
          .toList();
      apps.addAll(chosen);
      _added.addAll(chosen);
      apps.sort(_byName);
    });
  });

  Future<void> _paste() => _operation(() async {
    final data = await Clipboard.getData('text/plain');
    if (!mounted) return;
    setState(() {
      final pasted = data?.text ?? '';
      draft.inputOpened = pasted;
      input.text = pasted;
      view = _AppView.paste;
    });
  });

  void _updateRules() {
    final listed = _rules(input.text, targets);
    // Checked as Save checks it, targets included.
    final error = PerAppProfile(
      platform,
      mode,
      listed.rules,
      listed.targets,
    ).validationErrorFor(draft.settings, name: _appName, edited: true);
    if (error != null) {
      setState(() => notice = error);
      return;
    }
    setState(() {
      selections = listed.rules;
      targets = listed.targets;
      view = _AppView.picker;
      notice = null;
    });
  }

  // An app without a target of its own follows the mode.
  String get _modeTarget => mode == 'bypass' ? 'direct' : 'routing';
  static const _askProxy = 'ask-proxy';

  String _targetLabel(String target) => switch (target) {
    'direct' => l10n.targetDirect,
    'routing' => l10n.targetFollowRouting,
    'block' => l10n.targetBlock,
    final value when value.startsWith('proxy:') => l10n.targetLocalProxy(
      _proxyAddress(value),
    ),
    final value when value.startsWith('node:') =>
      _serverLabels[value.substring(5)] ?? l10n.targetMissingServer,
    _ => target,
  };

  // A proxy target's host and port.
  static String _proxyAddress(String target) =>
      Uri.tryParse(target.substring(6))?.authority ?? target.substring(6);

  // The labels of the offered servers by ID, made once for each list of
  // them: the target menus and the connections list ask on every build.
  List<(String, String, String, String)>? _labelled;
  Map<String, String> _labels = const {};
  Map<String, String> get _serverLabels {
    if (!identical(_labelled, widget.servers)) {
      _labelled = widget.servers;
      _labels = serverLabels(widget.servers);
    }
    return _labels;
  }

  // Whether the VPN leaves some destinations out, as the route builder
  // (Vendor/libXray/share/windows_routes.go) reads the settings: Block
  // traffic without VPN and Include all networks add both default routes,
  // and excluded routes come off whatever is included. Block, server and
  // local proxy targets act on nothing else. Outside VPN mode the routes are
  // not used.
  bool get _routesNarrowed {
    final settings = draft.settings;
    if (!settings.xrayTunEnabled) return false;
    final all = settings.includeAllNetworks || settings.blockWithoutVPN;
    for (final family in [InternetAddressType.IPv4, InternetAddressType.IPv6]) {
      if (!all && !_coversFamily(settings.includedRoutes, family) ||
          settings.excludedRoutes.any(
            (route) => _prefix(route)?.$1.type == family,
          )) {
        return true;
      }
    }
    return false;
  }

  // A route as (network, prefix length); null when it is none.
  static (InternetAddress, int)? _prefix(String route) {
    final parts = route.trim().split('/');
    if (parts.length != 2) return null;
    final address = InternetAddress.tryParse(parts[0]);
    final bits = int.tryParse(parts[1]);
    if (address == null ||
        bits == null ||
        bits < 0 ||
        bits > address.rawAddress.length * 8) {
      return null;
    }
    return (address, bits);
  }

  // Whether [routes] together hold every address of [family]: 0.0.0.0/1 and
  // 128.0.0.0/1 do, as 0.0.0.0/0 does.
  static bool _coversFamily(List<String> routes, InternetAddressType family) {
    final size = family == InternetAddressType.IPv4 ? 32 : 128;
    final ranges = <(BigInt, BigInt)>[];
    for (final route in routes) {
      final prefix = _prefix(route);
      if (prefix == null || prefix.$1.type != family) continue;
      final (address, bits) = prefix;
      var start = BigInt.zero;
      for (final byte in address.rawAddress) {
        start = (start << 8) | BigInt.from(byte);
      }
      final span = BigInt.one << (size - bits);
      // The network the route names, without any host bits written after it.
      start -= start % span;
      ranges.add((start, start + span));
    }
    ranges.sort((a, b) => a.$1.compareTo(b.$1));
    var covered = BigInt.zero;
    for (final (start, end) in ranges) {
      if (start > covered) return false;
      if (end > covered) covered = end;
    }
    return covered == BigInt.one << size;
  }

  Widget _targetSelect(
    String process, {
    double? width = 240,
    bool unsaved = false,
  }) {
    final current = targets[process] ?? _modeTarget;
    final base = [
      'direct',
      'routing',
      'block',
      if (current.startsWith('proxy:')) current,
    ];
    final serverValues = [
      for (final server in widget.servers) 'node:${server.$1}',
      // A deleted server stays visible until another target replaces it.
      if (current.startsWith('node:') &&
          !widget.servers.any((server) => 'node:${server.$1}' == current))
        current,
    ];
    return SizedBox(
      width: width,
      child: ElarniSelect<String>(
        key: Key('per-app-target:$process'),
        value: current,
        isExpanded: true,
        borderColor: unsaved
            ? statusToneColors(context, StatusTone.warning).$1
            : null,
        selectedChild: unsaved ? _unsavedValue(_targetLabel(current)) : null,
        headings: {
          if (serverValues.isNotEmpty) base.length + 1: l10n.servers,
        },
        items: [
          for (final value in base)
            DropdownMenuItem(value: value, child: Text(_targetLabel(value))),
          DropdownMenuItem(
            value: _askProxy,
            child: Text(l10n.localProxyEllipsis),
          ),
          for (final value in serverValues)
            DropdownMenuItem(value: value, child: Text(_targetLabel(value))),
        ],
        onChanged: enabled && mode != 'off'
            ? (value) async {
                final target = value == _askProxy
                    ? await _proxyTarget(targets[process])
                    : value;
                if (target == null || !mounted) return;
                // The saved target again stays as it was saved, though it
                // names the mode's own.
                final saved =
                    draft._saved.perAppTargets[_changes().kept[process]];
                setState(
                  () => targets = {
                    for (final MapEntry(:key, :value) in targets.entries)
                      if (key != process) key: value,
                    if (target != _modeTarget || target == saved)
                      process: target,
                  },
                );
              }
            : null,
      ),
    );
  }

  Future<String?> _proxyTarget(String? current) => showDialog<String>(
    context: context,
    builder: (context) => _ProxyDialog(
      initial: current != null && current.startsWith('proxy:')
          ? current.substring(6)
          : 'socks5://127.0.0.1:1080',
      settings: draft.settings,
    ),
  );

  /// The name this editor shows for [rule]'s app.
  String _appName(String rule) => _app(rule).name;

  /// Saves the draft; a save from Add apps goes back to the list, whose
  /// heading then says it was saved.
  Future<bool> _save() async {
    final from = view;
    final saving = draft.saving = _operation(() async {
      // Saved before the app list spells them, a provider's names could match
      // nothing, and apps meant for the VPN would go around it.
      if (platform == 'macos' && draft.offered != null) {
        if (loading || appListFailed) {
          if (!loading) unawaited(_loadApps());
          throw FormatException(l10n.loadingApps);
        }
        // Edited as text, the rules can hold a provider's name again.
        setState(_spellOffered);
      }
      final error = profile.validationErrorFor(
        draft.settings,
        name: _appName,
        edited: true,
      );
      if (error != null) {
        _returnToSelected();
        throw FormatException(error);
      }
      await widget.onSave(draft.applyTo(widget.settings));
    });
    final saved = await saving;
    if (identical(draft.saving, saving)) draft.saving = null;
    if (saved && mounted) {
      setState(() => _justSaved = true);
      if (from == _AppView.picker) _returnToSelected();
    }
    return saved;
  }

  /// Drops the edits, as the save bar's "Discard all" does.
  void _discard() => setState(() {
    draft.reset(widget.settings);
    notice = null;
    widget.onCancel?.call();
  });

  /// Puts [rule], saved and taken off the list, back with its saved target,
  /// where the saved list has it: before the saved rules after it and the
  /// rules the draft adds.
  void _restore(String rule) {
    if (selections.contains(rule)) return;
    final saved = draft._saved.perAppProcesses;
    final at = saved.indexOf(rule);
    final kept = _changes().kept;
    final next = List.of(selections);
    final index = next.indexWhere((listed) {
      final place = saved.indexOf(kept[listed] ?? listed);
      return place > at || place < 0;
    });
    next.insert(index < 0 ? next.length : index, rule);
    selections = next;
    targets = {
      ...targets,
      if (draft._saved.perAppTargets[rule] case final target?) rule: target,
    };
  }

  /// The saved rules and the draft's paired up: the same rule first, then
  /// the rule it replaced in Details, then one for the same app. Draft rules
  /// left over are added, saved ones left over are taken off.
  ({Map<String, String> kept, List<String> added, List<String> removed})
  _changes() {
    final left = List.of(draft._saved.perAppProcesses);
    final kept = <String, String>{};
    for (final rule in selections) {
      if (left.remove(rule)) kept[rule] = rule;
    }
    for (final rule in selections) {
      final origin = draft._replaced[rule];
      if (!kept.containsKey(rule) && origin != null && left.remove(origin)) {
        kept[rule] = origin;
      }
    }
    final added = <String>[];
    final apps = {for (final saved in left) saved: identity(innerRule(saved))};
    for (final rule in selections) {
      if (kept.containsKey(rule)) continue;
      final same = identity(innerRule(rule));
      final match = left.where((saved) => apps[saved] == same).firstOrNull;
      if (match == null) {
        added.add(rule);
      } else {
        left.remove(match);
        kept[rule] = match;
      }
    }
    return (kept: kept, added: added, removed: left);
  }

  String _modeName(String mode) => switch (mode) {
    'bypass' => l10n.perAppBypassSelected,
    'proxyOnly' => l10n.perAppOnlySelected,
    _ => l10n.off,
  };

  /// What saving the draft changes, in a line: the mode, the apps added and
  /// taken off, and the apps whose target or rule changed.
  String _summaryText() {
    final saved = draft._saved;
    final (:kept, :added, :removed) = _changes();
    List<String> sorted(Iterable<String> rules) =>
        rules.map(_appName).toList()
          ..sort((a, b) => a.toLowerCase().compareTo(b.toLowerCase()));
    String names(List<String> items) => items.length <= 3
        ? items.join(', ')
        : l10n.perAppSummaryMore(items.take(3).join(', '), items.length - 3);
    final targetOf = sorted([
      for (final MapEntry(key: rule, value: was) in kept.entries)
        if (targets[rule] != saved.perAppTargets[was]) rule,
    ]);
    final ruleOf = sorted([
      for (final MapEntry(key: rule, value: was) in kept.entries)
        if (rule != was) rule,
    ]);
    final parts = [
      if (mode != saved.perAppMode) l10n.perAppSummaryMode(_modeName(mode)),
      if (added.isNotEmpty)
        names([for (final name in sorted(added)) '+ $name']),
      if (removed.isNotEmpty)
        names([for (final name in sorted(removed)) '− $name']),
      if (targetOf.isNotEmpty) l10n.perAppSummaryTarget(names(targetOf)),
      if (ruleOf.isNotEmpty) l10n.perAppSummaryRule(names(ruleOf)),
    ];
    // Only the order of the list, or a target of no listed app, differs.
    return parts.isEmpty ? l10n.perAppSummaryList : parts.join(' · ');
  }

  /// What saving costs the running tunnel: on Windows and Linux in VPN mode
  /// only the apps whose route changes reconnect; elsewhere the connection
  /// restarts.
  String? get _saveCost => !widget.connected
      ? null
      : (widget.windows || widget.linux) && widget.settings.xrayTunEnabled
      ? l10n.perAppSaveReconnectsApps
      : l10n.perAppSaveRestarts;

  /// The views the save bar shows in; the text views keep their own buttons.
  bool get _barShown =>
      draft.dirty &&
      (view == _AppView.selected ||
          view == _AppView.picker ||
          view == _AppView.connections);

  Widget _saveBar({required bool pinned}) => PerAppSaveBar(
    summary: _summaryText(),
    cost: _saveCost,
    enabled: enabled,
    pinned: pinned,
    padding: pinned ? widget.pinnedBarPadding : PerAppSaveBar.defaultPadding,
    onDiscard: _discard,
    onSave: _save,
  );

  /// An app's name with [tag] after it; a tag that does not fit goes under it.
  Widget _tagged(Widget name, Widget? tag) => tag == null
      ? name
      : Wrap(
          spacing: 7,
          runSpacing: 2,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [name, tag],
        );

  /// The faint background of a row the draft adds.
  Color _unsavedRow(BuildContext context) => statusToneColors(
    context,
    StatusTone.warning,
  ).$2.withValues(alpha: 0.45);

  /// The leading dot of a select whose value is not saved, which says so.
  Widget _unsavedValue(String label) => Row(
    children: [
      Semantics(
        label: l10n.perAppNotSavedTag,
        child: Container(
          width: 7,
          height: 7,
          decoration: BoxDecoration(
            color: statusToneColors(context, StatusTone.warning).$1,
            shape: BoxShape.circle,
          ),
        ),
      ),
      const SizedBox(width: 6),
      Flexible(child: Text(label, overflow: TextOverflow.ellipsis)),
    ],
  );

  Widget _icon(_RoutingApp app) {
    // A plain rounded square read as a checkbox beside each rule.
    Widget fallback() => Icon(
      app.process == unknownOwnerRule
          ? CupertinoIcons.question_square
          : CupertinoIcons.macwindow,
      size: 28,
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    Widget image(Uint8List bytes) => Image.memory(
      bytes,
      width: 36,
      height: 36,
      cacheWidth: 72,
      cacheHeight: 72,
      errorBuilder: (_, _, _) => fallback(),
    );
    final id = app.iconId;
    return ExcludeSemantics(
      child: SizedBox(
        width: 36,
        height: 36,
        child: app.icon != null
            ? image(app.icon!)
            : id == null
            ? fallback()
            : _HostIcon(_icons, id, image, fallback),
      ),
    );
  }

  Widget _heading(String title, {bool back = false, String? help}) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      TextButton.icon(
        key: const Key('per-app-back'),
        onPressed: enabled
            ? () => _show(back ? _AppView.picker : _AppView.selected)
            : null,
        icon: const Icon(CupertinoIcons.chevron_left, size: 16),
        label: Text(back ? l10n.backToAddApps : l10n.backToApps),
      ),
      const SizedBox(height: 8),
      DefaultTextStyle.merge(
        style: elarniTitleStyle(context),
        child: help == null ? Text(title) : ElarniHelpLabel(title, help: help),
      ),
    ],
  );

  Widget _appListNotice() {
    if (!appListFailed) return const SizedBox.shrink();
    final (color, background) = statusToneColors(context, StatusTone.warning);
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        decoration: BoxDecoration(
          color: background,
          borderRadius: BorderRadius.circular(10),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(
              CupertinoIcons.exclamationmark_triangle,
              size: 16,
              color: color,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Semantics(
                liveRegion: true,
                child: Text(
                  l10n.appListUnavailable,
                  style: TextStyle(color: color),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  /// The line on why Save refuses the list, then the last notice unless it
  /// says the same, as a refused Save does.
  Widget _notice() {
    final problem = _listProblem;
    Widget line(String text, Key key) => Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Semantics(liveRegion: true, child: Text(text, key: key)),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (problem != null) line(problem, const Key('per-app-list-problem')),
        if (notice != null && notice != problem)
          line(notice!, const Key('per-app-notice')),
      ],
    );
  }

  Widget _footer(List<Widget> children) => Padding(
    padding: const EdgeInsets.only(top: 16),
    child: Column(
      children: [
        const Divider(height: 1),
        const SizedBox(height: 16),
        Align(
          alignment: Alignment.centerRight,
          child: Wrap(spacing: 8, runSpacing: 8, children: children),
        ),
      ],
    ),
  );

  void _details(_RoutingApp app) {
    // The rule this row stands for; the switches below replace it.
    var current = selections.contains(app.process)
        ? app.process
        : selections.firstWhere(
            (rule) =>
                identity(innerRule(rule)) == identity(innerRule(app.process)),
            orElse: () => app.process,
          );
    // Shown once, the switch stays while its rule is checked again.
    var followable = false;
    showDialog<void>(
      context: context,
      // The dialog follows the editor: a check that ends while it is open,
      // and a save that holds its switches.
      builder: (context) => ListenableBuilder(
        listenable: _detailsShown,
        builder: (context, _) => StatefulBuilder(
          builder: (context, update) {
            void replace(String rule) {
              _replaceRule(current, rule);
              update(() => current = rule);
            }

            final inner = innerRule(current);
            final included = inner != current;
            final exact = inner.startsWith('exact:');
            final check = checks?.rules[current];
            final versions = check?.versions ?? const <ProcessRuleVersion>[];
            // A rule follows when it names a build, and since it took a folder
            // that replaced its own.
            followable =
                followable ||
                exact ||
                check?.follows == true ||
                versions.any((version) => !version.own);
            return AlertDialog(
              constraints: const BoxConstraints(minWidth: 280, maxWidth: 528),
              title: Text(app.name),
              content: SizedBox(
                width: 480,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    DefaultTextStyle.merge(
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                      child: current == unknownOwnerRule
                          ? Text(l10n.ruleOnPlatform(platformName))
                          : ElarniHelpLabel(
                              l10n.ruleOnPlatform(platformName),
                              help: widget.linux
                                  ? l10n.linuxRulesCaseSensitive
                                  : widget.windows
                                  ? l10n.windowsRulesCaseInsensitive
                                  : current.endsWith('.app/')
                                  ? l10n.macBundleRuleHelp
                                  : l10n.macRulesCaseSensitive,
                            ),
                    ),
                    const SizedBox(height: 6),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      decoration: BoxDecoration(
                        border: Border.all(
                          color: Theme.of(context).colorScheme.outlineVariant,
                        ),
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: SelectableText(
                        current,
                        style: elarniMonoStyle.copyWith(fontSize: 12.5),
                      ),
                    ),
                    // Unidentified traffic has no name or path to spell and
                    // starts no programs.
                    if (current != unknownOwnerRule) ...[
                      const SizedBox(height: 12),
                      ElarniSwitchTile(
                        key: const Key('per-app-include-children'),
                        contentPadding: EdgeInsets.zero,
                        title: ElarniHelpLabel(
                          l10n.perAppIncludeChildren,
                          help: l10n.perAppIncludeChildrenHelp,
                        ),
                        subtitle: Text(l10n.perAppIncludeChildrenSubtitle),
                        value: included,
                        onChanged: enabled
                            ? (value) =>
                                  replace(value ? 'children:$inner' : inner)
                            : null,
                      ),
                      if (followable)
                        ElarniSwitchTile(
                          key: const Key('per-app-follow-updates'),
                          contentPadding: EdgeInsets.zero,
                          title: ElarniHelpLabel(
                            l10n.perAppFollowUpdates,
                            help: l10n.perAppFollowUpdatesHelp,
                          ),
                          subtitle: !exact && versions.isNotEmpty
                              ? Text(
                                  l10n.perAppMatchesNow(
                                    _versionLabels(rulePath(current), [
                                      for (final version in versions)
                                        version.path,
                                    ]).join(', '),
                                  ),
                                )
                              : null,
                          value: !exact,
                          onChanged: enabled
                              ? (value) => replace(
                                  value
                                      ? '${included ? 'children:' : ''}'
                                            '${rulePath(current)}'
                                      : _exactRule(current),
                                )
                              : null,
                        ),
                    ],
                  ],
                ),
              ),
              actions: [
                // Closing changes nothing; a save holds only the switches.
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(l10n.close),
                ),
              ],
            );
          },
        ),
      ),
    );
  }

  /// The selected-apps view: what is over its rows, each row, and what is
  /// under them. Only the rows on screen are asked for.
  ({Widget top, int count, Widget Function(int) row, Widget end}) _selected() {
    _ensureChecks();
    final saved = draft._saved;
    final (:kept, :added, :removed) = _changes();
    int byName(
      (String, _RoutingApp, _RowState) a,
      (String, _RoutingApp, _RowState) b,
    ) => a.$2.name.toLowerCase().compareTo(b.$2.name.toLowerCase());
    // The apps the draft adds first, then the rest, each by name; an app
    // taken off stays in its place until a save.
    final selectedApps = [
      ...[for (final process in added) (process, _app(process), _RowState.added)]
        ..sort(byName),
      ...[
        for (final process in kept.keys)
          (process, _app(process), _RowState.kept),
        for (final process in removed)
          (process, _app(process), _RowState.removed),
      ]..sort(byName),
    ];
    final (goodColor, goodBackground) = statusToneColors(
      context,
      StatusTone.good,
    );
    final heading = Row(
      children: [
        Flexible(
          child: Text(
            l10n.selectedAppsCount(selections.length),
            style: elarniSectionStyle(context),
          ),
        ),
        if (_justSaved) ...[
          const SizedBox(width: 10),
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('per-app-saved'),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
              decoration: BoxDecoration(
                color: goodBackground,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                l10n.perAppSavedMark,
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  color: goodColor,
                ),
              ),
            ),
          ),
        ],
      ],
    );
    final connections = widget.readConnections == null
        ? null
        : TextButton(
            key: const Key('per-app-connections'),
            onPressed: enabled ? () => _show(_AppView.connections) : null,
            child: Text(l10n.perAppConnections),
          );
    final addApps = OutlinedButton(
      onPressed: enabled
          ? () {
              search.clear();
              _preset = null;
              _presetChosen = null;
              _group = _AppGroup.apps; // the list opens on the installed apps
              _show(_AppView.picker);
            }
          : null,
      child: Text(l10n.addApps),
    );
    Widget removedRow(String process, _RoutingApp app) => ListTile(
      key: Key('per-app-removed:$process'),
      contentPadding: const EdgeInsets.symmetric(horizontal: 4, vertical: 4),
      leading: Opacity(opacity: 0.5, child: _icon(app)),
      title: Text(
        app.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
          decoration: TextDecoration.lineThrough,
          color: Theme.of(context).colorScheme.onSurfaceVariant,
        ),
      ),
      subtitle: Text(l10n.perAppWillBeRemoved),
      trailing: TextButton(
        key: Key('per-app-restore:$process'),
        onPressed: enabled ? () => setState(() => _restore(process)) : null,
        child: Text(l10n.perAppRestore),
      ),
    );
    Widget appRow(String process, _RoutingApp app, {required bool narrow}) {
      final was = kept[process];
      // An app the draft adds, or whose rule Details changed, is not saved.
      final tag = was == process ? null : PerAppTag(l10n.perAppNotSavedTag);
      final targetUnsaved =
          was != null && targets[process] != saved.perAppTargets[was];
      final details = TextButton(
        onPressed: enabled ? () => _details(app) : null,
        child: Text(l10n.details),
      );
      final remove = IconButton(
        tooltip: l10n.removeApp(app.name),
        icon: const Icon(CupertinoIcons.xmark, size: 16),
        onPressed: enabled
            ? () => setState(() {
                selections.removeWhere(
                  (value) => identity(value) == identity(app.process),
                );
                _countChanged();
              })
            : null,
      );
      if (!narrow) {
        return ListTile(
          contentPadding: const EdgeInsets.symmetric(
            horizontal: 4,
            vertical: 4,
          ),
          leading: _icon(app),
          title: _tagged(Text(app.name), tag),
          subtitle: _ruleStatus(app),
          trailing: Wrap(
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              if (mode != 'off')
                _targetSelect(process, unsaved: targetUnsaved),
              details,
              remove,
            ],
          ),
        );
      }
      // The trailing controls of a list tile would leave the name no width.
      final theme = Theme.of(context);
      return Padding(
        padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 12),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _icon(app),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            _tagged(
                              Tooltip(
                                message: app.name,
                                child: Text(
                                  app.name,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: theme.textTheme.bodyLarge,
                                ),
                              ),
                              tag,
                            ),
                            DefaultTextStyle.merge(
                              style: theme.listTileTheme.subtitleTextStyle,
                              child: _ruleStatus(app),
                            ),
                          ],
                        ),
                      ),
                      details,
                      remove,
                    ],
                  ),
                  if (mode != 'off') ...[
                    const SizedBox(height: 8),
                    _targetSelect(
                      process,
                      width: null,
                      unsaved: targetUnsaved,
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      );
    }

    final modeHelp = switch (mode) {
      'bypass' => l10n.perAppBypassHelp,
      'proxyOnly' => l10n.perAppOnlyHelp,
      _ => l10n.perAppOffHelp,
    };
    bool isNarrow(BuildContext context, BoxConstraints constraints) =>
        constraints.maxWidth < 620 ||
        MediaQuery.textScalerOf(context).scale(1) >= 1.5;
    final top = LayoutBuilder(
      builder: (context, constraints) {
        final narrow = isNarrow(context, constraints);
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            DefaultTextStyle.merge(
              style: elarniFieldLabelStyle(context),
              child: ElarniHelpLabel(
                l10n.perAppRouting,
                // What the mode does, then what an app's target can be.
                help: '$modeHelp\n\n${l10n.perAppTargetsHelp}',
              ),
            ),
            // The help label above names the control for screen readers too.
            Semantics(
              label: l10n.perAppRouting,
              child: ElarniSelect<String>(
                key: const Key('per-app-routing-mode'),
                value: mode,
                isExpanded: true,
                borderColor: mode == saved.perAppMode
                    ? null
                    : statusToneColors(context, StatusTone.warning).$1,
                selectedChild: mode == saved.perAppMode
                    ? null
                    : _unsavedValue(_modeName(mode)),
                items: [
                  DropdownMenuItem(value: 'off', child: Text(l10n.off)),
                  DropdownMenuItem(
                    value: 'bypass',
                    child: Text(l10n.perAppBypassSelected),
                  ),
                  DropdownMenuItem(
                    value: 'proxyOnly',
                    child: Text(l10n.perAppOnlySelected),
                  ),
                ],
                onChanged: enabled
                    ? (value) => setState(() => mode = value!)
                    : null,
              ),
            ),
            const SizedBox(height: 10),
            Container(
              key: const Key('per-app-mode-summary'),
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: Theme.of(
                  context,
                ).colorScheme.surfaceContainerHighest.withValues(alpha: 0.55),
                borderRadius: BorderRadius.circular(10),
              ),
              child: Text(
                modeHelp,
                style: TextStyle(
                  fontSize: 13,
                  color: Theme.of(context).colorScheme.onSurfaceVariant,
                ),
              ),
            ),
            const SizedBox(height: 20),
            if (narrow) ...[
              heading,
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [addApps, ?connections],
              ),
            ] else
              Row(
                children: [
                  Expanded(child: heading),
                  if (connections != null) ...[
                    connections,
                    const SizedBox(width: 8),
                  ],
                  addApps,
                ],
              ),
            _appListNotice(),
            const SizedBox(height: 12),
            if (selections.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 24),
                child: Text(
                  l10n.noAppsSelected,
                  style: TextStyle(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
          ],
        );
      },
    );
    Widget row(int index) {
      final (process, app, state) = selectedApps[index];
      return Opacity(
        opacity: mode == 'off' ? 0.55 : 1,
        child: Container(
          color: state == _RowState.added ? _unsavedRow(context) : null,
          child: Column(
            children: [
              if (state == _RowState.removed)
                removedRow(process, app)
              else
                LayoutBuilder(
                  builder: (context, constraints) => appRow(
                    process,
                    app,
                    narrow: isNarrow(context, constraints),
                  ),
                ),
              const Divider(height: 1),
            ],
          ),
        ),
      );
    }

    final end = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (selections.isNotEmpty && mode != 'off')
          ListTile(
            key: const Key('per-app-other-apps'),
            contentPadding: const EdgeInsets.symmetric(
              horizontal: 4,
              vertical: 4,
            ),
            title: Text(l10n.otherApps),
            trailing: Text(
              mode == 'proxyOnly'
                  ? l10n.targetDirect
                  : l10n.targetFollowRouting,
            ),
          ),
        if (_routesNarrowed) ...[
          const SizedBox(height: 16),
          Row(
            key: const Key('per-app-routes-narrowed'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(
                CupertinoIcons.info,
                size: 16,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      l10n.perAppRoutesNarrowed,
                      style: TextStyle(
                        color: Theme.of(
                          context,
                        ).colorScheme.onSurfaceVariant,
                      ),
                    ),
                    if (widget.onShowNetworkRoutes case final show?)
                      TextButton.icon(
                        key: const Key('per-app-open-network-routes'),
                        style: elarniCompactButton(context),
                        onPressed: show,
                        icon: const Icon(
                          CupertinoIcons.chevron_right,
                          size: 14,
                        ),
                        iconAlignment: IconAlignment.end,
                        label: Text(l10n.networkRoutes),
                      ),
                  ],
                ),
              ),
            ],
          ),
        ],
      ],
    );
    return (top: top, count: selectedApps.length, row: row, end: end);
  }

  Widget _picker() {
    _ensureChecks();
    final query = search.text.trim().toLowerCase();
    // One row for an app: the list's entry and a saved rule for it, also one
    // with the programs it starts or of another version, are that app.
    String row(String rule) => identity(innerRule(rule));
    final (:added, :removed, kept: _) = _changes();
    final catalog = <_RoutingApp>[];
    final rows = <String, int>{};
    // A saved app taken off stays, though the host does not list it.
    for (final app in [
      ...apps,
      ...selections.map(_app),
      ...removed.map(_app),
    ]) {
      final at = rows[row(app.process)];
      if (at == null) {
        rows[row(app.process)] = catalog.length;
        catalog.add(app);
      } else if (!catalog[at].hasArtwork &&
          app.hasArtwork &&
          apps.contains(app)) {
        // Hosts list a saved rule by its file's name; the app has the icon.
        catalog[at] = app;
      }
    }
    final matches = catalog
        .where(
          (app) => '${app.name} ${app.process}'.toLowerCase().contains(query),
        )
        .toList();
    // A search looks in every group. When the chosen group has no match, the
    // first one that has is shown.
    final counts = {for (final group in _AppGroup.values) group: 0};
    for (final app in matches) {
      counts.update(_groupOf(app), (count) => count + 1);
    }
    final present = _AppGroup.values
        .where((group) => catalog.any((app) => _groupOf(app) == group))
        .toList();
    final shown = counts[_group]! > 0
        ? _group
        : _AppGroup.values.firstWhere(
            (group) => counts[group]! > 0,
            orElse: () => _group,
          );
    final grouped = present.length > 1;
    final visible = grouped
        ? matches.where((app) => _groupOf(app) == shown).toList()
        : matches;
    final selected = selections.map(row).toSet();
    final addedRows = added.map(row).toSet();
    final removedRows = removed.map(row).toSet();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _heading(l10n.addApps),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: search,
                enabled: enabled,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  hintText: l10n.searchApps,
                  prefixIcon: const Icon(CupertinoIcons.search, size: 18),
                ),
              ),
            ),
            const SizedBox(width: 8),
            IconButton(
              tooltip: l10n.refreshAppList,
              onPressed: enabled && !loading ? _loadApps : null,
              icon: const Icon(CupertinoIcons.arrow_clockwise),
            ),
          ],
        ),
        const SizedBox(height: 16),
        if (grouped)
          SegmentSwitch<_AppGroup>(
            keyPrefix: 'per-app-group',
            segments: [
              for (final group in present)
                (
                  value: group,
                  label:
                      '${switch (group) {
                        _AppGroup.apps => l10n.perAppGroupApps,
                        _AppGroup.running => l10n.perAppGroupRunning,
                        _AppGroup.services => l10n.perAppGroupServices,
                      }} ${counts[group]}',
                ),
            ],
            selected: shown,
            reselect: true,
            disabled: {
              for (final group in present)
                if (!enabled || counts[group]! == 0) group,
            },
            onSelected: (group) => setState(() => _group = group),
          )
        else
          Text(
            l10n.installedAndRunningApps,
            style: elarniGroupStyle(context),
          ),
        const SizedBox(height: 8),
        if (loading) const LinearProgressIndicator(),
        SizedBox(
          height: 300,
          child: visible.isEmpty
              ? Center(
                  child: Text(
                    loading
                        ? l10n.loadingApps
                        : query.isEmpty
                        ? l10n.noAppsFound
                        : l10n.noMatchingApps,
                  ),
                )
              : ListView.builder(
                  itemCount: visible.length,
                  itemBuilder: (context, index) {
                    final app = visible[index];
                    final kind = _kind(rulePath(app.process));
                    final checked = selected.contains(row(app.process));
                    final unsaved =
                        checked && addedRows.contains(row(app.process));
                    return CheckboxListTile(
                      secondary: _icon(app),
                      title: _tagged(
                        Text(app.name),
                        unsaved
                            ? PerAppTag(l10n.perAppNotSavedTag)
                            : checked
                            ? PerAppTag(l10n.perAppInList, warning: false)
                            : removedRows.contains(row(app.process))
                            ? PerAppTag(l10n.perAppWillBeRemoved)
                            : null,
                      ),
                      subtitle: kind == null ? null : Text(kind),
                      tileColor: unsaved ? _unsavedRow(context) : null,
                      controlAffinity: ListTileControlAffinity.trailing,
                      value: checked,
                      onChanged: enabled
                          ? (checked) => setState(() {
                              selections.removeWhere(
                                (p) => row(p) == row(app.process),
                              );
                              if (checked == true) {
                                selections.add(app.process);
                              }
                              _countChanged();
                            })
                          : null,
                    );
                  },
                ),
        ),
        const SizedBox(height: 16),
        _presets(),
        ExpansionTile(
          key: const Key('per-app-tools'),
          title: Text(l10n.profileAndExecutableTools),
          tilePadding: EdgeInsets.zero,
          childrenPadding: EdgeInsets.zero,
          initiallyExpanded: draft.toolsExpanded,
          onExpansionChanged: (value) => draft.toolsExpanded = value,
          children: [
            Align(
              alignment: Alignment.centerLeft,
              child: Wrap(
                spacing: 8,
                runSpacing: 4,
                children: [
                  TextButton(
                    onPressed: enabled
                        ? () {
                            final opened = selections.join('\n');
                            draft.inputOpened = opened;
                            input.text = opened;
                            _show(_AppView.rules);
                          }
                        : null,
                    child: Text(l10n.editExecutableRules),
                  ),
                  TextButton(
                    onPressed: enabled ? _paste : null,
                    child: Text(l10n.pasteRoutingProfile),
                  ),
                  TextButton(
                    onPressed: enabled
                        ? () => _operation(() async {
                            await Clipboard.setData(
                              ClipboardData(text: profile.encode()),
                            );
                            if (mounted)
                              setState(
                                () => notice = l10n.perAppProfileCopied(
                                  platformName,
                                ),
                              );
                          })
                        : null,
                    child: Text(l10n.copyRoutingProfile),
                  ),
                  TextButton(
                    onPressed: enabled ? () => _show(_AppView.help) : null,
                    child: Text(l10n.howAppRoutingWorks),
                  ),
                ],
              ),
            ),
          ],
        ),
        _footer([
          TextButton.icon(
            onPressed: enabled ? _chooseFile : null,
            icon: const Icon(CupertinoIcons.folder, size: 18),
            label: Text(l10n.chooseAppFile),
          ),
        ]),
      ],
    );
  }

  String _presetName(String id) => switch (id) {
    'steam' => l10n.perAppPresetSteam,
    'browsers' => l10n.perAppPresetBrowsers,
    _ => appPresets.firstWhere((preset) => preset.id == id).apps.first.name,
  };

  // A preset offers the apps of its group that the app list has, with the
  // list's rules; an app the list lacks is shown as not found.
  Widget _presets() {
    final listed = selections.map((rule) => identity(innerRule(rule))).toSet();
    final hosted = [
      for (final app in apps)
        if (app.process != unknownOwnerRule)
          (name: app.name, process: app.process),
    ];
    final open = appPresets.where((preset) => preset.id == _preset).firstOrNull;
    final found = open?.find(hosted) ?? const [];
    final candidates = {
      for (final entry in found)
        for (final rule in entry.rules)
          if (!listed.contains(identity(innerRule(rule)))) rule,
    };
    final chosen = (_presetChosen ?? candidates).intersection(candidates);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        DefaultTextStyle.merge(
          style: elarniGroupStyle(context),
          child: ElarniHelpLabel(
            l10n.perAppPresets,
            help: l10n.perAppPresetsHelp,
          ),
        ),
        const SizedBox(height: 8),
        SegmentSwitch<String?>(
          key: const Key('per-app-presets'),
          keyPrefix: 'per-app-preset',
          segments: [
            for (final preset in appPresets)
              (value: preset.id, label: _presetName(preset.id)),
          ],
          selected: _preset,
          reselect: true,
          disabled: enabled && !loading
              ? const {}
              : {for (final preset in appPresets) preset.id},
          onSelected: (id) => setState(() {
            _preset = _preset == id ? null : id;
            _presetChosen = null;
          }),
        ),
        if (open != null) ...[
          const SizedBox(height: 8),
          for (final (:app, :rules) in found)
            if (rules.isEmpty)
              ListTile(
                key: Key('per-app-preset-missing:${app.name}'),
                enabled: false,
                title: Text(app.name),
                trailing: Text(l10n.perAppPresetNotFound),
              )
            else
              for (final rule in rules)
                CheckboxListTile(
                  key: Key('per-app-preset-app:$rule'),
                  secondary: _icon(_app(rule)),
                  title: Text(_app(rule).name),
                  subtitle: listed.contains(identity(innerRule(rule)))
                      ? Text(l10n.perAppPresetAdded)
                      : rule != innerRule(rule)
                      ? Text(l10n.perAppPresetWithChildren)
                      : null,
                  controlAffinity: ListTileControlAffinity.trailing,
                  value: !candidates.contains(rule) || chosen.contains(rule),
                  onChanged: enabled && candidates.contains(rule)
                      ? (checked) => setState(
                          () => _presetChosen = checked == true
                              ? {...chosen, rule}
                              : ({...chosen}..remove(rule)),
                        )
                      : null,
                ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerRight,
            child: FilledButton(
              key: const Key('per-app-preset-add'),
              onPressed: enabled && chosen.isNotEmpty
                  ? () => setState(() {
                      selections = [
                        ...selections,
                        ...candidates.where(chosen.contains),
                      ];
                      _preset = null;
                      _presetChosen = null;
                      _countChanged();
                    })
                  : null,
              child: Text(l10n.perAppAddPresetApps(chosen.length)),
            ),
          ),
        ],
      ],
    );
  }

  Widget _tool() {
    final rules = view == _AppView.rules;
    final help = view == _AppView.help;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _heading(
          help
              ? l10n.howAppRoutingWorks
              : rules
              ? l10n.editExecutableRules
              : l10n.pasteRoutingProfile,
          back: true,
        ),
        const SizedBox(height: 12),
        if (help) ...[
          Text(
            widget.linux
                ? l10n.linuxMatchingHelp
                : widget.windows
                ? l10n.windowsMatchingHelp
                : l10n.macMatchingHelp,
          ),
          const SizedBox(height: 16),
          Text(
            l10n.appRoutingUses(
              widget.windows || widget.linux ? l10n.systemWideVpn : 'Xray TUN',
            ),
          ),
          const SizedBox(height: 16),
          Text(l10n.appRoutingNotFirewall),
          const SizedBox(height: 16),
          Text(l10n.routingProfileContents(platformName)),
        ] else ...[
          Text(
            rules
                ? l10n.executableRulesHelp
                : l10n.loadRoutingProfileHelp(platformName),
          ),
          const SizedBox(height: 16),
          ElarniField(
            label: rules
                ? l10n.executableNamesOrPaths
                : l10n.routingProfileJson,
            child: TextField(
              controller: input,
              enabled: enabled,
              minLines: 5,
              maxLines: 10,
              maxLength: rules ? 262400 : PerAppProfile.maxBytes,
              decoration: InputDecoration(
                hintText: rules
                    ? widget.linux
                          ? '/usr/bin/example'
                          : widget.windows
                          ? r'C:\Apps\Example.exe'
                          : '/Applications/Example.app/'
                    : null,
              ),
            ),
          ),
        ],
        if (!help)
          _footer([
            FilledButton(
              onPressed: enabled
                  ? rules
                        ? _updateRules
                        : () => _operation(() async {
                            final imported = PerAppProfile.decode(
                              input.text,
                              platform: platform,
                            );
                            // Read as data; these settings' ports count.
                            final error = imported.validationErrorFor(
                              draft.settings,
                              name: _appName,
                            );
                            if (error != null) throw FormatException(error);
                            final listed = _rules(
                              imported.processes.join('\n'),
                              imported.targets,
                            );
                            setState(() {
                              mode = imported.mode;
                              selections = listed.rules;
                              targets = listed.targets;
                              view = _AppView.picker;
                              notice = l10n.perAppProfileLoaded(platformName);
                            });
                          })
                  : null,
              child: Text(rules ? l10n.updateDraft : l10n.loadProfile),
            ),
          ]),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    // The heading says a save was made until the next edit.
    if (draft.dirty) _justSaved = false;
    final layout = widget.pinnedLayout;
    final bar = _barShown ? _saveBar(pinned: layout != null) : null;
    final selected = view == _AppView.selected ? _selected() : null;
    if (layout != null && selected != null) {
      return layout(
        FocusTraversalGroup(
          child: SliverMainAxisGroup(
            slivers: [
              SliverToBoxAdapter(
                child: ElarniTableRow(index: -1, child: selected.top),
              ),
              // What is under the rows is one more of them: it comes and goes
              // with the end of the list. The page counts the editor as one
              // item, whatever is on screen.
              SliverList.builder(
                addSemanticIndexes: false,
                itemCount: selected.count + 1,
                itemBuilder: (context, index) => ElarniTableRow(
                  index: index,
                  child: index < selected.count
                      ? selected.row(index)
                      : Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [selected.end, _notice()],
                        ),
                ),
              ),
            ],
          ),
        ),
        bar,
      );
    }
    final editor = FocusTraversalGroup(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ...switch (view) {
            _AppView.selected => [
              selected!.top,
              for (var i = 0; i < selected.count; i++) selected.row(i),
              selected.end,
            ],
            _AppView.picker => [_picker()],
            _AppView.connections => [_connectionsView()],
            _ => [_tool()],
          },
          // Without a page to pin it, where Cancel and Save were.
          if (layout == null && bar != null)
            Padding(padding: const EdgeInsets.only(top: 16), child: bar),
          // The selected-apps view shows it next to Add apps.
          if (view != _AppView.selected) _appListNotice(),
          _notice(),
        ],
      ),
    );
    return layout == null
        ? editor
        : layout(SliverToBoxAdapter(child: editor), bar);
  }
}

/// A short warning-toned or muted label after a name, such as "Not saved".
class PerAppTag extends StatelessWidget {
  const PerAppTag(this.text, {super.key, this.warning = true});

  final String text;
  final bool warning;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final (color, background) = statusToneColors(context, StatusTone.warning);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 1),
      decoration: BoxDecoration(
        color: warning ? background : scheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Text(
        text,
        style: TextStyle(
          fontSize: 11.5,
          fontWeight: FontWeight.w600,
          color: warning ? color : scheme.onSurfaceVariant,
        ),
      ),
    );
  }
}

/// The edits Per-app routing holds and has not saved: what they change, what
/// saving costs the running tunnel, and the buttons that save or drop them.
class PerAppSaveBar extends StatelessWidget {
  const PerAppSaveBar({
    super.key,
    required this.summary,
    required this.enabled,
    required this.onDiscard,
    required this.onSave,
    this.cost,
    this.pinned = false,
    this.padding = defaultPadding,
  });

  static const defaultPadding = EdgeInsets.symmetric(
    horizontal: 16,
    vertical: 10,
  );

  /// The changes, as "+ Name · − Name · target of Name".
  final String summary;

  /// What saving costs the running tunnel; null while it is not up.
  final String? cost;

  /// False while a save runs: neither button acts then.
  final bool enabled;
  final VoidCallback onDiscard;
  final Future<bool> Function() onSave;

  /// Under a scrolling list, over which it casts a shadow.
  final bool pinned;
  final EdgeInsetsGeometry padding;

  // Pinned under a page's list, it runs across the pane while its text and
  // buttons stay in the list's column.
  @override
  Widget build(BuildContext context) => !pinned
      ? _bar(context, padding)
      : LayoutBuilder(
          builder: (context, constraints) => _bar(
            context,
            padding.add(
              EdgeInsets.symmetric(
                horizontal: math.max(
                  0,
                  (constraints.maxWidth - elarniPageMaxWidth) / 2,
                ),
              ),
            ),
          ),
        );

  Widget _bar(BuildContext context, EdgeInsetsGeometry padding) {
    final scheme = Theme.of(context).colorScheme;
    final warning = statusToneColors(context, StatusTone.warning).$1;
    // At most three lines, so the buttons stay on screen; the full text is
    // in the tooltip and, as of any text, the semantics.
    final text = Tooltip(
      message: '${l10n.perAppUnsaved} $summary',
      excludeFromSemantics: true,
      child: Text.rich(
        key: const Key('per-app-unsaved-summary'),
        TextSpan(
          children: [
            TextSpan(
              text: l10n.perAppUnsaved,
              style: TextStyle(color: warning, fontWeight: FontWeight.w700),
            ),
            TextSpan(text: ' $summary'),
          ],
        ),
        maxLines: 3,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(fontSize: 13),
      ),
    );
    final costLine = cost == null
        ? null
        : Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
              cost!,
              key: const Key('per-app-save-cost'),
              style: TextStyle(fontSize: 12, color: scheme.onSurfaceVariant),
            ),
          );
    final buttons = [
      TextButton(
        key: const Key('per-app-revert'),
        onPressed: enabled ? onDiscard : null,
        child: Text(l10n.perAppDiscardAll),
      ),
      FilledButton(
        key: const Key('per-app-save'),
        onPressed: enabled ? onSave : null,
        child: Text(l10n.saveChanges),
      ),
    ];
    return Container(
      key: const Key('per-app-save-bar'),
      width: double.infinity,
      padding: padding,
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHigh,
        border: Border(top: BorderSide(color: scheme.outlineVariant)),
        boxShadow: [
          if (pinned)
            BoxShadow(
              color: ElarniPalette.shadow
                  .of(Theme.of(context).brightness)
                  .withValues(alpha: 0.14),
              blurRadius: 14,
              offset: const Offset(0, -6),
            ),
        ],
      ),
      child: LayoutBuilder(
        builder: (context, constraints) {
          // As the list's rows: the buttons wrap under the text.
          final narrow =
              constraints.maxWidth < 620 ||
              MediaQuery.textScalerOf(context).scale(1) >= 1.5;
          if (narrow) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              mainAxisSize: MainAxisSize.min,
              children: [
                text,
                ?costLine,
                const SizedBox(height: 8),
                Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: Wrap(spacing: 8, runSpacing: 8, children: buttons),
                ),
              ],
            );
          }
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Row(
                children: [
                  Expanded(child: text),
                  const SizedBox(width: 10),
                  buttons[0],
                  const SizedBox(width: 8),
                  buttons[1],
                ],
              ),
              ?costLine,
            ],
          );
        },
      ),
    );
  }
}
