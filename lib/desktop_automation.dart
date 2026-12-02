import 'dart:convert';
import 'dart:math';
import 'desktop_catalog.dart';
import 'tunnel_channel.dart';

// Monotonic policy state; the owning backend serializes I/O and persists episodes.
final class DesktopAutomation {
  static bool physicalInterface(String name, {bool linux = false}) =>
      !name.toLowerCase().startsWith('elarni-') &&
      !(linux && RegExp(r'^rv[0-9a-f]{12}$').hasMatch(name));

  DesktopAutomation(CatalogMap saved) {
    // A saved episode that cannot be read is no episode.
    attempts = switch (saved['attempts']) {
      final int count => count,
      _ => 0,
    };
    exhausted =
        saved['exhausted'] == true ||
        saved['interrupted'] == true ||
        attempts > 0;
  }
  bool intent = false, online = false, sleeping = false, exhausted = false;
  int epoch = 0, attempts = 0, failures = 0, rotation = 0;
  // Exhausted episodes since the last passing check or user action.
  int exhaustions = 0;
  String status = 'disabled', path = '';
  double? episodeStarted, retryAt, healthAt, lastSwitch, lastOptimization;
  double? _unattendedRearmAt;
  bool _pathKnown = false;
  int _sleepTicks = 0;
  final Map<String, double> cooldown = {};
  final Map<String, ({double score, double at, int epoch, String reference})>
  measurements = {};
  // Mobile whitelists pass Russian addresses only: set when a Russian-entry
  // server passes after two foreign-entry ones failed, cleared by a foreign pass.
  bool whitelist = false;
  final Set<String> _foreignFailures = {};

  // Backups may come from any subscription; subscriptionID names the
  // selected server's, as older readers expect.
  static void validate(CatalogMap config, DesktopCatalog catalog) {
    try {
      final ids = (config['nodeIDs']! as List).cast<String>();
      final russian = (config['russianEntryNodeIDs'] as List? ?? [])
          .cast<String>();
      final targets = catalogList(config['targets']);
      final sourceID = config['subscriptionID']! as String;
      if (config['schemaVersion'] != 1 ||
          !russian.every(ids.contains) ||
          config['enabled'] is! bool ||
          !{
            'fixed',
            'lowestLatency',
            'orderedFallback',
          }.contains(config['policy']) ||
          sourceID.length > 128 ||
          ids.length > 1000 ||
          ids.toSet().length != ids.length ||
          ids.any((id) => id.isEmpty || id.length > 128) ||
          targets.length > 2 ||
          targets.map((t) => t['id']).toSet().length != targets.length ||
          config['enabled'] == true &&
              (sourceID.isEmpty || ids.isEmpty || targets.isEmpty)) {
        throw const FormatException();
      }
      final hosts = <String>{};
      for (final target in targets) {
        final id = target['id']! as String, url = target['url']! as String;
        final uri = Uri.parse(url);
        final status = target['expectedStatus']! as int;
        if (!RegExp(r'^[A-Za-z0-9._-]{1,64}$').hasMatch(id) ||
            utf8.encode(url).length > 4096 ||
            RegExp(r'[\x00-\x20\x7f]').hasMatch(url) ||
            !{'http', 'https'}.contains(uri.scheme) ||
            uri.host.isEmpty ||
            uri.userInfo.isNotEmpty ||
            uri.hasFragment ||
            uri.port < 1 ||
            uri.port > 65535 ||
            status < 200 ||
            status > 299 ||
            utf8.encode(target['expectedBody']! as String).length > 4096 ||
            !hosts.add(
              uri.host.toLowerCase().replaceFirst(RegExp(r'\.$'), ''),
            )) {
          throw const FormatException();
        }
      }
      if (config['enabled'] == true) {
        final nodes = catalog.sources
            .expand((source) => catalogList(source['nodes']))
            .toList();
        if (!ids.contains(catalog.selected) ||
            ids.any(
              (id) => !nodes.any(
                (node) => node['id'] == id && node['format'] == 'xrayProfile',
              ),
            )) {
          throw const FormatException();
        }
      }
    } on Object {
      throw desktopError('invalid_automation');
    }
  }

  // The core changes servers by itself, without a restart, among the servers
  // it was started with (Vendor/libXray/xray/failover.go). These say which
  // ones, what it is told about them, and what its status tells the app.

  /// Which servers compile under what the selected one does: a backup is
  /// compiled into the selected server's tunnel, so only one whose own tunnel
  /// would run under the same rules stands in for it. What the rules say
  /// decides, not which routing profile gives them: the same route model over
  /// geofiles from the same links, or no profile that is on for either, and
  /// the same IP preference, a server's own or the one the settings give it.
  /// Null without a selected server a core runs.
  static bool Function(String id)? _standsIn(DesktopCatalog catalog) {
    final on = {
      for (final route in catalog.routes)
        if (route['enabled'] == true) route['id']: route,
    };
    final assignments = catalog.data['assignments'];
    // What the settings give a server without a preference of its own: one
    // value only where both of them say it (a compile runs under
    // "profilePreferredIP", addresses are looked up under "preferredIP").
    final settings = TunnelSettings.fromMap(
      catalogMap(catalog.data['settings'] ?? const <String, Object?>{}),
    );
    final inherited = settings.profilePreferredIP == settings.preferredIP
        ? settings.preferredIP
        : null;
    final servers = <String, ({CatalogMap? route, Object? preference})>{
      for (final source in catalog.sources)
        for (final node in catalogList(source['nodes']))
          if (node case {'format': 'xrayProfile', 'id': final String id})
            id: (
              route: assignments is Map ? on[assignments[source['id']]] : null,
              preference: node['ipPreference'] ?? inherited,
            ),
    };
    final own = servers[catalog.selected];
    if (own == null) return null;
    List<Object?> links(CatalogMap route) => [
      for (final key in ['Geoipurl', 'Geositeurl'])
        (route['profile'] is Map ? (route['profile']! as Map)[key] : null) ??
            '',
    ];
    // A route model may be megabytes: one is read only against another
    // profile's, and once.
    late final rules = DesktopCatalog.identity(own.route?['routeModel']);
    final same = <Object?, bool>{};
    bool sameRules(CatalogMap? route) {
      final mine = own.route;
      if (route == null || mine == null) return route == null && mine == null;
      return route['id'] == mine['id'] ||
          (same[route['id']] ??=
              jsonEncode(links(route)) == jsonEncode(links(mine)) &&
              DesktopCatalog.identity(route['routeModel']) == rules);
    }

    return (id) {
      final server = servers[id];
      return server != null &&
          server.preference == own.preference &&
          sameRules(server.route);
    };
  }

  /// The servers the core may move to when the selected one fails: the
  /// allowed ones that stand in for it ([_standsIn]), in the user's order.
  /// The compiler takes the first eight that can stand in.
  static List<String> coreBackups(CatalogMap config, DesktopCatalog catalog) {
    final selected = catalog.selected, ids = config['nodeIDs'];
    if (config['enabled'] != true ||
        config['policy'] == 'fixed' ||
        selected == null ||
        ids is! List ||
        !ids.contains(selected))
      return const [];
    final stands = _standsIn(catalog);
    if (stands == null) return const [];
    return [
      for (final id in ids.whereType<String>())
        if (id != selected && stands(id)) id,
    ].take(16).toList();
  }

  /// Whether a tunnel whose core changes between the servers [running] starts
  /// again under [config] and [catalog]: the core keeps the servers it was
  /// started with, so one that recovery may no longer use from the selected
  /// one, or that was [revised] since, stays its server as it was until a new
  /// start. The selected one is among them once the selection followed the
  /// core, and what a new start would take need not name them all.
  static bool coreServersChanged(
    Iterable<String> running,
    CatalogMap config,
    DesktopCatalog catalog, {
    required bool Function(String id) revised,
  }) {
    final selected = catalog.selected, ids = config['nodeIDs'];
    final others = [
      for (final id in running)
        if (id != selected) id,
    ];
    if (others.isEmpty) return false;
    if (config['enabled'] != true ||
        config['policy'] == 'fixed' ||
        selected == null ||
        ids is! List ||
        !ids.contains(selected))
      return true;
    final stands = _standsIn(catalog);
    return stands == null ||
        others.any((id) => !ids.contains(id) || !stands(id) || revised(id));
  }

  /// The backup each outbound of compileProfile's "failover" ([compiled],
  /// for the [backups] it was given) is of, in the core's order.
  static Map<String, String> coreServers(
    Object? compiled,
    List<String> backups,
  ) => {
    if (compiled case {'members': final List members})
      for (final member in members.skip(1))
        if (member case {
          'tag': final String tag,
          'server': final int server,
        } when server >= 0 && server < backups.length)
          tag: backups[server],
  };

  /// What the core is asked to change servers by: [spec], its request's
  /// "failover", and the server each of the outbounds it names is. [compiled]
  /// is compileProfile's "failover" for the [backups] it was given, and
  /// [prepared] that config once its addresses are resolved, where a server
  /// that has none is a closed outbound. Null when there is nothing to move
  /// to, or nothing to tell a server that answers by.
  static ({CatalogMap spec, Map<String, String> nodes})? corePlan({
    required CatalogMap prepared,
    required Object? compiled,
    required String selected,
    required List<String> backups,
    required List<CatalogMap> targets,
    required List<CatalogMap> transfers,
  }) {
    if (compiled is! Map) return null;
    final balancer = compiled['balancer'], members = compiled['members'];
    final routing = prepared['routing'], outbounds = prepared['outbounds'];
    final balancers = routing is Map ? routing['balancers'] : null;
    if (balancer is! String ||
        members is! List ||
        outbounds is! List ||
        balancers is! List ||
        !balancers.any((item) => item is Map && item['tag'] == balancer))
      return null;
    final open = {
      for (final outbound in outbounds)
        if (outbound is Map && outbound['protocol'] != 'blackhole')
          outbound['tag'],
    };
    final nodes = <String, String>{};
    for (final (index, member) in members.indexed) {
      if (member is! Map) return null;
      final tag = member['tag'], server = member['server'];
      if (tag is! String) return null;
      // The first is the selected server's own outbound; the tunnel does not
      // start without it.
      if (index == 0) {
        if (!open.contains(tag)) return null;
        nodes[tag] = selected;
      } else if (server is int &&
          server >= 0 &&
          server < backups.length &&
          open.contains(tag)) {
        nodes[tag] = backups[server];
      }
    }
    List<CatalogMap> pages(List<CatalogMap> from) => [
      for (final page in from.take(8))
        if (page['url'] case final String url) {'url': url},
    ];
    final asked = pages(targets), fetched = pages(transfers);
    if (nodes.length < 2 || asked.isEmpty) return null;
    return (
      spec: {
        'balancer': balancer,
        'members': nodes.keys.toList(),
        'targets': asked,
        if (fetched.isNotEmpty) 'transfers': fetched,
      },
      nodes: nodes,
    );
  }

  /// The core's failover status as the app reports it: by server, since an
  /// outbound's name is the tunnel's own. Null for a status that names none
  /// of [nodes], the servers of the running tunnel.
  static CatalogMap? coreStatus(CatalogMap status, Map<String, String> nodes) {
    final active = nodes[status['active']];
    if (active == null) return null;
    return {
      'activeNodeID': active,
      'switches': status['switches'] is int ? status['switches'] : 0,
      'exhausted': status['exhausted'] == true,
      'members': [
        for (final member in status['members'] as List? ?? const [])
          if (member is Map)
            if (nodes[member['tag']] case final node?)
              {
                'nodeID': node,
                'state': member['state'],
                if (member['reason'] is String) 'reason': member['reason'],
              },
      ],
    };
  }

  CatalogMap get episode => {
    'attempts': attempts,
    'exhausted': exhausted,
    'interrupted': retryAt != null || attempts > 0,
  };

  bool get recovering => retryAt != null || attempts > 0 || exhausted;

  void invalidate() {
    epoch++;
    measurements.clear();
    lastOptimization = null;
    healthAt = null;
    failures = 0;
    _coreWaitFrom = null;
  }

  void rearm(double now) {
    _unattendedRearmAt = null;
    invalidate();
    attempts = exhaustions = 0;
    exhausted = false;
    episodeStarted = retryAt = null;
    healthAt = now;
  }

  void manualStop() {
    intent = false;
    rearm(0);
    healthAt = null;
    status = 'stopped';
  }

  bool rearmUnattended(double now) {
    if (!intent || !exhausted || !online || sleeping) {
      _unattendedRearmAt = null;
      return false;
    }
    // TSPU freezes an SNI for about 120 s after a burst of handshakes, so
    // each unattended episode starts past that, and later ones wait longer.
    _unattendedRearmAt ??= now + const [150, 300, 600][min(exhaustions, 2)];
    if (now < _unattendedRearmAt!) return false;
    final count = exhaustions + 1;
    rearm(now);
    exhaustions = count;
    return true;
  }

  void pathChanged(String signature, bool available, double now) {
    if (signature == path && available == online) return;
    final initial = !_pathKnown, returned = available && !online;
    _pathKnown = true;
    path = signature;
    online = available;
    invalidate();
    if (!available) return;
    // A network that comes back starts a new episode; an address change keeps
    // a running one's budget, so a flapping link cannot repeat failover.
    if (!initial && (attempts == 0 || returned)) {
      rearm(now);
    } else if (!exhausted) {
      healthAt = now;
    }
  }

  void sleepChanged(bool value, double now) {
    if (sleeping == value) return;
    sleeping = value;
    _sleepTicks = 0;
    invalidate();
    if (!value && !exhausted && attempts == 0) rearm(now);
  }

  // Ticks run only while the machine is awake, so a minute of them ends a
  // sleep whose wake event never came.
  bool stillSleeping(double now) {
    if (!sleeping) return false;
    if (++_sleepTicks < 60) return true;
    sleepChanged(false, now);
    return false;
  }

  void healthy(double now) {
    attempts = failures = exhaustions = 0;
    exhausted = false;
    episodeStarted = retryAt = null;
    _coreWaitFrom = null;
    healthAt = now + 30;
    status = 'healthy';
  }

  static const recheckSeconds = 10;

  // How long failed checks are left to a core that changes servers by
  // itself, from the first one in a row.
  static const coreWaitSeconds = 60;
  double? _coreWaitFrom;

  // Whether this failed check is left to the core that changes servers by
  // itself, and only reports: the core has seen the same traffic fail and is
  // moving, or found the server alive by its own probe. That probe goes out
  // through the server, while this check comes in through the tunnel, so a
  // minute of failed checks with the core where it was (a pass, or a move the
  // selection followed, starts the wait over) is this controller's to repair.
  bool leftToCore(double now, {int? recheck}) {
    _coreWaitFrom ??= now;
    if (now - _coreWaitFrom! >= coreWaitSeconds) return false;
    failures = 0;
    healthAt = now + (recheck ?? recheckSeconds);
    status = 'healthFailure';
    return true;
  }

  // True when this failed check fails over: the third in a row, or a retry's.
  // The next check comes sooner than after a pass, so a dead server is left
  // within about 50 s of its first failed check, not 90 s.
  bool checkFailed(double now, {required bool retrying, int? recheck}) {
    if (++failures >= 3 || retrying) return true;
    healthAt = now + (recheck ?? recheckSeconds);
    status = 'healthFailure';
    return false;
  }

  double? score(String id, String reference, double now) {
    final item = measurements[id];
    return item != null &&
            item.epoch == epoch &&
            item.reference == reference &&
            now >= item.at &&
            now - item.at < 300
        ? item.score
        : null;
  }

  static const _delays = [1, 2, 4, 8, 16, 30];

  // The selected server is retried while intent holds, then every minute.
  // Exhausted ends only the failover budget: backups are tried in the first
  // 120 s and six attempts of an episode.
  void scheduleRetry(double now) {
    if (retryAt != null || !online || sleeping || !intent) return;
    episodeStarted ??= now;
    final delay = attempts < _delays.length ? _delays[attempts] : 60;
    if (attempts >= _delays.length || now + delay >= episodeStarted! + 120)
      _exhaust();
    retryAt = now + delay;
    healthAt = null;
  }

  bool beginRetry(double now) {
    if (!intent || !online || sleeping || retryAt == null || now < retryAt!)
      return false;
    retryAt = null;
    if (attempts >= _delays.length || now >= episodeStarted! + 120) _exhaust();
    attempts++;
    return true;
  }

  void _exhaust() {
    exhausted = true;
    status = 'exhausted';
  }

  List<String> round(List<String> nodes, String? current, double now) {
    final eligible = nodes.where((id) => (cooldown[id] ?? 0) <= now).toList();
    final rest = eligible.where((id) => id != current).toList();
    final offset = rest.isEmpty ? 0 : rotation % rest.length;
    final result = [
      if (eligible.contains(current)) current!,
      ...rest.skip(offset),
      ...rest.take(offset),
    ].take(10).toList();
    if (rest.isNotEmpty)
      rotation =
          (offset + result.where((id) => id != current).length) % rest.length;
    return result;
  }

  // DPI cuts UDP transports and unusual ports first; TCP 443 looks like HTTPS.
  static bool tcp443(CatalogMap config) {
    try {
      final outbound = catalogList(config['outbounds']).first;
      final settings = catalogMap(outbound['settings'] ?? {});
      final stream = catalogMap(outbound['streamSettings'] ?? {});
      final servers = settings['vnext'] ?? settings['servers'];
      final port = servers is List
          ? catalogMap(servers.first)['port']
          : settings['port'];
      final alpn = catalogMap(stream['tlsSettings'] ?? {})['alpn'];
      return !{
            'hysteria',
            'tuic',
            'shadowquic',
            'wireguard',
            'amneziawg',
          }.contains(outbound['protocol']) &&
          !{'kcp', 'mkcp', 'quic', 'hysteria'}.contains(stream['network']) &&
          !(alpn is List && alpn.length == 1 && alpn.first == 'h3') &&
          '$port' == '443';
    } on Object {
      return false;
    }
  }

  void observe(String id, bool passed, bool russianEntry) {
    if (!russianEntry) {
      if (passed) {
        whitelist = false;
        _foreignFailures.clear();
      } else {
        _foreignFailures.add(id);
      }
    } else if (passed && _foreignFailures.length >= 2) {
      whitelist = true;
    }
  }

  // Russian entries first in whitelist mode, then TCP 443 servers when the
  // failing one is not; otherwise the user's order.
  List<String> recoveryOrder(
    List<String> order,
    String current,
    Set<String> tcp443,
    Set<String> russianEntry,
  ) {
    int rank(String id) =>
        (whitelist && !russianEntry.contains(id) ? 2 : 0) +
        (!tcp443.contains(current) && !tcp443.contains(id) ? 1 : 0);
    return [
      for (var value = 0; value < 4; value++)
        ...order.where((id) => rank(id) == value),
    ];
  }

  List<String> recoveryCandidates(
    String policy,
    List<String> order,
    String current,
    double now,
  ) => policy == 'fixed'
      ? []
      : order
            .where((id) => id != current && (cooldown[id] ?? 0) <= now)
            .take(10)
            .toList();

  String? choose(
    String policy,
    List<String> order,
    String? current,
    Map<String, double> scores,
    bool healthy,
    double now,
  ) {
    final eligible = order
        .where((id) => scores.containsKey(id) && (healthy || id != current))
        .toList();
    if (policy == 'fixed') return eligible.contains(current) ? current : null;
    // A failed latency sample must not move a connection that passed its health check.
    if (policy == 'orderedFallback')
      return healthy && current != null ? current : eligible.firstOrNull;
    eligible.sort(
      (a, b) => scores[a] == scores[b]
          ? (a == current
                ? -1
                : b == current
                ? 1
                : 0)
          : scores[a]!.compareTo(scores[b]!),
    );
    final best = eligible.firstOrNull;
    if (healthy && current != null && best != null && best != current) {
      final old = scores[current];
      if (old == null ||
          now - (lastSwitch ?? -1000) < 60 ||
          old - scores[best]! < 20 ||
          old - scores[best]! < old * .2)
        return current;
    }
    return best;
  }
}
