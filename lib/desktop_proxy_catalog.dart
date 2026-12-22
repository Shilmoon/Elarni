part of 'desktop_proxy.dart';

extension _ProxyCatalog on DesktopProxy {
  // A probe core's config: one server, and no failover.
  Future<String> _prepareConfig(
    DesktopCatalog catalog,
    CatalogMap node, {
    int? manualProbe,
  }) async => (await _prepare(catalog, node, manualProbe: manualProbe)).config;

  // The servers the selected one's core may move to by itself; none where
  // the core is not asked to.
  List<String> _coreBackups(DesktopCatalog catalog) => _coreFailover
      ? DesktopAutomation.coreBackups(_coreConfig(catalog), catalog)
      : const [];

  // What the core's failover is built from: the user's recovery, or a
  // provider's reserve group checked by the app's own pages.
  CatalogMap _coreConfig(DesktopCatalog catalog) =>
      DesktopAutomation.coreConfig(catalog, _livenessTargets);

  // Whether a tunnel started from [candidate] would give its core other
  // servers than one started from [before], or other pages to tell a working
  // server by: then the tunnel starts again. A backup whose config a refresh
  // changed stays as the core has it until then: one that no longer answers
  // is passed over, and a restart for it would cut every connection.
  Future<bool> _coreInputsChanged(
    DesktopCatalog before,
    DesktopCatalog candidate,
  ) async {
    final was = _coreBackups(before), now = _coreBackups(candidate);
    if (was.isEmpty && now.isEmpty) return false;
    // The pages, and which servers are a provider's reserve: a refresh that
    // only moves a server between the tiers changes the core's request too.
    // So does one that gives a member of the group another config: unlike a
    // user's backup, the group is the provider's, which a refresh updates.
    List<Object?> pages(DesktopCatalog catalog) {
      final config = _coreConfig(catalog);
      final reserve = config['reserveNodeIDs'] as List?;
      return [
        for (final target in catalogList(config['targets'])) target['url'],
        ...?reserve,
        if (reserve != null)
          for (final id in config['nodeIDs'] as List? ?? const [])
            catalog.node(id as String)['configurationRevision'] ?? id,
      ];
    }

    if (jsonEncode(pages(before)) != jsonEncode(pages(candidate))) return true;
    if (jsonEncode(was) == jsonEncode(now)) return false;
    // The compiler takes the first eight of the backups whose tunnel can
    // share a core with the server's: the others, and their order, are not
    // the core's.
    try {
      return jsonEncode(await _coreServers(before, was)) !=
          jsonEncode(await _coreServers(candidate, now));
    } on Object {
      // The start says what is wrong with the config.
      return true;
    }
  }

  // Whether the running core has a server that [candidate]'s recovery may no
  // longer use, or one the user gave another config ([edited]; a refresh's
  // waits for the next start, as above). What a start from either catalog
  // would take does not say: the selection may have followed the core since
  // the start, and the core keeps the servers it has.
  bool _coreServersChanged(
    DesktopCatalog before,
    DesktopCatalog candidate, {
    required bool edited,
  }) {
    if (_coreNodes.isEmpty) return false;
    Map<String, String> configs(DesktopCatalog catalog) => {
      for (final source in catalog.sources)
        for (final node in catalogList(source['nodes']))
          if (_coreNodes.containsValue(node['id']))
            node['id']! as String: jsonEncode(node['config']),
    };
    late final was = configs(before), now = configs(candidate);
    return DesktopAutomation.coreServersChanged(
      _coreNodes.values,
      _coreConfig(candidate),
      candidate,
      revised: (id) => edited && was[id] != now[id],
    );
  }

  // The geofiles of the running tunnel as [catalog] names them. Its core
  // holds those of the server it was started with, which the selection has
  // left once the core moved to a backup under another routing profile.
  CatalogMap _heldAssets(DesktopCatalog catalog) {
    final server = _coreLayout?.server;
    final known =
        server != null &&
        catalog.sources.any(
          (source) =>
              catalogList(source['nodes']).any((node) => node['id'] == server),
        );
    return DesktopProxy._runtimeAssets(catalog, nodeId: known ? server : null);
  }

  // The backups a tunnel started from [catalog] would give its core, in its
  // order.
  Future<List<String>> _coreServers(
    DesktopCatalog catalog,
    List<String> backups,
  ) async {
    if (backups.isEmpty) return const [];
    final compiled = await _compileTunnel(
      catalog,
      catalog.node(catalog.selected!),
      backups,
    );
    return DesktopAutomation.coreServers(
      compiled.failover,
      backups,
    ).values.toList();
  }

  // The selected server's config as its tunnel runs it: with those servers
  // behind it, and what the core is asked to change among them by. A running
  // tunnel is asked ([reload]) as the tunnel of the server it started with:
  // the selection has left that one when its core moved to a backup.
  Future<_Prepared> _prepareTunnel(
    DesktopCatalog catalog, {
    bool reload = false,
    void Function(void Function())? stageAddresses,
    bool automatic = false,
    bool live = false,
  }) {
    final layout = reload ? _coreLayout : null;
    return _prepare(
      catalog,
      catalog.node(layout?.server ?? catalog.selected!),
      reload: reload,
      backups: layout?.backups ?? _coreBackups(catalog),
      stageAddresses: stageAddresses,
      automatic: automatic,
      live: live,
    );
  }

  // reload prepares a configuration for the running tunnel to take as it is:
  // with the login and the server addresses the tunnel started with, since
  // another login or address would differ from it in more than routing rules.
  // [stageAddresses] defers cache publication until a live restore succeeds.
  // [automatic] is a start no user asked for. [live] prepares another server
  // for the running tunnel (_switchTunnel): with its login, as the tunnel
  // keeps its listeners, and the names asked of its core.
  Future<_Prepared> _prepare(
    DesktopCatalog catalog,
    CatalogMap node, {
    bool reload = false,
    List<String> backups = const [],
    int? manualProbe,
    void Function(void Function())? stageAddresses,
    bool automatic = false,
    bool live = false,
  }) async {
    if (catalog.settings.xrayTunEnabled &&
        !catalog.settings.inboundAuthEnabled) {
      // Other apps, including ones excluded from the VPN, must not proxy
      // through its listeners to learn the exit address. Nothing in the app
      // uses them while the VPN runs, so a login for this start is enough.
      final random = Random.secure();
      String token() => List.generate(
        16,
        (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
      ).join();
      catalog = catalog.copy();
      catalog.data['settings'] = catalog.settings
          .copyWith(inboundAuthEnabled: true)
          .toMap();
      catalog.data['inboundCredentials'] = _vpnLogin =
          (reload || live) && _vpnLogin != null
          ? _vpnLogin
          : {'username': token(), 'password': token()};
    }
    final compiled = await _compileTunnel(catalog, node, backups);
    final raw = compiled.raw;
    final config = catalogMap(jsonDecode(raw));
    final endpoints = catalogList(
      (await _domainOffCall('profileEndpoints', {
        'config': config,
      }))['endpoints'],
    );
    // The outbounds of the backups, and the server each is of.
    final standby = DesktopAutomation.coreServers(compiled.failover, backups);
    final outbounds = config['outbounds'] as List? ?? const [];
    final ruleSetOwners = <Object?, String>{};
    if (config['elarniRuleSets'] case {'sets': final List sets}) {
      for (final set in sets) {
        if (set case {'members': final List members}) {
          final owner = members.map((m) => standby[m]).nonNulls.firstOrNull;
          if (owner != null) {
            for (final member in members) {
              ruleSetOwners[member] = owner;
            }
          }
        }
      }
    }
    // The backup an endpoint is of; null for the server's own.
    String? backup(CatalogMap endpoint) {
      final tag = _ProxyProbes._endpointOutbound(outbounds, endpoint);
      return standby[tag] ?? ruleSetOwners[tag];
    }

    final resolved = <String, Object?>{}, unavailable = <String>[];
    // The servers with an endpoint that cannot have an address on any
    // network: its name blocked by the hosts it is found under, those hosts
    // unreadable, or its own addresses none the settings take. Only a lookup
    // that failed may answer on the next try.
    final structural = <String>{};
    // An XDNS server's resolvers are alternatives: those that cannot have an
    // address, by server. The server is structural only when none is left.
    final droppedResolvers = <String, Set<String>>{};
    void dropped(CatalogMap endpoint, String server, String path) =>
        endpoint['role'] == 'xdnsResolver'
        ? (droppedResolvers[server] ??= {}).add(path)
        : structural.add(server);
    // A provider group's members and reserve (docs/PROVIDERS.md).
    final group = _coreConfig(catalog);
    final members = [
      for (final id in group['nodeIDs'] as List? ?? const [])
        if (id is String) id,
    ];
    final reserve = {...?(group['reserveNodeIDs'] as List?)?.cast<String>()};
    // A start of a group that no user asked for keeps a kept kill switch for
    // its entry's name too, as for a backup's: the group starts on another
    // member and asks for the entry again.
    final keepGuard = automatic && reserve.isNotEmpty && backups.isNotEmpty;
    final names = stageAddresses == null
        ? null
        : <String, List<InternetAddress>>{};
    // A start begins anew: only what this tunnel resolved may be given to its
    // reloads, never an address an earlier tunnel had for the host.
    final addresses = <String, String>{if (reload) ..._tunnelAddresses};
    final physical = endpoints.where((e) => e['physical'] == true).toList();
    // Each endpoint's name as the hosts of the DNS it is found under give it:
    // a backup under a rule set has that rule set's.
    final (:mappings, failed: failedMappings) = await _endpointMappings(
      config,
      physical,
      assets: DesktopProxy._runtimeAssets(
        catalog,
        nodeId: node['id'] as String?,
      ),
      optional: (endpoint) => backup(endpoint) != null,
      manualProbe: manualProbe,
    );
    // A switch asks for every name at once, for at most 1 s when each has an
    // answer from the last 10 minutes, else 2 s.
    final deadline = live
        ? Future<void>.delayed(
            Duration(
              seconds: physical.every((endpoint) {
                final mapping = mappings[endpoint['addressPath']];
                final host =
                    mapping?['alias'] as String? ?? endpoint['host']! as String;
                return (mapping?['addresses'] as List? ??
                            endpoint['addresses'] as List? ??
                            const [])
                        .isNotEmpty ||
                    InternetAddress.tryParse(host) != null ||
                    _recentAddresses(host) != null;
              })
                  ? 1
                  : 2,
            ),
          )
        : null;
    // A backup's endpoint is optional, and reached as that server's own
    // settings say: the address family the user chose for the server in
    // front of it says nothing of this one.
    Future<void> resolve(CatalogMap endpoint) async {
      final owner = backup(endpoint), optional = owner != null;
      final path = endpoint['addressPath']! as String;
      final server = owner ?? node['id']! as String;
      if (failedMappings.contains(path)) {
        unavailable.add(path);
        dropped(endpoint, server, path);
        return;
      }
      // The endpoint as a whole, not only its host: its own address hints
      // and mapping choose among the host's addresses.
      final key = jsonEncode([
        {...endpoint}..remove('addressPath'),
        mappings[path],
      ]);
      try {
        addresses[key] = resolved[path] =
            (reload ? addresses[key] : null) ??
            (await _endpointAddresses(
              endpoint,
              DesktopProxy._nodeSettings(
                catalog,
                optional ? catalog.node(owner) : node,
              ),
              mapping: mappings[path],
              optional: optional || keepGuard,
              manualProbe: manualProbe,
              names: names,
              live: deadline,
            )).first.address;
      } on Object catch (error) {
        // A declined clear of a crashed helper's kill switch is its own error.
        if (!optional &&
            error is PlatformException &&
            error.code == 'vpn_guard_stale')
          rethrow;
        if (manualProbe != null && _manualProbeGeneration != manualProbe)
          rethrow;
        unavailable.add(path);
        final mapping = mappings[path];
        if (mapping?['blocked'] == true ||
            (mapping?['addresses'] as List? ??
                    endpoint['addresses'] as List? ??
                    const [])
                .isNotEmpty ||
            InternetAddress.tryParse(
                  mapping?['alias'] as String? ?? endpoint['host']! as String,
                ) !=
                null)
          dropped(endpoint, server, path);
      }
    }

    // The backups' names are looked up together, beside the server's own: a
    // resolver that answers none of them delays the start by one wait, not by
    // one for each.
    final beside = Future.wait([
      for (final endpoint in physical)
        if (live || backup(endpoint) != null) resolve(endpoint),
    ]);
    try {
      for (final endpoint in physical.where((e) => !live && backup(e) == null)) {
        await resolve(endpoint);
      }
    } finally {
      await beside;
    }
    // A switch takes only a server whose own names have an address; one only
    // per-app routing uses is closed, as at a start. An XDNS server's
    // resolvers are alternatives: it needs one of them.
    if (live &&
        physical.any(
          (e) =>
              backup(e) == null &&
              unavailable.contains(e['addressPath']) &&
              !perAppOnlyEndpoint(config, [e['addressPath']! as String]) &&
              (e['role'] != 'xdnsResolver' ||
                  physical.every(
                    (other) =>
                        other['role'] != 'xdnsResolver' ||
                        backup(other) != null ||
                        unavailable.contains(other['addressPath']),
                  )),
        ))
      throw desktopError('connection_failed');
    for (final MapEntry(key: server, value: paths) in droppedResolvers.entries) {
      if (physical.every(
        (endpoint) =>
            endpoint['role'] != 'xdnsResolver' ||
            (backup(endpoint) ?? node['id']) != server ||
            paths.contains(endpoint['addressPath']),
      ))
        structural.add(server);
    }
    // A provider group whose member cannot have an address is no group: its
    // entry runs as any server does, and no reserve takes the traffic.
    final whole = !members.any(structural.contains);
    // A provider group's balancer stays while its first server's name has no
    // address: the core starts on another member.
    final kept = DesktopAutomation.preparedFailover(
      compiled.failover,
      whole ? reserve : const {},
    );
    final CatalogMap prepared;
    try {
      prepared = await _domainOffCall('prepareConfig', {
        'config': config,
        'resolved': resolved,
        'unavailable': unavailable,
        'pin': catalog.settings.resolveServer,
        'pinHosts': {
          for (final endpoint in physical)
            if (mappings.containsKey(endpoint['addressPath'])) endpoint['host'],
        }.toList(),
        'failover': ?kept,
      });
    } on PlatformException catch (error) {
      // Without the servers that did not resolve, nothing is left to connect
      // through; that is a failed connection, which failover moves on from.
      if (unavailable.isEmpty || error.code != 'invalid_routing') rethrow;
      throw desktopError('connection_failed');
    }
    // The tunnel closes a server an app is routed through that did not
    // resolve: that app has no network, the others connect as before. An XDNS
    // server's resolvers are alternatives: one left out closes nothing while
    // another is left, so only what the preparation closed counts.
    final preparedOutbounds = switch (prepared['config']) {
      {'outbounds': final List outbounds} => outbounds,
      _ => const [],
    };
    bool closed(String path) {
      final index = int.tryParse(path.split('/').elementAtOrNull(2) ?? '');
      return index != null &&
          index >= 0 &&
          index < preparedOutbounds.length &&
          switch (preparedOutbounds[index]) {
            {'protocol': 'blackhole'} => true,
            _ => false,
          };
    }

    if (perAppOnlyEndpoint(config, unavailable.where(closed)))
      _listener?.call('per_app_target_unresolved');
    final plan = backups.isEmpty
        ? null
        : DesktopAutomation.corePlan(
            prepared: catalogMap(prepared['config']),
            compiled: compiled.failover,
            selected: node['id']! as String,
            backups: backups,
            targets: catalogList(group['targets']),
            transfers: _transferTargets,
            reserve: reserve,
            whole: whole,
            group: [
              for (final id in members)
                if (id != node['id']) id,
            ],
            domain: _recoveryDomain,
          );
    // The balancer kept for a group's selector leads nowhere without one
    // while the entry is closed.
    if (kept != null && plan?.spec['reserve'] == null) {
      final anchor = (kept['members'] as List).firstOrNull;
      final outbounds = catalogList(catalogMap(prepared['config'])['outbounds']);
      if (anchor == null || !outbounds.any((outbound) =>
          outbound['tag'] == anchor &&
          !const {'blackhole', 'block'}.contains(
            (outbound['protocol'] as String?)?.toLowerCase(),
          ))) {
        throw desktopError('connection_failed');
      }
    }
    void publishAddresses() {
      if (names != null) {
        _hostAddresses.addAll(names);
        for (final name in names.keys) _hostAnswered[name] = _refreshClock();
      }
      if (catalog.settings.xrayTunEnabled) {
        _tunnelAddresses = addresses;
        _tunnelNames = {
          for (final endpoint in physical)
            if (mappings[endpoint['addressPath']]?['alias'] as String? ??
                    endpoint['host']! as String
                case final name)
              if (_hostAddresses[name] case final found?)
                name: [for (final address in found) address.address],
        };
      }
    }
    if (stageAddresses == null) {
      publishAddresses();
    } else {
      stageAddresses(publishAddresses);
    }
    return (
      config: jsonEncode(prepared['config']),
      server: node['id']! as String,
      backups: backups,
      failover: plan,
    );
  }

  Future<String> _importContent(String source, Object? text) async {
    if (source == 'camera') {
      if (_cameraScan == null) throw desktopError('camera_unavailable');
      return _cameraScan(
        (bytes) async =>
            (await _native('decodeQRImage', {
                  'image': base64.encode(bytes),
                }))['text']!
                as String,
      );
    }
    if (source == 'text') {
      if (text is! String ||
          text.isEmpty ||
          utf8.encode(text).length > 4 * 1024 * 1024)
        throw desktopError('unsupported_profile');
      return text;
    }
    if (!{'file', 'qrImage', 'backup'}.contains(source))
      throw desktopError('unsupported_operation');
    final picked = await _platformRequest('pickFile', {
      'image': source == 'qrImage',
      'backup': source == 'backup',
    });
    final path = picked['path'];
    if (path is! String || path.isEmpty) throw desktopError('cancelled');
    final bytes = BytesBuilder(copy: false);
    final limit =
        (source == 'backup'
            ? 12
            : source == 'file'
            ? 4
            : 8) *
        1024 *
        1024;
    await for (final chunk in File(path).openRead()) {
      if (bytes.length + chunk.length > limit)
        throw desktopError('import_too_large');
      bytes.add(chunk);
    }
    if (source != 'qrImage') return utf8.decode(bytes.takeBytes());
    return (await _native('decodeQRImage', {
          'image': base64.encode(bytes.takeBytes()),
        }))['text']!
        as String;
  }

  // The SOCKS listener of the running core.
  String _listenerProxy(DesktopCatalog catalog) {
    final credentials = catalog.settings.listeners.inboundAuthEnabled
        ? catalogMap(catalog.data['inboundCredentials'] ?? {})
        : catalog.settings.xrayTunEnabled
        ? _vpnLogin
        : null;
    final userInfo = credentials != null
        ? '${Uri.encodeComponent(credentials['username']! as String)}:${Uri.encodeComponent(credentials['password']! as String)}'
        : '';
    return Uri(
      scheme: 'socks5',
      host: '127.0.0.1',
      port: catalog.settings.socksPort,
      userInfo: userInfo,
    ).toString();
  }

  // While connected in either TUN or local/system-proxy mode, route update
  // and routing asset downloads through the running core's local SOCKS
  // listener so they use the active tunnel and avoid FakeDNS private answers.
  String? _tunnelFetchProxy() =>
      _state == 'connected' && _catalog != null
      ? _listenerProxy(_catalog!)
      : null;

  static List<String> _geofileURLMismatches(CatalogMap route) {
    final profile = catalogMap(route['profile']);
    final recorded = {for (final e in catalogList(route['geofiles'])) if (e['name'] is String && e['source'] is String) e['name']! as String: e['source']! as String};
    if (recorded.isEmpty) return const [];
    return [for (final e in const {'geoip': 'Geoipurl', 'geosite': 'Geositeurl'}.entries) if (profile[e.value] case final String url when url.isNotEmpty && recorded[e.key] != url) e.key];
  }

  Future<void> _refreshGeofiles(
    DesktopCatalog candidate,
    String id, {
    bool refresh = false,
    String? file,
  }) async {
    final route = candidate.route(id),
        profile = catalogMap(candidate.route(id)['profile']);
    final files = <String, Object?>{};
    for (final entry in {
      'geoip': 'Geoipurl',
      'geosite': 'Geositeurl',
    }.entries) {
      final url = profile[entry.value];
      if (url is String && url.isNotEmpty) files[entry.key] = url;
    }
    if (files.isEmpty) {
      candidate.putRoute({
        ...route,
        'assetRevision': null,
        'geofiles': <Object?>[],
        'geofileStatus': 'ready',
        'skippedGeodata': <Object?>[],
        'nextGeoRefreshAt': null,
        'geoFailures': 0,
      });
      return;
    }
    final changedFiles = _geofileURLMismatches(route);
    final target = file != null && file.isNotEmpty ? file : null;
    final bool requestRefresh;
    final String requestFile;
    if (refresh) {
      requestRefresh = true;
      requestFile = target != null && changedFiles.any((name) => name != target)
          ? ''
          : (target ?? '');
    } else if (changedFiles.isNotEmpty) {
      requestRefresh = true;
      requestFile = changedFiles.length == 1 ? changedFiles.single : '';
    } else {
      requestRefresh = false;
      requestFile = '';
    }
    final proxy = _tunnelFetchProxy();
    final assets = await _native('prepareRoutingAssets', {
      'files': files,
      'previous': route['assetRevision'] ?? '',
      ..._assetSelectors(candidate, route),
      'reduce': profile['UseChunkFiles'] == 'true',
      'refresh': requestRefresh,
      'file': requestFile,
      if (proxy != null) 'proxy': proxy,
    });
    candidate.putRoute({
      ...route,
      ...assets,
      'geofileError': null,
      'geofileErrorCode': null,
      'nextGeoRefreshAt': candidate.now + 604800,
      'geoFailures': 0,
    });
  }

  // Direct and Block rules and domestic DNS domains may name codes the geofiles
  // lack, which the core then skips; Proxy rules and servers need their codes.
  // The core of a server under this profile may hold servers of other profiles
  // behind it (DesktopAutomation.coreCandidates) and reads this profile's files
  // for them when theirs come from the same links, so related profiles' lists
  // stay optional here.
  CatalogMap _assetSelectors(DesktopCatalog catalog, CatalogMap route) {
    final req = DesktopAutomation.geodataRequirements(
      catalog,
      route,
      includeRelated: route['enabled'] == true,
    );
    return {'selectors': req.selectors, 'optional': req.optional};
  }

  Future<CatalogMap> _mutate(
    Future<CatalogMap> Function(DesktopCatalog) edit, {
    bool forceRestart = false,
    bool refreshAssets = true,
    // A subscription refresh, which may take a server per-app routing names.
    bool Function()? isSubscriptionRefresh,
    bool automatic = false,
    Future<void> Function(DesktopCatalog)? verifyRuntime,
    // Failover: the server to start instead of one that failed to start or
    // verify, or null to roll back.
    String? Function(Object error)? next,
    // Runs before each attempt to start a selected server, the first and
    // each [next] one; its failure ends the change.
    Future<void> Function(DesktopCatalog)? beforeAttempt,
    // An automatic change: the automation epoch its check ran in. A path
    // change or sleep since then moves it, and the change then stops before
    // it touches the running core.
    int? automationEpoch,
  }) async {
    if (_operation != null || {'connecting', 'disconnecting'}.contains(_state))
      throw desktopError('busy');
    final done = _operation = Completer<void>();
    var generation = _generation;
    final before = _catalog!, candidate = _catalog!.copy();
    final previousState = _state;
    final wasConnected = previousState == 'connected';
    var checkpoint = false, runtimeChanged = false;
    try {
      generation = await _interruptManualProbes();
      _checkGeneration(generation);
      final result = await edit(candidate);
      final subscriptionRefresh = isSubscriptionRefresh?.call() ?? false;
      _checkGeneration(generation);
      // Validate before fetching assets, journaling, or touching the runtime.
      candidate.validate();
      _validateSettings(candidate);
      // Never tear down an active Kill Switch (TUN, kept guard, or System proxy
      // fail-closed block) during an automatic refresh with no replacement.
      final killSwitchActive =
          before.settings.blockWithoutVPN &&
          ((wasConnected &&
                  (before.settings.xrayTunEnabled ||
                      before.settings.systemProxy)) ||
              _guardKept ||
              (previousState == 'failed' &&
                  before.settings.systemProxy &&
                  _listenerFailure == null));
      if (automatic &&
          subscriptionRefresh &&
          candidate.selected == null &&
          before.selected != null &&
          killSwitchActive)
        throw desktopError('protected_restart_forbidden');
      final beforeSemantics = await _semantics(before);
      final selectedMissingGeo = wasConnected || forceRestart
          ? _ProxyRuntime._missingGeofiles(candidate)
          : null;
      PlatformException? selectedGeoFailure;
      for (final route in refreshAssets ? candidate.routes : <CatalogMap>[]) {
        final old = before.routes
            .where((old) => old['id'] == route['id'])
            .firstOrNull;
        if (old?['assetRevision'] != route['assetRevision']) continue;
        final profile = catalogMap(route['profile']);
        final oldProfile = catalogMap(old?['profile'] ?? {});
        final changedURLs = [
          'Geoipurl',
          'Geositeurl',
        ].any((key) => profile[key] != oldProfile[key]);
        final hasGeofileLinks = DesktopAutomation.geofileLinks(
          route,
        ).any((link) => link is String && link.isNotEmpty);
        // Skipped codes depend on the rules with complete files too.
        final assetInputsChanged =
            old != null &&
            !changedURLs &&
            (profile['UseChunkFiles'] != oldProfile['UseChunkFiles'] ||
                (hasGeofileLinks &&
                    jsonEncode(_assetSelectors(candidate, route)) !=
                        jsonEncode(_assetSelectors(before, old))));
        final needsSelectedAssets = route['id'] == selectedMissingGeo;
        final pendingURLMismatch =
            old != null &&
            jsonEncode(profile) != jsonEncode(oldProfile) &&
            _geofileURLMismatches(route).isNotEmpty;
        if (old != null &&
            !changedURLs &&
            !assetInputsChanged &&
            !needsSelectedAssets &&
            !pendingURLMismatch)
          continue;
        try {
          await _refreshGeofiles(
            candidate,
            route['id']! as String,
            refresh: changedURLs,
          );
        } on PlatformException catch (error) {
          _checkGeneration(generation);
          candidate.geofilesFailed(route['id']! as String, error);
          if (needsSelectedAssets) selectedGeoFailure = error;
        }
      }
      candidate.validate();
      _validateSettings(candidate);
      // Bind health to the final compiled configuration and prepared assets.
      final candidateSemantics = await _semantics(candidate);
      for (final MapEntry(key: id, value: node) in candidateSemantics.entries) {
        final old = beforeSemantics[id];
        if (old != null &&
            (old.assetRevision != node.assetRevision ||
                old.compiled != node.compiled ||
                old.key != node.key &&
                    DesktopCatalog.identity(old.config) !=
                        DesktopCatalog.identity(node.config))) {
          candidate.updateNode(id, {'configurationRevision': desktopID()});
        }
      }
      _checkGeneration(generation);
      if (!subscriptionRefresh) {
        final newlyChained = candidate.perAppTargetsChainedSince(before);
        if (newlyChained.isNotEmpty) {
          throw desktopError('per_app_target_chained', missing: newlyChained);
        }
      }
      if (!forceRestart &&
          jsonEncode(candidate.data) == jsonEncode(before.data))
        return result;
      // Loading discards an interrupted change, so a marker is enough; a second
      // catalog copy would push large catalogs past the core's save limit.
      await _save({'version': 1, 'committed': before.data, 'pending': true});
      checkpoint = true;
      _checkGeneration(generation);
      final sameAssets =
          jsonEncode(_heldAssets(candidate)) == jsonEncode(_heldAssets(before));
      final coreLeft = _coreServersChanged(
        before,
        candidate,
        edited: !subscriptionRefresh,
      );
      // A server the core holds beside the selected one whose own tunnel the
      // user gave other rules or another DNS: the core has them as they were,
      // in its rule set, and would run the server under them.
      final heldChanged =
          !subscriptionRefresh &&
          _coreNodes.values.any(
            (id) =>
                id != candidate.selected &&
                beforeSemantics[id]?.compiled !=
                    candidateSemantics[id]?.compiled,
          );
      var restart =
          (wasConnected || forceRestart) &&
          (forceRestart ||
              candidate.selected == null ||
              !sameAssets ||
              jsonEncode(_runtimeSettings(candidate.settings)) !=
                  jsonEncode(_runtimeSettings(before.settings)) ||
              await _selectedConfigChanged(
                before,
                beforeSemantics[before.selected!]!,
                candidate,
                candidateSemantics[candidate.selected!]!,
              ) ||
              await _coreInputsChanged(before, candidate) ||
              coreLeft ||
              heldChanged);
      // A server an app is routed through can leave with a refresh. That fails
      // the next Connect, which names the app's rule; it must not fail the
      // refresh, so the running tunnel then stays as it is, as on Android.
      // Another change that would restart the tunnel without that server fails
      // before the tunnel stops.
      var targetGone = false;
      var chainedKept = const <String>[];
      if (restart && candidate.selected != null) {
        try {
          final targets = candidate.perAppTargets(candidate.settings);
          final chained = DesktopCatalog.chainedPerAppTargets(
            targets,
            domain: candidate.domain,
          );
          if (chained.isNotEmpty) {
            throw desktopError('per_app_target_chained', missing: chained);
          }
        } on PlatformException catch (error) {
          if ((error.code != 'per_app_target_missing' &&
                  error.code != 'per_app_target_chained') ||
              !subscriptionRefresh ||
              !wasConnected)
            rethrow;
          restart = false;
          if (error.code == 'per_app_target_chained') {
            chainedKept = (error.details as List).cast<String>();
          } else {
            targetGone = true;
          }
        }
      }
      if (restart &&
          next == null &&
          candidate.selected != null &&
          _ProxyRuntime._missingGeofiles(candidate) != null) {
        if (selectedGeoFailure?.code == 'missing_geodata') {
          throw selectedGeoFailure!;
        }
        throw desktopError('assets_missing');
      }
      // A change of routing rules alone, as per-app routing makes, goes to the
      // running tunnel, which keeps its connections; a restart cuts them all.
      if (restart &&
          !forceRestart &&
          !coreLeft &&
          sameAssets &&
          verifyRuntime == null &&
          await _reloadTunnel(before, candidate, generation)) {
        restart = false;
        // A failure from here on restarts the tunnel with the old rules.
        runtimeChanged = true;
        // The server ran on: a success it had holds for its new revision.
        final id = candidate.selected!;
        final was = before.node(id), kept = candidate.node(id);
        if (was['lastSuccessRevision'] != null &&
            was['lastSuccessRevision'] ==
                (was['configurationRevision'] ?? was['id']))
          candidate.updateNode(id, {
            'lastSuccessRevision': kept['configurationRevision'] ?? kept['id'],
          });
      }
      if (restart) {
        // Another tunnel follows: the core keeps the kill switch in
        // place between the two.
        final hold =
            candidate.selected != null && candidate.settings.xrayTunEnabled;
        Future<void> stop() async {
          // The configuration work and the journal save above yield: a check
          // that a path change has since made stale must not stop a core
          // that may work on the new path.
          if (!runtimeChanged && automationEpoch != null)
            _checkAutomation(automationEpoch, failover: false);
          runtimeChanged = true;
          // The exit of a deliberately stopped core is not a connection failure.
          if (_state == 'connected') _state = 'connecting';
          await _stopProcess(hold: hold);
          _checkGeneration(generation);
        }

        // Semantics do not depend on the selection, so they hold for each try.
        for (var attempt = 0; ; attempt++) {
          if (candidate.selected != null) await beforeAttempt?.call(candidate);
          try {
            if (candidate.selected != null &&
                _ProxyRuntime._missingGeofiles(candidate) != null) {
              throw desktopError('assets_missing');
            }
            // Another server in the tunnel that runs, which then sends nothing
            // past it; else the stop and start below.
            if (await _switchTunnel(
              attempt == 0 ? before : candidate,
              candidate,
              generation,
              first: attempt == 0,
              automationEpoch: automationEpoch,
              changed: () => runtimeChanged = true,
            )) {
              await verifyRuntime?.call(candidate);
              break;
            }
            // A running VPN captures this app's lookups too, so the
            // replacement's servers would resolve through the old tunnel,
            // which may be dead.
            final tunnel = _process != null && before.settings.xrayTunEnabled;
            if (tunnel) {
              // Nothing resolves under the kept kill switch.
              if (hold &&
                  before.settings.blockWithoutVPN &&
                  _state == 'connected') {
                await _rememberAddresses(candidate);
                _checkGeneration(generation);
              }
              await stop();
            }
            _Prepared? prepared;
            if (candidate.selected != null) {
              prepared = await _prepareTunnel(candidate, automatic: automatic);
              final validation = await _native('validateConfig', {
                'configJSON': prepared.config,
                ...DesktopProxy._runtimeAssets(candidate),
              });
              if (validation['valid'] != true)
                throw desktopError('invalid_configuration');
              _checkGeneration(generation);
            }
            if (!tunnel) await stop();
            if (candidate.selected != null)
              await _start(candidate, generation, prepared: prepared, automatic: automatic);
            else {
              _state = 'disconnected';
            }
            if (candidate.selected != null)
              await verifyRuntime?.call(candidate);
            break;
          } on Object catch (error) {
            final node = generation == _generation ? next?.call(error) : null;
            if (node == null) rethrow;
            candidate.data['selectedNodeId'] = node;
            candidate.validate();
          }
        }
      }
      _checkGeneration(generation);
      if (restart &&
          runtimeChanged &&
          candidate.selected != null &&
          _state == 'connected')
        _recordConnection(candidate);
      await _save({'version': 1, 'committed': candidate.data});
      _checkGeneration(generation);
      _catalog = candidate;
      // A failure stays reported until Connect, Disconnect or Repair: a dead
      // TUN helper leaves its fail-closed DNS guard.
      if (!wasConnected && !runtimeChanged && previousState != 'failed')
        _state = candidate.selected == null ? 'disconnected' : 'prepared';
      // A changed mode or kill switch moves the OS proxy now, not a tick later.
      await _syncSystemProxy();
      // With the tunnel down, a refresh that took an app's server would only
      // show at the next Connect, which it fails.
      final targetLeft =
          subscriptionRefresh &&
          candidate.perAppTargetsGoneSince(before).isNotEmpty;
      final newlyChained = subscriptionRefresh
          ? candidate.perAppTargetsChainedSince(before)
          : const <String>[];
      final chainedRules = chainedKept.isNotEmpty ? chainedKept : newlyChained;
      final notices = <String>[
        if (targetGone || (wasConnected && targetLeft))
          'per_app_target_missing'
        else if (targetLeft)
          'per_app_target_gone',
        if (chainedRules.isNotEmpty)
          '${wasConnected ? 'per_app_target_chained_kept' : 'per_app_target_chained'}:${jsonEncode(chainedRules)}',
      ];
      _listener?.call(notices.isEmpty ? null : notices.join('\n'));
      return _currentResult(result, candidate);
    } on Object catch (error) {
      if (checkpoint) {
        // The way back to the old server, through the tunnel that runs.
        var back = false;
        if (runtimeChanged &&
            wasConnected &&
            generation == _generation &&
            !_disposed) {
          try {
            back = await _switchTunnel(candidate, before, generation);
          } on Object {
            // It ended the tunnel: the old one starts again below.
          }
        }
        try {
          // The restore below starts the old tunnel again; a cancelled change
          // is followed by the plain stop of whatever cancelled it.
          if (runtimeChanged && !back) await _stopProcess(hold: true);
          await _save({'version': 1, 'committed': before.data});
        } on Object {
          // The old server runs again, but not as saved.
          if (back) {
            try {
              await _stopProcess(hold: true);
            } on Object {
              // 'failed' below already reports the runtime as unusable.
            }
          }
          _storageLost = true;
          _state = 'failed';
          throw desktopError('rollback_failed');
        }
        // The saved catalog is restored, so a failed or cancelled restart leaves
        // only the runtime down; Disconnect and Repair must keep working.
        try {
          if (runtimeChanged &&
              !back &&
              wasConnected &&
              generation == _generation &&
              !_disposed)
            await _start(before, generation, automatic: automatic);
          if (runtimeChanged &&
              !wasConnected &&
              generation == _generation &&
              !_disposed)
            _state = previousState;
        } on Object {
          // After a Stop, a newer operation may already own the runtime.
          if (generation == _generation) {
            try {
              await _stopProcess(hold: true);
            } on Object {
              // 'failed' below already reports the runtime as unusable.
            }
            _state = 'failed';
            throw desktopError('rollback_failed');
          }
        }
        // A cancelled restart stopped the runtime without restoring it.
        if (runtimeChanged &&
            generation != _generation &&
            {'connecting', 'connected'}.contains(_state))
          _state = 'failed';
      }
      _checkGeneration(generation);
      if (error is PlatformException) rethrow;
      throw desktopError('operation_failed');
    } finally {
      if (jsonEncode(
            candidate.routes.map((route) => route['assetRevision']).toList(),
          ) !=
          jsonEncode(
            before.routes.map((route) => route['assetRevision']).toList(),
          ))
        await _retireAssets();
      _operation = null;
      done.complete();
      _scheduleAutomation();
    }
  }

  CatalogMap _currentResult(CatalogMap result, DesktopCatalog catalog) => {
    ...result,
    if (result['subscriptions'] is Map) 'subscriptions': catalog.snapshot(),
    if (result['subscriptions'] is List) ...catalog.snapshot(),
    if (result.containsKey('profiles')) ...catalog.routingSnapshot(),
  };

  // By server ID. Compiles, on a worker, only what no earlier pass compiled
  // from the same inputs.
  Future<Map<String, _Semantics>> _semantics(DesktopCatalog catalog) async {
    final pass = ++_semanticsPass;
    final shared = Map<CatalogMap, String>.identity();
    final nodes = <String, _Semantics>{}, missing = <String>{};
    for (final input in DesktopProxy._compileInputs(catalog)) {
      final id = input.node['id']! as String;
      final node = nodes[id] = _Semantics(
        input.node['config'],
        jsonEncode(input.node['config']),
        input.context == null
            ? ''
            : shared[input.context!] ??= jsonEncode(input.context),
        input.assetRevision,
      )..compiled = input.error;
      if (input.context == null) continue;
      final known = (_compiledMemo[node.shared] ??= {})[node.key];
      known?.pass = pass;
      node.compiled = known?.digest;
      if (known == null) missing.add(id);
    }
    if (missing.isNotEmpty) {
      final digests = _domainIO != null
          ? Map<String, String>.from(
              await _domainIO('digests', {
                'catalog': catalog.data,
                'nodeIds': missing.toList(),
              }),
            )
          : await DesktopProxy._digestsOff(
              domainPath,
              catalog.data,
              missing,
              portableDefaults: catalog.portableDefaults,
            );
      for (final MapEntry(key: id, value: digest) in digests.entries) {
        final node = nodes[id]!..compiled = digest;
        (_compiledMemo[node.shared] ??= {})[node.key] = _Compiled(digest, pass);
      }
    }
    // An edit compares the catalog before it with the one after it.
    _compiledMemo.removeWhere((_, entries) {
      entries.removeWhere((_, entry) => entry.pass < pass - 1);
      return entries.isEmpty;
    });
    return nodes;
  }

  // Whether the selected server now compiles to another config. A digest
  // leaves display names out, so equal ones need the configs themselves.
  Future<bool> _selectedConfigChanged(
    DesktopCatalog before,
    _Semantics old,
    DesktopCatalog candidate,
    _Semantics node,
  ) async {
    if (old.shared == node.shared && old.key == node.key) return false;
    if (old.compiled != node.compiled || node.compiled == null) return true;
    if (old.shared.isEmpty) return false;
    return await _compile(before, before.node(before.selected!)) !=
        await _compile(candidate, candidate.node(candidate.selected!));
  }

  CatalogMap _settingsPlan(CatalogMap payload) =>
      DesktopProxy.settingsPlanRequest(_settingsPlanDomain, payload);

  CatalogMap _runtimeSettings(TunnelSettings settings) {
    final portable = catalogMap(
      _settingsPlan({
        'op': 'runtime',
        'platform': _linux ? 'linux' : 'windows',
        'settings': settings.portableMap(),
      })['runtimeSettings'],
    );
    return <String, Object?>{
      ...portable,
      'enforceRoutes': settings.enforceRoutes,
      'includeAllNetworks': settings.includeAllNetworks,
      'protectOnFailure': settings.protectOnFailure,
      'blockWithoutVPN': settings.blockWithoutVPN,
      'resolveServer': settings.resolveServer,
      'xrayTunEnabled': settings.xrayTunEnabled,
      'systemProxyEnabled': settings.systemProxyEnabled,
      'perAppMode': settings.perAppMode,
      'perAppProcesses': settings.perAppProcesses,
      'perAppTargets': settings.perAppTargets,
      'recordDiagnostics': settings.recordDiagnostics,
      'hideVPNIcon': settings.hideVPNIcon,
      'answerInbound': settings.answerInbound,
    };
  }

  void _validateSettings(DesktopCatalog candidate) {
    final settings = candidate.settings;
    final reply = _settingsPlan({
      'op': 'validate',
      'platform': _linux ? 'linux' : 'windows',
      'settings': settings.portableMap(),
      'hasCredentials': settings.inboundCredentialsConfigured,
      'initialLoad': false,
    });
    if (reply['ok'] != true || settings.routeEnforcementError != null) {
      throw desktopError('invalid_settings');
    }
    final normalized = catalogMap(reply['normalized']);
    final stored = catalogMap(candidate.data['settings']);
    var normalizedChanged = false;
    if (normalized['profileDNSMode'] case final String mode
        when stored['profileDNSMode'] != mode) {
      stored['profileDNSMode'] = mode;
      normalizedChanged = true;
    }
    if (normalized['useDNSFromJSON'] case final bool useDns
        when stored['useDNSFromJSON'] != useDns) {
      stored['useDNSFromJSON'] = useDns;
      normalizedChanged = true;
    }
    if (normalizedChanged) {
      candidate.data['settings'] = stored;
    }
    _planSettingsRoutes(settings);
    if (settings.perAppMode != 'off' ||
        settings.perAppProcesses.isNotEmpty ||
        settings.perAppTargets.isNotEmpty) {
      final CatalogMap reply;
      try {
        reply = _domainRequest('perAppRouting', {
          'op': 'validateSettings',
          'platform': _linux ? 'linux' : 'windows',
          'mode': settings.perAppMode,
          'processes': settings.perAppProcesses,
          'targets': settings.perAppTargets,
          'xrayTunEnabled': settings.xrayTunEnabled,
          'socksPort': settings.socksPort,
          'httpPort': settings.httpPort,
          'httpInboundEnabled': settings.httpInboundEnabled,
        });
      } on PlatformException catch (error) {
        if (error.code == 'native_unavailable') rethrow;
        throw desktopError('invalid_settings');
      }
      final version = reply['schemaVersion'];
      if (version is! int || version != 1) {
        throw desktopError('invalid_settings');
      }
      if (reply['ok'] != true) {
        if (reply['cause'] == 'ownPort') {
          final rules = [
            for (final rule in reply['ownPortRules'] as List? ?? const [])
              if (rule is String) rule,
          ];
          throw desktopError('per_app_proxy_own_port', missing: rules);
        }
        throw desktopError('invalid_settings');
      }
    }
  }

  RoutePlanData _planSettingsRoutes(TunnelSettings settings) {
    if (settings.includedRoutes.isEmpty ||
        settings.includedRoutes.length > 64 ||
        settings.excludedRoutes.length > 64 ||
        settings.routeEnforcementError != null) {
      throw desktopError('invalid_settings');
    }
    final CatalogMap reply;
    try {
      reply = _domainRequest(
        'routePlan',
        routePlanPayload(
          platform: _linux ? 'linux' : 'windows',
          includedRoutes: settings.includedRoutes,
          excludedRoutes: settings.excludedRoutes,
          includeAllNetworks: settings.includeAllNetworks,
          blockWithoutVpn: settings.blockWithoutVPN,
          hideVpnIcon: settings.xrayTunEnabled && settings.hideVPNIcon && !_linux,
          keepDiscovery: !settings.xrayTunEnabled || settings.blockWithoutVPN,
          enforceRoutes: settings.enforceRoutes,
        ),
      );
    } on PlatformException catch (error) {
      if (error.code == 'native_unavailable') rethrow;
      throw desktopError('invalid_settings');
    }
    final RoutePlanData plan;
    try {
      plan = decodeRoutePlan(reply);
    } on FormatException {
      throw desktopError('native_unavailable');
    }
    if (!plan.ok || !plan.hasEffectiveRoutes) {
      throw desktopError('invalid_settings');
    }
    return plan;
  }

  CatalogMap _domainRequest(String operation, CatalogMap payload) {
    if (_domainSync case final fn?) return fn(operation, payload);
    try {
      _domain ??= ElarniDomainFfi.openLibrary(domainPath);
    } on Object {
      throw desktopError('native_unavailable');
    }
    return DesktopProxy._requestWith(_domain!, operation, payload);
  }

  Future<CatalogMap> _domainOffCall(String operation, CatalogMap payload) =>
      _domainIO != null
      ? _domainIO(operation, payload)
      : DesktopProxy._domainOff(domainPath, operation, payload);

  Future<String> _compile(DesktopCatalog catalog, CatalogMap node) async {
    if (_domainIO case final io?) {
      final reply = await io('compileProfile', {
        'nodeId': node['id']! as String,
        'catalog': catalog.data,
      });
      return reply['configUtf8']! as String;
    }
    return DesktopProxy._compileOff(
      domainPath,
      catalog.data,
      node['id']! as String,
      portableDefaults: catalog.portableDefaults,
    );
  }

  // A tunnel's config: with [backups] behind the server, and what the
  // compiler made of them.
  Future<({String raw, Object? failover})> _compileTunnel(
    DesktopCatalog catalog,
    CatalogMap node,
    List<String> backups,
  ) async {
    if (backups.isEmpty)
      return (raw: await _compile(catalog, node), failover: null);
    final reply = _domainIO != null
        ? await _domainIO('compileTunnel', {
            'nodeId': node['id']! as String,
            'backups': backups,
            'catalog': catalog.data,
          })
        : await DesktopProxy._compileTunnelOff(
            domainPath,
            catalog.data,
            node['id']! as String,
            backups,
            portableDefaults: catalog.portableDefaults,
          );
    return (raw: reply['configUtf8']! as String, failover: reply['failover']);
  }
}
