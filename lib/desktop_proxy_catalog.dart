part of 'desktop_proxy.dart';

extension _ProxyCatalog on DesktopProxy {
  // A probe core's config: one server, whatever the rules say, and no
  // failover.
  Future<String> _prepareConfig(
    DesktopCatalog catalog,
    CatalogMap node, {
    int? manualProbe,
  }) async => (await _prepare(
    catalog,
    node,
    manualProbe: manualProbe,
    probe: true,
  )).config;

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
  // is passed over, and a restart for it would cut every connection. A tunnel
  // that takes new rules as it runs ([reload]) does not start again for a
  // server that they alone gave another revision.
  Future<bool> _coreInputsChanged(
    DesktopCatalog before,
    DesktopCatalog candidate, {
    bool reload = false,
  }) async {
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
          for (final id in (config['nodeIDs'] as List? ?? const []).cast<String>())
            if (reload) ...[
              id,
              catalog.node(id)['config'],
              catalog.node(id)['ipPreference'],
            ] else
              catalog.node(id)['configurationRevision'] ?? id,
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
    bool probe = false,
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
    final compiled = await _compileTunnel(catalog, node, backups, probe);
    final raw = compiled.raw;
    final config = catalogMap(jsonDecode(raw));
    final compiledManifest = compiled.policyManifest;
    final endpointsReply = await _domainOffCall('profileEndpoints', {
      if (compiledManifest != null) ...{
        'configUtf8': raw,
        'policyManifest': compiledManifest,
      } else
        'config': config,
      if (compiled.failover != null) 'failover': compiled.failover,
    });
    final physical = _physicalEndpoints(endpointsReply);
    // The outbounds of the backups, and the server each is of.
    final standby = DesktopAutomation.coreServers(compiled.failover, backups);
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
    final unresolvedPolicyPaths = <String>{};
    final staticUnavailable = <String>{};
    final nonPolicyUnavailable = <String>{};
    final endpointMeta = <String, CatalogMap>{};
    // A start begins anew: only what this tunnel resolved may be given to its
    // reloads, never an address an earlier tunnel had for the host.
    final addresses = <String, String>{if (reload) ..._tunnelAddresses};
    // Each endpoint's name as the hosts of the DNS it is found under give it:
    // a backup under a rule set has that rule set's.
    final (:mappings, failed: failedMappings) = await _endpointMappings(
      endpointsReply,
      assets: DesktopProxy._runtimeAssets(
        catalog,
        nodeId: node['id'] as String?,
      ),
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
      final policyEp = _isPolicyEndpoint(endpoint);
      final optional = endpoint['optional'] == true;
      final path = endpoint['addressPath']! as String;
      final server = standby[endpoint['outboundTag']] ?? node['id']! as String;
      endpointMeta[path] = endpoint;
      if (failedMappings.contains(path)) {
        unavailable.add(path);
        if (!policyEp) {
          dropped(endpoint, server, path);
          nonPolicyUnavailable.add(path);
        } else {
          unresolvedPolicyPaths.add(path);
        }
        return;
      }
      if (mappings[path]?['blocked'] == true) {
        unavailable.add(path);
        if (!policyEp) {
          dropped(endpoint, server, path);
          nonPolicyUnavailable.add(path);
        } else {
          staticUnavailable.add(path);
        }
        return;
      }
      // The endpoint as a whole, not only its host: its own address hints
      // and mapping choose among the host's addresses.
      final key = jsonEncode([
        {...endpoint}..remove('addressPath')..remove('dnsSection'),
        mappings[path],
      ]);
      try {
        addresses[key] = resolved[path] =
            (reload ? addresses[key] : null) ??
            (await _endpointAddresses(
              endpoint,
              _endpointSettings(catalog, node, endpoint, standby),
              mapping: mappings[path],
              optional: optional || keepGuard,
              manualProbe: manualProbe,
              names: names,
              live: deadline,
            )).first.address;
      } on Object catch (error) {
        // A declined clear of a crashed helper's kill switch is its own error,
        // and so is a lookup that Block internet until connected holds back.
        if (!optional &&
            error is PlatformException &&
            const {'vpn_guard_stale', 'internet_blocked'}.contains(error.code))
          rethrow;
        if (manualProbe != null && !_manualTests.containsKey(manualProbe))
          rethrow;
        unavailable.add(path);
        final mapping = mappings[path];
        if (policyEp) {
          unresolvedPolicyPaths.add(path);
          return;
        }
        nonPolicyUnavailable.add(path);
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

    // Optional endpoints (backups and policy members) are looked up together
    // beside the primary server's own so one slow resolver does not serialize
    // startup.
    final beside = Future.wait([
      for (final endpoint in physical)
        if (live || endpoint['optional'] == true) resolve(endpoint),
    ]);
    try {
      for (final endpoint in physical.where(
        (e) => !live && e['optional'] != true,
      )) {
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
              e['optional'] != true &&
              e['ownerKind'] != 'perApp' &&
              unavailable.contains(e['addressPath']) &&
              (e['role'] != 'xdnsResolver' ||
                  physical.every(
                    (other) =>
                        other['role'] != 'xdnsResolver' ||
                        other['optional'] == true ||
                        unavailable.contains(other['addressPath']),
                  )),
        ))
      throw desktopError('connection_failed');
    for (final MapEntry(key: server, value: paths) in droppedResolvers.entries) {
      if (physical.every(
        (endpoint) =>
            endpoint['role'] != 'xdnsResolver' ||
            (standby[endpoint['outboundTag']] ?? node['id']) != server ||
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
        if (compiledManifest != null) ...{
          'configUtf8': raw,
          'policyManifest': compiledManifest,
          if (compiled.failover != null) 'failover': compiled.failover,
          'allowRecoveryFallback': false,
          if (kept != null) 'preserveFailoverMembers': true,
          // Checked before a running tunnel or an elevated helper is touched.
          if (catalog.settings.xrayTunEnabled && manualProbe == null)
            'desktopTunnel': true,
        } else ...{
          'config': config,
          'failover': ?kept,
        },
        'resolved': resolved,
        'unavailable': unavailable,
        'pin': catalog.settings.resolveServer,
        'pinHosts': mappings.keys.toList(),
      });
    } on PlatformException catch (error) {
      // Without the servers that did not resolve, nothing is left to connect
      // through; that is a failed connection, which failover moves on from.
      if (unavailable.isEmpty || error.code != 'invalid_routing') rethrow;
      throw desktopError('connection_failed');
    }
    final String preparedConfigUtf8;
    final CatalogMap preparedConfigMap;
    final CatalogMap? preparedManifest = prepared['policyManifest'] is Map
        ? catalogMap(prepared['policyManifest'])
        : null;
    if (prepared['configUtf8'] case final String utf8Text) {
      preparedConfigUtf8 = utf8Text;
      preparedConfigMap = catalogMap(jsonDecode(utf8Text));
    } else {
      preparedConfigMap = catalogMap(prepared['config']);
      preparedConfigUtf8 = jsonEncode(preparedConfigMap);
    }
    // The tunnel closes a server an app is routed through that did not
    // resolve: that app has no network, the others connect as before. An XDNS
    // server's resolvers are alternatives: one left out closes nothing while
    // another is left, so only what the preparation closed counts.
    final preparedOutbounds =
        preparedConfigMap['outbounds'] as List? ?? const [];
    bool closed(Object? path) {
      final index = int.tryParse('$path'.split('/').elementAtOrNull(2) ?? '');
      return index != null &&
          index >= 0 &&
          index < preparedOutbounds.length &&
          switch (preparedOutbounds[index]) {
            {'protocol': 'blackhole'} => true,
            _ => false,
          };
    }

    if (physical.any(
      (endpoint) =>
          endpoint['ownerKind'] == 'perApp' &&
          unavailable.contains(endpoint['addressPath']) &&
          closed(endpoint['addressPath']),
    ))
      _listener?.call('per_app_target_unresolved');
    final plan = backups.isEmpty
        ? null
        : DesktopAutomation.corePlan(
            prepared: preparedConfigMap,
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
      final outbounds = catalogList(preparedConfigMap['outbounds']);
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
    final primaryTag = preparedOutbounds.isNotEmpty &&
            preparedOutbounds.first is Map &&
            (preparedOutbounds.first as Map)['tag'] is String
        ? (preparedOutbounds.first as Map)['tag']! as String
        : null;
    String? neutralTag = preparedManifest?['blockTag'] as String?;
    // A blackhole names no host. A freedom outbound with a redirect, such as a
    // provider's own, does: every test reserved on it would share that host.
    for (final protocol in const ['blackhole', 'freedom']) {
      neutralTag ??= preparedOutbounds
          .whereType<Map>()
          .where((item) => item['protocol'] == protocol)
          .map((item) => item['tag'])
          .whereType<String>()
          .firstOrNull;
    }
    final policySpecs = _policyControllerSpecs(catalog, preparedManifest);
    final policyFallback = policySpecs.fallback;
    final policyLatency = policySpecs.latency;
    final repairSeed =
        compiledManifest != null &&
            preparedManifest != null &&
            unresolvedPolicyPaths.isNotEmpty &&
            manualProbe == null
        ? (
            rawConfig: raw,
            rawManifest: compiledManifest,
            failoverCompiled: compiled.failover,
            resolvedEndpoints: {
              for (final MapEntry(:key, :value) in resolved.entries)
                if (value is String) key: value,
            },
            unresolvedPaths: unresolvedPolicyPaths,
            staticUnavailable: staticUnavailable,
            nonPolicyUnavailable: nonPolicyUnavailable,
            preserveFailover: kept != null,
            whole: whole,
            endpointMeta: endpointMeta,
            endpointMappings: mappings,
            slotMap: compiled.policySlotMap,
            preparedDigest: prepared['preparationDigest'] as String? ?? '',
          )
        : null;
    return (
      config: preparedConfigUtf8,
      server: node['id']! as String,
      backups: backups,
      failover: plan,
      policyManifest: preparedManifest,
      policyFallback: policyFallback,
      policyLatency: policyLatency,
      policySlotMap: compiled.policySlotMap,
      primaryTag: primaryTag,
      neutralTag: neutralTag,
      repairSeed: repairSeed,
      serverUse: compiled.serverUse,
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
    DesktopRequest? fetch,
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
    final requestFile = refresh
        ? (changedFiles.any((name) => name != file) ? '' : file ?? '')
        : changedFiles.length == 1
        ? changedFiles.single
        : '';
    final proxy = _tunnelFetchProxy();
    final approved = catalogMap(route['approvedResources'] ?? {});
    final approvedChains = {
      for (final MapEntry(:key, :value) in files.entries)
        if (approved[value] case final List chain) key: chain,
    };
    final assets = await (fetch ?? _native)('prepareRoutingAssets', {
      'files': files,
      'previous': route['assetRevision'] ?? '',
      ..._assetSelectors(candidate, route),
      'reduce': profile['UseChunkFiles'] == 'true',
      'refresh': refresh || changedFiles.isNotEmpty,
      'file': requestFile,
      if (approvedChains.isNotEmpty) 'approvedChains': approvedChains,
      if (proxy != null) 'proxy': proxy,
    });
    if (assets['warning'] case final Map warning)
      throw DesktopCatalog.resourceApproval(
        files[assets['file']]! as String,
        warning,
      );
    candidate.putRoute({
      ...route,
      ...assets,
      'geofileError': null,
      'geofileErrorCode': null,
      'nextGeoRefreshAt': candidate.now + 604800,
      'geoFailures': 0,
    });
  }

  // Prepares the geofiles of the profiles of [candidate] whose links or lists
  // changed since [before], and those the running tunnel's profile [needed]
  // lacks; a failure is recorded on the profile. Returns that of [needed].
  Future<PlatformException?> _refreshChangedGeofiles(
    DesktopCatalog before,
    DesktopCatalog candidate, {
    required String? needed,
    required int generation,
    DesktopRequest? fetch,
  }) async {
    PlatformException? failure;
    for (final route in candidate.routes) {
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
      final needsSelectedAssets = route['id'] == needed;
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
          fetch: fetch,
        );
      } on PlatformException catch (error) {
        _checkGeneration(generation);
        candidate.geofilesFailed(route['id']! as String, error);
        if (needsSelectedAssets) failure = error;
      }
    }
    return failure;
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
    // What the caller is told of the catalog, beside what [edit] returns.
    CatalogMap Function(DesktopCatalog)? reply,
    bool forceRestart = false,
    bool refreshAssets = true,
    // A subscription refresh, which may take a server per-app routing names.
    bool Function()? isSubscriptionRefresh,
    bool automatic = false,
    int? expectedRevision,
    String? journalKind,
    String? journalSubscriptionId,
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
    // The arguments of `selectPolicyMember`: its group, and what the caller read of the running tunnel.
    CatalogMap? selection,
    // The scheduled refresh whose answers this change applies.
    _Download? download,
  }) async {
    if (_disposed) throw desktopError('cancelled');
    if (_operation != null || {'connecting', 'disconnecting'}.contains(_state))
      throw desktopError('busy');
    final done = _operation = Completer<void>();
    final generation = _generation;
    final before = _catalog!, candidate = _catalog!.copy();
    final previousState = _state;
    final wasConnected = previousState == 'connected';
    var checkpoint = false, runtimeChanged = false;
    // The choice a running group got, and how to take it back.
    ({int group, int member, CatalogMap? undo})? livePolicySwitch;
    try {
      before.checkExpectedRevision(expectedRevision);
      if (download != null) {
        // From here on its files are this change's to keep or to sweep.
        download.files = false;
        if (_stale(download.generation) ||
            download.replaced.isCompleted ||
            _ProxyAutomation._refreshMark(before, download.kind, download.id) !=
                download.mark)
          throw desktopError('cancelled');
      }
      final result = await edit(candidate);
      final subscriptionRefresh = isSubscriptionRefresh?.call() ?? false;
      _checkGeneration(generation);
      // Validate before fetching assets, journaling, or touching the runtime.
      candidate.validate();
      _validateSettings(candidate);
      // Background refreshes must never silently downgrade a v2 catalog,
      // drop a profile's local routing policy, or strip active policy
      // protection from any subscription or the selected server.
      if (automatic) {
        if (before.isV2 && !candidate.isV2) {
          throw desktopError('policy_revision_conflict');
        }
        if (subscriptionRefresh) {
          final candidateRoutes = {
            for (final r in candidate.routes) r['id']: r,
          };
          for (final r in before.routes) {
            if (r['policy'] is Map &&
                candidateRoutes.containsKey(r['id']) &&
                candidateRoutes[r['id']]?['policy'] is! Map) {
              throw desktopError('policy_revision_conflict');
            }
          }
          final candidateSubIds = {
            for (final s in candidate.sources) s['id'],
          };
          for (final s in before.sources) {
            final subId = s['id'] as String?;
            final beforePid = subId == null
                ? null
                : _activeAssignedPolicyId(before, subId);
            if (subId != null &&
                candidateSubIds.contains(subId) &&
                beforePid != null &&
                _activeAssignedPolicyId(candidate, subId) != beforePid) {
              throw desktopError('policy_revision_conflict');
            }
          }
          if (before.selected case final String beforeSelectedId) {
            final beforeNode = before.findNodeById(beforeSelectedId);
            final beforePid = beforeNode == null
                ? null
                : _activeAssignedPolicyId(before, beforeNode.subscriptionId);
            if (beforePid != null) {
              final candSelectedId = candidate.selected;
              final candNode = candSelectedId == null
                  ? null
                  : candidate.findNodeById(candSelectedId);
              if (candNode != null &&
                  _activeAssignedPolicyId(candidate, candNode.subscriptionId) !=
                      beforePid) {
                throw desktopError('policy_revision_conflict');
              }
            }
          }
        }
      }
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
      final selectedMissingGeo = wasConnected || forceRestart
          ? _ProxyRuntime._missingGeofiles(candidate)
          : null;
      final selectedGeoFailure = !refreshAssets
          ? null
          : await _refreshChangedGeofiles(
              before,
              candidate,
              needed: selectedMissingGeo,
              generation: generation,
              fetch: download == null
                  ? null
                  : (method, payload) => download.answers(method, payload)
                        ? download.reply(method, payload)
                        : _native(method, payload),
            );
      candidate.validate();
      _validateSettings(candidate);
      // Bind health to the final compiled configuration and prepared assets.
      final (:beforeSemantics, :candidateSemantics) = await _semantics(
        before,
        candidate,
        // Two servers may compile to the same config.
        checked: {
          if (wasConnected && candidate.selected != before.selected) ...[
            ?before.selected,
            ?candidate.selected,
          ],
        },
      );
      final revised = <String, CatalogMap>{};
      for (final MapEntry(key: id, value: node) in candidateSemantics.entries) {
        final old = beforeSemantics[id];
        if (old != null &&
            (old.assetRevision != node.assetRevision ||
                old.compiled != node.compiled ||
                old.dependencyKey != node.dependencyKey ||
                old.key != node.key &&
                    DesktopCatalog.identity(old.config) !=
                        DesktopCatalog.identity(node.config))) {
          revised[id] = {'configurationRevision': desktopID()};
        }
      }
      candidate.updateNodes(revised);
      _checkGeneration(generation);
      if (!subscriptionRefresh) {
        final newlyChained = candidate.perAppTargetsChainedSince(before);
        if (newlyChained.isNotEmpty) {
          throw desktopError('per_app_target_chained', missing: newlyChained);
        }
      }
      if (!forceRestart && sameJson(candidate.data, before.data))
        return {...result, ...?reply?.call(candidate)};
      final otherProbes =
          jsonEncode(_runtimeSettings(_ProxyProbes._probeSettings(candidate.settings))) !=
          jsonEncode(_runtimeSettings(_ProxyProbes._probeSettings(before.settings)));
      _cancelManualTests(
        (id) =>
            otherProbes ||
            id != null &&
                (revised.containsKey(id) ||
                    !candidateSemantics.containsKey(id)),
      );
      if (candidate.isV2 && candidate.revision == before.revision) {
        candidate.bumpRevision();
      }
      final stamp = _stampAfter(
        beforeSemantics,
        // The revisions are among what the servers under a policy compile from.
        revised.isEmpty &&
                (candidate.revision == before.revision ||
                    candidateSemantics.values.every(
                      (node) => node.dependencyKey.isEmpty,
                    ))
            ? candidateSemantics
            : _compileTexts(candidate, _semanticsPass),
      );
      // What cannot be told of must fail the change while nothing is saved.
      reply?.call(candidate);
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
                (beforeSemantics.containsKey(id) !=
                        candidateSemantics.containsKey(id) ||
                    beforeSemantics[id]?.compiled !=
                        candidateSemantics[id]?.compiled),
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
      String? policyNotice;
      final beforeRepair = before.policyRepairSummary();
      final candidateRepair = candidate.policyRepairSummary();
      final newPendingIdentity =
          (candidateRepair['pendingConfirmations'] as int? ?? 0) >
          (beforeRepair['pendingConfirmations'] as int? ?? 0);
      final newPolicyRepair =
          newPendingIdentity ||
          (candidateRepair['unavailableRules'] as int? ?? 0) >
              (beforeRepair['unavailableRules'] as int? ?? 0) ||
          (candidateRepair['blockedGroups'] as int? ?? 0) >
              (beforeRepair['blockedGroups'] as int? ?? 0);
      final selectedPolicyError = candidate.selected == null
          ? null
          : switch (candidateSemantics[candidate.selected!]?.compiled) {
              final String code when policyErrorCodes.contains(code) => code,
              _ => null,
            };
      // Protected background/subscription refresh while connected: never drop
      // the running tunnel or silently weaken routing into Direct/Proxy when a
      // refresh introduces policy repair or identity-confirmation states.
      if (restart &&
          wasConnected &&
          (automatic || subscriptionRefresh) &&
          (newPolicyRepair ||
              selectedPolicyError != null ||
              (automatic &&
                  selectedGeoFailure != null &&
                  candidate.compiledDependencyKey(
                    candidate.selected ?? '',
                  ).isNotEmpty))) {
        restart = false;
        _runningSnapshotDiverged = true;
        policyNotice = newPendingIdentity
            ? 'policy_identity_changed'
            : selectedPolicyError ??
                  (selectedGeoFailure != null
                      ? 'policy_assets_missing'
                      : 'policy_reference_missing');
      } else if (newPolicyRepair) {
        policyNotice = newPendingIdentity
            ? 'policy_identity_changed'
            : 'policy_reference_missing';
      }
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
      // Block internet until connected needs System-wide VPN with the kill
      // switch: without them nothing would hold once it is lifted. It stays
      // with them when it cannot be turned off, which comes last, so that a
      // change that fails for another reason leaves it on.
      bool protects(DesktopCatalog catalog) =>
          catalog.settings.xrayTunEnabled && catalog.settings.blockWithoutVPN;
      final endsBootBlock =
          (Platform.isWindows || Platform.isLinux) &&
          protects(before) &&
          !protects(candidate) &&
          await _systemInfo.bootBlockOn();
      _checkGeneration(generation);
      _guardAwaitsUser = endsBootBlock;
      // Write a crash-safe refresh/mutation journal while keeping committed
      // intact before the running tunnel changes, so a failure from there to
      // the save below leaves the prior state recoverable. A change that leaves
      // the tunnel alone is one atomic save.
      if (restart ||
          wasConnected &&
              _runningMember(candidate, selection?['id']) != null) {
        final Object pendingJournal = journalKind != null || candidate.isV2
            ? <String, Object?>{
                'kind':
                    journalKind ??
                    (subscriptionRefresh ? 'subscription_refresh' : 'mutation'),
                'fromRevision': before.revision,
                'targetRevision': candidate.revision,
                if (journalSubscriptionId != null)
                  'subscriptionId': journalSubscriptionId,
                if (automatic) 'automatic': true,
                'candidateDigest': sha256
                    .convert(utf8.encode(jsonEncode(candidate.data)))
                    .toString(),
              }
            : true;
        await _save({
          'version': 1,
          'committed': before.data,
          'pending': pendingJournal,
        });
        checkpoint = true;
        _checkGeneration(generation);
      }
      // A choice in a running group goes to the core alone: no reload, no restart. The core refuses it when the session,
      // the revision or the group is not what the caller read.
      if (selection != null) {
        final session = selection['session'];
        final running =
            wasConnected &&
            _coreSessionId != null &&
            _runningPolicyManifest != null;
        if (session != null && session != _coreSessionId ||
            !running &&
                (selection['expectedLiveRevision'] ??
                        selection['expectedGroupGeneration']) !=
                    null) {
          throw desktopError('policy_session_changed');
        }
        if (running && !forceRestart && verifyRuntime == null) {
          try {
            livePolicySwitch = await _switchPolicyMember(
              before,
              candidate,
              selection,
            );
          } on PlatformException catch (error) {
            if (error.code == 'operation_failed') runtimeChanged = true;
            rethrow;
          }
          if (livePolicySwitch != null) {
            result['live'] = _namedPolicyGroups(_policyGroupsSnapshot!);
            restart = false;
          }
        }
      }
      // A change of routing rules alone goes to the running tunnel, whose core
      // ends the connections it moves and keeps the others; a restart cuts
      // them all.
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
        await _interruptManualProbes();
        _checkGeneration(generation);
        // Another tunnel follows, or a question to the user: the core keeps
        // the kill switch in place until then.
        final hold =
            endsBootBlock ||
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
                if (prepared.policyManifest != null)
                  'policyManifest': prepared.policyManifest,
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
          _state == 'connected') {
        _recordConnection(candidate);
        _runningPolicyRevision = candidate.revision;
        _runningSnapshotDiverged = false;
      }
      if (endsBootBlock) {
        await _systemInfo.setBootBlock({'enabled': false});
        _bootBlocked = false;
        // Until the user agreed, the old tunnel's kill switch held.
        await _liftHeldGuard();
        _checkGeneration(generation);
      }
      await _save(
        {'version': 1, 'committed': candidate.data},
        stamp: stamp,
        unsettled: () => checkpoint = true,
      );
      // A sleep or a Disconnect meanwhile cancels the change: the store then
      // gets back what the app goes on with.
      checkpoint = true;
      _checkGeneration(generation);
      _catalog = candidate;
      _compiledStamp = stamp;
      // A server that left may come back under another route or DNS, with the
      // revision it had: a test must not dial what it dialed before.
      _probeTargets.removeWhere((id, _) => !candidateSemantics.containsKey(id));
      // Invalidate any in-flight F3 repair lookup/preparation from before this
      // mutation so a stale manifest copy (including one captured before a live
      // manual selection) can never overwrite or reverse the committed choice.
      _policyRepairToken++;
      if (livePolicySwitch == null) {
        if (_policyRepair case final repair? when !restart && !runtimeChanged) {
          if (repair.revision != candidate.revision &&
              !_policyMembershipMatchesCatalog(repair, candidate)) {
            _policyRepair = null;
          }
        }
      } else if (_policyRepair case final repair?) {
        _syncManifestManualSelection(
          repair.rawManifest,
          livePolicySwitch.group,
          livePolicySwitch.member,
        );
        // If an attempt was already mid-flight with the pre-switch manifest,
        // its token is now stale and will drop cleanly; schedule an immediate
        // fresh attempt with the updated manifest once it unwinds.
        if (_policyRepairBusy) {
          repair.nextRetryAt = _now;
        }
      }
      if (!wasConnected) _runningSnapshotDiverged = false;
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
        if (policyNotice != null) policyNotice,
      ];
      _listener?.call(notices.isEmpty ? null : notices.join('\n'));
      return {...result, ...?reply?.call(candidate)};
    } on Object catch (error) {
      // The core has a choice that was not saved: it gets the old one back, or the rollback restarts the tunnel.
      if (livePolicySwitch case final live?) {
        try {
          if (live.undo case final undo?) {
            await _selectPolicyMemberLive(undo);
          } else {
            runtimeChanged = true;
          }
        } on Object {
          runtimeChanged = true;
        }
      }
      if (checkpoint) {
        // The way back to the old server, through the tunnel that runs.
        var back = false;
        if (runtimeChanged) await _interruptManualProbes();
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
              !_disposed) {
            await _start(before, generation, automatic: automatic);
          } else if (runtimeChanged &&
              _process == null &&
              _state == 'connected') {
            _state = 'disconnected';
            _listener?.call(null);
          }
          if (runtimeChanged &&
              !wasConnected &&
              generation == _generation &&
              !_disposed) {
            _state = previousState;
          }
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
      _guardAwaitsUser = false;
      if (_sweepOwed ||
          jsonEncode(
                candidate.routes
                    .map((route) => route['assetRevision'])
                    .toList(),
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

  // What the servers of [before], the catalog in use, and [candidate] compile
  // to, by server ID. A worker compiles those that are new or whose inputs
  // changed, and those in [checked], unless an earlier pass had the same
  // inputs. The others were compiled when they came: by this run, or by an
  // earlier one of the same app when the store's stamp says so. Without that
  // the first pass compiles them all, so a stored server that this app refuses
  // still fails it. [_Semantics.compiled] of one left out is null in both, as
  // the same inputs compile to the same config. From then on the stamp in use
  // is that of [before].
  Future<
    ({
      Map<String, _Semantics> beforeSemantics,
      Map<String, _Semantics> candidateSemantics,
    })
  >
  _semantics(
    DesktopCatalog before,
    DesktopCatalog candidate, {
    Set<String> checked = const {},
  }) async {
    final pass = ++_semanticsPass;
    final was = _compileTexts(before, pass),
        now = _compileTexts(candidate, pass);
    final stamp = _allCompiled ? _compiledStamp : _stampOf(was);
    final known = _allCompiled || stamp != null && stamp == _compiledStamp;
    final changed = {
      for (final MapEntry(key: id, value: node) in now.entries)
        if (!node.reads(was[id])) id,
    };
    await _digest(before, was, known ? changed : {...was.keys}, pass);
    _allCompiled = true;
    _compiledStamp = stamp;
    await _digest(
      candidate,
      now,
      known ? changed.union(checked) : {...now.keys},
      pass,
    );
    if (known)
      for (final id in checked.difference(changed))
        was[id]?.compiled = now[id]?.compiled;
    // An edit compares the catalog before it with the one after it.
    _compiledMemo.removeWhere((_, entries) {
      entries.removeWhere((_, entry) => entry.pass < pass - 1);
      return entries.isEmpty;
    });
    return (beforeSemantics: was, candidateSemantics: now);
  }

  // The stamp of the servers in [now], given those of the catalog in use,
  // whose stamp holds when nothing in it changed, their order included.
  String? _stampAfter(
    Map<String, _Semantics> was,
    Map<String, _Semantics> now,
  ) {
    final before = was.entries.iterator;
    return was.length == now.length &&
            now.entries.every(
              (node) =>
                  before.moveNext() &&
                  before.current.key == node.key &&
                  before.current.value.assetRevision ==
                      node.value.assetRevision &&
                  node.value.reads(before.current.value),
            )
        ? _compiledStamp
        : _stampOf(now);
  }

  // One digest of everything the servers in [nodes] compile from and of the
  // programs that compile them; null when those cannot be told apart.
  String? _stampOf(Map<String, _Semantics> nodes) {
    final compiler = _compiler;
    if (compiler == null) return null;
    final shared = <String, String>{};
    final text = StringBuffer(jsonEncode(compiler));
    for (final node in nodes.values)
      text
        ..write('\n')
        ..write(DesktopCatalog.configDigest(node.config))
        ..write(
          shared[node.memo] ??= sha256.convert(utf8.encode(node.memo)).toString(),
        )
        ..write(jsonEncode(node.assetRevision))
        // What kept it from compiling.
        ..write(node.shared.isEmpty ? node.compiled : '');
    return sha256.convert(utf8.encode('$text')).toString();
  }

  Map<String, _Semantics> _compileTexts(DesktopCatalog catalog, int pass) {
    final nodes = <String, _Semantics>{};
    final shared = Map<Object, String>.identity();
    for (final input in DesktopProxy._compileInputs(catalog)) {
      final node = nodes[input.node['id']! as String] = _Semantics(
        input.node['config'],
        DesktopCatalog.configText(input.node['config']),
        input.context == null
            ? ''
            : shared[input.context!] ??= jsonEncode(input.context),
        input.assetRevision,
        dependencyKey: input.dependencyKey,
      )..compiled = input.error;
      if (input.context == null) continue;
      final known = _compiledMemo[node.memo]?[node.key];
      known?.pass = pass;
      node.compiled = known?.digest;
    }
    return nodes;
  }

  Future<void> _digest(
    DesktopCatalog catalog,
    Map<String, _Semantics> nodes,
    Set<String> ids,
    int pass,
  ) async {
    final missing = <String>{};
    for (final id in ids) {
      final node = nodes[id];
      if (node == null || node.compiled != null || node.shared.isEmpty)
        continue;
      // The pass over the other catalog may have it by now.
      node.compiled = _compiledMemo[node.memo]?[node.key]?.digest;
      if (node.compiled == null) missing.add(id);
    }
    if (missing.isEmpty) return;
    final digests = _domainIO != null
        ? Map<String, String>.from(
            await _domainIO('digests', {
              'catalog': catalog.data,
              'nodeIds': missing.toList(),
            }),
          )
        : await DesktopProxy._digestsOff(
            domainPath,
            catalog.compileSource,
            missing,
          );
    for (final MapEntry(key: id, value: digest) in digests.entries) {
      final node = nodes[id]!..compiled = digest;
      (_compiledMemo[node.memo] ??= {})[node.key] = _Compiled(digest, pass);
    }
  }

  // Whether the selected server now compiles to another config. A digest
  // leaves display names out, so equal ones need the configs themselves.
  Future<bool> _selectedConfigChanged(
    DesktopCatalog before,
    _Semantics old,
    DesktopCatalog candidate,
    _Semantics node,
  ) async {
    if (old.dependencyKey != node.dependencyKey) return true;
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
    candidate.data['settings'] = {
      ...catalogMap(candidate.data['settings']),
      if (normalized['profileDNSMode'] case final String mode)
        'profileDNSMode': mode,
      if (normalized['useDNSFromJSON'] case final bool useDns)
        'useDNSFromJSON': useDns,
    };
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

  ({CatalogMap? fallback, CatalogMap? latency}) _policyControllerSpecs(
    DesktopCatalog catalog,
    CatalogMap? manifest,
  ) {
    if (manifest == null) return (fallback: null, latency: null);
    final strategies = {
      for (final group in catalogList(manifest['groups'])) group['strategy'],
    };
    final own = catalogList(
      catalogMap(catalog.data['automation'] ?? const {})['targets'],
    );
    // The core refuses a target with any key but its address.
    List<CatalogMap> pages(List<CatalogMap> from) => [
      for (final page in from.take(8)) {'url': page['url']},
    ];
    final targets = pages(own.isNotEmpty ? own : _livenessTargets);
    if (targets.isEmpty) return (fallback: null, latency: null);
    final spec = {
      'targets': targets,
      if (_transferTargets.isNotEmpty) 'transfers': pages(_transferTargets),
    };
    return (
      fallback: strategies.contains('fallback') ? spec : null,
      latency: strategies.contains('url-test') ? spec : null,
    );
  }

  static void _syncManifestManualSelection(
    CatalogMap manifest,
    int groupSlot,
    int memberSlot,
  ) {
    final groups = manifest['groups'];
    if (groups is! List) return;
    for (final item in groups) {
      if (item is Map &&
          item['strategy'] == 'select' &&
          (item['slot'] as num?)?.toInt() == groupSlot) {
        item['selected'] = memberSlot;
        break;
      }
    }
  }

  CatalogMap _manifestWithCurrentManualSelections(
    CatalogMap baseManifest,
    DesktopCatalog catalog,
    Map<String, _PolicyGroupSlotInfo> slotMap,
  ) {
    final next = copyCatalog(baseManifest);
    final groups = next['groups'];
    if (groups is! List) return next;
    final bySlot = {for (final info in slotMap.values) info.slot: info};
    final catalogGroups = {
      for (final g in catalog.policyGroups) g['id']! as String: g,
    };
    final liveSnap =
        _policyGroupsSnapshot != null &&
            _policyGroupsSnapshot!['session'] == _coreSessionId
        ? _policyGroupsSnapshot
        : null;
    final liveActiveBySlot = <int, int>{};
    if (liveSnap != null) {
      for (final item in liveSnap['groups'] as List? ?? const []) {
        if (item is Map && item['slot'] is num && item['active'] is num) {
          final slot = (item['slot']! as num).toInt();
          final active = (item['active']! as num).toInt();
          if (active >= 0) liveActiveBySlot[slot] = active;
        }
      }
    }
    for (final item in groups) {
      if (item is! Map || item['strategy'] != 'select') continue;
      final slot = (item['slot'] as num?)?.toInt();
      if (slot == null) continue;
      final info = bySlot[slot];
      int? chosen = liveActiveBySlot[slot];
      if (chosen == null && info != null) {
        final saved = catalogGroups[info.groupId];
        final savedMemberId = saved?['selectedMemberId'] as String?;
        if (savedMemberId != null) {
          chosen = info.memberSlots[savedMemberId];
        }
      }
      if (chosen != null) {
        item['selected'] = chosen;
      }
    }
    return next;
  }

  static List<CatalogMap> _physicalEndpoints(CatalogMap reply) => [
    for (final endpoint in catalogList(reply['endpoints']))
      if (endpoint['physical'] == true) endpoint,
  ];

  static bool _isPolicyEndpoint(CatalogMap endpoint) =>
      const {'policyFixed', 'policyGroup'}.contains(endpoint['ownerKind']);

  // The settings an endpoint of [node]'s tunnel is reached by: those of the
  // backup whose outbound it is of ([standby]). The address family of a
  // policy's server stands in its config.
  static TunnelSettings _endpointSettings(
    DesktopCatalog catalog,
    CatalogMap node,
    CatalogMap endpoint,
    Map<String, String> standby,
  ) {
    if (_isPolicyEndpoint(endpoint))
      return DesktopProxy._preferring(catalog.settings, 'automatic');
    final backup = standby[endpoint['outboundTag']];
    return DesktopProxy._nodeSettings(
      catalog,
      backup == null ? node : catalog.node(backup),
    );
  }

  static bool _nodeHasActivePolicy(DesktopCatalog catalog, CatalogMap node) {
    final found = catalog.findNodeById(node['id']! as String);
    return found != null &&
        _activeAssignedPolicyId(catalog, found.subscriptionId) != null;
  }

  static String? _activeAssignedPolicyId(DesktopCatalog catalog, String subId) {
    final routeId = catalog.assignments[subId];
    if (routeId is! String) return null;
    final assigned = catalog.routes
        .where((r) => r['id'] == routeId)
        .firstOrNull;
    return assigned != null &&
            assigned['enabled'] == true &&
            assigned['policy'] is Map
        ? routeId
        : null;
  }

  // The slot that the running tunnel has for the member chosen in the group
  // [id] of [catalog], if the tunnel uses that group and it can be chosen in.
  int? _runningMember(DesktopCatalog catalog, Object? id) {
    final group = _runningPolicySlotMap[id];
    if (group == null || group.strategy != 'select') return null;
    return group.memberSlots[catalog.policyGroups
        .where((group) => group['id'] == id)
        .firstOrNull?['selectedMemberId']];
  }

  /// Gives the running group of [selection] the member chosen in [candidate]; null when this tunnel has no such group
  /// or member.
  Future<({int group, int member, CatalogMap? undo})?> _switchPolicyMember(
    DesktopCatalog before,
    DesktopCatalog candidate,
    CatalogMap selection,
  ) async {
    final id = selection['id']! as String;
    final group = _runningPolicySlotMap[id];
    final member = _runningMember(candidate, id),
        previous = _runningMember(before, id);
    if (group == null || member == null) {
      if (selection['expectedGroupGeneration'] == null) return null;
      throw desktopError('policy_revision_conflict');
    }
    final request = {
      ...await _policyGroupGuards(
        id,
        revision: selection['expectedLiveRevision'] as int?,
        generation: selection['expectedGroupGeneration'] as int?,
      ),
      'requestId': selection['requestId'] ?? desktopID(),
      'member': member,
    };
    final status = await _selectPolicyMemberLive(request);
    return (
      group: group.slot,
      member: member,
      undo: previous == null
          ? null
          : {
              ...request,
              'expectedGroupGeneration': catalogList(
                status['groups'],
              )[group.slot]['generation'],
              'requestId': desktopID(),
              'member': previous,
            },
    );
  }

  static bool _policyMembershipMatchesCatalog(
    _PolicyRepairState repair,
    DesktopCatalog catalog,
  ) {
    final groupsById = {
      for (final g in catalog.policyGroups) g['id']! as String: g,
    };
    for (final entry in repair.seed.slotMap.entries) {
      final current = groupsById[entry.key];
      if (current == null) return false;
      final currentMembers = catalogList(current['members']);
      if (currentMembers.length != entry.value.memberBySlot.length) {
        return false;
      }
      for (var i = 0; i < currentMembers.length; i++) {
        final member = currentMembers[i];
        if (entry.value.memberBySlot[i] != member['id']) return false;
        final server = member['server'];
        if (server is! Map || entry.value.memberNodes[i] != server['nodeId']) {
          return false;
        }
      }
    }
    return true;
  }

  static Map<String, _PolicyGroupSlotInfo> _extractPolicySlotMap(
    DesktopCatalog catalog,
    CatalogMap reply,
  ) {
    if (reply['policyManifest'] is! Map) return const {};
    final groupSlots = List<String>.from(
      reply['policyGroupSlots'] as List? ?? const [],
    );
    final groupById = {
      for (final g in catalog.policyGroups)
        g['id']! as String: g,
    };
    final slotMap = <String, _PolicyGroupSlotInfo>{};
    for (var slot = 0; slot < groupSlots.length; slot++) {
      final gid = groupSlots[slot];
      final installed = groupById[gid];
      if (installed == null) continue;
      final group = PolicyGroup.fromMap(installed);
      final memberSlots = <String, int>{};
      final memberBySlot = <int, String>{};
      final memberNodes = <int, String>{};
      for (var m = 0; m < group.members.length; m++) {
        final member = group.members[m];
        memberSlots[member.id] = m;
        memberBySlot[m] = member.id;
        memberNodes[m] = member.server.nodeId;
      }
      slotMap[gid] = (
        installed: installed,
        groupId: gid,
        slot: slot,
        strategy: group.strategy,
        memberSlots: memberSlots,
        memberBySlot: memberBySlot,
        memberNodes: memberNodes,
      );
    }
    return slotMap;
  }

  Future<String> _compile(DesktopCatalog catalog, CatalogMap node) async =>
      (await _compileTunnel(catalog, node)).raw;

  // A tunnel's config: with [backups] behind the server, and what the
  // compiler made of them. A [probe]'s goes to the server past every rule.
  Future<_CompiledTunnel> _compileTunnel(
    DesktopCatalog catalog,
    CatalogMap node, [
    List<String> backups = const [],
    bool probe = false,
  ]) async {
    final reply = _domainIO != null
        ? await _domainIO(backups.isEmpty ? 'compileProfile' : 'compileTunnel', {
            'nodeId': node['id']! as String,
            if (backups.isNotEmpty) 'backups': backups,
            if (probe) 'probe': true,
            'catalog': catalog.data,
          })
        : await DesktopProxy._compileTunnelOff(
            domainPath,
            catalog.compileSource,
            node['id']! as String,
            backups,
            probe,
          );
    if (_domainIO != null && _nodeHasActivePolicy(catalog, node)) {
      assertPolicyVersion(reply);
    }
    return (
      raw: reply['configUtf8']! as String,
      failover: reply['failover'],
      policyManifest: reply['policyManifest'] is Map
          ? catalogMap(reply['policyManifest'])
          : null,
      policySlotMap: _extractPolicySlotMap(catalog, reply),
      serverUse: reply['serverUse'] as String?,
    );
  }
}
