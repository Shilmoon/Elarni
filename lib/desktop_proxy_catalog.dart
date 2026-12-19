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
  }) {
    final layout = reload ? _coreLayout : null;
    return _prepare(
      catalog,
      catalog.node(layout?.server ?? catalog.selected!),
      reload: reload,
      backups: layout?.backups ?? _coreBackups(catalog),
      stageAddresses: stageAddresses,
      automatic: automatic,
    );
  }

  // reload prepares a configuration for the running tunnel to take as it is:
  // with the login and the server addresses the tunnel started with, since
  // another login or address would differ from it in more than routing rules.
  // [stageAddresses] defers cache publication until a live restore succeeds.
  // [automatic] is a start no user asked for.
  Future<_Prepared> _prepare(
    DesktopCatalog catalog,
    CatalogMap node, {
    bool reload = false,
    List<String> backups = const [],
    int? manualProbe,
    void Function(void Function())? stageAddresses,
    bool automatic = false,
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
          reload && _vpnLogin != null
          ? _vpnLogin
          : {'username': token(), 'password': token()};
    }
    final compiled = await _compileTunnel(catalog, node, backups);
    final raw = compiled.raw;
    final config = catalogMap(jsonDecode(raw));
    final compiledManifest = compiled.policyManifest;
    final endpointsReply = await _domainOffCall('profileEndpoints', {
      if (compiledManifest != null) ...{
        'configUtf8': raw,
        'policyManifest': compiledManifest,
        if (compiled.failover != null) 'failover': compiled.failover,
      } else
        'config': config,
    });
    final endpoints = catalogList(endpointsReply['endpoints']);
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

    final slotByNumber = {
      for (final info in compiled.policySlotMap.values) info.slot: info,
    };
    final fixedNodeByTag = _ProxyCatalog._policyFixedNodeByTag(
      catalog,
      node,
      config,
    );
    final policyServerTagRe = RegExp(r'^elarni\d*-policy-s(\d+)$');
    String? policyNodeIdForEndpoint(CatalogMap endpoint) {
      if (endpoint['memberSlots'] case final List members
          when members.isNotEmpty) {
        for (final item in members) {
          if (item is Map) {
            final gSlot = (item['group'] as num?)?.toInt();
            final mSlot = (item['member'] as num?)?.toInt();
            final found = gSlot == null || mSlot == null
                ? null
                : slotByNumber[gSlot]?.memberNodes[mSlot];
            if (found != null) return found;
          }
        }
      }
      final tag =
          endpoint['outboundTag'] as String? ??
          _ProxyProbes._endpointOutbound(outbounds, endpoint) as String?;
      if (tag != null) {
        if (fixedNodeByTag[tag] case final fixedNodeId?) return fixedNodeId;
        if (policyServerTagRe.firstMatch(tag) case final match?) {
          final slot = int.tryParse(match.group(1)!);
          if (slot != null) return compiled.policyServerNodes[slot];
        }
      }
      return null;
    }

    bool isPolicyEndpoint(CatalogMap endpoint) {
      final kind = endpoint['ownerKind'] as String?;
      return kind == 'policyFixed' || kind == 'policyGroup';
    }

    bool isOptionalEndpoint(CatalogMap endpoint) {
      if (backup(endpoint) != null) return true;
      final kind = endpoint['ownerKind'] as String?;
      return kind == 'policyFixed' ||
          kind == 'policyGroup' ||
          kind == 'recovery' ||
          kind == 'perApp';
    }

    final resolved = <String, Object?>{}, unavailable = <String>[];
    // The servers with an endpoint that cannot have an address on any
    // network: its name blocked by the hosts it is found under, those hosts
    // unreadable, or its own addresses none the settings take. Only a lookup
    // that failed may answer on the next try.
    final structural = <String>{};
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
    final endpointNodeIds = <String, String?>{};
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
      optional: isOptionalEndpoint,
      manualProbe: manualProbe,
    );
    // A backup's or policy target's endpoint is optional, and reached as that
    // server's own settings say: the address family chosen for the primary
    // server says nothing of this one.
    Future<void> resolve(CatalogMap endpoint) async {
      final ownerBackup = backup(endpoint);
      final policyEp = isPolicyEndpoint(endpoint);
      final ownerPolicy = policyEp ? policyNodeIdForEndpoint(endpoint) : null;
      final optional = isOptionalEndpoint(endpoint);
      final path = endpoint['addressPath']! as String;
      final server = ownerBackup ?? node['id']! as String;
      endpointMeta[path] = endpoint;
      final ownerNodeId = ownerBackup ?? ownerPolicy;
      endpointNodeIds[path] = ownerNodeId;
      if (failedMappings.contains(path)) {
        unavailable.add(path);
        if (!policyEp) {
          structural.add(server);
          nonPolicyUnavailable.add(path);
        } else {
          unresolvedPolicyPaths.add(path);
        }
        return;
      }
      if (mappings[path]?['blocked'] == true) {
        unavailable.add(path);
        if (!policyEp) {
          structural.add(server);
          nonPolicyUnavailable.add(path);
        } else {
          staticUnavailable.add(path);
        }
        return;
      }
      // The endpoint as a whole, not only its host: its own address hints
      // and mapping choose among the host's addresses.
      final key = jsonEncode([
        {...endpoint}..remove('addressPath'),
        mappings[path],
      ]);
      final targetSettings = _ProxyCatalog._resolveEndpointSettings(
        catalog,
        node,
        endpoint,
        ownerNodeId,
      );
      try {
        addresses[key] = resolved[path] =
            (reload ? addresses[key] : null) ??
            (await _endpointAddresses(
              endpoint,
              targetSettings,
              mapping: mappings[path],
              optional: optional || keepGuard,
              manualProbe: manualProbe,
              names: names,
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
        if (!policyEp) {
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
            structural.add(server);
        } else {
          unresolvedPolicyPaths.add(path);
        }
      }
    }

    // Optional endpoints (backups and policy members) are looked up together
    // beside the primary server's own so one slow resolver does not serialize
    // startup.
    final beside = Future.wait([
      for (final endpoint in physical)
        if (isOptionalEndpoint(endpoint)) resolve(endpoint),
    ]);
    try {
      for (final endpoint in physical.where((e) => !isOptionalEndpoint(e))) {
        await resolve(endpoint);
      }
    } finally {
      await beside;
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
        } else ...{
          'config': config,
          'failover': ?kept,
        },
        'resolved': resolved,
        'unavailable': unavailable,
        'pin': catalog.settings.resolveServer,
        'pinHosts': {
          for (final endpoint in physical)
            if (mappings.containsKey(endpoint['addressPath'])) endpoint['host'],
        }.toList(),
      });
    } on PlatformException catch (error) {
      // Without the servers that did not resolve, nothing is left to connect
      // through; that is a failed connection, which failover moves on from.
      if (unavailable.isEmpty || error.code != 'invalid_routing') rethrow;
      throw desktopError('connection_failed');
    }
    if (prepared['readiness'] case final Map readiness
        when readiness['defaultReady'] == false) {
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
    } else if (prepared['config'] case final Map cfg) {
      preparedConfigMap = catalogMap(cfg);
      preparedConfigUtf8 = jsonEncode(preparedConfigMap);
    } else {
      preparedConfigMap = const {};
      preparedConfigUtf8 = jsonEncode(prepared['config']);
    }
    // Recheck post-TUN-DNS budgets before touching a running tunnel or
    // starting an elevated helper.
    if (catalog.settings.xrayTunEnabled &&
        preparedManifest != null &&
        manualProbe == null) {
      await _recheckPostTunBudget(preparedConfigUtf8, preparedConfigMap);
    }
    // The tunnel closes a server an app is routed through that did not
    // resolve: that app has no network, the others connect as before.
    if (perAppOnlyEndpoint(config, unavailable))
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
      if (names != null) _hostAddresses.addAll(names);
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
    final preparedOutbounds =
        preparedConfigMap['outbounds'] as List? ?? const [];
    final primaryTag = preparedOutbounds.isNotEmpty &&
            preparedOutbounds.first is Map &&
            (preparedOutbounds.first as Map)['tag'] is String
        ? (preparedOutbounds.first as Map)['tag']! as String
        : null;
    String? neutralTag = preparedManifest?['blockTag'] as String?;
    if (neutralTag == null) {
      for (final item in preparedOutbounds) {
        if (item is Map &&
            item['tag'] is String &&
            const {'blackhole', 'freedom'}.contains(item['protocol'])) {
          neutralTag = item['tag']! as String;
          break;
        }
      }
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
            endpointNodeIds: endpointNodeIds,
            slotMap: compiled.policySlotMap,
            serverNodes: compiled.policyServerNodes,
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
      policyServerNodes: compiled.policyServerNodes,
      primaryTag: primaryTag,
      neutralTag: neutralTag,
      repairSeed: repairSeed,
    );
  }

  Future<void> _recheckPostTunBudget(
    String preparedConfigUtf8,
    CatalogMap preparedConfigMap,
  ) async {
    final reply = await _domainOffCall('routingPolicyBudget', {
      'policyVersion': routingPolicyVersion,
      'deviceClass': 'desktop',
      'policyActive': true,
      'baseConfig': {'kind': 'jsonString', 'text': preparedConfigUtf8},
      'helpers': DesktopCatalog.desktopTunBudgetHelpers(
        preparedConfigMap,
        linux: _linux,
      ),
    });
    assertPolicyVersion(reply);
    if (reply['admitted'] != true) {
      throw desktopError(
        reply['code'] as String? ?? 'policy_budget_exceeded',
      );
    }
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
    String? selectGroupId,
    String? selectSession,
    int? selectExpectedLiveRevision,
    int? selectExpectedGroupGeneration,
    String? selectRequestId,
  }) async {
    if (_operation != null || {'connecting', 'disconnecting'}.contains(_state))
      throw desktopError('busy');
    final done = _operation = Completer<void>();
    var generation = _generation;
    final before = _catalog!, candidate = _catalog!.copy();
    final previousState = _state;
    final wasConnected = previousState == 'connected';
    var checkpoint = false, runtimeChanged = false;
    ({
      String session,
      int revision,
      int groupSlot,
      int newMemberSlot,
      int? previousMemberSlot,
      int appliedGeneration,
    })? livePolicySwitch;
    try {
      before.checkExpectedRevision(expectedRevision);
      generation = await _interruptManualProbes();
      _checkGeneration(generation);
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
          String? activeAssignedPolicyId(DesktopCatalog cat, String subId) {
            final rid = cat.assignments[subId];
            if (rid is! String) return null;
            final assigned = cat.routes
                .where((r) => r['id'] == rid)
                .firstOrNull;
            return assigned != null &&
                    assigned['enabled'] == true &&
                    assigned['policy'] is Map
                ? rid
                : null;
          }

          final candidateSubIds = {
            for (final s in candidate.sources) s['id'],
          };
          for (final s in before.sources) {
            final subId = s['id'] as String?;
            final beforePid = subId == null
                ? null
                : activeAssignedPolicyId(before, subId);
            if (subId != null &&
                candidateSubIds.contains(subId) &&
                beforePid != null &&
                activeAssignedPolicyId(candidate, subId) != beforePid) {
              throw desktopError('policy_revision_conflict');
            }
          }
          if (before.selected case final String beforeSelectedId) {
            final beforeNode = before.findNodeById(beforeSelectedId);
            final beforePid = beforeNode == null
                ? null
                : activeAssignedPolicyId(before, beforeNode.subscriptionId);
            if (beforePid != null) {
              final candSelectedId = candidate.selected;
              final candNode = candSelectedId == null
                  ? null
                  : candidate.findNodeById(candSelectedId);
              if (candNode != null &&
                  activeAssignedPolicyId(candidate, candNode.subscriptionId) !=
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
                old.dependencyKey != node.dependencyKey ||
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
      if (candidate.isV2 && candidate.revision == before.revision) {
        candidate.bumpRevision();
      }
      // Write a crash-safe refresh/mutation journal while keeping committed
      // intact so a failure between writes leaves prior state recoverable.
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
      // Live manual policy group switch: apply directly via idempotent
      // selectPolicyMember IPC without reloading or restarting the tunnel,
      // reconcile ambiguous transport/timeout outcomes via requestId replay and
      // live snapshot reads, and compensate or restart on persistence failure.
      final hasLiveSelectGuards =
          selectSession != null ||
          selectExpectedLiveRevision != null ||
          selectExpectedGroupGeneration != null;
      if (journalKind == 'selectPolicyMember' &&
          hasLiveSelectGuards &&
          (!wasConnected ||
              _coreSessionId == null ||
              _runningPolicyManifest == null ||
              (selectSession != null && selectSession != _coreSessionId))) {
        throw desktopError('policy_session_changed');
      }
      if (journalKind == 'selectPolicyMember' &&
          wasConnected &&
          !forceRestart &&
          verifyRuntime == null &&
          _runningPolicyManifest != null &&
          _coreSessionId != null) {
        final switched = _findLiveManualPolicySwitch(before, candidate);
        if (switched == null && hasLiveSelectGuards) {
          final session = _coreSessionId!;
          final snap = await _readPolicyGroupsLive();
          _policyGroupsSnapshot = snap;
          if (_state != 'connected' ||
              _coreSessionId != session ||
              snap['session'] != session) {
            throw desktopError('policy_session_changed');
          }
          final rev =
              (snap['revision'] as num?)?.toInt() ??
              (_runningPolicyManifest?['revision'] as num?)?.toInt() ??
              0;
          if (selectExpectedLiveRevision != null &&
              selectExpectedLiveRevision != rev) {
            throw desktopError('policy_revision_conflict');
          }
          if (selectExpectedGroupGeneration != null) {
            final groupSlot = selectGroupId == null
                ? null
                : _runningPolicySlotMap[selectGroupId]?.slot;
            final liveGroup = groupSlot == null
                ? null
                : catalogList(snap['groups'])
                      .where((g) => (g['slot'] as num?)?.toInt() == groupSlot)
                      .firstOrNull;
            final liveGen = (liveGroup?['generation'] as num?)?.toInt() ?? -1;
            if (liveGroup == null || selectExpectedGroupGeneration != liveGen) {
              throw desktopError('policy_revision_conflict');
            }
          }
          result['live'] = _translatePolicyGroupsSnapshot(snap);
        }
        if (switched != null) {
          final session = _coreSessionId!;
          var snap = _policyGroupsSnapshot;
          if (snap == null || snap['session'] != session) {
            snap = await _readPolicyGroupsLive();
            _policyGroupsSnapshot = snap;
          }
          var rev =
              (snap['revision'] as num?)?.toInt() ??
              (_runningPolicyManifest?['revision'] as num?)?.toInt() ??
              0;
          if (selectExpectedLiveRevision != null &&
              selectExpectedLiveRevision != rev) {
            throw desktopError('policy_revision_conflict');
          }
          var liveGroup = catalogList(snap['groups'])
              .where((g) => (g['slot'] as num?)?.toInt() == switched.groupSlot)
              .firstOrNull;
          if (liveGroup == null && selectExpectedGroupGeneration != null) {
            throw desktopError('policy_revision_conflict');
          }
          if (liveGroup != null) {
            var expectedGroupGen =
                (liveGroup['generation'] as num?)?.toInt() ?? 0;
            if (selectExpectedGroupGeneration != null &&
                selectExpectedGroupGeneration != expectedGroupGen) {
              snap = await _readPolicyGroupsLive();
              _policyGroupsSnapshot = snap;
              if (_state != 'connected' ||
                  _coreSessionId != session ||
                  snap['session'] != session) {
                throw desktopError('policy_session_changed');
              }
              rev =
                  (snap['revision'] as num?)?.toInt() ??
                  (_runningPolicyManifest?['revision'] as num?)?.toInt() ??
                  0;
              if (selectExpectedLiveRevision != null &&
                  selectExpectedLiveRevision != rev) {
                throw desktopError('policy_revision_conflict');
              }
              liveGroup = catalogList(snap['groups'])
                  .where(
                    (g) => (g['slot'] as num?)?.toInt() == switched.groupSlot,
                  )
                  .firstOrNull;
              expectedGroupGen =
                  (liveGroup?['generation'] as num?)?.toInt() ?? -1;
              if (liveGroup == null ||
                  selectExpectedGroupGeneration != expectedGroupGen) {
                throw desktopError('policy_revision_conflict');
              }
            }
            final wireGroupGen =
                selectExpectedGroupGeneration ?? expectedGroupGen;
            final requestId = selectRequestId != null && selectRequestId.isNotEmpty
                ? selectRequestId
                : desktopID();
            CatalogMap? applied;
            PlatformException? lastError;
            var ambiguous = false;
            for (var attempt = 0; attempt < 2; attempt++) {
              try {
                applied = await _selectPolicyMemberLive(
                  session: session,
                  revision: rev,
                  expectedGroupGeneration: wireGroupGen,
                  requestId: requestId,
                  groupSlot: switched.groupSlot,
                  memberSlot: switched.newMemberSlot,
                );
                break;
              } on PlatformException catch (error) {
                lastError = error;
                final retryable =
                    _state == 'connected' &&
                    _coreSessionId == session &&
                    error.code == 'operation_failed';
                if (attempt == 0 && retryable) {
                  ambiguous = true;
                  continue;
                }
                if (ambiguous &&
                    _state == 'connected' &&
                    _coreSessionId == session &&
                    (error.code == 'operation_failed' ||
                        error.code == 'policy_revision_conflict')) {
                  break;
                }
                rethrow;
              }
            }
            if (applied == null && ambiguous) {
              if (_state == 'connected' && _coreSessionId == session) {
                try {
                  final liveSnap = await _readPolicyGroupsLive();
                  _policyGroupsSnapshot = liveSnap;
                  final reconciledGroup = catalogList(liveSnap['groups'])
                      .where(
                        (g) =>
                            (g['slot'] as num?)?.toInt() == switched.groupSlot,
                      )
                      .firstOrNull;
                  final liveActive =
                      (reconciledGroup?['active'] as num?)?.toInt();
                  final liveGen =
                      (reconciledGroup?['generation'] as num?)?.toInt() ?? -1;
                  if (liveSnap['session'] == session &&
                      reconciledGroup != null &&
                      liveActive == switched.newMemberSlot &&
                      liveGen >= expectedGroupGen) {
                    applied = liveSnap;
                  } else if (liveSnap['session'] == session &&
                      reconciledGroup != null &&
                      liveGen == expectedGroupGen &&
                      liveActive != switched.newMemberSlot) {
                    throw lastError ?? desktopError('operation_failed');
                  } else {
                    runtimeChanged = true;
                    throw lastError ?? desktopError('operation_failed');
                  }
                } on PlatformException catch (error) {
                  if (identical(error, lastError)) rethrow;
                  runtimeChanged = true;
                  throw lastError ?? error;
                } on Object {
                  runtimeChanged = true;
                  throw lastError ?? desktopError('operation_failed');
                }
              } else {
                throw lastError ?? desktopError('policy_session_changed');
              }
            }
            if (applied != null) {
              _policyGroupsSnapshot = applied;
              result['live'] = _translatePolicyGroupsSnapshot(applied);
              final appliedGroup = catalogList(applied['groups'])
                  .where(
                    (g) => (g['slot'] as num?)?.toInt() == switched.groupSlot,
                  )
                  .firstOrNull;
              final appliedGen =
                  (appliedGroup?['generation'] as num?)?.toInt() ??
                  expectedGroupGen;
              livePolicySwitch = (
                session: session,
                revision: (applied['revision'] as num?)?.toInt() ?? rev,
                groupSlot: switched.groupSlot,
                newMemberSlot: switched.newMemberSlot,
                previousMemberSlot: switched.previousMemberSlot,
                appliedGeneration: appliedGen,
              );
              restart = false;
            }
          }
        }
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
        for (;;) {
          if (candidate.selected != null) await beforeAttempt?.call(candidate);
          try {
            if (candidate.selected != null &&
                _ProxyRuntime._missingGeofiles(candidate) != null) {
              throw desktopError('assets_missing');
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
      await _save({'version': 1, 'committed': candidate.data});
      _checkGeneration(generation);
      _catalog = candidate;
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
          livePolicySwitch.groupSlot,
          livePolicySwitch.newMemberSlot,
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
      return _currentResult(result, candidate);
    } on Object catch (error) {
      // If a live manual selection succeeded in the core before ANY failure or
      // cancellation (including sleep invalidating generation during replay or
      // a catalog save failure), compensate back to the prior member ONLY if it
      // is selectable and groupGeneration still matches; otherwise mark the
      // runtime changed so rollback stops the unauthorized live choice.
      if (livePolicySwitch case final sw?) {
        var compensated = false;
        if (sw.previousMemberSlot != null) {
          try {
            final restored = await _selectPolicyMemberLive(
              session: sw.session,
              revision: sw.revision,
              expectedGroupGeneration: sw.appliedGeneration,
              requestId: desktopID(),
              groupSlot: sw.groupSlot,
              memberSlot: sw.previousMemberSlot!,
            );
            _policyGroupsSnapshot = restored;
            final restoredGroup = catalogList(restored['groups'])
                .where((g) => (g['slot'] as num?)?.toInt() == sw.groupSlot)
                .firstOrNull;
            final activeAfter = (restoredGroup?['active'] as num?)?.toInt();
            compensated = activeAfter == sw.previousMemberSlot;
          } on Object {
            compensated = false;
          }
        }
        if (!compensated) {
          runtimeChanged = true;
        }
      }
      if (checkpoint) {
        try {
          // The restore below starts the old tunnel again; a cancelled change
          // is followed by the plain stop of whatever cancelled it.
          if (runtimeChanged) await _stopProcess(hold: true);
          await _save({'version': 1, 'committed': before.data});
        } on Object {
          _storageLost = true;
          _state = 'failed';
          throw desktopError('rollback_failed');
        }
        // The saved catalog is restored, so a failed or cancelled restart leaves
        // only the runtime down; Disconnect and Repair must keep working.
        try {
          if (runtimeChanged &&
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
        dependencyKey: input.dependencyKey,
      )..compiled = input.error;
      if (input.context == null) continue;
      final memoShared = node.dependencyKey.isEmpty
          ? node.shared
          : '${node.shared}\n${node.dependencyKey}';
      final known = (_compiledMemo[memoShared] ??= {})[node.key];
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
              policyGroupImportVersion: catalog.policyGroupImportVersion,
              releaseCheckpoint: catalog.releaseCheckpoint,
            );
      for (final MapEntry(key: id, value: digest) in digests.entries) {
        final node = nodes[id]!..compiled = digest;
        final memoShared = node.dependencyKey.isEmpty
            ? node.shared
            : '${node.shared}\n${node.dependencyKey}';
        (_compiledMemo[memoShared] ??= {})[node.key] = _Compiled(digest, pass);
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

  ({CatalogMap? fallback, CatalogMap? latency}) _policyControllerSpecs(
    DesktopCatalog catalog,
    CatalogMap? manifest,
  ) {
    if (manifest == null) return (fallback: null, latency: null);
    final manifestGroups = catalogList(manifest['groups']);
    final hasFallback = manifestGroups.any((g) => g['strategy'] == 'fallback');
    final hasLatency = manifestGroups.any((g) => g['strategy'] == 'url-test');
    final autoTargets = catalogList(
      catalogMap(catalog.data['automation'] ?? const {})['targets'],
    );
    final probeTargets = autoTargets.isNotEmpty
        ? autoTargets
        : _livenessTargets;
    return (
      fallback: hasFallback && probeTargets.isNotEmpty
          ? {
              'targets': probeTargets,
              if (_transferTargets.isNotEmpty) 'transfers': _transferTargets,
            }
          : null,
      latency: hasLatency && probeTargets.isNotEmpty
          ? {
              'targets': probeTargets,
              if (_transferTargets.isNotEmpty) 'transfers': _transferTargets,
            }
          : null,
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

  static final _policyFixedRuleTagRe = RegExp(
    r'^elarni-policy-fixed-rule-(\d+)-',
  );

  // Maps compiled fixed-server outbound tags (e.g. `elarni-policy-fixed-<hash>`)
  // back to their catalog node IDs using the compiler's `elarni-policy-fixed-rule-<idx>-*`
  // rule tags and the assigned routing profile's logical policy rules.
  static Map<String, String> _policyFixedNodeByTag(
    DesktopCatalog catalog,
    CatalogMap primaryNode,
    CatalogMap config,
  ) {
    final found = catalog.findNodeById(primaryNode['id']! as String);
    final routeId = found == null
        ? null
        : catalog.assignments[found.subscriptionId] as String?;
    final route = routeId == null
        ? null
        : catalog.routes.where((r) => r['id'] == routeId).firstOrNull;
    if (route == null || route['enabled'] != true || route['policy'] is! Map) {
      return const {};
    }
    final policy = RoutingPolicy.fromMap(catalogMap(route['policy']));
    final routing = config['routing'];
    final rules = routing is Map ? routing['rules'] : null;
    if (rules is! List) return const {};
    final map = <String, String>{};
    for (final item in rules) {
      if (item is! Map) continue;
      final ruleTag = item['ruleTag'];
      final outboundTag = item['outboundTag'];
      if (ruleTag is! String || outboundTag is! String || outboundTag.isEmpty) {
        continue;
      }
      final match = _policyFixedRuleTagRe.firstMatch(ruleTag);
      if (match == null) continue;
      final idx = int.tryParse(match.group(1)!);
      if (idx == null || idx < 0 || idx >= policy.rules.length) continue;
      final target = policy.rules[idx].target;
      if (target != null && target.kind == 'server' && target.server != null) {
        map[outboundTag] = target.server!.nodeId;
      }
    }
    return map;
  }

  // Resolves the effective IP-preference settings for one physical endpoint
  // without letting a fixed policy target or policy group member inherit the
  // primary server's per-profile IP family override.
  static TunnelSettings _resolveEndpointSettings(
    DesktopCatalog catalog,
    CatalogMap primaryNode,
    CatalogMap endpoint,
    String? ownerNodeId,
  ) {
    final ownerKind = endpoint['ownerKind'] as String?;
    final isPolicy = ownerKind == 'policyFixed' || ownerKind == 'policyGroup';
    if (ownerNodeId != null && catalog.findNodeById(ownerNodeId) != null) {
      final targetNode = catalog.node(ownerNodeId);
      if (targetNode['ipPreference'] is String || !isPolicy) {
        return DesktopProxy._nodeSettings(catalog, targetNode);
      }
      final strategy = (endpoint['domainStrategy'] as String? ?? '').trim();
      if (strategy.isNotEmpty) {
        return catalog.settings.copyWith(
          preferredIP: 'automatic',
          profilePreferredIP: 'automatic',
        );
      }
      return DesktopProxy._nodeSettings(catalog, targetNode);
    }
    if (isPolicy) {
      final strategy = (endpoint['domainStrategy'] as String? ?? '').trim();
      if (strategy.isNotEmpty) {
        return catalog.settings.copyWith(
          preferredIP: 'automatic',
          profilePreferredIP: 'automatic',
        );
      }
      return catalog.settings.copyWith(profilePreferredIP: 'inherit');
    }
    return DesktopProxy._nodeSettings(catalog, primaryNode);
  }

  static bool _nodeHasActivePolicy(DesktopCatalog catalog, CatalogMap node) {
    final found = catalog.findNodeById(node['id']! as String);
    if (found == null) return false;
    final routeId = catalog.assignments[found.subscriptionId];
    if (routeId is! String) return false;
    final assigned = catalog.routes
        .where((r) => r['id'] == routeId)
        .firstOrNull;
    return assigned != null &&
        assigned['enabled'] == true &&
        assigned['policy'] is Map;
  }

  ({int groupSlot, int newMemberSlot, int? previousMemberSlot})?
  _findLiveManualPolicySwitch(
    DesktopCatalog before,
    DesktopCatalog candidate,
  ) {
    final beforeGroups = {
      for (final g in before.policyGroups) g['id']! as String: g,
    };
    String? changedGroupId;
    String? newMemberId;
    String? previousMemberId;
    for (final g in candidate.policyGroups) {
      final id = g['id']! as String;
      final prev = beforeGroups[id];
      if (prev == null) return null;
      if (g['selectedMemberId'] == prev['selectedMemberId']) continue;
      if (changedGroupId != null) return null;
      changedGroupId = id;
      newMemberId = g['selectedMemberId'] as String?;
      previousMemberId = prev['selectedMemberId'] as String?;
    }
    if (changedGroupId == null || newMemberId == null) return null;
    final info = _runningPolicySlotMap[changedGroupId];
    if (info == null || info.strategy != 'select') return null;
    final newSlot = info.memberSlots[newMemberId];
    if (newSlot == null) return null;
    final prevSlot = previousMemberId == null
        ? null
        : info.memberSlots[previousMemberId];
    return (
      groupSlot: info.slot,
      newMemberSlot: newSlot,
      previousMemberSlot: prevSlot,
    );
  }

  static bool _policyMembershipMatchesCatalog(
    _PolicyRepairState repair,
    DesktopCatalog catalog,
  ) {
    final groupsById = {
      for (final g in catalog.policyGroups) g['id']! as String: g,
    };
    for (final entry in repair.slotMap.entries) {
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

  static ({
    Map<String, _PolicyGroupSlotInfo> slotMap,
    Map<int, String> serverNodes,
  })
  _extractPolicySlotMap(
    DesktopCatalog catalog,
    CatalogMap node,
    CatalogMap reply,
  ) {
    final manifest = reply['policyManifest'];
    if (manifest is! Map) {
      return (slotMap: const {}, serverNodes: const {});
    }
    var groupSlots = List<String>.from(
      reply['policyGroupSlots'] as List? ?? const [],
    );
    var serverSlots = [
      for (final item in catalogList(reply['policyServerSlots']))
        ServerRef.fromMap(item),
    ];
    if (groupSlots.isEmpty && serverSlots.isEmpty) {
      final found = catalog.findNodeById(node['id']! as String);
      final routeId = found == null
          ? null
          : catalog.assignments[found.subscriptionId] as String?;
      final route = routeId == null
          ? null
          : catalog.routes.where((r) => r['id'] == routeId).firstOrNull;
      if (route != null && route['enabled'] == true && route['policy'] is Map) {
        final policy = RoutingPolicy.fromMap(catalogMap(route['policy']));
        final groupById = {
          for (final g in catalog.policyGroups)
            g['id']! as String: PolicyGroup.fromMap(g),
        };
        final seenServer = <ServerRef>{};
        final seenGroup = <String>{};
        void internServer(ServerRef ref) {
          if (seenServer.add(ref)) serverSlots.add(ref);
        }

        void internGroup(String gid) {
          if (!seenGroup.add(gid)) return;
          groupSlots.add(gid);
          final g = groupById[gid];
          if (g != null) {
            for (final m in g.members) {
              internServer(m.server);
            }
          }
        }

        for (final rule in policy.rules) {
          final target = rule.target;
          if (target == null) continue;
          if (target.kind == 'server' && target.server != null) {
            internServer(target.server!);
          } else if (target.kind == 'group' && target.groupId != null) {
            internGroup(target.groupId!);
          }
        }
      }
    }
    final groupById = {
      for (final g in catalog.policyGroups)
        g['id']! as String: PolicyGroup.fromMap(g),
    };
    final slotMap = <String, _PolicyGroupSlotInfo>{};
    for (var slot = 0; slot < groupSlots.length; slot++) {
      final gid = groupSlots[slot];
      final group = groupById[gid];
      if (group == null) continue;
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
        groupId: gid,
        slot: slot,
        strategy: group.strategy,
        memberSlots: memberSlots,
        memberBySlot: memberBySlot,
        memberNodes: memberNodes,
      );
    }
    final serverNodes = <int, String>{
      for (var s = 0; s < serverSlots.length; s++) s: serverSlots[s].nodeId,
    };
    return (slotMap: slotMap, serverNodes: serverNodes);
  }

  Future<String> _compile(DesktopCatalog catalog, CatalogMap node) async =>
      (await _compileFull(catalog, node)).raw;

  Future<_CompiledTunnel> _compileFull(
    DesktopCatalog catalog,
    CatalogMap node,
  ) async {
    final CatalogMap reply;
    if (_domainIO case final io?) {
      reply = await io('compileProfile', {
        'nodeId': node['id']! as String,
        'catalog': catalog.data,
      });
      if (_nodeHasActivePolicy(catalog, node)) {
        assertPolicyVersion(reply);
      }
    } else {
      reply = await DesktopProxy._compileOff(
        domainPath,
        catalog.data,
        node['id']! as String,
        portableDefaults: catalog.portableDefaults,
        policyGroupImportVersion: catalog.policyGroupImportVersion,
        releaseCheckpoint: catalog.releaseCheckpoint,
      );
    }
    final slots = _extractPolicySlotMap(catalog, node, reply);
    return (
      raw: reply['configUtf8']! as String,
      failover: reply['failover'],
      policyManifest: reply['policyManifest'] is Map
          ? catalogMap(reply['policyManifest'])
          : null,
      policySlotMap: slots.slotMap,
      policyServerNodes: slots.serverNodes,
      budget: reply['budget'] is Map ? catalogMap(reply['budget']) : null,
    );
  }

  // A tunnel's config: with [backups] behind the server, and what the
  // compiler made of them.
  Future<_CompiledTunnel> _compileTunnel(
    DesktopCatalog catalog,
    CatalogMap node,
    List<String> backups,
  ) async {
    if (backups.isEmpty) return _compileFull(catalog, node);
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
            policyGroupImportVersion: catalog.policyGroupImportVersion,
            releaseCheckpoint: catalog.releaseCheckpoint,
          );
    if (_domainIO != null && _nodeHasActivePolicy(catalog, node)) {
      assertPolicyVersion(reply);
    }
    final slots = _extractPolicySlotMap(catalog, node, reply);
    return (
      raw: reply['configUtf8']! as String,
      failover: reply['failover'],
      policyManifest: reply['policyManifest'] is Map
          ? catalogMap(reply['policyManifest'])
          : null,
      policySlotMap: slots.slotMap,
      policyServerNodes: slots.serverNodes,
      budget: reply['budget'] is Map ? catalogMap(reply['budget']) : null,
    );
  }
}
