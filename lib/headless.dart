import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import 'bounded_process.dart' show readLinuxRouteTable;
import 'connection_diagnostics.dart' show supportIssueCode, supportIssueCodes;
import 'desktop_catalog.dart';
import 'desktop_proxy.dart';
import 'desktop_version.dart';
import 'headless_transport.dart';
import 'platform_services.dart';
import 'tunnel_channel.dart'
    show
        LivePolicyGroupsSnapshot,
        TunnelControl,
        canonicalDesktopSubscriptionStatus,
        recordingBuild;

export 'bounded_process.dart' show readLinuxRouteTable;
export 'headless_transport.dart';

// Dialog-free operations shared by the native macOS and Dart controllers.
const headlessMethods = {
  'state',
  'subscriptions',
  'routingProfiles',
  'tunnelSettings',
  'inboundCredentials',
  'connect',
  'disconnect',
  'repairTunnel',
  'runtimeMetrics',
  'systemInfo',
  'routeTable',
  'setLaunchAtLogin',
  'configureAutomation',
  'automationStatus',
  'readLogs',
  'readConnections',
  'importClientProfiles',
  'addSubscription',
  'refreshSubscription',
  'selectNode',
  'setNodeFavorite',
  'setNodeIPPreference',
  'selectProfileGroup',
  'deleteNode',
  'renameSubscription',
  'deleteSubscription',
  'updateSubscriptionFetchOptions',
  'updateTunnelSettings',
  'updateInboundCredentials',
  'importRouting',
  'createRoutingProfile',
  'updateRoutingProfile',
  'duplicateRoutingProfile',
  'deleteRoutingProfile',
  'resetRoutingProfile',
  'setRoutingProfileEnabled',
  'assignRoutingProfile',
  'refreshRoutingGeofiles',
  'refreshManagedLists',
  'policyCapabilities',
  'policyGroups',
  'createPolicyGroup',
  'updatePolicyGroup',
  'deletePolicyGroup',
  'selectPolicyMember',
  'policyGroupStatus',
  'checkPolicyGroup',
  'policyRepairState',
  'routingPolicy',
  'updateRoutingPolicy',
  'validateRoutingPolicy',
  'routingPolicyImpact',
  'confirmRoutingTarget',
  'routingOverview',
  'routingCheck',
  'exportRoutingProfile',
  'pingNode',
  'shareClient',
  'exportCatalogBackup',
  'restoreCatalogBackup',
  'storageStatus',
  'resetStorage',
  'exportEvidence',
  if (recordingBuild) ...{'markRecording', 'exportRecording'},
};

const _policyHeadlessMethods = {
  'policyCapabilities',
  'policyGroups',
  'createPolicyGroup',
  'updatePolicyGroup',
  'deletePolicyGroup',
  'selectPolicyMember',
  'policyGroupStatus',
  'checkPolicyGroup',
  'policyRepairState',
  'routingPolicy',
  'updateRoutingPolicy',
  'validateRoutingPolicy',
  'routingPolicyImpact',
  'confirmRoutingTarget',
  'routingOverview',
  'routingCheck',
  'exportRoutingProfile',
};

const _forbiddenPathKeys = {
  'path',
  'filePath',
  'localPath',
  'geoipPath',
  'geositePath',
  'assetDirectory',
  'assetsDir',
  'configPath',
  'sourcePath',
  'outputPath',
};

const _checkPolicyGroupAllowedKeys = {
  'id',
  'groupId',
  'session',
  'revision',
  'expectedRevision',
  'expectedGroupGeneration',
};

const _selectPolicyMemberAllowedKeys = {
  'id',
  'groupId',
  'memberId',
  'session',
  'revision',
  'expectedRevision',
  'expectedLiveRevision',
  'expectedGroupGeneration',
  'requestId',
};

const _exportRoutingProfileAllowedKeys = {
  'id',
  'profileId',
  'mode',
  'format',
  'acceptLoss',
  'allowManagedSnapshot',
};

final _headlessControlChar = RegExp(r'[\x00-\x1F\x7F]');

// Only these operations are reachable through the private local control socket.
final class HeadlessControl {
  HeadlessControl(
    this.invoke, {
    this.unattended = false,
    this.desktopIntegration = true,
  });
  final DesktopRequest invoke;
  final bool unattended;
  final bool desktopIntegration;

  Set<String> get methods =>
      {...headlessMethods}
        ..removeAll(desktopIntegration ? const [] : const ['setLaunchAtLogin']);

  Future<CatalogMap> call(
    String method, [
    CatalogMap arguments = const {},
  ]) async {
    if (!methods.contains(method)) throw desktopError('unsupported_method');
    final args = _sanitizeCallArguments(method, arguments);
    if (method == 'importClientProfiles') args['source'] = 'text';
    if (method == 'restoreCatalogBackup' && args['content'] is! String)
      throw desktopError('backup_content_required');
    // The ZIP is written on the controller's host, as the controller's user.
    // The sandboxed macOS app keeps it in its temporary folder and returns that path.
    if (method == 'exportRecording' &&
        !Platform.isMacOS &&
        !(args['destination'] is String &&
            File(args['destination'] as String).isAbsolute))
      throw desktopError('recording_destination_required');
    if ({
      'exportCatalogBackup',
      'restoreCatalogBackup',
      'exportEvidence',
      'exportRecording',
      'routingOverview',
      'routingCheck',
    }.contains(method))
      args['headless'] = true;
    final result = await invoke(method, args);
    return _normalizeCallResult(method, args, result);
  }

  static void _rejectForbiddenKeys(
    Object? value, {
    required String errorCode,
    required bool allowTopLevelFile,
    required bool allowTopLevelDestination,
    int depth = 0,
  }) {
    if (depth > 16) throw desktopError(errorCode);
    if (value is Map) {
      for (final entry in value.entries) {
        final key = entry.key;
        if (key is! String) continue;
        final isAllowedTopFile = depth == 0 && allowTopLevelFile && key == 'file';
        final isAllowedTopDest =
            depth == 0 && allowTopLevelDestination && key == 'destination';
        if (_forbiddenPathKeys.contains(key) ||
            key == 'files' ||
            key == 'sites' ||
            key == 'networks' ||
            (key == 'file' && !isAllowedTopFile) ||
            (key == 'destination' && !isAllowedTopDest)) {
          throw desktopError(errorCode);
        }
        _rejectForbiddenKeys(
          entry.value,
          errorCode: errorCode,
          allowTopLevelFile: allowTopLevelFile,
          allowTopLevelDestination: allowTopLevelDestination,
          depth: depth + 1,
        );
      }
    } else if (value is List) {
      for (final item in value) {
        _rejectForbiddenKeys(
          item,
          errorCode: errorCode,
          allowTopLevelFile: allowTopLevelFile,
          allowTopLevelDestination: allowTopLevelDestination,
          depth: depth + 1,
        );
      }
    }
  }

  static String _requireToken(
    CatalogMap args,
    String key, {
    String? alias,
    String code = 'policy_invalid',
  }) {
    final a = args[key];
    final b = alias == null ? null : args[alias];
    if (a != null && (a is! String || a.isEmpty || _headlessControlChar.hasMatch(a))) {
      throw desktopError(code);
    }
    if (b != null && (b is! String || b.isEmpty || _headlessControlChar.hasMatch(b))) {
      throw desktopError(code);
    }
    if (a != null && b != null && a != b) throw desktopError(code);
    final resolved = (a ?? b) as String?;
    if (resolved == null) throw desktopError(code);
    return resolved;
  }

  static String? _optionalToken(
    CatalogMap args,
    String key, {
    String? alias,
    String code = 'policy_invalid',
  }) {
    final a = args[key];
    final b = alias == null ? null : args[alias];
    if (a == null && b == null) return null;
    return _requireToken(args, key, alias: alias, code: code);
  }

  static int? _optionalNonNegativeInt(
    CatalogMap args,
    String key, {
    String code = 'policy_invalid',
  }) {
    if (!args.containsKey(key) || args[key] == null) return null;
    final value = args[key];
    if (value is! int || value < 0) throw desktopError(code);
    return value;
  }

  static int _requireExpectedRevision(CatalogMap args, {String? alias}) {
    final revA = _optionalNonNegativeInt(args, 'expectedRevision');
    final revB = alias == null ? null : _optionalNonNegativeInt(args, alias);
    if (revA != null && revB != null && revA != revB) {
      throw desktopError('policy_invalid');
    }
    final resolved = revA ?? revB;
    if (resolved == null) {
      throw desktopError('policy_revision_conflict');
    }
    return resolved;
  }

  static CatalogMap _sanitizeCallArguments(String method, CatalogMap arguments) {
    final args = {...arguments};
    final isPolicy = _policyHeadlessMethods.contains(method);
    final errCode = isPolicy ? 'policy_invalid' : 'invalid_request';
    if (method == 'refreshRoutingGeofiles') {
      final file = args['file'];
      if (file != null && file != 'geosite' && file != 'geoip') {
        throw desktopError('invalid_request');
      }
    }
    _rejectForbiddenKeys(
      args,
      errorCode: errCode,
      allowTopLevelFile: method == 'refreshRoutingGeofiles',
      allowTopLevelDestination: method == 'exportRecording',
    );
    switch (method) {
      case 'policyGroups':
        for (final key in args.keys) {
          if (key != 'id' && key != 'groupId') {
            throw desktopError('policy_invalid');
          }
        }
        final id = _optionalToken(args, 'id', alias: 'groupId');
        args.remove('groupId');
        if (id != null) args['id'] = id;
      case 'routingProfiles':
        if (args.containsKey('id') || args.containsKey('profileId')) {
          final id = _requireToken(
            args,
            'id',
            alias: 'profileId',
            code: 'invalid_request',
          );
          args.remove('profileId');
          args['id'] = id;
        }
      case 'createPolicyGroup':
        args['expectedRevision'] = _requireExpectedRevision(args);
        if (args['group'] != null) {
          if (args['group'] is! Map) throw desktopError('policy_invalid');
        } else {
          if (args['name'] is! String || (args['name']! as String).trim().isEmpty) {
            throw desktopError('policy_invalid');
          }
          if (args['members'] is! List) throw desktopError('policy_invalid');
        }
      case 'updatePolicyGroup':
        args['expectedRevision'] = _requireExpectedRevision(args);
        if (args['group'] is Map) {
          final group = catalogMap(args['group']);
          final topId = _optionalToken(args, 'id', alias: 'groupId');
          final innerId = _optionalToken(group, 'id');
          if (topId != null && innerId != null && topId != innerId) {
            throw desktopError('policy_invalid');
          }
          final id = topId ?? innerId;
          if (id == null) throw desktopError('policy_invalid');
          args.remove('groupId');
          args['id'] = id;
        } else {
          final id = _requireToken(args, 'id', alias: 'groupId');
          args.remove('groupId');
          args['id'] = id;
        }
      case 'deletePolicyGroup':
        final id = _requireToken(args, 'id', alias: 'groupId');
        args.remove('groupId');
        args['id'] = id;
        args['expectedRevision'] = _requireExpectedRevision(args);
        if (args['policyResolution'] != null && args['policyResolution'] is! Map) {
          throw desktopError('policy_invalid');
        }
      case 'selectPolicyMember':
        for (final key in args.keys) {
          if (!_selectPolicyMemberAllowedKeys.contains(key)) {
            throw desktopError('policy_invalid');
          }
        }
        final id = _requireToken(args, 'id', alias: 'groupId');
        final memberId = _requireToken(args, 'memberId');
        final resolvedRev = _requireExpectedRevision(args);
        if (args.containsKey('revision') && args['revision'] != null) {
          final revAlias = _optionalNonNegativeInt(args, 'revision');
          if (revAlias != resolvedRev) throw desktopError('policy_invalid');
        }
        final liveRev = _optionalNonNegativeInt(args, 'expectedLiveRevision');
        final groupGen = _optionalNonNegativeInt(args, 'expectedGroupGeneration');
        final session = _optionalToken(args, 'session');
        final requestId = _optionalToken(args, 'requestId');
        return {
          'id': id,
          'memberId': memberId,
          'expectedRevision': resolvedRev,
          if (liveRev != null) 'expectedLiveRevision': liveRev,
          if (session != null) 'session': session,
          if (groupGen != null) 'expectedGroupGeneration': groupGen,
          if (requestId != null) 'requestId': requestId,
        };
      case 'checkPolicyGroup':
        for (final key in args.keys) {
          if (!_checkPolicyGroupAllowedKeys.contains(key)) {
            throw desktopError('policy_invalid');
          }
        }
        final id = _requireToken(args, 'id', alias: 'groupId');
        final revA = _optionalNonNegativeInt(args, 'expectedRevision');
        final revB = _optionalNonNegativeInt(args, 'revision');
        if (revA != null && revB != null && revA != revB) {
          throw desktopError('policy_invalid');
        }
        final resolvedRev = revA ?? revB;
        final groupGen = _optionalNonNegativeInt(args, 'expectedGroupGeneration');
        final session = _optionalToken(args, 'session');
        return {
          'id': id,
          if (session != null) 'session': session,
          if (resolvedRev != null) 'expectedRevision': resolvedRev,
          if (groupGen != null) 'expectedGroupGeneration': groupGen,
        };
      case 'routingPolicy':
        final id = _requireToken(args, 'id', alias: 'profileId');
        args.remove('profileId');
        args['id'] = id;
      case 'updateRoutingPolicy':
        final id = _requireToken(args, 'id', alias: 'profileId');
        args.remove('profileId');
        args['id'] = id;
        if (args['policy'] is! Map) throw desktopError('policy_invalid');
        args['expectedRevision'] = _requireExpectedRevision(args);
      case 'validateRoutingPolicy':
        final id = _requireToken(args, 'id', alias: 'profileId');
        args.remove('profileId');
        args['id'] = id;
        if (args['policy'] != null && args['policy'] is! Map) {
          throw desktopError('policy_invalid');
        }
      case 'routingPolicyImpact':
        if (args['mutations'] != null) {
          if (args['mutations'] is! List ||
              (args['mutations']! as List).any((m) => m is! Map)) {
            throw desktopError('policy_invalid');
          }
        } else if (args['mutation'] != null) {
          if (args['mutation'] is! Map) throw desktopError('policy_invalid');
        } else if (args['kind'] is String) {
          return {'mutation': args};
        } else {
          final id = _requireToken(args, 'id', alias: 'profileId');
          return {'id': id};
        }
      case 'confirmRoutingTarget':
        return _normalizeConfirmationArguments(args);
      case 'routingOverview':
        final id = _optionalToken(args, 'id', alias: 'profileId');
        args.remove('profileId');
        if (id != null) {
          args['id'] = id;
        } else if (args['profile'] is! String ||
            (args['profile']! as String).isEmpty) {
          throw desktopError('policy_invalid');
        }
      case 'routingCheck':
        final id = _optionalToken(args, 'id', alias: 'profileId');
        args.remove('profileId');
        if (id != null) args['id'] = id;
        final target = args['target'];
        if (target is! String || target.trim().isEmpty) {
          throw desktopError('policy_invalid');
        }
      case 'exportRoutingProfile':
        for (final key in args.keys) {
          if (!_exportRoutingProfileAllowedKeys.contains(key)) {
            throw desktopError('policy_invalid');
          }
        }
        final id = _requireToken(args, 'id', alias: 'profileId');
        final mode = args['mode'] ?? 'export';
        if (mode != 'preview' && mode != 'export') {
          throw desktopError('policy_invalid');
        }
        final format = args['format'] ?? 'json';
        if (format != 'json' && format != 'base64') {
          throw desktopError('policy_invalid');
        }
        final acceptLoss = args['acceptLoss'] ?? false;
        final allowManaged = args['allowManagedSnapshot'] ?? false;
        if (acceptLoss is! bool || allowManaged is! bool) {
          throw desktopError('policy_invalid');
        }
        return {
          'id': id,
          'mode': mode,
          'format': format,
          'acceptLoss': acceptLoss,
          'allowManagedSnapshot': allowManaged,
        };
      case 'readConnections':
        _optionalNonNegativeInt(args, 'epoch', code: 'invalid_request');
        _optionalNonNegativeInt(args, 'after', code: 'invalid_request');
    }
    return args;
  }

  static CatalogMap _normalizeConfirmationArguments(CatalogMap args) {
    final topRevision = _optionalNonNegativeInt(args, 'expectedRevision');
    final List<CatalogMap> list;
    if (args['confirmations'] != null) {
      final raw = args['confirmations'];
      if (raw is! List || raw.isEmpty || raw.any((e) => e is! Map)) {
        throw desktopError('policy_invalid');
      }
      list = [for (final item in raw) catalogMap(item)];
    } else if (args['confirmation'] != null) {
      if (args['confirmation'] is! Map) throw desktopError('policy_invalid');
      list = [catalogMap(args['confirmation'])];
    } else if (args['locator'] is Map) {
      list = [copyCatalog(args)];
    } else {
      throw desktopError('policy_invalid');
    }
    int? sharedRevision;
    for (final item in list) {
      if (!item.containsKey('expectedRevision') ||
          item['expectedRevision'] == null) {
        throw desktopError('policy_revision_conflict');
      }
      final rev = item['expectedRevision'];
      if (rev is! int || rev < 0) throw desktopError('policy_invalid');
      if (topRevision != null && rev != topRevision) {
        throw desktopError('policy_invalid');
      }
      if (item['locator'] is! Map ||
          item['candidateServer'] is! Map ||
          item['candidateIdentityDigest'] is! String ||
          (item['candidateIdentityDigest']! as String).isEmpty ||
          item['decision'] is! Map) {
        throw desktopError('policy_invalid');
      }
      sharedRevision ??= rev;
    }
    final effectiveRev = topRevision ?? sharedRevision;
    return {
      'confirmations': list,
      if (list.length == 1) 'confirmation': list.single,
      if (effectiveRev != null &&
          list.every((item) => item['expectedRevision'] == effectiveRev))
        'expectedRevision': effectiveRev,
    };
  }

  CatalogMap _normalizeCallResult(
    String method,
    CatalogMap args,
    CatalogMap result,
  ) {
    if (method == 'policyGroups' && args['id'] is String) {
      final targetId = args['id']! as String;
      if (result['group'] is Map) return result;
      final groups = catalogList(result['groups']);
      final match = groups.where((g) => g['id'] == targetId).firstOrNull;
      if (match == null) throw desktopError('policy_reference_missing');
      return {
        ...result,
        'group': match,
        'groups': [match],
      };
    }
    if (method == 'routingProfiles' && args['id'] is String) {
      final targetId = args['id']! as String;
      if (result['profile'] is Map) return result;
      final profiles = catalogList(result['profiles']);
      final match = profiles.where((p) => p['id'] == targetId).firstOrNull;
      if (match == null) throw desktopError('not_found');
      return {
        ...result,
        'profile': match,
        'profiles': [match],
      };
    }
    return {...result, ...approval(result)};
  }

  Future<CatalogMap> profiles() async {
    final snapshot = await invoke('subscriptions', {});
    return {
      'selectedNodeId': snapshot['selectedNodeId'],
      'subscriptions': [
        for (final source in catalogList(snapshot['subscriptions']))
          {
            'id': source['id'],
            'name': source['name'],
            'status': source['status'] is String
                ? canonicalDesktopSubscriptionStatus(
                    source['status']! as String,
                    source['refreshError'],
                  )
                : source['status'],
            'nodes': [
              for (final node in catalogList(source['nodes']))
                {
                  for (final key in [
                    'id',
                    'name',
                    'protocol',
                    'transport',
                    'selected',
                    'favorite',
                    'ipPreference',
                    'groups',
                  ])
                    key: node[key],
                },
            ],
          },
      ],
    };
  }

  Future<({String id, String source})> node(String reference) async {
    final matches = <({String id, String source})>[];
    final snapshot = await profiles();
    for (final source in catalogList(snapshot['subscriptions'])) {
      for (final item in catalogList(source['nodes'])) {
        if (item['id'] == reference || item['name'] == reference) {
          matches.add((
            id: item['id']! as String,
            source: source['id']! as String,
          ));
        }
      }
    }
    if (matches.length != 1)
      throw desktopError(
        matches.isEmpty ? 'profile_not_found' : 'ambiguous_profile',
      );
    return matches.single;
  }

  Future<CatalogMap> request(CatalogMap input) async {
    String text(String key) {
      final value = input[key];
      if (value is! String || value.isEmpty)
        throw desktopError('invalid_request');
      return value;
    }

    switch (input['command']) {
      case 'commands':
        return {
          'methods': methods.toList()..sort(),
          'desktopIntegration': desktopIntegration,
        };
      case 'call':
        return call(
          text('method'),
          input['arguments'] == null ? {} : headlessObject(input['arguments']),
        );
      case 'status':
        // A monitor asks this over and over: only the selection is read, and
        // the server list is not built to be thrown away.
        final snapshot = await invoke('subscriptions', {});
        return {
          ...await invoke('state', {}),
          'selectedNodeId': snapshot['selectedNodeId'],
          'automation': await invoke('automationStatus', {}),
          'runtime': await invoke('runtimeMetrics', {}),
        };
      case 'profiles':
        return profiles();
      case 'import':
        final result = await call('importClientProfiles', {
          'source': 'text',
          'content': text('content'),
        });
        return {...await profiles(), ...approval(result)};
      case 'refresh':
        final result = await call('refreshSubscription', {
          'id': text('id'),
          if (input['challenge'] != null) 'challenge': text('challenge'),
        });
        return {...await profiles(), ...approval(result)};
      case 'select':
        await call('selectNode', {'id': (await node(text('node'))).id});
        return profiles();
      case 'connect':
      case 'disconnect':
        return call(input['command']! as String);
      case 'probe':
        return call('pingNode', {
          'nodeId': (await node(text('node'))).id,
          'protocol': 'proxy',
          'method': 'GET',
          'mode': 'default',
          'timeout': 10,
          'url': input['url'] ?? 'https://www.gstatic.com/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        });
      case 'settings':
        if (input['settings'] == null) return call('tunnelSettings');
        if (input['settings'] is! Map) throw desktopError('invalid_request');
        // The controller puts them over the settings saved by their turn.
        final result = await call(
          'updateTunnelSettings',
          catalogMap(input['settings']),
        );
        return {...result, ...approval(result)};
      case 'failover':
        final primary = await node(text('primary'));
        final fallback = await node(text('fallback'));
        if (primary.id == fallback.id) throw desktopError('invalid_automation');
        final targets =
            input['targets'] ??
            [
              {
                'id': 'gstatic',
                'url': 'https://www.gstatic.com/generate_204',
                'expectedStatus': 204,
                'expectedBody': '',
              },
              {
                'id': 'cloudflare',
                'url': 'https://cp.cloudflare.com/generate_204',
                'expectedStatus': 204,
                'expectedBody': '',
              },
            ];
        if (!unattended) {
          if (primary.source != fallback.source)
            throw desktopError('fallback_requires_same_subscription');
          if ((await profiles())['selectedNodeId'] != primary.id)
            throw desktopError('select_primary_first');
        }
        return call('configureAutomation', {
          if (unattended) 'selectedNodeId': primary.id,
          'schemaVersion': 1,
          'enabled': true,
          'policy': 'orderedFallback',
          'subscriptionID': primary.source,
          'nodeIDs': [primary.id, fallback.id],
          'targets': targets,
        });
      case 'connections':
        return call(
          'readConnections',
          input['arguments'] == null
              ? const {}
              : headlessObject(input['arguments']),
        );
      case 'groups':
        return _groupsCommand(input);
      case 'routing':
        return _routingCommand(input);
      default:
        throw desktopError('unsupported_command');
    }
  }

  Future<int?> _freshCatalogRevision() async {
    final snapshot = await invoke('policyGroups', const {});
    final rev = snapshot['revision'];
    return rev is int && rev >= 0 ? rev : null;
  }

  Future<CatalogMap> _groupsCommand(CatalogMap input) async {
    String text(String key) {
      final value = input[key];
      if (value is! String || value.isEmpty) {
        throw desktopError('invalid_request');
      }
      return value;
    }

    switch (text('action')) {
      case 'list':
        return call('policyGroups');
      case 'show':
        return call('policyGroups', {'id': text('id')});
      case 'create':
        final payload = headlessObject(input['group']);
        final expectedRev =
            _optionalNonNegativeInt(payload, 'expectedRevision') ??
            await _freshCatalogRevision();
        return call('createPolicyGroup', {
          ...payload,
          if (expectedRev != null) 'expectedRevision': expectedRev,
        });
      case 'update':
        final id = text('id');
        final payload = headlessObject(input['group']);
        if (payload['id'] != null && payload['id'] != id) {
          throw desktopError('policy_invalid');
        }
        if (payload['group'] is Map &&
            catalogMap(payload['group'])['id'] != null &&
            catalogMap(payload['group'])['id'] != id) {
          throw desktopError('policy_invalid');
        }
        final expectedRev =
            _optionalNonNegativeInt(payload, 'expectedRevision') ??
            await _freshCatalogRevision();
        return call('updatePolicyGroup', {
          ...payload,
          'id': id,
          if (expectedRev != null) 'expectedRevision': expectedRev,
        });
      case 'delete':
        final id = text('id');
        final options = input['options'] == null
            ? const <String, Object?>{}
            : headlessObject(input['options']);
        final expectedRev =
            _optionalNonNegativeInt(options, 'expectedRevision') ??
            await _freshCatalogRevision();
        return call('deletePolicyGroup', {
          'id': id,
          if (expectedRev != null) 'expectedRevision': expectedRev,
          if (options['policyResolution'] != null)
            'policyResolution': options['policyResolution'],
        });
      case 'select':
        final id = text('id');
        final memberId = text('memberId');
        final options = input['options'] == null
            ? const <String, Object?>{}
            : headlessObject(input['options']);
        for (final key in options.keys) {
          if (!_selectPolicyMemberAllowedKeys.contains(key)) {
            throw desktopError('policy_invalid');
          }
        }
        final expectedRev =
            _optionalNonNegativeInt(options, 'expectedRevision') ??
            await _freshCatalogRevision();
        final status = await call('policyGroupStatus');
        if (status['unknown'] == true) {
          throw desktopError(
            status['error'] is String && (status['error']! as String).isNotEmpty
                ? status['error']! as String
                : 'policy_session_changed',
          );
        }
        String? session = _optionalToken(options, 'session');
        int? expectedLiveRev = _optionalNonNegativeInt(
          options,
          'expectedLiveRevision',
        );
        int? expectedGroupGen = _optionalNonNegativeInt(
          options,
          'expectedGroupGeneration',
        );
        String? requestId = _optionalToken(options, 'requestId');
        if (status['active'] == true) {
          final decoded = LivePolicyGroupsSnapshot.decode(status);
          if (decoded.isUnknown) {
            throw desktopError(decoded.errorCode ?? 'policy_session_changed');
          }
          final liveGroup = decoded.groupById(id);
          if (liveGroup != null) {
            session ??= decoded.session;
            expectedLiveRev ??= decoded.revision;
            expectedGroupGen ??= liveGroup.generation;
            requestId ??= desktopID();
          }
        }
        return call('selectPolicyMember', {
          'id': id,
          'memberId': memberId,
          if (expectedRev != null) 'expectedRevision': expectedRev,
          if (expectedLiveRev != null) 'expectedLiveRevision': expectedLiveRev,
          if (session != null) 'session': session,
          if (expectedGroupGen != null)
            'expectedGroupGeneration': expectedGroupGen,
          if (requestId != null) 'requestId': requestId,
        });
      case 'status':
        return call('policyGroupStatus');
      case 'check':
        for (final key in input.keys) {
          if (key != 'command' && key != 'action' && key != 'id') {
            throw desktopError('policy_invalid');
          }
        }
        final id = text('id');
        final status = await call('policyGroupStatus');
        if (status['active'] != true) {
          throw desktopError('policy_session_changed');
        }
        if (status['unknown'] == true) {
          throw desktopError(
            status['error'] is String && (status['error']! as String).isNotEmpty
                ? status['error']! as String
                : 'policy_session_changed',
          );
        }
        final decoded = LivePolicyGroupsSnapshot.decode(status);
        if (decoded.isUnknown ||
            decoded.session == null ||
            decoded.revision == null) {
          throw desktopError(decoded.errorCode ?? 'policy_session_changed');
        }
        final liveGroup = decoded.groupById(id);
        if (liveGroup == null) {
          throw desktopError('policy_reference_missing');
        }
        if (liveGroup.strategy != 'fallback' &&
            liveGroup.strategy != 'url-test') {
          throw desktopError('policy_strategy_unsupported');
        }
        return call('checkPolicyGroup', {
          'id': id,
          'session': decoded.session!,
          'expectedRevision': decoded.revision!,
          'expectedGroupGeneration': liveGroup.generation,
        });
      default:
        throw desktopError('unsupported_command');
    }
  }

  Future<CatalogMap> _routingCommand(CatalogMap input) async {
    String text(String key) {
      final value = input[key];
      if (value is! String || value.isEmpty) {
        throw desktopError('invalid_request');
      }
      return value;
    }

    switch (text('action')) {
      case 'show':
        return call('routingOverview', {'id': text('id')});
      case 'policy':
        return call('routingPolicy', {'id': text('id')});
      case 'update-policy':
        final id = text('id');
        final raw = headlessObject(input['policy']);
        final CatalogMap policy;
        int? expectedRev;
        if (raw.containsKey('policy')) {
          if (raw['policy'] is! Map) throw desktopError('policy_invalid');
          policy = catalogMap(raw['policy']);
          expectedRev = _optionalNonNegativeInt(raw, 'expectedRevision');
        } else {
          policy = raw;
        }
        if (expectedRev == null) {
          final current = await invoke('routingPolicy', {'id': id});
          final rev = current['revision'];
          if (rev is int && rev >= 0) expectedRev = rev;
        }
        return call('updateRoutingPolicy', {
          'id': id,
          'policy': policy,
          if (expectedRev != null) 'expectedRevision': expectedRev,
        });
      case 'validate':
        final id = text('id');
        final policy = input['policy'] == null
            ? null
            : headlessObject(input['policy']);
        return call('validateRoutingPolicy', {
          'id': id,
          if (policy != null) 'policy': policy,
        });
      case 'check':
        return call('routingCheck', {'id': text('id'), 'target': text('target')});
      case 'impact':
        if (input['payload'] != null) {
          final payload = headlessObject(input['payload']);
          if (payload.containsKey('mutations') ||
              payload.containsKey('mutation')) {
            return call('routingPolicyImpact', payload);
          }
          if (payload.containsKey('kind')) {
            return call('routingPolicyImpact', {'mutation': payload});
          }
          throw desktopError('policy_invalid');
        }
        return call('routingPolicyImpact', {'id': text('id')});
      case 'confirm-target':
        return call('confirmRoutingTarget', headlessObject(input['confirmation']));
      case 'export':
        for (final key in input.keys) {
          if (key != 'command' && key != 'action' && key != 'id') {
            throw desktopError('policy_invalid');
          }
        }
        return call('exportRoutingProfile', {
          'id': text('id'),
          'mode': 'export',
          'format': 'json',
          'acceptLoss': false,
          'allowManagedSnapshot': false,
        });
      default:
        throw desktopError('unsupported_command');
    }
  }

  // A source fetch that needs approval returns its challenge.
  CatalogMap approval(CatalogMap result) {
    final warning = catalogMap(result['warning'] ?? {});
    return {
      for (final key in [
        'subscriptionId',
        'challenge',
        'riskCodes',
        'destinations',
      ])
        if (warning[key] != null) key: warning[key],
    };
  }
}

/// Follows logind's PrepareForSleep through gdbus, as the Linux desktop host
/// does natively. Without gdbus or a system bus, sleep goes unnoticed.
Future<Process?> watchLinuxSleep(
  void Function(bool sleeping) changed, {
  String gdbus = 'gdbus',
}) async {
  final Process monitor;
  try {
    monitor = await Process.start(gdbus, [
      'monitor',
      '--system',
      '--dest',
      'org.freedesktop.login1',
      '--object-path',
      '/org/freedesktop/login1',
    ]);
  } on ProcessException {
    return null;
  }
  unawaited(monitor.stderr.drain<void>().catchError((Object _) {}));
  monitor.stdout
      .transform(const Utf8Decoder(allowMalformed: true))
      .transform(const LineSplitter())
      .listen((line) {
        for (final sleeping in [true, false]) {
          if (line.endsWith(
            'org.freedesktop.login1.Manager.PrepareForSleep ($sleeping,)',
          ))
            changed(sleeping);
        }
      }, onError: (Object _) {});
  return monitor;
}

/// The code a failed command or daemon start prints. A daemon that cannot
/// start names its cause (a damaged catalog, a keyring that does not unlock,
/// a socket it cannot bind); text that is no code never leaves the process.
String headlessFailureCode(Object error, {required bool daemon}) {
  // A client found no daemon; a daemon could not bind its own socket.
  if (error is SocketException)
    return daemon ? 'socket_unavailable' : 'daemon_unavailable';
  final Object? code = switch (error) {
    PlatformException(:final code) => code,
    // The transport's own are codes; a decoder's quotes what it read.
    FormatException(:final message) => message,
    StateError(:final message) => message,
    ArgumentError(:final message) => message,
    _ => null,
  };
  return code is String &&
          RegExp(r'^[A-Za-z][A-Za-z0-9_]{0,63}$').hasMatch(code)
      ? code
      : 'operation_failed';
}

const _payloadBearingHeadlessNoticeCodes = {
  'system_proxy_not_set',
  'other_vpn_blocked',
  'other_vpn_full_tunnel',
  'per_app_target_chained_kept',
  'per_app_target_chained',
};

const _knownHeadlessNoticeCodes = {
  ...supportIssueCodes,
  'system_proxy_not_set',
  'other_vpn_blocked',
  'other_vpn_full_tunnel',
  'per_app_target_chained_kept',
  'using_previous_config',
  'policy_repair_pending',
  'links_failed',
  'link_failed',
  'no_selected_subscription',
  'scheduled_refresh_failed',
  'scheduled_refresh_needs_review',
  'per_app_target_gone',
  'per_app_target_unresolved',
  'selected_server_replaced',
  'managed_list_missing',
  'connection_stopped',
  'connection_stopped_blocked',
  'connection_stopped_proxy_blocked',
  'connection_stopped_repair',
  'vpn_dns_release_failed',
  'system_proxy_restore_failed',
  'system_proxy_changed',
  'system_proxy_taken',
  'fetch_failed',
  'dns_failed',
};

String? _stableHeadlessNoticeCode(String rawLine) {
  final line = rawLine.trim();
  if (line.isEmpty) return null;
  final colon = line.indexOf(':');
  if (colon >= 0) {
    final prefix = line.substring(0, colon);
    return _payloadBearingHeadlessNoticeCodes.contains(prefix) ? prefix : null;
  }
  if (_knownHeadlessNoticeCodes.contains(line)) return line;
  final issue = supportIssueCode(line);
  return issue != 'operation_failed' ? issue : null;
}

/// What the window would show goes to the service log instead, one line each:
/// `notice: <code>` for each recognized stable notice code (dropping private
/// payloads and suppressing localized UI prose or arbitrary names), and
/// `state: <state>` when the connection state read after one differs from the
/// last, starting at [state].
void logHeadlessNotices(
  TunnelControl control,
  DesktopRequest invoke,
  void Function(String line) log, {
  Object? state,
  bool diverged = false,
  int pendingRepairs = 0,
}) {
  var shown = state;
  var wasDiverged = diverged;
  var lastRepairs = pendingRepairs;
  var checking = false;
  var checkAgain = false;

  void checkState() {
    if (checking) {
      checkAgain = true;
      return;
    }
    checking = true;
    invoke('state', {}).then(
      (value) {
        final current = value['state'];
        if (current is String && current != shown) {
          log('state: ${shown = current}');
        }
        final nowDiverged =
            value['usingPreviousConfig'] == true ||
            value['runningSnapshotDiverged'] == true;
        if (nowDiverged && !wasDiverged) {
          log('notice: using_previous_config');
        }
        wasDiverged = nowDiverged;
        final repairs = value['policyRepairCount'] is int
            ? value['policyRepairCount']! as int
            : 0;
        if (repairs > lastRepairs) {
          log('notice: policy_repair_pending');
        }
        lastRepairs = repairs;
      },
      onError: (Object _) {},
    ).whenComplete(() {
      checking = false;
      if (checkAgain) {
        checkAgain = false;
        checkState();
      }
    });
  }

  if (wasDiverged) log('notice: using_previous_config');
  if (lastRepairs > 0) log('notice: policy_repair_pending');
  control.setImportListener((code) {
    if (code != null) {
      for (final rawLine in code.split('\n')) {
        final stable = _stableHeadlessNoticeCode(rawLine);
        if (stable != null) {
          log('notice: $stable');
        }
      }
    }
    // A catalog change (no code) or localized UI notice can still signal a
    // connect, failover, or policy repair transition.
    checkState();
  });
  control.setStateListener(checkState);
}

/// Reads initial daemon state and attaches [logHeadlessNotices] consistently
/// across Linux, Windows, and macOS daemon startup paths.
Future<CatalogMap> attachHeadlessDaemonNotices(
  TunnelControl control,
  DesktopRequest invoke,
  void Function(String line) log,
) async {
  final started = await invoke('state', const {});
  logHeadlessNotices(
    control,
    invoke,
    log,
    state: started['state'],
    diverged:
        started['usingPreviousConfig'] == true ||
        started['runningSnapshotDiverged'] == true,
    pendingRepairs: started['policyRepairCount'] is int
        ? started['policyRepairCount']! as int
        : 0,
  );
  return started;
}

/// The signals that end a daemon normally: Ctrl+C, a service manager's stop, and
/// the end of the terminal or SSH session it runs in. A daemon started to outlive
/// that, with `nohup`, was told to ignore the last one and still does.
List<ProcessSignal> daemonSignals() => [
  ProcessSignal.sigint,
  // Windows ends a program whose console closes as soon as Dart has noted it.
  if (!Platform.isWindows) ...[
    ProcessSignal.sigterm,
    if (!ignoresSignal(ProcessSignal.sighup)) ProcessSignal.sighup,
  ],
];

/// Whether this process was started to ignore [signal], as `nohup` does with a
/// hangup and a script's `&` with Ctrl+C. Not for Windows.
bool ignoresSignal(ProcessSignal signal) => using((arena) {
  const sigIgn = 1;
  // Larger than any struct sigaction, whose first field is the handler.
  final current = arena.allocate<IntPtr>(256);
  final read = DynamicLibrary.process()
      .lookupFunction<
        Int Function(Int, Pointer<Void>, Pointer<IntPtr>),
        int Function(int, Pointer<Void>, Pointer<IntPtr>)
      >('sigaction');
  return read(signal.signalNumber, nullptr, current) == 0 &&
      current.value == sigIgn;
});

/// Serves [proxy] on [socketPath] until a shutdown request or [daemonSignals],
/// which return normally, or until [failure] completes with the error that
/// ends the daemon instead. Its lines go to [log], stderr by default. The
/// signals stay taken until [cleanUp] is done: a closed terminal sends its
/// signal more than once, and a second Ctrl+C must not cut the cleanup short.
Future<void> serveHeadless(
  String socketPath,
  DesktopProxy proxy, {
  Future<void> Function()? cleanUp,
  Future<Object>? failure,
  void Function(String line)? log,
}) async {
  final void Function(String line) write = log ?? stderr.writeln;
  // A log nobody reads any more must not end the daemon before its cleanup.
  if (log == null) unawaited(stderr.done.catchError((Object _) {}));
  Process? sleep;
  HeadlessServer? server;
  final done = Completer<void>();
  void stop() {
    if (!done.isCompleted) done.complete();
  }

  final signals = <StreamSubscription<ProcessSignal>>[];
  try {
    server = await HeadlessServer.bind(
      socketPath,
      HeadlessControl(
        proxy.request,
        unattended: true,
        desktopIntegration: false,
      ).request,
      onShutdown: stop,
    );
    // Acquire the same catalog lease as the GUI.
    await attachHeadlessDaemonNotices(proxy.control, proxy.request, write);
    // The Windows daemon is the hidden app, whose window hears sleep itself.
    if (Platform.isLinux)
      sleep = await watchLinuxSleep((sleeping) {
        unawaited(proxy.handleSleep(sleeping));
      });
    for (final signal in daemonSignals()) {
      signals.add(signal.watch().listen((_) => stop()));
    }
    if (failure != null)
      unawaited(
        failure.then((error) {
          if (!done.isCompleted) done.completeError(error);
        }),
      );
    write('Elarni headless control ready.');
    await done.future;
  } finally {
    if (sleep != null) {
      sleep.kill();
      try {
        await sleep.exitCode.timeout(const Duration(seconds: 2));
      } on Object {
        sleep.kill(ProcessSignal.sigkill);
      }
    }
    try {
      await server?.close();
    } finally {
      try {
        await cleanUp?.call();
      } finally {
        for (final signal in signals) {
          await signal.cancel();
        }
      }
    }
  }
}

/// Ends the daemon's process after its last lines: a reply timer left by an
/// interrupted request must not hold the service for minutes.
Future<void> exitHeadless(int code) async {
  // The flush of a log without a reader never completes, or fails if it is the first to find out.
  void unread(Object _) {}
  await Future.any([
    stderr.flush().catchError(unread),
    stderr.done.catchError(unread),
  ]);
  exit(code);
}

Future<void> runHeadless({
  required String socketPath,
  required String corePath,
  required String domainPath,
  String? keyringPasswordFile,
}) async {
  if (!(Platform.isLinux || Platform.isWindows))
    throw UnsupportedError('Use the macOS app host for headless control.');
  if (keyringPasswordFile != null && !Platform.isLinux)
    throw ArgumentError('keyring_password_requires_linux');
  Process? keyring;
  try {
    if (keyringPasswordFile != null) {
      final password = File(keyringPasswordFile);
      if ((password.statSync().mode & 0x3f) != 0)
        throw StateError('keyring_password_must_be_private');
      keyring = await Process.start('gnome-keyring-daemon', [
        '--foreground',
        '--components=secrets',
        '--unlock',
      ]);
      // Secret bytes are written only to the daemon's stdin, never argv/logs.
      keyring.stdout.drain<void>();
      keyring.stderr.drain<void>();
      keyring.stdin.add(await password.readAsBytes());
      await keyring.stdin.close();
      var ready = false;
      for (var attempt = 0; attempt < 100; attempt++) {
        final response = await Process.run('gdbus', [
          'call',
          '--session',
          '--dest',
          'org.freedesktop.DBus',
          '--object-path',
          '/org/freedesktop/DBus',
          '--method',
          'org.freedesktop.DBus.NameHasOwner',
          'org.freedesktop.secrets',
        ]);
        if (response.exitCode == 0 &&
            response.stdout.toString().contains('true')) {
          ready = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      if (!ready) throw StateError('keyring_unavailable');
    }
    final proxy = DesktopProxy(
      corePath: corePath,
      domainPath: domainPath,
      unattended: true,
      transferTargets: DesktopProxy.defaultTransferTargets,
      platformIO: (method, args) async {
        if (method == 'systemInfo')
          return {
            'os': desktopOSVersion(),
            'processorCount': Platform.numberOfProcessors,
            'activeProcessorCount': Platform.numberOfProcessors,
            'launchAtLoginStatus': 'managedByService',
          };
        if (method == 'routeTable' && Platform.isLinux) {
          return {'table': await readLinuxRouteTable()};
        }
        throw desktopError('desktop_operation_unavailable');
      },
    );
    await serveHeadless(
      socketPath,
      proxy,
      cleanUp: proxy.dispose,
      failure: keyring?.exitCode.then((_) => StateError('keyring_exited')),
    );
  } finally {
    keyring?.kill();
    if (keyring != null) await keyring.exitCode;
  }
}
