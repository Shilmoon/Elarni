import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/src/generated/elarni_ffi.g.dart';
import 'support/live_domain.dart';

Matcher throwsPolicyCode(String code) =>
    throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

CatalogMap _vlessNode(
  String id, {
  String host = 'a.example',
  List<CatalogMap>? groups,
  String? dialerProxy,
  String? proxySettingsTag,
}) => {
  'id': id,
  'name': id,
  'format': 'xrayProfile',
  'config': {
    'outbounds': [
      {
        'tag': 'proxy',
        'protocol': 'vless',
        'settings': {
          'vnext': [
            {
              'address': host,
              'port': 443,
              'users': [
                {'id': '11111111-1111-1111-1111-111111111111'},
              ],
            },
          ],
        },
        if (proxySettingsTag != null) 'proxySettings': {'tag': proxySettingsTag},
        if (dialerProxy != null)
          'streamSettings': {
            'sockopt': {'dialerProxy': dialerProxy},
          },
      },
    ],
    if (groups != null) 'elarniGroups': groups,
  },
};

void main() {
  group('Rust policy_contract.json conformance', () {
    final fixture = catalogMap(
      jsonDecode(
        File(
          'native/elarni-domain/tests/fixtures/policy_contract.json',
        ).readAsStringSync(),
      ),
    );
    final nodeIndex = <ServerRef, ({bool hidden, String eligibility})>{
      for (final item in catalogList(fixture['catalogNodes']))
        ServerRef.fromMap(catalogMap(item['server'])): (
          hidden: catalogMap(item['node'])['hidden'] == true,
          eligibility: catalogMap(item['node'])['eligibility']! as String,
        ),
    };

    test('validates healthy and repair groups and policies from Rust fixture', () {
      final healthyGroups = validatePolicyGroups(
        catalogList(fixture['healthyGroups']),
        PolicyValidationMode.userEdit,
        nodes: nodeIndex,
      );
      expect(healthyGroups, hasLength(3));
      final repairGroups = validatePolicyGroups(
        catalogList(fixture['repairGroups']),
        PolicyValidationMode.trustedRepair,
        nodes: nodeIndex,
      );
      expect(repairGroups, hasLength(4));
      expect(
        () => validatePolicyGroups(
          catalogList(fixture['repairGroups']),
          PolicyValidationMode.userEdit,
          nodes: nodeIndex,
        ),
        throwsA(isA<PlatformException>()),
      );

      final groupIds = {for (final g in healthyGroups) g.id};
      final healthyPolicies = catalogList(fixture['healthyPolicies']);
      for (var i = 0; i < healthyPolicies.length; i++) {
        final policy = RoutingPolicy.fromMap(healthyPolicies[i]);
        final hasManaged = policy.rules.any((r) => r.kind == 'managed');
        policy.validate(
          PolicyValidationMode.userEdit,
          groupIds: groupIds,
          nodes: nodeIndex,
          routingManagedIds: hasManaged ? const {'list1'} : const {},
          dnsManagedIds: const {'dns1'},
        );
      }
      for (final raw in catalogList(fixture['repairPolicies'])) {
        final policy = RoutingPolicy.fromMap(raw);
        policy.validate(
          PolicyValidationMode.trustedRepair,
          groupIds: groupIds,
          nodes: nodeIndex,
          routingManagedIds: const {'list1'},
        );
        expect(
          () => policy.validate(
            PolicyValidationMode.userEdit,
            groupIds: groupIds,
            nodes: nodeIndex,
            routingManagedIds: const {'list1'},
          ),
          throwsPolicyCode('policy_invalid'),
        );
      }
    });

    test('rejects every closed-DTO rejectDeserialize case for policy types', () {
      for (final item in catalogList(fixture['rejectDeserialize'])) {
        final type = item['type']! as String;
        final rawJson = item['json']! as String;
        // Skip duplicate-key JSON cases handled by Rust JSON token parser and
        // non-catalog RouteModelV2 cases.
        if ((item['name']! as String).contains('duplicate') ||
            type == 'effectiveTarget' ||
            type == 'routeModelV2') {
          continue;
        }
        final decoded = jsonDecode(rawJson);
        void parse() {
          if (decoded is! Map) throw desktopError('policy_invalid');
          final map = catalogMap(decoded);
          switch (type) {
            case 'serverRef':
              ServerRef.fromMap(map);
            case 'group':
              PolicyGroup.fromMap(map);
            case 'target':
              PolicyTarget.fromMap(map);
            case 'rule':
              PolicyRule.fromMap(map);
            case 'policy':
              RoutingPolicy.fromMap(map);
          }
        }

        expect(
          parse,
          throwsA(isA<PlatformException>()),
          reason: 'Should reject ${item['name']}',
        );
      }
    });
  });

  group('Capabilities, version markers, and error mapping', () {
    test('queryPolicyCapabilities fails closed on old helpers and bad shapes', () async {
      final supported = await RoutingPolicyBridge.queryPolicyCapabilities((
        method,
        payload,
      ) async {
        expect(method, 'policyCapabilities');
        return {
          'manifest': 1,
          'selection': 1,
          'reload': 1,
          'dns': 1,
          'clashGroupImport': 1,
        };
      });
      expect(supported.supportsManifest, isTrue);
      expect(supported.clashGroupImport, 1);
      // Host release cap keeps F7 disabled (0) even when helper advertises 1.
      expect(hostPolicyGroupImportReleaseCap, 0);
      expect(supported.effectivePolicyGroupImportVersion(), 0);

      for (final code in const [
        'invalid_request',
        'unsupported_operation',
        'operation_failed',
      ]) {
        final fallback = await RoutingPolicyBridge.queryPolicyCapabilities(
          (_, _) async => throw desktopError(code),
        );
        expect(fallback.toMap(), PolicyCapabilities.unsupported.toMap());
      }

      await expectLater(
        RoutingPolicyBridge.queryPolicyCapabilities(
          (_, _) async => {
            'manifest': 1,
            'selection': 1,
            'reload': 1,
            'dns': 1,
            'clashGroupImport': 0,
            'unexpected': 1,
          },
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
    });

    test('bridge asserts version markers on every FFI and backup v2 call', () {
      expect(
        () => assertPolicyVersion({'policyVersion': 2}),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => assertBackupVersion({'version': 1}),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => RoutingPolicyBridge.routingPolicyImpact(
          (_, _) => {'revision': 1},
          revision: 1,
          policyGroups: const [],
          profiles: const [],
          perAppTargets: const [],
          sourceAssignments: const [],
          mutations: const [
            {'kind': 'deleteGroup', 'groupId': 'g1'},
          ],
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => RoutingPolicyBridge.reconcileRoutingPolicy(
          (_, _) => {'policyVersion': 1, 'revision': 99},
          revision: 1,
          catalogNodes: const [],
          profiles: const [],
          policyGroups: const [],
          bindings: const [],
        ),
        throwsPolicyCode('policy_revision_conflict'),
      );
      expect(
        () => RoutingPolicyBridge.routingPolicyBudget(
          (_, _) => {'policyVersion': 1},
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => RoutingPolicyBridge.exportRoutingProfile(
          (_, _) => {'policyVersion': 1, 'status': 'ok'},
          profile: const {'Name': 'P'},
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => RoutingPolicyBridge.sanitizeCatalogBackupV2(
          (_, _) => {'version': 1, 'catalog': {}, 'excluded': {}},
          catalog: const {'version': 2},
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => RoutingPolicyBridge.validateCatalogBackupV2(
          (_, _) => {'version': 2, 'catalog': {}},
          catalog: const {'version': 2},
          remapIds: true,
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
    });

    test('a refusal surfaces as the code the shared code gives it', () {
      for (final code in {...policyErrorCodes, 'invalid_backup'}) {
        for (final operation in ['routingPolicyImpact', 'compileProfile']) {
          expect(
            domainFailureCode(
              operation,
              ElarniDomainFailure(
                ELARNI_STATUS_INVALID_ARGUMENT,
                'refused',
                code: code,
              ),
            ),
            code,
          );
        }
      }
      // Without a code of the policy's, the operation decides.
      for (final (operation, code, expected) in [
        ('exportRoutingProfile', null, 'policy_invalid'),
        ('validateCatalogBackupV2', null, 'invalid_backup'),
        ('compileProfile', null, 'unsupported_profile'),
        ('importRouting', 'invalidRouting', 'invalid_routing'),
      ]) {
        expect(
          domainFailureCode(
            operation,
            ElarniDomainFailure(
              ELARNI_STATUS_INVALID_ARGUMENT,
              'refused',
              code: code,
            ),
          ),
          expected,
        );
      }
    });
  });

  group('F7 capability intersection and automatic group gating', () {
    test('rejects fallback/url-test and forged capability keys when disabled', () {
      expect(
        intersectPolicyGroupImportVersion(
          releaseGate: hostPolicyGroupImportReleaseCap,
          helperCap: 1,
          domainCap: 1,
        ),
        0,
      );
      expect(
        intersectPolicyGroupImportVersion(
          releaseGate: 1,
          helperCap: 1,
          domainCap: 1,
        ),
        1,
      );

      final selectCfg = _vlessNode(
        'n1',
        groups: [
          {
            'name': 'Manual',
            'type': 'select',
            'options': ['proxy'],
            'selected': 'proxy',
          },
        ],
      )['config'];
      validateImportedPolicyGroups(selectCfg, policyGroupImportVersion: 0);

      for (final kind in const ['fallback', 'url-test']) {
        final autoCfg = _vlessNode(
          'n2',
          groups: [
            {
              'name': 'Auto',
              'type': kind,
              'options': ['proxy'],
            },
          ],
        )['config'];
        expect(
          () => validateImportedPolicyGroups(
            autoCfg,
            policyGroupImportVersion: 0,
          ),
          throwsPolicyCode('unsupported_profile'),
        );
        validateImportedPolicyGroups(autoCfg, policyGroupImportVersion: 1);
      }

      // Forged capability keys in config JSON must always be rejected.
      for (final forged in const [
        'policyGroupImportVersion',
        'allowBuiltinProbeSubstitution',
        'clashGroupImport',
      ]) {
        expect(
          () => validateImportedPolicyGroups(
            {
              ...catalogMap(_vlessNode('n3')['config']),
              forged: 1,
            },
            policyGroupImportVersion: 0,
          ),
          throwsPolicyCode('unsupported_profile'),
        );
      }
    });
  });

  group('Compiled dependency keys and policy geodata selectors', () {
    test('dependency key invalidates on referenced server, group, or list revision change', () {
      final route = <String, Object?>{
        'id': 'r1',
        'enabled': true,
        'assetRevision': 'a1',
        'lists': {
          'm1': ['example.com'],
        },
        'managedRevisions': {'m1': managedListRevision(const ['example.com'])},
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'c1',
              'domains': ['domain:work.example'],
              'ips': <String>[],
              'target': {'kind': 'group', 'groupId': 'g1'},
            },
            {
              'kind': 'managed',
              'sourceId': 'm1',
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 'sub2', 'nodeId': 's2'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      };
      final groups = <CatalogMap>[
        {
          'id': 'g1',
          'name': 'Work',
          'strategy': 'select',
          'selectedMemberId': 'mb1',
          'members': [
            {
              'id': 'mb1',
              'server': {'subscriptionId': 'sub2', 'nodeId': 's1'},
            },
          ],
        },
      ];
      List<CatalogMap> sources({
        String s1Host = 's1.example',
        String s2Host = 's2.example',
        String unrelatedHost = 'u.example',
      }) => [
        {
          'id': 'sub1',
          'nodes': [_vlessNode('primary'), _vlessNode('unrelated', host: unrelatedHost)],
        },
        {
          'id': 'sub2',
          'nodes': [
            _vlessNode('s1', host: s1Host),
            _vlessNode('s2', host: s2Host),
          ],
        },
      ];

      final baseKey = computeCompiledDependencyKey(
        route: route,
        policyGroups: groups,
        sources: sources(),
      );
      expect(baseKey, isNotEmpty);

      // Unrelated server change leaves digest unchanged.
      expect(
        computeCompiledDependencyKey(
          route: route,
          policyGroups: groups,
          sources: sources(unrelatedHost: 'other.example'),
        ),
        baseKey,
      );
      // Referenced group member server change invalidates digest.
      expect(
        computeCompiledDependencyKey(
          route: route,
          policyGroups: groups,
          sources: sources(s1Host: 's1-new.example'),
        ),
        isNot(baseKey),
      );
      // Referenced direct rule server change invalidates digest.
      expect(
        computeCompiledDependencyKey(
          route: route,
          policyGroups: groups,
          sources: sources(s2Host: 's2-new.example'),
        ),
        isNot(baseKey),
      );
      // Managed list revision change invalidates digest.
      expect(
        computeCompiledDependencyKey(
          route: {
            ...route,
            'managedRevisions': {
              'm1': managedListRevision(const ['example.com', 'two.example']),
            },
          },
          policyGroups: groups,
          sources: sources(),
        ),
        isNot(baseKey),
      );
    });

    test('DesktopAutomation.geodataNames collects policy rules and cross-source targets', () {
      final targetNode = _vlessNode('n2');
      targetNode['config'] = {
        ...catalogMap(targetNode['config']),
        'routing': {
          'rules': [
            {
              'type': 'field',
              'domain': ['geosite:target-only'],
              'outboundTag': 'proxy',
            },
          ],
        },
      };
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'version': 2,
          'revision': 1,
          'policyGroups': [
            {
              'id': 'g1',
              'name': 'G1',
              'strategy': 'select',
              'selectedMemberId': 'm1',
              'members': [
                {
                  'id': 'm1',
                  'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
                },
              ],
            },
          ],
          'subscriptions': [
            {
              'id': 's1',
              'name': 'S1',
              'nodes': [_vlessNode('n1')],
            },
            {
              'id': 's2',
              'name': 'S2',
              'nodes': [targetNode],
            },
          ],
          'profiles': [
            {
              'id': 'p1',
              'enabled': true,
              'profile': {'Name': 'P1'},
              'routeModel': {'rules': const <Object?>[]},
              'policy': {
                'version': 1,
                'rules': [
                  {'kind': 'builtin', 'action': 'block'},
                  {
                    'kind': 'custom',
                    'id': 'c1',
                    'domains': ['geosite:youtube'],
                    'ips': ['geoip:us'],
                    'target': {'kind': 'group', 'groupId': 'g1'},
                  },
                  {
                    'kind': 'custom',
                    'id': 'c2',
                    'domains': ['geosite:cn', '!geosite:google'],
                    'ips': ['geoip:ru', 'geoip:!private'],
                    'target': {'kind': 'direct'},
                  },
                  {'kind': 'builtin', 'action': 'proxy'},
                  {'kind': 'builtin', 'action': 'direct'},
                ],
              },
            },
          ],
          'assignments': {'s1': 'p1'},
        },
        (_, _) async => {},
        (_, _) => {},
      );
      final payload = DesktopAutomation.geodataRequirementsPayload(
        catalog,
        catalog.route('p1'),
      );
      final rules = catalogList(catalogMap(payload['routeModel'])['rules']);
      expect(
        rules,
        containsAll([
          {
            'action': 'proxy',
            'domains': ['geosite:youtube'],
            'ips': ['geoip:us'],
          },
          {
            'action': 'direct',
            'domains': ['geosite:cn', '!geosite:google'],
            'ips': ['geoip:ru', 'geoip:!private'],
          },
        ]),
      );
      expect(
        jsonEncode(payload['servers']),
        contains('geosite:target-only'),
      );
    });

    group('a tunnel under policies', () {
      const dns = {
        'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU', 'DomesticDNSIP': '1.1.1.1',
      };
      CatalogMap to(String node) => {
        'kind': 'server',
        'server': {'subscriptionId': 's-$node', 'nodeId': node},
      };
      CatalogMap custom(String id, CatalogMap target) => {
        'kind': 'custom', 'id': id, 'domains': ['full:$id.example'], 'ips': const <String>[], 'target': target,
      };
      CatalogMap route(String id, List<CatalogMap>? rules, {CatalogMap profile = const {}, CatalogMap lists = const {}}) => {
        'id': id, 'name': id, 'enabled': true, 'lists': lists,
        'profile': {...dns, ...profile},
        'routeModel': liveDomain('mergeManagedRouting', {'profile': {...dns, ...profile}, 'lists': lists})['routeModel'],
        if (rules != null)
          'policy': {
            'version': 1,
            'rules': [...rules, for (final action in ['block', 'proxy', 'direct']) {'kind': 'builtin', 'action': action}],
          },
      };
      DesktopCatalog catalogOf(List<CatalogMap> routes, Map<String, String> assigned, {List<String> hidden = const [], String selected = 'a', CatalogMap? routing}) => DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'version': 2, 'revision': 7, 'policyGroups': const <Object?>[], 'policyBindings': const <Object?>[],
          'selectedNodeId': selected,
          'subscriptions': [
            for (final id in ['a', 'b', 'c', 'd'])
              {
                'id': 's-$id', 'name': id,
                hidden.contains(id) ? 'hiddenNodes' : 'nodes': [
                  if (_vlessNode(id, host: '$id.example') case final node)
                    {...node, 'config': {...catalogMap(node['config']), 'routing': ?routing}},
                ],
              },
          ],
          'profiles': routes,
          'assignments': {for (final MapEntry(:key, :value) in assigned.entries) 's-$key': value},
        },
        (_, _) async => {},
        liveDomain,
      );
      // What the compiler is asked, by the server and [backups]; its own answer must be a config.
      CatalogMap asked(DesktopCatalog catalog, {List<String> backups = const []}) {
        late CatalogMap request;
        final reply = DesktopProxy.compileProfileForTest((op, payload) {
          if (op == 'compileProfile') request = copyCatalog(payload);
          return liveDomain(op, payload);
        }, catalog, catalog.node('a'), backups: backups);
        expect(reply['configUtf8'], isNotEmpty);
        return {...request, 'reply': reply};
      }

      List<Object?> rules(Object? model) => [
        for (final rule in catalogList(catalogMap(model)['rules'])) [rule['id'], rule['target']],
      ];

      test('is not started without a list its rules need, but is with an empty one', () {
        DesktopCatalog listed(CatalogMap lists) => catalogOf([
          route('r', [{'kind': 'managed', 'sourceId': 'm1', 'target': to('b')}], lists: lists, profile: {
            'ManagedSources': [
              {'id': 'm1', 'url': 'https://lists.example/corp.txt', 'destination': 'block', 'matchMode': 'subdomains'},
            ],
          }),
        ], {'a': 'r'});
        expect(() => asked(listed(const {})), throwsPolicyCode('policy_assets_missing'));
        expect(rules(asked(listed(const {'m1': <Object?>[]}))['routesV2']), isEmpty);
        final request = asked(listed(const {'m1': ['domain:corp.example']}));
        expect(rules(request['routesV2']), [
          ['managed:m1', {'kind': 'server', 'slot': 0}],
        ]);
        final servers = catalogList(catalogMap(catalogMap(request['runtime'])['policyRouting'])['servers']);
        expect(servers.single['server'], _vlessNode('b', host: 'b.example')['config']);
        expect(catalogMap(request['reply'])['policyServerSlots'], [to('b')['server']]);
        // A hidden server is none.
        expect(
          () => asked(catalogOf([route('r', [custom('x', to('b'))])], {'a': 'r'}, hidden: ['b'])),
          throwsPolicyCode('policy_reference_missing'),
        );
      });

      test('gives its core the rules of its backups\' policies', () {
        final own = route('own', [custom('mine', to('c'))]), other = route('other', [custom('its', to('d'))]);
        final plain = route('plain', null, profile: {'DirectSites': ['full:direct.example']});
        final request = asked(catalogOf([own, other, plain], {'a': 'own', 'b': 'own', 'c': 'other', 'd': 'plain'}), backups: ['b', 'c', 'd']);
        expect(rules(request['routesV2']), [
          ['mine', {'kind': 'server', 'slot': 0}],
        ]);
        final candidates = catalogList(catalogMap(request['runtime'])['failoverCandidates']);
        expect(candidates[0]['sameRoutes'], isTrue);
        expect(rules(candidates[1]['routesV2']), [
          ['its', {'kind': 'server', 'slot': 1}],
        ]);
        expect(candidates[2]['routes'], plain['routeModel']);

        // The server's own profile has no policy, or there is none: the backup's still holds.
        for (final assigned in [{'a': 'plain', 'c': 'other'}, {'c': 'other'}]) {
          final request = asked(catalogOf([other, plain], assigned), backups: ['c']);
          expect(rules(request['routesV2']), assigned.length == 1 ? isEmpty : [['builtin:direct', {'kind': 'direct'}]]);
          expect(rules(catalogList(catalogMap(request['runtime'])['failoverCandidates']).single['routesV2']), [
            ['its', {'kind': 'server', 'slot': 0}],
          ]);
        }

        // One without a profile beside it stands behind the server too.
        final mixed = asked(catalogOf([other, plain], {'a': 'plain', 'c': 'other'}), backups: ['c', 'd']);
        expect(catalogMap(mixed['reply'])['failover'], isNotNull);
        final behind = catalogList(catalogMap(mixed['runtime'])['failoverCandidates']);
        expect([for (final candidate in behind) candidate.containsKey('routes')], [false, false]);

        // Reloaded after its core moved to a backup, which is selected since: the rules are still each server's own.
        final moved = asked(catalogOf([own, other], {'a': 'own', 'c': 'other'}, selected: 'c'), backups: ['c']);
        final active = catalogList(catalogMap(moved['runtime'])['failoverCandidates']).single;
        expect(active.containsKey('sameRoutes'), isFalse);
        expect(rules(active['routesV2']), [
          ['its', {'kind': 'server', 'slot': 1}],
        ]);

        // A server without a profile keeps its provider's rules as they are, whatever its backups have.
        final provided = catalogOf([other], {'c': 'other'}, routing: {'domainStrategy': 'IPOnDemand'});
        final compiled = jsonDecode(catalogMap(asked(provided, backups: ['c'])['reply'])['configUtf8']! as String) as Map;
        expect(catalogMap(compiled['routing'])['domainStrategy'], 'IPOnDemand');

        // One whose own start would be refused for a missing list is no backup of the core.
        final unready = catalogOf([
          own,
          route('other', [{'kind': 'managed', 'sourceId': 'm1', 'target': to('d')}], profile: {
            'ManagedSources': [
              {'id': 'm1', 'url': 'https://lists.example/corp.txt', 'destination': 'block', 'matchMode': 'subdomains'},
            ],
          }),
        ], {'a': 'own', 'b': 'own', 'c': 'other'});
        final config = {'enabled': true, 'policy': 'orderedFallback', 'nodeIDs': ['a', 'b', 'c', 'd']};
        expect(DesktopAutomation.coreBackups(config, unready), ['b', 'd']);
      });
    });

    test('sanitizeHappProfileMap and exportRoutingProfile strip nulls and managed list revisions', () {
      final dirty = <String, Object?>{
        'Name': null,
        'LastUpdated': null,
        'GlobalProxy': 'true',
        'RouteOrder': 'block-proxy-direct',
        'ManagedSources': [
          {
            'id': 'm1',
            'url': 'https://lists.example/a.txt',
            'destination': 'block',
            'matchMode': 'domain',
            'extraNull': null,
          },
        ],
        'DnsLookups': {
          'Version': 1,
          'SystemDomains': null,
          'Resolvers': [
            {'Type': 'DoU', 'Address': '1.1.1.1', 'Name': null},
          ],
        },
        'DnsHosts': {'example.com': '1.2.3.4', 'bad.example': null},
      };
      final clean = sanitizeHappProfileMap(dirty);
      expect(clean.containsKey('Name'), isFalse);
      expect(clean.containsKey('LastUpdated'), isFalse);
      expect(catalogList(clean['ManagedSources']).single.containsKey('extraNull'), isFalse);
      expect(catalogMap(clean['DnsLookups']).containsKey('SystemDomains'), isFalse);
      expect(
        catalogList(catalogMap(clean['DnsLookups'])['Resolvers']).single.containsKey('Name'),
        isFalse,
      );
      expect(catalogMap(clean['DnsHosts']), {'example.com': '1.2.3.4'});

      CatalogMap? capturedPayload;
      RoutingPolicyBridge.exportRoutingProfile(
        (op, payload) {
          capturedPayload = copyCatalog(payload);
          return {'policyVersion': 1, 'status': 'exact', 'representable': true};
        },
        profile: dirty,
        managedLists: {
          'm1': {
            'state': 'ready',
            'domains': ['domain:a.example'],
            'revision': 'abc123',
          },
        },
      );
      final sentProfile = catalogMap(capturedPayload!['profile']);
      expect(sentProfile.containsKey('Name'), isFalse);
      expect(sentProfile.containsKey('LastUpdated'), isFalse);
      final sentManaged = catalogMap(capturedPayload!['managedLists']);
      expect(sentManaged['m1'], {
        'state': 'ready',
        'domains': ['domain:a.example'],
      });
      expect(catalogMap(sentManaged['m1']).containsKey('revision'), isFalse);
    });

    test('policy compilation asserts policyVersion == 1 and fails closed when missing or mismatched', () {
      CatalogMap buildCatalog({required bool withPolicy}) => {
        ...DesktopCatalog.empty(),
        if (withPolicy) ...{
          'version': 2,
          'revision': 1,
          'policyGroups': const <Object?>[],
          'policyBindings': const <Object?>[],
        },
        'selectedNodeId': 'n1',
        'subscriptions': [
          {
            'id': 's1',
            'name': 'S1',
            'nodes': [_vlessNode('n1')],
          },
          {
            'id': 's2',
            'name': 'S2',
            'nodes': [_vlessNode('n2', host: 'b.example')],
          },
        ],
        'profiles': [
          {
            'id': 'p1',
            'name': 'P1',
            'enabled': true,
            'profile': {
              'Name': 'P1', 'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1',
              'DomesticDNSType': 'DoU', 'DomesticDNSIP': '1.1.1.1',
            },
            'routeModel': {'rules': const <Object?>[], 'fallbackAction': 'proxy'},
            if (withPolicy)
              'policy': {
                'version': 1,
                'rules': [
                  {'kind': 'builtin', 'action': 'block'},
                  {
                    'kind': 'custom',
                    'id': 'c1',
                    'domains': ['domain:work.example'],
                    'ips': const <String>[],
                    'target': {
                      'kind': 'server',
                      'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
                    },
                  },
                  {'kind': 'builtin', 'action': 'proxy'},
                  {'kind': 'builtin', 'action': 'direct'},
                ],
              },
          },
        ],
        'assignments': {'s1': 'p1'},
      };

      CatalogMap mockDomain(
        String op,
        CatalogMap payload, {
        Object? compilePolicyVersion,
      }) {
        if (op == 'settingsPlan' || op == 'policyNodeFacts' || op == 'policyPlan') {
          return liveDomain(op, payload);
        }
        if (op == 'compileProfile') {
          return {
            'configUtf8': '{"outbounds":[]}',
            if (compilePolicyVersion != null)
              'policyVersion': compilePolicyVersion,
          };
        }
        return const {};
      }

      // Policy compile missing policyVersion -> fails closed with policy_runtime_unsupported.
      final catPolicyMissing = DesktopCatalog(
        buildCatalog(withPolicy: true),
        (_, _) async => {},
        (op, p) => mockDomain(op, p),
      );
      expect(
        () => DesktopProxy.compileProfileForTest(
          (op, p) => mockDomain(op, p),
          catPolicyMissing,
          catPolicyMissing.node('n1'),
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );

      // Policy compile returning wrong policyVersion (2) -> fails closed.
      expect(
        () => DesktopProxy.compileProfileForTest(
          (op, p) => mockDomain(op, p, compilePolicyVersion: 2),
          catPolicyMissing,
          catPolicyMissing.node('n1'),
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );

      // Policy compile returning policyVersion == 1 -> succeeds.
      final okReply = DesktopProxy.compileProfileForTest(
        (op, p) => mockDomain(op, p, compilePolicyVersion: 1),
        catPolicyMissing,
        catPolicyMissing.node('n1'),
      );
      expect(okReply['policyVersion'], 1);

      // Non-policy v1 compile without policyVersion marker still succeeds.
      final catV1 = DesktopCatalog(
        buildCatalog(withPolicy: false),
        (_, _) async => {},
        (op, p) => mockDomain(op, p),
      );
      final v1Reply = DesktopProxy.compileProfileForTest(
        (op, p) => mockDomain(op, p),
        catV1,
        catV1.node('n1'),
      );
      expect(v1Reply['configUtf8'], '{"outbounds":[]}');
    });

    test('PR 36 build-time release checkpoints, capability intersection, and fail-closed gating', () {
      // Compiled checkpoint flags stay internally consistent regardless of stage.
      const compiled = hostPolicyReleaseCheckpoint;
      expect(hostFixedTargetsReleaseEnabled, compiled.fixedTargetsEnabled);
      expect(hostPolicyGroupsReleaseEnabled, compiled.policyGroupsEnabled);
      expect(hostPolicyGroupImportReleaseCap, compiled.policyGroupImportReleaseCap);

      // Parse helper is case-sensitive and fails closed to legacy on unknown values.
      expect(PolicyReleaseCheckpoint.parseBuildFlag('legacy'), PolicyReleaseCheckpoint.legacy);
      expect(PolicyReleaseCheckpoint.parseBuildFlag('fixed'), PolicyReleaseCheckpoint.fixed);
      expect(PolicyReleaseCheckpoint.parseBuildFlag('groups'), PolicyReleaseCheckpoint.groups);
      expect(PolicyReleaseCheckpoint.parseBuildFlag(''), PolicyReleaseCheckpoint.legacy);
      expect(PolicyReleaseCheckpoint.parseBuildFlag('GROUPS'), PolicyReleaseCheckpoint.legacy);
      expect(PolicyReleaseCheckpoint.parseBuildFlag('experimental'), PolicyReleaseCheckpoint.legacy);

      // Capability intersection across legacy / fixed / groups, old helpers, and unknown future manifest versions.
      const fullHelper = PolicyCapabilities(
        manifest: 1,
        selection: 1,
        reload: 1,
        dns: 1,
        clashGroupImport: 1,
      );
      const oldHelper = PolicyCapabilities(
        manifest: 1,
        selection: 1,
        reload: 1,
        dns: 1,
        clashGroupImport: 0,
      );
      const futureManifestHelper = PolicyCapabilities(
        manifest: 2,
        selection: 1,
        reload: 1,
        dns: 1,
        clashGroupImport: 1,
      );
      const farFutureManifestHelper = PolicyCapabilities(
        manifest: 99,
        selection: 1,
        reload: 1,
        dns: 1,
        clashGroupImport: 1,
      );
      final legacyCaps = intersectReleasePolicyCapabilities(
        checkpoint: PolicyReleaseCheckpoint.legacy,
        helper: fullHelper,
      );
      expect(legacyCaps.manifest, 0);
      expect(legacyCaps.supportsManifest, isFalse);
      expect(legacyCaps.selection, 0);
      expect(legacyCaps.clashGroupImport, 0);

      final fixedCaps = intersectReleasePolicyCapabilities(
        checkpoint: PolicyReleaseCheckpoint.fixed,
        helper: fullHelper,
      );
      expect(fixedCaps.manifest, 1);
      expect(fixedCaps.supportsManifest, isTrue);
      expect(fixedCaps.selection, 0);
      expect(fixedCaps.reload, 1);
      expect(fixedCaps.dns, 1);
      expect(fixedCaps.clashGroupImport, 0);

      // Unknown future manifest versions MUST NOT be clamped down to 1; they fail closed.
      for (final helper in [futureManifestHelper, farFutureManifestHelper]) {
        for (final stage in [PolicyReleaseCheckpoint.fixed, PolicyReleaseCheckpoint.groups]) {
          final intersected = intersectReleasePolicyCapabilities(
            checkpoint: stage,
            helper: helper,
          );
          expect(intersected.manifest, 0);
          expect(intersected.supportsManifest, isFalse);
          expect(intersected.selection, 0);
          expect(intersected.clashGroupImport, 0);
        }
      }
      expect(fullHelper.intersect(futureManifestHelper).supportsManifest, isFalse);

      // Old helper stays closed even in groups release.
      final groupsOldCaps = intersectReleasePolicyCapabilities(
        checkpoint: PolicyReleaseCheckpoint.groups,
        helper: oldHelper,
      );
      expect(groupsOldCaps.selection, 1);
      expect(groupsOldCaps.clashGroupImport, 0);

      final groupsFullCaps = intersectReleasePolicyCapabilities(
        checkpoint: PolicyReleaseCheckpoint.groups,
        helper: fullHelper,
      );
      expect(groupsFullCaps.manifest, 1);
      expect(groupsFullCaps.supportsManifest, isTrue);
      expect(groupsFullCaps.selection, 1);
      expect(groupsFullCaps.clashGroupImport, 1);

      // Production DesktopCatalog (default constructor) enforces hostPolicyReleaseCheckpoint on saveRoutingProfileWithPolicy.
      final baseData = <String, Object?>{
        ...DesktopCatalog.empty(),
        'subscriptions': [
          {
            'id': 's1',
            'name': 'Sub 1',
            'nodes': [
              {
                'id': 'n1',
                'name': 'Node 1',
                'format': 'xrayProfile',
                'config': {
                  'outbounds': [
                    {'protocol': 'vless', 'settings': {'address': '198.51.100.1', 'port': 443}},
                  ],
                },
              },
            ],
          },
        ],
        'profiles': [
          {
            'id': 'r1',
            'name': 'R1',
            'enabled': true,
            'profile': {'Name': 'R1', 'RouteOrder': 'block-proxy-direct'},
            'original': {'Name': 'R1', 'RouteOrder': 'block-proxy-direct'},
            'routeModel': {'rules': const <Object?>[]},
          },
        ],
      };
      final fixedPolicyDoc = <String, Object?>{
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'c1',
            'domains': ['domain:fixed.example'],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's1', 'nodeId': 'n1'},
            },
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      };
      final groupPolicyDoc = <String, Object?>{
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'cg1',
            'domains': ['domain:group.example'],
            'target': {'kind': 'group', 'groupId': 'g1'},
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      };
      CatalogMap stubDomain(String op, CatalogMap payload) => switch (op) {
        'decodeRouting' => {'import': {'profile': jsonDecode(payload['content']! as String)}},
        _ => {'policyVersion': 1},
      };
      final prodCatalog = DesktopCatalog(
        copyCatalog(baseData),
        (_, _) async => {},
        stubDomain,
      );
      expect(prodCatalog.releaseCheckpoint, compiled);
      if (!compiled.fixedTargetsEnabled) {
        expect(
          () => prodCatalog.saveRoutingProfileWithPolicy(
            '{"Name":"R1","RouteOrder":"block-proxy-direct"}',
            updateId: 'r1',
            policy: fixedPolicyDoc,
          ),
          throwsPolicyCode('policy_runtime_unsupported'),
        );
        expect(
          () => prodCatalog.saveRoutingProfileWithPolicy(
            '{"Name":"R2","RouteOrder":"block-proxy-direct"}',
            asNew: true,
            policy: fixedPolicyDoc,
          ),
          throwsPolicyCode('policy_runtime_unsupported'),
        );
        expect(prodCatalog.data['version'], catalogVersionV1);
      }
      final fixedCatalog = DesktopCatalog(
        copyCatalog(baseData),
        (_, _) async => {},
        stubDomain,
        releaseCheckpoint: PolicyReleaseCheckpoint.fixed,
      );
      expect(
        () => fixedCatalog.saveRoutingProfileWithPolicy(
          '{"Name":"R1","RouteOrder":"block-proxy-direct"}',
          updateId: 'r1',
          policy: groupPolicyDoc,
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(fixedCatalog.data['version'], catalogVersionV1);

      // Backup activation enforcement across checkpoints.
      final fixedOnlyBackup = <String, Object?>{
        'version': 2,
        'subscriptions': const <Object?>[],
        'policyGroups': const <Object?>[],
        'routes': [
          {
            'id': 'r1',
            'policy': {
              'version': 1,
              'rules': [
                {'kind': 'builtin', 'action': 'block'},
                {
                  'kind': 'custom',
                  'id': 'c1',
                  'domains': ['domain:fixed.example'],
                  'target': {
                    'kind': 'server',
                    'server': {'subscriptionId': 's1', 'nodeId': 'n1'},
                  },
                },
                {'kind': 'builtin', 'action': 'proxy'},
                {'kind': 'builtin', 'action': 'direct'},
              ],
            },
          },
        ],
      };
      final groupBackup = <String, Object?>{
        'version': 2,
        'subscriptions': const <Object?>[],
        'policyGroups': [
          {'id': 'g1', 'name': 'G1', 'strategy': 'select', 'members': const <Object?>[]},
        ],
        'routes': const <Object?>[],
      };

      expect(
        () => enforcePolicyCheckpointForBackupActivation(
          checkpoint: PolicyReleaseCheckpoint.legacy,
          backupCatalog: fixedOnlyBackup,
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      expect(
        () => enforcePolicyCheckpointForBackupActivation(
          checkpoint: PolicyReleaseCheckpoint.fixed,
          backupCatalog: groupBackup,
        ),
        throwsPolicyCode('policy_runtime_unsupported'),
      );
      // Fixed checkpoint admits fixed-only backup; groups checkpoint admits group backup.
      enforcePolicyCheckpointForBackupActivation(
        checkpoint: PolicyReleaseCheckpoint.fixed,
        backupCatalog: fixedOnlyBackup,
      );
      enforcePolicyCheckpointForBackupActivation(
        checkpoint: PolicyReleaseCheckpoint.groups,
        backupCatalog: groupBackup,
      );
    });
  });
}
