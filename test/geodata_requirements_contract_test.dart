import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';
import 'support/fake_core.dart';
import 'support/live_domain.dart';

void main() {
  final cases = ((jsonDecode(File('native/elarni-domain/tests/fixtures/geodata_requirements.json').readAsStringSync()) as Map)['cases']! as List).cast<Map<String, Object?>>();

  test('geodataRequirements fixture drives Dart payload builder, decoder, and DesktopAutomation', () {
    expect(cases.length, greaterThanOrEqualTo(15));
    const links = {'Geoipurl': 'https://fixture.invalid/geoip.dat', 'Geositeurl': 'https://fixture.invalid/geosite.dat'};
    const otherLinks = {'Geoipurl': 'https://other.invalid/geoip.dat', 'Geositeurl': 'https://other.invalid/geosite.dat'};
    for (final tc in cases) {
      final name = tc['name']! as String;
      final payload = (tc['payload']! as Map).cast<String, Object?>();
      final want = (tc['response']! as Map).cast<String, Object?>();
      final disabled = name.startsWith('disabled profile'), incRel = payload['includeRelated'] != false;
      final wantServers = (payload['servers'] as List? ?? const []).toList();
      final wantRelated = [
        for (final rel in (payload['relatedProfiles'] as List? ?? const []).cast<Map<String, Object?>>())
          {'routeModel': rel['routeModel'] ?? <String, Object?>{}, 'servers': (rel['servers'] as List? ?? const []).toList()},
      ];
      CatalogMap? captured;
      String? capturedOp;
      final catalog = DesktopCatalog(DesktopCatalog.empty(), (m, _) async => throw StateError(m), (op, req) {
        capturedOp = op; captured = req; return want;
      });
      List<Map<String, Object?>> nodes(String prefix, Object? raw) => [
        for (final (i, s) in (raw as List? ?? const []).indexed) {'id': '$prefix-$i', 'format': 'xrayProfile', 'config': s},
        {'id': '$prefix-tg', 'format': 'telegram', 'config': {'url': 'https://t.me/proxy?server=geoip:ignored'}},
      ];
      final own = <String, Object?>{'id': 'own', 'enabled': !disabled, 'profile': links, 'routeModel': payload['routeModel'] ?? <String, Object?>{}};
      final subs = <Map<String, Object?>>[{'id': 'src-own', 'nodes': nodes('own', disabled ? const ['geoip:disabled-ignored'] : wantServers)}];
      final assign = <String, Object?>{'src-own': 'own'};
      final routes = <Map<String, Object?>>[
        own,
        {'id': 'other-links', 'enabled': true, 'profile': otherLinks, 'routeModel': {'rules': [{'action': 'proxy', 'ips': ['geoip:other-links']}]}},
        {'id': 'disabled-rel', 'enabled': false, 'profile': links, 'routeModel': {'rules': [{'action': 'proxy', 'ips': ['geoip:disabled-rel']}]}},
      ];
      for (final (i, rel) in wantRelated.indexed) {
        subs.add({'id': 'src-rel-$i', 'nodes': nodes('rel-$i', rel['servers'])});
        assign['src-rel-$i'] = 'rel-$i';
        routes.add({'id': 'rel-$i', 'enabled': true, 'profile': links, 'routeModel': rel['routeModel']});
      }
      catalog.data..['subscriptions'] = subs..['profiles'] = routes..['assignments'] = assign;

      final got = DesktopAutomation.geodataRequirements(catalog, own, includeRelated: disabled ? true : incRel);
      expect(capturedOp, 'geodataRequirements', reason: name);
      expect(captured, {
        'routeModel': payload['routeModel'] ?? <String, Object?>{},
        'servers': disabled ? const <Object?>[] : wantServers,
        'relatedProfiles': (!disabled && incRel) ? wantRelated : const <CatalogMap>[],
        'includeRelated': !disabled && incRel,
        'includeRelatedExternal': true,
        'preserveExternalCase': true,
      }, reason: '$name: payload');
      expect(got.selectors, want['selectors'], reason: '$name: selectors');
      expect(got.optional, want['optional'], reason: '$name: optional');
      expect(got.lists, want['lists'], reason: '$name: lists');
    }
  });

  test('decodeGeodataRequirements rejects unsupported schema versions and malformed replies', () {
    final valid = <String, Object?>{'schemaVersion': 1, 'selectors': ['geoip:us'], 'optional': <String>[], 'lists': ['geoip:us'], 'hasExternal': false, 'digest': 'abc123'};
    for (final broken in [
      {...valid, 'schemaVersion': 2}, {...valid}..remove('schemaVersion'),
      {...valid, 'selectors': [1]}, {...valid, 'optional': 'geoip:us'},
      {...valid, 'lists': null},
    ]) {
      expect(() => DesktopAutomation.decodeGeodataRequirements(broken),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_configuration')));
    }
  });

  test('DesktopProxy._assetSelectors sends Rust geodataRequirements to prepareRoutingAssets and detects related-profile changes', () async {
    CatalogMap resp(String name) => (cases.firstWhere((c) => c['name'] == name)['response']! as Map).cast<String, Object?>();
    final baseline = resp('refresh invalidation: baseline'), added = resp('refresh invalidation: related profile adds list');
    final ownModel = {'fallbackAction': 'proxy', 'rules': [{'action': 'proxy', 'ips': ['geoip:us']}]};
    final relBefore = {'rules': [{'action': 'proxy', 'ips': ['geoip:ru']}]};
    final relAfter = {'rules': [{'action': 'proxy', 'ips': ['geoip:ru', 'geoip:cn']}]};
    const links = {'Geoipurl': 'https://fixture.invalid/geoip.dat'};
    const ownRev = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    CatalogMap storedRoute(String id, String name, CatalogMap model, String rev) => {
      'id': id, 'name': name, 'source': 'local', 'edited': false, 'enabled': true,
      'profile': {...links, 'UseChunkFiles': 'true'}, 'original': {...links, 'UseChunkFiles': 'true'},
      'lists': <String, Object?>{}, 'routeModel': model, 'assetRevision': rev,
      'geofileStatus': 'ready', 'geofiles': <Object?>[], 'reductionStatus': 'ready', 'skippedGeodata': <Object?>[], 'geoFailures': 0,
    };
    var storageRev = 1, assetRev = 0;
    CatalogMap envelope = {'version': 1, 'committed': {...DesktopCatalog.empty(), 'profiles': [
      storedRoute('own', 'Own', ownModel, ownRev),
      storedRoute('rel', 'Rel', relBefore, 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210'),
    ]}};
    final prepared = <CatalogMap>[];
    CatalogMap domainStub(String op, CatalogMap payload) => switch (op) {
      'settingsPlan' || 'routePlan' || 'perAppRouting' => liveDomain(op, payload),
      'geodataRequirements' => catalogList(payload['relatedProfiles']).any((r) => jsonEncode(r['routeModel']) == jsonEncode(relAfter)) ? added : baseline,
      'decodeRouting' => {'import': {'action': 'add', 'profile': jsonDecode(payload['content']! as String)}},
      'mergeManagedRouting' => {'routeModel': relAfter},
      _ => throw StateError('unexpected domain op: $op'),
    };
    final proxy = DesktopProxy(
      corePath: '', domainPath: '',
      startProcess: (_) async => FakeSessionProcess((req) {
        if (req['method'] == 'prepareRoutingAssets') {
          prepared.add(copyCatalog(catalogMap(req['payload'])));
          return {'success': true, 'data': {'assetRevision': (++assetRev).toRadixString(16).padLeft(64, '0'), 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': <Object?>[], 'skippedGeodata': <Object?>[]}};
        }
        return {'success': true, 'data': <String, Object?>{}};
      }),
      catalogIO: (op, payload) async => switch (op) {
        'loadCatalog' => {'revision': 'r$storageRev', 'catalog': copyCatalog(envelope)},
        'saveCatalog' => () { storageRev++; envelope = copyCatalog(catalogMap(payload['catalog'])); return <String, Object?>{'revision': 'r$storageRev'}; }(),
        _ => <String, Object?>{},
      },
      platformIO: (_, _) async => {}, domainSync: domainStub, domainIO: (op, p) async => domainStub(op, p),
    );
    addTearDown(proxy.dispose);

    await proxy.control.updateRoutingProfile('rel', jsonEncode({'Name': 'Rel', ...links, 'UseChunkFiles': 'true', 'ProxyIp': ['geoip:ru', 'geoip:cn']}));
    final ownPrep = prepared.firstWhere((req) => req['previous'] == ownRev);
    expect(ownPrep['selectors'], added['selectors']);
    expect(ownPrep['optional'], added['optional']);
  });

  test('DesktopProxy asks to approve a geofile once and then sends the approval', () async {
    const url = 'http://127.0.0.1:8080/geosite.dat';
    CatalogMap envelope = {'version': 1, 'committed': {...DesktopCatalog.empty(), 'profiles': [
      {
        'id': 'route', 'name': 'Local', 'source': 'local', 'edited': false, 'enabled': true,
        'profile': {'Name': 'Local', 'Geositeurl': url}, 'original': {'Name': 'Local', 'Geositeurl': url},
        'lists': <String, Object?>{}, 'routeModel': <String, Object?>{'rules': <Object?>[]},
        'geofileStatus': 'pending', 'geofiles': <Object?>[], 'reductionStatus': 'disabled',
      },
    ]}};
    CatalogMap stored() => catalogList(catalogMap(envelope['committed'])['profiles']).single;
    var storageRev = 1;
    final sent = <Object?>[];
    final proxy = DesktopProxy(
      corePath: '', domainPath: '',
      startProcess: (_) async => FakeSessionProcess((req) {
        if (req['method'] != 'prepareRoutingAssets') return {'success': true, 'data': <String, Object?>{}};
        final approved = catalogMap(req['payload'])['approvedChains'];
        sent.add(approved);
        return {'success': true, 'data': approved == null
            ? {'file': 'geosite', 'warning': {'riskCodes': ['loopback_target'], 'chain': ['fingerprint'], 'destinations': ['http://127.0.0.1:8080']}}
            : {'assetRevision': 'a' * 64, 'geofileStatus': 'ready', 'reductionStatus': 'disabled', 'geofiles': <Object?>[], 'skippedGeodata': <Object?>[]}};
      }),
      catalogIO: (op, payload) async => switch (op) {
        'loadCatalog' => {'revision': 'r$storageRev', 'catalog': copyCatalog(envelope)},
        'saveCatalog' => () { storageRev++; envelope = copyCatalog(catalogMap(payload['catalog'])); return <String, Object?>{'revision': 'r$storageRev'}; }(),
        _ => <String, Object?>{},
      },
      platformIO: (_, _) async => {}, domainSync: liveDomain, domainIO: (op, p) async => liveDomain(op, p),
    );
    addTearDown(proxy.dispose);

    ResourceApproval? asked;
    try {
      await proxy.control.refreshRoutingGeofiles('route');
    } on PlatformException catch (error) {
      asked = ResourceApproval.of(error);
    }
    expect(asked?.url, url);
    expect(asked?.destinations, ['http://127.0.0.1:8080']);
    expect(stored()['geofileErrorCode'], 'approval_required');

    await proxy.control.refreshRoutingGeofiles('route', approved: asked);
    expect(stored()['geofileStatus'], 'ready');
    expect(stored()['geofileErrorCode'], isNull);
    await proxy.control.refreshRoutingGeofiles('route');
    expect(sent, [null, for (var i = 0; i < 2; i++) {'geosite': ['fingerprint']}]);
  });
}
