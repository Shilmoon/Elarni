import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/platform_services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'support/subscription_domain.dart';

final class _FakeCore implements Process {
  _FakeCore(Map<String, Object?> Function(Map<String, Object?>) answer) {
    stdin = _Sink((line) {
      if (!_exit.isCompleted) {
        _out.add(utf8.encode('${jsonEncode(answer(catalogMap(jsonDecode(line))))}\n'));
      }
      kill();
    }, kill);
  }
  final _out = StreamController<List<int>>();
  final _exit = Completer<int>();
  @override late final IOSink stdin;
  @override Stream<List<int>> get stdout => _out.stream;
  @override Stream<List<int>> get stderr => const Stream.empty();
  @override Future<int> get exitCode => _exit.future;
  @override int get pid => 1;
  @override bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) { _exit.complete(0); _out.close(); }
    return true;
  }
}

final class _Sink implements IOSink {
  _Sink(this._line, this._closed);
  final void Function(String) _line;
  final void Function() _closed;
  @override void writeln([Object? object = '']) => _line('$object');
  @override Future<void> flush() async {}
  @override Future<void> close() async => _closed();
  @override dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  final cases = ((jsonDecode(File('native/elarni-domain/tests/fixtures/geodata_requirements.json').readAsStringSync()) as Map)['cases']! as List).cast<Map<String, Object?>>();

  test('geodataRequirements fixture drives Dart payload builder, decoder, and DesktopAutomation', () {
    expect(cases.length, greaterThanOrEqualTo(15));
    const links = {'Geoipurl': 'https://fixture.invalid/geoip.dat', 'Geositeurl': 'https://fixture.invalid/geosite.dat'};
    const otherLinks = {'Geoipurl': 'https://other.invalid/geoip.dat', 'Geositeurl': 'https://other.invalid/geosite.dat'};
    final digests = <String, String>{};
    for (final tc in cases) {
      final name = tc['name']! as String;
      final payload = (tc['payload']! as Map).cast<String, Object?>();
      final want = (tc['response']! as Map).cast<String, Object?>();
      digests[name] = want['digest']! as String;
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
      expect(got.hasExternal, want['hasExternal'], reason: '$name: hasExternal');
      expect(got.digest, want['digest'], reason: '$name: digest');
    }
    expect(digests['refresh invalidation: baseline'], digests['refresh invalidation: unrelated edit preserves digest']);
    expect(digests['refresh invalidation: baseline'], isNot(digests['refresh invalidation: related profile adds list']));
    expect(digests['related profiles included by default'], isNot(digests['related profiles excluded for iOS']));
    expect(digests['related profiles included by default'], digests['related profiles include external selectors for Dart/Android']);
    expect(digests['related profiles include external selectors for Dart/Android'], isNot(digests['related profiles exclude external selectors for macOS']));
    expect(digests['mixed-case external selector with list preserves case for Dart/Android'], isNot(digests['mixed-case external selector with list lowercases for Apple']));
  });

  test('decodeGeodataRequirements rejects unsupported schema versions and malformed replies', () {
    final valid = <String, Object?>{'schemaVersion': 1, 'selectors': ['geoip:us'], 'optional': <String>[], 'lists': ['geoip:us'], 'hasExternal': false, 'digest': 'abc123'};
    for (final broken in [
      {...valid, 'schemaVersion': 2}, {...valid}..remove('schemaVersion'),
      {...valid, 'selectors': [1]}, {...valid, 'optional': 'geoip:us'},
      {...valid, 'lists': null}, {...valid, 'hasExternal': 'false'}, {...valid, 'digest': ''},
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
      'settingsPlan' => settingsPlanDomain(op, payload),
      'routePlan' => routePlanTestDomain(payload),
      'perAppRouting' => {
        'schemaVersion': 1,
        'ok': true,
        'ownPortRules': const <String>[],
        'cleanedMode': payload['mode'],
        'cleanedProcesses': payload['processes'],
        'cleanedTargets': payload['targets'],
      },
      'geodataRequirements' => catalogList(payload['relatedProfiles']).any((r) => jsonEncode(r['routeModel']) == jsonEncode(relAfter)) ? added : baseline,
      'decodeRouting' => {'import': {'action': 'add', 'profile': jsonDecode(payload['content']! as String)}},
      'mergeManagedRouting' => {'routeModel': relAfter},
      _ => throw StateError('unexpected domain op: $op'),
    };
    final proxy = DesktopProxy(
      corePath: '', domainPath: '',
      startProcess: (_) async => _FakeCore((req) {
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
}
