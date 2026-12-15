import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:flutter_test/flutter_test.dart';

bool _isExt(String s) => RegExp(r'^!*(ext|ext-ip|ext-site|ext-domain):', caseSensitive: false).hasMatch(s);
bool _isNeg(String s) => s.startsWith('!') || RegExp(r'^(geoip|geosite):!', caseSensitive: false).hasMatch(s);

void main() {
  test('geodataRequirements fixture matches DesktopAutomation parity', () {
    final cases = ((jsonDecode(File('native/elarni-domain/tests/fixtures/geodata_requirements.json').readAsStringSync()) as Map)['cases']! as List).cast<Map<String, Object?>>();
    expect(cases.length, greaterThanOrEqualTo(15));
    final digests = <String, String>{};
    for (final tc in cases) {
      final name = tc['name']! as String, payload = (tc['payload']! as Map).cast<String, Object?>(), want = (tc['response']! as Map).cast<String, Object?>();
      digests[name] = want['digest']! as String;
      final catalog = DesktopCatalog(DesktopCatalog.empty(), (m, _) async => throw StateError(m), (o, _) => throw StateError(o));
      List<Map<String, Object?>> nodes(String p, Object? v) => [for (final (i, s) in (v as List? ?? const []).indexed) {'id': '$p-$i', 'format': 'xrayProfile', 'config': s}];
      final subs = <Map<String, Object?>>[{'id': 'src-own', 'nodes': nodes('own', payload['servers'])}];
      final assign = <String, Object?>{'src-own': 'own'};
      final relRoutes = <Map<String, Object?>>[];
      for (final (i, rel) in ((payload['relatedProfiles'] as List? ?? const []).cast<Map<String, Object?>>()).indexed) {
        subs.add({'id': 'src-rel-$i', 'nodes': nodes('rel-$i', rel['servers'])});
        assign['src-rel-$i'] = 'rel-$i';
        relRoutes.add({'id': 'rel-$i', 'enabled': true, 'routeModel': rel['routeModel'] ?? {}});
      }
      catalog.data..['subscriptions'] = subs..['assignments'] = assign;
      final (:needed, :skipped) = DesktopAutomation.geodataNames(catalog, {'id': 'own', 'enabled': true, 'routeModel': payload['routeModel'] ?? {}});
      final dartOpt = {...skipped};
      final incRelExt = payload['includeRelatedExternal'] != false;
      final presExtCase = payload['preserveExternalCase'] == true;
      String normExt(String s) { final bare = s.replaceFirst(RegExp('^!+'), ''); return presExtCase ? bare : bare.toLowerCase(); }
      if (payload['includeRelated'] != false) {
        for (final other in relRoutes) {
          final theirs = DesktopAutomation.geodataNames(catalog, other);
          for (final s in [...theirs.needed, ...theirs.skipped]) {
            if (!incRelExt && _isExt(s)) continue;
            dartOpt.add(DesktopAutomation.geodataList(s) ?? s);
          }
        }
      }
      final ownAll = [...needed, ...skipped];
      expect(ownAll.map(DesktopAutomation.geodataList).whereType<String>().toSet().toList()..sort(), want['lists'], reason: name);
      expect(ownAll.any(_isExt), want['hasExternal'], reason: name);
      final req = <String>{}, opt = <String>{};
      for (final s in needed) { if (_isExt(s)) { req.add(normExt(s)); } else if (DesktopAutomation.geodataList(s) case final l?) { req.add(l); } }
      for (final s in dartOpt) {
        if (_isExt(s)) { (skipped.contains(s) ? req : opt).add(normExt(s)); }
        else if (DesktopAutomation.geodataList(s) case final l?) { (skipped.contains(s) && _isNeg(s) ? req : opt).add(l); }
      }
      opt.removeAll(req);
      expect(req.toList()..sort(), want['selectors'], reason: '$name: selectors');
      expect(opt.toList()..sort(), want['optional'], reason: '$name: optional');
      if (name == 'negated selectors in direct and block are required; related negations stay optional') expect(skipped, containsAll(['!geoip:ru', 'geoip:!cn', '!!geoip:de']));
      if (name == 'mixed-case external selectors normalize to lowercase for Go reducer') expect(needed, contains('EXT:Custom.dat:Foo'));
      if (name == 'empty-code selectors are ignored') { expect(needed, containsAll(['geoip:', 'geosite:@cn'])); expect(DesktopAutomation.geodataList('geosite:@cn'), isNull); }
    }
    expect(digests['refresh invalidation: baseline'], digests['refresh invalidation: unrelated edit preserves digest']);
    expect(digests['refresh invalidation: baseline'], isNot(digests['refresh invalidation: related profile adds list']));
    expect(digests['related profiles included by default'], isNot(digests['related profiles excluded for iOS']));
    expect(digests['related profiles included by default'], digests['related profiles include external selectors for Dart/Android']);
    expect(digests['related profiles include external selectors for Dart/Android'], isNot(digests['related profiles exclude external selectors for macOS']));
    expect(digests['mixed-case external selector with list preserves case for Dart/Android'], isNot(digests['mixed-case external selector with list lowercases for Apple']));
  });
}
