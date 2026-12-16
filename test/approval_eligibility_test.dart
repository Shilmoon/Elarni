import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/subscription_domain.dart';

const _fixturePath = 'native/elarni-domain/tests/fixtures/approval_eligibility.json';
const _allowedKeys = {'hasEntry', 'tokenMatches', 'subjectMatches', 'formatMatches', 'revisionMatches', 'now', 'expiresAt', 'strictExpiry', 'clearOnMismatch'};

String _key(Map<String, Object?> payload) => jsonEncode({
  for (final k in payload.keys.toList()..sort()) k: payload[k] is num ? (payload[k]! as num).toDouble() : payload[k],
});

void main() {
  final fixture = jsonDecode(File(_fixturePath).readAsStringSync()) as Map<String, Object?>;
  final cases = [for (final e in fixture['cases']! as List) Map<String, Object?>.from(e as Map)];
  final index = {
    for (final e in cases) _key(Map<String, Object?>.from(e['payload']! as Map)): Map<String, Object?>.from(e['response']! as Map),
  };

  test('approval_eligibility.json covers required non-secret scenarios', () {
    expect(fixture['operation'], 'approvalEligibility');
    expect(cases.length, greaterThanOrEqualTo(20));
    expect(index.length, cases.length);
    final reasons = <Object?>{};
    for (final entry in cases) {
      final payload = Map<String, Object?>.from(entry['payload']! as Map);
      final response = Map<String, Object?>.from(entry['response']! as Map);
      expect(payload.keys.every(_allowedKeys.contains), isTrue, reason: '${entry['name']}');
      expect(response.keys.toSet(), {'allowed', 'consume', 'reason'});
      reasons.add(response['reason']);
    }
    expect(reasons, {null, 'missing', 'tokenMismatch', 'subjectMismatch', 'formatMismatch', 'revisionChanged', 'expired'});
  });

  test('DesktopProxy replays approval_eligibility.json across valid, replay, wrong subscription, expiry and format mismatch', () async {
    var now = DateTime.fromMillisecondsSinceEpoch(1000 * 1000), revision = 1, round = 0;
    final payloads = <CatalogMap>[], chainsSent = <List<String>>[];
    String currentChain() => 'secret-fingerprint-$round';
    const secretUrlA = 'http://127.0.0.1/secret-a';
    CatalogMap source(String id, String url) => {
      'id': id, 'name': id, 'url': url, 'format': 'source',
      'links': {'json': '$url.json', 'clash': '$url.clash'}, 'status': 'pending', 'nodes': <Object?>[],
    };
    var committed = DesktopCatalog.empty()
      ..['subscriptions'] = [source('sub-a', secretUrlA), source('sub-b', 'http://127.0.0.1/secret-b')];

    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: 'unused-domain', clock: () => now, livenessTargets: const [],
      catalogIO: (method, payload) async => switch (method) {
        'loadCatalog' => {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}},
        'saveCatalog' => () { committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed'])); return {'revision': '${++revision}'}; }(),
        _ => {'revision': '$revision'},
      },
      platformIO: (_, _) async => {},
      domainSync: (op, p) {
        if (op == 'approvalEligibility') {
          final encoded = jsonEncode(p);
          expect(p.keys.every(_allowedKeys.contains), isTrue, reason: encoded);
          expect(encoded, allOf(isNot(contains('secret-fingerprint')), isNot(contains(secretUrlA))));
          payloads.add(Map<String, Object?>.of(p));
          return Map<String, Object?>.of(index[_key(p)] ?? fail('Unpinned payload: $encoded'));
        }
        return subscriptionDomain(op, p) ?? (op == 'serverLocation' ? {'locations': <Object?>[]} : {'endpoints': <Object?>[], 'probeLanes': <Object?>[]});
      },
      domainIO: (op, p) async => op == 'digests' ? {for (final id in (p['nodeIds'] as List).cast<String>()) id: '$id-d'} : {},
      startProcess: (_) async => _OneShotCore((req) {
        final p = catalogMap(req['payload'] ?? const {});
        if (req['method'] == 'fetchSubscription') {
          final approved = List<String>.from(p['approvedChain'] as List? ?? const []);
          if (!approved.contains(currentChain())) return {'success': true, 'data': {'warning': {'riskCodes': ['cleartext_http'], 'chain': [currentChain()], 'destinations': ['http://127.0.0.1']}}};
          chainsSent.add(approved);
          return {'success': true, 'data': {'url': p['url'], 'body': 'feed', 'approvedChain': approved}};
        }
        return {'success': true, 'data': req['method'] == 'importClientProfiles'
          ? {'profiles': [{'name': 'Node 1', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}}]}}]}
          : {}};
      }),
    );
    addTearDown(proxy.dispose);

    Future<String> issue(String subId, {String? format}) async {
      round++;
      now = DateTime.fromMillisecondsSinceEpoch(1000 * 1000);
      return (await proxy.control.refreshSubscription(subId, format: format)).warning!.challenge;
    }
    Future<void> expectInvalid(String subId, String challenge, {String? format}) => expectLater(
      proxy.control.refreshSubscription(subId, challenge: challenge, format: format),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_challenge')),
    );

    // 1. Valid one-time consumption, then replay (hasEntry: false).
    final valid = await issue('sub-a');
    expect((await proxy.control.refreshSubscription('sub-a', challenge: valid)).warning, isNull);
    expect(chainsSent.last, [currentChain()]);
    expect(jsonEncode(payloads.last), isNot(contains(valid)));
    await expectInvalid('sub-a', valid);
    expect(payloads.last['hasEntry'], isFalse);

    // 2. Exact expiry boundary (now == expiresAt) allowed on Desktop (strictExpiry: false).
    final boundary = await issue('sub-a');
    now = DateTime.fromMillisecondsSinceEpoch(1300 * 1000);
    expect((await proxy.control.refreshSubscription('sub-a', challenge: boundary)).warning, isNull);

    // 3. Past expiry (now > expiresAt) rejects and removes the entry.
    final expired = await issue('sub-a');
    now = DateTime.fromMillisecondsSinceEpoch(1301 * 1000);
    await expectInvalid('sub-a', expired);
    now = DateTime.fromMillisecondsSinceEpoch(1000 * 1000);
    await expectInvalid('sub-a', expired);
    expect(payloads.last['hasEntry'], isFalse);

    // 4. Wrong subscription & format mismatch reject and clear (clearOnMismatch: true).
    final wrongSub = await issue('sub-a');
    await expectInvalid('sub-b', wrongSub);
    expect(payloads.last['subjectMatches'], isFalse);
    await expectInvalid('sub-a', wrongSub);
    expect(payloads.last['hasEntry'], isFalse);

    final wrongFmt = await issue('sub-a', format: 'json');
    await expectInvalid('sub-a', wrongFmt, format: 'clash');
    expect(payloads.last['formatMatches'], isFalse);
    await expectInvalid('sub-a', wrongFmt, format: 'json');
    expect(payloads.last['hasEntry'], isFalse);

    // 5. Unknown token sends hasEntry: false and rejects.
    await expectInvalid('sub-a', 'never-issued');
    expect(payloads.last['hasEntry'], isFalse);
  });
}

final class _OneShotCore implements Process {
  _OneShotCore(this._handle);
  final Map<String, Object?> Function(Map<String, Object?>) _handle;
  final _out = StreamController<List<int>>(), _exit = Completer<int>();
  @override late final IOSink stdin = _Sink((line) {
    _out.add(utf8.encode('${jsonEncode(_handle(Map<String, Object?>.from(jsonDecode(line) as Map)))}\n'));
    kill();
  });
  @override Stream<List<int>> get stdout => _out.stream;
  @override Stream<List<int>> get stderr => const Stream.empty();
  @override Future<int> get exitCode => _exit.future;
  @override int get pid => 1;
  @override bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) { _exit.complete(0); unawaited(_out.close()); }
    return true;
  }
}

final class _Sink implements IOSink {
  _Sink(this._line);
  final void Function(String) _line;
  @override void writeln([Object? object = '']) => _line('$object');
  @override Future<void> flush() async {}
  @override Future<void> close() async {}
  @override dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
