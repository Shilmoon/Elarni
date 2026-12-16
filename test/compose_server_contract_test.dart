import 'dart:convert';
import 'dart:io';

import 'package:elarni/new_server_dialog.dart';
import 'package:elarni/strings.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> _loadFixture() =>
    jsonDecode(File('Vendor/libXray/share/testdata/compose_server_cases.json').readAsStringSync())
        as Map<String, Object?>;

List<String> _strings(Object? raw) => (raw! as List<Object?>).cast<String>();

void main() {
  final fixture = _loadFixture();
  final fieldIds = _strings(fixture['fieldIds']);
  final rejectionFields = _strings(fixture['rejectionFields']);
  final cases = (fixture['cases']! as List<Object?>).cast<Map<String, Object?>>();

  test('form schema lists match shared composeServer fixture', () {
    expect(fixture['schemaVersion'], 1);
    final protocols = _strings(fixture['protocols']);
    expect(newServerProtocols, protocols);
    expect(newServerTransports, _strings(fixture['transports']));
    expect(newServerCiphers, _strings(fixture['shadowsocksMethods']));

    final securities = fixture['securities']! as Map<String, Object?>;
    expect(securities.keys.toSet(), protocols.toSet());
    for (final protocol in protocols) {
      expect(newServerSecurities(protocol), _strings(securities[protocol]), reason: protocol);
    }
    expect(newServerSecurities('unknown'), isEmpty);

    final flows = fixture['flows']! as Map<String, Object?>;
    for (final protocol in protocols) {
      expect(newServerFlows(protocol), flows.containsKey(protocol) ? _strings(flows[protocol]) : const <String>[], reason: protocol);
    }
  });

  test('buildNewServerFields matches fixture payloads and covers fieldIds', () {
    final allowed = fieldIds.toSet();
    final seenKeys = <String>{};
    for (final tc in cases) {
      final name = tc['name']! as String;
      final fieldsRaw = tc['fields'];
      if (fieldsRaw == null) continue;
      final expected = fieldsRaw as Map<String, Object?>;
      if (tc['draft'] case final Map<String, Object?> draftRaw) {
        final built = buildNewServerFields({for (final e in draftRaw.entries) e.key: e.value! as String});
        expect(built.keys.toSet(), everyElement(isIn(allowed)), reason: name);
        expect(built, expected, reason: name);
        seenKeys.addAll(built.keys);
      } else {
        final built = buildNewServerFields({for (final e in expected.entries) e.key: '${e.value}'});
        expect(built.keys.toSet(), everyElement(isIn(allowed)), reason: name);
      }
    }
    expect(seenKeys, allowed);
  });

  testWidgets('NewServerDialog displays an error for every rejectionField without closing or clearing input', (tester) async {
    tester.view.physicalSize = const Size(1200, 1800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    String? nextRejection;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: TextButton(
              key: const Key('open'),
              onPressed: () => showDialog<void>(
                context: context,
                builder: (_) => NewServerDialog(
                  onSubmit: ({fields, text}) async => (field: nextRejection, message: null),
                ),
              ),
              child: const Text('Open'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.byKey(const Key('open')));
    await tester.pumpAndSettle();

    Finder fieldFinder(String id) => find.byKey(Key('new-server-$id'));
    String textOf(String id) => tester.widget<TextField>(fieldFinder(id)).controller!.text;
    Future<void> pick(String id, String label) async {
      await tester.ensureVisible(fieldFinder(id));
      await tester.tap(fieldFinder(id));
      await tester.pumpAndSettle();
      await tester.tap(find.text(label).last);
      await tester.pumpAndSettle();
    }

    final tested = <String>{};
    Future<void> check(String field, String keepId, String keepValue, String error) async {
      nextRejection = field;
      await tester.tap(find.byKey(const Key('new-server-add')));
      await tester.pumpAndSettle();
      expect(find.byType(NewServerDialog), findsOneWidget, reason: field);
      expect(textOf(keepId), keepValue, reason: '$field cleared $keepId');
      if (field == 'server') {
        expect(tester.widget<Text>(find.byKey(const Key('new-server-error'))).data, error, reason: field);
      } else {
        expect(find.descendant(of: fieldFinder(field), matching: find.text(error)), findsOneWidget, reason: field);
      }
      tested.add(field);
    }

    await check('host', 'host', '', l10n.serverFieldRequired);
    for (final (id, value) in const [
      ('name', 'Draft Name'),
      ('host', 'vless.example'),
      ('port', '443'),
      ('id', '00000000-0000-4000-8000-000000000001'),
      ('sni', 'sni.example'),
    ]) {
      await tester.enterText(fieldFinder(id), value);
    }
    await tester.pump();

    for (final field in const ['protocol', 'name', 'host', 'id', 'flow', 'transport', 'security', 'sni']) {
      await check(field, 'host', 'vless.example', l10n.serverFieldInvalid);
    }
    await check('port', 'port', '443', l10n.serverPortInvalid);
    await check('server', 'host', 'vless.example', l10n.serverNotUsable);

    await pick('transport', 'WebSocket');
    await tester.enterText(fieldFinder('path'), 'ws');
    await tester.pump();
    await check('path', 'path', 'ws', l10n.serverFieldInvalid);

    await pick('security', 'REALITY');
    await tester.enterText(fieldFinder('publicKey'), 'pub-key');
    await tester.enterText(fieldFinder('shortId'), 'xyz');
    await tester.pump();
    await check('publicKey', 'publicKey', 'pub-key', l10n.serverFieldInvalid);
    await check('shortId', 'shortId', 'xyz', l10n.serverFieldInvalid);

    await pick('protocol', 'Shadowsocks');
    await tester.enterText(fieldFinder('password'), 'secret-ss');
    await tester.pump();
    await check('method', 'password', 'secret-ss', l10n.serverFieldInvalid);
    await check('password', 'password', 'secret-ss', l10n.serverFieldInvalid);

    await pick('protocol', 'SOCKS5');
    await tester.enterText(fieldFinder('username'), 'alice');
    await tester.pump();
    await check('username', 'username', 'alice', l10n.serverFieldInvalid);

    await tester.tap(find.text(l10n.serverFormAdvanced));
    await tester.pumpAndSettle();
    await tester.enterText(fieldFinder('config'), 'https://provider.example/sub');
    await tester.pump();
    await check('config', 'config', 'https://provider.example/sub', l10n.serverConfigInvalid);

    expect(tested, rejectionFields.toSet());
  });
}
