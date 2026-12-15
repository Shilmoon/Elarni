import 'dart:convert';
import 'dart:io';

import 'package:elarni/elarni_widgets.dart' show ElarniSwitch, ElarniSwitchTile, SegmentSwitch;
import 'package:elarni/routing_dns_lookups.dart';
import 'package:elarni/routing_editor.dart' show RoutingEditor, customDnsFields;
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_rules_editor.dart' show RuleChip;
import 'package:elarni/strings.dart' show l10n;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/routing_explain_fixture.dart';

Map<String, dynamic> _clone(Map<String, dynamic> v) =>
    Map<String, dynamic>.from(jsonDecode(jsonEncode(v)) as Map);

List<String> _strings(Object? v) => v is List ? [for (final s in v) '$s'] : <String>[];

Map<String, Object?> _draftJson(List<DnsLookupRow> rows, List<String>? system, bool absent) => {
  'rows': [
    for (final r in rows) {'type': r.type, 'url': r.url, 'ip': r.ip, 'domains': r.domains, 'lists': r.lists},
  ],
  'system': system,
  'domesticDomainsAbsent': absent,
};

String? _keyStr(Widget w) => w.key is ValueKey<String> ? (w.key! as ValueKey<String>).value : null;
Finder _byKey(String p, [String s = '']) => find.byWidgetPredicate((w) => _keyStr(w)?.startsWith(p) == true && _keyStr(w)!.endsWith(s));

Object? _remapIds(Object? v, Map<String, String> map) => switch (v) {
  final String s => map[s] ?? s,
  final List l => [for (final item in l) _remapIds(item, map)],
  final Map m => {for (final e in m.entries) e.key: _remapIds(e.value, map)},
  _ => v,
};

Future<void> _act(WidgetTester t, Finder f, Future<void> Function() run) async {
  await t.ensureVisible(f); await t.pumpAndSettle(); await run(); await t.pumpAndSettle();
}
Future<void> _tap(WidgetTester t, Finder f) => _act(t, f, () => t.tap(f));
Future<void> _tapKey(WidgetTester t, String k) => _tap(t, find.byKey(ValueKey(k)));
Future<void> _type(WidgetTester t, String k, String text) {
  final f = find.byKey(ValueKey(k));
  return _act(t, f, () => t.enterText(f, text));
}
Future<void> _clearKeys(WidgetTester t, String p) async {
  while (_byKey(p).evaluate().isNotEmpty) { await _tap(t, _byKey(p).first); }
}

Future<void> _section(WidgetTester t, int idx, String tab) async {
  final tabs = find.byKey(const Key('routing-editor-tabs'));
  if (tabs.evaluate().isEmpty || find.byKey(ValueKey('routing-section:$idx')).evaluate().isNotEmpty) return;
  await _tap(t, find.descendant(of: tabs, matching: find.text(tab)));
}

List<String> _chipValues(WidgetTester t, Finder scope, String prefix) => [
  for (final c in t.widgetList<RuleChip>(find.descendant(of: scope, matching: find.byType(RuleChip))))
    if (_keyStr(c) case final k? when k.startsWith(prefix)) k.substring(prefix.length),
];

Future<String? Function()> _mountEditor(WidgetTester t, Map<String, dynamic> profile, {bool customDns = false}) async {
  String? saved;
  final explain = RoutingExplainClient(StandaloneFakeRoutingExplain(handler: editorDraftOverview));
  await t.pumpWidget(MaterialApp(home: Scaffold(body: RoutingEditor(
    key: UniqueKey(), json: jsonEncode(profile), explain: explain, initialSection: 1,
    customDns: customDns, overviewSettle: Duration.zero,
    onSave: (content) async { saved = content; return true; }, onClose: (_) {},
  ))));
  await t.pumpAndSettle();
  return () => saved;
}

Future<void> _setRow(WidgetTester t, int i, Map<String, dynamic> edit) async {
  await _section(t, 1, 'DNS');
  final row = find.byKey(ValueKey('routing-dns:$i'));
  final cur = t.widget<SegmentSwitch<String?>>(find.descendant(of: row, matching: find.byType(SegmentSwitch<String?>))).selected;
  final target = edit.containsKey('type') ? edit['type'] as String? : cur;
  if (edit.containsKey('type') && target != cur && target != null) await _tapKey(t, 'routing-dns-type:$i:$target');
  if (edit.containsKey('url')) {
    if (target != 'DoH') await _tapKey(t, 'routing-dns-type:$i:DoH');
    await _type(t, 'routing-dns-url:$i', edit['url'] as String);
    if (target != 'DoH') await _tapKey(t, 'routing-dns-type:$i:${target!}');
  }
  if (edit.containsKey('ip')) await _type(t, 'routing-dns-ip:$i', edit['ip'] as String);
}

Future<bool> _setScope(WidgetTester t, int i, bool scoped) async {
  await _section(t, 1, 'DNS');
  final f = find.byKey(ValueKey('routing-dns-explicit:$i')), tile = t.widget<ElarniSwitchTile>(f);
  if (tile.value == scoped) return true;
  if (tile.onChanged == null) return false;
  await _tap(t, find.descendant(of: f, matching: find.byType(ElarniSwitch)));
  return true;
}

Future<void> _setSites(WidgetTester t, int i, List<String> domains) async {
  await _section(t, 1, 'DNS');
  await _clearKeys(t, 'routing-dns-remove:$i:');
  if (domains.isEmpty) return;
  await _type(t, 'routing-field:dns-add:$i', domains.join(' '));
  await _tapKey(t, 'routing-dns-add:$i');
}

Future<void> _undoLine(WidgetTester t, Finder match) => _tap(t, find.descendant(
  of: find.ancestor(of: find.descendant(of: find.byKey(const Key('routing-changes')), matching: match), matching: find.byType(Row)).first,
  matching: find.byType(IconButton),
));

void _expectDraft(WidgetTester t, Map<String, dynamic> expected, Map<String, String> reverseIds) {
  final rows = [for (final r in expected['rows'] as List) r as Map<String, dynamic>];
  for (var i = 0; i < rows.length; i++) {
    final row = find.byKey(ValueKey('routing-dns:$i')), exp = rows[i];
    expect(row, findsOneWidget);
    final type = t.widget<SegmentSwitch<String?>>(find.descendant(of: row, matching: find.byType(SegmentSwitch<String?>))).selected;
    expect(type, exp['type']);
    expect(t.widget<TextField>(find.byKey(ValueKey('routing-dns-ip:$i'))).controller!.text, exp['ip']);
    if (type == 'DoH') {
      expect(t.widget<TextField>(find.byKey(ValueKey('routing-dns-url:$i'))).controller!.text, exp['url']);
    } else {
      expect(find.byKey(ValueKey('routing-dns-url:$i')), findsNothing);
    }
    final expDomains = exp['domains'] as List?;
    expect(t.widget<ElarniSwitchTile>(find.byKey(ValueKey('routing-dns-explicit:$i'))).value, expDomains != null);
    if (expDomains != null) expect(_chipValues(t, row, 'routing-dns-site:$i:'), expDomains);
    expect([for (final id in _chipValues(t, row, 'routing-dns-list:$i:')) reverseIds[id] ?? id], exp['lists']);
  }
  expect(find.byKey(ValueKey('routing-dns:${rows.length}')), findsNothing);
  final sys = expected['system'] as List?, sysRow = find.byKey(const Key('routing-dns-system'));
  expect(sysRow, sys == null ? findsNothing : findsOneWidget);
  if (sys != null) expect(_chipValues(t, sysRow, 'routing-dns-system:'), sys);
}

void _expectIssue(String issue) => expect(switch (issue) {
  'noGeneral' => find.text(l10n.dnsKeepOneGeneral),
  'emptySystem' => find.text(l10n.dnsSystemNeedsName),
  'invalidSystemName' || 'duplicateSystemName' => find.textContaining('is not a site name'),
  'blankDohUrl' || 'invalidResolver' => find.textContaining('needs an HTTPS URL'),
  'blankDouIp' => find.textContaining('needs a resolver type and IP address'),
  'invalidHost' || 'duplicateHost' || 'emptyHostAddress' || 'invalidHostAddress' => find.text(l10n.dnsHostsInvalid),
  _ => throw StateError('Unexpected rejected issue: $issue'),
}, findsOneWidget);

Future<({String? saved, bool uiBlocked, Map<String, String> reverseIds})> _driveEditor(
  WidgetTester t, Map<String, dynamic> initial, List<Map<String, dynamic>> edits, {
  bool customDns = false, Map<String, dynamic>? expectedDraft, bool saveAtEnd = true,
}) async {
  var readSaved = await _mountEditor(t, initial, customDns: customDns);
  final idMap = <String, String>{}, reverseIds = <String, String>{};
  var uiBlocked = false;
  Set<String> listIds() => {for (final id in _chipValues(t, find.byType(RoutingEditor), 'routing-dns-list:')) id.split(':').last};
  for (final edit in edits) {
    switch (edit['op'] as String) {
      case 'addRow':
        await _section(t, 1, 'DNS');
        var idx = 0;
        while (find.byKey(ValueKey('routing-dns:$idx')).evaluate().isNotEmpty) { idx++; }
        await _tapKey(t, 'routing-dns-add-lookup'); await _tapKey(t, 'routing-dns-add-resolver');
        await _setRow(t, idx, edit);
        if (edit['domains'] != null) { expect(await _setScope(t, idx, true), isTrue); await _setSites(t, idx, _strings(edit['domains'])); }
      case 'removeRow': await _section(t, 1, 'DNS'); await _tapKey(t, 'routing-dns-remove:${edit['index']}');
      case 'moveRow':
        await _section(t, 1, 'DNS');
        var cur = edit['index'] as int; final step = edit['step'] as int;
        for (var n = 0; n < step.abs(); n++) { await _tapKey(t, 'routing-dns-${step < 0 ? 'up' : 'down'}:$cur'); cur += step.sign; }
      case 'setRow': await _setRow(t, edit['index'] as int, edit);
      case 'setScope': if (!await _setScope(t, edit['index'] as int, edit['scoped'] as bool)) uiBlocked = true;
      case 'setSites': await _setSites(t, edit['index'] as int, _strings(edit['domains']));
      case 'moveList':
        await _section(t, 1, 'DNS');
        final id = idMap[edit['id'] as String] ?? edit['id'] as String;
        await _tap(t, _byKey('routing-dns-list:', ':$id')); await _tapKey(t, 'routing-dns-list-to:$id:${edit['to']}');
      case 'setSystem':
        await _section(t, 1, 'DNS');
        if (edit['names'] == null) {
          if (find.byKey(const Key('routing-dns-system-remove')).evaluate().isNotEmpty) await _tapKey(t, 'routing-dns-system-remove');
        } else {
          if (find.byKey(const Key('routing-dns-system')).evaluate().isEmpty) {
            await _tapKey(t, 'routing-dns-add-lookup'); await _tapKey(t, 'routing-dns-add-system');
          }
          await _clearKeys(t, 'routing-dns-system-remove:');
          final names = _strings(edit['names']);
          if (names.isNotEmpty) {
            await _type(t, 'routing-field:dns-system-add', names.join(' ')); await _tapKey(t, 'routing-dns-system-add');
            if (names.any((n) => find.byKey(ValueKey('routing-dns-system:$n')).evaluate().isEmpty)) uiBlocked = true;
          }
        }
      case 'setSources':
        await _section(t, 2, 'Advanced'); await _clearKeys(t, 'routing-source-remove:0'); expect(edit['sources'] as List, isEmpty);
      case 'addDnsSource':
        await _section(t, 1, 'DNS'); final before = listIds();
        await _section(t, 2, 'Advanced');
        var idx = 0; while (find.byKey(ValueKey('routing-source-url:$idx')).evaluate().isNotEmpty) { idx++; }
        await _tapKey(t, 'routing-source-add'); await _type(t, 'routing-source-url:$idx', edit['url'] as String);
        await _tapKey(t, 'routing-source-destination:$idx:dns'); await _section(t, 1, 'DNS');
        final added = listIds().difference(before).single;
        expect(added, matches(RegExp(r'^[0-9a-f]{64}$')));
        idMap[edit['id'] as String] = added; reverseIds[added] = edit['id'] as String;
      case 'setHosts':
        await _section(t, 1, 'DNS'); await _clearKeys(t, 'routing-host-remove:0');
        for (final (i, pair) in (edit['hosts'] as List).indexed) {
          await _tapKey(t, 'routing-host-add');
          await _type(t, 'routing-host:$i', (pair as List)[0] as String); await _type(t, 'routing-host-address:$i', pair[1] as String);
        }
      case 'checkpoint':
        await _tap(t, find.text(l10n.validateAndSave));
        final saved = readSaved(); expect(saved, isNotNull);
        readSaved = await _mountEditor(t, Map<String, dynamic>.from(jsonDecode(saved!) as Map), customDns: customDns);
      case 'undoRemovedSource':
        final host = edit['host'] as String;
        await _undoLine(t, find.byWidgetPredicate((w) => w is Text && (w.data ?? '').startsWith('− ') && (w.data ?? '').contains(host)));
      case 'reload':
        await _section(t, 1, 'DNS'); await _tapKey(t, 'routing-fake-dns'); await _undoLine(t, find.textContaining(l10n.keepDomainIdentity));
      default: throw StateError('Unsupported editor op: ${edit['op']}');
    }
  }
  if (expectedDraft != null) { await _section(t, 1, 'DNS'); _expectDraft(t, expectedDraft, reverseIds); }
  if (saveAtEnd) await _tap(t, find.text(l10n.validateAndSave));
  return (saved: readSaved(), uiBlocked: uiBlocked, reverseIds: reverseIds);
}

void _applyHelperEdit(DnsLookupsDraft draft, Map<String, dynamic> edit) {
  switch (edit['op'] as String) {
    case 'removeRow':
      draft.rows.removeAt(edit['index'] as int);
    case 'moveRow':
      final i = edit['index'] as int, step = edit['step'] as int;
      draft.rows.insert(i + step, draft.rows.removeAt(i));
    default:
      throw StateError('Unsupported helper op: ${edit['op']}');
  }
}

void main() {
  final fixture = jsonDecode(File('native/elarni-domain/tests/fixtures/dns_editor.json').readAsStringSync())
      as Map<String, dynamic>;

  test('customDnsFields matches shared fixture', () => expect(customDnsFields, fixture['customDnsFields']));

  group('dnsNameKey matches shared fixture', () {
    for (final raw in fixture['nameChecks'] as List) {
      final entry = raw as Map<String, dynamic>;
      final input = entry['input'] as String;
      test('nameCheck ${jsonEncode(input)}', () => expect(dnsNameKey(input), entry['key']));
    }
  });

  group('DNS editor contract replay (Dart)', () {
    for (final raw in fixture['cases'] as List) {
      final entry = raw as Map<String, dynamic>;
      final name = entry['name'] as String, mode = entry['mode'] as String;
      final initial = Map<String, dynamic>.from(entry['initial'] as Map);
      final edits = [for (final op in entry['edits'] as List) Map<String, dynamic>.from(op as Map)];
      final div = (entry['divergences'] as Map?)?['dart'] as Map<String, dynamic>?;
      final expectedDraft = (div?['expectedDraft'] ?? entry['expectedDraft']) as Map<String, dynamic>?;
      final expectedOutcome = Map<String, dynamic>.from((div?['outcome'] ?? entry['outcome']) as Map);

      testWidgets(name, (tester) async {
        if (div != null) expect((div['reason'] as String).trim(), isNotEmpty);
        final originalBefore = jsonEncode(initial);
        if (mode == 'helper') {
          final working = _clone(initial);
          final draft = readDnsLookups(working);
          for (final e in edits) {
            _applyHelperEdit(draft, e);
          }
          if (expectedDraft != null) {
            expect(_draftJson(placeDnsLookups(draft, dnsListIds(working)), draft.system, draft.domesticDomainsAbsent), expectedDraft);
          }
          if (expectedOutcome['ok'] == true) {
            writeDnsLookups(working, draft);
            expect(working, expectedOutcome['saved']);
          } else {
            final beforeWrite = jsonEncode(working);
            final expectedMsg = expectedOutcome['issue'] == 'unsupportedVersion' ? 'Unsupported DNS lookups' : 'Missing DNS list owner';
            expect(() => writeDnsLookups(working, draft), throwsA(isA<FormatException>().having((e) => e.message, 'message', expectedMsg)));
            expect(jsonEncode(working), beforeWrite);
            expect(jsonEncode(initial), originalBefore);
          }
          return;
        }

        await tester.binding.setSurfaceSize(const Size(1100, 800));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final ok = expectedOutcome['ok'] == true, issue = expectedOutcome['issue'] as String?;
        final uiGuarded = !ok && (issue == 'noGeneral' || issue == 'duplicateSystemName');
        final res = await _driveEditor(tester, initial, edits, expectedDraft: expectedDraft, saveAtEnd: !uiGuarded);
        if (ok) {
          expect(res.uiBlocked, isFalse);
          final actual = res.reverseIds.isEmpty ? jsonDecode(res.saved!) : _remapIds(jsonDecode(res.saved!), res.reverseIds);
          expect(actual, expectedOutcome['saved']);
          if (entry['projectCustomDns'] == true) {
            expect(jsonDecode((await _driveEditor(tester, initial, edits, customDns: true)).saved!), entry['expectedCustomDns']);
          }
        } else {
          if (uiGuarded || issue == 'invalidSystemName') {
            expect(res.uiBlocked, isTrue);
            if (!uiGuarded) expect(res.saved, isNull);
            final rows = <Map<String, Object?>>[
              for (final role in ['Remote', 'Domestic'])
                {
                  'Type': initial['${role}DNSType'],
                  if ('${initial['${role}DNSDomain'] ?? ''}'.isNotEmpty) 'Url': initial['${role}DNSDomain'],
                  if ('${initial['${role}DNSIP'] ?? ''}'.isNotEmpty) 'IP': initial['${role}DNSIP'],
                },
            ];
            final invalid = _clone(initial)..['DnsLookups'] = {
              'Version': 1,
              'Resolvers': issue == 'noGeneral' ? [for (final r in rows) {...r, 'Domains': <String>[]}] : rows,
              if (issue != 'noGeneral') 'SystemDomains': edits.last['names'],
            };
            expect((await _driveEditor(tester, invalid, const [])).saved, isNull);
          } else {
            expect(res.saved, isNull);
          }
          _expectIssue(issue!);
          expect(find.byType(RoutingEditor), findsOneWidget);
          expect(jsonEncode(initial), originalBefore);
        }
      });
    }
  });
}
