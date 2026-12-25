import 'dart:async';
import 'dart:collection';
import 'dart:convert';

import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/routing_editor.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/routing_rule_text.dart' show policyTargetLabel;
import 'package:elarni/routing_rules_editor.dart';
import 'package:elarni/strings.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/routing_explain_fixture.dart';

/// Read-only list wrapper that counts element reads, proving [RuleLanes]
/// indexes overlaps once per overview rather than scanning per chip.
final class _CountingOverlapList extends ListBase<OverlapView> {
  _CountingOverlapList(this._items);

  final List<OverlapView> _items;
  var elementReads = 0;

  @override
  int get length => _items.length;

  @override
  set length(int value) => throw UnsupportedError('read-only');

  @override
  OverlapView operator [](int index) {
    elementReads++;
    return _items[index];
  }

  @override
  void operator []=(int index, OverlapView value) =>
      throw UnsupportedError('read-only');
}

Finder _tab(String label) => find.descendant(
  of: find.byKey(const Key('routing-editor-tabs')),
  matching: find.text(label),
);

Map<String, Object?> _profile() => {
  'Name': 'Fixture',
  'RemoteDNSType': 'DoU',
  'RemoteDNSIP': '1.1.1.1',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '8.8.8.8',
  'RouteOrder': 'block-direct-proxy',
  'BlockSites': ['geosite:win-spy'],
  'DirectSites': ['domain:ru', 'lkfl2.nalog.ru', 'geosite:whitelist'],
  'DirectIp': ['geoip:direct'],
  'ProxySites': ['geosite:youtube'],
};

final class _Editor {
  _Editor(this.fake, this.client);

  String? saved, closed;
  var closes = 0;
  final draft = RoutingEditorDraft();
  final StandaloneFakeRoutingExplain fake;
  final RoutingExplainClient client;

  Map<String, Object?> get result => jsonDecode(saved!) as Map<String, Object?>;
}

Future<_Editor> _open(
  WidgetTester tester, [
  Map<String, Object?>? profile,
  Size size = const Size(1300, 1100),
  RoutingExplainHandler? explainHandler,
  Future<void> Function(String, Map<String, Object?>)? explainGate,
  Duration overviewSettle = Duration.zero,
  List<Map<String, Object?>>? geofiles,
  bool settle = true,
  bool serverCarriesUdp = true,
  Duration? describeSettle,
  Duration? checkSettle,
]) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final fake = StandaloneFakeRoutingExplain(
    handler: explainHandler,
    gate: explainGate,
  );
  final client = RoutingExplainClient(fake);
  final editor = _Editor(fake, client);
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: Padding(
          padding: const EdgeInsets.all(16),
          child: RoutingEditor(
            key: ObjectKey(editor.draft),
            json: jsonEncode(profile ?? _profile()),
            explain: client,
            overviewSettle: overviewSettle,
            describeSettle: describeSettle,
            checkSettle: checkSettle,
            serverCarriesUdp: serverCarriesUdp,
            geofiles:
                geofiles ??
                const [
                  {'name': 'geosite', 'original': '@sites'},
                  {'name': 'geoip', 'original': '@networks'},
                ],
            draft: editor.draft,
            onSave: (content) async {
              editor.saved = content;
              return true;
            },
            onClose: (content) {
              editor.closes++;
              editor.closed = content;
            },
          ),
        ),
      ),
    ),
  );
  await (settle ? tester.pumpAndSettle() : tester.pump());
  return editor;
}

Finder _lane(String group) => find.byKey(ValueKey('routing-lane:$group'));
Finder _inLane(String group, String text) =>
    find.descendant(of: _lane(group), matching: find.text(text));
Finder _changes(String text) => find.descendant(
  of: find.byKey(const Key('routing-changes')),
  matching: find.text(text),
);

Future<void> _save(WidgetTester tester) async {
  await tester.tap(find.text('Validate and save'));
  await tester.pumpAndSettle();
}

RoutingDraftState draft(Map<String, Object?> profile) => (profile: profile, policy: null);

void main() {
  test('formatRoutingDraftChanges formats all Rust change kinds and disambiguates site vs IP rules', () {
    String nameOf(String rule, {bool network = false}) =>
        '${network ? 'ip' : 'site'}:$rule';
    final changes = [
      RoutingDraftChange.fromMap({
        'id': 'rule:add:BlockSites:geosite:whitelist',
        'sign': '+',
        'kind': 'ruleAdded',
        'rule': 'geosite:whitelist',
        'to': 'block',
        'network': false,
      }),
      RoutingDraftChange.fromMap({
        'id': 'rule:move:DirectSites->BlockSites:192.0.2.1',
        'sign': '→',
        'kind': 'ruleMoved',
        'rule': '192.0.2.1',
        'from': 'direct',
        'to': 'block',
        'network': false,
      }),
      RoutingDraftChange.fromMap({
        'id': 'rule:move:ProxyIp->DirectIp:192.0.2.1',
        'sign': '→',
        'kind': 'ruleMoved',
        'rule': '192.0.2.1',
        'from': 'proxy',
        'to': 'direct',
        'network': true,
      }),
      RoutingDraftChange.fromMap({
        'id': 'rule:remove:BlockSites:geosite:ads',
        'sign': '−',
        'kind': 'ruleRemoved',
        'rule': 'geosite:ads',
        'from': 'block',
        'network': false,
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:add:d',
        'sign': '+',
        'kind': 'sourceAdded',
        'sourceId': 'd',
        'host': 'fourth.example',
        'to': 'dns',
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:move:b',
        'sign': '→',
        'kind': 'sourceMoved',
        'sourceId': 'b',
        'host': 'second.example',
        'from': 'direct',
        'to': 'proxy',
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:edit:a',
        'sign': '~',
        'kind': 'sourceEdited',
        'sourceId': 'a',
        'host': 'first.example',
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:remove:e',
        'sign': '−',
        'kind': 'sourceRemoved',
        'sourceId': 'e',
        'host': 'fifth.example',
        'from': 'block',
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:order',
        'sign': '~',
        'kind': 'managedSourcesOrder',
        'orderHosts': ['b.example', 'a.example'],
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:move:c',
        'sign': '→',
        'kind': 'sourceMoved',
        'sourceId': 'c',
        'host': 'third.example',
        'from': 'block',
        'fromTarget': {'kind': 'group', 'groupId': 'work'},
        'to': 'direct',
        'toTarget': {'kind': 'direct'},
      }),
      RoutingDraftChange.fromMap({
        'id': 'source:move:d',
        'sign': '→',
        'kind': 'sourceMoved',
        'sourceId': 'd',
        'host': 'third.example',
        'from': 'dns',
        'to': 'block',
        'toTarget': {'kind': 'group', 'groupId': 'work'},
      }),
      RoutingDraftChange.fromMap({
        'id': 'custom:move:office',
        'sign': '→',
        'kind': 'customMoved',
        'matchers': ['full:a.example', '192.0.2.0/24', 'full:b.example'],
        'from': 'proxy',
        'fromTarget': {'kind': 'proxy'},
        'to': 'block',
        'toTarget': {'kind': 'group', 'groupId': 'work'},
      }),
      RoutingDraftChange.fromMap({
        'id': 'custom:edit:office',
        'sign': '~',
        'kind': 'customEdited',
        'matchers': <String>[],
      }),
      RoutingDraftChange.fromMap({
        'id': 'order',
        'sign': '~',
        'kind': 'ruleOrder',
      }),
      RoutingDraftChange.fromMap({
        'id': 'order',
        'sign': '~',
        'kind': 'order',
        'order': ['direct', 'block', 'proxy'],
      }),
      RoutingDraftChange.fromMap({
        'id': 'fallback',
        'sign': '~',
        'kind': 'fallback',
        'proxy': false,
      }),
      RoutingDraftChange.fromMap({
        'id': 'setting:profileName',
        'sign': '~',
        'kind': 'setting',
        'settingId': 'profileName',
      }),
      RoutingDraftChange.fromMap({
        'id': 'setting:raw:profileName',
        'sign': '~',
        'kind': 'setting',
        'settingId': 'profileName',
        'rawKey': true,
      }),
    ];
    final formatted = formatRoutingDraftChanges(
      changes,
      nameOf,
      (target) => target.kind == 'group'
          ? 'group ${target.groupId}'
          : policyTargetLabel(target),
    );
    expect(formatted.map((c) => '$c'), [
      '+ site:geosite:whitelist, in Block',
      '→ site:192.0.2.1: Direct to Block',
      '→ ip:192.0.2.1: Proxy to Direct',
      '− site:geosite:ads, from Block',
      '+ fourth.example, in Direct DNS',
      '→ second.example: Direct to Proxy',
      '~ first.example changed',
      '− fifth.example, from Block',
      '~ Downloaded lists order changed',
      '~ List from third.example: group work → Direct',
      '→ third.example: Direct DNS to group work',
      '~ full:a.example, 192.0.2.0/24: Default proxy → group work',
      '~ Custom rule changed',
      '~ Rule order changed',
      '~ Order: Direct → Block → Proxy',
      '~ Everything else: Connect directly',
      '~ Profile name changed',
      '~ profileName changed',
    ]);
    expect(formatted.map((c) => c.id), changes.map((c) => c.id));
  });

  testWidgets('groups show in the order they run, each rule by its name', (
    tester,
  ) async {
    final editor = await _open(tester);
    double top(String group) => tester.getTopLeft(_lane(group)).dy;
    expect(top('block'), lessThan(top('direct')));
    expect(top('direct'), lessThan(top('proxy')));
    expect(_inLane('block', 'win-spy · 2 sites'), findsOneWidget);
    expect(_inLane('direct', 'All .ru sites'), findsOneWidget);
    expect(_inLane('direct', 'whitelist · 2 sites'), findsOneWidget);
    expect(_inLane('direct', 'direct · 2 networks'), findsOneWidget);
    expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
    // A rule without a prefix is marked: it matches names that contain it.
    expect(_inLane('direct', 'lkfl2.nalog.ru · contains'), findsOneWidget);
    expect(find.text('No changes'), findsOneWidget);
    expect(editor.draft.dirty, isFalse);
  });

  testWidgets('dragging a group changes the order Save writes', (tester) async {
    final editor = await _open(tester);
    final handle = find.byKey(const ValueKey('routing-drag:proxy'));
    final gesture = await tester.startGesture(tester.getCenter(handle));
    final distance =
        tester.getTopLeft(_lane('block')).dy - tester.getCenter(handle).dy - 8;
    for (var step = 0; step < 10; step++) {
      await gesture.moveBy(Offset(0, distance / 10));
      await tester.pump(const Duration(milliseconds: 16));
    }
    await gesture.up();
    await tester.pumpAndSettle();
    expect(
      tester.getTopLeft(_lane('proxy')).dy,
      lessThan(tester.getTopLeft(_lane('block')).dy),
    );
    expect(_changes('~ Order: Proxy → Block → Direct'), findsOneWidget);
    expect(editor.draft.dirty, isTrue);
    await _save(tester);
    expect(editor.result['RouteOrder'], 'proxy-block-direct');
    expect(editor.closes, 1);
  });

  testWidgets('what no rule takes goes to the server unless set otherwise', (
    tester,
  ) async {
    // The decoder reads a missing GlobalProxy as true.
    final editor = await _open(tester, _profile()..remove('RouteOrder'));
    final fallback = find.byKey(const Key('routing-fallback'));
    expect(
      find.descendant(of: fallback, matching: find.text('Use proxy')),
      findsOneWidget,
    );
    // Without RouteOrder the profile runs Block, Proxy, Direct.
    expect(
      tester.getTopLeft(_lane('proxy')).dy,
      lessThan(tester.getTopLeft(_lane('direct')).dy),
    );
    await tester.tap(fallback);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Connect directly').last);
    await tester.pumpAndSettle();
    expect(_changes('~ Everything else: Connect directly'), findsOneWidget);
    await _save(tester);
    expect(editor.result['GlobalProxy'], 'false');
    expect(editor.result.containsKey('RouteOrder'), isFalse);
  });

  testWidgets('a rule says what it matches, moves and is removed', (
    tester,
  ) async {
    final initial = _profile()
      ..['DirectSites'] = [
        'domain:ru',
        'lkfl2.nalog.ru',
        'lkfl2.nalog.ru',
        'geosite:whitelist',
      ];
    final editor = await _open(tester, initial);
    final details = find.byKey(const Key('routing-rule-details'));
    final height = tester.getSize(_lane('direct')).height;
    await tester.tap(find.text('whitelist · 2 sites'));
    await tester.pumpAndSettle();
    // The details open over the page: nothing under the chip moves.
    expect(tester.getSize(_lane('direct')).height, height);
    expect(
      find.descendant(of: details, matching: find.text('1c.ru · hh.ru')),
      findsOneWidget,
    );
    // The group already says where its rules send connections.
    expect(find.textContaining('Matching connections'), findsNothing);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(details, findsNothing);

    await tester.tap(find.text('whitelist · 2 sites'));
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: details,
        matching: find.byKey(const ValueKey('routing-move:proxy')),
      ),
    );
    await tester.pumpAndSettle();
    Finder chip(String group) => find.descendant(
      of: _lane(group),
      matching: find.byKey(const ValueKey('routing-chip:geosite:whitelist')),
    );
    expect(chip('proxy'), findsOneWidget);
    expect(chip('direct'), findsNothing);
    expect(details, findsNothing);

    // A name without a prefix is turned into the site and its subdomains.
    await tester.tap(find.text('lkfl2.nalog.ru · contains'));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Names that contain “lkfl2.nalog.ru”'),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('routing-use-domain')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: _lane('direct'),
        matching: find.byKey(
          const ValueKey('routing-chip:domain:lkfl2.nalog.ru'),
        ),
      ),
      findsOneWidget,
    );

    // A rule goes with its chip's ×, or with Remove in its details.
    await tester.tap(
      find.byKey(const ValueKey('routing-remove:geosite:win-spy')),
    );
    await tester.pumpAndSettle();
    expect(find.text('win-spy · 2 sites'), findsNothing);
    await tester.tap(find.text('YouTube · 5 sites'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('routing-detail-remove')));
    await tester.pumpAndSettle();
    expect(find.text('YouTube · 5 sites'), findsNothing);
    expect(details, findsNothing);
    for (final line in [
      '→ whitelist · 2 sites: Direct to Proxy',
      '− win-spy · 2 sites, from Block',
      '− YouTube · 5 sites, from Proxy',
      '− lkfl2.nalog.ru, from Direct',
      '+ lkfl2.nalog.ru, in Direct',
    ]) {
      expect(_changes(line), findsOneWidget, reason: line);
    }
    await _save(tester);
    expect(editor.result['DirectSites'], [
      'domain:ru',
      'domain:lkfl2.nalog.ru',
    ]);
    expect(editor.result['ProxySites'], ['geosite:whitelist']);
    expect(editor.result['BlockSites'], isEmpty);
  });

  testWidgets('Undo after adding two list links only goes back', (
    tester,
  ) async {
    await _open(tester);
    final add = find.byKey(const ValueKey('routing-add:proxy'));
    await tester.enterText(add, 'https://a.example/a.txt https://b.example/b.txt');
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-add-button:proxy')));
    await tester.pumpAndSettle();
    final undo = find.byKey(const Key('routing-undo-action'));
    int lists() => find.textContaining('· downloaded list').evaluate().length;
    final shown = <int>[lists()];
    while (tester.any(undo) &&
        tester.widget<TextButton>(undo).onPressed != null &&
        shown.length < 6) {
      await tester.tap(undo);
      await tester.pumpAndSettle();
      shown.add(lists());
    }
    // Each step takes something back; none adds a list again.
    expect(shown, anyOf(equals([2, 0]), equals([2, 1, 0])));
  });

  testWidgets('Undo takes back a Fake DNS change alone', (tester) async {
    await _open(tester);
    final rule = find.byKey(const ValueKey('routing-chip:tiktok.com'));
    await tester.enterText(
      find.byKey(const ValueKey('routing-add:proxy')),
      'tiktok.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-add-button:proxy')));
    await tester.pumpAndSettle();
    expect(rule, findsOneWidget);

    await tester.tap(_tab('DNS'));
    await tester.pumpAndSettle();
    final fake = find.byKey(const Key('routing-fake-dns'));
    await tester.ensureVisible(fake);
    await tester.pumpAndSettle();
    expect(tester.widget<ElarniSwitch>(fake).value, isFalse);
    await tester.tap(fake);
    await tester.pumpAndSettle();
    expect(tester.widget<ElarniSwitch>(fake).value, isTrue);

    await tester.tap(find.byKey(const Key('routing-undo-action')));
    await tester.pumpAndSettle();
    expect(tester.widget<ElarniSwitch>(fake).value, isFalse);
    await tester.tap(_tab('Rules'));
    await tester.pumpAndSettle();
    expect(
      rule,
      findsOneWidget,
      reason: 'one Undo took back the rule too',
    );
  });

  testWidgets('Undo takes back each DNS, Advanced and typed change alone', (
    tester,
  ) async {
    await _open(tester);
    Object? profile() => jsonDecode(
      tester
          .widget<RuleCheckPanel>(find.byKey(const Key('routing-check-panel')))
          .profileJson,
    );
    Future<void> tap(Finder finder) async {
      await tester.ensureVisible(finder);
      await tester.pumpAndSettle();
      await tester.tap(finder);
      await tester.pumpAndSettle();
    }

    Future<void> tapKey(String key) => tap(find.byKey(ValueKey(key)));
    Future<void> type(String key, List<String> texts) async {
      for (final text in texts) {
        await tester.enterText(find.byKey(ValueKey(key)), text);
        await tester.pumpAndSettle();
      }
    }

    final steps = <(String, Future<void> Function())>[
      ('text of a group', () async {
        await tapKey('routing-text:direct');
        await type('routing-field:DirectSites', ['a.example', 'a.example.org']);
      }),
      ('resolver type', () async {
        await tap(_tab('DNS'));
        await tapKey('routing-dns-type:0:DoH');
      }),
      (
        'resolver link',
        () => type('routing-dns-url:0', ['https://a', 'https://a.example/q']),
      ),
      ('resolver order', () => tapKey('routing-dns-down:0')),
      ('resolver removed', () => tapKey('routing-dns-remove:0')),
      ('System DNS', () async {
        await tap(find.byKey(const Key('routing-dns-add-lookup')));
        await tap(find.byKey(const Key('routing-dns-add-system')));
      }),
      ('System DNS name', () async {
        await type('routing-field:dns-system-add', ['corp.example']);
        await tapKey('routing-dns-system-add');
      }),
      ('host', () => tapKey('routing-host-add')),
      ('host name', () => type('routing-host:0', ['nas', 'nas.example'])),
      ('host address', () => type('routing-host-address:0', ['192.0.2.9'])),
      ('Fake DNS', () => tapKey('routing-fake-dns')),
      ('strategy', () async {
        await tap(_tab('Advanced'));
        await tapKey('routing-strategy:IPOnDemand');
      }),
      ('list size', () => tap(find.text(l10n.reduceRoutingDataSize))),
      ('name', () => type('routing-field:Name', ['Fix', 'Fixed'])),
      (
        'list file',
        () => type('routing-field:Geositeurl', ['https://geo.example/a.dat']),
      ),
    ];
    final before = <Object?>[];
    for (final (name, change) in steps) {
      before.add(profile());
      await change();
      expect(profile(), isNot(before.last), reason: name);
    }
    final after = profile();
    final undo = find.byKey(const Key('routing-undo-action'));
    for (final (index, (name, _)) in steps.indexed.toList().reversed) {
      await tester.tap(undo);
      await tester.pumpAndSettle();
      expect(profile(), before[index], reason: name);
    }
    expect(tester.widget<TextButton>(undo).onPressed, isNull);
    for (final _ in steps) {
      await tester.tap(find.byKey(const Key('routing-redo-action')));
      await tester.pumpAndSettle();
    }
    expect(profile(), after);
  });

  for (final (rule, added) in [
    ('fe80::1%1', false),
    ('domain:late.example', true),
  ])
    testWidgets('Undo goes back in order when $rule is read late', (
      tester,
    ) async {
      Completer<void>? describing;
      await _open(tester, null, const Size(1300, 1100), null, (op, _) async {
        if (op == 'routingDescribe') await describing?.future;
      });
      Object? profile() => jsonDecode(
        tester
            .widget<RuleCheckPanel>(
              find.byKey(const Key('routing-check-panel')),
            )
            .profileJson,
      );
      final states = [profile()];
      describing = Completer<void>();
      await tester.enterText(
        find.byKey(const ValueKey('routing-add:block')),
        rule,
      );
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('routing-add-button:block')));
      await tester.pump();
      await tester.tap(_tab('Advanced'));
      await tester.pumpAndSettle();
      final strategy = find.byKey(
        const ValueKey('routing-strategy:IPOnDemand'),
      );
      await tester.ensureVisible(strategy);
      await tester.tap(strategy);
      await tester.pumpAndSettle();
      states.add(profile());
      await tester.enterText(
        find.byKey(const ValueKey('routing-field:Name')),
        'Renamed',
      );
      await tester.pumpAndSettle();
      states.add(profile());
      describing.complete();
      await tester.pumpAndSettle();
      expect(profile(), added ? isNot(states.last) : states.last);
      final undo = find.byKey(const Key('routing-undo-action'));
      if (!added) states.removeLast();
      for (final state in states.reversed) {
        await tester.tap(undo);
        await tester.pumpAndSettle();
        expect(profile(), state);
      }
      expect(tester.widget<TextButton>(undo).onPressed, isNull);
    });

  testWidgets('Undo keeps a DNS change made just before the last one', (
    tester,
  ) async {
    await _open(
      tester, null, const Size(1300, 1100), null, null,
      const Duration(milliseconds: 150),
    );
    await tester.tap(_tab('DNS'));
    await tester.pumpAndSettle();
    final fake = find.byKey(const Key('routing-fake-dns'));
    await tester.ensureVisible(fake);
    await tester.pumpAndSettle();
    await tester.tap(fake);
    // Before the profile has the switch in it.
    await tester.pump(const Duration(milliseconds: 10));
    await tester.tap(find.byKey(const Key('routing-host-add')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('routing-host:0')), findsOneWidget);
    await tester.tap(find.byKey(const Key('routing-undo-action')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('routing-host:0')), findsNothing);
    expect(tester.widget<ElarniSwitch>(fake).value, isTrue);
  });

  testWidgets('links added up to the list limit are one undo step', (
    tester,
  ) async {
    await _open(tester, {
      ..._profile(),
      'ManagedSources': [
        for (var i = 0; i < 124; i++)
          {
            'id': 'm$i',
            'url': 'https://lists.example/$i.txt',
            'destination': 'block',
            'matchMode': 'subdomains',
          },
      ],
    });
    await tester.enterText(
      find.byKey(const ValueKey('routing-add:proxy')),
      'https://a.example/a.txt https://b.example/b.txt',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-add-button:proxy')));
    await tester.pumpAndSettle();
    final added = find.textContaining('a.example · ');
    expect(added, findsOneWidget);
    expect(find.text(l10n.routingListLimit), findsOneWidget);
    await tester.tap(find.byKey(const Key('routing-undo-action')));
    await tester.pumpAndSettle();
    expect(added, findsNothing);
  });

  test('validIpTarget takes the networks Rust takes', () {
    for (final (target, valid) in [
      ('10.0.0.0/8', true),
      ('10.0.0.0/+8', false),
      ('10.0.0.0/33', false),
      ('::ffff:192.0.2.0/32', true),
      ('::ffff:192.0.2.0/120', false),
      ('2001:db8::/120', true),
      ('1:2:3:4:5:6:7::8', false),
      ('ext:custom.dat:cn', true),
    ]) {
      expect(validIpTarget(target), valid, reason: target);
    }
  });

  testWidgets('a typed rule is explained, then added where it belongs', (
    tester,
  ) async {
    final editor = await _open(tester);
    final add = find.byKey(const ValueKey('routing-add:proxy'));
    await tester.enterText(add, 'tiktok.com');
    await tester.pumpAndSettle();
    final explain = find.byKey(const ValueKey('routing-add-explain:proxy'));
    expect(
      find.descendant(
        of: explain,
        matching: find.textContaining('and also tiktok.com.example.net'),
      ),
      findsOneWidget,
    );
    await tester.tap(
      find.byKey(const ValueKey('routing-add-use-domain:proxy')),
    );
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: explain,
        matching: find.text('tiktok.com and its subdomains.'),
      ),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const ValueKey('routing-add-button:proxy')));
    await tester.pumpAndSettle();
    expect(_inLane('proxy', 'tiktok.com'), findsOneWidget);

    // Addresses join the network rules; a wrong one adds nothing.
    await tester.enterText(add, '203.0.113.0/24\n192.0.2.1/33');
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-add-button:proxy')));
    await tester.pumpAndSettle();
    expect(
      find.text('192.0.2.1/33 is not an address, a network or a geoip: list.'),
      findsOneWidget,
    );
    await tester.enterText(add, '203.0.113.0/24');
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(_inLane('proxy', '203.0.113.0/24'), findsOneWidget);

    // A link becomes a downloaded list sending its sites to the group's
    // way, shown below the groups: the core checks it after all of them.
    await tester.enterText(add, 'https://lists.example/games.txt');
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-add-button:proxy')));
    await tester.pumpAndSettle();
    expect(_inLane('proxy', 'lists.example · downloaded list'), findsNothing);
    final downloaded = find.byKey(const Key('routing-managed-lists'));
    expect(
      find.descendant(
        of: downloaded,
        matching: find.text('lists.example · downloaded list'),
      ),
      findsOneWidget,
    );
    expect(
      tester
          .widget<RuleOutcome>(
            find.descendant(of: downloaded, matching: find.byType(RuleOutcome)),
          )
          .action,
      RuleAction.proxy,
    );
    expect(
      tester.getTopLeft(downloaded).dy,
      greaterThanOrEqualTo(tester.getBottomLeft(_lane('proxy')).dy),
    );
    await _save(tester);
    expect(editor.result['ProxySites'], [
      'geosite:youtube',
      'domain:tiktok.com',
    ]);
    expect(editor.result['ProxyIp'], ['203.0.113.0/24']);
    final sources = (editor.result['ManagedSources']! as List).cast<Map>();
    expect(sources.single['url'], 'https://lists.example/games.txt');
    expect(sources.single['destination'], 'proxy');
  });

  testWidgets('lists are picked from the profile’s files', (tester) async {
    final editor = await _open(tester);
    await tester.tap(find.byKey(const ValueKey('routing-add-list:proxy')));
    await tester.pumpAndSettle();
    final listScroll = find.descendant(
      of: find.byType(ListView),
      matching: find.byType(Scrollable),
    );
    final whitelist = find.byKey(const ValueKey('routing-list-item:geosite:whitelist'));
    await tester.scrollUntilVisible(whitelist, 200, scrollable: listScroll);
    expect(find.descendant(of: whitelist, matching: find.text('in Direct   2 sites')), findsOneWidget);
    final direct = find.byKey(const ValueKey('routing-list-item:geoip:direct'));
    await tester.scrollUntilVisible(direct, 200, scrollable: listScroll);
    expect(direct, findsOneWidget);
    await tester.enterText(find.byKey(const Key('routing-list-search')), 'twi');
    await tester.pumpAndSettle();
    expect(whitelist, findsNothing);
    await tester.tap(
      find.byKey(const ValueKey('routing-list-item:geosite:twitch')),
    );
    await tester.pumpAndSettle();
    expect(_inLane('proxy', 'Twitch · 1 site'), findsOneWidget);
    expect(_changes('+ Twitch · 1 site, in Proxy'), findsOneWidget);
    await _save(tester);
    expect(editor.result['ProxySites'], ['geosite:youtube', 'geosite:twitch']);
  });

  testWidgets('the check follows the rules as edited, before Save', (
    tester,
  ) async {
    final editor = await _open(tester);
    final result = find.byKey(const Key('routing-check-result'));
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'youtube.ru',
    );
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: result, matching: find.text('by All .ru sites')),
      findsOneWidget,
    );
    expect(
      find.text(
        'YouTube · 5 sites in Proxy also has it, but Direct is checked first.',
      ),
      findsOneWidget,
    );
    // Check ran via elarni-domain routingCheck with the draft files.
    expect(
      editor.fake.explainCalls.any(
        (c) =>
            c.operation == 'routingCheck' && c.payload['target'] == 'youtube.ru',
      ),
      isTrue,
    );

    // Moved to Proxy, .ru sites no longer go direct.
    await tester.tap(find.text('All .ru sites'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-move:proxy')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: result,
        matching: find.text('by YouTube · 5 sites'),
      ),
      findsOneWidget,
    );

    await tester.enterText(find.byKey(const Key('routing-check')), '77.88.8.8');
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: result,
        matching: find.text('by direct · 2 networks'),
      ),
      findsOneWidget,
    );
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'example.org',
    );
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: result,
        matching: find.text(
          'No rule takes it, so it goes where everything else goes.',
        ),
      ),
      findsOneWidget,
    );
    expect(find.textContaining('checks its address against'), findsOneWidget);
  });

  testWidgets('text and rules edit the same lines; long groups fold', (
    tester,
  ) async {
    final editor = await _open(tester, {
      ..._profile(),
      'ProxySites': [for (var i = 0; i < 12; i++) 'full:s$i.example'],
    });
    expect(_inLane('proxy', 'full:s0.example'), findsNothing);
    expect(_inLane('proxy', 's7.example'), findsOneWidget);
    expect(_inLane('proxy', 's8.example'), findsNothing);
    await tester.tap(find.byKey(const ValueKey('routing-more:proxy')));
    await tester.pumpAndSettle();
    expect(_inLane('proxy', 's11.example'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('routing-text:block')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey('routing-field:BlockSites')),
      'geosite:win-spy\nkeyword:tracker',
    );
    await tester.tap(find.byKey(const ValueKey('routing-text:block')));
    await tester.pumpAndSettle();
    expect(_inLane('block', 'keyword:tracker'), findsOneWidget);
    expect(_changes('+ keyword:tracker, in Block'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(editor.closes, 1);
    expect(editor.closed, isNull);
    expect(editor.saved, isNull);
  });

  test('routingDraft client replays golden setting changes and independent undo', () async {
    final client = RoutingExplainClient(
      StandaloneFakeRoutingExplain(),
    );
    final before = {
      'Name': 'A',
      'RemoteDNSIP': '1.1.1.1',
      'RemoteDNSType': 'DoU',
      'DnsHosts': {'a.example': '192.0.2.1'},
    };
    final after = {
      'Name': 'B',
      'RemoteDNSIP': '9.9.9.9',
      'RemoteDNSType': 'DoH',
      'DnsHosts': {'a.example': '192.0.2.1'},
    };
    final described = await client.routingDraftDescribe(before: draft(before), after: draft(after));
    final changes = formatRoutingDraftChanges(described.changes);
    expect(changes.map((change) => '$change'), [
      '~ Profile name changed',
      '~ Remote DNS changed',
    ]);
    expect(
      (await client.routingDraftDescribe(before: draft(before), after: draft(before))).changes,
      isEmpty,
    );
    // Each undoes alone, every key its name covers.
    expect(
      (await client.routingDraftUndo(before: draft(before), after: draft(after), changeId: changes[0].id)).profile,
      {...after, 'Name': 'A'},
    );
    expect(
      (await client.routingDraftUndo(before: draft(before), after: draft(after), changeId: changes[1].id)).profile,
      {...after, 'RemoteDNSIP': '1.1.1.1', 'RemoteDNSType': 'DoU'},
    );
  });

  testWidgets('a network rule stays a network rule when moved or removed', (
    tester,
  ) async {
    // An ext: entry reads as a site rule, but this one is in DirectIp.
    final editor = await _open(tester, {
      ..._profile(),
      'DirectIp': ['geoip:direct', 'ext:custom.dat:!ru'],
    });
    final chip = find.byKey(const ValueKey('routing-chip:ext:custom.dat:!ru'));
    await tester.tap(chip);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-move:proxy')));
    await tester.pumpAndSettle();
    await _save(tester);
    expect(editor.result['DirectIp'], ['geoip:direct']);
    expect(editor.result['ProxyIp'], ['ext:custom.dat:!ru']);
    expect(editor.result['ProxySites'], ['geosite:youtube']);

    await tester.tap(chip);
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('routing-remove:ext:custom.dat:!ru')).first,
    );
    await tester.pumpAndSettle();
    await _save(tester);
    expect(editor.result['ProxyIp'], isEmpty);
    expect(editor.result['ProxySites'], ['geosite:youtube']);
  });

  testWidgets('a group moves with the keyboard from its handle', (
    tester,
  ) async {
    final editor = await _open(tester);
    // Block, Direct, Proxy: Direct moves up, then Block down to the end.
    final direct = find.byKey(const ValueKey('routing-drag-focus:direct'));
    Focus.of(
      tester.element(find.byKey(const ValueKey('routing-drag:direct'))),
    ).requestFocus();
    await tester.pump();
    expect(direct, findsOneWidget);
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
    await tester.pumpAndSettle();
    Focus.of(
      tester.element(find.byKey(const ValueKey('routing-drag:block'))),
    ).requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
    await tester.pumpAndSettle();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
    await tester.pumpAndSettle();
    await _save(tester);
    expect(editor.result['RouteOrder'], 'direct-proxy-block');
  });

  testWidgets('a 400 px page fits every tab in each language', (tester) async {
    addTearDown(() => appLocale = const Locale('en'));
    for (final language in ['en', 'ru']) {
      appLocale = Locale(language);
      await _open(tester, {
        ..._profile(),
        'RemoteDNSType': 'DoH',
        'RemoteDNSDomain': 'https://dns.google/dns-query',
        'RemoteDNSIP': '8.8.8.8',
        'DomesticDNSType': 'DoH',
        'DomesticDNSDomain': 'https://77.88.8.8/dns-query',
        'DomesticDNSIP': '77.88.8.8',
        'DomesticDNSDomains': ['domain:ru', 'geosite:whitelist'],
        'DnsHosts': {'router.lan': '192.168.1.1'},
        'ManagedSources': [
          {
            'id': 'block',
            'url': 'https://lists.example/ads.txt',
            'destination': 'block',
            'matchMode': 'subdomains',
          },
        ],
      }, const Size(432, 900));
      for (final tab in [0, 1, 2]) {
        await tester.tap(find.byKey(ValueKey('routing-tab:$tab')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull, reason: '$language tab $tab');
      }
    }
  });

  testWidgets('a downloaded DNS list gives the second resolver its sites', (
    tester,
  ) async {
    await _open(tester, {
      ..._profile(),
      'ManagedSources': [
        {
          'id': 'dns',
          'url': 'https://lists.example/dns.txt',
          'destination': 'dns',
          'matchMode': 'subdomains',
        },
      ],
    });
    await tester.tap(_tab('DNS'));
    await tester.pumpAndSettle();
    // The list shows on the resolver that answers it.
    expect(find.text('Asked for these sites only'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('routing-dns-list:1:dns')),
        matching: find.text('List from lists.example'),
      ),
      findsOneWidget,
    );
    expect(
      find.text('Used when the first fails or takes over 2 s'),
      findsNothing,
    );
  });

  test('routingDraft client handles multi-group rules, IP moves, and group order changes', () async {
    final client = RoutingExplainClient(
      StandaloneFakeRoutingExplain(),
    );
    final before = {
      'BlockSites': ['geosite:ads'],
      'ProxySites': ['geosite:whitelist'],
    };
    final after = {
      'BlockSites': ['geosite:ads', 'geosite:whitelist'],
      'ProxySites': ['geosite:whitelist'],
    };
    String nameOf(String rule, {bool network = false}) =>
        rule == 'geosite:whitelist' ? 'whitelist · sites' : rule;
    final changes = formatRoutingDraftChanges(
      (await client.routingDraftDescribe(before: draft(before), after: draft(after))).changes,
      nameOf,
    );
    expect(changes.map((change) => '$change'), ['+ whitelist · sites, in Block']);
    expect(
      (await client.routingDraftUndo(before: draft(before), after: draft(after), changeId: changes.single.id)).profile,
      before,
    );
    final back = formatRoutingDraftChanges(
      (await client.routingDraftDescribe(before: draft(after), after: draft(before))).changes,
      nameOf,
    );
    expect(back.map((change) => '$change'), ['− whitelist · sites, from Block']);
    expect(
      (await client.routingDraftUndo(before: draft(after), after: draft(before), changeId: back.single.id)).profile,
      after,
    );
  });

  testWidgets('a rule whose sites a group above takes is marked', (
    tester,
  ) async {
    await _open(tester);
    final youtube = find.byKey(const ValueKey('routing-chip:geosite:youtube'));
    // Direct runs before Proxy, and All .ru sites takes youtube.ru.
    expect(
      find.descendant(of: youtube, matching: find.byType(OverlapBadge)),
      findsOneWidget,
    );
    expect(find.byType(OverlapBadge), findsOneWidget);
    // A rule without a prefix keeps its own fill, apart from the overlap amber.
    final plain = find.byKey(const ValueKey('routing-chip:lkfl2.nalog.ru'));
    final plainFill = tester
        .widget<Material>(
          find.descendant(of: plain, matching: find.byType(Material)).first,
        )
        .color;
    expect(
      plainFill,
      Theme.of(
        tester.element(plain),
      ).colorScheme.tertiaryContainer.withValues(alpha: 0.45),
    );
    expect(
      plainFill,
      isNot(statusToneColors(tester.element(plain), StatusTone.warning).$2),
    );
    await tester.tap(youtube);
    await tester.pumpAndSettle();
    final details = find.byKey(const Key('routing-overlap-details'));
    // A notice's corners, as every other filled explanation has.
    expect(
      (tester.widget<Container>(details).decoration! as BoxDecoration)
          .borderRadius,
      BorderRadius.circular(10),
    );
    expect(
      find.descendant(
        of: details,
        matching: find.text('1 site goes elsewhere first:'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(of: details, matching: find.text('youtube.ru →')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: details, matching: find.text('by All .ru sites')),
      findsOneWidget,
    );
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    // Without the rule above, nothing takes them first.
    await tester.tap(find.byKey(const ValueKey('routing-remove:domain:ru')));
    await tester.pumpAndSettle();
    expect(find.byType(OverlapBadge), findsNothing);
  });

  testWidgets('each change undoes on its own', (tester) async {
    final editor = await _open(tester);
    Finder undo(int index) => find.byKey(ValueKey('routing-undo:$index'));
    await tester.tap(
      find.byKey(const ValueKey('routing-remove:geosite:win-spy')),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('routing-remove:geosite:whitelist')),
    );
    await tester.pumpAndSettle();
    expect(_changes('− win-spy · 2 sites, from Block'), findsOneWidget);
    expect(_changes('− whitelist · 2 sites, from Direct'), findsOneWidget);
    await tester.tap(undo(0));
    await tester.pumpAndSettle();
    expect(_inLane('block', 'win-spy · 2 sites'), findsOneWidget);
    expect(_changes('− win-spy · 2 sites, from Block'), findsNothing);
    expect(_changes('− whitelist · 2 sites, from Direct'), findsOneWidget);
    // A setting's field shows its value again.
    await tester.tap(_tab('Advanced'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey('routing-field:Name')),
      'Other',
    );
    await tester.pumpAndSettle();
    expect(_changes('~ Profile name changed'), findsOneWidget);
    await tester.tap(undo(1));
    await tester.pumpAndSettle();
    final name = tester.widget<TextField>(
      find.byKey(const ValueKey('routing-field:Name')),
    );
    expect(name.controller!.text, 'Fixture');
    await tester.tap(undo(0));
    await tester.pumpAndSettle();
    expect(find.text('No changes'), findsOneWidget);
    expect(editor.draft.dirty, isFalse);
  });

  testWidgets('the DNS tab says where each resolver’s lookups go', (
    tester,
  ) async {
    final editor = await _open(tester, {
      ..._profile(),
      'DomesticDNSIP': '77.88.8.8',
    });
    await tester.tap(_tab('DNS'));
    await tester.pumpAndSettle();
    String goes(int index) => tester
        .widget<RuleOutcome>(
          find.descendant(
            of: find.byKey(ValueKey('routing-dns:$index')),
            matching: find.byType(RuleOutcome),
          ),
        )
        .action
        .name;
    // The first, over UDP, takes the server; the second's address is in a
    // Direct list.
    expect(goes(0), 'proxy');
    expect(goes(1), 'direct');
    expect(
      find.text('Used when the first fails or takes over 2 s'),
      findsOneWidget,
    );

    // The second resolver can answer some sites only, chosen as chips.
    // The test font is wide: the tile's middle is its help button.
    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('routing-dns-explicit:1')),
        matching: find.byType(ElarniSwitch),
      ),
    );
    await tester.pumpAndSettle();
    // With no site yet, the core never asks it.
    expect(
      find.text('Used for no site: its site list is empty'),
      findsOneWidget,
    );
    expect(
      tester.widget<FilledButton>(find.byKey(const ValueKey('routing-dns-add:1'))).onPressed,
      isNull,
    );
    await tester.enterText(
      find.byKey(const ValueKey('routing-field:dns-add:1')),
      'domain:ru',
    );
    await tester.pump();
    expect(
      tester.widget<FilledButton>(find.byKey(const ValueKey('routing-dns-add:1'))).onPressed,
      isNotNull,
    );
    await tester.tap(find.byKey(const ValueKey('routing-dns-add:1')));
    await tester.pumpAndSettle();
    expect(find.text('All .ru sites'), findsOneWidget);
    expect(find.text('Asked for these sites only'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('routing-dns-add-list:1')));
    await tester.pumpAndSettle();
    // Only site lists can choose a resolver.
    expect(
      find.byKey(const ValueKey('routing-list-item:geoip:direct')),
      findsNothing,
    );
    final dnsWhitelist = find.byKey(const ValueKey('routing-list-item:geosite:whitelist'));
    await tester.scrollUntilVisible(
      dnsWhitelist, 200,
      scrollable: find.descendant(of: find.byType(ListView), matching: find.byType(Scrollable)),
    );
    await tester.tap(dnsWhitelist);
    await tester.pumpAndSettle();
    expect(find.text('whitelist · 2 sites'), findsOneWidget);
    await tester.tap(find.byKey(const Key('routing-fake-dns')));
    await tester.pumpAndSettle();
    await tester.tap(_tab('Advanced'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('routing-strategy:AsIs')));
    await tester.pumpAndSettle();
    await _save(tester);
    expect(editor.result['DomesticDNSDomains'], [
      'domain:ru',
      'geosite:whitelist',
    ]);
    expect(editor.result['FakeDNS'], 'true');
    expect(editor.result['DomainStrategy'], 'AsIs');
  });

  testWidgets('editor check panel qualifies uncertain fallback results', (
    tester,
  ) async {
    await _open(tester, {
      ..._profile(),
      'DomainStrategy': 'IPIfNonMatch',
      'BlockIp': ['192.0.2.0/24'],
      'GlobalProxy': 'true',
    });
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'example.org',
    );
    await tester.pumpAndSettle();
    expect(find.text('May be'), findsOneWidget);
  });

  testWidgets(
    'settled overview debounces edits and updates chips, overlaps, and DNS from DTOs',
    (tester) async {
      final editor = await _open(
        tester,
        null,
        const Size(1300, 1100),
        null,
        null,
        const Duration(milliseconds: 150),
        null,
        false,
      );
      List<({String operation, Map<String, Object?> payload})> overviewCalls() =>
          editor.fake.explainCalls.where((c) => c.operation == 'routingOverview').toList();
      // Before the settle window elapses: raw rule texts, no overlap, 0 overview calls.
      expect(overviewCalls(), isEmpty);
      expect(_inLane('proxy', 'geosite:youtube'), findsOneWidget);
      expect(find.byType(OverlapBadge), findsNothing);

      // Advance past settle: the overview populates chips, overlap, DNS.
      await tester.pump(const Duration(milliseconds: 150));
      await tester.pump();
      expect(overviewCalls(), hasLength(1));
      expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
      expect(_inLane('direct', 'All .ru sites'), findsOneWidget);
      expect(_inLane('direct', 'lkfl2.nalog.ru · contains'), findsOneWidget);
      expect(find.byType(OverlapBadge), findsOneWidget);

      // Rapid edits within 150 ms coalesce into one routingOverview request.
      await tester.tap(_tab('Advanced'));
      await tester.pump();
      await tester.enterText(
        find.byKey(const ValueKey('routing-field:Name')),
        'Edit 1',
      );
      await tester.pump(const Duration(milliseconds: 60));
      await tester.enterText(
        find.byKey(const ValueKey('routing-field:Name')),
        'Edit 2',
      );
      await tester.pump(const Duration(milliseconds: 60));
      expect(overviewCalls(), hasLength(1));
      await tester.pump(const Duration(milliseconds: 150));
      await tester.pump();
      expect(overviewCalls(), hasLength(2));
      expect(
        (jsonDecode(overviewCalls().last.payload['profile']! as String)
            as Map)['Name'],
        'Edit 2',
      );

      // DNS tab reads resolver routes and second-resolver state from DTO.
      await tester.tap(_tab('DNS'));
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('routing-dns:0')),
          matching: find.byType(RuleOutcome),
        ),
        findsOneWidget,
      );
      expect(
        find.text('Used when the first fails or takes over 2 s'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'identical rule text in site and IP fields keeps distinct labels and plain flags',
    (tester) async {
      for (final order in ['block-direct-proxy', 'proxy-direct-block']) {
        await _open(tester, {
          ..._profile(),
          'RouteOrder': order,
          'DirectSites': ['192.0.2.1'],
          'DirectIp': <String>[],
          'ProxySites': <String>[],
          'ProxyIp': ['192.0.2.1'],
        });
        expect(_inLane('direct', '192.0.2.1 · contains'), findsOneWidget);
        expect(_inLane('proxy', '192.0.2.1'), findsOneWidget);
        expect(_inLane('proxy', '192.0.2.1 · contains'), findsNothing);

        // Site chip offers domain: fix; IP chip does not.
        await tester.tap(_inLane('direct', '192.0.2.1 · contains'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-use-domain')), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();

        await tester.tap(_inLane('proxy', '192.0.2.1'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-use-domain')), findsNothing);
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
      }
    },
  );

  testWidgets(
    'editing a geofile URL drops that file from overview files until restored',
    (tester) async {
      final editor = await _open(tester, {
        ..._profile(),
        'Geositeurl': 'https://a.example/geosite.dat',
        'Geoipurl': 'https://a.example/geoip.dat',
      });
      expect(
        editor.fake.explainCalls
            .lastWhere((c) => c.operation == 'routingOverview')
            .payload['files'],
        {
          'sites': '@sites',
          'networks': '@networks',
        },
      );
      expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);

      await tester.tap(_tab('Advanced'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('routing-field:Geositeurl')),
        'https://b.example/geosite.dat',
      );
      await tester.pumpAndSettle();
      // Only networks stays in files; geosite count drops to generic "sites".
      expect(
        editor.fake.explainCalls
            .lastWhere((c) => c.operation == 'routingOverview')
            .payload['files'],
        {
          'networks': '@networks',
        },
      );
      await tester.tap(_tab('Rules'));
      await tester.pumpAndSettle();
      expect(_inLane('proxy', 'YouTube · sites'), findsOneWidget);
      expect(_inLane('direct', 'direct · 2 networks'), findsOneWidget);

      // Restoring the saved URL brings @sites and the list count back.
      await tester.tap(_tab('Advanced'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('routing-field:Geositeurl')),
        'https://a.example/geosite.dat',
      );
      await tester.pumpAndSettle();
      await tester.tap(_tab('Rules'));
      await tester.pumpAndSettle();
      expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
    },
  );

  testWidgets(
    'unreadable draft and native_unavailable hide overlaps and DNS routes while keeping chip labels',
    (tester) async {
      for (final errorCode in ['invalid_routing', 'native_unavailable']) {
        var fail = false;
        await _open(
          tester,
          {
            ..._profile(),
            'DomesticDNSIP': '77.88.8.8',
            'DomesticDNSDomains': ['domain:ru'],
          },
          const Size(1300, 1100),
          (op, payload) {
            if (fail) throw PlatformException(code: errorCode);
            return null;
          },
        );
        expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
        expect(find.byType(OverlapBadge), findsOneWidget);

        // Edit draft while explain fails with errorCode.
        fail = true;
        await tester.tap(_tab('Advanced'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const ValueKey('routing-field:Name')),
          'Broken $errorCode',
        );
        await tester.pumpAndSettle();

        // Rules tab: accumulated chip labels stay; overlaps hide; unreadable shown.
        await tester.tap(_tab('Rules'));
        await tester.pumpAndSettle();
        expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
        expect(_inLane('direct', 'All .ru sites'), findsOneWidget);
        expect(_inLane('direct', 'lkfl2.nalog.ru · contains'), findsOneWidget);
        expect(find.byType(OverlapBadge), findsNothing);
        expect(
          find.byKey(const Key('routing-rules-unreadable')),
          findsOneWidget,
        );
        expect(find.text(l10n.checkUnreadable), findsOneWidget);

        // DNS tab: resolver routes hide, unreadable shown, DNS site chip keeps label.
        await tester.tap(_tab('DNS'));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('routing-dns:0')),
            matching: find.byType(RuleOutcome),
          ),
          findsNothing,
        );
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('routing-dns:1')),
            matching: find.byType(RuleOutcome),
          ),
          findsNothing,
        );
        expect(
          find.byKey(const Key('routing-dns-unreadable')),
          findsOneWidget,
        );
        expect(find.text('All .ru sites'), findsOneWidget);

        // Fixing the draft restores overlaps and DNS routes.
        fail = false;
        await tester.tap(_tab('Advanced'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const ValueKey('routing-field:Name')),
          'Fixed $errorCode',
        );
        await tester.pumpAndSettle();
        await tester.tap(_tab('Rules'));
        await tester.pumpAndSettle();
        expect(find.byType(OverlapBadge), findsOneWidget);
        expect(
          find.byKey(const Key('routing-rules-unreadable')),
          findsNothing,
        );
        await tester.tap(_tab('DNS'));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('routing-dns:1')),
            matching: find.byType(RuleOutcome),
          ),
          findsOneWidget,
        );
        expect(find.byKey(const Key('routing-dns-unreadable')), findsNothing);
      }
    },
  );

  testWidgets(
    'editor chips, overlaps, and DNS render purely from RoutingExplainClient DTOs',
    (tester) async {
      final editor = await _open(
        tester,
        {..._profile(), 'DomesticDNSIP': '77.88.8.8'},
      );
      expect(_inLane('block', 'win-spy · 2 sites'), findsOneWidget);
      expect(_inLane('direct', 'direct · 2 networks'), findsOneWidget);
      expect(_inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
      expect(find.byType(OverlapBadge), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('routing-chip:geosite:youtube')));
      await tester.pumpAndSettle();
      final details = find.byKey(const Key('routing-overlap-details'));
      expect(
        find.descendant(
          of: details,
          matching: find.text('1 site goes elsewhere first:'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(of: details, matching: find.text('by All .ru sites')),
        findsOneWidget,
      );
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();

      await tester.tap(_tab('DNS'));
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('routing-dns:1')),
          matching: find.byType(RuleOutcome),
        ),
        findsOneWidget,
      );
      expect(
        find.text('Used when the first fails or takes over 2 s'),
        findsOneWidget,
      );
      expect(
        editor.fake.explainCalls.map((c) => c.operation),
        containsAll(['routingOverview', 'routingEntries']),
      );
    },
  );

  testWidgets(
    'RuleLanes indexes overlaps once per overview and preserves field preference and fallback',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1300, 1100));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final fields = <String, TextEditingController>{
        'BlockSites': TextEditingController(text: 'fallback.example'),
        'BlockIp': TextEditingController(),
        'DirectSites': TextEditingController(text: 'shared.example'),
        'DirectIp': TextEditingController(),
        'ProxySites': TextEditingController(
          text: [for (var i = 0; i < 200; i++) 'full:s$i.example'].join('\n'),
        ),
        'ProxyIp': TextEditingController(),
      };
      addTearDown(() {
        for (final c in fields.values) {
          c.dispose();
        }
      });

      OverlapView overlap(
        RuleAction action,
        String rule, {
        required bool sites,
        required int taken,
      }) => OverlapView(
        action: action,
        rule: rule,
        sites: sites,
        taken: taken,
        whole: taken,
        checked: taken,
        complete: true,
        never: false,
        examples: const [],
      );

      final overlaps = _CountingOverlapList([
        // Field preference + first-match precedence for DirectSites 'shared.example':
        // earlier ips overlap (9) loses to matching sites overlap (3), which beats later sites (99).
        overlap(RuleAction.direct, 'shared.example', sites: false, taken: 9),
        overlap(RuleAction.direct, 'shared.example', sites: true, taken: 3),
        overlap(RuleAction.direct, 'shared.example', sites: true, taken: 99),
        // Fallback + first-match precedence for BlockSites 'fallback.example':
        // no sites entry exists, so falls back to first (action, rule) entry (7, not 88).
        overlap(RuleAction.block, 'fallback.example', sites: false, taken: 7),
        overlap(RuleAction.block, 'fallback.example', sites: false, taken: 88),
        for (var i = 0; i < 50; i++)
          overlap(RuleAction.proxy, 'full:s$i.example', sites: true, taken: 2),
      ]);
      const emptyDns = DnsView(
        resolvers: [],
        hosts: [],
        fakeDns: false,
      );
      RoutingOverviewData makeOverview(List<OverlapView> list) =>
          RoutingOverviewData(
            groups: const [],
            managed: const [],
            proxyFallback: true,
            domainStrategy: DomainStrategy.ipIfNonMatch,
            networkNote: null,
            dns: emptyDns,
            overlaps: list,
          );

      Widget harness(RoutingOverviewData overview) => MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: RuleLanes(
              fields: fields,
              order: const [
                RuleAction.block,
                RuleAction.direct,
                RuleAction.proxy,
              ],
              onOrder: (_) {},
              proxyFallback: true,
              onFallback: (_) {},
              sources: const [],
              onAddSource: (_, _) => true,
              onSource: (_, _) {},
              explain: RoutingExplainClient(StandaloneFakeRoutingExplain()),
              overview: overview,
            ),
          ),
        ),
      );

      final first = makeOverview(overlaps);
      await tester.pumpWidget(harness(first));
      await tester.pumpAndSettle();

      // Single pass over the overlap list across all 202 rules (not O(rules * overlaps)).
      expect(overlaps.elementReads, overlaps.length);

      // Field preference & first-match: DirectSites 'shared.example' gets taken=3.
      final sharedBadge = tester.widget<OverlapBadge>(
        find.descendant(
          of: find.byKey(const ValueKey('routing-chip:shared.example')),
          matching: find.byType(OverlapBadge),
        ),
      );
      expect(sharedBadge.taken, 3);

      // Fallback & first-match: BlockSites 'fallback.example' falls back to taken=7.
      final fallbackBadge = tester.widget<OverlapBadge>(
        find.descendant(
          of: find.byKey(const ValueKey('routing-chip:fallback.example')),
          matching: find.byType(OverlapBadge),
        ),
      );
      expect(fallbackBadge.taken, 7);

      // Expanding the folded 200-rule lane with the same overview performs 0 extra reads.
      await tester.tap(find.byKey(const ValueKey('routing-more:proxy')));
      await tester.pumpAndSettle();
      expect(overlaps.elementReads, overlaps.length);

      // Updating to a new overview indexes the new overlap list exactly once.
      final nextOverlaps = _CountingOverlapList([
        overlap(RuleAction.direct, 'shared.example', sites: true, taken: 4),
      ]);
      await tester.pumpWidget(harness(makeOverview(nextOverlaps)));
      await tester.pumpAndSettle();
      expect(nextOverlaps.elementReads, nextOverlaps.length);
      final updatedBadge = tester.widget<OverlapBadge>(
        find.descendant(
          of: find.byKey(const ValueKey('routing-chip:shared.example')),
          matching: find.byType(OverlapBadge),
        ),
      );
      expect(updatedBadge.taken, 4);
    },
  );

  testWidgets(
    'settled typed-rule describe and async _addTyped place rules, disable Save while pending, refuse invalid rules, and handle errors',
    (tester) async {
      Completer<void>? describeGate;
      var failDescribe = false;
      final editor = await _open(
        tester, null, const Size(1300, 1100),
        (op, payload) => op == 'routingDescribe' && failDescribe
            ? (throw PlatformException(code: 'native_unavailable'))
            : null,
        (op, payload) async { if (op == 'routingDescribe' && describeGate != null) await describeGate.future; },
        Duration.zero, null, true, true, const Duration(milliseconds: 150),
      );
      final add = find.byKey(const ValueKey('routing-add:proxy')), addBtn = find.byKey(const ValueKey('routing-add-button:proxy'));
      final explain = find.byKey(const ValueKey('routing-add-explain:proxy'));
      int describeCalls() => editor.fake.explainCalls.where((c) => c.operation == 'routingDescribe').length;
      Future<void> enter(Finder f, String t, [Duration? d]) async { await tester.enterText(f, t); await tester.pump(d); }

      // Rapid typing coalesces into one settled routingDescribe call; pending shows checkReading.
      await enter(add, 'tik', const Duration(milliseconds: 60));
      expect(describeCalls(), 0);
      expect(find.descendant(of: explain, matching: find.text(l10n.checkReading)), findsOneWidget);
      await enter(add, 'domain:example.org', const Duration(milliseconds: 60));
      expect(describeCalls(), 0);
      await tester.pump(const Duration(milliseconds: 150));
      await tester.pump();
      expect(describeCalls(), 1);
      expect(find.descendant(of: explain, matching: find.text('example.org and its subdomains.')), findsOneWidget);

      // Double-submit while routingDescribe is in flight sends one call and places ext-ip: into *Ip.
      describeGate = Completer<void>();
      await enter(add, 'ext-ip:custom.dat:ru');
      await tester.tap(addBtn);
      await tester.pump();
      await tester.tap(addBtn);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump();
      expect(editor.fake.explainCalls.where((c) => c.operation == 'routingDescribe' && c.payload['rule'] == 'ext-ip:custom.dat:ru').length, 1);
      describeGate.complete();
      describeGate = null;
      await tester.pumpAndSettle();
      expect(_inLane('proxy', 'ext-ip:custom.dat:ru'), findsOneWidget);

      // Negated geosite and scoped IPv6 are refused as invalid network rules without changing draft.
      for (final bad in ['!geosite:youtube', 'fe80::1%1']) {
        await enter(add, bad);
        await tester.tap(addBtn);
        await tester.pumpAndSettle();
        expect(find.text(l10n.ruleInvalidAddress(bad)), findsOneWidget);
        expect(find.byKey(ValueKey('routing-chip:$bad')), findsNothing);
      }

      // Editing text while _addTyped awaits routingDescribe drops the stale add cleanly.
      final staleGate = Completer<void>();
      describeGate = staleGate;
      await enter(add, 'stale.example');
      await tester.tap(addBtn);
      await tester.pump();
      await enter(add, 'domain:fresh.example');
      describeGate = null;
      staleGate.complete();
      await tester.pumpAndSettle();
      expect(_inLane('proxy', 'stale.example'), findsNothing);
      expect(tester.widget<TextField>(add).controller!.text, 'domain:fresh.example');
      await tester.tap(addBtn);
      await tester.pumpAndSettle();
      expect(_inLane('proxy', 'fresh.example'), findsOneWidget);

      // native_unavailable shows checkUnreadable without corrupting state or clearing input.
      failDescribe = true;
      await enter(add, '203.0.113.7', const Duration(milliseconds: 150));
      await tester.pumpAndSettle();
      expect(find.descendant(of: explain, matching: find.text(l10n.checkUnreadable)), findsOneWidget);
      await tester.tap(addBtn);
      await tester.pumpAndSettle();
      expect(find.text(l10n.checkUnreadable), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-chip:203.0.113.7')), findsNothing);
      expect(tester.widget<TextField>(add).controller!.text, '203.0.113.7');
      failDescribe = false;

      // Save stays disabled across tab switches while a submitted Block rule awaits routingDescribe, then saves it once.
      describeGate = Completer<void>();
      await enter(find.byKey(const ValueKey('routing-add:block')), 'domain:ads.example');
      await tester.tap(find.byKey(const ValueKey('routing-add-button:block')));
      await tester.pump();
      await tester.tap(_tab('DNS'));
      await tester.pumpAndSettle();
      expect(find.byType(RuleLanes), findsNothing);
      expect(tester.widget<FilledButton>(find.widgetWithText(FilledButton, 'Validate and save')).onPressed, isNull);
      await tester.tap(find.text('Validate and save'));
      await tester.pump();
      expect(editor.saved, isNull);
      describeGate.complete();
      describeGate = null;
      await tester.pumpAndSettle();
      await _save(tester);
      expect(editor.result['BlockSites'], ['geosite:win-spy', 'domain:ads.example']);
      expect(editor.result['ProxySites'], ['geosite:youtube', 'domain:fresh.example']);
      expect(editor.result['ProxyIp'], ['ext-ip:custom.dat:ru']);
    },
  );

  testWidgets(
    'chip details popover uses routingEntries/routingDescribe, protects site-field IP text, and handles pending/error/dispose',
    (tester) async {
      Completer<void>? entriesGate;
      var failDetail = false, failOverview = false;
      final editor = await _open(
        tester,
        {..._profile(), 'DirectSites': ['domain:ru', '192.0.2.1', 'geosite:whitelist'], 'ProxyIp': ['192.0.2.1']},
        const Size(1300, 1100),
        (op, payload) {
          if (op == 'routingOverview' && failOverview) throw PlatformException(code: 'invalid_routing');
          if ((op == 'routingEntries' || op == 'routingDescribe') && failDetail) throw PlatformException(code: 'native_unavailable');
          return null;
        },
        (op, payload) async { if (op == 'routingEntries' && entriesGate != null) await entriesGate.future; },
      );
      final details = find.byKey(const Key('routing-rule-details'));
      Future<void> esc() async { await tester.sendKeyEvent(LogicalKeyboardKey.escape); await tester.pumpAndSettle(); }
      Future<void> tapSettle(Finder f) async { await tester.tap(f); await tester.pumpAndSettle(); }

      // List chip: pending shows checkReading; closing mid-flight causes no setState-after-dispose.
      entriesGate = Completer<void>();
      await tester.tap(find.byKey(const ValueKey('routing-chip:geosite:youtube')));
      await tester.pump();
      expect(find.byKey(const Key('routing-detail-reading')), findsOneWidget);
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pump();
      entriesGate.complete();
      entriesGate = null;
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      await tapSettle(find.byKey(const ValueKey('routing-chip:geosite:youtube')));
      expect(find.descendant(of: details, matching: find.text('yt.be · youtu.be · ytimg.com · youtube.ru · …')), findsOneWidget);
      await esc();

      // IP field chip uses routingDescribe; IP-shaped text in DirectSites stays plain wording.
      await tapSettle(_inLane('proxy', '192.0.2.1'));
      expect(find.descendant(of: details, matching: find.text('The address 192.0.2.1.')), findsOneWidget);
      await esc();

      await tapSettle(_inLane('direct', '192.0.2.1 · contains'));
      expect(find.descendant(of: details, matching: find.textContaining('Names that contain “192.0.2.1”')), findsOneWidget);
      expect(find.text('The address 192.0.2.1.'), findsNothing);
      await esc();

      // Unlabeled chip: routingEntries returns null (not_a_list_rule) -> falls back to routingDescribe and still protects sites.
      failOverview = true;
      await tapSettle(find.byKey(const ValueKey('routing-text:direct')));
      await tester.enterText(find.byKey(const ValueKey('routing-field:DirectSites')), 'domain:ru\n192.0.2.9\nfull:exact.example');
      await tapSettle(find.byKey(const ValueKey('routing-text:direct')));
      await tapSettle(_inLane('direct', 'full:exact.example'));
      expect(find.descendant(of: details, matching: find.text('Only exact.example, not its subdomains.')), findsOneWidget);
      await esc();

      await tapSettle(_inLane('direct', '192.0.2.9'));
      expect(find.descendant(of: details, matching: find.textContaining('Names that contain “192.0.2.9”')), findsOneWidget);
      expect(find.byKey(const Key('routing-use-domain')), findsOneWidget);
      await esc();

      failDetail = true;
      editor.client.clearCache();
      await tapSettle(find.byKey(const ValueKey('routing-chip:geosite:win-spy')));
      expect(find.byKey(const Key('routing-detail-unreadable')), findsOneWidget);
    },
  );

  testWidgets(
    'list picker loads via routingLists, caches per files, places network lists in *Ip, and handles unavailable',
    (tester) async {
      Completer<void>? listsGate;
      var failLists = false;
      final editor = await _open(
        tester, null, const Size(1300, 1100),
        (op, payload) => op == 'routingLists' && failLists
            ? (throw PlatformException(code: 'native_unavailable'))
            : null,
        (op, payload) async { if (op == 'routingLists' && listsGate != null) await listsGate.future; },
      );
      int listCalls() => editor.fake.explainCalls.where((c) => c.operation == 'routingLists').length;
      Future<void> tapSettle(Finder f) async { await tester.tap(f); await tester.pumpAndSettle(); }

      listsGate = Completer<void>();
      await tester.tap(find.byKey(const ValueKey('routing-add-list:proxy')));
      await tester.pump();
      expect(find.byKey(const Key('routing-list-reading')), findsOneWidget);
      listsGate.complete();
      listsGate = null;
      await tester.pumpAndSettle();
      expect(listCalls(), 1);
      await tester.enterText(find.byKey(const Key('routing-list-search')), 'geoip:direct');
      await tester.pumpAndSettle();
      await tapSettle(find.byKey(const ValueKey('routing-list-item:geoip:direct')));
      expect(_inLane('proxy', 'direct · 2 networks'), findsOneWidget);

      await tapSettle(find.byKey(const ValueKey('routing-add-list:proxy')));
      expect(listCalls(), 1);
      await tapSettle(find.text('Cancel').last);

      failLists = true;
      editor.client.clearCache();
      await tapSettle(find.byKey(const ValueKey('routing-add-list:proxy')));
      expect(find.byKey(const Key('routing-list-error')), findsOneWidget);
      await tapSettle(find.text('Cancel').last);

      await _save(tester);
      expect(editor.result['ProxyIp'], ['geoip:direct']);

      await _open(tester, null, const Size(1300, 1100), null, null, Duration.zero, const []);
      await tapSettle(find.byKey(const ValueKey('routing-add-list:proxy')));
      expect(find.text(l10n.listsNotRead), findsOneWidget);
    },
  );

  testWidgets(
    'RuleCheckPanel settles input, drops stale responses, and handles invalid_routing/native_unavailable',
    (tester) async {
      Completer<void>? firstGate;
      String? failCode;
      final editor = await _open(
        tester,
        {..._profile(), 'ManagedSources': [{'id': 'm1', 'url': 'https://lists.example/block.txt', 'destination': 'block', 'matchMode': 'subdomains'}]},
        const Size(1300, 1100),
        (op, payload) => op == 'routingCheck' && failCode != null
            ? (throw PlatformException(code: failCode))
            : null,
        (op, payload) async {
          if (op == 'routingCheck' && payload['target'] == 'youtube.ru' && firstGate != null) await firstGate.future;
        },
        Duration.zero, null, true, true, Duration.zero, const Duration(milliseconds: 150),
      );
      final check = find.byKey(const Key('routing-check'));
      int checkCalls() => editor.fake.explainCalls.where((c) => c.operation == 'routingCheck').length;

      await tester.enterText(check, 'you');
      await tester.pump(const Duration(milliseconds: 60));
      expect(checkCalls(), 0);
      expect(find.byKey(const Key('routing-check-reading')), findsOneWidget);
      firstGate = Completer<void>();
      await tester.enterText(check, 'youtube.ru');
      await tester.pump(const Duration(milliseconds: 150));
      await tester.pump();
      expect(checkCalls(), 1);
      expect(find.byKey(const Key('routing-check-reading')), findsOneWidget);

      await tester.enterText(check, 'example.org');
      await tester.pump(const Duration(milliseconds: 150));
      firstGate.complete();
      firstGate = null;
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('routing-check-result')), findsOneWidget);
      expect(find.textContaining('No rule takes it'), findsOneWidget);
      expect(find.textContaining('List from lists.example'), findsOneWidget);
      expect(find.text('by All .ru sites'), findsNothing);

      await tester.enterText(check, 'bad site.com');
      await tester.pump(const Duration(milliseconds: 150));
      await tester.pumpAndSettle();
      expect(find.text(l10n.checkInvalid), findsOneWidget);

      for (final code in ['invalid_routing', 'native_unavailable']) {
        failCode = code;
        await tester.enterText(check, '$code.example');
        await tester.pump(const Duration(milliseconds: 150));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-check-unreadable')), findsOneWidget);
        expect(find.byKey(const Key('routing-check-result')), findsNothing);
      }
    },
  );

  group('per-rule destination picker, custom rules, and unified ordering', () {
    const sampleServers = [
      PolicyServerOption(
        ref: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
        name: 'Berlin',
        subscriptionName: 'Main',
        protocol: 'VLESS',
      ),
      PolicyServerOption(
        ref: ServerRef(subscriptionId: 'sub-1', nodeId: 'n-chain'),
        name: 'Chained',
        subscriptionName: 'Main',
        protocol: 'VLESS',
        eligibility: 'chained',
      ),
    ];
    const healthyGroup = PolicyGroup(
      id: 'g-media',
      name: 'Media',
      strategy: 'select',
      members: [
        PolicyGroupMember(
          id: 'm1',
          server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
        ),
      ],
      selectedMemberId: 'm1',
    );
    const emptyGroup = PolicyGroup(
      id: 'g-empty',
      name: 'EmptyGroup',
      strategy: 'fallback',
      members: [],
    );

    testWidgets(
      'destination picker lists Block, Direct, Default proxy first, then Server and Server group, rejecting empty groups and unavailable targets',
      (tester) async {
        PolicyTarget? picked;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  onPressed: () async {
                    picked = await showPolicyDestinationPicker(
                      context,
                      servers: sampleServers,
                      groups: const [healthyGroup, emptyGroup],
                    );
                  },
                  child: const Text('Dest'),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Dest'));
        await tester.pumpAndSettle();

        final yBlock = tester.getTopLeft(find.byKey(const Key('policy-dest:block'))).dy;
        final yDirect = tester.getTopLeft(find.byKey(const Key('policy-dest:direct'))).dy;
        final yProxy = tester.getTopLeft(find.byKey(const Key('policy-dest:proxy'))).dy;
        final yServer = tester.getTopLeft(find.byKey(const Key('policy-dest:server'))).dy;
        final yGroup = tester.getTopLeft(find.byKey(const Key('policy-dest:group'))).dy;
        expect(yBlock, lessThan(yDirect));
        expect(yDirect, lessThan(yProxy));
        expect(yProxy, lessThan(yServer));
        expect(yServer, lessThan(yGroup));
        expect(find.text('Unavailable'), findsNothing);

        // Selecting Server group offers healthy groups only; empty groups are disabled.
        await tester.tap(find.byKey(const Key('policy-dest:group')));
        await tester.pumpAndSettle();
        final emptyTile = tester.widget<ListTile>(
          find.byKey(const ValueKey('policy-group-choice:g-empty')),
        );
        expect(emptyTile.enabled, isFalse);
        await tester.tap(find.byKey(const ValueKey('policy-group-choice:g-media')));
        await tester.pumpAndSettle();
        expect(picked, const PolicyTarget(kind: 'group', groupId: 'g-media'));
      },
    );

    testWidgets('a custom rule files an ext: list as sites and refuses a bad network', (
      tester,
    ) async {
      PolicyRule? saved;
      Future<void> open(PolicyRule? initial) async {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Builder(
                builder: (context) => TextButton(
                  onPressed: () async => saved = await showCustomRuleDialog(
                    context,
                    initial: initial,
                    servers: sampleServers,
                    groups: const [],
                  ),
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();
      }

      Future<void> save() async {
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();
      }

      final matchers = find.byKey(const Key('policy-custom-rule-matchers'));
      await open(null);
      for (final bad in [
        '10.0.0.0/+8',
        '::ffff:192.0.2.0/120',
        'EXT-IP:custom.dat:cn',
      ]) {
        await tester.enterText(matchers, bad);
        await save();
        expect(saved, isNull, reason: bad);
        expect(find.text(l10n.policyCustomRuleNeedsMatcher), findsOneWidget);
      }
      await tester.enterText(
        matchers,
        'ext:Custom.dat:work ext-ip:custom.dat:cn geoip:us',
      );
      await save();
      expect(saved!.domains, ['ext:Custom.dat:work']);
      expect(saved!.ips, ['ext-ip:custom.dat:cn', 'geoip:us']);

      // A rule that has the list among its networks keeps it there.
      await open(
        const PolicyRule(
          kind: 'custom',
          id: 'r-ext',
          domains: ['ext:custom.dat:work'],
          ips: ['ext:custom.dat:cn'],
          target: PolicyTarget.block,
        ),
      );
      await save();
      expect(saved!.domains, ['ext:custom.dat:work']);
      expect(saved!.ips, ['ext:custom.dat:cn']);
    });

    testWidgets(
      'with a policy, a new custom rule goes above the downloaded lists, which have no arrows of their own',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        RoutingPolicy? savedPolicy;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: RoutingEditor(
                json: jsonEncode({
                  ..._profile(),
                  'ManagedSources': [
                    {
                      'id': 'src-1',
                      'url': 'https://lists.example/media.txt',
                      'destination': 'proxy',
                      'matchMode': 'subdomains',
                    },
                  ],
                }),
                initialPolicy: const RoutingPolicy(
                  version: 1,
                  rules: [
                    PolicyRule(kind: 'builtin', action: 'block'),
                    PolicyRule(kind: 'builtin', action: 'direct'),
                    PolicyRule(
                      kind: 'managed',
                      sourceId: 'src-1',
                      target: PolicyTarget.proxy,
                    ),
                    PolicyRule(kind: 'builtin', action: 'proxy'),
                  ],
                ),
                explain: RoutingExplainClient(StandaloneFakeRoutingExplain()),
                overviewSettle: Duration.zero,
                policyEnabled: true,
                servers: sampleServers,
                onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                  savedPolicy = policy;
                  return true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(_tab('Advanced'));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const ValueKey('routing-source-remove:0')),
          findsOneWidget,
        );
        expect(find.byKey(const ValueKey('routing-source-up:0')), findsNothing);
        expect(find.byKey(const ValueKey('routing-source-down:0')), findsNothing);
        await tester.tap(_tab('Rules'));
        await tester.pumpAndSettle();
        final add = find.byKey(const Key('routing-add-custom-rule'));
        await tester.ensureVisible(add);
        await tester.tap(add);
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('policy-custom-rule-matchers')),
          'video.example',
        );
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(
          [for (final rule in savedPolicy!.rules) rule.action ?? rule.kind],
          ['block', 'direct', 'custom', 'managed', 'proxy'],
        );
      },
    );

    for (final (typed, domains) in [
      (r'regexp:^\S+\.example$', [r'regexp:^\S+\.example$']),
      (r'regexp:^a{1,3}\.com$', [r'regexp:^a{1,3}\.com$']),
      ('full:a.example,full:b.example', ['full:a.example', 'full:b.example']),
      (
        r'full:a.example,,!regexp:^a{1,3}\.com$',
        ['full:a.example', r'!regexp:^a{1,3}\.com$'],
      ),
    ])
      testWidgets('a custom rule splits $typed only between matchers', (
        tester,
      ) async {
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        RoutingPolicy? savedPolicy;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: RoutingEditor(
                json: jsonEncode(_profile()),
                explain: RoutingExplainClient(StandaloneFakeRoutingExplain()),
                overviewSettle: Duration.zero,
                policyEnabled: true,
                servers: sampleServers,
                policyGroups: const [healthyGroup],
                onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                  savedPolicy = policy;
                  return true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing-add-custom-rule')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('policy-custom-rule-matchers')),
          typed,
        );
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(
          savedPolicy!.rules.singleWhere((r) => r.kind == 'custom').domains,
          domains,
        );
      });

    testWidgets(
      'custom rules normalize domain/geosite and IP/CIDR/geoip matchers and unified keyboard reorder keeps RouteOrder synced',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        RoutingPolicy? savedPolicy;
        String? savedJson;
        final fake = StandaloneFakeRoutingExplain();
        final client = RoutingExplainClient(fake);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Padding(
                padding: const EdgeInsets.all(16),
                child: RoutingEditor(
                  json: jsonEncode(_profile()),
                  explain: client,
                  overviewSettle: Duration.zero,
                  policyEnabled: true,
                  servers: sampleServers,
                  policyGroups: const [healthyGroup],
                  onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                    savedJson = json;
                    savedPolicy = policy;
                    return true;
                  },
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Embedded Server groups section is shown inside Rules when groups exist.
        expect(find.byKey(const Key('policy-groups-section')), findsOneWidget);

        // Add custom rule with mixed domain + IP/CIDR matchers targeting Berlin.
        await tester.tap(find.byKey(const Key('routing-add-custom-rule')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-custom-rule-pick-dest')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-dest:server')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-1:n1')),
        );
        await tester.pumpAndSettle();

        // Invalid IP/CIDR rejected before saving.
        await tester.enterText(
          find.byKey(const Key('policy-custom-rule-matchers')),
          '999.999.999.999',
        );
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyCustomRuleNeedsMatcher), findsOneWidget);

        // Valid mixed domain/geosite + IP/CIDR/geoip matchers accepted and normalized.
        await tester.enterText(
          find.byKey(const Key('policy-custom-rule-matchers')),
          'Example.COM\ngeosite:netflix\n198.51.100.0/24\ngeoip:us',
        );
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('routing-policy-sequence')), findsOneWidget);

        // Keyboard reorder: move Block down below Direct via its focus handle.
        final blockHandle = find.byKey(const ValueKey('routing-drag:block'));
        await tester.ensureVisible(blockHandle);
        final focus = Focus.of(tester.element(blockHandle));
        focus.requestFocus();
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();

        expect(savedPolicy, isNotNull);
        final custom = savedPolicy!.rules.singleWhere((r) => r.kind == 'custom');
        expect(custom.id, isNotEmpty);
        expect(custom.domains, ['example.com', 'geosite:netflix']);
        expect(custom.ips, ['198.51.100.0/24', 'geoip:us']);
        expect(
          custom.target,
          const PolicyTarget(
            kind: 'server',
            server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
          ),
        );
        final decoded = jsonDecode(savedJson!) as Map<String, Object?>;
        expect(decoded['RouteOrder'], savedPolicy!.routeOrder);
        expect(decoded['RouteOrder'], 'direct-block-proxy');
      },
    );

    testWidgets('a rule in both fields keeps its network half when moved to a server', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      const rule = 'ext:custom.dat:cn';
      RoutingPolicy? savedPolicy;
      Map<String, Object?>? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: RoutingEditor(
              json: jsonEncode({
                ..._profile(),
                'DirectSites': [rule],
                'DirectIp': [rule],
              }),
              explain: RoutingExplainClient(StandaloneFakeRoutingExplain()),
              overviewSettle: Duration.zero,
              policyEnabled: true,
              servers: sampleServers,
              onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                saved = jsonDecode(json) as Map<String, Object?>;
                savedPolicy = policy;
                return true;
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      final chip = find.byKey(const ValueKey('routing-chip:$rule'));
      await tester.ensureVisible(chip);
      await tester.pumpAndSettle();
      await tester.tap(chip);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Server'));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('policy-server-option:sub-1:n1')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      final custom = savedPolicy!.rules.where((r) => r.kind == 'custom');
      expect([for (final r in custom) ...r.domains], [rule]);
      expect(
        [for (final r in custom) ...r.ips],
        [rule],
        reason: 'DirectIp now holds ${saved!['DirectIp']}',
      );
    });

    testWidgets(
      'narrow 360px window renders custom rules, managed rules, and groups in Russian without overflow',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(360, 740));
        appLocale = const Locale('ru');
        addTearDown(() {
          appLocale = const Locale('en');
          return tester.binding.setSurfaceSize(null);
        });

        final fake = StandaloneFakeRoutingExplain();
        final client = RoutingExplainClient(fake);
        final prof = {
          ..._profile(),
          'ManagedSources': [
            {
              'id': 'src-1',
              'url': 'https://lists.example/media.txt',
              'destination': 'block',
              'matchMode': 'subdomains',
            },
          ],
        };
        const initialPolicy = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(
              kind: 'custom',
              id: 'r-1',
              domains: ['video.example'],
              target: PolicyTarget(kind: 'group', groupId: 'g-media'),
            ),
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(
              kind: 'managed',
              sourceId: 'src-1',
              target: PolicyTarget(
                kind: 'server',
                server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
              ),
            ),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('ru'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveAppLocale,
            home: Scaffold(
              body: Padding(
                padding: const EdgeInsets.all(8),
                child: RoutingEditor(
                  json: jsonEncode(prof),
                  explain: client,
                  overviewSettle: Duration.zero,
                  policyEnabled: true,
                  initialPolicy: initialPolicy,
                  servers: sampleServers,
                  policyGroups: const [healthyGroup],
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('routing-policy-sequence')), findsOneWidget);
        expect(find.byKey(const Key('policy-groups-section')), findsOneWidget);
        expect(find.text('Группы серверов'), findsWidgets);
        expect(find.textContaining('Ручной выбор'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'destination picker disables non-empty repair-blocked select groups and empty groups',
      (tester) async {
        const blockedSelectGroup = PolicyGroup(
          id: 'g-blocked-nonempty',
          name: 'Blocked Manual Group',
          strategy: 'select',
          members: [
            PolicyGroupMember(
              id: 'm2',
              server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
            ),
          ],
          blockedReason: 'missing',
        );
        const emptyBlockedGroup = PolicyGroup(
          id: 'g-empty',
          name: 'Empty Fallback Group',
          strategy: 'fallback',
          members: [],
          blockedReason: 'missing',
        );
        expect(blockedSelectGroup.isRepairBlocked, isTrue);
        expect(emptyBlockedGroup.isRepairBlocked, isTrue);

        PolicyTarget? picked;
        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveAppLocale,
            home: Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  onPressed: () async {
                    picked = await showPolicyDestinationPicker(
                      context,
                      current: PolicyTarget.proxy,
                      servers: sampleServers,
                      groups: const [
                        blockedSelectGroup,
                        emptyBlockedGroup,
                        healthyGroup,
                      ],
                    );
                  },
                  child: const Text('Pick Destination'),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.text('Pick Destination'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-dest:group')));
        await tester.pumpAndSettle();

        // Both the non-empty repair-blocked select group and the empty group
        // must be disabled and non-selectable.
        for (final blockedId in const ['g-blocked-nonempty', 'g-empty']) {
          final tileFinder = find.byKey(
            ValueKey('policy-group-choice:$blockedId'),
          );
          expect(tileFinder, findsOneWidget);
          final tile = tester.widget<ListTile>(tileFinder);
          expect(tile.enabled, isFalse);
          expect(tile.onTap, isNull);
          await tester.tap(tileFinder);
          await tester.pumpAndSettle();
          expect(picked, isNull);
          expect(
            find.byKey(const Key('policy-group-picker-dialog')),
            findsOneWidget,
          );
        }

        // Healthy group remains enabled and selectable.
        final healthyTile = find.byKey(
          const ValueKey('policy-group-choice:g-media'),
        );
        expect(tester.widget<ListTile>(healthyTile).enabled, isTrue);
        await tester.tap(healthyTile);
        await tester.pumpAndSettle();
        expect(
          picked,
          const PolicyTarget(kind: 'group', groupId: 'g-media'),
        );
      },
    );
  });
}
