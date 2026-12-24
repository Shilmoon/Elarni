import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/import_question.dart';
import 'package:elarni/import_question_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/live_domain.dart';

/// A core that answers one request and exits.
final class _FakeCore implements Process {
  _FakeCore(Map<String, Object?> Function(CatalogMap request) answer) {
    stdin = _Requests((line) {
      final reply = answer(catalogMap(jsonDecode(line)));
      if (!_exit.isCompleted)
        _output.add(utf8.encode('${jsonEncode(reply)}\n'));
      kill();
    }, kill);
  }
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();
  @override
  late final IOSink stdin;
  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 1;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) {
      _exit.complete(0);
      _output.close();
    }
    return true;
  }
}

final class _Requests implements IOSink {
  _Requests(this._line, this._closed);
  final void Function(String line) _line;
  final void Function() _closed;
  @override
  void writeln([Object? object = '']) => _line('$object');
  @override
  Future<void> flush() async {}
  @override
  Future<void> close() async => _closed();
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// What the dialog is given, as the domain's reply spells it.
CatalogMap _spelled(ImportQuestion question) {
  CatalogMap address(ImportAddress value) => {
    'text': value.text,
    'network': ?value.network,
    'looksLike': ?value.looksLike,
  };
  return switch (question) {
    SubscriptionQuestion(address: final host) => {
      'kind': 'subscription',
      'addresses': [address(host)],
    },
    ServersQuestion(
      :final count,
      :final addresses,
      :final more,
      :final detail,
      :final routing,
    ) =>
      {
        'kind': 'servers',
        'count': count,
        'addresses': addresses.map(address).toList(),
        'more': more,
        'detail': ?detail,
        if (routing != null) 'routing': {'name': ?routing.name},
      },
    RoutingQuestion(:final name) => {'kind': 'routing', 'name': ?name},
    RoutingOffQuestion() => {'kind': 'routingOff'},
  };
}

void main() {
  // The links every platform is asked about; the other tests of the table are
  // elarni-domain's and the core's.
  final cases =
      (jsonDecode(
                File(
                  'Vendor/libXray/share/testdata/import_question_cases.json',
                ).readAsStringSync(),
              )
              as List<Object?>)
          .map(catalogMap)
          .toList();
  CatalogMap named(String name) =>
      cases.singleWhere((item) => item['name'] == name);

  /// The core as the table has it: it reads servers, and nothing else is
  /// asked of it before the answer.
  ({
    DesktopProxy proxy,
    List<String?> notices,
    List<String> asked,
    List<CatalogMap> saved,
  })
  proxyFor(
    CatalogMap item,
    Future<bool> Function(ImportQuestion question, List<String> asked)? confirm,
  ) {
    final notices = <String?>[], asked = <String>[], saved = <CatalogMap>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: liveDomainPath,
      domainSync: liveDomain,
      startProcess: (_) async => _FakeCore((request) {
        final method = request['method']! as String;
        asked.add(method);
        final payload = catalogMap(request['payload']);
        return switch (method) {
          'normalizeClientInput' => {
            'success': true,
            'data': liveDomain('normalizeClientInput', payload),
          },
          'importClientProfiles' when item['profiles'] != null => {
            'success': true,
            'data': {
              'profiles': item['profiles'],
              'directives': ?item['directives'],
            },
          },
          _ => {'success': false, 'error': 'unsupported_profile'},
        };
      }),
      catalogIO: (method, payload) async {
        if (method != 'loadCatalog') asked.add(method);
        if (method == 'saveCatalog') saved.add(catalogMap(payload['catalog']));
        return method == 'loadCatalog'
            ? {
                'revision': '1',
                'catalog': {'version': 1, 'committed': DesktopCatalog.empty()},
              }
            : {'revision': '${saved.length + 1}'};
      },
      platformIO: (_, _) async => {},
      confirmImport: confirm == null
          ? null
          : (question) => confirm(question, asked),
    );
    addTearDown(proxy.dispose);
    proxy.control.setImportListener(notices.add);
    return (proxy: proxy, notices: notices, asked: asked, saved: saved);
  }

  /// The input as a link the system hands over: a file and an http(s) address
  /// come in one of a client's.
  String link(CatalogMap item) {
    final input = item['input']! as String;
    return RegExp(r'^(?!https?:)[a-z0-9]+://\S+$').hasMatch(input)
        ? input
        : 'incy://import/${base64.encode(utf8.encode(input))}';
  }

  test('a link is asked about by what it adds and from where', () async {
    for (final item in cases) {
      // A link in two wrappers is no link.
      if (item['name'] == 'base64 of a link') continue;
      final questions = <ImportQuestion>[];
      late List<String> before;
      final (:proxy, :notices, :asked, saved: _) = proxyFor(item, (
        question,
        asked,
      ) async {
        questions.add(question);
        before = [...asked];
        return false;
      });
      await proxy.handleLinks([link(item)]);
      final reason = '${item['name']}';
      if (item['want'] == null) {
        expect(questions, isEmpty, reason: reason);
        expect(notices, ['links_failed'], reason: reason);
        continue;
      }
      expect(questions, hasLength(1), reason: '$reason: $notices $asked');
      expect(_spelled(questions.single), item['want'], reason: reason);
      expect(notices, [null], reason: reason);
      // Nothing is fetched, connected or stored before the answer, and Cancel
      // changes nothing.
      expect(before, everyElement('importClientProfiles'), reason: reason);
      expect(asked, before, reason: reason);
    }
  });

  test('Add adds what was asked about, once', () async {
    final item = named('one server');
    var questions = 0;
    final (:proxy, :notices, :asked, :saved) = proxyFor(item, (_, _) async {
      questions++;
      return true;
    });
    await proxy.handleLinks([link(item)]);
    expect(questions, 1);
    expect(notices, everyElement(isNull), reason: '$asked');
    final nodes = [
      for (final source in catalogList(
        catalogMap(saved.last['committed'])['subscriptions'],
      ))
        ...catalogList(source['nodes']),
    ];
    expect(nodes.single['name'], 'DE Frankfurt');
  });

  test('Import imports the routing profile of another link', () async {
    final item = named('routing file in a wrapper');
    final (:proxy, :notices, :asked, :saved) = proxyFor(
      item,
      (_, _) async => true,
    );
    await proxy.handleLinks([link(item)]);
    expect(notices, everyElement(isNull), reason: '$asked');
    final committed = catalogMap(saved.last['committed']);
    expect(catalogList(committed['profiles']).single['name'], 'Asked');
    expect(committed['subscriptions'], isEmpty);
  });

  test('without a window nothing is read or added', () async {
    final (:proxy, :notices, :asked, saved: _) = proxyFor(
      named('one server'),
      null,
    );
    await proxy.handleLinks([link(named('one server'))]);
    expect(asked, isEmpty);
    expect(notices, [null]);
  });

  group('the dialog', () {
    Future<bool?> Function() answer = () async => null;
    Future<void> show(
      WidgetTester tester,
      String name, {
      Size size = const Size(1000, 700),
      double scale = 1,
      Brightness brightness = Brightness.light,
    }) async {
      final question = ImportQuestion.decode(catalogMap(named(name)['want']));
      await tester.binding.setSurfaceSize(size);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          key: UniqueKey(),
          theme: elarniTheme(
            brightness: brightness,
            accent: ElarniPalette.accents['evergreen']!,
            windows: true,
          ),
          home: Builder(
            builder: (context) => MediaQuery(
              data: MediaQuery.of(
                context,
              ).copyWith(textScaler: TextScaler.linear(scale)),
              child: const Scaffold(body: SizedBox.expand()),
            ),
          ),
        ),
      );
      final result = showDialog<bool>(
        context: tester.element(find.byType(Scaffold)),
        builder: (_) => MediaQuery.withClampedTextScaling(
          minScaleFactor: scale,
          maxScaleFactor: scale,
          child: ImportQuestionDialog(question),
        ),
      );
      answer = () => result;
      await tester.pumpAndSettle();
    }

    testWidgets('names a subscription by its address, not by its own name', (
      tester,
    ) async {
      await show(tester, 'the name a link gives itself is not told');
      expect(find.text('Add this subscription?'), findsOneWidget);
      expect(find.text('sub.bovpn.example'), findsOneWidget);
      expect(find.textContaining('Official'), findsNothing);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(await answer(), false);
    });

    testWidgets('adds on Add', (tester) async {
      await show(tester, 'subscription');
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await tester.pumpAndSettle();
      expect(await answer(), true);
    });

    testWidgets('explains an address that mixes alphabets', (tester) async {
      await show(tester, 'Cyrillic letter in a Latin name');
      expect(find.text('xn--bvpn-55d.example'), findsOneWidget);
      final notice = tester.widget<DetailNotice>(find.byType(DetailNotice));
      expect(notice.warning, isTrue);
      expect(notice.title, 'Lookalike address');
      expect(
        notice.body,
        'Looks like “bоvpn.example” but is a different address.',
      );

      await show(tester, 'Cyrillic address');
      expect(find.text('подписка.рф'), findsOneWidget);
      expect(find.text('xn--80ahmirfcr.xn--p1ai'), findsOneWidget);
      expect(find.byType(DetailNotice), findsNothing);
    });

    testWidgets('names servers and a routing profile', (tester) async {
      await show(tester, 'one server');
      for (final text in [
        'Add this server?',
        'de1.bovpn.example',
        'VLESS · DE Frankfurt',
      ])
        expect(find.text(text), findsOneWidget, reason: text);

      await show(tester, 'twelve servers');
      for (final text in [
        'Add 12 servers?',
        'de1.bovpn.example',
        'nl4.bovpn.example',
        '203.0.113.7',
        'and 9 more',
      ])
        expect(find.text(text), findsOneWidget, reason: text);

      await show(tester, 'server with a routing profile');
      expect(find.text('Add this server?'), findsOneWidget);
      expect(find.text('Routing profile · Обход для РФ'), findsOneWidget);

      await show(tester, 'routing profile');
      expect(find.text('Import this routing profile?'), findsOneWidget);
      expect(find.text('Обход для РФ'), findsOneWidget);
      expect(find.widgetWithText(FilledButton, 'Import'), findsOneWidget);

      await show(tester, 'routing profile without a name');
      expect(find.text('Import this routing profile?'), findsOneWidget);
      expect(
        tester.widget<AlertDialog>(find.byType(AlertDialog)).content,
        isNull,
      );

      await show(tester, 'routing off, happ');
      expect(find.text('Turn off the routing profile?'), findsOneWidget);
      expect(find.widgetWithText(FilledButton, 'Turn off'), findsOneWidget);
      expect(
        tester.widget<AlertDialog>(find.byType(AlertDialog)).content,
        isNull,
      );
    });

    testWidgets('shows a long address whole, with large text too', (
      tester,
    ) async {
      final item = named('longest address');
      final address = item['resolves']! as String;
      await show(
        tester,
        'longest address',
        size: const Size(360, 640),
        scale: 2,
      );
      expect(tester.takeException(), isNull);
      final text = tester.widget<Text>(find.text(address));
      expect((text.maxLines, text.overflow, text.softWrap), (null, null, null));
      // The text scrolls; the buttons stay in reach.
      expect(find.text('Cancel').hitTestable(), findsOneWidget);
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await tester.pumpAndSettle();
      expect(await answer(), true);
    });
  });
}
