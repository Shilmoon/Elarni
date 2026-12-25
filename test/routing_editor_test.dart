import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/routing_editor.dart';

import 'elarni_app_test.dart' show openRoutingOverview, openSubscriptions;
import 'support/live_domain.dart';
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

Map<String, Object?> profile() => {
  'Name': 'Fixture',
  'RemoteDNSType': 'DoU',
  'RemoteDNSIP': '1.1.1.1',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '8.8.8.8',
};

/// Saves what the editor returned as the catalog does; its only server is n1.
void saveInCatalog(String profile, RoutingPolicy policy) => liveDomain(
  'reconcileRoutingPolicy',
  {
    'policyVersion': 1,
    'revision': 1,
    'catalogNodes': [
      {
        'server': {'subscriptionId': 'sub-1', 'nodeId': 'n1'},
        'identityDigest': 'a' * 64,
        'stableIdentityDigest': 'b' * 64,
      },
    ],
    'profiles': <Object?>[],
    'policyGroups': <Object?>[],
    'bindings': <Object?>[],
    'edit': {
      'kind': 'savePolicy',
      'profileId': 'p1',
      'profile': jsonDecode(profile),
      'policy': policy.toMap(),
    },
  },
);

Future<void> openEditor(
  WidgetTester tester,
  Map<String, Object?> value,
  void Function(String?) saved, {
  bool systemDnsUnavailable = false,
  String? systemDnsNotice,
  bool customDns = false,
  RoutingExplainClient? explain,
  RoutingExplain? backend,
}) async {
  await tester.binding.setSurfaceSize(const Size(1100, 800));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final client =
      explain ??
      RoutingExplainClient(
        backend ?? StandaloneFakeRoutingExplain(),
      );
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: Builder(
          builder: (context) => TextButton(
            // The app shows the editor as a page; Save and Cancel close it.
            onPressed: () async => saved(
              await Navigator.push<String>(
                context,
                MaterialPageRoute(
                  builder: (_) => Scaffold(
                    body: Padding(
                      padding: const EdgeInsets.all(16),
                      child: RoutingEditor(
                        json: jsonEncode(value),
                        explain: client,
                        overviewSettle: Duration.zero,
                        customDns: customDns,
                        systemDnsUnavailable: systemDnsUnavailable,
                        systemDnsNotice: systemDnsNotice,
                      ),
                    ),
                  ),
                ),
              ),
            ),
            child: const Text('Open editor'),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('Open editor'));
  await tester.pumpAndSettle();
}

void main() {
  test('RoutingPresetsData decodes the Rust domain fixture verbatim', () {
    final presets = RoutingPresetsData.fromMap(routingPresetsFixture);
    expect(presets.russianSites, hasLength(38));
    expect(presets.russianSites.take(3), [
      'domain:ru',
      'domain:xn--p1ai',
      'domain:su',
    ]);
    final defaults = routingPresetsFixture['defaults']! as Map<String, Object?>;
    expect(
      presets.customDnsFields,
      List<String>.from(defaults['customDnsFields']! as List),
    );
    expect(presets.customDnsDefaults, defaults['customDns']);
    expect(presets.profileDefaults, defaults['profile']);
  });

  testWidgets(
    'saving normalizes aliases and duplicates while preserving routing metadata',
    (tester) async {
      final value = profile()..remove('RemoteDNSIP');
      value.addAll({
        'RemoteDNSIp': '9.9.9.9',
        'FakeDns': 'true',
        'UseChunkFiles': true,
        'GeoipUrl': 'https://example.com/geoip.dat',
        'DnsHosts': {'example.com': '192.0.2.1'},
        'DirectIp': ['192.0.2.0/24', '192.0.2.0/24', '2001:db8::/32'],
      });
      String? saved;
      await openEditor(tester, value, (result) => saved = result);
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      final result = jsonDecode(saved!) as Map;
      expect(result['RemoteDNSIP'], '9.9.9.9');
      expect(result['FakeDNS'], 'true');
      expect(result.containsKey('RemoteDNSIp'), isFalse);
      expect(result.containsKey('FakeDns'), isFalse);
      expect(result.containsKey('DomesticDNSDomains'), isFalse);
      expect(result['DirectIp'], ['192.0.2.0/24', '2001:db8::/32']);
      expect(result['UseChunkFiles'], isTrue);
      expect(result['GeoipUrl'], 'https://example.com/geoip.dat');
      expect(result['DnsHosts'], {'example.com': '192.0.2.1'});
    },
  );

  testWidgets(
    'the Russian sites preset adds its domains to Direct after the user\'s own, once',
    (tester) async {
      String? saved;
      await openEditor(
        tester,
        profile()..['DirectSites'] = ['example.com', 'domain:ru'],
        (result) => saved = result,
      );
      for (var i = 0; i < 2; i++) {
        await tester.tap(find.byKey(const Key('routing-preset:Direct')));
        await tester.pumpAndSettle();
        expect(
          find.text(".ru, .рф, .su and these services' other domains"),
          findsOneWidget,
        );
        await tester.tap(find.text('Russian sites direct'));
        await tester.pumpAndSettle();
      }
      final presets = RoutingPresetsData.fromMap(routingPresetsFixture);
      final expected = ['example.com', ...presets.russianSites];
      expect(presets.russianSites.take(3), [
        'domain:ru',
        'domain:xn--p1ai',
        'domain:su',
      ]);
      // The preset's rules join the Direct group, in its text as well.
      expect(find.text('All .ru sites'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('routing-text:direct')));
      await tester.pumpAndSettle();
      final field = tester.widget<TextField>(
        find.byKey(const ValueKey('routing-field:DirectSites')),
      );
      expect(field.controller!.text.split('\n'), expected);
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect((jsonDecode(saved!) as Map)['DirectSites'], expected);
    },
  );

  testWidgets(
    'Russian sites preset awaits in-flight load and surfaces routingChangeFailed on error',
    (tester) async {
      final gate = Completer<void>();
      var failPresets = false;
      final fake = StandaloneFakeRoutingExplain(
        handler: (op, payload) {
          if (op == 'routingPresets' && failPresets) {
            throw PlatformException(code: 'native_unavailable');
          }
          return null;
        },
        gate: (op, _) => op == 'routingPresets' ? gate.future : Future<void>.value(),
      );
      final client = RoutingExplainClient(fake);
      String? saved;
      await openEditor(
        tester,
        profile()..['DirectSites'] = ['example.com'],
        (result) => saved = result,
        explain: client,
      );
      await tester.tap(find.byKey(const Key('routing-preset:Direct')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Russian sites direct'));
      await tester.pumpAndSettle();
      // Still awaiting the in-flight routingPresets response: Save must stay disabled so it cannot omit the preset.
      expect(find.text('All .ru sites'), findsNothing);
      final saveButton = find.widgetWithText(FilledButton, 'Validate and save');
      expect(tester.widget<FilledButton>(saveButton).onPressed, isNull);
      await tester.tap(saveButton, warnIfMissed: false);
      await tester.pump();
      expect(saved, isNull);
      expect(find.byType(RoutingEditor), findsOneWidget);
      gate.complete();
      await tester.pumpAndSettle();
      expect(tester.widget<FilledButton>(saveButton).onPressed, isNotNull);
      expect(find.text('All .ru sites'), findsOneWidget);
      await tester.tap(saveButton);
      await tester.pumpAndSettle();
      final presets = RoutingPresetsData.fromMap(routingPresetsFixture);
      expect(
        (jsonDecode(saved!) as Map)['DirectSites'],
        ['example.com', ...presets.russianSites],
      );

      // Failure surfaces an error on preset tap and Custom DNS save without closing.
      failPresets = true;
      client.clearCache();
      saved = null;
      await openEditor(
        tester,
        profile(),
        (result) => saved = result,
        explain: client,
      );
      await tester.tap(find.byKey(const Key('routing-preset:Direct')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Russian sites direct'));
      await tester.pumpAndSettle();
      expect(find.text(l10n.routingChangeFailed), findsOneWidget);
      expect(find.byType(RoutingEditor), findsOneWidget);

      await tester.pumpWidget(const SizedBox());
      await openEditor(
        tester,
        profile(),
        (result) => saved = result,
        customDns: true,
        explain: client,
      );
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(find.byType(RoutingEditor), findsOneWidget);
      expect(find.text(l10n.routingChangeFailed), findsOneWidget);
    },
  );

  // The compiler (native/elarni-domain) rejects every target below.
  for (final target in [
    '192.0.2.1/33',
    '2001:db8::/129',
    '192.0.2.0/+24',
    '::ffff:192.0.2.0/120',
    '192.0.2.1/-1',
    '192.0.2.1/24/1',
    '192.0.2.1/-0',
    '192.0.2.1/0x20',
    '192.0.2.01',
    'fe80::1%1',
    '!',
    '!not-an-ip',
    '!192.0.2.1/33',
    'geosite:cn',
    'GEOIP:cn',
    'geoip:x${'\u00e9' * 253}',
  ]) {
    final name = target.length > 32
        ? 'of ${utf8.encode(target).length} bytes'
        : target;
    testWidgets('invalid IP target $name keeps the editor open', (
      tester,
    ) async {
      String? saved;
      await openEditor(
        tester,
        profile()..['DirectIp'] = [target],
        (value) => saved = value,
      );
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(
        find.textContaining('DirectIp needs IP addresses'),
        findsOneWidget,
      );
    });
  }

  testWidgets('boundary IP targets and explicit DNS domains survive a save', (
    tester,
  ) async {
    String? saved;
    final value = profile()
      ..addAll({
        // The compiler accepts every target below.
        'DirectIp': [
          '0.0.0.0/0',
          '192.0.2.1/32',
          '::/0',
          '2001:db8::1/128',
          '::ffff:192.0.2.1',
          '!192.0.2.2',
          '!!2001:db8::/32',
          '!geoip:cn',
          'geoip:!cn',
          'ext:lists/geoip.dat:cn',
          'ext-ip:geoip.dat:private',
          '!ext-ip:geoip.dat:private',
          'geoip:${'\u00e9' * 253}',
        ],
        'DomesticDNSDomains': ['full:example.cn', 'full:example.cn'],
      });
    await openEditor(tester, value, (result) => saved = result);
    await tester.tap(find.text('Validate and save'));
    await tester.pumpAndSettle();
    final result = jsonDecode(saved!) as Map;
    expect(result['DirectIp'], value['DirectIp']);
    expect(result['DomesticDNSDomains'], ['full:example.cn']);
  });

  for (final url in [
    'http://resolver.example/dns-query',
    'https://user:pass@resolver.example/dns-query',
    'https://resolver.example/dns-query#fragment',
  ]) {
    testWidgets('unsafe DoH URL $url is rejected', (tester) async {
      String? saved;
      await openEditor(
        tester,
        profile()..addAll({'RemoteDNSType': 'DoH', 'RemoteDNSDomain': url}),
        (result) => saved = result,
      );
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(
        find.textContaining('Resolver 1 needs an HTTPS URL'),
        findsOneWidget,
      );
    });
  }

  // The compiler reads a legacy RemoteDns or DomesticDns when the current key is
  // empty, so a cleared bootstrap IP would come back.
  testWidgets('a cleared legacy bootstrap IP stays cleared', (tester) async {
    String? saved;
    await openEditor(
      tester,
      profile()
        ..remove('RemoteDNSIP')
        ..remove('DomesticDNSIP')
        ..addAll({
          'RemoteDNSType': 'DoH',
          'RemoteDNSDomain': 'https://resolver.example/dns-query',
          'RemoteDns': '9.9.9.9',
          'DomesticDns': '8.8.8.8',
        }),
      (result) => saved = result,
    );
    await tester.tap(find.text('DNS'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey('routing-dns-ip:0')),
      '',
    );
    await tester.tap(find.text('Validate and save'));
    await tester.pumpAndSettle();
    final result = jsonDecode(saved!) as Map;
    expect(result.containsKey('RemoteDNSIP'), isFalse);
    expect(result['DomesticDNSIP'], '8.8.8.8');
    expect(result.containsKey('RemoteDns'), isFalse);
    expect(result.containsKey('DomesticDns'), isFalse);
  });

  // The native validator accepts DoH without a bootstrap IP (the proxy resolves
  // the resolver's name) and refuses scoped addresses on every platform.
  testWidgets('DoH saves without a bootstrap IP', (tester) async {
    String? saved;
    await openEditor(
      tester,
      profile()..addAll({
        'RemoteDNSType': 'DoH',
        'RemoteDNSDomain': 'https://resolver.example/dns-query',
        'RemoteDNSIP': '',
      }),
      (result) => saved = result,
    );
    await tester.tap(find.text('Validate and save'));
    await tester.pumpAndSettle();
    expect((jsonDecode(saved!) as Map)['RemoteDNSIP'], '');
  });

  for (final (type, ip) in [
    ('DoU', ''),
    ('DoU', 'fe80::1%1'),
    ('DoH', 'fe80::1%1'),
  ]) {
    testWidgets('$type resolver IP "$ip" keeps the editor open', (
      tester,
    ) async {
      String? saved;
      await openEditor(
        tester,
        profile()..addAll({
          'RemoteDNSType': type,
          'RemoteDNSDomain': 'https://resolver.example/dns-query',
          'RemoteDNSIP': ip,
        }),
        (result) => saved = result,
      );
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(find.textContaining('Resolver 1 needs'), findsOneWidget);
    });
  }

  // An expanded section once stored its open state under its PageStorageKey, which the text fields
  // inside also resolved to: each field became a grey error box (Direct DNS on Windows, 2026-11-08).
  // The DNS tab shows both resolvers' fields at once, and they work after a tab switch.
  testWidgets('both resolvers show their fields, and keep them across tabs', (
    tester,
  ) async {
    await openEditor(
      tester,
      profile()..addAll({
        'RemoteDNSType': 'DoH',
        'RemoteDNSDomain': 'https://8.8.8.8/dns-query',
        'DomesticDNSType': 'DoH',
        'DomesticDNSDomain': 'https://77.88.8.8/dns-query',
        'ProxySites': ['geosite:youtube'],
        'BlockSites': ['geosite:category-ads'],
      }),
      (_) {},
    );
    // A group's rules show as chips, and as text when asked.
    expect(find.text('YouTube · sites'), findsOneWidget);
    for (final group in ['proxy', 'block']) {
      await tester.tap(find.byKey(ValueKey('routing-text:$group')));
      await tester.pumpAndSettle();
    }
    expect(find.text('geosite:youtube'), findsOneWidget);
    expect(find.text('geosite:category-ads'), findsOneWidget);
    for (final tab in ['DNS', 'Advanced', 'DNS']) {
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('routing-editor-tabs')),
          matching: find.text(tab),
        ),
      );
      await tester.pumpAndSettle();
    }
    expect(find.text('https://77.88.8.8/dns-query'), findsOneWidget);
    expect(find.text('https://8.8.8.8/dns-query'), findsOneWidget);
    // A resolver asked over UDP has its address beside the switch, and no
    // bootstrap address.
    await tester.tap(
      find.byKey(const ValueKey('routing-dns-type:1:DoU')),
    );
    await tester.pumpAndSettle();
    expect(find.text('https://77.88.8.8/dns-query'), findsNothing);
    expect(find.text('8.8.8.8'), findsOneWidget);
    expect(find.text('Bootstrap IP'), findsOneWidget);
    expect(find.byType(ErrorWidget), findsNothing);
  });

  Future<void> section(WidgetTester tester, String tab) async {
    await tester.tap(
      find.descendant(
        of: find.byKey(const Key('routing-editor-tabs')),
        matching: find.text(tab),
      ),
    );
    await tester.pumpAndSettle();
  }

  Future<void> tapShown(WidgetTester tester, Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.pumpAndSettle();
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  Future<void> type(WidgetTester tester, String key, String text) async {
    final field = find.byKey(ValueKey(key));
    await tester.ensureVisible(field);
    await tester.pumpAndSettle();
    await tester.enterText(field, text);
    await tester.pumpAndSettle();
  }

  testWidgets('a link typed back as it came saves as it came after an undo', (
    tester,
  ) async {
    String? saved;
    await openEditor(
      tester,
      profile()..['GeositeUrl'] = 'https://a.example/geosite.dat',
      (result) => saved = result,
    );
    await section(tester, 'Advanced');
    await type(tester, 'routing-field:Geositeurl', 'https://b.example/s.dat');
    await type(tester, 'routing-field:Name', 'Renamed');
    // Undoing the name keeps the edited link in the profile the fields show.
    await section(tester, 'Rules');
    final undo = find.descendant(
      of: find
          .ancestor(
            of: find.text('~ Profile name changed'),
            matching: find.byType(Row),
          )
          .first,
      matching: find.byType(IconButton),
    );
    await tapShown(tester, undo);
    expect(find.text('Renamed'), findsNothing);
    await section(tester, 'Advanced');
    expect(find.text('https://b.example/s.dat'), findsOneWidget);
    await type(
      tester,
      'routing-field:Geositeurl',
      'https://a.example/geosite.dat',
    );
    await tester.tap(find.text('Validate and save'));
    await tester.pumpAndSettle();
    final result = jsonDecode(saved!) as Map;
    expect(result['GeositeUrl'], 'https://a.example/geosite.dat');
    expect(result.containsKey('Geositeurl'), isFalse);
  });

  testWidgets(
    'geofile URLs, managed domain lists and DNS hosts round-trip through a save',
    (tester) async {
      String? saved;
      await openEditor(
        tester,
        profile()..addAll({
          'GeoipUrl': 'https://old.example/geoip.dat',
          'ManagedSources': [
            {
              'id': 'keep',
              'url': 'https://lists.example/a.txt',
              'destination': 'direct',
              'matchMode': 'subdomains',
            },
            {
              'id': 'drop',
              'url': 'https://lists.example/old.txt',
              'destination': 'block',
              'matchMode': 'exact',
            },
          ],
          'DnsHosts': {'a.example': '192.0.2.1'},
        }),
        (result) => saved = result,
      );
      await section(tester, 'Advanced');
      // The decoder's alias shows in the field until the URL is changed.
      expect(find.text('https://old.example/geoip.dat'), findsOneWidget);
      await type(
        tester,
        'routing-field:Geoipurl',
        'https://new.example/geoip.dat',
      );
      await type(
        tester,
        'routing-field:Geositeurl',
        ' https://new.example/geosite.dat ',
      );
      await tapShown(
        tester,
        find.byKey(const ValueKey('routing-source-destination:0:proxy')),
      );
      await tapShown(
        tester,
        find.byKey(const ValueKey('routing-source-remove:1')),
      );
      expect(find.text('https://lists.example/old.txt'), findsNothing);
      await tapShown(tester, find.byKey(const Key('routing-source-add')));
      await type(tester, 'routing-source-url:1', 'https://lists.example/b.txt');
      await tapShown(
        tester,
        find.byKey(const ValueKey('routing-source-matchMode:1:exact')),
      );
      await section(tester, 'DNS');
      // A profile with hosts opens with them shown.
      await type(tester, 'routing-host-address:0', '192.0.2.10');
      await tapShown(tester, find.byKey(const Key('routing-host-add')));
      await type(tester, 'routing-host:1', ' B.example ');
      await type(tester, 'routing-host-address:1', '2001:db8::2');
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      final result = jsonDecode(saved!) as Map;
      expect(result['Geoipurl'], 'https://new.example/geoip.dat');
      expect(result.containsKey('GeoipUrl'), isFalse);
      expect(result['Geositeurl'], 'https://new.example/geosite.dat');
      final sources = (result['ManagedSources'] as List).cast<Map>();
      expect(sources, hasLength(2));
      expect(sources.first, {
        'id': 'keep',
        'url': 'https://lists.example/a.txt',
        'destination': 'proxy',
        'matchMode': 'subdomains',
      });
      // A new list as Android adds one, with the URL and match chosen here.
      expect(sources.last['id'], matches(RegExp(r'^[0-9a-f]{64}$')));
      expect({...sources.last}..remove('id'), {
        'url': 'https://lists.example/b.txt',
        'destination': 'block',
        'matchMode': 'exact',
      });
      expect(result['DnsHosts'], {
        'a.example': '192.0.2.10',
        'B.example': '2001:db8::2',
      });
    },
  );

  testWidgets('removing every list and host saves them empty', (tester) async {
    String? saved;
    await openEditor(
      tester,
      profile()..addAll({
        'ManagedSources': [
          {
            'id': 'drop',
            'url': 'https://lists.example/a.txt',
            'destination': 'dns',
            'matchMode': 'exact',
          },
        ],
        'DnsHosts': {'a.example': '192.0.2.1'},
      }),
      (result) => saved = result,
    );
    await section(tester, 'Advanced');
    await tapShown(
      tester,
      find.byKey(const ValueKey('routing-source-remove:0')),
    );
    await section(tester, 'DNS');
    await tapShown(tester, find.byKey(const ValueKey('routing-host-remove:0')));
    expect(find.byKey(const ValueKey('routing-host:0')), findsNothing);
    await tester.tap(find.text('Validate and save'));
    await tester.pumpAndSettle();
    final result = jsonDecode(saved!) as Map;
    expect(result['ManagedSources'], isEmpty);
    expect(result['DnsHosts'], isEmpty);
    expect(tester.takeException(), isNull);
  });

  for (final (name, host, address) in [
    ('a repeated hostname in other case', 'A.EXAMPLE', '192.0.2.2'),
    ('a blank hostname', ' ', '192.0.2.2'),
    ('a blank address', 'b.example', ''),
    ('an address that is not an IP', 'b.example', 'gateway.example'),
    ('a network instead of an address', 'b.example', '192.0.2.0/24'),
    ('a star inside a name', 'b.*.example', '192.0.2.2'),
    ('an empty label', 'a..lan', '192.0.2.2'),
    ('a bare star', '*', '192.0.2.2'),
    ('the same name with a final dot', 'A.example.', '192.0.2.2'),
  ]) {
    testWidgets('$name keeps the DNS hosts editor open', (tester) async {
      String? saved;
      await openEditor(
        tester,
        profile()..['DnsHosts'] = {'a.example': '192.0.2.1'},
        (result) => saved = result,
      );
      await section(tester, 'DNS');
      await tapShown(tester, find.byKey(const Key('routing-host-add')));
      await type(tester, 'routing-host:1', host);
      await type(tester, 'routing-host-address:1', address);
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(
        find.text(
          'Enter a unique hostname and an IP address for each DNS host.',
        ),
        findsOneWidget,
      );
      expect(find.byType(RoutingEditor), findsOneWidget);
    });
  }

  testWidgets(
    'an untouched profile saves byte for byte, and gains no empty fields',
    (tester) async {
      // A profile already in the form a save writes, with the new fields set
      // and keys this editor does not know.
      final value = <String, Object?>{
        'Name': 'Fixture',
        'RemoteDNSType': 'DoU',
        'RemoteDNSDomain': '',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSDomain': '',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': <String>[],
        'DirectIp': <String>[],
        'ProxySites': <String>[],
        'ProxyIp': <String>[],
        'BlockSites': <String>[],
        'BlockIp': <String>[],
        'FakeDNS': 'false',
        'UseChunkFiles': 'true',
        'Geoipurl': 'https://example.com/geoip.dat',
        'GeositeUrl': 'https://example.com/geosite.dat',
        'ManagedSources': [
          {
            'matchMode': 'exact',
            'id': 'ads',
            'url': 'https://lists.example/ads.txt',
            'destination': 'block',
          },
        ],
        'DnsHosts': {'router.lan': '192.168.1.1', 'Example.com': '2001:db8::1'},
        'LastUpdated': {'geoip': 1700000000},
      };
      String? saved;
      await openEditor(tester, value, (result) => saved = result);
      // Every section built once, as when a user looks through them.
      await section(tester, 'DNS');
      await section(tester, 'Advanced');
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, jsonEncode(value));

      saved = null;
      await openEditor(tester, profile(), (result) => saved = result);
      await section(tester, 'DNS');
      await section(tester, 'Advanced');
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      final result = jsonDecode(saved!) as Map;
      for (final key in [
        'Geoipurl',
        'Geositeurl',
        'GeoipUrl',
        'GeositeUrl',
        'ManagedSources',
        'DnsHosts',
      ]) {
        expect(result.containsKey(key), isFalse, reason: key);
      }
    },
  );

  testWidgets(
    'toggling UseChunkFiles stores canonical string and preserves clean baseline',
    (tester) async {
      final value = profile()..['UseChunkFiles'] = 'true';
      final draft = RoutingEditorDraft();
      await tester.binding.setSurfaceSize(const Size(1100, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final explain = RoutingExplainClient(
        StandaloneFakeRoutingExplain(),
      );
      String? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Padding(
              padding: const EdgeInsets.all(16),
              child: RoutingEditor(
                json: jsonEncode(value),
                draft: draft,
                explain: explain,
                overviewSettle: Duration.zero,
                onSave: (result) async {
                  saved = result;
                  return true;
                },
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Advanced'));
      await tester.pumpAndSettle();
      expect(draft.dirty, isFalse);

      final toggle = find.text('Reduce routing-data size');
      await tester.ensureVisible(toggle);
      await tester.tap(toggle);
      await tester.pumpAndSettle();
      expect(draft.dirty, isTrue);

      // Toggling back restores canonical 'true' string so draft is clean again.
      await tester.tap(toggle);
      await tester.pumpAndSettle();
      expect(draft.dirty, isFalse);

      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      final result = jsonDecode(saved!) as Map;
      expect(result['UseChunkFiles'], 'true');
    },
  );

  testWidgets('section tabs use SegmentSwitch and show each body on tap', (
    tester,
  ) async {
    await openEditor(tester, profile(), (_) {});
    expect(find.byType(TabBar), findsNothing);
    final tabs = find.byKey(const Key('routing-editor-tabs'));
    expect(tabs, findsOneWidget);
    final switcher = tester.widget<SegmentSwitch<int>>(tabs);
    expect(switcher.segments.map((s) => s.label).toList(), [
      'Rules',
      'DNS',
      'Advanced',
    ]);
    expect(switcher.selected, 0);
    expect(find.byKey(const ValueKey('routing-section:0')), findsOneWidget);
    expect(find.byKey(const Key('routing-fallback-row')), findsOneWidget);

    await section(tester, 'DNS');
    expect(tester.widget<SegmentSwitch<int>>(tabs).selected, 1);
    expect(find.byKey(const ValueKey('routing-section:1')), findsOneWidget);
    expect(find.byKey(const Key('routing-fake-dns')), findsOneWidget);

    await section(tester, 'Advanced');
    expect(tester.widget<SegmentSwitch<int>>(tabs).selected, 2);
    expect(find.byKey(const ValueKey('routing-section:2')), findsOneWidget);
    expect(find.byKey(const ValueKey('routing-field:Name')), findsOneWidget);

    await section(tester, 'Rules');
    expect(tester.widget<SegmentSwitch<int>>(tabs).selected, 0);
    expect(find.byKey(const ValueKey('routing-section:0')), findsOneWidget);
    expect(find.byKey(const Key('routing-fallback-row')), findsOneWidget);
  });

  group('DNS lookups', () {
    Future<Map> save(WidgetTester tester, String? Function() saved) async {
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      return jsonDecode(saved()!) as Map;
    }

    Future<void> addLookup(WidgetTester tester, String item) async {
      await tapShown(tester, find.byKey(const Key('routing-dns-add-lookup')));
      await tester.tap(find.byKey(Key(item)));
      await tester.pumpAndSettle();
    }

    testWidgets('a third resolver saves as an ordered list with a pair for older readers', (tester) async {
      String? saved;
      await openEditor(tester, profile(), (result) => saved = result);
      await section(tester, 'DNS');
      await addLookup(tester, 'routing-dns-add-resolver');
      await type(tester, 'routing-dns-ip:2', '9.9.9.9');
      final result = await save(tester, () => saved);
      expect(result['DnsLookups'], {
        'Version': 1,
        'Resolvers': [
          {'Type': 'DoU', 'IP': '1.1.1.1'},
          {'Type': 'DoU', 'IP': '8.8.8.8'},
          {'Type': 'DoU', 'IP': '9.9.9.9'},
        ],
      });
      expect((result['RemoteDNSIP'], result['DomesticDNSIP']), ('1.1.1.1', '8.8.8.8'));
      expect(result['DomesticDNSDomains'], isEmpty);
    });

    testWidgets('resolvers move, and the last one for every site stays', (tester) async {
      String? saved;
      await openEditor(tester, profile()..['DomesticDNSDomains'] = ['domain:example.cn'], (result) => saved = result);
      await section(tester, 'DNS');
      IconButton button(String key) => tester.widget<IconButton>(find.byKey(ValueKey(key)));
      // The first answers every other site: it cannot go, nor answer only some.
      expect(button('routing-dns-remove:0').onPressed, isNull);
      expect(
        button('routing-dns-remove:0').tooltip,
        'Keep one resolver for every other site: add another before removing this one or giving it only some sites.',
      );
      expect(tester.widget<ElarniSwitchTile>(find.byKey(const ValueKey('routing-dns-explicit:0'))).onChanged, isNull);
      expect(button('routing-dns-up:0').onPressed, isNull);
      // The scoped one moves first: a list, as Remote and Domestic cannot say it.
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-up:1')));
      expect(find.text('Asked for every other site'), findsOneWidget);
      final result = await save(tester, () => saved);
      expect((result['DnsLookups'] as Map)['Resolvers'], [
        {'Type': 'DoU', 'IP': '8.8.8.8', 'Domains': ['domain:example.cn']},
        {'Type': 'DoU', 'IP': '1.1.1.1'},
      ]);
      expect(result['RemoteDNSIP'], '1.1.1.1');
    });

    testWidgets('removing a resolver keeps the rest in order', (tester) async {
      String? saved;
      await openEditor(tester, profile(), (result) => saved = result);
      await section(tester, 'DNS');
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-remove:0')));
      expect(find.byKey(const ValueKey('routing-dns:1')), findsNothing);
      final result = await save(tester, () => saved);
      expect((result['DnsLookups'] as Map)['Resolvers'], [
        {'Type': 'DoU', 'IP': '8.8.8.8'},
      ]);
      expect((result['RemoteDNSIP'], result['DomesticDNSIP']), ('8.8.8.8', '8.8.8.8'));
    });

    testWidgets('System DNS asks the network first for the names given, and only them', (tester) async {
      String? saved;
      await openEditor(tester, profile(), (result) => saved = result);
      await section(tester, 'DNS');
      await addLookup(tester, 'routing-dns-add-system');
      expect(find.text('Only these domains · DNS goes directly to your network'), findsOneWidget);
      expect(find.text('If the network cannot answer, the next resolver may see this name.'), findsOneWidget);
      // Without a name it cannot save.
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(find.text('System DNS needs at least one name.'), findsOneWidget);
      // A star inside a name is refused and stays in the field.
      await type(tester, 'routing-field:dns-system-add', 'one.lan a.*.lan two.lan');
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-system-add')));
      expect(find.text('one.lan a.*.lan two.lan'), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-dns-system:one.lan')), findsNothing);
      await type(tester, 'routing-field:dns-system-add', 'a.*.lan');
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-system-add')));
      expect(find.textContaining('"a.*.lan" is not a site name'), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-dns-system:a.*.lan')), findsNothing);
      await type(tester, 'routing-field:dns-system-add', '*.internal.lan nas.home.arpa *.Internal.LAN.');
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-system-add')));
      expect(find.byKey(const ValueKey('routing-dns-system:*.internal.lan')), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-dns-system:*.Internal.LAN.')), findsNothing);
      final result = await save(tester, () => saved);
      expect((result['DnsLookups'] as Map)['SystemDomains'], ['*.internal.lan', 'nas.home.arpa']);
      expect((result['DnsLookups'] as Map)['Resolvers'], hasLength(2));
    });

    testWidgets('removing System DNS gives the profile back its Remote and Domestic', (tester) async {
      String? saved;
      final value = profile()
        ..['DomesticDNSDomains'] = <String>[]
        ..['DnsLookups'] = {
          'Version': 1,
          'Resolvers': [
            {'Type': 'DoU', 'IP': '1.1.1.1'},
            {'Type': 'DoU', 'IP': '8.8.8.8'},
          ],
          'SystemDomains': ['*.internal.lan'],
        };
      await openEditor(tester, value, (result) => saved = result);
      await section(tester, 'DNS');
      expect(find.byKey(const Key('routing-dns-system-strict')), findsNothing);
      await tapShown(tester, find.byKey(const Key('routing-dns-system-remove')));
      // One change, undone as one.
      expect(find.text('~ Lookups changed'), findsOneWidget);
      final result = await save(tester, () => saved);
      expect(result.containsKey('DnsLookups'), isFalse);
      expect(result.containsKey('DomesticDNSDomains'), isFalse);
      expect((result['RemoteDNSIP'], result['DomesticDNSIP']), ('1.1.1.1', '8.8.8.8'));
    });

    testWidgets('the kill switch notice keeps the names', (tester) async {
      String? saved;
      final value = profile()
        ..['DnsLookups'] = {
          'Version': 1,
          'Resolvers': [{'Type': 'DoU', 'IP': '1.1.1.1'}],
          'SystemDomains': ['*.internal.lan'],
        };
      await openEditor(tester, value, (result) => saved = result, systemDnsUnavailable: true);
      await section(tester, 'DNS');
      expect(find.byKey(const Key('routing-dns-system-strict')), findsOneWidget);
      final result = await save(tester, () => saved);
      expect((result['DnsLookups'] as Map)['SystemDomains'], ['*.internal.lan']);
    });

    testWidgets('the running tunnel says why System DNS is unavailable and keeps the names', (tester) async {
      String? saved;
      final value = profile()..['DnsLookups'] = {
        'Version': 1,
        'Resolvers': [{'Type': 'DoU', 'IP': '127.0.0.1'}],
        'SystemDomains': ['*.internal.lan'],
      };
      const notice = 'Windows encrypts DNS on this network.';
      await openEditor(tester, value, (result) => saved = result, systemDnsNotice: notice);
      await section(tester, 'DNS');
      expect(tester.widget<Text>(find.byKey(const Key('routing-dns-system-strict'))).data, notice);
      expect(find.text('Only these domains · DNS goes directly to your network'), findsNothing);
      final result = await save(tester, () => saved);
      expect((result['DnsLookups'] as Map)['SystemDomains'], ['*.internal.lan']);
    });

    testWidgets('System DNS has no notice while it is available', (tester) async {
      final value = profile()..['DnsLookups'] = {
        'Version': 1,
        'Resolvers': [{'Type': 'DoU', 'IP': '127.0.0.1'}],
        'SystemDomains': ['*.internal.lan'],
      };
      await openEditor(tester, value, (_) {});
      await section(tester, 'DNS');
      expect(find.byKey(const Key('routing-dns-system-strict')), findsNothing);
      expect(find.text('Only these domains · DNS goes directly to your network'), findsOneWidget);
      expect(find.text('If the network cannot answer, the next resolver may see this name.'), findsOneWidget);
    });

    testWidgets('a resolver with DNS lists stays until they move', (tester) async {
      String? saved;
      final value = profile()
        ..['ManagedSources'] = [
          {'id': 'corp', 'url': 'https://lists.example/corp.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
        ]
        ..['DnsLookups'] = {
          'Version': 1,
          'Resolvers': [
            {'Type': 'DoU', 'IP': '1.1.1.1'},
            {'Type': 'DoU', 'IP': '8.8.8.8', 'Domains': <String>[], 'Lists': ['corp']},
            {'Type': 'DoU', 'IP': '9.9.9.9', 'Domains': ['domain:corp.example']},
          ],
        };
      await openEditor(tester, value, (result) => saved = result);
      await section(tester, 'DNS');
      IconButton remove(int index) => tester.widget<IconButton>(find.byKey(ValueKey('routing-dns-remove:$index')));
      expect(remove(1).onPressed, isNull);
      expect(remove(1).tooltip, startsWith('Its downloaded DNS lists need another resolver first'));
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-list:1:corp')));
      await tester.tap(find.byKey(const ValueKey('routing-dns-list-to:corp:2')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('routing-dns-list:2:corp')), findsOneWidget);
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-remove:1')));
      // Two resolvers, the second with every DNS list: Remote and Domestic say it.
      final result = await save(tester, () => saved);
      expect(result.containsKey('DnsLookups'), isFalse);
      expect(result['DomesticDNSIP'], '9.9.9.9');
      expect(result['DomesticDNSDomains'], ['domain:corp.example']);
    });

    testWidgets('a pair without DomesticDNSDomains keeps giving the second resolver the DNS lists', (tester) async {
      Map<String, Object?> listed() => profile()
        ..['ManagedSources'] = [
          {'id': 'corp', 'url': 'https://lists.example/corp.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
        ];
      String? saved;
      await openEditor(tester, listed(), (result) => saved = result);
      await section(tester, 'DNS');
      // As the decoder reads it: the second answers the list's sites only.
      expect(find.byKey(const ValueKey('routing-dns-list:1:corp')), findsOneWidget);
      expect(tester.widget<ElarniSwitchTile>(find.byKey(const ValueKey('routing-dns-explicit:1'))).onChanged, isNull);
      // A third resolver keeps the list where it was.
      await addLookup(tester, 'routing-dns-add-resolver');
      await type(tester, 'routing-dns-ip:2', '9.9.9.9');
      final third = await save(tester, () => saved);
      expect(((third['DnsLookups'] as Map)['Resolvers'] as List)[1], {
        'Type': 'DoU',
        'IP': '8.8.8.8',
        'Domains': <String>[],
        'Lists': ['corp'],
      });

      // The list removed under Advanced: the second answers every other site again, saved as it was.
      saved = null;
      await openEditor(tester, listed(), (result) => saved = result);
      await section(tester, 'Advanced');
      await tapShown(tester, find.byKey(const ValueKey('routing-source-remove:0')));
      await section(tester, 'DNS');
      expect(find.text('Used when the first fails or takes over 2 s'), findsOneWidget);
      final removed = await save(tester, () => saved);
      expect(removed.containsKey('DnsLookups'), isFalse);
      expect(removed.containsKey('DomesticDNSDomains'), isFalse);
    });

    testWidgets('a "*." fixed address saves as typed', (tester) async {
      String? saved;
      await openEditor(tester, profile(), (result) => saved = result);
      await section(tester, 'DNS');
      await tapShown(tester, find.byKey(const Key('routing-host-add')));
      await type(tester, 'routing-host:0', '*.internal.lan');
      await type(tester, 'routing-host-address:0', '192.0.2.11');
      await tapShown(tester, find.byKey(const Key('routing-host-add')));
      await type(tester, 'routing-host:1', 'db.internal.lan');
      await type(tester, 'routing-host-address:1', '192.0.2.10');
      final result = await save(tester, () => saved);
      expect(result['DnsHosts'], {'*.internal.lan': '192.0.2.11', 'db.internal.lan': '192.0.2.10'});
    });

    testWidgets('preview and Save reuse the cached dnsCompose result, Undo preserves stash/pending text, and native_unavailable stays open', (tester) async {
      await tester.binding.setSurfaceSize(const Size(1100, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      var failCompose = false;
      final fake = StandaloneFakeRoutingExplain(
        handler: (op, payload) {
          if (op == 'dnsCompose' && failCompose) {
            throw PlatformException(code: 'native_unavailable');
          }
          return null;
        },
      );
      final explain = RoutingExplainClient(fake);
      String? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: RoutingEditor(
              json: jsonEncode(profile()..['DomesticDNSDomains'] = ['domain:example.cn']),
              explain: explain,
              initialSection: 1,
              overviewSettle: Duration.zero,
              onSave: (content) async {
                saved = content;
                return true;
              },
              onClose: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Type pending text in row 1's site adder, stash row 1's sites by turning scope off,
      // then toggle FakeDNS and undo FakeDNS: pending text and stash survive Undo reload.
      await type(tester, 'routing-field:dns-add:1', 'pending.example');
      final ipCtrl1 = tester.widget<TextField>(find.byKey(const ValueKey('routing-dns-ip:1'))).controller!;
      final addCtrl1 = tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!;
      await tapShown(
        tester,
        find.descendant(
          of: find.byKey(const ValueKey('routing-dns-explicit:1')),
          matching: find.byType(ElarniSwitch),
        ),
      );
      await tapShown(tester, find.byKey(const Key('routing-fake-dns')));
      final undoFake = find.descendant(
        of: find
            .ancestor(
              of: find.descendant(
                of: find.byKey(const Key('routing-changes')),
                matching: find.textContaining('Keep domain identity'),
              ),
              matching: find.byType(Row),
            )
            .first,
        matching: find.byType(IconButton),
      );
      await tapShown(tester, undoFake);
      expect(identical(tester.widget<TextField>(find.byKey(const ValueKey('routing-dns-ip:1'))).controller, ipCtrl1), isTrue);
      await tapShown(
        tester,
        find.descendant(
          of: find.byKey(const ValueKey('routing-dns-explicit:1')),
          matching: find.byType(ElarniSwitch),
        ),
      );
      expect(identical(tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller, addCtrl1), isTrue);
      expect(find.byKey(const ValueKey('routing-dns-site:1:domain:example.cn')), findsOneWidget);
      expect(
        tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
        'pending.example',
      );

      // Reorder and removal before Undo keep controllers/stash/add attached to 8.8.8.8.
      TextEditingController ctrl(String k) => tester.widget<TextField>(find.byKey(ValueKey(k))).controller!;
      Finder scope(int i) => find.descendant(of: find.byKey(ValueKey('routing-dns-explicit:$i')), matching: find.byType(ElarniSwitch));
      Finder undoBy(String t) => find.descendant(
        of: find.ancestor(of: find.descendant(of: find.byKey(const Key('routing-changes')), matching: find.textContaining(t)), matching: find.byType(Row)).first,
        matching: find.byType(IconButton),
      );
      await tapShown(tester, scope(1));
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-up:1')));
      final movedCtrl = ctrl('routing-dns-ip:0');
      await tapShown(tester, find.byKey(const Key('routing-fake-dns')));
      await tapShown(tester, undoFake);
      expect(identical(ctrl('routing-dns-ip:0'), movedCtrl), isTrue);
      await tapShown(tester, scope(0));
      expect(find.byKey(const ValueKey('routing-dns-site:0:domain:example.cn')), findsOneWidget);
      expect((ctrl('routing-field:dns-add:0').text, ctrl('routing-dns-ip:1').text), ('pending.example', '1.1.1.1'));
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-remove:0:domain:example.cn')));
      await tapShown(tester, undoBy('Lookups'));
      expect((ctrl('routing-dns-ip:0').text, ctrl('routing-dns-ip:1').text, ctrl('routing-field:dns-add:1').text), ('1.1.1.1', '8.8.8.8', 'pending.example'));

      await addLookup(tester, 'routing-dns-add-resolver');
      await type(tester, 'routing-dns-ip:2', '9.9.9.9');
      await tapShown(tester, scope(1));
      await tapShown(tester, find.byKey(const ValueKey('routing-dns-remove:0')));
      await tapShown(tester, find.byKey(const Key('routing-fake-dns')));
      await tapShown(tester, undoFake);
      await tapShown(tester, scope(0));
      expect(find.byKey(const ValueKey('routing-dns-site:0:domain:example.cn')), findsOneWidget);
      expect((ctrl('routing-field:dns-add:0').text, ctrl('routing-dns-ip:1').text), ('pending.example', '9.9.9.9'));
      await tapShown(tester, undoBy('Lookups'));
      expect((ctrl('routing-dns-ip:0').text, ctrl('routing-dns-ip:1').text, ctrl('routing-field:dns-add:1').text), ('1.1.1.1', '8.8.8.8', 'pending.example'));

      // Save reuses the exact cached preview dnsCompose result (0 additional dnsCompose calls).
      final composeCallsBeforeSave = fake.explainCalls.where((c) => c.operation == 'dnsCompose').length;
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNotNull);
      expect(fake.explainCalls.where((c) => c.operation == 'dnsCompose').length, composeCallsBeforeSave);

      // On native_unavailable during Save (uncached edit), editor stays open with routingChangeFailed.
      saved = null;
      explain.clearCache();
      failCompose = true;
      await type(tester, 'routing-dns-ip:0', '9.9.9.9');
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(saved, isNull);
      expect(find.text('Routing change failed. The last working profile was kept.'), findsOneWidget);
      expect(find.byType(RoutingEditor), findsOneWidget);
    });

    Future<({RoutingEditorDraft draft, String? Function() saved, ({bool closed, String? value}) Function() closed})> mountDirect(
      WidgetTester t, {
      Map<String, Object?>? value, int initialSection = 1, Duration settleDelay = Duration.zero,
      RoutingExplainHandler? handler, Future<void> Function(String, Map<String, Object?>)? gate, bool settle = true,
    }) async {
      await t.binding.setSurfaceSize(const Size(1100, 800));
      addTearDown(() => t.binding.setSurfaceSize(null));
      final draft = RoutingEditorDraft();
      String? saved;
      var closed = (closed: false, value: null as String?);
      await t.pumpWidget(MaterialApp(home: Scaffold(body: RoutingEditor(
        key: UniqueKey(), json: jsonEncode(value ?? profile()), draft: draft, initialSection: initialSection,
        overviewSettle: settleDelay, explain: RoutingExplainClient(StandaloneFakeRoutingExplain(handler: handler, gate: gate)),
        onSave: (c) async { saved = c; return true; }, onClose: (v) => closed = (closed: true, value: v),
      ))));
      if (settle) await t.pumpAndSettle();
      return (draft: draft, saved: () => saved, closed: () => closed);
    }
    TextEditingController fieldCtrl(WidgetTester t, String k) => t.widget<TextField>(find.byKey(ValueKey(k))).controller!;
    FilledButton saveBtn(WidgetTester t) => t.widget<FilledButton>(find.ancestor(of: find.text('Validate and save'), matching: find.byType(FilledButton)));
    TextButton cancelBtn(WidgetTester t) => t.widget<TextButton>(find.ancestor(of: find.text('Cancel'), matching: find.byType(TextButton)));
    Finder undoFor(String text) => find.descendant(
      of: find.ancestor(of: find.descendant(of: find.byKey(const Key('routing-changes')), matching: find.textContaining(text)), matching: find.byType(Row)).first,
      matching: find.byType(IconButton),
    );

    testWidgets('pending addSystem blocks Save, marks dirty, and preserves newer typed text', (tester) async {
      Completer<void>? systemGate;
      final ed = await mountDirect(tester, gate: (op, p) async {
        if (op == 'dnsCompose' && p['deduplicateSystem'] == true && systemGate != null) await systemGate.future;
      });
      await addLookup(tester, 'routing-dns-add-system');
      systemGate = Completer<void>();
      await type(tester, 'routing-field:dns-system-add', 'first.lan');
      await tester.tap(find.byKey(const ValueKey('routing-dns-system-add')));
      await tester.pump();
      expect(ed.draft.dirty, isTrue);
      expect(saveBtn(tester).onPressed, isNull);
      await tester.tap(find.text('Validate and save'), warnIfMissed: false);
      await tester.pump();
      expect(ed.saved(), isNull);
      await tester.enterText(find.byKey(const ValueKey('routing-field:dns-system-add')), 'second.lan');
      await tester.pump();
      expect(tester.widget<FilledButton>(find.byKey(const ValueKey('routing-dns-system-add'))).onPressed, isNull);
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.tap(find.byKey(const ValueKey('routing-dns-system-add')), warnIfMissed: false);
      await tester.pump();
      systemGate.complete();
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('routing-dns-system:first.lan')), findsOneWidget);
      expect(fieldCtrl(tester, 'routing-field:dns-system-add').text, 'second.lan');
      expect(saveBtn(tester).onPressed, isNotNull);
      systemGate = Completer<void>();
      await tester.tap(find.byKey(const ValueKey('routing-dns-system-add')));
      await tester.pump();
      expect(saveBtn(tester).onPressed, isNull);
      systemGate.complete();
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('routing-dns-system:second.lan')), findsOneWidget);
      expect(fieldCtrl(tester, 'routing-field:dns-system-add').text, isEmpty);
      expect(((await save(tester, ed.saved))['DnsLookups'] as Map)['SystemDomains'], ['first.lan', 'second.lan']);
    });

    testWidgets('Undo is withheld while DNS preview settles or fails', (tester) async {
      var failCompose = false;
      final ed = await mountDirect(tester, initialSection: 2, settleDelay: const Duration(milliseconds: 150), handler: (op, p) {
        if (op == 'dnsCompose' && failCompose) throw PlatformException(code: 'native_unavailable');
        return null;
      });
      await type(tester, 'routing-field:Name', 'Renamed');
      expect(undoFor('Profile name'), findsOneWidget);
      await section(tester, 'DNS');
      await tester.enterText(find.byKey(const ValueKey('routing-dns-ip:0')), '9.9.9.9');
      await tester.pump();
      expect(find.byKey(const ValueKey('routing-undo:0')), findsNothing);
      expect(ed.draft.dirty, isTrue);
      await tester.pump(const Duration(milliseconds: 160));
      await tester.pumpAndSettle();
      await tapShown(tester, undoFor('Profile name'));
      expect(fieldCtrl(tester, 'routing-dns-ip:0').text, '9.9.9.9');
      await section(tester, 'Advanced');
      expect(fieldCtrl(tester, 'routing-field:Name').text, 'Fixture');
      await type(tester, 'routing-field:Name', 'Again');
      await section(tester, 'DNS');
      failCompose = true;
      await tester.enterText(find.byKey(const ValueKey('routing-dns-ip:0')), '4.2.2.1');
      await tester.pump(const Duration(milliseconds: 160));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('routing-undo:0')), findsNothing);
      expect(find.byKey(const Key('routing-dns-unreadable')), findsOneWidget);
      expect(ed.draft.dirty, isTrue);
    });

    testWidgets('initial dnsDraft/dnsCompose and Undo reload block edits while keeping Cancel enabled', (tester) async {
      final draftGate = Completer<void>();
      final first = await mountDirect(tester, initialSection: 2, settle: false, gate: (op, _) async {
        if (op == 'dnsDraft') await draftGate.future;
      });
      await tester.pump();
      expect(find.byKey(const Key('routing-editor-loading')), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-field:Name')), findsNothing);
      expect(saveBtn(tester).onPressed, isNull);
      expect(cancelBtn(tester).onPressed, isNotNull);
      await tester.tap(find.text('Cancel'));
      await tester.pump();
      expect(first.closed(), (closed: true, value: null));
      draftGate.complete();
      await tester.pumpAndSettle();

      final initComposeGate = Completer<void>();
      var blockInit = true;
      Completer<void>? undoGate;
      final ed = await mountDirect(tester, initialSection: 1, settle: false, gate: (op, _) async {
        if (op == 'dnsCompose' && blockInit) { blockInit = false; await initComposeGate.future; }
        else if (op == 'dnsDraft' && undoGate != null) { final g = undoGate!; undoGate = null; await g.future; }
      });
      await tester.pump();
      await tester.pump();
      expect(find.byKey(const Key('routing-editor-loading')), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-dns-ip:0')), findsNothing);
      expect(saveBtn(tester).onPressed, isNull);
      expect(cancelBtn(tester).onPressed, isNotNull);
      initComposeGate.complete();
      await tester.pumpAndSettle();
      expect(fieldCtrl(tester, 'routing-dns-ip:0').text, '1.1.1.1');
      expect(ed.draft.dirty, isFalse);

      await type(tester, 'routing-dns-ip:0', '9.9.9.9');
      await section(tester, 'Advanced');
      await type(tester, 'routing-field:Name', 'Renamed');
      await section(tester, 'DNS');
      final pendingUndo = Completer<void>();
      undoGate = pendingUndo;
      await tester.tap(undoFor('Profile name'));
      await tester.pump();
      expect(saveBtn(tester).onPressed, isNull);
      expect(cancelBtn(tester).onPressed, isNotNull);
      expect(find.byKey(const ValueKey('routing-undo:0')), findsNothing);
      await tester.tap(find.byKey(const Key('routing-fake-dns')), warnIfMissed: false);
      await tester.pump();
      pendingUndo.complete();
      await tester.pumpAndSettle();
      expect(fieldCtrl(tester, 'routing-dns-ip:0').text, '9.9.9.9');
      expect(tester.widget<ElarniSwitch>(find.byKey(const Key('routing-fake-dns'))).value, isFalse);
      expect(ed.draft.dirty, isTrue);
    });

    testWidgets('swapping two identical resolvers clears dirty once settled', (tester) async {
      final ed = await mountDirect(tester, value: profile()..['DomesticDNSIP'] = '1.1.1.1', settleDelay: const Duration(milliseconds: 150));
      expect(ed.draft.dirty, isFalse);
      await tester.tap(find.byKey(const ValueKey('routing-dns-down:0')));
      await tester.pump();
      expect(ed.draft.dirty, isTrue);
      await tester.pump(const Duration(milliseconds: 160));
      await tester.pumpAndSettle();
      expect(ed.draft.dirty, isFalse);
      expect(find.byKey(const ValueKey('routing-undo:0')), findsNothing);
    });

    testWidgets(
      'undo preserves pending site text on two identical resolver addresses with different lists via matchPending',
      (tester) async {
        final value = profile()
          ..['ManagedSources'] = [
            {'id': 'l1', 'url': 'https://lists.example/l1.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
            {'id': 'l2', 'url': 'https://lists.example/l2.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
          ]
          ..['DnsLookups'] = {
            'Version': 1,
            'Resolvers': [
              {'Type': 'DoU', 'IP': '1.1.1.1'},
              {'Type': 'DoU', 'IP': '127.0.0.2', 'Domains': <String>[], 'Lists': ['l1']},
              {'Type': 'DoU', 'IP': '127.0.0.2', 'Domains': <String>[], 'Lists': ['l2']},
            ],
          };
        await openEditor(tester, value, (_) {});
        await section(tester, 'DNS');
        // Type pending text on resolver 2 (lists: [l2]), reorder it up to index 1, then undo the reorder.
        await type(tester, 'routing-field:dns-add:2', 'pending.internal');
        await tapShown(tester, find.byKey(const ValueKey('routing-dns-up:2')));
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
          'pending.internal',
        );
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:2'))).controller!.text,
          '',
        );
        // Undo the Lookups reorder; Rust matchPending keeps pending text on [l2] alone (now back at index 2).
        final undo = find.byKey(const ValueKey('routing-undo:0'));
        await tapShown(tester, undo);
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
          '',
        );
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:2'))).controller!.text,
          'pending.internal',
        );
      },
    );

    testWidgets(
      'undo preserves pending site text typed while the undo request is in flight',
      (tester) async {
        final undoGate = Completer<void>();
        final undoStarted = Completer<void>();
        final fake = StandaloneFakeRoutingExplain(
          gate: (operation, payload) async {
            if (operation == 'routingDraft' && payload['op'] == 'undo') {
              if (!undoStarted.isCompleted) undoStarted.complete();
              await undoGate.future;
            }
          },
        );
        final value = profile()
          ..['ManagedSources'] = [
            {'id': 'l1', 'url': 'https://lists.example/l1.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
            {'id': 'l2', 'url': 'https://lists.example/l2.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
          ]
          ..['DnsLookups'] = {
            'Version': 1,
            'Resolvers': [
              {'Type': 'DoU', 'IP': '1.1.1.1'},
              {'Type': 'DoU', 'IP': '127.0.0.2', 'Domains': <String>[], 'Lists': ['l1']},
              {'Type': 'DoU', 'IP': '127.0.0.2', 'Domains': <String>[], 'Lists': ['l2']},
            ],
          };
        await openEditor(tester, value, (_) {}, backend: fake);
        await section(tester, 'DNS');
        // Reorder resolver 2 up to index 1 while pending text is empty.
        await tapShown(tester, find.byKey(const ValueKey('routing-dns-up:2')));
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
          '',
        );
        // Start Undo; pause it at the gate, then type into the pending field before Undo completes.
        final undo = find.byKey(const ValueKey('routing-undo:0'));
        await tester.ensureVisible(undo);
        await tester.tap(undo);
        await tester.pump();
        await undoStarted.future;
        await tester.enterText(
          find.byKey(const ValueKey('routing-field:dns-add:1')),
          'typed-during-undo.example',
        );
        await tester.pump();
        undoGate.complete();
        await tester.pumpAndSettle();
        // Text typed while Undo was in flight must survive onto the moved-back resolver (index 2).
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
          '',
        );
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:2'))).controller!.text,
          'typed-during-undo.example',
        );
      },
    );

    testWidgets(
      'failed routingDraft describe surfaces error instead of claiming No changes',
      (tester) async {
        final fake = StandaloneFakeRoutingExplain(
          handler: (operation, payload) {
            if (operation == 'routingDraft' && payload['op'] == 'describe') {
              throw PlatformException(code: 'native_unavailable');
            }
            return null;
          },
        );
        await openEditor(tester, profile(), (_) {}, backend: fake);
        expect(find.byKey(const Key('routing-changes-error')), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const Key('routing-changes')),
            matching: find.text('No changes'),
          ),
          findsNothing,
        );
      },
    );

    testWidgets(
      'delayed normalization preserves DNS undo convergence and pending-text ownership with duplicate domains',
      (tester) async {
        final normalizeGate = Completer<void>();
        final normalizeStarted = Completer<void>();
        final fake = StandaloneFakeRoutingExplain(
          gate: (operation, payload) async {
            if (operation == 'routingDraft' && payload['op'] == 'normalize') {
              if (!normalizeStarted.isCompleted) normalizeStarted.complete();
              await normalizeGate.future;
            }
          },
        );
        final value = profile()
          ..['ManagedSources'] = [
            {'id': 'l1', 'url': 'https://lists.example/l1.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
            {'id': 'l2', 'url': 'https://lists.example/l2.txt', 'destination': 'dns', 'matchMode': 'subdomains'},
          ]
          ..['DnsLookups'] = {
            'Version': 1,
            'Resolvers': [
              {'Type': 'DoU', 'IP': '1.1.1.1'},
              {'Type': 'DoU', 'IP': '127.0.0.2', 'Domains': ['a.example', 'a.example'], 'Lists': ['l1']},
              {'Type': 'DoU', 'IP': '127.0.0.2', 'Domains': ['a.example', 'a.example'], 'Lists': ['l2']},
            ],
          };
        await tester.binding.setSurfaceSize(const Size(1100, 800));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final explain = RoutingExplainClient(fake);
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Padding(
                padding: const EdgeInsets.all(16),
                child: RoutingEditor(
                  json: jsonEncode(value),
                  explain: explain,
                  overviewSettle: Duration.zero,
                ),
              ),
            ),
          ),
        );
        await tester.pump();
        await normalizeStarted.future;
        // Let async dnsDraft + dnsCompose finish loading the editor while initial normalization stays gated.
        await tester.pump();
        await tester.pump();
        // Switch to DNS and type pending text BEFORE initial normalization completes.
        await tester.tap(find.text('DNS'));
        await tester.pump();
        await tester.enterText(
          find.byKey(const ValueKey('routing-field:dns-add:2')),
          'delayed.internal',
        );
        await tester.pump();
        // Release delayed normalization, then reorder resolver 2 up and undo the reorder.
        normalizeGate.complete();
        await tester.pumpAndSettle();
        await tapShown(tester, find.byKey(const ValueKey('routing-dns-up:2')));
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
          'delayed.internal',
        );
        await tapShown(tester, find.byKey(const ValueKey('routing-undo:0')));
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:1'))).controller!.text,
          '',
        );
        expect(
          tester.widget<TextField>(find.byKey(const ValueKey('routing-field:dns-add:2'))).controller!.text,
          'delayed.internal',
        );
        expect(
          find.descendant(
            of: find.byKey(const Key('routing-changes')),
            matching: find.text('No changes'),
          ),
          findsOneWidget,
        );
      },
    );
  });

  group('PR 34A policy editing, undo/redo, impact confirmation, and safe export', () {
    const sampleServers = [
      PolicyServerOption(
        ref: ServerRef(subscriptionId: 'sub-secret-1', nodeId: 'node-secret-9'),
        name: 'Secret Office Node',
        subscriptionName: 'Private Corp Sub',
        protocol: 'VLESS',
      ),
      PolicyServerOption(
        ref: ServerRef(subscriptionId: 'sub-2', nodeId: 'node-backup'),
        name: 'Backup EU',
        subscriptionName: 'Public Sub',
        protocol: 'Trojan',
      ),
    ];

    testWidgets(
      'legacy v1 profile stays untouched on open/dismiss and legacy-only edits never migrate',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1200, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final originalJson = jsonEncode({
          ...profile(),
          'DirectSites': ['example.com'],
        });
        var saveCalls = 0;
        RoutingPolicy? savedPolicy;
        String? savedJson;
        String? closedWith = 'unset';
        final explain = RoutingExplainClient(
          StandaloneFakeRoutingExplain(),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: RoutingEditor(
                json: originalJson,
                explain: explain,
                overviewSettle: Duration.zero,
                policyEnabled: true,
                servers: sampleServers,
                onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                  saveCalls++;
                  savedJson = json;
                  savedPolicy = policy;
                  return true;
                },
                onClose: (v) => closedWith = v,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Opening and dismissing leaves legacy JSON untouched.
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(saveCalls, 0);
        expect(closedWith, isNull);

        // Editing only built-in DirectSites keeps policy == null (no silent migration).
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: RoutingEditor(
                key: const ValueKey('reopen'),
                json: originalJson,
                explain: explain,
                overviewSettle: Duration.zero,
                policyEnabled: true,
                servers: sampleServers,
                onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                  saveCalls++;
                  savedJson = json;
                  savedPolicy = policy;
                  return true;
                },
                onClose: (v) => closedWith = v,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const ValueKey('routing-add:direct')),
          'docs.example.org',
        );
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();

        expect(saveCalls, 1);
        expect(savedPolicy, isNull);
        final decoded = jsonDecode(savedJson!) as Map<String, Object?>;
        expect(decoded.containsKey('policy'), isFalse);
        expect(decoded['DirectSites'], contains('docs.example.org'));
      },
    );

    testWidgets(
      'chip move to Server, target-only managed edit, undo/redo, discard, and stale revision reload',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 920));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final prof = {
          ...profile(),
          'RouteOrder': 'block-direct-proxy',
          'DirectSites': ['internal.example'],
          'ManagedSources': [
            {
              'id': 'ml-1',
              'url': 'https://lists.example/corp.txt',
              'destination': 'direct',
              'matchMode': 'subdomains',
            },
          ],
        };
        final explain = RoutingExplainClient(
          StandaloneFakeRoutingExplain(),
        );

        String? savedJson;
        RoutingPolicy? savedPolicy;
        bool? savedPolicyOnly;
        var failConflictOnce = true;
        var reloadCalls = 0;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: RoutingEditor(
                json: jsonEncode(prof),
                explain: explain,
                overviewSettle: Duration.zero,
                policyEnabled: true,
                servers: sampleServers,
                onSaveWithPolicy: (json, policy, {required policyOnly}) async {
                  if (failConflictOnce) {
                    failConflictOnce = false;
                    throw PlatformException(code: 'policy_revision_conflict');
                  }
                  savedJson = json;
                  savedPolicy = policy;
                  savedPolicyOnly = policyOnly;
                  return true;
                },
                onReload: () async {
                  reloadCalls++;
                  return (json: jsonEncode(prof), policy: null);
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Move a chip from Direct to Server -> migrates draft to v2.
        await tester.tap(
          find.byKey(const ValueKey('routing-chip:internal.example')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Server'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(
            const ValueKey('policy-server-option:sub-secret-1:node-secret-9'),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsOneWidget);
        expect(find.byKey(const Key('routing-pending-bar')), findsOneWidget);

        // Undo reverts chip move AND restores legacy non-policy layout cleanly.
        await tester.tap(find.byKey(const Key('routing-undo-action')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsNothing);

        // Redo brings custom rule back.
        await tester.tap(find.byKey(const Key('routing-redo-action')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsOneWidget);

        // Keyboard Undo (Ctrl+Z) and Redo (Ctrl+Shift+Z) also work.
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyZ);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsNothing);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyZ);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsOneWidget);

        // Discard resets everything back to baseline cleanly.
        await tester.tap(find.byKey(const Key('routing-discard-action')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsNothing);
        expect(find.byKey(const Key('routing-pending-bar')), findsNothing);

        // Now perform a target-only managed list edit: Direct -> Secret Office Node.
        await tester.tap(
          find.byKey(const ValueKey('routing-chip:source:ml-1')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Server'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(
            const ValueKey('policy-server-option:sub-secret-1:node-secret-9'),
          ),
        );
        await tester.pumpAndSettle();

        // First save triggers revision_conflict -> Reload button appears.
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
        expect(find.byKey(const Key('routing-error-reload')), findsOneWidget);

        await tester.tap(find.byKey(const Key('routing-error-reload')));
        await tester.pumpAndSettle();
        expect(reloadCalls, 1);

        // Re-apply target-only managed edit after reload and save.
        await tester.tap(
          find.byKey(const ValueKey('routing-chip:source:ml-1')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Server'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(
            const ValueKey('policy-server-option:sub-secret-1:node-secret-9'),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();

        expect(savedPolicyOnly, isTrue);
        expect(savedPolicy, isNotNull);
        final managedRule = savedPolicy!.rules.singleWhere(
          (r) => r.kind == 'managed' && r.sourceId == 'ml-1',
        );
        expect(
          managedRule.target,
          const PolicyTarget(
            kind: 'server',
            server: ServerRef(
              subscriptionId: 'sub-secret-1',
              nodeId: 'node-secret-9',
            ),
          ),
        );
        // Base Happ ManagedSources destination stays fail-closed 'block'.
        final decoded = jsonDecode(savedJson!) as Map<String, Object?>;
        final sources = (decoded['ManagedSources']! as List).cast<Map>();
        expect(sources.single['destination'], 'block');
        expect(sources.single['id'], 'ml-1');
        expect(sources.single['url'], 'https://lists.example/corp.txt');
      },
    );

    testWidgets(
      'app target-only managed edit calls updateRoutingPolicy alone and preserves verified managed list digest',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();

        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();

        // Change managed rule ml-1 from Secret Office Node to Backup EU (target-only).
        final changeBtn = find.byKey(
          const ValueKey('routing-managed-target:ml-1'),
        );
        await tester.ensureVisible(changeBtn);
        await tester.tap(changeBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-dest:server')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-2:node-backup')),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();

        expect(control.updateProfileCalls, 0);
        expect(control.updatePolicyCalls, 1);
        expect(control.managedListDigest, 'sha256:verified-digest-unchanged');
        expect(control.managedListDomains, ['corp.internal', 'api.internal']);
      },
    );

    testWidgets(
      'app impact confirmation gates server delete and subscription delete before mutating catalog',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();

        // Expand Private Corp Sub on Home/Servers page and delete Secret Office Node.
        if (find
            .byKey(const ValueKey('server-menu:node-secret-9'))
            .evaluate()
            .isEmpty) {
          await tester.tap(
            find.byKey(const ValueKey('server-subscription:sub-secret-1')),
          );
          await tester.pumpAndSettle();
        }
        await tester.tap(
          find.byKey(const ValueKey('server-menu:node-secret-9')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Delete server'));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('policy-impact-dialog')), findsOneWidget);
        expect(find.textContaining('Corporate Routing'), findsOneWidget);

        // Cancel aborts deletion completely.
        await tester.tap(
          find.descendant(
            of: find.byKey(const Key('policy-impact-dialog')),
            matching: find.text('Cancel'),
          ),
        );
        await tester.pumpAndSettle();
        expect(control.deletedNodesWithPolicy, isEmpty);

        // Retry and confirm with replacement Backup EU.
        await tester.tap(
          find.byKey(const ValueKey('server-menu:node-secret-9')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Delete server'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-impact-replace')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-impact-pick-server')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-2:node-backup')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-impact-confirm')));
        await tester.pumpAndSettle();

        expect(control.deletedNodesWithPolicy, hasLength(1));
        expect(control.deletedNodesWithPolicy.single.nodeId, 'node-secret-9');
        expect(control.deletedNodesWithPolicy.single.expectedRevision, 4);
        expect(control.deletedNodesWithPolicy.single.policyResolution, {
          'action': 'replaceWith',
          'target': {
            'kind': 'server',
            'server': {'subscriptionId': 'sub-2', 'nodeId': 'node-backup'},
          },
        });

        // Subscription delete on Subscriptions page also requires impact confirmation.
        await openSubscriptions(tester);
        await tester.tap(
          find.byKey(const ValueKey('subscription-actions:sub-2')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Delete').last);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('policy-impact-dialog')), findsOneWidget);
        await tester.tap(find.byKey(const Key('policy-impact-block')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-impact-confirm')));
        await tester.pumpAndSettle();
        expect(control.deletedSubscriptionsWithPolicy, hasLength(1));
        expect(control.deletedSubscriptionsWithPolicy.single.id, 'sub-2');
        expect(
          control.deletedSubscriptionsWithPolicy.single.policyResolution,
          {'action': 'block'},
        );

        // Group delete inside Routing editor also requires impact confirmation.
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        final deleteGroupBtn = find.byKey(
          const ValueKey('policy-group-delete:g-secret-grp'),
        );
        await tester.ensureVisible(deleteGroupBtn);
        await tester.tap(deleteGroupBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('policy-impact-dialog')), findsOneWidget);
        await tester.tap(find.byKey(const Key('policy-impact-block')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-impact-confirm')));
        await tester.pumpAndSettle();
        expect(control.deletedGroupsWithPolicy, hasLength(1));
        expect(control.deletedGroupsWithPolicy.single.id, 'g-secret-grp');
        expect(
          control.deletedGroupsWithPolicy.single.policyResolution,
          {'action': 'block'},
        );
      },
    );

    testWidgets(
      'deleting an unused group names the revision its question was asked at',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final control = _PolicyAppControl()..noPolicyImpact = true;
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        final delete = find.byKey(
          const ValueKey('policy-group-delete:g-secret-grp'),
        );
        await tester.ensureVisible(delete);
        await tester.tap(delete);
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsOneWidget);

        // A refresh changes the group while the question is open.
        control.bumpRevisionInBackground();
        control.emitRoutingRefresh();
        await tester.pumpAndSettle();
        await tester.tap(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.widgetWithText(ElarniDangerButton, 'Delete'),
          ),
        );
        await tester.pumpAndSettle();
        expect(control.deletedGroupsWithPolicy.single.expectedRevision, 4);
      },
    );

    testWidgets(
      'safe public export previews downgrades, requires consent, refuses non-representable, and leaks zero local data across Copy, File, and QR',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final copied = <String>[];
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add((call.arguments as Map)['text'] as String);
          }
          return null;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );

        final png = File('test/windows_profile_qr.png').readAsBytesSync();
        final control = _PolicyAppControl()..qrReply = base64Encode(png);
        final catalogSnapshotBefore = jsonEncode(
          control.routingSnapshot.profiles.single.policy?.toMap(),
        );

        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);

        // 1. Share routing profile -> consent dialog -> Copy & Save to file & QR.
        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Share routing profile'));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('policy-export-consent-dialog')),
          findsOneWidget,
        );
        expect(
          find.text('1 fixed server rule will become Block.'),
          findsOneWidget,
        );
        expect(
          find.text('1 server group rule will become Block.'),
          findsOneWidget,
        );
        // Confirm button stays disabled until BOTH loss and snapshot consent are checked.
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('policy-export-confirm')))
              .onPressed,
          isNull,
        );
        await tester.tap(find.byKey(const Key('policy-export-accept-loss')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('policy-export-confirm')))
              .onPressed,
          isNull,
        );
        await tester.tap(find.byKey(const Key('policy-export-accept-snapshot')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-export-confirm')));
        await tester.pumpAndSettle();

        // Inspect QR input, Copy output, and Save to file output.
        expect(control.qrTexts, [_PolicyAppControl.sanitizedExportJson]);
        await tester.tap(find.widgetWithText(FilledButton, 'Copy'));
        await tester.pumpAndSettle();
        expect(copied, [_PolicyAppControl.sanitizedExportJson]);

        // Share again -> Save to file & Save QR image.
        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Share routing profile'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-export-accept-loss')));
        await tester.tap(find.byKey(const Key('policy-export-accept-snapshot')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-export-confirm')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('shared-save-text')));
        await tester.pumpAndSettle();

        // 2. Direct Export JSON… menu item also goes through safe export consent!
        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Export JSON…'));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('policy-export-consent-dialog')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('policy-export-accept-loss')));
        await tester.tap(find.byKey(const Key('policy-export-accept-snapshot')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-export-confirm')));
        await tester.pumpAndSettle();

        // Verify exact exported bytes across Copy, File, and QR leak ZERO private data.
        final allExportedStrings = [
          ...copied,
          ...control.qrTexts,
          for (final (_, bytes) in control.savedFiles) utf8.decode(bytes),
        ];
        expect(allExportedStrings, hasLength(5));
        for (final exportedText in allExportedStrings) {
          expect(exportedText, _PolicyAppControl.sanitizedExportJson);
          for (final forbidden in [
            'sub-secret-1',
            'node-secret-9',
            'Secret Office Node',
            'g-secret-grp',
            'Private Corp Sub',
            'secret-token-xyz',
            'policy',
          ]) {
            expect(exportedText, isNot(contains(forbidden)));
          }
        }
        // Source catalog/policy was NEVER modified by export.
        expect(
          jsonEncode(control.routingSnapshot.profiles.single.policy?.toMap()),
          catalogSnapshotBefore,
        );

        // 3. Non-representable profile fails closed with zero bytes leaked.
        control.exportNonRepresentable = true;
        final copyCountBefore = copied.length;
        final fileCountBefore = control.savedFiles.length;
        final qrCountBefore = control.qrTexts.length;

        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Export JSON…'));
        await tester.pumpAndSettle();

        expect(
          find.text(l10n.policyErrorExportNotRepresentable),
          findsOneWidget,
        );
        expect(copied.length, copyCountBefore);
        expect(control.savedFiles.length, fileCountBefore);
        expect(control.qrTexts.length, qrCountBefore);
      },
    );

    testWidgets(
      'dirty structured routing draft keeps openedRevision 4 across a background change of its profile and triggers conflict until Reload',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);

        // Open structured editor at revision 4.
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-policy-sequence')), findsOneWidget);

        // Make draft dirty by removing custom rule r-srv.
        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-srv')),
        );
        await tester.pumpAndSettle();

        // Simulate external/background import advancing catalog revision 4 -> 5.
        control.bumpRevisionInBackground(
          jsonOverride: _profileJson('Corporate Routing Rev 5'),
        );
        control.emitRoutingRefresh();
        await tester.pumpAndSettle();

        // Save MUST submit captured openedRevision (4), NOT live revision (5).
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.lastUpdatePolicyExpectedRevision, 4);
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
        expect(find.byKey(const Key('routing-error-reload')), findsOneWidget);
        expect(control.routingSnapshot.revision, 5);

        // Reload updates draft to revision 5; subsequent edit & save submits 5 and succeeds.
        await tester.tap(find.byKey(const Key('routing-error-reload')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-srv')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.lastUpdatePolicyExpectedRevision, 5);
        expect(control.routingSnapshot.revision, 6);
      },
    );

    testWidgets(
      'a change elsewhere in the catalog does not hold up the save of a routing draft or of its JSON',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-srv')),
        );
        await tester.pumpAndSettle();

        // A subscription refreshes twice: 4 -> 6.
        control.bumpRevisionInBackground();
        control.bumpRevisionInBackground();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.lastUpdatePolicyExpectedRevision, 6);
        expect(find.text(l10n.policyErrorRevisionConflict), findsNothing);
        expect(control.routingSnapshot.revision, 7);

        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit JSON'));
        await tester.pumpAndSettle();
        control.bumpRevisionInBackground();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.lastUpdateProfileExpectedRevision, 8);
        expect(control.routingSnapshot.revision, 9);
      },
    );

    testWidgets(
      'raw JSON editor captures openedRevision, surfaces conflict on 4->5 drift, and succeeds after Reload',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);

        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit JSON'));
        await tester.pumpAndSettle();

        // Advance catalog revision 4 -> 5 in background while raw JSON dialog is open.
        control.bumpRevisionInBackground(
          jsonOverride: _profileJson('Corporate Routing Rev 5'),
        );

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.lastUpdateProfileExpectedRevision, 4);
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
        expect(find.byKey(const Key('routing-raw-reload')), findsOneWidget);

        // Reload advances dialog revision to 5 and loads rev-5 JSON.
        await tester.tap(find.byKey(const Key('routing-raw-reload')));
        await tester.pumpAndSettle();
        expect(find.textContaining('Corporate Routing Rev 5'), findsOneWidget);

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.lastUpdateProfileExpectedRevision, 5);
        expect(control.routingSnapshot.revision, 6);
      },
    );

    testWidgets(
      'R2 #2a: raw Reload binds strictly to the single RoutingSnapshot revision despite concurrent 5->6 drift during policyGroups refresh',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final rawControl = _PolicyAppControl();
        await tester.pumpWidget(
          ElarniApp(tunnelControl: rawControl, windows: true),
        );
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit JSON'));
        await tester.pumpAndSettle();

        rawControl.bumpRevisionInBackground(
          jsonOverride: _profileJson('Corporate Routing Rev 5'),
        );
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-raw-reload')), findsOneWidget);

        // Advance 5 -> 6 concurrently when policyGroups() runs after routingProfiles().
        rawControl.onPolicyGroupsRead = () {
          rawControl.onPolicyGroupsRead = null;
          rawControl.bumpRevisionInBackground(
            jsonOverride: _profileJson('Corporate Routing Rev 6'),
          );
        };
        await tester.tap(find.byKey(const Key('routing-raw-reload')));
        await tester.pumpAndSettle();
        expect(rawControl.routingSnapshot.revision, 6);

        // Saving the reloaded rev-5 JSON MUST submit expectedRevision: 5, not 6.
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(rawControl.lastUpdateProfileExpectedRevision, 5);
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
      },
    );

    testWidgets(
      'R2 #2b: structured Reload binds strictly to the single RoutingSnapshot revision despite concurrent 5->6 drift during policyGroups refresh',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final structControl = _PolicyAppControl();
        await tester.pumpWidget(
          ElarniApp(tunnelControl: structControl, windows: true),
        );
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-srv')),
        );
        await tester.pumpAndSettle();

        structControl.bumpRevisionInBackground(
          jsonOverride: _profileJson('Corporate Routing Rev 5'),
        );
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-error-reload')), findsOneWidget);

        structControl.onPolicyGroupsRead = () {
          structControl.onPolicyGroupsRead = null;
          structControl.bumpRevisionInBackground(
            jsonOverride: _profileJson('Corporate Routing Rev 6'),
          );
        };
        await tester.tap(find.byKey(const Key('routing-error-reload')));
        await tester.pumpAndSettle();
        expect(structControl.routingSnapshot.revision, 6);

        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-srv')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(structControl.lastUpdatePolicyExpectedRevision, 5);
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
      },
    );

    testWidgets(
      'R2 #2c: raw and structured opens resolve profile from the same snapshot as openedRevision across pointer-down->refresh->pointer-up, and raw Reload catches routingProfiles errors',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        // 1. Raw JSON open across pointer-down -> background refresh (4 -> 5) -> pointer-up.
        final rawControl = _PolicyAppControl();
        await tester.pumpWidget(
          ElarniApp(tunnelControl: rawControl, windows: true),
        );
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const ValueKey('routing-actions:route-v2')));
        await tester.pumpAndSettle();

        final editJsonFinder = find.text('Edit JSON');
        final rawGesture = await tester.startGesture(
          tester.getCenter(editJsonFinder),
        );
        await tester.pump();
        rawControl.bumpRevisionInBackground(
          jsonOverride: _profileJson('Concurrent Rev 5 Rename'),
        );
        rawControl.emitRoutingRefresh();
        await tester.pumpAndSettle();
        await rawGesture.up();
        await tester.pumpAndSettle();

        // Dialog MUST show rev-5 JSON matching openedRevision 5 (never rev-4 JSON with rev 5).
        expect(find.textContaining('Concurrent Rev 5 Rename'), findsOneWidget);

        // Trigger 5 -> 6 conflict, then fail routingProfiles() on Reload with storage_unavailable.
        rawControl.bumpRevisionInBackground(
          jsonOverride: _profileJson('Concurrent Rev 6 Rename'),
        );
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(rawControl.lastUpdateProfileExpectedRevision, 5);
        expect(find.byKey(const Key('routing-raw-reload')), findsOneWidget);

        rawControl.failNextRoutingProfiles = PlatformException(
          code: 'storage_unavailable',
        );
        await tester.tap(find.byKey(const Key('routing-raw-reload')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(find.byKey(const Key('routing-raw-reload')), findsOneWidget);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
      },
    );

    testWidgets(
      'R2 #2d: structured editor open resolves profile from the same snapshot as openedRevision across pointer-down->refresh->pointer-up',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final structControl = _PolicyAppControl();
        await tester.pumpWidget(
          ElarniApp(tunnelControl: structControl, windows: true),
        );
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);

        final editRulesFinder = find.byKey(const Key('routing-edit-rules'));
        final gesture = await tester.startGesture(
          tester.getCenter(editRulesFinder),
        );
        await tester.pump();
        // Background refresh removes custom rule r-srv at revision 5.
        structControl.bumpRevisionInBackground(
          policyOverride: const RoutingPolicy(
            version: 1,
            rules: [
              PolicyRule(kind: 'builtin', action: 'block'),
              PolicyRule(kind: 'builtin', action: 'direct'),
              PolicyRule(kind: 'builtin', action: 'proxy'),
            ],
          ),
        );
        structControl.emitRoutingRefresh();
        await tester.pumpAndSettle();
        await gesture.up();
        await tester.pumpAndSettle();

        // Structured editor MUST reflect rev-5 policy (r-srv absent, matching openedRevision 5).
        expect(
          find.byKey(const ValueKey('routing-custom-remove:r-srv')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'R2 #2e: repair dialog Reload refreshes group snapshot so group repair opens rev-6 group content with rev-6 revision',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        control.routingSnapshot = RoutingSnapshot(
          catalogVersion: 2,
          revision: 5,
          policyGroups: const [
            PolicyGroup(
              id: 'g-media',
              name: 'Media Group Rev 5',
              strategy: 'fallback',
              members: [],
              blockedReason: 'missing',
            ),
          ],
          profiles: control.routingSnapshot.profiles,
          assignments: control.routingSnapshot.assignments,
        );
        control.repairStatePayload = {
          'revision': 5,
          'runningSnapshotDiverged': false,
          'pending': const <Object?>[],
          'items': const [
            {
              'kind': 'group',
              'groupId': 'g-media',
              'reason': 'missing',
            },
          ],
        };

        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing-open-repair')));
        await tester.pumpAndSettle();
        final repairDialog = find.byKey(const Key('policy-repair-dialog'));
        expect(
          find.descendant(
            of: repairDialog,
            matching: find.text('Media Group Rev 5'),
          ),
          findsOneWidget,
        );

        // Concurrent catalog advance 5 -> 6 renames the group.
        control.routingSnapshot = RoutingSnapshot(
          catalogVersion: 2,
          revision: 6,
          policyGroups: const [
            PolicyGroup(
              id: 'g-media',
              name: 'Media Group Rev 6',
              strategy: 'fallback',
              members: [],
              blockedReason: 'missing',
            ),
          ],
          profiles: control.routingSnapshot.profiles,
          assignments: control.routingSnapshot.assignments,
        );
        control.repairStatePayload = {
          'revision': 6,
          'runningSnapshotDiverged': false,
          'pending': const <Object?>[],
          'items': const [
            {
              'kind': 'group',
              'groupId': 'g-media',
              'reason': 'missing',
            },
          ],
        };

        // Attempting repair at stale rev 5 hits conflict and reveals Reload.
        await tester.tap(find.byKey(const ValueKey('policy-repair-replace:0')));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
        expect(find.byKey(const Key('policy-repair-reload')), findsOneWidget);

        // Reload updates BOTH revision (6) and groups list (Media Group Rev 6).
        await tester.tap(find.byKey(const Key('policy-repair-reload')));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: repairDialog,
            matching: find.text('Media Group Rev 6'),
          ),
          findsOneWidget,
        );

        // Opening group repair now opens the rev-6 group content matching rev 6.
        await tester.tap(find.byKey(const ValueKey('policy-repair-replace:0')));
        await tester.pumpAndSettle();
        final groupEditor = find.byKey(const Key('policy-group-editor-dialog'));
        expect(groupEditor, findsOneWidget);
        expect(
          find.descendant(
            of: groupEditor,
            matching: find.text('Media Group Rev 6'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: groupEditor,
            matching: find.text('Media Group Rev 5'),
          ),
          findsNothing,
        );
      },
    );

    testWidgets(
      'R2 #2f: repair dialog Reload retries when catalog advances between policyGroups and policyRepairState reads',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        void setCatalog(int rev, String groupName) {
          control.routingSnapshot = RoutingSnapshot(
            catalogVersion: 2,
            revision: rev,
            policyGroups: [
              PolicyGroup(
                id: 'g-media',
                name: groupName,
                strategy: 'fallback',
                members: const [],
                blockedReason: 'missing',
              ),
            ],
            profiles: control.routingSnapshot.profiles,
            assignments: control.routingSnapshot.assignments,
          );
          control.repairStatePayload = {
            'revision': rev,
            'runningSnapshotDiverged': false,
            'pending': const <Object?>[],
            'items': const [
              {
                'kind': 'group',
                'groupId': 'g-media',
                'reason': 'missing',
              },
            ],
          };
        }

        setCatalog(5, 'Media Group Rev 5');

        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing-open-repair')));
        await tester.pumpAndSettle();

        // Advance 5 -> 6 so the first repair tap hits revision conflict and exposes Reload.
        setCatalog(6, 'Media Group Rev 6');
        await tester.tap(find.byKey(const ValueKey('policy-repair-replace:0')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('policy-repair-reload')), findsOneWidget);

        // Advance 6 -> 7 BETWEEN policyGroups() (returns rev 6) and policyRepairState() (returns rev 7).
        var bumpedBetweenReads = false;
        control.onPolicyRepairStateRead = () {
          if (!bumpedBetweenReads) {
            bumpedBetweenReads = true;
            setCatalog(7, 'Media Group Rev 7');
          }
        };

        await tester.tap(find.byKey(const Key('policy-repair-reload')));
        await tester.pumpAndSettle();

        final repairDialog = find.byKey(const Key('policy-repair-dialog'));
        expect(bumpedBetweenReads, isTrue);
        // Reload must NOT pair rev-6 group label with rev-7 repair state.
        expect(
          find.descendant(
            of: repairDialog,
            matching: find.text('Media Group Rev 7'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: repairDialog,
            matching: find.text('Media Group Rev 6'),
          ),
          findsNothing,
        );
      },
    );

    testWidgets(
      'R2 #2g: regular group Edit handles policyGroups lookup error without uncaught exception',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        control.routingSnapshot = RoutingSnapshot(
          catalogVersion: 2,
          revision: 5,
          policyGroups: const [
            PolicyGroup(
              id: 'g-media',
              name: 'Media Group',
              strategy: 'select',
              members: [
                PolicyGroupMember(
                  id: 'm1',
                  server: ServerRef(
                    subscriptionId: 'sub-1',
                    nodeId: 'n1',
                  ),
                ),
              ],
              selectedMemberId: 'm1',
            ),
          ],
          profiles: control.routingSnapshot.profiles,
          assignments: control.routingSnapshot.assignments,
        );

        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();

        // Fail the fresh policyGroups() lookup invoked by the unawaited Edit callback.
        var lookupCalls = 0;
        control.onPolicyGroupsRead = () {
          lookupCalls++;
          throw PlatformException(
            code: 'policy_read_failed',
            message: 'Simulated policy read error',
          );
        };

        final editButton = find.byKey(const ValueKey('policy-group-edit:g-media'));
        await tester.ensureVisible(editButton);
        await tester.pumpAndSettle();
        await tester.tap(editButton);
        await tester.pumpAndSettle();

        expect(lookupCalls, 1);
        expect(tester.takeException(), isNull);
        expect(
          find.byKey(const Key('policy-group-editor-dialog')),
          findsNothing,
        );
      },
    );

    for (final changed in ['never', 'before Delete', 'during the question'])
      testWidgets('Delete in the group editor, catalog changed $changed', (
        tester,
      ) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final control = _RevisionedDeleteControl()..noPolicyImpact = true;
        final group = control.routingSnapshot.policyGroups.first;
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: true),
        );
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        final edit = find.byKey(ValueKey('policy-group-edit:${group.id}'));
        await tester.ensureVisible(edit);
        await tester.pumpAndSettle();
        await tester.tap(edit);
        await tester.pumpAndSettle();
        final dialog = find.byKey(const Key('policy-group-editor-dialog'));
        expect(dialog, findsOneWidget);
        Future<void> delete() async {
          await tester.tap(find.byKey(const Key('policy-group-dialog-delete')));
          await tester.pumpAndSettle();
        }

        Future<void> confirm() async {
          await tester.tap(find.widgetWithText(FilledButton, 'Delete').last);
          await tester.pumpAndSettle();
        }

        // As a subscription refresh does: a new revision, the same group.
        if (changed == 'before Delete') control.bumpRevisionInBackground();
        await delete();
        if (changed == 'during the question') {
          control.bumpRevisionInBackground();
          await confirm();
          expect(
            find.descendant(
              of: dialog,
              matching: find.text(l10n.policyErrorRevisionConflict),
            ),
            findsOneWidget,
          );
          await delete();
        }
        await confirm();
        expect(dialog, findsNothing);
        expect(
          control.deletedGroupsWithPolicy.last.expectedRevision,
          control.routingSnapshot.revision,
        );
      });

    testWidgets(
      'individual repair rejects stale state when target rule is no longer unavailable',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final control = _PolicyAppControl();
        control.repairStatePayload = {
          'revision': 4,
          'runningSnapshotDiverged': false,
          'pending': const <Object?>[],
          'items': const [
            {
              'kind': 'customRule',
              'profileId': 'route-v2',
              'ruleId': 'r-srv',
              'reason': 'missing',
            },
          ],
        };
        // Note: on control.routingSnapshot, r-srv is already bound to a server
        // (no longer unavailable), simulating a concurrent repair at revision 4.
        await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);

        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();

        final repairBannerBtn = find.byKey(
          const Key('routing-open-repair'),
        );
        await tester.ensureVisible(repairBannerBtn);
        await tester.pumpAndSettle();
        await tester.tap(repairBannerBtn);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const ValueKey('policy-repair-replace:0')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-2:node-backup')),
        );
        await tester.pumpAndSettle();

        // Must refuse with conflict and NOT overwrite the already-healthy rule!
        expect(control.updatePolicyCalls, 0);
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
      },
    );

    testWidgets(
      'macOS MissingPluginException on NativeTunnelControl degrades cleanly for legacy delete and share while failing closed for policy profiles',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final copied = <String>[];
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add((call.arguments as Map)['text'] as String);
          }
          return null;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );

        final png = base64Encode(
          File('test/windows_profile_qr.png').readAsBytesSync(),
        );
        final legacyJson = jsonEncode({
          'Name': 'Legacy Route',
          'GlobalProxy': 'true',
          'RouteOrder': 'block-direct-proxy',
          'BlockSites': ['ads.example'],
        });
        final deletedLegacyNodes = <String>[];
        var legacyNodes = <Map<String, Object?>>[
          {
            'id': 'n-selected',
            'name': 'Primary Node',
            'protocol': 'VLESS',
            'transport': 'tcp',
            'security': 'tls',
            'selected': true,
          },
          {
            'id': 'n-delete-me',
            'name': 'Spare Node',
            'protocol': 'Trojan',
            'transport': 'tcp',
            'security': 'tls',
            'selected': false,
          },
        ];

        final macControl = NativeTunnelControl(
          invoke: (method, [arguments]) async {
            switch (method) {
              case 'policyGroups' ||
                  'createPolicyGroup' ||
                  'updatePolicyGroup' ||
                  'deletePolicyGroup' ||
                  'selectPolicyMember' ||
                  'routingPolicy' ||
                  'validateRoutingPolicy' ||
                  'updateRoutingPolicy' ||
                  'routingPolicyImpact' ||
                  'exportRoutingProfile' ||
                  'policyRepairState' ||
                  'confirmRoutingTarget' ||
                  'resetRoutingProfilePreview':
                throw MissingPluginException('Unimplemented on macOS: $method');
              case 'state':
                return {'state': 'disconnected'};
              case 'settings':
                return const <String, Object?>{};
              case 'subscriptions':
                return {
                  'revision': 1,
                  'subscriptions': [
                    {
                      'id': 'sub-local',
                      'name': 'Local',
                      'status': 'ready',
                      'isLocal': true,
                      'nodes': legacyNodes,
                    },
                  ],
                  'selectedNodeId': 'n-selected',
                };
              case 'deleteNode':
                final nid = arguments!['nodeId']! as String;
                deletedLegacyNodes.add(nid);
                legacyNodes = [
                  for (final n in legacyNodes)
                    if (n['id'] != nid) n,
                ];
                return {
                  'revision': 2,
                  'subscriptions': [
                    {
                      'id': 'sub-local',
                      'name': 'Local',
                      'status': 'ready',
                      'isLocal': true,
                      'nodes': legacyNodes,
                    },
                  ],
                  'selectedNodeId': 'n-selected',
                };
              case 'routingProfiles':
                return {
                  'catalogVersion': 1,
                  'revision': 1,
                  'profiles': [
                    {
                      'id': 'route-legacy',
                      'name': 'Legacy Route',
                      'source': 'custom',
                      'edited': false,
                      'enabled': true,
                      'geofileStatus': 'ready',
                      'json': legacyJson,
                    },
                    {
                      'id': 'route-policy',
                      'name': 'Policy Route',
                      'source': 'custom',
                      'edited': true,
                      'enabled': false,
                      'geofileStatus': 'ready',
                      'json': legacyJson,
                      'policy': {
                        'version': 1,
                        'rules': [
                          {
                            'kind': 'custom',
                            'id': 'r1',
                            'domains': ['secret.internal'],
                            'target': {
                              'kind': 'server',
                              'server': {
                                'subscriptionId': 'sub-local',
                                'nodeId': 'n-selected',
                              },
                            },
                          },
                          {'kind': 'builtin', 'action': 'block'},
                          {'kind': 'builtin', 'action': 'direct'},
                          {'kind': 'builtin', 'action': 'proxy'},
                        ],
                      },
                    },
                  ],
                  'assignments': const {'sub-local': 'route-legacy'},
                };
              case 'routingOverview':
                return liveDomain(
                  'routingOverview',
                  arguments ?? const {},
                );
              case 'encodeQr':
                return {'png': png};
              case 'recentLogs':
                return const {'entries': <Object?>[]};
              default:
                return const <String, Object?>{};
            }
          },
        );

        await tester.pumpWidget(
          ElarniApp(tunnelControl: macControl, windows: false),
        );
        await tester.pumpAndSettle();

        // 1. Legacy server deletion degrades cleanly without MissingPluginException crash.
        if (find
            .byKey(const ValueKey('server-menu:n-delete-me'))
            .evaluate()
            .isEmpty) {
          await tester.tap(
            find.byKey(const ValueKey('server-subscription:sub-local')),
          );
          await tester.pumpAndSettle();
        }
        await tester.tap(
          find.byKey(const ValueKey('server-menu:n-delete-me')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Delete server'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
        await tester.pumpAndSettle();
        expect(deletedLegacyNodes, ['n-delete-me']);

        // 2. Legacy routing profile Share degrades cleanly to legacy raw JSON copy & QR.
        await openRoutingOverview(tester);
        await tester.tap(
          find.byKey(const ValueKey('routing-actions:route-legacy')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Share routing profile'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Copy'));
        await tester.pumpAndSettle();
        expect(copied, [legacyJson]);

        // 3. Switch to Policy Route and verify Share fails closed with unsupported error.
        await tester.tap(find.byKey(const Key('routing-profile-picker')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.descendant(
            of: find.byKey(const ValueKey('routing-picker-item:route-policy')),
            matching: find.text('Policy Route'),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('routing-actions:route-policy')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Share routing profile'));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyErrorRuntimeUnsupported), findsOneWidget);
        expect(copied, [legacyJson]);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'individual undo of deleted custom rule restores first-match priority ahead of newly added rules and surviving neighbors',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 860));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const servers = [
          PolicyServerOption(
            ref: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
            name: 'Berlin',
            subscriptionName: 'Main',
            protocol: 'VLESS',
          ),
        ];
        final baseProfileJson = jsonEncode({
          'Name': 'Order Test',
          'GlobalProxy': 'true',
          'RouteOrder': 'block-direct-proxy',
          'DomainStrategy': 'AsIs',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
        });

        // Case 1: [X, Block, Direct, Proxy] -> delete X -> add Y -> undo X
        // => [X, Y, Block, Direct, Proxy].
        const baseline1 = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(
              kind: 'custom',
              id: 'r-x',
              domains: ['x.example'],
              target: PolicyTarget(
                kind: 'server',
                server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
              ),
            ),
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        RoutingPolicy? saved1;
        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveAppLocale,
            home: Scaffold(
              body: RoutingEditor(
                json: baseProfileJson,
                explain: RoutingExplainClient(
                  StandaloneFakeRoutingExplain(),
                ),
                overviewSettle: Duration.zero,
                policyEnabled: true,
                initialPolicy: baseline1,
                servers: servers,
                onSaveWithPolicy: (_, policy, {required policyOnly}) async {
                  saved1 = policy;
                  return true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Delete X.
        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-x')),
        );
        await tester.pumpAndSettle();

        // Add Y and move Y to the top (ahead of Block), producing [Y, Block, Direct, Proxy].
        await tester.tap(find.byKey(const Key('routing-add-custom-rule')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('policy-custom-rule-matchers')),
          'y.example',
        );
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();

        final yCard = find.ancestor(
          of: find.text('y.example'),
          matching: find.byWidgetPredicate(
            (w) =>
                w.key is ValueKey<String> &&
                (w.key! as ValueKey<String>).value.startsWith(
                  'routing-custom-rule:',
                ),
          ),
        );
        final yId =
            (tester.widget(yCard.first).key! as ValueKey<String>).value
                .substring('routing-custom-rule:'.length);
        final yHandle = find.byKey(ValueKey('routing-drag:custom:$yId'));
        await tester.ensureVisible(yHandle);
        Focus.of(tester.element(yHandle)).requestFocus();
        await tester.pump();
        for (var i = 0; i < 3; i++) {
          await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
          await tester.pumpAndSettle();
        }

        // Undo deleted rule X via individual ChangesPanel Undo button:
        // X must restore at index 0 ahead of Y and Block!
        final removedLabel = find.textContaining(
          l10n.policyChangeCustomRemoved('Berlin'),
        );
        expect(removedLabel, findsOneWidget);
        final undoRow = find.ancestor(
          of: removedLabel,
          matching: find.byType(Row),
        );
        await tester.tap(
          find.descendant(
            of: undoRow.first,
            matching: find.byTooltip(l10n.undoChange),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(saved1, isNotNull);
        expect(
          [
            for (final r in saved1!.rules)
              r.kind == 'builtin' ? r.action! : r.domains.join(','),
          ],
          ['x.example', 'y.example', 'block', 'direct', 'proxy'],
        );

        // Case 2: [X1, Block, X2, Direct, Proxy] -> delete X2 -> add Y -> undo X2
        // => X2 restores strictly between Block and Direct.
        const baseline2 = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(
              kind: 'custom',
              id: 'r-x1',
              domains: ['x1.example'],
              target: PolicyTarget.direct,
            ),
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(
              kind: 'custom',
              id: 'r-x2',
              domains: ['x2.example'],
              target: PolicyTarget(
                kind: 'server',
                server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
              ),
            ),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        RoutingPolicy? saved2;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('case-2-app'),
            locale: const Locale('en'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveAppLocale,
            home: Scaffold(
              body: RoutingEditor(
                key: const ValueKey('case-2-editor'),
                json: baseProfileJson,
                explain: RoutingExplainClient(
                  StandaloneFakeRoutingExplain(),
                ),
                overviewSettle: Duration.zero,
                policyEnabled: true,
                initialPolicy: baseline2,
                servers: servers,
                onSaveWithPolicy: (_, policy, {required policyOnly}) async {
                  saved2 = policy;
                  return true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const ValueKey('routing-custom-remove:r-x2')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing-add-custom-rule')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('policy-custom-rule-matchers')),
          'y2.example',
        );
        await tester.tap(find.byKey(const Key('policy-custom-rule-save')));
        await tester.pumpAndSettle();

        final removedLabel2 = find.textContaining(
          l10n.policyChangeCustomRemoved('Berlin'),
        );
        final undoRow2 = find.ancestor(
          of: removedLabel2,
          matching: find.byType(Row),
        );
        await tester.tap(
          find.descendant(
            of: undoRow2.first,
            matching: find.byTooltip(l10n.undoChange),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(saved2, isNotNull);
        final order2 = [
          for (final r in saved2!.rules)
            r.kind == 'builtin' ? r.action! : r.domains.join(','),
        ];
        final blockIdx = order2.indexOf('block');
        final x2Idx = order2.indexOf('x2.example');
        final directIdx = order2.indexOf('direct');
        expect(x2Idx, greaterThan(blockIdx));
        expect(x2Idx, lessThan(directIdx));
      },
    );

    Map<String, Object?>? v2DraftHandler(
      String op,
      Map<String, Object?> payload,
    ) {
      if (op == 'dnsDraft') {
        const rows = [
          {
            'id': 'r0',
            'type': 'DoU',
            'ip': '1.1.1.1',
            'url': '',
            'domains': null,
            'lists': <String>[],
          },
          {
            'id': 'r1',
            'type': 'DoU',
            'ip': '8.8.8.8',
            'url': '',
            'domains': <String>[],
            'lists': <String>[],
          },
        ];
        return {
          'schemaVersion': 1,
          'rows': rows,
          'placedRows': rows,
          'system': null,
          'hosts': const <Object?>[],
          'importedHosts': const <String>[],
          'fakeDns': false,
          'domesticDomainsAbsent': false,
          'implicitOwnerId': 'r1',
          'unsupported': false,
        };
      }
      if (op == 'dnsCompose') {
        final rawRows = (payload['rows'] as List? ?? const []).cast<Map>();
        final placed = [
          for (final r in rawRows)
            {
              'id': r['id'] ?? '',
              'type': r['type'],
              'url': r['url'] ?? '',
              'ip': r['ip'] ?? '',
              'domains': r['domains'],
              'lists': r['lists'] ?? const <String>[],
            },
        ];
        return {
          'schemaVersion': 1,
          'ok': true,
          'issues': const <Object?>[],
          'placedRows': placed,
          'set': const <String, Object?>{
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
          },
          'remove': const <String>[],
          'previewSet': const <String, Object?>{},
          'previewRemove': const <String>[],
          'normalizedSystem': null,
        };
      }
      return null;
    }

    testWidgets(
      'Defect #4a: editing URL/matchMode on a managed source with a server/group target undoes cleanly in ChangesPanel without UnknownChangeId',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final l10n = lookupAppLocalizations(const Locale('en'));

        const servers = [
          PolicyServerOption(
            ref: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
            name: 'Berlin',
            subscriptionName: 'Main',
            protocol: 'VLESS',
          ),
        ];
        final profileJson = jsonEncode({
          'Name': 'Managed V2',
          'GlobalProxy': 'true',
          'RouteOrder': 'block-direct-proxy',
          'DomainStrategy': 'AsIs',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'ManagedSources': [
            {
              'id': 'src-1',
              'url': 'https://lists.example/a.txt',
              'destination': 'proxy',
              'matchMode': 'exact',
            },
          ],
        });
        const baseline = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
            PolicyRule(
              kind: 'managed',
              sourceId: 'src-1',
              target: PolicyTarget(
                kind: 'server',
                server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
              ),
            ),
          ],
        );

        String? savedJson;
        RoutingPolicy? savedPolicy;
        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveAppLocale,
            home: Scaffold(
              body: RoutingEditor(
                key: const ValueKey('defect-4a-editor'),
                json: profileJson,
                initialSection: 2,
                explain: RoutingExplainClient(
                  StandaloneFakeRoutingExplain(handler: v2DraftHandler),
                ),
                overviewSettle: Duration.zero,
                policyEnabled: true,
                initialPolicy: baseline,
                servers: servers,
                onSaveWithPolicy: (content, policy, {required policyOnly}) async {
                  savedJson = content;
                  savedPolicy = policy;
                  return true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Edit URL and matchMode on src-1 (whose policy target is Berlin).
        await tester.enterText(
          find.byKey(const ValueKey('routing-source-url:0')),
          'https://lists.example/edited.txt',
        );
        await tester.pumpAndSettle();
        await tapShown(
          tester,
          find.byKey(const ValueKey('routing-source-matchMode:0:subdomains')),
        );
        await tester.pumpAndSettle();

        final changesPanel = find.byKey(const Key('routing-changes'));
        expect(changesPanel, findsOneWidget);
        final undoBtn = find.descendant(
          of: changesPanel,
          matching: find.byTooltip(l10n.undoChange),
        );
        expect(undoBtn, findsOneWidget);

        // Undo in ChangesPanel must succeed without UnknownChangeId / routingChangeFailed.
        await tapShown(tester, undoBtn);
        await tester.pumpAndSettle();
        expect(find.text(l10n.routingChangeFailed), findsNothing);
        expect(
          tester
              .widget<TextField>(
                find.byKey(const ValueKey('routing-source-url:0')),
              )
              .controller!
              .text,
          'https://lists.example/a.txt',
        );

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(savedJson, isNotNull);
        expect(savedPolicy, isNotNull);
        expect(() => saveInCatalog(savedJson!, savedPolicy!), returnsNormally);
        final restoredRule = savedPolicy!.rules.firstWhere(
          (r) => r.kind == 'managed' && r.sourceId == 'src-1',
        );
        expect(restoredRule.target?.kind, 'server');
        expect(restoredRule.target?.server?.nodeId, 'n1');
      },
    );

    testWidgets(
      'Defect #4b: adding, removing, and moving managed sources between dns and proxy undo cleanly and reconcile v2 policy',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final l10n = lookupAppLocalizations(const Locale('en'));

        const servers = [
          PolicyServerOption(
            ref: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
            name: 'Berlin',
            subscriptionName: 'Main',
            protocol: 'VLESS',
          ),
        ];
        final profileJson = jsonEncode({
          'Name': 'Managed Reconcile',
          'GlobalProxy': 'true',
          'RouteOrder': 'block-direct-proxy',
          'DomainStrategy': 'AsIs',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'ManagedSources': [
            {
              'id': 'src-srv',
              'url': 'https://lists.example/srv.txt',
              'destination': 'block',
              'matchMode': 'exact',
            },
            {
              'id': 'src-dns',
              'url': 'https://lists.example/dns.txt',
              'destination': 'dns',
              'matchMode': 'exact',
            },
          ],
        });
        const baseline = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(
              kind: 'managed',
              sourceId: 'src-srv',
              target: PolicyTarget(
                kind: 'server',
                server: ServerRef(subscriptionId: 'sub-1', nodeId: 'n1'),
              ),
            ),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        Future<void> verifyUndoAndSave(
          String caseKey,
          Future<void> Function() edit,
        ) async {
          String? savedJson;
          RoutingPolicy? savedPolicy;
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('app-$caseKey'),
              locale: const Locale('en'),
              localizationsDelegates: AppLocalizations.localizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              localeListResolutionCallback: resolveAppLocale,
              home: Scaffold(
                body: RoutingEditor(
                  key: ValueKey('editor-$caseKey'),
                  json: profileJson,
                  initialSection: 2,
                  explain: RoutingExplainClient(
                    StandaloneFakeRoutingExplain(handler: v2DraftHandler),
                  ),
                  overviewSettle: Duration.zero,
                  policyEnabled: true,
                  initialPolicy: baseline,
                  servers: servers,
                  onSaveWithPolicy: (content, policy, {required policyOnly}) async {
                    savedJson = content;
                    savedPolicy = policy;
                    return true;
                  },
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          await edit();
          await tester.pumpAndSettle();

          final changesPanel = find.byKey(const Key('routing-changes'));
          final undoBtn = find.descendant(
            of: changesPanel,
            matching: find.byTooltip(l10n.undoChange),
          );
          expect(undoBtn, findsOneWidget, reason: caseKey);
          await tapShown(tester, undoBtn);
          await tester.pumpAndSettle();
          expect(find.text(l10n.routingChangeFailed), findsNothing, reason: caseKey);

          await tester.tap(find.text('Validate and save'));
          await tester.pumpAndSettle();
          expect(savedJson, isNotNull, reason: caseKey);
          expect(savedPolicy, isNotNull, reason: caseKey);
          expect(
            () => saveInCatalog(savedJson!, savedPolicy!),
            returnsNormally,
            reason: caseKey,
          );
          expect(routingPolicyEquals(savedPolicy, baseline), isTrue, reason: caseKey);
        }

        // 1) Add managed source -> Undo -> policy removes added managed rule.
        await verifyUndoAndSave('add', () async {
          await tapShown(tester, find.byKey(const Key('routing-source-add')));
          await tester.pumpAndSettle();
          await tester.enterText(
            find.byKey(const ValueKey('routing-source-url:2')),
            'https://lists.example/new.txt',
          );
        });

        // 2) Remove managed source -> Undo -> policy restores server target & position.
        await verifyUndoAndSave('remove', () async {
          await tapShown(
            tester,
            find.byKey(const ValueKey('routing-source-remove:0')),
          );
        });

        // 3) Move dns source -> proxy -> Undo -> policy removes managed rule for dns source.
        await verifyUndoAndSave('dns-to-proxy', () async {
          await tapShown(
            tester,
            find.byKey(const ValueKey('routing-source-destination:1:proxy')),
          );
        });

        // 4) Move non-dns source -> dns -> Undo -> policy restores managed rule from baseline.
        await verifyUndoAndSave('non-dns-to-dns', () async {
          await tapShown(
            tester,
            find.byKey(const ValueKey('routing-source-destination:0:dns')),
          );
        });
      },
    );

    testWidgets(
      'Defect #4c: reordering v2 policy rules does not emit a duplicate routingDraft order line',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final l10n = lookupAppLocalizations(const Locale('en'));

        final profileJson = jsonEncode({
          'Name': 'Order V2',
          'GlobalProxy': 'true',
          'RouteOrder': 'block-direct-proxy',
          'DomainStrategy': 'AsIs',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
        });
        const baseline = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveAppLocale,
            home: Scaffold(
              body: RoutingEditor(
                key: const ValueKey('defect-4c-editor'),
                json: profileJson,
                explain: RoutingExplainClient(
                  StandaloneFakeRoutingExplain(handler: v2DraftHandler),
                ),
                overviewSettle: Duration.zero,
                policyEnabled: true,
                initialPolicy: baseline,
                onSaveWithPolicy: (_, _, {required policyOnly}) async => true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Move 'direct' up ahead of 'block' via keyboard reorder on its drag handle.
        final directHandle = find.byKey(const ValueKey('routing-drag:direct'));
        await tester.ensureVisible(directHandle);
        Focus.of(tester.element(directHandle)).requestFocus();
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.pumpAndSettle();

        final changesPanel = find.byKey(const Key('routing-changes'));
        expect(
          find.descendant(
            of: changesPanel,
            matching: find.textContaining(
              l10n.changeOrder('Direct → Block → Proxy'),
            ),
          ),
          findsOneWidget,
        );
        // Only ONE undoable change line (no duplicate routingDraft 'order' line!).
        final undoButtons = find.descendant(
          of: changesPanel,
          matching: find.byTooltip(l10n.undoChange),
        );
        expect(undoButtons, findsOneWidget);

        // Undoing that single policy order line clears ChangesPanel cleanly.
        await tapShown(tester, undoButtons);
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: changesPanel,
            matching: find.byTooltip(l10n.undoChange),
          ),
          findsNothing,
        );
      },
    );
  });
}

String _profileJson(String name) => jsonEncode({
  'Name': name,
  'RemoteDNSType': 'DoU',
  'RemoteDNSIP': '1.1.1.1',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '8.8.8.8',
  'RouteOrder': 'block-direct-proxy',
});

/// Refuses a delete made for another revision, as DesktopCatalog.checkExpectedRevision does.
final class _RevisionedDeleteControl extends _PolicyAppControl {
  @override
  Future<({int revision, Map<String, Object?> impact, List<PolicyGroup> groups})>
  deletePolicyGroup(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    final reply = await super.deletePolicyGroup(
      id,
      expectedRevision: expectedRevision,
      policyResolution: policyResolution,
    );
    if (expectedRevision != null &&
        expectedRevision != routingSnapshot.revision) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    return reply;
  }
}

class _PolicyAppControl extends FakeTunnelControl
    implements RoutingPolicyControl {
  _PolicyAppControl() {
    snapshot = const SubscriptionSnapshot(
      revision: 4,
      subscriptions: [
        SubscriptionGroup(
          id: 'sub-secret-1',
          name: 'Private Corp Sub',
          status: 'ready',
          isLocal: true,
          nodes: [
            SubscriptionNode(
              id: 'node-secret-9',
              name: 'Secret Office Node',
              protocol: 'VLESS',
              transport: 'tcp',
              security: 'tls',
              selected: false,
            ),
            SubscriptionNode(
              id: 'node-other',
              name: 'Keep Local',
              protocol: 'VLESS',
              transport: 'tcp',
              security: 'tls',
              selected: false,
            ),
          ],
        ),
        SubscriptionGroup(
          id: 'sub-2',
          name: 'Public Sub',
          status: 'ready',
          isLocal: false,
          nodes: [
            SubscriptionNode(
              id: 'node-backup',
              name: 'Backup EU',
              protocol: 'Trojan',
              transport: 'tcp',
              security: 'tls',
              selected: true,
            ),
          ],
        ),
      ],
      selectedNodeId: 'node-backup',
    );
    routingSnapshot = RoutingSnapshot(
      catalogVersion: 2,
      revision: 4,
      policyGroups: [
        const PolicyGroup(
          id: 'g-secret-grp',
          name: 'Office Group',
          strategy: 'select',
          members: [
            PolicyGroupMember(
              id: 'm1',
              server: ServerRef(
                subscriptionId: 'sub-secret-1',
                nodeId: 'node-secret-9',
              ),
            ),
          ],
          selectedMemberId: 'm1',
        ),
      ],
      profiles: [
        RoutingProfile(
          id: 'route-v2',
          name: 'Corporate Routing',
          source: 'custom',
          edited: true,
          enabled: true,
          geofileStatus: 'ready',
          json: jsonEncode({
            'Name': 'Corporate Routing',
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
            'RouteOrder': 'block-direct-proxy',
            'ManagedSources': [
              {
                'id': 'ml-1',
                'url': 'https://private.example/list.txt?token=secret-token-xyz',
                'destination': 'block',
                'matchMode': 'subdomains',
              },
            ],
          }),
          policy: const RoutingPolicy(
            version: 1,
            rules: [
              PolicyRule(
                kind: 'custom',
                id: 'r-srv',
                domains: ['office.internal'],
                target: PolicyTarget(
                  kind: 'server',
                  server: ServerRef(
                    subscriptionId: 'sub-secret-1',
                    nodeId: 'node-secret-9',
                  ),
                ),
              ),
              PolicyRule(
                kind: 'custom',
                id: 'r-grp',
                domains: ['wiki.internal'],
                target: PolicyTarget(kind: 'group', groupId: 'g-secret-grp'),
              ),
              PolicyRule(kind: 'builtin', action: 'block'),
              PolicyRule(
                kind: 'managed',
                sourceId: 'ml-1',
                target: PolicyTarget(
                  kind: 'server',
                  server: ServerRef(
                    subscriptionId: 'sub-secret-1',
                    nodeId: 'node-secret-9',
                  ),
                ),
              ),
              PolicyRule(kind: 'builtin', action: 'direct'),
              PolicyRule(kind: 'builtin', action: 'proxy'),
            ],
          ),
        ),
      ],
      assignments: const {'sub-2': 'route-v2'},
    );
  }

  static const sanitizedExportJson =
      '{"Name":"Corporate Routing","GlobalProxy":"true","RouteOrder":"block-direct-proxy","BlockSites":["office.internal","wiki.internal","corp.internal","api.internal"]}';

  var updateProfileCalls = 0;
  var updatePolicyCalls = 0;
  var exportNonRepresentable = false;
  var managedListDigest = 'sha256:verified-digest-unchanged';
  var managedListDomains = ['corp.internal', 'api.internal'];
  int? lastUpdateProfileExpectedRevision;
  int? lastUpdatePolicyExpectedRevision;
  Map<String, Object?>? repairStatePayload;
  final batchImpactMutations = <List<Map<String, Object?>>>[];
  final deletedNodesWithPolicy =
      <({String nodeId, int? expectedRevision, Map<String, Object?>? policyResolution})>[];
  final deletedSubscriptionsWithPolicy =
      <({String id, int? expectedRevision, Map<String, Object?>? policyResolution})>[];
  final deletedGroupsWithPolicy =
      <({String id, int? expectedRevision, Map<String, Object?>? policyResolution})>[];

  void bumpRevisionInBackground({String? jsonOverride, RoutingPolicy? policyOverride}) {
    final nextRev = routingSnapshot.revision + 1;
    snapshot = SubscriptionSnapshot(
      revision: nextRev,
      subscriptions: snapshot.subscriptions,
      selectedNodeId: snapshot.selectedNodeId,
    );
    routingSnapshot = RoutingSnapshot(
      catalogVersion: routingSnapshot.catalogVersion,
      revision: nextRev,
      policyGroups: routingSnapshot.policyGroups,
      profiles: [
        for (final p in routingSnapshot.profiles)
          RoutingProfile(
            id: p.id,
            name: p.name,
            source: p.source,
            edited: p.edited,
            enabled: p.enabled,
            geofileStatus: p.geofileStatus,
            json: jsonOverride ?? p.json,
            policy: policyOverride ?? p.policy,
          ),
      ],
      assignments: routingSnapshot.assignments,
    );
  }

  void emitRoutingRefresh() {
    importListener?.call(null);
  }

  @override
  Future<RoutingSnapshot> updateRoutingProfile(String id, String content) async {
    updateProfileCalls++;
    return routingSnapshot;
  }

  @override
  Future<RoutingSnapshot> updateRoutingProfileWithPolicy(
    String id,
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
    bool overwritePolicy = false,
    bool discardPolicy = false,
  }) async {
    updateProfileCalls++;
    lastUpdateProfileExpectedRevision = expectedRevision;
    if (expectedRevision != null &&
        expectedRevision != routingSnapshot.revision) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    final nextRev = routingSnapshot.revision + 1;
    routingSnapshot = RoutingSnapshot(
      catalogVersion: routingSnapshot.catalogVersion,
      revision: nextRev,
      policyGroups: routingSnapshot.policyGroups,
      profiles: [
        for (final p in routingSnapshot.profiles)
          if (p.id == id)
            RoutingProfile(
              id: p.id,
              name: p.name,
              source: p.source,
              edited: p.edited,
              enabled: p.enabled,
              geofileStatus: p.geofileStatus,
              json: content,
              policy: discardPolicy ? null : (policy ?? p.policy),
            )
          else
            p,
      ],
      assignments: routingSnapshot.assignments,
    );
    return routingSnapshot;
  }

  @override
  Future<RoutingSnapshot> createRoutingProfileWithPolicy(
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
  }) async {
    lastUpdateProfileExpectedRevision = expectedRevision;
    if (expectedRevision != null &&
        expectedRevision != routingSnapshot.revision) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    final nextRev = routingSnapshot.revision + 1;
    final created = RoutingProfile(
      id: 'route-created-$nextRev',
      name: 'Created',
      source: 'custom',
      edited: true,
      enabled: false,
      geofileStatus: 'ready',
      json: content,
      policy: policy,
    );
    routingSnapshot = RoutingSnapshot(
      catalogVersion: routingSnapshot.catalogVersion,
      revision: nextRev,
      createdId: created.id,
      policyGroups: routingSnapshot.policyGroups,
      profiles: [...routingSnapshot.profiles, created],
      assignments: routingSnapshot.assignments,
    );
    return routingSnapshot;
  }

  /// Whether a change touches no rule and no other group.
  var noPolicyImpact = false;
  void Function()? onPolicyGroupsRead;
  void Function()? onPolicyRepairStateRead;
  PlatformException? failNextRoutingProfiles;

  @override
  Future<RoutingSnapshot> routingProfiles() async {
    final failure = failNextRoutingProfiles;
    if (failure != null) {
      failNextRoutingProfiles = null;
      throw failure;
    }
    return routingSnapshot;
  }

  @override
  Future<({int revision, List<PolicyGroup> groups})> policyGroups() async {
    onPolicyGroupsRead?.call();
    return (
      revision: routingSnapshot.revision,
      groups: routingSnapshot.policyGroups,
    );
  }

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  createPolicyGroup({
    required String name,
    required String strategy,
    required List<PolicyGroupMember> members,
    String? selectedMemberId,
    int? expectedRevision,
  }) async {
    final created = PolicyGroup(
      id: 'g-new',
      name: name,
      strategy: strategy,
      members: members,
      selectedMemberId: selectedMemberId,
    );
    return (
      revision: routingSnapshot.revision + 1,
      group: created,
      groups: [...routingSnapshot.policyGroups, created],
    );
  }

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  updatePolicyGroup(
    String id, {
    String? name,
    String? strategy,
    List<PolicyGroupMember>? members,
    String? selectedMemberId,
    bool clearSelectedMember = false,
    int? expectedRevision,
  }) async {
    final existing = routingSnapshot.policyGroups.firstWhere((g) => g.id == id);
    return (
      revision: routingSnapshot.revision + 1,
      group: existing,
      groups: routingSnapshot.policyGroups,
    );
  }

  @override
  Future<({int revision, Map<String, Object?> impact, List<PolicyGroup> groups})>
  deletePolicyGroup(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    deletedGroupsWithPolicy.add((
      id: id,
      expectedRevision: expectedRevision,
      policyResolution: policyResolution,
    ));
    return (
      revision: routingSnapshot.revision + 1,
      impact: const <String, Object?>{},
      groups: [
        for (final g in routingSnapshot.policyGroups)
          if (g.id != id) g,
      ],
    );
  }

  @override
  Future<
    ({
      int revision,
      PolicyGroup group,
      List<PolicyGroup> groups,
      LivePolicyGroupsSnapshot? live,
    })
  >
  selectPolicyMember(
    String id,
    String memberId, {
    int? expectedRevision,
    int? expectedLiveRevision,
    String? session,
    int? expectedGroupGeneration,
    String? requestId,
  }) async {
    final existing = routingSnapshot.policyGroups.firstWhere((g) => g.id == id);
    return (
      revision: routingSnapshot.revision + 1,
      group: existing,
      groups: routingSnapshot.policyGroups,
      live: null,
    );
  }

  @override
  Future<LivePolicyGroupsSnapshot> policyGroupStatus() async =>
      const LivePolicyGroupsSnapshot.inactive();

  @override
  Future<LivePolicyGroupsSnapshot> checkPolicyGroup(
    String id, {
    required String session,
    required int expectedRevision,
    required int expectedGroupGeneration,
  }) async => const LivePolicyGroupsSnapshot.inactive();

  @override
  Future<({String id, int revision, RoutingPolicy? policy})> routingPolicy(
    String id,
  ) async => (
    id: id,
    revision: routingSnapshot.revision,
    policy: routingSnapshot.profiles.firstWhere((p) => p.id == id).policy,
  );

  @override
  Future<Map<String, Object?>> validateRoutingPolicy(
    String id,
    RoutingPolicy policy,
  ) async => const {'valid': true};

  @override
  Future<Map<String, Object?>> updateRoutingPolicy(
    String id,
    RoutingPolicy policy, {
    int? expectedRevision,
  }) async {
    lastUpdatePolicyExpectedRevision = expectedRevision;
    if (expectedRevision != null &&
        expectedRevision != routingSnapshot.revision) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    updatePolicyCalls++;
    final nextRev = routingSnapshot.revision + 1;
    routingSnapshot = RoutingSnapshot(
      catalogVersion: 2,
      revision: nextRev,
      policyGroups: routingSnapshot.policyGroups,
      profiles: [
        for (final p in routingSnapshot.profiles)
          if (p.id == id)
            RoutingProfile(
              id: p.id,
              name: p.name,
              source: p.source,
              edited: p.edited,
              enabled: p.enabled,
              geofileStatus: p.geofileStatus,
              json: p.json,
              policy: policy,
            )
          else
            p,
      ],
      assignments: routingSnapshot.assignments,
    );
    return {'revision': nextRev};
  }

  @override
  Future<Map<String, Object?>> routingPolicyImpact(
    Map<String, Object?> mutation,
  ) async => noPolicyImpact ? {'revision': routingSnapshot.revision} : {
    'revision': routingSnapshot.revision,
    'requiresResolution': true,
    'affectedProfiles': [
      {
        'profileId': 'route-v2',
        'affectedRules': ['r-srv', 'ml-1'],
      },
    ],
    'affectedGroups': [
      {
        'groupId': 'g-secret-grp',
        'consequence': 'becomesEmptyBlocked',
      },
    ],
  };

  @override
  Future<Map<String, Object?>> routingPolicyBatchImpact(
    List<Map<String, Object?>> mutations,
  ) async {
    batchImpactMutations.add(mutations);
    return routingPolicyImpact(mutations.first);
  }

  @override
  Future<Map<String, Object?>> exportRoutingProfile(
    String id, {
    String mode = 'preview',
    String format = 'json',
    bool acceptLoss = false,
    bool allowManagedSnapshot = false,
  }) async {
    if (exportNonRepresentable) {
      return const {
        'policyVersion': 1,
        'mode': 'preview',
        'status': 'notRepresentable',
        'representable': false,
        'refusalCode': 'routing_export_not_representable',
        'loss': <String, Object?>{},
      };
    }
    const loss = {
      'hasLoss': true,
      'downgradedServerRules': 1,
      'downgradedGroupRules': 1,
      'downgradedUnavailableRules': 0,
      'downgradedManagedRules': 1,
      'snapshottedManagedSources': 1,
      'requiresLossConsent': true,
      'requiresManagedSnapshotConsent': true,
    };
    if (mode == 'preview') {
      return const {
        'policyVersion': 1,
        'mode': 'preview',
        'status': 'consentRequired',
        'representable': true,
        'loss': loss,
      };
    }
    if (!acceptLoss || !allowManagedSnapshot) {
      throw PlatformException(code: 'routing_export_not_representable');
    }
    return const {
      'policyVersion': 1,
      'mode': 'export',
      'status': 'exported',
      'representable': true,
      'loss': loss,
      'exported': {
        'format': 'json',
        'content': sanitizedExportJson,
      },
    };
  }

  @override
  Future<Map<String, Object?>> policyRepairState() async {
    onPolicyRepairStateRead?.call();
    return repairStatePayload ??
        {
          'revision': routingSnapshot.revision,
          'runningSnapshotDiverged': false,
          'pending': const <Object?>[],
          'items': const <Object?>[],
        };
  }

  @override
  Future<Map<String, Object?>> confirmRoutingTarget(
    List<Map<String, Object?>> confirmations, {
    int? expectedRevision,
  }) async => policyRepairState();

  @override
  Future<Map<String, Object?>> resetRoutingProfilePreview(String id) async => {
    'id': id,
    'hasPolicy': true,
    'removedCustomRuleCount': 2,
    'removedManagedBindingCount': 1,
  };

  @override
  Future<SubscriptionSnapshot> deleteNodeWithPolicy(
    String nodeId, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    deletedNodesWithPolicy.add((
      nodeId: nodeId,
      expectedRevision: expectedRevision,
      policyResolution: policyResolution,
    ));
    return snapshot;
  }

  @override
  Future<SubscriptionSnapshot> deleteNodesWithPolicy(
    List<String> nodeIds, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async => snapshot;

  @override
  Future<SubscriptionSnapshot> deleteSubscriptionWithPolicy(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) async {
    deletedSubscriptionsWithPolicy.add((
      id: id,
      expectedRevision: expectedRevision,
      policyResolution: policyResolution,
    ));
    return snapshot;
  }
}
