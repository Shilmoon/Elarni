import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/tunnel_channel.dart';

import 'support/routing_explain_fixture.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.elarni/tunnel');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final control = NativeTunnelControl();
  final calls = <MethodCall>[];
  Object? reply;
  setUp(() {
    calls.clear();
    reply = {
      'subscriptions': {'subscriptions': [], 'selectedNodeId': null},
    };
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return reply;
    });
  });
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  // Legacy Windows/Linux status words still normalize into the canonical wire vocabulary.
  test('desktop subscription states read in the interface vocabulary', () {
    String status(String status, [String? error]) => SubscriptionGroup.fromMap({
      'id': 'source',
      'name': 'Provider',
      'status': status,
      'refreshError': error,
    }).status;
    expect(status('needsApproval'), 'approval_required');
    expect(status('failed', 'fetch_failed'), 'refresh_failed');
    expect(status('failed', 'hwid_required'), 'device_required');
    expect(status('failed', 'hwid_limit'), 'device_limit');
    expect(status('pending'), 'pending');
    for (final same in canonicalDesktopSubscriptionStatuses) {
      expect(status(same), same);
    }
    expect(canonicalDesktopRoutingSource('provider'), 'subscription');
    expect(canonicalDesktopRoutingSource('local'), 'manual');
  });

  // 0.3.6 stored a headless client's null as is; every snapshot then failed.
  test('a stored non-text download option leaves the snapshot readable', () {
    final group = SubscriptionGroup.fromMap({
      'id': 'source',
      'name': 'Provider',
      'status': 'ready',
      'fetchOptions': {'connectAddress': null, 'userAgent': 'Fixture/1'},
    });
    expect(group.fetchOptions, {'userAgent': 'Fixture/1'});
  });

  test(
    'subscription interval defaults to four hours and round-trips through the channel',
    () async {
      expect(const TunnelSettings().subscriptionAutoUpdateHours, 4);
      expect(TunnelSettings.fromMap({}).subscriptionAutoUpdateHours, 4);
      final settings = const TunnelSettings().copyWith(
        subscriptionAutoUpdateHours: 12,
      );
      reply = settings.toMap();
      expect(
        (await control.updateTunnelSettings(
          settings,
        )).subscriptionAutoUpdateHours,
        12,
      );
      expect(
        (calls.single.arguments as Map)['subscriptionAutoUpdateHours'],
        12,
      );
      expect(
        TunnelSettings.fromMap(
          settings.toMap(),
        ).copyWith(muxEnabled: true).subscriptionAutoUpdateHours,
        12,
      );
    },
  );

  // Windows and Linux write the choice into the login entry; macOS ignores it.
  test('checkUpdate and discardUpdate forward update commands', () async {
    reply = {
      'version': '0.8.0',
      'url': 'https://mirror.example/elarni/',
      'newer': true,
      'newerThanHeld': true,
    };
    expect(
      await control.checkUpdate('https://mirror.example/feed.json'),
      reply,
    );
    await control.checkUpdate('https://mirror.example/feed.json', held: '');
    await control.checkUpdate(
      'https://mirror.example/feed.json',
      held: '0.7.0',
    );
    reply = const <String, Object?>{};
    await control.discardUpdate();
    expect(
      [for (final call in calls) call.method],
      ['checkUpdate', 'checkUpdate', 'checkUpdate', 'discardUpdate'],
    );
    expect(
      [for (final call in calls) call.arguments],
      [
        {'url': 'https://mirror.example/feed.json'},
        {'url': 'https://mirror.example/feed.json'},
        {'url': 'https://mirror.example/feed.json', 'held': '0.7.0'},
        <String, Object?>{},
      ],
    );
  });

  // Windows and Linux write the choice into the login entry; macOS ignores it.
  test('launch at login asks for a hidden start only when chosen', () async {
    reply = {'launchAtLoginStatus': 'enabled', 'launchHidden': true};
    expect(
      (await control.setLaunchAtLogin(true, hidden: true))['launchHidden'],
      isTrue,
    );
    await control.setLaunchAtLogin(true);
    await control.setLaunchAtLogin(false);
    expect(
      [for (final call in calls) call.method],
      [for (var i = 0; i < 3; i++) 'setLaunchAtLogin'],
    );
    expect(
      [for (final call in calls) call.arguments],
      [
        {'enabled': true, 'hidden': true},
        {'enabled': true, 'hidden': false},
        {'enabled': false, 'hidden': false},
      ],
    );
  });

  test('the TLS fingerprint defaults to the server\'s and round-trips', () {
    expect(TunnelSettings.fromMap({}).tlsFingerprint, 'server');
    final chosen = const TunnelSettings().copyWith(tlsFingerprint: 'firefox');
    expect(chosen.toMap()['tlsFingerprint'], 'firefox');
    expect(TunnelSettings.fromMap(chosen.toMap()).tlsFingerprint, 'firefox');
    expect(chosen.copyWith(muxEnabled: true).tlsFingerprint, 'firefox');
  });

  // macOS: the kill switch level is two stored fields written as one choice.
  test('the kill switch level reads, writes and round-trips both fields', () {
    expect(TunnelSettings.fromMap({}).protectOnFailure, isFalse);
    expect(TunnelSettings.fromMap({}).killSwitchLevel, KillSwitchLevel.off);
    for (final (level, includeAll, protect) in [
      (KillSwitchLevel.off, false, false),
      (KillSwitchLevel.standard, false, true),
      (KillSwitchLevel.strict, true, true),
    ]) {
      for (final from in KillSwitchLevel.values) {
        final chosen = const TunnelSettings()
            .withKillSwitchLevel(from)
            .withKillSwitchLevel(level);
        expect((chosen.includeAllNetworks, chosen.protectOnFailure), (
          includeAll,
          protect,
        ), reason: '$from -> $level');
        expect(chosen.killSwitchLevel, level);
        expect(chosen.toMap()['protectOnFailure'], protect);
        final read = TunnelSettings.fromMap(chosen.toMap());
        expect((read.includeAllNetworks, read.protectOnFailure), (
          includeAll,
          protect,
        ));
      }
    }
    // A record from before the levels, or one an older version saved, stays
    // Strict whatever protectOnFailure says.
    for (final protect in [null, false, true]) {
      expect(
        TunnelSettings.fromMap({
          'includeAllNetworks': true,
          'protectOnFailure': ?protect,
        }).killSwitchLevel,
        KillSwitchLevel.strict,
      );
    }
    expect(
      const TunnelSettings(
        protectOnFailure: true,
      ).copyWith(muxEnabled: true).killSwitchLevel,
      KillSwitchLevel.standard,
    );
  });

  test(
    'connection recording: the switch is off by default and round-trips',
    () {
      expect(TunnelSettings.fromMap({}).recordDiagnostics, isFalse);
      final on = const TunnelSettings().copyWith(recordDiagnostics: true);
      expect(on.toMap()['recordDiagnostics'], isTrue);
      // A build without the recorder drops the switch a recording build saved.
      expect(
        TunnelSettings.fromMap(on.toMap()).recordDiagnostics,
        recordingBuild,
      );
      expect(on.copyWith(muxEnabled: true).recordDiagnostics, isTrue);
    },
  );

  test(
    'connection link actions decode golden fixture replies and reject malformed replies',
    () {
      final fixture =
          jsonDecode(
                File(
                  'native/elarni-domain/tests/fixtures/link_actions.json',
                ).readAsStringSync(),
              )
              as Map<String, Object?>;
      final cases = fixture['cases']! as List<Object?>;
      expect(cases.length, greaterThanOrEqualTo(40));
      final seenActions = <ConnectionAction>{};
      var nonCommands = 0;
      for (final raw in cases) {
        final item = raw! as Map<String, Object?>;
        final name = item['name']! as String;
        expect(item['operation'], 'classifyLinkAction', reason: name);
        final response = Map<String, Object?>.from(item['response']! as Map);
        final decoded = ConnectionAction.decode(response);
        if (response['kind'] == 'action') {
          final expected = ConnectionAction.values.byName(
            response['action']! as String,
          );
          expect(decoded, expected, reason: name);
          seenActions.add(expected);
        } else {
          expect(response['kind'], 'nonCommand', reason: name);
          expect(decoded, isNull, reason: name);
          nonCommands++;
        }
      }
      expect(seenActions, ConnectionAction.values.toSet());
      expect(nonCommands, greaterThanOrEqualTo(15));

      for (final malformed in <Map<String, Object?>>[
        {},
        {'schemaVersion': 2, 'kind': 'action', 'action': 'connect'},
        {'schemaVersion': '1', 'kind': 'action', 'action': 'connect'},
        {'schemaVersion': 1.0, 'kind': 'action', 'action': 'connect'},
        {'schemaVersion': 1, 'kind': 'other', 'action': null},
        {'schemaVersion': 1, 'kind': 'action', 'action': null},
        {'schemaVersion': 1, 'kind': 'action', 'action': 'open'},
        {'schemaVersion': 1, 'kind': 'action', 'action': 'close'},
        {'schemaVersion': 1, 'kind': 'action', 'action': 'unknown'},
        {'schemaVersion': 1, 'kind': 'nonCommand', 'action': 'connect'},
      ]) {
        expect(
          () => ConnectionAction.decode(malformed),
          throwsFormatException,
          reason: '$malformed',
        );
      }
    },
  );

  test(
    'per-app settings preserve old catalogs and reject invalid selections',
    () {
      expect(TunnelSettings.fromMap({}).perAppMode, 'off');
      const selected = TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'proxyOnly',
        perAppProcesses: ['browser.exe', '/usr/bin/curl'],
      );
      final saved = TunnelSettings.fromMap(selected.toMap());
      expect(saved.perAppProcesses, selected.perAppProcesses);
      expect(saved.validPerApp, isTrue);
      expect(saved.copyWith(xrayTunEnabled: false).validPerApp, isFalse);
      expect(saved.copyWith(perAppProcesses: []).validPerApp, isFalse);
      expect(
        saved.copyWith(perAppProcesses: ['curl\nother']).validPerApp,
        isFalse,
      );
    },
  );

  test('per-app targets round trip and refuse what the core cannot honour', () {
    const settings = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: ['steam.exe', 'telegram.exe', 'game.exe', 'browser.exe'],
      perAppTargets: {
        'steam.exe': 'routing',
        'telegram.exe': 'node:nl-4',
        'game.exe': 'block',
        'browser.exe': 'proxy:socks5://127.0.0.1:1080',
      },
    );
    final saved = TunnelSettings.fromMap(settings.toMap());
    expect(saved.perAppTargets, settings.perAppTargets);
    expect(saved.validPerApp, isTrue);
    expect(TunnelSettings.fromMap({}).perAppTargets, isEmpty);
    for (final proxy in [
      'http://localhost:8080',
      'socks://[::1]:1080',
      'http://127.0.0.1:3128/',
    ]) {
      expect(
        TunnelSettings.perAppProxyError(proxy, settings),
        isNull,
        reason: proxy,
      );
    }
    for (final targets in [
      {'unlisted.exe': 'block'},
      {'game.exe': 'tor'},
      {'game.exe': 'node:'},
      {'game.exe': 'proxy:socks5://192.0.2.1:1080'},
      {'game.exe': 'proxy:socks5://user:pass@127.0.0.1:1080'},
      {'game.exe': 'proxy:ftp://127.0.0.1:21'},
      {'game.exe': 'proxy:socks5://127.0.0.1'},
      {'game.exe': 'proxy:socks5://127.0.0.1:1080/path'},
      // Elarni's own listener would loop.
      {'game.exe': 'proxy:socks5://127.0.0.1:10890'},
    ]) {
      expect(
        settings.copyWith(perAppTargets: targets).validPerApp,
        isFalse,
        reason: '$targets',
      );
    }
  });

  // The editor words the cause; the backend only asks whether the list is
  // valid, so validPerApp answers as it did for every input.
  test('a per-app list says why it is invalid, by its own ports', () {
    const listed = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: ['game.exe', 'browser.exe'],
    );
    final many = [for (var i = 0; i < 257; i++) 'app$i.exe'];
    const own = 'proxy:socks5://127.0.0.1:10890';
    for (final (settings, cause) in [
      (listed, null),
      (const TunnelSettings(), null),
      (const TunnelSettings(perAppProcesses: ['curl']), null),
      (listed.copyWith(perAppMode: 'all'), 'mode'),
      (listed.copyWith(xrayTunEnabled: false), 'mode'),
      (listed.copyWith(xrayTunEnabled: false, perAppProcesses: []), 'mode'),
      (listed.copyWith(perAppProcesses: []), 'empty'),
      (listed.copyWith(perAppProcesses: many.sublist(0, 256)), null),
      (listed.copyWith(perAppProcesses: many), 'count'),
      (listed.copyWith(perAppProcesses: ['game.exe', ' curl']), 'rule'),
      (listed.copyWith(perAppProcesses: ['children:']), 'rule'),
      (listed.copyWith(perAppMode: 'off', perAppProcesses: ['']), 'rule'),
      (listed.copyWith(perAppTargets: {'unlisted.exe': 'block'}), 'target'),
      (listed.copyWith(perAppTargets: {'game.exe': 'tor'}), 'target'),
      (listed.copyWith(perAppTargets: {'game.exe': 'node:'}), 'target'),
      (
        listed.copyWith(
          perAppTargets: {'game.exe': 'proxy:socks5://192.0.2.1:1080'},
        ),
        'target',
      ),
      (listed.copyWith(perAppTargets: {'game.exe': own}), 'ownPort'),
      // Its own port is said only when nothing else is wrong.
      (
        listed.copyWith(perAppTargets: {'game.exe': own, 'browser.exe': 'tor'}),
        'target',
      ),
      (
        listed.copyWith(perAppProcesses: many, perAppTargets: {many[0]: own}),
        'count',
      ),
    ]) {
      final reason =
          '${settings.perAppMode} ${settings.perAppProcesses.take(2)} '
          '${settings.perAppProcesses.length} ${settings.perAppTargets}';
      expect(settings.perAppError?.cause, cause, reason: reason);
      expect(settings.validPerApp, cause == null, reason: reason);
    }
    // The ports are the settings' own, not the default ones.
    final moved = listed.copyWith(
      socksPort: 2080,
      perAppTargets: {'game.exe': 'proxy:socks5://127.0.0.1:2080'},
    );
    expect(moved.perAppError, (cause: 'ownPort', rule: 'game.exe'));
    expect(moved.validPerApp, isFalse);
    final elsewhere = listed.copyWith(
      socksPort: 1080,
      perAppTargets: {'game.exe': own},
    );
    expect(elsewhere.perAppError, isNull);
    expect(elsewhere.validPerApp, isTrue);
    // The HTTP port is Elarni's own only while its HTTP listener is on.
    final http = listed.copyWith(
      httpPort: 3128,
      perAppTargets: {'browser.exe': 'proxy:http://127.0.0.1:3128'},
    );
    expect(http.perAppError, isNull);
    expect(http.validPerApp, isTrue);
    final listening = http.copyWith(httpInboundEnabled: true);
    expect(listening.perAppError, (cause: 'ownPort', rule: 'browser.exe'));
    expect(listening.validPerApp, isFalse);
  });

  test(
    'provider IP settings inherit by default and can return to inheritance',
    () {
      final legacy = TunnelSettings.fromMap({'preferredIP': 'ipv4'});
      expect(legacy.profilePreferredIP, 'inherit');
      expect(legacy.toMap()['profilePreferredIP'], isNull);
      final overridden = legacy.copyWith(profilePreferredIP: 'ipv6');
      expect(overridden.toMap()['profilePreferredIP'], 'ipv6');
      expect(
        overridden
            .copyWith(profilePreferredIP: 'inherit')
            .toMap()['profilePreferredIP'],
        isNull,
      );
      expect(overridden.preferredIP, 'ipv4');
    },
  );

  test(
    'desktop memory defaults to automatic and preserves explicit values',
    () {
      expect(const TunnelSettings().memoryLimitMB, 0);
      expect(TunnelSettings.fromMap({}).memoryLimitMB, 0);
      // macOS migrates its old values in native settings; Windows retains them.
      for (final limit in [0, 40, 45, 50, 64, 256, 4096]) {
        final value = const TunnelSettings().copyWith(memoryLimitMB: limit);
        expect(TunnelSettings.fromMap(value.toMap()).memoryLimitMB, limit);
      }
    },
  );

  test(
    'client import and format selection retain native request contracts',
    () async {
      await control.importClientProfiles(content: 'fixture-client-profile');
      await control.importClientProfiles(source: 'qrImage');
      await control.refreshSubscription(
        'group',
        challenge: 'approval',
        format: 'json',
      );
      expect(calls.map((call) => call.arguments), [
        {'source': 'text', 'content': 'fixture-client-profile'},
        {'source': 'qrImage'},
        {'id': 'group', 'challenge': 'approval', 'format': 'json'},
      ]);
    },
  );

  test(
    'node selection decodes state and selection from the native snapshot',
    () async {
      reply = {
        'state': 'connected',
        'subscriptions': {'selectedNodeId': 'node', 'subscriptions': []},
      };
      final result = await control.selectNode('node');
      expect(calls.single.method, 'selectNode');
      expect(calls.single.arguments, {'id': 'node'});
      expect(result.state, 'connected');
      expect(result.subscriptions.selectedNodeId, 'node');
    },
  );

  test(
    'settings preserve routes and runtime flags without sending credential state',
    () async {
      const settings = TunnelSettings(
        allowLAN: true,
        inboundAuthEnabled: true,
        inboundCredentialsConfigured: true,
        preferredIP: 'automatic',
        includedRoutes: ['192.0.2.0/24', '2001:db8::/32'],
        excludedRoutes: ['203.0.113.1/32'],
      );
      reply = settings.toMap();
      final result = await control.updateTunnelSettings(settings);
      final sent = calls.single.arguments as Map;
      expect(calls.single.method, 'updateTunnelSettings');
      expect(sent['includedRoutes'], ['192.0.2.0/24', '2001:db8::/32']);
      expect(sent['excludedRoutes'], ['203.0.113.1/32']);
      expect(sent['allowLAN'], isTrue);
      expect(sent['inboundAuthEnabled'], isTrue);
      expect(sent.containsKey('inboundCredentialsConfigured'), isFalse);
      expect(result.preferredIP, 'automatic');
    },
  );

  test(
    'invalid ping options are rejected before invoking native code',
    () async {
      for (final value in [
        (protocol: 'invalid', timeout: 7, url: 'https://example.com'),
        (protocol: 'proxy', timeout: 4, url: 'https://example.com'),
        (protocol: 'proxy', timeout: 16, url: 'https://example.com'),
        (protocol: 'proxy', timeout: 7, url: 'https://user:pass@example.com'),
        (protocol: 'proxy', timeout: 7, url: ''),
        (protocol: 'activeProxy', timeout: 7, url: ''),
      ]) {
        await expectLater(
          control.pingNode(
            'node',
            protocol: value.protocol,
            method: 'GET',
            mode: 'default',
            timeout: value.timeout,
            url: value.url,
          ),
          throwsFormatException,
        );
      }
      expect(calls, isEmpty);
    },
  );

  test('TCP and ICMP ping need no test URL', () async {
    reply = {'nodeId': 'node', 'status': 'ok', 'latencyMs': 3, 'timestamp': 1};
    for (final protocol in ['tcp', 'icmp']) {
      // The settings hide the URL for these protocols, so it can be empty.
      final result = await control.pingNode(
        'node',
        protocol: protocol,
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: '',
      );
      expect(result.latencyMs, 3);
    }
    expect(calls.map((call) => (call.arguments as Map)['protocol']), [
      'tcp',
      'icmp',
    ]);
  });

  test(
    'ping forwards response expectations and decodes numeric timestamps',
    () async {
      reply = {
        'nodeId': 'node',
        'status': 'ok',
        'latencyMs': 12,
        'timestamp': 1000,
      };
      final result = await control.pingNode(
        'node',
        protocol: 'activeProxy',
        method: 'HEAD',
        mode: 'double',
        timeout: 15,
        url: 'https://example.com/probe',
        expectedStatus: 200,
        expectedBody: 'fixture',
      );
      expect(calls.single.arguments, {
        'nodeId': 'node',
        'protocol': 'activeProxy',
        'method': 'HEAD',
        'mode': 'double',
        'timeout': 15,
        'url': 'https://example.com/probe',
        'expectedStatus': 200,
        'expectedBody': 'fixture',
      });
      expect(result.latencyMs, 12);
      expect(result.timestamp, 1000.0);
    },
  );

  test('a warning carries the destinations its approval covers', () async {
    reply = {
      'subscriptions': {'subscriptions': []},
      'warning': {
        'subscriptionId': 'group',
        'challenge': 'token',
        'riskCodes': ['private_target'],
        'destinations': ['http://192.168.1.50:8080'],
      },
    };
    final result = await control.addSubscription('http://192.168.1.50:8080/s');
    expect(result.warning!.destinations, ['http://192.168.1.50:8080']);
    // A platform that names none still asks for the approval.
    ((reply! as Map)['warning'] as Map).remove('destinations');
    final bare = await control.addSubscription('http://192.168.1.50:8080/s');
    expect(bare.warning!.destinations, isEmpty);
  });

  test(
    'unknown or empty warning risks fail instead of bypassing approval',
    () async {
      for (final risks in [
        <String>[],
        ['unknown-risk'],
      ]) {
        reply = {
          'subscriptions': {'subscriptions': []},
          'warning': {
            'subscriptionId': 'group',
            'challenge': 'token',
            'riskCodes': risks,
          },
        };
        await expectLater(
          control.addSubscription('https://example.com/feed'),
          throwsFormatException,
        );
      }
    },
  );

  test(
    'native failures keep their error codes and null state replies fail closed',
    () async {
      messenger.setMockMethodCallHandler(
        channel,
        (_) async =>
            throw PlatformException(code: 'node_switch_failed_restored'),
      );
      await expectLater(
        control.selectNode('node'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'node_switch_failed_restored',
          ),
        ),
      );
      messenger.setMockMethodCallHandler(channel, (_) async => null);
      expect(await control.connect(), 'failed');
    },
  );

  test(
    'SubscriptionNode serverRouting requires explicit true instead of inferring from xrayProfile format',
    () {
      final plainLink = SubscriptionNode.fromMap({
        'id': 'n1',
        'name': 'VLESS',
        'protocol': 'VLESS',
        'transport': 'tcp',
        'security': 'tls',
        'selected': true,
        'format': 'xrayProfile',
      });
      expect(plainLink.serverRouting, isFalse);

      final providerRouted = SubscriptionNode.fromMap({
        'id': 'n2',
        'name': 'Full config',
        'protocol': 'Xray profile',
        'transport': 'tcp',
        'security': 'tls',
        'selected': true,
        'format': 'xrayProfile',
        'serverRouting': true,
      });
      expect(providerRouted.serverRouting, isTrue);
    },
  );

  test('routing explain RPCs serialize payloads and decode replies verbatim', () async {
    final fixture = RoutingExplainFixture.shared;
    Map<String, Object?> responseOf(String name) =>
        fixture.cases.singleWhere((c) => c.name == name).response;
    // StandardMethodCodec returns nested maps as Map<Object?, Object?>.
    Object? codecize(Object? value) => switch (value) {
      final Map map => <Object?, Object?>{for (final e in map.entries) e.key: codecize(e.value)},
      final List list => [for (final item in list) codecize(item)],
      _ => value,
    };
    const files = GeoFilePaths(sites: '/tmp/geosite.dat', networks: '/tmp/geoip.dat');
    const wireFiles = {'sites': '/tmp/geosite.dat', 'networks': '/tmp/geoip.dat'};

    reply = codecize(responseOf('overview: roscom with lists'));
    final overview = await control.routingOverview(
      profile: '{"Name":"Test"}', files: files, serverCarriesUdp: false,
    );
    expect(calls.last.method, 'routingOverview');
    expect(calls.last.arguments, {'profile': '{"Name":"Test"}', 'files': wireFiles, 'serverCarriesUdp': false});
    expect(overview.groups.length, 3);
    expect(overview.groups[1].rules.first.plain, isTrue);

    reply = codecize(responseOf('check: roscom address inside vpn hits network list'));
    final checked = await control.routingCheck(
      profile: '{"Name":"Test"}', files: files, target: '77.88.8.8',
      routes: const NetworkRoutes(included: ['0.0.0.0/0', '::/0'], excluded: ['192.168.0.0/16'], includeAll: true),
    );
    expect(calls.last.method, 'routingCheck');
    expect(calls.last.arguments, {
      'profile': '{"Name":"Test"}', 'files': wireFiles, 'target': '77.88.8.8',
      'routes': {'included': ['0.0.0.0/0', '::/0'], 'excluded': ['192.168.0.0/16'], 'includeAll': true},
    });
    expect(checked.target, const CheckTarget.address('77.88.8.8'));
    expect(checked.hit, (action: RuleAction.direct, rule: 'geoip:direct'));

    reply = codecize(responseOf('check: no profile defaults to proxy'));
    await control.routingCheck(target: '203.0.113.9');
    expect(calls.last.arguments, {'files': const <String, Object?>{}, 'target': '203.0.113.9'});

    reply = codecize(responseOf('lists: read site and network files'));
    final lists = await control.routingLists(files);
    expect(calls.last.method, 'routingLists');
    expect(calls.last.arguments, {'files': wireFiles});
    expect(lists.sites, isNotEmpty);
    expect(lists.networks, isNotEmpty);

    reply = codecize(responseOf('entries: site list filtered by attribute'));
    final entries = await control.routingEntries(files, 'geosite:google@cn', limit: 10);
    expect(calls.last.method, 'routingEntries');
    expect(calls.last.arguments, {'files': wireFiles, 'rule': 'geosite:google@cn', 'limit': 10});
    expect(entries!.examples, ['google.cn', 'gstatic.cn']);

    reply = codecize(responseOf('describe: ext-ip network file'));
    final meaning = await control.routingDescribe('ext-ip:custom.dat:ru', files);
    expect(calls.last.method, 'routingDescribe');
    expect(calls.last.arguments, {'rule': 'ext-ip:custom.dat:ru', 'files': wireFiles});
    expect(meaning, const RuleMeaning(form: RuleMeaningForm.extFile, file: 'custom.dat', kind: ListKind.networks));

    reply = codecize(routingPresetsFixture);
    final presets = await control.routingPresets();
    expect(calls.last.method, 'routingPresets');
    expect(calls.last.arguments, const <String, Object?>{});
    expect(presets, RoutingPresetsData.fromMap(routingPresetsFixture));
    expect(presets.russianSites, hasLength(38));
    expect(presets.customDnsFields, hasLength(10));
  });

  test('routing explain errors map not_a_list_rule to null and propagate others', () async {
    messenger.setMockMethodCallHandler(
      channel,
      (call) async => throw PlatformException(
        code: switch (call.method) {
          'routingEntries' => 'not_a_list_rule',
          'routingOverview' => 'invalid_routing',
          _ => 'native_unavailable',
        },
      ),
    );
    expect(await control.routingEntries(GeoFilePaths.none, 'domain:ru'), isNull);
    await expectLater(
      control.routingOverview(profile: '{bad'),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_routing')),
    );
    await expectLater(
      control.routingDescribe('domain:ru'),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
    );
    await expectLater(
      control.routingPresets(),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
    );
  });

  test('RoutingPresetsData.fromMap rejects unsupported schemaVersion and malformed replies', () async {
    final valid = Map<String, Object?>.from(routingPresetsFixture);
    final presets = Map<String, Object?>.from(valid['presets']! as Map);
    final defaults = Map<String, Object?>.from(valid['defaults']! as Map);
    for (final bad in <Map<String, Object?>>[
      {...valid, 'schemaVersion': 2},
      {...valid, 'schemaVersion': '1'},
      {...valid}..remove('presets'),
      {...valid, 'presets': {'russianSites': const <String>[]}},
      {...valid, 'presets': {'russianSites': ['domain:ru', '']}},
      {...valid, 'presets': {'russianSites': [123]}},
      {...valid}..remove('defaults'),
      {...valid, 'defaults': {...defaults}..remove('profile')},
      {...valid, 'defaults': {...defaults}..remove('customDns')},
      {...valid, 'defaults': {...defaults, 'customDnsFields': const <String>[]}},
      {...valid, 'defaults': {...defaults, 'customDnsFields': ['FakeDNS', '']}},
      {...valid, 'defaults': {...defaults, 'profile': 'not-a-map'}},
      {...valid, 'defaults': {...defaults, 'customDns': 42}},
    ]) {
      expect(() => RoutingPresetsData.fromMap(bad), throwsFormatException, reason: '$bad');
    }
    reply = {'schemaVersion': 2, 'presets': presets, 'defaults': defaults};
    await expectLater(control.routingPresets(), throwsFormatException);
  });

  test('canonicalJsonEncode and SubscriptionSnapshot.signature ignore map key order', () {
    final first = <String, Object?>{
      'selectedNodeId': 'n1',
      'subscriptions': [
        <Object?, Object?>{
          'status': 'ready',
          'name': 'Provider',
          'id': 'sub-1',
          'metadata': <Object?, Object?>{'upload': 10, 'download': 20},
          'nodes': [
            <Object?, Object?>{
              'selected': true,
              'id': 'n1',
              'name': 'Frankfurt',
              'protocol': 'VLESS',
              'transport': 'tcp',
              'security': 'tls',
            },
          ],
        },
      ],
    };
    final reordered = <String, Object?>{
      'subscriptions': [
        <Object?, Object?>{
          'nodes': [
            <Object?, Object?>{
              'transport': 'tcp',
              'security': 'tls',
              'protocol': 'VLESS',
              'name': 'Frankfurt',
              'id': 'n1',
              'selected': true,
            },
          ],
          'metadata': <Object?, Object?>{'download': 20, 'upload': 10},
          'id': 'sub-1',
          'name': 'Provider',
          'status': 'ready',
        },
      ],
      'selectedNodeId': 'n1',
    };
    final changed = <String, Object?>{
      ...reordered,
      'selectedNodeId': 'n2',
    };

    expect(canonicalJsonEncode(first), canonicalJsonEncode(reordered));
    expect(canonicalJsonEncode(first), isNot(canonicalJsonEncode(changed)));

    final a = SubscriptionSnapshot.fromMap(first);
    final b = SubscriptionSnapshot.fromMap(reordered);
    final c = SubscriptionSnapshot.fromMap(changed);
    expect(a.signature, isNotNull);
    expect(a.signature, b.signature);
    expect(a.signature, isNot(c.signature));

    expect(
      () => canonicalJsonEncode(<Object?, Object?>{1: 'non-string-key'}),
      throwsA(isA<JsonUnsupportedObjectError>()),
    );
  });

  // directSources decodes strictly: the domain's order kept, an unknown source
  // left out, and another schema or an unknown certainty is not known (null).
  test('directSources answers decode strictly', () {
    expect(
      decodeDirectSources({
        'schemaVersion': 1,
        'sources': [
          {'id': 'perApp', 'certainty': 'certain'},
          {'id': 'later', 'certainty': 'certain'},
          {'id': 'dns', 'certainty': 'possible'},
        ],
      }),
      const [
        DirectSource(DirectSourceId.perApp, DirectCertainty.certain),
        DirectSource(DirectSourceId.dns, DirectCertainty.possible),
      ],
    );
    expect(decodeDirectSources({'schemaVersion': 1, 'sources': []}), isEmpty);
    expect(decodeDirectSources({'schemaVersion': 2, 'sources': []}), isNull);
    expect(
      decodeDirectSources({
        'schemaVersion': 1,
        'sources': [
          {'id': 'rules', 'certainty': 'likely'},
        ],
      }),
      isNull,
    );
    // An unknown certainty is not known on a source this version leaves out, too.
    expect(
      decodeDirectSources({
        'schemaVersion': 1,
        'sources': [
          {'id': 'later', 'certainty': 'likely'},
        ],
      }),
      isNull,
    );
    expect(decodeDirectSources(const <String, Object?>{}), isNull);
  });

  // Only the Mac asks its channel; Windows and Linux do not offer the answer.
  test('directSources asks the channel on macOS only', () async {
    reply = {
      'schemaVersion': 1,
      'sources': [
        {'id': 'rules', 'certainty': 'certain'},
      ],
    };
    expect(await NativeTunnelControl(macOS: true).directSources(), const [
      DirectSource(DirectSourceId.rules, DirectCertainty.certain),
    ]);
    expect(calls.single.method, 'directSources');
    reply = null;
    expect(await NativeTunnelControl(macOS: true).directSources(), isNull);
    calls.clear();
    expect(await NativeTunnelControl(macOS: false).directSources(), isNull);
    expect(calls, isEmpty);
  });

  test('dnsDraft and dnsCompose serialize payloads, decode nested replies, and reject malformed responses', () async {
    Object? codecize(Object? value) => switch (value) {
      final Map map => <Object?, Object?>{for (final e in map.entries) e.key: codecize(e.value)},
      final List list => [for (final item in list) codecize(item)],
      _ => value,
    };
    final dnsFixture = DnsDomainReplay.load(const ['native/elarni-domain/tests/fixtures/dns_domain_ops.json']);
    Map<String, Object?> responseOf(String name) =>
        dnsFixture.cases.singleWhere((c) => c.name == name).response;

    reply = codecize(responseOf('draft: legacy aliases and hosts'));
    final draft = await control.dnsDraft(
      profile: {'RemoteDNSType': 'DoH', 'RemoteDNSIp': '192.0.2.9'},
      managedListIds: const ['a'],
    );
    expect(calls.last.method, 'dnsDraft');
    expect(calls.last.arguments, {
      'profile': {'RemoteDNSType': 'DoH', 'RemoteDNSIp': '192.0.2.9'},
      'managedListIds': ['a'],
    });
    expect(draft.rows.length, 2);
    expect(draft.hosts.map((h) => h.host), ['a.lan', 'z.lan']);
    expect(draft.fakeDns, isTrue);

    reply = codecize(responseOf('compose: upgrade v1 with list owner fallback'));
    const input = DnsComposeInput(
      original: {'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1'},
      rows: [DnsDraftRow(id: 'r0', type: 'DoU', ip: '1.1.1.1')],
      system: ['*.internal.lan'],
      hosts: [DnsHostRow(host: '*.internal.lan', address: '192.0.2.11')],
      fakeDns: false,
      managedListIds: ['a'],
      previewPatch: true,
      deduplicateSystem: true,
    );
    final composed = await control.dnsCompose(input);
    expect(calls.last.method, 'dnsCompose');
    expect(calls.last.arguments, input.toMap());
    expect(composed.ok, isTrue);
    expect(composed.set['DnsLookups'], isA<Map<String, Object?>>());
    expect(composed.remove, contains('FakeDns'));

    // Malformed replies throw FormatException.
    for (final bad in [
      {'schemaVersion': 2, 'rows': [], 'placedRows': [], 'hosts': [], 'importedHosts': [], 'fakeDns': false, 'domesticDomainsAbsent': false, 'unsupported': false},
      {'schemaVersion': 1, 'rows': 'not-a-list'},
      null,
    ]) {
      reply = bad;
      await expectLater(control.dnsDraft(profile: const {}), throwsFormatException);
    }
    for (final bad in [
      {'schemaVersion': 2, 'ok': true, 'issues': [], 'placedRows': [], 'set': {}, 'remove': []},
      {'schemaVersion': 1, 'ok': 'yes', 'issues': [], 'placedRows': [], 'set': {}, 'remove': []},
      {'schemaVersion': 1, 'ok': true, 'issues': [], 'placedRows': [], 'set': {1: 'non-string'}, 'remove': []},
      null,
    ]) {
      reply = bad;
      await expectLater(control.dnsCompose(input), throwsFormatException);
    }

    // Channel errors propagate cleanly.
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => throw PlatformException(code: 'native_unavailable'),
    );
    await expectLater(
      control.dnsDraft(profile: const {}),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
    );
    await expectLater(
      control.dnsCompose(input),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
    );
  });

  group('live policyGroups strict decoding and controls', () {
    Map<String, Object?> validLiveSnapshot() => {
      'active': true,
      'session': 'sess-1',
      'revision': 5,
      'policySequence': 12,
      'groups': [
        {
          'id': 'g-media',
          'slot': 0,
          'generation': 3,
          'strategy': 'select',
          'state': 'ready',
          'active': 1,
          'activeMemberId': 'm2',
          'members': [
            {'id': 'm1', 'slot': 0, 'state': 'available'},
            {'id': 'm2', 'slot': 1, 'state': 'active', 'latencyMs': 38, 'sampleAgeMs': 1200},
          ],
        },
        {
          'id': 'g-auto',
          'slot': 1,
          'generation': 2,
          'strategy': 'url-test',
          'state': 'blocked',
          'reason': 'no_available_member',
          'members': [
            {'id': 'm3', 'slot': 0, 'state': 'unavailable', 'reason': 'probe_failed'},
          ],
        },
      ],
    };

    test('decodes valid active and inactive snapshots and fails closed to unknown on inconsistencies', () {
      final active = LivePolicyGroupsSnapshot.decode(validLiveSnapshot());
      expect(active.isFresh, isTrue);
      expect(active.session, 'sess-1');
      expect(active.revision, 5);
      expect(active.policySequence, 12);
      expect(active.groupById('g-media')?.activeMember?.id, 'm2');
      expect(active.groupById('g-auto')?.state, 'blocked');
      expect(active.toRuntimeExplainSnapshot()?.groups, hasLength(2));

      final stale = active.markStale();
      expect(stale.isStale, isTrue);
      expect(stale.toRuntimeExplainSnapshot(), isNull);

      final inactive = LivePolicyGroupsSnapshot.decode({'active': false, 'groups': const []});
      expect(inactive.isInactive, isTrue);
      expect(inactive.toRuntimeExplainSnapshot(), isNull);

      // Unknown / malformed / inconsistent inputs must ALWAYS fail closed to unknown.
      final badPayloads = <Object?>[
        null,
        'not-a-map',
        {...validLiveSnapshot(), 'version': 2},
        {...validLiveSnapshot(), 'schemaVersion': 2},
        {...validLiveSnapshot(), 'policyVersion': 2},
        {...validLiveSnapshot(), 'session': ''},
        {...validLiveSnapshot(), 'session': 'bad\nsession'},
        {...validLiveSnapshot(), 'revision': -1},
        {...validLiveSnapshot(), 'policySequence': -1},
        // Out-of-bounds group slot
        {
          ...validLiveSnapshot(),
          'groups': [
            {
              'id': 'g-media',
              'slot': 5,
              'generation': 1,
              'strategy': 'select',
              'state': 'ready',
              'active': 0,
              'members': [{'id': 'm1', 'slot': 0, 'state': 'active'}],
            },
          ],
        },
        // Out-of-bounds member slot
        {
          ...validLiveSnapshot(),
          'groups': [
            {
              'id': 'g-media',
              'slot': 0,
              'generation': 1,
              'strategy': 'select',
              'state': 'ready',
              'active': 0,
              'members': [{'id': 'm1', 'slot': 2, 'state': 'active'}],
            },
          ],
        },
        // ready group whose active member has state != 'active'
        {
          ...validLiveSnapshot(),
          'groups': [
            {
              'id': 'g-media',
              'slot': 0,
              'generation': 1,
              'strategy': 'select',
              'state': 'ready',
              'active': 0,
              'members': [{'id': 'm1', 'slot': 0, 'state': 'available'}],
            },
          ],
        },
        // degraded group missing active slot
        {
          ...validLiveSnapshot(),
          'groups': [
            {
              'id': 'g-media',
              'slot': 0,
              'generation': 1,
              'strategy': 'fallback',
              'state': 'degraded',
              'members': [{'id': 'm1', 'slot': 0, 'state': 'active'}],
            },
          ],
        },
        // blocked group with active member fabricated
        {
          ...validLiveSnapshot(),
          'groups': [
            {
              'id': 'g-media',
              'slot': 0,
              'generation': 1,
              'strategy': 'select',
              'state': 'blocked',
              'active': 0,
              'members': [{'id': 'm1', 'slot': 0, 'state': 'active'}],
            },
          ],
        },
        // activeMemberId disagrees with member at active slot
        {
          ...validLiveSnapshot(),
          'groups': [
            {
              'id': 'g-media',
              'slot': 0,
              'generation': 1,
              'strategy': 'select',
              'state': 'ready',
              'active': 0,
              'activeMemberId': 'm2',
              'members': [{'id': 'm1', 'slot': 0, 'state': 'active'}],
            },
          ],
        },
      ];
      for (final bad in badPayloads) {
        final decoded = LivePolicyGroupsSnapshot.decode(bad);
        expect(decoded.isUnknown, isTrue, reason: '$bad');
        expect(decoded.groups, isEmpty);
        expect(decoded.toRuntimeExplainSnapshot(), isNull);
      }
    });

    test('selectPolicyMember and checkPolicyGroup forward concurrency guards and never send url/target', () async {
      reply = {
        'revision': 6,
        'group': {
          'id': 'g-media',
          'name': 'Media',
          'strategy': 'select',
          'selectedMemberId': 'm2',
          'members': [
            {'id': 'm1', 'server': {'subscriptionId': 's1', 'nodeId': 'n1'}},
            {'id': 'm2', 'server': {'subscriptionId': 's1', 'nodeId': 'n2'}},
          ],
        },
        'groups': const [],
        'live': validLiveSnapshot(),
      };
      final selected = await control.selectPolicyMember(
        'g-media',
        'm2',
        expectedRevision: 6,
        expectedLiveRevision: 5,
        session: 'sess-1',
        expectedGroupGeneration: 3,
        requestId: 'req-42',
      );
      expect(calls.single.method, 'selectPolicyMember');
      expect(calls.single.arguments, {
        'id': 'g-media',
        'memberId': 'm2',
        'expectedRevision': 6,
        'expectedLiveRevision': 5,
        'session': 'sess-1',
        'expectedGroupGeneration': 3,
        'requestId': 'req-42',
      });
      expect(selected.live?.isFresh, isTrue);

      calls.clear();
      reply = validLiveSnapshot();
      final checked = await control.checkPolicyGroup(
        'g-auto',
        session: 'sess-1',
        expectedRevision: 5,
        expectedGroupGeneration: 2,
      );
      expect(checked.isFresh, isTrue);
      expect(calls.single.method, 'checkPolicyGroup');
      final checkArgs = Map<String, Object?>.from(calls.single.arguments! as Map);
      expect(checkArgs, {
        'id': 'g-auto',
        'session': 'sess-1',
        'expectedRevision': 5,
        'expectedGroupGeneration': 2,
      });
      expect(checkArgs.containsKey('url'), isFalse);
      expect(checkArgs.containsKey('target'), isFalse);

      await expectLater(
        control.checkPolicyGroup(
          'g-auto',
          session: '',
          expectedRevision: 5,
          expectedGroupGeneration: 2,
        ),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_invalid')),
      );
    });

    test('older native hosts returning MissingPluginException map cleanly to unsupported_operation', () async {
      messenger.setMockMethodCallHandler(channel, (call) async => throw MissingPluginException(call.method));
      for (final call in [
        () => control.policyGroupStatus(),
        () => control.checkPolicyGroup(
              'g-auto',
              session: 'sess-1',
              expectedRevision: 1,
              expectedGroupGeneration: 1,
            ),
        () => control.selectPolicyMember(
              'g-media',
              'm1',
              expectedRevision: 1,
              session: 'sess-1',
              expectedGroupGeneration: 1,
              requestId: 'req-1',
            ),
      ]) {
        await expectLater(
          call(),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'unsupported_operation')),
        );
      }
    });

    test('RecentConnection parses policy slots and PolicyRevisionLabelStore isolates revisions', () {
      final conn = RecentConnection.fromMap({
        'key': 1,
        'seq': 10,
        'time': 1700000000000,
        'network': 'tcp',
        'host': 'video.example',
        'port': 443,
        'outbound': 'elarni-policy-client',
        'kind': 'proxy',
        'ruleSet': 'primary',
        'policyRevision': 3,
        'policyGroupSlot': 0,
        'policyMemberSlot': 1,
        'policyRuleSlot': 2,
        'policyGroupGeneration': 4,
        'policyRouteGeneration': 1,
      })!;
      expect(conn.hasPolicyOwnership, isTrue);
      expect(conn.policyRevision, 3);
      expect(conn.policyGroupSlot, 0);
      expect(conn.policyMemberSlot, 1);

      final store = PolicyRevisionLabelStore();
      final rev3Groups = [
        PolicyGroup(
          id: 'g1',
          name: 'Original Media',
          strategy: 'select',
          selectedMemberId: 'm2',
          members: const [
            PolicyGroupMember(id: 'm1', server: ServerRef(subscriptionId: 's1', nodeId: 'n1')),
            PolicyGroupMember(id: 'm2', server: ServerRef(subscriptionId: 's1', nodeId: 'n2')),
          ],
        ),
      ];
      final liveRev3 = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': 'sess-3',
        'revision': 3,
        'policySequence': 1,
        'groups': [
          {
            'id': 'g1',
            'slot': 0,
            'generation': 1,
            'strategy': 'select',
            'state': 'ready',
            'active': 1,
            'activeMemberId': 'm2',
            'members': [
              {'id': 'm1', 'slot': 0, 'state': 'available'},
              {'id': 'm2', 'slot': 1, 'state': 'active'},
            ],
          },
        ],
      });
      store.captureFromSnapshot(
        revision: 3,
        catalogRevision: 3,
        groups: rev3Groups,
        serverLabelsByNodeId: const {'n1': 'DE-1', 'n2': 'NL-Original'},
        live: liveRev3,
      );
      // Later revision renames, reorders, and deletes original entries.
      final rev4Groups = [
        PolicyGroup(
          id: 'g1',
          name: 'Renamed Group',
          strategy: 'select',
          selectedMemberId: 'm1',
          members: const [
            PolicyGroupMember(id: 'm1', server: ServerRef(subscriptionId: 's1', nodeId: 'n1')),
          ],
        ),
      ];
      final liveRev4 = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': 'sess-4',
        'revision': 4,
        'policySequence': 2,
        'groups': [
          {
            'id': 'g1',
            'slot': 0,
            'generation': 1,
            'strategy': 'select',
            'state': 'ready',
            'active': 0,
            'activeMemberId': 'm1',
            'members': [
              {'id': 'm1', 'slot': 0, 'state': 'active'},
            ],
          },
        ],
      });
      store.captureFromSnapshot(
        revision: 4,
        catalogRevision: 4,
        groups: rev4Groups,
        serverLabelsByNodeId: const {'n1': 'DE-Renamed'},
        live: liveRev4,
      );

      // Historical row under rev 3 retains its original dispatch-time label.
      final resolved3 = store.resolve(conn);
      expect(resolved3?.groupName, 'Original Media');
      expect(resolved3?.memberName, 'NL-Original');

      // Row from an uncaptured revision NEVER falls back to rev 4 (catalog.revision).
      final unknownRevConn = RecentConnection.fromMap({
        'key': 2,
        'seq': 11,
        'time': 1700000001000,
        'network': 'tcp',
        'host': 'old.example',
        'port': 443,
        'outbound': 'elarni-policy-client',
        'kind': 'proxy',
        'policyRevision': 1,
        'policyGroupSlot': 0,
        'policyMemberSlot': 0,
      })!;
      expect(store.resolve(unknownRevConn), isNull);
    });

    test('PolicyRevisionLabelStore never guesses catalog order for [unused, used] slots and isolates pending renames', () {
      const catalogGroups = [
        PolicyGroup(
          id: 'g-unused',
          name: 'Unused Group',
          strategy: 'select',
          selectedMemberId: 'm-unused',
          members: [
            PolicyGroupMember(id: 'm-unused', server: ServerRef(subscriptionId: 's1', nodeId: 'n-unused')),
          ],
        ),
        PolicyGroup(
          id: 'g-used',
          name: 'Used Group',
          strategy: 'select',
          selectedMemberId: 'm-used',
          members: [
            PolicyGroupMember(id: 'm-used', server: ServerRef(subscriptionId: 's1', nodeId: 'n-used')),
          ],
        ),
      ];
      final slot0Conn = RecentConnection.fromMap({
        'key': 10,
        'seq': 1,
        'time': 1700000002000,
        'network': 'tcp',
        'host': 'used.example',
        'port': 443,
        'outbound': 'elarni-policy-client',
        'kind': 'proxy',
        'policyRevision': 5,
        'policyGroupSlot': 0,
        'policyMemberSlot': 0,
      })!;

      final store = PolicyRevisionLabelStore();
      // Before live status arrives (inactive/unknown/stale), capture must refuse
      // to guess slot 0 = Unused Group from catalog order.
      for (final unauthoritative in [
        const LivePolicyGroupsSnapshot.inactive(),
        const LivePolicyGroupsSnapshot.unknown('pending'),
      ]) {
        store.captureFromSnapshot(
          revision: 5,
          catalogRevision: 5,
          groups: catalogGroups,
          serverLabelsByNodeId: const {'n-unused': 'Unused-Node', 'n-used': 'Used-Node'},
          live: unauthoritative,
        );
      }
      expect(store.resolve(slot0Conn), isNull);

      // Authoritative live snapshot arrives with runtime slot 0 = g-used.
      final freshLive = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': 'sess-5',
        'revision': 5,
        'policySequence': 1,
        'groups': [
          {
            'id': 'g-used',
            'slot': 0,
            'generation': 1,
            'strategy': 'select',
            'state': 'ready',
            'active': 0,
            'activeMemberId': 'm-used',
            'members': [
              {'id': 'm-used', 'slot': 0, 'state': 'active'},
            ],
          },
        ],
      });
      // Stale snapshot is also rejected.
      store.captureFromSnapshot(
        revision: 5,
        catalogRevision: 5,
        groups: catalogGroups,
        serverLabelsByNodeId: const {'n-unused': 'Unused-Node', 'n-used': 'Used-Node'},
        live: freshLive.markStale(),
      );
      expect(store.resolve(slot0Conn), isNull);

      // Pending rename (catalogRevision 6 != live revision 5) is NEVER attributed to rev 5.
      final pendingStore = PolicyRevisionLabelStore();
      pendingStore.captureFromSnapshot(
        revision: 5,
        catalogRevision: 6,
        groups: const [
          PolicyGroup(
            id: 'g-used',
            name: 'Pending Renamed Group',
            strategy: 'select',
            selectedMemberId: 'm-used',
            members: [
              PolicyGroupMember(id: 'm-used', server: ServerRef(subscriptionId: 's1', nodeId: 'n-used')),
            ],
          ),
        ],
        serverLabelsByNodeId: const {'n-used': 'Pending-Renamed-Node'},
        live: freshLive,
      );
      expect(pendingStore.resolve(slot0Conn), isNull);

      // Matching authoritative live snapshot (rev 5 == catalogRev 5) binds slot 0 strictly to Used Group.
      store.captureFromSnapshot(
        revision: 5,
        catalogRevision: 5,
        groups: catalogGroups,
        serverLabelsByNodeId: const {'n-unused': 'Unused-Node', 'n-used': 'Used-Node'},
        live: freshLive,
        ruleGroupSlots: const {2: 0},
      );
      final resolved = store.resolve(slot0Conn);
      expect(resolved?.groupName, 'Used Group');
      expect(resolved?.memberName, 'Used-Node');

      // Rule-slot-only ownership resolves through PolicyRuleManifest {slot, group}.
      final ruleOnlyConn = RecentConnection.fromMap({
        'key': 11,
        'seq': 2,
        'time': 1700000003000,
        'network': 'tcp',
        'host': 'rule.example',
        'port': 443,
        'outbound': 'elarni-policy-client',
        'kind': 'proxy',
        'policyRevision': 5,
        'policyRuleSlot': 2,
        'policyMemberSlot': 0,
      })!;
      final ruleResolved = store.resolve(ruleOnlyConn);
      expect(ruleResolved?.groupName, 'Used Group');
      expect(ruleResolved?.memberName, 'Used-Node');
    });
  });
}
