import 'dart:convert';

import 'package:elarni/connection_support.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/strings.dart' show appLocale;
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  tearDown(() => appLocale = const Locale('en'));

  // The English is what the desktop backend sent before it sent codes.
  const notices = {
    'links_failed': 'One or more client links could not be handled.',
    'link_failed': 'The client link could not be imported.',
    'no_selected_subscription':
        'Select a server first. This routing link turns its profile on for the selected server’s subscription.',
    'scheduled_refresh_failed':
        'A scheduled subscription or routing refresh failed.',
    'scheduled_refresh_needs_review':
        'A subscription was not updated because the network answered unexpectedly. Elarni tries again in two hours; open Subscriptions to review it now.',
    // A refresh took a per-app server; the running tunnel kept its settings.
    'per_app_target_missing':
        'A server that an app is routed through is gone from its subscription. The connection keeps the old settings; choose another server for that app in Per-app routing.',
    // A refresh took a per-app server while the tunnel was down.
    'per_app_target_gone':
        'A server that an app is routed through is gone from its subscription. Choose another server for that app in Per-app routing.',
    // A refresh chained a per-app server; the running tunnel kept its settings.
    'per_app_target_chained_kept':
        'A server that an app is routed through now connects through another server, so it cannot be an app\'s target. The connection keeps the old settings; choose another server for that app in Per-app routing.',
    // A refresh chained a per-app server while the tunnel was down.
    'per_app_target_chained':
        'A server that an app is routed through now connects through another server, so it cannot be an app\'s target. Choose another server for that app in Per-app routing.',
    // The tunnel started without a per-app server whose name did not resolve.
    'per_app_target_unresolved':
        'A server that an app is routed through could not be found by its address. That app has no network until you reconnect or choose another server for it in Per-app routing.',
    'managed_list_missing':
        'A domain list of the routing profile is not downloaded yet, so its rules do not apply. Elarni downloads it now that the connection is up.',
    'connection_stopped':
        'Connection stopped unexpectedly. Reconnect to retry.',
    'connection_stopped_blocked':
        'Connection stopped unexpectedly. The kill switch keeps traffic blocked until you reconnect. Disconnecting, quitting Elarni or Repair VPN setup lifts the block.',
    'connection_stopped_proxy_blocked':
        'Connection stopped unexpectedly. The kill switch keeps the system proxy on Elarni, so apps that follow it have no connection until you reconnect. Disconnect to lift the block.',
    'connection_stopped_repair':
        'Connection stopped unexpectedly. Reconnect to retry; if sites stay unreachable, use Repair VPN setup.',
    'vpn_dns_release_failed':
        'Disconnected, but Windows DNS could not be restored yet. If sites stay unreachable, use Repair VPN setup.',
    'system_proxy_restore_failed':
        'The system proxy setting could not be restored. Check it in your system network settings.',
    'system_proxy_not_set:10891':
        'The system proxy could not be set. Apps can still use the HTTP proxy at 127.0.0.1:10891.',
    'system_proxy_changed':
        'Another program changed the system proxy. Elarni set it again.',
    'system_proxy_taken':
        'Another program keeps changing the system proxy, so Elarni left it. Apps that follow the system proxy may not use the VPN. Use VPN mode, or stop the other program.',
    'other_vpn_blocked:Tailscale':
        'The kill switch blocks Tailscale: nothing gets through it while Elarni is connected. To use both, turn the kill switch off.',
    'other_vpn_full_tunnel:office':
        'office takes all traffic, and so does Elarni. Two VPNs cannot both do that: sites or the network of office may stop opening. Set office to carry only its own network, or disconnect one of the two.',
    'storage_unavailable':
        'Elarni could not read or save its data. Restart Elarni and check the free disk space.',
    'storage_busy':
        'Elarni’s data is in use by another copy of Elarni. Close the other copy or stop its background service. Elarni tries again by itself.',
    'storage_corrupt':
        'Elarni cannot read its saved data on this computer. Reset Elarni in Settings › Backup and repair, then restore a backup or add your subscriptions again.',
  };

  test('each backend notice code reads in the interface language', () {
    for (final MapEntry(:key, :value) in notices.entries) {
      appLocale = const Locale('en');
      expect(listenerNotice(key), value, reason: key);
      appLocale = const Locale('ru');
      final russian = listenerNotice(key);
      expect(russian.trim(), isNotEmpty, reason: key);
      expect(russian, isNot(value), reason: key);
      expect(russian, isNot(key), reason: key);
    }
    expect(
      listenerNotice('system_proxy_not_set:10891'),
      contains('127.0.0.1:10891'),
    );
    for (final (code, kept) in [
      ('per_app_target_chained:["C:/Apps/Telegram/telegram.exe","children:steam.exe"]', false),
      ('per_app_target_chained_kept:["C:/Apps/Telegram/telegram.exe","children:steam.exe"]', true),
    ]) {
      appLocale = const Locale('en');
      expect(listenerNotice(code), allOf(startsWith('telegram.exe, steam.exe in Per-app routing:'), kept ? contains('keeps the old settings') : isNot(contains('keeps the old settings'))));
      appLocale = const Locale('ru');
      expect(listenerNotice(code), allOf(startsWith('telegram.exe, steam.exe в «Маршрутизации приложений»:'), kept ? contains('прежними настройками') : isNot(contains('прежними настройками'))));
    }
    appLocale = const Locale('en');
    expect(listenerNotice('per_app_target_missing\nper_app_target_chained_kept:["b.exe"]'), allOf(contains('gone from its subscription'), contains('b.exe in Per-app routing:')));
    for (final bad in ['per_app_target_chained:', 'per_app_target_chained:[]', 'per_app_target_chained:bad']) expect(listenerNotice(bad), bad);
  });

  // macOS words its notices itself and sends them through the same listener.
  test('a notice that is no backend code is shown as it is', () {
    for (final value in [
      'One or more client links could not be handled. Check the link and connection status.',
      'The VPN extension that is running (1.0) is not this app’s (1.1). Delete other copies of Elarni, then disconnect and connect again.',
      'system_proxy_not_set:',
      'system_proxy_not_set:port',
      'other_vpn_blocked:',
      'other_vpn_full_tunnel:',
      'login_registration_failed',
    ]) {
      appLocale = const Locale('ru');
      expect(listenerNotice(value), value);
    }
  });

  // The backends name the rules whose server is gone; an older one names none.
  test('a per-app server that is gone names its apps when the rules are known', () {
    const remedy = 'Choose another target for it in Per-app routing.';
    final named = ConnectionIssue.from(
      PlatformException(
        code: 'per_app_target_missing',
        details: ['C:/Apps/Telegram/telegram.exe', 'children:steam.exe'],
      ),
    );
    expect(named.code, 'per_app_target_missing');
    expect(
      named.description,
      'telegram.exe, steam.exe in Per-app routing: the server no longer exists. '
      '$remedy',
    );
    for (final details in [null, <String>[], 'telegram.exe']) {
      final unnamed = ConnectionIssue.from(
        PlatformException(code: 'per_app_target_missing', details: details),
      );
      expect(unnamed.code, 'per_app_target_missing');
      expect(
        unnamed.description,
        'An app in Per-app routing uses a server that no longer exists. $remedy',
        reason: '$details',
      );
    }
    appLocale = const Locale('ru');
    final russian = ConnectionIssue.from(
      PlatformException(
        code: 'per_app_target_missing',
        details: ['C:/Apps/Telegram/telegram.exe'],
      ),
    ).description;
    expect(russian, startsWith('telegram.exe '));
    expect(russian, isNot(contains('Per-app routing')));
  });

  test('a failure code has its own text, or none for the caller to fill', () {
    expect(
      failureText('route_model_too_large'),
      'The routing profile is too large: its rules and lists exceed 8 MB. '
      'Remove some rules or managed lists, then connect again.',
    );
    expect(failureText('fetch_failed'), desktopError('fetch_failed').message);
    expect(failureText('dns_failed'), desktopError('dns_failed').message);
    // The generic connection text would misname a settings or download failure.
    for (final code in [
      'operation_failed',
      'login_registration_failed',
      'approval_required',
      'provider_unreachable',
    ])
      expect(failureText(code), isNull, reason: code);
    final english = {
      for (final code in [
        'route_model_too_large',
        'fetch_failed',
        'dns_failed',
      ])
        code: failureText(code),
    };
    appLocale = const Locale('ru');
    for (final MapEntry(:key, :value) in english.entries)
      expect(failureText(key), allOf(isNotNull, isNot(value)), reason: key);
  });

  // F-26: Windows had reserved the default ports for Hyper-V, WSL or Docker,
  // and the failure said neither which port nor where to change it.
  test('a local port failure names the port, why, and where to change it', () {
    PlatformException failure(Object? port, String? reason) =>
        PlatformException(
          code: 'listener_unavailable',
          message: reason,
          details: port,
        );
    // Windows refuses a reserved port and one another program holds for
    // itself alike, so the text names both.
    const reserved =
        'Windows refused local port 10890: it is in a reserved port range '
        '(Hyper-V, WSL and Docker reserve them) or another program holds it '
        'for itself. Choose another port in Settings › Connection, under '
        'Local proxy.';
    const named =
        'Port 10891 is occupied or unavailable. Close the program that uses '
        'it, or choose another port in Settings › Connection, under Local '
        'proxy.';
    const generic =
        'A local proxy port is occupied or unavailable. Close the conflicting '
        'app or change the listener port in Connection settings.';
    final issue = ConnectionIssue.from(failure(10890, 'reserved'));
    expect(issue.code, 'listener_unavailable');
    expect(issue.description, reserved);
    // macOS sends its own English text with the port.
    for (final reason in ['taken', 'unavailable', null, named])
      expect(
        ConnectionIssue.from(failure(10891, reason)).description,
        named,
        reason: reason,
      );
    // An older backend names no port.
    for (final reason in ['reserved', 'taken', null])
      expect(
        ConnectionIssue.from(failure(null, reason)).description,
        generic,
        reason: reason,
      );
    expect(
      ConnectionIssue.from(failure('10890', 'reserved')).description,
      generic,
    );

    appLocale = const Locale('ru');
    expect(
      ConnectionIssue.from(failure(10890, 'reserved')).description,
      'Windows не дала занять локальный порт 10890: он входит в '
      'зарезервированный диапазон (их резервируют Hyper-V, WSL и Docker) или '
      'его держит другая программа. Выберите другой порт в «Настройки › '
      'Подключение», в разделе «Локальный прокси».',
    );
    expect(
      ConnectionIssue.from(failure(10891, 'taken')).description,
      'Порт 10891 занят или недоступен. Закройте программу, которая его '
      'использует, или выберите другой порт в «Настройки › Подключение», в '
      'разделе «Локальный прокси».',
    );
    expect(
      ConnectionIssue.from(failure(null, 'reserved')).description,
      'Порт локального прокси занят или недоступен. Закройте мешающее '
      'приложение или смените порт в настройках подключения.',
    );
  });

  // A chained server as an app's target was called an unusable profile, which
  // sent the user to the server rather than to Per-app routing.
  test('a chained per-app target says what to change', () {
    const english =
        'An app in Per-app routing is routed through a server that connects '
        'through another server. Such a server cannot be an app\'s target. '
        'Choose another server for that app in Per-app routing.';
    const russian =
        'Приложение в «Маршрутизации приложений» направлено через сервер, '
        'который подключается через другой сервер. Такой сервер не может быть '
        'целью приложения. Выберите для этого приложения другой сервер в '
        '«Маршрутизации приложений».';
    final issue = ConnectionIssue.from(
      PlatformException(code: 'per_app_target_chained', message: 'native'),
    );
    expect(issue.code, 'per_app_target_chained');
    expect(issue.description, english);
    expect(failureText('per_app_target_chained'), english);
    appLocale = const Locale('ru');
    expect(failureText('per_app_target_chained'), russian);
  });

  // With several apps on different servers, "an app" left the user to open
  // every target to find the chained one.
  test('a chained per-app target names its apps when the rules are known', () {
    const remedy = 'Choose another server for that app in Per-app routing.';
    final named = ConnectionIssue.from(
      desktopError(
        'per_app_target_chained',
        missing: ['C:/Apps/Telegram/telegram.exe', 'children:steam.exe'],
      ),
    );
    expect(named.code, 'per_app_target_chained');
    expect(
      named.description,
      'telegram.exe, steam.exe in Per-app routing: the server connects '
      'through another server, so it cannot be an app\'s target. $remedy',
    );
    // macOS sends its rules the same way.
    expect(
      ConnectionIssue.from(
        PlatformException(
          code: 'per_app_target_chained',
          message: 'native',
          details: ['/Applications/Telegram.app/'],
        ),
      ).description,
      startsWith('Telegram in Per-app routing: '),
    );
    for (final details in [null, <String>[], 'telegram.exe']) {
      expect(
        ConnectionIssue.from(
          PlatformException(code: 'per_app_target_chained', details: details),
        ).description,
        startsWith('An app in Per-app routing is routed through a server'),
        reason: '$details',
      );
    }
    appLocale = const Locale('ru');
    final russian = ConnectionIssue.from(
      desktopError(
        'per_app_target_chained',
        missing: ['C:/Apps/Telegram/telegram.exe'],
      ),
    ).description;
    expect(russian, startsWith('telegram.exe '));
    expect(russian, isNot(contains('Per-app routing')));
  });

  // macOS refused a settings change while the tunnel starts as busy, whose
  // text says to wait: a start that keeps failing never ends.
  test('a settings change refused while connecting says how to make it', () {
    final issue = ConnectionIssue.from(
      PlatformException(code: 'settings_busy_connecting', message: 'native'),
    );
    expect(issue.code, 'settings_busy_connecting');
    expect(
      issue.description,
      'The connection is still starting, so its settings cannot change now. '
      'Wait until it connects, or disconnect first, then change the setting.',
    );
    expect(supportIssueCode('settings_busy_connecting'), issue.code);
    expect(supportIssueCodes, contains(issue.code));
    appLocale = const Locale('ru');
    final russian = ConnectionIssue.forCode('settings_busy_connecting');
    expect(russian.description, isNot(issue.description));
    expect(russian.remedy, contains('отключитесь'));
  });

  test('per_app_proxy_own_port formats conflicting apps and falls back when unnamed', () {
    final named = ConnectionIssue.from(
      desktopError('per_app_proxy_own_port', missing: ['C:/Apps/Telegram/telegram.exe', 'children:steam.exe']),
    );
    expect(named.code, 'per_app_proxy_own_port');
    expect(named.description, "telegram.exe, steam.exe: the proxy address is Elarni's own proxy port. Use the other app's port.");
    expect(supportIssueCode('per_app_proxy_own_port'), 'per_app_proxy_own_port');
    expect(supportIssueCodes, contains('per_app_proxy_own_port'));
    expect(
      ConnectionIssue.from(PlatformException(code: 'per_app_proxy_own_port')).description,
      "That is Elarni's own proxy port. Use the other app's port.",
    );
    appLocale = const Locale('ru');
    expect(
      ConnectionIssue.from(PlatformException(code: 'per_app_proxy_own_port', details: ['/Applications/Telegram.app/'])).description,
      startsWith('Telegram: адрес прокси'),
    );
  });

  group('policy error codes and redacted diagnostics/recordings', () {
    test('Plan 3.8 policy error codes localize in EN and RU and stay allowlisted', () {
      const codes = [
        'policy_invalid',
        'policy_reference_missing',
        'policy_identity_changed',
        'policy_target_chained',
        'policy_target_ambiguous',
        'policy_group_cycle',
        'policy_group_empty',
        'policy_group_in_use',
        'policy_member_unavailable',
        'policy_strategy_unsupported',
        'policy_budget_exceeded',
        'policy_assets_missing',
        'policy_dns_conflict',
        'policy_runtime_unsupported',
        'policy_revision_conflict',
        'policy_session_changed',
        'routing_export_not_representable',
      ];
      for (final code in codes) {
        expect(supportIssueCodes, contains(code), reason: code);
        expect(supportIssueCode(code), code, reason: code);
        appLocale = const Locale('en');
        final en = ConnectionIssue.forCode(code).description;
        expect(en, isNotEmpty, reason: code);
        expect(listenerNotice(code), en, reason: code);
        appLocale = const Locale('ru');
        final ru = ConnectionIssue.forCode(code).description;
        expect(ru, isNotEmpty, reason: code);
        expect(ru, isNot(en), reason: code);
      }
    });

    test('normal diagnostics and recording evidence strip credentials, URLs, labels, and forbidden target metadata', () async {
      const sentinels = [
        'SECRET_UUID_9911',
        'SECRET_PBK_VALUE',
        'https://user:pass@secret-provider.example.invalid/feed',
        'vless://SECRET_UUID_9911@203.0.113.77:443?pbk=SECRET_PBK_VALUE',
        'SECRET_GROUP_NAME',
        'SECRET_SERVER_LABEL',
        'secret.internal.corp',
        '203.0.113.77',
        'elarni-policy-client-deadbeef',
        'SECRET_SESSION_TOKEN',
      ];
      final diag = connectionDiagnostics(
        platform: 'windows',
        state: 'connected',
        provider: {
          'uptimeSeconds': 42,
          'rawUrl': sentinels[2],
          'secret': sentinels[0],
        },
        automation: {
          'enabled': true,
          'policy': 'orderedFallback',
          'status': 'healthy',
          'serverLabel': sentinels[5],
        },
        issueCodes: [
          'policy_member_unavailable',
          'vless://SECRET_UUID_9911@203.0.113.77:443?pbk=SECRET_PBK_VALUE',
        ],
        policy: {
          'snapshotState': 'active',
          'diverged': false,
          'groupCount': 1,
          'pendingRepairCount': 0,
          'session': sentinels[9],
          'groups': [
            {
              'id': 'g-secret',
              'name': sentinels[4],
              'strategy': 'select',
              'state': 'degraded',
              'reason': 'higher_priority_unavailable',
              'outboundTag': sentinels[8],
              'domain': sentinels[6],
              'url': sentinels[2],
              'members': [
                {
                  'id': 'm-secret',
                  'label': sentinels[5],
                  'state': 'active',
                  'uri': sentinels[3],
                  'address': sentinels[7],
                },
                {
                  'id': 'm-down',
                  'label': 'SECRET_BACKUP',
                  'state': 'unavailable',
                  'reason': sentinels[1],
                },
              ],
            },
          ],
        },
      );
      final encoded = jsonEncode(diag);
      for (final sentinel in sentinels) {
        expect(encoded, isNot(contains(sentinel)), reason: 'leaked $sentinel');
      }
      final policy = diag['policy']! as Map<String, Object?>;
      expect(policy['snapshotState'], 'active');
      expect(policy['groupCount'], 1);
      final group = (policy['groups']! as List).single as Map<String, Object?>;
      expect(group, {
        'strategy': 'select',
        'state': 'degraded',
        'memberCount': 2,
        'availableCount': 1,
        'reasonCode': 'higher_priority_unavailable',
      });
      // Arbitrary non-allowlisted reason codes are stripped (recording/normal parity).
      final arbitraryReason = redactedPolicyDiagnostics({
        'snapshotState': 'active',
        'groups': [
          {
            'strategy': 'fallback',
            'state': 'blocked',
            'reason': sentinels[3],
            'members': const [],
          },
        ],
      });
      expect(jsonEncode(arbitraryReason), isNot(contains(sentinels[0])));
      expect(
        ((arbitraryReason['groups']! as List).single as Map).containsKey('reasonCode'),
        isFalse,
      );

      // End-to-end DesktopProxy headless exportEvidence redaction check (normal + recording setting).
      var saveCount = 0;
      Map<String, Object?>? savedDoc;
      final proxy = DesktopProxy(
        corePath: 'unused',
        domainPath: 'unused',
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'catalog': savedDoc, 'revision': 'r$saveCount'};
          }
          if (method == 'saveCatalog') {
            savedDoc = Map<String, Object?>.from(payload['catalog']! as Map);
            return {'revision': 'r${++saveCount}'};
          }
          return const <String, Object?>{};
        },
      );
      addTearDown(proxy.dispose);
      final evidence = await proxy.request('exportEvidence', {
        'headless': true,
        'issueCodes': ['policy_revision_conflict', sentinels[3]],
      });
      final evidenceJson = jsonEncode(evidence);
      for (final sentinel in sentinels) {
        expect(evidenceJson, isNot(contains(sentinel)), reason: 'exportEvidence leaked $sentinel');
      }
      expect(evidence['endpoint'], '[REDACTED]');
      expect(evidence['recentIssues'], ['policy_revision_conflict', 'operation_failed']);

      // checkPolicyGroup strictly rejects caller-supplied url or target payloads.
      for (final forbidden in const ['url', 'target']) {
        await expectLater(
          proxy.request('checkPolicyGroup', {
            'id': 'g1',
            forbidden: 'https://probe.secret.invalid/test',
          }),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_invalid')),
        );
      }
    });
  });
}
