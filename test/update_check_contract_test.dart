import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:elarni/update_check.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

Map<String, Object?> _loadSharedFixture() =>
    jsonDecode(
          File(
            'native/elarni-domain/tests/fixtures/update_and_url_checks.json',
          ).readAsStringSync(),
        )
        as Map<String, Object?>;

String _resolveCaseUrl(Map<String, Object?> tc) {
  final spec = tc['urlSpec'] as Map<String, Object?>?;
  if (spec != null) {
    return '${spec['prefix']}${List.filled(spec['count']! as int, spec['repeat']).join()}';
  }
  return tc['url']! as String;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const desktopChannel = DesktopIntegration.channel;

  group('shared update policy & URL validation corpus', () {
    final fixture = _loadSharedFixture();
    final policy = fixture['policy']! as Map<String, Object?>;

    test('policy constants match DesktopIntegration cadence', () {
      expect(
        DesktopIntegration.updateCheckInterval.inSeconds,
        policy['checkIntervalSeconds'],
      );
      expect(
        DesktopIntegration.updateRetryInterval.inSeconds,
        policy['retryIntervalSeconds'],
      );
      expect(
        DesktopIntegration.updateDownloadRetryInterval.inSeconds,
        policy['downloadRetrySeconds'],
      );
    });

    test(
      'urlCases replay against isHttpsURL, readUpdateReply, openUpdateLink and DesktopCatalog.safeURL',
      () async {
        final opened = <String>[];
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          catalogIO: (_, _) async => throw PlatformException(code: 'storage_busy'),
          platformIO: (method, payload) async {
            if (method == 'openURL') opened.add(payload['url']! as String);
            return {};
          },
        );
        addTearDown(proxy.dispose);

        final cases = (fixture['urlCases']! as List).cast<Map<String, Object?>>();
        expect(cases, isNotEmpty);
        for (final tc in cases) {
          final name = tc['name']! as String;
          final url = _resolveCaseUrl(tc);
          final wantFeed = tc['updateFeed']! as bool;
          final wantDownload = tc['updateDownload']! as bool;
          final wantOpenUpdate = tc['browserOpenUpdate']! as bool;

          expect(isHttpsURL(url), wantFeed, reason: 'isHttpsURL [$name]');

          final pageReply = readUpdateReply({
            'version': '0.8.0',
            'url': url,
            'newer': true,
          });
          expect(
            pageReply != null,
            wantFeed,
            reason: 'readUpdateReply pageURL [$name]',
          );

          final assetReply = readUpdateReply({
            'version': '0.8.0',
            'url': 'https://mirror.example/elarni/',
            'newer': true,
            'assets': [
              {'name': 'Elarni-0.8.0.pkg', 'url': url},
            ],
          });
          expect(assetReply, isNotNull);
          expect(
            assetReply!.assets.length == 1,
            wantDownload,
            reason: 'readUpdateReply assetURL [$name]',
          );

          opened.clear();
          if (wantOpenUpdate) {
            await proxy.control.openUpdateLink(url);
            expect(opened, [url], reason: 'openUpdateLink [$name]');
          } else {
            await expectLater(
              proxy.control.openUpdateLink(url),
              throwsA(
                isA<PlatformException>().having(
                  (e) => e.code,
                  'code',
                  'invalid_url',
                ),
              ),
              reason: 'openUpdateLink reject [$name]',
            );
            expect(opened, isEmpty, reason: 'openUpdateLink did not open [$name]');
          }

          if (tc.containsKey('browserOpenProvider')) {
            expect(
              DesktopCatalog.safeURL(url, display: true) != null,
              tc['browserOpenProvider'],
              reason: 'DesktopCatalog.safeURL(display: true) [$name]',
            );
          }
        }

        // Exercise DesktopProxy.openTelegramProxy production path on browserOpenTelegram cases.
        for (final tc in cases.where(
          (item) => (item['url'] as String? ?? '').startsWith('tg://'),
        )) {
          final name = tc['name']! as String;
          final url = _resolveCaseUrl(tc);
          final wantTelegram = tc['browserOpenTelegram']! as bool;
          final openedTg = <String>[];
          final tgCatalog = DesktopCatalog.empty()
            ..['subscriptions'] = [
              {
                'id': 'sub-tg',
                'name': 'Local',
                'nodes': [
                  {
                    'id': 'tg-1',
                    'name': 'TG',
                    'format': 'telegram',
                    'config': {'url': url},
                  },
                ],
                'hiddenNodes': <Object?>[],
              },
            ];
          final tgProxy = DesktopProxy(
            corePath: 'unused-core',
            domainPath: 'unused-domain',
            catalogIO: (method, _) async => switch (method) {
              'loadCatalog' => {
                'revision': 'r1',
                'catalog': {'version': 1, 'committed': tgCatalog},
              },
              _ => {'revision': 'r1'},
            },
            startProcess: (_) async => _ContractCore((method, payload) {
              if (method == 'importClientProfiles') {
                final text = payload['text']! as String;
                return {
                  'success': true,
                  'data': {
                    'profiles': text.startsWith('tg://proxy?')
                        ? [
                            {'format': 'telegram', 'url': text},
                          ]
                        : <Object?>[],
                  },
                };
              }
              return {'success': true, 'data': <String, Object?>{}};
            }),
            platformIO: (method, payload) async {
              if (method == 'openURL') openedTg.add(payload['url']! as String);
              return {};
            },
          );
          addTearDown(tgProxy.dispose);
          if (wantTelegram) {
            await tgProxy.control.openTelegramProxy('tg-1');
            expect(openedTg, [url], reason: 'openTelegramProxy [$name]');
          } else {
            await expectLater(
              tgProxy.control.openTelegramProxy('tg-1'),
              throwsA(
                isA<PlatformException>().having(
                  (e) => e.code,
                  'code',
                  anyOf('invalid_url', 'storage_corrupt'),
                ),
              ),
              reason: 'openTelegramProxy reject [$name]',
            );
            expect(openedTg, isEmpty, reason: 'openTelegramProxy did not open [$name]');
          }
        }
      },
    );

    test(
      'native Windows and Linux C++ openURL guards match shared fixture browserOpenUpdateNative',
      () async {
        final cases =
            (fixture['urlCases']! as List).cast<Map<String, Object?>>();
        final nativeCases = cases
            .where((tc) => tc.containsKey('browserOpenUpdateNative'))
            .toList();
        expect(nativeCases, isNotEmpty);

        final tmp = Directory.systemTemp.createTempSync('elarni-open-url-guard-');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final repoRoot = Directory.current.path.replaceAll('\\', '/');
        final harness = File('${tmp.path}/check_guards.cc');
        harness.writeAsStringSync('''
#include <iostream>
#include <string>
#include "windows/runner/open_url_guard.h"
#include "linux/runner/open_url_guard.h"

namespace {
int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

std::string decodeHex(const std::string& hex) {
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = hexVal(hex[i]);
    int lo = hexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) break;
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}
}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\\r') line.pop_back();
    const std::string url = decodeHex(line);
    std::cout << (elarni::IsValidWindowsOpenURL(url) ? '1' : '0')
              << (desktop_host_valid_open_url(url) ? '1' : '0') << '\\n';
  }
  return 0;
}
''');
        late final String binary;
        if (Platform.isWindows) {
          final cmakeLists = File('${tmp.path}/CMakeLists.txt');
          cmakeLists.writeAsStringSync('''
cmake_minimum_required(VERSION 3.14)
project(check_guards LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_executable(check_guards check_guards.cc)
target_include_directories(check_guards PRIVATE "$repoRoot")
''');
          final buildDir = '${tmp.path}/build';
          final configure = await Process.run('cmake', [
            '-S',
            tmp.path,
            '-B',
            buildDir,
          ]);
          expect(
            configure.exitCode,
            0,
            reason: 'cmake configure failed: ${configure.stderr}\n${configure.stdout}',
          );
          final build = await Process.run('cmake', [
            '--build',
            buildDir,
            '--config',
            'Release',
          ]);
          expect(
            build.exitCode,
            0,
            reason: 'cmake build failed: ${build.stderr}\n${build.stdout}',
          );
          final releaseExe = File('$buildDir/Release/check_guards.exe');
          binary = releaseExe.existsSync()
              ? releaseExe.path
              : '$buildDir/check_guards.exe';
        } else {
          final compiler = Platform.isMacOS ? 'clang++' : 'g++';
          binary = '${tmp.path}/check_guards';
          final build = await Process.run(compiler, [
            '-std=c++14',
            '-Wall',
            '-Wextra',
            '-Werror',
            '-I',
            repoRoot,
            harness.path,
            '-o',
            binary,
          ]);
          expect(build.exitCode, 0, reason: 'compile failed: ${build.stderr}');
        }

        final probeUrls = <(String, String, bool, bool)>[
          for (final tc in nativeCases)
            (
              tc['name']! as String,
              _resolveCaseUrl(tc),
              tc['browserOpenUpdateNative']! as bool,
              tc['browserOpenUpdateNative']! as bool,
            ),
          (
            'lowercase https accepted by both native guards',
            'https://mirror.example/feed.json',
            true,
            true,
          ),
          (
            'telegram proxy accepted by both native guards',
            'tg://proxy?server=198.51.100.1&port=443&secret=dd00000000000000000000000000000000',
            true,
            true,
          ),
          (
            'non-proxy telegram rejected by both native guards',
            'tg://resolve?domain=elarni',
            false,
            false,
          ),
        ];

        final proc = await Process.start(binary, const []);
        for (final (_, url, _, _) in probeUrls) {
          final bytes = utf8.encode(url);
          final hex = StringBuffer();
          for (final b in bytes) {
            hex.write(b.toRadixString(16).padLeft(2, '0'));
          }
          proc.stdin.writeln(hex.toString());
        }
        await proc.stdin.close();
        final out = const LineSplitter()
            .convert(await proc.stdout.transform(utf8.decoder).join())
            .where((line) => line.isNotEmpty)
            .toList();
        expect(await proc.exitCode, 0);
        expect(out.length, probeUrls.length);
        for (var i = 0; i < probeUrls.length; i++) {
          final (name, _, wantWin, wantLinux) = probeUrls[i];
          expect(
            out[i],
            '${wantWin ? '1' : '0'}${wantLinux ? '1' : '0'}',
            reason: 'Windows/Linux native openURL guard mismatch [$name]',
          );
        }
      },
    );

    test(
      'updateScheduleCases replay against DesktopIntegration timing, retries and failed versions',
      () async {
        final cases =
            (fixture['updateScheduleCases']! as List).cast<Map<String, Object?>>();
        expect(cases, isNotEmpty);
        final baseTime = DateTime.utc(2026, 12, 16);

        for (final tc in cases) {
          final name = tc['name']! as String;
          var stored = '{}';
          messenger.setMockMethodCallHandler(desktopChannel, (call) async {
            if (call.method == 'getPreferences') return stored;
            if (call.method == 'setPreferences') {
              stored = (call.arguments as Map)['json'] as String;
            }
            return null;
          });
          addTearDown(
            () => messenger.setMockMethodCallHandler(desktopChannel, null),
          );

          final failedVersion = tc['failedVersion'] as String?;
          final control = FakeTunnelControl()
            ..updateStatusValue = {
              'kind': 'msi',
              'silent': false,
              if (failedVersion != null && failedVersion.isNotEmpty)
                'failed': failedVersion,
            };
          final desktop = DesktopIntegration()
            ..feedControl = control
            ..updateControl = control;
          try {
            await desktop.load();
            await desktop.update(autoUpdate: false);
            desktop.appVersion = '0.7.0';

            final steps = (tc['steps']! as List).cast<Map<String, Object?>>();
            for (var s = 0; s < steps.length; s++) {
              final step = steps[s];
              final feed = step['feed']! as String;
              final at = baseTime.add(
                Duration(seconds: step['atSeconds']! as int),
              );
              control.checkUpdateError = step['fail'] == true
                  ? PlatformException(code: 'fetch_failed')
                  : null;
              control.checkUpdateValue =
                  (step['reply'] as Map<String, Object?>?) ?? const {};

              if (feed != desktop.updateFeedURL) {
                // Simulate feed switch without triggering a wall-clock auto check:
                // update the persisted feed and re-check at the deterministic timestamp.
                desktop.updateFeedURL = feed;
                desktop.availableUpdate = null;
                desktop.updateChecked = null;
              }
              await desktop.checkForUpdate(now: at);

              expect(
                control.checkedFeeds.length,
                step['expectFetches'],
                reason: '$name step $s fetches',
              );
              expect(
                desktop.availableUpdate?.version,
                step['expectAvailable'],
                reason: '$name step $s available',
              );
              expect(
                desktop.updateInstallable,
                step['expectInstallable'],
                reason: '$name step $s installable',
              );
            }
          } finally {
            desktop.dispose();
          }
        }
      },
    );

    test(
      'held dismissed update stays held until feed reports newerThanHeld',
      () async {
        var stored = jsonEncode({
          'dismissedUpdate': '0.8.0',
          'autoUpdate': false,
        });
        messenger.setMockMethodCallHandler(desktopChannel, (call) async {
          if (call.method == 'getPreferences') return stored;
          if (call.method == 'setPreferences') {
            stored = (call.arguments as Map)['json'] as String;
          }
          return null;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(desktopChannel, null),
        );

        final control = FakeTunnelControl()
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': false,
            'ready': '0.8.0',
          }
          ..checkUpdateValue = {
            'version': '0.8.0',
            'url': 'https://mirror.example/0.8.0',
            'newer': true,
            'newerThanHeld': false,
            'assets': [
              {'name': 'Elarni-0.8.0.msi', 'url': 'https://mirror.example/a.msi'},
            ],
          };
        final desktop = DesktopIntegration()
          ..feedControl = control
          ..updateControl = control;
        addTearDown(desktop.dispose);
        await desktop.load();
        final t0 = DateTime.utc(2026, 12, 16);
        desktop.appVersion = '0.7.0';
        desktop.updateFeedURL = 'https://mirror.example/feed.json';
        await desktop.checkForUpdate(now: t0);
        expect(desktop.updateStage, UpdateStage.ready);
        expect(desktop.updateVersion, '0.8.0');

        control.checkUpdateValue = {
          'version': '0.8.1',
          'url': 'https://mirror.example/0.8.1',
          'newer': true,
          'newerThanHeld': true,
          'assets': [
            {'name': 'Elarni-0.8.1.msi', 'url': 'https://mirror.example/b.msi'},
          ],
        };
        await desktop.checkForUpdate(now: t0.add(const Duration(hours: 24)));
        expect(desktop.updateStage, UpdateStage.none);
        expect(desktop.updateVersion, isNull);
        expect(desktop.availableUpdate?.version, '0.8.1');
      },
    );
  });

  group('localized tray labels & expiry reminder plurals', () {
    test('setStatus sends localized stateLabel and tray labels in en and ru', () async {
      final sent = <Map<Object?, Object?>>[];
      messenger.setMockMethodCallHandler(desktopChannel, (call) async {
        if (call.method == 'getPreferences') return '{}';
        if (call.method == 'setStatus') {
          sent.add(call.arguments as Map<Object?, Object?>);
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(desktopChannel, null),
      );
      addTearDown(() => appLocale = const Locale('en'));

      final desktop = DesktopIntegration();
      addTearDown(desktop.dispose);
      await desktop.load();

      appLocale = const Locale('en');
      desktop.status(
        'connected, no traffic',
        canConnect: false,
        canDisconnect: true,
      );
      await Future<void>.delayed(Duration.zero);
      expect(sent.last, {
        'state': 'connected, no traffic',
        'icon': 'warning',
        'canConnect': false,
        'canDisconnect': true,
        'language': 'en',
        'stateLabel': 'connected, no traffic',
        'labels': {
          'open': 'Show Elarni',
          'connect': 'Connect',
          'disconnect': 'Disconnect',
          'quit': 'Quit Elarni',
        },
      });

      appLocale = const Locale('ru');
      desktop.status(
        'connected, transfers cut off',
        canConnect: false,
        canDisconnect: true,
      );
      await Future<void>.delayed(Duration.zero);
      expect(sent.last, {
        'state': 'connected, transfers cut off',
        'icon': 'warning',
        'canConnect': false,
        'canDisconnect': true,
        'language': 'ru',
        'stateLabel': 'подключено, передача обрывается',
        'labels': {
          'open': 'Показать Elarni',
          'connect': 'Подключить',
          'disconnect': 'Отключить',
          'quit': 'Выйти из Elarni',
        },
      });

      final enStrings = lookupAppLocalizations(const Locale('en'));
      final ruStrings = lookupAppLocalizations(const Locale('ru'));
      const expectedStates = {
        'disconnected': ('disconnected', 'отключено'),
        'preparing': ('preparing', 'подготовка'),
        'prepared': ('prepared', 'подготовлено'),
        'connecting': ('connecting', 'подключение'),
        'connected': ('connected', 'подключено'),
        'disconnecting': ('disconnecting', 'отключение'),
        'reasserting': ('reasserting', 'восстановление связи'),
        'reconnecting': ('reconnecting', 'переподключение'),
        'invalid': ('invalid', 'требуется настройка'),
        'failed': ('failed', 'ошибка подключения'),
        'connected, no traffic': (
          'connected, no traffic',
          'подключено, нет трафика',
        ),
        'connected, transfers cut off': (
          'connected, transfers cut off',
          'подключено, передача обрывается',
        ),
        'server not used': ('server not used', 'сервер не используется'),
      };
      for (final MapEntry(:key, :value) in expectedStates.entries) {
        expect(DesktopIntegration.trayStateLabelFor(key, enStrings), value.$1);
        expect(DesktopIntegration.trayStateLabelFor(key, ruStrings), value.$2);
      }
      expect(
        DesktopIntegration.trayStateLabelFor('unknown', ruStrings),
        'unknown',
      );
    });

    test(
      'showExpiryReminder sends localized title and ICU plural body for en and ru counts',
      () async {
        final reminders = <Map<Object?, Object?>>[];
        var stored = jsonEncode({'expiryReminders': true});
        messenger.setMockMethodCallHandler(desktopChannel, (call) async {
          if (call.method == 'getPreferences') return stored;
          if (call.method == 'setPreferences') {
            stored = (call.arguments as Map)['json'] as String;
          }
          if (call.method == 'showExpiryReminder') {
            reminders.add(call.arguments as Map<Object?, Object?>);
          }
          return null;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(desktopChannel, null),
        );
        addTearDown(() => appLocale = const Locale('en'));

        final now = DateTime.utc(2026, 12, 16);
        SubscriptionSnapshot expiring(int count, DateTime at) =>
            SubscriptionSnapshot(
              subscriptions: [
                for (var i = 0; i < count; i++)
                  SubscriptionGroup(
                    id: 'sub-$i',
                    name: 'Sub $i',
                    status: 'ready',
                    metadata: {
                      'expire':
                          at.add(const Duration(days: 1)).millisecondsSinceEpoch ~/
                          1000,
                    },
                    nodes: const [],
                  ),
              ],
            );

        final desktop = DesktopIntegration();
        addTearDown(desktop.dispose);
        await desktop.load();

        const counts = [1, 2, 5, 11, 21, 22, 25];
        var dayOffset = 0;
        for (final locale in const [Locale('en'), Locale('ru')]) {
          appLocale = locale;
          for (final count in counts) {
            final at = now.add(Duration(days: ++dayOffset));
            await desktop.remindExpiring(expiring(count, at), now: at);
            final sent = reminders.last;
            expect(sent['count'], count);
            if (locale.languageCode == 'en') {
              expect(sent['title'], 'Subscription expires soon');
              expect(
                sent['body'],
                count == 1
                    ? '1 subscription expires within three days. Open Elarni for details.'
                    : '$count subscriptions expire within three days. Open Elarni for details.',
              );
            } else {
              expect(sent['title'], 'Подписка скоро закончится');
              final expectedWord = switch (count) {
                1 || 21 => 'подписка заканчивается',
                2 || 22 => 'подписки заканчиваются',
                _ => 'подписок заканчиваются',
              };
              expect(
                sent['body'],
                '$count $expectedWord в ближайшие три дня. Откройте Elarni, чтобы узнать подробности.',
              );
            }
          }
        }
      },
    );
  });

  group('centralized channel selection, file-dialog cancellation & export limits', () {
    test('Windows/Linux channel selector preserves public channel names', () {
      expect(desktopPlatformChannelName(linux: true), 'com.elarni/linux');
      expect(desktopPlatformChannelName(linux: false), 'com.elarni/windows');
      expect(desktopPlatformChannel(linux: true).name, 'com.elarni/linux');
      expect(desktopPlatformChannel(linux: false).name, 'com.elarni/windows');
      expect(DesktopIntegration.channel.name, 'com.elarni/desktop');
    });

    test(
      'file-dialog cancellation (null/empty/cancelled) and export/import size limits',
      () async {
        final temporary = await Directory.systemTemp.createTemp(
          'elarni-dialog-contract-',
        );
        addTearDown(() => temporary.delete(recursive: true));

        final platformCalls = <String>[];
        var nextPickReply = <String, Object?>{};
        var throwCancelled = false;
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          catalogIO: (_, _) async => {
            'revision': 'r1',
            'catalog': {'version': 1, 'committed': DesktopCatalog.empty()},
          },
          platformIO: (method, _) async {
            platformCalls.add(method);
            if (throwCancelled) throw desktopError('cancelled');
            return nextPickReply;
          },
        );
        addTearDown(proxy.dispose);

        // saveFile cancellation via null path, empty path, or cancelled error returns false without throwing.
        for (final reply in [
          const <String, Object?>{},
          const <String, Object?>{'path': null},
          const <String, Object?>{'path': ''},
        ]) {
          throwCancelled = false;
          nextPickReply = reply;
          expect(
            await proxy.control.saveFile('text', Uint8List.fromList([65])),
            isFalse,
          );
        }
        throwCancelled = true;
        expect(
          await proxy.control.saveFile('json', Uint8List.fromList([123, 125])),
          isFalse,
        );
        throwCancelled = false;

        // Export size bounds are rejected before opening any OS file dialog.
        final callsBeforeLimits = platformCalls.length;
        for (final badBytes in [
          Uint8List(0),
          Uint8List(16 * 1024 * 1024 + 1),
        ]) {
          await expectLater(
            proxy.control.saveFile('png', badBytes),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'invalid_request',
              ),
            ),
          );
        }
        for (final badLogs in [
          '',
          'x' * (4 * 1024 * 1024 + 1),
          // 2.1M Cyrillic chars is < 4M UTF-16 code units but > 4 MiB UTF-8.
          'я' * (2 * 1024 * 1024 + 1),
        ]) {
          await expectLater(
            proxy.control.saveLogs(badLogs),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'invalid_settings',
              ),
            ),
          );
        }
        expect(platformCalls.length, callsBeforeLimits);

        // File import cancellation (null or empty path) throws cancelled and leaves catalog intact.
        for (final reply in [
          const <String, Object?>{},
          const <String, Object?>{'path': null},
          const <String, Object?>{'path': ''},
        ]) {
          nextPickReply = reply;
          await expectLater(
            proxy.control.importClientProfiles(source: 'file'),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'cancelled',
              ),
            ),
          );
        }
        expect((await proxy.control.subscriptions()).subscriptions, isEmpty);

        // Oversized import file (> 4 MiB) is refused with import_too_large.
        final oversized = File('${temporary.path}/too-big.txt');
        await oversized.writeAsBytes(Uint8List(4 * 1024 * 1024 + 1));
        nextPickReply = {'path': oversized.path};
        await expectLater(
          proxy.control.importClientProfiles(source: 'file'),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'import_too_large',
            ),
          ),
        );
      },
    );
  });
}

final class _ContractCore implements Process {
  _ContractCore(this._handle);
  final Map<String, Object?> Function(
    String method,
    Map<String, Object?> payload,
  )
  _handle;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  late final IOSink stdin = _ContractRequests((line) {
    final request = jsonDecode(line) as Map<String, Object?>;
    final reply = _handle(
      request['method']! as String,
      (request['payload'] as Map<Object?, Object?>? ?? const {})
          .cast<String, Object?>(),
    );
    _output.add(utf8.encode('${jsonEncode(reply)}\n'));
    kill();
  });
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
      unawaited(_output.close());
    }
    return true;
  }
}

final class _ContractRequests implements IOSink {
  _ContractRequests(this._line);
  final void Function(String) _line;
  @override
  void writeln([Object? object = '']) => _line('$object');
  @override
  Future<void> flush() async {}
  @override
  Future<void> close() async {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
