import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/system_proxy.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

// An OS setting that is either the user's own or a port Elarni pointed it at.
final class _FakeOS implements SystemProxy {
  ProxySettings current = {'user': 'pac'};
  final writes = <ProxySettings>[];
  var reads = 0, points = 0;
  Object? pointFailure;
  Object? readFailure;
  Object? writeFailure;

  @override
  Future<ProxySettings> read() async {
    reads++;
    if (readFailure case final failure?) throw failure;
    return {...current};
  }

  @override
  Future<void> point(int port, List<String> direct) async {
    points++;
    // A half-applied change, as when one gsettings call of several fails.
    current = {'port': port, if (direct.isNotEmpty) 'direct': direct};
    if (pointFailure case final failure?) throw failure;
  }

  @override
  Future<void> write(ProxySettings settings) async {
    if (writeFailure case final failure?) throw failure;
    writes.add(settings);
    current = {...settings};
  }

  @override
  bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;

  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      settings['port'] == port &&
      listEquals((settings['direct'] as List?) ?? const [], direct);
}

void main() {
  late Directory temporary;
  late File backup;
  late _FakeOS os;
  late SystemProxySession session;

  setUp(() async {
    temporary = await Directory.systemTemp.createTemp('elarni-system-proxy-');
    backup = File('${temporary.path}/state/Elarni/system-proxy.json');
    os = _FakeOS();
    session = SystemProxySession(os, backup);
  });

  tearDown(() => temporary.delete(recursive: true));

  test('the setting it replaces is saved before it changes', () async {
    expect(await session.sync(10891), isNull);
    expect(os.current, {'port': 10891});
    expect(jsonDecode(await backup.readAsString()), {
      'port': 10891,
      'previous': {'user': 'pac'},
    });
    expect(await session.sync(10891), isNull);
    expect(os.writes, isEmpty, reason: 'an unchanged port is left alone');

    expect(await session.sync(null), isNull);
    expect(os.current, {'user': 'pac'});
    expect(await backup.exists(), isFalse);
  });

  test('a new port replaces the old one and keeps the user setting', () async {
    await session.sync(10891);
    await session.sync(20891);
    expect(os.current, {'port': 20891});
    await session.sync(null);
    expect(os.current, {'user': 'pac'});
  });

  test('a setting the user changed meanwhile stays theirs', () async {
    await session.sync(10891);
    os.current = {'user': 'manual'};
    await session.sync(null);
    expect(os.current, {'user': 'manual'});
    expect(os.writes, isEmpty);
    expect(await backup.exists(), isFalse);
  });

  test('a run that crashed is undone at the next start', () async {
    await session.sync(10891);
    final next = SystemProxySession(os, backup);
    expect(await next.recover(), isNull);
    expect(os.current, {'user': 'pac'});
    expect(await backup.exists(), isFalse);
    expect(await next.recover(), isNull, reason: 'nothing left to restore');
    expect(os.writes, hasLength(1));
  });

  test('a backup that cannot be read is dropped at the next start', () async {
    for (final content in [
      '{"port":108',
      '',
      '[]',
      '{"port":"10891","previous":{"user":"pac"}}',
      '{"port":10891}',
      '{"port":10891,"previous":[]}',
      '\u00ff\u00fe',
    ]) {
      os.current = {'port': 10891};
      await backup.parent.create(recursive: true);
      await backup.writeAsBytes(latin1.encode(content));
      final next = SystemProxySession(os, backup);
      expect(
        await next.recover(),
        'system_proxy_restore_failed',
        reason: content,
      );
      expect(await backup.exists(), isFalse, reason: content);
      expect(await next.sync(20891), isNull, reason: content);
      expect(os.current, {'port': 20891}, reason: content);
      expect(await next.sync(null), isNull, reason: content);
    }
  });

  test('a failed apply is undone and not retried every second', () async {
    os.pointFailure = const OSError('gsettings failed');
    expect(await session.sync(10891), 'system_proxy_not_set:10891');
    expect(os.current, {'user': 'pac'});
    expect(await backup.exists(), isFalse);

    os.pointFailure = null;
    expect(await session.sync(10891), isNull);
    expect(os.current, {'user': 'pac'}, reason: 'the failed port waits');
    expect(await session.sync(null), isNull);
    expect(await session.sync(10891), isNull);
    expect(os.current, {'port': 10891}, reason: 'a new session tries again');
  });

  test(
    'a failed apply that could not be undone is undone at disconnect',
    () async {
      os.pointFailure = os.writeFailure = const OSError('gsettings failed');
      expect(await session.sync(10891), 'system_proxy_not_set:10891');
      expect(os.current, {'port': 10891}, reason: 'the undo failed too');
      expect(await backup.exists(), isTrue);

      os.pointFailure = os.writeFailure = null;
      expect(
        await session.sync(10891),
        isNull,
        reason: 'the failed port waits',
      );
      expect(await session.sync(null), isNull);
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);
    },
  );

  group('with a clock', () {
    var now = Duration.zero;
    setUp(() {
      now = Duration.zero;
      session = SystemProxySession(os, backup, clock: () => now);
    });

    test('a failed set is tried again after 30 seconds, quietly', () async {
      os.pointFailure = const OSError('gsettings failed');
      expect(await session.sync(10891), 'system_proxy_not_set:10891');
      expect(os.points, 1);

      // A failure that passed: the session need not wait for a reconnect.
      os.pointFailure = null;
      now = const Duration(seconds: 29);
      expect(await session.sync(10891), isNull);
      expect(os.points, 1, reason: 'not before 30 seconds');
      expect(os.current, {'user': 'pac'});
      now = const Duration(seconds: 30);
      expect(await session.sync(10891), isNull);
      expect(os.current, {'port': 10891});
      expect(jsonDecode(await backup.readAsString()), {
        'port': 10891,
        'previous': {'user': 'pac'},
      });
      now = const Duration(seconds: 31);
      expect(await session.sync(10891), isNull);
      expect(os.points, 2, reason: 'a set port is left alone');

      // A failure that lasts is reported once, and tried every 30 seconds.
      expect(await session.sync(null), isNull);
      os.pointFailure = const OSError('gsettings failed');
      expect(await session.sync(20891), 'system_proxy_not_set:20891');
      now = const Duration(seconds: 61);
      expect(await session.sync(20891), isNull, reason: 'reported once');
      expect(os.points, 4);
      now = const Duration(seconds: 90);
      expect(await session.sync(20891), isNull);
      expect(os.points, 4);
      expect(await session.sync(null), isNull);
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);
    });

    test('a failed restore is tried again after 30 seconds', () async {
      await session.sync(10891);
      os.readFailure = const OSError('gsettings failed');
      expect(await session.sync(null), 'system_proxy_restore_failed');
      os.readFailure = null;
      now = const Duration(seconds: 29);
      expect(await session.sync(null), isNull);
      expect(os.current, {'port': 10891});
      now = const Duration(seconds: 30);
      expect(await session.sync(null), isNull, reason: 'reported once');
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);
    });

    test(
      'explicit release bypasses the 30-second failure throttle immediately',
      () async {
        await session.sync(10891);
        os.readFailure = const OSError('gsettings failed');
        expect(await session.sync(null), 'system_proxy_restore_failed');
        os.readFailure = null;
        now = const Duration(seconds: 1);
        expect(await session.release(), isNull);
        expect(os.current, {'user': 'pac'});
        expect(await backup.exists(), isFalse);
      },
    );

    test(
      'a setting another program changed is read back every 30 seconds, set again and reported once',
      () async {
        await session.sync(10891);
        final reads = os.reads;
        os.current = {'other': 'vpn'};
        now = const Duration(seconds: 29);
        expect(await session.sync(10891), isNull);
        expect(os.reads, reads, reason: 'the 1 Hz sync does not read it');
        expect(os.current, {'other': 'vpn'});

        now = const Duration(seconds: 30);
        expect(await session.sync(10891), 'system_proxy_changed');
        expect(os.current, {'port': 10891});
        now = const Duration(seconds: 31);
        expect(await session.sync(10891), isNull);
        now = const Duration(seconds: 60);
        expect(await session.sync(10891), isNull, reason: 'it held');
        expect(os.reads, reads + 2);

        // The backup still holds the user's own setting, not the other one.
        expect(jsonDecode(await backup.readAsString()), {
          'port': 10891,
          'previous': {'user': 'pac'},
        });
        expect(await session.sync(null), isNull);
        expect(os.current, {'user': 'pac'});
        expect(await backup.exists(), isFalse);
      },
    );

    test(
      'a setting changed a third time is left to the other program',
      () async {
        await session.sync(10891);
        for (var change = 1; change <= 2; change++) {
          os.current = {'other': 'vpn'};
          now += const Duration(seconds: 30);
          expect(await session.sync(10891), 'system_proxy_changed');
          expect(os.current, {'port': 10891});
        }
        os.current = {'other': 'vpn'};
        now += const Duration(seconds: 30);
        expect(await session.sync(10891), 'system_proxy_taken');
        expect(os.current, {'other': 'vpn'});
        final reads = os.reads, points = os.points;
        now += const Duration(seconds: 60);
        expect(await session.sync(10891), isNull, reason: 'reported once');
        expect(os.current, {'other': 'vpn'});
        expect((os.reads, os.points), (reads, points));

        // A disconnect leaves it too, and the next session starts afresh.
        expect(await session.sync(null), isNull);
        expect(os.current, {'other': 'vpn'});
        expect(await backup.exists(), isFalse);
        expect(await session.sync(10891), isNull);
        expect(os.current, {'port': 10891});
        os.current = {'user': 'manual'};
        now += const Duration(seconds: 30);
        expect(await session.sync(10891), 'system_proxy_changed');
        expect(os.current, {'port': 10891});
      },
    );

    // X-09: a name of another VPN's network asked through the proxy is looked
    // up by Elarni's server, which does not know it.
    group('beside another VPN', () {
      var names = <String>[];
      Object? namesFailure;
      setUp(() {
        names = ['corp.internal'];
        namesFailure = null;
        session = SystemProxySession(
          os,
          backup,
          clock: () => now,
          direct: () async {
            if (namesFailure case final failure?) throw failure;
            return names;
          },
        );
      });

      test('the names of its network stay direct', () async {
        expect(await session.sync(10891), isNull);
        expect(os.current, {
          'port': 10891,
          'direct': ['corp.internal'],
        });
        now = const Duration(seconds: 30);
        expect(await session.sync(10891), isNull);
        expect(os.points, 1, reason: 'the same names are left alone');
      });

      test('a VPN that comes or goes later is followed quietly', () async {
        names = [];
        expect(await session.sync(10891), isNull);
        expect(os.current, {'port': 10891});
        // Any number of times: it is not another program's change.
        for (final (index, next) in [
          ['corp.internal'],
          ['corp.internal', 'tail.example'],
          <String>[],
          ['corp.internal'],
        ].indexed) {
          names = next;
          now = Duration(seconds: 29 + 30 * index);
          expect(await session.sync(10891), isNull);
          expect(os.points, 1 + index, reason: 'not before the check');
          now = Duration(seconds: 30 + 30 * index);
          expect(await session.sync(10891), isNull);
          expect(os.current, {
            'port': 10891,
            if (next.isNotEmpty) 'direct': next,
          });
        }
        // The user's own setting comes back as before.
        expect(await session.sync(null), isNull);
        expect(os.current, {'user': 'pac'});
      });

      test('names that cannot be read leave the setting as it is', () async {
        expect(await session.sync(10891), isNull);
        namesFailure = const OSError('core failed');
        now = const Duration(seconds: 30);
        expect(await session.sync(10891), isNull);
        expect(os.points, 1);
        expect(os.current, {
          'port': 10891,
          'direct': ['corp.internal'],
        });
        // Nor do they keep the proxy from being set.
        expect(await session.sync(null), isNull);
        expect(await session.sync(10891), isNull);
        expect(os.current, {'port': 10891});
      });

      test('another program\'s change is still set back, with the names of '
          'now', () async {
        expect(await session.sync(10891), isNull);
        os.current = {'other': 'vpn'};
        names = ['corp.internal', 'tail.example'];
        now = const Duration(seconds: 30);
        expect(await session.sync(10891), 'system_proxy_changed');
        expect(os.current, {
          'port': 10891,
          'direct': ['corp.internal', 'tail.example'],
        });
      });

      test('a failed update of the names is not another program\'s '
          'change', () async {
        expect(await session.sync(10891), isNull);
        names = [];
        os.pointFailure = const OSError('gsettings failed');
        now = const Duration(seconds: 30);
        expect(await session.sync(10891), 'system_proxy_not_set:10891');
        os.pointFailure = null;
        for (var check = 2; check <= 5; check++) {
          names = check.isEven ? ['corp.internal'] : [];
          os.pointFailure = const OSError('gsettings failed');
          now = Duration(seconds: 30 * check);
          expect(await session.sync(10891), isNull, reason: 'reported once');
        }
        os.pointFailure = null;
        names = ['corp.internal'];
        now = const Duration(seconds: 180);
        expect(await session.sync(10891), isNull);
        expect(os.current, {
          'port': 10891,
          'direct': ['corp.internal'],
        });
      });

      test('only host names are taken, in one order', () async {
        names = [
          'Tail.Example.',
          '.corp.internal',
          'corp.internal',
          "it's",
          'two words',
          '*.wild.example',
          '-dash.example',
          '',
          'xn--e1afmkfd.example',
        ];
        expect(await session.sync(10891), isNull);
        expect(os.current['direct'], [
          'corp.internal',
          'tail.example',
          'xn--e1afmkfd.example',
        ]);
        names = [for (var i = 10; i < 60; i++) 'net$i.example'];
        now = const Duration(seconds: 30);
        expect(await session.sync(10891), isNull);
        expect(os.current['direct'], [
          for (var i = 10; i < 26; i++) 'net$i.example',
        ]);
      });
    });

    test(
      'a setting that cannot be read back is read at the next check',
      () async {
        await session.sync(10891);
        os.readFailure = const OSError('gsettings failed');
        now = const Duration(seconds: 30);
        expect(await session.sync(10891), isNull);
        os.readFailure = null;
        os.current = {'other': 'vpn'};
        now = const Duration(seconds: 59);
        expect(await session.sync(10891), isNull);
        now = const Duration(seconds: 60);
        expect(await session.sync(10891), 'system_proxy_changed');
      },
    );
  });

  test('an unreadable setting keeps its backup for the next restore', () async {
    await session.sync(10891);
    os.readFailure = const OSError('gsettings failed');
    expect(await session.sync(null), 'system_proxy_restore_failed');
    expect(await backup.exists(), isTrue);

    os.readFailure = null;
    expect(await SystemProxySession(os, backup).recover(), isNull);
    expect(os.current, {'user': 'pac'});
  });

  test('a restore that keeps failing is reported once', () async {
    await backup.parent.create(recursive: true);
    await backup.writeAsString('not a backup');
    expect(await session.sync(10891), 'system_proxy_restore_failed');
    expect(await session.sync(10891), isNull, reason: 'the failed port waits');
    expect(os.current, {'user': 'pac'});

    await backup.delete();
    expect(await session.sync(null), isNull);
    expect(await session.sync(10891), isNull);
    expect(os.current, {'port': 10891}, reason: 'a new session tries again');
  });

  test('a restore that fails at disconnect is reported once', () async {
    await session.sync(10891);
    os.readFailure = const OSError('gsettings failed');
    expect(await session.sync(null), 'system_proxy_restore_failed');
    expect(await session.sync(null), isNull, reason: 'the next tick is quiet');
    expect(os.current, {'port': 10891});

    os.readFailure = null;
    expect(await session.sync(10891), isNull);
    expect(await session.sync(null), isNull);
    expect(os.current, {'user': 'pac'}, reason: 'the next session restores');
    expect(await backup.exists(), isFalse);
  });

  test('overlapping calls run in order', () async {
    final results = await Future.wait([
      session.sync(10891),
      session.sync(null),
      session.sync(20891),
    ]);
    expect(results, [null, null, null]);
    expect(os.current, {'port': 20891});
    expect((jsonDecode(await backup.readAsString()) as Map)['previous'], {
      'user': 'pac',
    });
  });

  group('Linux', () {
    late List<String> calls;
    late Map<String, String> gsettings, kioslaverc;

    Future<ProcessResult> run(String command, List<String> args) async {
      calls.add([command, ...args].join(' '));
      if (command == 'gsettings' && args.first == 'get')
        return ProcessResult(
          0,
          0,
          '${gsettings['${args[1]} ${args[2]}']}\n',
          '',
        );
      if (command == 'gsettings') gsettings['${args[1]} ${args[2]}'] = args[3];
      if (command.startsWith('kwriteconfig')) kioslaverc[args[5]] = args[6];
      if (command.startsWith('kreadconfig'))
        return ProcessResult(
          0,
          0,
          '${kioslaverc[args.last] ?? (args.last == 'ProxyType' ? '0' : '')}\n',
          '',
        );
      return ProcessResult(0, 0, '', '');
    }

    setUp(() {
      calls = [];
      kioslaverc = {};
      gsettings = {
        'org.gnome.system.proxy mode': "'auto'",
        'org.gnome.system.proxy ignore-hosts': "['localhost']",
        for (final kind in ['http', 'https', 'socks']) ...{
          'org.gnome.system.proxy.$kind host': "''",
          'org.gnome.system.proxy.$kind port': '0',
        },
      };
    });

    test('GNOME is pointed at the listener and put back as it was', () async {
      final linux = LinuxSystemProxy({
        'XDG_CURRENT_DESKTOP': 'ubuntu:GNOME',
      }, run: run);
      final before = await linux.read();
      expect(linux.pointsAt(before, 10891), isFalse);
      await linux.point(10891, const []);
      expect(gsettings['org.gnome.system.proxy.http host'], "'127.0.0.1'");
      expect(gsettings['org.gnome.system.proxy.https port'], '10891');
      expect(gsettings['org.gnome.system.proxy.socks host'], "''");
      expect(
        gsettings['org.gnome.system.proxy ignore-hosts'],
        "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '100.64.0.0/10', "
        "'172.16.0.0/12', '192.168.0.0/16']",
        reason: 'the addresses a VPN such as Tailscale gives its machines too',
      );
      expect(
        calls.last,
        "gsettings set org.gnome.system.proxy mode 'manual'",
        reason: 'the mode switches once the addresses are in place',
      );
      expect(linux.pointsAt(await linux.read(), 10891), isTrue);
      expect(calls.where((call) => call.contains('kioslaverc')), isEmpty);

      await linux.write(before);
      expect(await linux.read(), before);
    });

    test('KDE Plasma also gets kioslaverc and the reload signal', () async {
      final linux = LinuxSystemProxy({
        'XDG_CURRENT_DESKTOP': 'KDE',
        'KDE_SESSION_VERSION': '5',
      }, run: run);
      final before = await linux.read();
      expect((before['kde'] as Map)['ProxyType'], '0');
      calls.clear();
      await linux.point(10891, const []);
      expect(
        calls,
        containsAllInOrder([
          'kwriteconfig5 --file kioslaverc --group Proxy Settings --key httpProxy http://127.0.0.1:10891',
          'kwriteconfig5 --file kioslaverc --group Proxy Settings --key ProxyType 1',
          'dbus-send --type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:',
        ]),
      );
      calls.clear();
      await linux.write(before);
      expect(
        calls,
        contains(
          'kwriteconfig5 --file kioslaverc --group Proxy Settings --key ProxyType 0',
        ),
      );
    });

    // Only a field Elarni sets counts as another program's change.
    test('a change is a field Elarni set that differs', () async {
      final linux = LinuxSystemProxy({
        'XDG_CURRENT_DESKTOP': 'KDE',
        'KDE_SESSION_VERSION': '6',
      }, run: run);
      expect(linux.matchesPoint(await linux.read(), 10891, const []), isFalse);
      await linux.point(10891, const []);
      expect(linux.matchesPoint(await linux.read(), 10891, const []), isTrue);
      expect(linux.matchesPoint(await linux.read(), 20891, const []), isFalse);

      // HTTP still goes here, so a restore gives the user's setting back,
      // but HTTPS no longer does.
      gsettings['org.gnome.system.proxy.https port'] = '7890';
      final https = await linux.read();
      expect(linux.pointsAt(https, 10891), isTrue);
      expect(linux.matchesPoint(https, 10891, const []), isFalse);
      await linux.point(10891, const []);

      kioslaverc['ProxyType'] = '0';
      expect(linux.matchesPoint(await linux.read(), 10891, const []), isFalse);
    });

    test('the names of another VPN\'s network stay direct', () async {
      final linux = LinuxSystemProxy({
        'XDG_CURRENT_DESKTOP': 'KDE',
        'KDE_SESSION_VERSION': '6',
      }, run: run);
      const names = ['corp.internal', 'tail.example'];
      await linux.point(10891, names);
      // GNOME, Chromium and Firefox match a name and, with the star, what is
      // under it; KDE matches the end of a name.
      expect(
        gsettings['org.gnome.system.proxy ignore-hosts'],
        endsWith(
          "'192.168.0.0/16', 'corp.internal', '*.corp.internal', "
          "'tail.example', '*.tail.example']",
        ),
      );
      expect(
        kioslaverc['NoProxyFor'],
        endsWith(
          '192.168.0.0/16,corp.internal,.corp.internal,tail.example,.tail.example',
        ),
      );
      final pointed = await linux.read();
      expect(linux.matchesPoint(pointed, 10891, names), isTrue);
      expect(linux.matchesPoint(pointed, 10891, const []), isFalse);
      expect(linux.matchesPoint(pointed, 10891, ['corp.internal']), isFalse);
    });

    test('a failing command is an error, not a silent success', () async {
      final linux = LinuxSystemProxy(
        const {},
        run: (command, args) async => ProcessResult(0, 1, '', 'no schema'),
      );
      await expectLater(linux.point(10891, const []), throwsA(isA<OSError>()));
    });

    test(
      'Plasma restores GNOME and KDE independently and retains backup on partial failure',
      () async {
        var failKdeWrite = false;
        Future<ProcessResult> guardedRun(
          String command,
          List<String> args,
        ) async {
          if (failKdeWrite && command.startsWith('kwriteconfig')) {
            return ProcessResult(0, 1, '', 'kwriteconfig failed');
          }
          return run(command, args);
        }

        final plasma = LinuxSystemProxy(
          const {'XDG_CURRENT_DESKTOP': 'KDE', 'KDE_SESSION_VERSION': '6'},
          run: guardedRun,
        );
        final plasmaBackup = File('${temporary.path}/plasma-proxy.json');
        final plasmaSession = SystemProxySession(plasma, plasmaBackup);

        // User starts with distinct GNOME and KDE settings.
        gsettings['org.gnome.system.proxy mode'] = "'none'";
        kioslaverc['ProxyType'] = '0';
        kioslaverc['httpProxy'] = '';
        expect(await plasmaSession.sync(10891), isNull);
        expect(gsettings['org.gnome.system.proxy mode'], "'manual'");
        expect(kioslaverc['ProxyType'], '1');
        expect(kioslaverc['httpProxy'], 'http://127.0.0.1:10891');

        // Case 1: User manually changed GNOME while KDE still points at Elarni.
        // Restore must still restore KDE without clobbering user's new GNOME setting.
        gsettings['org.gnome.system.proxy mode'] = "'auto'";
        expect(plasma.pointsAt(await plasma.read(), 10891), isTrue);
        expect(await plasmaSession.release(), isNull);
        expect(gsettings['org.gnome.system.proxy mode'], "'auto'");
        expect(kioslaverc['ProxyType'], '0');
        expect(kioslaverc['httpProxy'], '');
        expect(await plasmaBackup.exists(), isFalse);

        // Case 2: User manually changed KDE while GNOME still points at Elarni.
        // Restore must restore GNOME without clobbering user's new KDE setting.
        gsettings['org.gnome.system.proxy mode'] = "'none'";
        kioslaverc['ProxyType'] = '0';
        expect(await plasmaSession.sync(10891), isNull);
        kioslaverc['ProxyType'] = '2';
        kioslaverc['httpProxy'] = 'http://corp.proxy:8080';
        expect(await plasmaSession.release(), isNull);
        expect(gsettings['org.gnome.system.proxy mode'], "'none'");
        expect(kioslaverc['ProxyType'], '2');
        expect(kioslaverc['httpProxy'], 'http://corp.proxy:8080');
        expect(await plasmaBackup.exists(), isFalse);

        // Case 3: GNOME restores, KDE fails -> backup is retained and retry restores KDE.
        kioslaverc['ProxyType'] = '0';
        kioslaverc['httpProxy'] = '';
        expect(await plasmaSession.sync(10891), isNull);
        failKdeWrite = true;
        expect(
          await plasmaSession.release(),
          'system_proxy_restore_failed',
        );
        expect(gsettings['org.gnome.system.proxy mode'], "'none'");
        expect(kioslaverc['httpProxy'], 'http://127.0.0.1:10891');
        expect(await plasmaBackup.exists(), isTrue);

        // User edits GNOME before retry; retry restores KDE and spares GNOME.
        failKdeWrite = false;
        gsettings['org.gnome.system.proxy mode'] = "'auto'";
        expect(await plasmaSession.release(), isNull);
        expect(gsettings['org.gnome.system.proxy mode'], "'auto'");
        expect(kioslaverc['ProxyType'], '0');
        expect(kioslaverc['httpProxy'], '');
        expect(await plasmaBackup.exists(), isFalse);
      },
    );

    test('a hung command times out instead of blocking teardown', () async {
      final linux = LinuxSystemProxy(
        const {},
        run: (command, args) => Completer<ProcessResult>().future,
        timeout: const Duration(milliseconds: 50),
      );
      await expectLater(linux.read(), throwsA(isA<OSError>()));
    });

    test(
      'mid-restore GNOME key failure writes non-mode keys before mode, retains backup, and finishes on retry',
      () async {
        final gsettings = <String, String>{
          'org.gnome.system.proxy mode': "'none'",
          'org.gnome.system.proxy ignore-hosts': "['localhost']",
          'org.gnome.system.proxy.http host': "'corp.example'",
          'org.gnome.system.proxy.http port': '8080',
          'org.gnome.system.proxy.https host': "'corp.example'",
          'org.gnome.system.proxy.https port': '8080',
          'org.gnome.system.proxy.socks host': "''",
          'org.gnome.system.proxy.socks port': '0',
        };
        final writeLog = <String>[];
        var failHttpsPort = false;
        final linux = LinuxSystemProxy(
          const {'XDG_CURRENT_DESKTOP': 'GNOME'},
          run: (command, args) async {
            if (command == 'gsettings' && args[0] == 'get') {
              return ProcessResult(0, 0, gsettings['${args[1]} ${args[2]}']!, '');
            }
            if (command == 'gsettings' && args[0] == 'set') {
              final fullKey = '${args[1]} ${args[2]}';
              writeLog.add(fullKey);
              if (failHttpsPort && fullKey == 'org.gnome.system.proxy.https port') {
                return ProcessResult(0, 1, '', 'transient dconf error');
              }
              gsettings[fullKey] = args[3];
              return ProcessResult(0, 0, '', '');
            }
            return ProcessResult(0, 1, '', 'unexpected $command');
          },
        );
        final backupFile = File('${temporary.path}/gnome-partial.json');
        final partialSession = SystemProxySession(linux, backupFile);
        expect(await partialSession.sync(10891), isNull);
        writeLog.clear();

        // Fail mid-restore on https port: mode must NOT have been flipped yet,
        // and the backup must stay with remaining keys recorded.
        failHttpsPort = true;
        expect(await partialSession.release(), 'system_proxy_restore_failed');
        expect(writeLog, isNot(contains('org.gnome.system.proxy mode')));
        expect(gsettings['org.gnome.system.proxy mode'], "'manual'");
        expect(await backupFile.exists(), isTrue);

        // Retry finishes the remaining keys (ending with mode) and deletes backup.
        failHttpsPort = false;
        writeLog.clear();
        expect(await partialSession.release(), isNull);
        expect(writeLog.last, 'org.gnome.system.proxy mode');
        expect(gsettings['org.gnome.system.proxy mode'], "'none'");
        expect(gsettings['org.gnome.system.proxy.https port'], '8080');
        expect(gsettings['org.gnome.system.proxy.http host'], "'corp.example'");
        expect(await backupFile.exists(), isFalse);
      },
    );

    test(
      'failed KDE dbus-send reload after kioslaverc restore retains backup and completes reload on retry',
      () async {
        final gsettings = <String, String>{
          'org.gnome.system.proxy mode': "'none'",
          'org.gnome.system.proxy ignore-hosts': "['localhost']",
          'org.gnome.system.proxy.http host': "''",
          'org.gnome.system.proxy.http port': '0',
          'org.gnome.system.proxy.https host': "''",
          'org.gnome.system.proxy.https port': '0',
          'org.gnome.system.proxy.socks host': "''",
          'org.gnome.system.proxy.socks port': '0',
        };
        final kioslaverc = <String, String>{
          'ProxyType': '0',
          'httpProxy': '',
          'httpsProxy': '',
          'socksProxy': '',
          'NoProxyFor': 'localhost',
        };
        var failReload = false;
        var reloadAttempts = 0;
        final kdeWrites = <String>[];
        final plasma = LinuxSystemProxy(
          const {'XDG_CURRENT_DESKTOP': 'KDE', 'KDE_SESSION_VERSION': '6'},
          run: (command, args) async {
            if (command == 'gsettings' && args[0] == 'get') {
              return ProcessResult(0, 0, gsettings['${args[1]} ${args[2]}']!, '');
            }
            if (command == 'gsettings' && args[0] == 'set') {
              gsettings['${args[1]} ${args[2]}'] = args[3];
              return ProcessResult(0, 0, '', '');
            }
            if (command == 'kreadconfig6') {
              return ProcessResult(0, 0, kioslaverc[args[5]] ?? '', '');
            }
            if (command == 'kwriteconfig6') {
              kdeWrites.add(args[5]);
              kioslaverc[args[5]] = args[6];
              return ProcessResult(0, 0, '', '');
            }
            if (command == 'dbus-send') {
              reloadAttempts++;
              if (failReload) return ProcessResult(0, 1, '', 'dbus unavailable');
              return ProcessResult(0, 0, '', '');
            }
            return ProcessResult(0, 1, '', 'unexpected $command');
          },
        );
        final backupFile = File('${temporary.path}/kde-reload.json');
        final plasmaSession = SystemProxySession(plasma, backupFile);
        expect(await plasmaSession.sync(10891), isNull);
        kdeWrites.clear();
        reloadAttempts = 0;

        // kioslaverc keys succeed (including ProxyType=0), then dbus-send fails.
        failReload = true;
        expect(await plasmaSession.release(), 'system_proxy_restore_failed');
        expect(kdeWrites.last, 'ProxyType');
        expect(kioslaverc['ProxyType'], '0');
        expect(reloadAttempts, 1);
        expect(await backupFile.exists(), isTrue);

        // Retry must STILL send the pending KDE reload signal even though
        // ProxyType is already 0, and then delete the backup.
        failReload = false;
        kdeWrites.clear();
        expect(await plasmaSession.release(), isNull);
        expect(kdeWrites, isEmpty);
        expect(reloadAttempts, 2);
        expect(await backupFile.exists(), isFalse);
      },
    );
  });

  test('Windows: a change is a field Elarni set that differs', () {
    final windows = WindowsSystemProxy();
    const expectedBypass =
        'localhost;127.0.0.1;[::1];127.0.0.0/8;::1/128;10.0.0.0/8;100.64.0.0/10;172.16.0.0/12;192.168.0.0/16;<local>';
    final pointed = {
      'flags': 3, // Direct and proxy, as the Windows settings write it.
      'server': '127.0.0.1:10891',
      'bypass': expectedBypass,
      // Elarni leaves the script address; its flag is off.
      'autoConfigURL': 'http://wpad.example/proxy.pac',
    };
    const none = <String>[];
    expect(windows.matchesPoint(pointed, 10891, none), isTrue);
    expect(windows.matchesPoint({...pointed, 'flags': 2}, 10891, none), isTrue);
    expect(windows.matchesPoint(pointed, 20891, none), isFalse);
    // Prefix wildcards such as `10.*` match public domains (`10.attacker.example`)
    // in WinINet and Chromium, so they must never appear in the bypass list and
    // any legacy/external list using them must fail matchesPoint.
    for (final entry in expectedBypass.split(';')) {
      expect(
        entry.endsWith('*'),
        isFalse,
        reason: 'trailing wildcard in Windows bypass entry: $entry',
      );
    }
    final legacyWildcardBypass =
        'localhost;127.*;10.*;${[for (var i = 64; i < 128; i++) '100.$i.*'].join(';')};${[for (var i = 16; i < 32; i++) '172.$i.*'].join(';')};192.168.*;<local>';
    expect(
      windows.matchesPoint({...pointed, 'bypass': legacyWildcardBypass}, 10891, none),
      isFalse,
    );
    for (final wildcard in ['10.*', '127.*', '192.168.*', '172.16.*', '100.64.*']) {
      expect(
        windows.matchesPoint(
          {...pointed, 'bypass': '$expectedBypass;$wildcard'},
          10891,
          none,
        ),
        isFalse,
        reason: 'wildcard bypass entry $wildcard must not match',
      );
    }
    // The names of another VPN's network come before <local>, each for
    // itself and for what is under it.
    final named = {
      ...pointed,
      'bypass': (pointed['bypass'] as String).replaceFirst(
        '<local>',
        'corp.internal;*.corp.internal;tail.example;*.tail.example;<local>',
      ),
    };
    const names = ['corp.internal', 'tail.example'];
    expect(windows.matchesPoint(named, 10891, names), isTrue);
    expect(windows.matchesPoint(named, 10891, none), isFalse);
    expect(windows.matchesPoint(pointed, 10891, names), isFalse);
    expect((named['bypass'] as String).length, lessThan(2064));
    for (final (name, change) in <(String, ProxySettings)>[
      ('automatic detection', {'flags': 3 | 8}),
      ('a setup script', {'flags': 3 | 4}),
      ('no proxy', {'flags': 1}),
      ('another server', {'server': '127.0.0.1:7890'}),
      ('another bypass list', {'bypass': '<local>'}),
    ]) {
      expect(
        windows.matchesPoint({...pointed, ...change}, 10891, none),
        isFalse,
        reason: name,
      );
    }
    // A restore still gives the user's setting back over a changed list.
    expect(windows.pointsAt({...pointed, 'bypass': '<local>'}, 10891), isTrue);
  });
}
