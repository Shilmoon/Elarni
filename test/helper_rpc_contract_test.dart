import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_proxy.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

final class _ContractCore implements Process {
  _ContractCore(this._onLine) {
    stdin = _ContractStdin((line) => _onLine(line, this), kill);
  }
  final FutureOr<void> Function(String line, _ContractCore core) _onLine;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();
  bool killed = false;
  void add(List<int> bytes) { if (!_output.isClosed) _output.add(bytes); }
  void addText(String text) => add(utf8.encode(text));
  void finish([int code = 0]) {
    if (!_output.isClosed) _output.close();
    if (!_exit.isCompleted) _exit.complete(code);
  }
  @override late final IOSink stdin;
  @override Stream<List<int>> get stdout => _output.stream;
  @override Stream<List<int>> get stderr => const Stream.empty();
  @override Future<int> get exitCode => _exit.future;
  @override int get pid => 1;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    killed = true;
    finish(0);
    return true;
  }
}

final class _ContractStdin implements IOSink {
  _ContractStdin(this._onLine, this._onClose);
  final FutureOr<void> Function(String) _onLine;
  final void Function() _onClose;
  @override void writeln([Object? object = '']) => _onLine('$object');
  @override Future<void> flush() async {}
  @override Future<void> close() async => _onClose();
  @override dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

DesktopProxy _makeProxy(Future<Process> Function(String) startProcess) => DesktopProxy(
  corePath: 'unused-core',
  domainPath: 'unused-domain',
  startProcess: startProcess,
  catalogIO: (_, _) async => {},
  platformIO: (_, _) async => {},
  replyTimeout: const Duration(seconds: 3),
  helperExitGrace: const Duration(milliseconds: 50),
);

Matcher _throwsCode(String code) =>
    throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final fixture = jsonDecode(
    File('Vendor/libXray/cmd/elarni-core/testdata/rpc_contract.json').readAsStringSync(),
  ) as Map<String, Object?>;
  final apiVersion = fixture['apiVersion']! as int;
  final maxBytes = fixture['maxMessageBytes']! as int;
  final cases = (fixture['cases']! as List).cast<Map<String, Object?>>();
  final boundaries = fixture['boundaries']! as Map<String, Object?>;

  test('replays shared fixture envelopes and error mapping', () async {
    expect(apiVersion, 1);
    expect(maxBytes, 16 * 1024 * 1024);
    expect(cases, isNotEmpty);
    late void Function(String, _ContractCore) handler;
    final proxy = _makeProxy((_) async => _ContractCore((l, c) => handler(l, c)));
    addTearDown(proxy.dispose);

    for (final item in cases) {
      final response = item['response']! as Map<String, Object?>;
      final wire = jsonEncode(response);
      Map<String, Object?>? sent;
      handler = (line, core) {
        sent = jsonDecode(line) as Map<String, Object?>;
        final mid = wire.length ~/ 2;
        core..addText(wire.substring(0, mid))..addText('${wire.substring(mid)}\n')..finish(0);
      };
      if (response['success'] == true) {
        expect(await proxy.request('updateStatus'), response['data'], reason: item['name']! as String);
        expect(sent, {'apiVersion': apiVersion, 'method': 'updateStatus', 'payload': <String, Object?>{}});
      } else {
        final wantDart = item['dartError']! as String;
        expect(desktopFailureCode(response['error'], runtime: false), wantDart, reason: item['name']! as String);
        await expectLater(proxy.request('updateStatus'), _throwsCode(wantDart));
      }
    }
  });

  test('enforces exact 16 MiB request guard before process start', () async {
    final wantOversized = (boundaries['oversizedRequestError']! as Map)['dart']! as String;
    final overhead = utf8.encode(jsonEncode({
      'apiVersion': 1, 'method': 'checkProcessRules', 'payload': {'rules': [''], 'apps': <String>[]},
    })).length;
    var starts = 0;
    int? receivedBytes;
    final proxy = _makeProxy((_) async {
      starts++;
      return _ContractCore((line, core) {
        receivedBytes = utf8.encode(line).length;
        core..addText('{"success":true,"data":{"ok":true}}\n')..finish(0);
      });
    });
    addTearDown(proxy.dispose);

    final exact = await proxy.request('checkProcessRules', {'rules': ['a' * (maxBytes - overhead)], 'apps': <String>[]});
    expect(starts, 1);
    expect(receivedBytes, maxBytes);
    expect(exact, {'ok': true});
    for (final over in ['a' * (maxBytes - overhead + 1), '\u20AC' * ((maxBytes ~/ 3) + 1)]) {
      await expectLater(proxy.request('checkProcessRules', {'rules': [over], 'apps': <String>[]}), _throwsCode(wantOversized));
      expect(starts, 1);
    }
  });

  test('rejects oversized response, partial stdout, and non-zero exit', () async {
    final wantOverResp = (boundaries['oversizedResponseError']! as Map)['dart']! as String;
    final exitCode = boundaries['nonZeroExitCode']! as int;
    late void Function(String, _ContractCore) handler;
    final proxy = _makeProxy((_) async => _ContractCore((l, c) => handler(l, c)));
    addTearDown(proxy.dispose);

    handler = (_, core) {
      final chunk = List<int>.filled(65536, 97);
      for (var i = 0; i < (maxBytes ~/ chunk.length); i++) { core.add(chunk); }
      core..add(const [97, 10])..finish(0);
    };
    await expectLater(proxy.request('updateStatus'), _throwsCode(wantOverResp));

    for (final raw in [boundaries['missingNewlineStdout']! as String, ...(boundaries['invalidStdout']! as List).cast<String>()]) {
      handler = (_, core) { if (raw.isNotEmpty) core.addText(raw); core.finish(0); };
      await expectLater(proxy.request('updateStatus'), _throwsCode('operation_failed'));
    }
    for (final replyFirst in [false, true]) {
      handler = (_, core) { if (replyFirst) core.addText('{"success":true,"data":{}}\n'); core.finish(exitCode); };
      await expectLater(proxy.request('updateStatus'), _throwsCode('operation_failed'));
    }
  });

  test('cancelling an in-flight request terminates helper cleanly', () async {
    final wantCancel = (boundaries['cancel']! as Map)['dart']! as String;
    final received = Completer<void>();
    late _ContractCore spawned;
    final proxy = _makeProxy((_) async => spawned = _ContractCore((_, _) {
      if (!received.isCompleted) received.complete();
    }));
    addTearDown(proxy.dispose);

    final clock = Stopwatch()..start();
    final pending = proxy.request('updateStatus');
    await received.future;
    await proxy.handleSleep(true);
    await expectLater(pending, _throwsCode(wantCancel));
    expect(spawned.killed, isTrue);
    expect(clock.elapsed, lessThan(const Duration(seconds: 2)));
  });
}
