import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'support/subscription_domain.dart';

final class _ContractCore implements Process {
  _ContractCore(this._onLine) {
    stdin = _ContractStdin((line) => _onLine(line, this), kill);
  }
  final FutureOr<void> Function(String line, _ContractCore core) _onLine;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();
  Future<void> Function()? onKill;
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
    final cleanup = onKill;
    onKill = null;
    if (cleanup != null) { unawaited(cleanup().whenComplete(() => finish(0))); } else { finish(0); }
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

DesktopProxy _makeProxy(Future<Process> Function(String) startProcess, {CatalogMap? catalog, DesktopRequest? domainIO}) => DesktopProxy(
  corePath: 'unused-core',
  domainPath: 'unused-domain',
  startProcess: startProcess,
  catalogIO: (method, _) async => switch (method) {
    'loadCatalog' when catalog != null => {'revision': 'r1', 'catalog': {'version': 1, 'committed': catalog}},
    'saveCatalog' => {'revision': 'r2'},
    'staleVPNGuard' => {'stale': false},
    _ => const {},
  },
  platformIO: (_, _) async => const {},
  domainIO: domainIO,
  domainSync: (op, p) => switch (op) {
    'decodeRouting' => throw const FormatException(),
    'subscriptionFetchOptions' => const {
      'schemaVersion': 1,
      'ok': true,
      'fallbackHosts': <String>[],
      'fetchOptions': <String, String>{},
      'transportValidation': <String, Object?>{},
    },
    'sharingEligibility' => {
      'schemaVersion': 1,
      'allowed': true,
      'reason': null,
      'eligibleNodeIds': [
        for (final node in catalogList(p['nodes'])) node['id'],
      ],
    },
    _ => subscriptionDomain(op, p) ?? const {},
  },
  replyTimeout: const Duration(seconds: 3),
  helperExitGrace: const Duration(milliseconds: 50),
);

CatalogMap _seedCatalog({int port = 10890, List<CatalogMap> subs = const [], String? selected}) => {
  ...DesktopCatalog.empty(),
  'selectedNodeId': selected,
  'settings': TunnelSettings(xrayTunEnabled: false, httpInboundEnabled: false, socksPort: port, httpPort: port == 10891 ? 10892 : 10891, memoryLimitMB: 0, inboundAuthEnabled: true).toMap(),
  'subscriptions': subs,
};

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

  test('replays shared fixture requests, envelopes, and error mapping', () async {
    expect(apiVersion, 1);
    expect(maxBytes, 16 * 1024 * 1024);
    expect(cases, isNotEmpty);
    // Requests DesktopProxy's public API cannot construct (bad apiVersion, unknown/disallowed
    // method, client-blocked options, invalid catalog URL, or unparseable configJSON).
    const unreachable = {
      'wrong_api_version', 'missing_api_version', 'unknown_method', 'disallowed_method',
      'error_invalid_settings', 'error_invalid_target', 'error_invalid_configuration',
    };
    void replySplit(_ContractCore core, String wire) {
      final mid = wire.length ~/ 2;
      core..addText(wire.substring(0, mid))..addText('${wire.substring(mid)}\n')..finish(0);
    }

    for (final item in cases) {
      final name = item['name']! as String;
      final req = (item['request']! as Map).cast<String, Object?>();
      final payload = (req['payload']! as Map).cast<String, Object?>();
      final response = (item['response']! as Map).cast<String, Object?>();
      final wire = jsonEncode(response);
      final targetMethod = req['method']! as String;
      Map<String, Object?>? captured;
      int? bindPort;

      Future<void> runCore(String line, _ContractCore core) async {
        final decoded = (jsonDecode(line) as Map).cast<String, Object?>();
        switch (decoded['method']) {
          case 'retireRoutingAssets': return replySplit(core, '{"success":true,"data":{}}');
          case 'vpnServiceStatus': return replySplit(core, '{"success":true,"data":{"enabled":false,"supported":false}}');
          case 'normalizeClientInput': return replySplit(core, jsonEncode({'success': true, 'data': {'text': (decoded['payload']! as Map)['text'], 'kind': 'profiles'}}));
          case 'runXrayFromJson':
            final sock = await ServerSocket.bind(InternetAddress.loopbackIPv4, bindPort!);
            core..onKill = sock.close..addText('{"success":true,"data":{}}\n');
            return;
        }
        if (!unreachable.contains(name) && decoded['method'] != targetMethod) fail('unexpected ${decoded['method']} in $name');
        captured = decoded;
        replySplit(core, wire);
      }

      CatalogMap catalog = _seedCatalog();
      DesktopRequest? domainIO;
      if (name == 'valid_validate_config') {
        final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        bindPort = probe.port;
        await probe.close();
        final cfg = payload['configJSON']! as String;
        catalog = _seedCatalog(port: bindPort, selected: 'n1', subs: [{'id': 'local-1', 'name': 'Local', 'nodes': [
          {'id': 'n1', 'name': 'One', 'format': 'xrayProfile', 'config': {'outbounds': [{'protocol': 'freedom', 'tag': 'one'}]}},
          {'id': 'n2', 'name': 'Two', 'format': 'xrayProfile', 'config': {'outbounds': [{'protocol': 'freedom', 'tag': 'two'}]}},
        ]}]);
        domainIO = (op, args) async => switch (op) {
          'digests' => {for (final id in args['nodeIds']! as List) id as String: 'd-$id'},
          'compileProfile' => {'configUtf8': cfg},
          'profileEndpoints' => {'endpoints': const <Object?>[]},
          'prepareConfig' => {'config': jsonDecode(cfg)},
          _ => const {},
        };
      } else if (name == 'valid_subscription_fetch_options') {
        catalog = _seedCatalog(subs: [{'id': 'sub-1', 'name': 'Sub', 'url': payload['url'], 'nodes': const <Object?>[]}]);
      } else if (targetMethod == 'convertXrayJsonToShareLinks') {
        final xray = (jsonDecode(payload['xrayJson']! as String) as Map).cast<String, Object?>();
        final tag = ((xray['outbounds']! as List).single as Map)['tag']! as String;
        catalog = _seedCatalog(subs: [{'id': 'local-1', 'name': 'Local', 'nodes': [{'id': 'n1', 'name': tag, 'format': 'xrayProfile', 'config': xray}]}]);
      }

      final proxy = _makeProxy((_) async => _ContractCore(runCore), catalog: catalog, domainIO: domainIO);
      try {
        final wantDart = item['dartError'] as String?;
        if (wantDart != null) expect(desktopFailureCode(response['error'], runtime: false), wantDart, reason: name);
        switch (name) {
          case 'valid_xray_version': expect((await proxy.request('systemInfo'))['coreVersion'], (response['data']! as Map)['version']);
          case 'valid_validate_config':
            await proxy.request('connect');
            expect((await proxy.request('selectNode', {'id': 'n2'}))['state'], 'connected');
          case 'valid_subscription_fetch_options': await proxy.request('updateSubscriptionFetchOptions', {'id': 'sub-1', 'options': const <String, Object?>{}});
          case 'valid_share_link_conversion': expect((await proxy.request('shareLinks', {'subscriptionId': 'local-1', 'nodeIds': ['n1']}))['text'], (response['data']! as Map)['links']);
          case 'error_unsupported_profile' || 'error_unencrypted_server': await expectLater(proxy.request('importClientProfiles', {'source': 'text', 'content': payload['text']}), _throwsCode(wantDart!));
          case 'error_invalid_backup': await expectLater(proxy.request('restoreCatalogBackup', {'headless': true, 'content': payload['text'], 'password': payload['password']}), _throwsCode(wantDart!));
          case 'error_sharing_failed': await expectLater(proxy.request('shareLinks', {'subscriptionId': 'local-1', 'nodeIds': ['n1']}), _throwsCode('no_share_link')); // shareLinks maps only operation_failed
          case _ when unreachable.contains(name): await expectLater(proxy.request('updateStatus'), _throwsCode(wantDart!));
          default: fail('unhandled fixture case: $name');
        }
        if (!unreachable.contains(name)) {
          final expectedReq = targetMethod == 'importClientProfiles'
              ? {
                  ...req,
                  'payload': {
                    ...(req['payload']! as Map).cast<String, Object?>(),
                    'policyGroupImportVersion': 0,
                  },
                }
              : req;
          expect(captured, expectedReq, reason: name);
        }
      } finally { await proxy.dispose(); }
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

    void emitPaddedReply(_ContractCore core, int jsonBytes) {
      const head = '{"success":true,"data":{"ok":true}';
      final spaces = List<int>.filled(65536, 32);
      core.addText(head);
      var pad = jsonBytes - head.length - 1;
      while (pad >= spaces.length) { core.add(spaces); pad -= spaces.length; }
      if (pad > 0) core.add(List<int>.filled(pad, 32));
      core..add(const [125, 10])..finish(0);
    }
    handler = (_, core) => emitPaddedReply(core, maxBytes);
    expect(await proxy.request('updateStatus'), {'ok': true});
    handler = (_, core) => emitPaddedReply(core, maxBytes + 1);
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
