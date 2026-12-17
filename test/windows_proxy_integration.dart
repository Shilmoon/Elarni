// Run through scripts/check-windows so these checks use actual native binaries.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart' hide test;
import 'package:flutter_test/flutter_test.dart' as flutter_test show test;
import 'package:elarni/connection_support.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:elarni/headless.dart';
import 'package:elarni/system_proxy.dart';
import 'package:elarni/wifi_network.dart';

const userID = '00000000-0000-4000-8000-000000000001';
const body = 'elarni-windows-loopback-fixture';

// scripts/check-windows runs at most 8 shards, each a process of its own.
const _shard = int.fromEnvironment('ELARNI_TEST_SHARD') % 8;
const _shards = int.fromEnvironment('ELARNI_TEST_SHARDS', defaultValue: 1);
var _declared = 0;

/// package:test's test, declared only in the shard whose turn it is: the shards take the tests one by one in the
/// order this file declares them. Its own --total-shards gives each shard a run of neighbours instead, and the
/// slow failover and path-change tests, which stand together here, then all fell to one shard (5:40 against
/// 1:15-1:34 for the other three on the Windows runner, 2026-12-05).
void test(Object description, dynamic Function() body, {Timeout? timeout, Object? skip}) {
  if (_declared++ % _shards == _shard % _shards) {
    flutter_test.test(description, body, timeout: timeout, skip: skip);
  }
}
final _ports = [for (var i = 0; i < 1000; i++) 12000 + _shard * 1000 + i]
  ..shuffle();

/// A loopback port, free for TCP and UDP, that no test of this run was given. It is not one the
/// system hands out by itself (Linux from 32768, macOS and Windows from 49152): such a port, freed
/// here, could go to another suite's outgoing connection before the core binds it, which then
/// fails with listener_unavailable "taken" (seen under load, 6 of 119 runs). Nor is it one another
/// process of the run picks: the Go traffic tests beside this suite take 20000-31999, and each
/// shard has its own thousand of 12000-19999 (one shared range still failed 1 of 102 runs).
Future<int> freePort() async {
  while (_ports.isNotEmpty) {
    final port = _ports.removeLast();
    try {
      final tcp = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
      await tcp.close();
      // Without address reuse: a socket that shares the port would bind beside its holder.
      final udp = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        port,
        reuseAddress: false,
      );
      udp.close();
      return port;
    } on SocketException {
      // Taken, or reserved (Windows excludes port ranges for Hyper-V): try another.
    }
  }
  // All of them taken or reserved: fall back to a system-assigned port, verifying both TCP and
  // UDP, and log the exhaustion so any intermittent port-collision flake is diagnosable.
  stderr.writeln(
    'warning: shard $_shard port range (${12000 + _shard * 1000}..${12999 + _shard * 1000}) exhausted; falling back to ephemeral port',
  );
  for (var attempt = 0; attempt < 32; attempt++) {
    final tcp = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = tcp.port;
    await tcp.close();
    try {
      final udp = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        port,
        reuseAddress: false,
      );
      udp.close();
      return port;
    } on SocketException {
      // UDP side was taken; try another ephemeral port.
    }
  }
  throw StateError(
    'No free TCP+UDP loopback port available for shard $_shard',
  );
}

// The core retires every asset revision its catalog does not name, so a test
// core on the user's own cache deletes their geofiles. This revision there must
// outlive the run (unless the user's app publishes routing changes meanwhile).
Future<void> guardUserAssets() async {
  if (!Platform.isWindows) return;
  final sentinel = await Directory(
    '${Platform.environment['LOCALAPPDATA']}/Elarni/assets/${desktopID()}',
  ).create(recursive: true);
  addTearDown(() async {
    final kept = await sentinel.exists();
    if (kept) await sentinel.delete();
    expect(
      kept,
      isTrue,
      reason: 'a test core retired the user\'s geofiles in ${sentinel.parent}',
    );
  });
}

Future<void> expectClosed(int port) async {
  await expectLater(
    Socket.connect(
      InternetAddress.loopbackIPv4,
      port,
      timeout: const Duration(seconds: 1),
    ),
    throwsA(isA<SocketException>()),
  );
}

Future<List<int>> readBytes(StreamIterator<int> input, int count) async {
  final result = <int>[];
  for (var i = 0; i < count; i++) {
    if (!await input.moveNext()) throw StateError('Truncated SOCKS response');
    result.add(input.current);
  }
  return result;
}

Future<void> checkSocks(
  int proxyPort,
  int targetPort, {
  String? username,
  String? password,
  String host = '127.0.0.1',
  String? targetDomain,
  Future<void> Function()? whileConnected,
}) async {
  final socket = await Socket.connect(InternetAddress.loopbackIPv4, proxyPort);
  final input = StreamIterator<int>(socket.expand((chunk) => chunk));
  try {
    socket.add([5, 1, username == null ? 0 : 2]);
    expect(
      await readBytes(input, 2).timeout(
        const Duration(seconds: 3),
        onTimeout: () => throw StateError('SOCKS greeting timed out'),
      ),
      [5, username == null ? 0 : 2],
    );
    if (username != null) {
      final user = utf8.encode(username), secret = utf8.encode(password!);
      socket.add([1, user.length, ...user, secret.length, ...secret]);
      expect(await readBytes(input, 2).timeout(const Duration(seconds: 3)), [
        1,
        0,
      ]);
    }
    final address = targetDomain == null
        ? [1, 127, 0, 0, 1]
        : [3, ascii.encode(targetDomain).length, ...ascii.encode(targetDomain)];
    socket.add([5, 1, 0, ...address, targetPort >> 8, targetPort & 255]);
    final header = await readBytes(input, 4).timeout(
      const Duration(seconds: 3),
      onTimeout: () => throw StateError('SOCKS connect response timed out'),
    );
    expect(header.take(3), [5, 0, 0]);
    switch (header[3]) {
      case 1:
        await readBytes(input, 6);
      case 4:
        await readBytes(input, 18);
      case 3:
        await readBytes(input, (await readBytes(input, 1)).single + 2);
      default:
        fail('Unknown SOCKS address type');
    }
    await whileConnected?.call();
    socket.add(
      ascii.encode(
        'GET /fixture HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n',
      ),
    );
    final response = <int>[];
    while (await input.moveNext().timeout(
      const Duration(seconds: 3),
      onTimeout: () => throw StateError(
        'SOCKS HTTP response timed out after ${response.length} bytes',
      ),
    )) {
      response.add(input.current);
    }
    final text = utf8.decode(response);
    expect(text, startsWith('HTTP/1.1 200'));
    expect(text, contains(body));
  } finally {
    socket.destroy();
    await input.cancel();
  }
}

Future<void> checkHTTPRejected(int proxyPort, int targetPort) async {
  final client = HttpClient()..findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
  client.connectionTimeout = const Duration(seconds: 2);
  try {
    final response = await (await client.getUrl(
      Uri.parse('http://127.0.0.1:$targetPort/fixture'),
    )).close().timeout(const Duration(seconds: 3));
    expect(response.statusCode, isNot(200));
  } on SocketException {
    // A rejected outbound may close the local proxy connection.
  } on HttpException {
    // A rejected outbound may close before an HTTP response.
  } on TimeoutException {
    // Blackhole rejection can deliberately drop traffic without a reply.
  } finally {
    client.close(force: true);
  }
}

// The OS proxy setting, kept in memory: the user's own, or Elarni's port.
final class FakeSystemProxy implements SystemProxy {
  ProxySettings current = {'user': 'pac'};
  // Each setting written back, and the next read while a test waits for one.
  final writes = <ProxySettings>[];
  Completer<void>? reading;

  @override
  Future<ProxySettings> read() async {
    reading?.complete();
    reading = null;
    return {...current};
  }

  @override
  Future<void> point(int port, List<String> direct) async =>
      current = {'port': port};

  @override
  Future<void> write(ProxySettings settings) async {
    writes.add(settings);
    current = {...settings};
  }

  @override
  bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;

  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      settings['port'] == port;
}

// A core that hands each request line to [record], so a test can count what
// the backend asked of it (runtime starts, for one).
final class RecordedProcess implements Process {
  RecordedProcess(this._process, void Function(String) record)
    : stdin = _RecordedSink(_process.stdin, record);
  final Process _process;
  @override
  final IOSink stdin;
  @override
  int get pid => _process.pid;
  @override
  Future<int> get exitCode => _process.exitCode;
  @override
  Stream<List<int>> get stdout => _process.stdout;
  @override
  Stream<List<int>> get stderr => _process.stderr;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) =>
      _process.kill(signal);
}

final class _RecordedSink implements IOSink {
  _RecordedSink(this._sink, this._record);
  final IOSink _sink;
  final void Function(String) _record;
  @override
  void writeln([Object? object = '']) {
    _record('$object');
    _sink.writeln(object);
  }

  @override
  Encoding get encoding => _sink.encoding;
  @override
  set encoding(Encoding value) => _sink.encoding = value;
  @override
  void add(List<int> data) => _sink.add(data);
  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      _sink.addError(error, stackTrace);
  @override
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(stream);
  @override
  Future<void> close() => _sink.close();
  @override
  Future<void> get done => _sink.done;
  @override
  Future<void> flush() => _sink.flush();
  @override
  void write(Object? object) => _sink.write(object);
  @override
  void writeAll(Iterable<Object?> objects, [String separator = '']) =>
      _sink.writeAll(objects, separator);
  @override
  void writeCharCode(int charCode) => _sink.writeCharCode(charCode);
}

// A core whose network path the test moves: its output carries the core's
// own lines and, between them, the path reports the test adds, as the core's
// path watcher sends them. started hears the method each launch runs.
final class PathProcess implements Process {
  PathProcess(this._process, this._started) {
    _process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(
          (line) => _output.add(utf8.encode('$line\n')),
          onError: _output.addError,
          onDone: _output.close,
        );
  }
  final Process _process;
  final void Function(PathProcess, String) _started;
  final _output = StreamController<List<int>>();
  String? method;

  void reportPath(int generation) {
    if (_output.isClosed) return;
    _output.add(
      utf8.encode(
        '${jsonEncode({
          'event': 'path',
          'data': {'generation': generation},
        })}\n',
      ),
    );
  }

  @override
  late final IOSink stdin = _RecordedSink(_process.stdin, (line) {
    if (method != null) return;
    _started(this, method = (jsonDecode(line) as Map)['method'] as String);
  });
  @override
  int get pid => _process.pid;
  @override
  Future<int> get exitCode => _process.exitCode;
  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => _process.stderr;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) =>
      _process.kill(signal);
}

void main() {
  final corePath = Platform.environment['ELARNI_TEST_CORE']!;
  final domainPath = Platform.environment['ELARNI_TEST_DOMAIN']!;
  final python = Platform.environment['ELARNI_TEST_PYTHON']!;
  late HttpServer target;
  late Process upstream;
  late String profile;
  late Directory temporary;
  late Map<String, String> coreEnvironment;
  late DesktopProxy backend;
  late TunnelSettings initialSettings;
  Process? lastProcess;
  String? stub;
  Completer<void>? launchGate;
  Completer<void>? launchEntered;
  var targetRequests = 0;
  // By the Host each one named.
  final targetHosts = <String, int>{};
  var launches = 0;
  // The methods cores were asked to run, while a test sets this.
  List<String>? coreMethods;
  // Hears each core launch and the method it runs, while a test sets this;
  // the test can then report path changes for it.
  void Function(PathProcess, String)? pathCores;
  // Each saved catalog document, while a test sets this.
  List<CatalogMap>? savedDocuments;
  CatalogMap? storedCatalog;
  var storageRevision = 0;
  var rejectNextCommit = false;
  Completer<void>? commitGate;
  Completer<void>? commitEntered;
  // Holds the next journal marker (a pending save) once it is stored.
  Completer<void>? journalGate;
  Completer<void>? journalEntered;
  String? pickedPath;
  // The Wi-Fi network the backend reads; the real one is left alone.
  WiFiReading wifi = (name: null, denied: false);
  bool? pickedImage;
  String? openedURL;
  String? savedBackup;
  String? savedLogs;
  String? pickedRecording;
  var linkAnswer = true;
  final linkPrompts = <String>[];
  var staleGuard = false;

  Future<CatalogMap> storage(String method, CatalogMap payload) async {
    // The storage lease also answers the unelevated DNS guard check.
    if (method == 'staleVPNGuard') return {'stale': staleGuard};
    if (method == 'loadCatalog')
      return {
        'revision': '$storageRevision',
        'catalog': storedCatalog == null ? null : copyCatalog(storedCatalog!),
      };
    expect(payload['revision'], '$storageRevision');
    final document = catalogMap(payload['catalog']);
    // The core refuses a catalog document over 12 MiB.
    if (utf8.encode(jsonEncode(document)).length > 12 * 1024 * 1024)
      throw desktopError('invalid_catalog');
    if (document['pending'] == null && rejectNextCommit) {
      rejectNextCommit = false;
      throw desktopError('storage_unavailable');
    }
    storedCatalog = copyCatalog(document);
    savedDocuments?.add(storedCatalog!);
    storageRevision++;
    if (document['pending'] == null && commitGate != null) {
      commitEntered!.complete();
      final gate = commitGate!;
      commitGate = null;
      await gate.future;
    }
    if (document['pending'] == true && journalGate != null) {
      journalEntered!.complete();
      final gate = journalGate!;
      journalGate = null;
      await gate.future;
    }
    return {'revision': '$storageRevision'};
  }

  setUpAll(() async {
    await guardUserAssets();
    temporary = await Directory.systemTemp.createTemp('elarni-windows-check-');
    // The core retires routing assets it does not know; keep it off the user's cache.
    final cache = await Directory('${temporary.path}/cache').create();
    coreEnvironment = {
      'LOCALAPPDATA': cache.path,
      'XDG_CACHE_HOME': cache.path,
    };
    target = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    target.listen((request) async {
      targetRequests++;
      // Keep the connection open when the client asks for keep-alive (sampled
      // probes time their samples over one connection); clients that send
      // Connection: close still close it.
      final named = request.headers.host ?? '';
      targetHosts[named] = (targetHosts[named] ?? 0) + 1;
      // As Cloudflare's trace, which Check exit reads.
      final text = request.uri.path == '/cdn-cgi/trace'
          ? 'fl=29f\nh=cp.cloudflare.com\nip=203.0.113.7\ncolo=FRA\nloc=DE\n'
          : body;
      request.response.contentLength = utf8.encode(text).length;
      request.response.write(text);
      await request.response.close();
    });
    final port = await freePort();
    final config = {
      'log': {'loglevel': 'none'},
      'inbounds': [
        {
          'listen': '127.0.0.1',
          'port': port,
          'protocol': 'vless',
          'settings': {
            'clients': [
              {'id': userID},
            ],
            'decryption': 'none',
          },
        },
      ],
      'outbounds': [
        {
          'protocol': 'freedom',
          'settings': {
            'finalRules': [
              {
                'action': 'allow',
                'ip': ['127.0.0.1/32'],
              },
            ],
          },
        },
      ],
    };
    upstream = await Process.start(
      corePath,
      const [],
      environment: coreEnvironment,
    );
    unawaited(upstream.stderr.drain<void>());
    final readiness = Completer<String>();
    upstream.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
          if (!readiness.isCompleted) readiness.complete(line);
        });
    final ready = readiness.future;
    upstream.stdin.writeln(
      jsonEncode({
        'apiVersion': 1,
        'method': 'runXrayFromJson',
        'payload': {'configJSON': jsonEncode(config)},
      }),
    );
    await upstream.stdin.flush();
    expect(
      (jsonDecode(await ready.timeout(const Duration(seconds: 10)))
          as Map)['success'],
      isTrue,
    );
    profile =
        'vless://$userID@127.0.0.1:$port?encryption=none&security=none&type=tcp#Fixture';
  });

  tearDownAll(() async {
    await upstream.stdin.close();
    await upstream.exitCode.timeout(
      const Duration(seconds: 4),
      onTimeout: () {
        upstream.kill();
        return -1;
      },
    );
    await target.close(force: true);
    await temporary.delete(recursive: true);
  });

  Future<Process> startCore(String path) =>
      Process.start(path, const [], environment: coreEnvironment);

  DesktopProxy createBackend({
    Duration? replyTimeout,
    Duration? helperExitGrace,
    Duration? managedListTimeout,
    int? automationProbeSeconds,
    int? automationRetrySeconds,
    List<CatalogMap>? livenessTargets,
    Duration? livenessInterval,
    List<CatalogMap> transferTargets = const [],
    Duration? transferDelay,
    Duration? transferRecheck,
    Duration? transferInterval,
    Duration? transferIdle,
    DateTime Function()? clock,
    Duration? refreshInterval,
    SystemProxySession? systemProxy,
    // Most of these tests describe a change of servers by a restart; a test of
    // the core's own failover asks for it.
    bool coreFailover = false,
    PolicyReleaseCheckpoint? releaseCheckpoint,
    bool? policyGroupsEnabled,
  }) {
    final created = DesktopProxy(
      corePath: corePath,
      coreFailover: coreFailover,
      domainPath: domainPath,
      releaseCheckpoint: releaseCheckpoint,
      policyGroupsEnabled:
          releaseCheckpoint == null ? (policyGroupsEnabled ?? true) : policyGroupsEnabled,
      catalogIO: storage,
      replyTimeout: replyTimeout,
      helperExitGrace: helperExitGrace,
      managedListTimeout: managedListTimeout,
      automationProbeSeconds: automationProbeSeconds,
      automationRetrySeconds: automationRetrySeconds,
      livenessTargets: livenessTargets,
      livenessInterval: livenessInterval,
      // Transfer checks fetch public bodies by default; a test names its own.
      transferTargets: transferTargets,
      transferDelay: transferDelay,
      transferRecheck: transferRecheck,
      transferInterval: transferInterval,
      transferIdle: transferIdle,
      clock: clock,
      refreshInterval: refreshInterval,
      systemProxy: systemProxy,
      wifiNetwork: () async => wifi,
      wifiInterval: const Duration(milliseconds: 50),
      confirmLink: (prompt) async {
        linkPrompts.add(prompt);
        return linkAnswer;
      },
      cameraScan: (decode) async {
        if (pickedPath == null) throw desktopError('cancelled');
        return decode(await File(pickedPath!).readAsBytes());
      },
      platformIO: (method, payload) async {
        if (method == 'saveBackup') {
          savedBackup = payload['content']! as String;
          return {'saved': true};
        }
        if (method == 'saveLogs') {
          savedLogs = payload['content']! as String;
          return {};
        }
        if (method == 'openURL') {
          openedURL = payload['url']! as String;
          return {'opened': true};
        }
        if (method == 'systemInfo') return {};
        if (method == 'pickRecordingPath') {
          if (pickedRecording == null) throw desktopError('cancelled');
          return {'path': pickedRecording};
        }
        expect(method, 'pickFile');
        pickedImage = payload['image'] as bool;
        return {if (pickedPath != null) 'path': pickedPath};
      },
      startProcess: (path) async {
        launches++;
        if (launchEntered?.isCompleted == false) launchEntered!.complete();
        await launchGate?.future;
        final process = await (stub == null
            ? startCore(path)
            : Process.start(python, [stub!], environment: coreEnvironment));
        final methods = coreMethods, paths = pathCores;
        if (paths != null) return lastProcess = PathProcess(process, paths);
        return lastProcess = methods == null
            ? process
            : RecordedProcess(
                process,
                (line) => methods.add(
                  (jsonDecode(line) as Map)['method'] as String? ?? '',
                ),
              );
      },
    );
    return created;
  }

  // Stub helpers never exit on their own, so these checks need not wait out
  // the production reply timeout and exit grace.
  Future<void> useImpatientBackend() async {
    await backend.dispose();
    backend = createBackend(
      replyTimeout: const Duration(seconds: 2),
      helperExitGrace: const Duration(milliseconds: 500),
    );
  }

  setUp(() async {
    storedCatalog = null;
    savedDocuments = null;
    coreMethods = null;
    pathCores = null;
    storageRevision = 0;
    rejectNextCommit = false;
    commitGate = null;
    commitEntered = null;
    journalGate = null;
    journalEntered = null;
    stub = null;
    launchGate = null;
    launchEntered = null;
    lastProcess = null;
    pickedPath = null;
    wifi = (name: null, denied: false);
    pickedImage = null;
    openedURL = null;
    savedBackup = null;
    linkAnswer = true;
    linkPrompts.clear();
    staleGuard = false;
    backend = createBackend();
    final settings = initialSettings = await backend.control.tunnelSettings();
    final socks = await freePort();
    var http = await freePort();
    while (http == socks) {
      http = await freePort();
    }
    await backend.control.updateTunnelSettings(
      settings.copyWith(
        socksPort: socks,
        httpPort: http,
        xrayTunEnabled: false,
        httpInboundEnabled: true,
        // The "allow apps without login" switch; a fresh install starts with a login.
        inboundAuthEnabled: false,
      ),
    );
  });

  tearDown(() async {
    await backend.dispose();
  });

  Future<void> prepare() async {
    final imported = await backend.control.importClientProfiles(
      content: profile,
    );
    expect(imported.snapshot.subscriptions.single.nodes.single.name, 'Fixture');
    await backend.control.selectNode(
      imported.snapshot.subscriptions.single.nodes.single.id,
    );
  }

  Future<void> useStub(String source) async {
    final file = File.fromUri(temporary.uri.resolve('core.py'));
    await file.writeAsString(source);
    stub = file.path;
  }

  // A core whose DNS guard clear is declined at the consent prompt. It fails
  // every other command and logs each method to the returned file.
  Future<File> declineGuardClear() async {
    final requests = File.fromUri(temporary.uri.resolve('guard-requests.txt'));
    if (await requests.exists()) await requests.delete();
    await useStub('''
import json, sys
method = json.loads(sys.stdin.readline())['method']
with open(${jsonEncode(requests.path)}, 'a') as log:
    log.write(method + '\\n')
error = 'elevation_denied' if method == 'clearVPNGuard' else 'connection_failed'
print(json.dumps({'success': False, 'error': error}), flush=True)
''');
    return requests;
  }

  for (final tun in [false, true]) {
    test(
      'SOCKS client link imports and persists with tunnel mode $tun',
      () async {
        await backend.control.updateTunnelSettings(
          (await backend.control.tunnelSettings()).copyWith(
            xrayTunEnabled: tun,
          ),
        );
        final imported = await backend.control.importClientProfiles(
          content: 'socks://127.0.0.1:18090#Linux%20fixture',
        );
        expect(
          imported.snapshot.subscriptions.single.nodes.single.name,
          'Linux fixture',
        );
        expect(storedCatalog!['pending'], isNull);
        expect(
          catalogMap(storedCatalog!['committed'])['subscriptions'],
          isNotEmpty,
        );
      },
    );
  }

  test(
    'encrypted backup restores groups routing selection and live traffic atomically',
    () async {
      const password = 'synthetic backup password';
      final port = Uri.parse(profile).port;
      final clash =
          '''
proxies:
  - {name: working, type: vless, server: 127.0.0.1, port: $port, uuid: $userID, tls: false}
proxy-groups:
  - {name: PROXY, type: select, proxies: [REJECT, working]}
rules:
  - MATCH,PROXY
''';
      final source = (await backend.control.importClientProfiles(
        content: clash,
      )).snapshot.subscriptions.single;
      await backend.control.selectProfileGroup(
        source.nodes.single.id,
        'PROXY',
        'working',
      );
      await backend.control.selectNode(source.nodes.single.id);
      await backend.control.setNodeIPPreference(source.nodes.single.id, 'ipv4');
      final routes = await backend.control.importRouting(
        jsonEncode({
          'Name': 'Backup route',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'DirectSites': ['full:example.com'],
        }),
      );
      await backend.control.assignRoutingProfile(
        source.id,
        routes.profiles.single.id,
      );
      await backend.control.importClientProfiles(
        content:
            '$profile\ntg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f',
      );
      final before = await backend.control.subscriptions();
      final settings = await backend.control.tunnelSettings();
      await backend.control.exportCatalogBackup(password);
      expect(savedBackup, isNot(contains(userID)));
      final file = File.fromUri(temporary.uri.resolve('encrypted backup.json'));
      await file.writeAsString(savedBackup!);
      pickedPath = file.path;
      await expectLater(
        backend.control.restoreCatalogBackup('incorrect password'),
        throwsA(isA<PlatformException>()),
      );
      expect(
        (await backend.control.subscriptions()).selectedNodeId,
        before.selectedNodeId,
      );
      rejectNextCommit = true;
      await expectLater(
        backend.control.restoreCatalogBackup(password),
        throwsA(isA<PlatformException>()),
      );
      expect(
        (await backend.control.subscriptions()).selectedNodeId,
        before.selectedNodeId,
      );
      expect(
        (await backend.control.routingProfiles()).assignments[source.id],
        routes.profiles.single.id,
      );
      final restored = await backend.control.restoreCatalogBackup(password);
      // The profile and Telegram proxy joined the Clash import's local group.
      expect(restored.subscriptions.length, 1);
      expect(restored.selectedNodeId, isNot(before.selectedNodeId));
      final selected = restored.subscriptions.single.nodes.first;
      expect(selected.id, restored.selectedNodeId);
      expect(selected.groups.single.selected, 'working');
      expect(selected.ipPreference, 'ipv4');
      expect(
        restored.subscriptions.single.nodes.skip(1).map((n) => n.protocol),
        ['VLESS', 'MTProto'],
      );
      final restoredRoutes = await backend.control.routingProfiles();
      expect(restoredRoutes.profiles.single.name, 'Backup route');
      expect(
        restoredRoutes.assignments[restored.subscriptions.first.id],
        restoredRoutes.profiles.single.id,
      );
      expect(
        (await backend.control.tunnelSettings()).toMap(),
        settings.toMap(),
      );
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      await expectLater(
        backend.control.restoreCatalogBackup(password),
        throwsA(isA<PlatformException>()),
      );
      await backend.control.repairTunnel();
      expect(await backend.control.state(), 'disconnected');
      await expectLater(
        Socket.connect(InternetAddress.loopbackIPv4, settings.socksPort),
        throwsA(isA<SocketException>()),
      );
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
    },
  );

  test(
    'connection recording follows the switch, keeps marks and exports a ZIP',
    () async {
      await prepare();
      final recordings = Directory(
        '${temporary.path}/cache/Elarni/Diagnostics',
      );
      if (await recordings.exists()) await recordings.delete(recursive: true);
      final settings = await backend.control.tunnelSettings();
      expect(settings.recordDiagnostics, isFalse);
      if (!recordingBuild) {
        // Without the build option nothing records, even with the setting on.
        await backend.control.updateTunnelSettings(
          settings.copyWith(recordDiagnostics: true),
        );
        await backend.control.connect();
        await checkSocks(settings.socksPort, target.port);
        await backend.control.disconnect();
        expect(await recordings.exists(), isFalse, reason: 'recorded');
        await expectLater(
          HeadlessControl(backend.request).call('exportRecording', {
            'destination': '${temporary.path}/empty.zip',
          }),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'unsupported_method',
            ),
          ),
        );
        return;
      }
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      await backend.control.disconnect();
      expect(await recordings.exists(), isFalse, reason: 'recorded while off');
      await expectLater(
        HeadlessControl(backend.request).call('exportRecording', {
          'destination': '${temporary.path}/empty.zip',
        }),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'recording_empty',
          ),
        ),
      );
      await backend.control.updateTunnelSettings(
        settings.copyWith(recordDiagnostics: true),
      );
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      await backend.control.markRecording();
      pickedRecording = '${temporary.path}/recording.zip';
      if (await File(pickedRecording!).exists())
        await File(pickedRecording!).delete();
      await backend.control.exportRecording();
      pickedRecording = null;
      await backend.control.disconnect();
      // Deflated entries are read through Python's zipfile, the fixture's only extra tool.
      final listing = await Process.run(python, [
        '-c',
        'import sys, zipfile\n'
            'z = zipfile.ZipFile(sys.argv[1])\n'
            'print("\\n".join(z.read(n).decode() for n in z.namelist()))',
        '${temporary.path}/recording.zip',
      ]);
      expect(listing.exitCode, 0, reason: '${listing.stderr}');
      final text = listing.stdout as String;
      for (final event in [
        'collector_started',
        'runtime_config',
        'outbound_done',
        'user_stall_marker',
      ])
        expect(text, contains(event));
      for (final private in [userID, '127.0.0.1'])
        expect(text, isNot(contains(private)));
    },
  );

  test(
    'headless backup restore and diagnostics never use native file dialogs',
    () async {
      await prepare();
      final control = HeadlessControl(backend.request);
      final before = await backend.control.subscriptions();
      final sealed = await control.call('exportCatalogBackup', {
        'password': 'synthetic headless password',
      });
      expect(savedBackup, isNull);
      expect(sealed['text'], isNot(contains(userID)));
      final evidence = await control.call('exportEvidence');
      expect(evidence['schemaVersion'], 2);
      expect(jsonEncode(evidence), isNot(contains(userID)));
      await expectLater(
        control.call('restoreCatalogBackup', {
          'password': 'wrong',
          'content': sealed['text'],
        }),
        throwsA(isA<PlatformException>()),
      );
      expect(
        (await backend.control.subscriptions()).selectedNodeId,
        before.selectedNodeId,
      );
      await control.call('restoreCatalogBackup', {
        'password': 'synthetic headless password',
        'content': sealed['text'],
      });
      expect(pickedPath, isNull);
      final restored = await backend.control.subscriptions();
      expect(
        restored.subscriptions.single.nodes.single.name,
        before.subscriptions.single.nodes.single.name,
      );
      final settings = await backend.control.tunnelSettings();
      await control.call('connect');
      await checkSocks(settings.socksPort, target.port);
      await control.call('disconnect');
      await expectClosed(settings.socksPort);
    },
  );

  test(
    'system information says whether the VPN service lets this account connect without approval',
    () async {
      final account =
          '${(await Process.run('whoami', ['/user', '/fo', 'csv', '/nh'])).stdout}'
              .trim()
              .split(',')
              .last
              .replaceAll('"', '');
      expect(account, startsWith('S-1-'));
      // Only the elevated windows_vpn_features case installs the service on a test machine.
      final service = await Process.run('sc.exe', ['qc', 'ElarniVPN']);
      expect(
        (await backend.control.systemInfo())['vpnService'],
        service.exitCode == 0 && '${service.stdout}'.contains(account),
      );
    },
    skip: !Platform.isWindows,
  );

  test('export refuses a catalog that restore would reject', () async {
    await backend.control.importClientProfiles(content: profile);
    // The importer keeps 256 characters of a name now; an older version
    // stored a longer one, which restore refuses.
    final committed = catalogMap(storedCatalog!['committed']);
    final source = catalogList(committed['subscriptions']).single;
    final node = catalogList(source['nodes']).single;
    storedCatalog = {
      ...storedCatalog!,
      'committed': {
        ...committed,
        'subscriptions': [
          {
            ...source,
            'nodes': [
              {...node, 'name': 'n' * 1025},
            ],
          },
        ],
      },
    };
    await backend.dispose();
    backend = createBackend();
    await expectLater(
      backend.control.exportCatalogBackup('synthetic backup password'),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'backup_unsupported',
        ),
      ),
    );
    expect(savedBackup, isNull);
  });

  test(
    'backup respects provider sharing restrictions and unknown subscriptions',
    () async {
      await backend.control.importClientProfiles(
        content: '#hide-url: yes\n$profile',
      );
      await expectLater(
        backend.control.exportCatalogBackup('synthetic backup password'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'sharing_disabled',
          ),
        ),
      );
      expect(savedBackup, isNull);
      await backend.control.deleteSubscription(
        (await backend.control.subscriptions()).subscriptions.single.id,
      );
      await backend.control.addSubscription(
        'http://127.0.0.1:${target.port}/not-approved',
      );
      await expectLater(
        backend.control.exportCatalogBackup('synthetic backup password'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'sharing_refresh_required',
          ),
        ),
      );
      expect(savedBackup, isNull);
    },
  );

  test(
    'Backup decoding excludes catalog edits and Stop cancels restoration',
    () async {
      await prepare();
      final source =
          (await backend.control.subscriptions()).subscriptions.single;
      final control = HeadlessControl(backend.request);
      const password = 'synthetic serialized restore password';
      final sealed = await control.call('exportCatalogBackup', {
        'password': password,
      });
      final before = jsonEncode(storedCatalog);
      launchEntered = Completer<void>();
      launchGate = Completer<void>();
      final gate = launchGate!;
      final restoration = expectLater(
        control.call('restoreCatalogBackup', {
          'password': password,
          'content': sealed['text'],
        }),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      await launchEntered!.future;
      try {
        await expectLater(
          backend.control.renameSubscription(source.id, 'Concurrent edit'),
          throwsA(
            isA<PlatformException>().having((e) => e.code, 'code', 'busy'),
          ),
        );
      } finally {
        final stopping = backend.control.disconnect();
        gate.complete();
        await restoration;
        expect(await stopping, 'disconnected');
      }
      expect(jsonEncode(storedCatalog), before);
    },
  );

  test(
    'new catalogs use system VPN; saved local proxy choices survive relaunch',
    () async {
      expect(initialSettings.xrayTunEnabled, isTrue);
      expect(initialSettings.httpInboundEnabled, isFalse);
      final saved = await backend.control.tunnelSettings();
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      expect((await backend.control.tunnelSettings()).toMap(), saved.toMap());
      expect(saved.xrayTunEnabled, isFalse);
      expect(saved.httpInboundEnabled, isTrue);
    },
  );

  test(
    'XHTTP fragmentation saves, starts the native helper and survives relaunch',
    () async {
      final imported = await backend.control.importClientProfiles(
        content: profile.replaceFirst(
          'security=none&type=tcp',
          'security=tls&type=xhttp&sni=fixture.test',
        ),
      );
      await backend.control.selectNode(
        imported.snapshot.subscriptions.single.nodes.single.id,
      );
      final settings = await backend.control.tunnelSettings();
      final enabled = settings.copyWith(
        fragmentationEnabled: true,
        fragmentLength: '50-150',
      );
      expect(
        (await backend.control.updateTunnelSettings(
          enabled,
        )).fragmentationEnabled,
        isTrue,
      );
      await backend.control.connect();
      expect(await backend.control.state(), 'connected');
      for (final value in [settings, enabled]) {
        final previous = lastProcess!;
        await backend.control.updateTunnelSettings(value);
        expect(lastProcess!.pid, isNot(previous.pid));
        expect(await previous.exitCode.timeout(const Duration(seconds: 10)), 0);
        expect(await backend.control.state(), 'connected');
      }
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      final restored = await backend.control.tunnelSettings();
      expect(restored.fragmentationEnabled, isTrue);
      expect(restored.fragmentLength, '50-150');
    },
  );

  test(
    'policy settings preserve runtime; memory settings restart it',
    () async {
      await prepare();
      await backend.control.connect();
      final runtime = lastProcess!;
      final settings = await backend.control.tunnelSettings();
      expect(settings.memoryLimitMB, 0);
      expect(settings.subscriptionAutoUpdateHours, 4);
      await backend.control.updateTunnelSettings(
        settings.copyWith(subscriptionAutoUpdateHours: 12),
      );
      expect(lastProcess!.pid, runtime.pid);
      expect(
        (await backend.control.tunnelSettings()).subscriptionAutoUpdateHours,
        12,
      );
      for (final invalid in [0, 169]) {
        await expectLater(
          backend.control.updateTunnelSettings(
            settings.copyWith(subscriptionAutoUpdateHours: invalid),
          ),
          throwsA(isA<PlatformException>()),
        );
        expect(
          (await backend.control.tunnelSettings()).subscriptionAutoUpdateHours,
          12,
        );
      }
      await backend.control.updateTunnelSettings(
        settings.copyWith(
          monitoringEnabled: !settings.monitoringEnabled,
          onDemandEnabled: !settings.onDemandEnabled,
          disconnectOnSleep: !settings.disconnectOnSleep,
          connectOnUntrustedWiFi: true,
          trustedWiFiNetworks: ['Home'],
        ),
      );
      expect(lastProcess!.pid, runtime.pid);
      expect(await backend.control.state(), 'connected');
      await checkSocks(settings.socksPort, target.port);
      await backend.control.updateTunnelSettings(
        settings.copyWith(memoryLimitMB: 128),
      );
      expect(lastProcess!.pid, isNot(runtime.pid));
      expect(await runtime.exitCode.timeout(const Duration(seconds: 10)), 0);
      await checkSocks(settings.socksPort, target.port);
    },
  );

  test(
    'joining an untrusted Wi-Fi network connects; trusted ones and a Stop stay',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      for (final names in [
        ['x' * 33],
        ['tab\there'],
      ]) {
        await expectLater(
          backend.control.updateTunnelSettings(
            settings.copyWith(trustedWiFiNetworks: names),
          ),
          throwsA(isA<PlatformException>()),
        );
      }
      wifi = (name: 'Cafe', denied: false);
      await backend.control.updateTunnelSettings(
        settings.copyWith(
          connectOnUntrustedWiFi: true,
          trustedWiFiNetworks: ['Home', 'Caf\u00e9 5G'],
        ),
      );
      Future<void> until(String state) async {
        for (var i = 0; i < 200 && await backend.control.state() != state; i++)
          await Future<void>.delayed(const Duration(milliseconds: 50));
        expect(await backend.control.state(), state);
      }

      // Turning it on while joined to an untrusted network counts as joining.
      await until('connected');
      await checkSocks(settings.socksPort, target.port);
      await backend.control.disconnect();
      wifi = (name: 'Caf\u00e9 5G', denied: false);
      await Future<void>.delayed(const Duration(milliseconds: 500));
      expect(await backend.control.state(), isNot('connected'));
      wifi = (name: 'Airport', denied: false);
      await until('connected');
      final restored = await backend.control.tunnelSettings();
      expect(restored.trustedWiFiNetworks, ['Home', 'Caf\u00e9 5G']);
    },
  );

  test(
    'the core log arrives redacted at its level and outlives the core',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      expect(settings.logLevel, 'warning');
      await expectLater(
        backend.control.updateTunnelSettings(
          settings.copyWith(logLevel: 'loud'),
        ),
        throwsA(isA<PlatformException>()),
      );
      Future<List<CatalogMap>> linesAfter(
        int after,
        bool Function(CatalogMap line) wanted,
      ) async {
        for (var attempt = 0; attempt < 100; attempt++) {
          final value = await backend.control.readLogs(after: after);
          final lines = [
            for (final line in value['entries']! as List) catalogMap(line),
          ];
          if (lines.any(wanted)) return lines;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        fail('no wanted log line after $after');
      }

      await backend.control.connect();
      var exited = false;
      unawaited(lastProcess!.exitCode.then((_) => exited = true));
      // Xray records its start as a warning.
      final started = await linesAfter(
        0,
        (line) =>
            line['level'] == 'warning' &&
            (line['text']! as String).endsWith(' started'),
      );
      final last = started.last['seq']! as int;
      await backend.control.updateTunnelSettings(
        settings.copyWith(logLevel: 'debug'),
      );
      expect(exited, isFalse, reason: 'a level change keeps the running core');
      expect((await backend.control.readLogs())['level'], 'debug');
      await backend.control.disconnect();
      expect(
        (await backend.control.readLogs())['entries'],
        isNotEmpty,
        reason: 'a stopped core keeps its lines',
      );
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      final debug = await linesAfter(
        last,
        (line) => line['level'] == 'info' || line['level'] == 'debug',
      );
      expect(debug.first['seq']! as int, greaterThan(last));
      expect(
        jsonEncode(await backend.control.readLogs()),
        isNot(contains(userID)),
      );
      await backend.control.saveLogs('Elarni log, level debug');
      expect(savedLogs, 'Elarni log, level debug');
    },
  );

  // A revision follows the compiled configuration, so it shows the setting reached the compiler.
  test(
    'the TLS fingerprint setting changes a TLS server\'s configuration',
    () async {
      final imported = await backend.control.importClientProfiles(
        content: profile.replaceFirst(
          'security=none&type=tcp',
          'security=tls&type=tcp&sni=fixture.test',
        ),
      );
      final id = imported.snapshot.subscriptions.single.nodes.single.id;
      await backend.control.selectNode(id);
      Future<String?> revision() async =>
          (await backend.control.subscriptions())
              .subscriptions
              .single
              .nodes
              .single
              .configurationRevision;
      final settings = await backend.control.tunnelSettings();
      expect(settings.tlsFingerprint, 'server');
      final first = await revision();
      final chosen = await backend.control.updateTunnelSettings(
        settings.copyWith(tlsFingerprint: 'firefox'),
      );
      expect(chosen.tlsFingerprint, 'firefox');
      final second = await revision();
      expect(second, isNot(first));
      expect(
        (await backend.control.tunnelSettings()).tlsFingerprint,
        'firefox',
      );
      // A hello the app does not offer is refused and the choice stays.
      await expectLater(
        backend.control.updateTunnelSettings(
          settings.copyWith(tlsFingerprint: 'edge'),
        ),
        throwsA(isA<PlatformException>()),
      );
      expect(
        (await backend.control.tunnelSettings()).tlsFingerprint,
        'firefox',
      );
      expect(await revision(), second);
    },
  );

  test('configuration revisions follow each compiled-settings edit', () async {
    await prepare();
    Future<String?> revision() async => (await backend.control.subscriptions())
        .subscriptions
        .single
        .nodes
        .single
        .configurationRevision;
    final settings = await backend.control.tunnelSettings();
    final first = await revision();
    await backend.control.updateTunnelSettings(
      settings.copyWith(subscriptionAutoUpdateHours: 12),
    );
    expect(await revision(), first);
    await backend.control.updateTunnelSettings(
      settings.copyWith(sniffingEnabled: !settings.sniffingEnabled),
    );
    final second = await revision();
    expect(second, isNot(first));
    // Reverting compares against the edited configuration, not a stale one.
    await backend.control.updateTunnelSettings(settings);
    expect(await revision(), isNot(second));
  });

  // What a direct test dials is kept for a configuration revision.
  test('a direct TCP test follows an edit of the server port', () async {
    await prepare();
    final node = (await backend.control.subscriptions())
        .subscriptions
        .single
        .nodes
        .single;
    Future<PingResult> direct() => backend.control.pingNode(
      node.id,
      protocol: 'tcp',
      method: 'GET',
      mode: 'default',
      timeout: 5,
      url: '',
    );
    expect((await direct()).status, 'success');
    final text = await backend.control.nodeConfig(node.id);
    final unused = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final closed = unused.port;
    await unused.close();
    final port = Uri.parse(profile).port;
    expect(text, contains('$port'));
    await backend.control.updateNodeConfig(
      node.id,
      text.replaceAll('$port', '$closed'),
    );
    await expectLater(
      direct(),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'ping_failed',
        ),
      ),
    );
    await backend.control.updateNodeConfig(node.id, text);
    expect((await direct()).status, 'success');
  });

  test(
    'a server config edit validates, applies live and stays hidden where the provider hides it',
    () async {
      await prepare();
      final node = (await backend.control.subscriptions())
          .subscriptions
          .single
          .nodes
          .single;
      Future<SubscriptionNode> current() async =>
          (await backend.control.subscriptions()).subscriptions
              .expand((group) => group.nodes)
              .singleWhere((other) => other.id == node.id);
      final text = await backend.control.nodeConfig(node.id);
      final config = catalogMap(jsonDecode(text));
      expect(catalogList(config['outbounds']).single['protocol'], 'vless');
      // Saving the shown text unchanged is not a configuration change.
      await backend.control.updateNodeConfig(node.id, text);
      expect(
        (await current()).configurationRevision,
        node.configurationRevision,
      );
      // Broken, serverless and multi-server edits change nothing.
      for (final edit in [
        '{',
        '{"outbounds": []}',
        jsonEncode([config, config]),
      ]) {
        await expectLater(
          backend.control.updateNodeConfig(node.id, edit),
          throwsA(isA<PlatformException>()),
        );
      }
      expect(jsonDecode(await backend.control.nodeConfig(node.id)), config);
      await backend.control.connect();
      expect(await backend.control.state(), 'connected');
      try {
        final edited = jsonDecode(text) as Map;
        // Disabled mux is the compiled default for this server, so turn it on.
        (edited['outbounds'] as List).single['mux'] = {
          'enabled': true,
          'concurrency': 4,
        };
        final saved = await backend.control.updateNodeConfig(
          node.id,
          jsonEncode(edited),
        );
        final after = saved.subscriptions.single.nodes.single;
        expect(after.id, node.id);
        expect(after.configurationRevision, isNot(node.configurationRevision));
        expect(
          jsonDecode(await backend.control.nodeConfig(node.id)),
          jsonDecode(jsonEncode(edited)),
        );
        // The running connection restarted on the edited config.
        expect(await backend.control.state(), 'connected');
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
      }
      final hidden = await backend.control.importClientProfiles(
        content:
            '#hide-url: yes\n${profile.replaceFirst('#Fixture', '#Hidden')}',
      );
      final hiddenID = hidden.snapshot.subscriptions.last.nodes.single.id;
      await expectLater(
        backend.control.nodeConfig(hiddenID),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'sharing_disabled',
          ),
        ),
      );
      await expectLater(
        backend.control.updateNodeConfig(hiddenID, text),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'sharing_disabled',
          ),
        ),
      );
    },
  );

  test(
    'VPN session survives stop/reconnect and ends with app disposal',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(xrayTunEnabled: true),
      );
      final events = File.fromUri(temporary.uri.resolve('vpn-session-events'));
      final owners = File.fromUri(temporary.uri.resolve('vpn-session-owners'));
      final stopGate = File.fromUri(temporary.uri.resolve('vpn-stop-gate'));
      final failStart = File.fromUri(temporary.uri.resolve('vpn-fail-start'));
      await useStub('''
import json, os, socket, subprocess, sys, time
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method in ('runVPN', 'stopVPN'):
        with open(${jsonEncode(events.path)}, 'a') as events: print(method, file=events)
    if method == 'runVPN':
        with open(${jsonEncode(owners.path)}, 'a') as owners: print(os.getpid(), file=owners)
        if os.path.exists(${jsonEncode(failStart.path)}):
            print(json.dumps({'success': False, 'error': 'connection_failed'}), flush=True)
            continue
        assert request['payload']['reuseSession']
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        while os.path.exists(${jsonEncode(stopGate.path)}): time.sleep(0.01)
        print(json.dumps({'event': 'metrics', 'data': {}}), flush=True)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      await backend.control.connect();
      final owner = lastProcess!;
      final id = (await backend.control.subscriptions()).selectedNodeId!;
      // Settings hide the test URL for TCP and ICMP, so it may be empty.
      await backend.control.pingNode(
        id,
        protocol: 'tcp',
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: '',
      );
      expect(await backend.control.state(), 'connected');
      expect(await events.readAsLines(), ['runVPN']);
      final icmp = backend.control.pingNode(
        id,
        protocol: 'icmp',
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: '',
      );
      if (Platform.isWindows || Platform.isLinux) {
        expect((await icmp).status, 'success');
      } else {
        await expectLater(
          icmp,
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'icmp_failed_restored',
            ),
          ),
        );
      }
      expect(await backend.control.state(), 'connected');
      expect(await events.readAsLines(), ['runVPN', 'stopVPN', 'runVPN']);
      expect((await owners.readAsLines()).toSet(), {owner.pid.toString()});
      await stopGate.writeAsString('hold stop acknowledgement');
      final cancelled = expectLater(
        backend.control.pingNode(
          id,
          protocol: 'icmp',
          method: 'GET',
          mode: 'default',
          timeout: 5,
          url: 'https://example.com/',
        ),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      Future<String>? stopping;
      try {
        for (var i = 0; i < 100; i++) {
          if ((await events.readAsLines()).length == 4) break;
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect((await events.readAsLines()).length, 4);
        await expectLater(
          backend.control.pingNode(
            id,
            protocol: 'tcp',
            method: 'GET',
            mode: 'default',
            timeout: 5,
            url: 'https://example.com/',
          ),
          throwsA(
            isA<PlatformException>().having((e) => e.code, 'code', 'busy'),
          ),
        );
        stopping = backend.control.disconnect();
      } finally {
        await stopGate.delete();
      }
      await stopping;
      await cancelled;
      expect(await backend.control.state(), 'disconnected');
      await expectClosed(settings.socksPort);
      await backend.control.connect();
      // Preparation still uses one-shot workers; readiness belongs to the saved session.
      expect(await backend.control.state(), 'connected');
      await failStart.writeAsString('refuse restoration');
      await expectLater(
        backend.control.pingNode(
          id,
          protocol: 'icmp',
          method: 'GET',
          mode: 'default',
          timeout: 5,
          url: 'https://example.com/',
        ),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'icmp_restore_failed',
          ),
        ),
      );
      expect(await backend.control.state(), 'failed');
      await expectClosed(settings.socksPort);
      expect((await backend.control.subscriptions()).selectedNodeId, id);
      await failStart.delete();
      // The helper answered the failed start, so its elevated owner serves
      // the next connect without a new consent prompt.
      expect(await backend.control.connect(), 'connected');
      expect((await owners.readAsLines()).toSet(), {owner.pid.toString()});
      await backend.control.disconnect();
      await backend.dispose();
      expect(await owner.exitCode.timeout(const Duration(seconds: 10)), 0);
      // The failed restoration runVPN answered directly (no tunnel started), so
      // cleanup sends no spurious stopVPN before the next connect reuses the session.
      expect(await events.readAsLines(), [
        'runVPN',
        'stopVPN',
        'runVPN',
        'stopVPN',
        'runVPN',
        'stopVPN',
        'runVPN',
        'runVPN',
        'stopVPN',
      ]);
    },
  );

  // While connected the VPN answers this app's own lookups, with Fake DNS
  // addresses that lead nowhere outside it, so a test of another server asks the core.
  test(
    'testing a server while connected resolves it through the core',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(xrayTunEnabled: true),
      );
      final lookups = File.fromUri(temporary.uri.resolve('vpn-lookups'));
      await useStub('''
import json, socket, subprocess, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'lookupHost':
        with open(${jsonEncode(lookups.path)}, 'a') as log: print(request['payload']['host'], file=log)
        print(json.dumps({'success': True, 'data': {'addresses': ['127.0.0.1']}}), flush=True)
        break
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      await backend.control.connect();
      final imported = await backend.control.importClientProfiles(
        content: profile
            .replaceFirst('127.0.0.1', 'server.invalid')
            .replaceFirst('#Fixture', '#Named'),
      );
      final named = imported.snapshot.subscriptions
          .expand((source) => source.nodes)
          .singleWhere((node) => node.name == 'Named')
          .id;
      final result = await backend.control.pingNode(
        named,
        protocol: 'tcp',
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: '',
      );
      expect(result.status, 'success');
      expect(await lookups.readAsLines(), ['server.invalid']);
      expect(await backend.control.state(), 'connected');
      await backend.control.disconnect();
    },
  );

  // The VPN also captures this app's own lookups, so a server reached through
  // the old tunnel, dead or alive, must not resolve its replacement.
  test(
    'switching VPN servers resolves the new server after the old tunnel stops',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(xrayTunEnabled: true),
      );
      final events = File.fromUri(temporary.uri.resolve('vpn-switch-events'));
      await useStub('''
import json, socket, subprocess, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    with open(${jsonEncode(events.path)}, 'a') as events: print(method, file=events)
    if method == 'runVPN':
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      await backend.control.connect();
      final port = Uri.parse(profile).port;
      final imported = await backend.control.importClientProfiles(
        content: jsonEncode({
          'remarks': 'Mapped',
          'dns': {
            'hosts': {'server.elarni.test': '127.0.0.1'},
          },
          'outbounds': [
            {
              'protocol': 'vless',
              'settings': {
                'vnext': [
                  {
                    'address': 'server.elarni.test',
                    'port': port,
                    'users': [
                      {'id': userID, 'encryption': 'none'},
                    ],
                  },
                ],
              },
            },
          ],
        }),
      );
      await backend.control.selectNode(
        imported.snapshot.subscriptions.single.nodes
            .singleWhere((node) => node.name == 'Mapped')
            .id,
      );
      expect(await backend.control.state(), 'connected');
      final log = await events.readAsLines();
      expect(log.where((method) => method.endsWith('VPN')), [
        'runVPN',
        'stopVPN',
        'runVPN',
      ]);
      expect(
        log.indexOf('profileHostMappings'),
        greaterThan(log.indexOf('stopVPN')),
      );
    },
  );

  // Regression: with the Kill switch setting, each restart the app made
  // (another server, a settings change, failover) lifted the kill switch with
  // the old tunnel, and traffic left outside until the next tunnel was up.
  test('a restart keeps the kill switch between its tunnels', () async {
    await prepare();
    final settings = (await backend.control.tunnelSettings()).copyWith(
      xrayTunEnabled: true,
      blockWithoutVPN: true,
      enforceRoutes: false,
    );
    await backend.control.updateTunnelSettings(settings);
    final events = File.fromUri(temporary.uri.resolve('vpn-hold-events'));
    final stopGate = File.fromUri(temporary.uri.resolve('vpn-hold-gate'));
    final noAnswer = File.fromUri(temporary.uri.resolve('vpn-hold-no-dns'));
    await useStub('''
import json, os, socket, subprocess, sys, time
listeners = []
def note(entry):
    with open(${jsonEncode(events.path)}, 'a') as events: print(entry, file=events)
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        note(method)
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        note('stopVPN hold' if request['payload'].get('hold') else method)
        for listener in listeners: listener.close()
        listeners.clear()
        while os.path.exists(${jsonEncode(stopGate.path)}): time.sleep(0.01)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'lookupHost':
        note(method + ' ' + request['payload']['host'])
        if os.path.exists(${jsonEncode(noAnswer.path)}):
            print(json.dumps({'success': False, 'error': 'dns_failed'}), flush=True)
        else:
            print(json.dumps({'success': True, 'data': {'addresses': ['127.0.0.1']}}), flush=True)
        break
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
    Future<String> named(String host, String name) async =>
        (await backend.control.importClientProfiles(
              content: profile
                  .replaceFirst('127.0.0.1', host)
                  .replaceFirst('#Fixture', '#$name'),
            )).snapshot.subscriptions
            .expand((source) => source.nodes)
            .singleWhere((node) => node.name == name)
            .id;
    final fixture = (await backend.control.subscriptions()).selectedNodeId!;
    await backend.control.connect();
    // Nothing resolves under the kept kill switch, so the next server's name
    // is looked up through the running tunnel before it stops.
    await backend.control.selectNode(await named('server.invalid', 'Named'));
    expect(await backend.control.state(), 'connected');
    expect(await events.readAsLines(), [
      'runVPN',
      'lookupHost server.invalid',
      'stopVPN hold',
      'runVPN',
    ]);
    // A settings change restarts on the same server.
    await backend.control.updateTunnelSettings(
      settings.copyWith(excludedRoutes: ['203.0.113.0/24']),
    );
    expect(await backend.control.state(), 'connected');
    expect((await events.readAsLines()).skip(4), [
      'lookupHost server.invalid',
      'stopVPN hold',
      'runVPN',
    ]);
    // A user's stop lifts the kill switch.
    await backend.control.disconnect();
    expect((await events.readAsLines()).skip(7), ['stopVPN']);

    // A disconnect during a restart: the stop that kept the kill switch is
    // followed by one that lifts it, or traffic stays blocked while disconnected.
    await events.delete();
    await backend.control.selectNode(fixture);
    await backend.control.connect();
    await stopGate.writeAsString('hold the restart stop');
    Future<void>? change;
    Future<String>? stopping;
    try {
      change = backend.control
          .updateTunnelSettings(settings)
          .then<void>((_) {}, onError: (Object _) {});
      for (var i = 0; i < 250; i++) {
        if ((await events.readAsLines()).contains('stopVPN hold')) break;
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect((await events.readAsLines()).last, 'stopVPN hold');
      stopping = backend.control.disconnect();
    } finally {
      await stopGate.delete();
    }
    await stopping;
    await change;
    expect(await backend.control.state(), 'disconnected');
    expect(await events.readAsLines(), ['runVPN', 'stopVPN hold', 'stopVPN']);

    // The running tunnel is dead and the next server's name was never
    // resolved: nothing can answer under the kill switch, so this one start
    // goes without it, as every restart did, instead of failing the switch.
    await events.delete();
    await backend.control.connect();
    await noAnswer.writeAsString('the tunnel answers no lookups');
    // A label over 63 characters is no DNS name, so this lookup fails by
    // itself, also on a network whose resolver answers every name.
    final unresolvable = '${'u' * 64}.invalid';
    final unknown = await named(unresolvable, 'Unknown');
    await expectLater(
      backend.control.selectNode(unknown),
      throwsA(isA<PlatformException>()),
    );
    expect(await backend.control.state(), 'connected');
    expect((await backend.control.subscriptions()).selectedNodeId, fixture);
    expect(await events.readAsLines(), [
      'runVPN',
      'lookupHost $unresolvable',
      'stopVPN hold',
      'stopVPN',
      'runVPN',
    ]);
    await backend.control.disconnect();
  });

  // A change of per-app routing used to stop the tunnel and start it again,
  // which cut every connection for about two seconds.
  test(
    'a per-app change reaches the running tunnel without a restart',
    () async {
      await prepare();
      final settings = (await backend.control.tunnelSettings()).copyWith(
        xrayTunEnabled: true,
        blockWithoutVPN: true,
        enforceRoutes: false,
      );
      await backend.control.updateTunnelSettings(settings);
      final events = File.fromUri(temporary.uri.resolve('vpn-reload-events'));
      final refuse = File.fromUri(temporary.uri.resolve('vpn-reload-refuse'));
      await useStub('''
import json, os, socket, subprocess, sys
listeners = []
running = None
def note(entry):
    with open(${jsonEncode(events.path)}, 'a') as events: print(entry, file=events)
# What a reload may not change: the request but its configuration, and the
# configuration but its routing rules and its outbounds after the first.
def frame(payload):
    config = json.loads(payload['configJSON'])
    rules = config.get('routing', {}).pop('rules', [])
    outbounds = config.pop('outbounds')
    rest = {key: value for key, value in payload.items() if key not in ('configJSON', 'reuseSession')}
    return json.dumps([rest, config, outbounds[0]], sort_keys=True), len(rules), len(outbounds)
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        note(method)
        running = frame(request['payload'])
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'reloadVPN':
        asked = frame(request['payload'])
        note('reloadVPN ' + ('same' if asked[0] == running[0] else 'other') + ' rules %+d outbounds %+d' % (asked[1] - running[1], asked[2] - running[2]))
        if os.path.exists(${jsonEncode(refuse.path)}):
            print(json.dumps({'success': False, 'error': 'vpn_reload_restart'}), flush=True)
        else:
            running = asked
            print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        note('stopVPN hold' if request['payload'].get('hold') else method)
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'lookupHost':
        note(method + ' ' + request['payload']['host'])
        print(json.dumps({'success': True, 'data': {'addresses': ['127.0.0.1']}}), flush=True)
        break
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      // A server by name: the reload must keep the address the tunnel started
      // with, and not look the name up again.
      final named =
          (await backend.control.importClientProfiles(
                content: profile
                    .replaceFirst('127.0.0.1', 'server.invalid')
                    .replaceFirst('#Fixture', '#Named'),
              )).snapshot.subscriptions
              .expand((source) => source.nodes)
              .singleWhere((node) => node.name == 'Named')
              .id;
      await backend.control.connect();
      await backend.control.selectNode(named);
      expect(await events.readAsLines(), [
        'runVPN',
        'lookupHost server.invalid',
        'stopVPN hold',
        'runVPN',
      ]);

      // One app leaves the tunnel: its rules and their outbound, with the same
      // listeners, login, server address and tunnel settings.
      final bypass = settings.copyWith(
        perAppMode: 'bypass',
        perAppProcesses: ['fixture.exe'],
      );
      expect(
        (await backend.control.updateTunnelSettings(bypass)).perAppProcesses,
        ['fixture.exe'],
      );
      expect(await backend.control.state(), 'connected');
      expect((await events.readAsLines()).skip(4), [
        'reloadVPN same rules +3 outbounds +1',
      ]);
      // The server ran on: it is as verified as it was, under its new revision.
      expect(
        (await backend.control.subscriptions()).subscriptions
            .expand((source) => source.nodes)
            .singleWhere((node) => node.id == named)
            .lastSuccessCurrent,
        true,
      );
      // And back.
      await backend.control.updateTunnelSettings(settings);
      expect(await backend.control.state(), 'connected');
      expect((await events.readAsLines()).skip(5), [
        'reloadVPN same rules -3 outbounds -1',
      ]);

      // A tunnel that cannot take the change is restarted, as before.
      await refuse.writeAsString('the core needs a restart');
      await backend.control.updateTunnelSettings(bypass);
      expect(await backend.control.state(), 'connected');
      expect((await backend.control.tunnelSettings()).perAppMode, 'bypass');
      expect((await events.readAsLines()).skip(6), [
        'reloadVPN same rules +3 outbounds +1',
        'lookupHost server.invalid',
        'stopVPN hold',
        'runVPN',
      ]);
      await refuse.delete();

      // A change of the tunnel's own settings is not offered to it.
      await backend.control.updateTunnelSettings(
        bypass.copyWith(excludedRoutes: ['203.0.113.0/24']),
      );
      expect((await events.readAsLines()).skip(10), [
        'lookupHost server.invalid',
        'stopVPN hold',
        'runVPN',
      ]);
      // Nor is a setting that is not per-app routing: only that one compiles
      // to rules alone, and the others would be prepared twice.
      await backend.control.updateTunnelSettings(
        bypass.copyWith(
          excludedRoutes: ['203.0.113.0/24'],
          sniffingEnabled: !bypass.sniffingEnabled,
        ),
      );
      expect((await events.readAsLines()).skip(13), [
        'lookupHost server.invalid',
        'stopVPN hold',
        'runVPN',
      ]);
      // Nor is a change of the routing profile: its rules are meant for the
      // connections that are open too, so the tunnel restarts with them.
      final source = (await backend.control.subscriptions()).subscriptions
          .singleWhere((source) => source.nodes.any((node) => node.id == named))
          .id;
      final route = (await backend.control.importRouting(
        jsonEncode({
          'Name': 'Direct site',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'DirectSites': ['full:direct.example'],
        }),
      )).profiles.single.id;
      await backend.control.assignRoutingProfile(source, route);
      expect(await backend.control.state(), 'connected');
      final routed = (await events.readAsLines()).skip(16).toList();
      expect(routed, isNot(contains(startsWith('reloadVPN'))));
      expect(routed.last, 'runVPN');
      await backend.control.disconnect();
      expect((await events.readAsLines()).last, 'stopVPN');
    },
  );

  // A refresh that took the server an app is routed through stopped the
  // tunnel, failed to start the new one and started the old one again: the
  // connection dropped at every scheduled retry, and the refresh never applied.
  test(
    'a scheduled refresh that drops a per-app server keeps the running tunnel',
    () async {
      var now = DateTime.now();
      await backend.dispose();
      backend = createBackend(
        clock: () => now,
        refreshInterval: const Duration(milliseconds: 50),
        // The stub listeners pass no traffic; the stub helper never exits.
        livenessTargets: const [],
        helperExitGrace: const Duration(milliseconds: 500),
      );
      final pinnedProfile = profile
          .replaceFirst(userID, '00000000-0000-4000-8000-000000000002')
          .replaceFirst('#Fixture', '#Pinned');
      var listed = true;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      feed.listen((request) async {
        request.response.write(listed ? '$profile\n$pinnedProfile' : profile);
        await request.response.close();
      });
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final nodes = (await backend.control.refreshSubscription(
        added.snapshot.subscriptions.single.id,
        challenge: added.warning!.challenge,
      )).snapshot.subscriptions.single.nodes;
      final pinned = nodes.singleWhere((node) => node.name == 'Pinned').id;
      await backend.control.selectNode(
        nodes.singleWhere((node) => node.name == 'Fixture').id,
      );
      final settings = (await backend.control.tunnelSettings()).copyWith(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['fixture.exe'],
        perAppTargets: {'fixture.exe': 'node:$pinned'},
      );
      await backend.control.updateTunnelSettings(settings);
      final events = File.fromUri(temporary.uri.resolve('vpn-pinned-events'));
      await useStub('''
import json, socket, subprocess, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method in ('runVPN', 'reloadVPN', 'stopVPN'):
        with open(${jsonEncode(events.path)}, 'a') as events: print(method, file=events)
    if method == 'runVPN':
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method in ('reloadVPN', 'stopVPN'):
        if method == 'stopVPN':
            for listener in listeners: listener.close()
            listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      final notices = <String>[];
      final noticed = Completer<String>();
      backend.control.setImportListener((notice) {
        if (notice == null) return;
        notices.add(notice);
        if (!noticed.isCompleted &&
            {
              'per_app_target_missing',
              'scheduled_refresh_failed',
            }.contains(notice))
          noticed.complete(notice);
      });
      try {
        await backend.control.connect();
        expect(await events.readAsLines(), ['runVPN']);
        // The provider drops the server; the scheduled refresh runs.
        listed = false;
        now = now.add(const Duration(hours: 5));
        expect(
          await noticed.future.timeout(
            const Duration(seconds: 20),
            onTimeout: () => fail('No scheduled refresh: $notices'),
          ),
          'per_app_target_missing',
        );
        // It applied and counts as a success, so it is not retried.
        final source = catalogList(
          catalogMap(storedCatalog!['committed'])['subscriptions'],
        ).single;
        expect(catalogList(source['nodes']).map((node) => node['name']), [
          'Fixture',
        ]);
        expect(source['failures'], 0);
        expect(
          (await backend.control.subscriptions()).subscriptions.single.nodes
              .map((node) => node.name),
          ['Fixture'],
        );
        // The running tunnel keeps its old configuration.
        expect(await backend.control.state(), 'connected');
        expect(await events.readAsLines(), ['runVPN']);

        // A change that restarts the tunnel needs the server, so it fails
        // before the tunnel stops.
        await expectLater(
          backend.control.updateTunnelSettings(
            settings.copyWith(excludedRoutes: ['203.0.113.0/24']),
          ),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'per_app_target_missing',
            ),
          ),
        );
        expect(await backend.control.state(), 'connected');
        expect(await events.readAsLines(), ['runVPN']);
        expect(
          (await backend.control.tunnelSettings()).excludedRoutes,
          settings.excludedRoutes,
        );
        expect(notices, ['per_app_target_missing']);

        // The next Connect names the app's rule.
        await backend.control.disconnect();
        await expectLater(
          backend.control.connect(),
          throwsA(
            isA<PlatformException>()
                .having((error) => error.code, 'code', 'per_app_target_missing')
                .having((error) => error.details, 'details', ['fixture.exe']),
          ),
        );
      } finally {
        backend.control.setImportListener(null);
      }
    },
  );

  // The same refresh with the tunnel down said nothing until a Connect failed.
  test(
    'a scheduled refresh that drops a per-app server while disconnected says so once',
    () async {
      var now = DateTime.now();
      await backend.dispose();
      backend = createBackend(
        clock: () => now,
        refreshInterval: const Duration(milliseconds: 50),
      );
      final pinnedProfile = profile
          .replaceFirst(userID, '00000000-0000-4000-8000-000000000002')
          .replaceFirst('#Fixture', '#Pinned');
      var listed = true;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      feed.listen((request) async {
        request.response.write(listed ? '$profile\n$pinnedProfile' : profile);
        await request.response.close();
      });
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final nodes = (await backend.control.refreshSubscription(
        added.snapshot.subscriptions.single.id,
        challenge: added.warning!.challenge,
      )).snapshot.subscriptions.single.nodes;
      final pinned = nodes.singleWhere((node) => node.name == 'Pinned').id;
      await backend.control.selectNode(
        nodes.singleWhere((node) => node.name == 'Fixture').id,
      );
      await backend.control.updateTunnelSettings(
        (await backend.control.tunnelSettings()).copyWith(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['fixture.exe'],
          perAppTargets: {'fixture.exe': 'node:$pinned'},
        ),
      );
      final notices = <String>[];
      var noticed = Completer<String?>();
      backend.control.setImportListener((notice) {
        if (notice != null) notices.add(notice);
        if (!noticed.isCompleted &&
            (notice == null ||
                {
                  'per_app_target_gone',
                  'scheduled_refresh_failed',
                }.contains(notice)))
          noticed.complete(notice);
      });
      try {
        expect(await backend.control.state(), isNot('connected'));
        // The provider drops the server; the scheduled refresh runs.
        listed = false;
        noticed = Completer<String?>();
        now = now.add(const Duration(hours: 5));
        expect(
          await noticed.future.timeout(
            const Duration(seconds: 20),
            onTimeout: () => fail('No scheduled refresh: $notices'),
          ),
          'per_app_target_gone',
        );
        expect(
          (await backend.control.subscriptions()).subscriptions.single.nodes
              .map((node) => node.name),
          ['Fixture'],
        );
        // The next refresh finds it gone already: nothing new to say.
        noticed = Completer<String?>();
        now = now.add(const Duration(hours: 5));
        await noticed.future.timeout(
          const Duration(seconds: 20),
          onTimeout: () => fail('No second scheduled refresh: $notices'),
        );
        expect(notices, ['per_app_target_gone']);
        await expectLater(
          backend.control.connect(),
          throwsA(
            isA<PlatformException>()
                .having((error) => error.code, 'code', 'per_app_target_missing')
                .having((error) => error.details, 'details', ['fixture.exe']),
          ),
        );
      } finally {
        backend.control.setImportListener(null);
      }
    },
  );

  // A per-app server whose name did not resolve was closed in the tunnel: the
  // app had no network, and nothing said why.
  test(
    'a per-app server that does not resolve is reported, and the tunnel starts',
    () async {
      await prepare();
      final named =
          (await backend.control.importClientProfiles(
                content: profile
                    .replaceFirst('127.0.0.1', 'server.invalid')
                    .replaceFirst('#Fixture', '#Named'),
              )).snapshot.subscriptions
              .expand((source) => source.nodes)
              .singleWhere((node) => node.name == 'Named')
              .id;
      await backend.control.updateTunnelSettings(
        (await backend.control.tunnelSettings()).copyWith(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['fixture.exe'],
          perAppTargets: {'fixture.exe': 'node:$named'},
        ),
      );
      final started = File.fromUri(temporary.uri.resolve('vpn-unresolved'));
      await useStub('''
import json, socket, subprocess, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        config = json.loads(request['payload']['configJSON'])
        with open(${jsonEncode(started.path)}, 'w') as started:
            json.dump([[outbound.get('tag'), outbound['protocol']] for outbound in config['outbounds']], started)
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      final notices = <String>[];
      backend.control.setImportListener((notice) {
        if (notice != null) notices.add(notice);
      });
      try {
        await backend.control.connect();
        expect(await backend.control.state(), 'connected');
        expect(notices, ['per_app_target_unresolved']);
        // Only the app's server is closed.
        final outbounds = (jsonDecode(await started.readAsString()) as List)
            .cast<List>();
        expect(outbounds.first.last, isNot('blackhole'));
        // The app's outbound is named after its settings: elarni-app-<hash>.
        final apps = outbounds.where(
          (outbound) => '${outbound.first}'.startsWith('elarni-app-'),
        );
        expect(apps, hasLength(1));
        expect(apps.single.last, 'blackhole');
        await backend.control.disconnect();
      } finally {
        backend.control.setImportListener(null);
      }
    },
  );

  // A per-app target's outbound is built alone, so a server that dials
  // through another one cannot be a target. The compiler's own status for it
  // reaches the save, which called it an unusable profile before.
  test('a chained per-app server is refused with its own code', () async {
    await prepare();
    final chained = jsonEncode([
      {
        'remarks': 'Chained',
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': '127.0.0.1',
                  'port': Uri.parse(profile).port,
                  'users': [
                    {'id': userID, 'encryption': 'none'},
                  ],
                },
              ],
            },
            'streamSettings': {
              'sockopt': {'dialerProxy': 'hop'},
            },
          },
          {'tag': 'hop', 'protocol': 'freedom'},
        ],
      },
    ]);
    final nodes = (await backend.control.importClientProfiles(
      content: chained,
    )).snapshot.subscriptions.single.nodes;
    expect(nodes.map((node) => node.name), ['Fixture', 'Chained']);
    final before = await backend.control.tunnelSettings();
    await expectLater(
      backend.control.updateTunnelSettings(
        before.copyWith(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['fixture.exe'],
          perAppTargets: {'fixture.exe': 'node:${nodes.last.id}'},
        ),
      ),
      throwsA(
        isA<PlatformException>()
            .having((error) => error.code, 'code', 'per_app_target_chained')
            // The window names the app, as it does for a server that is gone.
            .having((error) => error.details, 'details', ['fixture.exe']),
      ),
    );
    expect((await backend.control.tunnelSettings()).toMap(), before.toMap());
  });

  // A refresh that turns a per-app server into a chained server publishes
  // without rolling back, keeps the running tunnel while connected, emits its
  // notice, and refuses subsequent edits or connects naming the app.
  test('a refresh that chains a per-app server publishes while disconnected and connected, keeps the tunnel, and notices', () async {
    final port = Uri.parse(profile).port;
    CatalogMap serverJson(String remarks, String id, {bool chained = false}) => {
      'remarks': remarks,
      'outbounds': [
        {
          'tag': 'proxy', 'protocol': 'vless',
          'settings': {'vnext': [{'address': '127.0.0.1', 'port': port, 'users': [{'id': id, 'encryption': 'none'}]}]},
          if (chained) 'streamSettings': {'sockopt': {'dialerProxy': 'hop'}},
        },
        if (chained) {'tag': 'hop', 'protocol': 'freedom'},
      ],
    };
    var chained = false, dropOther = false;
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => feed.close(force: true));
    feed.listen((request) async {
      request.response.write(jsonEncode([
        serverJson('Fixture', userID),
        serverJson('Pinned', '00000000-0000-4000-8000-000000000002', chained: chained),
        if (!dropOther) serverJson('Other', '00000000-0000-4000-8000-000000000003'),
        serverJson('ChainedB', '00000000-0000-4000-8000-000000000004', chained: true),
      ]));
      await request.response.close();
    });
    final feedUrl = 'http://127.0.0.1:${feed.port}/feed';
    final added = await backend.control.addSubscription(feedUrl);
    final subId = added.snapshot.subscriptions.single.id;
    final nodes = (await backend.control.refreshSubscription(subId, challenge: added.warning!.challenge)).snapshot.subscriptions.single.nodes;
    final pinned = nodes.singleWhere((node) => node.name == 'Pinned').id;
    final other = nodes.singleWhere((node) => node.name == 'Other').id;
    final chainedB = nodes.singleWhere((node) => node.name == 'ChainedB').id;
    await backend.control.selectNode(nodes.singleWhere((node) => node.name == 'Fixture').id);
    final settings = (await backend.control.tunnelSettings()).copyWith(
      xrayTunEnabled: true, perAppMode: 'bypass', perAppProcesses: ['fixture.exe'], perAppTargets: {'fixture.exe': 'node:$pinned'},
    );
    await backend.control.updateTunnelSettings(settings);
    final notices = <String>[];
    backend.control.setImportListener((notice) { if (notice != null) notices.add(notice); });
    final chainedError = throwsA(isA<PlatformException>()
      .having((e) => e.code, 'code', 'per_app_target_chained')
      .having((e) => e.details, 'details', ['fixture.exe']));
    try {
      // Disconnected refresh turning the per-app target chained publishes and notices once, naming the app.
      chained = true;
      await backend.control.refreshSubscription(subId);
      expect(listenerNotice(notices.single), allOf(contains('fixture.exe'), contains('connects through another server')));
      await backend.control.refreshSubscription(subId);
      expect(notices, hasLength(1));
      await expectLater(backend.control.connect(), chainedError);

      // Disconnected edit preserves unrelated saves, but rejects A->B chained retargeting even with an unrelated missing target.
      await backend.control.updateTunnelSettings(settings.copyWith(excludedRoutes: ['203.0.113.0/24']));
      await backend.control.updateTunnelSettings(settings);
      await expectLater(backend.control.updateTunnelSettings(settings.copyWith(perAppTargets: {'fixture.exe': 'node:$chainedB'})), chainedError);
      await expectLater(backend.control.updateTunnelSettings(settings.copyWith(perAppProcesses: ['gone.exe', 'fixture.exe'], perAppTargets: {'gone.exe': 'node:missing-id', 'fixture.exe': 'node:$chainedB'})), chainedError);

      // Re-importing the existing subscription URL while disconnected routes through refresh handling & notices.
      for (final reimport in [() => backend.control.importClientProfiles(content: feedUrl), () => backend.control.addSubscription(feedUrl)]) {
        chained = false; await backend.control.refreshSubscription(subId); notices.clear();
        chained = true; await reimport();
        expect(listenerNotice(notices.single), contains('fixture.exe'));
      }

      // Refresh that both drops one target and chains another preserves both notices while disconnected.
      chained = false; await backend.control.refreshSubscription(subId);
      final both = settings.copyWith(perAppProcesses: ['other.exe', 'fixture.exe'], perAppTargets: {'other.exe': 'node:$other', 'fixture.exe': 'node:$pinned'});
      await backend.control.updateTunnelSettings(both);
      notices.clear(); dropOther = true; chained = true;
      await backend.control.refreshSubscription(subId);
      expect(listenerNotice(notices.single), allOf(contains('gone from its subscription'), contains('fixture.exe')));

      // Unchain, connect, then chain via refresh / re-import / combined missing+chained while connected: keeps running tunnel.
      dropOther = false; chained = false;
      final other2 = (await backend.control.refreshSubscription(subId)).snapshot.subscriptions.single.nodes.singleWhere((n) => n.name == 'Other').id;
      final both2 = both.copyWith(perAppTargets: {'other.exe': 'node:$other2', 'fixture.exe': 'node:$pinned'});
      await backend.control.updateTunnelSettings(both2);
      notices.clear();
      final events = File.fromUri(temporary.uri.resolve('vpn-chained-refresh-events'));
      await useStub('''
import json, socket, subprocess, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method in ('runVPN', 'reloadVPN', 'stopVPN'):
        with open(${jsonEncode(events.path)}, 'a') as events: print(method, file=events)
    if method == 'runVPN':
        for inbound in json.loads(request['payload']['configJSON'])['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                s = socket.socket(); s.bind(('127.0.0.1', inbound['port'])); s.listen(32); listeners.append(s)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method in ('reloadVPN', 'stopVPN'):
        if method == 'stopVPN':
            for s in listeners: s.close()
            listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line); child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close(); child.wait(timeout=10); break
''');
      await backend.control.connect();
      expect(await events.readAsLines(), ['runVPN']);
      chained = true;
      await backend.control.refreshSubscription(subId);
      expect(await backend.control.state(), 'connected');
      expect(await events.readAsLines(), ['runVPN']);
      expect(listenerNotice(notices.single), allOf(contains('fixture.exe'), contains('keeps the old settings')));

      // Non-refresh restart edit fails naming the app before stopping the tunnel.
      await expectLater(backend.control.updateTunnelSettings(both2.copyWith(excludedRoutes: ['203.0.113.0/24'])), chainedError);
      expect(await backend.control.state(), 'connected');
      expect(await events.readAsLines(), ['runVPN']);

      // Connected re-import of existing subscription URL & connected combined missing+chained keep tunnel and preserve notices.
      for (final (drop, action, expected) in [
        (false, () => backend.control.importClientProfiles(content: feedUrl), contains('keeps the old settings')),
        (true, () => backend.control.refreshSubscription(subId), contains('gone from its subscription')),
      ]) {
        dropOther = false; chained = false; await backend.control.refreshSubscription(subId); notices.clear();
        final eventCount = (await events.readAsLines()).length;
        dropOther = drop; chained = true; await action();
        expect(await backend.control.state(), 'connected');
        expect(await events.readAsLines(), hasLength(eventCount));
        expect(listenerNotice(notices.single), allOf(contains('fixture.exe'), expected));
        if (!drop) {
          // While fixture.exe is already blocked (restart == false), dropping other.exe still emits missing-target notice.
          notices.clear(); dropOther = true;
          await backend.control.refreshSubscription(subId);
          expect(await backend.control.state(), 'connected');
          expect(await events.readAsLines(), hasLength(eventCount));
          expect(listenerNotice(notices.single), contains('gone from its subscription'));
          dropOther = false; chained = false;
          final other3 = (await backend.control.refreshSubscription(subId)).snapshot.subscriptions.single.nodes.singleWhere((n) => n.name == 'Other').id;
          await backend.control.updateTunnelSettings(both2.copyWith(perAppTargets: {'other.exe': 'node:$other3', 'fixture.exe': 'node:$pinned'}));
        }
      }
      await backend.control.disconnect();
      await backend.control.updateTunnelSettings(settings);
      await expectLater(backend.control.connect(), chainedError);
    } finally {
      backend.control.setImportListener(null);
    }
  });

  test('addSubscription adds only what the shared reader calls a subscription', () async {
    await prepare();
    List<String> ids(SubscriptionSnapshot snapshot) => [for (final group in snapshot.subscriptions) group.id];
    final before = ids(await backend.control.subscriptions());
    final routes = (await backend.control.routingProfiles()).profiles.length;
    // A root http link is an HTTP proxy; a server's or a routing link is not a subscription either.
    for (final text in [
      'http://127.0.0.1:8080',
      'vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#Server',
      'happ://routing/onadd/e30=',
      'not a link',
    ]) {
      await expectLater(
        backend.control.addSubscription(text),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'not_subscription_url')),
        reason: text,
      );
    }
    expect(ids(await backend.control.subscriptions()), before);
    expect((await backend.control.routingProfiles()).profiles, hasLength(routes));
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => feed.close(force: true));
    feed.listen((request) async {
      request.response.write('socks://127.0.0.1:1085#Typed');
      await request.response.close();
    });
    // Typed with spaces around it, and again: one subscription.
    final added = await backend.control.addSubscription('  http://127.0.0.1:${feed.port}/feed  ');
    final id = added.snapshot.subscriptions.singleWhere((group) => !before.contains(group.id)).id;
    await backend.control.refreshSubscription(id, challenge: added.warning!.challenge);
    final again = await backend.control.addSubscription('http://127.0.0.1:${feed.port}/feed');
    final typed = again.snapshot.subscriptions.singleWhere((group) => !before.contains(group.id));
    expect(typed.id, id);
    expect(typed.nodes.single.name, 'Typed');
  });

  test('headless deleteNode, deleteNodes and deleteSubscription rewrite per-app targets to routing', () async {
    await prepare();
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => feed.close(force: true));
    feed.listen((request) async {
      request.response.write('socks://127.0.0.1:1085#Other');
      await request.response.close();
    });
    final added = await backend.control.addSubscription('http://127.0.0.1:${feed.port}/feed');
    final subBId = added.snapshot.subscriptions.firstWhere((g) => !g.isLocal).id;
    final subB = (await backend.control.refreshSubscription(
      subBId,
      challenge: added.warning!.challenge,
    )).snapshot.subscriptions.firstWhere((g) => g.id == subBId);
    final subA = (await backend.control.importClientProfiles(
      content: 'socks://127.0.0.1:1081#S1\nsocks://127.0.0.1:1082#S2\nsocks://127.0.0.1:1083#S3',
    )).snapshot.subscriptions.firstWhere((g) => g.isLocal);
    final n = subA.nodes.map((node) => node.id).toList();
    final otherId = subB.nodes.single.id;
    await backend.control.selectNode(n[0]);
    await backend.control.updateTunnelSettings(
      (await backend.control.tunnelSettings()).copyWith(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['a.exe', 'b.exe', 'c.exe', 'd.exe', 'e.exe'],
        perAppTargets: {'a.exe': 'node:${n[1]}', 'b.exe': 'node:${n[2]}', 'c.exe': 'node:${n[3]}', 'd.exe': 'node:${n[0]}', 'e.exe': 'node:$otherId'},
      ),
    );
    await backend.control.deleteNode(n[1]);
    expect((await backend.control.tunnelSettings()).perAppTargets['a.exe'], 'routing');
    await expectLater(backend.control.deleteNodes([n[2], n[0]]), throwsA(isA<PlatformException>()));
    expect((await backend.control.tunnelSettings()).perAppTargets['b.exe'], 'node:${n[2]}');
    await backend.control.deleteNodes([n[2], n[3]]);
    expect((await backend.control.tunnelSettings()).perAppTargets, {
      'a.exe': 'routing', 'b.exe': 'routing', 'c.exe': 'routing', 'd.exe': 'node:${n[0]}', 'e.exe': 'node:$otherId',
    });
    await backend.control.deleteSubscription(subB.id);
    expect((await backend.control.tunnelSettings()).perAppTargets['e.exe'], 'routing');
  });

  test('settings reject per-app proxy on own SOCKS or enabled HTTP port with per_app_proxy_own_port', () async {
    await prepare();
    final base = (await backend.control.tunnelSettings()).copyWith(
      xrayTunEnabled: true, httpInboundEnabled: false, perAppMode: 'bypass', perAppProcesses: ['z.exe', 'a.exe'],
    );
    await expectLater(
      backend.control.updateTunnelSettings(base.copyWith(perAppTargets: {
        'z.exe': 'proxy:socks5://127.0.0.1:${base.socksPort}',
        'a.exe': 'proxy:http://127.0.0.1:${base.socksPort}',
      })),
      throwsA(isA<PlatformException>()
          .having((e) => e.code, 'code', 'per_app_proxy_own_port')
          .having((e) => e.details, 'details', ['z.exe', 'a.exe'])),
    );
    final saved = await backend.control.updateTunnelSettings(
      base.copyWith(perAppTargets: {'a.exe': 'proxy:http://127.0.0.1:${base.httpPort}'}),
    );
    await expectLater(
      backend.control.updateTunnelSettings(saved.copyWith(httpInboundEnabled: true)),
      throwsA(isA<PlatformException>()
          .having((e) => e.code, 'code', 'per_app_proxy_own_port')
          .having((e) => e.details, 'details', ['a.exe'])),
    );
  });

  // A crashed Windows helper leaves its kill switch, which lets the next
  // helper through: clearing it before the reconnect let traffic out until the
  // new tunnel was up.
  test(
    'a reconnect keeps a crashed helper\'s block until its tunnel is up',
    () async {
      await prepare();
      await backend.control.updateTunnelSettings(
        (await backend.control.tunnelSettings()).copyWith(
          xrayTunEnabled: true,
          blockWithoutVPN: true,
          enforceRoutes: false,
        ),
      );
      final events = File.fromUri(temporary.uri.resolve('vpn-stale-events'));
      await useStub('''
import json, socket, subprocess, sys
listeners = []
def note(entry):
    with open(${jsonEncode(events.path)}, 'a') as events: print(entry, file=events)
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        note(method)
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        note(method)
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'clearVPNGuard':
        note(method)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
        break
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      staleGuard = true;
      await backend.control.connect();
      await backend.control.disconnect();
      expect(await events.readAsLines(), ['runVPN', 'stopVPN']);
      // No lookup is answered under it: a server name this app never resolved
      // has it cleared first, as every connect did.
      await events.delete();
      await backend.control.selectNode(
        (await backend.control.importClientProfiles(
              content: profile
                  .replaceFirst('127.0.0.1', 'localhost')
                  .replaceFirst('#Fixture', '#Named'),
            )).snapshot.subscriptions
            .expand((source) => source.nodes)
            .singleWhere((node) => node.name == 'Named')
            .id,
      );
      await backend.control.connect();
      await backend.control.disconnect();
      expect(await events.readAsLines(), [
        'clearVPNGuard',
        'runVPN',
        'stopVPN',
      ]);
    },
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  // Sleep cancels an ICMP probe's stop or restore without disconnecting; the
  // stopped VPN must not stay in a transitional state that refuses Connect.
  for (final gated in ['stopVPN', 'runVPN']) {
    test(
      'sleep during an ICMP probe\'s $gated leaves the VPN connectable',
      () async {
        await prepare();
        final settings = await backend.control.tunnelSettings();
        await backend.control.updateTunnelSettings(
          settings.copyWith(xrayTunEnabled: true),
        );
        final events = File.fromUri(temporary.uri.resolve('vpn-sleep-events'));
        final gate = File.fromUri(temporary.uri.resolve('vpn-sleep-gate'));
        if (await events.exists()) await events.delete();
        await useStub('''
import json, os, socket, subprocess, sys, time
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method in ('runVPN', 'stopVPN'):
        with open(${jsonEncode(events.path)}, 'a') as events: print(method, file=events)
        while method == ${jsonEncode(gated)} and os.path.exists(${jsonEncode(gate.path)}): time.sleep(0.01)
    if method == 'runVPN':
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
        await backend.control.connect();
        final id = (await backend.control.subscriptions()).selectedNodeId!;
        await gate.writeAsString('hold $gated');
        final ping = backend.control.pingNode(
          id,
          protocol: 'icmp',
          method: 'GET',
          mode: 'default',
          timeout: 5,
          url: '',
        );
        final reached = gated == 'stopVPN' ? 2 : 3;
        for (var i = 0; i < 500; i++) {
          if ((await events.readAsLines()).length == reached) break;
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect((await events.readAsLines()).length, reached);
        // Sleep can end the probe before the gate opens: the expectation
        // listens first, or the error would be uncaught.
        final cancelled = expectLater(
          ping,
          throwsA(
            isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
          ),
        );
        await backend.handleSleep(true);
        await gate.delete();
        await cancelled;
        await backend.handleSleep(false);
        expect(await backend.control.state(), 'failed');
        await backend.control.connect();
        expect(await backend.control.state(), 'connected');
      },
    );
  }

  test('an unencrypted link to a public address names its reason', () async {
    await expectLater(
      backend.control.importClientProfiles(
        content:
            'vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?encryption=none&type=tcp&security=none#Plain',
      ),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'unencrypted_server',
        ),
      ),
    );
  });

  test(
    'file and QR imports use the native decoder and retain the catalog on cancel',
    () async {
      final file = File.fromUri(
        temporary.uri.resolve('profile with spaces.txt'),
      );
      await file.writeAsString(profile);
      pickedPath = file.path;
      final fromFile = await backend.control.importClientProfiles(
        source: 'file',
      );
      expect(pickedImage, false);
      expect(
        fromFile.snapshot.subscriptions.single.nodes.single.name,
        'Fixture',
      );
      pickedPath = File('test/windows_profile_qr.png').absolute.path;
      final fromQR = await backend.control.importClientProfiles(
        source: 'qrImage',
      );
      expect(pickedImage, true);
      expect(fromQR.snapshot.subscriptions.single.nodes.map((n) => n.name), [
        'Fixture',
        'QR fixture',
      ]);
      final qr = fromQR.snapshot.subscriptions.single.nodes.last;
      expect(qr.name, 'QR fixture');
      // The camera reads the same QR, which the group would skip as known.
      await backend.control.deleteNode(qr.id);
      final fromCamera = await backend.control.importClientProfiles(
        source: 'camera',
      );
      final cameraID = fromCamera.snapshot.subscriptions.single.nodes.last.id;
      expect(cameraID, isNot(qr.id));
      expect(fromCamera.snapshot.subscriptions.single.nodes.length, 2);
      final route = {
        'Name': 'File route',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['full:example.com'],
      };
      await file.writeAsString(jsonEncode(route));
      pickedPath = file.path;
      await backend.control.importClientProfiles(source: 'file');
      expect(
        (await backend.control.routingProfiles()).profiles.single.name,
        'File route',
      );
      await backend.control.importClientProfiles(
        content: base64Encode(
          utf8.encode(jsonEncode({...route, 'Name': 'Base64 route'})),
        ),
      );
      expect(
        (await backend.control.routingProfiles()).profiles.map((p) => p.name),
        contains('Base64 route'),
      );
      pickedPath = File('test/windows_routing_qr.png').absolute.path;
      await backend.control.importClientProfiles(source: 'qrImage');
      expect(
        (await backend.control.routingProfiles()).profiles.map((p) => p.name),
        contains('QR route'),
      );
      expect(pickedImage, true);
      await backend.control.importClientProfiles(source: 'camera');
      expect(
        (await backend.control.routingProfiles()).profiles.map((p) => p.name),
        contains('QR route'),
      );
      pickedPath = null;
      await expectLater(
        backend.control.importClientProfiles(source: 'file'),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .last
            .id,
        cameraID,
      );
      pickedPath = file.path; // Valid text is not a QR image.
      await expectLater(
        backend.control.importClientProfiles(source: 'qrImage'),
        throwsA(isA<PlatformException>()),
      );
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .last
            .id,
        cameraID,
      );
    },
  );

  test(
    'labelled subscription QR images and camera frames import the same URL as pasted links',
    () async {
      final paths = <String>[];
      String? providerTitle;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      final url = 'http://127.0.0.1:${feed.port}/sub/token?key=a%2Bb%23c';
      final labelled = '$url#QR%20subscription';
      feed.listen((request) async {
        paths.add(request.uri.toString());
        if (providerTitle != null)
          request.response.headers.set('Profile-Title', providerTitle);
        request.response.write(profile);
        await request.response.close();
      });
      final generator = await Process.start(
        corePath,
        const [],
        environment: coreEnvironment,
      );
      unawaited(generator.stderr.drain<void>());
      final output = generator.stdout.transform(utf8.decoder).join();
      generator.stdin.writeln(
        jsonEncode({
          'apiVersion': 1,
          'method': 'clientQR',
          'payload': {'text': labelled},
        }),
      );
      final generated = catalogMap(
        jsonDecode(await output.timeout(const Duration(seconds: 10))),
      );
      await generator.stdin.close();
      expect(await generator.exitCode, 0);
      expect(generated['success'], true);
      final image = File.fromUri(
        temporary.uri.resolve('labelled-subscription.png'),
      );
      await image.writeAsBytes(
        base64Decode(catalogMap(generated['data'])['png']! as String),
      );
      pickedPath = image.path;

      for (final source in ['qrImage', 'camera', 'text']) {
        providerTitle = source == 'qrImage' ? null : 'Fixture provider';
        var imported = await backend.control.importClientProfiles(
          source: source,
          content: source == 'text' ? labelled : null,
        );
        final id = imported.snapshot.subscriptions.single.id;
        if (imported.warning != null) {
          expect(paths, isEmpty);
          imported = await backend.control.refreshSubscription(
            id,
            challenge: imported.warning!.challenge,
          );
        }
        expect(imported.warning, isNull);
        final group = imported.snapshot.subscriptions.single;
        expect(group.name, providerTitle ?? 'QR subscription');
        expect(group.nodes.single.name, 'Fixture');
        expect(
          catalogList(
            catalogMap(storedCatalog!['committed'])['subscriptions'],
          ).single['url'],
          url,
        );
      }
      expect(paths, List.filled(3, '/sub/token?key=a%2Bb%23c'));
      final id =
          (await backend.control.subscriptions()).subscriptions.single.id;
      expect(
        catalogList(
          catalogMap(storedCatalog!['committed'])['subscriptions'],
        ).single['manualName'],
        isNull,
      );
      await backend.control.renameSubscription(id, 'My VPN');
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (method, payload) async => {},
      );
      providerTitle = 'Updated provider';
      final refreshed = await backend.control.refreshSubscription(id);
      expect(refreshed.snapshot.subscriptions.single.name, 'My VPN');
      expect(
        (await backend.control.renameSubscription(
          id,
          '   ',
        )).subscriptions.single.name,
        'Updated provider',
      );
      providerTitle = null;
      expect(
        (await backend.control.refreshSubscription(
          id,
        )).snapshot.subscriptions.single.name,
        'QR subscription',
      );
    },
  );

  test('local imports join one group and keep each server once', () async {
    final routing =
        'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode({
          'Name': 'Import route',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'DirectSites': ['full:example.com'],
        })))}';
    final first = (await backend.control.importClientProfiles(
      content: '$profile\n$routing',
    )).snapshot.subscriptions.single;
    // A renamed copy of a server is the same server; another port is not.
    final other = Uri.parse(
      profile,
    ).replace(port: 1, fragment: 'Other').toString();
    final joined = (await backend.control.importClientProfiles(
      content: '$routing\n${profile.replaceFirst('#Fixture', '#Copy')}\n$other',
    )).snapshot.subscriptions.single;
    expect(joined.id, first.id);
    expect(joined.name, 'Local profiles');
    expect(joined.nodes.map((node) => node.name), ['Fixture', 'Other']);
    expect(joined.nodes.first.id, first.nodes.single.id);
    expect(first.nodes.single.protocol, 'VLESS');
    expect(first.nodes.single.transport, 'tcp');
    expect(first.nodes.single.security, 'none');
    final routes = await backend.control.routingProfiles();
    expect(routes.profiles.length, 1);
    expect(routes.assignments.keys, [first.id]);
    await backend.control.renameSubscription(first.id, 'My servers');
    final again = (await backend.control.importClientProfiles(
      content: other,
    )).snapshot.subscriptions.single;
    expect(again.name, 'My servers');
    expect(again.nodes.map((node) => node.id), joined.nodes.map((n) => n.id));
    await backend.control.selectNode(first.nodes.single.id);
    await backend.control.connect();
    await checkSocks(
      (await backend.control.tunnelSettings()).socksPort,
      target.port,
    );
  });

  test(
    'server IP choices survive refresh and relaunch without changing other servers',
    () async {
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      feed.listen((request) async {
        request.response.write(profile);
        await request.response.close();
      });
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/fixture',
      );
      await backend.control.refreshSubscription(
        added.snapshot.subscriptions.single.id,
        challenge: added.warning!.challenge,
      );
      final first =
          (await backend.control.subscriptions()).subscriptions.single;
      final a = first.nodes.single.id;
      await backend.control.selectNode(a);
      final imported = await backend.control.importClientProfiles(
        content: profile.replaceFirst('#Fixture', '#Second'),
      );
      final b = imported.snapshot.subscriptions.last.nodes.single.id;
      final settings = await backend.control.tunnelSettings();
      expect(first.nodes.single.ipPreference, isNull);
      await backend.control.setNodeIPPreference(a, 'ipv4');
      await backend.control.setNodeIPPreference(b, 'automatic');
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      final previousProcess = lastProcess!;
      await backend.control.selectNode(b);
      expect(lastProcess!.pid, isNot(previousProcess.pid));
      await checkSocks(settings.socksPort, target.port);
      rejectNextCommit = true;
      await expectLater(
        backend.control.setNodeIPPreference(b, 'ipv4'),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'storage_unavailable',
          ),
        ),
      );
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .last
            .nodes
            .single
            .ipPreference,
        'automatic',
      );
      await checkSocks(settings.socksPort, target.port);
      await backend.control.disconnect();
      await backend.control.setNodeIPPreference(b, 'ipv6');
      await expectLater(
        backend.control.setNodeIPPreference(b, 'invalid'),
        throwsA(isA<PlatformException>()),
      );
      final refreshed = await backend.control.refreshSubscription(first.id);
      expect(
        refreshed.snapshot.subscriptions.first.nodes.single.ipPreference,
        'ipv4',
      );
      expect(
        refreshed.snapshot.subscriptions.last.nodes.single.ipPreference,
        'ipv6',
      );
      expect(
        (await backend.control.tunnelSettings()).toMap(),
        settings.toMap(),
      );
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      final restored = await backend.control.subscriptions();
      expect(restored.selectedNodeId, b);
      expect(restored.subscriptions.map((s) => s.nodes.single.ipPreference), [
        'ipv4',
        'ipv6',
      ]);
      await backend.control.setNodeIPPreference(a, null);
      expect(
        (await backend.control.refreshSubscription(
          first.id,
        )).snapshot.subscriptions.first.nodes.single.ipPreference,
        isNull,
      );
    },
  );

  test('group selection changes live traffic and survives reimport', () async {
    final port = Uri.parse(profile).port;
    final clash =
        '''
proxies:
  - {name: working, type: vless, server: 127.0.0.1, port: $port, uuid: $userID, tls: false}
proxy-groups:
  - {name: PROXY, type: select, proxies: [working, REJECT]}
rules:
  - MATCH,PROXY
''';
    final imported = await backend.control.importClientProfiles(content: clash);
    final node = imported.snapshot.subscriptions.single.nodes.single;
    expect(node.groups.single.selected, 'working');
    await backend.control.selectNode(node.id);
    await backend.control.connect();
    final settings = await backend.control.tunnelSettings();
    await checkSocks(settings.socksPort, target.port);
    final rejected = await backend.control.selectProfileGroup(
      node.id,
      'PROXY',
      'REJECT',
    );
    expect(
      rejected
          .snapshot
          .subscriptions
          .single
          .nodes
          .single
          .groups
          .single
          .selected,
      'REJECT',
    );
    final before = targetRequests;
    await checkHTTPRejected(settings.httpPort, target.port);
    expect(targetRequests, before);
    // The local group already has this profile, so importing it again keeps it.
    final repeated = await backend.control.importClientProfiles(content: clash);
    expect(repeated.snapshot.subscriptions.single.nodes.single.id, node.id);
    expect(
      repeated
          .snapshot
          .subscriptions
          .single
          .nodes
          .single
          .groups
          .single
          .selected,
      'REJECT',
    );
    await backend.control.selectProfileGroup(node.id, 'PROXY', 'working');
    await checkSocks(settings.socksPort, target.port);
    await expectLater(
      backend.control.selectProfileGroup(node.id, 'PROXY', 'missing'),
      throwsA(isA<PlatformException>()),
    );
    await checkSocks(settings.socksPort, target.port);
  });

  if (Platform.isWindows) {
    test(
      'Windows DPAPI catalog persists through relaunch and excludes a second app',
      () async {
        final cache = await temporary.createTemp('encrypted catalog ');
        DesktopProxy persistent() => DesktopProxy(
          corePath: corePath,
          domainPath: domainPath,
          platformIO: (_, _) async => {},
          startProcess: (path) => Process.start(
            path,
            const [],
            environment: {'LOCALAPPDATA': cache.path},
          ),
        );
        final settings = await backend.control.tunnelSettings();
        await backend.dispose();
        backend = persistent();
        expect((await backend.control.tunnelSettings()).xrayTunEnabled, isTrue);
        await backend.control.updateTunnelSettings(settings);
        await prepare();
        final selected = (await backend.control.subscriptions()).selectedNodeId;
        final other = persistent();
        try {
          await expectLater(
            other.control.subscriptions(),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'storage_busy',
              ),
            ),
          );
        } finally {
          await other.dispose();
        }
        await backend.dispose();
        final ciphertext = await File(
          '${cache.path}/Elarni/catalog.dpapi',
        ).readAsBytes();
        expect(
          utf8.decode(ciphertext, allowMalformed: true),
          isNot(contains(userID)),
        );
        backend = persistent();
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          selected,
        );
        expect(
          (await backend.control.tunnelSettings()).socksPort,
          settings.socksPort,
        );
        expect(
          (await backend.control.tunnelSettings()).xrayTunEnabled,
          isFalse,
        );
        await backend.control.connect();
        await checkSocks(settings.socksPort, target.port);
      },
    );

    test('Windows catalog saves reuse the storage lease core', () async {
      final cache = await temporary.createTemp('leased catalog ');
      var launches = 0;
      DesktopProxy leased() => DesktopProxy(
        corePath: corePath,
        domainPath: domainPath,
        platformIO: (_, _) async => {},
        startProcess: (path) {
          launches++;
          return Process.start(
            path,
            const [],
            environment: {'LOCALAPPDATA': cache.path},
          );
        },
      );
      final first = leased();
      try {
        final settings = await first.control.tunnelSettings();
        final before = launches;
        // A disconnected settings change saves a checkpoint, then the commit.
        // Each core launch costs about 0.5 s on a slow Windows host.
        await first.control.updateTunnelSettings(
          settings.copyWith(memoryLimitMB: 128),
        );
        expect(launches, before);
        // So does Connect's DNS guard check. No node is selected, so Connect
        // stops at invalid_profile; a lease that refused the check would end.
        await expectLater(
          first.control.connect(),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'invalid_profile',
            ),
          ),
        );
        await first.control.disconnect();
        expect(launches, before);
        expect((await first.control.tunnelSettings()).memoryLimitMB, 128);
      } finally {
        await first.dispose();
      }
      // A writer outside the lease moves the revision under the next save.
      Future<CatalogMap> outside(String method, CatalogMap payload) async {
        final core = await Process.start(
          corePath,
          const [],
          environment: {'LOCALAPPDATA': cache.path},
        );
        core.stdin.writeln(
          jsonEncode({'apiVersion': 1, 'method': method, 'payload': payload}),
        );
        await core.stdin.flush();
        final reply = await core.stdout
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first;
        await core.stdin.close();
        await core.exitCode;
        return catalogMap(catalogMap(jsonDecode(reply))['data']);
      }

      final second = leased();
      try {
        final settings = await second.control.tunnelSettings();
        expect(settings.memoryLimitMB, 128);
        final stored = await outside('loadCatalog', {});
        await outside('saveCatalog', {
          'revision': stored['revision'],
          'catalog': stored['catalog'],
        });
        await expectLater(
          second.control.updateTunnelSettings(
            settings.copyWith(memoryLimitMB: 256),
          ),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'storage_conflict',
            ),
          ),
        );
        // A rejected save is a reply: the lease, and the storage, stay usable.
        expect((await second.control.tunnelSettings()).memoryLimitMB, 128);
      } finally {
        await second.dispose();
      }
    });

    // A lease core that ended (a missed reply after a slow resume ends it)
    // used to stop the VPN and refuse every command until a restart.
    test('a lost storage lease is taken again; the VPN stays up', () async {
      final cache = await temporary.createTemp('lost lease ');
      final cores = <Process>[];
      final settings = await backend.control.tunnelSettings();
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        domainPath: domainPath,
        platformIO: (_, _) async => {},
        startProcess: (path) async {
          final core = await Process.start(
            path,
            const [],
            environment: {'LOCALAPPDATA': cache.path},
          );
          cores.add(core);
          return core;
        },
      );
      await backend.control.updateTunnelSettings(settings);
      await prepare();
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      // The first core took the lease when the catalog loaded.
      cores.first.kill();
      await cores.first.exitCode;
      expect(await backend.control.state(), 'connected');
      final node = (await backend.control.subscriptions()).selectedNodeId!;
      await backend.control.setNodeFavorite(node, true);
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single
            .favorite,
        isTrue,
      );
      expect(await backend.control.state(), 'connected');
      await checkSocks(settings.socksPort, target.port);
    });
  }

  // Recording which server connected is bookkeeping; a storage hiccup there
  // used to stop the connection it recorded.
  test('a refused save after Connect keeps the connection up', () async {
    await prepare();
    final settings = await backend.control.tunnelSettings();
    // Connect saves its intent first; the commit after the core starts
    // records the server.
    launchEntered = Completer<void>();
    unawaited(launchEntered!.future.then((_) => rejectNextCommit = true));
    expect(await backend.control.connect(), 'connected');
    expect(rejectNextCommit, isFalse, reason: 'a commit was refused');
    final node = catalogList(
      catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single['nodes'],
    ).single;
    expect(node['lastSuccessAt'], isNull, reason: 'the record was refused');
    await checkSocks(settings.socksPort, target.port);
  });

  test(
    'a fresh install refuses local programs without its generated login',
    () async {
      // Other local apps must not use the listeners unasked (v2rayNG #5457).
      expect(initialSettings.inboundAuthEnabled, isTrue);
      expect(initialSettings.inboundCredentialsConfigured, isTrue);
      await prepare();
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(inboundAuthEnabled: true),
      );
      expect(await backend.control.connect(), 'connected');
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        settings.socksPort,
      );
      final input = StreamIterator<int>(socket.expand((chunk) => chunk));
      try {
        socket.add([5, 1, 0]);
        expect(await readBytes(input, 2).timeout(const Duration(seconds: 3)), [
          5,
          255,
        ]);
      } finally {
        socket.destroy();
      }
      // The login the app shows is the one the listener takes.
      final login = await backend.control.inboundCredentials();
      expect(login.keys, unorderedEquals(['username', 'password']));
      final user = utf8.encode(login['username']!);
      final pass = utf8.encode(login['password']!);
      final signedIn = await Socket.connect(
        InternetAddress.loopbackIPv4,
        settings.socksPort,
      );
      final reply = StreamIterator<int>(signedIn.expand((chunk) => chunk));
      try {
        signedIn.add([5, 1, 2]);
        expect(await readBytes(reply, 2).timeout(const Duration(seconds: 3)), [
          5,
          2,
        ]);
        signedIn.add([1, user.length, ...user, pass.length, ...pass]);
        expect(await readBytes(reply, 2).timeout(const Duration(seconds: 3)), [
          1,
          0,
        ]);
      } finally {
        signedIn.destroy();
      }
      await backend.control.disconnect();
    },
  );

  test(
    'real import, atomic rejection, SOCKS and HTTP traffic, stop and reconnect',
    () async {
      await prepare();
      final selected = (await backend.control.subscriptions()).selectedNodeId;
      // A line the core cannot read is skipped and the rest import; the server
      // already imported stays one server.
      final mixed = await backend.control.importClientProfiles(
        content: '$profile\nprivate-secret-invalid',
      );
      expect(mixed.snapshot.subscriptions.single.nodes.single.name, 'Fixture');
      expect(mixed.snapshot.selectedNodeId, selected);
      // With nothing it can read, the import is refused and changes nothing.
      await expectLater(
        backend.control.importClientProfiles(content: 'private-secret-invalid'),
        throwsA(isA<PlatformException>()),
      );
      expect((await backend.control.subscriptions()).selectedNodeId, selected);
      await expectLater(
        backend.control.importClientProfiles(
          content: 'tg://proxy?server=127.0.0.1&port=443&secret=invalid',
        ),
        throwsA(isA<PlatformException>()),
      );
      expect((await backend.control.subscriptions()).selectedNodeId, selected);
      final settings = await backend.control.tunnelSettings();
      await expectLater(
        backend.control.updateTunnelSettings(settings.copyWith(allowLAN: true)),
        throwsA(isA<PlatformException>()),
      );
      expect((await backend.control.routingProfiles()).profiles, isEmpty);
      expect(await backend.control.connect(), 'connected');
      await expectLater(
        backend.control.connect(),
        throwsA(isA<PlatformException>()),
      );
      await backend.control.importClientProfiles(content: profile);
      expect((await backend.control.selectNode(selected!)).state, 'connected');
      final before = targetRequests;
      await checkSocks(
        settings.socksPort,
        target.port,
      ).timeout(const Duration(seconds: 10));
      final client = HttpClient()
        ..findProxy = (_) => 'PROXY 127.0.0.1:${settings.httpPort}';
      try {
        final response = await (await client.getUrl(
          Uri.parse('http://127.0.0.1:${target.port}/fixture'),
        )).close();
        expect(response.statusCode, 200);
        expect(await utf8.decoder.bind(response).join(), body);
      } finally {
        client.close(force: true);
      }
      expect(targetRequests, before + 2);
      expect(await backend.control.disconnect(), 'disconnected');
      await expectClosed(settings.socksPort);
      await expectClosed(settings.httpPort);
      expect(await backend.control.disconnect(), 'disconnected');
      expect(await backend.control.connect(), 'connected');
      await backend.dispose();
      await expectClosed(settings.socksPort);
      await expectClosed(settings.httpPort);
    },
  );

  test(
    'System proxy mode points the OS at an open HTTP listener while connected',
    () async {
      final os = FakeSystemProxy()..current = {'port': 1};
      final backup = File.fromUri(temporary.uri.resolve('system-proxy.json'));
      // A run that crashed left the OS proxy on its listener.
      await backup.writeAsString(
        jsonEncode({
          'port': 1,
          'previous': {'user': 'pac'},
        }),
      );
      await backend.dispose();
      backend = createBackend(systemProxy: SystemProxySession(os, backup));
      await prepare();
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);

      // Login and HTTP are off; System proxy mode needs neither choice.
      final settings = (await backend.control.tunnelSettings()).copyWith(
        httpInboundEnabled: false,
        systemProxyEnabled: true,
      );
      await backend.control.updateTunnelSettings(settings);
      expect(os.current, {'user': 'pac'}, reason: 'only a connection sets it');
      expect(await backend.control.connect(), 'connected');
      expect(os.current, {'port': settings.httpPort});
      final client = HttpClient()
        ..findProxy = (_) => 'PROXY 127.0.0.1:${settings.httpPort}';
      try {
        final response = await (await client.getUrl(
          Uri.parse('http://127.0.0.1:${target.port}/fixture'),
        )).close();
        expect(response.statusCode, 200);
        expect(await utf8.decoder.bind(response).join(), body);
      } finally {
        client.close(force: true);
      }
      expect(await backend.control.disconnect(), 'disconnected');
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);
      await expectClosed(settings.httpPort);
      // A server test runs its own core, which must leave the HTTP port alone.
      final occupied = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        settings.httpPort,
      );
      try {
        final probe = await backend.control.pingNode(
          (await backend.control.subscriptions()).selectedNodeId!,
          protocol: 'proxy',
          method: 'GET',
          mode: 'default',
          timeout: 5,
          url: 'http://127.0.0.1:${target.port}/fixture',
          expectedStatus: 200,
          expectedBody: body,
        );
        expect(probe.status, 'success');
      } finally {
        await occupied.close();
      }

      // Local proxy only keeps the user's choices and the OS setting.
      await backend.control.updateTunnelSettings(
        settings.copyWith(systemProxyEnabled: false),
      );
      expect(await backend.control.connect(), 'connected');
      expect(os.current, {'user': 'pac'});
      await expectClosed(settings.httpPort);
      expect(await backend.control.disconnect(), 'disconnected');

      // Quitting gives the setting back while the connection still runs.
      await backend.control.updateTunnelSettings(settings);
      expect(await backend.control.connect(), 'connected');
      expect(os.current, {'port': settings.httpPort});
      await backend.releaseSystemProxy();
      expect(os.current, {'user': 'pac'});
      expect(await backend.control.state(), 'connected');
    },
  );

  // System proxy mode runs no elevated helper, so its kill switch is the OS
  // proxy setting itself, left on the closed listener.
  test(
    'System proxy mode keeps the OS proxy on its closed listener under the kill switch',
    () async {
      final os = FakeSystemProxy();
      final backup = File.fromUri(temporary.uri.resolve('system-proxy.json'));
      await backend.dispose();
      backend = createBackend(systemProxy: SystemProxySession(os, backup));
      await prepare();
      final messages = <String>[];
      backend.control.setImportListener((message) {
        if (message != null) messages.add(message);
      });
      final settings = (await backend.control.tunnelSettings()).copyWith(
        systemProxyEnabled: true,
        blockWithoutVPN: true,
      );
      await backend.control.updateTunnelSettings(settings);
      expect(await backend.control.connect(), 'connected');
      expect(os.current, {'port': settings.httpPort});
      lastProcess!.kill();
      await lastProcess!.exitCode;
      await Future<void>.delayed(Duration.zero);
      expect(messages, contains('connection_stopped_proxy_blocked'));
      expect(messages, isNot(contains('connection_stopped')));
      // A catalog edit moves the setting to where the state puts it, as the
      // next tick does: failed, or already starting again, it stays.
      final id = (await backend.control.subscriptions()).selectedNodeId!;
      await backend.control.setNodeFavorite(id, true);
      expect(os.current, {'port': settings.httpPort});
      expect(await backup.exists(), isTrue);

      // Disconnecting lifts the block.
      expect(await backend.control.disconnect(), 'disconnected');
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);

      // A port another program holds is never made the system proxy.
      final occupied = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        settings.httpPort,
      );
      try {
        await expectLater(
          backend.control.connect(),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'listener_unavailable',
            ),
          ),
        );
        expect(await backend.control.state(), 'failed');
        expect(os.current, {'user': 'pac'});
      } finally {
        await occupied.close();
      }
      expect(await backend.control.disconnect(), 'disconnected');
    },
  );

  // Without the kill switch, too, the setting stays on Elarni while a running
  // connection restarts: apps would go direct for those seconds. A first start
  // still waits for its listener, and a stopped connection gives it back.
  test(
    'System proxy mode keeps the OS proxy on its listener through a restart',
    () async {
      final os = FakeSystemProxy();
      final backup = File.fromUri(temporary.uri.resolve('system-proxy.json'));
      // Moved on, it has the next sync read the setting back, which shows
      // that a tick ran.
      var now = Duration.zero;
      await backend.dispose();
      backend = createBackend(
        systemProxy: SystemProxySession(os, backup, clock: () => now),
      );
      await prepare();
      final messages = <String>[];
      backend.control.setImportListener((message) {
        if (message != null) messages.add(message);
      });
      final settings = (await backend.control.tunnelSettings()).copyWith(
        systemProxyEnabled: true,
      );
      expect(settings.blockWithoutVPN, isFalse);
      await backend.control.updateTunnelSettings(settings);

      // Runs [start] with its runtime launch held, in connecting, until
      // [whileHeld] returns. Configuration checks launch cores before it.
      Future<T> held<T>(
        Future<T> Function() start,
        Future<void> Function() whileHeld,
      ) async {
        launchGate = Completer<void>();
        launchEntered = Completer<void>();
        final started = start();
        try {
          for (;;) {
            await launchEntered!.future.timeout(const Duration(seconds: 10));
            if (await backend.control.state() == 'connecting') break;
            final gate = launchGate!;
            launchEntered = Completer<void>();
            launchGate = Completer<void>();
            gate.complete();
          }
          await whileHeld();
        } finally {
          final gate = launchGate!;
          launchGate = launchEntered = null;
          gate.complete();
        }
        return started;
      }

      // A first start points the setting once its listener is up; the 1 Hz
      // sync leaves it alone meanwhile.
      expect(
        await held(backend.control.connect, () async {
          await Future<void>.delayed(const Duration(milliseconds: 1500));
          expect(os.current, {'user': 'pac'});
        }),
        'connected',
      );
      expect(os.current, {'port': settings.httpPort});

      // A settings change restarts the core.
      await held(
        () => backend.control.updateTunnelSettings(
          settings.copyWith(httpInboundEnabled: !settings.httpInboundEnabled),
        ),
        () async {
          // Restoring the user's setting would read it as well.
          final reading = os.reading = Completer<void>();
          now += const Duration(seconds: 30);
          await reading.future.timeout(const Duration(seconds: 5));
          await Future<void>.delayed(Duration.zero);
          expect(os.current, {'port': settings.httpPort});
        },
      );
      expect(await backend.control.state(), 'connected');
      expect(os.current, {'port': settings.httpPort});
      expect(os.writes, isEmpty, reason: 'the user setting never came back');
      expect(messages, isEmpty);

      // A connection that stopped by itself gives the user's setting back.
      lastProcess!.kill();
      await lastProcess!.exitCode;
      await Future<void>.delayed(Duration.zero);
      expect(messages, contains('connection_stopped'));
      final id = (await backend.control.subscriptions()).selectedNodeId!;
      await backend.control.setNodeFavorite(id, true);
      expect(await backend.control.state(), 'failed');
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);
      expect(await backend.control.disconnect(), 'disconnected');
    },
  );

  test(
    'occupied listener fails startup without replacing the selected profile',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      final occupied = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        settings.httpPort,
      );
      final selected = (await backend.control.subscriptions()).selectedNodeId;
      final before = launches;
      try {
        await expectLater(
          backend.control.connect(),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'listener_unavailable',
            ),
          ),
        );
        expect(launches, before, reason: 'the port is checked before launch');
        expect(await backend.control.state(), 'failed');
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          selected,
        );
        await expectClosed(settings.socksPort);
      } finally {
        await occupied.close();
      }
      expect(await backend.control.connect(), 'connected');
    },
  );

  // Holds [port] in another program until the returned function, or the
  // test's end, releases it. Within this process the Dart VM refuses a second
  // bind itself, without the OS error a user would get.
  Future<Future<void> Function()> holdPort(int port) async {
    final holder = await Process.start(python, [
      '-c',
      "import socket, sys; s = socket.socket(); s.bind(('127.0.0.1', $port)); "
          "s.listen(); print('ready', flush=True); sys.stdin.read()",
    ]);
    unawaited(holder.stderr.drain<void>());
    Future<void> release() async {
      holder.kill();
      await holder.exitCode;
    }

    addTearDown(release);
    expect(
      await holder.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first
          .timeout(const Duration(seconds: 10)),
      'ready',
    );
    return release;
  }

  // F-26: Windows had reserved the default ports for Hyper-V, WSL or Docker.
  // Connect failed with a code alone and the log stayed empty.
  for (final http in [false, true]) {
    test(
      'a ${http ? 'HTTP' : 'SOCKS'} port another program holds fails Connect naming it',
      () async {
        await prepare();
        final settings = await backend.control.tunnelSettings();
        expect(settings.httpInboundEnabled, isTrue);
        final port = http ? settings.httpPort : settings.socksPort;
        final release = await holdPort(port);
        final before = launches;
        await expectLater(
          backend.control.connect(),
          throwsA(
            isA<PlatformException>()
                .having((e) => e.code, 'code', 'listener_unavailable')
                .having((e) => e.details, 'details', port)
                .having((e) => e.message, 'message', 'taken'),
          ),
        );
        expect(launches, before, reason: 'the port is checked before launch');
        expect(await backend.control.state(), 'failed');
        // One line per failed start, with the OS error.
        final code = Platform.isWindows
            ? 10048
            : Platform.isLinux
            ? 98
            : 48;
        expect(
          [
            for (final line
                in (await backend.control.readLogs())['entries']! as List)
              if ((catalogMap(line)['text']! as String).contains('$port'))
                [catalogMap(line)['level'], catalogMap(line)['text']],
          ],
          [
            [
              'error',
              'Local proxy port $port cannot be used: taken (OS error $code).',
            ],
          ],
        );
        await release();
        expect(await backend.control.connect(), 'connected');
        await checkSocks(settings.socksPort, target.port);
      },
    );
  }

  // The port failure outlived the start it came from: a later Connect that
  // failed for another reason still counted as one, and System proxy mode
  // dropped its Block without VPN, so apps went direct.
  test(
    'a failure after a held port keeps the Block without VPN system proxy and no longer names the port',
    () async {
      final os = FakeSystemProxy();
      final backup = File.fromUri(temporary.uri.resolve('system-proxy.json'));
      await backend.dispose();
      backend = createBackend(systemProxy: SystemProxySession(os, backup));
      Map<String, Object?> server(String name, String address) => {
        'remarks': name,
        // '#3' answers NXDOMAIN from the profile's own hosts table.
        if (address != '127.0.0.1')
          'dns': {
            'hosts': {address: '#3'},
          },
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': address,
                  'port': Uri.parse(profile).port,
                  'users': [
                    {'id': userID, 'encryption': 'none'},
                  ],
                },
              ],
            },
          },
        ],
      };
      final imported = await backend.control.importClientProfiles(
        content: jsonEncode([
          server('Working', '127.0.0.1'),
          server('Unresolved', 'server.elarni.test'),
        ]),
      );
      final nodes = imported.snapshot.subscriptions.single.nodes;
      await backend.control.selectNode(
        nodes.singleWhere((node) => node.name == 'Working').id,
      );
      final settings = (await backend.control.tunnelSettings()).copyWith(
        systemProxyEnabled: true,
        blockWithoutVPN: true,
      );
      await backend.control.updateTunnelSettings(settings);

      // A held port fails the start, and the OS proxy is not pointed at the
      // program that holds it.
      final release = await holdPort(settings.httpPort);
      await expectLater(
        backend.control.connect(),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'listener_unavailable',
          ),
        ),
      );
      expect(await backend.control.state(), 'failed');
      expect(os.current, {'user': 'pac'});
      expect((await backend.control.automationStatus())['listener'], {
        'port': settings.httpPort,
        'reason': 'taken',
      });

      // A selection made while failed starts nothing, so the port failure
      // still stands for the state.
      await backend.control.selectNode(
        nodes.singleWhere((node) => node.name == 'Unresolved').id,
      );
      expect(await backend.control.state(), 'failed');
      expect(os.current, {'user': 'pac'});

      // Freed, the next start fails on the server name, which is looked up
      // before the ports: the block holds, and the status names no port.
      await release();
      await expectLater(
        backend.control.connect(),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'connection_failed',
          ),
        ),
      );
      expect(await backend.control.state(), 'failed');
      expect(os.current, {'port': settings.httpPort});
      expect(
        await backend.control.automationStatus(),
        isNot(contains('listener')),
      );

      expect(await backend.control.disconnect(), 'disconnected');
      expect(os.current, {'user': 'pac'});
      expect(await backup.exists(), isFalse);
    },
  );

  // The held port's line, the log's only trace of it, was written only when
  // the failure differed from the one before: never after a level of None
  // was raised, and not again after Disconnect.
  test(
    'a held port is logged once the log level allows it, and again after Disconnect',
    () async {
      await prepare();
      final settings = (await backend.control.tunnelSettings()).copyWith(
        logLevel: 'none',
      );
      await backend.control.updateTunnelSettings(settings);
      final port = settings.socksPort;
      final code = Platform.isWindows
          ? 10048
          : Platform.isLinux
          ? 98
          : 48;
      final line = [
        'error',
        'Local proxy port $port cannot be used: taken (OS error $code).',
      ];
      Future<List<Object?>> lines() async => [
        for (final entry
            in (await backend.control.readLogs())['entries']! as List)
          if ((catalogMap(entry)['text']! as String).contains('$port'))
            [catalogMap(entry)['level'], catalogMap(entry)['text']],
      ];
      Future<void> failsOnPort() => expectLater(
        backend.control.connect(),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'listener_unavailable',
          ),
        ),
      );

      final release = await holdPort(port);
      await failsOnPort();
      expect(await lines(), isEmpty, reason: 'None keeps no line');

      await backend.control.updateTunnelSettings(
        settings.copyWith(logLevel: 'error'),
      );
      await failsOnPort();
      expect(await lines(), [line]);
      // A retry that fails the same way adds none.
      await failsOnPort();
      expect(await lines(), [line]);

      // Disconnect ends the streak: the next failure is logged again.
      expect(await backend.control.disconnect(), 'disconnected');
      await failsOnPort();
      expect(await lines(), [line, line]);

      await release();
      expect(await backend.control.connect(), 'connected');
    },
  );

  // F-26: recovery retried such a port every minute for hours (497 attempts)
  // and ended "exhausted", which named neither the port nor why. The program
  // holding it can exit at any time, so recovery keeps its schedule; its
  // status names the port, and the log says why once.
  test(
    'recovery keeps retrying a held local port and connects once it is free',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
      );
      // A backup, so a move to it would show. Nothing listens on port 1.
      final backup = Uri.parse(
        profile,
      ).replace(port: 1, fragment: 'Backup').toString();
      final imported = await backend.control.importClientProfiles(
        content: '$profile\n$backup',
      );
      final group = imported.snapshot.subscriptions.single;
      final primary = group.nodes.singleWhere((n) => n.name == 'Fixture').id;
      final other = group.nodes.singleWhere((n) => n.name == 'Backup').id;
      await backend.control.selectNode(primary);
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.orderedFallback,
          subscriptionId: group.id,
          nodeIds: [primary, other],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: 'http://127.0.0.1:${target.port}/fixture',
              expectedStatus: 200,
              expectedBody: body,
            ),
          ],
        ),
      );
      final settings = await backend.control.tunnelSettings();
      final release = await holdPort(settings.socksPort);
      // The saved connection at the next start, as after a reboot: nobody
      // presses Connect.
      await backend.dispose();
      storedCatalog!['committed'] = {
        ...catalogMap(storedCatalog!['committed']),
        'connectionIntent': true,
      };
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
      );
      Future<Map<String, Object?>> statusOnce(
        bool Function(Map<String, Object?> status) reached,
      ) async {
        for (var i = 0; i < 150; i++) {
          final status = await backend.control.automationStatus();
          if (reached(status)) return status;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        fail(
          'recovery did not get there: '
          '${await backend.control.automationStatus()}',
        );
      }

      // Two attempts failed one second apart, and the next is due in four.
      final status = await statusOnce(
        (status) =>
            (status['attempts']! as int) >= 2 && status['pendingRetry'] == true,
      );
      expect(status['attempts'], 2);
      expect(status['status'], 'listener_unavailable');
      expect(status['listener'], {
        'port': settings.socksPort,
        'reason': 'taken',
      });
      expect(await backend.control.state(), 'failed');
      expect((await backend.control.subscriptions()).selectedNodeId, primary);
      final code = Platform.isWindows
          ? 10048
          : Platform.isLinux
          ? 98
          : 48;
      expect(
        [
          for (final line
              in (await backend.control.readLogs())['entries']! as List)
            if ((catalogMap(line)['text']! as String).contains(
              '${settings.socksPort}',
            ))
              [catalogMap(line)['level'], catalogMap(line)['text']],
        ],
        [
          [
            'error',
            'Local proxy port ${settings.socksPort} cannot be used: taken '
                '(OS error $code).',
          ],
        ],
        reason: 'one line for the streak, not one per attempt',
      );

      // The program holding it exits, and the next attempt connects.
      await release();
      await statusOnce((status) => !status.containsKey('listener'));
      for (
        var i = 0;
        i < 150 && await backend.control.state() != 'connected';
        i++
      )
        await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(await backend.control.state(), 'connected');
      await checkSocks(settings.socksPort, target.port);
      expect((await backend.control.subscriptions()).selectedNodeId, primary);
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  test(
    'unexpected helper death clears connected state and permits explicit retry',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      expect(await backend.control.connect(), 'connected');
      lastProcess!.kill();
      await lastProcess!.exitCode;
      await Future<void>.delayed(Duration.zero);
      expect(await backend.control.state(), 'failed');
      await expectClosed(settings.socksPort);
      expect(await backend.control.connect(), 'connected');
    },
  );

  // On the TUN a dead helper leaves its fail-closed DNS guard, so an edit that
  // restarts nothing must not report the connection as ready again.
  test('a catalog edit after a helper death keeps the failed state', () async {
    await prepare();
    expect(await backend.control.connect(), 'connected');
    lastProcess!.kill();
    await lastProcess!.exitCode;
    await Future<void>.delayed(Duration.zero);
    expect(await backend.control.state(), 'failed');
    final id = (await backend.control.subscriptions()).selectedNodeId!;
    await backend.control.setNodeFavorite(id, true);
    expect(await backend.control.state(), 'failed');
  });

  // Only the Kill switch setting keeps the guard after a broker exit.
  test('a VPN crash claims a block only when the kill switch is on', () async {
    await prepare();
    final messages = <String>[];
    backend.control.setImportListener((message) {
      if (message != null) messages.add(message);
    });
    final policies = File.fromUri(temporary.uri.resolve('vpn-route-policies'));
    await useStub('''
import json, socket, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    if request['method'] != 'runVPN':
        print(json.dumps({'success': True, 'data': {}}), flush=True)
        continue
    with open(${jsonEncode(policies.path)}, 'a') as policies:
        print(json.dumps(request['payload']['routePolicy']), file=policies)
    for inbound in json.loads(request['payload']['configJSON'])['inbounds']:
        if inbound['protocol'] in ('socks', 'http'):
            listener = socket.socket()
            listener.bind(('127.0.0.1', inbound['port']))
            listener.listen(32)
            listeners.append(listener)
    print(json.dumps({'success': True, 'data': {}}), flush=True)
''');
    final settings = await backend.control.tunnelSettings();
    for (final block in [false, true]) {
      await backend.control.updateTunnelSettings(
        settings.copyWith(
          xrayTunEnabled: true,
          blockWithoutVPN: block,
          answerInbound: block,
        ),
      );
      expect(await backend.control.connect(), 'connected');
      lastProcess!.kill();
      await lastProcess!.exitCode;
      await Future<void>.delayed(Duration.zero);
      expect(await backend.control.state(), 'failed');
    }
    // The helper also gets the Linux setting that answers inbound connections.
    for (final key in ['blockWithoutVPN', 'answerInbound'])
      expect(
        (await policies.readAsLines()).map(
          (line) => (jsonDecode(line) as Map)[key],
        ),
        [false, true],
      );
    expect(messages, [
      'connection_stopped_repair',
      'connection_stopped_blocked',
    ]);
  });

  // A tunnel that ends by itself (its core stopped) leaves the elevated helper
  // waiting, so the reconnect needs no new consent prompt.
  test('a VPN tunnel that ends by itself keeps its helper', () async {
    await prepare();
    final messages = <String>[];
    backend.control.setImportListener((message) {
      if (message != null) messages.add(message);
    });
    final settings = await backend.control.tunnelSettings();
    await backend.control.updateTunnelSettings(
      settings.copyWith(xrayTunEnabled: true),
    );
    final events = File.fromUri(temporary.uri.resolve('vpn-lost-events'));
    final lose = File.fromUri(temporary.uri.resolve('vpn-lose-tunnel'));
    await useStub('''
import json, os, socket, sys, threading, time
listeners = []
output = threading.Lock()
def send(value):
    with output: print(json.dumps(value), flush=True)
def lose():
    while not os.path.exists(${jsonEncode(lose.path)}): time.sleep(0.01)
    for listener in listeners: listener.close()
    listeners.clear()
    # Windows refuses the removal while the test still has the file open.
    while True:
        try:
            os.unlink(${jsonEncode(lose.path)})
            break
        except PermissionError: time.sleep(0.01)
    send({'event': 'stopped'})
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method in ('runVPN', 'stopVPN'):
        with open(${jsonEncode(events.path)}, 'a') as events: print(method, os.getpid(), file=events)
    if method == 'runVPN':
        for inbound in json.loads(request['payload']['configJSON'])['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        threading.Thread(target=lose, daemon=True).start()
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
    send({'success': True, 'data': {}})
''');
    expect(await backend.control.connect(), 'connected');
    final owner = lastProcess!;
    await lose.writeAsString('end the tunnel');
    for (var i = 0; i < 200; i++) {
      if (await backend.control.state() == 'failed') break;
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(await backend.control.state(), 'failed');
    expect(messages, ['connection_stopped_repair']);
    await expectClosed(settings.socksPort);
    expect(await backend.control.connect(), 'connected');
    await backend.control.disconnect();
    await backend.dispose();
    expect(await owner.exitCode.timeout(const Duration(seconds: 10)), 0);
    expect(await events.readAsLines(), [
      'runVPN ${owner.pid}',
      'runVPN ${owner.pid}',
      'stopVPN ${owner.pid}',
    ]);
  });

  // A VPN helper under Block traffic without VPN that logs each tunnel command
  // with its stop's flag, each guard clear and the end of its input. Its tunnel
  // ends by itself each time the returned lose file appears, and it declines a
  // guard clear while the decline file exists.
  Future<({File events, File lose, File decline, List<String> messages})>
  useBlockingHelper() async {
    await prepare();
    final messages = <String>[];
    backend.control.setImportListener((message) {
      if (message != null) messages.add(message);
    });
    await backend.control.updateTunnelSettings(
      (await backend.control.tunnelSettings()).copyWith(
        xrayTunEnabled: true,
        blockWithoutVPN: true,
        enforceRoutes: false,
      ),
    );
    final events = File.fromUri(temporary.uri.resolve('vpn-block-events'));
    final lose = File.fromUri(temporary.uri.resolve('vpn-block-lose'));
    final decline = File.fromUri(temporary.uri.resolve('vpn-block-decline'));
    // The files outlive the test that wrote them.
    for (final file in [events, lose, decline]) {
      if (await file.exists()) await file.delete();
    }
    await useStub('''
import json, os, socket, sys, threading, time
listeners = []
tunnel = False
output = threading.Lock()
def note(entry):
    with open(${jsonEncode(events.path)}, 'a') as events: print(entry, file=events)
def send(value):
    with output: print(json.dumps(value), flush=True)
def lose():
    while True:
        while not os.path.exists(${jsonEncode(lose.path)}): time.sleep(0.01)
        for listener in listeners: listener.close()
        listeners.clear()
        # Windows refuses the removal while the test still has the file open.
        while True:
            try:
                os.unlink(${jsonEncode(lose.path)})
                break
            except PermissionError: time.sleep(0.01)
        send({'event': 'stopped'})
threading.Thread(target=lose, daemon=True).start()
for line in sys.stdin:
    request = json.loads(line)
    method, payload = request['method'], request['payload']
    if method == 'clearVPNGuard':
        note(method)
        if os.path.exists(${jsonEncode(decline.path)}):
            send({'success': False, 'error': 'elevation_denied'})
        else:
            send({'success': True, 'data': {}})
        sys.exit(0)
    # Other commands, such as the retiring of routing files at start, are not the tunnel's.
    if method in ('runVPN', 'stopVPN'):
        note(' '.join([method] + [flag for flag in ('hold', 'release') if payload.get(flag)]))
    if method == 'runVPN':
        tunnel = True
        for inbound in json.loads(payload['configJSON'])['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
    send({'success': True, 'data': {}})
if tunnel: note('closed')
''');
    return (events: events, lose: lose, decline: decline, messages: messages);
  }

  Future<void> untilFailed() async {
    for (var i = 0; i < 200; i++) {
      if (await backend.control.state() == 'failed') break;
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(await backend.control.state(), 'failed');
  }

  // Regression: with Block traffic without VPN, Disconnect after a tunnel that
  // ended by itself showed Disconnected while the helper kept the block, so the
  // device stayed offline until Connect, Repair VPN setup or a restart.
  test('Disconnect lifts the block a lost tunnel kept', () async {
    final (:events, :lose, decline: _, :messages) = await useBlockingHelper();
    expect(await backend.control.connect(), 'connected');
    await lose.writeAsString('end the tunnel');
    await untilFailed();
    expect(messages, ['connection_stopped_blocked']);
    expect(await backend.control.disconnect(), 'disconnected');
    // Nothing is left to lift, so another Disconnect sends nothing.
    expect(await backend.control.disconnect(), 'disconnected');
    expect(await events.readAsLines(), ['runVPN', 'stopVPN release']);
    // The user's stop of a running tunnel says so too.
    expect(await backend.control.connect(), 'connected');
    expect(await backend.control.disconnect(), 'disconnected');
    expect((await events.readAsLines()).skip(2), ['runVPN', 'stopVPN release']);
    expect(messages, ['connection_stopped_blocked']);
  });

  // A helper that crashed takes no stop; its block stays until one clears it.
  test('Disconnect clears the block a crashed helper left', () async {
    final (:events, lose: _, :decline, :messages) = await useBlockingHelper();
    Future<void> crash() async {
      staleGuard = false;
      expect(await backend.control.connect(), 'connected');
      lastProcess!.kill();
      await lastProcess!.exitCode;
      await untilFailed();
      staleGuard = true;
    }

    await crash();
    expect(await backend.control.disconnect(), 'disconnected');
    expect(await events.readAsLines(), ['runVPN', 'clearVPNGuard']);
    expect(messages, ['connection_stopped_blocked']);
    // Declined, Disconnect still ends and points at Repair VPN setup.
    await crash();
    await decline.writeAsString('decline the consent prompt');
    expect(await backend.control.disconnect(), 'disconnected');
    expect(await backend.control.state(), 'disconnected');
    expect((await events.readAsLines()).skip(2), ['runVPN', 'clearVPNGuard']);
    expect(messages.skip(1), ['connection_stopped_blocked', 'vpn_guard_stale']);
  });

  // The helper takes a closed input for a lost tunnel and keeps its block, so
  // quitting stops it first. An update's quit keeps the block until the new
  // build is back.
  test('quitting lifts the block, and an update quit keeps it', () async {
    final (:events, :lose, decline: _, messages: _) = await useBlockingHelper();
    for (final (lost, keepBlock) in [
      (false, false),
      (false, true),
      (true, false),
      (true, true),
    ]) {
      await events.writeAsString('');
      expect(await backend.control.connect(), 'connected');
      final helper = lastProcess!;
      if (lost) {
        await lose.writeAsString('end the tunnel');
        await untilFailed();
      }
      await backend.dispose(keepBlock: keepBlock);
      expect(await helper.exitCode.timeout(const Duration(seconds: 10)), 0);
      expect(
        await events.readAsLines(),
        ['runVPN', if (!keepBlock) 'stopVPN release', 'closed'],
        reason: 'lost tunnel $lost, keepBlock $keepBlock',
      );
      backend = createBackend();
    }
  });

  // Regression: every start cleared the block an earlier run had left, before
  // the saved connection was back: after an update, or after the app was
  // killed, traffic left outside for 0.75 to 3.6 s (measured on 0.6.5).
  test(
    'a start keeps the block an earlier run left until it is connected again',
    () async {
      final (:events, lose: _, decline: _, messages: _) =
          await useBlockingHelper();
      // Nothing resolves under the block, so a server by name is the harder
      // case. The real core reads its link; the helper stub answers no import.
      final helperStub = stub;
      stub = null;
      await backend.control.selectNode(
        (await backend.control.importClientProfiles(
              content: profile
                  .replaceFirst('127.0.0.1', 'localhost')
                  .replaceFirst('#Fixture', '#Named'),
            )).snapshot.subscriptions
            .expand((source) => source.nodes)
            .singleWhere((node) => node.name == 'Named')
            .id,
      );
      stub = helperStub;
      Future<void> quit({required bool keepBlock}) async {
        final helper = lastProcess!;
        await backend.dispose(keepBlock: keepBlock);
        await helper.exitCode.timeout(const Duration(seconds: 10));
        await events.writeAsString('');
        staleGuard = true;
        backend = createBackend();
      }

      expect(await backend.control.connect(), 'connected');
      await quit(keepBlock: true);
      // The saved connection comes back by itself, under the block.
      for (var i = 0; i < 500; i++) {
        if (await backend.control.state() == 'connected') break;
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(await backend.control.state(), 'connected');
      expect(await events.readAsLines(), ['runVPN']);
      // Its tunnel's own block replaced the one that was left.
      staleGuard = false;
      // After a Disconnect there is nothing to return to: what a start finds
      // then is a crashed helper's, and goes.
      expect(await backend.control.disconnect(), 'disconnected');
      await quit(keepBlock: false);
      expect(await backend.control.state(), 'prepared');
      expect(await events.readAsLines(), ['clearVPNGuard']);
    },
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  test(
    'sleep during connect leaves a state that accepts a new connect',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      expect(settings.disconnectOnSleep, false);
      launchGate = Completer<void>();
      launchEntered = Completer<void>();
      final cancelled = expectLater(
        backend.control.connect(),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'cancelled',
          ),
        ),
      );
      await launchEntered!.future.timeout(const Duration(seconds: 5));
      await backend.handleSleep(true);
      launchGate!.complete();
      await cancelled;
      expect(await backend.control.state(), 'failed');
      await expectClosed(settings.socksPort);
      await backend.handleSleep(false);
      expect(await backend.control.connect(), 'connected');
    },
  );

  test(
    'a runtime settings change while connected is not reported as a crash',
    () async {
      await prepare();
      final reports = <String?>[];
      backend.control.setImportListener(reports.add);
      expect(await backend.control.connect(), 'connected');
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(httpInboundEnabled: false),
      );
      expect(reports.whereType<String>(), isEmpty);
      expect(await backend.control.state(), 'connected');
      await checkSocks(settings.socksPort, target.port);
    },
  );

  test(
    'disconnect during process launch cannot revive the connection',
    () async {
      await prepare();
      final settings = await backend.control.tunnelSettings();
      launchGate = Completer<void>();
      final connecting = backend.control.connect();
      final cancelled = expectLater(
        connecting,
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'cancelled',
          ),
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final stopping = backend.control.disconnect();
      launchGate!.complete();
      expect(await stopping, 'disconnected');
      await cancelled;
      await lastProcess!.exitCode.timeout(const Duration(seconds: 1));
      await expectClosed(settings.socksPort);
      expect(await backend.control.state(), 'disconnected');
    },
  );

  test('a disconnect link cancels a pending connect link', () async {
    await prepare();
    final settings = await backend.control.tunnelSettings();
    launchGate = Completer<void>();
    launchEntered = Completer<void>();
    final connecting = backend.handleLinks(['elarni://connect']);
    await launchEntered!.future.timeout(const Duration(seconds: 5));
    final stopping = backend.handleLinks(['incy://disconnect']);
    // Let the stop pass its confirmation before the launch resumes.
    await Future<void>.delayed(Duration.zero);
    launchGate!.complete();
    await Future.wait([connecting, stopping]);
    await lastProcess!.exitCode.timeout(const Duration(seconds: 1));
    await expectClosed(settings.socksPort);
    expect(await backend.control.state(), 'disconnected');
  });

  for (final action in ['connect', 'toggle']) {
    test('$action link waits for catalog publication', () async {
      await prepare();
      final stateBefore = await backend.control.state();
      commitGate = Completer<void>();
      final gate = commitGate!;
      commitEntered = Completer<void>();
      final change = backend.control.renameSubscription(
        (await backend.control.subscriptions()).subscriptions.single.id,
        'Renamed before connect',
      );
      await commitEntered!.future;
      final connecting = backend.handleLinks(['elarni://$action']);
      // The state request lets the link reach its wait without releasing commit.
      try {
        expect(await backend.control.state(), stateBefore);
      } finally {
        gate.complete();
      }
      await change;
      await connecting;
      expect(await backend.control.state(), 'connected');
      expect(
        (await backend.control.subscriptions()).subscriptions.single.name,
        'Renamed before connect',
      );
      final settings = await backend.control.tunnelSettings();
      await checkSocks(settings.socksPort, target.port);
    });
  }

  test('Stop supersedes a connect link queued behind a catalog edit', () async {
    await prepare();
    final settings = await backend.control.tunnelSettings();
    commitGate = Completer<void>();
    final gate = commitGate!;
    commitEntered = Completer<void>();
    final change = expectLater(
      backend.control.renameSubscription(
        (await backend.control.subscriptions()).subscriptions.single.id,
        'Cancelled rename',
      ),
      throwsA(
        isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
      ),
    );
    await commitEntered!.future;
    final connecting = backend.handleLinks(['elarni://connect']);
    final stopping = backend.handleLinks(['elarni://disconnect']);
    await Future<void>.delayed(Duration.zero);
    gate.complete();
    await Future.wait([change, connecting, stopping]);
    expect(await backend.control.state(), 'disconnected');
    await expectClosed(settings.socksPort);
  });

  test('editing an existing routing profile preserves display order', () async {
    final route = {
      'Name': 'First',
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '1.1.1.1',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '8.8.8.8',
    };
    await backend.control.importClientProfiles(content: jsonEncode(route));
    await backend.control.importClientProfiles(
      content: jsonEncode({...route, 'Name': 'Second'}),
    );
    final before = (await backend.control.routingProfiles()).profiles;
    final updated = await backend.control.updateRoutingProfile(
      before.first.id,
      jsonEncode({...route, 'Name': 'Renamed'}),
    );
    expect(updated.profiles.map((p) => p.id), before.map((p) => p.id));
    expect(updated.profiles.map((p) => p.name), ['Renamed', 'Second']);
  });

  // A killed helper leaves its fail-closed DNS guard, so route planning's
  // lookups time out and Connect used to fail as invalid_routing.
  test(
    'connect clears a crashed helper\'s DNS guard before resolving names',
    () async {
      await prepare();
      staleGuard = true;
      final requests = await declineGuardClear();
      await expectLater(
        backend.control.connect(),
        throwsA(
          isA<PlatformException>()
              .having((e) => e.code, 'code', 'vpn_guard_stale')
              .having(
                (e) => ConnectionIssue.from(e).description,
                'issue',
                allOf(
                  startsWith('DNS is blocked by a crashed tunnel.'),
                  contains('Repair VPN setup'),
                ),
              ),
        ),
      );
      // Nothing else started, and recovery must not prompt again on its own.
      expect(await requests.readAsLines(), ['clearVPNGuard']);
      expect(await backend.control.state(), 'failed');
      expect(
        catalogMap(storedCatalog!['committed'])['connectionIntent'],
        false,
      );
      // When the clear succeeds, Connect goes on to start the runtime.
      stub = null;
      final before = launches;
      await backend.control.connect();
      expect(launches, before + 2);
      final settings = await backend.control.tunnelSettings();
      await checkSocks(settings.socksPort, target.port);
      await backend.control.disconnect();
    },
    // Only the Windows and Linux helpers leave a DNS guard behind.
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  test(
    'app start clears a crashed helper\'s DNS guard and still opens',
    () async {
      await backend.dispose();
      staleGuard = true;
      final requests = await declineGuardClear();
      backend = DesktopProxy(
        corePath: corePath,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
        startProcess: (_) => Process.start(python, [stub!]),
      );
      // A declined repair leaves the app usable; the next Connect asks again.
      expect(await backend.control.state(), 'disconnected');
      expect(await requests.readAsLines(), contains('clearVPNGuard'));
    },
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  test('readiness response without listeners never reports connected', () async {
    await useImpatientBackend();
    await prepare();
    await useStub(
      'import sys, time\nsys.stdin.readline()\nprint(\'{"success":true,"data":{}}\', flush=True)\ntime.sleep(60)\n',
    );
    await expectLater(
      backend.control.connect(),
      throwsA(isA<PlatformException>()),
    );
    expect(await backend.control.state(), 'failed');
    await lastProcess!.exitCode.timeout(const Duration(seconds: 1));
  });

  test('malformed output is redacted and the helper is reaped', () async {
    await prepare();
    await useStub(
      'import sys, time\nsys.stdin.readline()\nprint("private-secret-invalid-json", flush=True)\ntime.sleep(60)\n',
    );
    try {
      await backend.control.connect();
      fail('Malformed protocol was accepted');
    } on PlatformException catch (error) {
      expect(error.toString(), isNot(contains('private-secret')));
    }
    expect(await backend.control.state(), 'failed');
    await lastProcess!.exitCode.timeout(const Duration(seconds: 1));
  });

  test('startup timeout terminates and reaps the helper', () async {
    await useImpatientBackend();
    await prepare();
    await useStub('import sys, time\nsys.stdin.readline()\ntime.sleep(60)\n');
    await expectLater(
      backend.control.connect(),
      throwsA(isA<PlatformException>()),
    );
    expect(await backend.control.state(), 'failed');
    await lastProcess!.exitCode.timeout(const Duration(seconds: 1));
  });

  test(
    'missing native components fail safely without publishing profiles',
    () async {
      final missing = DesktopProxy(
        corePath: File.fromUri(temporary.uri.resolve('missing-core')).path,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      try {
        await expectLater(
          missing.control.importClientProfiles(content: profile),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'native_unavailable',
            ),
          ),
        );
        expect((await missing.control.subscriptions()).subscriptions, isEmpty);
      } finally {
        await missing.dispose();
      }
      final missingDomain = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: File.fromUri(temporary.uri.resolve('missing-library')).path,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      try {
        await expectLater(
          missingDomain.control.importClientProfiles(content: profile),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'native_unavailable',
            ),
          ),
        );
        expect(
          (await missingDomain.control.subscriptions()).subscriptions,
          isEmpty,
        );
      } finally {
        await missingDomain.dispose();
      }
    },
  );

  test(
    'catalog relaunch, pending recovery and failed connected publication',
    () async {
      await prepare();
      final selected = (await backend.control.subscriptions()).selectedNodeId;
      final settings = await backend.control.tunnelSettings();
      await backend.dispose();
      storedCatalog!['pending'] = DesktopCatalog.empty();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      expect((await backend.control.subscriptions()).selectedNodeId, selected);
      expect(storedCatalog!.containsKey('pending'), isFalse);
      expect(await backend.control.connect(), 'connected');
      final before = jsonEncode(storedCatalog);
      rejectNextCommit = true;
      final changedPort = await freePort();
      await expectLater(
        backend.control.updateTunnelSettings(
          settings.copyWith(socksPort: changedPort),
        ),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'storage_unavailable',
          ),
        ),
      );
      expect(jsonEncode(storedCatalog), before);
      expect(await backend.control.state(), 'connected');
      await checkSocks(settings.socksPort, target.port);
      await expectClosed(changedPort);
    },
  );

  for (final pendingConnect in [false, true]) {
    test(
      'Stop clears saved intent during cold start (connect: $pendingConnect)',
      () async {
        await prepare();
        final settings = await backend.control.tunnelSettings();
        await backend.dispose();
        storedCatalog!['committed'] = {
          ...catalogMap(storedCatalog!['committed']),
          'connectionIntent': true,
        };
        final loading = Completer<void>(), release = Completer<void>();
        backend = DesktopProxy(
          corePath: corePath,
          startProcess: startCore,
          domainPath: domainPath,
          unattended: true,
          catalogIO: (method, payload) async {
            if (method == 'loadCatalog') {
              if (!loading.isCompleted) loading.complete();
              await release.future;
            }
            return storage(method, payload);
          },
          platformIO: (_, _) async => {},
        );
        Future<void>? connected;
        if (pendingConnect) {
          connected = expectLater(
            backend.control.connect(),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'cancelled',
              ),
            ),
          );
          await loading.future;
        }
        final stopping = backend.control.disconnect();
        release.complete();
        await connected;
        expect(await stopping, 'disconnected');
        expect(await backend.control.state(), 'disconnected');
        expect((await backend.control.automationStatus())['status'], 'stopped');
        expect(
          catalogMap(storedCatalog!['committed'])['connectionIntent'],
          false,
        );
        await expectClosed(settings.socksPort);
      },
    );
  }

  test('daemon restart resumes saved intent without failover', () async {
    await prepare();
    final settings = await backend.control.tunnelSettings();
    await backend.dispose();
    storedCatalog!['committed'] = {
      ...catalogMap(storedCatalog!['committed']),
      'connectionIntent': true,
    };
    backend = DesktopProxy(
      corePath: corePath,
      startProcess: startCore,
      domainPath: domainPath,
      unattended: true,
      catalogIO: storage,
      platformIO: (_, _) async => {},
    );
    final deadline = DateTime.now().add(const Duration(seconds: 20));
    while (await backend.control.state() != 'connected') {
      expect(DateTime.now().isBefore(deadline), true);
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    await checkSocks(settings.socksPort, target.port);
    expect(await backend.control.disconnect(), 'disconnected');
  });

  test('a daemon whose saved server was deleted stops retrying', () async {
    await prepare();
    final id = (await backend.control.subscriptions()).subscriptions.single.id;
    await backend.control.deleteSubscription(id);
    await backend.dispose();
    storedCatalog!['committed'] = {
      ...catalogMap(storedCatalog!['committed']),
      'connectionIntent': true,
    };
    backend = DesktopProxy(
      corePath: corePath,
      startProcess: startCore,
      domainPath: domainPath,
      unattended: true,
      catalogIO: storage,
      platformIO: (_, _) async => {},
    );
    expect(await backend.control.state(), 'disconnected');
    final revision = storageRevision;
    // The first retries come after one and two seconds.
    await Future<void>.delayed(const Duration(milliseconds: 3500));
    expect(storageRevision, revision);
    expect(
      (await backend.control.automationStatus())['status'],
      'intentRequired',
    );
  });

  test('Concurrent Stops share durable completion', () async {
    await prepare();
    await backend.control.connect();
    commitGate = Completer<void>();
    final gate = commitGate!;
    commitEntered = Completer<void>();
    final stopping = backend.control.disconnect();
    final first = expectLater(stopping, completion('disconnected'));
    await commitEntered!.future;
    final second = expectLater(
      backend.control.disconnect(),
      completion('disconnected'),
    );
    gate.complete();
    await Future.wait([first, second]);
    expect(catalogMap(storedCatalog!['committed'])['connectionIntent'], false);
    expect(await backend.control.state(), 'disconnected');
  });

  test(
    'cancellation crossing committed storage compensates before returning',
    () async {
      await prepare();
      final before = jsonEncode(storedCatalog);
      commitGate = Completer<void>();
      final gate = commitGate!;
      commitEntered = Completer<void>();
      final change = backend.control.renameSubscription(
        (await backend.control.subscriptions()).subscriptions.single.id,
        'Changed',
      );
      final assertion = expectLater(
        change,
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      await commitEntered!.future;
      final stopped = backend.control.disconnect();
      gate.complete();
      await assertion;
      expect(await stopped, 'disconnected');
      expect(jsonEncode(storedCatalog), before);
    },
  );

  test(
    'Telegram handoff preserves tunnel profiles and never selects a Telegram proxy',
    () async {
      const telegram =
          'tg://proxy?server=127.0.0.1&port=443&secret=0123456789abcdef0123456789abcdef';
      await prepare();
      final selected = (await backend.control.subscriptions()).selectedNodeId;
      final imported = await backend.control.importClientProfiles(
        content: '$profile\n$telegram',
      );
      // The local group already has the profile and gains the Telegram proxy.
      final nodes = imported.snapshot.subscriptions.single.nodes;
      expect(nodes.length, 2);
      expect(imported.snapshot.selectedNodeId, selected);
      final handoff = nodes.singleWhere((node) => node.format == 'telegram');
      await backend.control.openTelegramProxy(handoff.id);
      expect(openedURL, startsWith('tg://proxy?'));
      await expectLater(
        backend.control.selectNode(handoff.id),
        throwsA(isA<PlatformException>()),
      );
      expect((await backend.control.subscriptions()).selectedNodeId, selected);
    },
  );

  test(
    'a local group shares its servers as links in group order, named as listed',
    () async {
      const telegram =
          'tg://proxy?server=127.0.0.1&port=443&secret=0123456789abcdef0123456789abcdef';
      const wireKey = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
      const wireguard =
          'wireguard://$wireKey@127.0.0.1:51820?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D&address=10.0.0.2%2F32#WG';
      final group = (await backend.control.importClientProfiles(
        content: '$profile\nhttp://127.0.0.1:8080#Web\n$wireguard\n$telegram',
      )).snapshot.subscriptions.single;
      expect(group.isLocal, isTrue);
      final [vless, web, wg, proxy] = group.nodes;
      expect(
        [vless.name, web.name, wg.name, proxy.format],
        ['Fixture', 'Web', 'WG', 'telegram'],
      );
      await backend.control.renameNode(vless.id, 'Renamed');
      final [link, httpLink, shared] = (await backend.control.shareLinks(
        group.id,
        [proxy.id, web.id, vless.id],
      )).split('\n');
      final parsed = Uri.parse(link);
      expect(parsed.scheme, 'vless');
      expect(parsed.userInfo, userID);
      expect(parsed.port, Uri.parse(profile).port);
      expect(parsed.fragment, 'Renamed');
      final parsedHttp = Uri.parse(httpLink);
      expect(parsedHttp.scheme, 'http');
      expect(parsedHttp.host, '127.0.0.1');
      expect(parsedHttp.port, 8080);
      expect(parsedHttp.fragment, 'Web');
      // The import keeps the Telegram link with its parameters sorted.
      expect(shared, startsWith('tg://proxy?'));
      expect(
        Uri.parse(shared).queryParameters,
        Uri.parse(telegram).queryParameters,
      );
      // libXray writes no link for WireGuard.
      await expectLater(
        backend.control.shareLinks(group.id, [vless.id, wg.id]),
        throwsA(
          isA<PlatformException>()
              .having((error) => error.code, 'code', 'no_share_link')
              .having((error) => error.details, 'details', 'WG'),
        ),
      );
    },
  );

  test(
    'inbound credentials protect SOCKS and HTTP, support LAN and survive relaunch',
    () async {
      await prepare();
      final saved = await backend.control.updateInboundCredentials(
        'fixture-user',
        'fixture-password',
      );
      expect(saved.inboundCredentialsConfigured, true);
      expect(saved.inboundAuthEnabled, true);
      final settings = await backend.control.updateTunnelSettings(
        saved.copyWith(allowLAN: true),
      );
      await backend.control.connect();
      final denied = HttpClient()
        ..findProxy = (_) => 'PROXY 127.0.0.1:${settings.httpPort}';
      try {
        final response = await (await denied.getUrl(
          Uri.parse('http://127.0.0.1:${target.port}/fixture'),
        )).close();
        expect(response.statusCode, 407);
        await response.drain<void>();
      } finally {
        denied.close(force: true);
      }
      await checkSocks(
        settings.socksPort,
        target.port,
        username: 'fixture-user',
        password: 'fixture-password',
      );
      final allowed = HttpClient()
        ..findProxy = (_) => 'PROXY 127.0.0.1:${settings.httpPort}';
      allowed.authenticateProxy = (host, port, scheme, realm) async {
        allowed.addProxyCredentials(
          host,
          port,
          realm ?? '',
          HttpClientBasicCredentials('fixture-user', 'fixture-password'),
        );
        return true;
      };
      try {
        final response = await (await allowed.getUrl(
          Uri.parse('http://127.0.0.1:${target.port}/fixture'),
        )).close();
        expect(response.statusCode, 200);
        expect(await utf8.decoder.bind(response).join(), body);
      } finally {
        allowed.close(force: true);
      }
      expect(
        jsonEncode((await backend.control.tunnelSettings()).toMap()),
        isNot(contains('fixture-password')),
      );
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (_, _) async => {},
      );
      expect(
        (await backend.control.tunnelSettings()).inboundCredentialsConfigured,
        true,
      );
      await backend.control.connect();
      await checkSocks(
        settings.socksPort,
        target.port,
        username: 'fixture-user',
        password: 'fixture-password',
      );
      await expectLater(
        backend.control.updateInboundCredentials('bad:user', 'secret'),
        throwsA(isA<PlatformException>()),
      );
      await checkSocks(
        settings.socksPort,
        target.port,
        username: 'fixture-user',
        password: 'fixture-password',
      );
    },
  );

  test('check exit names where a server reaches the internet', () async {
    await prepare();
    final id = (await backend.control.subscriptions()).selectedNodeId!;
    Future<PingResult> trace(String protocol) => backend.control.pingNode(
      id,
      protocol: protocol,
      method: 'GET',
      mode: 'default',
      timeout: 5,
      url: 'http://127.0.0.1:${target.port}/cdn-cgi/trace',
      expectedStatus: 200,
      trace: true,
    );
    final probe = await trace('proxy');
    expect((probe.exitIP, probe.exitCountry), ('203.0.113.7', 'DE'));
    // A plain test names no exit.
    final plain = await backend.control.pingNode(
      id,
      protocol: 'proxy',
      method: 'GET',
      mode: 'default',
      timeout: 5,
      url: 'http://127.0.0.1:${target.port}/fixture',
      expectedStatus: 200,
      expectedBody: body,
    );
    expect(plain.exitCountry, isNull);
    await backend.control.updateInboundCredentials(
      'fixture-user',
      'fixture-password',
    );
    await backend.control.connect();
    final active = await trace('activeProxy');
    expect((active.exitIP, active.exitCountry), ('203.0.113.7', 'DE'));
    // Only an HTTP test reaches the trace.
    expect(() => trace('tcp'), throwsFormatException);
    expect(await backend.control.state(), 'connected');
  });

  test(
    'ping verifies isolated and active traffic without changing selection',
    () async {
      await prepare();
      final id = (await backend.control.subscriptions()).selectedNodeId!;
      final settings = await backend.control.tunnelSettings();
      final url = 'http://127.0.0.1:${target.port}/fixture';
      for (final protocol in ['proxy', 'tcp', if (Platform.isWindows) 'icmp']) {
        final result = await backend.control.pingNode(
          id,
          protocol: protocol,
          method: 'GET',
          mode: 'default',
          timeout: 5,
          url: url,
          expectedStatus: 200,
          expectedBody: body,
        );
        expect(result.status, 'success');
        expect(result.latencyMs, greaterThanOrEqualTo(0));
      }
      expect(await backend.control.state(), 'prepared');
      await expectClosed(settings.socksPort);
      await backend.control.updateInboundCredentials(
        'fixture-user',
        'fixture-password',
      );
      await backend.control.connect();
      final result = await backend.control.pingNode(
        id,
        protocol: 'activeProxy',
        method: 'GET',
        mode: 'double',
        timeout: 5,
        url: url,
        expectedStatus: 200,
        expectedBody: body,
      );
      expect(result.status, 'success');
      await expectLater(
        backend.control.pingNode(
          id,
          protocol: 'activeProxy',
          method: 'GET',
          mode: 'default',
          timeout: 5,
          url: url,
          expectedStatus: 200,
          expectedBody: 'incorrect-body',
        ),
        throwsA(isA<PlatformException>()),
      );
      expect(await backend.control.state(), 'connected');
      expect((await backend.control.subscriptions()).selectedNodeId, id);
      CatalogMap metrics = {};
      for (var i = 0; i < 30; i++) {
        metrics = await backend.control.runtimeMetrics();
        if (metrics['metricsAvailable'] == true &&
            (catalogMap(metrics['counters'])['uplinkBytes'] as num? ?? 0) > 0)
          break;
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(metrics['metricsAvailable'], true);
      expect(catalogMap(metrics['counters'])['uplinkBytes'], greaterThan(0));
      expect(catalogMap(metrics['counters'])['downlinkBytes'], greaterThan(0));
      // The connections view gets the core's routing decisions as events.
      RecentConnection? routed;
      var recent = const RecentConnections(0, 0, []);
      for (var i = 0; i < 50 && routed == null; i++) {
        recent = await backend.control.readConnections();
        routed = recent.connections
            .where((c) => c.inbound == 'elarni-socks' && c.port == target.port)
            .firstOrNull;
        if (routed == null) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
      }
      expect(recent.epoch, isNot(0));
      expect(routed, isNotNull, reason: '${recent.connections}');
      expect(routed!.host, '127.0.0.1');
      expect(routed.network, 'tcp');
      expect(routed.kind, isNot('routing'));
      // No per-app rule asks for the app of a listener's connection.
      expect(routed.owner, '');
      final later = await backend.control.readConnections(
        epoch: recent.epoch,
        after: recent.seq,
      );
      expect(later.connections.map((c) => c.key), isNot(contains(routed.key)));
      await backend.control.disconnect();
      expect(
        (await backend.control.runtimeMetrics())['metricsAvailable'],
        false,
      );
      expect((await backend.control.readConnections()).epoch, 0);
      await expectClosed(settings.socksPort);
    },
  );

  test(
    'Direct TCP skips UDP transports even with a TCP listener on their port',
    () async {
      final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      var connections = 0;
      listener.listen((socket) {
        connections++;
        socket.destroy();
      });
      addTearDown(listener.close);
      for (final content in [
        'hysteria2://fixture-secret@127.0.0.1:${listener.port}?sni=example.com#UDP',
        jsonEncode({
          'outbounds': [
            {
              'protocol': 'vless',
              'settings': {
                'address': '127.0.0.1',
                'port': listener.port,
                'id': userID,
                'encryption': 'none',
              },
              'streamSettings': {'network': 'kcp'},
            },
          ],
        }),
      ]) {
        final imported = await backend.control.importClientProfiles(
          content: content,
        );
        // Each import joins the local group as its last server.
        final id = imported.snapshot.subscriptions.single.nodes.last.id;
        await expectLater(
          backend.control.pingNode(
            id,
            protocol: 'tcp',
            method: 'GET',
            mode: 'default',
            timeout: 5,
            url: 'http://127.0.0.1:${target.port}/fixture',
          ),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'unsupported_ping_method',
            ),
          ),
        );
      }
      expect(connections, 0);
    },
  );

  test('26 parallel HTTP probes complete in one round', () async {
    await prepare();
    final id = (await backend.control.subscriptions()).selectedNodeId!;
    final responder = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => responder.close(force: true));
    final requests = <HttpRequest>[];
    responder.listen((request) async {
      requests.add(request);
      // All helpers must reach the responder before any can finish.
      if (requests.length == 26) {
        for (final request in requests) {
          request.response.statusCode = 204;
          await request.response.close();
        }
      }
    });
    final watch = Stopwatch()..start();
    final results = await Future.wait([
      for (var i = 0; i < 26; i++)
        backend.control.pingNode(
          id,
          protocol: 'proxy',
          method: 'GET',
          mode: 'default',
          timeout: 7,
          url: 'http://127.0.0.1:${responder.port}/fixture',
        ),
    ]);
    expect(requests, hasLength(26));
    expect(results.every((result) => result.status == 'success'), isTrue);
    print('26 parallel HTTP probes: ${watch.elapsedMilliseconds} ms');
    watch.reset();
    final tcp = await Future.wait([
      for (var i = 0; i < 26; i++)
        backend.control.pingNode(
          id,
          protocol: 'tcp',
          method: 'GET',
          mode: 'default',
          timeout: 7,
          url: 'http://127.0.0.1:${responder.port}/fixture',
        ),
    ]);
    expect(tcp.every((result) => result.status == 'success'), isTrue);
    print('26 parallel TCP probes: ${watch.elapsedMilliseconds} ms');
  });

  test('Stop supersedes Connect while manual probes are cleaning up', () async {
    await prepare();
    final id = (await backend.control.subscriptions()).selectedNodeId!;
    final settings = await backend.control.tunnelSettings();
    launchEntered = Completer<void>();
    launchGate = Completer<void>();
    final cancelled = throwsA(
      isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
    );
    final probe = expectLater(
      backend.control.pingNode(
        id,
        protocol: 'proxy',
        method: 'GET',
        mode: 'default',
        timeout: 7,
        url: 'http://127.0.0.1:${target.port}/fixture',
      ),
      cancelled,
    );
    await launchEntered!.future.timeout(const Duration(seconds: 3));
    final connecting = expectLater(backend.control.connect(), cancelled);
    await backend.control.state();
    final stopping = backend.control.disconnect();
    launchGate!.complete();
    expect(await stopping.timeout(const Duration(seconds: 3)), 'disconnected');
    await Future.wait([probe, connecting]);
    await lastProcess!.exitCode.timeout(const Duration(seconds: 1));
    await expectClosed(settings.socksPort);
    expect(await backend.control.state(), 'disconnected');
    expect(
      catalogMap(storedCatalog?['committed'])['connectionIntent'],
      isNot(true),
    );
  });

  test(
    'manual probes publish independently and yield ownership to edits and connect after cleanup',
    () async {
      await prepare();
      final id = (await backend.control.subscriptions()).selectedNodeId!;
      final responder = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final arrived = Completer<void>();
      final reconnectProbe = Completer<void>();
      final requests = <HttpRequest>[];
      responder.listen((request) {
        requests.add(request);
        if (requests.length == 26) arrived.complete();
        if (requests.length == 27) reconnectProbe.complete();
      });
      addTearDown(() => responder.close(force: true));
      final probes = [
        for (var i = 0; i < 26; i++)
          backend.control.pingNode(
            id,
            protocol: 'proxy',
            method: 'GET',
            mode: 'default',
            timeout: 7,
            url: 'http://127.0.0.1:${responder.port}/fixture',
            expectedStatus: 204,
          ),
      ];
      final results = Future.wait(
        probes.map((probe) async {
          try {
            return (await probe).status;
          } on PlatformException catch (error) {
            return error.code;
          }
        }),
      );
      await arrived.future.timeout(const Duration(seconds: 5));
      requests.first.response.statusCode = 204;
      await requests.first.response.close();
      await Future.any(probes);
      final settings = await backend.control.tunnelSettings();
      await backend.control
          .updateTunnelSettings(settings)
          .timeout(const Duration(seconds: 3));
      final outcomes = await results;
      expect(outcomes.where((value) => value == 'success'), hasLength(1));
      expect(outcomes.where((value) => value == 'cancelled'), hasLength(25));
      expect(await backend.control.state(), 'prepared');
      expect((await backend.control.subscriptions()).selectedNodeId, id);
      final interrupted = expectLater(
        backend.control.pingNode(
          id,
          protocol: 'proxy',
          method: 'GET',
          mode: 'default',
          timeout: 7,
          url: 'http://127.0.0.1:${responder.port}/fixture',
        ),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      await reconnectProbe.future.timeout(const Duration(seconds: 5));
      await backend.control.connect().timeout(const Duration(seconds: 3));
      await interrupted;
      expect(await backend.control.state(), 'connected');
    },
  );

  test(
    'a hostname profile without DNS hosts starts only its runtime',
    () async {
      final imported = await backend.control.importClientProfiles(
        content: profile.replaceFirst('127.0.0.1:', 'localhost:'),
      );
      final node = imported.snapshot.subscriptions.single.nodes.single.id;
      await backend.control.selectNode(node);
      await backend.control.setNodeIPPreference(node, 'ipv4');
      final before = launches;
      await backend.control.connect();
      // Each core launch costs about a second on a slow Windows host.
      expect(launches, before + 1);
      final settings = await backend.control.tunnelSettings();
      await checkSocks(settings.socksPort, target.port);
      await backend.control.disconnect();
    },
  );

  test(
    'server mappings pin physical endpoints and incoming links retain profiles',
    () async {
      await prepare();
      final first = (await backend.control.subscriptions()).selectedNodeId;
      final pinned = jsonEncode({
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': 'fixture.elarni.invalid',
                  'port': Uri.parse(profile).port,
                  'users': [
                    {'id': userID, 'encryption': 'none'},
                  ],
                },
              ],
            },
          },
        ],
        'dns': {
          'hosts': {'domain:elarni.invalid': '127.0.0.1'},
        },
      });
      final imported = await backend.control.importClientProfiles(
        content: pinned,
      );
      final selected = await backend.control.selectNode(
        imported.snapshot.subscriptions.single.nodes
            .firstWhere((node) => node.id != first)
            .id,
      );
      expect(selected.state, 'prepared');
      final snapshot = await backend.control.subscriptions();
      // The pinned profile joins the local group; a link adds another server.
      expect(snapshot.subscriptions.single.nodes.length, 2);
      final linked = Uri.parse(
        profile,
      ).replace(port: 1, fragment: 'Linked').toString();
      expect(snapshot.selectedNodeId, isNot(first));
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(resolveServer: true),
      );
      await backend.control.connect();
      await checkSocks(settings.socksPort, target.port);
      await backend.control.disconnect();
      linkAnswer = false;
      await backend.handleLinks([linked]);
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .length,
        2,
      );
      linkAnswer = true;
      await backend.handleLinks([linked]);
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .length,
        3,
      );
      expect(
        (await backend.control.subscriptions()).selectedNodeId,
        snapshot.selectedNodeId,
      );
      expect(await backend.control.state(), 'prepared');
      await expectClosed(settings.socksPort);
      await backend.handleLinks(['elarni://status']);
      expect(await backend.control.state(), 'prepared');
      linkAnswer = false;
      await backend.handleLinks(['incy://connect']);
      expect(await backend.control.state(), 'prepared');
      await expectClosed(settings.socksPort);
      linkAnswer = true;
      await backend.handleLinks(['incy://connect']);
      await checkSocks(settings.socksPort, target.port);
      await backend.handleLinks(['elarni://connect']);
      expect(await backend.control.state(), 'connected');
      linkAnswer = false;
      await backend.handleLinks(['happ://toggle']);
      expect(await backend.control.state(), 'connected');
      await checkSocks(settings.socksPort, target.port);
      linkAnswer = true;
      await backend.handleLinks(['happ://toggle']);
      await expectClosed(settings.socksPort);
      await backend.handleLinks(['elarni://toggle']);
      await checkSocks(settings.socksPort, target.port);
      await backend.handleLinks(['incy://close']);
      await expectClosed(settings.socksPort);
      await backend.handleLinks(['Elarni://Open/']);
      await checkSocks(settings.socksPort, target.port);
      await backend.handleLinks(['happ://close/']);
      await expectClosed(settings.socksPort);
      linkAnswer = false;
      await backend.handleLinks([
        'elarni://connect?x=1',
        'elarni://connect#frag',
        'elarni://connect:443',
      ]);
      await expectClosed(settings.socksPort);
      expect(
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .length,
        3,
      );
      // Connect, disconnect and import links all require confirmation.
      expect(linkPrompts, [
        'importClient',
        'importClient',
        'connect',
        'connect',
        'disconnect',
        'disconnect',
        'connect',
        'disconnect',
        'connect',
        'disconnect',
        'importClient',
        'importClient',
        'importClient',
      ]);
    },
  );

  test('routing links that turn a profile on ask for a server first', () async {
    final messages = <String?>[];
    backend.control.setImportListener(messages.add);
    final route = {
      'Name': 'Link route',
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '192.0.2.53',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '192.0.2.53',
      'GlobalProxy': 'true',
    };
    await backend.handleLinks([
      'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode(route)))}',
    ]);
    expect(messages, ['no_selected_subscription']);
    expect(listenerNotice(messages.single!), contains('Select a server'));
    expect((await backend.control.routingProfiles()).profiles, isEmpty);
  });

  test('routing links in one batch all import', () async {
    await prepare();
    final messages = <String?>[];
    backend.control.setImportListener(messages.add);
    String link(String name, String dns) =>
        'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode({'Name': name, 'RemoteDNSType': 'DoU', 'RemoteDNSIP': dns, 'DomesticDNSType': 'DoU', 'DomesticDNSIP': dns})))}';
    await backend.handleLinks([
      link('First link route', '192.0.2.53'),
      link('Second link route', '198.51.100.53'),
    ]);
    expect(messages.last, isNull);
    expect(
      (await backend.control.routingProfiles()).profiles.map((p) => p.name),
      ['First link route', 'Second link route'],
    );
  });

  test(
    'TUIC incoming links persist, compile and share through native backends',
    () async {
      const link =
          'tuic://00000000-0000-4000-8000-000000000001:p%40ss%3A%E2%9C%93@[::1]:443?sni=fixture.example#TUIC%20%E2%9C%93';
      await backend.handleLinks([link]);
      final node = (await backend.control.subscriptions())
          .subscriptions
          .single
          .nodes
          .single;
      expect(node.protocol, 'TUIC');
      expect(node.transport, 'QUIC');
      expect(node.security, 'TLS');
      await backend.control.selectNode(node.id);
      expect(await backend.control.state(), 'prepared');
      final shared = await backend.control.shareClient(node.id);
      final config =
          jsonDecode(shared['text']! as String) as Map<String, dynamic>;
      final outbound =
          (config['outbounds'] as List).single as Map<String, dynamic>;
      expect(outbound['settings']['password'], 'p@ss:✓');
      expect(
        outbound['streamSettings']['tlsSettings']['serverName'],
        'fixture.example',
      );
      pickedPath = '${temporary.path}/tuic-qr.png';
      await File(
        pickedPath!,
      ).writeAsBytes(base64Decode(shared['png']! as String));
      final qr = await backend.control.importClientProfiles(source: 'qrImage');
      expect(qr.snapshot.subscriptions.last.nodes.single.protocol, 'TUIC');
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (method, payload) async => {},
      );
      final reopened = await backend.control.subscriptions();
      expect(reopened.selectedNodeId, node.id);
      expect(
        reopened.subscriptions.first.nodes.single.configurationRevision,
        node.configurationRevision,
      );
    },
  );

  test(
    'ShadowQUIC incoming links persist, compile and share through native backends',
    () async {
      const link =
          'sq://us%40er:p%40ss%3A%E2%9C%93@[::1]:8443?sni=fixture.example&udp_mode=datagram&alpn=h3,h2&zero_rtt=1#ShadowQUIC%20%E2%9C%93';
      await backend.handleLinks([link]);
      final group =
          (await backend.control.subscriptions()).subscriptions.single;
      final node = group.nodes.single;
      expect(node.name, 'ShadowQUIC ✓');
      expect(node.protocol, 'ShadowQUIC');
      expect(node.transport, 'QUIC');
      expect(node.security, 'TLS');
      await backend.control.selectNode(node.id);
      expect(await backend.control.state(), 'prepared');
      final shared = await backend.control.shareClient(node.id);
      final config =
          jsonDecode(shared['text']! as String) as Map<String, dynamic>;
      final outbound =
          (config['outbounds'] as List).single as Map<String, dynamic>;
      expect(outbound['protocol'], 'shadowquic');
      expect(outbound['settings'], {
        'address': '::1',
        'port': 8443,
        'username': 'us@er',
        'password': 'p@ss:✓',
        'serverName': 'fixture.example',
        'alpn': ['h3', 'h2'],
        'zeroRtt': true,
        'udpOverStream': false,
      });
      // The server's menu shares the link, which imports as the same server.
      final sharedLink = Uri.parse(
        await backend.control.shareLinks(group.id, [node.id]),
      );
      expect(sharedLink.scheme, 'sq');
      expect(Uri.decodeComponent(sharedLink.userInfo), 'us@er:p@ss:✓');
      expect(sharedLink.host, '::1');
      expect(sharedLink.port, 8443);
      expect(sharedLink.queryParameters, {
        'sni': 'fixture.example',
        'udp_mode': 'datagram',
        'alpn': 'h3,h2',
        'zero_rtt': '1',
      });
      expect(Uri.decodeComponent(sharedLink.fragment), 'ShadowQUIC ✓');
      pickedPath = '${temporary.path}/shadowquic-qr.png';
      await File(
        pickedPath!,
      ).writeAsBytes(base64Decode(shared['png']! as String));
      final qr = await backend.control.importClientProfiles(source: 'qrImage');
      expect(
        qr.snapshot.subscriptions.last.nodes.single.protocol,
        'ShadowQUIC',
      );
      await backend.dispose();
      backend = DesktopProxy(
        corePath: corePath,
        startProcess: startCore,
        domainPath: domainPath,
        catalogIO: storage,
        platformIO: (method, payload) async => {},
      );
      final reopened = await backend.control.subscriptions();
      expect(reopened.selectedNodeId, node.id);
      expect(
        reopened.subscriptions.first.nodes.single.configurationRevision,
        node.configurationRevision,
      );
    },
  );

  test(
    'automatic recovery, sleep and manual stop preserve connection intent',
    () async {
      await prepare();
      final id = (await backend.control.subscriptions()).selectedNodeId!;
      final settings = await backend.control.tunnelSettings();
      await backend.control.updateTunnelSettings(
        settings.copyWith(onDemandEnabled: true, disconnectOnSleep: true),
      );
      final configuration = AutomationConfiguration(
        enabled: true,
        policy: AutomationSelectionPolicy.orderedFallback,
        subscriptionId:
            (await backend.control.subscriptions()).subscriptions.single.id,
        nodeIds: [id],
        targets: [
          AutomationTarget(
            id: 'fixture',
            url: 'http://127.0.0.1:${target.port}/fixture',
            expectedStatus: 200,
            expectedBody: body,
          ),
        ],
      );
      await backend.control.configureAutomation(configuration);
      await backend.control.connect();
      final running = lastProcess!;
      running.kill();
      await running.exitCode;
      Future<void> recovered() async {
        for (var i = 0; i < 80; i++) {
          if (await backend.control.state() == 'connected') break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(await backend.control.state(), 'connected');
        await checkSocks(settings.socksPort, target.port);
      }

      await recovered();
      expect(lastProcess!.pid, isNot(running.pid));
      await backend.handleSleep(true);
      expect(await backend.control.state(), 'disconnected');
      await Future<void>.delayed(const Duration(seconds: 2));
      await expectClosed(settings.socksPort);
      expect((await backend.control.automationStatus())['sleeping'], true);
      await backend.handleSleep(false);
      await recovered();
      await backend.control.disconnect();
      await Future<void>.delayed(const Duration(seconds: 3));
      expect(await backend.control.state(), 'disconnected');
      await expectClosed(settings.socksPort);
      expect(
        catalogMap(storedCatalog!['committed'])['connectionIntent'],
        false,
      );
    },
  );

  test('a connection to a dead server says it passes no traffic', () async {
    // Connected means only that the local core answers.
    await backend.dispose();
    backend = createBackend(
      automationProbeSeconds: 2,
      livenessInterval: const Duration(seconds: 2),
      livenessTargets: [
        {
          'id': 'fixture',
          'url': 'http://127.0.0.1:${target.port}/fixture',
          'expectedStatus': 200,
          'expectedBody': body,
        },
      ],
    );
    final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final peers = <Socket>{};
    var reachable = false;
    relay.listen((client) async {
      peers.add(client);
      if (!reachable) return;
      final server = await Socket.connect('127.0.0.1', Uri.parse(profile).port);
      peers.add(server);
      unawaited(
        client.cast<List<int>>().pipe(server).catchError((Object _) => server),
      );
      unawaited(
        server.cast<List<int>>().pipe(client).catchError((Object _) => client),
      );
    });
    Future<Object?> liveness(Object? expected) async {
      for (var i = 0; i < 60; i++) {
        final value = (await backend.control.runtimeMetrics())['liveness'];
        if (value == expected) return value;
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      return (await backend.control.runtimeMetrics())['liveness'];
    }

    try {
      final imported = await backend.control.importClientProfiles(
        content: Uri.parse(profile).replace(port: relay.port).toString(),
      );
      await backend.control.selectNode(
        imported.snapshot.subscriptions.single.nodes.single.id,
      );
      expect(await backend.control.connect(), 'connected');
      expect(await liveness('noTraffic'), 'noTraffic');
      expect(await backend.control.state(), 'connected');
      // A failed check is repeated each interval and clears once traffic passes.
      reachable = true;
      expect(await liveness('ok'), 'ok');
      // The server dies while traffic still leaves. SOCKS replies (and direct
      // routes) keep the downlink moving, so they cannot keep it 'ok'.
      reachable = false;
      for (final peer in peers) peer.destroy();
      final client = await Socket.connect(
        InternetAddress.loopbackIPv4,
        (await backend.control.tunnelSettings()).socksPort,
      );
      peers.add(client);
      // The core resets it when the session ends before a reply (the
      // restart, the disconnect): no test failure.
      unawaited(client.done.catchError((Object _) => client));
      client.add([
        5,
        1,
        0,
        5,
        1,
        0,
        1,
        127,
        0,
        0,
        1,
        target.port >> 8,
        target.port & 255,
        ...List.filled(4096, 0x16),
      ]);
      expect(await liveness('noTraffic'), 'noTraffic');
      await backend.control.disconnect();
      expect((await backend.control.runtimeMetrics())['liveness'], isNull);
    } finally {
      for (final peer in peers) peer.destroy();
      await relay.close();
    }
  });

  // Decision D1: without failover, a server that passed traffic and then
  // failed two checks in a row is started again; one that never passed is not.
  test('a tunnel whose server stopped passing traffic restarts', () async {
    await backend.dispose();
    backend = createBackend(
      automationProbeSeconds: 2,
      livenessInterval: const Duration(seconds: 2),
      livenessTargets: [
        {
          'id': 'fixture',
          'url': 'http://127.0.0.1:${target.port}/fixture',
          'expectedStatus': 200,
          'expectedBody': body,
        },
      ],
    );
    final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final peers = <Socket>{};
    var reachable = false;
    relay.listen((client) async {
      peers.add(client);
      if (!reachable) return;
      final server = await Socket.connect('127.0.0.1', Uri.parse(profile).port);
      peers.add(server);
      unawaited(
        client.cast<List<int>>().pipe(server).catchError((Object _) => server),
      );
      unawaited(
        server.cast<List<int>>().pipe(client).catchError((Object _) => client),
      );
    });
    Future<CatalogMap> metrics(bool Function(CatalogMap) done) async {
      for (var i = 0; i < 120; i++) {
        final value = await backend.control.runtimeMetrics();
        if (done(value)) return value;
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      return backend.control.runtimeMetrics();
    }

    try {
      final imported = await backend.control.importClientProfiles(
        content: Uri.parse(profile).replace(port: relay.port).toString(),
      );
      await backend.control.selectNode(
        imported.snapshot.subscriptions.single.nodes.single.id,
      );
      expect(await backend.control.connect(), 'connected');
      final first = await metrics((m) => m['liveness'] == 'noTraffic');
      expect(first['liveness'], 'noTraffic');
      // Never passed: its exit may refuse the check targets, so it stays.
      await Future<void>.delayed(const Duration(seconds: 6));
      final kept = await backend.control.runtimeMetrics();
      expect(kept['connectedSince'], first['connectedSince']);
      reachable = true;
      expect((await metrics((m) => m['liveness'] == 'ok'))['liveness'], 'ok');
      reachable = false;
      for (final peer in peers) peer.destroy();
      // Traffic that leaves makes liveness check again.
      final client = await Socket.connect(
        InternetAddress.loopbackIPv4,
        (await backend.control.tunnelSettings()).socksPort,
      );
      peers.add(client);
      // The restart resets it: its session ends before a reply.
      unawaited(client.done.catchError((Object _) => client));
      client.add([
        5,
        1,
        0,
        5,
        1,
        0,
        1,
        127,
        0,
        0,
        1,
        target.port >> 8,
        target.port & 255,
        ...List.filled(4096, 0x16),
      ]);
      final restarted = await metrics(
        (m) =>
            m['connectedSince'] != null &&
            m['connectedSince'] != first['connectedSince'],
      );
      expect(restarted['connectedSince'], isNot(first['connectedSince']));
      expect(restarted['state'], 'connected');
      reachable = true;
      expect((await metrics((m) => m['liveness'] == 'ok'))['liveness'], 'ok');
      await checkSocks(
        (await backend.control.tunnelSettings()).socksPort,
        target.port,
      );
    } finally {
      for (final peer in peers) peer.destroy();
      await relay.close();
    }
  });

  // Decision D1 across network changes (R10): the core reports its path
  // generation, and only liveness failures measured on the path it runs on
  // now count toward the restart. A dead server still restarts the tunnel.
  group('a server that stopped while the core path changes', () {
    late ServerSocket relay;
    final peers = <Socket>{};
    var reachable = false;
    PathProcess? core;
    var cores = 0, generation = 1000;
    // Liveness probes started since the server stopped, and how many had
    // started when the tunnel was started again.
    var probes = 0;
    int? probesBeforeRestart;
    void Function(PathProcess)? probeStarted;
    late CatalogMap first;

    Future<CatalogMap> metrics(bool Function(CatalogMap) done) async {
      for (var i = 0; i < 240; i++) {
        final value = await backend.control.runtimeMetrics();
        if (done(value)) return value;
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      return backend.control.runtimeMetrics();
    }

    setUp(() async {
      reachable = false;
      peers.clear();
      core = null;
      cores = probes = 0;
      generation = 1000;
      probesBeforeRestart = null;
      probeStarted = null;
      pathCores = (process, method) {
        if (method == 'runXrayFromJson') {
          if (cores++ > 0) probesBeforeRestart ??= probes;
          core = process;
        } else if (method == 'ping') {
          probes++;
          probeStarted?.call(process);
        }
      };
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        // Longer than the restart takes after the second failure, so no
        // probe of the dead tunnel starts meanwhile and the counts are exact.
        livenessInterval: const Duration(seconds: 5),
        livenessTargets: [
          {
            'id': 'fixture',
            'url': 'http://127.0.0.1:${target.port}/fixture',
            'expectedStatus': 200,
            'expectedBody': body,
          },
        ],
      );
      relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      relay.listen((client) async {
        peers.add(client);
        if (!reachable) return;
        final server = await Socket.connect(
          '127.0.0.1',
          Uri.parse(profile).port,
        );
        peers.add(server);
        unawaited(
          client
              .cast<List<int>>()
              .pipe(server)
              .catchError((Object _) => server),
        );
        unawaited(
          server
              .cast<List<int>>()
              .pipe(client)
              .catchError((Object _) => client),
        );
      });
      final imported = await backend.control.importClientProfiles(
        content: Uri.parse(profile).replace(port: relay.port).toString(),
      );
      await backend.control.selectNode(
        imported.snapshot.subscriptions.single.nodes.single.id,
      );
      reachable = true;
      expect(await backend.control.connect(), 'connected');
      // The path the core starts on.
      core!.reportPath(generation);
      first = await metrics((m) => m['liveness'] == 'ok');
      expect(first['liveness'], 'ok');
      // The server stops while traffic still leaves, so liveness checks again.
      reachable = false;
      for (final peer in peers) peer.destroy();
      probes = 0;
      final client = await Socket.connect(
        InternetAddress.loopbackIPv4,
        (await backend.control.tunnelSettings()).socksPort,
      );
      peers.add(client);
      // The restart resets it: its session ends before a reply.
      unawaited(client.done.catchError((Object _) => client));
      client.add([
        5,
        1,
        0,
        5,
        1,
        0,
        1,
        127,
        0,
        0,
        1,
        target.port >> 8,
        target.port & 255,
        ...List.filled(4096, 0x16),
      ]);
    });

    tearDown(() async {
      pathCores = null;
      for (final peer in peers) peer.destroy();
      await relay.close();
    });

    Future<void> expectRestart() async {
      final restarted = await metrics(
        (m) =>
            m['connectedSince'] != null &&
            m['connectedSince'] != first['connectedSince'],
      );
      expect(restarted['connectedSince'], isNot(first['connectedSince']));
      expect(restarted['state'], 'connected');
    }

    test(
      'a failure measured before the path changed does not count',
      () async {
        // The second check starts on the old path and ends after the core
        // reported a new one: its failure says nothing about the new path.
        probeStarted = (_) {
          if (probes != 2) return;
          Future<void>.delayed(
            const Duration(milliseconds: 300),
            () => core!.reportPath(++generation),
          );
        };
        await expectRestart();
        // The first failure was cleared by the change, the second dropped:
        // two more on the new path restart the dead server's tunnel.
        expect(probesBeforeRestart, 4);
      },
      timeout: const Timeout(Duration(seconds: 120)),
    );

    test(
      'a path change while a failure waits for its confirmation clears it',
      () async {
        // The first failure counts; the path changes before the next check.
        probeStarted = (probe) {
          if (probes != 1) return;
          unawaited(
            probe.exitCode.then(
              (_) => Future<void>.delayed(
                const Duration(milliseconds: 500),
                () => core!.reportPath(++generation),
              ),
            ),
          );
        };
        await expectRestart();
        // Two failures on the new path, not one on each side of the change.
        expect(probesBeforeRestart, 3);
      },
      timeout: const Timeout(Duration(seconds: 120)),
    );

    test(
      'a path that holds still restarts a dead server after two failures',
      () async {
        await expectRestart();
        expect(probesBeforeRestart, 2);
      },
      timeout: const Timeout(Duration(seconds: 120)),
    );
  });

  // A health check begun on one path that ends after the core reported
  // another says nothing about the new one: a pass is not the new path's
  // verified result, and neither it nor a failure postpones the check the
  // path change asked for at once.
  for (final passes in [true, false])
    test(
      'a health check that ends on a newer path publishes nothing '
      '(${passes ? 'pass' : 'invalid target'})',
      () async {
        await backend.dispose();
        backend = createBackend(
          automationProbeSeconds: 5,
          livenessInterval: const Duration(minutes: 5),
          livenessTargets: [
            {
              'id': 'fixture',
              'url': 'http://127.0.0.1:${target.port}/fixture',
              'expectedStatus': 200,
              'expectedBody': body,
            },
          ],
        );
        PathProcess? core;
        pathCores = (process, method) {
          if (method == 'runXrayFromJson') core = process;
        };
        // The health target: each request waits for the test's answer, a
        // pass or a status the check does not expect.
        final health = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        final answers = <Completer<bool>>[];
        final requests = StreamController<Completer<bool>>();
        final arrivals = StreamIterator(requests.stream);
        health.listen((request) async {
          final answer = Completer<bool>();
          answers.add(answer);
          requests.add(answer);
          final ok = await answer.future;
          request.response.persistentConnection = false;
          request.response.statusCode = ok ? 200 : 404;
          request.response.write(body);
          await request.response.close();
        });
        try {
          final imported = await backend.control.importClientProfiles(
            content: profile,
          );
          final group = imported.snapshot.subscriptions.single;
          final node = group.nodes.single.id;
          await backend.control.selectNode(node);
          await backend.control.configureAutomation(
            AutomationConfiguration(
              enabled: true,
              policy: AutomationSelectionPolicy.fixed,
              subscriptionId: group.id,
              nodeIds: [node],
              targets: [
                AutomationTarget(
                  id: 'health',
                  url: 'http://127.0.0.1:${health.port}/health',
                  expectedStatus: 200,
                  expectedBody: body,
                ),
              ],
            ),
          );
          expect(await backend.control.connect(), 'connected');
          // The path the core starts on (A).
          core!.reportPath(1000);
          // The first check runs on A and waits for its answer.
          expect(
            await arrivals.moveNext().timeout(const Duration(seconds: 20)),
            isTrue,
          );
          final first = arrivals.current;
          // The core moves to B while that check runs; then it ends.
          core!.reportPath(1001);
          await Future<void>.delayed(const Duration(milliseconds: 300));
          first.complete(passes);
          // B is checked at once, not 30 s later.
          final checked = await arrivals.moveNext().timeout(
            const Duration(seconds: 8),
            onTimeout: () => false,
          );
          // While B's check runs, nothing has verified B.
          final status = await backend.control.automationStatus();
          expect(
            status['healthNodeID'],
            isNull,
            reason: 'a pass measured on A was published for B',
          );
          expect(
            checked,
            isTrue,
            reason: 'the check B asked for at once was postponed',
          );
        } finally {
          for (final answer in answers) {
            if (!answer.isCompleted) answer.complete(true);
          }
          await backend.control.disconnect();
          await health.close(force: true);
          // A held value pauses the iterator; closing would wait for it.
          await arrivals.cancel();
          await requests.close();
        }
      },
      timeout: const Timeout(Duration(seconds: 90)),
    );

  // Review 3, finding 43: a check begun on one path whose first target fails
  // after the core reported another ends there, cancelled: it does not hold
  // the checker for another target's timeout before the new path's check.
  test(
    'a health check whose target fails on a newer path tries no further target',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 5,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [
          {
            'id': 'fixture',
            'url': 'http://127.0.0.1:${target.port}/fixture',
            'expectedStatus': 200,
            'expectedBody': body,
          },
        ],
      );
      PathProcess? core;
      pathCores = (process, method) {
        if (method == 'runXrayFromJson') core = process;
      };
      // The two health targets: each request waits for the test's answer, a
      // pass or a status the check does not expect.
      final health = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final answers = <Completer<bool>>[];
      final requests =
          StreamController<({String path, Completer<bool> answer})>();
      final arrivals = StreamIterator(requests.stream);
      health.listen((request) async {
        final answer = Completer<bool>();
        answers.add(answer);
        requests.add((path: request.uri.path, answer: answer));
        final ok = await answer.future;
        request.response.persistentConnection = false;
        request.response.statusCode = ok ? 200 : 404;
        request.response.write(body);
        await request.response.close();
      });
      // Two targets need two host names; an IPv4-mapped literal reaches the
      // same IPv4 listener without a lookup.
      AutomationTarget healthTarget(String name, String host) =>
          AutomationTarget(
            id: name,
            url: 'http://$host:${health.port}/$name',
            expectedStatus: 200,
            expectedBody: body,
          );
      try {
        final imported = await backend.control.importClientProfiles(
          content: profile,
        );
        final group = imported.snapshot.subscriptions.single;
        final node = group.nodes.single.id;
        await backend.control.selectNode(node);
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.fixed,
            subscriptionId: group.id,
            nodeIds: [node],
            targets: [
              healthTarget('first', '127.0.0.1'),
              healthTarget('second', '[::ffff:127.0.0.1]'),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        // The path the core starts on (A).
        core!.reportPath(1000);
        // A's check asks its first target and waits for the answer.
        expect(
          await arrivals.moveNext().timeout(const Duration(seconds: 20)),
          isTrue,
        );
        expect(arrivals.current.path, '/first');
        final first = arrivals.current.answer;
        // The core moves to B while that request runs; then it fails.
        core!.reportPath(1001);
        await Future<void>.delayed(const Duration(milliseconds: 300));
        first.complete(false);
        // The next request is B's check, at its first target.
        expect(
          await arrivals.moveNext().timeout(
            const Duration(seconds: 8),
            onTimeout: () => false,
          ),
          isTrue,
          reason: 'no request followed the failed one',
        );
        expect(
          arrivals.current.path,
          '/first',
          reason: "A's stale check went on to its second target",
        );
        // B's first request stays unanswered, so B asks nothing more: any
        // request now would be A's second target.
        expect(
          await arrivals.moveNext().timeout(
            const Duration(seconds: 1),
            onTimeout: () => false,
          ),
          isFalse,
          reason: "A's stale check asked its second target",
        );
      } finally {
        for (final answer in answers) {
          if (!answer.isCompleted) answer.complete(true);
        }
        await backend.control.disconnect();
        await health.close(force: true);
        // A held value pauses the iterator; closing would wait for it. Not
        // awaited: an iterator that never listened leaves it pending.
        await arrivals.cancel();
        unawaited(requests.close());
      }
    },
    timeout: const Timeout(Duration(seconds: 90)),
  );

  // A failover whose failed check ran before a path change must not stop the
  // core: the journal save yields before the restart, and the core may work
  // on the new path.
  test(
    'failover that a path change overtook leaves the core running',
    () async {
      await backend.dispose();
      final check = {
        'id': 'fixture',
        'url': 'http://127.0.0.1:${target.port}/fixture',
        'expectedStatus': 200,
        'expectedBody': body,
      };
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [check],
      );
      PathProcess? core;
      var starts = 0;
      pathCores = (process, method) {
        if (method != 'runXrayFromJson') return;
        core = process;
        starts++;
      };
      // The primary accepts connections and passes nothing.
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final peers = <Socket>{};
      relay.listen(peers.add);
      // The journal gate this test holds, released on the way out at the latest.
      Completer<void>? held;
      try {
        String server(int port, String name) =>
            Uri.parse(profile).replace(port: port, fragment: name).toString();
        final imported = await backend.control.importClientProfiles(
          content: [server(relay.port, 'Primary'), profile].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [id('Primary'), id('Fixture')],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: check['url']! as String,
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        final primary = core!;
        primary.reportPath(1000);
        var exited = false;
        unawaited(primary.exitCode.then((_) => exited = true));
        // The failed checks start failover, whose journal marker waits.
        savedDocuments = [];
        final entered = journalEntered = Completer<void>();
        final gate = held = journalGate = Completer<void>();
        await entered.future.timeout(const Duration(seconds: 60));
        final startsBefore = starts;
        // Saved before it: the failed checks' episode.
        final marker = savedDocuments!.length;
        expect(savedDocuments!.last['pending'], isTrue);
        // The core moves to a new path meanwhile; then the save completes.
        primary.reportPath(1001);
        await Future<void>.delayed(const Duration(milliseconds: 300));
        gate.complete();
        // The round ends with its next save: the rollback of the marker, or
        // the commit of a switch.
        bool ended() =>
            savedDocuments!.skip(marker).any((saved) => saved['pending'] == null);
        for (var i = 0; i < 300 && !ended(); i++) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(ended(), isTrue, reason: 'the failover round did not end');
        expect(starts - startsBefore, 0, reason: 'a core was started');
        expect(exited, isFalse, reason: 'the running core was stopped');
        expect(await backend.control.state(), 'connected');
        expect(
          catalogMap(storedCatalog!['committed'])['selectedNodeId'],
          id('Primary'),
        );
      } finally {
        journalGate = null;
        if (held?.isCompleted == false) held!.complete();
        await backend.control.disconnect();
        await relay.close();
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  // TSPU freezes an SNI after more than 3 near-simultaneous handshakes; count
  // what one Connect opens to its server (all candidates share one here).
  for (final (lowestLatency, coreFailover) in [
    (false, false),
    (true, false),
    // The core, given the backups, opens no connection of its own at a start.
    (true, true),
  ])
    test(
      'a connect handshakes with its server a bounded number of times '
      '(lowest latency: $lowestLatency${coreFailover ? ', failover in the core' : ''})',
      () async {
        await backend.dispose();
        backend = createBackend(
          coreFailover: coreFailover,
          automationProbeSeconds: 2,
          livenessInterval: const Duration(minutes: 5),
          livenessTargets: [
            {
              'id': 'fixture',
              'url': 'http://127.0.0.1:${target.port}/fixture',
              'expectedStatus': 200,
              'expectedBody': body,
            },
          ],
        );
        final clock = Stopwatch()..start();
        final handshakes = <int>[];
        final peers = <Socket>{};
        final relays = [
          for (var i = 0; i < 3; i++)
            await ServerSocket.bind(InternetAddress.loopbackIPv4, 0),
        ];
        for (final relay in relays) {
          relay.listen((client) async {
            handshakes.add(clock.elapsedMilliseconds);
            peers.add(client);
            final server = await Socket.connect(
              '127.0.0.1',
              Uri.parse(profile).port,
            );
            peers.add(server);
            unawaited(
              client
                  .cast<List<int>>()
                  .pipe(server)
                  .catchError((Object _) => server),
            );
            unawaited(
              server
                  .cast<List<int>>()
                  .pipe(client)
                  .catchError((Object _) => client),
            );
          });
        }
        try {
          final imported = await backend.control.importClientProfiles(
            content: [
              for (final (i, relay) in relays.indexed)
                Uri.parse(
                  profile,
                ).replace(port: relay.port, fragment: 'Server $i').toString(),
            ].join('\n'),
          );
          final group = imported.snapshot.subscriptions.single;
          await backend.control.selectNode(group.nodes.first.id);
          if (lowestLatency)
            await backend.control.configureAutomation(
              AutomationConfiguration(
                enabled: true,
                policy: AutomationSelectionPolicy.lowestLatency,
                subscriptionId: group.id,
                nodeIds: [for (final node in group.nodes) node.id],
                targets: [
                  AutomationTarget(
                    id: 'fixture',
                    url: 'http://127.0.0.1:${target.port}/fixture',
                    expectedStatus: 200,
                    expectedBody: body,
                  ),
                ],
              ),
            );
          expect(await backend.control.connect(), 'connected');
          for (var i = 0; i < 60; i++) {
            if ((await backend.control.runtimeMetrics())['liveness'] != null)
              break;
            await Future<void>.delayed(const Duration(milliseconds: 250));
          }
          expect((await backend.control.runtimeMetrics())['liveness'], 'ok');
          await Future<void>.delayed(const Duration(seconds: 1));
          // The connection itself opens only when traffic passes; automation adds a
          // health check and one connection carrying three samples per candidate.
          expect(
            handshakes,
            hasLength(lessThanOrEqualTo(lowestLatency ? 2 + 3 : 1)),
          );
          // TSPU counts handshakes under ~50 ms apart; never three in one window.
          for (var i = 2; i < handshakes.length; i++)
            expect(handshakes[i] - handshakes[i - 2], greaterThanOrEqualTo(50));
          await backend.control.disconnect();
        } finally {
          for (final peer in peers) peer.destroy();
          for (final relay in relays) await relay.close();
        }
      },
    );

  for (final (warmCache, across) in [
    (true, false),
    (false, false),
    (true, true),
  ])
    test(
      'ordered fallback verifies candidate traffic (cached: $warmCache)${across ? ' from another subscription' : ''}',
      () async {
        // Each unreachable candidate costs one probe timeout per target.
        await backend.dispose();
        backend = createBackend(automationProbeSeconds: 2);
        final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final peers = <Socket>{};
        var reachable = true;
        relay.listen((client) async {
          peers.add(client);
          if (!reachable) return;
          try {
            final server = await Socket.connect(
              '127.0.0.1',
              Uri.parse(profile).port,
            );
            peers.add(server);
            unawaited(
              client
                  .cast<List<int>>()
                  .pipe(server)
                  .catchError((Object _) => server),
            );
            unawaited(
              server
                  .cast<List<int>>()
                  .pipe(client)
                  .catchError((Object _) => client),
            );
          } on Object {
            client.destroy();
          }
        });
        try {
          final primary = Uri.parse(
            profile,
          ).replace(port: relay.port, fragment: 'Primary').toString();
          // The failed backup is a different server, since a local group keeps
          // each server once; nothing listens on its port.
          final imported = await backend.control.importClientProfiles(
            content:
                '$primary${across ? '' : '\n$profile'}${warmCache ? '' : '\n${Uri.parse(primary).replace(port: 1, fragment: 'Failed backup')}'}',
          );
          final local = imported.snapshot.subscriptions.single;
          final nodes = local.nodes;
          final first = nodes.singleWhere((node) => node.name == 'Primary').id;
          var fallback = '';
          if (across) {
            final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
            addTearDown(() => feed.close(force: true));
            feed.listen((request) async {
              request.response.write(profile);
              await request.response.close();
            });
            final added = await backend.control.addSubscription(
              'http://127.0.0.1:${feed.port}/fixture',
            );
            final refreshed = await backend.control.refreshSubscription(
              added.snapshot.subscriptions
                  .singleWhere((group) => group.id != local.id)
                  .id,
              challenge: added.warning!.challenge,
            );
            fallback = refreshed.snapshot.subscriptions
                .singleWhere((group) => group.id != local.id)
                .nodes
                .single
                .id;
          } else {
            fallback = nodes.singleWhere((node) => node.name == 'Fixture').id;
          }
          final allowed = [
            first,
            if (!warmCache)
              nodes.singleWhere((node) => node.name == 'Failed backup').id,
            fallback,
          ];
          await backend.control.selectNode(first);
          await backend.control.configureAutomation(
            AutomationConfiguration(
              enabled: true,
              policy: AutomationSelectionPolicy.orderedFallback,
              subscriptionId: local.id,
              nodeIds: allowed,
              targets: [
                for (final host in ['127.0.0.1', 'localhost'])
                  AutomationTarget(
                    id: host,
                    url: 'http://$host:${target.port}/fixture',
                    expectedStatus: 200,
                    expectedBody: body,
                  ),
              ],
            ),
          );
          final before = targetRequests;
          if (!warmCache) reachable = false;
          await backend.control.connect();
          final runtime = lastProcess!;
          if (warmCache) {
            for (var i = 0; i < 150 && targetRequests < before + 7; i++) {
              await Future<void>.delayed(const Duration(milliseconds: 100));
            }
            expect(targetRequests, greaterThanOrEqualTo(before + 7));
            // Preserve coverage of previously verified alternatives as well.
            await Future<void>.delayed(const Duration(seconds: 1));
          } else {
            expect(
              targetRequests,
              before,
              reason: 'No candidate has been verified before this outage',
            );
          }
          reachable = false;
          for (final peer in peers) {
            peer.destroy();
          }
          runtime.kill();
          await runtime.exitCode;
          for (var i = 0; i < 700; i++) {
            expect(
              (await backend.control.subscriptions()).selectedNodeId,
              anyOf(first, fallback),
              reason: 'An unverified failed backup must never be published',
            );
            if ((await backend.control.subscriptions()).selectedNodeId ==
                    fallback &&
                await backend.control.state() == 'connected')
              break;
            await Future<void>.delayed(const Duration(milliseconds: 100));
          }
          expect(
            (await backend.control.subscriptions()).selectedNodeId,
            fallback,
          );
          expect(
            catalogMap(storedCatalog!['committed'])['selectedNodeId'],
            fallback,
          );
          await checkSocks(
            (await backend.control.tunnelSettings()).socksPort,
            target.port,
          );
          // A manual selection makes that server the primary and keeps the backups.
          await backend.control.selectNode(first);
          final saved = catalogMap(
            catalogMap(storedCatalog!['committed'])['automation'],
          );
          expect(saved['policy'], 'orderedFallback');
          expect(saved['nodeIDs'], allowed);
        } finally {
          await backend.control.disconnect();
          await relay.close();
          for (final peer in peers) {
            peer.destroy();
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 90)),
    );

  // The CLI accepts a single check target; its failures alone must count.
  test(
    'ordered fallback with one check target leaves a primary that stops passing traffic',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 2,
      );
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final peers = <Socket>{};
      var reachable = true;
      relay.listen((client) async {
        peers.add(client);
        if (!reachable) return;
        try {
          final server = await Socket.connect(
            '127.0.0.1',
            Uri.parse(profile).port,
          );
          peers.add(server);
          unawaited(
            client
                .cast<List<int>>()
                .pipe(server)
                .catchError((Object _) => server),
          );
          unawaited(
            server
                .cast<List<int>>()
                .pipe(client)
                .catchError((Object _) => client),
          );
        } on Object {
          client.destroy();
        }
      });
      try {
        final primary = Uri.parse(
          profile,
        ).replace(port: relay.port, fragment: 'Primary').toString();
        final imported = await backend.control.importClientProfiles(
          content: '$primary\n$profile',
        );
        final nodes = imported.snapshot.subscriptions.single.nodes;
        final first = nodes.singleWhere((node) => node.name == 'Primary').id;
        final fallback = nodes.singleWhere((node) => node.name == 'Fixture').id;
        await backend.control.selectNode(first);
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: imported.snapshot.subscriptions.single.id,
            nodeIds: [first, fallback],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: 'http://127.0.0.1:${target.port}/fixture',
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        await backend.control.connect();
        final runtime = lastProcess!;
        reachable = false;
        for (final peer in peers) {
          peer.destroy();
        }
        for (var i = 0; i < 1500; i++) {
          if ((await backend.control.subscriptions()).selectedNodeId ==
                  fallback &&
              await backend.control.state() == 'connected')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          fallback,
        );
        expect(lastProcess!.pid, isNot(runtime.pid));
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
        await relay.close();
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 200)),
  );

  // Each failed backup cost a pending save, a rollback save and a restart of
  // the dead primary before the next one was tried.
  test(
    'failover starts each backup once and saves once for the whole round',
    () async {
      await backend.dispose();
      final check = {
        'id': 'fixture',
        'url': 'http://127.0.0.1:${target.port}/fixture',
        'expectedStatus': 200,
        'expectedBody': body,
      };
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [check],
      );
      // The primary accepts connections and passes nothing.
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final peers = <Socket>{};
      relay.listen(peers.add);
      try {
        String server(int port, String name) =>
            Uri.parse(profile).replace(port: port, fragment: name).toString();
        // Nothing listens on ports 1 and 2.
        final imported = await backend.control.importClientProfiles(
          content: [
            server(relay.port, 'Primary'),
            server(1, 'Dead 1'),
            server(2, 'Dead 2'),
            profile,
          ].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [
              for (final name in ['Primary', 'Dead 1', 'Dead 2', 'Fixture'])
                id(name),
            ],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: check['url']! as String,
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        // From here only the failed checks and failover start cores or save.
        coreMethods = [];
        savedDocuments = [];
        for (var i = 0; i < 600; i++) {
          if ((await backend.control.subscriptions()).selectedNodeId ==
                  id('Fixture') &&
              await backend.control.state() == 'connected')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          id('Fixture'),
        );
        expect(
          coreMethods!.where((method) => method == 'runXrayFromJson'),
          hasLength(3),
          reason:
              'each backup starts once; the dead primary does not between them',
        );
        expect(
          [for (final saved in savedDocuments!) saved['pending'] == true],
          [true, false],
          reason: 'one marker and one commit, not two saves per failed backup',
        );
        expect(
          catalogMap(storedCatalog!['committed'])['selectedNodeId'],
          id('Fixture'),
        );
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
        await relay.close();
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 90)),
  );

  // Where the core holds the backups and moves by itself, the same round
  // costs no start of a core, and the selection follows the core.
  test(
    'failover in the core passes the dead backups without starting again',
    () async {
      await backend.dispose();
      final check = {
        'id': 'fixture',
        'url': 'http://127.0.0.1:${target.port}/fixture',
        'expectedStatus': 200,
        'expectedBody': body,
      };
      backend = createBackend(
        coreFailover: true,
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [check],
      );
      // The primary accepts connections and passes nothing.
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final peers = <Socket>{};
      relay.listen(peers.add);
      try {
        String server(int port, String name) =>
            Uri.parse(profile).replace(port: port, fragment: name).toString();
        // Nothing listens on ports 1 and 2.
        final imported = await backend.control.importClientProfiles(
          content: [
            server(relay.port, 'Primary'),
            server(1, 'Dead 1'),
            server(2, 'Dead 2'),
            profile,
          ].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        const names = ['Primary', 'Dead 1', 'Dead 2', 'Fixture'];
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [for (final name in names) id(name)],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: check['url']! as String,
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        final since = (await backend.control
            .runtimeMetrics())['connectedSince'];
        expect(since, isNotNull);
        // The core reports the server it uses a moment after its start.
        for (var i = 0; i < 100; i++) {
          if ((await backend.control.automationStatus())['core'] != null) break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(catalogMap((await backend.control.automationStatus())['core']), {
          'activeNodeID': id('Primary'),
          'switches': 0,
          'exhausted': false,
          'members': [
            {'nodeID': id('Primary'), 'state': 'active'},
            for (final name in names.skip(1))
              {'nodeID': id(name), 'state': 'standby'},
          ],
        });
        coreMethods = [];
        savedDocuments = [];
        // The app's own check of the server is the traffic that waits for it.
        for (var i = 0; i < 600; i++) {
          if ((await backend.control.subscriptions()).selectedNodeId ==
              id('Fixture'))
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          id('Fixture'),
        );
        final metrics = await backend.control.runtimeMetrics();
        expect(metrics['state'], 'connected');
        expect(metrics['connectedSince'], since);
        // Each check of the app runs a core of its own; none starts a tunnel.
        expect(
          coreMethods!.where((method) => method == 'runXrayFromJson'),
          isEmpty,
          reason: 'the core that runs moved to the backup',
        );
        expect(
          [for (final saved in savedDocuments!) saved['pending'] == true],
          everyElement(isFalse),
          reason: 'nothing starts, so no start is marked as under way',
        );
        expect(
          catalogMap(storedCatalog!['committed'])['selectedNodeId'],
          id('Fixture'),
        );
        final core = catalogMap(
          (await backend.control.automationStatus())['core'],
        );
        expect(core['activeNodeID'], id('Fixture'));
        expect(core['switches'], 1);
        expect(core['exhausted'], false);
        final members = [
          for (final member in catalogList(core['members'])) catalogMap(member),
        ];
        expect(
          [for (final member in members) member['state']],
          ['failed', 'failed', 'failed', 'active'],
        );
        // The check the app gave up was the evidence. Without it the core
        // would learn of the server half a minute later, from its own probe
        // of a server nothing was heard from.
        expect(members.first['reason'], 'silent');
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
        await relay.close();
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 90)),
  );

  // The tunnel a core changes servers in runs on through what changes none of
  // its servers. The helper here is a stand-in that says what it was asked and
  // reports the server its "core" uses, as the test tells it to.
  test(
    'a tunnel whose core changes servers restarts only for another set of them',
    () async {
      await backend.dispose();
      backend = createBackend(
        coreFailover: true,
        // The stand-in's listeners pass no traffic, and it never exits.
        livenessTargets: const [],
        helperExitGrace: const Duration(milliseconds: 500),
      );
      String server(int number, {String? host, int user = 0}) {
        final link = Uri.parse(
          profile.replaceFirst(
            userID,
            '00000000-0000-4000-8000-0000000001'
            '${(user * 16 + number).toRadixString(16).padLeft(2, '0')}',
          ),
        );
        return (host == null ? link : link.replace(host: host))
            .replace(fragment: 'S$number')
            .toString();
      }

      // The last server has an IPv6 address only, and is set to use it.
      var changed = 0;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      feed.listen((request) async {
        request.response.write(
          [
            profile,
            server(1),
            server(2),
            server(3, user: changed),
            for (var number = 4; number <= 10; number++) server(number),
            server(11, host: '::1'),
          ].join('\n'),
        );
        await request.response.close();
      });
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final group = added.snapshot.subscriptions.single.id;
      final nodes = (await backend.control.refreshSubscription(
        group,
        challenge: added.warning!.challenge,
      )).snapshot.subscriptions.single.nodes;
      String id(String name) =>
          nodes.singleWhere((node) => node.name == name).id;
      final order = [
        id('Fixture'),
        for (var number = 1; number <= 10; number++) id('S$number'),
      ];
      await backend.control.selectNode(id('Fixture'));
      // The selected server uses IPv4, as the settings say. A server with
      // another IP preference stands behind it as the tunnel its own start
      // compiles: under a rule set of its own.
      final other = id('S11');
      await backend.control.setNodeIPPreference(other, 'ipv6');
      final settings = (await backend.control.tunnelSettings()).copyWith(
        xrayTunEnabled: true,
        blockWithoutVPN: true,
        enforceRoutes: false,
      );
      await backend.control.updateTunnelSettings(settings);
      Future<void> automate(List<String> ids) =>
          backend.control.configureAutomation(
            AutomationConfiguration(
              enabled: true,
              policy: AutomationSelectionPolicy.orderedFallback,
              subscriptionId: group,
              nodeIds: ids,
              targets: [
                AutomationTarget(
                  id: 'fixture',
                  url: 'http://127.0.0.1:${target.port}/fixture',
                  expectedStatus: 200,
                  expectedBody: body,
                ),
              ],
            ),
          );
      await automate([order[0], other, ...order.skip(1)]);
      final events = File.fromUri(temporary.uri.resolve('vpn-core-events'));
      final move = File.fromUri(temporary.uri.resolve('vpn-core-move'));
      await useStub('''
import json, os, socket, subprocess, sys, threading, time
listeners = []
running = None
members = []
output = threading.Lock()
def say(value):
    with output: print(json.dumps(value), flush=True)
def note(entry):
    with open(${jsonEncode(events.path)}, 'a') as events: print(entry, file=events)
# What a reload may not change: the request but its configuration, and the
# configuration but its routing rules, those of its rule sets, and its
# outbounds after the first.
def frame(payload):
    config = json.loads(payload['configJSON'])
    rules = config.get('routing', {}).pop('rules', [])
    for item in config.get('elarniRuleSets', {}).get('sets', []): item['routing'].pop('rules')
    outbounds = config.pop('outbounds')
    rest = {key: value for key, value in payload.items() if key not in ('configJSON', 'reuseSession')}
    return json.dumps([rest, config, outbounds[0]], sort_keys=True), len(rules), len(outbounds)
# The "core" moves to the member the test names, and says so.
def watch():
    seq = 0
    while True:
        time.sleep(0.02)
        try:
            with open(${jsonEncode(move.path)}) as file: active = int(file.read())
            os.remove(${jsonEncode(move.path)})
        except (OSError, ValueError):
            continue
        seq += 1
        say({'event': 'failover', 'data': {'seq': seq, 'active': members[active], 'since': 1000 + seq,
            'switches': seq - 1, 'checks': 0, 'transfers': 0, 'exhausted': False,
            'members': [{'tag': tag, 'state': 'active' if index == active else 'standby'} for index, tag in enumerate(members)]}})
threading.Thread(target=watch, daemon=True).start()
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        members = request['payload'].get('failover', {}).get('members', [])
        sets = json.loads(request['payload']['configJSON']).get('elarniRuleSets', {}).get('sets', [])
        note('runVPN with %d servers, %d of them under rules of their own' % (len(members), sum(len(item['members']) for item in sets)))
        running = frame(request['payload'])
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        say({'success': True, 'data': {}})
    elif method == 'reloadVPN':
        asked = frame(request['payload'])
        note('reloadVPN ' + ('same' if asked[0] == running[0] else 'other') + ' rules %+d outbounds %+d' % (asked[1] - running[1], asked[2] - running[2]))
        running = asked
        say({'success': True, 'data': {}})
    elif method == 'stopVPN':
        note('stopVPN hold' if request['payload'].get('hold') else method)
        for listener in listeners: listener.close()
        listeners.clear()
        say({'success': True, 'data': {}})
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        with output: print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      // The stand-in's core moves to its member [index]; the app follows.
      Future<void> moved(int index, String name) async {
        await move.writeAsString('$index');
        for (var i = 0; i < 200; i++) {
          final core = (await backend.control.automationStatus())['core'];
          if (catalogMap(core ?? const {})['activeNodeID'] == id(name) &&
              (await backend.control.subscriptions()).selectedNodeId ==
                  id(name))
            return;
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        fail('the app did not follow the core to $name');
      }

      Future<bool> verified(String name) async =>
          (await backend.control.subscriptions()).subscriptions
              .expand((source) => source.nodes)
              .singleWhere((node) => node.id == id(name))
              .lastSuccessCurrent;
      try {
        expect(await backend.control.connect(), 'connected');
        // The server and the first eight of its backups: the one under
        // another IP preference among them, where the user has it.
        expect(await events.readAsLines(), [
          'runVPN with 9 servers, 1 of them under rules of their own',
        ]);
        await moved(0, 'Fixture');
        expect(
          [
            for (final member in catalogList(
              catalogMap(
                (await backend.control.automationStatus())['core'],
              )['members'],
            ))
              member['nodeID'],
          ],
          [order[0], other, ...order.skip(1).take(7)],
        );

        // The core moves to a backup, and the selection follows it. A change
        // of per-app routing then still reaches the tunnel as it runs: it is
        // the tunnel of the server it started with, and is asked as that one.
        await moved(2, 'S1');
        expect(await verified('S1'), true);
        await backend.control.updateTunnelSettings(
          settings.copyWith(
            perAppMode: 'bypass',
            perAppProcesses: ['fixture.exe'],
          ),
        );
        expect(await backend.control.state(), 'connected');
        // The rules send the program direct: beside the outbound that carries
        // the other programs' traffic, the direct one of the server under
        // another IP preference, which its rule set names.
        expect((await events.readAsLines()).skip(1), [
          'reloadVPN same rules +3 outbounds +2',
        ]);

        // A refresh changes a backup. The tunnel keeps the one it has, and a
        // move to it proves nothing of the new one.
        changed = 1;
        await backend.control.refreshSubscription(group);
        expect((await events.readAsLines()).length, 2);
        await moved(4, 'S3');
        expect(await verified('S3'), false);

        // The core has the first eight backups; the order of the others is
        // not its business, and no reason to start again.
        await automate([
          order[0],
          other,
          ...order.skip(1).take(8),
          order[10],
          order[9],
        ]);
        expect(await backend.control.state(), 'connected');
        expect((await events.readAsLines()).length, 2);
        // Another order of the ones it has is.
        await automate([
          order[0],
          other,
          order[2],
          order[1],
          ...order.skip(3).take(6),
          order[10],
          order[9],
        ]);
        expect(await backend.control.state(), 'connected');
        final restarted = (await events.readAsLines()).skip(2).toList();
        expect(restarted, isNot(contains(startsWith('reloadVPN'))));
        expect(restarted.last, startsWith('runVPN with '));
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  // A backup under another routing profile stands behind the server as the
  // tunnel its own start would be: the core changes the rules and the DNS with
  // the server (the config's "elarniRuleSets"), and each server is found by
  // the hosts of its own tunnel.
  test('failover in the core moves to a backup under another routing profile, '
      'with its rules', () async {
    await backend.dispose();
    final check = {
      'id': 'fixture',
      'url': 'http://127.0.0.1:${target.port}/fixture',
      'expectedStatus': 200,
      'expectedBody': body,
    };
    backend = createBackend(
      coreFailover: true,
      automationProbeSeconds: 2,
      automationRetrySeconds: 1,
      livenessInterval: const Duration(minutes: 5),
      livenessTargets: [check],
    );
    // The direct outbound then asks the tunnel's DNS, whose hosts name the
    // sites of this test.
    await backend.control.updateTunnelSettings(
      (await backend.control.tunnelSettings()).copyWith(
        profilePreferredIP: 'ipv4',
      ),
    );
    // The two servers have one name, and each one's own profile says where
    // it is: nothing answers at the first address, the fixture at the second.
    String server(String name, int port, String address) => jsonEncode({
      'remarks': name,
      'dns': {
        'hosts': {'domain:backup.test': address},
      },
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': {
            'vnext': [
              {
                'address': 'node.backup.test',
                'port': port,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => feed.close(force: true));
    feed.listen((request) async {
      request.response.write(
        server('Fixture', Uri.parse(profile).port, '127.0.0.1'),
      );
      await request.response.close();
    });
    final local = (await backend.control.importClientProfiles(
      content: server('Primary', await freePort(), '127.0.0.2'),
    )).snapshot.subscriptions.single;
    final added = await backend.control.addSubscription(
      'http://127.0.0.1:${feed.port}/feed',
    );
    final provider = added.snapshot.subscriptions
        .singleWhere((source) => source.id != local.id)
        .id;
    final primary = local.nodes.single.id;
    final fixture =
        (await backend.control.refreshSubscription(
              provider,
              challenge: added.warning!.challenge,
            )).snapshot.subscriptions
            .singleWhere((source) => source.id == provider)
            .nodes
            .single
            .id;
    // Each profile sends one site direct, to the address its own hosts give
    // it, and blocks the other profile's.
    Future<String> route(
      String name, {
      required String direct,
      required String blocked,
    }) async => (await backend.control.importRouting(
      jsonEncode({
        'Name': name,
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DnsHosts': {direct: '127.0.0.1'},
        'DirectSites': ['full:$direct'],
        'BlockSites': ['full:$blocked'],
      }),
    )).profiles.singleWhere((profile) => profile.name == name).id;
    await backend.control.assignRoutingProfile(
      local.id,
      await route('Primary route', direct: 'stays.test', blocked: 'moves.test'),
    );
    await backend.control.assignRoutingProfile(
      provider,
      await route('Backup route', direct: 'moves.test', blocked: 'stays.test'),
    );
    await backend.control.selectNode(primary);
    await backend.control.configureAutomation(
      AutomationConfiguration(
        enabled: true,
        policy: AutomationSelectionPolicy.orderedFallback,
        subscriptionId: local.id,
        nodeIds: [primary, fixture],
        targets: [
          AutomationTarget(
            id: 'fixture',
            url: check['url']! as String,
            expectedStatus: 200,
            expectedBody: body,
          ),
        ],
      ),
    );
    try {
      targetHosts.clear();
      expect(await backend.control.connect(), 'connected');
      final ports = await backend.control.tunnelSettings();
      final since = (await backend.control.runtimeMetrics())['connectedSince'];
      // On the server it started with, the tunnel runs under that server's
      // profile.
      await checkSocks(
        ports.socksPort,
        target.port,
        host: 'stays.test',
        targetDomain: 'stays.test',
      );
      for (var i = 0; i < 100; i++) {
        if ((await backend.control.automationStatus())['core'] != null) break;
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      final held = (await backend.control.automationStatus())['core'];
      expect(held, isNotNull, reason: 'the core holds no backup');
      expect(
        [
          for (final member in catalogList(catalogMap(held)['members']))
            member['nodeID'],
        ],
        [primary, fixture],
      );
      coreMethods = [];
      for (var i = 0; i < 600; i++) {
        if ((await backend.control.subscriptions()).selectedNodeId == fixture)
          break;
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect((await backend.control.subscriptions()).selectedNodeId, fixture);
      final metrics = await backend.control.runtimeMetrics();
      expect(metrics['state'], 'connected');
      expect(metrics['connectedSince'], since);
      expect(
        coreMethods!.where((method) => method == 'runXrayFromJson'),
        isEmpty,
        reason: 'the core that runs moved to the backup',
      );
      // The tunnel is under the backup's profile now: its rules send the
      // site direct, and its hosts say where the site is.
      await checkSocks(
        ports.socksPort,
        target.port,
        host: 'moves.test',
        targetDomain: 'moves.test',
      );
      // And blocks what the profile of the server it left sent direct.
      await expectLater(
        checkSocks(
          ports.socksPort,
          target.port,
          host: 'stays.test',
          targetDomain: 'stays.test',
        ),
        throwsA(anything),
      );
      expect(targetHosts['moves.test'], 1);
      expect(
        targetHosts['stays.test'],
        1,
        reason: 'only the request made before the move reached the site',
      );
    } finally {
      await backend.control.disconnect();
    }
  }, timeout: const Timeout(Duration(seconds: 90)));

  // The stand-in helper again: what the app asks of a tunnel whose core holds
  // backups under another routing profile.
  test(
    'a tunnel holds the backups under another routing profile with their rule '
    'set',
    () async {
      await backend.dispose();
      backend = createBackend(
        coreFailover: true,
        // The stand-in's listeners pass no traffic, and it never exits.
        livenessTargets: const [],
        helperExitGrace: const Duration(milliseconds: 500),
      );
      final assets = '${coreEnvironment['LOCALAPPDATA']}/Elarni/assets';
      final events = File.fromUri(temporary.uri.resolve('rule-set-events'));
      final move = File.fromUri(temporary.uri.resolve('rule-set-move'));
      await useStub('''
import json, os, socket, subprocess, sys, threading, time, uuid
listeners = []
running = None
members = []
output = threading.Lock()
def say(value):
    with output: print(json.dumps(value), flush=True)
def note(entry):
    with open(${jsonEncode(events.path)}, 'a') as events: print(json.dumps(entry), file=events)
# What a reload may not change: the request but its configuration, and the
# configuration but its routing rules, those of its rule sets, and its
# outbounds after the first.
def frame(payload):
    config = json.loads(payload['configJSON'])
    config.get('routing', {}).pop('rules', None)
    sets = config.get('elarniRuleSets', {}).get('sets', [])
    told = [[len(item['members']), len(item['routing'].pop('rules'))] for item in sets]
    outbounds = config.pop('outbounds')
    rest = {key: value for key, value in payload.items() if key not in ('configJSON', 'reuseSession')}
    return json.dumps([rest, config, outbounds[0]], sort_keys=True), told
# The "core" moves to the member the test names, and says so.
def watch():
    seq = 0
    while True:
        time.sleep(0.02)
        try:
            with open(${jsonEncode(move.path)}) as file: active = int(file.read())
            os.remove(${jsonEncode(move.path)})
        except (OSError, ValueError):
            continue
        seq += 1
        say({'event': 'failover', 'data': {'seq': seq, 'active': members[active], 'since': 1000 + seq,
            'switches': seq - 1, 'checks': 0, 'transfers': 0, 'exhausted': False,
            'members': [{'tag': tag, 'state': 'active' if index == active else 'standby'} for index, tag in enumerate(members)]}})
threading.Thread(target=watch, daemon=True).start()
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        members = request['payload'].get('failover', {}).get('members', [])
        running = frame(request['payload'])
        note({'method': method, 'servers': len(members), 'sets': running[1], 'assets': request['payload'].get('assetRevision')})
        config = json.loads(request['payload']['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        say({'success': True, 'data': {}})
    elif method == 'reloadVPN':
        asked = frame(request['payload'])
        note({'method': method, 'same': asked[0] == running[0], 'sets': asked[1], 'assets': request['payload'].get('assetRevision')})
        running = asked
        say({'success': True, 'data': {}})
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        say({'success': True, 'data': {}})
    elif method == 'prepareRoutingAssets':
        # Each profile gets files of its own; the core runs only a profile whose directory exists.
        revision = uuid.uuid4().hex + uuid.uuid4().hex
        os.makedirs(os.path.join(${jsonEncode(assets)}, revision))
        say({'success': True, 'data': {'assetRevision': revision, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}})
        break
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        with output: print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
      String server(int number) => Uri.parse(
        profile.replaceFirst(
          userID,
          '00000000-0000-4000-8000-0000000001'
          '${number.toRadixString(16).padLeft(2, '0')}',
        ),
      ).replace(fragment: 'S$number').toString();
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      feed.listen((request) async {
        request.response.write([server(1), server(2)].join('\n'));
        await request.response.close();
      });
      await prepare();
      final local =
          (await backend.control.subscriptions()).subscriptions.single;
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final provider = added.snapshot.subscriptions
          .singleWhere((source) => source.id != local.id)
          .id;
      final nodes = [
        ...local.nodes,
        ...(await backend.control.refreshSubscription(
              provider,
              challenge: added.warning!.challenge,
            )).snapshot.subscriptions
            .singleWhere((source) => source.id == provider)
            .nodes,
      ];
      String id(String name) =>
          nodes.singleWhere((node) => node.name == name).id;
      // Two profiles with other rules, each over geofiles of its own links.
      CatalogMap profileOf(String name, String site) => {
        'Name': name,
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['full:$site'],
        'Geositeurl': 'https://fixture.invalid/$name/geosite.dat',
        'UseChunkFiles': 'true',
      };
      Future<String> route(String name, String site) async =>
          (await backend.control.importRouting(
            jsonEncode(profileOf(name, site)),
          )).profiles.singleWhere((profile) => profile.name == name).id;
      final first = await route('first', 'one.example');
      final second = await route('second', 'two.example');
      await backend.control.assignRoutingProfile(local.id, first);
      await backend.control.assignRoutingProfile(provider, second);
      Object? files(String route) => catalogList(
        catalogMap(storedCatalog!['committed'])['profiles'],
      ).singleWhere((profile) => profile['id'] == route)['assetRevision'];
      expect(files(first), isNotNull);
      expect(files(second), isNot(files(first)));
      final settings = (await backend.control.tunnelSettings()).copyWith(
        xrayTunEnabled: true,
        blockWithoutVPN: true,
        enforceRoutes: false,
      );
      await backend.control.updateTunnelSettings(settings);
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.orderedFallback,
          subscriptionId: local.id,
          nodeIds: [id('Fixture'), id('S1'), id('S2')],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: 'http://127.0.0.1:${target.port}/fixture',
              expectedStatus: 200,
              expectedBody: body,
            ),
          ],
        ),
      );
      Future<List<CatalogMap>> told() async => [
        for (final line in await events.readAsLines())
          catalogMap(jsonDecode(line)),
      ];
      // The rule sets a request had: the servers and the rules of each.
      List<Object?> sets(CatalogMap entry) => entry['sets']! as List;
      // The stand-in's core moves to its member [index]; the app follows.
      Future<void> moved(int index, String name) async {
        await move.writeAsString('$index');
        for (var i = 0; i < 200; i++) {
          final core = (await backend.control.automationStatus())['core'];
          if (catalogMap(core ?? const {})['activeNodeID'] == id(name) &&
              (await backend.control.subscriptions()).selectedNodeId ==
                  id(name))
            return;
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        fail('the app did not follow the core to $name');
      }

      try {
        expect(await backend.control.connect(), 'connected');
        // The server, and both backups behind it under one rule set: the
        // rules of their own profile. The core has the first profile's files.
        var asked = await told();
        expect(asked, hasLength(1));
        expect(asked.single['method'], 'runVPN');
        expect(asked.single['servers'], 3);
        expect(asked.single['assets'], files(first));
        final rules = (sets(asked.single).single! as List)[1] as int;
        expect(sets(asked.single), [
          [2, rules],
        ]);
        await moved(0, 'Fixture');

        // A change of per-app routing reaches the tunnel as it runs, in the
        // rules of its rule set too.
        await backend.control.updateTunnelSettings(
          settings.copyWith(
            perAppMode: 'bypass',
            perAppProcesses: ['fixture.exe'],
          ),
        );
        expect(await backend.control.state(), 'connected');
        asked = await told();
        expect(asked, hasLength(2));
        expect(asked.last['method'], 'reloadVPN');
        expect(asked.last['same'], true);
        final grown = (sets(asked.last).single! as List)[1] as int;
        expect(grown, greaterThan(rules));
        expect(sets(asked.last), [
          [2, grown],
        ]);

        // The core moves to a backup, and the selection follows it to a
        // server under the other profile. The tunnel is still the one that
        // was started, with the files it holds: a change of per-app routing
        // is asked of it as that tunnel.
        await moved(1, 'S1');
        await backend.control.updateTunnelSettings(
          settings.copyWith(
            perAppMode: 'bypass',
            perAppProcesses: ['fixture.exe', 'other.exe'],
          ),
        );
        expect(await backend.control.state(), 'connected');
        asked = await told();
        expect(asked, hasLength(3));
        expect(asked.last['method'], 'reloadVPN');
        expect(asked.last['same'], true);
        expect(asked.last['assets'], files(first));

        // The user gives the first profile other rules. The selected server
        // is not under it, but the core holds one that is, with the rules as
        // they were: the tunnel starts again, from the selected server, with
        // the first one behind it under a rule set.
        await backend.control.updateRoutingProfile(
          first,
          jsonEncode(profileOf('first', 'changed.example')),
        );
        expect(await backend.control.state(), 'connected');
        asked = await told();
        expect(asked.length, greaterThan(3));
        expect(asked.skip(3).map((entry) => entry['method']), ['runVPN']);
        expect(asked.last['servers'], 3);
        expect(asked.last['assets'], files(second));
        expect((sets(asked.last).single! as List)[0], 1);
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  // The core of a server reads the geofiles of that server's profile for the
  // rules of the backups it holds too, so a profile's files keep the codes of
  // the other profiles over the same links.
  test('a profile\'s geofiles keep the codes of the other profiles over the '
      'same links', () async {
    final requests = File.fromUri(temporary.uri.resolve('shared-codes'));
    await useStub('''
import json, sys, uuid
request = json.loads(sys.stdin.readline())
if request['method'] == 'prepareRoutingAssets':
    with open(${jsonEncode(requests.path)}, 'a') as log: print(json.dumps(request['payload']), file=log)
    print(json.dumps({'success': True, 'data': {'assetRevision': uuid.uuid4().hex + uuid.uuid4().hex, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}}), flush=True)
else:
    print(json.dumps({'success': False, 'error': 'unexpected'}), flush=True)
''');
    Future<String> route(
      String name,
      String link, {
      List<String> proxy = const [],
      List<String> direct = const [],
      List<String> block = const [],
      List<String> directIPs = const [],
    }) async => (await backend.control.importRouting(
      jsonEncode({
        'Name': name,
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'ProxySites': proxy,
        'DirectSites': direct,
        'BlockSites': block,
        'DirectIp': directIPs,
        'Geoipurl': 'https://fixture.invalid/$link/geoip.dat',
        'Geositeurl': 'https://fixture.invalid/$link/geosite.dat',
        'UseChunkFiles': 'true',
      }),
    )).profiles.singleWhere((profile) => profile.name == name).id;
    // What the last preparation of the profile that needs [code] asked for.
    void asked(String code, List<String> needed, List<String> skipped) {
      final request = [
        for (final line in requests.readAsLinesSync())
          catalogMap(jsonDecode(line)),
      ].lastWhere((request) => (request['selectors']! as List).contains(code));
      expect(request['selectors'], needed, reason: 'needed with $code');
      expect(request['optional'], skipped, reason: 'kept with $code');
    }

    await route(
      'one',
      'shared',
      proxy: ['geosite:one'],
      direct: ['geosite:mine'],
    );
    asked('geosite:one', ['geosite:one'], ['geosite:mine']);
    final second = await route(
      'two',
      'shared',
      proxy: ['geosite:two'],
      block: ['geosite:theirs'],
      directIPs: ['!geoip:ru'],
    );
    await route('three', 'other', proxy: ['geosite:three']);
    // The codes of the other profile over the same links stay in the files.
    // None of them is needed here, not the one the other profile's rule
    // negates either, which that profile's own files may not lack: the
    // profile that needs a code the files lack says so at its own preparation.
    asked(
      'geosite:one',
      ['geosite:one'],
      ['geoip:ru', 'geosite:mine', 'geosite:theirs', 'geosite:two'],
    );
    asked(
      'geosite:two',
      ['geoip:ru', 'geosite:two'],
      ['geosite:mine', 'geosite:one', 'geosite:theirs'],
    );
    asked('geosite:three', ['geosite:three'], []);
    // A profile that is off runs no server.
    await backend.control.setRoutingProfileEnabled(second, false);
    asked('geosite:one', ['geosite:one'], ['geosite:mine']);
  });

  // A backup whose dns.hosts matcher fails (for instance, a missing geosite
  // list) must be isolated and dropped rather than aborting primary startup,
  // and profileHostMappings must receive the selected routing asset revision.
  test('backup DNS matcher failure isolates only the backup and passes '
      'selected asset revision', () async {
    await backend.dispose();
    backend = createBackend(coreFailover: true);
    final requests = File.fromUri(temporary.uri.resolve('host-map-requests'));
    final started = File.fromUri(temporary.uri.resolve('host-map-started'));
    const assetRev =
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    final settings = (await backend.control.tunnelSettings()).copyWith(
      xrayTunEnabled: false,
      useDNSFromJSON: true,
    );
    await backend.control.updateTunnelSettings(settings);
    const userID = '00000000-0000-4000-8000-000000000001';
    final primaryProfile = jsonEncode({
      'remarks': 'Primary',
      'dns': {
        'hosts': {'primary.elarni.test': '127.0.0.1'},
      },
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'streamSettings': {'network': 'tcp', 'security': 'none'},
          'settings': {
            'vnext': [
              {
                'address': '127.0.0.1',
                'port': 443,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final badBackupProfile = jsonEncode({
      'remarks': 'BadBackup',
      'dns': {
        'hosts': {'geosite:missing': '127.0.0.9'},
        'servers': ['9.9.9.9'],
      },
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'streamSettings': {'network': 'tcp', 'security': 'none'},
          'settings': {
            'vnext': [
              {
                'address': 'bad-backup.elarni.test',
                'port': 444,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final goodBackupProfile = jsonEncode({
      'remarks': 'GoodBackup',
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'streamSettings': {'network': 'tcp', 'security': 'none'},
          'settings': {
            'vnext': [
              {
                'address': '127.0.0.2',
                'port': 445,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final sub = (await backend.control.importClientProfiles(
      content: jsonEncode([
        jsonDecode(primaryProfile),
        jsonDecode(badBackupProfile),
        jsonDecode(goodBackupProfile),
      ]),
    )).snapshot.subscriptions.single;
    String nodeId(String name) =>
        sub.nodes.singleWhere((n) => n.name == name).id;
    final primaryId = nodeId('Primary');
    final badBackupId = nodeId('BadBackup');
    final goodBackupId = nodeId('GoodBackup');
    await useStub('''
import json, socket, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    payload = request.get('payload', {})
    if method == 'prepareRoutingAssets':
        print(json.dumps({'success': True, 'data': {
            'assetRevision': ${jsonEncode(assetRev)},
            'geofileStatus': 'ready',
            'reductionStatus': 'ready',
            'geofiles': [{'name': 'geosite', 'originalSha256': 'sha-v1'}],
        }}), flush=True)
    elif method == 'profileHostMappings':
        with open(${jsonEncode(requests.path)}, 'a') as log:
            print(json.dumps(payload), file=log)
        if 'geosite:missing' in payload.get('configJSON', ''):
            print(json.dumps({'success': False, 'error': 'invalid_profile'}), flush=True)
        else:
            print(json.dumps({'success': True, 'data': {
                'primary.elarni.test': {'addresses': ['127.0.0.1']},
            }}), flush=True)
    elif method == 'runXrayFromJson':
        config = json.loads(payload['configJSON'])
        with open(${jsonEncode(started.path)}, 'w') as out:
            json.dump(payload, out)
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
        continue
    elif method == 'getXrayState':
        print(json.dumps({'success': True, 'data': {'running': bool(listeners)}}), flush=True)
    elif method == 'stopXray':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    else:
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    break
''');
    final routing = await backend.control.importRouting(
      jsonEncode({
        'Name': 'Primary Route',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['full:example.com'],
        'Geositeurl': 'https://fixture.invalid/geosite.dat',
        'UseChunkFiles': 'true',
      }),
    );
    final routeId = routing.profiles.single.id;
    await backend.control.assignRoutingProfile(sub.id, routeId);
    await backend.control.selectNode(primaryId);
    await backend.control.configureAutomation(
      AutomationConfiguration(
        enabled: true,
        policy: AutomationSelectionPolicy.orderedFallback,
        subscriptionId: sub.id,
        nodeIds: [primaryId, badBackupId, goodBackupId],
        targets: const [
          AutomationTarget(
            id: 'probe',
            url: 'http://127.0.0.1:9/',
            expectedStatus: 204,
            expectedBody: '',
          ),
        ],
      ),
    );
    await backend.control.connect();
    expect(await backend.control.state(), 'connected');
    final mapRequests = [
      for (final line in await requests.readAsLines())
        catalogMap(jsonDecode(line)),
    ];
    expect(mapRequests, isNotEmpty);
    for (final req in mapRequests) {
      expect(req['assetRevision'], assetRev);
    }
    expect(
      mapRequests.any(
        (req) => (req['configJSON'] as String).contains('geosite:missing'),
      ),
      isTrue,
    );
    final runPayload = catalogMap(jsonDecode(await started.readAsString()));
    final failoverMembers =
        ((runPayload['failover'] as Map)['members'] as List).cast<String>();
    // Primary + GoodBackup remain; BadBackup was isolated and turned into blackhole.
    expect(failoverMembers, hasLength(2));
    final runConfig = catalogMap(jsonDecode(runPayload['configJSON']! as String));
    final outbounds = catalogList(runConfig['outbounds']);
    expect(
      outbounds.where((o) => o['protocol'] == 'blackhole'),
      isNotEmpty,
    );
    await backend.control.disconnect();
  });

  // Re-review P1 #7: During a kill-switch-preserving restart, _rememberAddresses
  // must skip backup endpoints whose DNS host-mapping section failed so it never
  // sends an unmapped system DNS lookup for a hostname that should be aliased or blocked.
  test('restart pre-resolution skips failed backup DNS sections', () async {
    await backend.dispose();
    backend = createBackend(coreFailover: true);
    final lookups = File.fromUri(temporary.uri.resolve('remember-lookups'));
    const userID = '00000000-0000-4000-8000-000000000001';
    final primaryProfile = jsonEncode({
      'remarks': 'Primary',
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'streamSettings': {'network': 'tcp', 'security': 'none'},
          'settings': {
            'vnext': [
              {
                'address': '127.0.0.1',
                'port': 443,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final badBackupProfile = jsonEncode({
      'remarks': 'BadBackup',
      'dns': {
        'hosts': {'geosite:missing': '127.0.0.9'},
        'servers': ['9.9.9.9'],
      },
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'streamSettings': {'network': 'tcp', 'security': 'none'},
          'settings': {
            'vnext': [
              {
                'address': 'never-lookup-failed-backup.elarni.test',
                'port': 444,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final goodBackupProfile = jsonEncode({
      'remarks': 'GoodBackup',
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'streamSettings': {'network': 'tcp', 'security': 'none'},
          'settings': {
            'vnext': [
              {
                'address': 'good-backup.elarni.test',
                'port': 445,
                'users': [
                  {'id': userID, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
      ],
    });
    final sub = (await backend.control.importClientProfiles(
      content: jsonEncode([
        jsonDecode(primaryProfile),
        jsonDecode(badBackupProfile),
        jsonDecode(goodBackupProfile),
      ]),
    )).snapshot.subscriptions.single;
    String nodeId(String name) =>
        sub.nodes.singleWhere((n) => n.name == name).id;
    final primaryId = nodeId('Primary');
    final badBackupId = nodeId('BadBackup');
    final goodBackupId = nodeId('GoodBackup');
    await useStub('''
import json, socket, sys
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    payload = request.get('payload', {})
    if method == 'profileHostMappings':
        if 'geosite:missing' in payload.get('configJSON', ''):
            print(json.dumps({'success': False, 'error': 'invalid_profile'}), flush=True)
        else:
            print(json.dumps({'success': True, 'data': {}}), flush=True)
        break
    elif method == 'lookupHost':
        with open(${jsonEncode(lookups.path)}, 'a') as log:
            print(payload.get('host', ''), file=log)
        print(json.dumps({'success': True, 'data': {'addresses': ['127.0.0.1']}}), flush=True)
        break
    elif method == 'validateConfig':
        print(json.dumps({'success': True, 'data': {'valid': True}}), flush=True)
        break
    elif method == 'runVPN':
        config = json.loads(payload['configJSON'])
        for inbound in config['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
        continue
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'success': True, 'data': {}}), flush=True)
        continue
    else:
        print(json.dumps({'success': True, 'data': {}}), flush=True)
        break
''');
    await backend.control.selectNode(primaryId);
    final settings = (await backend.control.tunnelSettings()).copyWith(
      xrayTunEnabled: true,
      blockWithoutVPN: true,
      enforceRoutes: false,
      useDNSFromJSON: true,
    );
    await backend.control.updateTunnelSettings(settings);
    await backend.control.configureAutomation(
      AutomationConfiguration(
        enabled: true,
        policy: AutomationSelectionPolicy.orderedFallback,
        subscriptionId: sub.id,
        nodeIds: [primaryId, badBackupId, goodBackupId],
        targets: const [
          AutomationTarget(
            id: 'probe',
            url: 'http://127.0.0.1:9/',
            expectedStatus: 204,
            expectedBody: '',
          ),
        ],
      ),
    );
    await backend.control.connect();
    expect(await backend.control.state(), 'connected');
    // Trigger a kill-switch-preserving restart (e.g. toggling sniffing) so
    // _rememberAddresses runs while connected.
    await backend.control.updateTunnelSettings(
      settings.copyWith(sniffingEnabled: !settings.sniffingEnabled),
    );
    expect(await backend.control.state(), 'connected');
    final asked = lookups.existsSync() ? await lookups.readAsLines() : const [];
    expect(asked, contains('good-backup.elarni.test'));
    expect(asked, isNot(contains('never-lookup-failed-backup.elarni.test')));
    await backend.control.disconnect();
  });

  // When every backup fails, the round ends where it began: the primary is
  // selected, saved and running again, started once rather than per backup.
  test(
    'failover that finds no working backup restores the primary once',
    () async {
      await backend.dispose();
      final check = {
        'id': 'fixture',
        'url': 'http://127.0.0.1:${target.port}/fixture',
        'expectedStatus': 200,
        'expectedBody': body,
      };
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [check],
      );
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final peers = <Socket>{};
      relay.listen(peers.add);
      try {
        String server(int port, String name) =>
            Uri.parse(profile).replace(port: port, fragment: name).toString();
        final imported = await backend.control.importClientProfiles(
          content: [
            server(relay.port, 'Primary'),
            server(1, 'Dead 1'),
            server(2, 'Dead 2'),
          ].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [
              for (final name in ['Primary', 'Dead 1', 'Dead 2']) id(name),
            ],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: check['url']! as String,
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        coreMethods = [];
        savedDocuments = [];
        // The round ends after its rollback with this status.
        var status = await backend.control.automationStatus();
        for (var i = 0; i < 600; i++) {
          status = await backend.control.automationStatus();
          if (status['status'] == 'exhaustedCandidates') break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(status['status'], 'exhaustedCandidates');
        expect(catalogMap(status['candidateFailures']!).keys, {
          id('Dead 1'),
          id('Dead 2'),
        });
        expect(await backend.control.state(), 'connected');
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          id('Primary'),
        );
        expect(
          catalogMap(storedCatalog!['committed'])['selectedNodeId'],
          id('Primary'),
        );
        expect(storedCatalog!['pending'], isNull);
        expect(
          coreMethods!.where((method) => method == 'runXrayFromJson'),
          hasLength(3),
          reason: 'each backup once, then the primary once',
        );
        expect(
          savedDocuments!.where((saved) => saved['pending'] == true),
          hasLength(1),
          reason: 'one marker for the round, not one per failed backup',
        );
      } finally {
        await backend.control.disconnect();
        await relay.close();
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 90)),
  );

  // N9-01: a server whose network freezes each connection after about 16 KB
  // passes every small probe while pages hang. Two stalled transfer checks in a
  // row make the connection 'stalled', recovery leaves it, and a backup that
  // stalls too is skipped.
  test(
    'failover leaves a server whose network cuts transfers off',
    () async {
      await backend.dispose();
      final check = {
        'id': 'fixture',
        'url': 'http://127.0.0.1:${target.port}/fixture',
        'expectedStatus': 200,
        'expectedBody': body,
      };
      // A body well past the 96 KB the check needs, sent only uncompressed.
      final large = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final payload = List<int>.filled(1 << 20, 0x61);
      large.listen((request) async {
        request.response.persistentConnection = false;
        if (request.headers.value('accept-encoding') != 'identity') {
          request.response.statusCode = 400;
        } else {
          request.response.contentLength = payload.length;
          request.response.add(payload);
        }
        await request.response.close();
      });
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [check],
        transferTargets: [
          {'id': 'large', 'url': 'http://127.0.0.1:${large.port}/large'},
        ],
        transferDelay: Duration.zero,
        transferRecheck: const Duration(seconds: 1),
        transferIdle: const Duration(milliseconds: 500),
      );
      // Each relay passes 16 KB from the server on each connection; past that
      // the bytes vanish and the connection stays open, as on a frozen path.
      final peers = <Socket>{};
      Future<ServerSocket> freezing() async {
        final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        relay.listen((client) async {
          peers.add(client);
          final server = await Socket.connect(
            '127.0.0.1',
            Uri.parse(profile).port,
          );
          peers.add(server);
          unawaited(
            client
                .cast<List<int>>()
                .pipe(server)
                .catchError((Object _) => server),
          );
          var passed = 0;
          server.listen(
            (data) {
              final room = 16384 - passed;
              if (room <= 0) return;
              final part = data.length <= room ? data : data.sublist(0, room);
              passed += part.length;
              client.add(part);
            },
            onDone: () {
              if (passed < 16384) client.destroy();
            },
            onError: (Object _) {},
            cancelOnError: true,
          );
        });
        return relay;
      }

      final primary = await freezing(), backup = await freezing();
      try {
        String server(int port, String name) =>
            Uri.parse(profile).replace(port: port, fragment: name).toString();
        final imported = await backend.control.importClientProfiles(
          content: [
            server(primary.port, 'Primary'),
            server(backup.port, 'Backup'),
            profile,
          ].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [
              for (final name in ['Primary', 'Backup', 'Fixture']) id(name),
            ],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: check['url']! as String,
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        final seen = <Object?>{};
        final statuses = <Object?>{};
        for (var i = 0; i < 600; i++) {
          final metrics = await backend.control.runtimeMetrics();
          seen.add(metrics['liveness']);
          statuses.add((await backend.control.automationStatus())['status']);
          if ((await backend.control.subscriptions()).selectedNodeId ==
                  id('Fixture') &&
              metrics['state'] == 'connected')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          statuses,
          contains('healthy'),
          reason: 'the small health check passes through the frozen path',
        );
        expect(
          seen,
          contains('stalled'),
          reason: 'two stalled checks in a row show the state',
        );
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          id('Fixture'),
          reason: 'recovery moves past the stalled server and backup',
        );
        final status = await backend.control.automationStatus();
        expect(catalogMap(status['candidateFailures']!), {
          id('Backup'): 'stalled',
        });
        expect(
          catalogMap(storedCatalog!['committed'])['selectedNodeId'],
          id('Fixture'),
        );
        // The working server's own check passes: no stall is reported.
        await Future<void>.delayed(const Duration(seconds: 2));
        expect(
          (await backend.control.runtimeMetrics())['liveness'],
          isNot('stalled'),
        );
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
        await primary.close();
        await backup.close();
        await large.close(force: true);
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  // N9-01: with nowhere else to go, recovery restarts a server whose network
  // cuts transfers off once. A frozen network still carries small exchanges,
  // so when the stall comes back the connection stays 'stalled' with no more
  // restarts, until a transfer check passes again.
  test(
    'a stalled server with no other to move to restarts once per stall',
    () async {
      await backend.dispose();
      final check = {
        'id': 'fixture',
        'url': 'http://127.0.0.1:${target.port}/fixture',
        'expectedStatus': 200,
        'expectedBody': body,
      };
      final large = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final payload = List<int>.filled(1 << 20, 0x61);
      large.listen((request) async {
        request.response.persistentConnection = false;
        request.response.contentLength = payload.length;
        request.response.add(payload);
        await request.response.close();
      });
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
        livenessTargets: [check],
        transferTargets: [
          {'id': 'large', 'url': 'http://127.0.0.1:${large.port}/large'},
        ],
        transferDelay: Duration.zero,
        transferRecheck: const Duration(seconds: 1),
        transferInterval: const Duration(seconds: 1),
        transferIdle: const Duration(milliseconds: 500),
      );
      // While frozen, each new connection through the relay passes 16 KB from
      // the server; past that the bytes vanish and the connection stays open.
      var frozen = true;
      final peers = <Socket>{};
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      relay.listen((client) async {
        final freezes = frozen;
        peers.add(client);
        // Once it passes everything, the core may close a connection while
        // the server still sends: that write fails, which is no test failure.
        unawaited(client.done.catchError((Object _) => client));
        final server = await Socket.connect(
          '127.0.0.1',
          Uri.parse(profile).port,
        );
        peers.add(server);
        unawaited(
          client
              .cast<List<int>>()
              .pipe(server)
              .catchError((Object _) => server),
        );
        var passed = 0;
        server.listen(
          (data) {
            final room = freezes ? 16384 - passed : data.length;
            if (room <= 0) return;
            final part = data.length <= room ? data : data.sublist(0, room);
            passed += part.length;
            client.add(part);
          },
          onDone: () {
            if (!freezes || passed < 16384) client.destroy();
          },
          onError: (Object _) {},
          cancelOnError: true,
        );
      });
      try {
        final imported = await backend.control.importClientProfiles(
          content: Uri.parse(
            profile,
          ).replace(port: relay.port, fragment: 'Frozen').toString(),
        );
        final group = imported.snapshot.subscriptions.single;
        final id = group.nodes.single.id;
        await backend.control.selectNode(id);
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.fixed,
            subscriptionId: group.id,
            nodeIds: [id],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: check['url']! as String,
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        // Each core the session ran, by the time it came up.
        final starts = <Object?>{};
        var metrics = <String, Object?>{};
        Object? status;
        for (var i = 0; i < 600; i++) {
          metrics = await backend.control.runtimeMetrics();
          if (metrics['state'] == 'connected')
            starts.add(metrics['connectedSince']);
          status = (await backend.control.automationStatus())['status'];
          // Restarted once, stalled again, and the restart held back.
          if (starts.length >= 2 &&
              metrics['liveness'] == 'stalled' &&
              status == 'endpointFailure')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(starts, hasLength(2), reason: 'one restart for the stall');
        expect(metrics['liveness'], 'stalled');
        expect(status, 'endpointFailure');
        // The retries that follow restart nothing, and the state stays.
        for (var i = 0; i < 80; i++) {
          metrics = await backend.control.runtimeMetrics();
          expect(metrics['state'], 'connected');
          expect(metrics['liveness'], 'stalled');
          starts.add(metrics['connectedSince']);
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(starts, hasLength(2), reason: 'no second restart');
        // The network lets transfers through again: the next check clears it,
        // with no traffic of the user's (pages that hang send nothing).
        frozen = false;
        for (var i = 0; i < 150 && metrics['liveness'] == 'stalled'; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
          metrics = await backend.control.runtimeMetrics();
        }
        expect(metrics['liveness'], isNot('stalled'));
        expect(metrics['state'], 'connected');
        expect(starts, contains(metrics['connectedSince']));
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
        await relay.close();
        await large.close(force: true);
        for (final peer in peers) {
          peer.destroy();
        }
      }
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  // Only timeouts counted against the selected server, so one whose service
  // stopped (connection refused or reset) was never left.
  test(
    'failover leaves a server that passed its check and then refuses connections',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
      );
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final peers = <Socket>{};
      relay.listen((client) async {
        peers.add(client);
        final server = await Socket.connect(
          '127.0.0.1',
          Uri.parse(profile).port,
        );
        peers.add(server);
        unawaited(
          client
              .cast<List<int>>()
              .pipe(server)
              .catchError((Object _) => server),
        );
        unawaited(
          server
              .cast<List<int>>()
              .pipe(client)
              .catchError((Object _) => client),
        );
      });
      var open = true;
      try {
        final imported = await backend.control.importClientProfiles(
          content: [
            Uri.parse(
              profile,
            ).replace(port: relay.port, fragment: 'Primary').toString(),
            profile,
          ].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [id('Primary'), id('Fixture')],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: 'http://127.0.0.1:${target.port}/fixture',
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        for (var i = 0; i < 300; i++) {
          if ((await backend.control.automationStatus())['healthNodeID'] ==
              id('Primary'))
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          (await backend.control.automationStatus())['healthNodeID'],
          id('Primary'),
        );
        // The server's service stops: nothing listens on its port any more.
        open = false;
        await relay.close();
        for (final peer in peers) peer.destroy();
        for (var i = 0; i < 900; i++) {
          if ((await backend.control.subscriptions()).selectedNodeId ==
                  id('Fixture') &&
              await backend.control.state() == 'connected')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          id('Fixture'),
        );
        expect(await backend.control.state(), 'connected');
        final settings = await backend.control.tunnelSettings();
        await checkSocks(settings.socksPort, target.port);
      } finally {
        if (open) await relay.close();
        for (final peer in peers) peer.destroy();
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  // A check that never passed on this connection did not count, so a server
  // that was already down at Connect, or stopped before its first check,
  // stayed selected and shown as connected while a backup was allowed.
  test(
    'failover leaves a server that refuses connections before a check passed',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
      );
      try {
        final imported = await backend.control.importClientProfiles(
          content: [
            Uri.parse(
              profile,
            ).replace(port: await freePort(), fragment: 'Primary').toString(),
            profile,
          ].join('\n'),
        );
        final group = imported.snapshot.subscriptions.single;
        String id(String name) =>
            group.nodes.singleWhere((node) => node.name == name).id;
        await backend.control.selectNode(id('Primary'));
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [id('Primary'), id('Fixture')],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: 'http://127.0.0.1:${target.port}/fixture',
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        // The core starts whether or not its server answers.
        expect(await backend.control.connect(), 'connected');
        for (var i = 0; i < 900; i++) {
          if ((await backend.control.subscriptions()).selectedNodeId ==
                  id('Fixture') &&
              await backend.control.state() == 'connected')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          id('Fixture'),
        );
        expect(await backend.control.state(), 'connected');
        final settings = await backend.control.tunnelSettings();
        await checkSocks(settings.socksPort, target.port);
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  // With no other server to move to, a restart would not help a server that
  // rejects the credentials or whose exit refuses the check targets.
  test(
    'a fixed server that never passed its check is not restarted',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
      );
      try {
        final imported = await backend.control.importClientProfiles(
          content: Uri.parse(
            profile,
          ).replace(port: await freePort(), fragment: 'Primary').toString(),
        );
        final group = imported.snapshot.subscriptions.single;
        await backend.control.selectNode(group.nodes.single.id);
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.fixed,
            subscriptionId: group.id,
            nodeIds: [group.nodes.single.id],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: 'http://127.0.0.1:${target.port}/fixture',
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        final since = (await backend.control
            .runtimeMetrics())['connectedSince'];
        for (var i = 0; i < 300; i++) {
          if ((await backend.control.automationStatus())['status'] ==
              'indeterminate')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        final status = await backend.control.automationStatus();
        expect(status['status'], 'indeterminate');
        expect(status['attempts'], 0);
        expect(await backend.control.state(), 'connected');
        expect(
          (await backend.control.runtimeMetrics())['connectedSince'],
          since,
        );
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  // A policy that allows moving is not a server to move to: with one server
  // in the list the refused check counted, the retries ran out and the
  // connection ended as exhausted.
  test(
    'an only allowed server that never passed its check is kept',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        livenessInterval: const Duration(minutes: 5),
      );
      try {
        final imported = await backend.control.importClientProfiles(
          content: Uri.parse(
            profile,
          ).replace(port: await freePort(), fragment: 'Primary').toString(),
        );
        final group = imported.snapshot.subscriptions.single;
        await backend.control.selectNode(group.nodes.single.id);
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: group.id,
            nodeIds: [group.nodes.single.id],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: 'http://127.0.0.1:${target.port}/fixture',
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        expect(await backend.control.connect(), 'connected');
        final since = (await backend.control
            .runtimeMetrics())['connectedSince'];
        for (var i = 0; i < 300; i++) {
          if ((await backend.control.automationStatus())['status'] ==
              'indeterminate')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        final status = await backend.control.automationStatus();
        expect(status['status'], 'indeterminate');
        expect(status['attempts'], 0);
        expect(await backend.control.state(), 'connected');
        expect(
          (await backend.control.runtimeMetrics())['connectedSince'],
          since,
        );
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  // An unresolvable server name is a failed connection, so failover moves on.
  test(
    'ordered fallback moves on from a primary whose server name does not resolve',
    () async {
      await backend.dispose();
      backend = createBackend(automationProbeSeconds: 2);
      Map<String, Object?> server(String name, String address) => {
        'remarks': name,
        // '#3' answers NXDOMAIN from the profile's own hosts table.
        if (address != '127.0.0.1')
          'dns': {
            'hosts': {address: '#3'},
          },
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': address,
                  'port': Uri.parse(profile).port,
                  'users': [
                    {'id': userID, 'encryption': 'none'},
                  ],
                },
              ],
            },
          },
        ],
      };
      final imported = await backend.control.importClientProfiles(
        content: jsonEncode([
          server('Primary', 'server.elarni.test'),
          server('Backup', '127.0.0.1'),
        ]),
      );
      final group = imported.snapshot.subscriptions.single;
      final first = group.nodes
          .singleWhere((node) => node.name == 'Primary')
          .id;
      final fallback = group.nodes
          .singleWhere((node) => node.name == 'Backup')
          .id;
      await backend.control.selectNode(first);
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.orderedFallback,
          subscriptionId: group.id,
          nodeIds: [first, fallback],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: 'http://127.0.0.1:${target.port}/fixture',
              expectedStatus: 200,
              expectedBody: body,
            ),
          ],
        ),
      );
      try {
        await backend.control.connect();
      } on PlatformException {
        // Automation retries in the background.
      }
      try {
        // The replacement runs while its health check decides; the selection follows it.
        for (var i = 0; i < 600; i++) {
          if ((await backend.control.subscriptions()).selectedNodeId ==
                  fallback &&
              await backend.control.state() == 'connected')
            break;
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(await backend.control.state(), 'connected');
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          fallback,
        );
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(seconds: 120)),
  );

  test('a failed refresh says whose fault it is', () async {
    var status = 200;
    var encrypted = false;
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      request.response.statusCode = status;
      if (encrypted)
        request.response.headers.set('encrypt-tag', 'YWJjZGVmZ2hpamtsbW5vcA==');
      if (status == 200) request.response.write(profile);
      await request.response.close();
    });
    try {
      // Happ decrypts a feed whose URL names a key only when the reply has an
      // Encrypt-Tag header; without one the feed is read as it is.
      final added = await backend.control.importClientProfiles(
        content: 'http://127.0.0.1:${feed.port}/synthetic-token?key=key02',
      );
      final id = added.snapshot.subscriptions.singleWhere((s) => !s.isLocal).id;
      await backend.control.refreshSubscription(
        id,
        challenge: added.warning!.challenge,
      );
      for (final (code, error) in [
        (404, 'subscription_unavailable'),
        (403, 'subscription_denied'),
        (429, 'rate_limited'),
        (503, 'provider_error'),
      ]) {
        status = code;
        await expectLater(
          backend.control.refreshSubscription(id),
          throwsA(
            isA<PlatformException>()
                .having((e) => e.code, 'code', error)
                .having(
                  (e) => e.message,
                  'message',
                  desktopError(error).message,
                ),
          ),
          reason: 'HTTP $code',
        );
      }
      status = 200;
      encrypted = true;
      await expectLater(
        backend.control.refreshSubscription(id),
        throwsA(
          isA<PlatformException>()
              .having((e) => e.code, 'code', 'encrypted_feed')
              .having(
                (e) => e.message,
                'message',
                desktopError('encrypted_feed').message,
              ),
        ),
      );
      // Nothing listens on the feed's port any more.
      await feed.close(force: true);
      await expectLater(
        backend.control.refreshSubscription(id),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'provider_unreachable',
          ),
        ),
      );
    } finally {
      await feed.close(force: true);
    }
  });

  // A panel's https root named in its fragment is a subscription under that
  // name (probe N10-09); the core decides it, as on every platform.
  test(
    'an https root URL named in its fragment imports as a subscription',
    () async {
      final added = await backend.control.importClientProfiles(
        content: 'https://127.0.0.1:9/#Root%20feed',
      );
      final group = added.snapshot.subscriptions.single;
      expect([group.isLocal, group.name], [false, 'Root feed']);
      // The loopback address waits for approval before anything is contacted.
      expect(added.warning, isNotNull);
    },
  );

  // http://host:port/#Name is the HTTP proxy link a browser's URL writes
  // (146.1): it stays a proxy, named by its fragment.
  test('an http root URL named in its fragment stays an HTTP proxy', () async {
    final added = await backend.control.importClientProfiles(
      content: 'http://127.0.0.1:9/#Office',
    );
    final group = added.snapshot.subscriptions.single;
    expect(group.isLocal, isTrue);
    expect([for (final node in group.nodes) node.name], ['Office']);
    expect(added.warning, isNull);
  });

  // The provider's Profile-Update-Interval is each subscription's default; the
  // user's refreshHours option wins and never reaches the provider.
  test(
    'a refresh follows the provider interval unless the user sets one',
    () async {
      final requests = <String>[];
      var interval = '12';
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        requests.add('${request.uri} ${request.headers}');
        request.response.headers.set('Profile-Update-Interval', interval);
        request.response.write(profile);
        await request.response.close();
      });
      try {
        final added = await backend.control.importClientProfiles(
          content: 'http://127.0.0.1:${feed.port}/synthetic-token',
        );
        final id = added.snapshot.subscriptions
            .singleWhere((s) => !s.isLocal)
            .id;
        double hoursUntilRefresh() {
          final source = catalogList(
            catalogMap(storedCatalog!['committed'])['subscriptions'],
          ).singleWhere((source) => source['id'] == id);
          return ((source['nextRefreshAt']! as num) -
                  (source['lastSuccessfulFetch']! as num)) /
              3600;
        }

        await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        expect(hoursUntilRefresh(), inInclusiveRange(12 * 0.9, 12 * 1.1));
        await backend.control.updateSubscriptionFetchOptions(id, {
          'fallbackHosts': <String>[],
          'refreshHours': '2',
        });
        await backend.control.refreshSubscription(id);
        expect(hoursUntilRefresh(), inInclusiveRange(2 * 0.9, 2 * 1.1));
        for (final hours in ['0', '169', '1.5', 'soon']) {
          await expectLater(
            backend.control.updateSubscriptionFetchOptions(id, {
              'fallbackHosts': <String>[],
              'refreshHours': hours,
            }),
            throwsA(isA<PlatformException>()),
            reason: hours,
          );
        }
        expect(
          (await backend.control.subscriptions()).subscriptions
              .singleWhere((s) => s.id == id)
              .fetchOptions,
          {'refreshHours': '2'},
        );
        // Without an override or a usable provider value, the app setting applies.
        await backend.control.updateSubscriptionFetchOptions(id, {
          'fallbackHosts': <String>[],
        });
        interval = 'soon';
        await backend.control.refreshSubscription(id);
        expect(
          hoursUntilRefresh(),
          inInclusiveRange(
            initialSettings.subscriptionAutoUpdateHours * 0.9,
            initialSettings.subscriptionAutoUpdateHours * 1.1,
          ),
        );
        expect(requests, everyElement(isNot(contains('refresh'))));
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'non-routing directives preserve local and subscription imports',
    () async {
      final content = '$profile\nincy://synthetic-provider-directive';
      final local = await backend.control.importClientProfiles(
        content: 'incy://import/${base64Encode(utf8.encode(content))}',
      );
      expect(local.snapshot.subscriptions.single.nodes.single.name, 'Fixture');
      final sharedNode = await backend.control.shareClient(
        local.snapshot.subscriptions.single.nodes.single.id,
      );
      expect(jsonDecode(sharedNode['text']! as String)['remarks'], 'Fixture');
      expect(sharedNode['png'], isA<String>());
      final hiddenLocal = await backend.control.importClientProfiles(
        content:
            '#hide-url: yes\n${profile.replaceFirst('#Fixture', '#Hidden')}',
      );
      await expectLater(
        backend.control.shareClient(
          hiddenLocal.snapshot.subscriptions.last.nodes.single.id,
        ),
        throwsA(isA<PlatformException>()),
      );
      expect((await backend.control.routingProfiles()).profiles, isEmpty);
      var routingHeader =
          'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode({
            'Name': 'Provider route',
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
            'DirectSites': ['full:example.com'],
          })))}';
      var hideURL = false;
      var served = content;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.headers.set('Routing', routingHeader);
        request.response.headers.set('Hide-Url', hideURL ? 'yes' : 'false');
        request.response.write(served);
        await request.response.close();
      });
      try {
        final added = await backend.control.importClientProfiles(
          content: 'http://127.0.0.1:${feed.port}/synthetic-token',
        );
        final id = added.snapshot.subscriptions
            .singleWhere((s) => !s.isLocal)
            .id;
        final refreshed = await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        expect(
          refreshed.snapshot.subscriptions
              .singleWhere((s) => s.id == id)
              .nodes
              .single
              .name,
          'Fixture',
        );
        expect(
          (await backend.control.routingProfiles()).profiles.single.name,
          'Provider route',
        );
        routingHeader = routingHeader.replaceFirst('happ://', 'incy://');
        await backend.control.refreshSubscription(id);
        expect(
          (await backend.control.shareClient(id, subscription: true))['text'],
          'http://127.0.0.1:${feed.port}/synthetic-token',
        );
        hideURL = true;
        final hidden = await backend.control.refreshSubscription(id);
        expect(
          hidden.snapshot.subscriptions
              .singleWhere((s) => s.id == id)
              .metadata['hideURL'],
          true,
        );
        await expectLater(
          backend.control.shareClient(id, subscription: true),
          throwsA(isA<PlatformException>()),
        );
        await expectLater(
          backend.control.shareClient(
            hidden.snapshot.subscriptions
                .singleWhere((s) => s.id == id)
                .nodes
                .single
                .id,
          ),
          throwsA(isA<PlatformException>()),
        );
        expect(
          (await backend.control.routingProfiles()).profiles.single.name,
          'Provider route',
        );
        // A routing header Elarni refuses costs only that routing: the
        // servers update and the subscription notes it. The feed drops its
        // other directive, so the notice is the refused routing's.
        routingHeader = 'happ://routing/unsupported';
        served = profile.replaceFirst('#Fixture', '#Updated');
        final refused = (await backend.control.refreshSubscription(
          id,
        )).snapshot.subscriptions.singleWhere((s) => s.id == id);
        expect(refused.status, 'ready');
        expect(refused.nodes.single.name, 'Updated');
        expect(
          refused.metadata['directiveNotice'],
          'Unsupported provider directives',
        );
        expect(
          (await backend.control.routingProfiles()).profiles.single.name,
          'Provider route',
        );
      } finally {
        await feed.close(force: true);
      }
    },
  );

  // A download the importer reads but the compiler refuses is a failed
  // refresh like any other: recorded on the subscription, servers kept. It
  // used to fail only when the change was published, which recorded nothing.
  test(
    'a refresh the compiler refuses is recorded on the subscription',
    () async {
      // Two outbounds with one tag: the importer reads each, the compiler refuses the pair.
      final refused = jsonEncode([
        {
          'remarks': 'Refused',
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'vless',
              'settings': {
                'vnext': [
                  {
                    'address': '127.0.0.1',
                    'port': Uri.parse(profile).port,
                    'users': [
                      {'id': userID, 'encryption': 'none'},
                    ],
                  },
                ],
              },
            },
            {'tag': 'proxy', 'protocol': 'freedom'},
          ],
        },
      ]);
      final refusedMember =
          (jsonDecode(refused) as List).single as Map<String, Object?>;
      final mixed = jsonEncode([
        {
          'remarks': 'Kept',
          'outbounds': [(refusedMember['outbounds']! as List).first],
        },
        refusedMember,
      ]);
      var served = profile;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(switch (request.uri.path) {
          '/refused' => refused,
          '/mixed' => mixed,
          _ => served,
        });
        await request.response.close();
      });
      try {
        Future<SubscriptionGroup> group(String id) async =>
            (await backend.control.subscriptions()).subscriptions.singleWhere(
              (s) => s.id == id,
            );
        Matcher refusedProfile() => throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        );
        final added = await backend.control.importClientProfiles(
          content: 'http://127.0.0.1:${feed.port}/synthetic-token',
        );
        final id = added.snapshot.subscriptions
            .singleWhere((s) => !s.isLocal)
            .id;
        await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        expect((await group(id)).nodes.single.name, 'Fixture');
        served = refused;
        await expectLater(
          backend.control.refreshSubscription(id),
          refusedProfile(),
        );
        final kept = await group(id);
        expect(kept.status, 'refresh_failed');
        expect(kept.nodes.single.name, 'Fixture');
        expect(
          catalogList(
            catalogMap(storedCatalog!['committed'])['subscriptions'],
          ).singleWhere((s) => s['id'] == id)['refreshError'],
          'unsupported_profile',
        );

        // A new subscription whose first download the compiler refuses stays,
        // with the reason.
        final fresh = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/refused',
        );
        final freshID = fresh.snapshot.subscriptions
            .singleWhere((s) => s.id != id && !s.isLocal)
            .id;
        await expectLater(
          backend.control.refreshSubscription(
            freshID,
            challenge: fresh.warning!.challenge,
          ),
          refusedProfile(),
        );
        final failed = await group(freshID);
        expect(failed.status, 'refresh_failed');
        expect(failed.nodes, isEmpty);

        // One server the compiler refuses is left out and counted, like a
        // line the importer cannot read; the rest of the download is added.
        final partial = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/mixed',
        );
        final partialID = partial.snapshot.subscriptions
            .singleWhere((s) => s.id != id && s.id != freshID && !s.isLocal)
            .id;
        await backend.control.refreshSubscription(
          partialID,
          challenge: partial.warning!.challenge,
        );
        expect((await group(partialID)).nodes.single.name, 'Kept');
        final stored = catalogList(
          catalogMap(storedCatalog!['committed'])['subscriptions'],
        ).singleWhere((s) => s['id'] == partialID);
        expect(stored['refreshError'], isNull);
        expect(catalogMap(stored['metadata'])['skippedServers'], 1);
        expect(catalogMap(stored['metadata'])['skippedKinds'], 'vless');
      } finally {
        await feed.close(force: true);
      }
    },
  );

  // Review #2 (N-7): a server the feed pairs with one the user hid is checked
  // by the compiler like the rest. With every server refused the refresh
  // fails, and the feed published last stays.
  test('a refused server paired with a hidden one fails the refresh', () async {
    const other = '00000000-0000-4000-8000-000000000002';
    CatalogMap server(String name, String user, {bool refused = false}) => {
      'remarks': name,
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': {
            'vnext': [
              {
                'address': '127.0.0.1',
                'port': Uri.parse(profile).port,
                'users': [
                  {'id': user, 'encryption': 'none'},
                ],
              },
            ],
          },
        },
        // Two outbounds with one tag: the importer reads each, the compiler
        // refuses the pair.
        if (refused) {'tag': 'proxy', 'protocol': 'freedom'},
      ],
    };
    var served = jsonEncode([server('A', userID), server('B', other)]);
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      request.response.write(served);
      await request.response.close();
    });
    try {
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/hidden',
      );
      final id = added.snapshot.subscriptions.single.id;
      final nodes = (await backend.control.refreshSubscription(
        id,
        challenge: added.warning!.challenge,
      )).snapshot.subscriptions.single.nodes;
      expect([for (final node in nodes) node.name], ['A', 'B']);
      await backend.control.selectNode(nodes.last.id);
      await backend.control.deleteNode(nodes.first.id);
      served = jsonEncode([server('A', userID, refused: true)]);
      await expectLater(
        backend.control.refreshSubscription(id),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      final kept = await backend.control.subscriptions();
      expect(kept.selectedNodeId, nodes.last.id);
      expect(
        [for (final node in kept.subscriptions.single.nodes) node.name],
        ['B'],
      );
      expect(kept.subscriptions.single.status, 'refresh_failed');
      final stored = catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single;
      expect(stored['refreshError'], 'unsupported_profile');
      final hidden = catalogList(stored['hiddenNodes']).single;
      expect(hidden['id'], nodes.first.id);
      expect(
        catalogList(catalogMap(hidden['config'])['outbounds']),
        hasLength(1),
      );
    } finally {
      await feed.close(force: true);
    }
  });

  // D-9f (review #5): a feed that compiled but whose publication failed (here
  // its save) leaves the old catalog, and the failure is recorded on the
  // subscription like any other, so its retry schedule outlives a relaunch.
  test('a refresh whose publication fails is recorded on it', () async {
    var served = profile;
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      request.response.write(served);
      await request.response.close();
    });
    try {
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/published',
      );
      final id = added.snapshot.subscriptions.single.id;
      await backend.control.refreshSubscription(
        id,
        challenge: added.warning!.challenge,
      );
      served = profile.replaceFirst('#Fixture', '#Renamed');
      rejectNextCommit = true;
      await expectLater(
        backend.control.refreshSubscription(id),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'storage_unavailable',
          ),
        ),
      );
      final stored = catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single;
      expect(stored['refreshError'], 'storage_unavailable');
      expect(stored['status'], 'failed');
      expect(stored['nextRefreshAt'], isA<num>());
      expect(catalogList(stored['nodes']).single['name'], 'Fixture');
      // The next refresh publishes and clears it.
      await backend.control.refreshSubscription(id);
      final published = catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single;
      expect(published['refreshError'], isNull);
      expect(catalogList(published['nodes']).single['name'], 'Renamed');
    } finally {
      await feed.close(force: true);
    }
  });

  // D-5 (review #4): a refresh that removes the selected server and leaves
  // none to take its place ends the connection intent with its publication,
  // so a later selection connects nothing the user did not ask for.
  test(
    'a refresh that leaves no server to select ends the connection intent',
    () async {
      // A server never connected to, and the fixture.
      final hiddenServer =
          'vless://$userID@127.0.0.1:1?encryption=none&security=none&type=tcp#A';
      var served = '$hiddenServer\n${profile.replaceFirst('#Fixture', '#B')}';
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(served);
        await request.response.close();
      });
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/intent',
        );
        final id = added.snapshot.subscriptions.single.id;
        final nodes = (await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        )).snapshot.subscriptions.single.nodes;
        expect([for (final node in nodes) node.name], ['A', 'B']);
        await backend.control.selectNode(nodes.last.id);
        await backend.control.deleteNode(nodes.first.id);
        expect(await backend.control.connect(), 'connected');
        expect(
          catalogMap(storedCatalog!['committed'])['connectionIntent'],
          true,
        );
        // Only the server the user hid is left.
        served = hiddenServer;
        final refreshed = await backend.control.refreshSubscription(id);
        expect(refreshed.snapshot.selectedNodeId, isNull);
        expect(refreshed.snapshot.subscriptions.single.nodes, isEmpty);
        expect(await backend.control.state(), 'disconnected');
        expect(
          catalogMap(storedCatalog!['committed'])['connectionIntent'],
          false,
        );
        // A relaunch has nothing to return to either.
        await backend.dispose();
        backend = createBackend();
        expect(await backend.control.state(), 'disconnected');
        expect(
          catalogMap(storedCatalog!['committed'])['connectionIntent'],
          false,
        );
      } finally {
        await feed.close(force: true);
      }
    },
  );

  // Review #15: an approval finishes what the refresh that warned was. The
  // add's approval selects its first server (D-6); a refresh of a restored
  // subscription, which has no last success, selects nothing once approved.
  test('an approval finishes the refresh that asked for it', () async {
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      request.response.write(profile);
      await request.response.close();
    });
    try {
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/approval',
      );
      final id = added.snapshot.subscriptions.single.id;
      final approved = await backend.control.refreshSubscription(
        id,
        challenge: added.warning!.challenge,
      );
      expect(
        approved.snapshot.selectedNodeId,
        approved.snapshot.subscriptions.single.nodes.single.id,
      );
      // As a restore leaves it: nothing selected, no approval, no success.
      await backend.dispose();
      final committed = catalogMap(storedCatalog!['committed']);
      storedCatalog = {
        ...storedCatalog!,
        'committed': {
          ...committed,
          'selectedNodeId': null,
          'subscriptions': [
            for (final source in catalogList(committed['subscriptions']))
              {
                ...source,
                'approvedChain': <Object?>[],
                'status': 'needsApproval',
              }..remove('lastSuccessfulFetch'),
          ],
        },
      };
      backend = createBackend();
      final warned = await backend.control.refreshSubscription(id);
      expect(warned.warning, isNotNull);
      final refreshed = await backend.control.refreshSubscription(
        id,
        challenge: warned.warning!.challenge,
      );
      expect(refreshed.snapshot.subscriptions.single.nodes, hasLength(1));
      expect(refreshed.snapshot.selectedNodeId, isNull);
    } finally {
      await feed.close(force: true);
    }
  });

  // D-6 (review #16): pasting a server into a catalog with nothing selected
  // is the user's import: it selects the server, ready to connect.
  test('a pasted server is selected when nothing is', () async {
    final imported = await backend.control.importClientProfiles(
      content: profile,
    );
    final node = imported.snapshot.subscriptions.single.nodes.single;
    expect(imported.snapshot.selectedNodeId, node.id);
    expect(await backend.control.state(), 'prepared');
    // A selection stays.
    final more = await backend.control.importClientProfiles(
      content:
          'vless://$userID@127.0.0.1:1?encryption=none&security=none&type=tcp#Other',
    );
    expect(more.snapshot.subscriptions.single.nodes, hasLength(2));
    expect(more.snapshot.selectedNodeId, node.id);
  });

  // Review #18: the shared merge tells a request this app built wrong
  // (status 1: a hidden server repeating a shown one's ID) from a feed whose
  // every server was refused (status 7); only the latter is the provider's.
  test('the shared merge tells an invalid request from refused servers', () {
    final library = ElarniDomainFfi.openLibrary(domainPath);
    addTearDown(library.dispose);
    final failures = <Object>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, _) async => throw StateError(method),
      (operation, payload) {
        try {
          return library.request({
            'schemaVersion': 1,
            'operation': operation,
            'payload': payload,
          });
        } on Object catch (error) {
          failures.add(error);
          // As the backend reads a failed request (DesktopProxy._requestWith).
          throw desktopError(domainFailureCode(operation, error));
        }
      },
    );
    CatalogMap server(String name, String user) => {
      'format': 'xrayProfile',
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': '127.0.0.1',
                  'port': 1,
                  'users': [
                    {'id': user, 'encryption': 'none'},
                  ],
                },
              ],
            },
          },
        ],
      },
    };
    Matcher fails(String code) =>
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));
    final shown = {...server('A', userID), 'id': 'same'};
    final hidden = {
      ...server('B', '00000000-0000-4000-8000-000000000002'),
      'id': 'same',
    };
    expect(
      () => catalog.mergeNodes(
        {
          'profiles': [server('A', userID)],
        },
        [shown, hidden],
        hidden: {'same'},
      ),
      fails('invalid_profile'),
    );
    expect(
      failures.last,
      isA<ElarniDomainFailure>().having((e) => e.status, 'status', 1),
    );
    expect(
      () => catalog.mergeNodes(
        {
          'profiles': [server('A', userID)],
        },
        [shown],
        refused: {0},
      ),
      fails('unsupported_profile'),
    );
    expect(
      failures.last,
      isA<ElarniDomainFailure>().having((e) => e.status, 'status', 7),
    );
  });

  test('perAppTargetEligibility replays the shared golden fixture against live FFI', () {
    final library = ElarniDomainFfi.openLibrary(domainPath);
    addTearDown(library.dispose);
    CatalogMap liveDomain(String operation, CatalogMap payload) => library.request({
      'schemaVersion': 1,
      'operation': operation,
      'payload': payload,
    });
    final fixture = catalogMap(
      jsonDecode(
        File(
          'native/elarni-domain/tests/fixtures/per_app_target_eligibility.json',
        ).readAsStringSync(),
      ),
    );
    final cases = catalogList(fixture['cases']);
    expect(cases.length, greaterThanOrEqualTo(14));
    for (final entry in cases) {
      final name = entry['name']! as String;
      final payload = catalogMap(entry['payload']);
      final expected = catalogMap(entry['response']);
      final actual = DesktopCatalog.perAppTargetEligibility(
        servers: catalogMap(payload['servers']),
        rules: catalogList(payload['rules']),
        domain: liveDomain,
      );
      expect(actual.chained, expected['chained'], reason: name);
      expect(actual.missing, expected['missing'], reason: name);
      expect(actual.chainedServers, expected['chainedServers'], reason: name);
    }
    expect(
      () => liveDomain('perAppTargetEligibility', {
        'servers': <String, Object?>{},
        'rules': const <Object?>[],
        'unknown': true,
      }),
      throwsA(
        isA<ElarniDomainFailure>().having((e) => e.status, 'status', 1),
      ),
    );
  });

  // A pasted list is as lenient as a download: a server the compiler refuses
  // is left out and counted, and the servers already there stay.
  test('a local import leaves out a server the compiler refuses', () async {
    // Two outbounds with one tag: the importer reads each, the compiler refuses the pair.
    final refused = jsonEncode([
      {
        'remarks': 'Refused',
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': '127.0.0.1',
                  'port': Uri.parse(profile).port,
                  'users': [
                    {'id': userID, 'encryption': 'none'},
                  ],
                },
              ],
            },
          },
          {'tag': 'proxy', 'protocol': 'freedom'},
        ],
      },
    ]);
    final refusedMember =
        (jsonDecode(refused) as List).single as Map<String, Object?>;
    final mixed = jsonEncode([
      {
        'remarks': 'Kept',
        'outbounds': [(refusedMember['outbounds']! as List).first],
      },
      refusedMember,
    ]);
    final first = (await backend.control.importClientProfiles(
      content: profile,
    )).snapshot.subscriptions.single;
    final joined = (await backend.control.importClientProfiles(
      content: mixed,
    )).snapshot.subscriptions.single;
    expect(joined.id, first.id);
    expect(joined.nodes.map((node) => node.name), ['Fixture', 'Kept']);
    expect(joined.nodes.first.id, first.nodes.single.id);
    CatalogMap metadata() => catalogMap(
      catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single['metadata'],
    );
    expect(metadata()['skippedServers'], 1);
    expect(metadata()['skippedKinds'], 'vless');

    // Nothing new left: the import fails and changes nothing.
    final before = jsonEncode(storedCatalog);
    await expectLater(
      backend.control.importClientProfiles(content: refused),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'unsupported_profile',
        ),
      ),
    );
    expect(jsonEncode(storedCatalog), before);
    expect(
      (await backend.control.subscriptions()).subscriptions.single.nodes.map(
        (node) => node.name,
      ),
      ['Fixture', 'Kept'],
    );
  });

  test('provider routing refreshes keep the profile the user assigned', () async {
    const password = 'synthetic backup password';
    Map<String, Object?> route(String name) => {
      'Name': name,
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '1.1.1.1',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '8.8.8.8',
    };
    var providerName = 'Provider route';
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      request.response.headers.set(
        'Routing',
        'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode(route(providerName))))}',
      );
      request.response.write(profile);
      await request.response.close();
    });
    try {
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final id = added.snapshot.subscriptions.single.id;
      await backend.control.refreshSubscription(
        id,
        challenge: added.warning!.challenge,
      );
      var routes = await backend.control.routingProfiles();
      final provider = routes.profiles.single.id;
      // Adding the subscription applies the provider's profile.
      expect(routes.assignments[id], provider);
      final mine = (await backend.control.importRouting(
        jsonEncode(route('My route')),
      )).profiles.singleWhere((p) => p.name == 'My route').id;
      await backend.control.assignRoutingProfile(id, mine);
      providerName = 'Updated provider route';
      await backend.control.refreshSubscription(id);
      routes = await backend.control.routingProfiles();
      expect(routes.assignments[id], mine);
      expect(
        routes.profiles.singleWhere((p) => p.id == provider).name,
        'Updated provider route',
      );
      // No profile is a choice too.
      await backend.control.assignRoutingProfile(id, null);
      await backend.control.refreshSubscription(id);
      expect((await backend.control.routingProfiles()).assignments[id], isNull);
      // A restored backup keeps the choice.
      await backend.control.assignRoutingProfile(id, mine);
      await backend.control.exportCatalogBackup(password);
      final file = File.fromUri(temporary.uri.resolve('routing backup.json'));
      await file.writeAsString(savedBackup!);
      pickedPath = file.path;
      final restored = (await backend.control.restoreCatalogBackup(
        password,
      )).subscriptions.single.id;
      final warning = (await backend.control.refreshSubscription(
        restored,
      )).warning!;
      await backend.control.refreshSubscription(
        restored,
        challenge: warning.challenge,
      );
      routes = await backend.control.routingProfiles();
      expect(
        routes.profiles
            .singleWhere((p) => p.id == routes.assignments[restored])
            .name,
        'My route',
      );
    } finally {
      await feed.close(force: true);
    }
  });

  test(
    'the provider fallback-url serves the subscription when its main URL fails',
    () async {
      final backupPaths = <String>[];
      final backup = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      backup.listen((request) async {
        backupPaths.add(request.uri.toString());
        request.response.write(profile.replaceFirst('#Fixture', '#Backup'));
        await request.response.close();
      });
      var failing = false;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        if (failing) {
          request.response.statusCode = 503;
        } else {
          request.response.headers.set(
            'fallback-url',
            'http://127.0.0.1:${backup.port}/backup?token=b',
          );
          request.response.write(profile);
        }
        await request.response.close();
      });
      try {
        var result = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = result.snapshot.subscriptions.single.id;
        result = await backend.control.refreshSubscription(
          id,
          challenge: result.warning!.challenge,
        );
        expect(
          result.snapshot.subscriptions.single.nodes.single.name,
          'Fixture',
        );
        failing = true;
        result = await backend.control.refreshSubscription(id);
        // The backup is another loopback target, so it needs its own approval.
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          expect(backupPaths, isEmpty);
          result = await backend.control.refreshSubscription(
            id,
            challenge: result.warning!.challenge,
          );
        }
        expect(backupPaths, ['/backup?token=b']);
        expect(
          result.snapshot.subscriptions.single.nodes.single.name,
          'Backup',
        );
      } finally {
        await feed.close(force: true);
        await backup.close(force: true);
      }
    },
  );

  test(
    'subscription download options persist and fallback requires each approval',
    () async {
      final paths = <String>[];
      final agents = <String?>[];
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        paths.add(request.uri.toString());
        agents.add(request.headers.value(HttpHeaders.userAgentHeader));
        request.response.write(profile);
        await request.response.close();
      });
      try {
        var result = await backend.control.addSubscription(
          'http://127.0.0.2:${feed.port}/feed?token=a%2Bb',
        );
        final id = result.snapshot.subscriptions.single.id;
        await backend.control.updateSubscriptionFetchOptions(id, {
          'fallbackHosts': ['127.0.0.1'],
        });
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          expect(paths, isEmpty);
          result = await backend.control.refreshSubscription(
            id,
            challenge: result.warning!.challenge,
          );
        }
        expect(result.warning, isNull);
        expect(paths, ['/feed?token=a%2Bb']);
        expect(result.snapshot.subscriptions.single.fallbackHosts, [
          '127.0.0.1',
        ]);
        await expectLater(
          backend.control.updateSubscriptionFetchOptions(id, {
            'fallbackHosts': [],
            'httpHost': 'provider.example',
          }),
          throwsA(isA<PlatformException>()),
        );
        expect(
          (await backend.control.subscriptions())
              .subscriptions
              .single
              .fallbackHosts,
          ['127.0.0.1'],
        );
        // As on Android: providers that check the client get the one the user named.
        await backend.control.updateSubscriptionFetchOptions(id, {
          'fallbackHosts': ['127.0.0.1'],
          'userAgent': 'FixtureClient/1.0',
        });
        await backend.control.refreshSubscription(id);
        expect(agents.last, 'FixtureClient/1.0');
        final secure = await backend.control.addSubscription(
          'https://127.0.0.1:${feed.port}/secure',
        );
        final secureID = secure.snapshot.subscriptions
            .singleWhere((s) => s.id != id)
            .id;
        const options = <String, Object?>{
          'fallbackHosts': <String>[],
          'connectAddress': '127.0.0.1',
          'httpHost': 'provider.example',
          'fragmentLength': '80-250',
          'fragmentInterval': '10-100',
        };
        await backend.control.updateSubscriptionFetchOptions(secureID, options);
        expect(
          (await backend.control.subscriptions()).subscriptions
              .singleWhere((s) => s.id == secureID)
              .fetchOptions,
          {
            for (final entry in options.entries)
              if (entry.key != 'fallbackHosts') entry.key: entry.value,
          },
        );
        // A headless client's null must not leave every snapshot unreadable.
        await expectLater(
          backend.control.updateSubscriptionFetchOptions(secureID, {
            'fallbackHosts': <String>[],
            'connectAddress': null,
          }),
          throwsA(isA<PlatformException>()),
        );
        expect(
          (await backend.control.subscriptions()).subscriptions
              .singleWhere((s) => s.id == secureID)
              .fetchOptions['connectAddress'],
          '127.0.0.1',
        );
      } finally {
        await feed.close(force: true);
      }
    },
  );

  // 3x-ui sends one of a REALITY server's shortIds and serverNames at random on each fetch.
  test(
    'a refresh that only changes the REALITY shortId or SNI keeps the core running',
    () async {
      var shortID = '0a1b',
          sni = 'example.com',
          fingerprint = 'chrome',
          remark = 'Reality';
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        // Connected means only that the local core answers; no server listens.
        request.response.write(
          'vless://$userID@127.0.0.1:9?encryption=none&security=reality&type=tcp&fp=$fingerprint'
          '&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=$sni&sid=$shortID#$remark\n',
        );
        await request.response.close();
      });
      Future<Object?> connectedSince() async =>
          (await backend.control.runtimeMetrics())['connectedSince'];
      try {
        var result = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = result.snapshot.subscriptions.single.id;
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          result = await backend.control.refreshSubscription(
            id,
            challenge: result.warning!.challenge,
          );
        }
        await backend.control.selectNode(
          result.snapshot.subscriptions.single.nodes.single.id,
        );
        expect(await backend.control.connect(), 'connected');
        final started = await connectedSince();
        expect(started, isNotNull);
        shortID = 'c2d3';
        sni = 'www.example.com';
        await backend.control.refreshSubscription(id);
        expect(await connectedSince(), started);
        // With the remark (the traffic left) changed too, the server is found
        // by its identity without these values, and the core stays as well.
        final selected = (await backend.control.subscriptions()).selectedNodeId;
        shortID = 'e5f6';
        remark = 'Reality%209.47GB';
        await backend.control.refreshSubscription(id);
        final refreshed = await backend.control.subscriptions();
        expect(refreshed.selectedNodeId, selected);
        expect(refreshed.subscriptions.single.nodes.single.id, selected);
        expect(
          refreshed.subscriptions.single.nodes.single.name,
          'Reality 9.47GB',
        );
        expect(await connectedSince(), started);
        // Any other change still restarts the core.
        fingerprint = 'firefox';
        await backend.control.refreshSubscription(id);
        expect(await backend.control.state(), 'connected');
        expect(await connectedSince(), allOf(isNotNull, isNot(started)));
      } finally {
        await feed.close(force: true);
      }
    },
  );

  // A 3x-ui panel picks each REALITY server's sid and sni per fetch and writes
  // the traffic and days left into its remark. A refresh in which the remark
  // changed with one of them made every server new: the favorite, the user's
  // name, the hidden server, the automation list and the selection were lost
  // (N10-06, run 8 of the 2026-11-24 issue research).
  for (final (what, rotateSid, rotateSni) in [
    ('the sid', true, false),
    ('the sni', false, true),
    ('the sid and the sni', true, true),
  ]) {
    test('a refresh that changed the remark with $what keeps every server and '
        'what the user set on it', () async {
      var second = false;
      String server(int n) {
        final sid = second && rotateSid ? 'e5f6a7b$n' : 'a1b2c3d$n';
        final sni = second && rotateSni ? 'cdn.example.org' : 'www.example.com';
        final usage = second ? '9.47GB📊-29D,21H⏳' : '9.52GB📊-29D,22H⏳';
        return 'vless://00000000-0000-4000-8000-0000000000${10 + n}@192.0.2.${10 + n}:443'
            '?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&fp=chrome'
            '&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=$sni&sid=$sid'
            '#${const ['DE-1', 'DE-2', 'NL-1'][n - 1]}-$usage';
      }

      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(
          [for (var n = 1; n <= 3; n++) server(n)].join('\n'),
        );
        await request.response.close();
      });
      final events = <String?>[];
      try {
        var result = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/sub/fixture-token',
        );
        final id = result.snapshot.subscriptions.single.id;
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          result = await backend.control.refreshSubscription(
            id,
            challenge: result.warning!.challenge,
          );
        }
        final ids = [
          for (final node in result.snapshot.subscriptions.single.nodes)
            node.id,
        ];
        expect(ids, hasLength(3));
        await backend.control.setNodeFavorite(ids[0], true);
        await backend.control.renameNode(ids[0], 'My Frankfurt');
        await backend.control.selectNode(ids[2]);
        await backend.control.deleteNode(ids[1]);
        await backend.control.configureAutomation(
          AutomationConfiguration(
            enabled: true,
            policy: AutomationSelectionPolicy.orderedFallback,
            subscriptionId: id,
            nodeIds: [ids[2], ids[0]],
            targets: [
              AutomationTarget(
                id: 'fixture',
                url: 'http://127.0.0.1:${target.port}/fixture',
                expectedStatus: 200,
                expectedBody: body,
              ),
            ],
          ),
        );
        backend.control.setImportListener(events.add);
        second = true;
        final refreshed = await backend.control.refreshSubscription(id);
        expect(refreshed.warning, isNull);
        final snapshot = await backend.control.subscriptions();
        final group = snapshot.subscriptions.single;
        expect([for (final node in group.nodes) node.id], [ids[0], ids[2]]);
        expect([for (final node in group.hiddenNodes) node.id], [ids[1]]);
        expect(group.nodes.first.favorite, isTrue);
        expect(group.nodes.first.name, 'My Frankfurt');
        // The provider's new remark shows where the user named none.
        expect(group.nodes.last.name, 'NL-1-9.47GB📊-29D,21H⏳');
        expect(snapshot.selectedNodeId, ids[2]);
        expect(events, isNot(contains('selected_server_replaced')));
        final automation = catalogMap(
          catalogMap(storedCatalog!['committed'])['automation'],
        );
        expect(automation['nodeIDs'], [ids[2], ids[0]]);
        expect(automation['enabled'], isTrue);
      } finally {
        await feed.close(force: true);
      }
    });
  }

  // Providers write a message into the remark of a line no server answers
  // (N10-07). The core's importer marks such lines; a feed from a public host
  // shows them as notices, while a feed served here lists real servers there.
  group('provider message lines', () {
    const messages = [
      'socks://127.0.0.1:1080#📊 10GB left',
      'socks://192.0.2.1:1#Device limit reached',
      'trojan://1@1.1.1.1#✖ Package Ended',
    ];
    const servers = [
      'vless://$userID@de.example:443?encryption=none&security=reality'
          '&type=tcp&fp=chrome&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs'
          '&sni=www.example.com&sid=0a1b#DE-1',
      'trojan://fixture@nl.example:443?security=tls&sni=nl.example#NL-1',
    ];
    final mixed = [
      messages[0],
      servers[0],
      messages[1],
      servers[1],
      messages[2],
    ].join('\n');

    // The stage as a refresh runs it: the feed text is canned, the importer
    // and the identities are the real ones.
    Future<DesktopCatalog> refreshed(String url, String text) async {
      final library = ElarniDomainFfi.openLibrary(domainPath);
      addTearDown(library.dispose);
      Future<CatalogMap> core(String method, CatalogMap payload) async {
        final process = await Process.start(
          corePath,
          const [],
          environment: coreEnvironment,
        );
        unawaited(process.stderr.drain<void>());
        process.stdin.writeln(
          jsonEncode({'apiVersion': 1, 'method': method, 'payload': payload}),
        );
        await process.stdin.flush();
        final line = await process.stdout
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first
            .timeout(const Duration(seconds: 10));
        await process.stdin.close();
        final reply = catalogMap(jsonDecode(line));
        expect(await process.exitCode, 0);
        expect(reply['success'], isTrue, reason: '$reply');
        return catalogMap(reply['data']);
      }

      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => switch (method) {
          'fetchSubscription' => {
            'body': text,
            'headers': <String, Object?>{},
            'url': payload['url'],
            'approvedChain': <Object?>[],
          },
          'importClientProfiles' => await core(method, payload),
          _ => throw StateError(method),
        },
        (operation, payload) => library.request({
          'schemaVersion': 1,
          'operation': operation,
          'payload': payload,
        }),
      );
      // As the user adds it: the import selects its first server (D-6).
      expect(
        await catalog.refresh(catalog.addSource(url), explicitImport: true),
        isNull,
      );
      return catalog;
    }

    SubscriptionGroup shown(DesktopCatalog catalog) =>
        SubscriptionGroup.fromMap(
          catalogList(catalog.snapshot()['subscriptions']).single,
        );

    test('of a public feed are notices and never servers', () async {
      final catalog = await refreshed('https://sub.example/feed', mixed);
      final group = shown(catalog);
      expect([for (final node in group.nodes) node.name], ['DE-1', 'NL-1']);
      expect(group.notices, [
        '📊 10GB left',
        'Device limit reached',
        '✖ Package Ended',
      ]);
      // Selection, a test of every server and automation choose among the
      // servers of the catalog, which hold no notice.
      expect(catalog.selected, group.nodes.first.id);
      expect(
        [
          for (final source in catalog.sources)
            for (final key in ['nodes', 'hiddenNodes'])
              for (final node in catalogList(source[key])) node['name'],
        ],
        ['DE-1', 'NL-1'],
      );
    });

    test('of a feed from this device are servers', () async {
      final catalog = await refreshed('http://127.0.0.1:2096/feed', mixed);
      final group = shown(catalog);
      expect(
        [for (final node in group.nodes) node.name],
        [
          '📊 10GB left',
          'DE-1',
          'Device limit reached',
          'NL-1',
          '✖ Package Ended',
        ],
      );
      expect(group.notices, isEmpty);
    });

    test('alone refresh a public subscription to no server', () async {
      final catalog = await refreshed(
        'https://sub.example/feed',
        messages.join('\n'),
      );
      final group = shown(catalog);
      expect(group.status, 'ready');
      expect(group.nodes, isEmpty);
      expect(group.notices, hasLength(3));
      expect(catalog.selected, isNull);
    });

    test('of a feed served here stay servers through the backend', () async {
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(mixed);
        await request.response.close();
      });
      try {
        var result = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/sub/fixture-token',
        );
        final id = result.snapshot.subscriptions.single.id;
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          result = await backend.control.refreshSubscription(
            id,
            challenge: result.warning!.challenge,
          );
        }
        final group = result.snapshot.subscriptions.single;
        expect(group.nodes, hasLength(5));
        expect(group.notices, isEmpty);
      } finally {
        await feed.close(force: true);
      }
    });
  });

  // D-4: the details ask a subscription's account page live and store
  // nothing. Approvals name exact URLs, so a provider on this device whose
  // feed the user approved needs its own approval for the page: the details
  // show nothing rather than ask (the page itself is tested in
  // Vendor/libXray/share).
  test('a subscription\'s account page is asked live', () async {
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final queries = <String>[];
    var serveAccountPage = false;
    feed.listen((request) async {
      queries.add(request.uri.query);
      if (serveAccountPage && request.uri.queryParameters['format'] == 'info') {
        request.response.write(
          jsonEncode({
            'sId': 'fixture',
            'enabled': true,
            'isOnline': true,
            'uploadByte': 512,
            'downloadByte': 1024,
            'totalByte': 4096,
          }),
        );
      } else {
        request.response.write('socks://127.0.0.1:1080#First\n');
      }
      await request.response.close();
    });
    try {
      var result = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/sub/fixture-token?lang=en',
      );
      final id = result.snapshot.subscriptions.single.id;
      for (var attempt = 0; result.warning != null && attempt < 4; attempt++) {
        result = await backend.control.refreshSubscription(
          id,
          challenge: result.warning!.challenge,
        );
      }
      expect(result.snapshot.subscriptions.single.nodes, hasLength(1));
      final before = jsonEncode(storedCatalog);
      final refreshes = queries.length;
      // Same-origin approval covers ?format=info; a plain feed answer maps to null without altering the catalog.
      expect(await backend.control.subscriptionAccountInfo(id), isNull);
      expect(queries, hasLength(refreshes + 1));
      expect(queries.last, 'lang=en&format=info');
      expect(jsonEncode(storedCatalog), before);
      // When the same approved origin serves a 3x-ui account page, live details are returned without storing status.
      serveAccountPage = true;
      final info = await backend.control.subscriptionAccountInfo(id);
      expect(info?['enabled'], isTrue);
      expect(info?['online'], isTrue);
      expect(queries, hasLength(refreshes + 2));
      expect(jsonEncode(storedCatalog), before);
      // A subscription that is not there is refused.
      await expectLater(
        backend.control.subscriptionAccountInfo('missing'),
        throwsA(isA<PlatformException>()),
      );
    } finally {
      await feed.close(force: true);
    }
  });

  test('a renamed server keeps its name and a deleted one is gone', () async {
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      request.response.write(
        'socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second\nsocks://127.0.0.1:1082#Third\n',
      );
      await request.response.close();
    });
    try {
      var result = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/servers',
      );
      final id = result.snapshot.subscriptions.single.id;
      for (var attempt = 0; result.warning != null && attempt < 4; attempt++) {
        result = await backend.control.refreshSubscription(
          id,
          challenge: result.warning!.challenge,
        );
      }
      final ids = [
        for (final node in result.snapshot.subscriptions.single.nodes) node.id,
      ];
      await backend.control.selectNode(ids[0]);
      await backend.control.renameNode(ids[1], ' Mine ');
      await backend.control.refreshSubscription(id);
      Future<List<SubscriptionNode>> nodes() async =>
          (await backend.control.subscriptions()).subscriptions.single.nodes;
      expect(
        [for (final node in await nodes()) node.name],
        ['First', 'Mine', 'Third'],
      );
      final shared = await backend.control.shareClient(ids[1]);
      expect(jsonDecode(shared['text']! as String)['remarks'], 'Mine');
      await backend.control.renameNode(ids[1], '');
      expect((await nodes())[1].name, 'Second');
      await expectLater(
        backend.control.deleteNode(ids[0]),
        throwsA(isA<PlatformException>()),
      );
      await backend.control.deleteNode(ids[2]);
      await backend.control.deleteNode(ids[1]);
      expect([for (final node in await nodes()) node.id], [ids[0]]);
      await expectLater(
        backend.control.deleteNode(ids[0]),
        throwsA(isA<PlatformException>()),
      );
    } finally {
      await feed.close(force: true);
    }
  });

  // The per-app editor asks the core which rules match running programs: the
  // core that answers is one, and a rule for a missing file says so.
  test('per-app rule checks count running programs with the core', () async {
    final missing =
        '${Directory.systemTemp.path}${Platform.pathSeparator}elarni-never-running';
    final checks = await backend.control.checkProcessRules([corePath, missing]);
    expect(checks.listed, isTrue);
    expect(checks.rules[corePath]!.running, greaterThan(0));
    expect(checks.rules[corePath]!.warnings, isEmpty);
    expect(checks.rules[missing]!.running, 0);
    expect(checks.rules[missing]!.warnings.single.$1, 'missing');
    await expectLater(
      backend.control.checkProcessRules(['']),
      throwsA(isA<PlatformException>()),
    );
  });

  test(
    'the device ID shown is the one the provider gets, and a reset changes only that subscription',
    () async {
      final sent = <String, String?>{};
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        sent[request.uri.path] = request.headers.value('x-hwid');
        request.response.write(
          'socks://127.0.0.1:1080#${request.uri.path.substring(1)}\n',
        );
        await request.response.close();
      });
      Future<String> add(String path) async {
        var result = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}$path',
        );
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          result = await backend.control.refreshSubscription(
            result.warning!.subscriptionId,
            challenge: result.warning!.challenge,
          );
        }
        return result.snapshot.subscriptions.last.id;
      }

      try {
        final first = await add('/first'), second = await add('/second');
        final before = await backend.control.subscriptionDeviceID(first);
        expect(before, hasLength(64));
        expect(before, sent['/first']);
        // One origin, one ID, until the user resets one subscription.
        expect(await backend.control.subscriptionDeviceID(second), before);
        await backend.control.resetSubscriptionDeviceID(first);
        final after = await backend.control.subscriptionDeviceID(first);
        expect(after, allOf(hasLength(64), isNot(before)));
        expect(await backend.control.subscriptionDeviceID(second), before);
        await backend.control.refreshSubscription(first);
        await backend.control.refreshSubscription(second);
        expect(sent['/first'], after);
        expect(sent['/second'], before);
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'a hidden server stays hidden across refreshes and a restore, which keeps renames and favorites',
    () async {
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(
          'socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second\nsocks://127.0.0.1:1082#Third\n',
        );
        await request.response.close();
      });
      const password = 'synthetic backup password';
      Future<SubscriptionGroup> approve(
        SubscriptionOperationResult result,
      ) async {
        for (
          var attempt = 0;
          result.warning != null && attempt < 4;
          attempt++
        ) {
          result = await backend.control.refreshSubscription(
            result.snapshot.subscriptions.single.id,
            challenge: result.warning!.challenge,
          );
        }
        return result.snapshot.subscriptions.single;
      }

      Future<SubscriptionGroup> group() async =>
          (await backend.control.subscriptions()).subscriptions.single;
      try {
        var source = await approve(
          await backend.control.addSubscription(
            'http://127.0.0.1:${feed.port}/servers',
          ),
        );
        final ids = [for (final node in source.nodes) node.id];
        await backend.control.selectNode(ids[0]);
        await backend.control.renameNode(ids[1], 'Mine');
        await backend.control.setNodeFavorite(ids[1], true);
        await backend.control.deleteNode(ids[2]);
        await backend.control.refreshSubscription(source.id);
        source = await group();
        expect([for (final node in source.nodes) node.name], ['First', 'Mine']);
        expect(source.hiddenNodes, [(id: ids[2], name: 'Third')]);

        await backend.control.exportCatalogBackup(password);
        final file = File.fromUri(temporary.uri.resolve('hidden backup.json'));
        await file.writeAsString(savedBackup!);
        pickedPath = file.path;
        await backend.control.restoreCatalogBackup(password);
        final restored = await group();
        await approve(await backend.control.refreshSubscription(restored.id));
        source = await group();
        expect([for (final node in source.nodes) node.name], ['First', 'Mine']);
        expect(source.nodes[1].favorite, isTrue);
        expect([for (final node in source.hiddenNodes) node.name], ['Third']);
        // The restored rename still knows the provider's name.
        await backend.control.renameNode(source.nodes[1].id, '');
        expect((await group()).nodes[1].name, 'Second');

        await backend.control.showNode(source.hiddenNodes.single.id);
        await backend.control.refreshSubscription(source.id);
        source = await group();
        expect(
          [for (final node in source.nodes) node.name],
          ['First', 'Second', 'Third'],
        );
        expect(source.hiddenNodes, isEmpty);
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'hiding servers together keeps them out of refreshes, deletes local ones and refuses the selected',
    () async {
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(
          'socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second\nsocks://127.0.0.1:1082#Third\n',
        );
        await request.response.close();
      });
      Future<SubscriptionGroup> group(String id) async =>
          (await backend.control.subscriptions()).subscriptions.singleWhere(
            (group) => group.id == id,
          );
      try {
        var added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/servers',
        );
        for (var i = 0; added.warning != null && i < 4; i++) {
          added = await backend.control.refreshSubscription(
            added.warning!.subscriptionId,
            challenge: added.warning!.challenge,
          );
        }
        final remote = added.snapshot.subscriptions.single;
        final ids = [for (final node in remote.nodes) node.id];
        await backend.control.selectNode(ids[0]);
        // The selected server refuses the whole batch, as does a subscription's last one.
        for (final batch in [
          [ids[1], ids[0]],
          [ids[1], 'missing'],
        ]) {
          await expectLater(
            backend.control.deleteNodes(batch),
            throwsA(isA<PlatformException>()),
          );
        }
        expect((await group(remote.id)).nodes, hasLength(3));
        final hidden = await backend.control.deleteNodes([ids[1], ids[2]]);
        expect(
          [for (final node in hidden.subscriptions.single.nodes) node.name],
          ['First'],
        );
        await backend.control.refreshSubscription(remote.id);
        final refreshed = await group(remote.id);
        expect([for (final node in refreshed.nodes) node.name], ['First']);
        expect(
          [for (final node in refreshed.hiddenNodes) node.name],
          ['Second', 'Third'],
        );

        final gone = Uri.parse(profile).replace(port: 9, fragment: 'Gone');
        final imported = await backend.control.importClientProfiles(
          content: '$profile\n$gone',
        );
        final local = imported.snapshot.subscriptions.singleWhere(
          (group) => group.isLocal,
        );
        await backend.control.deleteNodes([
          local.nodes.singleWhere((node) => node.name == 'Gone').id,
        ]);
        final kept = await group(local.id);
        expect([for (final node in kept.nodes) node.name], ['Fixture']);
        expect(kept.hiddenNodes, isEmpty);
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'deleting a server keeps automatic recovery over the remaining ones',
    () async {
      await backend.dispose();
      backend = createBackend(automationProbeSeconds: 2);
      final gone = Uri.parse(profile).replace(port: 9, fragment: 'Gone');
      final imported = await backend.control.importClientProfiles(
        content: '$profile\n$gone',
      );
      final nodes = imported.snapshot.subscriptions.single.nodes;
      final current = nodes.singleWhere((node) => node.name == 'Fixture').id;
      final deleted = nodes.singleWhere((node) => node.name == 'Gone').id;
      await backend.control.selectNode(current);
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.lowestLatency,
          subscriptionId: imported.snapshot.subscriptions.single.id,
          nodeIds: [current, deleted],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: 'http://127.0.0.1:${target.port}/fixture',
              expectedStatus: 200,
              expectedBody: body,
            ),
          ],
        ),
      );
      await backend.control.deleteNode(deleted);
      final before = targetRequests;
      try {
        await backend.control.connect();
        // One health check, then three samples of the current server.
        for (var i = 0; i < 150 && targetRequests < before + 4; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(targetRequests, greaterThanOrEqualTo(before + 4));
        await Future<void>.delayed(const Duration(seconds: 1));
        final status = await backend.control.automationStatus();
        expect(status['status'], 'healthy');
        expect(status['attempts'], 0);
        expect(catalogMap(status['configuration'])['nodeIDs'], [current]);
      } finally {
        await backend.control.disconnect();
      }
    },
    timeout: const Timeout(Duration(seconds: 60)),
  );

  test(
    'subscription URL migration retains selection and requires new approval',
    () async {
      final paths = <String>[];
      var migrate = false;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final original = 'http://127.0.0.1:${feed.port}/old?token=one';
      final replacement = 'http://127.0.0.1:${feed.port}/new?token=two';
      feed.listen((request) async {
        paths.add(request.uri.toString());
        if (migrate) request.response.headers.set('New-Url', replacement);
        request.response.write(profile);
        await request.response.close();
      });
      try {
        final added = await backend.control.addSubscription(original);
        final id = added.snapshot.subscriptions.single.id;
        final ready = await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        final node = ready.snapshot.subscriptions.single.nodes.single.id;
        await backend.control.selectNode(node);
        migrate = true;
        rejectNextCommit = true;
        await expectLater(
          backend.control.refreshSubscription(id),
          throwsA(isA<PlatformException>()),
        );
        expect(
          catalogList(
            catalogMap(storedCatalog!['committed'])['subscriptions'],
          ).single['url'],
          original,
        );
        await backend.control.refreshSubscription(id);
        expect(
          catalogList(
            catalogMap(storedCatalog!['committed'])['subscriptions'],
          ).single['url'],
          replacement,
        );
        final beforeApproval = paths.length;
        final warning = await backend.control.refreshSubscription(id);
        expect(warning.warning, isNotNull);
        expect(paths.length, beforeApproval);
        await backend.control.refreshSubscription(
          id,
          challenge: warning.warning!.challenge,
        );
        expect(paths.last, '/new?token=two');
        expect((await backend.control.refreshSubscription(id)).warning, isNull);
        expect((await backend.control.subscriptions()).selectedNodeId, node);
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'manual subscription update applies fetched changes without a confirmation or refetch',
    () async {
      var content = profile;
      var requests = 0;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        requests++;
        request.response.write(content);
        await request.response.close();
      });
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = added.snapshot.subscriptions.single.id;
        final imported = await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        final original = imported.snapshot.subscriptions.single.nodes.single;
        await backend.control.selectNode(original.id);
        var revision = original.configurationRevision;
        for (final host in ['localhost', '127.0.0.1']) {
          content = profile.replaceFirst('127.0.0.1:', '$host:');
          final before = requests;
          final updated = await backend.control.refreshSubscription(id);
          final node = updated.snapshot.subscriptions.single.nodes.single;
          expect(requests, before + 1);
          expect(updated.warning, isNull);
          expect(updated.snapshot.selectedNodeId, original.id);
          expect(node.id, original.id);
          expect(node.configurationRevision, isNot(revision));
          revision = node.configurationRevision;
          final saved = catalogList(
            catalogList(
              catalogMap(storedCatalog!['committed'])['subscriptions'],
            ).single['nodes'],
          ).single;
          final outbound = catalogList(
            catalogMap(saved['config'])['outbounds'],
          ).single;
          expect(catalogMap(outbound['settings'])['address'], host);
          expect(saved['configurationRevision'], revision);
        }
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'subscription duplicates and preferences survive relaunch and background refresh',
    () async {
      var content = profile;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(content);
        await request.response.close();
      });
      try {
        final url = 'http://127.0.0.1:${feed.port}/feed';
        final added = await backend.control.addSubscription('$url#First label');
        final id = added.snapshot.subscriptions.single.id;
        final duplicate = await backend.control.addSubscription(
          '$url#Another label',
        );
        expect(duplicate.snapshot.subscriptions.single.id, id);
        await backend.control.refreshSubscription(
          id,
          challenge: duplicate.warning!.challenge,
        );
        var node = (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single;
        final nodeId = node.id;
        await backend.control.setNodeFavorite(nodeId, true);
        await backend.control.selectNode(nodeId);
        await backend.control.connect();
        node = (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single;
        expect(node.favorite, true);
        expect(node.lastSuccessAt, isNotNull);
        expect(node.lastSuccessCurrent, true);
        final revision = node.configurationRevision;
        final success = node.lastSuccessAt;
        final running = lastProcess;
        var runtimeExited = false;
        unawaited(
          running!.exitCode.then((_) {
            runtimeExited = true;
          }),
        );
        content = profile.replaceFirst('#Fixture', '#Renamed');
        await backend.control.refreshSubscription(id);
        node = (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single;
        expect(node.id, nodeId);
        expect(node.configurationRevision, revision);
        expect(node.favorite, true);
        expect(node.lastSuccessAt, success);
        expect(runtimeExited, false);
        await backend.control.disconnect();
        await backend.dispose();
        backend = DesktopProxy(
          corePath: corePath,
          startProcess: startCore,
          domainPath: domainPath,
          catalogIO: storage,
          platformIO: (_, _) async => {},
        );
        node = (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single;
        expect(node.favorite, true);
        expect(node.lastSuccessAt, success);
        expect(node.lastSuccessCurrent, true);
        // Background refreshes use the native owner directly and apply at once.
        content = content.replaceFirst('127.0.0.1:', '127.0.0.2:');
        await backend.request('refreshSubscription', {'id': id});
        node = (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single;
        expect(node.id, nodeId);
        expect(node.favorite, true);
        expect(node.configurationRevision, isNot(revision));
        expect(node.lastSuccessAt, success);
        expect(node.lastSuccessCurrent, false);
        expect(await backend.control.state(), 'prepared');
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'reordered same-name protocols retain each node preference during endpoint replacement',
    () async {
      const trojan =
          'trojan://synthetic@192.0.2.2:443?security=tls&sni=example.com#Fixture';
      var content = '$profile\n$trojan';
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(content);
        await request.response.close();
      });
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = added.snapshot.subscriptions.single.id;
        final fetched = await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        final original = fetched.snapshot.subscriptions.single.nodes;
        final vless = original.singleWhere((node) => node.protocol == 'VLESS');
        final unchanged = original.singleWhere(
          (node) => node.protocol == 'Trojan',
        );
        await backend.control.setNodeFavorite(vless.id, true);
        content =
            '$trojan\n${profile.replaceFirst('127.0.0.1:', '127.0.0.2:')}';
        final refreshed = await backend.control.refreshSubscription(id);
        final nodes = refreshed.snapshot.subscriptions.single.nodes;
        expect(nodes.map((node) => node.id), [unchanged.id, vless.id]);
        expect(nodes.last.favorite, true);
        expect(
          nodes.last.configurationRevision,
          isNot(vless.configurationRevision),
        );
        expect(
          nodes.first.configurationRevision,
          unchanged.configurationRevision,
        );
      } finally {
        await feed.close(force: true);
      }
    },
  );

  // Validation compiles each JSON server with the whole list: 40 servers x 1 MB
  // of sites must stay under the 64 MiB native limit.
  test(
    'a large routing list still saves with many JSON servers',
    () async {
      final sites = [
        for (var i = 0; i < 15000; i++) 'full:${'x' * 48}-$i.example',
      ];
      Map<String, Object?> route(List<String> direct) => {
        'Name': 'Large route',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': direct,
      };
      final imported = await backend.control.importClientProfiles(
        content: jsonEncode([
          for (var i = 0; i < 40; i++)
            {
              'remarks': 'JSON $i',
              'outbounds': [
                {
                  'protocol': 'vless',
                  'settings': {
                    'address': '127.0.0.1',
                    'port': 1000 + i,
                    'id': userID,
                    'encryption': 'none',
                  },
                },
              ],
            },
        ]),
      );
      final sourceId = imported.snapshot.subscriptions.single.id;
      final routeId = (await backend.control.importRouting(
        jsonEncode(route(sites)),
      )).profiles.single.id;
      await backend.control.assignRoutingProfile(sourceId, routeId);
      await backend.control.updateRoutingProfile(
        routeId,
        jsonEncode(route([...sites.skip(1), 'full:added.example'])),
      );
      expect(jsonEncode(storedCatalog), contains('full:added.example'));
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  // A route keeps its profile, original and route model, so 40,000 sites make
  // an 8 MiB catalog. Saving an edit of it must stay under the 12 MiB limit.
  test(
    'a catalog over half the save limit still saves edits',
    () async {
      final routeId = (await backend.control.importRouting(
        jsonEncode({
          'Name': 'Huge route',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'DirectSites': [
            for (var i = 0; i < 40000; i++) 'full:${'x' * 48}-$i.example',
          ],
        }),
      )).profiles.single.id;
      final committed = utf8.encode(jsonEncode(storedCatalog)).length;
      expect(committed, greaterThan(6 * 1024 * 1024));
      final edited = await backend.control.setRoutingProfileEnabled(
        routeId,
        false,
      );
      expect(edited.profiles.single.enabled, isFalse);
      expect(storedCatalog!['pending'], isNull);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test('publishing new routing assets invalidates server health', () async {
    await useStub('''
import json, subprocess, sys, uuid
line = sys.stdin.readline()
request = json.loads(line)
method = request['method']
if method == 'prepareRoutingAssets':
    data = {'assetRevision': uuid.uuid4().hex + uuid.uuid4().hex, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}
    print(json.dumps({'success': True, 'data': data}), flush=True)
elif method == 'retireRoutingAssets':
    print(json.dumps({'success': True, 'data': {}}), flush=True)
else:
    child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    child.stdin.write(line)
    child.stdin.flush()
    print(child.stdout.readline(), end='', flush=True)
    child.stdin.close()
    child.wait(timeout=10)
''');
    await prepare();
    final route = {
      'Name': 'Asset revision',
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '1.1.1.1',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '8.8.8.8',
      'Geositeurl': 'https://fixture.invalid/first.dat',
    };
    final routeId = (await backend.control.importRouting(
      jsonEncode(route),
    )).profiles.single.id;
    final source = (await backend.control.subscriptions()).subscriptions.single;
    await backend.control.assignRoutingProfile(source.id, routeId);
    Future<SubscriptionNode> node() async =>
        (await backend.control.subscriptions())
            .subscriptions
            .single
            .nodes
            .single;
    final before = (await node()).revision;
    await backend.control.updateRoutingProfile(
      routeId,
      jsonEncode({
        ...route,
        'Geositeurl': 'https://fixture.invalid/second.dat',
      }),
    );
    final published = (await node()).revision;
    expect(
      published,
      isNot(before),
      reason: 'newly prepared asset bytes invalidate previous health',
    );
  });

  test('connect prepares geofiles again once the cache lost them', () async {
    final assets = '${coreEnvironment['LOCALAPPDATA']}/Elarni/assets';
    final preparations = File.fromUri(temporary.uri.resolve('lost-assets'));
    final offline = File.fromUri(temporary.uri.resolve('lost-assets-offline'));
    // Only the download is simulated; the actual core reads the revision and
    // runs the route.
    await useStub('''
import json, os, subprocess, sys, threading, uuid
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'prepareRoutingAssets':
    with open(${jsonEncode(preparations.path)}, 'a') as log: print(request['payload']['previous'], file=log)
    if os.path.exists(${jsonEncode(offline.path)}):
        print(json.dumps({'success': False, 'error': 'fetch_failed'}), flush=True)
        sys.exit()
    revision = uuid.uuid4().hex + uuid.uuid4().hex
    os.makedirs(os.path.join(${jsonEncode(assets)}, revision))
    print(json.dumps({'success': True, 'data': {'assetRevision': revision, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}}), flush=True)
    sys.exit()
child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
child.stdin.write(line.encode())
child.stdin.flush()
# The core answers on this stdout; a runtime lasts until the controller closes this pipe.
def forward_eof():
    sys.stdin.read()
    child.stdin.close()
threading.Thread(target=forward_eof, daemon=True).start()
sys.exit(child.wait())
''');
    await prepare();
    final routeId = (await backend.control.importRouting(
      jsonEncode({
        'Name': 'Lost geofiles',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['full:example.com'],
        'Geositeurl': 'https://fixture.invalid/geosite.dat',
      }),
    )).profiles.single.id;
    final source = (await backend.control.subscriptions()).subscriptions.single;
    await backend.control.assignRoutingProfile(source.id, routeId);
    String revision() =>
        catalogList(
              catalogMap(storedCatalog!['committed'])['profiles'],
            ).single['assetRevision']!
            as String;
    final lost = revision();
    final prepared = (await preparations.readAsLines()).length;
    // As when another process empties the cache under the catalog.
    await Directory('$assets/$lost').delete(recursive: true);
    await offline.create();
    await expectLater(
      backend.control.connect(),
      throwsA(
        isA<PlatformException>()
            .having((e) => e.code, 'code', 'assets_missing')
            .having(
              (e) => e.message,
              'message',
              desktopError('assets_missing').message,
            ),
      ),
    );
    expect(revision(), lost);
    await offline.delete();
    expect(await backend.control.connect(), 'connected');
    expect(revision(), isNot(lost));
    expect(Directory('$assets/${revision()}').existsSync(), isTrue);
    // One preparation per connect, each from the lost revision.
    expect((await preparations.readAsLines()).sublist(prepared), [lost, lost]);
    await checkSocks(
      (await backend.control.tunnelSettings()).socksPort,
      target.port,
    );
  });

  test(
    'connect prepares pending geofiles after restoring a backup and reports missing assets offline',
    () async {
      final os = FakeSystemProxy();
      final proxyBackup = File.fromUri(
        temporary.uri.resolve('restored-system-proxy.json'),
      );
      await backend.dispose();
      backend = createBackend(systemProxy: SystemProxySession(os, proxyBackup));
      final assets = '${coreEnvironment['LOCALAPPDATA']}/Elarni/assets';
      final preparations = File.fromUri(
        temporary.uri.resolve('restored-assets'),
      );
      final offline = File.fromUri(
        temporary.uri.resolve('restored-assets-offline'),
      );
      // Only geofile downloads are simulated: the stub writes a real protobuf
      // geosite.dat containing TEST so Xray actually validates geosite:test
      // and fails to start if no asset revision is provided.
      await useStub('''
import json, os, subprocess, sys, threading, uuid
def pb_bytes(num, payload):
    return bytes([(num << 3) | 2, len(payload)]) + payload
def geosite_test():
    domain = pb_bytes(2, bytes([8, 3]) + pb_bytes(2, b'example.com'))
    return pb_bytes(1, pb_bytes(1, b'TEST') + domain)
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'prepareRoutingAssets':
    with open(${jsonEncode(preparations.path)}, 'a') as log: print(request['payload']['previous'], file=log)
    if os.path.exists(${jsonEncode(offline.path)}):
        print(json.dumps({'success': False, 'error': 'fetch_failed'}), flush=True)
        sys.exit()
    revision = uuid.uuid4().hex + uuid.uuid4().hex
    target_dir = os.path.join(${jsonEncode(assets)}, revision)
    os.makedirs(target_dir, exist_ok=True)
    with open(os.path.join(target_dir, 'geosite.dat'), 'wb') as out:
        out.write(geosite_test())
    print(json.dumps({'success': True, 'data': {'assetRevision': revision, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}}), flush=True)
    sys.exit()
child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
child.stdin.write(line.encode())
child.stdin.flush()
def forward_eof():
    sys.stdin.read()
    child.stdin.close()
threading.Thread(target=forward_eof, daemon=True).start()
sys.exit(child.wait())
''');
      await prepare();
      final settings = (await backend.control.tunnelSettings()).copyWith(
        systemProxyEnabled: true,
        blockWithoutVPN: true,
      );
      await backend.control.updateTunnelSettings(settings);
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(feed.close);
      feed.listen((request) async {
        request.response.write(profile);
        await request.response.close();
      });
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final remoteId = added.snapshot.subscriptions.last.id;
      await backend.control.refreshSubscription(
        remoteId,
        challenge: added.warning!.challenge,
      );
      final localId =
          (await backend.control.subscriptions()).subscriptions.first.id;
      CatalogMap geoRoute(String name, String path) => {
        'Name': name,
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['geosite:test'],
        'Geositeurl': 'https://fixture.invalid/$path.dat',
        'UseChunkFiles': 'true',
      };
      final firstRoute = (await backend.control.importRouting(
        jsonEncode(geoRoute('First geo route', 'first')),
      )).profiles.single.id;
      final secondRoute = (await backend.control.importRouting(
        jsonEncode(geoRoute('Second geo route', 'second')),
      )).profiles.singleWhere((p) => p.name == 'Second geo route').id;
      await backend.control.assignRoutingProfile(localId, firstRoute);
      await backend.control.assignRoutingProfile(remoteId, secondRoute);
      final password = 'synthetic backup password';
      await backend.control.exportCatalogBackup(password);
      final backupFile = File.fromUri(
        temporary.uri.resolve('geo-backup.json'),
      );
      await backupFile.writeAsString(savedBackup!);
      pickedPath = backupFile.path;
      final restored = await backend.control.restoreCatalogBackup(password);
      // Restored routes start pending with no prepared asset revision.
      final restoredRoutes = await backend.control.routingProfiles();
      expect(
        restoredRoutes.profiles.every((p) => p.geofileStatus == 'pending'),
        isTrue,
      );
      final restoredRemote = restored.subscriptions.singleWhere(
        (s) => !s.isLocal,
      );
      final restoredRemoteNode = restoredRemote.nodes.single.id;
      // Refreshing the subscription (like a user refreshing after backup
      // restore) must not leave Connect failing with connection_failed.
      final review = await backend.control.refreshSubscription(
        restoredRemote.id,
      );
      if (review.warning != null) {
        await backend.control.refreshSubscription(
          restoredRemote.id,
          challenge: review.warning!.challenge,
        );
      }
      // Offline: Connect reports assets_missing (not connection_failed),
      // records geofileStatus == failed, transitions to failed, and arms the
      // system-proxy kill switch.
      await offline.create();
      await expectLater(
        backend.control.connect(),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'assets_missing'),
        ),
      );
      expect(await backend.control.state(), 'failed');
      expect(os.current, {'port': settings.httpPort});
      expect(
        (await backend.control.routingProfiles()).profiles
            .singleWhere((p) => p.name == 'First geo route')
            .geofileStatus,
        'failed',
      );
      // Back online: Connect retries preparing the failed route without waiting
      // for the background schedule, and Xray starts with the prepared geosite.
      await offline.delete();
      expect(await backend.control.connect(), 'connected');
      expect(
        (await backend.control.routingProfiles()).profiles
            .singleWhere((p) => p.name == 'First geo route')
            .geofileStatus,
        'ready',
      );
      await checkSocks(
        (await backend.control.tunnelSettings()).socksPort,
        target.port,
      );
      // Switching while connected to another restored server whose route still
      // has pending geofiles: offline refuses with assets_missing without
      // dropping the working tunnel; online prepares and switches.
      await offline.create();
      await expectLater(
        backend.control.selectNode(restoredRemoteNode),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'assets_missing'),
        ),
      );
      expect(await backend.control.state(), 'connected');
      await checkSocks(
        (await backend.control.tunnelSettings()).socksPort,
        target.port,
      );
      await offline.delete();
      final switched = await backend.control.selectNode(restoredRemoteNode);
      expect(switched.state, 'connected');
      expect(
        (await backend.control.routingProfiles()).profiles
            .singleWhere((p) => p.name == 'Second geo route')
            .geofileStatus,
        'ready',
      );
      await checkSocks(
        (await backend.control.tunnelSettings()).socksPort,
        target.port,
      );
    },
  );

  test(
    'recovery skips servers whose routing profile lacks geofiles and lands on a ready backup',
    () async {
      await backend.dispose();
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        coreFailover: false,
      );
      await useStub('''
import json, subprocess, sys, threading
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'prepareRoutingAssets':
    print(json.dumps({'success': False, 'error': 'fetch_failed'}), flush=True)
    sys.exit()
child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
child.stdin.write(line.encode())
child.stdin.flush()
def forward_eof():
    sys.stdin.read()
    child.stdin.close()
threading.Thread(target=forward_eof, daemon=True).start()
sys.exit(child.wait())
''');
      await prepare();
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(feed.close);
      feed.listen((request) async {
        final name = request.uri.path.replaceFirst('/', '');
        request.response.write(
          Uri.parse(profile).replace(fragment: name).toString(),
        );
        await request.response.close();
      });
      Future<({String source, String node})> addFeed(String name) async {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/$name',
        );
        final sourceId = added.snapshot.subscriptions.last.id;
        final refreshed = await backend.control.refreshSubscription(
          sourceId,
          challenge: added.warning!.challenge,
        );
        final nodeId = refreshed.snapshot.subscriptions
            .singleWhere((s) => s.id == sourceId)
            .nodes
            .single
            .id;
        return (source: sourceId, node: nodeId);
      }

      final readyBackup = (await backend.control.subscriptions())
          .subscriptions
          .single
          .nodes
          .single
          .id;
      final primary = await addFeed('Primary');
      final skippedBackup = await addFeed('SkippedBackup');
      CatalogMap offlineRoute(String name) => {
        'Name': name,
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['geosite:test'],
        'Geositeurl': 'https://fixture.invalid/$name.dat',
        'UseChunkFiles': 'true',
      };
      final r1 = (await backend.control.importRouting(
        jsonEncode(offlineRoute('unprepared-1')),
      )).profiles.single.id;
      final r2 = (await backend.control.importRouting(
        jsonEncode(offlineRoute('unprepared-2')),
      )).profiles.singleWhere((p) => p.name == 'unprepared-2').id;
      await backend.control.assignRoutingProfile(primary.source, r1);
      await backend.control.assignRoutingProfile(skippedBackup.source, r2);
      await backend.control.selectNode(primary.node);
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.orderedFallback,
          subscriptionId: primary.source,
          nodeIds: [primary.node, skippedBackup.node, readyBackup],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: 'http://127.0.0.1:${target.port}/fixture',
              expectedStatus: 200,
              expectedBody: body,
            ),
          ],
        ),
      );
      await backend.dispose();
      storedCatalog!['committed'] = {
        ...catalogMap(storedCatalog!['committed']),
        'connectionIntent': true,
      };
      backend = createBackend(
        automationProbeSeconds: 2,
        automationRetrySeconds: 1,
        coreFailover: false,
      );
      for (var i = 0; i < 150; i++) {
        if (await backend.control.state() == 'connected' &&
            (await backend.control.subscriptions()).selectedNodeId ==
                readyBackup) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(await backend.control.state(), 'connected');
      expect(
        (await backend.control.subscriptions()).selectedNodeId,
        readyBackup,
      );
      await checkSocks(
        (await backend.control.tunnelSettings()).socksPort,
        target.port,
      );
    },
  );

  // The VPN's FakeDNS answers system lookups from 198.18.0.0/15, which the
  // download refuses as private; through the listener it resolves in the tunnel.
  test('geofiles download through the running VPN listener', () async {
    final log = File.fromUri(temporary.uri.resolve('geofile-proxy'));
    await useStub('''
import json, socket, subprocess, sys, uuid
listeners = []
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'runVPN':
        for inbound in json.loads(request['payload']['configJSON'])['inbounds']:
            if inbound['protocol'] in ('socks', 'http'):
                listener = socket.socket()
                listener.bind(('127.0.0.1', inbound['port']))
                listener.listen(32)
                listeners.append(listener)
            if inbound['protocol'] == 'socks':
                account = inbound['settings']['accounts'][0]
                with open(${jsonEncode(log.path)}, 'a') as out: print('socks5://%s:%s@127.0.0.1:%d' % (account['user'], account['pass'], inbound['port']), file=out)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'stopVPN':
        for listener in listeners: listener.close()
        listeners.clear()
        print(json.dumps({'event': 'metrics', 'data': {}}), flush=True)
        print(json.dumps({'success': True, 'data': {}}), flush=True)
    elif method == 'prepareRoutingAssets':
        with open(${jsonEncode(log.path)}, 'a') as out: print(request['payload'].get('proxy', 'none'), file=out)
        data = {'assetRevision': uuid.uuid4().hex + uuid.uuid4().hex, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}
        print(json.dumps({'success': True, 'data': data}), flush=True)
        break
    else:
        child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        child.stdin.write(line)
        child.stdin.flush()
        print(child.stdout.readline(), end='', flush=True)
        child.stdin.close()
        child.wait(timeout=10)
        break
''');
    await prepare();
    final settings = await backend.control.tunnelSettings();
    await backend.control.updateTunnelSettings(
      settings.copyWith(xrayTunEnabled: true),
    );
    expect(await backend.control.connect(), 'connected');
    final routeId = (await backend.control.importRouting(
      jsonEncode({
        'Name': 'Geofiles over the VPN',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'FakeDNS': 'true',
        'Geositeurl': 'https://fixture.invalid/geosite.dat',
      }),
    )).profiles.single.id;
    final [listener, download] = await log.readAsLines();
    expect(download, listener);
    expect(listener, endsWith('@127.0.0.1:${settings.socksPort}'));
    await backend.control.disconnect();
    await backend.control.refreshRoutingGeofiles(routeId);
    expect((await log.readAsLines()).last, 'none');
  });

  test(
    'only Direct, Block and domestic DNS rules skip codes missing from the geofiles',
    () async {
      final requests = File.fromUri(temporary.uri.resolve('missing-codes'));
      // Answers as the core does when the geofiles lack RU: Direct, Block and
      // domestic DNS rules skip it, anything else fails and names it.
      await useStub('''
import json, subprocess, sys, uuid
line = sys.stdin.readline()
request = json.loads(line)
payload = request.get('payload') or {}
if request['method'] != 'prepareRoutingAssets':
    child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    child.stdin.write(line)
    child.stdin.flush()
    print(child.stdout.readline(), end='', flush=True)
    child.stdin.close()
    child.wait(timeout=10)
elif 'geoip:ru' in payload['selectors']:
    with open(${jsonEncode(requests.path)}, 'a') as log: print(json.dumps(payload), file=log)
    print(json.dumps({'success': False, 'error': 'missing_geodata', 'data': {'missing': ['geoip:ru']}}), flush=True)
else:
    with open(${jsonEncode(requests.path)}, 'a') as log: print(json.dumps(payload), file=log)
    skipped = [selector for selector in payload['optional'] if selector == 'geoip:ru']
    print(json.dumps({'success': True, 'data': {'assetRevision': uuid.uuid4().hex + uuid.uuid4().hex, 'geofileStatus': 'ready', 'reductionStatus': 'disabled', 'geofiles': [], 'skippedGeodata': skipped}}), flush=True)
''');
      final route = {
        'Name': 'Missing codes',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DomesticDNSDomains': ['geosite:domestic'],
        'DirectIp': ['geoip:ru', 'geoip:!cn'],
        'BlockSites': ['geosite:ads'],
        'ProxySites': ['geosite:proxied'],
        'Geoipurl': 'https://fixture.invalid/geoip.dat',
        'Geositeurl': 'https://fixture.invalid/geosite.dat',
      };
      final imported = await backend.control.importRouting(jsonEncode(route));
      CatalogMap lastRequest() =>
          catalogMap(jsonDecode(requests.readAsLinesSync().last));
      // Negated Direct/Block selectors still need their code, so Rust marks
      // geoip:cn required alongside Proxy rules.
      expect(lastRequest()['selectors'], ['geoip:cn', 'geosite:proxied']);
      expect(lastRequest()['optional'], [
        'geoip:ru',
        'geosite:ads',
        'geosite:domestic',
      ]);
      final profile = imported.profiles.single;
      expect(profile.geofileStatus, 'ready');
      expect(profile.geofileError, isNull);
      expect(profile.skippedGeodata, ['geoip:ru']);
      // Without chunked files the prepared files still depend on the rules.
      final moved = await backend.control.updateRoutingProfile(
        profile.id,
        jsonEncode({
          ...route,
          'DirectIp': ['geoip:!cn'],
          'ProxyIp': ['geoip:ru'],
        }),
      );
      expect(lastRequest()['selectors'], [
        'geoip:cn',
        'geoip:ru',
        'geosite:proxied',
      ]);
      final failed = moved.profiles.single;
      expect(failed.geofileStatus, 'failed');
      expect(
        failed.geofileError,
        'Proxy rules and servers need codes the geofiles lack: geoip:ru. '
        'Fix the profile or its geofile links.',
      );
      expect(failed.geofileErrorCode, 'missing_geodata');
    },
  );

  test('ext-site and ext-domain rules reach the geofile preparation', () async {
    final requests = File.fromUri(temporary.uri.resolve('external-codes'));
    await useStub('''
import json, sys, uuid
request = json.loads(sys.stdin.readline())
if request['method'] == 'prepareRoutingAssets':
    with open(${jsonEncode(requests.path)}, 'a') as log: print(json.dumps(request['payload']), file=log)
    print(json.dumps({'success': True, 'data': {'assetRevision': uuid.uuid4().hex + uuid.uuid4().hex, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}}), flush=True)
else:
    print(json.dumps({'success': False, 'error': 'unexpected'}), flush=True)
''');
    await backend.control.importRouting(
      jsonEncode({
        'Name': 'External codes',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'ProxySites': ['ext-site:geosite.dat:cn', 'geosite:google'],
        'DirectSites': ['ext-domain:geosite.dat:private'],
        'Geositeurl': 'https://fixture.invalid/geosite.dat',
        'UseChunkFiles': 'true',
      }),
    );
    // Xray reads these from the file too, so the reduction must keep it whole.
    final request = catalogMap(jsonDecode(requests.readAsLinesSync().last));
    expect(
      request['selectors'],
      containsAll(['ext-site:geosite.dat:cn', 'ext-domain:geosite.dat:private']),
    );
    expect(request['optional'], isEmpty);
  });

  // Xray reads a leading ! on an IP rule like one before the code; server JSON
  // keeps it there, and a reduced geoip.dat without the code stops the core.
  test(
    'negated geodata rules in server JSON reach the geofile preparation',
    () async {
      final requests = File.fromUri(temporary.uri.resolve('negated-codes'));
      await useStub('''
import json, subprocess, sys, uuid
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'prepareRoutingAssets':
    with open(${jsonEncode(requests.path)}, 'a') as log: print(json.dumps(request['payload']), file=log)
    print(json.dumps({'success': True, 'data': {'assetRevision': uuid.uuid4().hex + uuid.uuid4().hex, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}}), flush=True)
else:
    child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    child.stdin.write(line)
    child.stdin.flush()
    print(child.stdout.readline(), end='', flush=True)
    child.stdin.close()
    child.wait(timeout=10)
''');
      final imported = await backend.control.importClientProfiles(
        content: jsonEncode({
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'vless',
              'settings': {
                'address': '127.0.0.1',
                'port': 443,
                'id': userID,
                'encryption': 'none',
              },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
          ],
          'routing': {
            'rules': [
              {
                'type': 'field',
                'ip': ['!geoip:ru', '!ext:geoip.dat:by'],
                'outboundTag': 'direct',
              },
            ],
          },
        }),
      );
      final routeId = (await backend.control.importRouting(
        jsonEncode({
          'Name': 'Negated codes',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'ProxyIp': ['geoip:us'],
          'Geoipurl': 'https://fixture.invalid/geoip.dat',
          'UseChunkFiles': 'true',
        }),
      )).profiles.single.id;
      await backend.control.assignRoutingProfile(
        imported.snapshot.subscriptions.last.id,
        routeId,
      );
      await backend.control.refreshRoutingGeofiles(routeId);
      final request = catalogMap(jsonDecode(requests.readAsLinesSync().last));
      expect(
        request['selectors'],
        containsAll(['geoip:ru', 'ext:geoip.dat:by', 'geoip:us']),
      );
    },
  );

  test('domain suffix and IP direct lists independently bypass the proxy', () async {
    // A closed proxy endpoint makes accidental VPN routing fail visibly.
    final closedPort = await freePort();
    final route = {
      'Name': 'Independent direct lists',
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '192.0.2.53',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '192.0.2.53',
      'DirectSites': ['domain:.ru'],
      'DirectIp': ['192.0.2.0/24'],
      'GlobalProxy': 'true',
    };
    final directive =
        'elarni://routing/onadd/${base64Encode(utf8.encode(jsonEncode(route)))}';
    final imported = await backend.control.importClientProfiles(
      content:
          'vless://$userID@127.0.0.1:$closedPort?encryption=none&security=none&type=tcp#Closed\n$directive',
    );
    await backend.control.selectNode(
      imported.snapshot.subscriptions.single.nodes.single.id,
    );
    await backend.control.connect();
    final ports = await backend.control.tunnelSettings();
    // SOCKS receives an IP, as the packet bridge does; HTTP sniffing supplies .ru.
    await checkSocks(ports.socksPort, target.port, host: 'fixture.ru');
    final beforeFallback = targetRequests;
    await checkHTTPRejected(ports.httpPort, target.port);
    expect(targetRequests, beforeFallback);
    final routes = await backend.control.routingProfiles();
    await backend.control.updateRoutingProfile(
      routes.profiles.single.id,
      jsonEncode({
        ...route,
        'DomainStrategy': 'IPOnDemand',
        'DnsHosts': {'resolved.fixture.test': '127.0.0.1'},
        'DirectIp': ['127.0.0.1/32'],
      }),
    );
    await checkSocks(ports.socksPort, target.port);
    // Use the core's synthetic DNS hosts for the direct outbound as well.
    await backend.control.updateTunnelSettings(
      ports.copyWith(profilePreferredIP: 'ipv4'),
    );
    await checkSocks(
      ports.socksPort,
      target.port,
      host: 'resolved.fixture.test',
      targetDomain: 'resolved.fixture.test',
    );
  });

  test(
    'subscription refresh preserves an open connection and rejects invalid runtime configuration before stopping',
    () async {
      final assetRequests = File.fromUri(
        temporary.uri.resolve('refresh-assets'),
      );
      // Only Windows database preparation is simulated; subscriptions, validation
      // and the open SOCKS connection use the actual native helper and loopback.
      // The core runs only a route whose revision directory exists.
      final assets = '${coreEnvironment['LOCALAPPDATA']}/Elarni/assets';
      await useStub('''
import json, os, subprocess, sys, uuid
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'prepareRoutingAssets':
    with open(${jsonEncode(assetRequests.path)}, 'a') as log: print(line.strip(), file=log)
    revision = uuid.uuid4().hex + uuid.uuid4().hex
    os.makedirs(os.path.join(${jsonEncode(assets)}, revision))
    print(json.dumps({'success': True, 'data': {'assetRevision': revision, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': []}}), flush=True)
else:
    child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    child.stdin.write(line)
    child.stdin.flush()
    print(child.stdout.readline(), end='', flush=True)
    child.stdin.close()
    child.wait(timeout=10)
''');
      final assetStub = stub;
      var routingName = 'Stable routing';
      String routingDirective() =>
          'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode({
            'Name': routingName,
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
            'DirectSites': ['full:example.com'],
            'Geositeurl': 'https://fixture.invalid/geosite.dat',
            'UseChunkFiles': 'true',
          })))}';
      var content = profile;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.headers.set('Routing', routingDirective());
        request.response.write(content);
        await request.response.close();
      });
      try {
        Future<String> add(String name) async {
          final added = await backend.control.addSubscription(
            'http://127.0.0.1:${feed.port}/$name',
          );
          final id = added.snapshot.subscriptions.last.id;
          await backend.control.refreshSubscription(
            id,
            challenge: added.warning!.challenge,
          );
          return id;
        }

        final selectedSource = await add('selected');
        final otherSource = await add('other');
        final subscriptions = await backend.control.subscriptions();
        final node = subscriptions.subscriptions
            .firstWhere((s) => s.id == selectedSource)
            .nodes
            .single
            .id;
        await backend.control.selectNode(node);
        final preparedRoutes = catalogList(
          catalogMap(storedCatalog!['committed'])['profiles'],
        );
        final preparations = (await assetRequests.readAsLines()).length;
        stub = null;
        await backend.control.connect();
        final settings = await backend.control.tunnelSettings();
        await checkSocks(
          settings.socksPort,
          target.port,
          whileConnected: () async {
            stub = assetStub;
            await backend.control.refreshSubscription(selectedSource);
            routingName = 'Renamed routing';
            await backend.control.refreshSubscription(otherSource);
            await backend.control.refreshSubscription(selectedSource);
            expect((await assetRequests.readAsLines()).length, preparations);
            final refreshedRoutes = catalogList(
              catalogMap(storedCatalog!['committed'])['profiles'],
            );
            expect(refreshedRoutes.length, 2);
            for (final route in refreshedRoutes) {
              final previous = preparedRoutes.singleWhere(
                (old) => old['id'] == route['id'],
              );
              expect(route['assetRevision'], previous['assetRevision']);
              expect(route['nextGeoRefreshAt'], previous['nextGeoRefreshAt']);
              expect(route['geofileStatus'], 'ready');
            }
            content = jsonEncode({
              'remarks': 'Fixture',
              // Provider hosts still reach the core under routing DNS.
              'dns': {
                'hosts': {'dotless:private-secret.invalid': '192.0.2.1'},
              },
              'outbounds': [
                {
                  'tag': 'proxy',
                  'protocol': 'vless',
                  'settings': {
                    'vnext': [
                      {
                        'address': '127.0.0.1',
                        'port': Uri.parse(profile).port,
                        'users': [
                          {'id': userID, 'encryption': 'none'},
                        ],
                      },
                    ],
                  },
                },
              ],
            });
            await expectLater(
              backend.control.refreshSubscription(selectedSource),
              throwsA(
                isA<PlatformException>().having(
                  (e) => e.code,
                  'code',
                  'invalid_configuration',
                ),
              ),
            );
            expect(await backend.control.state(), 'connected');
            expect(
              (await backend.control.subscriptions()).selectedNodeId,
              node,
            );
          },
        );
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test(
    'subscription approval, provider routing transactions, stable selection and failed refresh',
    () async {
      final route = {
        'Name': 'Provider route',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'DirectSites': ['full:example.com'],
      };
      String directive(CatalogMap value) =>
          'happ://routing/onadd/${base64Encode(utf8.encode(jsonEncode(value)))}';
      var responseBody = '$profile\n${directive(route)}';
      var requests = 0;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        requests++;
        request.response.headers.set('Profile-Title', 'Fixture provider');
        request.response.headers.set(
          'Banner-Text',
          'base64:${base64Encode(utf8.encode('Free provider notice'))}',
        );
        // Unpadded base64url, which Happ-style panels also send.
        request.response.headers.set(
          'Announce',
          'base64:${base64Url.encode(utf8.encode('Провайдер ✓?>!')).replaceAll('=', '')}',
        );
        request.response.headers.set('Banner-Button-Text', 'Open account');
        request.response.headers.set(
          'Banner-Button-Url',
          'https://provider.example/banner?token=synthetic',
        );
        // A support page that routes by fragment opens as it is (D-9c).
        request.response.headers.set(
          'Support-Url',
          'https://provider.example/#/support',
        );
        request.response.headers.set('Banner-Bg-Color', '#102030');
        request.response.headers.set('Banner-Button-Color', 'red');
        request.response.headers.set(
          'Subscription-Userinfo',
          'upload=10; download=20; total=100',
        );
        request.response.write(responseBody);
        await request.response.close();
      });
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/synthetic-token',
        );
        expect(requests, 0);
        expect(added.warning, isNotNull);
        final id = added.snapshot.subscriptions.single.id;
        final refreshed = await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        expect(requests, 1);
        final group = refreshed.snapshot.subscriptions.single;
        expect(group.name, 'Fixture provider');
        final scheduledSource = catalogList(
          catalogMap(storedCatalog!['committed'])['subscriptions'],
        ).single;
        expect(
          (scheduledSource['nextRefreshAt']! as num) -
              group.lastSuccessfulFetch!,
          inInclusiveRange(4 * 3600 * .9, 4 * 3600 * 1.1),
        );
        await backend.control.updateTunnelSettings(
          (await backend.control.tunnelSettings()).copyWith(
            subscriptionAutoUpdateHours: 12,
          ),
        );
        expect(
          catalogMap(
            catalogMap(storedCatalog!['committed'])['settings'],
          )['subscriptionAutoUpdateHours'],
          12,
        );
        expect(group.metadata['download'], 20);
        expect(group.metadata['bannerText'], 'Free provider notice');
        expect(group.metadata['announcement'], 'Провайдер ✓?>!');
        expect(group.metadata['bannerBackground'], isNull);
        expect(group.metadata['bannerButtonColor'], isNull);
        expect(group.actions, contains('banner'));
        expect(group.metadata.toString(), isNot(contains('token=synthetic')));
        await backend.control.openProviderLink(id, 'banner');
        expect(openedURL, 'https://provider.example/banner?token=synthetic');
        await backend.control.openProviderLink(id, 'support');
        expect(openedURL, 'https://provider.example/#/support');
        final nodeID = group.nodes.single.id;
        await backend.control.selectNode(nodeID);
        await backend.control.connect();
        var routes = await backend.control.routingProfiles();
        final routeID = routes.profiles.single.id;
        expect(routes.profiles.single.source, 'subscription');
        expect(routes.assignments[id], routeID);
        routes = await backend.control.updateRoutingProfile(
          routeID,
          jsonEncode({
            ...route,
            'Name': 'Edited route',
            'BlockIp': ['127.0.0.1/32'],
          }),
        );
        expect(routes.profiles.single.edited, true);
        final ports = await backend.control.tunnelSettings();
        final beforeBlocked = targetRequests;
        await checkHTTPRejected(ports.httpPort, target.port);
        expect(targetRequests, beforeBlocked);
        await backend.control.setRoutingProfileEnabled(routeID, false);
        await checkSocks(ports.socksPort, target.port);
        await backend.control.setRoutingProfileEnabled(routeID, true);
        expect(
          (await backend.control.importRouting(
            'happ://routing/off',
          )).assignments,
          isEmpty,
        );
        await checkSocks(ports.socksPort, target.port);
        responseBody =
            '${profile.replaceFirst('#Fixture', '#Renamed')}\n${directive({...route, 'Name': 'Provider update'})}';
        await backend.control.refreshSubscription(id);
        routes = await backend.control.routingProfiles();
        // The user turned routing off; the provider's directive keeps it off.
        expect(routes.assignments[id], isNull);
        expect(routes.profiles.single.name, 'Edited route');
        routes = await backend.control.resetRoutingProfile(routeID);
        expect(routes.profiles.single.name, 'Provider update');
        expect(routes.profiles.single.edited, false);
        await checkSocks(ports.socksPort, target.port);
        final duplicated = await backend.control.duplicateRoutingProfile(
          routeID,
        );
        final copy = duplicated.profiles.singleWhere(
          (item) => item.id != routeID,
        );
        expect(copy.source, 'manual');
        expect(copy.name, 'Provider update copy');
        await backend.control.assignRoutingProfile(id, copy.id);
        final deleted = await backend.control.deleteRoutingProfile(copy.id);
        expect(deleted.assignments, isEmpty);
        await backend.control.assignRoutingProfile(id, routeID);
        expect((await backend.control.subscriptions()).selectedNodeId, nodeID);
        expect(await backend.control.state(), 'connected');
        responseBody = 'synthetic-invalid-secret';
        await expectLater(
          backend.control.refreshSubscription(id),
          throwsA(isA<PlatformException>()),
        );
        final retained =
            (await backend.control.subscriptions()).subscriptions.single;
        expect(retained.nodes.single.id, nodeID);
        expect(retained.nodes.single.name, 'Renamed');
        await checkSocks(
          (await backend.control.tunnelSettings()).socksPort,
          target.port,
        );
        await expectLater(
          backend.control.refreshSubscription(
            id,
            challenge: added.warning!.challenge,
          ),
          throwsA(isA<PlatformException>()),
        );
        expect(
          jsonEncode(catalogMap(storedCatalog!['committed'])['subscriptions']),
          isNot(contains('synthetic-invalid-secret')),
        );
      } finally {
        await feed.close(force: true);
      }
    },
  );

  test('Stop cancels the managed list downloads still to come', () async {
    await backend.dispose();
    backend = createBackend(refreshInterval: const Duration(milliseconds: 50));
    // Each download hangs, as an unreachable list does until its timeout.
    final fetches = File.fromUri(temporary.uri.resolve('managed-fetches'));
    await useStub('''
import json, sys, time
method = json.loads(sys.stdin.readline())['method']
with open(${jsonEncode(fetches.path)}, 'a') as log:
    log.write(method + '\\n')
if method == 'fetchSubscription':
    time.sleep(60)
print(json.dumps({'success': False, 'error': 'connection_failed'}), flush=True)
''');
    int count() => fetches.existsSync()
        ? fetches
              .readAsLinesSync()
              .where((line) => line == 'fetchSubscription')
              .length
        : 0;
    await backend.control.importRouting(
      jsonEncode({
        'Name': 'Managed route',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'ManagedSources': [
          for (final id in ['first', 'second'])
            {
              'id': id,
              'url': 'https://$id.invalid/list',
              'destination': 'proxy',
              'matchMode': 'exact',
            },
        ],
      }),
    );
    for (var i = 0; count() == 0; i++) {
      expect(i, lessThan(100), reason: 'no managed list download started');
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    final watch = Stopwatch()..start();
    expect(await backend.control.disconnect(), 'disconnected');
    expect(watch.elapsed, lessThan(const Duration(seconds: 10)));
    expect(count(), 1);
  });

  // Like a geofile refresh the user runs: the failure is recorded on the
  // profile, which keeps the list's last good copy, and reported to the caller.
  test(
    'a managed list refresh the user runs records and reports a failed download',
    () async {
      final fetches = File.fromUri(
        temporary.uri.resolve('managed-user-fetches'),
      );
      final broken = File.fromUri(temporary.uri.resolve('managed-broken'));
      await broken.writeAsString('');
      await useStub('''
import json, os, subprocess, sys
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'fetchSubscription':
    url = request['payload']['url']
    with open(${jsonEncode(fetches.path)}, 'a') as log:
        log.write(url + '\\n')
    if 'broken' in url and os.path.exists(${jsonEncode(broken.path)}):
        print(json.dumps({'success': False, 'error': 'fetch_failed'}), flush=True)
    else:
        host = url.split('/')[2]
        print(json.dumps({'success': True, 'data': {'body': host + '\\n'}}), flush=True)
else:
    child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    child.stdin.write(line)
    child.stdin.flush()
    print(child.stdout.readline(), end='', flush=True)
    child.stdin.close()
    child.wait(timeout=10)
''');
      final imported = await backend.control.importRouting(
        jsonEncode({
          'Name': 'Managed route',
          'RemoteDNSType': 'DoU',
          'RemoteDNSIP': '1.1.1.1',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '8.8.8.8',
          'ManagedSources': [
            for (final id in ['fresh', 'broken'])
              {
                'id': id,
                'url': 'https://$id.example/list',
                'destination': 'proxy',
                'matchMode': 'exact',
              },
          ],
        }),
      );
      final id = imported.profiles.single.id;
      List<String> fetched() =>
          fetches.existsSync() ? fetches.readAsLinesSync() : const [];
      CatalogMap stored() => catalogList(
        catalogMap(storedCatalog!['committed'])['profiles'],
      ).singleWhere((route) => route['id'] == id);
      await expectLater(
        backend.control.refreshManagedLists(id),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'fetch_failed',
          ),
        ),
      );
      expect(fetched().toSet(), {
        'https://fresh.example/list',
        'https://broken.example/list',
      });
      final failed = (await backend.control.routingProfiles()).profiles.single;
      expect(failed.managedErrorCode, 'fetch_failed');
      expect(failed.managedError, desktopError('fetch_failed').message);
      // The list that downloaded is in use; the failed one has no copy yet.
      expect(catalogMap(stored()['lists']).keys, ['fresh']);

      await broken.delete();
      final before = fetched().length;
      final refreshed = await backend.control.refreshManagedLists(id);
      expect(refreshed.profiles.single.managedError, isNull);
      expect(fetched().length, before + 2);
      expect(catalogMap(stored()['lists']).keys.toSet(), {'fresh', 'broken'});
      // One list alone downloads only that list.
      await backend.control.refreshManagedLists(id, sourceId: 'broken');
      expect(fetched().skip(before + 2), ['https://broken.example/list']);
    },
  );

  // A core that answers list downloads itself and logs, in order, the URL of
  // each download and each proxy start, with "listed" when the started
  // configuration has the site of the list named "listed". A URL with "broken"
  // fails, one with "hang" never answers, any other serves its host name.
  Future<File> useManagedListCore(String name) async {
    final log = File.fromUri(temporary.uri.resolve(name));
    await useStub('''
import json, os, subprocess, sys, threading, time
line = sys.stdin.readline()
request = json.loads(line)
method = request['method']
with open(${jsonEncode(log.path)}, 'a') as out:
    if method == 'fetchSubscription':
        out.write('fetch ' + request['payload']['url'] + '\\n')
    elif method == 'runXrayFromJson':
        out.write('run' + (' listed' if 'listed.example' in request['payload']['configJSON'] else '') + '\\n')
if method == 'fetchSubscription':
    url = request['payload']['url']
    if 'hang' in url:
        time.sleep(60)
    if 'approve' in url and os.path.exists(${jsonEncode(log.path)} + '.gate'):
        print(json.dumps({'success': True, 'data': {'warning': {'riskCodes': ['privateTarget']}}}), flush=True)
    elif 'broken' in url and not os.path.exists(${jsonEncode(log.path)} + '.fix'):
        print(json.dumps({'success': False, 'error': 'fetch_failed'}), flush=True)
    else:
        print(json.dumps({'success': True, 'data': {'body': url.split('/')[2] + '\\n'}}), flush=True)
    sys.exit()
child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
child.stdin.write(line.encode())
child.stdin.flush()
# The core answers on this stdout; a runtime lasts until the controller closes this pipe.
def forward_eof():
    sys.stdin.read()
    child.stdin.close()
threading.Thread(target=forward_eof, daemon=True).start()
sys.exit(child.wait())
''');
    return log;
  }

  // The selected server's routing profile, with these lists, none downloaded.
  Future<String> importManagedRoute(List<String> lists) async {
    final routeId = (await backend.control.importRouting(
      jsonEncode({
        'Name': 'Managed route',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
        'ManagedSources': [
          for (final id in lists)
            {
              'id': id,
              'url': 'https://$id.example/list',
              'destination': 'direct',
              'matchMode': 'exact',
            },
        ],
      }),
    )).profiles.single.id;
    final source = (await backend.control.subscriptions()).subscriptions.single;
    await backend.control.assignRoutingProfile(source.id, routeId);
    return routeId;
  }

  CatalogMap storedRoute(String id) => catalogList(
    catalogMap(storedCatalog!['committed'])['profiles'],
  ).singleWhere((route) => route['id'] == id);

  double nowSeconds() => DateTime.now().millisecondsSinceEpoch / 1000;

  // Without its download a list's rules are not in the configuration; Connect
  // downloads it before the core starts, so the first connection follows them.
  test('connect first downloads a routing list never downloaded', () async {
    await backend.dispose();
    // No scheduled refresh may download the list first.
    backend = createBackend(refreshInterval: const Duration(hours: 1));
    final log = await useManagedListCore('managed-connect');
    await prepare();
    final routeId = await importManagedRoute(['listed']);
    expect(
      log.existsSync() ? log.readAsLinesSync() : const <String>[],
      isEmpty,
      reason: 'nothing downloaded yet',
    );
    final reports = <String?>[];
    backend.control.setImportListener(reports.add);
    expect(await backend.control.connect(), 'connected');
    expect(log.readAsLinesSync(), [
      'fetch https://listed.example/list',
      'run listed',
    ]);
    expect(reports, isNot(contains('managed_list_missing')));
    final route = storedRoute(routeId);
    expect(catalogMap(route['lists']).keys, ['listed']);
    // The whole profile downloaded, so its next refresh is the daily one.
    expect(
      route['nextManagedRefreshAt']! as num,
      greaterThan(nowSeconds() + 3600),
    );
    await checkSocks(
      (await backend.control.tunnelSettings()).socksPort,
      target.port,
    );
  });

  // Connect waits for the lists at most its bound in total. One it could not
  // download fails no connection: the window hears once that its rules wait,
  // and the scheduled refresh takes the route at once, over the connection.
  test(
    'connect goes on without a routing list it cannot download in time',
    () async {
      await backend.dispose();
      backend = createBackend(
        refreshInterval: const Duration(hours: 1),
        managedListTimeout: const Duration(milliseconds: 500),
      );
      final log = await useManagedListCore('managed-connect-failed');
      await prepare();
      final routeId = await importManagedRoute(['broken', 'hang', 'later']);
      final reports = <String?>[];
      backend.control.setImportListener(reports.add);
      final watch = Stopwatch()..start();
      expect(await backend.control.connect(), 'connected');
      expect(watch.elapsed, lessThan(const Duration(seconds: 30)));
      // The failed download returned at once and the hanging one took the
      // rest of the bound, which left none for the last list.
      expect(log.readAsLinesSync(), [
        'fetch https://broken.example/list',
        'fetch https://hang.example/list',
        'run',
      ]);
      expect(reports.where((code) => code == 'managed_list_missing'), [
        'managed_list_missing',
      ]);
      final route = storedRoute(routeId);
      expect(catalogMap(route['lists'] ?? {}), isEmpty);
      expect(route['managedError'], 'fetch_failed');
      expect(
        route['nextManagedRefreshAt']! as num,
        lessThanOrEqualTo(nowSeconds()),
      );
      await checkSocks(
        (await backend.control.tunnelSettings()).socksPort,
        target.port,
      );
    },
  );

  test(
    'connect skips approval-required managed list without resetting backoff',
    () async {
      await backend.dispose();
      backend = createBackend(refreshInterval: const Duration(hours: 1));
      final log = await useManagedListCore('managed-connect-approval');
      final gate = File('${log.path}.gate')..createSync();
      await prepare();
      final routeId = await importManagedRoute(['approve']);
      expect(await backend.control.connect(), 'connected');
      expect(log.readAsLinesSync(), [
        'fetch https://approve.example/list',
        'run',
      ]);
      final first = storedRoute(routeId);
      expect(first['managedError'], 'approval_required');
      final backoff = first['nextManagedRefreshAt']! as num;
      expect(backoff, greaterThan(nowSeconds() + 30));

      expect(await backend.control.disconnect(), 'disconnected');
      expect(await backend.control.connect(), 'connected');
      expect(log.readAsLinesSync(), [
        'fetch https://approve.example/list',
        'run',
        'run',
      ]);
      expect(storedRoute(routeId)['nextManagedRefreshAt'], backoff);

      await gate.delete();
      final refreshed = await backend.control.refreshManagedLists(routeId);
      expect(refreshed.profiles.single.managedError, isNull);
      expect(catalogMap(storedRoute(routeId)['lists']).keys, ['approve']);
    },
  );

  test('connect skips approval-required sibling after fetch_failed without resetting backoff', () async {
    await backend.dispose();
    backend = createBackend(refreshInterval: const Duration(hours: 1));
    final log = await useManagedListCore('managed-connect-mixed-approval');
    File('${log.path}.gate').createSync();
    await prepare();
    final routeId = await importManagedRoute(['broken', 'approve']);
    final expected = ['fetch https://broken.example/list', 'fetch https://approve.example/list', 'run'];
    expect(await backend.control.connect(), 'connected');
    expect(log.readAsLinesSync(), expected);
    final backoff = storedRoute(routeId)['nextManagedRefreshAt']! as num;
    expect(storedRoute(routeId)['managedError'], 'fetch_failed');
    expect(storedRoute(routeId)['managedApprovalRequired'], ['https://approve.example/list']);
    expect(backoff, greaterThan(nowSeconds() + 30));
    expect(await backend.control.disconnect(), 'disconnected');
    expect(await backend.control.connect(), 'connected');
    expect(log.readAsLinesSync(), expected..addAll(['fetch https://broken.example/list', 'run']));
    final secondBackoff = storedRoute(routeId)['nextManagedRefreshAt']! as num;
    expect(secondBackoff, backoff);
    File('${log.path}.fix').createSync();
    expect(await backend.control.disconnect(), 'disconnected');
    expect(await backend.control.connect(), 'connected');
    expect(log.readAsLinesSync(), expected..addAll(['fetch https://broken.example/list', 'run']));
    expect(catalogMap(storedRoute(routeId)['lists']).keys, ['broken']);
    expect(storedRoute(routeId)['nextManagedRefreshAt'], backoff);
  });

  test(
    'changed geofile URL refreshes on rule edit or other-file refresh',
    () async {
      final calls = File.fromUri(temporary.uri.resolve('geo-url-calls'));
      final offline = File.fromUri(temporary.uri.resolve('geo-url-offline'));
      await useStub('''
import json, os, subprocess, sys, uuid
line = sys.stdin.readline()
request = json.loads(line)
if request['method'] == 'prepareRoutingAssets':
    p = request['payload']
    with open(${jsonEncode(calls.path)}, 'a') as out:
        out.write(json.dumps({'refresh': p['refresh'], 'file': p['file'], 'files': p['files']}) + '\\n')
    if os.path.exists(${jsonEncode(offline.path)}):
        print(json.dumps({'success': False, 'error': 'fetch_failed'}), flush=True)
        sys.exit()
    rev = uuid.uuid4().hex + uuid.uuid4().hex
    geos = [{'name': k, 'source': v, 'bytes': 10, 'originalBytes': 10, 'originalSha256': '0'*64, 'updatedAt': 1.0} for k, v in sorted(p['files'].items())]
    print(json.dumps({'success': True, 'data': {'assetRevision': rev, 'geofileStatus': 'ready', 'reductionStatus': 'ready', 'geofiles': geos, 'skippedGeodata': []}}), flush=True)
    sys.exit()
elif request['method'] == 'retireRoutingAssets':
    print(json.dumps({'success': True, 'data': {}}), flush=True)
    sys.exit()
child = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
child.stdin.write(line); child.stdin.flush()
print(child.stdout.readline(), end='', flush=True)
child.stdin.close(); child.wait(timeout=10)
''');
      await prepare();
      String routeJson(String geoip, List<String> sites) => jsonEncode({
        'Name': 'Geo URL refresh', 'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU', 'DomesticDNSIP': '8.8.8.8', 'DirectSites': sites,
        'Geoipurl': geoip, 'Geositeurl': 'https://fixture.invalid/site.dat',
      });
      final id = (await backend.control.importRouting(
        routeJson('https://fixture.invalid/ip-a.dat', ['geosite:a']),
      )).profiles.single.id;
      CatalogMap lastCall() => catalogMap(jsonDecode(calls.readAsLinesSync().last));

      await offline.create();
      await backend.control.updateRoutingProfile(id, routeJson('https://fixture.invalid/ip-b.dat', ['geosite:a']));
      await offline.delete();
      final beforePlain = calls.readAsLinesSync().length;
      await backend.control.updateRoutingProfile(id, routeJson('https://fixture.invalid/ip-b.dat', ['geosite:a', 'full:plain.example']));
      expect(calls.readAsLinesSync().length, beforePlain + 1);
      expect(lastCall()['refresh'], isTrue);
      expect(lastCall()['file'], 'geoip');
      expect(catalogList(storedRoute(id)['geofiles']).firstWhere((e) => e['name'] == 'geoip')['source'], 'https://fixture.invalid/ip-b.dat');

      await offline.create();
      await backend.control.updateRoutingProfile(id, routeJson('https://fixture.invalid/ip-c.dat', ['geosite:a', 'full:plain.example']));
      await offline.delete();
      await backend.control.refreshRoutingGeofiles(id, file: 'geosite');
      expect(lastCall()['refresh'], isTrue);
      expect(lastCall()['file'], '');
      expect(
        catalogList(storedRoute(id)['geofiles']).firstWhere((e) => e['name'] == 'geoip')['source'],
        'https://fixture.invalid/ip-c.dat',
      );
    },
  );

  test('Stop during the list download before a connect cancels it', () async {
    await backend.dispose();
    backend = createBackend(
      refreshInterval: const Duration(hours: 1),
      managedListTimeout: const Duration(seconds: 30),
    );
    final log = await useManagedListCore('managed-connect-stop');
    await prepare();
    await importManagedRoute(['hang']);
    final cancelled = expectLater(
      backend.control.connect(),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'cancelled',
        ),
      ),
    );
    for (var i = 0; !log.existsSync() || log.readAsLinesSync().isEmpty; i++) {
      expect(i, lessThan(100), reason: 'the list download did not start');
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    final watch = Stopwatch()..start();
    expect(await backend.control.disconnect(), 'disconnected');
    await cancelled;
    expect(watch.elapsed, lessThan(const Duration(seconds: 10)));
    expect(await backend.control.state(), 'disconnected');
    expect(log.readAsLinesSync(), ['fetch https://hang.example/list']);
  });

  test(
    'a failed scheduled refresh retries on the subscription schedule',
    () async {
      var now = DateTime.now();
      await backend.dispose();
      backend = createBackend(
        clock: () => now,
        refreshInterval: const Duration(milliseconds: 50),
      );
      var failing = false;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        if (failing) {
          request.response.statusCode = HttpStatus.internalServerError;
        } else {
          request.response.write(profile);
        }
        await request.response.close();
      });
      final failures = StreamController<void>.broadcast();
      backend.control.setImportListener((message) {
        if (message == 'scheduled_refresh_failed') failures.add(null);
      });
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = added.snapshot.subscriptions.single.id;
        await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        failing = true;
        CatalogMap source() => catalogList(
          catalogMap(storedCatalog!['committed'])['subscriptions'],
        ).single;
        // Pass the regular interval, then each retry the catalog schedules.
        var failed = 0;
        for (final (wait, retry) in [(5 * 3600, 60), (61, 300), (301, 1800)]) {
          final attempt = failures.stream.first;
          now = now.add(Duration(seconds: wait));
          await attempt.timeout(
            const Duration(seconds: 10),
            onTimeout: () => fail('No scheduled refresh ${wait}s later'),
          );
          expect(source()['failures'], ++failed);
          expect(
            source()['nextRefreshAt'],
            now.millisecondsSinceEpoch / 1000 + retry,
          );
        }
      } finally {
        backend.control.setImportListener(null);
        await failures.close();
        await feed.close(force: true);
      }
    },
  );

  // A captive portal or a redirect to a private address once must not stop a
  // subscription's refreshes for good, nor fill the window with notices.
  test(
    'a scheduled refresh that meets a risky answer retries in two hours and says so once',
    () async {
      var now = DateTime.now();
      await backend.dispose();
      backend = createBackend(
        clock: () => now,
        refreshInterval: const Duration(milliseconds: 50),
      );
      var requests = 0;
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        requests++;
        request.response.write(profile);
        await request.response.close();
      });
      final notices = <String?>[];
      final changes = StreamController<String?>.broadcast();
      backend.control.setImportListener((message) {
        notices.add(message);
        changes.add(message);
      });
      CatalogMap source() => catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single;
      double at() => now.millisecondsSinceEpoch / 1000;
      int reviews() =>
          notices.where((n) => n == 'scheduled_refresh_needs_review').length;
      try {
        // A loopback feed over plain HTTP needs the user's approval.
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = added.snapshot.subscriptions.single.id;
        expect(added.warning, isNotNull);
        expect(source()['status'], 'needsApproval');
        expect(source()['nextRefreshAt'], at() + 7200);
        for (var retry = 1; retry <= 3; retry++) {
          final retried = changes.stream
              .firstWhere((_) => source()['nextRefreshAt'] == at() + 7200)
              .timeout(
                const Duration(seconds: 10),
                onTimeout: () => fail('No scheduled retry $retry'),
              );
          now = now.add(const Duration(seconds: 7200));
          await retried;
          expect(source()['status'], 'needsApproval');
          expect(source()['nodes'], isEmpty);
          // The approval check comes before the download; nothing was fetched.
          expect(requests, 0);
          // The notice follows the change; it may have come already.
          if (retry == 1 && reviews() == 0) {
            await changes.stream
                .firstWhere((n) => n == 'scheduled_refresh_needs_review')
                .timeout(
                  const Duration(seconds: 10),
                  onTimeout: () => fail('The first retry said nothing'),
                );
          }
        }
        expect(
          reviews(),
          1,
          reason: 'One notice until the subscription updates',
        );
        // The user's review still approves and applies it.
        final review = await backend.control.refreshSubscription(id);
        final approved = await backend.control.refreshSubscription(
          id,
          challenge: review.warning!.challenge,
        );
        expect(approved.warning, isNull);
        expect(source()['status'], 'ready');
        expect(requests, greaterThan(0));
      } finally {
        backend.control.setImportListener(null);
        await changes.close();
        await feed.close(force: true);
      }
    },
  );

  // Reset device ID is what the user does about a device limit: the next
  // scheduled refresh sends the new ID instead of waiting for an interval.
  test(
    'a device limit waits one interval, and a device ID reset refreshes at the next tick',
    () async {
      var now = DateTime.now();
      await backend.dispose();
      backend = createBackend(
        clock: () => now,
        refreshInterval: const Duration(milliseconds: 50),
      );
      String? limited;
      final sent = <String?>[];
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        final device = request.headers.value('x-hwid');
        sent.add(device);
        if (device == limited) {
          request.response
            ..statusCode = HttpStatus.forbidden
            ..headers.set('X-Hwid-Limit', 'true');
        } else {
          request.response.write(profile);
        }
        await request.response.close();
      });
      final changes = StreamController<void>.broadcast();
      backend.control.setImportListener((_) => changes.add(null));
      CatalogMap source() => catalogList(
        catalogMap(storedCatalog!['committed'])['subscriptions'],
      ).single;
      double at() => now.millisecondsSinceEpoch / 1000;
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = added.snapshot.subscriptions.single.id;
        await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        );
        limited = await backend.control.subscriptionDeviceID(id);
        await expectLater(
          backend.control.refreshSubscription(id),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'hwid_limit',
            ),
          ),
        );
        expect(source()['refreshError'], 'hwid_limit');
        expect(source()['nextRefreshAt'], at() + 4 * 3600);
        final before = sent.length;
        final refreshed = changes.stream
            .firstWhere((_) => source()['status'] == 'ready')
            .timeout(
              const Duration(seconds: 10),
              onTimeout: () => fail('No scheduled refresh after the reset'),
            );
        await backend.control.resetSubscriptionDeviceID(id);
        await refreshed;
        final reset = await backend.control.subscriptionDeviceID(id);
        expect(reset, isNot(limited));
        expect(sent.skip(before), allOf(isNotEmpty, everyElement(reset)));
        expect(source()['refreshError'], isNull);
      } finally {
        backend.control.setImportListener(null);
        await changes.close();
        await feed.close(force: true);
      }
    },
  );

  test('a refresh the user runs ends the scheduled refresh backoff', () async {
    var now = DateTime.now();
    await backend.dispose();
    backend = createBackend(
      clock: () => now,
      refreshInterval: const Duration(milliseconds: 50),
    );
    var failing = false;
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      if (failing) {
        request.response.statusCode = HttpStatus.internalServerError;
      } else {
        request.response.write(profile);
      }
      await request.response.close();
    });
    final failures = StreamController<void>.broadcast();
    backend.control.setImportListener((message) {
      if (message == 'scheduled_refresh_failed') failures.add(null);
    });
    Future<void> scheduled(int wait) async {
      final attempt = failures.stream.first;
      now = now.add(Duration(seconds: wait));
      await attempt.timeout(
        const Duration(seconds: 10),
        onTimeout: () => fail('No scheduled refresh ${wait}s later'),
      );
    }

    try {
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final id = added.snapshot.subscriptions.single.id;
      await backend.control.refreshSubscription(
        id,
        challenge: added.warning!.challenge,
      );
      failing = true;
      await scheduled(5 * 3600);
      failing = false;
      await backend.control.refreshSubscription(id);
      failing = true;
      await scheduled(5 * 3600);
      // The catalog counts one failure since the user's refresh, so it retries in 60 s.
      await scheduled(61);
    } finally {
      backend.control.setImportListener(null);
      await failures.close();
      await feed.close(force: true);
    }
  });

  test(
    'a refresh that drops the selected server says so once, manual or scheduled',
    () async {
      var now = DateTime.now();
      await backend.dispose();
      backend = createBackend(
        clock: () => now,
        refreshInterval: const Duration(milliseconds: 50),
      );
      String server(int n) => profile
          .replaceFirst(userID, '00000000-0000-4000-8000-00000000000$n')
          .replaceFirst('#Fixture', '#Server$n');
      var servers = [server(1), server(2), server(3)];
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      feed.listen((request) async {
        request.response.write(servers.join('\n'));
        await request.response.close();
      });
      final notices = <String>[];
      final replaced = StreamController<void>.broadcast();
      backend.control.setImportListener((message) {
        if (message == null) return;
        notices.add(message);
        if (message == 'selected_server_replaced') replaced.add(null);
      });
      try {
        final added = await backend.control.addSubscription(
          'http://127.0.0.1:${feed.port}/feed',
        );
        final id = added.snapshot.subscriptions.single.id;
        final first = (await backend.control.refreshSubscription(
          id,
          challenge: added.warning!.challenge,
        )).snapshot.subscriptions.single.nodes;
        expect(first.map((node) => node.name), [
          'Server1',
          'Server2',
          'Server3',
        ]);
        await backend.control.selectNode(first[0].id);
        // A refresh that keeps the selected server says nothing.
        await backend.control.refreshSubscription(id);
        expect(notices, isEmpty);
        servers = [server(2), server(3)];
        final refreshed = await backend.control.refreshSubscription(id);
        expect(refreshed.snapshot.selectedNodeId, first[1].id);
        expect(notices, ['selected_server_replaced']);
        // The scheduled refresh goes the same way.
        servers = [server(3)];
        final scheduled = replaced.stream.first;
        now = now.add(const Duration(seconds: 5 * 3600));
        await scheduled.timeout(
          const Duration(seconds: 10),
          onTimeout: () => fail('No scheduled refresh replaced the server'),
        );
        expect(
          (await backend.control.subscriptions()).selectedNodeId,
          first[2].id,
        );
        expect(notices, List.filled(2, 'selected_server_replaced'));
      } finally {
        backend.control.setImportListener(null);
        await replaced.close();
        await feed.close(force: true);
      }
    },
  );

  test('a save waits for a scheduled refresh instead of failing busy', () async {
    var now = DateTime.now();
    await backend.dispose();
    backend = createBackend(
      clock: () => now,
      refreshInterval: const Duration(milliseconds: 50),
    );
    var hold = false;
    final requested = Completer<void>(), release = Completer<void>();
    final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    feed.listen((request) async {
      if (hold) {
        if (!requested.isCompleted) requested.complete();
        await release.future;
      }
      request.response.write(profile);
      await request.response.close();
    });
    try {
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      await backend.control.refreshSubscription(
        added.snapshot.subscriptions.single.id,
        challenge: added.warning!.challenge,
      );
      hold = true;
      now = now.add(const Duration(seconds: 5 * 3600));
      await requested.future.timeout(
        const Duration(seconds: 10),
        onTimeout: () => fail('No scheduled refresh started'),
      );
      // The user never started this refresh, so it must not reject their Save.
      final appDir = Platform.isLinux
          ? '/opt/discord/'
          : r'C:\Users\Friend\AppData\Local\Discord\';
      final saving = backend.control.updateTunnelSettings(
        (await backend.control.tunnelSettings()).copyWith(
          perAppProcesses: [appDir],
        ),
      );
      release.complete();
      expect((await saving).perAppProcesses, [appDir]);
    } finally {
      if (!release.isCompleted) release.complete();
      await feed.close(force: true);
    }
  });

  test('routing explain runs all five operations through real elarni-domain before catalog init', () async {
    List<int> varint(int v) {
      final out = <int>[];
      while (v >= 0x80) { out.add(v & 0x7f | 0x80); v >>= 7; }
      return out..add(v);
    }
    List<int> bytes(int f, List<int> d) => [...varint(f << 3 | 2), ...varint(d.length), ...d];
    List<int> numField(int f, int v) => [...varint(f << 3), ...varint(v)];
    final sitesFile = File('${temporary.path}/explain-geosite.original.dat');
    final networksFile = File('${temporary.path}/explain-geoip.original.dat');
    await sitesFile.writeAsBytes(bytes(1, [
      ...bytes(1, utf8.encode('YOUTUBE')),
      ...bytes(2, [...numField(1, 3), ...bytes(2, utf8.encode('yt.be'))]),
      ...bytes(2, [...numField(1, 2), ...bytes(2, utf8.encode('youtube.ru'))]),
      ...bytes(2, [...numField(1, 2), ...bytes(2, utf8.encode('youtube.com'))]),
    ]));
    await networksFile.writeAsBytes(bytes(1, [
      ...bytes(1, utf8.encode('DIRECT')),
      ...bytes(2, [...bytes(1, InternetAddress('77.88.0.0').rawAddress), ...numField(2, 18)]),
    ]));

    final fresh = DesktopProxy(
      corePath: corePath, domainPath: domainPath,
      catalogIO: (method, _) => throw StateError('explain must not load catalog: $method'),
      startProcess: (path) => throw StateError('explain must not spawn core: $path'),
    );
    addTearDown(fresh.dispose);

    final files = GeoFilePaths(sites: sitesFile.path, networks: networksFile.path);
    final routingProfile = jsonEncode({
      'Name': 'Explain E2E', 'RouteOrder': 'block-direct-proxy',
      'DirectSites': ['domain:ru', 'lkfl2.nalog.ru'], 'DirectIp': ['geoip:direct'],
      'ProxySites': ['geosite:youtube'], 'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1',
      'DomesticDNSType': 'DoU', 'DomesticDNSIP': '8.8.8.8',
    });

    final overview = await fresh.control.routingOverview(profile: routingProfile, files: files);
    expect(overview.groups.map((g) => g.action), [RuleAction.direct, RuleAction.proxy]);
    expect(overview.groups[0].rules[1].plain, isTrue);
    expect(overview.groups[1].rules.single.list!.count, 3);
    expect(overview.overlap(RuleAction.proxy, 'geosite:youtube')?.taken, 1);

    final checked = await fresh.control.routingCheck(
      profile: routingProfile, files: files, target: 'youtube.ru',
      routes: const NetworkRoutes(included: ['0.0.0.0/0', '::/0'], excluded: ['192.168.0.0/16']),
    );
    expect(checked.target, const CheckTarget.name('youtube.ru'));
    expect(checked.hit, (action: RuleAction.direct, rule: 'domain:ru'));
    expect(checked.alsoMatch, [(action: RuleAction.proxy, rule: 'geosite:youtube')]);

    final lists = await fresh.control.routingLists(files);
    expect(lists.sites!.single.rule, 'geosite:youtube');
    expect(lists.networks!.single.rule, 'geoip:direct');

    final entries = await fresh.control.routingEntries(files, 'geosite:youtube', limit: 2);
    expect(entries!.count, 3);
    expect(entries.examples, ['yt.be', 'youtube.ru']);
    expect(await fresh.control.routingEntries(files, 'domain:ru'), isNull);

    expect(
      await fresh.control.routingDescribe('ext-ip:custom.dat:ru', files),
      const RuleMeaning(form: RuleMeaningForm.extFile, file: 'custom.dat', kind: ListKind.networks),
    );

    final routePlan = await fresh.control.routePlan(
      platform: 'windows',
      includedRoutes: const ['10.1.2.3/8'],
      excludedRoutes: const ['10.1.2.3/16'],
    );
    expect(routePlan.ok, isTrue);
    expect(routePlan.canonicalIncluded, const ['10.0.0.0/8']);
    expect(routePlan.canonicalExcluded, const ['10.1.0.0/16']);
    expect(routePlan.preview!.included, const ['10.0.0.0/8', '198.18.0.0/15', '198.51.100.252/30']);

    Matcher codeIs(String code) => throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));
    await expectLater(fresh.control.routingOverview(profile: '{bad'), codeIs('invalid_routing'));
    await expectLater(fresh.control.routingCheck(profile: '{bad', target: 'example.com'), codeIs('invalid_routing'));
    await expectLater(fresh.request('routingEntries', {'rule': 'domain:ru'}), codeIs('not_a_list_rule'));
    await expectLater(fresh.request('routingOverview', {'unknownField': 1}), codeIs('native_unavailable'));
    await expectLater(fresh.request('routePlan', {'unknownField': 1}), codeIs('native_unavailable'));

    final missingLib = DesktopProxy(
      corePath: corePath, domainPath: '${temporary.path}/missing-elarni-domain',
      catalogIO: (method, _) => throw StateError('catalogIO must not run: $method'),
    );
    addTearDown(missingLib.dispose);
    await expectLater(missingLib.control.routingLists(), codeIs('native_unavailable'));
  });

  test('long-lived proxy policy IPC switches live manual group without core restart and survives helper crash', () async {
    final port = Uri.parse(profile).port;
    Future<ServerSocket> startTcpRelay() async {
      final relay = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      unawaited(
        relay.forEach((client) async {
          try {
            final upstreamSocket = await Socket.connect(
              InternetAddress.loopbackIPv4,
              port,
            );
            client.listen(
              upstreamSocket.add,
              onDone: upstreamSocket.close,
              onError: (Object _) => upstreamSocket.destroy(),
            );
            upstreamSocket.listen(
              client.add,
              onDone: client.close,
              onError: (Object _) => client.destroy(),
            );
          } on Object {
            client.destroy();
          }
        }).catchError((Object _) {}),
      );
      return relay;
    }

    final relayA = await startTcpRelay();
    final relayB = await startTcpRelay();
    addTearDown(() async {
      await relayA.close();
      await relayB.close();
    });

    final sub = (await backend.control.importClientProfiles(
      content:
          'vless://$userID@127.0.0.1:$port?encryption=none&security=none&type=tcp#Primary\n'
          'vless://$userID@127.0.0.1:${relayA.port}?encryption=none&security=none&type=tcp#MemberA\n'
          'vless://$userID@127.0.0.1:${relayB.port}?encryption=none&security=none&type=tcp#MemberB',
    )).snapshot.subscriptions.single;
    expect(sub.nodes, hasLength(3));
    final primaryId = sub.nodes[0].id;
    final memAId = sub.nodes[1].id;
    final memBId = sub.nodes[2].id;
    await backend.control.selectNode(primaryId);

    final createdGroup = await backend.request('createPolicyGroup', {
      'name': 'Live Group',
      'strategy': 'select',
      'members': [
        {'id': 'mA', 'server': {'subscriptionId': sub.id, 'nodeId': memAId}},
        {'id': 'mB', 'server': {'subscriptionId': sub.id, 'nodeId': memBId}},
      ],
      'selectedMemberId': 'mA',
    });
    final groupId = catalogMap(createdGroup['group'])['id']! as String;
    final routes = await backend.control.importRouting(
      jsonEncode({
        'Name': 'Live Policy',
        'RouteOrder': 'block-direct-proxy',
        'RemoteDNSType': 'DoU',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
      }),
    );
    final routeId = routes.profiles.single.id;
    await backend.request('updateRoutingPolicy', {
      'id': routeId,
      'policy': {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'direct'},
          {'kind': 'builtin', 'action': 'proxy'},
          {
            'kind': 'custom',
            'id': 'rule-live',
            'domains': ['full:policy.example'],
            'target': {'kind': 'group', 'groupId': groupId},
          },
        ],
      },
    });
    await backend.control.assignRoutingProfile(sub.id, routeId);

    coreMethods = <String>[];
    await backend.control.connect();
    final liveCore = lastProcess!;
    final runCountAfterConnect = coreMethods!.where((m) => m == 'runXrayFromJson').length;
    expect(runCountAfterConnect, 1);

    final initialSnap = await backend.request('readPolicyGroups');
    expect(initialSnap['active'], isTrue);
    expect('$initialSnap', isNot(contains('elarni-policy-')));
    expect(catalogList(initialSnap['groups']).single['activeMemberId'], 'mA');

    // Live manual selection uses IPC without relaunching elarni-core.
    await backend.request('selectPolicyMember', {'id': groupId, 'memberId': 'mB'});
    expect(coreMethods!.where((m) => m == 'runXrayFromJson').length, runCountAfterConnect);
    expect(coreMethods, contains('selectPolicyMember'));
    final switchedSnap = await backend.request('readPolicyGroups');
    expect(catalogList(switchedSnap['groups']).single['activeMemberId'], 'mB');

    // External probe goes through live session reserveProbeStart/releaseProbeStart.
    final ping = await backend.request('pingNode', {
      'nodeId': memBId,
      'protocol': 'proxy',
      'url': 'http://127.0.0.1:${target.port}/fixture',
      'method': 'GET',
      'mode': 'default',
      'expectedStatus': 200,
      'expectedBody': body,
      'timeout': 5,
    });
    expect(ping['status'], 'success');
    expect(coreMethods, contains('reserveProbeStart'));
    expect(coreMethods, contains('releaseProbeStart'));

    // Killing the live helper transitions cleanly to failed and clears live policy session.
    liveCore.kill();
    await Future<void>.delayed(const Duration(milliseconds: 300));
    expect((await backend.request('state'))['state'], 'failed');
    expect((await backend.request('readPolicyGroups'))['active'], isFalse);

    // Reconnect restores the saved member B choice on the fresh session.
    await backend.control.connect();
    final restoredSnap = await backend.request('readPolicyGroups');
    expect(restoredSnap['active'], isTrue);
    expect(catalogList(restoredSnap['groups']).single['activeMemberId'], 'mB');
  });

  test('PR 36 release checkpoints reject fixed-only group surfaces, keep old helpers closed, and qualify v1/v2 rollback', () async {
    final port = Uri.parse(profile).port;
    var relayBHits = 0;
    final relayB = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(relayB.close);
    unawaited(
      relayB.forEach((client) async {
        relayBHits++;
        try {
          final upstream = await Socket.connect(InternetAddress.loopbackIPv4, port);
          client.listen(upstream.add, onDone: upstream.close, onError: (Object _) => upstream.destroy());
          upstream.listen(client.add, onDone: client.close, onError: (Object _) => client.destroy());
        } on Object {
          client.destroy();
        }
      }).catchError((Object _) {}),
    );
    final subA =
        'vless://$userID@127.0.0.1:$port?encryption=none&security=none&type=tcp#ExitA\n'
        'vless://$userID@127.0.0.1:${relayB.port}?encryption=none&security=none&type=tcp#ExitB';
    const clashAutoYaml = '''
proxies:
  - name: NodeA
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: NodeB
    type: socks5
    server: 127.0.0.1
    port: 1081
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [NodeA, NodeB]
    interval: 300
rules:
  - MATCH,Auto
''';
    final rawAutoJson = jsonEncode({
      'outbounds': [
        {
          'tag': 'a',
          'protocol': 'socks',
          'settings': {
            'servers': [
              {'address': '127.0.0.1', 'port': 1080},
            ],
          },
        },
        {
          'tag': 'b',
          'protocol': 'socks',
          'settings': {
            'servers': [
              {'address': '127.0.0.1', 'port': 1081},
            ],
          },
        },
        {'tag': 'AutoRaw', 'protocol': 'blackhole', 'settings': <String, Object?>{}},
      ],
      'elarniGroups': [
        {
          'name': 'AutoRaw',
          'type': 'fallback',
          'options': ['a', 'b'],
          'intervalSeconds': 300,
        },
      ],
    });
    final routeJson = jsonEncode({
      'Name': 'QualRoute',
      'RouteOrder': 'block-direct-proxy',
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '192.0.2.53',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '198.51.100.53',
    });

    // Seed a group-bearing encrypted v2 backup using a groups-capable proxy.
    final groupsSeeder = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.groups);
    addTearDown(groupsSeeder.dispose);
    final seedSub = (await groupsSeeder.control.importClientProfiles(content: subA)).snapshot.subscriptions.single;
    final seedA = seedSub.nodes[0].id;
    final seedB = seedSub.nodes[1].id;
    await groupsSeeder.control.selectNode(seedA);
    final seedGroup = await groupsSeeder.request('createPolicyGroup', {
      'name': 'QualGroup',
      'strategy': 'select',
      'members': [
        {'id': 'mA', 'server': {'subscriptionId': seedSub.id, 'nodeId': seedA}},
        {'id': 'mB', 'server': {'subscriptionId': seedSub.id, 'nodeId': seedB}},
      ],
      'selectedMemberId': 'mA',
    });
    final seedGroupId = catalogMap(seedGroup['group'])['id']! as String;
    final seedRouteId = (await groupsSeeder.control.importRouting(routeJson)).profiles.single.id;
    await groupsSeeder.request('updateRoutingPolicy', {
      'id': seedRouteId,
      'policy': {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'direct'},
          {'kind': 'builtin', 'action': 'proxy'},
          {
            'kind': 'custom',
            'id': 'r-grp',
            'domains': ['full:group.example'],
            'target': {'kind': 'group', 'groupId': seedGroupId},
          },
        ],
      },
    });
    await groupsSeeder.control.assignRoutingProfile(seedSub.id, seedRouteId);
    const backupPw = 'qual-backup-password-123';
    await groupsSeeder.request('exportCatalogBackup', {'password': backupPw});
    final groupBackupText = savedBackup!;

    // Reset isolated storage and exercise FIXED-ONLY checkpoint.
    storedCatalog = null;
    storageRevision = 0;
    final fixedProxy = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.fixed);
    addTearDown(fixedProxy.dispose);
    final fixedCaps = await fixedProxy.request('policyCapabilities');
    expect(fixedCaps['releaseCheckpoint'], 'fixed');
    expect(fixedCaps['fixedTargetsEnabled'], isTrue);
    expect(fixedCaps['policyGroupsEnabled'], isFalse);
    expect(fixedCaps['selection'], 0);
    expect(fixedCaps['clashGroupImport'], 0);

    // Import stays v1 until first fixed-policy save.
    final fixedSub = (await fixedProxy.control.importClientProfiles(content: subA)).snapshot.subscriptions.single;
    expect(catalogMap(catalogMap(storedCatalog)['committed'])['version'], 1);
    final fixedRouteId = (await fixedProxy.control.importRouting(routeJson)).profiles.single.id;
    await fixedProxy.control.selectNode(fixedSub.nodes[0].id);

    // Fixed-target rule succeeds and lazily upgrades catalog to v2.
    await fixedProxy.request('updateRoutingPolicy', {
      'id': fixedRouteId,
      'policy': {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'direct'},
          {'kind': 'builtin', 'action': 'proxy'},
          {
            'kind': 'custom',
            'id': 'r-fixed',
            'domains': ['full:fixed.example'],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': fixedSub.id, 'nodeId': fixedSub.nodes[1].id},
            },
          },
        ],
      },
    });
    await fixedProxy.control.assignRoutingProfile(fixedSub.id, fixedRouteId);
    final revBeforeRefusals = storageRevision;
    final committedBeforeRefusals = jsonEncode(catalogMap(storedCatalog)['committed']);

    // Fixed-only rejects group creation, live selection, checkPolicyGroup, group rule,
    // combined createRoutingProfile/updateRoutingProfile with group policy, automatic YAML,
    // raw group JSON, and group backup without mutating catalog.
    Matcher unsupported(String code) => throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));
    final deniedGroupPolicy = {
      'version': 1,
      'rules': [
        {'kind': 'builtin', 'action': 'block'},
        {'kind': 'builtin', 'action': 'direct'},
        {'kind': 'builtin', 'action': 'proxy'},
        {
          'kind': 'custom',
          'id': 'r-g',
          'domains': ['full:g.example'],
          'target': {'kind': 'group', 'groupId': 'g1'},
        },
      ],
    };
    await expectLater(
      fixedProxy.request('createPolicyGroup', {
        'name': 'Denied',
        'strategy': 'select',
        'members': [
          {'id': 'm1', 'server': {'subscriptionId': fixedSub.id, 'nodeId': fixedSub.nodes[0].id}},
        ],
      }),
      unsupported('policy_runtime_unsupported'),
    );
    await expectLater(
      fixedProxy.request('selectPolicyMember', {'id': 'g1', 'memberId': 'm1'}),
      unsupported('policy_runtime_unsupported'),
    );
    await expectLater(
      fixedProxy.request('checkPolicyGroup', {'id': 'g1'}),
      unsupported('policy_runtime_unsupported'),
    );
    await expectLater(
      fixedProxy.request('updateRoutingPolicy', {
        'id': fixedRouteId,
        'policy': deniedGroupPolicy,
      }),
      unsupported('policy_runtime_unsupported'),
    );
    await expectLater(
      fixedProxy.request('createRoutingProfile', {
        'content': routeJson,
        'policy': deniedGroupPolicy,
      }),
      unsupported('policy_runtime_unsupported'),
    );
    await expectLater(
      fixedProxy.request('updateRoutingProfile', {
        'id': fixedRouteId,
        'content': routeJson,
        'policy': deniedGroupPolicy,
      }),
      unsupported('policy_runtime_unsupported'),
    );
    await expectLater(
      fixedProxy.control.importClientProfiles(content: clashAutoYaml),
      unsupported('unsupported_profile'),
    );
    await expectLater(
      fixedProxy.control.importClientProfiles(content: rawAutoJson),
      unsupported('unsupported_profile'),
    );
    await expectLater(
      fixedProxy.request('restoreCatalogBackup', {
        'headless': true,
        'content': groupBackupText,
        'password': backupPw,
      }),
      unsupported('policy_runtime_unsupported'),
    );
    expect(storageRevision, revBeforeRefusals);
    expect(jsonEncode(catalogMap(storedCatalog)['committed']), committedBeforeRefusals);

    // Production default DesktopProxy (no checkpoint override) enforces compiled legacy on combined profile saves.
    if (!hostFixedTargetsReleaseEnabled) {
      final prodProxy = DesktopProxy(
        corePath: corePath,
        domainPath: domainPath,
        catalogIO: (method, args) async => switch (method) {
          'loadCatalog' => {'catalog': storedCatalog, 'revision': '$storageRevision'},
          'saveCatalog' => () {
              storedCatalog = copyCatalog(catalogMap(args['catalog']));
              return {'revision': '${++storageRevision}'};
            }(),
          _ => {},
        },
        platformIO: (_, _) async => {},
      );
      addTearDown(prodProxy.dispose);
      final fixedRulePolicy = {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'direct'},
          {'kind': 'builtin', 'action': 'proxy'},
          {
            'kind': 'custom',
            'id': 'r-prod-fixed',
            'domains': ['full:prod-fixed.example'],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': fixedSub.id, 'nodeId': fixedSub.nodes[1].id},
            },
          },
        ],
      };
      await expectLater(
        prodProxy.request('createRoutingProfile', {'content': routeJson, 'policy': fixedRulePolicy}),
        unsupported('policy_runtime_unsupported'),
      );
      await expectLater(
        prodProxy.request('updateRoutingProfile', {'id': fixedRouteId, 'content': routeJson, 'policy': fixedRulePolicy}),
        unsupported('policy_runtime_unsupported'),
      );
      expect(storageRevision, revBeforeRefusals);
      expect(jsonEncode(catalogMap(storedCatalog)['committed']), committedBeforeRefusals);
    }

    // Groups checkpoint with an old helper (ClashGroupImport == 0) keeps automatic YAML closed!
    await useStub('''
import json, subprocess, sys
req_line = sys.stdin.readline()
req = json.loads(req_line)
proc = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr, text=True)
proc.stdin.write(req_line)
proc.stdin.flush()
reply_line = proc.stdout.readline()
proc.stdin.close()
proc.wait()
if req.get('method') == 'policyCapabilities':
    reply = json.loads(reply_line)
    if reply.get('success') and isinstance(reply.get('data'), dict):
        reply['data']['clashGroupImport'] = 0
    print(json.dumps(reply), flush=True)
else:
    sys.stdout.write(reply_line)
    sys.stdout.flush()
''');
    final groupsWithOldHelper = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.groups);
    addTearDown(() async {
      stub = null;
      await groupsWithOldHelper.dispose();
    });
    final oldHelperCaps = await groupsWithOldHelper.request('policyCapabilities');
    expect(oldHelperCaps['releaseCheckpoint'], 'groups');
    expect(oldHelperCaps['policyGroupsEnabled'], isTrue);
    expect(oldHelperCaps['clashGroupImport'], 0, reason: 'Old helper ClashGroupImport == 0 must stay closed even in groups release');
    await expectLater(
      groupsWithOldHelper.control.importClientProfiles(content: clashAutoYaml),
      unsupported('unsupported_profile'),
    );
    stub = null;

    // Groups checkpoint with a helper advertising an unknown future manifest version (`manifest: 2`,
    // `clashGroupImport: 1`) must fail closed on BOTH public capabilities and internal catalog/backup import!
    await useStub('''
import json, subprocess, sys
req_line = sys.stdin.readline()
req = json.loads(req_line)
proc = subprocess.Popen([${jsonEncode(corePath)}], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr, text=True)
proc.stdin.write(req_line)
proc.stdin.flush()
reply_line = proc.stdout.readline()
proc.stdin.close()
proc.wait()
if req.get('method') == 'policyCapabilities':
    reply = json.loads(reply_line)
    if reply.get('success') and isinstance(reply.get('data'), dict):
        reply['data']['manifest'] = 2
        reply['data']['clashGroupImport'] = 1
    print(json.dumps(reply), flush=True)
else:
    sys.stdout.write(reply_line)
    sys.stdout.flush()
''');
    final groupsWithFutureManifest = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.groups);
    addTearDown(() async {
      stub = null;
      await groupsWithFutureManifest.dispose();
    });
    final futureManifestCaps = await groupsWithFutureManifest.request('policyCapabilities');
    expect(futureManifestCaps['manifest'], 0, reason: 'Unknown helper manifest version 2 must fail closed');
    expect(futureManifestCaps['clashGroupImport'], 0, reason: 'Unknown helper manifest version 2 must close clashGroupImport');
    await expectLater(
      groupsWithFutureManifest.control.importClientProfiles(content: clashAutoYaml),
      unsupported('unsupported_profile'),
    );
    stub = null;

    // Groups checkpoint with the real F7-capable groups helper (ClashGroupImport == 1) passes automatic Clash YAML & raw group JSON import.
    storedCatalog = null;
    storageRevision = 0;
    final groupsF7 = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.groups);
    addTearDown(groupsF7.dispose);
    final f7Caps = await groupsF7.request('policyCapabilities');
    expect(f7Caps['releaseCheckpoint'], 'groups');
    expect(f7Caps['clashGroupImport'], 1);
    final importedAuto = await groupsF7.control.importClientProfiles(content: clashAutoYaml);
    expect(importedAuto.snapshot.subscriptions.single.nodes, isNotEmpty);
    final importedRawAuto = await groupsF7.control.importClientProfiles(content: rawAutoJson);
    expect(importedRawAuto.snapshot.subscriptions.single.nodes.length, greaterThanOrEqualTo(2));
    // Reset storage so real elarni-core handles live switching and blocked-path traffic.
    storedCatalog = null;
    storageRevision = 0;

    final liveGroups = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.groups);
    addTearDown(liveGroups.dispose);
    final liveSocksPort = await freePort();
    var liveHttpPort = await freePort();
    while (liveHttpPort == liveSocksPort) {
      liveHttpPort = await freePort();
    }
    final liveBaseSettings = await liveGroups.control.tunnelSettings();
    await liveGroups.control.updateTunnelSettings(
      liveBaseSettings.copyWith(
        socksPort: liveSocksPort,
        httpPort: liveHttpPort,
        xrayTunEnabled: false,
        httpInboundEnabled: true,
        inboundAuthEnabled: false,
      ),
    );
    final liveSub = (await liveGroups.control.importClientProfiles(content: subA)).snapshot.subscriptions.single;
    expect(liveSub.nodes, hasLength(2));
    final liveA = liveSub.nodes[0].id;
    final liveB = liveSub.nodes[1].id;
    await liveGroups.control.selectNode(liveA);
    final liveGrp = await liveGroups.request('createPolicyGroup', {
      'name': 'LiveQual',
      'strategy': 'select',
      'members': [
        {'id': 'mA', 'server': {'subscriptionId': liveSub.id, 'nodeId': liveA}},
        {'id': 'mB', 'server': {'subscriptionId': liveSub.id, 'nodeId': liveB}},
      ],
      'selectedMemberId': 'mA',
    });
    final liveGrpId = catalogMap(liveGrp['group'])['id']! as String;
    final deadGrp = await liveGroups.request('createPolicyGroup', {
      'name': 'BlockedQual',
      'strategy': 'select',
      'members': [
        {'id': 'mDead', 'server': {'subscriptionId': liveSub.id, 'nodeId': liveB}},
      ],
      'selectedMemberId': 'mDead',
    });
    final deadGrpId = catalogMap(deadGrp['group'])['id']! as String;
    final liveRouteId = (await liveGroups.control.importRouting(routeJson)).profiles.single.id;
    await liveGroups.request('updateRoutingPolicy', {
      'id': liveRouteId,
      'policy': {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'direct'},
          {'kind': 'builtin', 'action': 'proxy'},
          {
            'kind': 'custom',
            'id': 'r-live',
            'ips': ['127.0.0.1/32'],
            'target': {'kind': 'group', 'groupId': liveGrpId},
          },
          {
            'kind': 'custom',
            'id': 'r-blocked',
            'domains': ['full:blocked-qual.example'],
            'target': {'kind': 'group', 'groupId': deadGrpId},
          },
        ],
      },
    });
    await liveGroups.control.assignRoutingProfile(liveSub.id, liveRouteId);
    // Deleting the referenced group with policyResolution: block marks r-blocked fail-closed!
    await liveGroups.request('deletePolicyGroup', {
      'id': deadGrpId,
      'policyResolution': {'action': 'block'},
    });
    coreMethods = <String>[];
    await liveGroups.control.connect();
    final runCount = coreMethods!.where((m) => m == 'runXrayFromJson').length;
    expect(runCount, 1);
    // Live group switch works without relaunching core, and routes traffic through ExitB's relay.
    await liveGroups.request('selectPolicyMember', {'id': liveGrpId, 'memberId': 'mB'});
    expect(coreMethods!.where((m) => m == 'runXrayFromJson').length, runCount);
    expect(catalogList((await liveGroups.request('readPolicyGroups'))['groups']).single['activeMemberId'], 'mB');
    relayBHits = 0;
    await checkSocks(liveSocksPort, target.port);
    expect(relayBHits, greaterThan(0), reason: 'traffic must traverse switched member B');
    await expectLater(
      checkSocks(liveSocksPort, target.port, host: 'blocked-qual.example', targetDomain: 'blocked-qual.example'),
      throwsA(anything),
    );
    await liveGroups.control.disconnect();

    // Actual v1/v2 rollback: restore v1 backup cleanly without Reset; unknown future schema fails closed without modifying stored catalog.
    storedCatalog = null;
    storageRevision = 0;
    final v1Owner = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.fixed);
    addTearDown(v1Owner.dispose);
    await v1Owner.control.importClientProfiles(content: subA);
    await v1Owner.request('exportCatalogBackup', {'password': backupPw});
    final v1BackupText = savedBackup!;
    expect(jsonDecode(v1BackupText)['version'], 1);

    // Upgrade to v2 via group backup on groups proxy, then explicitly roll back to v1 backup.
    final rollbackProxy = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.groups);
    addTearDown(rollbackProxy.dispose);
    await rollbackProxy.request('restoreCatalogBackup', {
      'headless': true,
      'content': groupBackupText,
      'password': backupPw,
    });
    expect(catalogMap(catalogMap(storedCatalog)['committed'])['version'], 2);
    await rollbackProxy.request('restoreCatalogBackup', {
      'headless': true,
      'content': v1BackupText,
      'password': backupPw,
    });
    expect(catalogMap(catalogMap(storedCatalog)['committed'])['version'], 1);
    expect(catalogMap(catalogMap(storedCatalog)['committed']).containsKey('policyGroups'), isFalse);

    // Unknown future catalog schema refuses to load with storage_corrupt and leaves stored bytes untouched (never silent Reset).
    final futureEnvelope = {
      'version': 1,
      'committed': {
        ...catalogMap(catalogMap(storedCatalog)['committed']),
        'version': 99,
      },
    };
    storedCatalog = copyCatalog(futureEnvelope);
    final futureSnapshot = jsonEncode(storedCatalog);
    final oldReader = createBackend(releaseCheckpoint: PolicyReleaseCheckpoint.legacy);
    addTearDown(oldReader.dispose);
    await expectLater(oldReader.request('state'), unsupported('storage_corrupt'));
    expect(jsonEncode(storedCatalog), futureSnapshot);
  });
}
