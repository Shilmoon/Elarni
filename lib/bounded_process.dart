import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'desktop_catalog.dart' show desktopError;
import 'platform_services.dart' show PlatformException;

const linuxRouteTableMaxBytes = 512 * 1024;
const _permissiveUtf8 = Utf8Codec(allowMalformed: true);

/// Thrown when a bounded subprocess exceeds its allowed stdout byte limit.
final class ProcessOutputLimitException implements Exception {
  const ProcessOutputLimitException(this.executable, this.maxBytes);
  final String executable;
  final int maxBytes;
  @override
  String toString() => 'ProcessOutputLimitException($executable > $maxBytes B)';
}

/// Runs [executable] with [arguments] under [timeout] and optional
/// [maxStdoutBytes], decoding stdout/stderr with caller-specified encodings.
/// On timeout, oversize, or decode failure, kills with SIGKILL and drains
/// streams and exitCode without leaking unhandled errors.
Future<ProcessResult> runBoundedProcess(
  String executable,
  List<String> arguments, {
  Duration timeout = const Duration(seconds: 5),
  Encoding stdoutEncoding = utf8,
  Encoding stderrEncoding = utf8,
  int? maxStdoutBytes,
  Future<ProcessResult> Function(String executable, List<String> arguments)? run,
}) async {
  if (run != null) {
    final result = await run(executable, arguments).timeout(timeout);
    if (maxStdoutBytes != null) {
      final out = result.stdout;
      final bytes = out is List<int> ? out.length : stdoutEncoding.encode(out.toString()).length;
      if (bytes > maxStdoutBytes) throw ProcessOutputLimitException(executable, maxStdoutBytes);
    }
    return result;
  }
  final process = await Process.start(executable, arguments);
  final stdoutBytes = BytesBuilder(copy: false);
  final stdoutDone = Completer<List<int>>();
  var exceeded = false;
  late final StreamSubscription<List<int>> stdoutSub;
  stdoutSub = process.stdout.listen(
    (chunk) {
      if (exceeded) return;
      if (maxStdoutBytes != null && stdoutBytes.length + chunk.length > maxStdoutBytes) {
        exceeded = true;
        process.kill(ProcessSignal.sigkill);
        unawaited(stdoutSub.cancel().catchError((Object _) {}));
        if (!stdoutDone.isCompleted) {
          stdoutDone.completeError(ProcessOutputLimitException(executable, maxStdoutBytes));
        }
        return;
      }
      stdoutBytes.add(chunk);
    },
    onDone: () {
      if (!stdoutDone.isCompleted) stdoutDone.complete(stdoutBytes.takeBytes());
    },
    onError: (Object error, StackTrace stack) {
      if (!stdoutDone.isCompleted) stdoutDone.completeError(error, stack);
    },
    cancelOnError: true,
  );
  final stderrFuture = stderrEncoding.decoder.bind(process.stderr).join();
  void cleanup() {
    process.kill(ProcessSignal.sigkill);
    unawaited(stdoutSub.cancel().catchError((Object _) {}));
    unawaited(stdoutDone.future.catchError((Object _) => const <int>[]));
    unawaited(stderrFuture.catchError((Object _) => ''));
    unawaited(process.exitCode.catchError((Object _) => -1));
  }

  try {
    final results = await Future.wait<Object?>([
      process.exitCode,
      stdoutDone.future,
      stderrFuture,
    ], eagerError: true).timeout(timeout);
    return ProcessResult(
      process.pid,
      results[0]! as int,
      stdoutEncoding.decode(results[1]! as List<int>),
      results[2]! as String,
    );
  } catch (_) {
    cleanup();
    rethrow;
  }
}

bool _isExecutableFile(String path) {
  final stat = FileStat.statSync(path);
  return stat.type == FileSystemEntityType.file && (stat.mode & 0x49) != 0;
}

/// Resolves the Linux `ip` binary across Debian, Arch, and NixOS layouts,
/// checking executable permission as the former C++ runner did.
String resolveLinuxIpBinary({
  List<String> candidates = const [
    '/usr/sbin/ip',
    '/usr/bin/ip',
    '/sbin/ip',
    '/run/current-system/sw/bin/ip',
  ],
  bool Function(String path)? exists,
}) => candidates.firstWhere(exists ?? _isExecutableFile, orElse: () => '/usr/sbin/ip');

/// Reads Linux IPv4 and IPv6 route tables with a per-command timeout.
/// When [requireBothFamilies] is false (daemon), tolerates one failing family;
/// when true (GUI), requires both families within [maxBytes].
Future<String> readLinuxRouteTable({
  Future<ProcessResult> Function(String executable, List<String> arguments)? run,
  Duration timeout = const Duration(seconds: 5),
  bool requireBothFamilies = false,
  int? maxBytes,
}) async {
  // Fixed argv only; the helper never receives a profile or credentials.
  final ip = resolveLinuxIpBinary();
  final table = StringBuffer();
  var succeeded = 0, totalBytes = 0;
  for (final family in const ['-4', '-6']) {
    final remaining = maxBytes == null ? null : maxBytes - totalBytes;
    if (remaining != null && remaining < 0) throw desktopError('diagnostics_failed');
    try {
      final result = await runBoundedProcess(
        ip,
        [family, 'route', 'show', 'table', 'all'],
        timeout: timeout,
        stdoutEncoding: _permissiveUtf8,
        stderrEncoding: _permissiveUtf8,
        maxStdoutBytes: remaining,
        run: run,
      );
      if (result.exitCode != 0) {
        if (requireBothFamilies) throw desktopError('diagnostics_failed');
        continue;
      }
      final out = result.stdout is String ? result.stdout as String : result.stdout.toString();
      final outBytes = utf8.encode(out).length;
      if (maxBytes != null && totalBytes + outBytes > maxBytes) {
        throw ProcessOutputLimitException(ip, maxBytes);
      }
      totalBytes += outBytes;
      table.write(out);
      succeeded++;
    } on PlatformException {
      if (requireBothFamilies) rethrow;
    } on ProcessOutputLimitException {
      throw desktopError('diagnostics_failed');
    } on Object {
      if (requireBothFamilies) throw desktopError('diagnostics_failed');
    }
  }
  if (succeeded == 0 || (requireBothFamilies && succeeded < 2)) {
    throw desktopError('diagnostics_failed');
  }
  return table.toString();
}

/// Linux GUI route-table payload: both families within 512 KiB plus Unix timestamp.
Future<Map<String, Object?>> readLinuxRouteTableSnapshot({
  Future<ProcessResult> Function(String executable, List<String> arguments)? run,
  Duration timeout = const Duration(seconds: 5),
  DateTime Function()? clock,
  int maxBytes = linuxRouteTableMaxBytes,
}) async => {
  'table': await readLinuxRouteTable(
    run: run,
    timeout: timeout,
    requireBothFamilies: true,
    maxBytes: maxBytes,
  ),
  'timestamp': (clock ?? DateTime.now)().millisecondsSinceEpoch / 1000.0,
};
