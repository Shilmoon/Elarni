import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// A core process that answers each request line with the handler's reply.
class FakeSessionProcess implements Process {
  FakeSessionProcess(this._handle, {this.keepOpen, this.serial = false, this.onQueuedAtClose}) {
    final buffer = StringBuffer();
    _stdinController.stream.listen(
      (chunk) {
        buffer.write(utf8.decode(chunk));
        while (true) {
          final text = buffer.toString();
          final newline = text.indexOf('\n');
          if (newline < 0) break;
          final line = text.substring(0, newline).trim();
          buffer
            ..clear()
            ..write(text.substring(newline + 1));
          if (line.isEmpty) continue;
          final request = jsonDecode(line) as Map<String, Object?>;
          if (!serial) {
            unawaited(_dispatch(request));
            continue;
          }
          _queued = request;
          _busy = _busy.then((_) {
            if (_queued == request) _queued = null;
            return _dispatch(request);
          });
        }
      },
      onDone: () {
        if (_queued case final request?) onQueuedAtClose?.call(request);
        kill();
      },
    );
  }

  // Closes the core's listeners. A real core's ports are free before its exit
  // shows; a port freed after it fails the next start's port check.
  Future<void> Function()? onExit;
  Future<void>? _listenersClosed;

  void _afterListenersClosed(void Function() exit) {
    final close = onExit;
    if (close == null) return exit();
    unawaited((_listenersClosed ??= close()).then((_) => exit()));
  }

  Future<void> _dispatch(Map<String, Object?> request) async {
    // A process that ends after one reply cannot hold the tests of many servers.
    final reply = request['method'] == 'servePings' && keepOpen?.call(request) != true
        ? {'success': false, 'error': 'unsupported_method'}
        : await _handle(request);
    if (_stdoutController.isClosed) return;
    _stdoutController.add(utf8.encode('${jsonEncode(reply)}\n'));
    if (keepOpen?.call(request) != true) {
      if (onExit case final close?) await (_listenersClosed ??= close());
      await _stdoutController.close();
      await _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    }
  }

  // A line the core writes by itself, such as an event.
  void emit(Map<String, Object?> event) {
    if (!_stdoutController.isClosed)
      _stdoutController.add(utf8.encode('${jsonEncode(event)}\n'));
  }

  final FutureOr<Map<String, Object?>> Function(Map<String, Object?>) _handle;
  // The requests that leave the process running; every other ends it.
  final bool Function(Map<String, Object?>)? keepOpen;
  // Like the core: the next command waits for the one before it.
  final bool serial;
  // Told of the command that still waited when the input closed.
  final void Function(Map<String, Object?> request)? onQueuedAtClose;
  Future<void> _busy = Future.value();
  Map<String, Object?>? _queued;
  final _stdinController = StreamController<List<int>>();
  final _stdoutController = StreamController<List<int>>();
  final _stderrController = StreamController<List<int>>();
  final _exit = Completer<int>();
  late final IOSink _stdin = IOSink(_stdinController.sink);

  @override
  IOSink get stdin => _stdin;

  @override
  Stream<List<int>> get stdout => _stdoutController.stream;

  @override
  Stream<List<int>> get stderr => _stderrController.stream;

  @override
  Future<int> get exitCode => _exit.future;

  @override
  int get pid => 1;

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    _afterListenersClosed(() {
      if (!_stdoutController.isClosed) _stdoutController.close();
      if (!_stderrController.isClosed) _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    });
    return true;
  }
}
