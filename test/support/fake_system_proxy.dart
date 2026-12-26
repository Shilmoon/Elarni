import 'dart:async';

import 'package:elarni/system_proxy.dart';

// The OS proxy setting, kept in memory: the user's own, or Elarni's port.
final class FakeSystemProxy implements SystemProxy {
  ProxySettings current = {'user': 'pac'};
  // Refuses to point the OS at a port.
  bool failPoint = false;
  // Each setting written back, and the first of them.
  final writes = <ProxySettings>[];
  final restored = Completer<void>();
  // The next read, while a test waits for one.
  Completer<void>? reading;

  @override
  Future<ProxySettings> read() async {
    reading?.complete();
    reading = null;
    return {...current};
  }

  @override
  Future<void> point(int port, List<String> direct) async {
    if (failPoint) throw StateError('fail');
    current = {'port': port};
  }

  @override
  Future<void> write(ProxySettings settings) async {
    writes.add(settings);
    current = {...settings};
    if (!restored.isCompleted) restored.complete();
  }

  @override
  bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;

  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      settings['port'] == port;
}
