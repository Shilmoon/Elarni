import 'dart:async';
import 'dart:io';

import 'package:elarni/desktop_automation.dart';

import 'support/recovery_domain.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  // When ELARNI_TEST_DOMAIN is set (e.g. scripts/check-windows), keep default
  // Rust FFI active. In pure-Dart flutter test runs before Rust builds, route
  // default recovery decisions through the fixture-pinned test domain.
  final envDomain = Platform.environment['ELARNI_TEST_DOMAIN'];
  if (envDomain == null || envDomain.isEmpty) {
    recoveryDomainOverride = recoveryTestDomain;
  }
  await testMain();
}
