import 'dart:async';
import 'dart:io';

import 'package:elarni/desktop_automation.dart';
import 'package:elarni/domain_ffi.dart';

import 'support/recovery_domain.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  // When ELARNI_TEST_DOMAIN is set (e.g. scripts/check-windows), route tests
  // through that compiled Rust library via the test-only override rather than
  // exposing an environment lookup in production code. In pure-Dart flutter
  // test runs before Rust builds, use the fixture-pinned test domain.
  final envDomain = Platform.environment['ELARNI_TEST_DOMAIN'];
  if (envDomain != null && envDomain.isNotEmpty) {
    ElarniDomainFfi? ffi;
    recoveryDomainOverride = (operation, payload) {
      final handle = ffi ??= ElarniDomainFfi.openLibrary(envDomain);
      return handle.request({
        'schemaVersion': 1,
        'operation': operation,
        'payload': payload,
      });
    };
  } else {
    recoveryDomainOverride = recoveryTestDomain;
  }
  await testMain();
}
