import 'dart:async';
import 'dart:io';

import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';

import 'support/recovery_domain.dart';
import 'support/subscription_domain.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  // When ELARNI_TEST_DOMAIN is set (e.g. scripts/check-windows), route tests
  // through that compiled Rust library via the test-only override rather than
  // exposing an environment lookup in production code. In pure-Dart flutter
  // test runs without a native library, use the fixture-pinned test domains.
  final envDomain = Platform.environment['ELARNI_TEST_DOMAIN'];
  if (envDomain != null && envDomain.isNotEmpty) {
    ElarniDomainFfi? ffi;
    CatalogMap live(String operation, CatalogMap payload) {
      final handle = ffi ??= ElarniDomainFfi.openLibrary(envDomain);
      return handle.request({
        'schemaVersion': 1,
        'operation': operation,
        'payload': payload,
      });
    }

    recoveryDomainOverride = live;
    DesktopIntegration.defaultSettingsDomain = live;
    DesktopProxy.testSettingsPlanFallback = live;
  } else {
    recoveryDomainOverride = recoveryTestDomain;
    DesktopIntegration.defaultSettingsDomain = settingsPlanDomain;
    DesktopProxy.testSettingsPlanFallback = settingsPlanDomain;
  }
  await testMain();
}
