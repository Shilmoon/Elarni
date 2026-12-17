import 'dart:async';

import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';

import 'support/live_domain.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  openLiveDomain();
  recoveryDomainOverride = liveDomain;
  DesktopIntegration.defaultSettingsDomain = liveDomain;
  DesktopProxy.testSettingsPlanFallback = liveDomain;
  await testMain();
}
