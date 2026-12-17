import 'dart:async';

import 'package:elarni/desktop_automation.dart';

import 'support/live_domain.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  openLiveDomain();
  recoveryDomainOverride = liveDomain;
  await testMain();
}
