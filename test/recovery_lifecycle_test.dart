import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/recovery_domain.dart';

void main() {
  final fixture = RecoveryLifecycleFixture.shared;

  test('all recovery_lifecycle.json golden cases replay and pin the Dart stand-in', () {
    expect(fixture.cases.length, greaterThanOrEqualTo(35));
    final opCounts = <String, int>{};

    for (final entry in fixture.cases) {
      expect(entry.operation, 'recoveryLifecycle', reason: entry.name);
      final op = entry.payload['op']! as String;
      opCounts[op] = (opCounts[op] ?? 0) + 1;

      final direct = recoveryLifecycle(entry.payload, domain: fixture.call);
      expect(direct, entry.response, reason: entry.name);

      expect(
        recoveryTestDomain('recoveryLifecycle', entry.payload),
        entry.response,
        reason: 'stand-in drift on ${entry.name}',
      );
    }

    for (final op in const [
      'scheduleRetry',
      'beginRetry',
      'classifyHealth',
      'transition',
    ]) {
      expect(opCounts[op] ?? 0, greaterThanOrEqualTo(5), reason: op);
    }
  });

  test('host decoder rejects unsupported, non-int, or missing schemaVersion', () {
    for (final badReply in const <CatalogMap>[
      {'schemaVersion': 2, 'state': <String, Object?>{}},
      {'schemaVersion': 0, 'state': <String, Object?>{}},
      {'schemaVersion': 1.5, 'state': <String, Object?>{}},
      {'schemaVersion': '1', 'state': <String, Object?>{}},
      {'schemaVersion': true, 'state': <String, Object?>{}},
      {'state': <String, Object?>{}},
    ]) {
      expect(
        () => recoveryLifecycle(const {'op': 'transition'}, domain: (_, _) => badReply),
        throwsFormatException,
      );
      expect(
        () => DesktopAutomation({}, domain: (_, _) => badReply).manualStop(),
        throwsFormatException,
      );
    }
  });

  test('DesktopAutomation replays continueSelected past 6 attempts and 120 s', () {
    final policy = DesktopAutomation({}, domain: recoveryTestDomain)..intent = true;
    policy.pathChanged('ethernet', true, 0);
    var now = 0.0;
    final delays = <double>[];
    for (var i = 0; i < 8; i++) {
      policy.scheduleRetry(now);
      expect(policy.retryAt, isNotNull);
      delays.add(policy.retryAt! - now);
      now = policy.retryAt!;
      expect(policy.beginRetry(now), isTrue);
    }
    expect(delays, [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 60.0, 60.0]);
    expect(policy.exhausted, isTrue);
    expect(policy.attempts, 8);
  });

  test('DesktopAutomation replays Stop during reconnect, stale completions, core switch, sleep/wake, offline recovery, and stalls', () {
    final policy = DesktopAutomation({}, domain: recoveryTestDomain);
    policy.manualConnect(0);
    policy.pathChanged('wifi', true, 0);
    policy.scheduleRetry(0);
    final inFlightEpoch = policy.epoch;

    // Stop during reconnect invalidates in-flight completion immediately.
    policy.manualStop();
    expect(policy.intent, isFalse);
    expect(policy.retryAt, isNull);
    expect(policy.epoch, greaterThan(inFlightEpoch));
    final lateAfterStop = policy.acceptCompletion(inFlightEpoch, 5);
    expect(lateAfterStop.accepted, isFalse);
    expect(lateAfterStop.allowSwitch, isFalse);

    // Reconnect and verify 3 consecutive stalls trigger recovery while otherFailure resets.
    policy.manualConnect(10);
    expect(policy.checkFailed(11, retrying: false, stall: true), isFalse);
    expect(policy.checkFailed(21, retrying: false, stall: true), isFalse);
    expect(policy.classifyHealth('otherFailure', 22, healthInterval: 0), isFalse);
    expect(policy.failures, 0);
    expect(policy.checkFailed(25, retrying: false, stall: true), isFalse);
    expect(policy.checkFailed(35, retrying: false, stall: true), isFalse);
    expect(policy.checkFailed(45, retrying: false, stall: true), isTrue);

    // Current epoch completion allows at most one switch per event.
    final curEpoch = policy.epoch;
    expect(policy.acceptCompletion(curEpoch, 46, switchCountInEvent: 0), (accepted: true, allowSwitch: true));
    expect(policy.acceptCompletion(curEpoch, 46, switchCountInEvent: 1), (accepted: true, allowSwitch: false));

    // Core switch bumps epoch, clears retries, and enforces at-most-one-switch.
    policy.scheduleRetry(50);
    final beforeCore = policy.epoch;
    expect(policy.coreSwitch(52, switchCountInEvent: 0), isTrue);
    expect(policy.epoch, beforeCore + 1);
    expect(policy.retryAt, isNull);
    expect(policy.coreSwitch(52, switchCountInEvent: 1), isFalse);
    expect(policy.acceptCompletion(beforeCore, 53), (accepted: false, allowSwitch: false));

    // Sleep -> wake -> offline -> online recovery.
    policy.scheduleRetry(60);
    policy.sleepChanged(true, 60);
    expect(policy.sleeping, isTrue);
    expect(policy.retryAt, isNull);
    expect(policy.beginRetry(70), isFalse);
    policy.sleepChanged(false, 75);
    expect(policy.sleeping, isFalse);

    policy.exhausted = true;
    policy.pathChanged('', false, 100);
    expect(policy.online, isFalse);
    policy.pathChanged('wifi', true, 200);
    expect(policy.online, isTrue);
    expect(policy.exhausted, isFalse);
    expect(policy.attempts, 0);
    expect(policy.healthAt, 200);
  });
}
