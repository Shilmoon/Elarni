import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/recovery_domain.dart';
import 'support/subscription_domain.dart';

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

    // Sleep -> wake preserves pending desktop retries across sleep without renewing spent attempts,
    // and offline -> online resets an exhausted episode.
    policy.scheduleRetry(60);
    final pendingBeforeSleep = policy.retryAt;
    expect(pendingBeforeSleep, isNotNull);
    policy.sleepChanged(true, 60);
    expect(policy.sleeping, isTrue);
    expect(policy.retryAt, pendingBeforeSleep);
    expect(policy.beginRetry(70), isFalse);
    policy.sleepChanged(false, 75);
    expect(policy.sleeping, isFalse);
    expect(policy.retryAt, pendingBeforeSleep);
    expect(policy.beginRetry(75), isTrue);

    policy.exhausted = true;
    policy.pathChanged('', false, 100);
    expect(policy.online, isFalse);
    policy.pathChanged('wifi', true, 200);
    expect(policy.online, isTrue);
    expect(policy.exhausted, isFalse);
    expect(policy.attempts, 0);
    expect(policy.healthAt, 200);
  });

  test('DesktopAutomation preserves pending retry with consumed attempt across sleep/wake and uses 60 s delay after 120 s exhaustion', () {
    // Connected-host sleep/wake with 1 consumed attempt and pending retry must not stall recovery.
    final sleeper = DesktopAutomation({}, domain: recoveryTestDomain)..intent = true;
    sleeper.pathChanged('eth0', true, 0);
    sleeper.scheduleRetry(0);
    expect(sleeper.beginRetry(1), isTrue);
    expect(sleeper.attempts, 1);
    sleeper.scheduleRetry(3);
    expect(sleeper.retryAt, 5.0);
    sleeper.sleepChanged(true, 4);
    expect(sleeper.retryAt, 5.0);
    expect(sleeper.beginRetry(10), isFalse);
    sleeper.sleepChanged(false, 30);
    expect(sleeper.retryAt, 5.0);
    expect(sleeper.attempts, 1);
    expect(sleeper.beginRetry(31), isTrue);
    expect(sleeper.attempts, 2);

    // Time-budget exhaustion before 6 attempts immediately switches to 60 s retries.
    final slow = DesktopAutomation({}, domain: recoveryTestDomain)..intent = true;
    slow.pathChanged('eth0', true, 0);
    slow.scheduleRetry(0);
    expect(slow.beginRetry(125), isTrue);
    expect(slow.exhausted, isTrue);
    slow.scheduleRetry(126);
    expect(slow.retryAt, 186.0);

    // Negative saved attempts are sanitized on restore.
    final sanitized = DesktopAutomation({'attempts': -1}, domain: recoveryTestDomain);
    expect(sanitized.attempts, 0);
    sanitized.manualStop();
    expect(sanitized.intent, isFalse);
  });

  test('DesktopProxy disconnect still executes teardown and clears intent when recoveryLifecycle rejects', () async {
    CatalogMap committed = DesktopCatalog.empty()
      ..['connectionIntent'] = true
      ..['automationEpisode'] = {'attempts': -1, 'exhausted': true, 'interrupted': true};
    var savedIntent = true;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      replyTimeout: const Duration(seconds: 2),
      helperExitGrace: const Duration(milliseconds: 100),
      catalogIO: (method, payload) async => switch (method) {
        'loadCatalog' => {
          'revision': '1',
          'catalog': {'version': 1, 'committed': copyCatalog(committed)},
        },
        'saveCatalog' => () {
          final doc = catalogMap(payload['catalog']);
          committed = copyCatalog(catalogMap(doc['committed']));
          savedIntent = committed['connectionIntent'] == true;
          return {'revision': '2'};
        }(),
        'staleVPNGuard' => {'stale': false},
        _ => {'revision': '1'},
      },
      platformIO: (_, _) async => {},
      domainSync: (op, p) {
        if (op == 'settingsPlan') {
          return settingsPlanDomain(op, p);
        }
        if (op == 'recoveryLifecycle') {
          return {'schemaVersion': 99, 'state': <String, Object?>{}};
        }
        return {};
      },
      domainIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);

    // Disconnect must succeed and persist connectionIntent = false even when lifecycle bridge rejects.
    final reply = await proxy.request('disconnect');
    expect(reply['state'], 'disconnected');
    expect(savedIntent, isFalse);
  });

  test('DesktopProxy health failure classification resets consecutive failures on indeterminate errors via Rust otherFailure', () async {
    final recordedKinds = <String>[];
    final previousOverride = recoveryDomainOverride;
    recoveryDomainOverride = (op, payload) {
      if (op == 'recoveryLifecycle' && payload['op'] == 'classifyHealth') {
        recordedKinds.add(payload['failureKind']! as String);
      }
      return recoveryTestDomain(op, payload);
    };
    addTearDown(() => recoveryDomainOverride = previousOverride);

    final policy = DesktopAutomation({}, domain: recoveryDomainOverride)..intent = true;
    policy.pathChanged('eth0', true, 0);
    expect(policy.checkFailed(10, retrying: false), isFalse);
    expect(policy.checkFailed(20, retrying: false), isFalse);
    expect(policy.failures, 2);
    // Simulate DesktopProxy indeterminate/invalidTarget handler resetting through Rust otherFailure.
    expect(policy.classifyHealth('otherFailure', 25, healthInterval: 30), isFalse);
    expect(policy.failures, 0);
    expect(policy.checkFailed(55, retrying: false), isFalse);
    expect(policy.failures, 1);
    expect(recordedKinds, ['endpointFailure', 'endpointFailure', 'otherFailure', 'endpointFailure']);
  });
}
