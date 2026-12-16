import 'package:elarni/connection_recovery.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/recovery_domain.dart';

void main() {
  final fixture = RecoveryDecisionsFixture.shared;

  test('all golden fixture cases replay cleanly through DesktopAutomation and connection_recovery', () {
    expect(fixture.cases.length, greaterThanOrEqualTo(60));
    final opCounts = <String, int>{};

    for (final entry in fixture.cases) {
      expect(entry.operation, 'recoveryDecision', reason: entry.name);
      final op = entry.payload['op']! as String;
      opCounts[op] = (opCounts[op] ?? 0) + 1;

      // 1. Exact replay through recoveryDecision helper (validates schemaVersion == 1).
      final direct = recoveryDecision(entry.payload, domain: fixture.call);
      expect(direct, entry.response, reason: entry.name);

      // 2. Test stand-in parity: recoveryTestDomain must match Rust golden response 100%.
      expect(
        recoveryTestDomain('recoveryDecision', entry.payload),
        entry.response,
        reason: 'stand-in drift on ${entry.name}',
      );

      // 3. Replay through DesktopAutomation / connection_recovery public APIs when applicable.
      switch (op) {
        case 'round':
          if (entry.payload['invalid'] == null) {
            final policy = DesktopAutomation({}, domain: fixture.call)
              ..rotation = (entry.payload['rotation']! as num).toInt();
            for (final e in (entry.payload['cooldown']! as Map).entries) {
              policy.cooldown[e.key as String] = (e.value! as num).toDouble();
            }
            if (entry.payload['resumeAt'] case final String resume) {
              policy.roundStopped(resume);
            }
            final selected = policy.round(
              (entry.payload['nodes']! as List).cast<String>(),
              entry.payload['current'] as String?,
              (entry.payload['now']! as num).toDouble(),
            );
            expect(selected, entry.response['selected'], reason: entry.name);
            expect(policy.rotation, entry.response['nextRotation'], reason: entry.name);
          }
        case 'observe':
          final policy = DesktopAutomation({}, domain: fixture.call)
            ..whitelist = entry.payload['whitelist']! as bool;
          // Seed foreignFailures via observe calls only when empty; otherwise verify via domain wrapper.
          if ((entry.payload['foreignFailures']! as List).isEmpty) {
            policy.observe(
              entry.payload['nodeId']! as String,
              entry.payload['passed']! as bool,
              entry.payload['russianEntry']! as bool,
            );
            expect(policy.whitelist, entry.response['whitelist'], reason: entry.name);
          }
        case 'recoveryOrder':
          final policy = DesktopAutomation({}, domain: fixture.call)
            ..whitelist = entry.payload['whitelist']! as bool;
          final ordered = policy.recoveryOrder(
            (entry.payload['order']! as List).cast<String>(),
            entry.payload['current']! as String,
            (entry.payload['tcp443']! as List).cast<String>().toSet(),
            (entry.payload['russianEntry']! as List).cast<String>().toSet(),
          );
          expect(ordered, entry.response['ordered'], reason: entry.name);
        case 'recoveryCandidates':
          if (entry.payload['invalid'] == null) {
            final policy = DesktopAutomation({}, domain: fixture.call);
            for (final e in (entry.payload['cooldown']! as Map).entries) {
              policy.cooldown[e.key as String] = (e.value! as num).toDouble();
            }
            final candidates = policy.recoveryCandidates(
              entry.payload['policy']! as String,
              (entry.payload['order']! as List).cast<String>(),
              entry.payload['current']! as String,
              (entry.payload['now']! as num).toDouble(),
            );
            expect(candidates, entry.response['candidates'], reason: entry.name);
          }
        case 'choose':
          if (entry.payload['requireHealthyCurrentScore'] == false &&
              entry.payload['excludeUnhealthyCurrent'] == true) {
            final policy = DesktopAutomation({}, domain: fixture.call)
              ..lastSwitch = (entry.payload['lastSwitch'] as num?)?.toDouble();
            final chosen = policy.choose(
              entry.payload['policy']! as String,
              (entry.payload['order']! as List).cast<String>(),
              entry.payload['current'] as String?,
              {
                for (final e in (entry.payload['scores']! as Map).entries)
                  e.key as String: (e.value! as num).toDouble(),
              },
              entry.payload['healthy']! as bool,
              (entry.payload['now']! as num).toDouble(),
            );
            expect(chosen, entry.response['chosen'], reason: entry.name);
          }
        case 'tcp443':
          expect(
            DesktopAutomation.tcp443(
              CatalogMap.from(entry.payload['config']! as Map),
              domain: fixture.call,
            ),
            entry.response['tcp443'],
            reason: entry.name,
          );
        case 'planEditor':
          if (entry.payload['defaultPrimaryId'] == 'target1' &&
              entry.payload['preserveTargetIds'] == null &&
              entry.payload['keepUnavailableSavedNodes'] == null) {
            final saved = entry.payload['saved']! as Map;
            AutomationTarget toTarget(Object? m) {
              final map = m! as Map;
              return AutomationTarget(
                id: map['id']! as String,
                url: map['url']! as String,
                expectedStatus: (map['expectedStatus']! as num).toInt(),
                expectedBody: map['expectedBody']! as String,
              );
            }
            AutomationSelectionPolicy toPolicy(String s) => switch (s) {
              'lowestLatency' => AutomationSelectionPolicy.lowestLatency,
              'orderedFallback' => AutomationSelectionPolicy.orderedFallback,
              _ => AutomationSelectionPolicy.fixed,
            };
            final plan = planRecoveryEditor(
              savedEnabled: saved['enabled']! as bool,
              savedPolicy: toPolicy(saved['policy']! as String),
              savedNodeIds: (saved['nodeIds']! as List).cast<String>(),
              savedPlanTargets: [for (final t in saved['targets']! as List) toTarget(t)],
              enabled: entry.payload['enabled']! as bool,
              planEdited: entry.payload['planEdited']! as bool,
              fastest: entry.payload['fastest']! as bool,
              ownAddress: entry.payload['ownAddress']! as bool,
              draftNodes: (entry.payload['draftNodes']! as List).cast<String>(),
              selectedId: entry.payload['selectedId'] as String?,
              availableIds: (entry.payload['availableIds']! as List).cast<String>(),
              typedTarget: entry.payload['typedTarget'] == null
                  ? null
                  : toTarget(entry.payload['typedTarget']),
              savedTargets: [for (final t in entry.payload['savedTargets']! as List) toTarget(t)],
              domain: fixture.call,
            );
            expect(plan.targetsAreAutomatic, entry.response['targetsAreAutomatic'], reason: entry.name);
            expect(plan.backups, entry.response['backups'], reason: entry.name);
            expect(plan.nodeIds, entry.response['nodeIds'], reason: entry.name);
            expect(plan.policy.name, entry.response['policy'], reason: entry.name);
            expect([for (final t in plan.targets) t.toMap()], entry.response['targets'], reason: entry.name);
            expect(plan.secondHost, entry.response['secondHost'], reason: entry.name);
            expect(plan.secondAutomatic, entry.response['secondAutomatic'], reason: entry.name);
          }
      }
    }

    for (final op in const [
      'round',
      'observe',
      'recoveryOrder',
      'recoveryCandidates',
      'choose',
      'tcp443',
      'planEditor',
    ]) {
      expect(opCounts[op] ?? 0, greaterThanOrEqualTo(3), reason: op);
    }
  });

  test('host decoder rejects unsupported or missing schemaVersion', () {
    for (final badReply in const <CatalogMap>[
      {'schemaVersion': 2, 'tcp443': true},
      {'schemaVersion': 0, 'tcp443': true},
      {'tcp443': true},
    ]) {
      expect(
        () => DesktopAutomation.tcp443(const {}, domain: (_, _) => badReply),
        throwsFormatException,
      );
      expect(
        () => recoveryTargetsAreAutomatic(const [], domain: (_, _) => badReply),
        throwsFormatException,
      );
    }
  });

  test('choose explicitly pins Desktop vs Android/Apple requireHealthyCurrentScore difference', () {
    final desktop = recoveryDecision({
      'op': 'choose',
      'policy': 'orderedFallback',
      'order': ['0', '1'],
      'current': '0',
      'scores': {'1': 20.0},
      'healthy': true,
      'now': 0.0,
      'requireHealthyCurrentScore': false,
      'excludeUnhealthyCurrent': true,
    }, domain: fixture.call);
    expect(desktop['chosen'], '0');
    expect(desktop['reason'], 'orderedKeepHealthy');

    final mobile = recoveryDecision({
      'op': 'choose',
      'policy': 'orderedFallback',
      'order': ['a', 'b'],
      'current': 'a',
      'scores': {'b': 20.0},
      'healthy': true,
      'now': 0.0,
      'requireHealthyCurrentScore': true,
      'excludeUnhealthyCurrent': false,
    }, domain: fixture.call);
    expect(mobile['chosen'], 'b');
    expect(mobile['reason'], 'orderedFallback');
  });

  test('deriveRecoveryConfiguration handles disabled recovery, fixed selection, and reordered backups', () {
    final groups = [
      SubscriptionGroup(
        id: 'sub1',
        name: 'Sub 1',
        status: 'ready',
        nodes: const [
          SubscriptionNode(id: 'a', name: 'A', protocol: 'VLESS', transport: 'tcp', security: 'tls', selected: true),
          SubscriptionNode(id: 'b', name: 'B', protocol: 'VLESS', transport: 'tcp', security: 'tls', selected: false),
          SubscriptionNode(id: 'c', name: 'C', protocol: 'VLESS', transport: 'tcp', security: 'tls', selected: false),
        ],
      ),
    ];

    // Disabled recovery without edits preserves saved plan (filtering removed server).
    final disabled = deriveRecoveryConfiguration(
      groups: groups,
      selectedId: 'a',
      enabled: false,
      planEdited: false,
      backups: const [],
      fastest: false,
      ownAddress: false,
      typedTarget: null,
      savedPolicy: AutomationSelectionPolicy.orderedFallback,
      savedNodeIds: const ['a', 'removed', 'b'],
      savedTargets: const [defaultRecoveryPrimaryTarget, defaultRecoverySecondTarget],
      domain: recoveryTestDomain,
    );
    expect(disabled.enabled, isFalse);
    expect(disabled.policy, AutomationSelectionPolicy.orderedFallback);
    expect(disabled.nodeIds, ['a', 'b']);

    // Fixed selection when backups list is empty.
    final fixed = deriveRecoveryConfiguration(
      groups: groups,
      selectedId: 'a',
      enabled: true,
      planEdited: true,
      backups: const [],
      fastest: true,
      ownAddress: false,
      typedTarget: null,
      savedPolicy: AutomationSelectionPolicy.orderedFallback,
      savedNodeIds: const ['a', 'b'],
      savedTargets: const [defaultRecoveryPrimaryTarget, defaultRecoverySecondTarget],
      domain: recoveryTestDomain,
    );
    expect(fixed.policy, AutomationSelectionPolicy.fixed);
    expect(fixed.nodeIds, ['a']);
    expect(fixed.targets.map((t) => t.id), ['target1']);

    // Reordered backup list preserved verbatim behind selectedId.
    final reordered = deriveRecoveryConfiguration(
      groups: groups,
      selectedId: 'a',
      enabled: true,
      planEdited: true,
      backups: const ['c', 'b'],
      fastest: false,
      ownAddress: false,
      typedTarget: null,
      savedPolicy: AutomationSelectionPolicy.orderedFallback,
      savedNodeIds: const ['a', 'b', 'c'],
      savedTargets: const [defaultRecoveryPrimaryTarget, defaultRecoverySecondTarget],
      domain: recoveryTestDomain,
    );
    expect(reordered.policy, AutomationSelectionPolicy.orderedFallback);
    expect(reordered.nodeIds, ['a', 'c', 'b']);
    expect(reordered.targets.map((t) => t.id), ['target1', 'target2']);
  });
}
