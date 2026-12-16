import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';

Map<String, Object?> _loadFixture() {
  final file = File('native/elarni-domain/tests/fixtures/probe_schedule.json');
  expect(file.existsSync(), isTrue, reason: 'missing ${file.path}');
  final decoded = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
  expect(decoded['schemaVersion'], 1);
  return decoded;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('ProbeSpacing replays shared probe_schedule.json spacing cases', () {
    final scheduleCases = (_loadFixture()['scheduleCases']! as List).cast<Map<String, Object?>>();
    final spacingCases = scheduleCases.where((e) => e['kind'] == 'spacing').toList();
    expect(spacingCases, isNotEmpty);
    for (final testCase in spacingCases) {
      final name = testCase['name']! as String;
      final spacing = ProbeSpacing();
      for (final step in (testCase['steps']! as List).cast<Map<String, Object?>>()) {
        final nowMs = step['nowMs']! as int;
        final keys = (step['keys']! as List).cast<String>().toSet();
        if (step['op'] == 'check') {
          expect(spacing.earliestStart(keys, nowMs) - nowMs, step['expectDelayMs']! as int, reason: '$name @$nowMs');
        } else {
          spacing.started(keys, nowMs);
        }
      }
    }
  });

  test('DesktopAutomation replays shared budget and deadline cases', () {
    final scheduleCases = (_loadFixture()['scheduleCases']! as List).cast<Map<String, Object?>>();
    var budgetCount = 0, deadlineCount = 0;
    for (final testCase in scheduleCases) {
      if (testCase['kind'] == 'budget') {
        for (final entry in (testCase['cases']! as List).cast<Map<String, Object?>>()) {
          final timeout = entry['timeout']! as int, samples = entry['samples']! as int, mode = entry['mode']! as String;
          expect(DesktopAutomation.probeSeconds(timeout, samples), entry['expectSeconds']! as int);
          expect(DesktopAutomation.probeLimit(timeout, samples, mode: mode), Duration(milliseconds: entry['expectLimitMs']! as int));
          budgetCount++;
        }
      } else if (testCase['kind'] == 'deadline') {
        for (final entry in (testCase['cases']! as List).cast<Map<String, Object?>>()) {
          final deadline = entry['deadlineSec'] as num?;
          if (deadline == null || entry['samples'] != DesktopAutomation.roundSamples) continue;
          expect(DesktopAutomation.sampledProbeFits((entry['nowSec']! as num).toDouble(), deadline.toDouble(), entry['timeout']! as int), entry['fitsInclusive']! as bool);
          deadlineCount++;
        }
      }
    }
    expect(budgetCount, greaterThan(0));
    expect(deadlineCount, greaterThan(0));
  });

  test('DesktopProxy pingNode replays shared desktop requestLimitCases', () async {
    final requestLimitCases = (_loadFixture()['requestLimitCases']! as List).cast<Map<String, Object?>>();
    final desktopCases = requestLimitCases.where((e) => e['caller'] == 'desktop').toList();
    expect(desktopCases, isNotEmpty);
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (method, _) async => method == 'staleVPNGuard'
          ? {'stale': false}
          : {'revision': 'r1', 'catalog': {'version': 1, 'committed': DesktopCatalog.empty()}},
      platformIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    for (final testCase in desktopCases) {
      final name = testCase['name']! as String;
      final accepted = testCase['accepted']! as bool;
      final args = <String, Object?>{
        'nodeId': 'nonexistent-node',
        'method': 'GET',
        'mode': 'default',
        'url': 'https://www.gstatic.com/generate_204',
        'expectedStatus': 204,
        'expectedBody': '',
        ...(testCase['request']! as Map<String, Object?>),
      };
      // Rejected cases fail the 1..=60 initial guard with invalid_request;
      // accepted cases pass it and stop at catalog.node('nonexistent-node') -> invalid_profile.
      final wantCode = accepted ? 'invalid_profile' : testCase['error']! as String;
      await expectLater(
        proxy.request('pingNode', args),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', wantCode)),
        reason: name,
      );
    }
  });
}
