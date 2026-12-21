import 'dart:convert';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/policy_group_editor.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/routing_rule_text.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

Widget _app({required Widget child, Locale locale = const Locale('en')}) {
  appLocale = locale;
  return MaterialApp(
    locale: locale,
    localizationsDelegates: AppLocalizations.localizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    localeListResolutionCallback: resolveAppLocale,
    home: Scaffold(body: child),
  );
}

List<PolicyServerOption> _sampleServers() => [
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-a', nodeId: 'n1'),
    name: 'Frankfurt',
    subscriptionName: 'Alpha VPN',
    protocol: 'VLESS',
  ),
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-b', nodeId: 'n2'),
    name: 'Frankfurt',
    subscriptionName: 'Beta VPN',
    protocol: 'Trojan',
  ),
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-a', nodeId: 'n3'),
    name: 'Tokyo',
    subscriptionName: 'Alpha VPN',
    protocol: 'VMess',
  ),
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-a', nodeId: 'n-chained'),
    name: 'Chained Node',
    subscriptionName: 'Alpha VPN',
    protocol: 'VLESS',
    eligibility: 'chained',
  ),
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-a', nodeId: 'n-ambig'),
    name: 'Multi Outbound',
    subscriptionName: 'Alpha VPN',
    protocol: 'Xray JSON',
    eligibility: 'ambiguous',
  ),
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-a', nodeId: 'n-hidden'),
    name: 'Hidden Node',
    subscriptionName: 'Alpha VPN',
    protocol: 'VLESS',
    hidden: true,
    eligibility: 'hidden',
  ),
  const PolicyServerOption(
    ref: ServerRef(subscriptionId: 'sub-a', nodeId: 'n-id'),
    name: 'Drifted Node',
    subscriptionName: 'Alpha VPN',
    protocol: 'VLESS',
    eligibility: 'identityChanged',
  ),
];

void main() {
  test('release gate remains disabled and eligibility rejects all chain kinds', () {
    expect(hostPolicyGroupImportReleaseCap, 0);
    expect(hostPolicyGroupImportReleaseCap, policyGroupImportDisabled);

    expect(
      detectPolicyNodeEligibility({
        'outbounds': [
          {
            'protocol': 'vless',
            'streamSettings': {
              'sockopt': {'dialerProxy': 'hop'},
            },
          },
        ],
      }),
      'chained',
    );
    expect(
      detectPolicyNodeEligibility({
        'outbounds': [
          {
            'protocol': 'vless',
            'streamSettings': {
              'tlsSettings': {
                'echSockopt': {'dialerProxy': 'ech-hop'},
              },
            },
          },
        ],
      }),
      'chained',
    );
    expect(
      detectPolicyNodeEligibility({
        'outbounds': [
          {
            'protocol': 'vless',
            'streamSettings': {
              'xhttpSettings': {
                'extra': {
                  'downloadSettings': {
                    'sockopt': {'dialerProxy': 'dl-hop'},
                  },
                },
              },
            },
          },
        ],
      }),
      'chained',
    );
    expect(
      detectPolicyNodeEligibility({
        'outbounds': [
          {
            'protocol': 'vless',
            'proxySettings': {'tag': 'upstream'},
          },
        ],
      }),
      'chained',
    );
    expect(
      detectPolicyNodeEligibility({
        'outbounds': [
          {'protocol': 'vless', 'tag': 'p1'},
          {'protocol': 'trojan', 'tag': 'p2'},
        ],
      }),
      'ambiguous',
    );
    expect(
      detectPolicyNodeEligibility({
        'outbounds': [
          {'protocol': 'vless', 'tag': 'proxy'},
        ],
      }),
      'eligible',
    );
  });

  test('UTF-8 128-byte group name validation and structured domain errors', () {
    expect(isValidPolicyGroupName('a' * 128), isTrue);
    expect(isValidPolicyGroupName('a' * 129), isFalse);
    // 64 Cyrillic chars = 128 UTF-8 bytes; 65 = 130 UTF-8 bytes.
    expect(utf8.encode('Б' * 64).length, 128);
    expect(isValidPolicyGroupName('Б' * 64), isTrue);
    expect(isValidPolicyGroupName('Б' * 65), isFalse);
    expect(isValidPolicyGroupName('   '), isFalse);
    expect(isValidPolicyGroupName('Bad\nName'), isFalse);

    expect(
      policyErrorMessage(PlatformException(code: 'policy_budget_exceeded')),
      l10n.policyErrorBudgetExceeded,
    );
    expect(
      policyErrorMessage(PlatformException(code: 'revision_conflict')),
      l10n.policyErrorRevisionConflict,
    );
    expect(
      policyErrorMessage(PlatformException(code: 'policy_dns_conflict')),
      l10n.policyErrorDnsConflict,
    );
    expect(
      policyErrorMessage(PlatformException(code: 'policy_group_in_use')),
      l10n.policyErrorGroupInUse,
    );
    expect(
      policyErrorMessage(
        PlatformException(code: 'routing_export_not_representable'),
      ),
      l10n.policyErrorExportNotRepresentable,
    );
    expect(
      policyErrorMessage(
        PlatformException(
          code: 'unsupported_profile',
          message: 'unsupported clash group type: url-test',
        ),
      ),
      l10n.policyErrorAutoGroupImportDisabled,
    );
  });

  group('searchable policy server picker', () {
    for (final platform in [
      TargetPlatform.windows,
      TargetPlatform.macOS,
      TargetPlatform.linux,
    ]) {
      testWidgets(
        'disambiguates duplicate labels, disables ineligible nodes, and searches on ${platform.name}',
        variant: TargetPlatformVariant.only(platform),
        (tester) async {
          PolicyServerOption? picked;
          final servers = _sampleServers();

          await tester.pumpWidget(
            _app(
              child: Builder(
                builder: (context) => ElevatedButton(
                  onPressed: () async {
                    picked = await pickPolicyServer(context, servers: servers);
                  },
                  child: const Text('Pick'),
                ),
              ),
            ),
          );
          await tester.tap(find.text('Pick'));
          await tester.pumpAndSettle();

          expect(
            find.byKey(const Key('policy-server-picker-dialog')),
            findsOneWidget,
          );
          // Duplicate 'Frankfurt' labels are disambiguated by subscription name.
          expect(find.text('Frankfurt (Alpha VPN)'), findsOneWidget);
          expect(find.text('Frankfurt (Beta VPN)'), findsOneWidget);

          // Disabled chained, ambiguous, hidden, and identity-changed nodes
          // show localized reasons and cannot be selected.
          expect(find.text(l10n.policyServerDisabledChained), findsOneWidget);
          expect(find.text(l10n.policyServerDisabledAmbiguous), findsOneWidget);
          final listScrollable = find.descendant(
            of: find.descendant(
              of: find.byKey(const Key('policy-server-picker-dialog')),
              matching: find.byType(ListView),
            ),
            matching: find.byType(Scrollable),
          );
          await tester.scrollUntilVisible(
            find.byKey(const ValueKey('policy-server-option:sub-a:n-id')),
            100,
            scrollable: listScrollable,
          );
          expect(find.text(l10n.policyServerDisabledHidden), findsOneWidget);
          expect(
            find.text(l10n.policyServerDisabledIdentityChanged),
            findsOneWidget,
          );

          await tester.scrollUntilVisible(
            find.byKey(const ValueKey('policy-server-option:sub-a:n-chained')),
            -100,
            scrollable: listScrollable,
          );
          await tester.tap(
            find.byKey(const ValueKey('policy-server-option:sub-a:n-chained')),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('policy-server-picker-dialog')),
            findsOneWidget,
          );
          expect(picked, isNull);

          // Search filters by subscription name as well as server label.
          await tester.enterText(
            find.byKey(const Key('policy-server-picker-search')),
            'Beta VPN',
          );
          await tester.pumpAndSettle();
          expect(find.text('Frankfurt (Beta VPN)'), findsOneWidget);
          expect(find.text('Frankfurt (Alpha VPN)'), findsNothing);

          await tester.tap(
            find.byKey(const ValueKey('policy-server-option:sub-b:n2')),
          );
          await tester.pumpAndSettle();
          expect(picked?.ref, const ServerRef(subscriptionId: 'sub-b', nodeId: 'n2'));
          expect(tester.takeException(), isNull);
        },
      );
    }

    testWidgets('handles empty catalog cleanly in narrow 360px Russian window', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(const Size(360, 640));
      addTearDown(() {
        appLocale = const Locale('en');
        return tester.binding.setSurfaceSize(null);
      });

      await tester.pumpWidget(
        _app(
          locale: const Locale('ru'),
          child: Builder(
            builder: (context) => ElevatedButton(
              onPressed: () => pickPolicyServer(context, servers: const []),
              child: const Text('Pick'),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Pick'));
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('policy-server-picker-empty')),
        findsOneWidget,
      );
      expect(find.text(l10n.policyEmptyCatalog), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });

  group('PolicyGroupEditorDialog', () {
    testWidgets(
      'creates group, enforces 128-byte UTF-8 name, preserves stable member IDs on reorder, rejects duplicates, and switches strategy',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 800));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        ({
          String name,
          String strategy,
          List<PolicyGroupMember> members,
          String? selectedMemberId,
          bool clearSelectedMember,
          int expectedRevision,
        })?
        saved;

        final initial = PolicyGroup(
          id: 'g-1',
          name: 'Media',
          strategy: 'select',
          members: const [
            PolicyGroupMember(
              id: 'm-alpha',
              server: ServerRef(subscriptionId: 'sub-a', nodeId: 'n1'),
            ),
            PolicyGroupMember(
              id: 'm-beta',
              server: ServerRef(subscriptionId: 'sub-b', nodeId: 'n2'),
            ),
          ],
          selectedMemberId: 'm-alpha',
          blockedReason: 'missing',
        );

        await tester.pumpWidget(
          _app(
            child: Builder(
              builder: (context) => ElevatedButton(
                onPressed: () => showPolicyGroupEditor(
                  context,
                  initial: initial,
                  servers: _sampleServers(),
                  expectedRevision: 7,
                  linkedProfileCount: 2,
                  onSave: ({
                    required name,
                    required strategy,
                    required members,
                    selectedMemberId,
                    clearSelectedMember = false,
                    required expectedRevision,
                  }) async {
                    saved = (
                      name: name,
                      strategy: strategy,
                      members: members,
                      selectedMemberId: selectedMemberId,
                      clearSelectedMember: clearSelectedMember,
                      expectedRevision: expectedRevision,
                    );
                    return (
                      revision: expectedRevision + 1,
                      group: PolicyGroup(
                        id: 'g-1',
                        name: name,
                        strategy: strategy,
                        members: members,
                        selectedMemberId: selectedMemberId,
                      ),
                    );
                  },
                ),
                child: const Text('Open'),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();

        // Linked profile count and blocked banner are shown.
        expect(
          find.byKey(const Key('policy-group-linked-count')),
          findsOneWidget,
        );
        expect(find.text('Used by 2 routing profiles'), findsOneWidget);
        expect(
          find.byKey(const Key('policy-group-blocked-banner')),
          findsOneWidget,
        );

        // Overlong 129-byte UTF-8 name is rejected.
        await tester.enterText(
          find.byKey(const Key('policy-group-name')),
          'Б' * 65,
        );
        await tester.tap(find.byKey(const Key('policy-group-save')));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyGroupNameInvalid), findsWidgets);
        expect(saved, isNull);

        // Exact 128-byte UTF-8 name is accepted.
        final validName = 'Б' * 64;
        await tester.enterText(
          find.byKey(const Key('policy-group-name')),
          validName,
        );
        await tester.pumpAndSettle();

        // Already-present member is disabled in Add server picker (duplicate ref rejection).
        await tester.tap(find.byKey(const Key('policy-group-add-server')));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyServerAlreadyInGroup), findsNWidgets(2));
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-a:n3')),
        );
        await tester.pumpAndSettle();

        // Reorder m-beta up above m-alpha and verify member IDs remain stable.
        await tester.tap(find.byKey(const ValueKey('policy-group-up:m-beta')));
        await tester.pumpAndSettle();

        // Switch strategy from select -> fallback -> url-test; clears selectedMemberId.
        final fallbackBtn = find.byKey(
          const ValueKey('policy-group-strategy:fallback'),
        );
        await tester.ensureVisible(fallbackBtn);
        await tester.tap(fallbackBtn);
        await tester.pumpAndSettle();
        final urlTestBtn = find.byKey(
          const ValueKey('policy-group-strategy:url-test'),
        );
        await tester.ensureVisible(urlTestBtn);
        await tester.tap(urlTestBtn);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('policy-group-save')));
        await tester.pumpAndSettle();

        expect(saved, isNotNull);
        expect(saved!.name, validName);
        expect(saved!.strategy, 'url-test');
        expect(saved!.selectedMemberId, isNull);
        expect(saved!.clearSelectedMember, isTrue);
        expect(saved!.expectedRevision, 7);
        expect(saved!.members.map((m) => m.id).toList().take(2), [
          'm-beta',
          'm-alpha',
        ]);
        expect(saved!.members.length, 3);
      },
    );

    testWidgets(
      'handles stale revision conflict with reload and refuses deleting last member',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(360, 720));
        addTearDown(() {
          appLocale = const Locale('en');
          return tester.binding.setSurfaceSize(null);
        });

        var saveAttempts = 0;
        var reloaded = false;
        final initial = PolicyGroup(
          id: 'g-solo',
          name: 'Solo',
          strategy: 'select',
          members: const [
            PolicyGroupMember(
              id: 'm1',
              server: ServerRef(subscriptionId: 'sub-a', nodeId: 'n1'),
            ),
          ],
          selectedMemberId: 'm1',
        );

        await tester.pumpWidget(
          _app(
            locale: const Locale('ru'),
            child: Builder(
              builder: (context) => ElevatedButton(
                onPressed: () => showPolicyGroupEditor(
                  context,
                  initial: initial,
                  servers: _sampleServers(),
                  expectedRevision: 3,
                  onSave: ({
                    required name,
                    required strategy,
                    required members,
                    selectedMemberId,
                    clearSelectedMember = false,
                    required expectedRevision,
                  }) async {
                    saveAttempts++;
                    if (expectedRevision == 3) {
                      throw PlatformException(code: 'policy_revision_conflict');
                    }
                    return (
                      revision: expectedRevision + 1,
                      group: PolicyGroup(
                        id: 'g-solo',
                        name: name,
                        strategy: strategy,
                        members: members,
                        selectedMemberId: selectedMemberId,
                      ),
                    );
                  },
                  onReload: () async {
                    reloaded = true;
                    return (revision: 5, group: initial);
                  },
                ),
                child: const Text('Open'),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();

        // Removing the last member is refused with localized warning.
        final removeBtn = find.byKey(const ValueKey('policy-group-remove:m1'));
        await tester.ensureVisible(removeBtn);
        await tester.pumpAndSettle();
        await tester.tap(removeBtn);
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyGroupLastMemberWarning), findsOneWidget);
        expect(
          find.byKey(const ValueKey('policy-group-member:m1')),
          findsOneWidget,
        );

        // Stale save fails with revision_conflict and exposes Reload.
        await tester.tap(find.byKey(const Key('policy-group-save')));
        await tester.pumpAndSettle();
        expect(find.text(l10n.policyErrorRevisionConflict), findsOneWidget);
        final reloadBtn = find.byKey(const Key('policy-group-reload'));
        await tester.ensureVisible(reloadBtn);
        await tester.pumpAndSettle();
        expect(reloadBtn, findsOneWidget);

        await tester.tap(reloadBtn);
        await tester.pumpAndSettle();
        expect(reloaded, isTrue);

        // Retry after reload succeeds with updated revision 5.
        await tester.tap(find.byKey(const Key('policy-group-save')));
        await tester.pumpAndSettle();
        expect(saveAttempts, 2);
        expect(
          find.byKey(const Key('policy-group-editor-dialog')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('impact confirmation and repair flows', () {
    testWidgets(
      'impact dialog lists affected profiles/groups, excludes deleted target, and returns resolution',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(360, 740));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        Map<String, Object?>? resolution;
        await tester.pumpWidget(
          _app(
            child: Builder(
              builder: (context) => ElevatedButton(
                onPressed: () async {
                  resolution = await showPolicyImpactConfirmDialog(
                    context,
                    title: 'Delete server?',
                    question: 'Delete Frankfurt?',
                    confirmLabel: 'Delete',
                    impact: const {
                      'revision': 9,
                      'requiresResolution': true,
                      'affectedProfiles': [
                        {
                          'profileId': 'p1',
                          'affectedRules': ['r1', 'r2'],
                        },
                      ],
                      'affectedGroups': [
                        {
                          'groupId': 'g1',
                          'consequence': 'selectedMemberLostBlocked',
                        },
                      ],
                    },
                    servers: _sampleServers(),
                    groups: const [
                      PolicyGroup(
                        id: 'g1',
                        name: 'Office',
                        strategy: 'select',
                        members: [
                          PolicyGroupMember(
                            id: 'm1',
                            server: ServerRef(
                              subscriptionId: 'sub-a',
                              nodeId: 'n1',
                            ),
                          ),
                        ],
                        selectedMemberId: 'm1',
                      ),
                    ],
                    profileNames: const {'p1': 'Work Routing'},
                    perAppRules: const ['Browser'],
                    excludedServers: {
                      const ServerRef(subscriptionId: 'sub-a', nodeId: 'n1'),
                    },
                  );
                },
                child: const Text('Impact'),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Impact'));
        await tester.pumpAndSettle();

        expect(find.textContaining('Work Routing (2 rules)'), findsOneWidget);
        expect(find.textContaining('Office'), findsOneWidget);
        expect(find.textContaining('Browser'), findsOneWidget);

        // Switch to Choose a replacement; confirm stays disabled until picked.
        final replaceRadio = find.byKey(const Key('policy-impact-replace'));
        await tester.ensureVisible(replaceRadio);
        await tester.pumpAndSettle();
        await tester.tap(replaceRadio);
        await tester.pumpAndSettle();
        final pickBtn = find.byKey(const Key('policy-impact-pick-server'));
        await tester.ensureVisible(pickBtn);
        await tester.pumpAndSettle();
        await tester.tap(pickBtn);
        await tester.pumpAndSettle();
        // Deleted server n1 is excluded.
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-a:n1')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('policy-server-picker-dialog')),
          findsOneWidget,
        );

        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-a:n3')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('policy-impact-confirm')));
        await tester.pumpAndSettle();

        expect(resolution, {
          'action': 'replaceWith',
          'target': {
            'kind': 'server',
            'server': {'subscriptionId': 'sub-a', 'nodeId': 'n3'},
          },
        });
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'repair dialog renders previous-config banner, Confirm server change, and Choose a replacement',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(360, 740));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        Map<String, Object?>? confirmedPayload;
        int? confirmedRev;
        PolicyTarget? repairedTarget;
        int? repairedRuleRev;

        await tester.pumpWidget(
          _app(
            child: Builder(
              builder: (context) => ElevatedButton(
                onPressed: () => showPolicyRepairDialog(
                  context,
                  repairState: const {
                    'revision': 11,
                    'runningSnapshotDiverged': true,
                    'pending': [
                      {
                        'locator': {
                          'kind': 'customRule',
                          'profileId': 'p1',
                          'ruleId': 'r1',
                        },
                        'pending': {
                          'candidateServer': {
                            'subscriptionId': 'sub-a',
                            'nodeId': 'n3',
                          },
                          'candidateIdentityDigest': 'sha256:abc',
                        },
                      },
                    ],
                    'items': [
                      {
                        'kind': 'customRule',
                        'profileId': 'p1',
                        'ruleId': 'r2',
                        'reason': 'missing',
                      },
                    ],
                  },
                  servers: _sampleServers(),
                  groups: const [],
                  profileNames: const {'p1': 'Work Routing'},
                  onConfirmTarget: (confirmation, expectedRevision) async {
                    confirmedPayload = confirmation;
                    confirmedRev = expectedRevision;
                    return const {
                      'revision': 12,
                      'runningSnapshotDiverged': false,
                      'pending': <Object?>[],
                      'items': [
                        {
                          'kind': 'customRule',
                          'profileId': 'p1',
                          'ruleId': 'r2',
                          'reason': 'missing',
                        },
                      ],
                    };
                  },
                  onRepairRule: (item, replacement, expectedRevision) async {
                    repairedTarget = replacement;
                    repairedRuleRev = expectedRevision;
                    return const {
                      'revision': 13,
                      'runningSnapshotDiverged': false,
                      'pending': <Object?>[],
                      'items': <Object?>[],
                    };
                  },
                  onRepairGroup: (_, _) async => const {},
                ),
                child: const Text('Repair'),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Repair'));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('policy-repair-previous-config')),
          findsOneWidget,
        );
        expect(find.text('Using previous configuration'), findsOneWidget);
        expect(find.text('Confirm server change'), findsOneWidget);

        await tester.tap(find.byKey(const ValueKey('policy-repair-confirm:0')));
        await tester.pumpAndSettle();
        expect(confirmedRev, 11);
        expect(confirmedPayload?['locator'], {
          'kind': 'customRule',
          'profileId': 'p1',
          'ruleId': 'r1',
        });
        expect(confirmedPayload?['candidateIdentityDigest'], 'sha256:abc');
        expect(confirmedPayload?['decision'], {'kind': 'acceptCandidate'});

        // Choose a replacement for the missing rule target.
        await tester.tap(find.byKey(const ValueKey('policy-repair-replace:0')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-a:n1')),
        );
        await tester.pumpAndSettle();

        expect(repairedRuleRev, 12);
        expect(
          repairedTarget,
          const PolicyTarget(
            kind: 'server',
            server: ServerRef(subscriptionId: 'sub-a', nodeId: 'n1'),
          ),
        );
        expect(find.text(l10n.policyRepairNoPending), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Round 1 review regressions', () {
    test(
      'NativeTunnelControl translates MissingPluginException to unsupported_operation on all policy methods',
      () async {
        final control = NativeTunnelControl(
          invoke: (method, [arguments]) =>
              throw MissingPluginException('No implementation for $method'),
        );
        const srv = ServerRef(subscriptionId: 'sub-a', nodeId: 'n1');
        const member = PolicyGroupMember(id: 'm1', server: srv);
        const policy = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        Future<void> expectUnsupported(Future<Object?> Function() call) async {
          await expectLater(
            call,
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'unsupported_operation',
              ),
            ),
          );
        }

        await expectUnsupported(() => control.policyGroups());
        await expectUnsupported(
          () => control.createPolicyGroup(
            name: 'G',
            strategy: 'select',
            members: const [member],
            selectedMemberId: 'm1',
          ),
        );
        await expectUnsupported(
          () => control.updatePolicyGroup('g1', name: 'G2'),
        );
        await expectUnsupported(() => control.deletePolicyGroup('g1'));
        await expectUnsupported(() => control.selectPolicyMember('g1', 'm1'));
        await expectUnsupported(() => control.routingPolicy('r1'));
        await expectUnsupported(
          () => control.validateRoutingPolicy('r1', policy),
        );
        await expectUnsupported(
          () => control.updateRoutingPolicy('r1', policy, expectedRevision: 1),
        );
        await expectUnsupported(
          () => control.routingPolicyImpact(const {
            'kind': 'deleteGroup',
            'groupId': 'g1',
          }),
        );
        await expectUnsupported(
          () => control.routingPolicyBatchImpact(const [
            {
              'kind': 'deleteServer',
              'server': {'subscriptionId': 'sub-a', 'nodeId': 'n1'},
            },
          ]),
        );
        await expectUnsupported(() => control.exportRoutingProfile('r1'));
        await expectUnsupported(() => control.policyRepairState());
        await expectUnsupported(() => control.confirmRoutingTarget(const []));
        await expectUnsupported(
          () => control.resetRoutingProfilePreview('r1'),
        );
        await expectUnsupported(() => control.deleteNodeWithPolicy('n1'));
        await expectUnsupported(() => control.deleteNodesWithPolicy(const ['n1']));
        await expectUnsupported(
          () => control.deleteSubscriptionWithPolicy('sub-a'),
        );
        await expectUnsupported(
          () => control.updateRoutingProfileWithPolicy('r1', '{}'),
        );
        await expectUnsupported(
          () => control.createRoutingProfileWithPolicy('{}', policy: policy),
        );
      },
    );

    testWidgets(
      'DesktopCatalog.snapshot emits authoritative eligibility disabling direct and static-select chained servers in picker',
      (tester) async {
        final catalog = DesktopCatalog(
          {
            'version': 2,
            'revision': 3,
            'subscriptions': [
              {
                'id': 'sub-1',
                'name': 'Main Sub',
                'status': 'ready',
                'nodes': [
                  {
                    'id': 'n-ok',
                    'name': 'Clean Server',
                    'format': 'xrayProfile',
                    'protocol': 'VLESS',
                    'transport': 'tcp',
                    'security': 'tls',
                    'config': {
                      'outbounds': [
                        {
                          'tag': 'proxy',
                          'protocol': 'vless',
                          'settings': {
                            'vnext': [
                              {'address': '1.2.3.4', 'port': 443},
                            ],
                          },
                        },
                      ],
                    },
                  },
                  {
                    'id': 'n-dialer',
                    'name': 'Direct Dialer Chain',
                    'format': 'xrayProfile',
                    'protocol': 'VLESS',
                    'transport': 'tcp',
                    'security': 'tls',
                    'config': {
                      'outbounds': [
                        {
                          'tag': 'proxy',
                          'protocol': 'vless',
                          'streamSettings': {
                            'sockopt': {'dialerProxy': 'hop'},
                          },
                        },
                      ],
                    },
                  },
                  {
                    'id': 'n-select-chain',
                    'name': 'Static Select Chain',
                    'format': 'xrayProfile',
                    'protocol': 'VLESS',
                    'transport': 'tcp',
                    'security': 'tls',
                    'config': {
                      'elarniGroups': [
                        {
                          'name': 'proxy',
                          'type': 'select',
                          'selected': 'hop-exit',
                          'options': ['hop-exit'],
                        },
                      ],
                      'outbounds': [
                        {
                          'tag': 'proxy',
                          'protocol': 'vless',
                        },
                        {
                          'tag': 'hop-exit',
                          'protocol': 'vless',
                          'proxySettings': {'tag': 'relay-upstream'},
                        },
                        {
                          'tag': 'relay-upstream',
                          'protocol': 'trojan',
                        },
                      ],
                    },
                  },
                  {
                    'id': 'n-cycle',
                    'name': 'Static Select Cycle',
                    'format': 'xrayProfile',
                    'protocol': 'VLESS',
                    'transport': 'tcp',
                    'security': 'tls',
                    'config': {
                      'elarniGroups': [
                        {
                          'name': 'proxy',
                          'type': 'select',
                          'selected': 'grp-b',
                          'options': ['grp-b'],
                        },
                        {
                          'name': 'grp-b',
                          'type': 'select',
                          'selected': 'proxy',
                          'options': ['proxy'],
                        },
                      ],
                      'outbounds': [
                        {'tag': 'proxy', 'protocol': 'vless'},
                      ],
                    },
                  },
                ],
              },
            ],
            'selected': 'n-ok',
          },
          (_, _) async => {},
          (_, _) => {},
        );

        final rawSnap = catalog.snapshot();
        final rawNodes = [
          for (final n
              in (rawSnap['subscriptions']! as List).single['nodes'] as List)
            Map<String, Object?>.from(n as Map),
        ];
        final byId = {for (final n in rawNodes) n['id']! as String: n};
        expect(byId['n-ok']!['policyEligible'], isTrue);
        expect(byId['n-ok']!['eligibility'], 'eligible');
        expect(byId['n-dialer']!['policyEligible'], isFalse);
        expect(byId['n-dialer']!['policyIneligibleReason'], 'chained');
        expect(byId['n-select-chain']!['policyEligible'], isFalse);
        expect(byId['n-select-chain']!['policyIneligibleReason'], 'chained');
        expect(byId['n-cycle']!['policyEligible'], isFalse);
        expect(byId['n-cycle']!['policyIneligibleReason'], 'groupCycle');

        // Production pipeline: DesktopCatalog.snapshot() -> SubscriptionSnapshot.fromMap()
        // -> policyServerOptionsFromSnapshot() -> pickPolicyServer().
        final subSnap = SubscriptionSnapshot.fromMap(rawSnap);
        final options = policyServerOptionsFromSnapshot(subSnap);
        final optById = {for (final o in options) o.ref.nodeId: o};
        expect(optById['n-ok']!.isEligible, isTrue);
        expect(optById['n-dialer']!.isEligible, isFalse);
        expect(optById['n-dialer']!.eligibility, 'chained');
        expect(optById['n-select-chain']!.isEligible, isFalse);
        expect(optById['n-select-chain']!.eligibility, 'chained');
        expect(optById['n-cycle']!.isEligible, isFalse);
        expect(optById['n-cycle']!.eligibility, 'groupCycle');

        PolicyServerOption? picked;
        await tester.pumpWidget(
          _app(
            child: Builder(
              builder: (context) => ElevatedButton(
                onPressed: () async {
                  picked = await pickPolicyServer(context, servers: options);
                },
                child: const Text('Pick'),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Pick'));
        await tester.pumpAndSettle();

        // Tapping direct dialer chain, static select chain, or cycle does NOT select.
        for (final id in const ['n-dialer', 'n-select-chain', 'n-cycle']) {
          await tester.tap(find.byKey(ValueKey('policy-server-option:sub-1:$id')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('policy-server-picker-dialog')),
            findsOneWidget,
          );
          expect(picked, isNull);
        }

        // Eligible standalone node CAN be selected.
        await tester.tap(
          find.byKey(const ValueKey('policy-server-option:sub-1:n-ok')),
        );
        await tester.pumpAndSettle();
        expect(picked?.ref.nodeId, 'n-ok');
      },
    );

    testWidgets('a list snapshot alone asks for no loss consent', (
      tester,
    ) async {
      await tester.pumpWidget(
        _app(
          child: Builder(
            builder: (context) => ElevatedButton(
              onPressed: () => showRoutingExportConsentDialog(
                context,
                profileName: 'Lists',
                loss: const {
                  'hasLoss': true,
                  'snapshottedManagedSources': 1,
                  'requiresLossConsent': false,
                  'requiresManagedSnapshotConsent': true,
                },
              ),
              child: const Text('Consent'),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Consent'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('policy-export-accept-loss')), findsNothing);
      await tester.tap(find.byKey(const Key('policy-export-accept-snapshot')));
      await tester.pump();
      final confirm = tester.widget<FilledButton>(
        find.byKey(const Key('policy-export-confirm')),
      );
      expect(confirm.onPressed, isNotNull);
    });

    testWidgets(
      'export consent displays managed rule downgrade as a subset without double-counting (EN and RU)',
      (tester) async {
        const preview = {
          'policyVersion': 1,
          'mode': 'preview',
          'status': 'consentRequired',
          'representable': true,
          'loss': {
            'hasLoss': true,
            'downgradedServerRules': 1,
            'downgradedGroupRules': 0,
            'downgradedUnavailableRules': 0,
            'downgradedManagedRules': 1,
            'snapshottedManagedSources': 0,
            'requiresLossConsent': true,
            'requiresManagedSnapshotConsent': false,
          },
        };

        for (final locale in const [Locale('en'), Locale('ru')]) {
          await tester.pumpWidget(
            _app(
              locale: locale,
              child: Builder(
                builder: (context) => ElevatedButton(
                  onPressed: () => showRoutingExportConsentDialog(
                    context,
                    profileName: 'Managed Profile',
                    loss: Map<String, Object?>.from(preview['loss']! as Map),
                  ),
                  child: const Text('Consent'),
                ),
              ),
            ),
          );
          await tester.tap(find.text('Consent'));
          await tester.pumpAndSettle();

          if (locale.languageCode == 'en') {
            expect(
              find.text('1 fixed server rule will become Block.'),
              findsOneWidget,
            );
            expect(
              find.text('Includes 1 downloaded list rule.'),
              findsOneWidget,
            );
            expect(
              find.textContaining('managed list rule will become Block'),
              findsNothing,
            );
          } else {
            expect(
              find.text(
                '1 правило с выбранным сервером будет экспортировано как «Блокировать».',
              ),
              findsOneWidget,
            );
            expect(
              find.text('В том числе 1 правило загруженного списка.'),
              findsOneWidget,
            );
          }

          await tester.tap(
            find.text(locale.languageCode == 'en' ? 'Cancel' : 'Отмена'),
          );
          await tester.pumpAndSettle();
        }
      },
    );

    test(
      'R2 #3: NativeTunnelControl refuses legacy-named policy writes when host lacks policyGroups (simulated macOS Swift channel)',
      () async {
        final legacyWriteCalls = <String>[];
        final control = NativeTunnelControl(
          invoke: (method, [arguments]) async {
            if (method == 'policyGroups') {
              throw MissingPluginException('No implementation for $method');
            }
            // Simulate macOS Swift handlers that accept legacy write names and
            // silently ignore extra policy/expectedRevision arguments.
            legacyWriteCalls.add(method);
            return const <String, Object?>{'profiles': <Object?>[]};
          },
        );
        const policy = RoutingPolicy(
          version: 1,
          rules: [
            PolicyRule(kind: 'builtin', action: 'block'),
            PolicyRule(kind: 'builtin', action: 'direct'),
            PolicyRule(kind: 'builtin', action: 'proxy'),
          ],
        );

        Future<void> expectUnsupported(Future<Object?> Function() call) async {
          await expectLater(
            call,
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'unsupported_operation',
              ),
            ),
          );
        }

        await expectUnsupported(
          () => control.createRoutingProfileWithPolicy('{}', policy: policy),
        );
        await expectUnsupported(
          () => control.updateRoutingProfileWithPolicy(
            'r1',
            '{}',
            policy: policy,
            expectedRevision: 4,
          ),
        );
        await expectUnsupported(
          () => control.deleteNodeWithPolicy('n1', expectedRevision: 4),
        );
        await expectUnsupported(
          () => control.deleteNodesWithPolicy(const ['n1'], expectedRevision: 4),
        );
        await expectUnsupported(
          () => control.deleteSubscriptionWithPolicy('sub-a', expectedRevision: 4),
        );
        expect(legacyWriteCalls, isEmpty);
      },
    );
  });
}
