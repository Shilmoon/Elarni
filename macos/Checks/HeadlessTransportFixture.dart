import 'dart:async';
import 'dart:io';

import '../../lib/desktop_catalog.dart';
import '../../lib/headless.dart';
import '../../lib/platform_services.dart';

// Runs the production headless transport & control allowlist under App Sandbox,
// without a VPN controller.
Future<void> main(List<String> args) async {
  final done = Completer<void>();
  var revision = 5;
  var groupGeneration = 2;
  var selectedMember = 'm1';
  var diverged = true;
  var pendingRepairs = 1;
  final groups = <CatalogMap>[
    {
      'id': 'g-office',
      'name': 'Office',
      'strategy': 'select',
      'selectedMemberId': selectedMember,
      'members': [
        {'id': 'm1', 'server': {'subscriptionId': 's1', 'nodeId': 'n1'}},
        {'id': 'm2', 'server': {'subscriptionId': 's1', 'nodeId': 'n2'}},
      ],
    },
    {
      'id': 'g-media',
      'name': 'Media',
      'strategy': 'url-test',
      'members': [
        {'id': 'm3', 'server': {'subscriptionId': 's1', 'nodeId': 'n1'}},
      ],
    },
  ];
  var policy = <String, Object?>{
    'version': 1,
    'rules': [
      {'kind': 'builtin', 'action': 'block'},
      {
        'kind': 'custom',
        'id': 'r1',
        'domains': ['domain:office.example.invalid'],
        'ips': const <Object?>[],
        'target': {'kind': 'group', 'groupId': 'g-office'},
      },
      {'kind': 'builtin', 'action': 'proxy'},
      {'kind': 'builtin', 'action': 'direct'},
    ],
  };

  final control = HeadlessControl((method, callArgs) async {
    switch (method) {
      case 'policyGroups':
        return {'revision': revision, 'groups': groups};
      case 'createPolicyGroup':
        if (callArgs['expectedRevision'] != null &&
            callArgs['expectedRevision'] != revision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        revision++;
        final group = <String, Object?>{
          'id': 'g-created',
          'name': callArgs['name'],
          'strategy': callArgs['strategy'] ?? 'select',
          'members': callArgs['members'],
          if ((callArgs['strategy'] ?? 'select') == 'select')
            'selectedMemberId': 'm-new',
        };
        groups.add(group);
        return {'revision': revision, 'group': group, 'groups': groups};
      case 'updatePolicyGroup':
        if (callArgs['expectedRevision'] != null &&
            callArgs['expectedRevision'] != revision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        revision++;
        final idx = groups.indexWhere((g) => g['id'] == callArgs['id']);
        if (idx < 0) throw PlatformException(code: 'policy_reference_missing');
        groups[idx] = {...groups[idx], if (callArgs['name'] != null) 'name': callArgs['name']};
        return {'revision': revision, 'group': groups[idx], 'groups': groups};
      case 'deletePolicyGroup':
        if (callArgs['expectedRevision'] != null &&
            callArgs['expectedRevision'] != revision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        if (callArgs['id'] == 'g-office' && callArgs['policyResolution'] == null) {
          throw PlatformException(
            code: 'policy_group_in_use',
            details: {
              'policyVersion': 1,
              'revision': revision,
              'hasImpact': true,
              'requiresResolution': true,
              'blockingError': 'policy_group_in_use',
              'affectedProfiles': [
                {'profileId': 'p1', 'affectedRules': [{'ruleId': 'r1'}]},
              ],
              'affectedGroups': const <Object?>[],
              'affectedPerApp': const <Object?>[],
              'affectedAssignments': const <Object?>[],
            },
          );
        }
        revision++;
        groups.removeWhere((g) => g['id'] == callArgs['id']);
        return {'revision': revision, 'impact': {'hasImpact': false}, 'groups': groups};
      case 'policyGroupStatus':
        return {
          'active': true,
          'unknown': false,
          'stale': diverged,
          'usingPreviousConfig': diverged,
          'runningSnapshotDiverged': diverged,
          'catalogRevision': revision,
          'session': 'sandbox-sess-1',
          'revision': 5,
          'policySequence': 9,
          'groups': [
            {
              'id': 'g-office',
              'slot': 0,
              'generation': groupGeneration,
              'strategy': 'select',
              'state': 'ready',
              'active': selectedMember == 'm1' ? 0 : 1,
              'activeMemberId': selectedMember,
              'members': [
                {'id': 'm1', 'slot': 0, 'state': selectedMember == 'm1' ? 'active' : 'available'},
                {'id': 'm2', 'slot': 1, 'state': selectedMember == 'm2' ? 'active' : 'available'},
              ],
            },
            {
              'id': 'g-media',
              'slot': 1,
              'generation': 4,
              'strategy': 'url-test',
              'state': 'ready',
              'active': 0,
              'activeMemberId': 'm3',
              'members': [
                {'id': 'm3', 'slot': 0, 'state': 'active', 'latencyMs': 24},
              ],
            },
          ],
        };
      case 'selectPolicyMember':
        if (callArgs['expectedRevision'] != null &&
            callArgs['expectedRevision'] != revision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        if (callArgs['expectedGroupGeneration'] != null &&
            callArgs['expectedGroupGeneration'] != groupGeneration) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        selectedMember = callArgs['memberId']! as String;
        groupGeneration++;
        revision++;
        groups[0] = {...groups[0], 'selectedMemberId': selectedMember};
        return {'revision': revision, 'group': groups[0], 'groups': groups};
      case 'checkPolicyGroup':
        return {
          'active': true,
          'unknown': false,
          'session': 'sandbox-sess-1',
          'revision': 5,
          'policySequence': 10,
          'groups': [
            {
              'id': 'g-media',
              'slot': 0,
              'generation': 5,
              'strategy': 'url-test',
              'state': 'ready',
              'active': 0,
              'activeMemberId': 'm3',
              'members': [{'id': 'm3', 'slot': 0, 'state': 'active', 'latencyMs': 19}],
            },
          ],
        };
      case 'routingOverview':
        return {'schemaVersion': 1, 'policyVersion': 1, 'id': callArgs['id'], 'revision': revision};
      case 'routingPolicy':
        return {'id': callArgs['id'], 'revision': revision, 'policy': policy};
      case 'updateRoutingPolicy':
        if (callArgs['expectedRevision'] != revision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        revision++;
        policy = catalogMap(callArgs['policy']);
        return {'policyVersion': 1, 'profileId': callArgs['id'], 'revision': revision};
      case 'validateRoutingPolicy':
        return {'policyVersion': 1, 'id': callArgs['id'], 'revision': revision, 'valid': true, 'issues': const <Object?>[]};
      case 'routingCheck':
        return {
          'schemaVersion': 1,
          'policyVersion': 1,
          'target': {'name': callArgs['target']},
          'hit': {'ruleId': 'r1'},
        };
      case 'routingPolicyImpact':
        return {'policyVersion': 1, 'revision': revision, 'hasImpact': true, 'profileId': callArgs['id']};
      case 'confirmRoutingTarget':
        if (callArgs['expectedRevision'] != revision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        revision++;
        diverged = false;
        pendingRepairs = 0;
        return {'revision': revision, 'pendingIdentityChanges': 0, 'outcomes': [{'status': 'confirmed'}]};
      case 'exportRoutingProfile':
        if (callArgs['acceptLoss'] == true) {
          return {
            'policyVersion': 1,
            'mode': 'export',
            'status': 'exported',
            'representable': true,
            'exported': {'format': 'json', 'content': '{"Name":"Everyday","BlockSites":["domain:office.example.invalid"]}'},
          };
        }
        return {
          'policyVersion': 1,
          'mode': 'export',
          'status': 'consentRequired',
          'representable': true,
          'refusalCode': 'routing_export_not_representable',
          'refusalReason': 'lossConsentRequired',
          'loss': {'requiresLossConsent': true, 'downgradedGroupRules': 1},
        };
      case 'readConnections':
        return {
          'epoch': 1,
          'seq': 1,
          'connections': [
            {
              'key': 1,
              'seq': 1,
              'host': 'office.example.invalid',
              'policyRevision': 5,
              'policyGroupId': 'g-office',
              'policyGroupLabel': 'Office',
              'policyGroupName': 'Office',
              'policyMemberId': 'm1',
              'policyMemberLabel': 'Exit A',
              'policyTargetLabel': 'Office · Exit A',
              'policyRuleId': 'r-office',
              'policyRuleLabel': 'Office rule',
            },
          ],
        };
      case 'policyRepairState':
        return {
          'revision': revision,
          'usingPreviousConfig': diverged,
          'runningSnapshotDiverged': diverged,
          'pendingConfirmations': pendingRepairs,
        };
      default:
        throw PlatformException(code: 'unsupported_method');
    }
  });

  final server = await HeadlessServer.bind(
    args.single,
    (input) async => input['command'] == 'status'
        ? {'fixture': true}
        : await control.request(input),
    onShutdown: done.complete,
  );
  stdout.writeln('READY');
  await done.future;
  await server.close();
}
