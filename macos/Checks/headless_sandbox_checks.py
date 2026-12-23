"""Signed App Sandbox IPC only; owns a test container, never uses VPN APIs."""
import fcntl
import json
import os
import pathlib
import plistlib
import select
import shutil
import socket
import subprocess
import sys
import tempfile


IDENTIFIER = 'com.elarni.control-checks'


def run(executable):
    # One container serves every checkout of this user: a second run waits until the first is done with it.
    with (pathlib.Path.home() / 'Library/Caches' / (IDENTIFIER + '.lock')).open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('waiting for the sandbox check of another checkout', flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        check(executable)


def check(executable):
    with tempfile.TemporaryDirectory(prefix='rv-sandbox-build-') as build:
        app = pathlib.Path(build) / 'ControlFixture.app'
        binary = app / 'Contents/MacOS/ControlFixture'
        binary.parent.mkdir(parents=True)
        shutil.copy2(executable, binary)
        (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': IDENTIFIER, 'CFBundleExecutable': 'ControlFixture',
            'CFBundlePackageType': 'APPL'}))
        entitlements = pathlib.Path(build) / 'entitlements.plist'
        entitlements.write_bytes(plistlib.dumps({
            'com.apple.security.app-sandbox': True,
            'com.apple.security.network.client': True,
            'com.apple.security.network.server': True}))
        subprocess.run(['codesign', '--force', '--sign', '-', '--entitlements', str(entitlements), str(app)], check=True)
        control = pathlib.Path.home() / 'Library/Containers' / IDENTIFIER / 'Data/check/control.sock'
        children = []

        def launch():
            process = subprocess.Popen([str(binary), str(control)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            children.append(process)
            ready = select.select([process.stdout], [], [], 15)[0]
            line = process.stdout.readline() if ready else ''
            if line.strip() != 'READY':
                process.kill()
                _, errors = process.communicate(timeout=5)
                raise AssertionError('sandbox transport failed: ' + line + errors)
            return process

        def request(value):
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(5)
                client.connect(str(control))
                client.sendall(json.dumps(value).encode() + b'\n')
                with client.makefile('rb') as stream:
                    return json.loads(stream.readline(1024 * 1024))

        try:
            process = launch()
            assert control.stat().st_mode & 0o777 == 0o600
            assert control.parent.stat().st_mode & 0o777 == 0o700
            assert request({'command': 'status'}) == {'success': True, 'data': {'fixture': True}}
            print('PASS signed App Sandbox Unix IPC, private modes and external same-user request')
            methods = set(request({'command': 'commands'})['data']['methods'])
            required_methods = {
                'policyGroups', 'createPolicyGroup', 'updatePolicyGroup', 'deletePolicyGroup',
                'selectPolicyMember', 'policyGroupStatus', 'checkPolicyGroup', 'routingPolicy',
                'updateRoutingPolicy', 'validateRoutingPolicy', 'routingPolicyImpact',
                'confirmRoutingTarget', 'routingOverview', 'routingCheck',
                'exportRoutingProfile', 'readConnections', 'policyRepairState', 'policyCapabilities',
            }
            assert required_methods <= methods, sorted(required_methods - methods)
            assert request({'command': 'groups', 'action': 'show', 'id': 'g-office'})['data']['group']['id'] == 'g-office'
            in_use = request({'command': 'groups', 'action': 'delete', 'id': 'g-office'})
            assert in_use['success'] is False and in_use['error'] == 'policy_group_in_use', in_use
            assert in_use['impact']['hasImpact'] is True and in_use['impact']['affectedProfiles'][0]['profileId'] == 'p1', in_use
            stale_update = request({
                'command': 'groups', 'action': 'update', 'id': 'g-office',
                'group': {'name': 'Race', 'expectedRevision': 1},
            })
            assert stale_update['success'] is False and stale_update['error'] == 'policy_revision_conflict', stale_update
            bad_check = request({
                'command': 'call', 'method': 'checkPolicyGroup',
                'arguments': {'id': 'g-media', 'url': 'https://evil.invalid/'},
            })
            assert bad_check['success'] is False and bad_check['error'] == 'policy_invalid', bad_check
            bad_path = request({
                'command': 'call', 'method': 'routingCheck',
                'arguments': {'id': 'p1', 'target': 'office.example.invalid', 'files': {'sites': '/etc/passwd'}},
            })
            assert bad_path['success'] is False and bad_path['error'] == 'policy_invalid', bad_path
            bad_profiles_path = request({
                'command': 'call', 'method': 'routingProfiles',
                'arguments': {'files': {'sites': '/etc/passwd'}},
            })
            assert bad_profiles_path['success'] is False and bad_profiles_path['error'] == 'invalid_request', bad_profiles_path
            bad_nested_dest = request({
                'command': 'call', 'method': 'routingPolicy',
                'arguments': {'id': 'p1', 'options': {'destination': '/tmp/escape.zip'}},
            })
            assert bad_nested_dest['success'] is False and bad_nested_dest['error'] == 'policy_invalid', bad_nested_dest
            missing_rev = request({
                'command': 'call', 'method': 'updatePolicyGroup',
                'arguments': {'id': 'g-office', 'name': 'Unprotected'},
            })
            assert missing_rev['success'] is False and missing_rev['error'] == 'policy_revision_conflict', missing_rev
            stale_status = request({'command': 'groups', 'action': 'status'})['data']
            assert stale_status['stale'] is True and stale_status['usingPreviousConfig'] is True, stale_status
            lossy_export = request({'command': 'routing', 'action': 'export', 'id': 'p1'})['data']
            assert lossy_export['status'] == 'consentRequired' and 'exported' not in lossy_export, lossy_export
            accepted_export = request({
                'command': 'call', 'method': 'exportRoutingProfile',
                'arguments': {'id': 'p1', 'mode': 'export', 'acceptLoss': True},
            })['data']
            assert accepted_export['status'] == 'exported' and 'exported' in accepted_export, accepted_export
            stale_confirm = request({
                'command': 'routing', 'action': 'confirm-target',
                'confirmation': {
                    'locator': {'kind': 'customRule', 'profileId': 'p1', 'ruleId': 'r1'},
                    'expectedRevision': 1,
                    'candidateServer': {'subscriptionId': 's1', 'nodeId': 'n1'},
                    'candidateIdentityDigest': 'a' * 64,
                    'decision': {'kind': 'acceptCandidate'},
                },
            })
            assert stale_confirm['success'] is False and stale_confirm['error'] == 'policy_revision_conflict', stale_confirm
            fresh_confirm = request({
                'command': 'routing', 'action': 'confirm-target',
                'confirmation': {
                    'locator': {'kind': 'customRule', 'profileId': 'p1', 'ruleId': 'r1'},
                    'expectedRevision': 5,
                    'candidateServer': {'subscriptionId': 's1', 'nodeId': 'n1'},
                    'candidateIdentityDigest': 'a' * 64,
                    'decision': {'kind': 'acceptCandidate'},
                },
            })
            assert fresh_confirm['success'] is True and fresh_confirm['data']['pendingIdentityChanges'] == 0, fresh_confirm
            conn = request({'command': 'connections'})['data']['connections'][0]
            assert conn['policyGroupLabel'] == 'Office' and conn['policyGroupName'] == 'Office', conn
            assert conn['policyMemberLabel'] == 'Exit A' and conn['policyRuleLabel'] == 'Office rule', conn
            print('PASS signed App Sandbox PR 35E allowlist, revision conflicts, impact preview, export consent, and path rejection')
            duplicate = subprocess.run([str(binary), str(control)], capture_output=True, text=True, timeout=15)
            assert duplicate.returncode != 0, 'duplicate process replaced endpoint owner'
            assert request({'command': 'status'})['success']
            print('PASS second process cannot take endpoint ownership')
            process.kill()
            process.wait(timeout=5)
            process = launch()
            assert request({'command': 'status'})['success']
            assert request({'command': 'shutdown', 'ownerPid': -1})['error'] == 'different_daemon_owner'
            assert process.poll() is None
            print('PASS crash releases ownership; stale owner shutdown cannot stop replacement')
            assert request({'command': 'shutdown'})['success']
            assert process.wait(timeout=10) == 0
            assert not control.exists()
            print('PASS sandbox shutdown cleans endpoint')
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)
        print('5 sandbox transport & headless parity checks passed; no VPN controller loaded')


if __name__ == '__main__':
    # Every checkout signs its fixture with the same identifier, so all of them share one container: one run at a time.
    with open(f'/tmp/elarni-control-checks-{os.getuid()}.lock', 'w') as turn:
        fcntl.flock(turn, fcntl.LOCK_EX)
        run(pathlib.Path(sys.argv[1]).resolve(strict=True))
