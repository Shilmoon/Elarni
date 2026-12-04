"""Exercise check-linux-container's turn-taking through a fake docker in a scratch repository."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
# Stands in for docker: records each call, and a file named "held" in its state folder is a container that holds the name.
# A file named "ended" is a container that has ended and is not removed yet: it keeps the name, and only "ps -a" shows it.
FAKE_DOCKER = r'''#!/usr/bin/env python3
import os, sys, time
from pathlib import Path
state, args = Path(os.environ['FAKE_DOCKER_STATE']), sys.argv[1:]
with (state / 'calls').open('a') as calls:
    calls.write(args[0] + '\n')
held, ended = state / 'held', state / 'ended'
if args[0] == 'ps':
    # The leftover query asks for CI-labelled containers; the holder here is a manual run, which has no label.
    if 'label=elarni.ci' in args:
        pass
    elif held.exists():
        print('0123456789ab')
    elif '-aq' in args and ended.exists():
        print('0123456789ab')
        # Docker removes it a moment after it ends: it is gone after a few looks, unless it is stuck.
        looks = state / 'looks'
        seen = int(looks.read_text()) + 1 if looks.exists() else 1
        if seen < 3 or (state / 'never-removed').exists():
            looks.write_text(str(seen))
        else:
            ended.unlink()
            looks.unlink()
elif args[0] == 'wait':
    if (state / 'never-ends').exists():
        time.sleep(30)
    if held.exists() and (state / 'removed-later').exists():
        ended.touch()
    held.unlink(missing_ok=True)
elif args[0] == 'rm':
    held.unlink(missing_ok=True)
    ended.unlink(missing_ok=True)
elif args[0] == 'run':
    (state / 'run-args').write_text('\n'.join(args))
    if held.exists() or ended.exists():
        sys.exit(125)
    if (state / 'taken-once').exists():
        (state / 'taken-once').unlink()
        held.touch()
        sys.exit(125)
    # Another run took the name between the look and the start, and has ended since.
    if (state / 'taken-and-ended').exists():
        (state / 'taken-and-ended').unlink()
        ended.touch()
        sys.exit(125)
'''


def load_script():
    loader = importlib.machinery.SourceFileLoader('check_linux_container', str(SCRIPTS / 'check-linux-container'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


@unittest.skipIf(os.name == 'nt', 'the fake docker is a POSIX executable')
class ContainerTurns(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-container-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / 'repo'
        (self.root / 'scripts').mkdir(parents=True)
        for name in ('check-linux-container', 'snapshot.py'):
            shutil.copy(SCRIPTS / name, self.root / 'scripts' / name)
        self.state = self.root.parent / 'state'
        self.state.mkdir()
        tools = self.root.parent / 'tools'
        tools.mkdir()
        (tools / 'docker').write_text(FAKE_DOCKER)
        (tools / 'docker').chmod(0o755)
        self.path = f'{tools}{os.pathsep}{os.environ["PATH"]}'
        for command in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'fixture']):
            subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', *command], cwd=self.root, check=True, capture_output=True)

    def check(self, ci=True, wait_minutes=None, **variables):
        env = {key: value for key, value in os.environ.items()
               if key not in ('GITHUB_ACTIONS', 'ELARNI_LINUX_HOST', 'ELARNI_LINUX_MEMORY', 'ELARNI_LINUX_REMOVAL_GRACE_SECONDS')}
        env.update(PATH=self.path, FAKE_DOCKER_STATE=str(self.state), **variables)
        if ci:
            env['GITHUB_ACTIONS'] = 'true'
        if wait_minutes is not None:
            env['ELARNI_LINUX_WAIT_MINUTES'] = str(wait_minutes)
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-linux-container'), '--', 'true'],
                                cwd=self.root, env=env, capture_output=True, text=True, timeout=20)
        calls = (self.state / 'calls').read_text().split()
        return result, [call for call in calls if call in ('wait', 'rm', 'run')]

    def test_a_free_name_runs_at_once(self):
        result, calls = self.check()
        self.assertEqual((result.returncode, calls), (0, ['run']), result.stdout + result.stderr)

    def test_a_ci_run_waits_for_a_manual_run_to_end(self):
        (self.state / 'held').touch()
        result, calls = self.check()
        self.assertEqual((result.returncode, calls), (0, ['wait', 'run']), result.stdout + result.stderr)
        self.assertIn('waiting', result.stdout)

    def test_a_ci_run_waits_again_when_the_name_is_taken_before_it_starts(self):
        (self.state / 'taken-once').touch()
        result, calls = self.check()
        self.assertEqual((result.returncode, calls), (0, ['run', 'wait', 'run']), result.stdout + result.stderr)

    def test_a_ci_run_gives_up_when_the_name_stays_held(self):
        (self.state / 'held').touch()
        (self.state / 'never-ends').touch()
        result, calls = self.check(wait_minutes=0.02)
        self.assertEqual((result.returncode, calls), (125, ['wait']), result.stdout + result.stderr)
        self.assertIn('still holds', result.stdout)

    def test_a_ci_run_waits_until_an_ended_container_is_removed(self):
        # Docker's own removal comes within the grace period: the run neither starts early nor removes it itself.
        (self.state / 'held').touch()
        (self.state / 'removed-later').touch()
        result, calls = self.check()
        self.assertEqual((result.returncode, calls), (0, ['wait', 'run']), result.stdout + result.stderr)

    def test_a_ci_run_retries_when_the_name_was_taken_by_a_run_that_has_ended(self):
        (self.state / 'taken-and-ended').touch()
        result, calls = self.check()
        self.assertEqual((result.returncode, calls), (0, ['run', 'run']), result.stdout + result.stderr)

    def test_a_ci_run_removes_an_ended_container_that_docker_never_removes(self):
        # Left by a failed --rm removal or started without --rm: it used to hold every CI job for the whole wait.
        (self.state / 'ended').touch()
        (self.state / 'never-removed').touch()
        result, calls = self.check(ELARNI_LINUX_REMOVAL_GRACE_SECONDS='0.5')
        self.assertEqual((result.returncode, calls), (0, ['rm', 'run']), result.stdout + result.stderr)
        self.assertIn('removing it', result.stdout)

    def test_a_manual_run_is_refused_without_waiting(self):
        (self.state / 'held').touch()
        result, calls = self.check(ci=False)
        self.assertEqual((result.returncode, calls), (125, ['run']), result.stdout + result.stderr)

    def test_a_memory_cap_below_8g_gives_the_desktop_flow_its_shard_count(self):
        for memory, shards in (('4g', '2'), (None, None), ('17g', None)):
            with self.subTest(memory=memory):
                variables = {'ELARNI_LINUX_MEMORY': memory} if memory else {}
                result, _ = self.check(ci=False, **variables)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                options = (self.state / 'run-args').read_text().split('\n')
                given = [option.split('=', 1)[1] for option in options if option.startswith('ELARNI_WINDOWS_SHARDS=')]
                self.assertEqual(given, [shards] if shards else [])


class WindowsShards(unittest.TestCase):
    """The desktop flow's shard count under a container memory cap: one per GiB above 2, none given from 8 GiB."""

    def test_the_count_follows_the_cap_below_8_gib(self):
        shards = load_script().windows_shards
        for memory, expected in (('7g', 5), ('7.5g', 5), ('6G', 4), ('5gb', 3), ('4GiB', 2), ('4096m', 2), ('3g', 1),
                                 ('2g', 1), ('512m', 1), (str(4 << 30), 2), ('8191m', 5)):
            self.assertEqual(shards(memory), expected, memory)

    def test_no_count_from_8_gib_or_for_a_value_docker_refuses(self):
        shards = load_script().windows_shards
        for memory in ('8g', '8192m', '17g', '1t', 'lots', ''):
            self.assertIsNone(shards(memory), memory)


class SupplyChainPinning(unittest.TestCase):
    """The release build container and Windows VM provisioning must pin digests and avoid curl | sh."""

    def test_dockerfile_and_prepare_pin_base_image_and_verify_bootstrap_binaries(self):
        script = load_script()
        self.assertRegex(script.DOCKERFILE, r'^FROM ubuntu:22\.04@sha256:[0-9a-f]{64}\b')
        for snippet in (script.DOCKERFILE, script.PREPARE):
            self.assertNotRegex(snippet, r'\|\s*(?:ba)?sh\b')
            self.assertNotIn('mise.run', snippet)
            self.assertNotIn('sh.rustup.rs', snippet)
            self.assertIn("--proto '=https' --tlsv1.2", snippet)
            self.assertIn('sha256sum -c -', snippet)

    def test_windows_vm_provisioning_never_passes_null_checksums(self):
        provision = (SCRIPTS / 'windows-ci-vm' / 'provision.ps1').read_text(encoding='utf-8')
        self.assertNotIn('$null', provision)
        self.assertIn('[Parameter(Mandatory)]', provision)


if __name__ == '__main__':
    unittest.main()
