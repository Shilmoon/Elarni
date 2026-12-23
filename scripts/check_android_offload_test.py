"""Exercise when check-android goes to the Linux server, and how a CI start takes the server back; no network."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_android_offload as offload
import check_slots

HOST = 'builder@server.test'
ENV = {'ELARNI_LINUX_HOST': HOST}


def arguments(avd=('Elarni_API_36_16K',), serial=(), skip_build=False):
    return argparse.Namespace(avd=list(avd), serial=list(serial), skip_build=skip_build)


def completed(stdout='', code=0, stderr=''):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def runner(name, busy=False):
    return {'id': 1, 'name': name, 'os': 'Linux', 'status': 'online', 'busy': busy, 'labels': [{'name': 'self-hosted'}]}


def job(name, status, *labels):
    return {'name': name, 'status': status, 'labels': list(labels)}


IDLE = [runner('elarni-linux-server'), runner('elarni-windows-vm')]


class FakeGitHub:
    """Stands in for gh: the runners API, the run list and each run's jobs, in GitHub's reply shapes."""

    def __init__(self, runners=IDLE, runs=(), jobs=None, fail=None):
        self.runners, self.runs, self.jobs, self.fail, self.calls = runners, list(runs), jobs or {}, fail, []

    def __call__(self, command, **options):
        assert command[0] == 'gh', command
        args = command[1:]
        self.calls.append(' '.join(args))
        if self.fail and self.fail in ' '.join(args):
            return completed(code=1, stderr='HTTP 502: Bad Gateway')
        if args[:2] == ['api', f'repos/{offload.REPO}/actions/runners']:
            return completed(json.dumps({'total_count': len(self.runners), 'runners': self.runners}))
        if args[:2] == ['run', 'list']:
            return completed(json.dumps(self.runs))
        if args[0] == 'api' and '/actions/runs/' in args[1]:
            identifier = int(args[1].split('/actions/runs/')[1].split('/')[0])
            jobs = self.jobs.get(identifier, [])
            return completed(json.dumps({'total_count': len(jobs), 'jobs': jobs}))
        raise AssertionError(args)

    def ci(self):
        return offload.ci_on_server(run=self)


class Decision(unittest.TestCase):
    def decide(self, args=None, environ=ENV, taken='pid 1 in /w: check-changed', github=None, in_use=False):
        asked = []
        github = github or FakeGitHub()

        def ci():
            asked.append('gh')
            return github.ci()
        return offload.decide(args or arguments(), dict(environ), taken=lambda: taken, ci=ci,
                              in_use=lambda host: asked.append(host) or in_use), asked

    def test_a_free_slot_runs_here_without_asking_github(self):
        (go, message), asked = self.decide(taken=None)
        self.assertFalse(go)
        self.assertIsNone(message)
        self.assertEqual(asked, [])

    def test_taken_slots_and_idle_ci_go_to_the_server(self):
        (go, message), asked = self.decide()
        self.assertTrue(go)
        self.assertIn(f'goes to {HOST}', message)
        self.assertIn('pid 1 in /w: check-changed', message)
        self.assertEqual(asked, ['gh', HOST])

    def test_a_run_only_on_hosted_runners_does_not_keep_the_run_here(self):
        github = FakeGitHub(runs=[{'databaseId': 5, 'workflowName': 'CodeQL', 'status': 'in_progress'},
                                  {'databaseId': 6, 'workflowName': 'Development checks', 'status': 'completed'}],
                            jobs={5: [job('Analyze (go)', 'in_progress', 'ubuntu-latest')],
                                  6: [job('linux checks and release', 'completed', 'self-hosted', 'elarni-linux')]})
        (go, message), _ = self.decide(github=github)
        self.assertTrue(go, message)
        # Only the active run's jobs are asked for.
        self.assertEqual([call for call in github.calls if '/jobs' in call], [f'api repos/{offload.REPO}/actions/runs/5/jobs?per_page=100'])

    def test_a_busy_runner_keeps_the_run_here(self):
        github = FakeGitHub(runners=[runner('elarni-linux-server'), runner('elarni-windows-vm', busy=True)])
        (go, message), _ = self.decide(github=github)
        self.assertFalse(go)
        self.assertIn('runner elarni-windows-vm is busy', message)
        self.assertIn('waits for a slot here', message)

    def test_runners_and_jobs_off_the_server_do_not_keep_the_run_here(self):
        # The Mac's runner and the one in WSL are elsewhere: their work leaves the server free.
        mac = dict(runner('elarni-mac', busy=True), labels=[{'name': 'self-hosted'}, {'name': 'elarni-mac'}])
        wsl = dict(runner('elarni-linux-wsl', busy=True), labels=[{'name': 'self-hosted'}, {'name': 'elarni-linux-native'}])
        runs = [{'databaseId': 7, 'workflowName': 'Development checks', 'status': 'queued'}]
        jobs = {7: [job('macos-26 swift and ios', 'queued', 'self-hosted', 'elarni-mac'),
                    job('linux checks', 'in_progress', 'self-hosted', 'elarni-linux-native'),
                    job('android emulators (API 36)', 'queued', 'self-hosted', 'elarni-android-windows-host')]}
        github = FakeGitHub(runners=[*IDLE, mac, wsl], runs=runs, jobs=jobs)
        self.assertEqual(github.ci(), [])

    def test_the_pcs_windows_runner_and_its_jobs_leave_the_server_free_but_a_queued_pool_job_does_not(self):
        # The pull requests' Windows pool (elarni-windows-pr) is the server's VM and the PC's runner: a job the PC
        # runs leaves the server free; one no runner took yet may still go to the VM.
        labels = [{'name': 'self-hosted'}, {'name': 'elarni-windows-pc'}, {'name': 'elarni-windows-pr'}]
        pc = dict(runner('elarni-windows-pc', busy=True), labels=labels)
        vm = dict(runner('elarni-windows-vm'), labels=[{'name': 'self-hosted'}, {'name': 'elarni-windows'}, {'name': 'elarni-windows-pr'}])
        runs = [{'databaseId': 7, 'workflowName': 'Development checks', 'status': 'in_progress'}]
        on_pc = dict(job('windows-2022 checks and release', 'in_progress', 'self-hosted', 'elarni-windows-pr'), runner_name='elarni-windows-pc')
        self.assertEqual(FakeGitHub(runners=[runner('elarni-linux-server'), vm, pc], runs=runs, jobs={7: [on_pc]}).ci(), [])
        for waiting in (dict(on_pc, status='queued', runner_name=None), dict(on_pc, runner_name='elarni-windows-vm')):
            with self.subTest(waiting['status']):
                github = FakeGitHub(runners=[runner('elarni-linux-server'), vm, pc], runs=runs, jobs={7: [waiting]})
                self.assertEqual(github.ci(), [f"Development checks run 7 job windows-2022 checks and release ({waiting['status']})"])

    def test_a_queued_self_hosted_job_keeps_the_run_here_while_the_runners_are_idle(self):
        github = FakeGitHub(runs=[{'databaseId': 7, 'workflowName': 'Development checks', 'status': 'queued'}],
                            jobs={7: [job('macos-15 checks', 'queued', 'macos-15'),
                                      job('linux checks and release', 'queued', 'self-hosted', 'elarni-linux')]})
        (go, message), _ = self.decide(github=github)
        self.assertFalse(go)
        self.assertIn('Development checks run 7 job linux checks and release (queued)', message)
        self.assertNotIn('macos-15 checks', message)

    def test_a_failed_runners_query_keeps_the_run_here(self):
        for broken in ('actions/runners', 'run list', '/jobs'):
            with self.subTest(broken):
                github = FakeGitHub(runs=[{'databaseId': 7, 'workflowName': 'Development checks', 'status': 'queued'}], fail=broken)
                (go, message), _ = self.decide(github=github)
                self.assertFalse(go)
                self.assertIn('HTTP 502', message)

    def test_a_container_another_run_holds_keeps_the_run_here(self):
        (go, message), _ = self.decide(in_use=True)
        self.assertFalse(go)
        self.assertIn('another run holds the Linux container', message)

    def test_these_conditions_keep_the_run_here_without_asking_anyone(self):
        cases = {
            'a serial': (arguments(serial=['emulator-5554']), ENV),
            'no avd': (arguments(avd=(), serial=['emulator-5554']), ENV),
            'artifacts built here': (arguments(skip_build=True), ENV),
            'inside a check run': (arguments(), dict(ENV, ELARNI_CHECK_REPORT='/r')),
            'inside a slot': (arguments(), dict(ENV, ELARNI_CHECK_SLOT='0')),
            'CI': (arguments(), dict(ENV, CI='true')),
            'GitHub Actions': (arguments(), dict(ENV, GITHUB_ACTIONS='true')),
            'switched off': (arguments(), dict(ENV, ELARNI_ANDROID_OFFLOAD='0')),
            'emulators on the Windows host': (arguments(), dict(ENV, ELARNI_ANDROID_WINDOWS_SDK='/mnt/c/Android/Sdk')),
            'no host': (arguments(), {}),
        }
        for name, (args, environ) in cases.items():
            with self.subTest(name):
                (go, message), asked = self.decide(args, environ)
                self.assertFalse(go)
                self.assertIsNone(message)
                self.assertEqual(asked, [])


class Memory(unittest.TestCase):
    def test_five_gigabytes_per_emulator_and_four_more_up_to_ci_s_cap(self):
        self.assertEqual(offload.memory(['Elarni_API_36_16K']), '9g')
        self.assertEqual(offload.memory(['Elarni_API_36_16K', 'Elarni_API_30']), '14g')
        self.assertEqual(offload.memory(['Elarni_API_36_16K', 'Elarni_API_30', 'Elarni_API_30']), '17g')


class GitHub(unittest.TestCase):
    def test_a_busy_runner_is_named_without_looking_at_runs(self):
        github = FakeGitHub(runners=[runner('elarni-linux-server', busy=True), runner('elarni-windows-vm')])
        self.assertEqual(github.ci(), ['runner elarni-linux-server is busy'])
        self.assertEqual(len(github.calls), 1)

    def test_unexpected_replies_raise(self):
        def missing(*a, **k):
            raise FileNotFoundError('gh')

        def slow(*a, **k):
            raise subprocess.TimeoutExpired('gh', 30)
        for name, run in {'exit code': lambda *a, **k: completed(code=1, stderr='HTTP 401'),
                          'not json': lambda *a, **k: completed('<html>'),
                          'no runners key': lambda *a, **k: completed('{"message": "Not Found"}'),
                          'missing': missing, 'timeout': slow}.items():
            with self.subTest(name), self.assertRaises(offload.Unknown):
                offload.ci_on_server(run=run)


class FakeHost:
    """Docker on the host over ssh: the running containers under the name, and which of them carry the CI label."""

    def __init__(self, running=(), labelled=()):
        self.running, self.labelled, self.calls = list(running), set(labelled), []

    def __call__(self, command, **options):
        self.assertSsh(command)
        args = command[-1].split()[3:]  # after "sudo -n docker"
        self.calls.append(args)
        if args[0] == 'stop':
            self.running = [identifier for identifier in self.running if identifier not in args[1:]]
            return completed()
        if args[0] == 'ps':
            shown = [identifier for identifier in self.running if 'label=elarni.ci' not in args or identifier in self.labelled]
            return completed('\n'.join(shown) + '\n')
        raise AssertionError(args)

    @staticmethod
    def assertSsh(command):
        assert command[:4] == ['ssh', '-n', '-o', 'BatchMode=yes'] and HOST in command and command[-1].startswith('sudo -n docker '), command


class Stopping(unittest.TestCase):
    def test_stops_the_manual_container(self):
        host = FakeHost(running=['abc'])
        self.assertEqual(offload.stop_ours(HOST, run=host), ['abc'])
        self.assertIn(['stop', 'abc'], host.calls)

    def test_leaves_a_ci_job_s_container_running(self):
        host = FakeHost(running=['abc'], labelled=['abc'])
        self.assertEqual(offload.stop_ours(HOST, run=host), [])
        self.assertNotIn('stop', [call[0] for call in host.calls])

    def test_an_unreachable_host_stops_nothing_and_says_the_container_is_in_use(self):
        def unreachable(*a, **k):
            raise subprocess.TimeoutExpired('ssh', 60)
        self.assertEqual(offload.stop_ours(HOST, run=unreachable), [])
        self.assertTrue(offload.container_in_use(HOST, run=unreachable))
        self.assertTrue(offload.container_in_use(HOST, run=lambda *a, **k: completed(code=255)))
        self.assertFalse(offload.container_in_use(HOST, run=lambda *a, **k: completed('\n')))


class Watching(unittest.TestCase):
    def offloaded(self, ci_answers, finishes_by_itself=False):
        """ci_answers: what each look at CI returns (a FakeGitHub, whose answer is taken, or an exception)."""
        """Run offload() with a fake check-linux-container that runs until the watcher stops it (or ends by itself)."""
        answers = list(ci_answers)
        stopped, looked = threading.Event(), threading.Event()
        seen = {'looks': 0}

        def runs():
            seen['looks'] += 1
            if seen['looks'] >= 3:
                looked.set()
            answer = answers.pop(0) if answers else answers_last
            if isinstance(answer, Exception):
                raise answer
            return answer.ci()
        answers_last = ci_answers[-1] if ci_answers else FakeGitHub()

        def stop(host):
            stopped.set()
            return ['abc']

        def record(command, root):
            seen['command'] = command
            seen['memory'] = os.environ.get('ELARNI_LINUX_MEMORY')
            if finishes_by_itself:
                looked.wait(10)  # the watcher looked at GitHub a few times meanwhile
                return 0
            return 137 if stopped.wait(10) else 0
        with tempfile.TemporaryDirectory() as root:
            with contextlib.redirect_stdout(io.StringIO()):
                code, ci = offload.offload(['--avd', 'Elarni_API_36_16K', '--case', 'native'], ['Elarni_API_36_16K'], HOST, root,
                                           record=record, ci=runs, stop=stop, poll=0.01, stop_poll=0.01)
        return code, ci, seen, stopped.is_set()

    def test_a_ci_start_stops_the_container_and_names_the_run(self):
        busy = FakeGitHub(runners=[runner('elarni-linux-server', busy=True), runner('elarni-windows-vm')])
        code, ci, seen, stopped = self.offloaded([FakeGitHub(), FakeGitHub(), busy])
        self.assertTrue(stopped)
        self.assertEqual(code, 137)
        self.assertEqual(ci, 'runner elarni-linux-server is busy')

    def test_a_hosted_only_run_is_no_ci_start(self):
        hosted = FakeGitHub(runs=[{'databaseId': 5, 'workflowName': 'CodeQL', 'status': 'queued'}],
                            jobs={5: [job('Analyze (go)', 'queued', 'ubuntu-latest')]})
        code, ci, seen, stopped = self.offloaded([hosted], finishes_by_itself=True)
        self.assertGreaterEqual(seen['looks'], 3)
        self.assertFalse(stopped)
        self.assertEqual((code, ci), (0, None))

    def test_a_failed_look_at_github_is_no_ci_start(self):
        code, ci, seen, stopped = self.offloaded([offload.Unknown('HTTP 502')], finishes_by_itself=True)
        self.assertGreaterEqual(seen['looks'], 3)
        self.assertFalse(stopped)
        self.assertEqual((code, ci), (0, None))

    def test_the_container_runs_check_android_as_ci_does_with_the_memory_cap(self):
        previous = os.environ.get('ELARNI_LINUX_MEMORY')
        with mock.patch.dict(os.environ):
            os.environ.pop('ELARNI_POLICY_RELEASE', None)
            _, _, seen, _ = self.offloaded([FakeGitHub()], finishes_by_itself=True)
        command = seen['command']
        self.assertEqual(command[2:6], ['--host', HOST, '--', 'bash'])
        self.assertTrue(Path(command[1]).as_posix().endswith('scripts/check-linux-container'), command[1])
        self.assertEqual(command[-1], 'set -e; python scripts/prepare-android-linux --emulators; '
                                      'python scripts/check-android --avd Elarni_API_36_16K --case native')
        self.assertEqual(seen['memory'], '9g')
        self.assertEqual(os.environ.get('ELARNI_LINUX_MEMORY'), previous)

    def test_an_asked_for_release_stage_reaches_the_container(self):
        for stage in ('legacy', 'fixed', 'groups'):
            with self.subTest(stage), mock.patch.dict(os.environ, ELARNI_POLICY_RELEASE=stage):
                _, _, seen, _ = self.offloaded([FakeGitHub()], finishes_by_itself=True)
                self.assertTrue(seen['command'][-1].endswith(
                    f'; ELARNI_POLICY_RELEASE={stage} python scripts/check-android --avd Elarni_API_36_16K --case native'))


class Fallback(unittest.TestCase):
    """run_or_return: exits with the server's code, or returns so check-android waits for a slot here."""

    def run_it(self, code, ci):
        calls = []
        original = (offload.decide, offload.offload)
        offload.decide = lambda args, environ: (True, 'goes to the server')
        offload.offload = lambda argv, avds, host, root: calls.append(argv) or (code, ci)
        environ = os.environ.get('ELARNI_LINUX_HOST')
        os.environ['ELARNI_LINUX_HOST'] = HOST
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                offload.run_or_return(arguments(), ['--avd', 'Elarni_API_36_16K'], Path('.'))
            return 'returned'
        except SystemExit as exit:
            return exit.code
        finally:
            offload.decide, offload.offload = original
            if environ is None:
                os.environ.pop('ELARNI_LINUX_HOST')
            else:
                os.environ['ELARNI_LINUX_HOST'] = environ

    def test_a_ci_start_falls_back_here(self):
        self.assertEqual(self.run_it(137, 'Development checks run 7 (queued)'), 'returned')

    def test_a_container_taken_at_the_start_falls_back_here(self):
        self.assertEqual(self.run_it(125, None), 'returned')

    def test_a_finished_run_exits_with_its_code(self):
        self.assertEqual(self.run_it(0, None), 0)
        self.assertEqual(self.run_it(1, None), 1)


@unittest.skipIf(check_slots.fcntl is None, 'slots need fcntl')
class SlotProbe(unittest.TestCase):
    def test_taken_names_the_holder_only_while_every_slot_is_held_and_leaves_them_free(self):
        with tempfile.TemporaryDirectory() as directory:
            saved = {name: os.environ.pop(name, None) for name in (*check_slots.INSIDE, 'ELARNI_CHECK_SLOTS', 'ELARNI_CHECK_SLOT_DIR')}
            os.environ.update(ELARNI_CHECK_SLOTS='1', ELARNI_CHECK_SLOT_DIR=directory)
            try:
                self.assertIsNone(check_slots.taken())
                # The probe released its lock: a run can still take the slot.
                holder = subprocess.Popen([sys.executable, '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import check_slots\n'
                                           'with check_slots.held("holder test"):\n print("held", flush=True); sys.stdin.read()',
                                           str(Path(__file__).resolve().parent)],
                                          env={**os.environ}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                self.addCleanup(holder.stdout.close)
                self.addCleanup(holder.wait)
                self.addCleanup(holder.stdin.close)
                self.assertEqual(holder.stdout.readline().strip(), 'held')
                self.assertIn('holder test', check_slots.taken())
                os.environ['ELARNI_CHECK_REPORT'] = 'inside'
                self.assertIsNone(check_slots.taken())  # a run's own slot covers what it starts
            finally:
                for name in (*check_slots.INSIDE, 'ELARNI_CHECK_SLOTS', 'ELARNI_CHECK_SLOT_DIR'):
                    os.environ.pop(name, None)
                os.environ.update({name: value for name, value in saved.items() if value is not None})


if __name__ == '__main__':
    unittest.main()
