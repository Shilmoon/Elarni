"""Start and stop the CI simulator through scripts/ci-simulator and the simulator steps of checks.yml, against a
stand-in xcrun whose calls succeed, fail or hang in turn, with time budgets of seconds. No simulator is touched."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from ci_routing_test import step

SCRIPTS = Path(__file__).resolve().parent
CI, PERSONAL = 'C1C1C1C1-0000-4000-8000-000000000001', 'B0B0B0B0-0000-4000-8000-000000000002'
START, STOP = 2, 1
BOOT, STATUS, SHUTDOWN = ['boot', CI], ['bootstatus', CI, '-b'], ['shutdown', CI]

# xcrun as the steps call it: "simctl <verb> ...". FAKE_PLAN lists what a verb's calls do in turn: ok, fail or hang.
FAKE_XCRUN = '''
import json, os, sys, time
args, log = sys.argv[1:], os.environ['FAKE_LOG']
earlier = [json.loads(line) for line in open(log)] if os.path.exists(log) else []
with open(log, 'a') as out:
    out.write(json.dumps(args) + '\\n')
if args[:2] == ['simctl', 'list']:
    devices = [{'name': 'iPhone 17 Pro', 'udid': os.environ['FAKE_PERSONAL'], 'state': 'Booted', 'isAvailable': True},
               {'name': 'Elarni CI iPhone', 'udid': os.environ['FAKE_CI'], 'state': 'Booted', 'isAvailable': True}]
    print(json.dumps({'devices': {'com.apple.CoreSimulator.SimRuntime.iOS-26-1': devices}}))
    sys.exit(0)
plan = json.loads(os.environ['FAKE_PLAN']).get(args[1], [])
count = sum(1 for call in earlier if call[1:2] == args[1:2])
action = plan[count] if count < len(plan) else 'ok'
if action == 'hang':
    time.sleep(60)
sys.exit(1 if action == 'fail' else 0)
'''


@unittest.skipIf(sys.platform == 'win32', 'the simulator steps run on macOS runners')
class CiSimulator(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-simulator-')
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        (self.dir / 'bin').mkdir()
        xcrun = self.dir / 'bin' / 'xcrun'
        xcrun.write_text(f'#!{sys.executable}\n{FAKE_XCRUN}')
        xcrun.chmod(0o755)

    def run_with(self, command, plan, env=(), cwd=None):
        """The result, the simctl calls naming a device (without "simctl") and the seconds it took."""
        log = self.dir / 'xcrun.log'
        log.unlink(missing_ok=True)
        environment = dict(os.environ, PATH=f'{self.dir / "bin"}{os.pathsep}{os.environ["PATH"]}', FAKE_LOG=str(log),
                           FAKE_CI=CI, FAKE_PERSONAL=PERSONAL, FAKE_PLAN=json.dumps(plan),
                           ELARNI_SIMULATOR_START_SECONDS=str(START), ELARNI_SIMULATOR_STOP_SECONDS=str(STOP), **dict(env))
        started = time.monotonic()
        result = subprocess.run(command, env=environment, cwd=cwd, capture_output=True, text=True, timeout=30)
        took = time.monotonic() - started
        calls = [json.loads(line)[1:] for line in log.read_text().splitlines()] if log.exists() else []
        calls = [call for call in calls if call[0] != 'list']
        for call in calls:
            self.assertIn(call[0], ('boot', 'bootstatus', 'shutdown'), 'only the chosen device is started or stopped')
            self.assertEqual(call[1:2], [CI], f'a call left the CI simulator: {call}')
        return result, calls, took

    def helper(self, *args, plan=None):
        return self.run_with([sys.executable, str(SCRIPTS / 'ci-simulator'), *args, CI], plan or {})

    def test_the_local_mac_recovers_sooner_than_a_cold_hosted_runner(self):
        main = runpy.run_path(str(SCRIPTS / 'ci-simulator'))['main']
        for runner, seconds in [('self-hosted', 120), ('github-hosted', 600)]:
            with self.subTest(runner), patch.dict(os.environ, {'RUNNER_ENVIRONMENT': runner}, clear=True):
                with patch('subprocess.run') as run:
                    run.return_value.returncode = 0
                    self.assertEqual(main(['boot', CI]), 0)
                    self.assertEqual(run.call_args_list[0].kwargs['timeout'], seconds)

    def test_a_device_group_is_never_passed_to_simctl(self):
        for action in ('boot', 'shutdown'):
            with self.subTest(action):
                result, calls, _ = self.run_with([sys.executable, str(SCRIPTS / 'ci-simulator'), action, 'all'], {})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_a_ready_simulator_is_started_once(self):
        result, calls, _ = self.helper('boot')
        self.assertEqual((result.returncode, calls), (0, [BOOT, STATUS]), result.stdout + result.stderr)

    def test_a_booted_simulator_stuck_waiting_on_its_system_app_is_restarted_once(self):
        # PR #375: "boot" refused an already booted device and bootstatus waited for 84 minutes.
        result, calls, took = self.helper('boot', plan={'boot': ['fail'], 'bootstatus': ['hang']})
        self.assertEqual((result.returncode, calls), (0, [BOOT, STATUS, SHUTDOWN, BOOT, STATUS]), result.stderr)
        self.assertGreaterEqual(took, START)
        self.assertIn('::warning::', result.stdout)

    def test_a_boot_that_never_returns_counts_as_a_startup_timeout(self):
        result, calls, _ = self.helper('boot', plan={'boot': ['hang']})
        self.assertEqual((result.returncode, calls), (0, [BOOT, SHUTDOWN, BOOT, STATUS]), result.stderr)

    def test_a_second_startup_timeout_fails_after_the_one_restart(self):
        result, calls, took = self.helper('boot', plan={'bootstatus': ['hang', 'hang', 'ok']})
        self.assertEqual((result.returncode, calls), (1, [BOOT, STATUS, SHUTDOWN, BOOT, STATUS]))
        self.assertLess(took, 4 * START)
        self.assertIn(f'::error::Simulator {CI} was not ready', result.stdout)

    def test_a_failed_readiness_check_fails_at_once_without_a_restart(self):
        result, calls, _ = self.helper('boot', plan={'bootstatus': ['fail']})
        self.assertEqual((result.returncode, calls), (1, [BOOT, STATUS]))
        self.assertIn('::error::', result.stdout)

    def test_a_shutdown_that_hangs_during_the_restart_fails_without_another_boot(self):
        result, calls, _ = self.helper('boot', plan={'bootstatus': ['hang'], 'shutdown': ['hang']})
        self.assertEqual((result.returncode, calls), (1, [BOOT, STATUS, SHUTDOWN]))
        self.assertIn('::error::', result.stdout)

    def test_cleanup_stops_only_the_ci_simulator_and_gives_up_after_its_budget(self):
        self.assertEqual(self.helper('shutdown')[1], [SHUTDOWN])
        result, calls, took = self.helper('shutdown', plan={'shutdown': ['hang']})
        self.assertEqual((result.returncode, calls), (1, [SHUTDOWN]))
        self.assertLess(took, 4 * STOP)
        self.assertIn('::warning::', result.stdout)

    def workflow_step(self, name, env, plan=None, tests_exit=0):
        """Run a checks.yml step with bash -eo pipefail, as the job's shell, in a checkout with a stand-in check-ios."""
        defaults, script = step('checks.yml', f'name: {name}')
        checkout = self.dir / 'checkout'
        shutil.rmtree(checkout, ignore_errors=True)
        (checkout / 'scripts').mkdir(parents=True)
        shutil.copy(SCRIPTS / 'ci-simulator', checkout / 'scripts')
        (checkout / 'scripts' / 'check-ios').write_text(f'echo "$*" >> ../tests.log\nexit {tests_exit}\n')
        (self.dir / 'tests.log').unlink(missing_ok=True)
        (self.dir / 'output').write_text('')
        env = {**defaults, 'GITHUB_OUTPUT': str(self.dir / 'output'), **env}
        result, calls, _ = self.run_with(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
                                         plan or {}, env, cwd=checkout)
        tests = (self.dir / 'tests.log').read_text().splitlines() if (self.dir / 'tests.log').exists() else []
        return result, calls, tests, (self.dir / 'output').read_text()

    def test_pull_requests_run_the_unit_tests_and_other_runs_every_test_on_the_ci_simulator(self):
        for ui, tests in (('false', [f'--unit {CI}']), ('true', [CI])):
            result, calls, ran, output = self.workflow_step('iOS tests on Simulator', {'IOS_UI': ui})
            self.assertEqual((result.returncode, calls, ran), (0, [BOOT, STATUS], tests), result.stdout + result.stderr)
            self.assertEqual(output, f'udid={CI}\n')

    def test_the_step_restarts_a_stuck_simulator_once_and_then_runs_the_tests(self):
        result, calls, ran, _ = self.workflow_step('iOS tests on Simulator', {'IOS_UI': 'false'},
                                                   plan={'bootstatus': ['hang']})
        self.assertEqual((result.returncode, calls), (0, [BOOT, STATUS, SHUTDOWN, BOOT, STATUS]), result.stderr)
        self.assertEqual(ran, [f'--unit {CI}'])

    def test_failing_tests_fail_the_step_once(self):
        result, calls, ran, _ = self.workflow_step('iOS tests on Simulator', {'IOS_UI': 'true'}, tests_exit=1)
        self.assertEqual((result.returncode, calls, ran), (1, [BOOT, STATUS], [CI]))

    def test_a_simulator_that_cannot_start_fails_the_step_before_the_tests_and_is_still_cleaned_up(self):
        result, calls, ran, output = self.workflow_step('iOS tests on Simulator', {'IOS_UI': 'false'},
                                                        plan={'bootstatus': ['fail']})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((calls, ran, output), ([BOOT, STATUS], [], f'udid={CI}\n'))
        result, calls, _, _ = self.workflow_step('Shut the simulator down', {'UDID': CI}, plan={'shutdown': ['fail']})
        self.assertEqual((result.returncode, calls), (0, [SHUTDOWN]), result.stderr)


if __name__ == '__main__':
    unittest.main()
