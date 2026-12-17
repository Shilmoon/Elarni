"""Exercise check-android's verdict through a fake adb: every suite failure fails the run while isolated reruns diagnose FLAKY vs FAILED."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name('check-android').resolve()
TEST = 'com.elarni.AndroidUIE2E#slowButton'
# Stands in for adb on two emulators. FAKE_ADB_<serial digits> says how the instrumented test ends there:
# "pass", "flaky" (fails once, then passes), "failed" (fails every time) or "short" (fails once, passes alone,
# but its suite ran fewer tests than it has).
FAKE_ADB = r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
if sys.argv[1:] == ['devices']:
    print('List of devices attached\nemulator-5554\tdevice\nemulator-5556\tdevice\nemulator-5558\tdevice')
    sys.exit()
serial, command = sys.argv[2], sys.argv[3:]
api30 = serial == 'emulator-5554' and not os.environ.get('FAKE_ALL_API36')
text = ' '.join(command)
if command[:3] == ['emu', 'avd', 'name']:
    print('Elarni_API_30' if api30 else 'Elarni_API_36_16K')
elif '===DIAG===' in text:
    print('===DIAG_BOOT===')
    print('sys.boot_completed=1')
    print('===DIAG_WIN===')
    print('mCurrentFocus=Window{5468758 u0 Application Not Responding: com.android.systemui}')
    print('===DIAG_LOGCAT===')
    print('12-16 19:31:11.000  999  999 I ChatApp: private user text')
    print('12-16 19:31:11.268  845 1181 E ClipboardService: Denying clipboard access to com.elarni.debug, application is not in focus')
    print('12-16 19:31:12.672 6631 6646 E AndroidRuntime: FATAL EXCEPTION: Instr: androidx.test.runner.AndroidJUnitRunner')
elif 'sys.boot_completed' in text:
    print('1')
elif 'ro.build.version.sdk' in text:
    print('30' if api30 else '36')
elif 'PAGESIZE' in text:
    print('4096' if api30 else '16384')
elif 'dumpsys SurfaceFlinger' in text:
    print('GLES: Google (Google SwiftShader), OpenGL ES 3.2')
elif 'am instrument' in text:
    if os.environ.get('FAKE_FULL_SHARD_METHODS'):
        import re as _re
        cls = _re.search(r'-e class (\S+)', text).group(1).strip("'")
        ns = _re.search(r'numShards (\d+)', text)
        si = _re.search(r'shardIndex (\d+)', text)
        num_shards = int(ns.group(1)) if ns else 1
        shard_idx = int(si.group(1)) if si else 0
        counts = {'com.elarni.AndroidE2E': 82, 'com.elarni.AndroidUIE2E': 68}
        if cls in counts:
            methods = [f'm_{i}' for i in range(counts[cls]) if i % num_shards == shard_idx]
            with open(Path(os.environ['FAKE_ADB_STATE']) / 'ran-methods.txt', 'a') as logf:
                for m in methods:
                    logf.write(f'{serial} {cls}#{m}\n')
            for m in methods:
                print(f'INSTRUMENTATION_STATUS: class={cls}\nINSTRUMENTATION_STATUS: test={m}\nINSTRUMENTATION_STATUS_CODE: 0')
            print(f'\nOK ({len(methods)} tests)\n\nINSTRUMENTATION_CODE: -1')
        else:
            with open(Path(os.environ['FAKE_ADB_STATE']) / 'ran-extras.txt', 'a') as logf:
                logf.write(f'{serial} {cls}\n')
            print('INSTRUMENTATION_STATUS_CODE: 0\n\nOK (1 test)\n\nINSTRUMENTATION_CODE: -1')
    elif 'f_leaveEncryptedCatalogForProcessRestart' in text:
        leave_mode = os.environ.get('FAKE_ADB_LEAVE', 'pass')
        if leave_mode == 'crash':
            print('INSTRUMENTATION_STATUS: class=com.elarni.AndroidE2E\nINSTRUMENTATION_STATUS: test=f_leaveEncryptedCatalogForProcessRestart')
            print('INSTRUMENTATION_STATUS_CODE: -2\n\nFAILURES!!!\nTests run: 0,  Failures: 1\n\nINSTRUMENTATION_CODE: -1')
        else:
            print('INSTRUMENTATION_STATUS: class=com.elarni.AndroidE2E\nINSTRUMENTATION_STATUS: test=f_leaveEncryptedCatalogForProcessRestart')
            print('INSTRUMENTATION_STATUS_CODE: 0\n\nOK (1 test)\n\nINSTRUMENTATION_CODE: -1')
    elif 'com.elarni.AndroidE2E' in text and 'notClass' in text:
        print('INSTRUMENTATION_STATUS: class=com.elarni.AndroidE2E\nINSTRUMENTATION_STATUS: test=a_shard')
        print('INSTRUMENTATION_STATUS_CODE: 0\n\nOK (38 tests)\n\nINSTRUMENTATION_CODE: -1')
    elif any(cls in text for cls in ('AndroidRestartE2E', 'AndroidJournalSeedE2E', 'e_geofileOverTheCoreLimitIsReducedOrRefused')):
        print('INSTRUMENTATION_STATUS_CODE: 0\n\nOK (1 test)\n\nINSTRUMENTATION_CODE: -1')
    else:
        mode = os.environ.get('FAKE_ADB_' + serial[-4:], 'pass')
        counter = Path(os.environ['FAKE_ADB_STATE']) / serial
        runs = int(counter.read_text()) if counter.exists() else 0
        counter.write_text(str(runs + 1))
        print('INSTRUMENTATION_STATUS: class=com.elarni.AndroidUIE2E\nINSTRUMENTATION_STATUS: test=slowButton')
        if mode == 'pass' or mode in ('flaky', 'short') and runs:
            print('INSTRUMENTATION_STATUS_CODE: 0\n\nOK (1 test)\n\nINSTRUMENTATION_CODE: -1')
        else:
            ran = 0 if mode == 'short' else 1
            print(f'INSTRUMENTATION_STATUS_CODE: -2\n\nFAILURES!!!\nTests run: {ran},  Failures: 1\n\nINSTRUMENTATION_CODE: -1')
'''


@unittest.skipIf(os.name == 'nt', 'the fake adb is a POSIX executable')
class AcceptanceVerdict(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-android-')
        self.addCleanup(temporary.cleanup)
        self.sdk = Path(temporary.name).resolve()
        (self.sdk / 'platform-tools').mkdir()
        (self.sdk / 'state').mkdir()
        self.report_dir = self.sdk / 'report'
        self.report_dir.mkdir()
        (self.sdk / 'platform-tools/adb').write_text(FAKE_ADB)
        (self.sdk / 'platform-tools/adb').chmod(0o755)
        # A machine set up for a Windows host's emulators (android/README.md) has this set, and the script would then
        # run that host's adb.exe instead of the fake one: fake_environment() must clear it.
        patch = mock.patch.dict(os.environ, ELARNI_ANDROID_WINDOWS_SDK='/mnt/c/Android/Sdk')
        patch.start()
        self.addCleanup(patch.stop)

    def fake_environment(self, **extra):
        # ELARNI_CHECK_REPORT set to a temp report directory: tests never leak diagnostics into the repo.
        env = dict(os.environ, ANDROID_HOME=str(self.sdk), FAKE_ADB_STATE=str(self.sdk / 'state'),
                   ELARNI_CHECK_REPORT=str(self.report_dir), ELARNI_ANDROID_WINDOWS_SDK='')
        env.update(extra)
        return env

    def check(self, *serials, **modes):
        env = self.fake_environment(**{f'FAKE_ADB_{serial[-4:]}': mode for serial, mode in modes.items()})
        command = [sys.executable, str(SCRIPT), '--skip-build', '--case', 'ui', '--test-method', 'slowButton']
        for serial in serials:
            command += ['--serial', serial.replace('_', '-')]
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
        return result.returncode, result.stdout + result.stderr

    def test_a_passing_run_passes(self):
        code, output = self.check('emulator_5554')
        self.assertEqual(code, 0, output)
        self.assertIn('Android acceptance passed on Elarni_API_30', output)
        self.assertNotIn('FLAKY', output)

    def test_a_test_that_passes_when_rerun_alone_is_reported_as_flaky_and_still_fails_the_run(self):
        code, output = self.check('emulator_5554', emulator_5554='flaky')
        self.assertEqual(code, 1, output)
        self.assertIn(f'FLAKY {TEST}: failed, then passed when rerun alone', output)
        self.assertIn('Android acceptance failed on Elarni_API_30', output)
        self.assertNotIn('Android acceptance passed on Elarni_API_30', output)

    def test_a_test_that_fails_again_alone_fails_the_run(self):
        code, output = self.check('emulator_5554', emulator_5554='failed')
        self.assertEqual(code, 1, output)
        self.assertIn(f'FAILED {TEST}: failed again when rerun alone', output)
        self.assertIn('Android acceptance failed on Elarni_API_30', output)

    def test_a_suite_that_ran_too_few_tests_fails_the_run_even_when_its_failed_test_passes_alone(self):
        code, output = self.check('emulator_5554', emulator_5554='short')
        self.assertEqual(code, 1, output)
        self.assertIn('INCOMPLETE', output)

    def test_several_emulators_pass_together_when_every_suite_passes(self):
        code, output = self.check('emulator_5554', 'emulator_5556')
        self.assertEqual(code, 0, output)
        self.assertIn('Summary: every suite passed', output)
        self.assertNotIn('FLAKY', output)

    def test_several_emulators_fail_when_one_has_a_test_that_passes_only_alone(self):
        code, output = self.check('emulator_5554', 'emulator_5556', emulator_5556='flaky')
        self.assertEqual(code, 1, output)
        self.assertIn('Summary: 1 run(s) failed; 1 test(s) failed and then passed when rerun alone', output)
        self.assertIn(f'Elarni_API_36_16K emulator-5556: FLAKY {TEST}: failed, then passed when rerun alone', output)

    def test_several_emulators_fail_when_one_has_a_test_that_fails_again(self):
        code, output = self.check('emulator_5554', 'emulator_5556', emulator_5554='flaky', emulator_5556='failed')
        self.assertEqual(code, 1, output)
        self.assertIn('Summary: 2 run(s) failed; 1 test(s) failed and then passed when rerun alone', output)
        self.assertIn(f'Elarni_API_36_16K emulator-5556: FAILED {TEST}', output)
        self.assertIn(f'Elarni_API_30 emulator-5554: FLAKY {TEST}', output)

    def test_leave_shard_count_emitted_only_when_leave_executed_one_test(self):
        def run_shard(leave_mode):
            env = self.fake_environment(FAKE_ADB_LEAVE=leave_mode)
            command = [sys.executable, str(SCRIPT), '--skip-build', '--case', 'catalog',
                       '--serial', 'emulator-5554', '--shard', '0/2']
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
            return result.returncode, result.stdout + result.stderr

        code, output = run_shard('pass')
        self.assertEqual(code, 0, output)
        self.assertIn('elarni-ran com.elarni.AndroidE2E=1', output)

        code, output = run_shard('crash')
        self.assertEqual(code, 1, output)
        self.assertNotIn('elarni-ran com.elarni.AndroidE2E=1', output)

    def test_child_and_parent_emit_monotonic_timings_and_keep_flaky_markers_parseable(self):
        code, output = self.check('emulator_5554', 'emulator_5556', emulator_5556='flaky')
        self.assertEqual(code, 1, output)
        self.assertIn('Child timing (emulator-5554', output)
        self.assertIn('Child timing (emulator-5556', output)
        self.assertIn('Timing summary:', output)
        self.assertIn('Summary: 1 run(s) failed; 1 test(s) failed and then passed when rerun alone', output)
        self.assertIn(f'Elarni_API_36_16K emulator-5556: FLAKY {TEST}: failed, then passed when rerun alone', output)

    def test_failed_child_captures_bounded_diagnostics_in_report_without_secrets(self):
        report_dir = Path(tempfile.mkdtemp(prefix='elarni-report-'))
        self.addCleanup(lambda: subprocess.run(['rm', '-rf', str(report_dir)]))
        env = self.fake_environment(FAKE_ADB_5554='failed', ELARNI_CHECK_REPORT=str(report_dir),
                                    ELARNI_SECRET_CANARY='secret-env-value-xyz')
        command = [sys.executable, str(SCRIPT), '--skip-build', '--case', 'ui', '--test-method', 'slowButton',
                   '--serial', 'emulator-5554']
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 1, output)
        self.assertIn('Denying clipboard access to com.elarni.debug', output)
        self.assertIn('FATAL EXCEPTION', output)
        self.assertNotIn('private user text', output)
        self.assertNotIn('secret-env-value-xyz', output)
        diag_file = report_dir / 'android-diagnostics/emulator-5554-child-failure-diagnostics.txt'
        self.assertTrue(diag_file.is_file(), output)

    def test_three_same_avd_workers_run_each_catalog_and_ui_method_once_and_preserve_extras(self):
        for case, expected_methods, expected_extras in (
            ('catalog', {f'com.elarni.AndroidE2E#m_{i}' for i in range(82)}, [
                'emulator-5554 com.elarni.AndroidE2E#f_leaveEncryptedCatalogForProcessRestart',
                'emulator-5554 com.elarni.AndroidRestartE2E',
                'emulator-5554 com.elarni.AndroidJournalSeedE2E',
                'emulator-5554 com.elarni.AndroidRestartE2E',
                'emulator-5554 com.elarni.AndroidE2E#e_geofileOverTheCoreLimitIsReducedOrRefused',
            ]),
            ('ui', {f'com.elarni.AndroidUIE2E#m_{i}' for i in range(68)}, []),
        ):
            for fname in ('ran-methods.txt', 'ran-extras.txt'):
                (self.sdk / 'state' / fname).unlink(missing_ok=True)
            env = self.fake_environment(FAKE_ALL_API36='1', FAKE_FULL_SHARD_METHODS='1')
            command = [sys.executable, str(SCRIPT), '--skip-build', '--case', case,
                       '--serial', 'emulator-5554', '--serial', 'emulator-5556', '--serial', 'emulator-5558']
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn('Summary: every suite passed', output)
            ran = [line.split(' ', 1)[1] for line in (self.sdk / 'state/ran-methods.txt').read_text().splitlines()]
            self.assertEqual(len(ran), len(expected_methods), output)
            self.assertEqual(set(ran), expected_methods, output)
            extras = (self.sdk / 'state/ran-extras.txt').read_text().splitlines() if (self.sdk / 'state/ran-extras.txt').exists() else []
            self.assertEqual(extras, expected_extras, output)
        script_text = SCRIPT.read_text()
        self.assertIn("EXPECTED = {'com.elarni.AndroidE2E': 83, 'com.elarni.AndroidUIE2E': 68, 'com.elarni.AndroidVpnE2E': 32}", script_text)


if __name__ == '__main__':
    unittest.main()
