"""Rerun the Go tests that failed, once, through a stand-in for `go test -json`."""
import contextlib
import importlib.machinery
import importlib.util
import io
from pathlib import Path
import unittest

SCRIPT = Path(__file__).with_name('go-test-retry').resolve()
PKG, OTHER = 'github.com/xtls/libxray/xray', 'github.com/xtls/libxray/dns'


def load():
    loader = importlib.machinery.SourceFileLoader('go_test_retry', str(SCRIPT))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader('go_test_retry', loader))
    loader.exec_module(module)
    return module


def test(package, name, action, *lines):
    """The events go test -json writes for one test: its output lines, then its result."""
    return [{'Package': package, 'Test': name, 'Action': 'output', 'Output': line + '\n'} for line in lines] + \
        [{'Package': package, 'Test': name, 'Action': action}]


def package(name, action, *lines):
    return [{'Package': name, 'Action': 'output', 'Output': line + '\n'} for line in lines] + [{'Package': name, 'Action': action}]


class GoTestRetry(unittest.TestCase):
    def setUp(self):
        self.module = load()
        self.calls, self.runs = [], []
        self.module.go_test = self.go_test

    def go_test(self, arguments):
        self.calls.append(arguments)
        return iter(self.runs.pop(0))

    def run_main(self, *argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = self.module.main(list(argv))
        return code, output.getvalue()

    def test_a_pass_prints_what_go_test_prints_without_v(self):
        self.runs = [test(PKG, 'TestA', 'pass', '=== RUN   TestA', '    a_test.go:9: chatter', '--- PASS: TestA (0.01s)')
                     + package(PKG, 'pass', '2026/12/05 [Debug] logged outside a test', 'PASS', 'ok  \tgithub.com/xtls/libxray/xray\t0.2s')
                     + package(OTHER, 'skip', '?   \tgithub.com/xtls/libxray/dns\t[no test files]')]
        code, output = self.run_main('-race', './Vendor/libXray/xray')
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [['-race', './Vendor/libXray/xray']])
        self.assertIn('ok  \tgithub.com/xtls/libxray/xray', output)
        self.assertNotIn('chatter', output)
        self.assertNotIn('=== RUN', output)
        self.assertNotIn('FLAKY', output)
        self.assertNotIn('logged outside a test', output)
        self.assertNotIn('PASS', output)
        self.assertIn('[no test files]', output)

    def test_a_test_that_passes_when_rerun_is_flaky_and_only_it_reruns(self):
        self.runs = [test(PKG, 'TestA', 'pass') + test(PKG, 'TestB', 'fail', '=== RUN   TestB', '    b_test.go:7: late', '--- FAIL: TestB (10.6s)')
                     + package(PKG, 'fail', 'FAIL', 'FAIL\tgithub.com/xtls/libxray/xray\t11s')
                     + test(OTHER, 'TestC', 'pass') + package(OTHER, 'pass', 'ok  \tgithub.com/xtls/libxray/dns\t1s'),
                     test(PKG, 'TestB', 'pass') + package(PKG, 'pass', 'ok  \tgithub.com/xtls/libxray/xray\t10s')]
        code, output = self.run_main('-tags=elarni_recording', './Vendor/libXray/xray', './Vendor/libXray/dns')
        self.assertEqual(code, 0)
        self.assertEqual(self.calls[1], ['-tags=elarni_recording', '-count=1', '-run=^(TestB)$', PKG])
        # The first failure stays in the log, where flaky-report reads its name.
        self.assertIn('    b_test.go:7: late\n--- FAIL: TestB (10.6s)\n', output)
        self.assertIn('FLAKY TestB: failed in github.com/xtls/libxray/xray, then passed when rerun\n', output)

    def test_a_test_that_fails_again_fails_the_run(self):
        failing = test(PKG, 'TestB', 'fail', '--- FAIL: TestB (0.1s)') + package(PKG, 'fail', 'FAIL\tgithub.com/xtls/libxray/xray\t1s')
        self.runs = [failing, failing]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn('FLAKY', output)
        self.assertEqual(output.count('--- FAIL: TestB'), 2)

    def test_a_failed_subtest_reruns_its_top_level_test(self):
        self.runs = [test(PKG, 'TestD/quic', 'fail', '    --- FAIL: TestD/quic (0.0s)') + test(PKG, 'TestD', 'fail', '--- FAIL: TestD (0.0s)')
                     + package(PKG, 'fail'),
                     test(PKG, 'TestD', 'pass') + package(PKG, 'pass')]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 0)
        self.assertEqual(self.calls[1], ['-count=1', '-run=^(TestD)$', PKG])
        self.assertIn('    --- FAIL: TestD/quic', output)

    def test_a_build_failure_is_not_rerun(self):
        self.runs = [[{'ImportPath': PKG + ' [' + PKG + '.test]', 'Action': 'build-output', 'Output': 'failover.go:3:1: syntax error\n'},
                      {'ImportPath': PKG + ' [' + PKG + '.test]', 'Action': 'build-fail'},
                      {'Package': PKG, 'Action': 'output', 'Output': 'FAIL\tgithub.com/xtls/libxray/xray [build failed]\n'},
                      {'Package': PKG, 'Action': 'fail', 'FailedBuild': PKG + ' [' + PKG + '.test]'}]]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertIn('failover.go:3:1: syntax error', output)

    def test_a_package_that_failed_outside_its_tests_reruns_whole(self):
        # A panic in TestMain, or a timeout, fails the package with no failed test.
        self.runs = [package(PKG, 'fail', 'panic: test timed out after 10m0s', 'FAIL\tgithub.com/xtls/libxray/xray\t600s'),
                     package(PKG, 'pass', 'ok  \tgithub.com/xtls/libxray/xray\t30s')]
        code, output = self.run_main('-race', './Vendor/libXray/xray')
        self.assertEqual(code, 0)
        self.assertEqual(self.calls[1], ['-race', '-count=1', PKG])
        self.assertIn('panic: test timed out', output)
        self.assertIn('FLAKY github.com/xtls/libxray/xray: failed, then passed when rerun', output)

    def test_many_failures_are_a_breakage_and_are_not_rerun(self):
        events = []
        for index in range(self.module.MOST_RERUNS + 1):
            events += test(PKG, f'Test{index}', 'fail', f'--- FAIL: Test{index} (0.0s)')
        self.runs = [events + package(PKG, 'fail')]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertIn('not rerun', output)

    def test_output_outside_json_is_kept(self):
        # go writes some errors (a package pattern that matches nothing) as plain text.
        self.runs = [['go: warning: "./nothing/..." matched no packages\n'] + package(PKG, 'pass', 'ok  \tx\t0s')]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 0)
        self.assertIn('matched no packages', output)

    def test_a_failure_without_any_package_result_fails(self):
        # go test can exit before it reports a package: such a run is no pass.
        self.runs = [['go: cannot find main module\n']]
        self.module.go_test = lambda arguments: (self.calls.append(arguments), iter(self.runs.pop(0)))[1]
        self.module.last_exit = lambda: 1
        code, _ = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)


    def test_a_data_race_fails_even_when_the_rerun_is_clean(self):
        self.runs = [test(PKG, 'TestA', 'fail', 'WARNING: DATA RACE', '--- FAIL: TestA (0.0s)') + package(PKG, 'fail'),
                     test(PKG, 'TestA', 'pass') + package(PKG, 'pass')]
        code, output = self.run_main('-race', './Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertIn('data race', output)

    def test_a_run_cut_short_is_not_rerun_into_a_pass(self):
        # go test killed while another package ran: that package never reported.
        self.runs = [test(PKG, 'TestA', 'fail') + package(PKG, 'fail') + [{'Package': OTHER, 'Action': 'start'}],
                     test(PKG, 'TestA', 'pass') + package(PKG, 'pass')]
        self.module.last_exit = lambda: -9
        code, _ = self.run_main('./Vendor/libXray/xray', './Vendor/libXray/dns')
        self.assertNotEqual(code, 0)
        self.assertEqual(len(self.calls), 1)

    def test_a_package_that_timed_out_after_a_failed_test_reruns_whole(self):
        self.runs = [test(PKG, 'TestA', 'fail') + [{'Package': PKG, 'Test': 'TestB', 'Action': 'run'}]
                     + package(PKG, 'fail', 'panic: test timed out after 10m0s'),
                     test(PKG, 'TestA', 'pass') + [{'Package': PKG, 'Test': 'TestB', 'Action': 'run'}] + package(PKG, 'fail')]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertEqual(self.calls[1], ['-count=1', PKG])
        # TestA recovered; the package timed out again and fails the run.
        self.assertIn('FLAKY TestA:', output)
        self.assertNotIn('FLAKY github.com', output)

    def test_each_rerun_test_must_pass_and_each_that_does_is_flaky(self):
        self.runs = [test(PKG, 'TestA', 'fail') + test(PKG, 'TestB', 'fail') + test(PKG, 'TestC', 'fail') + package(PKG, 'fail'),
                     test(PKG, 'TestA', 'pass') + test(PKG, 'TestB', 'skip') + test(PKG, 'TestC', 'fail') + package(PKG, 'fail')]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertIn('FLAKY TestA:', output)
        self.assertNotIn('FLAKY TestB', output)
        self.assertNotIn('FLAKY TestC', output)

    def test_a_skip_on_the_rerun_does_not_clear_a_failure(self):
        self.runs = [test(PKG, 'TestA', 'fail') + package(PKG, 'fail'), test(PKG, 'TestA', 'skip') + package(PKG, 'pass')]
        code, output = self.run_main('./Vendor/libXray/xray')
        self.assertEqual(code, 1)
        self.assertNotIn('FLAKY', output)

if __name__ == '__main__':
    unittest.main()
