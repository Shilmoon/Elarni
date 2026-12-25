"""Rerun the Go tests that failed, once, through a stand-in for `go test -json`; split a package with the real go."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_loader import load_script  # noqa: E402
PKG, OTHER = 'github.com/xtls/libxray/xray', 'github.com/xtls/libxray/dns'


def test(package, name, action, *lines):
    """The events go test -json writes for one test: its output lines, then its result."""
    return [{'Package': package, 'Test': name, 'Action': 'output', 'Output': line + '\n'} for line in lines] + \
        [{'Package': package, 'Test': name, 'Action': action}]


def package(name, action, *lines):
    return [{'Package': name, 'Action': 'output', 'Output': line + '\n'} for line in lines] + [{'Package': name, 'Action': action}]


class GoTestRetry(unittest.TestCase):
    def setUp(self):
        self.module = load_script('go-test-retry')
        self.calls, self.runs = [], []
        self.module.go_test = self.go_test
        self.module.SPLIT = {}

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


# A package whose tests do what $BREAK names. "once" fails only while the file $BROKEN_ONCE is missing, and creates it.
TESTS = """package slow

import (
	"fmt"
	"log"
	"os"
	"testing"
)

func broken(t *testing.T, how string) {
	if os.Getenv("BREAK") != how {
		return
	}
	switch how {
	case "once":
		if _, err := os.Stat(os.Getenv("BROKEN_ONCE")); err != nil {
			os.WriteFile(os.Getenv("BROKEN_ONCE"), nil, 0o600)
			t.Fatal("late")
		}
	case "always":
		t.Fatal("wrong")
	case "race":
		fmt.Println("WARNING: DATA RACE")
		t.Fail()
	case "panic":
		panic("out of order")
	case "exit":
		os.Exit(0)
	case "fatal":
		log.Fatal("no way on")
	}
}

func TestOnce(t *testing.T)   { broken(t, "once") }
func TestAlways(t *testing.T) { broken(t, "always") }
func TestRace(t *testing.T)   { broken(t, "race") }
func TestPanic(t *testing.T)  { broken(t, "panic") }
func TestExit(t *testing.T)   { broken(t, "exit") }
func TestFatal(t *testing.T)  { broken(t, "fatal") }
func TestSkips(t *testing.T)  { t.Skip("not here") }
func TestFolder(t *testing.T) {
	if _, err := os.Stat("slow_test.go"); err != nil {
		t.Fatal(err)
	}
}
func FuzzSeed(f *testing.F) { f.Add(1); f.Fuzz(func(*testing.T, int) {}) }
func Example()              { fmt.Println("said"); /* Output: said */ }
func Example_silent()       { fmt.Println("no output is expected, so it does not run") }
func BenchmarkIdle(b *testing.B) {}
"""


class SplitPackages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Outside the repository a mise shim named go has no version to run, so the tests name its program.
        root = subprocess.run(['go', 'env', 'GOROOT'], cwd=Path(__file__).resolve().parent, check=True, stdout=subprocess.PIPE,
                              text=True).stdout.strip()
        cls.go = str(Path(root, 'bin', 'go.exe' if os.name == 'nt' else 'go'))
        temporary = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.addClassCleanup(temporary.cleanup)
        cls.folder = Path(temporary.name)
        for name, text in {'go.mod': 'module example.test\n\ngo 1.24\n', 'slow/slow_test.go': TESTS,
                           'slow/deep/deep_test.go': 'package deep\n\nimport "testing"\n\nfunc TestDeep(t *testing.T) {}\n',
                           'broken/broken_test.go': 'package broken\n\nfunc TestTypo( {}\n',
                           'wrong/wrong_test.go': 'package wrong\n\nvar word int = "text"\n'}.items():
            (cls.folder / name).parent.mkdir(parents=True, exist_ok=True)
            (cls.folder / name).write_text(text)

    def run_main(self, *argv, how='', cpus=16, **patches):
        module = load_script('go-test-retry')
        module.SPLIT = {'slow': 3, 'broken': 2, 'wrong': 2}
        for name, value in patches.items():
            setattr(module, name, value(getattr(module, name)))
        # GOWORK and GOFLAGS of the caller belong to its own module.
        environment = {'BREAK': how, 'BROKEN_ONCE': str(self.folder / self.id()), 'GOWORK': 'off', 'GOFLAGS': '',
                       'ELARNI_GO': self.go}
        self.calls, go_test = [], module.go_test
        module.go_test = lambda arguments: (self.calls.append(arguments), go_test(arguments))[1]
        output = io.StringIO()
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.folder)
        with contextlib.redirect_stdout(output), mock.patch.dict(os.environ, environment), \
                mock.patch.object(os, 'cpu_count', lambda: cpus):
            code = module.main(list(argv))
        os.chdir(self.folder.parent)  # Windows cannot remove a folder a process stands in.
        return code, output.getvalue()

    def test_a_split_package_prints_one_line_beside_the_others(self):
        code, output = self.run_main('-count=1', './slow', './slow/deep')
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls, [['-count=1', './slow/deep']])
        self.assertRegex(output, r'(?m)^ok  \texample\.test/slow\t[\d.]+s\t\(3 processes\)$')
        self.assertRegex(output, r'(?m)^ok  \texample\.test/slow/deep\t[\d.]+s$')
        self.assertEqual(len(output.splitlines()), 2, output)

    def test_only_the_failed_test_of_a_split_package_reruns(self):
        code, output = self.run_main('./slow', how='once')
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls, [['-count=1', '-run=^(TestOnce)$', 'example.test/slow']])
        self.assertIn('slow_test.go:18: late\n--- FAIL: TestOnce', output)
        self.assertRegex(output, r'(?m)^FAIL\texample\.test/slow\t[\d.]+s\t\(3 processes\)$')
        self.assertIn('FLAKY TestOnce: failed in example.test/slow, then passed when rerun\n', output)

    def test_a_split_test_that_fails_again_fails_the_run(self):
        code, output = self.run_main('./slow', how='always')
        self.assertEqual(code, 1, output)
        self.assertEqual(len(self.calls), 1)
        self.assertIn('failed again: example.test/slow', output)
        self.assertNotIn('FLAKY', output)

    def test_a_data_race_in_one_process_is_not_rerun(self):
        code, output = self.run_main('./slow', how='race')
        self.assertEqual(code, 1, output)
        self.assertEqual(self.calls, [])
        self.assertIn('not rerun: a data race', output)

    def test_a_process_that_panics_or_exits_reruns_the_package_whole(self):
        for how, reason in ('panic', 'panic: out of order'), ('exit', 'panic: unexpected call to os.Exit(0) during test'), \
                ('fatal', 'no way on'):
            with self.subTest(how):
                code, output = self.run_main('./slow', how=how)
                self.assertEqual(code, 1, output)
                self.assertEqual(self.calls, [['-count=1', 'example.test/slow']], output)
                self.assertIn(reason, output)
                self.assertNotIn('FLAKY', output)

    def test_a_listed_test_without_a_result_fails_the_run(self):
        def losing(json_events):
            def events(command, **options):
                return (yield from json_events([word.replace('TestFolder', 'TestGone') for word in map(str, command)], **options))
            return events
        code, output = self.run_main('./slow', json_events=losing)
        self.assertEqual(code, 1, output)
        self.assertEqual(self.calls, [])
        self.assertIn('no result from example.test/slow for TestFolder\n', output)

    def test_a_process_that_ends_before_its_tests_beside_a_failed_test_reruns_the_package_whole(self):
        def ending(json_events):
            def events(command, **options):
                if 'TestAlways' in command[-1]:
                    yield from ({'Action': action, 'Package': 'example.test/slow'} for action in ('start', 'fail'))
                    return 1
                return (yield from json_events(command, **options))
            return events
        code, output = self.run_main('./slow', how='once', json_events=ending)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls, [['-count=1', 'example.test/slow']])
        self.assertIn('FLAKY TestOnce: failed in example.test/slow, then passed when rerun\n', output)

    def test_a_process_killed_without_a_result_fails_the_run(self):
        def killed(json_events):
            def events(command, **options):
                for event in json_events(command, **options):
                    if 'TestOnce' not in command[-1] or event['Action'] == 'start':
                        yield event
                return -9
            return events
        code, output = self.run_main('./slow', json_events=killed)
        self.assertEqual(code, 1, output)
        self.assertEqual(self.calls, [])
        self.assertIn('not rerun: no result from example.test/slow\n', output)

    def test_a_package_that_does_not_build_fails_the_run(self):
        # go list refuses the first, so go test reports it; only the build finds the second.
        for package in './broken', './wrong':
            with self.subTest(package):
                code, output = self.run_main(package, './slow/deep')
                self.assertEqual(code, 1, output)
                self.assertEqual(len(self.calls), 1)
                self.assertIn(f'{package[2:]}_test.go:3', output)
                self.assertRegex(output, r'not rerun: .*example\.test/' + package[2:])

    def test_a_selection_or_a_small_machine_runs_the_package_in_one_go_test(self):
        for argv, cpus in (['-run=^TestFolder$', './slow'], 16), (['./slow'], 4):
            with self.subTest(argv):
                code, output = self.run_main(*argv, cpus=cpus)
                self.assertEqual(code, 0, output)
                self.assertEqual(self.calls, [argv])
                self.assertNotIn('processes', output)

    def test_only_whole_folder_names_select_a_package(self):
        split = load_script('go-test-retry')
        with mock.patch.object(os, 'cpu_count', lambda: 16), mock.patch.dict(os.environ, {'GOFLAGS': ''}), \
                mock.patch.object(split.subprocess, 'run', side_effect=lambda command, **_: mock.Mock(returncode=0, stdout=f'{command[-1]}\tx\n')):
            chosen, others = split.packages_to_split(['-race'], ['./Vendor/libXray', './Vendor/libXray/dns', './Vendor/Xray-core/proxy/hysteria',
                                                          './Vendor/Xray-core/transport/internet/hysteria/congestion'])
        self.assertEqual([*chosen], ['./Vendor/libXray'])
        self.assertEqual(len(others), 3)


if __name__ == '__main__':
    unittest.main()
