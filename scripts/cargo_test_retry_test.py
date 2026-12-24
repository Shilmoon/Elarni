"""Rerun the Rust tests that failed, once: through a stand-in for `cargo test`, and once through the real cargo."""
import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_loader import load_script  # noqa: E402

SCRIPTS = Path(__file__).resolve().parent


def passed(count, ignored=0):
    return f'test result: ok. {count} passed; 0 failed; {ignored} ignored; 0 measured; 0 filtered out; finished in 0.00s\n\n'


def failed(target, *tests, passed=1, count=None, cause='', kind='test'):
    """What cargo test prints for one target whose tests failed."""
    return ('failures:\n\n' + ''.join(f'---- {test} stdout ----\nno\n\n' for test in tests)
            + '\nfailures:\n' + ''.join(f'    {test}\n' for test in tests)
            + f'\ntest result: FAILED. {passed} passed; {count or len(tests)} failed; 0 ignored; 0 measured; 0 filtered out;'
            f' finished in 0.00s\n\nerror: {kind} failed, to rerun pass `{target}`\n{cause}')


class CargoTestRetry(unittest.TestCase):
    def setUp(self):
        self.module = load_script('cargo-test-retry')
        self.calls, self.runs = [], []
        self.module.cargo_test = self.cargo_test

    def cargo_test(self, arguments):
        self.calls.append(arguments)
        return self.runs.pop(0)

    def run_main(self, *argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = self.module.main(list(argv))
        return code, output.getvalue()

    def test_a_pass_runs_once(self):
        self.runs = [(0, passed(3))]
        self.assertEqual(self.run_main('--workspace', '--locked'), (0, ''))
        self.assertEqual(self.calls, [['--workspace', '--locked']])

    def test_failed_tests_rerun_by_name_in_their_own_package(self):
        self.runs = [(101, passed(2) + failed('-p one --lib', 'tests::a', 'tests::b') + failed('-p two --test e2e', 'c')),
                     (0, passed(2)), (0, passed(1))]
        code, output = self.run_main('--workspace', '--locked')
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls[1:], [['--locked', '-p', 'one', '--lib', '--', '--exact', 'tests::a', 'tests::b'],
                                          ['--locked', '-p', 'two', '--test', 'e2e', '--', '--exact', 'c']])
        for line in ('FLAKY tests::a: failed in one, then passed when rerun', 'FLAKY tests::b: failed in one, then passed when rerun',
                     'FLAKY c: failed in two, then passed when rerun'):
            self.assertIn(line, output.splitlines())

    def test_the_package_and_target_already_chosen_are_not_repeated(self):
        self.runs = [(101, failed('-p ipstack --lib', 'a')), (0, passed(1))]
        self.assertEqual(self.run_main('--locked', '-p', 'ipstack', '--lib')[0], 0)
        self.assertEqual(self.calls[1], ['--locked', '-p', 'ipstack', '--lib', '--', '--exact', 'a'])

    def test_a_test_that_fails_again_fails_the_run_and_the_others_are_flaky(self):
        self.runs = [(101, failed('-p one --lib', 'a', 'b') + failed('-p two --lib', 'c')),
                     (101, failed('-p one --lib', 'b', passed=1)), (0, passed(1))]
        code, output = self.run_main('--workspace')
        self.assertEqual(code, 1)
        self.assertIn('failed again: one\n', output)
        self.assertIn('FLAKY a: failed in one', output)
        self.assertNotIn('FLAKY b', output)
        self.assertIn('FLAKY c: failed in two', output)

    def test_a_test_that_does_not_run_or_crashes_on_the_rerun_has_not_passed(self):
        for rerun in ((0, passed(0)), (0, passed(0, ignored=1)),
                      (101, 'running 1 test\nerror: test failed, to rerun pass `-p one --lib`\n\nCaused by:\n  signal: 6\n')):
            with self.subTest(rerun=rerun):
                self.runs = [(101, failed('-p one --lib', 'a')), rerun]
                code, output = self.run_main('--workspace')
                self.assertEqual(code, 1)
                self.assertNotIn('FLAKY', output)

    def test_a_breakage_is_not_rerun(self):
        crash = 'running 1 test\nerror: test failed, to rerun pass `-p two --lib`\n\nCaused by:\n  signal: 6\n'
        flaky = failed('-p one --lib', 'a')
        many = [f't{index}' for index in range(self.module.MOST_RERUNS + 1)]
        for name, status, text in (
                ('build failure', 101, 'error: could not compile `one` (lib test) due to 1 previous error\n'),
                ('crash', 101, flaky + crash),
                ('crash after the tests', 101, failed('-p one --lib', 'a', cause='\nCaused by:\n  signal: 11\n')),
                ('list cut short', 101, failed('-p one --lib', 'a', count=2)),
                ('doctest', 101, flaky + failed('-p one --doc', 'src/lib.rs - x (line 1)', kind='doctest')),
                ('cargo killed', -9, flaky),
                ('too many', 101, failed('-p one --lib', *many[:6]) + failed('-p two --lib', *many[6:]))):
            with self.subTest(name):
                self.calls, self.runs = [], [(status, text)]
                code, output = self.run_main('--workspace')
                self.assertNotEqual(code, 0)
                self.assertEqual(len(self.calls), 1)
                self.assertIn('not rerun', output)
                self.assertNotIn('FLAKY', output)

    @unittest.skipUnless(shutil.which('cargo'), 'needs cargo')
    def test_the_real_cargo_names_the_failed_tests_in_both_output_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copy(SCRIPTS.parent / 'rust-toolchain.toml', root)
            (root / 'Cargo.toml').write_text('[workspace]\nmembers = ["one", "two"]\nresolver = "3"\n')
            for name in ('one', 'two'):
                (root / name / 'src').mkdir(parents=True)
                (root / name / 'Cargo.toml').write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n')
                # Fails until its marker exists, and creates it.
                (root / name / 'src/lib.rs').write_text(
                    '#[cfg(test)]\nmod tests {\n    #[test]\n    fn good() {}\n    #[test]\n    fn slips() {\n'
                    '        let marker = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("marker");\n'
                    '        let ran = marker.exists();\n        std::fs::write(marker, "").unwrap();\n'
                    '        assert!(ran, "first run");\n    }\n}\n')
            for quiet in ('false', 'true'):  # check-changed sets CARGO_TERM_QUIET
                for name in ('one', 'two'):
                    (root / name / 'marker').unlink(missing_ok=True)
                result = subprocess.run([sys.executable, str(SCRIPTS / 'cargo-test-retry'), '--workspace', '--offline'], cwd=root,
                                        env=dict(os.environ, CARGO_TERM_QUIET=quiet, CARGO_TERM_COLOR='always',
                                                 CARGO_TARGET_DIR=str(root / 'target')),
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8')
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn('first run', result.stdout)
                for name in ('one', 'two'):
                    self.assertIn(f'FLAKY tests::slips: failed in {name}, then passed when rerun', result.stdout.splitlines())


if __name__ == '__main__':
    unittest.main()
