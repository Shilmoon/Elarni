"""scripts/script-tests, copied beside small test modules of its own: what it prints, counts and fails."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


class ScriptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.scripts = Path(directory.name).resolve() / 'scripts'
        self.scripts.mkdir()
        shutil.copy(Path(__file__).with_name('script-tests'), self.scripts)
        self.module('good_test', '''
            class Good(unittest.TestCase):
                def test_one(self):
                    print('chatter')
                def test_two(self):
                    pass
        ''')

    def module(self, name, text):
        (self.scripts / f'{name}.py').write_text('import os, unittest\nfrom pathlib import Path\n' + textwrap.dedent(text))

    def run_script(self, *names):
        result = subprocess.run([sys.executable, str(self.scripts / 'script-tests'), *names], capture_output=True, text=True)
        self.assertEqual(result.stderr, '')
        return result.returncode, result.stdout

    def test_passing_tests_print_only_the_counts(self):
        self.module('skip_test', '''
            class Skips(unittest.TestCase):
                @unittest.skip('not here')
                def test_skipped(self):
                    pass
            class SkipsWhole(unittest.TestCase):
                @classmethod
                def setUpClass(cls):
                    raise unittest.SkipTest('no such system')
                def test_a(self):
                    pass
                def test_b(self):
                    pass
        ''')
        code, output = self.run_script()
        self.assertEqual(code, 0, output)
        self.assertRegex(output, r'\A-+\nRan 5 tests in [\d.]+s\n\nOK \(skipped=2\)\n\Z')

    def test_a_failing_test_prints_its_report_and_what_it_wrote(self):
        self.module('bad_test', '''
            class Bad(unittest.TestCase):
                def test_wrong(self):
                    print('a clue')
                    self.assertEqual(1, 2)
                def test_right(self):
                    pass
        ''')
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertRegex(output, r'FAIL: test_wrong \(bad_test\.Bad(\.test_wrong)?\)\n')  # Python 3.10 names only the class
        self.assertIn('AssertionError: 1 != 2', output)
        self.assertIn('a clue', output)
        self.assertNotIn('chatter', output)
        self.assertIn('Ran 4 tests', output)
        self.assertIn('\nFAILED (failures=1)\n', output)

    def test_a_class_that_cannot_be_set_up_fails(self):
        self.module('bad_test', '''
            class Bad(unittest.TestCase):
                @classmethod
                def setUpClass(cls):
                    raise RuntimeError('no fixture')
                def test_never_runs(self):
                    pass
        ''')
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertIn('ERROR: setUpClass (bad_test.Bad)', output)
        self.assertIn('RuntimeError: no fixture', output)
        self.assertIn('3 tests were found and 2 reported', output)

    def test_a_module_that_cannot_be_imported_fails(self):
        self.module('bad_test', 'import no_such_module_here')
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertIn("No module named 'no_such_module_here'", output)
        self.assertIn('\nFAILED (errors=1)\n', output)

    def test_a_process_that_dies_fails_even_with_status_0(self):
        self.module('bad_test', '''
            class Bad(unittest.TestCase):
                def test_a(self):
                    pass
                def test_dies(self):
                    print('last words', flush=True)
                    os._exit(0)
        ''')
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertIn('bad_test.Bad.test_dies', output)
        self.assertIn('ended with status 0 before it reported', output)
        self.assertIn('last words', output)
        self.assertIn('4 tests were found and 2 reported', output)

    def test_a_process_that_fails_after_its_report_fails_the_run(self):
        self.module('bad_test', '''
            import atexit
            class Bad(unittest.TestCase):
                def test_a(self):
                    atexit.register(os._exit, 9)
        ''')
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertIn('The process ended with status 9 after it reported.', output)
        self.assertIn('Ran 3 tests', output)

    def test_an_unexpected_success_fails(self):
        self.module('bad_test', '''
            class Bad(unittest.TestCase):
                @unittest.expectedFailure
                def test_works_now(self):
                    pass
        ''')
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertIn('UNEXPECTED SUCCESS: test_works_now', output)

    def test_names_choose_the_tests(self):
        self.module('bad_test', '''
            class Bad(unittest.TestCase):
                def test_wrong(self):
                    self.fail()
        ''')
        for name, count in (('good_test', 2), ('good_test.Good', 2), ('good_test.Good.test_two', 1)):
            code, output = self.run_script(name)
            self.assertEqual(code, 0, output)
            self.assertIn(f'Ran {count} tests', output)
        code, output = self.run_script('good_test.Good.test_renamed')
        self.assertEqual(code, 1, output)

    def test_only_a_slow_class_is_cut_into_a_process_for_each_test(self):
        text = '''
            class %s(unittest.TestCase):
                @classmethod
                def setUpClass(cls):
                    with open(Path(__file__).with_suffix('.pids'), 'a') as pids:
                        pids.write(f'{os.getpid()}\\n')
                def test_a(self):
                    pass
                def test_b(self):
                    pass
        '''
        self.module('check_android_boot_test', text % 'EmulatorStartup')
        self.module('quick_test', text % 'Quick')
        code, output = self.run_script()
        self.assertEqual(code, 0, output)
        self.assertEqual(len(set((self.scripts / 'check_android_boot_test.pids').read_text().split())), 2)
        self.assertEqual(len((self.scripts / 'quick_test.pids').read_text().split()), 1)


if __name__ == '__main__':
    unittest.main()
