"""Rerun the Flutter tests that failed, once, through a stand-in for `flutter test`."""
import contextlib
import io
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_loader import load_script  # noqa: E402

root = Path(__file__).resolve().parent.parent
A, B = 'test/latest_request_test.dart', 'test/country_names_test.dart'


def file_events(number, path, *tests, loads=True):
    """The events flutter test writes for one file: loading it, then each test, given as (name, result, output lines)."""
    suite, load = number * 100, number * 100 + 1
    yield {'type': 'suite', 'suite': {'id': suite, 'path': str(root / path)}}
    yield {'type': 'testStart', 'test': {'id': load, 'name': f'loading {root / path}', 'suiteID': suite, 'groupIDs': []}}
    if not loads:
        yield {'type': 'error', 'testID': load, 'error': f'Failed to load "{path}": Compilation failed', 'stackTrace': ''}
        yield {'type': 'testDone', 'testID': load, 'result': 'error', 'skipped': False, 'hidden': False}
        return
    yield {'type': 'testDone', 'testID': load, 'result': 'success', 'skipped': False, 'hidden': True}
    for test, (name, result, *lines) in enumerate(tests, load + 1):
        yield {'type': 'testStart', 'test': {'id': test, 'name': name, 'suiteID': suite, 'groupIDs': [suite + 99]}}
        for line in lines:
            yield {'type': 'print', 'testID': test, 'message': line}
        if result == 'failure':
            yield {'type': 'error', 'testID': test, 'error': 'Expected: <1>', 'stackTrace': 'test.dart 9:5  main'}
        if result != 'hangs':
            yield {'type': 'testDone', 'testID': test, 'result': 'success' if result == 'skip' else result,
                   'skipped': result == 'skip', 'hidden': False}


class FlutterTestRetry(unittest.TestCase):
    def setUp(self):
        self.module = load_script('flutter-test-retry')
        self.module.concurrency = lambda: ['--concurrency=4']
        self.module.flutter_test = self.flutter_test
        self.calls, self.runs = [], []
        directory = os.getcwd()
        self.addCleanup(os.chdir, directory)

    def flutter_test(self, arguments):
        self.calls.append(arguments)
        files, status = self.runs.pop(0)
        yield {'type': 'start'}
        for number, file in enumerate(files, 1):
            yield from file
        if status in (0, 1):
            yield {'type': 'done', 'success': status == 0}
        yield status

    def run_main(self, *argv, reporter='expanded'):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.dict(os.environ, ELARNI_FLUTTER_REPORTER=reporter):
            code = self.module.main(list(argv))
        return code, output.getvalue()

    def test_a_pass_prints_each_file_and_the_count(self):
        passing = [file_events(1, A, ('one', 'success', 'chatter'), ('two', 'skip')), file_events(2, B, ('three', 'success'))], 0
        self.runs = [passing]
        code, output = self.run_main('--dart-define=X=1', A, B)
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [['--dart-define=X=1', '--concurrency=4', *sorted([A, B], key=self.module.seconds, reverse=True)]])
        self.assertIn(f'{A}: 1 passed, 1 skipped\n', output)
        self.assertIn(f'{B}: 1 passed\n', output)
        self.assertNotIn('chatter', output)
        self.assertTrue(output.endswith('3 tests: 2 passed, 1 skipped, 0 failed\n'))

    def test_failures_only_prints_nothing_for_a_file_that_passed(self):
        self.runs = [([file_events(1, A, ('one', 'success'))], 0)]
        self.assertEqual(self.run_main(A, reporter='failures-only'), (0, '1 tests: 1 passed, 0 skipped, 0 failed\n'))

    def test_a_test_that_passes_when_rerun_is_flaky_and_only_it_reruns(self):
        self.runs = [([file_events(1, A, ('one', 'success'), ('one more', 'failure', 'before it failed')), file_events(2, B, ('three', 'success'))], 1),
                     ([file_events(1, A, ('one more', 'success'))], 0)]
        code, output = self.run_main('--plain-name=o', A, B)
        self.assertEqual(code, 0)
        self.assertEqual(self.calls[1], ['--plain-name=o', '--name=^one more$', A])
        # The first failure stays in the log, where flaky-report reads its name.
        self.assertIn(f'-1: {A}: one more [E]\nbefore it failed\nExpected: <1>\ntest.dart 9:5  main\n', output)
        self.assertEqual(load_script('flaky-report').FAILED[2].findall(output), ['one more'])
        self.assertIn(f'\nFLAKY one more: failed in {A}, then passed when rerun\n', output)
        self.assertTrue(output.endswith('3 tests: 3 passed, 0 skipped, 0 failed\n'))

    def test_a_test_that_fails_or_skips_again_fails_the_run(self):
        for again in ('failure', 'skip'):
            self.runs = [([file_events(1, A, ('one', 'failure'))], 1), ([file_events(1, A, ('one', again))], int(again == 'failure'))]
            code, output = self.run_main(A)
            self.assertEqual(code, 1)
            self.assertNotIn('FLAKY', output)
            self.assertIn('failed again: one\n', output)
            self.assertTrue(output.endswith('1 tests: 0 passed, 0 skipped, 1 failed\n'))

    def test_a_file_that_does_not_load_is_not_rerun(self):
        self.runs = [([file_events(1, A, loads=False), file_events(2, B, ('three', 'failure'))], 1)]
        code, output = self.run_main(A, B)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertIn('Compilation failed', output)
        self.assertIn(f'not rerun: {A} did not load', output)

    def test_a_process_that_dies_is_not_rerun(self):
        self.runs = [([file_events(1, A, ('one', 'success'), ('two', 'hangs', 'the last words'))], -9)]
        code, output = self.run_main(A)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertIn(f'{A}: two\nthe last words\n', output)
        self.assertIn('not rerun: flutter test ended with status -9', output)

    def test_a_file_without_a_result_fails(self):
        for silent in ([], [file_events(2, B)]):
            self.runs = [([file_events(1, A, ('one', 'success')), *silent], 0)]
            code, output = self.run_main(A, B)
            self.assertEqual(code, 1)
            self.assertIn(f'not rerun: no result from {B}\n', output)

    def test_a_failure_status_without_a_failed_test_fails(self):
        self.runs = [([file_events(1, A, ('one', 'success'))], 1)]
        code, output = self.run_main(A)
        self.assertEqual(code, 1)
        self.assertIn('status 1 and no failed test', output)

    def test_an_error_after_the_test_had_ended_fails_it(self):
        late = [{'type': 'error', 'testID': 102, 'error': 'Bad state: late', 'stackTrace': ''}]
        self.runs = [([file_events(1, A, ('one', 'success')), late], 1), ([file_events(1, A, ('one', 'success'))], 0)]
        code, output = self.run_main(A)
        self.assertEqual(code, 0)
        self.assertIn('one [E]\nBad state: late\n', output)
        self.assertIn('FLAKY one: ', output)

    def test_many_failures_are_a_breakage_and_are_not_rerun(self):
        failures = [(f'test {number}', 'failure') for number in range(self.module.MOST_RERUNS + 1)]
        self.runs = [([file_events(1, A, *failures)], 1)]
        code, output = self.run_main(A)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertIn('11 failed tests: a breakage, not rerun\n', output)

    def test_the_rerun_names_only_that_test(self):
        name = 'the "best" (100%) server\'s name, a|b*: é \\d 🙂'
        pattern = self.module.exactly(name)
        # Dart strings are UTF-16: the rerun's pattern names each half of a character beyond it.
        utf16 = ''.join(chr(int.from_bytes(name.encode('utf-16-be')[at:at + 2], 'big')) for at in range(0, len(name.encode('utf-16-be')), 2))
        self.assertTrue(re.search(pattern, utf16))
        for other in (utf16 + ' again', 'not ' + utf16, utf16.replace('*', '')):
            self.assertIsNone(re.search(pattern, other))
        self.assertIsNone(re.search(r'["%&|<>!]', pattern))  # what cmd.exe would change
        self.runs = [([file_events(1, A, (name, 'failure'))], 1), ([file_events(1, A, (name, 'success'))], 0)]
        code, output = self.run_main(A)
        self.assertEqual(code, 0)
        self.assertEqual(self.calls[1][-2:], [f'--name={pattern}', A])
        self.assertIn(f'FLAKY {name}: failed in {A}', output)

    def test_without_files_every_test_file_runs_the_slowest_first(self):
        everything = sorted(path.relative_to(root).as_posix() for path in (root / 'test').rglob('*_test.dart'))
        self.runs = [([file_events(number, file, ('one', 'success')) for number, file in enumerate(everything, 1)], 0)]
        code, output = self.run_main()
        self.assertEqual(code, 0)
        files = self.calls[0][1:]
        self.assertEqual(sorted(files), everything)
        self.assertEqual(files[0], 'test/elarni_app_test.dart')
        # A slow file that was renamed or removed leaves the table.
        self.assertLessEqual({*self.module.SLOW}, {os.path.basename(file) for file in everything})

    def test_a_small_memory_cap_keeps_flutters_own_concurrency(self):
        concurrency = load_script('flutter-test-retry').concurrency
        with tempfile.NamedTemporaryFile('w', suffix='.max', delete=False) as cap:
            cap.write(str(8 << 30))
        self.addCleanup(os.unlink, cap.name)
        with mock.patch.dict(os.environ, ELARNI_MEMORY_MAX_FILE=cap.name):
            self.assertEqual(concurrency(), [])
        with mock.patch.dict(os.environ, ELARNI_MEMORY_MAX_FILE=cap.name + '.none'):
            self.assertEqual(concurrency(), [f'--concurrency={os.cpu_count()}'])


if __name__ == '__main__':
    unittest.main()
