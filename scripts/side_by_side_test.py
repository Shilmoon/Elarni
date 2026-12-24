"""scripts/side_by_side.py: one failure stops nothing, and a stop reaches what the commands started."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).resolve().parent / 'side_by_side.py'


@unittest.skipIf(os.name == 'nt', 'the Swift checks run on macOS')
class SideBySide(unittest.TestCase):
    def test_a_failure_leaves_the_others_running_and_fails_the_run(self):
        # The first command ends last; the lines of the two must not mix.
        run = subprocess.run([sys.executable, str(SCRIPT), 'slow=echo one; sleep 1; echo two', 'broken=echo no >&2; exit 3'],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 1)
        self.assertRegex(run.stdout, r'\A=== broken: exit 3, \d+ s\nno\n=== slow: exit 0, \d+ s\none\ntwo\nFAILED: broken\n\Z')

    def test_a_stop_ends_what_the_commands_started_and_shows_their_output(self):
        with tempfile.TemporaryDirectory(prefix='elarni-side-by-side-') as temporary:
            pid = Path(temporary) / 'pid'
            # A program below the command's shell, as a test binary is. The run gets a group of its own, as in check_report.py.
            run = subprocess.Popen([sys.executable, str(SCRIPT), f"long=echo begun; sleep 60 & echo $! > '{pid}'; wait"],
                                   stdout=subprocess.PIPE, text=True, start_new_session=True)
            deadline = time.monotonic() + 20
            while not (pid.exists() and pid.read_text().strip()) and time.monotonic() < deadline:
                time.sleep(.02)
            started = int(pid.read_text())
            run.send_signal(signal.SIGTERM)
            output, _ = run.communicate(timeout=20)
            self.assertEqual(run.returncode, 128 + signal.SIGTERM)
            self.assertRegex(output, r'\A=== long: stopped, \d+ s\nbegun\n\Z')
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    os.kill(started, 0)
                except ProcessLookupError:
                    return
                time.sleep(.02)
            self.fail('the program outlived the run')


if __name__ == '__main__':
    unittest.main(verbosity=2)
