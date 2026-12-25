"""The part of scripts/check-mac that runs on the Mac host: which run gets the workspace."""
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_loader import load_script  # noqa: E402


@unittest.skipIf(os.name == 'nt', 'the host is a Mac')
class WorkspaceLock(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-check-mac-')
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.workspace = self.home / 'work'
        self.lock = self.workspace / 'lock'
        self.ended = {}
        os.mkfifo(self.home / 'gate')
        # run.sh finds these first; git, the first tool a run starts, holds the run until the test opens the gate.
        for tool, text in (('go/bin/git', 'echo run >> "$HOME/ran"; read line < "$HOME/gate"; exit 7'),
                           ('work/toolchains/flutter/bin/flutter', ''), ('work/toolchains/go/bin/go', '')):
            path = self.home / tool
            path.parent.mkdir(parents=True)
            path.write_text('#!/bin/sh\n' + text + '\n')
            path.chmod(0o755)

    def start(self, run):
        # The run inherits the write end, so the read end reports when all of it has ended.
        self.ended[run], running = os.pipe()
        self.addCleanup(os.close, self.ended[run])
        env = dict(os.environ, HOME=str(self.home), PATH=f'{self.home}/bin:{os.environ["PATH"]}')
        process = subprocess.Popen(['sh', '-s', 'work', run, 'commit', '--', 'true'], env=env, pass_fds=[running],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        os.close(running)
        process.stdin.write(load_script('check-mac').START)
        process.stdin.close()
        process.stdin = None
        return process

    def hold(self, pid):
        self.lock.mkdir()
        (self.lock / 'pid').write_text(f'{pid}\n')
        (self.lock / 'run').write_text('earlier\n')

    def end(self, run):
        """Let the held run end and wait until it has."""
        with (self.home / 'gate').open('w') as gate:
            gate.write('go\n')
        self.assertTrue(select.select([self.ended[run]], [], [], 20)[0], 'the run did not end')
        self.assertEqual((self.workspace / 'runs' / run / 'exit').read_text(), '7\n')

    def test_of_runs_that_find_a_dead_lock_together_one_starts(self):
        ended = subprocess.Popen(['true'])
        ended.wait()
        self.hold(ended.pid)
        started = {f'run{number}': self.start(f'run{number}') for number in range(12)}
        output = {run: process.communicate(timeout=30)[0] for run, process in started.items()}
        winner, = (run for run, process in started.items() if process.returncode == 0)
        self.assertEqual({process.returncode for process in started.values()}, {0, 75}, output)
        self.assertEqual((self.lock / 'run').read_text(), winner + '\n')
        os.kill(int((self.lock / 'pid').read_text()), 0)
        self.assertEqual([path.name for path in (self.workspace / 'runs').iterdir()], [winner])
        self.end(winner)
        self.assertEqual((self.home / 'ran').read_text(), 'run\n')
        self.assertFalse(self.lock.exists())

    def test_the_lock_of_a_live_run_is_kept_and_its_run_named(self):
        self.hold(os.getpid())
        process = self.start('second')
        output, _ = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 75, output)
        self.assertIn('Another run holds work: earlier', output)
        self.assertEqual((self.lock / 'run').read_text(), 'earlier\n')

    def test_a_lock_released_while_it_is_read_is_free(self):
        self.hold(os.getpid())
        # The owner ends between the two reads of its lock.
        cat = self.home / 'bin/cat'
        cat.parent.mkdir()
        cat.write_text('#!/bin/sh\ncase $1 in lock/*) [ ! -e "$HOME/read" ] || rm -rf lock; : > "$HOME/read";; esac\nexec /bin/cat "$@"\n')
        cat.chmod(0o755)
        process = self.start('second')
        output, _ = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, output)
        self.assertEqual((self.lock / 'run').read_text(), 'second\n')
        self.end('second')

    def test_runs_of_one_commit_in_one_second_have_their_own_names(self):
        self.assertEqual(len({load_script('check-mac').run_name('a' * 40) for _ in range(5)}), 5)

    def test_a_run_leaves_a_lock_that_is_no_longer_its_own(self):
        process = self.start('first')
        output, _ = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, output)
        (self.lock / 'pid').write_text(f'{os.getpid()}\n')
        (self.lock / 'run').write_text('other\n')
        self.end('first')
        self.assertEqual((self.lock / 'run').read_text(), 'other\n')


if __name__ == '__main__':
    unittest.main()
