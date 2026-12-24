#!/usr/bin/env python3
"""Run commands side by side; print each one's output whole, with its exit code and seconds, when it ends.

Usage: side_by_side.py NAME=COMMAND...

Every command runs to its end even when another fails. The exit code is 1 when any of them failed.
"""
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import time


def show(name, result, output, began):
    print(f'=== {name}: {result}, {time.monotonic() - began:.0f} s', flush=True)
    output.seek(0)
    sys.stdout.buffer.write(output.read())
    sys.stdout.buffer.flush()


def main(arguments):
    stopped = None

    def stop(number, _frame):
        nonlocal stopped
        if stopped is None:
            stopped = number
            raise KeyboardInterrupt

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stop)
    running, failed = {}, []
    try:
        for argument in arguments:
            name, _, command = argument.partition('=')
            output = tempfile.TemporaryFile()
            running[name] = (subprocess.Popen(['sh', '-c', command], stdout=output, stderr=subprocess.STDOUT),
                             output, time.monotonic())
        while running:
            for name, (process, output, began) in list(running.items()):
                code = process.poll()
                if code is None:
                    continue
                show(name, f'exit {code}', output, began)
                del running[name]
                if code:
                    failed.append(name)
            time.sleep(.1)
    except KeyboardInterrupt:
        # check_report.py runs a check in a process group of its own, so this reaches the compilers and test
        # programs the commands started, and nothing outside the check.
        os.killpg(0, signal.SIGTERM)
        deadline = time.monotonic() + 5
        for name, (process, output, began) in running.items():
            # A command still writing would write over what is read here: the two share the file's position.
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(max(0, deadline - time.monotonic()))
            show(name, 'stopped', output, began)
        return 128 + stopped
    if failed:
        print('FAILED: ' + ', '.join(failed), flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
