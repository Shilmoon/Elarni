#!/usr/bin/env python3
"""Retain a replayable transcript of synthetic checks without collecting inputs."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import select
import signal
import threading
import subprocess
import sys
import tempfile
import time

import check_slots

REPORT_ENV = 'ELARNI_CHECK_REPORT'


def now():
    return datetime.now(timezone.utc).isoformat()


def git_output(root, *args):
    try:
        return subprocess.check_output(['git', '-C', str(root), *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def run(command, root=None):
    if os.environ.get(REPORT_ENV):
        return subprocess.call(command)
    # Waiting for a slot comes before the report, so its times cover only the check.
    with check_slots.held(' '.join(map(str, command))):
        return record(command, root)


def record(command, root):
    root = Path(root or Path.cwd())
    output = root / '.build/check-results'
    output.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-'), dir=output))
    report_path = directory / 'summary.json'
    report = {
        'schemaVersion': 1, 'status': 'running', 'exitCode': None,
        'command': command, 'cwd': str(Path.cwd()), 'platform': platform.platform(),
        'python': platform.python_version(), 'startedAt': now(), 'finishedAt': None,
        'revision': git_output(root, 'rev-parse', 'HEAD'),
        'worktreeStatus': git_output(root, 'status', '--porcelain=v1', '--untracked-files=normal'),
        'transcript': 'output.log',
    }

    def save():
        temporary = report_path.with_suffix('.tmp')
        temporary.write_text(json.dumps(report, indent=2) + '\n')
        temporary.replace(report_path)

    def interrupted(number, _frame):
        report['signal'] = number
        raise KeyboardInterrupt

    save()
    child = reader = None
    signals = [signal.SIGINT, signal.SIGTERM]
    if os.name == 'nt':
        signals.append(signal.SIGBREAK)
    handlers = {number: signal.signal(number, interrupted) for number in signals}
    try:
        drain_seconds = float(os.environ.get('ELARNI_CHECK_REPORT_DRAIN_SECONDS', 5))
        stop_reading = threading.Event()
        drained = False
        with (directory / 'output.log').open('wb') as transcript:
            try:
                child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0,
                                         env=dict(os.environ, **{REPORT_ENV: str(directory)}),
                                         start_new_session=os.name != 'nt',
                                         creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0)
                def copy():
                    fd = child.stdout.fileno()
                    try:
                        while True:
                            if os.name != 'nt':
                                ready, _, _ = select.select([fd], [], [], .1)
                                if not ready:
                                    if stop_reading.is_set():
                                        break
                                    continue
                                chunk = os.read(fd, 65536)
                            else:
                                chunk = child.stdout.read(65536)
                            if not chunk:
                                break
                            transcript.write(chunk)
                            transcript.flush()
                            sys.stdout.buffer.write(chunk)
                            sys.stdout.buffer.flush()
                    except (OSError, ValueError):
                        pass
                reader = threading.Thread(target=copy, daemon=True)
                reader.start()
                # Windows never interrupts a blocking pipe read for a console control event, and a leaked
                # grandchild can keep stdout open after the child exits; poll child exit while draining.
                while reader.is_alive() and child.poll() is None:
                    reader.join(.1)
                code = child.wait()
                if reader.is_alive():
                    deadline = time.monotonic() + drain_seconds
                    while reader.is_alive() and time.monotonic() < deadline:
                        reader.join(min(.1, max(0.0, deadline - time.monotonic())))
                    stop_reading.set()
                    if reader.is_alive():
                        reader.join(.5)
                drained = True
                report.update(status='completed', exitCode=code if code >= 0 else 128 - code)
                if code < 0:
                    report.update(status='interrupted', signal=-code)
            except KeyboardInterrupt:
                report.update(status='interrupted', exitCode=128 + report.get('signal', signal.SIGINT))
            except OSError as error:
                message = f'{type(error).__name__}: {error}\n'
                transcript.write(message.encode())
                print(message, file=sys.stderr, end='')
                report.update(status='error', exitCode=127)
            finally:
                if child is not None:
                    if child.poll() is None:
                        if os.name == 'nt':
                            try:
                                child.send_signal(signal.CTRL_BREAK_EVENT)
                            except OSError:
                                child.terminate()
                        else:
                            try:
                                os.killpg(child.pid, signal.SIGINT)
                            except ProcessLookupError:
                                pass  # The child can exit between poll and signal.
                        try:
                            child.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            if os.name == 'nt':
                                child.kill()
                            else:
                                try:
                                    os.killpg(child.pid, signal.SIGKILL)
                                except ProcessLookupError:
                                    pass
                            child.wait()
                    if reader is not None and not drained:
                        deadline = time.monotonic() + drain_seconds
                        while reader.is_alive() and time.monotonic() < deadline:
                            reader.join(min(.1, max(0.0, deadline - time.monotonic())))
                        stop_reading.set()
                        if reader.is_alive():
                            reader.join(.5)
                    if reader is None or not reader.is_alive():
                        child.stdout.close()
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
        report['finishedAt'] = now()
        if report['status'] == 'running':
            report.update(status='incomplete', exitCode=1)
        save()
        print(f'Check report: {report_path}', flush=True)
    return report['exitCode']


def record_check(root):
    """Re-execute a Python entrypoint once; nested checks use the outer report."""
    if not os.environ.get(REPORT_ENV):
        raise SystemExit(run([sys.executable, *sys.argv], root))


if __name__ == '__main__':
    command = sys.argv[1:]
    if command[:1] == ['--']:
        command = command[1:]
    if not command:
        raise SystemExit('usage: python scripts/check_report.py -- COMMAND [ARG ...]')
    raise SystemExit(run(command))
