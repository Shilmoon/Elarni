"""A machine-wide limit on how many check runs build and test at once.

Each top-level check run, `check-changed` or a check started on its own, holds one slot for its whole run; the
checks it starts and the checks nested in them run inside that slot. Agents in several worktrees otherwise build
and test side by side: seven Rust builds and test suites at once ran a 24 GB Mac out of memory (2026-11-27). A
run that finds every slot taken waits and says which runs hold them.

ELARNI_CHECK_SLOTS sets the number of slots (0: no limit); the default is one per 16 GiB of memory. The slots
are lock files in ~/.cache/elarni-check-slots (ELARNI_CHECK_SLOT_DIR); the system releases one when its holder
exits, however it ends. Windows, without fcntl, has no limit.
"""
import contextlib
import os
from pathlib import Path
import sys
import time

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

SLOT_ENV = 'ELARNI_CHECK_SLOT'
# Set inside a check run: the run's own slot covers the command.
INSIDE = (SLOT_ENV, 'ELARNI_CHECK_REPORT')


def count():
    value = os.environ.get('ELARNI_CHECK_SLOTS', '').strip()
    if value:
        return int(value)
    try:
        memory = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
    except (AttributeError, ValueError, OSError):
        return 0
    return max(1, memory // (16 << 30))


def holders(directory, slots):
    found = []
    for index in range(slots):
        try:
            text = (directory / f'slot-{index}').read_text().strip()
        except OSError:
            continue
        if text:
            found.append(text)
    return '; '.join(found) or 'unknown'


def slot_directory():
    return Path(os.environ.get('ELARNI_CHECK_SLOT_DIR') or Path.home() / '.cache/elarni-check-slots')


def taken():
    """Which runs hold the slots when every one is taken right now; None when a run started now would not wait."""
    slots = 0 if any(os.environ.get(name) for name in INSIDE) else count()
    if fcntl is None or slots <= 0:
        return None
    directory = slot_directory()
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(slots):
        # A lock taken and dropped at once: the slot stays free for whoever asks next.
        with open(directory / f'slot-{index}', 'a+') as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            fcntl.flock(handle, fcntl.LOCK_UN)
            return None
    return holders(directory, slots)


@contextlib.contextmanager
def held(label):
    """Hold a free slot for the block, waiting for one; the processes it starts inherit the slot."""
    slots = 0 if any(os.environ.get(name) for name in INSIDE) else count()
    if fcntl is None or slots <= 0:
        yield
        return
    directory = slot_directory()
    directory.mkdir(parents=True, exist_ok=True)
    waiting = False
    try:
        while True:
            for index in range(slots):
                handle = open(directory / f'slot-{index}', 'a+')
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    handle.close()
                    continue
                break
            else:
                if not waiting:
                    print(f'Waiting for a check slot ({slots} on this machine, ELARNI_CHECK_SLOTS): '
                          f'{holders(directory, slots)}', file=sys.stderr, flush=True)
                    waiting = True
                time.sleep(1)
                continue
            break
    except KeyboardInterrupt:
        raise SystemExit(130)
    with handle:
        handle.seek(0)
        handle.truncate()
        handle.write(f'pid {os.getpid()} in {Path.cwd()}: {label}\n')
        handle.flush()
        os.environ[SLOT_ENV] = str(index)
        try:
            yield
        finally:
            os.environ.pop(SLOT_ENV, None)
