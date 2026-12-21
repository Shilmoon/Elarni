"""Run scripts/check-android on the Linux server when the Mac is busy and CI is not.

A check-android run started on its own, with --avd and no --serial, runs in the server's Linux container
(scripts/check-linux-container --host $ELARNI_LINUX_HOST, with the x86_64 twins of the Mac's AVDs, as CI does) when
every check slot on this machine is taken by another run and CI does not work on the server: the repository's
self-hosted runners on that server (the Linux one and the Windows VM; not the Mac's, nor the one in WSL or the native
Windows one on the LAN PC) are idle and no queued job could go to one, nor runs on one. Jobs on GitHub's hosted runners
(CodeQL, macOS) do not count. Otherwise, or with ELARNI_ANDROID_OFFLOAD=0, it waits for a slot here as before. CI has
priority: a self-hosted job that starts meanwhile stops the offloaded container, and the run falls back to this machine.
"""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading

import check_report
import check_slots

REPO = 'Shilmoon/elarni'
CONTAINER = 'elarni-linux-container'  # scripts/check-linux-container: NAME
# A run or job in any of these states holds, or is about to hold, a runner.
ACTIVE = {'queued', 'in_progress', 'pending', 'requested', 'waiting'}
POLL_SECONDS = 30
# Once CI is seen, the watcher stops the container this often until the offloaded call ends: it can still be starting.
STOP_POLL_SECONDS = 5


class Unknown(Exception):
    """GitHub could not say whether CI works on the server."""


def memory(avds):
    """The container's memory cap: about 5 GB per emulator's qemu plus 4 GB, at most CI's 17 GB."""
    return f'{min(5 * len(avds) + 4, 17)}g'


def gh_json(run, *args):
    """The JSON gh prints for `args`; raises Unknown when gh fails, times out or prints something else."""
    try:
        result = run(['gh', *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unknown(str(error)) from error
    if result.returncode:
        raise Unknown(result.stderr.strip() or f'gh exited {result.returncode}')
    try:
        return json.loads(result.stdout)
    except ValueError as error:
        raise Unknown(f'gh printed no JSON: {error}') from error


# Labels of the self-hosted runners that are not on the server (the Mac's, and the one in WSL and the native Windows one
# on the LAN PC), and of the jobs only they take: their work leaves the server free. A job labelled only elarni-linux, or
# elarni-windows-pr (the VM and the PC's Windows runner), may go to the server until a runner off it has taken it.
OFF_SERVER = {'elarni-mac', 'elarni-linux-native', 'elarni-android-windows-host', 'elarni-windows-pc'}


def ci_on_server(run=subprocess.run):
    """What CI does on the server: busy self-hosted runners, or else active self-hosted jobs; raises Unknown."""
    try:
        runners, elsewhere = [], set()
        for runner in gh_json(run, 'api', f'repos/{REPO}/actions/runners')['runners']:
            if OFF_SERVER & {label['name'] for label in runner.get('labels') or ()}:
                elsewhere.add(runner['name'])
            else:
                runners.append(runner)
        busy = [f"runner {runner['name']} is busy" for runner in runners if runner.get('busy')]
        if busy:
            return busy
        # A job a runner has not picked up yet: the runners are idle until it starts.
        runs = gh_json(run, 'run', 'list', '--repo', REPO, '--limit', '50', '--json', 'databaseId,workflowName,status')
        waiting = []
        for entry in runs:
            if entry.get('status') not in ACTIVE:
                continue
            jobs = gh_json(run, 'api', f"repos/{REPO}/actions/runs/{entry['databaseId']}/jobs?per_page=100")['jobs']
            waiting += [f"{entry.get('workflowName')} run {entry['databaseId']} job {job.get('name')} ({job['status']})"
                        for job in jobs if job.get('status') in ACTIVE and 'self-hosted' in (job.get('labels') or [])
                        and not OFF_SERVER & set(job.get('labels') or ()) and job.get('runner_name') not in elsewhere]
        return waiting
    except (KeyError, TypeError, AttributeError) as error:
        raise Unknown(f'unexpected reply from GitHub: {error!r}') from error


def docker(host, *args, run=subprocess.run):
    """Run docker on the host over SSH through passwordless sudo, as check-linux-container reaches it there."""
    return run(['ssh', '-n', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', host, shlex.join(['sudo', '-n', 'docker', *args])],
               capture_output=True, text=True, timeout=60)


def container_in_use(host, run=subprocess.run):
    """Whether a run holds the Linux container on the host; True when the host cannot be asked."""
    try:
        result = docker(host, 'ps', '-aq', '--filter', f'name=^{CONTAINER}$', run=run)
    except (OSError, subprocess.TimeoutExpired):
        return True
    return bool(result.returncode or result.stdout.split())


def stop_ours(host, run=subprocess.run):
    """Stop the Linux container on the host unless a CI job runs it (label elarni.ci); return the stopped IDs."""
    try:
        running = docker(host, 'ps', '-q', '--filter', f'name=^{CONTAINER}$', run=run)
        ci = docker(host, 'ps', '-q', '--filter', f'name=^{CONTAINER}$', '--filter', 'label=elarni.ci', run=run)
        if running.returncode or ci.returncode:
            return []
        ours = [identifier for identifier in running.stdout.split() if identifier not in ci.stdout.split()]
        if ours:
            docker(host, 'stop', *ours, run=run)
        return ours
    except (OSError, subprocess.TimeoutExpired):
        return []  # the next look tries again


def decide(args, environ, taken=check_slots.taken, ci=ci_on_server, in_use=container_in_use):
    """(offload, message): whether this run goes to the server, and the line that says why, if any.

    The cheap conditions come first: the slot probe, GitHub and the host are only asked when they decide.
    """
    host = environ.get('ELARNI_LINUX_HOST', '').strip()
    if (any(environ.get(name) for name in check_slots.INSIDE) or environ.get('CI') or environ.get('GITHUB_ACTIONS')
            or not host or environ.get('ELARNI_ANDROID_OFFLOAD', '').strip() == '0'
            # An emulator of this machine, or artifacts built here, belong to this machine. So does a run that asks
            # for the emulators of this machine's Windows host: the server has other emulators.
            or args.serial or args.skip_build or not args.avd or environ.get('ELARNI_ANDROID_WINDOWS_SDK')):
        return False, None
    holders = taken()
    if not holders:
        return False, None
    stay = f'check-android: every check slot here is taken ({holders}); '
    try:
        active = ci()
    except Unknown as error:
        return False, stay + f'GitHub cannot say whether CI works on {host} ({error}), so this run waits for a slot here.'
    if active:
        return False, stay + f'CI works on {host} ({"; ".join(active)}), so this run waits for a slot here.'
    if in_use(host):
        return False, stay + f'another run holds the Linux container on {host}, so this run waits for a slot here.'
    return True, (stay + f'CI does not work on the server, so this run goes to {host} in the Linux container '
                  f'(ELARNI_LINUX_MEMORY={memory(args.avd)}; ELARNI_ANDROID_OFFLOAD=0 keeps it here).')


def watch(host, done, ci=ci_on_server, stop=stop_ours, poll=POLL_SECONDS, stop_poll=STOP_POLL_SECONDS):
    """Until `done` is set, look at CI on the server every `poll` seconds; once it works there, stop the container.

    Return what CI does there, or None. A failed look at GitHub is no CI start: a CI job waits up to 45 minutes for a manual
    run on its host anyway, and stopping on a network blip would throw the run away.
    """
    seen = None
    while not done.wait(stop_poll if seen else poll):
        if not seen:
            try:
                active = ci()
            except Unknown:
                continue
            if not active:
                continue
            seen = '; '.join(active)
            print(f'check-android: CI started on {host} ({seen}); stopping the offloaded Linux container.', flush=True)
        # Repeated until the call ends: a container that was still starting would otherwise run on.
        stop(host)
    return seen


def offload(argv, avds, host, root, record=check_report.record, ci=ci_on_server, stop=stop_ours,
            poll=POLL_SECONDS, stop_poll=STOP_POLL_SECONDS):
    """Run check-android with `argv` in the host's Linux container; return (exit code, the CI run that stopped it)."""
    # The container starts with its own environment: a release stage asked for here goes along in the command.
    stage = os.environ.get('ELARNI_POLICY_RELEASE')
    script = ('set -e; python scripts/prepare-android-linux --emulators; '
              + (f'ELARNI_POLICY_RELEASE={shlex.quote(stage)} ' if stage else '') + 'python scripts/check-android ' + shlex.join(argv))
    command = [sys.executable, str(Path(root) / 'scripts/check-linux-container'), '--host', host, '--', 'bash', '-c', script]
    done, result = threading.Event(), {}
    watcher = threading.Thread(target=lambda: result.update(ci=watch(host, done, ci, stop, poll, stop_poll)), daemon=True)
    previous = os.environ.get('ELARNI_LINUX_MEMORY')
    os.environ['ELARNI_LINUX_MEMORY'] = memory(avds)
    watcher.start()
    try:
        # Without a slot: the server does the work. The report and transcript land in .build/check-results here,
        # beside the container's own check-android report, which check-linux-container copies back.
        code = record(command, root)
    finally:
        done.set()
        watcher.join()
        if previous is None:
            os.environ.pop('ELARNI_LINUX_MEMORY', None)
        else:
            os.environ['ELARNI_LINUX_MEMORY'] = previous
    return code, result.get('ci')


def run_or_return(args, argv, root):
    """Offload this run when decide() says so and exit with its code; return when it is to run here instead."""
    go, message = decide(args, os.environ)
    if message:
        print(message, flush=True)
    if not go:
        return
    host = os.environ['ELARNI_LINUX_HOST'].strip()
    code, ci = offload(argv, args.avd, host, root)
    if ci:
        print(f'check-android: CI took the server ({ci}); running on this machine instead, after a check slot frees.', flush=True)
        return
    if code == 125:
        # check-linux-container's refusal: another run took the container between the look and the start.
        print(f'check-android: another run took the Linux container on {host}; running on this machine instead, after a check slot frees.',
              flush=True)
        return
    print(f'check-android: the run on {host} exited {code}.', flush=True)
    raise SystemExit(code)
