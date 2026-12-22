"""Pick the jobs of .github/workflows/checks.yml that a change needs, and the runner of each: its "changed files" job.

Reads the event from the environment, the changed files, the self-hosted runners and their queue from gh, and appends the
job's outputs to $GITHUB_OUTPUT. Standard library only, and no import from this folder but scripts/check-changed run as a
program: the job checks out these two files alone.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys

# The matrix of the "checks" job; "job" is the name scripts/check-changed gives each part.
# The Windows row splits only for the PR pool. Go and shared desktop tests require an administrator.
# Hosted macOS runners are separate machines, so the parts overlap.
# The iPhone app needs Xcode 26.4 or newer, which runs only on macOS 26. The Swift checks run beside it: with them the
# checks part took 18 minutes and was the last job of a pull request; now each part takes about 12.
CHECKS = [
    {'job': 'windows', 'os': 'windows-2022', 'part': 'checks and release', 'checks': True, 'go': True, 'release': True},
    {'job': 'macos', 'os': 'macos-15', 'part': 'checks', 'checks': True, 'go': True},
    {'job': 'macos-release', 'os': 'macos-15', 'part': 'release', 'release': True},
    {'job': 'apple', 'os': 'macos-26', 'part': 'swift and ios', 'swift': True, 'ios': True},
]
# Upstream :latest server-core compatibility checks always run on ephemeral GitHub-hosted runners, never on privileged
# persistent self-hosted runners.
SERVER_CORES = [
    {'job': 'linux', 'os': 'ubuntu-latest'},
    {'job': 'windows', 'os': 'windows-2022'},
    {'job': 'macos-release', 'os': 'macos-15'},
]


def compact(value):
    return json.dumps(value, separators=(',', ':'))


def state(runner):
    """A runner of GitHub's list: 'offline', 'busy' or 'idle'."""
    if runner['status'] != 'online':
        return 'offline'
    return 'busy' if runner['busy'] else 'idle'


def label_names(runner):
    return {label['name'] for label in runner['labels']}


def standing(runners, *labels):
    """How the listed runners with every label given stand: 'idle' when one is, else 'busy' when one is online, else
    'offline' when one is listed; None when none is."""
    found = {state(runner) for runner in runners or ()
             if set(labels) <= label_names(runner)}
    return next((name for name in ('idle', 'busy', 'offline') if name in found), None)


def crowded(runners, queue, limit, *labels):
    """Whether a pull request's job would find at least limit jobs waiting for the runners with any label given.

    It then goes to a GitHub-hosted runner: slower, but free at once, so it ends sooner. The limits come from the job
    times of December 2026, in minutes, self-hosted against hosted: Linux checks 5-7, Linux release 3 against 20, macOS
    release 2 against 13, Swift and iPhone 6 against 32, Windows 13 on the VM and 6 on the PC. An unknown queue (None)
    moves nothing.
    """
    if queue is None:
        return False
    # An older run that is still planning will add a job; an idle runner is about to take one.
    waiting = sum(status == 'planning' or status == 'queued' and not set(labels).isdisjoint(wanted) for status, wanted in queue)
    return waiting - sum(state(runner) == 'idle' and not label_names(runner).isdisjoint(labels) for runner in runners) >= limit


def windows_runners(event, runners, queue):
    """The runner of the Windows build, and that of its Go and desktop tests when they run apart (else None).

    The Windows build and non-admin checks go to the VM (elarni-windows), except on PRs while the native Windows runner
    on the LAN PC (elarni-windows-pc, a limited account of its own) is online, busy or not, no run has the API 36
    emulators on that PC, and the VM, in any state, shares the pool label elarni-windows-pr with the PC: then the first
    of the two to free takes them. The emulators and the PC's Windows jobs are kept apart, so a busy PC also leaves the
    emulators of main and manual runs to the server; the Linux checks in WSL run beside its Windows jobs.
    """
    vm = ['self-hosted', 'elarni-windows']
    # With the queue unknown, only an idle runner in WSL rules the emulators out.
    emulators_on_pc = (standing(runners, 'elarni-linux-native') != 'idle' if queue is None
                       else any('elarni-android-windows-host' in wanted for _, wanted in queue))
    vm_pool = standing(runners, 'elarni-windows', 'elarni-windows-pr')
    if (event == 'pull_request' and standing(runners, 'elarni-windows-pc', 'elarni-windows-pr') in ('idle', 'busy')
            and vm_pool and not emulators_on_pc):
        # check-tests go and check-windows both run elarni-core's admin-only Windows tests.
        # Keep those on the VM, or a hosted Windows worker if the VM is offline.
        return ('windows-2022' if crowded(runners, queue, 2, 'elarni-windows-pr') else ['self-hosted', 'elarni-windows-pr'],
                'windows-2022' if vm_pool == 'offline' or crowded(runners, queue, 1, 'elarni-windows') else vm)
    return 'windows-2022' if crowded(runners, queue, 1, 'elarni-windows', 'elarni-windows-pr') else vm, None


def plan(event, ref, jobs, runners, queue, external):
    """The job's outputs as text, from the jobs scripts/check-changed named, GitHub's runner list and read_queue()'s jobs.

    runners is None when the list was not read or was refused: every job then takes its fallback runner. queue is None
    when it was not read (main and manual runs keep their runners) or was refused. external marks a fork's pull request
    or an ELARNI_HOSTED run: these read neither and use no self-hosted runner.

    The list is a snapshot: runners are not reserved, and a job waits for the runner chosen here even when another frees
    first; runs that start together can all pick the PC. A job queued for a runner that went offline stays queued until
    the runner is back; to move it, cancel the run and re-run all its jobs (that reads the list again; set
    ELARNI_HOSTED=true first if the runner still shows online). Jobs already queued never move to another runner.
    """
    if external:
        runners = queue = None
    # The Linux checks go to the runner in WSL (elarni-linux-native: no Docker, scripts/check-linux-container runs them
    # natively) when it is idle, else to whichever runner labelled elarni-linux frees first; the Linux release part needs
    # the server's Docker and KVM (elarni-linux-docker). A fork's or hosted run's Linux jobs ignore these outputs.
    linux, linux_release = ['self-hosted', 'elarni-linux'], ['self-hosted', 'elarni-linux-docker']
    if crowded(runners, queue, 4, 'elarni-linux', 'elarni-linux-docker'):
        linux = linux_release = 'ubuntu-24.04'
    if standing(runners, 'elarni-linux-native') == 'idle':
        linux = ['self-hosted', 'elarni-linux-native']

    # On every event the Swift and iPhone part and the macOS release build go to the Mac's runner (label elarni-mac)
    # while it is online, busy or not: they queue there behind its current job, which beats hosted macOS runners, where a
    # job can queue for 20 minutes and then be dropped, and the iPhone part with its UI tests takes 45 to 55 minutes. The
    # macOS checks go to the Mac only when it is idle; a busy Mac leaves them to a hosted runner. An offline or
    # unregistered Mac, or no runner list, sends all three to hosted runners. The parts run one after another on the Mac.
    mac = standing(runners, 'elarni-mac')
    on_mac = {'idle': ('macos', 'macos-release', 'apple'), 'busy': ('macos-release', 'apple')}.get(mac, ())
    # GitHub runs five hosted macOS jobs at a time: with some already waiting there, the Mac's queue is shorter.
    if not crowded(runners, queue, 2, 'macos-15', 'macos-26'):
        limits = {'macos-release': 4, 'apple': 7}
        on_mac = [job for job in on_mac if job not in limits or not crowded(runners, queue, limits[job], 'elarni-mac')]
    windows, desktop = windows_runners(event, runners, queue)
    matrix = []
    for row in CHECKS:
        if row['job'] not in jobs:
            continue
        row = dict(row, runner=row['os'])
        if row['job'] in on_mac:
            row['runner'] = ['self-hosted', 'elarni-mac']
        elif row['job'] == 'windows' and not external:
            row['runner'] = windows
            if desktop:
                matrix.append({'job': 'windows-desktop', 'os': row['os'], 'part': 'Go and desktop', 'go': True, 'runner': desktop})
                row['go'] = False
        matrix.append(row)

    # The Android emulators of main and manual runs are shared with the PC when its runner is idle: it has the label
    # elarni-android-windows-host while the emulators on its Windows host are set up (android/README.md). It takes API 36
    # (the "android emulators" job) and the server keeps API 30; otherwise the server runs both. A busy native Windows
    # runner on the PC (a pull request's Windows part) also leaves both to the server.
    pc_emulators = ((ref == 'refs/heads/main' or event == 'workflow_dispatch')
                    and standing(runners, 'elarni-android-windows-host') == 'idle'
                    and standing(runners, 'elarni-windows-pc') != 'busy')
    return {
        'linux': compact('linux' in jobs),
        'linux_runner': compact(linux),
        'linux_release_runner': compact(linux_release),
        'pc_emulators': compact(pc_emulators),
        'matrix': compact(matrix),
        'server_cores': compact([row for row in SERVER_CORES if row['job'] in jobs]),
        # The iPhone UI tests (about 27 minutes on a hosted runner) run on main and manual runs, not on pull requests:
        # dispatch the workflow to try a branch.
        'ios_ui': compact(event != 'pull_request'),
    }


def output(command, sent=None):
    """What the command prints. Its failure ends the step with its exit code; its message is already in the log."""
    # Bytes, not text=True: that turns a carriage return in a file name into a line break, one name into two.
    result = subprocess.run(command, stdout=subprocess.PIPE, input=None if sent is None else os.fsencode(sent))
    if result.returncode:
        sys.exit(result.returncode)
    return os.fsdecode(result.stdout)


def changed_files(event, repository, pull_request, before, commit):
    """The names of the changed files, one per line; "many", which counts as code of every area, when GitHub cannot
    list them all or the event has no list. A moved file counts under both names: its old folder lost it."""
    if event == 'pull_request':
        names = output(['gh', 'api', '--paginate', f'repos/{repository}/pulls/{pull_request}/files',
                        '--jq', '.[] | .filename, (.previous_filename // empty)']).rstrip('\n')
        # GitHub lists at most 3000 files of a pull request; a list that long counts as every area.
        return 'many' if names.count('\n') + 1 >= 3000 else names
    # A new branch's push has no commit before it: all zeros.
    if event == 'push' and not before.startswith('0000000'):
        # The compare API lists at most 300 files; a longer list counts as code.
        return output(['gh', 'api', f'repos/{repository}/compare/{before}...{commit}', '--jq',
                       'if (.files | length) < 300 then .files[] | .filename, (.previous_filename // empty) else "many" end']).rstrip('\n')
    return 'many'


def needed_jobs(event, files):
    """The jobs scripts/check-changed names for the files. main and manual runs check everything but documentation."""
    command = [sys.executable, str(Path(__file__).with_name('check-changed')), '--ci-jobs']
    # An empty list still sends one empty line, which check-changed counts as code: every job runs.
    return output(command + (['--all'] if event != 'pull_request' else []), sent=files + '\n').split()


def read_runners(repository, token, external):
    """GitHub's list of the self-hosted runners, read once and logged; None when it is not read or is refused."""
    if external:
        print('Runner list not read: GitHub-hosted runners only')
        return None
    if not token:
        print('Runner list not read: no RUNNER_HEALTH_TOKEN; every job takes its fallback runner')
        return None
    # Not output(): a refused list must not stop the checks. The filter makes gh fail on a reply without a list too.
    reply = subprocess.run(['gh', 'api', f'repos/{repository}/actions/runners', '--jq', '[.runners[]]'],
                           env=dict(os.environ, GH_TOKEN=token), stdout=subprocess.PIPE, text=True)
    if reply.returncode:
        print('::warning::Could not list the self-hosted runners; every job takes its fallback runner')
        return None
    runners = json.loads(reply.stdout)
    print('Self-hosted runners (state, labels, name):')
    print('\n'.join('\t'.join((state(runner), ','.join(label['name'] for label in runner['labels']), runner['name']))
                    for runner in runners))
    return runners


def read_queue(event, repository, run, runners):
    """What the workflow's other unfinished runs still have to do, logged: (status, labels) of each unfinished job, and
    ('planning', []) for an older run that has not chosen its runners yet; a newer one will queue behind this run. None
    when only the state of the runners counts: on main and manual runs, without a runner list, or when GitHub does not answer."""
    if event != 'pull_request' or not runners:
        return None

    def read(path, query):
        reply = subprocess.run(['gh', 'api', f'repos/{repository}/actions/{path}', '--jq', query], stdout=subprocess.PIPE, text=True)
        return json.loads(reply.stdout) if reply.returncode == 0 else None

    others = read('workflows/checks.yml/runs?per_page=50', '[.workflow_runs[] | select(.status != "completed") | .id]')
    if others is not None:
        others = [other for other in others if other != run]
        with ThreadPoolExecutor(8) as pool:
            # .labels[] makes gh fail on a job without a list of labels too.
            replies = list(pool.map(lambda other: read(f'runs/{other}/jobs?per_page=100', '[.jobs[] | {name, status, labels: [.labels[]]}]'), others))
    if others is None or None in replies:
        print('::warning::Could not read the queue; no job moves to a hosted runner because of it')
        return None
    queue = []
    for other, jobs in zip(others, replies):
        unfinished = [job for job in jobs if job['status'] != 'completed']
        if not any(job['name'] == 'changed files' for job in unfinished):
            queue += [(job['status'], job['labels']) for job in unfinished]
        elif other < run:
            queue.append(('planning', []))
    print('Unfinished jobs of other runs (number, state, labels):')
    for (status, labels), count in sorted(Counter((status, ','.join(labels)) for status, labels in queue).items()):
        print(f'{count}\t{status}\t{labels}')
    return queue


def main():
    environment = os.environ
    event, repository = environment['GITHUB_EVENT_NAME'], environment['GITHUB_REPOSITORY']
    external = 'true' in (environment['FORK'], environment['HOSTED'])
    files = changed_files(event, repository, environment['PR'], environment['BEFORE'], environment['GITHUB_SHA'])
    jobs = needed_jobs(event, files)
    runners = read_runners(repository, environment['RUNNERS_TOKEN'], external)
    queue = read_queue(event, repository, int(environment['GITHUB_RUN_ID']), runners)

    mac, pc = standing(runners, 'elarni-mac'), standing(runners, 'elarni-windows-pc')
    windows, desktop = windows_runners(event, runners, queue)
    print(f"elarni-mac: {mac if mac in ('idle', 'busy') else 'offline, unregistered or not listed'}")
    print(f"elarni-windows-pc: {pc or 'unregistered or not listed'}; Windows build: {compact(windows)}, "
          f'separate Go and desktop: {compact(desktop)}')

    outputs = plan(event, environment['GITHUB_REF'], jobs, runners, queue, external)
    lines = ''.join(f'{name}={value}\n' for name, value in outputs.items())
    print(lines, end='')
    with open(environment['GITHUB_OUTPUT'], 'a') as file:
        file.write(lines)


if __name__ == '__main__':
    main()
