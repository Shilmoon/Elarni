"""Pick the jobs of .github/workflows/checks.yml that a change needs, and the runner of each: its "changed files" job.

Reads the event from the environment, the changed files and the self-hosted runners from gh, and appends the job's
outputs to $GITHUB_OUTPUT. Standard library only, and no import from this folder but scripts/check-changed run as a
program: the job checks out these two files alone.
"""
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


def standing(runners, *labels):
    """How the listed runners with every label given stand: 'idle' when one is, else 'busy' when one is online, else
    'offline' when one is listed; None when none is."""
    found = {state(runner) for runner in runners or ()
             if set(labels) <= {label['name'] for label in runner['labels']}}
    return next((name for name in ('idle', 'busy', 'offline') if name in found), None)


def windows_runners(event, runners):
    """The runner of the Windows build, and that of its Go and desktop tests when they run apart (else None).

    The Windows build and non-admin checks go to the VM (elarni-windows), except on PRs while the native Windows runner
    on the LAN PC (elarni-windows-pc, a limited account of its own) is online, busy or not, the runner in WSL on that PC
    is idle, and the VM, in any state, shares the pool label elarni-windows-pr with the PC: then the first of the two to
    free takes them. The PC's Windows jobs and the API 36 emulators WSL runs on it are kept apart: a busy WSL keeps pull
    requests on the VM, and a busy PC leaves the emulators of main and manual runs to the server.
    """
    vm = ['self-hosted', 'elarni-windows']
    vm_pool = standing(runners, 'elarni-windows', 'elarni-windows-pr')
    if (event == 'pull_request' and standing(runners, 'elarni-windows-pc', 'elarni-windows-pr') in ('idle', 'busy')
            and vm_pool and standing(runners, 'elarni-linux-native') == 'idle'):
        # check-tests go and check-windows both run elarni-core's admin-only Windows tests.
        # Keep those on the VM, or a hosted Windows worker if the VM is offline.
        return ['self-hosted', 'elarni-windows-pr'], 'windows-2022' if vm_pool == 'offline' else vm
    return vm, None


def plan(event, ref, jobs, runners, external):
    """The job's outputs as text, from the jobs scripts/check-changed named and GitHub's runner list.

    runners is None when the list was not read or was refused: every job then takes its fallback runner. external marks
    a fork's pull request or an ELARNI_HOSTED run: these read no runner list and use no self-hosted runner.

    The list is a snapshot: runners are not reserved, and a job waits for the runner chosen here even when another frees
    first; runs that start together can all pick the PC. A job queued for a runner that went offline stays queued until
    the runner is back; to move it, cancel the run and re-run all its jobs (that reads the list again; set
    ELARNI_HOSTED=true first if the runner still shows online). Jobs already queued never move to another runner.
    """
    if external:
        runners = None
    # The Linux checks go to the runner in WSL (elarni-linux-native: no Docker, scripts/check-linux-container runs them
    # natively) when it is idle, else to whichever runner labelled elarni-linux frees first; the Linux release part needs
    # the server's Docker and KVM (elarni-linux-docker). A fork's or hosted run's Linux jobs ignore this output.
    linux = 'elarni-linux-native' if standing(runners, 'elarni-linux-native') == 'idle' else 'elarni-linux'

    # On every event the Swift and iPhone part and the macOS release build go to the Mac's runner (label elarni-mac)
    # while it is online, busy or not: they queue there behind its current job, which beats hosted macOS runners, where a
    # job can queue for 20 minutes and then be dropped, and the iPhone part with its UI tests takes 45 to 55 minutes. The
    # macOS checks go to the Mac only when it is idle; a busy Mac leaves them to a hosted runner. An offline or
    # unregistered Mac, or no runner list, sends all three to hosted runners. The parts run one after another on the Mac.
    mac = standing(runners, 'elarni-mac')
    on_mac = {'idle': ('macos', 'macos-release', 'apple'), 'busy': ('macos-release', 'apple')}.get(mac, ())
    windows, desktop = windows_runners(event, runners)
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
        'linux_runner': compact(['self-hosted', linux]),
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


def main():
    environment = os.environ
    event, repository = environment['GITHUB_EVENT_NAME'], environment['GITHUB_REPOSITORY']
    external = 'true' in (environment['FORK'], environment['HOSTED'])
    files = changed_files(event, repository, environment['PR'], environment['BEFORE'], environment['GITHUB_SHA'])
    jobs = needed_jobs(event, files)
    runners = read_runners(repository, environment['RUNNERS_TOKEN'], external)

    mac, pc = standing(runners, 'elarni-mac'), standing(runners, 'elarni-windows-pc')
    windows, desktop = windows_runners(event, runners)
    print(f"elarni-mac: {mac if mac in ('idle', 'busy') else 'offline, unregistered or not listed'}")
    print(f"elarni-windows-pc: {pc or 'unregistered or not listed'}; Windows build: {compact(windows)}, "
          f'separate Go and desktop: {compact(desktop)}')

    lines = ''.join(f'{name}={value}\n' for name, value in plan(event, environment['GITHUB_REF'], jobs, runners, external).items())
    print(lines, end='')
    with open(environment['GITHUB_OUTPUT'], 'a') as outputs:
        outputs.write(lines)


if __name__ == '__main__':
    main()
