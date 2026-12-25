"""Pick the jobs of .github/workflows/checks.yml that a change needs, their checks and the runner of each: its "changed
files" job.

Reads the event from the environment, the changed files, the self-hosted runners and their queue from gh, and appends the
job's outputs to $GITHUB_OUTPUT. Standard library only, and no import from this folder but scripts/check-changed run as a
program: the job checks out these two files alone.

A merge usually puts on main the very tree its pull request or manual run has checked. Such a run keeps what it planned
to check in an artifact named after the tree (plan-<tree>); main's run reads it and leaves out the checks whose job
passed there. What pull requests skip or shorten (release builds, emulators, iPhone UI tests) still runs on main.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

# The matrix of the "checks" job; "job" is the name scripts/check-changed gives each part.
# The Windows row splits only for the PR pool. Go and shared desktop tests require an administrator.
# Hosted macOS runners are separate machines, so the parts overlap.
# The iPhone app needs Xcode 26.4 or newer, which runs only on macOS 26. The Swift checks run beside it: with them the
# checks part took 18 minutes and was the last job of a pull request; now each part takes about 12.
CHECKS = [
    {'job': 'windows', 'os': 'windows-2022', 'part': 'checks and release'},
    {'job': 'macos', 'os': 'macos-15', 'part': 'checks'},
    {'job': 'macos-release', 'os': 'macos-15', 'part': 'release'},
    {'job': 'apple', 'os': 'macos-26', 'part': 'swift and ios'},
]
# The checks of a matrix row that are steps of their own in the workflow; scripts/check-changed runs the others.
STEPS = ('release', 'swift', 'ios', 'ios-ui')
# The checks that need an administrator on Windows.
ELEVATED = {'go', 'windows'}
# The name each job has in the workflow, without the Linux release job and the server cores: main always runs those.
NAMES = {'linux': 'linux checks', **{row['job']: f"{row['os']} {row['part']}" for row in CHECKS}}
# Upstream :latest server-core compatibility checks always run on ephemeral GitHub-hosted runners, never on privileged
# persistent self-hosted runners. That leaves macOS to supply-chain.yml, which blocks nothing: since November 2026 GitHub
# has too few Macs and dropped 69 of 140 of these jobs after 15 minutes without a machine.
SERVER_CORES = [
    {'job': 'linux', 'os': 'ubuntu-latest'},
    {'job': 'windows', 'os': 'windows-2022'},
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
    times of December 2026, in minutes, self-hosted against hosted: Linux checks 5-7, Linux release 3 against 20,
    Windows 13 on the VM and 6 on the PC. An unknown queue (None) moves nothing.
    """
    if queue is None:
        return False
    # An older run that is still planning will add a job; an idle runner is about to take one.
    waiting = sum(status == 'planning' or status == 'queued' and not set(labels).isdisjoint(wanted) for status, wanted in queue)
    return waiting - sum(state(runner) == 'idle' and not label_names(runner).isdisjoint(labels) for runner in runners) >= limit


def step_flags(checks):
    """A matrix row's checks as the workflow reads them: "run" for scripts/check-changed, and a flag for each other step."""
    return {'run': ','.join(check for check in checks if check not in STEPS),
            **{check.replace('-', '_'): True for check in STEPS if check in checks}}


def windows_runners(event, runners, queue):
    """The runner of the Windows build, and that of its Go and desktop tests when they run apart (else None).

    The Windows build and non-admin checks go to the VM (elarni-windows), except on PRs while the native Windows runner
    on the LAN PC (elarni-windows-pc, a limited account of its own) is online, busy or not, no run has the API 36
    emulators on that PC, and the VM, in any state, shares the pool label elarni-windows-pr with the PC: then the first
    of the two to free takes them. An idle PC with nothing waiting for that pool gets them by its own label: it needs
    half the VM's time, and GitHub gave the VM 13 of 155 such jobs beside an idle PC. The emulators and the PC's Windows
    jobs are kept apart, so a busy PC also leaves the emulators of main and manual runs to the server; the Linux checks
    in WSL run beside its Windows jobs.
    """
    vm = ['self-hosted', 'elarni-windows']
    # With the queue unknown, only an idle runner in WSL rules the emulators out.
    emulators_on_pc = (standing(runners, 'elarni-linux-native') != 'idle' if queue is None
                       else any('elarni-android-windows-host' in wanted for _, wanted in queue))
    vm_pool = standing(runners, 'elarni-windows', 'elarni-windows-pr')
    if (event == 'pull_request' and standing(runners, 'elarni-windows-pc', 'elarni-windows-pr') in ('idle', 'busy')
            and vm_pool and not emulators_on_pc):
        # check-tests go runs elarni-core's admin-only Windows tests, and the desktop flow has only run with these rights.
        # Keep both on the VM, or a hosted Windows worker if the VM is offline.
        pool = ['self-hosted', 'elarni-windows-pr']
        waiting = queue is None or any(status == 'planning' or status == 'queued' and {*pool[1:], 'elarni-windows-pc'} & set(wanted)
                                       for status, wanted in queue)
        if standing(runners, 'elarni-windows-pc', 'elarni-windows-pr') == 'idle' and not waiting:
            pool = ['self-hosted', 'elarni-windows-pc']
        return ('windows-2022' if crowded(runners, queue, 2, 'elarni-windows-pr') else pool,
                'windows-2022' if vm_pool == 'offline' or crowded(runners, queue, 1, 'elarni-windows') else vm)
    return 'windows-2022' if crowded(runners, queue, 1, 'elarni-windows', 'elarni-windows-pr') else vm, None


def plan(event, ref, needed, runners, queue, external):
    """The job's outputs as text, from the checks each job has to run, GitHub's runner list and read_queue()'s jobs.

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

    # On every event the three Apple parts go to the Mac's runner (label elarni-mac) while it is online, however long its
    # queue, and run there one after another. That beats hosted macOS runners: about half of their jobs are dropped after
    # 15 minutes, and the iPhone part with its UI tests takes 45 to 55 minutes. An offline or unregistered Mac, or no
    # runner list, sends all three to hosted runners.
    on_mac = ('macos', 'macos-release', 'apple') if standing(runners, 'elarni-mac') in ('idle', 'busy') else ()
    windows, desktop = windows_runners(event, runners, queue)
    matrix = []
    for row in CHECKS:
        checks, runner = needed.get(row['job'], ()), row['os']
        if row['job'] in on_mac:
            runner = ['self-hosted', 'elarni-mac']
        elif row['job'] == 'windows' and not external:
            runner = windows
            if desktop:
                if elevated := [check for check in checks if check in ELEVATED]:
                    matrix.append({**row, 'part': 'Go and desktop', **step_flags(elevated), 'runner': desktop})
                checks = [check for check in checks if check not in ELEVATED]
        if checks:
            matrix.append({**row, **step_flags(checks), 'runner': runner})

    # The Android emulators of main and manual runs are shared with the PC when its runner is idle: it has the label
    # elarni-android-windows-host while the emulators on its Windows host are set up (android/README.md). It takes API 36
    # (the "android emulators" job) and the server keeps API 30; otherwise the server runs both. A busy native Windows
    # runner on the PC (a pull request's Windows part) also leaves both to the server.
    pc_emulators = ((ref == 'refs/heads/main' or event == 'workflow_dispatch')
                    and standing(runners, 'elarni-android-windows-host') == 'idle'
                    and standing(runners, 'elarni-windows-pc') != 'busy')
    return {
        'linux_checks': ','.join(needed.get('linux', ())),
        'linux_release': compact('linux-release' in needed),
        'linux_runner': compact(linux),
        'linux_release_runner': compact(linux_release),
        'pc_emulators': compact(pc_emulators),
        'matrix': compact(matrix),
        'server_cores': compact([row for row in SERVER_CORES if row['job'] in needed.get('server-cores', ())]),
    }


def planned(outputs):
    """What an artifact keeps of plan()'s outputs: the name of each job, and the checks it is to run and may stand for."""
    rows = [{'name': NAMES['linux'], 'job': 'linux', 'checks': outputs['linux_checks'].split(',')}] if outputs['linux_checks'] else []
    for row in json.loads(outputs['matrix']):
        # Not "release": pull requests build less of it, and main keeps the packages it builds.
        checks = [check for check in row['run'].split(',') if check] + [
            check for check in STEPS if check != 'release' and row.get(check.replace('-', '_'))]
        rows.append({'name': f"{row['os']} {row['part']}", 'job': row['job'], 'checks': checks})
    return rows


def without_passed(needed, passed):
    """needed without the checks that passed ({(job, check): run}), and the jobs that leaves with none: each reports as
    passed under its own name, which release.yml asks for."""
    left, reused = {}, []
    for job, checks in needed.items():
        rest = [check for check in checks if (job, check) not in passed]
        if rest:
            left[job] = rest
        else:
            runs = sorted({passed[job, check] for check in checks})
            reused.append({'name': NAMES[job], 'runs': ' '.join(map(str, runs))})
    return left, reused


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


def needed_checks(event, files):
    """The checks scripts/check-changed names for each job. main and manual runs check everything but documentation."""
    command = [sys.executable, str(Path(__file__).with_name('check-changed')), '--ci-checks']
    # An empty list still sends one empty line, which check-changed counts as code: every check runs.
    return json.loads(output(command + (['--all'] if event != 'pull_request' else []), sent=files + '\n'))


def read_passed(repository, tree):
    """The checks that passed on this tree in a pull request's or manual run: {(job, check): run}. Empty when GitHub does
    not answer: every check then runs.

    A run can name its artifacts as it likes, so the name alone proves nothing. Only a run of this workflow counts, on a
    branch of this repository whose own tree is this one: its workflow and this script were then main's own too.
    """
    def read(path, *options):
        reply = subprocess.run(['gh', 'api', *options, f'repos/{repository}/{path}'], stdout=subprocess.PIPE)
        if reply.returncode:
            raise OSError(f'no reply for {path}')
        return reply.stdout  # bytes: the artifact is a zip file

    passed = {}
    try:
        found = json.loads(read(f'actions/artifacts?name=plan-{tree}&per_page=100', '--jq',
                                '[.artifacts[] | select(.expired | not) | {id, run: .workflow_run.id}]'))
        for artifact in found:
            run = json.loads(read(f"actions/runs/{artifact['run']}", '--jq',
                                  '{path, event, head_sha, own: (.head_repository.id == .repository.id)}'))
            if (not run['own'] or run['path'] != '.github/workflows/checks.yml' or run['event'] not in ('pull_request', 'workflow_dispatch')
                    or read(f"git/commits/{run['head_sha']}", '--jq', '.tree.sha').decode().strip() != tree):
                print(f"Run {artifact['run']} has a plan for this tree and does not count: not a run of these checks on a branch with this tree")
                continue
            with zipfile.ZipFile(io.BytesIO(read(f"actions/artifacts/{artifact['id']}/zip"))) as archive:
                rows = json.loads(archive.read('plan.json'))
            green = read(f"actions/runs/{artifact['run']}/jobs?per_page=100", '--paginate', '--jq',
                         '.jobs[] | select(.conclusion == "success") | .name').decode().splitlines()
            for row in rows:
                if row['name'] in green:
                    passed |= {(row['job'], check): artifact['run'] for check in row['checks']}
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f'::warning::Could not read what already passed on this tree; every check runs ({error})')
        return {}
    for run in sorted(set(passed.values())):
        print(f'Passed on this tree in run {run}, not repeated:',
              ', '.join(f'{job} {check}' for (job, check), where in passed.items() if where == run))
    return passed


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
    needed, reused = needed_checks(event, files), []
    # The tree tested here: that of the commit, which for a pull request is its merge into the base branch.
    tree = output(['gh', 'api', f"repos/{repository}/git/commits/{environment['GITHUB_SHA']}", '--jq', '.tree.sha']).strip()
    if event == 'push':
        needed, reused = without_passed(needed, read_passed(repository, tree))
    runners = read_runners(repository, environment['RUNNERS_TOKEN'], external)
    queue = read_queue(event, repository, int(environment['GITHUB_RUN_ID']), runners)

    mac, pc = standing(runners, 'elarni-mac'), standing(runners, 'elarni-windows-pc')
    windows, desktop = windows_runners(event, runners, queue)
    print(f"elarni-mac: {mac if mac in ('idle', 'busy') else 'offline, unregistered or not listed'}")
    print(f"elarni-windows-pc: {pc or 'unregistered or not listed'}; Windows build: {compact(windows)}, "
          f'separate Go and desktop: {compact(desktop)}')

    outputs = plan(event, environment['GITHUB_REF'], needed, runners, queue, external)
    # A fork's results never stand for main's (read_passed): its plan is not kept.
    keep = event != 'push' and environment['FORK'] != 'true'
    if keep:
        Path('plan.json').write_text(compact(planned(outputs)))
    outputs |= {'reused': compact(reused), 'plan': f'plan-{tree}' if keep else ''}
    lines = ''.join(f'{name}={value}\n' for name, value in outputs.items())
    print(lines, end='')
    with open(environment['GITHUB_OUTPUT'], 'a') as file:
        file.write(lines)


if __name__ == '__main__':
    main()
