"""The runner choice of checks.yml's "changed files" step: the rules in scripts/ci_plan.py, asked directly. That step,
and runner-health.yml's check, also run as GitHub runs them: their own scripts, read from the workflow files, under bash
against a stand-in gh with made-up runner lists. No network."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

import ci_plan
from script_loader import load_script

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / '.github' / 'workflows'
REPO = 'owner/elarni'
GITHUB_TOKEN = 'github-token-value'
RUNNERS_TOKEN = 'runners-token-value'
MAC = ['self-hosted', 'elarni-mac']
WINDOWS = ['self-hosted', 'elarni-windows']
# The shared pool of pull requests' Windows checks: the VM, and the native runner on the PC that also hosts WSL.
POOL = ['self-hosted', 'elarni-windows-pr']
PC = ['self-hosted', 'elarni-windows-pc']
HOSTED_APPLE = {'macos': 'macos-15', 'macos-release': 'macos-15', 'apple': 'macos-26'}
# A file that every check depends on.
CODE = ('mise.toml',)
TREE = 'd' * 40
# What scripts/check-changed names for each job: for CODE on a pull request, and on main.
PULL_REQUEST, MAIN = (load_script('check-changed').ci_checks(CODE, every) for every in (False, True))
# In place of the runner list or of the queue, for a reply GitHub refused.
REFUSED = None
RUN = 1000
# The queue: other runs of checks.yml as {run: [(status, labels)]}; PLANNING is a run that has not chosen its runners yet.
PLANNING = [('in_progress', ['ubuntu-24.04'])]


def queued(count, *labels):
    return {RUN - 1: [('queued', list(labels))] * count}


def indent(line):
    return len(line) - len(line.lstrip(' '))


def block(lines, start, parent):
    """The lines after lines[start] indented deeper than parent, blank ones included."""
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or indent(lines[end]) > parent):
        end += 1
    return lines[start + 1:end]


def step(workflow, first_line):
    """The env and run script of the workflow step whose first line is "- <first_line>", read by indentation."""
    lines = (WORKFLOWS / workflow).read_text().splitlines()
    start = next(index for index, line in enumerate(lines) if line.strip() == f'- {first_line}')
    keys = indent(lines[start]) + 2
    body = [lines[start][:keys - 2] + '  ' + first_line] + block(lines, start, keys - 1)
    env, script = {}, None
    for index, line in enumerate(body):
        if indent(line) != keys:
            continue
        if line.strip() == 'env:':
            entries = block(body, index, keys)
            column = min(indent(entry) for entry in entries if entry.strip())
            for number, entry in enumerate(entries):
                if indent(entry) != column or entry.strip().startswith('#'):
                    continue
                name, value = entry.strip().split(':', 1)
                value = value.strip()
                if value == '>-':
                    value = ' '.join(part.strip() for part in block(entries, number, column) if part.strip())
                env[name] = value
        elif line.strip() == 'run: |':
            run = block(body, index, keys)
            column = min(indent(entry) for entry in run if entry.strip())
            script = '\n'.join(entry[column:] for entry in run) + '\n'
        elif re.match(r'run: [^|>]', line.strip()):
            script = line.strip().split(': ', 1)[1] + '\n'
    assert script is not None and '${{' not in script, f'{workflow}: no run script of plain shell in step {first_line}'
    return env, script


def checkout_options(workflow, job):
    """The with: values of the job's checkout step; one written as "|" is the list of its lines."""
    lines = (WORKFLOWS / workflow).read_text().splitlines()
    body = block(lines, lines.index(f'  {job}:'), 2)
    start = next(index for index, line in enumerate(body) if line.startswith('      - uses: actions/checkout@'))
    options = block(body, body.index('        with:', start), 8)
    values = {}
    for index, line in enumerate(options):
        if indent(line) == 10 and not line.strip().startswith('#'):
            name, value = line.strip().split(':', 1)
            values[name] = [entry.strip() for entry in block(options, index, 10)] if value.strip() == '|' else value.strip()
    return values


def runner(name, *labels, status='online', busy=False):
    return {'id': abs(hash(name)) % 1000, 'name': name, 'os': 'Linux', 'status': status, 'busy': busy,
            'labels': [{'name': label} for label in ('self-hosted', *labels)]}


def fleet(server='online', wsl='online', windows='online', mac='online', pc='online', busy=(), unpooled=()):
    """The five self-hosted runners and their labels; "absent" leaves one unregistered, and the runners named in
    unpooled lack the label of the pull requests' Windows pool."""
    runners = [runner('elarni-linux-server', 'Linux', 'elarni-linux', 'elarni-linux-docker', status=server),
               runner('elarni-linux-wsl', 'Linux', 'elarni-linux-native', 'elarni-linux', 'elarni-android-windows-host', status=wsl),
               runner('elarni-windows-vm', 'Windows', 'elarni-windows', 'elarni-windows-pr', status=windows),
               runner('elarni-mac', 'macOS', 'ARM64', 'elarni-mac', status=mac),
               # As GitHub lists the runner of the PC's limited Windows account: no default labels.
               runner('elarni-windows-pc', 'elarni-windows-pc', 'elarni-windows-pr', status=pc)]
    return [dict(entry, busy=entry['name'] in busy,
                 labels=[label for label in entry['labels'] if entry['name'] not in unpooled or label['name'] != 'elarni-windows-pr'])
            for entry in runners if entry['status'] != 'absent']


# gh as the steps call it: "api [--paginate] <path> [--jq <filter>]", replying in GitHub's shapes; --jq goes to jq -r.
FAKE_GH = '''
import json, os, subprocess, sys, zipfile
args = sys.argv[1:]
with open(os.environ['FAKE_GH_LOG'], 'a') as log:
    log.write(json.dumps({'args': args, 'token': os.environ.get('GH_TOKEN', '')}) + '\\n')
state = json.load(open(os.environ['FAKE_GH_STATE']))
assert args[0] == 'api', args
path, query, rest = None, None, args[1:]
while rest:
    word = rest.pop(0)
    if word == '--jq':
        query = rest.pop(0)
    elif word != '--paginate':
        path = word.split('?')[0]
repo = 'repos/' + os.environ['GITHUB_REPOSITORY'] + '/'
if state['files'] is None and '/actions/' not in path:
    sys.exit('HTTP 502: Bad Gateway')
# "new <- old" is a moved file.
files = [dict(zip(('filename', 'previous_filename'), name.split(' <- '))) for name in state['files'] or ()]
if path.startswith(repo + 'pulls/'):
    reply = files
elif path.startswith(repo + 'compare/'):
    reply = {'files': files}
elif path.startswith(repo + 'git/commits/'):
    trees = {run['head']: run.get('tree', state['tree']) for run in state['passed'] or ()}
    reply = {'tree': {'sha': trees.get(path.split('/')[-1], state['tree'])}}
elif path == repo + 'actions/artifacts':
    if state['passed'] is None:
        sys.exit('HTTP 502: Bad Gateway')
    assert next(word for word in args if 'artifacts?' in word).split('?')[1].split('&')[0] == 'name=plan-' + state['tree']
    reply = {'artifacts': [{'id': number, 'expired': run.get('expired', False), 'workflow_run': {'id': run['id']}}
                           for number, run in enumerate(state['passed'])]}
elif path in [repo + 'actions/runs/' + str(run['id']) for run in state['passed'] or ()]:
    run = next(run for run in state['passed'] if str(run['id']) == path.split('/')[-1])
    reply = {'path': run.get('path', '.github/workflows/checks.yml'), 'event': run['event'], 'head_sha': run['head'],
             'head_repository': {'id': run.get('repository', 7)}, 'repository': {'id': 7}}
elif path.startswith(repo + 'actions/artifacts/') and path.endswith('/zip'):
    with zipfile.ZipFile(sys.stdout.buffer, 'w') as archive:
        archive.writestr('plan.json', state['passed'][int(path.split('/')[-2])]['plan'])
    sys.exit()
elif path.split('/')[-1] == 'jobs' and path.split('/')[-2] in [str(run['id']) for run in state['passed'] or ()]:
    run = next(run for run in state['passed'] if str(run['id']) == path.split('/')[-2])
    reply = {'jobs': [{'name': name, 'conclusion': conclusion} for name, conclusion in run['jobs'].items()]}
elif path == repo + 'actions/workflows/checks.yml/runs':
    if state['queue'] is None:
        sys.exit('HTTP 502: Bad Gateway')
    reply = {'workflow_runs': [{'id': int(run), 'status': 'queued'} for run in state['queue']]
                              + [{'id': int(os.environ['GITHUB_RUN_ID']), 'status': 'in_progress'}, {'id': 1, 'status': 'completed'}]}
elif path.startswith(repo + 'actions/runs/') and path.endswith('/jobs'):
    run = path.split('/')[-2]
    jobs = state['queue'][run]
    planning = jobs == state['planning']
    reply = {'jobs': [{'run_id': int(run), 'name': 'changed files', 'labels': ['ubuntu-24.04'],
                       'status': 'in_progress' if planning else 'completed'}]
                     + [{'run_id': int(run), 'name': 'a job', 'status': status, 'labels': labels}
                        for status, labels in jobs if not planning]}
elif path == repo + 'actions/runners':
    if state['runners'] is None:
        sys.exit('HTTP 403: Resource not accessible by personal access token')
    reply = {'total_count': len(state['runners']), 'runners': state['runners']}
else:
    sys.exit('unexpected path ' + path)
text = json.dumps(reply)
if query is None:
    print(text)
else:
    sys.exit(subprocess.run(['jq', '-r', query], input=text, text=True).returncode)
'''


@unittest.skipIf(sys.platform == 'win32', 'these steps run on ubuntu-24.04 runners')
@unittest.skipUnless(shutil.which('bash') and shutil.which('jq'), 'needs bash and jq, as on the GitHub-hosted runner')
class WorkflowStep(unittest.TestCase):
    def run_step(self, workflow, first_line, env, files=(), runners=None, checkout=(), queue=(), passed=()):
        """Run the step's script with bash -e, as GitHub does for a run step without a shell; return the result,
        its outputs (the plan it keeps for main among them) and the gh calls."""
        defaults, script = step(workflow, first_line)
        expressions = sorted(name for name, value in defaults.items() if '${{' in value)
        self.assertEqual(sorted(set(expressions) & set(env)), expressions, 'each ${{ }} env value is set by the test')
        with tempfile.TemporaryDirectory(prefix='elarni-ci-step-') as directory:
            directory = Path(directory)
            work, tools = directory / 'work', directory / 'bin'
            tools.mkdir()
            for relative in checkout:
                (work / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / relative, work / relative)
            work.mkdir(exist_ok=True)
            gh = tools / 'gh'
            gh.write_text(f'#!{sys.executable}\n{FAKE_GH}')
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            (directory / 'state.json').write_text(json.dumps(
                {'files': files, 'runners': runners, 'queue': dict(queue) if queue is not None else None, 'planning': PLANNING,
                 'tree': TREE, 'passed': passed}))
            (directory / 'step.sh').write_text(script)
            (directory / 'output').touch()
            # This environment (HOME and the like, which tool shims such as mise's need) without the GitHub and gh
            # variables of a CI job running these tests; the step gets its own.
            inherited = {name: value for name, value in os.environ.items() if not name.startswith(('GITHUB_', 'GH_'))}
            environment = {**inherited, 'PATH': f'{tools}{os.pathsep}{os.environ["PATH"]}',
                           'GITHUB_REPOSITORY': REPO, 'GITHUB_RUN_ID': str(RUN), 'GITHUB_SHA': 'c' * 40, 'GITHUB_OUTPUT': str(directory / 'output'),
                           'FAKE_GH_LOG': str(directory / 'gh.log'), 'FAKE_GH_STATE': str(directory / 'state.json'),
                           **defaults, **env}
            result = subprocess.run(['bash', '-e', str(directory / 'step.sh')], cwd=work, env=environment,
                                    capture_output=True, text=True, timeout=60)
            outputs = dict(line.split('=', 1) for line in (directory / 'output').read_text().splitlines() if '=' in line)
            if (work / 'plan.json').exists():
                outputs['kept'] = (work / 'plan.json').read_text()
            log = directory / 'gh.log'
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, outputs, calls


class ChangedFilesRouting(WorkflowStep):
    """checks.yml's "changed files" step picks the jobs and, from one runner list, the runner of each."""
    REFS = {'pull_request': 'refs/pull/7/merge', 'push': 'refs/heads/main', 'workflow_dispatch': 'refs/heads/feature'}

    def run_changes(self, files=CODE, runners=(), event='pull_request', fork=False, hosted=False, token=RUNNERS_TOKEN, queue=(), passed=()):
        """Run the step from the files the job checks out: its result, outputs and gh calls. runners=() means fleet()."""
        env = {'GITHUB_EVENT_NAME': event, 'GITHUB_REF': self.REFS[event], 'GH_TOKEN': GITHUB_TOKEN,
               'PR': '7' if event == 'pull_request' else '', 'BEFORE': 'b' * 40 if event == 'push' else '',
               'FORK': str(fork).lower(), 'HOSTED': str(hosted).lower(), 'RUNNERS_TOKEN': token}
        return self.run_step('checks.yml', 'id: files', env, files=files, runners=fleet() if runners == () else runners,
                             checkout=checkout_options('checks.yml', 'changes')['sparse-checkout'], queue=queue, passed=passed)

    @staticmethod
    def routes(outputs):
        """The runner of each matrix row: {job: runner}, with the Go and desktop tests of a split Windows row apart."""
        return {'windows-desktop' if entry['part'] == 'Go and desktop' else entry['job']: entry['runner'] for entry in json.loads(outputs['matrix'])}

    def changes(self, **options):
        """The step's outputs, its matrix as {job: runner}, its runner-list calls and log, for run_changes's options."""
        result, outputs, calls = self.run_changes(**options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for value in (RUNNERS_TOKEN, GITHUB_TOKEN):
            self.assertNotIn(value, result.stdout + result.stderr)
        return SimpleNamespace(**outputs, routes=self.routes(outputs),
                               runner_calls=[call for call in calls if '/actions/runners' in ' '.join(call['args'])],
                               log=result.stdout + result.stderr)

    def plan(self, runners=(), event='pull_request', external=False, queue=()):
        """ci_plan.plan() for a change that needs every job: the same outputs and routes, without running the step."""
        # The step reads no queue without a runner list.
        jobs = None if queue is REFUSED or runners is REFUSED else [job for jobs in dict(queue).values() for job in jobs]
        needed = PULL_REQUEST if event == 'pull_request' else MAIN
        outputs = ci_plan.plan(event, self.REFS[event], needed, fleet() if runners == () else runners, jobs, external)
        return SimpleNamespace(**outputs, routes=self.routes(outputs))

    def test_an_idle_mac_takes_the_three_apple_parts(self):
        self.assertEqual(self.plan().routes, {'windows': PC, 'windows-desktop': WINDOWS, 'macos': MAC, 'macos-release': MAC, 'apple': MAC})

    def test_a_busy_mac_keeps_the_three_apple_parts(self):
        outputs = self.changes(runners=fleet(busy={'elarni-mac'}))
        self.assertEqual(outputs.routes, {'windows': PC, 'windows-desktop': WINDOWS, 'macos': MAC, 'macos-release': MAC, 'apple': MAC})
        self.assertIn('elarni-mac: busy', outputs.log)

    def test_an_offline_or_unregistered_mac_sends_every_apple_part_to_hosted_runners(self):
        for status in ('offline', 'absent'):
            with self.subTest(status):
                self.assertEqual(self.plan(runners=fleet(mac=status)).routes, {'windows': PC, 'windows-desktop': WINDOWS, **HOSTED_APPLE})

    def test_without_a_runner_list_every_job_keeps_its_fallback(self):
        refused, untokened = self.changes(event='push', runners=REFUSED), self.changes(event='push', token='')
        for case, outputs, reads in (('refused', refused, 1), ('no token', untokened, 0)):
            with self.subTest(case):
                self.assertEqual(outputs.routes, {'windows': WINDOWS, **HOSTED_APPLE})
                self.assertEqual(outputs.linux_runner, '["self-hosted","elarni-linux"]')
                self.assertEqual(outputs.pc_emulators, 'false')
                self.assertEqual(len(outputs.runner_calls), reads)
        self.assertIn('::warning::', refused.log)

    def test_the_runner_list_is_read_once_with_the_runners_token(self):
        calls = self.changes(runners=fleet(busy={'elarni-mac'})).runner_calls
        self.assertEqual([call['token'] for call in calls], [RUNNERS_TOKEN])

    def test_forks_and_hosted_runs_never_read_the_runners_or_use_self_hosted_ones(self):
        for case, options in (('fork', {'fork': True}), ('hosted', {'hosted': True}), ('hosted manual run', {'hosted': True, 'event': 'workflow_dispatch'})):
            outputs = self.changes(**options)
            with self.subTest(case):
                self.assertEqual(outputs.routes, {'windows': 'windows-2022', **HOSTED_APPLE})
                self.assertEqual(outputs.matrix, self.plan(external=True, event=options.get('event', 'pull_request')).matrix)
                self.assertEqual(outputs.runner_calls, [])
                self.assertNotIn('Unfinished jobs', outputs.log)
                self.assertEqual(outputs.pc_emulators, 'false')
                self.assertNotIn('self-hosted', outputs.matrix + outputs.server_cores)

    def test_the_linux_checks_take_the_wsl_runner_only_while_it_is_idle(self):
        for runners, expected in ((fleet(), 'elarni-linux-native'), (fleet(busy={'elarni-linux-wsl'}), 'elarni-linux'),
                                  (fleet(wsl='offline'), 'elarni-linux'), (fleet(wsl='absent'), 'elarni-linux')):
            with self.subTest(expected=expected, runners=[(r['name'], r['status'], r['busy']) for r in runners]):
                self.assertEqual(json.loads(self.plan(runners=runners).linux_runner), ['self-hosted', expected])

    def test_the_pc_emulators_need_an_idle_wsl_runner_on_main_and_manual_runs(self):
        for event, runners, expected in (('push', fleet(), 'true'), ('workflow_dispatch', fleet(), 'true'),
                                         ('push', fleet(busy={'elarni-linux-wsl'}), 'false'),
                                         ('push', fleet(wsl='offline'), 'false'), ('pull_request', fleet(), 'false')):
            with self.subTest(event=event, expected=expected):
                self.assertEqual(self.plan(event=event, runners=runners).pc_emulators, expected)

    def rows(self, outputs):
        """The steps of each matrix row: what scripts/check-changed runs there, then the flags of the others."""
        return {f"{entry['os']} {entry['part']}": ' '.join([entry['run'], *(name for name in ('release', 'swift', 'ios', 'ios_ui') if entry.get(name))]).strip()
                for entry in json.loads(outputs.matrix)}

    def test_main_and_manual_runs_check_everything(self):
        for event in ('push', 'workflow_dispatch'):
            with self.subTest(event):
                outputs = self.changes(files=('android/app/build.gradle.kts',), event=event, runners=fleet(busy={'elarni-mac'}))
                self.assertEqual((outputs.linux_checks, outputs.linux_release), ('flutter,go,lint,race,rust,scripts,windows', 'true'))
                self.assertEqual(outputs.routes, {'windows': WINDOWS, 'macos': MAC, 'macos-release': MAC, 'apple': MAC})
                self.assertEqual(self.rows(outputs), {
                    'windows-2022 checks and release': 'flutter,go,rust,scripts,windows release', 'macos-15 checks': 'flutter,go,rust,scripts',
                    'macos-15 release': 'release', 'macos-26 swift and ios': 'swift ios ios_ui'})

    def test_a_pull_request_runs_only_the_checks_its_files_can_affect(self):
        outputs = self.changes(files=('lib/app.dart',))
        self.assertEqual((outputs.linux_checks, outputs.linux_release, outputs.server_cores), ('flutter,scripts,windows', 'true', '[]'))
        self.assertEqual(self.rows(outputs), {'windows-2022 checks and release': 'flutter release', 'windows-2022 Go and desktop': 'windows',
                                              'macos-15 release': 'release'})
        outputs = self.changes(files=('third_party/modifications.json',))
        self.assertEqual((outputs.linux_checks, outputs.linux_release, outputs.matrix), ('scripts', 'false', '[]'))
        # Without a check for the pool, only the part that needs an administrator runs on Windows.
        self.assertEqual(self.rows(self.changes(files=('Vendor/libXray/share/links_test.go',))),
                         {'windows-2022 Go and desktop': 'go,windows', 'macos-15 checks': 'go', 'macos-26 swift and ios': 'swift ios'})

    def test_every_check_of_the_plan_has_its_step(self):
        # scripts/check-changed runs those of a row's "run"; each other one is the condition of a step.
        commands, conditions = load_script('check-changed').COMMANDS, ' '.join(entry.get('if', '') for entry in job_steps('checks.yml', 'checks'))
        for job in ('windows', 'macos', 'macos-release', 'apple'):
            for check in MAIN[job]:
                with self.subTest(job=job, check=check):
                    if check in ci_plan.STEPS:
                        self.assertRegex(conditions, rf"matrix\.{check.replace('-', '_')}\b")
                    else:
                        self.assertIn(check, commands)

    def test_the_iphone_tests_left_alone_on_main_get_their_rust_target(self):
        # Without the iPhone builds; a new runner has neither target.
        first, tests = [entry['run'] for entry in job_steps('checks.yml', 'checks') if entry.get('if') == 'matrix.ios || matrix.ios_ui']
        self.assertEqual(first, 'rustup target add aarch64-apple-ios aarch64-apple-ios-sim')

    def test_documentation_runs_no_platform_job(self):
        for event in ('pull_request', 'push'):
            with self.subTest(event):
                outputs = self.changes(files=('README.md', 'docs/TESTING.md'), event=event)
                self.assertEqual((outputs.linux_checks, outputs.linux_release, outputs.matrix, outputs.server_cores, outputs.reused),
                                 ('', 'false', '[]', '[]', '[]'))

    def test_a_platform_folder_runs_only_its_jobs_on_their_runners(self):
        busy = fleet(busy={'elarni-mac'})
        for files, expected in ((('ios/Elarni/Elarni/Info.plist',), {'macos': MAC, 'apple': MAC}),
                                (('macos/Runner/AppDelegate.swift',), {'macos': MAC, 'macos-release': MAC, 'apple': MAC}),
                                (('windows/runner/main.cpp',), {'windows': PC}),
                                (('android/app/build.gradle.kts',), {})):
            with self.subTest(files[0]):
                self.assertEqual(self.changes(files=files, runners=busy).routes, expected)

    # What main has left once its pull request passed every check on the same tree.
    LEFT = {'windows-2022 checks and release': 'release', 'macos-15 checks': 'flutter', 'macos-15 release': 'release', 'macos-26 swift and ios': 'ios_ui'}

    def passed(self, run=501, event='pull_request', files=CODE, failed=(), **artifact):
        """A finished run on main's tree as GitHub lists it: the plan the step kept there, and how its jobs ended."""
        kept = self.changes(event=event, files=files).kept
        return {'id': run, 'event': event, 'head': f'{run:040}', 'plan': kept, 'jobs': {row['name']: 'failure' if row['name'] in failed else 'success' for row in json.loads(kept)}, **artifact}

    def test_main_does_not_repeat_what_passed_on_its_tree(self):
        outputs = self.changes(event='push', passed=[self.passed()])
        self.assertEqual((outputs.linux_checks, outputs.linux_release), ('', 'true'))
        self.assertEqual(self.rows(outputs), self.LEFT)
        self.assertEqual(json.loads(outputs.reused), [{'name': 'linux checks', 'runs': '501'}])
        self.assertEqual(len(json.loads(outputs.server_cores)), 2)
        self.assertIn('Passed on this tree in run 501, not repeated: linux flutter', outputs.log)

    def test_after_a_manual_run_only_the_builds_main_keeps_are_left(self):
        outputs = self.changes(event='push', passed=[self.passed(event='workflow_dispatch')])
        self.assertEqual(self.rows(outputs), {'windows-2022 checks and release': 'release', 'macos-15 release': 'release'})
        self.assertEqual([row['name'] for row in json.loads(outputs.reused)], ['linux checks', 'macos-15 checks', 'macos-26 swift and ios'])

    def test_main_runs_what_the_pull_request_skipped_or_failed(self):
        outputs = self.changes(event='push', passed=[self.passed(files=('lib/app.dart',))])
        self.assertEqual(outputs.linux_checks, 'go,lint,race,rust')
        self.assertEqual(self.rows(outputs), {**self.LEFT, 'windows-2022 checks and release': 'go,rust,scripts release',
                                              'macos-15 checks': 'flutter,go,rust,scripts', 'macos-26 swift and ios': 'swift ios ios_ui'})
        failed = self.passed(failed={'linux checks', 'windows-2022 Go and desktop'})
        outputs = self.changes(event='push', passed=[failed])
        self.assertEqual((outputs.linux_checks, outputs.reused), (','.join(MAIN['linux']), '[]'))
        self.assertEqual(self.rows(outputs), {**self.LEFT, 'windows-2022 checks and release': 'go,windows release'})
        # Another run of the same tree fills the gap.
        outputs = self.changes(event='push', passed=[failed, self.passed(502)])
        self.assertEqual((outputs.linux_checks, self.rows(outputs)), ('', self.LEFT))

    def test_main_runs_everything_when_no_run_of_its_tree_can_be_trusted_or_read(self):
        for case, passed in (('no run', []), ('a fork', [self.passed(repository=8)]), ('expired', [self.passed(expired=True)]),
                             ('another workflow', [self.passed(path='.github/workflows/other.yml')]), ('another event', [{**self.passed(), 'event': 'push'}]),
                             # Its branch may have had a workflow or scripts of its own.
                             ('a branch with another tree', [self.passed(tree='e' * 40)]), ('refused', None), ('damaged', [self.passed(plan='{')])):
            with self.subTest(case):
                outputs = self.changes(event='push', passed=passed)
                self.assertEqual(outputs.linux_checks, ','.join(MAIN['linux']))
                self.assertEqual((outputs.matrix, outputs.reused), (self.plan(event='push').matrix, '[]'))
                self.assertEqual('::warning::Could not read what already passed' in outputs.log, case in ('refused', 'damaged'))

    def test_only_runs_that_main_may_trust_keep_their_plan_and_manual_runs_repeat_everything(self):
        for options, kept in (({}, True), ({'event': 'workflow_dispatch'}, True), ({'hosted': True}, True), ({'fork': True}, False), ({'event': 'push'}, False)):
            with self.subTest(**options):
                outputs = self.changes(**options)
                self.assertEqual(outputs.plan, f'plan-{TREE}' if kept else '')
                self.assertEqual(hasattr(outputs, 'kept'), kept)
        outputs = self.changes(event='workflow_dispatch', passed=[self.passed()])
        self.assertEqual((outputs.matrix, outputs.reused), (self.plan(event='workflow_dispatch').matrix, '[]'))

    def test_a_pull_request_shares_the_windows_pool_while_the_pc_is_online(self):
        # A busy worker stays in the pool: the job takes whichever frees first. The VM needs only the pool label.
        # WSL on the PC may be busy with Linux checks, offline or gone.
        busy = {'elarni-windows-pc'}
        for runners in (fleet(busy=busy), fleet(busy=busy | {'elarni-linux-wsl'}), fleet(busy=busy, wsl='offline'), fleet(busy=busy, wsl='absent'),
                        fleet(busy=busy | {'elarni-windows-vm', 'elarni-mac'}), fleet(busy=busy, windows='offline')):
            with self.subTest(runners=[(r['name'], r['status'], r['busy']) for r in runners]):
                self.assertEqual(self.plan(runners=runners).routes['windows'], POOL)
        self.assertIn('Windows build: ["self-hosted","elarni-windows-pr"]', self.changes(runners=fleet(busy=busy)).log)

    def test_an_idle_pc_gets_the_windows_part_unless_the_pool_has_jobs_waiting(self):
        for runners in (fleet(), fleet(busy={'elarni-windows-vm'}), fleet(busy={'elarni-linux-wsl'}), fleet(wsl='absent'), fleet(windows='offline')):
            with self.subTest(runners=[(r['name'], r['status'], r['busy']) for r in runners]):
                self.assertEqual(self.plan(runners=runners).routes['windows'], PC)
        for queue in (queued(1, *POOL), queued(1, *PC), {RUN - 1: PLANNING}, REFUSED):
            with self.subTest(queue=queue):
                self.assertEqual(self.changes(queue=queue).routes['windows'], POOL)
        self.assertEqual(self.plan(queue=queued(1, *WINDOWS)).routes['windows'], PC)

    def test_windows_go_and_desktop_always_run_once_outside_the_limited_pool(self):
        for case, options, runner in (
            ('idle', {}, WINDOWS), ('busy VM', {'runners': fleet(busy={'elarni-windows-vm'})}, WINDOWS),
            ('offline VM', {'runners': fleet(windows='offline')}, 'windows-2022'),
            ('busy WSL', {'runners': fleet(busy={'elarni-linux-wsl'})}, WINDOWS),
            ('main', {'event': 'push'}, WINDOWS), ('manual', {'event': 'workflow_dispatch'}, WINDOWS),
            ('fork or hosted', {'external': True}, 'windows-2022')):
            with self.subTest(case):
                matrix = json.loads(self.plan(**options).matrix)
                windows = [row for row in matrix if row['os'] == 'windows-2022']
                runs = [(row['runner'], row['run'].split(',')) for row in windows]
                for check in ('go', 'windows'):
                    self.assertEqual([where for where, checks in runs if check in checks], [runner])
                for check in ('flutter', 'rust', 'scripts'):
                    self.assertEqual(sum(check in checks for _, checks in runs), 1)
                self.assertEqual([row['part'] for row in windows if row.get('release')], ['checks and release'])
                self.assertEqual(len({row['part'] for row in windows}), len(windows))

    def test_the_pc_takes_no_windows_job_beside_its_emulators(self):
        emulators = ['self-hosted', 'elarni-android-windows-host']
        for status in ('queued', 'in_progress'):
            with self.subTest(status):
                outputs = self.changes(runners=fleet(busy={'elarni-linux-wsl'}), queue={RUN - 1: [(status, emulators)]})
                self.assertEqual(outputs.routes['windows'], WINDOWS)
        # An unread queue cannot rule the emulators out: only an idle WSL does.
        unreadable = {RUN - 1: [('queued', None)]}
        for runners, queue, expected in ((fleet(busy={'elarni-linux-wsl'}), REFUSED, WINDOWS), (fleet(wsl='offline'), REFUSED, WINDOWS),
                                         (fleet(), REFUSED, POOL), (fleet(), unreadable, POOL)):
            with self.subTest('unread queue', queue=queue, expected=expected):
                outputs = self.changes(runners=runners, queue=queue)
                self.assertEqual(outputs.routes['windows'], expected)
                self.assertIn('::warning::Could not read the queue', outputs.log)

    def where(self, job, outputs):
        return {**outputs.routes, 'linux': json.loads(outputs.linux_runner), 'linux-release': json.loads(outputs.linux_release_runner)}[job]

    def test_a_pull_request_leaves_a_long_queue_for_a_hosted_runner(self):
        everyone = fleet(busy={'elarni-linux-server', 'elarni-linux-wsl', 'elarni-windows-vm', 'elarni-windows-pc', 'elarni-mac'})
        linux, docker = ['self-hosted', 'elarni-linux'], ['self-hosted', 'elarni-linux-docker']
        limits = (('linux', 'elarni-linux', 4, linux, 'ubuntu-24.04'), ('linux', 'elarni-linux-docker', 4, linux, 'ubuntu-24.04'),
                  ('linux-release', 'elarni-linux', 4, docker, 'ubuntu-24.04'),
                  ('windows', 'elarni-windows-pr', 2, POOL, 'windows-2022'),
                  ('windows-desktop', 'elarni-windows', 1, WINDOWS, 'windows-2022'))
        for job, label, limit, kept, hosted in limits:
            with self.subTest(job=job, label=label):
                self.assertEqual(self.where(job, self.plan(runners=everyone, queue=queued(limit - 1, 'self-hosted', label))), kept)
                self.assertEqual(self.where(job, self.plan(runners=everyone, queue=queued(limit, 'self-hosted', label))), hosted)
        without_pc = fleet(pc='offline', busy={'elarni-windows-vm'})
        self.assertEqual(self.where('windows', self.plan(runners=without_pc)), WINDOWS)
        self.assertEqual(self.where('windows', self.plan(runners=without_pc, queue=queued(1, *WINDOWS))), 'windows-2022')
        long = {RUN - 1: [('queued', ['self-hosted', label]) for _, label, *_ in limits for _ in range(9)]}
        for event in ('pull_request', 'push', 'workflow_dispatch'):
            with self.subTest(event):
                outputs = self.changes(runners=everyone, queue=long, event=event)
                for job, _, _, kept, hosted in limits:
                    if event == 'pull_request':
                        self.assertEqual(self.where(job, outputs), hosted)
                    elif job != 'windows-desktop':
                        self.assertEqual(self.where(job, outputs), WINDOWS if job == 'windows' else kept)

    def test_the_queue_counts_older_planning_runs_and_the_idle_runners_that_will_take_from_it(self):
        busy = fleet(busy={'elarni-windows-vm'})
        for case, runners, queue, expected in (
                ('running jobs do not wait', busy, {RUN - 1: [('in_progress', WINDOWS)] * 3}, WINDOWS),
                ('an older run will queue', busy, {RUN - 1: PLANNING}, 'windows-2022'),
                ('a newer run queues behind this one', busy, {RUN + 1: PLANNING}, WINDOWS),
                ('an idle runner takes the waiting job', fleet(), queued(1, *WINDOWS), WINDOWS),
                ('and only one', fleet(), queued(2, *WINDOWS), 'windows-2022')):
            with self.subTest(case):
                self.assertEqual(self.where('windows-desktop', self.changes(runners=runners, queue=queue)), expected)

    def test_a_long_queue_keeps_the_apple_parts_on_the_mac(self):
        # A hosted Mac may never come.
        for runners in (fleet(), fleet(busy={'elarni-mac'})):
            routes = self.plan(runners=runners, queue=queued(9, *MAC)).routes
            self.assertEqual([routes[job] for job in HOSTED_APPLE], [MAC] * 3)

    def test_otherwise_windows_keeps_the_vm(self):
        for case, runners in (('offline PC', fleet(pc='offline')),
                              ('unregistered PC', fleet(pc='absent')), ('PC outside the pool', fleet(unpooled={'elarni-windows-pc'})),
                              ('VM outside the pool', fleet(unpooled={'elarni-windows-vm'})), ('unregistered VM', fleet(windows='absent')),
                              ('no runner list', REFUSED)):
            with self.subTest(case):
                self.assertEqual(self.plan(runners=runners).routes['windows'], WINDOWS)
        self.assertEqual(self.changes(token='').routes['windows'], WINDOWS)
        for event in ('push', 'workflow_dispatch'):
            with self.subTest(event):
                self.assertEqual(self.plan(event=event, runners=fleet(busy={'elarni-windows-vm'})).routes['windows'], WINDOWS)

    def test_main_and_manual_emulators_leave_a_busy_windows_pc_to_the_server(self):
        for event in ('push', 'workflow_dispatch'):
            for runners, expected in ((fleet(busy={'elarni-windows-pc'}), 'false'), (fleet(), 'true'),
                                      (fleet(pc='offline'), 'true'), (fleet(pc='absent'), 'true')):
                with self.subTest(event=event, pc=[(r['status'], r['busy']) for r in runners if r['name'] == 'elarni-windows-pc']):
                    self.assertEqual(self.plan(event=event, runners=runners).pc_emulators, expected)

    def test_server_cores_stay_on_hosted_runners(self):
        for runners in (fleet(), fleet(busy={'elarni-mac'})):
            cores = json.loads(self.plan(runners=runners).server_cores)
            self.assertEqual([(entry['job'], entry['os']) for entry in cores],
                             [('linux', 'ubuntu-latest'), ('windows', 'windows-2022')])
            self.assertTrue(all('runner' not in entry for entry in cores))

    def test_a_fork_gets_the_base_branchs_scripts(self):
        # The step picks the runners: a fork's own copy could send its code to a self-hosted one.
        self.assertEqual(checkout_options('checks.yml', 'changes')['ref'],
                         "${{ github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository"
                         " && github.event.pull_request.base.sha || '' }}")

    def test_a_moved_file_counts_in_its_old_folder_too(self):
        for event in ('pull_request', 'push'):
            with self.subTest(event):
                self.assertEqual(self.changes(files=('docs/notes.txt <- lib/app.dart',), event=event).linux_release, 'true')

    def test_a_file_list_github_may_have_cut_short_runs_every_job(self):
        for event, limit in (('pull_request', 3000), ('push', 300)):
            for count, expected in ((limit - 1, 'false'), (limit, 'true')):
                with self.subTest(event=event, count=count):
                    self.assertEqual(self.changes(files=[f'docs/{number}.md' for number in range(count)], event=event).linux_release, expected)

    def test_a_carriage_return_in_a_name_is_not_a_line_break(self):
        # Read as one, the first name loses its odd ending and looks like a document, and the second list reaches 3000.
        self.assertEqual(self.changes(files=('docs/notes.md\r\r',)).linux_release, 'true')
        names = ['docs/a\rb.md', *(f'docs/{number}.md' for number in range(2998))]
        self.assertEqual(self.changes(files=names).linux_release, 'false')

    def test_a_change_without_files_runs_every_job(self):
        self.assertEqual(self.changes(files=()).matrix, self.plan().matrix)

    def test_without_the_changed_files_the_step_fails_with_the_reason(self):
        for event in ('pull_request', 'push'):
            with self.subTest(event):
                result, outputs, _ = self.run_changes(files=None, event=event)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('HTTP 502: Bad Gateway', result.stderr)
                self.assertEqual(outputs, {})


class RunnerHealth(WorkflowStep):
    """runner-health.yml fails, naming them, when a self-hosted runner is offline or not registered."""

    def health(self, runners, token=RUNNERS_TOKEN):
        result, _, calls = self.run_step('runner-health.yml', 'name: Require the self-hosted runners online',
                                         {'GH_TOKEN': token}, runners=runners)
        self.assertNotIn(RUNNERS_TOKEN, result.stdout + result.stderr)
        return result.returncode, result.stdout + result.stderr, calls

    def test_every_runner_online_passes_even_while_busy(self):
        code, log, _ = self.health(fleet(busy={'elarni-mac', 'elarni-linux-wsl', 'elarni-windows-pc'}))
        self.assertEqual(code, 0, log)
        self.assertNotIn('::error::', log)

    def test_an_offline_or_missing_runner_fails_naming_it(self):
        for runners, affected in ((fleet(mac='offline'), {'elarni-mac'}), (fleet(wsl='absent'), {'elarni-linux-wsl'}),
                                  (fleet(server='offline'), {'elarni-linux-server'}), (fleet(windows='absent'), {'elarni-windows-vm'}),
                                  (fleet(pc='offline'), {'elarni-windows-pc'}), (fleet(pc='absent'), {'elarni-windows-pc'}),
                                  (fleet(mac='offline', wsl='offline'), {'elarni-mac', 'elarni-linux-wsl'})):
            with self.subTest(affected=sorted(affected)):
                code, log, _ = self.health(runners)
                self.assertEqual(code, 1, log)
                named = {line.split('::error::', 1)[1].split()[0] for line in log.splitlines() if '::error::' in line}
                self.assertEqual(named, affected, log)

    def test_without_the_token_or_the_runner_list_it_fails(self):
        code, log, calls = self.health(fleet(), token='')
        self.assertEqual((code, calls), (1, []), log)
        self.assertIn('RUNNER_HEALTH_TOKEN', log)
        code, log, _ = self.health(REFUSED)
        self.assertNotEqual(code, 0, log)


def job_steps(workflow, job):
    """The steps of a workflow job, each as {key: value} of its one-line keys (name, if, run and the like)."""
    lines = (WORKFLOWS / workflow).read_text().splitlines()
    body = block(lines, lines.index(f'  {job}:'), 2)
    found = []
    for line in block(body, body.index('    steps:'), 4):
        if line.startswith('      - '):
            found.append({})
            line = ' ' * 8 + line[8:]
        if indent(line) == 8 and ':' in line and not line.lstrip().startswith('#'):
            key, value = line.strip().split(':', 1)
            found[-1][key] = value.strip()
    return found


def holds(expression, **runner):
    """A step's if: expression of runner.* and string comparisons under && and ||, for the runner context given."""
    python = []
    for token in re.findall(r"runner\.\w+|'[^']*'|==|!=|&&|\|\||[()]|\S+", expression):
        if token.startswith('runner.'):
            python.append(repr(runner[token.split('.', 1)[1]].lower()))  # GitHub compares strings ignoring case
        elif token.startswith("'"):
            python.append(repr(token[1:-1].lower()))
        elif token in ('==', '!=', '(', ')', '&&', '||'):
            python.append({'&&': 'and', '||': 'or'}.get(token, token))
        else:
            raise AssertionError(f'{token!r} in {expression!r}')
    return eval(' '.join(python), {'__builtins__': {}})


class DiskCleanup(unittest.TestCase):
    """The checks job trims a self-hosted runner's caches by the policy of its machine."""

    def cleanup(self, environment='self-hosted', **runner):
        return [entry['run'] for entry in job_steps('checks.yml', 'checks') if 'free-runner-disk' in entry.get('run', '')
                and holds(entry.get('if', "'1' == '1'"), environment=environment, **runner)]

    def test_each_machine_keeps_its_own_reserve_and_temporary_folder(self):
        self.assertEqual(self.cleanup(name='elarni-windows-vm', os='Windows'), ['python scripts/free-runner-disk --below 8'])
        # The owner's PC: only the job's own temporary folder, and a larger reserve for the owner, WSL and the emulators.
        self.assertEqual(self.cleanup(name='elarni-windows-pc', os='Windows'),
                         ['python scripts/free-runner-disk --below 30 --temp "$RUNNER_TEMP"'])
        self.assertEqual(self.cleanup(name='elarni-mac', os='macOS'), ['python3 scripts/free-runner-disk --below 15 --temp "$RUNNER_TEMP"'])
        for os_name in ('Windows', 'macOS', 'Linux'):
            self.assertEqual(self.cleanup(environment='github-hosted', name='GitHub Actions 1', os=os_name), [])


if __name__ == '__main__':
    unittest.main()
