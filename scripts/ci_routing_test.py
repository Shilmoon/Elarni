"""Run the runner choice of checks.yml's "changed files" step, and runner-health.yml's check, as GitHub runs them:
their own scripts, read from the workflow files, under bash against a stand-in gh with made-up runner lists. No network."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / '.github' / 'workflows'
REPO = 'owner/elarni'
GITHUB_TOKEN = 'github-token-value'
RUNNERS_TOKEN = 'runners-token-value'
MAC = ['self-hosted', 'elarni-mac']
WINDOWS = ['self-hosted', 'elarni-windows']
HOSTED_APPLE = {'macos': 'macos-15', 'macos-release': 'macos-15', 'apple': 'macos-26'}
CODE = ('lib/app.dart',)
# The runner list in place of the runners, for a reply GitHub refused.
REFUSED = None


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
    assert script is not None and '${{' not in script, f'{workflow}: no run script of plain shell in step {first_line}'
    return env, script


def runner(name, *labels, status='online', busy=False):
    return {'id': abs(hash(name)) % 1000, 'name': name, 'os': 'Linux', 'status': status, 'busy': busy,
            'labels': [{'name': label} for label in ('self-hosted', *labels)]}


def fleet(server='online', wsl='online', windows='online', mac='online', busy=()):
    """The four self-hosted runners and their labels; "absent" leaves one unregistered."""
    runners = [runner('elarni-linux-server', 'Linux', 'elarni-linux', 'elarni-linux-docker', status=server),
               runner('elarni-linux-wsl', 'Linux', 'elarni-linux-native', 'elarni-linux', 'elarni-android-windows-host', status=wsl),
               runner('elarni-windows-vm', 'Windows', 'elarni-windows', status=windows),
               runner('elarni-mac', 'macOS', 'ARM64', 'elarni-mac', status=mac)]
    return [dict(entry, busy=entry['name'] in busy) for entry in runners if entry['status'] != 'absent']


# gh as the steps call it: "api [--paginate] <path> [--jq <filter>]", replying in GitHub's shapes; --jq goes to jq -r.
FAKE_GH = '''
import json, os, subprocess, sys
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
if path.startswith(repo + 'pulls/'):
    reply = [{'filename': name} for name in state['files']]
elif path.startswith(repo + 'compare/'):
    reply = {'files': [{'filename': name} for name in state['files']]}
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
    def run_step(self, workflow, first_line, env, files=(), runners=None, checkout=()):
        """Run the step's script with bash -e, as GitHub does for a run step without a shell; return the result,
        its outputs and the gh calls."""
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
            (directory / 'state.json').write_text(json.dumps({'files': list(files), 'runners': runners}))
            (directory / 'step.sh').write_text(script)
            (directory / 'output').touch()
            # This environment (HOME and the like, which tool shims such as mise's need) without the GitHub and gh
            # variables of a CI job running these tests; the step gets its own.
            inherited = {name: value for name, value in os.environ.items() if not name.startswith(('GITHUB_', 'GH_'))}
            environment = {**inherited, 'PATH': f'{tools}{os.pathsep}{os.environ["PATH"]}',
                           'GITHUB_REPOSITORY': REPO, 'GITHUB_SHA': 'c' * 40, 'GITHUB_OUTPUT': str(directory / 'output'),
                           'FAKE_GH_LOG': str(directory / 'gh.log'), 'FAKE_GH_STATE': str(directory / 'state.json'),
                           **defaults, **env}
            result = subprocess.run(['bash', '-e', str(directory / 'step.sh')], cwd=work, env=environment,
                                    capture_output=True, text=True, timeout=60)
            outputs = dict(line.split('=', 1) for line in (directory / 'output').read_text().splitlines() if '=' in line)
            log = directory / 'gh.log'
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, outputs, calls


class ChangedFilesRouting(WorkflowStep):
    """checks.yml's "changed files" step picks the jobs and, from one runner list, the runner of each."""

    def changes(self, files=CODE, runners=(), event='pull_request', fork=False, hosted=False, token=RUNNERS_TOKEN):
        """The step's outputs, its matrix as {job: runner}, its runner-list calls and log. runners=() means fleet()."""
        ref = {'pull_request': 'refs/pull/7/merge', 'push': 'refs/heads/main', 'workflow_dispatch': 'refs/heads/feature'}[event]
        env = {'GITHUB_EVENT_NAME': event, 'GITHUB_REF': ref, 'GH_TOKEN': GITHUB_TOKEN,
               'PR': '7' if event == 'pull_request' else '', 'BEFORE': 'b' * 40 if event == 'push' else '',
               'FORK': str(fork).lower(), 'HOSTED': str(hosted).lower(), 'RUNNERS_TOKEN': token}
        result, outputs, calls = self.run_step('checks.yml', 'id: files', env, files=files,
                                               runners=fleet() if runners == () else runners,
                                               checkout=('scripts/check-changed',))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for value in (RUNNERS_TOKEN, GITHUB_TOKEN):
            self.assertNotIn(value, result.stdout + result.stderr)
        return SimpleNamespace(**outputs, routes={entry['job']: entry['runner'] for entry in json.loads(outputs['matrix'])},
                               runner_calls=[call for call in calls if '/actions/runners' in ' '.join(call['args'])],
                               log=result.stdout + result.stderr)

    def test_an_idle_mac_takes_the_three_apple_parts(self):
        self.assertEqual(self.changes().routes, {'windows': WINDOWS, 'macos': MAC, 'macos-release': MAC, 'apple': MAC})

    def test_a_busy_mac_keeps_swift_ios_and_release_and_leaves_the_macos_checks_to_hosted_runners(self):
        outputs = self.changes(runners=fleet(busy={'elarni-mac'}))
        self.assertEqual(outputs.routes, {'windows': WINDOWS, 'macos': 'macos-15', 'macos-release': MAC, 'apple': MAC})
        self.assertIn('elarni-mac: busy', outputs.log)

    def test_an_offline_or_unregistered_mac_sends_every_apple_part_to_hosted_runners(self):
        for status in ('offline', 'absent'):
            with self.subTest(status):
                self.assertEqual(self.changes(runners=fleet(mac=status)).routes, {'windows': WINDOWS, **HOSTED_APPLE})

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
        for case, outputs in (('fork', self.changes(fork=True)), ('hosted', self.changes(hosted=True)),
                              ('hosted manual run', self.changes(hosted=True, event='workflow_dispatch'))):
            with self.subTest(case):
                self.assertEqual(outputs.routes, {'windows': 'windows-2022', **HOSTED_APPLE})
                self.assertEqual(outputs.runner_calls, [])
                self.assertEqual(outputs.pc_emulators, 'false')
                self.assertNotIn('self-hosted', outputs.matrix + outputs.server_cores)

    def test_the_linux_checks_take_the_wsl_runner_only_while_it_is_idle(self):
        for runners, expected in ((fleet(), 'elarni-linux-native'), (fleet(busy={'elarni-linux-wsl'}), 'elarni-linux'),
                                  (fleet(wsl='offline'), 'elarni-linux'), (fleet(wsl='absent'), 'elarni-linux')):
            with self.subTest(expected=expected, runners=[(r['name'], r['status'], r['busy']) for r in runners]):
                self.assertEqual(json.loads(self.changes(runners=runners).linux_runner), ['self-hosted', expected])

    def test_the_pc_emulators_need_an_idle_wsl_runner_on_main_and_manual_runs(self):
        for event, runners, expected in (('push', fleet(), 'true'), ('workflow_dispatch', fleet(), 'true'),
                                         ('push', fleet(busy={'elarni-linux-wsl'}), 'false'),
                                         ('push', fleet(wsl='offline'), 'false'), ('pull_request', fleet(), 'false')):
            with self.subTest(event=event, expected=expected):
                self.assertEqual(self.changes(event=event, runners=runners).pc_emulators, expected)

    def test_main_and_manual_runs_check_everything_and_pull_requests_skip_the_iphone_ui_tests(self):
        for event in ('push', 'workflow_dispatch'):
            with self.subTest(event):
                outputs = self.changes(files=('android/app/build.gradle.kts',), event=event, runners=fleet(busy={'elarni-mac'}))
                self.assertEqual((outputs.linux, outputs.ios_ui), ('true', 'true'))
                self.assertEqual(outputs.routes, {'windows': WINDOWS, 'macos': 'macos-15', 'macos-release': MAC, 'apple': MAC})
        outputs = self.changes(files=('lib/app.dart',))
        self.assertEqual((outputs.linux, outputs.ios_ui), ('true', 'false'))

    def test_documentation_runs_no_platform_job(self):
        for event in ('pull_request', 'push'):
            with self.subTest(event):
                outputs = self.changes(files=('README.md', 'docs/TESTING.md'), event=event)
                self.assertEqual((outputs.linux, outputs.matrix, outputs.server_cores), ('false', '[]', '[]'))

    def test_a_platform_folder_runs_only_its_jobs_on_their_runners(self):
        busy = fleet(busy={'elarni-mac'})
        for files, expected in ((('ios/Elarni/Elarni/Info.plist',), {'macos': 'macos-15', 'apple': MAC}),
                                (('macos/Runner/AppDelegate.swift',), {'macos': 'macos-15', 'macos-release': MAC, 'apple': MAC}),
                                (('windows/runner/main.cpp',), {'windows': WINDOWS}),
                                (('android/app/build.gradle.kts',), {})):
            with self.subTest(files[0]):
                self.assertEqual(self.changes(files=files, runners=busy).routes, expected)

    def test_server_cores_stay_on_hosted_runners(self):
        for runners in (fleet(), fleet(busy={'elarni-mac'})):
            cores = json.loads(self.changes(runners=runners).server_cores)
            self.assertEqual([(entry['job'], entry['os']) for entry in cores],
                             [('linux', 'ubuntu-latest'), ('windows', 'windows-2022'), ('macos-release', 'macos-15')])
            self.assertTrue(all('runner' not in entry for entry in cores))


class RunnerHealth(WorkflowStep):
    """runner-health.yml fails, naming them, when a self-hosted runner is offline or not registered."""

    def health(self, runners, token=RUNNERS_TOKEN):
        result, _, calls = self.run_step('runner-health.yml', 'name: Require the self-hosted runners online',
                                         {'GH_TOKEN': token}, runners=runners)
        self.assertNotIn(RUNNERS_TOKEN, result.stdout + result.stderr)
        return result.returncode, result.stdout + result.stderr, calls

    def test_every_runner_online_passes_even_while_busy(self):
        code, log, _ = self.health(fleet(busy={'elarni-mac', 'elarni-linux-wsl'}))
        self.assertEqual(code, 0, log)
        self.assertNotIn('::error::', log)

    def test_an_offline_or_missing_runner_fails_naming_it(self):
        for runners, affected in ((fleet(mac='offline'), {'elarni-mac'}), (fleet(wsl='absent'), {'elarni-linux-wsl'}),
                                  (fleet(server='offline'), {'elarni-linux-server'}), (fleet(windows='absent'), {'elarni-windows-vm'}),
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


if __name__ == '__main__':
    unittest.main()
