"""The release gate in release.yml names jobs of checks.yml: a renamed or split job must be renamed there too."""
import json
from pathlib import Path
import re
import unittest

import ci_plan

WORKFLOWS = Path(__file__).resolve().parent.parent / '.github' / 'workflows'


def check_job_names():
    """Every job name checks.yml can give: the plain ones, and each entry of ci_plan.py's matrices under its name template."""
    text = (WORKFLOWS / 'checks.yml').read_text()
    names = set(re.findall(r'^    name: ([^$\n]+)$', text, re.M))
    names |= {f"{entry['os']} {entry['part']}" for entry in ci_plan.CHECKS}
    names |= {f"{entry['os']} server cores" for entry in ci_plan.SERVER_CORES}
    return names


class ReleaseGate(unittest.TestCase):
    def test_every_job_the_gate_requires_exists_in_checks(self):
        gate = re.search(r'required_jobs=\(\n(.*?)\n +\)', (WORKFLOWS / 'release.yml').read_text(), re.S).group(1)
        required = re.findall(r'"([^"]+)"', gate)
        self.assertIn('linux checks', required)
        self.assertEqual(sorted(set(required) - check_job_names()), [])

    def test_no_required_job_needs_a_mac_of_github(self):
        # GitHub drops about half of them after 15 minutes without a machine: one of those would hold up every release.
        online = [{'name': 'elarni-mac', 'status': 'online', 'busy': True, 'labels': [{'name': 'self-hosted'}, {'name': 'elarni-mac'}]}]
        needed = {entry['job']: ['release'] for entry in ci_plan.CHECKS}
        outputs = ci_plan.plan('push', 'refs/heads/main', needed, online, None, False)
        self.assertNotIn('macos', json.dumps([entry['runner'] for entry in json.loads(outputs['matrix'])]))
        self.assertNotIn('macos', outputs['server_cores'])

    def test_the_names_template_is_the_one_read_here(self):
        text = (WORKFLOWS / 'checks.yml').read_text()
        self.assertIn('    name: ${{ matrix.os }} ${{ matrix.part }}\n', text)
        self.assertIn('    name: ${{ matrix.os }} server cores\n', text)

    def test_a_job_main_does_not_repeat_reports_under_the_name_the_gate_requires(self):
        needed = {'linux': ['go'], **{entry['job']: ['go'] for entry in ci_plan.CHECKS}}
        left, reused = ci_plan.without_passed(needed, {(job, 'go'): 1 for job in needed})
        self.assertEqual(left, {})
        self.assertEqual({row['name'] for row in reused} - check_job_names(), set())
        self.assertEqual(len(reused), len(needed))


class SignatureCheck(unittest.TestCase):
    def test_the_publish_stage_runs_the_command_the_docs_give_users(self):
        # A certificate names the repository as GitHub writes it (Shilmoon/Elarni), and cosign compares case.
        def commands(path):
            joined = path.read_text().replace('\\\n', ' ')
            return [' '.join(line.split()) for line in joined.splitlines() if line.strip().startswith('cosign verify-blob ')]
        documented = commands(WORKFLOWS.parent.parent / 'docs' / 'RELEASING.md')
        self.assertEqual(len(documented), 1)
        self.assertEqual(commands(WORKFLOWS / 'release.yml'), documented)


if __name__ == '__main__':
    unittest.main()
