"""The release gate in release.yml names jobs of checks.yml: a renamed or split job must be renamed there too."""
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

    def test_the_names_template_is_the_one_read_here(self):
        text = (WORKFLOWS / 'checks.yml').read_text()
        self.assertIn('    name: ${{ matrix.os }} ${{ matrix.part }}\n', text)
        self.assertIn('    name: ${{ matrix.os }} server cores\n', text)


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
