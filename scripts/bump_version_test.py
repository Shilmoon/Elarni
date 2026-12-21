"""scripts/bump-version writes every copy of the version, and the copies agree with pubspec.yaml."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
FILES = ('pubspec.yaml', 'CHANGELOG.md', 'android/app/build.gradle.kts', 'Vendor/libXray/share/subscription_fetch.go',
         'ios/Elarni/Elarni.xcodeproj/project.pbxproj')


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPTS / 'bump-version'), *args], capture_output=True, text=True, timeout=60)


class BumpVersion(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-bump-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in FILES:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.root / name)

    def texts(self):
        return {name: (self.root / name).read_text(encoding='utf-8') for name in FILES}

    def test_every_copy_in_the_repository_agrees_with_pubspec(self):
        # Android compares update feeds with the core's appVersion, and App Store Connect refuses a reused build.
        checked = run('--check')
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_a_bump_changes_only_the_version_and_the_changelog_heading(self):
        before = self.texts()
        done = run('99.1.2+999', '--root', str(self.root))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, '99.1.2+999'), done.stderr)
        changed = {}
        for name, text in self.texts().items():
            old, new = before[name].splitlines(), text.splitlines()
            changed[name] = [line.strip() for line in new if line not in old]
            if name != 'CHANGELOG.md':
                self.assertEqual(len(old), len(new), name)
        self.assertEqual(changed['pubspec.yaml'], ['version: 99.1.2+999'])
        self.assertEqual(changed['android/app/build.gradle.kts'], ['versionCode = 999', 'versionName = "99.1.2"'])
        self.assertEqual(changed['Vendor/libXray/share/subscription_fetch.go'], ['const appVersion = "99.1.2"'])
        project = changed['ios/Elarni/Elarni.xcodeproj/project.pbxproj']
        self.assertEqual(set(project), {'MARKETING_VERSION = 99.1.2;', 'CURRENT_PROJECT_VERSION = 999;'})
        # Debug and Release of the app and its extensions; the test targets stay at 1.0.
        self.assertEqual(project.count('MARKETING_VERSION = 99.1.2;'),
                         len(re.findall(r'PRODUCT_BUNDLE_IDENTIFIER = "?com\.elarni\.(?!.*[Tt]ests)', self.texts()[FILES[-1]])))
        self.assertRegex(self.texts()['CHANGELOG.md'], r'\n## Unreleased\n\n## 99\.1\.2 - \d{4}-\d\d-\d\d\n')

    def test_it_refuses_a_version_or_build_that_does_not_grow_and_writes_nothing(self):
        before = self.texts()
        number, build = re.search(r'^version: (.+)\+(\d+)$', before['pubspec.yaml'], re.M).groups()
        for new in (f'{number}+{int(build) + 1}', f'99.0.0+{build}', '0.0.1+999'):
            with self.subTest(new):
                self.assertNotEqual(run(new, '--root', str(self.root)).returncode, 0)
                self.assertEqual(self.texts(), before)

    def test_a_copy_that_differs_is_named(self):
        gradle = self.root / 'android/app/build.gradle.kts'
        gradle.write_text(re.sub(r'versionCode = \d+', 'versionCode = 1', gradle.read_text()))
        checked = run('--check', '--root', str(self.root))
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn('android/app/build.gradle.kts:', checked.stderr)
        self.assertNotEqual(run('99.1.2+999', '--root', str(self.root)).returncode, 0)


if __name__ == '__main__':
    unittest.main()
