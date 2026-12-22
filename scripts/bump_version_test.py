"""scripts/bump-version writes every copy of the version, and the copies agree with pubspec.yaml."""
import importlib.machinery
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
PROJECT = 'ios/Elarni/Elarni.xcodeproj/project.pbxproj'
FILES = ('pubspec.yaml', 'CHANGELOG.md', 'android/app/build.gradle.kts', 'Vendor/libXray/share/subscription_fetch.go',
         PROJECT)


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

    def files(self):
        return {path: path.read_bytes() for path in self.root.rglob('*') if path.is_file()}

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
        project = changed[PROJECT]
        self.assertEqual(set(project), {'MARKETING_VERSION = 99.1.2;', 'CURRENT_PROJECT_VERSION = 999;'})
        # Debug and Release of the app and its extensions; the test targets stay at 1.0.
        self.assertEqual(project.count('MARKETING_VERSION = 99.1.2;'),
                         len(re.findall(r'PRODUCT_BUNDLE_IDENTIFIER = "?com\.elarni\.(?!.*[Tt]ests)', self.texts()[PROJECT])))
        self.assertRegex(self.texts()['CHANGELOG.md'], r'\n## Unreleased\n\n## 99\.1\.2 - \d{4}-\d\d-\d\d\n')

    def edit(self, name, old, new):
        path = self.root / name
        text = path.read_text(encoding='utf-8')
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')

    def current(self):
        return re.search(r'^version: +(.+)\+(\d+)$', self.texts()['pubspec.yaml'], re.M).groups()

    def test_a_version_alone_takes_the_next_build_number(self):
        build = int(self.current()[1])
        done = run('99.1.2', '--root', str(self.root))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, f'99.1.2+{build + 1}'), done.stderr)

    def test_a_pubspec_with_other_spacing_is_bumped_too(self):
        # version() of the packaging scripts reads it, so the bump must write it.
        self.edit('pubspec.yaml', '\nversion: ', '\nversion:  ')
        done = run('99.1.2+999', '--root', str(self.root))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, '99.1.2+999'), done.stderr)
        self.assertIn('\nversion:  99.1.2+999\n', self.texts()['pubspec.yaml'])

    def test_a_malformed_version_is_refused(self):
        # The core's update check (Vendor/libXray/update/feed.go) reads ASCII digits, at most nine in a part.
        before = self.texts()
        for new in ('99.1', '99.1.\uff12', '1000000000.0.0', '99.1.2+1000000000', '99.01.2', '99.1.2+', 'v99.1.2'):
            with self.subTest(new):
                self.assertNotEqual(run(new, '--root', str(self.root)).returncode, 0)
                self.assertEqual(self.texts(), before)

    def test_a_file_that_cannot_be_written_leaves_every_file_as_it_was(self):
        loader = importlib.machinery.SourceFileLoader('bump_version', str(SCRIPTS / 'bump-version'))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader('bump_version', loader))
        loader.exec_module(module)
        for name in 'CHANGELOG.md.old', 'pubspec.yaml.new':
            (self.root / name).write_text("the maintainer's own file")
        before, write_text, replace = self.files(), Path.write_text, Path.replace

        def full_disk(path, text, **options):
            written.append(path)
            if len(written) > failing:
                write_text(path, text[:100], **options)
                raise OSError('No space left on device')
            return write_text(path, text, **options)

        def held_file(path, target):
            if Path(target) == self.root / FILES[failing] and path.suffix == '.new':
                raise PermissionError('The file is open in another program')
            return replace(path, target)

        for failing in range(len(FILES)):
            for name, broken in ('write_text', full_disk), ('replace', held_file):
                written = []
                with self.subTest(name, failing=failing), mock.patch.object(Path, name, broken), \
                        mock.patch.object(sys, 'argv', ['bump-version', '99.1.2+999', '--root', str(self.root)]):
                    self.assertRaises(OSError, module.main)
                self.assertEqual(self.files(), before)
        self.assertEqual(run('99.1.2+999', '--root', str(self.root)).returncode, 0)
        self.assertEqual({path for path, data in self.files().items() if before.get(path) != data},
                         {self.root / name for name in FILES})

    def test_it_refuses_a_version_or_build_that_does_not_grow_and_writes_nothing(self):
        before = self.texts()
        number, build = self.current()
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

    def test_a_copy_written_another_way_is_not_missed(self):
        build = self.current()[1]
        setting = f'CURRENT_PROJECT_VERSION = {build};'
        for name, old, new, reason in (
                (PROJECT, setting, 'CURRENT_PROJECT_VERSION = "1";', 'build 1, '),
                (PROJECT, setting, 'CURRENT_PROJECT_VERSION = "$(OTHER)";', 'build $(OTHER), '),
                (PROJECT, setting, '', '9 lines with a build'),
                (PROJECT, 'MARKETING_VERSION = 1.0;', 'MARKETING_VERSION = 0.0.1;', '7 lines with a version'),
                ('android/app/build.gradle.kts', f'versionCode = {build}', f'versionCode = {build} + 1', '0 lines with a build')):
            with self.subTest(new):
                original = (self.root / name).read_text(encoding='utf-8')
                self.edit(name, old, new)
                before = self.texts()
                checked = run('--check', '--root', str(self.root))
                self.assertNotEqual(checked.returncode, 0)
                self.assertIn(reason, checked.stderr)
                self.assertNotEqual(run('99.1.2+999', '--root', str(self.root)).returncode, 0)
                self.assertEqual(self.texts(), before)
                (self.root / name).write_text(original, encoding='utf-8')

    def test_a_quoted_copy_with_the_right_value_is_bumped_and_stays_quoted(self):
        self.edit(PROJECT, f'CURRENT_PROJECT_VERSION = {self.current()[1]};', f'CURRENT_PROJECT_VERSION = "{self.current()[1]}";')
        done = run('99.1.2+999', '--root', str(self.root))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.texts()[PROJECT].count('CURRENT_PROJECT_VERSION = "999";'), 1)


if __name__ == '__main__':
    unittest.main()
