"""The release machine's scripts, without its key or network: what a draft is assembled from, and a cut-off download."""
import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

MACHINE = Path(__file__).resolve().parent / 'release-machine'
VERSION = '9.8.7-65'
LINUX, WINDOWS, PROVENANCE = 'unsigned-candidate-linux', 'unsigned-candidate-windows-2022', 'unsigned-candidate-provenance'
# What a build run holds, by folder, and the name each file has in the release.
RUN = {
    f'{LINUX}/release-candidate': {name: name for name in (
        f'elarni_{VERSION}_amd64.deb', f'Elarni-{VERSION}-x86_64.AppImage', f'elarni-{VERSION}-linux-x64.tar.gz',
        f'elarni-{VERSION}-linux-bundled-sources.tar')},
    f'{LINUX}/release-source': {f'Elarni-{VERSION}-project-source.tar.gz': f'Elarni-{VERSION}-project-source.tar.gz'},
    f'{LINUX}/release-dependencies': {'elarni-go-module-sources.tar.gz': f'Elarni-{VERSION}-go-module-sources.tar.gz'},
    f'{LINUX}/android-release': {'app-release-unsigned.apk': f'Elarni-{VERSION}-android-arm64.apk'},
    f'{WINDOWS}/release-candidate': {name: name for name in (
        f'Elarni-{VERSION}-windows-x64-UNSIGNED.msi', f'Elarni-{VERSION}-windows-x64-UNSIGNED.zip')},
    PROVENANCE: {f'Elarni-{VERSION}.intoto.jsonl': f'Elarni-{VERSION}.intoto.jsonl'},
}
SIGNER = 'set -e; read -r password; test "$password" = keystore-password; { cat "$1"; echo signed; } > "$2"; : > "$2.idsig"\n'


@unittest.skipIf(sys.platform == 'win32', 'the release machine is Linux')
@unittest.skipUnless(shutil.which('sha256sum'), 'needs sha256sum')
class Assemble(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-assemble-')
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        shutil.copy(MACHINE / 'assemble.sh', self.work)
        (self.work / 'sign-android.sh').write_text(SIGNER)
        for folder, files in RUN.items():
            (self.work / 'run-7' / folder).mkdir(parents=True)
            sums = ''
            for name in files:
                (self.work / 'run-7' / folder / name).write_text(name)
                sums += f'{hashlib.sha256(name.encode()).hexdigest()}  {name}\r\n'
            if folder.split('/')[-1] in ('release-candidate', 'release-source', 'release-dependencies'):
                (self.work / 'run-7' / folder / 'SHA256SUMS').write_bytes(sums.encode())

    def assemble(self):
        return subprocess.run(['sh', 'assemble.sh', '7', 'out'], cwd=self.work, input='token\nkeystore-password',
                              capture_output=True, text=True, timeout=60)

    def test_the_draft_holds_every_file_under_its_release_name_and_matching_sums(self):
        done = self.assemble()
        self.assertEqual(done.returncode, 0, done.stderr)
        names = {released for files in RUN.values() for released in files.values()}
        self.assertEqual({path.name for path in (self.work / 'out').iterdir()}, names | {'SHA256SUMS'})
        listed = dict(reversed(line.split('  ')) for line in (self.work / 'out/SHA256SUMS').read_text().splitlines())
        self.assertEqual(listed, {name: hashlib.sha256((self.work / 'out' / name).read_bytes()).hexdigest() for name in names})
        self.assertIn('signed', (self.work / 'out' / f'Elarni-{VERSION}-android-arm64.apk').read_text())
        for secret in ('token', 'keystore-password'):
            self.assertNotIn(secret, done.stdout + done.stderr)

    def test_a_file_that_differs_from_the_runs_checksums_stops_it(self):
        (self.work / 'run-7' / WINDOWS / 'release-candidate' / f'Elarni-{VERSION}-windows-x64-UNSIGNED.msi').write_text('changed')
        done = self.assemble()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('checksum mismatch', done.stdout)
        self.assertFalse((self.work / 'out').exists())


class Download(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('gh_release', MACHINE / 'gh_release.py')
        self.release = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.release)
        temporary = tempfile.TemporaryDirectory(prefix='elarni-download-')
        self.addCleanup(temporary.cleanup)
        self.target = Path(temporary.name) / 'run-7'
        self.artifacts = [{'name': name, 'archive_download_url': name, 'size_in_bytes': 1} for name in ('logs', LINUX, WINDOWS, PROVENANCE)]
        for patch in (mock.patch.object(self.release, 'call', lambda *_: {'artifacts': self.artifacts}),
                      mock.patch('sys.stdout', io.StringIO())):
            patch.start()
            self.addCleanup(patch.stop)

    def fetch(self, cut=None):
        def fake(_token, url, archive):
            if url == cut:
                Path(archive).write_bytes(b'half')
                raise ConnectionResetError('cut off')
            with zipfile.ZipFile(archive, 'w') as package:
                package.writestr('file', url)
        return mock.patch.object(self.release, 'fetch', fake)

    def test_a_download_cut_short_leaves_no_folder_and_the_next_one_is_whole(self):
        with self.fetch(cut=WINDOWS), self.assertRaises(ConnectionResetError):
            self.release.download('token', '7', self.target)
        self.assertFalse(self.target.exists())
        with self.fetch():
            self.release.download('token', '7', self.target)
        self.assertEqual(sorted(path.relative_to(self.target).as_posix() for path in self.target.rglob('*') if path.is_file()),
                         [f'{name}/file' for name in sorted((LINUX, WINDOWS, PROVENANCE))])

    def test_a_run_without_every_package_is_an_error(self):
        whole = self.artifacts
        for missing in (LINUX, WINDOWS, PROVENANCE):
            self.artifacts = [artifact for artifact in whole if artifact['name'] != missing]
            with self.subTest(missing), self.fetch(), self.assertRaisesRegex(SystemExit, missing):
                self.release.download('token', '7', self.target)
            self.assertFalse(self.target.exists())


if __name__ == '__main__':
    unittest.main()
