"""Process-level checks of candidate packaging and public source selection."""
import ctypes
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
import unittest.mock
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import release_support  # noqa: E402
from release_support import version  # noqa: E402
from script_loader import load_script  # noqa: E402
# elarni.exe imports all three and elarni_domain.dll imports vcruntime140.dll; a clean Windows has none.
VC_RUNTIME = ('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')


def tray_library(soname, package, version, source, source_version, root):
    """A carried library as package-linux's bundled_libraries describes it, with fixture files under root."""
    return {'soname': soname, 'path': root / soname, 'package': package, 'version': version, 'source': source,
            'source_version': source_version, 'copyright': root / package / 'copyright'}


def source_package(cache, source, version, files):
    """A source package as apt-get source leaves it in cache: the .dsc and the files it lists with their SHA-256."""
    lines = []
    for name, content in files.items():
        (cache / name).write_bytes(content)
        lines.append(f' {hashlib.sha256(content).hexdigest()} {len(content)} {name}')
    dsc = cache / f"{source}_{version.split(':', 1)[-1]}.dsc"
    dsc.write_text(f'Format: 3.0 (quilt)\nSource: {source}\nVersion: {version}\nChecksums-Sha1:\n'
                   + ''.join(f' 0000 {len(content)} {name}\n' for name, content in files.items())
                   + 'Checksums-Sha256:\n' + '\n'.join(lines) + '\nFiles:\n'
                   + ''.join(f' 0000 {len(content)} {name}\n' for name, content in files.items()))
    return dsc


def product_version(value):
    """The ProductVersion entry of a version resource, laid out as the Windows runner's is."""
    key, text = 'ProductVersion\0'.encode('utf-16-le'), (value + '\0').encode('utf-16-le')
    return struct.pack('<HHH', 6 + len(key) + len(text), len(text) // 2, 1) + key + text


def msi_rows(installer, query):
    """Every row of a read-only query on an MSI database, as strings."""
    msi = ctypes.WinDLL('msi')
    database, view, record = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_ulong()
    if msi.MsiOpenDatabaseW(str(installer), None, ctypes.byref(database)):
        raise OSError('Cannot open ' + str(installer))
    rows = []
    try:
        if msi.MsiDatabaseOpenViewW(database, query, ctypes.byref(view)) or msi.MsiViewExecute(view, 0):
            raise OSError('Cannot run ' + query)
        while msi.MsiViewFetch(view, ctypes.byref(record)) == 0:
            row = []
            for field in range(1, msi.MsiRecordGetFieldCount(record) + 1):
                size = ctypes.c_ulong(4096)
                value = ctypes.create_unicode_buffer(size.value)
                msi.MsiRecordGetStringW(record, field, value, ctypes.byref(size))
                row.append(value.value)
            msi.MsiCloseHandle(record)
            rows.append(row)
        msi.MsiCloseHandle(view)
    finally:
        msi.MsiCloseHandle(database)
    return rows


def msi_condition(installer, condition, properties):
    """Whether Windows Installer would run an action with this condition, given these properties."""
    msi = ctypes.WinDLL('msi')
    package = ctypes.c_ulong()
    # Ignoring the machine state opens the package for queries only; nothing is installed.
    if msi.MsiOpenPackageExW(str(installer), 1, ctypes.byref(package)):
        raise OSError('Cannot open package ' + str(installer))
    try:
        for name, value in properties.items():
            msi.MsiSetPropertyW(package, name, value)
        result = msi.MsiEvaluateConditionW(package, condition)
    finally:
        msi.MsiCloseHandle(package)
    if result not in (0, 1):
        raise ValueError('Invalid MSI condition: ' + condition)
    return result == 1


class PackageReleaseChecks(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'darwin', 'native macOS packager requires macOS')
    def test_macos_packaging_cannot_write_inside_its_input_app(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary) / 'Fixture.app'
            app.mkdir()
            output = app / 'output'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/package-macos'),
                                     '--app', str(app), '--output', str(output), '--unsigned'],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Output must be outside the input app or archive', result.stderr)
            self.assertFalse(output.exists())

    def test_linux_packaging_cannot_write_inside_its_input_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            bundle.mkdir()
            output = bundle / 'release'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/package-linux'),
                                     '--bundle', str(bundle), '--output', str(output)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Output must be outside the input bundle', result.stderr)
            self.assertFalse(output.exists())

    def test_source_archive_covers_every_platform_and_excludes_local_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/package-source'),
                                     '--output', str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            archive, = output.glob('*.tar.gz')
            with tarfile.open(archive) as package:
                paths = {Path(entry.name).relative_to(archive.name.removesuffix('.tar.gz')).as_posix()
                         for entry in package.getmembers()}
            for required in ('windows/runner/CMakeLists.txt', 'linux/CMakeLists.txt',
                             'macos/Runner.xcodeproj/project.pbxproj', 'lib/main.dart',
                             'Cargo.lock', 'pubspec.lock', 'go.work', 'android/app/src/main/AndroidManifest.xml',
                             'android/app/src/main/java/com/elarni/Repository.kt', 'android/gradle/wrapper/gradle-wrapper.jar',
                             'native/elarni-domain/src/server_location.rs',
                             'android/OPEN_SOURCE_NOTICES', 'android/README.md',
                             'ios/README.md', 'ios/Elarni/Elarni.xcodeproj/project.pbxproj',
                             'ios/Elarni/Elarni/Info.plist', 'ios/Elarni/ElarniPacketTunnel/Info.plist',
                             'ios/Elarni/Elarni/Shared/SubscriptionStore.swift',
                             'scripts/build-android-native', 'scripts/check-android',
                             'scripts/check-android-release', 'docs/BRANDING.md', 'README.md',
                             'scripts/tuic_fixture.py', 'scripts/package-dependencies',
                             'Vendor/Xray-core/proxy/tuic/client.go',
                             'Vendor/Xray-core/infra/conf/tuic.go',
                             'Vendor/libXray/share/tuic_traffic_test.go',
                             'Vendor/shadowquic/LICENSE', 'Vendor/shadowquic/shadowquic/src/lib.rs',
                             'native/elarni-shadowquic/src/lib.rs', 'Vendor/Xray-core/proxy/shadowquic/client.go',
                             'scripts/build-core.cmake',
                             'Vendor/Xray-core/transport/internet/websocket/connection_test.go',
                             'assets/branding/elarni-mark.png',
                             'assets/branding/elarni-app-icon.png',
                             'design/url_schemes.json'):
                self.assertTrue(required in paths, 'Missing public source: ' + required)
            # Left out on purpose: what builds and checks write into the checkout, which a checking machine may track.
            local_state = {'.git', '.build', '.toolchains', '.gradle', '.kotlin', 'Evidence', 'artifacts'}
            tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-z'], text=True).split('\0')
            self.assertEqual(paths, {path for path in tracked if path and (ROOT / path).is_file()
                                     and not set(Path(path).parts) & local_state})
            self.assertFalse(any(path.endswith(('local.properties', '.jks', '.keystore', '.apk', '.aab', 'GeneratedPluginRegistrant.java')) for path in paths))
            self.assertEqual(paths, set(json.loads((output / 'project-source-manifest.json').read_text())))

    def test_the_record_names_the_flutter_found_on_the_path(self):
        windows = sys.platform == 'win32'
        with tempfile.TemporaryDirectory() as temporary:
            root, output = Path(temporary) / 'project', Path(temporary) / 'output'
            root.mkdir()
            output.mkdir()
            shutil.copy(ROOT / 'pubspec.yaml', root)
            for command in (['init', '-q'], ['add', '.'], ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'x']):
                subprocess.run(['git', '-C', str(root), *command], check=True)
            flutter = Path(temporary) / ('flutter.bat' if windows else 'flutter')
            flutter.write_text('@echo {"frameworkVersion": "9.9.9"}\n' if windows
                               else '#!/bin/sh\necho \'{"frameworkVersion": "9.9.9"}\'\n')
            flutter.chmod(0o755)
            # Windows starts flutter.bat only by its full name.
            with unittest.mock.patch('shutil.which', return_value=str(flutter)):
                receipt = release_support.write_manifest(output, [], 'windows-x64', 'unsigned-candidate', root)
        self.assertEqual(receipt['packagingToolchains']['flutter']['frameworkVersion'], '9.9.9')

    def run_package(self, bundle, output, success=True, extra=()):
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/package-windows'),
                                 '--bundle', str(bundle), '--output', str(output), '--unsigned', *extra],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def bundle(self, root):
        bundle = root / 'bundle with spaces'
        bundle.mkdir()
        # Minimal PE/COFF fixtures, never executed.
        pe = bytearray(128)
        pe[:2] = b'MZ'
        struct.pack_into('<I', pe, 60, 64)
        pe[64:68] = b'PE\0\0'
        struct.pack_into('<H', pe, 68, 0x8664)
        for name in ('elarni.exe', 'elarni-core.exe', 'elarni-shadowquic.exe', 'elarni-cli.exe',
                     'elarni_domain.dll', 'flutter_windows.dll', 'wintun.dll', *VC_RUNTIME):
            (bundle / name).write_bytes(pe)
        (bundle / 'elarni.exe').write_bytes(pe + product_version(version()))
        for name in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES', 'GOZXING_LICENSE.txt',
                     'XERRORS_LICENSE.txt', 'WIREGUARD_WINDOWS_LICENSE.txt', 'WINTUN_LICENSE.txt'):
            (bundle / name).write_text('synthetic license fixture')
        assets = bundle / 'data/flutter_assets'
        assets.mkdir(parents=True)
        (assets / 'AssetManifest.bin').write_bytes(b'fixture')
        (bundle / 'data/icudtl.dat').write_bytes(b'fixture')
        (bundle / 'data/app.so').write_bytes(b'fixture')
        return bundle

    def test_complete_candidate_archive_has_assets_and_exact_hash_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.bundle(root)
            output = root / 'output'
            self.run_package(bundle, output)
            archive, = output.glob('*.zip')
            self.assertIn('UNSIGNED', archive.name)
            with zipfile.ZipFile(archive) as package:
                self.assertIsNone(package.testzip())
                self.assertTrue(any(name.endswith('/data/flutter_assets/AssetManifest.bin') for name in package.namelist()))
                self.assertTrue(any(name.endswith('/LICENSE') for name in package.namelist()))
            receipt = json.loads((output / 'release-manifest.json').read_text())
            self.assertEqual(receipt['distribution'], 'unsigned-candidate')
            self.assertEqual(receipt['artifacts'][0]['sha256'], hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertIn('version: ' + receipt['version'], (ROOT / 'pubspec.yaml').read_text())
            failed = self.run_package(bundle, output, success=False)
            self.assertIn('Output directory must be empty', failed.stderr)

    def test_incomplete_or_wrong_architecture_bundle_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.bundle(root)
            (bundle / 'elarni-core.exe').write_bytes(b'not a PE binary')
            failed = self.run_package(bundle, root / 'bad-pe', success=False)
            self.assertIn('Expected x64 PE binary', failed.stderr)
            (bundle / 'LICENSE').unlink()
            failed = self.run_package(bundle, root / 'missing-license', success=False)
            self.assertIn('Missing or empty bundle component: LICENSE', failed.stderr)

    def test_stale_build_is_not_packaged_under_the_new_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.bundle(root)
            pe = (bundle / 'elarni-core.exe').read_bytes()
            for name, binary in (('stale', pe + product_version('0.0.1+1')), ('unversioned', pe)):
                with self.subTest(name):
                    (bundle / 'elarni.exe').write_bytes(binary)
                    failed = self.run_package(bundle, root / name, success=False)
                    self.assertIn('Bundle version differs from pubspec.yaml', failed.stderr)
                    self.assertFalse(any((root / name).glob('*.zip')))

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('dpkg-deb'), 'the Linux packager runs on Linux')
    def test_stale_linux_build_is_not_packaged_under_the_new_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            (bundle / 'data/flutter_assets').mkdir(parents=True)
            for name in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES', 'GOZXING_LICENSE.txt', 'XERRORS_LICENSE.txt'):
                (bundle / name).write_text('synthetic license fixture')
            (bundle / 'data/flutter_assets/version.json').write_text(
                json.dumps({'app_name': 'elarni', 'version': '0.0.1', 'build_number': '1'}))
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/package-linux'), '--bundle', str(bundle),
                                     '--output', str(Path(temporary) / 'output')], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Bundle version differs from pubspec.yaml', result.stderr)

    def tray_libraries(self, packager):
        """The libraries the AppImage carries, as package-linux finds them; skips off the Ubuntu build container."""
        try:
            return packager.bundled_libraries()
        except SystemExit as missing:
            self.skipTest(f'the AppImage takes its tray libraries from the Ubuntu build container: {missing}')

    def test_appimage_libraries_come_with_their_packages_licence_files(self):
        packager = load_script('package-linux')
        libraries = self.tray_libraries(packager)
        self.assertEqual([library['soname'] for library in libraries], list(packager.BUNDLED_LIBRARIES))
        for library in libraries:
            self.assertTrue(library['path'].is_file() and not library['path'].is_symlink(), library)
            self.assertTrue(library['copyright'].is_file(), library)
            self.assertTrue(all(library[key] for key in ('package', 'version', 'source', 'source_version')), library)
        # The shipped notices name exactly these packages.
        packager.check_notices(libraries, ROOT / 'THIRD_PARTY_NOTICES')
        # A build system whose packages carry no licence file (as images that drop /usr/share/doc) is refused.
        with tempfile.TemporaryDirectory() as documentation:
            with self.assertRaises(SystemExit) as refused:
                packager.bundled_libraries(Path(documentation))
            self.assertIn('Missing licence file of bundled libayatana-appindicator3.so.1', str(refused.exception))

    def test_tray_library_package_is_read_for_the_architecture_that_installed_it(self):
        packager = load_script('package-linux')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            known, calls = [], []
            for soname in packager.BUNDLED_LIBRARIES:
                (root / soname).write_bytes(b'fixture')
                known.append(f'\t{soname} (libc6,x86-64) => {root / soname}')
                package = soname.split('.so', 1)[0] + '-1'
                (root / 'doc' / package).mkdir(parents=True)
                (root / 'doc' / package / 'copyright').write_text('fixture licence')

            def run(command, **_):
                calls.append(command)
                if command[1:] == ['-p']:
                    return SimpleNamespace(stdout='\n'.join(known) + '\n')
                if command[1] == '-S':
                    soname = Path(command[2]).name
                    return SimpleNamespace(stdout=f"{soname.split('.so', 1)[0]}-1:amd64: {command[2]}\n")
                # With i386 copies installed too (Steam, Wine), the bare package name prints both records.
                record = '1.0-1\tfixture-source\t1:1.0-1'
                return SimpleNamespace(stdout=record if command[-1].endswith(':amd64') else record + record)

            system = SimpleNamespace(run=run)
            with unittest.mock.patch.object(packager, 'subprocess', system), \
                    unittest.mock.patch.object(packager, 'sys', SimpleNamespace(platform='linux')), \
                    unittest.mock.patch.object(packager, 'shutil', SimpleNamespace(which=lambda name: '/usr/bin/' + name)):
                libraries = packager.bundled_libraries(root / 'doc')
        self.assertEqual([library['package'] for library in libraries],
                         [soname.split('.so', 1)[0] + '-1' for soname in packager.BUNDLED_LIBRARIES])
        self.assertEqual({(library['version'], library['source'], library['source_version']) for library in libraries},
                         {('1.0-1', 'fixture-source', '1:1.0-1')})
        self.assertTrue(all(command[-1].endswith(':amd64') for command in calls if command[1] == '-W'), calls)

    def test_notices_must_name_the_versions_the_appimage_carries(self):
        packager = load_script('package-linux')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            libraries = [tray_library('libfixture.so.1', 'libfixture1', '1.0-1ubuntu2', 'fixture', '1.0-1ubuntu2', root),
                         tray_library('libother.so.4', 'libother4', '2:4.1-3', 'other', '2:4.1-3', root)]
            notices = root / 'THIRD_PARTY_NOTICES'
            section = ('## Linux AppImage only: tray libraries\n\nThe AppImage carries:\n\n'
                       '- `libfixture.so.1`: package `libfixture1` 1.0-1ubuntu2, from\n'
                       '  source package `fixture` 1.0-1ubuntu2. LGPL-2.1.\n'
                       '- `libother.so.4`: package `libother4` 2:4.1-3, from source package\n'
                       '  `other` 2:4.1-3. GPL-3.\n')
            notices.write_text('# Notices\n\n' + section + '\n## Next component\n\nMIT\n')
            packager.check_notices(libraries, notices)
            # A newer build system's package, or a notice in another section, is refused.
            entries = section.split('The AppImage carries:\n\n', 1)[1]
            for text in (section.replace('2:4.1-3. GPL', '2:4.1-4. GPL'),
                         '## Linux AppImage only: tray libraries\n\nNone.\n\n## Other libraries\n\n' + entries):
                with self.subTest(text=text):
                    notices.write_text('# Notices\n\n' + text + '\n## Last component\n\nMIT\n')
                    with self.assertRaises(SystemExit) as refused:
                        packager.check_notices(libraries, notices)
                    self.assertIn('`libother.so.4`: package `libother4` 2:4.1-3, from source package `other` 2:4.1-3.',
                                  str(refused.exception))

    def test_android_notices_name_the_kotlin_version_of_the_build(self):
        build = (ROOT / 'android/build.gradle.kts').read_text(encoding='utf-8')
        notices = (ROOT / 'android/OPEN_SOURCE_NOTICES').read_text(encoding='utf-8')
        version, = set(re.findall(r'org\.jetbrains\.kotlin\S+(?: version )?[:"]([\d.]+)"', build))
        named = re.findall(r'(?:Kotlin standard library |JetBrains/kotlin/blob/v)([\d.]+)', notices)
        self.assertEqual(named, [version] * 3)

    def test_appimage_sources_come_from_the_build_image_without_a_package_archive(self):
        packager = load_script('package-linux')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            libraries = [tray_library('libfixture.so.1', 'libfixture1', '1.0-1', 'fixture', '1:1.0-1', root),
                         tray_library('libfixture-gtk.so.1', 'libfixture-gtk1', '1.0-1', 'fixture', '1:1.0-1', root)]
            source_package(cache, 'fixture', '1:1.0-1', {'fixture_1.0.orig.tar.gz': b'original',
                                                         'fixture_1.0-1.debian.tar.xz': b'packaging'})
            fetched = []

            def offline(command, **_):
                fetched.append(command)
                return SimpleNamespace(returncode=100, stderr='E: no package archive')

            archive = root / 'elarni-0.0.1-1-linux-bundled-sources.tar'
            with unittest.mock.patch.object(packager, 'subprocess', SimpleNamespace(run=offline)):
                packager.bundled_sources(libraries, archive, '0.0.1-1', cache=cache)
                self.assertEqual(fetched, [])
                with tarfile.open(archive) as written:
                    self.assertEqual(sorted(Path(name).name for name in written.getnames()),
                                     ['README', 'elarni-0.0.1-1-linux-bundled-sources', 'fixture_1.0-1.debian.tar.xz',
                                      'fixture_1.0-1.dsc', 'fixture_1.0.orig.tar.gz'])
                # A cached file that differs from its .dsc, or no cache, leaves it to apt-get source.
                for damaged in ('fixture_1.0.orig.tar.gz', 'fixture_1.0-1.dsc'):
                    with self.subTest(damaged=damaged):
                        if damaged.endswith('.dsc'):
                            (cache / damaged).unlink()
                        else:
                            (cache / damaged).write_bytes(b'changed')
                        with self.assertRaises(SystemExit) as refused:
                            packager.bundled_sources(libraries, root / 'refused.tar', '0.0.1-1', cache=cache)
                        self.assertIn('Cannot fetch source package fixture 1:1.0-1', str(refused.exception))
                        self.assertEqual(fetched[-1], ['apt-get', 'source', '--download-only', '-qq', 'fixture=1:1.0-1'])
            self.assertFalse((root / 'refused.tar').exists())

    @unittest.skipUnless(load_script('package-linux').BUNDLED_SOURCES_CACHE.is_dir(), 'the build image keeps the tray sources')
    def test_build_image_keeps_the_source_packages_of_the_tray_libraries(self):
        packager = load_script('package-linux')
        libraries = self.tray_libraries(packager)
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for source, source_version in {(library['source'], library['source_version']) for library in libraries}:
                dsc = packager.BUNDLED_SOURCES_CACHE / f"{source}_{source_version.split(':', 1)[-1]}.dsc"
                self.assertTrue(packager.cached_source(dsc, folder), dsc)

    def test_bundle_without_the_vc_runtime_is_rejected(self):
        for name in VC_RUNTIME:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                bundle = self.bundle(root)
                (bundle / name).unlink()
                failed = self.run_package(bundle, root / 'output', success=False)
                self.assertIn('Missing or empty bundle component: ' + name, failed.stderr)

    @unittest.skipUnless(sys.platform == 'win32' and shutil.which('wix'), 'WiX Toolset v5 builds the MSI on Windows')
    def test_msi_ships_the_vc_runtime_and_removes_the_helper_on_uninstall(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'output'
            self.run_package(self.bundle(root), output, extra=['--msi'])
            installer, = output.glob('*.msi')
            directories = dict(msi_rows(installer, 'SELECT `Component`, `Directory_` FROM `Component`'))
            files = {name.split('|')[-1]: directories[component]
                     for name, component in msi_rows(installer, 'SELECT `FileName`, `Component_` FROM `File`')}
            for name in VC_RUNTIME:
                self.assertEqual(files.get(name), files['elarni.exe'], name + ' is not installed next to elarni.exe')
            # An upgrade from a build with a newer runtime must still copy these files.
            self.assertEqual(msi_rows(installer, "SELECT `Value` FROM `Property` WHERE `Property` = 'REINSTALLMODE'"), [['amus']])
            cleanup = [row for row in msi_rows(installer, 'SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`')
                       if '--uninstall-helper' in row[3]]
            self.assertEqual(len(cleanup), 1, 'The MSI does not remove %ProgramFiles%\\Elarni VPN Helper')
            action, kind, source, target = cleanup[0]
            # An EXE in a directory (34), run deferred (0x400) as LocalSystem (0x800, no impersonation);
            # a failure is ignored (0x40) so it can never roll back the uninstall.
            self.assertEqual((source, int(kind)), ('INSTALLFOLDER', 34 | 0x40 | 0x400 | 0x800))
            self.assertTrue(target.startswith('"[INSTALLFOLDER]elarni-core.exe"'), target)
            sequence = {name: (condition, int(number)) for name, condition, number in
                        msi_rows(installer, 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`')}
            condition, number = sequence[action]
            self.assertLess(number, sequence['RemoveFiles'][1], 'The cleanup needs the installed core')
            # A major upgrade removes the old product with UPGRADINGPRODUCTCODE set; the helper stays.
            for properties, runs in (({'REMOVE': 'ALL'}, True), ({}, False),
                                     ({'REMOVE': 'ALL', 'UPGRADINGPRODUCTCODE': '{00000000-0000-0000-0000-000000000001}'}, False)):
                self.assertEqual(msi_condition(installer, condition, properties), runs, properties)

    @unittest.skipUnless(sys.platform == 'win32' and shutil.which('wix'), 'WiX Toolset v5 builds the MSI on Windows')
    def test_msi_offers_connecting_without_the_consent_prompt_once_per_account(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'output'
            self.run_package(self.bundle(root), output, extra=['--msi'])
            installer, = output.glob('*.msi')
            actions = msi_rows(installer, 'SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`')
            allow = [row for row in actions if '--vpn-service' in row[3]]
            self.assertEqual(len(allow), 1, 'The MSI does not allow the installing account in the VPN service')
            action, kind, source, target = allow[0]
            # Deferred as LocalSystem; a failure is ignored, so the consent prompt stays the fallback.
            self.assertEqual((source, int(kind)), ('INSTALLFOLDER', 34 | 0x40 | 0x400 | 0x800))
            self.assertEqual(target, '"[INSTALLFOLDER]elarni-core.exe" --vpn-service add [UserSID]')
            install, = [row[0] for row in actions if '--install-helper' in row[3]]
            sequence = {name: (condition, int(number)) for name, condition, number in
                        msi_rows(installer, 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`')}
            condition, number = sequence[action]
            self.assertGreater(number, sequence[install][1], 'The service runs the helper copy installed before it')
            # The installer marks the account it offered the service to, and reads that mark back.
            marker = ['1', 'Software\\Elarni\\Installer', 'VPNServiceOffered']
            self.assertIn(marker, [row[:3] for row in msi_rows(installer, 'SELECT `Root`, `Key`, `Name` FROM `Registry`')])
            self.assertIn(marker, [row[1:4] for row in msi_rows(installer, 'SELECT `Signature_`, `Root`, `Key`, `Name` FROM `RegLocator`')])
            # An upgrade offers it once, to an account that never had it; later upgrades and repairs
            # keep the choice each account made in Settings, as does an upgrade beside an existing service.
            upgrade = {'WIX_UPGRADE_DETECTED': '{00000000-0000-0000-0000-000000000001}'}
            for properties, runs in (({}, True), ({'Installed': '00:00:00'}, False), (upgrade, True),
                                     ({**upgrade, 'VPNSERVICEOFFERED': '#1'}, False),
                                     ({**upgrade, 'VPNSERVICEEXISTS': '#%"C:\\helper\\elarni-core.exe" --service S-1-5-21-1'}, False)):
                self.assertEqual(msi_condition(installer, condition, properties), runs, properties)

    def test_diagnostic_candidate_is_labeled_and_contains_export_launcher(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.bundle(root)
            self.run_package(bundle, root / 'missing', success=False, extra=['--diagnostics'])
            core = bundle / 'elarni-core.exe'
            release_core = core.read_bytes()
            # A diagnostic core without its launcher files is still a diagnostic build.
            core.write_bytes(release_core + b'--diagnostics-export')
            failed = self.run_package(bundle, root / 'unlabeled-core', success=False)
            self.assertIn('Diagnostic build detected', failed.stderr)
            core.write_bytes(release_core)
            for name in ('Export diagnostics.cmd', 'DIAGNOSTICS.txt', 'BUILD-INFO.json'):
                (bundle / name).write_text('synthetic diagnostic fixture')
            failed = self.run_package(bundle, root / 'unlabeled', success=False)
            self.assertIn('Diagnostic build detected', failed.stderr)
            self.run_package(bundle, root / 'output', extra=['--diagnostics'])
            archive, = (root / 'output').glob('*.zip')
            self.assertIn('DIAGNOSTICS', archive.name)
            with zipfile.ZipFile(archive) as package:
                self.assertTrue(any(name.endswith('/Export diagnostics.cmd') for name in package.namelist()))

    @unittest.skipIf(sys.platform == 'win32', 'symlink creation requires Windows developer privileges')
    def test_bundle_cannot_copy_an_external_file_through_a_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.bundle(root)
            external = root / 'external-fixture'
            external.write_text('must not enter package')
            (bundle / 'escaped').symlink_to(external)
            failed = self.run_package(bundle, root / 'output', success=False)
            self.assertIn('External bundle symlink', failed.stderr)

    def test_source_paths_uses_tracked_only_and_blocks_private_material_repo_wide(self):
        from release_support import source_paths
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            for rel in ('README.md', 'lib/app.dart', 'macos/dev.p12', 'macos/profile.mobileprovision',
                        'scripts/secret.key', 'scripts/cert.pem', 'windows/signing.pfx', 'docs/.env',
                        'lib/.env.local', 'scripts/api.token', 'android/release.jks', 'linux/store.keystore'):
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text('x')
            for cmd in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'init']):
                subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', *cmd],
                               cwd=repo, check=True, capture_output=True)
            # Untracked non-ignored file inside a public directory must never be bundled.
            (repo / 'lib/untracked_scratch.dart').write_text('scratch')
            selected = {path.as_posix() for path in source_paths(repo)}
            self.assertEqual(selected, {'README.md', 'lib/app.dart'})

    def test_appimage_tool_verifies_sha256_before_caching_and_prerm_disables_service(self):
        packager = load_script('package-linux')
        with tempfile.TemporaryDirectory() as temporary:
            fake_root = Path(temporary)
            class _Response:
                def __init__(self, payload):
                    self._payload = payload
                def __enter__(self):
                    return self
                def __exit__(self, *_):
                    return False
                def read(self):
                    return self._payload
            with unittest.mock.patch.object(packager, 'ROOT', fake_root), \
                    unittest.mock.patch.object(packager.urllib.request, 'urlopen',
                                               return_value=_Response(b'corrupt-payload')):
                with self.assertRaises(SystemExit) as refused:
                    packager.appimage_tool('runtime')
            self.assertIn('is not the pinned', str(refused.exception))
            cache_dir = fake_root / '.build/appimage-tools'
            self.assertEqual(list(cache_dir.glob('*')) if cache_dir.exists() else [], [])
        source = (ROOT / 'scripts/package-linux').read_text(encoding='utf-8')
        self.assertIn('systemctl disable elarni.service || true', source)
        self.assertIn('systemctl disable --now elarni-vpn.socket || true', source)
        self.assertIn('rm -f /etc/systemd/system/elarni-vpn.socket /etc/systemd/system/elarni-vpn@.service', source)


if __name__ == '__main__':
    unittest.main()
