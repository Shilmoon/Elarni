"""The pieces that let scripts/check-android drive emulators on a Windows host from WSL."""
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
# Stands in for adb.exe: appends its arguments to calls.txt, one call per line.
FAKE_ADB = '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$(dirname "$0")/../calls.txt"\n'
# Stands in for wslpath -w.
FAKE_WSLPATH = '#!/bin/sh\necho "W:$2"\n'


@unittest.skipIf(os.name == 'nt', 'the wrapper and its fake adb.exe and wslpath are POSIX executables')
class AdbWrapper(unittest.TestCase):
    def calls(self, *arguments):
        """What adb.exe was called with; files `program` (executable) and `data` exist in the returned directory."""
        directory = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(lambda: subprocess.run(['rm', '-rf', directory]))
        for path, text in [(directory / 'sdk/platform-tools/adb.exe', FAKE_ADB), (directory / 'bin/wslpath', FAKE_WSLPATH),
                           (directory / 'program', ''), (directory / 'data', '')]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            if path.name != 'data':
                path.chmod(path.stat().st_mode | stat.S_IXUSR)
        env = dict(os.environ, ELARNI_ANDROID_WINDOWS_SDK=str(directory / 'sdk'), PATH=f"{directory / 'bin'}:{os.environ['PATH']}")
        subprocess.run([SCRIPTS / 'android-windows-host/adb', *(value.replace('DIR', str(directory)) for value in arguments)], env=env, check=True)
        return directory, (directory / 'sdk/calls.txt').read_text().splitlines()

    def test_other_commands_pass_unchanged(self):
        self.assertEqual(self.calls('-s', 'emulator-5554', 'shell', 'getprop sys.boot_completed')[1], ['-s emulator-5554 shell getprop sys.boot_completed'])

    def test_install_hands_over_a_windows_path(self):
        directory, calls = self.calls('-s', 'emulator-5554', 'install', '-r', 'DIR/data')
        self.assertEqual(calls, [f'-s emulator-5554 install -r W:{directory}/data'])

    def test_push_keeps_the_executable_bit_that_adb_exe_cannot_read(self):
        directory, calls = self.calls('-s', 'emulator-5554', 'push', 'DIR/program', 'DIR/data', '/data/local/tmp/checks/')
        self.assertEqual(calls, [f'-s emulator-5554 push W:{directory}/program W:{directory}/data /data/local/tmp/checks/',
                                 '-s emulator-5554 shell chmod 755 /data/local/tmp/checks/program'])


class WindowsAvds(unittest.TestCase):
    def test_the_windows_host_gets_the_avds_of_the_linux_host(self):
        linux = (SCRIPTS / 'prepare-android-linux').read_text()
        windows = (SCRIPTS / 'prepare-android-windows-host.ps1').read_text()
        avds = re.findall(r"'(Elarni_\w+)': \('([^']+)', '(\w+)'\)", linux)
        self.assertEqual(len(avds), 2)
        self.assertEqual(avds, re.findall(r"'(Elarni_\w+)'\s*= @\('([^']+)', '(\w+)'\)", windows))
        hardware = re.findall(r"'([\w.]+)': '(\w+)'", re.search(r'HARDWARE = \{(.*)\}', linux).group(1))
        self.assertEqual(hardware, re.findall(r"'([\w.]+)' = '(\w+)'", re.search(r'\$hardware = \[ordered\]@\{(.*)\}', windows).group(1)))

    def test_the_avds_are_created_where_the_emulator_wrapper_looks(self):
        # Both default to the folder avd beside the SDK, whichever drive the SDK is on.
        self.assertIn("[string]$AvdHome = [IO.Path]::Combine([IO.Path]::GetDirectoryName($Sdk), 'avd')", (SCRIPTS / 'prepare-android-windows-host.ps1').read_text())
        self.assertIn('${ELARNI_ANDROID_WINDOWS_AVD_HOME:-$(dirname "$sdk")/avd}', (SCRIPTS / 'android-windows-host/emulator').read_text())


if __name__ == '__main__':
    unittest.main()
