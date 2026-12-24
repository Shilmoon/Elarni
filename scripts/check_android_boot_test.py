"""check-android's emulator startup through a fake emulator and adb: each start keeps its own boot allowance, a start
that exits or hangs is restarted once, a failed run stops what it started, and on a Windows host one emulator starts at
a time and a hung start's qemu does not outlive it."""
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPTS = Path(__file__).resolve().parent
# FAKE_EMULATOR says, per port, what each start does in turn ("5554=hang,boot"): "boot" is listed by adb, then boots;
# "hang" never shows up; "stall" is listed but never boots; "exit" ends at once; "boot_after_tests" boots once the tests
# run on another emulator. With FAKE_QEMU set, a start leaves a
# child in its own session, as emulator.exe leaves qemu on Windows, and names it as the emulator does. Every event is
# appended to state/events as "<event> <port> <time> <pid>".
FAKE_EMULATOR = r'''#!/usr/bin/env python3
import os, subprocess, sys, time
from pathlib import Path
arguments = sys.argv[1:]
avd, port = arguments[arguments.index('-avd') + 1], arguments[arguments.index('-port') + 1]
state = Path(os.environ['FAKE_STATE'])
def note(event, pid=os.getpid()):
    with open(state / 'events', 'a') as events:
        events.write(f'{event} {port} {time.time()} {pid}\n')
events = (state / 'events').read_text().splitlines() if (state / 'events').exists() else []
attempt = sum(line.startswith(f'launch {port} ') for line in events)
plan = dict(item.split('=') for item in os.environ['FAKE_EMULATOR'].split(';') if item).get(port, 'boot').split(',')
behavior = plan[min(attempt, len(plan) - 1)]
note('launch')
(state / f'attempt-{port}').write_text(str(attempt))
(state / f'probes-{port}-{attempt}').write_text('0')
(state / f'args-{port}-{attempt}').write_text(' '.join(arguments))
if behavior == 'exit':
    sys.exit(1)
if os.environ.get('FAKE_QEMU'):
    qemu = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'], start_new_session=True)
    note('qemu', qemu.pid)
    if os.environ.get('FAKE_LARGE_LOG'):
        spam = 'INFO         | unrelated noise line ' + ('x' * 120) + '\n'
        sys.stdout.write(spam * 8000)
    print(f'INFO         | Storing crashdata in: C:\\Temp, detection is enabled for process: {qemu.pid}', flush=True)
    print(f'INFO         | GPU mode: {os.environ.get("FAKE_GPU_LOG", "swiftshader_indirect")}', flush=True)
    if os.environ.get('FAKE_LARGE_LOG'):
        spam = 'INFO         | trailing noise line ' + ('y' * 120) + '\n'
        sys.stdout.write(spam * 8000)
        sys.stdout.flush()
    if os.environ.get('FAKE_UNRELATED_EMU_LOG'):
        print('INFO         | IPv4 server found: 192.0.2.99', flush=True)
        print('WARNING      | unrelated host warning: emu-secret-canary-1', flush=True)
        print('tail unrelated emulator message: emu-tail-secret-2', flush=True)
    if os.environ.get('FAKE_REPLACE_LOG') and not attempt:
        log = Path('.build/android-development') / f'emulator-{port}.log'
        log.unlink()
        log.write_text('detection is enabled for process: 2000000000')
else:
    print(f'INFO         | GPU mode: {os.environ.get("FAKE_GPU_LOG", "swiftshader_indirect")}', flush=True)
(state / f'avd-{port}').write_text(avd)
if behavior != 'hang':
    time.sleep(float(os.environ.get('FAKE_LISTED_AFTER', '0.2')))
    (state / f'listed-{port}').write_text(str(os.getpid()))
    note('listed')
if behavior == 'boot_after_tests':
    while not list(state.glob('instrument-started-*')):
        time.sleep(0.02)
    behavior = 'boot'
if behavior == 'boot':
    time.sleep(float(os.environ.get('FAKE_BOOTED_AFTER', '0.4')))
    (state / f'booted-{port}').write_text(str(os.getpid()))
    note('booted')
    if os.environ.get('FAKE_LIVE_LOG') and not attempt:
        # Append while check-android is probing this guest, beyond the first scan limit.
        while (state / f'probes-{port}-{attempt}').read_text() in ('', '0'):
            time.sleep(0.01)
        sys.stdout.write('continued emulator output\n' * 60000)
        sys.stdout.flush()
time.sleep(120)
'''
FAKE_ADB = r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
state = Path(os.environ['FAKE_STATE'])
def running(name, port):
    marker = state / f'{name}-{port}'
    if not marker.exists():
        return 0
    pid = int(marker.read_text())
    try:
        os.kill(pid, 0)
    except OSError:
        return 0
    return pid
arguments = sys.argv[1:]
if arguments == ['devices']:
    print('List of devices attached')
    for marker in sorted(state.glob('listed-*')):
        if running('listed', marker.name[7:]):
            print(f'emulator-{marker.name[7:]}\t' + ('device' if running('booted', marker.name[7:]) else 'offline'))
    sys.exit()
port, command = arguments[1][9:], ' '.join(arguments[2:])
avd = (state / f'avd-{port}').read_text() if (state / f'avd-{port}').exists() else ''
if command == 'emu kill' and running('listed', port):
    if os.environ.get('FAKE_GROUP_QUIT'):
        # Simulate two guests that need both stop requests before either can finish.
        (state / f'quit-{port}').touch()
        if all((state / f'quit-{p}').exists() for p in ('5554', '5556')):
            for p in ('5554', '5556'):
                if (pid := running('listed', p)):
                    os.kill(pid, 9)
        sys.exit()
    if os.environ.get('FAKE_ADB_KILL_TIMEOUT'):
        import time
        time.sleep(7)  # past an allowance of 4 s, and within the 10 s that a shutdown takes at most
    if os.environ.get('FAKE_ADB_KILL_ERROR'):
        sys.exit(1)
    os.kill(running('listed', port), 9)
elif command == 'emu avd name':
    print(avd)
elif '===BOOT===' in command:
    import time
    attempt_path = state / f'attempt-{port}'
    attempt = int(attempt_path.read_text()) if attempt_path.exists() else 0
    probe_path = state / f'probes-{port}-{attempt}'
    probe_count = int(probe_path.read_text()) if probe_path.exists() else 0
    probe_count += 1
    probe_path.write_text(str(probe_count))
    rplan = dict(item.split('=') for item in os.environ.get('FAKE_READINESS', '').split(';') if item).get(port, 'ready').split(',')
    mode = rplan[min(attempt, len(rplan) - 1)]
    if mode == 'hang_probe':
        time.sleep(5)
    ready_now = True
    anr = False
    locked = False
    sysui_ok = True
    focus = 'mCurrentFocus=Window{1234 u0 com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity}'
    if mode == 'stalled_sysui':
        ready_now = False
        sysui_ok = False
        focus = 'mCurrentFocus=null'
    elif mode == 'anr':
        ready_now = False
        anr = True
        focus = 'mCurrentFocus=Window{5468758 u0 Application Not Responding: com.android.systemui}'
    elif mode == 'ready_then_pre_anr' and probe_count >= 2:
        ready_now = False
        anr = True
        focus = 'mCurrentFocus=Window{5468758 u0 Application Not Responding: com.android.systemui}'
    elif mode == 'ready_then_pre_policy_missing' and probe_count >= 2:
        mode = 'policy_empty'
    elif mode == 'ready_then_pre_truncated' and probe_count >= 2:
        mode = 'truncated'
    elif mode == 'locked':
        ready_now = False
        locked = True
        focus = 'mCurrentFocus=Window{99 u0 NotificationShade}'
    elif mode == 'keyguard_showing':
        ready_now = False
        locked = True
        focus = 'mCurrentFocus=Window{1234 u0 com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity}'
    elif mode.startswith('slow:'):
        need = int(mode.split(':', 1)[1])
        if probe_count <= need:
            ready_now = False
            sysui_ok = False
            focus = 'mCurrentFocus=null'
    print('===BOOT===')
    print('1' if running('booted', port) else '')
    print('stopped')
    print(os.environ.get('FAKE_EGL_PROP', 'emulation'))
    print('===PM===')
    print('package:/system/framework/framework-res.apk' if running('booted', port) else '')
    print('===SVC===')
    for svc in ('activity', 'window', 'clipboard', 'statusbar'):
        print(f'Service {svc}: found')
    print('===SYSUI===')
    if sysui_ok:
        print('1288')
        print('SERVICE com.android.systemui/.SystemUIService 5468758 pid=1288')
    else:
        print('')
        print('(nothing)')
    print('===WIN===')
    print('rc=1' if mode == 'win_failed' else 'rc=0')
    print('filter_rc=0')
    print(focus)
    if mode == 'truncated':
        sys.exit(0)
    print('===POLICY===')
    print('filter_rc=0')
    if mode == 'policy_failed':
        print('rc=1')
    elif mode == 'policy_empty':
        print('rc=0')
    elif mode == 'keyguard_showing':
        print('rc=0')
        print('      showing=true')
        print('      occluded=false')
        print('        mInputRestricted=false')
    else:
        print('rc=0')
        print(f'mShowingLockscreen={"true" if locked else "false"}')
        print(f'isStatusBarKeyguard={"true" if locked else "false"}')
        print('      showing=false')
        print('      occluded=false')
    print('===ANR===')
    if mode == 'anr_filter_error':
        # Exercise the actual pipeline. The window dump and its header succeed,
        # but the search for the active dialog fails instead of returning a match.
        import subprocess
        probe = command.split('echo ===ANR===;')[1].split('echo ===GLES===;')[0]
        stubs = """
        dumpsys() { echo 'WINDOW MANAGER WINDOWS'; echo 'Application Not Responding: com.android.systemui'; }
        grep() { case "$*" in *AppNotResponding*) return 2 ;; *) command grep "$@" ;; esac; }
        """
        print(subprocess.check_output(['sh', '-c', stubs + probe], text=True), end='')
    elif mode == 'anr_failed':
        print('rc=1')
    elif mode == 'anr_empty':
        print('rc=0')
    else:
        print('rc=0')
        print('WINDOW MANAGER WINDOWS (dumpsys window windows)')
        print('filter_rc=0' if anr else 'filter_rc=1')
        if anr:
            print('Window{5468758 u0 Application Not Responding: com.android.systemui}')
    print('===GLES===')
    print(os.environ.get('FAKE_GLES', 'GLES: Google (Google SwiftShader), OpenGL ES 3.2'))
    print('===END===')
elif '===DIAG===' in command:
    print('===DIAG_BOOT===')
    print('sys.boot_completed=1')
    if os.environ.get('FAKE_UNRELATED_DIAG'):
        print('unrelated boot line: boot-secret-3')
    print('===DIAG_WIN===')
    attempt_path = state / f'attempt-{port}'
    attempt = int(attempt_path.read_text()) if attempt_path.exists() else 0
    rplan = dict(item.split('=') for item in os.environ.get('FAKE_READINESS', '').split(';') if item).get(port, 'ready').split(',')
    mode = rplan[min(attempt, len(rplan) - 1)]
    if 'anr' in mode:
        print('mCurrentFocus=Window{5468758 u0 Application Not Responding: com.android.systemui}')
    elif mode == 'stalled_sysui':
        print('mCurrentFocus=null')
    else:
        print('mCurrentFocus=Window{1234 u0 com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity}')
    if os.environ.get('FAKE_UNRELATED_DIAG'):
        print('unrelated win line: win-secret-4')
    print('===DIAG_LOGCAT===')
    print('12-16 19:24:19.000  999  999 I ChatApp: user typed secret password')
    if os.environ.get('FAKE_UNRELATED_DIAG'):
        print('12-16 19:24:19.100  999  999 I ChatApp: Application Not Responding logcat-secret-5')
        print('12-16 19:24:19.101  999  999 I ChatApp: ActivityManager: ANR in logcat-secret-6')
        print('12-16 19:24:19.102  999  999 I ChatApp: Process crashed logcat-secret-7')
        print('12-16 19:24:19.103  999  999 I ChatApp: ClipboardService Denying logcat-secret-8')
        print('12-16 19:24:19.104  999  999 I ChatApp: SystemUIBootTiming StartServices logcat-secret-9')
        print('12-16 19:24:19.105  999  999 E AndroidRuntime: Caused by: java.lang.IllegalStateException: exception-canary')
        print('12-16 19:24:19.106  999  999 F DEBUG: Abort message: abort-canary')
    if 'anr' in mode:
        print('12-16 19:24:19.909  845 2106 E ActivityManager: ANR in com.android.systemui')
        print('12-16 19:24:19.909  845 2106 E ActivityManager: Reason: executing service com.android.systemui/.SystemUIService')
    elif mode == 'stalled_sysui':
        print('12-16 19:24:20.459 1288 1288 V SystemUIBootTiming: StartServices took to complete: 27929ms')
elif 'sys.boot_completed' in command:
    if os.environ.get('FAKE_STUCK_PROBE') and not (state / 'stuck-probe').exists():
        import time
        (state / 'stuck-probe').touch()
        time.sleep(4.5)  # past an allowance of 4 s, and within the 5 s that a probe takes at most
    print('1' if running('booted', port) else '')
elif 'ro.build.version.sdk' in command:
    print('30' if avd == 'Elarni_API_30' else '36')
elif 'PAGESIZE' in command:
    print('4096' if avd == 'Elarni_API_30' else '16384')
elif 'dumpsys SurfaceFlinger' in command:
    print(os.environ.get('FAKE_GLES', 'GLES: Google (Google SwiftShader), OpenGL ES 3.2'))
elif 'am instrument' in command:
    if os.environ.get('FAKE_REMOVE_ADB'):
        Path(__file__).unlink()
    (state / f'instrument-started-{port}').write_text(str(os.getpid()))
    if os.environ.get('FAKE_SLOW_INSTRUMENT'):
        import time
        time.sleep(float(os.environ['FAKE_SLOW_INSTRUMENT']))
    print('INSTRUMENTATION_STATUS: class=com.elarni.AndroidUIE2E\nINSTRUMENTATION_STATUS: test=slowButton')
    print('INSTRUMENTATION_STATUS_CODE: 0\n\nOK (1 test)\n\nINSTRUMENTATION_CODE: -1')
'''
# Stand in for wslpath (-w for the emulator wrapper's folders, -u for the Windows programs) and for taskkill.exe,
# which records its arguments and stops the process its PID filter names.
FAKE_WSLPATH = r'''#!/bin/sh
if [ "$1" = -u ]; then echo "$FAKE_WINDOWS/${2##*\\}"; else echo "W:$2"; fi
'''
FAKE_TASKKILL = r'''#!/usr/bin/env python3
import os, re, sys
from pathlib import Path
with open(Path(os.environ['FAKE_STATE']) / 'taskkill', 'a') as calls:
    calls.write(' '.join(sys.argv[1:]) + '\n')
if os.environ.get('FAKE_KILL_FAILED'):
    sys.exit(5)
if os.environ.get('FAKE_KILL_TIMEOUT') and len(Path(calls.name).read_text().splitlines()) == 2:
    import time
    time.sleep(7)  # past an allowance of 4 s, and within any longer limit
for value in sys.argv[1:]:
    if (pid := re.fullmatch(r'PID eq (\d+)', value)):
        try:
            os.kill(int(pid.group(1)), 9)
        except OSError:
            pass
'''


def alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    # A killed child of an exited parent may linger as a zombie until its new parent reaps it.
    status = subprocess.run(['ps', '-o', 'stat=', '-p', str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(status) and not status.startswith('Z')


@unittest.skipIf(os.name == 'nt', 'the fake emulator, adb and Windows programs are POSIX executables')
class EmulatorStartup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A copy of the scripts runs, so its emulator logs land in a folder of its own, not in this checkout's .build
        # (on a CI runner, the logs of its last real emulator run).
        cls.root = Path(tempfile.mkdtemp(prefix='elarni-boot-root-')).resolve()
        shutil.copytree(SCRIPTS, cls.root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix='elarni-boot-')).resolve()
        (self.directory / 'state').mkdir()
        self.report_dir = self.directory / 'report'
        self.report_dir.mkdir()
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.addCleanup(self.stop_fakes)

    def stop_fakes(self):
        for event in self.events():
            try:
                os.kill(event[3], signal.SIGKILL)
            except OSError:
                pass

    def write(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def events(self, kind=None):
        """(event, port, time, pid) for each event of the fake emulators, in order."""
        path = self.directory / 'state/events'
        lines = path.read_text().splitlines() if path.exists() else []
        events = [(event, int(port), float(at), int(pid)) for event, port, at, pid in (line.split() for line in lines)]
        return [event for event in events if kind in (None, event[0])]

    def at(self, kind, port, attempt=0):
        return [event[2] for event in self.events(kind) if event[1] == port][attempt]

    def probes(self, port, attempt=0):
        """How often check-android asked this start whether it is ready."""
        return int((self.directory / f'state/probes-{port}-{attempt}').read_text())

    def failed_after(self, output, port):
        """The seconds from each start of this emulator to the decision that it failed, before its diagnostics."""
        return [float(at) for at in re.findall(rf'stage=boot-failed serial=emulator-{port} .* elapsed=([\d.]+)s', output)]

    def check(self, plan, avds=('Elarni_API_36_16K',) * 3, windows=False, waits='60,0.05,0.05', report=None, disk='0', **fake):
        """Run check-android on fake emulators; return its exit code, output and run time.

        A start gets a minute by default, which no good start needs even on a busy machine. Only a test in which a start
        has to run out of its time sets less."""
        report_value = str(self.report_dir if report is None else report)
        env = dict(os.environ, FAKE_STATE=str(self.directory / 'state'), FAKE_EMULATOR=plan, ELARNI_CHECK_REPORT=report_value, **fake)
        if windows:
            sdk, system = self.directory / 'windows/sdk', self.directory / 'windows/system32'
            self.write(sdk / 'platform-tools/adb.exe', FAKE_ADB)
            self.write(sdk / 'emulator/emulator.exe', FAKE_EMULATOR)
            self.write(system / 'taskkill.exe', FAKE_TASKKILL)
            self.write(self.directory / 'bin/wslpath', FAKE_WSLPATH)
            env.update(ELARNI_ANDROID_WINDOWS_SDK=str(sdk), FAKE_WINDOWS=str(system), PATH=f"{self.directory / 'bin'}:{os.environ['PATH']}")
        else:
            self.write(self.directory / 'sdk/platform-tools/adb', FAKE_ADB)
            self.write(self.directory / 'sdk/emulator/emulator', FAKE_EMULATOR)
            env.update(ANDROID_HOME=str(self.directory / 'sdk'), ELARNI_ANDROID_WINDOWS_SDK='')
        command = [sys.executable, str(self.root / 'scripts/check-android'), '--skip-build', '--case', 'ui', '--test-method', 'slowButton', '--startup-waits', waits,
                   '--emulator-disk-gb', disk]
        for avd in avds:
            command += ['--avd', avd]
        started = time.monotonic()
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
        return result.returncode, result.stdout + result.stderr, time.monotonic() - started

    def test_emulators_that_hang_together_are_each_restarted_one_allowance_after_their_own_start(self):
        # Two of three starts hung on the PC in most CI runs. The second was restarted only after the first one's
        # five minutes and its restart's boot, and then a fresh five minutes of its own.
        code, output, _ = self.check('5554=hang,boot;5558=hang,boot', waits='6,0.05,0.05')
        self.assertEqual(code, 0, output)
        self.assertIn('emulator-5554 did not boot in 0.1 minutes; restarting it once', output)
        self.assertIn('emulator-5558 did not boot in 0.1 minutes; restarting it once', output)
        self.assertNotIn('emulator-5556 did not boot', output)
        # Each is given up at the end of its allowance, before a second one could pass.
        self.assertLess(self.failed_after(output, 5554)[0], 2 * 6, output)
        # Both start again after the diagnostics of both, however slow. The second one does not wait an allowance more.
        first, second = (self.at('launch', port, 1) - self.at('launch', port) for port in (5554, 5558))
        self.assertLess(second - first, 6, output)
        self.assertIn('Booted Elarni_API_36_16K as emulator-5554, Elarni_API_36_16K as emulator-5556, Elarni_API_36_16K as emulator-5558', output)

    def test_a_stalled_adb_probe_cannot_extend_the_launch_allowance(self):
        code, output, _ = self.check('', avds=('Elarni_API_30',), waits='4,0.05,0.05', FAKE_STUCK_PROBE='1')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        self.assertIn('restarting it once', output)

    def test_a_start_that_exits_is_restarted_without_waiting_out_its_allowance(self):
        code, output, seconds = self.check('5554=exit,boot', avds=('Elarni_API_30',), waits='60,0.05,0.05')
        self.assertEqual(code, 0, output)
        self.assertIn('emulator-5554 exited with code 1 before it booted; restarting it once', output)
        self.assertLess(seconds, 30, output)
        self.assertEqual(len(self.events('launch')), 2, output)

    def test_a_start_that_fails_again_after_its_restart_fails_the_run_and_stops_every_emulator(self):
        code, output, _ = self.check('5556=stall', avds=('Elarni_API_36_16K', 'Elarni_API_30'), waits='1,0.05,0.05')
        self.assertNotEqual(code, 0, output)
        self.assertIn('emulator-5556 did not boot in', output)
        self.assertIn('after a restart; see', output)
        self.assertEqual(len([event for event in self.events('launch') if event[1] == 5556]), 2, output)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and any(alive(event[3]) for event in self.events('launch')):
            time.sleep(0.1)
        self.assertEqual([event for event in self.events('launch') if alive(event[3])], [], output)

    def test_other_hosts_start_every_emulator_at_once(self):
        code, output, _ = self.check('', FAKE_LISTED_AFTER='1')
        self.assertEqual(code, 0, output)
        launches = [event[2] for event in self.events('launch')]
        self.assertEqual(len(launches), 3, output)
        self.assertLess(max(launches), min(event[2] for event in self.events('listed')), output)

    def test_a_windows_host_without_room_for_the_emulators_starts_none(self):
        # Drive C: of the PC filled up under three emulators: adb lost two, and the third's app found its files corrupt.
        code, output, _ = self.check('', windows=True, disk='1000000')
        self.assertNotEqual(code, 0, output)
        self.assertRegex(output, r"The Windows host's drive has [\d.]+ GB free, and 3 emulators need 3000000 GB")
        self.assertEqual(self.events('launch'), [], output)

    def test_a_windows_host_starts_each_emulator_after_the_one_before_it_has_booted(self):
        code, output, _ = self.check('', windows=True)
        self.assertEqual(code, 0, output)
        self.assertGreaterEqual(self.at('launch', 5556), self.at('booted', 5554), output)
        self.assertGreaterEqual(self.at('launch', 5558), self.at('booted', 5556), output)

    def test_tests_start_on_a_ready_emulator_while_the_others_boot(self):
        for windows in (False, True):
            with self.subTest(windows=windows):
                shutil.rmtree(self.directory / 'state')
                (self.directory / 'state').mkdir()
                # The other two never boot if the tests wait for them.
                code, output, _ = self.check('5556=boot_after_tests;5558=boot_after_tests', windows=windows, waits='30,0.05,0.05')
                self.assertEqual(code, 0, output)
                self.assertEqual(len(self.events('launch')), 3, output)
                self.assertIn('Summary: every suite passed', output)
                self.assertEqual(output.count('exited 0 in'), 3, output)

    def test_an_emulator_that_fails_to_boot_stops_the_tests_that_already_run(self):
        for windows in (False, True):
            with self.subTest(windows=windows):
                shutil.rmtree(self.directory / 'state')
                (self.directory / 'state').mkdir()
                code, output, _ = self.check('5556=stall', avds=('Elarni_API_36_16K',) * 2, windows=windows,
                                             waits='4,0.05,0.05', FAKE_SLOW_INSTRUMENT='60')
                self.assertNotEqual(code, 0, output)
                self.assertRegex(output, r'emulator-5556 did not boot in .* after a restart; see')
                self.assertNotIn('Summary: every suite passed', output)
                # The tests had started; neither they nor any emulator outlives the run.
                tests = int((self.directory / 'state/instrument-started-5554').read_text())
                deadline = time.monotonic() + 5
                pids = [tests, *(event[3] for event in self.events('launch'))]
                while time.monotonic() < deadline and any(alive(pid) for pid in pids):
                    time.sleep(0.1)
                self.assertEqual([pid for pid in pids if alive(pid)], [], output)

    def test_windows_cleanup_keeps_its_own_log(self):
        code, output, _ = self.check('5554=hang,boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1', FAKE_REPLACE_LOG='1')
        self.assertEqual(code, 0, output)
        calls = (self.directory / 'state/taskkill').read_text()
        self.assertIn(f'PID eq {self.events("qemu")[0][3]} ', calls)
        self.assertNotIn('2000000000', calls)

    def test_windows_cleanup_failure_blocks_restart(self):
        code, output, _ = self.check('5554=hang,boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='1.5,0.05,0.05', FAKE_QEMU='1', FAKE_KILL_FAILED='1')
        self.assertNotEqual(code, 0, output)
        self.assertIn('taskkill', output)
        self.assertEqual(len(self.events('launch')), 1, output)

    def test_windows_shutdown_requests_reach_all_guests_before_waiting_for_exit(self):
        code, output, _ = self.check('', avds=('Elarni_API_36_16K',) * 2, windows=True,
                                     FAKE_GROUP_QUIT='1')
        self.assertEqual(code, 0, output)
        self.assertNotIn('Graceful shutdown failed', output)
        self.assertFalse(any(alive(pid) for _, _, _, pid in self.events('launch')))

    def test_windows_hung_adb_shutdown_falls_back_to_owned_process_cleanup(self):
        code, output, _ = self.check('', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1', FAKE_ADB_KILL_TIMEOUT='1')
        self.assertEqual(code, 0, output)
        for kind in ('launch', 'qemu'):
            self.assertFalse(alive(self.events(kind)[0][3]), output)

    def test_missing_adb_at_shutdown_still_stops_emulator(self):
        code, output, _ = self.check('', avds=('Elarni_API_36_16K',), FAKE_REMOVE_ADB='1')
        self.assertEqual(code, 0, output)
        self.assertFalse(alive(self.events('launch')[0][3]), output)

    def test_failed_forced_cleanup_fails_the_job_and_attempts_all_siblings(self):
        code, output, _ = self.check('', avds=('Elarni_API_36_16K',) * 2, windows=True,
                                     FAKE_QEMU='1', FAKE_ADB_KILL_ERROR='1', FAKE_KILL_FAILED='1')
        self.assertNotEqual(code, 0, output)
        self.assertNotIn('Summary: every suite passed', output)
        self.assertIn('Could not stop emulator-5554', output)
        self.assertIn('Could not stop emulator-5556', output)

    def test_windows_cleanup_timeout_still_stops_the_remaining_launch(self):
        # The first kill is the retry of 5556. Cleanup of 5554 times out, then 5556 must still be stopped.
        code, output, _ = self.check('5556=hang', windows=True, waits='4,0.05,0.05',
                                     FAKE_QEMU='1', FAKE_KILL_TIMEOUT='1')
        self.assertNotEqual(code, 0, output)
        self.assertIn('timed out', output)
        self.assertIn('after a restart', output)
        self.assertEqual(len((self.directory / 'state/taskkill').read_text().splitlines()), 3)
        self.assertFalse(alive(self.events('qemu')[-1][3]), output)

    def test_a_windows_host_stops_the_qemu_a_hung_start_leaves_and_restarts_it_before_the_next_start(self):
        # Killing the emulator from WSL left its qemu running on Windows: hung starts stayed for days, 318 MB each.
        code, output, _ = self.check('5554=hang,boot', avds=('Elarni_API_36_16K',) * 2, windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1')
        self.assertEqual(code, 0, output)
        first, second = [event[3] for event in self.events('qemu') if event[1] == 5554]
        self.assertFalse(alive(first), output)
        self.assertIn(f'/F /FI PID eq {first} /FI IMAGENAME eq qemu-system-x86_64-headless.exe',
                      (self.directory / 'state/taskkill').read_text())
        self.assertNotIn(f'PID eq {second}', (self.directory / 'state/taskkill').read_text())
        self.assertGreaterEqual(self.at('launch', 5556), self.at('booted', 5554), output)

    def test_windows_boot_complete_with_stalled_systemui_restarts_once_and_preserves_diagnostics(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1',
                                     FAKE_READINESS='5554=stalled_sysui,ready',
                                     ELARNI_SECRET_CANARY='top-secret-token-123')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        self.assertIn('stage=boot-failed', output)
        self.assertIn('failed_stage=readiness', output)
        self.assertIn('stage=boot-ready', output)
        self.assertIn('renderer=', output)
        self.assertIn('SystemUIBootTiming', output)
        self.assertNotIn('top-secret-token-123', output)
        self.assertNotIn('user typed secret password', output)
        diag_dir = self.report_dir / 'android-diagnostics'
        self.assertFalse((diag_dir / 'emulator-5554-attempt-1.log').exists())
        self.assertTrue((diag_dir / 'emulator-5554-attempt-1-diagnostics.txt').is_file())
        first_qemu = self.events('qemu')[0][3]
        self.assertFalse(alive(first_qemu), output)

    def test_windows_transient_slow_readiness_is_admitted_without_restart(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     FAKE_READINESS='5554=slow:3')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 1, output)
        self.assertIn('stage=boot-ready', output)
        self.assertIn('retries=0', output)

    def test_windows_persistent_anr_fails_fast_and_restarts_once(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     FAKE_QEMU='1', FAKE_READINESS='5554=anr,ready')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        # Two ANR answers end a start, not its allowance of a minute.
        self.assertEqual(self.probes(5554), 2, output)
        self.assertLess(self.failed_after(output, 5554)[0], 60, output)
        self.assertIn('Application Not Responding: com.android.systemui', output)
        self.assertIn('ANR in com.android.systemui', output)
        self.assertFalse(alive(self.events('qemu')[0][3]), output)

    def test_windows_persistent_anr_exhaustion_fails_with_stage_evidence_and_cleanup(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     FAKE_QEMU='1', FAKE_READINESS='5554=anr,anr')
        self.assertNotEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        self.assertEqual([self.probes(5554), self.probes(5554, 1)], [2, 2], output)
        self.assertLess(max(self.failed_after(output, 5554)), 60, output)
        self.assertIn('after a restart', output)
        self.assertIn('failed_stage=readiness', output)
        diag_dir = self.report_dir / 'android-diagnostics'
        self.assertTrue((diag_dir / 'emulator-5554-attempt-1-diagnostics.txt').is_file())
        self.assertTrue((diag_dir / 'emulator-5554-attempt-2-diagnostics.txt').is_file())
        for _, _, _, pid in self.events('qemu'):
            self.assertFalse(alive(pid), output)

    def test_windows_pre_dispatch_catches_late_anr_and_enforces_single_total_restart(self):
        # First: 5554 never restarted during boot, hits ANR at pre-dispatch -> restarted once and passes.
        code, output, _ = self.check('5554=boot;5556=boot', avds=('Elarni_API_36_16K',) * 2, windows=True,
                                     FAKE_QEMU='1',
                                     FAKE_READINESS='5554=ready_then_pre_anr,ready;5556=ready')
        self.assertEqual(code, 0, output)
        self.assertEqual(len([e for e in self.events('launch') if e[1] == 5554]), 2, output)
        self.assertIn('failed_stage=pre-dispatch', output)
        self.assertIn('stage=pre-dispatch-ready', output)

    def test_windows_pre_dispatch_does_not_give_second_restart_after_boot_retry(self):
        code, output, _ = self.check('5554=hang,boot;5556=boot', avds=('Elarni_API_36_16K',) * 2, windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1',
                                     FAKE_READINESS='5554=ready,ready_then_pre_anr;5556=ready')
        self.assertNotEqual(code, 0, output)
        self.assertEqual(len([e for e in self.events('launch') if e[1] == 5554]), 2, output)
        self.assertIn('failed_stage=pre-dispatch', output)
        self.assertIn('after a restart', output)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and any(alive(event[3]) for event in self.events('qemu')):
            time.sleep(0.1)
        self.assertEqual([event for event in self.events('qemu') if alive(event[3])], [], output)

    def test_windows_bounded_readiness_probe_cannot_extend_launch_allowance(self):
        # The start boots 1.6 s after its launch, so at most 4.4 s of its allowance are left for a probe that answers
        # "ready" after 5 s. A probe with more time than that would get the answer, and nothing would be restarted.
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True, waits='6,0.05,0.05',
                                     FAKE_BOOTED_AFTER='1.4', FAKE_READINESS='5554=hang_probe,ready')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        self.assertIn('did not become ready in 0.1 minutes (readiness probe timed out); restarting it once', output)

    def test_windows_sigterm_during_tests_stops_children_and_owned_qemu(self):
        sdk, system = self.directory / 'windows/sdk', self.directory / 'windows/system32'
        self.write(sdk / 'platform-tools/adb.exe', FAKE_ADB)
        self.write(sdk / 'emulator/emulator.exe', FAKE_EMULATOR)
        self.write(system / 'taskkill.exe', FAKE_TASKKILL)
        self.write(self.directory / 'bin/wslpath', FAKE_WSLPATH)
        env = dict(os.environ, FAKE_STATE=str(self.directory / 'state'), FAKE_EMULATOR='5554=boot;5556=boot',
                   ELARNI_CHECK_REPORT=str(self.report_dir), FAKE_QEMU='1', FAKE_SLOW_INSTRUMENT='30',
                   ELARNI_ANDROID_WINDOWS_SDK=str(sdk), FAKE_WINDOWS=str(system),
                   PATH=f"{self.directory / 'bin'}:{os.environ['PATH']}")
        command = [sys.executable, str(self.root / 'scripts/check-android'), '--skip-build', '--case', 'ui',
                   '--test-method', 'slowButton', '--startup-waits', '60,0.05,0.05',
                   '--avd', 'Elarni_API_36_16K', '--avd', 'Elarni_API_36_16K']
        proc = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not (self.directory / 'state/instrument-started-5554').exists():
            time.sleep(0.1)
        self.assertTrue((self.directory / 'state/instrument-started-5554').exists())
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=20)
        self.assertNotEqual(proc.returncode, 0, out)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and any(alive(event[3]) for event in self.events('qemu')):
            time.sleep(0.1)
        self.assertEqual([event for event in self.events('qemu') if alive(event[3])], [], out)

    def test_windows_uses_host_vulkan_gpu_and_falls_back_to_software_on_retry(self):
        code, output, _ = self.check('5554=exit,boot', avds=('Elarni_API_36_16K',), windows=True)
        self.assertEqual(code, 0, output)
        attempt1 = (self.directory / 'state/args-5554-0').read_text()
        attempt2 = (self.directory / 'state/args-5554-1').read_text()
        self.assertIn('-gpu host -feature VulkanNativeSwapchain -feature GuestAngle', attempt1)
        self.assertIn('-no-snapshot', attempt1)
        self.assertIn('-gpu swiftshader_indirect', attempt2)
        self.assertNotIn('-gpu host', attempt2)
        self.assertIn('gpu=host-vulkan', output)
        self.assertIn('gpu=swiftshader_indirect', output)

    def test_windows_software_gpu_env_override_uses_swiftshader_directly(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     ELARNI_ANDROID_WINDOWS_GPU='software')
        self.assertEqual(code, 0, output)
        attempt1 = (self.directory / 'state/args-5554-0').read_text()
        self.assertIn('-gpu swiftshader_indirect', attempt1)
        self.assertNotIn('-gpu host', attempt1)

    def test_windows_keyguard_showing_rejects_readiness_until_unlocked(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_READINESS='5554=keyguard_showing,ready')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        self.assertIn('keyguard active (showing=true)', output)

    def test_relative_check_report_name_does_not_leak_into_workspace_test_dir(self):
        (self.root / 'test').mkdir(exist_ok=True)
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', report='test',
                                     FAKE_READINESS='5554=stalled_sysui,ready')
        self.assertEqual(code, 0, output)
        self.assertFalse((self.root / 'test/android-diagnostics').exists(), output)
        self.assertIn('.build/android-development/android-diagnostics/', output)

    def test_windows_readiness_rejects_missing_or_failed_policy_and_anr_scans_and_truncated_output(self):
        for bad_mode in ('policy_empty', 'policy_failed', 'anr_failed', 'anr_empty', 'win_failed', 'truncated'):
            with self.subTest(startup_mode=bad_mode):
                (self.directory / 'state/events').unlink(missing_ok=True)
                code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                             waits='4,0.05,0.05', FAKE_READINESS=f'5554={bad_mode},ready')
                self.assertEqual(code, 0, output)
                self.assertEqual(len(self.events('launch')), 2, output)
                self.assertIn('failed_stage=readiness', output)
        for pre_mode in ('ready_then_pre_policy_missing', 'ready_then_pre_truncated'):
            with self.subTest(pre_dispatch_mode=pre_mode):
                (self.directory / 'state/events').unlink(missing_ok=True)
                code, output, _ = self.check('5554=boot;5556=boot', avds=('Elarni_API_36_16K',) * 2, windows=True,
                                             FAKE_READINESS=f'5554={pre_mode},ready;5556=ready')
                self.assertEqual(code, 0, output)
                self.assertEqual(len([e for e in self.events('launch') if e[1] == 5554]), 2, output)
                self.assertIn('failed_stage=pre-dispatch', output)

    def test_windows_anr_filter_failure_cannot_be_mistaken_for_no_dialog(self):
        code, output, _ = self.check('', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_READINESS='5554=anr_filter_error,ready')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('launch')), 2, output)
        self.assertIn('window list scan failed', output)

    def test_diagnostics_filter_unrelated_emulator_and_logcat_lines_and_never_copy_raw_log(self):
        code, output, _ = self.check('5554=boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1',
                                     FAKE_READINESS='5554=stalled_sysui,ready',
                                     FAKE_UNRELATED_EMU_LOG='1', FAKE_UNRELATED_DIAG='1')
        self.assertEqual(code, 0, output)
        diag_dir = self.report_dir / 'android-diagnostics'
        self.assertFalse((diag_dir / 'emulator-5554-attempt-1.log').exists())
        diag_file = diag_dir / 'emulator-5554-attempt-1-diagnostics.txt'
        self.assertTrue(diag_file.is_file(), output)
        combined = output + '\n' + diag_file.read_text()
        self.assertIn('GPU mode: swiftshader_indirect', diag_file.read_text())
        self.assertIn('SystemUIBootTiming: StartServices', diag_file.read_text())
        self.assertIn('Caused by: java.lang.IllegalStateException', diag_file.read_text())
        self.assertIn('DEBUG: Abort message:', diag_file.read_text())
        self.assertNotIn('exception-canary', combined)
        self.assertNotIn('abort-canary', combined)
        for leaked in ('192.0.2.99', 'emu-secret-canary-1', 'emu-tail-secret-2', 'boot-secret-3', 'win-secret-4',
                       'logcat-secret-5', 'logcat-secret-6', 'logcat-secret-7', 'logcat-secret-8', 'logcat-secret-9'):
            self.assertNotIn(leaked, combined)

    def test_live_log_scan_preserves_qemu_pid_when_emulator_keeps_writing(self):
        code, output, _ = self.check('', avds=('Elarni_API_36_16K',), windows=True,
                                     FAKE_QEMU='1', FAKE_LARGE_LOG='1', FAKE_LIVE_LOG='1',
                                     FAKE_READINESS='5554=anr,ready')
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.events('qemu')), 2, output)
        self.assertFalse(alive(self.events('qemu')[0][3]), output)

    def test_windows_large_emulator_log_bounds_diagnostics_and_still_stops_owned_qemu(self):
        code, output, _ = self.check('5554=hang,boot', avds=('Elarni_API_36_16K',), windows=True,
                                     waits='4,0.05,0.05', FAKE_QEMU='1', FAKE_LARGE_LOG='1')
        self.assertEqual(code, 0, output)
        first_qemu = self.events('qemu')[0][3]
        self.assertFalse(alive(first_qemu), output)
        self.assertIn(f'PID eq {first_qemu} ', (self.directory / 'state/taskkill').read_text())
        diag_dir = self.report_dir / 'android-diagnostics'
        self.assertFalse((diag_dir / 'emulator-5554-attempt-1.log').exists())
        diag_file = diag_dir / 'emulator-5554-attempt-1-diagnostics.txt'
        self.assertTrue(diag_file.is_file(), output)
        self.assertLess(diag_file.stat().st_size, 16384)
        self.assertNotIn('unrelated noise line', diag_file.read_text())
        self.assertNotIn('trailing noise line', diag_file.read_text())


if __name__ == '__main__':
    unittest.main()
