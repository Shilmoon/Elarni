"""When scripts/native-build reuses its last outputs, and how builds started together share its lock."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_loader import load_script  # noqa: E402
try:
    native_build = load_script('native-build')
except ImportError:  # fcntl: the script builds the Mac's native libraries
    native_build = None
BASE = {'PATH': '/usr/bin', 'HOME': '/Users/test'}


@unittest.skipIf(native_build is None, 'native-build runs on macOS and Linux')
class EnvironmentReuse(unittest.TestCase):
    def test_an_agent_shell_and_check_changed_can_reuse(self):
        # mise puts GOROOT and GOBIN in the shell; check-changed sets CARGO_TERM_QUIET.
        _, reusable = native_build.environment_identity(dict(
            BASE, GOROOT='/mise/go/1.27.4', GOBIN='/mise/go/1.27.4/bin', CARGO_TERM_QUIET='true',
            GOCACHE='/cache/go-build', GOMODCACHE='/go/pkg/mod', RUST_BACKTRACE='1'))
        self.assertTrue(reusable)

    def test_unknown_compiler_settings_still_rebuild(self):
        for name in ('GOEXPERIMENT', 'CARGO_PROFILE_DEV_OPT_LEVEL', 'RUSTC_WRAPPER', 'CGO_ENABLED', 'CC_aarch64_apple_darwin',
                     'CARGO_REGISTRY_TOKEN'):
            with self.subTest(name=name):
                _, reusable = native_build.environment_identity(dict(BASE, **{name: 'x'}))
                self.assertFalse(reusable)

    def test_a_different_go_root_is_a_different_build(self):
        first, _ = native_build.environment_identity(dict(BASE, GOROOT='/mise/go/1.27.4'))
        second, _ = native_build.environment_identity(dict(BASE, GOROOT='/mise/go/1.27.5'))
        self.assertNotEqual(first, second)

    def test_policy_release_stage_is_part_of_cache_identity_and_fails_closed(self):
        default_id, reusable_default = native_build.environment_identity(dict(BASE))
        legacy_id, reusable_legacy = native_build.environment_identity(dict(BASE, ELARNI_POLICY_RELEASE='legacy'))
        unknown_id, _ = native_build.environment_identity(dict(BASE, ELARNI_POLICY_RELEASE='experimental'))
        fixed_id, reusable_fixed = native_build.environment_identity(dict(BASE, ELARNI_POLICY_RELEASE='fixed'))
        groups_id, reusable_groups = native_build.environment_identity(dict(BASE, ELARNI_POLICY_RELEASE='groups'))
        self.assertTrue(reusable_default and reusable_legacy and reusable_fixed and reusable_groups)
        self.assertEqual(default_id, legacy_id)
        self.assertEqual(default_id, unknown_id)
        self.assertNotEqual(legacy_id, fixed_id)
        self.assertNotEqual(fixed_id, groups_id)

    def test_flags_count_by_value_and_unknown_values_are_not_kept(self):
        first, _ = native_build.environment_identity(dict(BASE, RUSTFLAGS='-Copt-level=1'))
        second, _ = native_build.environment_identity(dict(BASE, RUSTFLAGS='-Copt-level=2'))
        self.assertNotEqual(first, second)
        identity, _ = native_build.environment_identity(dict(BASE, CARGO_REGISTRY_TOKEN='secret-value'))
        self.assertNotIn('secret-value', repr(identity))

    def test_shadowquic_vendor_edits_invalidate_rust_fingerprint(self):
        self.assertIn('Vendor/shadowquic', native_build.TREES['rust'])
        with tempfile.TemporaryDirectory(prefix='elarni-native-fp-') as temporary:
            root = Path(temporary)
            for rel in (*native_build.FILES['rust'], 'scripts/native-build',
                        'native/elarni-shadowquic/src/lib.rs', 'Vendor/tun2proxy/src/lib.rs',
                        'Vendor/shadowquic/shadowquic/src/lib.rs'):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('v1\n')
            before = native_build.fingerprint(root, 'rust', 'test-id')
            (root / 'Vendor/shadowquic/shadowquic/src/lib.rs').write_text('v2\n')
            after = native_build.fingerprint(root, 'rust', 'test-id')
            self.assertIsNotNone(before)
            self.assertNotEqual(before, after)

    def test_provider_policy_lists_edits_invalidate_rust_fingerprint(self):
        rel_policy = 'Vendor/libXray/share/provider_policy_lists.json'
        self.assertIn(rel_policy, native_build.FILES['rust'])
        with tempfile.TemporaryDirectory(prefix='elarni-native-fp-') as temporary:
            root = Path(temporary)
            for rel in (*native_build.FILES['rust'], 'scripts/native-build',
                        'native/elarni-domain/src/profile.rs', 'Vendor/tun2proxy/src/lib.rs',
                        'Vendor/shadowquic/shadowquic/src/lib.rs'):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('v1\n')
            before = native_build.fingerprint(root, 'rust', 'test-id')
            (root / rel_policy).write_text('v2\n')
            after = native_build.fingerprint(root, 'rust', 'test-id')
            self.assertIsNotNone(before)
            self.assertNotEqual(before, after)


@unittest.skipIf(native_build is None, 'native-build runs on macOS and Linux')
class BuildsStartedTogether(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-native-lock-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for rel in (*native_build.FILES['go'], 'scripts/native-build'):
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('v1\n')

    def build(self, script, output='library', **options):
        return native_build.guarded_build(self.root, 'go', 'test-id', [self.root / output], ['sh', '-c', script], **options)

    def until(self, condition):
        deadline = time.monotonic() + 20
        while not condition():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)

    def test_a_second_build_waits_for_the_first_and_reuses_it(self):
        script = 'echo run >> runs; while [ ! -e finish ]; do sleep .01; done; echo built > library'
        said = io.StringIO()
        with contextlib.redirect_stdout(said), ThreadPoolExecutor(2) as pool:
            try:
                first = pool.submit(self.build, script)
                self.until((self.root / 'runs').exists)
                second = pool.submit(self.build, script)
                self.until(lambda: 'waiting for it' in said.getvalue())
            finally:
                (self.root / 'finish').touch()
            self.assertFalse(first.result(timeout=20))
            self.assertTrue(second.result(timeout=20))
        self.assertEqual(said.getvalue().count('waiting for it'), 1)
        self.assertEqual((self.root / 'runs').read_text(), 'run\n')

    def test_a_build_that_never_ends_is_not_waited_for_past_the_limit(self):
        cache = self.root / '.build/native-inputs'
        cache.mkdir(parents=True)
        with (cache / 'go.lock').open('a') as lock:
            native_build.fcntl.flock(lock, native_build.fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, 'already running; retry when it finishes'):
                self.build('echo built > library', lock_seconds=0)
        self.assertFalse((self.root / 'library').exists())

    def test_a_variant_keeps_the_plain_build_current(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.build('echo plain > library'))
            self.assertFalse(self.build('echo variant > other', output='other', variant='-live-checks'))
            self.assertTrue(self.build('echo plain > library'))
            self.assertTrue(self.build('echo variant > other', output='other', variant='-live-checks'))


@unittest.skipIf(native_build is None, 'the Mac build scripts need a POSIX shell')
class MacBuildLock(unittest.TestCase):
    """The real build scripts up to the first tool each starts with the lock held; a stand-in for it ends them with 7."""
    LOCKS = {'build-rust-macos.sh': '.build/.rust-macos-dev.lock', 'build-libxray-macos.sh': '.build/.libxray-macos.lock'}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-mac-lock-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name in ('scripts', 'include', '.toolchains/cbindgen/bin'):
            (self.root / name).mkdir(parents=True)
        for script in self.LOCKS:
            shutil.copy(Path(__file__).with_name(script), self.root / 'scripts')
        for tool in ('cbindgen', 'xcrun'):
            path = self.root / '.toolchains/cbindgen/bin' / tool
            path.write_text(f'#!/bin/sh\ncd "{self.root}"\nmkdir building || touch overlap\nsleep .5\nrmdir building\nexit 7\n')
            path.chmod(0o755)
        ended = subprocess.Popen(['true'])
        ended.wait()
        self.dead = str(ended.pid)

    def hold(self, script, pid):
        lock = self.root / self.LOCKS[script]
        lock.mkdir(parents=True)
        if pid:
            (lock / 'pid').write_text(pid + '\n')
        return lock

    def start(self, script):
        environment = dict(os.environ, PATH=f"{self.root / '.toolchains/cbindgen/bin'}{os.pathsep}{os.environ['PATH']}")
        return subprocess.Popen(['sh', str(self.root / 'scripts' / script), '--dev'], env=environment, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_a_build_takes_over_the_lock_of_a_dead_one_and_gives_it_back(self):
        for script in self.LOCKS:
            for pid in (self.dead, ''):  # a lock without a pid: left by a build killed while it took the lock
                with self.subTest(script=script, pid=pid):
                    lock = self.hold(script, pid)
                    build = self.start(script)
                    output, _ = build.communicate(timeout=30)
                    self.assertEqual(build.returncode, 7, output)
                    self.assertFalse(lock.exists())

    def test_the_lock_of_a_running_build_is_kept_and_named(self):
        for script in self.LOCKS:
            with self.subTest(script=script):
                lock = self.hold(script, str(os.getpid()))
                build = self.start(script)
                output, _ = build.communicate(timeout=30)
                self.assertEqual(build.returncode, 2, output)
                self.assertIn(str(lock), output)
                self.assertEqual((lock / 'pid').read_text(), f'{os.getpid()}\n')

    def test_builds_that_find_a_dead_lock_together_never_run_together(self):
        for script in self.LOCKS:
            with self.subTest(script=script):
                self.hold(script, self.dead)
                builds = [self.start(script) for _ in range(12)]
                output = ''.join(build.communicate(timeout=30)[0] for build in builds)
                codes = [build.returncode for build in builds]
                self.assertEqual(set(codes), {2, 7}, output)
                self.assertFalse((self.root / 'overlap').exists())


class BuildAndroidNativeGoToolchain(unittest.TestCase):
    def test_prefers_mise_three_part_version_and_rejects_two_part_go_work(self):
        mod = load_script('build-android-native')
        with tempfile.TemporaryDirectory(prefix='elarni-android-go-') as tmp:
            root = Path(tmp)
            # Two-part go.work alone must be rejected rather than emitting invalid GOTOOLCHAIN=go1.28.
            (root / 'go.work').write_text('go 1.28\n', encoding='utf-8')
            with self.assertRaises(SystemExit):
                mod.go_toolchain(root)
            # mise.toml three-part pin wins over two-part go.work.
            (root / 'mise.toml').write_text('[tools]\ngo = "1.27.4"\n', encoding='utf-8')
            self.assertEqual(mod.go_toolchain(root), 'go1.27.4')
            # Without mise.toml, a three-part toolchain directive in go.work is preferred over two-part go.
            (root / 'mise.toml').unlink()
            (root / 'go.work').write_text('go 1.28\ntoolchain go1.28.1\n', encoding='utf-8')
            self.assertEqual(mod.go_toolchain(root), 'go1.28.1')
            # Real repository pin resolves cleanly.
            self.assertRegex(mod.go_toolchain(Path(__file__).resolve().parent.parent), r'^go\d+\.\d+\.\d+$')


if __name__ == '__main__':
    unittest.main(verbosity=2)
