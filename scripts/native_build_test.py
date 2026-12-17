"""Which environment variables let scripts/native-build reuse its last outputs."""
import importlib.machinery
import importlib.util
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('native-build')


def load():
    loader = importlib.machinery.SourceFileLoader('native_build', str(SCRIPT))
    spec = importlib.util.spec_from_loader('native_build', loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


try:
    native_build = load()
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


class BuildAndroidNativeGoToolchain(unittest.TestCase):
    def _load(self):
        path = Path(__file__).with_name('build-android-native')
        loader = importlib.machinery.SourceFileLoader('build_android_native', str(path))
        spec = importlib.util.spec_from_loader('build_android_native', loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        return module

    def test_prefers_mise_three_part_version_and_rejects_two_part_go_work(self):
        mod = self._load()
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
