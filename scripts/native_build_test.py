"""Which environment variables let scripts/native-build reuse its last outputs."""
import importlib.machinery
import importlib.util
from pathlib import Path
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

    def test_flags_count_by_value_and_unknown_values_are_not_kept(self):
        first, _ = native_build.environment_identity(dict(BASE, RUSTFLAGS='-Copt-level=1'))
        second, _ = native_build.environment_identity(dict(BASE, RUSTFLAGS='-Copt-level=2'))
        self.assertNotEqual(first, second)
        identity, _ = native_build.environment_identity(dict(BASE, CARGO_REGISTRY_TOKEN='secret-value'))
        self.assertNotIn('secret-value', repr(identity))


if __name__ == '__main__':
    unittest.main(verbosity=2)
