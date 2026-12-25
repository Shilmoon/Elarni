"""Exercise change-based check selection through git in a scratch repository."""
import json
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
from unittest import mock

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

from script_loader import load_script

SCRIPT = Path(__file__).with_name('check-changed').resolve()
DESKTOP = sys.platform != 'darwin'
MAC = sys.platform == 'darwin'
CHECKS = load_script('check-changed')
MANY_CPUS = not CHECKS.one_at_a_time(None)
# CI's static checks run on Linux, so a Go or Rust change selects them there.
LINT = ['lint'] if sys.platform.startswith('linux') else []


class CheckChangedSelection(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-changed-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / 'scripts').mkdir()
        shutil.copy(SCRIPT, self.root / 'scripts/check-changed')
        shutil.copy(SCRIPT.with_name('check_slots.py'), self.root / 'scripts/check_slots.py')
        # The machine's real check slots stay out of the tests.
        slots = tempfile.TemporaryDirectory(prefix='elarni-slots-')
        self.addCleanup(slots.cleanup)
        self.slots = Path(slots.name)
        environment = {name: value for name, value in os.environ.items() if name not in ('ELARNI_CHECK_SLOT', 'ELARNI_CHECK_REPORT')}
        patcher = mock.patch.dict(os.environ, dict(environment, ELARNI_CHECK_SLOT_DIR=str(self.slots), ELARNI_CHECK_SLOTS='1',
                                                       # check-changed imports check_slots; its bytecode is no change.
                                                       PYTHONDONTWRITEBYTECODE='1'), clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        for path in ('lib/app.dart', 'native/elarni-domain/src/lib.rs', 'README.md'):
            self.write(path)
        self.git('init', '-q')
        self.git('add', '-A')
        self.git('commit', '-qm', 'fixture')

    def write(self, path, text='x\n'):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def git(self, *args):
        subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', *args],
                       cwd=self.root, check=True, capture_output=True)

    def selection(self, *args):
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed'), '--dry-run', *args],
                                cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.split(), result.stderr

    def test_dart_library_edit_runs_flutter_and_the_desktop_flow(self):
        self.write('lib/app.dart', 'changed\n')
        self.assertEqual(self.selection()[0], ['flutter', 'windows'] if DESKTOP else ['flutter'])

    def test_untracked_and_deleted_files_select_their_checks(self):
        self.write('Vendor/Xray-core/proxy/new.go')
        (self.root / 'native/elarni-domain/src/lib.rs').unlink()
        self.assertEqual(self.selection()[0], sorted(['android', 'flutter', 'go', 'rust', 'windows'] + LINT) if DESKTOP else ['android', 'flutter', 'go', 'ios', 'rust', 'swift'])

    def test_the_wireguard_go_fork_runs_the_go_checks(self):
        self.write('Vendor/wireguard-go/device/send.go')
        self.assertEqual(self.selection()[0], sorted(['go', 'windows'] + LINT) if DESKTOP else ['go', 'ios', 'swift'])

    def test_the_quic_go_forks_run_the_go_checks(self):
        for fork in ('quic-go', 'sagernet-quic-go'):
            self.write(f'Vendor/{fork}/flow_controller_connection.go')
            self.assertEqual(self.selection()[0], sorted(['go', 'windows'] + LINT) if DESKTOP else ['go', 'ios', 'swift'])

    def test_the_core_fixtures_other_suites_read_run_them_too(self):
        for path, others in (('Vendor/libXray/share/testdata/compose_server_cases.json', ['android', 'flutter']),
                             ('Vendor/libXray/cmd/elarni-core/testdata/rpc_contract.json', ['flutter'])):
            with self.subTest(path=path):
                self.write(path)
                self.assertEqual(self.selection()[0], sorted(['go', 'windows'] + others + LINT) if DESKTOP else sorted(['go', 'ios', 'swift'] + others))
                (self.root / path).unlink()

    def test_the_version_file_runs_the_core_and_packaging_tests_that_read_it(self):
        self.write('pubspec.yaml')
        self.assertEqual(self.selection()[0], sorted(['flutter', 'go', 'scripts', 'windows'] + LINT) if DESKTOP else ['flutter', 'go', 'scripts'])

    def test_every_file_of_another_folder_that_a_go_test_reads_runs_the_go_tests(self):
        repository = SCRIPT.parents[1]
        fixtures = {path.name: path for path in (repository / 'native/elarni-domain/tests/fixtures').iterdir()}
        found = set()
        for test in (repository / 'Vendor/libXray').rglob('*_test.go'):
            text = test.read_text(encoding='utf-8')
            found.update(path for name, path in fixtures.items() if f'"{name}"' in text)
            # os.ReadFile(filepath.Join("..", "..", "lib", "app.dart")) or os.ReadFile("../../lib/app.dart")
            for written in re.findall(r'"\.\.(?:/|", ")[^\n)]*"', text):
                path = Path(os.path.normpath(test.parent / '/'.join(re.findall(r'[^",/ ]+', written))))
                if path.is_file() and not path.is_relative_to(repository / 'build'):  # a finished build's wintun.dll
                    found.add(path)
        self.assertGreater(len(found), 8)
        for path in sorted(path.relative_to(repository).as_posix() for path in found):
            with self.subTest(path=path):
                self.assertIn('go', CHECKS.select([path], 'linux')[0])

    def test_documentation_only_runs_nothing(self):
        self.write('README.md', 'changed\n')
        self.write('docs/guide.md')
        self.assertEqual(self.selection(), ([], ''))

    def test_base_covers_committed_work_and_paths_with_spaces(self):
        self.write('test/a b_test.dart')
        self.git('add', '-A')
        self.git('commit', '-qm', 'work')
        self.assertEqual(self.selection()[0], [])
        self.assertEqual(self.selection('--base', 'HEAD~1')[0], ['flutter'])

    def test_images_the_desktop_flow_picks_run_it(self):
        self.write('test/windows_routing_qr.png')
        self.assertEqual(self.selection()[0], ['flutter', 'windows'] if DESKTOP else ['flutter'])

    def test_desktop_snapshot_contract_fixture_runs_flutter_windows_and_swift(self):
        self.write('test/fixtures/desktop_snapshot_contract.json', '{}\n')
        selected, notes = self.selection()
        self.assertEqual(selected, ['flutter', 'swift'] if MAC else ['flutter', 'windows'])
        self.assertEqual(notes, '')

    def test_scripts_and_tun2proxy_map_to_their_own_checks(self):
        self.write('scripts/release_support.py')
        self.write('Vendor/tun2proxy/src/lib.rs')
        self.assertEqual(self.selection()[0], sorted(['rust', 'scripts'] + LINT) if DESKTOP else ['ios', 'rust', 'scripts', 'swift'])

    def test_the_design_sources_and_the_list_of_vendored_changes_run_the_tests_that_read_them(self):
        for path, expected in (('design/palette.json', ['scripts']), ('design/url_schemes.json', ['flutter', 'scripts']),
                               ('third_party/modifications.json', ['scripts'])):
            with self.subTest(path=path):
                self.write(path)
                self.assertEqual(self.selection(), (expected, ''))
                (self.root / path).unlink()

    def test_a_script_that_is_a_check_runs_it_and_the_script_tests(self):
        for path, expected in (('scripts/check-tests', ['flutter', 'go', 'rust', 'scripts'] + (['swift'] if MAC else LINT)),
                               ('scripts/check-windows', ['scripts', 'windows'] if DESKTOP else ['scripts']),
                               ('scripts/go-test-retry', ['go', 'scripts'] + LINT), ('scripts/cargo-test-retry', ['rust', 'scripts'] + LINT),
                               ('scripts/flutter-test-retry', ['flutter', 'scripts'] + (['windows'] if DESKTOP else [])),
                               ('scripts/check-live-tunnel', ['scripts', 'swift'] if MAC else ['scripts']),
                               ('scripts/check-ios', ['ios', 'scripts'] if MAC else ['scripts'])):
            with self.subTest(path=path):
                self.write(path)
                self.assertEqual(self.selection(), (sorted(expected), ''))
                (self.root / path).unlink()

    def test_diagnostics_allowlists_and_generated_files_select_all_consuming_checks(self):
        cases = (
            ('design/diagnostics_allowlists.json', sorted(['android', 'flutter', 'go', 'scripts'] + LINT),
             ['android', 'flutter', 'go', 'ios', 'scripts', 'swift']),
            ('lib/diagnostics_allowlists.g.dart', ['flutter', 'scripts', 'windows'], ['flutter', 'ios', 'scripts', 'swift']),
            ('macos/Runner/DiagnosticsAllowlists.generated.swift', ['flutter', 'scripts'], ['flutter', 'ios', 'scripts', 'swift']),
            ('ios/Elarni/Elarni/Shared/DiagnosticsAllowlists.generated.swift', ['flutter', 'scripts'], ['flutter', 'ios', 'scripts', 'swift']),
        )
        for path, desktop_expected, mac_expected in cases:
            with self.subTest(path=path):
                self.write(path)
                self.assertEqual(self.selection(), (mac_expected if MAC else desktop_expected, ''), path)
                (self.root / path).unlink()

    def test_the_shadowquic_client_runs_the_go_checks_that_start_it(self):
        for path in ('Vendor/shadowquic/shadowquic/src/lib.rs', 'native/elarni-shadowquic/src/lib.rs'):
            self.write(path)
            self.assertEqual(self.selection()[0], sorted(['go', 'rust', 'windows'] + LINT) if DESKTOP else ['go', 'ios', 'rust', 'swift'], path)
            (self.root / path).unlink()

    def test_the_domain_manifest_alone_runs_the_tests_on_the_real_library(self):
        path = 'native/elarni-domain/Cargo.toml'
        self.write(path, '[package]')
        self.assertEqual(
            self.selection()[0],
            sorted(['android', 'flutter', 'rust', 'windows'] + LINT) if DESKTOP else ['android', 'flutter', 'ios', 'rust', 'swift'],
        )
        (self.root / path).unlink()

    def test_probe_schedule_fixture_selects_all_replaying_checks(self):
        path = 'native/elarni-domain/tests/fixtures/probe_schedule.json'
        self.write(path)
        self.assertEqual(
            self.selection()[0],
            sorted(['android', 'flutter', 'go', 'rust', 'windows'] + LINT)
            if DESKTOP else ['android', 'flutter', 'go', 'ios', 'rust', 'swift'],
        )
        (self.root / path).unlink()

    def test_shared_version_folder_header_and_fixture_select_scripts_too(self):
        for path in ('native/shared/version_folder.h', 'native/elarni-domain/tests/fixtures/version_folder_cases.json'):
            self.write(path)
            self.assertEqual(
                self.selection()[0],
                sorted(['rust', 'scripts', 'windows'] + LINT) if DESKTOP else ['ios', 'rust', 'scripts', 'swift'],
                path,
            )
            (self.root / path).unlink()

    def test_update_and_url_checks_fixture_selects_all_consuming_suites(self):
        path = 'native/elarni-domain/tests/fixtures/update_and_url_checks.json'
        self.write(path, '{}\n')
        self.assertEqual(
            self.selection()[0],
            sorted(['android', 'flutter', 'go', 'rust', 'windows'] + LINT)
            if DESKTOP else ['android', 'flutter', 'go', 'ios', 'rust', 'swift'],
        )
        (self.root / path).unlink()

    def test_the_android_jvm_tests_and_the_sources_of_their_library_run_them(self):
        for path, others in (
            ('android/app/src/test/java/com/elarni/UpdateCheckTest.kt', []),
            ('android/app/src/test/java/com/elarni/RecoveryDecisionsTest.kt', []),
            ('android/app/src/main/cpp/domain_jni.c', []),
            ('include/elarni_ffi.h', []),
            ('scripts/build-android-native', ['scripts']),
        ):
            with self.subTest(path=path):
                self.write(path)
                self.assertEqual(self.selection(), (['android'] + others, ''))
                (self.root / path).unlink()

    def test_protection_and_wifi_fixture_selects_all_replaying_checks(self):
        path = 'native/elarni-domain/tests/fixtures/protection_and_wifi.json'
        self.write(path)
        self.assertEqual(
            self.selection()[0],
            sorted(['android', 'flutter', 'rust', 'windows'] + LINT)
            if DESKTOP else ['android', 'flutter', 'ios', 'rust', 'swift'],
        )
        (self.root / path).unlink()
        test_path = 'android/app/src/test/java/com/elarni/ProtectionAndWifiContractTest.kt'
        self.write(test_path)
        self.assertEqual(self.selection(), (['android'], ''))

    def test_shared_domain_fixtures_select_flutter_alongside_native_and_apple_checks(self):
        for path in (
            'native/elarni-domain/tests/fixtures/recovery_decisions.json',
            'native/elarni-domain/tests/fixtures/recovery_lifecycle.json',
            'native/elarni-domain/tests/fixtures/per_app_target_eligibility.json',
            'native/elarni-domain/tests/fixtures/per_app_routing.json',
            'native/elarni-domain/tests/fixtures/settings_plan.json',
            'native/elarni-domain/tests/fixtures/link_actions.json',
            'native/elarni-domain/tests/fixtures/sharing_eligibility.json',
            'native/elarni-domain/tests/fixtures/approval_eligibility.json',
            'native/elarni-domain/tests/fixtures/dns_editor.json',
            'native/elarni-domain/tests/fixtures/routing_changes.json',
        ):
            self.write(path, '{}\n')
            self.assertEqual(
                self.selection()[0],
                sorted(['android', 'flutter', 'rust', 'windows'] + LINT)
                if DESKTOP else ['android', 'flutter', 'ios', 'rust', 'swift'],
                path,
            )
            (self.root / path).unlink()

    def test_route_plans_fixture_runs_all_contract_suites(self):
        for path in (
            'native/elarni-domain/tests/fixtures/route_plans.json',
            'native/elarni-domain/tests/fixtures/subscription_fetch_options.json',
            'native/elarni-domain/tests/fixtures/catalog_backup.json',
        ):
            self.write(path)
            self.assertEqual(
                self.selection()[0],
                sorted(['android', 'flutter', 'go', 'rust', 'windows'] + LINT)
                if DESKTOP else ['android', 'flutter', 'go', 'ios', 'rust', 'swift'],
                path,
            )
            (self.root / path).unlink()

    def test_shared_go_and_rust_policy_and_input_fixtures_run_both_suites(self):
        for path in (
            'Vendor/libXray/share/testdata/client_input_cases.json',
            'Vendor/libXray/share/testdata/compiled_routing.json',
            'Vendor/libXray/share/testdata/provider_policy_cases.json',
            'Vendor/libXray/share/testdata/xdns_cases.json',
            'Vendor/libXray/share/testdata/xdns_capacity_cases.json',
        ):
            with self.subTest(path=path):
                self.write(path)
                self.assertEqual(
                    self.selection()[0],
                    sorted(['go', 'rust', 'windows'] + LINT) if DESKTOP else ['go', 'ios', 'rust', 'swift'],
                    path,
                )
                (self.root / path).unlink()

    def test_the_links_every_platform_is_asked_about_run_every_platform(self):
        self.write('Vendor/libXray/share/testdata/import_question_cases.json')
        self.assertEqual(
            self.selection()[0],
            sorted(['android', 'flutter', 'go', 'rust', 'windows'] + LINT)
            if DESKTOP else ['android', 'flutter', 'go', 'ios', 'rust', 'swift'],
        )

    def test_the_policy_lists_built_into_the_domain_run_the_tests_that_load_it_too(self):
        self.write('Vendor/libXray/share/provider_policy_lists.json')
        self.assertEqual(
            self.selection()[0],
            sorted(['android', 'flutter', 'go', 'rust', 'windows'] + LINT) if DESKTOP else ['android', 'flutter', 'go', 'ios', 'rust', 'swift'],
        )

    def test_cmakelists_packaged_notices_and_native_tests_are_unmapped_not_quiet(self):
        for path in ('windows/CMakeLists.txt', 'linux/runner/CMakeLists.txt',
                     'test/linux_desktop_host_test.cc',
                     'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES'):
            with self.subTest(path=path):
                self.write(path)
                selected, notes = self.selection()
                self.assertEqual(selected, [], path)
                self.assertIn(path, notes)
                (self.root / path).unlink()

    def test_all_dart_files_under_test_select_flutter(self):
        for path in ('test/windows_vpn_features.dart', 'test/linux_desktop_acceptance.dart',
                     'test/support/fake_tunnel_control.dart'):
            with self.subTest(path=path):
                self.write(path)
                selected, notes = self.selection()
                self.assertEqual(selected, ['flutter'], path)
                self.assertEqual(notes, '', path)
                (self.root / path).unlink()

    def test_shared_server_list_and_traffic_fixture_selects_flutter_swift_and_ios(self):
        self.write('test/fixtures/server_list_and_traffic.json', '{}\n')
        selected, notes = self.selection()
        self.assertEqual(selected, ['android', 'flutter', 'ios', 'swift'] if MAC else ['android', 'flutter'])
        self.assertEqual(notes, '')

    def test_apple_localization_edits_select_flutter_l10n_checks(self):
        self.write('ios/Elarni/Elarni/Localizable.xcstrings')
        selected, _ = self.selection()
        self.assertEqual(selected, ['flutter', 'ios'] if MAC else ['flutter'])
        (self.root / 'ios/Elarni/Elarni/Localizable.xcstrings').unlink()
        self.write('macos/Runner/ru.lproj/MainMenu.strings')
        selected, _ = self.selection()
        self.assertEqual(selected, ['flutter', 'ios', 'swift'] if MAC else ['flutter'])

    def test_localization_sources_select_flutter(self):
        # lib/l10n/app_localizations*.dart are generated from these and not tracked, so a change shows only here.
        for path in ('lib/l10n/app_en.arb', 'l10n.yaml'):
            self.write(path)
            self.assertEqual(self.selection(), (['flutter', 'windows'] if DESKTOP else ['flutter'], ''), path)
            (self.root / path).unlink()

    def test_flows_that_keep_a_checkout_generate_the_localizations_of_an_added_file(self):
        # Flutter's cached generation in pub get and build looks only at the .arb files of its last run.
        for path in ('.github/workflows/checks.yml', 'scripts/check-tests', 'scripts/check-windows', 'scripts/check-mac',
                     'scripts/check-linux-container'):
            text = (Path(__file__).parents[1] / path).read_text(encoding='utf-8')
            commands = re.findall(r"pub get\b(?! skips)|'pub', 'get'|gen-l10n", text)
            self.assertEqual(commands[1::2], ['gen-l10n'] * (len(commands) // 2), path)
            self.assertEqual(len(commands) % 2, 0, path)

    def test_domain_fixture_edits_select_flutter_in_addition_to_native_checks(self):
        self.write('native/elarni-domain/tests/fixtures/managed_refresh_schedule.json')
        selected, notes = self.selection()
        self.assertEqual(
            selected,
            sorted(['android', 'flutter', 'rust', 'windows'] + LINT)
            if DESKTOP else ['android', 'flutter', 'ios', 'rust', 'swift'],
        )
        self.assertEqual(notes, '')

    def test_catalog_mutations_fixture_selects_all_consuming_host_checks(self):
        self.write('native/elarni-domain/tests/fixtures/catalog_mutations.json')
        selected, notes = self.selection()
        self.assertEqual(
            selected,
            sorted(['android', 'flutter', 'rust', 'windows'] + LINT)
            if DESKTOP else ['android', 'flutter', 'ios', 'rust', 'swift'],
        )
        self.assertEqual(notes, '')

    @unittest.skipIf(os.name == 'nt', 'POSIX process-group SIGTERM cleanup test')
    def test_sigterm_terminates_running_child_process_groups(self):
        # Child spawns a grandchild process in the same process group and records its PID.
        (self.root / 'scripts/check-tests').write_text(
            '#!/bin/sh\n'
            'sleep 60 &\n'
            'echo $! > grandchild.pid\n'
            'touch child.ready\n'
            'wait\n'
        )
        (self.root / 'scripts/check-windows').write_text('raise SystemExit(0)\n')
        self.git('add', '-A')
        self.git('commit', '-qm', 'fake slow check')
        self.write('lib/app.dart', 'changed\n')
        proc = subprocess.Popen([sys.executable, str(self.root / 'scripts/check-changed')],
                                cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        grandchild_pid = None
        try:
            deadline = time.monotonic() + 10
            while not (self.root / 'child.ready').exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue((self.root / 'child.ready').exists(), 'child did not start')
            grandchild_pid = int((self.root / 'grandchild.pid').read_text().strip())
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=15)
            self.assertNotEqual(proc.returncode, 0)
            # Grandchild in the child's process group must also be terminated.
            dead_by = time.monotonic() + 5
            alive = True
            while time.monotonic() < dead_by:
                try:
                    os.kill(grandchild_pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                time.sleep(0.05)
            self.assertFalse(alive, f'grandchild pid {grandchild_pid} survived SIGTERM')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
            if grandchild_pid is not None:
                try:
                    os.kill(grandchild_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_an_iphone_source_builds_the_iphone_app_and_not_the_mac_suites(self):
        # The macOS suites compile nothing under ios/, so they cannot stand for a check of it.
        self.write('ios/Elarni/Elarni/IOSAppModel.swift')
        selected, notes = self.selection()
        self.assertEqual(selected, ['ios'] if MAC else [])
        self.assertEqual('ios/Elarni/Elarni/IOSAppModel.swift' in notes, not MAC)

    def test_a_mac_source_runs_the_mac_suites_and_builds_the_iphone_app_that_links_it(self):
        self.write('macos/Runner/SubscriptionStore.swift')
        selected, notes = self.selection()
        self.assertEqual(selected, ['ios', 'swift'] if MAC else [])
        self.assertEqual('macos/Runner/SubscriptionStore.swift' in notes, not MAC)

    def test_failure_output_prints_on_a_legacy_console_code_page(self):
        # Flutter frames failures with box-drawing characters, which cp1251 cannot encode.
        (self.root / 'scripts/check-tests').write_bytes(b"#!/bin/sh\nprintf '\\342\\225\\220 failure\\n'\nexit 1\n")
        (self.root / 'scripts/check-windows').write_bytes(b'raise SystemExit(0)\n')
        self.git('add', '-A')
        self.git('commit', '-qm', 'fake checks')
        self.write('lib/app.dart', 'changed\n')
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed')], cwd=self.root,
                                capture_output=True, timeout=60, env=dict(os.environ, PYTHONIOENCODING='cp1251'))
        self.assertNotIn(b'Traceback', result.stderr)
        self.assertIn(b'failure', result.stdout)
        self.assertIn(b'FAILED: flutter', result.stdout)
        self.assertEqual(result.returncode, 1)

    def test_all_selects_every_ci_check_for_this_os_without_changes(self):
        expected = {'darwin': ['flutter', 'go', 'ios', 'rust', 'scripts', 'swift'],
                    'linux': ['flutter', 'go', 'lint', 'race', 'rust', 'scripts', 'windows']}
        self.assertEqual(self.selection('--all')[0], expected.get(sys.platform, ['flutter', 'go', 'rust', 'scripts', 'windows']))

    def test_unmapped_platform_code_is_reported_not_ignored(self):
        self.write('android/app/Main.kt')
        self.assertEqual(self.selection()[0], [])
        self.assertIn('android/app/Main.kt', self.selection()[1])
        # Nothing ran, so a real run must not report a pass.
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed')], cwd=self.root,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('UNCHECKED', result.stdout)

    def test_a_workflow_runs_the_script_tests_that_read_it_and_is_still_reported(self):
        self.write('.github/workflows/checks.yml')
        selected, notes = self.selection()
        self.assertEqual(selected, ['scripts'])
        self.assertIn('.github/workflows/checks.yml', notes)

    def test_only_runs_the_named_checks_whatever_changed(self):
        self.write('lib/app.dart', 'changed\n')
        self.assertEqual(self.selection('--only', 'scripts,go'), (['go', 'scripts'], ''))
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed'), '--only', 'go,release'], cwd=self.root,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertIn('no such check: release', result.stderr)

    def test_a_check_that_passed_on_its_retry_prints_its_flaky_line(self):
        (self.root / 'scripts/check-tests').write_text("#!/bin/sh\necho 'FLAKY splithttp: failed, then passed when rerun'\n")
        (self.root / 'scripts/check-windows').write_text('raise SystemExit(0)\n')
        self.git('add', '-A')
        self.git('commit', '-qm', 'fake checks')
        self.write('lib/app.dart', 'changed\n')
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed')], cwd=self.root,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('FLAKY splithttp', result.stdout)

    # The checks --all runs here that the desktop flow does not fit beside under a memory cap.
    HEAVY = {'flutter', 'rust'} | ({'race', 'lint'} if sys.platform.startswith('linux') else set())

    def checks_ended_when_the_desktop_flow_started(self, cap, last=None):
        """Runs --all with stand-in checks; returns the heavy checks that ran and those that had ended when the flow began."""
        # Without `last` each heavy stand-in waits for the desktop flow to start beside it, however long that takes under
        # load (the run's timeout bounds a flow that never starts). With it, the others end at once and `last` waits a
        # moment for the flow, so that a flow started before `last` has ended is seen. The flow notes what had ended
        # before it says it has started.
        if last is None:
            wait = 'while [ ! -e windows-started ] && [ -e heavy.start ]; do sleep 0.1; done'
        else:
            wait = f'[ "$1" != {last} ] || {{ n=0; while [ $n -lt 15 ] && [ ! -e windows-started ]; do n=$((n+1)); sleep 0.1; done; }}'
        (self.root / 'scripts/check-tests').write_text(
            '#!/bin/sh\ncase "$1" in flutter|race|rust|lint) ;; *) exit 0 ;; esac\n'
            f'touch heavy.start "$1.start"\n{wait}\ntouch "$1.end"\n')
        (self.root / 'scripts/check-windows').write_text(
            "from pathlib import Path\n"
            "Path('windows.saw').write_text(' '.join(sorted(path.stem for path in Path('.').glob('*.end'))))\n"
            "Path('windows-started').touch()\n")
        (self.root / 'scripts/check_report.py').write_text('raise SystemExit(0)\n')
        for marker in [*self.root.glob('*.start'), *self.root.glob('*.end'), self.root / 'windows-started', self.root / 'windows.saw']:
            marker.unlink(missing_ok=True)
        (self.root / 'memory.max').write_text(cap + '\n')
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed'), '--all'], cwd=self.root,
                                capture_output=True, text=True, timeout=60,
                                env=dict(os.environ, ELARNI_MEMORY_MAX_FILE=str(self.root / 'memory.max')))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        ran = {path.stem for path in self.root.glob('*.start')} - {'heavy'}
        return ran, set((self.root / 'windows.saw').read_text().split())

    @unittest.skipUnless(DESKTOP, 'the desktop flow is not a check on macOS')
    def test_under_a_memory_cap_the_desktop_flow_starts_after_the_checks_it_does_not_fit_beside(self):
        # With the Flutter tests and the Go race tests it filled the Linux container's 8 GB, and the kernel killed a race
        # test; the Rust tests and clippy can outlast both.
        for last in sorted(self.HEAVY):
            with self.subTest(last=last):
                self.assertEqual(self.checks_ended_when_the_desktop_flow_started(str(8 << 30), last), (self.HEAVY, self.HEAVY))

    @unittest.skipIf(sys.platform.startswith('linux'), 'Linux runs what fits side by side')
    def test_a_windows_or_macos_machine_with_little_memory_or_few_cpus_runs_one_check_at_a_time(self):
        # Each stand-in waits a second for another to run beside it.
        (self.root / 'scripts/check-tests').write_text(
            '#!/bin/sh\ntouch "$1.running"\nn=0\nwhile [ $n -lt 10 ] && [ ! -e overlapped ]; do\n'
            '  set -- "$1" *.running; [ $# -lt 3 ] || touch overlapped; n=$((n+1)); sleep 0.1\ndone\n'
            'rm "$1.running"\necho "$1" >> ran\n')
        for cap, overlapped in ((8 << 30, False), (17 << 30, MANY_CPUS)):
            with self.subTest(cap=cap):
                (self.root / 'memory.max').write_text(str(cap))
                result = subprocess.run([sys.executable, str(self.root / 'scripts/check-changed'), '--only', 'flutter,go,rust,scripts'],
                                        cwd=self.root, capture_output=True, text=True, timeout=60,
                                        env=dict(os.environ, ELARNI_MEMORY_MAX_FILE=str(self.root / 'memory.max')))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((self.root / 'overlapped').exists(), overlapped)
                self.assertEqual(sorted((self.root / 'ran').read_text().split()), ['flutter', 'go', 'rust', 'scripts'])
                (self.root / 'ran').unlink()

    @unittest.skipUnless(DESKTOP, 'the desktop flow is not a check on macOS')
    @unittest.skipUnless(MANY_CPUS, 'this machine runs one check at a time')
    def test_with_room_or_no_cap_the_desktop_flow_runs_beside_the_other_checks(self):
        for cap in (str(17 << 30), 'max'):
            with self.subTest(cap=cap):
                self.assertEqual(self.checks_ended_when_the_desktop_flow_started(cap), (self.HEAVY, set()))

    @unittest.skipIf(fcntl is None, 'Windows has no check slots')
    def test_one_slot_covers_every_check_of_a_run_and_a_held_slot_makes_it_wait(self):
        # With one slot the checks of one run still run side by side, where the machine has room: they use the run's slot.
        beside = 1 if CHECKS.one_at_a_time(CHECKS.memory_cap()) else 2
        (self.root / 'scripts/check-tests').write_text(
            '#!/bin/sh\necho "$ELARNI_CHECK_SLOT" > "$1.slot"\nn=0\n'
            f'while [ $n -lt 50 ] && [ $(ls *.slot | wc -l) -lt {beside} ]; do n=$((n+1)); sleep 0.1; done\n'
            f'[ $(ls *.slot | wc -l) -ge {beside} ]\n')
        (self.root / 'scripts/check-ios').write_text('#!/bin/sh\necho "$ELARNI_CHECK_SLOT" > ios.slot\n')
        (self.root / 'scripts/check-windows').write_text('raise SystemExit(0)\n')
        # The Android JVM tests, which a domain change selects too.
        (self.root / 'scripts/check_report.py').write_text('raise SystemExit(0)\n')
        self.git('add', '-A')
        self.git('commit', '-qm', 'fake checks')
        self.write('lib/app.dart', 'changed\n')
        self.write('native/elarni-domain/src/lib.rs', 'changed\n')
        holder = open(self.slots / 'slot-0', 'a+')
        self.addCleanup(holder.close)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        holder.write('pid 1 in /elsewhere: check-changed\n')
        holder.flush()
        process = subprocess.Popen([sys.executable, str(self.root / 'scripts/check-changed')], cwd=self.root,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 3
            while process.poll() is None and time.monotonic() < deadline:
                time.sleep(.05)
            self.assertIsNone(process.poll(), 'check-changed did not wait for the held slot')
            self.assertEqual(list(self.root.glob('*.slot')), [])
            holder.close()
            stdout, stderr = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 0, stdout + stderr)
            self.assertIn('Waiting for a check slot', stderr)
            self.assertEqual({path.read_text().strip() for path in self.root.glob('*.slot')}, {'0'})
            self.assertGreaterEqual(len(list(self.root.glob('*.slot'))), 2)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()


class CIChecks(unittest.TestCase):
    """--ci-checks: what a pull request's changed paths need of each job of the checks workflow."""
    # Everything a pull request can get: main adds the iPhone UI tests and the Flutter tests on macOS.
    ALL = {'linux': 'flutter go lint race rust scripts windows', 'linux-release': 'release',
           'windows': 'flutter go release rust scripts windows', 'macos': 'go rust scripts', 'macos-release': 'release',
           'apple': 'ios swift', 'server-cores': 'linux windows'}
    MAIN = {**ALL, 'macos': 'flutter go rust scripts', 'apple': 'ios ios-ui swift'}
    SCRIPTS = {'linux': 'scripts'}

    def checks(self, *paths, everything=False, script=SCRIPT):
        result = subprocess.run([sys.executable, str(script), '--ci-checks', *(['--all'] if everything else [])],
                                input=''.join(path + '\n' for path in paths), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return {job: ' '.join(checks) for job, checks in json.loads(result.stdout).items()}

    def test_it_runs_from_a_checkout_of_this_file_alone(self):
        # The workflow's first job checks out only scripts/check-changed and scripts/ci_plan.py to pick the others.
        with tempfile.TemporaryDirectory(prefix='elarni-sparse-') as directory:
            alone = Path(directory) / 'scripts/check-changed'
            alone.parent.mkdir()
            shutil.copy(SCRIPT, alone)
            self.assertEqual(self.checks('mise.toml', script=alone), self.ALL)

    def test_shared_code_runs_the_checks_that_can_see_it_on_every_system(self):
        releases = {'linux-release': 'release', 'macos-release': 'release'}
        core = {'server-cores': 'linux windows', 'macos': 'go', 'apple': 'ios swift'}
        for path, expected in (
                ('lib/app.dart', {'linux': 'flutter scripts windows', 'windows': 'flutter release windows', **releases}),
                ('Vendor/Xray-core/proxy/tuic/client.go',
                 {'linux': 'go lint race scripts windows', 'windows': 'go release windows', **core, **releases}),
                ('native/elarni-domain/src/lib.rs',
                 {'linux': 'flutter lint rust scripts windows', 'windows': 'flutter release rust windows', 'macos': 'rust', 'apple': 'ios swift', **releases}),
                ('native/shared/version_folder.h',
                 {'linux': 'lint rust scripts windows', 'windows': 'release rust windows', 'macos': 'rust', 'apple': 'ios swift', **releases}),
                # The first is compiled into the Rust library, which the Flutter tests load; the Go tests start the ShadowQUIC
                # client built with the others.
                *((path, {**core, **releases, 'linux': 'flutter go lint race rust scripts windows', 'windows': 'flutter go release rust windows',
                          'macos': 'go rust'})
                  for path in ('Vendor/libXray/share/provider_policy_lists.json', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml')),
                # The release jobs build and run the native tests that read it.
                ('native/elarni-domain/tests/fixtures/version_folder_cases.json',
                 {'linux': 'lint rust scripts windows', 'linux-release': 'release', 'windows': 'release rust windows', 'macos': 'rust', 'apple': 'ios swift'}),
                # A test is in no app: no release builds.
                ('test/app_test.dart', {'linux': 'flutter scripts', 'windows': 'flutter'}),
                ('Vendor/libXray/share/links_test.go', {'linux': 'go lint race scripts windows', 'windows': 'go windows', **core}),
                # The Android JVM tests, which read this one, are in the Linux release job.
                ('test/fixtures/server_list_and_traffic.json',
                 {'linux': 'flutter scripts', 'linux-release': 'release', 'windows': 'flutter', 'apple': 'ios swift'}),
                ('design/palette.json', self.SCRIPTS), ('third_party/modifications.json', self.SCRIPTS)):
            with self.subTest(path=path):
                self.assertEqual(self.checks(path), expected)

    def test_a_file_no_rule_knows_or_that_every_part_uses_runs_everything(self):
        for path in ('.github/workflows/checks.yml', '.github/dependabot.yml', 'include/elarni_ffi.h', 'mise.toml', 'assets/logo.png',
                     '.gitattributes', 'test/linux_desktop_host_test.cc', 'scripts/check-changed', 'scripts/check-tests', 'scripts/release_support.py',
                     # The workflow passes "many" when GitHub lists more files than it returns, and an empty line for no files.
                     'many', ''):
            with self.subTest(path=path):
                self.assertEqual(self.checks(path), self.ALL)

    def test_a_platform_change_runs_its_own_jobs_and_the_linux_tests_that_read_every_folder(self):
        shared = {'linux': 'flutter scripts'}
        for path, expected in (
                ('android/app/src/main/java/com/elarni/Platform.kt', {'linux-release': 'release'}),
                ('ios/Elarni/Elarni/Localizable.xcstrings', {'macos': 'scripts', 'apple': 'ios'}),
                ('macos/Runner/AppDelegate.swift', {'macos': 'scripts', 'macos-release': 'release', 'apple': 'ios swift'}),
                ('windows/runner/main.cpp', {'windows': 'flutter release scripts', 'linux-release': 'release'}),
                ('linux/runner/my_application.cc', {'linux-release': 'release'})):
            with self.subTest(path=path):
                self.assertEqual(self.checks(path), {**shared, **expected})

    def test_packaged_notices_and_documents_run_the_builds_that_carry_them(self):
        for path in ('windows/GOZXING_LICENSE.txt', 'windows/XERRORS_LICENSE.txt'):
            self.assertEqual(self.checks(path), {**self.SCRIPTS, 'linux-release': 'release', 'windows': 'release', 'macos-release': 'release'}, path)
        for path in ('linux/README.md', 'linux/HEADLESS.md', 'docs/HEADLESS.md'):
            self.assertEqual(self.checks(path), {**self.SCRIPTS, 'linux-release': 'release'}, path)
        for path in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES'):
            self.assertEqual(self.checks(path), {**self.SCRIPTS, 'linux-release': 'release', 'windows': 'release',
                                                 'macos-release': 'release', 'apple': 'ios'}, path)

    def test_a_script_runs_the_part_that_uses_it(self):
        for path, expected in (
                ('scripts/check_changed_test.py', {'windows': 'scripts', 'macos': 'scripts'}),
                ('scripts/check-android', {'linux-release': 'release'}), ('scripts/check-live-tunnel', {'apple': 'swift'}),
                ('scripts/check-ios', {'apple': 'ios'}),
                *((f'scripts/{name}', {'apple': 'swift', 'macos-release': 'release'})
                  for name in ('native-build', 'build-libxray-macos.sh', 'build-rust-macos.sh')),
                ('scripts/check-server-cores', {'server-cores': 'linux windows'}),
                ('scripts/check-windows', {'linux': 'scripts windows', 'windows': 'windows'}), ('scripts/check-linux-vpn', {}),
                ('.github/workflows/release.yml', {})):
            with self.subTest(path=path):
                self.assertEqual(self.checks(path), {**self.SCRIPTS, **expected})

    def test_every_script_with_a_rule_of_its_own_exists(self):
        self.assertEqual([path for path in CHECKS.SCRIPT_CHECKS if not (SCRIPT.parents[1] / path).is_file()], [])

    def test_changes_add_up(self):
        self.assertEqual(self.checks('android/app/build.gradle.kts', 'ios/Elarni/Elarni/Info.plist', 'CHANGELOG.md'),
                         {'linux': 'flutter scripts', 'linux-release': 'release', 'macos': 'scripts', 'apple': 'ios'})
        self.assertEqual(self.checks('android/app/build.gradle.kts', 'mise.toml'), self.ALL)

    def test_documentation_runs_nothing(self):
        for everything in (False, True):
            self.assertEqual(self.checks('README.md', 'docs/TESTING.md', 'docs/images/main.png', everything=everything), {})

    def test_main_runs_everything_for_any_code(self):
        for path in ('android/app/build.gradle.kts', 'LICENSE', 'linux/README.md', 'scripts/check-linux-vpn'):
            self.assertEqual(self.checks(path, everything=True), self.MAIN, path)


if __name__ == '__main__':
    unittest.main()
