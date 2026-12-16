"""Diagnostics allowlists stay generated from design/diagnostics_allowlists.json with no inline duplicates."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader('diagnostics_allowlists', str(ROOT / 'scripts/diagnostics-allowlists'))
generator = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(generator)


def _swift_enum_body(text, name):
    match = re.search(rf'enum\s+{re.escape(name)}\s*\{{', text)
    if not match:
        raise AssertionError(f'enum {name} not found')
    depth, index = 1, match.end()
    while index < len(text) and depth > 0:
        depth += (text[index] == '{') - (text[index] == '}')
        index += 1
    return text[match.start():index]


class DiagnosticsAllowlistsTest(unittest.TestCase):
    def test_generated_files_match_manifest(self):
        stale = [
            str(path.relative_to(ROOT))
            for path, text in generator.outputs().items()
            if not path.is_file() or path.read_text(encoding='utf-8') != text
        ]
        self.assertEqual(stale, [], 'run python3 scripts/diagnostics-allowlists')

    def test_generated_dart_is_pure_dart_without_imports(self):
        self.assertNotRegex(generator.DART.read_text(encoding='utf-8'), r'^\s*import\s+')

    def test_dart_and_swift_consumers_use_generated_allowlists_without_duplicates(self):
        dart_text = (ROOT / 'lib/connection_diagnostics.dart').read_text(encoding='utf-8')
        for sym in ('states', 'desktopIssueCodes', 'schemaVersion', 'maxRecentIssues', 'recoveryPolicies',
                    'commonRecoveryStatuses', 'providerNumericFields', 'providerBoolFields', 'commonProviderCounterFields'):
            self.assertIn(f'DiagnosticsAllowlists.{sym}', dart_text)
        dart_head = dart_text.split('String supportIssueCode(', 1)[0]
        for dup in ("'disconnected'", "'orderedFallback'", "'waitingForPath'", "'uptimeSeconds'",
                    "'metricsAvailable'", "'packetsIn'", "'permission_denied'", "'vpn_firewall_unavailable'"):
            self.assertNotIn(dup, dart_head)

        swift_body = _swift_enum_body(
            (ROOT / 'macos/Runner/ConnectionAutomation.swift').read_text(encoding='utf-8'),
            'ConnectionSupportSnapshot',
        )
        for sym in ('schemaVersion', 'maxRecentIssues', 'states', 'recoveryPolicies', 'appleRecoveryStatuses',
                    'commonIssueCodes', 'providerNumericFields', 'appleProviderBoolFields', 'appleProviderCounterFields'):
            self.assertIn(f'DiagnosticsAllowlists.{sym}', swift_body)
        for dup in ('"disconnected"', '"orderedFallback"', '"waitingForPath"', '"healthFailure"', '"uptimeSeconds"',
                    '"metricsAvailable"', '"bridgeLost"', '"packetsIn"', '"droppedTcpSessions"', '"permission_denied"'):
            self.assertNotIn(dup, swift_body)

    def test_apple_targets_and_check_scripts_include_generated_swift(self):
        symlink = ROOT / 'ios/Elarni/Elarni/Shared/DiagnosticsAllowlists.generated.swift'
        if symlink.is_symlink():
            self.assertEqual(symlink.resolve(), generator.SWIFT.resolve())
        elif os.name == 'nt':
            # Git on Windows without core.symlinks checks out symlinks as plain text target paths.
            self.assertTrue(symlink.is_file(), 'iOS Shared symlink placeholder missing')
            target = symlink.read_text(encoding='utf-8').strip()
            self.assertEqual(target, '../../../../macos/Runner/DiagnosticsAllowlists.generated.swift')
            self.assertEqual((symlink.parent / target).resolve(), generator.SWIFT.resolve())
        else:
            self.fail('iOS Shared symlink missing')
        for path in ('macos/Runner.xcodeproj/project.pbxproj', 'scripts/check-core', 'scripts/check-macos-control'):
            self.assertIn('DiagnosticsAllowlists.generated.swift', (ROOT / path).read_text(encoding='utf-8'), path)

    def test_validator_rejects_overlapping_or_malformed_entries(self):
        manifest = generator.load()
        with tempfile.TemporaryDirectory(prefix='elarni-allowlists-') as tmp:
            bad = Path(tmp) / 'bad.json'
            for mutated in (
                dict(manifest, desktopExtraIssueCodes=[*manifest['desktopExtraIssueCodes'], 'permission_denied']),
                dict(manifest, states=[*manifest['states'], 'Bad-State']),
                dict(manifest, recoveryPolicies=['fixed', 'fixed']),
            ):
                bad.write_text(json.dumps(mutated), encoding='utf-8')
                with self.assertRaises(SystemExit):
                    generator.load(bad)


if __name__ == '__main__':
    unittest.main()
