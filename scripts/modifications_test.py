"""Validate third_party/modifications.json schema, uniqueness, vendor coverage, and on-disk existence."""
from fnmatch import fnmatchcase
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / 'third_party' / 'modifications.json'
VENDOR = ROOT / 'Vendor'
COMPONENT_ROOTS = {
    'Xray-core': 'Vendor/Xray-core/',
    'libXray': 'Vendor/libXray/',
    'tun2proxy': 'Vendor/tun2proxy/',
    'ipstack': 'Vendor/tun2proxy/ipstack/',
    'quic-go': 'Vendor/quic-go/',
    'sagernet-quic-go': 'Vendor/sagernet-quic-go/',
    'wireguard-go': 'Vendor/wireguard-go/',
    'shadowquic': 'Vendor/shadowquic/',
}


def expand_braces(text):
    group = re.search(r'\{([^{}]*)\}', text)
    if not group:
        return [text]
    return [path for option in group[1].split(',')
            for path in expand_braces(text[:group.start()] + option + text[group.end():])]


def documents(pattern, path):
    """Whether a backticked path of an ELARNI_PATCHES.md names path: a file, a glob or a folder ('dir/')."""
    if pattern == '*_test.go':
        return path.endswith('_test.go')
    if pattern.endswith('/'):
        return path.startswith(pattern)
    names, parts = pattern.split('/'), path.split('/')
    return pattern != '*' and len(names) == len(parts) and all(map(fnmatchcase, parts, names))


class ModificationsManifestTest(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(MANIFEST.read_text(encoding='utf-8'))

    def test_schema_and_component_metadata(self):
        self.assertEqual(self.data.get('schemaVersion'), 1)
        components = self.data.get('components')
        self.assertIsInstance(components, list)
        self.assertGreater(len(components), 0)
        names = []
        for component in components:
            self.assertIsInstance(component, dict)
            name = component.get('name')
            self.assertIsInstance(name, str)
            self.assertTrue(name.strip(), component)
            names.append(name)
            revision = component.get('upstreamRevision')
            self.assertIsInstance(revision, str)
            self.assertRegex(revision, r'^[0-9a-f]{12,40}$', name)
            files = component.get('files')
            self.assertIsInstance(files, list)
            self.assertGreater(len(files), 0, name)
            purpose = component.get('purpose')
            self.assertIsInstance(purpose, str)
            self.assertTrue(purpose.strip(), name)
        self.assertEqual(len(names), len(set(names)), 'duplicate component names')

    def test_all_vendor_trees_including_ipstack_are_declared(self):
        declared = {component['name'] for component in self.data['components']}
        vendor_dirs = {entry.name for entry in VENDOR.iterdir() if entry.is_dir() and not entry.name.startswith('.')}
        self.assertTrue(vendor_dirs <= declared, f'undeclared Vendor/ directories: {sorted(vendor_dirs - declared)}')
        self.assertIn('ipstack', declared, 'Vendor/tun2proxy/ipstack component must be declared')

    def test_files_are_unique_sorted_scoped_and_exist_on_disk(self):
        seen_globally = {}
        for component in self.data['components']:
            name = component['name']
            files = component['files']
            self.assertEqual(len(files), len(set(files)), f'{name}: duplicate file entries')
            self.assertEqual(files, sorted(files), f'{name}: files list is not sorted')
            prefix = COMPONENT_ROOTS.get(name, f'Vendor/{name}/')
            for path in files:
                self.assertIsInstance(path, str)
                self.assertTrue(path.startswith(prefix), f'{name}: {path} outside {prefix}')
                if name == 'tun2proxy':
                    self.assertFalse(path.startswith('Vendor/tun2proxy/ipstack/'),
                                     f'tun2proxy should not list ipstack file {path}')
                self.assertNotIn(path, seen_globally, f'{path} listed in both {seen_globally.get(path)} and {name}')
                seen_globally[path] = name
                self.assertTrue((ROOT / path).is_file(), f'{name}: missing on disk: {path}')

    def test_purpose_has_no_duplicate_clauses_or_merge_glitches(self):
        for component in self.data['components']:
            name = component['name']
            purpose = component['purpose']
            self.assertNotRegex(purpose, r';\s*,', f'{name}: broken "; ," joiner in purpose')
            clauses = [clause.strip().lower() for clause in purpose.split(';') if len(clause.strip()) >= 40]
            seen = set()
            for clause in clauses:
                self.assertNotIn(clause, seen, f'{name}: duplicated purpose clause: {clause[:80]}')
                seen.add(clause)

    def test_patches_documents_cover_the_manifest(self):
        for component in self.data['components']:
            name = component['name']
            root = COMPONENT_ROOTS[name]
            document = ROOT / root / 'ELARNI_PATCHES.md'
            self.assertTrue(document.is_file(), f'{name}: describe its changes in {root}ELARNI_PATCHES.md')
            if name not in ('Xray-core', 'libXray', 'tun2proxy'):
                continue
            patterns = [path for token in re.findall(r'`([^`\s]+)`', document.read_text(encoding='utf-8'))
                        for path in expand_braces(token)]
            files = [path.removeprefix(root) for path in component['files'] if path != f'{root}ELARNI_PATCHES.md']
            uncovered = [path for path in files if not any(documents(pattern, path) for pattern in patterns)]
            self.assertFalse(uncovered, f'{name}: say in {root}ELARNI_PATCHES.md what changed in these files and '
                                        f'why, with their paths in backticks: {uncovered}')

    def test_the_go_check_runs_the_tests_of_every_changed_package(self):
        # A package missing from the list has tests that no check runs, here or in CI.
        script = (ROOT / 'scripts' / 'check-tests').read_text(encoding='utf-8')
        section = script[script.index('\n  go)'):script.index('\n  rust)')]
        tested = set(re.findall(r' \./(Vendor/\S+)', re.sub(r'\n *go vet .*', '', section)))
        self.assertIn('Vendor/libXray/share', tested)
        changed = {path.rpartition('/')[0] for component in self.data['components'] for path in component['files']
                   if path.endswith('.go')}
        with_tests = {package for package in changed if any((ROOT / package).glob('*_test.go'))}
        self.assertFalse(sorted(with_tests - tested), 'add these packages to "go" in scripts/check-tests')


if __name__ == '__main__':
    unittest.main()
