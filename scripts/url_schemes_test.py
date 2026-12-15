"""Every desktop URL scheme registration and link bound matches design/url_schemes.json."""
import json
from pathlib import Path
import plistlib
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / 'design/url_schemes.json'
INT_PRODUCT = r'\d+(?:\s*\*\s*\d+)*'


def eval_int_product(expr):
    result = 1
    for factor in expr.split('*'):
        result *= int(factor.strip())
    return result


def read_text(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


def dart_schemes(text):
    match = re.search(
        r'final\s+scheme\s*=\s*Uri\.tryParse\(value\)\?\.scheme\.toLowerCase\(\);\s*'
        r'if\s*\(\s*!\s*\{([^}]*)\}\.contains\(scheme\)\s*\)',
        text, re.S)
    if not match:
        raise AssertionError('Could not locate scheme set in lib/desktop_proxy.dart')
    return re.findall(r"'([^']+)'", match[1])


def windows_schemes(text):
    match = re.search(r'kSchemes\[\]\s*=\s*\{([^}]*)\}\s*;', text, re.S)
    if not match:
        raise AssertionError('Could not locate kSchemes[] in windows/runner/flutter_window.cpp')
    return re.findall(r'L"([^"]+)"', match[1])


def linux_desktop_schemes(text):
    lines = [line for line in text.splitlines() if line.startswith('MimeType=')]
    if len(lines) != 1 or not lines[0].endswith(';'):
        raise AssertionError(f'Invalid MimeType= line in .desktop: {lines}')
    entries = [entry for entry in lines[0].removeprefix('MimeType=').split(';') if entry]
    prefix = 'x-scheme-handler/'
    if any(not entry.startswith(prefix) for entry in entries):
        raise AssertionError(f'Non-scheme MimeType entries in .desktop: {entries}')
    return [entry.removeprefix(prefix) for entry in entries]


def macos_plist_schemes(raw_bytes):
    url_types = plistlib.loads(raw_bytes).get('CFBundleURLTypes') or []
    if len(url_types) != 1:
        raise AssertionError(f'Expected 1 CFBundleURLTypes entry, got {len(url_types)}')
    return list(url_types[0]['CFBundleURLSchemes'])


def macos_delegate_schemes(text):
    match = re.search(
        r'override\s+func\s+application\([^)]*open\s+urls:\s*\[URL\]\)\s*\{[^}]*?'
        r'where\s*\[([^\]]*)\]\.contains\(url\.scheme\?\.lowercased\(\)\s*\?\?\s*""\)',
        text, re.S)
    if not match:
        raise AssertionError('Could not locate URL scheme filter in macos/Runner/AppDelegate.swift')
    return re.findall(r'"([^"]+)"', match[1])


class UrlSchemesManifestTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
        self.schemes = self.manifest['schemes']
        self.max_bytes = self.manifest['maxLinkBytes']
        self.max_queued = self.manifest['maxQueuedLinks']

    def assert_bound(self, text, pattern, expected, label):
        match = re.search(pattern, text, re.S)
        self.assertIsNotNone(match, f'Missing {label}')
        self.assertEqual(eval_int_product(match[1]), expected, label)

    def test_manifest_is_canonical(self):
        self.assertEqual(len(self.schemes), 16)
        self.assertEqual(len(set(self.schemes)), len(self.schemes))
        for scheme in self.schemes:
            self.assertRegex(scheme, r'^[a-z][a-z0-9+.-]*$')
        self.assertEqual(self.max_bytes, 4 * 1024 * 1024)
        self.assertEqual(self.max_queued, 16)

    def test_all_five_desktop_sites_match_manifest_order(self):
        sites = {
            'lib/desktop_proxy.dart': dart_schemes(read_text('lib/desktop_proxy.dart')),
            'windows/runner/flutter_window.cpp': windows_schemes(read_text('windows/runner/flutter_window.cpp')),
            'linux/com.elarni.Elarni.desktop': linux_desktop_schemes(read_text('linux/com.elarni.Elarni.desktop')),
            'macos/Runner/Info.plist': macos_plist_schemes((ROOT / 'macos/Runner/Info.plist').read_bytes()),
            'macos/Runner/AppDelegate.swift': macos_delegate_schemes(read_text('macos/Runner/AppDelegate.swift')),
        }
        for site, found in sites.items():
            with self.subTest(site=site):
                self.assertEqual(found, self.schemes, f'{site} drifted from design/url_schemes.json')

    def test_dart_handle_links_enforces_manifest_bounds(self):
        fn = re.search(r'Future<void>\s+_handleLinks\([^)]*\)\s+async\s*\{(.*?)\n  \}',
                       read_text('lib/desktop_proxy.dart'), re.S)
        self.assertIsNotNone(fn)
        self.assert_bound(fn[1], r'values\.take\((\d+)\)', self.max_queued, 'Dart queue cap')
        self.assert_bound(
            fn[1],
            rf"utf8\.encode\(value\)\.length\s*>\s*({INT_PRODUCT})\s*\)\s*throw\s+desktopError\('import_too_large'\)",
            self.max_bytes, 'Dart UTF-8 byte cap')

    def test_windows_wm_copydata_bounds_and_nul_terminator_contract(self):
        # Windows argv converts UTF-16 to UTF-8 before WM_COPYDATA transport.
        self.assertIn('command_line_arguments.push_back(Utf8FromUtf16(argv[i]));',
                      read_text('windows/runner/utils.cpp'))
        sender = read_text('windows/runner/main.cpp')
        self.assertRegex(
            sender,
            r'COPYDATASTRUCT\s+data\{0x52564c31,\s*static_cast<DWORD>\(argument\.size\(\)\s*\+\s*1\),\s*'
            r'const_cast<char\*>\(argument\.c_str\(\)\)\};')
        self.assert_bound(sender, rf'argument\.size\(\)\s*>=\s*({INT_PRODUCT})',
                          self.max_bytes, 'Windows sender byte cap')

        block = re.search(r'case\s+WM_COPYDATA:\s*\{(.*?)\n    \}',
                          read_text('windows/runner/flutter_window.cpp'), re.S)
        self.assertIsNotNone(block)
        for token in ('data->dwData != 0x52564c31', '!data->lpData', 'data->cbData < 2',
                      'static_cast<const char*>(data->lpData)', "text[data->cbData - 1] != '\\0'",
                      "memchr(text, '\\0', data->cbData - 1)", 'pending_links_.emplace_back(text, data->cbData - 1);'):
            self.assertIn(token, block[1])
        self.assert_bound(block[1], rf'data->cbData\s*>\s*({INT_PRODUCT})',
                          self.max_bytes, 'Windows receiver byte cap')
        self.assert_bound(block[1], r'pending_links_\.size\(\)\s*>=\s*(\d+)',
                          self.max_queued, 'Windows receiver queue cap')

    def test_macos_deep_link_inbox_enforces_manifest_bounds(self):
        inbox = re.search(r'enum\s+RoutingDeepLinkInbox\s*\{(.*?)\n\}',
                          read_text('macos/Runner/AppDelegate.swift'), re.S)
        self.assertIsNotNone(inbox)
        self.assert_bound(inbox[1], rf'guard\s+value\.utf8\.count\s*<=\s*({INT_PRODUCT})\s+else',
                          self.max_bytes, 'macOS UTF-8 byte cap')
        self.assert_bound(inbox[1], r'guard\s+pending\.count\s*<\s*(\d+)\s+else',
                          self.max_queued, 'macOS queue cap')
        self.assertIn('pending.removeAll()', inbox[1])

    def test_linux_desktop_host_links_enforces_manifest_bounds(self):
        fn = re.search(r'void\s+desktop_host_links\([^)]*\)\s*\{(.*?)\n\}',
                       read_text('linux/runner/desktop_host.cc'), re.S)
        self.assertIsNotNone(fn)
        self.assert_bound(fn[1], rf'length\s*>\s*({INT_PRODUCT})', self.max_bytes, 'Linux UTF-8 byte cap')
        self.assertIn('g_utf8_validate(*item, length, nullptr)', fn[1])
        self.assert_bound(fn[1], r'host->links\.size\(\)\s*==\s*(\d+)', self.max_queued, 'Linux queue cap')


if __name__ == '__main__':
    unittest.main()
