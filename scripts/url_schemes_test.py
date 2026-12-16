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


def parse_literal_list(body, item_pattern, label):
    if not re.fullmatch(rf'\s*(?:{item_pattern}(?:\s*,\s*{item_pattern})*\s*,?\s*)?', body):
        raise AssertionError(f'Unexpected token or separator in {label}')
    return re.findall(item_pattern, body)


def dart_schemes(text):
    match = re.search(
        r'final\s+scheme\s*=\s*Uri\.tryParse\(value\)\?\.scheme\.toLowerCase\(\);\s*'
        r'if\s*\(\s*!\s*\{([^}]*)\}\.contains\(scheme\)\s*\)',
        text, re.S)
    if not match:
        raise AssertionError('Could not locate scheme set in lib/desktop_proxy.dart')
    return parse_literal_list(match[1], r"'([^'\\]+)'", 'lib/desktop_proxy.dart')


def windows_schemes(text):
    match = re.search(r'kSchemes\[\]\s*=\s*\{([^}]*)\}\s*;', text, re.S)
    if not match:
        raise AssertionError('Could not locate kSchemes[] in windows/runner/flutter_window.cpp')
    return parse_literal_list(match[1], r'L"([^"\\]+)"', 'windows/runner/flutter_window.cpp')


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
    return parse_literal_list(match[1], r'"([^"\\]+)"', 'macos/Runner/AppDelegate.swift')


def check_windows_bounds(sender, receiver, max_bytes, max_queued):
    sender_match = re.search(
        rf'if\s*\(\s*argument\.size\(\)\s*>=\s*({INT_PRODUCT})\s*\|\|\s*'
        r'!SendMessageTimeoutW\(existing,\s*WM_COPYDATA,\s*0,\s*reinterpret_cast<LPARAM>\(&data\),\s*'
        r'SMTO_ABORTIFHUNG,\s*\d+,\s*&result\)\s*\|\|\s*!result\s*\)\s*\{[^}]*return\s+EXIT_FAILURE;',
        sender, re.S)
    if not sender_match or eval_int_product(sender_match[1]) != max_bytes:
        raise AssertionError('Windows sender WM_COPYDATA byte guard mismatch')
    block = re.search(r'case\s+WM_COPYDATA:\s*\{(.*?)\n    \}', receiver, re.S)
    if not block:
        raise AssertionError('Missing WM_COPYDATA handler')
    size_match = re.search(
        r'if\s*\(\s*!data\s*\|\|\s*data->dwData\s*!=\s*0x52564c31\s*\|\|\s*!data->lpData\s*\|\|\s*'
        rf'data->cbData\s*<\s*2\s*\|\|\s*data->cbData\s*>\s*({INT_PRODUCT})\s*\|\|\s*'
        r'pending_links_\.size\(\)\s*>=\s*(\d+)\s*\)\s*return\s+FALSE;',
        block[1], re.S)
    if not size_match or eval_int_product(size_match[1]) != max_bytes or int(size_match[2]) != max_queued:
        raise AssertionError('Windows receiver WM_COPYDATA bounds guard mismatch')
    if not re.search(
        r"const\s+auto\*\s+text\s*=\s*static_cast<const\s+char\*>\(data->lpData\);\s*"
        r"if\s*\(\s*text\[data->cbData\s*-\s*1\]\s*!=\s*'\\0'\s*\|\|\s*"
        r"memchr\(text,\s*'\\0',\s*data->cbData\s*-\s*1\)\s*\)\s*return\s+FALSE;\s*"
        r'pending_links_\.emplace_back\(text,\s*data->cbData\s*-\s*1\);',
        block[1], re.S):
        raise AssertionError('Windows receiver NUL terminator guard mismatch')


def check_linux_bounds(text, max_bytes, max_queued):
    fn = re.search(r'void\s+desktop_host_links\([^)]*\)\s*\{(.*?)\n\}', text, re.S)
    if not fn:
        raise AssertionError('Missing desktop_host_links')
    byte_match = re.search(
        rf'if\s*\(\s*length\s*==\s*0\s*\|\|\s*length\s*>\s*({INT_PRODUCT})\s*\|\|\s*'
        r'!g_utf8_validate\(\*item,\s*length,\s*nullptr\)\s*\)\s*continue;',
        fn[1], re.S)
    if not byte_match or eval_int_product(byte_match[1]) != max_bytes:
        raise AssertionError('Linux desktop_host_links byte/UTF-8 guard mismatch')
    queue_match = re.search(
        r'if\s*\(\s*host->links\.size\(\)\s*==\s*(\d+)\s*\)\s*host->links\.erase\(host->links\.begin\(\)\);',
        fn[1], re.S)
    if not queue_match or int(queue_match[1]) != max_queued:
        raise AssertionError('Linux desktop_host_links queue guard mismatch')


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
        check_windows_bounds(sender, read_text('windows/runner/flutter_window.cpp'), self.max_bytes, self.max_queued)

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
        check_linux_bounds(read_text('linux/runner/desktop_host.cc'), self.max_bytes, self.max_queued)

    def test_parsers_and_guard_checks_reject_mutations(self):
        with self.assertRaises(AssertionError):
            windows_schemes(read_text('windows/runner/flutter_window.cpp').replace('L"happ", L"incy"', 'L"happ" L"incy"'))
        for commented in ('/* "incy", */', '// "incy",\n'):
            with self.assertRaises(AssertionError):
                macos_delegate_schemes(read_text('macos/Runner/AppDelegate.swift').replace('"incy",', commented))
        with self.assertRaises(AssertionError):
            dart_schemes(read_text('lib/desktop_proxy.dart').replace("'elarni',", "'elarni', \"extra\","))

        sender, receiver = read_text('windows/runner/main.cpp'), read_text('windows/runner/flutter_window.cpp')
        for bad_s, bad_r in [
            (sender.replace('4 * 1024 * 1024', '4 * 1024 * 1024 + 1'), receiver),
            (sender, receiver.replace('data->cbData > 4 * 1024 * 1024', 'data->cbData > 4 * 1024 * 1024 + 1')),
            (sender, receiver.replace('pending_links_.size() >= 16', 'pending_links_.size() >= 16 + 1')),
            (sender, receiver.replace('data->cbData < 2', 'data->cbData < 2 || data->cbData % 2')),
            (sender, receiver.replace("!= '\\0' || memchr", "!= '\\0' && memchr")),
        ]:
            with self.assertRaises(AssertionError):
                check_windows_bounds(bad_s, bad_r, self.max_bytes, self.max_queued)

        linux = read_text('linux/runner/desktop_host.cc')
        for bad_l in [
            linux.replace('length > 4 * 1024 * 1024', 'length > 4 * 1024 * 1024 + 1'),
            linux.replace('host->links.size() == 16', 'host->links.size() == 16 + 1'),
            linux.replace('!g_utf8_validate', 'g_utf8_validate'),
        ]:
            with self.assertRaises(AssertionError):
                check_linux_bounds(bad_l, self.max_bytes, self.max_queued)


if __name__ == '__main__':
    unittest.main()
