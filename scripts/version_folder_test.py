"""Compile and run a standalone C++14 check of native/shared/version_folder.h against the shared fixture."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / 'native/shared/version_folder.h'
FIXTURE_JSON_HEADER = ROOT / 'native/shared/version_folder_fixture_json.h'
FIXTURE = ROOT / 'native/elarni-domain/tests/fixtures/version_folder_cases.json'


def cpp_narrow_literal(text):
    """UTF-8 escaped C++ string literal with explicit length (3-digit octal avoids greedy \\x)."""
    data = text.encode('utf-8')
    parts = []
    for b in data:
        if b == ord('\\'):
            parts.append('\\\\')
        elif b == ord('"'):
            parts.append('\\"')
        elif 32 <= b <= 126:
            parts.append(chr(b))
        else:
            parts.append(f'\\{b:03o}')
    return f'std::string("{"".join(parts)}", {len(data)})'


def cpp_wide_literal(text):
    """BMP-safe wide C++ string literal portable across 16- and 32-bit wchar_t."""
    parts = []
    for ch in text:
        code = ord(ch)
        if ch == '\\':
            parts.append('\\\\')
        elif ch == '"':
            parts.append('\\"')
        elif 32 <= code <= 126:
            parts.append(ch)
        elif code < 0x100:
            parts.append(f'\\{code:03o}')
        elif code <= 0xFFFF:
            parts.append(f'\\u{code:04x}')
        else:
            raise ValueError(f'non-BMP codepoint U+{code:X} in fixture')
    return f'std::wstring(L"{"".join(parts)}", {len(text)})'


def build_harness_source(fixture):
    lines = [
        f'#include "{HEADER.as_posix()}"',
        f'#include "{FIXTURE_JSON_HEADER.as_posix()}"',
        '#include <cstdlib>',
        '#include <fstream>',
        '#include <iostream>',
        '#include <sstream>',
        '#include <string>',
        '#include <vector>',
        '',
        'namespace vf = elarni::version_folder;',
        '',
        'template <typename Char>',
        'void CheckCase(const char* name, const std::basic_string<Char>& path, vf::Options options,',
        '               bool has_entries, const std::vector<std::basic_string<Char>>& entries,',
        '               const std::basic_string<Char>& expected_root,',
        '               const std::basic_string<Char>& expected_folder) {',
        '  const auto actual_root = vf::CandidateRoot(path, options);',
        '  if (actual_root != expected_root) {',
        '    std::cerr << "FAIL CandidateRoot(" << name << ")\\n";',
        '    std::exit(1);',
        '  }',
        '  const auto actual_folder = vf::VersionFolderRule(',
        '      path, options, [&](const std::basic_string<Char>& root, auto&& on_entry) {',
        '        if (root != expected_root) {',
        '          std::cerr << "FAIL unexpected root lookup (" << name << ")\\n";',
        '          std::exit(1);',
        '        }',
        '        if (!has_entries) return false;',
        '        for (const auto& entry : entries) {',
        '          if (!on_entry(entry)) break;',
        '        }',
        '        return true;',
        '      });',
        '  if (actual_folder != expected_folder) {',
        '    std::cerr << "FAIL VersionFolderRule(" << name << ")\\n";',
        '    std::exit(1);',
        '  }',
        '}',
        '',
        'int main() {',
    ]
    for index, case in enumerate(fixture['versionNameCases']):
        expected = 'true' if case['expected'] else 'false'
        narrow = cpp_narrow_literal(case['name'])
        wide = cpp_wide_literal(case['name'])
        lines.append(
            f'  if (vf::IsVersionName({narrow}) != {expected} || vf::IsVersionName({wide}) != {expected}) {{'
            f' std::cerr << "FAIL versionNameCase {index}\\n"; return 1; }}'
        )

    options_for = {
        'windows': 'vf::WindowsOptions()',
        'linux': 'vf::LinuxOptions()',
        'macos': 'vf::MacOSOptions()',
    }
    for case in fixture['folderRuleCases']:
        platform = case['platform']
        status = case['directory']['status']
        has_entries = 'true' if status == 'entries' else 'false'
        entries = case['directory'].get('entries', [])
        expected_root = case['expectedCandidateRoot'] or ''
        # macOS App Sandbox permissionDenied exception lives in Rust FFI; pure C++ header returns empty on unlistable dirs.
        expected_folder = '' if (platform == 'macos' and status == 'permissionDenied') else (case['expectedFolder'] or '')
        narrow_entries = ', '.join(cpp_narrow_literal(e) for e in entries)
        wide_entries = ', '.join(cpp_wide_literal(e) for e in entries)
        case_name = json.dumps(case['name'])
        lines.append(
            f'  CheckCase<char>({case_name}, {cpp_narrow_literal(case["path"])}, {options_for[platform]}, '
            f'{has_entries}, std::vector<std::string>{{{narrow_entries}}}, '
            f'{cpp_narrow_literal(expected_root)}, {cpp_narrow_literal(expected_folder)});'
        )
        lines.append(
            f'  CheckCase<wchar_t>({case_name}, {cpp_wide_literal(case["path"])}, {options_for[platform]}, '
            f'{has_entries}, std::vector<std::wstring>{{{wide_entries}}}, '
            f'{cpp_wide_literal(expected_root)}, {cpp_wide_literal(expected_folder)});'
        )
    lines.append(
        f'  std::ifstream in({cpp_narrow_literal(FIXTURE.as_posix())});'
        ' std::ostringstream ss; ss << in.rdbuf(); std::string raw = ss.str();'
        ' std::size_t pos = 0; elarni::test_fixture::FixtureJson parsed;'
        ' if (!elarni::test_fixture::Parse(raw, pos, parsed) ||'
        '     parsed.kind != elarni::test_fixture::FixtureJson::Kind::kObject ||'
        '     parsed.fields.at("folderRuleCases").items.size() < 40) {'
        ' std::cerr << "FAIL shared FixtureJson parser\\n"; return 1; }'
    )
    lines.append('  return 0;')
    lines.append('}')
    return '\n'.join(lines) + '\n'


def find_compilers():
    if os.name == 'nt':
        for tool in ('clang++', 'g++', 'cl'):
            found = shutil.which(tool)
            if found:
                return [(tool, found)]
        return []
    found = []
    seen = set()
    for tool in ('clang++', 'g++', 'c++'):
        path = shutil.which(tool)
        if not path:
            continue
        resolved = str(Path(path).resolve())
        if resolved not in seen:
            seen.add(resolved)
            found.append((tool, path))
    return found


class VersionFolderHeaderTest(unittest.TestCase):
    def test_cpp14_header_matches_shared_fixture_for_char_and_wchar_t(self):
        fixture = json.loads(FIXTURE.read_text(encoding='utf-8'))
        self.assertGreaterEqual(len(fixture['versionNameCases']), 20)
        self.assertGreater(len(fixture['folderRuleCases']), 0)
        compilers = find_compilers()
        if not compilers and os.name == 'nt':
            self.skipTest('no C++ compiler on PATH on Windows (covered by cmake elarni_routing_checks)')
        self.assertTrue(compilers, 'expected a C++14 compiler (clang++, g++, or c++) on PATH')
        source = build_harness_source(fixture)
        with tempfile.TemporaryDirectory(prefix='elarni-version-folder-') as tmp:
            tmp_dir = Path(tmp)
            cpp_path = tmp_dir / 'version_folder_check.cc'
            cpp_path.write_text(source, encoding='utf-8')
            for index, (kind, compiler) in enumerate(compilers):
                binary = tmp_dir / f'version_folder_check_{index}{".exe" if os.name == "nt" else ""}'
                if kind == 'cl':
                    cmd = [compiler, '/nologo', '/std:c++14', '/W4', '/WX', '/EHsc', '/utf-8',
                           str(cpp_path), f'/Fe:{binary}']
                else:
                    cmd = [compiler, '-std=c++14', '-Wall', '-Wextra', '-Werror', '-Wpedantic',
                           str(cpp_path), '-o', str(binary)]
                with self.subTest(compiler=kind):
                    compiled = subprocess.run(cmd, cwd=tmp_dir, capture_output=True, text=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    ran = subprocess.run([str(binary)], cwd=tmp_dir, capture_output=True, text=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == '__main__':
    unittest.main()
