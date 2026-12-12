"""The apps draw only design/palette.json's colors, and the generated files match it."""
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader('palette', str(ROOT / 'scripts/palette'))
palette = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(palette)

# App sources; tests and test harnesses (ElarniTests, macos/Checks, android/app/src/test) may pin values.
SOURCES = {
    '.dart': ['lib'],
    '.swift': ['ios/Elarni/Elarni', 'ios/Elarni/ElarniWidgets', 'ios/Elarni/Shared', 'ios/Elarni/ElarniPacketTunnel',
               'macos/Runner', 'macos/ElarniPacketTunnel'],
    '.kt': ['android/app/src/main/java'],
}
SYSTEM = r'(?:red|orange|green|blue|gray|grey|yellow|pink|purple|teal|mint|indigo|cyan|brown|black|white|accentColor)'
LITERALS = {
    '.dart': re.compile(r'\bColor\(\s*0x|\bColor\.from(?:ARGB|RGBO)\b|\bColors\.(?!transparent\b)[a-z]'),
    '.swift': re.compile(r'Color\((?:red|white|hue|hex|displayP3|\.sRGB)\b|UIColor\((?:red|white|hue|displayP3)\b'
                         rf'|\b(?:Color|UIColor)\.{SYSTEM}\b|[(:,?]\s*\.{SYSTEM}\b|\b0x[0-9a-fA-F]{{6}}\b'),
    '.kt': re.compile(r'\bColor\(\s*0x|\bColor\.(?!Transparent\b|Unspecified\b|TRANSPARENT\b)[A-Z][A-Za-z]*\b'),
}


def generated():
    return {path.resolve() for path in palette.outputs()}


def literals(suffix, name, text):
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if LITERALS[suffix].search(line.split('//', 1)[0]):
            found.append(f'{name}:{number}: {line.strip()}')
    return found


def luminance(hex_color):
    def linear(channel):
        value = int(hex_color[channel:channel + 2], 16) / 255
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
    return 0.2126 * linear(0) + 0.7152 * linear(2) + 0.0722 * linear(4)


def contrast(a, b):
    first, second = sorted((luminance(a), luminance(b)), reverse=True)
    return (first + 0.05) / (second + 0.05)


class PaletteTest(unittest.TestCase):
    def setUp(self):
        self.palette = palette.load()
        self.colors = self.palette['colors']

    def test_generated_files_match_the_palette(self):
        stale = [str(path.relative_to(ROOT)) for path, text in palette.outputs().items()
                 if not path.is_file() or path.read_text(encoding='utf-8') != text]
        self.assertEqual(stale, [], 'run python3 scripts/palette')

    def test_app_code_draws_no_color_of_its_own(self):
        skip = generated()
        found = []
        for suffix, folders in SOURCES.items():
            for folder in folders:
                for path in sorted((ROOT / folder).rglob(f'*{suffix}')):
                    if path.resolve() in skip or not path.is_file():
                        continue
                    found += literals(suffix, path.relative_to(ROOT), path.read_text(encoding='utf-8'))
        self.assertEqual(found, [], 'add the color to design/palette.json and use its role')

    def test_each_language_pattern_catches_a_literal(self):
        samples = {
            '.dart': ['const Color(0xff24b83e)', 'Colors.black.withValues(alpha: .3)', 'Color.fromARGB(1, 2, 3, 4)'],
            '.swift': ['.foregroundStyle(.red)', 'Color.orange', 'AppPalette.adaptive(0xfde2e1, 0x4a2322)',
                       'x ? .green : .gray', '.tint(.accentColor)', 'context.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)'],
            '.kt': ['Color(0xFF24B83E)', 'contentColor = Color.White'],
        }
        allowed = {
            '.dart': ['selectedColors.fill', 'Colors.transparent', 'ElarniPalette.danger.of(brightness)'],
            '.swift': ['AppPalette.danger', 'Color.clear', '.foregroundStyle(.secondary)', '.tint(.primary)'],
            '.kt': ['Color.Transparent', 'Color.Unspecified', 'android.graphics.Color.TRANSPARENT', 'Palette.onAccent.current'],
        }
        for suffix in LITERALS:
            for line in samples[suffix]:
                self.assertTrue(literals(suffix, 'sample', line), f'{suffix}: {line}')
            for line in allowed[suffix]:
                self.assertFalse(literals(suffix, 'sample', line), f'{suffix}: {line}')

    def test_accents_read_on_every_background_they_meet(self):
        page, raised, tile = (self.colors[name] for name in ('page', 'raised', 'tile'))
        white = self.colors['onAccent']['light']
        for name, accent in self.palette['accents'].items():
            for background in (page['light'], raised['light'], tile['light']):
                self.assertGreaterEqual(contrast(accent['light'], background), 4.5, f'{name} on {background}')
            for fill in (accent['light'], accent['darkFill']):
                self.assertGreaterEqual(contrast(white, fill), 4.5, f'onAccent on {name} {fill}')
            for background in (page['dark'], raised['dark'], tile['dark'], self.colors['groupedBackground']['dark']):
                self.assertGreaterEqual(contrast(accent['darkTint'], background), 4.5, f'{name} tint on {background}')

    def test_status_text_reads_on_its_background_and_the_page(self):
        for role in ('good', 'warning', 'danger', 'info'):
            for mode in ('light', 'dark'):
                text = self.colors[role][mode]
                for background in (self.colors[f'{role}Background'][mode], self.colors['page'][mode]):
                    self.assertGreaterEqual(contrast(text, background), 4.5, f'{role} {mode} on {background}')

    def test_every_color_says_where_it_is_used(self):
        for name, color in self.colors.items():
            self.assertTrue(color.get('use', '').strip(), name)
        self.assertEqual(json.loads((ROOT / 'design/palette.json').read_text(encoding='utf-8'))['colors'], self.colors)


if __name__ == '__main__':
    unittest.main()
