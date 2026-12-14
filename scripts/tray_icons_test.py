"""The tray icons scripts/export-brand-icons writes, and the macOS menu bar mark they share a drawing with."""
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
LOOKS = ('off', 'warning', 'failed')


def export_script():
    loader = importlib.machinery.SourceFileLoader('export_brand_icons', str(ROOT / 'scripts/export-brand-icons'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def png_size(data):
    if data[:8] != b'\x89PNG\r\n\x1a\n' or data[12:16] != b'IHDR':
        raise AssertionError('not a PNG')
    return struct.unpack('>II', data[16:24])


class TrayIconsTest(unittest.TestCase):
    def test_windows_tray_icons_hold_png_entries_and_are_resources(self):
        rc = (ROOT / 'windows/runner/Runner.rc').read_text()
        for look in LOOKS:
            data = (ROOT / f'windows/runner/resources/tray_{look}.ico').read_bytes()
            self.assertEqual(struct.unpack('<HH', data[:4]), (0, 1), look)
            sizes = set()
            for index in range(struct.unpack('<H', data[4:6])[0]):
                width, height, *_, length, offset = struct.unpack('<BBBBHHII', data[6 + 16 * index:22 + 16 * index])
                self.assertEqual(png_size(data[offset:offset + length]), (width or 256, height or 256), look)
                sizes.add(width or 256)
            self.assertLessEqual({16, 20, 24, 32, 48}, sizes, look)
            self.assertIn(f'"resources\\\\tray_{look}.ico"', rc)

    def test_linux_tray_icons_are_128_px_and_installed(self):
        cmake = (ROOT / 'linux/CMakeLists.txt').read_text()
        for look in LOOKS:
            self.assertEqual(png_size((ROOT / f'linux/elarni-tray-{look}.png').read_bytes()), (128, 128), look)
            self.assertIn(f'"${{CMAKE_CURRENT_SOURCE_DIR}}/elarni-tray-{look}.png"', cmake)

    def test_tile_colors_are_the_palette_colors_they_are_named_after(self):
        palette = ROOT / 'design/palette.json'
        if not palette.is_file():
            self.skipTest('design/palette.json is not on this branch')
        values = json.loads(palette.read_text())
        for look, (key, color) in export_script().TRAY_TILES.items():
            value = values
            for part in key.split('.'):
                value = value[part]
            self.assertEqual(value.upper(), color.upper(), f'{look}: {key}')

    @unittest.skipUnless(sys.platform == 'darwin', 'AppKit draws the menu bar mark')
    def test_menu_bar_mark_fills_its_image_in_every_look(self):
        # The defect this pins: the whole square master shrunk to 18 pt left the ink 12.8 x 7.4 pt.
        with tempfile.TemporaryDirectory() as directory:
            tool = export_script().build_tray_tool(Path(directory))
            result = subprocess.run([str(tool), 'check'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
