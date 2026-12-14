# Elarni brand

Write the product name **Elarni**. Use `elarni` for commands, package names,
executable filenames, link schemes (`elarni://`) and paths, and `com.elarni.*`
for platform identifiers.

## Identity

The symbol is one rounded arch around a small oval: an antenna wave over a
signal source. Keep the open space between the two forms. Do not add rings,
shields, padlocks, glow or motion to the logo.

| Color | Value | Use |
|---|---|---|
| Evergreen | `#284D42` | App icon tile, mark, default light-theme action |
| Sage | `#8FA79B` | Supporting mark color; never body text on white |
| Warm white | `#F5F6F1` | Reversed mark and brand presentation background |

The apps' interface colors (surfaces, text, status colors, accents) live in
`design/palette.json`; `python3 scripts/palette` writes them into the desktop,
iPhone and Android code, and `scripts/palette_test.py` fails on a color written
anywhere else.

The interface uses native system typography and neutral surfaces. New
preferences default to evergreen; blue, teal, purple and orange remain
selectable accents. Dark-theme actions use an accessible lightening of the
selected accent.

Use the icon without lettering in the Dock, taskbar, tray and app toolbar. The
macOS menu bar uses a template mark so the system controls its foreground color.
Keep at least one dot-width of clear space around the standalone mark. Preserve
the supplied proportions; do not stretch, rotate or outline it.

The menu bar and tray icons alone show the connection, and only in these ways:
the arch dims when off, pulses while connecting, and a "!" takes the dot's place
when traffic stalls or the connection fails. On Windows and Linux the tile takes
a palette color for these states (`secondary`, `warning`, `danger`); connected is
the app icon. The macOS menu bar mark is the ink box edge to edge, 18 pt wide
(`macos/Runner/MenuBarMark.swift`). Every other use follows the rules above.

## Assets

- `assets/branding/elarni-app-icon.png`: production icon master.
- `assets/branding/elarni-mark.png`: transparent standalone mark.
- `macos/Runner/Assets.xcassets/`: app icon sizes. `macos/Runner/MenuBarMark.swift`
  draws the menu bar mark.
- `windows/runner/resources/app_icon.ico`: multiresolution Windows icon; `tray_off.ico`,
  `tray_warning.ico` and `tray_failed.ico` beside it are the tray's other looks.
- `linux/elarni.png`: Linux desktop icon; `elarni-tray-off.png`, `-warning.png` and
  `-failed.png` beside it are the tray's other looks.
- `ios/Elarni/Elarni/Assets.xcassets/`: iPhone app and toolbar icons.
- `android/app/src/main/res/drawable-nodpi/elarni_icon.png`: Android icon, inset into
  the adaptive icon's visible area so it matches the iPhone. `elarni_mark.png` there is
  the master's mark as an alpha mask for Android themed icons; regenerate it when the
  master changes.

- `docs/images/elarni-desktop-android.webp`: the README screenshot, the macOS window and an
  Android phone on an evergreen background. It shows example profiles only: made-up server
  names, no real address, provider or account. Keep it that way when it is retaken. The website
  <https://elarni.app> (the `gh-pages` branch) carries a copy and the two captures it is composed
  from: replace them together.

`scripts/export-brand-icons` regenerates the platform icons from the masters.
