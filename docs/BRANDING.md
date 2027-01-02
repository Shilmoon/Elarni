# Elarni brand

Write the product name **Elarni**. Use `elarni` for commands, packages, executables, link schemes (`elarni://`) and
paths, and `com.elarni.*` for platform identifiers.

## Mark

One rounded arch around a small oval: an antenna wave over a signal source. Keep the open space between the two forms,
the supplied proportions and at least one dot-width of clear space. No rings, shields, padlocks, glow, motion,
stretching, rotation or outline.

| Color | Value | Use |
|---|---|---|
| Evergreen | `#284D42` | App icon tile, mark, default light-theme action |
| Sage | `#8FA79B` | Supporting mark color; never body text on white |
| Warm white | `#F5F6F1` | Reversed mark and brand presentation background |

Use the icon without lettering in the Dock, taskbar, tray and app toolbar. The macOS menu bar uses a template mark, so
the system controls its color.

Only the menu bar and tray icons show the connection, and only like this: the arch dims when off, pulses while
connecting, and a "!" takes the dot's place when traffic stalls or the connection fails. On Windows and Linux the tile
takes a palette color for these states (`secondary`, `warning`, `danger`); connected is the app icon.

## Interface

- Every color comes from `design/palette.json`. `python3 scripts/palette` writes it into the desktop, iPhone and Android
  code, and `scripts/palette_test.py` fails on a color written anywhere else.
- Native system typography, neutral surfaces. Evergreen is the default accent; dark-theme actions use an accessible
  lightening of it.

## Assets

- Masters: `assets/branding/elarni-app-icon.png` and `assets/branding/elarni-mark.png` (transparent).
  `scripts/export-brand-icons` regenerates the platform icons from them; `macos/Runner/MenuBarMark.swift` draws the menu
  bar mark in code.
- Android's `drawable-nodpi/elarni_mark.png` is the master's mark as an alpha mask for themed icons: regenerate it when
  the master changes.
- `docs/images/elarni-desktop-android.webp`, the README screenshot, shows example profiles only: made-up server names,
  **no real address, provider or account**. Keep it that way. The website <https://elarni.app> (branch `gh-pages`) has a
  copy and the two captures it is made from: replace them together.
