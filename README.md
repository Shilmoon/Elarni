# elarni.app

This branch is the website at <https://elarni.app>, served by GitHub Pages as it is: plain
HTML and CSS, with no build step, no scripts and no requests to other sites. The app's source is on the
[`main`](https://github.com/Shilmoon/Elarni) branch.

- `index.html`: the one page. Download links point at the latest release, so a release needs
  no change here.
  Sizes are fixed: text and the page width (1286px) stay the same on a larger screen, which
  gets wider margins instead, as on most product sites. The green first screen fills the window.
- `assets/desktop.webp`, `assets/phone.webp`: the two captures on the page. The README
  screenshot on `main` (`docs/images/`) is composed from the same two, and
  `assets/elarni-desktop-android.webp` is a copy of it for search engines. Replace them together.
- `assets/og.png`: the 1200x630 link preview.
- `fonts/`: Onest and JetBrains Mono, served from here, each with its license (SIL Open Font
  License 1.1).
- `CNAME`: the custom domain. GitHub Pages drops the domain when this file is missing.
