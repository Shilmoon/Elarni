# elarni.app

This branch is the website at <https://elarni.app>, served by GitHub Pages with no build step.
Loading the page makes no requests to other sites. The app's source is on the
[`main`](https://github.com/Shilmoon/Elarni) branch.

- `index.html` and `site.css` contain the page and its responsive layout. The routing,
  Wi-Fi and recovery examples run in the page and do not change device settings.
- `privacy/index.html` is the privacy policy linked from the App Store listing, in English and
  Russian. The EN/RU button shows one language and remembers the choice in the browser;
  `#ru` opens the Russian text. Without JavaScript both languages show.
- `downloads.js` highlights the visitor's platform locally. Only a download click queries
  GitHub for the matching file in the latest release. No version numbers need updating here.
  Without JavaScript, or if the lookup fails, the links open the release page.
- `assets/desktop-dark.webp` and `assets/phone.webp` are the captures on the page.
  Keep the light capture in `assets/desktop.webp` as a source for the search preview
  in `assets/elarni-desktop-android.webp`.
- `assets/og.png`: the 1200x630 link preview.
- `fonts/`: Onest and JetBrains Mono, served from here, each with its license (SIL Open Font
  License 1.1).
- `CNAME`: the custom domain. GitHub Pages drops the domain when this file is missing.
