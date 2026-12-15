// Android browsers also report Linux. Keep every choice visible on every device.
const agent = navigator.userAgent;
let preferred;
if (/Android/.test(agent)) preferred = 'apk';
else if (/Windows NT/.test(agent)) preferred = 'msi';
else if (/Linux (x86_64|amd64)/i.test(agent)) preferred = 'appimage';

for (const link of document.querySelectorAll('.actions [data-package]')) {
  if (preferred && link.dataset.package !== preferred) link.classList.add('secondary');
}

const packages = {
  msi: /-windows-x64(-UNSIGNED)?\.msi$/,
  zip: /-windows-x64(-UNSIGNED)?\.zip$/,
  appimage: /-x86_64\.AppImage$/,
  deb: /_amd64\.deb$/,
  tar: /-linux-x64\.tar\.gz$/,
  apk: /-android-arm64\.apk$/
};

async function findDownload(format) {
  const response = await fetch('https://api.github.com/repos/Shilmoon/elarni/releases/latest', {
    referrerPolicy: 'no-referrer',
    signal: AbortSignal.timeout(8000)
  });
  if (!response.ok) return;
  const release = await response.json();
  const file = release.assets.find(asset => packages[format].test(asset.name));
  if (!file) return;
  const url = 'https://github.com/Shilmoon/Elarni/releases/download/' +
    encodeURIComponent(release.tag_name) + '/' + encodeURIComponent(file.name);
  if (file.browser_download_url === url) return url;
}

for (const link of document.querySelectorAll('[data-package]')) {
  link.addEventListener('click', async event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (link.hasAttribute('aria-busy')) return;
    const label = link.querySelector('small');
    const original = label?.textContent;
    link.setAttribute('aria-busy', 'true');
    if (label) label.textContent = 'Finding…';
    // On a network error or timeout, fall back to the release page as without JavaScript.
    const url = await findDownload(link.dataset.package).catch(() => null);
    if (label) label.textContent = original;
    link.removeAttribute('aria-busy');
    location.assign(url || link.href);
  });
}
