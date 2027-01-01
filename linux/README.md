# Elarni for Linux

Ubuntu 22.04 or newer, x86-64, X11 or Wayland. For servers without a desktop, see
[headless control and boot service](HEADLESS.md).

## Install

- **Debian package:** `sudo apt install ./elarni_*_amd64.deb`, then open Elarni
  from the application menu.
- **AppImage:** `chmod +x Elarni-*.AppImage` and run it. Needs `fuse3` and GTK 3; it
  carries its tray libraries, so other distributions such as Debian 13, Fedora, Arch and
  openSUSE Tumbleweed run it too.
- **Portable archive:** extract it and run `./elarni`. `./install-desktop` adds a
  menu entry and link handlers (`--remove` undoes it).

The AppImage and the portable archive need glibc 2.34 or newer (Ubuntu 22.04 has 2.35).
They use these packages; the AppImage does without `libayatana-appindicator3-1`, and
the GStreamer packages are needed only to scan QR codes with a camera:

```sh
sudo apt install libgtk-3-0 libayatana-appindicator3-1 libgstreamer1.0-0 \
  libgstreamer-plugins-base1.0-0 gstreamer1.0-plugins-base \
  gstreamer1.0-plugins-good libsecret-tools iproute2 nftables iputils-ping \
  pkexec xdg-utils desktop-file-utils
```

## Notes

- System VPN asks for administrator approval through polkit; local proxy mode
  doesn't. The AppImage and portable archive copy their VPN helper to
  `/opt/elarni-vpn-helper` on the first connection; remove it with
  `sudo rm -r /opt/elarni-vpn-helper` after deleting them.
- With systemd, **Connect without administrator approval** in Settings > Connection lets
  the listed accounts connect System-wide VPN without a password. Turning it on asks once
  and installs `elarni-vpn.socket` and `elarni-vpn@.service` in `/etc/systemd/system`:
  systemd then starts the VPN helper as root for each connection from a listed account.
  Turning it off for the last account removes both, as does removing the Debian package.
  After deleting an AppImage or portable archive with the setting on, remove them by hand:
  `sudo systemctl disable --now elarni-vpn.socket`, then
  `sudo rm /etc/systemd/system/elarni-vpn.socket /etc/systemd/system/elarni-vpn@.service`
  and `sudo systemctl daemon-reload`.
- **Block internet until connected** installs `elarni-boot-block.service` in the same folder. It is
  turned off in Settings, and removing the Debian package removes it. After deleting an AppImage or
  portable archive with it on, remove it by hand:
  `sudo systemctl disable --now elarni-boot-block.service`,
  `sudo rm /etc/systemd/system/elarni-boot-block.service` and
  `sudo nft delete table inet elarni_boot_block`.
- Profiles are encrypted with a key kept in the Secret Service keyring
  (gnome-keyring on GNOME). Minimal desktops need `gnome-keyring` and
  `policykit-1-gnome`.
- Data lives in `~/.local/share/Elarni`, settings in `~/.config/Elarni`. Removing
  the package keeps them.
- On GNOME, enable the AppIndicator extension to see the status icon.
- Closing the window keeps Elarni running in the tray, as on Windows, when the desktop shows
  tray icons; **Quit Elarni** in the tray menu or Ctrl+Q stops it and disconnects.
- If the VPN helper is killed, DNS stays redirected until Elarni's next start,
  Connect or **Repair VPN setup**.

## Build

```sh
flutter build linux --release
python3 scripts/package-linux
```

Packages are written to `.build/linux-release`.
