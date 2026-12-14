<div align="center">
  <h1>vt-quarantine</h1>
  <p>Every download checked on VirusTotal before it reaches your Downloads folder</p>
  <a href="https://github.com/ArianARahimi/vt-quarantine/releases/latest/download/VirusTotal-Quarantine-macOS.zip"><img src="https://img.shields.io/badge/Download-macOS-1f6feb?logo=apple&logoColor=white&labelColor=333"></a>
  <a href="https://github.com/ArianARahimi/vt-quarantine/releases/latest/download/VirusTotal-Quarantine-Windows.msi"><img src="https://img.shields.io/badge/Download-Windows-1f6feb?logo=windows&logoColor=white&labelColor=333"></a>
  <a href="#linux"><img src="https://img.shields.io/badge/Download-Linux-1f6feb?logo=linux&logoColor=white&labelColor=333"></a>
  <br>
  <a href="https://github.com/ArianARahimi/vt-quarantine/releases/latest"><img src="https://img.shields.io/github/v/release/ArianARahimi/vt-quarantine?label=Release&color=555&labelColor=333"></a>
  <a href="https://github.com/ArianARahimi/vt-quarantine/releases"><img src="https://img.shields.io/github/downloads/ArianARahimi/vt-quarantine/total?label=Downloads&color=555&labelColor=333"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ArianARahimi/vt-quarantine?label=License&color=555&labelColor=333"></a>
</div>

## What it does

Your browser saves each download into a hidden quarantine folder. vt-quarantine
locks it, looks it up on [VirusTotal](https://www.virustotal.com), and moves it to
your Downloads folder if no antivirus engine flags it. Anything flagged waits for
you, with its report a click away.

<p align="center">
  <img src="docs/notifications.png" width="332"
       alt="Notifications: a flagged setup.exe (66/68 engines) and an encrypted archive, both with Show report / Delete buttons, and a clean file moved to Downloads automatically, with an Open folder button">
</p>

- **Free and open source** (MIT), for **Windows 10/11, macOS and Linux**
- **Runs in the background:** you only hear from it through desktop notifications
- **Sets up your browsers by itself:** Chrome, Firefox, Safari, Brave and more
- **Careful by default:** files stay locked until they're checked, and private
  files are never uploaded without asking

## Install

You need a free **VirusTotal API key**: [sign up](https://www.virustotal.com/gui/join-us),
then copy it from [your API key page](https://www.virustotal.com/gui/my-apikey).
vt-quarantine asks for it the first time.

### macOS

1. Click **Download macOS** above.
2. Open **VirusTotal Quarantine** in your Downloads. It moves itself to Applications.
3. The first time, macOS blocks it: click **Done**, then **System Settings →
   Privacy & Security → Open Anyway** (near the bottom) and enter your password.
4. Paste your API key.

### Windows

1. Click **Download Windows** above, and open the file.
2. If SmartScreen appears: **More info → Run anyway**.
3. Paste your API key.

### Linux

Download the package for your system and install it, then run
**`vt-quarantine --install`** as yourself (not with `sudo`) to enter your API key.

| System | Package | Install |
|---|---|---|
| Ubuntu, Debian | [`.deb`](https://github.com/ArianARahimi/vt-quarantine/releases/latest/download/vt-quarantine-linux.deb) | `sudo apt install ./vt-quarantine-linux.deb` |
| Fedora | [`.rpm`](https://github.com/ArianARahimi/vt-quarantine/releases/latest/download/vt-quarantine-linux.rpm) | `sudo dnf install ./vt-quarantine-linux.rpm` |
| Arch | [`.pkg.tar.zst`](https://github.com/ArianARahimi/vt-quarantine/releases/latest/download/vt-quarantine-linux.pkg.tar.zst) | `sudo pacman -U vt-quarantine-linux.pkg.tar.zst` |

Anything else: download this repository (**Code → Download ZIP**) and run `sh install.sh`.

### Check a download (optional)

Updates are checked against the release key automatically. A first download is
only as safe as GitHub, so you can check it yourself. Save the release key as
`release-key.pem`:

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA8BIDEFE1YGJv1BdRz+LkUZq+H19vcaNWkdFt+kjmraw=
-----END PUBLIC KEY-----
```

Download `SHA256SUMS` and `SHA256SUMS.sig` from the same release, then run
(OpenSSL 3 or newer; on Windows, Git Bash has it):

```
openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --ignore-missing -c SHA256SUMS
```

You want `Signature Verified Successfully` and `OK` for your file. The key's
fingerprint (raw Ed25519) is
`f0120310513560626fd41751cfe2e4519abe1f5f6f71a35691d16dfa48e6adac`, also on
[composersoftware.net](https://composersoftware.net/projects/vt-quarantine.html)
under **Check your download**, away from GitHub.

### Browser setup

vt-quarantine points your browsers at the quarantine folder by itself, and turns
off downloads opening on their own. Restart a browser that was open while it
installed. Details: [guide](docs/GUIDE.md#browser-setup).

## How it works

- **Clean** (no engine flags it): moved to Downloads, with a short note.
- **Flagged:** stays locked in quarantine. **Show report**, then **Delete** or
  **Mark as safe**.
- **New to VirusTotal** (first seen under a day ago, or just uploaded): held,
  even at 0 detections, since engines may not know it yet. **Mark as safe** lets it out.
- **Unknown to VirusTotal:** programs are uploaded for a scan; documents and
  archives ask first, since uploads can be seen by VirusTotal's paying users.
  Documents can be set to upload without asking.
- **Saved somewhere else** (Save As into Desktop, Music, ...): taken into
  quarantine at once, checked, and put back where you saved it.
- **Settings** are in the tray icon on Windows and Linux. On macOS, open the app again.
- **While you play fullscreen,** questions wait until you're done.

More: [flagged files, Mark as safe, updates, privacy, commands](docs/GUIDE.md).

## Uninstall

- **macOS:** drag **VirusTotal Quarantine** to the Trash, or open **Uninstall
  VirusTotal Quarantine** and click **Remove**.
- **Windows:** Settings → Apps → **VirusTotal Quarantine** → Uninstall, or open the installer (`.msi`) again and click **Uninstall**.
- **Linux:** `vt-quarantine --uninstall`, then remove the package
  (`sudo apt remove vt-quarantine`, `sudo dnf remove vt-quarantine` or `sudo pacman -R vt-quarantine`).

Your browsers get their download folder back, and your API key and settings are
deleted. Files left in quarantine are unlocked, never deleted.

## Known issues

<details>
<summary><b>Limitations</b>: what vt-quarantine can't do</summary>

- **A clean result isn't a guarantee.** New or targeted malware often has no
  detections yet. VirusTotal is one layer of protection, not a sandbox.
- **Updates can be held back, not faked.** Someone in control of the GitHub
  repository can't sign an update, but could keep showing an old release as
  the newest. Installed copies notice only after 6 months without a newer
  signed release (or at once if GitHub shows an older one), and say so once.
- **Downloads saved somewhere else are only caught in the watched folders**
  (the standard ones, folders you added and ones learned from Save As; top level
  only), and only after they're written: there's a moment before they're
  locked. On Linux the first save into a new folder isn't caught. Elsewhere, use
  `vt-quarantine --scan <file or folder>`. A folder that hasn't changed is
  looked through again only every 30 seconds, so a file rewritten in place
  there can take that long to be noticed.
- **On Linux, a download saved somewhere else is recognized by the browser's
  partial file being renamed** (Firefox-based browsers mark nothing on Linux),
  or for a Firefox-based browser's Save As, which writes the file in one go, by
  its download history. Private windows keep no history, so their Save As isn't
  caught, and neither is a download tool that writes straight to the final name.
  A download that finishes while thousands of files land in the same folder (an
  archive unpacked there) is also found only through the history.
- **A download saved over a file of the same name is caught when the browser
  replaces the file**, which is how it finishes downloads. One that rewrites the
  old file in place looks like an edit and isn't taken in; whether a Firefox-based
  Save As on Linux does that hasn't been tried. On Windows, a file saved
  again that keeps its old creation time is checked where it is, not taken in: an
  app saving a document through ReplaceFileW does that, and so does a download that
  deletes the old file and makes it again within 15 seconds (NTFS gives the name
  its creation time back). Such a download is looked up but isn't locked while it's
  checked. A program (.exe, .msi and the like) gets a notice for anything quarantine
  would hold: flagged, unknown to VirusTotal, new to it, encrypted or scanned by too
  few engines. Any other file, such as a document being edited, gets one only when
  it's flagged, so saving a downloaded document doesn't ask every time. Measured on Windows 11 with
  ReplaceFileW and with delete and create, not with Word or a browser doing it. On
  macOS and Linux the system's own way of saving in place (NSFileManager, GLib)
  drops the download mark, so it isn't taken.
  Shortcuts (.lnk, .url, .desktop, .webloc) saved
  outside quarantine are taken in like any download; whether dragging a link out of
  a browser marks the shortcut it makes as a download is untested.
- **Downloads in a subfolder of the quarantine folder** are taken up to the
  quarantine folder and checked, and Save As into the home folder is learned like
  any folder. Tested with files put there by hand, not with a real browser
  extension; Save As to a USB stick's top level hasn't been tried.
- **Long names are shortened to fit.** A download whose name, or name with "(1)"
  added, doesn't fit in the quarantine folder or where it goes back (255 bytes,
  and on Windows a whole path under 260 characters) gets the part before its
  extension cut short, and if that isn't enough, the extension too. A download that
  still can't be moved into quarantine (a full disk, a folder it can't write to) is
  checked where it is, unlocked, with a notice for anything quarantine would hold.
  Tested with real daemons on Windows 11,
  macOS 26, Ubuntu 26.04 and Fedora 44, with files put there by hand.
- **A finished download next to a "name.part" that never changes is checked.**
  A site can start two downloads, "setup.exe.part" and then "setup.exe"; the
  first no longer holds the second back unlocked. Tried with Firefox on Ubuntu
  26.04 and Fedora 44 (real downloads), and with files put there by hand on
  Windows 11 and macOS 26; Chromium-based browsers and Safari weren't tried.
- **Taking downloads in from other folders and the settings window are new.**
  The drift notice and quiet checks were clicked through in Windows 11 and macOS
  26 VMs with VirusTotal answers simulated; on Windows the drift notice goes to
  the notification centre after a few seconds, where its buttons still work.
- **The Linux tray icon needs a StatusNotifier host.** KDE Plasma has one; GNOME
  needs the AppIndicator extension, and without it there is no icon (the program
  works the same; change settings with the options in `vt-quarantine --help`). Tried on
  KDE Plasma, GNOME in Ubuntu 26.04 (extension on) and GNOME in Fedora 44 (extension
  off); other desktops and extension versions are untested.
- **The Linux API key dialog has only run in unit tests.** It uses kdialog or
  zenity, whichever is installed; neither has been seen on screen yet. Without
  either, `vt-quarantine --set-key` asks in the terminal.
- **Quit puts your browsers' download folders back, with limits.** An open
  Firefox-based browser switches when it restarts; an open Chromium-based browser
  can't be changed while it runs and keeps saving into the quarantine folder
  (unchecked, not locked) until vt-quarantine runs again. A download folder set
  by a system policy stays as it is. Quit was tried on KDE Plasma and Windows 11.
  The note that names flagged files left locked at Quit has only been run in unit
  tests, not seen on screen.
- **A download folder locked by a browser policy is only read on Linux**
  (`/etc/<browser>/policies/policies.json`, for Firefox-based browsers). On Windows
  and macOS a policy that locks it can bring a false "no longer downloads into
  quarantine" notice; answer Keep it.
- **Opening a download from the browser while it's being checked fails.** It's
  locked for those seconds, so on Windows the browser's list of downloads shows
  "Windows cannot access the specified device, path, or file". Wait for the
  "Clean, moved to Downloads" notification and open it from there.
- **"Always open similar files" in a browser vt-quarantine doesn't know** opens a
  download before it can be locked. Turn that off in the browser's settings.
- **Programs already running as you are out of scope.** They can write to the
  quarantine folder or change vt-quarantine itself.
- **The free API allows 4 lookups a minute and 500 a day.** vt-quarantine paces
  itself; if the daily quota runs out, files wait in quarantine and the
  notification says when it resets. `vt-quarantine --check` shows how much is
  used. Not tested with a real used-up quota (only against a stand-in).
- **A clean verdict over 30 days old still counts.** vt-quarantine asks
  VirusTotal to rescan the file but doesn't wait: with a free key a rescan
  sat in the queue for over 4 minutes (5 of 5 tries), so the new verdict
  only helps the next download of that file.
- **A file few engines could scan is held, even at 0 detections** (fewer than 20
  verdicts, or more engines giving up than answering): padding a file until
  scanners skip it is a known trick. Real downloads aren't held by it: programs,
  PDFs, images, MP3s, archives and 300–375 MB installers and ISOs all got 42–67
  verdicts. Neither was a real padded file: PuTTY with 200 MB of zeros added
  got 70 verdicts, and 3 engines flagged it as an inflated file. "Mark as safe"
  moves a held file anyway.
- **A cleared file reaches Downloads as a fresh copy** (Linux, macOS), so a
  download that is still being written can't add to it afterwards. That needs
  room for the file twice for a moment, except on Btrfs and XFS. Tested on
  macOS 26 with Safari downloads: the copy keeps where it came from and the
  mark Gatekeeper goes by, and Gatekeeper still refuses to open an unsigned
  script from it (an attribute over about 512 KB is left out). Windows moves
  the file itself, once no program has it open: tested on Windows 11 with
  Chrome downloads up to 45 MB, and with files held open in every sharing mode
  and by curl.
- **A Linux package update is checked again by root before it's installed:**
  the release signature, that it's the package for your system and that it's
  newer than the installed version. The password prompt names it ("install the
  vt-quarantine update"). This was tested through the real prompt with apt on
  Ubuntu 26.04 and dnf on Fedora 44 (live sessions, accounts without a password),
  including Cancel and refused packages. Not yet tested on Arch or with KDE's
  prompt, which the previous version of this step passed. On KDE, giving up after
  wrong passwords looks the same as Cancel, so that version isn't offered again
  either.
- **Waiting for fullscreen apps works on Windows, KDE Plasma and X11 desktops.**
  GNOME on Wayland and macOS give programs no way to tell.
- **The Fullscreen check menu isn't tested on a real KDE or Windows tray yet.**
  The menu layout is tested on a private bus; the new 120s entry is covered by
  unit tests only.
</details>

<details>
<summary><b>Windows</b>: tested on Windows 11</summary>

Tested on a real Windows 11 (in a virtual machine): installing, the API key
window, notifications and their buttons, checking downloads (with Windows'
own certificate check), locking files, the quarantine folder (hidden, and made
again if deleted), browser setup for Chrome, Brave and Opera GX (with
"Always open files of this type" turned off again), waiting while
something is fullscreen, the clipboard, upgrading by hand (the key is kept),
updating itself (2.2.3 to 2.3.0) and uninstalling. Also on a real Windows 11
install (Windows To Go): installing, dark and light mode, the tray menu,
Waterfox downloads, Quit and starting again, uninstalling, and opening the
installer again to Repair or Uninstall (2.9.2).

- **The installer is unsigned.** SmartScreen warns once (**More info → Run
  anyway**) until it's code-signed and known.
- **A repair that fails says nothing**; the program starts again either way.
- **Uninstalling with the API key window open** leaves the program folder behind
  (empty), because that window keeps it in use. Close the window first.
- **Firefox, LibreWolf, Floorp, Chromium, Vivaldi and Opera** are set up the same
  way as the tested browsers (Chrome, Brave, Opera GX and Waterfox), but only
  unit tests have run them.
- **Opera GX asks where to save programs** (.exe, .msi) even with "Ask where to
  save" off, and Opera probably does too. The box opens in the quarantine
  folder, so Save keeps the file in quarantine; other downloads go there
  without asking.
- **Uninstalling while a Chromium-based browser (Chrome, Brave, Opera) is open
  leaves its downloads going to the quarantine folder**, since it would write
  the old setting back over the change. The folder is then left in sight in
  your Downloads folder; set the browser's download folder back in its
  settings, or close it before uninstalling.
- **Upgrading by hand from 2.2.x asks to close "Python" once.** That's the old
  version's installer; OK closes vt-quarantine and the upgrade goes on. Newer
  installers stop it themselves.
- **64-bit Windows only.** The `.msi` carries 64-bit Python and refuses to
  install on 32-bit Windows. Windows on ARM should run it through emulation,
  but that's untested.
- **Version 2.1.2 and older don't update to 2.2.0 by themselves on Windows.**
  They look for a `setup.exe`, which releases no longer have. Install the `.msi`
  over them once.
</details>

<details>
<summary><b>macOS</b>: tested on macOS 26 Tahoe; a few parts only in unit tests</summary>

Tested on macOS 26 on an Intel Mac (in a virtual machine): the app (Open Anyway,
the API key dialog, starting at sign-in, opening it again, removing it by the
Trash, by Uninstall VirusTotal Quarantine and from the app itself),
the Terminal line and `install.command`, the Keychain, Safari, Chrome and
Firefox set up by themselves (Safari put back on uninstall), file locking,
updating itself (2.2.3 to 2.3.0), and
downloads in all three: clean ones moved to
Downloads, flagged ones shown with Show report, Delete and Mark as safe, unknown
ones with Upload.

- **The app is untested on Apple silicon Macs** (M1 and later). It carries a
  Python built for them, which should run, but no one has tried it yet.
- **Brave, Opera, Vivaldi, Chromium and LibreWolf are untested on a Mac**;
  they use the same code as Chrome and Firefox.
- **The app is unsigned**, so it needs Open Anyway the first time. A signed app
  needs an Apple Developer membership.
- **Installed without the app, macOS lists it as "python3"** under Login Items
  & Extensions (the app's own copy is listed as vt-quarantine).
- **Dragging the app to the Trash removes vt-quarantine** only if the app was
  opened from Applications (opened from Downloads, macOS runs a temporary copy).
  It's removed only once Spotlight sees the app in the Trash: with Spotlight
  turned off, or the app deleted some other way, vt-quarantine stays on.
  Uninstall VirusTotal Quarantine always works. (This Spotlight check is new
  and not yet tested on a real Mac.)
</details>

<details>
<summary><b>Linux packages</b>: tested on KDE Plasma (Arch) and GNOME (Fedora, Ubuntu)</summary>

- **Tested on real desktops:** the Arch package on KDE Plasma, including an
  update through the notification; the .rpm on Fedora 44 and the .deb on
  Ubuntu 26.04, both GNOME on Wayland (live sessions): installing, setting up
  Firefox (on Ubuntu the Snap), clean and flagged downloads with every button,
  uninstalling and removing the package. GitHub Actions also installs and
  removes each package on Debian 13, Ubuntu 24.04 and 22.04, Fedora 45 and Arch.
- **Not yet tested with the .deb and .rpm:** keeping the API key in GNOME
  Keyring (a live session has no keyring, so the key went to the plain file,
  as designed). An update through the notification was tested on Ubuntu 26.04
  and Fedora 44.
- **Other RPM-based distributions are untested.** On openSUSE the dependency
  names may differ. RHEL, Alma and Rocky Linux need EPEL for `python3-jeepney`.
- **An update from your package manager takes effect within about 20 seconds:**
  vt-quarantine notices its new copy and restarts into it (never in the middle
  of a check, but a download still coming in doesn't hold it back). Tested by
  replacing the program file, also during a slow download in an Ubuntu and a
  macOS VM, and with a real pacman install on Arch (restarted 12 seconds later).
- **Browser setup on Linux has run for real with Brave (Flatpak) on KDE
  Plasma**: set up while closed (also after it was killed), a real download
  went through quarantine, and uninstalling put it back. Chrome, Chromium,
  Vivaldi and Opera use the same code with their own folders (including
  Flatpak and the Chromium Snap), tested in unit tests only. The default browser
  is found through `xdg-settings`.
- **Remove the package only after `vt-quarantine --uninstall`.** Otherwise it
  keeps running until you sign out, and systemd warns about a leftover link.
</details>

## More

[Guide](docs/GUIDE.md) (browser setup, flagged files, updates, privacy, commands,
where things live) · [Development](docs/DEVELOPMENT.md) (building, testing,
releasing) · [MIT License](LICENSE)
