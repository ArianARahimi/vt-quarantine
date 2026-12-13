# vt-quarantine guide

The details behind the [README](../README.md): what happens to each download, how browsers are set up, updates, privacy, and every command and file.

## How it works

Your browser saves each download into the quarantine folder. Once the download
has finished, vt-quarantine **locks** it, so nothing can open it by accident (a
click in the browser's download list, a double-click, a thumbnail), and looks
up its SHA-256 hash on VirusTotal:

| Result | What happens |
|---|---|
| ✅ Clean (0 detections) | Moved to Downloads, with a short note and an **Open folder** button |
| ⚠️ Flagged by any engine | Held. The notification lists the engines (see [Flagged files](#flagged-files)) |
| 🔒 Password-protected archive | Held, because engines can't see inside, so "0 detections" means nothing |
| 🕒 First seen by VirusTotal under a day ago | Held, because engines may not know it yet, so "0 detections" means little |
| ❔ Unknown program, script or installer | Uploaded to VirusTotal for a scan. Flagged is held as above; 0 detections is held as first seen just now |
| ❔ Unknown document, archive, disk image, … | Asks first: **Upload**, **Delete** or **Mark as safe** (see [Privacy](#privacy-and-security)) |

A clean verdict more than 30 days old still counts, and vt-quarantine asks
VirusTotal to rescan the file: VirusTotal doesn't rescan by itself, and engines may
have learned about the file since. It doesn't wait (with a free key a rescan can
take hours); the next download of the same file gets the new verdict.

While VirusTotal scans a file, which can take a few minutes, a "Scanning on
VirusTotal" notification stays up. A file that changes after it was checked is
checked again, and a file whose check fails (no connection, API limit used up)
is never moved to Downloads.

### Flagged files

A flagged file can't leave quarantine until you've looked at its report:

1. At first there are only **Show report** and **Delete**.
2. After **Show report**, a third button appears: **Mark as safe**. The other
   two stay where they were, so a quick click never lands on the wrong one.
3. If 10 or more engines call it malicious, **Mark as safe** asks once more:
   **Back**, **Delete** or **Move anyway**, again in the same places.

A flagged file you let through isn't remembered. If you download it again, you
get the warning again.

### Mark as safe

For files VirusTotal has no verdict on (unknown files you chose not to upload,
files no engine could scan, password-protected archives), **Mark as safe** is
remembered by the file's SHA-256 hash, so that exact file skips the question
next time. It's still looked up on VirusTotal each time, and if it has been
flagged since, you get the warning. `vt-quarantine --forget-safe` clears the
list.

If you close a notification without choosing, the file stays locked in
quarantine until the program restarts (at your next sign-in) and asks again. To
take a file out, use the notification: one moved out by hand stays locked.

### Where is my hidden folder?

The quarantine folder is hidden. On Windows and Linux, click the tray icon →
**Open quarantine folder** to open it. To keep it visible in your file manager:

- **Windows:** in File Explorer, **View** → **Show** → **Hidden items** (Windows 10: **View** → tick **Hidden items**).
- **macOS:** in Finder, press <kbd>⌘</kbd><kbd>⇧</kbd><kbd>.</kbd> (again to hide).
- **Linux:** in your file manager, press <kbd>Ctrl</kbd><kbd>H</kbd> (again to hide).

### Downloads saved somewhere else

A Save As box, or a download folder changed in the browser, can put a download
straight into another folder. vt-quarantine watches **Downloads, Desktop,
Documents, Music, Pictures and Videos** (their top level). A download that lands
there is **taken into quarantine at once**, locked and checked like any other,
and goes **back to the folder you saved it to** once it's clean or you mark it
safe. Flagged ones get the usual questions.

Only downloads count, never your own files: what Windows or macOS marks as
downloaded by a browser, or, on Linux, a file a browser has just finished saving
(its `.part` or `.crdownload` file renamed to the final name). Files that were
there before vt-quarantine started, hidden files and Windows cloud files not yet
on the computer are left alone. A download saved over a file of the same name
counts as new; on Windows, a file saved again that keeps its old creation time
(how many programs save a document you have open) is checked where it is
instead of being taken away. A download whose name is
too long for the quarantine folder is taken in under a shorter name and comes
back with it; one that can't be moved there at all is checked where it is.

On macOS, Desktop and Documents are only watched if you allow it in the
settings (macOS asks for permission to read them); Downloads, Music, Pictures
and Movies always are.

Other folders are watched too once you save into them: the folder a browser
last saved to with Save As (or a download folder you chose to keep) is learned
and watched from then on, and you can add folders in the settings. At most 20
such folders. Your home folder and a USB stick's top level count too; the
quarantine and system folders never do.
On Windows and macOS the download that taught it a new folder is taken in too;
on Linux only the next one.

### Settings

On Windows and Linux, click the tray icon (on Windows you can also open VirusTotal Quarantine from the Start menu). On macOS, open the app again and pick **Settings…**. On Linux without a tray icon, use the terminal options below.

- **Upload unknown documents** (Windows and Linux): off by default. When on, PDF, Word, Excel, PowerPoint and similar files VirusTotal has never seen are uploaded without asking. Paid VirusTotal subscribers can search and download anything uploaded, so leave it off if you download documents with personal details.
- **Run on startup:** on by default. On Windows it's the same switch as in Task Manager; on Linux it turns the login service on or off (the running copy keeps running). A ✓ shows when it's on. While it's off, downloads wait in quarantine until you open it.
- **Other downloads** (saved outside the quarantine folder): **Move into quarantine** checks them and puts them back where you saved them. **Check only** leaves them where they are and only notifies if the file is flagged. **Off** ignores all.
- **Fullscreen check** (Windows and Linux): how often a note waiting for a fullscreen app looks again. **Auto**, the default, starts at 5 seconds and slows down to 256 seconds during a long game. **5s** to **120s** look again at that pace. **Disable** shows notes straight away, even over a game.
- **Watched folders:** **Add a folder…** watches a custom folder. **Forget extra folders** clears all custom folders, and any it picked up from Save As.
- **Quit:** your browsers save to their usual download folders again (open ones once they restart), and downloads aren't checked until you start it again. Anything still in quarantine is unlocked, except flagged files you haven't answered: they stay locked, the note names them, and you're asked about them again at the next start. Starting it again points the browsers back at quarantine.

`vt-quarantine --settings` opens the same settings on Windows and macOS (on
Linux it starts the app again after a Quit). `vt-quarantine
--watch-folders move|check|off` sets Other downloads and
`vt-quarantine --fullscreen-check auto|5|10|30|60|120|off` sets Fullscreen check. `vt-quarantine
--upload-documents on|off` sets Upload unknown documents on any system.

### Startup

It starts when you log in. If it doesn't have your API key yet, it asks for it every time it starts. On Windows, opening it from the Start menu starts it back up if it isn't running.

### Games and other fullscreen apps

While a game, a video or a presentation fills the screen, vt-quarantine keeps
everything that isn't about a download to itself: update offers, update notes
and the first-run browser setup wait, and appear once the fullscreen app is
gone. Updates aren't installed in the middle of a game either. **Fullscreen
check** in the settings sets how often it looks again.

Notifications about downloads still show straight away: if you're downloading
something, you're not absorbed in a game.

## Browser setup

Your browsers need to save downloads into the quarantine folder. vt-quarantine
sets up **every browser it finds**, in every profile, by itself:

- **Chrome, Brave, Opera, Opera GX, Chromium and Vivaldi** while they're
  closed. One that's open is set up the moment you close it, so restart it once.
  "Ask where to save each file" is turned off, since a save box lets a download
  land anywhere.
- **Firefox, Waterfox, LibreWolf and Floorp** take the setting at their next
  start.
- **Safari** (macOS) while it's closed, like Chrome. "Open “safe” files after
  downloading" is turned off too.
- A browser you install or start for the first time later is set up quietly.
- **Files opening by themselves once downloaded** ("Always open files of this
  type", "Always open similar files") is turned off, since they'd open before
  they're checked, and turned off again if it's switched on later.

Each profile is set up once: if you change its download folder afterwards, that
stays. Once per folder, a notification says the browser no longer downloads into
quarantine, with **Put it back** and **Keep it**. Closing it counts as keeping it,
and Firefox-based browsers then keep your folder after a restart too. One
notification says what was set up. Only a **default browser that
can't be set up from outside** (one it doesn't know) gets a
notification with the folder and a **Copy folder** button instead; paste it into
the browser's download setting (see below). Uninstalling puts every browser's
settings back as they were.

<details>
<summary>Setting the folder by hand</summary>


| System | Quarantine folder |
|---|---|
| Windows | `%USERPROFILE%\Downloads\.quarantine` (inside your Downloads folder, wherever it lives) |
| macOS | `~/Downloads/.quarantine` |
| Linux | `~/Downloads/.quarantine` (follows `XDG_DOWNLOAD_DIR`) |

- **Chrome, Brave, Vivaldi, Opera:** Settings → Downloads → Location →
  Change. Turn off "Ask where to save each file".
- **Firefox, Waterfox, LibreWolf:** Settings → General → Downloads → Save files
  to → Browse. Or add [`browser/user.js`](browser/user.js) to your profile's
  `user.js`, which also makes Save As dialogs start in the quarantine folder.
- **Safari:** Settings → General → File download location → Other.

Folders starting with a dot are hidden in the folder picker. Press
<kbd>⌘</kbd><kbd>⇧</kbd><kbd>.</kbd> on macOS or <kbd>Ctrl</kbd><kbd>H</kbd>
on Linux to show them.
</details>

To check that notifications work, run `vt-quarantine --test-notification`.

## Updates

Once a day, vt-quarantine asks GitHub for the newest release. It only installs
one whose file list carries a valid signature from the release key, and only
files that match that list. The key never leaves the maintainer's computer, so
even someone who took over the GitHub account couldn't push an update to you.
A first download has no such check: see **Check a download** in the README.
Each release's signed file list also carries the date it was signed: if the
newest release is over 6 months old, or older than the copy you have, a note
says updates may be held back.

| Installed with | How it updates |
|---|---|
| Windows `.msi` | Silently: downloads the new `.msi` and installs it |
| `install.sh`, `install.command` or `--install` | Silently: replaces itself and restarts, never in the middle of a check |
| Linux package | Asks first, because installing needs your password |

After an update, a short note says so. When a Linux package update is offered,
**What's new** opens the release notes, and closing the question means "not
this version": you're asked again only when the next one comes out.
`vt-quarantine --auto-update quiet` keeps updating without the notification
afterwards (a Linux package still asks first, since installing it needs your
password); `vt-quarantine --auto-update off` stops update checks completely.

## Privacy and security

- **Only a hash is sent for known files.** VirusTotal never sees their contents
  or names, though it does see which API key asked.
- **Uploads aren't private.** Paying VirusTotal subscribers can download
  uploaded files, so only programs, scripts and installers upload
  automatically, judged by their name, and at most 10 an hour (any more ask
  first). Documents ask first unless **Upload unknown documents** is on;
  media and archives always ask first. Uploads are named
  `sample.<ext>`, not by their real name, and are tied to your API key.
- **No telemetry.** The program talks to VirusTotal, to PyPI once on first run,
  and to GitHub once a day for updates (only your IP address and the program's
  version reach GitHub). Nothing else.
- **Your API key is kept in your system's password store:** encrypted for your
  Windows account, in the macOS Keychain, or in KWallet / GNOME Keyring on
  Linux. A copied disk, a backup or another account can't read it. Where
  there's no password store, it's in a file only you can read. It's asked for
  once, and only ever sent to VirusTotal, over HTTPS with redirects refused.
- **Dependencies are pinned.** Besides Python, it needs
  [jeepney](https://pypi.org/project/jeepney/) on Linux and the
  [winrt](https://pypi.org/project/winrt-runtime/) packages on Windows. They
  come from your Linux distribution's package, inside the Windows `.msi`, or
  are downloaded from PyPI, and are checked against SHA-256 hashes built into
  the program either way. No pip, nothing installed system-wide.
- **Quarantine is private.** On Linux and macOS only you can open the folder
  (on Windows your Downloads folder already is), and each file in it is locked
  until it's cleared.
- **Hardened against tricks:** filenames are treated as plain text everywhere,
  links planted in the quarantine folder are ignored, only one copy runs at a
  time, and it refuses to run as root. On Windows, moved files keep their
  "downloaded from the internet" mark, so SmartScreen and Office stay cautious.

## Reference

<details>
<summary><b>Commands</b></summary>

```
vt-quarantine                          run (what autostart does)
vt-quarantine -S, --scan PATH...       check files, or the files in a folder, and print
                                       the verdicts and which engines flag them
vt-quarantine -I, --install            set up, ask for the API key, start at sign-in
vt-quarantine -U, --uninstall          stop, undo the browser setup, forget everything
vt-quarantine -K, --set-key            save or replace the API key
    --json                             with --scan: print the results as JSON
vt-quarantine -C, --check              fetch missing packages, show how much of the
                                       API quota is used, and check notifications
vt-quarantine -T, --test-notification  show a test notification with buttons
vt-quarantine -A, --auto-update off    stop checking for updates (on: start again;
                                       quiet: update without a notification)
vt-quarantine -W, --watch-folders MODE downloads saved somewhere else: move (taken into
                                       quarantine, then put back), check or off
vt-quarantine -D, --upload-documents on  upload unknown documents without asking
                                       (off, the default: ask first)
vt-quarantine --fullscreen-check auto  how often a note held back by a fullscreen app
                                       looks again: auto, 5, 10, 30, 60 or off
vt-quarantine --settings               open the settings window
vt-quarantine --add-folder FOLDER      also watch FOLDER for downloads saved there
vt-quarantine -F, --forget-safe        forget the files you marked safe
vt-quarantine -V, --version
```

`--scan` only reports: nothing is moved, locked or deleted. Unknown programs are
uploaded to VirusTotal; other unknown files only after you answer yes (uploads can
be downloaded by VT subscribers). It exits with 0 if every file is clean, 1 if any
is flagged, and 2 otherwise (unknown, no verdict or an error), so scripts can use
it. Subfolders aren't scanned. It shares the free API's 4 lookups a minute with the
running program. With `--json`, stdout is a JSON list with one entry per file
(`path`, `verdict`: `clean`, `flagged` or `no_verdict`, and when there is one,
`reason`, `sha256`, `malicious`, `engines`, `flagged_by` and `report`); progress
goes to stderr.

On Windows, run these with the program's own Python in a Command Prompt, for
example to change the API key or to troubleshoot:

```
"%LOCALAPPDATA%\vt-quarantine\python\python.exe" "%LOCALAPPDATA%\vt-quarantine\vt-quarantine.py" --set-key
"%LOCALAPPDATA%\vt-quarantine\python\python.exe" "%LOCALAPPDATA%\vt-quarantine\vt-quarantine.py" --check
"%LOCALAPPDATA%\vt-quarantine\python\python.exe" "%LOCALAPPDATA%\vt-quarantine\vt-quarantine.py" --scan "%USERPROFILE%\Desktop\file.exe"
```
</details>

<details>
<summary><b>Where things live</b></summary>

| | Windows | macOS | Linux |
|---|---|---|---|
| Program | `%LOCALAPPDATA%\vt-quarantine\vt-quarantine.py` (its Python in `python\`) | `~/Library/Application Support/vt-quarantine/` | `/usr/bin/vt-quarantine` (package) or `~/.local/share/vt-quarantine/` |
| API key | `%APPDATA%\vt-quarantine\api_key.dpapi` (encrypted for your account) | Keychain, item "vt-quarantine" | KWallet / GNOME Keyring, or `~/.config/vt-quarantine/api_key` without one |
| Files marked safe | `%APPDATA%\vt-quarantine\marked-safe` | `~/Library/Application Support/vt-quarantine/marked-safe` | `~/.config/vt-quarantine/marked-safe` |
| Log | `%LOCALAPPDATA%\vt-quarantine\vt-quarantine.log` | `~/Library/Application Support/vt-quarantine/vt-quarantine.log` | `journalctl --user -u vt-quarantine -f` |
| Autostart | `HKCU\…\CurrentVersion\Run` | `~/Library/LaunchAgents/vt-quarantine.plist` | `~/.config/systemd/user/vt-quarantine.service` |

If a download never shows up in Downloads, check the log and the quarantine
folder.
</details>

<details>
<summary><b>Notifications on each platform</b></summary>

- **Windows:** toast notifications. Ones that need a decision stay on screen
  until you press a button.
- **Linux:** standard desktop notifications (KDE Plasma, GNOME, dunst, …). The
  notification service must support buttons.
- **macOS:** a dialog when a decision is needed, a Notification Center banner
  otherwise. A dialog with no answer within a day counts as closed.
</details>

## Uninstall details

- **Windows, repair or uninstall:** open the installer (`.msi`) again while the app is
  installed. A box offers **Repair** (puts back any program files that went missing, and
  keeps your API key and settings) and **Uninstall**. Uninstalling from Settings → Apps
  does the same as the box.
- **macOS:** dragging the app to the Trash removes vt-quarantine a few minutes
  later (it checks once a minute, and twice before acting, in case the app was
  only moved). Uninstall VirusTotal Quarantine does it at once.
- **Browsers you set up by hand** need their download folder set back by hand.
- **Firefox-based browsers open while uninstalling:** a few lines in their
  `user.js` put the settings back once they restart; they say they're safe to
  delete afterwards.
- **Windows:** installed with version 2.1.2 or older, the Python its setup
  installed stays (listed separately in Apps; remove it there if nothing else uses it).

## Contributing

Building the installers and packages, and how releases are made and signed:
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
