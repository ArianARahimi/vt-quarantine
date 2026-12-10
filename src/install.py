#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Setup commands --------------------------------------------------------------

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\vt-quarantine"
STARTUP_APPROVED_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
SETUP_KEY = r"Software\vt-quarantine"  # written by the Windows installer (.msi)
AUMID_KEY = r"Software\Classes\AppUserModelId\vt-quarantine"
UNIT_FILE = xdg_config() / "systemd" / "user" / "vt-quarantine.service"
UNIT_MARKER = "# Written by vt-quarantine --install"
PACKAGED_UNIT = Path("/usr/lib/systemd/user/vt-quarantine.service")
LAUNCH_AGENT_LABEL = "vt-quarantine"
LAUNCH_AGENT = HOME / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"


SIGNUP_URL = "https://www.virustotal.com/gui/join-us"
KEY_PAGE_URL = "https://www.virustotal.com/gui/my-apikey"
GUIDE_URL = "https://github.com/ArianARahimi/vt-quarantine#install"


REMOVE_QUESTION = ("Remove vt-quarantine?", "Your browsers get their download folder back, and your API key "
                   "and settings are deleted. Files in quarantine stay where they are.")


def gui_python():
    """The Python to start background copies with: pythonw.exe on Windows (no
    console), the app's own Python on macOS, else this one."""
    if WINDOWS:
        pythonw = Path(sys.executable).with_name("pythonw.exe")
        return pythonw if pythonw.exists() else Path(sys.executable)
    return MAC_PYTHON if MACOS and MAC_PYTHON.exists() else Path(sys.executable)


def start_detached(cmd, cwd=None):
    """Windows: start a program that outlives this one, with no console."""
    subprocess.Popen(cmd, close_fds=True, cwd=str(cwd or DATA_DIR),
                     creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)


def launchctl_bootout():
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{LAUNCH_AGENT_LABEL}"], capture_output=True)


KEY_INVALID = "That doesn't look like a VirusTotal API key (64 hex characters)."


def linux_key_dialog():
    """Linux: kdialog or zenity asks for the key, the input hidden. True if a key was
    saved; False if cancelled or neither tool is installed."""
    text = (f"{APP} needs your free VirusTotal API key to check your downloads.\n"
            f"Get it at {KEY_PAGE_URL} (sign in or create a free account), then paste it here:")
    title = f"{APP}: API key"
    for tool, command in (("kdialog", lambda t: ["kdialog", "--title", title, "--password", t]),
                          ("zenity", lambda t: ["zenity", "--entry", "--hide-text", f"--title={title}", f"--text={t}"])):
        if not shutil.which(tool):
            continue
        open_url(KEY_PAGE_URL)
        while True:
            r = subprocess.run(command(text), capture_output=True, text=True)
            if r.returncode:
                return False
            if key := parse_key(r.stdout):
                save_key(key)
                return True
            text = f"{KEY_INVALID} Paste it again:"
    return False


def has_key_window():
    """A key window can be shown: always on Windows and macOS, on Linux with kdialog or zenity."""
    return WINDOWS or MACOS or bool(shutil.which("kdialog") or shutil.which("zenity"))


def key_window():
    """Run the key window (on Windows without a console) and wait for it; True if a
    key was saved, which is then picked up straight away."""
    if not WINDOWS and not MACOS:
        return linux_key_dialog()
    python = gui_python() if WINDOWS else Path(sys.executable)
    return subprocess.run([str(python), str(Path(__file__).resolve()), "--key-window"]).returncode == 0


def parse_key(text):
    """The API key in pasted text (spaces and line breaks dropped), or None."""
    key = re.sub(r"\s", "", text or "")
    return key if re.fullmatch(r"[0-9a-fA-F]{64}", key) else None


def set_key(given=""):
    """Save the key given on the command line. With none (or one that isn't a key, said
    so first) the key dialog opens; with no dialog available, a hidden prompt asks."""
    if given and (key := parse_key(given)):
        print(f"Saved in {save_key(key)}.")
        return 0
    if given:
        print(KEY_INVALID, file=sys.stderr)
    if has_key_window():
        return 0 if key_window() else 1
    import getpass
    key = parse_key(getpass.getpass(f"VirusTotal API key (from {KEY_PAGE_URL}, input hidden): "))
    if not key:
        sys.exit(KEY_INVALID)
    print(f"Saved in {save_key(key)}.")
    return 0


MAC_KEY_DIALOG = """on run argv
    set r to display dialog (item 2 of argv) with title (item 3 of argv) default answer "" with hidden answer buttons {"Get a key", "Cancel", "Save"} default button "Save" cancel button "Cancel" with icon caution
    return (button returned of r) & linefeed & (text returned of r)
end run"""


def mac_key_dialog():
    """macOS: ask for the API key in a dialog (osascript, built in), the answer
    hidden like a password. True if a key was saved."""
    text = ("VirusTotal Quarantine needs your free VirusTotal API key to check your downloads.\n\n"
            "1. Sign in to VirusTotal, or create a free account.\n"
            "2. Open your API key page and copy the key (Get a key opens it).\n"
            "3. Paste it here:")
    while True:
        r = subprocess.run(["osascript", "-e", MAC_KEY_DIALOG, "vtq", text, f"{APP}: API key"],
                           capture_output=True, text=True)
        if r.returncode:  # Cancel, or closed
            return False
        button, _, answer = r.stdout.rstrip("\n").partition("\n")
        if button == "Get a key":
            open_url(KEY_PAGE_URL)
            continue
        key = parse_key(answer)
        if not key:
            text = ("That isn't an API key. It's 64 letters and numbers: use the Copy button "
                    "on your API key page.\n\nPaste it here:")
            continue
        try:
            save_key(key)
        except Exception as e:
            text = f"Could not save it: {e}\n\nPaste it here to try again:"
            continue
        return True


def key_dialog():
    """Windows: a small window to paste the API key into (hidden like a password),
    with the steps to get one. True if a key was saved."""
    api = win32()
    ctypes, user32 = api.ctypes, api.user32

    class NMHDR(ctypes.Structure):
        _fields_ = [("hwndFrom", api.w.HWND), ("idFrom", ctypes.c_size_t), ("code", api.w.UINT)]

    (INTRO, STEP1, STEP2, STEP3, EDIT, SHOW, ERROR, NOTE, GUIDE) = range(100, 109)
    IDOK, IDCANCEL = 1, 2
    links = {STEP1: SIGNUP_URL, STEP2: KEY_PAGE_URL, GUIDE: GUIDE_URL}
    BUTTON, EDIT_CLASS, STATIC = 0x80, 0x81, 0x82
    TABSTOP, GROUP = 0x10000, 0x20000
    # (class, text, id, x, y, width, height, style, extended style) in dialog units
    items = [
        (STATIC, "VirusTotal Quarantine needs your free VirusTotal API key to check your downloads.",
         INTRO, 10, 9, 236, 18, 0, 0),
        ("SysLink", "1.  Sign in to VirusTotal, or <a>create a free account</a>.", STEP1, 10, 33, 236, 10, TABSTOP, 0),
        ("SysLink", "2.  Open <a>your API key page</a> and copy the key.", STEP2, 10, 46, 236, 10, TABSTOP, 0),
        (STATIC, "3.  Paste it here:", STEP3, 10, 59, 236, 10, 0, 0),
        (EDIT_CLASS, "", EDIT, 10, 71, 188, 14, TABSTOP | GROUP | 0x20 | 0x80, 0x200),  # PASSWORD, AUTOHSCROLL
        (BUTTON, "Show", SHOW, 206, 73, 40, 10, TABSTOP | 3, 0),  # AUTOCHECKBOX
        (STATIC, "", ERROR, 10, 89, 236, 18, 0, 0),
        (STATIC, "It's stored encrypted for your Windows account and only ever sent to VirusTotal.",
         NOTE, 10, 108, 236, 18, 0, 0),
        ("SysLink", "<a>Step-by-step guide</a>", GUIDE, 10, 135, 110, 10, TABSTOP, 0),
        (BUTTON, "Save", IDOK, 142, 132, 50, 14, TABSTOP | GROUP | 1, 0),  # DEFPUSHBUTTON
        (BUTTON, "Cancel", IDCANCEL, 196, 132, 50, 14, TABSTOP, 0),
    ]
    saved = []

    def on_init(hwnd):
        edit = user32.GetDlgItem(hwnd, EDIT)
        user32.SendMessageW(edit, 0xC5, 256, 0)  # EM_SETLIMITTEXT
        cue = ctypes.create_unicode_buffer("Paste your API key")
        user32.SendMessageW(edit, 0x1501, 1, ctypes.addressof(cue))  # EM_SETCUEBANNER
        user32.SetFocus(edit)

    def on_message(hwnd, msg, wparam, lparam):
        if msg == 0x111:  # WM_COMMAND
            ident = wparam & 0xFFFF
            if ident == EDIT and wparam >> 16 == 0x300:  # EN_CHANGE: the old complaint is moot
                user32.SetDlgItemTextW(hwnd, ERROR, "")
                return 1
            if ident == SHOW:
                edit = user32.GetDlgItem(hwnd, EDIT)
                user32.SendMessageW(edit, 0xCC, 0 if user32.IsDlgButtonChecked(hwnd, SHOW) else 0x25CF, 0)
                user32.InvalidateRect(edit, None, True)
                return 1
            if ident == IDOK:
                buf = ctypes.create_unicode_buffer(300)
                user32.GetWindowTextW(user32.GetDlgItem(hwnd, EDIT), buf, 300)
                key = parse_key(buf.value)
                if not key:
                    user32.SetDlgItemTextW(
                        hwnd, ERROR, "That isn't an API key. It's 64 letters and numbers: "
                        "use the Copy button on your API key page." if buf.value.strip() else
                        "Paste your API key first.")
                    user32.SetFocus(user32.GetDlgItem(hwnd, EDIT))
                    return 1
                try:
                    save_key(key)
                except Exception as e:
                    user32.SetDlgItemTextW(hwnd, ERROR, f"Could not save it: {e}")
                    return 1
                saved.append(True)
                user32.EndDialog(hwnd, IDOK)
                return 1
            if ident == IDCANCEL:  # also Esc and the close button
                user32.EndDialog(hwnd, IDCANCEL)
                return 1
        if msg == 0x4E:  # WM_NOTIFY
            hdr = NMHDR.from_address(lparam)
            if hdr.idFrom in links and hdr.code in (2**32 - 2, 2**32 - 4):  # NM_CLICK, NM_RETURN
                open_url(links[hdr.idFrom])
                return 1
        return None

    run_dialog(f"{APP}: API key", items, (256, 156), themed=[(EDIT, "edit"), (SHOW, ""), (IDOK, ""), (IDCANCEL, "")],
               text_colours={ERROR: (0x1C2BC4, 0xA499FF)}, on_init=on_init, on_message=on_message)  # red (BGR)
    return bool(saved)


def acquire_lock():
    """Take the single-instance lock (kept until the process exits); None if another
    instance holds it."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    f = open(DATA_DIR / "lock", "a+")
    try:
        if WINDOWS:
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def copy_self():
    """Install a copy of this script next to its data, so autostart keeps working
    if the downloaded copy is moved or deleted."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    src = Path(__file__).resolve()
    if src != INSTALLED_SCRIPT.resolve():
        tmp = INSTALLED_SCRIPT.with_name(INSTALLED_SCRIPT.name + ".new")
        shutil.copyfile(src, tmp)
        os.replace(tmp, INSTALLED_SCRIPT)
    return INSTALLED_SCRIPT


def packaged():
    """Installed by a Linux package: the program is in /usr/bin and the package
    provides the systemd user service."""
    return (not WINDOWS and not MACOS and PACKAGED_UNIT.exists()
            and Path(__file__).resolve().parent == Path("/usr/bin"))


def systemd_quote(arg):
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def systemctl(*args, check=True, timeout=None):
    return subprocess.run(["systemctl", "--user", *args], check=check, capture_output=True, text=True,
                          timeout=timeout)


def start_service():
    systemctl("daemon-reload")
    systemctl("enable", "vt-quarantine.service")
    systemctl("restart", "vt-quarantine.service")
    return "journalctl --user -u vt-quarantine -f"


MENU_ENTRY = Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local" / "share") / "applications" / "vt-quarantine.desktop"
MENU_MARKER = "# Written by vt-quarantine --install; --uninstall removes it."


MENU_ICON = MENU_ENTRY.parents[1] / "vt-quarantine" / "vt-quarantine.svg"
# Same drawing as linux/vt-quarantine.svg, which the packages ship.
ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
<defs>
<linearGradient id="g" gradientUnits="userSpaceOnUse" x1="128" y1="15" x2="124" y2="243"><stop offset="0" stop-color="#1e4fc4"/><stop offset="1" stop-color="#4f93f7"/></linearGradient>
<linearGradient id="s" gradientUnits="userSpaceOnUse" x1="40" y1="20" x2="200" y2="180"><stop offset="0" stop-color="#0c2a6e"/><stop offset="1" stop-color="#0c2a6e" stop-opacity="0"/></linearGradient>
<linearGradient id="t" gradientUnits="userSpaceOnUse" x1="0" y1="165" x2="0" y2="95"><stop offset="0" stop-color="#dbe9ff"/><stop offset="1" stop-color="#fff"/></linearGradient>
<clipPath id="c"><path d="M230.4 15.3 L230.4 140.8 L230.1 143.3 L229.5 145.9 L228.7 148.4 L227.8 151 L226.7 153.6 L225.4 156.1 L224.1 158.7 L222.6 161.2 L220.9 163.8 L219.2 166.4 L217.4 168.9 L215.4 171.5 L213.4 174 L211.3 176.6 L209 179.2 L206.7 181.7 L204.3 184.3 L201.8 186.8 L199.2 189.4 L196.6 192 L193.8 194.5 L191 197.1 L188.1 199.6 L185.1 202.2 L182.1 204.8 L179 207.3 L175.8 209.9 L172.5 212.4 L169.1 215 L165.7 217.6 L162.2 220.1 L158.7 222.7 L155.1 225.2 L151.4 227.8 L147.7 230.4 L143.8 232.9 L140 235.5 L136 238 L132 240.6 L128 243.2 L128 243.2 L123.9 240.6 L119.9 238 L115.9 235.5 L112.1 232.9 L108.3 230.4 L104.5 227.8 L100.8 225.2 L97.2 222.7 L93.7 220.1 L90.2 217.6 L86.8 215 L83.4 212.4 L80.2 209.9 L77 207.3 L73.8 204.8 L70.8 202.2 L67.8 199.6 L64.9 197.1 L62.1 194.5 L59.3 192 L56.7 189.4 L54.1 186.8 L51.6 184.3 L49.2 181.7 L46.9 179.2 L44.6 176.6 L42.5 174 L40.5 171.5 L38.5 168.9 L36.7 166.4 L35 163.8 L33.4 161.2 L31.9 158.7 L30.5 156.1 L29.2 153.6 L28.1 151 L27.2 148.4 L26.4 145.9 L25.8 143.3 L25.6 140.8 L25.6 15.3Z"/></clipPath></defs>
<path d="M230.4 23.3 L230.4 148.8 L230.1 151.3 L229.5 153.9 L228.7 156.4 L227.8 159 L226.7 161.6 L225.4 164.1 L224.1 166.7 L222.6 169.2 L220.9 171.8 L219.2 174.4 L217.4 176.9 L215.4 179.5 L213.4 182 L211.3 184.6 L209 187.2 L206.7 189.7 L204.3 192.3 L201.8 194.8 L199.2 197.4 L196.6 200 L193.8 202.5 L191 205.1 L188.1 207.6 L185.1 210.2 L182.1 212.8 L179 215.3 L175.8 217.9 L172.5 220.4 L169.1 223 L165.7 225.6 L162.2 228.1 L158.7 230.7 L155.1 233.2 L151.4 235.8 L147.7 238.4 L143.8 240.9 L140 243.5 L136 246 L132 248.6 L128 251.2 L128 251.2 L123.9 248.6 L119.9 246 L115.9 243.5 L112.1 240.9 L108.3 238.4 L104.5 235.8 L100.8 233.2 L97.2 230.7 L93.7 228.1 L90.2 225.6 L86.8 223 L83.4 220.4 L80.2 217.9 L77 215.3 L73.8 212.8 L70.8 210.2 L67.8 207.6 L64.9 205.1 L62.1 202.5 L59.3 200 L56.7 197.4 L54.1 194.8 L51.6 192.3 L49.2 189.7 L46.9 187.2 L44.6 184.6 L42.5 182 L40.5 179.5 L38.5 176.9 L36.7 174.4 L35 171.8 L33.4 169.2 L31.9 166.7 L30.5 164.1 L29.2 161.6 L28.1 159 L27.2 156.4 L26.4 153.9 L25.8 151.3 L25.6 148.8 L25.6 23.3Z" fill="#163b94"/>
<path d="M230.4 15.3 L230.4 140.8 L230.1 143.3 L229.5 145.9 L228.7 148.4 L227.8 151 L226.7 153.6 L225.4 156.1 L224.1 158.7 L222.6 161.2 L220.9 163.8 L219.2 166.4 L217.4 168.9 L215.4 171.5 L213.4 174 L211.3 176.6 L209 179.2 L206.7 181.7 L204.3 184.3 L201.8 186.8 L199.2 189.4 L196.6 192 L193.8 194.5 L191 197.1 L188.1 199.6 L185.1 202.2 L182.1 204.8 L179 207.3 L175.8 209.9 L172.5 212.4 L169.1 215 L165.7 217.6 L162.2 220.1 L158.7 222.7 L155.1 225.2 L151.4 227.8 L147.7 230.4 L143.8 232.9 L140 235.5 L136 238 L132 240.6 L128 243.2 L128 243.2 L123.9 240.6 L119.9 238 L115.9 235.5 L112.1 232.9 L108.3 230.4 L104.5 227.8 L100.8 225.2 L97.2 222.7 L93.7 220.1 L90.2 217.6 L86.8 215 L83.4 212.4 L80.2 209.9 L77 207.3 L73.8 204.8 L70.8 202.2 L67.8 199.6 L64.9 197.1 L62.1 194.5 L59.3 192 L56.7 189.4 L54.1 186.8 L51.6 184.3 L49.2 181.7 L46.9 179.2 L44.6 176.6 L42.5 174 L40.5 171.5 L38.5 168.9 L36.7 166.4 L35 163.8 L33.4 161.2 L31.9 158.7 L30.5 156.1 L29.2 153.6 L28.1 151 L27.2 148.4 L26.4 145.9 L25.8 143.3 L25.6 140.8 L25.6 15.3Z" fill="url(#g)"/>
<path clip-path="url(#c)" d="M150 40L100 150L40 130L40 230L230 230L230 40Z" fill="url(#s)" opacity="0.2"/>
<path d="M79.3 128.0L115.2 163.8L176.6 97.2" fill="none" stroke="url(#t)" stroke-width="28.1" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""


def desktop_quote(arg):
    """One Exec= argument of a .desktop file, quoted the way the spec asks."""
    quoted = '"' + re.sub(r'(["`$\\])', r"\\\1", arg) + '"'
    return quoted.replace("\\", "\\\\").replace("%", "%%")  # then the string escapes of every value


def write_menu_entry(script):
    """Linux, without a package: an app menu entry that starts the app if it isn't running."""
    if MENU_ENTRY.exists() and MENU_MARKER not in MENU_ENTRY.read_text(errors="replace"):
        return
    MENU_ENTRY.parent.mkdir(parents=True, exist_ok=True)
    MENU_ICON.parent.mkdir(parents=True, exist_ok=True)
    MENU_ICON.write_text(ICON_SVG)
    MENU_ENTRY.write_text(f"""[Desktop Entry]
{MENU_MARKER}
Type=Application
Name=VirusTotal Quarantine
Comment=Scans, holds and locks downloaded files until provably safe
Exec={desktop_quote(sys.executable)} {desktop_quote(str(script))} --settings
Icon={MENU_ICON}
Terminal=false
StartupNotify=false
Categories=System;Security;
""")


def remove_menu_entry():
    with contextlib.suppress(OSError):
        if MENU_MARKER in MENU_ENTRY.read_text(errors="replace"):
            MENU_ENTRY.unlink()
            MENU_ICON.unlink(missing_ok=True)


def autostart_linux(script):
    if UNIT_FILE.exists() and UNIT_MARKER not in UNIT_FILE.read_text():
        sys.exit(f"{UNIT_FILE} exists and wasn't written by --install; leaving it alone.")
    write_menu_entry(script)
    UNIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    UNIT_FILE.write_text(f"""{UNIT_MARKER}
[Unit]
Description=VirusTotal check for browser downloads
PartOf=graphical-session.target
After=graphical-session.target

[Service]
ExecStart={systemd_quote(sys.executable)} {systemd_quote(str(script))}
Restart=on-failure
RestartSec=10

[Install]
WantedBy=graphical-session.target
""")
    return start_service()


def autostart_linux_packaged():
    """Turn on the service the package installed, for this user only."""
    if UNIT_FILE.exists():
        if UNIT_MARKER not in UNIT_FILE.read_text():
            sys.exit(f"{UNIT_FILE} would be used instead of the packaged service; "
                     "remove it first (and the copy of vt-quarantine it starts).")
        # Left by --install of a downloaded copy; the package replaces it.
        systemctl("disable", "vt-quarantine.service", check=False)
        UNIT_FILE.unlink()
        INSTALLED_SCRIPT.unlink(missing_ok=True)
    remove_menu_entry()  # the package brings its own
    return start_service()


def app_bundle():
    """The macOS app this copy runs from, or None."""
    here = Path(__file__).resolve().parent
    if MACOS and here.name == "Resources" and here.parent.name == "Contents":
        return here.parent.parent
    return None


def installed_version():
    try:
        m = re.search(r'^VERSION = "([0-9.]+)"$', INSTALLED_SCRIPT.read_text(), re.M)
    except (OSError, UnicodeDecodeError):
        return None
    return parse_version(m.group(1)) if m else None


def copy_app_python(bundle):
    """The app's Python for this Mac, next to the program's data. Copied as plain
    files, so the download's quarantine flag doesn't come along."""
    arch = "arm64" if platform.machine() == "arm64" else "x86_64"
    dest = MAC_PYTHON.parent.parent
    new = dest.with_name("python.new")
    shutil.rmtree(new, ignore_errors=True)
    shutil.copytree(bundle / "Contents" / "Resources" / f"python-{arch}", new, copy_function=shutil.copy)
    shutil.copy(new / "bin" / "python3", new / "bin" / MAC_PYTHON.name)
    shutil.rmtree(dest, ignore_errors=True)
    os.replace(new, dest)


def install_app():
    """Opening the macOS app: install from it, or, with this version (or a newer
    one) installed already, say so and offer to remove it."""
    dialogs = MacNotifier()

    def tell(title, text, buttons=(("ok", "OK"),)):
        return dialogs.notify(title, text, "critical", "", list(buttons))

    bundle = app_bundle()
    if move_to_applications(bundle):
        return 0  # it opens again from there
    installed = installed_version()
    if LAUNCH_AGENT.exists() and installed and installed >= parse_version(VERSION):
        remember_app_place(bundle)
        choice = tell(f"{APP} is running", f"Every download saved to {QUARANTINE} is checked on VirusTotal "
                      "before it reaches your Downloads folder.",
                      [("ok", "OK"), ("settings", "Settings…"), ("remove", "Uninstall…")])
        if choice == "settings":
            return settings()
        if choice == "remove" and tell(*REMOVE_QUESTION, [("cancel", "Cancel"), ("remove", "Remove")]) == "remove":
            with contextlib.redirect_stdout(io.StringIO()):
                uninstall()
            tell("vt-quarantine is removed", "You can move this app to the Trash.")
        return 0
    try:
        copy_app_python(bundle)
        with contextlib.redirect_stdout(io.StringIO()):
            install()
    except (OSError, SystemExit) as e:
        tell(f"{APP} couldn't be installed", str(getattr(e, "code", None) or e))
        return 1
    removal = ("To remove it, drag VirusTotal Quarantine to the Trash, or open Uninstall VirusTotal Quarantine."
               if remember_app_place(bundle) else
               "Move this app to your Applications folder: then dragging it to the Trash removes vt-quarantine. "
               "Or open Uninstall VirusTotal Quarantine (in Applications) any time.")
    tell(f"{APP} is running", "It starts by itself when you sign in, and checks every download before it "
         f"reaches your Downloads folder.\n\n{removal}")
    return 0


def in_applications(bundle):
    """Kept in an Applications folder (not run from Downloads, which macOS runs
    from a temporary copy)."""
    path = str(bundle)
    return "/AppTranslocation/" not in path and \
        (path.startswith("/Applications/") or path.startswith(str(HOME / "Applications") + "/"))


def is_our_app(bundle):
    import plistlib
    try:
        with open(bundle / "Contents" / "Info.plist", "rb") as f:
            return plistlib.load(f).get("CFBundleIdentifier") == APP_BUNDLE_ID
    except (OSError, ValueError):
        return False


def move_to_applications(bundle):
    """Opened where Safari unpacked it (Downloads): move the app to Applications, so
    the Trash can remove vt-quarantine, and open it from there. Returns whether it did."""
    if bundle is None or in_applications(bundle):
        return False
    original = HOME / "Downloads" / f"{APP}.app"
    if not is_our_app(original):
        return False
    folder = Path("/Applications") if os.access("/Applications", os.W_OK) else HOME / "Applications"
    target = folder / original.name
    try:
        folder.mkdir(exist_ok=True)
        if target.exists():
            if not is_our_app(target):
                return False
            shutil.rmtree(target)  # an older copy
        shutil.move(str(original), str(target))
        # Moved by anything but Finder, macOS would keep running it from a temporary
        # copy. It's been allowed to open (it's running), so the download mark can go.
        subprocess.run(["xattr", "-dr", "com.apple.quarantine", str(target)], capture_output=True)
        subprocess.Popen(["open", "-n", str(target)])  # -n: this copy is still running
    except OSError as e:
        log(f"could not move the app to {folder}: {e}")
        return False
    return True


def remember_app_place(bundle):
    """Note where the app is kept, so putting it in the Trash uninstalls. Returns
    whether it's somewhere that works."""
    if bundle is None or not in_applications(bundle):
        return False
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    APP_PLACE.write_text(str(bundle))
    return True


def app_copies():
    """Where Spotlight knows the app to be, the Trash included."""
    try:
        out = subprocess.run(["mdfind", f"kMDItemCFBundleIdentifier == '{APP_BUNDLE_ID}'"],
                             capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return [Path(line) for line in out.splitlines() if line.endswith(".app")]


def in_trash(path):
    return "/.Trash/" in str(path) or "/.Trashes/" in str(path)


def kept_app():
    """Where the app is kept (see remember_app_place), or None."""
    try:
        return Path(APP_PLACE.read_text().strip())
    except OSError:
        return None


def app_thrown_away(missing_before):
    """One check of the kept app: True once it has been gone for two checks in a
    row and Spotlight sees it in the Trash. Gone without that (Spotlight off, a
    cleanup tool) keeps protection on: Uninstall VirusTotal Quarantine still works."""
    place = kept_app()
    if place is None or place.exists():
        return False
    copies = [copy for copy in app_copies() if copy.exists()]
    moved = [copy for copy in copies if in_applications(copy) and not in_trash(copy)]
    if moved:
        APP_PLACE.write_text(str(moved[0]))
        log(f"the app moved to {moved[0]}")
        return False
    return missing_before and any(in_trash(copy) for copy in copies)


def watch_app():
    """macOS, background: the app put in the Trash removes vt-quarantine."""
    missing = noted = False
    while True:
        time.sleep(60 if not missing else 120)
        try:
            was_missing, place = missing, kept_app()
            missing = place is not None and not place.exists()
            if missing and app_thrown_away(was_missing):
                log("the app is in the Trash: removing vt-quarantine")
                with contextlib.redirect_stdout(io.StringIO()):
                    uninstall(stop=False)
                launchctl_bootout()  # last: this ends the program
                return
            if missing and was_missing and not noted:
                log("the app is gone but not in the Trash: vt-quarantine stays on")
            noted = missing and was_missing
        except Exception as e:
            log(f"app check failed: {e}")


UNINSTALLER_SCRIPT = """#!/bin/sh
# Opens vt-quarantine's own uninstall question.
exec {python} {script} --uninstall-app
"""


def make_uninstaller():
    """macOS: "Uninstall VirusTotal Quarantine" in ~/Applications, a few lines of
    script that run the installed copy's uninstall."""
    import plistlib
    import shlex
    python = gui_python()
    new = UNINSTALLER.with_name(UNINSTALLER.name + ".new")
    shutil.rmtree(new, ignore_errors=True)
    (new / "Contents" / "MacOS").mkdir(parents=True)
    (new / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleName": UNINSTALLER.stem, "CFBundleIdentifier": APP_BUNDLE_ID + ".uninstall",
        "CFBundleExecutable": "uninstall", "CFBundlePackageType": "APPL", "CFBundleVersion": VERSION,
        "CFBundleShortVersionString": VERSION, "LSUIElement": True}))
    launcher = new / "Contents" / "MacOS" / "uninstall"
    launcher.write_text(UNINSTALLER_SCRIPT.format(python=shlex.quote(str(python)),
                                                  script=shlex.quote(str(INSTALLED_SCRIPT))))
    launcher.chmod(0o755)
    bundle = app_bundle()
    icon = bundle / "Contents" / "Resources" / "vt-quarantine.icns" if bundle else None
    if icon and icon.exists():
        (new / "Contents" / "Resources").mkdir()
        shutil.copy(icon, new / "Contents" / "Resources" / "vt-quarantine.icns")
        with open(new / "Contents" / "Info.plist", "rb") as f:
            info = plistlib.load(f)
        info["CFBundleIconFile"] = "vt-quarantine.icns"
        (new / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info))
    shutil.rmtree(UNINSTALLER, ignore_errors=True)
    os.replace(new, UNINSTALLER)


def uninstall_app():
    """The uninstaller app: ask, then remove everything (the app too)."""
    dialogs = MacNotifier()
    if dialogs.notify(*REMOVE_QUESTION, "critical", "", [("cancel", "Cancel"), ("remove", "Remove")]) != "remove":
        return 0
    with contextlib.redirect_stdout(io.StringIO()):
        uninstall()
    dialogs.notify("vt-quarantine is removed", "", "critical", "", [("ok", "OK")])
    return 0


def autostart_macos(script):
    import plistlib
    LAUNCH_AGENT.parent.mkdir(parents=True, exist_ok=True)
    with open(LAUNCH_AGENT, "wb") as f:
        plistlib.dump({
            "Label": LAUNCH_AGENT_LABEL,
            "ProgramArguments": [str(gui_python()), str(script)],
            "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False},
            "ProcessType": "Interactive",
            "StandardOutPath": str(LOG_FILE),
            "StandardErrorPath": str(LOG_FILE),
        }, f)
    launchctl_bootout()
    subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(LAUNCH_AGENT)], check=True,
                   capture_output=True)
    return str(LOG_FILE)


def autostart_windows(script):
    """Per-user Run key (no admin needed), then start it now."""
    import winreg
    pythonw = gui_python()
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "vt-quarantine", 0, winreg.REG_SZ, f'"{pythonw}" "{script}"')
    # Listed under Settings > Apps, so it can be removed like any other program.
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE) as key:
        for name, value in (("DisplayName", APP), ("DisplayVersion", VERSION),
                            ("Publisher", "vt-quarantine"), ("InstallLocation", str(DATA_DIR)),
                            ("UninstallString", f'"{sys.executable}" "{script}" --uninstall')):
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        for name in ("NoModify", "NoRepair"):
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 1)
    stop_running()  # an older copy, so the new one can take over
    start_detached([str(pythonw), str(script)])
    return str(LOG_FILE)


def start_if_stopped():
    """Windows: nothing restarts the program after a crash or a sign-in where it didn't
    start, so opening it from the Start menu does, and puts back a lost autostart entry.
    True if it had to be started."""
    linux = not (WINDOWS or MACOS)
    if not (WINDOWS and INSTALLED_SCRIPT.exists() or linux):
        return False
    lock = acquire_lock()
    if not lock:
        return False  # running
    lock.close()
    if linux:  # after Quit in the tray: the user service starts it again, tray icon included
        if unit_state() is None:
            return False
        systemctl("start", "vt-quarantine.service", check=False, timeout=15)
        log("wasn't running: started from the settings")
        return True
    ensure_run_key()
    start_detached([str(gui_python()), str(INSTALLED_SCRIPT)])
    log("wasn't running: started from the settings")
    return True


def ensure_run_key():
    """Windows: put back the autostart entry if it went missing."""
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
        try:
            winreg.QueryValueEx(key, "vt-quarantine")
        except FileNotFoundError:
            winreg.SetValueEx(key, "vt-quarantine", 0, winreg.REG_SZ, f'"{gui_python()}" "{INSTALLED_SCRIPT}"')
            log("the autostart entry was missing: put it back")


def startup_enabled():
    """Windows: on unless turned off, here or in Task Manager's Startup apps (the same switch)."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_APPROVED_KEY) as key:
            data, _ = winreg.QueryValueEx(key, "vt-quarantine")
    except FileNotFoundError:
        return True
    return not (isinstance(data, bytes) and data[:1] and data[0] & 1)  # 2 on, 3 off


def set_startup(on):
    """Windows: the Startup apps switch, so the installer's own autostart entry stays as it is."""
    import winreg
    if on:
        ensure_run_key()
        with contextlib.suppress(FileNotFoundError), \
                winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_APPROVED_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, "vt-quarantine")
        return
    filetime = (time.time_ns() // 100 + 116444736000000000).to_bytes(8, "little")  # when it was turned off
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, STARTUP_APPROVED_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "vt-quarantine", 0, winreg.REG_BINARY, b"\x03\x00\x00\x00" + filetime)


def unit_state():
    """Linux: whether the systemd user service starts at login; None when there is no such
    service here (a copy that was only run by hand)."""
    try:
        if systemctl("cat", "vt-quarantine.service", check=False, timeout=5).returncode:
            return None
        return systemctl("is-enabled", "vt-quarantine.service", check=False, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return None


def startup_state():
    """The tray's "Run on startup": on or off, or None when there is nothing to switch."""
    return startup_enabled() if WINDOWS else unit_state()


def toggle_startup():
    """Flip it. On Linux enable/disable only, never --now: the running copy stays up."""
    if WINDOWS:
        set_startup(not startup_enabled())
    else:
        systemctl("disable" if unit_state() else "enable", "vt-quarantine.service", timeout=15)


def stop_running():
    """Stop a running instance found through the lock (Windows has no service manager here)."""
    import signal
    lock = acquire_lock()
    if lock:
        lock.close()  # nothing running
        return
    # The lock is held, so the pid file belongs to the running instance.
    try:
        pid = int((DATA_DIR / "pid").read_text())
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            lock = acquire_lock()
            if lock:
                lock.close()
                break
            time.sleep(0.1)
        print(f"Stopped the running copy (pid {pid}).")
    except (OSError, ValueError) as e:
        print(f"Could not stop the running copy ({e}).")


def setup_installed():
    if not WINDOWS:
        return False
    import winreg
    try:
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_CURRENT_USER, SETUP_KEY))
        return True
    except OSError:
        return False


def install():
    refuse_root()
    if setup_installed():
        sys.exit("vt-quarantine was installed with its Windows installer (.msi). Run a newer one to\n"
                 "update, or remove it under Settings > Apps first.")
    if WINDOWS and "WindowsApps" in sys.executable:
        print("Warning: this is the Microsoft Store Python, which may keep the autostart and\n"
              "notification settings to itself. If vt-quarantine doesn't start at sign-in,\n"
              "install Python from https://www.python.org/downloads/ and run this again.")
    print("Checking requirements...")
    if not install_requirements():
        sys.exit("The packages it needs are missing (see above)." if packaged() else
                 "Could not download the required packages (see above). Check your connection and try again.")
    try:
        make_notifier()  # fails early if notifications can't work; on Windows registers the toast name
    except Exception as e:
        sys.exit(f"Notifications don't work here ({e}), and vt-quarantine needs them to ask you things.")
    try:
        if not read_key():
            if MACOS:
                mac_key_dialog()  # Cancel: it asks again when it starts
            else:
                set_key()
    except KeyStoreLocked:
        print("Your API key is in your password store, which stayed locked; vt-quarantine\n"
              "will ask to unlock it when it starts.")
    make_quarantine()
    if packaged():
        logs = autostart_linux_packaged()
        removal = ("To turn it off: vt-quarantine --uninstall\n"
                   "(then remove the vt-quarantine package with your package manager)")
    else:
        script = copy_self()
        if WINDOWS:
            logs = autostart_windows(script)
        elif MACOS:
            logs = autostart_macos(script)
            make_uninstaller()
        else:
            logs = autostart_linux(script)
        remove_old_libs()
        removal = "To remove it later: run this script with --uninstall"
    print(f"""
vt-quarantine is running and starts automatically when you sign in.

It sets up {'Safari, ' if MACOS else ''}Chrome, Brave, Opera, Chromium, Vivaldi, Firefox,
Waterfox, LibreWolf and Floorp by itself: restart any that are open.
Any other browser: set its download folder to
    {QUARANTINE}

Log: {logs}
{removal}""")


def updating():
    """An update this copy started within the last quarter of an hour (Windows)."""
    try:
        return time.time() - UPDATING_MARKER.stat().st_mtime < 15 * 60
    except OSError:
        return False


def remove_mac_apps():
    """The uninstaller, and the app where it was kept (if it's still ours)."""
    shutil.rmtree(UNINSTALLER, ignore_errors=True)
    bundle = kept_app()
    if bundle and is_our_app(bundle) and in_applications(bundle):
        shutil.rmtree(bundle, ignore_errors=True)


def uninstall(keep_data=False, stop=True):
    keep_data = keep_data or updating()
    if WINDOWS:
        import winreg
        for run_key in (RUN_KEY, STARTUP_APPROVED_KEY):
            with contextlib.suppress(FileNotFoundError), \
                    winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "vt-quarantine")
        for path in (AUMID_KEY, UNINSTALL_KEY):
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
        stop_running()
    elif MACOS:
        if stop:  # not when the program removes itself (it stops last)
            launchctl_bootout()
        LAUNCH_AGENT.unlink(missing_ok=True)
    elif UNIT_FILE.exists():
        if UNIT_MARKER not in UNIT_FILE.read_text():
            sys.exit(f"{UNIT_FILE} wasn't written by --install; remove it yourself.")
        systemctl("disable", "--now", "vt-quarantine.service", check=False)
        UNIT_FILE.unlink()
        systemctl("daemon-reload", check=False)
    elif packaged():
        systemctl("disable", "--now", "vt-quarantine.service", check=False)
    remove_menu_entry()
    INSTALLED_SCRIPT.unlink(missing_ok=True)
    print("vt-quarantine is stopped and no longer starts at sign-in.")
    if packaged():
        print("The program itself stays installed; remove the vt-quarantine package to remove it.")
    if keep_data:  # stopped for an upgrade, which keeps everything
        return
    # Forget everything: browser settings put back, files in quarantine unlocked, and
    # the API key, settings, log and downloaded packages deleted. Never the downloads.
    left = undo_browser_setup()
    unlock_quarantine()
    forget_key()
    if MACOS:
        remove_mac_apps()
    for d in (CONFIG_DIR, DATA_DIR):
        shutil.rmtree(d, ignore_errors=True)
    if not left:
        with contextlib.suppress(OSError):
            QUARANTINE.rmdir()  # only if empty
    if WINDOWS and QUARANTINE.is_dir():
        # Left behind (with files, or because a browser still saves there): in sight,
        # so nothing seems lost.
        set_hidden(QUARANTINE, False)
    print("Deleted your API key, settings and log.")
    files = sorted(e.name for e in QUARANTINE.iterdir()) if QUARANTINE.is_dir() else []
    if files:
        print(f"Files still in quarantine (flagged, unanswered or unchecked) are unlocked and left in place: {QUARANTINE}")
        # Control characters and undecodable bytes shown escaped, so a name can't rewrite the terminal.
        print("\n".join("  " + "".join(c if c.isprintable() else repr(c)[1:-1] for c in name) for name in files))


MAINTENANCE_TEXT = f"{APP} is already installed.\n\nRepair puts back any program files that went missing. Uninstall removes it and puts your browsers back."


def msi_package(path):
    """The .msi that was opened (Windows Installer's OriginalDatabase), if it's a usable path."""
    return bool(re.fullmatch(r'(?:[A-Za-z]:|\\\\[^\\"]+\\[^\\"]+)\\[^"<>|?*\x00-\x1f]*\.msi', path or "", re.I)
                and os.path.isfile(path))


def registered_package(product_code):
    """The .msi file name Windows Installer recorded for this product, or "" if unknown."""
    import ctypes
    size = ctypes.c_uint(260)
    name = ctypes.create_unicode_buffer(size.value)
    if ctypes.WinDLL("msi").MsiGetProductInfoW(product_code, "PackageName", name, ctypes.byref(size)) != 0:
        return ""
    return name.value if re.fullmatch(r'[^\\/:"<>|?*\x00-\x1f]+\.msi', name.value, re.I) else ""


def repair_source(product_code, package):
    """What to repair from, and a folder to delete after. Windows only repairs from an .msi
    named like the one it installed (vt-quarantine-2.9.1.msi after an update, not the site's
    VirusTotal-Quarantine-Windows.msi), so a differently named one is copied under that name."""
    if not msi_package(package):
        return product_code, ""
    name = registered_package(product_code)
    if not name or name.lower() == re.split(r"[\\/]", package)[-1].lower():
        return package, ""
    folder = tempfile.mkdtemp(prefix="vtq-repair-")
    try:
        copy = os.path.join(folder, name)
        shutil.copyfile(package, copy)
    except OSError:
        shutil.rmtree(folder, ignore_errors=True)
        return package, ""
    return copy, folder


def repair_then_start(source, cleanup=""):
    """Windows: repair from the opened .msi (the one installed from may be gone, as after an
    update), delete the cleanup folder, then start the app again whether or not that worked.
    Paths go in through the environment, quoted, so no folder or user name can break the
    command line."""
    system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    env = dict(os.environ, VTQ_MSIEXEC=str(system / "msiexec.exe"), VTQ_SOURCE=source, VTQ_CLEANUP=cleanup,
               VTQ_PYTHONW=str(gui_python()), VTQ_SCRIPT=str(Path(__file__).resolve()))
    line = ('cmd.exe /d /v:off /s /c ""%VTQ_MSIEXEC%" /fa "%VTQ_SOURCE%" /passive /norestart'
            + (' & rd /s /q "%VTQ_CLEANUP%"' if cleanup else '') +
            ' & start "" "%VTQ_PYTHONW%" "%VTQ_SCRIPT%""')
    subprocess.Popen(line, executable=str(system / "cmd.exe"), env=env, close_fds=True, cwd=str(DATA_DIR),
                     creationflags=0x08000000 | 0x200)  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP


def maintenance(product_code, package=""):
    """Windows: the .msi was opened with the app already installed. Ask Repair or
    Uninstall in a box that follows dark mode, then start that and leave: the program's
    own files can't be replaced or removed while this copy runs."""
    if not WINDOWS or not re.fullmatch(r"\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}", product_code):
        return 1
    pick = windows_message_box(MAINTENANCE_TEXT, APP, choices=("Repair", "Uninstall", "Cancel"))
    if pick == 0:
        stop_running()  # its files are locked
        repair_then_start(*repair_source(product_code, package))
    elif pick == 1:
        msiexec = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "msiexec.exe"
        # Not from inside the program's folder, or Windows can't remove that folder.
        start_detached([str(msiexec), "/x", product_code, "/passive", "/norestart"], cwd=HOME)
    return 0


def check():
    """Fetch what's missing and make sure notifications work, without running."""
    print(f"vt-quarantine {VERSION}, Python {platform.python_version()} on {sys.platform}\n"
          f"quarantine folder: {QUARANTINE}\nmoved to:          {RELEASE_DIR}\n"
          f"API key:           {key_status()}\n"
          f"packages folder:   {lib_dir() if pinned_wheels() else '(none needed)'}")
    if not install_requirements():
        return 1
    global api_key
    with contextlib.suppress(KeyStoreLocked):
        api_key = read_key()
    if api_key:  # informational: a failed check doesn't fail --check
        print(f"VirusTotal requests: {quota_line()}")
    try:
        make_notifier()
    except Exception as e:
        print(f"notifications: NOT working ({type(e).__name__}: {e})")
        return 1
    print("notifications: ok")
    return 0


def test_notification():
    global notifier
    if not install_requirements():
        return 1
    notifier = make_notifier()
    choice = notifier.notify("Test notification", "Pick a button to check that they work.",
                             "critical", "dialog-question", [("one", "One"), ("two", "Two")])
    print(f"You picked: {choice or '(dismissed)'}")
    return 0
