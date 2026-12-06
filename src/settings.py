#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Settings ----------------------------------------------------------------------

WATCH_TEXT = {
    "move": "taken into quarantine, checked, and put back where you saved them",
    "check": "checked where they are; only a flagged one brings a notification",
    "off": "left alone (only the quarantine folder is checked)",
}
KEY_SAVED = threading.Event()  # a key was saved, or Quit chosen: wait_for_key looks again at once
LINUX_TRAY_IS_SETTINGS = True
tray = None  # the tray icon (Windows, or a StatusNotifier host on Linux), set in run()


def settings():
    """The settings: opening the app again (Start menu, app menu, Launchpad). On Windows
    that's the tray icon's menu; elsewhere a few notifications in a row."""
    setup_logging()
    started = start_if_stopped()
    if WINDOWS and show_tray_menu(wait=15 if started else 3):
        return 0
    if LINUX_TRAY_IS_SETTINGS and not (WINDOWS or MACOS):
        return 0  # Linux: the tray icon is the settings; no blocking dialog
    install_requirements()
    dialogs = make_notifier()
    mode = watch_mode()
    choice = dialogs.notify(f"{APP} settings",
                            (f"{APP} wasn't running, so it's been started. " if started else "") +
                            "Downloads saved outside quarantine (with Save As, or a download folder "
                            f"changed in the browser) are now {WATCH_TEXT[mode]}.",
                            "critical", "preferences-system",
                            [("move", "Move into quarantine"), ("check", "Check only"), ("off", "Off")])
    if choice in WATCH_MODES:
        set_watch_mode(choice)
        mode = choice
    if MACOS and mode != "off":
        allow = dialogs.notify("Also watch Desktop and Documents?",
                               "macOS asks once for permission to read them. Downloads, Music, Pictures "
                               "and Movies are watched either way.", "critical", "",
                               [("no", "No"), ("yes", "Yes")])
        if allow == "yes":
            MAC_PRIVATE_WATCH.parent.mkdir(parents=True, exist_ok=True)
            MAC_PRIVATE_WATCH.touch()
        elif allow == "no":
            MAC_PRIVATE_WATCH.unlink(missing_ok=True)
    while mode != "off":
        lists = read_watch_list()
        standard = "Downloads, Music, Pictures and Movies" if MACOS and not MAC_PRIVATE_WATCH.exists() else \
            "Downloads, Desktop, Documents, Music, Pictures and Videos"
        what = dialogs.notify("Watched folders",
                              f"{standard}, plus {len(lists['added'])} you added and {len(lists['learned'])} "
                              "learned from where your browsers last saved with Save As.", "critical", "folder",
                              [("add", "Add a folder…"), ("forget", "Forget extra folders"), ("done", "Done")])
        if what == "add":
            folder = pick_folder()
            if folder is False:
                dialogs.notify("No folder picker here", "Add one from a terminal instead:\n"
                               "vt-quarantine --add-folder FOLDER", "normal", "dialog-information")
            elif folder and (problem := add_folder(folder)):
                dialogs.notify("Can't watch that folder", html.escape(problem), "normal", "dialog-warning")
            choice = choice or what
            continue
        if what == "forget":
            forget_folders()
            choice = choice or what
            continue
        break
    if choice:
        dialogs.tell("Settings saved", f"Downloads saved outside quarantine are {WATCH_TEXT[mode]}.",
                     "security-high")
    return 0


def pick_folder():
    """The system's own folder picker: the folder, None if cancelled, False if there's none."""
    prompt = f"Choose a folder for {APP} to watch"
    if MACOS:
        # "activate": in front, with the keyboard, like the other dialogs.
        r = subprocess.run(["osascript", "-e", "on run argv\nactivate\nreturn POSIX path of (choose folder with "
                            "prompt (item 1 of argv))\nend run", prompt], capture_output=True, text=True)
        return (r.stdout.strip() or None) if r.returncode == 0 else None
    if WINDOWS:
        return windows_pick_folder(prompt)
    for cmd in (["kdialog", "--title", prompt, "--getexistingdirectory", str(HOME)],
                ["zenity", "--file-selection", "--directory", f"--title={prompt}"]):
        if shutil.which(cmd[0]):
            r = subprocess.run(cmd, capture_output=True, text=True)
            return (r.stdout.strip() or None) if r.returncode == 0 else None
    return False


def windows_pick_folder(title):
    """Windows' own folder dialog (the Explorer-style one, which follows dark mode)."""
    import ctypes
    import uuid
    from ctypes import wintypes as w

    def guid(text):
        return (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(text).bytes_le)

    def call(obj, index, *args):
        """Method `index` of a COM object's vtable; a failed HRESULT raises OSError.
        Each argument goes as a pointer-sized value (handles, flags, pointers)."""
        vtable = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
        proto = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, *(ctypes.c_void_p for _ in args))
        return proto(vtable[index])(obj, *args)

    ole32 = ctypes.WinDLL("ole32")
    ole32.CoCreateInstance.argtypes = (ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, ctypes.c_void_p)
    ole32.CoCreateInstance.restype = ctypes.HRESULT
    ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
    ole32.CoInitializeEx(None, 2)  # COINIT_APARTMENTTHREADED
    dialog, item, path = ctypes.c_void_p(), ctypes.c_void_p(), w.LPWSTR()
    try:
        ole32.CoCreateInstance(ctypes.byref(guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7")), None, 1,  # FileOpenDialog
                               ctypes.byref(guid("D57C7288-D4AD-4768-BE02-9D969532D960")), ctypes.byref(dialog))
        call(dialog, 9, 0x20 | 0x40 | 0x800)  # SetOptions: PICKFOLDERS, FORCEFILESYSTEM, PATHMUSTEXIST
        caption = ctypes.create_unicode_buffer(title)
        call(dialog, 17, ctypes.addressof(caption))  # SetTitle
        try:
            call(dialog, 3, None)  # Show
        except OSError:
            return None  # cancelled (or it couldn't open)
        call(dialog, 20, ctypes.addressof(item))  # GetResult: an IShellItem
        call(item, 5, 0x80058000, ctypes.addressof(path))  # GetDisplayName(SIGDN_FILESYSPATH)
        return path.value or None
    except OSError as e:
        log(f"folder dialog: {e}")
        return None
    finally:
        if path:
            ole32.CoTaskMemFree(path)
        for obj in (item, dialog):
            if obj:
                call(obj, 2)  # Release (its count, not an HRESULT, but never negative)


# --- Tray icon (Windows) ---------------------------------------------------------------

TRAY_CLASS = "vt-quarantine-tray"
WM_TRAY = 0x8001       # WM_APP + 1: the icon was clicked
WM_SHOW_MENU = 0x8002  # sent by the Start menu entry
MODE_LABELS = (("move", "Move into quarantine"), ("check", "Check only"), ("off", "Off"))
QUIT_TEXT = ("Your browsers save downloads to their usual folders again (open ones once they restart), and "
             f"they aren't checked until you start {APP} again. Anything still in quarantine is unlocked, except flagged files.")


def tray_menu(mode, extras, startup, waiting_for_key, can_update, documents=False, fullscreen="auto"):
    """The menu as (id, label, flags) rows, (label, rows) for a submenu, None for a line."""
    rows = [(2, "Open quarantine folder", set())]
    if waiting_for_key:
        rows.append((3, "Enter API key…", set()))
    modes = [(10 + i, label, {"radio", "checked"} if m == mode else {"radio"}) for i, (m, label) in enumerate(MODE_LABELS)]
    folders = [(20, "Add a folder…", set()), (21, "Forget extra folders", set() if extras else {"grayed"})]
    # A ✓ on the chosen interval, not a radio dot.
    checks = [(60 + i, label, {"checked"} if v == fullscreen else set()) for i, (v, label) in enumerate(FULLSCREEN_LABELS)]
    rows += [None, ("Other downloads", modes), ("Watched folders", folders), ("Fullscreen check", checks),
             (25, "Upload unknown documents", {"checked"} if documents else set()), None]
    if startup is not None:  # None: nothing to switch (a copy that isn't set to start at login)
        rows.append((30, "Run on startup", {"checked"} if startup else set()))
    if can_update:
        rows.append((40, "Check for updates", set()))
    return rows + [None, (50, "Quit", set())]


class TrayBase:
    """What the tray icon does, whichever system draws it: its tooltip says what the
    program is doing, and its menu holds the settings."""

    can_enter_key = True  # is there a key window to open?

    def __init__(self):
        self.status, self.waiting_for_key = "Starting…", False
        self.updater = None  # set once run() has one
        self.busy = lambda: False  # set by run(): a download is being checked
        self.quit = threading.Event()

    def set_status(self, status, waiting_for_key=False):
        if (status, waiting_for_key) != (self.status, self.waiting_for_key):
            self.status, self.waiting_for_key = status, waiting_for_key
            self.status_changed()

    def act(self, ident):
        """A menu choice, on a thread of its own (dialogs wait)."""
        try:
            if ident == 2:
                if WINDOWS:
                    os.startfile(QUARANTINE)  # our own folder, in Explorer  # noqa: S606  # nosec B606
                else:
                    open_url(str(QUARANTINE))
            elif ident == 3:
                if key_window():
                    KEY_SAVED.set()
            elif 10 <= ident < 10 + len(MODE_LABELS):
                set_watch_mode(MODE_LABELS[ident - 10][0])
            elif 60 <= ident < 60 + len(FULLSCREEN_LABELS):
                set_fullscreen_check(FULLSCREEN_LABELS[ident - 60][0])
            elif ident == 20:
                folder = pick_folder()
                if folder is False:
                    notifier.tell("No folder picker here", "Add one from a terminal instead:\n"
                                  "vt-quarantine --add-folder FOLDER", "dialog-information")
                elif folder and (problem := add_folder(folder)):
                    notifier.tell("Can't watch that folder", html.escape(problem), "dialog-warning")
                elif folder:
                    notifier.tell("Now watching", html.escape(folder), "security-high")
            elif ident == 21:
                forget_folders()
            elif ident == 25:
                if upload_documents():
                    set_upload_documents(False)
                elif self.confirm_documents():
                    set_upload_documents(True)
            elif ident == 30:
                toggle_startup()
            elif ident == 40 and self.updater:
                self.updater.check(asked=True)
            elif ident == 50 and self.confirm_quit():
                self.quit.set()
                KEY_SAVED.set()
        except Exception as e:
            log(f"tray: {e}")
        self.menu_changed()

    def menu_rows(self):
        lists = read_watch_list()
        return tray_menu(watch_mode(), bool(lists["added"] or lists["learned"]), startup_state(),
                         self.waiting_for_key and self.can_enter_key, self.updater is not None,
                         upload_documents(), fullscreen_check())

    def status_changed(self):
        """The tooltip text changed."""

    def menu_changed(self):
        """A choice may have changed the menu."""


class Tray(TrayBase):
    """The Windows tray icon: clicking it opens the menu. Plain Win32 through
    ctypes, on a thread of its own."""

    def __init__(self):
        super().__init__()
        self.hwnd = None
        self.ready = threading.Event()

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()
        self.ready.wait(5)

    def status_changed(self):
        self.notify_icon(1)  # NIM_MODIFY

    # The Win32 side: untestable off Windows, so it only draws and passes clicks on.

    def win32(self):
        import ctypes
        from ctypes import wintypes as w
        LRESULT = ctypes.c_ssize_t
        self.WNDPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", w.UINT), ("lpfnWndProc", self.WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", w.HINSTANCE), ("hIcon", w.HICON),
                        ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH), ("lpszMenuName", w.LPCWSTR),
                        ("lpszClassName", w.LPCWSTR)]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                        ("uCallbackMessage", w.UINT), ("hIcon", w.HICON), ("szTip", w.WCHAR * 128),
                        ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                        ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                        ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", w.HICON)]

        class NOTIFYICONIDENTIFIER(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("guidItem", ctypes.c_byte * 16)]

        u, s, k = ctypes.WinDLL("user32"), ctypes.WinDLL("shell32"), ctypes.WinDLL("kernel32")
        for dll, name, res, args in (
                (u, "DefWindowProcW", LRESULT, (w.HWND, w.UINT, w.WPARAM, w.LPARAM)),
                (u, "RegisterClassW", w.ATOM, (ctypes.POINTER(WNDCLASSW),)),
                (u, "CreateWindowExW", w.HWND, (w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_int, ctypes.c_int,
                                                ctypes.c_int, ctypes.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)),
                (u, "GetMessageW", w.BOOL, (ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT)),
                (u, "TranslateMessage", w.BOOL, (ctypes.POINTER(w.MSG),)),
                (u, "DispatchMessageW", LRESULT, (ctypes.POINTER(w.MSG),)),
                (u, "RegisterWindowMessageW", w.UINT, (w.LPCWSTR,)),
                (u, "LoadImageW", w.HANDLE, (w.HINSTANCE, w.LPCWSTR, w.UINT, ctypes.c_int, ctypes.c_int, w.UINT)),
                (u, "LoadIconW", w.HICON, (w.HINSTANCE, ctypes.c_void_p)),
                (u, "GetSystemMetrics", ctypes.c_int, (ctypes.c_int,)),
                (u, "CreatePopupMenu", w.HMENU, ()),
                (u, "AppendMenuW", w.BOOL, (w.HMENU, w.UINT, ctypes.c_size_t, w.LPCWSTR)),
                (u, "CheckMenuRadioItem", w.BOOL, (w.HMENU, w.UINT, w.UINT, w.UINT, w.UINT)),
                (u, "TrackPopupMenu", ctypes.c_int, (w.HMENU, w.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                                     w.HWND, ctypes.c_void_p)),
                (u, "DestroyMenu", w.BOOL, (w.HMENU,)),
                (u, "GetCursorPos", w.BOOL, (ctypes.POINTER(w.POINT),)),
                (u, "SetForegroundWindow", w.BOOL, (w.HWND,)),
                (u, "PostMessageW", w.BOOL, (w.HWND, w.UINT, w.WPARAM, w.LPARAM)),
                (s, "Shell_NotifyIconW", w.BOOL, (w.DWORD, ctypes.POINTER(NOTIFYICONDATAW))),
                (s, "Shell_NotifyIconGetRect", ctypes.c_long, (ctypes.POINTER(NOTIFYICONIDENTIFIER),
                                                               ctypes.POINTER(w.RECT))),
                (k, "GetModuleHandleW", w.HMODULE, (w.LPCWSTR,))):
            fn = getattr(dll, name)
            fn.restype, fn.argtypes = res, args
        return ctypes, w, u, s, k, WNDCLASSW, NOTIFYICONDATAW, NOTIFYICONIDENTIFIER

    def loop(self):
        try:
            ctypes, w, u, s, k, WNDCLASSW, self.NID, self.NII = self.win32()
            self.ctypes, self.u, self.s = ctypes, u, s
            instance = k.GetModuleHandleW(None)
            taskbar_created = u.RegisterWindowMessageW("TaskbarCreated")  # Explorer restarted: add it again

            def proc(hwnd, msg, wparam, lparam):
                if msg == WM_TRAY and lparam in (0x0202, 0x0205):  # WM_LBUTTONUP, WM_RBUTTONUP
                    self.show_menu(at_icon=False)
                elif msg == WM_SHOW_MENU:
                    self.show_menu(at_icon=True)
                elif msg == taskbar_created:
                    self.notify_icon(0)
                return u.DefWindowProcW(hwnd, msg, wparam, lparam)

            self.proc = self.WNDPROC(proc)  # kept, or ctypes frees it while Windows still calls it
            u.RegisterClassW(ctypes.byref(WNDCLASSW(0, self.proc, 0, 0, instance, None, None, None, None, TRAY_CLASS)))
            # A hidden top-level window: a message-only one wouldn't hear that Explorer restarted.
            self.hwnd = u.CreateWindowExW(0, TRAY_CLASS, APP, 0, 0, 0, 0, 0, None, None, instance, None)
            size = u.GetSystemMetrics(49)  # SM_CXSMICON
            icon = Path(__file__).resolve().with_name("vt-quarantine.ico")
            self.icon = (u.LoadImageW(None, str(icon), 1, size, size, 0x10) if icon.exists() else None) \
                or u.LoadIconW(None, ctypes.c_void_p(32512))  # IMAGE_ICON, LR_LOADFROMFILE; IDI_APPLICATION
            self.notify_icon(0)  # NIM_ADD
        except Exception as e:
            log(f"no tray icon: {e}")
            return
        finally:
            self.ready.set()
        msg = w.MSG()
        while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u.TranslateMessage(ctypes.byref(msg))
            u.DispatchMessageW(ctypes.byref(msg))

    def notify_icon(self, action):
        """NIM_ADD (0), NIM_MODIFY (1) or NIM_DELETE (2), with the status as the tooltip."""
        if not self.hwnd:
            return
        data = self.NID()
        data.cbSize, data.hWnd, data.uID = self.ctypes.sizeof(data), self.hwnd, 1
        data.uFlags, data.uCallbackMessage, data.hIcon = 0x1 | 0x2 | 0x4, WM_TRAY, self.icon  # message, icon, tip
        data.szTip = f"{APP}\n{self.status}"[:127]
        self.s.Shell_NotifyIconW(action, self.ctypes.byref(data))

    def remove(self):
        self.notify_icon(2)

    def show_menu(self, at_icon):
        ctypes, u = self.ctypes, self.u
        w = ctypes.wintypes
        menu = self.build_menu(self.menu_rows())
        point = w.POINT()
        u.GetCursorPos(ctypes.byref(point))
        if at_icon:  # opened from the Start menu: by the icon, not wherever the mouse is
            ident, rect = self.NII(), w.RECT()
            ident.cbSize, ident.hWnd, ident.uID = ctypes.sizeof(ident), self.hwnd, 1
            if self.s.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect)) == 0:
                point.x, point.y = (rect.left + rect.right) // 2, rect.top
        match_menus_to_theme()  # each time: the theme may have changed since
        u.SetForegroundWindow(self.hwnd)  # or the menu wouldn't close on a click elsewhere
        # TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN
        choice = u.TrackPopupMenu(menu, 0x100 | 0x80 | 0x2 | 0x20, point.x, point.y, 0, self.hwnd, None)
        u.PostMessageW(self.hwnd, 0, 0, 0)  # WM_NULL, so the next click opens it again
        u.DestroyMenu(menu)
        if choice:
            threading.Thread(target=self.act, args=(choice,), daemon=True).start()

    def build_menu(self, rows):
        u = self.u
        menu = u.CreatePopupMenu()
        for row in rows:
            if row is None:
                u.AppendMenuW(menu, 0x800, 0, None)  # MF_SEPARATOR
            elif len(row) == 2:
                u.AppendMenuW(menu, 0x10, self.build_menu(row[1]), row[0])  # MF_POPUP: freed with its menu
            else:
                ident, label, flags = row
                checked = "checked" in flags and "radio" not in flags
                u.AppendMenuW(menu, (0x1 if "grayed" in flags else 0) | (0x8 if checked else 0), ident, label)
        radios = [r[0] for r in rows if r and len(r) == 3 and "radio" in r[2]]
        chosen = [r[0] for r in rows if r and len(r) == 3 and {"radio", "checked"} <= r[2]]
        if radios and chosen:
            u.CheckMenuRadioItem(menu, radios[0], radios[-1], chosen[0], 0)  # a dot, MF_BYCOMMAND
        return menu

    def confirm_documents(self):
        return windows_message_box(DOCUMENTS_WARNING, "Upload unknown documents?", ask=True)

    def confirm_quit(self):
        busy = " It finishes checking the current download first." if self.busy() else ""
        return windows_message_box(QUIT_TEXT + busy, f"Quit {APP}?", ask=True)


def show_tray_menu(wait):
    """Windows: open the running copy's tray menu (from the Start menu entry). False if
    no tray icon turned up within wait seconds."""
    import ctypes
    from ctypes import wintypes as w
    u = ctypes.WinDLL("user32")
    u.FindWindowW.restype, u.FindWindowW.argtypes = w.HWND, (w.LPCWSTR, w.LPCWSTR)
    u.GetWindowThreadProcessId.argtypes = (w.HWND, ctypes.POINTER(w.DWORD))
    u.AllowSetForegroundWindow.argtypes = (w.DWORD,)
    u.PostMessageW.argtypes = (w.HWND, w.UINT, w.WPARAM, w.LPARAM)
    deadline = time.monotonic() + wait
    while not (hwnd := u.FindWindowW(TRAY_CLASS, None)):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)
    pid = w.DWORD()
    u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    u.AllowSetForegroundWindow(pid.value)  # this process was just opened, so it may hand that on
    return bool(u.PostMessageW(hwnd, WM_SHOW_MENU, 0, 0))
