#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Notifications -------------------------------------------------------------

BIDI_CONTROLS = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
SURROGATES = re.compile(r"[\ud800-\udfff]")  # a name's bytes that aren't UTF-8, as Python holds them


def strip_markup(text):
    """Plain text from the <b>-and-entities markup notification bodies are built with.
    Everything user-controlled was html.escape()d, so the only tags are our own."""
    return html.unescape(re.sub(r"<[^>]+>", "", text))


def show_in_folder(path):
    """Open the folder holding path, with the file selected where the system allows."""
    try:
        if WINDOWS:
            # A path can't contain quotes on Windows, and explorer wants exactly this form.
            subprocess.Popen(f'"{WINDOWS_DIR / "explorer.exe"}" /select,"{path}"')
        elif MACOS:
            subprocess.Popen(["open", "-R", str(path)])
        else:
            open_url(str(path.parent))
    except OSError as e:
        log(f"could not open the folder of {path}: {e}")


def open_url(url):
    try:
        if not WINDOWS and not MACOS and shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", url])
        else:
            webbrowser.open(url)
    except Exception as e:
        log(f"could not open {url}: {e}")


FAILED = object()  # try_show(): the notification couldn't be shown


class Notifier:
    """Common front end. Backends implement _show() and close().

    _show(summary, body, urgency, icon, actions, expire, on_event) displays a
    notification and returns a handle for close(); on_event(key) is called with
    an action key when a button is pressed, and with "" when it's dismissed.
    """

    def notify(self, summary, body, urgency="normal", icon="security-medium", actions=(), expire=None, timeout=None):
        """Show a notification; with actions, block until one is chosen (or `timeout` seconds pass,
        then it is closed) and return its key ("" if dismissed or unanswered, None if it could not be shown)."""
        done = threading.Event()
        choice = []

        def on_event(key):
            if not choice:
                choice.append(key)
            done.set()

        handle = self.try_show(summary, body, urgency, icon, actions, expire, on_event if actions else None)
        if handle is FAILED:
            return None
        if not actions:
            return ""
        if not done.wait(timeout):
            log(f"notification {summary!r} was not answered in {timeout} s")
            self.close(handle)
            return ""
        self.forget(handle)
        return choice[0]

    def forget(self, handle):
        """Stop tracking a notification that has been answered."""

    # Can a notification carry a button without waiting for an answer? (Not on
    # macOS, where buttons need a dialog.)
    transient_buttons = True

    def tell(self, summary, body, icon, actions=(), on_action=None, expire=6000):
        """Short note that goes away by itself and blocks nothing; on_action(key)
        runs if one of its buttons is pressed."""
        if not self.transient_buttons:
            actions = ()

        def on_event(key):
            if key and on_action:
                on_action(key)
        handle = self.try_show(summary, body, "low", icon, actions, expire, on_event if actions else None)
        if actions and handle is not FAILED:
            # Don't hold on to notes that are never answered: let go of each after
            # two minutes (checked whenever another one is shown).
            lock = self.__dict__.setdefault("_told_lock", threading.Lock())
            told = self.__dict__.setdefault("_told", [])
            now = time.monotonic()
            with lock:
                told.append((now + 120, handle))
                expired = [h for t, h in told if t <= now]
                told[:] = [(t, h) for t, h in told if t > now]
            for h in expired:
                self.forget(h)

    def show(self, summary, body, icon, actions, on_action):
        """Non-blocking notification that stays up until close(); on_action(key) runs
        when a button is pressed. Returns a handle, or None if it couldn't be shown."""
        def on_event(key):
            if key:
                on_action(key)
        handle = self.try_show(summary, body, "normal", icon, actions, 0, on_event)
        return None if handle is FAILED else handle

    def try_show(self, summary, body, *args):
        """_show(), or FAILED (logged) if the notification couldn't be shown. Direction
        marks are dropped: in a file name they make "fdp.exe" read as "exe.pdf"."""
        summary, body = BIDI_CONTROLS.sub("", summary), BIDI_CONTROLS.sub("", body)
        # Shown as \ufffd: D-Bus and the toast XML refuse them, and the question went unseen.
        summary, body = SURROGATES.sub("\ufffd", summary), SURROGATES.sub("\ufffd", body)
        try:
            return self._show(summary, body, *args)
        except Exception as e:
            log(f"could not show notification {summary!r}: {e}")
            return FAILED


class FreedesktopNotifier(Notifier):
    """org.freedesktop.Notifications over D-Bus (KDE Plasma, GNOME, dunst, ...)."""

    URGENCY = {"low": 0, "normal": 1, "critical": 2}

    def __init__(self):
        from jeepney import DBusAddress
        self.addr = DBusAddress("/org/freedesktop/Notifications",
                                bus_name="org.freedesktop.Notifications",
                                interface="org.freedesktop.Notifications")
        self.cond = threading.Condition()
        self.waiting = {}  # notification id -> on_event, until it's closed
        self.connect()

    def connect(self):
        from jeepney import MatchRule, message_bus
        from jeepney.io.threading import DBusRouter, Proxy, open_dbus_connection
        old = getattr(self, "router", None)
        if old is not None:
            old.close()
            old.conn.close()
        self.router = DBusRouter(open_dbus_connection("SESSION"))
        signals = Queue()
        bus = Proxy(message_bus, self.router, timeout=10)
        self.filters = []
        for member in ("ActionInvoked", "NotificationClosed"):
            rule = MatchRule(type="signal", interface=self.addr.interface,
                             path=self.addr.object_path, member=member)
            bus.AddMatch(rule)
            self.filters.append(self.router.filter(rule, queue=signals))
        self.owner = self.name_owner()
        threading.Thread(target=self.dispatch, args=(signals,), daemon=True).start()
        caps = self.call("GetCapabilities")[0]
        self.markup = "body-markup" in caps
        if "actions" not in caps:
            log("warning: the notification server doesn't support buttons; "
                "files that need a decision will stay in quarantine")

    def call(self, method, signature=None, body=()):
        from jeepney import new_method_call
        from jeepney.wrappers import unwrap_msg
        msg = new_method_call(self.addr, method, signature, body)
        return unwrap_msg(self.router.send_and_get_reply(msg, timeout=10))

    def name_owner(self):
        """The bus connection of the notification server (None if there is none)."""
        from jeepney import message_bus
        from jeepney.io.threading import Proxy
        try:
            return Proxy(message_bus, self.router, timeout=10).GetNameOwner(self.addr.bus_name)[0]
        except Exception:
            return None

    def from_server(self, msg):
        """Did the notification server send this? Any program on the session bus can
        send a signal that looks like a button being pressed."""
        from jeepney import HeaderFields
        sender = msg.header.fields.get(HeaderFields.sender)
        if sender != self.owner:
            self.owner = self.name_owner()  # the server may have been restarted
        return sender is not None and sender == self.owner

    def dispatch(self, signals):
        while True:
            # ActionInvoked carries (id, action key), NotificationClosed (id, reason).
            msg = signals.get()
            try:
                if not self.from_server(msg):
                    continue
                nid, arg = msg.body
            except ValueError:
                continue
            with self.cond:
                on_event = self.waiting.get(nid)
                if isinstance(arg, int):
                    self.waiting.pop(nid, None)
            if on_event:
                try:
                    on_event(arg if isinstance(arg, str) else "")
                except Exception as e:
                    log(f"notification callback failed: {e}")

    def _show(self, summary, body, urgency, icon, actions, expire, on_event):
        # html.escape() writes ' and " as entities, which GNOME shows as they are; in text they need none.
        body = body.replace("&#x27;", "'").replace("&quot;", '"') if self.markup else strip_markup(body)
        args = ("susssasa{sv}i",
                (APP, 0, icon, summary, body,
                 [s for pair in actions for s in pair],
                 {"urgency": ("y", self.URGENCY[urgency])},
                 -1 if expire is None else expire))
        try:
            return self.register(args, on_event)
        except Exception:
            # The session bus connection may have dropped; reconnect once.
            self.connect()
            return self.register(args, on_event)

    def register(self, args, on_event):
        # Hold the lock across the call so a signal for the new id can't be
        # dispatched before the id is in self.waiting.
        with self.cond:
            nid = self.call("Notify", *args)[0]
            if on_event:
                self.waiting[nid] = on_event
        return nid

    def forget(self, nid):
        # Servers normally report the notification closed after a button press,
        # but a "resident" one may stay open; don't keep waiting for that.
        with self.cond:
            self.waiting.pop(nid, None)

    def close(self, nid):
        self.forget(nid)
        try:
            self.call("CloseNotification", "u", (nid,))
        except Exception as e:
            log(f"could not close notification: {e}")


class WindowsNotifier(Notifier):
    """Toast notifications through the Windows Runtime (Windows 10 and 11)."""

    APP_ID = "vt-quarantine"
    GROUP = "vt-quarantine"

    def __init__(self):
        import winreg
        from winrt.windows.ui.notifications import ToastNotificationManager
        # Windows only shows toasts from an unpackaged program under an
        # AppUserModelID registered like this (the name is what the toast shows).
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, AUMID_KEY) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP)
        manager = ToastNotificationManager.get_default()
        self.notifier = manager.create_toast_notifier(self.APP_ID)
        self.lock = threading.Lock()
        # Toasts must stay referenced, or their events stop firing.
        self.live = {}

    def _show(self, summary, body, urgency, icon, actions, expire, on_event):
        from xml.etree.ElementTree import Element, SubElement, tostring  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml  # builds XML, parses nothing
        from winrt.windows.data.xml.dom import XmlDocument
        from winrt.windows.ui.notifications import (
            ToastActivatedEventArgs, ToastDismissalReason, ToastNotification)

        toast = Element("toast")
        if actions and (urgency == "critical" or expire == 0):
            # Stays on screen until a button is pressed (like a critical or
            # never-expiring notification on Linux); needs at least one button.
            toast.set("scenario", "reminder")
        binding = SubElement(SubElement(toast, "visual"), "binding", {"template": "ToastGeneric"})
        SubElement(binding, "text").text = summary
        SubElement(binding, "text").text = strip_markup(body)
        if actions:
            buttons = SubElement(toast, "actions")
            for key, label in actions:
                SubElement(buttons, "action",
                           {"content": label, "arguments": key, "activationType": "background"})
        SubElement(toast, "audio", {"src": "ms-winsoundevent:Notification.Default"}
                   if urgency == "critical" else {"silent": "true"})

        doc = XmlDocument()
        doc.load_xml(tostring(toast, encoding="unicode"))
        native = ToastNotification(doc)
        tag = uuid.uuid4().hex[:16]
        native.tag = tag
        native.group = self.GROUP

        def finish(key):
            with self.lock:
                self.live.pop(tag, None)
            if on_event:
                on_event(key)

        def activated(sender, args):
            # A click on the toast body (not a button) brings no action key.
            finish(args.as_(ToastActivatedEventArgs).arguments if args else "")

        def dismissed(sender, args):
            # A toast that timed out (or was hidden by Focus assist) moved to the
            # notification centre, where its buttons still work: keep waiting.
            if args is None or args.reason == ToastDismissalReason.USER_CANCELED:
                finish("")

        def failed(sender, args):
            log(f"toast failed: {args.error_code.value if args else 'unknown error'}")
            finish("")

        native.add_activated(activated)
        native.add_dismissed(dismissed)
        native.add_failed(failed)
        with self.lock:
            self.live[tag] = native
        self.notifier.show(native)
        return tag

    def forget(self, tag):
        with self.lock:
            self.live.pop(tag, None)

    def close(self, tag):
        with self.lock:
            native = self.live.pop(tag, None)
        if native is not None:
            try:
                self.notifier.hide(native)
            except Exception as e:
                log(f"could not close notification: {e}")


class MacNotifier(Notifier):
    """macOS, through osascript (built in): a dialog when a decision is needed,
    a Notification Center banner otherwise."""

    transient_buttons = False

    # Text goes in as arguments, never into the script source, so a filename
    # can't inject AppleScript. The first argument is a fixed word so osascript
    # never mistakes a title starting with "-" for an option. "activate": so the
    # first click on a button counts.
    DIALOG = """on run argv
    activate
    set r to display dialog (item 3 of argv) with title (item 2 of argv) buttons (items 4 thru -1 of argv) with icon caution giving up after 86400
    if gave up of r then return ""
    return button returned of r
end run"""
    BANNER = """on run argv
    display notification (item 3 of argv) with title (item 2 of argv)
end run"""

    def __init__(self):
        if not shutil.which("osascript"):
            raise RuntimeError("osascript not found")

    def _show(self, summary, body, urgency, icon, actions, expire, on_event):
        text = strip_markup(body)
        if not (actions and on_event and expire != 0):
            # No answer needed (a progress note can't carry buttons here).
            subprocess.run(["osascript", "-e", self.BANNER, "vtq", summary, text], capture_output=True)
            return None
        # A dialog has room for three buttons, which is all ask() ever uses.
        labels = [label for _, label in actions][:3]
        r = subprocess.run(["osascript", "-e", self.DIALOG, "vtq", summary, text, *labels],
                           capture_output=True, text=True)
        label = r.stdout.strip()
        on_event(next((key for key, text in actions if text == label), ""))
        return None

    def close(self, handle):
        pass


def make_notifier():
    if WINDOWS:
        return WindowsNotifier()
    if MACOS:
        return MacNotifier()
    if sys.platform.startswith("linux") or "bsd" in sys.platform:
        return FreedesktopNotifier()
    raise RuntimeError(f"unsupported platform {sys.platform}")


notifier = None  # set in run()


# --- Windows dialogs, plain Win32 through ctypes; they follow light and dark mode -------

DARK_BG, DARK_EDIT, DARK_TEXT = 0x202020, 0x2B2B2B, 0xF0F0F0  # Windows 11's dark colours (BGR)


def windows_dark():
    """Windows: are apps set to dark mode (Settings > Personalization > Colors)?"""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


def match_menus_to_theme():
    """Windows 10 1903+: this process's menus dark or light like the system. uxtheme's
    SetPreferredAppMode (ordinal 135) and FlushMenuThemes (136) are undocumented, so
    they're only used where they exist; on failure menus stay light."""
    import ctypes
    if sys.getwindowsversion().build < 18362:
        return
    try:
        uxtheme = ctypes.WinDLL("uxtheme")
        set_mode, flush = uxtheme[135], uxtheme[136]
        set_mode.restype, set_mode.argtypes = ctypes.c_int, (ctypes.c_int,)
        set_mode(2 if windows_dark() else 3)  # ForceDark, ForceLight
        flush()
    except (OSError, AttributeError) as e:
        log(f"menus can't follow dark mode: {e}")


class Win32:
    """The Win32 calls the dialogs use, with their prototypes, set up once."""
    ready = False


def win32():
    if Win32.ready:
        return Win32
    import ctypes
    from ctypes import wintypes as w
    LRESULT = ctypes.c_ssize_t
    Win32.ctypes, Win32.w = ctypes, w
    Win32.DLGPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    gdi32, uxtheme, dwmapi = ctypes.WinDLL("gdi32"), ctypes.WinDLL("uxtheme"), ctypes.WinDLL("dwmapi")
    RECT_P = ctypes.POINTER(w.RECT)
    for dll, name, res, args in (
            (user32, "DialogBoxIndirectParamW", LRESULT, (w.HINSTANCE, ctypes.c_void_p, w.HWND, Win32.DLGPROC,
                                                         w.LPARAM)),
            (user32, "GetDlgItem", w.HWND, (w.HWND, ctypes.c_int)),
            (user32, "SendMessageW", LRESULT, (w.HWND, w.UINT, w.WPARAM, w.LPARAM)),
            (user32, "SetDlgItemTextW", w.BOOL, (w.HWND, ctypes.c_int, w.LPCWSTR)),
            (user32, "GetWindowTextW", ctypes.c_int, (w.HWND, w.LPWSTR, ctypes.c_int)),
            (user32, "IsDlgButtonChecked", w.UINT, (w.HWND, ctypes.c_int)),
            (user32, "InvalidateRect", w.BOOL, (w.HWND, ctypes.c_void_p, w.BOOL)),
            (user32, "RedrawWindow", w.BOOL, (w.HWND, ctypes.c_void_p, ctypes.c_void_p, w.UINT)),
            (user32, "SetFocus", w.HWND, (w.HWND,)),
            (user32, "SetForegroundWindow", w.BOOL, (w.HWND,)),
            (user32, "SetWindowPos", w.BOOL, (w.HWND, w.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                              w.UINT)),
            (user32, "SetTimer", ctypes.c_size_t, (w.HWND, ctypes.c_size_t, w.UINT, ctypes.c_void_p)),
            (user32, "KillTimer", w.BOOL, (w.HWND, ctypes.c_size_t)),
            (user32, "EndDialog", w.BOOL, (w.HWND, LRESULT)),
            (user32, "GetSysColorBrush", w.HANDLE, (ctypes.c_int,)),
            (user32, "LoadImageW", w.HANDLE, (w.HINSTANCE, w.LPCWSTR, w.UINT, ctypes.c_int, ctypes.c_int, w.UINT)),
            (user32, "LoadIconW", w.HICON, (w.HINSTANCE, ctypes.c_void_p)),
            (user32, "GetDC", w.HDC, (w.HWND,)),
            (user32, "ReleaseDC", ctypes.c_int, (w.HWND, w.HDC)),
            (user32, "GetClientRect", w.BOOL, (w.HWND, RECT_P)),
            (user32, "GetWindowRect", w.BOOL, (w.HWND, RECT_P)),
            (user32, "MapWindowPoints", ctypes.c_int, (w.HWND, w.HWND, RECT_P, w.UINT)),
            (user32, "MapDialogRect", w.BOOL, (w.HWND, RECT_P)),
            (user32, "DrawTextW", ctypes.c_int, (w.HDC, w.LPCWSTR, ctypes.c_int, RECT_P, w.UINT)),
            (user32, "GetSystemMetrics", ctypes.c_int, (ctypes.c_int,)),
            (user32, "MessageBeep", w.BOOL, (w.UINT,)),
            (user32, "MessageBoxW", ctypes.c_int, (w.HWND, w.LPCWSTR, w.LPCWSTR, w.UINT)),
            (gdi32, "SetTextColor", w.DWORD, (w.HDC, w.DWORD)),
            (gdi32, "SetBkColor", w.DWORD, (w.HDC, w.DWORD)),
            (gdi32, "SetBkMode", ctypes.c_int, (w.HDC, ctypes.c_int)),
            (gdi32, "CreateSolidBrush", w.HANDLE, (w.DWORD,)),
            (gdi32, "DeleteObject", w.BOOL, (w.HANDLE,)),
            (gdi32, "SelectObject", w.HANDLE, (w.HDC, w.HANDLE)),
            (uxtheme, "SetWindowTheme", ctypes.c_long, (w.HWND, w.LPCWSTR, w.LPCWSTR)),
            (dwmapi, "DwmSetWindowAttribute", ctypes.c_long, (w.HWND, w.DWORD, ctypes.c_void_p, w.DWORD)),
            (kernel32, "GetModuleHandleW", w.HMODULE, (w.LPCWSTR,)),
            (kernel32, "CreateActCtxW", w.HANDLE, (ctypes.c_void_p,)),
            (kernel32, "ActivateActCtx", w.BOOL, (w.HANDLE, ctypes.POINTER(ctypes.c_size_t))),
            (kernel32, "DeactivateActCtx", w.BOOL, (w.DWORD, ctypes.c_size_t))):
        fn = getattr(dll, name)
        fn.restype, fn.argtypes = res, args
    Win32.user32, Win32.kernel32, Win32.gdi32, Win32.uxtheme, Win32.dwmapi = user32, kernel32, gdi32, uxtheme, dwmapi
    Win32.set_thread_dpi = getattr(user32, "SetThreadDpiAwarenessContext", None)  # Windows 10 1607+
    if Win32.set_thread_dpi:
        Win32.set_thread_dpi.restype, Win32.set_thread_dpi.argtypes = ctypes.c_void_p, (ctypes.c_void_p,)
    Win32.actctx = common_controls_context(Win32)
    Win32.ready = True
    return Win32


def common_controls_context(api):
    """Today's look (and the link control) need Common Controls 6, which Python's own
    manifest doesn't ask for: an activation context that does, or None."""
    ctypes, w = api.ctypes, api.w

    class ACTCTXW(ctypes.Structure):
        _fields_ = [("cbSize", w.ULONG), ("dwFlags", w.DWORD), ("lpSource", w.LPCWSTR),
                    ("wProcessorArchitecture", w.USHORT), ("wLangId", w.WORD),
                    ("lpAssemblyDirectory", w.LPCWSTR), ("lpResourceName", w.LPCWSTR),
                    ("lpApplicationName", w.LPCWSTR), ("hModule", w.HMODULE)]

    class INITCOMMONCONTROLSEX(ctypes.Structure):
        _fields_ = [("dwSize", w.DWORD), ("dwICC", w.DWORD)]

    manifest = Path(tempfile.gettempdir()) / f"vt-quarantine-{os.getpid()}.manifest"
    manifest.write_text(
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency>'
        '<dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" '
        'version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>'
        '</dependentAssembly></dependency></assembly>')
    try:
        handle = api.kernel32.CreateActCtxW(ctypes.byref(ACTCTXW(ctypes.sizeof(ACTCTXW), 0, str(manifest))))
    finally:
        manifest.unlink(missing_ok=True)
    if not handle or handle == w.HANDLE(-1).value:
        log(f"no Common Controls 6 (error {ctypes.get_last_error()})")
        return None
    cookie = ctypes.c_size_t()
    api.kernel32.ActivateActCtx(handle, ctypes.byref(cookie))
    try:  # loaded while it's active, so it's version 6
        ctypes.WinDLL("comctl32").InitCommonControlsEx(ctypes.byref(INITCOMMONCONTROLSEX(8, 0x8000 | 0x4000)))
    finally:
        api.kernel32.DeactivateActCtx(0, cookie.value)  # LINK, STANDARD classes above
    return handle


def run_dialog(title, items, size, themed=(), text_colours=None, on_init=None, on_message=None):
    """A modal dialog: items are (class, text, id, x, y, width, height, style, extended
    style) in dialog units. It has the app's icon, comes to the front, and follows light
    and dark mode (also when that changes while it's open). themed: (id, "edit" or "")
    for the controls Windows draws dark itself. text_colours: {id: (light, dark)} for
    static text. on_init(hwnd) once it's made (it sets the focus); on_message(hwnd, msg,
    wparam, lparam) returns a result for what it handles, or None. Returns what was
    given to EndDialog (-1: it couldn't open)."""
    api = win32()
    ctypes, w, user32, gdi32 = api.ctypes, api.w, api.user32, api.gdi32
    text_colours = text_colours or {}

    def wstr(text):
        return text.encode("utf-16-le") + b"\0\0"

    # DLGTEMPLATEEX: POPUP | CAPTION | SYSMENU | MODALFRAME | CENTER | SETFONT; shown in the taskbar
    data = struct.pack("<HHIIIHhhhh", 1, 0xFFFF, 0, 0x40000, 0x80C80000 | 0x80 | 0x800 | 0x40, len(items), 0, 0,
                       *size)
    data += b"\0\0\0\0" + wstr(title) + struct.pack("<HHBB", 9, 400, 0, 1) + wstr("Segoe UI")
    for cls, text, ident, x, y, cx, cy, style, exstyle in items:
        data += b"\0" * (-len(data) % 4)
        data += struct.pack("<IIIhhhhI", 0, exstyle, 0x50000000 | style, x, y, cx, cy, ident)  # CHILD | VISIBLE
        data += (struct.pack("<HH", 0xFFFF, cls) if isinstance(cls, int) else wstr(cls)) + wstr(text) + b"\0\0"
    template = ctypes.create_string_buffer(data)
    dark = [False]
    brushes = (gdi32.CreateSolidBrush(DARK_BG), gdi32.CreateSolidBrush(DARK_EDIT))

    def apply_theme(hwnd):
        dark[0] = windows_dark()
        match_menus_to_theme()  # also a text box's scroll bar and right-click menu
        on = ctypes.c_int(dark[0])
        api.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(on), 4)  # DWMWA_USE_IMMERSIVE_DARK_MODE
        for ident, kind in themed:
            theme = ("DarkMode_CFD" if kind == "edit" else "DarkMode_Explorer") if dark[0] else None
            api.uxtheme.SetWindowTheme(user32.GetDlgItem(hwnd, ident), theme, None)
        user32.RedrawWindow(hwnd, None, None, 0x1 | 0x4 | 0x80 | 0x400)  # INVALIDATE, ERASE, ALLCHILDREN, FRAME

    def colours(dc, text, back, brush):
        gdi32.SetTextColor(dc, text)
        gdi32.SetBkColor(dc, back)
        return brush

    @api.DLGPROC
    def proc(hwnd, msg, wparam, lparam):
        try:
            if msg == 0x110:  # WM_INITDIALOG
                icon = Path(__file__).resolve().with_name("vt-quarantine.ico")
                for px, kind in ((16, 0), (32, 1)):  # WM_SETICON small, big
                    hicon = user32.LoadImageW(None, str(icon), 1, px, px, 0x10) if icon.exists() else None
                    if hicon:
                        user32.SendMessageW(hwnd, 0x80, kind, hicon)
                apply_theme(hwnd)
                # Opened by a program in the background, Windows won't bring it to the front:
                # on top of everything for a moment, then an ordinary window again.
                if not user32.SetForegroundWindow(hwnd):
                    user32.SetWindowPos(hwnd, w.HWND(-1), 0, 0, 0, 0, 0x1 | 0x2 | 0x10)  # TOPMOST, no size/move/activate
                    user32.SetTimer(hwnd, 1, 700, None)
                if on_init:
                    on_init(hwnd)
                return 0  # focus set by on_init
            if msg == 0x113 and wparam == 1:  # WM_TIMER
                user32.KillTimer(hwnd, 1)
                user32.SetWindowPos(hwnd, w.HWND(-2), 0, 0, 0, 0, 0x1 | 0x2 | 0x10)  # NOTOPMOST
                return 1
            if msg == 0x1A and lparam and ctypes.wstring_at(lparam) == "ImmersiveColorSet":  # WM_SETTINGCHANGE
                apply_theme(hwnd)
                return 0
            if on_message and (result := on_message(hwnd, msg, wparam, lparam)) is not None:
                return result
            if msg == 0x138:  # WM_CTLCOLORSTATIC
                for ident, (light, dark_colour) in text_colours.items():
                    if lparam == user32.GetDlgItem(hwnd, ident):
                        gdi32.SetTextColor(wparam, dark_colour if dark[0] else light)
                        gdi32.SetBkMode(wparam, 1)  # transparent
                        return brushes[0] if dark[0] else user32.GetSysColorBrush(15)  # COLOR_BTNFACE
            if dark[0] and msg in (0x136, 0x138, 0x135):  # WM_CTLCOLORDLG, STATIC, BTN
                return colours(wparam, DARK_TEXT, DARK_BG, brushes[0])
            if dark[0] and msg == 0x133:  # WM_CTLCOLOREDIT
                return colours(wparam, DARK_TEXT, DARK_EDIT, brushes[1])
        except Exception as e:
            log(f"{title}: {e}")
        return 0

    cookie = ctypes.c_size_t()
    active = bool(api.actctx) and api.kernel32.ActivateActCtx(api.actctx, ctypes.byref(cookie))
    old_dpi = api.set_thread_dpi(-4) if api.set_thread_dpi else None  # sharp on high-DPI screens
    try:
        result = user32.DialogBoxIndirectParamW(api.kernel32.GetModuleHandleW(None), template, None, proc, 0)
        if result == -1:
            log(f"could not open the {title} window (error {ctypes.get_last_error()})")
        return result
    finally:
        if old_dpi:
            api.set_thread_dpi(old_dpi)
        if active:
            api.kernel32.DeactivateActCtx(0, cookie.value)
        for brush in brushes:
            gdi32.DeleteObject(brush)


def windows_message_box(text, title, ask=False, choices=()):
    """A message box that follows dark mode: all of the text, up until answered. ask: a
    warning with Yes and No, where No is the default (Enter, Esc and the close button
    mean No); otherwise information with OK. True for Yes or OK. choices: information
    with these buttons instead, the last one the default (and Esc); returns the number
    of the one picked (the last one if the box can't open)."""
    ICON, TEXT = 100, 101
    IDOK, IDCANCEL, IDYES, IDNO = 1, 2, 6, 7
    if choices:
        buttons = [(10 + i, label) for i, label in enumerate(choices)]
        default = buttons[-1][0]
    else:
        buttons = [(IDYES, "Yes"), (IDNO, "No")] if ask else [(IDOK, "OK")]
        default = IDNO if ask else IDOK
    width, height = 262, 80  # dialog units: the height is fitted to the text when it opens
    items = [(0x82, "", ICON, 10, 10, 21, 20, 0x3, 0),  # SS_ICON
             (0x82, text, TEXT, 40, 10, width - 50, 20, 0x80, 0)]  # SS_NOPREFIX
    left = width - 10 - 54 * len(buttons) + 4
    for i, (ident, label) in enumerate(buttons):
        items.append((0x80, label, ident, left + 54 * i, height - 24, 50, 14, 0x10000 | (1 if ident == default else 0), 0))
    api = win32()
    ctypes, w, user32 = api.ctypes, api.w, api.user32

    def fit(hwnd):
        """Make room for all of the text and move the buttons and the window to match."""
        label = user32.GetDlgItem(hwnd, TEXT)
        area = w.RECT()
        user32.GetClientRect(label, ctypes.byref(area))
        dc = user32.GetDC(label)
        old = api.gdi32.SelectObject(dc, user32.SendMessageW(label, 0x31, 0, 0))  # WM_GETFONT
        box = w.RECT(0, 0, area.right, 0)
        user32.DrawTextW(dc, text, -1, ctypes.byref(box), 0x400 | 0x10 | 0x800 | 0x2000)  # CALCRECT, WORDBREAK, NOPREFIX, EDITCONTROL
        api.gdi32.SelectObject(dc, old)
        user32.ReleaseDC(label, dc)
        user32.SetWindowPos(label, None, 0, 0, area.right, box.bottom, 0x2 | 0x4)  # NOMOVE, NOZORDER
        margin = w.RECT(0, 0, 10, 10)
        user32.MapDialogRect(hwnd, ctypes.byref(margin))
        top = margin.bottom + max(box.bottom, user32.GetSystemMetrics(12)) + margin.bottom * 3 // 2  # SM_CYICON
        for ident, _ in buttons:
            button, place = user32.GetDlgItem(hwnd, ident), w.RECT()
            user32.GetWindowRect(button, ctypes.byref(place))
            user32.MapWindowPoints(None, hwnd, ctypes.byref(place), 2)
            user32.SetWindowPos(button, None, place.left, top, 0, 0, 0x1 | 0x4)  # NOSIZE, NOZORDER
            bottom = top + place.bottom - place.top + margin.bottom
        outer, inner = w.RECT(), w.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(outer))
        user32.GetClientRect(hwnd, ctypes.byref(inner))
        tall = outer.bottom - outer.top - inner.bottom + bottom
        user32.SetWindowPos(hwnd, None, outer.left, outer.top - (tall - outer.bottom + outer.top) // 2,
                            outer.right - outer.left, tall, 0x4)

    def on_init(hwnd):
        icon = user32.LoadIconW(None, ctypes.c_void_p(32515 if ask else 32516))  # IDI_WARNING, IDI_INFORMATION
        user32.SendMessageW(user32.GetDlgItem(hwnd, ICON), 0x170, icon, 0)  # STM_SETICON
        fit(hwnd)
        user32.MessageBeep(0x30 if ask else 0x40)  # the sound of a warning or information box
        user32.SetFocus(user32.GetDlgItem(hwnd, default))

    def on_message(hwnd, msg, wparam, lparam):
        if msg == 0x111 and (ident := wparam & 0xFFFF) in (IDCANCEL, *(i for i, _ in buttons)):  # WM_COMMAND
            user32.EndDialog(hwnd, default if ident == IDCANCEL else ident)
            return 1
        return None

    themed = [(ident, "") for ident, _ in buttons]
    result = run_dialog(title, items, (width, height), themed, on_init=on_init, on_message=on_message)
    if choices:
        return result - 10 if result >= 10 else len(choices) - 1
    if result == -1:  # Windows' own box, light but working
        result = user32.MessageBoxW(None, text, title, (0x4 | 0x30 | 0x100 if ask else 0x40) | 0x10000)
    return result in (IDYES, IDOK)


def windows_clipboard(text):
    """Put text on the Windows clipboard (Win32, no helper program)."""
    import ctypes
    from ctypes import wintypes as w
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.CreateWindowExW.restype = w.HWND
    user32.CreateWindowExW.argtypes = (w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_int, ctypes.c_int,
                                       ctypes.c_int, ctypes.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
    user32.DestroyWindow.argtypes = user32.OpenClipboard.argtypes = (w.HWND,)
    user32.SetClipboardData.restype = w.HANDLE
    user32.SetClipboardData.argtypes = (w.UINT, w.HANDLE)
    kernel32.GlobalAlloc.restype = w.HGLOBAL
    kernel32.GlobalAlloc.argtypes = (w.UINT, ctypes.c_size_t)
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = kernel32.GlobalUnlock.argtypes = kernel32.GlobalFree.argtypes = (w.HGLOBAL,)
    data = text.encode("utf-16-le") + b"\0\0"
    # The clipboard needs an owner window, or what's put there may be refused: a
    # hidden message-only one.
    window = user32.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, w.HWND(-3), None, None, None)
    try:
        for _ in range(20):  # another program may hold the clipboard for a moment
            if user32.OpenClipboard(window):
                break
            time.sleep(0.05)
        else:
            return False
        try:
            user32.EmptyClipboard()
            memory = kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
            if not memory:
                return False
            ctypes.memmove(kernel32.GlobalLock(memory), data, len(data))
            kernel32.GlobalUnlock(memory)
            if not user32.SetClipboardData(13, memory):  # CF_UNICODETEXT; the system owns it once set
                kernel32.GlobalFree(memory)
                return False
            return True
        finally:
            user32.CloseClipboard()
    finally:
        if window:
            user32.DestroyWindow(window)


def copy_to_clipboard(text):
    """True if the text is now on the clipboard."""
    try:
        if WINDOWS:
            return windows_clipboard(text)
        if MACOS:
            return subprocess.run(["pbcopy"], input=text.encode(), capture_output=True,
                                  timeout=10).returncode == 0
        # These keep running to hold the text, so don't wait on their output.
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cmd[0]):
                return subprocess.run(cmd, input=text.encode(), stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, timeout=10).returncode == 0
        from jeepney import DBusAddress, MessageType, new_method_call
        from jeepney.io.blocking import open_dbus_connection
        klipper = DBusAddress("/klipper", bus_name="org.kde.klipper", interface="org.kde.klipper.klipper")
        with open_dbus_connection("SESSION") as conn:
            reply = conn.send_and_get_reply(new_method_call(klipper, "setClipboardContents", "s", (text,)),
                                            timeout=10)
        return reply.header.message_type == MessageType.method_return
    except Exception as e:
        log(f"could not copy to the clipboard: {e}")
        return False
