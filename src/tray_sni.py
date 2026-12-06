#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Tray icon (Linux: StatusNotifierItem + dbusmenu) ------------------------------------

SNI_ITEM, SNI_MENU = "/StatusNotifierItem", "/Menu"
SNI_IFACE, MENU_IFACE = "org.kde.StatusNotifierItem", "com.canonical.dbusmenu"
SNI_WATCHER = "org.kde.StatusNotifierWatcher"
SNI_ICON_SIZES = (22, 32, 48)


SHIELD_CACHE = []  # drawn once, on first use


def shield_pixmaps():
    """The blue shield with a white tick as StatusNotifierItem pixmaps (ARGB, network order),
    drawn here because theme icons are green and differ from desktop to desktop."""
    def edge(px, py, ax, ay, bx, by):  # distance from a point to a segment
        dx, dy = bx - ax, by - ay
        k = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
        return ((px - ax - k * dx) ** 2 + (py - ay - k * dy) ** 2) ** 0.5

    if SHIELD_CACHE:
        return SHIELD_CACHE
    out, ss = [], 3
    for size in SNI_ICON_SIZES:
        data = bytearray()
        for y in range(size):
            for x in range(size):
                hit = tick = 0
                for sy in range(ss):
                    for sx in range(ss):
                        u, v = (x * ss + sx + 0.5) / (size * ss), (y * ss + sy + 0.5) / (size * ss)
                        half = 0.40 if v < 0.55 else 0.40 * (1 - ((v - 0.55) / 0.40) ** 1.6)
                        if 0.06 <= v <= 0.95 and abs(u - 0.5) <= max(half, 0):
                            hit += 1
                            tick += min(edge(u, v, 0.31, 0.50, 0.45, 0.64), edge(u, v, 0.45, 0.64, 0.69, 0.38)) < 0.055
                lift = 1 - y / size
                t = tick / max(hit, 1)
                rgb = [round(c + (255 - c) * t) for c in (37 + 30 * lift, 99 + 40 * lift, 235)]
                data += bytes((round(255 * hit / ss ** 2), *rgb))
        out.append((size, size, bytes(data)))
    SHIELD_CACHE.extend(out)
    return out
MAX_HOSTS = 16  # programs allowed to have asked for the menu
MENU_SLACK = 0.4  # seconds: a click this soon after the menu opens is the tail of the click that opened it
PRUNE_EVERY = 5  # seconds between scans for hosts that left the bus (each is a blocking call)
MENU_TRUST = 30  # seconds a menu stays open for Quit and Upload clicks
GUARDED = (25, 50)  # Upload unknown documents, Quit: the clicks that ask for a confirmation
MAX_CONFIRMS = 3  # confirmations asked per minute
CONFIRM_WAIT = 120  # seconds a confirmation waits for an answer before it counts as no


def menu_layout(rows):
    """dbusmenu items for tray_menu() rows: {id: (properties, [child ids])}, and the ids a click
    may use. Lines and submenus get ids above 1000, which no choice has."""
    items, clickable, spare = {0: ({"children-display": ("s", "submenu")}, [])}, set(), iter(range(1001, 2000))

    def add(rows, parent):
        for row in rows:
            if row is None:
                ident, props = next(spare), {"type": ("s", "separator")}
            elif len(row) == 2:
                ident, props = next(spare), {"label": ("s", row[0]), "children-display": ("s", "submenu")}
            else:
                ident, label, flags = row
                if "checked" in flags and "radio" not in flags:
                    label += "  ✓"  # like Windows: a mark only when on (a checkbox would show an empty box)
                props = {"label": ("s", label), "enabled": ("b", "grayed" not in flags)}
                if "radio" in flags:
                    props["toggle-type"] = ("s", "radio")
                    props["toggle-state"] = ("i", int("checked" in flags))
                if "grayed" not in flags:
                    clickable.add(ident)
            items[ident] = (props, [])
            items[parent][1].append(ident)
            if row and len(row) == 2:
                add(row[1], ident)

    add(rows, 0)
    return items, clickable


def layout_node(items, ident, depth):
    """One (id, properties, children) node, children as variants, `depth` levels down (-1: all)."""
    props, kids = items[ident]
    children = [("(ia{sv}av)", layout_node(items, k, depth - 1)) for k in kids] if depth else []
    return ident, props, children


class SniTray(TrayBase):
    """The Linux tray icon: a StatusNotifierItem, which KDE Plasma shows itself and GNOME
    shows with its AppIndicator extension. It talks D-Bus through jeepney on a thread of its
    own, and with no one to show it, it simply isn't there."""

    can_enter_key = False  # no key window here: --install and the notification ask for it

    def __init__(self):
        super().__init__()
        self.router = None
        self.owners_logged = 0
        self.pruned_at = self.uploads_off_at = float("-inf")
        self.revision, self.items, self.clickable = 1, {0: ({}, [])}, set()
        self.hosts = {}  # who has fetched the menu: only they may click in it -> when they opened it (monotonic)
        self.confirms = collections.deque()  # when confirmations were last asked
        self.confirming = False
        self.lock = threading.Lock()
        self.ready = threading.Event()

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()
        self.ready.wait(5)

    def remove(self):
        if self.router:
            with contextlib.suppress(Exception):
                self.router.close()
                self.router.conn.close()

    def confirm(self, summary, body, no, yes):
        """Ask in a notification with two buttons about as long as each other, so they draw the
        same size. Plasma trims a trailing newline, so <br><br> keeps the text off the buttons.
        Anything but a clear yes is no."""
        if notifier is None:
            return False
        return notifier.notify(summary, html.escape(body) + "<br><br>", "critical", "dialog-warning",
                               [("no", no), ("yes", yes)], timeout=CONFIRM_WAIT) == "yes"

    def confirm_documents(self):
        return self.confirm("Upload unknown documents?", DOCUMENTS_WARNING, "No, keep it off", "Yes, upload them")

    def confirm_quit(self):
        busy = " It finishes checking the current download first." if self.busy() else ""
        return self.confirm(f"Quit {APP}?", QUIT_TEXT + busy, "No, keep running", "Yes, quit for now")

    # -- the bus side

    def loop(self):
        try:
            from jeepney import MatchRule, message_bus
            from jeepney.io.threading import DBusRouter, Proxy, open_dbus_connection
            self.router = DBusRouter(open_dbus_connection("SESSION"))
            self.name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
            events, watcher = Queue(maxsize=256), Queue(maxsize=4)
            bus = Proxy(message_bus, self.router, timeout=10)
            changed = MatchRule(type="signal", sender="org.freedesktop.DBus", interface="org.freedesktop.DBus",
                                member="NameOwnerChanged", path="/org/freedesktop/DBus")
            changed.add_arg_condition(0, SNI_WATCHER)  # the bus sends only the watcher's changes
            bus.AddMatch(changed)
            self.bus = bus
            self.filters = [self.router.filter(changed, queue=watcher),
                            self.router.filter(MatchRule(type="method_call"), queue=events)]
            if bus.RequestName(self.name, 0)[0] != 1:
                raise OSError(f"could not own {self.name}")
            self.register()
        except Exception as e:
            log(f"no tray icon: {e}")
            self.ready.set()
            return
        threading.Thread(target=self.watch, args=(watcher,), daemon=True).start()
        self.ready.set()
        while True:
            msg = events.get()
            try:
                self.handle(msg)
            except Exception as e:
                log(f"tray: {e}")

    def watch(self, changes):
        """Register again whenever the watcher comes back. Its own queue: a flood of method calls
        cannot push this signal out."""
        while True:
            msg = changes.get()
            try:
                _name, _old, new = msg.body
            except (ValueError, TypeError, AttributeError):
                log("tray: ignored a malformed watcher name change")
                continue
            if new:
                self.register()

    def register(self):
        """Tell the watcher we're here, if there is one; it tells us when one turns up."""
        from jeepney import DBusAddress, new_method_call
        watcher = DBusAddress("/StatusNotifierWatcher", bus_name=SNI_WATCHER, interface=SNI_WATCHER)
        try:
            self.router.send_and_get_reply(
                new_method_call(watcher, "RegisterStatusNotifierItem", "s", (self.name,)), timeout=5)
        except Exception as e:
            log(f"tray: no StatusNotifier host yet ({e})")

    def handle(self, msg):
        from jeepney import HeaderFields
        fields = msg.header.fields
        path, iface, member = fields.get(HeaderFields.path), fields.get(HeaderFields.interface), \
            fields.get(HeaderFields.member)
        if path not in (SNI_ITEM, SNI_MENU):
            return
        try:
            reply = self.call(msg, path, iface, member, fields.get(HeaderFields.sender))
        except (ValueError, KeyError, IndexError, TypeError):
            reply = None
        if reply is not None:
            self.router.send(reply)

    def call(self, msg, path, iface, member, sender):
        """The answer to one method call (an error for what isn't ours, None for no answer)."""
        from jeepney import new_error, new_method_return
        body = msg.body
        if iface == "org.freedesktop.DBus.Properties":
            props = self.properties(body[0]) if member in ("Get", "GetAll") else None
            if props is None or (member == "Get" and body[1] not in props):
                return new_error(msg, "org.freedesktop.DBus.Error.UnknownProperty")
            if member == "Get":
                return new_method_return(msg, "v", (props[body[1]],))
            return new_method_return(msg, "a{sv}", (props,))
        if path == SNI_ITEM and iface == SNI_IFACE and member in ("Activate", "ContextMenu", "SecondaryActivate",
                                                                    "Scroll"):
            return new_method_return(msg)  # ItemIsMenu: the host opens the menu itself
        if path == SNI_MENU and iface == MENU_IFACE:
            return self.menu_call(msg, member, body, sender)
        return new_error(msg, "org.freedesktop.DBus.Error.UnknownMethod")

    def properties(self, iface):
        if iface == SNI_IFACE:
            return {"Category": ("s", "ApplicationStatus"), "Id": ("s", "vt-quarantine"), "Title": ("s", APP),
                    "Status": ("s", "Active"), "WindowId": ("u", 0), "IconName": ("s", ""),
                    "IconThemePath": ("s", ""), "IconPixmap": ("a(iiay)", shield_pixmaps()),
                    "OverlayIconName": ("s", ""), "OverlayIconPixmap": ("a(iiay)", []),
                    "AttentionIconName": ("s", ""), "AttentionIconPixmap": ("a(iiay)", []),
                    "AttentionMovieName": ("s", ""), "ItemIsMenu": ("b", True),
                    "Menu": ("o", SNI_MENU), "ToolTip": ("(sa(iiay)ss)", ("", shield_pixmaps(), APP, self.status))}
        if iface == MENU_IFACE:
            return {"Version": ("u", 3), "TextDirection": ("s", "ltr"), "Status": ("s", "normal"),
                    "IconThemePath": ("as", [])}
        return None

    def refresh(self):
        self.items, self.clickable = menu_layout(self.menu_rows())

    def menu_call(self, msg, member, body, sender):
        from jeepney import new_error, new_method_return
        if member == "GetLayout":
            if sender is not None and sender not in self.hosts:
                self.add_host(sender)
            self.refresh()
            parent, depth = body[0], body[1]
            if parent not in self.items:
                return new_error(msg, "org.freedesktop.DBus.Error.InvalidArgs")
            return new_method_return(msg, "u(ia{sv}av)", (self.revision, layout_node(self.items, parent, depth)))
        if member in ("GetGroupProperties", "GetProperty"):
            self.refresh()  # marks always show the saved state, never a stale layout
        if member == "GetGroupProperties":
            wanted = body[0] or list(self.items)
            return new_method_return(msg, "a(ia{sv})", ([(i, self.items[i][0]) for i in wanted if i in self.items],))
        if member == "GetProperty":
            props = self.items.get(body[0], ({},))[0]
            if body[1] not in props:
                return new_error(msg, "org.freedesktop.DBus.Error.InvalidArgs")
            return new_method_return(msg, "v", (props[body[1]],))
        if member == "AboutToShow":
            # Only opening the whole menu refetches it: a refetch on a submenu collapses it in GNOME.
            return new_method_return(msg, "b", (body[0] == 0,))
        if member == "Event":
            self.click(sender, body[0], body[1])
            return new_method_return(msg)
        if member == "EventGroup":
            for ident, kind, _data, _time in body[0]:
                self.click(sender, ident, kind)
            return new_method_return(msg, "ai", ([],))
        return new_error(msg, "org.freedesktop.DBus.Error.UnknownMethod")

    def add_host(self, sender):
        """Remember a menu client; when full, make room by dropping the ones that left the bus,
        then one that never opened the menu."""
        now = time.monotonic()
        if len(self.hosts) >= MAX_HOSTS and now - self.pruned_at >= PRUNE_EVERY:
            self.pruned_at = now
            for host in [h for h in self.hosts if not self.has_owner(h)]:
                del self.hosts[host]  # unique names are never reused
        if len(self.hosts) >= MAX_HOSTS:
            idle = next((h for h, opened in self.hosts.items() if not opened), None)
            if idle is None:
                log(f"tray: menu client {sender} not added: {MAX_HOSTS} programs already opened the menu")
                return
            del self.hosts[idle]
        self.hosts[sender] = 0.0
        if self.owners_logged < MAX_HOSTS:  # a connect and leave loop must not spawn a thread each time
            self.owners_logged += 1
            threading.Thread(target=self.log_owner, args=(sender,), daemon=True).start()

    def has_owner(self, name):
        try:
            return self.bus.NameHasOwner(name)[0]
        except Exception:
            return True

    def log_owner(self, sender):
        """Log whose process a menu client is next to the watcher's (only logged: hosts differ)."""
        with contextlib.suppress(Exception):
            pids = [self.bus.GetConnectionUnixProcessID(n)[0] for n in (sender, SNI_WATCHER)]
            log(f"tray: menu client {sender} is pid {pids[0]}, the watcher pid {pids[1]}")

    def click(self, sender, ident, kind):
        """A click, if a program that fetched the menu made it on one of its real choices, and
        not straight after that program opened the menu (it opens under the pointer). Quit and
        Upload also need that program to have opened the menu lately, and are rationed."""
        if sender not in self.hosts:
            return
        now = time.monotonic()
        if ident == 0 and kind == "opened":
            self.hosts[sender] = now
        elif kind == "clicked" and ident in self.clickable:
            age = now - self.hosts[sender]
            if age < MENU_SLACK:
                log(f"tray: ignored a click {age:.2f} s after the menu opened")
            elif ident not in GUARDED:
                threading.Thread(target=self.act, args=(ident,), daemon=True).start()
            elif age > MENU_TRUST:
                log(f"tray: ignored a click on {ident}: the menu was not opened by {sender} in the last {MENU_TRUST} s")
            elif ident == 25 and now - self.uploads_off_at < MENU_SLACK:  # the rest of a burst, not a new choice
                log("tray: ignored a repeat click on 25 right after switching uploads off")
            elif ident == 25 and upload_documents():  # switching off needs no confirmation, and is done here
                set_upload_documents(False)  # so a burst of clicks cannot each find it off and ask
                self.uploads_off_at = time.monotonic()
                threading.Thread(target=self.menu_changed, daemon=True).start()
            elif self.take_confirm(now):
                threading.Thread(target=self.guarded, args=(ident,), daemon=True).start()

    def take_confirm(self, now):
        """Room for one more confirmation: none pending, and fewer than MAX_CONFIRMS in the last minute."""
        with self.lock:
            while self.confirms and now - self.confirms[0] > 60:
                self.confirms.popleft()
            if self.confirming or len(self.confirms) >= MAX_CONFIRMS:
                log("tray: refused a click: too many confirmations asked")
                return False
            self.confirming = True
            self.confirms.append(now)
            return True

    def guarded(self, ident):
        try:
            self.act(ident)
        finally:
            self.confirming = False

    # -- signals to the host

    def emit(self, member, signature=None, body=(), path=SNI_ITEM, iface=SNI_IFACE):
        from jeepney import DBusAddress, new_signal
        if self.router:
            with contextlib.suppress(Exception):
                self.router.send(new_signal(DBusAddress(path, interface=iface), member, signature, body))

    def status_changed(self):
        self.emit("NewToolTip")

    def menu_changed(self):
        self.refresh()
        # Resend every item's properties (the ticks): the host may have toggled a clicked item itself.
        shown = [(i, props) for i, (props, _kids) in self.items.items() if i]
        self.emit("ItemsPropertiesUpdated", "a(ia{sv})a(ias)", (shown, []), SNI_MENU, MENU_IFACE)
        self.revision += 1
        self.emit("LayoutUpdated", "ui", (self.revision, 0), SNI_MENU, MENU_IFACE)
