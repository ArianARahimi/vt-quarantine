#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Tray icon (Linux: StatusNotifierItem + dbusmenu) ------------------------------------

SNI_ITEM, SNI_MENU = "/StatusNotifierItem", "/Menu"
SNI_IFACE, MENU_IFACE = "org.kde.StatusNotifierItem", "com.canonical.dbusmenu"
SNI_WATCHER = "org.kde.StatusNotifierWatcher"
SNI_ICON = "security-high"
MAX_HOSTS = 16  # programs allowed to have asked for the menu
MENU_SLACK = 0.4  # seconds: a click this soon after the menu opens is the tail of the click that opened it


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
        self.revision, self.items, self.clickable = 1, {0: ({}, [])}, set()
        self.hosts = set()  # who has fetched the menu: only they may click in it
        self.opened_at = 0.0  # when the menu last opened (monotonic)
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
                               [("no", no), ("yes", yes)]) == "yes"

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
            events = Queue(maxsize=256)
            bus = Proxy(message_bus, self.router, timeout=10)
            changed = MatchRule(type="signal", sender="org.freedesktop.DBus", interface="org.freedesktop.DBus",
                                member="NameOwnerChanged", path="/org/freedesktop/DBus")
            changed.add_arg_condition(0, SNI_WATCHER)
            bus.AddMatch(changed)
            self.filters = [self.router.filter(changed, queue=events),
                            self.router.filter(MatchRule(type="method_call"), queue=events)]
            if bus.RequestName(self.name, 0)[0] != 1:
                raise OSError(f"could not own {self.name}")
            self.register()
        except Exception as e:
            log(f"no tray icon: {e}")
            self.ready.set()
            return
        self.ready.set()
        while True:
            msg = events.get()
            try:
                self.handle(msg)
            except Exception as e:
                log(f"tray: {e}")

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
        from jeepney import HeaderFields, MessageType
        fields = msg.header.fields
        if msg.header.message_type == MessageType.signal:  # NameOwnerChanged for the watcher
            if msg.body[2]:
                self.register()
            return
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
                    "Status": ("s", "Active"), "WindowId": ("u", 0), "IconName": ("s", SNI_ICON),
                    "IconThemePath": ("s", ""), "IconPixmap": ("a(iiay)", []),
                    "OverlayIconName": ("s", ""), "OverlayIconPixmap": ("a(iiay)", []),
                    "AttentionIconName": ("s", ""), "AttentionIconPixmap": ("a(iiay)", []),
                    "AttentionMovieName": ("s", ""), "ItemIsMenu": ("b", True),
                    "Menu": ("o", SNI_MENU), "ToolTip": ("(sa(iiay)ss)", (SNI_ICON, [], APP, self.status))}
        if iface == MENU_IFACE:
            return {"Version": ("u", 3), "TextDirection": ("s", "ltr"), "Status": ("s", "normal"),
                    "IconThemePath": ("as", [])}
        return None

    def refresh(self):
        self.items, self.clickable = menu_layout(self.menu_rows())

    def menu_call(self, msg, member, body, sender):
        from jeepney import new_error, new_method_return
        if member == "GetLayout":
            if sender is not None and (sender in self.hosts or len(self.hosts) < MAX_HOSTS):
                self.hosts.add(sender)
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

    def click(self, sender, ident, kind):
        """A click, if a program that fetched the menu made it on one of its real choices, and
        not straight after the menu opened (the menu opens under the pointer)."""
        if ident == 0 and kind == "opened":
            self.opened_at = time.monotonic()
        elif kind == "clicked" and sender in self.hosts and ident in self.clickable:
            if time.monotonic() - self.opened_at < MENU_SLACK:
                log(f"tray: ignored a click {time.monotonic() - self.opened_at:.2f} s after the menu opened")
                return
            threading.Thread(target=self.act, args=(ident,), daemon=True).start()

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
