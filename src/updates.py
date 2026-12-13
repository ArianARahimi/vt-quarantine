#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Updates -----------------------------------------------------------------------

REPO = "ArianARahimi/vt-quarantine"
UPDATE_MAX_BYTES = 64 * 1024**2
# Ed25519 keys whose signature on a release's SHA256SUMS makes it installable. The
# private key stays on the maintainer's computer, so whoever controls the GitHub
# repository still can't push code to anyone. A new key is added by a release
# signed with an old one.
RELEASE_KEYS = (
    "f0120310513560626fd41751cfe2e4519abe1f5f6f71a35691d16dfa48e6adac",  # 2026-11-08
)
NO_AUTO_UPDATE = CONFIG_DIR / "no-auto-update"
QUIET_UPDATES = CONFIG_DIR / "quiet-updates"  # --auto-update quiet: no note after an update
UPDATED_MARKER = DATA_DIR / "updated"
# Windows: an update's .msi removes this copy the way an uninstall would. Windows says
# it's an upgrade (so the data stays), but not every Windows Installer does (Wine).
UPDATING_MARKER = DATA_DIR / "updating"
DECLINED_UPDATE = CONFIG_DIR / "declined-update"  # a version the user said no to
# GitHub can't fake an update but could hold them back: a newest release signed this
# long ago, or older than this copy, gets one warning (per release, noted here).
STALE_RELEASE_DAYS = 180
STALE_NOTED = CONFIG_DIR / "stale-release-noted"
# pkexec runs it as root under linux/vt-quarantine.policy, so the password prompt says what it's for.
PACKAGED_PROGRAM = "/usr/bin/vt-quarantine"
PACKAGE_INSTALL = {"deb": ["apt-get", "install", "-y"], "rpm": ["dnf", "install", "-y"],
                   "arch": ["pacman", "-U", "--noconfirm"]}


def ed25519_verify(public, message, signature):
    """Ed25519 signature check (RFC 8032, section 6), so updates need no crypto
    package. Only ever checks; nothing here signs or handles secrets."""
    p = 2**255 - 19
    order = 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, p - 2, p) % p
    sqrt_m1 = pow(2, (p - 1) // 4, p)

    def add(a, b):
        e = (a[1] - a[0]) * (b[1] - b[0]) % p
        f = (a[1] + a[0]) * (b[1] + b[0]) % p
        g = 2 * a[3] * b[3] * d % p
        h = 2 * a[2] * b[2] % p
        e, f, g, h = f - e, h - g, h + g, f + e
        return (e * f % p, g * h % p, f * g % p, e * h % p)

    def mul(n, point):
        result = (0, 1, 1, 0)
        while n:
            if n & 1:
                result = add(result, point)
            point = add(point, point)
            n >>= 1
        return result

    def same(a, b):
        return (a[0] * b[2] - b[0] * a[2]) % p == 0 and (a[1] * b[2] - b[1] * a[2]) % p == 0

    def recover_x(y, sign):
        if y >= p:
            return None
        x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
        if x2 % p == 0:
            return None if sign else 0
        x = pow(x2, (p + 3) // 8, p)
        if (x * x - x2) % p:
            x = x * sqrt_m1 % p
        if (x * x - x2) % p:
            return None
        return p - x if (x & 1) != sign else x

    def decompress(raw):
        y = int.from_bytes(raw, "little")
        sign, y = y >> 255, y & ((1 << 255) - 1)
        x = recover_x(y, sign)
        return None if x is None else (x, y, 1, x * y % p)

    if len(public) != 32 or len(signature) != 64:
        return False
    base_y = 4 * pow(5, p - 2, p) % p
    base_x = recover_x(base_y, 0)
    base = (base_x, base_y, 1, base_x * base_y % p)
    a, r = decompress(public), decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= order:
        return False
    if same(mul(8, a), (0, 1, 1, 0)):
        return False  # a small-order key, which any signature fits (as libsodium refuses)
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % order
    return same(mul(s, base), add(r, mul(h, a)))


def use_system_tls():
    """Windows: check certificates the way Windows does (truststore), which fetches
    root certificates it doesn't have yet. Python's own check only sees the few a
    fresh Windows starts with, which can leave out VirusTotal's. Needs the pinned
    packages, so it's switched on once they're in."""
    if not WINDOWS:
        return
    try:
        import truststore
        make_openers(truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    except Exception as e:
        log(f"can't check certificates through Windows ({e}), using Python's own list")


def github_get(url, limit=UPDATE_MAX_BYTES):
    check_update_url(url, "refusing to fetch an update from")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/vnd.github+json"})
    with github_opener.open(req, timeout=120) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError(f"{url} is larger than expected")
    return data


def parse_version(text):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(map(int, m.groups())) if m else None


def update_kind():
    """How this copy was installed, which decides how it updates (None: it doesn't)."""
    script = Path(__file__).resolve()
    if (script.parent / ".git").exists():
        return None  # a development checkout: git updates it
    if packaged():
        return "package"
    if WINDOWS and setup_installed():
        return "msi"
    if script == INSTALLED_SCRIPT.resolve():
        return "script"
    return None


def package_format():
    """The package manager that installed /usr/bin/vt-quarantine."""
    for fmt, cmd in (("arch", ["pacman", "-Qqo"]), ("deb", ["dpkg-query", "-S"]), ("rpm", ["rpm", "-qf"])):
        if shutil.which(cmd[0]) and subprocess.run([*cmd, "/usr/bin/vt-quarantine"],
                                                   capture_output=True).returncode == 0:
            return fmt
    return None


def update_asset(kind, version):
    v = "{}.{}.{}".format(*version)
    if kind == "script":
        return f"vt-quarantine-{v}.py"
    if kind == "msi":
        return f"vt-quarantine-{v}.msi"
    return {"deb": f"vt-quarantine_{v}-1_all.deb", "rpm": f"vt-quarantine-{v}-1.noarch.rpm",
            "arch": f"vt-quarantine-{v}-1-any.pkg.tar.zst"}.get(package_format())


def declined_version():
    try:
        return parse_version(DECLINED_UPDATE.read_text().strip())
    except (OSError, UnicodeDecodeError):
        return None


def find_update(kind, skip=None):
    """The newest stable release if it's newer than this one and than `skip`: (version,
    asset name, verified asset bytes, release page). None if there's nothing to install."""
    release = json.loads(github_get(f"https://api.github.com/repos/{REPO}/releases/latest", 1024**2))
    version = parse_version(release.get("tag_name"))
    if release.get("draft") or release.get("prerelease") or not version:
        return None
    if version <= parse_version(VERSION):
        check_freshness(release, version)
        return None
    if skip and version <= skip:
        return None
    urls = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
    name = update_asset(kind, version)
    if not name or not {name, "SHA256SUMS", "SHA256SUMS.sig"} <= urls.keys():
        log(f"version {release['tag_name']} has no signed {name or 'package for this system'}")
        return None
    sums = github_get(urls["SHA256SUMS"], 1024**2)
    signature = github_get(urls["SHA256SUMS.sig"], 1024)
    expected = signed_sums(sums, signature, f"version {release['tag_name']}")
    data = github_get(urls[name])
    if hashlib.sha256(data).hexdigest() != expected.get(name):
        raise RuntimeError(f"{name} doesn't match the signed checksum; not installing it")
    return version, name, data, release.get("html_url", ""), (sums, signature)


def release_page(url):
    """The release notes page GitHub named, if it is one of this program's (it isn't
    covered by the signature): anything else would be opened by the system."""
    prefix = f"https://github.com/{REPO}/releases/"
    if isinstance(url, str) and url.startswith(prefix) and url.isprintable():
        return url
    return prefix + "latest"


def signed_sums(sums, signature, what):
    """A release's SHA256SUMS as {file: digest}, if a trusted key signed it."""
    if not any(ed25519_verify(bytes.fromhex(key), sums, signature) for key in RELEASE_KEYS):
        raise RuntimeError(f"the signature on {what} is not valid; not installing it")
    expected = {}
    for line in sums.decode().splitlines():
        if line.startswith("#"):
            continue
        digest, _, file = line.partition("  ")
        expected[file.lstrip("*")] = digest
    return expected


def signed_date(sums):
    """When the release was signed (the line sign-release.sh adds), or None."""
    from datetime import datetime, timezone
    for line in sums.decode().splitlines():
        if line.startswith("# signed "):
            with contextlib.suppress(ValueError):
                return datetime.strptime(line[9:], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return None


def check_freshness(release, version):
    """No update: warn once if GitHub may be holding updates back."""
    tag = release["tag_name"]
    with contextlib.suppress(OSError, UnicodeDecodeError):
        if STALE_NOTED.read_text() == tag:
            return
    if version < parse_version(VERSION):
        why = f"GitHub shows {tag} as the newest release, older than this copy ({VERSION})."
    else:
        urls = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
        if not {"SHA256SUMS", "SHA256SUMS.sig"} <= urls.keys():
            return
        sums = github_get(urls["SHA256SUMS"], 1024**2)
        signed_sums(sums, github_get(urls["SHA256SUMS.sig"], 1024), f"version {tag}")
        when = signed_date(sums)  # None: signed before releases carried a date
        if when is None or time.time() - when.timestamp() < STALE_RELEASE_DAYS * 86400:
            return
        why = f"The newest release, {tag}, was signed on {when:%Y-%m-%d}."
    log(f"updates may be held back: {why}")
    notifier.tell("No vt-quarantine update in a long while",
                  f"{html.escape(why)} If you expected a newer one, check composersoftware.net: "
                  "updates may be held back on GitHub.", "dialog-warning")
    save_file(STALE_NOTED, tag)


def read_regular(path, limit):
    """A regular file's contents, at most `limit` bytes (root reading the user's files)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path} is not a regular file")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} is larger than expected")
    return data


def root_install_update(package, sums, signature):
    """Run as root by pkexec: install a package update. The files come from the user's
    side, so everything is checked again here: signed by a release key, the package
    for this system, newer than this version. A password typed for this can only
    ever install a real release."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or not packaged():
        print("only run by pkexec, from the installed package", file=sys.stderr)
        return 2
    name = os.path.basename(package)
    try:
        data = read_regular(package, UPDATE_MAX_BYTES)
        expected = signed_sums(read_regular(sums, 1024**2), read_regular(signature, 1024), name)
        m = re.fullmatch(r"vt-quarantine[-_](\d+\.\d+\.\d+)-.+", name)
        version = parse_version(m.group(1)) if m else None
        if not version or name != update_asset("package", version):
            raise ValueError(f"{name} is not a vt-quarantine package for this system")
        if version <= parse_version(VERSION):
            raise ValueError(f"{name} is not newer than the installed {VERSION}")
        if hashlib.sha256(data).hexdigest() != expected.get(name):
            raise ValueError(f"{name} doesn't match the signed checksum")
    except (OSError, RuntimeError, ValueError, UnicodeDecodeError) as e:
        print(f"not installed: {e}", file=sys.stderr)
        return 1
    folder = Path(tempfile.mkdtemp(prefix="vt-quarantine-update-"))
    try:
        own = folder / name  # root's own copy: nobody else can change it now
        own.write_bytes(data)
        # apt reads it as its own unprivileged user.
        os.chmod(folder, 0o755)  # noqa: S103  # nosec B103  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(own, 0o644)
        return 0 if subprocess.run([*PACKAGE_INSTALL[package_format()], str(own)]).returncode == 0 else 1
    finally:
        shutil.rmtree(folder, ignore_errors=True)


class Updater:
    """Checks for a new release once a day. Installs it right away where it can do
    that unattended (this program's own copy, or the Windows installer); a Linux
    package needs the administrator password, so that asks first. Restarting is
    left to run(), which does it while nothing is being checked."""

    def __init__(self):
        self.restart = threading.Event()
        self.next_check = time.monotonic() + 300  # not in the rush of signing in

    def due(self):
        return time.monotonic() >= self.next_check

    def check(self, asked=False):
        """asked: someone chose Check for updates, so it goes ahead even with automatic
        updates off, right away, and says what it found."""
        self.next_check = time.monotonic() + UPDATE_CHECK_SECONDS
        kind = update_kind()
        if not kind or (NO_AUTO_UPDATE.exists() and not asked) or not RELEASE_KEYS:
            if asked:
                notifier.tell("Updates come from your package manager",
                              "This copy is updated by your package manager or by hand.", "dialog-information")
            return
        if not asked:
            # Neither ask nor install in the middle of a game: wait it out (in this
            # thread), then go ahead straight away.
            wait_for_free_screen("the update check")
        try:
            # Someone who said no to a version isn't asked again until the next one.
            found = find_update(kind, declined_version() if kind == "package" and not asked else None)
        except Exception as e:  # GitHub's answer is untrusted: any shape it takes is a failed check
            log(f"update check failed: {e}")
            if asked:
                notifier.tell("Couldn't check for updates", html.escape(str(e)), "dialog-warning")
            return
        if found:
            self.install(kind, *found)
        elif asked:
            notifier.tell("No update", f"You're on the latest version ({VERSION}).", "security-high")

    def install(self, kind, version, name, data, page, signed):
        v = "{}.{}.{}".format(*version)
        if kind == "script":
            save_file(INSTALLED_SCRIPT, data)  # first: the marker would announce an update that failed
            UPDATED_MARKER.write_text(v)
        elif kind == "msi":
            msi = DATA_DIR / name
            msi.write_bytes(data)
            UPDATED_MARKER.write_text(v)
            UPDATING_MARKER.write_text(v)
            # It stops this copy and starts the new one; cmd starts it again once the
            # install is done, should that not have worked (a second copy just exits).
            pythonw = Path(sys.executable).with_name("pythonw.exe")
            steps = (f'start "" /wait "{SYSTEM32 / "msiexec.exe"}" /i "{msi}" /qn /norestart'
                     f' & start "" "{pythonw}" "{INSTALLED_SCRIPT}"')
            start_detached(f'"{SYSTEM32 / "cmd.exe"}" /d /s /c "{steps}"')
            log(f"installing version {v}")
            return
        else:
            # Stays up until answered (a passing popup is easy to miss), and reading
            # the release notes doesn't use up the offer.
            while True:
                choice = notifier.notify(f"vt-quarantine {v} is available",
                                         "Installing it asks for your administrator password.",
                                         "critical", "system-software-update",
                                         [("update", "Update"), ("notes", "What's new")])
                if choice != "notes":
                    break
                open_url(release_page(page))
                time.sleep(2)  # so a repeated click doesn't land on the next popup
            if choice == "":
                self.decline(v)
            if choice != "update":
                return  # None (couldn't be shown): offered again at the next check
            if not self.install_package(v, name, data, signed):
                return
            UPDATED_MARKER.write_text(v)
        log(f"updated to version {v}")
        self.restart.set()

    def decline(self, v):
        """Closing the offer (or the password prompt) means no to this version."""
        log(f"version {v} declined; the next release will be offered")
        try:
            save_file(DECLINED_UPDATE, v)
        except OSError as e:
            log(f"could not save that: {e}")

    def install_package(self, v, name, data, signed):
        folder = Path(tempfile.mkdtemp(prefix="vt-quarantine-update-"))
        try:
            files = [folder / name, folder / "SHA256SUMS", folder / "SHA256SUMS.sig"]
            for path, content in zip(files, (data, *signed)):
                path.write_bytes(content)
            r = subprocess.run(["pkexec", PACKAGED_PROGRAM, "--install-update", *map(str, files)],
                               capture_output=True, text=True)
            # The password prompt was closed: 126, or (KDE's prompt) 127 "Not authorized".
            if r.returncode == 126 or r.returncode == 127 and "Not authorized" in r.stderr:
                self.decline(v)
                return False
            if r.returncode:
                log(f"package update failed: {r.stderr.strip()[-500:]}")
                notifier.notify("Update not installed", "It failed; vt-quarantine will try "
                                "again tomorrow.", "normal", "dialog-error")
                return False
            return True
        except OSError as e:
            log(f"package update failed: {e}")
            return False
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class FileWatch:
    """Notices this program's own file being replaced (a Linux package upgraded by hand
    keeps the old copy running), so run() can restart into it like after an update. Only
    once the new file has stopped changing for a check, and only if it compiles."""

    CHECK_SECONDS = 10

    def __init__(self, path=None):
        self.path = Path(path or __file__).resolve()
        self.seen = self.stamp()
        self.settling = None
        self.next_check = time.monotonic() + self.CHECK_SECONDS

    def stamp(self):
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return st.st_ino, st.st_size, st.st_mtime_ns

    def replaced(self):
        if time.monotonic() < self.next_check:
            return False
        self.next_check = time.monotonic() + self.CHECK_SECONDS
        now = self.stamp()
        if now is None or now == self.seen:
            self.settling = None
            return False
        if now != self.settling:
            self.settling = now  # still being written, maybe: look again next time
            return False
        self.seen = now
        try:
            compile(self.path.read_bytes(), str(self.path), "exec")
        except (OSError, SyntaxError, ValueError) as e:
            log(f"this program was replaced, but the new copy doesn't load ({e}); not restarting")
            return False
        return True


def restart(lock):
    """Run the updated program in place of this one."""
    script = str(Path(__file__).resolve())
    if WINDOWS:
        lock.close()  # so the new copy can take it
        start_detached([sys.executable, script])
        os._exit(0)
    # Same process, so systemd and launchd keep tracking it; the lock file
    # descriptor isn't inherited, so the new program takes the lock afresh.
    os.execv(sys.executable, [sys.executable, script])  # noqa: S606  # nosec B606


def set_auto_update(state):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    for marker, wanted in ((NO_AUTO_UPDATE, state == "off"), (QUIET_UPDATES, state == "quiet")):
        if wanted:
            marker.touch()
        else:
            marker.unlink(missing_ok=True)
    if state == "off":
        print("Automatic updates are off. vt-quarantine won't contact GitHub.")
    elif state == "quiet":
        print("Automatic updates are on, without a notification when one is installed.\n"
              "(A Linux package still asks first: installing it needs your password.)")
    else:
        print("Automatic updates are on: vt-quarantine checks GitHub for a new release once a day.")
    if update_kind() is None:
        print("(This copy doesn't update itself: it's a development checkout or wasn't set up "
              "with --install or an installer.)")


def tell_updated():
    if QUIET_UPDATES.exists():
        return
    # After waiting out a fullscreen window, make sure it's seen.
    urgency = "normal" if wait_for_free_screen("the update note") else "low"
    notifier.notify(f"vt-quarantine updated to {VERSION}", "", urgency, "system-software-update",
                    expire=6000)
