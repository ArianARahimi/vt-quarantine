#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Files ---------------------------------------------------------------------

def _open_nofollow(path):
    if not hasattr(os, "O_NOFOLLOW"):  # Windows
        if os.path.islink(path):
            raise OSError(f"refusing to follow symbolic link {path}")
        try:
            return open(path, "rb")
        except OSError as e:
            # The C runtime calls every Windows error it has no name for EINVAL, Microsoft
            # Defender's block included: Windows itself says which it was.
            code = win32_open_error(path) if e.errno == errno.EINVAL else 0
            if code:
                blocked = OSError(e.errno, e.strerror, str(path))
                blocked.winerror = code
                raise blocked from e
            raise
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb")


def win32_open_error(path):
    """Windows: the error opening path for reading gives (0 if it opens)."""
    import ctypes
    from ctypes import wintypes as w
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = w.HANDLE
    kernel32.CreateFileW.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE)
    kernel32.CloseHandle.argtypes = (w.HANDLE,)
    handle = kernel32.CreateFileW(str(path), 0x80000000, 7, None, 3, 0, None)  # GENERIC_READ, share all, OPEN_EXISTING
    if handle == w.HANDLE(-1).value:
        return ctypes.get_last_error()
    kernel32.CloseHandle(handle)
    return 0


def open_nofollow(path):
    """Open a quarantined file for reading, refusing a symlink swapped in after the
    directory scan. A locked file is unlocked just long enough to open it; what's
    already open stays readable."""
    try:
        return _open_nofollow(path)
    except PermissionError:
        unlock_file(path)
        try:
            return _open_nofollow(path)
        finally:
            lock_file(path)


# Files waiting in quarantine are locked, so nothing opens them by accident (the
# browser's list of downloads, a double-click, a thumbnail) until they're cleared.
UMASK = os.umask(0o022)
os.umask(UMASK)
EVERYONE = "*S-1-1-0"  # Windows: deny reading to everyone, this user included
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def lock_file(path):
    try:
        if WINDOWS:
            subprocess.run([str(SYSTEM32 / "icacls.exe"), str(path), "/deny", f"{EVERYONE}:(RD)"], capture_output=True,
                           check=True, creationflags=NO_WINDOW)
        elif stat.S_ISREG(os.lstat(path).st_mode):
            os.chmod(path, 0)
    except (OSError, subprocess.CalledProcessError) as e:
        log(f"could not lock {path.name}: {e}")


def unlock_file(path):
    try:
        if WINDOWS:
            subprocess.run([str(SYSTEM32 / "icacls.exe"), str(path), "/remove:d", EVERYONE], capture_output=True,
                           check=True, creationflags=NO_WINDOW)
        elif stat.S_ISREG(os.lstat(path).st_mode):
            os.chmod(path, 0o666 & ~UMASK)
    except (OSError, subprocess.CalledProcessError) as e:
        log(f"could not unlock {path.name}: {e}")


def unlock_quarantine(keep=frozenset()):
    """Unlock everything still in quarantine (uninstall, quit), except the paths in keep."""
    with contextlib.suppress(OSError), os.scandir(QUARANTINE) as entries:
        for entry in entries:
            if entry.is_file(follow_symlinks=False) and Path(entry.path) not in keep:
                unlock_file(Path(entry.path))


def make_quarantine():
    """The quarantine folder, readable only by this user (on Windows the Downloads
    folder it lives in already is) and hidden (the dot already does that elsewhere)."""
    QUARANTINE.mkdir(parents=True, exist_ok=True)
    if not WINDOWS:
        os.chmod(QUARANTINE, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions  # owner only
        return
    set_hidden(QUARANTINE, True)


def set_hidden(path, hidden):
    """Windows: hide or show a file or folder in Explorer."""
    import ctypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFileAttributesW.restype = ctypes.c_uint32
    attrs = kernel32.GetFileAttributesW(str(path))
    if attrs == 0xFFFFFFFF or bool(attrs & 2) == hidden:
        return
    if not kernel32.SetFileAttributesW(str(path), attrs | 2 if hidden else attrs & ~2):
        log(f"could not {'hide' if hidden else 'show'} {path} (error {ctypes.get_last_error()})")


def signature(path):
    """Changes whenever the file's contents may have changed."""
    st = os.stat(path, follow_symlinks=False)
    return st.st_size, st.st_mtime_ns, st.st_ino


def retry_locked(action):
    """Windows won't move or delete a file that another program (the browser,
    an antivirus scan) still has open, so give it a moment to let go."""
    for attempt in range(15):
        try:
            return action()
        except PermissionError:
            if not WINDOWS or attempt == 14:
                raise
            time.sleep(2)


def sha256(path, opener=None):
    h = hashlib.sha256()
    with (opener or open_nofollow)(path) as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def same_contents(path, sha):
    """Does path (not a link) still hold the contents with this SHA-256?"""
    try:
        return sha256(path, _open_nofollow) == sha
    except OSError:
        return False


def partial_nearby(folder):
    """Any download still in progress in this folder."""
    try:
        return any(e.name.lower().endswith(PARTIAL_SUFFIXES) for e in os.scandir(folder))
    except OSError:
        return False


def stat_sig(path):
    """(size, mtime_ns) of path, or None if it isn't there."""
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_size, st.st_mtime_ns


def wait_complete(path):
    """Wait until the browser has finished writing; False if the file went away."""
    part = path.with_name(path.name + ".part")
    last, empty_for, part_last = None, 0, None
    while True:
        try:
            st = path.stat()
        except FileNotFoundError:
            return False
        sig = (st.st_size, st.st_mtime_ns)
        # Firefox makes an empty placeholder, and its .part may have a random name
        # (when the name came from a redirect), so an empty file waits for every
        # partial download here, and a while longer. A file with contents waits for
        # its .part only while that is still being written: a finished download with
        # a "name.part" file beside that never changes is checked like any other.
        part_sig, part_was = stat_sig(part), part_last
        part_last = part_sig
        busy = (part_sig is not None and (st.st_size == 0 or part_sig != part_was)) or \
            (st.st_size == 0 and partial_nearby(path.parent))
        empty_for = empty_for + STABLE_SECONDS if sig == last and st.st_size == 0 else 0
        if not busy and sig == last and (st.st_size or empty_for >= EMPTY_SECONDS):
            return True
        last = None if busy else sig
        # Browsers only give a download its own name once it's finished; waiting for
        # it to stop changing is for anything else that saves there.
        time.sleep(STABLE_SECONDS)


FICLONE = 0x40049409  # Linux: share the data with a new file (Btrfs, XFS), no copying
RELEASED = {}  # files this program just moved out of quarantine -> when: not taken in again
RELEASED_LOCK = threading.Lock()
RELEASED_SECONDS = 60  # a released file turns up in the next look or two, if at all
RELEASED_SHAS = DATA_DIR / "cleared.json"  # contents released as clean: taken in again, they'd only come back
OLD_RELEASED_SHAS = DATA_DIR / "released.json"  # the earlier list, which also held flagged and marked-safe files
RELEASED_SHAS_MAX = 1000
ORIGINS_LOCK = threading.Lock()


def note_released(path):
    with RELEASED_LOCK:
        RELEASED[path] = time.monotonic()


def forget_released(path):
    with RELEASED_LOCK:
        RELEASED.pop(path, None)


def just_released(path):
    """Moved out of quarantine by this program a moment ago."""
    now = time.monotonic()
    with RELEASED_LOCK:
        for p in [p for p, t in RELEASED.items() if now - t > RELEASED_SECONDS]:
            del RELEASED[p]
        return path in RELEASED


def read_released_shas():
    """{sha: when it was cleared}, oldest first."""
    try:
        data = json.loads(RELEASED_SHAS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if isinstance(data, list):  # the earlier list had no times: each counts as long ago
        return {x: 0 for x in data if isinstance(x, str)}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, (int, float))}


def remember_released(sha):
    with ORIGINS_LOCK:
        shas = read_released_shas()
        shas.pop(sha, None)
        shas[sha] = int(time.time())
        save_file(RELEASED_SHAS, json.dumps(dict(list(shas.items())[-RELEASED_SHAS_MAX:])))


def prune_origins():
    """At start: forget where files came from that are no longer in quarantine
    (deleted by hand, or the program stopped while taking one in)."""
    with ORIGINS_LOCK:
        data = read_origins()
        kept = {name: folder for name, folder in data.items() if (QUARANTINE / name).exists()}
        if kept != data:
            save_file(ORIGINS, json.dumps(kept))


def read_origins():
    try:
        data = json.loads(ORIGINS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def set_origin(name, folder):
    """Remember (or with folder None, forget) where a file in quarantine came from."""
    with ORIGINS_LOCK:
        data = read_origins()
        if folder is None:
            if data.pop(name, None) is None:
                return
        else:
            data[name] = str(folder)
        save_file(ORIGINS, json.dumps(data))


def fit_name(folder, name, n=0):
    """name, or "name (n)" for n > 0, with the part before the extension cut short so it
    fits in folder: 255 bytes on Linux and macOS, and on Windows also a whole path under
    260 characters (what Explorer and most programs can still open)."""
    stem, suffix = Path(name).stem, Path(name).suffix
    number = f" ({n})" if n else ""

    def fits(candidate):
        if WINDOWS:
            return len(candidate) <= 255 and len(str(folder / candidate)) < 260
        return len(os.fsencode(candidate)) <= 255
    while stem and not fits(stem + number + suffix):
        stem = stem[:-1]
    while len(suffix) > 1 and not fits(stem + number + suffix):  # an extension too long to leave room
        suffix = suffix[:-1]
    if WINDOWS:  # Windows drops a dot or space at the end: the file would get another name
        suffix = suffix.rstrip(". ")
        if not suffix:
            stem = stem.rstrip(". ")
    return stem + number + suffix


def free_quarantine_name(name):
    """A path in quarantine that no file has and no origin record holds."""
    origins = read_origins()
    n = 0
    while True:
        dest = QUARANTINE / fit_name(QUARANTINE, name, n)
        if not os.path.lexists(dest) and dest.name not in origins:
            return dest
        n += 1


def lift_nested(folder):
    """Bring finished files in a subfolder of quarantine (a browser extension can
    download into one) up to its top level, where they're checked like any other."""
    for root, _, files in os.walk(folder):
        root = Path(root)
        if partial_nearby(root):  # still downloading here (Firefox's empty placeholder too)
            continue
        for name in files:
            src = root / name
            try:
                st = os.lstat(src)
            except OSError:
                continue
            if not is_candidate(name) or not stat.S_ISREG(st.st_mode) or not st.st_size:
                continue
            dest = free_quarantine_name(name)
            try:
                os.link(src, dest, follow_symlinks=False)  # never replaces a file
            except OSError:  # no hard links here: a move to the free name, if still free
                with contextlib.suppress(OSError):
                    rename_new(src, dest)
                continue
            try:
                os.unlink(src)
            except OSError:  # still open (Windows): tried again next look
                dest.unlink(missing_ok=True)
                continue
            log(f"took {src.relative_to(QUARANTINE)} up to the quarantine folder")


def release_dir(path):
    """Where a file goes out of quarantine: the folder it was taken from, if that's
    still one of the folders watched for it (a tampered record can't point anywhere
    else), or Downloads."""
    origin = read_origins().get(path.name)
    if origin:
        folder = Path(origin)
        if folder in watched_folders(any_mode=True) and folder.is_dir():
            return folder
    return RELEASE_DIR


def place_name(folder):
    return "Downloads" if folder == RELEASE_DIR else folder.name


def copy_out(path, folder, suffix=""):
    """A new file in folder holding what path holds right now: (the file, its SHA-256).
    A program that still has path open goes on writing to the old file, not this one."""
    fd, tmp = tempfile.mkstemp(prefix=".vtq-", suffix=suffix, dir=folder)
    tmp = Path(tmp)
    try:
        with os.fdopen(fd, "w+b") as out, open_nofollow(path) as src:
            try:
                if not sys.platform.startswith("linux"):
                    raise OSError
                import fcntl
                fcntl.ioctl(out.fileno(), FICLONE, src.fileno())
            except OSError:
                shutil.copyfileobj(src, out, 1 << 20)
            out.seek(0)  # hashed as it landed, whichever way it got there
            h = hashlib.sha256()
            for chunk in iter(lambda: out.read(1 << 20), b""):
                h.update(chunk)
        shutil.copystat(path, tmp, follow_symlinks=False)  # times, and on Linux where it came from
        if MACOS:
            copy_mac_attributes(path, tmp)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return tmp, h.hexdigest()


def copy_mac_attributes(path, copy):
    """macOS: what the download carries along (where it's from, when), and above all
    the mark Gatekeeper goes by: without that one the copy isn't handed out."""
    xattr = "/usr/bin/xattr"
    listed = subprocess.run([xattr, str(path)], capture_output=True, text=True, check=True).stdout
    for name in listed.splitlines():
        must = name == "com.apple.quarantine"  # others may be the system's own to set
        value = subprocess.run([xattr, "-px", name, str(path)], capture_output=True, text=True, check=must)
        if value.returncode == 0:
            try:  # (a value too big for a command line can't be passed on)
                subprocess.run([xattr, "-wx", name, "".join(value.stdout.split()), str(copy)],
                               capture_output=True, check=must)
            except OSError:
                if must:
                    raise


_rename_noreplace = None


def rename_new(src, dest):
    """Rename that never replaces a file: FileExistsError if dest is taken, even by one that
    turned up a moment ago (the user's own, a browser's placeholder). A filesystem that can't
    promise that (some network drives) gets a check just before."""
    global _rename_noreplace
    if not WINDOWS:  # (Windows' rename refuses a taken name by itself)
        import ctypes
        if _rename_noreplace is None:
            libc = ctypes.CDLL(None, use_errno=True)
            if MACOS:  # renamex_np(from, to, RENAME_EXCL)
                fn = libc.renamex_np
                fn.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
                _rename_noreplace = lambda a, b: fn(a, b, 0x4)  # noqa: E731
            else:  # renameat2(AT_FDCWD, from, AT_FDCWD, to, RENAME_NOREPLACE)
                fn = libc.renameat2
                fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
                _rename_noreplace = lambda a, b: fn(-100, a, -100, b, 1)  # noqa: E731
        if _rename_noreplace(os.fsencode(src), os.fsencode(dest)) == 0:
            return
        err = ctypes.get_errno()
        if err not in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise OSError(err, os.strerror(err), str(src), None, str(dest))
    if os.path.lexists(dest):
        raise FileExistsError(errno.EEXIST, "File exists", str(dest))
    os.rename(src, dest)


def move_new(src, folder, name, taken=lambda n: False):
    """Linux/macOS: move src into folder as name, or "name (1)" and so on, never replacing a
    file that turns up meanwhile (a hard link only takes a free name). Returns where it went."""
    n = 0
    while True:
        dest = folder / fit_name(folder, name, n)
        n += 1
        if taken(dest.name) or os.path.lexists(dest):
            continue
        note_released(dest)
        try:
            os.link(src, dest, follow_symlinks=False)
        except FileExistsError:
            forget_released(dest)
            continue
        except OSError:  # no hard links here (FAT, some network drives): a move to the free name
            try:
                rename_new(src, dest)
            except FileExistsError:
                forget_released(dest)
                continue
            return dest
        os.unlink(src)
        return dest


def win_move(src, dest):
    """Windows: move a file, across drives too, keeping its streams (the mark that it
    came from the internet lives in one; a plain copy would drop it)."""
    import ctypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    if not kernel32.MoveFileExW(str(src), str(dest), 0x2):  # MOVEFILE_COPY_ALLOWED
        raise ctypes.WinError(ctypes.get_last_error())


def nobody_has_open(path):
    """Windows: raises (PermissionError) while any program has the file open. One that
    opened it allowing others to delete it could be moved along with its file, and go
    on writing to it in Downloads."""
    import ctypes
    from ctypes import wintypes as w
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = w.HANDLE
    kernel32.CreateFileW.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE)
    kernel32.CloseHandle.argtypes = (w.HANDLE,)
    # GENERIC_READ, shared with no one, OPEN_EXISTING
    handle = kernel32.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)
    if handle in (None, w.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel32.CloseHandle(handle)


def release(path, sha=None, clean=False):
    """Move a file to Downloads, or back to the folder it was taken from. None (and it
    stays) if it no longer holds what was checked (sha). What arrives is a copy made
    and hashed here, so nothing that still has the download open can add to it
    afterwards. Windows moves the file itself (a copy would lose the mark that it came
    from the internet), once no program has it open."""
    folder = release_dir(path)
    dest = folder / fit_name(folder, path.name)
    n = 1
    while WINDOWS and dest.exists():
        dest = folder / fit_name(folder, path.name, n)
        n += 1
    if WINDOWS:
        note_released(dest)  # (a move there refuses a name that's taken)
    unlock_file(path)
    try:
        if WINDOWS:
            copied = retry_locked(lambda: sha256(path)) if sha else None
            changed = sha and copied != sha
            if not changed:
                retry_locked(lambda: (nobody_has_open(path), win_move(path, dest)))
        else:
            tmp, copied = copy_out(path, folder)
            changed = sha and copied != sha
            if changed:
                tmp.unlink()
            else:
                try:
                    dest = move_new(tmp, folder, path.name)
                except BaseException:
                    tmp.unlink(missing_ok=True)  # no hidden copy left behind in the folder
                    raise
                path.unlink()
    except BaseException:
        forget_released(dest)
        lock_file(path)
        raise
    if changed:
        forget_released(dest)
        lock_file(path)
        log(f"{path.name} changed after it was checked, checking again")
        return None
    set_origin(path.name, None)
    if copied and clean:  # only a clean verdict may skip the lookup next time
        try:
            remember_released(copied)
        except OSError as e:
            log(f"could not note {path.name} as cleared: {e}")
    log(f"moved {path.name} to {dest}")
    return dest


def delete(path):
    retry_locked(lambda: path.unlink(missing_ok=True))
    if path.parent == QUARANTINE:
        set_origin(path.name, None)
    log(f"deleted {path.name}")


DOCUMENTS_WARNING = (
    "Documents VirusTotal has never seen (PDF, Word, Excel, PowerPoint and similar) will be uploaded "
    "without asking.\n\nAnything uploaded to VirusTotal can be searched and downloaded by its paid "
    "subscribers: companies and researchers around the world. A tax return, bank statement, contract, "
    "medical record, ID scan or résumé uploaded this way can be read by strangers, and you can't delete "
    "it afterwards.\n\nLeave this off if you ever download documents with personal details.")


def upload_documents():
    return UPLOAD_DOCUMENTS.exists()


def set_upload_documents(on):
    if on:
        save_file(UPLOAD_DOCUMENTS, "")
    else:
        UPLOAD_DOCUMENTS.unlink(missing_ok=True)


def documents_note():
    """Once ever: unknown documents are asked about, and why that's the default. Up
    until OK is pressed: on Windows a message box, since a toast cuts the text short."""
    if DOCUMENTS_NOTE_SHOWN.exists():
        return
    cli = "run “vt-quarantine --upload-documents on”"
    where = "tray icon → Upload unknown documents" if WINDOWS else cli if MACOS else \
        f"tray icon → Upload unknown documents, or {cli}"  # GNOME may have no tray
    summary = "Documents aren't uploaded without asking"
    body = ("When VirusTotal hasn't seen a document (PDF, Word, Excel and similar), you're asked before it's "
            "uploaded. Uploads can be searched and downloaded by VirusTotal's paid subscribers, so don't upload "
            f"anything with personal details. To upload documents without being asked: {where}.")
    try:
        wait_for_free_screen("the documents note")
        if WINDOWS:
            windows_message_box(body, summary)
        elif notifier.notify(summary, body, "critical", "dialog-information", [("ok", "OK")]) is None:
            return  # not seen: shown next time
        save_file(DOCUMENTS_NOTE_SHOWN, "")
    except Exception as e:
        log(f"documents note failed: {e}")


def should_auto_upload(path):
    # By name only: a private script saved as .txt asks first, whatever its first bytes.
    suffix = path.suffix.lower()
    return suffix in AUTO_UPLOAD_EXT or (suffix in DOCUMENT_EXT and upload_documents())


def flagged_by(results):
    """(engine, what it calls the file) for each engine that flags it."""
    return [(eng, r.get("result") or r["category"]) for eng, r in (results or {}).items()
            if r.get("category") in ("malicious", "suspicious")]


def counts(stats):
    """Malicious, suspicious and total engine counts of an analysis."""
    total = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    return stats.get("malicious", 0), stats.get("suspicious", 0), total


def verdict_line(name, stats, results):
    """One log line: the counts and which engines flag the file."""
    bad, sus, total = counts(stats)
    flagged = "; ".join(f"{eng}: {label}" for eng, label in flagged_by(results))
    return f"verdict on {name}: {bad}/{total} malicious, {sus} suspicious" + (f" ({flagged})" if flagged else "")


def classify(stats, tags, first_seen=None):
    """clean, flagged, no_engines, few_engines (most gave up or can't read the file: a
    file padded to be huge gets past them that way), encrypted (engines can't see
    inside a password-protected archive) or new (first seen on VirusTotal under a day
    ago: malware is often uploaded by its maker before engines know it). In the last
    three, 0 detections means little."""
    bad, sus, total = counts(stats)
    if not total:
        return "no_engines"
    if bad or sus:
        return "flagged"
    gave_up = sum(stats.get(k, 0) for k in ("timeout", "confirmed-timeout", "failure"))
    if total < MIN_ENGINES or gave_up > total:
        return "few_engines"
    if "encrypted" in (tags or ()):
        return "encrypted"
    if first_seen and time.time() - first_seen < NEW_SECONDS:
        return "new"
    return "clean"


def detection_summary(stats, results):
    bad, sus, total = counts(stats)
    lines = [f"<b>{bad}/{total}</b> engines say malicious" + (f", {sus} suspicious" if sus else "")]
    flagged = flagged_by(results)
    for eng, label in flagged[:6]:
        lines.append(f"• {html.escape(eng)}: {html.escape(label)}")
    if len(flagged) > 6:
        lines.append(f"• …and {len(flagged) - 6} more")
    return bad, sus, total, "\n".join(lines)


def is_candidate(name):
    lower = name.lower()
    return not (lower.endswith(PARTIAL_SUFFIXES) or lower in IGNORED_NAMES or CHROMIUM_PENDING.fullmatch(lower))


SAFE_LIST = CONFIG_DIR / "marked-safe"


def marked_safe(sha):
    """Was this exact file (by SHA-256) marked safe before?"""
    try:
        # (Windows wrote names in its code page before: the digests read the same either way.)
        lines = SAFE_LIST.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    return any(line.split(maxsplit=1)[:1] == [sha] for line in lines)


def remember_safe(sha, name):
    SAFE_LIST.parent.mkdir(parents=True, exist_ok=True)
    with open(SAFE_LIST, "a", encoding="utf-8", errors="backslashreplace") as f:
        f.write(f"{sha}  {' '.join(name.split())}\n")
        f.flush()
        os.fsync(f.fileno())


def tell_moved(summary, body, dest):
    notifier.tell(summary, body, "security-high", [("folder", "Open folder")],
                  lambda key: show_in_folder(dest))


def lookup(name, sha, queued=None):
    """VirusTotal's file object once it has a finished analysis, or None if VT doesn't
    know the file. While VT still has it queued, calls queued() once and keeps asking."""
    deadline = time.monotonic() + ANALYSIS_TIMEOUT
    while time.monotonic() < deadline:
        r = vt("GET", f"/files/{sha}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        attrs = r.json()["data"]["attributes"]
        # A file still queued on VT has all-zero stats and no analysis date.
        if attrs.get("last_analysis_date"):
            return refreshed(name, sha, attrs)
        if queued:
            log(f"{name} is known to VT but not analysed yet, waiting")
            queued()
            queued = None
        time.sleep(QUEUED_RECHECK_SECONDS)
    raise RuntimeError("VirusTotal has no finished analysis yet")


def refreshed(name, sha, attrs):
    """attrs as they are, after asking VirusTotal to rescan a clean verdict that's old:
    VT doesn't rescan by itself, and engines may have learned about the file since.
    The file isn't held for it (a free key's rescan can take hours); the next lookup
    of the file gets the new verdict."""
    days = int((time.time() - attrs["last_analysis_date"]) // 86400)
    bad, sus, total = counts(attrs["last_analysis_stats"])
    if days < STALE_DAYS or bad or sus or not total:
        return attrs
    log(f"{name}: VirusTotal's verdict is {days} days old, asking for a rescan for next time")
    try:
        vt("POST", f"/files/{sha}/analyse").raise_for_status()
    except Exception as e:
        log(f"rescan request for {name} failed: {e}")
    return attrs


def wait_analysis(analysis, name):
    """Wait for an analysis (upload or rescan) to finish: (stats, results)."""
    deadline = time.monotonic() + ANALYSIS_TIMEOUT
    status = None
    delay = ANALYSIS_POLL_SECONDS
    while time.monotonic() < deadline:
        time.sleep(delay)
        delay = min(delay * 2, ANALYSIS_POLL_MAX)
        r = vt("GET", f"/analyses/{analysis}")
        if r.status_code == 404:  # VirusTotal can take a moment to list a new analysis
            log(f"analysis of {name}: not listed yet")
            continue
        r.raise_for_status()
        attrs = r.json()["data"]["attributes"]
        if attrs["status"] != status:
            status = attrs["status"]
            log(f"analysis of {name}: {status}")
        if attrs["status"] == "completed":
            return attrs["stats"], attrs.get("results")
    raise RuntimeError("VirusTotal analysis timed out")


def upload(path, sha):
    """Upload a file and wait for its analysis: (stats, results, tags)."""
    log(f"uploading {path.name}")
    url = "/files"
    if path.stat().st_size > DIRECT_UPLOAD_MAX:
        r = vt("GET", "/files/upload_url")
        r.raise_for_status()
        url = r.json()["data"]
    r = vt("POST", url, upload=path)
    r.raise_for_status()
    log(f"uploaded {path.name}, waiting for analysis")
    stats, results = wait_analysis(r.json()["data"]["id"], path.name)
    # The analysis object has no tags; the file object says if it is encrypted.
    r = vt("GET", f"/files/{sha}")
    r.raise_for_status()
    return stats, results, r.json()["data"]["attributes"].get("tags")


class Quarantine:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = set()  # being processed
        self.waiting = set()  # of those, still being written: not locked or checked yet
        self.held = set()    # waiting on the user, notification dismissed
        self.flagged = set()  # flagged, waiting on the user: stays locked through a quit
        self.asking = threading.Lock()  # one question on screen at a time

    def scan(self):
        if not QUARANTINE.is_dir():
            log("the quarantine folder was deleted: making it again")
            make_quarantine()
        for entry in os.scandir(QUARANTINE):
            if entry.is_dir(follow_symlinks=False):
                lift_nested(Path(entry.path))  # checked from the top level on the next look
                continue
            if not is_candidate(entry.name) or not entry.is_file(follow_symlinks=False):
                continue
            path = Path(entry.path)
            with self.lock:
                if path in self.active or path in self.held:
                    continue
                self.active.add(path)
                self.flagged.discard(path)  # a new file at an old flagged path
            try:
                threading.Thread(target=self.handle, args=(path,), daemon=True).start()
            except RuntimeError:  # no thread to be had right now: taken up again next look
                with self.lock:
                    self.active.discard(path)
                raise
        with self.lock:
            self.held = {p for p in self.held if p.exists()}

    def handle(self, path):
        hold = False
        try:
            with self.lock:
                self.waiting.add(path)
            try:
                done = wait_complete(path)
            finally:
                with self.lock:
                    self.waiting.discard(path)
            if done:
                lock_file(path)
                hold = self.check(path)
        except Exception as e:
            if defender_blocked(e, path, "It stays in quarantine; "):
                hold = True  # without a question: nothing here can open it, and no Retry would help
            elif not os.path.lexists(path):
                log(f"{path.name} went away while it was checked ({e})")
            else:
                log(f"error on {path.name}: {e}")
                hold = self.ask(path, None, "Scan failed", f"{html.escape(path.name)}\n{html.escape(str(e))}",
                                "dialog-error", [("retry", "Retry")])
        finally:
            with self.lock:
                self.active.discard(path)
                if hold and path.exists():
                    self.held.add(path)

    @staticmethod
    def scanning(path, sha, note=""):
        return Progress("Scanning on VirusTotal", f"{html.escape(path.name)} stays in quarantine until "
                        f"the scan finishes{note}.", sha)

    def check(self, path):
        """Returns True if the file was left in quarantine for the user."""
        sig = signature(path)
        sha = sha256(path)
        log(f"checking {path.name} {sha}")
        progress = None

        def queued():
            nonlocal progress
            progress = self.scanning(path, sha)

        try:
            attrs = lookup(path.name, sha, queued)
            if attrs is None:
                return self.unknown(path, sha, sig)
            return self.verdict(path, sha, sig, attrs["last_analysis_stats"],
                                attrs.get("last_analysis_results"), attrs.get("tags"),
                                attrs.get("first_submission_date"))
        finally:
            if progress:
                progress.close()

    def unknown(self, path, sha, sig):
        name = html.escape(path.name)
        size = path.stat().st_size
        if size > UPLOAD_MAX:
            return self.no_verdict(path, sha, sig, "Not on VirusTotal",
                            f"{name} is unknown and too large to upload ({size // 1024**2} MB).",
                            "dialog-warning", report=False)
        auto = should_auto_upload(path)
        if auto and not auto_uploads.take():
            log(f"{path.name}: {AUTO_UPLOADS_PER_HOUR} automatic uploads in the last hour, asking first")
            auto = False
        if not auto:
            choice = self.no_verdict(path, sha, sig, "Not on VirusTotal",
                              f"{name} is unknown to VirusTotal. Uploaded files can be searched and "
                              "downloaded by VirusTotal's paid subscribers. Don't upload anything with "
                              "personal details. Are you sure you wish to proceed?",
                              "dialog-question", [("upload", "Upload")], report=False)
            if choice != "upload":
                return choice
        progress = self.scanning(path, sha, " (usually a few minutes)")
        try:
            stats, results, tags = upload(path, sha)
        finally:
            progress.close()
        # Unknown until this upload: as new as a file can be, so 0 detections is no verdict.
        return self.verdict(path, sha, sig, stats, results, tags, time.time())

    def verdict(self, path, sha, sig, stats, results, tags=None, first_seen=None):
        """first_seen: when VirusTotal first saw the file (now, for one just uploaded)."""
        log(verdict_line(path.name, stats, results))
        bad, _, total, body = detection_summary(stats, results)
        name = html.escape(path.name)
        kind = classify(stats, tags, first_seen)
        if kind == "no_engines":
            return self.no_verdict(path, sha, sig, "No engines could scan this file",
                                   f"{name} got no verdict from any engine.", "dialog-warning")
        if kind == "few_engines":
            return self.no_verdict(path, sha, sig, "Too few engines scanned this file",
                                   f"{name} was only scanned by {total} engines; the rest couldn't "
                                   f"(0/{total} means little here).", "dialog-warning")
        if kind == "encrypted":  # a common way to slip malware past scanners
            return self.no_verdict(path, sha, sig, "Encrypted archive",
                                   f"{name} is password-protected, so VirusTotal could not scan its "
                                   f"contents (0/{total} means nothing here).", "dialog-warning")
        if kind == "new":
            hours = int((time.time() - first_seen) // 3600)
            when = f"{hours} h ago" if hours else "within the last hour"
            return self.no_verdict(path, sha, sig, "New to VirusTotal",
                                   f"{name} was first seen by VirusTotal {when}, so engines may not "
                                   f"know it yet (0/{total} means little here).", "dialog-warning")
        if kind == "clean":
            return self.release_unchanged(path, sha, sig, "Clean, moved to {}",
                                          f"{{name}} (0/{total} detections)", clean=True)
        with self.lock:
            self.flagged.add(path)
        held = self.ask(path, sha, f"⚠ Flagged: {path.name}", body, "security-low", flagged=True, detections=bad)
        if held is not True:  # deleted, moved, or changed (checked again)
            with self.lock:
                self.flagged.discard(path)
        return held

    def no_verdict(self, path, sha, sig, summary, body, icon, extra=(), report=True):
        """Ask about a file VirusTotal has no verdict on (unknown, unscannable or
        encrypted), unless it was marked safe before. Only these are remembered:
        a flagged file always warns, so a mis-click can't wave it through for good."""
        if not marked_safe(sha):
            return self.ask(path, sha, summary, body, icon, extra, report)
        log(f"{path.name} was marked safe before")
        return self.release_unchanged(path, sha, sig, "Marked safe before, moved to {}", "{name}")

    @staticmethod
    def release_unchanged(path, sha, sig, summary, body, clean=False):
        """Move a cleared file to Downloads, unless it was written to since it was
        hashed (the verdict is for other contents: the next scan checks it again).
        {name} in body becomes the name it got there, "(1)" and all."""
        if signature(path) != sig:
            log(f"{path.name} changed while being checked, checking again")
        elif dest := release(path, sha, clean):
            tell_moved(summary.format(place_name(dest.parent)), body.format(name=html.escape(dest.name)), dest)
        return False

    def ask(self, *args, **kwargs):
        """Questions come one after another, not all at once: the next is shown as soon
        as the one before is answered (or closed). Files waiting their turn stay
        locked in quarantine."""
        with self.asking:
            return self._ask(*args, **kwargs)

    def _ask(self, path, sha, summary, body, icon, extra=(), report=True, flagged=False, detections=0):
        """Prompt until the user picks an action. Returns True if the file stays held,
        or the chosen extra action key.

        Where there's a VirusTotal report, "Mark as safe" only appears once it has
        been opened, in a new last place, so no button ever moves under the cursor."""
        safe = ("release", "Mark as safe")
        if sha and report:
            actions = [("report", "Show report"), *extra, ("delete", "Delete")]
        else:
            actions = [*extra, ("delete", "Delete"), safe]
        while True:
            choice = notifier.notify(summary, body, "critical", icon, actions)
            if choice == "report":
                open_url(report_url(sha))
                if safe not in actions:
                    actions.append(safe)
                time.sleep(2)  # so a repeated click doesn't land on the next popup
                continue
            if choice == "release" and detections >= CONFIRM_DETECTIONS:
                time.sleep(2)
                # Same three places again: "Move anyway" is where "Mark as safe" was.
                choice = notifier.notify(
                    f"Move {path.name} anyway?",
                    f"<b>{detections}</b> engines say it is malicious. In Downloads it "
                    "opens like any other file.",
                    "critical", icon, [("back", "Back"), ("delete", "Delete"), ("release", "Move anyway")])
                if choice == "back":
                    continue
            if choice == "release":
                dest = release(path, sha)
                if not dest:
                    return False  # changed: picked up again by the next scan
                if flagged:
                    tell_moved(f"Moved to {place_name(dest.parent)}", f"{html.escape(path.name)}\nIt's still flagged: "
                               "if you download it again, you'll be warned again.", dest)
                    return False
                if sha:
                    remember_safe(sha, path.name)
                tell_moved(f"Marked safe, moved to {place_name(dest.parent)}", html.escape(path.name), dest)
                return False
            if choice == "delete":
                delete(path)
                notifier.tell("Deleted", html.escape(path.name), "user-trash-full")
                return False
            if choice == "retry":
                return False  # picked up again by the next scan
            if choice:
                return choice
            log(f"holding {path.name} (notification dismissed)")
            return True


# --- Files saved outside quarantine ---------------------------------------------------
# A Save As box, or a download folder changed in the browser, puts a download straight
# into another folder. Downloads that land in the user's own folders (top level) are
# taken into quarantine at once, checked like any other, and go back to where they were
# saved once they're clean or marked safe ("move", the default). "check" only looks them
# up where they are and warns about flagged ones; "off" leaves them alone.
# Only downloads count, never the user's own files: what the system marks as coming from
# the internet through a browser (Windows, macOS), or what a browser has just finished
# saving (Linux: its "name.part" or ".crdownload" file renamed to the final name).

CLOUD_PLACEHOLDER = 0x1000 | 0x40000 | 0x400000  # Windows: offline, recall on open / on data access
DEFENDER_BLOCKED = (225, 226)  # ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED: what opening it gives


def defender_blocked(error, path, where=""):
    """Say so if error is Windows refusing to open path because Microsoft Defender flagged it."""
    if getattr(error, "winerror", None) not in DEFENDER_BLOCKED:
        return False
    log(f"Microsoft Defender blocked {path}")
    notifier.notify("Blocked by Microsoft Defender", f"{html.escape(path.name)} was found to be a threat and "
                    f"can't be opened. {where}Windows Security has the details.", "critical", "dialog-warning")
    return True
WATCH_MODES = ("move", "check", "off")
# What a download checked where it is (move mode) is told when there's no verdict.
OUTSIDE_NO_VERDICT = {
    "no_engines": ("No engines could scan this file", "no engine on VirusTotal could scan it."),
    "few_engines": ("Too few engines scanned this file", "too few engines on VirusTotal could scan it."),
    "encrypted": ("Encrypted archive", "it's password-protected, so VirusTotal couldn't scan its contents."),
    "new": ("New to VirusTotal", "VirusTotal first saw it under a day ago, so engines may not know it yet."),
}
NO_FOLDER_WATCH = CONFIG_DIR / "no-folder-watch"  # the earlier way to turn it off


def watch_mode():
    try:
        mode = FOLDER_WATCH.read_text().strip()
    except OSError:
        return "off" if NO_FOLDER_WATCH.exists() else "move"
    return mode if mode in WATCH_MODES else "move"


def set_watch_mode(mode):
    save_file(FOLDER_WATCH, mode)
    NO_FOLDER_WATCH.unlink(missing_ok=True)


def watched_folders(any_mode=False):
    """Downloads, the user's own folders, and the folders added in the settings or
    learned from the browsers' last Save As folder. On macOS, Desktop and Documents only
    when allowed in the settings: reading them brings up a permission prompt of their own."""
    if not any_mode and watch_mode() == "off":
        return []
    kinds = ("DOCUMENTS", "MUSIC", "PICTURES", "VIDEOS")
    desktop = [DESKTOP_DIR]
    if MACOS and not MAC_PRIVATE_WATCH.exists():
        kinds, desktop = ("MUSIC", "PICTURES", "VIDEOS"), []
    folders = [RELEASE_DIR, *desktop, *(user_dir(k) for k in kinds)]
    lists = read_watch_list()
    folders += [Path(f) for f in lists["added"] + lists["learned"]]
    return [f for f in dict.fromkeys(folders) if f != QUARANTINE]


def read_watch_list():
    """{"added": [...], "learned": [...]}: folders as strings, oldest first."""
    try:
        data = json.loads(WATCH_LIST.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {k: [f for f in data.get(k, []) if isinstance(f, str)] for k in ("added", "learned")}


def save_watch_list(data):
    save_file(WATCH_LIST, json.dumps(data))


def system_folders():
    if WINDOWS:
        found = [WINDOWS_DIR, HOME / "AppData"]
        for guid in ("905E63B6-C1BF-494E-B29C-65B732D3D21A", "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E",
                     "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"):  # Program Files (x86), ProgramData
            found.append(known_folder(guid, WINDOWS_DIR))
        return found
    found = [Path("/", name) for name in ("bin", "boot", "dev", "etc", "lib", "lib64", "opt", "proc", "root", "sbin",
                                          "srv", "sys", "usr", "var", "tmp", "System", "Library", "Applications",
                                          "private")]
    run = Path("/run")
    return found + [run / name for name in ("user", "lock", "systemd", "dbus")] + [HOME / "Library", HOME / ".config",
                                                                                   HOME / ".local", HOME / ".cache"]


def safe_folder(folder):
    """A folder that may be watched (top level only): an existing folder that isn't the
    system's root, a system folder, vt-quarantine's own or the quarantine folder, or
    inside one of those. The home folder and other drives' roots (a USB stick) may be.
    (A watched folder is where files may be put back.)"""
    try:
        folder = Path(os.path.abspath(folder))
        if not folder.is_dir():
            return False
    except (OSError, ValueError):
        return False
    if folder.parent == folder and (not WINDOWS or folder.drive.lower() == WINDOWS_DIR.drive.lower()):
        return False  # / or C:\
    inside = [folder, *folder.parents]
    for blocked in (QUARANTINE, CONFIG_DIR, DATA_DIR, *system_folders()):
        if blocked in inside:
            return False
    if MACOS and not MAC_PRIVATE_WATCH.exists() and any(p in inside for p in (DESKTOP_DIR, HOME / "Documents")):
        return False  # would bring up a permission prompt nobody asked for
    return True


def add_folder(folder, learned=False):
    """Watch one more folder. Returns why not (a sentence), or None."""
    folder = Path(os.path.abspath(folder))
    if not safe_folder(folder):
        return f"{folder} can't be watched (a system folder, the system's root or not a folder)."
    if folder in watched_folders(any_mode=True):
        return None
    data = read_watch_list()
    if learned:
        data["learned"] = [f for f in data["learned"] if f != str(folder)] + [str(folder)]
    else:
        data["learned"] = [f for f in data["learned"] if f != str(folder)]
        data["added"].append(str(folder))
    while len(data["added"]) + len(data["learned"]) > MAX_EXTRA_FOLDERS:
        if not data["learned"]:
            data["added"].pop()
            return f"At most {MAX_EXTRA_FOLDERS} folders can be added."
        data["learned"].pop(0)  # the oldest learned one makes room
    save_watch_list(data)
    log(f"watching {folder} too ({'learned from a browser' if learned else 'added in the settings'})")
    return None


def forget_folders():
    save_watch_list({"added": [], "learned": []})


def outside_name(name):
    """Worth a look by its name: not hidden, not still downloading."""
    return not name.startswith(".") and is_candidate(name)


def outside_size(st):
    """A regular file's size, or -1: anything else, or a cloud file only listed here
    (reading it would download it)."""
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & CLOUD_PLACEHOLDER:
        return -1
    return st.st_size


def created_ns(st):
    """Windows: when the file was made. A file saved over another is a new file, made
    now, even when its size and modified time copy the old one's."""
    return getattr(st, "st_birthtime_ns", None) or st.st_ctime_ns  # (st_ctime before Python 3.12)


def outside_record(entry, old=None):
    """(size as outside_size gives it, mtime_ns, file id, Windows creation time) of a listed
    file. A file saved over another has a new id (inode, Windows file ID); one edited in
    place keeps it. Costs nothing for a known file: the inode comes with the listing, and
    Windows reads the ID only once size or a time in the listing changed."""
    if old is not None and old[0] != 0:  # (an empty placeholder is always looked at again)
        if not WINDOWS and entry.inode() == old[2]:
            return old
        st = entry.stat(follow_symlinks=False)
        if WINDOWS and (outside_size(st), st.st_mtime_ns, created_ns(st)) == (old[0], old[1], old[3]):
            return old
    else:
        st = entry.stat(follow_symlinks=False)
    if not WINDOWS:
        return outside_size(st), st.st_mtime_ns, st.st_ino, 0
    return outside_size(st), st.st_mtime_ns, os.stat(entry.path, follow_symlinks=False).st_ino, created_ns(st)


def same_file(old, new):
    """Seen before and not saved over (an empty placeholder filled in counts as new)."""
    return old is not None and old[0] != 0 and old[2] == new[2]


def saved_in_place(old, new):
    """Windows: saved over with a new file ID but the old creation time. An app saving a
    document through ReplaceFile does that, and so does a download that deletes the file and
    makes it again within 15 s (NTFS gives the name its creation time back), so it can't
    tell the user's edit from a download."""
    return old is not None and old[0] != 0 and old[3] != 0 and old[3] == new[3]


_getxattr = None


def mac_xattr(path, name):
    """macOS: an extended attribute of path itself (a link isn't followed), or None. Read here:
    starting /usr/bin/xattr for each file of a big copy into a watched folder cost a process each."""
    global _getxattr
    import ctypes
    if _getxattr is None:
        fn = ctypes.CDLL(None, use_errno=True).getxattr
        fn.restype = ctypes.c_ssize_t
        fn.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                       ctypes.c_int)
        _getxattr = fn
    where, key = os.fsencode(path), name.encode()
    size = _getxattr(where, key, None, 0, 0, 1)  # 1: XATTR_NOFOLLOW
    if size < 0:
        return None
    value = ctypes.create_string_buffer(max(size, 1))
    size = _getxattr(where, key, value, size, 0, 1)
    return None if size < 0 else value.raw[:size]


def marked_download(path):
    """Does the system say a browser downloaded this file?"""
    if WINDOWS:
        try:
            with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            return False
        m = re.search(r"^ZoneId=(\d+)", text, re.M)
        if not m or int(m.group(1)) < 3:  # 3: internet, 4: restricted sites
            return False
        # Unpacked by Explorer from a downloaded archive: the archive is named, not a website.
        referrer = re.search(r"^ReferrerUrl=(.*)$", text, re.M)
        return not (referrer and not re.search(r"^HostUrl=", text, re.M)
                    and not referrer.group(1).strip().lower().startswith(("http:", "https:")))
    if MACOS:
        mark = mac_xattr(path, "com.apple.quarantine")
        if mark is None:
            return False
        # "flags;time;agent;id": sandboxed apps mark their own files too, so it takes a
        # known browser as the agent, or a download address (any browser saves one).
        mark = mark.decode("utf-8", "replace")
        agent = mark.split(";")[2].lower().replace(" ", "") if mark.count(";") >= 2 else ""
        if any(key in agent for key, _ in BROWSER_NAMES):
            return True
        return mac_xattr(path, "com.apple.metadata:kMDItemWhereFroms") is not None
    try:
        return bool(os.getxattr(path, "user.xdg.origin.url", follow_symlinks=False))  # Chromium on Linux
    except (OSError, AttributeError):
        return False


def browser_save_folders(file):
    """Folders a browser profile last saved to: Save As, or a download folder of its
    own (not quarantine)."""
    found = []
    try:
        if file.name == "prefs.js":
            prefs = read_prefs(file)
            values = [prefs.get("browser.download.lastDir")]
            if prefs.get("browser.download.folderList") == "2":
                values.append(prefs.get("browser.download.dir"))
            for value in values:
                if value and not is_quarantine(value):
                    folder = json.loads(value)
                    if isinstance(folder, str) and folder:
                        found.append(folder)
        else:
            data = json.loads(file.read_text(encoding="utf-8"))
            for section in ("savefile", "download"):
                folder = (data.get(section) or {}).get("default_directory") if isinstance(data, dict) else None
                if isinstance(folder, str) and folder and not same_path(folder):
                    found.append(folder)
    except (OSError, ValueError, AttributeError):
        return []
    return found


class FinishedDownloads:
    """Linux: files a browser just finished saving in the watched folders, through
    inotify: its partial file ("name.part", ".crdownload", ...) renamed to the final
    name. Firefox-based browsers mark nothing on Linux, so this is how they're seen.
    Their Save As writes straight to the final name instead: those new files are
    noted as written, and only count once the browser's history names them."""

    CLOSE_WRITE, MOVED_FROM, MOVED_TO, CREATE, OVERFLOW, IGNORED = 0x8, 0x40, 0x80, 0x100, 0x4000, 0x8000

    def __init__(self):
        import ctypes
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify isn't available")
        self.folders = {}  # watch descriptor -> folder
        self.partial = {}  # rename cookie -> partial name
        self.done = set()  # finished downloads not looked at yet
        self.created = set()  # new files still being written
        self.written = set()  # new files written in one go, not looked at yet
        self.last_read = time.time()
        self.missed = []  # (from, to): times events were lost in, not looked at yet

    def watch(self, folders):
        for folder in folders:
            if folder not in self.folders.values():
                mask = self.MOVED_FROM | self.MOVED_TO | self.CREATE | self.CLOSE_WRITE
                wd = self.libc.inotify_add_watch(self.fd, os.fsencode(folder), mask)
                if wd >= 0:
                    self.folders[wd] = folder

    def read(self):
        since, self.last_read = self.last_read, time.time()
        while True:
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                return
            pos = 0
            while pos + 16 <= len(data):
                wd, mask, cookie, size = struct.unpack_from("iIII", data, pos)
                name = os.fsdecode(data[pos + 16:pos + 16 + size].rstrip(b"\0"))
                pos += 16 + size
                if mask & self.OVERFLOW:  # thousands of files at once (a copy, an archive unpacked)
                    self.missed.append((since - 1, self.last_read + 1))
                    continue
                folder = self.folders.get(wd)
                if folder is None:
                    continue
                if mask & self.IGNORED:  # the folder is gone (deleted, unmounted): watched again once back
                    del self.folders[wd]
                elif mask & self.MOVED_FROM and name.lower().endswith(PARTIAL_SUFFIXES):
                    self.partial[cookie] = name
                elif mask & self.MOVED_TO and self.partial.pop(cookie, None) is not None and outside_name(name):
                    self.done.add(folder / name)
                elif mask & self.CREATE and outside_name(name):
                    self.created.add(folder / name)
                elif mask & self.CLOSE_WRITE and folder / name in self.created:
                    self.created.discard(folder / name)
                    self.written.add(folder / name)
            if len(self.partial) > 1000:  # renames whose other half was never seen
                self.partial.clear()
            if len(self.created) > 1000:  # files made but never closed after writing
                self.created.clear()
            if len(self.written) > 10000:  # a copy of many files into a watched folder, not Save As
                self.written.clear()

    def take(self):
        done, self.done = self.done, set()
        return done

    def take_written(self):
        written, self.written = self.written, set()
        return written

    def take_missed(self):
        missed, self.missed = self.missed, []
        return missed


def firefox_saves(profile, since):
    """Files a Firefox-family profile recorded as downloads since `since` (epoch
    seconds). The browser keeps its history locked, so a private copy is read."""
    db = profile / "places.sqlite"
    if not db.is_file() or db.stat().st_size > HISTORY_MAX:
        return set()
    import sqlite3
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for old in DATA_DIR.glob("vtq-history-*"):  # left by a copy that was killed midway
        shutil.rmtree(old, ignore_errors=True)
    # Only this user can read it; on disk, since /tmp may be in memory.
    with tempfile.TemporaryDirectory(prefix="vtq-history-", dir=DATA_DIR) as tmp:
        for suffix in ("", "-wal"):
            with contextlib.suppress(FileNotFoundError):
                shutil.copyfile(f"{db}{suffix}", f"{tmp}/places.sqlite{suffix}")
        con = sqlite3.connect(f"file:{tmp}/places.sqlite?mode=ro", uri=True)
        try:
            rows = con.execute(
                "SELECT a.content FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id"
                " WHERE n.name = 'downloads/destinationFileURI' AND a.dateAdded >= ?",
                (int(since * 1_000_000),)).fetchall()
        finally:
            con.close()
    saves = set()
    for (uri,) in rows:
        parts = urllib.parse.urlsplit(uri if isinstance(uri, str) else "")
        if parts.scheme == "file" and parts.netloc in ("", "localhost"):
            saves.add(Path(urllib.parse.unquote(parts.path)))
    return saves


class Outside:
    def __init__(self, q):
        self.q = q          # its questions and ours take turns on screen
        self.seen = {}      # folder -> {name: outside_record} at the last look
        self.queue = Queue()
        self.queued = set()
        self.leftover = {}  # downloads found while the queue was full: offered again next look
        self.full_logged = False
        self.sources = {}   # browser settings file -> its time at the last look
        self.fresh = set()  # folders learned just now: a download already in them counts
        self.finished = None
        self.written = {}   # written in one go -> when to stop asking the history about it
        self.history = {}   # places.sqlite -> (its state, the saves found in it)
        self.in_place = {}  # Windows: saved again keeping the creation time -> True (saved_in_place)
        self.listed = {}    # folder -> (its mtime_ns, when listed, list it again by then, had an empty file)
        self.missed = []    # (from, to, ask the history until): inotify lost events then
        self.missed_found = set()
        if not (WINDOWS or MACOS):
            try:
                self.finished = FinishedDownloads()
            except OSError as e:
                log(f"can't watch folders for finished downloads: {e}")

    def scan(self):
        if watch_mode() == "off":
            self.seen.clear()  # turned on again, what was saved meanwhile isn't new
            self.leftover.clear()
            if self.finished:
                self.finished.read()
                self.finished.take()
            return
        self.learn()
        folders = watched_folders()
        found = []
        if self.finished:
            self.finished.watch(folders)
            self.finished.read()
            for path in self.finished.take():
                try:
                    size = outside_size(os.stat(path, follow_symlinks=False))
                except OSError:
                    continue
                if path.parent in folders and size > 0:
                    found.append(path)
            found += self.browser_saved(folders)
            found += self.saved_while_missed(folders)
        seen = {}
        for folder in folders:
            before = self.seen.get(folder)
            if before is not None and self.unchanged(folder):
                seen[folder] = before
                continue
            try:
                listed = os.stat(folder).st_mtime_ns, time.time()
                with os.scandir(folder) as entries:
                    entries = list(entries)
            except OSError:
                self.listed.pop(folder, None)
                continue
            now = {}
            first_look = before is None and folder in self.fresh
            self.fresh.discard(folder)
            for entry in entries:
                name = entry.name
                if not outside_name(name):
                    continue
                old = before.get(name) if before else None
                try:
                    now[name] = record = outside_record(entry, old)
                except OSError:
                    continue
                # New, saved over a file of the same name, or an empty placeholder just
                # filled in (Firefox makes one when a download starts and renames its .part
                # over it at the end). A file that's edited in place isn't taken again.
                if same_file(old, record) or record[0] <= 0:
                    continue
                path = Path(entry.path)
                if before is not None and marked_download(path):
                    if saved_in_place(old, record):
                        self.in_place[path] = True
                    found.append(path)
                elif first_look and time.time() - record[1] / 1e9 < LEARN_WINDOW and marked_download(path):
                    found.append(path)  # the Save As that taught us this folder
            seen[folder] = now
            self.listed[folder] = (*listed, listed[1] + FULL_LOOK_SECONDS, any(r[0] == 0 for r in now.values()))
        self.seen = seen
        self.listed = {f: v for f, v in self.listed.items() if f in seen}
        leftover, self.leftover = self.leftover, {}
        found = [p for p in leftover if p.parent in folders and os.path.lexists(p)] + found
        for path in dict.fromkeys(found):
            if just_released(path):
                forget_released(path)
                self.in_place.pop(path, None)  # our own release, not a save: no mark for the next file
            elif path not in self.queued and not self.enqueue(path):
                self.leftover[path] = None

    def unchanged(self, folder):
        """Nothing was added, removed or renamed in folder since it was last listed: its modified
        time is the same and was already settled then (FAT keeps it in 2 s steps). Listed again
        anyway while it holds an empty placeholder, and every FULL_LOOK_SECONDS."""
        listed = self.listed.get(folder)
        if not listed or listed[3] or time.time() >= listed[2]:
            return False
        mtime, when = listed[0], listed[1]
        try:
            return os.stat(folder).st_mtime_ns == mtime and when - mtime / 1e9 > SETTLED_SECONDS
        except OSError:
            return False

    def saved_while_missed(self, folders):
        """Downloads the browser's history names that landed while inotify lost events: a
        finished Firefox download there was otherwise never seen. Asked for a while, as the
        history can be written a moment later."""
        now = time.monotonic()
        missed = self.finished.take_missed()
        if missed:
            log("too many changes at once in a watched folder: asking the download history what finished meanwhile")
        self.missed = [m for m in self.missed if m[2] > now] + [(a, b, now + HISTORY_WAIT_SECONDS) for a, b in missed]
        if not self.missed:
            self.missed_found.clear()
            return []
        saves = set()
        for _, profile in firefox_profiles():  # (browsers part, called at run time)
            saves |= self.profile_saves(profile)
        real = {f.resolve(): f for f in folders} if saves else {}
        found = []
        for save in saves:
            path = save if save.parent in folders else real[save.parent] / save.name if save.parent in real else None
            if path is None or path in self.missed_found:
                continue
            try:
                st = os.stat(path, follow_symlinks=False)
            except OSError:
                continue
            # Renamed into place (that sets ctime) while events were lost; nothing empty, no links.
            if outside_size(st) > 0 and any(a <= st.st_ctime <= b for a, b, _ in self.missed):
                self.missed_found.add(path)
                found.append(path)
        return found

    def browser_saved(self, folders):
        """Files written in one go that the browser's history calls downloads (its
        Save As). The history is asked for a while: it can be written a moment later."""
        now = time.monotonic()
        for path in self.finished.take_written():  # (its folder kept as text: a copy of many files is cheap)
            self.written.setdefault(path, (now + HISTORY_WAIT_SECONDS, str(path.parent)))
        watched = {str(f) for f in folders}
        self.written = {p: v for p, v in self.written.items() if v[0] > now and v[1] in watched}
        if not self.written:
            return []
        saves = set()
        # Every profile, not only the set-up ones: one made after setup saves too.
        for _, profile in firefox_profiles():  # (browsers part, called at run time)
            saves |= self.profile_saves(profile)
        # The few saves are looked up among the written files, not the other way round. The history
        # names where a folder really is (behind a link, say).
        real = {f.resolve(): f for f in folders} if saves else {}
        found = list(dict.fromkeys(
            p for p in (s if s in self.written else real[s.parent] / s.name if s.parent in real else None
                        for s in saves) if p is not None and p in self.written))
        for path in found:
            del self.written[path]
        regular = []
        for path in found:
            with contextlib.suppress(OSError):
                if outside_size(os.stat(path, follow_symlinks=False)) > 0:  # no links, nothing empty
                    regular.append(path)
        return regular

    def profile_saves(self, profile):
        """firefox_saves of the last hour, read again only once the history has changed."""
        db = profile / "places.sqlite"
        state = []
        for file in (db, profile / "places.sqlite-wal"):  # recent changes land in -wal first
            try:
                st = file.stat()
                state.append((st.st_mtime_ns, st.st_size))
            except OSError:
                state.append(None)
        state = tuple(state)
        if state[0] is None:
            return set()
        if self.history.get(db, (None,))[0] != state:
            try:
                saves = firefox_saves(profile, time.time() - 3600)
            except Exception as e:  # a history being rewritten, an old format: no saves
                log(f"couldn't read the download history of {profile.name}: {e}")
                saves = set()
            self.history[db] = (state, saves)
        return self.history[db][1]

    def learn(self):
        """Watch the folders the set-up browsers last saved to with Save As, or were set
        to download into (a changed download folder the user kept)."""
        try:
            record = json.loads(BROWSER_SETUP.read_text())
        except (OSError, ValueError):
            return
        files = [Path(e["profile"]) / "prefs.js" for e in record.get("firefox", []) if isinstance(e, dict) and "profile" in e]
        files += [Path(e["prefs"]) for e in record.get("chromium", []) if isinstance(e, dict) and "prefs" in e]
        for file in files:
            try:
                mtime = file.stat().st_mtime_ns
            except OSError:
                continue
            if self.sources.get(file) == mtime:
                continue
            first = file not in self.sources  # at start: those saves happened before
            self.sources[file] = mtime
            for folder in browser_save_folders(file):
                new = Path(os.path.abspath(folder)) not in watched_folders(any_mode=True)
                if add_folder(folder, learned=True) is None and new and not first:
                    self.fresh.add(Path(os.path.abspath(folder)))

    def enqueue(self, path):
        """False if the queue is full."""
        if self.queue.qsize() >= OUTSIDE_QUEUE_MAX:
            if not self.full_logged:
                log(f"too many new downloads in {path.parent} at once: the rest wait their turn")
                self.full_logged = True
            return False
        self.full_logged = False
        self.queued.add(path)
        self.queue.put(path)
        return True

    def work(self):
        """Background: deal with queued downloads one at a time."""
        while True:
            path = self.queue.get()
            try:
                if wait_complete(path) and not just_released(path):
                    self.process(path)
            except Exception as e:
                if not defender_blocked(e, path):
                    log(f"error on {path}: {e}")
            finally:
                forget_released(path)
                self.queued.discard(path)

    def process(self, path):
        """One finished download outside quarantine: taken in or checked, by the mode."""
        mode = watch_mode()
        in_place = self.in_place.pop(path, False)
        if cleared := self.cleared_at(path):
            sha, when = cleared
            if mode != "off" and time.time() - when >= STALE_DAYS * 86400:
                self.recheck(path, sha)
            else:
                log(f"{path} was cleared before: leaving it")
        elif mode == "move" and in_place:
            # Maybe a document the user has open: not taken away, but still looked up.
            log(f"{path} was saved again keeping its creation time: checking it where it is")
            # A program isn't the user's own edit: everything quarantine would hold is named.
            self.check(path, strict=path.suffix.lower() in AUTO_UPLOAD_EXT)
        elif mode == "move":
            try:
                self.take_in(path)
            except OSError as e:  # never left unchecked: looked up where it is instead
                if not os.path.lexists(path):  # (a path too long for Windows says "not found" too)
                    raise
                log(f"could not take {path} into quarantine ({e}): checking it where it is")
                self.check(path, strict=True)
        elif mode == "check":
            self.check(path)

    @staticmethod
    def cleared_at(path):
        """(sha, when) if the same contents were released as clean already (a released
        download copied or moved to another folder), else None."""
        shas = read_released_shas()
        if not shas or (sha := sha256(path, _open_nofollow)) not in shas:
            return None
        return sha, shas[sha]

    def recheck(self, path, sha):
        """Contents cleared long ago: look them up again where they are, warn if flagged now."""
        attrs = lookup(path.name, sha)
        if attrs is None:
            log(f"{path.name} is no longer on VirusTotal (cleared before)")
            return
        stats, results = attrs["last_analysis_stats"], attrs.get("last_analysis_results")
        log(verdict_line(path.name, stats, results))
        if classify(stats, attrs.get("tags")) == "flagged":
            self.warn(path, sha, stats, results)
        else:
            remember_released(sha)  # good for another STALE_DAYS

    @staticmethod
    def take_in(path):
        """Move a download into quarantine (locked there like any other), remembering
        the folder it was saved to: it goes back there once it's clean or marked safe."""
        make_quarantine()
        dest = free_quarantine_name(path.name)
        set_origin(dest.name, path.parent)  # first: quarantine may pick the file up at once
        try:
            if WINDOWS:
                # From another drive this is a copy: made under a name quarantine ignores.
                tmp = QUARANTINE / f".vtq-{uuid.uuid4().hex}.part"
                retry_locked(lambda: win_move(path, tmp))
                try:
                    os.rename(tmp, dest)  # refuses a name taken meanwhile, unlike replace
                except OSError:
                    win_move(tmp, path)
                    raise
            else:
                try:
                    os.link(path, dest, follow_symlinks=False)  # fails if the name was taken meanwhile
                    path.unlink()
                except OSError as e:
                    if e.errno == errno.EEXIST:
                        raise
                    # Another disk, or no hard links: copied in under a name quarantine ignores.
                    tmp, _ = copy_out(path, QUARANTINE, suffix=".part")
                    try:
                        os.link(tmp, dest, follow_symlinks=False)
                    finally:
                        tmp.unlink()
                    path.unlink()
        except BaseException:
            set_origin(dest.name, None)
            raise
        lock_file(dest)
        log(f"took {path} into quarantine")

    def check(self, path, strict=False):
        """Look a download up where it is and warn if it's flagged. strict (move mode, where it
        couldn't be taken in): whatever quarantine would hold is named too, not only flagged files."""
        sha = sha256(path, _open_nofollow)
        log(f"checking {path} (saved outside quarantine) {sha}")
        attrs = lookup(path.name, sha)
        first_seen = None
        if attrs is None:
            too_big = path.stat().st_size > UPLOAD_MAX
            if too_big or not should_auto_upload(path) or not auto_uploads.take():
                log(f"{path.name} is unknown to VirusTotal (not uploaded)")
                if strict:
                    self.no_verdict(path, sha, "Not on VirusTotal", "VirusTotal doesn't know it"
                                    + (" and it's too large to upload." if too_big else "."), report=False)
                return
            stats, results, tags = upload(path, sha)
            first_seen = time.time()  # unknown until now: as new as a file can be
        else:
            stats, results, tags = attrs["last_analysis_stats"], attrs.get("last_analysis_results"), attrs.get("tags")
            first_seen = attrs.get("first_submission_date")
        log(verdict_line(path.name, stats, results))
        kind = classify(stats, tags, first_seen if strict else None)
        if kind == "flagged":
            self.warn(path, sha, stats, results)
        elif strict and kind != "clean":
            self.no_verdict(path, sha, *OUTSIDE_NO_VERDICT[kind])

    def no_verdict(self, path, sha, summary, why, report=True):
        """No verdict on a download that isn't in quarantine: said so, unless marked safe before."""
        if marked_safe(sha):
            log(f"{path.name} was marked safe before")
            return
        self.ask_where_it_is(path, sha, summary, f"{html.escape(path.name)}: {why}\nIt's in "
                             f"{html.escape(place_name(path.parent))}, not in quarantine, and isn't locked.",
                             "dialog-warning", report)

    def warn(self, path, sha, stats, results):
        _, _, _, body = detection_summary(stats, results)
        self.ask_where_it_is(path, sha, f"⚠ Flagged: {path.name}", f"{body}\nIt was saved to "
                             f"{html.escape(place_name(path.parent))} without going through quarantine.",
                             "security-low")

    def ask_where_it_is(self, path, sha, summary, body, icon, report=True):
        actions = [("report", "Show report")] if report else []
        with self.q.asking:
            while path.exists():
                choice = notifier.notify(summary, body, "critical", icon, actions + [("delete", "Delete")])
                if choice == "report":
                    open_url(report_url(sha))
                    time.sleep(2)  # so a repeated click doesn't land on the next popup
                    continue
                if choice == "delete" and not same_contents(path, sha):  # saved over since: not ours to delete
                    log(f"{path.name} changed since it was checked: not deleted")
                    notifier.tell("Not deleted", f"{html.escape(path.name)} was changed since it was checked.",
                                  "dialog-information")
                elif choice == "delete":
                    delete(path)
                    notifier.tell("Deleted", html.escape(path.name), "user-trash-full")
                else:
                    log(f"left {path.name} where it is (notification dismissed)")
                return
