#: Part of vt-quarantine. tools/bundle.py joins the parts in src/ into the one
#: vt-quarantine script, so names from the parts before this one are in scope.

# --- Scan command ------------------------------------------------------------------
# `vt-quarantine --scan` checks files anywhere, on demand, and only reports: nothing is
# moved, locked or deleted. Same rule as for downloads: unknown programs are uploaded,
# other unknown files only after a yes.

SCAN_CODES = {"clean": 0, "flagged": 1, "no_verdict": 2}  # also the exit codes
scan_out = sys.stdout  # where progress goes: stderr with --json, so stdout is only JSON


def plain(text):
    """Filenames and engine labels made safe to print: no control characters."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def scan_note(msg):
    print(plain(msg), file=scan_out, flush=True)


def scan_log(msg):
    scan_note("  " + msg)


def scan_targets(targets):
    """Each file given (a symlink named here is followed), and the files directly
    inside each folder given (symlinks there are skipped)."""
    files = []
    for target in targets:
        path = Path(target).expanduser()
        if path.is_dir():
            files += sorted(p for p in path.iterdir()
                            if is_candidate(p.name) and p.is_file() and not p.is_symlink())
        else:
            files.append(path.resolve() if path.is_symlink() else path)
    return files


def confirm_upload():
    if not sys.stdin or not sys.stdin.isatty():
        return False
    print("  Unknown to VirusTotal. Upload it? Uploaded files can be downloaded "
          "by VT subscribers. [y/N] ", end="", file=sys.stderr, flush=True)
    return input().strip().lower() in ("y", "yes")


def scan_file(path):
    """Check one file: what VirusTotal says, as --json prints it."""
    if not path.exists():
        return {"verdict": "no_verdict", "reason": "not_found"}
    if path.is_symlink() or not path.is_file():
        return {"verdict": "no_verdict", "reason": "not_a_file"}
    sha = sha256(path)
    size = path.stat().st_size
    result = {"sha256": sha, "size": size}
    attrs = lookup(path.name, sha, lambda: None)
    if attrs is None:
        if size > UPLOAD_MAX:
            return {**result, "verdict": "no_verdict", "reason": "too_large"}
        if not should_auto_upload(path) and not confirm_upload():
            return {**result, "verdict": "no_verdict", "reason": "not_uploaded"}
        stats, results, tags = upload(path, sha)
        first_seen = None
    else:
        stats, results, tags = (attrs["last_analysis_stats"], attrs.get("last_analysis_results"),
                                attrs.get("tags"))
        first_seen = attrs.get("first_submission_date")
    bad, sus, total = counts(stats)
    result.update(malicious=bad, suspicious=sus, engines=total,
                  flagged_by=dict(flagged_by(results)), report=report_url(sha))
    kind = classify(stats, tags, first_seen)
    if kind in ("clean", "flagged"):
        return {**result, "verdict": kind}
    return {**result, "verdict": "no_verdict", "reason": kind}


def print_result(r):
    """The text form of a scan_file() result (the file name is already printed)."""
    reason = r.get("reason")
    if r["verdict"] == "clean":
        print(f"  clean: 0/{r['engines']}")
    elif r["verdict"] == "flagged":
        print(f"  FLAGGED: {r['malicious']}/{r['engines']} malicious"
              + (f", {r['suspicious']} suspicious" if r["suspicious"] else ""))
        for eng, label in r["flagged_by"].items():
            print(f"    {plain(eng)}: {plain(label)}")
    else:
        print({
            "not_found": "  not found",
            "not_a_file": "  skipped: not a regular file",
            "too_large": f"  NOT ON VIRUSTOTAL, and too large to upload ({r.get('size', 0) // 1024**2} MB)",
            "not_uploaded": "  NOT ON VIRUSTOTAL (not uploaded)",
            "no_engines": "  NO VERDICT: no engine could scan it",
            "few_engines": f"  NO VERDICT: only {r.get('engines')} engines could scan it",
            "encrypted": f"  NO VERDICT: password-protected, so its contents weren't scanned "
                         f"(0/{r.get('engines')} means nothing here)",
            "new": f"  NO VERDICT: first seen by VirusTotal under a day ago "
                   f"(0/{r.get('engines')} means little yet)",
            "error": f"  error: {plain(r.get('error'))}",
        }[reason])
    if "report" in r:
        print(f"  report: {r['report']}")


def scan(targets, as_json=False):
    """--scan: 0 if every file is clean, 1 if any is flagged, else 2 (unknown, no
    verdict or an error)."""
    global api_key, log, scan_out
    scan_out = sys.stderr if as_json else sys.stdout
    log = scan_note  # e.g. packages being fetched: never on stdout with --json
    files = scan_targets(targets)
    if not files:
        print("Nothing to scan.", file=scan_out)
        if as_json:
            print("[]")
        return SCAN_CODES["no_verdict"]
    if not install_requirements():
        return SCAN_CODES["no_verdict"]
    try:
        api_key = read_key()
    except KeyStoreLocked:
        print("The API key is in a locked password store: unlock it and try again.", file=scan_out)
        return SCAN_CODES["no_verdict"]
    if not api_key:
        print("No VirusTotal API key: save one with vt-quarantine --set-key (or -K) first.", file=scan_out)
        return SCAN_CODES["no_verdict"]
    log = scan_log  # progress (uploading, rate limit) under the file it's about
    results = []
    for i, path in enumerate(files):
        if i:
            print(file=scan_out)
        print(plain(path), file=scan_out, flush=True)
        try:
            r = scan_file(path)
        except Exception as e:
            r = {"verdict": "no_verdict", "reason": "error", "error": str(e)}
        if not as_json:
            print_result(r)
        results.append({"path": str(path), **r})
    if as_json:
        print(json.dumps(results, indent=2))
    codes = {SCAN_CODES[r["verdict"]] for r in results}
    return SCAN_CODES["flagged"] if SCAN_CODES["flagged"] in codes else max(codes)


def wait_for_key():
    """The API key, once there is one. Until then it's said to be missing (once a start):
    with the key window (Windows, macOS, Linux with kdialog or zenity), by itself at every start (a notification
    alone is easily missed), elsewhere with how to set it. A key saved any other way
    (--set-key, the key file) counts too. Once one arrives, a note says it's working."""
    saved = KEY_SAVED
    prompt, warned = None, False
    while not (key := startup_key()):
        if tray and tray.quit.is_set():
            quit_note(*pause_browsers())
            tray.remove()
            log("quit from the tray icon")
            raise SystemExit(0)
        if not warned:
            warned = True
            log(f"no API key at {KEY_FILE}")
            if tray:
                tray.set_status("Waiting for your API key", waiting_for_key=True)
            wait_for_free_screen("the API key warning")
            if has_key_window():
                if key_window():
                    continue
                prompt = offer_key_window(saved)
            else:
                notifier.notify("No VirusTotal API key",
                                f"Run “vt-quarantine --set-key” (or -K) or put your key in {html.escape(str(KEY_FILE))}.\n"
                                "Downloads stay quarantined until then.",
                                "critical", "dialog-error")
        saved.wait(30)
        saved.clear()
    if prompt is not None:
        notifier.close(prompt)
    if warned:
        notifier.tell(f"{APP} is on", "It checks every download before it lands in your Downloads folder, "
                      "and starts when you log in.", "security-high")
    return key


def offer_key_window(saved):
    """The "No VirusTotal API key" note, whose Enter key button opens the key window.
    Where a note can carry a button (Windows) it stays up without blocking, so a key
    saved another way is still noticed; macOS needs a dialog, which waits. Returns
    what to close once there's a key."""
    def enter(choice):
        if choice == "key" and key_window():
            saved.set()
    summary, body = "No VirusTotal API key", "Downloads stay quarantined until you enter one."
    if not notifier.transient_buttons:
        enter(notifier.notify(summary, body, "critical", "dialog-error", [("key", "Enter key")]))
        return None
    return notifier.show(summary, body, "dialog-error", [("key", "Enter key")],
                         lambda choice: threading.Thread(target=enter, args=(choice,), daemon=True).start())


# --- Main --------------------------------------------------------------------

QUIT_WAIT_SECONDS = 120  # after a quit, downloads already on their way into quarantine get this long


def quit_ready(q, since):
    """After a quit: downloads still being written into quarantine are checked too, for a while.
    A flagged file waiting on the user stays locked anyway, so it does not hold the exit."""
    with q.lock:
        idle = not (q.active - q.flagged)
    return (idle and not partial_nearby(QUARANTINE)) or time.monotonic() > since + QUIT_WAIT_SECONDS


def restart_ready(q):
    """No download is being checked or asked about: one still being written is taken up
    again from the start by the new version, so it can't hold an update back."""
    with q.lock:
        return not (q.active - q.waiting)


def size_text(n):
    return f"{n / 1024**3:.1f} GB" if n >= 1024**3 else f"{max(1, round(n / 1024**2))} MB"


def quit_note(restart, stuck, flagged=frozenset()):
    """After a quit from the tray: everything is unlocked except flagged files waiting on the
    user (asked about again at the next start). A note only when something was left behind."""
    unlock_quarantine(keep=flagged)
    if restart or stuck:
        log(f"quit: {names(restart + stuck)} still save into quarantine until restarted")
    unchecked, kept = 0, []
    with contextlib.suppress(OSError), os.scandir(QUARANTINE) as entries:
        for e in entries:
            if is_candidate(e.name) and e.is_file(follow_symlinks=False):
                if Path(e.path) in flagged:
                    kept.append((e.name, e.stat(follow_symlinks=False).st_size))
                else:
                    unchecked += 1
    if not (unchecked or kept) or not notifier:
        return
    lines = []
    if kept:
        lines += [f"<b>{html.escape(name)}</b> ({size_text(size)})" for name, size in sorted(kept)]
        lines.append(f"{'Flagged: they stay' if len(kept) > 1 else 'Flagged: it stays'} locked until you start "
                     f"{APP} again and choose Delete or Move anyway.")
    if unchecked:
        lines.append(f"{unchecked} unchecked download{'s are' if unchecked > 1 else ' is'} unlocked in "
                     f"{html.escape(str(QUARANTINE))}.")
    summary = ("Downloads left in quarantine" if kept and unchecked else
               f"Flagged download{'s stay' if len(kept) > 1 else ' stays'} locked" if kept else
               f"Unchecked download{'s' if unchecked > 1 else ''} left in quarantine")
    notifier.notify(summary, "\n".join(lines), "normal", "dialog-warning")


def run():
    global notifier, api_key, tray
    refuse_root()
    setup_logging()
    lock = acquire_lock()
    if not lock:
        log("already running")
        return 0
    (DATA_DIR / "pid").write_text(str(os.getpid()))
    if not MACOS:
        tray = Tray() if WINDOWS else SniTray()
        tray.start()
    UPDATING_MARKER.unlink(missing_ok=True)  # it went through, or didn't
    make_quarantine()
    prune_origins()
    OLD_RELEASED_SHAS.unlink(missing_ok=True)

    while not install_requirements():
        log("retrying in a minute")
        time.sleep(60)

    while True:
        try:
            notifier = make_notifier()
            break
        except Exception as e:
            # At login the notification service may not be up yet.
            log(f"notifications unavailable ({e}), retrying")
            time.sleep(10)

    api_key = wait_for_key()

    q = Quarantine()
    log(f"vt-quarantine {VERSION} watching {QUARANTINE}")
    try:
        updated_to = UPDATED_MARKER.read_text().strip()
        UPDATED_MARKER.unlink()
    except OSError:
        updated_to = None
    if updated_to == VERSION:  # not when the update didn't go through
        threading.Thread(target=tell_updated, daemon=True).start()
    for pattern in ("vt-quarantine-*.msi", "vt-quarantine-*-setup.exe"):  # left by Windows updates
        for old in DATA_DIR.glob(pattern):
            with contextlib.suppress(OSError):
                old.unlink()
    threading.Thread(target=watch_browsers, daemon=True).start()
    if MACOS:
        threading.Thread(target=watch_app, daemon=True).start()
    updater, own_file = Updater(), FileWatch()
    outside, outside_due = Outside(q), 0
    threading.Thread(target=outside.work, daemon=True).start()
    if tray:
        tray.updater, tray.busy = updater, lambda: bool(q.active)
    quit_at, paused = None, ([], [])
    while True:
        if tray:
            n = len(q.active)
            tray.set_status(f"Checking {n} download{'s' if n > 1 else ''}" if n else "Watching your downloads")
        try:
            q.scan()
        except Exception as e:
            log(f"scan error: {e}")
        if time.monotonic() >= outside_due:
            outside_due = time.monotonic() + OUTSIDE_SCAN_SECONDS
            try:
                outside.scan()
            except Exception as e:
                log(f"scan error outside quarantine: {e}")
        if updater.due():
            threading.Thread(target=updater.check, daemon=True).start()
        if own_file.replaced():
            log("this program was replaced (a package upgraded by hand?)")
            updater.restart.set()
        quitting = tray is not None and tray.quit.is_set()
        if quitting and quit_at is None:  # browsers first, so no new download lands in quarantine
            quit_at, paused = time.monotonic(), pause_browsers()
        if updater.restart.is_set() or quitting:
            if quitting:
                idle = quit_ready(q, quit_at)
            else:
                idle = restart_ready(q)
            if idle:  # never in the middle of checking a download
                if quitting:
                    with q.lock:
                        flagged = {p for p in q.flagged if p.exists()}
                    quit_note(*paused, flagged)
                if tray:
                    tray.remove()
                if quitting:
                    log("quit from the tray icon")
                    return 0
                log("restarting into the new version")
                restart(lock)
        time.sleep(POLL_SECONDS)


def set_watch_folders(state):
    mode = "move" if state == "on" else state
    set_watch_mode(mode)
    print(f"Downloads saved outside quarantine are now {WATCH_TEXT[mode]}.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-V", "--version", action="version", version=f"vt-quarantine {VERSION}")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-S", "--scan", nargs="+", metavar="PATH",
                       help="check files, or the files in a folder, on VirusTotal and print the "
                            "verdicts (nothing is moved); exit code 0 clean, 1 flagged, 2 no verdict")
    parser.add_argument("--json", action="store_true",
                        help="with --scan: print the results as JSON (progress goes to stderr)")
    group.add_argument("-I", "--install", action="store_true",
                       help="set everything up and start at sign-in (asks for the API key if needed)")
    group.add_argument("-U", "--uninstall", action="store_true",
                       help="stop, undo the browser setup and delete the API key and all settings")
    parser.add_argument("--purge", action="store_true", help=argparse.SUPPRESS)  # what --uninstall does now
    parser.add_argument("--keep-data", action="store_true",
                        help=argparse.SUPPRESS)  # installers stopping the old copy for an upgrade
    group.add_argument("--install-app", action="store_true",
                       help=argparse.SUPPRESS)  # macOS: opening VirusTotal Quarantine.app
    group.add_argument("--uninstall-app", action="store_true",
                       help=argparse.SUPPRESS)  # macOS: opening Uninstall VirusTotal Quarantine
    group.add_argument("--maintenance", nargs="+", metavar="PRODUCT_CODE [PACKAGE]",
                       help=argparse.SUPPRESS)  # Windows: the .msi opened again, with the app installed
    group.add_argument("-K", "--set-key", nargs="?", const="", metavar="KEY",
                       help="save your VirusTotal API key (asks for it, hidden, if not given)")
    group.add_argument("--key-window", action="store_true",
                       help=argparse.SUPPRESS)  # Windows: the "Enter key" notification's window
    group.add_argument("-C", "--check", action="store_true",
                       help="download missing packages, show how much of the API quota is "
                            "used and check that notifications work")
    group.add_argument("-T", "--test-notification", action="store_true",
                       help="show a notification with buttons and print which one you pick")
    group.add_argument("-F", "--forget-safe", action="store_true",
                       help="forget the files you marked safe (they get checked again)")
    group.add_argument("-A", "--auto-update", choices=("on", "quiet", "off"),
                       help="daily update check: on (the default), quiet (no notification "
                            "after updating) or off")
    group.add_argument("-W", "--watch-folders", choices=("move", "check", "off", "on"),
                       help="downloads saved outside quarantine (Save As): move (the default: taken "
                            "into quarantine and put back once checked), check (only checked where "
                            "they are) or off")
    group.add_argument("-D", "--upload-documents", choices=("on", "off"),
                       help="upload unknown documents (PDF, Word, Excel...) without asking: "
                            "off (the default) or on")
    group.add_argument("--fullscreen-check", choices=[v for v, _ in FULLSCREEN_LABELS],
                       help="how often a note held back by a fullscreen window looks again: auto "
                            "(the default: 5 s, slowing to 256 s), 5, 10, 30, 60, 120 (seconds) or off "
                            "(notes never wait)")
    group.add_argument("--settings", action="store_true",
                       help="open the settings window (what opening the app again does)")
    group.add_argument("--add-folder", metavar="FOLDER",
                       help="also watch this folder for downloads saved outside quarantine")
    group.add_argument("--install-update", nargs=3, metavar=("PACKAGE", "SUMS", "SIG"),
                       help=argparse.SUPPRESS)  # Linux packages: the root step of an update (pkexec)
    args = parser.parse_args()
    if args.install_update:
        return root_install_update(*args.install_update)
    if args.json and not args.scan:
        parser.error("--json only goes with --scan")
    if args.scan:
        return scan(args.scan, args.json)
    if args.install:
        return install()
    if args.install_app:
        return install_app()
    if args.uninstall_app:
        return uninstall_app()
    if (args.purge or args.keep_data) and not args.uninstall:
        parser.error("--purge and --keep-data only go with --uninstall")
    if args.uninstall:
        return uninstall(keep_data=args.keep_data)
    if args.maintenance:
        return maintenance(*args.maintenance) if len(args.maintenance) <= 2 else 1
    if args.set_key is not None:
        return set_key(args.set_key)
    if args.key_window:
        return 0 if (key_dialog() if WINDOWS else MACOS and mac_key_dialog()) else 1
    if args.check:
        return check()
    if args.test_notification:
        return test_notification()
    if args.auto_update:
        return set_auto_update(args.auto_update)
    if args.watch_folders:
        return set_watch_folders(args.watch_folders)
    if args.upload_documents:
        set_upload_documents(args.upload_documents == "on")
        print(f"Upload unknown documents is on.\n\n{DOCUMENTS_WARNING}" if args.upload_documents == "on"
              else "Upload unknown documents is off: you're asked before each unknown document is uploaded.")
        return 0
    if args.fullscreen_check:
        set_fullscreen_check(args.fullscreen_check)
        print("Notes no longer wait while something is fullscreen." if args.fullscreen_check == "off"
              else f"Fullscreen check: {dict(FULLSCREEN_LABELS)[args.fullscreen_check]}.")
        return 0
    if args.settings:
        return settings()
    if args.add_folder:
        problem = add_folder(args.add_folder)
        print(problem or f"Watching {os.path.abspath(args.add_folder)} for downloads too.")
        return 1 if problem else 0
    if args.forget_safe:
        SAFE_LIST.unlink(missing_ok=True)
        print("Forgotten: files you marked safe get checked like any other again.")
        return 0
    return run()


if __name__ == "__main__":
    sys.exit(main())
