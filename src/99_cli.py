# =============================================================================
# CLI
# =============================================================================

def run_selftests(area: str | None = None, verbose: bool = True,
                  name_filter: str | None = None) -> tuple[int, int, list[str]]:
    """Run registered selftests; return (passed, failed, failure messages)."""
    passed = failed = 0
    failures: list[str] = []
    tests = [t for t in REG.selftests
             if (area is None or t.meta["area"] == area)
             and (not name_filter or name_filter.lower() in t.name.lower())]
    for t in tests:
        t0 = time.time()
        try:
            t.fn()
            passed += 1
            status = "PASS"
        except Exception as exc:  # noqa: BLE001
            failed += 1
            status = "FAIL"
            msg = f"{t.name}: {type(exc).__name__}: {exc}"
            failures.append(msg + ("\n" + traceback.format_exc() if verbose else ""))
        if verbose:
            print(f"  [{status}] {t.meta['area']:<10} {t.name}  ({int((time.time() - t0) * 1000)} ms)")
    return passed, failed, failures


def _cmd_selftest(args: argparse.Namespace) -> int:
    tmp = None
    if not args.keep_data_dir:
        tmp = tempfile.mkdtemp(prefix="npa_selftest_")
        os.environ["NPA_DATA_DIR"] = tmp
        reset_config_cache()
    try:
        print(f"{APP_NAME} {VERSION} selftest ({len(REG.selftests)} tests registered)")
        p, f, fails = run_selftests(args.area, True, args.k)
        print(f"\n{p} passed, {f} failed")
        for m in fails:
            print("\n--- " + m)
        return 0 if f == 0 else 1
    finally:
        if tmp:
            # Close log handlers so the temp folder can be removed on Windows.
            for h in list(logging.getLogger("npa").handlers):
                with contextlib.suppress(Exception):
                    h.close()
            shutil.rmtree(tmp, ignore_errors=True)


command("selftest", "run the full regression suite",
        lambda p: (p.add_argument("--area", help="only tests of this area"),
                   p.add_argument("-k", help="only tests whose name contains this"),
                   p.add_argument("--keep-data-dir", action="store_true",
                                  help="use the real data folder instead of a temp one")))(_cmd_selftest)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser from registered commands."""
    p = argparse.ArgumentParser(prog="NonPE_Analyser.py",
                                description=f"{APP_NAME} {VERSION} - non-PE malware analysis "
                                            "(localhost only; samples never run on the host)")
    p.add_argument("--setup", action="store_true", help="verify deps, detect optional tools")
    p.add_argument("--data-dir", help="override the data folder")
    p.add_argument("--port", type=int, help=f"web UI port (default {DEFAULT_PORT})")
    p.add_argument("--no-browser", action="store_true", help="do not open the browser")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    sub = p.add_subparsers(dest="command")
    for name, entry in sorted(REG.commands.items()):
        sp = sub.add_parser(name, help=entry.meta["help"])
        if entry.meta["configure"]:
            entry.meta["configure"](sp)
    return p


def main(argv: list[str] | None = None) -> int:
    """Entry point."""
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    args = build_parser().parse_args(argv)
    if os.name != "nt":
        print("NonPE Analyser currently supports Windows only.", file=sys.stderr)
        return 2
    if args.data_dir:
        os.environ["NPA_DATA_DIR"] = str(Path(args.data_dir).expanduser().resolve())
        reset_config_cache()
    if args.setup:
        return run_setup()
    if args.command:
        return int(REG.commands[args.command].fn(args) or 0)
    serve = service("serve")
    if serve is None:
        print("Web UI part is not built into this script.", file=sys.stderr)
        return 2
    return int(serve(port=args.port, open_browser=not args.no_browser) or 0)


if __name__ == "__main__":
    sys.exit(main())
