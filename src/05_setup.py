# =============================================================================
# SETUP  (dependency check, binref unit list, optional tools, vendored assets)
# =============================================================================

#: import name -> pip distribution (core requirements, must all be present)
CORE_MODULES: dict[str, str] = {
    "refinery": "binary-refinery", "oletools": "oletools", "pcodedmp": "pcodedmp",
    "XLMMacroDeobfuscator": "XLMMacroDeobfuscator", "msoffcrypto": "msoffcrypto-tool",
    "pikepdf": "pikepdf", "pymupdf": "PyMuPDF", "yara": "yara-python",
    "zxingcpp": "zxing-cpp", "cv2": "opencv-python-headless", "numpy": "numpy",
    "jsbeautifier": "jsbeautifier", "pyzipper": "pyzipper", "py_mini_racer": "mini-racer",
    "extract_msg": "extract-msg", "pycdlib": "pycdlib", "py7zr": "py7zr", "pefile": "pefile",
    "ppdeep": "ppdeep", "PIL": "Pillow", "qrcode": "qrcode", "cryptography": "cryptography",
}
#: optional python modules (requirements-optional.txt)
OPTIONAL_MODULES: dict[str, str] = {
    "yara_x": "yara-x", "pytesseract": "pytesseract", "pyzbar": "pyzbar",
    "speakeasy": "speakeasy-emulator", "vipermonkey": "vipermonkey",
}

_tools_cache: dict[str, dict] | None = None
_tools_lock = threading.Lock()


def check_modules(mods: dict[str, str]) -> list[dict]:
    """Import every module in ``mods`` and report status rows."""
    rows = []
    for mod, dist in mods.items():
        m = optional_import(mod)
        ver = None
        with contextlib.suppress(Exception):
            from importlib import metadata as _md
            ver = _md.version(dist)
        rows.append({"name": dist, "module": mod, "available": m is not None, "version": ver,
                     "note": "" if m is not None else OPTIONAL_STATUS.get(mod, "")})
    return rows


@provide("binref_units")
def binref_units(refresh: bool = False) -> list[str]:
    """Return the installed Binary Refinery unit names (from its entry points).

    Never invent unit names: engines must check membership in this list.
    """
    cache = data_dir() / "cache" / "binref_units.json"
    if not refresh and cache.is_file():
        with contextlib.suppress(Exception):
            units = json.loads(cache.read_text(encoding="utf-8"))
            if isinstance(units, list) and units:
                return units
    units: list[str] = []
    with contextlib.suppress(Exception):
        from importlib import metadata as _md
        dist = _md.distribution("binary-refinery")
        units = sorted({ep.name for ep in dist.entry_points if ep.group == "console_scripts"})
    if units:
        with contextlib.suppress(OSError):
            ensure_data_dirs()
            atomic_write(cache, json.dumps(units).encode())
    return units


def _which(name: str, configured_key: str | None = None, extra: Iterable[str] = ()) -> str | None:
    cfg = load_config().get("tool_paths", {})
    p = cfg.get(configured_key or name)
    if p and Path(p).is_file():
        return str(Path(p))
    found = shutil.which(name)
    if found:
        return found
    for cand in extra:
        cand = os.path.expandvars(os.path.expanduser(cand))
        if Path(cand).is_file():
            return cand
    return None


def _version_of(exe: str, args: list[str], timeout: int = 15) -> str | None:
    """Run ``exe --version`` style probe (never touches sample content)."""
    try:
        kw: dict[str, Any] = {"capture_output": True, "timeout": timeout, "text": True,
                              "errors": "replace", "stdin": subprocess.DEVNULL}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000
        r = subprocess.run([exe, *args], **kw)
        out = (r.stdout or r.stderr or "").strip().splitlines()
        return out[0][:120] if out else None
    except (OSError, subprocess.SubprocessError):
        return None


@optional_tool("docker", "https://www.docker.com/products/docker-desktop/",
               "Sandbox tier: runs undecodable PowerShell layers in a locked-down container")
def _probe_docker() -> dict:
    exe = _which("docker")
    if not exe:
        return {"available": False, "version": None, "path": None, "note": "Docker not detected"}
    ver = _version_of(exe, ["version", "--format", "{{.Server.Version}}"])
    running = bool(ver and re.match(r"^\d", ver))
    return {"available": running, "version": ver if running else None, "path": exe,
            "note": "" if running else "Docker CLI found but the engine is not running"}


@optional_tool("node", "https://nodejs.org/", "Node.js, needed for automated CyberChef")
def _probe_node() -> dict:
    exe = _which("node")
    return {"available": bool(exe), "version": _version_of(exe, ["--version"]) if exe else None,
            "path": exe, "note": ""}


@optional_tool("cyberchef", "https://www.npmjs.com/package/cyberchef",
               "CyberChef recipes via Node (npm install cyberchef in tools/cyberchef)")
def _probe_cyberchef() -> dict:
    mod = REPO_DIR / "tools" / "cyberchef" / "node_modules" / "cyberchef"
    ok = mod.is_dir() and bool(_which("node"))
    return {"available": ok, "version": None, "path": str(mod) if ok else None,
            "note": "" if ok else "run: npm install --prefix tools/cyberchef cyberchef"}


@optional_tool("claude", "https://docs.claude.com/en/docs/claude-code/setup",
               "Claude Code CLI (Claude sign-in provider)")
def _probe_claude() -> dict:
    exe = _which("claude", "claude", ["~/.local/bin/claude.exe", "~/.local/bin/claude",
                                      "%APPDATA%/npm/claude.cmd", "~/.claude/local/claude"])
    return {"available": bool(exe), "version": _version_of(exe, ["--version"]) if exe else None,
            "path": exe, "note": ""}


@optional_tool("ollama", "https://ollama.com/download", "Local offline LLM")
def _probe_ollama() -> dict:
    exe = _which("ollama", extra=["%LOCALAPPDATA%/Programs/Ollama/ollama.exe"])
    return {"available": bool(exe), "version": _version_of(exe, ["--version"]) if exe else None,
            "path": exe, "note": ""}


@optional_tool("tesseract", "https://github.com/UB-Mannheim/tesseract/wiki", "OCR for lure text")
def _probe_tesseract() -> dict:
    exe = _which("tesseract", extra=["%ProgramFiles%/Tesseract-OCR/tesseract.exe",
                                     "%LOCALAPPDATA%/Programs/Tesseract-OCR/tesseract.exe"])
    has_mod = optional_import("pytesseract") is not None
    return {"available": bool(exe) and has_mod,
            "version": _version_of(exe, ["--version"]) if exe else None, "path": exe,
            "note": "" if has_mod else "pip install -r requirements-optional.txt (pytesseract)"}


@optional_tool("libreoffice", "https://www.libreoffice.org/download/",
               "Render Office documents to images (sandbox only)")
def _probe_libreoffice() -> dict:
    exe = _which("soffice", "libreoffice", ["%ProgramFiles%/LibreOffice/program/soffice.exe"])
    return {"available": bool(exe), "version": None, "path": exe,
            "note": "used only inside the Docker sandbox"}


@optional_tool("vipermonkey", "https://github.com/decalage2/ViperMonkey", "VBA emulator")
def _probe_vmonkey() -> dict:
    exe = _which("vmonkey")
    return {"available": bool(exe) or optional_import("vipermonkey") is not None,
            "version": None, "path": exe, "note": ""}


@optional_tool("speakeasy", "https://github.com/mandiant/speakeasy", "Shellcode API/URL extraction")
def _probe_speakeasy() -> dict:
    ok = optional_import("speakeasy") is not None
    return {"available": ok, "version": None, "path": None,
            "note": "" if ok else "pip install speakeasy-emulator"}


@optional_tool("yara-x", "https://virustotal.github.io/yara-x/", "Second YARA compiler (lint)")
def _probe_yarax() -> dict:
    ok = optional_import("yara_x") is not None
    return {"available": ok, "version": None, "path": None, "note": ""}


@provide("detect_tools")
def detect_tools(refresh: bool = False) -> dict[str, dict]:
    """Probe every optional component (cached until ``refresh``)."""
    global _tools_cache
    with _tools_lock:
        if _tools_cache is not None and not refresh:
            return _tools_cache
        res: dict[str, dict] = {}
        for name, entry in REG.optional_tools.items():
            try:
                row = dict(entry.fn())
            except Exception as exc:  # noqa: BLE001
                row = {"available": False, "version": None, "path": None, "note": str(exc)[:200]}
            row.update({"name": name, "install_url": entry.meta["install_url"],
                        "description": entry.meta["description"]})
            res[name] = row
        _tools_cache = res
        return res


def tool_available(name: str) -> bool:
    """True if optional component ``name`` was detected."""
    return bool(detect_tools().get(name, {}).get("available"))


@provide("vendor_assets")
def verify_vendor() -> list[dict]:
    """Verify ``vendor/manifest.json`` SHA256 entries. Rows: file, ok, note."""
    manifest = VENDOR_DIR / "manifest.json"
    rows: list[dict] = []
    if not manifest.is_file():
        return rows
    try:
        entries = json.loads(manifest.read_text(encoding="utf-8")).get("files", [])
    except ValueError:
        return [{"file": "manifest.json", "ok": False, "note": "invalid JSON"}]
    for e in entries:
        p = VENDOR_DIR / e.get("path", "")
        ok = p.is_file() and sha256_hex(p.read_bytes()) == e.get("sha256")
        rows.append({"file": e.get("path"), "ok": ok, "license": e.get("license"),
                     "note": "" if ok else ("missing" if not p.is_file() else "SHA256 mismatch")})
    return rows


def vendor_asset(path: str) -> bytes | None:
    """Return a verified vendored asset, or None if missing/tampered."""
    for row in verify_vendor():
        if row["file"] == path and row["ok"]:
            return (VENDOR_DIR / path).read_bytes()
    return None


def _table(rows: list[list[str]]) -> str:
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)) for r in rows)


def run_setup(verbose: bool = True) -> int:
    """``--setup``: verify deps, list binref units, detect tools, run setup steps."""
    root = ensure_data_dirs()
    print(f"{APP_NAME} {VERSION} setup")
    print(f"  Python   : {platform.python_version()} ({sys.executable})")
    print(f"  Data dir : {root}")
    rc = 0
    core = check_modules(CORE_MODULES)
    missing = [r for r in core if not r["available"]]
    print("\nCore dependencies:")
    print(_table([["package", "status", "version"]] +
                 [[r["name"], "ok" if r["available"] else "MISSING", r["version"] or "-"]
                  for r in core]))
    if missing:
        rc = 1
        print("\n!! Missing core packages - run install.bat / install.sh again.")
        for r in missing:
            print(f"   {r['name']}: {r['note']}")
    units = binref_units(refresh=True)
    print(f"\nBinary Refinery units installed: {len(units)}")
    if units and verbose:
        key = [u for u in units if u in ("dps1", "djs", "dvba", "bat", "batev", "xlmdeobf",
                                         "vbapc", "vbastr", "carve", "b64", "zl", "xtdoc", "xtpdf",
                                         "xtone", "xtrtf", "xtzip", "carve-pe")]
        print("  key units: " + ", ".join(key))
    for entry in sorted(REG.setup_checks, key=lambda e: e.priority):
        try:
            for row in entry.fn(verbose) or []:
                print(f"  [{entry.name}] {row.get('status', '')} {row.get('note', '')}")
        except Exception as exc:  # noqa: BLE001
            print(f"  [{entry.name}] failed: {exc}")
    vend = verify_vendor()
    if vend:
        bad = [r for r in vend if not r["ok"]]
        print(f"\nVendored assets: {len(vend) - len(bad)}/{len(vend)} verified")
        for r in bad:
            print(f"  !! {r['file']}: {r['note']}")
            rc = 1
    tools = detect_tools(refresh=True)
    print("\nOptional tools (never required):")
    print(_table([["tool", "status", "version / note"]] +
                 [[n, "available" if t["available"] else "not found",
                   (t.get("version") or t.get("note") or "")[:60]] for n, t in tools.items()]))
    cfg = load_config()
    save_config(cfg)
    print("\nRecommendation: run inside an analysis VM and add the data folder as an "
          "antivirus exclusion:\n  " + str(root))
    print("\nSetup " + ("completed." if rc == 0 else "finished with problems."))
    return rc


@selftest("setup: core modules importable", "setup")
def _st_core_modules() -> None:
    missing = [r["name"] for r in check_modules(CORE_MODULES) if not r["available"]]
    assert not missing, f"missing core modules: {missing}"


@selftest("setup: binref units listed", "setup")
def _st_binref_units() -> None:
    units = binref_units(refresh=True)
    for u in ("dps1", "djs", "b64", "zl", "carve"):
        assert u in units, f"binref unit {u} not installed"


@selftest("core: defang/refang", "core")
def _st_defang() -> None:
    assert defang("https://evil.example.com/a.php?x=1", "url") == "hxxps://evil[.]example[.]com/a.php?x=1"
    assert defang("a.b@c.d", "email") == "a.b[@]c[.]d"
    assert refang("hxxps://evil[.]example[.]com/a") == "https://evil.example.com/a"
    assert defang("C:\\x.exe", "path") == "C:\\x.exe"


@selftest("core: infected zip roundtrip", "core")
def _st_zip() -> None:
    blob = make_infected_zip([("a.bin", b"hello")])
    assert read_infected_zip(blob) == [("a.bin", b"hello")]
