# =============================================================================
# EMULATORS (payload carving: PE / DLL / .NET, archives, scripts, shellcode)
# =============================================================================
#
# Carving is pure parsing: nothing carved is ever executed.  Shellcode is only
# *flagged* by heuristics (low confidence); the optional Speakeasy emulator is
# used for API/URL extraction only.

_CARVE_MAX_HITS = 64
_CARVE_MAX_PE = 64 * 1024 * 1024
_CARVE_SCRIPT_MARKERS = re.compile(
    rb"(?i)powershell|wscript\.|createobject\(|<script|#@~\^|activexobject|\bfunction\s*\(|eval\(|"
    rb"cmd(?:\.exe)?\s+/c|@echo\s+off|invoke-expression|\biex\b|frombase64string|\bsub\s+\w+\s*\(|"
    rb"mshta|rundll32|regsvr32")
_CARVE_ASCII_RUN = re.compile(rb"[\t\r\n\x20-\x7e]{80,}")
_CARVE_WIDE_RUN = re.compile(rb"(?:[\t\r\n\x20-\x7e]\x00){80,}")

#: Shellcode heuristics: (name, regex).  Indicators only, never proof.
_CARVE_SHELLCODE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("PEB access via fs:[30h] (x86)", re.compile(rb"\x64(?:\xa1|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])\x30\x00\x00\x00", re.S)),
    ("PEB access via gs:[60h] (x64)", re.compile(rb"\x65\x48(?:\xa1|\x8b[\x04\x0c\x14\x1c\x2c\x34\x3c]\x25)\x60\x00\x00\x00", re.S)),
    ("GetPC call $+5 / pop", re.compile(rb"\xe8\x00\x00\x00\x00[\x58-\x5f]", re.S)),
    ("GetPC fldz/fnstenv", re.compile(rb"\xd9\xee\xd9\x74\x24\xf4", re.S)),
    ("GetPC jmp/call/pop", re.compile(rb"\xeb[\x02-\x7f].{0,126}?\xe8[\x80-\xff]\xff\xff\xff", re.S)),
    ("Metasploit-style prologue cld; call (x86)", re.compile(rb"\xfc\xe8[\x82\x89\x8f]\x00\x00\x00", re.S)),
    ("Metasploit-style prologue (x64)", re.compile(rb"\xfc\x48\x83\xe4\xf0\xe8", re.S)),
    ("ROR13 API hash LoadLibraryA", re.compile(rb"\x4c\x77\x26\x07", re.S)),
    ("ROR13 API hash GetProcAddress/kernel32 walk", re.compile(rb"\x49\xf7\x02\x78|\x8e\x4e\x0e\xec", re.S)),
]


def _carve_pe_at(data: bytes, off: int) -> dict | None:
    """Validate a PE at ``off`` with pefile; return a hit dict or None."""
    if off + 0x40 > len(data):
        return None
    e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew > 0x10000 or off + e_lfanew + 0x18 > len(data):
        return None
    if data[off + e_lfanew:off + e_lfanew + 4] != b"PE\x00\x00":
        return None
    pefile = optional_import("pefile")
    if pefile is None:
        return None
    blob = data[off:off + _CARVE_MAX_PE]
    try:
        pe = pefile.PE(data=blob, fast_load=True)
    except Exception:  # noqa: BLE001 - pefile raises PEFormatError and friends
        return None
    try:
        size = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        for sec in pe.sections:
            if sec.SizeOfRawData:
                size = max(size, int(sec.PointerToRawData) + int(sec.SizeOfRawData))
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        sec_dir = dirs[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]] if len(dirs) > 4 else None
        if sec_dir is not None and sec_dir.VirtualAddress and sec_dir.Size:
            end = int(sec_dir.VirtualAddress) + int(sec_dir.Size)
            if end <= len(blob):
                size = max(size, end)
        clr = len(dirs) > 14 and dirs[14].VirtualAddress != 0 and dirs[14].Size != 0
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        machine = int(pe.FILE_HEADER.Machine)
        nsec = len(pe.sections)
    except Exception:  # noqa: BLE001
        return None
    finally:
        with contextlib.suppress(Exception):
            pe.close()
    size = min(size, len(blob))
    if size < 0x40 or nsec == 0:
        return None
    ftype = "dotnet" if clr else ("dll" if is_dll else "pe")
    arch = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C4: "arm"}.get(machine, hex(machine))
    return {"offset": off, "size": size, "filetype": ftype, "data": data[off:off + size],
            "confidence": "high", "note": f"{'.NET assembly' if clr else ('DLL' if is_dll else 'PE executable')} "
                                          f"({arch}, {nsec} sections)"}


def _carve_zip_at(data: bytes, off: int) -> dict | None:
    eocd = data.find(b"PK\x05\x06", off)
    if eocd < 0 or eocd + 22 > len(data):
        return None
    comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
    end = min(len(data), eocd + 22 + comment_len)
    blob = data[off:end]
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return None
    if not names:
        return None
    return {"offset": off, "size": len(blob), "filetype": "zip", "data": blob, "confidence": "high",
            "note": f"ZIP archive, {len(names)} member(s)"}


def _carve_7z_at(data: bytes, off: int) -> dict | None:
    if off + 32 > len(data):
        return None
    nh_off, nh_size, _crc = struct.unpack_from("<QQI", data, off + 12)
    end = off + 32 + nh_off + nh_size
    if nh_size == 0 or end > len(data) or nh_off > LIMITS["max_layer_bytes"]:
        return None
    return {"offset": off, "size": end - off, "filetype": "7z", "data": data[off:end],
            "confidence": "medium", "note": "7-Zip archive"}


def _carve_gzip_at(data: bytes, off: int) -> dict | None:
    blob = data[off:off + LIMITS["max_layer_bytes"]]
    d = zlib.decompressobj(31)
    total = 0
    buf = blob
    try:
        while not d.eof:
            out = d.decompress(buf, 1 << 20)
            total += len(out)
            if total > LIMITS["max_decompressed_bytes"]:
                return None
            buf = d.unconsumed_tail
            if not buf and not d.eof:
                return None
    except zlib.error:
        return None
    size = len(blob) - len(d.unused_data)
    if total == 0 or size <= 18:
        return None
    return {"offset": off, "size": size, "filetype": "gzip", "data": blob[:size], "confidence": "high",
            "note": f"GZip stream ({total} bytes inflated)"}


def _carve_cab_at(data: bytes, off: int) -> dict | None:
    if off + 36 > len(data):
        return None
    cb = struct.unpack_from("<I", data, off + 8)[0]
    minor, major = data[off + 24], data[off + 25]
    if major != 1 or minor != 3 or cb < 36 or off + cb > len(data):
        return None
    return {"offset": off, "size": cb, "filetype": "cab", "data": data[off:off + cb], "confidence": "medium",
            "note": "Microsoft Cabinet archive"}


def _carve_rar_at(data: bytes, off: int) -> dict | None:
    end = min(len(data), off + LIMITS["max_layer_bytes"])
    return {"offset": off, "size": end - off, "filetype": "rar", "data": data[off:end], "confidence": "low",
            "note": "RAR signature (size unknown: carved to end of data)"}


_CARVE_ARCHIVES: list[tuple[bytes, Callable[[bytes, int], dict | None]]] = [
    (b"PK\x03\x04", _carve_zip_at), (b"7z\xbc\xaf\x27\x1c", _carve_7z_at), (b"\x1f\x8b\x08", _carve_gzip_at),
    (b"MSCF\x00\x00\x00\x00", _carve_cab_at), (b"Rar!\x1a\x07", _carve_rar_at),
]


def _carve_inside(off: int, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= off < b for a, b in ranges)


def _carve_iter(data: bytes, magic: bytes, limit: int = 256) -> Iterator[int]:
    pos = data.find(magic)
    n = 0
    while pos >= 0 and n < limit:
        yield pos
        n += 1
        pos = data.find(magic, pos + 1)


@provide("carve_payloads")
def carve_payloads(data: bytes) -> list[dict]:
    """Carve embedded payloads from ``data``.

    Returns dicts ``{offset, size, filetype, data, confidence, note}`` where
    filetype is pe/dll/dotnet, zip/7z/gzip/cab/rar, script or shellcode.
    Shellcode hits are heuristic flags only (confidence ``low``).
    """
    data = bytes(data or b"")[: LIMITS["max_layer_bytes"]]
    hits: list[dict] = []
    ranges: list[tuple[int, int]] = []
    for off in _carve_iter(data, b"MZ", 512):
        if _carve_inside(off, ranges):
            continue
        hit = _carve_pe_at(data, off)
        if hit:
            hits.append(hit)
            ranges.append((off, off + hit["size"]))
            if len(hits) >= _CARVE_MAX_HITS:
                break
    for magic, fn in _CARVE_ARCHIVES:
        for off in _carve_iter(data, magic, 64):
            if _carve_inside(off, ranges):
                continue
            hit = fn(data, off)
            if hit:
                hits.append(hit)
                ranges.append((off, off + hit["size"]))
    n_scripts = 0
    for rx, wide in ((_CARVE_ASCII_RUN, False), (_CARVE_WIDE_RUN, True)):
        for m in rx.finditer(data[: LIMITS["max_regex_input"]]):
            if n_scripts >= 50 or _carve_inside(m.start(), ranges):
                continue
            raw = m.group(0)
            text = raw.decode("utf-16-le", "replace").encode("utf-8") if wide else raw
            if len(_CARVE_SCRIPT_MARKERS.findall(text[:65536])) < 1:
                continue
            n_scripts += 1
            hits.append({"offset": m.start(), "size": len(raw), "filetype": "script", "data": text,
                         "confidence": "medium", "note": "embedded script text" + (" (UTF-16LE)" if wide else "")})
            ranges.append((m.start(), m.end()))
    sc_seen: list[int] = []
    for name, rx in _CARVE_SHELLCODE_PATTERNS:
        for m in rx.finditer(data[: LIMITS["max_regex_input"]]):
            off = m.start()
            if _carve_inside(off, ranges) or any(abs(off - s) < 256 for s in sc_seen) or len(sc_seen) >= 20:
                continue
            sc_seen.append(off)
            start = max(0, off - 64)
            hits.append({"offset": start, "size": min(4096, len(data) - start), "filetype": "shellcode",
                         "data": data[start:start + 4096], "confidence": "low",
                         "note": f"possible shellcode: {name} at 0x{off:x}"})
    hits.sort(key=lambda h: h["offset"])
    return hits


@provide("payload_hashes")
def payload_hashes(data: bytes, filetype: str = "") -> dict:
    """Fuzzy/structural hashes of a payload: imphash (PE), ssdeep (ppdeep), TLSH (if a lib exists)."""
    out: dict[str, str | None] = {"imphash": None, "ssdeep": None, "tlsh": None}
    if data[:2] == b"MZ":
        pefile = optional_import("pefile")
        if pefile is not None:
            with contextlib.suppress(Exception):
                pe = pefile.PE(data=data, fast_load=True)
                try:
                    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                    out["imphash"] = pe.get_imphash() or None
                finally:
                    pe.close()
    ppdeep = optional_import("ppdeep")
    if ppdeep is not None and data:
        with contextlib.suppress(Exception):
            out["ssdeep"] = ppdeep.hash(data)
    tlsh = optional_import("tlsh")
    if tlsh is not None and len(data) >= 50:
        with contextlib.suppress(Exception):
            h = tlsh.hash(data)
            out["tlsh"] = h if h and h != "TNULL" else None
    return out


@provide("shellcode_emulate")
def shellcode_emulate(data: bytes, arch: str = "x86", timeout_s: float | None = None) -> dict | None:
    """Optional Speakeasy emulation of shellcode for API/URL extraction only.

    Returns ``{"apis": [...], "urls": [...], "error": str|None}`` or None when
    Speakeasy is not installed.  Speakeasy emulates Windows in-process (no
    native execution); results are only recorded as indicators.
    """
    se_mod = optional_import("speakeasy")
    if se_mod is None or not hasattr(se_mod, "Speakeasy"):
        return None
    timeout = float(timeout_s or LIMITS["emulator_timeout_s"])
    result: dict[str, Any] = {"apis": [], "urls": [], "error": None}
    report: dict = {}
    tmpdir = tempfile.mkdtemp(prefix="npa_sc_")

    def _run() -> None:
        try:
            path = os.path.join(tmpdir, "sc.bin")
            with open(path, "wb") as fh:
                fh.write(data[: 1 << 20])
            se = se_mod.Speakeasy()
            addr = se.load_shellcode(path, "amd64" if arch in ("x64", "amd64") else "x86")
            se.run_shellcode(addr)
            report["r"] = se.get_report()
        except Exception as exc:  # noqa: BLE001 - emulator errors are expected on junk
            result["error"] = f"{type(exc).__name__}: {exc}"[:300]

    th = threading.Thread(target=_run, name="npa-speakeasy", daemon=True)
    th.start()
    th.join(timeout)
    if th.is_alive():
        result["error"] = f"timeout after {timeout:g}s"
    shutil.rmtree(tmpdir, ignore_errors=True)
    apis: list[str] = []
    strings: list[str] = []

    def _walk(o: Any, depth: int = 0) -> None:
        if depth > 12 or len(apis) > 2000:
            return
        if isinstance(o, dict):
            name = o.get("api_name")
            if isinstance(name, str):
                apis.append(name)
            for v in o.values():
                _walk(v, depth + 1)
        elif isinstance(o, (list, tuple)):
            for v in o:
                _walk(v, depth + 1)
        elif isinstance(o, str):
            strings.append(o)
    _walk(report.get("r"))
    result["apis"] = _emu_dedupe(apis)
    result["urls"] = emu_urls_in(strings)
    return result


_CARVE_KIND = {"pe": "pe", "dll": "pe", "dotnet": "dotnet", "zip": "zip", "7z": "7z", "gzip": "gzip",
               "rar": "rar", "cab": None, "script": "script"}
_CARVE_EXT = {"pe": "exe", "dll": "dll", "dotnet": "exe", "zip": "zip", "7z": "7z", "gzip": "gz",
              "rar": "rar", "cab": "cab", "script": "txt"}


@extractor("carve-embedded", kinds=("binary", "unknown"), priority=60)
def _carve_extractor(ctx: Any, layer: Any) -> list[Child] | None:
    """Carve embedded PE/DLL/.NET, archives and scripts from binary layers."""
    data = layer.data
    children: list[Child] = []
    sc_hits: list[dict] = []
    for hit in carve_payloads(data):
        if hit["offset"] == 0 and hit["size"] >= len(data):
            continue
        ft = hit["filetype"]
        if ft == "shellcode":
            sc_hits.append(hit)
            continue
        if len(children) >= LIMITS["max_children_per_layer"]:
            break
        try:
            ctx.check_extract_budget(hit["size"])
        except LimitExceeded:
            layer.notes.append("Carving stopped: extraction budget exhausted")
            break
        kind = _CARVE_KIND.get(ft)
        children.append(Child(hit["data"], technique=f"Embedded {hit['note']} carved at offset 0x{hit['offset']:x}",
                              engine="carver", kind=kind, name=f"carved_{hit['offset']:x}.{_CARVE_EXT.get(ft, 'bin')}",
                              is_payload=ft in ("pe", "dll", "dotnet"), source=f"{layer.label()} offset 0x{hit['offset']:x}",
                              meta={"carved_offset": hit["offset"], "carved_filetype": ft,
                                    "confidence": hit["confidence"]}))
    if sc_hits:
        notes = "; ".join(h["note"] for h in sc_hits[:5])
        layer.notes.append(f"Shellcode heuristics (low confidence): {notes}")
        ctx.add_finding("possible_shellcode", "Possible shellcode patterns in binary data", severity="low",
                        score=8, description="Heuristic shellcode indicators (PEB access, GetPC, API hashing): "
                        + notes, attack=["T1027"], source=layer.label(), category="obfuscation")
        sc = shellcode_emulate(sc_hits[0]["data"], "x64" if "x64" in sc_hits[0]["note"] else "x86")
        if sc:
            for u in sc.get("urls", []):
                ctx.add_ioc("url", u, f"{layer.label()} (shellcode emulated)", context="Speakeasy")
            if sc.get("apis"):
                layer.notes.append("Shellcode APIs (Speakeasy): " + ", ".join(sc["apis"][:40]))
            layer.meta["shellcode_emulation"] = {"apis": sc.get("apis", [])[:200], "urls": sc.get("urls", []),
                                                 "error": sc.get("error")}
    return children or None


# --- selftests ---------------------------------------------------------------

def _carve_build_test_pe(dotnet: bool = False, dll: bool = False, body: bytes = b"\xc3") -> bytes:
    """Build a minimal, pefile-parsable PE32 image (one .text section; never run)."""
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    chars = 0x0102 | (0x2000 if dll else 0)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, chars)
    opt = struct.pack("<HBB9I6H4I2H6I", 0x10B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000,
                      0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 2, 0x8140,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8)
    if dotnet:
        struct.pack_into("<II", dirs, 14 * 8, 0x1008, 0x48)
    sect = struct.pack("<8sIIIIIIHHI", b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = bytes(dos) + b"PE\x00\x00" + coff + opt + bytes(dirs) + sect
    hdr = hdr.ljust(0x200, b"\x00")
    return hdr + body.ljust(0x200, b"\x00")


@selftest("carver: synthetic PE / .NET / zip / script embedded in a blob", "emulators")
def _st_carve() -> None:
    pe = _carve_build_test_pe()
    net = _carve_build_test_pe(dotnet=True, dll=True)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("a.txt", "hello")
    gz = gzip.compress(b"hello " * 50)
    script = b"\n" + b"powershell -nop -c \"Write-Host 'hello'\" " * 3 + b"\n"
    blob = (b"\x00\x11" * 300 + pe + b"\xee" * 77 + net + b"\x00" * 33 + zbuf.getvalue()
            + b"\x01" * 9 + gz + b"\x02" * 5 + script + b"\x03" * 16)
    hits = carve_payloads(blob)
    by = {h["filetype"]: h for h in hits}
    assert by["pe"]["data"] == pe and by["pe"]["offset"] == 600, by.get("pe")
    assert by["dotnet"]["data"] == net, by.get("dotnet")
    assert by["zip"]["data"] == zbuf.getvalue()
    assert by["gzip"]["data"] == gz
    assert "script" in by and b"Write-Host" in by["script"]["data"]
    h = payload_hashes(pe, "pe")
    assert h["ssdeep"] and ":" in h["ssdeep"] and "imphash" in h
    ctx = AnalysisContext(blob, "blob.bin")
    try:
        layer = ctx.add_layer(blob)
        layer.kind = "binary"
        kids = _carve_extractor(ctx, layer) or []
        assert any(k.kind == "pe" and k.is_payload and k.data == pe for k in kids)
        assert any(k.kind == "dotnet" and k.is_payload for k in kids)
        assert any(k.kind == "zip" and not k.is_payload for k in kids)
    finally:
        ctx.cleanup()


@selftest("carver: shellcode heuristics + Speakeasy (mocked)", "emulators")
def _st_carve_shellcode() -> None:
    import types
    sc = b"\x90" * 16 + b"\xfc\xe8\x82\x00\x00\x00" + b"\x60\x89\xe5\x31\xc0\x64\x8b\x50\x30" + \
        b"\x64\xa1\x30\x00\x00\x00" + b"\xe8\x00\x00\x00\x00\x5d" + b"\x00" * 64
    hits = [h for h in carve_payloads(b"\x00" * 100 + sc) if h["filetype"] == "shellcode"]
    assert hits and all(h["confidence"] == "low" for h in hits)
    fake = types.ModuleType("speakeasy")

    class _FakeSE:
        def load_shellcode(self, path: str, arch: str) -> int:
            assert os.path.isfile(path) and arch == "x86"
            return 0x1000

        def run_shellcode(self, addr: int) -> None:
            return None

        def get_report(self) -> dict:
            return {"entry_points": [{"apis": [{"api_name": "kernel32.LoadLibraryA", "args": ["wininet"]},
                                               {"api_name": "wininet.InternetOpenUrlA",
                                                "args": ["0", "http://example.test/sc"]}]}]}
    fake.Speakeasy = _FakeSE  # type: ignore[attr-defined]
    saved = _optional_cache.get("speakeasy", "__absent__")
    _optional_cache["speakeasy"] = fake
    try:
        res = shellcode_emulate(sc)
        assert res and res["apis"] == ["kernel32.LoadLibraryA", "wininet.InternetOpenUrlA"], res
        assert res["urls"] == ["http://example.test/sc"]
        ctx = AnalysisContext(sc, "sc.bin")
        try:
            layer = ctx.add_layer(b"\x00" * 100 + sc)
            layer.kind = "binary"
            _carve_extractor(ctx, layer)
            assert "possible_shellcode" in ctx.findings
            assert any(i.value == "http://example.test/sc" for i in ctx.iocs.values())
        finally:
            ctx.cleanup()
    finally:
        if saved == "__absent__":
            _optional_cache.pop("speakeasy", None)
        else:
            _optional_cache["speakeasy"] = saved
