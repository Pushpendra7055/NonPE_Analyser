# =============================================================================
# ENGINES  (Binary Refinery in-process pipelines + generic decoder)
# =============================================================================
#
# Binary Refinery units are Python classes (``refinery.lib.loader.load(name,
# *argv)`` builds one from command-line style arguments, ``unit_a | unit_b``
# composes them and ``data | pipeline`` runs them).  Everything here runs
# in-process: no shell, no subprocess, no eval.  Unit names are validated
# against ``binref_units()`` (05_setup) and a deny-list of units that touch the
# file system, the clipboard or spawn processes.  Arguments are restricted to
# a safe character set and to side-effect free multibin handlers.

#: Units that could leave the process sandbox (spawn, write/read files) or
#: take nested pipelines as arguments.  Never allowed in a pipeline string.
_BR_DENY_UNITS = frozenset({
    "run", "dump", "d2p", "dumprel", "ef", "emit", "peek", "iemap", "loop", "reduce",
    "couple", "clip", "winclip", "scope", "push", "pop", "put", "eat", "qb", "qf",
})
#: Multibin argument handlers that are side-effect free (``s:text``, ``h:0a0b``).
_BR_SAFE_HANDLERS = ("s", "S", "u", "U", "h", "H", "a", "A", "q", "Q")
_BR_SHELL_META = re.compile(r"[;&$`<>\r\n\x00]|\|\||\$\(|\[|\]")
_BR_UNIT_NAME = re.compile(r"^[a-z][a-z0-9\-]{0,31}$")
_BR_ARG_PLAIN = re.compile(r"^[A-Za-z0-9_.,=+\-/\\%{}#@!?*~^ ]{0,256}$")


def _br_units_set() -> set[str]:
    units_fn = service("binref_units")
    names: list[str] = []
    if units_fn is not None:
        with contextlib.suppress(Exception):
            names = list(units_fn())
    if not names:
        with contextlib.suppress(Exception):
            from refinery.__unit__ import UNITS as _units  # type: ignore[import-not-found]
            names = list(_units)
    return set(names)


def _br_check_arg(arg: str) -> None:
    if arg in ("-h", "--help", "-v", "--verbose") or arg.startswith("--help"):
        raise ValueError(f"binref argument not allowed: {arg!r}")
    if ":" in arg:
        head = arg.split(":", 1)[0]
        if head not in _BR_SAFE_HANDLERS:
            raise ValueError(f"binref argument handler not allowed: {head!r}")
        if len(arg) > 4096:
            raise ValueError("binref argument too long")
        return
    if not _BR_ARG_PLAIN.match(arg):
        raise ValueError(f"binref argument contains forbidden characters: {arg!r}")
    _br_check_path(arg)


def _br_check_path(arg: str) -> None:
    """Reject arguments a unit could open as a file.

    binref_run runs in-process on a worker thread, so it cannot chdir into an
    empty folder: some units read a bare argument as a path relative to the
    current directory.  Absolute paths, ``..``, path separators and names of
    existing files are refused (handler forms such as ``s:``/``h:`` are checked
    by the caller and never reach this point).
    """
    if not arg:
        return
    if os.path.isabs(arg) or re.match(r"^[A-Za-z]:", arg) or arg.startswith(("~", "\\\\")):
        raise ValueError(f"binref argument looks like an absolute path: {arg!r}")
    if ".." in arg:
        raise ValueError(f"binref argument contains '..': {arg!r}")
    if "/" in arg or "\\" in arg:
        raise ValueError(f"binref argument contains a path separator: {arg!r}")
    hit = False
    with contextlib.suppress(OSError, ValueError):
        hit = os.path.exists(arg) or (any(ch in arg for ch in "*?") and _br_glob_hit(arg))
    if hit:
        raise ValueError(f"binref argument names an existing file: {arg!r}")


def _br_glob_hit(pattern: str) -> bool:
    """True when ``pattern`` matches anything in the current directory."""
    import glob as _br_glob
    return bool(_br_glob.glob(pattern))


def binref_parse(pipeline: str) -> list[tuple[str, list[str]]]:
    """Parse ``"unit args | unit"`` into ``[(unit, [args])]`` without a shell.

    Raises ValueError on shell metacharacters, frame syntax, unknown or denied
    unit names and unsafe arguments.
    """
    import shlex
    if not isinstance(pipeline, str) or not pipeline.strip():
        raise ValueError("empty binref pipeline")
    if len(pipeline) > 8192:
        raise ValueError("binref pipeline too long")
    if _BR_SHELL_META.search(pipeline):
        raise ValueError("binref pipeline contains shell metacharacters or frame syntax")
    lexer = shlex.shlex(pipeline, posix=True, punctuation_chars="|")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise ValueError(f"cannot parse binref pipeline: {exc}") from None
    stages: list[list[str]] = [[]]
    for tok in tokens:
        if tok == "|":
            stages.append([])
        elif set(tok) == {"|"}:
            raise ValueError("binref pipeline contains shell metacharacters")
        else:
            stages[-1].append(tok)
    known = _br_units_set()
    if not known:
        raise ValueError("Binary Refinery is not installed")
    out: list[tuple[str, list[str]]] = []
    for st in stages:
        if not st:
            raise ValueError("empty stage in binref pipeline")
        name, args = st[0], st[1:]
        if not _BR_UNIT_NAME.match(name):
            raise ValueError(f"invalid binref unit name: {name!r}")
        if name in _BR_DENY_UNITS:
            raise ValueError(f"binref unit not allowed: {name}")
        if name not in known:
            raise ValueError(f"unknown binref unit: {name}")
        for a in args:
            _br_check_arg(a)
        out.append((name, args))
    if len(out) > 32:
        raise ValueError("binref pipeline has too many stages")
    return out


@provide("binref_run")
def binref_run(pipeline: str, data: bytes, timeout_s: float = 10, max_output: int | None = None
               ) -> bytes:
    """Run a Binary Refinery pipeline (e.g. ``"b64 | zl"``) in-process.

    Every unit is validated against ``binref_units()``; unknown units, denied
    units and shell metacharacters raise ValueError.  The pipeline runs in a
    worker thread with a timeout (TimeoutError) and an output-size limit
    (LimitExceeded).  Multiple output chunks are joined with newlines.  Unit
    failures raise RuntimeError.
    """
    stages = binref_parse(pipeline)
    loader = optional_import("refinery.lib.loader")
    if loader is None:
        raise ServiceUnavailable("Binary Refinery is not installed")
    limit = int(max_output or LIMITS["max_layer_bytes"])
    units = []
    for name, args in stages:
        try:
            unit = loader.load(name, *args)
        except BaseException as exc:  # noqa: BLE001 - argparse errors are BaseExceptions
            raise ValueError(f"invalid arguments for binref unit {name}: {exc}") from None
        with contextlib.suppress(Exception):
            unit.log_detach()
        units.append(unit)
    pipe = units[0]
    for u in units[1:]:
        pipe = pipe | u
    result: dict[str, Any] = {}

    def _work() -> None:
        chunks: list[bytes] = []
        total = 0
        try:
            for chunk in (bytes(data) | pipe):
                b = bytes(chunk)
                total += len(b) + 1
                if total > limit:
                    result["error"] = LimitExceeded("binref output exceeds the size limit")
                    return
                chunks.append(b)
            result["out"] = b"\n".join(chunks)
        except BaseException as exc:  # noqa: BLE001 - refinery raises many types
            partial = getattr(exc, "partial", None)
            if isinstance(partial, (bytes, bytearray)) and partial:
                result["out"] = bytes(partial)
            else:
                result["error"] = RuntimeError(f"binref {pipeline!r} failed: "
                                               f"{type(exc).__name__}: {exc}"[:500])

    worker = threading.Thread(target=_work, name="binref-run", daemon=True)
    worker.start()
    worker.join(max(0.1, float(timeout_s)))
    if worker.is_alive():
        raise TimeoutError(f"binref pipeline {pipeline!r} timed out after {timeout_s}s")
    if "error" in result:
        raise result["error"]
    return result.get("out", b"")


def _br_norm(text: str) -> str:
    """Normalise code for 'did anything really change' comparisons."""
    t = text.lower().replace('"', "'")
    return re.sub(r"[\s;]+", "", t)


def _br_unit_ok(name: str) -> bool:
    return name in _br_units_set()


def _br_engine_run(ctx: AnalysisContext, layer: Layer, unit: str, technique: str,
                   lang: str | None, timeout_s: float = 20) -> list[Child] | None:
    if not _br_unit_ok(unit) or not layer.data.strip():
        return None
    t0 = time.time()
    try:
        out = binref_run(unit, layer.data, timeout_s=timeout_s)
    except (ValueError, RuntimeError, TimeoutError, LimitExceeded, ServiceUnavailable) as exc:
        ctx.audit_event(f"binref:{unit}", "error", str(exc)[:300])
        return None
    ctx.audit_event(f"binref:{unit}", "run", f"{len(layer.data)} -> {len(out)} bytes",
                    int((time.time() - t0) * 1000))
    if not out.strip():
        return None
    if _br_seen_before(ctx, layer, out):
        return None
    return [Child(data=out, technique=technique, engine=f"binref:{unit}", kind="script",
                  lang=lang, source=layer.label())]


@engine("binref:dps1", "binref", ["powershell"], priority=10)
def _eng_binref_dps1(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Binary Refinery AST PowerShell deobfuscator (constant folding, format strings)."""
    return _br_engine_run(ctx, layer, "dps1",
                          "PowerShell AST deobfuscation (constant folding, format strings, "
                          "string operations, invoke simplification)", "powershell")


@engine("binref:djs", "binref", ["jscript"], priority=10)
def _eng_binref_djs(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Binary Refinery AST JavaScript deobfuscator and pretty-printer."""
    return _br_engine_run(ctx, layer, "djs",
                          "JavaScript AST deobfuscation (constant folding, string arrays, "
                          "dead code removal)", "jscript")


@engine("binref:dvba", "binref", ["vba", "vbscript"], priority=10)
def _eng_binref_dvba(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Binary Refinery AST VBA deobfuscator (also fits plain VBScript)."""
    return _br_engine_run(ctx, layer, "dvba",
                          "VBA/VBScript AST deobfuscation (Chr() chains, string concatenation, "
                          "constant folding)", layer.lang or "vba")


@engine("binref:bat", "python", ["batch"], priority=80)
def _eng_binref_bat(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Binary Refinery batch emulator: emits every command line that would run.

    Registered after our own batch expander (same tier, later priority) so it
    acts as a second opinion when the expander produces nothing.
    """
    if not _br_unit_ok("bat") or not layer.data.strip():
        return None
    t0 = time.time()
    try:
        out = binref_run("bat", layer.data, timeout_s=20)
    except (ValueError, RuntimeError, TimeoutError, LimitExceeded, ServiceUnavailable) as exc:
        ctx.audit_event("binref:bat", "error", str(exc)[:300])
        return None
    ctx.audit_event("binref:bat", "run", f"{len(layer.data)} -> {len(out)} bytes",
                    int((time.time() - t0) * 1000))
    commands = _br_bat_new_commands(layer.text, decode_text(out))
    if not commands:
        return None
    data = ("\r\n".join(commands) + "\r\n").encode("utf-8")
    if _br_seen_before(ctx, layer, data):
        return None
    return [Child(data=data, technique="Batch emulation (environment-variable expansion)",
                  engine="binref:bat", kind="script", lang="batch", source=layer.label())]


def _br_line_norm(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip().lstrip("@").strip()).lower()


def _br_bat_new_commands(original: str, emulated: str) -> list[str]:
    """Emulated command lines minus those already present verbatim in the input.

    Returns [] when the emulation adds nothing (no variable was expanded, no
    caret removed, no nested command resolved).
    """
    orig = {_br_line_norm(x) for x in original.splitlines() if x.strip()}
    cmds: list[str] = []
    seen: set[str] = set()
    for line in emulated.splitlines():
        n = _br_line_norm(line)
        if not n or n in seen:
            continue
        seen.add(n)
        cmds.append(line.strip())
    if not cmds or {_br_line_norm(c) for c in cmds} <= orig:
        return []
    return cmds


def _br_seen_before(ctx: AnalysisContext, layer: Layer, data: bytes) -> bool:
    """True when ``data`` equals (normalised) this layer or one of its ancestors."""
    target = _br_norm(decode_text(data))
    by_id = {lyr.id: lyr for lyr in ctx.layers}
    cur: Layer | None = layer
    hops = 0
    while cur is not None and hops < 64:
        if _br_norm(cur.text) == target:
            return True
        cur = by_id.get(cur.parent) if cur.parent is not None else None
        hops += 1
    return False


# --- generic decoder ------------------------------------------------------------

_GD_B64 = re.compile(r"^[A-Za-z0-9+/\s]+={0,2}\s*$")
_GD_B64URL = re.compile(r"^[A-Za-z0-9\-_\s]+={0,2}\s*$")
_GD_HEX = re.compile(r"^(?:[0-9a-fA-F]{2}[\s,:]*)+$")
_GD_HEXESC = re.compile(r"^(?:\s*(?:\\x|0x|%|\\u00)[0-9a-fA-F]{2}[\s,;]*)+$")
_GD_NUMS = re.compile(r"^\s*\d{1,6}(?:\s*[,;\s]\s*\d{1,6})+\s*$")
_GD_BLOB = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
_GD_MAGICS = (b"MZ", b"\x1f\x8b", b"PK\x03\x04", b"%PDF", b"\xd0\xcf\x11\xe0", b"{\\rtf",
              b"7z\xbc\xaf", b"Rar!", b"\x7fELF", b"L\x00\x00\x00\x01\x14\x02\x00")


#: Common shellcode prologues (cld; call / x64 stack alignment).  Base64 that decodes
#: to these is kept as a payload, not as text (DSN'22: 65% of level-3 Base64 in
#: real PowerShell is binary).
_GD_SHELLCODE = (b"\xfc\xe8", b"\xfc\x48\x83\xe4\xf0", b"\xfc\x48\x83\xe4", b"\xe8\x00\x00\x00\x00")


def _gd_strip(text: str) -> str:
    t = text.strip().strip("\ufeff").strip()
    for o, c in (("'", "'"), ('"', '"'), ("(", ")"), ("[", "]"), ("{", "}"), ("@(", ")")):
        if t.startswith(o) and t.endswith(c) and len(t) > len(o) + len(c):
            t = t[len(o):-len(c)].strip()
    return t


def _gd_is_zlib(b: bytes) -> bool:
    return len(b) > 2 and b[0] == 0x78 and (b[0] * 256 + b[1]) % 31 == 0


def _gd_decompress(data: bytes) -> tuple[bytes, str] | None:
    """Try gzip / zlib / raw deflate (bounded by LIMITS)."""
    cap = LIMITS["max_decompressed_bytes"]
    attempts: list[tuple[int, str]] = []
    if data[:2] == b"\x1f\x8b":
        attempts.append((16 + zlib.MAX_WBITS, "GZip decompression"))
    if _gd_is_zlib(data):
        attempts.append((zlib.MAX_WBITS, "Zlib decompression"))
    attempts.append((-zlib.MAX_WBITS, "Deflate decompression"))
    for wbits, name in attempts:
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, cap)
            if d.unconsumed_tail:
                raise LimitExceeded("decompression limit")
            if out and (wbits != -zlib.MAX_WBITS or d.eof):
                return out, name
        except zlib.error:
            continue
    return None


def _gd_textish(b: bytes) -> bool:
    return bool(b) and printable_ratio(b[:65536]) > 0.9


def _gd_useful(b: bytes) -> bool:
    """Decoded output must be text, a known file type or compressed data."""
    if not b:
        return False
    if b.startswith(_GD_MAGICS) or b.startswith(_GD_SHELLCODE) or _gd_is_zlib(b):
        return True
    if _gd_textish(b):
        text = decode_text(b[:65536])
        return sum(ch.isalnum() or ch.isspace() for ch in text) / max(1, len(text)) > 0.6
    return _gd_decompress(b) is not None


def _gd_decode_once(text: str) -> tuple[bytes, str] | None:
    """Decode one encoding layer of ``text`` (whole text, already stripped)."""
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 8:
        return None
    if _GD_HEXESC.match(text):
        vals = re.findall(r"(?:\\x|0x|%|\\u00)([0-9a-fA-F]{2})", text)
        return bytes(int(v, 16) for v in vals), "Hex escape decode"
    if _GD_NUMS.match(text):
        nums = [int(n) for n in re.findall(r"\d+", text)]
        if len(nums) >= 4:
            if max(nums) <= 255:
                return bytes(nums), "Decimal byte array decode"
            if max(nums) <= 0x10FFFF:
                with contextlib.suppress(ValueError):
                    return "".join(map(chr, nums)).encode("utf-8"), "Char-code array decode"
    if _GD_HEX.match(text) and len(compact.replace(",", "").replace(":", "")) % 2 == 0 \
            and len(compact) >= 16:
        hx = re.sub(r"[\s,:]", "", text)
        if not hx.isdigit():                      # all-digit strings are numbers
            with contextlib.suppress(ValueError):
                raw = bytes.fromhex(hx)
                if _gd_useful(raw):
                    return raw, "Hex decode"
    if len(compact) >= 16 and (_GD_B64.match(text) or _GD_B64URL.match(text)):
        if compact.isalpha() or compact.isdigit():
            return None                           # plain words, not base64
        padded = compact + "=" * (-len(compact) % 4)
        try:
            if _GD_B64.match(text):
                raw = base64.b64decode(padded, validate=True)
                name = "Base64 decode"
            else:
                raw = base64.urlsafe_b64decode(padded)
                name = "Base64 (URL-safe) decode"
        except (binascii.Error, ValueError):
            return None
        if looks_utf16le(raw):
            raw = raw.decode("utf-16-le", "replace").encode("utf-8")
            name += " (UTF-16LE)"
        if not _gd_useful(raw):
            return None
        return raw, name
    return None


def generic_decode(data: bytes, max_steps: int = 6, allow_blob: bool = True
                   ) -> tuple[bytes, list[str]] | None:
    """Decode whole-layer (or one dominant blob) encodings: base64, hex, decimal/
    char-code arrays, UTF-16LE base64, gzip, zlib and raw deflate.

    Returns ``(decoded, [technique, ...])`` or None when nothing applied.
    """
    cur = data
    steps: list[str] = []
    for _ in range(max_steps):
        dec = None
        if cur[:2] == b"\x1f\x8b" or _gd_is_zlib(cur) or (steps and not _gd_textish(cur)):
            dec = _gd_decompress(cur)
        if dec is not None:
            cur, name = dec
            steps.append(name)
            continue
        if not _gd_textish(cur):
            break
        text = _gd_strip(decode_text(cur))
        one = _gd_decode_once(text)
        if one is None and not steps and allow_blob:
            blobs = _GD_BLOB.findall(text[: LIMITS["max_regex_input"]])
            if blobs:
                best = max(blobs, key=len)
                if len(best) >= 0.6 * len(re.sub(r"\s+", "", text)):
                    one = _gd_decode_once(best)
                    if one is not None:
                        one = (one[0], one[1] + " of the dominant blob")
        if one is None:
            break
        cur, name = one
        steps.append(name)
        if len(cur) > LIMITS["max_layer_bytes"]:
            break
    if not steps or cur == data or not _gd_useful(cur):
        return None
    return cur, steps


@engine("generic-decoder", "python", ["*"], priority=10)
def _eng_generic_decoder(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Decode a layer that is entirely (or dominated by) one encoded blob."""
    if len(layer.data) > LIMITS["max_regex_input"]:
        return None
    # the dominant-blob rule only for plain text: script engines handle embedded blobs
    res = generic_decode(layer.data, allow_blob=layer.lang in (None, "text"))
    if res is None:
        return None
    out, steps = res
    kind = None
    is_payload = False
    if out[:2] == b"MZ":
        kind, is_payload = "pe", True
    elif out.startswith(_GD_SHELLCODE):
        kind, is_payload = "shellcode", True
    elif not _gd_textish(out) and not out.startswith(_GD_MAGICS):
        is_payload = True               # binary stays a payload (carving), not a script
    return [Child(data=out, technique=" + ".join(steps), engine="generic-decoder", kind=kind,
                  is_payload=is_payload, source=layer.label())]


# --- selftests ------------------------------------------------------------------

def _br_test_ctx(data: bytes, lang: str, name: str = "t.txt") -> tuple[AnalysisContext, Layer]:
    """Minimal context + layer for engine-path tests."""
    ctx = AnalysisContext(data, name)
    layer = ctx.add_layer(data, None)
    layer.kind, layer.lang = "script", lang
    return ctx, layer


@selftest("binref_run rejects unknown units and shell metacharacters", "scripts")
def _st_binref_reject() -> None:
    for bad in ("nosuchunit_xyz", "b64 ; calc", "b64 && whoami", "b64 | run calc", "b64 `x`",
                "b64 $(id)", "b64 > out.txt", "dump x", "b64 [| zl ]", "xor read:C:/x",
                "xor env:PATH", "b64 || zl", "../b64", "b64 | ", "b64 -h"):
        try:
            binref_run(bad, b"aGVsbG8=")
        except ValueError:
            continue
        raise AssertionError(f"binref_run accepted {bad!r}")


@selftest("binref_run rejects file-path arguments (cwd, absolute, .., separators)", "scripts")
def _st_binref_paths() -> None:
    probe = Path.cwd() / f"npa_binref_probe_{secrets.token_hex(4)}.txt"
    try:
        with contextlib.suppress(OSError):
            probe.write_bytes(b"secret")
        bad = ["/etc/passwd", "C:/Windows/win.ini", "..", "a/../b", "sub/file", "sub\\file",
               "~/x", "\\\\host\\share"]
        if probe.exists():
            bad.append(probe.name)
        for arg in bad:
            try:
                _br_check_arg(arg)
            except ValueError:
                continue
            raise AssertionError(f"binref accepted path-like argument {arg!r}")
        for ok in ("s:key", "h:0a0b", "0x41", "secret", "5"):
            _br_check_arg(ok)          # handler forms and plain words stay allowed
        if probe.exists() and _br_units_set():
            try:
                binref_run(f"xor {probe.name}", b"abc")
            except ValueError:
                pass
            else:
                raise AssertionError("binref_run read a file from the cwd")
    finally:
        with contextlib.suppress(OSError):
            probe.unlink()


@selftest("binref_run b64 | zl roundtrip", "scripts")
def _st_binref_run() -> None:
    if not {"b64", "zl", "hex"} <= _br_units_set():
        return
    blob = base64.b64encode(zlib.compress(b"echo hello"))
    assert binref_run("b64 | zl", blob) == b"echo hello"
    assert binref_run("hex", b"68656c6c6f") == b"hello"


@selftest("binref engines dps1/djs/dvba/bat (if installed)", "scripts")
def _st_binref_engines() -> None:
    units = _br_units_set()
    if "dps1" in units:
        ctx, lyr = _br_test_ctx(b"iex ('Write-Host \"hel'+'lo\"')", "powershell")
        try:
            out = _eng_binref_dps1(ctx, lyr)
            assert out and b'write-host "hello"' in out[0].data.lower(), out
        finally:
            ctx.cleanup()
    if "djs" in units:
        ctx, lyr = _br_test_ctx(b"var a='WScript.Ec'+'ho';eval(a+'(\"hello\")');", "jscript")
        try:
            out = _eng_binref_djs(ctx, lyr)
            assert out is None or out[0].data.strip(), out
        finally:
            ctx.cleanup()
    if "dvba" in units:
        ctx, lyr = _br_test_ctx(b'Sub X()\nMsgBox "he" & "llo"\nEnd Sub\n', "vba")
        try:
            out = _eng_binref_dvba(ctx, lyr)
            assert out and b'"hello"' in out[0].data, out
        finally:
            ctx.cleanup()
    if "bat" in units:
        ctx, lyr = _br_test_ctx(b"@echo off\nset a=ec\nset b=ho\n%a%%b% hello\n", "batch")
        try:
            out = _eng_binref_bat(ctx, lyr)
            assert out and b"echo hello" in out[0].data, out
            assert b"set a=" not in out[0].data.lower() and out[0].data.count(b"echo hello") == 1
            nxt = ctx.add_layer(out[0].data, lyr, out[0])
            nxt.kind, nxt.lang = "script", "batch"
            assert _eng_binref_bat(ctx, nxt) is None, "re-decoding must stop"
        finally:
            ctx.cleanup()
        for plain in (b"cmd.exe /c echo hello\r\n", b"echo hello\r\n"):
            ctx, lyr = _br_test_ctx(plain, "batch")
            try:
                res = _eng_binref_bat(ctx, lyr)
                if res:
                    nxt = ctx.add_layer(res[0].data, lyr, res[0])
                    nxt.kind, nxt.lang = "script", "batch"
                    assert _eng_binref_bat(ctx, nxt) is None, (plain, res[0].data)
            finally:
                ctx.cleanup()


@selftest("generic decoder: base64/hex/decimal/utf16/gzip/zlib/deflate", "scripts")
def _st_generic_decoder() -> None:
    target = b'Write-Host "hello"'
    raw_deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = raw_deflate.compress(target) + raw_deflate.flush()
    cases = [
        base64.b64encode(target),
        base64.b64encode(target.decode().encode("utf-16-le")),
        target.hex().encode(),
        ",".join(str(b) for b in target).encode(),
        " ".join(f"0x{b:02x}" for b in target).encode(),
        base64.b64encode(gzip.compress(target)),
        base64.b64encode(zlib.compress(target)),
        base64.b64encode(deflated),
        gzip.compress(target),
        b"'" + base64.b64encode(target * 4) + b"'",
    ]
    for c in cases:
        ctx, lyr = _br_test_ctx(c, "text")
        try:
            out = _eng_generic_decoder(ctx, lyr)
            assert out and target in out[0].data, (c[:40], out)
        finally:
            ctx.cleanup()
    for plain in (b"Write-Host hello world this is plain", b"echo deadbeefcafebabe1234",
                  b"Invoke-WebRequest-Something-Long"):
        ctx, lyr = _br_test_ctx(plain, "powershell")
        try:
            assert _eng_generic_decoder(ctx, lyr) is None, plain
        finally:
            ctx.cleanup()


@selftest("generic decoder: base64 of binary/shellcode becomes a payload", "scripts")
def _st_generic_binary() -> None:
    sc = b"\xfc\xe8\x82\x00\x00\x00" + bytes(range(1, 120))     # synthetic prologue, no code
    data = base64.b64encode(sc)
    res = generic_decode(data)
    assert res is not None and res[0] == sc, res
    ctx, layer = _br_test_ctx(data, "text")
    try:
        kids = _eng_generic_decoder(ctx, layer) or []
    finally:
        ctx.cleanup()
    assert kids and kids[0].is_payload and kids[0].kind == "shellcode", kids
    txt = base64.b64encode(b"echo hello from a synthetic sample")
    ctx, layer = _br_test_ctx(txt, "text")
    try:
        kids = _eng_generic_decoder(ctx, layer) or []
    finally:
        ctx.cleanup()
    assert kids and not kids[0].is_payload, kids
