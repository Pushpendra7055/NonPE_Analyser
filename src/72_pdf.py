# =============================================================================
# DOCUMENTS (PDF)
# =============================================================================
#
# Static PDF analysis.  Every PDF is parsed in-process ONLY with pikepdf (qpdf)
# and our own raw byte scanner; nothing here renders a page or runs JavaScript.
# Rendering (QR codes, visible link text, page text) happens in the isolated
# child process implemented in the QR part (``_render-pdf``), which this part
# reaches through ``_pdfqr_child_result`` when the QR part is built in.
#
# Fills ``ctx.document["pdf"]`` = {"keywords", "anomalies", "js", "actions",
# "attachments", ...} plus ``links``, ``embedded``, ``metadata``,
# ``encryption`` and ``structure``.

import urllib.parse as _pdf_urlparse

#: pdfid-style keywords counted in the raw file (and inside object streams).
PDF_KEYWORDS: tuple[str, ...] = (
    "/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile",
    "/RichMedia", "/XFA", "/AcroForm", "/SubmitForm", "/URI", "/GoToR", "/GoToE",
    "/ObjStm", "/Encrypt", "/ImportData", "/JBIG2Decode", "/Page", "/XObject",
)
_PDF_RAW_TOKENS: tuple[bytes, ...] = (b"obj", b"endobj", b"stream", b"endstream", b"xref",
                                      b"trailer", b"startxref")
_PDF_NAME_RE = re.compile(rb"/[^\x00\t\n\x0c\r \[\]()<>{}/%]{1,127}")
_PDF_HEX_ESC_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_EOF_RE = re.compile(rb"%%EOF")
_PDF_STARTXREF_RE = re.compile(rb"startxref\s+(\d{1,12})")
_PDF_URLISH_RE = re.compile(
    r"(?i)(?<![a-z0-9.\-])((?:https?|ftp)://[^\s<>\"']+|(?:www\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,24}(?::\d{1,5})?(?:/[^\s<>\"']*)?)")
_PDF_XFA_SCRIPT_RE = re.compile(r"(?is)<script\b([^>]*)>(.*?)</script\s*>")
_PDF_EXEC_EXT = (".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".js", ".jse", ".vbs",
                 ".vbe", ".wsf", ".wsh", ".hta", ".lnk", ".bat", ".cmd", ".ps1", ".psm1",
                 ".jar", ".iso", ".img", ".vhd", ".vhdx", ".one", ".docm", ".xlsm", ".pptm")
_PDF_ACTION_TYPES = ("/JavaScript", "/Launch", "/URI", "/SubmitForm", "/GoToR", "/GoToE",
                     "/ImportData", "/Rendition", "/RichMediaExecute")
_PDF_AA_LABELS = {
    "/O": "page open", "/C": "page close", "/WC": "document will close",
    "/WS": "document will save", "/DS": "document did save", "/WP": "document will print",
    "/DP": "document did print", "/E": "cursor enter", "/X": "cursor exit",
    "/D": "mouse down", "/U": "mouse up", "/Fo": "focus", "/Bl": "blur",
    "/PO": "page open", "/PC": "page close", "/PV": "page visible", "/PI": "page invisible",
    "/K": "keystroke", "/F": "format", "/V": "validate", "/Calculate": "calculate",
}
_PDF_OPEN_TRIGGERS = ("OpenAction", "page open", "page visible", "Names/JavaScript")
_PDF_MAX_OBJECTS = 200_000
_PDF_MAX_WALK_DEPTH = 12


class _PdfState:
    """Per-PDF scratch state (one instance per extractor call, never shared)."""

    def __init__(self, ctx: Any, layer: Any, data: bytes) -> None:
        self.ctx = ctx
        self.layer = layer
        self.data = data
        self.decoded_total = 0
        self.children: list[Child] = []
        self.js: list[dict] = []
        self.actions: list[dict] = []
        self.attachments: list[dict] = []
        self.links: list[dict] = []
        self.anomalies: list[dict] = []
        self.structure: list[dict] = []
        self.seen_js: set[str] = set()
        self.seen_actions: set[tuple] = set()
        self.seen_attach: set[str] = set()
        self.seen_objs: set[tuple] = set()
        self.objstm_text: list[bytes] = []

    def budget(self) -> int:
        """Bytes still allowed for stream decoding in this PDF."""
        return max(0, min(LIMITS["max_layer_bytes"],
                          LIMITS["max_decompressed_bytes"] - self.decoded_total))

    def anomaly(self, type_: str, detail: str, severity: str = "low") -> None:
        if not any(a["type"] == type_ and a["detail"] == detail for a in self.anomalies):
            self.anomalies.append({"type": type_, "detail": detail[:500], "severity": severity})

    def add_child(self, child: Child) -> None:
        if len(self.children) < LIMITS["max_children_per_layer"]:
            self.children.append(child)


# --- raw scanner ----------------------------------------------------------------

def pdf_keyword_scan(data: bytes) -> dict:
    """pdfid-style scan of raw PDF bytes.

    Returns ``{"keywords": {name: count}, "obfuscated": {name: count},
    "tokens": {...}, "header_offset": int, "version": str|None,
    "eof_count": int, "startxref": [int], "trailing_bytes": int}``.
    Hex-escaped names such as ``/J#61vaScript`` are normalised and counted
    under the real name and separately under ``obfuscated``.
    """
    data = data[: LIMITS["max_sample_bytes"]]
    keywords = {k: 0 for k in PDF_KEYWORDS}
    obfuscated: dict[str, int] = {}
    for m in _PDF_NAME_RE.finditer(data):
        raw = m.group(0)
        norm = _PDF_HEX_ESC_RE.sub(lambda h: bytes([int(h.group(1), 16)]), raw)
        name = norm.decode("latin-1")
        if name in keywords:
            keywords[name] += 1
            if norm != raw:
                obfuscated[name] = obfuscated.get(name, 0) + 1
        elif norm != raw and len(name) > 1:
            # Hex-escaped name that is not one of ours: still an obfuscation sign.
            obfuscated[name] = obfuscated.get(name, 0) + 1
    tokens = {t.decode(): len(re.findall(rb"(?<![A-Za-z])" + t + rb"(?![A-Za-z])", data))
              for t in _PDF_RAW_TOKENS}
    header_offset = data.find(b"%PDF-")
    version = None
    if header_offset >= 0:
        vm = re.match(rb"%PDF-(\d\.\d)", data[header_offset:header_offset + 16])
        version = vm.group(1).decode() if vm else None
    eofs = [m.end() for m in _PDF_EOF_RE.finditer(data)]
    trailing = 0
    if eofs:
        tail = data[eofs[-1]:]
        trailing = len(tail.strip(b"\r\n\t \x00\x0c"))
    return {
        "keywords": keywords,
        "obfuscated": obfuscated,
        "tokens": tokens,
        "header_offset": header_offset,
        "version": version,
        "eof_count": len(eofs),
        "last_eof_end": eofs[-1] if eofs else -1,
        "startxref": [int(m.group(1)) for m in _PDF_STARTXREF_RE.finditer(data)],
        "trailing_bytes": trailing,
    }


def _pdf_raw_anomalies(st: _PdfState, scan: dict) -> None:
    data = st.data
    if scan["header_offset"] < 0:
        st.anomaly("no_header", "no %PDF- header found", "medium")
    elif scan["header_offset"] > 0:
        st.anomaly("header_offset", f"%PDF- header at offset {scan['header_offset']} "
                   f"({'beyond' if scan['header_offset'] > 1024 else 'within'} the first 1024 bytes)",
                   "medium" if scan["header_offset"] > 1024 else "low")
    eofs = scan["eof_count"]
    linearized = b"/Linearized" in data[:4096]
    if eofs == 0:
        st.anomaly("no_eof", "no %%EOF marker (truncated or malformed)", "low")
    elif eofs > 1:
        updates = eofs - 1 - (1 if linearized else 0)
        if updates > 0:
            st.anomaly("incremental_updates", f"{eofs} %%EOF markers: {updates} incremental "
                       "update(s) appended to the original file", "low")
    if scan["trailing_bytes"] > 0:
        st.anomaly("data_after_eof", f"{scan['trailing_bytes']} non-whitespace byte(s) after "
                   "the last %%EOF", "medium")
    for off in scan["startxref"][-3:]:
        base = max(0, scan["header_offset"])
        ok = False
        for cand in (off, off + base):
            chunk = data[cand:cand + 32]
            if chunk.startswith(b"xref") or re.match(rb"\s*\d+\s+\d+\s+obj", chunk):
                ok = True
                break
        if not ok:
            st.anomaly("bad_startxref", f"startxref {off} does not point at an xref table or stream",
                       "low")
    if scan["obfuscated"]:
        names = ", ".join(f"{k} x{v}" for k, v in sorted(scan["obfuscated"].items())[:12])
        st.anomaly("hex_obfuscated_names", f"hex-escaped PDF names: {names}", "medium")


# --- bounded stream decoding -------------------------------------------------------

def _pdf_flate(raw: bytes, cap: int) -> bytes:
    """Inflate with an output cap; salvages the readable prefix of corrupt streams."""
    for wbits in (15, -15):
        d = zlib.decompressobj(wbits)
        try:
            out = d.decompress(raw, cap + 1)
        except zlib.error:
            continue
        if len(out) > cap or d.unconsumed_tail:
            raise LimitExceeded("decompression limit exceeded (Flate)")
        return out
    # Corrupt stream (common in malware): decode chunk-wise and keep the good prefix.
    d = zlib.decompressobj(15)
    buf = bytearray()
    for i in range(0, len(raw), 64):
        try:
            buf += d.decompress(raw[i:i + 64], cap + 1 - len(buf))
        except zlib.error:
            break
        if len(buf) > cap or d.unconsumed_tail:
            raise LimitExceeded("decompression limit exceeded (Flate)")
    return bytes(buf)


def _pdf_ahx(raw: bytes) -> bytes:
    body = raw.split(b">", 1)[0]
    hexs = re.sub(rb"[^0-9A-Fa-f]", b"", body)
    if len(hexs) % 2:
        hexs += b"0"
    return binascii.unhexlify(hexs)


def _pdf_a85(raw: bytes) -> bytes:
    body = re.sub(rb"\s+", b"", raw)
    if body.startswith(b"<~"):
        body = body[2:]
    body = body.split(b"~>", 1)[0]
    try:
        return base64.a85decode(body)
    except ValueError:
        # Drop the incomplete final group.
        cut = len(body.replace(b"z", b"")) % 5
        return base64.a85decode(body[:-cut] if cut else body)


def _pdf_lzw(raw: bytes, cap: int, early: int = 1) -> bytes:
    out = bytearray()
    table: list[bytes] = [bytes([i]) for i in range(256)] + [b"", b""]
    width, bitbuf, bits, prev = 9, 0, 0, b""
    for byte in raw:
        bitbuf = (bitbuf << 8) | byte
        bits += 8
        while bits >= width:
            bits -= width
            code = (bitbuf >> bits) & ((1 << width) - 1)
            if code == 256:
                table = table[:258]
                width, prev = 9, b""
                continue
            if code == 257:
                return bytes(out)
            if code < len(table) and code not in (256, 257):
                entry = table[code]
            elif code == len(table) and prev:
                entry = prev + prev[:1]
            else:
                return bytes(out)
            out += entry
            if len(out) > cap:
                raise LimitExceeded("decompression limit exceeded (LZW)")
            if prev:
                table.append(prev + entry[:1])
            prev = entry
            if len(table) + early >= (1 << width) and width < 12:
                width += 1
    return bytes(out)


def _pdf_runlength(raw: bytes, cap: int) -> bytes:
    out = bytearray()
    i, n = 0, len(raw)
    while i < n:
        length = raw[i]
        i += 1
        if length == 128:
            break
        if length < 128:
            out += raw[i:i + length + 1]
            i += length + 1
        else:
            if i >= n:
                break
            out += bytes([raw[i]]) * (257 - length)
            i += 1
        if len(out) > cap:
            raise LimitExceeded("decompression limit exceeded (RunLength)")
    return bytes(out)


_PDF_FILTER_ALIASES = {"/Fl": "/FlateDecode", "/AHx": "/ASCIIHexDecode", "/A85": "/ASCII85Decode",
                       "/LZW": "/LZWDecode", "/RL": "/RunLengthDecode", "/DCT": "/DCTDecode",
                       "/CCF": "/CCITTFaxDecode"}


def _pdf_filters(stream: Any) -> list[str]:
    try:
        f = stream.stream_dict.get("/Filter")
    except Exception:  # noqa: BLE001
        return []
    if f is None:
        return []
    items = list(f) if _pdf_is_array(f) else [f]
    return [_PDF_FILTER_ALIASES.get(str(x), str(x)) for x in items]


def pdf_decode_filters(raw: bytes, filters: list[str], cap: int) -> tuple[bytes, list[str]]:
    """Apply PDF stream filters to ``raw`` with an output cap.

    Supports FlateDecode, ASCIIHexDecode, ASCII85Decode, LZWDecode and
    RunLengthDecode (predictors are not applied).  Returns ``(data, applied)``;
    decoding stops at the first unsupported filter (images: DCT/JPX/JBIG2…).
    Raises :class:`LimitExceeded` when any stage exceeds ``cap``.
    """
    data = raw
    applied: list[str] = []
    for f in filters:
        if f == "/FlateDecode":
            data = _pdf_flate(data, cap)
        elif f == "/ASCIIHexDecode":
            data = _pdf_ahx(data)
        elif f == "/ASCII85Decode":
            data = _pdf_a85(data)
        elif f == "/LZWDecode":
            data = _pdf_lzw(data, cap)
        elif f == "/RunLengthDecode":
            data = _pdf_runlength(data, cap)
        else:
            break
        if len(data) > cap:
            raise LimitExceeded(f"decompression limit exceeded ({f})")
        applied.append(f)
    return data, applied


def _pdf_stream_bytes(st: _PdfState, stream: Any, what: str = "stream") -> bytes | None:
    """Decode a pikepdf stream within the per-PDF decompression budget."""
    cap = st.budget()
    if cap <= 0:
        st.anomaly("decode_budget", "PDF decompression budget exhausted; remaining streams skipped",
                   "low")
        return None
    try:
        raw = bytes(stream.read_raw_bytes())
    except Exception as exc:  # noqa: BLE001
        st.anomaly("stream_error", f"{what}: cannot read raw stream ({type(exc).__name__})")
        return None
    filters = _pdf_filters(stream)
    try:
        mine, applied = pdf_decode_filters(raw, filters, cap)
    except LimitExceeded as exc:
        st.anomaly("decompression_bomb", f"{what}: {exc}", "medium")
        return None
    except Exception:  # noqa: BLE001 - malformed encodings fall back to qpdf
        mine, applied = raw, []
    out = mine
    has_parms = False
    with contextlib.suppress(Exception):
        has_parms = stream.stream_dict.get("/DecodeParms") is not None
    if len(applied) != len(filters) or has_parms:
        # Our bounded pass proved the size is sane; let qpdf apply predictors etc.
        try:
            out = bytes(stream.read_bytes())
            if len(out) > cap:
                st.anomaly("decompression_bomb", f"{what}: decoded size over the limit", "medium")
                return None
        except Exception:  # noqa: BLE001
            out = mine
    st.decoded_total += len(out)
    return out


# --- pikepdf helpers ------------------------------------------------------------------

def _pdf_mod() -> Any:
    return optional_import("pikepdf")


def _pdf_is_dict(o: Any) -> bool:
    pk = _pdf_mod()
    return pk is not None and isinstance(o, pk.Dictionary)


def _pdf_is_stream(o: Any) -> bool:
    pk = _pdf_mod()
    return pk is not None and isinstance(o, pk.Stream)


def _pdf_is_array(o: Any) -> bool:
    pk = _pdf_mod()
    return pk is not None and isinstance(o, pk.Array)


def _pdf_is_string(o: Any) -> bool:
    pk = _pdf_mod()
    return pk is not None and isinstance(o, pk.String)


def _pdf_get(o: Any, key: str) -> Any:
    try:
        if _pdf_is_stream(o):
            return o.stream_dict.get(key)
        if _pdf_is_dict(o):
            return o.get(key)
    except Exception:  # noqa: BLE001
        return None
    return None


def _pdf_keys(o: Any) -> list[str]:
    try:
        if _pdf_is_stream(o):
            return [str(k) for k in o.stream_dict.keys()]
        if _pdf_is_dict(o):
            return [str(k) for k in o.keys()]
    except Exception:  # noqa: BLE001
        pass
    return []


def _pdf_objref(o: Any) -> str:
    with contextlib.suppress(Exception):
        if o.is_indirect:
            num, gen = o.objgen
            return f"{num} {gen} R"
    return ""


def _pdf_text(st: _PdfState, o: Any, what: str = "value") -> str:
    """String/Name/Stream -> text (PDFDocEncoding / UTF-16 aware)."""
    if o is None:
        return ""
    if _pdf_is_stream(o):
        raw = _pdf_stream_bytes(st, o, what) or b""
        return _pdf_bytes_text(raw)
    if _pdf_is_string(o):
        try:
            raw = bytes(o)
        except Exception:  # noqa: BLE001
            return str(o)
        return _pdf_bytes_text(raw)
    try:
        return str(o)
    except Exception:  # noqa: BLE001
        return ""


def _pdf_bytes_text(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _pdf_filespec(st: _PdfState, fs: Any) -> str:
    """Return the file/URL named by a file specification (string or dict)."""
    if fs is None:
        return ""
    if _pdf_is_dict(fs):
        for key in ("/UF", "/F", "/Unix", "/DOS", "/Mac"):
            v = _pdf_get(fs, key)
            if v is not None and not _pdf_is_dict(v):
                return _pdf_text(st, v)
        return ""
    return _pdf_text(st, fs)


# --- actions, JavaScript, links -------------------------------------------------

def _pdf_record_js(st: _PdfState, code: str, source: str, ref: str = "", trigger: str = "") -> bool:
    """Record a script once (by hash) and queue it as an acrobat-mode JS child."""
    code = code.replace("\x00", "") if code.count("\x00") > len(code) // 3 else code
    if not code.strip():
        return False
    sha = sha256_hex(code.encode("utf-8", "replace"))
    if sha in st.seen_js:
        return False
    st.seen_js.add(sha)
    data = code.encode("utf-8", "replace")
    st.js.append({"source": source, "trigger": trigger, "object": ref, "size": len(data),
                  "sha256": sha, "preview": code[:2000], "layer_id": None})
    st.add_child(Child(data=data, technique="PDF JavaScript extraction", engine="pdf",
                       kind="script", lang="jscript", name=f"pdf_js_{len(st.js)}.js",
                       source=source, meta={"js_mode": "acrobat", "pdf_trigger": trigger}))
    return True


def _pdf_add_url_ioc(ctx: Any, url: str, source: str) -> None:
    if not url:
        return
    if re.match(r"(?i)^mailto:", url):
        addr = url[7:].split("?", 1)[0]
        if "@" in addr:
            ctx.add_ioc("email", _pdf_urlparse.unquote(addr), source)
        return
    if re.match(r"(?i)^(?:https?|ftp)://", url):
        ctx.add_ioc("url", url, source)
        host = _pdf_host(url)
        if host:
            try:
                ipaddress.ip_address(host.strip("[]"))
                ctx.add_ioc("ip", host.strip("[]"), source)
            except ValueError:
                ctx.add_ioc("domain", host, source)
    elif url.startswith("\\\\") or re.match(r"(?i)^file:", url):
        ctx.add_ioc("path", url, source)


def _pdf_host(url: str) -> str:
    u = url.strip()
    if not re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", u):
        u = "http://" + u
    try:
        host = _pdf_urlparse.urlsplit(u).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def _pdf_action_target(st: _PdfState, act: Any, s_type: str) -> str:
    if s_type == "/URI":
        return _pdf_text(st, _pdf_get(act, "/URI"))
    if s_type == "/Launch":
        target = _pdf_filespec(st, _pdf_get(act, "/F"))
        win = _pdf_get(act, "/Win")
        if _pdf_is_dict(win):
            target = target or _pdf_text(st, _pdf_get(win, "/F"))
            params = _pdf_text(st, _pdf_get(win, "/P"))
            return f"{target} {params}".strip()
        return target
    if s_type in ("/SubmitForm", "/GoToR", "/GoToE", "/ImportData"):
        return _pdf_filespec(st, _pdf_get(act, "/F"))
    return ""


def _pdf_handle_action(st: _PdfState, act: Any, trigger: str, location: str, depth: int = 0,
                       annot: Any = None, page_index: int | None = None,
                       orphan: bool = False) -> None:
    """Record one action dictionary (and its /Next chain)."""
    if depth > 16 or act is None:
        return
    if _pdf_is_array(act):
        for a in list(act)[:64]:
            _pdf_handle_action(st, a, trigger, location, depth + 1, annot, page_index, orphan)
        return
    if not _pdf_is_dict(act):
        return
    with contextlib.suppress(Exception):
        if act.is_indirect:
            if orphan and act.objgen in st.seen_objs:
                return
            st.seen_objs.add(act.objgen)
    ctx = st.ctx
    s_type = str(_pdf_get(act, "/S") or "")
    ref = _pdf_objref(act)
    source = f"PDF {trigger}" if trigger == "OpenAction" else f"PDF {location} {trigger}".strip()
    js_obj = _pdf_get(act, "/JS")
    js_new = False
    if js_obj is not None:
        js_new = _pdf_record_js(st, _pdf_text(st, js_obj, "JavaScript"), source, ref, trigger)
        if orphan and not js_new and s_type in ("/JavaScript", "/Rendition", ""):
            return
    if s_type in _PDF_ACTION_TYPES and s_type != "/JavaScript":
        key2 = (s_type, _pdf_action_target(st, act, s_type))
        if key2 in st.seen_actions and (orphan or not key2[1]):
            _pdf_handle_action(st, _pdf_get(act, "/Next"), trigger, location, depth + 1, annot,
                               page_index, orphan)
            return
        if key2 in st.seen_actions and annot is not None and s_type in ("/URI", "/SubmitForm"):
            # Same target from another trigger: only the link record is new.
            _pdf_record_link(st, annot, s_type[1:], key2[1], location, page_index)
            return
        st.seen_actions.add(key2)
    entry: dict[str, Any] | None = None
    if s_type == "/JavaScript" or (s_type == "/Rendition" and js_obj is not None):
        entry = {"type": "JavaScript", "trigger": trigger, "location": location, "target": "",
                 "object": ref}
    elif s_type == "/Launch":
        target = _pdf_filespec(st, _pdf_get(act, "/F"))
        params = ""
        win = _pdf_get(act, "/Win")
        if _pdf_is_dict(win):
            target = target or _pdf_text(st, _pdf_get(win, "/F"))
            params = _pdf_text(st, _pdf_get(win, "/P"))
        cmdline = f"{target} {params}".strip()
        entry = {"type": "Launch", "trigger": trigger, "location": location, "target": cmdline,
                 "object": ref}
        if target:
            ctx.add_ioc("path", target, source, context=cmdline)
            base = re.split(r"[\\/]", target)[-1].lower()
            if base in ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe",
                        "cscript.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe"):
                ctx.add_ioc("lolbin", base, source)
        if params:
            extract = service("extract_iocs_text")
            if extract:
                with contextlib.suppress(Exception):
                    for i in extract(params, source) or []:
                        ctx.add_ioc(i.get("type", ""), i.get("value", ""), source)
            if len(params) >= 12:
                st.add_child(Child(data=cmdline.encode("utf-8", "replace"),
                                   technique="PDF Launch action command", engine="pdf",
                                   name=f"pdf_launch_{len(st.actions) + 1}.txt", source=source))
        ctx.add_finding("pdf_launch", "PDF Launch action runs a program", "high", 40,
                        f"A Launch action ({trigger}) starts: {cmdline[:200]}",
                        ["T1204.002", "T1059"], source, "delivery")
    elif s_type in ("/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ImportData"):
        if s_type == "/URI":
            target = _pdf_text(st, _pdf_get(act, "/URI"))
        else:
            target = _pdf_filespec(st, _pdf_get(act, "/F"))
        kind = s_type[1:]
        entry = {"type": kind, "trigger": trigger, "location": location, "target": target,
                 "object": ref}
        _pdf_add_url_ioc(ctx, target, source)
        if s_type in ("/GoToR", "/GoToE", "/ImportData") and target and not re.match(
                r"(?i)^(?:https?|ftp)://", target):
            ctx.add_ioc("path", target, source)
            if target.startswith("\\\\"):
                ctx.add_finding("pdf_remote_unc", "PDF action references a UNC path", "medium", 20,
                                f"{kind} to {target[:200]} can leak NTLM credentials when followed",
                                ["T1187"], source, "network")
        if s_type == "/SubmitForm" and re.match(r"(?i)^(?:https?|ftp|mailto):", target):
            ctx.add_finding("pdf_submitform_external", "PDF form submits data to an external URL",
                            "medium", 25, f"SubmitForm posts the form to {defang(target, 'url')}",
                            ["T1566.002", "T1056.003"], source, "phishing")
        if annot is not None and s_type in ("/URI", "/SubmitForm", "/GoToR", "/GoToE"):
            _pdf_record_link(st, annot, kind, target, location, page_index)
    elif s_type == "/RichMediaExecute":
        entry = {"type": "RichMediaExecute", "trigger": trigger, "location": location,
                 "target": "", "object": ref}
    if entry is not None:
        sig = (entry["type"], entry["trigger"], entry["location"], entry["target"], ref)
        if sig not in st.seen_actions:
            st.seen_actions.add(sig)
            st.actions.append(entry)
    _pdf_handle_action(st, _pdf_get(act, "/Next"), trigger, location, depth + 1, annot, page_index)


def _pdf_record_link(st: _PdfState, annot: Any, kind: str, target: str, location: str,
                     page_index: int | None) -> None:
    rect = None
    with contextlib.suppress(Exception):
        r = _pdf_get(annot, "/Rect")
        if r is not None and len(r) == 4:
            rect = [float(v) for v in r]
    for lk in st.links:
        if lk["target"] == target and lk.get("_rect") == rect and lk.get("_page") == page_index:
            return
    st.links.append({"display": "", "target": target, "type": kind.lower(), "location": location,
                     "mismatch": False, "_rect": rect, "_page": page_index})


def _pdf_handle_aa(st: _PdfState, aa: Any, where: str, annot: Any = None,
                   page_index: int | None = None) -> None:
    if not _pdf_is_dict(aa):
        return
    for key in _pdf_keys(aa):
        label = _PDF_AA_LABELS.get(key, key.lstrip("/"))
        _pdf_handle_action(st, _pdf_get(aa, key), label, where, 0, annot, page_index)


def _pdf_walk_fields(st: _PdfState, fields: Any, depth: int = 0, seen: set | None = None) -> None:
    seen = seen if seen is not None else set()
    if depth > 20 or not _pdf_is_array(fields):
        return
    for f in list(fields)[:5000]:
        if not _pdf_is_dict(f):
            continue
        og = None
        with contextlib.suppress(Exception):
            og = f.objgen if f.is_indirect else None
        if og and og in seen:
            continue
        if og:
            seen.add(og)
        name = _pdf_text(st, _pdf_get(f, "/T"))[:80] or "?"
        where = f"form field '{name}'"
        _pdf_handle_action(st, _pdf_get(f, "/A"), "action", where, 0, f)
        _pdf_handle_aa(st, _pdf_get(f, "/AA"), where, f)
        _pdf_walk_fields(st, _pdf_get(f, "/Kids"), depth + 1, seen)


def _pdf_xfa(st: _PdfState, acro: Any) -> None:
    xfa = _pdf_get(acro, "/XFA")
    if xfa is None:
        return
    parts: list[bytes] = []
    if _pdf_is_stream(xfa):
        parts.append(_pdf_stream_bytes(st, xfa, "XFA") or b"")
    elif _pdf_is_array(xfa):
        for item in list(xfa)[:200]:
            if _pdf_is_stream(item):
                parts.append(_pdf_stream_bytes(st, item, "XFA") or b"")
    text = _pdf_bytes_text(b"".join(parts))
    st.structure.append({"path": "AcroForm/XFA", "type": "XFA", "size": len(text),
                         "note": "XML Forms Architecture"})
    for i, m in enumerate(_PDF_XFA_SCRIPT_RE.finditer(text[: LIMITS["max_regex_input"]])):
        attrs, body = m.group(1), m.group(2)
        body = re.sub(r"(?s)^\s*<!\[CDATA\[(.*)\]\]>\s*$", r"\1", body)
        body = html.unescape(body)
        if "formcalc" in attrs.lower():
            st.actions.append({"type": "XFA FormCalc", "trigger": "XFA script", "location": "XFA",
                               "target": body[:200], "object": ""})
            continue
        _pdf_record_js(st, body, f"PDF XFA script {i + 1}", "", "XFA script")


def _pdf_walk_document(st: _PdfState, pdf: Any) -> None:
    root = pdf.Root
    _pdf_handle_action(st, _pdf_get(root, "/OpenAction"), "OpenAction", "document")
    _pdf_handle_aa(st, _pdf_get(root, "/AA"), "document")
    names = _pdf_get(root, "/Names")
    pk = _pdf_mod()
    if _pdf_is_dict(names):
        js_tree = _pdf_get(names, "/JavaScript")
        if js_tree is not None:
            try:
                for key, val in list(pk.NameTree(js_tree).items())[:2000]:
                    _pdf_handle_action(st, val, f"Names/JavaScript '{str(key)[:60]}'", "document")
            except Exception as exc:  # noqa: BLE001
                st.anomaly("names_tree", f"JavaScript name tree unreadable ({type(exc).__name__})")
    # Pages: AA, annotations.
    try:
        pages = list(pdf.pages)
    except Exception as exc:  # noqa: BLE001
        st.anomaly("page_tree", f"page tree unreadable ({type(exc).__name__})", "medium")
        pages = []
    for idx, page in enumerate(pages[:5000]):
        pobj = page.obj
        where = f"page {idx + 1}"
        _pdf_handle_aa(st, _pdf_get(pobj, "/AA"), where, None, idx)
        annots = _pdf_get(pobj, "/Annots")
        if not _pdf_is_array(annots):
            continue
        for annot in list(annots)[:2000]:
            if not _pdf_is_dict(annot):
                continue
            sub = str(_pdf_get(annot, "/Subtype") or "").lstrip("/") or "annotation"
            awhere = f"{sub} annotation on page {idx + 1}"
            _pdf_handle_action(st, _pdf_get(annot, "/A"), "action", awhere, 0, annot, idx)
            _pdf_handle_aa(st, _pdf_get(annot, "/AA"), awhere, annot, idx)
            if sub == "FileAttachment":
                fs = _pdf_get(annot, "/FS")
                _pdf_attachment_from_filespec(st, fs, f"FileAttachment annotation on page {idx + 1}")
            if sub in ("RichMedia", "Screen"):
                st.structure.append({"path": f"page {idx + 1}", "type": sub, "size": 0,
                                     "note": "rich media / screen annotation"})
    acro = _pdf_get(root, "/AcroForm")
    if _pdf_is_dict(acro):
        _pdf_walk_fields(st, _pdf_get(acro, "/Fields"))
        _pdf_xfa(st, acro)


def _pdf_walk_orphans(st: _PdfState, pdf: Any) -> None:
    """Find action/JS dictionaries the structured walk did not reach."""
    def visit(o: Any, num: int, depth: int) -> None:
        if depth > _PDF_MAX_WALK_DEPTH:
            return
        if _pdf_is_dict(o) or _pdf_is_stream(o):
            if depth > 0:
                with contextlib.suppress(Exception):
                    if o.is_indirect:
                        return  # visited as its own top-level object
            s_type = str(_pdf_get(o, "/S") or "")
            if s_type in _PDF_ACTION_TYPES or _pdf_get(o, "/JS") is not None:
                _pdf_handle_action(st, o, "action", f"object {num}", orphan=True)
            for k in _pdf_keys(o):
                if k in ("/Parent", "/P", "/Kids", "/Pages", "/Next"):
                    continue
                visit(_pdf_get(o, k), num, depth + 1)
        elif _pdf_is_array(o):
            for item in list(o)[:2000]:
                with contextlib.suppress(Exception):
                    if item.is_indirect:
                        continue
                visit(item, num, depth + 1)

    try:
        objs = list(pdf.objects)[:_PDF_MAX_OBJECTS]
    except Exception:  # noqa: BLE001
        return
    for o in objs:
        num = 0
        with contextlib.suppress(Exception):
            num = o.objgen[0]
        try:
            visit(o, num, 0)
        except Exception:  # noqa: BLE001
            continue


# --- attachments -------------------------------------------------------------------

def _pdf_attachment_from_filespec(st: _PdfState, fs: Any, where: str) -> None:
    if not _pdf_is_dict(fs):
        return
    name = _pdf_filespec(st, fs) or "attachment.bin"
    ef = _pdf_get(fs, "/EF")
    if not _pdf_is_dict(ef):
        return
    stream = _pdf_get(ef, "/UF") or _pdf_get(ef, "/F")
    if not _pdf_is_stream(stream):
        return
    data = _pdf_stream_bytes(st, stream, f"attachment {name}")
    if data is None:
        return
    _pdf_add_attachment(st, name, data, where)


def _pdf_add_attachment(st: _PdfState, name: str, data: bytes, where: str) -> None:
    ctx = st.ctx
    sha = sha256_hex(data)
    if sha in st.seen_attach:
        return
    st.seen_attach.add(sha)
    base = safe_filename(re.split(r"[\\/]", name)[-1] or name, "attachment.bin")
    ftype = _pdf_sniff(data, base)
    source = f"PDF attachment {base}"
    info = {"name": base, "size": len(data), "sha256": sha, "type": ftype, "source": where,
            "layer_id": None}
    st.attachments.append(info)
    ctx.document.setdefault("embedded", []).append(
        {"name": base, "type": ftype, "size": len(data), "sha256": sha, "source": source,
         "layer_id": None})
    ctx.add_ioc("filename", base, source)
    ctx.add_ioc("hash", sha, source)
    try:
        ctx.check_extract_budget(len(data))
    except LimitExceeded:
        st.anomaly("extract_budget", f"attachment {base} not extracted: total extraction limit")
        return
    st.add_child(Child(data=data, technique="PDF embedded file extraction", engine="pdf",
                       name=base, source=source, meta={"pdf_attachment": True}))
    executable = ftype in ("pe", "elf", "script", "lnk", "msi", "dotnet") or \
        base.lower().endswith(_PDF_EXEC_EXT)
    if executable:
        ctx.add_finding("pdf_embedded_executable", "PDF carries an embedded executable or script",
                        "high", 40, f"Embedded file {base} ({ftype}, {len(data)} bytes)",
                        ["T1204.002", "T1027.009"], source, "delivery")
    else:
        ctx.add_finding("pdf_embedded_file", "PDF contains embedded files", "low", 5,
                        f"Embedded file {base} ({ftype}, {len(data)} bytes)", ["T1027.009"],
                        source, "document")


def _pdf_sniff(data: bytes, name: str) -> str:
    head = data[:8]
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "msi" if name.lower().endswith(".msi") else "ole"
    if head[:4] == b"L\x00\x00\x00":
        return "lnk"
    if head[:5] == b"%PDF-":
        return "pdf"
    if head[:5] == b"{\\rtf":
        return "rtf"
    if head[:4] in (b"\x89PNG", b"GIF8") or head[:3] == b"\xff\xd8\xff":
        return "image"
    if name.lower().endswith(_PDF_EXEC_EXT) and printable_ratio(data[:4096]) > 0.9:
        return "script"
    return "text" if printable_ratio(data[:4096]) > 0.95 else "binary"


def _pdf_attachments(st: _PdfState, pdf: Any) -> None:
    try:
        att = pdf.attachments
        names = list(att.keys())[:500]
    except Exception as exc:  # noqa: BLE001
        st.anomaly("attachments", f"EmbeddedFiles tree unreadable ({type(exc).__name__})")
        names = []
        att = None
    for name in names:
        try:
            spec = att[name]
            fobj = spec.get_file()
            stream = getattr(fobj, "obj", None)
            data = _pdf_stream_bytes(st, stream, f"attachment {name}") if stream is not None \
                else None
            if data is None:
                continue
            _pdf_add_attachment(st, str(spec.filename or name), data, "EmbeddedFiles name tree")
        except Exception as exc:  # noqa: BLE001
            st.anomaly("attachments", f"attachment {name!s:.60} unreadable ({type(exc).__name__})")
    # Orphan /EmbeddedFile streams not referenced by the name tree or annotations.
    try:
        for o in list(pdf.objects)[:_PDF_MAX_OBJECTS]:
            if _pdf_is_stream(o) and str(_pdf_get(o, "/Type") or "") == "/EmbeddedFile":
                data = _pdf_stream_bytes(st, o, "embedded file")
                if data is not None and sha256_hex(data) not in st.seen_attach:
                    _pdf_add_attachment(st, f"embedded_{o.objgen[0]}.bin", data,
                                        f"orphan EmbeddedFile object {o.objgen[0]}")
    except Exception:  # noqa: BLE001
        pass


# --- object streams, structure, metadata ---------------------------------------------

def _pdf_objstreams(st: _PdfState, pdf: Any) -> None:
    count = 0
    try:
        objs = list(pdf.objects)[:_PDF_MAX_OBJECTS]
    except Exception:  # noqa: BLE001
        return
    for o in objs:
        if not _pdf_is_stream(o):
            continue
        typ = str(_pdf_get(o, "/Type") or "")
        if typ == "/ObjStm":
            count += 1
            data = _pdf_stream_bytes(st, o, f"object stream {o.objgen[0]}")
            if data is not None:
                st.objstm_text.append(data)
                st.structure.append({"path": f"obj {o.objgen[0]} {o.objgen[1]}", "type": "ObjStm",
                                     "size": len(data),
                                     "note": f"object stream with {int(_pdf_get(o, '/N') or 0)} "
                                             "objects (expanded)"})
        elif typ in ("/EmbeddedFile", "/XObject", "/Metadata", "/XRef") and len(st.structure) < 300:
            sub = str(_pdf_get(o, "/Subtype") or "").lstrip("/")
            st.structure.append({"path": f"obj {o.objgen[0]} {o.objgen[1]}",
                                 "type": typ.lstrip("/") + (f"/{sub}" if sub else ""),
                                 "size": int(_pdf_get(o, "/Length") or 0),
                                 "note": " ".join(_pdf_filters(o))})


def _pdf_metadata(st: _PdfState, pdf: Any) -> None:
    meta: dict[str, str] = {}
    try:
        for k, v in pdf.docinfo.items():
            meta[str(k).lstrip("/")] = _pdf_text(st, v)[:500]
    except Exception:  # noqa: BLE001
        pass
    with contextlib.suppress(Exception):
        meta["PDFVersion"] = str(pdf.pdf_version)
    with contextlib.suppress(Exception):
        meta["Pages"] = str(len(pdf.pages))
    if meta:
        st.ctx.document.setdefault("metadata", {}).update(meta)


def _pdf_encryption(st: _PdfState, pdf: Any, password: str | None) -> None:
    enc: dict[str, Any] = {"encrypted": False, "method": "", "password_used": None}
    try:
        if pdf.is_encrypted:
            e = pdf.encryption
            enc = {"encrypted": True,
                   "method": f"R{e.R} V{e.V} {str(e.stream_method).split('.')[-1]} {e.bits}-bit",
                   "password_used": password if password else ""}
    except Exception:  # noqa: BLE001
        pass
    if enc["encrypted"] or not st.ctx.document.get("encryption"):
        st.ctx.document["encryption"] = enc
    if enc["encrypted"]:
        st.ctx.add_finding("pdf_encrypted", "PDF is encrypted", "info", 3,
                           f"{enc['method']}; opened with "
                           f"{'the supplied' if password else 'an empty'} user password",
                           [], st.layer.label(), "evasion")


def _pdf_open(st: _PdfState) -> tuple[Any, str | None]:
    pk = _pdf_mod()
    if pk is None:
        st.anomaly("parser_unavailable", "pikepdf is not installed; raw keyword scan only", "low")
        return None, None
    tried = [""]
    pw = getattr(st.ctx.options, "office_password", None)
    if pw:
        tried.append(pw)
    last: Exception | None = None
    for p in tried:
        try:
            pdf = pk.open(io.BytesIO(st.data), password=p, suppress_warnings=True,
                          attempt_recovery=True)
            return pdf, p or None
        except pk.PasswordError as exc:
            last = exc
            continue
        except Exception as exc:  # noqa: BLE001
            st.anomaly("parse_error", f"pikepdf could not open the file: {exc}"[:300], "medium")
            return None, None
    if last is not None:
        st.ctx.document["encryption"] = {"encrypted": True, "method": "unknown (password required)",
                                         "password_used": None}
        st.anomaly("password_required", "PDF needs a user password; structure analysis skipped",
                   "medium")
    return None, None


def _pdf_repair_warnings(st: _PdfState, pdf: Any) -> None:
    try:
        warns = [re.sub(r"^stream <[^>]*>,\s*", "", str(w)) for w in pdf.get_warnings()]
    except Exception:  # noqa: BLE001
        warns = []
    if not warns:
        return
    xrefish = [w for w in warns if re.search(r"(?i)xref|reconstruct|trailer|damaged", w)]
    if xrefish:
        st.anomaly("malformed_xref", f"qpdf repaired the cross-reference table: {xrefish[0]}",
                   "medium")
    st.anomaly("repair_warnings", f"{len(warns)} parser warning(s): " + " | ".join(warns[:3]))


# --- link visible text (from the isolated render child) ---------------------------------

def _pdf_link_mismatch(display: str, target: str, kind: str) -> bool:
    """True when the visible text looks like a URL/domain that is not the target."""
    disp = (display or "").strip()
    if not disp or not target:
        return False
    m = _PDF_URLISH_RE.search(disp)
    if not m:
        return False
    shown = _pdf_host(m.group(1))
    if not shown:
        return False
    if kind not in ("uri", "submitform"):
        return True  # text shows a web address but the link launches/opens a file
    real = _pdf_host(target)
    def norm(h: str) -> str:
        return h[4:] if h.startswith("www.") else h
    return norm(shown) != norm(real)


def _pdf_finish_links(st: _PdfState, child: dict | None) -> None:
    ctx = st.ctx
    boxes = {}
    if child:
        for tb in child.get("textboxes", []) or []:
            boxes[int(tb.get("id", -1))] = str(tb.get("text", ""))
    classify = service("classify_qr_value")
    for i, lk in enumerate(st.links):
        lk["display"] = re.sub(r"\s+", " ", boxes.get(i, "")).strip()[:300]
        lk["mismatch"] = _pdf_link_mismatch(lk["display"], lk["target"], lk["type"])
        src = f"PDF link on {lk['location']}"
        if lk["mismatch"]:
            ctx.add_finding("pdf_link_mismatch", "PDF link text does not match its real target",
                            "medium", 25, f"Shows '{lk['display'][:80]}' but opens "
                            f"{defang(lk['target'], 'url')}", ["T1566.002"], src, "phishing")
        if classify and lk["type"] in ("uri", "submitform"):
            with contextlib.suppress(Exception):
                c = classify(lk["target"]) or {}
                lk["traits"] = list(c.get("traits", []))
                if c.get("phishing"):
                    ctx.add_finding("pdf_phishing_link", "PDF links to a credential-phishing URL",
                                    "high", 30, f"{defang(lk['target'], 'url')}: "
                                    + ", ".join(lk["traits"][:6]), ["T1566.002"], src, "phishing")
        lk.pop("_rect", None)
        lk.pop("_page", None)
    ctx.document.setdefault("links", []).extend(st.links)


def _pdf_textbox_requests(st: _PdfState) -> list[dict]:
    reqs = []
    for i, lk in enumerate(st.links):
        if lk.get("_rect") and lk.get("_page") is not None:
            reqs.append({"id": i, "page": lk["_page"], "rect": lk["_rect"]})
    return reqs[:500]


# --- findings -------------------------------------------------------------------------

def _pdf_findings(st: _PdfState, scan: dict) -> None:
    ctx = st.ctx
    src = st.layer.label()
    kw = scan["keywords"]
    open_js = [j for j in st.js if any(t in (j.get("trigger") or "") for t in _PDF_OPEN_TRIGGERS)]
    if open_js:
        ctx.add_finding("pdf_openaction_js", "PDF runs JavaScript automatically when opened",
                        "high", 35, f"{len(open_js)} script(s) bound to "
                        "OpenAction / page-open triggers", ["T1204.002", "T1059.007"],
                        open_js[0]["source"], "delivery")
    if st.js:
        ctx.add_finding("pdf_javascript", "PDF contains JavaScript", "medium", 15,
                        f"{len(st.js)} JavaScript block(s) extracted", ["T1059.007"], src,
                        "behaviour")
    elif kw.get("/JS", 0) or kw.get("/JavaScript", 0):
        ctx.add_finding("pdf_javascript_keyword", "PDF references JavaScript", "low", 8,
                        "JavaScript keywords present but no script could be extracted",
                        ["T1059.007"], src, "document")
    if scan["obfuscated"]:
        ctx.add_finding("pdf_obfuscated_names", "PDF hides keywords with hex-escaped names",
                        "medium", 20, ", ".join(sorted(scan["obfuscated"])[:8]), ["T1027"], src,
                        "obfuscation")
    if scan["trailing_bytes"] > 0:
        ctx.add_finding("pdf_data_after_eof", "Data appended after the PDF end marker", "low", 10,
                        f"{scan['trailing_bytes']} bytes after the last %%EOF", ["T1027"], src,
                        "evasion")
    if scan["header_offset"] > 1024 or scan["header_offset"] < 0:
        ctx.add_finding("pdf_header_anomaly", "PDF header missing or far from the file start",
                        "low", 10, "possible polyglot / parser-confusion file", ["T1027"], src,
                        "evasion")
    if kw.get("/RichMedia", 0):
        ctx.add_finding("pdf_richmedia", "PDF embeds rich media (Flash/3D)", "medium", 15,
                        "RichMedia annotations can host exploit content", ["T1203"], src,
                        "document")
    if any(a["type"] == "malformed_xref" for a in st.anomalies):
        ctx.add_finding("pdf_malformed", "PDF structure is malformed", "low", 5,
                        "cross-reference table had to be reconstructed", [], src, "evasion")


# --- the extractor ------------------------------------------------------------------------

# --- research additions (dev/RESEARCH.md, pdfqr items 25-28) ------------------------------

#: Names whose hex-escaped spelling is a high-signal evasion on its own (item 25).
#: Source: D. Stevens pdfid (``/JS 1(1)`` notation); Carmony et al., NDSS 2016.
PDF_HIGH_SIGNAL_NAMES = ("/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile",
                         "/URI", "/SubmitForm")
_PDF_OBJ_HDR_RE = re.compile(rb"(?<![0-9])(\d{1,10})[ \t\r\n\x0c\x00]+(\d{1,5})"
                             rb"[ \t\r\n\x0c\x00]+obj(?![A-Za-z0-9])")
_PDF_STREAM_KW_RE = re.compile(rb"(?<![A-Za-z])stream(?:\r\n|\n|\r)")
_PDF_FILTER_RAW_RE = re.compile(rb"/Filter\s*(\[[^\]]{0,400}\]|/[^\s/\[\]<>()]+)")
_PDF_MAX_RAW_OBJECTS = 100_000


def pdf_keywords_pdfid(scan: dict) -> dict[str, list[int]]:
    """pdfid-style ``{name: [total, obfuscated]}`` view of :func:`pdf_keyword_scan` output."""
    return {k: [v, int(scan["obfuscated"].get(k, 0))] for k, v in scan["keywords"].items()}


def _pdf_canon_names(head: bytes) -> bytes:
    """Decode ``#xx`` escapes inside every name token of a raw object dictionary."""
    return _PDF_NAME_RE.sub(lambda m: _PDF_HEX_ESC_RE.sub(
        lambda h: bytes([int(h.group(1), 16)]), m.group(0)), head)


def _pdf_raw_flags(head: bytes) -> set[str]:
    h = _pdf_canon_names(head)
    flags = set()
    checks = (
        ("catalog", rb"/Type\s*/Catalog\b"), ("pages", rb"/Type\s*/Pages\b"),
        ("page", rb"/Type\s*/Page(?![a-zA-Z])"), ("openaction", rb"/OpenAction\b"),
        ("aa", rb"/AA(?![A-Za-z])"), ("js", rb"/JS(?![A-Za-z])|/JavaScript\b"),
        ("launch", rb"/Launch\b"), ("annots", rb"/Annots\b|/Type\s*/Annot\b|/Subtype\s*/"
                                            rb"(?:Link|Widget|FileAttachment|Screen)\b"),
        ("names", rb"/Names\b"), ("embedded", rb"/EmbeddedFile\b"), ("uri", rb"/URI\b"),
        ("acroform", rb"/AcroForm\b"), ("signature", rb"/ByteRange\b|/Type\s*/Sig\b"),
        ("objstm", rb"/Type\s*/ObjStm\b"), ("xrefstm", rb"/Type\s*/XRef\b"),
        ("submitform", rb"/SubmitForm\b"),
    )
    for name, pat in checks:
        if re.search(pat, h):
            flags.add(name)
    return flags


def _pdf_raw_filters(head: bytes) -> list[str]:
    m = _PDF_FILTER_RAW_RE.search(_pdf_canon_names(head))
    if not m:
        return []
    names = re.findall(rb"/[^\s/\[\]<>()]+", m.group(1))
    return [_PDF_FILTER_ALIASES.get(n.decode("latin-1"), n.decode("latin-1")) for n in names]


def pdf_raw_objects(data: bytes, cap: int | None = None) -> list[dict]:
    """Independent raw parser: every ``N G obj ... endobj`` plus object-stream members.

    Returns dicts ``{num, gen, offset, head (bytes, dictionary part), stream (raw
    bytes or None), flags (set), container (ObjStm number or None)}``.  It does
    not use the xref table at all, which is what makes the parser differential
    meaningful (Carmony et al., NDSS 2016).
    """
    cap = cap if cap is not None else LIMITS["max_layer_bytes"]
    out: list[dict] = []
    pos, n = 0, len(data)
    while len(out) < _PDF_MAX_RAW_OBJECTS:
        m = _PDF_OBJ_HDR_RE.search(data, pos)
        if not m:
            break
        start = m.end()
        end = data.find(b"endobj", start)
        if end < 0:
            end = min(n, start + (1 << 20))
        body = data[start:end]
        stream = None
        sm = _PDF_STREAM_KW_RE.search(body)
        head = body
        if sm:
            se = data.find(b"endstream", start + sm.end())
            if se < 0:
                se = end
            head = body[:sm.start()]
            stream = data[start + sm.end():se].rstrip(b"\r\n")
            nxt = data.find(b"endobj", se)
            end = nxt if nxt >= 0 else se
        obj = {"num": int(m.group(1)), "gen": int(m.group(2)), "offset": m.start(),
               "head": head[:65536], "stream": stream, "flags": _pdf_raw_flags(head[:65536]),
               "container": None}
        out.append(obj)
        if "objstm" in obj["flags"] and stream is not None:
            out.extend(_pdf_raw_objstm(obj, cap))
        pos = max(end + 6, m.end())
    return out


def _pdf_raw_objstm(obj: dict, cap: int) -> list[dict]:
    h = _pdf_canon_names(obj["head"])
    nm = re.search(rb"/N\s+(\d+)", h)
    fm = re.search(rb"/First\s+(\d+)", h)
    if not nm or not fm:
        return []
    try:
        data, applied = pdf_decode_filters(obj["stream"], _pdf_raw_filters(obj["head"]), cap)
    except Exception:  # noqa: BLE001
        return []
    count, first = min(int(nm.group(1)), 100_000), int(fm.group(1))
    nums = re.findall(rb"\d+", data[:first])
    pairs = [(int(nums[i]), int(nums[i + 1])) for i in range(0, min(len(nums) - 1, count * 2), 2)]
    out = []
    for i, (num, off) in enumerate(pairs):
        s = first + off
        e = first + pairs[i + 1][1] if i + 1 < len(pairs) else len(data)
        head = data[s:e][:65536]
        out.append({"num": num, "gen": 0, "offset": obj["offset"], "head": head, "stream": None,
                    "flags": _pdf_raw_flags(head), "container": obj["num"]})
    return out


def _pdf_revisions(st: _PdfState, scan: dict, raw: list[dict]) -> list[dict]:
    """Per-revision diff of incremental updates (item 26).

    Split at each ``%%EOF``; for every revision list the objects it adds or
    overrides and flag Catalog/Pages/annotation replacement and new active
    content.  Source: Mainka, Mladenov, Rohlmann, "Shadow Attacks", NDSS 2021;
    pdfid's incremental-update warning.
    """
    data = st.data
    ends = [m.end() for m in _PDF_EOF_RE.finditer(data)]
    if not ends:
        ends = [len(data)]
    if len(ends) >= 2 and b"/Linearized" in data[:4096]:
        ends = ends[1:]          # first-page section of a linearised file is not an update
    bounds, prev = [], 0
    for e in ends:
        bounds.append((prev, e))
        prev = e
    revs: list[dict] = []
    defined: dict[int, int] = {}
    signed_at: int | None = None
    for idx, (a, b) in enumerate(bounds):
        objs = [o for o in raw if a <= o["offset"] < b]
        added, overridden, flags = [], [], set()
        for o in objs:
            ref = f"{o['num']} {o['gen']}"
            if o["num"] in defined and defined[o["num"]] < idx:
                overridden.append(ref)
            else:
                added.append(ref)
            defined.setdefault(o["num"], idx)
            f = o["flags"]
            if idx > 0:
                for k in ("catalog", "pages", "page", "annots", "acroform", "names"):
                    if k in f:
                        flags.add(("replaces_" if o["num"] in defined and defined[o["num"]] < idx
                                   else "adds_") + k)
                for k in ("openaction", "aa", "js", "launch", "embedded", "uri", "submitform"):
                    if k in f:
                        flags.add("adds_" + k)
            if "signature" in f and signed_at is None:
                signed_at = idx
        if signed_at is not None and idx > signed_at and objs:
            flags.add("modified_after_signature")
        revs.append({"revision": idx, "start": a, "end": b, "objects": len(objs),
                     "added": added[:200], "overridden": overridden[:200],
                     "flags": sorted(flags)})
    tail = scan.get("trailing_bytes", 0)
    if tail:
        revs.append({"revision": len(revs), "start": ends[-1], "end": len(data), "objects": 0,
                     "added": [], "overridden": [], "flags": ["data_after_last_eof"]})
    for r in revs[1:]:
        if r["flags"] or r["overridden"]:
            st.anomaly("revision", f"revision {r['revision']} (bytes {r['start']}-{r['end']}): "
                       f"{r['objects']} object(s), overrides [{', '.join(r['overridden'][:8])}]"
                       f"; {', '.join(r['flags']) or 'no flags'}",
                       "high" if set(r["flags"]) & {"adds_openaction", "adds_js", "adds_launch",
                                                    "adds_aa", "modified_after_signature"}
                       else "medium")
    return revs


def _pdf_revision_findings(st: _PdfState, revs: list[dict]) -> None:
    ctx = st.ctx
    src = st.layer.label()
    for r in revs[1:]:
        f = set(r["flags"])
        active = f & {"adds_openaction", "adds_js", "adds_launch", "adds_aa", "adds_embedded"}
        shadow = f & {"replaces_catalog", "replaces_pages", "replaces_page", "replaces_annots",
                      "adds_annots", "replaces_acroform", "replaces_names"}
        if active:
            ctx.add_finding("pdf_update_adds_active_content",
                            "Incremental update adds active content to the PDF", "high", 30,
                            f"revision {r['revision']}: {', '.join(sorted(active))}",
                            ["T1204.002", "T1027"], src, "evasion")
        if shadow:
            ctx.add_finding("pdf_shadow_update", "Incremental update replaces document structure "
                            "(shadow-attack pattern)", "medium", 20,
                            f"revision {r['revision']}: {', '.join(sorted(shadow))}", ["T1027"],
                            src, "evasion")
        if "modified_after_signature" in f:
            ctx.add_finding("pdf_modified_after_signing", "PDF content changed after it was "
                            "signed", "high", 30, f"revision {r['revision']} follows a signature",
                            ["T1027"], src, "evasion")


def _pdf_lit_string(buf: bytes, i: int) -> tuple[bytes, int]:
    """Parse a PDF literal string starting at ``buf[i] == '('``."""
    out = bytearray()
    depth, i, n = 1, i + 1, len(buf)
    esc = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
    while i < n and depth:
        c = buf[i]
        if c == 0x5C and i + 1 < n:              # backslash
            d = buf[i + 1]
            if d in esc:
                out.append(esc[d])
                i += 2
            elif 0x30 <= d <= 0x37:
                j = i + 1
                while j < min(n, i + 4) and 0x30 <= buf[j] <= 0x37:
                    j += 1
                out.append(int(buf[i + 1:j], 8) & 0xFF)
                i = j
            elif d in (0x0D, 0x0A):
                i += 3 if d == 0x0D and i + 2 < n and buf[i + 2] == 0x0A else 2
            else:
                out.append(d)
                i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    return bytes(out), i


def _pdf_raw_js(st: _PdfState, obj: dict, by_num: dict[int, dict]) -> str | None:
    """Extract the /JS value of a raw object (literal, hex or reference to a stream)."""
    head = _pdf_canon_names(obj["head"])
    m = re.search(rb"/JS(?![A-Za-z])\s*", head)
    if not m:
        return None
    i = m.end()
    if head[i:i + 1] == b"(":
        val, _ = _pdf_lit_string(head, i)
        return _pdf_bytes_text(val)
    if head[i:i + 1] == b"<" and head[i:i + 2] != b"<<":
        e = head.find(b">", i)
        return _pdf_bytes_text(_pdf_ahx(head[i + 1:e if e > 0 else len(head)]))
    rm = re.match(rb"(\d+)\s+(\d+)\s+R", head[i:])
    if rm:
        tgt = by_num.get(int(rm.group(1)))
        if tgt is not None and tgt["stream"] is not None:
            try:
                dec, _ = pdf_decode_filters(tgt["stream"], _pdf_raw_filters(tgt["head"]),
                                            st.budget())
            except Exception:  # noqa: BLE001
                return None
            st.decoded_total += len(dec)
            return _pdf_bytes_text(dec)
    return None


def _pdf_object_numbers(pdf: Any) -> set[int]:
    """Object numbers qpdf loaded (snapshot right after opening, before helpers add any)."""
    out: set[int] = set()
    with contextlib.suppress(Exception):
        for o in list(pdf.objects)[:_PDF_MAX_OBJECTS]:
            with contextlib.suppress(Exception):
                out.add(o.objgen[0])
    return out


def _pdf_differential(st: _PdfState, pk_set: set[int] | None, raw: list[dict]) -> dict:
    """Compare the pikepdf object set with the raw parser (item 27, Carmony NDSS'16).

    Objects only one parser sees become a ``parser_confusion`` anomaly; JS and
    embedded files are extracted from raw-only objects.  Classic xref entries
    are checked against the real object offsets.
    """
    last: dict[int, dict] = {}
    for o in raw:
        last[o["num"]] = o
    raw_set = set(last)
    have_qpdf = pk_set is not None    # False when qpdf could not open the file
    pk_set = pk_set or set()
    raw_only = sorted(raw_set - pk_set) if have_qpdf else sorted(raw_set)
    # Encrypted object streams cannot be raw-parsed, and raw strings are ciphertext.
    encrypted = bool(re.search(rb"/Encrypt\s+\d+\s+\d+\s+R|/Encrypt\s*<<", st.data))
    pk_only = [] if encrypted else sorted(pk_set - raw_set)
    # xref offsets vs real object positions (classic tables only)
    mismatches = 0
    base = max(0, st.data.find(b"%PDF-"))
    for xm in re.finditer(rb"(?<![A-Za-z])xref\s*[\r\n]+((?:\d+\s+\d+\s*[\r\n]+(?:\d{10}\s+\d{5}"
                          rb"\s+[nf][ \t]*[\r\n]+)+)+)", st.data):
        for sub in re.finditer(rb"(\d+)\s+(\d+)\s*[\r\n]+((?:\d{10}\s+\d{5}\s+[nf][ \t]*[\r\n]+)+)",
                               xm.group(1)):
            num = int(sub.group(1))
            for ent in re.finditer(rb"(\d{10})\s+(\d{5})\s+([nf])", sub.group(3)):
                if ent.group(3) == b"n":
                    off = int(ent.group(1))
                    ok = any(re.match(rb"\s*" + str(num).encode() + rb"\s+\d+\s+obj",
                                      st.data[c:c + 32]) for c in (off, off + base))
                    mismatches += 0 if ok else 1
                num += 1
    if mismatches:
        st.anomaly("xref_offset_mismatch", f"{mismatches} xref entr(y/ies) do not point at the "
                   "object they name", "medium")
    if have_qpdf and (raw_only or pk_only):
        st.anomaly("parser_confusion", f"objects seen only by the raw parser: "
                   f"{raw_only[:12]}; only by qpdf: {pk_only[:12]}", "medium")
    # Raw-only objects (or everything when qpdf failed): JS + embedded files.
    for num in raw_only[:5000]:
        o = last[num]
        where = f"raw-only object {num}" if have_qpdf else f"object {num} (raw parser)"
        if "js" in o["flags"] and not encrypted:
            code = _pdf_raw_js(st, o, last)
            if code:
                trig = "OpenAction" if "openaction" in o["flags"] else "raw object"
                _pdf_record_js(st, code, f"PDF {where}", f"{num} {o['gen']} R", trig)
        if "embedded" in o["flags"] and o["stream"] is not None and "objstm" not in o["flags"]:
            with contextlib.suppress(Exception):
                dec, _ = pdf_decode_filters(o["stream"], _pdf_raw_filters(o["head"]), st.budget())
                st.decoded_total += len(dec)
                _pdf_add_attachment(st, f"embedded_{num}.bin", dec, f"PDF {where}")
    return {"raw_objects": len(raw_set), "qpdf_objects": len(pk_set), "raw_only": raw_only[:200],
            "qpdf_only": pk_only[:200], "xref_mismatches": mismatches}


def _pdf_org(st: _PdfState, pdf: Any) -> dict:
    """Object reference graph from the trailer (item 28, Liu et al. CCS'25 / VAPD).

    Returns ``{"paths": {objgen: path}, "js_paths": {sha: path},
    "launch_paths": {target: path}}`` where paths look like
    ``Trailer/Root/OpenAction``.
    """
    paths: dict[tuple, str] = {}
    js_paths: dict[str, str] = {}
    launch_paths: dict[str, str] = {}
    todo = collections.deque([(pdf.trailer, "Trailer")])
    budget = _PDF_MAX_OBJECTS
    while todo and budget > 0:
        root_obj, root_path = todo.popleft()
        budget -= 1
        stack = [(root_obj, root_path, 0)]
        while stack:
            o, path, depth = stack.pop()
            if depth > _PDF_MAX_WALK_DEPTH:
                continue
            if _pdf_is_dict(o) or _pdf_is_stream(o):
                js = _pdf_get(o, "/JS")
                if js is not None:
                    code = _pdf_text(st, js, "JavaScript")
                    js_paths.setdefault(_pdf_js_sha(code), path)
                if str(_pdf_get(o, "/S") or "") == "/Launch":
                    launch_paths.setdefault(_pdf_action_target(st, o, "/Launch"), path)
                items = [(k, _pdf_get(o, k)) for k in _pdf_keys(o) if k not in ("/Parent", "/P")]
            elif _pdf_is_array(o):
                items = [(f"[{i}]", v) for i, v in enumerate(list(o)[:5000])]
            else:
                continue
            for k, v in items:
                sub = f"{path}{'' if k.startswith('[') else '/'}{k.lstrip('/')}"
                indirect = False
                with contextlib.suppress(Exception):
                    indirect = bool(v.is_indirect)
                if indirect:
                    og = v.objgen
                    if og not in paths:
                        paths[og] = sub
                        todo.append((v, sub))
                elif v is not None:
                    stack.append((v, sub, depth + 1))
    return {"paths": paths, "js_paths": js_paths, "launch_paths": launch_paths}


def _pdf_js_sha(code: str) -> str:
    code = code.replace("\x00", "") if code.count("\x00") > len(code) // 3 else code
    return sha256_hex(code.encode("utf-8", "replace"))


_PDF_AUTO_PATH_RE = re.compile(r"/OpenAction|/AA/|/Names/JavaScript|/Annots\[")


def _pdf_reachability(st: _PdfState, pdf: Any, org: dict) -> dict:
    """Annotate JS/actions with their object path and flag orphan active content."""
    ctx = st.ctx
    src = st.layer.label()
    orphan_js = []
    for j in st.js:
        p = org["js_paths"].get(j["sha256"])
        j["path"] = p
        j["reachable"] = p is not None
        j["auto_trigger"] = bool(p and _PDF_AUTO_PATH_RE.search(p))
        if p is None:
            orphan_js.append(j)
    for a in st.actions:
        if a["type"] == "Launch":
            p = org["launch_paths"].get(a["target"])
            a["path"], a["reachable"] = p, p is not None
    auto = [j for j in st.js if j["auto_trigger"]]
    if auto:
        ctx.add_finding("pdf_reachable_auto_js", "JavaScript is reachable from an automatic "
                        "trigger", "high", 30, "object path: " + auto[0]["path"],
                        ["T1059.007", "T1204.002"], auto[0]["source"], "delivery")
    if orphan_js:
        ctx.add_finding("pdf_orphan_js", "PDF hides JavaScript in unreferenced objects", "medium",
                        20, f"{len(orphan_js)} script(s) not reachable from the trailer, e.g. "
                        f"{orphan_js[0]['source']}", ["T1027"], orphan_js[0]["source"],
                        "obfuscation")
    hi = []
    with contextlib.suppress(Exception):
        for o in list(pdf.objects)[:_PDF_MAX_OBJECTS]:
            if not _pdf_is_stream(o) or o.objgen in org["paths"]:
                continue
            typ = str(_pdf_get(o, "/Type") or "")
            if typ in ("/ObjStm", "/XRef") or str(_pdf_get(o, "/Subtype") or "") == "/Image":
                continue
            dec = _pdf_stream_bytes(st, o, f"orphan stream {o.objgen[0]}")
            if dec and len(dec) >= 1024 and entropy(dec[:65536]) > 7.5:
                hi.append(o.objgen[0])
    if hi:
        st.anomaly("orphan_high_entropy_stream", f"unreferenced high-entropy stream object(s): "
                   f"{hi[:12]}", "medium")
        ctx.add_finding("pdf_orphan_payload", "Unreferenced high-entropy stream in the PDF",
                        "medium", 15, f"objects {hi[:6]}", ["T1027.009"], src, "obfuscation")
    return {"reachable_objects": len(org["paths"]), "orphan_js": len(orphan_js),
            "orphan_high_entropy": hi[:50]}


def _pdf_obfuscation_findings(st: _PdfState, scan: dict) -> None:
    hs = sorted(k for k in scan["obfuscated"] if k in PDF_HIGH_SIGNAL_NAMES)
    if hs:
        st.ctx.add_finding("pdf_obfuscated_high_signal", "PDF hex-escapes high-risk keywords",
                           "high", 30, "obfuscated: " + ", ".join(
                               f"{k} {scan['keywords'].get(k, 0)}({scan['obfuscated'][k]})"
                               for k in hs), ["T1027"], st.layer.label(), "obfuscation")


def _pdf_trailing_child(st: _PdfState, scan: dict) -> None:
    end = scan.get("last_eof_end", -1)
    if end < 0 or scan["trailing_bytes"] < 16:
        return
    tail = st.data[end:].lstrip(b"\r\n\t \x00\x0c")
    if len(tail) > LIMITS["max_layer_bytes"]:
        tail = tail[: LIMITS["max_layer_bytes"]]
    st.add_child(Child(data=tail, technique="Data appended after PDF %%EOF", engine="pdf",
                       name="pdf_trailing_data.bin", source="PDF data after %%EOF"))


@extractor("pdf", kinds=("pdf",), priority=40)
def pdf_extract(ctx: Any, layer: Any) -> list[Child] | None:
    """Static PDF analysis: keywords, anomalies, actions, JavaScript, attachments, links."""
    data = layer.data
    st = _PdfState(ctx, layer, data)
    t0 = time.time()
    scan = pdf_keyword_scan(data)
    _pdf_raw_anomalies(st, scan)
    raw_objs = pdf_raw_objects(data)
    revisions = _pdf_revisions(st, scan, raw_objs)
    pdf, password = _pdf_open(st)
    differential: dict = {}
    reach: dict = {}
    if pdf is not None:
        pk_nums = _pdf_object_numbers(pdf)
        try:
            _pdf_repair_warnings(st, pdf)
            _pdf_encryption(st, pdf, password)
            _pdf_metadata(st, pdf)
            _pdf_objstreams(st, pdf)
            _pdf_walk_document(st, pdf)
            _pdf_attachments(st, pdf)
            _pdf_walk_orphans(st, pdf)
            differential = _pdf_differential(st, pk_nums, raw_objs)
            reach = _pdf_reachability(st, pdf, _pdf_org(st, pdf))
            st.structure.insert(0, {"path": "/", "type": f"PDF {scan['version'] or '?'}",
                                    "size": len(data),
                                    "note": f"{len(pdf.objects)} objects, {len(pdf.pages)} pages, "
                                            f"{max(0, scan['eof_count'] - 1)} incremental update(s)"})
        except Exception as exc:  # noqa: BLE001
            st.anomaly("parse_error", f"structure walk failed: {type(exc).__name__}: {exc}"[:300],
                       "medium")
    else:
        differential = _pdf_differential(st, None, raw_objs)   # raw parser only
    # Keywords hidden inside object streams are invisible to a raw scan: add them.
    hidden: dict[str, int] = {}
    for chunk in st.objstm_text:
        sub = pdf_keyword_scan(chunk)
        for k, v in sub["keywords"].items():
            if v:
                hidden[k] = hidden.get(k, 0) + v
                scan["keywords"][k] = scan["keywords"].get(k, 0) + v
        for k, v in sub["obfuscated"].items():
            scan["obfuscated"][k] = scan["obfuscated"].get(k, 0) + v
    hidden.pop("/Page", None)
    hidden.pop("/XObject", None)
    if hidden:
        st.anomaly("keywords_in_objstm", "keywords inside compressed object streams: " +
                   ", ".join(f"{k} x{v}" for k, v in sorted(hidden.items())))
    _pdf_trailing_child(st, scan)
    # Visible link text comes from the isolated render child (QR part).
    child_result = None
    runner = globals().get("_pdfqr_child_result")
    if callable(runner):
        try:
            child_result = runner(ctx, layer, textboxes=_pdf_textbox_requests(st),
                                  password=password)
        except Exception as exc:  # noqa: BLE001
            ctx.audit_event("pdf", "render child failed", f"{type(exc).__name__}: {exc}")
    _pdf_finish_links(st, child_result)
    # Third parser opinion (MuPDF, isolated child only): Carmony et al., NDSS 2016.
    mu = (child_result or {}).get("mupdf") or {}
    if mu:
        differential["mupdf_xref_length"] = mu.get("xref_length")
        qpdf_warned = any(a["type"] in ("malformed_xref", "repair_warnings") for a in st.anomalies)
        if mu.get("repaired") and not qpdf_warned:
            st.anomaly("parser_confusion", "MuPDF had to repair the file but qpdf did not "
                       "(parsers disagree on the structure)", "medium")
    for lk in st.links:
        _pdf_add_url_ioc(ctx, lk["target"], f"PDF link on {lk['location']}")
    _pdf_findings(st, scan)
    _pdf_obfuscation_findings(st, scan)
    _pdf_revision_findings(st, revisions)
    if pdf is not None:
        with contextlib.suppress(Exception):
            pdf.close()
    info = ctx.document.get("pdf") or {}
    info.update({
        "keywords": {k: v for k, v in scan["keywords"].items()},
        "keywords_pdfid": pdf_keywords_pdfid(scan),
        "revisions": revisions,
        "parser_differential": differential,
        "reachability": reach,
        "obfuscated_keywords": scan["obfuscated"],
        "tokens": scan["tokens"],
        "version": scan["version"],
        "header_offset": scan["header_offset"],
        "eof_count": scan["eof_count"],
        "trailing_bytes": scan["trailing_bytes"],
        "anomalies": st.anomalies,
        "js": st.js,
        "actions": st.actions,
        "attachments": st.attachments,
        "links": len(st.links),
        "decoded_bytes": st.decoded_total,
    })
    ctx.document["pdf"] = info
    ctx.document.setdefault("structure", []).extend(st.structure[:300])
    ctx.audit_event("pdf", "static analysis",
                    f"{len(st.js)} js, {len(st.actions)} actions, {len(st.attachments)} attachments, "
                    f"{len(st.links)} links, {len(st.anomalies)} anomalies",
                    int((time.time() - t0) * 1000))
    return st.children or None


# --- synthetic sample builders (selftests) --------------------------------------------

def _pdf_build_raw(objects: list[bytes], root: int = 1, trailer_extra: bytes = b"",
                   tail: bytes = b"", hide: int = 0) -> bytes:
    """Build a minimal valid PDF from ``objects`` (object 1..n bodies) with a correct xref.

    ``hide`` leaves the last N objects in the body but out of the xref table
    (what a raw parser sees and qpdf does not).
    """
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    listed = offsets[:len(offsets) - hide] if hide else offsets
    out += f"xref\n0 {len(listed) + 1}\n".encode() + b"0000000000 65535 f \n"
    for off in listed:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(listed) + 1} /Root {root} 0 R ".encode() + trailer_extra +
            f">>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(out) + tail


def _pdf_selftest_ctx(data: bytes, name: str = "sample.pdf") -> tuple[Any, Any]:
    ctx = AnalysisContext(data, name)
    layer = ctx.add_layer(data)
    layer.kind = "pdf"
    return ctx, layer


def _pdf_sample_openaction() -> bytes:
    return _pdf_build_raw([
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
        b"<< /Type /Action /S /JavaScript /JS (app.alert\\('test'\\);) >>",
    ])


@selftest("pdf: OpenAction JavaScript extracted as acrobat child", "pdf")
def _st_pdf_openaction() -> None:
    ctx, layer = _pdf_selftest_ctx(_pdf_sample_openaction())
    try:
        kids = pdf_extract(ctx, layer) or []
        js = [c for c in kids if c.lang == "jscript"]
        assert js, "no JS child"
        assert b"app.alert('test')" in js[0].data, js[0].data
        assert js[0].meta.get("js_mode") == "acrobat" and js[0].source == "PDF OpenAction"
        kw = ctx.document["pdf"]["keywords"]
        assert kw["/OpenAction"] == 1 and kw["/JS"] == 1 and kw["/JavaScript"] == 1, kw
        assert "pdf_openaction_js" in ctx.findings
        assert set(ctx.findings["pdf_openaction_js"].attack) >= {"T1204.002", "T1059.007"}
        assert ctx.document["pdf"]["js"][0]["trigger"] == "OpenAction"
        assert "pdf_malformed" not in ctx.findings, ctx.document["pdf"]["anomalies"]
    finally:
        ctx.cleanup()
    # Malformed xref: break the startxref offset -> qpdf reconstructs the table.
    bad = re.sub(rb"startxref\n\d+", b"startxref\n99999", _pdf_sample_openaction())
    ctx, layer = _pdf_selftest_ctx(bad)
    try:
        kids = pdf_extract(ctx, layer) or []
        types = {a["type"] for a in ctx.document["pdf"]["anomalies"]}
        assert {"malformed_xref", "bad_startxref"} <= types, types
        assert any(c.lang == "jscript" for c in kids), "JS must survive xref repair"
    finally:
        ctx.cleanup()


@selftest("pdf: hex-obfuscated /J#61vaScript keyword", "pdf")
def _st_pdf_obfuscated() -> None:
    data = _pdf_build_raw([
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
        b"<< /S /J#61vaScript /J#53 (app.alert\\('test'\\)) >>",
    ])
    scan = pdf_keyword_scan(data)
    assert scan["keywords"]["/JavaScript"] == 1 and scan["obfuscated"].get("/JavaScript") == 1
    assert scan["keywords"]["/JS"] == 1 and scan["obfuscated"].get("/JS") == 1
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        kids = pdf_extract(ctx, layer) or []
        assert any(c.lang == "jscript" and b"app.alert" in c.data for c in kids)
        assert "pdf_obfuscated_names" in ctx.findings
        assert any(a["type"] == "hex_obfuscated_names" for a in ctx.document["pdf"]["anomalies"])
    finally:
        ctx.cleanup()


@selftest("pdf: data after %%EOF and incremental update anomalies", "pdf")
def _st_pdf_after_eof() -> None:
    base = _pdf_build_raw([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ])
    data = base + b"%%EOF\n" + b"echo hello appended payload after the end marker\r\n"
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        kids = pdf_extract(ctx, layer) or []
        info = ctx.document["pdf"]
        types = {a["type"] for a in info["anomalies"]}
        assert "data_after_eof" in types, types
        assert "incremental_updates" in types, types
        assert info["trailing_bytes"] > 0 and info["eof_count"] == 2
        assert any(c.source == "PDF data after %%EOF" and b"echo hello" in c.data for c in kids)
        assert "pdf_data_after_eof" in ctx.findings
    finally:
        ctx.cleanup()


@selftest("pdf: embedded attachment extracted as child", "pdf")
def _st_pdf_attachment() -> None:
    fitz = optional_import("pymupdf")
    assert fitz is not None, "PyMuPDF missing"
    doc = fitz.open()
    doc.new_page()
    doc.embfile_add("hello.vbs", b'WScript.Echo "hello"\r\n', filename="hello.vbs")
    data = doc.tobytes()
    doc.close()
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        kids = pdf_extract(ctx, layer) or []
        att = [c for c in kids if c.source == "PDF attachment hello.vbs"]
        assert att and att[0].data == b'WScript.Echo "hello"\r\n'
        info = ctx.document["pdf"]
        assert info["attachments"][0]["name"] == "hello.vbs"
        assert info["keywords"]["/EmbeddedFile"] >= 1
        assert any(e["name"] == "hello.vbs" for e in ctx.document["embedded"])
        assert "pdf_embedded_executable" in ctx.findings
    finally:
        ctx.cleanup()


@selftest("pdf: Launch action, SubmitForm and stream filters", "pdf")
def _st_pdf_launch() -> None:
    js = b"app.alert('test');"
    a85 = base64.a85encode(zlib.compress(js)) + b"~>"
    data = _pdf_build_raw([
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R /AcroForm 6 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] "
        b"/AA << /O << /S /JavaScript /JS 5 0 R >> >> >>",
        b"<< /S /Launch /Win << /F (cmd.exe) /P (/c echo hello) >> >>",
        b"<< /Length " + str(len(a85)).encode() + b" /Filter [/ASCII85Decode /FlateDecode] >>\n"
        b"stream\n" + a85 + b"\nendstream",
        b"<< /Fields [7 0 R] >>",
        b"<< /T (Submit) /FT /Btn /A << /S /SubmitForm /F (https://login.example.test/collect) >> >>",
    ])
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        kids = pdf_extract(ctx, layer) or []
        assert "pdf_launch" in ctx.findings
        assert any(c.lang == "jscript" and c.data == js for c in kids), [c.data for c in kids]
        assert "pdf_submitform_external" in ctx.findings
        assert ("url", "https://login.example.test/collect") in ctx.iocs
        assert ("lolbin", "cmd.exe") in ctx.iocs
    finally:
        ctx.cleanup()
    assert _pdf_lzw(bytes.fromhex("800B6050220C0C8501"), 1000) == b"-----A---B"
    assert _pdf_runlength(b"\x02abc\xfdz\x80", 100) == b"abczzzz"
    assert _pdf_ahx(b"68 65 6c6c6f>") == b"hello"
    try:
        _pdf_flate(zlib.compress(b"\x00" * 200_000), 1000)
        raise AssertionError("bomb not detected")
    except LimitExceeded:
        pass


@selftest("pdf: Names/JavaScript, XFA, FileAttachment annot, ObjStm + encryption", "pdf")
def _st_pdf_objstm_encrypted() -> None:
    pk = _pdf_mod()
    fitz = optional_import("pymupdf")
    assert pk is not None and fitz is not None, "pikepdf/PyMuPDF missing"
    doc = fitz.open()
    page = doc.new_page()
    page.add_file_annot((50, 50), b"echo hello\r\n", "note.bat")
    pdf = pk.open(io.BytesIO(doc.tobytes()))
    doc.close()
    xfa = pdf.make_stream(b'<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template><subform>'
                          b'<event activity="initialize"><script contentType="application/'
                          b'x-javascript">app.alert(&apos;xfa&apos;);</script></event>'
                          b'</subform></template></xdp:xdp>')
    pdf.Root.AcroForm = pk.Dictionary(Fields=pk.Array(), XFA=xfa)
    js = pdf.make_stream(b"app.alert('names');")
    pdf.Root.Names = pk.Dictionary(JavaScript=pk.Dictionary(Names=pk.Array(
        [pk.String("init"), pdf.make_indirect(pk.Dictionary(S=pk.Name.JavaScript, JS=js))])))
    out = io.BytesIO()
    pdf.save(out, object_stream_mode=pk.ObjectStreamMode.generate,
             encryption=pk.Encryption(owner="owner", user="", R=6))
    data = out.getvalue()
    raw = pdf_keyword_scan(data)
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        kids = pdf_extract(ctx, layer) or []
        codes = {c.data for c in kids if c.lang == "jscript"}
        assert b"app.alert('names');" in codes and b"app.alert('xfa');" in codes, codes
        srcs = {c.source for c in kids}
        assert "PDF attachment note.bat" in srcs, srcs
        assert any(s.startswith("PDF document Names/JavaScript") for s in srcs), srcs
        info = ctx.document["pdf"]
        assert info["keywords"]["/ObjStm"] >= 1
        # /JavaScript is only visible inside the compressed object stream.
        assert info["keywords"]["/JavaScript"] > raw["keywords"]["/JavaScript"]
        assert ctx.document["encryption"]["encrypted"] is True
        assert "pdf_openaction_js" in ctx.findings      # Names JS runs on open
        assert "pdf_embedded_executable" in ctx.findings
    finally:
        ctx.cleanup()


def _pdf_append_update(base: bytes, objects: dict[int, bytes], size: int) -> bytes:
    """Append a well-formed incremental update (new xref section + /Prev) to ``base``."""
    prev = int(re.findall(rb"startxref\s+(\d+)", base)[-1])
    out = bytearray(base)
    offs = {}
    for num, body in sorted(objects.items()):
        offs[num] = len(out)
        out += f"{num} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n"
    for num, off in sorted(offs.items()):
        out += f"{num} 1\n{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {size} /Root 1 0 R /Prev {prev} >>\nstartxref\n{xref}\n%%EOF\n"
            .encode())
    return bytes(out)


_PDF_BASE3 = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
              b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>"]


@selftest("pdf: pdfid name canonicalisation counts (research #25)", "pdf")
def _st_pdf_pdfid_counts() -> None:
    data = _pdf_build_raw(_PDF_BASE3[:1] + _PDF_BASE3[1:] + [
        b"<< /S /JavaScript /J#53 (app.alert\\('test'\\)) /#4Fpen#41ction 1 0 R >>"])
    scan = pdf_keyword_scan(data)
    pid = pdf_keywords_pdfid(scan)
    assert pid["/JS"] == [1, 1] and pid["/JavaScript"] == [1, 0] and pid["/OpenAction"] == [1, 1]
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        pdf_extract(ctx, layer)
        assert ctx.document["pdf"]["keywords_pdfid"]["/JS"] == [1, 1]
        f = ctx.findings["pdf_obfuscated_high_signal"]
        assert f.severity == "high" and "/JS 1(1)" in f.description, f.description
    finally:
        ctx.cleanup()


@selftest("pdf: per-revision incremental update analysis (research #26)", "pdf")
def _st_pdf_revisions() -> None:
    base = _pdf_build_raw(_PDF_BASE3)
    upd = _pdf_append_update(base, {
        1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
        4: b"<< /S /JavaScript /JS (app.alert\\('test'\\);) >>"}, 5)
    ctx, layer = _pdf_selftest_ctx(upd)
    try:
        kids = pdf_extract(ctx, layer) or []
        revs = ctx.document["pdf"]["revisions"]
        assert len(revs) == 2 and revs[0]["flags"] == [], revs
        r1 = revs[1]
        assert "1 0" in r1["overridden"] and "4 0" in r1["added"], r1
        assert {"replaces_catalog", "adds_openaction", "adds_js"} <= set(r1["flags"]), r1
        assert "pdf_update_adds_active_content" in ctx.findings
        assert "pdf_shadow_update" in ctx.findings
        assert any(a["type"] == "revision" for a in ctx.document["pdf"]["anomalies"])
        assert any(c.lang == "jscript" for c in kids), "JS from the update must be extracted"
    finally:
        ctx.cleanup()
    signed = _pdf_build_raw(_PDF_BASE3 + [b"<< /Type /Sig /ByteRange [0 10 20 30] >>"])
    signed = _pdf_append_update(signed, {3: b"<< /Type /Page /Parent 2 0 R /MediaBox "
                                            b"[0 0 300 300] /Resources << >> >>"}, 5)
    ctx, layer = _pdf_selftest_ctx(signed)
    try:
        pdf_extract(ctx, layer)
        assert "modified_after_signature" in ctx.document["pdf"]["revisions"][1]["flags"]
        assert "pdf_modified_after_signing" in ctx.findings
    finally:
        ctx.cleanup()


@selftest("pdf: parser differential raw-only objects + xref offsets (research #27)", "pdf")
def _st_pdf_differential() -> None:
    data = _pdf_build_raw(_PDF_BASE3 + [b"<< /S /JavaScript /JS (app.alert\\('hidden'\\)) >>"],
                          hide=1)
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        kids = pdf_extract(ctx, layer) or []
        diff = ctx.document["pdf"]["parser_differential"]
        assert diff["raw_only"] == [4] and diff["qpdf_only"] == [], diff
        assert any(a["type"] == "parser_confusion" for a in ctx.document["pdf"]["anomalies"])
        js = [c for c in kids if c.lang == "jscript"]
        assert js and js[0].data == b"app.alert('hidden')" and \
            js[0].source == "PDF raw-only object 4", [(c.source, c.data) for c in kids]
        assert "pdf_orphan_js" in ctx.findings
    finally:
        ctx.cleanup()
    good = _pdf_build_raw(_PDF_BASE3)
    first = re.search(rb"\n(\d{10}) 00000 n", good)
    bad = good.replace(first.group(0), b"\n" + f"{int(first.group(1)) + 3:010d}".encode()
                       + b" 00000 n", 1)
    ctx, layer = _pdf_selftest_ctx(bad)
    try:
        pdf_extract(ctx, layer)
        assert ctx.document["pdf"]["parser_differential"]["xref_mismatches"] == 1
        assert any(a["type"] == "xref_offset_mismatch" for a in ctx.document["pdf"]["anomalies"])
    finally:
        ctx.cleanup()
    # qpdf unavailable/failed: the raw parser alone still finds the script.
    st = _PdfState(None, None, data)
    raw = pdf_raw_objects(data)
    assert {o["num"] for o in raw} == {1, 2, 3, 4}
    assert _pdf_raw_js(st, raw[3], {o["num"]: o for o in raw}) == "app.alert('hidden')"


@selftest("pdf: object reference graph reachability (research #28)", "pdf")
def _st_pdf_reachability() -> None:
    noise = random.Random(7).randbytes(4096)
    data = _pdf_build_raw([
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>", *_PDF_BASE3[1:],
        b"<< /S /JavaScript /JS (app.alert\\('test'\\)) >>",
        b"<< /S /JavaScript /JS (app.alert\\('orphan'\\)) >>",
        b"<< /Length 4096 >>\nstream\n" + noise + b"\nendstream",
    ])
    ctx, layer = _pdf_selftest_ctx(data)
    try:
        pdf_extract(ctx, layer)
        js = {j["preview"]: j for j in ctx.document["pdf"]["js"]}
        assert js["app.alert('test')"]["path"] == "Trailer/Root/OpenAction"
        assert js["app.alert('test')"]["auto_trigger"] is True
        assert js["app.alert('orphan')"]["reachable"] is False
        assert "pdf_reachable_auto_js" in ctx.findings and "pdf_orphan_js" in ctx.findings
        assert ctx.document["pdf"]["reachability"]["orphan_high_entropy"] == [6]
        assert "pdf_orphan_payload" in ctx.findings
    finally:
        ctx.cleanup()
