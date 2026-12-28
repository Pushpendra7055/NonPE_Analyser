# =============================================================================
# DOCUMENTS  (Word / Excel / PowerPoint / RTF / OneNote / Flat OPC)
# =============================================================================
# Extractors for the kinds ole, ooxml, flatopc, rtf and onenote.  They fill
# ctx.document (structure, metadata, encryption, macros, links, dde, embedded,
# lures, xlm), add findings + IOCs, and return Children: VBA modules (lang vba),
# XLM emulation output (lang xlm), DDE command lines, embedded files and images.
# Nothing here executes sample content: olevba/pcodedmp only parse, and
# XLMMacroDeobfuscator emulates formulas in-process (never real Excel).

import xml.etree.ElementTree as _doc_ET

_DOC_IO_LOCK = threading.RLock()
_DOC_EQUATION_CLSID = "0002CE02-0000-0000-C000-000000000046"
_DOC_EQUATION_CLSIDS = {_DOC_EQUATION_CLSID, "0002CE03-0000-0000-C000-000000000046",
                        "0002CE01-0000-0000-C000-000000000046"}
_DOC_ONENOTE_FDSO = bytes.fromhex("E716E3BD65261145A4C48D4D0B7A9EAC")   # {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
_DOC_ONENOTE_MAGIC = bytes.fromhex("E4525C7B8CD8A74DAEB15378D02996D3")
_DOC_ONENOTE_MAGIC2 = bytes.fromhex("A1F5B5B3C1A5D1499A6B8AA5D4B7E3C1")  # .onetoc2 (not common)
_DOC_MAX_IMAGES = 60
_DOC_MAX_PART_BYTES = 64 * 1024 * 1024
_DOC_MAX_XML_BYTES = 32 * 1024 * 1024
_DOC_EXEC_EXT = (".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".js", ".jse", ".vbs", ".vbe",
                 ".wsf", ".wsh", ".hta", ".lnk", ".bat", ".cmd", ".ps1", ".psm1", ".chm", ".msi",
                 ".jar", ".url", ".iso", ".img", ".vhd", ".vhdx", ".reg", ".sct", ".inf", ".xll")
_DOC_RISKY_PROTOCOLS = {
    "ms-msdt": ("Follina-style ms-msdt: protocol handler (CVE-2022-30190)", "critical", 60,
                ["T1203", "T1221", "T1204.002"]),
    "search-ms": ("search-ms: protocol handler (remote search lure)", "high", 35, ["T1204.002"]),
    "search": ("search: protocol handler (remote search lure)", "high", 30, ["T1204.002"]),
    "ms-search": ("ms-search: protocol handler", "high", 30, ["T1204.002"]),
    "ms-officecmd": ("ms-officecmd: protocol handler abuse", "high", 35, ["T1203"]),
    "mhtml": ("mhtml: external OLE object (MSHTML abuse, e.g. CVE-2021-40444)", "critical", 50,
              ["T1203", "T1221"]),
    "ms-its": ("ms-its: CHM protocol handler", "high", 30, ["T1218.001"]),
    "its": ("its: CHM protocol handler", "high", 30, ["T1218.001"]),
    "mk": ("mk:@MSITStore CHM handler", "high", 30, ["T1218.001"]),
    "ms-appinstaller": ("ms-appinstaller: protocol handler", "high", 35, ["T1204.002"]),
    "ms-cxh": ("ms-cxh: protocol handler", "medium", 20, ["T1204.002"]),
    "ms-cxh-full": ("ms-cxh-full: protocol handler", "medium", 20, ["T1204.002"]),
    "javascript": ("javascript: URI in document link", "high", 30, ["T1059.007"]),
    "vbscript": ("vbscript: URI in document link", "high", 30, ["T1059.005"]),
}
_DOC_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>\]\[)(}{|\\^`]{3,2000}")
_DOC_UNC_RE = re.compile(r"(?<![\w\\])\\\\([A-Za-z0-9_.\-@]{2,253})(?:@SSL)?(?:@\d+)?\\([^\s\\\"'<>|]{1,255})")
_DOC_LURE_RE = re.compile(
    r"(?i)(enable\s+(?:the\s+)?(?:content|editing|macros?)|click\s+(?:on\s+)?[\"']?enable|"
    r"protected\s+view|security\s+warning|(?:this|the)\s+document\s+(?:is|was)\s+"
    r"(?:protected|encrypted|created\s+(?:in|with)|secured)|to\s+(?:view|see|display|decrypt|unlock)"
    r"\s+(?:this|the)\s+(?:content|document|file|message)|compatib(?:le|ility)\s+mode|"
    r"previous\s+version\s+of\s+(?:microsoft\s+)?office|docusign|"
    r"(?:document|content)\s+(?:can(?:not|'t)|could\s+not)\s+be\s+(?:displayed|viewed|opened))")
_DOC_MACRO_EXEC_KW = re.compile(
    r"(?i)\b(Shell|ShellExecute|WScript\.Shell|Shell\.Application|CreateObject|GetObject|"
    r"URLDownloadToFile\w*|XMLHTTP|WinHttp|ADODB\.Stream|SaveToFile|Run|Exec|CallByName|"
    r"powershell|cmd(?:\.exe)?|mshta|rundll32|regsvr32|certutil|bitsadmin|MacroOptions|"
    r"Win32_Process|CreateProcess\w*|VirtualAlloc\w*|RtlMoveMemory|EXEC|CALL|REGISTER)\b")


# --- small helpers --------------------------------------------------------------

def _doc_import(module: str) -> Any | None:
    """optional_import with stdout/stderr muted (some libs print banners on import)."""
    if module in _optional_cache:
        return _optional_cache[module]
    with _DOC_IO_LOCK, contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        return optional_import(module)


def _doc_ln(tag: Any) -> str:
    """Local name of an ElementTree tag ('{ns}name' -> 'name')."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _doc_attr(el: Any, local: str, default: str | None = None) -> str | None:
    """Attribute by local name, ignoring namespaces."""
    for k, v in el.attrib.items():
        if k == local or k.rsplit("}", 1)[-1] == local:
            return v
    return default


_DOC_DOCTYPE_RE = re.compile(rb"<!DOCTYPE[^>\[]*(\[[^\]]*\])?\s*>", re.I | re.S)


def _doc_xml(data: bytes | None) -> Any | None:
    """Parse XML safely (DOCTYPE/entities stripped, size-bounded); None on error."""
    if not data or len(data) > _DOC_MAX_XML_BYTES:
        return None
    data = _DOC_DOCTYPE_RE.sub(b"", data)
    if b"<!ENTITY" in data[:65536]:
        return None
    try:
        return _doc_ET.fromstring(data)
    except (_doc_ET.ParseError, ValueError):
        # Tolerate a few junk bytes in front of the XML declaration.
        idx = data.find(b"<")
        if 0 < idx < 512:
            with contextlib.suppress(_doc_ET.ParseError, ValueError):
                return _doc_ET.fromstring(data[idx:])
    return None


def _doc_text_of(el: Any, tags: tuple[str, ...] = ("t",)) -> str:
    """Concatenated text of descendant elements with local name in ``tags``."""
    out = []
    for sub in el.iter():
        if _doc_ln(sub.tag) in tags and sub.text:
            out.append(sub.text)
    return "".join(out)


def _doc_is_pe(data: bytes) -> bool:
    """True for an MZ/PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = struct.unpack_from("<I", data, 0x3C)[0]
    return 0 < off < len(data) - 4 and data[off:off + 4] == b"PE\x00\x00"


def _doc_magic_type(data: bytes, name: str = "") -> str:
    """Very small magic-based type guess for the Embedded Objects table."""
    head = data[:16]
    if _doc_is_pe(data):
        return "pe"
    table = ((b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"PK\x03\x04", "zip"),
             (b"%PDF", "pdf"), (b"{\\rt", "rtf"), (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk"),
             (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"BM", "bmp"),
             (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!", "rar"), (b"\x1f\x8b", "gzip"),
             (b"MSCF", "cab"), (b"ITSF", "chm"), (b"\x7fELF", "elf"), (_DOC_ONENOTE_MAGIC, "onenote"))
    for sig, t in table:
        if head.startswith(sig):
            return t
    ext = os.path.splitext(name.lower())[1]
    if ext:
        return ext.lstrip(".")
    return "text" if printable_ratio(data[:4096]) > 0.9 else "binary"


def _doc_image_type(data: bytes) -> str | None:
    """Raster image types the QR/image section can decode."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data.startswith(b"BM") and len(data) > 26:
        return "bmp"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def _doc_nesting(ctx: AnalysisContext, layer: Layer) -> int:
    """Container/embedded nesting level of ``layer``."""
    try:
        n = int(layer.meta.get("container_nesting", 0) or 0)
    except (TypeError, ValueError):
        n = 0
    return max(n, int(getattr(ctx, "nesting", 0) or 0))


def _doc_source(layer: Layer) -> str:
    return layer.label() if layer is not None else "document"


def _doc_add_struct(ctx: AnalysisContext, path: str, type_: str, size: int, note: str = "") -> None:
    lst = ctx.document.setdefault("structure", [])
    if len(lst) < 5000:
        lst.append({"path": path, "type": type_, "size": int(size), "note": note})


def _doc_add_lure(ctx: AnalysisContext, type_: str, detail: str, source: str) -> None:
    lst = ctx.document.setdefault("lures", [])
    key = (type_, detail[:200], source)
    if any((x.get("type"), x.get("detail", "")[:200], x.get("source")) == key for x in lst):
        return
    lst.append({"type": type_, "detail": detail[:500], "source": source})


def _doc_add_link(ctx: AnalysisContext, display: str, target: str, type_: str, location: str) -> dict:
    lst = ctx.document.setdefault("links", [])
    mism = _doc_link_mismatch(display, target)
    for x in lst:
        if x["target"] == target and x["display"] == display and x["location"] == location:
            return x
    entry = {"display": (display or "")[:500], "target": target[:2048], "type": type_,
             "location": location, "mismatch": mism}
    lst.append(entry)
    return entry


_DOC_HOST_RE = re.compile(r"(?i)^(?:[a-z][a-z0-9+.\-]*://)?(?:[^@/\s]*@)?([a-z0-9\-_.]+\.[a-z]{2,63}|\d{1,3}(?:\.\d{1,3}){3})")


def _doc_host(value: str) -> str | None:
    """Hostname of a URL-ish string (None when it does not look like one)."""
    v = (value or "").strip().strip("<>\"'")
    if v.lower().startswith("mailto:"):
        v = v[7:].split("?", 1)[0]
        return v.rsplit("@", 1)[-1].lower() if "@" in v else None
    m = _DOC_HOST_RE.match(v)
    if not m:
        return None
    h = m.group(1).lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def _doc_link_mismatch(display: str, target: str) -> bool:
    """True when the visible text names a different host than the real target."""
    disp = (display or "").strip()
    if not disp or not target:
        return False
    tgt = target.strip()
    if tgt.startswith("#"):
        return False
    dh = None
    for tok in re.split(r"\s+", disp):
        if re.search(r"(?i)^(?:https?://|www\.)|^[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,24}(?:/|$)", tok):
            dh = _doc_host(tok)
            if dh:
                break
    if not dh:
        return False
    th = _doc_host(tgt)
    if th is None:
        return True        # display looks like a URL, target is something else (file, UNC, handler)
    return not (th == dh or th.endswith("." + dh) or dh.endswith("." + th))


def _doc_add_url_iocs(ctx: AnalysisContext, text: str, source: str) -> list[str]:
    """Add URL + UNC IOCs found in ``text``; return the URLs."""
    urls = []
    text = text.replace("!x-usc:", " ")
    for m in _DOC_URL_RE.finditer(text[: LIMITS["max_regex_input"]]):
        u = m.group(0).rstrip(".,;:'\")")
        if ctx.add_ioc("url", u, source):
            urls.append(u)
            h = _doc_host(u)
            if h:
                ctx.add_ioc("ip" if re.fullmatch(r"[\d.]+", h) else "domain", h, source)
    for m in _DOC_UNC_RE.finditer(text[: LIMITS["max_regex_input"]]):
        _doc_unc(ctx, m.group(0), source)
    return urls


def _doc_unc(ctx: AnalysisContext, path: str, source: str) -> None:
    """Record a UNC path (forced NTLM authentication / WebDAV fetch)."""
    m = _DOC_UNC_RE.search(path)
    if not m:
        return
    ctx.add_ioc("path", m.group(0), source)
    host = m.group(1).split("@", 1)[0]
    ctx.add_ioc("ip" if re.fullmatch(r"[\d.]+", host) else "domain", host, source)
    ctx.add_finding("doc_unc_path", "UNC path to a remote host (forced authentication / WebDAV)",
                    "medium", 20, "The document references a remote file share; opening it can leak "
                    "NTLM credentials or fetch remote content.", ["T1187", "T1221"], source, "network")


def _doc_add_target_ioc(ctx: AnalysisContext, target: str, source: str) -> None:
    t = (target or "").strip()
    if not t:
        return
    if re.match(r"(?i)^(?:https?|ftp)://", t):
        ctx.add_ioc("url", t, source)
        h = _doc_host(t)
        if h:
            ctx.add_ioc("ip" if re.fullmatch(r"[\d.]+", h) else "domain", h, source)
    elif t.startswith("\\\\") or t.lower().startswith("file://"):
        unc = t if t.startswith("\\\\") else "\\\\" + t[7:].lstrip("/").replace("/", "\\")
        _doc_unc(ctx, unc, source)
    elif t.lower().startswith("mailto:"):
        ctx.add_ioc("email", t[7:].split("?", 1)[0], source)
    else:
        _doc_add_url_iocs(ctx, t, source)


def _doc_protocol_check(ctx: AnalysisContext, target: str, source: str) -> str | None:
    """Flag dangerous protocol handlers (ms-msdt:, search-ms:, mhtml: ...)."""
    t = (target or "").strip().strip("\"'")
    m = re.match(r"(?i)^([a-z][a-z0-9+.\-]{1,30}):", t)
    found = None
    if m and m.group(1).lower() in _DOC_RISKY_PROTOCOLS:
        found = m.group(1).lower()
    elif re.search(r"(?i)ms-msdt:|search-ms:|!x-usc:", t):
        found = "ms-msdt" if "ms-msdt" in t.lower() else ("search-ms" if "search-ms" in t.lower() else "mhtml")
    if not found:
        return None
    title, sev, score, attack = _DOC_RISKY_PROTOCOLS[found]
    key = "doc_follina" if found == "ms-msdt" else f"doc_protocol_{re.sub(r'[^a-z]', '_', found)}"
    ctx.add_finding(key, title, sev, score, f"Target: {defang(t[:300], 'url')}", attack + ["T1566.001"],
                    source, "delivery")
    for u in _DOC_URL_RE.findall(t.replace("!x-usc:", " ")):
        ctx.add_ioc("url", u, source)
    return found


def _doc_emit_embedded(ctx: AnalysisContext, layer: Layer, data: bytes, name: str, source: str,
                       type_: str = "", technique: str = "Embedded object extraction",
                       engine: str = "documents", note: str = "") -> Child:
    """Create the Child for an embedded file and record it in ctx.document['embedded']."""
    t = type_ or _doc_magic_type(data, name)
    is_pe = _doc_is_pe(data)
    ctx.document.setdefault("embedded", []).append({
        "name": name or f"object_{sha256_hex(data)[:8]}", "type": t, "size": len(data),
        "sha256": sha256_hex(data), "source": source, "layer_id": None})
    ext = os.path.splitext((name or "").lower())[1]
    if is_pe or ext in _DOC_EXEC_EXT:
        ctx.add_finding("doc_embedded_executable", "Document embeds an executable or script file",
                        "high", 35, f"Embedded file {name or t} ({len(data)} bytes)",
                        ["T1204.002", "T1027.009", "T1566.001"], source, "delivery")
    return Child(data=data, technique=technique, engine=engine, name=name or f"embedded_{t}",
                 source=source, is_payload=is_pe, kind=None, note=note,
                 meta={"container_nesting": _doc_nesting(ctx, layer) + 1})


def _doc_image_child(ctx: AnalysisContext, layer: Layer, data: bytes, name: str, source: str) -> Child | None:
    """Image Child named by its package path (e.g. word/media/image1.png); the QR
    section reports codes as "QR in <layer.name>"."""
    if _doc_image_type(data) is None or len(data) > LIMITS["max_layer_bytes"]:
        return None
    return Child(data=data, technique="Embedded image extraction", engine="documents", kind="image",
                 name=name, source=source, meta={"container_nesting": _doc_nesting(ctx, layer) + 1})


def _doc_carve_images(blob: bytes, limit: int = 20) -> list[bytes]:
    """Carve PNG / JPEG / GIF images out of an OLE stream (Data, Pictures, Workbook)."""
    out: list[bytes] = []
    for m in re.finditer(rb"\x89PNG\r\n\x1a\n", blob):
        end = blob.find(b"IEND", m.start())
        if end > 0:
            out.append(blob[m.start(): end + 8])
        if len(out) >= limit:
            return out
    for m in re.finditer(rb"\xff\xd8\xff[\xdb\xe0\xe1\xee\xe2\xfe]", blob):
        end = blob.find(b"\xff\xd9", m.start() + 4)
        while end > 0 and end - m.start() < 256:
            end = blob.find(b"\xff\xd9", end + 2)
        if end > 0 and end - m.start() < 32 * 1024 * 1024:
            out.append(blob[m.start(): end + 2])
        if len(out) >= limit:
            return out
    for m in re.finditer(rb"GIF8[79]a", blob):
        end = blob.find(b"\x00\x3b", m.start() + 10)
        if end > 0:
            out.append(blob[m.start(): end + 2])
        if len(out) >= limit:
            break
    return out


# --- encryption ----------------------------------------------------------------------

@provide("office_decrypt")
def office_decrypt(data: bytes, password: str | None = None) -> tuple[bytes, str | None]:
    """Decrypt an encrypted Office file with msoffcrypto-tool.

    Tries ``VelvetSweatshop`` (Excel's default read-only password) first, then
    ``password``.  Returns ``(plaintext, password_used)``; for a file that is
    not encrypted it returns ``(data, None)``.  Raises ``ValueError`` when the
    file is encrypted and no password works, ``ServiceUnavailable`` when
    msoffcrypto-tool is missing.
    """
    msoff = _doc_import("msoffcrypto")
    if msoff is None:
        raise ServiceUnavailable("msoffcrypto-tool is not installed")
    try:
        of = msoff.OfficeFile(io.BytesIO(data))
        encrypted = bool(of.is_encrypted())
    except Exception as exc:  # noqa: BLE001 - unsupported/malformed => not decryptable
        raise ValueError(f"not an Office file msoffcrypto understands: {exc}") from exc
    if not encrypted:
        return data, None
    tried: list[str] = []
    for pw in ("VelvetSweatshop", password):
        if not pw or pw in tried:
            continue
        tried.append(pw)
        try:
            of = msoff.OfficeFile(io.BytesIO(data))
            try:
                of.load_key(password=pw, verify_password=True)
            except TypeError:
                of.load_key(password=pw)
            out = io.BytesIO()
            of.decrypt(out)
            plain = out.getvalue()
            if plain and len(plain) <= LIMITS["max_decompressed_bytes"]:
                return plain, pw
        except Exception:  # noqa: BLE001 - wrong password / unsupported cipher
            continue
    raise ValueError("document is encrypted and no known password worked")


def _doc_encryption_method(data: bytes) -> str:
    msoff = _doc_import("msoffcrypto")
    if msoff is None:
        return "unknown"
    with contextlib.suppress(Exception):
        of = msoff.OfficeFile(io.BytesIO(data))
        t = getattr(of, "type", "") or ""
        fmt = getattr(of, "format", "") or type(of).__name__
        return f"{fmt} {t}".strip()
    return "unknown"


def _doc_handle_encryption(ctx: AnalysisContext, layer: Layer, data: bytes) -> list[Child] | None:
    """If ``data`` is an encrypted Office file: decrypt it (child) or record the failure.

    Returns None when the file is not encrypted.
    """
    msoff = _doc_import("msoffcrypto")
    if msoff is None:
        return None
    try:
        encrypted = bool(msoff.OfficeFile(io.BytesIO(data)).is_encrypted())
    except Exception:  # noqa: BLE001
        return None
    if not encrypted:
        return None
    method = _doc_encryption_method(data)
    src = _doc_source(layer)
    try:
        plain, pw = office_decrypt(data, ctx.options.office_password)
    except (ValueError, ServiceUnavailable) as exc:
        ctx.document["encryption"] = {"encrypted": True, "method": method, "password_used": None}
        ctx.add_finding("doc_encrypted_unknown", "Encrypted Office document (password unknown)",
                        "medium", 20, f"{method}: {exc}. Supply the password to analyse the content.",
                        ["T1027", "T1566.001"], src, "evasion")
        layer.notes.append("Encrypted document: no known password (VelvetSweatshop, user password) worked")
        return []
    ctx.document["encryption"] = {"encrypted": True, "method": method, "password_used": pw}
    if pw == "VelvetSweatshop":
        ctx.add_finding("doc_encrypted_velvet", "Document encrypted with the default "
                        "'VelvetSweatshop' password (opens without a prompt)", "medium", 25,
                        f"{method}; this hides content from scanners while Excel opens it silently.",
                        ["T1027", "T1566.001"], src, "evasion")
    else:
        ctx.add_finding("doc_encrypted", "Password-protected Office document", "low", 10,
                        f"{method}; decrypted with the supplied password.", ["T1027"], src, "evasion")
    _doc_add_struct(ctx, "EncryptedPackage", "encrypted", len(data), f"{method}, decrypted")
    return [Child(data=plain, technique=f"Office decryption ({method})", engine="msoffcrypto",
                  name=f"{layer.name or 'document'} (decrypted)", source=f"decrypted {src}",
                  note=f"password: {'VelvetSweatshop (default)' if pw == 'VelvetSweatshop' else 'user supplied'}",
                  meta={"container_nesting": _doc_nesting(ctx, layer)})]


# --- VBA (olevba + pcodedmp) -----------------------------------------------------------

# VBA stomping rule (research item 20).  Sources: MITRE ATT&CK T1564.007 /
# detection strategy DET0012 (diff p-code against source); VBA Seismograph
# (compare identifiers + string literals *defined/used in p-code* with the
# source); oletools discussion #777 (naive keyword diffs give false positives).
# Only called procedures, defined procedures and string literals count; plain
# variable loads/stores, whitespace and comments never flag a module.
_DOC_PCODE_CALL_OPS = ("ArgsCall", "ArgsMemCall", "ArgsMemCallWith", "ArgsLd", "ArgsMemLd")
_DOC_AUTOEXEC_RE = re.compile(r"(?i)^(auto_?(open|close|exec|exit|new)|document_(open|close|new)|"
                              r"workbook_(open|activate|close)|\w+_(painted|layout|resize|gotfocus|change))$")
_DOC_EXEC_CALLS = {"shell", "createobject", "getobject", "run", "exec", "shellexecute", "callbyname",
                   "urldownloadtofile", "urldownloadtofilea", "winexec", "createprocess", "createprocessa"}


# Event procedures that need a user / workbook action (not "runs on open").  olevba
# reports them as auto-exec; they only count as execution when they also call
# execution / download APIs.
_DOC_EVENT_HANDLER_RE = re.compile(
    r"(?i)^(worksheet_\w+|chart_\w+|workbook_(sheet\w+|newsheet|newchart|beforesave|aftersave|beforeprint|"
    r"addininstall|addinuninstall|pivottable\w+|rowsetcomplete|afterxml\w+|beforexml\w+|modelchange|"
    r"windowresize|windowdeactivate)|document_(contentcontrol\w+|buildingblock\w+|xml\w+|sync)|"
    r"\w+_(click|dblclick|selectionchange|calculate|beforedoubleclick|beforerightclick|followhyperlink|"
    r"keydown|keyup|keypress|mousedown|mouseup|mousemove|beforedragover|beforedroporpaste))$")
# Execution / download evidence in VBA source (code, not cell values or hyperlinks).
_DOC_VBA_EXEC_RES = (
    ("Shell()", re.compile(r"(?im)^(?!\s*(?:Dim|Private|Public|Static|Const|Global)\b)[^'\n]*?(?<![\w.\"])"
                           r"(?:VBA\.|Interaction\.)?Shell(?:\s*\(|\s+(?!As\b)[\"\w(&])")),
    ("CreateObject/GetObject of an execution / network / stream object", re.compile(
        r"(?i)\b(?:CreateObject|GetObject)\s*\(\s*\"(?:WScript\.Shell|Shell\.Application|"
        r"(?:MSXML2|Microsoft)\.(?:Server)?XMLHTTP[\w.]*|WinHttp\.WinHttpRequest[\w.]*|ADODB\.Stream|"
        r"winmgmts:[^\"]*|Schedule\.Service|MMC20\.Application|InternetExplorer\.Application|"
        r"new:[0-9A-F-]{36}|Excel\.Application|Outlook\.Application)\"")),
    ("CreateObject/GetObject with a computed ProgID", re.compile(
        r"(?i)\b(?:CreateObject|GetObject)\s*\(\s*(?!\")[^)\n]{1,200}\)")),
    ("Win32 execution / download API", re.compile(
        r"(?i)\b(?:URLDownloadToFile\w*|ShellExecute\w*|WinExec|CreateProcess\w*|CreateThread|"
        r"VirtualAlloc\w*|RtlMoveMemory|WriteProcessMemory|InternetOpenUrl\w*|InternetReadFile|"
        r"HttpSendRequest\w*)\b")),
    ("Declare of a system DLL function", re.compile(
        r"(?i)\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+\w+\s+Lib\s+\"(?:kernel32|urlmon|shell32|"
        r"wininet|ntdll|advapi32|user32|winhttp)")),
    ("object .Run / .Exec / .ShellExecute", re.compile(
        r"(?i)(?<!Application)(?<!ThisWorkbook)(?<!ActiveWorkbook)\.(?:Run|Exec|ShellExecute)\s*[\s(]\s*[\"\w(]")),
    ("CallByName / ExecuteExcel4Macro / MacroOptions", re.compile(
        r"(?i)\b(?:CallByName|ExecuteExcel4Macro|Application\.MacroOptions)\b")),
    ("command-line / LOLBin string", re.compile(
        r"(?i)\"[^\"\n]*\b(?:powershell|pwsh|cmd(?:\.exe)?\s*/[ck]|mshta|rundll32|regsvr32|certutil|bitsadmin|"
        r"wscript|cscript|msiexec|schtasks)\b[^\"\n]*\"")),
    ("SaveToFile / file download stream", re.compile(r"(?i)\.(?:SaveToFile|ResponseBody|responseText)\b")),
)
# VBA that creates Excel 4.0 macro sheets and writes XLM formulas at run time.
_DOC_VBA_XLM_BUILD = (
    ("adds an Excel 4.0 macro sheet", re.compile(
        r"(?i)\bExcel4(?:Intl)?MacroSheets\s*\.\s*Add\b|\bSheets\s*\.\s*Add\b[^\n]*\bType\s*:=\s*"
        r"(?:xlExcel4(?:Intl)?MacroSheet|3|4)\b")),
    ("runs XLM directly (ExecuteExcel4Macro)", re.compile(r"(?i)\bExecuteExcel4Macro\b")),
    ("hides the sheet", re.compile(r"(?i)\.Visible\s*=\s*(?:xlSheet(?:Very)?Hidden|0|2|False)\b")),
    ("writes formulas (.Formula / .FormulaLocal / .FormulaR1C1)", re.compile(
        r"(?i)\.(?:Formula|FormulaLocal|FormulaR1C1|FormulaR1C1Local|FormulaArray)\s*=")),
    ("runs a sheet macro (Run)", re.compile(r"(?im)(?:^|[\s:])(?:Application\.)?Run\s*[\s(]")),
)


def _doc_code_only(code: str) -> str:
    """VBA source without Attribute lines and comments (string literals kept)."""
    out = []
    for line in (code or "").splitlines():
        st = line.strip()
        if not st or st.startswith("'") or re.match(r"(?i)^(attribute\s+vb_|rem\s)", st):
            continue
        # drop trailing comments that are outside string literals
        q = False
        for i, ch in enumerate(line):
            if ch == '"':
                q = not q
            elif ch == "'" and not q:
                line = line[:i]
                break
        out.append(line)
    return "\n".join(out)


def _doc_vba_exec_evidence(code: str) -> list[str]:
    """Names of execution / download behaviours actually present in VBA source code."""
    body = _doc_code_only(code)[: LIMITS["max_regex_input"]]
    out = []
    for label, rx in _DOC_VBA_EXEC_RES:
        m = rx.search(body)
        if m:
            out.append(f"{label}: {m.group(0).strip()[:80]}")
    return out


def _doc_vba_xlm_build(code: str) -> list[str]:
    """Evidence that VBA builds / runs Excel 4.0 macros (empty when none)."""
    body = _doc_code_only(code)[: LIMITS["max_regex_input"]]
    hits = [label for label, rx in _DOC_VBA_XLM_BUILD if rx.search(body)]
    core = {"adds an Excel 4.0 macro sheet", "runs XLM directly (ExecuteExcel4Macro)"}
    return hits if core & set(hits) else []


def _doc_pcode_tokens(pcode: str) -> dict[str, set[str]]:
    """{'calls', 'procs', 'strings'} referenced by a pcodedmp disassembly."""
    out: dict[str, set[str]] = {"calls": set(), "procs": set(), "strings": set()}
    for line in pcode.splitlines():
        if not line.startswith("\t"):
            continue
        toks = line.split(None, 1)
        mnem = toks[0]
        args = toks[1].strip() if len(toks) == 2 else ""
        if mnem in _DOC_PCODE_CALL_OPS and args:
            if args.startswith("(Call) "):
                args = args[7:]
            name = args.split(None, 1)[0]
            if not name.startswith("id_") and re.fullmatch(r"[A-Za-z_][\w$]*", name):
                out["calls"].add(name)
        elif mnem in ("FuncDefn", "FuncDefnSave"):
            m = re.search(r"(?:Sub|Function|Property (?:Get|Let|Set))\s+([A-Za-z_]\w*)", args)
            if m:
                out["procs"].add(m.group(1))
        elif mnem == "LitStr":
            parts = args.split(None, 1)
            if len(parts) == 2 and len(parts[1]) >= 2 and parts[1][0] == '"' and parts[1][-1] == '"':
                lit = parts[1][1:-1]
                if lit.strip():
                    out["strings"].add(lit)
    return out


def _doc_pcode_keywords(pcode: str) -> set[str]:
    """All p-code tokens used by the stomping rule (flattened, for display)."""
    t = _doc_pcode_tokens(pcode)
    return t["calls"] | t["procs"] | {f'"{x}"' for x in t["strings"]}


def _doc_meaningful_vba(source: str) -> str:
    """Source without Attribute lines, comments and blank lines."""
    keep = []
    for line in (source or "").splitlines():
        s = line.strip()
        if not s or s.startswith("'") or re.match(r"(?i)^(attribute\s+vb_|rem\b|option\s+explicit)", s):
            continue
        keep.append(s)
    return "\n".join(keep)


def _doc_source_tokens(source: str) -> tuple[set[str], set[str]]:
    """(identifiers lower-cased, string literals) of VBA source, comments removed."""
    idents: set[str] = set()
    strings: set[str] = set()
    for line in _doc_meaningful_vba(source).splitlines():
        for m in re.finditer(r'"((?:[^"]|"")*)"', line):
            strings.add(m.group(1).replace('""', '"'))
        code = re.sub(r'"(?:[^"]|"")*"', " ", line)
        code = re.sub(r"(?:^|\s)'.*$", " ", code)
        idents.update(w.lower() for w in re.findall(r"[A-Za-z_][\w$]*", code))
    return idents, strings


def _doc_stomp_compare(pcode: str, source: str) -> tuple[bool, list[str]]:
    """Compare p-code with VBA source (stricter VBA Seismograph-style rule).

    Returns ``(stomped, missing)``.  Stomped only when the p-code calls or
    defines a procedure, or uses a string literal, that the source lacks; or
    when the source is empty/benign while the p-code has an auto-exec
    procedure plus Shell/CreateObject-style calls.  Variable names, comments
    and whitespace differences never count.
    """
    tok = _doc_pcode_tokens(pcode)
    if not any(tok.values()):
        return False, []
    idents, strings = _doc_source_tokens(source)
    missing = sorted({c for c in tok["calls"] | tok["procs"] if c.lower() not in idents} |
                     {f'"{s}"' for s in tok["strings"] if s not in strings})
    if missing:
        return True, missing
    src_has_exec = any(i in idents for i in _DOC_EXEC_CALLS)
    pc_auto = any(_DOC_AUTOEXEC_RE.match(p) for p in tok["procs"])
    pc_exec = any(c.lower() in _DOC_EXEC_CALLS for c in tok["calls"])
    if pc_auto and pc_exec and not src_has_exec:
        return True, sorted(c for c in tok["calls"] if c.lower() in _DOC_EXEC_CALLS)
    return False, []


# VBA purging (research item 20, weak signal).  Sources: Mandiant "Purgalicious
# VBA" (2020): PerformanceCache removed, MODULEOFFSET 0, __SRP_ streams deleted,
# source kept; NVISO (2020): legitimate generators produce the same layout, so
# this is reported as a low-severity finding only.
def _doc_vba_purge_check(ole: Any) -> list[str]:
    """Evidence of VBA purging in an OLE file holding a VBA project (empty if none)."""
    olevba = _doc_import("oletools.olevba")
    try:
        entries = ["/".join(e) for e in ole.listdir()]
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    for dpath in [e for e in entries if e.lower().endswith("vba/dir")]:
        root = dpath[: -len("dir")]
        names = [e for e in entries if e.lower().startswith(root.lower())]
        vp_path = next((e for e in names if e.lower() == (root + "_vba_project").lower()), None)
        small_cache = False
        if vp_path:
            with contextlib.suppress(Exception):
                small_cache = ole.get_size(vp_path) <= 7
        srp = any(e.rsplit("/", 1)[-1].lower().startswith("__srp_") for e in names)
        offsets: list[int] = []
        if olevba is not None:
            with contextlib.suppress(Exception):
                d = bytes(olevba.decompress_stream(bytearray(ole.openstream(dpath).read())))
                offsets = [struct.unpack_from("<I", d, m.end())[0]
                           for m in re.finditer(rb"\x31\x00\x04\x00\x00\x00", d) if m.end() + 4 <= len(d)]
        if small_cache and not srp and offsets and all(o == 0 for o in offsets):
            out.append(f"{root}: _VBA_PROJECT has no PerformanceCache, MODULEOFFSET=0 for "
                       f"{len(offsets)} module(s), no __SRP_ streams")
    return out


def _doc_pcode_split(text: str) -> dict[str, str]:
    """Split pcodedmp output into {module_stream_name: disassembly}."""
    out: dict[str, list[str]] = {}
    cur: str | None = None
    for line in text.splitlines():
        m = re.match(r"^((?:\S.*?)?VBA/([^/]+?)) - \d+ bytes$", line)
        if m:
            cur = m.group(2)
            out.setdefault(cur, [])
            continue
        if cur is not None and (line.startswith("\t") or line.startswith("Line #")):
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def _doc_pcode_dump(vp: Any) -> dict[str, str]:
    """Run pcodedmp in-process on an olevba VBA_Parser; {module: disassembly}."""
    mod = _doc_import("pcodedmp.pcodedmp")
    if mod is None:
        return {}

    class _Args:
        disasmOnly = True
        verbose = False

    parsers = [vp] if getattr(vp, "ole_file", None) is not None else list(getattr(vp, "ole_subfiles", []) or [])
    buf = io.StringIO()
    with _DOC_IO_LOCK, contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        for p in parsers:
            if getattr(p, "ole_file", None) is None:
                continue
            with contextlib.suppress(Exception):
                mod.processProject(p, _Args, output_file=buf)
    return _doc_pcode_split(buf.getvalue())


_DOC_BINOPS = {"Add": "+", "Sub": "-", "Mul": "*", "Div": "/", "IDiv": "\\", "Mod": "Mod",
               "Concat": "&", "Eq": "=", "Ne": "<>", "Lt": "<", "Gt": ">", "Le": "<=", "Ge": ">=",
               "And": "And", "Or": "Or", "Xor": "Xor", "Pwr": "^", "Like": "Like", "Is": "Is",
               "Eqv": "Eqv", "Imp": "Imp"}


def _doc_pcode_decompile(pcode: str) -> str:
    """Approximate VBA source reconstructed from a pcodedmp disassembly.

    A small stack machine covering literals, loads/stores, calls, member
    access, operators and block statements; unknown opcodes are kept as
    comments so nothing is silently lost.
    """
    lines_out: list[str] = []
    indent = 0
    stack: list[str] = []

    def pop() -> str:
        return stack.pop() if stack else "?"

    def popn(n: int) -> list[str]:
        vals = [pop() for _ in range(n)]
        return list(reversed(vals))

    def emit(s: str) -> None:
        lines_out.append("    " * max(indent, 0) + s)

    for raw in pcode.splitlines():
        if not raw.startswith("\t"):
            continue
        toks = raw.strip().split(None, 1)
        if not toks:
            continue
        op, args = toks[0], (toks[1] if len(toks) > 1 else "")
        call_kw = False
        if args.startswith("(Call) "):
            call_kw, args = True, args[7:]
        argv = args.split()
        nargs = 0
        if argv and re.fullmatch(r"0x[0-9A-Fa-f]{4}", argv[-1]):
            nargs = int(argv[-1], 16)
        name = argv[0] if argv else ""
        if op == "LitStr":
            s = args.split(None, 1)[1] if len(args.split(None, 1)) == 2 else '""'
            if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
                s = '"' + s[1:-1].replace('"', '""') + '"'
            stack.append(s)
        elif op in ("LitDI2", "LitDI4", "LitDI8", "LitHI2", "LitHI4", "LitHI8", "LitOI2", "LitOI4",
                    "LitR4", "LitR8", "LitCy", "LitDate", "LitSmallI2"):
            val = argv[0] if argv else "0"
            if op.startswith("LitHI") and val.lower().startswith("0x"):
                val = "&H" + val[2:].upper()
            elif op.startswith("LitDI") and val.lower().startswith("0x"):
                with contextlib.suppress(ValueError):
                    val = str(int(val, 16))
            stack.append(val)
        elif op == "LitVarSpecial":
            stack.append(args.strip("()") or "Empty")
        elif op == "LitNothing":
            stack.append("Nothing")
        elif op in ("Ld", "LdLHS"):
            stack.append(name)
        elif op == "MemLd":
            stack.append(f"{pop()}.{name}")
        elif op == "MemLdWith":
            stack.append(f".{name}")
        elif op == "ArgsLd":
            a = popn(nargs)
            stack.append(f"{name}({', '.join(a)})")
        elif op in ("ArgsMemLd", "ArgsMemLdWith"):
            obj = pop() if op == "ArgsMemLd" else ""
            a = popn(nargs)
            stack.append(f"{obj}.{name}({', '.join(a)})")
        elif op == "IndexLd":
            a = popn(nargs)
            stack.append(f"{pop()}({', '.join(a)})")
        elif op == "ArgsCall":
            a = popn(nargs)
            emit(f"Call {name}({', '.join(a)})" if call_kw else f"{name} {', '.join(a)}".rstrip())
        elif op in ("ArgsMemCall", "ArgsMemCallWith"):
            obj = pop() if op == "ArgsMemCall" else ""
            a = popn(nargs)
            emit(f"{obj}.{name} {', '.join(a)}".rstrip())
        elif op == "St":
            emit(f"{name} = {pop()}")
        elif op == "MemSt":
            obj = pop()
            emit(f"{obj}.{name} = {pop()}")
        elif op == "ArgsSt":
            a = popn(nargs)
            emit(f"{name}({', '.join(a)}) = {pop()}")
        elif op == "Set":
            emit(f"Set {name} = {pop()}")
        elif op == "MemSet":
            obj = pop()
            emit(f"Set {obj}.{name} = {pop()}")
        elif op in _DOC_BINOPS:
            b, a = pop(), pop()
            stack.append(f"{a} {_DOC_BINOPS[op]} {b}")
        elif op == "Not":
            stack.append(f"Not {pop()}")
        elif op == "UMi":
            stack.append(f"-{pop()}")
        elif op == "Paren":
            stack.append(f"({pop()})")
        elif op == "New":
            stack.append(f"New {name}")
        elif op in ("FuncDefn", "FuncDefnSave"):
            emit(args.strip()[1:-1] if args.strip().startswith("(") else args.strip())
            indent += 1
        elif op in ("EndSub", "EndFunc", "EndProp"):
            indent -= 1
            emit({"EndSub": "End Sub", "EndFunc": "End Function", "EndProp": "End Property"}[op])
        elif op in ("IfBlock", "If"):
            emit(f"If {pop()} Then")
            indent += 1
        elif op in ("ElseIfBlock",):
            indent -= 1
            emit(f"ElseIf {pop()} Then")
            indent += 1
        elif op in ("ElseBlock", "Else"):
            indent -= 1
            emit("Else")
            indent += 1
        elif op in ("EndIfBlock", "EndIf"):
            indent -= 1
            emit("End If")
        elif op in ("For", "ForStep"):
            step = pop() if op == "ForStep" else None
            hi, lo = pop(), pop()
            emit(f"For {pop()} = {lo} To {hi}" + (f" Step {step}" if step else ""))
            indent += 1
        elif op in ("ForEach", "ForEachAs"):
            coll = pop()
            emit(f"For Each {pop()} In {coll}")
            indent += 1
        elif op in ("NextVar", "Next"):
            indent -= 1
            emit("Next")
        elif op in ("DoWhile", "DoUnitil", "Do"):
            emit("Do" + (f" While {pop()}" if op == "DoWhile" else (f" Until {pop()}" if op == "DoUnitil" else "")))
            indent += 1
        elif op in ("Loop", "LoopWhile", "LoopUntil"):
            indent -= 1
            emit("Loop" + (f" While {pop()}" if op == "LoopWhile" else (f" Until {pop()}" if op == "LoopUntil" else "")))
        elif op in ("Dim", "DimImplicit", "BoS", "BoSImplicit", "BoL", "Coerce", "CoerceVar",
                    "Option", "Context", "EndContext"):
            continue
        elif op == "VarDefn":
            emit(f"Dim {args.strip()}")
        elif op in ("QuoteRem", "Rem"):
            txt = args.split(None, 1)[1] if len(args.split(None, 1)) == 2 else ""
            emit(f"' {txt.strip(chr(34))}")
        elif op in ("ExitSub", "ExitFunc", "ExitFor", "ExitDo", "ExitProp"):
            emit({"ExitSub": "Exit Sub", "ExitFunc": "Exit Function", "ExitFor": "Exit For",
                  "ExitDo": "Exit Do", "ExitProp": "Exit Property"}[op])
        elif op in ("Label",):
            emit(f"{name}:")
        elif op in ("GoTo", "GoSub"):
            emit(f"{'GoTo' if op == 'GoTo' else 'GoSub'} {name}")
        elif op == "OnError":
            emit(f"On Error {args.strip('()')}")
        else:
            emit(f"' [p-code] {op} {args}".rstrip())
    while stack:
        emit(f"' [unused expression] {stack.pop(0)}")
    return "\n".join(lines_out) + "\n"


def _doc_vba_line(code: str, needle: str) -> int | None:
    idx = code.find(needle)
    return code.count("\n", 0, idx) + 1 if idx >= 0 else None


def _doc_vba(ctx: AnalysisContext, layer: Layer, data: bytes, filename: str) -> list[Child]:
    """Extract VBA modules (olevba), detect auto-exec/suspicious keywords and stomping."""
    olevba = _doc_import("oletools.olevba")
    if olevba is None:
        layer.notes.append("olevba unavailable: VBA macros not extracted")
        return []
    children: list[Child] = []
    try:
        with _DOC_IO_LOCK, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            vp = olevba.VBA_Parser(filename or "sample", data=data, relaxed=True)
    except Exception as exc:  # noqa: BLE001 - olevba raises for non-VBA containers
        ctx.audit_event("olevba", "open", f"not parsed: {type(exc).__name__}: {exc}")
        return []
    try:
        with _DOC_IO_LOCK, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            has_vba = bool(vp.detect_vba_macros())
            modules: list[tuple[str, str, str]] = []
            if has_vba:
                seen: set[tuple[str, str]] = set()
                for (subfile, stream_path, vba_filename, code) in vp.extract_macros():
                    if subfile == "xlm_macro" or vba_filename == "xlm_macro.txt":
                        continue
                    if isinstance(code, bytes):
                        code = code.decode("latin-1", "replace")
                    code = code or ""
                    key = (str(stream_path), sha256_hex(code.encode("utf-8", "replace")))
                    if key in seen:
                        continue
                    seen.add(key)
                    modules.append((str(stream_path or ""), str(vba_filename or "module"), code))
                    if len(modules) >= LIMITS["max_children_per_layer"] // 2:
                        break
            form_strings = []
            with contextlib.suppress(Exception):
                form_strings = [s for (_, _, s) in vp.extract_form_strings()][:200]
        if not has_vba:
            return []
        pcode = _doc_pcode_dump(vp) if modules else {}
        purge: list[str] = []
        for p in ([vp] if getattr(vp, "ole_file", None) is not None else list(getattr(vp, "ole_subfiles", []) or [])):
            if getattr(p, "ole_file", None) is not None:
                purge += _doc_vba_purge_check(p.ole_file)
    finally:
        with contextlib.suppress(Exception):
            vp.close()
    src = _doc_source(layer)
    any_auto = any_exec = any_event = False
    event_exec: list[str] = []
    all_code = "\n".join(c for _, _, c in modules)
    for stream_path, vba_filename, code in modules:
        module = os.path.splitext(vba_filename)[0] or stream_path.rsplit("/", 1)[-1] or "Module"
        stream_name = stream_path.rsplit("/", 1)[-1] if stream_path else module
        all_trig = sorted({kw for kw, _ in olevba.detect_autoexec(code)})
        events = [t for t in all_trig if _DOC_EVENT_HANDLER_RE.match(t)]
        triggers = [t for t in all_trig if t not in events]
        exec_ev = _doc_vba_exec_evidence(code)
        susp_pairs = olevba.detect_suspicious(code)
        suspicious = sorted({f"{kw}: {desc}" for kw, desc in susp_pairs})[:100]
        mod_pcode = pcode.get(stream_name) or pcode.get(module)
        stomped, missing = (_doc_stomp_compare(mod_pcode, code) if mod_pcode else (False, []))
        idx = len(ctx.document.setdefault("macros", []))
        ctx.document["macros"].append({
            "name": module, "type": "vba", "source_code": code[:2_000_000], "deobfuscated": "",
            "triggers": triggers, "suspicious": suspicious, "stomped": stomped,
            "pcode": mod_pcode[:2_000_000] if mod_pcode else None, "layer_id": None,
            "event_handlers": events, "exec_evidence": exec_ev})
        msrc = f"VBA {module}"
        _doc_add_struct(ctx, stream_path or module, "vba_module", len(code),
                        ("auto-exec: " + ", ".join(triggers)) if triggers else "")
        if triggers:
            any_auto = True
            if exec_ev:
                any_exec = True
        if events:
            any_event = True
            if exec_ev:
                event_exec.append(f"{module}: {', '.join(events[:3])} -> {exec_ev[0]}")
        # IOC patterns from olevba's scanner, with the line number as the source.
        with contextlib.suppress(Exception):
            for (kind, kw, _desc) in olevba.VBA_Scanner(code).scan(False, False):
                if kind != "IOC":
                    continue
                line = _doc_vba_line(code, kw)
                where = f"VBA {module} line {line}" if line else msrc
                if re.match(r"(?i)^(?:https?|ftp)://", kw):
                    ctx.add_ioc("url", kw, where)
                elif re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", kw):
                    ctx.add_ioc("ip", kw, where)
                elif "@" in kw and re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", kw, re.I):
                    ctx.add_ioc("email", kw, where)
                elif re.search(r"(?i)\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|lnk)$", kw):
                    ctx.add_ioc("filename", kw, where)
        if stomped:
            ctx.add_finding("vba_stomping", "VBA stomping: p-code differs from the VBA source",
                            "high", 45, f"Module {module}: p-code identifiers/strings missing from the "
                            f"source: {', '.join(missing[:12])}", ["T1027", "T1137", "T1564.007"],
                            msrc, "evasion")
            layer.notes.append(f"VBA stomping detected in {module}")
        body = code
        technique = "VBA macro extraction"
        engine_id = "olevba"
        if stomped and mod_pcode and not _doc_meaningful_vba(code):
            body = _doc_pcode_decompile(mod_pcode)
            technique = "VBA p-code decompilation (stomped module)"
            engine_id = "pcodedmp"
            ctx.document["macros"][idx]["deobfuscated"] = body[:2_000_000]
        if _doc_meaningful_vba(body):
            children.append(Child(data=body.encode("utf-8", "replace"), technique=technique,
                                  engine=engine_id, lang="vba", kind="script", name=module,
                                  source=msrc if engine_id == "olevba" else f"{msrc} (p-code)",
                                  meta={"doc_macro_ref": idx,
                                        "container_nesting": _doc_nesting(ctx, layer)}))
        if stomped and mod_pcode and _doc_meaningful_vba(code):
            # Source present but different: also analyse what the p-code really does.
            pseudo = _doc_pcode_decompile(mod_pcode)
            ctx.document["macros"][idx]["deobfuscated"] = pseudo[:2_000_000]
            children.append(Child(data=pseudo.encode("utf-8", "replace"),
                                  technique="VBA p-code decompilation (stomped module)",
                                  engine="pcodedmp", lang="vba", kind="script",
                                  name=f"{module} (p-code)", source=f"{msrc} (p-code)",
                                  meta={"doc_macro_ref": idx,
                                        "container_nesting": _doc_nesting(ctx, layer)}))
    if purge and modules and any(_doc_meaningful_vba(c) for _, _, c in modules):
        ctx.add_finding("vba_purged", "VBA purging: compiled p-code removed, source kept (weak signal)",
                        "low", 5, "; ".join(purge)[:500] + ". Legitimate generators can produce the same "
                        "layout, so this alone is not malicious.", ["T1027", "T1564.007"], src, "evasion")
        layer.notes.append("VBA purging layout: " + "; ".join(purge)[:300])
    if form_strings:
        _doc_add_url_iocs(ctx, "\n".join(form_strings), f"VBA UserForm strings in {src}")
    ctx.add_finding("vba_macros", "Document contains VBA macros", "medium", 15,
                    f"{len(modules)} module(s): " + ", ".join(m[1] for m in modules[:10]),
                    ["T1137", "T1059.005"], src, "document")
    if any_auto:
        trig = sorted({t for m in ctx.document["macros"] if m["type"] == "vba" for t in m["triggers"]})
        ctx.add_finding("vba_autoexec", "Auto-executing VBA macro", "high", 25,
                        "Triggers: " + ", ".join(trig[:10]), ["T1204.002", "T1137", "T1059.005"],
                        src, "delivery")
    if any_auto and any_exec:
        ev = sorted({e for m in ctx.document["macros"] if m["type"] == "vba" and m.get("triggers")
                     for e in m.get("exec_evidence", [])})
        ctx.add_finding("vba_autoexec_exec", "Auto-exec macro that runs commands or downloads files",
                        "high", 40, "Auto-exec trigger in a module that uses " + "; ".join(ev[:4]),
                        ["T1204.002", "T1059.005", "T1105"], src, "behaviour")
    if any_event:
        evs = sorted({t for m in ctx.document["macros"] if m["type"] == "vba" for t in m.get("event_handlers", [])})
        ctx.add_finding("vba_event_handler", "VBA event handlers (run on user / workbook events, not on open)",
                        "info", 0, ", ".join(evs[:10]), [], src, "document")
    if event_exec:
        ctx.add_finding("vba_event_exec", "Event-handler macro that runs commands or downloads files", "high",
                        30, "; ".join(event_exec[:4]), ["T1204.002", "T1059.005"], src, "behaviour")
    xlm_build = _doc_vba_xlm_build(all_code)
    if xlm_build:
        ctx.document.setdefault("metadata", {})["vba_builds_xlm"] = True
        ctx.add_finding("vba_builds_xlm", "VBA creates a hidden Excel 4.0 macro sheet and writes / runs XLM formulas"
                        if "hides the sheet" in xlm_build else "VBA creates and runs Excel 4.0 (XLM) macros",
                        "high", 40, "The macro " + ", ".join(xlm_build) + ".",
                        ["T1137", "T1059", "T1564", "T1027"], src, "evasion")
    if re.search(r"(?i)\b(Chr[WB]?\s*\(|StrReverse|Xor|FromBase64|Replace\s*\()", all_code) and \
            len(re.findall(r"(?i)\bChr[WB]?\s*\(", all_code)) > 10:
        ctx.add_finding("vba_obfuscated", "Obfuscated VBA (Chr()/StrReverse/Replace chains)", "medium", 15,
                        "", ["T1027"], src, "obfuscation")
    return children


# --- XLM (Excel 4.0) -----------------------------------------------------------------

def _doc_biff_sheets(stream: bytes) -> tuple[list[dict], list[dict]]:
    """Parse BIFF8 BOUNDSHEET + built-in NAME records: (sheets, names)."""
    sheets: list[dict] = []
    names: list[dict] = []
    pos, n = 0, len(stream)
    count = 0
    states = {0: "visible", 1: "hidden", 2: "veryHidden"}
    types = {0: "worksheet", 1: "macrosheet", 2: "chart", 6: "vbmodule"}
    while pos + 4 <= n and count < 200000:
        count += 1
        rtype, rlen = struct.unpack_from("<HH", stream, pos)
        body = stream[pos + 4: pos + 4 + rlen]
        pos += 4 + rlen
        if rtype == 0x0085 and len(body) >= 8:
            st = body[4] & 0x03
            dt = body[5]
            cch = body[6]
            high = body[7] & 1
            raw = body[8: 8 + cch * (2 if high else 1)]
            name = raw.decode("utf-16-le" if high else "latin-1", "replace")
            sheets.append({"sheet": name, "state": states.get(st, str(st)),
                           "type": types.get(dt, f"type{dt}")})
        elif rtype == 0x0018 and len(body) >= 15:
            grbit = struct.unpack_from("<H", body, 0)[0]
            cch = body[3]
            high = body[14] & 1
            raw = body[15: 15 + cch * (2 if high else 1)]
            builtin = bool(grbit & 0x20)
            hidden = bool(grbit & 0x01)
            if builtin and raw:
                code = raw[0]
                label = {1: "Auto_Open", 2: "Auto_Close", 3: "Extract", 4: "Database", 5: "Criteria",
                         6: "Print_Area", 7: "Print_Titles", 8: "Recorder", 9: "Data_Form",
                         10: "Auto_Activate", 11: "Auto_Deactivate", 12: "Sheet_Title",
                         13: "_FilterDatabase"}.get(code, f"builtin{code}")
            else:
                label = raw.decode("utf-16-le" if high else "latin-1", "replace")
            names.append({"name": label, "builtin": builtin, "hidden": hidden})
        elif rtype == 0x000A and sheets:
            break
    return sheets, names


_DOC_XLM_PATCHED = False


def _doc_xlm_patch(deob: Any) -> None:
    """Add string functions XLMMacroDeobfuscator lacks (FIND, LEFT, RIGHT, REPLACE,
    SUBSTITUTE, WAIT ...) and fix SEARCH to Excel's 1-based result.  In-process only."""
    global _DOC_XLM_PATCHED
    if _DOC_XLM_PATCHED or not hasattr(deob, "XLMInterpreter"):
        return
    interp, ER, ES = deob.XLMInterpreter, deob.EvalResult, deob.EvalStatus

    def _num(v: str) -> int:
        return int(float(v))

    def _search(fnd: str, within: str, start: str = "1", case: bool = False) -> int | None:
        hay, needle = (within, fnd) if case else (within.lower(), fnd.lower())
        pos = hay.find(needle, max(0, _num(start) - 1))
        return pos + 1 if pos >= 0 else None

    def _subst(s0: str, old: str, new: str, inst: str = "") -> str:
        if not inst:
            return s0.replace(old, new)
        n, pos = _num(inst), -1
        for _ in range(n):
            pos = s0.find(old, pos + 1)
            if pos < 0:
                return s0
        return s0[:pos] + new + s0[pos + len(old):]

    ops = {
        "SEARCH": lambda f, w, st="1": _search(f, w, st, False),
        "FIND": lambda f, w, st="1": _search(f, w, st, True),
        "LEFT": lambda s0, n="1": s0[: max(0, _num(n))],
        "RIGHT": lambda s0, n="1": s0[len(s0) - _num(n):] if _num(n) > 0 else "",
        "REPLACE": lambda s0, st, n, new: s0[: _num(st) - 1] + new + s0[_num(st) - 1 + _num(n):],
        "SUBSTITUTE": _subst,
        "UPPER": lambda s0: s0.upper(), "LOWER": lambda s0: s0.lower(), "TRIM": lambda s0: " ".join(s0.split()),
        "WAIT": lambda *a: True,
    }

    def make(name: str, op: Callable) -> Callable:
        def handler(self: Any, arguments: Any, current_cell: Any, interactive: Any, parse_tree_root: Any) -> Any:
            vals = []
            for a in arguments or []:
                r = self.evaluate_parse_tree(current_cell, a, interactive)
                if r.status != ES.FullEvaluation:
                    return ER(None, ES.PartialEvaluation, 0, interp.convert_ptree_to_str(parse_tree_root))
                v = r.value
                if isinstance(v, bool):
                    v = str(v).upper()
                elif isinstance(v, (int, float)):
                    v = str(v)
                elif isinstance(v, str):
                    v = ER.unwrap_str_literal(v)
                else:
                    v = r.get_text(unwrap=True)
                vals.append(v)
            try:
                rv = op(*vals)
            except (ValueError, TypeError, IndexError):
                return ER(None, ES.PartialEvaluation, 0, interp.convert_ptree_to_str(parse_tree_root))
            if rv is None:
                return ER(None, ES.FullEvaluation, None, "#VALUE!")
            if isinstance(rv, bool):
                return ER(None, ES.FullEvaluation, rv, str(rv).upper())
            return ER(None, ES.FullEvaluation, rv, str(rv))
        return handler

    orig_init = interp.__init__

    def workspace(self: Any, arguments: Any, current_cell: Any, interactive: Any, parse_tree_root: Any) -> Any:
        # The stock handler keeps the text "GET.WORKSPACE(n)", so '&' concatenates the
        # formula instead of the (default) environment value.
        r = interp.get_workspace_handler(self, arguments, current_cell, interactive, parse_tree_root)
        if r.status == ES.FullEvaluation and r.value is not None:
            r.text = str(r.value)
        return r

    def init(self: Any, *a: Any, **kw: Any) -> None:
        orig_init(self, *a, **kw)
        for nm, op in ops.items():
            self._handlers[nm] = make(nm, op).__get__(self)
        self._handlers["GET.WORKSPACE"] = workspace.__get__(self)

    interp.__init__ = init
    _DOC_XLM_PATCHED = True


def _doc_xlm_emulate(ctx: AnalysisContext, data: bytes, ext: str) -> tuple[list[str], list[str], str]:
    """Run XLMMacroDeobfuscator in-process: (raw formulas, emulated formulas, error)."""
    deob = _doc_import("XLMMacroDeobfuscator.deobfuscator")
    if deob is None:
        return [], [], "XLMMacroDeobfuscator unavailable"
    with contextlib.suppress(Exception):
        _doc_xlm_patch(deob)
    path = ctx.workdir / f"xlm_{sha256_hex(data)[:16]}.{ext}"
    try:
        path.write_bytes(data)
    except OSError as exc:
        return [], [], f"cannot stage file: {exc}"
    result: dict[str, Any] = {"raw": [], "emu": [], "err": ""}

    def _run() -> None:
        try:
            deob.SILENT = True
            result["raw"] = deob.process_file(
                file=str(path), noninteractive=True, noindent=True, return_deobfuscated=True,
                extract_only=True, silent=True, timeout=20, with_ms_excel=False,
                start_with_shell=False) or []
            result["emu"] = deob.process_file(
                file=str(path), noninteractive=True, noindent=True, return_deobfuscated=True,
                silent=True, timeout=LIMITS["emulator_timeout_s"] * 3, with_ms_excel=False,
                start_with_shell=False, start_point="",
                output_formula_format="CELL:[[CELL-ADDR]], [[STATUS]], [[INT-FORMULA]]") or []
        except BaseException as exc:  # noqa: BLE001 - emulator errors must not kill the job
            result["err"] = f"{type(exc).__name__}: {exc}"[:500]

    with _DOC_IO_LOCK, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        th = threading.Thread(target=_run, name="npa-xlm", daemon=True)
        th.start()
        th.join(LIMITS["emulator_timeout_s"] * 5)
        if th.is_alive():
            result["err"] = "XLM emulation timed out"
    with contextlib.suppress(OSError):
        path.unlink()
    raw = [str(x) for x in result["raw"] if isinstance(x, (str, bytes))][:20000]
    emu = [str(x) for x in result["emu"] if isinstance(x, (str, bytes))][:20000]
    return raw, emu, result["err"]


# XLM anti-analysis tagging (research item 24).  Source: Ruaro et al.,
# "SYMBEXCEL", IEEE S&P 2022: environment reads (GET.WORKSPACE, GET.WINDOW,
# GET.DOCUMENT ...) that key the CHAR/MID/FORMULA decode loops are the main
# reason concrete XLM emulation fails, so such layers are tagged for a retry
# and unresolved cells are reported instead of a false "clean".
_DOC_XLM_PROBE_RE = re.compile(r"(?i)\bGET\.(WORKSPACE|WINDOW|DOCUMENT|CELL|WORKBOOK)\s*\(")
_DOC_XLM_DECODE_RE = re.compile(r"(?i)\b(CHAR|MID|CODE|FORMULA(?:\.FILL|\.ARRAY)?|SET\.VALUE|SET\.NAME)\s*\(")


def _doc_xlm_antianalysis(raw: list[str], emu: list[str]) -> dict:
    """{'environment_keyed', 'probes', 'unresolved'} for XLMMacroDeobfuscator output."""
    first_probe = first_decode = None
    probes: list[str] = []
    for i, line in enumerate(raw):
        m = _DOC_XLM_PROBE_RE.search(line)
        if m:
            probes.append(f"GET.{m.group(1).upper()}")
            if first_probe is None:
                first_probe = i
        if first_decode is None and _DOC_XLM_DECODE_RE.search(line):
            first_decode = i
    keyed = first_probe is not None and (first_decode is None or first_probe <= first_decode) and \
        bool(_DOC_XLM_DECODE_RE.search("\n".join(raw)))
    unresolved = 0
    for line in emu:
        parts = [x.strip() for x in line.split(",", 2)]
        if line.startswith("CELL:") and len(parts) >= 2 and parts[1] and parts[1] != "FullEvaluation":
            unresolved += 1
    cells = sum(1 for x in raw if x.startswith("CELL:"))
    if cells and not emu:
        unresolved = cells
    return {"environment_keyed": keyed, "probes": sorted(set(probes)), "unresolved": unresolved}


def _doc_xlm(ctx: AnalysisContext, layer: Layer, data: bytes, ext: str, sheets: list[dict],
             names: list[dict], location: str) -> list[Child]:
    """XLM macro sheets: findings, emulation and a Child(lang='xlm')."""
    macro_sheets = [s for s in sheets if s.get("type") in ("macrosheet", "intlmacrosheet")]
    autos = [n for n in names if re.match(r"(?i)^(_xlnm\.)?auto_(open|close|activate|deactivate)", n.get("name", ""))]
    for s in sheets:
        if s.get("state") in ("hidden", "veryHidden"):
            _doc_add_lure(ctx, "hidden_sheet", f"{s['type']} '{s['sheet']}' is {s['state']}", location)
    if not macro_sheets and not autos:
        return []
    src = _doc_source(layer)
    xl = ctx.document.setdefault("xlm", [])
    for s in macro_sheets:
        xl.append({"sheet": s["sheet"], "state": s["state"], "type": s["type"],
                   "auto_open": [a["name"] for a in autos]})
        _doc_add_struct(ctx, f"{location}:{s['sheet']}", "xlm_macrosheet", 0, s["state"])
    ctx.add_finding("xlm_macros", "Excel 4.0 (XLM) macro sheet", "high", 30,
                    ", ".join(f"{s['sheet']} ({s['state']})" for s in macro_sheets[:10]),
                    ["T1137", "T1059", "T1204.002"], src, "document")
    if any(s["state"] in ("hidden", "veryHidden") for s in macro_sheets):
        ctx.add_finding("xlm_hidden_sheet", "Hidden / very hidden XLM macro sheet", "high", 25,
                        "", ["T1564", "T1027"], src, "evasion")
    if autos:
        ctx.add_finding("xlm_auto_open", "XLM Auto_Open defined name (runs on open)", "high", 30,
                        ", ".join(f"{a['name']}{' -> ' + a['ref'] if a.get('ref') else ''}" for a in autos[:5]),
                        ["T1204.002", "T1137"], src, "delivery")
    raw, emu, err = _doc_xlm_emulate(ctx, data, ext)
    if err:
        layer.notes.append(f"XLM emulation: {err}")
        ctx.audit_event("XLMMacroDeobfuscator", "emulate", err)
    else:
        ctx.audit_event("XLMMacroDeobfuscator", "emulate", f"{len(raw)} formulas, {len(emu)} steps")
    anti = _doc_xlm_antianalysis(raw, emu)
    for entry in xl[-len(macro_sheets):] if macro_sheets else []:
        entry.update({"environment_keyed": anti["environment_keyed"], "unresolved": anti["unresolved"]})
    if anti["environment_keyed"]:
        ctx.add_finding("xlm_environment_keyed", "Environment-keyed XLM decoding (anti-analysis probes)",
                        "medium", 20, "Probes " + ", ".join(anti["probes"]) + " run before the CHAR/MID/"
                        "FORMULA decode loop; emulation may need other environment values.",
                        ["T1497.001", "T1027"], src, "evasion")
        layer.notes.append("XLM decoding is environment-keyed (" + ", ".join(anti["probes"]) + ")")
    if anti["unresolved"]:
        layer.notes.append(f"XLM emulation left {anti['unresolved']} cell(s) unresolved - not a clean result")
    head = ["' XLM macro sheets: " + ", ".join(f"{s['sheet']} [{s['state']}]" for s in macro_sheets),
            "' Auto_Open: " + (", ".join(f"{a['name']}{' -> ' + a['ref'] if a.get('ref') else ''}"
                                         for a in autos) or "none")]
    text = "\n".join(head + ["", "' ---- raw formulas ----"] + raw +
                     ["", "' ---- emulated (deobfuscated) formulas ----"] + emu) + "\n"
    joined = "\n".join(raw + emu)
    if re.search(r"(?i)\b(EXEC|CALL|REGISTER|URLDownloadToFile\w*|ShellExecute\w*|RUN|FOPEN|FWRITE\w*)\s*\(", joined):
        ctx.add_finding("xlm_exec", "XLM macro executes commands / calls Win32 APIs", "high", 35,
                        "EXEC/CALL/REGISTER/FWRITE formulas", ["T1059", "T1106", "T1204.002"],
                        "XLM macro sheet", "behaviour")
    _doc_xlm_behaviour(ctx, "\n".join(xlm_delocalize(x)[0] for x in (raw + emu)[:20000]), "XLM macro sheet")
    idx = len(ctx.document.setdefault("macros", []))
    ctx.document["macros"].append({
        "name": "XLM macros", "type": "xlm", "source_code": "\n".join(raw)[:2_000_000],
        "deobfuscated": "\n".join(emu)[:2_000_000],
        "triggers": [a["name"] for a in autos],
        "suspicious": sorted({m.group(1).upper() for m in re.finditer(
            r"(?i)\b(EXEC|CALL|REGISTER|URLDownloadToFile\w*|ShellExecute\w*|FOPEN|FWRITE\w*|CHAR|FORMULA\.FILL|SET\.NAME)\s*\(", joined)}),
        "stomped": False, "pcode": None, "layer_id": None})
    if not raw and not emu:
        return []
    return [Child(data=text.encode("utf-8", "replace"), technique="XLM (Excel 4.0) macro emulation",
                  engine="XLMMacroDeobfuscator", kind="script", lang="xlm", name="XLM macros",
                  source="XLM macro sheet " + ", ".join(s["sheet"] for s in macro_sheets[:3]),
                  note=(f"{anti['unresolved']} unresolved cell(s)" if anti["unresolved"] else ""),
                  meta={"doc_macro_ref": idx, "container_nesting": _doc_nesting(ctx, layer),
                        "xlm_environment_keyed": anti["environment_keyed"],
                        "xlm_unresolved": anti["unresolved"], "xlm_probes": anti["probes"]})]


# --- Equation Editor / OLE embedded objects --------------------------------------------------

def _doc_equation_check(stream: bytes) -> list[str]:
    """Inspect an 'Equation Native' stream for CVE-2017-11882 / CVE-2018-0802 patterns."""
    notes: list[str] = []
    if len(stream) < 0x1C + 5:
        return notes
    cb_hdr = struct.unpack_from("<H", stream, 0)[0]
    start = cb_hdr if 0x10 <= cb_hdr <= 0x40 else 0x1C
    mtef = stream[start:]
    if len(mtef) < 5:
        return notes
    if mtef[0] not in (2, 3, 4, 5):
        notes.append(f"unusual MTEF version {mtef[0]}")
    # Look for MTEF FONT records (tag 0x08) whose font name is too long for the
    # fixed buffers in EQNEDT32 (32 / 64 bytes) - the classic overflow vectors.
    for m in re.finditer(rb"\x08[\x00-\xff][\x00-\xff]([^\x00]{33,})", mtef[:65536]):
        ln = len(m.group(1))
        cve = "CVE-2017-11882" if ln <= 64 else "CVE-2017-11882 / CVE-2018-0802"
        notes.append(f"MTEF FONT name of {ln} bytes overflows the font-name buffer ({cve} pattern)")
        break
    if re.search(rb"\x08\x01|\x08\x5a\x5a", mtef[:16]) or re.search(rb"(?i)cmd(\.exe)? /c|mshta|powershell|WinExec", stream):
        notes.append("command string / shellcode marker inside Equation Native")
    return notes


def _doc_flag_equation(ctx: AnalysisContext, source: str, notes: list[str]) -> None:
    ctx.add_finding("doc_equation_editor", "Equation Editor OLE object (EQNEDT32 exploit vector)",
                    "high", 35, "CLSID 0002CE02-0000-0000-C000-000000000046 (Microsoft Equation 3.0)",
                    ["T1203", "T1566.001"], source, "delivery")
    if any("CVE" in n for n in notes):
        ctx.add_finding("doc_equation_exploit", "Equation Editor exploit pattern (CVE-2017-11882 / "
                        "CVE-2018-0802)", "critical", 60, "; ".join(notes)[:500],
                        ["T1203"], source, "behaviour")


def _doc_ole_objects(ctx: AnalysisContext, layer: Layer, ole: Any, where: str,
                     max_children: int = 100) -> list[Child]:
    """Package / Ole10Native / Equation / CONTENTS / Package streams of an OLE file."""
    children: list[Child] = []
    oleobj = _doc_import("oletools.oleobj")
    try:
        entries = ole.listdir(streams=True, storages=True)
    except Exception:  # noqa: BLE001
        return children
    with contextlib.suppress(Exception):
        root_clsid = (ole.root.clsid or "").upper()
        if root_clsid in _DOC_EQUATION_CLSIDS:
            _doc_flag_equation(ctx, where, [])
    for entry in entries:
        if len(children) >= max_children:
            break
        path = "/".join(entry)
        leaf = entry[-1]
        try:
            is_stream = ole.get_type(entry) == 2
        except Exception:  # noqa: BLE001
            continue
        if not is_stream:
            with contextlib.suppress(Exception):
                c = (ole.getclsid(entry) or "").upper()
                if c in _DOC_EQUATION_CLSIDS:
                    _doc_flag_equation(ctx, f"{where} {path}", [])
            continue
        lname = leaf.lower()
        try:
            size = ole.get_size(entry)
        except Exception:  # noqa: BLE001
            size = 0
        if size > _DOC_MAX_PART_BYTES:
            continue
        if lname == "\x01ole10native":
            try:
                raw = ole.openstream(entry).read()
            except Exception:  # noqa: BLE001
                continue
            fname, payload, note = "", raw, "OLE 1.0 native data"
            if oleobj is not None:
                with contextlib.suppress(Exception):
                    nat = oleobj.OleNativeStream(bindata=raw)
                    if nat.data:
                        payload = bytes(nat.data)
                        fname = nat.filename or ""
                        note = f"OLE Package: {fname} (source path {nat.src_path or '-'}, temp {nat.temp_path or '-'})"
            _doc_add_struct(ctx, f"{where}:{path}", "ole_package", len(payload), note)
            ctx.add_finding("doc_ole_package", "Embedded OLE Package object", "medium", 20, note,
                            ["T1204.002", "T1027.009"], f"{where} {path}", "delivery")
            children.append(_doc_emit_embedded(ctx, layer, payload, fname or f"{path}.bin",
                                               f"OLE package {fname or path} in {where}",
                                               technique="OLE Package extraction", engine="oleobj",
                                               note=note))
        elif lname == "equation native":
            raw = b""
            with contextlib.suppress(Exception):
                raw = ole.openstream(entry).read()
            notes = _doc_equation_check(raw)
            _doc_add_struct(ctx, f"{where}:{path}", "equation_native", len(raw), "; ".join(notes))
            _doc_flag_equation(ctx, f"{where} {path}", notes)
        elif lname in ("package", "contents") and size > 0:
            raw = b""
            with contextlib.suppress(Exception):
                raw = ole.openstream(entry).read()
            if raw[:4] in (b"PK\x03\x04", b"%PDF") or raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                children.append(_doc_emit_embedded(ctx, layer, raw, f"{leaf}_{sha256_hex(raw)[:8]}",
                                                   f"embedded {leaf} stream in {where}"))
    return children


def _doc_ole_blob(ctx: AnalysisContext, layer: Layer, blob: bytes, name: str, where: str) -> list[Child]:
    """An embedded OLE blob (e.g. word/embeddings/oleObject1.bin)."""
    olefile_mod = _doc_import("olefile")
    if olefile_mod is None or not blob.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return [_doc_emit_embedded(ctx, layer, blob, name, where)]
    try:
        ole = olefile_mod.OleFileIO(blob)
    except Exception:  # noqa: BLE001
        return [_doc_emit_embedded(ctx, layer, blob, name, where)]
    try:
        kids = _doc_ole_objects(ctx, layer, ole, where)
        streams = {"/".join(e).lower() for e in ole.listdir()}
        clsid = ""
        with contextlib.suppress(Exception):
            clsid = (ole.root.clsid or "").upper()
        is_doc = bool(streams & {"worddocument", "workbook", "book", "powerpoint document"}) or \
            any(s.endswith("vba/dir") for s in streams)
        if not kids and (is_doc or clsid not in _DOC_EQUATION_CLSIDS):
            # A whole embedded document / unknown object: analyse it recursively.
            if clsid not in _DOC_EQUATION_CLSIDS:
                kids.append(_doc_emit_embedded(ctx, layer, blob, name, where, type_="ole"))
        return kids
    finally:
        with contextlib.suppress(Exception):
            ole.close()


def _doc_activex(ctx: AnalysisContext, xml: bytes, name: str) -> None:
    root = _doc_xml(xml)
    clsid = ""
    if root is not None:
        clsid = (_doc_attr(root, "classid") or "").strip("{}").upper()
    known = ""
    with contextlib.suppress(Exception):
        cl = _doc_import("oletools.common.clsid")
        known = cl.KNOWN_CLSIDS.get(clsid, "") if cl else ""
    _doc_add_struct(ctx, name, "activex", len(xml), f"CLSID {clsid} {known}".strip())
    ctx.add_finding("doc_activex", "ActiveX control embedded in the document", "medium", 15,
                    f"{name}: CLSID {{{clsid}}} {known}".strip(), ["T1204.002", "T1559.001"], name, "document")


# --- OOXML package -----------------------------------------------------------------------

class _DocPkg:
    """Parts of an OOXML or Flat-OPC package (name -> bytes), size-limited."""

    def __init__(self) -> None:
        self.parts: dict[str, bytes] = {}
        self.sizes: dict[str, int] = {}
        self.ctypes: dict[str, str] = {}
        self.notes: list[str] = []

    def get(self, name: str) -> bytes | None:
        name = name.lstrip("/")
        if name in self.parts:
            return self.parts[name]
        low = name.lower()
        for k, v in self.parts.items():
            if k.lower() == low:
                return v
        return None

    def names(self, prefix: str = "", suffix: str = "") -> list[str]:
        return [n for n in self.parts if n.lower().startswith(prefix.lower()) and n.lower().endswith(suffix.lower())]

    @classmethod
    def from_zip(cls, data: bytes) -> "_DocPkg":
        pkg = cls()
        total = 0
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > LIMITS["max_archive_members"]:
                pkg.notes.append(f"package has {len(infos)} parts; only {LIMITS['max_archive_members']} read")
            for info in infos[: LIMITS["max_archive_members"]]:
                if info.is_dir():
                    continue
                nm = info.filename.replace("\\", "/").lstrip("/")
                pkg.sizes[nm] = info.file_size
                if info.file_size > _DOC_MAX_PART_BYTES:
                    pkg.notes.append(f"part {nm} skipped ({info.file_size} bytes > limit)")
                    continue
                if info.compress_size and info.file_size / max(1, info.compress_size) > 500 and \
                        info.file_size > 8 * 1024 * 1024:
                    pkg.notes.append(f"part {nm} skipped (compression ratio bomb guard)")
                    continue
                total += info.file_size
                if total > LIMITS["max_decompressed_bytes"]:
                    pkg.notes.append("package decompression budget exhausted")
                    break
                try:
                    with zf.open(info) as fh:
                        blob = fh.read(_DOC_MAX_PART_BYTES + 1)
                except Exception as exc:  # noqa: BLE001 - corrupt/encrypted member
                    pkg.notes.append(f"part {nm} unreadable: {type(exc).__name__}")
                    continue
                pkg.parts[nm] = blob[:_DOC_MAX_PART_BYTES]
        pkg._load_ctypes()
        return pkg

    @classmethod
    def from_flatopc(cls, data: bytes) -> "_DocPkg":
        pkg = cls()
        root = _doc_xml(data)
        if root is None:
            return pkg
        for part in root.iter():
            if _doc_ln(part.tag) != "part":
                continue
            nm = (_doc_attr(part, "name") or "").lstrip("/")
            if not nm:
                continue
            ct = _doc_attr(part, "contentType") or ""
            blob = b""
            for sub in part:
                ln = _doc_ln(sub.tag)
                if ln == "xmlData" and len(sub):
                    blob = _doc_ET.tostring(sub[0], encoding="utf-8")
                elif ln == "binaryData" and sub.text:
                    with contextlib.suppress(binascii.Error, ValueError):
                        blob = base64.b64decode(re.sub(r"\s+", "", sub.text))
            pkg.parts[nm] = blob[:_DOC_MAX_PART_BYTES]
            pkg.sizes[nm] = len(blob)
            if ct:
                pkg.ctypes[nm] = ct
            if len(pkg.parts) >= LIMITS["max_archive_members"]:
                break
        return pkg

    def _load_ctypes(self) -> None:
        root = _doc_xml(self.get("[Content_Types].xml"))
        if root is None:
            return
        defaults: dict[str, str] = {}
        for el in root:
            ln = _doc_ln(el.tag)
            if ln == "Override":
                self.ctypes[(_doc_attr(el, "PartName") or "").lstrip("/")] = _doc_attr(el, "ContentType") or ""
            elif ln == "Default":
                defaults[(_doc_attr(el, "Extension") or "").lower()] = _doc_attr(el, "ContentType") or ""
        for nm in self.parts:
            if nm not in self.ctypes:
                ext = nm.rsplit(".", 1)[-1].lower() if "." in nm else ""
                if ext in defaults:
                    self.ctypes[nm] = defaults[ext]


_DOC_MAIN_TYPES = {
    "wordprocessingml.document.main": "docx", "ms-word.document.macroenabled.main": "docm",
    "wordprocessingml.template.main": "dotx", "ms-word.template.macroenabledtemplate.main": "dotm",
    "spreadsheetml.sheet.main": "xlsx", "ms-excel.sheet.macroenabled.main": "xlsm",
    "ms-excel.sheet.binary.macroenabled.main": "xlsb", "ms-excel.addin.macroenabled.main": "xlam",
    "spreadsheetml.template.main": "xltx", "ms-excel.template.macroenabled.main": "xltm",
    "presentationml.presentation.main": "pptx", "ms-powerpoint.presentation.macroenabled.main": "pptm",
    "presentationml.slideshow.main": "ppsx", "ms-powerpoint.slideshow.macroenabled.main": "ppsm",
    "ms-powerpoint.addin.macroenabled.main": "ppam",
    "presentationml.template.main": "potx", "ms-powerpoint.template.macroenabled.main": "potm",
}


def _doc_ooxml_subtype(pkg: _DocPkg) -> str:
    """docx/docm/xlsx/xlsm/xlsb/pptx/... from content types, falling back to part names."""
    for ct in pkg.ctypes.values():
        low = ct.lower()
        for key, sub in _DOC_MAIN_TYPES.items():
            if key in low:
                return sub
    names = {n.lower() for n in pkg.parts}
    macro = any(n.endswith("vbaproject.bin") for n in names)
    if "word/document.xml" in names:
        return "docm" if macro else "docx"
    if "xl/workbook.bin" in names:
        return "xlsb"
    if "xl/workbook.xml" in names:
        return "xlsm" if macro or any(n.startswith("xl/macrosheets/") for n in names) else "xlsx"
    if "ppt/presentation.xml" in names:
        return "pptm" if macro else "pptx"
    if "visio/document.xml" in names:
        return "vsdx"
    return "ooxml"


def _doc_rels(pkg: _DocPkg) -> list[dict]:
    """All relationships: {source, rels, id, type, target, external, resolved}."""
    out: list[dict] = []
    for rp in pkg.names(suffix=".rels"):
        root = _doc_xml(pkg.get(rp))
        if root is None:
            continue
        folder, _, fname = rp.rpartition("_rels/")
        source = folder + fname[:-5] if fname.endswith(".rels") else folder
        base = folder.rstrip("/")
        for el in root.iter():
            if _doc_ln(el.tag) != "Relationship":
                continue
            target = (_doc_attr(el, "Target") or "").strip()
            external = (_doc_attr(el, "TargetMode") or "").lower() == "external"
            resolved = target
            if not external:
                if target.startswith("/"):
                    resolved = target.lstrip("/")
                else:
                    parts = (base.split("/") if base else []) + target.split("/")
                    stack: list[str] = []
                    for p in parts:
                        if p == "..":
                            if stack:
                                stack.pop()
                        elif p and p != ".":
                            stack.append(p)
                    resolved = "/".join(stack)
            out.append({"source": source, "rels": rp, "id": _doc_attr(el, "Id") or "",
                        "type": (_doc_attr(el, "Type") or "").rsplit("/", 1)[-1],
                        "type_full": _doc_attr(el, "Type") or "", "target": target,
                        "external": external, "resolved": resolved})
            if len(out) > 20000:
                return out
    return out


def _doc_metadata_ooxml(ctx: AnalysisContext, pkg: _DocPkg) -> None:
    md = ctx.document.setdefault("metadata", {})
    mapping = {"creator": "author", "lastModifiedBy": "last_modified_by", "created": "created",
               "modified": "modified", "title": "title", "subject": "subject", "keywords": "keywords",
               "description": "description", "revision": "revision", "lastPrinted": "last_printed",
               "language": "language", "category": "category", "contentStatus": "content_status"}
    root = _doc_xml(pkg.get("docProps/core.xml"))
    if root is not None:
        for el in root.iter():
            k = mapping.get(_doc_ln(el.tag))
            if k and el.text and el.text.strip():
                md.setdefault(k, el.text.strip()[:500])
    app_map = {"Template": "template", "Company": "company", "Application": "application",
               "AppVersion": "app_version", "TotalTime": "total_edit_minutes", "Pages": "pages",
               "Words": "words", "Manager": "manager", "Characters": "characters"}
    root = _doc_xml(pkg.get("docProps/app.xml"))
    if root is not None:
        for el in root.iter():
            k = app_map.get(_doc_ln(el.tag))
            if k and el.text and el.text.strip():
                md.setdefault(k, el.text.strip()[:500])
    if "language" not in md:
        for nm in ("word/styles.xml", "word/settings.xml"):
            root = _doc_xml(pkg.get(nm))
            if root is None:
                continue
            for el in root.iter():
                if _doc_ln(el.tag) in ("lang", "themeFontLang") and _doc_attr(el, "val"):
                    md["language"] = _doc_attr(el, "val")
                    break
            if "language" in md:
                break
    tmpl = md.get("template", "")
    if re.match(r"(?i)^(https?://|\\\\)", tmpl):
        _doc_add_target_ioc(ctx, tmpl, "template name in docProps/app.xml")


def _doc_fields(root: Any) -> list[dict]:
    """Field codes of a WordprocessingML part: [{instr, result}] (complex + simple fields)."""
    fields: list[dict] = []
    stack: list[dict] = []
    for el in root.iter():
        ln = _doc_ln(el.tag)
        if ln == "fldChar":
            t = (_doc_attr(el, "fldCharType") or "").lower()
            if t == "begin":
                stack.append({"instr": [], "result": [], "phase": "instr"})
            elif t == "separate" and stack:
                stack[-1]["phase"] = "result"
            elif t == "end" and stack:
                f = stack.pop()
                fields.append({"instr": "".join(f["instr"]).strip(), "result": "".join(f["result"])})
        elif ln == "instrText" and stack and el.text:
            stack[-1]["instr"].append(el.text)
        elif ln == "t" and stack and stack[-1]["phase"] == "result" and el.text:
            stack[-1]["result"].append(el.text)
        elif ln == "fldSimple":
            fields.append({"instr": (_doc_attr(el, "instr") or "").strip(), "result": _doc_text_of(el)})
        if len(fields) > 5000:
            break
    return fields


def _doc_decode_quote_field(instr: str) -> str:
    """QUOTE 68 68 69 ... -> 'DDE...' (field obfuscation)."""
    m = re.match(r"(?i)^\s*QUOTE\s+((?:\d{2,3}\s*)+)", instr)
    if not m:
        return ""
    with contextlib.suppress(ValueError):
        return "".join(chr(int(x)) for x in m.group(1).split() if int(x) < 0x110000)
    return ""


def _doc_dde_command(instr: str) -> str:
    """DDEAUTO "c:\\windows\\system32\\cmd.exe" "/k powershell ..." -> command line."""
    body = re.sub(r"(?i)^\s*DDE(AUTO)?\s+", "", instr)
    quoted = re.findall(r'"((?:[^"\\]|\\.)*)"', body)
    if not quoted:
        toks = body.split()
        quoted = toks[:2]
    cmd = " ".join(q.replace("\\\\", "\\") for q in quoted[:2])
    return cmd.strip()


def _doc_field_analysis(ctx: AnalysisContext, layer: Layer, fields: list[dict], location: str
                        ) -> list[Child]:
    """DDE / INCLUDEPICTURE / INCLUDETEXT / HYPERLINK field codes."""
    children: list[Child] = []
    for f in fields:
        instr = f["instr"]
        decoded = _doc_decode_quote_field(instr)
        if decoded:
            ctx.add_finding("doc_quote_field", "Obfuscated QUOTE field (character-code encoded)", "medium",
                            15, f"QUOTE field decodes to: {decoded[:120]}", ["T1027"], location, "obfuscation")
            instr = decoded
        up = instr.lstrip().upper()
        if re.match(r"^DDE(AUTO)?\b", up):
            ctx.document.setdefault("dde", []).append({"field": instr[:2000], "location": location})
            auto = up.startswith("DDEAUTO")
            ctx.add_finding("doc_dde", "DDE field (Dynamic Data Exchange command execution)",
                            "high" if auto else "medium", 40 if auto else 25,
                            f"{'DDEAUTO' if auto else 'DDE'} field: {instr[:200]}",
                            ["T1559.002", "T1204.002", "T1566.001"], location, "behaviour")
            cmd = _doc_dde_command(instr)
            if cmd:
                low = cmd.lower()
                lang = "powershell" if "powershell" in low or "pwsh" in low else "batch"
                children.append(Child(data=cmd.encode("utf-8", "replace"), technique="DDE command extraction",
                                      engine="documents", kind="script", lang=lang, name="DDE command",
                                      source=f"DDE field in {location}",
                                      meta={"container_nesting": _doc_nesting(ctx, layer)}))
                _doc_add_url_iocs(ctx, cmd, f"DDE field in {location}")
                for lol in ("cmd.exe", "powershell.exe", "mshta.exe", "certutil.exe", "rundll32.exe",
                            "regsvr32.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe"):
                    if lol.split(".")[0] in low:
                        ctx.add_ioc("lolbin", lol, f"DDE field in {location}")
        elif re.match(r"^INCLUDE(PICTURE|TEXT)\b", up):
            m = re.search(r'"([^"]+)"', instr) or re.search(r"INCLUDE\w+\s+(\S+)", instr, re.I)
            target = m.group(1) if m else ""
            kind = "includepicture" if "PICTURE" in up[:14] else "includetext"
            if target:
                _doc_add_link(ctx, f["result"][:200], target, kind, location)
                _doc_add_target_ioc(ctx, target, f"{kind.upper()} field in {location}")
                _doc_protocol_check(ctx, target, f"{kind.upper()} field in {location}")
                if re.match(r"(?i)^(https?|ftp)://|^\\\\", target):
                    ctx.add_finding(f"doc_{kind}", f"{kind.upper()} field fetching remote content",
                                    "medium", 20, defang(target[:200], "url"), ["T1221", "T1105"],
                                    location, "network")
        elif up.startswith("HYPERLINK"):
            m = re.search(r'"([^"]+)"', instr)
            target = m.group(1) if m else (instr.split()[1] if len(instr.split()) > 1 else "")
            if target:
                link = _doc_add_link(ctx, f["result"].strip(), target, "hyperlink", location)
                _doc_add_target_ioc(ctx, target, f"hyperlink in {location}")
                _doc_protocol_check(ctx, target, f"hyperlink in {location}")
                if link["mismatch"]:
                    _doc_flag_mismatch(ctx, link, location)
    return children


def _doc_flag_mismatch(ctx: AnalysisContext, link: dict, location: str) -> None:
    ctx.add_finding("doc_link_mismatch", "Hyperlink text does not match its real target", "medium", 25,
                    f"shows '{link['display'][:80]}' but opens {defang(link['target'][:200], 'url')}",
                    ["T1566.002", "T1204.001"], location, "phishing")


def _doc_word_part(ctx: AnalysisContext, layer: Layer, pkg: _DocPkg, part: str,
                   rels_by_source: dict[str, dict[str, dict]]) -> tuple[list[Child], int]:
    """Analyse one WordprocessingML part. Returns (children, visible text length)."""
    root = _doc_xml(pkg.get(part))
    if root is None:
        return [], 0
    rels = rels_by_source.get(part, {})
    children = _doc_field_analysis(ctx, layer, _doc_fields(root), part)
    # hyperlinks
    for el in root.iter():
        if _doc_ln(el.tag) != "hyperlink":
            continue
        rid = _doc_attr(el, "id")
        disp = _doc_text_of(el).strip()
        if rid and rid in rels:
            target = rels[rid]["target"]
            link = _doc_add_link(ctx, disp, target, "hyperlink", part)
            _doc_add_target_ioc(ctx, target, f"hyperlink in {part}")
            _doc_protocol_check(ctx, target, f"hyperlink in {part}")
            if link["mismatch"]:
                _doc_flag_mismatch(ctx, link, part)
    # runs: hidden / white / tiny text
    visible, white, tiny, vanish = [], [], [], []
    for run in root.iter():
        if _doc_ln(run.tag) != "r":
            continue
        txt = "".join(t.text or "" for t in run.iter() if _doc_ln(t.tag) == "t")
        if not txt:
            continue
        color = size = None
        hidden = False
        for prop in run.iter():
            ln = _doc_ln(prop.tag)
            if ln == "color":
                color = (_doc_attr(prop, "val") or "").upper()
            elif ln == "sz":
                with contextlib.suppress(TypeError, ValueError):
                    size = int(_doc_attr(prop, "val") or "0")
            elif ln == "vanish" and (_doc_attr(prop, "val") or "true").lower() not in ("0", "false", "off"):
                hidden = True
        if hidden:
            vanish.append(txt)
        elif color in ("FFFFFF", "FEFEFE", "FFFFFE"):
            white.append(txt)
        elif size is not None and 0 < size <= 4:
            tiny.append(txt)
        else:
            visible.append(txt)
    vis_text = " ".join(visible)
    for label, chunk in (("white_text", white), ("tiny_font", tiny), ("hidden_text", vanish)):
        joined = " ".join(chunk).strip()
        if len(joined) >= 8:
            desc = {"white_text": "white font text", "tiny_font": "tiny font (<= 2pt) text",
                    "hidden_text": "hidden (vanish) text"}[label]
            _doc_add_lure(ctx, label, f"{len(joined)} chars of {desc}: {joined[:160]}", part)
            ctx.add_finding("doc_hidden_text", "Hidden / white / tiny-font text in the document", "medium",
                            15, f"{desc} ({len(joined)} chars)", ["T1027", "T1564"], part, "evasion")
            _doc_add_url_iocs(ctx, joined, f"{desc} in {part}")
    for m in _DOC_LURE_RE.finditer(vis_text[:200000]):
        _doc_add_lure(ctx, "enable_content", m.group(0), part)
        ctx.add_finding("doc_lure_enable", "Social-engineering lure ('Enable Content / Editing')", "medium",
                        15, m.group(0)[:120], ["T1204.002", "T1566.001"], part, "phishing")
        break
    _doc_add_url_iocs(ctx, vis_text, f"text in {part}")
    return children, len(vis_text.strip())


def _doc_sheet_cells(root: Any, shared: list[str]) -> dict[str, str]:
    cells: dict[str, str] = {}
    for c in root.iter():
        if _doc_ln(c.tag) != "c":
            continue
        ref = _doc_attr(c, "r") or ""
        t = _doc_attr(c, "t") or ""
        val = None
        for sub in c:
            ln = _doc_ln(sub.tag)
            if ln == "v":
                val = sub.text or ""
            elif ln == "is":
                val = _doc_text_of(sub)
        if val is None:
            continue
        if t == "s":
            with contextlib.suppress(ValueError, IndexError):
                val = shared[int(val)]
        cells[ref] = val
        if len(cells) > 200000:
            break
    return cells


def _doc_wb_sheets(pkg: _DocPkg, rels: list[dict]) -> tuple[list[dict], list[dict]]:
    """Workbook sheets [{sheet,state,type,part}] (in tab order) and defined names."""
    by_id = {r["id"]: r for r in rels if r["source"] == "xl/workbook.xml"}
    sheets: list[dict] = []
    names: list[dict] = []
    root = _doc_xml(pkg.get("xl/workbook.xml"))
    if root is not None:
        for el in root.iter():
            ln = _doc_ln(el.tag)
            if ln == "sheet":
                rid = _doc_attr(el, "id") or ""
                rel = by_id.get(rid, {})
                rtype = rel.get("type", "").lower()
                stype = {"xlmacrosheet": "macrosheet", "xlintlmacrosheet": "intlmacrosheet",
                         "worksheet": "worksheet", "chartsheet": "chart",
                         "dialogsheet": "dialogsheet"}.get(rtype, rtype or "worksheet")
                sheets.append({"sheet": _doc_attr(el, "name") or "", "state": _doc_attr(el, "state") or "visible",
                               "type": stype, "part": rel.get("resolved", "")})
            elif ln == "definedName":
                names.append({"name": _doc_attr(el, "name") or "", "ref": (el.text or "").strip()[:200],
                              "hidden": (_doc_attr(el, "hidden") or "") in ("1", "true")})
    else:
        if pkg.get("xl/workbook.bin") is not None:
            for p in pkg.names("xl/macrosheets/"):
                sheets.append({"sheet": p.rsplit("/", 1)[-1], "state": "unknown", "type": "macrosheet", "part": p})
    return sheets, names


def _doc_shared_strings(pkg: _DocPkg) -> list[str]:
    shared: list[str] = []
    sroot = _doc_xml(pkg.get("xl/sharedStrings.xml"))
    if sroot is not None:
        for si in sroot:
            if _doc_ln(si.tag) == "si":
                shared.append(_doc_text_of(si))
    return shared


def _doc_excel(ctx: AnalysisContext, layer: Layer, pkg: _DocPkg, data: bytes, subtype: str,
               rels: list[dict]) -> list[Child]:
    """Workbook: sheets/state, defined names, hidden rows/cols, links, connections, DDE, XLM."""
    children: list[Child] = []
    sheets, names = _doc_wb_sheets(pkg, rels)
    shared = _doc_shared_strings(pkg)
    lure_text = " ".join(shared[:5000])
    for m in _DOC_LURE_RE.finditer(lure_text):
        _doc_add_lure(ctx, "enable_content", m.group(0), "xl/sharedStrings.xml")
        ctx.add_finding("doc_lure_enable", "Social-engineering lure ('Enable Content / Editing')", "medium",
                        15, m.group(0)[:120], ["T1204.002", "T1566.001"], "xl/sharedStrings.xml", "phishing")
        break
    _doc_add_url_iocs(ctx, lure_text, "cell text in xl/sharedStrings.xml")
    rels_by_source: dict[str, dict[str, dict]] = {}
    for r in rels:
        rels_by_source.setdefault(r["source"], {})[r["id"]] = r
    for s in sheets:
        part = s.get("part") or ""
        sroot = _doc_xml(pkg.get(part)) if part else None
        if sroot is None:
            continue
        hidden_rows = hidden_cols = 0
        hlinks = []
        for el in sroot.iter():
            ln = _doc_ln(el.tag)
            if ln == "row" and (_doc_attr(el, "hidden") or "") in ("1", "true"):
                hidden_rows += 1
            elif ln == "col" and (_doc_attr(el, "hidden") or "") in ("1", "true"):
                hidden_cols += 1
            elif ln == "hyperlink":
                hlinks.append(el)
        if hidden_rows or hidden_cols:
            _doc_add_lure(ctx, "hidden_rows_cols", f"sheet '{s['sheet']}': {hidden_rows} hidden row(s), "
                          f"{hidden_cols} hidden column range(s)", part)
        if hlinks:
            cells = _doc_sheet_cells(sroot, shared)
            srels = rels_by_source.get(part, {})
            for el in hlinks:
                rid = _doc_attr(el, "id")
                ref = _doc_attr(el, "ref") or ""
                disp = _doc_attr(el, "display") or cells.get(ref.split(":")[0], "")
                target = srels[rid]["target"] if rid and rid in srels else (_doc_attr(el, "location") or "")
                if not target:
                    continue
                link = _doc_add_link(ctx, disp, target, "hyperlink", f"{part} {ref}".strip())
                _doc_add_target_ioc(ctx, target, f"hyperlink in {part}")
                _doc_protocol_check(ctx, target, f"hyperlink in {part}")
                if link["mismatch"]:
                    _doc_flag_mismatch(ctx, link, part)
    # data connections / web queries
    croot = _doc_xml(pkg.get("xl/connections.xml"))
    if croot is not None:
        for el in croot.iter():
            ln = _doc_ln(el.tag)
            if ln == "webPr":
                url = _doc_attr(el, "url") or ""
                if url:
                    _doc_add_link(ctx, "", url, "web_query", "xl/connections.xml")
                    _doc_add_target_ioc(ctx, url, "web query in xl/connections.xml")
                    ctx.add_finding("doc_web_query", "Excel web query / data connection to a remote URL",
                                    "medium", 25, defang(url[:200], "url"), ["T1105", "T1221"],
                                    "xl/connections.xml", "network")
            elif ln == "dbPr":
                conn = _doc_attr(el, "connection") or ""
                if conn:
                    _doc_add_url_iocs(ctx, conn, "data connection in xl/connections.xml")
                    _doc_add_struct(ctx, "xl/connections.xml", "connection", len(conn), conn[:200])
                    if re.search(r"(?i)(https?://|\\\\)", conn):
                        ctx.add_finding("doc_web_query", "Excel web query / data connection to a remote URL",
                                        "medium", 25, conn[:200], ["T1105", "T1221"],
                                        "xl/connections.xml", "network")
    for qt in pkg.names("xl/queryTables/"):
        _doc_add_struct(ctx, qt, "query_table", len(pkg.get(qt) or b""), "")
    # external links (DDE + external workbooks)
    for el_part in pkg.names("xl/externalLinks/", ".xml"):
        eroot = _doc_xml(pkg.get(el_part))
        if eroot is None:
            continue
        for el in eroot.iter():
            if _doc_ln(el.tag) == "ddeLink":
                svc = _doc_attr(el, "ddeService") or ""
                topic = _doc_attr(el, "ddeTopic") or ""
                field_txt = f"DDE {svc}|{topic}"
                ctx.document.setdefault("dde", []).append({"field": field_txt, "location": el_part})
                ctx.add_finding("doc_dde", "DDE field (Dynamic Data Exchange command execution)", "high", 40,
                                field_txt[:200], ["T1559.002", "T1204.002"], el_part, "behaviour")
                cmd = f"{svc} {topic}".strip()
                children.append(Child(data=cmd.encode("utf-8", "replace"), technique="DDE command extraction",
                                      engine="documents", kind="script",
                                      lang="powershell" if "powershell" in cmd.lower() else "batch",
                                      name="DDE link", source=f"DDE link in {el_part}",
                                      meta={"container_nesting": _doc_nesting(ctx, layer)}))
    # XLM macro sheets (also xlsb / xlam)
    if any(s["type"] in ("macrosheet", "intlmacrosheet") for s in sheets) or \
            any(re.match(r"(?i)^(_xlnm\.)?auto_open", n["name"]) for n in names):
        ext = "xlsb" if subtype == "xlsb" else "xlsm"
        children += _doc_xlm(ctx, layer, data, ext, sheets, names, "xl/workbook.xml")
    else:
        for s in sheets:
            if s.get("state") in ("hidden", "veryHidden"):
                _doc_add_lure(ctx, "hidden_sheet", f"{s['type']} '{s['sheet']}' is {s['state']}", "xl/workbook.xml")
    return children


# --- VBA-built XLM (FormulaLocal into an Excel4MacroSheet) + localized XLM -----------------------

# Localized Excel function names -> English (IT, DE, FR, ES, PT).  Only applied to an
# identifier that is followed by "(" (constants TRUE/FALSE separately), so English
# formulas pass through unchanged.
_DOC_XLM_LOCAL_FN = {
    # Italian
    "SE": "IF", "E": "AND", "O": "OR", "NON": "NOT", "VAL.NUMERO": "ISNUMBER", "VAL.ERRORE": "ISERROR",
    "VAL.ERR": "ISERR", "RICERCA": "SEARCH", "TROVA": "FIND", "CHIUDI": "CLOSE", "FILE.CHIUDI": "FILE.CLOSE",
    "RICHIAMA": "CALL", "REGISTRA": "REGISTER", "NOME.RIF": "SET.NAME", "DEFINISCI.NOME": "DEFINE.NAME",
    "IMPOSTA.VALORE": "SET.VALUE", "INFO.AREA.DI.LAVORO": "GET.WORKSPACE", "INFO.DOCUMENTO": "GET.DOCUMENT",
    "INFO.CELLA": "GET.CELL", "INFO.FINESTRA": "GET.WINDOW", "ATTESA": "WAIT", "ADESSO": "NOW", "OGGI": "TODAY",
    "RIMPIAZZA": "REPLACE", "SOSTITUISCI": "SUBSTITUTE", "STRINGA.ESTRAI": "MID", "DESTRA": "RIGHT",
    "SINISTRA": "LEFT", "LUNGHEZZA": "LEN", "INDICE": "INDEX", "CODICE.CARATT": "CHAR", "CODICE": "CODE",
    "CONCATENA": "CONCATENATE", "TORNA": "RETURN", "TORNO": "RETURN", "RITORNO": "RETURN", "ESEGUI": "EXEC",
    "ARRESTA": "HALT", "FORMULA.RIEMPI": "FORMULA.FILL", "VALORE": "VALUE", "TESTO": "TEXT", "CASUALE": "RAND",
    "CASUALE.TRA": "RANDBETWEEN", "ARROTONDA": "ROUND", "VAI.A": "GOTO", "AVVISO": "ALERT", "MAIUSC": "UPPER",
    "MINUSC": "LOWER", "ANNULLA.SPAZI": "TRIM", "CERCA.VERT": "VLOOKUP", "RIF.RIGA": "ROW", "RIF.COLONNA": "COLUMN",
    # German
    "WENN": "IF", "UND": "AND", "ODER": "OR", "NICHT": "NOT", "ISTZAHL": "ISNUMBER", "ISTFEHLER": "ISERROR",
    "SUCHEN": "SEARCH", "FINDEN": "FIND", "SCHLIESSEN": "CLOSE", "AUFRUFEN": "CALL", "REGISTRIEREN": "REGISTER",
    "ZEICHEN": "CHAR", "TEIL": "MID", "LINKS": "LEFT", "RECHTS": "RIGHT", "LÄNGE": "LEN",
    "VERKETTEN": "CONCATENATE", "ERSETZEN": "REPLACE", "WECHSELN": "SUBSTITUTE", "JETZT": "NOW",
    "HEUTE": "TODAY", "WARTEN": "WAIT", "AUSFÜHREN": "EXEC", "RÜCKSPRUNG": "RETURN", "ZURÜCK": "RETURN",
    "NAMEN.ZUWEISEN": "SET.NAME", "WERT": "VALUE", "ZUFALLSZAHL": "RAND", "RUNDEN": "ROUND",
    "ANHALTEN": "HALT", "GEHE.ZU": "GOTO", "ARBEITSBEREICH.ZUORDNEN": "GET.WORKSPACE",
    # French
    "SI": "IF", "ET": "AND", "OU": "OR", "ESTNUM": "ISNUMBER", "ESTERREUR": "ISERROR", "CHERCHE": "SEARCH",
    "TROUVE": "FIND", "FERMER": "CLOSE", "APPELER": "CALL", "ENREGISTRER": "REGISTER", "CAR": "CHAR",
    "STXT": "MID", "GAUCHE": "LEFT", "DROITE": "RIGHT", "NBCAR": "LEN", "CONCATENER": "CONCATENATE",
    "REMPLACER": "REPLACE", "SUBSTITUE": "SUBSTITUTE", "MAINTENANT": "NOW", "AUJOURDHUI": "TODAY",
    "ATTENDRE": "WAIT", "EXECUTER": "EXEC", "EXÉCUTER": "EXEC", "RETOUR": "RETURN", "CNUM": "VALUE",
    "TEXTE": "TEXT", "ALEA": "RAND", "ARRONDI": "ROUND", "ARRET": "HALT", "ARRÊT": "HALT", "ALLER.A": "GOTO",
    "DEFINIR.NOM": "SET.NAME", "DÉFINIR.NOM": "SET.NAME",
    # Spanish
    "Y": "AND", "NO": "NOT", "ESNUMERO": "ISNUMBER", "ESERROR": "ISERROR", "HALLAR": "SEARCH",
    "ENCONTRAR": "FIND", "CERRAR": "CLOSE", "LLAMAR": "CALL", "REGISTRAR": "REGISTER", "CARACTER": "CHAR",
    "CODIGO": "CODE", "EXTRAE": "MID", "IZQUIERDA": "LEFT", "DERECHA": "RIGHT", "LARGO": "LEN",
    "CONCATENAR": "CONCATENATE", "REEMPLAZAR": "REPLACE", "SUSTITUIR": "SUBSTITUTE", "AHORA": "NOW",
    "HOY": "TODAY", "ESPERAR": "WAIT", "EJECUTAR": "EXEC", "VOLVER": "RETURN", "VALOR": "VALUE",
    "TEXTO": "TEXT", "ALEATORIO": "RAND", "REDONDEAR": "ROUND",
    # Portuguese
    "NÃO": "NOT", "ÉNÚM": "ISNUMBER", "ÉERROS": "ISERROR", "LOCALIZAR": "SEARCH", "PROCURAR": "FIND",
    "FECHAR": "CLOSE", "CHAMAR": "CALL", "CARACT": "CHAR", "CÓDIGO": "CODE", "EXT.TEXTO": "MID",
    "ESQUERDA": "LEFT", "DIREITA": "RIGHT", "NÚM.CARACT": "LEN", "MUDAR": "REPLACE",
    "SUBSTITUIR": "SUBSTITUTE", "AGORA": "NOW", "HOJE": "TODAY", "AGUARDAR": "WAIT", "EXECUTAR": "EXEC",
    "RETORNAR": "RETURN", "ÍNDICE": "INDEX", "ARRED": "ROUND",
}
_DOC_XLM_LOCAL_CONST = {"VERO": "TRUE", "FALSO": "FALSE", "WAHR": "TRUE", "FALSCH": "FALSE", "VRAI": "TRUE",
                        "FAUX": "FALSE", "VERDADERO": "TRUE", "VERDADEIRO": "TRUE"}
_DOC_XLM_IDENT_RE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ_][\wÀ-ÖØ-öø-ÿ.]*")


def xlm_delocalize(formula: str) -> tuple[str, int]:
    """Translate a localized (FormulaLocal) XLM formula to English syntax.

    Function names and TRUE/FALSE are mapped (outside string literals); with ';'
    list separators, ';' -> ',', decimal ',' -> '.', and inside array constants the
    column separator '\\' -> ',' (rows stay ';').  Returns (formula, names translated).
    """
    semi = False
    q = False
    for ch in formula:
        if ch == '"':
            q = not q
        elif ch == ";" and not q:
            semi = True
            break
    out: list[str] = []
    i, n, brace, count = 0, len(formula), 0, 0
    while i < n:
        ch = formula[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if formula[j] == '"':
                    if j + 1 < n and formula[j + 1] == '"':
                        j += 2
                        continue
                    break
                j += 1
            out.append(formula[i:j + 1])
            i = j + 1
            continue
        if ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        if semi and ch == ";":
            out.append(";" if brace else ",")
            i += 1
            continue
        if semi and ch == "\\" and brace:
            out.append(",")
            i += 1
            continue
        if semi and ch == "," and i and formula[i - 1].isdigit() and i + 1 < n and formula[i + 1].isdigit():
            out.append(".")
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            m = _DOC_XLM_IDENT_RE.match(formula, i)
            word = m.group(0) if m else ch
            prev = formula[i - 1] if i else ""
            j = i + len(word)
            k = j
            while k < n and formula[k] == " ":
                k += 1
            up = word.upper()
            if prev not in "!$'" and k < n and formula[k] == "(" and up in _DOC_XLM_LOCAL_FN:
                out.append(_DOC_XLM_LOCAL_FN[up])
                count += 1
            elif prev not in "!$'" and up in _DOC_XLM_LOCAL_CONST:
                out.append(_DOC_XLM_LOCAL_CONST[up])
                count += 1
            else:
                out.append(word)
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out), count


_DOC_XLM_BEHAVIOURS = (
    ("xlm_download", "XLM macro downloads a file (URLMON URLDownloadToFile)", "critical", 50,
     ["T1105", "T1106"], "network", re.compile(r"(?i)URLDownloadToFile\w*|\burlmon\b[^\n]{0,80}Download")),
    ("xlm_shellexecute", "XLM macro starts a program (Shell32 ShellExecute / WinExec)", "high", 40,
     ["T1106", "T1204.002"], "execution", re.compile(r"(?i)\bShellExecute\w*|\bWinExec\b|\bCreateProcess\w*")),
    ("xlm_lolbin", "XLM macro launches a system binary (regsvr32 / rundll32 / mshta / PowerShell / cmd)", "high",
     40, ["T1218.010", "T1218.011", "T1059"], "execution",
     re.compile(r"(?i)\b(regsvr32|rundll32|mshta|powershell|pwsh|cmd(?:\.exe)?\s*/[ck]|certutil|wscript|cscript)\b")),
    ("xlm_alloc_exec", "XLM macro allocates / writes memory via Win32 APIs (shellcode loader)", "high", 40,
     ["T1055", "T1106"], "execution",
     re.compile(r"(?i)\b(VirtualAlloc\w*|WriteProcessMemory|RtlCopyMemory|RtlMoveMemory|CreateThread|QueueUserAPC)\b")),
)


def _doc_xlm_behaviour(ctx: AnalysisContext, text: str, source: str) -> list[str]:
    """Behaviour findings for (English) XLM formula / emulation text; returns finding keys."""
    text = text[: LIMITS["max_regex_input"]]
    keys = []
    for key, title, sev, score, attack, cat, rx in _DOC_XLM_BEHAVIOURS:
        m = rx.search(text)
        if m:
            ctx.add_finding(key, title, sev, score, f"{m.group(0)[:80]} in {source}", attack, source, cat)
            keys.append(key)
    if re.search(r"(?i)\b(EXEC|CALL|REGISTER|URLDownloadToFile\w*|ShellExecute\w*|FOPEN|FWRITE\w*)\s*\(", text):
        ctx.add_finding("xlm_exec", "XLM macro executes commands / calls Win32 APIs", "high", 35,
                        "EXEC/CALL/REGISTER/FWRITE formulas", ["T1059", "T1106", "T1204.002"], source, "behaviour")
        keys.append("xlm_exec")
    _doc_add_url_iocs(ctx, text, source)
    return keys


def _doc_xlm_inline_arrays(formulas: list[str]) -> list[str]:
    """Inline ``SET.NAME("x",{..})`` array constants into later ``INDEX(x,n)`` calls
    (XLMMacroDeobfuscator cannot parse array literals and stops at them)."""
    out: list[str] = []
    arrays: dict[str, list[str]] = {}
    for f in formulas:
        for nm, items in arrays.items():
            def _sub(m: re.Match, items: list[str] = items) -> str:
                k = int(m.group(1))
                return items[k - 1] if 1 <= k <= len(items) else m.group(0)
            f = re.sub(rf"(?i)\bINDEX\(\s*{re.escape(nm)}\s*,\s*(\d+)\s*(?:,\s*1\s*)?\)", _sub, f)
        m = re.match(r'(?is)^=\s*SET\.NAME\(\s*"([^"]{1,64})"\s*,\s*\{(.*)\}\s*\)\s*$', f)
        if m:
            items = re.findall(r'"(?:[^"]|"")*"|[^,;"\s][^,;]*', m.group(2))
            if items:
                arrays[m.group(1)] = [x.strip() for x in items]
                f = f'=SET.NAME("{m.group(1)}",{arrays[m.group(1)][0]})'
        out.append(f)
    return out


def _doc_xlm_workbook(formulas: list[str]) -> bytes:
    """Synthetic xlsm with ``formulas`` in column A of a macro sheet and Auto_Open -> A1
    (fed to XLMMacroDeobfuscator only; never opened by Excel)."""
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    pns = "http://schemas.openxmlformats.org/package/2006/relationships"
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.ms-excel.sheet.macroEnabled.main+xml"/>'
          '<Override PartName="/xl/macrosheets/sheet1.xml" ContentType="application/vnd.ms-excel.macrosheet+xml"/>'
          '</Types>')
    rels = (f'<?xml version="1.0"?><Relationships xmlns="{pns}"><Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>')
    wb = (f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets>'
          '<sheet name="Macro1" sheetId="1" r:id="rId1"/></sheets><definedNames>'
          '<definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName></definedNames></workbook>')
    wrels = (f'<?xml version="1.0"?><Relationships xmlns="{pns}"><Relationship Id="rId1" '
             'Type="http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet" '
             'Target="macrosheets/sheet1.xml"/></Relationships>')
    rows = []
    for i, f in enumerate(formulas[:5000], 1):
        body = html.escape(f[1:] if f.startswith("=") else f, quote=False)
        rows.append(f'<row r="{i}"><c r="A{i}"><f>{body}</f><v>0</v></c></row>')
    ms = (f'<?xml version="1.0" encoding="UTF-8"?><xm:macrosheet xmlns="{ns}" '
          f'xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"><sheetData>{"".join(rows)}'
          '</sheetData></xm:macrosheet>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for k, v in (("[Content_Types].xml", ct), ("_rels/.rels", rels), ("xl/workbook.xml", wb),
                     ("xl/_rels/workbook.xml.rels", wrels), ("xl/macrosheets/sheet1.xml", ms)):
            zf.writestr(k, v)
    return buf.getvalue()


def _doc_cell_rc(ref: str) -> tuple[int, int]:
    m = re.match(r"\$?([A-Za-z]{1,3})\$?(\d+)", ref or "")
    if not m:
        return 0, 0
    col = 0
    for ch in m.group(1).upper():
        col = col * 26 + ord(ch) - 64
    return int(m.group(2)), col


def _doc_sheet_constants(root: Any, shared: list[str], limit: int = 50000) -> list[tuple[int, int, str]]:
    """Constant (non-formula) cells of a worksheet as (row, column, text), row-major."""
    out = []
    for c in root.iter():
        if _doc_ln(c.tag) != "c":
            continue
        val = None
        has_f = False
        for sub in c:
            ln = _doc_ln(sub.tag)
            if ln == "f":
                has_f = True
            elif ln == "v":
                val = sub.text or ""
            elif ln == "is":
                val = _doc_text_of(sub)
        if has_f or val is None:
            continue
        t = _doc_attr(c, "t") or ""
        if t == "s":
            with contextlib.suppress(ValueError, IndexError):
                val = shared[int(val)]
        elif t == "b":
            val = "True" if val in ("1", "true") else "False"
        elif t in ("", "n") and re.fullmatch(r"-?\d+\.0+", val):
            val = val.split(".")[0]
        r, col = _doc_cell_rc(_doc_attr(c, "r") or "")
        out.append((r, col, val))
        if len(out) >= limit:
            break
    return sorted(out, key=lambda x: (x[0], x[1]))


_DOC_VBA_FOREACH_RE = re.compile(
    r"(?im)^[ \t]*For[ \t]+Each[ \t]+(\w+)[ \t]+In[ \t]+(?:(?:ThisWorkbook|ActiveWorkbook|Application)\.)?"
    r"(?:Sheets|Worksheets)\(\s*([^)\n]+?)\s*\)\s*\.\s*(?:UsedRange|Cells)(?:\s*\.\s*SpecialCells\([^)\n]*\))?[ \t]*$")


def _doc_vb_literal(s: str) -> str:
    """VB string expression for ``s`` (ChrW() for control / non-ASCII characters)."""
    parts: list[str] = []
    buf = []
    for ch in s:
        o = ord(ch)
        if 32 <= o < 127:
            buf.append('""' if ch == '"' else ch)
        else:
            if buf:
                parts.append('"' + "".join(buf) + '"')
                buf = []
            parts.append(f"ChrW({o})")
    if buf or not parts:
        parts.append('"' + "".join(buf) + '"')
    return " & ".join(parts)


def _doc_vba_function_src(code: str, name: str) -> str | None:
    m = re.search(rf"(?ims)^[ \t]*(?:(?:Public|Private|Static)[ \t]+)*Function[ \t]+{re.escape(name)}\b.*?"
                  r"^[ \t]*End[ \t]+Function\b", code)
    return m.group(0) if m else None


def _doc_vba_cell_transform(code: str) -> dict | None:
    """Find 'For Each c In Sheets(n).UsedRange...: acc = acc & f(c, c.Column): Next' (+ Split)."""
    m = _DOC_VBA_FOREACH_RE.search(code)
    if not m:
        return None
    var, idx_expr = m.group(1), m.group(2).strip()
    end = re.search(r"(?im)^[ \t]*Next\b", code[m.end():])
    if not end:
        return None
    body = code[m.end(): m.end() + end.start()]
    am = re.search(r"(?im)^[ \t]*(\w+)[ \t]*=[ \t]*\1[ \t]*[&+][ \t]*(.+?)[ \t]*$", body)
    if not am:
        return None
    acc, expr = am.group(1), am.group(2)
    sm = re.search(rf'(?i)\bSplit\(\s*{re.escape(acc)}\s*,\s*"((?:[^"]|"")*)"\s*\)', code)
    delim = sm.group(1).replace('""', '"') if sm else None
    sheet: int | str | None = None
    if re.fullmatch(r"\d+", idx_expr):
        sheet = int(idx_expr)
    elif re.fullmatch(r'"[^"]+"', idx_expr):
        sheet = idx_expr.strip('"')
    else:
        vm = re.search(rf"(?im)(?:^|:)[ \t]*{re.escape(idx_expr)}[ \t]*=[ \t]*(\d+)\b", code[: m.start()]) or \
            re.search(rf"(?im)(?:^|:)[ \t]*{re.escape(idx_expr)}[ \t]*=[ \t]*(\d+)\b", code)
        if vm:
            sheet = int(vm.group(1))
    if sheet is None:
        return None
    # helper functions used by the expression (transitively, a few levels)
    funcs: dict[str, str] = {}
    todo = re.findall(r"\b([A-Za-z_]\w*)\s*\(", expr)
    for _ in range(200):
        if not todo:
            break
        fn = todo.pop()
        if fn in funcs or fn.lower() in ("left", "right", "mid", "len", "chr", "chrw", "asc", "replace",
                                          "strreverse", "split", "join", "ucase", "lcase", "trim", "cstr"):
            continue
        src = _doc_vba_function_src(code, fn)
        if src:
            funcs[fn] = src
            todo += re.findall(r"\b([A-Za-z_]\w*)\s*\(", src.split("\n", 1)[-1])
    return {"var": var, "sheet": sheet, "acc": acc, "expr": expr, "delim": delim, "functions": funcs,
            "before_insert": bool(re.search(r"(?i)\b(?:Excel4(?:Intl)?MacroSheets|Sheets|Worksheets)\s*\.\s*Add\b"
                                            r"[^\n]*\bBefore\s*:=", code))}


def _doc_vba_cell_emulate(tr: dict, cells: list[tuple[int, int, str]]) -> tuple[str | None, str]:
    """Run the cell-transform loop in the VBA emulator over ``cells``: (result, error)."""
    emu = service("vbs_emulate")
    if emu is None:
        return None, "VBA emulator unavailable"
    var = tr["var"]
    parts = re.split(r'("(?:[^"]|"")*")', tr["expr"])
    for i in range(0, len(parts), 2):
        p = re.sub(rf"(?i)\b{re.escape(var)}\s*\.\s*Column\b", "npaC(npaI)", parts[i])
        p = re.sub(rf"(?i)\b{re.escape(var)}\s*\.\s*Row\b", "npaR(npaI)", p)
        p = re.sub(rf"(?i)\b{re.escape(var)}\s*\.\s*(?:Value2?|Text|Formula)\b", "npaV(npaI)", p)
        parts[i] = re.sub(rf"(?i)(?<![\w.]){re.escape(var)}\b(?!\s*\.)", "npaV(npaI)", p)
    expr = "".join(parts)
    n = len(cells)
    lines = list(tr["functions"].values()) + [f"Dim npaV({n}), npaC({n}), npaR({n})"]
    for i, (r, c, v) in enumerate(cells):
        lines.append(f"npaV({i}) = {_doc_vb_literal(v)}: npaC({i}) = {c}: npaR({i}) = {r}")
    acc = "npaAcc"
    lines += [f"For npaI = 0 To {n - 1}", f"{acc} = {acc} & {expr}", "Next", f"Debug.Print {acc}"]
    try:
        res = emu("\n".join(lines) + "\n", timeout_s=LIMITS["emulator_timeout_s"], vba=True) or {}
    except Exception as exc:  # noqa: BLE001 - other area's emulator
        return None, f"emulator failed: {type(exc).__name__}"
    out = [o for o in (res.get("output") or []) if o]
    if not out:
        return None, str(res.get("error") or "no output")[:200]
    return out[-1], ""


def _doc_vba_xlm_rebuild(ctx: AnalysisContext, layer: Layer, pkg: _DocPkg, rels: list[dict]) -> list[Child]:
    """VBA that writes XLM formulas built from worksheet cells: rebuild + emulate them."""
    if not ctx.document.get("metadata", {}).get("vba_builds_xlm"):
        return []
    code = "\n".join(_doc_code_only(m.get("source_code") or "") for m in ctx.document.get("macros", [])
                     if m.get("type") == "vba")
    sheets, _names = _doc_wb_sheets(pkg, rels)
    shared = _doc_shared_strings(pkg)
    tr = _doc_vba_cell_transform(code)
    nest = _doc_nesting(ctx, layer)
    sheet_cells: list[tuple[dict, list]] = []
    for s in sheets:
        root = _doc_xml(pkg.get(s.get("part") or "")) if s.get("part") else None
        sheet_cells.append((s, _doc_sheet_constants(root, shared) if root is not None else []))
    target = None
    if tr is not None:
        if isinstance(tr["sheet"], str):
            target = next((x for x in sheet_cells if x[0]["sheet"].lower() == tr["sheet"].lower()), None)
        else:
            order = [tr["sheet"] - 1, tr["sheet"]] if tr["before_insert"] else [tr["sheet"], tr["sheet"] - 1]
            for k in order:
                if 1 <= k <= len(sheet_cells) and sheet_cells[k - 1][1]:
                    target = sheet_cells[k - 1]
                    break
    formulas: list[str] = []
    note = ""
    if tr is not None and target is not None:
        result, err = _doc_vba_cell_emulate(tr, target[1])
        if result:
            pieces = result.split(tr["delim"]) if tr["delim"] else [result]
            pieces = [p.strip() for p in pieces if p.strip()]
            looks = [p for p in pieces if re.match(r"^=?\s*[A-Za-zÀ-ÿ_][\wÀ-ÿ.]*\s*\(", p)]
            if pieces and len(looks) >= max(1, len(pieces) // 2):
                formulas = [p if p.startswith("=") else "=" + p for p in pieces]
            else:
                note = "VBA cell transform ran but did not produce XLM formulas"
        else:
            note = f"VBA cell transform not emulated: {err}"
    elif tr is None:
        note = "VBA cell-transform loop not recognised"
    else:
        note = f"sheet {tr['sheet']} referenced by the VBA loop not found"
    if note:
        layer.notes.append(note)
        ctx.audit_event("documents", "vba-xlm rebuild", note)
    if not formulas:
        # Fallback: the raw cell constants the macro reads, for the analyst / IOC extraction.
        pick = target or next((x for x in sheet_cells if x[1]), None)
        if not pick:
            return []
        text = "\n".join(f"{_doc_col_name(c)}{r}\t{v}" for r, c, v in pick[1][:20000])
        return [Child(data=text.encode("utf-8", "replace"), technique="Worksheet cell constants read by VBA",
                      engine="documents", kind="script", lang="text", name=f"cells of {pick[0]['sheet']}",
                      source=f"worksheet {pick[0]['sheet']} ({pick[0].get('part', '')})",
                      meta={"container_nesting": nest})]
    english = []
    translated = 0
    for f in formulas:
        e, k = xlm_delocalize(f)
        english.append(e)
        translated += k
    if not re.match(r"(?i)^=\s*(RETURN|HALT)\s*\(", english[-1]):
        english.append("=RETURN()")
    raw, emu, err = _doc_xlm_emulate(ctx, _doc_xlm_workbook(_doc_xlm_inline_arrays(english)), "xlsm")
    if err:
        layer.notes.append(f"XLM emulation of the VBA-built formulas: {err}")
    sname = target[0]["sheet"] if target else "?"
    head = [f"' XLM formulas rebuilt from VBA: cell constants of sheet '{sname}' ({len(target[1]) if target else 0}"
            f" cells) -> {tr['expr'].strip()[:120]}" + (f" -> Split(..., \"{tr['delim']}\")" if tr and tr["delim"] else ""),
            f"' {len(formulas)} formula(s); {translated} localized name(s) translated to English"]
    text = "\n".join(head + ["", "' ---- formulas as written by the macro (FormulaLocal) ----"] + formulas +
                     ["", "' ---- English formulas ----"] + english +
                     ["", "' ---- emulated (deobfuscated) formulas ----"] + emu) + "\n"
    source = "XLM macro rebuilt from VBA"
    keys = _doc_xlm_behaviour(ctx, "\n".join(english + emu), source)
    ctx.add_finding("vba_xlm_rebuilt", "Hidden XLM macro reconstructed from VBA + worksheet cells", "high", 30,
                    f"{len(formulas)} formula(s) decoded from {len(target[1]) if target else 0} cells of sheet "
                    f"'{sname}'" + (f"; behaviours: {', '.join(keys)}" if keys else ""),
                    ["T1027", "T1140", "T1059"], source, "obfuscation")
    idx = len(ctx.document.setdefault("macros", []))
    ctx.document["macros"].append({
        "name": "XLM macros (built by VBA)", "type": "xlm", "source_code": "\n".join(formulas)[:2_000_000],
        "deobfuscated": "\n".join(emu or english)[:2_000_000], "triggers": [],
        "suspicious": sorted({m.group(1).upper() for m in re.finditer(
            r"(?i)\b(EXEC|CALL|REGISTER|URLDownloadToFile\w*|ShellExecute\w*|FOPEN|FWRITE\w*|CHAR|SET\.NAME)\s*\(",
            "\n".join(english + emu))}), "stomped": False, "pcode": None, "layer_id": None})
    ctx.document.setdefault("xlm", []).append({"sheet": "(created by VBA)", "state": "hidden", "type": "macrosheet",
                                               "auto_open": [], "rebuilt_from": sname, "formulas": len(formulas)})
    return [Child(data=text.encode("utf-8", "replace"), technique="VBA-built XLM macro reconstruction",
                  engine="documents:vba-xlm", kind="script", lang="xlm", name="XLM macros (built by VBA)",
                  source=source, meta={"doc_macro_ref": idx, "container_nesting": nest})]


def _doc_col_name(col: int) -> str:
    s = ""
    while col > 0:
        col, r = divmod(col - 1, 26)
        s = chr(65 + r) + s
    return s


def _doc_shape_macros(ctx: AnalysisContext, pkg: _DocPkg) -> None:
    """Pictures / shapes / form controls that run a macro when clicked (macro="..." / FmlaMacro)."""
    found: list[tuple[str, str]] = []
    for nm in pkg.names("xl/drawings/") + pkg.names("xl/ctrlProps/"):
        txt = (pkg.get(nm) or b"")[:_DOC_MAX_XML_BYTES].decode("utf-8", "replace")
        for m in re.finditer(r'(?i)\bmacro="([^"]{1,200})"|<x:FmlaMacro>([^<]{1,200})</x:FmlaMacro>|'
                             r'\bfmlaMacro="([^"]{1,200})"', txt):
            val = (m.group(1) or m.group(2) or m.group(3) or "").strip()
            if val and (nm, val) not in found:
                found.append((nm, val))
    if not found:
        return
    macros = ctx.document.get("macros", [])
    risky = False
    for _nm, val in found:
        proc = val.split("!")[-1]
        mod, _, sub = proc.rpartition(".")
        for m in macros:
            if m.get("type") == "vba" and (not mod or m.get("name", "").lower() == mod.lower()):
                if re.search(rf"(?im)^\s*(?:Public\s+|Private\s+)?Sub\s+{re.escape(sub)}\b", m.get("source_code") or ""):
                    m.setdefault("click_triggers", []).append(sub)
                    risky = risky or bool(m.get("exec_evidence")) or bool(_doc_vba_xlm_build(m.get("source_code") or ""))
    ctx.document.setdefault("shape_macros", []).extend({"part": nm, "macro": val} for nm, val in found[:50])
    for nm, val in found[:5]:
        _doc_add_lure(ctx, "clickable_shape_macro", f"shape runs macro {val}", nm)
    ctx.add_finding("doc_shape_macro", "Picture / shape runs a macro when clicked", "medium" if risky else "low",
                    15 if risky else 5, ", ".join(v for _, v in found[:5]), ["T1204.002", "T1137"],
                    found[0][0], "delivery")


def _doc_ppt(ctx: AnalysisContext, layer: Layer, pkg: _DocPkg, rels: list[dict]) -> int:
    """Slides: hyperlinks with run text, lure text. Returns visible text length."""
    rels_by_source: dict[str, dict[str, dict]] = {}
    for r in rels:
        rels_by_source.setdefault(r["source"], {})[r["id"]] = r
    total = 0
    for part in sorted(pkg.names("ppt/slides/", ".xml"))[:500]:
        root = _doc_xml(pkg.get(part))
        if root is None:
            continue
        text = _doc_text_of(root)
        total += len(text)
        srels = rels_by_source.get(part, {})
        for run in root.iter():
            if _doc_ln(run.tag) not in ("r", "cNvPr"):
                continue
            for h in run.iter():
                if _doc_ln(h.tag) not in ("hlinkClick", "hlinkMouseOver"):
                    continue
                rid = _doc_attr(h, "id")
                if not rid or rid not in srels:
                    continue
                target = srels[rid]["target"]
                disp = _doc_text_of(run) if _doc_ln(run.tag) == "r" else (_doc_attr(run, "descr") or _doc_attr(run, "name") or "")
                link = _doc_add_link(ctx, disp, target, "hyperlink" if _doc_ln(h.tag) == "hlinkClick" else "mouseover", part)
                _doc_add_target_ioc(ctx, target, f"hyperlink in {part}")
                _doc_protocol_check(ctx, target, f"hyperlink in {part}")
                if link["mismatch"]:
                    _doc_flag_mismatch(ctx, link, part)
                if _doc_ln(h.tag) == "hlinkMouseOver":
                    ctx.add_finding("doc_ppt_mouseover", "PowerPoint mouse-over action link", "medium", 20,
                                    defang(target[:200], "url"), ["T1204.001"], part, "delivery")
        for m in _DOC_LURE_RE.finditer(text[:100000]):
            _doc_add_lure(ctx, "enable_content", m.group(0), part)
            break
        _doc_add_url_iocs(ctx, text, f"text in {part}")
    return total


# External relationship classifier (research item 23).  Sources: Elastic Security
# Labs "Vulnerability summary: Follina" (2022) and Rapid7's CVE-2022-30190
# analysis: an external oleObject pointing at HTML with an ms-msdt: URI needs
# no macros.  Targets are recorded, never fetched.
def _doc_rel_scheme(target: str) -> str:
    """URI scheme of a relationship target ('unc' for \\\\host paths, 'relative' otherwise)."""
    t = (target or "").strip()
    if t.startswith("\\\\"):
        return "unc"
    m = re.match(r"(?i)^([a-z][a-z0-9+.\-]{1,30}):", t)
    if m and len(m.group(1)) > 1:
        return m.group(1).lower()
    return "relative"


def _doc_package_handlers(ctx: AnalysisContext, pkg: "_DocPkg") -> None:
    """ms-msdt: / search-ms: / mhtml: anywhere in the package (not only in _rels)."""
    for nm, blob in pkg.parts.items():
        if not blob or len(blob) > _DOC_MAX_XML_BYTES:
            continue
        txt = blob.decode("utf-8", "replace") if not blob.startswith(b"\xff\xfe") else blob.decode("utf-16-le", "replace")
        for m in re.finditer(r"(?i)\b(ms-msdt|search-ms|mhtml):[^\s\"'<>]{0,400}", txt[: LIMITS["max_regex_input"]]):
            _doc_protocol_check(ctx, m.group(0), f"{m.group(1).lower()}: URI in {nm}")
            _doc_add_struct(ctx, nm, "protocol_handler", len(m.group(0)), m.group(0)[:200])
            break


def _doc_ext_rels(ctx: AnalysisContext, rels: list[dict]) -> None:
    """External relationships: remote templates, external OLE objects, frames, handlers, UNC."""
    for r in rels:
        if not r["external"]:
            continue
        rtype, target, loc = r["type"], r["target"], r["rels"]
        source = f"{rtype} relationship in {loc}"
        scheme = _doc_rel_scheme(target)
        _doc_add_struct(ctx, f"{loc}#{r['id']}", "external_relationship", len(target),
                        f"type={rtype} scheme={scheme} target={defang(target[:200], 'url')}")
        if rtype == "hyperlink" and scheme in ("http", "https", "mailto", "relative", "ftp"):
            ctx.add_finding("doc_external_hyperlink", "External hyperlink relationship", "info", 0,
                            defang(target[:200], "url"), [], source, "document")
        kind = {"attachedTemplate": "remote_template", "oleObject": "external_ole", "frame": "frame",
                "subDocument": "subdocument", "image": "remote_image", "hyperlink": "hyperlink",
                "externalLinkPath": "external_workbook"}.get(rtype, rtype or "external")
        if rtype != "hyperlink":
            _doc_add_link(ctx, "", target, kind, loc)
        _doc_add_target_ioc(ctx, target, source)
        proto = _doc_protocol_check(ctx, target, source)
        remote = bool(re.match(r"(?i)^(https?|ftp)://|^\\\\|^file:", target))
        if rtype == "attachedTemplate" and (remote or proto):
            ctx.add_finding("doc_remote_template", "Remote template injection (external attachedTemplate)",
                            "high", 45, f"Template loaded from {defang(target[:300], 'url')}",
                            ["T1221", "T1566.001"], source, "delivery")
        elif rtype == "oleObject":
            ctx.add_finding("doc_external_ole", "External OLE object link (loaded when the document opens)",
                            "high", 35, defang(target[:300], "url"), ["T1221", "T1203"], source, "delivery")
        elif rtype == "frame" and remote:
            ctx.add_finding("doc_external_frame", "External frame loaded from a remote location",
                            "high", 30, defang(target[:300], "url"), ["T1221"], source, "delivery")
        elif rtype == "subDocument" and remote:
            ctx.add_finding("doc_external_subdocument", "Remote sub-document reference", "medium", 25,
                            defang(target[:300], "url"), ["T1221"], source, "delivery")
        elif rtype == "image" and remote:
            ctx.add_finding("doc_remote_image", "Remote image reference (tracking / content fetch)",
                            "low", 10, defang(target[:300], "url"), ["T1221"], source, "network")


def _doc_ooxml_analyze(ctx: AnalysisContext, layer: Layer, data: bytes, pkg: _DocPkg,
                       flavor: str = "ooxml") -> list[Child]:
    """Full OOXML / Flat-OPC analysis."""
    children: list[Child] = []
    subtype = _doc_ooxml_subtype(pkg)
    md = ctx.document.setdefault("metadata", {})
    md.setdefault("format", subtype if flavor == "ooxml" else f"flat-opc {subtype}")
    layer.notes.append(f"{'Flat OPC ' if flavor != 'ooxml' else ''}OOXML package: {subtype}")
    layer.notes.extend(pkg.notes[:20])
    for nm in sorted(pkg.sizes):
        note = ""
        low = nm.lower()
        if low.endswith("vbaproject.bin"):
            note = "VBA project"
        elif "/embeddings/" in low:
            note = "embedded object"
        elif "/activex/" in low:
            note = "ActiveX"
        elif "/media/" in low:
            note = "media"
        elif low.startswith("xl/macrosheets/"):
            note = "XLM macro sheet"
        _doc_add_struct(ctx, nm, pkg.ctypes.get(nm, "part"), pkg.sizes.get(nm, 0), note)
    _doc_metadata_ooxml(ctx, pkg)
    rels = _doc_rels(pkg)
    _doc_ext_rels(ctx, rels)
    _doc_package_handlers(ctx, pkg)
    rels_by_source: dict[str, dict[str, dict]] = {}
    for r in rels:
        rels_by_source.setdefault(r["source"], {})[r["id"]] = r
    text_len = 0
    # Word parts
    word_parts = [n for n in pkg.parts if re.match(
        r"(?i)^word/(document|header\d*|footer\d*|footnotes|endnotes|comments|glossary/document)\.xml$", n)]
    for part in word_parts:
        kids, tl = _doc_word_part(ctx, layer, pkg, part, rels_by_source)
        children += kids
        text_len += tl
    if subtype.startswith("xl") or pkg.get("xl/workbook.xml") is not None or pkg.get("xl/workbook.bin") is not None:
        children += _doc_excel(ctx, layer, pkg, data, subtype, rels)
    if pkg.get("ppt/presentation.xml") is not None:
        text_len += _doc_ppt(ctx, layer, pkg, rels)
    # customUI callbacks (onLoad macros in ribbon XML)
    for nm in pkg.names("customui/"):
        txt = (pkg.get(nm) or b"").decode("utf-8", "replace")
        m = re.search(r'onLoad="([^"]+)"', txt)
        if m:
            _doc_add_struct(ctx, nm, "customUI", len(txt), f"onLoad callback {m.group(1)}")
            ctx.add_finding("doc_customui_onload", "Ribbon customUI onLoad callback (macro auto-exec)",
                            "medium", 20, m.group(1)[:100], ["T1137", "T1204.002"], nm, "delivery")
    # Embedded objects, ActiveX, media
    images: list[tuple[str, bytes]] = []
    for nm, blob in list(pkg.parts.items()):
        low = nm.lower()
        if len(children) >= LIMITS["max_children_per_layer"]:
            layer.notes.append("children limit reached; remaining embedded objects skipped")
            break
        if "/embeddings/" in low and blob:
            where = f"embedded object {nm}"
            if blob.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
                children += _doc_ole_blob(ctx, layer, blob, nm.rsplit("/", 1)[-1], where)
            else:
                children.append(_doc_emit_embedded(ctx, layer, blob, nm.rsplit("/", 1)[-1], where))
        elif "/activex/" in low and low.endswith(".xml"):
            _doc_activex(ctx, blob, nm)
        elif "/media/" in low and blob:
            if _doc_image_type(blob):
                images.append((nm, blob))
    for nm, blob in images[:_DOC_MAX_IMAGES]:
        ch = _doc_image_child(ctx, layer, blob, nm, f"image {nm}")
        if ch:
            children.append(ch)
    if len(images) > _DOC_MAX_IMAGES:
        layer.notes.append(f"{len(images) - _DOC_MAX_IMAGES} more images not extracted (limit)")
    if word_parts or pkg.get("ppt/presentation.xml") is not None:
        big = [b for _, b in images if len(b) >= 20000]
        if images and len(images) <= 3 and big and text_len < 200:
            _doc_add_lure(ctx, "image_only", f"{len(images)} image(s), {text_len} chars of text: "
                          "image-only document (possible blurred-document lure)", "document body")
            ctx.add_finding("doc_image_lure", "Image-only document (blurred / fake-preview lure)", "low", 10,
                            "", ["T1204.002", "T1566.001"], "document body", "phishing")
    # VBA
    if any(n.lower().endswith("vbaproject.bin") for n in pkg.parts) or flavor != "ooxml" or \
            b"vbaProject" in data[:4096] or subtype.endswith("m"):
        children += _doc_vba(ctx, layer, data, layer.name or f"document.{subtype}")
        _doc_shape_macros(ctx, pkg)
        children += _doc_vba_xlm_rebuild(ctx, layer, pkg, rels)
    return children


# --- OLE (doc/xls/ppt) ---------------------------------------------------------------------

def _doc_ole_metadata(ctx: AnalysisContext, ole: Any) -> None:
    md = ctx.document.setdefault("metadata", {})
    try:
        meta = ole.get_metadata()
    except Exception:  # noqa: BLE001
        return
    mapping = {"author": "author", "last_saved_by": "last_modified_by", "create_time": "created",
               "last_saved_time": "modified", "template": "template", "company": "company",
               "title": "title", "subject": "subject", "creating_application": "application",
               "num_pages": "pages", "revision_number": "revision", "keywords": "keywords",
               "comments": "description", "manager": "manager", "category": "category",
               "last_printed": "last_printed", "language": "language", "codepage": "codepage"}
    for attr, key in mapping.items():
        val = getattr(meta, attr, None)
        if val is None or val == b"" or val == "":
            continue
        if isinstance(val, bytes):
            val = val.decode("cp1252", "replace").strip("\x00 ")
        elif isinstance(val, _dt.datetime):
            val = val.replace(microsecond=0).isoformat()
        md.setdefault(key, str(val)[:500])
    tmpl = md.get("template", "")
    if re.match(r"(?i)^(https?://|\\\\)", tmpl):
        _doc_add_target_ioc(ctx, tmpl, "template name in OLE SummaryInformation")


_DOC_MSI_CLSIDS = ("000C1084-0000-0000-C000-000000000046", "000C1086-0000-0000-C000-000000000046",
                   "000C1082-0000-0000-C000-000000000046")


def _doc_is_msi(ole: Any, streams: list[str] | None = None) -> bool:
    """Windows Installer database: MSI/MSP/MST root CLSID or the encoded '!_StringPool' table."""
    with contextlib.suppress(Exception):
        if (ole.root.clsid or "").upper() in _DOC_MSI_CLSIDS:
            return True
    names = streams if streams is not None else ["/".join(e) for e in ole.listdir()]
    # U+4840 is the MSI table-name prefix ('!'); no other OLE format uses that code point.
    return sum(1 for n in names if n.startswith("\u4840")) >= 2


_DOC_OLE_FIELD_RE = re.compile(r"\x13\s*((?:HYPERLINK|INCLUDEPICTURE|INCLUDETEXT|DDEAUTO|DDE|QUOTE)\b[^\x13\x14\x15]{0,2000})", re.I)


def _doc_ole_analyze(ctx: AnalysisContext, layer: Layer, data: bytes) -> list[Child]:
    olefile_mod = _doc_import("olefile")
    if olefile_mod is None:
        layer.notes.append("olefile unavailable")
        return []
    try:
        ole = olefile_mod.OleFileIO(data)
    except Exception as exc:  # noqa: BLE001
        layer.notes.append(f"not a parseable OLE file: {exc}")
        return []
    children: list[Child] = []
    try:
        streams = ["/".join(e) for e in ole.listdir(streams=True, storages=False)]
        low = {s.lower() for s in streams}
        if any(s.startswith("__substg1.0_") for s in low) or "__properties_version1.0" in low:
            msg = service("documents_msg_extract")
            ole.close()
            return list(msg(ctx, layer) or []) if msg else []
        if _doc_is_msi(ole, streams):
            msi = service("documents_msi_extract")
            kids = None
            if msi is not None:
                _doc_ole_metadata(ctx, ole)
                ole.close()
                kids = msi(ctx, layer)
            if kids is not None:
                layer.notes.append("Windows Installer database (MSI)")
                return list(kids)[: LIMITS["max_children_per_layer"]]
            ole = olefile_mod.OleFileIO(data)
        enc = _doc_handle_encryption(ctx, layer, data)
        if enc is not None:
            return enc
        if not ctx.document.get("encryption"):
            ctx.document["encryption"] = {"encrypted": False, "method": "", "password_used": None}
        kind = ("Word" if "worddocument" in low else "Excel" if low & {"workbook", "book"} else
                "PowerPoint" if "powerpoint document" in low else "Visio" if "visiodocument" in low else
                "Publisher" if "quill/quilldoc" in low else "OLE")
        ctx.document.setdefault("metadata", {}).setdefault("format", f"OLE2 {kind}")
        layer.notes.append(f"OLE2 compound file ({kind})")
        for e in ole.listdir(streams=True, storages=True)[:5000]:
            p = "/".join(e)
            try:
                is_stream = ole.get_type(e) == 2
                size = ole.get_size(e) if is_stream else 0
            except Exception:  # noqa: BLE001
                continue
            note = ""
            pl = p.lower()
            if pl.endswith("vba/dir"):
                note = "VBA project"
            elif pl.endswith("\x01ole10native"):
                note = "OLE package"
            elif pl.endswith("equation native"):
                note = "Equation Editor"
            elif pl.startswith(("objectpool/", "mbd")):
                note = "embedded object storage"
            _doc_add_struct(ctx, p.replace("\x01", "\\x01").replace("\x05", "\\x05"),
                            "stream" if is_stream else "storage", size, note)
        _doc_ole_metadata(ctx, ole)
        children += _doc_ole_objects(ctx, layer, ole, layer.name or "OLE document")
        # Field codes (HYPERLINK / INCLUDEPICTURE / DDE) from the Word text stream.
        if "worddocument" in low:
            try:
                wd = ole.openstream("WordDocument").read(LIMITS["max_regex_input"])
            except Exception:  # noqa: BLE001
                wd = b""
            fields = []
            for txt in (wd.decode("latin-1"), wd.decode("utf-16-le", "replace")):
                for m in _DOC_OLE_FIELD_RE.finditer(txt):
                    fields.append({"instr": m.group(1).strip(), "result": ""})
            children += _doc_field_analysis(ctx, layer, fields[:500], "WordDocument stream")
            if not any(d.get("location") == "WordDocument stream" for d in ctx.document.get("dde", [])):
                msodde = _doc_import("oletools.msodde")
                if msodde is not None and len(data) < 20 * 1024 * 1024:
                    with contextlib.suppress(Exception):
                        found = msodde.process_doc(ole) or ""
                        flist = [{"instr": f.strip(), "result": ""} for f in found.splitlines() if f.strip()]
                        children += _doc_field_analysis(ctx, layer, flist, "WordDocument stream (msodde)")
            for m in _DOC_LURE_RE.finditer(wd.decode("latin-1") + " " + wd.decode("utf-16-le", "replace")):
                _doc_add_lure(ctx, "enable_content", m.group(0), "WordDocument stream")
                ctx.add_finding("doc_lure_enable", "Social-engineering lure ('Enable Content / Editing')",
                                "medium", 15, m.group(0)[:120], ["T1204.002", "T1566.001"],
                                "WordDocument stream", "phishing")
                break
            _doc_add_url_iocs(ctx, wd.decode("latin-1") + "\n" + wd.decode("utf-16-le", "replace"),
                              "text in WordDocument stream")
        # Excel: BOUNDSHEET states, Auto_Open names, XLM.
        for wb_name in ("Workbook", "Book"):
            if ole.exists(wb_name):
                try:
                    wb = ole.openstream(wb_name).read(_DOC_MAX_PART_BYTES)
                except Exception:  # noqa: BLE001
                    wb = b""
                sheets, names = _doc_biff_sheets(wb)
                for s in sheets:
                    _doc_add_struct(ctx, f"{wb_name}:{s['sheet']}", s["type"], 0, s["state"])
                children += _doc_xlm(ctx, layer, data, "xls", sheets, names, f"{wb_name} stream")
                break
        # Images in Data / Pictures streams
        nimg = 0
        for sname in ("Data", "Pictures", "Workbook"):
            if not ole.exists(sname) or nimg >= _DOC_MAX_IMAGES:
                continue
            with contextlib.suppress(Exception):
                blob = ole.openstream(sname).read(_DOC_MAX_PART_BYTES)
                for i, img in enumerate(_doc_carve_images(blob, _DOC_MAX_IMAGES - nimg)):
                    ch = _doc_image_child(ctx, layer, img, f"{sname}/image{i + 1}.{_doc_image_type(img)}",
                                          f"image in OLE {sname} stream")
                    if ch:
                        children.append(ch)
                        nimg += 1
    finally:
        with contextlib.suppress(Exception):
            ole.close()
    children += _doc_vba(ctx, layer, data, layer.name or "document.doc")
    return children[: LIMITS["max_children_per_layer"]]


# --- RTF ----------------------------------------------------------------------------------------

def _doc_rtf_obfuscation(data: bytes) -> list[str]:
    """Header and \\objdata obfuscation tricks used by RTF exploit builders."""
    notes: list[str] = []
    head = data[:16]
    if not head.startswith(b"{\\rtf1"):
        notes.append(f"non-standard RTF header {head[:8]!r} (Word only requires '{{\\rt')")
    for m in re.finditer(rb"\\objdata\b", data[: 64 * 1024 * 1024]):
        seg = data[m.end(): m.end() + 200000]
        depth, end = 1, len(seg)
        for i, b in enumerate(seg):
            if b == 0x7B:
                depth += 1
            elif b == 0x7D:
                depth -= 1
                if depth == 0:
                    end = i
                    break
        body = seg[:end]
        junk = re.sub(rb"[0-9A-Fa-f\s]", b"", body)
        tricks = []
        if re.search(rb"\{\\\*\\[a-z]", body):
            tricks.append("nested {\\* } destinations")
        if b"\\bin" in body:
            tricks.append("\\bin raw data")
        if re.search(rb"\\'[0-9a-fA-F]{2}", body):
            tricks.append("\\'hh escapes")
        if re.search(rb"\\[a-zA-Z]+-?\d*", body):
            tricks.append("control words inside hex")
        if len(junk) > 32:
            tricks.append(f"{len(junk)} non-hex junk bytes")
        if tricks:
            notes.append("obfuscated \\objdata: " + ", ".join(tricks))
        if len(notes) > 10:
            break
    if b"\\objupdate" in data:
        notes.append("\\objupdate forces the embedded object to load on open")
    return notes


def _doc_rtf_metadata(ctx: AnalysisContext, data: bytes) -> None:
    md = ctx.document.setdefault("metadata", {})
    info = re.search(rb"\{\\info(.{0,8000}?)\}\s*(?:\{\\|\\)", data[:200000], re.S)
    blob = info.group(1) if info else data[:20000]
    for tag, key in ((b"author", "author"), (b"operator", "last_modified_by"), (b"title", "title"),
                     (b"subject", "subject"), (b"company", "company"), (b"manager", "manager"),
                     (b"keywords", "keywords"), (b"doccomm", "description")):
        m = re.search(rb"\{\\" + tag + rb"\s+([^{}]{1,300})\}", blob)
        if m:
            md.setdefault(key, m.group(1).decode("cp1252", "replace").strip())
    for tag, key in ((b"creatim", "created"), (b"revtim", "modified")):
        m = re.search(rb"\{\\" + tag + rb"\\yr(\d+)\\mo(\d+)\\dy(\d+)(?:\\hr(\d+))?(?:\\min(\d+))?", blob)
        if m:
            y, mo, d, h, mi = (int(x) if x else 0 for x in m.groups())
            md.setdefault(key, f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:00")
    m = re.search(rb"\\deflang(\d+)", data[:4096])
    if m:
        md.setdefault("language", f"LCID {int(m.group(1))}")
    md.setdefault("format", "RTF")


def _doc_rtf_analyze(ctx: AnalysisContext, layer: Layer, data: bytes) -> list[Child]:
    children: list[Child] = []
    src = _doc_source(layer)
    _doc_rtf_metadata(ctx, data)
    for n in _doc_rtf_obfuscation(data):
        layer.notes.append(n)
        ctx.add_finding("rtf_obfuscation", "Obfuscated RTF (malformed header / junk in \\objdata)", "medium",
                        25, n, ["T1027"], src, "obfuscation")
    # remote template ({\*\template URL})
    for m in re.finditer(rb"\{\\\*\\template\s+([^{}]{4,2000})\}", data[:LIMITS["max_regex_input"]]):
        target = m.group(1).decode("latin-1").strip()
        target = re.sub(r"\\'([0-9a-fA-F]{2})", lambda x: chr(int(x.group(1), 16)), target)
        _doc_add_link(ctx, "", target, "remote_template", "RTF \\template")
        _doc_add_target_ioc(ctx, target, "RTF \\template control word")
        _doc_protocol_check(ctx, target, "RTF \\template control word")
        if re.match(r"(?i)^(https?|ftp)://|^\\\\|^file:", target):
            ctx.add_finding("doc_remote_template", "Remote template injection (external attachedTemplate)",
                            "high", 45, f"RTF \\template {defang(target[:300], 'url')}",
                            ["T1221", "T1566.001"], "RTF \\template control word", "delivery")
    # OLE objects
    rtfobj = _doc_import("oletools.rtfobj")
    objs = []
    if rtfobj is not None:
        try:
            with _DOC_IO_LOCK, contextlib.redirect_stderr(io.StringIO()):
                p = rtfobj.RtfObjParser(data)
                p.parse()
            objs = p.objects
        except Exception as exc:  # noqa: BLE001
            layer.notes.append(f"rtfobj failed: {type(exc).__name__}: {exc}")
    for i, o in enumerate(objs[:200]):
        loc = f"RTF object #{i + 1} at offset 0x{(o.start or 0):X}"
        cls = (o.class_name or b"")
        cls_s = cls.decode("latin-1", "replace").rstrip("\x00") if isinstance(cls, bytes) else str(cls)
        _doc_add_struct(ctx, loc, "rtf_object", len(o.rawdata or b""),
                        f"class {cls_s or '-'}{' package ' + str(o.filename) if o.is_package else ''}")
        if o.is_package and o.olepkgdata:
            fname = o.filename or f"rtf_object_{i + 1}.bin"
            note = f"OLE Package: {fname} (source path {o.src_path or '-'}, temp {o.temp_path or '-'})"
            ctx.add_finding("doc_ole_package", "Embedded OLE Package object", "medium", 20, note,
                            ["T1204.002", "T1027.009"], loc, "delivery")
            children.append(_doc_emit_embedded(ctx, layer, bytes(o.olepkgdata), fname,
                                               f"OLE package {fname} in {loc}", technique="RTF object extraction",
                                               engine="rtfobj", note=note))
        elif o.is_ole and o.oledata:
            clsid = (o.clsid or "").upper()
            if cls_s.lower().startswith("equation") or clsid in _DOC_EQUATION_CLSIDS:
                notes: list[str] = []
                olefile_mod = _doc_import("olefile")
                if olefile_mod is not None and bytes(o.oledata[:8]) == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                    with contextlib.suppress(Exception):
                        eole = olefile_mod.OleFileIO(bytes(o.oledata))
                        for e in eole.listdir():
                            if e[-1].lower() == "equation native":
                                notes += _doc_equation_check(eole.openstream(e).read())
                        eole.close()
                if not notes:
                    notes = _doc_equation_check(bytes(o.oledata))
                _doc_flag_equation(ctx, loc, notes)
                ctx.document.setdefault("embedded", []).append({
                    "name": f"Equation object #{i + 1}", "type": "equation", "size": len(o.oledata),
                    "sha256": sha256_hex(bytes(o.oledata)), "source": loc, "layer_id": None})
            else:
                children += _doc_ole_blob(ctx, layer, bytes(o.oledata), f"rtf_object_{i + 1}_{cls_s or 'ole'}", loc)
        elif o.rawdata and len(o.rawdata) >= 64:
            children.append(_doc_emit_embedded(ctx, layer, bytes(o.rawdata), f"rtf_objdata_{i + 1}.bin", loc,
                                               technique="RTF object extraction", engine="rtfobj",
                                               note="raw \\objdata (not an OLE 1.0 object)"))
    if b"\\objdata" in data and not objs:
        layer.notes.append("\\objdata present but rtfobj extracted nothing")
    # fields (DDE / HYPERLINK / INCLUDEPICTURE)
    msodde = _doc_import("oletools.msodde")
    if msodde is not None:
        with contextlib.suppress(Exception):
            fp = msodde.RtfFieldParser(data)
            fp.parse()
            flist = [{"instr": f.decode("latin-1", "replace").strip(), "result": ""} for f in fp.fields[:1000]]
            children += _doc_field_analysis(ctx, layer, flist, "RTF field")
    # images (\pict with png/jpeg blips)
    nimg = 0
    for m in re.finditer(rb"\\(pngblip|jpegblip)", data[:LIMITS["max_regex_input"]]):
        if nimg >= _DOC_MAX_IMAGES:
            break
        seg = data[m.end(): m.end() + 32 * 1024 * 1024]
        end = seg.find(b"}")
        hexpart = re.sub(rb"\\[a-z]+-?\d*\s?|[^0-9A-Fa-f]", b"", seg[:end if end > 0 else len(seg)])
        if len(hexpart) & 1:
            hexpart = hexpart[:-1]
        with contextlib.suppress(binascii.Error, ValueError):
            img = binascii.unhexlify(hexpart)
            ch = _doc_image_child(ctx, layer, img, f"rtf/pict{nimg + 1}.{_doc_image_type(img) or 'bin'}",
                                  "image in RTF \\pict")
            if ch:
                children.append(ch)
                nimg += 1
    # lure text + URLs in plain text
    plain = re.sub(rb"\\[a-z]+-?\d* ?|[{}]|\\'[0-9a-f]{2}", b" ", data[:4 * 1024 * 1024]).decode("latin-1")
    for m in _DOC_LURE_RE.finditer(plain):
        _doc_add_lure(ctx, "enable_content", m.group(0), "RTF text")
        break
    _doc_add_url_iocs(ctx, plain, "text in RTF")
    return children[: LIMITS["max_children_per_layer"]]


# --- OneNote --------------------------------------------------------------------------------
# OneNote carving (research item 22).  Sources: D. Stevens, SANS ISC diary 29494
# "Detecting (Malicious) OneNote Files" (2023) and Unit 42 "Payloads in
# Malicious OneNote Samples": every embedded file follows the
# FileDataStoreObject GUID {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}; data starts at
# GUID+36 (16 GUID + 8 cbLength + 4 unused + 8 reserved).  Stevens' heuristic:
# (GUID count) - (benign image headers) > 0 means a non-image embedded file.


def _doc_onenote_is_image(blob: bytes) -> bool:
    """PNG / JPEG / GIF / BMP / EMF headers (the benign OneNote attachments)."""
    return bool(_doc_image_type(blob)) or (blob[:4] == b"\x01\x00\x00\x00" and blob[40:44] == b" EMF")


def _doc_onenote_stevens(data: bytes) -> tuple[int, int]:
    """(FileDataStoreObject GUID count, image blob count)."""
    files = _doc_onenote_files(data, limit=10000)
    return data.count(_DOC_ONENOTE_FDSO), sum(1 for _, b in files if _doc_onenote_is_image(b))

def _doc_onenote_files(data: bytes, limit: int = 100) -> list[tuple[int, bytes]]:
    """FileDataStoreObject blobs: header GUID, uint64 cbLength, 4+8 reserved, data."""
    out: list[tuple[int, bytes]] = []
    pos = 0
    while len(out) < limit:
        i = data.find(_DOC_ONENOTE_FDSO, pos)
        if i < 0 or i + 36 > len(data):
            break
        size = struct.unpack_from("<Q", data, i + 16)[0]
        start = i + 36
        if 0 < size <= min(LIMITS["max_layer_bytes"], len(data) - start):
            out.append((i, data[start: start + size]))
            pos = start + size
        else:
            pos = i + 16
    return out


def _doc_onenote_analyze(ctx: AnalysisContext, layer: Layer, data: bytes) -> list[Child]:
    children: list[Child] = []
    ctx.document.setdefault("metadata", {}).setdefault("format", "OneNote section")
    files = _doc_onenote_files(data)
    utf16 = data.decode("utf-16-le", "replace") if len(data) < 64 * 1024 * 1024 else ""
    names = []
    for m in re.finditer(r"[\w\-().\[\]]{1,120}\.(?:exe|dll|hta|bat|cmd|js|jse|vbs|vbe|wsf|ps1|lnk|chm|"
                         r"iso|img|zip|msi|scr|docm|xlsm|pdf|one|url)\b", utf16, re.I):
        nm = m.group(0).strip()
        if nm not in names:
            names.append(nm)
    if names:
        layer.notes.append("file names referenced in the notebook: " + ", ".join(names[:20]))
    plain_files = [b for _, b in files if not _doc_image_type(b)]
    exec_names = [n for n in names if os.path.splitext(n.lower())[1] in _DOC_EXEC_EXT]
    name_queue = list(exec_names) if len(exec_names) == len(plain_files) else []
    for k, (off, blob) in enumerate(files):
        t = _doc_magic_type(blob)
        hint = ""
        if not _doc_image_type(blob) and name_queue:
            hint = name_queue.pop(0)
        elif not _doc_image_type(blob):
            hint = next((n for n in names if os.path.splitext(n)[1].lower().lstrip(".") == t), "")
        fname = hint or f"onenote_file_{k + 1}.{t if t not in ('text', 'binary') else 'bin'}"
        _doc_add_struct(ctx, f"FileDataStoreObject #{k + 1} @0x{off:X}", t, len(blob), fname)
        if _doc_image_type(blob):
            ch = _doc_image_child(ctx, layer, blob, fname, f"image in OneNote FileDataStoreObject #{k + 1}")
            if ch:
                children.append(ch)
            continue
        children.append(_doc_emit_embedded(ctx, layer, blob, fname,
                                           f"OneNote embedded file #{k + 1}", technique="OneNote embedded file extraction",
                                           engine="documents"))
    if not files:
        refinery = _doc_import("refinery")
        if refinery is not None and _doc_import("pyOneNote") is not None:
            with contextlib.suppress(Exception):
                from refinery.units.formats.office.xtone import xtone as _xtone  # noqa: PLC0415
                for i, chunk in enumerate(data | _xtone()):
                    if i >= 100:
                        break
                    path = str(chunk.meta.get("path", f"onenote_{i}"))
                    children.append(_doc_emit_embedded(ctx, layer, bytes(chunk), path,
                                                       f"OneNote embedded file {path}", engine="binref:xtone"))
    n_guid, n_img = _doc_onenote_stevens(data)
    if n_guid - n_img > 0:
        ctx.add_finding("onenote_non_image_file", "OneNote section embeds non-image files", "medium", 20,
                        f"{n_guid} FileDataStoreObject(s), {n_img} image(s) (Stevens heuristic)",
                        ["T1027.009", "T1566.001"], _doc_source(layer), "delivery")
    for c in children:
        if c.kind != "image" and (c.data[:2] == b"MZ" or re.search(rb"(?i)<HTA:APPLICATION", c.data[:65536])):
            ctx.add_finding("onenote_embedded_script", "OneNote notebook embeds scripts/executables behind a lure",
                            "high", 40, f"{c.name}: {'MZ executable' if c.data[:2] == b'MZ' else 'HTA application'}",
                            ["T1204.002", "T1566.001", "T1027.009"], _doc_source(layer), "delivery")
    risky = [c for c in children if c.kind != "image" and (
        _doc_is_pe(c.data) or os.path.splitext(c.name.lower())[1] in _DOC_EXEC_EXT or
        _doc_magic_type(c.data) in ("text", "lnk", "chm"))]
    if risky:
        ctx.add_finding("onenote_embedded_script", "OneNote notebook embeds scripts/executables behind a lure",
                        "high", 40, ", ".join(c.name for c in risky[:5]), ["T1204.002", "T1566.001", "T1027.009"],
                        _doc_source(layer), "delivery")
    for m in re.finditer(r"(?i)double[\s-]*click|click\s+(?:to\s+)?(?:view|open)|open\s+the\s+attachment", utf16):
        _doc_add_lure(ctx, "click_lure", m.group(0), "OneNote page text")
        break
    return children[: LIMITS["max_children_per_layer"]]


# --- Flat OPC / Word 2003 XML / SpreadsheetML 2003 -----------------------------------------------

def _doc_flat_analyze(ctx: AnalysisContext, layer: Layer, data: bytes) -> list[Child]:
    head = data[:65536]
    if b"schemas.microsoft.com/office/2006/xmlPackage" in head or b"<pkg:package" in head:
        pkg = _DocPkg.from_flatopc(data)
        if pkg.parts:
            return _doc_ooxml_analyze(ctx, layer, data, pkg, flavor="flatopc")
    children: list[Child] = []
    root = _doc_xml(data)
    if root is None:
        layer.notes.append("XML document could not be parsed")
        return _doc_vba(ctx, layer, data, layer.name or "document.xml")
    if b"urn:schemas-microsoft-com:office:spreadsheet" in head:
        ctx.document.setdefault("metadata", {}).setdefault("format", "SpreadsheetML 2003")
        formulas = []
        sheets = []
        names = []
        for el in root.iter():
            ln = _doc_ln(el.tag)
            if ln == "Worksheet":
                vis = "visible"
                for sub in el.iter():
                    if _doc_ln(sub.tag) == "Visible" and sub.text:
                        vis = {"SheetHidden": "hidden", "SheetVeryHidden": "veryHidden"}.get(sub.text.strip(), vis)
                sheets.append({"sheet": _doc_attr(el, "Name") or "", "state": vis, "type": "worksheet"})
            elif ln == "NamedRange":
                names.append({"name": _doc_attr(el, "Name") or "", "ref": _doc_attr(el, "RefersTo") or ""})
            elif ln == "Cell" and _doc_attr(el, "Formula"):
                formulas.append(f"CELL:{len(formulas) + 1}, {_doc_attr(el, 'Formula')}")
        for s in sheets:
            if s["state"] != "visible":
                _doc_add_lure(ctx, "hidden_sheet", f"worksheet '{s['sheet']}' is {s['state']}", "SpreadsheetML")
        autos = [n for n in names if re.match(r"(?i)^(_xlnm\.)?auto_open", n["name"])]
        if formulas and (autos or re.search(r"(?i)\b(EXEC|CALL|REGISTER)\(", "\n".join(formulas))):
            ctx.add_finding("xlm_macros", "Excel 4.0 (XLM) macro formulas", "high", 30,
                            f"{len(formulas)} formulas in SpreadsheetML", ["T1137", "T1059"],
                            _doc_source(layer), "document")
            children.append(Child(data="\n".join(formulas).encode("utf-8", "replace"),
                                  technique="SpreadsheetML formula extraction", engine="documents",
                                  kind="script", lang="xlm", name="SpreadsheetML formulas",
                                  source="SpreadsheetML cells",
                                  meta={"container_nesting": _doc_nesting(ctx, layer)}))
        _doc_add_url_iocs(ctx, data.decode("utf-8", "replace"), "text in SpreadsheetML")
        return children
    # Word 2003 XML
    ctx.document.setdefault("metadata", {}).setdefault("format", "Word 2003 XML")
    for el in root.iter():
        ln = _doc_ln(el.tag)
        if ln == "hlink":
            target = _doc_attr(el, "dest") or ""
            if target:
                link = _doc_add_link(ctx, _doc_text_of(el).strip(), target, "hyperlink", "Word 2003 XML")
                _doc_add_target_ioc(ctx, target, "hyperlink in Word 2003 XML")
                _doc_protocol_check(ctx, target, "hyperlink in Word 2003 XML")
                if link["mismatch"]:
                    _doc_flag_mismatch(ctx, link, "Word 2003 XML")
        elif ln == "binData" and el.text:
            nm = _doc_attr(el, "name") or "bindata"
            with contextlib.suppress(binascii.Error, ValueError):
                blob = base64.b64decode(re.sub(r"\s+", "", el.text))
                ch = _doc_image_child(ctx, layer, blob, nm, f"binData {nm}")
                if ch:
                    children.append(ch)
                elif not nm.lower().endswith(".mso"):
                    children.append(_doc_emit_embedded(ctx, layer, blob, nm.rsplit("/", 1)[-1], f"binData {nm}"))
    children += _doc_field_analysis(ctx, layer, _doc_fields(root), "Word 2003 XML")
    text = _doc_text_of(root)
    for m in _DOC_LURE_RE.finditer(text[:200000]):
        _doc_add_lure(ctx, "enable_content", m.group(0), "Word 2003 XML")
        break
    _doc_add_url_iocs(ctx, text, "text in Word 2003 XML")
    children += _doc_vba(ctx, layer, data, layer.name or "document.xml")
    return children


# --- detectors + extractors ---------------------------------------------------------------------

def _doc_is_ooxml_zip(data: bytes) -> bool:
    if not data.startswith(b"PK"):
        return False
    with contextlib.suppress(Exception), zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = {n.replace("\\", "/").lower() for n in zf.namelist()[:5000]}
        return "[content_types].xml" in names and any(
            n.startswith(("word/", "xl/", "ppt/", "visio/")) for n in names)
    return False


@detector("documents:office", priority=40)
def _doc_detect(data: bytes, filename: str) -> dict | None:
    """Office/RTF/OneNote/Flat-OPC detection by magic bytes."""
    head = data[:8]
    if head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        detail = "OLE2 compound file"
        olefile_mod = _doc_import("olefile")
        if olefile_mod is not None:
            with contextlib.suppress(Exception):
                ole = olefile_mod.OleFileIO(data)
                low = {"/".join(e).lower() for e in ole.listdir()}
                clsid = (ole.root.clsid or "").upper() if ole.root is not None else ""
                is_msi = _doc_is_msi(ole)
                ole.close()
                if any(s.startswith("__substg1.0_") for s in low):
                    return None          # Outlook MSG - containers detector claims it
                if is_msi:
                    sub = {"000C1086-0000-0000-C000-000000000046": "patch (.msp)",
                           "000C1082-0000-0000-C000-000000000046": "transform (.mst)"}.get(clsid, "package (.msi)")
                    return {"kind": "ole", "lang": None, "confidence": 0.97, "detail": f"Windows Installer {sub}"}
                if "encryptioninfo" in low and "encryptedpackage" in low:
                    detail = "encrypted OOXML (ECMA-376) document"
                elif "worddocument" in low:
                    detail = "Word 97-2003 document (.doc)"
                elif low & {"workbook", "book"}:
                    detail = "Excel 97-2003 workbook (.xls)"
                elif "powerpoint document" in low:
                    detail = "PowerPoint 97-2003 presentation (.ppt)"
                if any(s.endswith("vba/dir") for s in low):
                    detail += " with VBA macros"
        return {"kind": "ole", "lang": None, "confidence": 0.95, "detail": detail}
    if data.startswith(b"{\\rt"):
        return {"kind": "rtf", "lang": None, "confidence": 0.95,
                "detail": "RTF document" + ("" if data.startswith(b"{\\rtf1") else " (malformed header)")}
    if data[:16] in (_DOC_ONENOTE_MAGIC, _DOC_ONENOTE_MAGIC2):
        return {"kind": "onenote", "lang": None, "confidence": 0.97, "detail": "OneNote section (.one)"}
    if data.startswith(b"PK") and _doc_is_ooxml_zip(data):
        sub = "ooxml"
        with contextlib.suppress(Exception):
            sub = _doc_ooxml_subtype(_DocPkg.from_zip(data[: 32 * 1024 * 1024]) if len(data) < 4 * 1024 * 1024
                                     else _DocPkg())
        return {"kind": "ooxml", "lang": None, "confidence": 0.96, "detail": f"OOXML {sub}"}
    head4k = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head4k.startswith(b"<?xml") or head4k.startswith(b"<"):
        if b"schemas.microsoft.com/office/2006/xmlPackage" in head4k or b"<pkg:package" in head4k:
            return {"kind": "flatopc", "lang": None, "confidence": 0.95, "detail": "Flat OPC XML package"}
        if b"<w:wordDocument" in head4k:
            return {"kind": "flatopc", "lang": None, "confidence": 0.9, "detail": "Word 2003 XML"}
        if b"urn:schemas-microsoft-com:office:spreadsheet" in head4k:
            return {"kind": "flatopc", "lang": None, "confidence": 0.9, "detail": "SpreadsheetML 2003"}
    return None


def _doc_guard(ctx: AnalysisContext, layer: Layer) -> bool:
    n = _doc_nesting(ctx, layer)
    if n > LIMITS["max_nesting"]:
        layer.notes.append(f"nesting limit {LIMITS['max_nesting']} reached: embedded document not analysed")
        return False
    return True


@extractor("documents:ole", kinds=("ole",), priority=30)
def _doc_extract_ole(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """OLE2 documents (.doc/.xls/.ppt, encrypted OOXML)."""
    if not _doc_guard(ctx, layer):
        return []
    return _doc_ole_analyze(ctx, layer, layer.data)


@extractor("documents:ooxml", kinds=("ooxml",), priority=30)
def _doc_extract_ooxml(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """OOXML packages (docx/docm/xlsx/xlsm/xlsb/pptx/... )."""
    if not _doc_guard(ctx, layer):
        return []
    try:
        pkg = _DocPkg.from_zip(layer.data)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        layer.notes.append(f"OOXML zip unreadable: {exc}")
        return _doc_vba(ctx, layer, layer.data, layer.name or "document")
    if not ctx.document.get("encryption"):
        ctx.document["encryption"] = {"encrypted": False, "method": "", "password_used": None}
    return _doc_ooxml_analyze(ctx, layer, layer.data, pkg)


@provide("documents_ooxml_extract")
def documents_ooxml_extract(ctx: AnalysisContext, layer: Layer) -> list[Child]:
    """Analyse ``layer`` as an OOXML package (used by the ZIP extractor for mis-typed files)."""
    return _doc_extract_ooxml(ctx, layer) or []


@extractor("documents:flatopc", kinds=("flatopc",), priority=30)
def _doc_extract_flat(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Flat OPC, Word 2003 XML and SpreadsheetML 2003 documents."""
    if not _doc_guard(ctx, layer):
        return []
    return _doc_flat_analyze(ctx, layer, layer.data)


@extractor("documents:rtf", kinds=("rtf",), priority=30)
def _doc_extract_rtf(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """RTF documents: OLE objects, obfuscation, fields, remote templates, images."""
    if not _doc_guard(ctx, layer):
        return []
    return _doc_rtf_analyze(ctx, layer, layer.data)


@extractor("documents:onenote", kinds=("onenote",), priority=30)
def _doc_extract_onenote(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """OneNote sections: embedded files (FileDataStoreObject)."""
    if not _doc_guard(ctx, layer):
        return []
    return _doc_onenote_analyze(ctx, layer, layer.data)


@finding_rule("documents: link layers + macro behaviour", priority=40)
def _doc_rule_links(ctx: AnalysisContext) -> None:
    """Fill layer_id of macros/embedded entries and add cross-layer document findings."""
    macros = ctx.document.get("macros", [])
    for lyr in ctx.layers:
        ref = lyr.meta.get("doc_macro_ref")
        if isinstance(ref, int) and 0 <= ref < len(macros) and macros[ref].get("layer_id") is None:
            macros[ref]["layer_id"] = lyr.id
    by_hash = {lyr.sha256: lyr.id for lyr in ctx.layers}
    for e in ctx.document.get("embedded", []):
        if e.get("layer_id") is None and e.get("sha256") in by_hash:
            e["layer_id"] = by_hash[e["sha256"]]
    has_auto = any(m.get("triggers") for m in macros)
    macro_labels = {lyr.label() for lyr in ctx.layers
                    if lyr.kind == "script" and lyr.lang != "text" and lyr.parent is not None}
    macro_urls = [i for (t, _), i in ctx.iocs.items() if t == "url" and any(
        src in macro_labels or src.startswith(("VBA ", "XLM")) for src in i.sources)]
    if has_auto and macro_urls:
        ctx.add_finding("autoexec_download", "Auto-exec macro with network indicators", "high", 35,
                        "An auto-executing macro chain leads to URLs (download / C2).",
                        ["T1204.002", "T1105", "T1059.005"], "macros", "behaviour")
    if ctx.document.get("links") and any(lnk.get("mismatch") for lnk in ctx.document["links"]):
        ctx.add_finding("doc_link_mismatch", "Hyperlink text does not match its real target", "medium", 25,
                        "", ["T1566.002"], "links", "phishing")


# --- selftest helpers (synthetic, benign) ---------------------------------------------------------

def _doc_test_ovba_compress(data: bytes) -> bytes:
    """MS-OVBA 2.4.1 compression (literal-only tokens; valid for every decompressor)."""
    out = bytearray(b"\x01")
    for i in range(0, max(len(data), 1), 4096):
        chunk = data[i:i + 4096]
        body = bytearray()
        for j in range(0, len(chunk), 8):
            part = chunk[j:j + 8]
            body.append(0)          # flag byte: 8 literal tokens
            body += part
        if len(body) + 2 > 4098:   # does not fit a compressed chunk: store raw
            hdr = (4098 - 3) | (0b011 << 12)
            out += struct.pack("<H", hdr) + chunk.ljust(4096, b"\x00")
        else:
            hdr = ((len(body) + 2 - 3) & 0x0FFF) | (0b011 << 12) | 0x8000
            out += struct.pack("<H", hdr) + body
        if not data:
            break
    return bytes(out)


def _doc_test_cfb(streams: dict[str, bytes], root_clsid: bytes = b"\x00" * 16) -> bytes:
    """Minimal OLE/CFB v3 writer (512-byte sectors, mini stream) for synthetic tests.

    ``streams`` maps 'Storage/Sub/Stream' paths to bytes.
    """
    sec = 512
    endofchain, freesect, fatsect = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD
    nodes: list[dict] = [{"name": "Root Entry", "type": 5, "children": [], "data": b"", "clsid": root_clsid}]
    index: dict[str, int] = {"": 0}
    for path, blob in streams.items():
        parts = path.split("/")
        parent = 0
        for k, nm in enumerate(parts):
            key = "/".join(parts[: k + 1])
            if key not in index:
                is_leaf = k == len(parts) - 1
                nodes.append({"name": nm, "type": 2 if is_leaf else 1, "children": [],
                              "data": blob if is_leaf else b"", "clsid": b"\x00" * 16})
                index[key] = len(nodes) - 1
                nodes[parent]["children"].append(index[key])
            parent = index[key]
    mini = bytearray()
    minifat: list[int] = []
    big: list[tuple[int, bytes]] = []
    for i, n in enumerate(nodes):
        if n["type"] != 2:
            continue
        d = n["data"]
        if len(d) < 4096:
            start = len(mini) // 64
            cnt = max(1, (len(d) + 63) // 64) if d else 0
            if cnt:
                for k in range(cnt):
                    minifat.append(start + k + 1 if k < cnt - 1 else endofchain)
                mini += d.ljust(cnt * 64, b"\x00")
                n["start"] = start
            else:
                n["start"] = endofchain
        else:
            big.append((i, d))
    # directory entries (siblings as a right-leaning chain sorted per CFB rules)
    def _key(i: int) -> tuple[int, str]:
        nm = nodes[i]["name"]
        return (len(nm), nm.upper())
    for n in nodes:
        kids = sorted(n["children"], key=_key)
        n["child"] = kids[0] if kids else freesect
        for a, b in zip(kids, kids[1:] + [None], strict=False):
            nodes[a]["right"] = b if b is not None else freesect
            nodes[a]["left"] = freesect
    nodes[0]["left"] = nodes[0]["right"] = freesect
    ndir_sec = (len(nodes) * 128 + sec - 1) // sec
    nminifat_sec = (len(minifat) * 4 + sec - 1) // sec
    nmini_sec = (len(mini) + sec - 1) // sec
    nbig_secs = [(len(d) + sec - 1) // sec for _, d in big]
    data_secs = ndir_sec + nminifat_sec + nmini_sec + sum(nbig_secs)
    nfat = 1
    while nfat * (sec // 4) < data_secs + nfat:
        nfat += 1
    fat: list[int] = [fatsect] * nfat
    cur = nfat

    def chain(n: int) -> int:
        nonlocal cur
        start = cur
        for k in range(n):
            fat.append(cur + 1 if k < n - 1 else endofchain)
            cur += 1
        return start if n else endofchain
    dir_start = chain(ndir_sec)
    minifat_start = chain(nminifat_sec)
    mini_start = chain(nmini_sec)
    big_starts = [chain(n) for n in nbig_secs]
    for (i, _), s in zip(big, big_starts, strict=True):
        nodes[i]["start"] = s
    nodes[0]["start"] = mini_start if mini else endofchain
    nodes[0]["data"] = bytes(mini)
    fat += [freesect] * (nfat * (sec // 4) - len(fat))
    hdr = bytearray(sec)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHHH", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6, 0)
    struct.pack_into("<IIIIIIIII", hdr, 40, 0, nfat, dir_start, 0, 4096,
                     minifat_start if minifat else endofchain, nminifat_sec, endofchain, 0)
    difat = list(range(nfat)) + [freesect] * (109 - nfat)
    struct.pack_into("<109I", hdr, 76, *difat)
    body = bytearray()
    body += struct.pack(f"<{len(fat)}I", *fat)
    dirb = bytearray()
    for n in nodes:
        e = bytearray(128)
        nm = n["name"].encode("utf-16-le") + b"\x00\x00"
        e[0:len(nm)] = nm
        struct.pack_into("<HBB", e, 64, len(nm), n["type"], 1)
        struct.pack_into("<III", e, 68, n.get("left", freesect), n.get("right", freesect), n.get("child", freesect))
        e[80:96] = n.get("clsid", b"\x00" * 16)
        size = len(n["data"]) if n["type"] in (2, 5) else 0
        struct.pack_into("<II", e, 116, n.get("start", endofchain) if n["type"] != 1 else 0, size)
        dirb += e
    body += dirb.ljust(ndir_sec * sec, b"\x00")
    body += struct.pack(f"<{len(minifat)}I", *minifat).ljust(nminifat_sec * sec, b"\xff") if minifat else b""
    body += bytes(mini).ljust(nmini_sec * sec, b"\x00")
    for (_, d), n in zip(big, nbig_secs, strict=True):
        body += d.ljust(n * sec, b"\x00")
    return bytes(hdr) + bytes(body)


def _doc_test_vba_project(module_code: str, module: str = "Module1") -> bytes:
    """A real vbaProject.bin with one standard module (source only, no p-code)."""
    def rec(rid: int, payload: bytes) -> bytes:
        return struct.pack("<HI", rid, len(payload)) + payload
    proj = b"VBAProject"
    d = bytearray()
    d += rec(0x0001, struct.pack("<I", 1))                    # SYSKIND win32
    d += rec(0x0002, struct.pack("<I", 0x409))                # LCID
    d += rec(0x0014, struct.pack("<I", 0x409))                # LCIDINVOKE
    d += rec(0x0003, struct.pack("<H", 1252))                 # CODEPAGE
    d += rec(0x0004, proj)                                    # NAME
    d += struct.pack("<HI", 0x0005, 0) + struct.pack("<HI", 0x0040, 0)      # DOCSTRING
    d += struct.pack("<HI", 0x0006, 0) + struct.pack("<HI", 0x003D, 0)      # HELPFILEPATH
    d += rec(0x0007, struct.pack("<I", 0))                    # HELPCONTEXT
    d += rec(0x0008, struct.pack("<I", 0))                    # LIBFLAGS
    d += struct.pack("<HIIH", 0x0009, 4, 1, 0)                # VERSION
    d += struct.pack("<HI", 0x000C, 0) + struct.pack("<HI", 0x003C, 0)      # CONSTANTS
    d += struct.pack("<HI", 0x000F, 2) + struct.pack("<H", 1)               # PROJECTMODULES count=1
    d += rec(0x0013, struct.pack("<H", 0xFFFF))               # PROJECTCOOKIE
    mname = module.encode()
    d += rec(0x0019, mname)                                   # MODULENAME
    d += rec(0x0047, module.encode("utf-16-le"))              # MODULENAMEUNICODE
    d += rec(0x001A, mname) + rec(0x0032, module.encode("utf-16-le"))       # STREAMNAME
    d += struct.pack("<HI", 0x001C, 0) + struct.pack("<HI", 0x0048, 0)      # DOCSTRING
    d += rec(0x0031, struct.pack("<I", 0))                    # MODULEOFFSET = 0
    d += rec(0x001E, struct.pack("<I", 0))                    # HELPCONTEXT
    d += rec(0x002C, struct.pack("<H", 0xFFFF))               # COOKIE
    d += struct.pack("<HI", 0x0021, 0)                        # TYPE procedural
    d += struct.pack("<HI", 0x002B, 0)                        # MODULE terminator
    d += struct.pack("<HI", 0x0010, 0)                        # PROJECT terminator
    source = (f'Attribute VB_Name = "{module}"\r\n' + module_code.replace("\r\n", "\n").replace("\n", "\r\n"))
    project = (f'ID="{{00000000-0000-0000-0000-000000000000}}"\r\nModule={module}\r\n'
               'Name="VBAProject"\r\nHelpContextID="0"\r\nVersionCompatible32="393222000"\r\n'
               'CMG=""\r\nDPB=""\r\nGC=""\r\n\r\n[Host Extender Info]\r\n').encode()
    vba_project = struct.pack("<HHBH", 0x61CC, 0xFFFF, 0, 0)   # version 0xFFFF: p-code ignored
    return _doc_test_cfb({
        "PROJECT": project,
        "PROJECTwm": mname + b"\x00" + module.encode("utf-16-le") + b"\x00\x00\x00\x00",
        "VBA/_VBA_PROJECT": vba_project,
        "VBA/dir": _doc_test_ovba_compress(bytes(d)),
        f"VBA/{module}": _doc_test_ovba_compress(source.encode("cp1252")),
    })


_DOC_TEST_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_DOC_TEST_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_DOC_TEST_PR = "http://schemas.openxmlformats.org/package/2006/relationships"


def _doc_test_zip(parts: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for k, v in parts.items():
            zf.writestr(k, v.encode("utf-8") if isinstance(v, str) else v)
    return buf.getvalue()


def _doc_test_docx(body_xml: str, doc_rels: str = "", macro: bytes | None = None,
                   settings_rels: str = "", extra: dict | None = None) -> bytes:
    """Build a small synthetic .docx/.docm."""
    main_ct = ("application/vnd.ms-word.document.macroEnabled.main+xml" if macro else
               "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml")
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
          f'<Override PartName="/word/document.xml" ContentType="{main_ct}"/>'
          '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
          '</Types>')
    rels = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '</Relationships>')
    drels = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}">'
             '<Relationship Id="rIdS" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>'
             + ('<Relationship Id="rIdV" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>' if macro else "")
             + doc_rels + '</Relationships>')
    doc = (f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{_DOC_TEST_W}" xmlns:r="{_DOC_TEST_R}">'
           f'<w:body>{body_xml}</w:body></w:document>')
    core = ('<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">'
            '<dc:creator>Test Author</dc:creator><cp:lastModifiedBy>Test Editor</cp:lastModifiedBy>'
            '<dcterms:created>2024-01-02T03:04:05Z</dcterms:created></cp:coreProperties>')
    parts: dict[str, bytes | str] = {"[Content_Types].xml": ct, "_rels/.rels": rels, "word/document.xml": doc,
                                     "word/_rels/document.xml.rels": drels, "docProps/core.xml": core,
                                     "word/settings.xml": f'<?xml version="1.0"?><w:settings xmlns:w="{_DOC_TEST_W}" xmlns:r="{_DOC_TEST_R}"/>'}
    if settings_rels:
        parts["word/_rels/settings.xml.rels"] = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}">'
                                                 + settings_rels + "</Relationships>")
    if macro:
        parts["word/vbaProject.bin"] = macro
    parts.update(extra or {})
    return _doc_test_zip(parts)


def _doc_test_run(data: bytes, kind: str, name: str = "sample") -> tuple[AnalysisContext, list[Child]]:
    """Run the matching DOCUMENTS extractor on synthetic data (no pipeline needed)."""
    ctx = AnalysisContext(data, name)
    layer = ctx.add_layer(data, name=name)
    layer.kind = kind
    fn = {"ole": _doc_extract_ole, "ooxml": _doc_extract_ooxml, "flatopc": _doc_extract_flat,
          "rtf": _doc_extract_rtf, "onenote": _doc_extract_onenote}[kind]
    try:
        kids = fn(ctx, layer) or []
        for k in kids:
            ctx.add_layer(k.data, parent=layer, child=k)
        _doc_rule_links(ctx)
    finally:
        ctx.cleanup()
    return ctx, kids


_DOC_TEST_MACRO = 'Sub AutoOpen()\r\n    MsgBox "hello"\r\nEnd Sub\r\n'


@selftest("documents: OVBA compression + CFB writer roundtrip", "documents")
def _st_doc_cfb() -> None:
    olevba = _doc_import("oletools.olevba")
    olefile_mod = _doc_import("olefile")
    assert olevba and olefile_mod, "oletools/olefile missing"
    blob = b"Attribute VB_Name = \"M\"\r\n" * 300
    assert bytes(olevba.decompress_stream(bytearray(_doc_test_ovba_compress(blob)))) == blob
    cfb = _doc_test_cfb({"A": b"x" * 10, "S/B": b"y" * 5000, "S/C": b"z" * 70})
    ole = olefile_mod.OleFileIO(cfb)
    assert ole.openstream("A").read() == b"x" * 10
    assert ole.openstream("S/B").read() == b"y" * 5000
    assert ole.openstream("S/C").read() == b"z" * 70
    ole.close()


@selftest("documents: docm AutoOpen macro extracted by olevba", "documents")
def _st_doc_docm() -> None:
    vba = _doc_test_vba_project(_DOC_TEST_MACRO)
    docm = _doc_test_docx('<w:p><w:r><w:t>Please click Enable Content to view this document</w:t></w:r></w:p>',
                          macro=vba)
    det = _doc_detect(docm, "x.docm")
    assert det and det["kind"] == "ooxml" and "docm" in det["detail"], det
    ctx, kids = _doc_test_run(docm, "ooxml", "test.docm")
    vba_kids = [k for k in kids if k.lang == "vba"]
    assert vba_kids and b'MsgBox "hello"' in vba_kids[0].data, [k.name for k in kids]
    assert vba_kids[0].source == "VBA Module1", vba_kids[0].source
    m = ctx.document["macros"][0]
    assert m["type"] == "vba" and any(t.lower() == "autoopen" for t in m["triggers"]), m
    assert m["layer_id"] is not None and m["stomped"] is False
    assert "vba_autoexec" in ctx.findings and "vba_macros" in ctx.findings
    assert any(lu["type"] == "enable_content" for lu in ctx.document["lures"])
    assert ctx.document["metadata"].get("author") == "Test Author"


@selftest("documents: VBA stomping comparison (injected pcodedmp output)", "documents")
def _st_doc_stomp() -> None:
    # Real p-code cannot be generated without Office, so the comparison logic is
    # tested with pcodedmp-format output.
    pcode = ("Line #0:\n\tFuncDefn (Sub AutoOpen())\nLine #1:\n\tLitStr 0x0005 \"hello\"\n"
             "\tArgsCall MsgBox 0x0001\nLine #2:\n\tEndSub\n")
    assert _doc_stomp_compare(pcode, 'Sub AutoOpen()\r\n MsgBox "hello"\r\nEnd Sub') == (False, [])
    stomped, missing = _doc_stomp_compare(pcode, 'Attribute VB_Name = "Module1"\r\n')
    assert stomped and "MsgBox" in missing, missing
    stomped, missing = _doc_stomp_compare(pcode, 'Sub AutoOpen()\r\n Debug.Print "bye"\r\nEnd Sub')
    assert stomped and '"hello"' in missing
    src = _doc_pcode_decompile(pcode)
    assert "Sub AutoOpen()" in src and 'MsgBox "hello"' in src and "End Sub" in src, src
    split = _doc_pcode_split("Processing file: x\n=====\nModule streams:\nVBA/Module1 - 120 bytes\n" + pcode)
    assert "Module1" in split and "ArgsCall MsgBox" in split["Module1"]
    # Stricter rule: variable names, comments and whitespace never count.
    pc_vars = pcode.replace("\tArgsCall MsgBox 0x0001\n", "\tLd tmpVar\n\tSt otherVar\n\tArgsCall MsgBox 0x0001\n")
    assert _doc_stomp_compare(pc_vars, "' comment\r\nSub   AutoOpen( )\r\n\r\n  msgbox   \"hello\"  ' hi\r\nEnd Sub")[0] is False
    # Empty/benign source + p-code auto-exec procedure calling Shell => stomped.
    pc_shell = ("\tFuncDefn (Sub Document_Open())\n\tLitStr 0x0004 \"calc\"\n\tArgsCall Shell 0x0001\n\tEndSub\n")
    st, miss = _doc_stomp_compare(pc_shell, 'Attribute VB_Name = "ThisDocument"\r\n')
    assert st and "Shell" in miss and "Document_Open" in miss, miss


@selftest("documents: VBA purging is a separate weak finding", "documents")
def _st_doc_purged() -> None:
    # The synthetic project has a 7-byte _VBA_PROJECT, MODULEOFFSET=0 and no
    # __SRP_ streams: exactly Mandiant's purged layout.
    ctx, _ = _doc_test_run(_doc_test_docx("<w:p/>", macro=_doc_test_vba_project(_DOC_TEST_MACRO)), "ooxml", "p.docm")
    f = ctx.findings.get("vba_purged")
    assert f is not None and f.severity == "low" and "vba_stomping" not in ctx.findings, list(ctx.findings)
    olefile_mod = _doc_import("olefile")
    ole = olefile_mod.OleFileIO(_doc_test_vba_project(_DOC_TEST_MACRO))
    assert _doc_vba_purge_check(ole)
    ole.close()


def _doc_test_xlsm() -> bytes:
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.ms-excel.sheet.macroEnabled.main+xml"/>'
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
          '<Override PartName="/xl/macrosheets/sheet1.xml" ContentType="application/vnd.ms-excel.macrosheet+xml"/>'
          '</Types>')
    rels = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}"><Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    wb = (f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}" xmlns:r="{_DOC_TEST_R}"><sheets>'
          '<sheet name="Sheet1" sheetId="1" r:id="rId1"/>'
          '<sheet name="Macro1" sheetId="2" state="hidden" r:id="rId2"/></sheets>'
          '<definedNames><definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName></definedNames></workbook>')
    wrels = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}">'
             '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
             '<Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet" Target="macrosheets/sheet1.xml"/>'
             '</Relationships>')
    ws = (f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{ns}"><sheetData>'
          '<row r="1"><c r="A1" t="inlineStr"><is><t>Enable Content to see the invoice</t></is></c></row>'
          '<row r="2" hidden="1"><c r="A2"><v>1</v></c></row></sheetData></worksheet>')
    ms = (f'<?xml version="1.0" encoding="UTF-8"?><xm:macrosheet xmlns="{ns}" '
          'xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"><sheetData>'
          '<row r="1"><c r="A1"><f>CONCATENATE("hel","lo_dummy")</f><v>0</v></c></row>'
          '<row r="2"><c r="A2" t="b"><f>ALERT(A1)</f><v>0</v></c></row>'
          '<row r="3"><c r="A3" t="b"><f>HALT()</f><v>0</v></c></row>'
          '</sheetData></xm:macrosheet>')
    return _doc_test_zip({"[Content_Types].xml": ct, "_rels/.rels": rels, "xl/workbook.xml": wb,
                          "xl/_rels/workbook.xml.rels": wrels, "xl/worksheets/sheet1.xml": ws,
                          "xl/macrosheets/sheet1.xml": ms})


@selftest("documents: xlsm hidden XLM sheet + Auto_Open emulated", "documents")
def _st_doc_xlsm() -> None:
    ctx, kids = _doc_test_run(_doc_test_xlsm(), "ooxml", "test.xlsm")
    xl = [k for k in kids if k.lang == "xlm"]
    assert xl, f"no XLM child; notes={ctx.layers[0].notes}"
    text = xl[0].data.decode()
    assert "hello_dummy" in text.split("emulated (deobfuscated)")[-1], text[:800]
    assert "Auto_Open" in text or "auto_open" in text.lower()
    assert "xlm_macros" in ctx.findings and "xlm_hidden_sheet" in ctx.findings and "xlm_auto_open" in ctx.findings
    assert ctx.document["xlm"][0]["state"] == "hidden"
    assert any(lu["type"] == "hidden_sheet" for lu in ctx.document["lures"])
    assert any(lu["type"] == "hidden_rows_cols" for lu in ctx.document["lures"])
    assert any(m["type"] == "xlm" for m in ctx.document["macros"])


@selftest("documents: XLM environment-keyed tagging + unresolved cells", "documents")
def _st_doc_xlm_anti() -> None:
    raw = ["SHEET: M, Macrosheet", 'CELL:A1, =IF(GET.WORKSPACE(19),,CLOSE(TRUE)), 0',
           "CELL:A2, =FORMULA(CHAR(104)&CHAR(105),A9), 0", "CELL:A3, =HALT(), 0"]
    emu = ["CELL:A1        , PartialEvaluation   , =IF(GET.WORKSPACE(19),,CLOSE(TRUE))",
           'CELL:A2        , FullEvaluation      , FORMULA("hi",A9)']
    r = _doc_xlm_antianalysis(raw, emu)
    assert r["environment_keyed"] and r["probes"] == ["GET.WORKSPACE"] and r["unresolved"] == 1, r
    r2 = _doc_xlm_antianalysis(["CELL:A1, =FORMULA(CHAR(65),A2), 0", "CELL:A2, =GET.WORKSPACE(1), 0"], [])
    assert not r2["environment_keyed"] and r2["unresolved"] == 2, r2
    ctx, kids = _doc_test_run(_doc_test_xlsm(), "ooxml", "x.xlsm")
    xl = [k for k in kids if k.lang == "xlm"][0]
    assert xl.meta["xlm_environment_keyed"] is False and "xlm_unresolved" in xl.meta


@selftest("documents: image children named by package path", "documents")
def _st_doc_image_names() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16 + b"IEND\xaeB`\x82"
    ctx, kids = _doc_test_run(_doc_test_docx("<w:p/>", extra={"word/media/image1.png": png}), "ooxml", "i.docx")
    img = [k for k in kids if k.kind == "image"]
    assert img and img[0].name == "word/media/image1.png" and img[0].source == "image word/media/image1.png", img
    assert ctx.layers[-1].name == "word/media/image1.png"


@selftest("documents: docx remote template injection", "documents")
def _st_doc_template() -> None:
    srels = ('<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
             'Target="http://example.test/template.dotm" TargetMode="External"/>')
    docx = _doc_test_docx("<w:p><w:r><w:t>Invoice</w:t></w:r></w:p>", settings_rels=srels)
    ctx, _ = _doc_test_run(docx, "ooxml", "t.docx")
    assert "doc_remote_template" in ctx.findings, list(ctx.findings)
    assert "T1221" in ctx.findings["doc_remote_template"].attack
    ioc = ctx.iocs.get(("url", "http://example.test/template.dotm"))
    assert ioc and ioc.defanged == "hxxp://example[.]test/template.dotm", ioc
    assert any("attachedTemplate" in s for s in ioc.sources)
    assert any(lk["type"] == "remote_template" for lk in ctx.document["links"])


@selftest("documents: docx DDEAUTO field + ms-msdt relationship", "documents")
def _st_doc_dde() -> None:
    body = ('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> DDEAUTO '
            '"c:\\\\windows\\\\system32\\\\cmd.exe" "/k echo hello"</w:instrText></w:r>'
            '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>x</w:t></w:r>'
            '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    drels = ('<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" '
             'Target="mhtml:http://example.test/x.html!x-usc:http://example.test/x.html" TargetMode="External"/>'
             '<Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
             'Target="ms-msdt:/id PCWDiagnostic /skip force" TargetMode="External"/>')
    ctx, kids = _doc_test_run(_doc_test_docx(body, doc_rels=drels), "ooxml", "dde.docx")
    assert ctx.document["dde"] and "DDEAUTO" in ctx.document["dde"][0]["field"], ctx.document["dde"]
    assert "doc_dde" in ctx.findings and "T1559.002" in ctx.findings["doc_dde"].attack
    cmd = [k for k in kids if k.name == "DDE command"]
    assert cmd and cmd[0].lang == "batch" and b"echo hello" in cmd[0].data, cmd
    assert "doc_follina" in ctx.findings, list(ctx.findings)
    assert "doc_external_ole" in ctx.findings
    assert ("url", "http://example.test/x.html") in ctx.iocs


@selftest("documents: external relationship classifier + package-wide handlers", "documents")
def _st_doc_extrels() -> None:
    drels = ('<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/frame" '
             'Target="\\\\files.example.test\\share\\f.html" TargetMode="External"/>'
             '<Relationship Id="rId8" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
             'Target="https://example.test/info" TargetMode="External"/>')
    extra = {"word/embeddings/note.xml": '<x>see search-ms:query=report&amp;crumb=location:\\\\example.test\\s</x>'}
    ctx, _ = _doc_test_run(_doc_test_docx("<w:p/>", doc_rels=drels, extra=extra), "ooxml", "r.docx")
    assert ctx.findings["doc_external_frame"].severity == "high", list(ctx.findings)
    assert ctx.findings["doc_external_hyperlink"].severity == "info"
    assert "doc_protocol_search_ms" in ctx.findings, list(ctx.findings)
    notes = [e["note"] for e in ctx.document["structure"] if e["type"] == "external_relationship"]
    assert any("type=frame scheme=unc" in n for n in notes) and any("scheme=https" in n for n in notes), notes
    assert _doc_rel_scheme("ms-msdt:/id x") == "ms-msdt" and _doc_rel_scheme("../a.xml") == "relative"


@selftest("documents: hyperlink display/target mismatch", "documents")
def _st_doc_mismatch() -> None:
    body = ('<w:p><w:hyperlink r:id="rId7"><w:r><w:t>https://login.bank.test/account</w:t></w:r></w:hyperlink>'
            '<w:hyperlink r:id="rId8"><w:r><w:t>click here</w:t></w:r></w:hyperlink></w:p>')
    drels = ('<Relationship Id="rId7" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
             'Target="http://login.example.test/verify" TargetMode="External"/>'
             '<Relationship Id="rId8" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
             'Target="http://example.test/ok" TargetMode="External"/>')
    ctx, _ = _doc_test_run(_doc_test_docx(body, doc_rels=drels), "ooxml", "link.docx")
    links = {lk["target"]: lk for lk in ctx.document["links"]}
    assert links["http://login.example.test/verify"]["mismatch"] is True
    assert links["http://login.example.test/verify"]["display"] == "https://login.bank.test/account"
    assert links["http://example.test/ok"]["mismatch"] is False
    assert "doc_link_mismatch" in ctx.findings
    ioc = ctx.iocs[("url", "http://login.example.test/verify")]
    assert any("hyperlink in word/document.xml" == s for s in ioc.sources), ioc.sources


def _doc_test_rtf(obfuscated: bool = False) -> bytes:
    payload = b'WScript.Echo "hello"\r\n'
    native = (struct.pack("<H", 2) + b"hello.vbs\x00" + b"C:\\tmp\\hello.vbs\x00" + struct.pack("<II", 0, 3)
              + b"C:\\Temp\\hello.vbs\x00" + struct.pack("<I", len(payload)) + payload + b"\x00\x00")
    cls = b"Package\x00"
    ole1 = (struct.pack("<II", 0x00000501, 2) + struct.pack("<I", len(cls)) + cls + struct.pack("<I", 0)
            + struct.pack("<I", 0) + struct.pack("<I", len(native)) + native)
    hx = ole1.hex().encode()
    if obfuscated:
        chunks = [hx[i:i + 40] for i in range(0, len(hx), 40)]
        hx = b"{\\*\\pxjunk}".join(chunks[:1]) + b"\r\n" + b" \t".join(chunks[1:])
        head = b"{\\rt\\ansi\\deff0"
    else:
        head = b"{\\rtf1\\ansi\\deff0"
    return (head + b"{\\info{\\author Test Author}}{\\object\\objemb{\\*\\objclass Package}\\objw1\\objh1"
            b"{\\*\\objdata " + hx + b"}}\\par Enable editing to view\\par}")


@selftest("documents: RTF embedded OLE package (+ obfuscated header)", "documents")
def _st_doc_rtf() -> None:
    for obf in (False, True):
        data = _doc_test_rtf(obf)
        assert _doc_detect(data, "x.rtf")["kind"] == "rtf"
        ctx, kids = _doc_test_run(data, "rtf", "t.rtf")
        emb = [k for k in kids if k.name == "hello.vbs"]
        assert emb and emb[0].data.startswith(b'WScript.Echo "hello"'), [(k.name, k.data[:20]) for k in kids]
        assert ctx.document["embedded"][0]["name"] == "hello.vbs"
        assert "doc_ole_package" in ctx.findings and "doc_embedded_executable" in ctx.findings
        assert ctx.document["metadata"].get("author") == "Test Author"
        if obf:
            assert "rtf_obfuscation" in ctx.findings, ctx.layers[0].notes


@selftest("documents: encrypted docx decrypted (VelvetSweatshop)", "documents")
def _st_doc_encrypted() -> None:
    msoff = _doc_import("msoffcrypto")
    assert msoff is not None
    from msoffcrypto.format.ooxml import OOXMLFile  # noqa: PLC0415 - optional dependency
    plain = _doc_test_docx("<w:p><w:r><w:t>hello</w:t></w:r></w:p>")
    out = io.BytesIO()
    OOXMLFile(io.BytesIO(plain)).encrypt("VelvetSweatshop", out)
    enc = out.getvalue()
    assert _doc_detect(enc, "e.docx")["kind"] == "ole"
    ctx, kids = _doc_test_run(enc, "ole", "enc.docx")
    assert ctx.document["encryption"] == {"encrypted": True, "method": ctx.document["encryption"]["method"],
                                          "password_used": "VelvetSweatshop"}, ctx.document["encryption"]
    assert kids and kids[0].data == plain and "doc_encrypted_velvet" in ctx.findings
    out2 = io.BytesIO()
    OOXMLFile(io.BytesIO(plain)).encrypt("s3cret", out2)
    ctx, kids = _doc_test_run(out2.getvalue(), "ole", "enc2.docx")
    assert kids == [] and "doc_encrypted_unknown" in ctx.findings
    assert office_decrypt(out2.getvalue(), "s3cret") == (plain, "s3cret")


@selftest("documents: OneNote embedded file + Equation Editor CVE pattern", "documents")
def _st_doc_onenote_eq() -> None:
    payload = b'WScript.Echo "hello"\r\n'
    one = (_DOC_ONENOTE_MAGIC + b"\x00" * 64 + "click to view hello.vbs".encode("utf-16-le") + b"\x00" * 8
           + _DOC_ONENOTE_FDSO + struct.pack("<Q", len(payload)) + b"\x00" * 12 + payload + b"\x00" * 32)
    ctx, kids = _doc_test_run(one, "onenote", "t.one")
    assert kids and kids[0].data == payload and kids[0].name == "hello.vbs", [(k.name, k.data) for k in kids]
    assert "onenote_embedded_script" in ctx.findings and "onenote_non_image_file" in ctx.findings
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16 + b"IEND\xaeB`\x82"
    hta = b'<HTA:APPLICATION id="x"/><script>WScript.Echo("hello")</script>'
    one2 = (_DOC_ONENOTE_MAGIC + b"\x00" * 32 + _DOC_ONENOTE_FDSO + struct.pack("<Q", len(png)) + b"\x00" * 12 + png
            + _DOC_ONENOTE_FDSO + struct.pack("<Q", len(hta)) + b"\x00" * 12 + hta)
    assert _doc_onenote_stevens(one2) == (2, 1)
    ctx3, kids3 = _doc_test_run(one2, "onenote", "two.one")
    assert {k.kind for k in kids3} == {"image", None} and "onenote_non_image_file" in ctx3.findings
    assert "HTA" in ctx3.findings["onenote_embedded_script"].description
    only_img = _DOC_ONENOTE_MAGIC + _DOC_ONENOTE_FDSO + struct.pack("<Q", len(png)) + b"\x00" * 12 + png
    ctx4, _ = _doc_test_run(only_img, "onenote", "img.one")
    assert "onenote_non_image_file" not in ctx4.findings
    eq = struct.pack("<HIHII", 0x1C, 0x00020000, 0xC3, 60, 0) + b"\x00" * 14 + b"\x03\x01\x01\x03\x0a" \
        + b"\x0a\x01\x08\x5a\x5a" + b"A" * 48 + b"\x00"
    notes = _doc_equation_check(eq)
    assert any("CVE-2017-11882" in n for n in notes), notes
    ctx2 = AnalysisContext(b"x", "eq")
    _doc_flag_equation(ctx2, "test", notes)
    ctx2.cleanup()
    assert "doc_equation_exploit" in ctx2.findings and "T1203" in ctx2.findings["doc_equation_exploit"].attack


def _doc_test_xlsm_vba(vba_code: str, module: str, sheet_xml: str, shared: list[str] | None = None,
                       sheet_rels: str = "", drawing: str = "") -> bytes:
    """Synthetic xlsm: one worksheet (+ optional sharedStrings / hyperlinks / drawing) and a VBA module."""
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.ms-excel.sheet.macroEnabled.main+xml"/>'
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
          '</Types>')
    rels = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}"><Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    wb = (f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}" xmlns:r="{_DOC_TEST_R}"><sheets>'
          '<sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>')
    wrels = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}">'
             '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
             '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
             '<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>'
             '</Relationships>')
    parts: dict[str, bytes | str] = {
        "[Content_Types].xml": ct, "_rels/.rels": rels, "xl/workbook.xml": wb, "xl/_rels/workbook.xml.rels": wrels,
        "xl/worksheets/sheet1.xml": f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{ns}" '
                                    f'xmlns:r="{_DOC_TEST_R}">{sheet_xml}</worksheet>',
        "xl/vbaProject.bin": _doc_test_vba_project(vba_code, module)}
    if shared is not None:
        parts["xl/sharedStrings.xml"] = (f'<?xml version="1.0" encoding="UTF-8"?><sst xmlns="{ns}">' + "".join(
            f"<si><t>{html.escape(x, quote=False)}</t></si>" for x in shared) + "</sst>")
    if sheet_rels:
        parts["xl/worksheets/_rels/sheet1.xml.rels"] = (f'<?xml version="1.0"?><Relationships xmlns="{_DOC_TEST_PR}">'
                                                         + sheet_rels + "</Relationships>")
    if drawing:
        parts["xl/drawings/drawing1.xml"] = drawing
    return _doc_test_zip(parts)


@selftest("documents: localized (Italian/German/French) XLM formulas mapped to English", "documents")
def _st_doc_xlm_delocalize() -> None:
    e, n = xlm_delocalize('=RICHIAMA("a;b";"c";1,5;{"x"\\"y";"z"\\"w"};VERO)')
    assert e == '=CALL("a;b","c",1.5,{"x","y";"z","w"},TRUE)' and n == 2, e
    assert xlm_delocalize('=SE(VAL.NUMERO(RICERCA("w";INFO.AREA.DI.LAVORO(1)));;CHIUDI(FALSO))')[0] == \
        '=IF(ISNUMBER(SEARCH("w",GET.WORKSPACE(1))),,CLOSE(FALSE))'
    assert xlm_delocalize('=NOME.RIF("p";STRINGA.ESTRAI("hello";2;3))')[0] == '=SET.NAME("p",MID("hello",2,3))'
    assert xlm_delocalize('=AUFRUFEN("x";"y")')[0] == '=CALL("x","y")'
    assert xlm_delocalize('=APPELER("x";GAUCHE("ab";1))')[0] == '=CALL("x",LEFT("ab",1))'
    assert xlm_delocalize('=CALL("Kernel32","Sleep","JJ",SE)') == ('=CALL("Kernel32","Sleep","JJ",SE)', 0)
    arr = _doc_xlm_inline_arrays(['=SET.NAME("T",{"he","llo"})', '=ALERT(INDEX(T,1)&INDEX(T,2))'])
    assert arr == ['=SET.NAME("T","he")', '=ALERT("he"&"llo")'], arr
    ctx = AnalysisContext(b"x", "x")
    try:
        keys = _doc_xlm_behaviour(ctx, 'CALL("Shell32","ShellExecuteA","JJCCCCJ",0,"Open","rundll32",0,0)', "XLM test")
        assert "xlm_shellexecute" in keys and "xlm_lolbin" in keys and "xlm_exec" in keys, keys
    finally:
        ctx.cleanup()


@selftest("documents: VBA builds a hidden XLM sheet from cell constants (rebuilt + emulated)", "documents")
def _st_doc_vba_builds_xlm() -> None:
    vba = ('Function Dec(e As String, g As Integer)\n    h = Right(e, Len(e) - g)\n    Dec = Left(h, Len(h) - g)\n'
           'End Function\nFunction Build() As Variant\nK = 2\n'
           'For Each c In Sheets(K).UsedRange.SpecialCells(xlCellTypeConstants)\nB = B & Dec("" & c, c.Column)\nNext\n'
           'Build = Split(B, "|")\nEnd Function\nSub Go()\n'
           'Excel4MacroSheets.Add Before:=Worksheets(1): ActiveSheet.Visible = xlSheetHidden\n'
           'For Each f In Build\nSheets(1).[A1].FormulaLocal = "=" & f\nRun "A1"\nNext\nEnd Sub\n')
    shared = ['#AVVISO("hel#', '##lo";1)|RIT##', '#ORNO()#']
    sheet = ('<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
             '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="C2"><f>1+1</f><v>2</v></c></row></sheetData><drawing r:id="rId1"/>')
    drawing = ('<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing">'
               '<xdr:twoCellAnchor><xdr:pic macro="[0]!Module1.Go"/></xdr:twoCellAnchor></xdr:wsDr>')
    data = _doc_test_xlsm_vba(vba, "Module1", sheet, shared, drawing=drawing)
    ctx, kids = _doc_test_run(data, "ooxml", "builder.xlsm")
    assert "vba_builds_xlm" in ctx.findings and ctx.findings["vba_builds_xlm"].severity == "high", list(ctx.findings)
    assert "doc_shape_macro" in ctx.findings and ctx.findings["doc_shape_macro"].severity == "medium"
    xl = [k for k in kids if k.lang == "xlm"]
    if service("vbs_emulate") is None:
        assert any(k.lang == "text" for k in kids), "no cell-constant fallback layer"
        return
    assert xl, f"no rebuilt XLM layer; notes={ctx.layers[0].notes}"
    text = xl[0].data.decode()
    assert '=AVVISO("hello";1)' in text and '=ALERT("hello",1)' in text and "=RETURN()" in text, text[:600]
    assert "vba_xlm_rebuilt" in ctx.findings
    assert not any(k in ctx.findings for k in ("xlm_download", "xlm_shellexecute", "xlm_lolbin"))


@selftest("documents: Worksheet_Change + cell hyperlinks is not an auto-exec downloader", "documents")
def _st_doc_event_handler_benign() -> None:
    vba = ('Private Sub Worksheet_Change(ByVal Target As Range)\n    Call Recalc\n'
           '    Application.Run "SaveData"\n    Range("A1").Value = 1\nEnd Sub\n'
           'Sub Recalc()\n    Dim Shell As Object\n    Range("B1").Value = Now\nEnd Sub\n')
    sheet = ('<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData>'
             '<hyperlinks><hyperlink ref="A1" r:id="rId1"/></hyperlinks>')
    rels = ('<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
            'Target="https://campaign.example.test/page" TargetMode="External"/>')
    data = _doc_test_xlsm_vba(vba, "Sheet1", sheet, ["https://campaign.example.test/page"], sheet_rels=rels)
    ctx, _kids = _doc_test_run(data, "ooxml", "tracker.xlsm")
    bad = {"vba_autoexec", "vba_autoexec_exec", "autoexec_download", "vba_event_exec"} & set(ctx.findings)
    assert not bad, bad
    assert "vba_event_handler" in ctx.findings and ctx.findings["vba_event_handler"].severity == "info"
    assert not [f for f in ctx.findings.values() if f.severity in ("high", "critical")], list(ctx.findings)
    assert any(k[0] == "url" for k in ctx.iocs)          # the hyperlink is still reported as a fact
    assert _doc_vba_exec_evidence('Sub A()\n  Call Foo\n  Application.Run "Bar"\n  x = "Shell32"\nEnd Sub') == []
    assert _doc_vba_exec_evidence('Sub A()\n  CreateObject("WScript.Shell").Run "cmd /c echo hello"\nEnd Sub')
    assert _doc_vba_exec_evidence('Sub A()\n  r = Shell("calc.exe", 1)\nEnd Sub')
    # same handler with a real execution call is flagged (event-triggered, not on-open)
    vba2 = 'Private Sub Worksheet_Change(ByVal Target As Range)\n    Shell "cmd /c echo hello", 0\nEnd Sub\n'
    ctx2, _ = _doc_test_run(_doc_test_xlsm_vba(vba2, "Sheet1", sheet, ["x"], sheet_rels=rels), "ooxml", "t2.xlsm")
    assert "vba_event_exec" in ctx2.findings and "vba_autoexec" not in ctx2.findings, list(ctx2.findings)
