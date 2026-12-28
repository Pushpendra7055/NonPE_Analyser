# =============================================================================
# TRIAGE  (file type by magic bytes, script language, encodings, fingerprints)
# =============================================================================
#
# Detection is by content only, never by file extension.  Every detector returns
# {"kind", "lang", "confidence", "detail", ...}; the highest confidence wins.
# Fingerprint ids are STABLE strings (recipes, YARA and sibling search use them):
#   ps_invoke_obfuscation, ps_encoded_command, ps_char_arithmetic, ps_format_reorder,
#   ps_replace_chain, ps_backtick_noise, ps_securestring_key, js_obfuscator_0x,
#   js_eval_chain, js_fromcharcode, bat_dosfuscation, bat_substring, vb_chr_chain,
#   vbe_encoded, string_reversal, xor_loop, inline_aes, inline_rc4, inline_gzip,
#   base64_blob, hex_blob, decimal_array, string_concat_chain, xlm_char_concat,
#   utf16le_text, long_lines, high_entropy_strings

_TRI_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_TRI_ONENOTE_GUIDS = (uuid.UUID("7B5C52E4-D88C-4DA7-AEB1-5378D02996D3").bytes_le,
                      uuid.UUID("43FF2FA1-EFD9-4C76-9EE2-10EA5722765F").bytes_le)
_TRI_LNK_CLSID = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le

#: OOXML main-part content type -> subtype
_TRI_OOXML_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml": "docx",
    "application/vnd.ms-word.document.macroenabled.main+xml": "docm",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml": "dotx",
    "application/vnd.ms-word.template.macroenabledtemplate.main+xml": "dotm",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml": "xlsx",
    "application/vnd.ms-excel.sheet.macroenabled.main+xml": "xlsm",
    "application/vnd.ms-excel.sheet.binary.macroenabled.main": "xlsb",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml": "xltx",
    "application/vnd.ms-excel.template.macroenabled.main+xml": "xltm",
    "application/vnd.ms-excel.addin.macroenabled.main+xml": "xlam",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml": "pptx",
    "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml": "pptm",
    "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml": "ppsx",
    "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml": "ppsm",
    "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml": "potx",
    "application/vnd.ms-powerpoint.template.macroenabled.main+xml": "potm",
    "application/vnd.ms-powerpoint.addin.macroenabled.main+xml": "ppam",
}
_TRI_MACRO_SUBTYPES = {"docm", "dotm", "xlsm", "xlsb", "xltm", "xlam", "pptm", "ppsm", "potm", "ppam"}


def _tri_head_text(data: bytes, n: int = 8192) -> str:
    return decode_text(data[:n])


# --- binary formats ----------------------------------------------------------

#: root-storage CLSIDs of Windows Installer database / patch / transform files
_TRI_MSI_CLSIDS = {uuid.UUID("000C1084-0000-0000-C000-000000000046").bytes_le: "msi",
                   uuid.UUID("000C1086-0000-0000-C000-000000000046").bytes_le: "msp",
                   uuid.UUID("000C1082-0000-0000-C000-000000000046").bytes_le: "mst"}


def _tri_ole_root_clsid(data: bytes) -> bytes | None:
    """CLSID of the OLE2 root directory entry (None when the header is malformed)."""
    try:
        shift = struct.unpack_from("<H", data, 0x1E)[0]
        if not 7 <= shift <= 16:
            return None
        sid = struct.unpack_from("<I", data, 0x30)[0]
        off = (sid + 1) << shift
        if sid >= 0xFFFFFFFA or off + 0x60 > len(data):
            return None
        return data[off + 0x50: off + 0x60]
    except struct.error:
        return None


@detector("ole2", priority=10)
def _tri_detect_ole(data: bytes, filename: str = "") -> dict | None:
    """OLE2 compound file; MSG when ``__substg1.0_`` streams exist."""
    if not data.startswith(_TRI_OLE_MAGIC):
        return None
    head = data[: 4 * 1024 * 1024]
    if "__substg1.0_".encode("utf-16-le") in head or "__properties_version1.0".encode(
            "utf-16-le") in head:
        return {"kind": "msg", "lang": None, "confidence": 0.97, "detail": "Outlook MSG (OLE2)"}
    msi = _tri_ole_root_clsid(data)
    if msi in _TRI_MSI_CLSIDS:
        ext = _TRI_MSI_CLSIDS[msi]
        return {"kind": "ole", "lang": None, "confidence": 0.96, "subtype": ext,
                "detail": f"Windows Installer {'package' if ext == 'msi' else 'patch' if ext == 'msp' else 'transform'}"
                          f" (.{ext})"}
    sub = "ole"
    for stream, name in (("WordDocument", "doc"), ("Workbook", "xls"), ("Book", "xls"),
                         ("PowerPoint Document", "ppt"), ("EncryptedPackage", "encrypted-ooxml"),
                         ("VisioDocument", "vsd")):
        if stream.encode("utf-16-le") in head:
            sub = name
            break
    if "_VBA_PROJECT".encode("utf-16-le") in head or b"Attribut\x00e" in head:
        detail = f"OLE2 {sub} with VBA project"
    else:
        detail = f"OLE2 {sub}"
    return {"kind": "ole", "lang": None, "confidence": 0.95, "detail": detail, "subtype": sub}


def _tri_zip_names(data: bytes, limit: int = 4000) -> list[str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return [i.filename for i in zf.infolist()[:limit]]
    except Exception:  # noqa: BLE001 - truncated/corrupt archive
        return None


def _tri_zip_read(data: bytes, member: str, cap: int = 2 * 1024 * 1024) -> bytes | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            info = zf.getinfo(member)
            if info.file_size > cap or info.flag_bits & 0x1:
                return None
            return zf.read(info)
    except Exception:  # noqa: BLE001
        return None


def ooxml_subtype(data: bytes) -> str | None:
    """Return the OOXML subtype (docx, docm, xlsx, xlsm, xlsb, pptx, ...) or None."""
    ct = _tri_zip_read(data, "[Content_Types].xml")
    if ct is None:
        return None
    text = ct.decode("utf-8", "replace").lower()
    for ctype, sub in _TRI_OOXML_TYPES.items():
        if f'"{ctype}"' in text or f"'{ctype}'" in text:
            return sub
    if "wordprocessingml" in text:
        return "docx"
    if "spreadsheetml" in text or "ms-excel" in text:
        return "xlsx"
    if "presentationml" in text:
        return "pptx"
    if "ms-xpsdocument" in text or "xps" in text:
        return "xps"
    return "ooxml"


@detector("zip", priority=20)
def _tri_detect_zip(data: bytes, filename: str = "") -> dict | None:
    """ZIP / OOXML (by ``[Content_Types].xml``)."""
    if not (data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06")
            or data.startswith(b"PK\x07\x08")):
        return None
    names = _tri_zip_names(data)
    if names is None:
        return {"kind": "zip", "lang": None, "confidence": 0.7,
                "detail": "ZIP archive (could not list members)"}
    if "[Content_Types].xml" in names:
        sub = ooxml_subtype(data) or "ooxml"
        macro = sub in _TRI_MACRO_SUBTYPES or any(n.lower().endswith("vbaproject.bin") for n in names)
        return {"kind": "ooxml", "lang": None, "confidence": 0.97, "subtype": sub,
                "detail": f"OOXML {sub}" + (" (macro-enabled)" if macro else "")}
    encrypted = False
    with contextlib.suppress(Exception):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            encrypted = any(i.flag_bits & 0x1 for i in zf.infolist()[:200])
    return {"kind": "zip", "lang": None, "confidence": 0.95,
            "detail": f"ZIP archive, {len(names)} member(s)" + (", encrypted" if encrypted else ""),
            "encrypted": encrypted}


@detector("archives", priority=20)
def _tri_detect_archives(data: bytes, filename: str = "") -> dict | None:
    """7z, RAR and GZip by signature."""
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return {"kind": "7z", "lang": None, "confidence": 0.97, "detail": "7-Zip archive"}
    if data.startswith(b"Rar!\x1a\x07"):
        ver = "RAR5" if data[6:8] == b"\x01\x00" else "RAR4"
        return {"kind": "rar", "lang": None, "confidence": 0.97, "detail": f"{ver} archive"}
    if data.startswith(b"\x1f\x8b\x08"):
        return {"kind": "gzip", "lang": None, "confidence": 0.95, "detail": "GZip stream"}
    return None


@detector("rtf", priority=15)
def _tri_detect_rtf(data: bytes, filename: str = "") -> dict | None:
    """RTF (Word accepts ``{\\rt`` without the full ``{\\rtf1``)."""
    head = data[:64].lstrip(b"\r\n\t \x00\xef\xbb\xbf")
    if head.startswith(b"{\\rt"):
        full = head.startswith(b"{\\rtf1")
        return {"kind": "rtf", "lang": None, "confidence": 0.96,
                "detail": "RTF document" + ("" if full else " (malformed/obfuscated header)")}
    return None


@detector("pdf", priority=15)
def _tri_detect_pdf(data: bytes, filename: str = "") -> dict | None:
    """PDF (``%PDF`` within the first 1024 bytes, as readers accept)."""
    pos = data[:1024].find(b"%PDF")
    if pos < 0:
        return None
    m = re.match(rb"%PDF-(\d\.\d)", data[pos:pos + 8])
    poly = is_maldoc_in_pdf(data)
    r = {"kind": "pdf", "lang": None, "confidence": 0.97 if pos == 0 else 0.9,
         "detail": f"PDF {m.group(1).decode() if m else ''}".strip()
                   + ("" if pos == 0 else f" (header at offset {pos})")
                   + (" - MalDoc-in-PDF polyglot (embedded Office MHT)" if poly else "")}
    if poly:
        r["subtype"] = "maldoc-in-pdf"
        r["polyglot"] = "office-mht"
    return r


# MalDoc-in-PDF (JPCERT/CC, Masubuchi & Kino, "MalDoc in PDF - Detection bypass by embedding
# a malicious Word file into a PDF file", 2023): %PDF magic + a MIME marker + a Word/Excel
# MHT body (or an ActiveMime editdata.mso).  Word opens it; PDF tools miss the macro.
_TRI_MIME_MARK = re.compile(rb"(?im)^(?:mime-version\s*:|content-location\s*:|content-type\s*:\s*multipart/)")
_TRI_OFFICE_MHT = re.compile(rb"(?i)<w:WordDocument>|<x:ExcelWorkbook>|ActiveMime|editdata\.mso")


def is_maldoc_in_pdf(data: bytes) -> bool:
    """True for a PDF that also carries an Office MHT document (MalDoc-in-PDF)."""
    if data[:1024].find(b"%PDF") < 0:
        return False
    window = data[: 64 * 1024 * 1024]
    return bool(_TRI_MIME_MARK.search(window) and _TRI_OFFICE_MHT.search(window))


def _tri_activemime_payload(blob: bytes) -> bytes | None:
    """Decompress the zlib stream inside an ActiveMime (editdata.mso) blob."""
    if not blob.startswith(b"ActiveMime"):
        return None
    for m in re.finditer(rb"\x78[\x01\x5e\x9c\xda]", blob[:4096]):
        try:
            d = zlib.decompressobj()
            out = d.decompress(blob[m.start():], LIMITS["max_layer_bytes"])
        except zlib.error:
            continue
        if len(out) >= 512:
            return out
    return None


@extractor("maldoc-in-pdf", kinds=("pdf",), priority=20)
def _tri_extract_maldoc_in_pdf(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Route the Office MHT part of a MalDoc-in-PDF polyglot to the Office extractors."""
    if not is_maldoc_in_pdf(layer.data):
        return None
    import email
    import email.policy
    m = _TRI_MIME_MARK.search(layer.data)
    start = layer.data.rfind(b"\n", 0, m.start()) + 1 if m else 0
    mht = layer.data[start:]
    ctx.add_finding("maldoc_in_pdf", "MalDoc-in-PDF polyglot (Office MHT inside a PDF)", "high", 35,
                    "The file opens as a PDF in readers but as a Word/Excel document in Office",
                    ("T1027", "T1204.002", "T1566.001"), layer.label(), "delivery")
    children = [Child(mht, "MalDoc-in-PDF: Office MHT part", "triage:maldoc-in-pdf", name="embedded.mht",
                      source=f"{layer.label()} (MIME part at offset {start})")]
    try:
        msg = email.message_from_bytes(mht, policy=email.policy.compat32)
    except Exception:  # noqa: BLE001 - malformed MIME; the raw MHT child is still useful
        return children
    for i, part in enumerate(msg.walk()):
        if part.is_multipart() or i > LIMITS["max_children_per_layer"]:
            continue
        try:
            body = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001
            continue
        if not body:
            continue
        loc = str(part.get("Content-Location") or f"part{i}")
        name = safe_filename(loc.replace("\\", "/").rsplit("/", 1)[-1] or f"part{i}")
        ole = _tri_activemime_payload(body)
        if ole is not None:
            children.append(Child(ole, "ActiveMime decompression", "triage:maldoc-in-pdf",
                                  name=f"{name} (decompressed)", source=f"MHT part {loc}"))
        elif not body.lstrip().lower().startswith((b"<html", b"<?xml")) or _TRI_OFFICE_MHT.search(body):
            children.append(Child(body, "MIME part extraction", "triage:maldoc-in-pdf", name=name,
                                  source=f"MHT part {loc}"))
    return children


@detector("onenote", priority=15)
def _tri_detect_onenote(data: bytes, filename: str = "") -> dict | None:
    """OneNote section / table-of-contents by file-format GUID."""
    if data[:16] in _TRI_ONENOTE_GUIDS:
        return {"kind": "onenote", "lang": None, "confidence": 0.98,
                "detail": "OneNote section" if data[:16] == _TRI_ONENOTE_GUIDS[0] else "OneNote TOC"}
    return None


@detector("lnk", priority=15)
def _tri_detect_lnk(data: bytes, filename: str = "") -> dict | None:
    """Windows shortcut (header size 0x4C + shell-link CLSID)."""
    if data[:4] == b"\x4c\x00\x00\x00" and data[4:20] == _TRI_LNK_CLSID:
        return {"kind": "lnk", "lang": None, "confidence": 0.98, "detail": "Windows shortcut (LNK)"}
    return None


@detector("iso", priority=15)
def _tri_detect_iso(data: bytes, filename: str = "") -> dict | None:
    """ISO9660 (``CD001``) or UDF (``BEA01``/``NSR0x``) disk images."""
    for off in (0x8001, 0x8801, 0x9001):
        if data[off:off + 5] == b"CD001":
            return {"kind": "iso", "lang": None, "confidence": 0.97, "detail": "ISO9660 disk image"}
    for off in (0x8001, 0x8801, 0x9001):
        if data[off:off + 5] in (b"BEA01", b"NSR02", b"NSR03"):
            return {"kind": "iso", "lang": None, "confidence": 0.9, "detail": "UDF disk image"}
    return None


@detector("image", priority=20)
def _tri_detect_image(data: bytes, filename: str = "") -> dict | None:
    """PNG, JPEG, GIF, BMP, WEBP, TIFF, ICO."""
    sig = None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        sig = "PNG"
    elif data.startswith(b"\xff\xd8\xff"):
        sig = "JPEG"
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        sig = "GIF"
    elif (data[:2] == b"BM" and len(data) >= 26 and data[6:10] == b"\x00\x00\x00\x00"
          and struct.unpack_from("<I", data, 14)[0] in (12, 40, 52, 56, 64, 108, 124)):
        sig = "BMP"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        sig = "WEBP"
    elif data[:4] in (b"II*\x00", b"MM\x00*"):
        sig = "TIFF"
    elif data[:4] == b"\x00\x00\x01\x00" and len(data) > 22 and 0 < data[4] < 64:
        sig = "ICO"
    if not sig:
        return None
    return {"kind": "image", "lang": None, "confidence": 0.95, "detail": f"{sig} image",
            "subtype": sig.lower()}


def _tri_has_clr(data: bytes) -> bool | None:
    """True if the PE has a CLR (.NET) header; None if pefile can't parse it."""
    pefile = optional_import("pefile")
    if pefile is None:
        return None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        ok = len(dirs) > idx and dirs[idx].VirtualAddress != 0 and dirs[idx].Size != 0
        pe.close()
        return bool(ok)
    except Exception:  # noqa: BLE001 - malformed PE
        return None


@detector("pe", priority=5)
def _tri_detect_pe(data: bytes, filename: str = "") -> dict | None:
    """MZ executables; .NET when a CLR header is present (pefile)."""
    if not data.startswith(b"MZ") or len(data) < 64:
        return None
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    has_pe = 0 < lfanew < len(data) - 4 and data[lfanew:lfanew + 4] == b"PE\x00\x00"
    if not has_pe:
        return {"kind": "pe", "lang": None, "confidence": 0.6, "detail": "MZ executable (no PE header)"}
    clr = _tri_has_clr(data)
    is_dll = False
    with contextlib.suppress(struct.error):
        chars = struct.unpack_from("<H", data, lfanew + 22)[0]
        is_dll = bool(chars & 0x2000)
    if clr:
        return {"kind": "dotnet", "lang": None, "confidence": 0.99,
                "detail": ".NET assembly" + (" (DLL)" if is_dll else "")}
    return {"kind": "pe", "lang": None, "confidence": 0.98,
            "detail": "PE " + ("DLL" if is_dll else "executable")}


@detector("elf", priority=5)
def _tri_detect_elf(data: bytes, filename: str = "") -> dict | None:
    """ELF binaries."""
    if data.startswith(b"\x7fELF"):
        bits = {1: "32-bit", 2: "64-bit"}.get(data[4] if len(data) > 4 else 0, "")
        return {"kind": "elf", "lang": None, "confidence": 0.98, "detail": f"ELF {bits}".strip()}
    return None


_TRI_SC_PROLOGUES = (
    (b"\xfc\xe8", "cld; call (msf-style)"), (b"\xfc\x48\x83\xe4\xf0", "x64 stack align"),
    (b"\x60\x89\xe5", "pushad; mov ebp,esp"), (b"\xe8\x00\x00\x00\x00", "call $+5 (GetPC)"),
    (b"\xd9\xee\xd9\x74\x24\xf4", "fnstenv GetPC"), (b"\xeb\xfe", "jmp $"),
    (b"\x55\x8b\xec", "push ebp; mov ebp,esp"), (b"\x48\x31\xc9", "xor rcx,rcx"),
    (b"\x31\xc9", "xor ecx,ecx"), (b"\x33\xc9", "xor ecx,ecx"),
)
_TRI_SC_PEB = (b"\x64\xa1\x30\x00\x00\x00", b"\x64\x8b\x15\x30\x00\x00\x00",
               b"\x64\x8b\x41\x30", b"\x64\x8b\x40\x30", b"\x64\x8b\x50\x30", b"\x64\x8b\x52\x30", b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00",
               b"\x65\x48\x8b\x14\x25\x60\x00\x00\x00", b"\x65\x4c\x8b\x04\x25\x60\x00\x00\x00")
_TRI_SC_HASHES = (b"\x4c\x77\x26\x07", b"\x29\x80\x6b\x00", b"\xea\x0f\xdf\xe0", b"\x58\xa4\x53\xe5",
                  b"\x8e\x4e\x0e\xec", b"\x72\xfe\xb3\x16", b"\x56\xa2\xb5\xf0")


@detector("shellcode", priority=60)
def _tri_detect_shellcode(data: bytes, filename: str = "") -> dict | None:
    """Heuristic raw x86/x64 shellcode (prologues, PEB access, API hash constants)."""
    if not data or len(data) > 8 * 1024 * 1024 or len(data) < 16:
        return None
    if printable_ratio(data[:4096]) > 0.75:
        return None
    head = data[:64]
    reasons: list[str] = []
    score = 0.0
    for sig, why in _TRI_SC_PROLOGUES:
        if head.startswith(sig):
            reasons.append(why)
            score += 0.3 if len(sig) >= 3 else 0.2
            break
    window = data[:65536]
    if any(p in window for p in _TRI_SC_PEB):
        reasons.append("PEB access")
        score += 0.3
    hashes = sum(1 for h in _TRI_SC_HASHES if h in window)
    if hashes:
        reasons.append(f"{hashes} API-hash constant(s)")
        score += min(0.3, 0.15 * hashes)
    if score < 0.3:
        return None
    return {"kind": "shellcode", "lang": None, "confidence": min(0.85, 0.3 + score),
            "detail": "Possible shellcode: " + ", ".join(reasons)}


@detector("eml", priority=30)
def _tri_detect_eml(data: bytes, filename: str = "") -> dict | None:
    """RFC 822 email (header block at the top)."""
    head = data[:8192]
    if head[:1] in (b"<", b"{", b"%") or b"\x00" in head[:512]:
        return None
    text = head.decode("latin-1", "replace")
    lines = text.splitlines()[:60]
    hdr = re.compile(r"^([A-Za-z][A-Za-z0-9\-]{1,40}):[ \t]")
    names = []
    for ln in lines:
        if not ln.strip():
            break
        m = hdr.match(ln)
        if m:
            names.append(m.group(1).lower())
        elif ln[:1] in " \t":
            continue
        elif ln.startswith("From ") and not names:
            continue                      # mbox separator line
        else:
            break
    key = {"received", "from", "to", "subject", "mime-version", "message-id", "return-path",
           "date", "content-type", "x-mailer", "delivered-to", "reply-to", "cc"}
    hits = [n for n in names if n in key]
    if len(hits) >= 3 or (len(hits) >= 2 and ("received" in hits or "mime-version" in hits)):
        # A full header block (From/To/Subject/MIME-Version...) outranks the text-script
        # heuristics (capped at 0.9), which otherwise read MIME bodies as JScript.
        return {"kind": "eml", "lang": None, "confidence": 0.92 if len(hits) >= 4 else 0.7,
                "detail": f"Email message ({len(names)} header lines)"}
    return None


@detector("flatopc", priority=25)
def _tri_detect_flatopc(data: bytes, filename: str = "") -> dict | None:
    """Flat OPC packages, Word 2003 XML and SpreadsheetML 2003."""
    head = _tri_head_text(data, 16384)
    if "<" not in head[:4096]:
        return None
    low = head.lower()
    if "<pkg:package" in low or "schemas.microsoft.com/office/2006/xmlpackage" in low:
        sub = "word" if "word" in low else ("excel" if "excel" in low or "spreadsheet" in low
                                            else "powerpoint" if "powerpoint" in low else "office")
        return {"kind": "flatopc", "lang": None, "confidence": 0.95, "subtype": f"flatopc-{sub}",
                "detail": f"Flat OPC XML package ({sub})"}
    if "progid=\"word.document\"" in low or "<w:worddocument" in low:
        return {"kind": "flatopc", "lang": None, "confidence": 0.95, "subtype": "word2003",
                "detail": "Word 2003 XML document"}
    if "progid=\"excel.sheet\"" in low or "urn:schemas-microsoft-com:office:spreadsheet" in low:
        return {"kind": "flatopc", "lang": None, "confidence": 0.95, "subtype": "spreadsheetml",
                "detail": "SpreadsheetML 2003 workbook"}
    return None


# --- script languages ------------------------------------------------------------

def _tri_rx(p: str, flags: int = re.I | re.M) -> re.Pattern:
    return re.compile(p, flags)


#: (regex, weight) features per language
_TRI_LANG_FEATURES: dict[str, list[tuple[re.Pattern, float]]] = {
    "powershell": [
        (_tri_rx(r"\$[A-Za-z_][\w:]*\s*=(?!=)"), 1.0),
        (_tri_rx(r"\b(?:Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|Invoke-Command)\b"), 3.0),
        (_tri_rx(r"(?:^|[;|(\s])iex\b"), 2.0),
        (_tri_rx(r"\b(?:Write-Host|Write-Output|Get-[A-Z]\w+|Set-[A-Z]\w+|New-Object|Add-Type|Start-Process|Out-Null|ForEach-Object|Where-Object|Select-Object)\b", re.M), 2.5),
        (_tri_rx(r"\[(?:System\.)?(?:Convert|Text\.Encoding|Char|String|IO\.\w+|Reflection\.Assembly|Net\.\w+|ScriptBlock|Byte\[\])\]"), 3.0),
        (_tri_rx(r"\s-(?:join|split|replace|f|bxor|band|eq|ne|like|match)\b"), 1.5),
        (_tri_rx(r"['\"](?:\{\d{1,2}\}){2,}['\"]\s*-f\s"), 2.5),
        (_tri_rx(r"\$env:\w+"), 2.5),
        (_tri_rx(r"\$(?:true|false|null|_|PSHOME|ShellId|args)\b"), 1.5),
        (_tri_rx(r"^[ \t]*(?:function\s+[\w-]+\s*\{|param\s*\()"), 2.0),
        (_tri_rx(r"\s-(?:e|en|enc|EncodedCommand|ec)\s+[A-Za-z0-9+/=]{16,}"), 3.0),
        (_tri_rx(r"-(?:nop|noprofile|windowstyle|executionpolicy|noni|noninteractive)\b"), 2.0),
        (_tri_rx(r"\|\s*%\s*\{|\|\s*\?\s*\{"), 1.5),
    ],
    "vbscript": [
        (_tri_rx(r"^[ \t]*Dim\s+\w+"), 2.0),
        (_tri_rx(r"\bSet\s+\w+\s*=\s*(?:W[Ss]cript\.)?CreateObject\s*\("), 3.0),
        (_tri_rx(r"\bWScript\.(?:Echo|Shell|Sleep|Quit|CreateObject|ScriptFullName|Arguments)\b"), 2.5),
        (_tri_rx(r"^[ \t]*End\s+(?:Sub|Function|If|With|Select)\b"), 2.0),
        (_tri_rx(r"^[ \t]*(?:Private\s+|Public\s+)?(?:Sub|Function)\s+\w+"), 1.5),
        (_tri_rx(r"\bChrW?\s*\(\s*\d+"), 1.0),
        (_tri_rx(r"\bExecute(?:Global)?\b|\bEval\s*\("), 1.5),
        (_tri_rx(r"\bStrReverse\s*\(|\bCreateObject\s*\(\s*\""), 1.5),
        (_tri_rx(r"\bOn\s+Error\s+Resume\s+Next\b"), 3.0),
        (_tri_rx(r"\bMsgBox\b"), 2.0),
        (_tri_rx(r"^[ \t]*(?:Wend|Loop|Next)\b"), 1.0),
        (_tri_rx(r"\"\s*&\s*\w|\w\s*&\s*\""), 1.0),
        (_tri_rx(r"^[ \t]*'.*$|^[ \t]*Rem\s"), 0.5),
        # identifier = "string" statements (also ':'-separated on one line); batch needs `set`
        (_tri_rx(r"(?:^|:)[ \t]*[A-Za-z_]\w*[ \t]*=[ \t]*\"(?:[^\"\r\n]|\"\")*\"[ \t]*(?::|$)"), 2.0),
        (_tri_rx(r"\)\s*\.(?:Run|Exec|ShellExecute|RegWrite)\b\s*[(\"]?"), 2.0),
    ],
    "vba": [
        (_tri_rx(r"^[ \t]*Attribute\s+VB_\w+"), 5.0),
        (_tri_rx(r"\bSub\s+(?:Auto_?Open|AutoClose|AutoExec|AutoNew|Document_Open|Document_Close|Workbook_Open|Workbook_BeforeClose|Auto_Close|DocumentOpen)\b"), 5.0),
        (_tri_rx(r"\b(?:Private|Public)\s+Declare\s+(?:PtrSafe\s+)?(?:Function|Sub)\b"), 4.0),
        (_tri_rx(r"\b(?:ActiveDocument|ThisDocument|ThisWorkbook|ActiveWorkbook|ActiveSheet|Application\.Run)\b"), 2.5),
        (_tri_rx(r"\bAs\s+(?:String|Long|Integer|Object|Variant|Boolean|Byte|LongPtr)\b"), 1.5),
        (_tri_rx(r"\bShell\s*\("), 1.0),
    ],
    "jscript": [
        (_tri_rx(r"\bvar\s+[\w$]+\s*=|\b(?:let|const)\s+[\w$]+\s*="), 1.5),
        (_tri_rx(r"\bfunction\s*[\w$]*\s*\([^)]*\)\s*\{"), 2.0),
        (_tri_rx(r"\bnew\s+ActiveXObject\s*\("), 4.0),
        (_tri_rx(r"\bWScript\.(?:CreateObject|Echo|Sleep|Shell)\s*\([^)]*\)\s*;"), 2.5),
        (_tri_rx(r"\beval\s*\(|\bString\.fromCharCode\s*\(|\bnew\s+Function\s*\("), 2.0),
        (_tri_rx(r"\bunescape\s*\(\s*['\"]|\bdecodeURIComponent\s*\("), 2.0),
        (_tri_rx(r"\b_0x[0-9a-f]{4,6}\b"), 2.0),
        (_tri_rx(r"\b(?:document|window|console)\.\w+"), 1.0),
        (_tri_rx(r";\s*$"), 0.3),
        (_tri_rx(r"=>|===|!==|\+\+|\btypeof\b|\bnull\b|\bundefined\b"), 1.0),
        (_tri_rx(r"\b(?:try|catch)\s*[({]"), 1.0),
    ],
    "batch": [
        (_tri_rx(r"^[ \t]*@?echo\s+off\b"), 5.0),
        (_tri_rx(r"^[ \t]*@?set\s+(?:/[ap]\s+)?\"?\w+="), 2.0),
        # not URL-encoding (%57%53...), which unescape()-style JS is full of
        (_tri_rx(r"%(?![0-9A-Fa-f]{2}%)[\w~#$]{1,40}(?::~-?\d+(?:,-?\d+)?|:[^%=\r\n]{1,40}=[^%\r\n]{0,40})?%"), 1.0),
        (_tri_rx(r"^[ \t]*(?:goto|call)\s+:?\w+"), 1.5),
        (_tri_rx(r"^[ \t]*:[A-Za-z_]\w*\s*$"), 1.0),
        (_tri_rx(r"^[ \t]*(?:rem\s|::)"), 1.0),
        (_tri_rx(r"\bif\s+(?:not\s+)?(?:exist|defined|errorlevel|/i)\b"), 2.0),
        (_tri_rx(r"%~(?:dp|nx|f|d|p|n)\d"), 3.0),
        (_tri_rx(r"\bsetlocal\b|\bendlocal\b|\benabledelayedexpansion\b"), 3.0),
        (_tri_rx(r"\bfor\s+/[flrd]\b"), 2.0),
        (_tri_rx(r"\bstart\s+\"\"|\bcmd(?:\.exe)?\s+/[ck]\b|\bexit\s+/b\b"), 2.0),
    ],
    "xlm": [
        (_tri_rx(r"=\s*(?:EXEC|CALL|REGISTER|FORMULA(?:\.FILL)?|HALT|GOTO|RUN|CHAR|ALERT|SET\.VALUE|GET\.WORKSPACE|FOPEN|FWRITE|FCLOSE|URLDOWNLOADTOFILEA|WORKBOOK\.HIDE|ON\.TIME|SELECT|IF)\s*\(", re.I), 2.0),
        (_tri_rx(r"\bAuto_Open\b"), 1.0),
        (_tri_rx(r"^[ \t]*(?:[A-Z]{1,3}\d{1,7}|R\d+C\d+)\s*[,;:\t]\s*="), 2.0),
    ],
}


_TRI_VBS_STR = re.compile(r'"(?:[^"\r\n]|"")*"')
_TRI_VBS_SYNTAX = (
    re.compile(r"(?:^|:)[ \t]*[A-Za-z_]\w*[ \t]*=[ \t]*\"", re.M),          # x = "..."
    re.compile(r"\"[ \t]*&[ \t]*[A-Za-z_]\w*[ \t]*&[ \t]*\""),               # "a" & x & "b"
    re.compile(r"\bCreateObject\s*\(", re.I),
    re.compile(r"\)\s*\.(?:Run|Exec)\b|^[ \t]*Set\s+\w+\s*=", re.I | re.M),
    re.compile(r"^[ \t]*(?:Dim|Sub|Function|End\s+(?:If|Sub|Function))\b", re.I | re.M),
)


def _tri_vbs_syntax(text: str) -> int:
    """Number of distinct VBScript syntax traits outside of what batch can express."""
    t = text[:262144]
    return sum(1 for rx in _TRI_VBS_SYNTAX if rx.search(t))


def _tri_lang_scores(text: str) -> dict[str, float]:
    if len(text) > 262144:
        # code after a huge comment / data block (padding droppers): sample head and tail,
        # with long block comments and here-strings dropped
        thin = re.sub(r"/\*.{4096,}?\*/", " ", text[:8 * 1024 * 1024], flags=re.S)
        thin = re.sub(r"@'\r?\n.{4096,}?\r?\n'@", "@''@", thin, flags=re.S)
        t = thin[:131072] + "\n" + (thin[-131072:] if len(thin) > 262144 else thin[131072:262144]) \
            + "\n" + text[-131072:]
    else:
        t = text
    scores: dict[str, float] = {}
    for lang, feats in _TRI_LANG_FEATURES.items():
        s = 0.0
        for rx, w in feats:
            n = len(rx.findall(t)[:50])
            if n:
                s += w * (1.0 + math.log2(n))
        scores[lang] = s
    # VBScript that builds a cmd line: batch tokens (set/&&/cmd /c/%var%) living only inside VBS
    # string literals must not outvote the VBS syntax around them
    if scores.get("vbscript", 0) > 0 and scores.get("batch", 0) > 0 and _tri_vbs_syntax(t) >= 2:
        stripped = _TRI_VBS_STR.sub('""', t)
        sb = 0.0
        for rx, w in _TRI_LANG_FEATURES["batch"]:
            n = len(rx.findall(stripped)[:50])
            if n:
                sb += w * (1.0 + math.log2(n))
        scores["batch"] = min(scores["batch"], sb)
    # VBA shares the VBScript feature set
    if scores.get("vba", 0) > 0:
        scores["vba"] += 0.5 * scores.get("vbscript", 0)
    first = t.lstrip("\ufeff \r\n\t")[:200].lower().replace("^", "")
    if first.startswith(("@echo off", "@echo on", "echo off")):
        scores["batch"] += 6
    if first.startswith(("#requires", "<#", "param(", "[cmdletbinding")):
        scores["powershell"] += 6
    return scores


def _tri_markup_lang(text: str) -> tuple[str, float, str] | None:
    low = text[:262144].lower()
    if re.search(r"<\s*hta:application\b", low):
        return "hta", 0.97, "HTML Application (HTA)"
    if re.search(r"<\s*job\b", low) and re.search(r"<\s*script\b", low):
        return "wsf", 0.95, "Windows Script File"
    if re.search(r"<\s*package\s*>", low) and re.search(r"<\s*script\b", low):
        return "wsf", 0.9, "Windows Script File"
    if re.search(r"<\s*html\b", low) and re.search(r"<\s*script\b[^>]*language\s*=\s*[\"']?(?:vbscript|jscript)",
                                                   low):
        return "hta", 0.75, "HTML with WSH-language script (HTA-like)"
    if re.search(r"<\s*(?:html|body)\b", low) and re.search(r"<\s*script\b", low):
        return "hta", 0.55, "HTML document with script"
    return None


_TRI_BINARY_RUN = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")


def _tri_script_detect(data: bytes) -> dict | None:
    """Language heuristics on text content (UTF-16LE aware)."""
    if not data:
        return None
    pr = printable_ratio(data[:65536])
    tail_note = ""
    if pr < 0.8:
        # script + appended binary payload (batch/HTA polyglots: "exit /b" then raw bytes)
        m = _TRI_BINARY_RUN.search(data, 0, 1 << 20)
        if m is None or m.start() < 256 or printable_ratio(data[:m.start()]) < 0.9:
            return None
        head = data[:m.start()]
        scores = _tri_lang_scores(decode_text(head))
        if not _tri_markup_lang(decode_text(head)) and max(scores.values()) < 4.0:
            return None
        tail_note = f" with appended binary data ({len(data) - m.start()} bytes)"
        data = head
    text = decode_text(data[: 4 * 1024 * 1024])
    if len(data) > 4 * 1024 * 1024:
        # very large scripts (padded blobs): the code that matters is often at the end
        text += "\n" + decode_text(data[-262144:])
    enc_note = (" (UTF-16LE)" if looks_utf16le(data) else "") + tail_note
    if "#@~^" in text:
        js_ctx = bool(re.search(r"jscript\.encode|@language\s*=\s*jscript|language\s*=\s*[\"']?jscript",
                                text[:65536], re.I))
        outside = re.sub(r"#@~\^.*?\^#~@", "", text, flags=re.S)
        if not js_ctx and re.search(r"\b(?:var|function)\b[^\n]{0,80}[;{]", outside):
            js_ctx = True
        if js_ctx:
            return {"kind": "script", "lang": "jse", "confidence": 0.95,
                    "detail": "Encoded JScript (JScript.Encode #@~^)" + enc_note}
        return {"kind": "script", "lang": "vbe", "confidence": 0.95,
                "detail": "Encoded VBScript (VBScript.Encode #@~^)" + enc_note}
    markup = _tri_markup_lang(text)
    if markup:
        lang, conf, detail = markup
        return {"kind": "script", "lang": lang, "confidence": conf, "detail": detail + enc_note}
    scores = _tri_lang_scores(text)
    best = max(scores, key=lambda k: scores[k])
    total = sum(scores.values())
    if scores[best] < 2.0:
        return {"kind": "script", "lang": "text", "confidence": 0.5 if pr > 0.95 else 0.35,
                "detail": "Plain text" + enc_note}
    share = scores[best] / total if total else 0
    conf = min(0.95, 0.35 + 0.05 * min(scores[best], 8) + 0.25 * share)
    return {"kind": "script", "lang": best, "confidence": round(conf, 3),
            "detail": f"{LANG_LABELS.get(best, best)} script (score {scores[best]:.1f})" + enc_note}


@detector("script", priority=80)
def _tri_detect_script(data: bytes, filename: str = "") -> dict | None:
    """Text scripts; capped below binary-signature confidences."""
    r = _tri_script_detect(data)
    if r:
        r = dict(r)
        r["confidence"] = min(r["confidence"], 0.9)
    return r


# --- encodings & obfuscation fingerprints ------------------------------------------

_TRI_FINGERPRINTS: list[tuple[str, str, str, re.Pattern, int]] = [
    # (id, name, technique, regex, min count)
    ("ps_encoded_command", "PowerShell -EncodedCommand", "Base64 UTF-16LE EncodedCommand",
     _tri_rx(r"(?:^|\s)-(?:e|en|enc|enco|encodedcommand|ec)\s+['\"]?[A-Za-z0-9+/]{20,}={0,2}"), 1),
    ("ps_invoke_obfuscation", "Invoke-Obfuscation", "Invoke-Obfuscation token/string obfuscation",
     _tri_rx(r"\(\s*['\"][{}0-9 ]{3,}['\"]\s*-f\b|\$\{[^}]{2,}\}|\.\(\s*\$(?:env:comspec|pshome|shellid|verbosepreference)"
             r"|\[sTrInG\]|(?:i`?e`?x|I`E`X)|\(\s*'[a-z]{1,6}'\s*\+\s*'[a-z]{1,6}'\s*\)"), 2),
    ("ps_char_arithmetic", "[char] arithmetic", "Character-code arithmetic",
     _tri_rx(r"\[char\]\s*\(?\s*0?x?[0-9a-f]+\s*[-+*/^]|\[char\[\]\]\s*\(|\[char\]\s*\d{2,3}"), 3),
    ("ps_format_reorder", "-f format reordering", "Format-string reordering",
     _tri_rx(r"['\"](?:\{\d{1,2}\}){2,}['\"]\s*-f\s"), 1),
    ("ps_replace_chain", "-replace chains", "String replacement chain",
     _tri_rx(r"(?:-replace\s*\(?\s*['\"][^'\"]{1,40}['\"]\s*,\s*['\"][^'\"]{0,40}['\"]\)?\s*){2,}|(?:\.Replace\s*\([^)]{1,60}\)\s*){2,}"), 1),
    ("ps_backtick_noise", "Backtick/case noise", "Escape-character noise",
     _tri_rx(r"\w`\w`?\w|[a-z][A-Z][a-z][A-Z][a-z]-[A-Za-z]", re.M), 4),
    ("ps_securestring_key", "SecureString with inline key", "SecureString decryption",
     _tri_rx(r"ConvertTo-SecureString[^\r\n]{0,400}-Key|SecureStringToBSTR"), 1),
    ("js_obfuscator_0x", "javascript-obfuscator _0x arrays", "String-array obfuscation",
     _tri_rx(r"\b_0x[0-9a-f]{4,6}\b", re.I), 8),
    ("js_eval_chain", "eval chains", "Dynamic eval chain",
     _tri_rx(r"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*['\"]"), 2),
    # obfuscator.io leftovers after partial decoding: proxy-object calls with hex index args,
    # e.g. Q.FdQZj(P, 0x55) (CASCADE, ICSE-SEIP 2026 - string-array fetchers behind proxies)
    ("js_proxy_calls", "Obfuscator proxy calls", "String-array fetchers behind proxy objects",
     _tri_rx(r"\b[A-Za-z_$][\w$]{0,5}\.[A-Za-z_$][\w$]{3,8}\(\s*[A-Za-z_$][\w$]{0,5}\s*,\s*0x[0-9a-f]{1,4}\s*\)", re.I), 10),
    ("js_fromcharcode", "String.fromCharCode", "Character-code decoding",
     _tri_rx(r"String\.fromCharCode\s*\("), 1),
    ("bat_dosfuscation", "Dosfuscation", "Dosfuscation (caret/variable noise)",
     _tri_rx(r"\^[A-Za-z0-9]|%[^%\s]{1,40}:~-?\d+,-?\d+%|%[^%\s]{1,40}:[^%=\s]{1,10}=[^%\s]{0,10}%"), 12),
    ("bat_substring", "Batch substring extraction", "Variable substring extraction",
     _tri_rx(r"%[\w#$]{1,40}:~-?\d+,-?\d+%|![\w#$]{1,40}:~-?\d+,-?\d+!"), 5),
    ("vb_chr_chain", "Chr() chains", "Character-code concatenation",
     _tri_rx(r"\bChrW?B?\s*\(\s*[\d&H]+\s*(?:[-+*\\/]\s*[\d&H]+\s*)?\)"), 6),
    ("vbe_encoded", "VBE/JSE encoding", "Script Encoder (#@~^) encoding",
     _tri_rx(r"#@~\^[A-Za-z0-9+/]{6}==", 0), 1),
    ("string_reversal", "String reversal", "String reversal",
     _tri_rx(r"\bStrReverse\s*\(|\.reverse\(\)\s*\.join|\[array\]::Reverse|\[-1\.\.-\d+\]|-join\s*\(?\s*\$\w+\[\s*-1\s*\.\."), 1),
    ("xor_loop", "XOR loops", "XOR decoding",
     _tri_rx(r"-bxor\b|\bXor\b|\^\s*0x[0-9a-f]{1,2}\b|charCodeAt\([^)]*\)\s*\^|\^=\s*\w"), 1),
    ("inline_aes", "Inline AES", "AES decryption",
     _tri_rx(r"\b(?:AesManaged|AesCryptoServiceProvider|RijndaelManaged|Aes\]::Create|CreateDecryptor|CryptoJS\.AES|Security\.Cryptography\.Aes)\b"), 1),
    ("inline_rc4", "Inline RC4", "RC4 decryption",
     _tri_rx(r"\brc4\b|\bARC4\b|%\s*256\b[^\r\n]{0,120}%\s*256\b|\bS\[\s*\w+\s*\]\s*,\s*\$?S\[\s*\w+\s*\]\s*=\s*\$?S\["), 1),
    ("inline_gzip", "Inline GZip/Deflate", "GZip/Deflate decompression",
     _tri_rx(r"\b(?:GzipStream|DeflateStream|IO\.Compression|ZLibStream|pako\.inflate|zlib\.decompress|H4sI[A-Za-z0-9+/]{8})"), 1),
    ("base64_blob", "Base64 blob", "Base64 encoding",
     _tri_rx(r"[A-Za-z0-9+/]{80,}={0,2}", 0), 1),
    ("hex_blob", "Hex blob", "Hex encoding",
     _tri_rx(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){60,}(?![0-9A-Fa-f])|(?:\\x[0-9A-Fa-f]{2}){20,}|(?:0x[0-9A-Fa-f]{2}\s*,\s*){20,}", 0), 1),
    ("decimal_array", "Decimal array", "Decimal character array",
     _tri_rx(r"(?:\b\d{2,3}\s*[,;]\s*){20,}\d{2,3}\b", 0), 1),
    ("string_concat_chain", "String concatenation chains", "String concatenation",
     _tri_rx(r"(?:['\"][^'\"\r\n]{1,6}['\"]\s*[+&]\s*){6,}"), 2),
    ("xlm_char_concat", "XLM CHAR() concatenation", "Excel 4.0 CHAR() concatenation",
     _tri_rx(r"CHAR\s*\(\s*\d+\s*\)\s*&", re.I), 4),
]

#: weight of each fingerprint in the obfuscation score
_TRI_FP_WEIGHT = {
    "ps_encoded_command": 0.45, "ps_invoke_obfuscation": 0.5, "ps_char_arithmetic": 0.4,
    "ps_format_reorder": 0.4, "ps_replace_chain": 0.3, "ps_backtick_noise": 0.35,
    "ps_securestring_key": 0.4, "js_obfuscator_0x": 0.55, "js_proxy_calls": 0.55, "js_eval_chain": 0.25,
    "js_fromcharcode": 0.25, "bat_dosfuscation": 0.5, "bat_substring": 0.45, "vb_chr_chain": 0.4,
    "vbe_encoded": 0.7, "string_reversal": 0.25, "xor_loop": 0.2, "inline_aes": 0.35,
    "inline_rc4": 0.35, "inline_gzip": 0.35, "base64_blob": 0.35, "hex_blob": 0.35,
    "decimal_array": 0.35, "string_concat_chain": 0.25, "xlm_char_concat": 0.4,
    "utf16le_text": 0.05, "long_lines": 0.15, "high_entropy_strings": 0.2,
}


def triage_fingerprints(text: str) -> list[dict]:
    """Return obfuscator fingerprints [{id, name, technique, count}] for ``text``."""
    t = text[: LIMITS["max_regex_input"]]
    out: list[dict] = []
    for fid, name, tech, rx, minimum in _TRI_FINGERPRINTS:
        n = 0
        for _ in rx.finditer(t):
            n += 1
            if n >= 10000:
                break
        if n >= minimum:
            out.append({"id": fid, "name": name, "technique": tech, "count": n})
    lines = t.splitlines() or [t]
    longest = max((len(x) for x in lines), default=0)
    if longest > 2000 and len(lines) < 50:
        out.append({"id": "long_lines", "name": "Very long lines", "technique": "Line packing",
                    "count": sum(1 for x in lines if len(x) > 2000)})
    strings = re.findall(r"['\"]([^'\"\r\n]{40,})['\"]", t[:1 << 20])
    hi = [s for s in strings[:500] if entropy(s.encode("utf-8", "replace")) > 5.0 and " " not in s[:60]]
    if len(hi) >= 2:
        out.append({"id": "high_entropy_strings", "name": "High-entropy string literals",
                    "technique": "Encoded string literals", "count": len(hi)})
    return out


def _tri_encodings(data: bytes, text: str, fps: list[dict]) -> list[str]:
    enc: list[str] = []
    if data.startswith(b"\xef\xbb\xbf"):
        enc.append("utf8-bom")
    if looks_utf16le(data):
        enc.append("utf16le")
    ids = {f["id"] for f in fps}
    mapping = (("vbe_encoded", "vbe"), ("ps_encoded_command", "encoded_command"),
               ("base64_blob", "base64"), ("hex_blob", "hex"), ("decimal_array", "decimal_array"),
               ("inline_gzip", "gzip"), ("js_fromcharcode", "char_codes"),
               ("vb_chr_chain", "char_codes"), ("ps_char_arithmetic", "char_codes"),
               ("xlm_char_concat", "char_codes"), ("ps_securestring_key", "securestring"))
    for fid, name in mapping:
        if fid in ids and name not in enc:
            enc.append(name)
    if re.search(r"(?:%[0-9A-Fa-f]{2}){12,}", text[:1 << 20]):
        enc.append("url_encoding")
    if re.search(r"(?:\\u[0-9A-Fa-f]{4}){8,}", text[:1 << 20]):
        enc.append("unicode_escapes")
    return enc


#: obfuscation levels (after Chai et al., "Invoke-Deobfuscation", DSN 2022, which scores
#: obfuscation mitigation per technique class): L1 token/case noise, L2 string operations,
#: L3 encodings/encryption.
_TRI_FP_LEVEL = {
    "ps_backtick_noise": 1, "bat_dosfuscation": 1, "ps_invoke_obfuscation": 1, "long_lines": 1,
    "utf16le_text": 1,
    "ps_format_reorder": 2, "ps_replace_chain": 2, "string_reversal": 2, "string_concat_chain": 2,
    "vb_chr_chain": 2, "ps_char_arithmetic": 2, "js_fromcharcode": 2, "js_obfuscator_0x": 2,
    "js_proxy_calls": 2,
    "bat_substring": 2, "xlm_char_concat": 2, "js_eval_chain": 2,
    "base64_blob": 3, "hex_blob": 3, "decimal_array": 3, "ps_encoded_command": 3, "inline_gzip": 3,
    "xor_loop": 3, "inline_aes": 3, "inline_rc4": 3, "vbe_encoded": 3, "ps_securestring_key": 3,
    "high_entropy_strings": 3,
}


_TRI_NET_STATIC = re.compile(r"\[(?:System\.)?[A-Za-z_][\w.]{0,60}(?:\[\])?\]::[A-Za-z_]\w*")
#: crypto / compression primitives: obfuscation only when they work on embedded data
_TRI_CRYPTO_FPS = {"inline_aes", "inline_rc4", "xor_loop", "inline_gzip"}
_TRI_DATA_FPS = {"base64_blob", "hex_blob", "decimal_array", "high_entropy_strings", "ps_encoded_command",
                 "ps_securestring_key", "vbe_encoded"}


def obfuscation_measure(text: str, fps: list[dict], ent: float, lang: str | None) -> dict:
    """Weighted fingerprint-hit count per level.

    Returns {"score": 0..1 (capped), "raw": uncapped weighted count, "levels": {L1, L2, L3}}.
    Each fingerprint contributes ``weight * (1 + 0.25*log2(count))`` so partial decoding
    (fewer hits) lowers ``raw`` even when ``score`` is saturated.
    """
    levels = {"L1": 0.0, "L2": 0.0, "L3": 0.0}
    for f in fps:
        w = _TRI_FP_WEIGHT.get(f["id"], 0.2) * (1.0 + 0.25 * math.log2(max(1, int(f.get("count", 1)))))
        levels[f"L{_TRI_FP_LEVEL.get(f['id'], 2)}"] += w
    s = sum(levels.values())
    t = text[:262144]
    if t and "]::" in t:
        # plain .NET static calls ([IntPtr]::Zero, [Array]::Copy) are punctuation-heavy but
        # not obfuscation: count them as one word each
        t = _TRI_NET_STATIC.sub("Static", t)
    if t:
        letters = sum(ch.isalpha() for ch in t)
        spaces = sum(ch.isspace() for ch in t)
        sym = len(t) - letters - spaces - sum(ch.isdigit() for ch in t)
        if len(t) > 200 and spaces / len(t) < 0.03:
            levels["L1"] += 0.15
            s += 0.15
        if len(t) > 200 and sym / len(t) > 0.3:
            levels["L1"] += 0.15
            s += 0.15
        if lang not in (None, "text") and ent > 5.6:
            s += 0.1
    return {"score": round(min(1.0, s), 3), "raw": round(s, 4),
            "levels": {k: round(v, 3) for k, v in levels.items()}}


def _tri_obfuscation_score(text: str, fps: list[dict], ent: float, lang: str | None) -> float:
    return obfuscation_measure(text, fps, ent, lang)["score"]


def _tri_detect_best(data: bytes, filename: str) -> dict:
    best: dict | None = None
    best_key: tuple = ()
    for e in REG.detectors:
        try:
            r = e.fn(data, filename)
        except Exception:  # noqa: BLE001 - a broken detector must not break triage
            continue
        if not r or not r.get("kind"):
            continue
        key = (float(r.get("confidence", 0)), -e.priority)
        if best is None or key > best_key:
            best, best_key = dict(r), key
            best["detector"] = e.name
    if best is None:
        pr = printable_ratio(data[:65536]) if data else 0.0
        if not data:
            best = {"kind": "unknown", "lang": None, "confidence": 0.0, "detail": "empty"}
        elif pr >= 0.8:
            best = {"kind": "script", "lang": "text", "confidence": 0.3, "detail": "Text"}
        else:
            best = {"kind": "binary", "lang": None, "confidence": 0.3,
                    "detail": "Unrecognised binary data"}
    return best


_TRI_PS_LONG_VAR = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]{24,}\}?")


@provide("triage")
def triage(data: bytes, filename: str = "") -> dict:
    """Triage a blob: kind, lang, confidence, detail, encodings, fingerprints,
    entropy, printable_ratio, obfuscated, obfuscation_score, magic.

    Detection uses content only; ``filename`` is informational.
    """
    data = data or b""
    best = _tri_detect_best(data, filename)
    kind = best.get("kind") or "unknown"
    lang = best.get("lang") if kind == "script" else None
    ent = entropy(data[: 1 << 20])
    pr = printable_ratio(data[:65536])
    fps: list[dict] = []
    enc: list[str] = []
    score = 0.0
    measure = {"score": 0.0, "raw": 0.0, "levels": {"L1": 0.0, "L2": 0.0, "L3": 0.0}}
    crypto_runtime = False
    if kind == "script" or (kind in ("binary", "unknown") and pr > 0.7):
        text = decode_text(data[: LIMITS["max_regex_input"]])
        if lang == "powershell":
            # long random variable names (renamed away by the beautifier) are not encoded data:
            # without this they read as base64 blobs / high-entropy strings
            text = _TRI_PS_LONG_VAR.sub("$v", text)
        fps = triage_fingerprints(text)
        if lang and lang not in ("batch", "text"):
            # batch-only fingerprints ("^" escapes, %v:~n,m%) misfire on other languages (JS XOR)
            fps = [f for f in fps if not f["id"].startswith("bat_")]
        if looks_utf16le(data):
            fps.append({"id": "utf16le_text", "name": "UTF-16LE text", "technique": "UTF-16LE encoding",
                        "count": 1})
        enc = _tri_encodings(data, text, fps)
        tent = entropy(text[: 1 << 20].encode("utf-8", "replace"))
        measure = obfuscation_measure(text, fps, tent, lang)
        score = measure["score"]
        ids = {f["id"] for f in fps}
        if ids & _TRI_CRYPTO_FPS and not ids & _TRI_DATA_FPS and score >= 0.35:
            # AES/XOR/GZip over data fetched at runtime (no embedded ciphertext): the code
            # itself is readable, so it is not an undecoded obfuscated layer
            rest = obfuscation_measure(text, [f for f in fps if f["id"] not in _TRI_CRYPTO_FPS], tent, lang)
            if rest["score"] < 0.35:
                crypto_runtime = True
    elif kind == "binary" and ent > 7.2:
        enc = ["high_entropy"]
    out = {
        "kind": kind, "lang": lang, "confidence": round(float(best.get("confidence", 0)), 3),
        "detail": best.get("detail", ""), "subtype": best.get("subtype"),
        "detector": best.get("detector"),
        "encodings": enc, "fingerprints": fps, "entropy": round(ent, 3),
        "printable_ratio": round(pr, 3), "obfuscated": score >= 0.35 and not crypto_runtime,
        "crypto_on_runtime_data": crypto_runtime,
        "obfuscation_score": score, "obfuscation_raw": measure["raw"],
        "obfuscation_levels": measure["levels"], "magic": data[:16].hex(), "size": len(data),
    }
    return out


@provide("triage_script_lang")
def triage_script_lang(text: str) -> dict:
    """Language heuristics for a text snippet (used by engines to label output)."""
    r = _tri_script_detect(text.encode("utf-8", "replace")) or {}
    return {"lang": r.get("lang", "text"), "confidence": r.get("confidence", 0.0),
            "detail": r.get("detail", "")}


# --- selftests -------------------------------------------------------------------

def _tri_mk_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, d in files.items():
            zf.writestr(n, d)
    return buf.getvalue()


def _tri_ct(main: str) -> bytes:
    return ('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/'
            'content-types"><Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/word/document.xml" ContentType="{main}"/></Types>').encode()


@selftest("triage: binary formats by magic", "pipeline")
def _st_triage_binary() -> None:
    def k(data: bytes) -> dict:
        return triage(data, "x.txt")       # wrong extension on purpose
    assert k(_TRI_OLE_MAGIC + b"\x00" * 600 + "WordDocument".encode("utf-16-le"))["kind"] == "ole"
    msi = bytearray(_TRI_OLE_MAGIC + b"\x00" * (1024 - 8))
    struct.pack_into("<H", msi, 0x1E, 9)
    struct.pack_into("<I", msi, 0x30, 0)
    msi[512 + 0x50:512 + 0x60] = uuid.UUID("000C1084-0000-0000-C000-000000000046").bytes_le
    t = k(bytes(msi))
    assert t["kind"] == "ole" and t["subtype"] == "msi" and "Windows Installer package" in t["detail"], t
    msg = _TRI_OLE_MAGIC + b"\x00" * 600 + "__substg1.0_0037001F".encode("utf-16-le")
    assert k(msg)["kind"] == "msg"
    docm = _tri_mk_zip({"[Content_Types].xml": _tri_ct(
        "application/vnd.ms-word.document.macroEnabled.main+xml"), "word/document.xml": b"<w/>"})
    t = k(docm)
    assert t["kind"] == "ooxml" and t["subtype"] == "docm", t
    xlsx = _tri_mk_zip({"[Content_Types].xml": _tri_ct(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml")})
    assert k(xlsx)["subtype"] == "xlsx"
    xlsb = _tri_mk_zip({"[Content_Types].xml": _tri_ct("application/vnd.ms-excel.sheet.binary.macroEnabled.main")})
    assert k(xlsb)["subtype"] == "xlsb"
    pptm = _tri_mk_zip({"[Content_Types].xml": _tri_ct(
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml")})
    assert k(pptm)["subtype"] == "pptm"
    assert k(_tri_mk_zip({"a.txt": b"hello"}))["kind"] == "zip"
    assert k(b"{\\rtf1\\ansi hello}")["kind"] == "rtf"
    assert k(b"{\\rt\\ansi hello}")["kind"] == "rtf"
    assert k(b"\x00" * 100 + b"%PDF-1.7\n1 0 obj")["kind"] == "pdf"
    assert k(_TRI_ONENOTE_GUIDS[0] + b"\x00" * 64)["kind"] == "onenote"
    assert k(b"\x4c\x00\x00\x00" + _TRI_LNK_CLSID + b"\x00" * 60)["kind"] == "lnk"
    iso = bytearray(0x9000)
    iso[0x8001:0x8006] = b"CD001"
    assert k(bytes(iso))["kind"] == "iso"
    assert k(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 30)["kind"] == "7z"
    assert k(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 30)["kind"] == "rar"
    assert k(gzip.compress(b"hello"))["kind"] == "gzip"
    assert k(b"\x89PNG\r\n\x1a\n" + b"\x00" * 30)["kind"] == "image"
    assert k(b"GIF89a" + b"\x00" * 30)["kind"] == "image"
    assert k(b"RIFF\x00\x00\x00\x00WEBPVP8 " + b"\x00" * 20)["kind"] == "image"
    mz = bytearray(512)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, 0x80)
    mz[0x80:0x84] = b"PE\x00\x00"
    assert k(bytes(mz))["kind"] in ("pe", "dotnet")
    assert k(b"\x7fELF\x02\x01\x01" + b"\x00" * 40)["kind"] == "elf"
    sc = b"\xfc\xe8\x82\x00\x00\x00\x60\x89\xe5\x31\xc0\x64\x8b\x50\x30" + bytes(range(256)) * 2
    assert k(sc)["kind"] == "shellcode", k(sc)
    eml = (b"Received: from a by b\r\nFrom: a@example.test\r\nTo: b@example.test\r\n"
           b"Subject: hello\r\nMIME-Version: 1.0\r\n\r\nbody")
    assert k(eml)["kind"] == "eml"
    flat = b'<?xml version="1.0"?><?mso-application progid="Word.Document"?><pkg:package xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage"></pkg:package>'
    assert k(flat)["kind"] == "flatopc"
    assert k(random.Random(3).randbytes(2048))["kind"] in ("binary", "unknown")


@selftest("triage: levelled obfuscation score drops with partial decoding", "pipeline")
def _st_triage_levels() -> None:
    heavy = "@echo off\n" + "".join(f"%v:~{i % 9},1%^e^c" for i in range(300)) + "\n"
    light = "@echo off\n" + "".join(f"%v:~{i % 9},1%" for i in range(40)) + "\n"
    th, tl = triage(heavy.encode()), triage(light.encode())
    assert th["obfuscation_score"] >= tl["obfuscation_score"]
    assert th["obfuscation_raw"] > tl["obfuscation_raw"] > 0, (th["obfuscation_raw"], tl["obfuscation_raw"])
    assert th["obfuscation_levels"]["L1"] > 0 and tl["obfuscation_levels"]["L2"] > 0
    enc = base64.b64encode(b"x" * 300).decode()
    assert triage(f"$a='{enc}'".encode())["obfuscation_levels"]["L3"] > 0
    assert triage(b'Write-Host "hello"')["obfuscation_raw"] == 0


@selftest("triage: MalDoc-in-PDF polyglot routed to an MHT child", "pipeline")
def _st_triage_maldoc_pdf() -> None:
    ole = _TRI_OLE_MAGIC + b"\x00" * 600 + "WordDocument".encode("utf-16-le") + b"\x00" * 600
    amime = b"ActiveMime\x00\x00\x01\xf0" + b"\x00" * 36 + zlib.compress(ole)
    b64 = base64.encodebytes(amime).decode()
    poly = ("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\nMIME-Version: 1.0\n"
            'Content-Type: multipart/related; boundary="BND"\n\n--BND\nContent-Location: file:///C:/doc.htm\n'
            "Content-Type: text/html\n\n<html><xml><w:WordDocument></w:WordDocument></xml></html>\n--BND\n"
            "Content-Location: file:///C:/editdata.mso\nContent-Transfer-Encoding: base64\n"
            f"Content-Type: application/x-mso\n\n{b64}\n--BND--\n").encode()
    t = triage(poly)
    assert t["kind"] == "pdf" and t["subtype"] == "maldoc-in-pdf", t
    assert not is_maldoc_in_pdf(b"%PDF-1.7\n1 0 obj<<>>endobj")
    ctx = AnalysisContext(poly, "x.pdf")
    try:
        lyr = ctx.add_layer(poly)
        kids = _tri_extract_maldoc_in_pdf(ctx, lyr) or []
        assert any(k.data.startswith(_TRI_OLE_MAGIC) for k in kids), [k.name for k in kids]
        assert any(k.name == "embedded.mht" for k in kids) and "maldoc_in_pdf" in ctx.findings
    finally:
        ctx.cleanup()


@selftest("triage: script languages and fingerprints", "pipeline")
def _st_triage_scripts() -> None:
    def lang(s: str | bytes) -> str | None:
        return triage(s.encode() if isinstance(s, str) else s)["lang"]
    assert lang('$a = "hello"\nWrite-Host $a\n') == "powershell"
    assert lang('Dim s\nSet o = CreateObject("Scripting.FileSystemObject")\nWScript.Echo "hello"\n') == "vbscript"
    assert lang('#@~^CAAAAA==W/ZG,J4+^VKJLAMAAA==^#~@') == "vbe"
    assert lang('<script language="JScript.Encode">#@~^CAAAAA==W/ZG,J4+^VKJLAMAAA==^#~@</script>') in ("jse", "hta")
    assert lang('var s = "hello";\nfunction f(a) { return a; }\nWScript.Echo(f(s));\n') == "jscript"
    assert lang('@echo off\nset a=hello\necho %a%\n') == "batch"
    assert lang('<html><head><hta:application id="x"/></head><body></body></html>') == "hta"
    assert lang('<job id="a"><script language="VBScript">WScript.Echo "hello"</script></job>') == "wsf"
    assert lang('Attribute VB_Name = "Module1"\nSub AutoOpen()\nMsgBox "hello"\nEnd Sub\n') == "vba"
    assert lang('=CHAR(72)&CHAR(105)\n=ALERT("hello")\n=HALT()\n') == "xlm"
    assert lang("just some words in a sentence.") == "text"
    assert lang('Write-Host "hello"; $x = 1\n'.encode("utf-16-le")) == "powershell"
    enc = base64.b64encode('Write-Host "hello"'.encode("utf-16-le")).decode()
    t = triage(f"powershell.exe -nop -w hidden -EncodedCommand {enc}".encode())
    ids = {f["id"] for f in t["fingerprints"]}
    assert "ps_encoded_command" in ids and "encoded_command" in t["encodings"] and t["obfuscated"], t
    js = "var _0x1a2b=['a','b'];" + ";".join(f"_0x1a2b[{i % 2}]+_0x3c4d" for i in range(12))
    assert "js_obfuscator_0x" in {f["id"] for f in triage(js.encode())["fingerprints"]}
    vb = "Execute " + " & ".join(f"Chr({60 + i})" for i in range(10))
    assert "vb_chr_chain" in {f["id"] for f in triage(vb.encode())["fingerprints"]}
    plain = triage(b'Write-Host "hello"\n')
    assert not plain["obfuscated"], plain


@selftest("triage: long PowerShell variable names are not base64 blobs", "pipeline")
def _st_tri_ps_long_vars() -> None:
    rnd = random.Random(5)
    names = ["".join(rnd.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                     for _ in range(120)) for _ in range(6)]
    code = "\n".join(f"${n} = Get-Date; Write-Host ${n}" for n in names) + "\n"
    t = triage(code.encode())
    assert t["lang"] == "powershell", t["lang"]
    assert "base64_blob" not in {f["id"] for f in t["fingerprints"]}, t["fingerprints"]
    assert not t["obfuscated"], t


@selftest("triage: VBScript building a cmd line is VBScript, not batch", "pipeline")
def _st_tri_vbs_vs_batch() -> None:
    vbs = ('a1 = "cript.Sh": b2 = "ell": CreateObject("WS" & a1 & b2).Run "cmd /V /D /c ""set x=hello'
           '&&set y=wor&&echo !x! %y%ld&&start cmd /c echo done"" ", 0, False\n')
    t = triage(vbs.encode())
    assert t["lang"] == "vbscript", (t["lang"], _tri_lang_scores(vbs))
    assert triage(b'@echo off\nset a=hello\nset b=x\ncmd /c "echo %a%&&echo %b%"\n')["lang"] == "batch"
    # AES over data fetched at runtime (no embedded ciphertext) is not undecoded obfuscation
    ps = ("$a = [Security.Cryptography.Aes]::Create()\n$d = $a.CreateDecryptor().TransformFinalBlock($b, 0, $n)\n"
          "[IntPtr]::Zero; [Array]::Copy($d, $e, 4); Write-Host \"hello\"\n")
    t = triage(ps.encode())
    assert not t["obfuscated"] and t["crypto_on_runtime_data"], t
