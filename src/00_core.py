#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NonPE Analyser - local, browser-based analysis of non-PE malware.

Scripts (PowerShell, VBS/VBE, JS/JSE, BAT/CMD, HTA, WSF, VBA, XLM), documents
(Office, RTF, PDF, OneNote), containers (LNK, EML/MSG, ISO/IMG, ZIP) and
QR/link phishing. Produces verdicts, IOCs, decoded layers, payloads, the final
beautified script and tiered YARA rules.

ARCHITECTURE NOTES
==================
* Single shipped file.  This script is generated from ``src/NN_*.py`` parts by
  ``tools/build.py`` (parts are concatenated in numeric order).  Edit the parts,
  not this file.  Every part carries its section banner (CONFIG, SETUP, STORAGE,
  TRIAGE, ENGINES, DEOBFUSCATORS, EMULATORS, DOCUMENTS, QR, SANDBOX, IOC,
  VERDICT, RECIPES, YARA, AI PROVIDERS, MCP, WEB API, FRONTEND, CLI).
* Parts never import each other.  They talk through the registry ``REG``:
    - ``@detector``      file-type detection (magic bytes)
    - ``@extractor``     containers / documents -> child layers + document info
    - ``@engine``        script deobfuscators, tiered: binref > python > recipe >
                         cyberchef > emulation > sandbox > ai
    - ``@beautifier``    final-script formatting per language
    - ``@ioc_extractor`` / ``@finding_rule`` / ``@ingest_hook`` / ``@post_hook``
    - ``@command``       CLI subcommands, ``@selftest`` regression tests,
                         ``@setup_check`` setup steps
    - ``provide(name)`` / ``service(name)`` named services between parts.
* One ``AnalysisContext`` per analysis (own temp folder, no shared state).
  ``AnalysisContext.to_report()`` is the canonical report JSON.
* Safety: samples are never executed natively.  Emulators are side-effect
  free; the Docker sandbox is optional and opt-in; extracted URLs are never
  fetched; AI is off by default and AI output is untrusted.  See SECURITY.md.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import contextlib
import copy
import dataclasses
import datetime as _dt
import gzip
import hashlib
import html
import importlib
import io
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import platform
import queue
import random
import re
import secrets
import shutil
import socket
import sqlite3
import string
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import unicodedata
import uuid
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

# =============================================================================
# CONFIG
# =============================================================================

APP_NAME = "NonPE Analyser"
APP_SLUG = "NonPE_Analyser"
VERSION = "1.1.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
SCRIPT_PATH = Path(__file__).resolve()
REPO_DIR = SCRIPT_PATH.parent
BUILTIN_RECIPES_DIR = REPO_DIR / "builtin_recipes"
VENDOR_DIR = REPO_DIR / "vendor"
ZIP_PASSWORD = "infected"

#: Hard parser / emulator limits (section 3.9).  Parts must respect these.
LIMITS: dict[str, int] = {
    "max_sample_bytes": 64 * 1024 * 1024,
    "max_layer_bytes": 64 * 1024 * 1024,
    "max_decompressed_bytes": 256 * 1024 * 1024,
    "max_total_extracted_bytes": 512 * 1024 * 1024,
    "default_max_depth": 15,
    "max_depth_cap": 40,
    "max_layers": 400,
    "max_children_per_layer": 200,
    "max_archive_members": 2000,
    "max_nesting": 8,            # embedded-object / container recursion
    "max_regex_input": 8 * 1024 * 1024,
    "emulator_timeout_s": 10,
    "analysis_budget_s": 150,    # whole-analysis wall clock; later layers are reported, not decoded
    "emulator_memory_mb": 256,
    "render_timeout_s": 60,
    "render_memory_mb": 1024,
    "plugin_timeout_s": 10,
    "plugin_memory_mb": 256,
    "sandbox_timeout_s": 60,
    "ai_max_retries": 3,
    "digest_max_chars": 6000,
}

#: Canonical kinds (file types) and script languages.  Use these strings.
SCRIPT_LANGS = (
    "powershell", "vbscript", "vbe", "jscript", "jse", "batch", "hta", "wsf",
    "vba", "xlm", "text",
)
FILE_KINDS = (
    "script",      # see Layer.lang for the language
    "ole", "ooxml", "flatopc", "rtf", "pdf", "onenote", "lnk", "eml", "msg",
    "iso", "zip", "7z", "rar", "gzip", "image",
    "pe", "dotnet", "elf", "shellcode", "binary", "unknown",
)
#: Kinds that end the layer loop (payloads).
TERMINAL_KINDS = ("pe", "dotnet", "elf", "shellcode")

_DEFAULT_CONFIG: dict[str, Any] = {
    "first_run_done": False,
    "port": DEFAULT_PORT,
    "theme": "dark",
    "hide_account_email": True,
    "retention_days": 0,              # 0 = keep forever
    "tool_paths": {},                 # optional tool name -> configured path
    "sandbox": {"cpus": 1, "memory_mb": 512, "pids": 128, "timeout_s": 60,
                "seccomp": "docker-default", "iex_mode": "log"},
    "ai": {"default_provider": None, "providers": {}},
    "goodware_folder": None,
}

_config_lock = threading.RLock()
_config_cache: dict[str, Any] | None = None


def data_dir() -> Path:
    """Return the data folder (env ``NPA_DATA_DIR`` overrides the default)."""
    env = os.environ.get("NPA_DATA_DIR")
    if env:
        return Path(env).expanduser().resolve()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_SLUG
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "share") / APP_SLUG


DATA_SUBDIRS = ("samples", "payloads", "recipes", "reports", "logs", "rules",
                "rules/families", "cache", "jobs", "keys")


def ensure_data_dirs() -> Path:
    """Create the data folder layout and return its path."""
    root = data_dir()
    for sub in DATA_SUBDIRS:
        (root / sub).mkdir(parents=True, exist_ok=True)
    return root


def load_config() -> dict[str, Any]:
    """Load ``config.json`` merged over defaults (cached, thread-safe)."""
    global _config_cache
    with _config_lock:
        if _config_cache is not None:
            return _config_cache
        cfg = copy.deepcopy(_DEFAULT_CONFIG)
        path = data_dir() / "config.json"
        try:
            if path.is_file():
                user = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(user, dict):
                    _deep_merge(cfg, user)
        except (OSError, ValueError):
            pass
        _config_cache = cfg
        return cfg


def save_config(cfg: dict[str, Any] | None = None) -> None:
    """Persist the configuration atomically."""
    global _config_cache
    with _config_lock:
        if cfg is not None:
            _config_cache = cfg
        cfg = _config_cache if _config_cache is not None else load_config()
        root = ensure_data_dirs()
        atomic_write(root / "config.json", json.dumps(cfg, indent=2).encode("utf-8"))


def reset_config_cache() -> None:
    """Forget the cached config (tests switch data folders)."""
    global _config_cache
    with _config_lock:
        _config_cache = None


def _deep_merge(dst: dict, src: dict) -> None:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v


def atomic_write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically (temp file + replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# --- logging -----------------------------------------------------------------

_SECRET_RE = re.compile(
    r"(?i)(sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*"
    r"|(?:api[_-]?key|token|secret|password|authorization)\s*[:=]\s*\S+)"
)


def redact(text: str) -> str:
    """Strip anything that looks like a credential from ``text``."""
    return _SECRET_RE.sub("[REDACTED]", text)


class _RedactingJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": _dt.datetime.fromtimestamp(record.created, _dt.timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact(record.getMessage()),
        }
        if record.exc_info:
            entry["exc"] = redact(self.formatException(record.exc_info))
        extra = getattr(record, "data", None)
        if isinstance(extra, dict):
            entry["data"] = json.loads(redact(json.dumps(extra, default=str)))
        return json.dumps(entry, ensure_ascii=False)


_log_ready = False


def get_logger(name: str = "npa") -> logging.Logger:
    """Return a logger writing redacted JSON lines into ``logs/``."""
    global _log_ready
    root = logging.getLogger("npa")
    if not _log_ready:
        _log_ready = True
        root.setLevel(logging.INFO)
        root.propagate = False
        try:
            logs = ensure_data_dirs() / "logs"
            h = logging.handlers.RotatingFileHandler(
                logs / "npa.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
            h.setFormatter(_RedactingJsonFormatter())
            root.addHandler(h)
        except OSError:
            root.addHandler(logging.NullHandler())
    return root if name == "npa" else root.getChild(name.removeprefix("npa."))


# --- optional imports ----------------------------------------------------------

OPTIONAL_STATUS: dict[str, str] = {}
_optional_cache: dict[str, Any] = {}


def optional_import(module: str) -> Any | None:
    """Import ``module`` lazily; return None (and record why) when missing."""
    if module in _optional_cache:
        return _optional_cache[module]
    try:
        mod = importlib.import_module(module)
        OPTIONAL_STATUS[module] = "ok"
    except Exception as exc:  # noqa: BLE001 - any import failure means unavailable
        mod = None
        OPTIONAL_STATUS[module] = f"unavailable: {type(exc).__name__}: {exc}"[:300]
    _optional_cache[module] = mod
    return mod


# =============================================================================
# CORE MODEL (shared by every section)
# =============================================================================

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICTS = ("Malicious", "Suspicious", "Clean", "Unknown")
LAYER_STATUSES = ("pending", "decoded", "final", "unknown_obfuscation", "payload",
                  "container", "error", "skipped")


def now_iso() -> str:
    """Current UTC time as ISO-8601."""
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def new_id(n: int = 12) -> str:
    """Random lowercase hex id."""
    return secrets.token_hex(n // 2 + 1)[:n]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_hex(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def sha1_hex(data: bytes) -> str:
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0..8)."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


_PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def printable_ratio(data: bytes | str) -> float:
    """Fraction of printable ASCII characters (UTF-16LE aware for bytes)."""
    if isinstance(data, str):
        if not data:
            return 0.0
        # non-ASCII letters / emoji (incl. code points newer than this Python's Unicode table) count;
        # controls and U+FFFD (undecodable bytes) do not
        return sum(1 for ch in data if ch.isprintable() or ch in "\t\r\n"
                   or (ch > "\x9f" and ch != "\ufffd" and unicodedata.category(ch) == "Cn")) / len(data)
    if not data:
        return 0.0
    if looks_utf16le(data):
        return printable_ratio(_decode_prefix(data[2:] if data[:2] == b"\xff\xfe" else data, "utf-16-le"))
    if data[:2] == b"\xff\xfe":
        data = data[2:]
    if max(data) >= 0x80:
        txt = _decode_prefix(data, "utf-8", strict=True)
        if txt is not None:
            # UTF-8 text (Cyrillic, emoji...): count characters, not bytes
            return printable_ratio(txt)
    if looks_utf16be(data):
        data = data[3::2] if data[:2] == b"\xfe\xff" else data[1::2]
    if not data:
        return 0.0
    return sum(1 for b in data if b in _PRINTABLE) / len(data)


def _decode_prefix(data: bytes, enc: str, strict: bool = False) -> str | None:
    """Decode ``data`` tolerating a character cut at the end; ``strict``: None if invalid elsewhere."""
    if enc == "utf-16-le" and len(data) % 2:
        data = data[:-1]
    try:
        return data.decode(enc)
    except UnicodeDecodeError as e:
        if e.start >= len(data) - 4:
            return data[:e.start].decode(enc, "replace")
        return None if strict else data.decode(enc, "replace")


def looks_utf16le(data: bytes) -> bool:
    """True when ``data`` looks like UTF-16LE text."""
    if data[:2] == b"\xff\xfe":
        body = data[2:4098]
        # FF FE + plain single-byte text is a BOM trick (batch droppers), not UTF-16
        if len(body) >= 8 and body.count(0) == 0 and sum(1 for b in body if 32 <= b < 127 or b in (9, 10, 13)) \
                > 0.85 * len(body):
            return False
        return True
    sample = data[:4096]
    if len(sample) < 8:
        return False
    odd = sample[1::2]
    return odd.count(0) / max(1, len(odd)) > 0.85 and sample[0::2].count(0) / max(1, len(sample[0::2])) < 0.2


def looks_utf16be(data: bytes) -> bool:
    """True when ``data`` looks like UTF-16BE text (BOM ``FE FF`` or zero high bytes first)."""
    if data[:2] == b"\xfe\xff":
        return True
    sample = data[:4096]
    if len(sample) < 8:
        return False
    even = sample[0::2]
    return even.count(0) / max(1, len(even)) > 0.85 and sample[1::2].count(0) / max(1, len(sample[1::2])) < 0.2


def decode_text(data: bytes) -> str:
    """Best-effort bytes -> str for scripts (BOMs, UTF-16LE, UTF-8, cp1252)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if looks_utf16le(data):
        body = data[2:] if data.startswith(b"\xff\xfe") else data
        return body.decode("utf-16-le", "replace")
    if data.startswith(b"\xff\xfe"):
        # BOM trick: FF FE in front of single-byte text (cmd.exe ignores it)
        data = data[2:]
    if data.startswith(b"\xfe\xff") or looks_utf16be(data):
        body = data[2:] if data.startswith(b"\xfe\xff") else data
        return body.decode("utf-16-be", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("cp1252")
    except UnicodeDecodeError:
        # bytes cp1252 leaves undefined (0x81, 0x8D...): a lossless 1:1 mapping keeps identifiers
        # built from raw high bytes distinct (batch variable names), unlike U+FFFD replacement
        return data.decode("latin-1")


def short_hash(h: str, n: int = 12) -> str:
    return h[:n]


_NO_DEFANG_TYPES = ("hash", "path", "registry", "mutex", "task", "lolbin", "attack",
                    "user_agent", "wallet", "filename")
_URL_SPLIT = re.compile(r"(?i)^([a-z][a-z0-9+.\-]{0,15}://)?([^/?#]*)(.*)$", re.S)


def _dot(s: str) -> str:
    return re.sub(r"(?<!\[)\.(?!\])", "[.]", s)


def defang(value: str, ioc_type: str = "") -> str:
    """Defang a URL/domain/IP/email for display: ``hxxps://evil[.]com/a.php``."""
    if ioc_type in _NO_DEFANG_TYPES:
        return value
    if ioc_type == "email":
        user, _, dom = value.partition("@")
        return f"{user}[@]{_dot(dom)}" if dom else value
    m = _URL_SPLIT.match(value)
    if not m:
        return _dot(value)
    scheme, host, rest = m.group(1) or "", m.group(2), m.group(3)
    scheme = re.sub(r"(?i)^http", "hxxp", scheme)
    scheme = re.sub(r"(?i)^ftp", "fxp", scheme)
    if host.startswith("[") and "]" in host:          # IPv6 literal - leave as is
        return scheme + host + rest
    return scheme + _dot(host) + rest


def refang(value: str) -> str:
    """Reverse :func:`defang`."""
    v = value.replace("[.]", ".").replace("[@]", "@").replace("[:]", ":").replace("[://]", "://")
    v = re.sub(r"(?i)^hxxp", "http", v)
    return re.sub(r"(?i)^fxp", "ftp", v)


def safe_filename(name: str, default: str = "file") -> str:
    """Make ``name`` safe for any filesystem (no path components)."""
    name = re.sub(r"[\x00-\x1f<>:\"/\\|?*]+", "_", name or "").strip(" .")
    return (name or default)[:120]


def is_network_path(path: str | os.PathLike) -> bool:
    """True for UNC / network paths (``\\\\host\\share``, ``//host``, ``\\\\?\\UNC\\``,
    mapped network drives).  Decided from the string (and, for drive letters,
    ``GetDriveTypeW``) without touching the path, so no SMB connection is made."""
    s = str(path or "").strip().strip('"')
    if s.startswith(("\\\\", "//", "\\/", "/\\")):
        return True
    if re.match(r"(?i)^[a-z]+://", s):
        return True
    if os.name == "nt" and re.match(r"(?i)^[a-z]:", s):
        with contextlib.suppress(Exception):
            import ctypes
            if ctypes.windll.kernel32.GetDriveTypeW(s[:2] + "\\") == 4:   # DRIVE_REMOTE
                return True
    return False


def make_infected_zip(files: Iterable[tuple[str, bytes]], password: str = ZIP_PASSWORD) -> bytes:
    """Return an AES-encrypted zip (password ``infected``) via pyzipper."""
    pyzipper = optional_import("pyzipper")
    if pyzipper is None:
        raise ServiceUnavailable("pyzipper is required to export payloads")
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password.encode())
        for name, data in files:
            zf.writestr(safe_filename(name), data)
    return buf.getvalue()


def read_infected_zip(blob: bytes, password: str = ZIP_PASSWORD) -> list[tuple[str, bytes]]:
    """Read every member of a (possibly AES/ZipCrypto encrypted) zip within LIMITS."""
    pyzipper = optional_import("pyzipper")
    opener = pyzipper.AESZipFile if pyzipper else zipfile.ZipFile
    out: list[tuple[str, bytes]] = []
    total = 0
    with opener(io.BytesIO(blob)) as zf:
        if password:
            zf.setpassword(password.encode())
        for info in zf.infolist()[: LIMITS["max_archive_members"]]:
            if info.is_dir():
                continue
            if info.file_size > LIMITS["max_layer_bytes"]:
                continue
            total += info.file_size
            if total > LIMITS["max_total_extracted_bytes"]:
                break
            out.append((info.filename, zf.read(info)))
    return out


class ServiceUnavailable(RuntimeError):
    """Raised when an optional feature/service is not installed or not built."""


class LimitExceeded(RuntimeError):
    """Raised when a parser limit (size, depth, decompression) is hit."""


@dataclass
class AnalysisOptions:
    """Per-analysis options chosen in the UI/CLI. AI is OFF by default."""

    ai: bool = False
    provider: Optional[str] = None
    sandbox: bool = False
    max_depth: int = 15
    zip_password: str = ZIP_PASSWORD
    office_password: Optional[str] = None
    render_office: bool = False      # LibreOffice rendering, sandbox only
    ocr: bool = True                 # used only if Tesseract is available
    ai_rename: bool = False
    build_yara: bool = True
    family_label: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict | None) -> "AnalysisOptions":
        """Build options from untrusted JSON, ignoring unknown keys."""
        d = d or {}
        names = {f.name for f in dataclasses.fields(cls)}
        o = cls(**{k: v for k, v in d.items() if k in names})
        o.ai = bool(o.ai)
        o.sandbox = bool(o.sandbox)
        try:
            o.max_depth = max(1, min(int(o.max_depth), LIMITS["max_depth_cap"]))
        except (TypeError, ValueError):
            o.max_depth = LIMITS["default_max_depth"]
        if not o.ai:
            o.provider = None
        return o

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class Child:
    """A result produced by an engine/extractor; becomes a new Layer."""

    data: bytes
    technique: str                       # human technique name ("Base64 decode")
    engine: str                          # engine id ("ps-simplifier", "binref:dps1")
    kind: Optional[str] = None           # force kind, else triage decides
    lang: Optional[str] = None           # force language, else triage decides
    name: str = ""                       # e.g. "Module1", "word/vbaProject.bin"
    recipe_id: Optional[str] = None
    sandbox: bool = False                # produced inside the Docker sandbox
    is_payload: bool = False             # dump as payload, don't recurse as script
    source: str = ""                     # human location ("VBA Module1", "page 2")
    note: str = ""
    meta: dict = field(default_factory=dict)


@dataclass
class Layer:
    """One node in the layer graph."""

    id: int
    parent: Optional[int]
    data: bytes
    name: str = ""
    depth: int = 0
    kind: str = "unknown"
    lang: Optional[str] = None
    technique: str = ""                  # how this layer was obtained from parent
    engine: str = ""
    recipe_id: Optional[str] = None
    sandbox: bool = False
    status: str = "pending"
    source: str = ""
    triage: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    started: float = 0.0
    duration_ms: int = 0
    sha256: str = ""

    def __post_init__(self) -> None:
        if not self.sha256:
            self.sha256 = sha256_hex(self.data)

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def text(self) -> str:
        """Layer content decoded as text."""
        return decode_text(self.data)

    def label(self) -> str:
        """Human label used as IOC/finding source, e.g. 'Layer 3 PowerShell'."""
        what = LANG_LABELS.get(self.lang or "", KIND_LABELS.get(self.kind, self.kind))
        return f"Layer {self.id} {what}".strip()

    def to_dict(self, include_preview: bool = True) -> dict:
        d = {
            "id": self.id, "parent": self.parent, "name": self.name, "depth": self.depth,
            "kind": self.kind, "lang": self.lang, "technique": self.technique,
            "engine": self.engine, "recipe_id": self.recipe_id, "sandbox": self.sandbox,
            "status": self.status, "source": self.source, "triage": self.triage,
            "notes": list(self.notes), "meta": self.meta, "duration_ms": self.duration_ms,
            "sha256": self.sha256, "size": self.size,
            "entropy": round(entropy(self.data[:1 << 20]), 3),
        }
        if include_preview:
            is_text = self.kind == "script" or printable_ratio(self.data[:65536]) > 0.85
            d["preview"] = self.text[:200_000] if is_text else None
            d["is_text"] = is_text
        return d


LANG_LABELS = {
    "powershell": "PowerShell", "vbscript": "VBScript", "vbe": "VBE (encoded VBScript)",
    "jscript": "JScript", "jse": "JSE (encoded JScript)", "batch": "Batch",
    "hta": "HTA", "wsf": "WSF", "vba": "VBA macro", "xlm": "Excel 4.0 macro", "text": "Text",
}
KIND_LABELS = {
    "ole": "OLE2 document", "ooxml": "OOXML document", "flatopc": "Flat OPC XML",
    "rtf": "RTF document", "pdf": "PDF", "onenote": "OneNote", "lnk": "LNK shortcut",
    "eml": "Email", "msg": "Outlook MSG", "iso": "Disk image", "zip": "ZIP archive",
    "7z": "7z archive", "rar": "RAR archive", "gzip": "GZip", "image": "Image",
    "pe": "PE executable", "dotnet": ".NET assembly", "elf": "ELF", "shellcode": "Shellcode",
    "binary": "Binary data", "unknown": "Unknown", "script": "Script",
}


@dataclass
class Finding:
    """A scored verdict finding."""

    key: str                         # stable id, e.g. "autoexec_download"
    title: str                       # human title
    severity: str = "medium"         # one of SEVERITIES
    score: int = 10                  # contribution to 0..100
    description: str = ""
    attack: list = field(default_factory=list)   # ["T1059.001", ...]
    source: str = ""                 # "Layer 2 PowerShell", "document.xml"
    category: str = "behaviour"      # behaviour|delivery|obfuscation|network|persistence|evasion|phishing|document

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


IOC_TYPES = ("url", "domain", "ip", "email", "path", "registry", "mutex", "task",
             "user_agent", "wallet", "c2_channel", "hash", "lolbin", "attack", "filename")


@dataclass
class IOC:
    """Deduplicated indicator. ``value`` is stored refanged; display ``defanged``."""

    type: str
    value: str
    sources: list = field(default_factory=list)
    context: str = ""

    @property
    def defanged(self) -> str:
        return defang(self.value, self.type)

    def to_dict(self) -> dict:
        return {"type": self.type, "value": self.value, "defanged": self.defanged,
                "sources": list(self.sources), "context": self.context}


@dataclass
class Payload:
    """A dumped payload (stored as an 'infected' zip by STORAGE)."""

    sha256: str
    md5: str
    sha1: str
    size: int
    filetype: str
    name: str = ""
    layer_id: Optional[int] = None
    imphash: Optional[str] = None
    ssdeep: Optional[str] = None
    tlsh: Optional[str] = None
    note: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


class AnalysisContext:
    """State of one analysis job. Never shared between analyses."""

    def __init__(self, data: bytes, filename: str, options: AnalysisOptions | None = None,
                 on_event: Callable[[dict], None] | None = None, analysis_id: str | None = None,
                 parent_id: str | None = None):
        self.id = analysis_id or new_id()
        self.parent_id = parent_id
        self.filename = safe_filename(filename or "sample", "sample")
        self.options = options or AnalysisOptions()
        self.created = now_iso()
        self.started = time.time()
        self.finished: float | None = None
        self.sample = data
        self.sha256 = sha256_hex(data)
        self.md5 = md5_hex(data)
        self.sha1 = sha1_hex(data)
        self.workdir = Path(tempfile.mkdtemp(prefix=f"npa_{self.id}_"))
        self.layers: list[Layer] = []
        self.findings: dict[str, Finding] = {}
        self.iocs: dict[tuple[str, str], IOC] = {}
        self.payloads: dict[str, Payload] = {}
        self.payload_data: dict[str, bytes] = {}
        # Document-level information filled by DOCUMENTS / PDF / QR sections.
        self.document: dict[str, Any] = {
            "structure": [], "metadata": {}, "encryption": {}, "lures": [],
            "macros": [], "links": [], "qr": [], "images": [], "embedded": [],
            "pdf": {}, "xlm": [], "dde": [],
        }
        self.final_script: dict[str, Any] = {}     # {lang, text, original, layer_id}
        self.verdict: dict[str, Any] = {"verdict": "Unknown", "score": 0, "confidence": 0,
                                         "family": None, "attack": []}
        self.justification = ""
        self.recipes_used: list[dict] = []
        self.recipe_created: dict | None = None
        self.yara: dict[str, Any] = {"rules": [], "matches": []}
        self.audit: list[dict] = []
        self.ai_usage: dict[str, int] = {"calls": 0, "tokens_in": 0, "tokens_out": 0,
                                         "tokens_saved": 0}
        self.ai_provider_used: str | None = None
        self.embedded_reports: list[dict] = []
        self.status = "queued"
        self.error: str | None = None
        self.events: list[dict] = []
        self._on_event = on_event
        self._lock = threading.RLock()
        self.cancelled = threading.Event()
        self.extracted_bytes = 0
        self.nesting = 0

    # --- events / audit ------------------------------------------------------
    def emit(self, type_: str, **data: Any) -> None:
        """Emit a progress event (stepper in the UI, SSE)."""
        ev = {"type": type_, "t": round(time.time() - self.started, 3), **data}
        with self._lock:
            self.events.append(ev)
        if self._on_event:
            with contextlib.suppress(Exception):
                self._on_event(ev)

    def audit_event(self, engine: str, action: str, detail: str = "", duration_ms: int = 0,
                    **extra: Any) -> None:
        """Record an engine call / AI call in the Audit tab (no secrets!)."""
        with self._lock:
            self.audit.append({"t": round(time.time() - self.started, 3), "engine": engine,
                               "action": action, "detail": redact(detail)[:2000],
                               "duration_ms": duration_ms, **extra})

    # --- graph -----------------------------------------------------------------
    def add_layer(self, data: bytes, parent: Layer | None = None, child: Child | None = None,
                  name: str = "") -> Layer:
        """Append a layer (enforces size/count limits)."""
        if len(self.layers) >= LIMITS["max_layers"]:
            raise LimitExceeded("too many layers")
        if len(data) > LIMITS["max_layer_bytes"]:
            data = data[: LIMITS["max_layer_bytes"]]
        layer = Layer(id=len(self.layers), parent=parent.id if parent else None, data=data,
                      name=name or (child.name if child else "") or self.filename,
                      depth=(parent.depth + 1) if parent else 0)
        if child:
            layer.technique, layer.engine = child.technique, child.engine
            layer.recipe_id, layer.sandbox = child.recipe_id, child.sandbox
            layer.source = child.source
            layer.meta.update(child.meta)
            if child.kind:
                layer.kind = child.kind
            if child.lang:
                layer.lang = child.lang
            if child.note:
                layer.notes.append(child.note)
        with self._lock:
            self.layers.append(layer)
        return layer

    def children_of(self, layer: Layer) -> list[Layer]:
        return [lyr for lyr in self.layers if lyr.parent == layer.id]

    def find_layer_by_hash(self, sha: str) -> Layer | None:
        return next((lyr for lyr in self.layers if lyr.sha256 == sha), None)

    # --- findings / IOCs / payloads -------------------------------------------
    def add_finding(self, key: str, title: str, severity: str = "medium", score: int = 10,
                    description: str = "", attack: Iterable[str] = (), source: str = "",
                    category: str = "behaviour") -> Finding:
        """Add (or merge) a scored finding."""
        with self._lock:
            f = self.findings.get(key)
            if f is None:
                f = Finding(key, title, severity, score, description, list(attack), source, category)
                self.findings[key] = f
            else:
                if SEVERITIES.index(severity) > SEVERITIES.index(f.severity):
                    f.severity = severity
                f.score = max(f.score, score)
                for a in attack:
                    if a not in f.attack:
                        f.attack.append(a)
                if source and source not in f.source:
                    f.source = f"{f.source}; {source}" if f.source else source
            return f

    def add_ioc(self, ioc_type: str, value: str, source: str, context: str = "") -> IOC | None:
        """Add a deduplicated IOC (value is refanged and normalised)."""
        value = refang((value or "").strip()).strip("'\"`<>()[]{},;")
        if not value or len(value) > 2048 or ioc_type not in IOC_TYPES:
            return None
        norm = value.lower() if ioc_type in ("domain", "email", "hash", "ip", "lolbin") else value
        key = (ioc_type, norm)
        with self._lock:
            ioc = self.iocs.get(key)
            if ioc is None:
                ioc = IOC(ioc_type, value, [], context[:300])
                self.iocs[key] = ioc
            if source and source not in ioc.sources:
                ioc.sources.append(source)
        return ioc

    def add_payload(self, data: bytes, filetype: str, name: str = "",
                    layer_id: int | None = None, note: str = "") -> Payload:
        """Register a dumped payload (hashes computed here; fuzzy hashes by ENGINES)."""
        sha = sha256_hex(data)
        with self._lock:
            if sha in self.payloads:
                return self.payloads[sha]
            p = Payload(sha, md5_hex(data), sha1_hex(data), len(data), filetype,
                        safe_filename(name or f"payload_{sha[:12]}.bin"), layer_id, note=note)
            hasher = service("payload_hashes")
            if hasher:
                with contextlib.suppress(Exception):
                    extra = hasher(data, filetype) or {}
                    p.imphash = extra.get("imphash")
                    p.ssdeep = extra.get("ssdeep")
                    p.tlsh = extra.get("tlsh")
            self.payloads[sha] = p
            self.payload_data[sha] = data
            self.add_ioc("hash", sha, f"payload {p.name}")
            return p

    def ai_allowed(self) -> bool:
        """True only when the analyst enabled AI for this analysis."""
        return bool(self.options.ai and self.options.provider)

    def check_extract_budget(self, n: int) -> None:
        """Account extracted bytes; raise LimitExceeded over the total budget."""
        self.extracted_bytes += n
        if self.extracted_bytes > LIMITS["max_total_extracted_bytes"]:
            raise LimitExceeded("total extracted bytes limit")

    def _iocs_with_provenance(self) -> list[dict]:
        """IOC dicts, annotated with ``verified_local`` from ``document['ioc_provenance']``.

        An IOC is verified when any provenance entry for it is verified (an IOC the
        local engine reproduced); IOCs without provenance stay unannotated.
        """
        prov: dict[tuple[str, str], bool] = {}
        for p in self.document.get("ioc_provenance") or []:
            if isinstance(p, dict) and p.get("type") and p.get("value") is not None:
                k = (str(p["type"]), str(p["value"]).lower())
                prov[k] = prov.get(k, False) or bool(p.get("verified_local"))
        out = []
        for i in self.iocs.values():
            d = i.to_dict()
            v = prov.get((d["type"], d["value"].lower()))
            if v is not None:
                d["verified_local"] = v
            out.append(d)
        return sorted(out, key=lambda i: (i["type"], i["value"].lower()))

    def cleanup(self) -> None:
        """Delete the per-job temp folder."""
        shutil.rmtree(self.workdir, ignore_errors=True)

    # --- report --------------------------------------------------------------
    def mode_label(self) -> str:
        if self.ai_provider_used:
            return f"AI-assisted ({self.ai_provider_used})"
        return "Local"

    def to_report(self) -> dict:
        """Canonical report JSON (consumed by WEB API, FRONTEND, exports, STORAGE).

        Keys are stable; sections a part did not fill stay empty.
        """
        dur = int(((self.finished or time.time()) - self.started) * 1000)
        return {
            "schema": 1,
            "id": self.id,
            "parent_id": self.parent_id,
            "app": {"name": APP_NAME, "version": VERSION},
            "created": self.created,
            "status": self.status,
            "error": self.error,
            "mode": self.mode_label(),
            "options": self.options.to_dict(),
            "sample": {
                "filename": self.filename, "size": len(self.sample), "sha256": self.sha256,
                "md5": self.md5, "sha1": self.sha1,
                "kind": self.layers[0].kind if self.layers else "unknown",
                "lang": self.layers[0].lang if self.layers else None,
                "entropy": round(entropy(self.sample[:1 << 20]), 3),
                "duration_ms": dur,
            },
            "verdict": dict(self.verdict),
            "justification": self.justification,
            "findings": sorted((f.to_dict() for f in self.findings.values()),
                               key=lambda f: (-SEVERITIES.index(f["severity"]), -f["score"])),
            "iocs": self._iocs_with_provenance(),
            "layers": [lyr.to_dict() for lyr in self.layers],
            "final_script": dict(self.final_script),
            "payloads": [p.to_dict() for p in self.payloads.values()],
            "document": self.document,
            "embedded_reports": self.embedded_reports,
            "recipes_used": self.recipes_used,
            "recipe_created": self.recipe_created,
            "yara": self.yara,
            "audit": self.audit,
            "ai_usage": dict(self.ai_usage),
            "events": self.events[-500:],
        }


# =============================================================================
# REGISTRY (how sections plug into each other)
# =============================================================================

ENGINE_TIERS = ("binref", "python", "recipe", "cyberchef", "emulation", "sandbox", "ai")


@dataclass
class _Entry:
    name: str
    fn: Callable
    priority: int = 50
    kinds: tuple = ()
    tier: str = ""
    meta: dict = field(default_factory=dict)


class Registry:
    """Central plug-in registry. Parts register at import time."""

    def __init__(self) -> None:
        self.detectors: list[_Entry] = []
        self.extractors: list[_Entry] = []
        self.engines: list[_Entry] = []
        self.beautifiers: dict[str, Callable[[str], str]] = {}
        self.ioc_extractors: list[_Entry] = []
        self.finding_rules: list[_Entry] = []
        self.ingest_hooks: list[_Entry] = []
        self.post_hooks: list[_Entry] = []
        self.commands: dict[str, _Entry] = {}
        self.selftests: list[_Entry] = []
        self.setup_checks: list[_Entry] = []
        self.optional_tools: dict[str, _Entry] = {}
        self.services: dict[str, Callable] = {}

    def engines_for(self, lang: str | None, kind: str) -> list[_Entry]:
        """Engines applicable to a layer, ordered by tier then priority."""
        keys = {lang or "", kind, "*"}
        out = [e for e in self.engines if keys & set(e.kinds)]
        return sorted(out, key=lambda e: (ENGINE_TIERS.index(e.tier), e.priority, e.name))

    def extractors_for(self, kind: str, lang: str | None = None) -> list[_Entry]:
        keys = {kind, lang or "", "*"}
        return sorted((e for e in self.extractors if keys & set(e.kinds)),
                      key=lambda e: (e.priority, e.name))


REG = Registry()


def detector(name: str, priority: int = 50) -> Callable:
    """Register ``fn(data: bytes, filename: str) -> dict | None``.

    Return ``{"kind": ..., "lang": ..., "confidence": 0..1, "detail": str}``; the
    highest-confidence answer wins (ties: lower priority number first).
    """
    def deco(fn: Callable) -> Callable:
        REG.detectors.append(_Entry(name, fn, priority))
        return fn
    return deco


def extractor(name: str, kinds: Iterable[str], priority: int = 50) -> Callable:
    """Register ``fn(ctx, layer) -> list[Child] | None`` for containers/documents.

    Extractors may also fill ``ctx.document``, findings and IOCs directly.
    """
    def deco(fn: Callable) -> Callable:
        REG.extractors.append(_Entry(name, fn, priority, tuple(kinds)))
        return fn
    return deco


def engine(name: str, tier: str, langs: Iterable[str], priority: int = 50, **meta: Any) -> Callable:
    """Register a deobfuscation engine ``fn(ctx, layer) -> list[Child] | None``.

    ``langs`` holds script languages and/or kinds ("*" for any). The pipeline
    tries tiers in ENGINE_TIERS order and accepts the first validated output.
    """
    if tier not in ENGINE_TIERS:
        raise ValueError(f"unknown tier {tier}")

    def deco(fn: Callable) -> Callable:
        REG.engines.append(_Entry(name, fn, priority, tuple(langs), tier, meta))
        return fn
    return deco


def beautifier(lang: str) -> Callable:
    """Register ``fn(text: str) -> str`` for the Final Script tab."""
    def deco(fn: Callable) -> Callable:
        REG.beautifiers[lang] = fn
        return fn
    return deco


def ioc_extractor(name: str, priority: int = 50) -> Callable:
    """Register ``fn(ctx, layer) -> None`` run on every layer."""
    def deco(fn: Callable) -> Callable:
        REG.ioc_extractors.append(_Entry(name, fn, priority))
        return fn
    return deco


def finding_rule(name: str, priority: int = 50) -> Callable:
    """Register ``fn(ctx) -> None`` run once before the verdict is computed."""
    def deco(fn: Callable) -> Callable:
        REG.finding_rules.append(_Entry(name, fn, priority))
        return fn
    return deco


def ingest_hook(name: str, priority: int = 50) -> Callable:
    """Register ``fn(ctx, layer) -> None`` called when each layer is created+triaged."""
    def deco(fn: Callable) -> Callable:
        REG.ingest_hooks.append(_Entry(name, fn, priority))
        return fn
    return deco


def post_hook(name: str, priority: int = 50) -> Callable:
    """Register ``fn(ctx) -> None`` run after the verdict (YARA build, learning)."""
    def deco(fn: Callable) -> Callable:
        REG.post_hooks.append(_Entry(name, fn, priority))
        return fn
    return deco


def command(name: str, help: str, configure: Callable[[argparse.ArgumentParser], None] | None = None
            ) -> Callable:
    """Register a CLI subcommand ``fn(args) -> int``."""
    def deco(fn: Callable) -> Callable:
        REG.commands[name] = _Entry(name, fn, meta={"help": help, "configure": configure})
        return fn
    return deco


def selftest(name: str, area: str = "core") -> Callable:
    """Register a regression test ``fn() -> None`` (raise AssertionError on failure)."""
    def deco(fn: Callable) -> Callable:
        REG.selftests.append(_Entry(name, fn, meta={"area": area}))
        return fn
    return deco


def setup_check(name: str, priority: int = 50) -> Callable:
    """Register a ``--setup`` step ``fn(verbose: bool) -> list[dict]`` (status rows)."""
    def deco(fn: Callable) -> Callable:
        REG.setup_checks.append(_Entry(name, fn, priority))
        return fn
    return deco


def optional_tool(name: str, install_url: str = "", description: str = "") -> Callable:
    """Register a probe ``fn() -> dict`` for an optional component.

    The probe returns ``{"available": bool, "version": str|None, "path": str|None,
    "note": str}``; never raises, never runs a sample.
    """
    def deco(fn: Callable) -> Callable:
        REG.optional_tools[name] = _Entry(name, fn, meta={"install_url": install_url,
                                                          "description": description})
        return fn
    return deco


def provide(name: str) -> Callable:
    """Expose ``fn`` as the named service (last registration wins)."""
    def deco(fn: Callable) -> Callable:
        REG.services[name] = fn
        return fn
    return deco


def service(name: str) -> Callable | None:
    """Return the named service or None if that part is absent."""
    return REG.services.get(name)


def call(name: str, *args: Any, **kwargs: Any) -> Any:
    """Call a service, raising ServiceUnavailable when it is absent."""
    fn = REG.services.get(name)
    if fn is None:
        raise ServiceUnavailable(f"service '{name}' is unavailable")
    return fn(*args, **kwargs)


# =============================================================================
# ISOLATED CHILD PROCESSES (rendering, plugins) - no network, time + memory caps
# =============================================================================

def block_network_in_this_process() -> None:
    """Make every socket creation fail (used in isolated child processes)."""
    class _NoSocket(socket.socket):  # type: ignore[misc]
        def __init__(self, *a: Any, **k: Any) -> None:
            raise PermissionError("network disabled in isolated child")

    socket.socket = _NoSocket  # type: ignore[misc]
    socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(  # type: ignore[assignment]
        PermissionError("network disabled in isolated child"))
    socket.getaddrinfo = lambda *a, **k: (_ for _ in ()).throw(  # type: ignore[assignment]
        PermissionError("DNS disabled in isolated child"))


def _child_env() -> dict[str, str]:
    keep = ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH", "LOCALAPPDATA", "HOME",
            "USERPROFILE", "PYTHONIOENCODING", "NPA_DATA_DIR", "LANG")
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update({"PYTHONIOENCODING": "utf-8", "NO_PROXY": "*", "HTTP_PROXY": "http://127.0.0.1:9",
                "HTTPS_PROXY": "http://127.0.0.1:9", "NPA_ISOLATED_CHILD": "1"})
    return env


def _apply_windows_job_limits(proc: subprocess.Popen, mem_mb: int) -> Any:
    """Put ``proc`` in a Job Object with a memory cap and kill-on-close."""
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class BASIC(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class EXTENDED(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BASIC), ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.OpenProcess.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = EXTENDED()
    # PROCESS_MEMORY | KILL_ON_JOB_CLOSE | ACTIVE_PROCESS (no grandchildren)
    info.BasicLimitInformation.LimitFlags = 0x100 | 0x2000 | 0x8
    info.BasicLimitInformation.ActiveProcessLimit = 1
    info.ProcessMemoryLimit = mem_mb * 1024 * 1024
    k32.SetInformationJobObject(wintypes.HANDLE(job), 9, ctypes.byref(info), ctypes.sizeof(info))
    hproc = k32.OpenProcess(0x0001 | 0x0100, False, proc.pid)  # TERMINATE | SET_QUOTA
    if hproc:
        k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(hproc))
        k32.CloseHandle(wintypes.HANDLE(hproc))
    return job


def run_isolated(internal_args: list[str], stdin: bytes, timeout_s: int, mem_mb: int
                 ) -> tuple[int, bytes, bytes]:
    """Run ``python NonPE_Analyser.py <internal_args>`` isolated.

    The child gets ``stdin`` only, a sanitised environment, an empty temp cwd, a
    memory cap (Job Object on Windows, RLIMIT_AS on POSIX), a timeout, and is
    expected to call :func:`block_network_in_this_process` first.  Returns
    ``(returncode, stdout, stderr)``; returncode -9 means timeout.
    """
    cwd = tempfile.mkdtemp(prefix="npa_child_")
    exe = sys.executable
    env = _child_env()
    if os.name == "nt" and sys.prefix != sys.base_prefix:
        # A venv python.exe on Windows is a launcher that spawns the real
        # interpreter, which the Job Object's ActiveProcessLimit=1 forbids.
        # Start the base interpreter directly and point it at the venv.
        base = getattr(sys, "_base_executable", None)
        if base and Path(base).is_file():
            exe = base
            env["__PYVENV_LAUNCHER__"] = sys.executable
    argv = [exe, "-I", str(SCRIPT_PATH), *internal_args]
    kwargs: dict[str, Any] = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE,
                              "stderr": subprocess.PIPE, "cwd": cwd, "env": env}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    else:
        def _limits() -> None:  # pragma: no cover - POSIX only
            import resource
            lim = mem_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
            resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
            os.setsid()
        kwargs["preexec_fn"] = _limits
    job = None
    try:
        proc = subprocess.Popen(argv, **kwargs)
        if os.name == "nt":
            with contextlib.suppress(Exception):
                job = _apply_windows_job_limits(proc, mem_mb)
        try:
            out, err = proc.communicate(stdin, timeout=timeout_s)
            return proc.returncode, out, err
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            return -9, out, err + b"\n[timeout]"
    finally:
        if job and os.name == "nt":
            import ctypes
            ctypes.WinDLL("kernel32").CloseHandle(job)
        shutil.rmtree(cwd, ignore_errors=True)


def safe_regex_search(pattern: re.Pattern, text: str) -> list[re.Match]:
    """``finditer`` on bounded input (guards against huge layers)."""
    return list(pattern.finditer(text[: LIMITS["max_regex_input"]]))
