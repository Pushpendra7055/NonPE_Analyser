# =============================================================================
# DEOBFUSCATORS  (PowerShell simplifier)
# =============================================================================
#
# A static, fixed-point PowerShell simplifier.  Nothing here executes sample
# content: every transformation is a pure text rewrite on constant literals.
# A small scanner splits the script into code / string / comment tokens so a
# rewrite never fires inside a string literal or comment unless it consumes
# whole literals.

import ast as _ps_ast
import bisect as _ps_bisect
import fnmatch as _ps_fnmatch

# --- literal patterns -----------------------------------------------------------

_PS_SQ = r"'(?:[^']|'')*'"
_PS_DQ = r'"(?:[^"`$]|`[\s\S]|""|\$(?![\w{(:?^]))*"'
_PS_HSQ = r"@'[ \t]*\r?\n[\s\S]*?\r?\n'@"
_PS_S = rf"(?:{_PS_HSQ}|{_PS_SQ}|{_PS_DQ})"
_PS_N = r"(?:-?(?:0[xX][0-9a-fA-F]+|\d+))"
_PS_LIT = rf"(?:{_PS_S}|{_PS_N})"
_PS_LIST = rf"(?:@?\(\s*{_PS_LIT}(?:\s*,\s*{_PS_LIT})+\s*\))"
_PS_NUMLIST = rf"(?:{_PS_N}(?:\s*,\s*{_PS_N})*)"
_PS_BYTES = rf"(?:\[byte\[\]\]\s*)?@?\(\s*{_PS_NUMLIST}\s*\)"
_PS_LIT_RX = re.compile(_PS_LIT)
_PS_SEP_RX = re.compile(r"\s*,\s*")
_PS_S_FULL = re.compile(rf"^{_PS_S}$")
_PS_N_FULL = re.compile(rf"^{_PS_N}$")

_PS_IEX_NAMES = {"iex", "invoke-expression"}

#: Default values of automatic / environment variables used by Invoke-Obfuscation
#: style "character slicing" (``$PSHOME[21]+$PSHOME[30]+'x'`` = iex).
_PS_AUTOVARS: dict[str, str] = {
    "pshome": r"C:\Windows\System32\WindowsPowerShell\v1.0",
    "shellid": "Microsoft.PowerShell",
    "verbosepreference": "SilentlyContinue",
    "debugpreference": "SilentlyContinue",
    "informationpreference": "SilentlyContinue",
    "erroractionpreference": "Continue",
    "warningpreference": "Continue",
    "progresspreference": "Continue",
    "confirmpreference": "High",
    "maximumdrivecount": "4096",
    "maximumfunctioncount": "4096",
    "maximumvariablecount": "4096",
    "env:comspec": r"C:\WINDOWS\system32\cmd.exe",
    "env:windir": r"C:\WINDOWS",
    "env:systemroot": r"C:\WINDOWS",
    "env:public": r"C:\Users\Public",
    "env:programdata": r"C:\ProgramData",
    "env:allusersprofile": r"C:\ProgramData",
    "env:programfiles": r"C:\Program Files",
    "env:systemdrive": "C:",
    "env:os": "Windows_NT",
    "env:pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL",
}
_PS_VARIABLE_NAMES = (
    "MaximumDriveCount", "MaximumFunctionCount", "MaximumVariableCount", "MaximumAliasCount",
    "MaximumErrorCount", "MaximumHistoryCount", "VerbosePreference", "DebugPreference",
    "ErrorActionPreference", "WarningPreference", "ProgressPreference", "ConfirmPreference",
    "ShellId", "PSHOME", "ExecutionContext", "Host", "PSVersionTable", "PSCulture",
    "PSUICulture", "PID", "Home", "Error", "Null", "True", "False", "OFS", "PSEdition",
    "InformationPreference", "WhatIfPreference", "PSSessionOption", "PSEmailServer",
    "NestedPromptLevel", "FormatEnumerationLimit", "LASTEXITCODE",
)
#: ``''.Chars`` etc. stringify to their .NET method overload definitions.
_PS_METHOD_INFO = {
    "chars": "char Chars(int index)",
    "insert": "string Insert(int startIndex, string value)",
    "normalize": "string Normalize(), string Normalize(System.Text.NormalizationForm "
                 "normalizationForm)",
}

_PS_CMDLETS = """
Add-Content Add-Member Add-MpPreference Add-Type Clear-Content Clear-Host Compare-Object
Compress-Archive ConvertFrom-Json ConvertFrom-SecureString ConvertTo-Json ConvertTo-SecureString
Copy-Item Expand-Archive Export-Csv ForEach-Object Format-List Format-Table Get-Alias
Get-ChildItem Get-CimInstance Get-Command Get-Content Get-Credential Get-Date Get-ExecutionPolicy
Get-FileHash Get-Host Get-Item Get-ItemProperty Get-Location Get-Member Get-NetIPAddress
Get-Process Get-Random Get-Service Get-Variable Get-WmiObject Import-Module Invoke-CimMethod
Invoke-Command Invoke-Expression Invoke-Item Invoke-RestMethod Invoke-WebRequest Invoke-WmiMethod
Join-Path Measure-Object Move-Item New-Alias New-Item New-ItemProperty New-Object
New-ScheduledTaskAction New-ScheduledTaskTrigger New-Variable Out-File Out-Host Out-Null
Out-String Read-Host Register-ScheduledTask Remove-Item Remove-ItemProperty Rename-Item
Resolve-Path Select-Object Select-String Send-MailMessage Set-Alias Set-Content
Set-ExecutionPolicy Set-Item Set-ItemProperty Set-Location Set-MpPreference Set-StrictMode
Set-Variable Sort-Object Split-Path Start-BitsTransfer Start-Job Start-Process Start-Sleep
Stop-Process Test-Connection Test-Path Unblock-File Wait-Process Where-Object Write-Debug
Write-Error Write-Host Write-Information Write-Output Write-Verbose Write-Warning
"""
_PS_ALIASES = """
iex icm iwr irm gci gc sc ac sal nal gal gcm gv sv nv ni rm ri del cp mv ls dir cd pwd cls
echo cat type sleep start saps kill spps ps gps foreach where select sort measure tee ft fl
gm curl wget
"""
_PS_KEYWORDS = """
function if else elseif foreach for while do until switch try catch finally return param
begin process end break continue throw trap exit filter
"""
_PS_SEGMENTS = """
System Text Encoding IO Compression GzipStream DeflateStream MemoryStream StreamReader
StreamWriter CompressionMode Convert Net WebClient Runtime InteropServices Marshal Reflection
Assembly ScriptBlock Array Regex Environment File Path Management Automation AmsiUtils
UTF8Encoding UnicodeEncoding ASCIIEncoding SecureString BitConverter Math Diagnostics Process
ProcessStartInfo Cryptography Security AesManaged CryptoStream Activator Type Delegate
Collections Generic List PSCredential NetworkCredential Uri WebRequest HttpWebRequest
ServicePointManager SecurityProtocolType Threading Thread Console Win32 PSObject Guid
"""
_PS_METHODS = """
FromBase64String ToBase64String GetString GetBytes ReadToEnd DownloadString DownloadFile
DownloadData UploadString Invoke InvokeReturnAsIs Create Replace Split Join Reverse ToCharArray
ToString Substring ToLower ToUpper Load GetType GetField SetValue GetValue GetMethod InvokeScript
NewScriptBlock GetCmdlet GetCommand GetCommandName CopyTo Write Read Close Start Trim Insert
Remove PadLeft PadRight Concat Format Matches Match ToInt32 ToByte ToChar SecureStringToBSTR
PtrToStringAuto PtrToStringBSTR PtrToStringUni PtrToStringAnsi GetNetworkCredential
GetDelegateForFunctionPointer Copy AllocHGlobal GetProcAddress OpenRead ReadAllBytes
WriteAllBytes ReadAllText WriteAllText GetEnvironmentVariable SetEnvironmentVariable
"""
_PS_PROPS = """
Unicode UTF8 ASCII UTF7 UTF32 BigEndianUnicode Default Decompress Compress Length Value Name
Password InvokeCommand Count
"""


def _ps_table(words: str, lower_value: bool = False) -> dict[str, str]:
    return {w.lower(): (w.lower() if lower_value else w) for w in words.split()}


_PS_CANON_CMD = _ps_table(_PS_CMDLETS)
_PS_CANON_CMD.update(_ps_table(_PS_ALIASES, True))
_PS_CANON_KW = _ps_table(_PS_KEYWORDS, True)
_PS_CANON_SEG = _ps_table(_PS_SEGMENTS)
_PS_CANON_SEG.update({"char": "char", "string": "string", "byte": "byte", "int": "int",
                      "regex": "regex", "array": "Array", "scriptblock": "ScriptBlock",
                      "type": "Type", "ref": "ref", "uint32": "UInt32", "int32": "Int32",
                      "intptr": "IntPtr", "bool": "bool", "object": "object"})
_PS_CANON_METH = _ps_table(_PS_METHODS)
_PS_CANON_PROP = _ps_table(_PS_PROPS)


# --- scanner ----------------------------------------------------------------------

def _ps_skip_sq(text: str, i: int) -> int:
    """Return index after the single-quoted string starting at ``text[i]``."""
    n = len(text)
    j = i + 1
    while j < n:
        if text[j] == "'":
            if j + 1 < n and text[j + 1] == "'":
                j += 2
                continue
            return j + 1
        j += 1
    return n


def _ps_skip_dq(text: str, i: int) -> int:
    """Return index after the double-quoted string starting at ``text[i]``."""
    n = len(text)
    j = i + 1
    while j < n:
        c = text[j]
        if c == "`":
            j += 2
            continue
        if c == '"':
            if j + 1 < n and text[j + 1] == '"':
                j += 2
                continue
            return j + 1
        if c == "$" and j + 1 < n and text[j + 1] == "(":
            j = _ps_skip_subexpr(text, j + 1)
            continue
        j += 1
    return n


def _ps_skip_subexpr(text: str, i: int) -> int:
    """``text[i]`` is the '(' of ``$(``; return index after the matching ')'."""
    depth = 0
    n = len(text)
    j = i
    while j < n:
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        elif c == "'":
            j = _ps_skip_sq(text, j)
            continue
        elif c == '"':
            j = _ps_skip_dq(text, j)
            continue
        elif c == "`":
            j += 1
        j += 1
    return n


_PS_HS_OPEN = re.compile(r"[ \t]*\r?\n")


def _ps_scan(text: str) -> list[tuple[str, int, int]]:
    """Split ``text`` into ("code"|"sq"|"dq"|"hsq"|"hdq"|"comment", start, end) tokens."""
    toks: list[tuple[str, int, int]] = []
    n = len(text)
    i = 0
    code_start = 0
    while i < n:
        c = text[i]
        if c == "`":
            i += 2
            continue
        kind = None
        end = i
        if c == "#" and (i == 0 or text[i - 1] in " \t\r\n;({|&,="):
            end = text.find("\n", i)
            end = n if end < 0 else end
            kind = "comment"
        elif c == "<" and text.startswith("<#", i):
            end = text.find("#>", i + 2)
            end = n if end < 0 else end + 2
            kind = "comment"
        elif c == "@" and i + 1 < n and text[i + 1] in "'\"" and _PS_HS_OPEN.match(text, i + 2):
            q = text[i + 1]
            m = re.compile(r"\r?\n" + re.escape(q) + "@").search(text, i + 2)
            end = n if m is None else m.end()
            kind = "hsq" if q == "'" else "hdq"
        elif c == "'":
            end = _ps_skip_sq(text, i)
            kind = "sq"
        elif c == '"':
            end = _ps_skip_dq(text, i)
            kind = "dq"
        if kind:
            if i > code_start:
                toks.append(("code", code_start, i))
            toks.append((kind, i, end))
            i = code_start = end
            continue
        i += 1
    if n > code_start:
        toks.append(("code", code_start, n))
    return toks


class _PsToks:
    """Token index used to check that a rewrite only touches code + whole literals."""

    def __init__(self, text: str) -> None:
        self.toks = _ps_scan(text)
        self.starts = [t[1] for t in self.toks]

    def kind_at(self, pos: int) -> str:
        """Token kind at ``pos`` ("code" or the literal/comment kind)."""
        k = _ps_bisect.bisect_right(self.starts, pos) - 1
        if k < 0:
            return "code"
        kind, s, e = self.toks[k]
        return kind if s <= pos < e else "code"

    def span_ok(self, s: int, e: int) -> bool:
        """True when [s, e) contains only code and whole (non-comment) literals."""
        k = max(0, _ps_bisect.bisect_right(self.starts, s) - 1)
        while k < len(self.toks):
            kind, ts, te = self.toks[k]
            if ts >= e:
                break
            if te > s and kind != "code" and (kind == "comment" or ts < s or te > e):
                return False
            k += 1
        return True


# --- literal helpers ----------------------------------------------------------------

_PS_ESC = {"0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
           "v": "\v", "e": "\x1b"}


def _ps_strval(tok: str) -> str | None:
    """Constant value of a string literal token (None when it expands variables)."""
    if tok.startswith("@'"):
        body = re.sub(r"^[ \t]*\r?\n", "", tok[2:-2], count=1)
        return re.sub(r"\r?\n$", "", body, count=1)
    if len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
        return tok[1:-1].replace("''", "'")
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        inner = tok[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            c = inner[i]
            if c == "`" and i + 1 < len(inner):
                out.append(_PS_ESC.get(inner[i + 1], inner[i + 1]))
                i += 2
                continue
            if c == '"' and inner[i + 1:i + 2] == '"':
                out.append('"')
                i += 2
                continue
            if c == "$" and i + 1 < len(inner) and re.match(r"[\w{(:?^]", inner[i + 1]):
                return None
            out.append(c)
            i += 1
        return "".join(out)
    return None


def _ps_numval(tok: str) -> int | None:
    t = tok.strip()
    neg = t.startswith("-")
    t2 = t[1:] if neg else t
    try:
        v = int(t2, 16) if t2.lower().startswith("0x") else int(t2)
    except ValueError:
        return None
    return -v if neg else v


def _ps_litval(tok: str) -> str | int | None:
    tok = tok.strip()
    if _PS_N_FULL.match(tok):
        return _ps_numval(tok)
    if _PS_S_FULL.match(tok):
        return _ps_strval(tok)
    return None


def _ps_list_items(tok: str) -> list[str | int] | None:
    """Values of a ``(lit, lit, ...)`` / ``@(...)`` list literal (None if not constant)."""
    t = tok.strip()
    if t.startswith("@"):
        t = t[1:].strip()
    if t.startswith("(") and t.endswith(")"):
        t = t[1:-1]
    t = t.strip()
    vals: list[str | int] = []
    pos = 0
    while pos < len(t):
        m = _PS_LIT_RX.match(t, pos)
        if not m:
            return None
        v = _ps_litval(m.group(0))
        if v is None:
            return None
        vals.append(v)
        pos = m.end()
        if pos >= len(t):
            break
        sep = _PS_SEP_RX.match(t, pos)
        if not sep or sep.end() == pos or sep.end() >= len(t) or "," not in t[pos:sep.end()]:
            return None
        pos = sep.end()
    return vals


def _ps_q(value: str, prefer_dq: bool = False) -> str:
    """Emit ``value`` as a PowerShell string literal."""
    if prefer_dq and not re.search(r'["`$\u201c\u201d\u201e]', value):
        return f'"{value}"'
    return "'" + re.sub(r"(['\u2018\u2019\u201a\u201b])", r"\1\1", value) + "'"


def _ps_emit(v: str | int) -> str:
    return str(v) if isinstance(v, int) else _ps_q(v)


def _ps_qlist(values: list) -> str:
    return "(" + ",".join(_ps_emit(v) for v in values) + ")"


def _ps_as_seq(tok: str) -> list | None:
    """A string literal (its chars) or list literal (its items) as a Python list."""
    t = tok.strip()
    if _PS_S_FULL.match(t):
        v = _ps_strval(t)
        return None if v is None else list(v)
    return _ps_list_items(t)


def _ps_tostr(v: str | int) -> str:
    return v if isinstance(v, str) else str(v)


def _ps_arith(expr: str) -> int | None:
    """Evaluate a constant integer expression (AST walk; no names, no calls, no eval)."""
    e = expr.strip()
    if not e or len(e) > 400:
        return None
    e = re.sub(r"(?i)\[(?:int|int16|int32|int64|long|byte|char|uint16|uint32|uint64|short)\]", "", e)
    for op, py in (("-bxor", "^"), ("-band", "&"), ("-bor", "|"), ("-shl", "<<"),
                   ("-shr", ">>"), ("-bnot", "~")):
        e = re.sub(rf"(?i){op}\b", f" {py} ", e)
    if not re.fullmatch(r"[0-9a-fA-FxX\s+\-*/%^&|~<>()]+", e):
        return None
    try:
        tree = _ps_ast.parse(e.strip(), mode="eval")
    except (SyntaxError, ValueError):
        return None

    def ev(node: Any) -> int:
        if isinstance(node, _ps_ast.Expression):
            return ev(node.body)
        if isinstance(node, _ps_ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, _ps_ast.UnaryOp):
            v = ev(node.operand)
            if isinstance(node.op, _ps_ast.USub):
                return -v
            if isinstance(node.op, _ps_ast.UAdd):
                return v
            if isinstance(node.op, _ps_ast.Invert):
                return ~v
            raise ValueError("unary")
        if isinstance(node, _ps_ast.BinOp):
            a, b = ev(node.left), ev(node.right)
            op = node.op
            if isinstance(op, _ps_ast.Add):
                r = a + b
            elif isinstance(op, _ps_ast.Sub):
                r = a - b
            elif isinstance(op, _ps_ast.Mult):
                r = a * b
            elif isinstance(op, (_ps_ast.Div, _ps_ast.FloorDiv)):
                if b == 0:
                    raise ValueError("div0")
                r = int(round(a / b))
            elif isinstance(op, _ps_ast.Mod):
                if b == 0:
                    raise ValueError("mod0")
                r = int(math.fmod(a, b))
            elif isinstance(op, _ps_ast.BitXor):
                r = a ^ b
            elif isinstance(op, _ps_ast.BitAnd):
                r = a & b
            elif isinstance(op, _ps_ast.BitOr):
                r = a | b
            elif isinstance(op, _ps_ast.LShift) and 0 <= b < 64:
                r = a << b
            elif isinstance(op, _ps_ast.RShift) and 0 <= b < 64:
                r = a >> b
            else:
                raise ValueError("op")
            if abs(r) > 1 << 64:
                raise ValueError("big")
            return r
        raise ValueError("node")

    try:
        return ev(tree)
    except (ValueError, RecursionError):
        return None


def _ps_prev(text: str, i: int) -> str:
    return text[max(0, i - 24):i].rstrip()


def _ps_prev_ok(text: str, i: int, allow_plus: bool = False) -> bool:
    """Nothing binding tighter than the operator precedes the operand at ``i``."""
    p = _ps_prev(text, i)
    if not p:
        return True
    c = p[-1]
    if c in ",.*/%" or (c == "+" and not allow_plus):
        return False
    if c == "-":
        return False
    return not re.search(r"(?i)(?:^|[\s)'\"])-f$", p)


def _ps_next_ok(text: str, j: int) -> bool:
    """Nothing binding tighter than the operator follows the operand ending at ``j``."""
    n = text[j:j + 16].lstrip()
    if not n:
        return True
    if n[0] in "[.*/%" and not n.startswith(".."):
        return False
    return not re.match(r"(?i)-f\b", n)


def _ps_resub(text: str, rx: re.Pattern, fn: Callable[[re.Match], str | None]) -> tuple[str, int]:
    """Replace matches of ``rx`` that span only code + whole literals."""
    toks = _PsToks(text)
    out: list[str] = []
    pos = last = 0
    count = 0
    limit = min(len(text), LIMITS["max_regex_input"])
    while pos <= limit:
        m = rx.search(text, pos)
        if not m:
            break
        if m.end() == m.start():
            pos = m.end() + 1
            continue
        if toks.span_ok(m.start(), m.end()):
            try:
                rep = fn(m)
            except (ValueError, IndexError, OverflowError, re.error, UnicodeError, TypeError):
                rep = None
            if rep is not None and rep != m.group(0):
                out.append(text[last:m.start()])
                out.append(rep)
                last = pos = m.end()
                count += 1
                continue
        pos = m.start() + 1
    if not count:
        return text, 0
    out.append(text[last:])
    return "".join(out), count


def _ps_match_paren_back(text: str, close: int, toks: _PsToks) -> int:
    """Index of the '(' matching the ')' at ``close`` (code only), or -1."""
    depth = 0
    j = close
    lo = max(0, close - 4_000_000)
    while j >= lo:
        if toks.kind_at(j) == "code":
            c = text[j]
            if c == ")":
                depth += 1
            elif c == "(":
                depth -= 1
                if depth == 0:
                    return j
        j -= 1
    return -1


def _ps_match_paren_fwd(text: str, open_: int, toks: _PsToks) -> int:
    """Index of the ')' matching the '(' at ``open_`` (code only), or -1."""
    depth = 0
    for j in range(open_, min(len(text), open_ + 4_000_000)):
        if toks.kind_at(j) != "code":
            continue
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


# --- state ---------------------------------------------------------------------------

class _PsState:
    """Mutable state of one simplification run."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.techniques: list[str] = []
        self.extras: list[dict] = []
        self.notes: list[str] = []
        self.boundary = False

    def tech(self, name: str) -> None:
        if name and name not in self.techniques:
            self.techniques.append(name)

    def extra(self, data: bytes, technique: str, lang: str | None = None,
              kind: str | None = None, is_payload: bool = False) -> None:
        sha = sha256_hex(data)
        if any(e["sha"] == sha for e in self.extras):
            return
        self.extras.append({"sha": sha, "data": data, "technique": technique, "lang": lang,
                            "kind": kind, "is_payload": is_payload})


def _ps_apply(st: _PsState, rx: re.Pattern, fn: Callable[[re.Match], str | None],
              technique: str) -> int:
    st.text, n = _ps_resub(st.text, rx, fn)
    if n:
        st.tech(technique)
    return n


# --- passes ----------------------------------------------------------------------------

# the lookbehind starts a match only at a word start (no quadratic rescans of long words)
_PS_TICK_WORD = re.compile(r"(?<![A-Za-z0-9_\-.`])[A-Za-z0-9_\-.]*`[A-Za-z0-9_\-.`]+")


def _ps_p_backtick(st: _PsState) -> int:
    """Remove backtick escape noise and line continuations in code."""
    toks = _PsToks(st.text)
    text = st.text
    parts: list[str] = []
    changed = 0

    def _word(m: re.Match) -> str:
        w = m.group(0)
        clean = w.replace("`", "")
        low = clean.lower()
        segs = [p for p in low.split(".") if p]
        if low in _PS_CANON_CMD or low in _PS_CANON_KW or low in _PS_CANON_METH or \
                (segs and all(p in _PS_CANON_SEG for p in segs)):
            return clean
        return re.sub(r"`(?=[A-Za-z0-9_\-.])(?![0abefnrtuv])", "", w)

    for kind, s, e in toks.toks:
        seg = text[s:e]
        if kind != "code" or "`" not in seg:
            parts.append(seg)
            continue
        new = _PS_TICK_WORD.sub(_word, re.sub(r"`\r?\n", " ", seg))
        if new != seg:
            changed += 1
        parts.append(new)
    if changed:
        st.text = "".join(parts)
        st.tech("Backtick escape noise removal")
    return changed


_PS_ENC_RX = re.compile(r"(?i)(?<![\w\-])[-/](?P<flag>e[a-z]*)\s+[\"']?(?P<b64>[A-Za-z0-9+/]{12,}={0,2})[\"']?")
_PS_PSEXE_RX = re.compile(r"(?i)(?:(?<![\w:\\/.\-\"'])[\"']?[\w:\\/.\-]*[\\/])?(?:powershell|pwsh)(?:\.exe)?[\"']?")
_PS_OPTS_RX = re.compile(r"(?:\s+[-/][\w:]+(?:\s+(?![-/])[\w.\\:]+)?)*\s*")


def _ps_decode_enc(b64: str) -> str | None:
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    odd = raw[1::2]
    if len(raw) >= 2 and (looks_utf16le(raw) or (len(raw) % 2 == 0 and odd.count(0) > 0.8 * len(odd))):
        text = raw.decode("utf-16-le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    if not text.strip() or printable_ratio(text) < 0.85:
        return None
    return text


def _ps_p_enc(st: _PsState) -> int:
    """``powershell -nop -w hidden -enc <UTF-16LE base64>`` and every -e/-ec prefix."""
    text = st.text
    toks = _PsToks(text)
    out: list[str] = []
    last = 0
    count = 0
    for m in _PS_ENC_RX.finditer(text[: LIMITS["max_regex_input"]]):
        flag = m.group("flag").lower()
        if not (flag == "ec" or "encodedcommand".startswith(flag)):
            continue
        decoded = _ps_decode_enc(m.group("b64"))
        if decoded is None:
            continue
        if toks.kind_at(m.start()) != "code":
            st.extra(decoded.encode("utf-8"), "-EncodedCommand (UTF-16LE base64) decode",
                     lang="powershell")
            continue
        line_start = text.rfind("\n", 0, m.start()) + 1
        start = m.start()
        pm = None
        for cand in _PS_PSEXE_RX.finditer(text, line_start, m.start()):
            pm = cand
        if pm is not None and toks.kind_at(pm.start()) == "code":
            between = text[pm.end():m.start()]
            if _PS_OPTS_RX.fullmatch(between):
                start = pm.start()
                if re.search(r"(?i)[-/]w\w*\s+(?:hidden|1)\b", between):
                    st.notes.append("PowerShell launched with a hidden window")
                    st.tech("Hidden window launch")
                if re.search(r"(?i)[-/](?:ep|ex\w*)\s+(?:bypass|unrestricted)\b", between):
                    st.notes.append("Execution policy bypass")
        if start < last:
            continue
        out.append(text[last:start])
        out.append(decoded)
        last = m.end()
        count += 1
    if count:
        out.append(text[last:])
        st.text = "".join(out)
        st.tech("-EncodedCommand (UTF-16LE base64) decode")
        st.boundary = True
    return count


_PS_CMDLINE_RX = re.compile(
    r"(?im)^(?P<lead>[ \t]*(?:&[ \t]*)?)(?:[\"']?[\w:\\/.\-]*[\\/])?(?:powershell|pwsh)(?:\.exe)?[\"']?"
    r"(?P<opts>(?:[ \t]+[-/](?!c\b|co\w*\b|f\b|fi\w*\b)[\w:]+(?:[ \t]+(?![-/\"'&{])[\w.\\:]+)?)*)"
    r"[ \t]+(?:[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?[ \t]+)?(?P<cmd>[\"'&{].*|(?![-/]).+)$")


def _ps_p_cmdline(st: _PsState) -> int:
    """``powershell -nop -c "..."`` command lines -> the inner command."""
    def fn(m: re.Match) -> str | None:
        cmd = m.group("cmd").strip()
        opts = m.group("opts") or ""
        if re.search(r"(?i)[-/]e(?:c|n\w*)?\s", opts + " "):
            return None
        if cmd.startswith('"') and cmd.endswith('"') and len(cmd) >= 2:
            cmd = cmd[1:-1].replace('\\"', '"').replace('""', '"')
        elif cmd.startswith("'") and cmd.endswith("'") and len(cmd) >= 2:
            cmd = cmd[1:-1].replace("''", "'")
        elif cmd.startswith("{") and cmd.endswith("}"):
            cmd = cmd[1:-1].strip()
        elif re.match(r"&\s*\{", cmd) and cmd.endswith("}"):
            cmd = cmd[cmd.index("{") + 1:-1].strip()
        if not cmd.strip() or re.match(r"(?i)-(?:file|f)\b", cmd):
            return None
        if re.search(r"(?i)[-/]w\w*\s+(?:hidden|1)\b", opts):
            st.notes.append("PowerShell launched with a hidden window")
            st.tech("Hidden window launch")
        return m.group("lead") + cmd

    st.text, n = _ps_resub(st.text, _PS_CMDLINE_RX, fn)
    if n:
        st.tech("PowerShell command-line unwrapping")
        st.boundary = True
    return n


def _ps_p_autovars(st: _PsState) -> int:
    """Automatic variables sliced for characters ($PSHOME[21], $env:comspec[4,15,25])."""
    rx = re.compile(r"(?i)(?P<cast>\[string\]\s*)?\$(?:\{(?P<b>[\w:]+)\}|(?P<n>(?:env:)?\w+))"
                    r"(?P<post>\.ToString\(\s*\))?")

    def fn(m: re.Match) -> str | None:
        name = (m.group("b") or m.group("n")).lower()
        val = _PS_AUTOVARS.get(name)
        if val is None:
            return None
        indexed = re.match(r"\s*\)?\s*\[", m.string[m.end():m.end() + 8])
        if not (m.group("cast") or m.group("post") or indexed):
            return None
        return _ps_q(val)

    n = _ps_apply(st, rx, fn, "Automatic-variable character slicing (IEX alias)")
    rx2 = re.compile(r"(?i)\(\s*(?:Get-Variable|gv|variable)\s+(?P<s>" + _PS_S + r"|[\w*?]+)"
                     r"(?:\s+-ValueOnly)?\s*\)\s*\.(?P<p>Name|Value)\b")

    def fn2(m: re.Match) -> str | None:
        pat = m.group("s")
        pv = _ps_strval(pat) if _PS_S_FULL.match(pat) else pat
        if not pv:
            return None
        hits = [v for v in _PS_VARIABLE_NAMES if _ps_fnmatch.fnmatchcase(v.lower(), pv.lower())]
        if len(hits) != 1:
            return None
        if m.group("p").lower() == "name":
            return _ps_q(hits[0])
        val = _PS_AUTOVARS.get(hits[0].lower())
        return _ps_q(val) if val is not None else None

    n += _ps_apply(st, rx2, fn2, "Wildcard variable lookup (IEX alias)")
    rx3 = re.compile(r"(?i)\(\s*(?:\[string\]\s*)?(?:''|\"\")\s*\.(?P<m>Chars|Insert|Normalize)\s*\)")
    n += _ps_apply(st, rx3, lambda m: _ps_q(_PS_METHOD_INFO[m.group("m").lower()]),
                   "Method-signature character slicing (IEX alias)")
    return n


def _ps_cmd_wildcard(pat: str) -> str | None:
    p = pat.lower()
    if p in _PS_IEX_NAMES:
        return "Invoke-Expression"
    names = [v for v in _PS_CANON_CMD.values() if "-" in v]
    hits = [n for n in names if _ps_fnmatch.fnmatchcase(n.lower(), p)]
    if "Invoke-Expression" in hits:
        return "Invoke-Expression"
    return hits[0] if len(hits) == 1 else None


def _ps_p_cmdlookup(st: _PsState) -> int:
    """``(gcm I*e-E*)`` / ``$ExecutionContext.InvokeCommand.GetCmdlet('...')`` lookups."""
    rx = re.compile(r"(?i)\(\s*(?:Get-Command|gcm|Get-Alias|gal)\s+(?:-Name\s+)?(?P<s>" + _PS_S +
                    r"|[\w*?\-]+)\s*\)")
    rx2 = re.compile(r"(?i)\$ExecutionContext\.InvokeCommand\.(?:GetCmdlet|GetCommand|GetCommandName)"
                     r"\(\s*(?P<s>" + _PS_S + r")\s*(?:,[^()]{0,80})?\)")

    def fn(m: re.Match) -> str | None:
        s = m.group("s")
        pv = _ps_strval(s) if _PS_S_FULL.match(s) else s
        if not pv:
            return None
        name = _ps_cmd_wildcard(pv)
        return _ps_q(name) if name else None

    n = _ps_apply(st, rx, fn, "Wildcard command lookup")
    n += _ps_apply(st, rx2, fn, "ExecutionContext command lookup")
    return n


_PS_AUTOMATIC = {"_", "args", "input", "this", "null", "true", "false", "psitem", "matches",
                 "error", "host", "executioncontext", "myinvocation", "psscriptroot",
                 "pscommandpath", "lastexitcode", "foreach", "switch", "ofs", "pshome",
                 "shellid", "env:comspec"}
_PS_ASSIGN_RX = re.compile(
    r"(?im)(?<![\w$.\]])(?P<type>\[[\w.]+(?:\[\])?\]\s*)?\$(?:\{(?P<b>[^}]{1,64})\}|"
    r"(?P<n>(?:env:|script:|global:|local:)?\w+))\s*=(?!=)\s*(?P<val>" + _PS_LIST + r"|"
    + _PS_BYTES + r"|\(?\s*\d{1,3}\s*\.\.\s*\d{1,3}\s*\)?|" + _PS_LIT + r"(?:\s*,\s*" + _PS_LIT
    + r")*)[ \t]*(?P<end>;|(?=\r?\n)|$|(?=\}))")


def _ps_var_mutations(text: str, name: str) -> int:
    """Count statements that (re)assign or mutate ``$name``."""
    v = (r"\$(?:\{" + re.escape(name) + r"\}|(?:script:|global:|local:)?" + re.escape(name)
         + r")(?![\w:])")
    pats = [
        v + r"\s*(?:[+\-*/%]?=(?!=)|\+\+|--)",
        v + r"\s*\[[^\]]*\]\s*=(?!=)",
        r"(?:\+\+|--)" + v,
        r"\[ref\]\s*" + v,
        r"Reverse\(\s*" + v,
        r"(?:Set-Variable|sv|New-Variable|nv|set)\s+(?:-Name\s+)?['\"]?" + re.escape(name) + r"\b",
        r"foreach\s*\(\s*" + v + r"\s+in\b",
        v + r"\.(?:Add|Insert|Remove|Clear|Reverse|Set)\(",
    ]
    return sum(len(re.findall(p, text, flags=re.I)) for p in pats)


def _ps_p_varsubst(st: _PsState) -> int:
    """Substitute variables assigned exactly once with a literal value."""
    text = st.text
    toks = _PsToks(text)
    # one pass over all $name references: a variable that is never read is skipped
    # before the (more expensive) mutation scan, keeping this pass linear-ish
    refs = collections.Counter(
        (a or b).lower().split(":")[-1] for a, b in
        re.findall(r"\$(?:\{([^}]{1,64})\}|((?:\w+:)?\w+))", text[: LIMITS["max_regex_input"]]))
    scans = 0
    for m in _PS_ASSIGN_RX.finditer(text[: LIMITS["max_regex_input"]]):
        if toks.kind_at(m.start()) != "code" or not toks.span_ok(m.start(), m.end()):
            continue
        name = m.group("b") or m.group("n")
        bare = re.sub(r"(?i)^(?:script|global|local):", "", name)
        if bare.lower() in _PS_AUTOMATIC or refs.get(bare.lower().split(":")[-1], 0) < 2:
            continue
        scans += 1
        if scans > 400 or _ps_var_mutations(text, bare) != 1:
            continue
        raw = m.group("val").strip()
        typ = (m.group("type") or "").strip()
        rng = re.fullmatch(r"\(?\s*(\d{1,3})\s*\.\.\s*(\d{1,3})\s*\)?", raw)
        vals: Any
        if rng:
            a, b = int(rng.group(1)), int(rng.group(2))
            step = 1 if b >= a else -1
            vals = list(range(a, b + step, step))
            code_val = _ps_qlist(vals)
        elif _PS_S_FULL.match(raw) or _PS_N_FULL.match(raw):
            vals = _ps_litval(raw)
            if vals is None:
                continue
            code_val = raw if isinstance(vals, int) else _ps_q(vals, raw.startswith('"'))
        else:
            body = re.sub(r"(?i)^\[byte\[\]\]\s*", "", raw)
            items = _ps_list_items(body if body.startswith(("(", "@")) else f"({body})")
            if items is None:
                continue
            vals = items
            code_val = _ps_qlist(items)
        tl = typ.lower()
        if tl == "[string]" and isinstance(vals, list):
            vals = " ".join(_ps_tostr(v) for v in vals)
            code_val = _ps_q(vals)
        elif typ and tl not in ("[string]", "[int]", "[object]"):
            code_val = f"({typ}{code_val if code_val.startswith('(') else '(' + code_val + ')'})"
        use_rx = re.compile(r"(?i)\$(?:\{" + re.escape(name) + r"\}|(?:script:|global:|local:)?"
                            + re.escape(bare) + r")(?![\w:])")
        uses = [u for u in use_rx.finditer(text) if not m.start() <= u.start() < m.end()]
        if not uses or any(u.start() < m.start() for u in uses):
            continue
        if len(uses) * len(code_val) > 4 * 1024 * 1024:
            continue
        dq_val = " ".join(_ps_tostr(v) for v in vals) if isinstance(vals, list) else _ps_tostr(vals)
        dq_val = dq_val.replace("`", "``").replace('"', '`"').replace("$", "`$")
        pieces: list[str] = []
        last = 0
        for u in uses:
            kind = toks.kind_at(u.start())
            if kind == "code":
                wrap = re.match(r"\s*[.\[]", text[u.end():u.end() + 3]) and not code_val.startswith("(")
                rep = f"({code_val})" if wrap else code_val
            elif kind == "dq":
                rep = dq_val
            else:
                continue
            pieces.append(text[last:u.start()])
            pieces.append(rep)
            last = u.end()
        if not pieces:
            continue
        pieces.append(text[last:])
        new = "".join(pieces)
        a_end = m.end()
        if new[a_end:a_end + 1] == ";":
            a_end += 1
        st.text = new[:m.start()] + new[a_end:]
        st.tech("Variable substitution")
        return 1
    return 0


_PS_CAST_RX = re.compile(r"(?i)\[(?:system\.)?(?P<t>char|string)(?P<arr>\[\])?\]\s*")
_PS_LISTLIT_RX = re.compile(_PS_LIST + "|" + _PS_LIT)


def _ps_p_char(st: _PsState) -> int:
    """[char] arithmetic, [char[]] arrays and [string] casts on literals."""
    text = st.text
    toks = _PsToks(text)
    out: list[str] = []
    last = 0
    count = 0
    techs: set[str] = set()
    for m in _PS_CAST_RX.finditer(text[: LIMITS["max_regex_input"]]):
        if m.start() < last or toks.kind_at(m.start()) != "code":
            continue
        j = m.end()
        typ = m.group("t").lower()
        arr = bool(m.group("arr"))
        if j < len(text) and text[j] == "(":
            k = _ps_match_paren_fwd(text, j, toks)
            if k < 0:
                continue
            inner = text[j + 1:k].strip()
            end = k + 1
            if not toks.span_ok(j, end):
                continue
        else:
            lm = _PS_LISTLIT_RX.match(text, j)
            if not lm:
                continue
            inner = lm.group(0).strip()
            end = lm.end()
        rep = None
        if typ == "char" and not arr:
            val = _ps_litval(inner)
            if isinstance(val, str):
                if len(val) == 1:
                    rep = _ps_q(val)
            else:
                num = val if isinstance(val, int) else _ps_arith(inner)
                if num is not None and 0 <= num <= 0x10FFFF:
                    rep = _ps_q(chr(num))
                    techs.add("Char-code arithmetic ([char])")
        elif typ == "char":
            val = _ps_litval(inner)
            if isinstance(val, str):
                rep = _ps_qlist(list(val))
            else:
                items = _ps_list_items(inner if inner.startswith(("(", "@")) else f"({inner})")
                if items is not None and all(
                        (isinstance(v, int) and 0 <= v <= 0x10FFFF) or
                        (isinstance(v, str) and len(v) == 1) for v in items):
                    rep = _ps_qlist([chr(v) if isinstance(v, int) else v for v in items])
            if rep:
                techs.add("Char-array decoding ([char[]])")
        elif not arr:
            val = _ps_litval(inner)
            if isinstance(val, str):
                rep = _ps_q(val)
            elif inner.startswith(("(", "@")):
                items = _ps_list_items(inner)
                if items is not None:
                    rep = _ps_q(" ".join(_ps_tostr(v) for v in items))
        if rep is None:
            continue
        out.append(text[last:m.start()])
        out.append(rep)
        last = end
        count += 1
    if count:
        out.append(text[last:])
        st.text = "".join(out)
        for t in sorted(techs):
            st.tech(t)
    return count


def _ps_p_foreach(st: _PsState) -> int:
    """``(72,101) | % { [char]($_ -bxor 0x11) }`` and RightToLeft regex reversal."""
    rx = re.compile(r"(?i)(?P<list>" + _PS_LIST + r"|" + _PS_S + r")\s*\|\s*(?:%|ForEach-Object|foreach)"
                    r"\s*\{\s*(?P<body>[^{}]{1,240}?)\s*\}")

    def fn(m: re.Match) -> str | None:
        lt = m.group("list")
        items: list | None
        if _PS_S_FULL.match(lt):
            sv = _ps_strval(lt)
            items = [sv] if sv is not None else None
        else:
            items = _ps_list_items(lt)
        if not items:
            return None
        body = m.group("body").strip()
        outv: list[str | int] = []
        for v in items:
            b = body
            cm = re.search(r"(?i)\[convert\]::To(?:Int16|Int32|Int64|Byte)\(\s*\$(?:_|PSItem)\s*,\s*(\d+)\s*\)", b)
            if cm:
                b = b[:cm.start()] + str(int(_ps_tostr(v), int(cm.group(1)))) + b[cm.end():]
            elif isinstance(v, str):
                if re.fullmatch(r"(?i)\[char\]\s*\$(?:_|PSItem)", b) and len(v) == 1:
                    outv.append(v)
                    continue
                nv = _ps_numval(v)
                if nv is None:
                    return None
                v = nv
            b2 = re.sub(r"(?i)\$(?:_|PSItem)\b", f"({v})", b)
            cm2 = re.fullmatch(r"(?is)\[char\]\s*(.*)", b2)
            num = _ps_arith(cm2.group(1) if cm2 else b2)
            if num is None:
                return None
            if cm2:
                if not 0 <= num <= 0x10FFFF:
                    return None
                outv.append(chr(num))
            else:
                outv.append(num)
        return _ps_qlist(outv)

    n = _ps_apply(st, rx, fn, "Char-code array decoding (ForEach-Object)")
    rx2 = re.compile(r"(?i)\[regex\]::Matches\(\s*(?P<s>" + _PS_S + r")\s*,\s*(?:'\.'|\"\.\")\s*,\s*"
                     r"(?:'RightToLeft'|\"RightToLeft\")\s*\)\s*\|\s*(?:%|ForEach-Object|foreach)\s*"
                     r"\{\s*\$_\.value\s*\}")

    def fn2(m: re.Match) -> str | None:
        v = _ps_strval(m.group("s"))
        return None if v is None else _ps_qlist(list(reversed(v)))

    n += _ps_apply(st, rx2, fn2, "String reversal (RightToLeft regex)")
    return n


def _ps_index_list(idx: str, length: int) -> tuple[list[int], bool] | None:
    items = [p.strip() for p in idx.split(",")]
    out: list[int] = []
    multi = len(items) > 1
    for it in items:
        if ".." in it:
            a, _, b = it.partition("..")
            av, bv = _ps_arith(a), _ps_arith(b)
            if av is None or bv is None or abs(bv - av) > 1_000_000:
                return None
            step = 1 if bv >= av else -1
            out.extend(range(av, bv + step, step))
            multi = True
        else:
            v = _ps_arith(it)
            if v is None:
                return None
            out.append(v)
    return [i for i in out if -length <= i < length], multi


_PS_STR_METHODS = ("ToCharArray|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|Trim|TrimStart|"
                   "TrimEnd|Substring|Remove|Insert|Split|PadLeft|PadRight")


def _ps_strmethod(s: str, meth: str, args: list) -> str | None:
    meth = meth.lower()
    if meth == "tochararray" and not args:
        return _ps_qlist(list(s))
    if meth in ("tolower", "tolowerinvariant") and not args:
        return _ps_q(s.lower())
    if meth in ("toupper", "toupperinvariant") and not args:
        return _ps_q(s.upper())
    if meth.startswith("trim"):
        chars = "".join(_ps_tostr(a) for a in args) or None
        f = {"trim": s.strip, "trimstart": s.lstrip, "trimend": s.rstrip}[meth]
        return _ps_q(f(chars))
    ints = all(isinstance(a, int) for a in args)
    if meth == "substring" and args and ints and 0 <= args[0] <= len(s):
        return _ps_q(s[args[0]:args[0] + args[1]] if len(args) > 1 else s[args[0]:])
    if meth == "remove" and args and ints:
        cnt = args[1] if len(args) > 1 else len(s) - args[0]
        return _ps_q(s[:args[0]] + s[args[0] + cnt:])
    if meth == "insert" and len(args) == 2 and isinstance(args[0], int):
        return _ps_q(s[:args[0]] + _ps_tostr(args[1]) + s[args[0]:])
    if meth == "split" and args:
        seps = "".join(a for a in args if isinstance(a, str))
        return _ps_qlist(re.split("[" + re.escape(seps) + "]", s)) if seps else None
    if meth in ("padleft", "padright") and args and isinstance(args[0], int) and args[0] < 100000:
        ch = _ps_tostr(args[1])[:1] if len(args) > 1 else " "
        return _ps_q(s.rjust(args[0], ch) if meth == "padleft" else s.ljust(args[0], ch))
    return None


def _ps_p_index(st: _PsState) -> int:
    """String/list indexing, slicing, .Length, .ToCharArray() and simple string methods."""
    rx_len = re.compile(r"(?i)(?P<o>" + _PS_S + r"|" + _PS_LIST + r")\s*\.(?:Length|Count)\b(?!\s*\()")

    def fn_len(m: re.Match) -> str | None:
        seq = _ps_as_seq(m.group("o"))
        return None if seq is None else str(len(seq))

    n = _ps_apply(st, rx_len, fn_len, "")
    rx = re.compile(r"(?P<o>" + _PS_S + r"|" + _PS_LIST + r")\s*\[(?P<i>[^\[\]'\"]{1,400})\]")

    def fn(m: re.Match) -> str | None:
        seq = _ps_as_seq(m.group("o"))
        if seq is None:
            return None
        r = _ps_index_list(m.group("i"), len(seq))
        if r is None or not r[0]:
            return None
        idx, multi = r
        vals = [seq[i] for i in idx]
        return _ps_qlist(vals) if multi else _ps_emit(vals[0])

    n += _ps_apply(st, rx, fn, "String indexing / reversal")
    rx2 = re.compile(r"(?i)(?P<o>" + _PS_S + r")\s*\.(?P<m>" + _PS_STR_METHODS + r")\(\s*(?P<a>(?:"
                     + _PS_LIT + r"(?:\s*,\s*" + _PS_LIT + r")*)?)\s*\)")

    def fn2(m: re.Match) -> str | None:
        s = _ps_strval(m.group("o"))
        if s is None:
            return None
        args = _ps_list_items(f"({m.group('a')})") if m.group("a").strip() else []
        return None if args is None else _ps_strmethod(s, m.group("m"), args)

    n += _ps_apply(st, rx2, fn2, "String method folding")
    return n


_PS_FMT_ITEM = re.compile(r"\{\s*(\d+)\s*(?:,\s*(-?\d+))?\s*(?::([^}]*))?\}")


def _ps_net_format(fmt: str, args: list) -> str | None:
    """.NET composite formatting (``{0}``, ``{1,-5}``, ``{0:x2}``, ``{{``)."""
    out: list[str] = []
    i = 0
    while i < len(fmt):
        c = fmt[i]
        if c == "{":
            if fmt.startswith("{{", i):
                out.append("{")
                i += 2
                continue
            m = _PS_FMT_ITEM.match(fmt, i)
            if not m or int(m.group(1)) >= len(args):
                return None
            v = args[int(m.group(1))]
            spec = m.group(3)
            if spec and isinstance(v, int):
                sm = re.fullmatch(r"([xXdD])(\d*)", spec)
                if not sm:
                    return None
                code = {"x": "x", "X": "X"}.get(sm.group(1), "d")
                s = format(v, f"0{int(sm.group(2) or 0)}{code}")
            else:
                s = _ps_tostr(v)
            if m.group(2):
                w = int(m.group(2))
                s = s.ljust(-w) if w < 0 else s.rjust(w)
            out.append(s)
            i = m.end()
            continue
        if c == "}":
            if fmt.startswith("}}", i):
                out.append("}")
                i += 2
                continue
            return None
        out.append(c)
        i += 1
    return "".join(out)


def _ps_p_format(st: _PsState) -> int:
    """``"{1}{0}" -f 'b','a'`` format-string reordering."""
    rx = re.compile(r"(?i)(?P<f>" + _PS_S + r")\s*-f\s*(?P<a>" + _PS_LIST + r"|" + _PS_LIT
                    + r"(?:\s*,\s*" + _PS_LIT + r")*)")

    def fn(m: re.Match) -> str | None:
        if _ps_prev(m.string, m.start()).endswith((",", ".")) or not _ps_next_ok(m.string, m.end()):
            return None
        fmt = _ps_strval(m.group("f"))
        if fmt is None:
            return None
        a = m.group("a").strip()
        args = _ps_list_items(a if a.startswith(("(", "@")) else f"({a})")
        if args is None:
            return None
        res = _ps_net_format(fmt, args)
        return None if res is None else _ps_q(res, m.group("f").startswith('"'))

    return _ps_apply(st, rx, fn, "Format-string reordering (-f)")


def _ps_p_concat(st: _PsState) -> int:
    """'a'+'b' string concatenation (and array appends)."""
    rx = re.compile(r"(?P<a>" + _PS_S + r"|" + _PS_LIST + r")\s*\+\s*(?P<b>" + _PS_LIST + r"|" + _PS_LIT + r")")

    def fn(m: re.Match) -> str | None:
        if not _ps_prev_ok(m.string, m.start(), allow_plus=True) or not _ps_next_ok(m.string, m.end()):
            return None
        a, b = m.group("a"), m.group("b")
        b_is_list = not (_PS_S_FULL.match(b) or _PS_N_FULL.match(b))
        if _PS_S_FULL.match(a):
            av = _ps_strval(a)
            if av is None:
                return None
            if b_is_list:
                items = _ps_list_items(b)
                if items is None:
                    return None
                return _ps_q(av + " ".join(_ps_tostr(x) for x in items), a.startswith('"'))
            bv = _ps_litval(b)
            if bv is None:
                return None
            dq = a.startswith('"') and (b.startswith('"') or isinstance(bv, int))
            return _ps_q(av + _ps_tostr(bv), dq)
        items = _ps_list_items(a)
        if items is None:
            return None
        if b_is_list:
            more = _ps_list_items(b)
            return None if more is None else _ps_qlist(items + more)
        bv = _ps_litval(b)
        return None if bv is None else _ps_qlist(items + [bv])

    return _ps_apply(st, rx, fn, "String concatenation")


def _ps_net_repl(repl: str) -> str:
    """.NET regex replacement syntax (``$1``, ``${name}``, ``$$``) -> Python."""
    out: list[str] = []
    i = 0
    while i < len(repl):
        c = repl[i]
        if c == "$":
            if repl.startswith("$$", i):
                out.append("$")
                i += 2
                continue
            m = re.compile(r"\$(?:(\d+)|\{(\w+)\})").match(repl, i)
            if m:
                out.append(f"\\g<{m.group(1) or m.group(2)}>")
                i = m.end()
                continue
        out.append("\\\\" if c == "\\" else c)
        i += 1
    return "".join(out)


def _ps_p_replace(st: _PsState) -> int:
    """``-replace`` / ``-creplace`` and ``.Replace()`` chains."""
    rx = re.compile(r"(?i)(?P<a>" + _PS_S + r")\s*-(?P<op>c|i)?replace\s*(?P<p>" + _PS_S
                    + r")(?:\s*,\s*(?P<r>" + _PS_S + r"))?")

    def fn(m: re.Match) -> str | None:
        if not _ps_prev_ok(m.string, m.start()) or not _ps_next_ok(m.string, m.end()):
            return None
        if m.string[m.end():m.end() + 4].lstrip().startswith("+"):
            return None
        a, p = _ps_strval(m.group("a")), _ps_strval(m.group("p"))
        r = _ps_strval(m.group("r")) if m.group("r") else ""
        if a is None or p is None or r is None:
            return None
        flags = 0 if (m.group("op") or "").lower() == "c" else re.I
        return _ps_q(re.sub(p, _ps_net_repl(r), a, flags=flags), m.group("a").startswith('"'))

    n = _ps_apply(st, rx, fn, "-replace / .Replace() chains")
    rx2 = re.compile(r"(?i)(?P<a>" + _PS_S + r")\s*\.Replace\(\s*(?P<p>" + _PS_S + r")\s*,\s*(?P<r>"
                     + _PS_S + r")\s*\)")

    def fn2(m: re.Match) -> str | None:
        a, p, r = (_ps_strval(m.group(k)) for k in ("a", "p", "r"))
        if a is None or p is None or r is None or not p:
            return None
        return _ps_q(a.replace(p, r), m.group("a").startswith('"'))

    n += _ps_apply(st, rx2, fn2, "-replace / .Replace() chains")
    return n


def _ps_p_join(st: _PsState) -> int:
    """``-join`` (unary and binary), ``[string]::Join`` and ``[string]::Concat``."""
    seq = r"(?P<a>" + _PS_LIST + r"|" + _PS_S + r")"
    rx_bin = re.compile(r"(?i)" + seq + r"\s*-join\s*(?P<sep>" + _PS_S + r")")

    def items_of(a: str) -> list | None:
        if _PS_S_FULL.match(a):
            v = _ps_strval(a)
            return None if v is None else [v]
        return _ps_list_items(a)

    def fn_bin(m: re.Match) -> str | None:
        if not _ps_prev_ok(m.string, m.start()) or not _ps_next_ok(m.string, m.end()):
            return None
        items, sep = items_of(m.group("a")), _ps_strval(m.group("sep"))
        if items is None or sep is None:
            return None
        return _ps_q(sep.join(_ps_tostr(i) for i in items))

    n = _ps_apply(st, rx_bin, fn_bin, "-join / [string]::Join")
    rx_un = re.compile(r"(?i)-join\s*" + seq)

    def fn_un(m: re.Match) -> str | None:
        p = _ps_prev(m.string, m.start())
        if p and (p[-1] in ")]'\"}_" or p[-1].isalnum()):
            return None
        if not _ps_next_ok(m.string, m.end()):
            return None
        items = items_of(m.group("a"))
        return None if items is None else _ps_q("".join(_ps_tostr(i) for i in items))

    n += _ps_apply(st, rx_un, fn_un, "-join / [string]::Join")
    args = r"(?P<a>" + _PS_LIST + r"|" + _PS_LIT + r"(?:\s*,\s*" + _PS_LIT + r")*)"
    rx_sj = re.compile(r"(?i)\[(?:System\.)?String\]::Join\(\s*(?P<sep>" + _PS_S + r")\s*,\s*" + args + r"\s*\)")
    rx_sc = re.compile(r"(?i)\[(?:System\.)?String\]::Concat\(\s*" + args + r"\s*\)")

    def list_arg(m: re.Match) -> list | None:
        a = m.group("a").strip()
        return _ps_list_items(a if a.startswith(("(", "@")) else f"({a})")

    def fn_sj(m: re.Match) -> str | None:
        sep, items = _ps_strval(m.group("sep")), list_arg(m)
        if sep is None or items is None:
            return None
        return _ps_q(sep.join(_ps_tostr(i) for i in items))

    def fn_sc(m: re.Match) -> str | None:
        items = list_arg(m)
        return None if items is None else _ps_q("".join(_ps_tostr(i) for i in items))

    n += _ps_apply(st, rx_sj, fn_sj, "-join / [string]::Join")
    n += _ps_apply(st, rx_sc, fn_sc, "String concatenation")
    return n


def _ps_p_split(st: _PsState) -> int:
    """``'a,b' -split ','``."""
    rx = re.compile(r"(?i)(?P<a>" + _PS_S + r")\s*-(?P<op>c|i)?split\s*(?P<p>" + _PS_S + r")")

    def fn(m: re.Match) -> str | None:
        if not _ps_prev_ok(m.string, m.start()) or not _ps_next_ok(m.string, m.end()):
            return None
        a, p = _ps_strval(m.group("a")), _ps_strval(m.group("p"))
        if a is None or not p:
            return None
        flags = 0 if (m.group("op") or "").lower() == "c" else re.I
        return _ps_qlist(re.split(p, a, flags=flags))

    return _ps_apply(st, rx, fn, "-split decoding")


def _ps_p_reverse(st: _PsState) -> int:
    """``$c = 'olleh'.ToCharArray(); [Array]::Reverse($c)`` in-place reversal."""
    text = st.text
    toks = _PsToks(text)
    for m in re.finditer(r"(?i)\[(?:System\.)?Array\]::Reverse\(\s*\$(?P<n>\w+)\s*\)[ \t]*;?",
                         text[: LIMITS["max_regex_input"]]):
        if toks.kind_at(m.start()) != "code":
            continue
        name = m.group("n")
        arx = re.compile(r"(?i)(?<![\w$])\$" + re.escape(name) + r"\s*=(?!=)\s*(?P<v>" + _PS_LIST
                         + r"|" + _PS_S + r")[ \t]*(?=;|\r?\n|$)")
        assigns = [a for a in arx.finditer(text) if a.start() < m.start()
                   and toks.kind_at(a.start()) == "code"]
        if len(assigns) != 1:
            continue
        a = assigns[0]
        seq = _ps_as_seq(a.group("v"))
        if seq is None:
            continue
        st.text = (text[:a.start("v")] + _ps_qlist(list(reversed(seq))) + text[a.end("v"):m.start()]
                   + text[m.end():])
        st.tech("String reversal ([Array]::Reverse)")
        return 1
    return 0


_PS_ENCODINGS = {"unicode": "utf-16-le", "bigendianunicode": "utf-16-be", "utf8": "utf-8",
                 "ascii": "ascii", "utf7": "utf-7", "utf32": "utf-32-le", "default": "cp1252",
                 "latin1": "latin-1"}
_PS_FROMB64_RX = re.compile(r"(?i)FromBase64String\(\s*(" + _PS_S + r")\s*\)")
_PS_BYTES_RX = re.compile(r"(?i)" + _PS_BYTES)


def _ps_bytes_from(expr: str) -> bytes | None:
    """Bytes of ``[Convert]::FromBase64String('..')`` or a byte-list literal in ``expr``."""
    m = _PS_FROMB64_RX.search(expr)
    if m:
        v = _ps_strval(m.group(1))
        if v is None:
            return None
        v = re.sub(r"\s+", "", v)
        try:
            return base64.b64decode(v + "=" * (-len(v) % 4))
        except (binascii.Error, ValueError):
            return None
    m = _PS_BYTES_RX.search(expr)
    if m:
        items = _ps_list_items(re.sub(r"(?i)^\[byte\[\]\]\s*", "", m.group(0)))
        if items and all(isinstance(i, int) and 0 <= i <= 255 for i in items):
            return bytes(items)  # type: ignore[arg-type]
    return None


def _ps_inflate(data: bytes, gz: bool) -> bytes | None:
    cap = LIMITS["max_decompressed_bytes"]
    order = [16 + zlib.MAX_WBITS, -zlib.MAX_WBITS, zlib.MAX_WBITS] if gz else \
        [-zlib.MAX_WBITS, zlib.MAX_WBITS, 16 + zlib.MAX_WBITS]
    for wbits in order:
        try:
            out = zlib.decompressobj(wbits).decompress(data, cap)
            if out:
                return out
        except zlib.error:
            continue
    return None


def _ps_p_gzip(st: _PsState) -> int:
    """GzipStream/DeflateStream over a base64 MemoryStream -> the inflated text."""
    text = st.text
    toks = _PsToks(text)
    for m in re.finditer(r"(?i)(?P<k>Gzip|Deflate)Stream\b", text[: LIMITS["max_regex_input"]]):
        if toks.kind_at(m.start()) != "code":
            continue
        gz = m.group("k").lower() == "gzip"
        span = None
        rd = re.compile(r"(?i)\)\s*\.ReadToEnd\(\s*\)").search(text, m.end())
        if rd is not None:
            op = _ps_match_paren_back(text, rd.start(), toks)
            if 0 <= op < m.start():
                span = (op, rd.end())
        lo, hi = span if span else (m.start(), min(len(text), m.end() + 4000))
        window = text[lo:hi]
        data = _ps_bytes_from(window)
        src_var: tuple[str, re.Match] | None = None
        if data is None:
            vm = re.search(r"(?i)Stream\s*\(\s*(?:\[[\w.]+\]\s*)?\$(\w+)", text[m.start():hi])
            if vm:
                am = None
                for cand in re.finditer(r"(?i)\$" + re.escape(vm.group(1)) + r"\s*=(?!=)([^\n;]+);?",
                                        text[:m.start()]):
                    am = cand
                if am is not None:
                    data = _ps_bytes_from(am.group(1))
                    src_var = (vm.group(1), am)
        if not data:
            continue
        raw = _ps_inflate(data, gz)
        if raw is None:
            continue
        technique = "GZip decompression" if gz else "Deflate decompression"
        if span is None:
            st.extra(raw, technique, kind="pe" if raw[:2] == b"MZ" else None,
                     is_payload=raw[:2] == b"MZ")
            continue
        em = re.search(r"(?i)\[(?:System\.)?Text\.Encoding\]::(\w+)", window)
        enc = _PS_ENCODINGS.get(em.group(1).lower(), "utf-8") if em else "utf-8"
        if raw[:2] == b"\xff\xfe" or looks_utf16le(raw):
            enc = "utf-16-le"
        decoded = raw.decode(enc, "replace").lstrip("\ufeff")
        new = text[:span[0]] + _ps_q(decoded) + text[span[1]:]
        if src_var is not None and src_var[1].end() <= span[0]:
            name, am = src_var
            if len(re.findall(r"(?i)\$" + re.escape(name) + r"(?![\w:])", new)) == 1:
                new = new[:am.start()] + new[am.end():]      # stream variable no longer used
        st.text = new
        st.tech(technique)
        return 1
    return 0


def _ps_p_b64(st: _PsState) -> int:
    """[Convert]::FromBase64String + [Text.Encoding]::X.GetString."""
    enc_rx = (r"(?:\[(?:System\.)?Text\.Encoding\]::(?P<enc>\w+)|\(\s*New-Object\s+(?:System\.)?"
              r"Text\.(?P<enc2>\w+?)Encoding\s*\))")
    rx = re.compile(r"(?i)" + enc_rx + r"\.GetString\(\s*(?P<src>\[(?:System\.)?Convert\]::FromBase64String\(\s*"
                    + _PS_S + r"\s*\)|" + _PS_BYTES + r")\s*\)")

    def fn(m: re.Match) -> str | None:
        codec = _PS_ENCODINGS.get((m.group("enc") or m.group("enc2") or "utf8").lower())
        data = _ps_bytes_from(m.group("src")) if codec else None
        if data is None:
            return None
        if data[:2] == b"MZ":
            st.extra(data, "Base64 decode (embedded PE)", kind="pe", is_payload=True)
            return None
        if len(data) >= 64 and printable_ratio(data) < 0.6 and data[:2] != b"\x1f\x8b":
            # DSN'22: 65% of level-3 Base64 in the wild is binary; keep it as a payload
            # instead of stringifying it into mojibake.
            if _ps_inflate(data, False) is None:
                kind = "shellcode" if _PS_SHELLCODE_HINT.search(m.string) else None
                st.extra(data, "Base64 decode (binary payload)", kind=kind, is_payload=True)
            return None
        return _ps_q(data.decode(codec, "replace"))

    n = _ps_apply(st, rx, fn, "Base64 decode (FromBase64String + GetString)")
    rx2 = re.compile(r"(?i)\[(?:System\.)?Convert\]::FromBase64String\(\s*(?P<s>" + _PS_S + r")\s*\)")

    def fn2(m: re.Match) -> str | None:
        data = _ps_bytes_from(m.group(0))
        if not data:
            return None
        if data[:2] == b"MZ":
            st.extra(data, "Base64 decode (embedded PE)", kind="pe", is_payload=True)
            return None
        if data[:2] == b"\x1f\x8b" or len(data) > 65536:
            return None
        nxt = m.string[m.end():m.end() + 200]
        if re.match(r"(?is)\s*\)?\s*,\s*\[(?:System\.)?IO\.Compression", nxt):
            return None
        if len(data) >= 64 and printable_ratio(data) < 0.6:
            if _ps_inflate(data, False) is not None:
                return None
            if re.search(r"(?i)VirtualAlloc|CreateThread|Marshal\]::Copy|GetDelegateForFunctionPointer",
                         m.string):
                st.extra(data, "Base64 decode (shellcode)", kind="shellcode", is_payload=True)
            else:
                st.extra(data, "Base64 decode (binary payload)", is_payload=True)
            return None                 # binary stays a payload, it is not stringified
        return "[byte[]](" + ",".join(str(b) for b in data) + ")"

    n += _ps_apply(st, rx2, fn2, "Base64 decode (FromBase64String)")
    return n


_PS_SS_HEADER = "76492d1116743f0423413b16050a5345"


def ps_securestring_decrypt(blob: str, key: bytes) -> str | None:
    """Decrypt a ``ConvertFrom-SecureString -Key`` export.

    Format: ``76492d1116743f0423413b16050a5345`` + base64(UTF-16LE("2|<IV b64>|<hex
    ciphertext>")); AES-CBC with PKCS7 padding, plaintext UTF-16LE.  Returns None
    when the blob or key is invalid.
    """
    if len(key) not in (16, 24, 32):
        return None
    s = blob.strip()
    if s.startswith(_PS_SS_HEADER):
        s = s[len(_PS_SS_HEADER):]
    ciphers = optional_import("cryptography.hazmat.primitives.ciphers")
    padding = optional_import("cryptography.hazmat.primitives.padding")
    if ciphers is None or padding is None:
        return None
    try:
        inner = base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-16-le")
        parts = inner.split("|")
        if len(parts) < 3:
            return None
        iv = base64.b64decode(parts[1])
        ct = bytes.fromhex(parts[2])
        dec = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.CBC(iv)).decryptor()
        padded = dec.update(ct) + dec.finalize()
        unp = padding.PKCS7(128).unpadder()
        return (unp.update(padded) + unp.finalize()).decode("utf-16-le")
    except (ValueError, binascii.Error, UnicodeError, TypeError):
        return None


def ps_securestring_encrypt(plain: str, key: bytes, iv: bytes | None = None) -> str:
    """Produce a ``ConvertFrom-SecureString -Key`` style export (used by tests)."""
    ciphers = optional_import("cryptography.hazmat.primitives.ciphers")
    padding = optional_import("cryptography.hazmat.primitives.padding")
    if ciphers is None or padding is None:
        raise ServiceUnavailable("cryptography is required")
    iv = iv or secrets.token_bytes(16)
    p = padding.PKCS7(128).padder()
    data = p.update(plain.encode("utf-16-le")) + p.finalize()
    enc = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.CBC(iv)).encryptor()
    ct = enc.update(data) + enc.finalize()
    inner = "2|" + base64.b64encode(iv).decode() + "|" + ct.hex()
    return _PS_SS_HEADER + base64.b64encode(inner.encode("utf-16-le")).decode()


def _ps_key_bytes(expr: str) -> bytes | None:
    e = expr.strip()
    rng = re.fullmatch(r"\(?\s*(\d{1,3})\s*\.\.\s*(\d{1,3})\s*\)?", e)
    if rng:
        a, b = int(rng.group(1)), int(rng.group(2))
        step = 1 if b >= a else -1
        vals: list = list(range(a, b + step, step))
    else:
        body = e
        while True:
            nb = re.sub(r"(?i)^\(\s*\[byte\[\]\]\s*(.*)\)$", r"\1", body.strip(), flags=re.S)
            nb = re.sub(r"(?i)^\[byte\[\]\]\s*", "", nb)
            if nb == body:
                break
            body = nb
        items = _ps_list_items(body if body.startswith(("(", "@")) else f"({body})")
        if items is None or not all(isinstance(i, int) for i in items):
            return None
        vals = items
    if not all(0 <= v <= 255 for v in vals):
        return None
    return bytes(vals)


def _ps_p_securestring(st: _PsState) -> int:
    """ConvertTo-SecureString with an inline -Key, plus the BSTR/credential unwrapping."""
    key_rx = (r"(?P<k>\(\s*\[byte\[\]\]\s*\(?[^()]{1,400}\)?\s*\)|\(\s*\d{1,3}\s*\.\.\s*\d{1,3}\s*\)|"
              r"\d{1,3}\s*\.\.\s*\d{1,3}|" + _PS_BYTES + r"|" + _PS_N + r"(?:\s*,\s*" + _PS_N + r")+)")
    rx1 = re.compile(r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?P<s>" + _PS_S + r")\s+-Key\s+" + key_rx)
    rx2 = re.compile(r"(?i)ConvertTo-SecureString\s+-Key\s+" + key_rx + r"\s+(?:-String\s+)?(?P<s>" + _PS_S + r")")
    rx3 = re.compile(r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?P<s>" + _PS_S
                     + r")\s+(?:-AsPlainText\s+-Force|-Force\s+-AsPlainText|-AsPlainText)")

    def fn(m: re.Match) -> str | None:
        blob, key = _ps_strval(m.group("s")), _ps_key_bytes(m.group("k"))
        if blob is None or key is None:
            return None
        plain = ps_securestring_decrypt(blob, key)
        return None if plain is None else _ps_q(plain)

    n = _ps_apply(st, rx1, fn, "SecureString decryption (inline AES key)")
    n += _ps_apply(st, rx2, fn, "SecureString decryption (inline AES key)")
    n += _ps_apply(st, rx3, lambda m: m.group("s"), "SecureString plain-text wrapping")
    marshal = r"\[(?:System\.)?Runtime\.InteropServices\.Marshal\]::"
    unwrap = [
        (re.compile(r"(?i)" + marshal + r"(?:SecureStringToBSTR|SecureStringToGlobalAllocUnicode|"
                    r"SecureStringToCoTaskMemUnicode)\(\s*(?P<s>" + _PS_S + r")\s*\)"),
         "SecureString BSTR unwrapping"),
        (re.compile(r"(?i)" + marshal + r"PtrToString(?:Auto|BSTR|Uni|Ansi)?\(\s*(?P<s>" + _PS_S + r")\s*\)"),
         "SecureString BSTR unwrapping"),
        (re.compile(r"(?i)\(\s*New-Object\s+(?:System\.Management\.Automation\.)?PSCredential\s*\(?\s*"
                    + _PS_S + r"\s*,\s*(?P<s>" + _PS_S + r")\s*\)?\s*\)\s*\.GetNetworkCredential\(\s*\)"
                    r"\s*\.Password"), "Credential password unwrapping"),
        (re.compile(r"(?i)\(\s*\[(?:System\.)?Net\.NetworkCredential\]::new\(\s*" + _PS_S
                    + r"\s*,\s*(?P<s>" + _PS_S + r")\s*\)\s*\)\s*\.Password"), "Credential password unwrapping"),
    ]
    for rx, tech in unwrap:
        n += _ps_apply(st, rx, lambda m: m.group("s"), tech)
    return n


def _ps_p_parens(st: _PsState) -> int:
    """Remove redundant parentheses / subexpressions around a single literal."""
    rx = re.compile(r"(?P<d>\$)?\(\s*(?P<s>" + _PS_LIT + r"|" + _PS_LIST + r")\s*\)")

    def fn(m: re.Match) -> str | None:
        inner = m.group("s")
        if m.group("d"):
            return inner
        p = m.string[max(0, m.start() - 1):m.start()]
        if p and (p.isalnum() or p in "_])'\"$}.&@`"):
            return None
        is_scalar = bool(_PS_S_FULL.match(inner) or _PS_N_FULL.match(inner))
        if not is_scalar:        # ((a,b)) -> (a,b); a list keeps its own parentheses
            return inner if inner.startswith(("(", "@(")) else None
        if _PS_N_FULL.match(inner) and inner.startswith("-"):
            return None
        return inner

    st.text, n = _ps_resub(st.text, rx, fn)
    return n


def _ps_p_invoke(st: _PsState) -> int:
    """``& ('Write-Host')`` / ``.('iex')`` invoke-operator unwrapping."""
    rx = re.compile(r"(?P<op>[.&])\s*(?:\(\s*(?P<a>" + _PS_S + r")\s*\)|(?P<b>" + _PS_S + r"))")

    def fn(m: re.Match) -> str | None:
        p = m.string[max(0, m.start() - 1):m.start()]
        if p and (p.isalnum() or p in "_])'\"$}"):
            return None
        val = _ps_strval(m.group("a") or m.group("b"))
        if not val or not re.fullmatch(r"[\w\-.:\\]+", val) or "\\" in val:
            return None
        name = "iex" if val.lower() in _PS_IEX_NAMES else _PS_CANON_CMD.get(val.lower(), val)
        rest = m.string[m.end():m.end() + 1]
        return name + ("" if rest in (" ", "\t", "(", "\n", "\r", "") else " ")

    return _ps_apply(st, rx, fn, "Invoke-operator (& / .) unwrapping")


def _ps_p_iex(st: _PsState) -> int:
    """IEX / Invoke-Expression / ScriptBlock / ExecutionContext unwrapping (stage boundary)."""
    s = r"(?P<s>" + _PS_S + r")"
    sb = (r"(?:\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create|"
          r"\$ExecutionContext\.InvokeCommand\.NewScriptBlock)")
    pats = [
        (re.compile(r"(?i)(?<![\w\-$.])(?:iex|Invoke-Expression)(?:\s+-Command)?\s*(?:\(\s*" + s
                    + r"\s*\)|(?P<s2>" + _PS_S + r"))"), "IEX / Invoke-Expression unwrapping"),
        (re.compile(r"(?i)" + s + r"\s*\|\s*(?:iex|Invoke-Expression)(?![\w\-])"),
         "IEX / Invoke-Expression unwrapping"),
        (re.compile(r"(?i)\$ExecutionContext\.InvokeCommand\.InvokeScript\(\s*(?:\$(?:true|false)\s*,\s*)?"
                    + s + r"\s*(?:,[^()]{0,80})?\)"), "ExecutionContext.InvokeCommand unwrapping"),
        (re.compile(r"(?i)\(?\s*" + sb + r"\(\s*" + s + r"\s*\)\s*\)?\s*\.Invoke(?:ReturnAsIs)?\(\s*\)"),
         "ScriptBlock invocation unwrapping"),
        (re.compile(r"(?i)(?<![\w\])'\"])[.&]\s*\(\s*" + sb + r"\(\s*" + s + r"\s*\)\s*\)"),
         "ScriptBlock invocation unwrapping"),
        (re.compile(r"(?i)(?:Invoke-Command|icm)\s+(?:-ScriptBlock\s+)?\(\s*" + sb + r"\(\s*" + s
                    + r"\s*\)\s*\)"), "ScriptBlock invocation unwrapping"),
        # Launcher normalisation (DSN'22 III-B4): every "execute this string" form.
        (re.compile(r"(?i)\[(?:System\.Management\.Automation\.)?PowerShell\]::Create\(\s*\)\s*"
                    r"\.AddScript\(\s*" + s + r"\s*\)\s*\.Invoke\(\s*\)"), "PowerShell.AddScript() unwrapping"),
        (re.compile(r"(?i)(?<![\w\-$.])(?:iex|Invoke-Expression)\s+-Command:\s*" + s),
         "IEX / Invoke-Expression unwrapping"),
        (re.compile(r"(?i)\(?\s*" + sb + r"\(\s*" + s + r"\s*\)\s*\)?\s*\.InvokeWithContext\([^()]{0,40}\)"),
         "ScriptBlock invocation unwrapping"),
    ]

    def fn(m: re.Match) -> str | None:
        nxt = m.string[m.end():m.end() + 12].lstrip()
        if nxt[:1] in (".", "[", "+", "*") or re.match(r"(?i)-(?:f|replace|join|split)\b", nxt):
            return None
        gd = m.groupdict()
        tok = gd.get("s") or gd.get("s2")
        return _ps_strval(tok) if tok else None

    total = 0
    for rx, tech in pats:
        total += _ps_apply(st, rx, fn, tech)
    if total:
        st.boundary = True
    return total


_PS_ALIAS_RX = re.compile(
    r"(?i)(?<![\w\-$.])(?:Set-Alias|sal|New-Alias|nal)\s+(?:-Name\s+)?['\"]?(?P<a>[A-Za-z_][\w\-]{0,40})['\"]?"
    r"\s+(?:-Value\s+)?['\"]?(?P<t>iex|Invoke-Expression)['\"]?(?:\s+-(?:Force|Scope\s+\w+|Option\s+\w+))*"
    r"[ \t]*;?")


def _ps_p_alias(st: _PsState) -> int:
    """``Set-Alias x iex; x '...'`` -> ``iex '...'`` (launcher normalisation)."""
    text = st.text
    toks = _PsToks(text)
    for m in _PS_ALIAS_RX.finditer(text[: LIMITS["max_regex_input"]]):
        if toks.kind_at(m.start()) != "code":
            continue
        alias = m.group("a")
        if alias.lower() in _PS_IEX_NAMES:
            continue
        use = re.compile(r"(?i)(?<![\w\-$.'\"])" + re.escape(alias) + r"(?![\w\-])")
        tail = text[m.end():]
        ttoks = _PsToks(tail)
        hits = [u for u in use.finditer(tail) if ttoks.kind_at(u.start()) == "code"]
        if not hits:
            continue
        out, last = [], 0
        for u in hits:
            out.append(tail[last:u.start()])
            out.append("iex")
            last = u.end()
        out.append(tail[last:])
        st.text = text[:m.start()] + "".join(out)
        st.tech("Alias to Invoke-Expression")
        return 1
    return 0


def _ps_p_case(st: _PsState) -> int:
    """Normalise random-case cmdlets, types, methods, keywords and operators."""
    toks = _PsToks(st.text)
    text = st.text
    parts: list[str] = []
    changed = 0

    def word(m: re.Match) -> str:
        low = m.group(0).lower()
        return _PS_CANON_CMD.get(low) or _PS_CANON_KW.get(low) or m.group(0)

    def typ(m: re.Match) -> str:
        segs = m.group(1).split(".")
        return "[" + ".".join(_PS_CANON_SEG.get(x.lower(), x) for x in segs) + m.group(2) + "]"

    def meth(m: re.Match) -> str:
        w = m.group(2)
        return m.group(1) + (_PS_CANON_METH.get(w.lower()) or _PS_CANON_PROP.get(w.lower()) or w)

    for kind, s, e in toks.toks:
        seg = text[s:e]
        if kind != "code":
            parts.append(seg)
            continue
        new = re.sub(r"(?<![\w$\-.:\\/])[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z][A-Za-z0-9]*)?(?![\w\-:\\/])", word, seg)
        new = re.sub(r"\[([A-Za-z]\w*(?:\.[A-Za-z]\w*)*)((?:\[\])?)\]", typ, new)
        new = re.sub(r"(::|(?<=[\w)\]'\"])\.)([A-Za-z]\w*)", meth, new)
        new = re.sub(r"(?i)(?<![\w])-(join|replace|creplace|ireplace|split|f|bxor|band|bor|bnot|eq|ne|lt|"
                     r"gt|le|ge|like|notlike|match|notmatch|and|or|not|as|is|shl|shr|contains|notcontains"
                     r"|in)\b", lambda m: "-" + m.group(1).lower(), new)
        if new != seg:
            changed += 1
        parts.append(new)
    if changed:
        st.text = "".join(parts)
        st.tech("Random case normalisation")
    return changed


# --- AST-style constant folding + variable tracing ---------------------------------
#
# Clean-room re-implementation of the ideas in H. Chai, L. Ying, H. Duan, D. Zha,
# "Invoke-Deobfuscation: AST-Based and Semantics-Preserving Deobfuscation for
# PowerShell Scripts", IEEE/IFIP DSN 2022 (sections III-B and Alg. 1).  No code
# from that project (or from PowerDecode / PowerPeeler) is used.  Differences:
#   * the paper calls ScriptBlock.Invoke() on recoverable pieces; we evaluate them
#     with our own pure evaluator (no interpreter, no .NET, nothing executed);
#   * the parser is a small precedence-climbing expression parser over our own
#     tokenizer, not the PowerShell AST.
# Recoverable node classes (DSN'22 III-B): binary, unary, convert (cast), invoke
# member, subexpression and pipelines of constants (plus index / member access,
# which the slicing obfuscations need).  Nodes are recovered bottom-up and put
# back in place *typed*: strings re-quoted ('' doubled), numbers bare, [char] and
# arrays keep their type, anything else (objects) leaves the node untouched.

class _PsfFail(Exception):
    """A sub-expression is not a known constant."""


class _PsChar(str):
    """A ``[char]`` value (kept apart from strings so casts stay typed)."""


class _PsBytes(list):
    """A ``[byte[]]`` value."""


class _PsObj:
    """A constant that cannot be written back as a literal (type, encoding)."""

    __slots__ = ("kind", "v")

    def __init__(self, kind: str, v: Any) -> None:
        self.kind, self.v = kind, v


_PSF_NC = object()                      # "not a constant"
_PSF_MAX_STR = 4 * 1024 * 1024
_PSF_MAX_LIST = 200_000

_PSF_TOK_RX = re.compile(
    r"(?P<ws>[ \t\f\v\u00a0]+|`\r?\n)"
    r"|(?P<nl>\r?\n|;)"
    r"|(?P<sub>\$\()"
    r"|(?P<var>\$(?:\{[^}\r\n]{1,128}\}|(?:env|script|global|local|private|variable):[\w.]+|\w+|[$?^]))"
    r"|(?P<flt>\d+\.\d+(?:e[-+]?\d+)?|\d+(?:kb|mb|gb|tb|pb|l|d)\b)"
    r"|(?P<num>0[xX][0-9a-fA-F]+|\d+)"
    r"|(?P<dop>-[A-Za-z]+)(?![\w\-])"
    r"|(?P<op>\.\.|::|\+=|-=|\*=|/=|%=|\+\+|--|@\(|@\{|[-+*/%=,.|&!(){}\]<>])"
    r"|(?P<word>[A-Za-z_][\w]*(?:-[A-Za-z_\d][\w]*)*)"
    r"|(?P<other>`.|[\s\S])", re.I)
_PSF_TYPE_RX = re.compile(r"\[\s*(?P<t>[A-Za-z_][\w.]*(?:\s*\[[\w.,\s\[\]]*\])?(?:\[\])?)\s*\]")


def _psf_tokenize(text: str) -> list[tuple[str, int, int, Any, bool]]:
    """Tokens ``(kind, start, end, value, ws_before)``; comments are dropped."""
    toks: list[tuple[str, int, int, Any, bool]] = []
    ws = False
    for kind, s, e in _ps_scan(text):
        if kind == "comment":
            ws = True
            continue
        if kind != "code":
            raw = text[s:e]
            v = _ps_strval(raw) if kind != "hdq" else None
            toks.append(("str" if v is not None else "xstr", s, e, v if v is not None else raw, ws))
            ws = False
            continue
        i = s
        while i < e:
            if text[i] == "[":
                prev = toks[-1] if toks else None
                index = (prev is not None and not ws and prev[2] == i and (
                    prev[0] in ("str", "xstr", "var") or (prev[0] == "op" and prev[3] in (")", "]"))
                    or (prev[0] == "word" and len(toks) > 1 and toks[-2][0] == "op"
                        and toks[-2][3] in (".", "::"))))
                m = None if index else _PSF_TYPE_RX.match(text, i, e)
                if m:
                    toks.append(("type", i, m.end(), re.sub(r"\s+", "", m.group("t")).lower(), ws))
                    i, ws = m.end(), False
                    continue
                toks.append(("op", i, i + 1, "[", ws))
                i, ws = i + 1, False
                continue
            m = _PSF_TOK_RX.match(text, i, e)
            if m is None:            # pragma: no cover - the "other" branch always matches
                break
            k = m.lastgroup or "other"
            val: Any = m.group(0)
            if k == "ws":
                ws = True
                i = m.end()
                continue
            if k == "num":
                val = int(val, 16) if val.lower().startswith("0x") else int(val)
            elif k == "sub":
                k, val = "op", "$("
            elif k in ("dop", "word"):
                val = val.lower()
            toks.append((k, i, m.end(), val, ws))
            ws = False
            i = m.end()
    return toks


_PSF_OPEN = {"(": ")", "$(": ")", "@(": ")", "[": "]", "{": "}", "@{": "}"}


def _psf_brackets(toks: list) -> dict[int, int]:
    """Map each opening bracket token index to its closing token index."""
    match: dict[int, int] = {}
    stack: list[int] = []
    for i, t in enumerate(toks):
        if t[0] != "op":
            continue
        if t[3] in _PSF_OPEN:
            stack.append(i)
        elif t[3] in (")", "]", "}"):
            while stack and _PSF_OPEN[toks[stack[-1]][3]] != t[3]:
                stack.pop()
            if stack:
                match[stack.pop()] = i
    return match


class _PsfNode:
    __slots__ = ("s", "e", "v", "rec", "kids")

    def __init__(self, s: int, e: int, v: Any, rec: bool = False, kids: list | None = None) -> None:
        self.s, self.e, self.v, self.rec, self.kids = s, e, v, rec, kids or []


# --- typed value helpers (PowerShell conversion rules, simplified) ----------------

def _psf_str(v: Any) -> str:
    if isinstance(v, bool):
        return "True" if v else "False"
    if isinstance(v, str):
        return str(v)
    if isinstance(v, int):
        return str(v)
    if v is None:
        return ""
    if isinstance(v, list):
        return " ".join(_psf_str(x) for x in v)         # $OFS default is a space
    raise _PsfFail("str")


def _psf_int(v: Any) -> int:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, _PsChar):
        return ord(v)
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        t = v.strip()
        if re.fullmatch(r"-?\d{1,19}", t):
            return int(t)
        if re.fullmatch(r"(?i)0x[0-9a-f]{1,16}", t):
            return int(t, 16)
    raise _PsfFail("int")


def _psf_list(v: Any) -> list:
    if isinstance(v, list):
        return list(v)
    if isinstance(v, _PsObj):
        raise _PsfFail("obj")
    return [v]


def _psf_chk(v: Any) -> Any:
    if isinstance(v, str) and len(v) > _PSF_MAX_STR:
        raise _PsfFail("big")
    if isinstance(v, list) and len(v) > _PSF_MAX_LIST:
        raise _PsfFail("big")
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) > 1 << 64:
        raise _PsfFail("big")
    return v


_PSF_INT_TYPES = {"int", "int32", "int64", "long", "int16", "short", "byte", "uint16", "uint32",
                  "uint64", "sbyte", "uint", "ulong", "ushort"}


def _psf_cast(typ: str, v: Any) -> Any:
    """``[type]value`` for the handful of types obfuscators use."""
    t = typ[7:] if typ.startswith("system.") else typ
    if t == "char":
        if isinstance(v, str) and len(v) == 1:
            return _PsChar(v)
        n = _psf_int(v)
        if 0 <= n <= 0xFFFF:
            return _PsChar(chr(n))
        raise _PsfFail("char")
    if t == "string":
        return _psf_str(v)
    if t in _PSF_INT_TYPES:
        if isinstance(v, list):
            raise _PsfFail("int")
        n = _psf_int(v)
        if t == "byte" and not 0 <= n <= 255:
            raise _PsfFail("byte")
        return n
    if t == "char[]":
        if isinstance(v, str):
            return [_PsChar(c) for c in v]
        return [_psf_cast("char", x) for x in _psf_list(v)]
    if t == "byte[]":
        out = _PsBytes(_psf_cast("byte", x) for x in _psf_list(v))
        return out
    if t in ("int[]", "int32[]", "long[]", "int64[]"):
        return [_psf_int(x) for x in _psf_list(v)]
    if t == "string[]":
        return [_psf_str(x) for x in _psf_list(v)]
    if t in ("array", "object[]"):
        return _psf_list(v)
    if t == "object":
        return v
    raise _PsfFail("type")


def _psf_rx(pat: str, ci: bool) -> re.Pattern:
    if len(pat) > 2000:
        raise _PsfFail("regex")
    try:
        return re.compile(pat, re.I if ci else 0)
    except re.error as exc:
        raise _PsfFail("regex") from exc


def _psf_binop(op: str, a: Any, b: Any) -> Any:
    """Evaluate a binary operator on constants (raise _PsfFail when not foldable)."""
    if isinstance(a, _PsObj) or isinstance(b, _PsObj):
        raise _PsfFail("obj")
    if op == "+":
        if isinstance(a, list):
            return list(a) + _psf_list(b)
        if isinstance(a, _PsChar) and isinstance(b, int) and not isinstance(b, bool):
            return ord(a) + b
        if isinstance(a, str):
            # Lenient: real PowerShell adds two [char]s numerically; obfuscated
            # scripts that rely on that are rare, readable output matters more.
            return a + _psf_str(b)
        if a is None:
            return b
        return _psf_int(a) + _psf_int(b)
    if op == "*":
        if isinstance(a, str) and not isinstance(a, _PsChar):
            n = _psf_int(b)
            if n < 0 or len(a) * n > _PSF_MAX_STR:
                raise _PsfFail("big")
            return a * n
        if isinstance(a, list):
            n = _psf_int(b)
            if n < 0 or len(a) * n > _PSF_MAX_LIST:
                raise _PsfFail("big")
            return a * n
        return _psf_int(a) * _psf_int(b)
    if op in ("-", "/", "%", "-band", "-bor", "-bxor", "-shl", "-shr"):
        x, y = _psf_int(a), _psf_int(b)
        if op == "-":
            return x - y
        if op == "/":
            if y == 0 or x % y:
                raise _PsfFail("div")           # PowerShell would produce a double
            return x // y
        if op == "%":
            if y == 0:
                raise _PsfFail("mod")
            return int(math.fmod(x, y))
        if op in ("-shl", "-shr") and not 0 <= y < 64:
            raise _PsfFail("shift")
        return {"-band": x & y, "-bor": x | y, "-bxor": x ^ y, "-shl": x << y, "-shr": x >> y}[op]
    if op == "-f":
        if not isinstance(a, str):
            raise _PsfFail("fmt")
        args = [x if isinstance(x, int) and not isinstance(x, bool) else _psf_str(x)
                for x in _psf_list(b)]
        r = _ps_net_format(str(a), args)
        if r is None:
            raise _PsfFail("fmt")
        return r
    if op == "-join":
        return _psf_str(b).join(_psf_str(x) for x in _psf_list(a))
    if op in ("-replace", "-ireplace", "-creplace"):
        rhs = _psf_list(b)
        if not 1 <= len(rhs) <= 2:
            raise _PsfFail("replace")
        rx = _psf_rx(_psf_str(rhs[0]), op != "-creplace")
        repl = _ps_net_repl(_psf_str(rhs[1])) if len(rhs) == 2 else ""

        def one(s: Any) -> str:
            s = _psf_str(s)
            if len(s) > 1 << 20:
                raise _PsfFail("big")
            try:
                return rx.sub(repl, s)
            except (re.error, IndexError) as exc:
                raise _PsfFail("replace") from exc
        return [one(x) for x in a] if isinstance(a, list) else one(a)
    if op in ("-split", "-isplit", "-csplit"):
        rhs = _psf_list(b)
        if len(rhs) != 1:
            raise _PsfFail("split")
        rx = _psf_rx(_psf_str(rhs[0]), op != "-csplit")
        out: list = []
        for s in _psf_list(a):
            out.extend(rx.split(_psf_str(s)))
        return out
    raise _PsfFail("op")


_PSF_ENCODINGS = {"unicode": "utf-16-le", "bigendianunicode": "utf-16-be", "utf8": "utf-8",
                  "ascii": "ascii", "utf7": "utf-7", "utf32": "utf-32-le", "default": "cp1252",
                  "latin1": "latin-1"}


def _psf_bytes(v: Any) -> bytes:
    vals = _psf_list(v)
    if not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 255 for x in vals):
        raise _PsfFail("bytes")
    return bytes(vals)


def _psf_static(typ: str, name: str, args: list | None) -> Any:
    """``[type]::Member`` / ``[type]::Method(args)`` for constant arguments."""
    t = typ[7:] if typ.startswith("system.") else typ
    if t in ("text.encoding",) and args is None and name in _PSF_ENCODINGS:
        return _PsObj("enc", _PSF_ENCODINGS[name])
    if args is None:
        raise _PsfFail("static")
    if t == "string":
        if name == "join" and len(args) >= 2:
            items = args[1] if len(args) == 2 else args[1:]
            return _psf_str(args[0]).join(_psf_str(x) for x in _psf_list(items))
        if name == "concat":
            items = args[0] if len(args) == 1 and isinstance(args[0], list) else args
            return "".join(_psf_str(x) for x in items)
        if name == "new" and len(args) == 1:
            return "".join(_psf_str(x) for x in _psf_list(args[0]))
    if t == "convert":
        if name == "frombase64string" and len(args) == 1 and isinstance(args[0], str):
            s = re.sub(r"\s+", "", args[0])
            try:
                return _PsBytes(base64.b64decode(s + "=" * (-len(s) % 4), validate=True))
            except (binascii.Error, ValueError) as exc:
                raise _PsfFail("b64") from exc
        if name in ("toint32", "toint16", "toint64", "tobyte") and len(args) == 2:
            base = _psf_int(args[1])
            if base not in (2, 8, 10, 16):
                raise _PsfFail("base")
            try:
                return int(_psf_str(args[0]).strip(), base)
            except ValueError as exc:
                raise _PsfFail("int") from exc
        if name in ("toint32", "toint16", "toint64", "tobyte") and len(args) == 1:
            return _psf_int(args[0])
        if name == "tochar" and len(args) == 1:
            return _psf_cast("char", args[0])
        if name == "tostring" and len(args) == 1:
            return _psf_str(args[0])
    if t == "char" and name == "convertfromutf32" and len(args) == 1:
        n = _psf_int(args[0])
        if 0 <= n <= 0x10FFFF:
            return chr(n)
    raise _PsfFail("static")


def _psf_method(obj: Any, name: str, args: list | None) -> Any:
    """Instance members on constant strings, chars, arrays and encodings."""
    if isinstance(obj, _PsObj):
        if obj.kind == "enc" and args is not None and len(args) == 1:
            if name == "getstring":
                data = _psf_bytes(args[0])
                if len(data) >= 64 and printable_ratio(data) < 0.6:
                    raise _PsfFail("binary")    # keep binary data as data (DSN'22: 65% of L3)
                return data.decode(obj.v, "replace").lstrip("\ufeff")
            if name == "getbytes":
                return _PsBytes(_psf_str(args[0]).encode(obj.v, "replace"))
        raise _PsfFail("obj")
    if args is None:
        if name in ("length", "count"):
            if isinstance(obj, (str, list)):
                return len(obj)
            return 1 if obj is not None else 0
        raise _PsfFail("prop")
    if name == "tostring" and not args and not isinstance(obj, list):
        return _psf_str(obj)
    if isinstance(obj, list):
        raise _PsfFail("method")
    if not isinstance(obj, str):
        raise _PsfFail("method")
    s = str(obj)
    ints = all(isinstance(a, int) and not isinstance(a, bool) for a in args)
    if name == "replace" and len(args) == 2:
        old, new = _psf_str(args[0]), _psf_str(args[1])
        if not old:
            raise _PsfFail("replace")
        return s.replace(old, new)
    if name == "split" and args:
        seps = "".join(_psf_str(a) for a in args if isinstance(a, (str, list)))
        if not seps:
            raise _PsfFail("split")
        return re.split("[" + re.escape(seps) + "]", s)
    if name == "substring" and args and ints and 0 <= args[0] <= len(s):
        if len(args) > 1 and not 0 <= args[1] <= len(s) - args[0]:
            raise _PsfFail("range")
        return s[args[0]:args[0] + args[1]] if len(args) > 1 else s[args[0]:]
    if name == "tochararray" and not args:
        return [_PsChar(c) for c in s]
    if name in ("tolower", "tolowerinvariant") and not args:
        return s.lower()
    if name in ("toupper", "toupperinvariant") and not args:
        return s.upper()
    if name in ("trim", "trimstart", "trimend"):
        chars = "".join(_psf_str(a) for a in args) or None
        return {"trim": s.strip, "trimstart": s.lstrip, "trimend": s.rstrip}[name](chars)
    if name == "insert" and len(args) == 2 and isinstance(args[0], int) and 0 <= args[0] <= len(s):
        return s[:args[0]] + _psf_str(args[1]) + s[args[0]:]
    if name == "remove" and args and ints and 0 <= args[0] <= len(s):
        cnt = args[1] if len(args) > 1 else len(s) - args[0]
        return s[:args[0]] + s[args[0] + cnt:]
    if name in ("padleft", "padright") and args and isinstance(args[0], int) and 0 <= args[0] < 100000:
        ch = _psf_str(args[1])[:1] if len(args) > 1 else " "
        return s.rjust(args[0], ch) if name == "padleft" else s.ljust(args[0], ch)
    if name == "chars" and len(args) == 1 and ints and 0 <= args[0] < len(s):
        return _PsChar(s[args[0]])
    if name == "indexof" and len(args) == 1:
        return s.find(_psf_str(args[0]))
    raise _PsfFail("method")


def _psf_index(obj: Any, idx: Any) -> Any:
    if isinstance(obj, str):
        seq: list = [_PsChar(c) for c in obj]
    elif isinstance(obj, list):
        seq = obj
    else:
        raise _PsfFail("index")
    n = len(seq)
    if isinstance(idx, list):
        out = []
        for x in idx:
            i = _psf_int(x)
            if -n <= i < n:
                out.append(seq[i])
        return out
    i = _psf_int(idx)
    if not -n <= i < n:
        raise _PsfFail("range")
    return seq[i]


# --- literal emission (typed re-insertion) -------------------------------------------

def _psf_emit(v: Any, st: "_PsState | None" = None, hint: str = "") -> str | None:
    """PowerShell source for a constant, or None when it must stay as it is."""
    if isinstance(v, bool) or v is None or isinstance(v, _PsObj):
        return None
    if isinstance(v, _PsChar):
        c = str(v)
        if c.isprintable() and c not in "\u2018\u2019\u201a\u201b":
            return "[char]" + _ps_q(c)
        return f"[char]0x{ord(c):x}"
    if isinstance(v, str):
        return _ps_q(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, _PsBytes):
        data = bytes(v)
        if data[:2] == b"MZ":
            if st is not None:
                st.extra(data, "Base64 decode (embedded PE)", kind="pe", is_payload=True)
            return None
        if data[:2] == b"\x1f\x8b" or len(data) > 65536:
            return None                         # left for the GZip pass / too big
        if len(data) >= 64 and printable_ratio(data) < 0.6:
            if st is not None and _ps_inflate(data, False) is None:
                kind = "shellcode" if _PS_SHELLCODE_HINT.search(hint) else None
                st.extra(data, "Base64 decode (binary payload)", kind=kind, is_payload=True)
            return None
        return "[byte[]](" + ",".join(str(b) for b in data) + ")"
    if isinstance(v, list):
        if len(v) > 50_000:
            return None
        parts = [_psf_emit(x) for x in v]
        if any(p is None for p in parts):
            return None
        if v and all(isinstance(x, _PsChar) for x in v):
            return "[char[]](" + ",".join(_ps_q(str(x)) for x in v) + ")" if len(v) > 1 \
                else "[char[]]@(" + _ps_q(str(v[0])) + ")"
        if len(v) == 1:
            return "@(" + parts[0] + ")"
        return "(" + ",".join(parts) + ")" if v else "@()"  # type: ignore[arg-type]
    return None


# --- parser / evaluator -----------------------------------------------------------------

_PSF_LOGIC = {"-and", "-or", "-xor"}
_PSF_CMP_EVAL = {"-replace", "-ireplace", "-creplace", "-split", "-isplit", "-csplit", "-join"}
_PSF_CMP_OPAQUE = {f"-{p}{o}" for p in ("", "i", "c") for o in (
    "eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "contains",
    "notcontains", "in", "notin")} | {"-is", "-isnot", "-as"}
_PSF_BIT = {"-band", "-bor", "-bxor", "-shl", "-shr"}
_PSF_IEX_WORDS = {"iex", "invoke-expression"}


class _PsfParser:
    """Precedence-climbing parser that evaluates constant sub-trees while parsing."""

    def __init__(self, toks: list, match: dict[int, int], lookup: Callable[[str], Any],
                 lo: int, hi: int, budget: list[int], bound: dict | None = None) -> None:
        self.t, self.m, self.lookup = toks, match, lookup
        self.i, self.hi = lo, hi
        self.budget = budget
        self.bound = bound or {}
        self.gdepth = 0
        self.nocomma = False

    # -- token access
    def tick(self) -> None:
        self.budget[0] -= 1
        if self.budget[0] < 0:
            raise _PsfFail("budget")

    def peek_i(self, nl: bool = False) -> int | None:
        j = self.i
        while j < self.hi:
            t = self.t[j]
            if t[0] == "nl" and t[3] != ";" and (nl or self.gdepth > 0):
                j += 1
                continue
            return j
        return None

    def peek(self, nl: bool = False) -> tuple | None:
        j = self.peek_i(nl)
        return None if j is None else self.t[j]

    def take(self, nl: bool = False) -> tuple:
        self.tick()
        while self.i < self.hi:
            t = self.t[self.i]
            self.i += 1
            if t[0] == "nl" and t[3] != ";" and (nl or self.gdepth > 0):
                continue
            return t
        raise _PsfFail("eof")

    def skip_nl(self) -> None:
        while self.i < self.hi and self.t[self.i][0] == "nl" and self.t[self.i][3] != ";":
            self.i += 1

    def is_op(self, t: tuple | None, *vals: str) -> bool:
        return t is not None and t[0] == "op" and t[3] in vals

    # -- evaluation helper
    def ev(self, fn: Callable[[], Any], *kids: _PsfNode) -> Any:
        if any(k.v is _PSF_NC for k in kids):
            return _PSF_NC
        try:
            return _psf_chk(fn())
        except (_PsfFail, ValueError, TypeError, OverflowError, IndexError, UnicodeError,
                RecursionError, MemoryError, KeyError):
            return _PSF_NC

    # -- grammar
    def pipeline(self) -> _PsfNode | None:
        n = self.expr()
        while n is not None:
            mark = self.i
            t = self.peek()
            if not self.is_op(t, "|"):
                break
            self.take()
            self.skip_nl()
            w = self.peek(True)
            if w is None or not ((w[0] == "word" and w[3] in ("foreach-object", "foreach"))
                                 or self.is_op(w, "%")):
                self.i = mark
                break
            self.take(True)
            open_i = self.peek_i(True)
            if open_i is None or not self.is_op(self.t[open_i], "{"):
                self.i = mark
                break
            close_i = self.m.get(open_i)
            if close_i is None or close_i > self.hi:
                self.i = mark
                break
            self.i = close_i + 1
            n = _PsfNode(n.s, self.t[close_i][2], self.ev(lambda n=n, o=open_i, c=close_i:
                                                           self.foreach(n.v, o + 1, c), n),
                         True, [n])
        return n

    def foreach(self, items: Any, lo: int, hi: int) -> Any:
        if hi - lo > 400:
            raise _PsfFail("body")
        seq = items if isinstance(items, list) else [items]
        if len(seq) > 20000:
            raise _PsfFail("items")
        out: list = []
        for it in seq:
            sub = _PsfParser(self.t, self.m, self.lookup, lo, hi, self.budget,
                             {**self.bound, "_": it, "psitem": it})
            sub.gdepth = 1
            node = sub.pipeline()
            sub.skip_nl()
            if node is None or sub.i < hi or node.v is _PSF_NC:
                raise _PsfFail("body")
            if node.v is not None:
                out.append(node.v)
        if len(out) == 1:
            return out[0]
        return out if out else None

    def expr(self) -> _PsfNode | None:
        return self.binary(0)

    _LEVELS = 6

    def level_ops(self, lvl: int, t: tuple | None) -> str | None:
        if t is None:
            return None
        if t[0] == "dop":
            v = t[3]
            if lvl == 0 and v in _PSF_LOGIC:
                return v
            if lvl == 1 and (v in _PSF_CMP_EVAL or v in _PSF_CMP_OPAQUE):
                return v
            if lvl == 2 and v in _PSF_BIT:
                return v
            if lvl == 5 and v == "-f":
                return v
            return None
        if t[0] == "op":
            if lvl == 3 and t[3] in ("+", "-"):
                return t[3]
            if lvl == 4 and t[3] in ("*", "/", "%"):
                return t[3]
        return None

    def binary(self, lvl: int) -> _PsfNode | None:
        if lvl >= self._LEVELS:
            return self.range_()
        left = self.binary(lvl + 1)
        while left is not None:
            mark = self.i
            op = self.level_ops(lvl, self.peek())
            if op is None:
                break
            self.take()
            self.skip_nl()
            right = self.binary(lvl + 1)
            if right is None:
                self.i = mark
                break
            if op in _PSF_LOGIC or op in _PSF_CMP_OPAQUE:
                left = _PsfNode(left.s, right.e, _PSF_NC, False, [left, right])
            else:
                left = _PsfNode(left.s, right.e, self.ev(lambda a=left, b=right, o=op:
                                                         _psf_binop(o, a.v, b.v), left, right),
                                True, [left, right])
        return left

    def range_(self) -> _PsfNode | None:
        left = self.comma()
        if left is None or not self.is_op(self.peek(), ".."):
            return left
        mark = self.i
        self.take()
        right = self.comma()
        if right is None:
            self.i = mark
            return left

        def rng(a: Any = left.v, b: Any = right.v) -> list:
            x, y = _psf_int(a), _psf_int(b)
            if abs(y - x) > 100_000:
                raise _PsfFail("range")
            step = 1 if y >= x else -1
            return list(range(x, y + step, step))
        # a range on its own is not re-inserted (it would only grow the text)
        return _PsfNode(left.s, right.e, self.ev(rng, left, right), False, [left, right])

    def comma(self) -> _PsfNode | None:
        first = self.prefix()
        if first is None or self.nocomma or not self.is_op(self.peek(), ","):
            return first
        items = [first]
        while self.is_op(self.peek(), ","):
            mark = self.i
            self.take()
            self.skip_nl()
            nxt = self.prefix()
            if nxt is None:
                self.i = mark
                break
            items.append(nxt)
        v = _PSF_NC if any(k.v is _PSF_NC for k in items) else [k.v for k in items]
        return _PsfNode(first.s, items[-1].e, v, False, items)

    def prefix(self) -> _PsfNode | None:
        t = self.peek(True)
        if t is None:
            return None
        if t[0] == "dop" and t[3] in ("-join", "-split", "-bnot", "-not"):
            self.take(True)
            operand = self.prefix()
            if operand is None:
                return None
            op = t[3]
            if op == "-not":
                return _PsfNode(t[1], operand.e, _PSF_NC, False, [operand])

            def un(v: Any = operand.v, o: str = op) -> Any:
                if o == "-join":
                    return "".join(_psf_str(x) for x in _psf_list(v))
                if o == "-split":
                    return [p for p in re.split(r"\s+", _psf_str(v).strip()) if p] if \
                        not isinstance(v, list) else [p for x in v for p in _psf_str(x).split()]
                return ~_psf_int(v)
            return _PsfNode(t[1], operand.e, self.ev(un, operand), True, [operand])
        if t[0] == "op" and t[3] in ("-", "+"):
            self.take(True)
            nt = self.peek()
            if t[3] == "-" and nt is not None and nt[0] == "num" and not nt[4]:
                self.take()
                leaf = _PsfNode(t[1], nt[2], -nt[3])
                return self.postfix(leaf)
            operand = self.prefix()
            if operand is None:
                return None
            sign = -1 if t[3] == "-" else 1
            return _PsfNode(t[1], operand.e, self.ev(lambda v=operand.v: sign * _psf_int(v), operand),
                            True, [operand])
        if t[0] == "op" and t[3] == "!":
            self.take(True)
            operand = self.prefix()
            return None if operand is None else _PsfNode(t[1], operand.e, _PSF_NC, False, [operand])
        if t[0] == "op" and t[3] == ",":
            self.take(True)
            operand = self.prefix()
            if operand is None:
                return None
            return _PsfNode(t[1], operand.e, self.ev(lambda v=operand.v: [v], operand), True, [operand])
        if t[0] == "type":
            j = self.i
            while self.t[j] is not t:
                j += 1
            nxt = self.t[j + 1] if j + 1 < self.hi else None
            if not self.is_op(nxt, "::"):
                self.take(True)
                operand = self.prefix()
                if operand is None:
                    return _PsfNode(t[1], t[2], _PsObj("type", t[3]))
                return _PsfNode(t[1], operand.e, self.ev(lambda v=operand.v, ty=t[3]: _psf_cast(ty, v),
                                                          operand), True, [operand])
        return self.postfix(self.primary())

    def args(self, close_i: int) -> list[_PsfNode] | None:
        """Method arguments between the current '(' and ``close_i`` (consumed)."""
        saved = (self.nocomma, self.gdepth, self.hi)
        self.nocomma, self.gdepth, self.hi = True, self.gdepth + 1, close_i
        out: list[_PsfNode] = []
        try:
            self.skip_nl()
            while self.i < close_i:
                n = self.pipeline()
                if n is None:
                    return None
                out.append(n)
                self.skip_nl()
                if self.i < close_i:
                    if not self.is_op(self.t[self.i], ","):
                        return None
                    self.i += 1
                    self.skip_nl()
            return out
        finally:
            self.nocomma, self.gdepth, self.hi = saved
            self.i = close_i + 1

    def postfix(self, n: _PsfNode | None) -> _PsfNode | None:
        while n is not None and self.i < self.hi:
            t = self.t[self.i]
            if t[0] == "op" and t[3] in (".", "::") and not t[4] and self.i + 1 < self.hi:
                w = self.t[self.i + 1]
                if w[0] != "word" or w[4]:
                    break
                self.i += 2
                self.tick()
                name = w[3]
                argn: list[_PsfNode] | None = None
                end = w[2]
                if self.i < self.hi and self.is_op(self.t[self.i], "(") and not self.t[self.i][4]:
                    close_i = self.m.get(self.i)
                    if close_i is None or close_i >= self.hi:
                        return _PsfNode(n.s, w[2], _PSF_NC, False, [n])
                    self.i += 1
                    argn = self.args(close_i)
                    end = self.t[close_i][2]
                    if argn is None:
                        return _PsfNode(n.s, end, _PSF_NC, False, [n])
                kids = [n] + (argn or [])
                static = t[3] == "::"
                if static and not (isinstance(n.v, _PsObj) and n.v.kind == "type"):
                    n = _PsfNode(n.s, end, _PSF_NC, False, kids)
                    continue

                def call(o: Any = n.v, nm: str = name, a: list | None = argn, s: bool = static) -> Any:
                    av = None if a is None else [k.v for k in a]
                    return _psf_static(o.v, nm, av) if s else _psf_method(o, nm, av)
                n = _PsfNode(n.s, end, self.ev(call, *kids), True, kids)
                continue
            if t[0] == "op" and t[3] == "[" and not t[4]:
                close_i = self.m.get(self.i)
                if close_i is None or close_i >= self.hi:
                    break
                saved = (self.nocomma, self.gdepth, self.hi)
                self.nocomma, self.gdepth, self.hi = False, self.gdepth + 1, close_i
                self.i += 1
                try:
                    idx = self.expr()
                    self.skip_nl()
                    ok = idx is not None and self.i == close_i
                finally:
                    self.nocomma, self.gdepth, self.hi = saved
                    self.i = close_i + 1
                end = self.t[close_i][2]
                if not ok or idx is None:
                    n = _PsfNode(n.s, end, _PSF_NC, False, [n])
                    continue
                n = _PsfNode(n.s, end, self.ev(lambda o=n.v, x=idx.v: _psf_index(o, x), n, idx),
                             True, [n, idx])
                continue
            break
        return n

    def group(self, t: tuple, kind: str) -> _PsfNode:
        open_i = self.i
        close_i = self.m.get(open_i)
        if close_i is None or close_i >= self.hi:
            raise _PsfFail("unbalanced")
        self.i += 1
        saved = (self.nocomma, self.gdepth, self.hi)
        self.nocomma, self.gdepth, self.hi = False, self.gdepth + 1, close_i
        try:
            inner = self.pipeline()
            self.skip_nl()
            if inner is not None and self.is_op(self.peek(), ";") and kind != "(":
                inner = None
            ok = inner is not None and self.i == close_i
        except _PsfFail:
            if self.budget[0] < 0:
                raise
            ok, inner = False, None
        finally:
            self.nocomma, self.gdepth, self.hi = saved
            self.i = close_i + 1
        end = self.t[close_i][2]
        if not ok or inner is None:
            return _PsfNode(t[1], end, _PSF_NC)        # opaque: the walker visits its inside
        if kind == "(":
            return _PsfNode(t[1], end, inner.v, False, [inner])
        if kind == "$(":
            return _PsfNode(t[1], end, inner.v, True, [inner])
        v = _PSF_NC if inner.v is _PSF_NC else (list(inner.v) if isinstance(inner.v, list)
                                                 else ([] if inner.v is None else [inner.v]))
        return _PsfNode(t[1], end, v, True, [inner])

    def primary(self) -> _PsfNode | None:
        t = self.peek(True)
        if t is None:
            return None
        while self.t[self.i] is not t:
            self.i += 1
        k, v = t[0], t[3]
        if k == "str":
            self.take()
            return _PsfNode(t[1], t[2], v)
        if k == "num":
            self.take()
            return _PsfNode(t[1], t[2], v)
        if k == "xstr":
            self.take()
            val = self.ev(lambda: _psf_xstr(v, self.var))
            return _PsfNode(t[1], t[2], val, val is not _PSF_NC)
        if k == "var":
            self.take()
            return _PsfNode(t[1], t[2], self.ev(lambda: self.var(v)))
        if k == "type":
            self.take()
            return _PsfNode(t[1], t[2], _PsObj("type", v))
        if k == "op" and v in ("(", "$(", "@("):
            return self.group(t, v)
        if k == "op" and v in ("{", "@{"):
            close_i = self.m.get(self.i)
            if close_i is None or close_i >= self.hi:
                return None
            self.i = close_i + 1
            return _PsfNode(t[1], self.t[close_i][2], _PSF_NC)
        return None

    def var(self, raw: str) -> Any:
        name = raw[1:]
        if name.startswith("{") and name.endswith("}"):
            name = name[1:-1]
        name = re.sub(r"(?i)^(?:script|global|local|private|variable):", "", name).lower()
        if name in self.bound:
            return self.bound[name]
        if name == "true":
            return True
        if name == "false":
            return False
        if name == "null":
            return None
        return self.lookup(name)


def _psf_xstr(raw: str, var: Callable[[str], Any]) -> str:
    """Expand a double-quoted string whose ``$name`` references are all known."""
    if raw.startswith("@"):
        raise _PsfFail("here")
    inner = raw[1:-1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        c = inner[i]
        if c == "`" and i + 1 < len(inner):
            out.append(_PS_ESC.get(inner[i + 1], inner[i + 1]))
            i += 2
            continue
        if c == '"' and inner[i + 1:i + 2] == '"':
            out.append('"')
            i += 2
            continue
        if c == "$":
            m = re.compile(r"\$(\{[^}]{1,128}\}|(?:env:|script:|global:)?\w+)").match(inner, i)
            if m is None:
                if inner[i + 1:i + 2] == "(":
                    raise _PsfFail("subexpr")
                out.append(c)
                i += 1
                continue
            val = var("$" + m.group(1))
            if isinstance(val, _PsObj):
                raise _PsfFail("obj")
            out.append(_psf_str(val))
            i = m.end()
            continue
        out.append(c)
        i += 1
    return "".join(out)


# --- the pass: region walker with a conservative symbol table (DSN'22 Alg. 1) --------

#: Read-only values for automatic / environment variables (used only when the
#: script never assigns them, and only inside a larger recoverable node).
_PSF_AUTO: dict[str, Any] = {k: (int(v) if v.isdigit() else v) for k, v in _PS_AUTOVARS.items()}
_PSF_AUTO.update({
    "env:username": "user", "env:computername": "DESKTOP-NPA", "env:userprofile": r"C:\Users\user",
    "env:appdata": r"C:\Users\user\AppData\Roaming", "env:localappdata": r"C:\Users\user\AppData\Local",
    "env:temp": r"C:\Users\user\AppData\Local\Temp", "env:tmp": r"C:\Users\user\AppData\Local\Temp",
    "env:homedrive": "C:", "env:processor_architecture": "AMD64", "env:psmodulepath":
    r"C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules",
    "env:programfiles(x86)": r"C:\Program Files (x86)", "env:commonprogramfiles":
    r"C:\Program Files\Common Files", "pid": None, "host": None, "psversiontable": None,
})
_PSF_AUTO = {k: v for k, v in _PSF_AUTO.items() if v is not None}

_PSF_MUTATORS = re.compile(r"(?i)^(?:add|addrange|insert|remove|removeat|clear|reverse|set|push|pop|"
                           r"enqueue|dequeue|sort|copyto|setvalue)$")
_PSF_VARCMDS = {"set-variable", "sv", "set", "new-variable", "nv", "remove-variable", "rv",
                "clear-variable", "clv"}


def _psf_vname(raw: str) -> str:
    name = raw[1:]
    if name.startswith("{") and name.endswith("}"):
        name = name[1:-1]
    return re.sub(r"(?i)^(?:script|global|local|private|variable):", "", name).lower()


def _psf_var_info(toks: list, match: dict[int, int]) -> tuple[dict[str, int], set[str]]:
    """Assignment counts per variable and the set of variables that cannot be traced.

    A variable is dropped (tainted) when it is assigned anywhere but the top level
    (inside a loop, conditional, script block, function or any bracket), mutated
    in place (``++``, ``[ref]``, ``.Add()``, ``[Array]::Reverse($v)``, index or
    member assignment, ``foreach ($v in ...)``) or set through the variable
    cmdlets / ``-OutVariable``.  After DSN'22 Alg. 1, which drops variables used
    in loops or conditionals.
    """
    counts: dict[str, int] = {}
    taint: set[str] = set()
    stack: list[int] = []
    close_of = {c: o for o, c in match.items()}
    assign_ops = {"=", "+=", "-=", "*=", "/=", "%="}
    for i, t in enumerate(toks):
        if t[0] == "op" and t[3] in _PSF_OPEN:
            stack.append(i)
            continue
        if t[0] == "op" and t[3] in (")", "]", "}") and i in close_of:
            while stack and stack[-1] != close_of[i]:
                stack.pop()
            if stack:
                stack.pop()
            continue
        if t[0] == "dop" and t[3] in ("-outvariable", "-ov", "-errorvariable", "-ev",
                                       "-pipelinevariable", "-pv", "-warningvariable", "-wv",
                                       "-informationvariable", "-iv"):
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            if nxt is not None and nxt[0] in ("word", "str"):
                taint.add(str(nxt[3]).lstrip("+").lower())
            continue
        if t[0] == "word" and t[3] in _PSF_VARCMDS:
            for j in range(i + 1, min(len(toks), i + 6)):
                n = toks[j]
                if n[0] == "nl":
                    break
                if n[0] in ("word", "str") and n[3] != "-name":
                    taint.add(str(n[3]).lower())
                    break
            continue
        if t[0] != "var":
            continue
        name = _psf_vname(t[3])
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        prv = toks[i - 1] if i > 0 else None
        if nxt is not None and nxt[0] == "op" and nxt[3] in assign_ops:
            counts[name] = counts.get(name, 0) + 1
            if stack or (prv is not None and prv[0] == "type" and prv[3] not in (
                    "string", "int", "char[]", "byte[]", "char", "system.string", "int32")):
                taint.add(name)
            continue
        if nxt is not None and nxt[0] == "op" and nxt[3] in ("++", "--"):
            taint.add(name)
        if prv is not None and ((prv[0] == "op" and prv[3] in ("++", "--")) or
                                (prv[0] == "type" and prv[3] == "ref")):
            taint.add(name)
        if prv is not None and prv[0] == "op" and prv[3] == "(" and i >= 2 and \
                toks[i - 2][0] == "word" and toks[i - 2][3] in ("foreach", "for"):
            taint.add(name)
        if nxt is not None and nxt[0] == "op" and nxt[3] in (".", "[") and not nxt[4]:
            if nxt[3] == "." and i + 2 < len(toks) and toks[i + 2][0] == "word" and \
                    _PSF_MUTATORS.match(toks[i + 2][3]):
                taint.add(name)
            close = match.get(i + 1) if nxt[3] == "[" else i + 2
            if close is not None and close + 1 < len(toks) and toks[close + 1][0] == "op" and \
                    toks[close + 1][3] in assign_ops:
                taint.add(name)
        if stack and prv is not None and prv[0] == "op" and prv[3] in ("(", ","):
            # [Array]::Reverse($v) and friends mutate their argument
            o = stack[-1]
            if o >= 2 and toks[o - 1][0] == "word" and _PSF_MUTATORS.match(toks[o - 1][3]) and \
                    toks[o - 2][0] == "op" and toks[o - 2][3] in ("::", "."):
                taint.add(name)
    return counts, taint


def _ps_p_fold(st: _PsState) -> int:
    """Bottom-up constant folding of recoverable nodes with conservative variable tracing."""
    text = st.text
    if len(text) > 2_000_000 or not re.search(r"[+\-'\"\[$(]", text):
        return 0
    toks = _psf_tokenize(text)
    if len(toks) > 400_000:
        return 0
    match = _psf_brackets(toks)
    counts, taint = _psf_var_info(toks, match)
    table: dict[str, Any] = {}
    pending: list[tuple[int, str, Any]] = []
    used = {"auto": False, "var": False}
    folded_vars: set[str] = set()
    reps: dict[tuple[int, int], str] = {}
    budget = [max(200_000, 40 * len(toks))]
    stack: list[tuple[int, str]] = []          # (token index, kind) of open brackets
    close_of = {c: o for o, c in match.items()}
    block_depth = [0]

    def lookup(name: str) -> Any:
        if name in table and name not in taint:
            if block_depth[0] == 0 or counts.get(name, 0) == 1:
                used["var"] = True
                folded_vars.add(name)
                return table[name]
        if counts.get(name, 0) == 0 and name in _PSF_AUTO:
            used["auto"] = True
            return _PSF_AUTO[name]
        raise _PsfFail("var")

    def collect(node: _PsfNode) -> None:
        if node.rec and node.v is not _PSF_NC:
            lit = _psf_emit(node.v, st, text)
            if lit is not None:
                if lit != text[node.s:node.e]:
                    reps[(node.s, node.e)] = lit
                return
        for k in node.kids:
            collect(k)

    def paren_kind(i: int) -> str:
        t = toks[i]
        if t[3] != "(":
            return t[3]
        p = toks[i - 1] if i > 0 else None
        if p is not None and not t[4] and p[0] == "word" and i > 1 and toks[i - 2][0] == "op" \
                and toks[i - 2][3] in (".", "::"):
            return "margs"
        return "("

    starters = {"str", "xstr", "num", "var", "type"}
    for i, t in enumerate(toks):
        while pending and pending[0][0] <= i:
            _, name, val = pending.pop(0)
            if val is _PSF_NC:
                table.pop(name, None)
            else:
                table[name] = val
        if budget[0] < 0:
            break
        p = toks[i - 1] if i > 0 else None
        top = stack[-1][1] if stack else ""
        region = None
        if p is None or p[0] == "nl" or (p[0] == "op" and p[3] in ("{", "}")) or \
                (p[0] == "word" and p[3] in ("return", "throw")):
            region = "stmt"
        elif p[0] == "op" and p[3] in ("(", "$(", "@(", "["):
            region = "arg" if top == "margs" else "group"
        elif p[0] == "op" and p[3] == "," and top == "margs":
            region = "arg"
        elif p[0] == "op" and p[3] in ("=", "+=", "-=", "*=", "/=", "%="):
            region = "rhs"
        if region is None and t[0] == "op" and t[3] == "$(":
            region = "subx"            # $( ) in argument mode: the subexpression node only
        can_start = t[0] in starters or (t[0] == "op" and t[3] in ("(", "$(", "@(", "-", ",")) or \
            (t[0] == "dop" and t[3] in ("-join", "-split", "-bnot"))
        if region and can_start:
            parser = _PsfParser(toks, match, lookup, i, len(toks), budget)
            if region in ("group", "arg"):
                parser.gdepth = 1
                parser.nocomma = region == "arg"
                parser.hi = match.get(stack[-1][0], len(toks)) if stack else len(toks)
            try:
                node = parser.postfix(parser.primary()) if region == "subx" else parser.pipeline()
            except (_PsfFail, RecursionError, IndexError, ValueError, TypeError):
                node = None
            nxt = parser.peek()
            assigned = nxt is not None and nxt[0] == "op" and nxt[3] in (
                "=", "+=", "-=", "*=", "/=", "%=", "++", "--")
            if node is not None and not assigned:
                collect(node)
            if region == "rhs" and i >= 2 and not stack:
                tgt = toks[i - 2]
                typ = toks[i - 3] if i >= 3 and toks[i - 3][0] == "type" else None
                if tgt[0] == "var":
                    name = _psf_vname(tgt[3])
                    val: Any = _PSF_NC
                    end_t = parser.peek()
                    end_ok = end_t is None or end_t[0] == "nl" or (end_t[0] == "op" and end_t[3] == "}")
                    if node is not None and node.v is not _PSF_NC and name not in taint and end_ok:
                        val = node.v
                        try:
                            if val is not _PSF_NC and typ is not None:
                                val = _psf_cast(typ[3], val)
                            if val is not _PSF_NC and p[3] != "=":
                                old = table.get(name, _PSF_NC)
                                val = _PSF_NC if old is _PSF_NC else _psf_binop(p[3][0], old, val)
                        except (_PsfFail, ValueError, TypeError):
                            val = _PSF_NC
                    if node is None:
                        table.pop(name, None)
                    else:
                        pending.append((parser.i, name, val))
                        pending.sort(key=lambda x: x[0])
        # bare traced variable handed to an execute-string sink: iex $x / $x | iex / & $x
        if t[0] == "var" and p is not None:
            sink = (p[0] == "word" and p[3] in _PSF_IEX_WORDS) or (
                p[0] == "op" and (p[3] == "&" or (p[3] == "." and t[4])) and
                (i < 2 or toks[i - 2][0] == "nl" or (toks[i - 2][0] == "op" and toks[i - 2][3] in
                                                      ("{", "(", "|", "=", "}"))))
            if not sink and (p[0] == "nl" or i == 0):
                j = i + 1
                sink = j + 1 < len(toks) and toks[j][0] == "op" and toks[j][3] == "|" and \
                    toks[j + 1][0] == "word" and toks[j + 1][3] in _PSF_IEX_WORDS
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            if sink and (nxt is None or nxt[4] or nxt[0] in ("nl",) or
                         (nxt[0] == "op" and nxt[3] in ("|", ")", "}"))):
                name = _psf_vname(t[3])
                with contextlib.suppress(_PsfFail):
                    if name in table and name not in taint:
                        v = lookup(name)
                        if isinstance(v, str) and not isinstance(v, _PsChar):
                            reps.setdefault((t[1], t[2]), _ps_q(v))
                            folded_vars.add(name)
        # bracket bookkeeping (after the region decision for this token)
        if t[0] == "op" and t[3] in _PSF_OPEN:
            kind = paren_kind(i)
            stack.append((i, kind))
            if kind in ("{", "@{"):
                block_depth[0] += 1
        elif t[0] == "op" and i in close_of:
            while stack and stack[-1][0] != close_of[i]:
                stack.pop()
            if stack:
                if stack[-1][1] in ("{", "@{"):
                    block_depth[0] -= 1
                stack.pop()
    if not reps:
        return 0
    chosen: list[tuple[int, int, str]] = []
    for (s, e), lit in sorted(reps.items(), key=lambda kv: (-(kv[0][1] - kv[0][0]), kv[0][0])):
        if any(s < ce and cs < e for cs, ce, _ in chosen):
            continue
        chosen.append((s, e, lit))
    chosen.sort()
    out: list[str] = []
    last = 0
    for s, e, lit in chosen:
        out.append(text[last:s])
        out.append(lit)
        last = e
    out.append(text[last:])
    new = "".join(out)
    if new == text:
        return 0
    st.text = _psf_dead_stores(new, folded_vars)
    st.tech("AST constant folding (recoverable nodes)")
    if used["var"] or folded_vars:
        st.tech("Variable tracing (symbol table)")
    if used["auto"]:
        st.tech("Automatic-variable character slicing (IEX alias)")
    return len(chosen)


def _psf_dead_stores(text: str, names: set[str]) -> str:
    """Drop top-level ``$v = <literal>`` / ``$v += <literal>`` statements of traced
    variables whose every remaining occurrence is such an assignment."""
    for name in sorted(names):
        v = r"\$(?:\{" + re.escape(name) + r"\}|(?:script:|global:|local:)?" + re.escape(name) + r")(?![\w:])"
        hits = list(re.finditer("(?i)" + v, text))
        stmt = re.compile(r"(?im)(?:(?<=^)|(?<=;))[ \t]*(?:\[[\w.]+(?:\[\])?\][ \t]*)?" + v
                          + r"[ \t]*\+?=(?!=)[ \t]*(?:" + _PS_LIST + "|" + _PS_BYTES + "|" + _PS_LIT
                          + r")[ \t]*(?:;|(?=\r?\n)|$)")
        assigns = list(stmt.finditer(text))
        if not hits or len(assigns) != len(hits) or re.search(
                r"(?i)(?:variable:|\b(?:gv|Get-Variable|Get-ChildItem)\b[^\n]{0,40})" + re.escape(name),
                text):
            continue
        toks = _PsToks(text)
        if not all(toks.kind_at(m.start() + len(m.group(0)) - len(m.group(0).lstrip())) == "code"
                   and toks.span_ok(m.start(), m.end()) for m in assigns):
            continue
        for m in reversed(assigns):
            text = text[:m.start()] + text[m.end():]
    return text


# --- numeric-array character loops ----------------------------------------------------
# $a=@(-19414,...);$s='';for($i=0;$i -lt $a.Length;$i++){$s+=[char]([int64]$a[$i]+19497)}
# folds to $s='...' (any names, + / - / -bxor offset, optional integer cast, Length/Count).

_PS_NUMLOOP_RX = re.compile(
    r"(?is)\$(?P<arr>\w{1,64})\s*=\s*(?:\[(?:int|int32|int64|long|object)\[\]\]\s*)?@?\(\s*"
    r"(?P<nums>-?\d{1,12}(?:\s*,\s*-?\d{1,12}){0,8191})\s*\)\s*(?:;|\r?\n)\s*"
    r"\$(?P<out>\w{1,64})\s*=\s*(?:''|\"\")\s*(?:;|\r?\n)\s*"
    r"for\s*\(\s*\$(?P<i>\w{1,64})\s*=\s*0\s*;\s*\$(?P=i)\s*-lt\s*\$(?P=arr)\.(?:Length|Count)\s*;\s*"
    r"\$(?P=i)\s*\+\+\s*\)\s*\{\s*"
    r"\$(?P=out)\s*(?:\+=|=\s*\$(?P=out)\s*\+)\s*\[char\]\s*\(\s*\(?\s*"
    r"(?:\[(?:int|int32|int64|long|double|decimal)\]\s*)?\$(?P=arr)\s*\[\s*\$(?P=i)\s*\]\s*\)?\s*"
    r"(?P<op>[+-]|-bxor)\s*\(?\s*(?P<k>-?\d{1,12})\s*\)?\s*\)\s*;?\s*\}\s*;?")


def _ps_numloop_decode(nums: str, op: str, k: int) -> str | None:
    """Decode the char codes of one numeric-array loop (None when not a valid string)."""
    out = []
    for v in _PS_SEP_RX.split(nums.strip()):
        n = int(v)
        c = n + k if op == "+" else n - k if op == "-" else n ^ k
        if not 0 <= c <= 0x10FFFF or 0xD800 <= c <= 0xDFFF:
            return None
        out.append(chr(c))
    return "".join(out)


def _ps_p_numloop(st: _PsState) -> int:
    """Constant-fold numeric-array ``[char]`` accumulation loops into string literals."""
    text = st.text
    if "[char]" not in text.lower():
        return 0
    toks: _PsToks | None = None
    pieces: list[str] = []
    last = n = 0
    for m in _PS_NUMLOOP_RX.finditer(text[: LIMITS["max_regex_input"]]):
        if toks is None:
            toks = _PsToks(text)
        if toks.kind_at(m.start()) != "code" or not toks.span_ok(m.start(), m.end()):
            continue
        dec = _ps_numloop_decode(m.group("nums"), m.group("op").lower(), int(m.group("k")))
        if dec is None or printable_ratio(dec) < 0.8:
            continue
        arr = m.group("arr")
        rest = text[:m.start()] + text[m.end():]
        keep_arr = re.search(r"(?i)\$" + re.escape(arr) + r"(?!\w)", rest) is not None
        rep = (f"${arr}=@({m.group('nums')});" if keep_arr else "") + f"${m.group('out')}={_ps_q(dec)};"
        pieces.append(text[last:m.start()])
        pieces.append(rep)
        last = m.end()
        n += 1
    if n:
        pieces.append(text[last:])
        st.text = "".join(pieces)
        st.tech("Numeric-array character loop")
    return n


_PS_PASSES: list[Callable[[_PsState], int]] = [
    _ps_p_backtick, _ps_p_enc, _ps_p_cmdline, _ps_p_autovars, _ps_p_cmdlookup, _ps_p_numloop, _ps_p_varsubst,
    _ps_p_fold, _ps_p_char, _ps_p_foreach, _ps_p_index, _ps_p_split, _ps_p_format, _ps_p_concat,
    _ps_p_replace, _ps_p_join, _ps_p_reverse, _ps_p_securestring, _ps_p_gzip, _ps_p_b64,
    _ps_p_parens, _ps_p_alias, _ps_p_invoke, _ps_p_iex, _ps_p_case,
]
_PS_BOUNDARY_PASSES = {_ps_p_enc, _ps_p_cmdline, _ps_p_iex}
#: Passes that only normalise (never evaluate anything).  The driver runs them to
#: a fixed point before and after every round of evaluating passes, after the
#: safe/unsafe module split of restringer (PerimeterX, MIT).
_PS_SAFE_PASSES = (_ps_p_backtick, _ps_p_case, _ps_p_parens)
_PS_EVAL_PASSES = [p for p in _PS_PASSES if p not in _PS_SAFE_PASSES]
_PS_OBF_RX = re.compile(r"(?i)`[a-z]|'\s*\+\s*'|-f\b|\[char\]|-join\b|-replace\b|-split\b|-bxor\b|"
                        r"frombase64string|\$\{|\[[^\]]{0,40}\]::|\.\(|&\s*\(|\biex\b|invoke-expression")


def _ps_obf_score(text: str) -> float:
    """Cheap obfuscation density (indicator hits per 100 characters)."""
    if not text:
        return 0.0
    return 100.0 * len(_PS_OBF_RX.findall(text[: 1 << 20])) / max(len(text), 1)


_PS_SIMPLIFY_BUDGET_S = 30


def ps_simplify_run(text: str, stop_at_stage: bool = False, max_rounds: int = 80) -> _PsState:
    """Run every pass to a fixed point.

    Each round runs the safe (normalising) passes to a fixed point, then the
    evaluating passes, then the safe passes again.  The run ends when nothing
    changes, after ``max_rounds``, or when the obfuscation density has not
    fallen for several rounds without a stage boundary (a run that only churns).
    With ``stop_at_stage`` the run ends right after the first stage boundary
    (IEX / -EncodedCommand / command-line unwrap) so each stage becomes its own
    layer.  Returns the state (text, techniques, extra children, notes).
    """
    st = _PsState(text)
    size_cap = max(4 * len(text) + (1 << 20), 1 << 22)
    best = _ps_obf_score(text)
    stale = 0
    deadline = time.monotonic() + _PS_SIMPLIFY_BUDGET_S

    def run(p: Callable[[_PsState], int]) -> bool:
        """Run one pass; True when the run must stop now."""
        if time.monotonic() > deadline:
            if "time budget reached" not in " ".join(st.notes):
                st.notes.append(f"simplifier time budget reached ({_PS_SIMPLIFY_BUDGET_S} s): partial result")
            return True
        snapshot = st.text
        try:
            p(st)
        except (RecursionError, MemoryError, LimitExceeded):
            st.text = snapshot
            return False
        if len(st.text) > size_cap:
            st.text = snapshot
            return True
        return stop_at_stage and st.boundary and p in _PS_BOUNDARY_PASSES

    def safe() -> bool:
        for _ in range(4):
            before = st.text
            for p in _PS_SAFE_PASSES:
                if run(p):
                    return True
            if st.text == before:
                break
        return False

    for _ in range(max_rounds):
        before = st.text
        was_boundary = st.boundary
        if safe():
            return st
        for p in _PS_EVAL_PASSES:
            if run(p):
                return st
        if safe():
            return st
        if st.text == before:
            break
        score = _ps_obf_score(st.text)
        if score < best - 1e-9 or st.boundary != was_boundary:
            best, stale = min(best, score), 0
        else:
            stale += 1
            if stale >= 6:
                break
    return st


@provide("ps_simplify")
def ps_simplify(text: str) -> str:
    """Fully simplify PowerShell ``text`` (all passes, fixed point, all stages)."""
    if len(text) > LIMITS["max_regex_input"]:
        return text
    return ps_simplify_run(text).text


@provide("ps_normalize")
def ps_normalize(text: str) -> str:
    """Cosmetic normalisation only: backtick noise and random case."""
    st = _PsState(text)
    _ps_p_backtick(st)
    _ps_p_case(st)
    return st.text


_PS_BYTEARR_RX = re.compile(r"(?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})){63,}")
_PS_SHELLCODE_HINT = re.compile(r"(?i)VirtualAlloc|CreateThread|Marshal\]::Copy|WriteProcessMemory|"
                                r"GetDelegateForFunctionPointer|VirtualProtect|NtAllocateVirtualMemory")


def _ps_embedded_payloads(text: str) -> list[tuple[bytes, str, str]]:
    """Byte-array literals that are PE files or shellcode: (data, kind, technique)."""
    out: list[tuple[bytes, str, str]] = []
    body = text[: LIMITS["max_regex_input"]]
    hint = bool(_PS_SHELLCODE_HINT.search(body))
    for m in _PS_BYTEARR_RX.finditer(body):
        vals = [int(v, 16) if v.lower().startswith("0x") else int(v)
                for v in re.findall(r"0x[0-9a-fA-F]{1,2}|\d{1,3}", m.group(0))]
        if any(v > 255 for v in vals):
            continue
        data = bytes(vals)
        if data[:2] == b"MZ":
            out.append((data, "pe", "Embedded PE byte array"))
        elif hint and printable_ratio(data) < 0.7:
            out.append((data, "shellcode", "Embedded shellcode byte array"))
    return out


def _ps_norm(text: str) -> str:
    return re.sub(r"\s+", "", text)


@engine("ps-simplifier", "python", ["powershell"], priority=30)
def _eng_ps_simplifier(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Static PowerShell simplifier; one child per decoded stage, plus payloads."""
    text = layer.text
    if not text.strip() or len(text) > LIMITS["max_regex_input"]:
        return None
    t0 = time.time()
    st = ps_simplify_run(text, stop_at_stage=True)
    children: list[Child] = []
    if _ps_norm(st.text) != _ps_norm(text):
        children.append(Child(data=st.text.lstrip("\r\n").encode("utf-8"),
                              technique=", ".join(st.techniques) or "PowerShell simplification",
                              engine="ps-simplifier", kind="script", lang="powershell",
                              source=layer.label(), note="; ".join(dict.fromkeys(st.notes)),
                              meta={"techniques": list(st.techniques)}))
    for ex in st.extras:
        children.append(Child(data=ex["data"], technique=ex["technique"], engine="ps-simplifier",
                              kind=ex["kind"] or ("script" if ex["lang"] else None),
                              lang=ex["lang"], is_payload=ex["is_payload"], source=layer.label()))
    seen = {sha256_hex(c.data) for c in children} | {layer.sha256}
    for data, kind, tech in _ps_embedded_payloads(st.text):
        sha = sha256_hex(data)
        if sha not in seen:
            seen.add(sha)
            children.append(Child(data=data, technique=tech, engine="ps-simplifier", kind=kind,
                                  is_payload=True, source=layer.label()))
    children = [c for c in children if sha256_hex(c.data) != layer.sha256]
    ctx.audit_event("ps-simplifier", "run", ", ".join(st.techniques)[:500],
                    int((time.time() - t0) * 1000))
    return children[: LIMITS["max_children_per_layer"]] or None


# --- selftests -------------------------------------------------------------------------

_PS_T = 'Write-Host "hello"'


def _ps_chain(code: str, rounds: int = 20) -> list[Child]:
    """Run the engine repeatedly like the pipeline would (each child -> new layer)."""
    ctx = AnalysisContext(code.encode("utf-8"), "t.ps1")
    out: list[Child] = []
    try:
        layer = ctx.add_layer(code.encode("utf-8"), None)
        layer.kind, layer.lang = "script", "powershell"
        for _ in range(rounds):
            kids = _eng_ps_simplifier(ctx, layer)
            if not kids:
                break
            out.extend(kids)
            nxt = next((k for k in kids if k.lang == "powershell"), None)
            if nxt is None:
                break
            layer = ctx.add_layer(nxt.data, layer, nxt)
    finally:
        ctx.cleanup()
    return out


def _ps_enc(code: str) -> str:
    return base64.b64encode(code.encode("utf-16-le")).decode()


def _ps_gz_b64(code: str) -> str:
    return base64.b64encode(gzip.compress(code.encode("utf-8"))).decode()


def _ps_deflate_b64(code: str) -> str:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(c.compress(code.encode("ascii")) + c.flush()).decode()


def _ps_test_cases() -> list[tuple[str, str]]:
    """Synthetic, benign ``Write-Host "hello"`` obfuscations, one per technique."""
    t = _PS_T
    rev = t[::-1]
    chars = ",".join(str(ord(c)) for c in t)
    xored = ",".join(str(ord(c) ^ 0x11) for c in t)
    ss = ps_securestring_encrypt(t, bytes(range(1, 17)), iv=bytes(range(16)))
    b64u = base64.b64encode(t.encode("utf-16-le")).decode()
    b64a = base64.b64encode(t.encode("utf-8")).decode()
    inner = "iex (\"{1}{0}\" -f (-join [char[]](34,104,101,108,108,111,34)),'Write-Host ')"
    gz_inner = ("IEX (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream("
                f"[IO.MemoryStream][Convert]::FromBase64String('{_ps_gz_b64(t)}'),"
                "[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()")
    return [
        ("concat", "iex ('Write-Ho'+'st \"hel'+'lo\"')"),
        ("concat dq", "Invoke-Expression (\"Write-Host \"+'\"hello\"')"),
        ("format", "iex (\"{2}{0}{1}\" -f 'ost \"he','llo\"','Write-H')"),
        ("format list", "iex ('{1}{0}' -f ('\"hello\"','Write-Host '))"),
        ("-replace", "iex ('Write-HoXX \"hello\"' -replace 'XX','st')"),
        (".Replace", "iex ('Wrizze-Host \"hello\"'.Replace('zze','te'))"),
        ("replace chain", "iex (('WriQQe-HoZZ \"hello\"' -replace 'QQ','t').Replace('ZZ','st'))"),
        ("-join unary", "iex (-join ('Write-','Host ','\"hello\"'))"),
        ("-join binary", "iex (('Write-','Host \"hello\"') -join '')"),
        ("[string]::Join", "iex ([string]::Join('', ('Write-','Host \"hello\"')))"),
        ("char arithmetic", "iex ([char](0x57) + [char](0x71+1) + 'ite-Host \"hello\"')"),
        ("char array", f"iex (-join [char[]]({chars}))"),
        ("char foreach xor", f"iex (-join (({xored}) | ForEach-Object {{ [char]($_ -bxor 0x11) }}))"),
        ("reverse Array", f"$s = '{rev}'; $c = $s.ToCharArray(); [array]::Reverse($c); iex ($c -join '')"),
        ("reverse slice", f"iex (-join ('{rev}'[-1..-{len(t)}]))"),
        ("reverse slice var", f"$r = '{rev}'\niex (-join $r[-1..-($r.Length)])"),
        ("reverse regex", f"iex (-join ([regex]::Matches('{rev}','.','RightToLeft') | ForEach {{$_.value}}))"),
        ("b64 unicode", f"iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64u}')))"),
        ("b64 utf8 var", f"$b = [System.Convert]::FromBase64String('{b64a}')\n"
                         "$t = [System.Text.Encoding]::UTF8.GetString($b)\nInvoke-Expression $t"),
        ("gzip", gz_inner),
        ("deflate var", f"$m = New-Object IO.MemoryStream(,[Convert]::FromBase64String('{_ps_deflate_b64(t)}'))\n"
                        "iex (New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream($m,"
                        "[IO.Compression.CompressionMode]::Decompress), [Text.Encoding]::ASCII)).ReadToEnd()"),
        ("invoke-obfuscation deflate", ".( $sHeLLID[1]+$ShelLid[13]+'x')( nEW-ObjeCt sYStEm.Io.COMPRESsIOn."
                                       "DEfLATEsTrEam([IO.meMORYstReaM] [CoNvert]::fROMbaSe64StrinG("
                                       f"'{_ps_deflate_b64(t)}' ) , [SyStEm.iO.COMpReSSIon.cOMpReSSIonMODe]::"
                                       "DECOmPreSS) | ForEach-Object{ nEW-ObjeCt  io.sTREAMrEaDER( $_, "
                                       "[SYstEm.teXT.ENCOding]::aSCIi)}).reADtOEnD()"),
        ("-enc cmdline", f"powershell.exe -nop -w hidden -enc {_ps_enc(t)}"),
        ("-e", f"powershell -e {_ps_enc(t)}"),
        ("-ec pwsh", f"pwsh.exe -NoProfile -ec {_ps_enc(t)}"),
        ("/EncodedCommand", f"PowerShell /NoP /EncodedCommand \"{_ps_enc(t)}\""),
        ("-EncodedCommand ep", f"powershell -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {_ps_enc(t)}"),
        ("-c cmdline", "powershell.exe -nop -w hidden -c \"iex ('Write-Host \\\"hel'+'lo\\\"')\""),
        ("Invoke-Expression", f"Invoke-Expression '{t}'"),
        ("pipe iex", f"'{t}' | iex"),
        ("& concat iex", f"& ('ie'+'x') '{t}'"),
        ("comspec iex", f".( $env:comspec[4,15,25]-join'')('{t}')"),
        ("pshome iex", f".( $PSHOME[21]+$PSHOME[30]+'x') ('{t}')"),
        ("shellid iex", f"&( $ShellId[1]+$ShellId[13]+'x') ('{t}')"),
        ("verbosepref iex", f".($VerbosePreference.ToString()[1,3]+'x'-join'') ('{t}')"),
        ("gv mdr iex", f"& ((gv '*mdr*').Name[3,11,2]-join'') ('{t}')"),
        ("chars iex", f"&( ([String]''.Chars)[15,18,19]-Join'') ('{t}')"),
        ("InvokeScript", f"$ExecutionContext.InvokeCommand.InvokeScript('{t}')"),
        ("ScriptBlock Invoke", f"[ScriptBlock]::Create('{t}').Invoke()"),
        ("& ScriptBlock", f"& ([scriptblock]::Create('{t}'))"),
        ("gcm wildcard", f"& (gcm I*e-E*) '{t}'"),
        ("GetCmdlet", f"& $ExecutionContext.InvokeCommand.GetCmdlet('Invoke-Expression') '{t}'"),
        ("backticks", 'W`R`iTe-h`O`sT "hello"'),
        ("case noise", 'wRiTe-hOsT "hello"'),
        ("variables", "$a = 'Write-'; $b = 'Host \"hello\"'; iex ($a + $b)"),
        ("dq var", '$x = "hello"\nWrite-Host "$x"'),
        ("securestring", f"$k = (1..16)\n$ss = ConvertTo-SecureString '{ss}' -Key $k\n"
                         "$p = [Runtime.InteropServices.Marshal]::PtrToStringAuto("
                         "[Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss))\niex $p"),
        ("securestring inline", "iex ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto("
                                "[System.Runtime.InteropServices.Marshal]::SecureStringToBSTR("
                                f"(ConvertTo-SecureString '{ss}' -Key (1..16)))))"),
        ("combo char/-f/iex/-enc", f"powershell -w hidden -enc {_ps_enc(inner)}"),
        ("combo gzip+b64+iex", "iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"
                               + base64.b64encode(gz_inner.encode()).decode() + "')))"),
        ("combo enc in enc", f"powershell -enc {_ps_enc('powershell -nop -enc ' + _ps_enc(t))}"),
    ]


@selftest("ps simplifier: every technique decodes Write-Host \"hello\"", "scripts")
def _st_ps_techniques() -> None:
    fails = []
    for label, code in _ps_test_cases():
        texts = [decode_text(k.data).lower() for k in _ps_chain(code)]
        if not any(_PS_T.lower() in t for t in texts):
            fails.append(f"{label}: {texts[-1][:160] if texts else 'no output'!r}")
    assert not fails, f"{len(fails)} technique(s) failed:\n" + "\n".join(fails)


@selftest("ps simplifier: service, string safety and payload extraction", "scripts")
def _st_ps_service() -> None:
    assert _PS_T.lower() in ps_simplify("iex ('Write-Ho'+'st \"hello\"')").lower()
    src = "Write-Host \"'a'+'b'\""          # concatenation inside a string stays untouched
    assert ps_simplify(src) == src, ps_simplify(src)
    assert ps_simplify("# 'a'+'b'\n$x = 1").startswith("# 'a'+'b'")
    # precedence: -f binds tighter than +
    out = ps_simplify("$q = 'x' + '{0}' -f 'a'\nWrite-Host $q")
    assert "xa" in out, out
    pe = b"MZ" + bytes(range(126))
    code = "[Byte[]]$buf = " + ",".join(f"0x{b:02x}" for b in pe) + "\nWrite-Host 1"
    kids = _ps_chain(code)
    assert any(k.is_payload and k.data == pe and k.kind == "pe" for k in kids), kids
    key = bytes(range(32))
    blob = ps_securestring_encrypt("secret", key)
    assert ps_securestring_decrypt(blob, key) == "secret"
    assert ps_securestring_decrypt(blob, bytes(32)) is None
    # plain script: no child at all
    ctx = AnalysisContext(b"Write-Host 'x'", "p.ps1")
    try:
        lyr = ctx.add_layer(b"Write-Host 'x'", None)
        lyr.kind, lyr.lang = "script", "powershell"
        assert _eng_ps_simplifier(ctx, lyr) is None
    finally:
        ctx.cleanup()


@selftest("ps fold: recoverable nodes fold bottom-up with typed re-insertion", "scripts")
def _st_ps_fold() -> None:
    # Invoke-Deobfuscation (DSN'22 III-B) node classes, each on its own
    def fold(code: str) -> str:
        st = _PsState(code)
        _ps_p_fold(st)
        return st.text
    cases = {
        "binary +": ("$v = 'Wri'+'te'", "$v = 'Write'"),
        "-f": ("$v = '{1}{0}' -f 'b','a'", "$v = 'ab'"),
        "-join/-replace": ("$v = ('a','b' -join '') -replace 'b','c'", "$v = 'ac'"),
        "-split": ("$v = 'a,b' -split ','", "$v = ('a','b')"),
        "-bxor": ("$v = 0x41 -bxor 1", "$v = 64"),
        "unary -join": ("$v = -join ('a','b')", "$v = 'ab'"),
        "cast char": ("$v = [char](0x40+1)", "$v = [char]'A'"),
        "cast char[] keeps type": ("$v = [char[]]'ab'", "$v = [char[]]('a','b')"),
        "cast int": ("$v = [int][char]'A'", "$v = 65"),
        "string quote doubling": ("$v = \"it\" + \"'s\"", "$v = 'it''s'"),
        "member calls": ("$v = 'xaxbx'.Replace('x','').ToUpper().Substring(1)", "$v = 'B'"),
        "static Join": ("$v = [string]::Join('-', ('a','b'))", "$v = 'a-b'"),
        "b64 + encoding": ("$v = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('aGk='))",
                           "$v = 'hi'"),
        "subexpression": ("Write-Host $('hel'+'lo')", "Write-Host 'hello'"),
        "pipeline of constants": ("$v = -join (104,105 | % {[char]$_})", "$v = 'hi'"),
        "index/slice": ("$v = 'hello'[1,2]", "$v = [char[]]('e','l')"),
        "object left alone": ("$v = New-Object Net.WebClient", "$v = New-Object Net.WebClient"),
        "partial fold": ("$w.DownloadString('http://'+'example.test')",
                         "$w.DownloadString('http://example.test')"),
    }
    fails = [f"{k}: {fold(src)!r}" for k, (src, want) in cases.items() if fold(src) != want]
    assert not fails, "\n".join(fails)
    for src in ("Write-Host \"'a'+'b'\"", "# 'a'+'b'", "$x[0] = 'a'+'b'"):
        if src.startswith("$x"):
            assert fold(src).startswith("$x[0]"), fold(src)        # assignment targets stay
        else:
            assert fold(src) == src, fold(src)                      # strings/comments untouched
    # idempotent: a second run changes nothing
    once = fold("$v = [char[]](72,105) + [char]33")
    assert fold(once) == once, once


@selftest("ps tracing: symbol table, loop/conditional drop, automatic variables", "scripts")
def _st_ps_tracing() -> None:
    t = _PS_T
    out = ps_simplify(f".($pshome[4]+$pshome[30]+'x') ('{t}')")
    assert out.strip() == t, out
    out = ps_simplify("$a = 'Write-'; $a += 'Host'; $b = $a + ' \"hello\"'; iex $b")
    assert out.strip() == t, out                                   # dead stores removed too
    # assigned inside a loop / conditional / script block -> never traced
    for src in ("$x = 'hello'\nforeach ($i in 1..2) { $x = 'bye' }\n$y = 'Write-Host ' + $x",
                "$x = 'hello'\nif ($env:USERNAME) { $x = 'bye' }\n$y = 'Write-Host ' + $x",
                "$x = 'hello'\n$x++\n$y = 'Write-Host ' + $x",
                "$x = 'hello'\n[array]::Reverse($x)\n$y = 'Write-Host ' + $x"):
        st = _PsState(src)
        _ps_p_fold(st)
        assert "+ $x" in st.text, st.text
    # a variable read before it is assigned is unknown
    st = _PsState("$y = $x + 'a'\n$x = 'b'")
    _ps_p_fold(st)
    assert "$x + 'a'" in st.text, st.text
    # the script assigning an automatic variable disables the static table entry
    st = _PsState("$ShellId = 'zz'\n$v = $ShellId[1]")
    _ps_p_fold(st)
    assert "'i'" not in st.text, st.text
    for src in (f"&( $ShellId[1]+$ShellId[13]+'x') ('{t}')",
                f".( $env:ComSpec[4,15,25]-Join'') ('{t}')",
                f".( $VerbosePreference.ToString()[1,3]+'x'-Join'') ('{t}')",
                f"$s = 'x'+'e'+'i'\n.(-join $s[2..0]) ('{t}')"):
        out = ps_simplify(src)
        assert t.lower() in out.lower(), (src, out)


@selftest("ps launchers: every execute-string form becomes a child stage", "scripts")
def _st_ps_launchers() -> None:
    t = _PS_T
    forms = [
        f"Set-Alias run iex; run '{t}'",
        f"sal -Name zz -Value Invoke-Expression\nzz ('{t}')",
        f"[PowerShell]::Create().AddScript('{t}').Invoke()",
        f"Invoke-Expression -Command:'{t}'",
        f"$c = '{t}'; $c | iex",
        f"$c = '{t}'; & ([scriptblock]::Create($c))",
        f"$c = '{t}'; $ExecutionContext.InvokeCommand.InvokeScript($c)",
        f"powershell -en {_ps_enc(t)}",
        f"powershell.exe -EncodedC {_ps_enc(t)}",
    ]
    fails = []
    for code in forms:
        kids = _ps_chain(code)
        if not any(decode_text(k.data).strip().lower() == t.lower() for k in kids):
            fails.append(f"{code[:50]}: {[decode_text(k.data)[:60] for k in kids]}")
    assert not fails, "\n".join(fails)


@selftest("ps base64: binary FromBase64String output stays a payload", "scripts")
def _st_ps_b64_binary() -> None:
    blob = bytes((i * 73 + 11) % 256 for i in range(256))       # synthetic, non-text bytes
    b64 = base64.b64encode(blob).decode()
    for code in (f"$b = [Convert]::FromBase64String('{b64}')\nWrite-Host $b.Length",
                 f"$t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))"):
        kids = _ps_chain(code)
        assert any(k.is_payload and k.data == blob for k in kids), (code[:40], kids)
        assert not any("\ufffd" in decode_text(k.data) for k in kids if k.lang == "powershell")


@selftest("ps driver: safe passes first, stops on a churn-free fixed point", "scripts")
def _st_ps_driver() -> None:
    st = ps_simplify_run("W`R`iTe-hOsT ('hel'+'lo')")
    assert st.text == "Write-Host 'hello'", st.text
    assert st.techniques[0] in ("Backtick escape noise removal", "Random case normalisation"), st.techniques
    plain = "function f { param($a) Write-Host $a }\nf 'x'\n"
    assert ps_simplify(plain) == plain
    assert _ps_obf_score("iex ('a'+'b')") > _ps_obf_score("Write-Host 'ab'")


# --- inline-key AES loaders (self-payload / embedded blob) ---------------------------------
# Batch/HTA droppers append an AES-CBC encrypted payload after a marker and a PowerShell stage
# reads its own file ($env var / %~f0), finds the marker (LastIndexOf) and decrypts with
# literal Key/IV; "secure loader" scripts carry the ciphertext as a base64 here-string.
# Resolved statically: nothing is executed.

_PS_AES_B64 = re.compile(r"['\"]([A-Za-z0-9+/]{20,44}={0,2})['\"]")
_PS_AES_MARKER = re.compile(r"\.(Last)?IndexOf\(\s*['\"]([^'\"\r\n]{6,120})['\"]\s*\)")
_PS_AES_BLOB = re.compile(r"@['\"]\r?\n([A-Za-z0-9+/=\r\n]{1024,})\r?\n['\"]@|['\"]([A-Za-z0-9+/=]{1024,})['\"]")
_PS_AES_HERE = re.compile(r"@['\"]\r?\n([A-Za-z0-9+/=\s]{16,200}?)\r?\n['\"]@")
_PS_AES_MAX_IN = 64 * 1024 * 1024


def _ps_aes_try(key: bytes, iv: bytes, ct: bytes) -> bytes | None:
    ciphers = optional_import("cryptography.hazmat.primitives.ciphers")
    if ciphers is None or len(ct) < 16:
        return None
    ct = ct[: len(ct) - len(ct) % 16]
    try:
        dec = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.CBC(iv)).decryptor()
        out = dec.update(ct) + dec.finalize()
    except (ValueError, TypeError):
        return None
    pad = out[-1] if out else 0
    if 1 <= pad <= 16 and out.endswith(bytes([pad]) * pad):
        out = out[:-pad]
    elif not (out[:2] in (b"MZ", b"\x1f\x8b") or printable_ratio(out[:4096]) > 0.9):
        return None  # wrong key/IV: no valid padding and no recognisable content
    for _ in range(3):  # gzip / zlib / raw deflate wrappers
        nxt = None
        try:
            if out[:2] == b"\x1f\x8b":
                nxt = gzip.decompress(out)
            elif out[:1] == b"\x78":
                nxt = zlib.decompress(out)
        except (OSError, zlib.error, EOFError):
            nxt = None
        if nxt is None and printable_ratio(out[:4096]) < 0.6 and out[:2] != b"MZ":
            try:
                d = zlib.decompressobj(-15)
                nxt = d.decompress(out, LIMITS.get("max_decompressed", 256 * 1024 * 1024)) or None
            except zlib.error:
                nxt = None
        if not nxt:
            break
        out = nxt
    if out[:2] == b"MZ" or printable_ratio(out[:4096]) > 0.85:
        return out
    return None


def ps_aes_loader_resolve(text: str, sources: list[bytes]) -> tuple[bytes, str] | None:
    """Decrypt an inline-key AES payload; ``sources`` are the raw bytes of this layer's ancestors."""
    lits = []
    cands = [m.group(1) for m in _PS_AES_B64.finditer(text[:2 * 1024 * 1024])]
    cands += [re.sub(r"\s+", "", m.group(1)) for m in _PS_AES_HERE.finditer(text[:4 * 1024 * 1024])
              if len(m.group(1)) <= 200]
    for c in cands:
        try:
            b = base64.b64decode(c, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(b) in (16, 24, 32) and b not in lits:
            lits.append(b)
    keys = [b for b in lits if len(b) in (16, 24, 32)][:8]
    ivs = [b for b in lits if len(b) == 16][:8]
    if not keys or not ivs:
        return None
    cts: list[tuple[bytes, str]] = []
    for m in _PS_AES_MARKER.finditer(text):
        marker = m.group(2).encode("latin-1", "replace")
        for src in sources:
            pos = src.rfind(marker) if m.group(1) else src.find(marker)
            if pos >= 0 and len(src) - pos - len(marker) >= 16:
                tail = src[pos + len(marker):]
                cts.append((tail, f"data after marker '{m.group(2)[:30]}'"))
                stripped = re.sub(rb"\s+", b"", tail[:_PS_AES_MAX_IN])
                if re.fullmatch(rb"[A-Za-z0-9+/=]{24,}", stripped or b"-"):
                    with contextlib.suppress(binascii.Error, ValueError):
                        cts.append((base64.b64decode(stripped + b"=" * (-len(stripped) % 4)),
                                    f"base64 after marker '{m.group(2)[:30]}'"))
    # the marker also occurs in the loader code itself: try the largest candidates first
    cts.sort(key=lambda c: -len(c[0]))
    for m in _PS_AES_BLOB.finditer(text):
        blob = re.sub(r"\s+", "", m.group(1) or m.group(2))
        with contextlib.suppress(binascii.Error, ValueError):
            cts.append((base64.b64decode(blob + "=" * (-len(blob) % 4)), "embedded base64 blob"))
        if len(cts) >= 6:
            break
    tries = 0
    for ct, where in cts[:8]:
        for key in keys:
            for iv in ivs:
                if iv == key:
                    continue
                tries += 1
                if tries > 200:
                    return None
                out = _ps_aes_try(key, iv, ct)
                if out:
                    return out, where
    return None


@engine("ps-aes-loader", "python", ["powershell"], priority=25)
def _eng_ps_aes_loader(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Inline Key/IV AES-CBC loaders: decrypt the appended / embedded payload offline."""
    text = layer.text
    if not re.search(r"(?i)\bAes\b|Rijndael|CreateDecryptor", text[:4 * 1024 * 1024]):
        return None
    sources, cur, seen = [layer.data], layer, 0
    while cur is not None and cur.parent is not None and seen < 8:
        cur = next((p for p in ctx.layers if p.id == cur.parent), None)
        if cur is not None and len(cur.data) <= _PS_AES_MAX_IN:
            sources.append(cur.data)
        seen += 1
    res = ps_aes_loader_resolve(text, sources)
    if res is None:
        return None
    out, where = res
    is_pe = out[:2] == b"MZ"
    return [Child(out, "AES-CBC decryption (inline key/IV)", "ps-aes-loader", is_payload=is_pe,
                  name="aes_payload.bin" if is_pe else "aes_payload", source=where,
                  note=f"AES payload decrypted from {where}")]


@selftest("powershell: inline-key AES loader (self-payload after marker + embedded blob)", "scripts")
def _st_ps_aes_loader() -> None:
    ciphers = optional_import("cryptography.hazmat.primitives.ciphers")
    padding = optional_import("cryptography.hazmat.primitives.padding")
    if ciphers is None or padding is None:
        return
    key, iv = bytes(range(32)), bytes(range(16, 32))
    plain = gzip.compress(b'Write-Host "hello from the payload"\n')
    p = padding.PKCS7(128).padder()
    enc = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.CBC(iv)).encryptor()
    ct = enc.update(p.update(plain) + p.finalize()) + enc.finalize()
    k64, i64 = base64.b64encode(key).decode(), base64.b64encode(iv).decode()
    ps = (f"$t=[IO.File]::ReadAllBytes($f);$s=[Text.Encoding]::GetEncoding(28591).GetString($t)\n"
          f"$i=$s.LastIndexOf('MARKER_x1y2z3');$a=[Security.Cryptography.Aes]::Create()\n"
          f"$a.Key=[Convert]::FromBase64String('{k64}');$a.IV=[Convert]::FromBase64String('{i64}')\n")
    bat = b"@echo off\r\nrem loader\r\nexit /b\r\nMARKER_x1y2z3" + ct
    out = ps_aes_loader_resolve(ps, [ps.encode(), bat])
    assert out and out[0] == b'Write-Host "hello from the payload"\n', out
    p2 = padding.PKCS7(128).padder()
    enc2 = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.CBC(iv)).encryptor()
    ct2 = enc2.update(p2.update(b"Write-Host hi\n" * 120) + p2.finalize()) + enc2.finalize()
    blob = base64.b64encode(ct2).decode()
    ps2 = f"$p=@'\n{blob}\n'@\n$k='{k64}'\n$v='{i64}'\n$aes=[Security.Cryptography.Aes]::Create()\n"
    out2 = ps_aes_loader_resolve(ps2, [ps2.encode()])
    assert out2 and out2[0].startswith(b"Write-Host hi"), out2
    assert ps_aes_loader_resolve("$a=[Security.Cryptography.Aes]::Create()", []) is None


# --- iex([Text.Encoding]::X.GetString([Convert]::FromBase64String('...'))) ---------------------

_PS_B64_IEX = re.compile(
    r"(?is)(?:\b(?:iex|invoke-expression)\b|\|\s*(?:iex|invoke-expression)\b)?\s*\(*\s*\[(?:system\.)?text\.encoding\]::"
    r"(?P<enc>utf8|unicode|ascii|default|utf32|bigendianunicode)\.getstring\(\s*\[(?:system\.)?convert\]::"
    r"frombase64string\(\s*['\"](?P<b64>[A-Za-z0-9+/=\s]{16,})['\"]\s*\)\s*\)")
_PS_B64_ENC = {"utf8": "utf-8", "unicode": "utf-16-le", "ascii": "ascii", "default": "cp1252",
               "utf32": "utf-32-le", "bigendianunicode": "utf-16-be"}


@engine("ps-b64-getstring", "python", ["powershell"], priority=26)
def _eng_ps_b64_getstring(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Decode ``[Text.Encoding]::X.GetString([Convert]::FromBase64String('...'))`` script stages."""
    text = layer.text
    if "frombase64string" not in text[:8 * 1024 * 1024].lower():
        return None
    kids: list[Child] = []
    for m in _PS_B64_IEX.finditer(text):
        b64 = re.sub(r"\s+", "", m.group("b64"))
        try:
            raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
            dec = raw.decode(_PS_B64_ENC[m.group("enc").lower()], "replace")
        except (binascii.Error, ValueError):
            continue
        if len(dec) < 8 or printable_ratio(dec[:4096]) < 0.85:
            continue
        kids.append(Child(dec.encode("utf-8"), "Base64 + Text.Encoding.GetString", "ps-b64-getstring",
                          lang="powershell" if m.group(0).lower().lstrip(" (|").startswith(("iex", "invoke")) else None,
                          source=layer.label()))
        if len(kids) >= 8:
            break
    return kids or None


@selftest("powershell: iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(..)))", "scripts")
def _st_ps_b64_getstring() -> None:
    inner = "Write-Host 'stage two'\n"
    b = base64.b64encode(inner.encode()).decode()
    line = ('powershell -nop -command "iex ([text.encoding]::utf8.getstring([convert]::frombase64string(\'%s\')))"' % b)
    ctx = AnalysisContext(line.encode(), "a.ps1")
    try:
        lyr = ctx.add_layer(line.encode())
        lyr.kind, lyr.lang = "script", "powershell"
        kids = _eng_ps_b64_getstring(ctx, lyr)
        assert kids and kids[0].data.decode() == inner and kids[0].lang == "powershell", kids
    finally:
        ctx.cleanup()


# --- word-dictionary (nibble / byte) encoding ---------------------------------------------
# $D='w0 w1 ... w15'; $P='w3 w9 w0 ...'; byte[i/2] = (IndexOf(D, P[i]) -shl 4) -bor IndexOf(D, P[i+1])
# (16 words: one word per nibble; 256 words: one word per byte), then Encoding.GetString and
# ScriptBlock::Create / iex.  Structure based: no identifier or word list is assumed.

_PS_WD_ARR = re.compile(r"@?\(\s*(?:['\"][^'\"\s]{1,40}['\"]\s*,\s*){15,255}['\"][^'\"\s]{1,40}['\"]\s*\)")
_PS_WD_MAX_PAYLOAD = 32 * 1024 * 1024
_PS_WD_EXEC = re.compile(r"(?i)scriptblock|invoke-expression|\biex\b|CreateDelegate|\.Invoke\(|&\s*\$")


def _ps_wd_literals(text: str) -> list[str]:
    """Constant values of every string literal token in ``text`` (quote-aware scan)."""
    out = []
    for kind, a, b in _ps_scan(text):
        if kind in ("sq", "dq", "hsq", "hdq") and b - a >= 5:
            v = _ps_strval(text[a:b])
            if v is not None:
                out.append(v)
    return out


def _ps_wd_dicts(text: str, lits: list[str]) -> list[list[str]]:
    """Candidate word dictionaries: literals / arrays of exactly 16 or 256 distinct words."""
    out: list[list[str]] = []
    for body in lits:
        if len(body) > 256 * 42:
            continue
        words = body.split()
        if len(words) in (16, 256) and len(set(words)) == len(words) and words not in out:
            out.append(words)
    for m in _PS_WD_ARR.finditer(text):
        words = re.findall(r"['\"]([^'\"\s]{1,40})['\"]", m.group(0))
        if len(words) in (16, 256) and len(set(words)) == len(words) and words not in out:
            out.append(words)
    return out[:16]


def _ps_wd_text(data: bytes) -> str | None:
    """Bytes as script text (UTF-8 / UTF-16) when they look like text, else None."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(data) > 8 and data[1:64:2].count(0) > 24):
        enc = "utf-16-be" if data[:2] == b"\xfe\xff" else "utf-16-le"
        txt = data.decode(enc, "replace").lstrip("\ufeff")
    else:
        txt = data.decode("utf-8", "replace").lstrip("\ufeff")
    return txt if txt.strip() and printable_ratio(txt[:8192]) >= 0.85 else None


def ps_word_dict_decode(text: str) -> list[tuple[bytes, int]]:
    """Decode word-dictionary encoded literals in ``text``: list of (bytes, dictionary size).

    Fires only when at least 95 % of a large literal's tokens belong to one
    16- or 256-word dictionary literal in the same script.
    """
    body = text[: LIMITS["max_regex_input"]]
    if len(body) < 256:
        return []
    lits = _ps_wd_literals(body)
    dicts = _ps_wd_dicts(body, lits)
    if not dicts:
        return []
    results: list[tuple[bytes, int]] = []
    for lit in lits:
        if len(lit) < 200 or len(lit) > _PS_WD_MAX_PAYLOAD:
            continue
        toks = lit.split()
        if len(toks) < 32:
            continue
        for words in dicts:
            if toks == words:
                continue
            index = {w: i for i, w in enumerate(words)}
            hits = sum(1 for t in toks if t in index)
            if hits < 0.95 * len(toks):
                continue
            idx = [index[t] for t in toks if t in index]
            if len(words) == 256:
                cands = [bytes(idx)]
            else:
                pairs = len(idx) // 2
                hi = bytes((idx[2 * j] << 4) | idx[2 * j + 1] for j in range(pairs))
                lo = bytes((idx[2 * j + 1] << 4) | idx[2 * j] for j in range(pairs))
                cands = [hi, lo]
            best = next((c for c in cands if _ps_wd_text(c) is not None or c[:2] == b"MZ"), cands[0])
            results.append((best, len(words)))
            break
        if len(results) >= 4:
            break
    return results


@engine("ps-word-dict", "python", ["powershell"], priority=24)
def _eng_ps_word_dict(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Word-dictionary nibble/byte encoded stages: decode the word literal offline."""
    text = layer.text
    if len(text) < 256 or len(text) > LIMITS["max_regex_input"] or "indexof" not in text.lower():
        return None
    kids: list[Child] = []
    runs = bool(_PS_WD_EXEC.search(text))
    for data, size in ps_word_dict_decode(text):
        tech = "Word-dictionary %s encoding (%d words)" % ("nibble" if size == 16 else "byte", size)
        txt = _ps_wd_text(data)
        if txt is not None:
            note = "decoded stage is executed via ScriptBlock/Invoke" if runs else ""
            kids.append(Child(txt.encode("utf-8"), tech, "ps-word-dict", kind="script",
                              lang="powershell" if runs or re.search(r"\$\w+\s*=", txt) else None,
                              source=layer.label(), note=note,
                              meta={"techniques": [tech], "dynamic_exec": runs}))
        else:
            kids.append(Child(data, tech, "ps-word-dict", is_payload=True, name="word_dict_payload.bin",
                              kind="pe" if data[:2] == b"MZ" else None, source=layer.label()))
    return kids or None


def _ps_wd_encode(code: str, words: list[str]) -> str:
    """Encode ``code`` (UTF-8) as a space separated nibble word list (selftest helper)."""
    out = []
    for b in code.encode("utf-8"):
        out += [words[b >> 4], words[b & 15]]
    return " ".join(out)


def _ps_numloop_encode(var: str, s: str, k: int) -> str:
    """``$var`` built by a numeric-array char loop with offset ``k`` (selftest helper)."""
    nums = ",".join(str(ord(c) - k) for c in s)
    return (f"$a{var}=@({nums});${var}='';for($q=0;$q -lt $a{var}.Length;$q++)"
            f"{{${var}+=[char]([int64]$a{var}[$q]+{k});}};")


@selftest("ps numeric-array char loops fold and inline (+/-/bxor, any names)", "scripts")
def _st_ps_numloop() -> None:
    code = _ps_numloop_encode("cmd", "Write-Host", 19497) + "\n& $cmd 'hello'\n"
    st = ps_simplify_run(code)
    assert "Write-Host 'hello'" in st.text or "Write-Host \"hello\"" in st.text, st.text
    assert "Numeric-array character loop" in st.techniques, st.techniques
    neg = "$b=@(120,105);$t = \"\";for ($j = 0; $j -lt $b.Count; $j++) { $t += [char]($b[$j] - 1) }\nWrite-Host $t"
    assert "Write-Host 'wh'" in ps_simplify_run(neg).text
    xr = "$c=@(%s);$u='';for($n=0;$n -lt $c.Length;$n++){$u+=[char]([int]$c[$n] -bxor 7)};$u" % ",".join(
        str(ord(ch) ^ 7) for ch in "https://example.test/x")
    assert "'https://example.test/x'" in ps_simplify_run(xr).text
    # an array that does not decode to text is left alone
    bad = "$c=@(1,2,3);$u='';for($n=0;$n -lt $c.Length;$n++){$u+=[char]($c[$n]+0)};$u"
    assert "Numeric-array character loop" not in ps_simplify_run(bad).techniques


@selftest("ps word-dictionary nibble encoding decodes to a child PowerShell stage", "scripts")
def _st_ps_word_dict() -> None:
    words = ("amber basil cedar delta ember fable gamut harbor iris jasper koala lumen "
             "maple nectar onyx pearl").split()
    inner = _ps_numloop_encode("w", "Write-Host", 977) + "\n& $w \"hello\"\n(New-Object Net.WebClient).DownloadString('https://login.example.test/a')\n"
    ps = ("$d='%s'\n$p='%s'\n$dw=$d.Split(' ',[System.StringSplitOptions]::RemoveEmptyEntries)\n"
          "$pw=$p.Split(' ',[System.StringSplitOptions]::RemoveEmptyEntries)\n$e2=2;$e4=4\n"
          "$b=New-Object Byte[] ($pw.Length/$e2)\nfor($i=0;$i -lt $pw.Length;$i+=$e2){$h=[Array]::IndexOf($dw,$pw[$i])\n"
          "$l=[Array]::IndexOf($dw,$pw[$i+1]);$b[$i/$e2]=($h -shl $e4) -bor $l}\n"
          "$t=[System.Text.Encoding]::UTF8.GetString($b)\n& ([scriptblock]::Create($t))\n") % (
        " ".join(words), _ps_wd_encode(inner, words))
    got = ps_word_dict_decode(ps)
    assert got and got[0] == (inner.encode(), 16), got
    ctx = AnalysisContext(ps.encode(), "w.ps1")
    try:
        lyr = ctx.add_layer(ps.encode())
        lyr.kind, lyr.lang = "script", "powershell"
        kids = _eng_ps_word_dict(ctx, lyr)
        assert kids and kids[0].lang == "powershell" and kids[0].data == inner.encode(), kids
        st = ps_simplify_run(kids[0].data.decode())
        assert "Write-Host \"hello\"" in st.text and "login.example.test" in st.text, st.text
    finally:
        ctx.cleanup()
    # < 95 % dictionary coverage: nothing
    noisy = ps.replace(_ps_wd_encode(inner, words), _ps_wd_encode(inner, words) + " zz" * 400)
    assert ps_word_dict_decode(noisy) == []
    assert ps_word_dict_decode("$x='a b c d e f g h i j k l m n o p'\n" + "Write-Host hi\n" * 40) == []
