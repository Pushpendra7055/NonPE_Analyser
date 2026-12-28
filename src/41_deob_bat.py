# =============================================================================
# DEOBFUSCATORS  (batch / cmd expansion engine)
# =============================================================================
#
# A pure-Python model of cmd.exe's parsing phases (percent expansion, caret
# escapes, command splitting, delayed expansion, CALL re-expansion, FOR loops
# over literals, SET /A).  It never runs cmd.exe or anything else: commands are
# only *printed* in their resolved form.  ``set``/``setlocal``/``for``/``call``/
# ``goto`` are interpreted because they change what later lines expand to.

import ntpath as _bat_ntpath

#: Default Windows environment used by Dosfuscation-style slicing
#: (``%comspec:~-16,1%``, ``%public:~5,1%``, ...).
_BAT_DEFAULT_ENV: dict[str, str] = {
    "ALLUSERSPROFILE": r"C:\ProgramData",
    "APPDATA": r"C:\Users\user\AppData\Roaming",
    "CommonProgramFiles": r"C:\Program Files\Common Files",
    "CommonProgramFiles(x86)": r"C:\Program Files (x86)\Common Files",
    "CommonProgramW6432": r"C:\Program Files\Common Files",
    "COMPUTERNAME": "DESKTOP-NPA",
    "ComSpec": r"C:\WINDOWS\system32\cmd.exe",
    "DriverData": r"C:\Windows\System32\Drivers\DriverData",
    "HOMEDRIVE": "C:",
    "HOMEPATH": r"\Users\user",
    "LOCALAPPDATA": r"C:\Users\user\AppData\Local",
    "LOGONSERVER": r"\\DESKTOP-NPA",
    "NUMBER_OF_PROCESSORS": "4",
    "OS": "Windows_NT",
    "Path": r"C:\WINDOWS\system32;C:\WINDOWS;C:\WINDOWS\System32\Wbem;"
            r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\;C:\WINDOWS\System32\OpenSSH\\",
    "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    "PROCESSOR_ARCHITECTURE": "AMD64",
    "PROCESSOR_IDENTIFIER": "Intel64 Family 6 Model 158 Stepping 10, GenuineIntel",
    "PROCESSOR_LEVEL": "6",
    "PROCESSOR_REVISION": "9e0a",
    "ProgramData": r"C:\ProgramData",
    "ProgramFiles": r"C:\Program Files",
    "ProgramFiles(x86)": r"C:\Program Files (x86)",
    "ProgramW6432": r"C:\Program Files",
    "PROMPT": "$P$G",
    "PSModulePath": r"C:\Program Files\WindowsPowerShell\Modules;"
                    r"C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules",
    "PUBLIC": r"C:\Users\Public",
    "SESSIONNAME": "Console",
    "SystemDrive": "C:",
    "SystemRoot": r"C:\WINDOWS",
    "TEMP": r"C:\Users\user\AppData\Local\Temp",
    "TMP": r"C:\Users\user\AppData\Local\Temp",
    "USERDOMAIN": "DESKTOP-NPA",
    "USERNAME": "user",
    "USERPROFILE": r"C:\Users\user",
    "windir": r"C:\WINDOWS",
}
_BAT_DYNAMIC = {"cd": r"C:\Users\user\Desktop", "date": "01/01/2025", "time": "12:00:00.00",
                "random": "4242", "errorlevel": "0", "cmdextversion": "2",
                "cmdcmdline": r'C:\WINDOWS\system32\cmd.exe /c ""C:\Users\user\Desktop\script.bat" "',
                "highestnumanodenumber": "0"}
_BAT_MAX_STEPS = 20000
_BAT_MAX_OUT = 20000
#: Phase-2 placeholders: a caret-escaped special character must not split a
#: command or open a quote/block later, but is restored to the literal character
#: wherever cmd would hand the text on (SET values, output, CALL / nested cmd).
_BAT_PH = {c: chr(0xE000 + i) for i, c in enumerate('&|<>()"^')}
_BAT_UNPH = str.maketrans({v: k for k, v in _BAT_PH.items()})
#: Environment values that anti-sandbox checks branch on (Mandiant FLARE,
#: "Cmd and Conquer", 2018: a NUMBER_OF_PROCESSORS gate); both branches are
#: explored instead of trusting our fixed environment table.
_BAT_SANDBOX_VARS = re.compile(r"(?i)[%!](NUMBER_OF_PROCESSORS|USERNAME|COMPUTERNAME|USERDOMAIN|"
                               r"PROCESSOR_[A-Z_]+|LOGONSERVER|SESSIONNAME|USERPROFILE|OS)[%!:]")
_BAT_MAX_BRANCHES = 64
#: cmd.exe's own limits: an environment value holds at most 32767 characters and an
#: expanded command line at most 8191 (we keep up to 32767) - also what stops ``set a=%a%%a%`` doubling bombs.
_BAT_MAX_VALUE = 32767
_BAT_MAX_LINE = 32767
_BAT_MAX_OUT_CHARS = 4 * 1024 * 1024


def _bat_unph(text: str) -> str:
    """Restore phase-2 placeholders to the literal characters."""
    return text.translate(_BAT_UNPH)


class _BatEnv:
    """Case-insensitive environment preserving the original name casing."""

    def __init__(self, base: dict[str, str] | None = None) -> None:
        self._d: dict[str, tuple[str, str]] = {}
        for k, v in (base or {}).items():
            self.set(k, v)

    def set(self, name: str, value: str | None) -> None:
        if value is not None:
            value = _bat_unph(value)[:_BAT_MAX_VALUE]
            name = _bat_unph(name)
        if value is None or value == "":
            self._d.pop(name.lower(), None)
        else:
            self._d[name.lower()] = (name, value)

    def get(self, name: str) -> str | None:
        hit = self._d.get(name.lower())
        if hit is not None:
            return hit[1]
        return _BAT_DYNAMIC.get(name.lower())

    def copy(self) -> "_BatEnv":
        e = _BatEnv()
        e._d = dict(self._d)
        return e

    def items(self) -> list[tuple[str, str]]:
        return sorted(self._d.values(), key=lambda kv: kv[0].lower())


class _BatState:
    """Interpreter state for one expansion run."""

    def __init__(self, cmdline_mode: bool = False) -> None:
        self.env = _BatEnv(_BAT_DEFAULT_ENV)
        self.delayed = False
        self.stack: list[tuple[_BatEnv, bool]] = []
        self.out: list[str] = []
        self.techniques: list[str] = []
        self.steps = 0
        self.cmdline_mode = cmdline_mode
        self.script_size = 0
        self.depth = 0
        self.env_branch = False          # current line compares a sandbox-sensitive value
        self.branches = 0
        self.notes: list[str] = []
        self.ps_extra: list[str] = []    # PowerShell fed through stdin (echo ... | powershell -)
        self.out_chars = 0
        self.files: list[tuple[str, str]] = []   # (path, text) written by echo/set /p > script file

    def tech(self, name: str) -> None:
        if name not in self.techniques:
            self.techniques.append(name)

    def emit(self, line: str) -> None:
        line = _bat_unph(line).strip()[:_BAT_MAX_LINE]
        if line and len(self.out) < _BAT_MAX_OUT and self.out_chars < _BAT_MAX_OUT_CHARS:
            self.out.append(line)
            self.out_chars += len(line) + 2


# --- expansion --------------------------------------------------------------------

def _bat_substr(val: str, spec: str) -> str | None:
    """``~x,y`` substring semantics of cmd.exe (negative offsets allowed)."""
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:,\s*(-?\d+)\s*)?", spec)
    if not m:
        return None
    n = len(val)
    start = int(m.group(1))
    start = max(0, n + start) if start < 0 else min(start, n)
    if m.group(2) is None:
        return val[start:]
    ln = int(m.group(2))
    end = start + ln if ln >= 0 else n + ln
    return val[start:end] if end > start else ""


def _bat_modify(val: str, mod: str, st: _BatState) -> str | None:
    """Apply ``:~x,y`` or ``:a=b`` to a variable value."""
    if mod.startswith("~"):
        st.tech("Substring obfuscation (%var:~N,M%)")
        return _bat_substr(val, mod[1:])
    if "=" in mod:
        old, new = mod.split("=", 1)
        st.tech("Substitution obfuscation (%var:a=b%)")
        if old.startswith("*"):
            key = old[1:]
            if not key:
                return val
            i = val.lower().find(key.lower())
            return val if i < 0 else new + val[i + len(key):]
        if not old:
            return val
        return re.sub(re.escape(old), lambda _m: new, val, flags=re.I)
    return None


def _bat_expand_percent(text: str, st: _BatState) -> str:
    """Phase 1: ``%var%``, ``%var:~x,y%``, ``%var:a=b%``, ``%%`` and ``%0``..``%9``."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c != "%":
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < n else ""
        if nxt == "%":
            if not st.cmdline_mode:
                out.append("%")          # %%x -> %x (FOR variables are bound later)
                i += 2
                continue
        if nxt.isdigit() or nxt == "*":
            if not st.cmdline_mode:
                out.append("script.bat" if nxt == "0" else "")
                i += 2
                continue
        if nxt == "~" and not st.cmdline_mode:
            m = re.compile(r"%~([fdpnxsatz$]*)(\d)").match(text, i)
            if m:
                path = r"C:\Users\user\Desktop\script.bat" if m.group(2) == "0" else ""
                if "z" in m.group(1).lower() and m.group(2) == "0":
                    out.append(str(getattr(st, "script_size", 0) or 0))
                else:
                    out.append(_bat_path_mods(path, m.group(1)))
                i = m.end()
                continue
        j = text.find("%", i + 1)
        if j < 0:
            out.append(text[i:])
            break
        body = text[i + 1:j]
        if not body or "\n" in body:
            out.append(c)
            i += 1
            continue
        name, _, mod = body.partition(":")
        val = st.env.get(name)
        if val is None:
            if st.cmdline_mode:
                out.append(text[i:j + 1])
            elif ":" in body or not name.strip():
                # undefined variable with a modifier: cmd keeps the text after the colon
                if mod:
                    out.append("")
                else:
                    out.append(text[i:j + 1] if not name.strip() else "")
            i = j + 1
            continue
        if name.lower() in {k.lower() for k in _BAT_DEFAULT_ENV}:
            st.tech("Environment-variable slicing (Dosfuscation)")
        else:
            st.tech("Batch variable expansion")
        if mod:
            r = _bat_modify(val, mod, st)
            out.append(r if r is not None else text[i:j + 1])
        else:
            out.append(val)
        i = j + 1
    return "".join(out)


def _bat_expand_delayed(text: str, st: _BatState) -> str:
    """Phase 5: ``!var!`` delayed expansion (only after ``setlocal enabledelayedexpansion``).

    Runs after the caret phase, as cmd does: when the command contains ``!`` the
    carets left over from phase 2 (``^^!`` -> ``^!``) escape the next character
    once more, so ``^!`` stays a literal ``!``.  Undefined variables expand to
    nothing and a lone ``!`` is dropped.
    """
    if not st.delayed or "!" not in text:
        return text
    text = text.replace(_BAT_PH["^"], "^")
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "^" and i + 1 < n:
            out.append(text[i + 1])
            i += 2
            continue
        if c == "!":
            j = text.find("!", i + 1)
            body = text[i + 1:j] if j > i else ""
            if j < 0 or not body or "\n" in body:
                i += 1
                continue
            name, _, mod = body.partition(":")
            val = st.env.get(name)
            st.tech("Delayed expansion (!var!)")
            if val is not None:
                if mod:
                    r = _bat_modify(val, mod, st)
                    out.append(r if r is not None else text[i:j + 1])
                else:
                    out.append(val)
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _bat_path_mods(path: str, mods: str) -> str:
    if not mods:
        return path.strip('"')
    p = path.strip('"')
    parts = []
    if "f" in mods:
        return p
    if "d" in mods:
        parts.append(_bat_ntpath.splitdrive(p)[0])
    if "p" in mods:
        head = _bat_ntpath.dirname(_bat_ntpath.splitdrive(p)[1])
        parts.append(head + ("\\" if head and not head.endswith("\\") else ""))
    if "n" in mods:
        parts.append(_bat_ntpath.splitext(_bat_ntpath.basename(p))[0])
    if "x" in mods:
        parts.append(_bat_ntpath.splitext(p)[1])
    return "".join(parts) if parts else p


def _bat_carets(text: str, st: _BatState) -> str:
    """Remove caret escapes outside double quotes (``^^`` -> ``^``)."""
    if "^" not in text:
        return text
    out: list[str] = []
    q = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"':
            q = not q
            out.append(c)
        elif c == "^" and not q and i + 1 < len(text):
            out.append(_BAT_PH.get(text[i + 1], text[i + 1]))
            st.tech("Caret escape obfuscation")
            i += 1
        elif c == "^" and not q:
            pass
        else:
            out.append(c)
        i += 1
    return "".join(out)


_BAT_BLOCK_OPEN = re.compile(r"(?is)^\s*@?\s*$|^\s*@?\s*(?:if|for)\b|.*\b(?:do|else)\s*$")


def _bat_split_commands(line: str) -> list[str]:
    """Split on ``&``, ``&&``, ``||`` outside quotes, parentheses and caret escapes."""
    parts: list[str] = []
    cur: list[str] = []
    q = False
    depth = 0
    i = 0
    while i < len(line):
        c = line[i]
        if c == "^" and not q and i + 1 < len(line):
            cur.append(line[i:i + 2])
            i += 2
            continue
        if c == '"':
            q = not q
        elif not q and c == "(" and (depth or _BAT_BLOCK_OPEN.match("".join(cur))):
            depth += 1                # a block only where a command / IF / FOR body starts
        elif not q and c == ")" and depth:
            depth -= 1
        elif not q and depth == 0 and c in "&|":
            if c == "|" and line[i + 1:i + 2] != "|":
                cur.append(c)         # a pipe stays inside the command
                i += 1
                continue
            parts.append("".join(cur))
            cur = []
            i += 2 if line[i + 1:i + 2] == c else 1
            continue
        cur.append(c)
        i += 1
    parts.append("".join(cur))
    return [p.lstrip().rstrip("\r\n") for p in parts if p.strip()]


def _bat_paren_balance(line: str) -> int:
    q = False
    d = 0
    prev = ""
    for c in line:
        if c == '"':
            q = not q
        elif not q and prev != "^":
            if c == "(":
                d += 1
            elif c == ")":
                d -= 1
        prev = c
    return d


# --- SET /A -------------------------------------------------------------------------

def _bat_seta(expr: str, st: _BatState) -> None:
    """Evaluate ``set /a`` expressions (comma separated, assignment operators)."""
    st.tech("SET /A arithmetic")
    for part in _bat_split_top(expr.strip().strip('"'), ","):
        m = re.fullmatch(r"\s*([A-Za-z_][\w.#$@\[\]]*)\s*([+\-*/%&|^]|<<|>>)?=(?!=)\s*(.*)", part, re.S)
        if m:
            name, op, rhs = m.group(1), m.group(2), m.group(3)
            val = _bat_arith(rhs, st)
            if val is None:
                continue
            if op:
                cur = _bat_num(st.env.get(name) or "0")
                val = _bat_binop(cur, op, val)
                if val is None:
                    continue
            st.env.set(name, str(val))


def _bat_split_top(s: str, sep: str) -> list[str]:
    out, cur, d = [], [], 0
    for c in s:
        if c == "(":
            d += 1
        elif c == ")":
            d -= 1
        if c == sep and d == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    out.append("".join(cur))
    return out


def _bat_num(s: str) -> int:
    s = s.strip()
    try:
        if re.fullmatch(r"-?0[xX][0-9a-fA-F]+", s):
            return int(s, 16)
        if re.fullmatch(r"-?0[0-7]+", s):
            return int(s, 8)
        return int(s)
    except ValueError:
        return 0


def _bat_binop(a: int, op: str, b: int) -> int | None:
    try:
        r = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
             "/": lambda: int(a / b), "%": lambda: int(math.fmod(a, b)),
             "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
             "<<": lambda: a << b if 0 <= b < 32 else 0, ">>": lambda: a >> b if 0 <= b < 32 else 0}[op]()
    except (ZeroDivisionError, KeyError):
        return None
    return ((r + 2 ** 31) % 2 ** 32) - 2 ** 31        # 32-bit signed like cmd


def _bat_arith(expr: str, st: _BatState) -> int | None:
    """Recursive-descent evaluator for cmd's integer arithmetic."""
    toks = re.findall(r"0[xX][0-9a-fA-F]+|\d+|[A-Za-z_][\w.#$@]*|<<|>>|[-+*/%&|^()~!]", expr)
    pos = 0

    def peek() -> str | None:
        return toks[pos] if pos < len(toks) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def atom() -> int:
        t = peek()
        if t is None:
            raise ValueError("eof")
        if t == "(":
            take()
            v = level(0)
            if peek() == ")":
                take()
            return v
        if t in ("-", "+", "~", "!"):
            take()
            v = atom()
            return {"-": -v, "+": v, "~": ~v, "!": int(not v)}[t]
        take()
        if re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", t):
            return _bat_num(t)
        return _bat_num(st.env.get(t) or "0")

    prec = [("|",), ("^",), ("&",), ("<<", ">>"), ("+", "-"), ("*", "/", "%")]

    def level(i: int) -> int:
        if i >= len(prec):
            return atom()
        v = level(i + 1)
        while peek() in prec[i]:
            op = take()
            r = _bat_binop(v, op, level(i + 1))
            if r is None:
                raise ValueError("arith")
            v = r
        return v

    try:
        return level(0) if toks else None
    except (ValueError, RecursionError):
        return None


# --- FOR loops ------------------------------------------------------------------------

_BAT_FOR_RX = re.compile(
    r'(?is)^for\s+(?P<sw>(?:/[lfdr]\s+)*)(?P<opts>"[^"]*"\s+)?%%?(?P<v>[A-Za-z])\s+in\s*\((?P<set>.*?)\)\s*do\s+(?P<body>.+)$')


def _bat_for_options(opts: str) -> tuple[str, list[int], bool, int]:
    delims = " \t"
    tokens = [1]
    star = False
    skip = 0
    m = re.search(r"delims=(.*?)(?=\s+(?:tokens|skip|eol|usebackq)=|$)", opts, re.I)
    if m:
        delims = m.group(1)
    m = re.search(r"tokens=([\d,\-*]+)", opts, re.I)
    if m:
        tokens = []
        for part in m.group(1).split(","):
            if part == "*" or part.endswith("*"):
                star = True
                part = part.rstrip("*")
            if "-" in part:
                a, b = part.split("-", 1)
                tokens.extend(range(int(a), int(b) + 1))
            elif part:
                tokens.append(int(part))
    m = re.search(r"skip=(\d+)", opts, re.I)
    if m:
        skip = int(m.group(1))
    return delims, tokens, star, skip


def _bat_for_f_lines(src: str, st: _BatState) -> list[str] | None:
    """Lines a ``for /f`` iterates: literal strings, ``('echo x')`` and ``('set prefix')``."""
    s = src.strip()
    if s.startswith('"') and s.endswith('"'):
        return [s[1:-1]]
    if s.startswith("'") and s.endswith("'"):
        inner = s[1:-1].strip()
        m = re.fullmatch(r"(?i)echo[ .](.*)", inner)
        if m:
            return [_bat_unph(_bat_carets(m.group(1), st))]
        m = re.fullmatch(r"(?i)set\s+(\S+)", inner)
        if m:
            pre = m.group(1).lower()
            return [f"{k}={v}" for k, v in st.env.items() if k.lower().startswith(pre)]
    return None


def _bat_run_for(cmd: str, st: _BatState) -> bool:
    m = _BAT_FOR_RX.match(cmd)
    if not m:
        return False
    sw = m.group("sw").lower()
    var = m.group("v")
    body = m.group("body").strip()
    sets = m.group("set")
    iterations: list[dict[str, str]] = []
    if "/l" in sw:
        nums = [_bat_num(x) for x in re.split(r"[\s,;=]+", sets.strip()) if x]
        if len(nums) != 3 or nums[1] == 0:
            return False
        start, step, end = nums
        k = start
        while (step > 0 and k <= end) or (step < 0 and k >= end):
            iterations.append({var: str(k)})
            k += step
            if len(iterations) > 5000:
                break
        st.tech("FOR /L loop unrolling")
    elif "/f" in sw:
        lines = _bat_for_f_lines(sets, st)
        if lines is None:
            return False
        delims, tokens, star, skip = _bat_for_options((m.group("opts") or "").strip().strip('"'))
        names = [chr(ord(var) + i) for i in range(len(tokens) + (1 if star else 0))]
        for line in lines[skip:]:
            fields = [f for f in (re.split("[" + re.escape(delims) + "]+", line) if delims else [line]) if f]
            row: dict[str, str] = {}
            for idx, tnum in enumerate(sorted(set(tokens))):
                row[names[idx]] = fields[tnum - 1] if tnum - 1 < len(fields) else ""
            if star:
                last = max(tokens) if tokens else 0
                if last == 0 or not delims:
                    row[names[-1]] = line.lstrip(delims) if delims else line
                else:
                    rest = re.split("[" + re.escape(delims) + "]+", line.lstrip(delims), maxsplit=last)
                    row[names[-1]] = rest[last] if len(rest) > last else ""
            iterations.append(row)
        st.tech("FOR /F literal parsing")
    else:
        items = [x for x in re.split(r'[\s,;=]+(?=(?:[^"]*"[^"]*")*[^"]*$)', sets.strip()) if x]
        iterations = [{var: it} for it in items]
        st.tech("FOR loop unrolling")
    for row in iterations:
        if st.steps > _BAT_MAX_STEPS:
            break
        b = body
        for name, val in row.items():
            b = re.sub(r"%%?~([fdpnx]*)" + re.escape(name),
                       lambda mm, v=val: _bat_path_mods(v, mm.group(1)), b)
            b = re.sub(r"%%?" + re.escape(name), lambda _m, v=val: v, b)
        if b.startswith("(") and b.endswith(")"):
            b = b[1:-1]
        for sub in re.split(r"\r?\n", b):
            for c in _bat_split_commands(sub):
                _bat_exec(c, st, from_block=True)
    return True


# --- interpreter -----------------------------------------------------------------------

_BAT_IF_RX = re.compile(r'(?is)^if\s+(?P<i>/i\s+)?(?P<not>not\s+)?(?P<cond>.+)$')


def _bat_if(cmd: str, st: _BatState) -> bool | str:
    """Model one IF; returns False (not an IF), True, or the goto/call/exit target of a taken branch."""
    m = _BAT_IF_RX.match(cmd)
    if not m:
        return False
    rest = m.group("cond").strip()
    neg = bool(m.group("not"))
    ci = bool(m.group("i"))
    result: bool | None = None
    body = ""
    mm = re.match(r'(?is)defined\s+(\S+)\s+(.*)$', rest)
    if mm:
        result = st.env.get(_bat_expand_delayed(mm.group(1), st)) is not None
        body = mm.group(2)
    else:
        mm = re.match(r'(?is)(exist|errorlevel)\s+(\S+)\s+(.*)$', rest)
        if mm:
            body = mm.group(3)
            result = None if mm.group(1).lower() == "exist" else (int(mm.group(2)) <= 0 if
                                                                    mm.group(2).isdigit() else None)
        else:
            mm = re.match(r'(?is)("[^"]*"|\S+?)\s*(==|\s(?:equ|neq|lss|leq|gtr|geq)\s)\s*("[^"]*"|\S+)\s+(.*)$', rest)
            if not mm:
                return False
            a, op, b, body = mm.group(1), mm.group(2).strip().lower(), mm.group(3), mm.group(4)
            if _BAT_SANDBOX_VARS.search(a + " " + b + ":"):
                st.env_branch = True
            a, b = _bat_unph(_bat_expand_delayed(a, st)), _bat_unph(_bat_expand_delayed(b, st))
            if ci:
                a, b = a.lower(), b.lower()
            if op == "==":
                result = a == b
            else:
                try:
                    x, y = _bat_num(a.strip('"')), _bat_num(b.strip('"'))
                    result = {"equ": x == y, "neq": x != y, "lss": x < y, "leq": x <= y,
                              "gtr": x > y, "geq": x >= y}[op]
                except KeyError:
                    result = None
    if result is not None and neg:
        result = not result
    if st.env_branch and result is not None and st.branches < _BAT_MAX_BRANCHES:
        st.branches += 1
        result = None
        st.tech("Anti-sandbox environment check (both branches explored)")
        note = "anti-sandbox: IF compares an environment value (" + _bat_unph(cmd[:80]) + ")"
        if note not in st.notes:
            st.notes.append(note)
    then, els = body.strip(), ""
    em = re.match(r"(?is)^(\(.*\))\s*else\s+(.*)$", then)
    if em:
        then, els = em.group(1), em.group(2)
    jump: list[str] = []

    def run_branch(branch: str) -> None:
        b = branch.strip()
        if b.startswith("(") and b.endswith(")"):
            b = b[1:-1]
        for sub in re.split(r"\r?\n", b):
            for c in _bat_split_commands(sub):
                tgt = _bat_exec(c, st, from_block=True)
                if tgt and result is None:
                    kind, _, label = tgt.partition(":")
                    st.emit("exit" if kind == "exit" else f"{kind} :{label}")
                elif tgt:
                    # condition known: the branch really jumps (state-machine dispatchers,
                    # "if %~z0 lss N exit /b" size checks)
                    jump.append(tgt)
                    return

    if result is None:
        # condition unknown statically: keep the IF, resolve both branches inside it
        header = cmd[: len(cmd) - len(body.lstrip())].rstrip()
        st.emit(header + " (")
        run_branch(then)
        if els:
            st.emit(") else (")
            run_branch(els)
        st.emit(")")
        return True
    branch = then if result else els
    if branch:
        run_branch(branch)
    return jump[0] if jump else True


_BAT_PCT_REF = re.compile(r"%([^%\s:=]{1,64})(:[^%\r\n]{1,200})?%")


def _bat_same_line_vars(cmd: str, st: _BatState) -> str:
    """``cmd /c "set a=..&&echo %a:x=%"``: cmd expands the whole line before the SET
    runs, but droppers chain several ``cmd`` levels so the reference resolves in the
    next one.  For analysis, resolve references to variables set earlier on the same
    line once they are defined (outer-level ``%`` already ran and left them literal)."""
    if "%" not in cmd or not st.cmdline_mode:
        return cmd

    def rep(m: re.Match) -> str:
        val = st.env.get(m.group(1))
        if val is None or m.group(1).lower() in {k.lower() for k in _BAT_DEFAULT_ENV}:
            return m.group(0)
        st.tech("Same-line variable resolution (chained cmd)")
        if m.group(2):
            r = _bat_modify(val, m.group(2)[1:], st)
            return r if r is not None else m.group(0)
        return val
    return _BAT_PCT_REF.sub(rep, cmd)


def _bat_exec(cmd: str, st: _BatState, from_block: bool = False) -> str | None:
    """Execute (model) one command; returns a goto/call target or None."""
    st.steps += 1
    if st.steps > _BAT_MAX_STEPS:
        return None
    if st.cmdline_mode and st.depth == 0 and _BAT_CMDLINE_RX.match(cmd):
        cmd = cmd.lstrip().rstrip("\r\n")    # process command line: the child cmd parses the carets
    else:
        cmd = _bat_carets(cmd, st).lstrip().rstrip("\r\n")      # phase 2
    head = cmd.lstrip("@").lstrip()[:4].lower()
    if head.startswith("("):
        pass                     # block: phase 5 runs per command inside it
    elif head.startswith(("for ", "for\t")):
        dm = re.search(r"(?i)\)\s*do\s", cmd)
        if dm:                   # header now, body once per iteration
            cmd = _bat_expand_delayed(cmd[:dm.start()], st) + cmd[dm.start():]
    elif not head.startswith(("if ", "if\t")):  # IF expands its operands itself
        cmd = _bat_expand_delayed(cmd, st)               # phase 5
    if not cmd:
        return None
    echo_off = cmd.startswith("@")
    core = cmd.lstrip("@").lstrip()
    low = core.lower()
    if low.startswith(("rem ", "rem\t")) or low == "rem" or core.startswith("::"):
        return None
    trimmed = core.rstrip()
    if trimmed.startswith("(") and trimmed.endswith(")"):
        for sub in re.split(r"\r?\n", trimmed[1:-1]):
            for c in _bat_split_commands(sub):
                _bat_exec(c, st, from_block=True)
        return None
    m = re.match(r'(?is)^set\s*/a\s+(.*)$', core)
    if m:
        _bat_seta(m.group(1), st)
        return None
    m = re.match(r'(?is)^set\s*/p\s+"?([^=]+)=', core)
    if m:
        st.env.set(m.group(1), "")
        if re.search(r"(?i)<\s*nul\b|>", core):
            # `set /p x="text" <nul > file` writes the prompt text (echo without newline)
            st.tech("SET /P prompt written to a file")
            st.emit(("@" if echo_off else "") + core.rstrip())
            _bat_note_file(core, st)
        return None
    m = re.match(r'(?is)^set\s+"([^=]+)=(.*)"[^"]*$', core) or re.match(r'(?is)^set\s+([^"=\s][^=]*)=(.*)$', core)
    if m:
        st.env.set(m.group(1), m.group(2))
        st.tech("Batch variable expansion")
        return None
    core = trimmed                 # only SET keeps trailing spaces
    low = core.lower()
    m = re.match(r"(?is)^setlocal\b(.*)$", core)
    if m:
        st.stack.append((st.env.copy(), st.delayed))
        opt = m.group(1).lower()
        if "enabledelayedexpansion" in opt:
            st.delayed = True
        elif "disabledelayedexpansion" in opt:
            st.delayed = False
        return None
    if re.match(r"(?i)^endlocal\b", core):
        if st.stack:
            st.env, st.delayed = st.stack.pop()
        return None
    m = re.match(r"(?i)^goto\s*:?\s*(\S+)", core)
    if m:
        return "goto:" + m.group(1)
    m = re.match(r"(?is)^call\s+:(\S+)(.*)$", core)
    if m:
        return "call:" + m.group(1)
    m = re.match(r"(?is)^call\s+(.+)$", core)
    if m:
        st.tech("CALL double expansion")
        inner = _bat_expand_percent(_bat_unph(m.group(1)), st)
        for c in _bat_split_commands(inner):
            _bat_exec(c, st, from_block=True)
        return None
    if low.startswith("for ") or low.startswith("for\t"):
        if _bat_run_for(core, st):
            return None
    if low.startswith("if "):
        r = _bat_if(core, st)
        if isinstance(r, str):
            return r
        if r:
            return None
    m = re.match(r'(?is)^(?:start\s+(?:/\w+\s+)*(?:"[^"]*"\s+)?)?(?:"?(?:%\w+%|[\w:\\. ()-]*\\)?cmd(?:\.exe)?"?)'
                 r'\s*(?P<flags>(?:/[a-z](?::\w+)?\s*)*?)/[ck]\s*(?P<rest>.+)$', core)
    if m and st.depth < 6:
        rest = _bat_unph(m.group("rest")).strip()
        if rest.startswith('"') and rest.endswith('"') and len(rest) > 1:
            rest = rest[1:-1]
        st.tech("Nested cmd /c command")
        sub = _BatState(cmdline_mode=True)
        sub.env, sub.depth = st.env, st.depth + 1
        flags = m.group("flags").lower().replace(" ", "")
        sub.delayed = bool(re.search(r"/v(?::on)?(?:/|$)", flags)) or st.delayed
        sub.steps = st.steps
        sub.branches, sub.notes, sub.ps_extra = st.branches, st.notes, st.ps_extra
        sub.files = st.files
        before = len(st.out)
        expanded = _bat_expand_percent(rest, sub)
        for c in _bat_split_commands(expanded):
            c = _bat_same_line_vars(c, sub)
            _bat_exec(c, sub, from_block=True)
        st.out.extend(sub.out)
        for t in sub.techniques:
            st.tech(t)
        st.steps = sub.steps
        st.branches = sub.branches
        if len(st.out) == before:
            st.emit(core)
        return None
    if re.match(r"(?i)^exit\b", core):
        st.emit(cmd)
        return "exit"
    if re.search(r"(?i)(?:powershell|pwsh)", core):
        core = _bat_ps_handoff(_bat_unph(core), st)
    if re.match(r"(?i)echo[ .]", core):
        _bat_note_file(core, st)
    st.emit(("@" if echo_off else "") + core)
    return None


_BAT_WRITE_RX = re.compile(r'(?is)^(?:echo[ .]|set\s*/p\s+"?[^=]+=)(?P<t>.*?)\s*(?:<\s*nul\s*)?(?:1)?(?P<app>>>?)\s*'
                           r'"?(?P<p>[^"|&<>\r\n]+?\.(?:vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|sct))"?(?=\s|\||$)')


def _bat_note_file(core: str, st: _BatState) -> None:
    """Remember script text written with ``echo ... > x.vbs`` / ``set /p x="..." <nul > x.vbs``."""
    m = _BAT_WRITE_RX.match(_bat_unph(core).strip())
    if not m or len(st.files) >= 32:
        return
    text = m.group("t").strip()
    if core.lower().startswith("set") and len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    text = text.replace("\r", "")
    if not text.strip():
        return
    path = m.group("p").strip()
    for i, (p, old) in enumerate(st.files):
        if p.lower() == path.lower():
            st.files[i] = (p, (old + "\n" + text) if m.group("app") == ">>" else text)
            return
    st.files.append((path, text))


_BAT_STDIN_RX = re.compile(
    r'(?i)^echo[ .](?P<t>.+?)\s*\|\s*"?(?:[\w:\\/. ()\-]*[\\/])?(?:powershell|pwsh)(?:\.exe)?"?'
    r'(?:\s+[-/][\w:]+(?:\s+(?![-/])[^\s|&]+)?)*?\s+-\s*$')
_BAT_PSENV_RX = re.compile(r"(?i)\$(?:\{env:(?P<a>[\w()]+)\}|env:(?P<b>\w+))|\[(?:System\.)?Environment\]::"
                           r"GetEnvironmentVariable\(\s*['\"](?P<c>\w+)['\"]\s*(?:,[^()]{0,30})?\)")


def _bat_ps_handoff(core: str, st: _BatState) -> str:
    """Invoke-Obfuscation's VAR+ / STDIN+ launchers: cmd hands the script to
    PowerShell through an environment variable (``set x=...&& powershell iex
    $env:x``) or stdin (``echo ... | powershell -``).  Resolve both statically."""
    m = _BAT_STDIN_RX.match(core)
    if m:
        st.tech("PowerShell via stdin (echo | powershell -)")
        script = m.group("t").strip()
        if script and script not in st.ps_extra:
            st.ps_extra.append(script)
        return core

    def env(mm: re.Match) -> str:
        name = mm.group("a") or mm.group("b") or mm.group("c")
        val = st.env.get(name)
        default = {k.lower(): v for k, v in _BAT_DEFAULT_ENV.items()}.get(name.lower())
        if val is None or val == default:
            return mm.group(0)
        st.tech("Environment-variable handoff to PowerShell")
        return "'" + val.replace("'", "''") + "'"

    return _BAT_PSENV_RX.sub(env, core)


def _bat_logical_lines(text: str) -> list[str]:
    """Join caret line continuations and multi-line parenthesised blocks."""
    raw = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines: list[str] = []
    buf = ""
    for line in raw:
        if line.endswith("^") and not line.endswith("^^"):
            buf += line[:-1]
            continue
        buf += line
        lines.append(buf)
        buf = ""
    if buf:
        lines.append(buf)
    out: list[str] = []
    acc = ""
    depth = 0
    for line in lines:
        if depth > 0:
            acc += "\n" + line
        else:
            acc = line
        depth += _bat_paren_balance(line)
        if depth <= 0:
            out.append(acc)
            acc = ""
            depth = 0
    if acc:
        out.append(acc)
    return out


_BAT_CMDLINE_RX = re.compile(r'(?is)^\s*"?(?:[\w:\\. ()-]*\\)?cmd(?:\.exe)?"?\s*(?:/[a-z](?::\w+)?\s*)*?/[ck]\b')


def bat_is_cmdline(text: str) -> bool:
    """A single ``cmd /c ...`` process command line (e.g. captured from WScript.Shell.Run),
    which cmd parses as one command line, not as a batch file."""
    t = text.strip()
    return "\n" not in t and bool(_BAT_CMDLINE_RX.match(t))


def _bat_run(text: str, cmdline_mode: bool = False, script_size: int | None = None) -> _BatState:
    st = _BatState(cmdline_mode=cmdline_mode)
    # %~z0 is the script's own size (anti-analysis: "if %~z0 lss N exit /b")
    st.script_size = script_size if script_size is not None else len(text.encode("utf-8", "replace"))
    lines = _bat_logical_lines(text)
    labels: dict[str, int] = {}
    for idx, line in enumerate(lines):
        m = re.match(r"^\s*:(?!:)\s*([^\s:]+)", line)
        if m:
            labels.setdefault(m.group(1).lower(), idx)
    calls: list[int] = []
    jumps = 0
    i = 0
    while i < len(lines) and st.steps < _BAT_MAX_STEPS:
        line = lines[i]
        i += 1
        if re.match(r"^\s*:", line):
            continue
        st.env_branch = False
        expanded = _bat_expand_percent(line, st)
        if re.match(r"(?is)\s*@?\s*if\b", line) and _BAT_SANDBOX_VARS.search(line):
            st.env_branch = True
        target = None
        cmds = [expanded] if (cmdline_mode and _BAT_CMDLINE_RX.match(expanded)) else _bat_split_commands(expanded)
        for cmd in cmds:
            target = _bat_exec(cmd, st)
            if target:
                break
        if not target:
            continue
        if target == "exit":
            if calls:
                i = calls.pop()
                continue
            break
        kind, _, label = target.partition(":")
        lab = (label.split() or [""])[0].lower()
        if kind == "goto" and lab == "eof":
            if calls:
                i = calls.pop()
                continue
            break
        if lab in labels and jumps < 2000:
            jumps += 1
            st.tech("GOTO flow linearisation")
            if kind == "call":
                if len(calls) > 50:
                    continue
                calls.append(i)
            i = labels[lab] + 1
    return st


@provide("bat_expand")
def bat_expand(text: str) -> str:
    """Resolve a batch script without running it: one command per line.

    Variables (``set``, ``set /a``, ``%v:~x,y%``, ``%v:a=b%``, ``!delayed!``),
    carets, ``call`` re-expansion, ``for /f``/``for /l`` over literals, labels /
    goto and nested ``cmd /c`` are modelled in pure Python.  cmd.exe is never
    invoked.
    """
    if len(text) > LIMITS["max_regex_input"]:
        return text
    return "\r\n".join(_bat_run(text).out) + "\r\n"


_BAT_PS_RX = re.compile(r'(?i)(?:^|[\s&|("\'=])(?P<cmd>(?:"?[\w:\\/.\- ()]*[\\/])?(?:powershell|pwsh)(?:\.exe)?"?(?=[\s"\']|$).*)$')


_BAT_PS_HIDDEN_RX = re.compile(
    r'(?i)^\s*@?\s*(?:start\s+(?:/\w+\s+)*(?:"[^"]*"\s+)?)?(?:"[^"]{1,80}"|\S{1,80})\s+'
    r'(?P<args>(?:-(?:w|win|windowstyle|nop|noprofile|noni|noninteractive|ep|exec|executionpolicy|sta|mta)'
    r'(?:\s+(?!-)\S+)?\s+)*-(?:e|en|enc|encodedcommand|ec)\s+[A-Za-z0-9+/]{40,}={0,2}.*|'
    r'(?:-(?:w|win|windowstyle|nop|noprofile|noni|noninteractive|ep|exec|executionpolicy)(?:\s+(?!-)\S+)?\s+)+'
    r'-(?:c|command)\s+.*(?:iex|invoke-expression).*)$')


def _bat_ps_children(lines: list[str]) -> list[str]:
    """PowerShell command lines launched by the resolved batch commands."""
    out: list[str] = []
    for line in lines:
        low = line.lower()
        if "powershell" not in low and "pwsh" not in low:
            # interpreter hidden behind an unresolved path lookup ("%~$PATH:P" -noni -e <b64>):
            # PowerShell switches + an -EncodedCommand / -Command make the line a PowerShell launch
            hm = _BAT_PS_HIDDEN_RX.match(line)
            if hm:
                cmd = "powershell.exe " + hm.group("args").strip()
                if cmd not in out:
                    out.append(cmd)
            continue                         # cheap prefilter: the regex is quadratic on long lines
        m = _BAT_PS_RX.search(line)
        if not m:
            continue
        cmd = m.group("cmd").strip()
        if re.fullmatch(r'(?i)"?[\w:\\/.\- ()]*(?:powershell|pwsh)(?:\.exe)?"?', cmd):
            continue                         # bare interpreter name, nothing to decode
        if re.search(r"\s-\s*$", cmd):
            continue                         # reads its script from stdin (see ps_extra)
        if cmd not in out:
            out.append(cmd)
    return out


def _bat_norm(text: str) -> str:
    lines = [re.sub(r"\s+", " ", x.strip().lstrip("@").strip()).lower()
             for x in text.replace("\r", "\n").split("\n")]
    return "\n".join(x for x in lines if x)


def _bat_seen(ctx: AnalysisContext, layer: Layer, data: bytes) -> bool:
    """True when ``data`` equals (normalised) this layer or one of its ancestors."""
    target = _bat_norm(decode_text(data))
    by_id = {lyr.id: lyr for lyr in ctx.layers}
    cur: Layer | None = layer
    hops = 0
    while cur is not None and hops < 64:
        if _bat_norm(cur.text) == target:
            return True
        cur = by_id.get(cur.parent) if cur.parent is not None else None
        hops += 1
    return False


_BAT_POOL_SET = re.compile(r'(?im)^[ \t]*@?set[ \t]+"?[^\s="%!]{1,16}=[^\r\n"]{0,4}"?[ \t]*$')
_BAT_POOL_USE = re.compile(r"(?m)^[ \t]*@?(?:%[^%\s:]{1,16}%){4,}[ \t]*$")


def bat_fingerprint(text: str) -> list[dict]:
    """Structural (obfuscator-skeleton) fingerprints of a batch script.

    ``bat-batcloak``: a pool of many short ``set`` assignments followed by lines
    made only of ``%a%%b%...`` references, the BatCloak / BatchEncryption
    skeleton (Trend Micro, "Analyzing the FUD Malware Obfuscation Engine
    BatCloak", 2023: ~80% of 784 samples had zero AV detections, so the
    skeleton matters more than strings).
    """
    body = text[: LIMITS["max_regex_input"]]
    sets = len(_BAT_POOL_SET.findall(body))
    uses = len(_BAT_POOL_USE.findall(body))
    if sets >= 40 and uses >= 1:
        return [{"id": "bat-batcloak", "name": "BatCloak-style variable pool",
                 "technique": "BatCloak variable-pool obfuscation", "count": sets}]
    return []


@engine("bat-expander", "python", ["batch"], priority=40)
def _eng_bat_expander(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Pure-Python batch expansion; resolved script + embedded PowerShell stages.

    Returns None when expansion changes nothing (no variable expanded, no caret
    removed, output equal to the input or an ancestor after normalisation).
    """
    text = layer.text
    if not text.strip() or len(text) > LIMITS["max_regex_input"]:
        return None
    t0 = time.time()
    st = _bat_run(text, cmdline_mode=bat_is_cmdline(text), script_size=layer.size)
    fps = bat_fingerprint(text)
    if fps:
        st.tech(fps[0]["technique"])
    resolved = ("\r\n".join(st.out) + "\r\n") if st.out else ""
    children: list[Child] = []
    meta_fp = [f["id"] for f in fps] + (["anti-sandbox"] if st.notes else [])
    if resolved and st.techniques and _bat_norm(resolved) != _bat_norm(text) \
            and not _bat_seen(ctx, layer, resolved.encode("utf-8")):
        children.append(Child(data=resolved.encode("utf-8"), technique=", ".join(st.techniques),
                              engine="bat-expander", kind="script", lang="batch",
                              source=layer.label(), note="; ".join(st.notes)[:500],
                              meta={"techniques": list(st.techniques), "fingerprints": meta_fp,
                                    "tags": ["anti-sandbox"] if st.notes else []}))
    for path, body in st.files:
        data = body.encode("utf-8")
        if len(body.strip()) >= 8 and not _bat_seen(ctx, layer, data):
            ext = path.rsplit(".", 1)[-1].lower()
            children.append(Child(data=data, technique="Script file written by the batch (echo/set /p > file)",
                                  engine="bat-expander", kind="script",
                                  name=_bat_ntpath.basename(path)[:80], source=f"{layer.label()} -> {path}",
                                  meta={"written_path": path, "written_ext": ext}))
    for ps in st.ps_extra:
        data = ps.encode("utf-8")
        if not _bat_seen(ctx, layer, data):
            children.append(Child(data=data, technique="PowerShell via stdin (echo | powershell -)",
                                  engine="bat-expander", kind="script", lang="powershell",
                                  source=layer.label()))
    for ps in _bat_ps_children(st.out):
        data = ps.encode("utf-8")
        if _bat_norm(ps) == _bat_norm(text) or _bat_seen(ctx, layer, data):
            continue
        children.append(Child(data=data, technique="Batch launches PowerShell",
                              engine="bat-expander", kind="script", lang="powershell",
                              source=layer.label()))
    ctx.audit_event("bat-expander", "run", ", ".join(st.techniques)[:500],
                    int((time.time() - t0) * 1000))
    return children[: LIMITS["max_children_per_layer"]] or None


# --- selftests -------------------------------------------------------------------------

def _bat_test(code: str) -> list[Child]:
    ctx = AnalysisContext(code.encode(), "t.bat")
    try:
        lyr = ctx.add_layer(code.encode(), None)
        lyr.kind, lyr.lang = "script", "batch"
        out = _eng_bat_expander(ctx, lyr) or []
        if out and out[0].lang == "batch":       # the re-run on its own output must stop
            nxt = ctx.add_layer(out[0].data, lyr, out[0])
            nxt.kind, nxt.lang = "script", "batch"
            again = _eng_bat_expander(ctx, nxt) or []
            assert all(c.lang != "batch" for c in again), ("batch re-decoded", again)
        return out
    finally:
        ctx.cleanup()


def _bat_pool_obf(cmd: str) -> str:
    pool = "abcdefghijklmnopqrstuvwxyz "
    picks = "".join(f"%p:~{pool.index(c)},1%" for c in cmd)
    return f"@echo off\nset p={pool}\n{picks}\n"


@selftest("batch expander: obfuscations resolve to echo hello", "scripts")
def _st_bat_cases() -> None:
    enc = base64.b64encode('Write-Host "hello"'.encode("utf-16-le")).decode()
    cs = _BAT_DEFAULT_ENV["ComSpec"]
    e_idx, c_idx = cs.lower().rindex("e"), cs.lower().index("c", 3)
    cases = {
        "substring pool": _bat_pool_obf("echo hello"),
        "set/call chain": "@echo off\nset a=ec\nset b=ho\nset c=%%a%%%%b%%\ncall %c% hello\n",
        "delayed": "@echo off\nsetlocal enabledelayedexpansion\nset x=ech\nset x=!x!o\n!x! hello\n",
        "carets": "@^e^c^h^o h^e^l^l^o\n",
        "for /f": '@echo off\nfor /f "tokens=2 delims=," %%a in ("x,echo,y") do set v=%%a\n%v% hello\n',
        "for /f echo": "@echo off\nfor /f \"tokens=*\" %%i in ('echo echo hello') do %%i\n",
        "for /l": "@echo off\nset s=\nfor /l %%i in (1,1,1) do set s=echo\n%s% hello\n",
        "dosfuscation comspec": f"@echo off\n%comspec:~{e_idx},1%%comspec:~{c_idx},1%ho hello\n",
        "substitution": "@echo off\nset q=eXXo hello\n%q:XX=ch%\n",
        "negative offsets": "@echo off\nset w=zzzecho\n%w:~-4%%w:~-1,0% hello\n",
        "set /a": "@echo off\nset /a n=3*4+1\nif %n%==13 echo hello\n",
        "goto linear": "@echo off\ngoto b\n:a\necho hello\ngoto :eof\n:b\ngoto a\n",
        "cmd /c nested": '@echo off\nset z=hello\ncmd /c "echo %z%"\n',
        "quoted set": '@echo off\nset "k=echo hello"\n%k%\n',
    }
    fails = []
    for label, code in cases.items():
        kids = _bat_test(code)
        texts = [decode_text(k.data).lower() for k in kids]
        if not any(re.search(r"(?m)^@?echo hello\s*$", t) for t in texts):
            fails.append(f"{label}: {texts}")
    kids = _bat_test(f"@echo off\nset p=po^wer\nset q=shell\n%p%%q% -nop -w hidden -enc {enc}\n")
    ps = [k for k in kids if k.lang == "powershell"]
    if not ps or enc not in decode_text(ps[0].data):
        fails.append(f"ps launch: {kids}")
    else:
        ps_engine = REG.services.get("ps_simplify")
        if ps_engine is not None:
            out = ps_engine(decode_text(ps[0].data))
            if 'write-host "hello"' not in out.lower():
                fails.append(f"ps stage: {out}")
    assert not fails, "\n".join(fails)


@selftest("batch expander: no-op input yields no child", "scripts")
def _st_bat_noop() -> None:
    for plain in ("cmd.exe /c echo hello\r\n", "echo hello\r\n", "@echo off\r\necho hello\r\n"):
        kids = _bat_test(plain)
        assert all(decode_text(k.data).strip().lower() != plain.strip().lower() for k in kids), kids
        assert not [k for k in kids if k.lang == "batch" and _bat_norm(decode_text(k.data))
                    == _bat_norm(plain)], kids
    assert bat_expand("set a=1\necho %a%\n").strip() == "echo 1"


@selftest("batch expander: cmd phase order, DOSfuscation env slicing", "scripts")
def _st_bat_phases() -> None:
    # Phase order after Bohannon's DOSfuscation / Mandiant De-DOSfuscator notes:
    # %var% (1) -> carets, & | splitting (2) -> !delayed! (5).
    cs = _BAT_DEFAULT_ENV["ComSpec"]
    neg = -(len(cs) - cs.lower().index("e", 4))
    cneg = -(len(cs) - cs.index("cmd"))
    out = bat_expand(f"@echo off\n%COMSPEC:~{neg},1%%COMSPEC:~{cneg},1%ho hello\n")
    assert re.search(r"(?mi)^echo hello\r?$", out), out
    out = bat_expand("@echo off\necho a^&b & echo hello\n")       # ^& does not split
    assert "echo a&b" in out and re.search(r"(?m)^echo hello", out), out
    d = "@echo off\nsetlocal enabledelayedexpansion\nset x=hello\n"
    assert "echo !x! hello" in bat_expand(d + "echo ^^!x^^! !x!\n")  # ^^! survives phase 2
    assert "echo hello" in bat_expand(d + "(set y=hello\necho !y!)\n")  # per command in blocks
    out = bat_expand(d + "for %%i in (he ho) do (set z=%%illo\necho !z!)\n")
    assert "echo hello" in out and "echo hollo" in out, out


@selftest("batch expander: BatCloak skeleton, anti-sandbox branches, VAR+/STDIN+ launchers", "scripts")
def _st_bat_research() -> None:
    pool = "abcdefghijklmnopqrstuvwxyz "
    names = [f"v{i}x" for i in range(len(pool))]
    lines = [f"set {n}={c}" for n, c in zip(names, pool, strict=True)] + [f"set f{i}=q" for i in range(20)]
    body = "".join(f"%{names[pool.index(c)]}%" for c in "echo hello")
    code = "@echo off\n" + "\n".join(lines) + "\n" + body + "\n"
    assert bat_fingerprint(code) and bat_fingerprint(code)[0]["id"] == "bat-batcloak"
    assert not bat_fingerprint("@echo off\nset a=1\necho %a%\n")
    kids = _bat_test(code)
    assert kids and "bat-batcloak" in kids[0].meta.get("fingerprints", []), kids
    assert re.search(r"(?mi)^echo hello", decode_text(kids[0].data))
    # both branches of a NUMBER_OF_PROCESSORS gate are explored and tagged
    kids = _bat_test("@echo off\nif %NUMBER_OF_PROCESSORS% LSS 2 (echo bye) else (echo hello)\n")
    text = decode_text(kids[0].data).lower()
    assert "echo bye" in text and "echo hello" in text, text
    assert "anti-sandbox" in kids[0].meta.get("tags", []), kids[0].meta
    # Invoke-Obfuscation launchers around Write-Host "hello"
    want = 'write-host "hello"'
    for label, code in {
        "VAR+": 'cmd /c "set x=Write-Host "hello"&& powershell IEX $env:x"\n',
        "VAR+ braces": 'cmd /c "set q=Write-Host "hello"&& powershell -NoP IEX ${env:q}"\n',
        "STDIN+": 'cmd /c "echo Write-Host "hello"|powershell -NoP -"\n',
        "CMD": 'cmd /c powershell -NoP -c "Write-Host \\"hello\\""\n',
    }.items():
        ps = [k for k in _bat_test(code) if k.lang == "powershell"]
        simp = service("ps_simplify")
        texts = [decode_text(k.data) for k in ps]
        if simp is not None:
            texts += [simp(t) for t in texts]
        assert any(want in t.lower() for t in texts), (label, texts)


@selftest("batch: state-machine dispatch, %~z0 size check, hidden interpreter path", "scripts")
def _st_bat_state_machine() -> None:
    body = ("@echo off\nsetlocal EnableDelayedExpansion\nif %~z0 lss 120 exit /b\nset /a \"s=0\"\n:loop\n"
            "if !s! equ 0 call :a\nif !s! equ 1 call :b --flag\nset /a \"s+=1\"\nif !s! lss 2 goto :loop\n"
            "echo !x!!y!\nexit /b\n:a\nset \"x=hel\"\nexit /b\n:b\nset \"y=lo\"\nexit /b\n")
    st = _bat_run(body, script_size=4096)
    assert "echo hello" in st.out, st.out
    st = _bat_run(body, script_size=10)          # too small: the sample bails out
    assert "echo hello" not in st.out, st.out
    kids = _bat_ps_children(['"%~$PATH:P" -w 1 -noni -e ' + "QQBCAEMA" * 8])
    assert kids and kids[0].startswith("powershell.exe -w 1 -noni -e "), kids


@selftest("batch: cmd /V/D/c command line, same-line vars, set /p written script file", "scripts")
def _st_bat_cmdline_write() -> None:
    line = ('cmd /V/D/c "set E=.vb&&set B= m = ^"WScQQript.EcQQho^": GetObject(m)&&set Q=QQ&&'
            'set/p z="%B:QQ=%"<nul > %Public%\\hello%E%s|start cmd /c start %Public%\\hello%E%s"')
    assert bat_is_cmdline(line) and not bat_is_cmdline("@echo off\necho hello\n")
    st = _bat_run(line, cmdline_mode=True)
    assert st.files, st.out
    path, body = st.files[0]
    assert path.lower().endswith("\\users\\public\\hello.vbs") and "WScript.Echo" in body, st.files
    assert "GetObject(m)" in body, body
    # a '(' inside an argument is not a block: && after it still splits
    assert "echo hello" in bat_expand("@echo off\nset v=a(b&&echo hello\n"), bat_expand("set v=a(b&&echo hello\n")
