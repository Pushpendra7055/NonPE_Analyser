# =============================================================================
# DEOBFUSCATORS  (final-script beautifiers)
# =============================================================================
#
# Formatting only: nothing here evaluates the script.  jsbeautifier runs with
# ``eval_code = False`` (its eval-based unpacker would spawn a JS interpreter).

_BTY_INDENT = "    "


# --- PowerShell -------------------------------------------------------------------

def _bty_ps_segments(text: str) -> list[tuple[str, str]]:
    """Split PowerShell into ("code"|"lit", text) segments (strings, here-strings, comments)."""
    out: list[tuple[str, str]] = []
    n = len(text)
    i = 0
    start = 0

    def lit_end(i: int) -> int:
        c = text[i]
        if c == "#":
            e = text.find("\n", i)
            return n if e < 0 else e
        if text.startswith("<#", i):
            e = text.find("#>", i + 2)
            return n if e < 0 else e + 2
        if c == "@" and i + 1 < n and text[i + 1] in "'\"" and re.match(r"[ \t]*\r?\n", text[i + 2:i + 40]):
            m = re.compile(r"\r?\n" + re.escape(text[i + 1]) + "@").search(text, i + 2)
            return n if m is None else m.end()
        q = c
        j = i + 1
        while j < n:
            if q == '"' and text[j] == "`":
                j += 2
                continue
            if text[j] == q:
                if j + 1 < n and text[j + 1] == q:
                    j += 2
                    continue
                return j + 1
            j += 1
        return n

    while i < n:
        c = text[i]
        if c == "`":
            i += 2
            continue
        is_lit = (c in "'\"" or text.startswith("<#", i) or
                  (c == "#" and (i == 0 or text[i - 1] in " \t\r\n;({|&,=")) or
                  (c == "@" and i + 1 < n and text[i + 1] in "'\"" and
                   re.match(r"[ \t]*\r?\n", text[i + 2:i + 40]) is not None))
        if is_lit:
            if i > start:
                out.append(("code", text[start:i]))
            e = lit_end(i)
            out.append(("lit", text[i:e]))
            i = start = e
            continue
        i += 1
    if start < n:
        out.append(("code", text[start:]))
    return out


_BTY_PS_CONT = re.compile(r"(?i)^\s*(else|elseif|catch|finally|until|while)\b")


def _bty_ps(text: str) -> str:
    """PowerShell token reformatter: brace indentation, one statement per line."""
    norm = service("ps_normalize")
    if norm is not None:
        with contextlib.suppress(Exception):
            text = norm(text)
    segs = _bty_ps_segments(text.replace("\r\n", "\n").replace("\r", "\n"))
    # Flatten into a token stream of (kind, text) with single-char structural tokens.
    lines: list[str] = []
    cur: list[str] = []
    depth = 0
    paren = 0
    stack: list[bool] = []      # True = this brace was expanded onto lines

    def flush() -> None:
        s = "".join(cur).strip()
        cur.clear()
        if s:
            lines.append(_BTY_INDENT * depth + s)

    flat: list[tuple[str, str]] = []
    for kind, s in segs:
        if kind == "lit":
            flat.append(("lit", s))
        else:
            for ch in s:
                flat.append(("ch", ch))
    k = 0
    while k < len(flat):
        kind, s = flat[k]
        if kind == "lit":
            cur.append(s)
            if s.startswith("#") and not s.startswith("#>"):
                flush()
            k += 1
            continue
        ch = s
        if ch == "`" and k + 1 < len(flat):
            cur.append(ch + flat[k + 1][1])
            k += 2
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        if ch == "{":
            # keep short, simple blocks inline: { $_ }, @{a=1}
            j, d, length, simple = k + 1, 1, 0, True
            while j < len(flat) and length < 70:
                kk, ss = flat[j]
                if kk == "ch":
                    if ss == "{":
                        d += 1
                        simple = False
                    elif ss == "}":
                        d -= 1
                        if d == 0:
                            break
                    elif ss in ";\n":
                        simple = False
                length += len(ss)
                j += 1
            if d == 0 and simple and length < 60:
                if cur and not cur[-1].endswith((" ", "\t", "(", "@", "$", "%", "|")):
                    cur.append(" ")
                cur.append("".join(x[1] for x in flat[k:j + 1]))
                k = j + 1
                continue
            if cur and not "".join(cur[-1:]).endswith((" ", "\t", "(", "@", "$")):
                cur.append(" ")
            cur.append("{")
            flush()
            depth += 1
            stack.append(True)
            k += 1
            continue
        if ch == "}":
            flush()
            depth = max(0, depth - 1)
            if stack:
                stack.pop()
            cur.append("}")
            rest = "".join(x[1] for x in flat[k + 1:k + 20])
            if not _BTY_PS_CONT.match(rest) and not re.match(r"\s*[)\],.|]", rest):
                flush()
            elif _BTY_PS_CONT.match(rest):
                cur.append(" ")
                while k + 1 < len(flat) and flat[k + 1] == ("ch", " "):
                    k += 1
            k += 1
            continue
        if ch == ";" and paren == 0:
            flush()
            k += 1
            continue
        if ch == "\n":
            if paren == 0:
                flush()
            else:
                cur.append(" ")
            k += 1
            continue
        cur.append(ch)
        k += 1
    flush()
    out = [re.sub(r"(?<=\S)[ \t]{2,}(?=\S)", " ", ln) if "'" not in ln and '"' not in ln else ln
           for ln in lines]
    return "\n".join(out) + "\n"


# --- JavaScript -------------------------------------------------------------------

def _bty_js(text: str) -> str:
    """Beautify JScript with jsbeautifier (no eval-based unpacking)."""
    jsb = optional_import("jsbeautifier")
    if jsb is None:
        return text
    opts = jsb.default_options()
    opts.indent_size = 4
    opts.eval_code = False
    opts.unescape_strings = False
    opts.max_preserve_newlines = 2
    opts.keep_quiet = True
    try:
        return jsb.beautify(text, opts).rstrip() + "\n"
    except Exception:  # noqa: BLE001 - malformed input
        return text


def _bty_jse(text: str) -> str:
    if text.lstrip().startswith("#@~^"):
        dec = service("jse_decode")
        if dec is None:
            return text
        try:
            text = dec(text)
        except Exception:  # noqa: BLE001
            return text
    return _bty_js(text)


# --- VBScript / VBA -----------------------------------------------------------------

_BTY_VB_DEDENT = re.compile(r"(?i)^(end\s+(if|sub|function|select|with|property|type|class|enum)\b|next\b|"
                            r"loop\b|wend\b|else\b|elseif\b|case\b)")
_BTY_VB_INDENT = re.compile(
    r"(?i)^((private|public|friend|static)\s+)*(sub|function|property\s+(get|let|set)|class|type|enum)\b|"
    r"^for\b|^do\b|^while\b|^with\b|^else\b|^elseif\b.*\bthen\s*$|^case\b|^select\s+case\b")


def _bty_vb_strip_comment(line: str) -> str:
    q = False
    for i, c in enumerate(line):
        if c == '"':
            q = not q
        elif c == "'" and not q:
            return line[:i].rstrip()
    if re.match(r"(?i)^rem\b", line):
        return ""
    return line


def _bty_vb_split(line: str) -> list[str]:
    """Split ``a : b`` statement separators outside strings (not single-line Ifs)."""
    if re.match(r"(?i)^\s*if\b", line) or re.match(r"^\s*\w+:\s*$", line):
        return [line]
    parts, cur, q = [], [], False
    for c in line:
        if c == '"':
            q = not q
        if c == ":" and not q:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    parts.append("".join(cur))
    return [p for p in (x.strip() for x in parts) if p]


def _bty_vb(text: str) -> str:
    """Indent VBScript/VBA blocks (If/For/Do/While/Sub/Function/Select/With)."""
    raw = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    stmts: list[str] = []
    buf = ""
    for line in raw:
        s = line.strip()
        if s.endswith(" _"):
            buf += s[:-1]
            continue
        s = buf + s
        buf = ""
        stmts.extend(_bty_vb_split(s) if s else [""])
    out: list[str] = []
    depth = 0
    blank = False
    for s in stmts:
        if not s:
            if not blank and out:
                out.append("")
            blank = True
            continue
        blank = False
        code = _bty_vb_strip_comment(s).strip()
        low = code.lower()
        if re.match(r"(?i)^end\s+select\b", low):
            depth = max(0, depth - 2)
        elif _BTY_VB_DEDENT.match(low):
            depth = max(0, depth - 1)
        out.append(_BTY_INDENT * depth + s)
        if re.match(r"(?i)^select\s+case\b", low):
            depth += 2
            continue
        if re.match(r"(?i)^(else)?if\b.*\bthen$", low) or (_BTY_VB_INDENT.match(low) and
                                                           not re.match(r"(?i)^(else)?if\b", low)):
            if re.match(r"(?i)^(private|public|friend)?\s*(sub|function)\b.*\bend\s+(sub|function)\s*$", low):
                continue
            if re.match(r"(?i)^(do|while)\b.*\b(loop|wend)\s*$", low):
                continue
            if re.match(r"(?i)^(private|public|dim|const)\b", low) and not re.search(
                    r"(?i)\b(sub|function|property|class|type|enum)\b", low):
                continue
            depth += 1
    return "\n".join(out).rstrip() + "\n"


def _bty_vbe(text: str) -> str:
    if "#@~^" in text:
        dec = service("vbe_decode")
        if dec is None:
            return text
        try:
            text = dec(text)
        except Exception:  # noqa: BLE001
            return text
    return _bty_vb(text)


# --- Batch -----------------------------------------------------------------------------

def _bty_bat(text: str) -> str:
    """One command per line with variables resolved (via bat_expand), block indentation."""
    resolved = None
    exp = service("bat_expand")
    if exp is not None:
        with contextlib.suppress(Exception):
            resolved = exp(text)
    if not resolved or not resolved.strip():
        lines: list[str] = []
        for line in text.replace("\r\n", "\n").split("\n"):
            parts, cur, q = [], [], False
            i = 0
            while i < len(line):
                c = line[i]
                if c == "^" and i + 1 < len(line):
                    cur.append(line[i:i + 2])
                    i += 2
                    continue
                if c == '"':
                    q = not q
                if c == "&" and not q:
                    parts.append("".join(cur))
                    cur = []
                    i += 2 if line[i + 1:i + 2] == "&" else 1
                    continue
                cur.append(c)
                i += 1
            parts.append("".join(cur))
            lines.extend(p.strip() for p in parts if p.strip())
        resolved = "\n".join(lines)
    out: list[str] = []
    depth = 0
    for line in resolved.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if not s:
            continue
        if s.startswith(")"):
            depth = max(0, depth - 1)
        out.append(_BTY_INDENT * depth + s)
        if s.endswith("("):
            depth += 1
    return "\r\n".join(out) + "\r\n"


# --- HTA / WSF -------------------------------------------------------------------------

_BTY_SCRIPT_RX = re.compile(r"(?is)(<script\b[^>]*>)(.*?)(</script\s*>)")


def _bty_markup(text: str) -> str:
    """Format each embedded <script> block per its language; markup is kept."""
    def rep(m: re.Match) -> str:
        tag, body, end = m.group(1), m.group(2), m.group(3)
        lm = re.search(r"(?i)\blanguage\s*=\s*[\"']?([\w.]+)", tag) or \
            re.search(r"(?i)\btype\s*=\s*[\"']?[\w/]*?(vbscript|javascript|jscript)", tag)
        lang = (lm.group(1).lower() if lm else "jscript")
        cdata = re.fullmatch(r"(?s)(\s*<!\[CDATA\[)(.*?)(\]\]>\s*)", body)
        inner = cdata.group(2) if cdata else body
        if "vbs" in lang or "vbscript" in lang:
            fmt = _bty_vbe(inner) if "encode" in lang else _bty_vb(inner)
        elif "encode" in lang:
            fmt = _bty_jse(inner)
        else:
            fmt = _bty_js(inner)
        fmt = "\n" + fmt.rstrip() + "\n"
        if cdata:
            fmt = cdata.group(1).rstrip() + fmt + "]]>\n"
        return tag + fmt + end

    try:
        return _BTY_SCRIPT_RX.sub(rep, text)
    except (re.error, RecursionError):
        return text


# --- random identifier renaming ------------------------------------------------------
#
# After Chai et al., "Invoke-Deobfuscation" (DSN 2022, section III-C): join every
# variable and function name; when the vowel ratio of the letters falls outside
# 32-42% or letters are under 10% of the characters, the names are random and are
# renamed in first-seen order to var1.., func1...  Deterministic, no AI (the
# optional AI renaming in SPEC stays separate), and it makes YARA candidates built
# from the final script stable across re-obfuscated variants.

_BTY_PS_AUTO = {
    "_", "args", "input", "this", "null", "true", "false", "psitem", "host", "error", "matches",
    "executioncontext", "myinvocation", "pshome", "shellid", "lastexitcode", "ofs", "foreach",
    "switch", "psscriptroot", "pscommandpath", "psboundparameters", "pscmdlet", "psversiontable",
    "profile", "pid", "home", "sender", "eventargs", "event", "stacktrace", "nestedpromptlevel",
}
_BTY_VOWELS = set("aeiouAEIOU")


def _bty_names_random(names: list[str]) -> bool:
    joined = "".join(names)
    if len(names) < 4 or len(joined) < 24:
        return False
    letters = [c for c in joined if c.isalpha()]
    if len(letters) < 0.10 * len(joined):
        return True
    vr = sum(c in _BTY_VOWELS for c in letters) / max(1, len(letters))
    return not 0.32 <= vr <= 0.42


def _bty_first_seen(pairs: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
    """``[(kind, name)]`` in order -> new names (case-insensitive keys)."""
    out: dict[tuple[str, str], str] = {}
    n = {"var": 0, "func": 0}
    for kind, name in pairs:
        key = (kind, name.lower())
        if key not in out:
            n[kind] += 1
            out[key] = f"{kind}{n[kind]}"
    return out


def _bty_sub_code(segs: list[tuple[str, str]], fn: Callable[[str], str],
                  lit_fn: Callable[[str], str] | None = None) -> str:
    return "".join(fn(t) if k == "code" else (lit_fn(t) if lit_fn else t) for k, t in segs)


def _bty_rename_ps(text: str) -> str:
    segs = _bty_ps_segments(text)
    pairs: list[tuple[str, str]] = []
    var_rx = re.compile(r"\$(?:\{(?P<b>[^}]{1,64})\}|(?:(?P<sc>script|global|local|private):)?(?P<n>\w+))")
    for k, t in segs:
        if k == "code" or t.startswith('"'):
            for m in var_rx.finditer(t):
                name = m.group("b") or m.group("n")
                if ":" in name or name.lower() in _BTY_PS_AUTO or name.lower().endswith("preference"):
                    continue
                pairs.append(("var", name))
            if k == "code":
                pairs += [("func", m.group(1)) for m in
                          re.finditer(r"(?i)\bfunction\s+([A-Za-z_][\w\-]*)", t)]
    if not _bty_names_random([n for _, n in pairs]):
        return text
    new = _bty_first_seen(pairs)
    funcs = {k[1]: v for k, v in new.items() if k[0] == "func"}

    def vars_(t: str) -> str:
        def rep(m: re.Match) -> str:
            name = (m.group("b") or m.group("n"))
            v = new.get(("var", name.lower()))
            if v is None:
                return m.group(0)
            return "$" + (m.group("sc") + ":" if m.group("sc") else "") + v
        return var_rx.sub(rep, t)

    def code(t: str) -> str:
        t = vars_(t)
        if funcs:
            t = re.sub(r"(?<![\w$.\-])([A-Za-z_][\w\-]*)(?![\w\-])",
                       lambda m: funcs.get(m.group(1).lower(), m.group(1)), t)
        return t
    return _bty_sub_code(segs, code, lambda t: vars_(t) if t.startswith('"') else t)


_BTY_JS_SEG = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`")


def _bty_js_segments(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    last = 0
    for m in _BTY_JS_SEG.finditer(text):
        out.append(("code", text[last:m.start()]))
        out.append(("lit", m.group(0)))
        last = m.end()
    out.append(("code", text[last:]))
    return out


def _bty_rename_js(text: str) -> str:
    segs = _bty_js_segments(text)
    pairs: list[tuple[str, str]] = []
    for k, t in segs:
        if k != "code":
            continue
        for m in re.finditer(r"\b(var|let|const|function)\s+([A-Za-z_$][\w$]*(?:\s*(?:=[^,;]*)?,\s*"
                             r"[A-Za-z_$][\w$]*)*)", t):
            if m.group(1) == "function":
                pairs.append(("func", m.group(2).split()[0]))
                pm = re.match(r"\s*\(([^)]*)\)", t[m.end():])
                if pm:
                    pairs += [("var", a.strip()) for a in pm.group(1).split(",")
                              if re.fullmatch(r"[A-Za-z_$][\w$]*", a.strip())]
                continue
            for part in m.group(2).split(","):
                nm = re.match(r"\s*([A-Za-z_$][\w$]*)", part)
                if nm:
                    pairs.append(("var", nm.group(1)))
    if not _bty_names_random([n for _, n in pairs]):
        return text
    seen: dict[str, str] = {}
    n = {"var": 0, "func": 0}
    for kind, name in pairs:                       # JS names are case-sensitive
        if name not in seen:
            n[kind] += 1
            seen[name] = f"{kind}{n[kind]}"
    rx = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$])")
    return _bty_sub_code(segs, lambda t: rx.sub(lambda m: seen.get(m.group(1), m.group(1)), t))


def _bty_vb_segments(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    last = 0
    for m in re.finditer(r'(?im)"(?:[^"\n]|"")*"|\'[^\n]*|^[ \t]*rem\b[^\n]*', text):
        out.append(("code", text[last:m.start()]))
        out.append(("lit", m.group(0)))
        last = m.end()
    out.append(("code", text[last:]))
    return out


def _bty_rename_vb(text: str) -> str:
    segs = _bty_vb_segments(text)
    pairs: list[tuple[str, str]] = []
    for k, t in segs:
        if k != "code":
            continue
        for m in re.finditer(r"(?im)\b(dim|const|private|public|redim)\s+(?:preserve\s+)?"
                             r"([A-Za-z]\w*(?:\([^)]*\))?(?:\s*,\s*[A-Za-z]\w*(?:\([^)]*\))?)*)", t):
            for part in m.group(2).split(","):
                nm = re.match(r"\s*([A-Za-z]\w*)", part)
                if nm and nm.group(1).lower() not in ("sub", "function", "const"):
                    pairs.append(("var", nm.group(1)))
        pairs += [("func", m.group(1)) for m in
                  re.finditer(r"(?im)\b(?:sub|function)\s+([A-Za-z]\w*)", t)
                  if m.group(1).lower() not in ("main",)]
        pairs += [("var", m.group(1)) for m in
                  re.finditer(r"(?im)^[ \t]*(?:set[ \t]+)?([A-Za-z]\w*)[ \t]*=(?!=)", t)
                  if m.group(1).lower() not in ("set", "let", "dim", "const")]
    if not _bty_names_random([n for _, n in pairs]):
        return text
    new = {k[1]: v for k, v in _bty_first_seen(pairs).items()}
    rx = re.compile(r"(?<![\w.])([A-Za-z]\w*)(?!\w)")
    return _bty_sub_code(segs, lambda t: rx.sub(lambda m: new.get(m.group(1).lower(), m.group(1)), t))


def _bty_rename_bat(text: str) -> str:
    names = [m.group(1) for m in re.finditer(r'(?im)\bset\s+(?:/a\s+)?"?([A-Za-z_][\w#$@.]*)\s*[+\-*/]?=', text)]
    if not _bty_names_random(names):
        return text
    new = {k[1]: v for k, v in _bty_first_seen([("var", n) for n in names]).items()}
    alt = "|".join(sorted((re.escape(n) for n in new), key=len, reverse=True))
    if not alt:
        return text

    def rep(m: re.Match) -> str:
        return m.group(1) + new[m.group(2).lower()] + m.group(3)
    text = re.sub(r"(?i)([%!])(" + alt + r")([%!:])", rep, text)
    text = re.sub(r'(?i)(\bset\s+(?:/a\s+)?"?)(' + alt + r')(\s*[+\-*/]?=)', rep, text)
    return re.sub(r"(?i)(\bdefined\s+)(" + alt + r")(\b)", rep, text)


_BTY_RENAMERS: dict[str, Callable[[str], str]] = {
    "powershell": _bty_rename_ps, "jscript": _bty_rename_js, "jse": _bty_rename_js,
    "vbscript": _bty_rename_vb, "vba": _bty_rename_vb, "vbe": _bty_rename_vb, "batch": _bty_rename_bat,
}


def rename_identifiers(text: str, lang: str) -> str:
    """Rename random-looking variable/function names (no-op for natural names)."""
    fn = _BTY_RENAMERS.get((lang or "").lower())
    if fn is None or not text or len(text) > LIMITS["max_regex_input"]:
        return text
    try:
        return fn(text)
    except (re.error, RecursionError, KeyError, ValueError):
        return text


_BTY_FUNCS: dict[str, Callable[[str], str]] = {
    "powershell": _bty_ps, "jscript": _bty_js, "jse": _bty_jse, "vbscript": _bty_vb,
    "vba": _bty_vb, "vbe": _bty_vbe, "batch": _bty_bat, "hta": _bty_markup, "wsf": _bty_markup,
}


@provide("beautify")
def beautify(text: str, lang: str) -> str:
    """Beautify ``text`` for ``lang``; never raises (returns the input on failure)."""
    fn = _BTY_FUNCS.get((lang or "").lower())
    if fn is None or not text or len(text) > LIMITS["max_regex_input"]:
        return text
    try:
        out = fn(text)
    except (Exception, RecursionError):  # noqa: BLE001 - formatting must never break a report
        return text
    if not out or not out.strip():
        return text
    return rename_identifiers(out, lang)


def _bty_register(lang: str) -> None:
    beautifier(lang)(lambda text, _l=lang: beautify(text, _l))


for _bty_lang in _BTY_FUNCS:
    _bty_register(_bty_lang)


# --- selftests -------------------------------------------------------------------------

@selftest("beautifiers: powershell / js / vbs / batch / hta", "scripts")
def _st_beautify() -> None:
    ps = beautify("function f{param($a);if($a){wRiTe-hOsT 'x';$b=1}else{Write-Host \"{;}\"}};f 1", "powershell")
    lines = ps.splitlines()
    assert "function f {" in ps.replace("f{", "f {") or lines[0].startswith("function f"), ps
    assert any(ln.startswith(_BTY_INDENT + "param") for ln in lines), ps
    assert any("} else {" in ln or ln.strip().startswith("} else") for ln in lines), ps
    assert '"{;}"' in ps, ps                       # braces inside strings untouched
    if service("ps_normalize") is not None:
        assert "Write-Host 'x'" in ps, ps
    assert "foreach" in beautify("1..3 | % { $_ }", "powershell") or "%" in \
        beautify("1..3 | % { $_ }", "powershell")
    if optional_import("jsbeautifier") is not None:
        js = beautify("function a(){var x=1;if(x){WScript.Echo('hello')}}", "jscript")
        assert "\n    var x = 1;" in js, js
    vb = beautify('Sub X()\nIf 1 Then\nMsgBox "hello"\nElse\nMsgBox "x"\nEnd If\n'
                  'For i = 1 To 2\nDim a : a = i\nNext\nSelect Case 1\nCase 1\nMsgBox 1\nEnd Select\nEnd Sub\n', "vbscript")
    assert '        MsgBox "hello"' in vb and "    End If" in vb and "            MsgBox 1" in vb, vb
    assert "        a = i" in vb, vb
    bat = beautify("@echo off & set a=hel& call echo %%a%%lo", "batch")
    assert "echo hello" in bat.lower(), bat
    hta = beautify('<html><script language="VBScript">Sub A()\nMsgBox "hello"\nEnd Sub</script></html>', "hta")
    assert '    MsgBox "hello"' in hta and hta.startswith("<html>"), hta
    assert beautify("x", "unknownlang") == "x"
    assert REG.beautifiers.get("powershell") is not None


@selftest("beautifiers: random identifiers renamed (DSN'22 vowel-ratio rule)", "scripts")
def _st_beautify_rename() -> None:
    ps = ("$xqzvbnk = 'Write-Host'\n$pqrtzkw = '\"hello\"'\nfunction zxcvbnmq { param($wmncxzr) "
          "Write-Host \"$wmncxzr\" }\nzxcvbnmq ($xqzvbnk + $pqrtzkw)\n")
    out = rename_identifiers(ps, "powershell")
    assert "$var1 = 'Write-Host'" in out and "$var2" in out and "func1 ($var1 + $var2)" in out, out
    assert '"$var3"' in out and "'\"hello\"'" in out, out          # strings: only $refs inside "..."
    natural = ("$client = 'a'\n$address = 'b'\n$content = 'c'\nfunction Get-Value { param($name) $name }\n"
               "Get-Value $client\n")
    assert rename_identifiers(natural, "powershell") == natural
    js = "var qwrtzx = 1, pkdfgh = 2; function zxcvbn(mnbvcx) { return qwrtzx + 'qwrtzx'; } zxcvbn(pkdfgh);"
    jo = rename_identifiers(js, "jscript")
    assert "var var1 = 1, var2 = 2" in jo and "func1(var2)" in jo and "'qwrtzx'" in jo, jo
    vb = 'Dim qwrtzx, pkdfgh\nqwrtzx = "qwrtzx"\nbvcxzq = 1\nSub zxcvbn()\nMsgBox qwrtzx & pkdfgh\nEnd Sub\nzxcvbn\n'
    vo = rename_identifiers(vb, "vbscript")
    assert "Dim var1, var2" in vo and 'var1 = "qwrtzx"' in vo and "Sub func1()" in vo, vo
    bat = "set qwrtzx=echo\nset pkdfgh=hel\nset zxcvbn=lo\nset mnbvcxz=x\n%qwrtzx% %pkdfgh%%zxcvbn%\n"
    bo = rename_identifiers(bat, "batch")
    assert "set var1=echo" in bo and "%var1% %var2%%var3%" in bo, bo
    assert rename_identifiers("x", "nolang") == "x"
