# =============================================================================
# RECIPES  (self-improving local recipe library: op-DSL interpreter, fingerprints,
#           lifecycle candidate -> active, golden tests + regression, plugin isolation,
#           recipe-tier engine, detection recipes, pack import/export)
# =============================================================================
#
# Layout
#   built-in (read-only):  BUILTIN_RECIPES_DIR/<id>/recipe.json, SKILL.md, tests/
#   learned:               data_dir()/recipes/<id>/recipe.json        (current version)
#                                               versions/v<N>.json   (every version, plugins inline)
#                                               SKILL.md, plugin.py, plugins/<name>.py
#                                               tests/<case>.json    (defanged golden pairs, base64)
#   runtime state:         data_dir()/recipes/_state.json  (stats, built-in status overrides)
#
# Golden test case formats
#   * ``<case>.in`` (+ optional ``<case>.out`` exact output, + optional ``<case>.json`` meta)
#   * ``<case>.json`` alone with ``input`` / ``input_b64`` and ``expected`` / ``expected_b64``
#   meta keys: contains, not_contains, match (bool), document (dict), lang, requires, note.
#
# Regex safety: every regex is length-checked, compiled, statically screened for nested
# unbounded quantifiers (catastrophic backtracking) and applied to size-capped input from a
# worker thread with a timeout.  NOTE: CPython's ``re`` holds the GIL during a match, so the
# thread timeout only bounds Python-level work; the static screen + input cap is the real
# guard against ReDoS.
import ast
import functools
import shlex
import types
import weakref

RECIPE_SCHEMA_VERSION = 1


class RecipeError(Exception):
    """A recipe step failed (bad input, limit hit, missing service, timeout)."""


_RCP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_RCP_PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_RCP_STATUSES = ("candidate", "active", "disabled")
_RCP_TYPES = ("decode", "detection")
_RCP_PERSIST_KEYS = (
    "id", "name", "version", "status", "type", "tags", "languages", "fingerprint", "steps",
    "expect", "technique", "provenance", "confidence", "stats", "description", "attack",
    "created", "updated", "approved_at", "approved_version", "approved_by", "plugin_approved",
    "disabled_at", "schema",
)
_RCP_INLINE_KEYS = ("plugins", "plugin_code", "skill", "tests")
_RCP_PRESENTATION_KEYS = (
    "builtin", "source", "dir", "versions", "tests_info", "skill_md", "plugin_sources",
    "active_version", "has_plugin", "test_count", "path", "history", "classification", "expected",
)
_RCP_FP_KEYS = ("regex_all", "regex_any", "doc_all", "doc_any", "combine", "min_entropy",
                "max_entropy", "min_size", "max_size", "fingerprints", "structure")
_RCP_MAX_STEPS = 32
_RCP_MAX_REGEX_LEN = 2000
_RCP_MAX_REGEXES = 24
_RCP_REGEX_TIMEOUT_S = 2.0
_RCP_FP_INPUT_CAP = 1 << 20
_RCP_MAX_TEXT_ARG = 20000
_RCP_AI_PROMPT_TOKENS = 600     # system prompt + op-DSL instructions an AI call would need
_RCP_AI_REPLY_TOKENS = 450      # typical recipe-JSON answer
_RCP_LOCK = threading.RLock()
_RCP_SESSION: "collections.OrderedDict[str, set[str]]" = collections.OrderedDict()
_RCP_CTX_REFS: "weakref.WeakValueDictionary[str, Any]" = weakref.WeakValueDictionary()
_RCP_BUILTIN_CACHE: dict[str, Any] = {"key": None, "recipes": []}

#: binref units a recipe may never use (process execution, local file / clipboard access, sinks)
_RCP_BINREF_DENY = {"run", "ef", "emit", "dump", "d2p", "iemap", "peek"}
_RCP_BINREF_BAD_ARG = re.compile(r"(?i)(?:^|[^a-z0-9])(?:read|readfrom|env):")
_RCP_PATHLIKE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|/[A-Za-z]|~|\.\.?[\\/])|\.\.[\\/]")


def _rcp_log() -> logging.Logger:
    return get_logger("npa.recipes")


# --- paths / state -------------------------------------------------------------------

def _rcp_builtin_dir() -> Path | None:
    """Locate ``builtin_recipes/`` (env override, next to the script, or a parent folder)."""
    cands: list[Path] = []
    env = os.environ.get("NPA_BUILTIN_RECIPES_DIR")
    if env:
        cands.append(Path(env))
    cands.append(BUILTIN_RECIPES_DIR)
    cands.extend(p / "builtin_recipes" for p in list(SCRIPT_PATH.parents)[:4])
    for c in cands:
        with contextlib.suppress(OSError):
            if c.is_dir():
                return c
    return None


def _rcp_learned_root() -> Path:
    root = data_dir() / "recipes"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _rcp_json_write(path: Path, obj: Any) -> None:
    atomic_write(path, json.dumps(obj, indent=2, ensure_ascii=False, default=str).encode("utf-8"))


def _rcp_json_read(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _rcp_state_load() -> dict:
    st = _rcp_json_read(_rcp_learned_root() / "_state.json")
    if not isinstance(st, dict):
        st = {}
    st.setdefault("stats", {})
    st.setdefault("builtin_status", {})
    return st


def _rcp_state_save(st: dict) -> None:
    _rcp_json_write(_rcp_learned_root() / "_state.json", st)


def _rcp_stat(rid: str, hits: int = 0, successes: int = 0, tokens_saved: int = 0) -> None:
    """Update a recipe's usage counters (thread-safe, persisted)."""
    with _RCP_LOCK:
        try:
            st = _rcp_state_load()
            s = st["stats"].setdefault(rid, {"hits": 0, "successes": 0, "tokens_saved": 0})
            s["hits"] = int(s.get("hits", 0)) + hits
            s["successes"] = int(s.get("successes", 0)) + successes
            s["tokens_saved"] = int(s.get("tokens_saved", 0)) + tokens_saved
            s["last_used"] = now_iso()
            _rcp_state_save(st)
        except OSError as exc:
            _rcp_log().warning("recipe stats not saved: %s", exc)


# --- loading ---------------------------------------------------------------------------

def _rcp_load_builtins() -> list[dict]:
    """Read every built-in recipe (cached by file mtimes)."""
    root = _rcp_builtin_dir()
    if root is None:
        return []
    files = sorted(root.glob("*/recipe.json"))
    key = (str(root), tuple((str(f), f.stat().st_mtime_ns) for f in files))
    with _RCP_LOCK:
        if _RCP_BUILTIN_CACHE["key"] == key:
            return [copy.deepcopy(r) for r in _RCP_BUILTIN_CACHE["recipes"]]
        out = []
        for f in files:
            r = _rcp_json_read(f)
            if not isinstance(r, dict):
                _rcp_log().warning("invalid built-in recipe %s", f)
                continue
            r.setdefault("id", f.parent.name)
            r["status"] = "active"
            r["_builtin"] = True
            r["_dir"] = str(f.parent)
            out.append(r)
        _RCP_BUILTIN_CACHE.update(key=key, recipes=out)
        return [copy.deepcopy(r) for r in out]


def _rcp_load_learned() -> list[dict]:
    out = []
    root = _rcp_learned_root()
    for d in sorted(root.iterdir()):
        if not d.is_dir() or d.name.startswith(("_", ".")):
            continue
        r = _rcp_json_read(d / "recipe.json")
        if not isinstance(r, dict) or not r.get("id"):
            continue
        r["_builtin"] = False
        r["_dir"] = str(d)
        out.append(r)
    return out


def _rcp_all(include_disabled: bool = True) -> list[dict]:
    """Built-in + learned recipes with stats/status overrides merged."""
    st = _rcp_state_load()
    res = []
    learned = _rcp_load_learned()
    learned_ids = {r["id"] for r in learned}
    for r in _rcp_load_builtins():
        if r["id"] in learned_ids:
            continue
        r["status"] = st["builtin_status"].get(r["id"], "active")
        res.append(r)
    res.extend(learned)
    for r in res:
        r["stats"] = dict({"hits": 0, "successes": 0, "tokens_saved": 0},
                          **st["stats"].get(r["id"], {}))
        r.setdefault("type", "decode")
        r.setdefault("version", 1)
    if not include_disabled:
        res = [r for r in res if r.get("status") != "disabled"]
    return res


def _rcp_find(rid: str) -> dict | None:
    return next((r for r in _rcp_all() if r.get("id") == rid), None)


def _rcp_versions(r: dict) -> list[int]:
    d = r.get("_dir")
    if not d or r.get("_builtin"):
        return [int(r.get("version", 1))]
    vs = []
    for f in (Path(d) / "versions").glob("v*.json"):
        with contextlib.suppress(ValueError):
            vs.append(int(f.stem[1:]))
    return sorted(vs) or [int(r.get("version", 1))]


def _rcp_snapshot(r: dict, version: int) -> dict | None:
    d = r.get("_dir")
    if not d:
        return None
    snap = _rcp_json_read(Path(d) / "versions" / f"v{version}.json")
    if not isinstance(snap, dict):
        return None
    snap["_dir"] = d
    snap["_builtin"] = False
    snap["stats"] = r.get("stats", {})
    return snap


def _rcp_effective(r: dict, session_ids: set[str]) -> dict | None:
    """Version of ``r`` the engine may use automatically, or None."""
    st = r.get("status")
    if st == "disabled":
        return None
    if st == "active":
        return r
    if st == "candidate":
        if r.get("id") in session_ids:
            return r
        av = r.get("approved_version")
        if isinstance(av, int) and av != r.get("version"):
            snap = _rcp_snapshot(r, av)
            if snap and snap.get("status") == "active":
                return snap
    return None


def _rcp_order(pool: list[dict]) -> list[dict]:
    """Dispatch order: learned before built-in, then confidence, then id."""
    return sorted(pool, key=lambda r: (1 if r.get("_builtin") else 0,
                                       -float(r.get("confidence") or 0.5), str(r.get("id"))))


def _rcp_plugin_names(r: dict) -> list[str]:
    return [s.get("name") or "plugin" for s in r.get("steps") or []
            if isinstance(s, dict) and s.get("op") == "plugin"]


def _rcp_plugin_source(r: dict, name: str) -> str | None:
    inline = r.get("plugins")
    if isinstance(inline, dict) and isinstance(inline.get(name), str):
        return inline[name]
    if isinstance(r.get("plugin_code"), str) and (name == "plugin" or not inline):
        return r["plugin_code"]
    d = r.get("_dir")
    if d and _RCP_PLUGIN_NAME_RE.match(name or ""):
        p = Path(d) / ("plugin.py" if name == "plugin" else f"plugins/{name}.py")
        with contextlib.suppress(OSError):
            if p.is_file():
                return p.read_text(encoding="utf-8")
    return None


def _rcp_all_plugin_sources(r: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(r.get("plugins"), dict):
        out.update({k: v for k, v in r["plugins"].items() if isinstance(v, str)})
    if isinstance(r.get("plugin_code"), str):
        out.setdefault("plugin", r["plugin_code"])
    d = r.get("_dir")
    if d:
        p = Path(d)
        if (p / "plugin.py").is_file():
            out.setdefault("plugin", (p / "plugin.py").read_text(encoding="utf-8"))
        for f in sorted((p / "plugins").glob("*.py")):
            out.setdefault(f.stem, f.read_text(encoding="utf-8"))
    for n in _rcp_plugin_names(r):
        src = _rcp_plugin_source(r, n)
        if src is not None:
            out.setdefault(n, src)
    return out


def _rcp_plugins_approved(r: dict) -> bool:
    names = _rcp_plugin_names(r)
    if not names:
        return True
    appr = r.get("plugin_approved") or {}
    for n in names:
        src = _rcp_plugin_source(r, n)
        if src is None or appr.get(n) != sha256_hex(src.encode("utf-8")):
            return False
    return True


def _rcp_public(r: dict, full: bool = False) -> dict:
    """Recipe as returned to callers: persisted keys + presentation info."""
    out = {k: copy.deepcopy(v) for k, v in r.items() if not k.startswith("_") and k not in _RCP_INLINE_KEYS}
    out["builtin"] = bool(r.get("_builtin"))
    out["source"] = "builtin" if r.get("_builtin") else "learned"
    out["versions"] = _rcp_versions(r)
    out["active_version"] = (r.get("version") if r.get("status") == "active"
                             else r.get("approved_version") if r.get("status") == "candidate" else None)
    out["has_plugin"] = bool(_rcp_plugin_names(r))
    tests = _rcp_load_tests(r)
    out["test_count"] = len(tests)
    if full:
        d = r.get("_dir")
        skill = ""
        if d and (Path(d) / "SKILL.md").is_file():
            skill = (Path(d) / "SKILL.md").read_text(encoding="utf-8", errors="replace")
        elif isinstance(r.get("skill"), str):
            skill = r["skill"]
        out["skill_md"] = skill
        out["plugin_sources"] = _rcp_all_plugin_sources(r)
        out["tests_info"] = [{"name": t["name"], "size": len(t["input"]),
                              "input_preview": _rcp_defang_text(decode_text(t["input"][:600]))[:400],
                              "expected_preview": (_rcp_defang_text(decode_text(t["expected"][:600]))[:400]
                                                   if t["expected"] is not None else None),
                              "contains": t["contains"], "match": t["match"],
                              "requires": t["requires"]} for t in tests]
        hist = []
        for v in out["versions"]:
            snap = _rcp_snapshot(r, v) if not r.get("_builtin") else r
            if snap:
                hist.append({"version": v, "status": snap.get("status"),
                             "updated": snap.get("updated") or snap.get("created"),
                             "approved_at": snap.get("approved_at"),
                             "steps": snap.get("steps"), "fingerprint": snap.get("fingerprint")})
        out["history"] = hist
    return out


# --- golden tests ------------------------------------------------------------------------

def _rcp_b64d(s: Any) -> bytes | None:
    if not isinstance(s, str):
        return None
    try:
        return base64.b64decode(s, validate=False)
    except (binascii.Error, ValueError):
        return None


def _rcp_strs(v: Any) -> list[str]:
    return [str(x) for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _rcp_norm_case(d: dict, name: str = "case") -> dict | None:
    """Normalise a test-case dict (inline or JSON file) to the internal shape."""
    if not isinstance(d, dict):
        return None
    inp = _rcp_b64d(d.get("input_b64"))
    if inp is None and isinstance(d.get("input"), str):
        inp = d["input"].encode("utf-8")
    if inp is None and isinstance(d.get("input"), (bytes, bytearray)):
        inp = bytes(d["input"])
    if inp is None:
        inp = b""
    exp = _rcp_b64d(d.get("expected_b64"))
    if exp is None and isinstance(d.get("expected"), str):
        exp = d["expected"].encode("utf-8")
    if exp is None and isinstance(d.get("expected"), (bytes, bytearray)):
        exp = bytes(d["expected"])
    return {"name": str(d.get("name") or name)[:80], "input": inp, "expected": exp,
            "contains": _rcp_strs(d.get("contains")), "not_contains": _rcp_strs(d.get("not_contains")),
            "match": bool(d.get("match", True)),
            "document": d.get("document") if isinstance(d.get("document"), dict) else None,
            "lang": d.get("lang") if isinstance(d.get("lang"), str) else None,
            "requires": _rcp_strs(d.get("requires"))}


def _rcp_load_tests(r: dict) -> list[dict]:
    """Golden cases of a recipe (files in its tests/ folder plus inline ``tests``)."""
    cases: list[dict] = []
    inline = r.get("tests") if isinstance(r.get("tests"), list) else []
    for i, t in enumerate(inline):
        c = _rcp_norm_case(t, f"inline_{i + 1}")
        if c:
            cases.append(c)
    d = r.get("_dir")
    if not d:
        return cases
    tdir = Path(d) / "tests"
    if not tdir.is_dir():
        return cases
    stems = sorted({p.stem for p in tdir.iterdir() if p.suffix in (".in", ".json")})
    for stem in stems:
        try:
            meta: dict = {}
            jp = tdir / f"{stem}.json"
            if jp.is_file():
                meta = _rcp_json_read(jp) or {}
            ip = tdir / f"{stem}.in"
            if ip.is_file():
                meta = dict(meta)
                meta.pop("input", None)
                meta["input_b64"] = base64.b64encode(ip.read_bytes()).decode()
                op = tdir / f"{stem}.out"
                if op.is_file():
                    meta["expected_b64"] = base64.b64encode(op.read_bytes()).decode()
            elif not ("input" in meta or "input_b64" in meta):
                continue
            c = _rcp_norm_case(meta, stem)
            if c:
                cases.append(c)
        except OSError as exc:
            _rcp_log().warning("bad test case %s/%s: %s", d, stem, exc)
    return cases


_RCP_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>()]{1,2000}")


def _rcp_defang_text(s: str) -> str:
    """Defang URLs in free text (golden previews are stored defanged)."""
    return _RCP_URL_RE.sub(lambda m: defang(m.group(0), "url"), s)


def _rcp_write_case(rdir: Path, name: str, inp: bytes, expected: bytes | None = None, **meta: Any) -> str:
    tdir = rdir / "tests"
    tdir.mkdir(parents=True, exist_ok=True)
    base = re.sub(r"[^a-z0-9_]+", "_", (name or "golden").lower()).strip("_")[:40] or "golden"
    stem, n = base, 1
    while (tdir / f"{stem}.json").exists() or (tdir / f"{stem}.in").exists():
        n += 1
        stem = f"{base}_{n}"
    obj: dict[str, Any] = {"name": stem, "input_b64": base64.b64encode(inp).decode(),
                           "input_preview": _rcp_defang_text(decode_text(inp[:800]))[:500],
                           "created": now_iso()}
    if expected is not None:
        obj["expected_b64"] = base64.b64encode(expected).decode()
        obj["expected_preview"] = _rcp_defang_text(decode_text(expected[:800]))[:500]
    obj.update({k: v for k, v in meta.items() if v is not None})
    _rcp_json_write(tdir / f"{stem}.json", obj)
    return stem


# --- bounded regex ---------------------------------------------------------------------

@functools.lru_cache(maxsize=4096)
def _rcp_compile(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


class _RcpWorker:
    """Reusable daemon worker thread for bounded regex work (abandoned if it times out)."""

    def __init__(self) -> None:
        self.jobs: "queue.Queue[tuple[Callable[[], Any], dict, threading.Event]]" = queue.Queue()
        threading.Thread(target=self._loop, name="npa-recipe-regex", daemon=True).start()

    def _loop(self) -> None:
        while True:
            fn, box, done = self.jobs.get()
            try:
                box["v"] = fn()
            except BaseException as exc:  # noqa: BLE001 - re-raised in the caller
                box["e"] = exc
            done.set()


_RCP_IDLE_WORKERS: list[_RcpWorker] = []


def _rcp_bounded(fn: Callable[[], Any], timeout_s: float = _RCP_REGEX_TIMEOUT_S) -> Any:
    """Run ``fn`` on a worker thread and give up after ``timeout_s``.

    Workers are reused; one that times out is abandoned (it finishes in the background).
    """
    with _RCP_LOCK:
        worker = _RCP_IDLE_WORKERS.pop() if _RCP_IDLE_WORKERS else None
    if worker is None:
        worker = _RcpWorker()
    box: dict[str, Any] = {}
    done = threading.Event()
    worker.jobs.put((fn, box, done))
    if not done.wait(timeout_s):
        raise RecipeError(f"regex timed out after {timeout_s}s")
    with _RCP_LOCK:
        if len(_RCP_IDLE_WORKERS) < 8:
            _RCP_IDLE_WORKERS.append(worker)
    if "e" in box:
        raise box["e"]
    return box.get("v")


def _rcp_regex_risk(pattern: str) -> str | None:
    """Static ReDoS screen: nested unbounded quantifiers with no separator."""
    try:
        parser = importlib.import_module("re._parser")
        consts = importlib.import_module("re._constants")
    except ImportError:
        if re.search(r"\((?:[^()\\]|\\.)*[+*]\)\s*[+*{]", pattern):
            return "nested quantifier (catastrophic backtracking risk)"
        return None
    try:
        tree = parser.parse(pattern)
    except Exception as exc:  # noqa: BLE001
        return f"cannot parse: {exc}"
    rep_ops = {consts.MAX_REPEAT, consts.MIN_REPEAT}
    big = 50

    def is_big(hi: int) -> bool:
        return hi == consts.MAXREPEAT or hi >= big

    def flatten(items: Any) -> list:
        out = []
        for it in items:
            if it[0] == consts.SUBPATTERN:
                out.extend(flatten(it[1][-1]))
            else:
                out.append(it)
        return out

    def has_big_rep(items: Any) -> bool:
        for op, av in items:
            if op in rep_ops:
                if is_big(av[1]) or has_big_rep(av[2]):
                    return True
            elif op == consts.SUBPATTERN and has_big_rep(av[-1]):
                return True
            elif op == consts.BRANCH and any(has_big_rep(alt) for alt in av[1]):
                return True
        return False

    def walk(items: Any) -> str | None:
        for op, av in items:
            subs: list = []
            if op in rep_ops:
                _lo, hi, body = av
                if is_big(hi):
                    flat = flatten(body)
                    if len(flat) == 1 and flat[0][0] == consts.BRANCH:
                        alts = [flatten(a) for a in flat[0][1][1]]
                    else:
                        alts = [flat]
                    for alt in alts:
                        if alt and has_big_rep(alt) and all(x[0] in rep_ops or x[0] == consts.AT for x in alt):
                            return "nested unbounded quantifier (catastrophic backtracking risk)"
                subs = [body]
            elif op == consts.SUBPATTERN:
                subs = [av[-1]]
            elif op == consts.BRANCH:
                subs = list(av[1])
            elif op in (consts.ASSERT, consts.ASSERT_NOT):
                subs = [av[1]]
            for s in subs:
                r = walk(s)
                if r:
                    return r
        return None

    return walk(list(tree))


def _rcp_regex_errors(pattern: Any, where: str) -> list[str]:
    if not isinstance(pattern, str) or not pattern:
        return [f"{where}: regex must be a non-empty string"]
    if len(pattern) > _RCP_MAX_REGEX_LEN:
        return [f"{where}: regex longer than {_RCP_MAX_REGEX_LEN} characters"]
    try:
        _rcp_compile(pattern)
    except re.error as exc:
        return [f"{where}: regex does not compile: {exc}"]
    risk = _rcp_regex_risk(pattern)
    return [f"{where}: {risk}"] if risk else []


def _rcp_flags(s: Any) -> int:
    f = 0
    for ch in str(s or ""):
        f |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}.get(ch.lower(), 0)
    return f


# --- op-DSL ---------------------------------------------------------------------------------

_RCP_OPS: dict[str, dict] = {}


def _rcp_op(name: str, args: dict | None = None, svc: str | None = None) -> Callable:
    """Register a DSL op ``fn(data: bytes, step: dict, recipe: dict) -> bytes``.

    ``args`` maps arg name -> (allowed types tuple, required flag).
    """
    def deco(fn: Callable) -> Callable:
        _RCP_OPS[name] = {"fn": fn, "args": args or {}, "service": svc}
        return fn
    return deco


def _rcp_text(data: bytes) -> str:
    return decode_text(data)


def _rcp_ascii(data: bytes) -> bytes:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[:3] == b"\xef\xbb\xbf" or looks_utf16le(data):
        return decode_text(data).encode("utf-8", "replace")
    return data


def _rcp_decompress(data: bytes, wbits: int, what: str) -> bytes:
    cap = LIMITS["max_decompressed_bytes"]
    try:
        d = zlib.decompressobj(wbits)
        out = d.decompress(data, cap)
        if d.unconsumed_tail:
            raise LimitExceeded(f"{what}: decompressed size exceeds {cap} bytes")
        out += d.flush()
    except zlib.error as exc:
        raise RecipeError(f"{what}: {exc}") from exc
    if not out:
        raise RecipeError(f"{what}: empty output")
    return out


@_rcp_op("b64", {"urlsafe": ((bool,), False)})
def _rcp_op_b64(data: bytes, step: dict, recipe: dict) -> bytes:
    s = re.sub(rb"\s+", b"", _rcp_ascii(data)).strip(b"'\"")
    if step.get("urlsafe") or b"-" in s or b"_" in s:
        s = s.replace(b"-", b"+").replace(b"_", b"/")
    s = s.rstrip(b"=")
    if len(s) % 4 == 1 or not s:
        raise RecipeError("b64: input is not valid base64")
    s += b"=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RecipeError(f"b64: invalid base64 ({exc})") from exc


@_rcp_op("hex")
def _rcp_op_hex(data: bytes, step: dict, recipe: dict) -> bytes:
    s = _rcp_ascii(data).decode("latin-1")
    s = re.sub(r"(?i)0x|\\x|&h|[\s,;:\-'\"]", "", s)
    if not s or len(s) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", s):
        raise RecipeError("hex: input is not a hex string")
    return binascii.unhexlify(s)


@_rcp_op("decimal_array", {"sep": ((str,), False)})
def _rcp_op_decimal(data: bytes, step: dict, recipe: dict) -> bytes:
    s = _rcp_text(data)
    sep = step.get("sep")
    parts = [p.strip() for p in s.split(sep)] if sep else re.findall(r"-?\d+", s)
    vals = []
    for p in parts:
        if not p:
            continue
        if not re.fullmatch(r"-?\d{1,4}", p):
            raise RecipeError(f"decimal_array: not a number: {p[:20]!r}")
        v = int(p)
        if not 0 <= v <= 255:
            raise RecipeError(f"decimal_array: value out of byte range: {v}")
        vals.append(v)
    if not vals:
        raise RecipeError("decimal_array: no numbers found")
    return bytes(vals)


@_rcp_op("gunzip")
def _rcp_op_gunzip(data: bytes, step: dict, recipe: dict) -> bytes:
    return _rcp_decompress(data, 31, "gunzip")


@_rcp_op("inflate", {"raw": ((bool,), False)})
def _rcp_op_inflate(data: bytes, step: dict, recipe: dict) -> bytes:
    if step.get("raw") is False:
        return _rcp_decompress(data, 15, "inflate")
    try:
        return _rcp_decompress(data, -15, "inflate")
    except RecipeError:
        if "raw" in step:
            raise
        return _rcp_decompress(data, 47, "inflate")


@_rcp_op("zlib")
def _rcp_op_zlib(data: bytes, step: dict, recipe: dict) -> bytes:
    return _rcp_decompress(data, 15, "zlib")


def _rcp_xor_key(step: dict) -> bytes:
    if isinstance(step.get("key_hex"), str):
        h = re.sub(r"(?i)0x|\s", "", step["key_hex"])
        try:
            return binascii.unhexlify(h)
        except (binascii.Error, ValueError) as exc:
            raise RecipeError(f"xor: invalid key_hex ({exc})") from exc
    if isinstance(step.get("key"), str):
        return step["key"].encode("utf-8")
    raise RecipeError("xor: key or key_hex required")


@_rcp_op("xor", {"key": ((str,), False), "key_hex": ((str,), False)})
def _rcp_op_xor(data: bytes, step: dict, recipe: dict) -> bytes:
    key = _rcp_xor_key(step)
    if not key:
        raise RecipeError("xor: empty key")
    if not data:
        return data
    if len(key) == 1:
        return data.translate(bytes(b ^ key[0] for b in range(256)))
    k = (key * (len(data) // len(key) + 1))[: len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(k, "little")).to_bytes(len(data), "little")


@_rcp_op("rot", {"n": ((int,), True)})
def _rcp_op_rot(data: bytes, step: dict, recipe: dict) -> bytes:
    n = int(step["n"]) % 26
    lo, up = string.ascii_lowercase, string.ascii_uppercase
    table = str.maketrans(lo + up, lo[n:] + lo[:n] + up[n:] + up[:n])
    return _rcp_text(data).translate(table).encode("utf-8")


@_rcp_op("reverse")
def _rcp_op_reverse(data: bytes, step: dict, recipe: dict) -> bytes:
    try:
        return data.decode("utf-8")[::-1].encode("utf-8")
    except UnicodeDecodeError:
        if looks_utf16le(data):
            return _rcp_text(data)[::-1].encode("utf-8")
        return data[::-1]


@_rcp_op("replace", {"old": ((str,), True), "new": ((str,), True)})
def _rcp_op_replace(data: bytes, step: dict, recipe: dict) -> bytes:
    if not step["old"]:
        raise RecipeError("replace: 'old' must not be empty")
    return _rcp_text(data).replace(step["old"], step["new"]).encode("utf-8")


def _rcp_regex_input(data: bytes) -> str:
    return _rcp_text(data)[: LIMITS["max_regex_input"]]


@_rcp_op("regex_extract", {"pattern": ((str,), True), "group": ((int,), False), "join": ((str,), False),
                           "all": ((bool,), False), "flags": ((str,), False)})
def _rcp_op_regex_extract(data: bytes, step: dict, recipe: dict) -> bytes:
    pat = _rcp_compile(step["pattern"], _rcp_flags(step.get("flags")))
    text = _rcp_regex_input(data)
    group = step.get("group")
    if group is None:
        group = 1 if pat.groups else 0
    if group > pat.groups:
        raise RecipeError(f"regex_extract: pattern has no group {group}")
    if step.get("all"):
        vals = _rcp_bounded(lambda: [m.group(group) or "" for m in pat.finditer(text)])
        if not vals:
            raise RecipeError("regex_extract: no match")
        return str(step.get("join", "")).join(vals).encode("utf-8")
    m = _rcp_bounded(lambda: pat.search(text))
    if not m:
        raise RecipeError("regex_extract: no match")
    return (m.group(group) or "").encode("utf-8")


@_rcp_op("regex_sub", {"pattern": ((str,), True), "repl": ((str,), True), "count": ((int,), False),
                       "flags": ((str,), False)})
def _rcp_op_regex_sub(data: bytes, step: dict, recipe: dict) -> bytes:
    pat = _rcp_compile(step["pattern"], _rcp_flags(step.get("flags")))
    text = _rcp_regex_input(data)
    try:
        out = _rcp_bounded(lambda: pat.sub(step["repl"], text, count=int(step.get("count") or 0)))
    except (re.error, IndexError) as exc:
        raise RecipeError(f"regex_sub: bad replacement ({exc})") from exc
    return out.encode("utf-8")


@_rcp_op("utf16le")
def _rcp_op_utf16le(data: bytes, step: dict, recipe: dict) -> bytes:
    if data[:2] == b"\xff\xfe":
        data = data[2:]
    if len(data) % 2:
        data = data[:-1]
    return data.decode("utf-16-le", "replace").encode("utf-8")


@_rcp_op("strip_nulls")
def _rcp_op_strip_nulls(data: bytes, step: dict, recipe: dict) -> bytes:
    return data.replace(b"\x00", b"")


@_rcp_op("char_codes", {"base": ((int,), False), "offset": ((int,), False)})
def _rcp_op_char_codes(data: bytes, step: dict, recipe: dict) -> bytes:
    text = _rcp_text(data)
    base = int(step.get("base") or 10)
    off = int(step.get("offset") or 0)
    if base == 16:
        nums = (re.findall(r"(?i)(?:0x|&h)([0-9a-f]{1,6})\b", text)
                or re.findall(r"(?i)\b([0-9a-f]{1,6})\b", text))
    elif base == 10:
        nums = re.findall(r"\d{1,7}", text)
    else:
        raise RecipeError("char_codes: base must be 10 or 16")
    if not nums:
        raise RecipeError("char_codes: no numbers found")
    out = []
    for n in nums:
        v = int(n, base) + off
        if not 0 <= v <= 0x10FFFF:
            raise RecipeError(f"char_codes: code point out of range: {v}")
        out.append(chr(v))
    return "".join(out).encode("utf-8", "replace")


def _rcp_binref_errors(pipeline: Any) -> list[str]:
    """Check a binref pipeline: real unit names only, no dangerous units or file arguments."""
    if not isinstance(pipeline, str) or not pipeline.strip():
        return ["binref: pipeline must be a non-empty string"]
    if len(pipeline) > 4000:
        return ["binref: pipeline too long"]
    units_fn = service("binref_units")
    units = set(units_fn() or []) if units_fn else set()
    if not units:
        return ["binref: cannot verify unit names (Binary Refinery is not installed)"]
    try:
        lex = shlex.shlex(pipeline, posix=True, punctuation_chars="|")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError as exc:
        return [f"binref: cannot parse pipeline ({exc})"]
    segs: list[list[str]] = [[]]
    for tok in tokens:
        if tok and set(tok) == {"|"}:
            segs.append([])
        else:
            segs[-1].append(tok)
    errs = []
    for seg in segs:
        if not seg:
            errs.append("binref: empty pipeline segment")
            continue
        unit = seg[0].lstrip("-")
        if unit not in units:
            errs.append(f"binref: unknown unit '{unit}'")
        elif unit in _RCP_BINREF_DENY:
            errs.append(f"binref: unit '{unit}' is not allowed in recipes")
        for arg in seg[1:]:
            if _RCP_BINREF_BAD_ARG.search(arg):
                errs.append(f"binref: argument handler not allowed: {arg[:40]!r}")
            elif _RCP_PATHLIKE.search(arg):
                errs.append(f"binref: path-like argument not allowed: {arg[:40]!r}")
            elif any(w in _RCP_BINREF_DENY for w in re.split(r"[\s|\"']+", arg)):
                errs.append(f"binref: argument references a forbidden unit: {arg[:40]!r}")
            else:
                with contextlib.suppress(OSError, ValueError):
                    if len(arg) < 260 and os.path.exists(arg):
                        errs.append(f"binref: argument names an existing local file: {arg[:40]!r}")
    return errs


def _rcp_need(name: str) -> Callable:
    fn = service(name)
    if fn is None:
        raise RecipeError(f"op needs service '{name}', which is not available in this build")
    return fn


@_rcp_op("binref", {"pipeline": ((str,), True)}, svc="binref_run")
def _rcp_op_binref(data: bytes, step: dict, recipe: dict) -> bytes:
    errs = _rcp_binref_errors(step["pipeline"])
    if errs:
        raise RecipeError("; ".join(errs))
    out = _rcp_need("binref_run")(step["pipeline"], data, timeout_s=10)
    if isinstance(out, str):
        out = out.encode("utf-8")
    if not isinstance(out, (bytes, bytearray)):
        raise RecipeError("binref: no output")
    return bytes(out)


def _rcp_text_service(name: str) -> Callable:
    def op(data: bytes, step: dict, recipe: dict) -> bytes:
        res = _rcp_need(name)(_rcp_text(data))
        if not isinstance(res, str):
            raise RecipeError(f"{name}: no output")
        return res.encode("utf-8")
    op.__name__ = f"_rcp_op_{name}"
    return op


for _rcp_n in ("vbe_decode", "ps_simplify", "bat_expand"):
    _rcp_op(_rcp_n, svc=_rcp_n)(_rcp_text_service(_rcp_n))

def _rcp_cyberchef_errors(recipe: Any) -> list[str]:
    """CyberChef recipe must be a JSON list of {"op": str, "args": list}."""
    if isinstance(recipe, str):
        try:
            recipe = json.loads(recipe)
        except ValueError:
            return ["cyberchef: recipe string must be a JSON list of {op, args}"]
    if not isinstance(recipe, list) or not recipe:
        return ["cyberchef: recipe must be a non-empty list of {op, args}"]
    if len(recipe) > 64:
        return ["cyberchef: at most 64 operations"]
    errs = []
    for i, item in enumerate(recipe):
        if not isinstance(item, dict) or not isinstance(item.get("op"), str) or not item["op"].strip():
            errs.append(f"cyberchef[{i}]: each operation needs an 'op' name")
            continue
        if "args" in item and not isinstance(item["args"], list):
            errs.append(f"cyberchef[{i}]: 'args' must be a list")
        extra = set(item) - {"op", "args"}
        if extra:
            errs.append(f"cyberchef[{i}]: unknown keys {sorted(extra)}")
    return errs


@_rcp_op("cyberchef", {"recipe": ((list, str), True)}, svc="cyberchef_bake")
def _rcp_op_cyberchef(data: bytes, step: dict, recipe: dict) -> bytes:
    errs = _rcp_cyberchef_errors(step.get("recipe"))
    if errs:
        raise RecipeError("; ".join(errs))
    bake = service("cyberchef_bake")
    tools = service("detect_tools")
    available = False
    if bake is not None and tools is not None:
        with contextlib.suppress(Exception):
            available = bool((tools() or {}).get("cyberchef", {}).get("available"))
    if not available:
        raise RecipeError("cyberchef: CyberChef is unavailable (needs Node.js + the cyberchef npm package)")
    try:
        out = bake(step["recipe"], data)
    except ServiceUnavailable as exc:
        raise RecipeError(f"cyberchef: unavailable ({exc})") from exc
    except (ValueError, TimeoutError, RuntimeError) as exc:
        raise RecipeError(f"cyberchef: {exc}") from exc
    if isinstance(out, str):
        out = out.encode("utf-8")
    if not isinstance(out, (bytes, bytearray)):
        raise RecipeError("cyberchef: no output")
    return bytes(out)


_RCP_EMU_FIELDS = ("auto", "evals", "runs", "output", "urls", "objects", "all")


def _rcp_emu_select(res: Any, step: dict, what: str) -> bytes:
    if not isinstance(res, dict):
        raise RecipeError(f"{what}: emulator returned no result")
    field_ = step.get("field") or "auto"
    if field_ == "all":
        vals = [str(v) for f in ("evals", "runs", "output") for v in (res.get(f) or []) if v]
    else:
        vals = []
        for f in (("evals", "runs", "output") if field_ == "auto" else (field_,)):
            vals = [str(v) for v in (res.get(f) or []) if v]
            if vals:
                break
    if not vals:
        raise RecipeError(f"{what}: emulator produced no {field_} output"
                          + (f" ({str(res.get('error'))[:200]})" if res.get("error") else ""))
    if "join" in step:
        return str(step["join"]).join(vals).encode("utf-8")
    if field_ == "all":
        return "\n".join(vals).encode("utf-8")
    idx = step.get("index", -1)
    try:
        return vals[idx].encode("utf-8")
    except IndexError as exc:
        raise RecipeError(f"{what}: index {idx} out of range") from exc


_RCP_EMU_ARGS = {"field": ((str,), False), "index": ((int,), False), "join": ((str,), False)}


@_rcp_op("js_emulate", dict(_RCP_EMU_ARGS, mode=((str,), False)), svc="js_emulate")
def _rcp_op_js_emulate(data: bytes, step: dict, recipe: dict) -> bytes:
    res = _rcp_need("js_emulate")(_rcp_text(data), mode=step.get("mode") or "wsh")
    return _rcp_emu_select(res, step, "js_emulate")


@_rcp_op("vbs_emulate", dict(_RCP_EMU_ARGS), svc="vbs_emulate")
def _rcp_op_vbs_emulate(data: bytes, step: dict, recipe: dict) -> bytes:
    res = _rcp_need("vbs_emulate")(_rcp_text(data))
    return _rcp_emu_select(res, step, "vbs_emulate")


@_rcp_op("js_resolve_strings", {}, svc="js_resolve_strings")
def _rcp_op_js_resolve_strings(data: bytes, step: dict, recipe: dict) -> bytes:
    """Resolve obfuscator.io-style string-array preludes statically (emulators service)."""
    fn = service("js_resolve_strings")
    if fn is None:
        raise RecipeError("js_resolve_strings: service unavailable in this build")
    res = fn(_rcp_text(data))
    if isinstance(res, dict):
        if res.get("error") and not any(res.get(k) for k in ("code", "text", "resolved", "output")):
            raise RecipeError(f"js_resolve_strings: {str(res['error'])[:200]}")
        res = next((res[k] for k in ("code", "resolved", "text", "output") if isinstance(res.get(k), str)), None)
    if isinstance(res, (bytes, bytearray)):
        return bytes(res)
    if not isinstance(res, str) or not res:
        raise RecipeError("js_resolve_strings: no output")
    return res.encode("utf-8")


@_rcp_op("plugin", {"name": ((str,), False), "timeout_s": ((int,), False)})
def _rcp_op_plugin(data: bytes, step: dict, recipe: dict) -> bytes:
    name = step.get("name") or "plugin"
    src = _rcp_plugin_source(recipe, name)
    if src is None:
        raise RecipeError(f"plugin '{name}' not found in recipe")
    t = step.get("timeout_s")
    return _rcp_plugin_exec(src, data, timeout_s=min(int(t), 60) if t else None)


def _rcp_execute(recipe: dict, data: bytes, trace: list | None = None) -> bytes:
    """Run the op-DSL steps of ``recipe`` on ``data`` (raises RecipeError)."""
    steps = recipe.get("steps") or []
    if not isinstance(steps, list) or not steps:
        raise RecipeError("recipe has no steps")
    if len(steps) > _RCP_MAX_STEPS:
        raise RecipeError("too many steps")
    cur = bytes(data[: LIMITS["max_layer_bytes"]])
    for i, step in enumerate(steps):
        if not isinstance(step, dict) or step.get("op") not in _RCP_OPS:
            raise RecipeError(f"step {i + 1}: unknown op")
        spec = _RCP_OPS[step["op"]]
        t0 = time.time()
        try:
            cur = spec["fn"](cur, step, recipe)
        except (RecipeError, LimitExceeded, ServiceUnavailable) as exc:
            if trace is not None:
                trace.append({"step": i + 1, "op": step["op"], "ok": False, "error": str(exc)[:300],
                              "ms": int((time.time() - t0) * 1000)})
            raise RecipeError(f"step {i + 1} ({step['op']}): {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - foreign services may raise anything
            if trace is not None:
                trace.append({"step": i + 1, "op": step["op"], "ok": False,
                              "error": f"{type(exc).__name__}: {exc}"[:300]})
            raise RecipeError(f"step {i + 1} ({step['op']}): {type(exc).__name__}: {exc}") from exc
        if not isinstance(cur, (bytes, bytearray)):
            raise RecipeError(f"step {i + 1} ({step['op']}): op returned no bytes")
        cur = bytes(cur)
        if len(cur) > LIMITS["max_layer_bytes"]:
            raise LimitExceeded(f"step {i + 1}: output exceeds layer size limit")
        if trace is not None:
            trace.append({"step": i + 1, "op": step["op"], "ok": True, "size": len(cur),
                          "ms": int((time.time() - t0) * 1000)})
    return cur


def _rcp_expect_ok(recipe: dict, out: bytes) -> bool:
    exp = recipe.get("expect") if isinstance(recipe.get("expect"), dict) else {}
    contains = exp.get("contains") or []
    if contains:
        low = decode_text(out[: 4 * 1024 * 1024]).lower()
        return all(str(c).lower() in low for c in contains if isinstance(c, str))
    return True


@provide("recipe_run")
def recipe_run(recipe: dict, data: bytes) -> bytes | None:
    """Run a recipe's op-DSL steps on ``data``; None when it fails or changes nothing.

    Plugin steps run AST-checked in an isolated child (or the Docker sandbox).
    """
    if not isinstance(recipe, dict) or not isinstance(data, (bytes, bytearray)):
        return None
    if recipe.get("type") == "detection":
        return None
    if (not recipe.get("_dir") and recipe.get("id") and not recipe.get("plugins")
            and not recipe.get("plugin_code") and _rcp_plugin_names(recipe)):
        known = _rcp_find(str(recipe["id"]))
        if known:
            recipe = dict(recipe, _dir=known.get("_dir"))
    if isinstance(recipe.get("plugin_code"), str) and not _rcp_plugin_names(recipe):
        recipe = dict(recipe, steps=list(recipe.get("steps") or []) + [{"op": "plugin", "name": "plugin"}])
    try:
        out = _rcp_execute(recipe, bytes(data))
    except (RecipeError, LimitExceeded) as exc:
        _rcp_log().info("recipe %s failed: %s", recipe.get("id") or recipe.get("name"), exc)
        return None
    if not out or out == data or not _rcp_expect_ok(recipe, out):
        return None
    return out


@provide("recipe_trace")
def recipe_trace(recipe: dict, data: bytes) -> dict:
    """Run a recipe and return a per-step trace (editor "Test against sample")."""
    trace: list[dict] = []
    try:
        out = _rcp_execute(recipe, bytes(data), trace)
        return {"ok": True, "steps": trace, "size": len(out), "changed": out != data,
                "expect_ok": _rcp_expect_ok(recipe, out),
                "output_preview": _rcp_defang_text(decode_text(out[:20000]))}
    except (RecipeError, LimitExceeded) as exc:
        return {"ok": False, "steps": trace, "error": str(exc)}


# --- validation -----------------------------------------------------------------------------

def _rcp_str_list(v: Any, where: str, errs: list[str], max_n: int = 64, max_len: int = 200) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        errs.append(f"{where} must be a list of strings")
        return []
    if len(v) > max_n:
        errs.append(f"{where}: at most {max_n} entries")
    if any(len(x) > max_len for x in v):
        errs.append(f"{where}: entry longer than {max_len} characters")
    return v


def _rcp_validate_step(recipe: dict, i: int, step: Any) -> list[str]:
    where = f"steps[{i}]"
    if not isinstance(step, dict):
        return [f"{where} must be an object"]
    op = step.get("op")
    if op not in _RCP_OPS:
        return [f"{where}: unknown op '{op}'"]
    errs: list[str] = []
    spec = _RCP_OPS[op]["args"]
    for k, val in step.items():
        if k == "op":
            continue
        if k not in spec:
            errs.append(f"{where} ({op}): unknown argument '{k}'")
            continue
        types_, _req = spec[k]
        if isinstance(val, bool) and bool not in types_:
            errs.append(f"{where} ({op}): argument '{k}' has the wrong type")
        elif not isinstance(val, types_):
            errs.append(f"{where} ({op}): argument '{k}' must be {'/'.join(t.__name__ for t in types_)}")
        elif isinstance(val, str) and len(val) > _RCP_MAX_TEXT_ARG:
            errs.append(f"{where} ({op}): argument '{k}' is too long")
    for k, (_t, req) in spec.items():
        if req and k not in step:
            errs.append(f"{where} ({op}): missing argument '{k}'")
    if op in ("regex_extract", "regex_sub") and isinstance(step.get("pattern"), str):
        errs.extend(_rcp_regex_errors(step["pattern"], f"{where} ({op})"))
        grp = step.get("group")
        if op == "regex_extract" and isinstance(grp, int) and not isinstance(grp, bool):
            with contextlib.suppress(re.error):
                if grp > _rcp_compile(step["pattern"]).groups:
                    errs.append(f"{where} (regex_extract): pattern has no group {grp}")
    if op == "xor":
        if "key" not in step and "key_hex" not in step:
            errs.append(f"{where} (xor): key or key_hex required")
        if isinstance(step.get("key_hex"), str):
            h = re.sub(r"(?i)0x|\s", "", step["key_hex"])
            if not h or len(h) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", h) or len(h) > 512:
                errs.append(f"{where} (xor): key_hex must be 1..256 hex bytes")
        if isinstance(step.get("key"), str) and not step["key"]:
            errs.append(f"{where} (xor): key must not be empty")
    if op == "char_codes" and step.get("base", 10) not in (10, 16):
        errs.append(f"{where} (char_codes): base must be 10 or 16")
    if op in ("js_emulate", "vbs_emulate") and step.get("field", "auto") not in _RCP_EMU_FIELDS:
        errs.append(f"{where} ({op}): field must be one of {', '.join(_RCP_EMU_FIELDS)}")
    if op == "js_emulate" and step.get("mode", "wsh") not in ("wsh", "acrobat", "browser"):
        errs.append(f"{where} (js_emulate): mode must be wsh, acrobat or browser")
    if op == "binref" and isinstance(step.get("pipeline"), str):
        errs.extend(f"{where}: {e}" for e in _rcp_binref_errors(step["pipeline"]))
    if op == "cyberchef" and "recipe" in step:
        errs.extend(f"{where}: {e}" for e in _rcp_cyberchef_errors(step["recipe"]))
    if op == "plugin":
        name = step.get("name") or "plugin"
        if not isinstance(name, str) or not _RCP_PLUGIN_NAME_RE.match(name):
            errs.append(f"{where} (plugin): name must match [a-z][a-z0-9_]{{0,39}}")
        else:
            src = _rcp_plugin_source(recipe, name)
            if src is None:
                errs.append(f"{where} (plugin): plugin '{name}' source is missing")
            else:
                errs.extend(f"{where} (plugin {name}): {e}" for e in plugin_check(src))
    return errs


@provide("recipe_validate")
def recipe_validate(recipe: dict) -> list[str]:
    """Schema + op/arg validation of a recipe; returns a list of errors (empty = valid).

    Checks: types and allowed keys, op names and argument types, regex compile + ReDoS
    screen, binref unit names (installed units only, no dangerous units), plugin presence
    and the plugin AST allow-list.
    """
    errs: list[str] = []
    if not isinstance(recipe, dict):
        return ["recipe must be a JSON object"]
    allowed = set(_RCP_PERSIST_KEYS) | set(_RCP_INLINE_KEYS) | set(_RCP_PRESENTATION_KEYS)
    for k in recipe:
        if not str(k).startswith("_") and k not in allowed:
            errs.append(f"unknown key '{k}'")
    rid = recipe.get("id")
    if rid is not None and (not isinstance(rid, str) or not _RCP_ID_RE.match(rid)):
        errs.append("id must match [a-z0-9][a-z0-9._-]{1,63}")
    if not isinstance(recipe.get("name"), str) or not recipe["name"].strip() or len(recipe["name"]) > 160:
        errs.append("name is required (string, at most 160 characters)")
    v = recipe.get("version", 1)
    if not isinstance(v, int) or isinstance(v, bool) or v < 1:
        errs.append("version must be an integer >= 1")
    if recipe.get("status", "candidate") not in _RCP_STATUSES:
        errs.append(f"status must be one of {', '.join(_RCP_STATUSES)}")
    rtype = recipe.get("type", "decode")
    if rtype not in _RCP_TYPES:
        errs.append("type must be 'decode' or 'detection'")
    _rcp_str_list(recipe.get("tags"), "tags", errs, 32, 60)
    _rcp_str_list(recipe.get("attack"), "attack", errs, 32, 20)
    for lang in _rcp_str_list(recipe.get("languages"), "languages", errs, 32, 20):
        if lang != "*" and lang not in SCRIPT_LANGS and lang not in FILE_KINDS:
            errs.append(f"languages: unknown language/kind '{lang}'")
    tech = recipe.get("technique")
    if tech is not None and (not isinstance(tech, str) or len(tech) > 200):
        errs.append("technique must be a string (at most 200 characters)")
    if rtype == "detection" and not tech:
        errs.append("detection recipes need a technique name")
    conf = recipe.get("confidence", 0.5)
    if not isinstance(conf, (int, float)) or isinstance(conf, bool) or not 0 <= conf <= 1:
        errs.append("confidence must be a number 0..1")
    for k in ("provenance", "stats", "expect", "plugin_approved"):
        if recipe.get(k) is not None and not isinstance(recipe[k], dict):
            errs.append(f"{k} must be an object")
    exp = recipe.get("expect") if isinstance(recipe.get("expect"), dict) else {}
    for k in exp:
        if k not in ("kind", "lang", "contains"):
            errs.append(f"expect: unknown key '{k}'")
    if exp.get("kind") is not None and exp["kind"] not in FILE_KINDS:
        errs.append("expect.kind: unknown kind")
    if exp.get("lang") is not None and exp["lang"] not in SCRIPT_LANGS:
        errs.append("expect.lang: unknown language")
    _rcp_str_list(exp.get("contains"), "expect.contains", errs, 16, 200)
    fp = recipe.get("fingerprint", {})
    if not isinstance(fp, dict):
        errs.append("fingerprint must be an object")
        fp = {}
    for k in fp:
        if k not in _RCP_FP_KEYS:
            errs.append(f"fingerprint: unknown key '{k}'")
    n_cond = 0
    for k in ("regex_all", "regex_any", "doc_all", "doc_any"):
        pats = fp.get(k)
        if pats is None:
            continue
        if not isinstance(pats, list):
            errs.append(f"fingerprint.{k} must be a list of regexes")
            continue
        if len(pats) > _RCP_MAX_REGEXES:
            errs.append(f"fingerprint.{k}: at most {_RCP_MAX_REGEXES} regexes")
        for i, p in enumerate(pats):
            errs.extend(_rcp_regex_errors(p, f"fingerprint.{k}[{i}]"))
        n_cond += len(pats)
    n_cond += len(_rcp_str_list(fp.get("fingerprints"), "fingerprint.fingerprints", errs, 32, 80))
    if fp.get("structure") is not None:
        errs.extend(_rcp_structure_errors(fp["structure"]))
        n_cond += len(fp["structure"]) if isinstance(fp["structure"], dict) else 0
    if fp.get("combine", "all") not in ("all", "any"):
        errs.append("fingerprint.combine must be 'all' or 'any'")
    for k, lo, hi in (("min_entropy", 0, 8), ("max_entropy", 0, 8), ("min_size", 0, 1 << 40),
                      ("max_size", 0, 1 << 40)):
        if k in fp and (not isinstance(fp[k], (int, float)) or isinstance(fp[k], bool) or not lo <= fp[k] <= hi):
            errs.append(f"fingerprint.{k} must be a number {lo}..{hi}")
    if n_cond == 0:
        errs.append("fingerprint needs at least one regex or triage fingerprint id "
                    "(a recipe must never match everything)")
    steps = recipe.get("steps", [])
    if not isinstance(steps, list):
        errs.append("steps must be a list")
        steps = []
    has_inline_code = isinstance(recipe.get("plugin_code"), str) and recipe["plugin_code"].strip()
    if rtype == "decode" and not steps and not has_inline_code:
        errs.append("decode recipes need at least one step")
    if rtype == "detection" and steps:
        errs.append("detection recipes must not have steps")
    if len(steps) > _RCP_MAX_STEPS:
        errs.append(f"at most {_RCP_MAX_STEPS} steps")
    for i, step in enumerate(steps[:_RCP_MAX_STEPS]):
        errs.extend(_rcp_validate_step(recipe, i, step))
    if has_inline_code and not _rcp_plugin_names(recipe):
        errs.extend(f"plugin_code: {e}" for e in plugin_check(recipe["plugin_code"]))
    if recipe.get("tests") is not None and not isinstance(recipe["tests"], list):
        errs.append("tests must be a list")
    if recipe.get("plugins") is not None and not isinstance(recipe["plugins"], dict):
        errs.append("plugins must be an object {name: source}")
    return errs


# --- fingerprints & matching ------------------------------------------------------------------

@dataclass
class _RcpSubject:
    data: bytes
    texts: list
    lang: Optional[str]
    kind: Optional[str]
    fp_ids: set
    doc_text: str
    _entropy: Optional[float] = None
    triage: dict = field(default_factory=dict)
    _features: Optional[dict] = None

    @property
    def entropy(self) -> float:
        if self._entropy is None:
            self._entropy = entropy(self.data[:_RCP_FP_INPUT_CAP])
        return self._entropy

    @property
    def features(self) -> dict:
        if self._features is None:
            self._features = _rcp_struct_features(self)
        return self._features


# --- structural features (research item 32: token-independent fingerprints) -------------------
#
# ``fingerprint.structure`` = {feature: condition}.  Conditions are ``true``/``false`` for boolean
# features, a number (equality) or a string such as ">=0.5", "<10", "==3", "!=0".  Features describe
# the obfuscator's SHAPE (preludes, densities, counts), so random identifiers/keys don't matter.

_RCP_JS_STR = r"(?:'(?:[^'\\\n]|\\.){0,400}'|\"(?:[^\"\\\n]|\\.){0,400}\")"
_RCP_JS_ARRAY = re.compile(r"\[\s*" + _RCP_JS_STR + r"(?:\s*,\s*" + _RCP_JS_STR + r"){4,}\s*,?\s*\]")
_RCP_JS_ROTATE = re.compile(r"\.push\(\s*[\w$]{1,40}\.shift\(\s*\)\s*\)|\[\s*['\"]push['\"]\s*\]"
                            r"|while\s*\(\s*!!\s*\[\s*\]\s*\)")
_RCP_JS_FETCH = re.compile(r"function\s*[\w$]{0,40}\s*\(\s*[\w$]{1,40}\s*(?:,\s*[\w$]{1,40}\s*)?\)\s*\{"
                           r"[^{}]{0,400}?[\w$]{1,40}\s*=\s*[\w$]{1,40}\s*-\s*(?:0x[0-9a-fA-F]{1,8}|\d{1,8})")
_RCP_JS_FETCH_RET = re.compile(r"function\s*[\w$]{0,40}\s*\(\s*([\w$]{1,40})\s*(?:,\s*[\w$]{1,40}\s*)?\)\s*\{"
                               r"\s*return\s+[\w$]{1,40}\s*\[\s*\1\s*(?:-\s*(?:0x[0-9a-fA-F]{1,8}|\d{1,8}))?\s*\]")
_RCP_IDENT = re.compile(r"[A-Za-z_$][\w$]{5,63}")
_RCP_COUNTS: dict[str, tuple[str, int]] = {
    "js_eval_count": (r"\beval\s*\(|\bFunction\s*\(", 0),
    "bat_substring_count": (r"%[^%\s]{1,30}:~-?\d{1,6},-?\d{1,6}%", 0),
    "bat_var_concat_count": (r"(?:%[\w#$@]{1,30}%){2,}|(?:![\w#$@]{1,30}!){2,}", 0),
    "chr_call_count": (r"\bChrW?\s*\(", re.I),
    "ps_char_cast_count": (r"\[char\]", re.I),
    "ps_format_count": (r"['\"]\s*-f\b", re.I),
}
_RCP_STRUCT_FEATURES: dict[str, str] = {
    "js_prelude": "bool", "js_string_array_size": "num", "js_eval_count": "num",
    "bat_set_density": "num", "bat_substring_count": "num", "bat_var_concat_count": "num",
    "chr_call_count": "num", "ps_char_cast_count": "num", "ps_format_count": "num",
    "concat_density": "num", "base64_max_run": "num", "hex_max_run": "num", "max_line_length": "num",
    "line_count": "num", "random_identifier_ratio": "num", "caret_density": "num",
    "backtick_density": "num", "entropy": "num", "printable_ratio": "num", "size": "num",
    "obfuscation_score": "num", "fingerprint_count": "num",
}
_RCP_COND_RE = re.compile(r"^\s*(>=|<=|==|!=|>|<)?\s*(-?\d{1,12}(?:\.\d{1,9})?)\s*$")


def _rcp_randomish(name: str) -> bool:
    if re.fullmatch(r"_0x[0-9a-fA-F]{2,}", name):
        return True
    letters = [c for c in name.lower() if c.isalpha()]
    digits = sum(c.isdigit() for c in name)
    vowels = sum(c in "aeiou" for c in letters)
    if len(name) >= 8 and letters and vowels / len(letters) < 0.15:
        return True
    return digits >= 3 and len(letters) >= 3 and not name.isupper()


def _rcp_struct_features(subj: _RcpSubject) -> dict:
    """Structural features of the subject (computed once, bounded input)."""
    t = subj.texts[0] if subj.texts else ""
    kb = max(1.0, len(t) / 1024)
    f: dict[str, Any] = {"size": len(subj.data), "entropy": round(subj.entropy, 3),
                         "printable_ratio": round(printable_ratio(subj.data[:65536]), 3),
                         "obfuscation_score": (subj.triage or {}).get("obfuscation_score"),
                         "fingerprint_count": len(subj.fp_ids)}
    arrays = [m.group(0) for m in _RCP_JS_ARRAY.finditer(t[: 512 * 1024])]
    f["js_string_array_size"] = max((len(re.findall(_RCP_JS_STR, a)) for a in arrays), default=0)
    f["js_prelude"] = bool(f["js_string_array_size"] >= 5 and (
        _RCP_JS_ROTATE.search(t) or _RCP_JS_FETCH.search(t) or _RCP_JS_FETCH_RET.search(t)))
    for name, (pat, flags) in _RCP_COUNTS.items():
        f[name] = sum(1 for _ in _rcp_compile(pat, flags).finditer(t))
    lines = [ln for ln in t.splitlines() if ln.strip()]
    f["line_count"] = len(lines)
    f["max_line_length"] = max((len(ln) for ln in lines), default=0)
    f["bat_set_density"] = round(sum(1 for ln in lines if re.match(r"(?i)\s*@?set\s", ln)) / max(1, len(lines)), 3)
    f["concat_density"] = round(len(re.findall(r"['\"]\s*[+&]\s*['\"]", t)) / kb, 3)
    f["caret_density"] = round(t.count("^") / kb, 3)
    f["backtick_density"] = round(t.count("`") / kb, 3)
    f["base64_max_run"] = max((len(m.group(0)) for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", t)), default=0)
    f["hex_max_run"] = max((len(m.group(0)) for m in re.finditer(r"(?:[0-9a-fA-F]{2}){8,}", t)), default=0)
    idents = list(dict.fromkeys(_RCP_IDENT.findall(t[: 256 * 1024])))[:5000]
    f["random_identifier_ratio"] = round(sum(map(_rcp_randomish, idents)) / len(idents), 3) if idents else 0.0
    return f


def _rcp_cond_ok(value: Any, cond: Any) -> bool:
    if value is None:
        return False
    if isinstance(cond, bool):
        return bool(value) is cond
    if isinstance(cond, (int, float)):
        return float(value) == float(cond)
    m = _RCP_COND_RE.match(str(cond))
    if not m:
        return False
    op, num = m.group(1) or "==", float(m.group(2))
    v = float(value)
    return {">=": v >= num, "<=": v <= num, ">": v > num, "<": v < num, "==": v == num, "!=": v != num}[op]


def _rcp_structure_errors(st: Any) -> list[str]:
    if not isinstance(st, dict) or not st:
        return ["fingerprint.structure must be a non-empty object {feature: condition}"]
    errs = []
    for k, cond in st.items():
        kind = _RCP_STRUCT_FEATURES.get(k)
        if kind is None:
            errs.append(f"fingerprint.structure: unknown feature '{k}'")
        elif kind == "bool" and not isinstance(cond, bool):
            errs.append(f"fingerprint.structure.{k}: must be true or false")
        elif kind == "num" and (isinstance(cond, bool) or not (
                isinstance(cond, (int, float)) or (isinstance(cond, str) and _RCP_COND_RE.match(cond)))):
            errs.append(f"fingerprint.structure.{k}: condition must be a number or '>=N', '<N', '==N', '!=N'")
    return errs


_RCP_DOC_SKIP = {"png_b64", "source_code", "deobfuscated", "pcode", "data_b64", "preview"}


def _rcp_flatten_doc(doc: Any) -> str:
    """Flatten ctx.document into ``path=value`` lines for doc_all/doc_any regexes."""
    lines: list[str] = []
    budget = [512 * 1024]

    def emit(path: str, val: Any) -> None:
        if budget[0] <= 0:
            return
        if isinstance(val, bool):
            s = "true" if val else "false"
        elif val is None:
            s = ""
        else:
            s = str(val)
        line = f"{path}=" + s.replace("\r", " ").replace("\n", " ")[:4000]
        budget[0] -= len(line)
        lines.append(line)

    def walk(path: str, val: Any, depth: int) -> None:
        if depth > 8:
            return
        if isinstance(val, dict):
            for k, v in val.items():
                if str(k) in _RCP_DOC_SKIP:
                    continue
                walk(f"{path}.{k}" if path else str(k), v, depth + 1)
        elif isinstance(val, (list, tuple)):
            for v in list(val)[:500]:
                walk(path, v, depth + 1)
        else:
            emit(path, val)

    walk("", doc if isinstance(doc, dict) else {}, 0)
    return "\n".join(lines)


def _rcp_text_views(data: bytes) -> list[str]:
    head = data[:_RCP_FP_INPUT_CAP]
    views = [decode_text(head)]
    if b"\x00" in head and not looks_utf16le(head):
        views.append(head.replace(b"\x00", b"").decode("latin-1"))
    return views


def _rcp_subject(obj: Any, ctx: Any = None, doc: Any = None) -> _RcpSubject:
    """Build a match subject from a Layer, str, bytes or dict."""
    lang = kind = None
    fps: Any = []
    tri: dict = {}
    if isinstance(obj, Layer):
        data, lang, kind = obj.data, obj.lang, obj.kind
        tri = obj.triage or {}
        fps = tri.get("fingerprints") or []
    elif isinstance(obj, dict):
        raw = obj.get("data", obj.get("text", b""))
        data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw or b"")
        lang, kind = obj.get("lang"), obj.get("kind")
        tri = obj.get("triage") if isinstance(obj.get("triage"), dict) else {}
        fps = obj.get("fingerprints") or tri.get("fingerprints") or []
        doc = obj.get("document", doc)
    elif isinstance(obj, str):
        data = obj.encode("utf-8")
    else:
        data = bytes(obj or b"")
    fp_ids: set[str] = set()
    for f in fps:
        if isinstance(f, dict) and f.get("id"):
            fp_ids.add(str(f["id"]))
        elif isinstance(f, str):
            fp_ids.add(f)
    if doc is None and ctx is not None:
        doc = getattr(ctx, "document", None)
    return _RcpSubject(data, _rcp_text_views(data) if data else [], lang, kind, fp_ids,
                       _rcp_flatten_doc(doc) if doc else "", triage=tri)


def _rcp_regex_group(all_: list, any_: list, texts: list[str]) -> bool:
    for t in texts:
        if all(_rcp_compile(p).search(t) for p in all_) and \
                (not any_ or any(_rcp_compile(p).search(t) for p in any_)):
            return True
    return False


def _rcp_fp_eval(recipe: dict, subj: _RcpSubject) -> bool:
    fp = recipe.get("fingerprint") or {}
    langs = recipe.get("languages") or []
    if langs and "*" not in langs and (subj.lang or subj.kind):
        if subj.lang not in langs and subj.kind not in langs:
            return False
    n = len(subj.data)
    if subj.data:
        if "min_size" in fp and n < fp["min_size"]:
            return False
        if "max_size" in fp and n > fp["max_size"]:
            return False
        if "min_entropy" in fp and subj.entropy < fp["min_entropy"]:
            return False
        if "max_entropy" in fp and subj.entropy > fp["max_entropy"]:
            return False
    groups: list[bool] = []
    t_all, t_any = list(fp.get("regex_all") or []), list(fp.get("regex_any") or [])
    if t_all or t_any:
        groups.append(_rcp_regex_group(t_all, t_any, subj.texts))
    d_all, d_any = list(fp.get("doc_all") or []), list(fp.get("doc_any") or [])
    if d_all or d_any:
        groups.append(bool(subj.doc_text) and _rcp_regex_group(d_all, d_any, [subj.doc_text]))
    if fp.get("fingerprints"):
        groups.append(bool(set(fp["fingerprints"]) & subj.fp_ids))
    if fp.get("structure"):
        feats = subj.features if (subj.data or subj.texts) else {}
        groups.append(bool(feats) and all(_rcp_cond_ok(feats.get(k), c) for k, c in fp["structure"].items()))
    if not groups:
        return False
    return all(groups) if fp.get("combine", "all") == "all" else any(groups)


def _rcp_fp_match(recipe: dict, subj: _RcpSubject) -> bool:
    """Fingerprint match with the bounded-regex guard; errors count as no match."""
    try:
        return bool(_rcp_bounded(lambda: _rcp_fp_eval(recipe, subj)))
    except (RecipeError, re.error, TypeError, ValueError) as exc:
        _rcp_log().info("fingerprint of %s failed: %s", recipe.get("id"), exc)
        return False


def _rcp_detect_match(recipe: dict, subj: _RcpSubject) -> bool:
    """Detection recipes: try the document-only route, then layer text + document."""
    if subj.doc_text:
        doc_only = _RcpSubject(b"", [], None, None, set(), subj.doc_text)
        if _rcp_fp_match(recipe, doc_only):
            return True
    return bool(subj.texts) and _rcp_fp_match(recipe, subj)


@provide("recipe_match")
def recipe_match(layer_or_text: Any, include_candidates: bool = False, ctx: Any = None) -> list[dict]:
    """Recipes (decode + detection) whose fingerprint matches a Layer / text / bytes / dict."""
    subj = _rcp_subject(layer_or_text, ctx)
    out = []
    for r in _rcp_order(_rcp_all(include_disabled=False)):
        if r.get("status") != "active" and not include_candidates:
            continue
        ok = _rcp_detect_match(r, subj) if r.get("type") == "detection" else _rcp_fp_match(r, subj)
        if ok:
            out.append({k: r.get(k) for k in ("id", "name", "version", "type", "technique", "status",
                                               "confidence", "tags", "languages")}
                       | {"builtin": bool(r.get("_builtin"))})
    return out


# --- engine ----------------------------------------------------------------------------------

def _rcp_session_ids(ctx: Any) -> set[str]:
    ids: set[str] = set()
    rc = getattr(ctx, "recipe_created", None)
    for item in (rc if isinstance(rc, list) else [rc]):
        if isinstance(item, dict):
            for k in ("id", "recipe_id"):
                if isinstance(item.get(k), str):
                    ids.add(item[k])
    cid = getattr(ctx, "id", None)
    if cid:
        with _RCP_LOCK:
            ids |= _RCP_SESSION.get(cid, set())
    return ids


def _rcp_session_add(ctx: Any, rid: str) -> None:
    cid = getattr(ctx, "id", None)
    if not cid:
        return
    with _RCP_LOCK:
        _RCP_SESSION.setdefault(cid, set()).add(rid)
        _RCP_SESSION.move_to_end(cid)
        while len(_RCP_SESSION) > 256:
            _RCP_SESSION.popitem(last=False)


def _rcp_tokens_estimate(text: str) -> int:
    """AI-equivalent tokens an AI round trip for this layer would have cost."""
    n = 0
    fd = service("feature_digest")
    if fd is not None:
        try:
            n = len(json.dumps(fd(text[: LIMITS["max_regex_input"]]), default=str))
        except Exception:  # noqa: BLE001 - foreign service
            n = 0
    if n <= 0:
        n = min(len(text), LIMITS["digest_max_chars"]) + 400
    return n // 4 + _RCP_AI_PROMPT_TOKENS + _RCP_AI_REPLY_TOKENS


def _rcp_engine_pool(ctx: Any) -> list[dict]:
    session = _rcp_session_ids(ctx)
    pool = []
    for r in _rcp_all(include_disabled=False):
        if r.get("type", "decode") != "decode":
            continue
        eff = _rcp_effective(r, session)
        if eff is None:
            continue
        if eff.get("status") == "active" and not _rcp_plugins_approved(eff):
            continue
        pool.append(eff)
    return _rcp_order(pool)


def _rcp_mark_failed(ctx: AnalysisContext, layer: Layer, rid: str, detail: str, ms: int = 0) -> None:
    """Record a matched-but-failed recipe so the AI v2-patch flow can find it."""
    note = f"recipe_failed:{rid}"
    if note not in layer.notes:
        layer.notes.append(note)
    layer.meta["recipe_failed"] = rid
    ctx.audit_event("recipe", "recipe_failed", f"{note} {detail}"[:500], ms, recipe_id=rid)


@engine("recipes", tier="recipe", langs=("*",), priority=50)
def _rcp_engine(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Recipe tier: run active (and same-analysis candidate) recipes whose fingerprint matches."""
    if not layer.data:
        return None
    with contextlib.suppress(TypeError):
        _RCP_CTX_REFS[ctx.id] = ctx
    subj = _rcp_subject(layer, ctx)
    validator = service("validate_child")
    for r in _rcp_engine_pool(ctx):
        if not _rcp_fp_match(r, subj):
            continue
        rid = str(r["id"])
        _rcp_stat(rid, hits=1)
        t0 = time.time()
        try:
            out = _rcp_execute(r, layer.data)
        except (RecipeError, LimitExceeded) as exc:
            _rcp_mark_failed(ctx, layer, rid, str(exc), int((time.time() - t0) * 1000))
            continue
        if not out or out == layer.data or not _rcp_expect_ok(r, out):
            _rcp_mark_failed(ctx, layer, rid, "no usable output")
            continue
        tokens = _rcp_tokens_estimate(subj.texts[0] if subj.texts else "")
        ver = int(r.get("version", 1))
        child = Child(data=out, technique=str(r.get("technique") or r.get("name") or "Local recipe"),
                      engine=f"recipe:{rid}", recipe_id=rid, source=layer.label(),
                      note=f"Decoded locally by recipe '{r.get('name')}' v{ver} (no AI)",
                      meta={"tokens_saved": tokens, "recipe_version": ver,
                            "recipe_name": r.get("name"), "recipe_builtin": bool(r.get("_builtin"))})
        if validator is not None:
            try:
                ok, why = validator(layer, child)
            except Exception as exc:  # noqa: BLE001 - foreign service
                ok, why = True, f"validator error {type(exc).__name__}"
            if not ok:
                _rcp_mark_failed(ctx, layer, rid, f"output did not validate: {why}")
                continue
        _rcp_stat(rid, successes=1, tokens_saved=tokens)
        ctx.audit_event("recipe", "apply", f"{r.get('name')} v{ver} on layer {layer.id}",
                        int((time.time() - t0) * 1000), recipe_id=rid, tokens_saved=tokens)
        return [child]
    return None


@extractor("recipes-lnk", kinds=("lnk",), priority=90)
def _rcp_lnk_extractor(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Fallback: decode LNK command lines with recipes when no LNK parser part is built."""
    if any(e.name != "recipes-lnk" for e in REG.extractors_for("lnk")):
        return None
    return _rcp_engine(ctx, layer)


def _rcp_reconcile(ctx: AnalysisContext) -> None:
    """Make ctx.recipes_used complete (decode + detection) and tokens_saved consistent."""
    by_id = {r["id"]: r for r in _rcp_all()}
    used = ctx.recipes_used
    total = 0
    for lyr in ctx.layers:
        rid = lyr.recipe_id
        if not rid or not str(lyr.engine).startswith("recipe:"):
            continue
        tok = int((lyr.meta or {}).get("tokens_saved") or 0)
        total += tok
        entry = next((e for e in used if e.get("id") == rid and e.get("layer_id") in (lyr.parent, lyr.id)), None)
        if entry is None:
            entry = {"id": rid, "layer_id": lyr.parent, "engine": lyr.engine, "tier": "recipe",
                     "technique": lyr.technique, "tokens_saved": tok}
            used.append(entry)
        r = by_id.get(rid) or {}
        entry.setdefault("type", r.get("type", "decode"))
        entry.setdefault("name", r.get("name") or (lyr.meta or {}).get("recipe_name"))
        entry.setdefault("version", (lyr.meta or {}).get("recipe_version") or r.get("version"))
        entry.setdefault("builtin", bool(r.get("_builtin")))
        entry.setdefault("status", r.get("status"))
    if total:
        ctx.ai_usage["tokens_saved"] = max(int(ctx.ai_usage.get("tokens_saved", 0) or 0), total)


@finding_rule("recipes: detection recipes + recipe usage", priority=40)
def _rcp_detection_rule(ctx: AnalysisContext) -> None:
    """Run detection recipes over every layer + ctx.document; record technique tags."""
    _rcp_reconcile(ctx)
    session = _rcp_session_ids(ctx)
    recipes = []
    for r in _rcp_all(include_disabled=False):
        if r.get("type") == "detection":
            eff = _rcp_effective(r, session)
            if eff is not None:
                recipes.append(eff)
    if not recipes:
        return
    doc_text = _rcp_flatten_doc(ctx.document)
    seen = {e.get("id") for e in ctx.recipes_used if e.get("type") == "detection"}
    layers = ctx.layers[: LIMITS["max_layers"]]
    for r in _rcp_order(recipes):
        if r["id"] in seen:
            continue
        hit_src, hit_layer = None, None
        if doc_text and _rcp_fp_match(r, _RcpSubject(b"", [], None, None, set(), doc_text)):
            hit_src = "document"
        else:
            for lyr in layers:
                fps = (lyr.triage or {}).get("fingerprints") or []
                subj = _RcpSubject(lyr.data, _rcp_text_views(lyr.data), lyr.lang, lyr.kind,
                                   {str(f.get("id")) for f in fps if isinstance(f, dict)}, doc_text,
                                   triage=lyr.triage or {})
                if _rcp_fp_match(r, subj):
                    hit_src, hit_layer = lyr.label(), lyr.id
                    break
        if hit_src is None:
            continue
        _rcp_stat(r["id"], hits=1, successes=1)
        ctx.recipes_used.append({"id": r["id"], "name": r.get("name"), "version": r.get("version", 1),
                                 "type": "detection", "technique": r.get("technique"),
                                 "tags": list(r.get("tags") or []), "attack": list(r.get("attack") or []),
                                 "source": hit_src, "layer_id": hit_layer, "tier": "recipe",
                                 "engine": f"recipe:{r['id']}", "tokens_saved": 0,
                                 "builtin": bool(r.get("_builtin"))})
        ctx.audit_event("recipe", "detect", f"{r.get('technique')} ({hit_src})", recipe_id=r["id"])


@post_hook("recipes: golden tests for new candidates", priority=60)
def _rcp_golden_hook(ctx: AnalysisContext) -> None:
    """Write golden tests (layer -> output) for candidates created in this analysis."""
    by_id = {lyr.id: lyr for lyr in ctx.layers}
    for rid in _rcp_session_ids(ctx):
        r = _rcp_find(rid)
        if not r or r.get("_builtin") or r.get("status") != "candidate" or not r.get("_dir"):
            continue
        existing = {sha256_hex(t["input"]) for t in _rcp_load_tests(r)}
        for lyr in ctx.layers:
            if lyr.recipe_id != rid or lyr.parent not in by_id:
                continue
            inp = by_id[lyr.parent].data
            if sha256_hex(inp) in existing:
                continue
            with contextlib.suppress(OSError):
                _rcp_write_case(Path(r["_dir"]), "golden", inp, lyr.data,
                                lang=by_id[lyr.parent].lang, analysis_id=ctx.id)
            existing.add(sha256_hex(inp))


# --- test evaluation + regression ---------------------------------------------------------------

def _rcp_required_services(r: dict) -> set[str]:
    return {_RCP_OPS[s["op"]]["service"] for s in r.get("steps") or []
            if isinstance(s, dict) and s.get("op") in _RCP_OPS and _RCP_OPS[s["op"]]["service"]}


def _rcp_norm_out(b: bytes) -> str:
    return decode_text(b).replace("\r\n", "\n").strip()


def _rcp_compare(case: dict, out: bytes | None) -> tuple[bool, str]:
    if not out:
        return False, "no output"
    txt = decode_text(out[: 8 * 1024 * 1024])
    if case["expected"] is not None and _rcp_norm_out(out) != _rcp_norm_out(case["expected"]):
        return False, "output differs from golden: " + _rcp_defang_text(txt[:120])
    low = txt.lower()
    for c in case["contains"]:
        if c.lower() not in low:
            return False, f"output lacks {c[:60]!r}"
    for c in case["not_contains"]:
        if c.lower() in low:
            return False, f"output contains {c[:60]!r}"
    return True, "ok"


def _rcp_dispatch(pool: list[dict], subj: _RcpSubject, data: bytes) -> tuple[str | None, bytes | None]:
    """What the recipe-tier engine would do with ``data`` given ``pool`` (no validation)."""
    for r in pool:
        if r.get("type", "decode") != "decode" or not _rcp_fp_match(r, subj):
            continue
        try:
            out = _rcp_execute(r, data)
        except (RecipeError, LimitExceeded):
            continue
        if out and out != data and _rcp_expect_ok(r, out):
            return str(r["id"]), out
    return None, None


def _rcp_eval_case(r: dict, case: dict, pool: list[dict] | None = None) -> tuple[str, str]:
    """Evaluate one golden case -> ("pass"|"fail"|"skip", detail).

    ``pool`` None: run the recipe directly; else: dispatch through the pool (regression).
    """
    missing = sorted(s for s in (_rcp_required_services(r) | set(case["requires"])) if service(s) is None)
    if missing:
        return "skip", "service unavailable: " + ", ".join(missing)
    lang = case["lang"]
    if lang is None:
        langs = [x for x in r.get("languages") or [] if x != "*"]
        lang = langs[0] if langs else None
    subj = _rcp_subject({"data": case["input"], "lang": lang, "document": case["document"]})
    try:
        if r.get("type") == "detection":
            got = _rcp_detect_match(r, subj)
            if got == case["match"]:
                return "pass", "ok"
            return "fail", "detection " + ("missed" if case["match"] else "false positive")
        if not case["match"]:
            return ("pass", "ok") if not _rcp_fp_match(r, subj) else ("fail", "fingerprint false positive")
        if pool is None:
            if not _rcp_fp_match(r, subj):
                return "fail", "fingerprint did not match the golden input"
            try:
                out = _rcp_execute(r, case["input"])
            except (RecipeError, LimitExceeded) as exc:
                return "fail", str(exc)[:300]
            ok, why = _rcp_compare(case, out)
            if ok and out and _rcp_semantic_consistency(case["input"], out, lang) == "differs":
                return "fail", "semantic consistency: decoded layer behaves differently from its parent"
            return ("pass" if ok else "fail"), why
        winner, out = _rcp_dispatch(pool, subj, case["input"])
        ok, why = _rcp_compare(case, out)
        if not ok and winner and winner != r.get("id"):
            why = f"taken by recipe {winner}: {why}"
        if ok and out:
            sc = _rcp_semantic_consistency(case["input"], out, lang)
            if sc == "differs":
                return "fail", "semantic consistency: decoded layer behaves differently from its parent"
            if sc:
                why = f"ok (semantic {sc})"
        return ("pass" if ok else "fail"), why
    except Exception as exc:  # noqa: BLE001 - a broken recipe must not break the suite
        return "fail", f"{type(exc).__name__}: {exc}"[:300]


# --- trace equivalence (research item 32b / 17): decoded layer must behave like its parent ---------

_RCP_JS_LANGS = frozenset({"jscript", "jse", "hta", "wsf"})
_RCP_VBS_LANGS = frozenset({"vbscript", "vbe", "vba"})


def _rcp_trace(res: dict) -> dict[str, collections.Counter]:
    tr = {k: collections.Counter(str(v) for v in (res.get(k) or []) if v) for k in ("runs", "urls", "objects")}
    files = collections.Counter()
    for f in res.get("files") or []:
        if isinstance(f, dict):
            files[f"{f.get('path')}:{sha256_hex(str(f.get('data_b64') or '').encode())[:16]}"] += 1
    tr["files"] = files
    return tr


def _rcp_norm_code(s: str) -> str:
    return re.sub(r"\s+", "", s or "").rstrip(";").lower()


def _rcp_trace_compare(parent: dict, child: dict, child_text: str) -> str:
    """Compare two emulation traces -> 'equal' | 'superset' | 'differs'."""
    pt, ct = _rcp_trace(parent), _rcp_trace(child)
    pe = [str(e) for e in parent.get("evals") or [] if e]
    ce = [str(e) for e in child.get("evals") or [] if e]
    eval_ok = True
    if pe:
        last = _rcp_norm_code(pe[-1])
        eval_ok = last == _rcp_norm_code(child_text) or bool(ce and _rcp_norm_code(ce[-1]) == last) \
            or _rcp_norm_code(child_text) in {_rcp_norm_code(e) for e in pe}
    if not eval_ok:
        return "differs"
    if all(pt[k] == ct[k] for k in pt):
        return "equal"
    if all(not (pt[k] - ct[k]) for k in pt):
        return "superset"
    return "differs"


def _rcp_semantic_consistency(parent: bytes, child: bytes, lang: str | None) -> str | None:
    """Emulate parent and decoded child with identical mocks; None when not applicable."""
    name = "js_emulate" if lang in _RCP_JS_LANGS else "vbs_emulate" if lang in _RCP_VBS_LANGS else None
    emu = service(name) if name else None
    if emu is None:
        return None
    try:
        pr = emu(decode_text(parent))
        cr = emu(decode_text(child))
    except Exception:  # noqa: BLE001 - emulator failure means "unknown", not "differs"
        return None
    if not isinstance(pr, dict) or not isinstance(cr, dict):
        return None
    if pr.get("error") and not any(pr.get(k) for k in ("evals", "runs", "urls", "files", "objects", "output")):
        return None
    return _rcp_trace_compare(pr, cr, decode_text(child))


# --- variant matrix (research item 33): every recipe must decode sampled synthetic variants --------

_RCP_VARIANT_TRANSFORMS = ("rename", "key", "split", "noise", "wrapper")
_RCP_PS_PAYLOADS = ('Write-Host "hello"', 'Write-Host "hello world"', 'Write-Output "hi there"',
                    'Write-Host "benign test"')
_RCP_WSH_PAYLOADS = ('WScript.Echo "hello"', 'WScript.Echo "hello world"', 'WScript.Echo "hi there"')
_RCP_BAT_PAYLOADS = ("echo hello", "echo hello world", "echo hi there")


def _rcp_vnoise(rng: random.Random, word: str, on: bool) -> str:
    return "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in word) if on else word


def _rcp_vident(rng: random.Random, on: bool, default: str, js: bool = False) -> str:
    if not on:
        return default
    if js and rng.random() < 0.5:
        return "_0x" + "".join(rng.choice("0123456789abcdef") for _ in range(rng.randint(4, 6)))
    first = rng.choice(string.ascii_letters)
    return first + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(rng.randint(4, 9)))


def _rcp_split_str(rng: random.Random, s: str, parts: int) -> list[str]:
    if parts <= 1 or len(s) < parts:
        return [s]
    cuts = sorted(rng.sample(range(1, len(s)), parts - 1))
    return [s[a:b] for a, b in zip([0, *cuts], [*cuts, len(s)], strict=True)]


def _rcp_lnk_bytes(args: str) -> bytes:
    hdr = struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000c000000000000046")
    hdr += struct.pack("<I", 0xA0) + b"\x00" * (76 - len(hdr) - 4)
    return hdr + struct.pack("<H", len(args)) + args.encode("utf-16-le") + b"\x00" * 4


def _rcp_vbe_encode(text: str) -> str | None:
    """Windows Script Encoder via Binary Refinery's ``wshenc`` (reverse), with real header/trailer."""
    mod = optional_import("refinery.units.encoding.wshenc")
    if mod is None:
        return None
    try:
        enc = mod.wshenc().reverse(text.encode()).decode("latin-1")
    except Exception:  # noqa: BLE001
        return None
    m = re.fullmatch(r"#@~\^.{6}==(.*).{6}==\^#~@", enc, re.S)
    if not m:
        return None
    body = m.group(1)
    ln = base64.b64encode(struct.pack("<I", len(body))).decode()[:6]
    chk = base64.b64encode(struct.pack("<I", sum(map(ord, text)) & 0xFFFFFFFF)).decode()[:6]
    return f"#@~^{ln}=={body}{chk}==^#~@"


def _rcp_gen_ps_enc(rng: random.Random, t: set, lnk: bool = False) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_PS_PAYLOADS[1:]) if "key" in t else _RCP_PS_PAYLOADS[0]
    b = base64.b64encode(payload.encode("utf-16-le")).decode()
    exe = rng.choice(["pwsh", "powershell.exe", "PowerShell"]) if "rename" in t and not lnk else "powershell"
    flag = rng.choice(["-e", "-ec", "-en", "-enc", "-EncodedCommand", "-encodedcommand"]) if "split" in t else "-EncodedCommand"
    opts = rng.choice(["-NoP -NonI -W Hidden", "-nop -w 1", "-ExecutionPolicy Bypass"]) if "split" in t else "-NoProfile"
    exe, flag = _rcp_vnoise(rng, exe, "noise" in t), _rcp_vnoise(rng, flag, "noise" in t)
    if lnk:
        args = f"{opts} -c {exe} {flag} {b}"
        if "wrapper" in t:
            args = f"/c start /min {exe} {opts} {flag} {b}"
        return _rcp_lnk_bytes(args), payload
    cmd = f"{exe} {opts} {flag} {b}"
    if "wrapper" in t:
        cmd = rng.choice([f'cmd.exe /c "{cmd}"', f"@echo off\r\nstart /b {cmd}\r\nexit /b", f"Shell \"{cmd}\", 0"])
    return cmd.encode(), payload


def _rcp_gen_ps_gzip(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_PS_PAYLOADS[1:]) if "key" in t else _RCP_PS_PAYLOADS[0]
    b = base64.b64encode(gzip.compress(payload.encode(), mtime=0)).decode()
    v = "$" + _rcp_vident(rng, "rename" in t, "s")
    n = lambda w: _rcp_vnoise(rng, w, "noise" in t)  # noqa: E731
    sep = "\r\n" if "split" in t else ";"
    reader = (f"(New-Object IO.StreamReader(New-Object IO.Compression.{n('GzipStream')}({v},"
              f"[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()")
    run = rng.choice([f"{n('IEX')} {reader}", f"{reader} | {n('iex')}", f"{n('Invoke-Expression')} {reader}"]) \
        if "split" in t or "noise" in t else f"IEX {reader}"
    code = f"{v}=New-Object IO.MemoryStream(,[Convert]::{n('FromBase64String')}('{b}')){sep}{run}"
    if "wrapper" in t:
        code = rng.choice([f"&{{ {code} }}", f"function Invoke-Update {{ {code} }}\r\nInvoke-Update",
                           f"# update check\r\n{code}\r\n"])
    return code.encode(), payload


def _rcp_gen_ps_chararray(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_PS_PAYLOADS[1:]) if "key" in t else _RCP_PS_PAYLOADS[0]
    n = lambda w: _rcp_vnoise(rng, w, "noise" in t)  # noqa: E731
    if "split" in t:
        cmdlet, _, rest = payload.partition(" ")
        parts = _rcp_split_str(rng, cmdlet, rng.randint(2, 3))
        order = list(range(len(parts)))
        rng.shuffle(order)
        fmt = "".join("{%d}" % order.index(i) for i in range(len(parts)))
        args = ",".join(f"'{parts[j]}'" for j in order)
        code = f"& ('{fmt}' {n('-f')} {args}) {rest}"
        expect = cmdlet
    else:
        sep = ", " if "rename" in t else ","
        code = f"{n('iex')} ({n('-join')} [char[]]({sep.join(str(ord(c)) for c in payload)}))"
        expect = payload
    if "wrapper" in t:
        code = rng.choice([f"$null = 1\r\n{code}\r\n", f"if ($true) {{ {code} }}"])
    return code.encode(), expect


def _rcp_gen_js_0x(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_WSH_PAYLOADS[1:]) if "key" in t else _RCP_WSH_PAYLOADS[0]
    code_s = payload.replace(" ", "(", 1) + ")"
    arr, fetch, arg = (_rcp_vident(rng, "rename" in t, d, js=True) for d in ("_0x4e2a", "_0x1c3d", "_0x2a91"))
    fillers = ["length", "split", "join", "charAt", "indexOf", "push", "shift", "toString"]
    items = rng.sample(fillers, 6) if "split" in t else fillers[:6]
    pos = rng.randrange(len(items) + 1) if "split" in t else 0
    items.insert(pos, code_s)
    off = rng.choice([0, 0x1a, 0x7b]) if "key" in t else 0
    lit = ",".join("'" + i.replace("\\", "\\\\").replace("'", "\\'").replace('"', "\\x22") + "'" for i in items)
    sp = " " if "noise" in t else ""
    code = (f"var{' '}{arr}{sp}={sp}[{lit}];function {fetch}({arg}){{{arg}={sp}{arg}-{hex(off)};"
            f"return {arr}[{arg}];}}eval({fetch}({hex(pos + off)}));")
    if "wrapper" in t:
        code = rng.choice([f"(function(){{{code}}})();", f"var cfg = 1;\r\n{code}\r\nvar done = true;"])
    return code.encode(), payload.split(" ")[0]


def _rcp_gen_js_eval(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_WSH_PAYLOADS[1:]) if "key" in t else _RCP_WSH_PAYLOADS[0]
    code_s = payload.replace(" ", "(", 1) + ")"
    enc = rng.choice(["unescape", "fromcharcode", "hex"]) if "split" in t else "unescape"
    if enc == "unescape":
        expr = "unescape('" + "".join(f"%{b:02X}" for b in code_s.encode()) + "')"
    elif enc == "fromcharcode":
        expr = "String.fromCharCode(" + ",".join(str(ord(c)) for c in code_s) + ")"
    else:
        expr = "'" + "".join(f"\\x{b:02x}" for b in code_s.encode()) + "'"
    if "rename" in t:
        v = _rcp_vident(rng, True, "s", js=True)
        code = f"var {v} = {expr}; eval({v});"
    else:
        code = f"eval({expr});"
    if "noise" in t:
        code = code.replace("(", " ( ", 1)
    if "wrapper" in t:
        code = rng.choice([f"try {{ {code} }} catch (e) {{}}", f"// loader\r\n{code}\r\n"])
    return code.encode(), payload.split(" ")[0]


def _rcp_gen_vbe(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_WSH_PAYLOADS[1:]) if "key" in t else _RCP_WSH_PAYLOADS[0]
    body = payload
    if "rename" in t or "split" in t:
        v = _rcp_vident(rng, True, "m")
        body = f"Dim {v}\r\n{v} = \"{payload.split(' ', 1)[1].strip(chr(34))}\"\r\nWScript.Echo {v}"
    if "noise" in t:
        body = body.replace("WScript.Echo", _rcp_vnoise(rng, "wscript.echo", True))
    enc = _rcp_vbe_encode(body)
    if enc is None:
        raise RecipeError("variant generator: VBE encoder unavailable")
    code = enc
    if "wrapper" in t:
        code = rng.choice([f"' encoded\r\n{enc}\r\n", f"<job><script language=\"VBScript.Encode\">{enc}</script></job>"])
    return code.encode(), "wscript.echo"


def _rcp_gen_vbs_chr(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_WSH_PAYLOADS[1:]) if "key" in t else _RCP_WSH_PAYLOADS[0]
    chr_ = _rcp_vnoise(rng, "Chr", "noise" in t)

    def one(c: str) -> str:
        o = ord(c)
        if "split" in t and rng.random() < 0.5:
            k = rng.randint(1, min(30, o))
            return f"{chr_}({o - k}+{k})"
        return f"{chr_}({o})"

    expr = " & ".join(one(c) for c in payload)
    ex = _rcp_vnoise(rng, rng.choice(["Execute", "ExecuteGlobal"]) if "split" in t else "Execute", "noise" in t)
    if "rename" in t:
        v = _rcp_vident(rng, True, "x")
        code = f"Dim {v}\r\n{v} = {expr}\r\n{ex} {v}"
    else:
        code = f"{ex} {expr}"
    if "wrapper" in t:
        code = rng.choice([f"Option Explicit\r\n' setup\r\n{code}\r\n", f"Sub Main()\r\n{code}\r\nEnd Sub\r\nMain"])
    return code.encode(), payload.split(" ")[0]


def _rcp_gen_bat_sub(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_BAT_PAYLOADS[1:]) if "key" in t else _RCP_BAT_PAYLOADS[0]
    alpha = list(dict.fromkeys(payload + ("xyzq" if "split" in t else "")))
    if "key" in t or "split" in t:
        rng.shuffle(alpha)
    alphabet = "".join(alpha)
    v = _rcp_vident(rng, "rename" in t, "x")
    body = "".join(f"%{v}:~{alphabet.index(c)},1%" for c in payload)
    st = _rcp_vnoise(rng, "set", "noise" in t)
    code = f"@echo off\r\n{st} \"{v}={alphabet}\"\r\n{body}\r\n"
    if "wrapper" in t:
        code = rng.choice([f"@echo off\r\nsetlocal\r\nrem cfg\r\n{st} \"{v}={alphabet}\"\r\n{body}\r\nendlocal\r\n",
                           code + "exit /b 0\r\n"])
    return code.encode(), payload


def _rcp_gen_bat_set(rng: random.Random, t: set) -> tuple[bytes, str]:
    payload = rng.choice(_RCP_BAT_PAYLOADS[1:]) if "key" in t else _RCP_BAT_PAYLOADS[0]
    parts = _rcp_split_str(rng, payload, rng.randint(3, 5)) if "split" in t else ["ec", "ho", " hel", "lo"][:4]
    if "split" not in t and payload != "echo hello":
        parts = _rcp_split_str(random.Random(len(payload)), payload, 4)
    names = [_rcp_vident(rng, "rename" in t, d) for d in "abcdefgh"[: len(parts)]]
    st = _rcp_vnoise(rng, "set", "noise" in t)
    lines = [f"{st} {n}={p}" for n, p in zip(names, parts, strict=True)]
    lines.append(_rcp_vnoise(rng, "call", "noise" in t) + " " + "".join(f"%{n}%" for n in names))
    code = "@echo off\r\n" + "\r\n".join(lines) + "\r\n"
    if "wrapper" in t:
        code = "@echo off\r\nrem setup\r\nsetlocal\r\n" + "\r\n".join(lines) + "\r\nendlocal\r\n"
    return code.encode(), payload


_RCP_VARIANT_GENS: dict[str, Callable[[random.Random, set], tuple[bytes, str]]] = {
    "ps-encodedcommand": _rcp_gen_ps_enc,
    "ps-b64-gzip-iex": _rcp_gen_ps_gzip,
    "ps-chararray-format": _rcp_gen_ps_chararray,
    "js-0x-string-array": _rcp_gen_js_0x,
    "js-eval-chain": _rcp_gen_js_eval,
    "vbe-decode": _rcp_gen_vbe,
    "vbs-chr-execute": _rcp_gen_vbs_chr,
    "bat-substring-obfuscation": _rcp_gen_bat_sub,
    "bat-set-call-chain": _rcp_gen_bat_set,
    "lnk-embedded-powershell": lambda rng, t: _rcp_gen_ps_enc(rng, t, lnk=True),
}
_RCP_COMMENT = {"powershell": "# ", "batch": "rem ", "vbscript": "' ", "vba": "' ", "jscript": "// ",
                "hta": "", "wsf": "", "text": ""}


def _rcp_sample_combos(rid: str, ratio: float, seed: int | None) -> list[tuple[str, ...]]:
    """~``ratio`` of all transform combinations (JsDeObsBench-style), always incl. none and all."""
    combos = [tuple(x for i, x in enumerate(_RCP_VARIANT_TRANSFORMS) if mask >> i & 1)
              for mask in range(1 << len(_RCP_VARIANT_TRANSFORMS))]
    rng = random.Random(seed if seed is not None else int(sha256_hex(rid.encode())[:8], 16))
    k = max(4, round(len(combos) * ratio))
    picked = {combos[0], combos[-1]} | set(rng.sample(combos[1:-1], min(k, len(combos) - 2)))
    return sorted(picked, key=lambda c: (len(c), c))


def _rcp_generic_variants(r: dict, rng: random.Random, limit: int = 4) -> list[tuple[tuple, bytes, str]]:
    """Wrapper/whitespace variants of a learned recipe's golden inputs (output must stay the same)."""
    out = []
    langs = [x for x in r.get("languages") or [] if x != "*"]
    lead = _RCP_COMMENT.get(langs[0] if langs else "text", "")
    for case in _rcp_load_tests(r)[:2]:
        if not case["match"] or not case["input"] or printable_ratio(case["input"][:4096]) < 0.85:
            continue
        exp = case["expected"]
        expect = decode_text(exp).strip() if exp else (case["contains"][0] if case["contains"] else "")
        if not expect:
            continue
        txt = decode_text(case["input"])
        cands = [(("wrapper",), f"\r\n{txt}\r\n"), (("noise",), f"  {txt}  ")]
        if lead:
            cands.append((("wrapper", "comment"), f"{lead}note {rng.randint(1, 9999)}\r\n{txt}\r\n{lead}end\r\n"))
        for combo, v in cands[:limit]:
            out.append((combo, v.encode("utf-8"), expect))
    return out


def recipe_variant_matrix(rid_or_recipe: Any, ratio: float = 0.2, seed: int | None = None) -> dict:
    """Decode sampled synthetic variants of a recipe's technique; every variant must decode.

    Built-in decode recipes (and learned ``<id>.local`` copies) use technique generators
    (identifier rename, key change, split point, case/whitespace noise, wrapper change);
    other learned recipes get wrapper/whitespace variants of their golden inputs.
    """
    r = rid_or_recipe if isinstance(rid_or_recipe, dict) else _rcp_find(str(rid_or_recipe))
    if not r:
        return {"ok": False, "error": "recipe not found", "results": []}
    rid = str(r.get("id") or "")
    base = rid[:-6] if rid.endswith(".local") else rid
    base = (r.get("provenance") or {}).get("parent") or base
    results: list[dict] = []
    if r.get("type") == "detection":
        return {"ok": True, "recipe": rid, "total": 0, "passed": 0, "failed": 0, "skipped": 0, "results": [],
                "note": "detection recipes have no decode variants"}
    missing = sorted(s for s in _rcp_required_services(r) if service(s) is None)
    gen = _RCP_VARIANT_GENS.get(base)
    rng = random.Random(seed if seed is not None else int(sha256_hex(rid.encode())[:8], 16))
    variants: list[tuple[tuple, bytes, str]] = []
    if gen is not None:
        for combo in _rcp_sample_combos(rid, ratio, seed):
            try:
                data, expect = gen(rng, set(combo))
            except RecipeError as exc:
                results.append({"transforms": list(combo), "status": "skip", "detail": str(exc)})
                continue
            variants.append((combo, data, expect))
    else:
        variants = _rcp_generic_variants(r, rng)
    langs = [x for x in r.get("languages") or [] if x != "*"]
    for combo, data, expect in variants:
        entry = {"transforms": list(combo), "size": len(data),
                 "input_preview": _rcp_defang_text(decode_text(data[:300]))}
        if missing:
            entry.update(status="skip", detail="service unavailable: " + ", ".join(missing))
        else:
            case = {"name": "variant", "input": data, "expected": None, "contains": [expect], "not_contains": [],
                    "match": True, "document": None, "lang": langs[0] if langs else None, "requires": []}
            st, detail = _rcp_eval_case(r, case)
            entry.update(status=st, detail=detail)
        results.append(entry)
    cnt = collections.Counter(x["status"] for x in results)
    return {"ok": cnt["fail"] == 0, "recipe": rid, "total": len(results), "passed": cnt["pass"],
            "failed": cnt["fail"], "skipped": cnt["skip"], "results": results}


provide("recipe_variant_matrix")(recipe_variant_matrix)


@provide("recipe_variants")
def recipe_variants(rid: str, ratio: float = 0.2, seed: int | None = None) -> list[dict]:
    """Synthetic benign variants of a built-in technique (feeds YARA sibling tests).

    Returns ``[{"transforms": [...], "data": bytes, "expect": str}]``.
    """
    base = rid[:-6] if rid.endswith(".local") else rid
    gen = _RCP_VARIANT_GENS.get(base)
    if gen is None:
        return []
    rng = random.Random(seed if seed is not None else int(sha256_hex(rid.encode())[:8], 16))
    out = []
    for combo in _rcp_sample_combos(rid, ratio, seed):
        with contextlib.suppress(RecipeError):
            data, expect = gen(rng, set(combo))
            out.append({"transforms": list(combo), "data": data, "expect": expect})
    return out


def _rcp_active_pool(exclude: str | None = None) -> list[dict]:
    pool = []
    for r in _rcp_all(include_disabled=False):
        if r.get("id") == exclude:
            continue
        eff = _rcp_effective(r, set())
        if eff is not None and eff.get("status") == "active":
            pool.append(eff)
    return _rcp_order(pool)


def _rcp_regression_run(pool: list[dict]) -> dict:
    t0 = time.time()
    results = []
    for r in pool:
        for case in _rcp_load_tests(r):
            st, detail = _rcp_eval_case(r, case, pool)
            results.append({"key": f"{r['id']}::{case['name']}", "recipe": r["id"], "case": case["name"],
                            "status": st, "detail": detail})
    cnt = collections.Counter(x["status"] for x in results)
    return {"ok": cnt["fail"] == 0, "passed": cnt["pass"], "failed": cnt["fail"], "skipped": cnt["skip"],
            "total": len(results), "recipes": len(pool), "results": results,
            "ms": int((time.time() - t0) * 1000), "date": now_iso()}


@provide("recipe_regression")
def recipe_regression() -> dict:
    """Run every golden test of every active recipe through the dispatch order."""
    return _rcp_regression_run(_rcp_active_pool())


# --- lifecycle ----------------------------------------------------------------------------------

def _rcp_split(recipe: dict) -> tuple[dict, dict]:
    """Split a caller-supplied recipe into persisted core and inline parts."""
    core = {k: copy.deepcopy(v) for k, v in recipe.items()
            if k in _RCP_PERSIST_KEYS and not str(k).startswith("_")}
    inline: dict[str, Any] = {}
    plugins: dict[str, str] = {}
    if isinstance(recipe.get("plugins"), dict):
        plugins.update({str(k): v for k, v in recipe["plugins"].items() if isinstance(v, str)})
    if isinstance(recipe.get("plugin_code"), str) and recipe["plugin_code"].strip():
        plugins.setdefault("plugin", recipe["plugin_code"])
        if not _rcp_plugin_names(core):
            core["steps"] = list(core.get("steps") or []) + [{"op": "plugin", "name": "plugin"}]
    if plugins:
        inline["plugins"] = plugins
    if isinstance(recipe.get("skill"), str):
        inline["skill"] = recipe["skill"]
    elif isinstance(recipe.get("skill_md"), str) and recipe["skill_md"].strip():
        inline["skill"] = recipe["skill_md"]
    if isinstance(recipe.get("tests"), list):
        inline["tests"] = recipe["tests"]
    core.setdefault("type", "decode")
    core.setdefault("tags", [])
    core.setdefault("languages", [])
    core.setdefault("fingerprint", {})
    core.setdefault("steps", [])
    core.setdefault("expect", {})
    core.setdefault("confidence", 0.5)
    core.setdefault("provenance", {})
    core["stats"] = {"hits": 0, "successes": 0, "tokens_saved": 0}
    core["schema"] = RECIPE_SCHEMA_VERSION
    return core, inline


def _rcp_check_with_inline(core: dict, inline: dict, rdir: str | None = None) -> list[str]:
    probe = dict(core)
    if inline.get("plugins"):
        probe["plugins"] = inline["plugins"]
    if rdir:
        probe["_dir"] = rdir
    return recipe_validate(probe)


def _rcp_skill_template(core: dict) -> str:
    fp = core.get("fingerprint") or {}
    prov = core.get("provenance") or {}
    lines = [f"# {core.get('name')}", "",
             f"*Technique:* {core.get('technique') or '-'}  ",
             f"*Type:* {core.get('type', 'decode')}  ",
             f"*Languages:* {', '.join(core.get('languages') or []) or 'any'}  ",
             f"*Tags:* {', '.join(core.get('tags') or []) or '-'}", "",
             "## How the obfuscation works", "",
             core.get("description") or "_Describe the obfuscator structure here (reused as AI context "
                                        "when a variant needs a v2 patch)._", "",
             "## Fingerprint", ""]
    for k in ("regex_all", "regex_any", "doc_all", "doc_any", "fingerprints"):
        for p in fp.get(k) or []:
            lines.append(f"- `{k}`: `{p}`")
    lines += ["", "## Steps", ""]
    for i, s in enumerate(core.get("steps") or [], 1):
        args = ", ".join(f"{k}={json.dumps(v)}" for k, v in s.items() if k != "op")
        lines.append(f"{i}. `{s.get('op')}` {args}")
    lines += ["", "## Provenance", "",
              f"- sample sha256: `{prov.get('sample_sha256') or '-'}`",
              f"- provider: {prov.get('provider') or 'analyst'}",
              f"- date: {prov.get('date') or core.get('created') or now_iso()}", "",
              "## Notes for v2 patches", "",
              "_Keep the fingerprint on the obfuscator's structure, never on random identifiers, keys or "
              "offsets. Golden tests in tests/ are defanged; v2 must still pass them._", ""]
    return "\n".join(lines)


def _rcp_snapshot_write(rdir: Path, core: dict) -> None:
    snap = dict(core)
    srcs = _rcp_all_plugin_sources(dict(core, _dir=str(rdir)))
    if srcs:
        snap["plugins"] = srcs
    (rdir / "versions").mkdir(parents=True, exist_ok=True)
    _rcp_json_write(rdir / "versions" / f"v{int(core.get('version', 1))}.json", snap)


def _rcp_write_dir(rdir: Path, core: dict, inline: dict) -> None:
    rdir.mkdir(parents=True, exist_ok=True)
    plugins = inline.get("plugins")
    if plugins:
        (rdir / "plugins").mkdir(exist_ok=True)
        for old in list((rdir / "plugins").glob("*.py")):
            old.unlink()
        if (rdir / "plugin.py").exists():
            (rdir / "plugin.py").unlink()
        for name, src in plugins.items():
            if not _RCP_PLUGIN_NAME_RE.match(name):
                continue
            atomic_write(rdir / ("plugin.py" if name == "plugin" else f"plugins/{name}.py"), src.encode("utf-8"))
    if isinstance(inline.get("skill"), str):
        atomic_write(rdir / "SKILL.md", inline["skill"].encode("utf-8"))
    elif not (rdir / "SKILL.md").exists():
        atomic_write(rdir / "SKILL.md", _rcp_skill_template(core).encode("utf-8"))
    for i, t in enumerate(inline.get("tests") or []):
        c = _rcp_norm_case(t, f"case_{i + 1}")
        if c and c["input"]:
            _rcp_write_case(rdir, c["name"], c["input"], c["expected"], contains=c["contains"] or None,
                            not_contains=c["not_contains"] or None,
                            match=None if c["match"] else False, document=c["document"], lang=c["lang"],
                            requires=c["requires"] or None)
    _rcp_json_write(rdir / "recipe.json", core)
    _rcp_snapshot_write(rdir, core)


def _rcp_new_id(core: dict) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", str(core.get("name") or "recipe").lower()).strip("-")[:40] or "recipe"
    if len(base) < 2:
        base = f"recipe-{base}"
    h = sha256_hex(json.dumps([core.get("fingerprint"), core.get("steps")], sort_keys=True,
                              default=str).encode())[:6]
    rid, n = f"{base}-{h}", 1
    existing = {r["id"] for r in _rcp_all()}
    while rid in existing or (_rcp_learned_root() / rid).exists():
        n += 1
        rid = f"{base}-{h}-{n}"
    return rid


@provide("recipe_save_candidate")
def recipe_save_candidate(recipe: dict, sample_sha256: str = "", provider: str | None = None, *,
                          data: bytes | None = None, output: bytes | None = None, ctx: Any = None) -> str:
    """Save a new recipe as a CANDIDATE (from the AI or the editor); returns its id.

    Writes recipe.json, versions/v1.json, SKILL.md (template unless given), plugins, inline
    tests and a golden test from the sample layer -> output.  The layer bytes come from
    ``data`` or are looked up via the analysis (``ctx`` / provenance.analysis_id + layer_sha256);
    a post hook also adds golden tests from the finished analysis.
    """
    if not isinstance(recipe, dict):
        raise ValueError("recipe must be an object")
    core, inline = _rcp_split(recipe)
    with _RCP_LOCK:
        rid = core.get("id")
        if (not isinstance(rid, str) or not _RCP_ID_RE.match(rid) or _rcp_find(rid) is not None
                or (_rcp_learned_root() / rid).exists()):
            rid = _rcp_new_id(core)
        core["id"] = rid
        core["version"] = 1
        core["status"] = "candidate"
        core["created"] = core["updated"] = now_iso()
        for k in ("approved_at", "approved_version", "approved_by", "plugin_approved", "disabled_at"):
            core.pop(k, None)
        prov = dict(core.get("provenance") or {})
        prov.setdefault("sample_sha256", sample_sha256 or None)
        prov.setdefault("provider", provider)
        prov.setdefault("date", now_iso())
        prov.setdefault("source", "ai" if provider else "editor")
        core["provenance"] = prov
        errs = _rcp_check_with_inline(core, inline)
        if errs:
            raise ValueError("invalid recipe: " + "; ".join(errs[:10]))
        rdir = _rcp_learned_root() / rid
        _rcp_write_dir(rdir, core, inline)
    if ctx is None and prov.get("analysis_id"):
        ctx = _RCP_CTX_REFS.get(str(prov["analysis_id"]))
    if data is None and ctx is not None:
        for sha in (prov.get("layer_sha256"), sample_sha256):
            lyr = ctx.find_layer_by_hash(sha) if sha else None
            if lyr is not None:
                data = lyr.data
                break
    if data:
        out = output if output is not None else recipe_run(dict(core, _dir=str(rdir)), data)
        if out:
            _rcp_write_case(rdir, "golden", bytes(data), bytes(out), sample_sha256=sample_sha256 or None)
    if ctx is not None:
        _rcp_session_add(ctx, rid)
    _rcp_log().info("saved candidate recipe %s (provider %s)", rid, provider or "-")
    return rid


@provide("recipe_list")
def recipe_list(status: str | None = None) -> list[dict]:
    """List recipes (built-in + learned), optionally filtered by status."""
    return [_rcp_public(r) for r in _rcp_order(_rcp_all()) if status is None or r.get("status") == status]


@provide("recipe_get")
def recipe_get(rid: str) -> dict | None:
    """Full recipe: definition, SKILL.md, plugin sources, tests and version history."""
    r = _rcp_find(str(rid))
    return _rcp_public(r, full=True) if r else None


@provide("recipe_approve")
def recipe_approve(rid: str, approver: str | None = None) -> dict:
    """Approve a candidate: own tests + full regression must pass, then mark it ACTIVE."""
    r = _rcp_find(str(rid))
    if r is None:
        return {"ok": False, "id": rid, "reason": "recipe not found"}
    if r.get("_builtin"):
        with _RCP_LOCK:
            st = _rcp_state_load()
            st["builtin_status"].pop(r["id"], None)
            _rcp_state_save(st)
        return {"ok": True, "id": r["id"], "status": "active", "version": r.get("version", 1),
                "reason": "built-in recipe enabled"}
    errs = recipe_validate(r)
    if errs:
        return {"ok": False, "id": rid, "status": r.get("status"), "reason": "recipe is invalid",
                "errors": errs}
    own = []
    for c in _rcp_load_tests(r):
        s, d = _rcp_eval_case(r, c)
        own.append({"case": c["name"], "status": s, "detail": d})
    n_pass = sum(1 for x in own if x["status"] == "pass")
    n_fail = sum(1 for x in own if x["status"] == "fail")
    if n_fail or not n_pass:
        return {"ok": False, "id": rid, "status": r.get("status"), "own_tests": own,
                "reason": (f"{n_fail} own golden test(s) failed" if n_fail
                           else "no passing golden test (add a test case first)")}
    variants = recipe_variant_matrix(r)
    if variants.get("failed"):
        bad = [x for x in variants["results"] if x.get("status") == "fail"]
        return {"ok": False, "id": rid, "status": r.get("status"), "own_tests": own, "variants": variants,
                "reason": f"approval refused: {len(bad)} synthetic variant(s) not decoded "
                          f"(transforms: {', '.join('+'.join(x['transforms']) for x in bad[:4])})"}
    before_pool = _rcp_active_pool(exclude=r["id"])
    after_pool = _rcp_order(before_pool + [dict(r, status="active")])
    base = _rcp_regression_run(before_pool)
    after = _rcp_regression_run(after_pool)
    base_map = {x["key"]: x for x in base["results"]}
    regressions = []
    for x in after["results"]:
        b = base_map.get(x["key"])
        if b is not None and b["status"] == "pass" and x["status"] != "pass":
            regressions.append(x)
        elif b is None and x["recipe"] == r["id"] and x["status"] == "fail":
            regressions.append(x)
    summary = {k: after[k] for k in ("passed", "failed", "skipped", "total", "ms")}
    if regressions:
        return {"ok": False, "id": rid, "status": r.get("status"), "own_tests": own, "regression": summary,
                "regressions": regressions, "reason": f"approval refused: {len(regressions)} regression(s)"}
    with _RCP_LOCK:
        core = {k: v for k, v in r.items() if k in _RCP_PERSIST_KEYS}
        core["status"] = "active"
        core["approved_at"] = now_iso()
        core["approved_version"] = int(core.get("version", 1))
        core["approved_by"] = approver or "analyst"
        core["plugin_approved"] = {n: sha256_hex(s.encode("utf-8"))
                                   for n, s in _rcp_all_plugin_sources(r).items()}
        core.pop("disabled_at", None)
        core["stats"] = {"hits": 0, "successes": 0, "tokens_saved": 0}
        rdir = Path(r["_dir"])
        _rcp_json_write(rdir / "recipe.json", core)
        _rcp_snapshot_write(rdir, core)
    return {"ok": True, "id": rid, "status": "active", "version": core["approved_version"],
            "approved_at": core["approved_at"], "own_tests": own, "regression": summary, "regressions": []}


@provide("recipe_update")
def recipe_update(rid: str, recipe: dict, *, data: bytes | None = None, output: bytes | None = None) -> dict:
    """Save a new version (v2 patch) of a recipe as CANDIDATE; earlier versions are kept.

    The previously approved version stays in use until the new one is approved (the new
    version is never promoted here).  Updating a built-in recipe creates (or updates) a
    learned copy ``<id>.local``.
    """
    if not isinstance(recipe, dict):
        raise ValueError("recipe must be an object")
    old = _rcp_find(str(rid))
    if old is None:
        raise ValueError(f"recipe {rid} not found")
    if old.get("_builtin"):
        local_id = f"{old['id']}.local"[:64]
        local = _rcp_find(local_id)
        if local is None:
            rec = dict(recipe, id=local_id)
            rec["provenance"] = dict(rec.get("provenance") or {}, parent=old["id"],
                                     parent_version=old.get("version", 1))
            new_id = recipe_save_candidate(rec, "", None, data=data, output=output)
            return _rcp_public(_rcp_find(new_id) or {}, full=True)
        old = local
    core, inline = _rcp_split(recipe)
    with _RCP_LOCK:
        rdir = Path(old["_dir"])
        if not (rdir / "versions" / f"v{int(old.get('version', 1))}.json").exists():
            _rcp_snapshot_write(rdir, {k: v for k, v in old.items() if k in _RCP_PERSIST_KEYS})
        core["id"] = old["id"]
        core["version"] = max(_rcp_versions(old) + [int(old.get("version", 1))]) + 1
        core["status"] = "candidate"
        core["created"] = old.get("created") or now_iso()
        core["updated"] = now_iso()
        prev_active = int(old.get("version", 1)) if old.get("status") == "active" else old.get("approved_version")
        if prev_active:
            core["approved_version"] = prev_active
            core["approved_at"] = old.get("approved_at")
            core["plugin_approved"] = old.get("plugin_approved") or {}
        else:
            for k in ("approved_at", "approved_version", "plugin_approved"):
                core.pop(k, None)
        core.pop("approved_by", None)
        core.pop("disabled_at", None)
        prov = dict(old.get("provenance") or {})
        prov.update(core.get("provenance") or {})
        prov["parent_version"] = int(old.get("version", 1))
        prov["updated"] = now_iso()
        core["provenance"] = prov
        if "plugins" not in inline and _rcp_plugin_names(core):
            srcs = _rcp_all_plugin_sources(old)
            if srcs:
                inline["plugins"] = srcs
        errs = _rcp_check_with_inline(core, inline, str(rdir))
        if errs:
            raise ValueError("invalid recipe: " + "; ".join(errs[:10]))
        _rcp_write_dir(rdir, core, inline)
    if data:
        out = output if output is not None else recipe_run(dict(core, _dir=str(rdir)), data)
        if out:
            _rcp_write_case(rdir, f"golden_v{core['version']}", bytes(data), bytes(out))
    return _rcp_public(_rcp_find(core["id"]) or core, full=True)


@provide("recipe_disable")
def recipe_disable(rid: str) -> dict:
    """Disable a recipe (built-in: status override; learned: status 'disabled')."""
    r = _rcp_find(str(rid))
    if r is None:
        return {"ok": False, "id": rid, "reason": "recipe not found"}
    with _RCP_LOCK:
        if r.get("_builtin"):
            st = _rcp_state_load()
            st["builtin_status"][r["id"]] = "disabled"
            _rcp_state_save(st)
        else:
            core = {k: v for k, v in r.items() if k in _RCP_PERSIST_KEYS}
            core["status"] = "disabled"
            core["disabled_at"] = now_iso()
            _rcp_json_write(Path(r["_dir"]) / "recipe.json", core)
    return {"ok": True, "id": r["id"], "status": "disabled"}


@provide("recipe_delete")
def recipe_delete(rid: str) -> bool:
    """Delete a learned recipe (built-ins cannot be deleted, only disabled)."""
    r = _rcp_find(str(rid))
    if r is None or r.get("_builtin"):
        return False
    shutil.rmtree(r["_dir"], ignore_errors=True)
    return True


# --- export / import ------------------------------------------------------------------------------

_RCP_ZIP_MAX_MEMBERS = 2000
_RCP_ZIP_MAX_FILE = 8 * 1024 * 1024
_RCP_ZIP_MAX_TOTAL = 64 * 1024 * 1024


@provide("recipe_export")
def recipe_export(ids: list[str] | None = None, include_builtin: bool = False) -> bytes:
    """Zip pack of learned recipes (recipe.json, SKILL.md, plugins, tests, versions)."""
    buf = io.BytesIO()
    exported = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for r in _rcp_all():
            if ids is not None and r["id"] not in ids:
                continue
            if r.get("_builtin") and not include_builtin:
                continue
            d = Path(r["_dir"])
            for f in sorted(d.rglob("*")):
                rel = f.relative_to(d)
                if f.is_file() and not f.name.startswith(".tmp_") and "rules" not in rel.parts:
                    zf.writestr(f"{r['id']}/{rel.as_posix()}", f.read_bytes())
            exported.append(r["id"])
        zf.writestr("manifest.json", json.dumps({"app": APP_NAME, "version": VERSION, "created": now_iso(),
                                                 "schema": RECIPE_SCHEMA_VERSION, "recipes": exported},
                                                indent=2))
    return buf.getvalue()


def _rcp_zip_groups(blob: bytes, rejected: list[dict]) -> dict[str, dict[str, bytes]] | None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except (zipfile.BadZipFile, OSError) as exc:
        rejected.append({"id": None, "errors": [f"not a zip file: {exc}"]})
        return None
    groups: dict[str, dict[str, bytes]] = {}
    total = 0
    with zf:
        infos = zf.infolist()
        if len(infos) > _RCP_ZIP_MAX_MEMBERS:
            rejected.append({"id": None, "errors": ["too many members"]})
            return None
        for info in infos:
            name = info.filename.replace("\\", "/")
            if info.is_dir() or name == "manifest.json":
                continue
            parts = name.split("/")
            if (name.startswith("/") or ":" in parts[0] or any(p in ("", ".", "..") for p in parts)
                    or len(parts) < 2 or len(parts) > 4):
                rejected.append({"id": None, "errors": [f"unsafe member path {name[:80]!r}"]})
                continue
            if info.file_size > _RCP_ZIP_MAX_FILE:
                rejected.append({"id": parts[0], "errors": [f"member too large {name[:80]!r}"]})
                continue
            total += info.file_size
            if total > _RCP_ZIP_MAX_TOTAL:
                rejected.append({"id": None, "errors": ["pack too large"]})
                break
            data = zf.read(info)
            if len(data) > _RCP_ZIP_MAX_FILE:
                continue
            groups.setdefault(parts[0], {})["/".join(parts[1:])] = data
    return groups


def _rcp_pack_tests(files: dict[str, bytes]) -> list[dict]:
    tests = []
    for fn, b in sorted(files.items()):
        if not fn.startswith("tests/") or fn.count("/") != 1:
            continue
        stem, ext = os.path.splitext(fn[6:])
        if ext == ".json" and f"tests/{stem}.in" not in files:
            with contextlib.suppress(ValueError, UnicodeDecodeError):
                t = json.loads(b.decode("utf-8"))
                if isinstance(t, dict):
                    tests.append(dict(t, name=stem))
        elif ext == ".in":
            meta: dict[str, Any] = {}
            with contextlib.suppress(ValueError, UnicodeDecodeError):
                meta = json.loads(files.get(f"tests/{stem}.json", b"{}").decode("utf-8")) or {}
            t = dict(meta, name=stem, input_b64=base64.b64encode(b).decode())
            if f"tests/{stem}.out" in files:
                t["expected_b64"] = base64.b64encode(files[f"tests/{stem}.out"]).decode()
            tests.append(t)
    return tests


def _rcp_import_detailed(blob: bytes) -> dict:
    """Import a pack; returns {"imported": [ids], "rejected": [{"id", "errors"}]}."""
    imported: list[str] = []
    rejected: list[dict] = []
    groups = _rcp_zip_groups(blob, rejected)
    if groups is None:
        return {"imported": [], "rejected": rejected}
    for gid, files in sorted(groups.items()):
        try:
            rec = json.loads(files.get("recipe.json", b"").decode("utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("recipe.json is not an object")
        except (ValueError, UnicodeDecodeError) as exc:
            rejected.append({"id": gid, "errors": [f"recipe.json: {exc}"]})
            continue
        plugins = {}
        for fn, b in files.items():
            if fn == "plugin.py":
                plugins["plugin"] = b.decode("utf-8", "replace")
            elif fn.startswith("plugins/") and fn.endswith(".py") and fn.count("/") == 1:
                plugins[fn[8:-3]] = b.decode("utf-8", "replace")
        core, inline = _rcp_split(dict(rec, plugins=plugins) if plugins else rec)
        for k in ("approved_at", "approved_version", "approved_by", "plugin_approved", "disabled_at"):
            core.pop(k, None)
        core["status"] = "candidate"
        tests = _rcp_pack_tests(files)
        if tests:
            inline["tests"] = tests
        if "SKILL.md" in files:
            inline["skill"] = files["SKILL.md"].decode("utf-8", "replace")
        errs = _rcp_check_with_inline(core, inline)
        if errs:
            rejected.append({"id": rec.get("id") or gid, "errors": errs[:20]})
            continue
        with _RCP_LOCK:
            rid = core.get("id") if isinstance(core.get("id"), str) else gid
            if (not _RCP_ID_RE.match(rid or "") or _rcp_find(rid) is not None
                    or (_rcp_learned_root() / rid).exists()):
                suffix = sha256_hex(files.get("recipe.json", b""))[:6]
                stem = (rid if _RCP_ID_RE.match(rid or "") else "imported")[:48]
                rid, n = f"{stem}-imp-{suffix}", 1
                while _rcp_find(rid) is not None or (_rcp_learned_root() / rid).exists():
                    n += 1
                    rid = f"{stem}-imp-{suffix}-{n}"
            core["id"] = rid
            core.setdefault("version", 1)
            core["provenance"] = dict(core.get("provenance") or {}, imported_at=now_iso())
            core["updated"] = now_iso()
            rdir = _rcp_learned_root() / rid
            _rcp_write_dir(rdir, core, inline)
            for fn, b in files.items():
                if re.fullmatch(r"versions/v\d{1,4}\.json", fn) and fn != f"versions/v{core['version']}.json":
                    with contextlib.suppress(ValueError, UnicodeDecodeError):
                        snap = json.loads(b.decode("utf-8"))
                        if isinstance(snap, dict) and not recipe_validate(
                                {k: v for k, v in snap.items() if k != "id"} | {"id": rid}):
                            snap["id"] = rid
                            snap.pop("plugin_approved", None)
                            if snap.get("status") == "active":
                                snap["status"] = "candidate"
                            _rcp_json_write(rdir / fn, snap)
        imported.append(rid)
    return {"imported": imported, "rejected": rejected}


def _rcp_read_stdin(limit: int) -> bytes:
    """Read stdin in chunks up to ``limit`` bytes (no up-front allocation of the whole limit)."""
    buf = bytearray()
    while True:
        chunk = sys.stdin.buffer.read1(1 << 20)
        if not chunk:
            return bytes(buf)
        if len(buf) + len(chunk) > limit:
            raise ValueError(f"request exceeds {limit} bytes")
        buf += chunk


@provide("recipe_import")
def recipe_import(blob: bytes) -> list[str]:
    """Import a recipe pack zip; every recipe is validated and becomes a CANDIDATE."""
    res = _rcp_import_detailed(blob)
    for rj in res["rejected"]:
        _rcp_log().warning("recipe import rejected %s: %s", rj.get("id"), "; ".join(rj["errors"])[:500])
    return res["imported"]


provide("recipe_import_report")(_rcp_import_detailed)


# --- plugins: AST allow-list + isolated execution ---------------------------------------------------

_RCP_PLUGIN_IMPORTS = frozenset({"base64", "zlib", "gzip", "bz2", "lzma", "binascii", "struct", "re", "json",
                                 "math", "itertools", "string", "codecs", "hashlib"})
_RCP_PLUGIN_BAD_NAMES = frozenset({
    "os", "sys", "subprocess", "socket", "ctypes", "importlib", "eval", "exec", "compile", "__import__",
    "open", "globals", "locals", "vars", "setattr", "delattr", "input", "breakpoint", "help", "exit",
    "quit", "builtins", "__builtins__", "io", "pathlib", "shutil", "pickle", "marshal", "file", "dir",
    "type", "object", "super", "memoryview", "classmethod", "staticmethod", "property",
})
_RCP_PLUGIN_BAD_ATTRS = frozenset({
    "os", "sys", "io", "builtins", "subprocess", "socket", "ctypes", "importlib", "shutil", "pathlib",
    "open", "GzipFile", "BZ2File", "LZMAFile", "EncodedFile", "StreamReaderWriter", "StreamRecoder",
    "fdopen", "file", "Formatter", "get_field", "format_map", "load", "dump", "system", "popen",
    "spawn", "remove", "unlink", "rmdir", "mkdir", "warnings", "functools", "types", "inspect", "gc",
    "time", "signal", "threading", "tempfile", "glob", "enum", "copyreg", "collections",
})
_RCP_PLUGIN_BAD_ATTR_PREFIXES = ("_", "f_", "gi_", "cr_", "ag_", "tb_", "co_", "func_", "im_")


def plugin_check(source: str) -> list[str]:
    """AST allow-list for recipe plugins; returns violations (empty = acceptable).

    Only whitelisted pure modules may be imported; no os/subprocess/socket/ctypes/importlib,
    eval/exec/compile/__import__/open/globals/locals, getattr with private names, attributes
    starting with '_' or frame/code introspection, file I/O, classes.  Requires a top-level
    ``def decode(data: bytes) -> bytes``.
    """
    if not isinstance(source, str) or not source.strip():
        return ["plugin source is empty"]
    if len(source) > 50_000:
        return ["plugin source longer than 50000 characters"]
    try:
        tree = ast.parse(source, "<plugin>", "exec")
    except SyntaxError as exc:
        return [f"syntax error: {exc.msg} (line {exc.lineno})"]
    errs: list[str] = []

    def bad(node: ast.AST, msg: str) -> None:
        errs.append(f"line {getattr(node, 'lineno', '?')}: {msg}")

    def bad_attr(name: str) -> bool:
        return name.startswith(_RCP_PLUGIN_BAD_ATTR_PREFIXES) or name in _RCP_PLUGIN_BAD_ATTRS

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if "." in a.name or a.name not in _RCP_PLUGIN_IMPORTS:
                    bad(node, f"import of '{a.name}' is not allowed")
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module or "." in node.module or node.module not in _RCP_PLUGIN_IMPORTS:
                bad(node, f"import from '{node.module}' is not allowed")
            for a in node.names:
                if a.name == "*" or bad_attr(a.name):
                    bad(node, f"importing '{a.name}' is not allowed")
        elif isinstance(node, ast.Name):
            if node.id in _RCP_PLUGIN_BAD_NAMES:
                bad(node, f"use of '{node.id}' is not allowed")
            elif node.id.startswith("__"):
                bad(node, f"dunder name '{node.id}' is not allowed")
        elif isinstance(node, ast.Attribute):
            if bad_attr(node.attr):
                bad(node, f"attribute '{node.attr}' is not allowed")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
            arg = node.args[1] if len(node.args) > 1 else None
            if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                    and arg.value.isidentifier() and not bad_attr(arg.value)):
                bad(node, "getattr is only allowed with a literal public attribute name")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "__" in node.value:
            bad(node, "string constants containing '__' are not allowed")
        elif isinstance(node, (ast.ClassDef, ast.AsyncFunctionDef, ast.Await, ast.AsyncFor, ast.AsyncWith,
                               ast.Global, ast.Nonlocal)):
            bad(node, f"{type(node).__name__} is not allowed")
        elif isinstance(node, ast.FunctionDef):
            if node.name.startswith("_"):
                bad(node, f"function name '{node.name}' is not allowed")
            for d in node.decorator_list:
                bad(d, "decorators are not allowed")
        elif isinstance(node, ast.arg) and node.arg.startswith("__"):
            bad(node, f"argument name '{node.arg}' is not allowed")
    dec = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "decode"]
    if not dec:
        errs.append("plugin must define a top-level 'def decode(data: bytes) -> bytes'")
    else:
        a = dec[0].args
        if len(a.args) + len(a.posonlyargs) != 1 or a.vararg or a.kwarg or a.kwonlyargs:
            errs.append("decode() must take exactly one argument (data: bytes)")
    return errs


provide("plugin_check")(plugin_check)


class _RcpModuleProxy:
    """Read-only view of a whitelisted module: public, non-module, non-file-I/O attributes."""

    __slots__ = ("_m",)

    def __init__(self, mod: types.ModuleType) -> None:
        object.__setattr__(self, "_m", mod)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_") or name in _RCP_PLUGIN_BAD_ATTRS:
            raise AttributeError(name)
        val = getattr(object.__getattribute__(self, "_m"), name)
        if isinstance(val, types.ModuleType):
            raise AttributeError(name)
        return val

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("read-only module")


def _rcp_safe_import(name: str, g: Any = None, loc: Any = None, fromlist: Any = (), level: int = 0) -> Any:
    if level or "." in name or name not in _RCP_PLUGIN_IMPORTS:
        raise ImportError(f"import of '{name}' is not allowed in plugins")
    return _RcpModuleProxy(importlib.import_module(name))


def _rcp_safe_getattr(obj: Any, name: str, *default: Any) -> Any:
    if not isinstance(name, str) or name.startswith(_RCP_PLUGIN_BAD_ATTR_PREFIXES) or name in _RCP_PLUGIN_BAD_ATTRS:
        raise AttributeError("attribute not allowed")
    return getattr(obj, name, *default)


def _rcp_safe_builtins() -> dict:
    import builtins as _b
    names = ("abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr", "dict",
             "divmod", "enumerate", "filter", "float", "frozenset", "hash", "hex", "int", "isinstance",
             "issubclass", "iter", "len", "list", "map", "max", "min", "next", "oct", "ord", "pow", "range",
             "repr", "reversed", "round", "set", "slice", "sorted", "str", "sum", "tuple", "zip",
             "Exception", "ValueError", "TypeError", "KeyError", "IndexError", "ZeroDivisionError",
             "StopIteration", "RuntimeError", "ArithmeticError", "OverflowError", "UnicodeDecodeError",
             "UnicodeEncodeError", "UnicodeError", "LookupError", "AssertionError", "NotImplementedError")
    safe = {n: getattr(_b, n) for n in names}
    safe["__import__"] = _rcp_safe_import
    safe["getattr"] = _rcp_safe_getattr
    return safe


_RCP_CHILD_MARK = "NPA-PLUGIN-RESULT "


def _rcp_plugin_execute_here(source: str, data: bytes) -> dict:
    """Execute an AST-checked plugin in THIS (isolated child) process."""
    errs = plugin_check(source)
    if errs:
        return {"ok": False, "error": "plugin rejected: " + "; ".join(errs[:5])}
    env: dict[str, Any] = {"__builtins__": _rcp_safe_builtins(), "__name__": "npa_plugin"}
    try:
        code = compile(source, "<npa-plugin>", "exec")
        exec(code, env)  # noqa: S102 - AST-checked, restricted builtins, isolated child, no network
        fn = env.get("decode")
        if not callable(fn):
            return {"ok": False, "error": "decode() not defined"}
        out = fn(bytes(data))
    except BaseException as exc:  # noqa: BLE001 - report every plugin failure
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:500]}
    if isinstance(out, str):
        out = out.encode("utf-8")
    if isinstance(out, bytearray):
        out = bytes(out)
    if not isinstance(out, bytes):
        return {"ok": False, "error": "decode() must return bytes"}
    if len(out) > LIMITS["max_layer_bytes"]:
        return {"ok": False, "error": "plugin output too large"}
    return {"ok": True, "data_b64": base64.b64encode(out).decode()}


def _rcp_cmd_run_plugin(args: argparse.Namespace) -> int:
    """Internal isolated runner: stdin JSON {source, data_b64} -> stdout JSON result."""
    block_network_in_this_process()

    def reply(obj: dict) -> int:
        sys.stdout.write(_RCP_CHILD_MARK + json.dumps(obj) + "\n")
        sys.stdout.flush()
        return 0 if obj.get("ok", True) else 1

    if getattr(args, "probe_network", False):
        blocked = True
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.close()
            blocked = False
        except OSError:
            pass
        try:
            socket.getaddrinfo("localhost", 80)
            blocked = False
        except OSError:
            pass
        return reply({"ok": True, "network_blocked": blocked})
    if os.environ.get("NPA_ISOLATED_CHILD") != "1":
        return reply({"ok": False, "error": "run-plugin only runs as an isolated child of NonPE Analyser"})
    try:
        raw = _rcp_read_stdin(LIMITS["max_layer_bytes"] * 2)
        req = json.loads(raw)
        del raw
        source = req["source"]
        data = base64.b64decode(req.pop("data_b64", None) or "")
        del req
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        return reply({"ok": False, "error": f"bad request: {exc}"})
    sys.setrecursionlimit(400)
    return reply(_rcp_plugin_execute_here(source, data))


command("run-plugin", "internal: isolated recipe-plugin runner (stdin/stdout only, no network)",
        lambda p: p.add_argument("--probe-network", action="store_true", help=argparse.SUPPRESS)
        )(_rcp_cmd_run_plugin)


def _rcp_parse_child(out: bytes) -> dict | None:
    for line in reversed(out.decode("utf-8", "replace").splitlines()):
        if line.startswith(_RCP_CHILD_MARK):
            with contextlib.suppress(ValueError):
                obj = json.loads(line[len(_RCP_CHILD_MARK):])
                return obj if isinstance(obj, dict) else None
    return None


def _rcp_plugin_exec(source: str, data: bytes, timeout_s: int | None = None, prefer_sandbox: bool = True) -> bytes:
    """Run a plugin's ``decode(data)`` isolated (Docker sandbox if available, else a child process)."""
    errs = plugin_check(source)
    if errs:
        raise RecipeError("plugin rejected: " + "; ".join(errs[:5]))
    timeout = int(timeout_s or LIMITS["plugin_timeout_s"])
    if prefer_sandbox:
        avail, runner = service("sandbox_available"), service("sandbox_run_plugin")
        if avail is not None and runner is not None:
            try:
                if avail():
                    res = runner(source, data, timeout_s=timeout)
                    if isinstance(res, (bytes, bytearray)):
                        return bytes(res)
                    if isinstance(res, dict):
                        if res.get("ok") is False or res.get("error"):
                            raise RecipeError(f"plugin failed in sandbox: {str(res.get('error'))[:300]}")
                        b = _rcp_b64d(res.get("data_b64"))
                        if b is not None:
                            return b
            except RecipeError:
                raise
            except Exception as exc:  # noqa: BLE001 - fall back to the isolated child
                _rcp_log().info("sandbox plugin run failed, using isolated child: %s", exc)
    req = json.dumps({"source": source, "data_b64": base64.b64encode(data).decode()}).encode()
    rc, out, err = run_isolated(["run-plugin"], stdin=req, timeout_s=timeout, mem_mb=LIMITS["plugin_memory_mb"])
    if rc == -9:
        raise RecipeError(f"plugin timed out after {timeout}s and was killed")
    res = _rcp_parse_child(out)
    if res is None:
        raise RecipeError(f"plugin runner failed (rc {rc}): {err.decode('utf-8', 'replace')[-300:]}")
    if not res.get("ok"):
        raise RecipeError(f"plugin failed: {res.get('error')}")
    b = _rcp_b64d(res.get("data_b64"))
    if b is None:
        raise RecipeError("plugin returned no data")
    return b


# --- CLI -----------------------------------------------------------------------------------------

def _rcp_cli_print(data: bytes) -> None:
    txt = decode_text(data).replace("\r\n", "\n")
    txt = "".join(ch if ch.isprintable() or ch in "\n\t" else "?" for ch in txt)
    sys.stdout.write(txt + ("" if txt.endswith("\n") else "\n"))


def _rcp_cmd_deob(args: argparse.Namespace) -> int:
    """``deob <file> --recipe <id>``: apply a local recipe repeatedly (zero AI)."""
    r = _rcp_find(args.recipe)
    if r is None:
        print(f"recipe '{args.recipe}' not found", file=sys.stderr)
        return 2
    try:
        data = Path(args.file).read_bytes()[: LIMITS["max_sample_bytes"]]
    except OSError as exc:
        print(f"cannot read {args.file}: {exc}", file=sys.stderr)
        return 2
    if r.get("type") == "detection":
        hit = _rcp_detect_match(r, _rcp_subject(data))
        print(f"{r.get('technique')}: {'MATCH' if hit else 'no match'}")
        return 0 if hit else 1
    layers = 0
    cur = data
    for _ in range(max(1, min(int(args.max_depth), LIMITS["max_depth_cap"]))):
        out = recipe_run(r, cur)
        if out is None:
            break
        cur = out
        layers += 1
        if not _rcp_fp_match(r, _rcp_subject(cur)):
            break
    if not layers:
        print(f"recipe '{r['id']}' did not decode this file", file=sys.stderr)
        return 1
    print(f"[{r.get('technique') or r.get('name')}] applied {layers} layer(s) locally, 0 AI calls",
          file=sys.stderr)
    if args.out:
        Path(args.out).write_bytes(cur)
        print(f"wrote {len(cur)} bytes to {args.out}", file=sys.stderr)
    else:
        _rcp_cli_print(cur)
    return 0


command("deob", "decode a file with one local recipe (zero AI)",
        lambda p: (p.add_argument("file"), p.add_argument("--recipe", required=True),
                   p.add_argument("--out", help="write the decoded bytes to this file"),
                   p.add_argument("--max-depth", type=int, default=LIMITS["default_max_depth"]))
        )(_rcp_cmd_deob)


def _rcp_cmd_export(args: argparse.Namespace) -> int:
    out = Path(args.out or f"npa_recipes_{time.strftime('%Y%m%d')}.zip")
    blob = recipe_export(include_builtin=bool(args.all))
    out.write_bytes(blob)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        n = len(json.loads(zf.read("manifest.json"))["recipes"])
    print(f"exported {n} recipe(s) to {out}")
    return 0


command("export-recipes", "export learned recipes as a zip pack",
        lambda p: (p.add_argument("--out"), p.add_argument("--all", action="store_true",
                                                          help="include built-in recipes"))
        )(_rcp_cmd_export)


def _rcp_cmd_import(args: argparse.Namespace) -> int:
    try:
        blob = Path(args.zip).read_bytes()
    except OSError as exc:
        print(f"cannot read {args.zip}: {exc}", file=sys.stderr)
        return 2
    res = _rcp_import_detailed(blob)
    for rid in res["imported"]:
        print(f"imported {rid} (candidate - approve it to activate)")
    for rj in res["rejected"]:
        print(f"REJECTED {rj.get('id')}: {'; '.join(rj['errors'])[:400]}", file=sys.stderr)
    return 0 if res["imported"] else 1


command("import-recipes", "import a recipe pack zip (recipes become candidates)",
        lambda p: p.add_argument("zip"))(_rcp_cmd_import)


def _rcp_cmd_recipes(args: argparse.Namespace) -> int:
    act = args.action
    if act == "list":
        for r in recipe_list():
            print(f"{r['id']:<40} v{r.get('version', 1):<3} {r.get('status', ''):<10} "
                  f"{r.get('type', 'decode'):<9} {r.get('technique') or r.get('name')}")
        return 0
    if act == "regression":
        res = recipe_regression()
        for x in res["results"]:
            if x["status"] != "pass":
                print(f"  [{x['status'].upper()}] {x['key']}: {x['detail']}")
        print(f"{res['passed']} passed, {res['failed']} failed, {res['skipped']} skipped")
        return 0 if res["ok"] else 1
    if act == "validate":
        bad = 0
        for r in _rcp_all():
            errs = recipe_validate(r)
            if errs:
                bad += 1
                print(f"{r['id']}: " + "; ".join(errs))
        print("all recipes valid" if not bad else f"{bad} invalid recipe(s)")
        return 1 if bad else 0
    if not args.id:
        print("recipe id required", file=sys.stderr)
        return 2
    if act == "show":
        r = recipe_get(args.id)
        print(json.dumps(r, indent=2, default=str) if r else "not found")
        return 0 if r else 1
    res = recipe_approve(args.id) if act == "approve" else recipe_disable(args.id)
    print(json.dumps({k: v for k, v in res.items() if k != "own_tests"}, indent=2, default=str))
    return 0 if res.get("ok") else 1


command("recipes", "recipe library: list | show | approve | disable | regression | validate",
        lambda p: (p.add_argument("action", choices=("list", "show", "approve", "disable", "regression",
                                                     "validate")),
                   p.add_argument("id", nargs="?"))
        )(_rcp_cmd_recipes)


@setup_check("recipes", priority=70)
def _rcp_setup_check(verbose: bool) -> list[dict]:
    root = _rcp_builtin_dir()
    builtins_ = _rcp_load_builtins()
    bad = [r["id"] for r in builtins_ if recipe_validate(r)]
    return [{"status": "ok" if root and not bad else "WARN",
             "note": f"{len(builtins_)} built-in recipes" + (f", invalid: {', '.join(bad)}" if bad else "")
             + ("" if root else " (builtin_recipes/ folder not found)")},
            {"status": "ok", "note": f"{len(_rcp_load_learned())} learned recipes in {_rcp_learned_root()}"}]


# --- selftests -----------------------------------------------------------------------------------

@contextlib.contextmanager
def _rcp_temp_data() -> Iterator[Path]:
    old = os.environ.get("NPA_DATA_DIR")
    tmp = tempfile.mkdtemp(prefix="npa_rcp_")
    os.environ["NPA_DATA_DIR"] = tmp
    reset_config_cache()
    try:
        yield Path(tmp)
    finally:
        if old is None:
            os.environ.pop("NPA_DATA_DIR", None)
        else:
            os.environ["NPA_DATA_DIR"] = old
        reset_config_cache()
        shutil.rmtree(tmp, ignore_errors=True)


def _rcp_xor_sample(text: str) -> bytes:
    enc = base64.b64encode(bytes(b ^ 0x5A for b in text.encode())).decode()
    return (f"$k = 0x5A\r\n$p = XorDecode('{enc}') -Key $k\r\n"
            f"& ([scriptblock]::Create($p))\r\n").encode()


_RCP_XOR_RECIPE = {
    "name": "Custom XOR 0x5A + Base64 loader",
    "technique": "XOR (0x5A) + Base64 encoded PowerShell",
    "tags": ["xor", "base64"], "languages": ["powershell", "text"],
    "fingerprint": {"regex_all": [r"XorDecode\('[A-Za-z0-9+/=]{8,4000}'\)", r"0x5A"]},
    "steps": [{"op": "regex_extract", "pattern": r"XorDecode\('([A-Za-z0-9+/=]{8,4000})'\)", "group": 1},
              {"op": "b64"}, {"op": "xor", "key_hex": "5a"}],
    "expect": {"contains": ["Write-Host"]}, "confidence": 0.9,
}


def _rcp_sim_tiers(ctx: AnalysisContext, layer: Layer) -> tuple[Any, list | None]:
    """Run the recipe and ai tiers like the pipeline would (first non-empty result wins)."""
    for e in REG.engines_for(layer.lang, layer.kind):
        if e.tier not in ("recipe", "ai"):
            continue
        if e.tier == "ai" and not ctx.ai_allowed():
            continue
        res = e.fn(ctx, layer)
        if res:
            return e, res
    return None, None


def _rcp_script_layer(ctx: AnalysisContext, data: bytes, lang: str = "powershell") -> Layer:
    lyr = ctx.add_layer(data)
    lyr.kind, lyr.lang = "script", lang
    return lyr


@selftest("recipes: learned candidate -> approved -> reused with zero AI", "recipes")
def _rcp_st_learn_reuse() -> None:
    calls = {"n": 0}

    def fake_ai(ctx: Any, layer: Any) -> None:
        calls["n"] += 1
        return None

    entry = _Entry("selftest-fake-ai", fake_ai, 0, ("*",), "ai")
    REG.engines.append(entry)
    try:
        with _rcp_temp_data():
            s1 = _rcp_xor_sample('Write-Host "hello"')
            rid = recipe_save_candidate(dict(_RCP_XOR_RECIPE), sha256_hex(s1), None, data=s1)
            r = recipe_get(rid)
            assert r and r["status"] == "candidate" and r["test_count"] == 1, r
            assert r["skill_md"].startswith("# Custom XOR")
            opts = AnalysisOptions(ai=True, provider="selftest-fake")
            s2 = _rcp_xor_sample('Write-Host "hello again"')
            ctx0 = AnalysisContext(s2, "other.ps1", opts)
            assert _rcp_engine(ctx0, _rcp_script_layer(ctx0, s2)) is None, "candidate used outside its analysis"
            ctx0.cleanup()
            res = recipe_approve(rid)
            assert res["ok"], res
            assert recipe_get(rid)["status"] == "active" and recipe_get(rid)["approved_at"]
            ctx = AnalysisContext(s2, "new.ps1", opts)
            lyr = _rcp_script_layer(ctx, s2)
            tri = service("triage")
            if tri:
                with contextlib.suppress(Exception):
                    lyr.triage = tri(s2, "new.ps1")
            e, kids = _rcp_sim_tiers(ctx, lyr)
            assert e is not None and e.tier == "recipe", f"winner {e and e.name}"
            assert calls["n"] == 0, f"AI engine called {calls['n']} times"
            ch = kids[0]
            assert ch.recipe_id == rid and b'Write-Host "hello again"' in ch.data, ch
            assert ch.technique == _RCP_XOR_RECIPE["technique"]
            assert ch.meta["tokens_saved"] > 0
            ctx.add_layer(ch.data, parent=lyr, child=ch)
            _rcp_detection_rule(ctx)
            assert any(u["id"] == rid for u in ctx.recipes_used), ctx.recipes_used
            assert ctx.ai_usage["tokens_saved"] > 0
            st = _rcp_find(rid)["stats"]
            assert st["hits"] >= 1 and st["successes"] >= 1 and st["tokens_saved"] > 0, st
            ctx.cleanup()
            # a candidate created in the same analysis IS used automatically
            ctx2 = AnalysisContext(s2, "same.ps1", opts)
            rec2 = dict(_RCP_XOR_RECIPE, name="Same-analysis XOR", confidence=0.95)
            rec2["fingerprint"] = {"regex_all": [r"XorDecode\('[A-Za-z0-9+/=]{8,4000}'\) -Key"]}
            rid2 = recipe_save_candidate(rec2, ctx2.sha256, "selftest", ctx=ctx2)
            kids2 = _rcp_engine(ctx2, _rcp_script_layer(ctx2, s2))
            assert kids2 and kids2[0].recipe_id == rid2, kids2
            ctx2.cleanup()
    finally:
        REG.engines.remove(entry)


@selftest("recipes: approval refused on failing golden test or regression", "recipes")
def _rcp_st_refuse() -> None:
    with _rcp_temp_data():
        s1 = _rcp_xor_sample('Write-Host "hello"')
        bad = dict(_RCP_XOR_RECIPE, tests=[{"name": "bad", "input": s1.decode(),
                                            "expected": 'Write-Host "WRONG"'}])
        rid = recipe_save_candidate(bad, "", None)
        res = recipe_approve(rid)
        assert not res["ok"] and "failed" in res["reason"], res
        assert recipe_get(rid)["status"] == "candidate"
        rid0 = recipe_save_candidate(dict(_RCP_XOR_RECIPE, name="untested"), "", None)
        assert not recipe_approve(rid0)["ok"]
        if _rcp_find("ps-encodedcommand") is None:
            raise AssertionError("built-in ps-encodedcommand recipe missing")
        inp = "powershell -enc QQBBAEEAQQBBAEEAQQBBAEEAQQBB"
        thief = {"name": "Greedy reverser", "technique": "Reverse",
                 "languages": ["powershell", "batch", "text"],
                 "fingerprint": {"regex_all": [r"(?i)-e[a-z]{0,20}\s+[A-Za-z0-9+/]{20}"]},
                 "steps": [{"op": "reverse"}],
                 "tests": [{"name": "own", "input": inp, "expected": inp[::-1]}]}
        rid2 = recipe_save_candidate(thief, "", None)
        res2 = recipe_approve(rid2)
        assert not res2["ok"] and res2.get("regressions"), res2
        assert any(x["recipe"] == "ps-encodedcommand" for x in res2["regressions"]), res2["regressions"]
        assert recipe_get(rid2)["status"] == "candidate"


@selftest("recipes: v2 update keeps v1 history", "recipes")
def _rcp_st_v2() -> None:
    with _rcp_temp_data():
        s1 = _rcp_xor_sample('Write-Host "hello"')
        rid = recipe_save_candidate(dict(_RCP_XOR_RECIPE), "", None, data=s1)
        assert recipe_approve(rid)["ok"]
        v2 = dict(_RCP_XOR_RECIPE, confidence=0.8, version=2, status="candidate")
        v2["fingerprint"] = {"regex_all": [r"XorDecode\('[A-Za-z0-9+/=]{8,4000}'\)", r"(?i)0x5A"]}
        upd = recipe_update(rid, v2)
        assert upd["version"] == 2 and upd["status"] == "candidate", upd
        assert upd["versions"] == [1, 2], upd["versions"]
        h1 = next(h for h in upd["history"] if h["version"] == 1)
        assert h1["fingerprint"]["regex_all"][1] == "0x5A" and h1["status"] == "active", h1
        ctx = AnalysisContext(s1, "x.ps1")
        kids = _rcp_engine(ctx, _rcp_script_layer(ctx, s1))
        assert kids and kids[0].meta["recipe_version"] == 1, kids
        ctx.cleanup()
        res = recipe_approve(rid)
        assert res["ok"] and res["version"] == 2, res
        assert recipe_get(rid)["active_version"] == 2
        assert recipe_disable(rid)["status"] == "disabled"
        ctx3 = AnalysisContext(s1, "z.ps1")
        assert all(r["id"] != rid for r in _rcp_engine_pool(ctx3))
        ctx3.cleanup()


@selftest("recipes: export/import roundtrip", "recipes")
def _rcp_st_export_import() -> None:
    src = "import base64\n\ndef decode(data: bytes) -> bytes:\n    return base64.b64decode(data)\n"
    with _rcp_temp_data():
        s1 = _rcp_xor_sample('Write-Host "hello"')
        rid = recipe_save_candidate(dict(_RCP_XOR_RECIPE), "", None, data=s1)
        assert recipe_approve(rid)["ok"]
        prid = recipe_save_candidate({"name": "Plugin b64", "technique": "Base64 (plugin)",
                                      "fingerprint": {"regex_all": [r"^[A-Za-z0-9+/=]{8,100}$"]},
                                      "plugin_code": src}, "", "selftest")
        blob = recipe_export()
    with _rcp_temp_data():
        ids = recipe_import(blob)
        assert set(ids) == {rid, prid}, ids
        r = recipe_get(rid)
        assert r["status"] == "candidate" and r["test_count"] == 1 and r["skill_md"], r
        p = recipe_get(prid)
        assert p["has_plugin"] and p["plugin_sources"].get("plugin") == src and not p.get("plugin_approved"), p
        assert recipe_approve(rid)["ok"]
        again = recipe_import(blob)
        assert len(again) == 2 and rid not in again, again
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../evil/recipe.json", "{}")
            zf.writestr("bad/recipe.json", json.dumps({"name": "x", "steps": [{"op": "exec"}]}))
        rep = _rcp_import_detailed(buf.getvalue())
        assert not rep["imported"] and len(rep["rejected"]) == 2, rep


@selftest("recipes: plugin_check rejects dangerous code", "recipes")
def _rcp_st_plugin_check() -> None:
    good = ("import base64, zlib\n\ndef decode(data: bytes) -> bytes:\n"
            "    return zlib.decompress(base64.b64decode(data))\n")
    assert plugin_check(good) == [], plugin_check(good)
    d = "def decode(data):\n    return "
    bad = {
        "os": "import os\ndef decode(data):\n    return data",
        "subprocess": "import subprocess\ndef decode(data):\n    return data",
        "socket": "import socket\ndef decode(data):\n    return data",
        "from os": "from os import path\ndef decode(data):\n    return data",
        "ctypes": "import ctypes\ndef decode(data):\n    return data",
        "importlib": "import importlib\ndef decode(data):\n    return data",
        "open": d + "open('x', 'rb').read()",
        "eval": d + "eval('1')",
        "exec": d + "exec('1')",
        "compile": d + "compile('1', 'x', 'eval')",
        "__import__": d + "__import__('os')",
        "dunder attr": d + "().__class__.__bases__[0].__subclasses__()",
        "getattr dunder": d + "getattr(data, '__class__')",
        "getattr dynamic": d + "getattr(data, 'x' + 'y')",
        "module.os": "import gzip\ndef decode(data):\n    return gzip.os.system('x')",
        "gzip.open": "import gzip\ndef decode(data):\n    return gzip.open('x').read()",
        "frames": d + "(x for x in ()).gi_frame.f_back",
        "globals": d + "globals()",
        "private attr": "import re\ndef decode(data):\n    return re._compile",
        "no decode": "def other(data):\n    return data",
        "syntax": "def decode(data:\n",
        "class": "class X:\n    pass\ndef decode(data):\n    return data",
    }
    for what, src in bad.items():
        assert plugin_check(src), f"plugin_check accepted: {what}"


@selftest("recipes: run-plugin isolation in a child process, network blocked", "recipes")
def _rcp_st_run_plugin() -> None:
    src = "import base64\n\ndef decode(data: bytes) -> bytes:\n    return base64.b64decode(data)[::-1]\n"
    out = _rcp_plugin_exec(src, base64.b64encode(b"olleh"), timeout_s=60, prefer_sandbox=False)
    assert out == b"hello", out
    rc, so, se = run_isolated(["run-plugin", "--probe-network"], b"", 60, LIMITS["plugin_memory_mb"])
    res = _rcp_parse_child(so)
    assert res and res.get("network_blocked") is True, (rc, so[-300:], se[-300:])
    req = json.dumps({"source": "import os\ndef decode(data):\n    return data", "data_b64": ""}).encode()
    rc, so, se = run_isolated(["run-plugin"], req, 60, LIMITS["plugin_memory_mb"])
    res = _rcp_parse_child(so)
    assert res and not res["ok"] and "rejected" in res["error"], (rc, so[-300:], se[-300:])
    rec = {"name": "plugin recipe", "technique": "plugin",
           "fingerprint": {"regex_all": ["^[A-Za-z0-9+/=]{4,40}$"]},
           "steps": [{"op": "plugin", "name": "plugin"}], "plugins": {"plugin": src}}
    assert recipe_validate(rec) == [], recipe_validate(rec)
    assert recipe_run(rec, base64.b64encode(b"dlrow")) == b"world"


@selftest("recipes: plugin infinite loop is killed by the timeout", "recipes")
def _rcp_st_plugin_timeout() -> None:
    src = "def decode(data):\n    while True:\n        pass\n"
    t0 = time.time()
    try:
        _rcp_plugin_exec(src, b"x", timeout_s=4, prefer_sandbox=False)
    except RecipeError as exc:
        assert "timed out" in str(exc), exc
    else:
        raise AssertionError("infinite loop was not killed")
    assert time.time() - t0 < 30


@selftest("recipes: op-DSL ops and regex safety", "recipes")
def _rcp_st_ops() -> None:
    def run(steps: list, data: bytes) -> bytes:
        return _rcp_execute({"steps": steps}, data)
    hello = b'Write-Host "hello"'
    assert run([{"op": "b64"}], base64.b64encode(hello)) == hello
    assert run([{"op": "b64", "urlsafe": True}], base64.urlsafe_b64encode(b"\xfb\xff" + hello)) == b"\xfb\xff" + hello
    assert run([{"op": "hex"}], hello.hex().encode()) == hello
    assert run([{"op": "decimal_array"}], ",".join(str(b) for b in hello).encode()) == hello
    assert run([{"op": "gunzip"}], gzip.compress(hello)) == hello
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    assert run([{"op": "inflate"}], co.compress(hello) + co.flush()) == hello
    assert run([{"op": "zlib"}], zlib.compress(hello)) == hello
    assert run([{"op": "xor", "key": "k"}, {"op": "xor", "key": "k"}], hello) == hello
    assert run([{"op": "xor", "key_hex": "0102"}], bytes([0x57 ^ 1, 0x72 ^ 2])) == b"Wr"
    assert run([{"op": "rot", "n": 13}, {"op": "rot", "n": 13}], hello) == hello
    assert run([{"op": "reverse"}], hello[::-1]) == hello
    assert run([{"op": "replace", "old": "XX", "new": ""}], b"WrXXite-Host") == b"Write-Host"
    assert run([{"op": "regex_extract", "pattern": r"'([^']{1,50})'"}], b"x('abc')") == b"abc"
    assert run([{"op": "regex_extract", "pattern": r"\d+", "all": True, "join": "-"}], b"1 2 3") == b"1-2-3"
    assert run([{"op": "regex_sub", "pattern": r"`", "repl": ""}], b"W`rite") == b"Write"
    assert run([{"op": "utf16le"}], hello.decode().encode("utf-16-le")) == hello
    assert run([{"op": "strip_nulls"}], b"a\x00b") == b"ab"
    assert run([{"op": "char_codes"}], b"Chr(72) & Chr(105)") == b"Hi"
    assert run([{"op": "char_codes", "base": 16}], b"0x48,0x69") == b"Hi"
    assert run([{"op": "char_codes", "offset": -1}], b"73 106") == b"Hi"
    for bad_in, steps in ((b"!!!", [{"op": "b64"}]), (b"zz", [{"op": "hex"}]), (b"abc", [{"op": "gunzip"}]),
                          (b"x", [{"op": "regex_extract", "pattern": "y"}])):
        try:
            run(steps, bad_in)
        except RecipeError:
            pass
        else:
            raise AssertionError(f"op accepted bad input: {steps}")
    if service("js_emulate") is None:
        try:
            run([{"op": "js_emulate"}], b"eval('1')")
        except RecipeError as exc:
            assert "js_emulate" in str(exc)
        else:
            raise AssertionError("missing service not reported")
    for pat in (r"(a+)+$", r"(\w*)*x", r"(?:\s?\w+)+$", r"([a-z]+)*"):
        assert _rcp_regex_errors(pat, "t"), f"ReDoS pattern accepted: {pat}"
    for pat in (r"(?:\d+,)+\d+", r"[A-Za-z0-9+/]{20,}={0,2}", r"(?:[A-Za-z0-9+/]{4})*", r"%\w{1,30}:~\d+,\d+%"):
        assert not _rcp_regex_errors(pat, "t"), f"safe pattern rejected: {pat}"
    assert _rcp_regex_errors("x" * 3000, "t") and _rcp_regex_errors("(", "t")
    try:
        _rcp_bounded(lambda: sum(i for i in range(10 ** 9)), 0.3)
    except RecipeError as exc:
        assert "timed out" in str(exc)
    else:
        raise AssertionError("bounded worker did not time out")
    errs = recipe_validate({"name": "x", "fingerprint": {},
                            "steps": [{"op": "nope"}, {"op": "xor"}, {"op": "binref", "pipeline": "run cmd"},
                                      {"op": "binref", "pipeline": "b64 | nosuchunit"}]})
    joined = "; ".join(errs)
    for frag in ("at least one regex", "unknown op", "key or key_hex", "not allowed", "unknown unit"):
        assert frag in joined, (frag, errs)
    cc_ok = {"name": "cc", "fingerprint": {"regex_all": ["x"]},
             "steps": [{"op": "cyberchef", "recipe": [{"op": "From Base64", "args": ["A-Za-z0-9+/=", True]}]}]}
    assert recipe_validate(cc_ok) == [], recipe_validate(cc_ok)
    cc_str = dict(cc_ok, steps=[{"op": "cyberchef", "recipe": json.dumps([{"op": "Reverse", "args": ["Character"]}])}])
    assert recipe_validate(cc_str) == [], recipe_validate(cc_str)
    for bad_cc in ("From Base64", [], [{"args": []}], [{"op": "Reverse", "args": "x"}]):
        assert recipe_validate(dict(cc_ok, steps=[{"op": "cyberchef", "recipe": bad_cc}])), bad_cc
    tools = service("detect_tools")
    cc_avail = bool(tools and (tools() or {}).get("cyberchef", {}).get("available"))
    if not (cc_avail and service("cyberchef_bake")):
        try:
            run(cc_ok["steps"], b"aGVsbG8=")
        except RecipeError as exc:
            assert "unavailable" in str(exc), exc
        else:
            raise AssertionError("cyberchef op ran without CyberChef")
    units = service("binref_units")
    if units and units():
        assert not _rcp_binref_errors("b64 | zl"), _rcp_binref_errors("b64 | zl")
        assert _rcp_binref_errors("emit read:C:/Windows/win.ini")


@selftest("recipes: every built-in recipe validates", "recipes")
def _rcp_st_builtins_valid() -> None:
    assert _rcp_builtin_dir() is not None, "builtin_recipes/ folder not found"
    rs = _rcp_load_builtins()
    assert len(rs) == 18, f"expected 18 built-in recipes, found {len(rs)}"
    for r in rs:
        errs = recipe_validate(r)
        assert not errs, f"{r['id']}: {errs}"
        assert (Path(r["_dir"]) / "SKILL.md").is_file(), f"{r['id']}: SKILL.md missing"
        assert _rcp_load_tests(r), f"{r['id']}: no golden tests"
    assert sum(1 for r in rs if r.get("type") == "detection") == 8


@selftest("recipes: built-in golden tests pass (absent services skipped)", "recipes")
def _rcp_st_builtin_golden() -> None:
    fails = []
    for r in _rcp_load_builtins():
        for c in _rcp_load_tests(r):
            st, detail = _rcp_eval_case(r, c)
            if st == "fail":
                fails.append(f"{r['id']}::{c['name']}: {detail}")
    assert not fails, fails
    with _rcp_temp_data():
        reg = recipe_regression()
        assert reg["failed"] == 0, [x for x in reg["results"] if x["status"] == "fail"]


@contextlib.contextmanager
def _rcp_fake_services(**fns: Callable | None) -> Iterator[None]:
    """Temporarily replace (or remove, with None) registry services for a selftest."""
    saved = {k: REG.services.get(k) for k in fns}
    try:
        for k, fn in fns.items():
            if fn is None:
                REG.services.pop(k, None)
            else:
                REG.services[k] = fn
        yield
    finally:
        for k, fn in saved.items():
            if fn is None:
                REG.services.pop(k, None)
            else:
                REG.services[k] = fn


@selftest("recipes: structural fingerprints (js prelude, set density, thresholds)", "recipes")
def _rcp_st_structure() -> None:
    rng = random.Random(7)
    js, _ = _rcp_gen_js_0x(rng, {"rename", "split"})
    feats = _rcp_subject({"data": js, "lang": "jscript"}).features
    assert feats["js_prelude"] is True and feats["js_string_array_size"] >= 5, feats
    plain = _rcp_subject({"data": b"var a = 1;\nWScript.Echo(a);\n", "lang": "jscript"}).features
    assert plain["js_prelude"] is False, plain
    bat, _ = _rcp_gen_bat_set(rng, {"split"})
    bf = _rcp_subject({"data": bat, "lang": "batch"}).features
    assert bf["bat_set_density"] >= 0.5, bf
    assert _rcp_cond_ok(0.6, ">=0.5") and not _rcp_cond_ok(0.4, ">=0.5") and _rcp_cond_ok(True, True)
    assert _rcp_cond_ok(3, "<5") and not _rcp_cond_ok(None, ">=1") and _rcp_cond_ok(2, 2)
    r = {"name": "s", "fingerprint": {"structure": {"js_prelude": True}}, "steps": [{"op": "reverse"}]}
    assert recipe_validate(r) == [], recipe_validate(r)
    assert _rcp_fp_match(r, _rcp_subject({"data": js, "lang": "jscript"}))
    assert not _rcp_fp_match(r, _rcp_subject({"data": b"var a = 1;", "lang": "jscript"}))
    for bad in ({"no_such_feature": 1}, {"js_prelude": "maybe"}, {"bat_set_density": ">>1"}, []):
        assert recipe_validate(dict(r, fingerprint={"structure": bad})), bad


@selftest("recipes: semantic consistency of decoded layers (trace equivalence)", "recipes")
def _rcp_st_semantic() -> None:
    def fake_emu(code: str) -> dict:
        res = {"evals": [], "runs": [], "urls": [], "files": [], "objects": []}
        for m in re.finditer(r"eval\('([^']*)'\)", code):
            res["evals"].append(m.group(1))
        res["runs"] += re.findall(r"Run\('([^']*)'\)", code)
        res["urls"] += re.findall(r"hxxp://[\w./]+", code)
        return res

    parent = b"eval('Run(\\'calc\\')'); Run('calc')"
    good, bad = b"Run('calc')", b"Run('notepad')"
    assert _rcp_trace_compare(fake_emu(parent.decode()), fake_emu("Run('calc')"), "Run('calc')") != "differs"
    with _rcp_fake_services(js_emulate=fake_emu):
        assert _rcp_semantic_consistency(parent, good, "jscript") in ("equal", "superset")
        assert _rcp_semantic_consistency(b"Run('calc')", bad, "jscript") == "differs"
        assert _rcp_semantic_consistency(parent, good, "powershell") is None
        r = {"id": "t-sem", "name": "t", "languages": ["jscript"], "fingerprint": {"regex_any": ["Run"]},
             "steps": [{"op": "replace", "old": "calc", "new": "notepad"}]}
        case = {"name": "c", "input": b"Run('calc')", "expected": None, "contains": ["Run"], "not_contains": [],
                "match": True, "document": None, "lang": "jscript", "requires": []}
        st, detail = _rcp_eval_case(r, case)
        assert st == "fail" and "semantic" in detail, (st, detail)
    with _rcp_fake_services(js_emulate=None):
        assert _rcp_semantic_consistency(parent, bad, "jscript") is None
    # every built-in synthetic case must not be 'differs' with the real emulators (when present)
    with _rcp_temp_data():
        reg = recipe_regression()
        sem_fail = [x for x in reg["results"] if "semantic" in str(x.get("detail"))
                    and x["status"] == "fail"]
        assert not sem_fail, sem_fail


@selftest("recipes: variant matrix - built-ins decode every sampled variant", "recipes")
def _rcp_st_variants() -> None:
    combos = _rcp_sample_combos("x", 0.2, None)
    assert () in combos and tuple(_RCP_VARIANT_TRANSFORMS) in combos and 4 <= len(combos) <= 12, combos
    fails = []
    for rid in _RCP_VARIANT_GENS:
        res = recipe_variant_matrix(rid)
        assert res["total"] >= 4, (rid, res)
        fails += [f"{rid}:{'+'.join(x['transforms'])}: {x['detail']}" for x in res["results"]
                  if x["status"] == "fail"]
    assert not fails, fails
    vs = recipe_variants("ps-encodedcommand")
    assert len(vs) >= 4 and all(isinstance(v["data"], bytes) for v in vs)
    assert len({v["data"] for v in vs}) == len(vs), "variants are not distinct"
    assert recipe_variants("vba-stomping") == []


@selftest("recipes: approval refused when a recipe fails synthetic variants", "recipes")
def _rcp_st_variant_refuse() -> None:
    with _rcp_temp_data():
        # brittle: anchored to the exact golden spelling (no case/flag variation)
        brittle = {"name": "brittle enc", "technique": "PowerShell -EncodedCommand", "languages": ["powershell"],
                   "fingerprint": {"regex_any": [r"-EncodedCommand"]},
                   "steps": [{"op": "regex_extract", "pattern": r"^powershell -NoProfile -EncodedCommand ([A-Za-z0-9+/=]{8,8000})$", "group": 1},
                             {"op": "b64"}, {"op": "utf16le"}],
                   "provenance": {"parent": "ps-encodedcommand"},
                   "expect": {"contains": ["Write-Host"]}}
        data = ("powershell -NoProfile -EncodedCommand "
                + base64.b64encode('Write-Host "hello"'.encode("utf-16-le")).decode()).encode()
        rid = recipe_save_candidate(brittle, data=data, output='Write-Host "hello"'.encode())
        res = recipe_approve(rid)
        assert not res["ok"] and "variant" in res["reason"], res
        assert recipe_get(rid)["status"] == "candidate"


@selftest("recipes: js_resolve_strings op and binref file-arg guard", "recipes")
def _rcp_st_resolve_binref() -> None:
    r = {"name": "r", "fingerprint": {"regex_any": ["x"]}, "steps": [{"op": "js_resolve_strings"}]}
    assert recipe_validate(r) == [], recipe_validate(r)
    assert recipe_validate(dict(r, steps=[{"op": "js_resolve_strings", "x": 1}]))
    with _rcp_fake_services(js_resolve_strings=None):
        try:
            _rcp_execute(r, b"var a = ['x'];")
        except RecipeError as exc:
            assert "unavailable" in str(exc), exc
        else:
            raise AssertionError("js_resolve_strings ran without the service")
    with _rcp_fake_services(js_resolve_strings=lambda code: {"code": code.replace("_0x1(0)", "'hello'")}):
        assert _rcp_execute(r, b"WScript.Echo(_0x1(0));") == b"WScript.Echo('hello');"
    with _rcp_fake_services(js_resolve_strings=lambda code: code.upper()):
        assert _rcp_execute(r, b"abc") == b"ABC"
    units = service("binref_units")
    if not (units and units()):
        return
    old = os.getcwd()
    tmp = tempfile.mkdtemp(prefix="npa_rcp_cwd_")
    try:
        os.chdir(tmp)
        Path(tmp, "secret.txt").write_text("x", encoding="utf-8")
        assert _rcp_binref_errors("xor secret.txt"), "existing relative file accepted as binref arg"
        assert _rcp_binref_errors("xor C:/Windows/win.ini")
        assert _rcp_binref_errors("xor ../x/y")
        assert not _rcp_binref_errors("xor h:5a")
        try:
            _rcp_execute({"steps": [{"op": "binref", "pipeline": "xor secret.txt"}]}, b"abc")
        except RecipeError:
            pass
        else:
            raise AssertionError("binref op read a local file")
    finally:
        os.chdir(old)
        shutil.rmtree(tmp, ignore_errors=True)
