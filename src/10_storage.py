# =============================================================================
# STORAGE  (sqlite index + wrapped samples/layers/payloads + report JSON)
# =============================================================================
#
# Layout inside data_dir():
#   db.sqlite                       index (tables prefixed ``an_``), WAL mode
#   samples/<sha256>.zip            original samples (AES zip, password "infected")
#   samples/layers/<id>/<n>.zip     decoded layers of analysis <id> (layer 0 = sample)
#   payloads/<sha256>.zip           dumped payloads
#   reports/<id>.json               canonical report JSON (AnalysisContext.to_report())
#
# Files are reference-counted through the index: a sample or payload shared by
# several analyses is only removed when the last analysis using it is deleted.

_ST_SCHEMA = """
CREATE TABLE IF NOT EXISTS an_analyses (
    id TEXT PRIMARY KEY, parent_id TEXT, filename TEXT, verdict TEXT, score INTEGER,
    confidence INTEGER, mode TEXT, family TEXT, kind TEXT, lang TEXT,
    sha256 TEXT, md5 TEXT, sha1 TEXT, size INTEGER, status TEXT, created TEXT,
    created_ts REAL, duration_ms INTEGER, layer_count INTEGER, ioc_count INTEGER,
    justification TEXT
);
CREATE INDEX IF NOT EXISTS an_analyses_sha256 ON an_analyses(sha256);
CREATE INDEX IF NOT EXISTS an_analyses_md5 ON an_analyses(md5);
CREATE INDEX IF NOT EXISTS an_analyses_sha1 ON an_analyses(sha1);
CREATE INDEX IF NOT EXISTS an_analyses_created ON an_analyses(created_ts);
CREATE TABLE IF NOT EXISTS an_layers (
    analysis_id TEXT, layer_id INTEGER, parent INTEGER, depth INTEGER, name TEXT,
    kind TEXT, lang TEXT, technique TEXT, engine TEXT, recipe_id TEXT, status TEXT,
    sandbox INTEGER, sha256 TEXT, md5 TEXT, sha1 TEXT, size INTEGER, stored INTEGER,
    PRIMARY KEY (analysis_id, layer_id)
);
CREATE INDEX IF NOT EXISTS an_layers_sha256 ON an_layers(sha256);
CREATE INDEX IF NOT EXISTS an_layers_md5 ON an_layers(md5);
CREATE INDEX IF NOT EXISTS an_layers_sha1 ON an_layers(sha1);
CREATE TABLE IF NOT EXISTS an_payloads (
    analysis_id TEXT, sha256 TEXT, md5 TEXT, sha1 TEXT, size INTEGER, filetype TEXT,
    name TEXT, layer_id INTEGER, PRIMARY KEY (analysis_id, sha256)
);
CREATE INDEX IF NOT EXISTS an_payloads_sha256 ON an_payloads(sha256);
CREATE INDEX IF NOT EXISTS an_payloads_md5 ON an_payloads(md5);
CREATE INDEX IF NOT EXISTS an_payloads_sha1 ON an_payloads(sha1);
CREATE TABLE IF NOT EXISTS an_iocs (
    analysis_id TEXT, type TEXT, value TEXT, value_norm TEXT, defanged TEXT, sources TEXT
);
CREATE INDEX IF NOT EXISTS an_iocs_norm ON an_iocs(value_norm);
CREATE INDEX IF NOT EXISTS an_iocs_aid ON an_iocs(analysis_id);
CREATE TABLE IF NOT EXISTS an_findings (
    analysis_id TEXT, key TEXT, title TEXT, severity TEXT, score INTEGER, attack TEXT,
    category TEXT
);
CREATE INDEX IF NOT EXISTS an_findings_aid ON an_findings(analysis_id);
CREATE TABLE IF NOT EXISTS an_techniques (
    analysis_id TEXT, technique TEXT, kind TEXT
);
CREATE INDEX IF NOT EXISTS an_techniques_t ON an_techniques(technique);
CREATE INDEX IF NOT EXISTS an_techniques_aid ON an_techniques(analysis_id);
CREATE TABLE IF NOT EXISTS an_yara_matches (
    analysis_id TEXT, rule TEXT, tier INTEGER, family TEXT, version INTEGER, layer_id INTEGER
);
CREATE INDEX IF NOT EXISTS an_yara_rule ON an_yara_matches(rule);
CREATE INDEX IF NOT EXISTS an_yara_aid ON an_yara_matches(analysis_id);
CREATE TABLE IF NOT EXISTS an_families (
    analysis_id TEXT, family TEXT, source TEXT
);
CREATE INDEX IF NOT EXISTS an_families_f ON an_families(family);
CREATE TABLE IF NOT EXISTS an_modes (
    analysis_id TEXT PRIMARY KEY, mode TEXT, provider TEXT, ai_enabled INTEGER,
    sandbox_enabled INTEGER
);
CREATE TABLE IF NOT EXISTS an_tokens (
    analysis_id TEXT PRIMARY KEY, provider TEXT, calls INTEGER, tokens_in INTEGER,
    tokens_out INTEGER, tokens_saved INTEGER, created_ts REAL
);
CREATE TABLE IF NOT EXISTS an_fingerprints (
    analysis_id TEXT, fp_id TEXT, layer_id INTEGER
);
CREATE INDEX IF NOT EXISTS an_fingerprints_fp ON an_fingerprints(fp_id);
CREATE INDEX IF NOT EXISTS an_fingerprints_aid ON an_fingerprints(analysis_id);
CREATE TABLE IF NOT EXISTS an_recipes (
    analysis_id TEXT, recipe_id TEXT, role TEXT
);
CREATE INDEX IF NOT EXISTS an_recipes_rid ON an_recipes(recipe_id);
CREATE INDEX IF NOT EXISTS an_recipes_aid ON an_recipes(analysis_id);
"""

_ST_CHILD_TABLES = ("an_layers", "an_payloads", "an_iocs", "an_findings", "an_techniques",
                    "an_yara_matches", "an_families", "an_modes", "an_tokens",
                    "an_fingerprints", "an_recipes")
_ST_LIST_COLS = ("id", "filename", "verdict", "score", "mode", "family", "kind", "lang",
                 "sha256", "created", "parent_id", "confidence", "status", "size")

_st_local = threading.local()
_st_write_lock = threading.RLock()
_st_init_done: set[str] = set()
_st_last_cleanup: dict[str, float] = {}


def _st_root() -> Path:
    return ensure_data_dirs()


def _st_conn() -> sqlite3.Connection:
    """Per-thread connection to ``data_dir()/db.sqlite`` (re-opened if the folder moved)."""
    path = str(_st_root() / "db.sqlite")
    conns: dict[str, sqlite3.Connection] = getattr(_st_local, "conns", None) or {}
    _st_local.conns = conns
    con = conns.get(path)
    if con is not None and not Path(path).is_file():
        with contextlib.suppress(Exception):
            con.close()
        con = None
        conns.pop(path, None)
        _st_init_done.discard(path)
    if con is None:
        con = sqlite3.connect(path, timeout=30, check_same_thread=False, isolation_level=None)
        con.row_factory = sqlite3.Row
        with contextlib.suppress(sqlite3.DatabaseError):
            con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA foreign_keys=OFF")
        conns[path] = con
    if path not in _st_init_done:
        with _st_write_lock:
            con.executescript(_ST_SCHEMA)
            con.commit()
            _st_init_done.add(path)
    return con


def storage_close_all() -> None:
    """Close this thread's sqlite connections (tests switching data folders)."""
    conns: dict[str, sqlite3.Connection] = getattr(_st_local, "conns", None) or {}
    for con in conns.values():
        with contextlib.suppress(Exception):
            con.close()
    conns.clear()
    _st_init_done.clear()


def _st_safe_id(analysis_id: str) -> str:
    """Analysis ids are hex; refuse anything that could escape the data folder."""
    aid = str(analysis_id or "")
    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", aid):
        raise ValueError("invalid analysis id")
    return aid


def _st_sample_path(sha: str) -> Path:
    return _st_root() / "samples" / f"{sha}.zip"


def _st_layer_dir(aid: str) -> Path:
    return _st_root() / "samples" / "layers" / aid


def _st_payload_path(sha: str) -> Path:
    return _st_root() / "payloads" / f"{sha}.zip"


def _st_report_path(aid: str) -> Path:
    return _st_root() / "reports" / f"{aid}.json"


def _st_wrap(name: str, data: bytes) -> bytes:
    return make_infected_zip([(name, data)])


def _st_unwrap(path: Path) -> bytes | None:
    if not path.is_file():
        return None
    try:
        members = read_infected_zip(path.read_bytes())
    except Exception:  # noqa: BLE001 - corrupt file means "not available"
        return None
    return members[0][1] if members else b""


def _st_parse_ts(iso: str) -> float:
    try:
        return _dt.datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return time.time()


def _st_index_rows(ctx: AnalysisContext, report: dict) -> dict[str, list[tuple]]:
    """Build every index row for one analysis."""
    aid = ctx.id
    rows: dict[str, list[tuple]] = {t: [] for t in _ST_CHILD_TABLES}
    for lyr in ctx.layers:
        rows["an_layers"].append((aid, lyr.id, lyr.parent, lyr.depth, lyr.name, lyr.kind, lyr.lang,
                                  lyr.technique, lyr.engine, lyr.recipe_id, lyr.status,
                                  int(lyr.sandbox), lyr.sha256, md5_hex(lyr.data), sha1_hex(lyr.data),
                                  lyr.size, 1))
        if lyr.technique:
            rows["an_techniques"].append((aid, lyr.technique, "layer"))
        for fp in (lyr.triage or {}).get("fingerprints", []) or []:
            fid = fp.get("id") if isinstance(fp, dict) else None
            if fid:
                rows["an_fingerprints"].append((aid, str(fid), lyr.id))
                if fp.get("name"):
                    rows["an_techniques"].append((aid, str(fp["name"]), "fingerprint"))
        if lyr.recipe_id:
            rows["an_recipes"].append((aid, lyr.recipe_id, "used"))
    for p in ctx.payloads.values():
        rows["an_payloads"].append((aid, p.sha256, p.md5, p.sha1, p.size, p.filetype, p.name,
                                    p.layer_id))
    for ioc in ctx.iocs.values():
        rows["an_iocs"].append((aid, ioc.type, ioc.value, ioc.value.lower(), ioc.defanged,
                                "; ".join(ioc.sources)[:2000]))
    for f in ctx.findings.values():
        rows["an_findings"].append((aid, f.key, f.title, f.severity, f.score, ",".join(f.attack),
                                    f.category))
        rows["an_techniques"].append((aid, f.title, "finding"))
        for a in f.attack:
            rows["an_techniques"].append((aid, a, "attack"))
    for a in ctx.verdict.get("attack") or []:
        rows["an_techniques"].append((aid, str(a), "attack"))
    for m in (ctx.yara or {}).get("matches", []) or []:
        if isinstance(m, dict) and m.get("rule"):
            rows["an_yara_matches"].append((aid, str(m.get("rule")), m.get("tier"), m.get("family"),
                                            m.get("version"), m.get("layer_id")))
            if m.get("family"):
                rows["an_families"].append((aid, str(m["family"]), "yara"))
    fam = ctx.verdict.get("family")
    if fam:
        rows["an_families"].append((aid, str(fam), "verdict"))
    if ctx.options.family_label:
        rows["an_families"].append((aid, str(ctx.options.family_label), "analyst"))
    for r in ctx.recipes_used or []:
        rid = r.get("id") if isinstance(r, dict) else r
        if rid:
            rows["an_recipes"].append((aid, str(rid), "used"))
    if isinstance(ctx.recipe_created, dict) and ctx.recipe_created.get("id"):
        rows["an_recipes"].append((aid, str(ctx.recipe_created["id"]), "created"))
    rows["an_modes"].append((aid, ctx.mode_label(), ctx.ai_provider_used, int(ctx.options.ai),
                             int(ctx.options.sandbox)))
    u = ctx.ai_usage or {}
    rows["an_tokens"].append((aid, ctx.ai_provider_used, int(u.get("calls", 0)),
                              int(u.get("tokens_in", 0)), int(u.get("tokens_out", 0)),
                              int(u.get("tokens_saved", 0)), _st_parse_ts(ctx.created)))
    # de-duplicate
    for k, v in rows.items():
        rows[k] = list(dict.fromkeys(v))
    return rows


@provide("store_save")
def store_save(ctx: AnalysisContext) -> str:
    """Persist an analysis: report JSON, wrapped sample/layers/payloads, index rows.

    Saving the same analysis again replaces its previous index rows.  Returns the id.
    """
    aid = _st_safe_id(ctx.id)
    root = _st_root()
    report = ctx.to_report()
    sp = _st_sample_path(ctx.sha256)
    if not sp.is_file():
        atomic_write(sp, _st_wrap(ctx.filename, ctx.sample))
    ldir = _st_layer_dir(aid)
    written: set[str] = set()
    for lyr in ctx.layers:
        if lyr.id == 0 and lyr.sha256 == ctx.sha256:
            continue                             # layer 0 is the stored sample
        if lyr.sha256 in written and (ldir / f"{lyr.id}.zip").is_file():
            continue
        atomic_write(ldir / f"{lyr.id}.zip", _st_wrap(f"layer_{lyr.id}.bin", lyr.data))
        written.add(lyr.sha256)
    for sha, pdata in ctx.payload_data.items():
        pp = _st_payload_path(sha)
        if not pp.is_file():
            p = ctx.payloads.get(sha)
            atomic_write(pp, _st_wrap(p.name if p else f"{sha}.bin", pdata))
    atomic_write(_st_report_path(aid), json.dumps(report, ensure_ascii=False, default=str,
                                                  indent=1).encode("utf-8"))
    rows = _st_index_rows(ctx, report)
    s = report["sample"]
    v = report["verdict"]
    main = (aid, ctx.parent_id, ctx.filename, v.get("verdict"), int(v.get("score") or 0),
            int(v.get("confidence") or 0), report["mode"], v.get("family"), s.get("kind"),
            s.get("lang"), ctx.sha256, ctx.md5, ctx.sha1, len(ctx.sample), ctx.status, ctx.created,
            _st_parse_ts(ctx.created), s.get("duration_ms"), len(ctx.layers), len(ctx.iocs),
            ctx.justification)
    con = _st_conn()
    with _st_write_lock:
        try:
            con.execute("BEGIN")
            for t in _ST_CHILD_TABLES:
                con.execute(f"DELETE FROM {t} WHERE analysis_id=?", (aid,))
            con.execute("INSERT OR REPLACE INTO an_analyses VALUES (" + ",".join("?" * len(main)) + ")",
                        main)
            for t, items in rows.items():
                if items:
                    con.executemany(f"INSERT INTO {t} VALUES (" + ",".join("?" * len(items[0])) + ")",
                                    items)
            con.commit()
        except Exception:
            con.rollback()
            raise
    get_logger("storage").info("saved analysis", extra={"data": {"id": aid, "root": str(root)}})
    with contextlib.suppress(Exception):
        _st_maybe_cleanup()
    return aid


def _st_row(r: sqlite3.Row) -> dict:
    return {k: r[k] for k in _ST_LIST_COLS}


@provide("store_list")
def store_list(limit: int = 50, offset: int = 0, query: str | None = None,
               include_children: bool = False) -> list[dict]:
    """Recent analyses (newest first); ``query`` filters filename/hash/family/verdict."""
    con = _st_conn()
    sql = "SELECT * FROM an_analyses"
    where: list[str] = []
    args: list[Any] = []
    if not include_children:
        where.append("parent_id IS NULL")
    if query:
        q = f"%{refang(query.strip()).lower()}%"
        where.append("(lower(filename) LIKE ? OR sha256 LIKE ? OR md5 LIKE ? OR sha1 LIKE ? "
                     "OR lower(family) LIKE ? OR lower(verdict) LIKE ? OR lower(kind) LIKE ? "
                     "OR lower(lang) LIKE ? OR id LIKE ?)")
        args += [q] * 9
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY created_ts DESC, rowid DESC LIMIT ? OFFSET ?"
    args += [max(1, min(int(limit), 1000)), max(0, int(offset))]
    return [_st_row(r) for r in con.execute(sql, args).fetchall()]


@provide("store_get")
def store_get(analysis_id: str) -> dict | None:
    """Return the stored report JSON, or None."""
    try:
        p = _st_report_path(_st_safe_id(analysis_id))
    except ValueError:
        return None
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _st_file_refs(con: sqlite3.Connection, aid: str) -> tuple[str | None, list[str]]:
    r = con.execute("SELECT sha256 FROM an_analyses WHERE id=?", (aid,)).fetchone()
    pays = [x[0] for x in con.execute("SELECT sha256 FROM an_payloads WHERE analysis_id=?", (aid,))]
    return (r[0] if r else None), pays


@provide("store_delete")
def store_delete(analysis_id: str) -> bool:
    """Delete an analysis, its report, its layers and unreferenced sample/payload files.

    Child analyses (embedded-object sub-analyses) are deleted too.
    """
    try:
        aid = _st_safe_id(analysis_id)
    except ValueError:
        return False
    con = _st_conn()
    with _st_write_lock:
        exists = con.execute("SELECT 1 FROM an_analyses WHERE id=?", (aid,)).fetchone()
        report_file = _st_report_path(aid)
        if not exists and not report_file.is_file():
            return False
        children = [r[0] for r in con.execute("SELECT id FROM an_analyses WHERE parent_id=?", (aid,))]
        sample_sha, pays = _st_file_refs(con, aid)
        try:
            con.execute("BEGIN")
            for t in _ST_CHILD_TABLES:
                con.execute(f"DELETE FROM {t} WHERE analysis_id=?", (aid,))
            con.execute("DELETE FROM an_analyses WHERE id=?", (aid,))
            con.commit()
        except Exception:
            con.rollback()
            raise
        with contextlib.suppress(OSError):
            report_file.unlink()
        shutil.rmtree(_st_layer_dir(aid), ignore_errors=True)
        if sample_sha and not con.execute("SELECT 1 FROM an_analyses WHERE sha256=?",
                                          (sample_sha,)).fetchone():
            with contextlib.suppress(OSError):
                _st_sample_path(sample_sha).unlink()
        for sha in pays:
            if not con.execute("SELECT 1 FROM an_payloads WHERE sha256=?", (sha,)).fetchone():
                with contextlib.suppress(OSError):
                    _st_payload_path(sha).unlink()
    for c in children:
        if c != aid:
            store_delete(c)
    return True


@provide("store_sample")
def store_sample(analysis_id: str) -> bytes | None:
    """Original sample bytes of an analysis (unwrapped), or None."""
    try:
        aid = _st_safe_id(analysis_id)
    except ValueError:
        return None
    r = _st_conn().execute("SELECT sha256 FROM an_analyses WHERE id=?", (aid,)).fetchone()
    return _st_unwrap(_st_sample_path(r[0])) if r else None


@provide("store_payload")
def store_payload(sha256: str) -> bytes | None:
    """Payload bytes by SHA256 (unwrapped), or None."""
    sha = str(sha256 or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        return None
    return _st_unwrap(_st_payload_path(sha))


@provide("store_layer")
def store_layer(analysis_id: str, layer_id: int) -> bytes | None:
    """Bytes of one stored layer (layer 0 is the sample), or None."""
    try:
        aid = _st_safe_id(analysis_id)
        lid = int(layer_id)
    except (ValueError, TypeError):
        return None
    con = _st_conn()
    r = con.execute("SELECT sha256 FROM an_layers WHERE analysis_id=? AND layer_id=?",
                    (aid, lid)).fetchone()
    if r is None:
        return None
    p = _st_layer_dir(aid) / f"{lid}.zip"
    if p.is_file():
        return _st_unwrap(p)
    a = con.execute("SELECT sha256 FROM an_analyses WHERE id=?", (aid,)).fetchone()
    if a and a[0] == r[0]:
        return _st_unwrap(_st_sample_path(a[0]))
    return None


def _st_rows_for_ids(con: sqlite3.Connection, ids: dict[str, str]) -> list[dict]:
    if not ids:
        return []
    out: list[dict] = []
    keys = list(ids)
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        for r in con.execute("SELECT * FROM an_analyses WHERE id IN (" + ",".join("?" * len(chunk))
                             + ")", chunk):
            d = _st_row(r)
            d["match"] = ids[r["id"]]
            out.append(d)
    out.sort(key=lambda d: d.get("created") or "", reverse=True)
    return out


@provide("store_search")
def store_search(q: str, limit: int = 200) -> list[dict]:
    """Search all analyses by hash (sample/layer/payload md5/sha1/sha256), IOC value
    (defanged or refanged), technique / ATT&CK id, family or YARA rule name.

    Rows are like :func:`store_list` plus ``match`` (what matched).
    """
    q = (q or "").strip()
    if not q:
        return []
    con = _st_conn()
    hits: dict[str, str] = {}

    def add(rows: Iterable[sqlite3.Row], what: str) -> None:
        for r in rows:
            if r[0] and r[0] not in hits:
                hits[r[0]] = what

    norm = refang(q).strip().lower()
    if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", norm):
        col = {32: "md5", 40: "sha1", 64: "sha256"}[len(norm)]
        add(con.execute(f"SELECT id FROM an_analyses WHERE {col}=?", (norm,)), f"sample {col}")
        add(con.execute(f"SELECT analysis_id FROM an_layers WHERE {col}=?", (norm,)), f"layer {col}")
        add(con.execute(f"SELECT analysis_id FROM an_payloads WHERE {col}=?", (norm,)),
            f"payload {col}")
        add(con.execute("SELECT analysis_id FROM an_iocs WHERE type='hash' AND value_norm=?",
                        (norm,)), "hash IOC")
    like = f"%{norm}%"
    add(con.execute("SELECT analysis_id FROM an_iocs WHERE value_norm=?", (norm,)), "IOC")
    if len(norm) >= 3:
        add(con.execute("SELECT analysis_id FROM an_iocs WHERE value_norm LIKE ? LIMIT 2000",
                        (like,)), "IOC")
    add(con.execute("SELECT analysis_id FROM an_techniques WHERE lower(technique) LIKE ? LIMIT 2000",
                    (like,)), "technique")
    add(con.execute("SELECT analysis_id FROM an_fingerprints WHERE lower(fp_id) LIKE ? LIMIT 2000",
                    (like,)), "fingerprint")
    add(con.execute("SELECT analysis_id FROM an_families WHERE lower(family) LIKE ? LIMIT 2000",
                    (like,)), "family")
    add(con.execute("SELECT id FROM an_analyses WHERE lower(family) LIKE ?", (like,)), "family")
    add(con.execute("SELECT analysis_id FROM an_yara_matches WHERE lower(rule) LIKE ? LIMIT 2000",
                    (like,)), "YARA rule")
    add(con.execute("SELECT analysis_id FROM an_recipes WHERE lower(recipe_id) LIKE ? LIMIT 2000",
                    (like,)), "recipe")
    add(con.execute("SELECT id FROM an_analyses WHERE lower(filename) LIKE ? LIMIT 2000",
                    (like,)), "filename")
    return _st_rows_for_ids(con, hits)[: max(1, int(limit))]


@provide("store_siblings")
def store_siblings(analysis_id: str, limit: int = 200) -> list[dict]:
    """Other analyses sharing a recipe id, a triage fingerprint id or a family.

    Rows like :func:`store_list` plus ``match`` ("recipe X", "fingerprint Y", "family Z").
    """
    try:
        aid = _st_safe_id(analysis_id)
    except ValueError:
        return []
    con = _st_conn()
    hits: dict[str, str] = {}
    for (rid,) in con.execute("SELECT DISTINCT recipe_id FROM an_recipes WHERE analysis_id=?", (aid,)):
        for (oid,) in con.execute("SELECT DISTINCT analysis_id FROM an_recipes WHERE recipe_id=? "
                                  "AND analysis_id<>?", (rid, aid)):
            hits.setdefault(oid, f"recipe {rid}")
    fams = {r[0] for r in con.execute("SELECT family FROM an_families WHERE analysis_id=?", (aid,))}
    fams |= {r[0] for r in con.execute("SELECT family FROM an_analyses WHERE id=? AND family IS NOT NULL",
                                       (aid,))}
    for fam in fams:
        if not fam or fam.lower().startswith("generic"):
            continue          # heuristic "Generic ..." labels are too broad to cluster on
        for (oid,) in con.execute("SELECT DISTINCT analysis_id FROM an_families WHERE family=? AND "
                                  "analysis_id<>?", (fam, aid)):
            hits.setdefault(oid, f"family {fam}")
    for (fid,) in con.execute("SELECT DISTINCT fp_id FROM an_fingerprints WHERE analysis_id=?", (aid,)):
        if fid in _ST_WEAK_FINGERPRINTS:
            continue
        for (oid,) in con.execute("SELECT DISTINCT analysis_id FROM an_fingerprints WHERE fp_id=? "
                                  "AND analysis_id<>?", (fid, aid)):
            hits.setdefault(oid, f"fingerprint {fid}")
    return _st_rows_for_ids(con, hits)[: max(1, int(limit))]


#: fingerprints too common to cluster samples on by themselves
_ST_WEAK_FINGERPRINTS = {"utf16le_text", "long_lines", "high_entropy_strings"}


@provide("store_all_samples")
def store_all_samples(include_children: bool = False) -> Iterator[tuple[str, bytes]]:
    """Yield ``(analysis_id, sample_bytes)`` for every stored analysis (newest first)."""
    sql = "SELECT id, sha256 FROM an_analyses"
    if not include_children:
        sql += " WHERE parent_id IS NULL"
    rows = _st_conn().execute(sql + " ORDER BY created_ts DESC").fetchall()
    seen: set[str] = set()
    for aid, sha in rows:
        if sha in seen:
            continue
        seen.add(sha)
        data = _st_unwrap(_st_sample_path(sha))
        if data is not None:
            yield aid, data


@provide("store_stats")
def store_stats() -> dict:
    """Totals: analyses, tokens_used, tokens_saved, ai_calls, verdict counts, payloads."""
    con = _st_conn()
    n = con.execute("SELECT COUNT(*) FROM an_analyses WHERE parent_id IS NULL").fetchone()[0]
    t = con.execute("SELECT COALESCE(SUM(tokens_in),0), COALESCE(SUM(tokens_out),0), "
                    "COALESCE(SUM(tokens_saved),0), COALESCE(SUM(calls),0) FROM an_tokens").fetchone()
    verdicts = {r[0] or "Unknown": r[1] for r in con.execute(
        "SELECT verdict, COUNT(*) FROM an_analyses WHERE parent_id IS NULL GROUP BY verdict")}
    modes = {r[0]: r[1] for r in con.execute("SELECT mode, COUNT(*) FROM an_modes GROUP BY mode")}
    pays = con.execute("SELECT COUNT(DISTINCT sha256) FROM an_payloads").fetchone()[0]
    iocs = con.execute("SELECT COUNT(*) FROM an_iocs").fetchone()[0]
    return {"analyses": int(n), "tokens_used": int(t[0] + t[1]), "tokens_in": int(t[0]),
            "tokens_out": int(t[1]), "tokens_saved": int(t[2]), "ai_calls": int(t[3]),
            "verdicts": verdicts, "modes": modes, "payloads": int(pays), "iocs": int(iocs)}


@provide("store_cleanup")
def store_cleanup(retention_days: int | None = None) -> int:
    """Delete analyses older than ``retention_days`` (config ``retention_days``; 0 = keep).

    Returns the number of deleted analyses.
    """
    days = retention_days if retention_days is not None else int(
        load_config().get("retention_days") or 0)
    if not days or days <= 0:
        return 0
    cutoff = time.time() - float(days) * 86400.0
    con = _st_conn()
    old = [r[0] for r in con.execute(
        "SELECT id FROM an_analyses WHERE created_ts < ? AND parent_id IS NULL", (cutoff,))]
    n = 0
    for aid in old:
        if store_delete(aid):
            n += 1
    return n


def _st_maybe_cleanup() -> None:
    """Run retention cleanup at most once an hour per data folder."""
    key = str(data_dir())
    if time.time() - _st_last_cleanup.get(key, 0.0) < 3600:
        return
    _st_last_cleanup[key] = time.time()
    store_cleanup()


@provide("store_update_meta")
def store_update_meta(analysis_id: str, family: str | None = None) -> bool:
    """Set the analyst family label of an analysis (index + report)."""
    try:
        aid = _st_safe_id(analysis_id)
    except ValueError:
        return False
    rep = store_get(aid)
    if rep is None:
        return False
    con = _st_conn()
    with _st_write_lock:
        con.execute("DELETE FROM an_families WHERE analysis_id=? AND source='analyst'", (aid,))
        if family:
            con.execute("INSERT INTO an_families VALUES (?,?,?)", (aid, family, "analyst"))
            con.execute("UPDATE an_analyses SET family=? WHERE id=?", (family, aid))
        con.commit()
    if family:
        rep.setdefault("verdict", {})["family"] = family
        atomic_write(_st_report_path(aid), json.dumps(rep, ensure_ascii=False, default=str,
                                                      indent=1).encode("utf-8"))
    return True
