# =============================================================================
# WEB API  (localhost-only HTTP server: REST + SSE + job queue, stdlib only)
# =============================================================================
#
# Security model (SPEC section 3.1):
#   * binds 127.0.0.1 only; every request must carry Host 127.0.0.1:<port> or
#     localhost:<port> (DNS-rebinding protection);
#   * a random per-launch token: the browser opens /?t=<token>, the server sets
#     an HttpOnly SameSite=Strict cookie and redirects to /; every other request
#     needs that cookie;
#   * non-GET requests additionally need a same-origin Origin/Sec-Fetch-Site;
#   * strict CSP, nosniff, no-referrer, never any CORS header;
#   * payloads/layers/samples leave the server only as "infected" zips; layer
#     content is returned as JSON text which the frontend renders via textContent.

import concurrent.futures
import hmac
import http.cookies
import http.server
import inspect
import urllib.parse
import webbrowser
from collections import OrderedDict

WEB_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
           "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
           "form-action 'self'")
_WEB_COOKIE = "npa_token"
_WEB_SSE_KEEPALIVE_S = 15.0
_WEB_MAX_JSON = 8 * 1024 * 1024
_WEB_MAX_IMPORT = 64 * 1024 * 1024
_WEB_JOB_WORKERS = 2
_WEB_MAX_JOB_EVENTS = 5000
_WEB_MEM_MAX = 25
_WEB_MEM_BYTES_PER_ENTRY = 16 * 1024 * 1024
_WEB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")
_WEB_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_WEB_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_WEB_EXPORT_FMTS = {"html": ("text/html; charset=utf-8", "html"),
                    "md": ("text/markdown; charset=utf-8", "md"),
                    "json": ("application/json; charset=utf-8", "json")}
_WEB_IOC_FMTS = {"csv": ("text/csv; charset=utf-8", "csv"),
                 "json": ("application/json; charset=utf-8", "json"),
                 "stix": ("application/json; charset=utf-8", "stix.json"),
                 "misp": ("application/json; charset=utf-8", "misp.json")}
_WEB_STATIC_TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
                     ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2",
                     ".json": "application/json; charset=utf-8"}

_web_log = get_logger("npa.web")


class WebError(Exception):
    """An HTTP error answered as JSON ``{"error": message, ...}``."""

    def __init__(self, status: int, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra


# --- helpers -------------------------------------------------------------------

def _web_json_default(obj: Any) -> Any:
    if isinstance(obj, (bytes, bytearray)):
        return base64.b64encode(bytes(obj)).decode("ascii")
    if isinstance(obj, (set, frozenset, tuple)):
        return list(obj)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    if isinstance(obj, Path):
        return str(obj)
    return str(obj)


def web_json_dumps(obj: Any) -> bytes:
    """Serialise ``obj`` for the API (bytes become base64, unknown types str)."""
    return json.dumps(obj, default=_web_json_default, ensure_ascii=False).encode("utf-8")


def _web_svc(name: str) -> Callable:
    """Return service ``name`` or raise a 503 ``unavailable`` error."""
    fn = service(name)
    if fn is None:
        raise WebError(503, "unavailable", service=name)
    return fn


def _web_valid_id(value: str) -> str:
    """Validate an id taken from the URL (no traversal, no separators)."""
    if not isinstance(value, str) or not _WEB_ID_RE.match(value) or ".." in value:
        raise WebError(404, "not found")
    return value


def _web_valid_sha(value: str) -> str:
    if not isinstance(value, str) or not _WEB_SHA_RE.match(value):
        raise WebError(404, "not found")
    return value.lower()


def _web_bool(v: Any) -> bool:
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def _web_mask_email(value: str | None) -> str | None:
    """Mask an account e-mail: ``j***@e***.com``."""
    if not value or "@" not in value:
        return value
    user, _, dom = value.partition("@")
    head, dot, tld = dom.rpartition(".")
    if not dot:
        head, tld = dom, ""
    masked_dom = (head[:1] + "***") + (("." + tld) if tld else "")
    return f"{user[:1]}***@{masked_dom}"


def _web_call_flex(fn: Callable, *args: Any, **optional: Any) -> Any:
    """Call ``fn`` passing only the optional kwargs its signature accepts."""
    try:
        params = inspect.signature(fn).parameters
        has_var = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
        kw = {k: v for k, v in optional.items() if has_var or k in params}
    except (TypeError, ValueError):
        kw = {}
    return fn(*args, **kw)


def _web_sanitise_report(report: dict) -> dict:
    """Return a client copy of a report: only verified PNG thumbnails survive."""
    rep = copy.copy(report)
    doc = report.get("document")
    if isinstance(doc, dict):
        doc = dict(doc)
        imgs = []
        for img in doc.get("images") or []:
            if not isinstance(img, dict):
                continue
            img = dict(img)
            b64 = img.get("png_b64")
            ok = False
            if isinstance(b64, str) and len(b64) < 8 * 1024 * 1024:
                with contextlib.suppress(binascii.Error, ValueError):
                    ok = base64.b64decode(b64, validate=True)[:8] == _WEB_PNG_MAGIC
            if not ok:
                img["png_b64"] = None
            imgs.append(img)
        doc["images"] = imgs
        rep["document"] = doc
    return rep


# --- in-memory cache (session fallback when STORAGE is absent) --------------------

_web_mem_lock = threading.Lock()
_web_mem: "OrderedDict[str, dict]" = OrderedDict()


def _web_mem_put(ctx: Any, report: dict, data: bytes) -> None:
    """Keep a bounded session copy of an analysis (report always, bytes only
    when the storage services that would serve them are absent)."""
    entry: dict[str, Any] = {"report": report, "sample": None, "payloads": {}, "layers": {}}
    payloads = dict(getattr(ctx, "payload_data", {}) or {})
    layers = {lyr.id: lyr.data for lyr in getattr(ctx, "layers", []) or []
              if hasattr(lyr, "id") and isinstance(getattr(lyr, "data", None), bytes)}
    total = len(data) + sum(map(len, payloads.values())) + sum(map(len, layers.values()))
    # bytes are kept for the session when STORAGE is absent, or when small enough to
    # bridge a storage hiccup; STORAGE stays authoritative whenever it answers.
    keep_all = total <= _WEB_MEM_BYTES_PER_ENTRY
    if keep_all or service("store_sample") is None:
        entry["sample"] = data
    if keep_all or service("store_payload") is None:
        entry["payloads"] = payloads
    if keep_all or service("store_layer") is None:
        entry["layers"] = layers
    key = str(report.get("id") or getattr(ctx, "id", "") or new_id())
    with _web_mem_lock:
        _web_mem[key] = entry
        _web_mem.move_to_end(key, last=True)
        while len(_web_mem) > _WEB_MEM_MAX:
            _web_mem.popitem(last=False)


def _web_mem_get(analysis_id: str) -> dict | None:
    with _web_mem_lock:
        return _web_mem.get(analysis_id)


def _web_mem_drop(analysis_id: str) -> bool:
    with _web_mem_lock:
        return _web_mem.pop(analysis_id, None) is not None


def _web_report_row(rep: dict) -> dict:
    s = rep.get("sample") or {}
    v = rep.get("verdict") or {}
    return {"id": rep.get("id"), "filename": s.get("filename"), "verdict": v.get("verdict"),
            "score": v.get("score"), "mode": rep.get("mode"), "family": v.get("family"),
            "kind": s.get("kind"), "lang": s.get("lang"), "sha256": s.get("sha256"),
            "created": rep.get("created")}


def web_get_report(analysis_id: str) -> dict:
    """Load a report (STORAGE first, then the session cache) or raise 404."""
    analysis_id = _web_valid_id(analysis_id)
    fn = service("store_get")
    rep = None
    if fn is not None:
        rep = fn(analysis_id)
    if rep is None:
        mem = _web_mem_get(analysis_id)
        rep = mem["report"] if mem else None
    if rep is None:
        if fn is None:
            raise WebError(503, "unavailable", service="store_get")
        raise WebError(404, "analysis not found")
    return rep


def _web_sample_bytes(analysis_id: str) -> bytes:
    fn = service("store_sample")
    data = fn(analysis_id) if fn is not None else None
    if data is None:
        mem = _web_mem_get(analysis_id)
        data = mem.get("sample") if mem else None
    if data is None:
        if fn is None:
            raise WebError(503, "unavailable", service="store_sample")
        raise WebError(404, "sample not found")
    return data


def _web_payload_bytes(analysis_id: str | None, sha: str) -> bytes:
    fn = service("store_payload")
    data = fn(sha) if fn is not None else None
    if data is None and analysis_id:
        mem = _web_mem_get(analysis_id)
        data = (mem or {}).get("payloads", {}).get(sha)
    if data is None:
        if fn is None:
            raise WebError(503, "unavailable", service="store_payload")
        raise WebError(404, "payload not found")
    return data


def _web_layer_bytes(analysis_id: str, layer_id: int) -> bytes:
    fn = service("store_layer")
    data = fn(analysis_id, layer_id) if fn is not None else None
    if data is None:
        mem = _web_mem_get(analysis_id)
        data = (mem or {}).get("layers", {}).get(layer_id)
    if data is None:
        if fn is None:
            raise WebError(503, "unavailable", service="store_layer")
        raise WebError(404, "layer not found")
    return data


def web_hexdump(data: bytes, limit: int = 65536) -> str:
    """Classic 16-bytes-per-line hex dump (offset, hex, ASCII)."""
    out = []
    view = data[:limit]
    for off in range(0, len(view), 16):
        chunk = view[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        out.append(f"{off:08x}  {hexpart:<47}  {asc}")
    if len(data) > limit:
        out.append(f"... {len(data) - limit} more bytes")
    return "\n".join(out)


# --- jobs ----------------------------------------------------------------------

class WebJob:
    """One queued/running analysis with its event log (SSE source)."""

    def __init__(self, filename: str, options: AnalysisOptions, kind: str = "analyze",
                 rerun_of: str | None = None) -> None:
        self.id = new_id(16)
        self.filename = filename
        self.options = options
        self.kind = kind
        self.rerun_of = rerun_of
        self.status = "queued"
        self.analysis_id: str | None = None
        self.error: str | None = None
        self.verdict: dict | None = None
        self.created = now_iso()
        self.started_at = time.time()
        self.events: list[dict] = []
        self.cond = threading.Condition()
        self.future: concurrent.futures.Future | None = None

    @property
    def finished(self) -> bool:
        return self.status in ("done", "error", "cancelled")

    def push(self, ev: dict) -> None:
        """Append an event and wake every SSE listener."""
        if not isinstance(ev, dict):
            return
        with self.cond:
            if len(self.events) < _WEB_MAX_JOB_EVENTS or ev.get("type") in ("job", "done", "error"):
                self.events.append(dict(ev))
            self.cond.notify_all()

    def to_dict(self, events: bool = False) -> dict:
        d = {"id": self.id, "filename": self.filename, "status": self.status,
             "analysis_id": self.analysis_id, "error": self.error, "kind": self.kind,
             "rerun_of": self.rerun_of, "created": self.created, "verdict": self.verdict,
             "options": self.options.to_dict(), "event_count": len(self.events)}
        if events:
            with self.cond:
                d["events"] = list(self.events)
        return d


class WebJobQueue:
    """Thread-pool job queue calling ``service('run_analysis')``."""

    def __init__(self, workers: int = _WEB_JOB_WORKERS) -> None:
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers),
                                                          thread_name_prefix="npa-job")
        self.jobs: "OrderedDict[str, WebJob]" = OrderedDict()
        self.lock = threading.Lock()

    def submit(self, data: bytes, filename: str, options: AnalysisOptions,
               kind: str = "analyze", rerun_of: str | None = None) -> WebJob:
        """Queue an analysis and return its job."""
        job = WebJob(filename, options, kind, rerun_of)
        with self.lock:
            self.jobs[job.id] = job
            while len(self.jobs) > 200:
                oldest = next((k for k, j in self.jobs.items() if j.finished), None)
                if oldest is None:
                    break
                self.jobs.pop(oldest)
        job.push({"type": "job", "status": "queued", "job_id": job.id, "filename": filename})
        job.future = self.pool.submit(self._run, job, data)
        return job

    def get(self, job_id: str) -> WebJob | None:
        with self.lock:
            return self.jobs.get(job_id)

    def list(self) -> list[dict]:
        with self.lock:
            return [j.to_dict() for j in reversed(self.jobs.values())]

    def cancel(self, job_id: str) -> bool:
        job = self.get(job_id)
        if job is None or job.future is None:
            return False
        if job.future.cancel():
            job.status = "cancelled"
            job.push({"type": "job", "status": "cancelled", "job_id": job.id})
            return True
        return False

    def _run(self, job: WebJob, data: bytes) -> None:
        job.status = "running"
        job.push({"type": "job", "status": "running", "job_id": job.id})
        ctx = None
        try:
            run = service("run_analysis")
            if run is None:
                raise ServiceUnavailable("the analysis pipeline is not built into this script")
            ctx = run(data, job.filename, job.options, on_event=job.push)
            report = ctx.to_report() if hasattr(ctx, "to_report") else dict(ctx)
            _web_mem_put(ctx, report, data)
            job.analysis_id = report.get("id") or getattr(ctx, "id", None)
            job.verdict = report.get("verdict")
            job.status = "done"
            job.push({"type": "job", "status": "done", "job_id": job.id,
                      "analysis_id": job.analysis_id, "verdict": (job.verdict or {}).get("verdict"),
                      "score": (job.verdict or {}).get("score")})
        except Exception as exc:  # noqa: BLE001 - reported to the UI
            job.status = "error"
            job.error = f"{type(exc).__name__}: {exc}"[:500]
            _web_log.warning("job %s failed: %s", job.id, redact(job.error))
            job.push({"type": "job", "status": "error", "job_id": job.id, "message": job.error})
        finally:
            if ctx is not None and hasattr(ctx, "cleanup"):
                with contextlib.suppress(Exception):
                    ctx.cleanup()

    def shutdown(self) -> None:
        self.pool.shutdown(wait=False, cancel_futures=True)


# --- request object --------------------------------------------------------------

class WebRequest:
    """Parsed request handed to route handlers."""

    def __init__(self, handler: "_WebHandler", method: str, path: str, query: dict[str, str],
                 params: tuple) -> None:
        self.handler = handler
        self.method = method
        self.path = path
        self.query = query
        self.params = params
        self.headers = handler.headers
        self.app: WebApp = handler.server.app  # type: ignore[attr-defined]
        self._body: bytes | None = None

    def body(self, limit: int = _WEB_MAX_JSON) -> bytes:
        """Read the raw body (Content-Length required, capped at ``limit``)."""
        if self._body is not None:
            return self._body
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            if self.headers.get("Transfer-Encoding"):
                self.handler.close_connection = True
                raise WebError(411, "Content-Length required")
            self._body = b""
            return self._body
        try:
            n = int(raw_len)
        except ValueError as exc:
            self.handler.close_connection = True
            raise WebError(400, "bad Content-Length") from exc
        if n < 0:
            self.handler.close_connection = True
            raise WebError(400, "bad Content-Length")
        if n > limit:
            self.handler.close_connection = True
            raise WebError(413, "upload too large", limit=limit)
        buf = bytearray()
        while len(buf) < n:
            chunk = self.handler.rfile.read(min(1 << 20, n - len(buf)))
            if not chunk:
                break
            buf += chunk
        self._body = bytes(buf)
        return self._body

    def json(self, limit: int = _WEB_MAX_JSON) -> dict:
        """Parse the body as a JSON object (empty body -> {})."""
        raw = self.body(limit)
        if not raw.strip():
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"), parse_constant=_web_reject_constant)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise WebError(400, "invalid JSON body") from exc
        if not isinstance(obj, dict):
            raise WebError(400, "JSON body must be an object")
        return obj


def _web_reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


class WebResponse:
    """A buffered response."""

    def __init__(self, body: bytes = b"", status: int = 200,
                 ctype: str = "application/json; charset=utf-8",
                 headers: dict[str, str] | None = None) -> None:
        self.body = body
        self.status = status
        self.ctype = ctype
        self.headers = headers or {}


def web_json(obj: Any, status: int = 200) -> WebResponse:
    """JSON response helper."""
    return WebResponse(web_json_dumps(obj), status)


def web_download(data: bytes, filename: str, ctype: str = "application/octet-stream") -> WebResponse:
    """Attachment response (never rendered inline)."""
    fname = safe_filename(filename, "download")
    quoted = urllib.parse.quote(fname)
    ascii_name = fname.encode("ascii", "replace").decode("ascii").replace('"', "_")
    return WebResponse(data, 200, ctype, {
        "Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quoted}"})


def web_zip_download(files: list[tuple[str, bytes]], zipname: str) -> WebResponse:
    """Send ``files`` only as an AES zip with password ``infected``."""
    blob = make_infected_zip(files)
    if not zipname.endswith(".zip"):
        zipname += ".zip"
    resp = web_download(blob, zipname, "application/zip")
    resp.headers["X-Zip-Password"] = ZIP_PASSWORD
    return resp


# --- routes ------------------------------------------------------------------------

_WEB_ROUTES: list[tuple[str, re.Pattern, Callable[[WebRequest], WebResponse | None]]] = []


def web_route(method: str, pattern: str) -> Callable:
    """Register an API route; ``pattern`` is a regex matched against the path."""
    rx = re.compile("^" + pattern + "$")

    def deco(fn: Callable) -> Callable:
        _WEB_ROUTES.append((method, rx, fn))
        return fn
    return deco


_SEG = r"([^/]+)"


def _web_options_from(raw: Any) -> AnalysisOptions:
    """Build validated analysis options (AI only with a connected provider,
    sandbox only when Docker was detected)."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else {}
        except ValueError as exc:
            raise WebError(400, "options must be JSON") from exc
    if not isinstance(raw, dict):
        raise WebError(400, "options must be a JSON object")
    raw = dict(raw)
    if raw.get("office_password") in ("", None):
        raw["office_password"] = None
    for key in ("zip_password", "office_password", "provider", "family_label"):
        if raw.get(key) is not None and not isinstance(raw.get(key), str):
            raise WebError(400, f"option {key} must be a string")
    opts = AnalysisOptions.from_dict(raw)
    if opts.zip_password is None or opts.zip_password == "":
        opts.zip_password = ZIP_PASSWORD
    if raw.get("ai") and _web_bool(raw.get("ai")):
        connected_fn = service("ai_connected")
        connected = list(connected_fn() or []) if connected_fn else []
        provider = raw.get("provider") or load_config().get("ai", {}).get("default_provider")
        if provider not in connected:
            raise WebError(400, "AI assistance needs a connected provider", connected=connected)
        opts.ai, opts.provider = True, provider
    else:
        opts.ai, opts.provider = False, None
    if opts.sandbox:
        tools = service("detect_tools")
        docker = bool(tools and (tools() or {}).get("docker", {}).get("available"))
        opts.sandbox = docker
    return opts


@web_route("GET", r"/api/state")
def _web_state(req: WebRequest) -> WebResponse:
    cfg = load_config()
    tools_fn = service("detect_tools")
    tools: dict = {}
    if tools_fn:
        with contextlib.suppress(Exception):
            tools = tools_fn() or {}
    providers: list = []
    connected: list = []
    prov_fn, conn_fn = service("ai_providers"), service("ai_connected")
    if prov_fn:
        with contextlib.suppress(Exception):
            providers = _web_providers(cfg)
    if conn_fn:
        with contextlib.suppress(Exception):
            connected = list(conn_fn() or [])
    if not connected and providers:
        connected = [p.get("id") for p in providers if p.get("connected")]
    wanted = ("run_analysis", "store_list", "store_get", "store_delete", "store_search",
              "store_stats", "export_report", "export_iocs", "recipe_list", "yara_list",
              "yara_build", "ai_providers", "ai_refine_yara", "detect_tools", "store_sample",
              "store_payload", "store_layer", "recipe_run", "recipe_regression",
              "yara_scan_folder", "yara_test_folder", "store_update_meta", "store_cleanup")
    return web_json({
        "app": APP_NAME, "version": VERSION, "first_run_done": bool(cfg.get("first_run_done")),
        "theme": cfg.get("theme", "dark"), "hide_account_email": bool(cfg.get("hide_account_email", True)),
        "data_dir": str(data_dir()), "zip_password": ZIP_PASSWORD,
        "limits": {"max_sample_bytes": LIMITS["max_sample_bytes"],
                   "default_max_depth": LIMITS["default_max_depth"],
                   "max_depth_cap": LIMITS["max_depth_cap"]},
        "docker": bool(tools.get("docker", {}).get("available")),
        "tools": tools,
        "services": sorted(n for n in wanted if service(n) is not None),
        "ai": {"providers": providers, "connected": connected,
               "default": cfg.get("ai", {}).get("default_provider")},
        "jobs": [j for j in req.app.jobs.list() if j["status"] in ("queued", "running")],
    })


@web_route("POST", r"/api/first-run")
def _web_first_run(req: WebRequest) -> WebResponse:
    body = req.json()
    cfg = load_config()
    cfg["first_run_done"] = _web_bool(body.get("done", True))
    save_config(cfg)
    return web_json({"ok": True, "first_run_done": cfg["first_run_done"]})


# analyses ---------------------------------------------------------------------------

@web_route("GET", r"/api/analyses")
def _web_analyses(req: WebRequest) -> WebResponse:
    try:
        limit = max(1, min(int(req.query.get("limit", 50)), 500))
        offset = max(0, int(req.query.get("offset", 0)))
    except ValueError as exc:
        raise WebError(400, "bad limit/offset") from exc
    q = req.query.get("q") or None
    fn = service("store_list")
    if fn is not None:
        rows = fn(limit=limit, offset=offset, query=q)
        return web_json({"items": list(rows or []), "source": "storage"})
    with _web_mem_lock:
        reps = [e["report"] for e in reversed(_web_mem.values())]
    rows = [_web_report_row(r) for r in reps]
    if q:
        ql = q.lower()
        rows = [r for r in rows if any(ql in str(v).lower() for v in r.values() if v)]
    return web_json({"items": rows[offset:offset + limit], "source": "session"})


@web_route("GET", r"/api/analyses/" + _SEG)
def _web_analysis(req: WebRequest) -> WebResponse:
    return web_json(_web_sanitise_report(web_get_report(req.params[0])))


@web_route("DELETE", r"/api/analyses/" + _SEG)
def _web_analysis_delete(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    fn = service("store_delete")
    mem = _web_mem_drop(aid)
    if fn is None:
        if mem:
            return web_json({"ok": True, "deleted": aid})
        raise WebError(503, "unavailable", service="store_delete")
    ok = bool(fn(aid)) or mem
    if not ok:
        raise WebError(404, "analysis not found")
    return web_json({"ok": True, "deleted": aid})


@web_route("POST", r"/api/analyses/" + _SEG + r"/rerun")
def _web_rerun(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    body = req.json()
    rep = web_get_report(aid)
    data = _web_sample_bytes(aid)
    raw = dict(rep.get("options") or {})
    for key in ("ai", "provider", "sandbox", "max_depth", "zip_password", "office_password"):
        if key in body:
            raw[key] = body[key]
    if not _web_bool(raw.get("ai")):
        raw["ai"], raw["provider"] = False, None
    opts = _web_options_from(raw)
    filename = (rep.get("sample") or {}).get("filename") or "sample"
    job = req.app.jobs.submit(data, filename, opts, kind="rerun", rerun_of=aid)
    return web_json({"job_id": job.id, "job": job.to_dict()}, 202)


@web_route("GET", r"/api/analyses/" + _SEG + r"/export/" + _SEG)
def _web_export(req: WebRequest) -> WebResponse:
    fmt = req.params[1]
    if fmt not in _WEB_EXPORT_FMTS:
        raise WebError(404, "unknown export format")
    fn = _web_svc("export_report")
    rep = web_get_report(req.params[0])
    blob = fn(rep, fmt)
    if isinstance(blob, str):
        blob = blob.encode("utf-8")
    ctype, ext = _WEB_EXPORT_FMTS[fmt]
    stem = Path((rep.get("sample") or {}).get("filename") or "report").stem
    resp = web_download(blob, f"{stem}_{rep.get('id')}_report.{ext}", ctype)
    resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    return resp


@web_route("GET", r"/api/analyses/" + _SEG + r"/iocs/" + _SEG)
def _web_ioc_export(req: WebRequest) -> WebResponse:
    fmt = req.params[1]
    if fmt not in _WEB_IOC_FMTS:
        raise WebError(404, "unknown IOC format")
    fn = _web_svc("export_iocs")
    rep = web_get_report(req.params[0])
    blob = fn(rep, fmt)
    if isinstance(blob, str):
        blob = blob.encode("utf-8")
    ctype, ext = _WEB_IOC_FMTS[fmt]
    return web_download(blob, f"iocs_{rep.get('id')}.{ext}", ctype)


@web_route("GET", r"/api/analyses/" + _SEG + r"/payloads/" + _SEG)
def _web_payload(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    sha = _web_valid_sha(req.params[1])
    rep = web_get_report(aid)
    pay = next((p for p in rep.get("payloads") or [] if str(p.get("sha256", "")).lower() == sha), None)
    if pay is None:
        raise WebError(404, "payload not part of this analysis")
    data = _web_payload_bytes(aid, sha)
    name = pay.get("name") or f"payload_{sha[:12]}.bin"
    return web_zip_download([(name, data)], f"{sha[:16]}_{name}")


@web_route("GET", r"/api/analyses/" + _SEG + r"/sample")
def _web_sample_zip(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    rep = web_get_report(aid)
    data = _web_sample_bytes(aid)
    name = (rep.get("sample") or {}).get("filename") or "sample"
    return web_zip_download([(name, data)], f"sample_{aid}")


def _web_layer_id(raw: str) -> int:
    if not re.fullmatch(r"[0-9]{1,6}", raw):
        raise WebError(404, "not found")
    return int(raw)


@web_route("GET", r"/api/analyses/" + _SEG + r"/layers/" + _SEG)
def _web_layer(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    lid = _web_layer_id(req.params[1])
    rep = web_get_report(aid)
    meta = next((lyr for lyr in rep.get("layers") or [] if lyr.get("id") == lid), None)
    if meta is None:
        raise WebError(404, "layer not found")
    try:
        data = _web_layer_bytes(aid, lid)
    except WebError:
        if meta.get("preview") is not None:
            return web_json({"id": lid, "is_text": True, "text": meta.get("preview"),
                             "size": meta.get("size"), "truncated": True, "source": "preview"})
        raise
    limit = 4 * 1024 * 1024
    is_text = meta.get("kind") == "script" or printable_ratio(data[:65536]) > 0.85
    if is_text:
        text = decode_text(data[:limit])
        return web_json({"id": lid, "is_text": True, "text": text, "size": len(data),
                         "truncated": len(data) > limit})
    return web_json({"id": lid, "is_text": False, "text": web_hexdump(data), "size": len(data),
                     "truncated": len(data) > 65536})


@web_route("GET", r"/api/analyses/" + _SEG + r"/layers/" + _SEG + r"/download")
def _web_layer_zip(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    lid = _web_layer_id(req.params[1])
    web_get_report(aid)
    data = _web_layer_bytes(aid, lid)
    return web_zip_download([(f"layer_{lid}.bin", data)], f"{aid}_layer_{lid}")


@web_route("GET", r"/api/analyses/" + _SEG + r"/final-script")
def _web_final_zip(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    rep = web_get_report(aid)
    fs = rep.get("final_script") or {}
    text = fs.get("text")
    if not text:
        raise WebError(404, "no final script")
    ext = {"powershell": "ps1", "vbscript": "vbs", "vba": "vba", "jscript": "js", "batch": "bat",
           "hta": "hta", "wsf": "wsf", "xlm": "txt", "vbe": "vbs", "jse": "js"}.get(fs.get("lang") or "", "txt")
    return web_zip_download([(f"final_script.{ext}.txt", str(text).encode("utf-8"))],
                            f"{aid}_final_script")


@web_route("POST", r"/api/analyses/" + _SEG + r"/family")
def _web_family_label(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    fn = _web_svc("store_update_meta")
    fam = req.json().get("family")
    if fam in ("", None):
        fam = None
    elif not isinstance(fam, str) or not re.match(r"^[A-Za-z0-9_.\- ]{1,64}$", fam):
        raise WebError(400, "family must be 1-64 letters, digits, space, _ . -")
    if not fn(aid, family=fam.strip() if fam else None):
        raise WebError(404, "analysis not found")
    mem = _web_mem_get(aid)
    if mem:
        mem["report"].setdefault("verdict", {})["family"] = fam or mem["report"].get("verdict", {}).get("family")
    return web_json({"ok": True, "family": fam})


@web_route("POST", r"/api/maintenance/cleanup")
def _web_cleanup(req: WebRequest) -> WebResponse:
    return web_json({"deleted": int(_web_svc("store_cleanup")() or 0)})


@web_route("POST", r"/api/analyses/" + _SEG + r"/yara/build")
def _web_yara_build(req: WebRequest) -> WebResponse:
    aid = _web_valid_id(req.params[0])
    fn = _web_svc("yara_build")
    return web_json({"rules": fn(aid)})


# analyze / jobs -----------------------------------------------------------------------

@web_route("POST", r"/api/analyze")
def _web_analyze(req: WebRequest) -> WebResponse:
    if service("run_analysis") is None:
        raise WebError(503, "unavailable", service="run_analysis")
    filename = safe_filename(req.query.get("filename") or "sample", "sample")
    opts = _web_options_from(req.query.get("options") or "{}")
    data = req.body(LIMITS["max_sample_bytes"])
    if not data:
        raise WebError(400, "empty upload")
    job = req.app.jobs.submit(data, filename, opts)
    return web_json({"job_id": job.id, "job": job.to_dict()}, 202)


@web_route("POST", r"/api/analyze/paste")
def _web_analyze_paste(req: WebRequest) -> WebResponse:
    if service("run_analysis") is None:
        raise WebError(503, "unavailable", service="run_analysis")
    body = req.json(LIMITS["max_sample_bytes"] * 2 + 65536)
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        raise WebError(400, "paste some script text first")
    data = text.encode("utf-8")
    if len(data) > LIMITS["max_sample_bytes"]:
        raise WebError(413, "upload too large", limit=LIMITS["max_sample_bytes"])
    filename = safe_filename(str(body.get("filename") or "pasted_script.txt"), "pasted_script.txt")
    opts = _web_options_from(body.get("options") or {})
    job = req.app.jobs.submit(data, filename, opts, kind="paste")
    return web_json({"job_id": job.id, "job": job.to_dict()}, 202)


@web_route("GET", r"/api/jobs")
def _web_jobs(req: WebRequest) -> WebResponse:
    return web_json({"items": req.app.jobs.list()})


@web_route("GET", r"/api/jobs/" + _SEG)
def _web_job(req: WebRequest) -> WebResponse:
    job = req.app.jobs.get(_web_valid_id(req.params[0]))
    if job is None:
        raise WebError(404, "job not found")
    return web_json(job.to_dict(events=True))


@web_route("POST", r"/api/jobs/" + _SEG + r"/cancel")
def _web_job_cancel(req: WebRequest) -> WebResponse:
    jid = _web_valid_id(req.params[0])
    if req.app.jobs.get(jid) is None:
        raise WebError(404, "job not found")
    return web_json({"ok": req.app.jobs.cancel(jid)})


@web_route("GET", r"/api/jobs/" + _SEG + r"/events")
def _web_job_events(req: WebRequest) -> None:
    job = req.app.jobs.get(_web_valid_id(req.params[0]))
    if job is None:
        raise WebError(404, "job not found")
    h = req.handler
    try:
        idx = max(0, int(req.headers.get("Last-Event-ID") or req.query.get("from") or 0))
    except ValueError:
        idx = 0
    h.close_connection = True
    h.send_response(200)
    h.send_header("Content-Type", "text/event-stream; charset=utf-8")
    h.send_header("Connection", "close")
    h.send_header("X-Accel-Buffering", "no")
    h.web_security_headers(api=True)
    h.end_headers()
    keepalive = float(globals().get("_WEB_SSE_KEEPALIVE_S", 15.0))
    try:
        h.wfile.write(b"retry: 2000\n\n")
        h.wfile.flush()
        while not req.app.stopping.is_set():
            with job.cond:
                if idx >= len(job.events) and not job.finished:
                    job.cond.wait(timeout=keepalive)
                batch = job.events[idx:]
                finished = job.finished
            if batch:
                for ev in batch:
                    idx += 1
                    h.wfile.write(f"id: {idx}\ndata: ".encode() + web_json_dumps(ev) + b"\n\n")
                h.wfile.flush()
            elif not finished:
                h.wfile.write(b": keep-alive\n\n")
                h.wfile.flush()
            if finished and idx >= len(job.events):
                h.wfile.write(b"event: end\ndata: {}\n\n")
                h.wfile.flush()
                break
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
        pass
    return None


# recipes ----------------------------------------------------------------------------

@web_route("GET", r"/api/recipes")
def _web_recipes(req: WebRequest) -> WebResponse:
    fn = _web_svc("recipe_list")
    items = list(fn(status=req.query.get("status") or None) or [])
    q = (req.query.get("q") or "").lower()
    if q:
        items = [r for r in items if q in json.dumps(
            {k: r.get(k) for k in ("id", "name", "technique", "tags", "languages")}, default=str).lower()]
    return web_json({"items": items})


@web_route("GET", r"/api/recipes/export")
def _web_recipes_export(req: WebRequest) -> WebResponse:
    blob = _web_svc("recipe_export")()
    return web_download(blob, f"npa_recipes_{time.strftime('%Y%m%d')}.zip", "application/zip")


@web_route("POST", r"/api/recipes/import")
def _web_recipes_import(req: WebRequest) -> WebResponse:
    fn = _web_svc("recipe_import")
    blob = req.body(_WEB_MAX_IMPORT)
    if not blob:
        raise WebError(400, "empty upload")
    return web_json({"imported": list(fn(blob) or [])})


@web_route("POST", r"/api/recipes/regression")
def _web_recipes_regression(req: WebRequest) -> WebResponse:
    return web_json(_web_svc("recipe_regression")())


@web_route("POST", r"/api/recipes/validate")
def _web_recipes_validate(req: WebRequest) -> WebResponse:
    fn = _web_svc("recipe_validate")
    body = req.json()
    recipe = body.get("recipe", body)
    if not isinstance(recipe, dict):
        raise WebError(400, "recipe must be an object")
    errors = list(fn(recipe) or [])
    return web_json({"ok": not errors, "errors": errors})


@web_route("GET", r"/api/recipes/" + _SEG)
def _web_recipe(req: WebRequest) -> WebResponse:
    rid = _web_valid_id(req.params[0])
    rec = _web_svc("recipe_get")(rid)
    if rec is None:
        raise WebError(404, "recipe not found")
    return web_json(rec)


def _web_recipe_update(req: WebRequest) -> WebResponse:
    rid = _web_valid_id(req.params[0])
    fn = _web_svc("recipe_update")
    body = req.json()
    recipe = body.get("recipe", body)
    if not isinstance(recipe, dict):
        raise WebError(400, "recipe must be an object")
    val = service("recipe_validate")
    if val is not None:
        errors = list(val(recipe) or [])
        if errors:
            raise WebError(400, "recipe is invalid", errors=errors)
    return web_json(fn(rid, recipe))


web_route("PUT", r"/api/recipes/" + _SEG)(_web_recipe_update)
web_route("POST", r"/api/recipes/" + _SEG)(_web_recipe_update)


@web_route("POST", r"/api/recipes/" + _SEG + r"/approve")
def _web_recipe_approve(req: WebRequest) -> WebResponse:
    return web_json(_web_svc("recipe_approve")(_web_valid_id(req.params[0])))


@web_route("POST", r"/api/recipes/" + _SEG + r"/disable")
def _web_recipe_disable(req: WebRequest) -> WebResponse:
    res = _web_svc("recipe_disable")(_web_valid_id(req.params[0]))
    return web_json(res if isinstance(res, dict) else {"ok": True})


@web_route("POST", r"/api/recipes/" + _SEG + r"/test")
def _web_recipe_test(req: WebRequest) -> WebResponse:
    rid = _web_valid_id(req.params[0])
    run = _web_svc("recipe_run")
    body = req.json(LIMITS["max_sample_bytes"] * 2 + 65536)
    recipe = body.get("recipe")
    if recipe is None:
        recipe = _web_svc("recipe_get")(rid)
    if not isinstance(recipe, dict):
        raise WebError(404, "recipe not found")
    if body.get("analysis_id"):
        data = _web_sample_bytes(_web_valid_id(str(body["analysis_id"])))
    elif isinstance(body.get("text"), str) and body["text"]:
        data = body["text"].encode("utf-8")
    else:
        raise WebError(400, "choose an analysis or paste a sample")
    t0 = time.time()
    out = run(recipe, data)
    ms = int((time.time() - t0) * 1000)
    if out is None:
        return web_json({"ok": False, "output": None, "ms": ms, "note": "recipe produced no output"})
    if isinstance(out, str):
        out = out.encode("utf-8")
    tri = None
    tri_fn = service("triage")
    if tri_fn:
        with contextlib.suppress(Exception):
            tri = tri_fn(out, "recipe_output")
    is_text = printable_ratio(out[:65536]) > 0.85
    return web_json({"ok": True, "ms": ms, "size": len(out), "sha256": sha256_hex(out),
                     "is_text": is_text, "changed": out != data, "triage": tri,
                     "output": decode_text(out[:2 * 1024 * 1024]) if is_text else web_hexdump(out)})


# YARA -------------------------------------------------------------------------------

def _web_folder(body: dict) -> str:
    folder = body.get("folder")
    if not isinstance(folder, str) or not folder.strip():
        raise WebError(400, "folder is required")
    if is_network_path(folder):
        # Checked on the string, before any filesystem call (no SMB / NTLM to a share).
        raise WebError(400, "network (UNC) folders are not allowed")
    p = Path(folder.strip().strip('"')).expanduser()
    if not p.is_dir():
        raise WebError(400, "folder does not exist")
    resolved = p.resolve()
    if is_network_path(resolved):
        raise WebError(400, "network (UNC) folders are not allowed")
    return str(resolved)


@web_route("GET", r"/api/yara")
def _web_yara_list(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_list")
    filters = {k: req.query[k] for k in ("family", "tier", "status", "q", "scope") if req.query.get(k)}
    if "tier" in filters:
        with contextlib.suppress(ValueError):
            filters["tier"] = int(filters["tier"])
    return web_json({"items": list(fn(filters or None) or [])})


@web_route("GET", r"/api/yara/export")
def _web_yara_export(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_export")
    tiers = None
    if req.query.get("tiers"):
        try:
            tiers = [int(t) for t in req.query["tiers"].split(",") if t.strip()]
        except ValueError as exc:
            raise WebError(400, "bad tiers") from exc
    text = fn(tiers=tiers, status=req.query.get("status") or "active")
    data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    return web_download(data, f"npa_rules_{time.strftime('%Y%m%d')}.yar", "text/plain; charset=utf-8")


@web_route("POST", r"/api/yara/import")
def _web_yara_import(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_import")
    body = req.json(_WEB_MAX_IMPORT)
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        raise WebError(400, "rule text is required")
    return web_json(fn(text, str(body.get("source") or "manual import"),
                       str(body.get("license") or "unknown")))


@web_route("POST", r"/api/yara/scan-folder")
def _web_yara_scan(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_scan_folder")
    body = req.json()
    return web_json(fn(_web_folder(body), layers=_web_bool(body.get("layers"))))


@web_route("POST", r"/api/yara/test-folder")
def _web_yara_test_text(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_test_folder")
    body = req.json()
    text = body.get("rule_text")
    if not isinstance(text, str) or not text.strip():
        raise WebError(400, "rule_text is required")
    return web_json(fn(text, _web_folder(body)))


@web_route("GET", r"/api/yara/" + _SEG)
def _web_yara_get(req: WebRequest) -> WebResponse:
    rule = _web_svc("yara_get")(_web_valid_id(req.params[0]))
    if rule is None:
        raise WebError(404, "rule not found")
    return web_json(rule)


@web_route("POST", r"/api/yara/" + _SEG + r"/approve")
def _web_yara_approve(req: WebRequest) -> WebResponse:
    return web_json(_web_svc("yara_approve")(_web_valid_id(req.params[0])))


@web_route("POST", r"/api/yara/" + _SEG + r"/disable")
def _web_yara_disable(req: WebRequest) -> WebResponse:
    res = _web_svc("yara_disable")(_web_valid_id(req.params[0]))
    return web_json(res if isinstance(res, dict) else {"ok": True})


@web_route("POST", r"/api/yara/" + _SEG + r"/test-folder")
def _web_yara_test(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_test_folder")
    rid = _web_valid_id(req.params[0])
    body = req.json()
    rule = _web_svc("yara_get")(rid)
    if rule is None:
        raise WebError(404, "rule not found")
    return web_json(fn(rule.get("text") or "", _web_folder(body)))


@web_route("POST", r"/api/yara/" + _SEG + r"/family")
def _web_yara_family(req: WebRequest) -> WebResponse:
    fn = _web_svc("yara_add_to_family")
    fam = req.json().get("family")
    if not isinstance(fam, str) or not re.match(r"^[A-Za-z0-9_.\- ]{1,64}$", fam):
        raise WebError(400, "family must be 1-64 letters, digits, space, _ . -")
    return web_json(fn(_web_valid_id(req.params[0]), fam.strip()))


@web_route("POST", r"/api/yara/" + _SEG + r"/refine")
def _web_yara_refine(req: WebRequest) -> WebResponse:
    rid = _web_valid_id(req.params[0])
    fn = _web_svc("ai_refine_yara")
    body = req.json()
    connected_fn = service("ai_connected")
    connected = list(connected_fn() or []) if connected_fn else []
    provider = body.get("provider") or load_config().get("ai", {}).get("default_provider")
    if not provider and connected:
        provider = connected[0]
    if provider not in connected:
        raise WebError(409, "Refine with AI needs a connected provider")
    return web_json(fn(rid, provider))


# search / stats / settings / tools -------------------------------------------------

@web_route("GET", r"/api/search")
def _web_search(req: WebRequest) -> WebResponse:
    q = (req.query.get("q") or "").strip()
    if not q:
        return web_json({"items": [], "q": q})
    if len(q) > 512:
        raise WebError(400, "query too long")
    fn = _web_svc("store_search")
    return web_json({"items": list(fn(q) or []), "q": q})


@web_route("GET", r"/api/stats")
def _web_stats(req: WebRequest) -> WebResponse:
    return web_json(_web_svc("store_stats")())


_WEB_SETTINGS_KEYS = ("first_run_done", "port", "theme", "hide_account_email", "retention_days",
                      "tool_paths", "sandbox", "goodware_folder")


def web_public_settings(cfg: dict | None = None) -> dict:
    """The sanitised settings the UI may see (never tokens or keys)."""
    cfg = cfg or load_config()
    out = {k: copy.deepcopy(cfg.get(k)) for k in _WEB_SETTINGS_KEYS}
    out["ai"] = {"default_provider": (cfg.get("ai") or {}).get("default_provider")}
    out["data_dir"] = str(data_dir())
    return out


def _web_int(v: Any, lo: int, hi: int, name: str) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError, OverflowError) as exc:
        raise WebError(400, f"{name} must be a number") from exc
    if not lo <= n <= hi:
        raise WebError(400, f"{name} must be between {lo} and {hi}")
    return n


@web_route("GET", r"/api/settings")
def _web_settings(req: WebRequest) -> WebResponse:
    return web_json(web_public_settings())


@web_route("POST", r"/api/settings")
def _web_settings_set(req: WebRequest) -> WebResponse:
    body = req.json()
    cfg = load_config()
    if "theme" in body:
        if body["theme"] not in ("dark", "light"):
            raise WebError(400, "theme must be dark or light")
        cfg["theme"] = body["theme"]
    for key in ("hide_account_email", "first_run_done"):
        if key in body:
            cfg[key] = _web_bool(body[key])
    if "retention_days" in body:
        cfg["retention_days"] = _web_int(body["retention_days"], 0, 3650, "retention_days")
    if "port" in body:
        cfg["port"] = _web_int(body["port"], 1024, 65535, "port")
    if "goodware_folder" in body:
        g = body["goodware_folder"]
        if g in (None, ""):
            cfg["goodware_folder"] = None
        elif isinstance(g, str) and len(g) < 1024 and is_network_path(g):
            raise WebError(400, "network (UNC) folders are not allowed")
        elif isinstance(g, str) and len(g) < 1024:
            cfg["goodware_folder"] = g.strip()
        else:
            raise WebError(400, "goodware_folder must be a path")
    if "sandbox" in body:
        sb = body["sandbox"]
        if not isinstance(sb, dict):
            raise WebError(400, "sandbox must be an object")
        lim = {"cpus": (1, 16), "memory_mb": (128, 16384), "pids": (16, 4096), "timeout_s": (5, 600)}
        cur = dict(cfg.get("sandbox") or {})
        for k, (lo, hi) in lim.items():
            if k in sb:
                cur[k] = _web_int(sb[k], lo, hi, f"sandbox.{k}")
        cfg["sandbox"] = cur
    if "tool_paths" in body:
        tp = body["tool_paths"]
        if not isinstance(tp, dict):
            raise WebError(400, "tool_paths must be an object")
        cur = dict(cfg.get("tool_paths") or {})
        for k, v in tp.items():
            if not isinstance(k, str) or not re.match(r"^[A-Za-z0-9_.\-]{1,40}$", k):
                raise WebError(400, "bad tool name")
            if v in (None, ""):
                cur.pop(k, None)
            elif isinstance(v, str) and len(v) < 1024:
                cur[k] = v.strip()
            else:
                raise WebError(400, "tool path must be a string")
        cfg["tool_paths"] = cur
    save_config(cfg)
    return web_json(web_public_settings(cfg))


@web_route("GET", r"/api/tools")
def _web_tools(req: WebRequest) -> WebResponse:
    fn = _web_svc("detect_tools")
    vend = service("vendor_assets")
    return web_json({"tools": fn() or {}, "vendor": (vend() if vend else [])})


@web_route("POST", r"/api/tools/redetect")
def _web_tools_redetect(req: WebRequest) -> WebResponse:
    fn = _web_svc("detect_tools")
    vend = service("vendor_assets")
    return web_json({"tools": fn(refresh=True) or {}, "vendor": (vend() if vend else [])})


# AI providers ----------------------------------------------------------------------

def _web_providers(cfg: dict | None = None, reveal: bool | None = None) -> list[dict]:
    cfg = cfg or load_config()
    hide = bool(cfg.get("hide_account_email", True)) if reveal is None else not reveal
    fn = _web_svc("ai_providers")
    rows = _web_call_flex(fn, reveal=not hide, show_account=not hide) or []
    default = (cfg.get("ai") or {}).get("default_provider")
    out = []
    for p in rows:
        if not isinstance(p, dict):
            continue
        p = {k: v for k, v in p.items() if k not in ("token", "tokens", "key", "api_key", "secret",
                                                     "refresh_token", "access_token", "id_token")}
        if hide and isinstance(p.get("account"), str):
            p["account"] = _web_mask_email(p["account"])
        p["default"] = p.get("id") == default
        out.append(p)
    return out


def _web_provider_arg(body: dict) -> str:
    prov = body.get("provider")
    if not isinstance(prov, str) or not re.match(r"^[A-Za-z0-9_.\-]{1,40}$", prov):
        raise WebError(400, "provider is required")
    return prov


@web_route("GET", r"/api/ai/providers")
def _web_ai_providers(req: WebRequest) -> WebResponse:
    reveal = _web_bool(req.query.get("reveal")) if "reveal" in req.query else None
    cfg = load_config()
    return web_json({"items": _web_providers(cfg, reveal),
                     "default": (cfg.get("ai") or {}).get("default_provider"),
                     "hide_account_email": bool(cfg.get("hide_account_email", True))})


@web_route("POST", r"/api/ai/login/start")
def _web_ai_login_start(req: WebRequest) -> WebResponse:
    fn = _web_svc("ai_login_start")
    res = fn(_web_provider_arg(req.json())) or {}
    return web_json(res)


@web_route("GET", r"/api/ai/login/" + _SEG)
def _web_ai_login_status(req: WebRequest) -> WebResponse:
    fn = _web_svc("ai_login_status")
    res = dict(fn(_web_valid_id(req.params[0])) or {})
    if load_config().get("hide_account_email", True) and isinstance(res.get("account"), str):
        res["account"] = _web_mask_email(res["account"])
    return web_json(res)


@web_route("POST", r"/api/ai/login/" + _SEG + r"/cancel")
def _web_ai_login_cancel(req: WebRequest) -> WebResponse:
    res = _web_svc("ai_login_cancel")(_web_valid_id(req.params[0]))
    return web_json(res if isinstance(res, dict) else {"ok": True, "state": "cancelled"})


@web_route("POST", r"/api/ai/logout")
def _web_ai_logout(req: WebRequest) -> WebResponse:
    res = _web_svc("ai_logout")(_web_provider_arg(req.json()))
    return web_json(res if isinstance(res, dict) else {"ok": True})


@web_route("POST", r"/api/ai/test")
def _web_ai_test(req: WebRequest) -> WebResponse:
    res = _web_svc("ai_test")(_web_provider_arg(req.json()))
    return web_json(res if isinstance(res, dict) else {"ok": bool(res)})


@web_route("POST", r"/api/ai/key")
def _web_ai_key(req: WebRequest) -> WebResponse:
    fn = _web_svc("ai_set_key")
    body = req.json()
    key = body.get("key")
    if not isinstance(key, str) or not key.strip() or len(key) > 4096:
        raise WebError(400, "key is required")
    res = fn(_web_provider_arg(body), key.strip())
    out = res if isinstance(res, dict) else {"ok": True}
    return web_json({k: v for k, v in out.items() if k not in ("key", "api_key")})


@web_route("POST", r"/api/ai/default")
def _web_ai_default(req: WebRequest) -> WebResponse:
    prov = _web_provider_arg(req.json())
    res = _web_svc("ai_set_default")(prov)
    return web_json(res if isinstance(res, dict) else {"ok": True, "default": prov})


# --- HTTP handler ------------------------------------------------------------------

_WEB_NO_TOKEN_PAGE = (
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>NonPE Analyser</title></head>"
    "<body style=\"font-family:sans-serif;padding:2em\"><h1>NonPE Analyser</h1>"
    "<p>Access token missing. Open the address printed in the console window "
    "(it contains a per-launch access token).</p></body></html>").encode("utf-8")


class _WebHandler(http.server.BaseHTTPRequestHandler):
    server_version = "NonPE-Analyser"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 300

    # quiet logging into the redacted JSON log
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        with contextlib.suppress(Exception):
            _web_log.debug("http " + (format % args).split("?", 1)[0])

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._dispatch("OPTIONS")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    # --- response helpers ---
    def web_security_headers(self, api: bool = False) -> None:
        """Security headers sent with every response (never any CORS header)."""
        self.send_header("Content-Security-Policy", WEB_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=()")
        if api:
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
        else:
            self.send_header("Cache-Control", "no-store, max-age=0")

    def _send(self, resp: WebResponse, api: bool) -> None:
        body = resp.body if self.command != "HEAD" else b""
        hdrs = dict(resp.headers)
        if "Content-Security-Policy" in hdrs:
            csp = hdrs.pop("Content-Security-Policy")
        else:
            csp = None
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.ctype)
        self.send_header("Content-Length", str(len(resp.body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.web_security_headers(api=api)
        if csp:
            self.send_header("Content-Security-Policy", csp)
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.wfile.write(body)

    def _error(self, status: int, message: str, api: bool, **extra: Any) -> None:
        if api:
            self._send(web_json({"error": message, **extra}, status), True)
        else:
            self._send(WebResponse(message.encode("utf-8"), status, "text/plain; charset=utf-8"), False)

    def _drain_or_close(self) -> None:
        """Requests rejected before their body was read must close the connection."""
        if self.headers.get("Content-Length") not in (None, "0") or self.headers.get("Transfer-Encoding"):
            self.close_connection = True

    # --- dispatch ---
    def _dispatch(self, method: str) -> None:
        app: WebApp = self.server.app  # type: ignore[attr-defined]
        raw_path = self.path or "/"
        api = raw_path.startswith("/api/")
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in app.allowed_hosts:
            self._drain_or_close()
            self._error(421 if host else 400, "forbidden host", api)
            return
        try:
            split = urllib.parse.urlsplit(raw_path)
        except ValueError:
            self._drain_or_close()
            self._error(400, "bad request", api)
            return
        path = split.path or "/"
        query = {k: v[0] for k, v in urllib.parse.parse_qs(split.query, keep_blank_values=True).items()}
        if "\\" in path or "\x00" in urllib.parse.unquote(path) or "//" in path:
            self._drain_or_close()
            self._error(404, "not found", api)
            return
        # token bootstrap: /?t=<token> -> cookie + redirect
        if method == "GET" and path == "/" and "t" in query:
            if hmac.compare_digest(query["t"].encode(), app.token.encode()):
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", f"{_WEB_COOKIE}={app.token}; HttpOnly; "
                                               f"SameSite=Strict; Path=/")
                self.send_header("Content-Length", "0")
                self.web_security_headers()
                self.end_headers()
            else:
                self._error(403, "invalid access token", False)
            return
        if not self._has_cookie(app):
            self._drain_or_close()
            if not api and method == "GET" and path in ("/", "/index.html"):
                self._send(WebResponse(_WEB_NO_TOKEN_PAGE, 403, "text/html; charset=utf-8"), False)
            else:
                self._error(401 if api else 403, "access token required", api)
            return
        if method in ("OPTIONS", "HEAD", "PATCH"):
            self._drain_or_close()
            self._error(405, "method not allowed", api)
            return
        if method != "GET" and not self._same_origin(host):
            self._drain_or_close()
            self._error(403, "cross-origin request rejected", api)
            return
        if not api:
            self._static(path)
            return
        self._api(method, path, query)

    def _has_cookie(self, app: "WebApp") -> bool:
        raw = self.headers.get("Cookie")
        if not raw:
            return False
        try:
            jar = http.cookies.SimpleCookie()
            jar.load(raw)
        except http.cookies.CookieError:
            return False
        morsel = jar.get(_WEB_COOKIE)
        return bool(morsel) and hmac.compare_digest(morsel.value.encode(), app.token.encode())

    def _same_origin(self, host: str) -> bool:
        origin = self.headers.get("Origin")
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site.strip().lower() != "same-origin":
            return False
        if origin is not None:
            return origin.strip().lower() == f"http://{host}"
        return site is not None and site.strip().lower() == "same-origin"

    def _static(self, path: str) -> None:
        g = globals()
        if path in ("/", "/index.html"):
            html_doc = g.get("APP_HTML") or ("<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
                                              "<title>NonPE Analyser</title></head><body>"
                                              "<p>Frontend part not built.</p></body></html>")
            self._send(WebResponse(html_doc.encode("utf-8"), 200, "text/html; charset=utf-8"), False)
            return
        if path == "/app.js" and g.get("APP_JS"):
            self._send(WebResponse(g["APP_JS"].encode("utf-8"), 200, _WEB_STATIC_TYPES[".js"]), False)
            return
        if path == "/app.css" and g.get("APP_CSS"):
            self._send(WebResponse(g["APP_CSS"].encode("utf-8"), 200, _WEB_STATIC_TYPES[".css"]), False)
            return
        if path in ("/favicon.svg", "/favicon.ico") and g.get("APP_FAVICON_SVG"):
            self._send(WebResponse(g["APP_FAVICON_SVG"].encode("utf-8"), 200, "image/svg+xml"), False)
            return
        if path.startswith("/vendor/"):
            rel = urllib.parse.unquote(path[len("/vendor/"):])
            parts = rel.split("/")
            if (rel and ".." not in parts and not rel.startswith("/") and ":" not in rel
                    and all(re.match(r"^[A-Za-z0-9_.\-]+$", p) for p in parts)):
                ext = Path(rel).suffix.lower()
                fn = g.get("vendor_asset")
                data = fn(rel) if (fn and ext in _WEB_STATIC_TYPES) else None
                if data is not None:
                    self._send(WebResponse(data, 200, _WEB_STATIC_TYPES[ext]), False)
                    return
        self._drain_or_close()
        self._error(404, "not found", False)

    def _api(self, method: str, path: str, query: dict[str, str]) -> None:
        segs = path.split("/")
        try:
            dec = "/".join(urllib.parse.unquote(s) for s in segs)
        except Exception:  # noqa: BLE001
            dec = path
        # an encoded "/" inside a segment must not create a new segment
        if dec.count("/") != path.count("/"):
            self._drain_or_close()
            self._error(404, "not found", True)
            return
        allowed_methods = set()
        for m, rx, fn in _WEB_ROUTES:
            mt = rx.match(dec)
            if not mt:
                continue
            allowed_methods.add(m)
            if m != method:
                continue
            req = WebRequest(self, method, dec, query, mt.groups())
            try:
                resp = fn(req)
                if resp is None:      # streamed (SSE)
                    return
                self._unread(req)
                self._send(resp, True)
            except WebError as exc:
                self._unread(req)
                self._error(exc.status, exc.message, True, **exc.extra)
            except ServiceUnavailable as exc:
                self._unread(req)
                self._error(503, "unavailable", True, detail=str(exc)[:300])
            except (ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
                self._unread(req)
                self._error(400, f"{type(exc).__name__}: {exc}"[:500], True)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception as exc:  # noqa: BLE001 - never crash the server
                _web_log.error("api %s %s failed: %s", method, path, redact(str(exc)),
                               exc_info=True)
                self._unread(req)
                self._error(500, "internal error", True, detail=f"{type(exc).__name__}: {exc}"[:300])
            return
        self._drain_or_close()
        if allowed_methods:
            self._error(405, "method not allowed", True)
        else:
            self._error(404, "not found", True)

    def _unread(self, req: WebRequest) -> None:
        if req._body is None:
            self._drain_or_close()


class _WebHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # the default listen backlog (5) refuses connections when the browser opens several
    # at once while slow clients are still connecting
    request_queue_size = 128
    # On Windows SO_REUSEADDR lets a second process steal a bound port: never use it.
    allow_reuse_address = os.name != "nt"

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            with contextlib.suppress(OSError):
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError)):
            return
        _web_log.warning("http handler error: %s", redact(repr(exc)))


class WebApp:
    """A running NonPE Analyser web server."""

    def __init__(self, httpd: _WebHTTPServer, token: str, workers: int = _WEB_JOB_WORKERS) -> None:
        self.httpd = httpd
        self.token = token
        self.port = httpd.server_address[1]
        self.host = DEFAULT_HOST
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self.jobs = WebJobQueue(workers)
        self.stopping = threading.Event()
        self.thread: threading.Thread | None = None
        httpd.app = self  # type: ignore[attr-defined]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def login_url(self) -> str:
        """URL that carries the per-launch token (opened in the browser)."""
        return f"{self.base_url}/?t={self.token}"

    def serve_in_thread(self) -> "WebApp":
        """Run ``serve_forever`` in a daemon thread (tests, embedding)."""
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="npa-web",
                                       kwargs={"poll_interval": 0.2}, daemon=True)
        self.thread.start()
        return self

    def shutdown(self) -> None:
        """Stop accepting requests and end every SSE stream."""
        self.stopping.set()
        for job in list(self.jobs.jobs.values()):
            with job.cond:
                job.cond.notify_all()
        with contextlib.suppress(Exception):
            self.httpd.shutdown()
        with contextlib.suppress(Exception):
            self.httpd.server_close()
        self.jobs.shutdown()


def web_bind(port: int | None = None, tries: int = 25, quiet: bool = False) -> _WebHTTPServer:
    """Bind 127.0.0.1:<port>, falling back to the next free port (0 = any)."""
    if port is None:
        port = int(load_config().get("port") or DEFAULT_PORT)
    if port == 0:
        return _WebHTTPServer((DEFAULT_HOST, 0), _WebHandler)
    last: OSError | None = None
    for p in range(port, min(port + tries, 65536)):
        try:
            httpd = _WebHTTPServer((DEFAULT_HOST, p), _WebHandler)
            if p != port and not quiet:
                print(f"Port {port} is in use; using port {p} instead.")
            return httpd
        except OSError as exc:
            last = exc
    raise OSError(f"no free port in {port}..{port + tries - 1}: {last}")


def _web_warm_tools() -> None:
    fn = service("detect_tools")
    if fn is not None:
        with contextlib.suppress(Exception):
            fn()
    cleanup = service("store_cleanup")
    if cleanup is not None:
        with contextlib.suppress(Exception):
            cleanup()


def web_start_server(port: int | None = None, open_browser: bool = False, token: str | None = None,
                     workers: int = _WEB_JOB_WORKERS, quiet: bool = True,
                     warm_tools: bool = True) -> WebApp:
    """Start the server in a background thread and return the :class:`WebApp`."""
    ensure_data_dirs()
    httpd = web_bind(port, quiet=quiet)
    app = WebApp(httpd, token or secrets.token_urlsafe(32), workers)
    app.serve_in_thread()
    if warm_tools:
        threading.Thread(target=_web_warm_tools, name="npa-detect", daemon=True).start()
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(app.login_url)).start()
    return app


@provide("serve")
def serve(port: int | None = None, open_browser: bool = True) -> int:
    """Run the web UI on 127.0.0.1 until Ctrl+C. Returns the exit code."""
    try:
        app = web_start_server(port, open_browser=open_browser, quiet=False)
    except OSError as exc:
        print(f"Cannot start the web UI: {exc}", file=sys.stderr)
        return 2
    print(f"{APP_NAME} {VERSION} - localhost only, samples never run on the host")
    print(f"  Data folder : {data_dir()}")
    print(f"  Open        : {app.login_url}")
    print("  (the link carries a per-launch access token; press Ctrl+C to stop)")
    try:
        while app.thread and app.thread.is_alive():
            app.thread.join(0.5)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        app.shutdown()
    return 0


# --- selftests ---------------------------------------------------------------------

def _web_selftest_request(app: WebApp, method: str, path: str, body: bytes | None = None,
                          headers: dict[str, str] | None = None) -> tuple[int, dict, bytes]:
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", app.port, timeout=10)
    try:
        hdrs = {"Host": f"127.0.0.1:{app.port}"}
        hdrs.update(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


@selftest("web: security headers, host check, token, origin check", "web")
def _st_web_security() -> None:
    app = web_start_server(port=0, warm_tools=False)
    try:
        ck = {"Cookie": f"{_WEB_COOKIE}={app.token}"}
        st, h, _ = _web_selftest_request(app, "GET", "/api/state", headers={"Host": "evil.test"})
        assert st in (400, 421), st
        st, h, _ = _web_selftest_request(app, "GET", "/api/state")
        assert st == 401, st
        st, h, _ = _web_selftest_request(app, "GET", f"/?t={app.token}")
        assert st == 302 and "httponly" in h.get("set-cookie", "").lower()
        assert "samesite=strict" in h["set-cookie"].lower()
        st, h, body = _web_selftest_request(app, "GET", "/api/state", headers=ck)
        assert st == 200 and h.get("content-security-policy") == WEB_CSP
        assert h.get("cache-control", "").startswith("no-store")
        assert not any(k.startswith("access-control-") for k in h)
        assert json.loads(body)["app"] == APP_NAME
        st, _, _ = _web_selftest_request(app, "POST", "/api/settings", b"{}",
                                         {**ck, "Origin": "http://evil.test",
                                          "Content-Type": "application/json"})
        assert st == 403, st
        st, _, _ = _web_selftest_request(app, "POST", "/api/settings", b"{}",
                                         {**ck, "Origin": app.base_url})
        assert st == 200, st
        st, _, _ = _web_selftest_request(app, "GET", "/vendor/../NonPE_Analyser.py", headers=ck)
        assert st == 404, st
        st, _, _ = _web_selftest_request(app, "GET", "/api/analyses/..%2F..%2Fx", headers=ck)
        assert st == 404, st
    finally:
        app.shutdown()


@selftest("web: job queue + SSE with a stub pipeline", "web")
def _st_web_jobs() -> None:
    saved = dict(REG.services)

    def _fake_run(data: bytes, filename: str, options: AnalysisOptions, on_event: Any = None,
                  parent_id: Any = None) -> AnalysisContext:
        ctx = AnalysisContext(data, filename, options, on_event)
        ctx.emit("stage", name="triage", status="done", detail="", engine="", ms=1)
        ctx.add_layer(data)
        ctx.add_payload(b"MZ" + b"\0" * 64, "pe", "stub.bin", 0)
        ctx.verdict.update(verdict="Clean", score=0)
        ctx.emit("done", verdict="Clean", score=0)
        ctx.status = "done"
        return ctx

    REG.services["run_analysis"] = _fake_run
    for name in ("store_get", "store_sample", "store_payload", "store_layer", "store_list"):
        REG.services.pop(name, None)
    app = web_start_server(port=0, warm_tools=False)
    try:
        ck = {"Cookie": f"{_WEB_COOKIE}={app.token}", "Origin": app.base_url}
        st, _, body = _web_selftest_request(app, "POST", "/api/analyze?filename=a.txt&options=%7B%7D",
                                            b"echo hello", ck)
        assert st == 202, (st, body)
        jid = json.loads(body)["job_id"]
        st, _, body = _web_selftest_request(app, "GET", f"/api/jobs/{jid}/events", headers=ck)
        text = body.decode()
        assert '"type": "stage"' in text and '"status": "done"' in text and "event: end" in text
        job = app.jobs.get(jid)
        assert job and job.status == "done" and job.analysis_id
        st, h, blob = _web_selftest_request(
            app, "GET", f"/api/analyses/{job.analysis_id}/payloads/{sha256_hex(b'MZ' + bytes(64))}",
            headers=ck)
        assert st == 200 and blob[:2] == b"PK" and h.get("content-type") == "application/zip"
        assert read_infected_zip(blob)[0][1][:2] == b"MZ"
    finally:
        app.shutdown()
        REG.services.clear()
        REG.services.update(saved)
