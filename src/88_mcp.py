# =============================================================================
# MCP  (optional stdio server: ``NonPE_Analyser.py mcp <binref|library|emulator>``)
# =============================================================================
#
# A minimal Model Context Protocol server (JSON-RPC 2.0 over stdio, one JSON
# message per line; ``Content-Length`` framing is accepted and mirrored).  It
# exposes the local engines to an external agent.  Data travels by SHA256
# content id: ``put_blob`` stores base64 bytes in ``data_dir()/cache/blobs``
# (wrapped as an ``infected`` zip so host AV leaves it alone) and returns the
# id; tools take ``blob`` ids (or short ``text``) and return output blob ids.
# The built-in AI providers do NOT use MCP.  Nothing here executes sample
# content natively: emulators are the side-effect-free in-tool ones.

MCP_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MCP_MODES = ("binref", "library", "emulator")
_MCP_PREVIEW = 20000
_MCP_LOG = get_logger("mcp")


class _McpError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


# --- blob store ------------------------------------------------------------------

def _mcp_blob_dir() -> Path:
    return data_dir() / "cache" / "blobs"


def mcp_put_blob(data: bytes) -> str:
    """Store bytes by SHA256 content id (wrapped at rest); returns the id."""
    if len(data) > LIMITS["max_sample_bytes"]:
        raise _McpError(-32602, "blob exceeds the sample size limit")
    sha = sha256_hex(data)
    d = _mcp_blob_dir()
    zp, rp = d / f"{sha}.zip", d / f"{sha}.bin"
    if zp.is_file() or rp.is_file():
        return sha
    try:
        atomic_write(zp, make_infected_zip([("blob.bin", data)]))
    except ServiceUnavailable:
        atomic_write(rp, data)
    return sha


def mcp_get_blob(sha: str) -> bytes:
    """Load a blob by id (verifies the hash)."""
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha.lower()):
        raise _McpError(-32602, "blob id must be a 64-hex SHA256")
    sha = sha.lower()
    d = _mcp_blob_dir()
    data: bytes | None = None
    if (d / f"{sha}.zip").is_file():
        members = read_infected_zip((d / f"{sha}.zip").read_bytes())
        data = members[0][1] if members else None
    elif (d / f"{sha}.bin").is_file():
        data = (d / f"{sha}.bin").read_bytes()
    if data is None or sha256_hex(data) != sha:
        raise _McpError(-32602, f"unknown blob {sha[:12]}")
    return data


def _mcp_input(args: dict, key: str = "blob", text_key: str = "text") -> bytes:
    if args.get(key):
        return mcp_get_blob(str(args[key]))
    if isinstance(args.get(text_key), str):
        return args[text_key].encode("utf-8")
    raise _McpError(-32602, f"provide '{key}' (blob id from put_blob) or '{text_key}'")


def _mcp_out(data: bytes) -> dict:
    """Store an output and describe it (id, size, sha256, text preview when printable)."""
    sha = mcp_put_blob(data)
    out: dict[str, Any] = {"blob": sha, "size": len(data)}
    if printable_ratio(data[:65536]) > 0.85:
        out["text_preview"] = decode_text(data)[:_MCP_PREVIEW]
    return out


def _mcp_svc(name: str) -> Callable:
    fn = service(name)
    if fn is None:
        raise _McpError(-32603, f"service '{name}' is not built into this script")
    return fn


# --- tools -------------------------------------------------------------------------

def _mcp_schema(props: dict, required: tuple = ()) -> dict:
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


_BLOB = {"type": "string", "description": "SHA256 content id returned by put_blob"}
_TEXT = {"type": "string", "description": "inline text (alternative to blob)"}


def _t_put_blob(a: dict) -> dict:
    try:
        raw = base64.b64decode(str(a.get("data_b64", "")), validate=True)
    except (binascii.Error, ValueError):
        raise _McpError(-32602, "data_b64 is not valid base64") from None
    return {"blob": mcp_put_blob(raw), "size": len(raw)}


def _t_get_blob(a: dict) -> dict:
    data = mcp_get_blob(str(a.get("blob", "")))
    limit = 4 * 1024 * 1024
    return {"blob": a["blob"], "size": len(data), "truncated": len(data) > limit,
            "data_b64": base64.b64encode(data[:limit]).decode("ascii")}


def _t_list_units(a: dict) -> dict:
    units = _mcp_svc("binref_units")()
    flt = str(a.get("filter") or "")
    return {"units": [u for u in units if flt in u], "count": len(units)}


def _t_run_pipeline(a: dict) -> dict:
    pipeline = str(a.get("pipeline") or "").strip()
    if not pipeline:
        raise _McpError(-32602, "pipeline is required")
    out = _mcp_svc("binref_run")(pipeline, _mcp_input(a), timeout_s=int(a.get("timeout_s") or 10))
    return _mcp_out(bytes(out or b""))


def _t_carve(a: dict) -> dict:
    items = _mcp_svc("carve_payloads")(_mcp_input(a)) or []
    res = []
    for it in items[: LIMITS["max_children_per_layer"]]:
        d = it.get("data") or b""
        res.append({"offset": it.get("offset"), "size": it.get("size", len(d)), "filetype": it.get("filetype"),
                    **({"blob": mcp_put_blob(d)} if d else {})})
    return {"payloads": res}


def _t_extract_iocs(a: dict) -> dict:
    data = _mcp_input(a)
    iocs = _mcp_svc("extract_iocs_text")(decode_text(data), str(a.get("source") or "mcp input")) or []
    return {"iocs": [dict(i, defanged=defang(str(i.get("value", "")), str(i.get("type", "")))) for i in iocs]}


def _emu_result(res: dict) -> dict:
    out = {k: res.get(k) for k in ("evals", "runs", "urls", "objects", "output", "error")}
    out["urls_defanged"] = [defang(u, "url") for u in (res.get("urls") or [])]
    files = []
    for f in res.get("files") or []:
        with contextlib.suppress(binascii.Error, ValueError, TypeError):
            files.append({"path": f.get("path"), "blob": mcp_put_blob(base64.b64decode(f.get("data_b64") or ""))})
    out["files"] = files
    return out


def _t_emulate_js(a: dict) -> dict:
    mode = a.get("mode") if a.get("mode") in ("wsh", "acrobat", "browser") else "wsh"
    return _emu_result(_mcp_svc("js_emulate")(decode_text(_mcp_input(a)), mode=mode) or {})


def _t_emulate_vbs(a: dict) -> dict:
    return _emu_result(_mcp_svc("vbs_emulate")(decode_text(_mcp_input(a))) or {})


def _t_expand_bat(a: dict) -> dict:
    return _mcp_out(_mcp_svc("bat_expand")(decode_text(_mcp_input(a))).encode("utf-8"))


def _t_simplify_ps1(a: dict) -> dict:
    return _mcp_out(_mcp_svc("ps_simplify")(decode_text(_mcp_input(a))).encode("utf-8"))


def _t_match_recipe(a: dict) -> dict:
    return {"matches": _mcp_svc("recipe_match")(decode_text(_mcp_input(a))) or []}


def _t_get_recipe(a: dict) -> dict:
    rec = _mcp_svc("recipe_get")(str(a.get("id") or ""))
    if rec is None:
        raise _McpError(-32602, "unknown recipe")
    return {"recipe": rec}


def _t_save_candidate(a: dict) -> dict:
    rec = a.get("recipe")
    if not isinstance(rec, dict):
        raise _McpError(-32602, "recipe must be an object")
    validate = service("recipe_validate")
    errs = list(validate(rec) or []) if validate else []
    if errs:
        return {"saved": False, "errors": errs}
    rid = _mcp_svc("recipe_save_candidate")(rec, str(a.get("sample_sha256") or ""), a.get("provider") or "mcp")
    return {"saved": True, "id": rid, "status": "candidate"}


def _t_run_regression(a: dict) -> dict:
    return {"result": _mcp_svc("recipe_regression")()}


#: name -> (handler, description, input schema)
_MCP_TOOLS: dict[str, tuple[Callable[[dict], dict], str, dict]] = {
    "put_blob": (_t_put_blob, "Store bytes (base64) and get their SHA256 content id.",
                 _mcp_schema({"data_b64": {"type": "string"}}, ("data_b64",))),
    "get_blob": (_t_get_blob, "Return the bytes of a stored blob as base64 (max 4 MiB).",
                 _mcp_schema({"blob": _BLOB}, ("blob",))),
    "list_units": (_t_list_units, "List the installed Binary Refinery units (never invent unit names).",
                   _mcp_schema({"filter": {"type": "string"}})),
    "run_pipeline": (_t_run_pipeline, "Run a Binary Refinery pipeline (e.g. 'b64 | zl') on a blob in-process.",
                     _mcp_schema({"pipeline": {"type": "string"}, "blob": _BLOB, "text": _TEXT,
                                  "timeout_s": {"type": "integer"}}, ("pipeline",))),
    "carve": (_t_carve, "Carve embedded PE/archives/scripts from a blob; each payload becomes a blob.",
              _mcp_schema({"blob": _BLOB, "text": _TEXT})),
    "extract_iocs": (_t_extract_iocs, "Extract IOCs (defanged copies included) from a blob or text.",
                     _mcp_schema({"blob": _BLOB, "text": _TEXT, "source": {"type": "string"}})),
    "emulate_js": (_t_emulate_js, "Emulate JScript in the side-effect-free isolate (mocked WScript/ActiveX).",
                   _mcp_schema({"blob": _BLOB, "text": _TEXT,
                                "mode": {"type": "string", "enum": ["wsh", "acrobat", "browser"]}})),
    "emulate_vbs": (_t_emulate_vbs, "Emulate VBScript with the in-tool interpreter (hooked Execute/Run).",
                    _mcp_schema({"blob": _BLOB, "text": _TEXT})),
    "expand_bat": (_t_expand_bat, "Expand batch obfuscation statically (never runs cmd.exe).",
                   _mcp_schema({"blob": _BLOB, "text": _TEXT})),
    "simplify_ps1": (_t_simplify_ps1, "Statically simplify obfuscated PowerShell (never runs PowerShell).",
                     _mcp_schema({"blob": _BLOB, "text": _TEXT})),
    "match_recipe": (_t_match_recipe, "Match local recipes by fingerprint against a blob or text.",
                     _mcp_schema({"blob": _BLOB, "text": _TEXT})),
    "get_recipe": (_t_get_recipe, "Get a recipe by id.", _mcp_schema({"id": {"type": "string"}}, ("id",))),
    "save_candidate": (_t_save_candidate, "Validate and save a recipe as a CANDIDATE (analyst approval needed).",
                       _mcp_schema({"recipe": {"type": "object"}, "sample_sha256": {"type": "string"},
                                    "provider": {"type": "string"}}, ("recipe",))),
    "run_regression": (_t_run_regression, "Run the recipe regression suite.", _mcp_schema({})),
}
MCP_TOOLSETS: dict[str, tuple[str, ...]] = {
    "binref": ("put_blob", "get_blob", "list_units", "run_pipeline", "carve", "extract_iocs"),
    "emulator": ("put_blob", "get_blob", "emulate_js", "emulate_vbs", "expand_bat", "simplify_ps1",
                 "carve", "extract_iocs"),
    "library": ("put_blob", "get_blob", "match_recipe", "get_recipe", "save_candidate", "run_regression",
                "extract_iocs"),
}


class McpServer:
    """MCP JSON-RPC 2.0 dispatcher for one tool subset (``mode``)."""

    def __init__(self, mode: str) -> None:
        if mode not in MCP_MODES:
            raise ValueError(f"mode must be one of {MCP_MODES}")
        self.mode = mode
        self.tools = MCP_TOOLSETS[mode]
        self.initialized = False

    def tool_specs(self) -> list[dict]:
        """``tools/list`` entries for this mode."""
        return [{"name": n, "description": _MCP_TOOLS[n][1], "inputSchema": _MCP_TOOLS[n][2]} for n in self.tools]

    def _call_tool(self, params: dict) -> dict:
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in self.tools:
            raise _McpError(-32602, f"unknown tool: {str(name)[:60]}")
        if not isinstance(args, dict):
            raise _McpError(-32602, "arguments must be an object")
        try:
            result = _MCP_TOOLS[name][0](args)
        except _McpError as exc:
            if exc.code == -32602:
                raise
            return {"content": [{"type": "text", "text": exc.message}], "isError": True}
        except Exception as exc:  # noqa: BLE001 - tool failures are reported, not fatal
            _MCP_LOG.info("mcp tool failed", extra={"data": {"tool": name, "error": type(exc).__name__}})
            return {"content": [{"type": "text", "text": f"{name} failed: {type(exc).__name__}: {str(exc)[:300]}"}],
                    "isError": True}
        return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, default=str)}],
                "structuredContent": result, "isError": False}

    def handle(self, msg: Any) -> dict | None:
        """Handle one decoded JSON-RPC message; returns the response or None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and "id" in msg and "method" not in msg:
                return None   # a response from the client: nothing to do
            return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                    "error": {"code": -32600, "message": "Invalid Request"}}
        method, params, mid = msg["method"], msg.get("params") or {}, msg.get("id")
        is_note = "id" not in msg
        try:
            if method == "initialize":
                want = params.get("protocolVersion") if isinstance(params, dict) else None
                ver = want if want in MCP_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSIONS[0]
                result: Any = {"protocolVersion": ver, "capabilities": {"tools": {"listChanged": False}},
                               "serverInfo": {"name": f"nonpe-analyser-{self.mode}", "version": VERSION},
                               "instructions": "Pass data by SHA256 content id: call put_blob first. "
                                               "Sample content is never executed natively."}
            elif method == "notifications/initialized":
                self.initialized = True
                return None
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.tool_specs()}
            elif method == "tools/call":
                if not isinstance(params, dict):
                    raise _McpError(-32602, "params must be an object")
                result = self._call_tool(params)
            elif method.startswith("notifications/"):
                return None
            else:
                raise _McpError(-32601, f"Method not found: {method[:60]}")
        except _McpError as exc:
            if is_note:
                return None
            err: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.data is not None:
                err["data"] = exc.data
            return {"jsonrpc": "2.0", "id": mid, "error": err}
        if is_note:
            return None
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def handle_raw(self, raw: bytes | str) -> list[dict]:
        """Decode one framed payload (object or batch) and return the responses."""
        try:
            msg = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return [{"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}]
        if isinstance(msg, list):
            if not msg:
                return [{"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}]
            return [r for r in (self.handle(m) for m in msg) if r is not None]
        r = self.handle(msg)
        return [r] if r is not None else []

    def serve(self, inp: Any, out: Any) -> int:
        """Serve binary streams until EOF (line framing; Content-Length is mirrored)."""
        while True:
            line = inp.readline()
            if not line:
                return 0
            framing = "line"
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                try:
                    n = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    n = -1
                while True:          # skip remaining headers
                    h = inp.readline()
                    if not h or h in (b"\r\n", b"\n"):
                        break
                if not 0 <= n <= LIMITS["max_sample_bytes"] * 2:
                    responses = [{"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}]
                else:
                    framing = "content-length"
                    responses = self.handle_raw(inp.read(n))
            else:
                responses = self.handle_raw(stripped)
            for r in responses:
                body = json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                if framing == "content-length":
                    out.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
                else:
                    out.write(body + b"\n")
                out.flush()


def _cmd_mcp(args: argparse.Namespace) -> int:
    ensure_data_dirs()
    server = McpServer(args.mode)
    print(f"{APP_NAME} MCP server ({args.mode}) on stdio", file=sys.stderr)
    return server.serve(sys.stdin.buffer, sys.stdout.buffer)


command("mcp", "run a minimal MCP stdio server exposing local engines",
        lambda p: p.add_argument("mode", choices=MCP_MODES))(_cmd_mcp)


# --- self-tests (area "mcp") -------------------------------------------------------

@contextlib.contextmanager
def _mcp_test_env() -> Iterator[None]:
    saved = os.environ.get("NPA_DATA_DIR")
    saved_services = dict(REG.services)
    tmp = tempfile.mkdtemp(prefix="npa_mcptest_")
    os.environ["NPA_DATA_DIR"] = tmp
    reset_config_cache()
    try:
        yield
    finally:
        REG.services.clear()
        REG.services.update(saved_services)
        if saved is None:
            os.environ.pop("NPA_DATA_DIR", None)
        else:
            os.environ["NPA_DATA_DIR"] = saved
        reset_config_cache()
        shutil.rmtree(tmp, ignore_errors=True)


def _mcp_run(mode: str, msgs: list[Any]) -> list[dict]:
    inp = io.BytesIO(b"".join((m if isinstance(m, bytes) else json.dumps(m).encode()) + b"\n" for m in msgs))
    out = io.BytesIO()
    assert McpServer(mode).serve(inp, out) == 0
    return [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]


@selftest("mcp: initialize, tools/list, tools/call over in-memory streams", "mcp")
def _st_mcp_roundtrip() -> None:
    with _mcp_test_env():
        REG.services.setdefault("extract_iocs_text", lambda text, source: [
            {"type": "url", "value": m, "source": source} for m in re.findall(r"https?://[^\s'\"]+", text)])
        sample = b"echo hello & rem https://login.example.test/verify"
        res = _mcp_run("binref", [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "put_blob", "arguments": {"data_b64": base64.b64encode(sample).decode()}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "list_units", "arguments": {"filter": "b64"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "emulate_js", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 6, "method": "nope"},
            b"{not json",
        ])
        by_id = {r.get("id"): r for r in res}
        assert len(res) == 7, res                      # the notification got no response
        assert by_id[1]["result"]["protocolVersion"] == "2025-06-18"
        assert "tools" in by_id[1]["result"]["capabilities"]
        names = [t["name"] for t in by_id[2]["result"]["tools"]]
        assert names == list(MCP_TOOLSETS["binref"]) and all("inputSchema" in t for t in by_id[2]["result"]["tools"])
        blob = by_id[3]["result"]["structuredContent"]["blob"]
        assert blob == sha256_hex(sample) and mcp_get_blob(blob) == sample
        assert by_id[4]["result"]["isError"] is False
        assert "b64" in by_id[4]["result"]["structuredContent"]["units"]
        assert by_id[5]["error"]["code"] == -32602        # tool not in this mode
        assert by_id[6]["error"]["code"] == -32601
        assert by_id[None]["error"]["code"] == -32700
        res = _mcp_run("binref", [{"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                   "params": {"name": "extract_iocs", "arguments": {"blob": blob}}}])
        iocs = res[0]["result"]["structuredContent"]["iocs"]
        assert iocs and iocs[0]["defanged"].startswith("hxxps://login[.]example[.]test")


@selftest("mcp: modes select tool subsets; library save_candidate; Content-Length framing", "mcp")
def _st_mcp_modes() -> None:
    with _mcp_test_env():
        all_tools = {"list_units", "run_pipeline", "carve", "extract_iocs", "emulate_js", "emulate_vbs",
                     "expand_bat", "simplify_ps1", "match_recipe", "get_recipe", "save_candidate", "run_regression"}
        covered = set().union(*MCP_TOOLSETS.values())
        assert all_tools <= covered and "put_blob" in MCP_TOOLSETS["library"]
        assert "emulate_js" not in MCP_TOOLSETS["library"] and "run_pipeline" not in MCP_TOOLSETS["emulator"]
        saved: list = []
        REG.services["recipe_validate"] = lambda r: [] if r.get("steps") else ["no steps"]
        REG.services["recipe_save_candidate"] = lambda r, sha, prov: saved.append((r, prov)) or "cand-9"
        srv = McpServer("library")
        ok = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "save_candidate", "arguments": {"recipe": {"name": "x", "steps": [{"op": "b64"}]}}}})
        assert ok and ok["result"]["structuredContent"] == {"saved": True, "id": "cand-9", "status": "candidate"}
        bad = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "save_candidate", "arguments": {"recipe": {"name": "x"}}}})
        assert bad and bad["result"]["structuredContent"]["saved"] is False and len(saved) == 1
        REG.services.pop("recipe_regression", None)
        miss = srv.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                           "params": {"name": "run_regression", "arguments": {}}})
        assert miss and miss["result"]["isError"] is True
        body = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode()
        inp = io.BytesIO(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        out = io.BytesIO()
        McpServer("emulator").serve(inp, out)
        head, _, rest = out.getvalue().partition(b"\r\n\r\n")
        assert head.startswith(b"Content-Length:") and json.loads(rest)["result"] == {}
        try:
            mcp_get_blob("../../etc/passwd")
            raise AssertionError("path traversal accepted")
        except _McpError:
            pass
