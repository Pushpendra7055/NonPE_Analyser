# =============================================================================
# ENGINES  (optional CyberChef tier via Node.js)
# =============================================================================
#
# CyberChef's npm package exposes ``chef.bake(input, recipeConfig)`` which
# returns a Dish.  We run it in a separate ``node`` process with a memory cap,
# a timeout, a sanitised environment, an empty temporary working folder and
# every network primitive (fetch, http/https/net/dns/tls) disabled inside the
# driver before CyberChef is loaded.  The sample bytes are passed base64-encoded
# on stdin and are treated purely as data: they are an *input* to CyberChef
# operations, never code for Node to run.  Operations that touch the network
# are refused before Node is started.

_CC_DENY_OPS = frozenset({"http request", "dns over https", "show on map"})
_CC_MAX_STEPS = 64
_CC_DRIVER = r"""
'use strict';
// NonPE Analyser CyberChef driver: data in, data out. No network.
const http = require('http'), https = require('https'), net = require('net'),
      tls = require('tls'), dns = require('dns');
const deny = () => { throw new Error('network disabled'); };
for (const m of [http, https]) { m.request = deny; m.get = deny; }
net.connect = deny; net.createConnection = deny; tls.connect = deny;
dns.lookup = deny; dns.resolve = deny;
if (dns.promises) { dns.promises.lookup = deny; dns.promises.resolve = deny; }
globalThis.fetch = undefined; globalThis.WebSocket = undefined;
globalThis.XMLHttpRequest = undefined;

const chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', async () => {
  const out = (o) => process.stdout.write(JSON.stringify(o));
  try {
    const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    let chef;
    try { chef = require(req.module); }
    catch (e) {
      const url = require('url').pathToFileURL(require('path').join(req.module, 'src', 'node', 'index.mjs'));
      const mod = await import(url.href);
      chef = mod.default || mod;
    }
    const buf = Buffer.from(req.data_b64, 'base64');
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    let input = ab;
    if (chef.Dish) { try { input = new chef.Dish(ab); } catch (e) { input = buf.toString('latin1'); } }
    let dish = await chef.bake(input, req.recipe);
    let res = null;
    try {
      if (chef.Dish && dish && typeof dish.get === 'function') {
        const v = await dish.get(chef.Dish.ARRAY_BUFFER);
        res = Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : v);
      }
    } catch (e) { res = null; }
    if (res === null) {
      const v = dish && dish.value !== undefined ? dish.value : dish;
      if (v instanceof ArrayBuffer) res = Buffer.from(new Uint8Array(v));
      else if (ArrayBuffer.isView(v)) res = Buffer.from(v.buffer, v.byteOffset, v.byteLength);
      else if (typeof v === 'string') res = Buffer.from(v, 'latin1');
      else res = Buffer.from(String(dish), 'utf8');
    }
    out({ok: true, data_b64: res.toString('base64')});
  } catch (e) {
    out({ok: false, error: String(e && e.message || e).slice(0, 500)});
  }
});
"""


def _cc_locate() -> tuple[str, str] | None:
    """(node executable, cyberchef module folder) when both are installed."""
    detect = service("detect_tools")
    if detect is None:
        return None
    try:
        tools = detect()
    except Exception:  # noqa: BLE001
        return None
    cc, node = tools.get("cyberchef", {}), tools.get("node", {})
    if not (cc.get("available") and node.get("available") and cc.get("path") and node.get("path")):
        return None
    return str(node["path"]), str(cc["path"])


def cyberchef_validate(recipe: list | str) -> list[dict]:
    """Normalise a CyberChef recipe to ``[{"op": str, "args": list}]``; ValueError if invalid."""
    if isinstance(recipe, str):
        try:
            recipe = json.loads(recipe)
        except ValueError:
            raise ValueError("CyberChef recipe must be JSON (recipe config)") from None
    if isinstance(recipe, dict):
        recipe = [recipe]
    if not isinstance(recipe, list) or not recipe or len(recipe) > _CC_MAX_STEPS:
        raise ValueError("CyberChef recipe must be a non-empty list of operations")
    out: list[dict] = []
    for step in recipe:
        if not isinstance(step, dict) or not isinstance(step.get("op"), str):
            raise ValueError("each CyberChef step needs an 'op' name")
        op = step["op"].strip()
        if op.lower() in _CC_DENY_OPS:
            raise ValueError(f"CyberChef operation not allowed (network): {op}")
        args = step.get("args", [])
        if not isinstance(args, list):
            raise ValueError("CyberChef step 'args' must be a list")
        clean = {"op": op, "args": args}
        if step.get("disabled"):
            clean["disabled"] = True
        out.append(clean)
    if len(json.dumps(out)) > 256 * 1024:
        raise ValueError("CyberChef recipe too large")
    return out


def _cc_env() -> dict[str, str]:
    keep = ("SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "LANG")
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update({"NODE_OPTIONS": "", "NO_PROXY": "*", "HTTP_PROXY": "http://127.0.0.1:9",
                "HTTPS_PROXY": "http://127.0.0.1:9", "NODE_NO_WARNINGS": "1",
                "NPA_ISOLATED_CHILD": "1"})
    return env


@provide("cyberchef_bake")
def cyberchef_bake(recipe: list | str, data: bytes, timeout_s: float = 30, memory_mb: int = 512,
                   _tool: tuple[str, str] | None = None) -> bytes:
    """Bake ``data`` with a CyberChef recipe config in an isolated Node process.

    The data is treated purely as data (CyberChef operation input), never as
    code.  Raises ServiceUnavailable when Node or the cyberchef npm package is
    missing, ValueError for invalid/denied recipes, TimeoutError on timeout and
    RuntimeError when CyberChef reports an error.
    """
    steps = cyberchef_validate(recipe)
    tool = _tool or _cc_locate()
    if tool is None:
        raise ServiceUnavailable("CyberChef (Node.js + cyberchef npm package) is not installed")
    node, module_dir = tool
    if len(data) > LIMITS["max_layer_bytes"]:
        raise LimitExceeded("input too large for CyberChef")
    work = tempfile.mkdtemp(prefix="npa_cyberchef_")
    try:
        driver = Path(work) / "driver.cjs"
        driver.write_text(_CC_DRIVER, encoding="utf-8")
        cwd = Path(work) / "cwd"
        cwd.mkdir()
        payload = json.dumps({"module": module_dir, "recipe": steps,
                              "data_b64": base64.b64encode(data).decode()}).encode()
        argv = [node, f"--max-old-space-size={int(memory_mb)}", str(driver)]
        kw: dict[str, Any] = {"input": payload, "capture_output": True, "timeout": timeout_s,
                              "cwd": str(cwd), "env": _cc_env()}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000
        try:
            proc = subprocess.run(argv, **kw)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"CyberChef timed out after {timeout_s}s") from None
        except OSError as exc:
            raise ServiceUnavailable(f"cannot start node: {exc}") from None
        try:
            res = json.loads((proc.stdout or b"").decode("utf-8", "replace") or "{}")
        except ValueError:
            res = {}
        if not res.get("ok"):
            err = res.get("error") or (proc.stderr or b"").decode("utf-8", "replace")[-300:]
            raise RuntimeError(f"CyberChef failed: {err}")
        out = base64.b64decode(res.get("data_b64", ""))
        if len(out) > LIMITS["max_layer_bytes"]:
            raise LimitExceeded("CyberChef output too large")
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


@engine("cyberchef", "cyberchef", ["*"], priority=50)
def _eng_cyberchef(ctx: AnalysisContext, layer: Layer) -> list[Child] | None:
    """Run a CyberChef recipe step attached to the layer (``layer.meta['cyberchef_recipe']``).

    Only active when a recipe/AI step asked for CyberChef and the optional
    tool is installed.
    """
    recipe = layer.meta.get("cyberchef_recipe") if isinstance(layer.meta, dict) else None
    if not recipe or _cc_locate() is None:
        return None
    t0 = time.time()
    try:
        out = cyberchef_bake(recipe, layer.data)
    except (ValueError, RuntimeError, TimeoutError, LimitExceeded, ServiceUnavailable) as exc:
        ctx.audit_event("cyberchef", "error", str(exc)[:300])
        return None
    ctx.audit_event("cyberchef", "bake", f"{len(layer.data)} -> {len(out)} bytes",
                    int((time.time() - t0) * 1000))
    if not out or out == layer.data:
        return None
    ops = ", ".join(s["op"] for s in cyberchef_validate(recipe))[:200]
    return [Child(data=out, technique=f"CyberChef recipe ({ops})", engine="cyberchef",
                  source=layer.label())]


@selftest("cyberchef: driver invocation is isolated (subprocess mocked)", "scripts")
def _st_cyberchef_mock() -> None:
    seen: dict[str, Any] = {}

    def fake_run(argv: list, **kw: Any) -> subprocess.CompletedProcess:
        seen.update(argv=argv, kw=kw, cwd_empty=not any(Path(kw["cwd"]).iterdir()))
        req = json.loads(kw["input"])
        assert req["recipe"] == [{"op": "From Base64", "args": ["A-Za-z0-9+/=", True]}]
        data = base64.b64decode(base64.b64decode(req["data_b64"]))
        return subprocess.CompletedProcess(argv, 0, json.dumps(
            {"ok": True, "data_b64": base64.b64encode(data).decode()}).encode(), b"")

    real = subprocess.run
    subprocess.run = fake_run  # type: ignore[assignment]
    try:
        out = cyberchef_bake([{"op": "From Base64", "args": ["A-Za-z0-9+/=", True]}],
                             base64.b64encode(b"echo hello"), _tool=("node", "/x/cyberchef"))
    finally:
        subprocess.run = real  # type: ignore[assignment]
    assert out == b"echo hello"
    argv, kw = seen["argv"], seen["kw"]
    assert argv[0] == "node" and argv[1].startswith("--max-old-space-size=")
    assert kw["timeout"] and seen["cwd_empty"] and not Path(kw["cwd"]).exists()
    assert kw["env"]["HTTPS_PROXY"].startswith("http://127.0.0.1") and kw["env"]["NODE_OPTIONS"] == ""
    for bad in ([{"op": "HTTP request", "args": []}], "not json", [], [{"args": []}]):
        try:
            cyberchef_bake(bad, b"x", _tool=("node", "/x"))
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")
    if _cc_locate() is None:
        try:
            cyberchef_bake([{"op": "To Hex", "args": []}], b"x")
        except ServiceUnavailable:
            pass
        else:
            raise AssertionError("expected ServiceUnavailable")
