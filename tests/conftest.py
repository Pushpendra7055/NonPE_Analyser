"""Shared pytest fixtures for NonPE Analyser.

* ``npa``: the single script built by ``tools/build.py`` from whatever parts exist
  into ``build/test/NonPE_Analyser.py`` and imported as module ``npa`` (falls back to
  core + WEB API + FRONTEND when the full build does not compile or import).
* ``server``: the web server running in a thread on a free port, yields
  ``(base_url, token)``.
* ``services``: override named services for one test (restored afterwards).
* ``fake_pipeline``: installs a fake ``run_analysis`` producing a rich, benign
  synthetic report (long hashes/URLs, every report section filled).

Only benign synthetic data is used; nothing is executed and nothing is fetched.
"""
from __future__ import annotations

import base64
import copy
import http.client
import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build" / "test" / "NonPE_Analyser.py"
OUT_DIR = ROOT / "tests" / "_out"
_DATA_DIR = Path(tempfile.mkdtemp(prefix="npa_pytest_data_"))


def _build(parts: str | None) -> bool:
    cmd = [sys.executable, str(ROOT / "tools" / "build.py"), "--out", str(BUILD)]
    if parts:
        cmd[2:2] = ["--parts", parts]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write("build failed: " + r.stdout + r.stderr + "\n")
    return r.returncode == 0


def _import() -> Any:
    sys.modules.pop("npa", None)
    spec = importlib.util.spec_from_file_location("npa", BUILD)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["npa"] = mod          # dataclasses resolve their module via sys.modules
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def npa() -> Any:
    """The built script imported as module ``npa`` (temp NPA_DATA_DIR)."""
    os.environ["NPA_DATA_DIR"] = str(_DATA_DIR)
    mod = None
    if _build(None):
        try:
            mod = _import()
        except Exception as exc:  # noqa: BLE001 - another part may be mid-edit
            sys.stderr.write(f"full build failed to import ({exc!r}); using core + web only\n")
    if mod is None:
        assert _build("90,95"), "even the minimal web build failed"
        mod = _import()
    mod.reset_config_cache()
    mod.ensure_data_dirs()
    return mod


@pytest.fixture(autouse=True)
def _npa_data_dir(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests using ``npa`` always see our own temp data folder (other test modules
    switch NPA_DATA_DIR for their partial builds)."""
    if {"npa", "server"} & set(request.fixturenames):
        monkeypatch.setenv("NPA_DATA_DIR", str(_DATA_DIR))


@pytest.fixture()
def services(npa: Any):
    """Override services for one test: ``services(name, fn)`` / ``services.drop(name)``."""
    saved = dict(npa.REG.services)
    saved_engines = list(npa.REG.engines)

    class _S:
        def __call__(self, name: str, fn: Callable) -> Callable:
            npa.REG.services[name] = fn
            return fn

        def drop(self, name: str) -> None:
            npa.REG.services.pop(name, None)

    yield _S()
    npa.REG.services.clear()
    npa.REG.services.update(saved)
    npa.REG.engines[:] = saved_engines


@pytest.fixture()
def fresh_config(npa: Any) -> dict:
    """Reset config.json to the defaults (a fresh install)."""
    cfg = copy.deepcopy(npa._DEFAULT_CONFIG)
    npa.save_config(cfg)
    return cfg


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def web_app(npa: Any):
    app = npa.web_start_server(port=_free_port(), warm_tools=False)
    yield app
    app.shutdown()


@pytest.fixture()
def server(web_app: Any) -> tuple[str, str]:
    """``(base_url, token)`` of the running test server."""
    return web_app.base_url, web_app.token


class Client:
    """Tiny same-origin HTTP client carrying the access cookie."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def request(self, method: str, path: str, body: bytes | dict | None = None,
                headers: dict[str, str] | None = None, cookie: bool = True,
                origin: bool = True) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=30)
        try:
            hdrs = {"Host": f"127.0.0.1:{self.app.port}"}
            if cookie:
                hdrs["Cookie"] = f"npa_token={self.app.token}"
            if origin and method != "GET":
                hdrs["Origin"] = self.app.base_url
            if isinstance(body, dict):
                body = json.dumps(body).encode()
                hdrs["Content-Type"] = "application/json"
            hdrs.update(headers or {})
            conn.request(method, path, body=body, headers=hdrs)
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            conn.close()

    def json(self, method: str, path: str, body: Any = None, **kw: Any) -> tuple[int, Any]:
        st, _, raw = self.request(method, path, body, **kw)
        try:
            return st, json.loads(raw or b"null")
        except ValueError:
            return st, raw

    def wait_job(self, job_id: str, timeout: float = 60) -> dict:
        end = time.time() + timeout
        while time.time() < end:
            st, job = self.json("GET", f"/api/jobs/{job_id}")
            assert st == 200, job
            if job["status"] in ("done", "error", "cancelled"):
                return job
            time.sleep(0.1)
        raise AssertionError(f"job {job_id} did not finish")


@pytest.fixture()
def client(web_app: Any) -> Client:
    return Client(web_app)


# --- fake pipeline: a rich benign synthetic report ---------------------------------

LONG_URL = ("https://login.example.test/verify/" + "a1b2c3d4e5f6" * 14
            + "?redirect=https%3A%2F%2Fexample.test%2F" + "x" * 120)
PS_ORIG = ("$a='V3JpdGUtSG9zdCAiaGVsbG8i';" + "$b" * 3 + "=[Text.Encoding]::UTF8.GetString("
           "[Convert]::FromBase64String($a));iex $b # " + "padding" * 60)
PS_FINAL = "Write-Host \"hello\"\n" + "# decoded from base64 " + "-" * 400 + "\n" + "\n".join(
    f"Write-Host \"line {i}\"" for i in range(40))


def _qr_png(value: str) -> tuple[str, int, int]:
    import qrcode
    img = qrcode.make(value)
    img = img.convert("RGB").resize((200, 200))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode(), 200, 200


def build_fake_ctx(npa: Any, data: bytes, filename: str, options: Any, on_event: Any = None,
                   parent_id: Any = None, delay: float = 0.0) -> Any:
    """A real AnalysisContext filled with synthetic, benign content."""
    ctx = npa.AnalysisContext(data, filename, options, on_event, parent_id=parent_id)
    ctx.emit("stage", name="triage", status="running", detail="", engine="", ms=0)
    if delay:
        time.sleep(delay)
    l0 = ctx.add_layer(data or PS_ORIG.encode())
    l0.kind, l0.lang, l0.status = "script", "powershell", "decoded"
    ctx.emit("stage", name="triage", status="done", detail="PowerShell", engine="triage", ms=3)
    ctx.emit("layer", id=0, parent=None, kind="script", lang="powershell", technique="", engine="", status="decoded")
    c1 = npa.Child(PS_FINAL.encode(), "Base64 decode", "binref:b64", kind="script", lang="powershell")
    l1 = ctx.add_layer(c1.data, l0, c1)
    l1.status = "final"
    ctx.emit("layer", id=1, parent=0, kind="script", lang="powershell", technique="Base64 decode", engine="binref:b64", status="final")
    c2 = npa.Child(bytes(range(256)) * 4, "XOR loop (unknown key)", "", kind="binary")
    l2 = ctx.add_layer(c2.data, l0, c2)
    l2.status = "unknown_obfuscation"
    ctx.emit("layer", id=2, parent=0, kind="binary", lang=None, technique="", engine="", status="unknown_obfuscation")
    c3 = npa.Child(b"MZ" + b"\0" * 200, "Carved PE", "carve-pe", kind="pe", is_payload=True)
    l3 = ctx.add_layer(c3.data, l1, c3)
    l3.status = "payload"
    ctx.add_payload(c3.data, "pe", "stage2_" + "very_long_payload_name_" * 4 + ".exe", 3)
    ctx.add_ioc("url", LONG_URL, "Layer 1 PowerShell")
    ctx.add_ioc("domain", "login.example.test", "Layer 1 PowerShell")
    ctx.add_ioc("email", "victim.person@example.test", "QR on page 1")
    ctx.add_ioc("path", "C:\\Users\\Public\\" + "VeryLongFolderName\\" * 8 + "x.ps1", "Layer 1 PowerShell")
    ctx.add_finding("ps_b64_iex", "PowerShell decodes base64 and runs it with IEX", "high", 40,
                    "Base64 payload executed via Invoke-Expression", ["T1059.001", "T1027", "T1140"],
                    "Layer 1 PowerShell", "obfuscation")
    ctx.add_finding("qr_phish", "QR code to a credential-phishing URL", "medium", 20, "", ["T1566.001"], "page 1")
    ctx.emit("finding", key="ps_b64_iex", title="PowerShell decodes base64 and runs it with IEX", severity="high")
    png, w, h = _qr_png("https://login.example.test/verify")
    ctx.document.update({
        "structure": [{"path": "word/document.xml", "type": "xml", "size": 1234, "note": ""},
                      {"path": "word/media/image1.png", "type": "png", "size": 999, "note": "QR"},
                      {"path": "word/_rels/" + "deep/" * 6 + "document.xml.rels", "type": "rels", "size": 10, "note": "external template " + LONG_URL}],
        "metadata": {"author": "Synthetic Author", "last_modified_by": "x" * 150, "template": LONG_URL},
        "encryption": {"encrypted": False, "method": "", "password_used": None},
        "lures": [{"type": "enable_content", "detail": "Enable Content to view this document", "source": "document.xml"},
                  {"type": "ocr", "detail": "Scan to verify your account (OCR)", "source": "page 1"}],
        "macros": [{"name": "Module1", "type": "vba", "source_code": "Sub AutoOpen()\n  MsgBox \"hello\"\nEnd Sub",
                    "deobfuscated": "Sub AutoOpen()\n  MsgBox \"hello\"\nEnd Sub", "triggers": ["AutoOpen"],
                    "suspicious": ["Shell"], "stomped": True, "pcode": "Line 1: FuncDefn AutoOpen", "layer_id": 0}],
        "links": [{"display": "https://bank.example.test", "target": LONG_URL, "type": "hyperlink",
                   "location": "word/document.xml", "mismatch": True}],
        "dde": [{"field": "DDEAUTO c:\\windows\\system32\\cmd.exe \"/k echo hello\"", "location": "document.xml"}],
        "embedded": [{"name": "oleObject1.bin", "type": "ole", "size": 4096, "sha256": "ab" * 32,
                      "source": "word/embeddings", "layer_id": 2}],
        "images": [{"id": "img1", "source": "word/media/image1.png", "width": w, "height": h, "png_b64": png}],
        "qr": [{"image_id": "img1", "bbox": [10, 10, 180, 180], "format": "QRCode", "value": "https://login.example.test/verify",
                "value_defanged": "hxxps://login[.]example[.]test/verify", "class": "url",
                "traits": ["credential-harvest path", "brand in subdomain"], "source": "word/media/image1.png"}],
        "pdf": {"keywords": {"/JS": 1, "/OpenAction": 1, "/URI": 3}, "anomalies": ["data after %%EOF"], "js": [], "actions": [], "attachments": []},
    })
    ctx.embedded_reports.append({"id": "child1", "sample": {"filename": "oleObject1.bin", "sha256": "ab" * 32, "kind": "ole"},
                                 "verdict": {"verdict": "Suspicious"}, "findings": [{"key": "k", "title": "Embedded OLE"}],
                                 "iocs": [], "embedded_reports": []})
    ctx.final_script = {"lang": "powershell", "text": PS_FINAL, "original": PS_ORIG, "layer_id": 1}
    ctx.recipes_used.append({"id": "builtin-ps-b64-" + "x" * 40, "name": "PS base64 + IEX", "technique": "Base64 + IEX",
                             "status": "active", "version": 1})
    ctx.recipe_created = {"id": "cand-123", "name": "Candidate XOR", "technique": "XOR loop", "status": "candidate", "version": 1}
    ctx.yara["rules"] = [
        {"id": "r1", "name": "NPA_Synthetic_Base64Iex_" + "Tier1_" * 6, "tier": 1, "scope": "file",
         "text": 'rule NPA_Synthetic { strings: $a = "FromBase64String" nocase condition: $a }',
         "status": "candidate", "quality": {"sample": True, "layers": True, "siblings": "2/3", "clean_hits": 0, "scan_ms": 3},
         "removed": [{"item": "$var_" + "q" * 80, "reason": "randomizable identifier"}], "weaknesses": ["thin rule"],
         "family": "SyntheticFamily", "version": 1},
        {"id": "r2", "name": "NPA_Synthetic_Behaviour_Tier2", "tier": 2, "scope": "decoded_layer",
         "text": 'rule NPA_B { strings: $a = "Write-Host" condition: $a }', "status": "active",
         "quality": {"sample": True}, "removed": [], "weaknesses": [], "family": None, "version": 2}]
    ctx.yara["matches"] = [{"rule": "NPA_Family_X", "tier": 2, "family": "SyntheticFamily", "version": 3, "layer": 1}]
    ctx.audit_event("binref", "run", "b64 | " + "zl " * 50, 12)
    ctx.verdict.update({"verdict": "Malicious", "score": 87, "confidence": 80, "family": "SyntheticFamily",
                        "attack": ["T1059.001", "T1027"]})
    ctx.justification = ("Synthetic PowerShell loader that decodes a base64 string and runs it with IEX, "
                         "contacting " + LONG_URL + ".")
    ctx.emit("stage", name="iocs", status="done", detail="4 IOCs", engine="", ms=1)
    ctx.emit("done", verdict="Malicious", score=87)
    ctx.status = "done"
    ctx.finished = time.time()
    l1.meta.update({"behaviour_consistent": True, "score_before": 0.82, "score_after": 0.05})
    l2.meta.update({"semantic_consistency": "differs"})
    ctx.document["lnk"] = {"displayed": "C:\\Windows\\System32\\notepad.exe",
                           "executed": "C:\\Windows\\System32\\cmd.exe",
                           "arguments": " " * 120 + "/c echo hello", "flags": ["whitespace_padding", "target_mismatch"]}
    ctx.document["pdf"]["obfuscated_keywords"] = {"/JavaScript": 1}
    orig_report = ctx.to_report

    def _report() -> dict:
        rep = orig_report()
        for i in rep["iocs"]:
            i.setdefault("verified", i["type"] != "email")
        return rep

    ctx.to_report = _report
    saver = npa.service("store_save")
    if saver is not None:
        try:
            saver(ctx)
        except Exception as exc:  # noqa: BLE001 - the session cache still serves the report
            sys.stderr.write(f"store_save failed for fake report: {exc!r}\n")
    return ctx


@pytest.fixture()
def fake_pipeline(npa: Any, services: Any):
    """Install the fake ``run_analysis`` (and a quiet ``detect_tools``)."""
    calls: list[dict] = []

    def run(data: bytes, filename: str, options: Any, on_event: Any = None, parent_id: Any = None) -> Any:
        calls.append({"filename": filename, "options": options.to_dict()})
        return build_fake_ctx(npa, data, filename, options, on_event, parent_id)

    services("run_analysis", run)
    services("detect_tools", lambda refresh=False: {
        "docker": {"name": "docker", "available": False, "version": None, "path": None, "note": "Docker not detected",
                   "install_url": "https://www.docker.com/products/docker-desktop/", "description": "Sandbox tier"}})
    return calls


@pytest.fixture(scope="session")
def out_dir() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    return OUT_DIR


# --- Playwright ----------------------------------------------------------------------

@pytest.fixture(scope="session")
def browser():
    """A headless Chromium (skips the UI tests when Playwright is unavailable)."""
    sync_api = pytest.importorskip("playwright.sync_api")
    pw = sync_api.sync_playwright().start()
    try:
        b = pw.chromium.launch(headless=True)
    except Exception as exc:  # noqa: BLE001 - browser binary not installed
        pw.stop()
        pytest.skip(f"Chromium for Playwright is not installed: {exc}")
    yield b
    b.close()
    pw.stop()


class UI:
    """Helper around one browser context logged in with the access token."""

    def __init__(self, browser: Any, app: Any, width: int = 1366, height: int = 768,
                 theme: str | None = None) -> None:
        self.app = app
        self.ctx = browser.new_context(viewport={"width": width, "height": height}, accept_downloads=True)
        if theme:
            self.ctx.add_init_script(f"try {{ localStorage.setItem('npa.theme', JSON.stringify('{theme}')); }} catch (e) {{}}")
        self.page = self.ctx.new_page()
        self.errors: list[str] = []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "favicon" not in m.text else None)

    def login(self) -> "UI":
        self.page.goto(f"{self.app.base_url}/?t={self.app.token}")
        self.page.wait_for_selector(".topbar")
        return self

    def go(self, hash_: str, wait: str | None = None) -> None:
        self.page.evaluate("h => { location.hash = h; }", hash_)
        self.settle(wait)

    def settle(self, wait: str | None = None) -> None:
        self.page.wait_for_function("() => document.querySelector('#main') && !document.querySelector('#main > .loading')")
        if wait:
            self.page.wait_for_selector(wait)
        self.page.wait_for_timeout(150)

    def overflow(self) -> tuple[int, int]:
        return self.page.evaluate("() => [document.documentElement.scrollWidth, window.innerWidth]")

    def close(self) -> None:
        self.ctx.close()


@pytest.fixture()
def ui_factory(browser: Any, web_app: Any):
    made: list[UI] = []

    def make(width: int = 1366, height: int = 768, theme: str | None = None) -> UI:
        u = UI(browser, web_app, width, height, theme)
        made.append(u)
        return u

    yield make
    for u in made:
        u.close()


@pytest.fixture()
def first_run_done(npa: Any, fresh_config: dict) -> None:
    cfg = npa.load_config()
    cfg["first_run_done"] = True
    npa.save_config(cfg)


def fake_ai_services(services: Any, calls: dict[str, int] | None = None) -> dict:
    """Mock provider services: ChatGPT + Gemini connected, Claude Code not, Ollama unavailable."""
    calls = calls if calls is not None else {}
    state = {"login": "waiting", "cancelled": 0}
    rows = [
        {"id": "chatgpt", "name": "ChatGPT", "connected": True, "account": "analyst.person@example.test",
         "method": "Sign in with ChatGPT (OAuth)", "needs_cli": False, "available": True, "note": "Plus or Pro plan needed"},
        {"id": "claude_code", "name": "Claude (Claude Code)", "connected": False, "account": None,
         "method": "cli login", "needs_cli": True, "available": True, "note": ""},
        {"id": "gemini", "name": "Gemini", "connected": True, "account": None, "method": "api key",
         "needs_cli": False, "available": True, "note": ""},
        {"id": "ollama", "name": "Ollama", "connected": False, "account": None, "method": "local",
         "needs_cli": True, "available": False, "note": "Ollama not installed"},
    ]

    def providers(reveal: bool = False) -> list[dict]:
        out = copy.deepcopy(rows)
        if not reveal:
            for r in out:
                if r["account"]:
                    r["account"] = "a***@e***.test"
        return out

    services("ai_providers", providers)
    services("ai_connected", lambda: [r["id"] for r in rows if r["connected"]])
    services("ai_login_start", lambda provider, **k: {"flow_id": "flow1", "state": "waiting",
                                                     "url": "https://auth.example.test/authorize?client=npa&state=" + "s" * 40})

    def status(flow_id: str) -> dict:
        st = state["login"]
        return {"flow_id": flow_id, "state": st, "account": "new.user@example.test" if st == "success" else None}

    def cancel(flow_id: str) -> dict:
        state["cancelled"] += 1
        state["login"] = "cancelled"
        return {"flow_id": flow_id, "state": "cancelled"}

    services("ai_login_status", status)
    services("ai_login_cancel", cancel)

    def counting(name: str) -> Callable:
        def fn(*a: Any, **k: Any) -> Any:
            calls[name] = calls.get(name, 0) + 1
            return {"text": "{}", "tokens_in": 0, "tokens_out": 0, "ok": True}
        return fn

    for name in ("ai_complete", "ai_polish_justification", "ai_refine_yara", "ai_rename_identifiers",
                 "feature_digest", "ai_test"):
        services(name, counting(name))
    return state
