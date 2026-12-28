"""WEB API security and behaviour tests (stdlib HTTP client, benign data only)."""
from __future__ import annotations

import http.client
import io
import json
import threading
import time
import urllib.parse
import zipfile

import pytest


def test_host_header_rejected(client):
    for host in ("evil.test", f"evil.test:{client.app.port}", "127.0.0.1:1", f"0.0.0.0:{client.app.port}"):
        st, _, _ = client.request("GET", "/api/state", headers={"Host": host})
        assert st in (400, 421), host
    st, _, _ = client.request("GET", "/api/state", headers={"Host": f"localhost:{client.app.port}"})
    assert st == 200


def test_token_required(client):
    st, _, _ = client.request("GET", "/api/state", cookie=False)
    assert st == 401
    st, _, body = client.request("GET", "/", cookie=False)
    assert st == 403 and b"access token" in body.lower()
    st, _, _ = client.request("GET", "/app.js", cookie=False)
    assert st == 403
    st, _, _ = client.request("GET", "/?t=wrong-token", cookie=False)
    assert st == 403
    st, _, _ = client.request("GET", "/api/state", headers={"Cookie": "npa_token=wrong"}, cookie=False)
    assert st == 401
    st, h, _ = client.request("GET", f"/?t={client.app.token}", cookie=False)
    assert st == 302 and h["location"] == "/"
    ck = h["set-cookie"].lower()
    assert "httponly" in ck and "samesite=strict" in ck and client.app.token.lower() in ck


def test_csp_and_security_headers(client):
    for path in ("/", "/app.js", "/app.css", "/api/state"):
        st, h, _ = client.request("GET", path)
        assert st == 200, path
        csp = h["content-security-policy"]
        for part in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:",
                     "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'"):
            assert part in csp, (path, part)
        assert h["x-content-type-options"] == "nosniff"
        assert h["referrer-policy"] == "no-referrer"
    _, h, _ = client.request("GET", "/api/state")
    assert h["cache-control"].startswith("no-store")
    _, h, body = client.request("GET", "/")
    assert b"<script>" not in body and b"style=" not in body


def test_no_cors_ever(client):
    hdr = {"Origin": "http://evil.test"}
    for method, path in (("GET", "/api/state"), ("OPTIONS", "/api/state"), ("POST", "/api/settings")):
        st, h, _ = client.request(method, path, b"{}" if method == "POST" else None, headers=hdr, origin=False)
        assert not any(k.startswith("access-control-") for k in h), (method, h)
    st, _, _ = client.request("OPTIONS", "/api/analyze", headers=hdr, origin=False)
    assert st == 405


def test_cross_origin_post_rejected(client):
    body = b'{"theme": "dark"}'
    st, _, _ = client.request("POST", "/api/settings", body, headers={"Origin": "http://evil.test"}, origin=False)
    assert st == 403
    st, _, _ = client.request("POST", "/api/settings", body, headers={"Sec-Fetch-Site": "cross-site"}, origin=False)
    assert st == 403
    st, _, _ = client.request("POST", "/api/settings", body, origin=False)
    assert st == 403
    st, _, _ = client.request("DELETE", "/api/analyses/abc", headers={"Origin": "null"}, origin=False)
    assert st == 403
    st, _, _ = client.request("POST", "/api/settings", body, headers={"Sec-Fetch-Site": "same-origin"}, origin=False)
    assert st == 200
    st, _, _ = client.request("POST", "/api/settings", body)
    assert st == 200


def test_path_traversal_rejected(client):
    for path in ("/vendor/../NonPE_Analyser.py", "/vendor/..%2F..%2FSPEC.md", "/vendor/%2e%2e/manifest.json",
                 "/api/analyses/..%2F..%2Fconfig", "/api/analyses/../config", "/api/recipes/..",
                 "/api/analyses/x/layers/..%2F1", "/vendor/manifest.json", "/..%5c..%5cwin.ini",
                 "/api/analyses/abc/payloads/..%2F..%2Fx"):
        st, _, body = client.request("GET", path)
        assert st in (400, 404), (path, st, body[:200])
        assert b"[CONFIG]" not in body and b"NonPE Analyser - local" not in body


def test_upload_size_cap(client, npa, fake_pipeline, monkeypatch):
    monkeypatch.setitem(npa.LIMITS, "max_sample_bytes", 1000)
    st, _, body = client.request("POST", "/api/analyze?filename=big.txt", b"A" * 2000,
                                 headers={"Content-Type": "application/octet-stream"})
    assert st == 413, body
    st, _, _ = client.request("POST", "/api/analyze/paste", {"text": "B" * 2000})
    assert st == 413
    st, _, body = client.request("POST", "/api/analyze?filename=ok.txt", b"echo hello")
    assert st == 202, body


def test_ai_option_needs_connected_provider(client, fake_pipeline, services):
    services("ai_connected", lambda: [])
    opts = urllib.parse.quote(json.dumps({"ai": True, "provider": "chatgpt"}))
    st, _, body = client.request("POST", f"/api/analyze?filename=a.ps1&options={opts}", b"echo hello")
    assert st == 400 and b"connected provider" in body


def test_payload_download_is_infected_zip(client, fake_pipeline):
    st, res = client.json("POST", "/api/analyze?filename=sample.ps1", b"Write-Host 'hello'")
    assert st == 202, res
    job = client.wait_job(res["job_id"])
    assert job["status"] == "done", job
    st, rep = client.json("GET", f"/api/analyses/{job['analysis_id']}")
    assert st == 200
    pay = rep["payloads"][0]
    st, h, blob = client.request("GET", f"/api/analyses/{job['analysis_id']}/payloads/{pay['sha256']}")
    assert st == 200 and h["content-type"] == "application/zip" and "attachment" in h["content-disposition"]
    zf = zipfile.ZipFile(io.BytesIO(blob))
    with pytest.raises((RuntimeError, NotImplementedError)):
        zf.read(zf.namelist()[0])
    import pyzipper
    with pyzipper.AESZipFile(io.BytesIO(blob)) as az:
        az.setpassword(b"infected")
        data = az.read(az.namelist()[0])
    assert data.startswith(b"MZ")
    # unknown payload hash / not part of this analysis
    st, _, _ = client.request("GET", f"/api/analyses/{job['analysis_id']}/payloads/{'0' * 64}")
    assert st == 404
    # layer content is escaped text in JSON, layer download is an infected zip too
    st, lay = client.json("GET", f"/api/analyses/{job['analysis_id']}/layers/1")
    assert st == 200 and lay["is_text"] and "Write-Host" in lay["text"]
    st, h, blob = client.request("GET", f"/api/analyses/{job['analysis_id']}/layers/1/download")
    assert st == 200 and blob[:2] == b"PK"


def test_sse_events_and_keepalive(client, npa, services, fake_pipeline, monkeypatch):
    monkeypatch.setattr(npa, "_WEB_SSE_KEEPALIVE_S", 0.2)

    def slow(data, filename, options, on_event=None, parent_id=None):
        from conftest import build_fake_ctx
        return build_fake_ctx(npa, data, filename, options, on_event, parent_id, delay=1.0)

    services("run_analysis", slow)
    st, res = client.json("POST", "/api/analyze/paste", {"text": "echo hello", "filename": "x.bat"})
    assert st == 202
    conn = http.client.HTTPConnection("127.0.0.1", client.app.port, timeout=30)
    conn.request("GET", f"/api/jobs/{res['job_id']}/events",
                 headers={"Host": f"127.0.0.1:{client.app.port}", "Cookie": f"npa_token={client.app.token}"})
    r = conn.getresponse()
    assert r.status == 200 and r.getheader("Content-Type").startswith("text/event-stream")
    text = r.read().decode()
    conn.close()
    assert ": keep-alive" in text
    events = [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: {") and line != "data: {}"]
    types = [e["type"] for e in events]
    for t in ("job", "stage", "layer", "finding", "done"):
        assert t in types, types
    final = [e for e in events if e["type"] == "job"][-1]
    assert final["status"] == "done" and final["analysis_id"]
    assert "event: end" in text


def test_concurrent_jobs_do_not_freeze_server(client, npa, services, fake_pipeline):
    gate = threading.Event()

    def blocking(data, filename, options, on_event=None, parent_id=None):
        from conftest import build_fake_ctx
        gate.wait(10)
        return build_fake_ctx(npa, data, filename, options, on_event, parent_id)

    services("run_analysis", blocking)
    ids = [client.json("POST", "/api/analyze/paste", {"text": f"echo {i}"})[1]["job_id"] for i in range(3)]
    t0 = time.time()
    st, _ = client.json("GET", "/api/state")
    assert st == 200 and time.time() - t0 < 5
    gate.set()
    for j in ids:
        assert client.wait_job(j)["status"] == "done"


def test_service_absent_returns_503(client, services):
    services.drop("recipe_list")
    st, body = client.json("GET", "/api/recipes")
    assert st == 503 and body["error"] == "unavailable"
    services.drop("yara_list")
    st, body = client.json("GET", "/api/yara")
    assert st == 503 and body["error"] == "unavailable"


def test_settings_are_sanitised(client, npa, fresh_config):
    cfg = npa.load_config()
    cfg["ai"]["providers"] = {"chatgpt": {"refresh_token": "SECRET-REFRESH"}}
    npa.save_config(cfg)
    st, body = client.json("GET", "/api/settings")
    assert st == 200 and "SECRET-REFRESH" not in json.dumps(body)
    st, _ = client.json("POST", "/api/settings", {"theme": "neon"})
    assert st == 400
    st, body = client.json("POST", "/api/settings", {"retention_days": 30, "sandbox": {"cpus": 2}})
    assert st == 200 and body["retention_days"] == 30 and body["sandbox"]["cpus"] == 2


def test_export_and_rerun(client, fake_pipeline, npa):
    st, res = client.json("POST", "/api/analyze/paste", {"text": "Write-Host 'hello'"})
    job = client.wait_job(res["job_id"])
    aid = job["analysis_id"]
    if npa.service("export_report"):
        st, h, body = client.request("GET", f"/api/analyses/{aid}/export/html")
        assert st == 200 and "attachment" in h["content-disposition"]
        assert "sandbox" in h["content-security-policy"]
    st, _, _ = client.request("GET", f"/api/analyses/{aid}/export/exe")
    assert st == 404
    st, res = client.json("POST", f"/api/analyses/{aid}/rerun", {"ai": False})
    assert st == 202
    assert client.wait_job(res["job_id"])["status"] == "done"
    assert fake_pipeline[-1]["options"]["ai"] is False
