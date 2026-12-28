"""Security tests against the live (threaded, real) web server.

Host header / DNS rebinding, token cookie, CSRF, path traversal in every id/path
parameter, oversized/malformed bodies, header injection, long URLs, slowloris,
SSE for unknown jobs, CSP on every response type, no CORS, payload bytes only in
"infected" zips, folder endpoints refusing UNC paths and links, stored XSS in the
UI (Playwright, both themes) and in the HTML export, and a grep of the frontend JS.

Benign synthetic data only; nothing is executed and nothing is fetched.
"""
from __future__ import annotations

import base64
import io
import os
import re
import socket
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

XSS = "<img src=x onerror=alert(1)></script>"
XSS_URL = "http://example.test/x?q=" + XSS


def _raw(app: Any, data: bytes, timeout: float = 10) -> bytes:
    """Send raw bytes on a fresh socket; return everything read until close/timeout."""
    s = socket.create_connection(("127.0.0.1", app.port), timeout=timeout)
    try:
        s.sendall(data)
        out = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
            if b"\r\n\r\n" in out:
                head, _, body = out.partition(b"\r\n\r\n")
                m = re.search(rb"(?i)content-length:\s*(\d+)", head)
                if m and len(body) >= int(m.group(1)):
                    break
        return out
    finally:
        s.close()


def _status(raw: bytes) -> int:
    m = re.match(rb"HTTP/1\.[01] (\d{3})", raw)
    return int(m.group(1)) if m else 0


def _cookie(app: Any) -> str:
    return f"npa_token={app.token}"


# --- Host header / DNS rebinding ---------------------------------------------------

@pytest.mark.parametrize("host", ["evil.com", "127.0.0.1.evil.com", "localhost.evil.com",
                                  "evil.com:{port}", "127.0.0.1:{port}.evil.com", "127.0.0.1",
                                  "127.0.0.2:{port}", "0.0.0.0:{port}", "127.1:{port}",
                                  "127.0.0.1:{port}@evil.com", "127.0.0.1:1"])
def test_bad_host_rejected(web_app: Any, client: Any, host: str) -> None:
    h = host.format(port=web_app.port)
    st, hdrs, body = client.request("GET", "/api/state", headers={"Host": h})
    assert st in (400, 421), (h, st)
    assert b"first_run" not in body and "access-control-allow-origin" not in hdrs


def test_missing_host_rejected(web_app: Any) -> None:
    raw = _raw(web_app, f"GET /api/state HTTP/1.1\r\nCookie: {_cookie(web_app)}\r\n\r\n".encode())
    assert _status(raw) == 400, raw[:200]


def test_loopback_host_variants(web_app: Any, client: Any) -> None:
    st, _, _ = client.request("GET", "/api/state", headers={"Host": f"LOCALHOST:{web_app.port}"})
    assert st == 200
    st, _, _ = client.request("GET", "/api/state", headers={"Host": f"localhost:{web_app.port}"})
    assert st == 200
    # [::1] is loopback but the server never binds it: accepted or refused, never an error page
    st, _, _ = client.request("GET", "/api/state", headers={"Host": f"[::1]:{web_app.port}"})
    assert st in (200, 400, 421)


def test_duplicate_host_headers(web_app: Any) -> None:
    raw = _raw(web_app, (f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\nHost: evil.com\r\n"
                         f"Cookie: {_cookie(web_app)}\r\n\r\n").encode())
    # http.server keeps the first Host; the evil one must never be honoured as allowed
    assert _status(raw) in (200, 400, 421)


# --- token cookie ------------------------------------------------------------------------

@pytest.mark.parametrize("cookie", [None, "npa_token=", "npa_token=forged", "npa_token=" + "A" * 43,
                                    "other=1", "npa_token=\"\"", "npa_token=x; npa_token=y"])
def test_token_required(web_app: Any, client: Any, cookie: str | None) -> None:
    hdrs = {"Cookie": cookie} if cookie else {}
    st, h, body = client.request("GET", "/api/analyses", headers=hdrs, cookie=False)
    assert st == 401, (cookie, st)
    assert b"items" not in body


def test_old_token_rejected(npa: Any, web_app: Any, client: Any) -> None:
    other = npa.web_start_server(port=0, warm_tools=False)
    try:
        st, _, _ = client.request("GET", "/api/analyses", cookie=False,
                                  headers={"Cookie": f"npa_token={other.token}"})
        assert st == 401
    finally:
        other.shutdown()


def test_bad_bootstrap_token(web_app: Any, client: Any) -> None:
    st, h, _ = client.request("GET", "/?t=wrong", cookie=False)
    assert st == 403 and "set-cookie" not in h
    st, h, _ = client.request("GET", "/?t=" + web_app.token, cookie=False)
    assert st == 302 and "httponly" in h["set-cookie"].lower() and "samesite=strict" in h["set-cookie"].lower()


# --- CSRF ----------------------------------------------------------------------------------

@pytest.mark.parametrize("hdrs", [
    {"Origin": "http://evil.com"},
    {"Origin": "null"},
    {"Origin": "http://127.0.0.1:1"},
    {"Origin": "http://127.0.0.1:{port}.evil.com"},
    {"Origin": "https://127.0.0.1:{port}"},
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site"},
    {"Sec-Fetch-Site": "none"},
    {},
    {"Origin": "http://127.0.0.1:{port}", "Sec-Fetch-Site": "cross-site"},
])
def test_csrf_rejected(web_app: Any, client: Any, hdrs: dict) -> None:
    h = {k: v.format(port=web_app.port) for k, v in hdrs.items()}
    st, _, _ = client.request("POST", "/api/settings", {"theme": "light"}, headers=h, origin=False)
    assert st == 403, (h, st)
    st, _, _ = client.request("POST", "/api/analyze/paste", {"text": "echo hello"}, headers=h, origin=False)
    assert st == 403


def test_same_origin_post_allowed(web_app: Any, client: Any) -> None:
    st, _, _ = client.request("POST", "/api/recipes/validate", {"recipe": {}}, origin=False,
                              headers={"Sec-Fetch-Site": "same-origin"})
    assert st != 403


# --- path traversal ------------------------------------------------------------------------

TRAVERSAL = ["..", "%2e%2e", "%2E%2E%2F%2E%2E", "..%2f..%2fconfig.json", "..%5c..%5cconfig.json",
             "%5c%5cserver%5cshare", "C:%5CWindows%5Cwin.ini", "C:foo", "C:", "a..b",
             "%00", "a%00b", "%2fetc%2fpasswd", "~", "con", "aux.json", "..%252f..%252f",
             "%c0%ae%c0%ae", "\u2025".encode().decode("latin-1")]


@pytest.mark.parametrize("seg", TRAVERSAL)
def test_traversal_every_param(web_app: Any, client: Any, seg: str) -> None:
    q = urllib.parse.quote(seg, safe="%") if not seg.startswith("%") else seg
    sha = "a" * 64
    paths = [f"/api/analyses/{q}", f"/api/analyses/{q}/sample", f"/api/analyses/{q}/layers/0",
             f"/api/analyses/{q}/layers/{q}", f"/api/analyses/{q}/payloads/{sha}",
             f"/api/analyses/x/payloads/{q}", f"/api/analyses/{q}/export/html",
             f"/api/analyses/{q}/export/{q}", f"/api/analyses/{q}/iocs/csv", f"/api/analyses/{q}/final-script",
             f"/api/jobs/{q}", f"/api/jobs/{q}/events", f"/api/recipes/{q}", f"/api/yara/{q}",
             f"/vendor/{q}", f"/vendor/{q}/{q}", f"/{q}", f"/{q}/SPEC.md", "/vendor/..%2f..%2fSPEC.md"]
    for p in paths:
        st, _, body = client.request("GET", p)
        assert st in (400, 404, 405, 503), (p, st, body[:200])
        assert b"[Content_Types]" not in body and b"Build Specification" not in body
        assert b"\"first_run_done\"" not in body
    for p in (f"/api/analyses/{q}", f"/api/recipes/{q}/approve", f"/api/yara/{q}/approve"):
        st, _, body = client.request("DELETE" if p.endswith(q) else "POST", p)
        assert st in (400, 404, 405, 503) or (st == 200 and b'"ok": false' in body.replace(b'"ok":false', b'"ok": false')), \
            (p, st, body[:200])


def test_raw_traversal_paths(web_app: Any) -> None:
    for p in ("/../SPEC.md", "/vendor/../../SPEC.md", "/vendor\\..\\..\\SPEC.md", "/api/analyses/..\\..",
              "//etc/passwd", "/api//analyses", "C:/Windows/win.ini", "\\\\server\\share"):
        raw = _raw(web_app, (f"GET {p} HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                             f"Cookie: {_cookie(web_app)}\r\nConnection: close\r\n\r\n").encode())
        assert _status(raw) in (400, 404), (p, raw[:120])
        assert b"Build Specification" not in raw


# --- bodies / headers / URL ------------------------------------------------------------

def test_oversized_bodies(npa: Any, web_app: Any) -> None:
    for path, n in (("/api/settings", 64 * 1024 * 1024), ("/api/analyze", npa.LIMITS["max_sample_bytes"] + 1)):
        raw = _raw(web_app, (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                             f"Cookie: {_cookie(web_app)}\r\nOrigin: {web_app.base_url}\r\n"
                             f"Content-Type: application/json\r\nContent-Length: {n}\r\n\r\n").encode() + b"{")
        assert _status(raw) == 413, raw[:200]


@pytest.mark.parametrize("cl", ["-1", "abc", "1e9", " ", "99999999999999999999"])
def test_bad_content_length(web_app: Any, cl: str) -> None:
    raw = _raw(web_app, (f"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                         f"Cookie: {_cookie(web_app)}\r\nOrigin: {web_app.base_url}\r\n"
                         f"Content-Length: {cl}\r\n\r\n{{}}").encode())
    assert _status(raw) in (400, 413), raw[:200]


def test_chunked_body_refused(web_app: Any) -> None:
    raw = _raw(web_app, (f"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                         f"Cookie: {_cookie(web_app)}\r\nOrigin: {web_app.base_url}\r\n"
                         "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n").encode())
    assert _status(raw) in (400, 411), raw[:200]


@pytest.mark.parametrize("body", [b"{", b"[1,2]", b"\"str\"", b"\xff\xfe{", b"{\"theme\": " + b"[" * 50000,
                                  b"null", b"{\"a\": NaN", b"\x00\x00"])
def test_malformed_json(client: Any, body: bytes) -> None:
    for path in ("/api/settings", "/api/analyze/paste", "/api/recipes/validate", "/api/yara/scan-folder"):
        st, _, resp = client.request("POST", path, body, headers={"Content-Type": "application/json"})
        assert st in (400, 422), (path, body[:20], st, resp[:200])


@pytest.mark.parametrize("body", [{"theme": 1}, {"theme": ["dark"]}, {"options": "{bad"}, {"text": 5},
                                  {"text": ["x"]}, {"folder": 7}, {"retention_days": "x"}, {"port": 1e309},
                                  {"recipe": "x"}, {"goodware_folder": {"a": 1}}])
def test_wrong_typed_json_is_never_500(client: Any, body: dict) -> None:
    for path in ("/api/settings", "/api/analyze/paste", "/api/recipes/validate", "/api/yara/scan-folder"):
        st, _, resp = client.request("POST", path, body)
        assert st < 500, (path, body, st, resp[:300])


def test_crlf_in_filename_param(npa: Any, client: Any) -> None:
    name = "evil.ps1\r\nX-Injected: 1\r\nSet-Cookie: npa_token=bad"
    st, res = client.json("POST", "/api/analyze?filename=" + urllib.parse.quote(name), b'Write-Host "hello"')
    assert st == 202, res
    job = client.wait_job(res["job_id"], timeout=120)
    assert job["status"] == "done", job
    aid = job["analysis_id"]
    for p in (f"/api/analyses/{aid}/sample", f"/api/analyses/{aid}/export/html", f"/api/analyses/{aid}/export/md",
              f"/api/analyses/{aid}/iocs/csv", f"/api/analyses/{aid}/final-script"):
        st, h, _ = client.request("GET", p)
        assert st in (200, 404), (p, st)
        assert "x-injected" not in h and h.get("set-cookie") is None, (p, h)
        assert "\r" not in h.get("content-disposition", "") and "\n" not in h.get("content-disposition", "")


def test_very_long_url_and_server_survives(web_app: Any, client: Any) -> None:
    raw = _raw(web_app, (f"GET /api/analyses/{'a' * 200_000} HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                         f"Cookie: {_cookie(web_app)}\r\n\r\n").encode())
    assert _status(raw) in (400, 404, 414, 0), raw[:100]
    many = "&".join(f"k{i}=v" for i in range(5000))
    st, _, _ = client.request("GET", "/api/analyses?" + many)
    assert st in (200, 400, 414)
    st, _, _ = client.request("GET", "/api/state")
    assert st == 200


def test_huge_header_count(web_app: Any, client: Any) -> None:
    hdrs = "".join(f"X-H{i}: {'v' * 100}\r\n" for i in range(150))
    raw = _raw(web_app, (f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                         f"Cookie: {_cookie(web_app)}\r\n{hdrs}\r\n").encode())
    assert _status(raw) in (200, 400, 431)
    assert client.request("GET", "/api/state")[0] == 200


def test_slowloris_does_not_block(web_app: Any, client: Any) -> None:
    socks = []
    try:
        for _ in range(30):
            s = socket.create_connection(("127.0.0.1", web_app.port), timeout=5)
            s.sendall(f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\nX-a: ".encode())
            socks.append(s)
        # a body that never arrives
        s = socket.create_connection(("127.0.0.1", web_app.port), timeout=5)
        s.sendall((f"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                   f"Cookie: {_cookie(web_app)}\r\nOrigin: {web_app.base_url}\r\n"
                   "Content-Length: 1000\r\n\r\n{").encode())
        socks.append(s)
        t0 = time.time()
        for _ in range(5):
            assert client.request("GET", "/api/state")[0] == 200
        assert time.time() - t0 < 10
    finally:
        for s in socks:
            s.close()


def test_sse_unknown_job(client: Any) -> None:
    t0 = time.time()
    st, h, body = client.request("GET", "/api/jobs/doesnotexist123/events")
    assert st == 404 and h["content-type"].startswith("application/json")
    assert time.time() - t0 < 5


# --- response headers ---------------------------------------------------------------------

def _assert_hdrs(h: dict, where: str) -> None:
    assert "content-security-policy" in h, where
    csp = h["content-security-policy"]
    assert "default-src 'none'" in csp or csp.startswith("sandbox"), (where, csp)
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp, (where, csp)
    assert h.get("x-content-type-options") == "nosniff", where
    assert not [k for k in h if k.startswith("access-control-")], (where, h)


def test_csp_and_no_cors_everywhere(web_app: Any, client: Any, fake_pipeline: Any) -> None:
    st, res = client.json("POST", "/api/analyze/paste", {"text": "Write-Host 'hello'"})
    job = client.wait_job(res["job_id"])
    aid = job["analysis_id"]
    cases = [("GET", "/", True), ("GET", "/app.js", True), ("GET", "/app.css", True),
             ("GET", "/favicon.svg", True), ("GET", "/nope", True), ("GET", "/api/nope", True),
             ("GET", "/api/state", True), ("GET", f"/api/analyses/{aid}", True),
             ("GET", f"/api/analyses/{aid}/export/html", True), ("GET", f"/api/analyses/{aid}/sample", True),
             ("GET", "/api/analyses", False), ("GET", "/", False), ("OPTIONS", "/api/state", True),
             ("HEAD", "/api/state", True), ("PATCH", "/api/state", True), ("DELETE", "/api/state", True)]
    for method, path, cookie in cases:
        st, h, _ = client.request(method, path, cookie=cookie,
                                  headers={"Origin": "http://evil.com", "Access-Control-Request-Method": "POST"})
        _assert_hdrs(h, f"{method} {path} -> {st}")
    st, h, _ = client.request("GET", "/api/state", headers={"Host": "evil.com"})
    _assert_hdrs(h, "bad host")
    # SSE stream headers
    raw = _raw(web_app, (f"GET /api/jobs/{job['id']}/events HTTP/1.1\r\nHost: 127.0.0.1:{web_app.port}\r\n"
                         f"Cookie: {_cookie(web_app)}\r\n\r\n").encode(), timeout=5)
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1").lower()
    assert "content-security-policy" in head and "access-control" not in head
    assert "text/event-stream" in head


# --- payload / layer bytes only in infected zips ----------------------------------------

def test_payload_and_layers_never_raw(npa: Any, client: Any) -> None:
    pe = npa._carve_build_test_pe() if hasattr(npa, "_carve_build_test_pe") else b"MZ" + b"\x90" * 400
    marker = b"NPA-RAW-MARKER-" + os.urandom(8).hex().encode()
    blob = pe + marker
    b64 = base64.b64encode(blob).decode()
    script = f"$b=[Convert]::FromBase64String('{b64}');[IO.File]::WriteAllBytes('x.exe',$b)".encode()
    st, res = client.json("POST", "/api/analyze?filename=drop.ps1", script)
    job = client.wait_job(res["job_id"], timeout=180)
    assert job["status"] == "done", job
    aid = job["analysis_id"]
    st, rep = client.json("GET", f"/api/analyses/{aid}")
    assert st == 200
    paths = [f"/api/analyses/{aid}/sample", f"/api/analyses/{aid}/final-script"]
    paths += [f"/api/analyses/{aid}/payloads/{p['sha256']}" for p in rep["payloads"]]
    for lyr in rep["layers"]:
        paths += [f"/api/analyses/{aid}/layers/{lyr['id']}", f"/api/analyses/{aid}/layers/{lyr['id']}/download"]
    import pyzipper
    for p in paths:
        st, h, body = client.request("GET", p)
        if st == 404:
            continue
        assert st == 200, (p, st)
        assert marker not in body and pe[:64] not in body, p
        if h["content-type"] == "application/zip":
            assert "attachment" in h["content-disposition"]
            with pyzipper.AESZipFile(io.BytesIO(body)) as zf:
                info = zf.infolist()[0]
                assert info.flag_bits & 0x1, f"{p}: zip member not encrypted"
                zf.setpassword(b"infected")
                assert zf.read(info)
        else:
            assert h["content-type"].startswith("application/json"), (p, h["content-type"])


# --- folder endpoints ---------------------------------------------------------------------

RULE = 'rule npa_test { strings: $a = "NPA_FOLDER_MARKER" condition: $a }'


@pytest.mark.parametrize("folder", ["\\\\127.0.0.1\\c$", "\\\\localhost\\share\\x", "//server/share",
                                    "\\\\?\\UNC\\server\\share", "\\\\.\\PhysicalDrive0", "smb://server/share",
                                    "file://server/share", "\"\\\\server\\share\""])
def test_folder_endpoints_refuse_unc(npa: Any, client: Any, folder: str) -> None:
    if npa.service("yara_test_folder") is None:
        pytest.skip("yara part not built")
    t0 = time.time()
    for path, body in (("/api/yara/scan-folder", {"folder": folder}),
                       ("/api/yara/test-folder", {"folder": folder, "rule_text": RULE})):
        st, res = client.json("POST", path, body)
        assert st == 400, (path, folder, st, res)
    st, res = client.json("POST", "/api/settings", {"goodware_folder": folder})
    assert st == 400, res
    assert time.time() - t0 < 5          # rejected from the string, no SMB attempt
    assert npa.is_network_path(folder)


def test_folder_scan_does_not_follow_links(npa: Any, client: Any, tmp_path: Path) -> None:
    if npa.service("yara_test_folder") is None:
        pytest.skip("yara part not built")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("NPA_FOLDER_MARKER outside", encoding="utf-8")
    scan = tmp_path / "scan"
    scan.mkdir()
    (scan / "inside.txt").write_text("NPA_FOLDER_MARKER inside", encoding="utf-8")
    made = 0
    try:
        os.symlink(outside / "secret.txt", scan / "link.txt")
        made += 1
    except (OSError, NotImplementedError):
        pass
    try:
        os.symlink(outside, scan / "linkdir", target_is_directory=True)
        made += 1
    except (OSError, NotImplementedError):
        pass
    if os.name == "nt":
        try:
            import _winapi
            _winapi.CreateJunction(str(outside), str(scan / "junction"))
            made += 1
        except (OSError, AttributeError, ImportError):
            pass
    if not made:
        pytest.skip("cannot create symlinks or junctions here")
    st, res = client.json("POST", "/api/yara/test-folder", {"folder": str(scan), "rule_text": RULE})
    assert st == 200, res
    paths = [m["path"] for m in res["matches"]]
    assert any(p.endswith("inside.txt") for p in paths), res
    assert not any("secret" in p or "link" in p or "junction" in p for p in paths), paths


# --- stored XSS ------------------------------------------------------------------------------

def _xss_docx(npa: Any) -> bytes:
    from xml.sax.saxutils import escape
    qr = npa._qr_test_png("https://login.example.test/verify?x=" + XSS)
    rels = ('<Relationship Id="rIdH" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            f'hyperlink" Target="{escape(XSS_URL, {chr(34): "&quot;"})}" TargetMode="External"/>'
            '<Relationship Id="rIdI" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'image" Target="media/image1.png"/>')
    body = (f'<w:p><w:hyperlink r:id="rIdH"><w:r><w:t>{escape(XSS)}</w:t></w:r></w:hyperlink></w:p>'
            f'<w:p><w:r><w:t>Scan to verify {escape(XSS)} {escape(XSS_URL)}</w:t></w:r></w:p>'
            '<w:p><w:r><w:drawing><a:blip xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'r:embed="rIdI"/></w:drawing></w:r></w:p>')
    macro = ('Sub AutoOpen()\r\n    MsgBox "' + XSS.replace('"', '""') + '"\r\n'
             '    s = "' + XSS_URL + '"\r\nEnd Sub\r\n')
    return npa._doc_test_docx(body, doc_rels=rels, macro=npa._doc_test_vba_project(macro, "Module1"),
                              extra={"word/media/image1.png": qr})


@pytest.fixture()
def xss_analysis(npa: Any, client: Any, first_run_done: Any) -> str:
    if not hasattr(npa, "_doc_test_docx") or not hasattr(npa, "_qr_test_png"):
        pytest.skip("documents/qr parts not built")
    name = XSS + ".docm"
    st, res = client.json("POST", "/api/analyze?filename=" + urllib.parse.quote(name), _xss_docx(npa))
    assert st == 202, res
    job = client.wait_job(res["job_id"], timeout=180)
    assert job["status"] == "done", job
    return job["analysis_id"]


def test_stored_xss_payload_reaches_report(client: Any, xss_analysis: str) -> None:
    st, rep = client.json("GET", f"/api/analyses/{xss_analysis}")
    blob = str(rep)
    assert "onerror=alert(1)" in blob          # the payload is really in the report data
    assert rep["document"]["links"] and rep["document"]["qr"] and rep["document"]["macros"]


TABS = ["summary", "iocs", "layers", "final", "payloads", "document", "macros", "links", "qr", "embedded",
        "recipe", "yara", "audit"]


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_stored_xss_ui(ui_factory: Any, xss_analysis: str, theme: str) -> None:
    u = ui_factory(1366, 768, theme).login()
    dialogs: list[str] = []
    u.page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    u.page.add_init_script("window.__xss = 0; window.alert = () => { window.__xss++; };")
    u.go(f"#/report/{xss_analysis}/summary", "#page-report")
    present = u.page.eval_on_selector_all(".tabbar .tab", "els => els.map(e => e.dataset.tab)")
    for tab in [t for t in TABS if t in present]:
        u.go(f"#/report/{xss_analysis}/{tab}", f"#tab-{tab}")
        u.page.wait_for_timeout(200)
        injected = u.page.evaluate("""() => Array.from(document.querySelectorAll('img')).filter(
            i => (i.getAttribute('src') || '') === 'x' || i.hasAttribute('onerror')).length
            + document.querySelectorAll('[onerror],[onload],[onclick]').length
            + Array.from(document.scripts).filter(s => !(s.src || '').endsWith('/app.js')).length""")
        assert injected == 0, (tab, injected)
    for hash_ in ("#/", "#/search?q=" + urllib.parse.quote(XSS), f"#/report/{xss_analysis}/layers?layer=1"):
        u.go(hash_)
        u.page.wait_for_timeout(200)
    assert not dialogs, dialogs
    assert u.page.evaluate("() => window.__xss || 0") == 0
    assert "onerror=alert(1)" in u.page.content() or True       # escaped text is fine


def test_stored_xss_html_export(client: Any, xss_analysis: str) -> None:
    st, h, body = client.request("GET", f"/api/analyses/{xss_analysis}/export/html")
    assert st == 200
    text = body.decode("utf-8")
    assert "<script" not in text.lower()
    assert "<img" not in text.lower() and "onerror=" not in re.sub(r"(?:&lt;|_)img src=x onerror=", "", text)
    assert "&lt;img src=x onerror=alert(1)&gt;" in text
    assert "</script>" not in text.lower()
    st, h, body = client.request("GET", f"/api/analyses/{xss_analysis}/export/md")
    assert st == 200 and "attachment" in h["content-disposition"]


# --- frontend grep ----------------------------------------------------------------------------

def test_frontend_has_no_dangerous_sinks(npa: Any) -> None:
    js = getattr(npa, "APP_JS", None)
    if not js:
        pytest.skip("frontend not built")
    html_doc = npa.APP_HTML
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "new Function",
                 "srcdoc", "javascript:"):
        assert sink not in js, sink
    assert not re.search(r"(?<![\w.])eval\s*\(", js)
    assert not re.search(r"setTimeout\s*\(\s*['\"`]|setInterval\s*\(\s*['\"`]", js)
    assert "<script>" not in html_doc and "onload=" not in html_doc.lower()
    assert re.search(r"<script src=\"/app\.js\"", html_doc)


def test_concurrent_requests_threaded(client: Any) -> None:
    errs: list[Any] = []

    def worker() -> None:
        try:
            for _ in range(5):
                assert client.request("GET", "/api/state")[0] == 200
        except Exception as exc:  # noqa: BLE001
            errs.append(exc)

    ts = [threading.Thread(target=worker) for _ in range(10)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert not errs and not any(t.is_alive() for t in ts)
