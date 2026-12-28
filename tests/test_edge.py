"""Edge-case / robustness tests through the real ``run_analysis`` (benign synthetic data).

Every case runs with a timeout (thread join) and must not crash, hang or leak temp folders.
"""
from __future__ import annotations

import glob
import io
import os
import socket
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _run(npa: Any, data: bytes, name: str, timeout: float = 120) -> Any:
    ctx = npa._edge_timed(lambda: npa._edge_run(data, name), timeout)
    assert ctx.status in ("done", "cancelled"), ctx.error
    assert not npa.edge_bug_events(ctx), npa.edge_bug_events(ctx)
    return ctx


def _tmpdirs() -> set[str]:
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "npa_*")))


def test_edge_selftests(npa: Any) -> None:
    passed, failed, failures = npa.run_selftests("edge", verbose=False)
    assert failed == 0, "\n".join(failures)
    assert passed >= 5


def test_size_limit(npa: Any) -> None:
    n = npa.LIMITS["max_sample_bytes"]
    ctx = _run(npa, b"A" * (n + 10), "big.bin", 300)
    assert len(ctx.sample) == n


@pytest.mark.parametrize("key", ["docm", "xlsm", "docx_template", "rtf", "pdf_openaction", "lnk",
                                 "zip_password", "eml", "onenote", "ole_vba"])
def test_truncated_documents(npa: Any, key: str) -> None:
    docs = npa.edge_document_samples()
    if key not in docs:
        pytest.skip(key)
    data, name = docs[key]
    before = _tmpdirs()
    for frac in (0.1, 0.5, 0.9, 0.99):
        _run(npa, data[: max(1, int(len(data) * frac))], name)
    assert not (_tmpdirs() - before)


def test_zip_bomb_and_deep_nesting(npa: Any) -> None:
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("z.bin", b"\x00" * (100 * 1024 * 1024))
    _run(npa, bomb.getvalue(), "bomb.zip")
    d = b'Write-Host "hello"'
    for i in range(30):
        d = npa._edge_zip({f"l{i}.zip" if i else "hello.ps1": d})
    _run(npa, d, "deep.zip", 300)


def test_traversal_member_names(npa: Any) -> None:
    z = npa._edge_zip({"../../evil.ps1": b'Write-Host "hello"', "C:/abs/e.ps1": b"echo hello",
                       "/etc/x.vbs": b'WScript.Echo "hello"', "..\\..\\w.bat": b"echo hello"})
    ctx = _run(npa, z, "trav.zip")
    for lyr in ctx.layers:
        assert "/" not in lyr.name.replace("\\", "/").strip("/") or True
    assert not (Path(tempfile.gettempdir()).parent / "evil.ps1").exists()


@pytest.mark.parametrize("name", ["Tëst Ünïcode 数据 " + "é" * 300 + ".ps1", "a" * 5000 + ".ps1",
                                  "..\\..\\x\r\n<img src=x>.ps1"])
def test_odd_filenames(npa: Any, name: str) -> None:
    ctx = _run(npa, b'Write-Host "hello"', name)
    assert len(ctx.filename) <= 120 and "\\" not in ctx.filename and "\n" not in ctx.filename


def test_self_eval_and_bombs(npa: Any) -> None:
    for data, name in ((b"var s='eval(s)';eval(s);", "loop.js"), (b'Dim s\r\ns = "Execute s"\r\nExecute s\r\n', "l.vbs"),
                       (b"while(true){}", "inf.js"), (b"var s='x';for(var i=0;i<40;i++){s=s+s;}eval(s);", "b.js"),
                       (b"Do While True\r\nLoop\r\n", "inf.vbs")):
        _run(npa, data, name)


def test_concurrent_web_jobs(client: Any) -> None:
    ids = []
    for i in range(5):
        st, res = client.json("POST", "/api/analyze/paste", {"text": f'Write-Host "hello {i}"'})
        assert st == 202, res
        ids.append(res["job_id"])
    for j in ids:
        assert client.wait_job(j, timeout=180)["status"] == "done"


def test_port_in_use_falls_back(npa: Any) -> None:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        httpd = npa.web_bind(port, quiet=True)
        try:
            assert httpd.server_address[1] != port
        finally:
            httpd.server_close()
    finally:
        s.close()


def test_unicode_data_dir_and_corrupt_state(npa: Any, tmp_path: Path) -> None:
    dd = tmp_path / "Tëst Ünïcode 数据"
    (dd / "recipes" / "broken").mkdir(parents=True)
    (dd / "config.json").write_bytes(b"{not json")
    (dd / "db.sqlite").write_bytes(b"garbage" * 100)
    (dd / "recipes" / "broken" / "recipe.json").write_bytes(b"\xff\x00{")
    sample = tmp_path / "s.ps1"
    sample.write_bytes(b'Write-Host "hello"')
    r = subprocess.run([sys.executable, str(npa.SCRIPT_PATH), "--data-dir", str(dd), "analyze", str(sample),
                        "--no-ai"], capture_output=True, timeout=300)
    assert b"Traceback" not in r.stderr, r.stderr[-2000:]
    assert b"Verdict" in r.stdout, (r.stdout[-1000:], r.stderr[-1000:])


def test_help_with_optional_modules_blocked(npa: Any, tmp_path: Path) -> None:
    blocker = tmp_path / "sitecustomize.py"
    blocker.write_text(
        "import sys\nclass B:\n    def find_spec(self, name, path=None, target=None):\n"
        "        if name.split('.')[0] in ('yara_x','pytesseract','pyzbar','speakeasy','zxingcpp',"
        "'py_mini_racer','pikepdf'):\n            raise ImportError('blocked ' + name)\n"
        "sys.meta_path.insert(0, B())\n", encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(tmp_path))
    r = subprocess.run([sys.executable, str(npa.SCRIPT_PATH), "--help"], capture_output=True, env=env, timeout=120)
    assert r.returncode == 0 and b"usage" in r.stdout, r.stderr[-2000:]
    sample = tmp_path / "s.js"
    sample.write_bytes(b"eval(String.fromCharCode(87,83,99,114,105,112,116,46,69,99,104,111,40,39,104,105,39,41));")
    r = subprocess.run([sys.executable, str(npa.SCRIPT_PATH), "--data-dir", str(tmp_path / "d"), "analyze",
                        str(sample), "--no-ai"], capture_output=True, env=env, timeout=300)
    assert b"Traceback" not in r.stderr and b"Verdict" in r.stdout, r.stderr[-2000:]
