"""PDF + QR tests (pdfqr agent).

Builds its own partial script (core + PDF + QR parts) so the render child that
``run_isolated`` starts is exactly the code under test.  All samples are
benign and synthetic (``app.alert('test')``, URLs under example.test).
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def pdfqr(tmp_path_factory: pytest.TempPathFactory, monkeypatch_module: pytest.MonkeyPatch):
    out = tmp_path_factory.mktemp("pdfqr") / "npa_pdfqr.py"
    subprocess.run([sys.executable, str(ROOT / "tools" / "build.py"), "--parts", "72,73",
                    "--out", str(out)], check=True, capture_output=True)
    monkeypatch_module.setenv("NPA_DATA_DIR", str(tmp_path_factory.mktemp("data")))
    spec = importlib.util.spec_from_file_location("npa_pdfqr", out)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["npa_pdfqr"] = mod
    spec.loader.exec_module(mod)
    yield mod
    sys.modules.pop("npa_pdfqr", None)


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


@pytest.mark.parametrize("area", ["pdf", "qr"])
def test_selftests(pdfqr, area: str) -> None:
    passed, failed, failures = pdfqr.run_selftests(area, verbose=False)
    assert failed == 0, "\n".join(failures)
    assert passed >= 6


def test_services_registered(pdfqr) -> None:
    for name in ("render_pages", "decode_barcodes", "classify_qr_value", "reencode_png"):
        assert pdfqr.service(name) is not None, name
    assert "_render-pdf" in pdfqr.REG.commands


def test_render_child_refuses_outside_isolation(pdfqr, tmp_path: Path) -> None:
    # The hidden command only runs inside run_isolated (NPA_ISOLATED_CHILD=1).
    r = subprocess.run([sys.executable, pdfqr.SCRIPT_PATH, "_render-pdf"], input=b"",
                       capture_output=True, cwd=tmp_path, timeout=120,
                       env={"SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
                            "NPA_DATA_DIR": str(tmp_path)})
    assert r.returncode == 2


def test_classify_edge_cases(pdfqr) -> None:
    c = pdfqr.classify_qr_value
    assert c("")["class"] == "text"
    assert "userinfo_obfuscation" in c("https://microsoft.com@login.example.test/x")["traits"]
    assert "non_standard_port" in c("https://example.test:8443/")["traits"]
    assert c("javascript:alert(1)")["traits"] == ["script_uri"]
    assert "embedded_url" in c("Visit www.login.example.test/signin today")["traits"]


def test_decode_rejects_garbage(pdfqr) -> None:
    with pytest.raises(OSError):  # PIL.UnidentifiedImageError
        pdfqr.decode_barcodes(b"not an image")
    assert pdfqr.pdf_keyword_scan(b"")["eof_count"] == 0
