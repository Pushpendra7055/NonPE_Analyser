"""JS emulator fixes: JScript Error semantics, this["ev"+"al"], HTTP retry loops,
garbage-eval filtering and parent-context propagation (benign synthetic samples only)."""
from __future__ import annotations

from typing import Any

import pytest


def _need(npa: Any) -> None:
    if not hasattr(npa, "_jsemu_stride_sample"):
        pytest.skip("50_emu_js not built into this script")
    if npa.optional_import("py_mini_racer") is None:
        pytest.skip("mini-racer not installed")


def test_js_stride_error_description_decoder(npa: Any) -> None:
    _need(npa)
    res = npa.js_emulate(npa._jsemu_stride_sample())
    assert res["output"] == ["hello"]
    assert 'WScript.Echo("hello")' in res["evals"]


def test_js_stride_sample_pipeline(npa: Any) -> None:
    """Full pipeline: stride layer -> eval'd stage with an XMLHTTP GET -> URL IOC, no unknown layer."""
    _need(npa)
    inner = ("var h = new ActiveXObject('MSXML2.XMLHTTP'); for (var i = 0; i < 5; i++) { try { "
             "h.open('GET', 'https://login.' + 'example.test/x', false); h.send(); break; } "
             "catch (e) { WScript.Sleep(5000); } } WScript.Echo('hello');")
    code = npa._jsemu_stride_sample(inner)
    ctx = npa.run_analysis(code.encode(), "stride.js", npa.AnalysisOptions.from_dict({"ai": False, "build_yara": False}))
    rep = ctx.to_report()
    assert rep["status"] == "done", rep.get("error")
    assert len(rep["layers"]) >= 2
    assert any((lyr.get("preview") or "").strip() == inner for lyr in rep["layers"])
    urls = {i["value"] for i in rep["iocs"] if i["type"] == "url"}
    assert "https://login.example.test/x" in urls, urls


@pytest.mark.parametrize("mode", ["wsh", "browser"])
def test_js_error_mode_split(npa: Any, mode: str) -> None:
    _need(npa)
    res = npa.js_emulate("var e = new Error(1, 3); WScript.Echo(String(e.description) + '|' + e.message);", mode=mode)
    assert res["output"] == (["3|3"] if mode == "wsh" else ["undefined|1"])
