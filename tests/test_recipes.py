"""Recipe library tests (RECIPES section).

Runs every ``recipes`` selftest through pytest, plus a few API-level checks on the
op-DSL, matching and the CLI ``deob`` command.  Benign synthetic samples only;
nothing is executed natively and nothing is fetched.
"""
from __future__ import annotations

import base64
import contextlib
import io
import os
from typing import Any

import pytest

RECIPE_SELFTESTS = (
    "learned candidate -> approved -> reused with zero AI",
    "approval refused on failing golden test or regression",
    "v2 update keeps v1 history",
    "export/import roundtrip",
    "plugin_check rejects dangerous code",
    "run-plugin isolation in a child process, network blocked",
    "plugin infinite loop is killed by the timeout",
    "op-DSL ops and regex safety",
    "every built-in recipe validates",
    "built-in golden tests pass (absent services skipped)",
    "structural fingerprints (js prelude, set density, thresholds)",
    "semantic consistency of decoded layers (trace equivalence)",
    "variant matrix - built-ins decode every sampled variant",
    "approval refused when a recipe fails synthetic variants",
    "js_resolve_strings op and binref file-arg guard",
)


@pytest.fixture()
def rcp(npa: Any) -> Any:
    if npa.service("recipe_run") is None or not hasattr(npa, "_rcp_engine"):
        pytest.skip("RECIPES part not built into the test script")
    return npa


@pytest.mark.parametrize("name", RECIPE_SELFTESTS)
def test_recipe_selftest(rcp: Any, name: str) -> None:
    passed, failed, failures = rcp.run_selftests("recipes", verbose=False, name_filter=name)
    assert passed >= 1 and failed == 0, failures


def test_encodedcommand_recipe_matches_and_runs(rcp: Any) -> None:
    payload = base64.b64encode('Write-Host "hello"'.encode("utf-16-le")).decode()
    sample = f"powershell -nop -enc {payload}"
    ids = [m["id"] for m in rcp.recipe_match(sample)]
    assert "ps-encodedcommand" in ids
    out = rcp.recipe_run(rcp.recipe_get("ps-encodedcommand"), sample.encode())
    assert out == b'Write-Host "hello"'


def test_detection_recipe_on_document_info(rcp: Any) -> None:
    ctx = rcp.AnalysisContext(b"PK\x03\x04", "doc.docx")
    try:
        ctx.add_layer(b"PK\x03\x04").kind = "ooxml"
        ctx.document["macros"] = [{"name": "Module1", "type": "vba", "stomped": True}]
        ctx.document["dde"] = [{"field": "DDEAUTO cmd /k echo hello", "location": "word/document.xml"}]
        rcp._rcp_detection_rule(ctx)
        tags = {u["id"] for u in ctx.recipes_used if u.get("type") == "detection"}
        assert {"vba-stomping", "ddeauto"} <= tags
    finally:
        ctx.cleanup()


def test_validate_rejects_unbounded_and_unknown(rcp: Any) -> None:
    errs = rcp.recipe_validate({"name": "x", "fingerprint": {"regex_all": [r"(a+)+$"]},
                                "steps": [{"op": "b64", "bogus": 1}]})
    joined = "; ".join(errs)
    assert "catastrophic" in joined and "unknown argument" in joined


def test_cli_deob(rcp: Any, tmp_path: Any) -> None:
    payload = base64.b64encode('Write-Host "hello"'.encode("utf-16-le")).decode()
    f = tmp_path / "s.cmd"
    f.write_text(f"powershell -enc {payload}\r\n", encoding="utf-8")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = rcp.main(["deob", os.fspath(f), "--recipe", "ps-encodedcommand"])
    assert rc == 0 and 'Write-Host "hello"' in buf.getvalue()
