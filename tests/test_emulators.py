"""Emulator / carver / sandbox tests (benign synthetic samples only).

Every selftest of the ``emulators`` and ``sandbox`` areas runs as its own pytest
case, plus a few direct API checks.  Nothing is executed natively, nothing is
fetched; Docker, ViperMonkey and Speakeasy are mocked.
"""
from __future__ import annotations

import base64
from typing import Any

import pytest

_AREAS = ("emulators", "sandbox")


def _selftests(npa: Any) -> list[Any]:
    return [t for t in npa.REG.selftests if t.meta["area"] in _AREAS]


def test_selftests_registered(npa: Any) -> None:
    names = {t.name for t in _selftests(npa)}
    if not names:
        pytest.skip("emulator parts not built into this script")
    assert any("js emulator" in n for n in names)
    assert any("vbs" in n for n in names)
    assert any("sandbox" in n for n in names)


def test_emulator_selftests(npa: Any) -> None:
    tests = _selftests(npa)
    if not tests:
        pytest.skip("emulator parts not built into this script")
    failures = []
    for t in tests:
        try:
            t.fn()
        except Exception as exc:  # noqa: BLE001 - collect all failures
            failures.append(f"{t.name}: {type(exc).__name__}: {exc}")
    assert not failures, "\n".join(failures)


def test_services_present(npa: Any) -> None:
    for name in ("js_emulate", "vbs_emulate", "vbe_decode", "jse_decode", "carve_payloads",
                 "payload_hashes", "sandbox_available", "sandbox_run_ps", "sandbox_build_images",
                 "js_resolve_strings"):
        if npa.service(name) is None:
            pytest.skip(f"service {name} not built")


def test_js_contract_keys(npa: Any) -> None:
    js = npa.service("js_emulate")
    if js is None:
        pytest.skip("js_emulate not built")
    res = js("WScript.Echo('hello')")
    for k in ("evals", "runs", "urls", "files", "objects", "output", "error"):
        assert k in res
    assert res["output"] == ["hello"]


def test_vbs_contract_keys(npa: Any) -> None:
    vbs = npa.service("vbs_emulate")
    if vbs is None:
        pytest.skip("vbs_emulate not built")
    res = vbs('WScript.Echo "hello"')
    for k in ("evals", "runs", "urls", "files", "objects", "output", "error"):
        assert k in res
    assert res["output"] == ["hello"]


def test_js_file_drop_is_binary_payload(npa: Any) -> None:
    js = npa.service("js_emulate")
    if js is None or not hasattr(npa, "emu_children"):
        pytest.skip("js emulator not built")
    code = ("var s=new ActiveXObject('ADODB.Stream');s.Type=1;s.Open();"
            "s.Write([77,90,144,0,3,0,0,0,4,0,0,0,255,255,0,0]);s.SaveToFile('C:\\\\x.bin',2);")
    res = js(code)
    data = base64.b64decode(res["files"][0]["data_b64"])
    assert data[:2] == b"MZ"
    ctx = npa.AnalysisContext(code.encode(), "d.js")
    try:
        layer = ctx.add_layer(code.encode())
        layer.kind, layer.lang = "script", "jscript"
        kids = npa.emu_children(ctx, layer, res, "js-emulator") or []
        assert any(k.is_payload and k.data[:2] == b"MZ" for k in kids)
    finally:
        ctx.cleanup()


def test_js_resolve_strings_contract(npa: Any) -> None:
    fn = npa.service("js_resolve_strings")
    if fn is None or not hasattr(npa, "_jsr_test_sample"):
        pytest.skip("js_resolve_strings not built")
    plain = "WScript.Echo('hello');"
    assert fn(plain) == plain
    out = fn(npa._jsr_test_sample(legacy=True))
    assert isinstance(out, str) and '"Message: hello"' in out


def test_sandbox_seccomp_default_is_docker(npa: Any) -> None:
    if not hasattr(npa, "_sbx_seccomp_arg"):
        pytest.skip("sandbox not built")
    assert npa._sbx_seccomp_arg("unused", {}) is None
