"""Tests for the scripts area: binref pipelines, PowerShell/batch deobfuscators, beautifiers.

Only benign synthetic samples generated in code are used; nothing is executed.
"""
from __future__ import annotations

import base64
from typing import Any

import pytest


def _need(npa: Any, *names: str) -> None:
    missing = [n for n in names if not hasattr(npa, n)]
    if missing:
        pytest.skip(f"scripts parts not built: {missing}")


def test_scripts_selftests_pass(npa: Any) -> None:
    _need(npa, "ps_simplify", "bat_expand", "beautify", "binref_run")
    passed, failed, failures = npa.run_selftests("scripts", verbose=False)
    assert failed == 0, "\n".join(failures)
    assert passed >= 10


@pytest.mark.parametrize("bad", ["nosuchunit", "b64 ; calc", "b64 | run calc", "b64 $(x)",
                                 "xor read:C:/Windows/win.ini", "dump out", "b64 > f"])
def test_binref_run_rejects(npa: Any, bad: str) -> None:
    _need(npa, "binref_run")
    with pytest.raises(ValueError):
        npa.binref_run(bad, b"aGVsbG8=")


def test_ps_simplify_service(npa: Any) -> None:
    _need(npa, "ps_simplify")
    enc = base64.b64encode("iex ('Write-Ho'+'st \"hello\"')".encode("utf-16-le")).decode()
    out = npa.call("ps_simplify", f"powershell.exe -nop -w hidden -enc {enc}")
    assert 'write-host "hello"' in out.lower()


def test_bat_expand_service(npa: Any) -> None:
    _need(npa, "bat_expand")
    pool = "abcdefghijklmnopqrstuvwxyz "
    picks = "".join(f"%p:~{pool.index(c)},1%" for c in "echo hello")
    out = npa.call("bat_expand", f"@echo off\nset p={pool}\n{picks}\n")
    assert "echo hello" in out.lower()


def test_bat_engine_stops_on_noop(npa: Any) -> None:
    _need(npa, "_eng_bat_expander")
    ctx = npa.AnalysisContext(b"echo hello\r\n", "a.bat")
    try:
        layer = ctx.add_layer(b"echo hello\r\n", None)
        layer.kind, layer.lang = "script", "batch"
        assert npa._eng_bat_expander(ctx, layer) is None
    finally:
        ctx.cleanup()


def test_beautify_unknown_lang_is_identity(npa: Any) -> None:
    _need(npa, "beautify")
    assert npa.beautify("x = 1", "nolang") == "x = 1"
