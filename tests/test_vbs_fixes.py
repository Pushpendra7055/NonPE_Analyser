"""VBS emulator regression tests: anti-sandbox environment, XOR(A-B) decode, filler wrappers, zip drops.

Benign synthetic samples only (payload ``WScript.Echo "hello"``, URLs under example.test).
"""
from __future__ import annotations

from typing import Any

import pytest


def _need(npa: Any, name: str) -> Any:
    fn = getattr(npa, name, None)
    if fn is None:
        pytest.skip(f"{name} not built")
    return fn


def test_vbs_antisandbox_selftest(npa: Any) -> None:
    _need(npa, "_st_vbs_antisandbox")()


def test_vbs_filler_dropper_selftest(npa: Any) -> None:
    _need(npa, "_st_vbs_filler_dropper")()


def test_vbs_timer_and_datediff(npa: Any) -> None:
    emu = _need(npa, "vbs_emulate")
    res = emu('t = Now\nWScript.Sleep 65000\nWScript.Echo DateDiff("s", t, Now), DateDiff("n", t, Now)')
    assert res["output"] == ["65 1"], res


def test_vbs_static_xor_reverse_operands(npa: Any) -> None:
    dec = _need(npa, "vbs_static_xor_decode")
    payload = 'WScript.Echo "hello"'
    key = [7, 19, 33, 4]
    data = ", ".join(str(ord(c) ^ key[i % 4]) for i, c in enumerate(payload))
    code = (f"k = Array({', '.join(map(str, key))})\nd = Array({data})\n"
            "For i = 0 To UBound(d)\n  s = s & Chr(k(i Mod 4) Xor d(i))\nNext\nExecute s\n")
    assert dec(code) == [payload]
