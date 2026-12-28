"""pytest wrapper for the AI PROVIDERS and MCP self-tests (areas "ai" and "mcp").

Builds a partial script (core + 84_ai + 88_mcp) into a temp folder, so the tests
exercise exactly this area. Every network / OAuth / subprocess call inside the
self-tests is mocked; no real credentials or APIs are ever used.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def npa_ai(tmp_path_factory: pytest.TempPathFactory):
    out = tmp_path_factory.mktemp("npa_ai_build") / "npa_ai.py"
    subprocess.run([sys.executable, str(ROOT / "tools" / "build.py"), "--parts", "84,88", "--out", str(out)],
                   check=True, capture_output=True)
    data = tmp_path_factory.mktemp("npa_ai_data")
    old = os.environ.get("NPA_DATA_DIR")
    os.environ["NPA_DATA_DIR"] = str(data)
    spec = importlib.util.spec_from_file_location("npa_ai_part", out)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["npa_ai_part"] = mod          # dataclasses resolve their module via sys.modules
    spec.loader.exec_module(mod)
    mod.reset_config_cache()
    yield mod
    sys.modules.pop("npa_ai_part", None)
    if old is None:
        os.environ.pop("NPA_DATA_DIR", None)
    else:
        os.environ["NPA_DATA_DIR"] = old


def _names(area: str) -> list[str]:
    # Names are discovered lazily from the built module; keep a static list in sync.
    return {"ai": AI_TESTS, "mcp": MCP_TESTS}[area]


AI_TESTS = [
    "AI off makes zero provider calls",
    "recipe proposed -> validated -> run -> candidate",
    "invalid JSON is retried at most 3 times",
    "v2 patch request",
    "ID-token verification",
    "ChatGPT sign-in succeeds",
    "login flow states",
    "hardening flag",
    "Gemini key in x-goog-api-key",
    "keystore roundtrip",
    "prompt-injection wrapping",
    "feature digest",
    "e-mail masking",
    "host allow-list",
    "YARA refinement",
    "LLM locates, engine computes",
    "engine-verified IOCs",
    "explicit 'cannot'",
    "degenerate",
    "temperature 0",
    "decomposed stages",
    "cipher over high-entropy",
    "random per-request delimiters",
    "polish never sees the verdict",
    "js_resolve_strings ops",
]
MCP_TESTS = ["initialize, tools/list, tools/call", "modes select tool subsets"]


@pytest.mark.parametrize("area,needle", [("ai", n) for n in AI_TESTS] + [("mcp", n) for n in MCP_TESTS])
def test_selftest(npa_ai, area: str, needle: str) -> None:
    passed, failed, failures = npa_ai.run_selftests(area, verbose=False, name_filter=needle)
    assert failed == 0, "\n".join(failures)
    assert passed >= 1, f"no {area} self-test matches {needle!r}"


def test_every_selftest_is_covered(npa_ai) -> None:
    for area in ("ai", "mcp"):
        names = [t.name for t in npa_ai.REG.selftests if t.meta["area"] == area]
        for name in names:
            assert any(n.lower() in name.lower() for n in _names(area)), f"uncovered self-test {name}"


def test_ai_services_registered(npa_ai) -> None:
    for svc in ("ai_providers", "ai_connected", "ai_login_start", "ai_login_status", "ai_login_cancel",
                "ai_logout", "ai_test", "ai_set_key", "ai_set_default", "ai_complete",
                "ai_polish_justification", "ai_refine_yara", "feature_digest"):
        assert npa_ai.service(svc) is not None, svc
    assert any(e.tier == "ai" and "*" in e.kinds for e in npa_ai.REG.engines)
    assert "mcp" in npa_ai.REG.commands
