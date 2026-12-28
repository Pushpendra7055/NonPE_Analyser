"""YARA section tests (tiered rules, quality gate, family rules, library, CLI).

Runs every ``yara`` selftest through pytest plus a few API-level checks.  Only
benign synthetic samples generated in code are used; clean files are only read;
nothing is executed and nothing is fetched.
"""
from __future__ import annotations

import random
from typing import Any

import pytest

YARA_SELFTESTS = (
    "tier-1 rule from variant 1 matches all same-technique variants",
    "tier-2 rule matches every decoded layer",
    "family rule covers every variant",
    "zero hits on the clean corpus",
    "lint rejects identifiers, keys and blobs",
    "slow / unbounded regexes are rejected",
    "AI refinement is constrained and re-gated",
    "ingest-time scan reports a family match",
    "export naming and meta",
    "folder test is read-only and reports matches",
    "local goodware DB rejects benign strings",
    "family rules prefer 8+ byte shared fragments",
    "yara-x lint warnings and performance rules fail the gate",
    "a mixed family splits into centroid subcluster rules",
    "every rule carries a synthetic witness",
    "rule sources use only locally verified layers and IOCs",
)


@pytest.fixture(scope="module")
def yara_ready(npa: Any) -> Any:
    if npa.optional_import("yara") is None:
        pytest.skip("yara-python not installed")
    return npa


@pytest.mark.parametrize("name", YARA_SELFTESTS)
def test_yara_selftest(yara_ready: Any, name: str) -> None:
    tests = [t for t in yara_ready.REG.selftests if t.meta["area"] == "yara" and name in t.name]
    assert tests, f"selftest {name!r} not registered"
    for t in tests:
        t.fn()


def test_services_registered(yara_ready: Any) -> None:
    for name in ("yara_build", "yara_test_folder", "yara_scan_folder", "yara_list", "yara_get",
                 "yara_approve", "yara_disable", "yara_export", "yara_import", "yara_add_to_family",
                 "yara_refine_context", "yara_refine_apply"):
        assert yara_ready.service(name), name
    assert "yara" in yara_ready.REG.commands


def test_rendered_rule_compiles_in_both_engines(yara_ready: Any) -> None:
    npa = yara_ready
    text, _ = npa._yara_v_vbs(random.Random("pytest-vbs"), 0)
    src = npa._yara_st_source(text.encode(), b'WScript.Echo "hello"', "vbscript", "PyVbs", "v.vbs")
    rules = npa._yara_build_source(src, store=False)
    ok = [r for r in rules if r["status"] == "candidate"]
    assert ok
    yx = npa.optional_import("yara_x")
    for r in ok:
        npa.optional_import("yara").compile(source=r["text"])
        if yx is not None:
            c = yx.Compiler()
            c.add_source(r["text"])
            assert not [w for w in c.warnings() if "slow" in str(w.get("code"))]


def test_refine_rejects_free_form_condition(yara_ready: Any) -> None:
    res = yara_ready.yara_refine_apply("does-not-exist", {"condition": "true"})
    assert not res["ok"]


def test_cli_parser_has_yara_actions(yara_ready: Any) -> None:
    parser = yara_ready.build_parser()
    args = parser.parse_args(["yara", "export", "--tier", "1", "2", "--out", "x.yar"])
    assert args.yara_action == "export" and args.tier == ["1", "2"]
    args = parser.parse_args(["yara", "scan", "folder", "--layers"])
    assert args.layers is True
