"""Playwright layout tests: no page-level horizontal overflow on every page and tab at
1366x768 and 1920x1080, in dark and light themes, with a report full of long
hashes/URLs. Screenshots go to tests/_out/."""
from __future__ import annotations

import pytest

from conftest import LONG_URL, fake_ai_services

LONG = "NPA_Synthetic_" + "VeryLongRuleNameWithoutBreaks" * 5

RECIPE = {"id": "cand-123", "name": "Candidate " + "XorLoopDecoder" * 6, "version": 2, "status": "candidate",
          "technique": "XOR loop " + "x" * 120, "languages": ["powershell", "vbscript"], "tags": ["xor"],
          "fingerprint": {"regex_all": [r"-bxor\s*0x[0-9a-f]{2}" * 6], "regex_any": [], "min_size": 10},
          "steps": [{"op": "b64"}, {"op": "xor", "key_hex": "41" * 40}], "expect": {"lang": "powershell"},
          "provenance": {"sample_sha256": "cd" * 32, "provider": "chatgpt", "date": "2026-12-01"},
          "confidence": 0.8, "stats": {"hits": 3, "successes": 3, "tokens_saved": 1200},
          "skill_md": "# XOR loop\n" + "notes " * 80}
RULE = {"id": "r1", "name": LONG, "tier": 1, "scope": "file", "status": "candidate", "version": 3,
        "family": "SyntheticFamily", "text": 'rule ' + LONG + ' {\n  meta:\n    description = "' + LONG_URL + '"\n'
        '  strings:\n    $a = /\\$[a-z0-9_]{3,20}\\s*=\\s*\\[char\\]/ nocase\n    $h = { 4D 5A ?? ?? [2-4] 50 45 }\n'
        '  condition:\n    #a > 40 and filesize < 2MB\n}',
        "quality": {"sample": True, "layers": True, "siblings": "3/3", "clean_hits": 0, "scan_ms": 4},
        "removed": [{"item": "$v_" + "z" * 120, "reason": "randomizable identifier"}], "weaknesses": ["thin rule " * 10],
        "versions": [{"version": 2, "text": "rule old { condition: false }"}], "sha256": ["ef" * 32]}


@pytest.fixture()
def rich_env(npa, services, fake_pipeline, first_run_done, client):
    fake_ai_services(services)
    services("recipe_list", lambda status=None: [RECIPE, dict(RECIPE, id="active-1", status="active")])
    services("recipe_get", lambda rid: dict(RECIPE, id=rid))
    services("yara_list", lambda filters=None: [RULE, dict(RULE, id="r2", tier=2, status="active")])
    services("yara_get", lambda rid: dict(RULE, id=rid))
    services("store_search", lambda q: [{"id": "x", "filename": "f_" + "a" * 90 + ".ps1", "verdict": "Malicious",
                                         "family": "SyntheticFamily", "sha256": "ab" * 32, "match": LONG_URL,
                                         "created": "2026-12-27T10:00:00+00:00"}])
    st, res = client.json("POST", "/api/analyze/paste", {"text": "Write-Host 'hello'",
                                                          "filename": "sample_" + "LongName" * 12 + ".ps1"})
    assert st == 202, res
    job = client.wait_job(res["job_id"])
    assert job["status"] == "done", job
    return job


PAGES = [("analyze", "#/", "#page-analyze"), ("recipes", "#/recipes", "#page-recipes table"),
         ("recipe", "#/recipes/cand-123", "#recipe-editor"), ("yara", "#/yara", "#page-yara table"),
         ("yara-rule", "#/yara/r1", "#page-yara-rule"), ("search", "#/search?q=example", "#page-search table"),
         ("settings", "#/settings", "[data-provider=chatgpt]"), ("welcome", "#/welcome", "#page-welcome")]
TABS = ["summary", "iocs", "layers", "final", "payloads", "document", "macros", "links", "qr", "embedded",
        "recipe", "yara", "audit"]


@pytest.mark.parametrize("width,height", [(1366, 768), (1920, 1080)])
@pytest.mark.parametrize("theme", ["dark", "light"])
def test_no_horizontal_overflow_every_page(ui_factory, rich_env, out_dir, width, height, theme):
    u = ui_factory(width, height, theme).login()
    u.settle()
    assert u.page.get_attribute("html", "data-theme") == theme
    problems = []

    def check(name: str) -> None:
        sw, iw = u.overflow()
        if sw > iw:
            problems.append(f"{name}: scrollWidth {sw} > innerWidth {iw}")
        u.page.screenshot(path=str(out_dir / f"{name}_{theme}_{width}x{height}.png"), full_page=True)

    for name, hash_, sel in PAGES:
        u.go(hash_, sel)
        check(name)
    aid = rich_env["analysis_id"]
    u.go(f"#/job/{rich_env['id']}", "#page-job")
    check("job")
    u.go(f"#/report/{aid}/summary", "#page-report")
    present = u.page.eval_on_selector_all(".tabbar .tab", "els => els.map(e => e.dataset.tab)")
    assert present == TABS, present           # the rich report shows all 13 tabs, in order
    counts = u.page.eval_on_selector_all(".tabbar .tab .count", "els => els.length")
    assert counts >= 10
    for tab in TABS:
        u.go(f"#/report/{aid}/{tab}", f"#tab-{tab}")
        check(f"report-{tab}")
    # interactive bits: layer node click, final-script diff, unknown obfuscation button
    u.go(f"#/report/{aid}/layers", "#tab-layers")
    u.page.click(".gnode[data-layer='1']")
    u.page.wait_for_selector("#layer-detail[data-layer='1']")
    u.go(f"#/report/{aid}/final", "#tab-final")
    u.page.click("button[data-view=diff]")
    u.page.wait_for_selector(".code.diff .ln-row.add")
    check("report-final-diff")
    u.go(f"#/report/{aid}/summary", "#unknown-obfuscation")
    assert "Unknown obfuscation — re-run with AI" in u.page.inner_text("#unknown-obfuscation")
    assert not problems, problems
    assert not [e for e in u.errors if "status of 4" not in e and "status of 5" not in e], u.errors


def test_highlighter_uses_text_spans_only(ui_factory, rich_env):
    """The final script renders through textContent spans with line numbers."""
    u = ui_factory().login()
    u.go(f"#/report/{rich_env['analysis_id']}/final", "#tab-final .code")
    assert u.page.locator("#tab-final .ln-row").count() > 10
    assert u.page.locator("#tab-final .tk-fn").count() >= 1          # Write-Host
    assert u.page.locator("#tab-final .tk-str").count() >= 1
    # QR thumbnail is a data: PNG with an SVG bbox overlay
    u.go(f"#/report/{rich_env['analysis_id']}/qr", "#tab-qr .thumb")
    assert u.page.get_attribute("#tab-qr .thumb img", "src").startswith("data:image/png;base64,")
    assert u.page.locator("#tab-qr .thumb svg rect").count() == 1


def test_provenance_and_consistency_views(ui_factory, rich_env):
    """Research items: verified-locally vs AI-suggested IOCs, behaviour-consistency and
    obfuscation-score badges, LNK displayed-vs-executed, obfuscated PDF keyword counts."""
    aid = rich_env["analysis_id"]
    u = ui_factory().login()
    u.go(f"#/report/{aid}/iocs", "#tab-iocs table")
    assert u.page.locator("#tab-iocs [data-verified=true] .badge.st-ok").count() >= 1
    assert "AI-suggested (unverified)" in u.page.inner_text("#tab-iocs")
    u.go(f"#/report/{aid}/layers?layer=1", "#layer-detail[data-layer='1']")
    assert u.page.locator("#layer-detail [data-consistency=equal]").count() == 1
    assert "0.82 → 0.05" in u.page.inner_text("#layer-detail")
    u.page.click(".gnode[data-layer='2']")
    u.page.wait_for_selector("#layer-detail [data-consistency=differs]")
    u.go(f"#/report/{aid}/links", "#lnk-view")
    t = u.page.inner_text("#lnk-view")
    assert "notepad.exe" in t and "cmd.exe" in t and "displayed ≠ executed" in t
    u.go(f"#/report/{aid}/document", "table.pdf-keywords")
    assert "1 obfuscated" in u.page.inner_text("tr[data-keyword='/JavaScript']")
    assert not u.errors, u.errors
