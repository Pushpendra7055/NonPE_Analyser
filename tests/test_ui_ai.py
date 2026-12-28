"""Playwright UI tests: AI is off by default, only connected providers, login modal states."""
from __future__ import annotations

import dataclasses

from conftest import fake_ai_services

BENIGN_PS = b"$e='V3JpdGUtSG9zdCAiaGVsbG8i';iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($e)))"


def test_ai_toggle_defaults_off_on_fresh_install(ui_factory, fresh_config, fake_pipeline, services):
    fake_ai_services(services)
    u = ui_factory().login()
    # fresh install: the first-run wizard comes first and keeps AI off
    u.page.wait_for_selector("#page-welcome")
    for _ in range(3):
        u.page.click("#wizard-next")
    assert "AI assistance stays off" in u.page.inner_text("#page-welcome")
    u.page.click("#wizard-next")       # Finish
    u.settle("#page-analyze")
    assert not u.page.is_checked("#opt-ai")
    assert "Off: local-only analysis." in u.page.inner_text("#ai-desc")
    assert not u.page.is_visible("#opt-provider")
    assert u.page.evaluate("() => localStorage.getItem('npa.prefs')") is None
    assert not u.errors, u.errors


def test_ai_toggle_disabled_without_connected_provider(ui_factory, first_run_done, fake_pipeline, services):
    services("ai_providers", lambda reveal=False: [{"id": "chatgpt", "name": "ChatGPT", "connected": False,
                                                   "available": True, "method": "oauth"}])
    services("ai_connected", lambda: [])
    u = ui_factory().login()
    u.settle("#page-analyze")
    assert u.page.is_disabled("#opt-ai")
    assert u.page.get_attribute("#connect-provider", "href") == "#/settings"
    assert "Off: local-only analysis." in u.page.inner_text("#ai-desc")
    # sandbox: Docker not detected sentence, toggle disabled
    assert u.page.is_disabled("#opt-sandbox")
    assert u.page.inner_text("#sandbox-desc") == ("Docker not detected — static analysis and emulation only. "
                                                  "Install Docker Desktop, then click Re-detect in Settings.")


def test_provider_dropdown_lists_only_connected(ui_factory, first_run_done, fake_pipeline, services):
    fake_ai_services(services)
    u = ui_factory().login()
    u.settle("#page-analyze")
    assert not u.page.is_checked("#opt-ai")
    u.page.check("#opt-ai")
    u.page.wait_for_selector("#opt-provider")
    values = u.page.eval_on_selector_all("#opt-provider option", "els => els.map(e => e.value)")
    assert sorted(values) == ["chatgpt", "gemini"]
    # Settings shows all four cards, the email masked by default
    u.go("#/settings", "[data-provider=chatgpt]")
    text = u.page.inner_text("#providers")
    assert "analyst.person@example.test" not in text and "a***@e***.test" in text
    assert u.page.locator("[data-provider]").count() == 4


def test_ai_off_analysis_makes_zero_provider_calls(ui_factory, first_run_done, npa, services, tmp_path):
    calls: dict[str, int] = {}
    fake_ai_services(services, calls)
    # count any AI-tier engine invocation too
    for i, e in enumerate(list(npa.REG.engines)):
        if e.tier == "ai":
            def wrapped(ctx, layer, _fn=e.fn, _name=e.name):
                calls["engine:" + _name] = calls.get("engine:" + _name, 0) + 1
                return _fn(ctx, layer)
            npa.REG.engines[i] = dataclasses.replace(e, fn=wrapped)
    if npa.service("run_analysis") is None:         # pipeline part absent: use the fake
        from conftest import build_fake_ctx
        services("run_analysis", lambda d, f, o, on_event=None, parent_id=None: build_fake_ctx(npa, d, f, o, on_event))
    services("detect_tools", lambda refresh=False: {"docker": {"available": False}})
    sample = tmp_path / "benign_hello.ps1"
    sample.write_bytes(BENIGN_PS)
    u = ui_factory().login()
    u.settle("#page-analyze")
    assert not u.page.is_checked("#opt-ai")
    u.page.set_input_files("#file-input", str(sample))
    u.page.wait_for_selector("#file-info .typeicon")
    u.page.wait_for_function("() => document.querySelector('#file-sha .hash')")
    assert u.page.get_attribute("#file-sha .hash", "title") == npa.sha256_hex(BENIGN_PS)
    u.page.click("#analyze-btn")
    u.page.wait_for_selector("#page-job")
    u.page.wait_for_selector("#page-report", timeout=120_000)
    assert "Local" in u.page.inner_text(".rep-line1")
    assert sum(calls.values()) == 0, calls


def test_login_modal_states(ui_factory, first_run_done, services):
    state = fake_ai_services(services)
    u = ui_factory().login()
    u.go("#/settings", "[data-provider=claude_code] [data-action=login]")
    login = "[data-provider=claude_code] [data-action=login]"

    # waiting -> success
    state["login"] = "waiting"
    u.page.click(login)
    u.page.wait_for_selector(".modal[data-state=waiting]")
    assert u.page.input_value("#login-link").startswith("https://auth.example.test/authorize")
    state["login"] = "success"
    u.page.wait_for_selector(".modal[data-state=success]", timeout=10_000)
    assert "Connected as" in u.page.inner_text(".modal")
    assert "new.user@example.test" not in u.page.inner_text(".modal")      # masked by default
    u.page.click(".modal-close")

    # waiting -> timeout
    state["login"] = "waiting"
    u.page.click(login)
    u.page.wait_for_selector(".modal[data-state=waiting]")
    state["login"] = "timeout"
    u.page.wait_for_selector(".modal[data-state=timeout]", timeout=10_000)
    assert "timed out" in u.page.inner_text(".modal")
    u.page.click(".modal-close")

    # waiting -> cancel
    state["login"] = "waiting"
    before = state["cancelled"]
    u.page.click(login)
    u.page.wait_for_selector(".modal[data-state=waiting]")
    u.page.click("#login-cancel")
    u.page.wait_for_selector(".modal[data-state=cancelled]", timeout=10_000)
    assert state["cancelled"] == before + 1
    assert "cancelled" in u.page.inner_text(".modal").lower()
    u.page.click(".modal-close")
    assert not u.errors, u.errors
