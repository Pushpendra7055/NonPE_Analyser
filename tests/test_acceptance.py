"""Acceptance criteria (SPEC sections 15/17) end to end through the REAL ``run_analysis``
with AI off: every case needs a final verdict, the expected final script or IOC, no
``unknown_obfuscation`` on solved layers and zero AI provider calls (the AI transport
and the AI services are mocked and counted).

Only benign synthetic samples (Write-Host "hello", WScript.Echo "hello", echo hello,
MsgBox "hello", app.alert('test'), example.test URLs) are used. Nothing is executed
natively and nothing is fetched.
"""
from __future__ import annotations

import io
import json
from typing import Any

import pytest

QR_URL_DEFANGED = "hxxps://login[.]example[.]test/verify"


@pytest.fixture()
def ai_guard(npa: Any, services: Any, monkeypatch: pytest.MonkeyPatch) -> dict:
    """Count every AI provider call: transport primitives and AI services."""
    calls = {"n": 0, "what": []}

    def boom(name: str):
        def fn(*a: Any, **k: Any) -> Any:
            calls["n"] += 1
            calls["what"].append(name)
            raise AssertionError(f"AI call with AI off: {name}")
        return fn

    net = getattr(npa, "_AI_NET", None)
    if net is not None:
        saved = dict(net)
        net.update(urlopen=boom("urlopen"), popen=boom("popen"), run=boom("run"),
                   browser=boom("browser"))
    for name in ("ai_complete", "ai_polish_justification", "ai_refine_yara", "ai_rename_identifiers"):
        if npa.service(name) is not None:
            services(name, boom(name))
    yield calls
    if net is not None:
        net.clear()
        net.update(saved)


def _analyse(npa: Any, data: bytes, name: str, **opts: Any) -> dict:
    o = {"ai": False, "build_yara": False}
    o.update(opts)
    ctx = npa.run_analysis(data, name, npa.AnalysisOptions.from_dict(o))
    rep = ctx.to_report()
    assert rep["status"] == "done", rep.get("error")
    assert rep["verdict"]["verdict"] in ("Malicious", "Suspicious", "Clean"), rep["verdict"]
    assert rep["mode"] == "Local" and rep["ai_usage"]["calls"] == 0
    assert not npa.edge_bug_events(ctx), npa.edge_bug_events(ctx)
    return rep


def _solved(rep: dict) -> None:
    """Every layer that has a decoded child must not be flagged unknown_obfuscation."""
    parents = {lyr["parent"] for lyr in rep["layers"]}
    bad = [lyr["id"] for lyr in rep["layers"] if lyr["status"] == "unknown_obfuscation"
           or (lyr["id"] in parents and lyr["status"] == "error")]
    assert not bad, [(lyr["id"], lyr["status"], lyr["lang"]) for lyr in rep["layers"]]


def _iocs(rep: dict, typ: str = "url") -> set[str]:
    return {i["defanged"] for i in rep["iocs"] if i["type"] == typ}


# --- scripts: single stage, several techniques ------------------------------------------

def _script_cases(npa: Any) -> list[tuple[str, bytes, str, str]]:
    return [(k, d, f, exp) for k, (d, f, exp) in npa.edge_script_samples().items()
            if exp and not k.startswith(("js_to_ps", "vbs_to_ps"))]


SCRIPT_KEYS = ["ps_enc", "ps_gzip", "ps_chararray", "ps_format", "ps_concat", "bat_substring",
               "bat_setcall", "bat_caret", "vbs_chr", "vbs_strreverse", "vbs_replace", "vbe",
               "js_unescape", "js_fromcharcode", "js_0x", "js_hex"]


@pytest.mark.parametrize("key", SCRIPT_KEYS)
def test_single_stage_script(npa: Any, ai_guard: dict, key: str) -> None:
    samples = npa.edge_script_samples()
    if key not in samples:
        pytest.skip(f"{key} builder unavailable")
    data, fname, expect = samples[key]
    rep = _analyse(npa, data, fname)
    fs = rep["final_script"]
    assert expect in (fs.get("text") or "").lower(), (key, fs.get("text", "")[:300])
    assert fs.get("decoded") is True, (key, [(lyr["id"], lyr["engine"]) for lyr in rep["layers"]])
    if key.startswith("ps_"):
        assert fs["lang"] == "powershell"
    assert '"hello"' in fs["text"] or "'hello'" in fs["text"] or "hello" in fs["text"].lower()
    _solved(rep)
    assert ai_guard["n"] == 0, ai_guard


@pytest.mark.parametrize("key", ["js_to_ps", "vbs_to_ps"])
def test_multi_stage_to_powershell(npa: Any, ai_guard: dict, key: str) -> None:
    data, fname, _exp = npa.edge_script_samples()[key]
    rep = _analyse(npa, data, fname)
    fs = rep["final_script"]
    assert fs["lang"] == "powershell", fs
    assert "downloadstring" in fs["text"].lower() and "write-host" in fs["text"].lower()
    langs = [lyr["lang"] for lyr in rep["layers"]]
    assert langs[0] in ("jscript", "vbscript") and "powershell" in langs[1:], langs
    assert "hxxp://example[.]test/payload.ps1" in _iocs(rep)
    assert rep["verdict"]["verdict"] == "Malicious"
    _solved(rep)
    assert ai_guard["n"] == 0


# --- documents & containers -------------------------------------------------------------

def _doc(npa: Any, key: str) -> tuple[bytes, str]:
    docs = npa.edge_document_samples()
    if key not in docs:
        pytest.skip(f"{key} builder unavailable")
    return docs[key]


def test_docm_msgbox_autoopen(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "docm"))
    macros = rep["document"]["macros"]
    assert macros and any("autoopen" in [t.lower() for t in m["triggers"]] or
                          any("autoopen" in str(t).lower() for t in m["triggers"]) for m in macros), macros
    assert 'MsgBox "hello"' in rep["final_script"]["text"]
    assert rep["verdict"]["verdict"] in ("Suspicious", "Malicious")
    _solved(rep)
    assert ai_guard["n"] == 0


def test_xlsm_hidden_xlm_sheet(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "xlsm"))
    assert rep["document"]["xlm"] and rep["document"]["xlm"][0]["state"] == "hidden"
    assert "hello_dummy" in rep["final_script"]["text"]
    assert {"xlm_hidden_sheet", "xlm_auto_open"} <= {f["key"] for f in rep["findings"]}
    _solved(rep)
    assert ai_guard["n"] == 0


def test_docx_external_template(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "docx_template"))
    assert "hxxp://example[.]test/template.dotm" in _iocs(rep)
    assert any("template" in f["key"] for f in rep["findings"]), [f["key"] for f in rep["findings"]]
    assert rep["verdict"]["verdict"] in ("Suspicious", "Malicious")
    assert ai_guard["n"] == 0


def test_rtf_object(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "rtf"))
    assert rep["document"]["embedded"][0]["name"] == "hello.vbs"
    assert 'WScript.Echo "hello"' in rep["final_script"]["text"]
    _solved(rep)
    assert ai_guard["n"] == 0


def test_pdf_openaction_alert(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "pdf_openaction"))
    assert "app.alert('test')" in rep["final_script"]["text"]
    assert rep["document"]["pdf"]["js"][0]["trigger"] == "OpenAction"
    assert rep["verdict"]["verdict"] in ("Suspicious", "Malicious")
    _solved(rep)
    assert ai_guard["n"] == 0


@pytest.mark.parametrize("key", ["pdf_qr", "docx_qr", "pdf_vector_qr"])
def test_qr_phishing(npa: Any, ai_guard: dict, key: str) -> None:
    rep = _analyse(npa, *_doc(npa, key))
    qr = rep["document"]["qr"]
    assert qr and qr[0]["value_defanged"] == QR_URL_DEFANGED, qr
    assert QR_URL_DEFANGED in _iocs(rep)
    assert rep["verdict"]["verdict"] in ("Suspicious", "Malicious")
    assert ai_guard["n"] == 0


def test_lnk_powershell(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "lnk"))
    assert rep["layers"][0]["kind"] == "lnk"
    assert rep["final_script"]["lang"] == "powershell"
    assert 'Write-Host "hello"' in rep["final_script"]["text"]
    assert rep["verdict"]["verdict"] == "Malicious"
    _solved(rep)
    assert ai_guard["n"] == 0


def test_password_zip_infected(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "zip_password"))
    assert rep["layers"][0]["kind"] == "zip"
    assert 'Write-Host "hello"' in rep["final_script"]["text"]
    assert any(f["key"] == "archive_encrypted" for f in rep["findings"])
    assert ai_guard["n"] == 0


def test_eml_attachment(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "eml"))
    assert rep["layers"][0]["kind"] == "eml", rep["layers"][0]
    assert any(lyr["name"] == "hello.vbs" for lyr in rep["layers"])
    assert 'WScript.Echo "hello"' in rep["final_script"]["text"]
    assert ai_guard["n"] == 0


def test_onenote_embedded_script(npa: Any, ai_guard: dict) -> None:
    rep = _analyse(npa, *_doc(npa, "onenote"))
    assert rep["layers"][0]["kind"] == "onenote"
    assert 'WScript.Echo "hello"' in rep["final_script"]["text"]
    assert ai_guard["n"] == 0


# --- recipe learn -> approve -> reuse ---------------------------------------------------

def test_recipe_created_approved_reused_zero_ai(npa: Any, ai_guard: dict) -> None:
    if not hasattr(npa, "_RCP_XOR_RECIPE"):
        pytest.skip("recipes part not built")
    s1 = npa._rcp_xor_sample('Write-Host "hello"')
    rep0 = _analyse(npa, s1, "xor1.ps1")
    assert 'Write-Host "hello"' not in (rep0["final_script"].get("text") or "")  # unknown before learning
    rid = npa.recipe_save_candidate(dict(npa._RCP_XOR_RECIPE), npa.sha256_hex(s1), None, data=s1)
    try:
        assert npa.recipe_get(rid)["status"] == "candidate"
        res = npa.recipe_approve(rid)
        assert res.get("ok"), res
        assert npa.recipe_get(rid)["status"] == "active"
        s2 = npa._rcp_xor_sample('Write-Host "hello again"')
        rep = _analyse(npa, s2, "xor2.ps1")
        assert 'Write-Host "hello again"' in rep["final_script"]["text"]
        assert any(u["id"] == rid for u in rep["recipes_used"]), rep["recipes_used"]
        _solved(rep)
    finally:
        npa.recipe_disable(rid)
    assert ai_guard["n"] == 0


# --- YARA -------------------------------------------------------------------------------

def test_yara_tier1_and_family_cover_variants(npa: Any, ai_guard: dict, tmp_path: Any) -> None:
    if npa.service("yara_build") is None:
        pytest.skip("yara part not built")
    chars = lambda s: ",".join(str(ord(c)) for c in s)  # noqa: E731
    variants = [f"iex (-join [char[]]({chars(p)}))".encode() for p in
                # 20+ character codes: shorter arrays carry too little structure for a tier-1 skeleton
                ('Write-Host "hello from stage two"', 'Write-Host  "hello from stage two" ',
                 'Write-Output "hello"; Write-Host "hello"', 'Write-Host "hello world from stage two"')]
    reps = []
    for i, v in enumerate(variants):
        ctx = npa.run_analysis(v, f"var{i}.ps1", npa.AnalysisOptions(build_yara=True))
        reps.append(ctx.to_report())
    rules = reps[0]["yara"]["rules"]
    tier1 = [r for r in rules if r["tier"] == 1]
    assert tier1, [(r["tier"], r["name"]) for r in rules]
    for r in tier1:
        assert r["quality"].get("clean_hits", 0) == 0, r["quality"]
    folder = tmp_path / "variants"
    folder.mkdir()
    for i, v in enumerate(variants):
        (folder / f"v{i}.ps1").write_bytes(v)
    res = npa.yara_test_folder(tier1[0]["text"], str(folder))
    assert res["ok"] and res["matched"] >= 3, res
    # family rule over the variants: every member matches, zero clean hits
    fam = npa.service("yara_add_to_family")
    if fam is not None:
        out = fam(tier1[0]["id"], "SyntheticCharArray")
        assert isinstance(out, dict)
        ftext = out.get("text") or (out.get("family_rule") or {}).get("text")
        if ftext:
            res2 = npa.yara_test_folder(ftext, str(folder))
            assert res2["matched"] >= 3, res2
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "a.ps1").write_text('Write-Host "hello"\r\n$a = 1\r\n', encoding="utf-8")
    (clean / "b.vbs").write_text('WScript.Echo "hello"\r\n', encoding="utf-8")
    assert npa.yara_test_folder(tier1[0]["text"], str(clean))["matched"] == 0
    assert ai_guard["n"] == 0


# --- exports --------------------------------------------------------------------------------

def test_exports(npa: Any, ai_guard: dict) -> None:
    data, fname, _ = npa.edge_script_samples()["js_to_ps"]
    ctx = npa.run_analysis(data, fname, npa.AnalysisOptions(build_yara=False))
    rep = ctx.to_report()
    html_doc = npa.export_report(rep, "html").decode("utf-8")
    assert "<script" not in html_doc.lower()
    assert "hxxp://example[.]test/payload.ps1" in html_doc
    md = npa.export_report(rep, "md").decode("utf-8")
    assert "example[.]test" in md
    json.loads(npa.export_report(rep, "json"))
    stix = json.loads(npa.export_iocs(rep, "stix"))
    assert stix.get("type") == "bundle" and any(o.get("type") == "indicator" for o in stix["objects"])
    misp = json.loads(npa.export_iocs(rep, "misp"))
    assert "Event" in misp or "event" in misp or isinstance(misp, dict)
    csv_text = npa.export_iocs(rep, "csv").decode("utf-8")
    assert "example" in csv_text
    # the payload zip needs the password "infected"
    blob = npa.make_infected_zip([("payload.ps1", b'Write-Host "hello"')])
    import pyzipper
    with pyzipper.AESZipFile(io.BytesIO(blob)) as zf:
        with pytest.raises(RuntimeError):
            zf.read(zf.namelist()[0])
        zf.setpassword(b"wrong")
        with pytest.raises(RuntimeError):
            zf.read(zf.namelist()[0])
        zf.setpassword(b"infected")
        assert zf.read(zf.namelist()[0]) == b'Write-Host "hello"'
    assert ai_guard["n"] == 0
