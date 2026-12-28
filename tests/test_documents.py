"""DOCUMENTS area tests: builds a partial script (core + 70/71) and runs its selftests.

All samples are benign and generated in memory by the selftests themselves.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def docs_mod(tmp_path_factory: pytest.TempPathFactory):
    out = tmp_path_factory.mktemp("docs") / "npa_docs.py"
    subprocess.run([sys.executable, str(ROOT / "tools" / "build.py"), "--parts", "70,71", "--out", str(out)],
                   check=True, capture_output=True)
    spec = importlib.util.spec_from_file_location("npa_docs", out)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["npa_docs"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_documents_selftests(docs_mod, tmp_path, monkeypatch):
    monkeypatch.setenv("NPA_DATA_DIR", str(tmp_path))
    docs_mod.reset_config_cache()
    passed, failed, failures = docs_mod.run_selftests("documents", verbose=False)
    assert failed == 0, "\n".join(failures)
    assert passed >= 14


def test_office_decrypt_plain_passthrough(docs_mod):
    docx = docs_mod._doc_test_docx("<w:p/>")
    assert docs_mod.office_decrypt(docx) == (docx, None)


def test_link_mismatch_rules(docs_mod):
    mm = docs_mod._doc_link_mismatch
    assert mm("https://bank.test/login", "http://evil.example.test/") is True
    assert mm("www.example.test", "https://example.test/a") is False
    assert mm("Click here", "http://example.test/") is False
