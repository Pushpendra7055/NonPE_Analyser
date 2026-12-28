# Contributing to NonPE Analyser

Thanks for helping. Please read `SECURITY.md` first. **Never commit or attach real
malware**: every test and golden file must be a *benign synthetic* sample (for example
an obfuscated `Write-Host "hello"`), and every URL must be defanged or under `example.test`.

## Code layout

The shipped tool is one file, `NonPE_Analyser.py`, which is **generated** from the
parts in `src/NN_*.py`:

```bash
python tools/build.py            # rebuild NonPE_Analyser.py from src/
python NonPE_Analyser.py selftest
```

Never edit `NonPE_Analyser.py` by hand: CI rebuilds it and fails on any difference.
Parts never import each other. They plug into the registry in `src/00_core.py`
(`@engine`, `@extractor`, `@detector`, `@finding_rule`, `@ingest_hook`, `@post_hook`,
`@command`, `@selftest`, `provide()/service()`). `dev/CONTRACT.md` documents the
services, the pipeline semantics and the report shape.

Before opening a pull request:

```bash
python tools/build.py
python -m ruff check NonPE_Analyser.py --select E9,F
python NonPE_Analyser.py selftest
python -m pytest tests -q
```

New dependencies must be pinned with `==`, ship Windows wheels for CPython 3.11–3.13,
need no C compiler, and be added to `THIRD_PARTY_NOTICES.md`.

## Writing a recipe

A recipe teaches the local engine one obfuscation technique, so the next sample that
uses it decodes with zero AI tokens.

1. Create `builtin_recipes/<id>/` (or export a learned recipe from the Recipes page).
2. Write `recipe.json` in the shape described in `dev/CONTRACT.md`:
   * `fingerprint`: match the obfuscator's **structure**, never its random identifiers.
     Use bounded quantifiers (`{1,40}`), never nested `+`/`*`, and keep literal atoms of
     at least 4 characters. You can also reference stable triage fingerprint ids
     (listed at the top of `src/20_triage.py`).
   * `steps`: an ordered list of op-DSL steps (`b64`, `gunzip`, `xor`, `regex_extract`,
     `binref`, `ps_simplify`, `bat_expand`, `js_emulate`, `vbs_emulate`, `cyberchef`, …).
     Ops are pure; the engine validates them before running.
   * Detection-only recipes (`"type": "detection"`) use `doc_all`/`doc_any` regexes
     over flattened document facts (`macros.stomped=true`, `links.target=…`) with
     `combine: any|all`.
3. Write `SKILL.md`: what the technique is, how to recognise it, and its pitfalls. It is
   also given to the AI as context when a near-variant appears.
4. Add golden tests in `tests/`: at least one positive case (`.in` → `.out`) and one
   negative `{"match": false}` case. Both must be benign and defanged.
5. Validate and test:
   ```bash
   python NonPE_Analyser.py recipes validate
   python NonPE_Analyser.py selftest --area recipes
   ```

Optional `plugin.py` code must define `decode(data: bytes) -> bytes`, pass the AST
allow-list (no `os`, `subprocess`, `socket`, `ctypes`, `importlib`, `eval`, `exec`,
`open`, dunder access), and is only ever run in an isolated child process or the Docker
sandbox, after analyst approval.

## Reporting issues

Describe the technique and attach a **benign** reproduction (re-create the obfuscation
around a harmless payload). Report security problems privately as described in
`SECURITY.md`.
