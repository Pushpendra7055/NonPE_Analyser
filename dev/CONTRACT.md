# Build contract for parallel agents (developer doc)

Read `SPEC.md` (the product spec) and `src/00_core.py` (core model + registry) first.

## How the single script is produced

* All code lives in `src/NN_name.py` parts. `tools/build.py` concatenates them in
  numeric order into `NonPE_Analyser.py` (the only shipped script). **Never edit
  `NonPE_Analyser.py` directly.** Never edit another agent's part; if you need
  something from another area, call it through a *service* (below) and handle
  `service(name) is None` gracefully.
* Parts are plain module-level code that run after 00_core: every name defined
  in 00_core (REG, decorators, dataclasses, helpers, LIMITS, stdlib imports) is
  in scope. Do not `import` other parts. Do stdlib/3rd-party imports at the top
  of your part (stdlib) or lazily inside functions via `optional_import("mod")`
  (third-party) so a missing library degrades to "unavailable".
* Prefix private helpers with an area prefix to avoid name clashes in the one
  file (e.g. `_ps_tokenize`, `_pdf_streams`, `_yara_lint`). Public functions
  get docstrings and type hints. Keep it ruff-clean
  (`.venv/Scripts/ruff check NonPE_Analyser.py --select E9,F`).
* Partial build for your own testing (doesn't disturb others):
  `.venv/Scripts/python tools/build.py --parts 10,20,30 --out ../scratch/<you>/npa.py`
  then `.venv/Scripts/python ../scratch/<you>/npa.py selftest --area <area>`.
  (00, 05 and 99 are always included.) Use a scratch folder outside the repo or
  `build/<agent>/` inside it (gitignored).
* Tests: register self-tests with `@selftest("...", area="<area>")`; they must
  generate their own **benign synthetic** samples in memory (never real
  malware, never network). Extra pytest files may go in `tests/test_<area>.py`;
  `tests/conftest.py` (owned by the web agent; create a minimal one if absent)
  loads the built script as module `npa`.
* Python: `.venv/Scripts/python` (3.12, all core + dev + optional deps already
  installed, incl. pytest, ruff, playwright+chromium). Do not add dependencies
  without listing them in your final report (must be pinned + have Windows
  wheels for 3.11-3.13 + no C compiler).
* Safety rules (SPEC §3) are absolute: never run wscript/cscript/powershell/
  pwsh/cmd/mshta/Office on sample content; no subprocess receives sample
  content except `run_isolated(...)` children of our own script and the Docker
  sandbox; never fetch/resolve extracted URLs.

## Part numbers and owners

| part | owner agent | section banner(s) |
|---|---|---|
| 00_core, 05_setup, 99_cli | coordinator | CONFIG, SETUP, CLI |
| 10_storage, 20_triage, 30_pipeline, 60_ioc, 65_verdict, 66_export | **pipeline** | STORAGE, TRIAGE, ENGINES (pipeline), IOC, VERDICT |
| 31_binref, 32_cyberchef, 40_deob_ps, 41_deob_bat, 45_beautify | **scripts** | ENGINES, DEOBFUSCATORS |
| 50_emu_js, 51_emu_vbs, 52_carve, 55_sandbox | **emulators** | EMULATORS, SANDBOX |
| 70_office, 71_containers | **documents** | DOCUMENTS |
| 72_pdf, 73_qr | **pdfqr** | DOCUMENTS (PDF), QR |
| 80_recipes + `builtin_recipes/` | **recipes** | RECIPES |
| 82_yara | **yara** | YARA |
| 84_ai, 88_mcp | **ai** | AI PROVIDERS, MCP |
| 90_webapi, 95_frontend + `vendor/` + `tests/conftest.py`, `tests/test_ui_*.py` | **web** | WEB API, FRONTEND |

## Kinds and languages

Use the strings in `FILE_KINDS` / `SCRIPT_LANGS` (00_core). A script layer has
`kind="script"` and `lang` in SCRIPT_LANGS. `TERMINAL_KINDS` stop the loop.

## Pipeline semantics (implemented by **pipeline**, relied on by everyone)

`run_analysis` creates layer 0 from the sample, then processes a work queue:

1. **triage** the layer (`call("triage", data, name)` -> dict, stored in
   `layer.triage`; sets `layer.kind`/`layer.lang` unless the Child forced them).
2. **ingest hooks** (`REG.ingest_hooks`, e.g. YARA scanning).
3. **ioc extractors** on the layer.
4. If kind in TERMINAL_KINDS -> register payload, status `payload`, stop branch.
5. **extractors** for the layer kind/lang (documents, containers, PDF, QR,
   LNK…). Each returned Child becomes a child layer (recursion, depth+1). The
   layer status becomes `container` when extractors produced children.
6. For script layers: **engines** in tier order
   (binref, python, recipe, cyberchef, emulation, sandbox[only if
   options.sandbox], ai[only if ctx.ai_allowed()]); within a tier by priority.
   An engine returns `list[Child]` or None. The pipeline **validates** each
   Child (SPEC §5: parses as a script / entropy dropped / magic appears /
   printable ratio above threshold, and output != input); first engine whose
   output validates wins for that layer; its Children become child layers.
   Engines may return several children (e.g. JS emulator: each eval'd string).
   `Child.is_payload=True` -> dumped as payload (no further decoding unless it
   is a script). If no engine produces anything and the layer still looks
   obfuscated, status `unknown_obfuscation` (UI shows "re-run with AI").
7. Stop at `options.max_depth`, LIMITS, unchanged output, or terminal kind.

After the loop: finding rules → verdict + justification → final script
(deepest decoded script layer, beautified via `REG.beautifiers[lang]`) →
post hooks (YARA build, recipe learning) → storage save.

Every engine/extractor call is wrapped by the pipeline in try/except with
`ctx.audit_event(...)` and timing; engines should still never raise for
malformed input if they can avoid it. Engines must be **pure functions of the
layer** (no global state) and respect LIMITS.

Events (`ctx.emit`) the UI stepper relies on:
`stage` {name, status: running|done|error, detail, engine, ms},
`layer` {id, parent, kind, lang, technique, engine, status},
`finding` {key, title, severity}, `yara_match` {rule, tier, family, version},
`done` {verdict, score}, `error` {message}.

## Named services (provide(name) / service(name) / call(name))

Owner in brackets. Signatures are fixed; extra kwargs allowed with defaults.

**pipeline**
* `triage(data: bytes, filename: str = "") -> dict` keys: kind, lang,
  confidence, detail, encodings (list[str]), fingerprints (list[{"id","name","technique","count"}]),
  entropy, printable_ratio, obfuscated (bool), obfuscation_score (0..1), magic.
* `run_analysis(data: bytes, filename: str, options: AnalysisOptions, on_event=None, parent_id=None) -> AnalysisContext`
  (does NOT clean up ctx.workdir until saved; saves via storage).
* `analyze_child_document(ctx, data, name) -> dict` recursive embedded-object
  report (used by documents/pdf for embedded files when a full sub-analysis is
  wanted; else just return Children).
* `validate_child(parent: Layer, child: Child) -> tuple[bool, str]`.
* Storage: `store_save(ctx)`, `store_list(limit=50, offset=0, query=None) -> list[dict]`
  (rows: id, filename, verdict, score, mode, family, kind, lang, sha256, created),
  `store_get(analysis_id) -> dict|None` (report JSON), `store_delete(analysis_id) -> bool`,
  `store_search(q: str) -> list[dict]` (hash, IOC, technique, family, yara rule),
  `store_sample(analysis_id) -> bytes|None`, `store_payload(sha256) -> bytes|None`,
  `store_layer(analysis_id, layer_id) -> bytes|None`, `store_siblings(analysis_id) -> list[dict]`
  (other analyses sharing recipe/fingerprint/family, for YARA coverage),
  `store_all_samples() -> Iterator[tuple[str, bytes]]`, `store_stats() -> dict`
  (totals: analyses, tokens_used, tokens_saved).
  Samples/payloads/layers at rest are wrapped (AES zip `infected`) in the data folder.
* `export_report(report: dict, fmt: "html"|"md"|"json") -> bytes` (HTML export is
  a static, escaped, self-contained file with no scripts).
* `export_iocs(report: dict, fmt: "csv"|"json"|"stix"|"misp") -> bytes`.
* `extract_iocs_text(text: str, source: str) -> list[dict]` (type, value, source).
* `justify(ctx) -> str` local template justification.

**scripts**
* `binref_run(pipeline: str, data: bytes, timeout_s=10) -> bytes` run a binref
  pipeline in-process ("b64 | zl"); every unit name validated against
  `binref_units()`; raises ValueError on unknown units.
* `ps_simplify(text: str) -> str` (one fixed-point pass set), `bat_expand(text: str) -> str`,
  `beautify(text: str, lang: str) -> str`, `cyberchef_bake(recipe: list|str, data: bytes) -> bytes` (optional).

**emulators**
* `js_emulate(code: str, mode: "wsh"|"acrobat"|"browser" = "wsh", timeout_s=None) -> dict`
  keys: evals (list[str]), runs (list[str]), urls (list[str]), files (list[{"path","data_b64"}]),
  objects (list[str]), output (list[str]), error (str|None).
* `vbs_emulate(code: str, timeout_s=None) -> dict` same keys.
* `vbe_decode(text: str) -> str`, `jse_decode(text: str) -> str`.
* `js_resolve_strings(code: str) -> str` obfuscator.io string-array resolver (CASCADE-style; runs only the
  string array / rotate / fetcher prelude in a fresh isolate and inlines constant calls; unchanged on failure).
  Layer meta set by the emulators: `behaviour_consistent` (equal|superset|differs), `decode_confidence`,
  `environment_keyed`.
* `carve_payloads(data: bytes) -> list[dict]` (offset, size, filetype, data).
* `payload_hashes(data: bytes, filetype: str) -> dict` (imphash, ssdeep, tlsh) - used by
  `AnalysisContext.add_payload`.
* `sandbox_available() -> bool`, `sandbox_run_ps(text: str, timeout_s=None) -> dict`
  (same keys as js_emulate + payloads), `sandbox_build_images() -> list[dict]`.

**documents / pdfqr**: register extractors + finding rules; fill
`ctx.document[...]`:
* `structure`: list of {"path","type","size","note"}; `metadata`: dict;
  `encryption`: {"encrypted": bool, "method": str, "password_used": str|None};
  `lures`: list of {"type","detail","source"};
  `macros`: list of {"name","type": "vba"|"xlm","source_code","deobfuscated","triggers": [],
  "suspicious": [], "stomped": bool, "pcode": str|None, "layer_id": int|None};
  `links`: list of {"display","target","type","location","mismatch": bool};
  `dde`: list of {"field","location"}; `embedded`: list of {"name","type","size","sha256","source","layer_id"};
  `images`: list of {"id","source","width","height","png_b64"(thumbnail <=256px)};
  `qr`: list of {"image_id","bbox":[x,y,w,h],"format","value","value_defanged","class","traits": [],"source"};
  `pdf`: {"keywords": {name: count}, "anomalies": [], "js": [], "actions": [], "attachments": []}.
* pdfqr provides `render_pages(pdf_bytes, dpis=(110, 220)) -> list[dict]` (isolated child),
  `decode_barcodes(png_or_image_bytes) -> list[dict]`, `classify_qr_value(value) -> dict`,
  `reencode_png(image_bytes, max_side=1024) -> bytes`.
* documents provides `office_decrypt(data, password=None) -> tuple[bytes, str|None]`.

**recipes**
* registers an engine in tier `recipe` for `*` (matches active recipes by fingerprint, runs them).
* `recipe_list(status=None) -> list[dict]`, `recipe_get(id) -> dict|None`,
  `recipe_save_candidate(recipe: dict, sample_sha256: str, provider: str|None) -> str`,
  `recipe_approve(id) -> dict` (runs own test + full regression first; refuses on regression),
  `recipe_match(layer_or_text) -> list[dict]`, `recipe_run(recipe: dict, data: bytes) -> bytes|None`,
  `recipe_validate(recipe: dict) -> list[str]` (errors), `recipe_regression() -> dict`,
  `recipe_export() -> bytes` (zip), `recipe_import(blob: bytes) -> list[str]`,
  `plugin_check(source: str) -> list[str]` (AST violations), `recipe_disable(id)`, `recipe_update(id, recipe: dict) -> dict`.
* **op-DSL** (shared with the ai agent): a recipe's `steps` is a list of
  `{"op": <name>, ...args}`:
  `b64` {urlsafe?:bool}, `hex`, `decimal_array` {sep?:str}, `gunzip`, `inflate` {raw?:bool},
  `zlib`, `xor` {key?:str, key_hex?:str}, `rot` {n:int}, `reverse`, `replace` {old,new},
  `regex_extract` {pattern, group?:int, join?:str, all?:bool}, `regex_sub` {pattern, repl},
  `utf16le`, `strip_nulls`, `char_codes` {base?:10|16, offset?:int},
  `binref` {pipeline:str}, `vbe_decode`, `ps_simplify`, `bat_expand`, `js_emulate`,
  `vbs_emulate`, `plugin` {name:str}. Regexes are size-bounded; every op is pure.
  Recipe JSON: {"id","name","version","status":"candidate"|"active"|"disabled","tags":[],
  "languages":[], "fingerprint": {"regex_all":[], "regex_any":[], "min_entropy"?, "max_entropy"?,
  "min_size"?}, "steps":[...], "expect": {"kind"?, "lang"?, "contains"?: []},
  "technique": "human name", "provenance": {...}, "confidence": 0..1,
  "stats": {"hits","successes","tokens_saved"}}.

**yara**
* registers ingest hook (scan every layer with active rules → `ctx.yara["matches"]`, emits
  `yara_match`) and post hook (build tiered rule set when verdict is Malicious/Suspicious →
  `ctx.yara["rules"]`: list of {"id","name","tier":1..4,"scope","text","status","quality":{...},
  "removed":[{"item","reason"}],"weaknesses":[],"family":str|None,"version":int}).
* `yara_build(analysis_id_or_report) -> list[dict]`, `yara_test_folder(rule_text, folder) -> dict`,
  `yara_scan_folder(folder, layers=False) -> dict`, `yara_list(filters: dict|None) -> list[dict]`,
  `yara_get(rule_id) -> dict|None`, `yara_approve(rule_id) -> dict`, `yara_disable(rule_id)`,
  `yara_export(tiers=None, status="active") -> str`, `yara_import(text: str, source: str, license: str) -> dict`,
  `yara_add_to_family(rule_id, family: str) -> dict`,
  `yara_refine_context(rule_id) -> dict` (what the AI may see) and
  `yara_refine_apply(rule_id, ai_json: dict) -> dict` (engine rebuilds + re-gates; keeps old on failure).

**ai** (everything is a no-op / unavailable when AI is off; **zero provider calls when
`ctx.ai_allowed()` is False** — tests assert this)
* registers an engine in tier `ai` for `*` (feature digest → propose recipe JSON →
  `recipe_validate` + `recipe_run` → validate → `recipe_save_candidate`; ≤3 retries, cache
  by layer hash; updates `ctx.ai_usage`, `ctx.ai_provider_used`, `ctx.recipe_created`).
* `ai_providers() -> list[dict]` ({id, name, connected, account (masked unless asked), method,
  needs_cli, available, note}), `ai_connected() -> list[str]`,
  `ai_login_start(provider) -> dict` (flow id, url), `ai_login_status(flow_id) -> dict`
  (state: waiting|success|timeout|cancelled|error), `ai_login_cancel(flow_id)`, `ai_logout(provider)`,
  `ai_test(provider) -> dict`, `ai_set_key(provider, key)`, `ai_set_default(provider)`,
  `ai_complete(provider, system: str, data: str, purpose: str, ctx=None) -> dict` (text, tokens_in,
  tokens_out), `ai_polish_justification(ctx)`, `ai_refine_yara(rule_id, provider) -> dict`,
  `feature_digest(text: str) -> dict`.

**web**
* `serve(port=None, open_browser=True) -> int`, job queue (thread pool) calling `run_analysis`.

## Shared synthetic sample conventions

Benign payloads only: `Write-Host "hello"`, `WScript.Echo "hello"`, `echo hello`,
`MsgBox "hello"`, `app.alert('test')`, URLs under `example.test` / `login.example.test`.
