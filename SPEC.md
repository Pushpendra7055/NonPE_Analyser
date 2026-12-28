# NonPE Analyser — Full Build Specification (build from scratch)

> Reference project (owner's own, reuse its code freely): https://github.com/Pushpendra7055/IDA_AI_Malware_Analyst
> Local copy: `..\IDA_AI_Malware_Analyst\ida_ai_malware_analyst\ida_ai_malware_analyst_plugin\` (llm/*, core/keystore.py, analysis/yara_rule.py, analysis/yara_harden.py, core/yara_tool.py) and `..\IDA_AI_Malware_Analyst\ida_ai_malware_analyst\prompts\yara_refine.md`.

---

## 1. Goal

Build **NonPE Analyser**: a local, browser-based tool for malware analysts. It analyses, deobfuscates and decodes **non-PE malware**:
- single-stage and multi-stage scripts: PowerShell, VBS/VBE, JS/JSE, BAT/CMD, HTA, WSF, VBA macros, Excel 4.0 (XLM) macros
- documents: Word, Excel, PowerPoint, RTF, PDF, OneNote
- containers: LNK, EML/MSG, ISO/IMG, ZIP (including password-protected ones)
- link and QR-code phishing inside documents and images

It also builds **tiered YARA rules** for each malicious sample, hardened to cover that sample's polymorphic and metamorphic variants (section 11A).

For every sample it produces:
- a verdict with a **short analyst-style justification paragraph**
- IOCs
- every decoded layer
- the dumped final payload(s)
- the **final deobfuscated, beautified script**, on its own tab

The primary engine is **Binary Refinery (binref)** plus our own deobfuscators. **Local-only analysis is the default.** AI is optional and opt-in per analysis. When AI solves a new obfuscation, the solution is saved as a **local recipe**, so the next similar sample decodes locally with **zero AI tokens**. The tool improves itself over time.

## 2. Delivery & packaging (hard requirements)

- **One Python script: `NonPE_Analyser.py`.** All application code lives in this one file, with clear section banners: CONFIG, SETUP, STORAGE, TRIAGE, ENGINES, DEOBFUSCATORS, EMULATORS, DOCUMENTS, QR, SANDBOX, IOC, VERDICT, RECIPES, AI PROVIDERS, MCP, WEB API, FRONTEND, CLI.
- The frontend (HTML/CSS/JS) is **embedded in the script as a string**. Front-end libraries (code viewer, graph library) are vendored into `vendor/` and verified with SHA256. There are **no CDN calls at runtime**, so the tool works offline.
- Python 3.11–3.13. No exe or PyInstaller build is needed.
- **Localhost only:** the server binds to `127.0.0.1:8765`, and the browser opens automatically.
- Repository files besides the script:
  - `requirements.txt`: core dependencies, pinned with `==`, Windows wheels only, no C compiler needed.
  - `requirements-optional.txt`: OCR, LibreOffice integration and other extras.
  - `install.bat`, `start.bat`, `update.bat` for Windows, plus `install.sh` and `start.sh`.
  - `builtin_recipes/`, `vendor/`, `tests/`.
  - `README.md`, `SECURITY.md`, `LICENSE` (ask owner: MIT or Apache-2.0), `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.gitignore`.
  - `.github/workflows/` for CI.
- **Windows user experience:**
  1. Install Python.
  2. Double-click `install.bat`.
  3. Double-click `start.bat`.
  - No admin rights. Paths with spaces and non-English usernames must work.
  - `install.bat` checks for Python 3.11+ (using `py`, then `python`), creates `.venv`, installs the requirements, runs `NonPE_Analyser.py --setup`, prints a status table of optional tools, and pauses at the end so errors stay visible.
- **Portability rules:**
  - No absolute paths, usernames or drive letters.
  - Tools are found with `shutil.which` plus Settings.
  - Every third-party import is listed in the requirements files. Optional imports are lazy and wrapped in try/except, and the feature shows as **"unavailable"** in the UI instead of crashing.
- **Data folder:** `%LOCALAPPDATA%\NonPE_Analyser` on Windows, `~/.local/share/NonPE_Analyser` elsewhere, configurable. It contains `db.sqlite`, `samples/`, `payloads/`, `recipes/` (learned recipes), `reports/`, `logs/` and `config.json`.
  - It is never committed to git.
  - Samples are stored wrapped/encrypted so host AV doesn't delete them.
  - Built-in recipes ship in the repo. Learned recipes go in the data folder.
- **Optional components**, detected and never required: Docker (sandbox tier), Node.js + `cyberchef` npm (automated CyberChef), Claude Code CLI (Claude sign-in), Ollama, Tesseract (OCR), LibreOffice (rendering Office documents to images), ViperMonkey, Speakeasy (shellcode). Settings shows each one's status, an install link and a Re-detect button.

## 3. Safety model (non-negotiable)

1. **localhost only:** bind 127.0.0.1; reject non-loopback `Host` headers (DNS-rebinding protection); random per-launch access token in a cookie; strict CSP, no CORS.
2. **Never execute a sample natively**, on the host or in the analyst's browser: never run wscript, cscript, powershell, pwsh, cmd, mshta, Office, Acrobat or any viewer. No `subprocess` call ever receives sample content outside the sandbox.
3. **Default tier, side-effect-free emulation inside the tool:**
   - **JS/JSE/WSF/HTA-JS and PDF JS:** run in an embedded QuickJS/V8 isolate with **no host bindings**. Mock `WScript`, `ActiveXObject` (WScript.Shell, Scripting.FileSystemObject, ADODB.Stream, MSXML2.XMLHTTP, Shell.Application) and the Acrobat APIs (`app`, `this`, `util`, `event`). Capture every eval, Function, Run, Exec, URL and file write as layers and IOCs. Enforce time and memory limits.
   - **VBS/VBE/VBA:** our own Python VBScript-subset interpreter covering Chr/ChrW/Asc/Mid/Left/Right/Replace/StrReverse/Split/Join/Xor, arithmetic, arrays, loops and functions. Hook Execute, ExecuteGlobal, Eval, Run, Shell and CreateObject. Use ViperMonkey if installed.
   - **XLM / Excel 4.0:** emulate with XLMMacroDeobfuscator, never real Excel.
   - **PowerShell:** deobfuscate statically: binref PowerShell deobfuscator first, then our simplifier (concat, `-f` format, `-replace`, `-join`, `[char]` arithmetic, FromBase64String, GZip/Deflate, `-EncodedCommand`, iex/Invoke unwrapping, backtick/case noise, SecureString with an inline key).
   - **BAT/CMD:** a pure-Python expansion engine for `set`, `%v:~x,y%`, `%v:a=b%`, `!delayed!`, `^`, `call` and `for /f` over literals. It never invokes cmd.exe.
4. **Sandbox tier (optional; Docker; off unless detected and enabled per analysis):** for layers static analysis can't finish, mostly PowerShell. Container rules: `--network none`, read-only rootfs, non-root, `--cap-drop ALL`, seccomp, no-new-privileges, CPU/mem/pids/time limits, tmpfs, destroyed after each job. pwsh runs with hooked `iex`/`Invoke-Expression`/`[ScriptBlock]::Create`/`Start-Process`/`Add-Type`; `[Reflection.Assembly]::Load` dumps the bytes as a payload; WebClient and `Invoke-WebRequest` capture the URL and return a fake response. `--setup` builds the images. The UI labels every layer produced in the sandbox.
5. **Shellcode:** Speakeasy (optional) for API/URL extraction only.
6. **Document rendering** (for QR/lure detection): PyMuPDF runs in an isolated child process with a timeout and memory cap, with no JS and no network. LibreOffice rendering is opt-in and only inside the Docker sandbox.
7. **Never fetch, visit or resolve any extracted URL or domain.** No HEAD requests, no DNS and no screenshots. URLs are IOCs only.
8. **AI output and AI-written code are untrusted:** the AI never executes anything; it **proposes** recipes as JSON, and our engine validates and runs them. Python plugin code must pass an AST allow-list: no os, subprocess, socket, ctypes, importlib, eval, exec, `__import__` or file I/O. Plugins run in Docker if available, otherwise in an isolated child process (`NonPE_Analyser.py run-plugin`) with a timeout, memory cap, no network, and stdin/stdout only. The analyst must approve a plugin before it becomes active. **Prompt-injection defence:** sample text is always passed as quoted data and never as instructions. The Claude Code provider runs with all tools disabled.
9. **Parser limits:** size, recursion and decompression limits against zip bombs, nested objects and huge streams.
10. **Output safety:** IOCs always displayed defanged. Payloads downloaded only as `password: infected` zips. Sample content rendered as escaped text only: never `innerHTML`, never a live HTA/HTML/SVG preview. Embedded images re-encoded to PNG server-side before display.
11. The README and the first-run screen recommend running inside an analysis VM and adding the data folder as an AV exclusion.

## 4. Supported inputs & triage

- File type detected by **magic bytes, not extension**: scripts PS1, PSM1, VBS, VBE, JS, JSE, WSF, HTA, BAT, CMD; Office OLE2 (.doc/.xls/.ppt), OOXML (.docx/.docm/.xlsx/.xlsm/.xlsb/.pptx/.pptm/.dotm/.xlam), Flat OPC/Word 2003 XML/SpreadsheetML, RTF; PDF, OneNote (.one), LNK, EML/MSG, ISO/IMG, ZIP/7z/RAR (where libraries allow).
- Input methods: drag-and-drop upload, "Paste script" tab, password-protected zips (default password `infected`).
- Encrypted Office files: try `VelvetSweatshop` first, then a user-supplied password (msoffcrypto-tool).
- **Triage output:** language, encodings (VBE `#@~^`, UTF-16LE, base64/hex/decimal arrays, `-EncodedCommand`), entropy and printable ratio, obfuscator fingerprints (Invoke-Obfuscation, javascript-obfuscator `_0x` arrays, Dosfuscation, `Chr()` chains, string reversal, XOR loops, inline AES/RC4/GZip, `-f` reordering, `-replace` chains).
- Use real binref units only. **List the installed units at setup and never invent unit names.** (Verified for binref 0.11.3: the deobfuscators are `dps1`, `djs`, `dvba`; batch: `bat`, `batev`, `batfs`; VBA: `vbapc`, `vbastr`, `vbamc`; XLM: `xlmdeobf`; extractors `xt*`; carvers `carve`, `carve-pe`, `carve-zip`, …; decoders `b64`, `zl`, … There is no `deob-ps1`.)

## 5. Analysis pipeline

```
ingest → unpack containers → triage → LOCAL recipe match
   ├─ match → run recipe → validate → next layer (loop)
   └─ no match:
        AI off → finish with local engines; mark layer "Unknown obfuscation — re-run with AI"
        AI on  → send compact feature digest → AI classifies + proposes recipe (JSON)
                 → validate in sandbox/emulator → save as CANDIDATE recipe → next layer
→ final payload(s) → IOC extraction → verdict + justification → report → learning step
```

- **Layer loop:** every output re-enters triage. Keep a layer graph: parent → child, technique, engine/recipe, hashes, timing. Stop when nothing changes, when a PE/DLL/.NET/shellcode is found, or at max depth (default 15).
- **Validation:** a layer counts as decoded only if it parses as a script, entropy dropped, magic bytes appear, or the printable ratio is above the threshold. AI output must be strict JSON, with at most 3 retries.
- **Engine priority:** 1. binref pipelines 2. our Python deobfuscators 3. learned recipes 4. CyberChef (optional) 5. emulation 6. Docker sandbox (optional).
- **Beautify the final script:** PowerShell token reformatter; jsbeautifier for JS; VBS/VBA indenter; BAT with one command per line and variables resolved; optional AI-assisted renaming of junk identifiers (cached, only when AI is on).
- **Payload dump:** carve PE/DLL/.NET/shellcode/archives/next-stage scripts. Record MD5/SHA1/SHA256, imphash, ssdeep/TLSH, file type and size. Store as `infected` zips.

## 6. Document analysis (Word / Excel / PowerPoint / RTF / OneNote)

Libraries: oletools (olevba, mraptor, oleid, oleobj, rtfobj, msodde), pcodedmp, XLMMacroDeobfuscator, msoffcrypto-tool, and the binref document/VBA units.

1. **VBA macros:** module source; auto-exec triggers (AutoOpen, Document_Open, Workbook_Open, Auto_Close…); suspicious keywords (Shell, CreateObject, URLDownloadToFile, CallByName, Environ, file writes); **VBA stomping detection** (compare p-code with source; if they differ, decompile the p-code and flag it). Every macro becomes a **child layer** in the deobfuscation pipeline.
2. **XLM macros:** hidden and very-hidden macro sheets; `Auto_Open` defined names; emulated formulas output as a layer.
3. **Links & external references:** hyperlinks (display text vs real target, flag mismatches); `_rels` external relationships (**remote template injection**, attachedTemplate, oleObject targets); protocol handlers such as `ms-msdt:` and `search-ms:` (Follina pattern); DDE/DDEAUTO fields, INCLUDEPICTURE/INCLUDETEXT; Excel web queries and data connections; UNC paths.
4. **Embedded objects:** OLE Package objects (EXE/JS/VBS/LNK/HTA with original filename); ActiveX; Equation Editor objects (flag CVE-2017-11882 / CVE-2018-0802 patterns); RTF objects, including obfuscated RTF headers; OneNote embedded files. Each embedded file is analysed **recursively**.
5. **Metadata:** author, last modified by, created/modified times, template, company, language.
6. **Lure indicators:** "Enable Content / Enable Editing" text or images; blurred-document lures; white or tiny font text; hidden sheets, rows or columns.

## 7. PDF analysis

Libraries: pikepdf and/or PyMuPDF, plus our own pdfid-style keyword scanner and the binref PDF units.

1. **Keyword/structure summary:** /JS, /JavaScript, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia, /XFA, /AcroForm, /SubmitForm, /URI, /GoToR, /ObjStm; anomalies: incremental updates, data after %%EOF, malformed xref.
2. **JavaScript:** extracted from OpenAction, AA, the names tree, annotations and XFA, then sent to the JS emulator as a child layer.
3. **Embedded files and attachments:** extracted, hashed, type-detected and analysed recursively.
4. **Links:** every URI/Launch/GoToR/SubmitForm target, with the visible text under the link rectangle next to the real target, plus a mismatch flag.
5. **Stream decoding:** Flate, ASCIIHex, ASCII85, LZW and RunLength; object streams expanded.

## 8. QR code & image phishing ("quishing")

1. **Image sources:** Office media folders and embedded OLE images; PDF image XObjects; **rendered PDF pages** at two resolutions (QR codes are often vector paths or split into pieces); Office documents rendered through LibreOffice only if the user opts in (sandbox only).
2. **Decoding:** zxing-cpp first, with OpenCV QRCodeDetector and pyzbar as fallbacks; preprocessing: grayscale, threshold, invert, scale, rotate; multiple codes per image; Aztec, DataMatrix, PDF417 too.
3. **Classify each decoded value** (URL, mailto, tel, wifi, text), defang it, and flag phishing traits: credential-harvest paths; URL shorteners and IP-literal hosts; punycode/homoglyph domains; brand names in a subdomain or path; open-redirect parameters (`url=`, `redirect=`, `next=`); the victim's email base64-encoded in the URL; random-looking domains; abused legitimate hosts (cloud storage, form builders, IPFS gateways).
4. **Optional OCR** (Tesseract) on rendered pages and images, for lure text (MFA, payroll, DocuSign, SharePoint, "scan to verify") and brand-impersonation keywords.

## 9. IOCs, verdict & justification

- **IOCs:** URLs, domains, IPs (v4/v6), emails, file paths, registry keys, mutexes, scheduled task names, user-agents; crypto wallets; Telegram/Discord/Pastebin-style C2 channels; hashes of dropped files; LOLBins used; ATT&CK technique IDs. Each IOC is deduplicated, defanged, and records its **source** (e.g. "Layer 3 PowerShell", "QR on page 1", "hyperlink in document.xml", "VBA Module1 line 23"). Export as CSV, JSON, STIX 2.1 and MISP JSON.
- **Verdict:** Malicious / Suspicious / Clean / Unknown, with a 0–100 score, a confidence value and a family guess. Scored findings, each with a severity: auto-exec macro + download/exec, remote template, DDE, embedded executable, PDF OpenAction + JS/Launch, QR to a credential-phishing URL, link text/target mismatch, hidden window, AMSI bypass, persistence, and so on.
- **Justification paragraph:** **3–5 analyst-readable sentences** describing behaviour: delivery → decoding chain → execution → network/persistence. Use human technique names. **Never** internal engine or recipe IDs. Example: *"Batch dropper using Dosfuscation that decodes a base64 PowerShell EncodedCommand, which inflates a GZip payload and runs it with IEX in a hidden window, contacting 2 network indicators."* Generated locally by templates. AI may polish the wording only when AI is on.
- **ATT&CK mapping**, e.g. T1059.001/.003/.005/.007, T1027, T1140, T1566.001/.002, T1204.002, T1221, T1559.002, T1137, T1218.

## 10. AI providers (optional, off by default) — copy the IDA plugin's approach

Port `ida_ai_malware_analyst_plugin/llm/*` and `core/keystore.py` inline into the single script.

| Provider | Method | CLI needed |
|---|---|---|
| **ChatGPT** (primary) | Native **"Sign in with ChatGPT"** browser OAuth, ChatGPT plan usage | No |
| **Claude** | Claude Code CLI's own browser login (`claude auth login`), then headless `claude -p` | Claude Code |
| **Gemini** | AI Studio **API key** | No |
| OpenAI / Anthropic API | API key (secondary) | No |
| Ollama | localhost, offline | Ollama |

1. **ChatGPT, ported from `llm/chatgpt.py`:** authorize at auth.openai.com with PKCE + state + nonce; scopes `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`; resource `https://api.openai.com/v1`; dynamic client registration (`dynamic_agent_client`, `ext_agent_host_id`, `agent_name_hint` = "NonPE Analyser"); loopback callback on 127.0.0.1:1455 falling back to a random port; verify the ID token against the JWKS; refuse login if `chatgpt.tokens.use.direct` wasn't granted; refresh tokens, revoke on logout, store with DPAPI on Windows and 0600 files on POSIX; cancel + timeout + copyable sign-in link fallback; inference rules exactly as the plugin (Responses API, store:false, streaming, unsupported params omitted, plan-limit errors handled). **Verify every endpoint and parameter against the current docs at developers.openai.com/siwc.** UI flow: Sign in with ChatGPT → browser opens → user approves → "Connected as <email>"; note Plus or Pro plan is needed.
2. **Claude, ported from `llm/claude_code_cli.py`:** locate `claude` (configured path, PATH, usual install locations). Login button runs `claude auth login` in its own window. Cache auth status. Each request runs headless `claude -p` with `--tools ""`, `--strict-mcp-config`, `--disable-slash-commands`, `--no-session-persistence`, in an empty temp working folder, prompt on stdin, system prompt in a temp file. Model aliases: opus/sonnet/haiku/fable. The app never sees or stores Claude tokens. If missing, show install instructions.
3. **Gemini, ported from `llm/gemini.py`:** key in the `x-goog-api-key` header, never the URL; fetch the model list; Test button; link to aistudio.google.com/apikey.
4. **API keys** stored as in `core/keystore.py` (encrypted at rest, or env var), never logged, never shown again after saving.
5. **AI is never a must-have.** When AI is off, the pipeline makes **zero** provider calls.
6. **Token economy:** compact **feature digest** (stats, top tokens, first/last N lines, suspected decoder routine, detected encodings), never the full large sample; cache AI answers by layer hash; show tokens used and tokens saved by local recipes, per analysis and in total.
7. **AI's job:** classify the obfuscation and propose a recipe as strict JSON (binref pipeline / op-DSL / optional plugin code), with expected output type and confidence. When polishing the justification or renaming identifiers, it sees only digests and local findings.
8. **Optional `mcp` subcommand** (`NonPE_Analyser.py mcp <binref|library|emulator>`). Tools: `list_units`, `run_pipeline`, `carve`, `extract_iocs`, `emulate_js`, `emulate_vbs`, `expand_bat`, `simplify_ps1`, `match_recipe`, `get_recipe`, `save_candidate`, `run_regression`. Data passed by SHA256 content ID. The built-in providers do NOT use MCP.

## 11. Recipe library (self-improving local engine)

Each recipe lives in `recipes/<id>/`: `recipe.json` (name, technique tags, languages/file types, fingerprint (regex/YARA-lite/feature thresholds), ordered steps (binref pipelines / op-DSL / plugin ref), version, provenance (sample SHA256, date, provider), confidence, stats (hits, success rate, tokens saved)); optional `plugin.py` (AST-checked, isolated); `SKILL.md` (technique notes, reused as AI context); `tests/` (defanged golden layer outputs).

Lifecycle: new recipes start as **candidate**; promoted to **active** only after passing their own test, the **full regression suite** with no regressions, and **analyst approval in the UI**. For a variant that partly fails, the AI receives the old recipe, its SKILL.md and the feature diff, and proposes a **v2 patch**. Local fingerprints are always tried before AI. Recipe packs import/export as zips.

**Built-in recipes (18):** PS `-EncodedCommand`; PS base64 + GZip + IEX; PS char-array / format-string; JS `_0x` string array; JS eval chain; VBE decode; VBS `Chr()` / Execute; VBA AutoOpen + Shell downloader; BAT substring obfuscation; BAT set/call chains; VBA stomping; XLM Auto_Open hidden sheet; remote template injection; DDEAUTO; Follina-style `ms-msdt`; PDF OpenAction JS; PDF/Office QR phishing; LNK with embedded PowerShell.

## 11A. YARA rules — one rule set per analysis, built to survive polymorphic and metamorphic variants

Port the principles of `analysis/yara_rule.py`, `analysis/yara_harden.py`, `core/yara_tool.py`, `prompts/yara_refine.md`: **"The AI proposes, the engine decides."** Every rule must match its sample and **never match a clean file**.

Every analysis ending **Malicious** or **Suspicious** generates a **tiered rule set**; every rule carries `meta: scope`.
1. **Tier 1 — Obfuscation skeleton (`scope = "file"`).** Structure of the obfuscator, not its random tokens (BAT dense `%name:~N,1%`; JS `_0x[0-9a-f]{4,6}` array + rotate fn; PS `[char]` arithmetic with `-join`, `-bxor` loops, FromBase64String + GzipStream/DeflateStream, backtick/case noise; VBS/VBA `Chr(N ± N)` chains, `StrReverse`/`Replace` chains, VBE `#@~^`; XLM `CHAR()` concat; Office external template rels). Bounded regexes, hex with wildcards/jumps, `nocase`/`wide`. Conditions: counts and density (`#a > 40`), combinations (`2 of ($tech*)`), magic, `filesize` bounds.
2. **Tier 2 — Behaviour on decoded layers (`scope = "decoded_layer"`).** Download cradle + IEX + hidden window, AMSI bypass, persistence, LOLBin chain, C2 URL path patterns, mutexes, author strings. NonPE Analyser scans **every layer** with these. Meta states it only matches deobfuscated content outside this tool (4104 logs, AMSI buffers, memory).
3. **Tier 3 — Payload (`scope = "payload"`).** Distinctive strings and wildcarded patterns from each dumped payload, hashes in meta.
4. **Tier 4 — Document container (`scope = "file"`, documents only).** OOXML + vbaProject.bin + auto-exec name + Shell/CreateObject; remote template or `ms-msdt` rel; DDEAUTO; PDF OpenAction + JS/Launch.

**Building (local, zero tokens):** candidates only from the sample and its layers. **Randomizable-token lint** rejects identifiers/variable/function names, random-looking literals, keys, base64 blobs, XOR constants, exact offsets, "obfuscator noise" → generalized into regex/wildcard form (e.g. `\$[a-z0-9_]{3,20}`). Discard generic content (common API names alone, Windows paths, format strings, UA strings). Regex performance check: no unbounded `.*`, minimum atom length, yara/yara-x slow-pattern warnings are failures.

**Quality gate (every rule, every time):** 1. compile with yara-python (yara-x optional). 2. must match the sample / relevant layers/payloads. 3. sibling coverage N/M (samples sharing recipe/fingerprint/family + "Test against folder"). 4. clean-corpus zero hits (Windows' own scripts under System32/WindowsPowerShell and Program Files\WindowsPowerShell, `.vbs/.js/.wsf/.bat/.cmd` under Windows/System32, Office templates; built-in benign synthetic corpus; optional goodware folder) — hitting strings removed and re-checked up to N rounds, rule withdrawn if all content occurs in clean files. 5. thin-rule guard (one string left → tighten or mark "weak"). 6. scan-time budget per rule. 7. show weaknesses, offer "Refine with AI" (AI on only).

**Family rules:** ≥2 samples in the same cluster (recipe, fingerprint or analyst label) → family rule of shared invariants with `N of them` tuned so every member matches; every new variant re-tests it; on miss propose v2 covering all members, through the full gate.

**AI role:** inputs current rule, quality results, weaknesses, candidates (sample text wrapped as data). AI may only remove items, choose more candidates from the engine list, suggest a generalized regex for a listed token, set the `N of` threshold, write name/description/tags. Never raw hex or free-form conditions. Engine rebuilds + re-gates; if it fails the previous rule stays.

**Library and scanning:** stored in `recipes/<id>/rules/` and `rules/families/`, versioned, status candidate/active, analyst approval. Links to recipe(s), source samples, test results. **At ingest all active rules scan the file and then every layer**; family hits shown early ("Matched family rule X v3, tier 2"). Export as rule pack (one `.yar` per tier or combined), naming `NPA_<Family>_<Technique>_<Tier>`, meta (author, date, version, scope, sha256 list, ATT&CK, description, analysis ID), tags. Optional import of public rule sets with license/source and a disable-list.

## 12. Browser UI

- **Design:** modern, clean, dark and light themes, responsive. No page-level horizontal scrolling at 1366×768 or 1920×1080. Long hashes truncated with ellipsis, copy button, full value on hover. Tables use word-break. Branding **"NonPE Analyser"** everywhere, "NP" logo initials. Header shows "localhost only · samples never run on the host".
- **Analyze (home) page:** tabs **Upload file** / **Paste script**; large drag-and-drop zone; after selection show file name, size, SHA256 and detected type icon; zip password field (default `infected`). Options: **[ ] Use AI assistance** (OFF by default, text *"Off: local-only analysis."*; when on a dropdown lists **only connected** providers; if none connected the toggle is disabled with a "Connect a provider" link to Settings); **[ ] Allow sandbox emulation** (enabled only if Docker detected; otherwise *"Docker not detected — static analysis and emulation only. Install Docker Desktop, then click Re-detect in Settings."*); **Max depth** slider (default 15); big **Analyze** button. Remember last choices in localStorage (try/catch). Fresh install defaults AI off. Below: recent-analyses table (name, verdict badge, mode badge **Local** / **AI-assisted (provider)**, family, language/type, short SHA256, date).
- **Live progress:** vertical stepper (Triage → Layer 1 → … → IOCs → Verdict) over SSE, spinner, timing, engine/recipe per step.
- **Report page:** header line 1 verdict badge, filename, mode badge; line 2 family, confidence, score, layer count, short SHA256 + copy; right-aligned buttons Export HTML / MD / JSON and **Delete** (separated, confirm). **Tabs** shown only when relevant, with count badges: 1 Summary (verdict card + justification, sample card); 2 IOCs (defanged sortable table, source column, copy, exports); 3 Layers (interactive stage graph, click node → input/output, technique, engine/recipe); 4 Final Script (beautified, read-only highlighted viewer, diff vs original, download); 5 Payloads (hashes, type, size, infected zip download); 6 Document (structure tree, metadata, encryption, lure indicators); 7 Macros (VBA/XLM original + deobfuscated, triggers, stomping flag); 8 Links (display vs target, type, location, mismatch badge); 9 QR / Images (thumbnail with QR bbox, decoded value defanged, traits, OCR lure text); 10 Embedded Objects (recursive child reports); 11 Recipe (used/created, Approve / Edit / Re-run / Run regression); 12 YARA (sub-tab per tier: rule viewer, quality panel (sample ✓, layers ✓, sibling N/M, clean hits 0, scan time), removed items + reason, weaknesses, buttons Copy, Download .yar, Test against folder, Refine with AI (AI on only), Approve, Add to family, family-rule card); 13 Audit (engine calls, AI prompt digests, tokens). Undecodable layer with AI off → "Unknown obfuscation — re-run with AI" one-click button.
- **Recipes page:** search/filter, status, versions, test status, in-browser editor, "Test against sample".
- **YARA Rules page:** browse/search/filter by family, tier, status; versions and diffs; coverage and clean-test history; Approve / Disable; export pack; import external sets; "Scan a folder with all active rules" (read-only).
- **Search page:** by hash, IOC, technique, family or YARA rule across all analyses.
- **Settings page:** AI provider cards (status dot, "Connected as …" with **"Hide account email"** option, masked by default; Login/Logout/Test/Set as default; API-key fields in collapsible "Use API key instead"); optional tools status with Re-detect; sandbox limits, data folder location and retention; AV exclusion help.
- **First-run wizard:** data folder, VM recommendation, AV exclusion, optional tools status. AI stays off.

## 13. CLI (same script)

```
python NonPE_Analyser.py                     # start web UI (default) and open browser
python NonPE_Analyser.py --setup             # verify deps, vendor assets, detect optional tools, build Docker images if present
python NonPE_Analyser.py analyze <file> [--no-ai] [--out report.html]
python NonPE_Analyser.py deob <file> --recipe <id>     # local recipe only, zero AI
python NonPE_Analyser.py mcp <binref|library|emulator>
python NonPE_Analyser.py run-plugin ...                # internal isolated runner
python NonPE_Analyser.py selftest                      # full regression suite
python NonPE_Analyser.py export-recipes | import-recipes <zip>
python NonPE_Analyser.py yara build <analysis-id>
python NonPE_Analyser.py yara test <rule.yar> <folder>
python NonPE_Analyser.py yara scan <folder> [--layers]
python NonPE_Analyser.py yara export [--tier ...] --out pack.yar
```

## 14. Code quality

Type hints, ruff-clean, docstrings on every public function. Section banners. Structured logs in `logs/`; secrets never logged. No global state leaking between analyses; each analysis is a job with its own temp folder. Job queue with a thread or process pool; concurrent analyses must not freeze the UI.

## 15. Tests & CI

- **Never download or commit real malware.** Benign synthetic samples generated by the suite: obfuscated `Write-Host "hello"` / `WScript.Echo "hello"` in every technique; docm with harmless MsgBox AutoOpen; xlsm with hidden XLM sheet evaluating to a dummy string; docx with external template rel to `hxxp://example[.]test`; PDF with OpenAction `app.alert('test')`; PDF and docx with a QR code for `https://login.example.test/verify`, plus a vector-drawn QR variant.
- **YARA tests:** ≥3 synthetic benign variants per technique (different identifiers, keys, split points, rewritten wrapper around `Write-Host "hello"`). Assert tier-1 rule from variant 1 matches all same-technique variants, tier-2 matches all decoded layers, family rule covers every variant, zero clean-corpus hits; lint rejects identifiers and keys; slow regexes rejected; failing AI refinement leaves the previous rule.
- Unit tests per deobfuscator and recipe, end-to-end pipeline tests, Playwright UI tests (AI toggle defaults off; AI-off makes zero provider calls (mocked, asserted); provider dropdown lists only connected providers; login modal states waiting/success/timeout/cancel; no horizontal overflow at both resolutions).
- All network/OAuth calls mocked. `selftest` must pass on Windows and Linux.
- **GitHub Actions:** windows-latest + ubuntu-latest, Python 3.11 and 3.12: checkout → install non-interactively → selftest → Playwright smoke. Tag-triggered release workflow builds a source zip with vendored assets.

## 16. GitHub release readiness

Thorough `.gitignore`. Secret scan (gitleaks or trufflehog) over full history, **reported to owner before any push. Never push.** README (banner, screenshots with emails masked, features, 3-step Windows quick start, optional tools table, AI sign-in explanation, safety model, FAQ: AV deleting samples, Docker not found, port in use). `THIRD_PARTY_NOTICES.md`. `CONTRIBUTING.md` (writing a recipe). Windows Sandbox manual checklist: copy repo without `.venv`/data → install.bat → start.bat → analyze a synthetic sample with AI off → selftest.

## 18. Ground rules

Verify real APIs before using them (list binref units, check `--help`, read OpenAI SIWC docs). Never invent names, flags or endpoints. Ask the owner before changing architecture, adding a non-pinned or non-Windows-wheel dependency, or breaking the single-script design. Never execute a sample outside section 3, never fetch extracted URLs, never download live malware, never push to GitHub.
