<div align="center">

# NP · NonPE Analyser

**Local, browser-based analysis, deobfuscation and YARA generation for non-PE malware.**
PowerShell · VBS/VBE · JS/JSE · BAT/CMD · HTA · WSF · VBA · XLM · Office · RTF · PDF · OneNote · LNK · EML/MSG · ISO · ZIP · QR phishing

`localhost only · samples never run on the host · AI off by default`

![Analyze page](docs/screenshots/analyze.png)

</div>

---

## What it does

Drop a sample in the browser. NonPE Analyser peels it layer by layer and gives you:

* **A verdict** (Malicious / Suspicious / Clean / Unknown) with a 0–100 score, confidence,
  family guess, ATT&CK mapping and a short **analyst-style justification**, for example:
  *"Batch dropper using Dosfuscation that decodes a base64 PowerShell EncodedCommand,
  which inflates a GZip payload and runs it with IEX in a hidden window, contacting 2
  network indicators."*
* **Every decoded layer**, as an interactive graph (technique and engine per step).
* **The final deobfuscated script**, beautified, with a diff against the original.
* **IOCs**: always defanged, each with its source ("Layer 3 PowerShell", "QR on page 1",
  "VBA Module1 line 23"). Export them as CSV, JSON, STIX 2.1 or MISP.
* **Dumped payloads** (PE/.NET/shellcode/archives/next-stage scripts) with hashes, imphash
  and ssdeep, downloadable only as `infected` zips.
* **Document intelligence**: VBA (with stomping and purging detection), hidden XLM sheets,
  remote template injection, Follina-style `ms-msdt:`, DDE, embedded OLE/Equation Editor
  objects, OneNote attachments, LNK displayed-vs-executed target spoofing, PDF
  JavaScript/OpenAction/Launch, incremental-update ("shadow") attacks, link text
  vs. target mismatches.
* **QR / quishing**: QR, Aztec, DataMatrix and PDF417 codes in images, rendered pages,
  vector-drawn, split, nested and text-art codes, each with phishing-trait classification.
* **Tiered YARA rules** for every malicious sample: obfuscation skeleton, decoded-layer
  behaviour, payload, and document container. Each rule is hardened against polymorphic
  variants and checked against a clean corpus before you see it.

![Report summary: verdict, justification and findings](docs/screenshots/report-summary.png)

![Final deobfuscated script](docs/screenshots/report-final.png)

### It gets better with use

When a layer uses an obfuscation that the local engines can't solve, you can re-run it
with AI assistance. The AI never computes the answer itself: it only points at the
decoder, key or array and proposes a small **recipe** in a validated op-DSL. The local
engine then runs, checks and saves it. Once you approve it, the next similar sample
decodes **locally with zero AI tokens**. Recipes and YARA rules are versioned,
regression-tested and shareable as packs.

## Quick start (Windows, 3 steps)

1. Install **Python 3.11, 3.12 or 3.13** from [python.org](https://www.python.org/downloads/windows/)
   and tick *"Add python.exe to PATH"*.
2. Double-click **`install.bat`**. It creates `.venv`, installs the pinned requirements
   (no admin rights, no C compiler) and prints the status of the optional tools.
3. Double-click **`start.bat`**. Your browser opens `http://127.0.0.1:8765`.

Linux/macOS: `./install.sh` then `./start.sh`.

> **Use an analysis VM.** Add the data folder (`%LOCALAPPDATA%\NonPE_Analyser`, or
> `~/.local/share/NonPE_Analyser`) as an antivirus exclusion. Samples are stored
> AES-wrapped, but your AV may still react to payload dumps or exports.

## Optional tools (detected automatically, never required)

| Tool | Adds | Install |
|---|---|---|
| Docker Desktop | Sandbox tier for PowerShell layers static analysis can't finish (`--network none`, read-only, non-root, all caps dropped) | [docker.com](https://www.docker.com/products/docker-desktop/) |
| Node.js + `cyberchef` | Automated CyberChef recipe steps | `npm install --prefix tools/cyberchef cyberchef` |
| Claude Code CLI | Claude as an AI provider (its own browser login) | [Claude Code setup](https://docs.claude.com/en/docs/claude-code/setup) |
| Ollama | Local offline LLM provider | [ollama.com](https://ollama.com/download) |
| Tesseract OCR | Lure-text OCR on rendered pages and images | [UB-Mannheim build](https://github.com/UB-Mannheim/tesseract/wiki) |
| LibreOffice | Render Office documents for QR/lure detection (sandbox only) | [libreoffice.org](https://www.libreoffice.org/download/) |
| ViperMonkey | Extra VBA emulation | [GitHub](https://github.com/decalage2/ViperMonkey) |
| Speakeasy | Shellcode API/URL extraction | `pip install speakeasy-emulator` |

Settings → *Optional tools* shows the status of each one and has a **Re-detect** button.

## AI providers (optional, off by default)

AI is opt-in **per analysis**. With it off, the tool makes **zero** provider calls.

| Provider | How you connect | Needs |
|---|---|---|
| **ChatGPT** | *Sign in with ChatGPT* in the browser | A ChatGPT Plus or Pro plan |
| **Claude** | Claude Code's own `claude auth login`; the tool runs `claude -p` headless with every tool disabled | Claude Code installed |
| **Gemini** | An AI Studio API key | A free key from [aistudio.google.com/apikey](https://aistudio.google.com/apikey) |
| OpenAI / Anthropic API | An API key | A paid API account |
| Ollama | Local, no account | Ollama running |

Keys are encrypted at rest (DPAPI on Windows), never logged, and never shown again after
saving. Account emails are masked in the UI by default, so screenshots stay clean.

## Safety model (short version, full version in [SECURITY.md](SECURITY.md))

* The server binds `127.0.0.1` only. It checks the Host header (against DNS rebinding),
  requires a per-launch token cookie, sends a strict CSP, and never sends CORS headers.
* **No sample is ever executed natively.** Scripts are decoded statically or emulated
  without side effects:
  * JavaScript runs in a V8 isolate with **no host bindings**, against mock WScript,
    ActiveX and Acrobat objects.
  * VBScript runs in our own interpreter, against mock objects.
  * XLM is emulated by XLMMacroDeobfuscator.
  * Batch is expanded in pure Python.
* PDF rendering and plugins run in isolated, memory- and time-capped child processes with
  sockets disabled. Docker is used only when you enable it for an analysis.
* **Extracted URLs are never fetched, resolved or visited.**
* AI output is untrusted. The AI proposes JSON, and the engine validates and runs it.
  Sample text is passed to the AI as delimited data, with known prompt-injection strings
  stripped. The verdict is computed from local findings only.
* The UI renders sample content as escaped text only: never `innerHTML`, never a live
  HTML preview. Images are re-encoded to PNG before display.

## Command line

```text
python NonPE_Analyser.py                          # start the web UI and open the browser
python NonPE_Analyser.py --setup                  # verify deps, detect optional tools
python NonPE_Analyser.py analyze <file> [--no-ai] [--out report.html|.md|.json]
python NonPE_Analyser.py deob <file> --recipe <id>   # local recipe only, zero AI
python NonPE_Analyser.py selftest                 # full regression suite
python NonPE_Analyser.py yara build|test|scan|export ...
python NonPE_Analyser.py export-recipes | import-recipes <zip>
python NonPE_Analyser.py mcp <binref|library|emulator>   # drive it from an MCP client
```

## How it is built

* **One shipped script**, `NonPE_Analyser.py`, generated from the readable parts in
  `src/` by `tools/build.py` (see [CONTRIBUTING.md](CONTRIBUTING.md)).
* Primary engine: [Binary Refinery](https://github.com/binref/refinery), plus our own
  PowerShell simplifier (AST-style constant folding and conservative variable tracing),
  batch expander (cmd's real expansion order), JS/VBS emulators, an obfuscator.io
  string-array resolver, oletools, XLMMacroDeobfuscator, pikepdf, PyMuPDF, zxing-cpp
  and yara-python / yara-x.
* The techniques draw on recent research, including:
  * PowerShell: Invoke-Deobfuscation (DSN 2022)
  * JavaScript: CASCADE (ICSE-SEIP 2026), JsDeObsBench (CCS 2025)
  * LLM deobfuscation: Patsakis et al. (2024)
  * YARA: yarGen and AutoYara-style goodware filtering
  * PDF: Shadow Attacks (NDSS 2021)
  * QR: recent quishing-evasion reports

  Full citations are in [`dev/RESEARCH.md`](dev/RESEARCH.md).
* Tests: the `selftest` suite and pytest + Playwright UI tests use **only benign
  synthetic samples** generated in code. CI runs on Windows and Ubuntu.

## FAQ

**My antivirus deleted something / blocked the install.** Add the data folder (and the
repo folder) as an exclusion inside your analysis VM. Samples at rest are AES-zipped
with the password `infected`.

**"Docker not detected".** The sandbox tier is optional. Install Docker Desktop, start
it, then click *Re-detect* in Settings. Everything else works without it.

**Port 8765 is already in use.** The tool moves to the next free port and prints it. You
can also run `start.bat --port 9000`.

**Does it upload my samples anywhere?** No. Everything runs on `127.0.0.1`. With AI
enabled, only a compact *feature digest* of a layer is sent to the provider you chose,
never the full sample when it is large.

**Can I share recipes and rules?** Yes: export a recipe pack or a YARA rule pack from
the Recipes or YARA Rules page and import it on another machine. Imported items arrive
as *candidates* and need your approval.

## License

[MIT](LICENSE). Third-party components keep their own licenses: see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Note in particular that PyMuPDF is
AGPL-3.0 or commercial.
