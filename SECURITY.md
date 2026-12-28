# Security policy and threat model — NonPE Analyser

NonPE Analyser handles **live malware samples**. This document describes what the tool
defends against, how, and what remains the analyst's responsibility.

> **Run it inside a dedicated analysis VM.** Add the data folder
> (`%LOCALAPPDATA%\NonPE_Analyser` on Windows, `~/.local/share/NonPE_Analyser` elsewhere)
> as an antivirus exclusion, or your AV may delete stored samples.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository (Security → Advisories)
instead of a public issue. Include a benign reproduction, never a live sample.

## Assets

| Asset | Why it matters |
|---|---|
| Analyst host | Must never be infected by a sample being analysed |
| Analyst browser session | Must never render or run sample content |
| AI credentials / API keys | Must never leak (logs, UI, reports, screenshots) |
| Sample corpus, reports | Confidential; may contain victim data |
| Third parties | Extracted C2/phishing URLs must never be contacted |

## Threats and mitigations

### T1 — A sample executes on the host
* No code path passes sample content to `wscript`, `cscript`, `powershell`, `pwsh`,
  `cmd`, `mshta`, Office, Acrobat or any viewer. No `subprocess` call receives sample
  content, except:
  * isolated children of **this script** (`run_isolated`: PDF page rendering,
    recipe plugins) with a sanitised environment, an empty temp working folder, a memory
    cap (Windows Job Object / POSIX `RLIMIT_AS`), a timeout, and sockets disabled in-process;
  * the optional **Docker sandbox** (`--network none`, read-only rootfs, non-root,
    `--cap-drop ALL`, seccomp, `no-new-privileges`, CPU/memory/pids/time limits,
    tmpfs, destroyed after every job), off unless Docker is detected **and** the analyst
    enables it for that analysis.
* Scripts are decoded statically (Binary Refinery, our PowerShell simplifier, our batch
  expander) or emulated **side-effect free**:
  * JavaScript runs in an embedded V8 isolate (mini-racer) with **no host bindings**. Every
    WScript/ActiveX/Acrobat object is a JavaScript mock that only records calls.
  * VBScript/VBA run in our own Python interpreter whose objects are mocks.
  * XLM uses XLMMacroDeobfuscator (no Excel).
* Shellcode is never run natively; Speakeasy (optional) emulates it for API/URL extraction.

### T2 — Parser exploitation / resource exhaustion (zip bombs, nested objects)
* Size, recursion, nesting, layer-count, archive-member and decompression limits
  (`LIMITS` in the script). Compression-ratio checks on archives.
* Rendering (PyMuPDF) only in the isolated child, with a timeout and memory cap.
* Regexes run on bounded input; generated YARA rules are checked for slow patterns.

### T3 — The browser UI as an attack surface
* The server binds **127.0.0.1 only**. Requests whose `Host` header is not loopback are
  rejected (DNS-rebinding protection).
* A random per-launch access token is exchanged for an `HttpOnly; SameSite=Strict` cookie.
  State-changing requests must also be same-origin. No CORS headers are ever sent.
* Strict Content-Security-Policy (`default-src 'none'`, scripts and styles only from
  `'self'`, no inline script), `nosniff`, `no-referrer`, `frame-ancestors 'none'`.
* Sample content is rendered **as escaped text only** (DOM `textContent`). There is never
  `innerHTML` with data, and never a live HTA/HTML/SVG preview. Embedded images are
  re-encoded to PNG server-side before display.
* Payloads are downloadable only as AES zips with the password `infected`.

### T4 — Contacting attacker infrastructure
* Extracted URLs, domains and IPs are **IOCs only**. There are no fetches, HEAD requests,
  DNS lookups or screenshots. They are displayed defanged.
* Sandbox containers have no network. JavaScript/VBScript HTTP objects return fake responses.

### T5 — Malicious AI output / prompt injection
* AI is **off by default** and opt-in per analysis. With AI off, the pipeline makes zero
  provider calls (asserted by tests).
* The AI never executes anything. It proposes recipes as strict JSON in a small,
  validated op-DSL that our engine runs. Plugin code (optional) must pass an AST
  allow-list (no `os`, `subprocess`, `socket`, `ctypes`, `importlib`, `eval`, `exec`,
  `__import__`, file I/O, dunder access). It runs isolated, and it needs analyst approval
  before it becomes active.
* Sample-derived text is always sent as delimited, quoted **data**, never as instructions.
  The Claude Code provider runs headless with every tool, MCP server and slash command
  disabled, in an empty temp folder.
* AI-proposed recipes and YARA refinements are only *candidates*. They pass the
  validation, regression and quality gates, plus analyst approval, before becoming active.

### T6 — Credential leakage
* API keys and OAuth tokens are encrypted at rest (DPAPI on Windows, `0600` files on
  POSIX) or read from environment variables. They are never logged and never shown again
  after saving. Claude Code tokens are never seen by the app.
* Logs pass through a redaction filter. The UI masks account emails by default.

### T7 — Host AV deleting or quarantining samples
* Samples, layers and payloads are stored wrapped in AES zips, so AV does not trigger on
  them at rest. Add the data folder as an exclusion anyway.

## Out of scope / residual risk
* A vulnerability in a parsing library (oletools, pikepdf, PyMuPDF, V8, …) triggered by a
  crafted sample. This is the reason for the analysis-VM recommendation.
* Windows has no per-process network block without admin rights. Isolated children
  disable sockets in-process, which stops our own code but not a native exploit.
* The Docker sandbox is only as strong as the local Docker installation.
