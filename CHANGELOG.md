# Changelog

All notable changes to NonPE Analyser are documented here (Keep a Changelog format,
semantic versioning).

## [1.0.0] - 2026-12-28
### Hardened against real-world samples (pre-release validation)
Validated on ~110 real in-the-wild non-PE samples (static, AI off, nothing executed); fixes:
- Detection: UTF-8 scripts with non-ASCII text/emoji and UTF-16LE JS no longer read as binary;
  FF FE "BOM trick" batch files decode as single-byte text; scripts with an appended binary
  payload (batch/HTA polyglots) are detected as scripts; code after multi-MB comment / here-string
  padding is found (head + tail sampling); lossless decoding of raw high-byte identifiers.
- Batch: `IF` branches with a known condition now really `call`/`goto`/`exit` (state-machine
  dispatchers); `%~z0` returns the script size (anti-analysis size checks); PowerShell launched
  through an unresolved interpreter path (`"%~$PATH:P" -noni -e ...`) is followed.
- PowerShell: offline decryption of inline-key AES-CBC loaders (payload appended after a marker
  in the dropper, or carried as a base64 here-string); `iex([Text.Encoding]::X.GetString(
  [Convert]::FromBase64String(...)))` stages; long random variable names no longer look like
  base64 blobs; simplifier time budget.
- JScript/VBScript: obfuscator.io resolver keeps tokens apart (`return![]`); emulator
  captures (process launches, downloads, file drops) feed the verdict; static decodes that lose
  behaviour are re-checked by emulation; VBScript that reads its own source
  (`WScript.ScriptFullName`) is emulated correctly.
- Java: JAR/.class constant-pool strings and Java behaviour findings.
- Verdict: encrypted-loader and `AppDomain.Load` reflective-loading findings; whole-analysis
  time budget (`analysis_budget_s`).
- Known limitation: payloads reassembled from batch environment variables by a PowerShell
  `Get-ChildItem env:` XOR loop are reported as Suspicious, not fully decoded.
### Added
- First release: single-script, localhost-only analyser for non-PE malware (scripts,
  Office/RTF/PDF/OneNote documents, LNK/EML/MSG/ISO/ZIP containers, QR/link phishing).
- Layered deobfuscation pipeline (Binary Refinery, PowerShell simplifier, batch expander,
  JS V8 isolate and VBScript emulators, optional CyberChef and Docker sandbox).
- Self-improving recipe library (18 built-in recipes, candidate → active approval with
  regression gate, isolated plugins).
- Tiered YARA rule generation with randomizable-token lint, clean-corpus quality gate
  and family rules.
- Optional AI providers (Sign in with ChatGPT, Claude Code CLI, Gemini key, OpenAI /
  Anthropic API keys, Ollama), off by default.
- Browser UI, CLI, MCP server mode, exports (HTML/MD/JSON, IOC CSV/JSON/STIX 2.1/MISP).
