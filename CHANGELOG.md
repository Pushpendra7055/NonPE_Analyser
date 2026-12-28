# Changelog

All notable changes to NonPE Analyser are documented here (Keep a Changelog format,
semantic versioning).

## [1.1.2] - 2026-12-28
### Fixed
- MSI samples get the family label "Generic Windows Installer (MSI) dropper".
- URL IOCs are normalised (scheme and host lowercased), so `hTtPs://Host/x` is not listed twice.
- Very large padded scripts are faster (19 MB sample: 170 s to 112 s): VBScript comment
  padding is skipped by behaviour rules and huge literals are scanned at their edges only.

## [1.1.1] - 2026-12-28
### Changed
- Windows only for now: Linux/macOS code paths, `install.sh`/`start.sh` and the Ubuntu CI jobs
  were removed; the CLI exits with a message on other platforms.

## [1.1.0] - 2026-12-28
### Fixed detection gaps found on a second batch of 18 real samples
Static, AI off, nothing executed. Verdicts on the batch went from 3/18 to 18/18 correct.
- PowerShell: numeric-array character loops (`[char]([int64]$a[$i]+K)`, `-bxor`, any names)
  are folded and inlined; new `ps-word-dict` engine decodes 16-word (nibble) and 256-word
  dictionary encodings; `ScriptBlock` creation via `CreateDelegate`/`GetMethod('Create')` is
  dynamic execution.
- VBScript emulator: virtual clock (`Sleep` advances `Timer`/`Now`), realistic WMI results
  (process list, computer system, AV, disks) with simple WHERE filtering, `GetRef`,
  `Shell.Application` zip extraction, faster tokenizing of padded scripts; static fallbacks for
  XOR-with-difference-key arrays and filler-string stripping.
- JScript emulator: WSH `Error(number, description)` semantics; parent globals are replayed for
  eval'd stages; garbage evals of decrypted fake responses are dropped; runtime-fetched next
  stages are marked as remote, not undecoded.
- Documents: Windows Installer (MSI/MSP/MST) parser with custom-action decoding, Binary/CAB
  extraction and MSI findings; cabinet extractor (stored/MSZIP); VBA that builds a hidden
  Excel 4.0 macro sheet is reconstructed and emulated; localized XLM function names
  (IT/DE/FR/ES/PT); `Worksheet_*` handlers are event handlers, not auto-exec; cell hyperlinks are
  no longer macro network indicators.
- Triage: VBScript that embeds cmd text in string literals is no longer labelled Batch; .NET
  static calls and runtime-key crypto no longer count as unresolved obfuscation.
- Batch: `cmd /V/D/c` flags, single process command lines, `set /p ... <nul > f.vbs` drops.
- IOC: no dot-less hosts (`https://off`), XML namespace hosts dropped, certificate/CRL/DoH hosts
  suppressed for PE layers, compacting of very large texts.
- Verdict: new findings for in-memory shellcode execution, download-decrypt-execute, Add-Type
  P/Invoke, hidden console, fake GUI lure, `script:` moniker, anti-sandbox (T1497), artifact
  cleanup, staging in `C:\Users\Public`, portable Python runtime, dropper skeleton, RMM
  installer, download + LOLBin execute, script drops and executes a PE.
- Known limitations: very large padded scripts are still slow (~2.5 min for 19 MB); MSI samples
  get a generic family label.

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
