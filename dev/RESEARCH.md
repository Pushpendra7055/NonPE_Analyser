# NonPE Analyser: research survey and actionable changes (developer doc)

Survey date: 2026-12-27. Every source below was opened, or found through search
with its title, authors and venue checked against the publisher or arXiv page.
Figures are as the authors report them. "Not verified" marks anything only
partly checked. No malware samples, malware datasets or malware URLs were
accessed.

---

## Part A: Sources by topic

### 1. PowerShell deobfuscation

1. **H. Chai, L. Ying, H. Duan, D. Zha. "Invoke-Deobfuscation: AST-Based and Semantics-Preserving Deobfuscation for PowerShell Scripts." IEEE/IFIP DSN 2022.**
   https://snowroll.github.io/papers/Invoke_Deobfuscation_DSN_2022.pdf (code: https://gitee.com/snowroll/invoke-deobfuscation)
   - *Recoverable nodes*: PipelineAst, UnaryExpressionAst, BinaryExpressionAst, ConvertExpressionAst, InvokeMemberExpressionAst and SubExpressionAst. The tool recovers them bottom-up in post-order and puts each result back **in place, typed**: a string comes back as `'123'`, a number as `123`, and an object is left as the original text.
   - *Variable tracing (Alg. 1)*: a symbol table holds each variable's value and scope. An assignment is recorded only if its right-hand side has no unknown variables. A variable used inside a loop or conditional is dropped. Scope depth changes at NamedBlock, If, While, For, ForEach and StatementBlock. `.($pshome[4]+$pshome[30]+'x')` resolves to `iex`. The tool accepts `-EncodedCommand` when `'-encodedcommand'.StartsWith(param.lower())`.
   - It renames random identifiers when the vowel ratio of all joined names falls outside 32–42%, or the letter ratio is below 10%.
   - Results:
     - On the 32 samples that had network behaviour, behaviour was consistent for 100%, against 25–37.5% for PSDecode, PowerDrive and PowerDecode.
     - Obfuscation score fell 46% on average, against 10.7–24% for the other tools.
     - Tools that return their input unchanged were counted as failures.
   - Caveat: it runs `ScriptBlock.Invoke()` on the recoverable pieces, so it is not emulation-free. We copy the node selection, tracing and typed in-place reconstruction, and replace Invoke with our own pure evaluator.
2. **R. Li, C. Zhang, H. Chai, L. Ying, H. Duan, J. Tao. "PowerPeeler: A Precise and General Dynamic Deobfuscation Method for PowerShell Scripts." ACM CCS 2024.** https://arxiv.org/abs/2406.04027
   - Instruments the PowerShell 7 runtime at instruction level. Expression-related AST nodes mark candidate fragments, and each fragment is replaced with its stringified runtime result.
   - On 1.7M real scripts: 95% deobfuscation correctness and over 97% semantic consistency. It beats five tools and GPT-4.
   - Shows where static analysis runs out, which justifies our optional Docker tier for what remains.
3. **G. M. Malandrone, G. Virdis, G. Giacinto, D. Maiorca. "PowerDecode: a PowerShell Script Decoder Dedicated to Malware Analysis." ITASEC 2021.** https://github.com/Malandrone/PowerDecode (GPL-3.0)
   - Uses regex-located layers, overrides iex to capture each layer, and handles reorder, reverse, replace, Base64 and ASCII.
   - It is a baseline, and the DSN'22 paper shows how imprecise it is. Use it for its list of techniques, not its code.
4. **Z. Li et al. "Effective and Light-Weight Deobfuscation and Semantic-Aware Attack Detection for PowerShell Scripts." ACM CCS 2019.** https://users.cs.northwestern.edu/~ychen/Papers/CCS19.pdf
   - Subtree-level, emulation-based recovery. It is the landmark that both later papers measure against.
   - DSN'22 shows a pitfall: rewriting `New-Object Net.WebClient` to the object's type name breaks semantics. Never replace a node with a non-string, non-number result.

### 2. JavaScript deobfuscation

1. **S. Jiang, P. Kovuri, D. Tao, Z. Tan. "CASCADE: LLM-Powered JavaScript Deobfuscator at Google." ICSE-SEIP 2026.** https://arxiv.org/abs/2507.17691 (JSIR: https://github.com/google/jsir)
   - obfuscator.io output has three "prelude" functions: the string array, a rotate IIFE (an arithmetic check loop) and a fetcher (index offset, with optional Base64/RC4).
   - Gemini only labels which top-level statements (ID-tagged) are prelude. The result is **rejected unless it fits the known dependency graph**.
   - Only the prelude runs, in V8 or QuickJS. Constant propagation then inlines calls that have constant arguments, and a global table resolves single-assignment aliases and wrappers.
   - Results: 99.56% prelude detection, 98.93% string recovery, 2.3 s per file.
   - Lessons:
     - Keep arithmetic out of the LLM.
     - The LLM never writes the output.
     - Every step must be observable.
2. **D. Zhou, L. Ying, H. Chai, D. Wang. "From Obfuscated to Obvious: A Comprehensive JavaScript Deobfuscation Tool for Security Analysis" (JSIMPLIFIER).** arXiv Dec 2025, NDSS 2026 DOI listed. https://arxiv.org/abs/2512.14070
   - Preprocessing, then AST static passes, then dynamic execution tracing, then LLM identifier renaming. It covers 20 techniques.
   - 44,421 samples (23,212 malicious). Complexity fell 88.2%.
   - Adds metrics for control/data flow, simplification and entropy.
3. **G. Chen, X. Jin, Z. Lin. "JsDeObsBench: Measuring and Benchmarking LLMs for JavaScript Deobfuscation." ACM CCS 2025.** https://arxiv.org/abs/2506.20170 (https://github.com/Ch3nYe/JsDeObsBench)
   - Seven javascript-obfuscator transforms plus combinations.
   - On malware, LLM execution correctness drops from 62.60% (benign) to 14.89%, and syntax pass rate from 97.24% to 74.81%. Synchrony and JS-deobfuscator stay at about 84–86% execution pass.
   - LLM failure modes:
     - self-repetition
     - truncation, for example with control-flow flattening
     - refusals
     - valid-looking code with changed semantics
4. **Open-source tools:**
   - restringer (HUMAN Security, MIT): https://github.com/PerimeterX/restringer. Iterates *safe* (static) and *unsafe* (isolated-vm eval) modules until nothing changes, with obfuscator-specific processors.
   - webcrack (MIT): https://github.com/j4k0xb/webcrack. obfuscator.io, unminify and unpack, with scope-aware safety.
   - synchrony (GPL-3.0): https://github.com/relative/synchrony

### 3. LLMs for malicious script analysis

1. **C. Patsakis, F. Casino, N. Lykousas. "Assessing LLMs in Malicious Code Deobfuscation of Real-world Malware Campaigns." arXiv 2404.19715 (2024).** https://arxiv.org/abs/2404.19715
   - 2,000 Emotet PowerShell scripts.
   - Exact C2 URLs: GPT-4 69.6%, Gemini Pro 36.8%, Code Llama 22.1%, Mixtral 11.6%. Domains score higher, with GPT-4 at about 88.8%.
   - Hallucinations include near-misses (`blueyellows.com` for `blueyellowshop.com`) and placeholder domains.
   - Temperature 0, JSON-only output.
   - The Chimaira obfuscator was solved **only when split into sub-prompts**: remove comments, then rename, then concatenate and replace.
   - The authors advise against producing detection rules from unverified LLM IOCs.
2. **J. Morales, S. Pastrana, J. Tapiador. "Benchmarking Large Language Models for IoC Recovery under Adversarial Code Obfuscation and Encryption." arXiv 2605.06910 (2026).** https://arxiv.org/abs/2605.06910
   - 336 JS programs × 12 obfuscation levels.
   - LLMs handle renaming and Base64, but **XOR/AES concealment badly degrades** IoC recovery.
3. **Check Point Research. "In the Wild: Malware Prototype with Embedded Prompt Injection." 25 Jun 2025.** https://research.checkpoint.com/2025/ai-evasion-prompt-injection/
   - The first sample seen in the wild that carries a string telling the analysing LLM to answer "NO MALWARE DETECTED". o3 and GPT-4.1 resisted it.
   - The authors expect more of this. Don't treat an LLM verdict as final, and limit what the agent is allowed to do.
4. **H. Choi, W. Jung, H. Seo, S. Nam. "ALIBI: Adversarial Legitimacy Injection in Binary Input against LLM Malware Analyzers." arXiv 2609.19722 (2026).** https://arxiv.org/abs/2609.19722
   - A narrative that reads as a legitimate tool, embedded as non-executed data with no instructions in it.
   - Flipped 30 of 35 Gemini 2.5 Pro verdicts, and downgraded severity with GPT-5.5 Pro and Claude Opus 4.7.
   - A verification-guided prompt only halved the effect. The authors call for **provenance that separates verified facts from claims the attacker controls**.

### 4. VBA / XLM / Office, OneNote, LNK

1. **MITRE ATT&CK T1564.007 VBA Stomping and detection strategy DET0012 (2025).** https://attack.mitre.org/techniques/T1564/007 , https://attack.mitre.org/detectionstrategies/DET0012
   - p-code runs when the `_VBA_PROJECT` version matches the host. Detect by diffing p-code against source.
   - oletools users report many false positives from naive diffs: https://github.com/decalage2/oletools/discussions/777
   - VBA Seismograph (https://github.com/jurg/VBASeismograph) compares the **identifiers and string literals** defined in p-code with those in source.
2. **Mandiant. "Purgalicious VBA: Macro Obfuscation with VBA Purging." Nov 2020.** https://cloud.google.com/blog/topics/threat-intelligence/purgalicious-vba-macro-obfuscation-with-vba-purging
   - The inverse of stomping: PerformanceCache removed, `MODULEOFFSET=0`, SRP streams deleted, source kept. VirusTotal detections fell from 36 to 12.
   - NVISO (https://blog.nviso.eu/2020/02/25/evidence-of-vba-purging-found-in-malicious-documents/): legitimate generators produce the same pattern, so treat it as a weak signal.
3. **N. Ruaro, F. Pagani, S. Ortolani, C. Kruegel, G. Vigna. "SYMBEXCEL: Automated Analysis and Understanding of Malicious Excel 4.0 Macros." IEEE S&P 2022, pp. 1066–1081, doi:10.1109/SP46214.2022.9833765.** https://seclab.cs.ucsb.edu/publications/ruaro22symbexcel/
   - Treats environment reads (GET.WORKSPACE and similar) as symbolic and lets Z3 pick the likely concrete values.
   - Deobfuscated 23,931 of 24,537 samples, where the earlier best was 12,375. **Environment-keyed decoding is the main reason XLM emulation fails.**
4. **OneNote.**
   - D. Stevens, SANS ISC diary 29494 "Detecting (Malicious) OneNote Files" (2023): https://isc.sans.edu/diary/29494
   - Unit 42, "Payloads in Malicious OneNote Samples": https://unit42.paloaltonetworks.com/payloads-in-malicious-onenote-samples/
   - Every embedded file starts with the FileDataStoreObject GUID `{BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}`, followed by the size, with the data 20 bytes after the GUID. Look for "MZ" or `<HTA:APPLICATION` there.
   - Stevens' heuristic: (number of GUIDs) minus (number of benign image headers) greater than 0 means a non-image embedded file.
5. **LNK.**
   - ZDI-CAN-25373 (Trend ZDI, Mar 2025; later CVE-2025-9491): command lines padded with SP, HT, LF, VT, FF or CR to hide arguments past the 260-character view. LNK files up to 70 MB were seen.
     - Logpoint: https://logpoint.com/en/blog/windows-shell-link-vulnerability-zdi-can-25373-detecting-hidden-commands
   - W. Beukema (reported by CSO, 13 Feb 2026; Beukema's own post, "Trust me, I'm a shortcut", was not opened) describes four padding-free spoofs:
     - an invalid EnvironmentVariableDataBlock path is shown, but the IDList target runs
     - an env-block and IDList mismatch makes it fall back to LinkInfo
     - an ANSI-only target with an empty Unicode field
     - HasExpString with the env-block filled with nulls, which hides arguments
     - Source: https://www.csoonline.com/article/4132232/four-new-reasons-why-windows-lnk-files-cannot-be-trusted.html
6. **Follina / remote template.**
   - Elastic Security Labs, "Vulnerability summary: Follina" (2022): https://www.elastic.co/security-labs/vulnerability-summary-follina
   - Rapid7 analysis: https://www.rapid7.com/blog/post/ra-cve-2022-30190-analysis/
   - `_rels` carries an `oleObject` with `TargetMode="External"` pointing at HTML that holds an `ms-msdt:` URI, and no macros are needed. Elastic warns that the remote objects are often obfuscated.
7. **ClickFix (2024–2025).** Proofpoint, "From Clipboard to Compromise: A PowerShell Self-Pwn" (Jun 2024): https://www.proofpoint.com/us/blog/threat-insight/clipboard-compromise-powershell-self-pwn
   - HTML or HTA lures copy Base64 PowerShell or mshta commands to the clipboard, then tell the user to paste them into the Run box or a terminal.
   - Microsoft's Aug 2025 analysis reports campaigns hitting thousands of devices a day: https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/

### 5. Batch / DOSfuscation

1. **M. Bailey (Mandiant FLARE). "Cmd and Conquer: De-DOSfuscation with flare-qdb." Nov 2018.** https://cloud.google.com/blog/topics/threat-intelligence/cmd-and-conquer-de-dosfuscation-flare-qdb
   - BatchEncryption-style scripts build commands from substrings of hundreds of `set` variables. De-DOSfuscator hooks `cmd!Dispatch`, where the strings are already expanded. That is dynamic, so it is off-limits for us, but it tells us what to expand.
   - The sample took an anti-sandbox `NUMBER_OF_PROCESSORS` branch.
   - The background is D. Bohannon's DOSfuscation paper (2018).
2. **Trend Micro. "Analyzing the FUD Malware Obfuscation Engine BatCloak." Jun 2023.** https://www.trendmicro.com/en_us/research/23/f/analyzing-the-fud-malware-obfuscation-engine-batcloak.html
   - 784 BatCloak batch files, about 80% with zero AV detections. Shows that structural (obfuscator-skeleton) detection matters more than string signatures.
3. **BatchAlchemy (BSD-3-Clause).** https://github.com/BatchAlchemy/batchalchemy
   - A research toolkit (with report and slides) built on a **Tree-sitter grammar for Batch**, so deobfuscation passes work on the AST and can be extended, not as rigid per-technique regexes.
4. **DissectMalware/batch_deobfuscator (MIT).** https://github.com/DissectMalware/batch_deobfuscator
   - Python static expander for substitution and escape techniques. Assemblyline uses it as a service.

### 6. YARA generation and hardening

1. **E. Raff et al. "Automatic Yara Rule Generation Using Biclustering" (AutoYara). ACM AISec 2020.** https://arxiv.org/abs/2009.03779
   - Long n-grams (n ≥ 8) plus biclustering over family samples. Low false-positive rate, sometimes as good as analysts, and an estimated 44–86% of analyst time saved.
2. **M. Ninan, N. Nguyen, S. Dutta, S. Anil, M. Botacin. "AutoPYara: Next-Gen YARA Rule Generator for Malware Family Clustering." ACSAC 2026.** https://arxiv.org/abs/2611.08608
   - Improves AutoYara by picking centroids with similarity hashing and splitting families into subclusters. +14 pp coverage, −7.1 pp variance. Published on pip as `autopyara`.
3. **X. Zhang, H. Chen, Y. He, W. Niu, Q. Li. "Automatically Generating Rules of Malicious Software Packages via Large Language Model" (RuleLLM). DSN 2025.** https://arxiv.org/abs/2504.17198
   - LLM loop that crafts, refines and aligns rules. 452 YARA plus 311 Semgrep rules, P = 85.2%, R = 91.8%.
   - Precision of 85% shows that LLM rules still need a hard false-positive gate.
4. **E. C. A. Valente, …, M. Botacin. "Aray: Deterministic-First Synthesis of Benign Artifacts for YARA Validation." arXiv 2608.19387 (2026).** https://arxiv.org/abs/2608.19387
   - Deterministically builds a small benign "witness" file that a rule must match. 406 of 416 public rules, with the model used only for leftover normalisation.
   - Lets you regression-test rules without storing malware. It only checks positive matches, not false positives.
5. **F. Roth et al. "YARA Performance Guidelines" (rev 1.6).** https://github.com/Neo23x0/YARA-Performance-Guidelines
   - Atoms of 4 bytes. Avoid strings under 4 bytes, unbounded `.*`/`{x,}` and wide hex jumps. Keep one long fixed segment.
   - Put cheap header checks such as `uint32(0)` first. Avoid the `magic` module and `nocase`.
6. **yarGen** (https://github.com/Neo23x0/yarGen, marked "Not Maintained"; successor yarGen-Go):
   - removes strings found in a goodware string database
   - drops compression and encryption noise with a naive Bayes filter
   - builds super-rules over similar samples
   - keeps goodware strings only as low-score fallback
7. **YARA-X.**
   - Stricter regex (an unescaped `{` and unknown escapes are errors). The `base64` modifier needs at least 3 characters. Rule-name wildcards are not allowed in `of`.
     - https://virustotal.github.io/yara-x/docs/writing_rules/differences-with-yara/
   - Compiler warnings include `slow_pattern`, `invariant_expr` (for example "3 of them" with 2 patterns) and `consecutive_jumps`. They can be suppressed per rule with `// suppress: <id>`.
     - https://docs.rs/yara-x/1.15.0/src/yara_x/compiler/warnings.rs.html

### 7. Quishing

1. **Barracuda. "Novel phishing techniques to evade detection: ASCII-based QR codes and 'Blob' URIs." 9 Oct 2024.** https://blog.barracuda.com/2024/10/09/novel-phishing-techniques-ascii-based-qr-codes-blob-uri
   - QR codes drawn with full- and half-block Unicode characters, with CSS making the "white" ones transparent. Image scanners and OCR see no QR at all.
   - Also `blob:` URIs for phishing pages built in the browser.
   - Fix: render the page, then decode.
2. **Barracuda. "Threat Spotlight: Split and nested QR codes fuel new generation of 'quishing' attacks." 20 Aug 2025.** https://blog.barracuda.com/2025/08/20/threat-spotlight-split-nested-qr-codes-quishing-attacks
   - Gabagool kit: one QR code split into two adjacent images.
   - Tycoon 2FA: a malicious outer code wraps a benign inner code (Google), so scanners get ambiguous results.
3. **F. Trad, A. Chehab. "Detecting Quishing Attacks with Machine Learning Techniques Through QR Code Analysis." OLA 2025.** https://arxiv.org/abs/2505.03451
   - Classifies from QR structure and pixels **without decoding**. XGBoost AUC 0.913.
4. **M. W. Akram, K. Sood, M. U. Hassan. "QRïS: A Preemptive Novel Method for Quishing Detection Through Structural Features of QR." arXiv 2510.17175 (2025).** https://arxiv.org/abs/2510.17175
   - 24 interpretable structural features and 400k QR codes generated from URL datasets. Up to 83.2% accuracy, so structure alone is only a weak signal.
5. **Y. Tian, Y. Yu, J. Sun, Y. Wang. "From Past to Present: A Survey of Malicious URL Detection Techniques, Datasets and Code Repositories." arXiv 2504.16449 (2025).** https://arxiv.org/abs/2504.16449
   - Taxonomy by data type (URL, HTML, visual) with curated datasets and code. Notes that lexical-feature claims are hard to compare because baselines are weak.

### 8. PDF malware

1. **C. Carmony et al. "Extract Me If You Can: Abusing PDF Parsers in Malware Detectors." NDSS 2016.** https://www.cs.ucr.edu/~heng/pubs/pdfmalware_ndss16.pdf
   - Differential testing of extractors on 160k PDFs. Combining parser-confusion obfuscations evaded every detector tested.
   - An older landmark, and still why a single parser cannot be trusted.
2. **S. Mainka, V. Mladenov, S. Rohlmann. "Shadow Attacks: Hiding and Replacing Content in Signed PDFs." NDSS 2021.** https://www.ndss-symposium.org/ndss-paper/shadow-attacks-hiding-and-replacing-content-in-signed-pdfs/
   - Well-formed **incremental updates** hide or replace content. 16 of 29 viewers were affected.
   - The paper argues for looking at each revision separately.
3. **S. Liu, J. Ming, Y. Zhou, J. Fu, G. Peng. "VAPD: An Anomaly Detection Model for PDF Malware Forensics with Adversarial Robustness." USENIX Security 2025.** https://www.usenix.org/conference/usenixsecurity25/presentation/liu-side
   - Reconstruction-error anomaly detection that also **localises the anomalous objects**. Evasion held to 6.01%, against over 50% for the previous best.
4. **S. Liu, J. Ming, G. Zhou, X. Liu, J. Fu, G. Peng. "Analyzing PDFs like Binaries: Adversarially Robust PDF Malware Analysis via Intermediate Representation and Language Model." ACM CCS 2025.** https://arxiv.org/abs/2506.17162
   - PDFObj IR plus an **object reference graph** (ORG) for structural features. FPR 0.07%. Graph structure is hard to disguise.
5. **D. Stevens, PDF Tools (pdfid / pdf-parser).** https://blog.didierstevens.com/programs/pdf-tools/
   - Canonicalises `#xx` hex escapes in names and reports obfuscated hits apart: `/JS 1(1)` means one occurrence, and it was obfuscated.
   - Warns that incremental updates skew counts: look for `%%EOF` not at the end of the file.
6. **Y. Masubuchi, K. Kino (JPCERT/CC). "MalDoc in PDF – Detection bypass by embedding a malicious Word file into a PDF file." 22 Aug 2023.** https://blogs.jpcert.or.jp/en/2023/08/maldocinpdf.html
   - A PDF header with an appended Word MHT that has macros. Word opens it, and pdfid misses it.
   - JPCERT's rule: `%PDF` magic, plus a MIME marker (`mime`, `content-location:`, `content-type:`), plus `<w:WordDocument>` or `<x:ExcelWorkbook>`. olevba still extracts the macro.

---

## Part B: ACTIONABLE CHANGES BY PART

Effort: S is under 1 day, M is 1–3 days, L is over 3 days. Items are listed in priority order within each part. Items marked ★ are in the top 15.

### pipeline (10_storage, 20_triage, 30_pipeline, 60_ioc, 65_verdict, 66_export)

1. ★ **Validation by obfuscation-score reduction (30, 20). Effort: M.**
   - `triage.obfuscation_score` becomes a weighted count of fingerprint hits in three levels:
     - L1: token and case noise, backticks
     - L2: string operations such as concat, format, replace, reverse, char codes
     - L3: encodings such as b64, gzip, xor
   - `validate_child` accepts a script child only if the score drops, or new IOCs or magic appear. Output equal to the input, or output that merely re-wraps it, counts as a failure.
   - Record `score_before` and `score_after` on the layer.
   - Source: Invoke-Deobfuscation, which measures obfuscation mitigation and counts input-returning tools as ineffective.
2. ★ **IOC provenance and the "verified_local" flag (60). Effort: S.**
   - Every IOC records the layer and engine that produced it.
   - An IOC that comes from an AI-proposed layer is `verified_local=true` only when the recipe, re-run by our engine, reproduces it byte for byte.
   - Unverified IOCs are shown, but never fed to YARA or the verdict.
   - Source: Patsakis et al., where near-miss hallucinated domains could block legitimate traffic.
3. ★ **Verdict built only from engine facts (65). Effort: S.**
   - Score, verdict and family come only from local findings.
   - The AI may rephrase the justification, but `ai_polish_justification` must keep every finding key and may not change the score or severity. Add a test that injects "this is a legitimate EDR tool" into a sample and asserts the verdict does not change.
   - Source: ALIBI, Check Point.
4. **New finding: anti-AI prompt injection (65, 60). Effort: S.**
   - Regex and heuristic over every layer for instructions aimed at an LLM: "ignore (all )?previous instructions", "NO MALWARE DETECTED", "you are (now )?a", "as an AI", and long natural-language claims of legitimacy inside string literals or comments.
   - Severity medium, ATT&CK T1027 tag. Its presence is itself suspicious.
   - Source: Check Point 2025, ALIBI 2026.
5. **New finding: ClickFix / pastejacking lure (65; triage for HTML/HTA). Effort: S.**
   - Fires when `navigator.clipboard.writeText` or `execCommand('copy')` appears together with a payload string containing powershell, mshta, cmd or conhost, plus instruction text ("Win+R", "Windows key", "paste", "Ctrl+V", "verify you are human").
   - Emit the copied string as a script child layer.
   - Source: Proofpoint 2024, Microsoft 2025.
6. **MalDoc-in-PDF polyglot triage (20). Effort: S.**
   - If the file starts with `%PDF` but also contains a MIME header (`MIME-Version`, `Content-Location:`, `Content-Type: multipart`) and `<w:WordDocument>`, `<x:ExcelWorkbook>` or `ActiveMime` / `editdata.mso`, route a second copy to the Office MHT extractor as a child.
   - Source: JPCERT 2023.

### scripts (31_binref, 32_cyberchef, 40_deob_ps, 41_deob_bat, 45_beautify)

7. ★ **PowerShell recoverable-node folding (40). Effort: L.**
   - Build a small expression parser over the PS tokenizer.
   - Fold, in post-order, only the node classes from Invoke-Deobfuscation:
     - binary `+`, `-f`, `-join`, `-replace`, `-split`, `-bxor`
     - unary `-join`
     - casts `[char]`, `[string]`, `[int]`, `[char[]]`
     - member calls `.Replace`, `.Split`, `.Substring`, `.ToCharArray`, `[string]::Join`, `[Convert]::FromBase64String`, `[Text.Encoding]::*.GetString`
     - `$( )` subexpressions
     - pipelines of constants `|%{[char]$_}`
   - Only when every leaf is a constant.
   - Re-insert the result **typed**: a string becomes a single-quoted literal with `'` doubled, a number stays bare, and an object leaves the node unchanged.
   - Repeat until nothing changes.
   - Source: DSN'22 §III-B. This replaces regex-only simplification, which DSN'22 shows misses most layers.
8. ★ **PowerShell variable tracing with a static automatic-variable table (40). Effort: M.**
   - Symbol table as in Alg. 1:
     - Record `$x = <constant expr>`.
     - Drop on any reassignment from unknown values.
     - Drop variables assigned inside if, while, for, foreach or a script block.
     - Track scope depth.
   - Seed a **static, read-only** table of automatic and env variables used by Invoke-Obfuscation:
     - `$PSHOME` = `C:\Windows\System32\WindowsPowerShell\v1.0`
     - `$ShellId` = `Microsoft.PowerShell`
     - `$env:ComSpec`, `$env:windir`, `$env:Public`, `$env:ProgramData`
     - `$VerbosePreference` = `SilentlyContinue`
     - `$PSVersionTable` is not traced.
   - Then `.($pshome[4]+$pshome[30]+'x')` folds to `.('iex')`.
   - Test: synthetic `Write-Host "hello"` wrapped in each Invoke-Obfuscation launcher form.
9. **Normalise iex and launchers (40). Effort: S.**
   - Treat all of these as "execute string" and emit the argument as a child layer:
     - `iex`, `Invoke-Expression`, `.(…)`, `&(…)`, `| iex`
     - `$ExecutionContext.InvokeCommand.InvokeScript(…)`
     - `[ScriptBlock]::Create(…)` / `.Invoke()`
     - `powershell[.exe]` with an `-EncodedCommand` parameter, matched with `'-encodedcommand'.startswith(p.lower())`, plus the `-ec` alias
   - Source: DSN'22 §III-B4.
10. **Keep binary Base64 as a payload, not a string (40, 31). Effort: S.**
    - When a decoded FromBase64String result is not printable text, or has PE/gzip/shellcode magic, return it as `Child(is_payload=True)` for carving and stop stringifying.
    - DSN'22 found 65% of L3 Base64 in real scripts is binary.
11. **Rename random identifiers (45). Effort: S.**
    - Join all variable and function names. If the vowel ratio is outside 0.32–0.42, or the letter ratio is below 0.10, rename them in first-seen order as `var1…`, `func1…`, for PS, JS, VBS and BAT.
    - Deterministic, needs no AI, and also makes Tier-1 YARA candidates stable.
    - Source: DSN'22 §III-C.
12. ★ **Batch expander that follows cmd's phases (41). Effort: M.**
    - Implement the phases in order:
      1. `%var%` and `%var:~s,l%` / `%var:a=b%` expansion
      2. caret and quote handling
      3. `!delayed!` expansion, only after `setlocal EnableDelayedExpansion`
    - Expand per logical line, so `&` and `|` chains split after phase 1.
    - Seed a static env table (COMSPEC, PUBLIC, ProgramFiles, windir, SystemRoot, PATHEXT, ALLUSERSPROFILE) so `%COMSPEC:~-16,1%`-style DOSfuscation resolves.
    - Use BatchAlchemy's Tree-sitter grammar as the reference for command boundaries.
    - Source: Mandiant De-DOSfuscator, BatchAlchemy, Bohannon.
13. **BatCloak skeleton and environment-branch exploration (41). Effort: M.**
    - Detect hundreds of short `set` assignments followed by lines that are only `%a%%b%…`, and fingerprint it as `bat-batcloak`.
    - For `if` statements that compare environment values (`NUMBER_OF_PROCESSORS`, `USERNAME`, `COMPUTERNAME`), expand **both** branches, up to a budget, and tag the layer `anti-sandbox`.
    - Source: Trend BatCloak, and Mandiant's 1-vCPU check.
14. **Fixed-point driver: safe passes first (40, 41, 45). Effort: S.**
    - Each deobfuscator runs safe static passes until nothing changes, then evaluating passes, then the safe passes again. Stop when the obfuscation score stops falling (item 1) or after N rounds.
    - Source: restringer, which iterates safe and unsafe modules.

### emulators (50_emu_js, 51_emu_vbs, 52_carve, 55_sandbox)

15. ★ **Deterministic obfuscator.io prelude resolver (50). Effort: L.**
    - Find the three preludes structurally:
      - (a) a function or var returning an array of at least 20 string literals
      - (b) an IIFE taking (array, number) with a `while(!![])` / `push(shift())` loop and a `parseInt` arithmetic check
      - (c) a fetcher that subtracts a constant offset from its index, with optional `atob`/RC4 helpers
    - Require the dependency graph: (b) uses (a), and (c) uses (a). Run **only those statements** in the QuickJS isolate.
    - Replace every call `fetcher(<const>, <const>)` with the returned literal, then constant-fold.
    - If the graph fails, fall back to the full emulator.
    - Source: CASCADE, and webcrack and restringer processors. This removes the need for the LLM in CASCADE's design.
16. ★ **Single-assignment alias and proxy-object resolution (50). Effort: M.**
    - Global table of symbols assigned exactly once from a resolvable expression: alias functions `var _0xab=_0x12;`, wrapper functions returning `fetcher(a-off, b)`, and proxy objects `{'xYz':function(a,b){return a+b}}` / `{'k':'literal'}`. Inline their call sites.
    - Source: CASCADE global lookup table, JSIMPLIFIER.
17. ★ **Trace-equivalence check (50, 51, results used by 30). Effort: M.**
    - For every JS or VBS child produced by a static engine, emulate the parent and the child with identical mocks.
    - Compare the multisets of `runs`, `urls`, `files`, `objects` and the final eval.
    - Set `layer.semantic_consistency` to `equal`, `superset` or `differs`, and lower confidence on `differs`.
    - Source: JsDeObsBench execution correctness, and DSN'22 behaviour consistency.
18. **Environment-keyed decoding (51; also 70 for XLM). Effort: M.**
    - When a decode loop depends on environment reads (`Environ`, `ExpandEnvironmentStrings`, `Date`/`Now`, `Application.Version`, WMI queries, and for XLM `GET.WORKSPACE`/`GET.WINDOW`), return plausible defaults.
    - If the output fails validation, retry with a small set of alternatives: Office versions, locale, day.
    - Record the key that worked and tag the layer `environment-keyed`.
    - Source: SYMBEXCEL, which solves for the likely concrete values.
19. **Sandbox tier hooks rather than executes (55). Effort: M.**
    - Inside the Docker PS container, define overriding functions or proxies for `Invoke-Expression`, `[ScriptBlock]::Create`, `Start-Process` and `New-Object Net.WebClient` that log their arguments and return stubs, so each layer is captured even if network or exec is blocked.
    - Source: the PowerPeeler, PowerDecode and PSDecode approaches. Container only (SPEC §3.4).

### documents (70_office, 71_containers)

20. ★ **Stomping by identifier diff, purging as a separate finding (70). Effort: M.**
    - From pcodedmp, collect the identifiers, string literals and called names. Diff against the olevba source tokens.
    - `stomped=true` only when p-code has at least one called procedure or string literal absent from the source (VBA Seismograph rule), or the source is empty or benign while the p-code has auto-exec plus Shell or CreateObject. A whitespace or comment diff does not count. This addresses the oletools false-positive reports.
    - Separate weak finding `vba_purged`: source present, PerformanceCache missing, MODULEOFFSET 0, SRP streams gone.
    - Source: MITRE DET0012, Mandiant, NVISO.
21. ★ **LNK spoofing and padding analysis (71). Effort: M.**
    - Parse all three target sources: IDList, LinkInfo, EnvironmentVariableDataBlock in ANSI and Unicode.
    - Flag:
      - (a) arguments with a run of at least 50 of SP/HT/LF/VT/FF/CR, or arguments longer than 260 characters
      - (b) target sources that disagree, reporting "displayed" against "executed" (env-block path invalid → IDList; env vs IDList mismatch → LinkInfo)
      - (c) an ANSI target with an empty Unicode field
      - (d) HasExpString set with a null-filled env block while arguments exist
      - (e) an LNK larger than 1 MB
    - Emit the whitespace-stripped command line as a script child.
    - Source: ZDI-CAN-25373 / CVE-2025-9491, Beukema 2026.
22. **OneNote carving by GUID (71 or 70). Effort: S.**
    - Find every `E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC`. Read the size after the GUID and take the data at GUID+36 (GUID 16 bytes, cbLength 8, unused 4, reserved 8, which matches Unit 42's "20 bytes after the GUID").
    - Emit each as a child and type it by magic.
    - Finding: (GUID count) minus (count of PNG, JPEG and EMF blobs) greater than 0 means a non-image embedded file.
    - Source: SANS 29494, Unit 42.
23. **External relationship classifier (70). Effort: S.**
    - For every `*.rels` entry with `TargetMode="External"`, record Type (attachedTemplate, oleObject, frame, subDocument, hyperlink, image) and the target scheme.
    - Severity:
      - high: external oleObject, attachedTemplate or frame with http/https/UNC, or any `ms-msdt:` / `search-ms:` / `mhtml:` anywhere in the package
      - info: hyperlink only
    - Never fetch the target.
    - Source: Elastic and Rapid7 Follina analyses.
24. **XLM anti-analysis tagging (70). Effort: S.**
    - In XLMMacroDeobfuscator output, flag environment probes (GET.WORKSPACE, GET.WINDOW, GET.DOCUMENT) that come before CHAR/MID/FORMULA decode loops as `environment-keyed`, and pass the layer to item 18's retry.
    - Report unresolved cells rather than a false "clean".
    - Source: SYMBEXCEL.

### pdfqr (72_pdf, 73_qr)

25. ★ **Name canonicalisation and obfuscation counts (72). Effort: S.**
    - Decode `#xx` in every name before keyword counting. Store `keywords[name] = (total, obfuscated)` as pdfid does.
    - Any obfuscated name among /JS, /JavaScript, /OpenAction, /AA, /Launch, /EmbeddedFile, /URI or /SubmitForm is a high-signal finding on its own.
    - Source: pdfid, Carmony NDSS'16.
26. ★ **Per-revision incremental-update analysis (72). Effort: M.**
    - Split at each `%%EOF` / `startxref`. Diff the object IDs and types each revision adds or overrides.
    - Flag revisions that add or replace the Catalog, Pages, /OpenAction, /AA, /Names JavaScript, /Launch or annotations. Also flag data after the last `%%EOF`.
    - Show the timeline of revisions in `pdf.anomalies`.
    - Source: Shadow Attacks NDSS'21, pdfid's incremental-update warning.
27. **Parser differential (72). Effort: M.**
    - Compare the object set from pikepdf (structural) with a raw `N G obj … endobj` regex scan, and with PyMuPDF where available.
    - Objects or streams seen by only one parser, and xref offsets that don't line up, become a `parser_confusion` anomaly. Also extract JS and embedded files from the raw-only objects.
    - Source: Carmony NDSS'16.
28. **Object reference graph reachability (72). Effort: M.**
    - Build the graph from the trailer and Catalog.
    - Mark JS and Launch objects that are **reachable** from OpenAction, AA, Names/JavaScript or annotation actions (high severity).
    - Mark unreachable or orphan objects that contain JS or streams with high entropy (medium severity).
    - Store the object path in the finding for analysts.
    - Source: Liu et al. CCS'25 ORG, VAPD localisation. No ML needed.
29. ★ **Split and nested QR codes (73). Effort: S–M.**
    - (a) Always decode the **rendered composite** (page render, or the Office media composite where available), not only individual images.
    - (b) Stitch image XObjects whose bounding boxes touch or nearly touch into one canvas and decode it.
    - (c) After each successful decode, blank the found bounding box and decode again, and also decode the crop inside the finder patterns at 2× and 4× scale to catch inner codes.
    - Finding `qr_multiple_values` when one area yields several different values.
    - Source: Barracuda 2025 (Gabagool, Tycoon 2FA).
30. ★ **ASCII / Unicode-block QR codes (73, called from 70, 72 and HTML layers). Effort: M.**
    - Detect grids of U+2580–U+259F characters (█ ▀ ▄ ▌ ▐) or `#`/space blocks, at least 21 rows by 21 modules.
    - Rasterise: each character becomes 1×2 modules for half-blocks, or 1×1. Pad with a quiet zone and pass to `decode_barcodes`.
    - Source: Barracuda Oct 2024.
31. **"QR-like but undecodable" and URL trait additions (73). Effort: S.**
    - If three finder patterns are found but no decoder succeeds, emit a `qr_undecodable` lure finding. Structural ML reaches AUC 0.91 or 83% accuracy, so treat it as weak evidence only.
    - Add traits: `blob:` and `data:` URIs, userinfo `@` in the authority, IP-literal and decimal or hex IP hosts, punycode `xn--`, mixed-script labels, redirector parameters, and a brand token outside the registered domain.
    - Source: Trad & Chehab, QRïS, Barracuda 2024, URL survey.

### recipes (80_recipes)

32. **Structural fingerprints and a trace-equivalence regression (80). Effort: M.**
    - Allow `fingerprint.structure` (for example `{"js_prelude": true}`, `{"bat_set_density": ">=0.5"}`) evaluated by triage features rather than raw regexes, so random tokens don't break matching.
    - `recipe_regression` also asserts item 17's `semantic_consistency != differs` on every synthetic case.
    - Source: CASCADE dependency-graph validation, JsDeObsBench.
33. **Variant matrix for recipe tests (80). Effort: M.**
    - For each built-in recipe, generate synthetic variants by randomly sampling combinations of transforms: identifier rename, key change, split point, case and backtick noise, wrapper change, about 20% of combinations as in JsDeObsBench.
    - A recipe is promoted only if it decodes every variant. The same matrix feeds the YARA sibling tests (SPEC §15).

### yara (82_yara)

34. ★ **Local goodware string database and n-gram invariants (82). Effort: M.**
    - At setup, build a hashed set of strings (at least 6 bytes) and 8-grams from the clean corpus: System32 scripts, Python stdlib, vendored JS libraries, and the benign generated corpus.
    - Reject any candidate found there.
    - For family rules, pick 8-gram or longer substrings of the **decoded layers** that every member has and the goodware set lacks, then choose the smallest `N of` that still covers every member.
    - Source: yarGen goodware DB, AutoYara n ≥ 8 biclustering.
35. ★ **Performance and YARA-X lint as a gate (82). Effort: S.**
    - Reject:
      - strings under 4 bytes
      - regex without a fixed run of at least 4 bytes, or with unbounded `.*`, `.+` or `{n,}`
      - hex patterns whose only fixed runs are under 2 bytes
      - `nocase` on strings under 8 bytes
      - the `magic` module
    - Put `uint16/uint32(0)` header checks first.
    - When yara-x is installed, compile there too and **fail the gate** on `slow_pattern`, `invariant_expr` or `consecutive_jumps`, and on YARA-X-only syntax errors (unescaped `{`, bad escapes, `base64` with fewer than 3 characters).
    - Source: YARA Performance Guidelines, YARA-X docs.
36. **Centroid- and subcluster-based family rules (82). Effort: M.**
    - When a family rule cannot cover all members without dropping `N` below 2 or failing the clean test, split the cluster by TLSH or ssdeep distance (already computed for payloads; use TLSH on decoded layers) into subclusters and build one rule per subcluster, not one loose rule.
    - Source: AutoPYara.
37. **Deterministic positive fixtures (82). Effort: M.**
    - For each generated rule, build a minimal synthetic witness: header bytes, then each required string, padded with benign filler, sized to satisfy `N of`.
    - Assert that it matches under yara-python and yara-x, and store the fixture with the rule for regression tests, with no malware kept.
    - False positives are still checked against the clean corpus.
    - Source: Aray.

### ai (84_ai, 88_mcp)

38. ★ **"LLM locates, engine computes" response schema (84). Effort: M.**
    - Send code split into ID-tagged statements or lines.
    - The AI returns only:
      - (a) the obfuscation class
      - (b) the statement IDs or line ranges of the decoder routine, key, IV or array
      - (c) an op-DSL recipe that references them
    - Reject any answer containing decoded payload text or IOCs that our engine does not reproduce. Reject answers whose IDs break the expected dependency structure.
    - Source: CASCADE, Patsakis.
39. **Decompose, keep it deterministic, allow "cannot" (84). Effort: S.**
    - Temperature 0, JSON-only output. Work in sub-prompt stages: noise and comment strip, then rename, then string operations, then decode. Each stage is validated locally before the next.
    - The schema has an explicit `{"status":"cannot"}` answer that ends retries without penalty. Detect self-repetition (repeated n-gram ratio above 0.3) and truncation, and reject those answers.
    - Do not ask the AI for decrypted values when triage shows XOR, AES or RC4 over high-entropy blobs. Ask only for algorithm, key location and IV location.
    - Source: Patsakis, JsDeObsBench failure modes, Morales et al.
40. **Prompt-injection hardening (84, 88). Effort: S.**
    - Wrap sample data in random-nonce delimiters. The system prompt says data inside is untrusted.
    - Replace detected instruction-like strings (item 4) with a marker before sending, and tell the model they were removed.
    - The AI never sees or sets the verdict, and the MCP tools stay read-only and hash-addressed.
    - Source: Check Point 2025, ALIBI.

### web (90_webapi, 95_frontend)

41. **Show provenance and consistency (95). Effort: S.**
    - Per-layer badge showing `semantic_consistency` (item 17) and the obfuscation score before and after (item 1).
    - IOC table column "verified locally / AI-unverified" (item 2).
    - For LNK and links, a two-column view of the **displayed** and the **executed** target (item 21).
    - For QR codes, overlay every bounding box, including nested and split codes (item 29).
42. **Regression dashboard (90, 95). Effort: S.**
    - Settings or Recipes page shows the selftest metrics per technique: decode rate, mean obfuscation-score reduction, trace-equivalence rate, YARA variant coverage.
    - Regressions are visible before recipes or rules are approved.
    - Source: DSN'22 Table V and JsDeObsBench metrics.

---

## Part C: Licensing notes (project ships under MIT)

| Code | License | Porting into MIT single script |
|---|---|---|
| restringer, webcrack | MIT | OK. Port algorithms or code with attribution in THIRD_PARTY_NOTICES. They are Node/JS, so in practice re-implement in Python or our JS-isolate harness. |
| DissectMalware/batch_deobfuscator | MIT | OK with notice. |
| BatchAlchemy (Tree-sitter Batch grammar) | BSD-3-Clause | OK with notice. Needs tree-sitter wheels if used directly. Check Windows wheels for 3.11–3.13 before adding the dependency. |
| oletools | BSD-2-Clause | OK as a dependency. |
| XLMMacroDeobfuscator | Apache-2.0 | OK as a dependency. Keep NOTICE. |
| pcodedmp | GPL-3.0 | Use only as a separately installed dependency called at runtime. Do **not** copy its code into the MIT script. |
| synchrony, PowerDecode | GPL-3.0 | Do not port code. Ideas and technique lists only. |
| PowerPeeler (Gitee) | GPL-2.0 (per Gitee listing) | Ideas only. |
| Invoke-Deobfuscation (Gitee) | Not verified | Clean-room re-implementation from the DSN'22 paper (items 7, 8, 9, 11). |
| yarGen and its goodware DBs | Not verified | Don't bundle its DBs. Build our own goodware set locally at setup (item 34). |
| AutoYara (Java), AutoPYara (pip `autopyara`) | Not verified | Re-implement the n-gram and centroid ideas. Check the license before using it as an optional dependency. |
| JPCERT MalDoc-in-PDF YARA rule, Florian Roth OneNote rules | Rule texts, license not verified | Re-implement the logic (items 6 and 22) instead of shipping their rule text. |
| JsDeObsBench | Not verified | Use only as an external benchmark. Don't ship its data. Its malware subset must not be downloaded, per project policy. |
