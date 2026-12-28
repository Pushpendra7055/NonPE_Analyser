# Third-party notices

NonPE Analyser itself is released under the MIT License (see `LICENSE`).

It does **not** bundle third-party Python code. The packages below are installed by
`pip` from PyPI into your local `.venv` when you run `install.bat` / `install.sh`, and each
remains under its own license. Versions are the pinned ones in `requirements*.txt`
(core and optional) plus their transitive dependencies at the time of release.

> **Copyleft components — read this if you redistribute or host the tool**
> * **PyMuPDF** is dual-licensed **AGPL-3.0** or an Artifex commercial license. NonPE
>   Analyser only imports it at runtime (PDF parsing/rendering). If you redistribute a
>   bundle that includes PyMuPDF, or offer the tool as a network service, AGPL
>   obligations apply to that combined work.
> * **pcodedmp** (GPL-3.0) and **extract-msg** (GPL-3.0) are runtime dependencies only;
>   no code from them is copied into this project.
> * LGPL packages (py7zr, pybcj, pyppmd, inflate64, multivolumefile, pycdlib, RTFDE)
>   are used unmodified as dynamically imported libraries.
> If you need a fully permissive install, remove these packages; the related features
> (PDF rendering/QR from vector pages, VBA stomping p-code, MSG, 7z, ISO) then show as
> "unavailable".

## Python packages (core + optional)

| Package | Version | License |
|---|---|---|
| backports.zstd | 1.9.0 | PSF-2.0 |
| beautifulsoup4 | 4.15.0 | MIT |
| binary-refinery | 0.11.3 | BSD-3-Clause |
| brotli | 1.2.1 | MIT |
| cffi | 2.1.1 | MIT-0 |
| colorama | 0.4.6 | BSD |
| colorclass | 2.2.2 | MIT |
| compressed-rtf | 1.0.7 | MIT |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| Cython | 3.3.2 | Apache-2.0 |
| defusedxml | 0.7.1 | PSF |
| easygui | 0.98.3 | BSD |
| ebcdic | 2.0.1 | BSD-2-Clause |
| EditorConfig | 0.17.1 | PSF |
| extract-msg | 0.60.0 | GPL-3.0 |
| flatbuffers | 26.12.11 | Apache-2.0 |
| inflate64 | 1.1.1 | LGPL-2.1-or-later |
| jsbeautifier | 2.0.3 | MIT |
| lark / lark-parser | 1.3.1 / 0.12.0 | MIT |
| lief | 0.17.6 | Apache-2.0 |
| lxml | 6.2.1 | BSD-3-Clause |
| mini-racer | 0.14.1 | ISC (bundles V8, BSD-3-Clause) |
| msgpack | 1.2.4 | Apache-2.0 |
| msoffcrypto-tool | 6.1.2 | MIT |
| multivolumefile | 0.2.3 | LGPL-2.1-or-later |
| networkx | 3.7 | BSD-3-Clause |
| numpy | 2.5.5 | BSD-3-Clause (+ 0BSD, MIT, Zlib, CC0-1.0 parts) |
| olefile | 0.47 | BSD |
| oletools | 0.60.2 | BSD-2-Clause |
| onnxruntime | 1.32.0 | MIT |
| opencv-python-headless | 5.1.0.95 | Apache-2.0 |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pcodedmp | 1.2.6 | GPL-3.0 |
| pefile | 2024.8.26 | MIT |
| pikepdf | 10.19.0 | MPL-2.0 (bundles qpdf, Apache-2.0) |
| Pillow | 13.0.0 | MIT-CMU |
| ppdeep | 20260221 | Apache-2.0 |
| protobuf | 7.37.1 | BSD-3-Clause |
| psutil | 7.2.2 | BSD-3-Clause |
| pure-magic-rs | 0.6.2 | GPL-3.0 OR BSD-2-Clause |
| py7zr | 1.1.5 | LGPL-2.1-or-later |
| pybcj | 1.0.8 | LGPL-2.1-or-later |
| pycdlib | 1.23.0 | LGPL-2.1-only |
| pycparser | 3.12 | BSD-3-Clause |
| pycryptodome / pycryptodomex | 4.8.1 / 3.24.2 | BSD-2-Clause, Public Domain |
| PyMuPDF (+ pymupdf4llm, pymupdf_layout) | 2.3 | AGPL-3.0 or Artifex commercial |
| pyparsing | 3.3.4 | MIT |
| pyperclip | 1.11.0 | BSD |
| pyppmd | 1.3.3 | LGPL-2.1-or-later |
| pytesseract (optional) | 0.3.13 | Apache-2.0 |
| pyxlsb2 | 0.0.9 | Apache-2.0 |
| PyYAML | 6.0.5 | MIT |
| pyzbar (optional) | 0.1.9 | MIT (bundles zbar, LGPL-2.1) |
| pyzipper | 0.4.0 | MIT |
| qrcode | 8.3.1 | BSD-3-Clause |
| red-black-tree-mod | 1.22 | MIT |
| roman | 5.3.post0 | ZPL-2.1 |
| RTFDE | 0.1.2.2 | LGPL-3.0 |
| soupsieve | 4.1.6 | MIT |
| tabulate | 0.10.0 | MIT |
| texttable | 1.7.6 | MIT |
| tinycss2 | 1.5.1 | BSD |
| toml | 0.10.2 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| tzdata | 2026.6 | Apache-2.0 |
| tzlocal | 5.4.5 | MIT |
| untangle | 1.2.1 | MIT |
| webencodings | 0.6.1 | BSD |
| win_unicode_console | 0.5 | MIT |
| XLMMacroDeobfuscator | 0.2.7 | Apache-2.0 |
| xlrd2 | 1.3.4 | Apache-2.0 |
| yara-python | 4.5.4 | Apache-2.0 (bundles YARA, BSD-3-Clause) |
| yara-x (optional) | 1.25.0 | BSD-3-Clause |
| zxing-cpp | 3.2.2 | Apache-2.0 |

Development only (`requirements-dev.txt`): pytest (MIT), ruff (MIT), playwright (Apache-2.0).

## Optional external programs (never bundled, detected at runtime)

Docker Desktop, Node.js + the `cyberchef` npm package (Apache-2.0), Claude Code CLI,
Ollama (MIT), Tesseract OCR (Apache-2.0), LibreOffice (MPL-2.0), ViperMonkey (BSD),
Speakeasy (MIT). Each is subject to its own license and terms.

## Vendored front-end assets

See `vendor/manifest.json`. Every vendored file is listed there with its SHA256 and license;
the UI refuses to serve a file whose hash does not match.

## Techniques and research

Several algorithms were re-implemented from published research and documentation (see
`dev/RESEARCH.md` for full citations). Projects whose ideas or permissively licensed
code were adapted (credited inline): restringer (MIT, PerimeterX/HUMAN) for the
JavaScript identifier-renaming and deobfuscation passes, and batch_deobfuscator (MIT) and
BatchAlchemy (BSD-3-Clause) for the batch expansion order. Reference projects for the AI
provider, keystore and YARA hardening logic: IDA_AI_Malware_Analyst (same author). Where code from a permissively licensed project
was ported, the source and license are credited in a comment next to that code. No code
was copied from GPL-licensed projects.
