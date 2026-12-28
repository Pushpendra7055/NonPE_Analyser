# PDF/Office QR phishing

*Technique:* QR-code phishing (quishing) link in a document  
*Type:* detection  
*Languages / kinds:* any (document info)  
*ATT&CK:* T1566.001, T1566.002

## How it works

A QR code in a PDF/Office document or image encodes a URL (often a credential-harvest page) so the victim opens it on a phone, outside corporate URL filtering.

## Fingerprint

- `doc_all`: `(?im)^qr\.value=\s{0,3}(?:https?|hxxps?)://`
- `doc_any`: `(?im)^qr\.traits=.`
- `doc_any`: `(?im)^qr\.class=(?:url|phish)`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
