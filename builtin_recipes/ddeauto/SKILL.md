# DDEAUTO field

*Technique:* Office DDE / DDEAUTO field command execution  
*Type:* detection  
*Languages / kinds:* any (document info)  
*ATT&CK:* T1559.002

## How it works

A DDE or DDEAUTO field in a Word/Excel/RTF document launches a command (cmd, powershell) through Dynamic Data Exchange when the document is opened and the prompt accepted.

## Fingerprint

- `regex_any`: `(?i)\bDDEAUTO\b`
- `regex_any`: `(?i)<w:instrText[^>]{0,200}>\s{0,10}DDE\b`
- `regex_any`: `(?i)\{\\\*?\\?fldinst[^}]{0,100}\bDDE(?:AUTO)?\b`
- `doc_any`: `(?im)^dde\.field=.`
- groups combined with `any`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
