# XLM Auto_Open hidden sheet

*Technique:* Excel 4.0 (XLM) macro sheet with Auto_Open, hidden  
*Type:* detection  
*Languages / kinds:* xlm, text  
*ATT&CK:* T1137, T1059, T1564

## How it works

An Excel 4.0 macro sheet (usually hidden or very hidden) with an Auto_Open defined name runs formulas such as EXEC/CALL/REGISTER when the workbook opens.

## Fingerprint

- `regex_all`: `(?i)\bAuto_Open\b`
- `regex_all`: `(?i)=\s{0,3}(?:EXEC|CALL|REGISTER|FORMULA(?:\.FILL)?|RUN|HALT|GOTO|CHAR|URLDownloadToFileA)\s{0,3}\(`
- `doc_all`: `(?im)^(?:macros\.type=xlm|xlm\.)`
- `doc_all`: `(?i)auto_open`
- `doc_all`: `(?i)\b(?:very ?hidden|veryhidden|hidden)\b`
- groups combined with `any`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
