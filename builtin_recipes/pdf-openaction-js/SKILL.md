# PDF OpenAction JavaScript

*Technique:* PDF /OpenAction running JavaScript on open  
*Type:* detection  
*Languages / kinds:* any (document info)  
*ATT&CK:* T1204.002, T1059.007

## How it works

The PDF catalog's /OpenAction (or /AA) points to a JavaScript action, so the script runs as soon as the reader opens the file.

## Fingerprint

- `regex_all`: `/OpenAction\b`
- `regex_all`: `/(?:JS|JavaScript)\b`
- `doc_all`: `(?im)^pdf\.keywords\./?OpenAction=[1-9]`
- `doc_all`: `(?im)^pdf\.keywords\./?(?:JS|JavaScript)=[1-9]`
- groups combined with `any`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
