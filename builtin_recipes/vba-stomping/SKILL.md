# VBA stomping

*Technique:* VBA stomping (p-code differs from source)  
*Type:* detection  
*Languages / kinds:* any (document info)  
*ATT&CK:* T1564.007, T1137

## How it works

The VBA source was removed or replaced while the compiled p-code still contains the real macro; Office runs the p-code. Detected by the documents section comparing p-code with source.

## Fingerprint

- `doc_any`: `(?im)^macros\.stomped=true$`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
