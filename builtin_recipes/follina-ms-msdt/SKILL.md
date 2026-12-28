# Follina ms-msdt

*Technique:* Follina-style ms-msdt protocol handler abuse (CVE-2022-30190)  
*Type:* detection  
*Languages / kinds:* any (document info)  
*ATT&CK:* T1203, T1221, T1218

## How it works

An external oleObject relationship loads an HTML page that sets location.href to an ms-msdt: URI with PCWDiagnostic parameters, abusing the MSDT protocol handler to run code.

## Fingerprint

- `regex_all`: `(?i)\bms-msdt:`
- `doc_any`: `(?im)^links\.(?:target|display|type)=.{0,200}ms-msdt:`
- groups combined with `any`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
