# Remote template injection

*Technique:* Office remote template injection  
*Type:* detection  
*Languages / kinds:* any (document info)  
*ATT&CK:* T1221

## How it works

settings.xml.rels (or document.xml.rels) references an attachedTemplate / oleObject with TargetMode="External", so Word fetches a remote macro template when the document opens.

## Fingerprint

- `regex_all`: `(?i)relationships/(?:attachedTemplate|oleObject|frame|subDocument)`
- `regex_all`: `(?i)TargetMode\s{0,3}=\s{0,3}[\"']External[\"']`
- `doc_any`: `(?im)^links\.type=.{0,40}template`
- `doc_any`: `(?im)^structure\.note=.{0,80}(?:remote|external) template`
- groups combined with `any`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
