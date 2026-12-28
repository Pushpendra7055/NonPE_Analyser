# VBA AutoOpen + Shell downloader

*Technique:* VBA auto-exec macro that downloads and executes a payload  
*Type:* detection  
*Languages / kinds:* vba, vbscript, text  
*ATT&CK:* T1137, T1204.002, T1105, T1059.005

## How it works

An auto-exec trigger (AutoOpen, Document_Open, Workbook_Open) runs code that downloads a file (URLDownloadToFile, XMLHTTP, WebClient) and executes it with Shell / WScript.Shell.Run.

## Fingerprint

- `regex_all`: `(?i)\b(?:Auto_?Open|AutoExec|Document_Open|Workbook_Open|Auto_Close|Document_Close)\b`
- `regex_all`: `(?i)\b(?:Shell|CreateObject|ShellExecute|WScript\.Shell)\b|\.(?:Run|Exec)\b`
- `regex_any`: `(?i)URLDownloadToFile|XMLHTTP|WinHttp|Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|\b(?:https?|hxxps?)://|powershell|bitsadmin|certutil`
- `doc_all`: `(?im)^macros\.triggers=.{0,40}(?:auto_?open|autoexec|document_open|workbook_open)`
- `doc_all`: `(?im)^macros\.suspicious[.\w]{0,30}=.{0,80}(?:shell|createobject|run|exec)`
- `doc_all`: `(?im)^macros\.suspicious[.\w]{0,30}=.{0,80}(?:urldownloadtofile|xmlhttp|winhttp|download|http|powershell)`
- groups combined with `any`

## Result

Detection only: the technique is recorded in the report's recipes (ctx.recipes_used). `doc_*` regexes run on the flattened document info (`macros.stomped=true`, `links.target=...`, `pdf.keywords./OpenAction=1`, `qr.value=...`).

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
