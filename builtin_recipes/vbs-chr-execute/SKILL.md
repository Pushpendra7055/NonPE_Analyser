# VBScript Chr() chain + Execute

*Technique:* VBScript Chr() concatenation executed with Execute  
*Type:* decode  
*Languages / kinds:* vbscript, vba, hta, wsf, text  
*ATT&CK:* T1059.005, T1027

## How it works

The code is rebuilt from Chr()/ChrW() calls (often with arithmetic) and run with Execute / ExecuteGlobal / Eval. The VBScript emulator hooks Execute and returns the rebuilt code.

## Fingerprint

- `regex_all`: `(?i)(?:\bChrW?\s{0,3}\(\s{0,3}[\d&Hh]{1,8}[^)]{0,20}\)\s{0,3}&\s{0,3}){3}`
- `regex_all`: `(?i)\b(?:Execute|ExecuteGlobal|Eval)\b`

## Steps

1. `vbs_emulate` field="auto"

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
