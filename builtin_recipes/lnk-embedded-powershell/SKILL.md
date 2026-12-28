# LNK with embedded PowerShell

*Technique:* Shortcut (LNK) launching an encoded PowerShell command  
*Type:* decode  
*Languages / kinds:* lnk  
*ATT&CK:* T1204.002, T1059.001, T1027

## How it works

A .lnk shortcut whose command-line arguments (UTF-16LE StringData) run powershell with -EncodedCommand. Removing the UTF-16 nulls exposes the argument, which decodes as Base64 UTF-16LE.

## Fingerprint

- `regex_all`: `(?i)powershell`
- `regex_all`: `(?i)(?<![\w-])-e[a-z]{0,14}\s{1,10}['\"]?[A-Za-z0-9+/]{20,}={0,2}`

## Steps

1. `strip_nulls` 
2. `regex_extract` pattern="(?i)(?<![\\w-])-e[a-z]{0,14}\\s{1,10}['\\\"]?([A-Za-z0-9+/]{20,}={0,2})", group=1
3. `b64` 
4. `utf16le` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
