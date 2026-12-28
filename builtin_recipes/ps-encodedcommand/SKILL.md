# PowerShell -EncodedCommand

*Technique:* PowerShell -EncodedCommand (Base64 UTF-16LE)  
*Type:* decode  
*Languages / kinds:* powershell, batch, text, vbscript, jscript, hta, wsf, vba  
*ATT&CK:* T1059.001, T1027, T1140

## How it works

powershell.exe accepts any unambiguous prefix of -EncodedCommand (-e, -en, -enc, -ec...) followed by Base64 of the UTF-16LE script text.

## Fingerprint

- `regex_all`: `(?i)(?<![\w-])-e[a-z]{0,14}\s{1,10}['\"]?[A-Za-z0-9+/]{20,}={0,2}`

## Steps

1. `regex_extract` pattern="(?i)(?<![\\w-])-e[a-z]{0,14}\\s{1,10}['\\\"]?([A-Za-z0-9+/]{20,}={0,2})", group=1
2. `b64` 
3. `utf16le` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
