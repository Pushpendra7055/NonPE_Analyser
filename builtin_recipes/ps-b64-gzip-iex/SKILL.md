# PowerShell Base64 + GZip + IEX

*Technique:* PowerShell Base64 + GZip decompression run with IEX  
*Type:* decode  
*Languages / kinds:* powershell, text, batch  
*ATT&CK:* T1059.001, T1027, T1140

## How it works

The payload is GZip-compressed, Base64-encoded, wrapped in a MemoryStream + IO.Compression.GzipStream + StreamReader and executed with IEX / Invoke-Expression.

## Fingerprint

- `regex_all`: `(?i)FromBase64String\s{0,5}\(`
- `regex_all`: `(?i)GzipStream`
- `regex_all`: `(?i)\b(?:iex|Invoke-Expression)\b|\.Invoke\(|\|\s{0,3}&`

## Steps

1. `regex_extract` pattern="(?i)FromBase64String\\s{0,5}\\(\\s{0,5}['\\\"]([A-Za-z0-9+/=\\s]{16,})['\\\"]", group=1
2. `b64` 
3. `gunzip` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
