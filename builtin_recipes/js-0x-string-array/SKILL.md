# JavaScript _0x string array

*Technique:* javascript-obfuscator _0x string array  
*Type:* decode  
*Languages / kinds:* jscript, jse, hta, wsf, text  
*ATT&CK:* T1059.007, T1027

## How it works

javascript-obfuscator moves every string literal into a (rotated) _0x array accessed through a decoder function. Emulating the script (no host bindings) recovers the eval'd code / executed commands.

## Fingerprint

- `regex_all`: `\b_0x[0-9a-f]{4,6}\b`
- `regex_all`: `(?:var|let|const)\s{1,5}_0x[0-9a-f]{4,6}\s{0,3}=\s{0,3}\[|function\s{1,5}_0x[0-9a-f]{4,6}\s{0,3}\(`

## Steps

1. `js_emulate` field="auto"

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
