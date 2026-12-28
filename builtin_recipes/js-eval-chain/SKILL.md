# JavaScript eval chain

*Technique:* JavaScript eval / Function chain over an encoded string  
*Type:* decode  
*Languages / kinds:* jscript, jse, hta, wsf  
*ATT&CK:* T1059.007, T1027, T1140

## How it works

The next stage is an escaped / encoded string passed to eval() or new Function(), often nested several times. The emulator captures every eval'd string; the deepest one is the next layer.

## Fingerprint

- `regex_all`: `\b(?:eval|Function)\s{0,3}\(`
- `regex_any`: `\b(?:unescape|atob|decodeURIComponent|String\.fromCharCode)\s{0,3}\(`
- `regex_any`: `\\x[0-9a-fA-F]{2}`
- `regex_any`: `%[0-9A-Fa-f]{2}%[0-9A-Fa-f]{2}`

## Steps

1. `js_emulate` field="evals"

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
