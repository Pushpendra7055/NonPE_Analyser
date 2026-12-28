# BAT set/call chains

*Technique:* Batch set/call variable concatenation  
*Type:* decode  
*Languages / kinds:* batch, text  
*ATT&CK:* T1059.003, T1027

## How it works

The command line is split over many set statements and re-assembled by concatenating %a%%b%%c% (or !delayed! variables), often through call.

## Fingerprint

- `regex_all`: `(?im)^\s{0,10}@?set\s{1,5}\"?[\w#$]{1,30}=`
- `regex_any`: `(?i)\bcall\s{1,5}%`
- `regex_any`: `(?:%[\w#$]{1,30}%){3}`
- `regex_any`: `(?:![\w#$]{1,30}!){3}`

## Steps

1. `bat_expand` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
