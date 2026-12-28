# PowerShell char-array / format-string

*Technique:* PowerShell [char] array and -f format-string obfuscation  
*Type:* decode  
*Languages / kinds:* powershell, text  
*ATT&CK:* T1059.001, T1027

## How it works

Strings are rebuilt at run time from [char] code arrays joined with -join, or from '{1}{0}' -f reordering. The PowerShell simplifier folds them back to literals.

## Fingerprint

- `regex_any`: `(?i)\[char\]\s{0,3}\(?\s{0,3}\d{2,3}`
- `regex_any`: `(?i)['\"][^'\"]{0,200}\{\d{1,3}\}[^'\"]{0,200}\{\d{1,3}\}[^'\"]{0,200}['\"]\s{0,3}-f\b`
- `regex_any`: `(?i)\[char\[\]\]\s{0,3}\(\s{0,3}\d{1,3}\s{0,3},`

## Steps

1. `ps_simplify` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
