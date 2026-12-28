# BAT substring obfuscation

*Technique:* Batch %var:~x,y% substring obfuscation (Dosfuscation)  
*Type:* decode  
*Languages / kinds:* batch, text  
*ATT&CK:* T1059.003, T1027

## How it works

Commands are assembled one character at a time from %var:~offset,length% substrings of an alphabet variable. The pure-Python batch expander resolves them without running cmd.exe.

## Fingerprint

- `regex_all`: `(?:%[\w#$@]{1,30}:~-?\d{1,4},-?\d{1,4}%){4}`

## Steps

1. `bat_expand` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
