# VBE / JSE script encoding

*Technique:* Windows Script Encoder (VBE/JSE) encoded script  
*Type:* decode  
*Languages / kinds:* vbe, jse, vbscript, jscript, hta, wsf, text  
*ATT&CK:* T1059.005, T1027

## How it works

screnc.exe encodes VBScript/JScript between #@~^XXXXXX== and XXXXXX==^#~@ with a fixed substitution table; the decode is deterministic.

## Fingerprint

- `regex_all`: `#@~\^[A-Za-z0-9+/]{6}==`

## Steps

1. `vbe_decode` 

## Golden tests

Benign synthetic inputs in `tests/` (`.in` input, `.out` exact output, `.json` meta: contains / match / document / lang). URLs are defanged.

## Notes for v2 patches

Fingerprint the obfuscator's structure, never random identifiers, keys or offsets.
