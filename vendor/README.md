# vendor/

NonPE Analyser has **no runtime CDN calls**. The whole browser UI (single-page app,
code viewer with syntax highlighting, LCS diff, interactive layer graph, QR overlay)
is our own code. It is embedded in `NonPE_Analyser.py` (FRONTEND section) and served
from `/app.js` and `/app.css` under a strict Content-Security-Policy.

So `manifest.json` currently lists **no files**.

## Policy for adding a vendored library

1. Prefer our own code. Vendor only when a library is clearly worth it.
2. Download the package tarball from the npm registry (`https://registry.npmjs.org/<pkg>/-/<pkg>-<ver>.tgz`)
   and copy only the built file you need into this folder.
3. Add an entry to `manifest.json`:
   ```json
   {"path": "lib/x.min.js", "sha256": "<hex>", "license": "MIT",
    "package": "x", "version": "1.2.3", "source": "https://registry.npmjs.org/x/-/x-1.2.3.tgz"}
   ```
4. Add the license text to `THIRD_PARTY_NOTICES.md`.
5. The server serves `/vendor/<path>` only when `service('vendor_assets')` verifies the SHA256
   (`--setup` reports mismatches). Only `.js`, `.css`, `.svg`, `.png`, `.woff2` and `.json` are served.
