# =============================================================================
# QR
# =============================================================================
#
# QR-code and image phishing ("quishing").
#
# * ``render_pages`` renders PDF pages ONLY inside an isolated child process
#   (``NonPE_Analyser.py _render-pdf`` via core ``run_isolated``): no network,
#   time + memory caps, PyMuPDF without JavaScript.  The same child returns the
#   visible text under link rectangles and the page text layer.
# * ``decode_barcodes`` tries zxing-cpp, then OpenCV, then pyzbar over a set of
#   preprocessing variants; ``classify_qr_value`` labels values and flags
#   phishing traits; ``reencode_png`` makes safe PNG thumbnails.
# * Extractors: kind ``image`` (any image layer) and kind ``pdf`` (image
#   XObjects + rendered pages at two resolutions), filling ``ctx.document``
#   ``qr``, ``images``, ``lures`` and ``ocr``.

import email as _qr_email
import email.policy as _qr_email_policy
import unicodedata as _qr_unicodedata
import urllib.parse as _qr_urlparse

QR_RENDER_DPIS: tuple[int, ...] = (110, 220)
QR_MAX_RENDER_PAGES = 10
_QR_MAX_RENDER_PIXELS = 24_000_000          # per rendered page image
_QR_MAX_RENDER_OUTPUT = 160 * 1024 * 1024   # total PNG bytes returned by the child
_QR_MAX_IMAGE_PIXELS = 60_000_000           # images we are willing to decode
_QR_DECODE_MAX_SIDE = 4000
_QR_MAX_PDF_IMAGES = 40
_QR_REQ_MAGIC = b"NPAR"

# --- value classification ---------------------------------------------------------

_QR_SHORTENERS = frozenset((
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd",
    "qrco.de", "bl.ink", "lnkd.in", "shorte.st", "adf.ly", "soo.gd", "x.co", "short.io",
    "l.ead.me", "me-qr.com", "qr.io", "q-r.to", "urlz.fr", "tny.im", "clck.ru", "u.to",
    "shorturl.ly", "cli.re", "2u.pw", "surl.li", "linktr.ee", "t.me", "wa.me", "y2u.be",
    "bit.do", "mcaf.ee", "1url.com", "dub.sh", "go.gl", "trib.al", "qrfy.io",
))
_QR_ABUSED_HOSTS = (
    # cloud storage / file sharing
    "drive.google.com", "docs.google.com", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "onedrive.live.com", "1drv.ms", "sharepoint.com",
    "dropbox.com", "dl.dropboxusercontent.com", "box.com", "wetransfer.com", "we.tl",
    "mega.nz", "mediafire.com", "s3.amazonaws.com", "amazonaws.com", "blob.core.windows.net",
    "web.core.windows.net", "azurewebsites.net", "azureedge.net", "cloudfront.net", "r2.dev",
    "pages.dev", "workers.dev", "netlify.app", "vercel.app", "github.io",
    "githubusercontent.com", "glitch.me", "herokuapp.com", "firebaseapp.com", "web.app",
    "repl.co", "replit.app", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "onrender.com",
    "fly.dev", "surge.sh", "pastebin.com", "dweb.link",
    # form / site builders
    "forms.office.com", "forms.gle", "typeform.com", "jotform.com", "formstack.com",
    "wufoo.com", "123formbuilder.com", "surveymonkey.com", "cognitoforms.com",
    "sites.google.com", "wixsite.com", "weebly.com", "webflow.io", "notion.site",
    "sway.office.com", "sway.cloud.microsoft", "canva.site", "my.canva.site", "carrd.co",
    "framer.app", "godaddysites.com", "square.site", "zohopublic.com", "hubspotpagebuilder.com",
    "formspree.io", "getform.io", "paperform.co", "tally.so", "airtable.com",
    # IPFS gateways
    "ipfs.io", "cloudflare-ipfs.com", "gateway.pinata.cloud", "ipfs.fleek.co",
    "nftstorage.link", "w3s.link", "4everland.io", "infura-ipfs.io", "ipfs.dweb.link",
)
_QR_BRANDS = (
    "microsoft", "office365", "office", "outlook", "onedrive", "sharepoint", "teams",
    "docusign", "adobe", "paypal", "apple", "icloud", "amazon", "netflix", "google", "gmail",
    "dropbox", "wellsfargo", "chase", "bankofamerica", "citibank", "hsbc", "barclays",
    "dhl", "fedex", "usps", "linkedin", "facebook", "instagram", "whatsapp",
    "coinbase", "binance", "metamask", "okta", "citrix", "zoom", "webex", "intuit",
    "quickbooks", "stripe", "salesforce", "wetransfer", "irs", "hmrc", "yahoo", "aol",
    "zimbra", "roundcube", "godaddy", "norton", "mcafee", "steam", "discord",
)
_QR_BRAND_DOMAINS = frozenset((
    "microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com",
    "outlook.com", "sharepoint.com", "onedrive.com", "teams.microsoft.com", "docusign.com",
    "docusign.net", "adobe.com", "paypal.com", "apple.com", "icloud.com", "amazon.com",
    "netflix.com", "google.com", "gmail.com", "dropbox.com", "wellsfargo.com", "chase.com",
    "bankofamerica.com", "dhl.com", "fedex.com", "ups.com", "usps.com", "linkedin.com",
    "facebook.com", "instagram.com", "whatsapp.com", "coinbase.com", "binance.com",
    "okta.com", "citrix.com", "zoom.us", "webex.com", "intuit.com", "stripe.com",
    "salesforce.com", "wetransfer.com", "irs.gov", "yahoo.com", "godaddy.com",
))
_QR_CRED_WORDS = (
    "login", "log-in", "logon", "log-on", "signin", "sign-in", "signon", "sso", "auth",
    "oauth", "oauth2", "authenticate", "authentication", "authorize", "verify",
    "verification", "validate", "validation", "account", "accounts", "myaccount",
    "wp-admin", "wp-login", "owa", "webmail", "mail", "password", "passwd", "reset",
    "recover", "recovery", "unlock", "secure", "security", "update", "confirm", "billing",
    "credential", "credentials", "session", "mfa", "2fa", "otp", "portal", "webscr", "adfs",
    "saml", "idp", "token", "wallet", "kyc", "suspended", "locked",
)
_QR_CRED_RE = re.compile(r"(?i)(?:^|[/_.\-?=&#])(" + "|".join(re.escape(w) for w in _QR_CRED_WORDS)
                         + r")(?:\.php|\.html?|\.aspx?|\.jsp)?(?=$|[/_.\-?=&#])")
_QR_CRED_HOST_LABELS = frozenset(("login", "signin", "sign-in", "logon", "auth", "account",
                                  "accounts", "secure", "verify", "sso", "webmail", "owa",
                                  "portal", "id", "mfa", "password", "billing"))
_QR_REDIRECT_PARAMS = frozenset(("url", "redirect", "redirect_url", "redirect_uri", "redir",
                                 "next", "return", "returnurl", "return_url", "return_to",
                                 "returnto", "goto", "dest", "destination", "continue", "target",
                                 "link", "out", "rurl", "forward", "callback", "jump", "location"))
_QR_REDIRECT_SHORT = frozenset(("u", "r", "to", "q", "l", "go", "s"))
_QR_SUSPICIOUS_TLDS = frozenset(("zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml",
                                 "cf", "ga", "work", "rest", "cam", "monster", "lol", "quest",
                                 "sbs", "cfd", "bond", "icu", "buzz", "shop", "live", "support"))
_QR_TWO_LEVEL_SUFFIXES = frozenset(("co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
                                    "org.au", "co.jp", "co.nz", "co.za", "com.br", "com.cn",
                                    "com.mx", "com.tr", "co.in", "co.kr", "com.sg", "com.hk",
                                    "com.ar", "com.pl", "co.id", "com.my"))
_QR_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]{1,64}@(?:[a-z0-9\-]{1,63}\.)+[a-z]{2,24}\b")
_QR_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
_QR_URL_IN_TEXT_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']{3,}")
_QR_STRONG_TRAITS = frozenset(("credential_path", "blob_uri", "brand_in_subdomain_or_path",
                               "brand_lookalike_domain", "victim_email_in_url",
                               "victim_email_base64", "homoglyph_mixed_script",
                               "userinfo_obfuscation"))


def _qr_registrable(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _QR_TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _qr_host_match(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _qr_random_label(label: str) -> bool:
    """Heuristic for algorithmically generated / random-looking domain labels."""
    s = re.sub(r"[^a-z0-9]", "", label.lower())
    if len(s) < 7:
        return False
    letters = re.sub(r"[^a-z]", "", s)
    if not letters:
        return len(s) >= 10
    vowels = sum(ch in "aeiouy" for ch in letters)
    vratio = vowels / len(letters)
    run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", letters)), default=0)
    digits = sum(ch.isdigit() for ch in s)
    ent = entropy(s.encode())
    if vratio < 0.15 and len(letters) >= 6:
        return True
    if run >= 5:
        return True
    if digits >= 3 and len(letters) >= 4 and ent >= 3.2:
        return True
    return len(s) >= 16 and ent >= 3.8


def _qr_scripts(text: str) -> set[str]:
    out = set()
    for ch in text:
        if ch.isalpha():
            try:
                out.add(_qr_unicodedata.name(ch).split(" ")[0])
            except ValueError:
                out.add("UNKNOWN")
    return out


def _qr_find_emails(url: str) -> tuple[list[str], list[str]]:
    """Return (plain emails, base64-encoded emails) found anywhere in a URL."""
    plain: list[str] = []
    encoded: list[str] = []
    text = url
    for _ in range(2):
        text = _qr_urlparse.unquote(text)
    for m in _QR_EMAIL_RE.finditer(text):
        if m.group(0).lower() not in (e.lower() for e in plain):
            plain.append(m.group(0))
    for m in _QR_B64_TOKEN_RE.finditer(text):
        tok = m.group(0)
        core_tok = tok.rstrip("=")
        for alt in (core_tok, core_tok[1:], core_tok[:-1]):
            if len(alt) < 8:
                continue
            padded = alt + "=" * (-len(alt) % 4)
            raw = b""
            for fn in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw = fn(padded.replace("-", "+").replace("_", "/") if fn is base64.b64decode
                             else padded)
                    break
                except (binascii.Error, ValueError):
                    raw = b""
            if not raw:
                continue
            dec = raw.decode("utf-8", "ignore")
            em = _QR_EMAIL_RE.search(dec)
            if em and printable_ratio(dec) > 0.9:
                if em.group(0) not in encoded:
                    encoded.append(em.group(0))
                break
    return plain, encoded


def _qr_classify_url(url: str, out: dict) -> None:
    traits: list[str] = out["traits"]
    details: dict[str, str] = out["details"]

    def add(trait: str, detail: str = "") -> None:
        if trait not in traits:
            traits.append(trait)
            if detail:
                details[trait] = detail[:300]

    u = url.strip()
    if re.match(r"(?i)^blob:", u):
        # blob: URIs are phishing pages assembled in the browser (Barracuda, Oct 2024).
        add("blob_uri", u[:80])
        u = u[5:]
        if not re.match(r"(?i)^(?:https?|ftp)://", u):
            return
    if re.match(r"(?i)^(javascript|vbscript):", u):
        add("script_uri", u[:60])
        return
    if re.match(r"(?i)^data:", u):
        add("data_uri", u[:60])
        return
    if re.match(r"(?i)^www\.", u):
        u = "http://" + u
    try:
        parts = _qr_urlparse.urlsplit(u)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        add("malformed_url")
        return
    out["url"] = u
    if parts.scheme.lower() == "http":
        add("no_tls")
    if "@" in (parts.netloc or "") and parts.username is not None:
        add("userinfo_obfuscation", f"text before '@' in the host part: {parts.username[:60]}")
    if port and port not in (80, 443):
        add("non_standard_port", str(port))
    raw_host = host
    try:
        uni_host = raw_host.encode("ascii").decode("idna") if "xn--" in raw_host else raw_host
    except (UnicodeError, ValueError):
        uni_host = raw_host
    out["host"] = raw_host
    if not raw_host:
        return
    # IP-literal hosts (dotted, integer, hex forms).
    ip_lit = None
    with contextlib.suppress(ValueError):
        ip_lit = str(ipaddress.ip_address(raw_host.strip("[]")))
    if ip_lit is None and re.fullmatch(r"(?:0x[0-9a-f]{1,8}|\d{8,10})", raw_host):
        with contextlib.suppress(ValueError):
            ip_lit = str(ipaddress.ip_address(int(raw_host, 0)))
    if ip_lit:
        add("ip_literal_host", ip_lit)
        out["ip"] = ip_lit
    else:
        if "xn--" in raw_host:
            add("punycode_domain", f"{raw_host} -> {uni_host}")
        if any(ord(c) > 127 for c in uni_host):
            for label in uni_host.split("."):
                scripts = _qr_scripts(label)
                if len(scripts) > 1 or (scripts and scripts != {"LATIN"}):
                    add("homoglyph_mixed_script", f"{label}: {', '.join(sorted(scripts))}")
                    break
            if "punycode_domain" not in traits:
                add("idn_domain", uni_host)
        reg = _qr_registrable(raw_host)
        out["registrable_domain"] = reg
        reg_label = reg.split(".")[0]
        tld = raw_host.rsplit(".", 1)[-1]
        if raw_host in _QR_SHORTENERS or reg in _QR_SHORTENERS:
            add("url_shortener", reg)
        for dom in _QR_ABUSED_HOSTS:
            if _qr_host_match(raw_host, dom):
                add("abused_legit_host", dom)
                break
        if "/ipfs/" in (parts.path or "").lower() or ".ipfs." in raw_host:
            add("abused_legit_host", "IPFS gateway")
        if tld in _QR_SUSPICIOUS_TLDS:
            add("suspicious_tld", "." + tld)
        if _qr_random_label(reg_label):
            add("random_looking_domain", reg)
        sub_labels = raw_host[: -len(reg)].rstrip(".").split(".") if raw_host != reg else []
        if any(lbl in _QR_CRED_HOST_LABELS for lbl in sub_labels):
            add("credential_keyword_host", raw_host)
        if not any(_qr_host_match(raw_host, d) for d in _QR_BRAND_DOMAINS):
            for brand in _QR_BRANDS:
                if len(brand) >= 5 and brand in reg_label and reg_label != brand:
                    add("brand_lookalike_domain", f"{reg} imitates {brand}")
                    break
    # Brand names in a subdomain or the path (not on the brand's own domain).
    reg = out.get("registrable_domain") or ""
    if not any(_qr_host_match(raw_host, d) for d in _QR_BRAND_DOMAINS):
        sub_text = raw_host[: -len(reg)].rstrip(".") if reg and raw_host != reg else ""
        path_l = _qr_urlparse.unquote((parts.path or "") + "?" + (parts.query or "")).lower()
        for brand in _QR_BRANDS:
            if len(brand) <= 5:
                pat = re.compile(r"(?:^|[^a-z])" + brand + r"(?:[^a-z]|$)")
                hit = pat.search(sub_text) or pat.search(path_l)
            else:
                hit = brand in sub_text or brand in path_l
            if hit:
                add("brand_in_subdomain_or_path", brand)
                break
    # Credential-harvest paths.
    path_q = (parts.path or "") + ("?" + parts.query if parts.query else "")
    m = _QR_CRED_RE.search(path_q)
    if m:
        add("credential_path", m.group(1))
    # Open redirects.
    with contextlib.suppress(ValueError):
        for k, v in _qr_urlparse.parse_qsl(parts.query or "", keep_blank_values=True):
            kl = k.lower()
            vu = _qr_urlparse.unquote(v)
            urlish = bool(re.match(r"(?i)^(?:https?:)?//|^www\.|^[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?:/|$)",
                                   vu))
            if (kl in _QR_REDIRECT_PARAMS and v) or (kl in _QR_REDIRECT_SHORT and urlish):
                add("open_redirect_param", f"{k}={vu[:80]}")
                break
    no_userinfo = u.replace(parts.netloc, parts.netloc.rsplit("@", 1)[-1], 1) if parts.netloc else u
    plain, encoded = _qr_find_emails(no_userinfo)
    if plain:
        add("victim_email_in_url", ", ".join(plain[:3]))
    if encoded:
        add("victim_email_base64", ", ".join(encoded[:3]))
    out["emails"] = list(dict.fromkeys(plain + encoded))


@provide("classify_qr_value")
def classify_qr_value(value: str) -> dict:
    """Classify a decoded barcode value and flag phishing traits.

    Returns ``{"class": url|mailto|tel|wifi|sms|geo|text, "value",
    "value_defanged", "url", "host", "traits": [...], "details": {trait: str},
    "emails": [...], "phishing": bool, "severity": info|low|medium|high}``.
    """
    v = (value or "").strip().strip("\x00")
    out: dict[str, Any] = {"class": "text", "value": v, "value_defanged": defang(v, "url"),
                           "url": None, "host": None, "traits": [], "details": {},
                           "emails": [], "phishing": False, "severity": "info"}
    low = v.lower()
    if re.match(r"(?i)^(?:https?|ftp)://", v) or re.match(r"(?i)^www\.[^\s]+\.[a-z]{2,}", v) or \
            re.match(r"(?i)^(?:javascript|vbscript|data|blob):", v):
        out["class"] = "url"
        _qr_classify_url(v.split()[0] if " " not in v[:8] else v, out)
    elif low.startswith("mailto:") or low.startswith("matmsg:"):
        out["class"] = "mailto"
        addr = v[7:].split("?", 1)[0] if low.startswith("mailto:") else \
            (re.search(r"(?i)TO:([^;]+)", v) or [None, ""])[1]
        out["emails"] = [_qr_urlparse.unquote(addr)] if addr else []
        out["value_defanged"] = defang(v, "url")
    elif low.startswith("tel:"):
        out["class"] = "tel"
        out["value_defanged"] = v
    elif low.startswith("smsto:") or low.startswith("sms:") or low.startswith("mms:"):
        out["class"] = "sms"
    elif low.startswith("wifi:"):
        out["class"] = "wifi"
        ssid = re.search(r"(?i)(?:^WIFI:|;)S:((?:\\.|[^;])*)", v)
        auth = re.search(r"(?i)(?:^WIFI:|;)T:([^;]*)", v)
        out["details"]["ssid"] = ssid.group(1) if ssid else ""
        out["details"]["auth"] = auth.group(1) if auth else ""
        out["value_defanged"] = re.sub(r"(?i)(;|^WIFI:)P:((?:\\.|[^;])*)", r"\1P:***", v)
    elif low.startswith("geo:"):
        out["class"] = "geo"
        out["value_defanged"] = v
    else:
        if low.startswith("begin:vcard") or low.startswith("mecard:"):
            out["traits"].append("contact_card")
        emails = _QR_EMAIL_RE.findall(v)
        out["emails"] = emails[:10]
    if out["class"] in ("text", "sms", "mailto") and out["class"] != "url":
        m = _QR_URL_IN_TEXT_RE.search(v)
        if m:
            sub = classify_qr_value(m.group(0).rstrip(".,;)"))
            out["url"] = sub.get("url")
            out["host"] = sub.get("host")
            out["traits"] = list(dict.fromkeys(out["traits"] + ["embedded_url"] + sub["traits"]))
            out["details"].update(sub["details"])
    traits = set(out["traits"])
    strong = traits & _QR_STRONG_TRAITS
    weak = traits - _QR_STRONG_TRAITS - {"no_tls", "embedded_url", "contact_card", "idn_domain"}
    has_url = bool(out["url"])
    out["phishing"] = has_url and bool(strong or len(weak) >= 2 or (
        "credential_keyword_host" in traits and len(weak) >= 1))
    if out["phishing"]:
        out["severity"] = "high"
    elif has_url and weak:
        out["severity"] = "medium"
    elif has_url:
        out["severity"] = "low"
    return out


# --- images -----------------------------------------------------------------------------

def _qr_pil() -> Any:
    return optional_import("PIL.Image")


def _qr_open_image(img: Any) -> Any:
    """bytes / PIL image / numpy array -> loaded PIL image (size-guarded)."""
    Image = _qr_pil()
    if Image is None:
        raise ServiceUnavailable("Pillow is not installed")
    if isinstance(img, Image.Image):
        return img
    np = optional_import("numpy")
    if np is not None and isinstance(img, np.ndarray):
        return Image.fromarray(img)
    if isinstance(img, (bytes, bytearray, memoryview)):
        im = Image.open(io.BytesIO(bytes(img)))
        w, h = im.size
        if w * h > _QR_MAX_IMAGE_PIXELS:
            with contextlib.suppress(Exception):
                im.draft("L", (_QR_DECODE_MAX_SIDE, _QR_DECODE_MAX_SIDE))
            if im.size[0] * im.size[1] > _QR_MAX_IMAGE_PIXELS:
                raise LimitExceeded(f"image too large ({w}x{h})")
        with contextlib.suppress(EOFError):
            im.seek(0)
        im.load()
        return im
    raise TypeError(f"unsupported image type {type(img).__name__}")


def _qr_to_gray(im: Any) -> Any:
    if im.mode in ("RGBA", "LA", "PA") or (im.mode == "P" and "transparency" in im.info):
        Image = _qr_pil()
        bg = Image.new("RGBA", im.size, (255, 255, 255, 255))
        bg.alpha_composite(im.convert("RGBA"))
        im = bg
    return im.convert("L")


@provide("reencode_png")
def reencode_png(image_bytes: bytes, max_side: int = 1024) -> bytes:
    """Re-encode any image as a metadata-free PNG no larger than ``max_side``."""
    Image = _qr_pil()
    if Image is None:
        raise ServiceUnavailable("Pillow is not installed")
    im = _qr_open_image(image_bytes)
    mode = im.mode
    if mode in ("RGBA", "LA", "PA") or (mode == "P" and "transparency" in im.info):
        im = im.convert("RGBA")
    elif mode not in ("L", "RGB"):
        im = im.convert("RGB")
    if max(im.size) > max_side > 0:
        im = im.copy()
        im.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)
    clean = Image.frombytes(im.mode, im.size, im.tobytes())   # drops every info/metadata chunk
    buf = io.BytesIO()
    clean.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _qr_png_from_pil(im: Any) -> bytes:
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


# --- barcode decoding ---------------------------------------------------------------

def _qr_otsu(arr: Any) -> Any:
    np = optional_import("numpy")
    hist = np.bincount(arr.ravel(), minlength=256).astype(np.float64)
    total = arr.size
    sum_all = float(np.dot(np.arange(256), hist))
    w_b = sum_b = 0.0
    best, thr = -1.0, 127
    for t in range(256):
        w_b += hist[t]
        if w_b == 0:
            continue
        w_f = total - w_b
        if w_f == 0:
            break
        sum_b += t * hist[t]
        m_b, m_f = sum_b / w_b, (sum_all - sum_b) / w_f
        between = w_b * w_f * (m_b - m_f) ** 2
        if between > best:
            best, thr = between, t
    return ((arr > thr) * 255).astype(np.uint8)


def _qr_variants(gray: Any, thorough: bool) -> Iterator[tuple[str, Any, Callable]]:
    """Yield (name, array, map_point_back) preprocessing variants."""
    np = optional_import("numpy")
    cv2 = optional_import("cv2")
    h, w = gray.shape[:2]
    ident = (lambda x, y: (x, y))
    yield "gray", gray, ident
    pad = max(16, min(h, w) // 10)
    yield "padded", np.pad(gray, pad, constant_values=255), (lambda x, y, p=pad: (x - p, y - p))
    yield "otsu", _qr_otsu(gray), ident
    if cv2 is not None and min(h, w) >= 32:
        with contextlib.suppress(Exception):
            yield "adaptive", cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                                                    cv2.THRESH_BINARY, 31, 10), ident
    if not thorough:
        return
    yield "invert", (255 - gray).astype(np.uint8), ident
    if max(h, w) <= 2000:
        yield "scale2", np.repeat(np.repeat(gray, 2, axis=0), 2, axis=1), \
            (lambda x, y: (x / 2.0, y / 2.0))
    if min(h, w) >= 400:
        yield "scale05", np.ascontiguousarray(gray[::2, ::2]), (lambda x, y: (x * 2.0, y * 2.0))
    yield "rot90", np.ascontiguousarray(np.rot90(gray, 1)), (lambda x, y, W=w: (W - 1 - y, x))
    yield "rot180", np.ascontiguousarray(np.rot90(gray, 2)), \
        (lambda x, y, W=w, H=h: (W - 1 - x, H - 1 - y))
    yield "rot270", np.ascontiguousarray(np.rot90(gray, 3)), (lambda x, y, H=h: (y, H - 1 - x))


def _qr_bbox(points: list[tuple[float, float]], back: Callable, scale: float) -> list[int]:
    pts = [back(x, y) for x, y in points]
    xs = [p[0] / scale for p in pts]
    ys = [p[1] / scale for p in pts]
    if not xs:
        return [0, 0, 0, 0]
    x0, y0 = max(0, int(min(xs))), max(0, int(min(ys)))
    return [x0, y0, int(max(xs)) - x0 + 1, int(max(ys)) - y0 + 1]


def _qr_decode_zxing(arr: Any) -> list[tuple[str, str, list, bytes]]:
    zx = optional_import("zxingcpp")
    if zx is None:
        return []
    kwargs: dict[str, Any] = {}
    fmts = getattr(zx.BarcodeFormat, "AllReadable", None) or getattr(zx.BarcodeFormat, "Any", None)
    if fmts is not None:
        kwargs["formats"] = fmts
    try:
        res = zx.read_barcodes(arr, **kwargs)
    except Exception:  # noqa: BLE001
        return []
    out = []
    for b in res:
        if hasattr(b, "valid") and not b.valid:
            continue
        p = b.position
        pts = [(p.top_left.x, p.top_left.y), (p.top_right.x, p.top_right.y),
               (p.bottom_right.x, p.bottom_right.y), (p.bottom_left.x, p.bottom_left.y)]
        fmt = getattr(b.format, "name", None) or str(b.format)
        raw = b""
        with contextlib.suppress(Exception):
            raw = bytes(b.bytes)
        out.append((fmt, b.text or raw.decode("utf-8", "replace"), pts, raw))
    return out


def _qr_decode_opencv(arr: Any) -> list[tuple[str, str, list, bytes]]:
    cv2 = optional_import("cv2")
    if cv2 is None:
        return []
    out = []
    try:
        ok, values, points, _ = cv2.QRCodeDetector().detectAndDecodeMulti(arr)
    except Exception:  # noqa: BLE001
        return []
    if not ok or points is None:
        return []
    for val, pts in zip(values, points, strict=False):
        if val:
            out.append(("QRCode", val, [(float(x), float(y)) for x, y in pts], val.encode()))
    return out


def _qr_decode_pyzbar(arr: Any) -> list[tuple[str, str, list, bytes]]:
    pz = optional_import("pyzbar.pyzbar")
    if pz is None:
        return []
    names = {"QRCODE": "QRCode", "PDF417": "PDF417", "CODE128": "Code128", "EAN13": "EAN13",
             "CODE39": "Code39", "DATABAR": "DataBar", "I25": "ITF", "UPCA": "UPCA"}
    try:
        res = pz.decode(arr)
    except Exception:  # noqa: BLE001
        return []
    out = []
    for r in res:
        raw = bytes(r.data)
        left, top, wd, ht = r.rect
        pts = [(left, top), (left + wd, top), (left + wd, top + ht), (left, top + ht)]
        typ = getattr(r, "type", "")
        out.append((names.get(typ, typ), raw.decode("utf-8", "replace"), pts, raw))
    return out


_QR_DECODERS = (("zxing-cpp", "_qr_decode_zxing"), ("opencv", "_qr_decode_opencv"),
                ("pyzbar", "_qr_decode_pyzbar"))


def _qr_scan(arr: Any, thorough: bool, to_orig: Callable, skip: set[str],
             fast: bool = False) -> dict[str, dict]:
    """One decode pass over the preprocessing variants of ``arr`` (early exit on hits).

    ``fast`` (re-scan passes): zxing-cpp only, on the plain and padded variants.
    """
    found: dict[str, dict] = {}
    for vi, (vname, varr, back) in enumerate(_qr_variants(arr, thorough)):
        if fast and vi >= 2:
            break
        for dname, fname in _QR_DECODERS[:1] if fast else _QR_DECODERS:
            for fmt, val, pts, _raw in globals()[fname](varr):
                if not val or val in found or val in skip:
                    continue
                found[val] = {"format": fmt, "value": val, "decoder": dname, "variant": vname,
                              "bbox": _qr_bbox(pts, lambda x, y, b=back: to_orig(*b(x, y)), 1.0)}
            if found:
                return found      # early exit: first decoder/variant with new codes wins
    return found


def _qr_inside(inner: list[int], outer: list[int]) -> bool:
    cx, cy = inner[0] + inner[2] / 2, inner[1] + inner[3] / 2
    return (outer[0] <= cx <= outer[0] + outer[2] and outer[1] <= cy <= outer[1] + outer[3]
            and inner[2] * inner[3] < outer[2] * outer[3])


@provide("decode_barcodes")
def decode_barcodes(img: Any, thorough: bool = True, nested: bool = True) -> list[dict]:
    """Decode every barcode in an image (PNG/JPEG/... bytes, PIL image or numpy array).

    zxing-cpp first (QR, Micro QR, Aztec, DataMatrix, PDF417, linear codes), then
    OpenCV ``detectAndDecodeMulti``, then pyzbar, over preprocessing variants
    (grayscale, quiet-zone padding, Otsu/adaptive threshold, invert, x2/x0.5
    scale, 90/180/270 rotation) with early exit.  With ``nested`` every found
    code is masked and the image decoded again, and the area inside each code
    is re-decoded at 2x and 4x to expose inner codes (Tycoon 2FA "nested QR",
    Barracuda Aug 2025).  Returns ``{"format", "value", "bbox": [x, y, w, h],
    "decoder", "variant", "pass", "nested_in"}`` deduplicated by value; ``bbox``
    is in the input image's pixel space.
    """
    np = optional_import("numpy")
    if np is None:
        raise ServiceUnavailable("numpy is not installed")
    im = _qr_to_gray(_qr_open_image(img))
    scale = 1.0
    if max(im.size) > _QR_DECODE_MAX_SIDE:
        scale = _QR_DECODE_MAX_SIDE / max(im.size)
        im = im.resize((max(1, int(im.size[0] * scale)), max(1, int(im.size[1] * scale))))
    gray = np.ascontiguousarray(np.asarray(im, dtype=np.uint8))
    unscale = (lambda x, y: (x / scale, y / scale))
    found = _qr_scan(gray, thorough, unscale, set())
    for h in found.values():
        h["pass"] = "direct"
    if nested and found:
        # (1) mask every decoded code and decode again (up to 3 rounds)
        work = gray.copy()
        for rnd in range(3):
            for h in found.values():
                x, y, w, hh = (int(v * scale) for v in h["bbox"])
                work[max(0, y - 2):y + hh + 2, max(0, x - 2):x + w + 2] = 255
            new = _qr_scan(work, False, unscale, set(found), fast=True)
            if not new:
                break
            for h in new.values():
                h["pass"] = f"masked{rnd + 1}"
            found.update(new)
        # (2) the area inside each code at 2x / 4x (small inner codes)
        for outer in list(found.values()):
            x, y, w, hh = (int(v * scale) for v in outer["bbox"])
            if w < 20 or hh < 20 or max(w, hh) > 1200:
                continue
            crop = gray[y:y + hh, x:x + w].copy()
            # Blank the outer code's three finder corners so only an inner code can match.
            fs = int(0.25 * min(w, hh))
            crop[:fs, :fs] = 255
            crop[:fs, w - fs:] = 255
            crop[hh - fs:, :fs] = 255
            for f in (2, 4):
                if max(crop.shape) * f > _QR_DECODE_MAX_SIDE:
                    break
                up = np.ascontiguousarray(np.repeat(np.repeat(crop, f, axis=0), f, axis=1))
                new = _qr_scan(up, False, (lambda px, py, f=f, x=x, y=y:
                                           ((px / f + x) / scale, (py / f + y) / scale)),
                               set(found), fast=True)
                for h in new.values():
                    h["pass"] = f"inner x{f}"
                found.update(new)
                if new:
                    break
    hits = list(found.values())
    for h in hits:
        h["nested_in"] = next((o["value"] for o in hits if o is not h
                               and _qr_inside(h["bbox"], o["bbox"])), None)
    return hits


def qr_finder_detected(img: Any) -> bool:
    """True when OpenCV sees QR finder patterns (used when nothing decodes).

    Weak evidence only: structural QR features reach AUC 0.91 (Trad & Chehab,
    OLA 2025) or 83% accuracy (QRiS, arXiv 2510.17175).
    """
    cv2 = optional_import("cv2")
    np = optional_import("numpy")
    if cv2 is None or np is None:
        return False
    try:
        gray = np.asarray(_qr_to_gray(_qr_open_image(img)), dtype=np.uint8)
        ok, pts = cv2.QRCodeDetector().detectMulti(gray)
        if not ok:
            ok, pts = cv2.QRCodeDetector().detect(gray)
        return bool(ok) and pts is not None and len(pts) > 0
    except Exception:  # noqa: BLE001
        return False


# --- isolated render child -------------------------------------------------------------

def _qr_pack_request(req: dict, pdf: bytes) -> bytes:
    body = json.dumps(req).encode("utf-8")
    return _QR_REQ_MAGIC + struct.pack(">I", len(body)) + body + pdf


def _qr_unpack_request(blob: bytes) -> tuple[dict, bytes]:
    if not blob.startswith(_QR_REQ_MAGIC) or len(blob) < 8:
        raise ValueError("bad render request")
    (n,) = struct.unpack(">I", blob[4:8])
    return json.loads(blob[8:8 + n].decode("utf-8")), blob[8 + n:]


def _qr_render_in_child(pdf: bytes, req: dict) -> dict:
    """Runs INSIDE the isolated child: render pages + text with PyMuPDF (no JS)."""
    out: dict[str, Any] = {"ok": False, "pid": os.getpid(),
                           "isolated": os.environ.get("NPA_ISOLATED_CHILD") == "1",
                           "pages": [], "textboxes": [], "text": [], "page_count": 0,
                           "image_boxes": [],
                           "error": None}
    fitz = importlib.import_module("pymupdf")
    with contextlib.suppress(Exception):
        fitz.TOOLS.mupdf_display_errors(False)
        fitz.TOOLS.mupdf_display_warnings(False)
    doc = fitz.open(stream=pdf, filetype="pdf")
    try:
        if doc.needs_pass and not doc.authenticate(str(req.get("password") or "")):
            out["error"] = "password required"
            return out
        out["page_count"] = doc.page_count
        with contextlib.suppress(Exception):
            out["mupdf"] = {"xref_length": doc.xref_length(), "repaired": bool(doc.is_repaired)}
        dpis = [max(36, min(600, int(d))) for d in req.get("dpis", QR_RENDER_DPIS)][:4]
        max_pages = max(0, min(int(req.get("max_pages", QR_MAX_RENDER_PAGES)), 100))
        boxes = req.get("textboxes") or []
        box_pages = {int(b.get("page", -1)) for b in boxes}
        want_text = bool(req.get("text", True))
        total = 0
        last = min(doc.page_count, max(max_pages, (max(box_pages) + 1) if box_pages else 0), 500)
        for i in range(last):
            page = doc.load_page(i)
            if i < max_pages:
                for dpi in dpis:
                    w_in, h_in = page.rect.width / 72.0, page.rect.height / 72.0
                    eff = dpi
                    if w_in * h_in * dpi * dpi > _QR_MAX_RENDER_PIXELS:
                        eff = max(24, int(math.sqrt(_QR_MAX_RENDER_PIXELS / max(w_in * h_in, 1e-6))))
                    pix = page.get_pixmap(dpi=eff, colorspace=fitz.csGRAY, alpha=False, annots=True)
                    png = pix.tobytes("png")
                    total += len(png)
                    if total > _QR_MAX_RENDER_OUTPUT:
                        out["error"] = "render output limit reached"
                        break
                    out["pages"].append({"page": i + 1, "dpi": eff, "requested_dpi": dpi,
                                         "width": pix.width, "height": pix.height,
                                         "png_b64": base64.b64encode(png).decode("ascii")})
                if want_text:
                    out["text"].append({"page": i + 1, "text": page.get_text("text")[:200000]})
                with contextlib.suppress(Exception):
                    for info in page.get_image_info(xrefs=True)[:500]:
                        out["image_boxes"].append({"page": i + 1, "xref": info.get("xref"),
                                                   "bbox": [float(v) for v in info["bbox"]]})
            if i in box_pages:
                tm = page.transformation_matrix
                for b in boxes:
                    if int(b.get("page", -1)) != i:
                        continue
                    try:
                        r = fitz.Rect(*[float(v) for v in b["rect"]]) * tm
                        r.normalize()
                        text = page.get_textbox(r + (-1, -1, 1, 1))
                    except Exception:  # noqa: BLE001
                        text = ""
                    out["textboxes"].append({"id": b.get("id"), "text": text[:1000]})
            if out["error"]:
                break
        out["ok"] = True
        return out
    finally:
        doc.close()


def _qr_cmd_render(args: argparse.Namespace) -> int:
    """Hidden internal command: isolated PDF page renderer (stdin -> JSON stdout)."""
    block_network_in_this_process()
    if os.environ.get("NPA_ISOLATED_CHILD") != "1":
        print("_render-pdf is an internal command run by run_isolated()", file=sys.stderr)
        return 2
    try:
        req, pdf = _qr_unpack_request(sys.stdin.buffer.read())
        result = _qr_render_in_child(pdf, req)
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:500], "pages": [],
                  "textboxes": [], "text": [], "pid": os.getpid()}
    sys.stdout.buffer.write(json.dumps(result).encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


command("_render-pdf", argparse.SUPPRESS)(_qr_cmd_render)


def pdf_render_isolated(pdf_bytes: bytes, dpis: Iterable[int] = QR_RENDER_DPIS,
                        max_pages: int = QR_MAX_RENDER_PAGES, textboxes: list | None = None,
                        password: str | None = None, timeout_s: float | None = None,
                        mem_mb: int | None = None, text: bool = True) -> dict:
    """Run the ``_render-pdf`` child; return its JSON (``error`` set on failure/timeout)."""
    req = {"dpis": list(dpis), "max_pages": max_pages, "textboxes": textboxes or [],
           "password": password or "", "text": text}
    t0 = time.time()
    rc, out, err = run_isolated(["_render-pdf"], _qr_pack_request(req, pdf_bytes),
                                timeout_s if timeout_s is not None else LIMITS["render_timeout_s"],
                                mem_mb or LIMITS["render_memory_mb"])
    ms = int((time.time() - t0) * 1000)
    base = {"ok": False, "pages": [], "textboxes": [], "text": [], "ms": ms, "returncode": rc}
    if rc == -9:
        return {**base, "error": "timeout"}
    try:
        res = json.loads(out.decode("utf-8")) if out else None
    except ValueError:
        res = None
    if not isinstance(res, dict):
        tail = err.decode("utf-8", "replace").strip().splitlines()[-1:] if err else []
        return {**base, "error": f"render child failed (rc={rc}) {' '.join(tail)}"[:400]}
    res.setdefault("error", None)
    res["ms"], res["returncode"] = ms, rc
    return res


@provide("render_pages")
def render_pages(pdf_bytes: bytes, dpis: Iterable[int] = QR_RENDER_DPIS,
                 max_pages: int = QR_MAX_RENDER_PAGES, timeout_s: float | None = None,
                 mem_mb: int | None = None, password: str | None = None) -> list[dict]:
    """Render PDF pages in the isolated child.

    Returns ``[{"page", "dpi", "width", "height", "png"(bytes), "png_b64"}]``;
    an empty list when rendering failed or timed out.
    """
    res = pdf_render_isolated(pdf_bytes, dpis, max_pages, None, password, timeout_s, mem_mb,
                              text=False)
    pages = []
    for p in res.get("pages", []):
        with contextlib.suppress(Exception):
            pages.append({**p, "png": base64.b64decode(p["png_b64"])})
    return pages


def _pdfqr_child_result(ctx: Any, layer: Any, textboxes: list | None = None,
                        password: str | None = None) -> dict:
    """One render child per PDF layer, cached on the analysis context."""
    cache = ctx.__dict__.setdefault("_pdfqr_cache", {})
    if layer.sha256 in cache:
        return cache[layer.sha256]
    ctx.emit("stage", name="render", status="running", detail="rendering PDF pages (isolated)",
             engine="pdf-render", ms=0)
    res = pdf_render_isolated(layer.data, QR_RENDER_DPIS, QR_MAX_RENDER_PAGES, textboxes,
                              password)
    status = "done" if res.get("ok") else "error"
    ctx.emit("stage", name="render", status=status, detail=res.get("error") or
             f"{len(res.get('pages', []))} page image(s)", engine="pdf-render", ms=res.get("ms", 0))
    ctx.audit_event("pdf-render", "isolated render child",
                    f"rc={res.get('returncode')} pages={len(res.get('pages', []))} "
                    f"error={res.get('error')}", res.get("ms", 0))
    cache[layer.sha256] = res
    return res


# --- OCR and lure text ----------------------------------------------------------------

_QR_LURES: tuple[tuple[str, re.Pattern], ...] = (
    ("scan_to_verify", re.compile(r"(?i)\bscan\b.{0,40}\b(?:qr|code|barcode)\b|\b(?:qr|code)\b.{0,30}"
                                  r"\b(?:to|and)\s+(?:verify|view|access|sign|unlock|review|"
                                  r"authenticate|continue|download)|scan\s+(?:with|using)\s+your\s+"
                                  r"(?:phone|camera|mobile|device)")),
    ("mfa", re.compile(r"(?i)\b(?:MFA|2FA|multi[- ]?factor|two[- ]?factor|authenticator app|"
                       r"re-?authenticat\w*|security (?:code|key))\b")),
    ("payroll", re.compile(r"(?i)\b(?:payroll|salary|bonus|compensation|pay ?slip|paycheck|"
                           r"benefits? enrol(?:l)?ment|direct deposit|W-?2)\b")),
    ("docusign", re.compile(r"(?i)\b(?:docu ?sign|e-?signature|sign the document|review and sign)\b")),
    ("sharepoint", re.compile(r"(?i)\b(?:share ?point|one ?drive|shared (?:a )?(?:file|document) "
                              r"with you)\b")),
    ("enable_content", re.compile(r"(?i)\benable\s+(?:content|editing|macros?)\b")),
    ("account_threat", re.compile(r"(?i)\b(?:password (?:will )?expir\w*|reset your password|"
                                  r"account (?:will be )?(?:suspended|locked|disabled|terminated)|"
                                  r"unusual sign-?in|verify your (?:account|identity|email))\b")),
    ("voicemail_fax", re.compile(r"(?i)\b(?:voice ?mail|voice message|fax message|e-?fax)\b")),
    ("invoice", re.compile(r"(?i)\b(?:invoice|payment (?:due|overdue|pending)|remittance|"
                           r"wire transfer|purchase order)\b")),
    ("brand_impersonation", re.compile(r"(?i)\b(?:microsoft|office ?365|outlook|adobe|docusign|"
                                       r"paypal|dhl|fedex|amazon|apple|google|netflix|wells "
                                       r"fargo|bank of america|chase|usps|dropbox|wetransfer|"
                                       r"okta|coinbase)\b")),
)


def _qr_scan_lures(ctx: Any, text: str, source: str) -> list[str]:
    """Add lure keywords found in ``text`` to ctx.document['lures']; return lure types."""
    hits = []
    if not text or not text.strip():
        return hits
    lures = ctx.document.setdefault("lures", [])
    for typ, rx in _QR_LURES:
        m = rx.search(text[:200_000])
        if not m:
            continue
        hits.append(typ)
        start = max(0, m.start() - 40)
        snippet = re.sub(r"\s+", " ", text[start:m.end() + 40]).strip()
        if not any(lu.get("type") == typ and lu.get("source") == source for lu in lures):
            lures.append({"type": typ, "detail": snippet[:200], "source": source})
    return hits


def _qr_ocr_engine() -> tuple[Any, str]:
    """Return (pytesseract module or None, status note)."""
    pt = optional_import("pytesseract")
    if pt is None:
        return None, "unavailable: pytesseract not installed"
    with contextlib.suppress(Exception):
        cfg = load_config().get("tool_paths", {}).get("tesseract")
        if cfg and Path(cfg).is_file():
            pt.pytesseract.tesseract_cmd = cfg
        elif os.name == "nt" and not shutil.which("tesseract"):
            for cand in (r"%ProgramFiles%\Tesseract-OCR\tesseract.exe",
                         r"%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe"):
                cand = os.path.expandvars(cand)
                if Path(cand).is_file():
                    pt.pytesseract.tesseract_cmd = cand
                    break
    try:
        ver = pt.get_tesseract_version()
    except Exception:  # noqa: BLE001 - TesseractNotFoundError and friends
        return None, "unavailable: Tesseract program not found"
    return pt, f"tesseract {ver}"


def _qr_ocr(ctx: Any, png: bytes, source: str) -> None:
    """OCR a (re-encoded) image for lure keywords when Tesseract is available."""
    state = ctx.document.get("ocr")
    if not getattr(ctx.options, "ocr", True):
        ctx.document["ocr"] = {"status": "disabled", "engine": "tesseract", "images": 0}
        return
    if state is None:
        pt, note = _qr_ocr_engine()
        state = {"status": "available" if pt else "unavailable", "engine": "tesseract",
                 "note": note, "images": 0}
        ctx.document["ocr"] = state
    if state.get("status") != "available":
        return
    pt = optional_import("pytesseract")
    try:
        clean = reencode_png(png, 3000)   # Tesseract only ever sees our clean re-encoded pixels
        text = pt.image_to_string(_qr_open_image(clean), timeout=30)
    except Exception as exc:  # noqa: BLE001
        ctx.audit_event("ocr", "tesseract failed", f"{type(exc).__name__}: {exc}")
        return
    state["images"] = int(state.get("images", 0)) + 1
    _qr_scan_lures(ctx, text, f"OCR of {source}")


# --- shared result handling ---------------------------------------------------------------

def _qr_add_image(ctx: Any, image_id: str, source: str, png: bytes, width: int, height: int
                  ) -> None:
    images = ctx.document.setdefault("images", [])
    if len(images) >= 200 or any(i.get("id") == image_id for i in images):
        return
    try:
        thumb = reencode_png(png, 256)
    except Exception:  # noqa: BLE001
        return
    images.append({"id": image_id, "source": source, "width": width, "height": height,
                   "png_b64": base64.b64encode(thumb).decode("ascii")})


def _qr_record(ctx: Any, hit: dict, image_id: str, source: str) -> None:
    """Store one decoded barcode in ctx.document['qr'] with IOCs and findings."""
    entries = ctx.document.setdefault("qr", [])
    for e in entries:
        if e["value"] == hit["value"]:
            if source not in e.setdefault("sources", [e["source"]]):
                e["sources"].append(source)
            _qr_iocs(ctx, e, source)
            return
    c = classify_qr_value(hit["value"])
    entry = {"image_id": image_id, "bbox": hit["bbox"], "format": hit["format"],
             "value": hit["value"], "value_defanged": c["value_defanged"], "class": c["class"],
             "traits": c["traits"], "trait_details": c["details"], "phishing": c["phishing"],
             "severity": c["severity"], "url": c["url"], "source": source, "sources": [source],
             "decoder": hit.get("decoder"), "nested_in": hit.get("nested_in"),
             "pass": hit.get("pass"), "art": hit.get("art"), "stitched": hit.get("stitched")}
    entries.append(entry)
    _qr_iocs(ctx, entry, source)
    if c["phishing"]:
        ctx.add_finding("qr_phishing_url", "QR code leads to a credential-phishing URL", "high", 45,
                        f"{c['value_defanged'][:200]} ({', '.join(c['traits'][:6])})",
                        ["T1566.001", "T1566.002"], source, "phishing")
    elif c["url"]:
        ctx.add_finding("qr_url", "QR code with a web link (quishing vector)", "medium"
                        if c["severity"] == "medium" else "low", 15 if c["severity"] == "medium"
                        else 8, f"{c['value_defanged'][:200]}" +
                        (f" ({', '.join(c['traits'][:6])})" if c["traits"] else ""),
                        ["T1566.001"], source, "phishing")


def _qr_iocs(ctx: Any, entry: dict, source: str) -> None:
    url = entry.get("url")
    if url and re.match(r"(?i)^(?:https?|ftp)://", url):
        ctx.add_ioc("url", url, source, context=f"{entry.get('format')} code")
        host = _qr_host(url)
        if host:
            try:
                ipaddress.ip_address(host.strip("[]"))
                ctx.add_ioc("ip", host.strip("[]"), source)
            except ValueError:
                ctx.add_ioc("domain", host, source)
    for em in classify_qr_value(entry["value"]).get("emails", [])[:5]:
        ctx.add_ioc("email", em, source)


def _qr_host(url: str) -> str:
    try:
        return (_qr_urlparse.urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _qr_lure_findings(ctx: Any, lure_types: set[str], source: str) -> None:
    if not lure_types:
        return
    has_qr = bool(ctx.document.get("qr"))
    if "scan_to_verify" in lure_types or (has_qr and lure_types & {"mfa", "payroll", "docusign",
                                                                   "sharepoint", "account_threat"}):
        ctx.add_finding("qr_lure_text", "Quishing lure text next to a QR code" if has_qr
                        else "Lure text asks the reader to scan a code", "medium", 20,
                        "lure keywords: " + ", ".join(sorted(lure_types)), ["T1566.001"], source,
                        "phishing")


# --- research additions: text-art QR, stitching, multi/undecodable (RESEARCH.md #29-31) ------

#: Character -> dark quadrants (top-left, top-right, bottom-left, bottom-right).
#: Block Elements U+2580-U+259F plus common ASCII stand-ins.  Source: Barracuda,
#: "ASCII-based QR codes and 'Blob' URIs", 9 Oct 2024.
_QR_ART_QUADS: dict[str, tuple[int, int, int, int]] = {
    "\u2580": (1, 1, 0, 0), "\u2584": (0, 0, 1, 1), "\u2588": (1, 1, 1, 1),
    "\u258c": (1, 0, 1, 0), "\u2590": (0, 1, 0, 1), "\u2596": (0, 0, 1, 0),
    "\u2597": (0, 0, 0, 1), "\u2598": (1, 0, 0, 0), "\u2599": (1, 0, 1, 1),
    "\u259a": (1, 0, 0, 1), "\u259b": (1, 1, 1, 0), "\u259c": (1, 1, 0, 1),
    "\u259d": (0, 1, 0, 0), "\u259e": (0, 1, 1, 0), "\u259f": (0, 1, 1, 1),
    "\u2593": (1, 1, 1, 1), "\u2592": (1, 1, 1, 1), "\u2585": (0, 0, 1, 1),
    "\u2586": (1, 1, 1, 1), "\u2587": (1, 1, 1, 1), "\u2589": (1, 1, 1, 1),
    "\u258a": (1, 1, 1, 1), "\u258b": (1, 0, 1, 0), "\u25a0": (1, 1, 1, 1),
    "\u2b1b": (1, 1, 1, 1), "#": (1, 1, 1, 1), "@": (1, 1, 1, 1), "X": (1, 1, 1, 1),
}
_QR_ART_LIGHT = frozenset(" \u00a0\u2800\u3000\u2591\u2581\u2582\u2583\u2b1c\u25a1.")
_QR_ART_BLOCK_RE = re.compile("[\u2580-\u259f\u25a0\u2b1b]")
_QR_HASH_GRID_RE = re.compile(r"(?m)(?:^[ \t]*[#@X][#@X ]{19,}[ \t]*\r?\n){10}")
_QR_WHITE_SPAN_RE = re.compile(
    r"(?is)<(span|font|b|i|em|strong|div)\b([^>]*(?:color\s*[:=]\s*[\"']?\s*(?:white|transparent|"
    r"#fff\b|#ffffff\b|rgba\([^)]*,\s*0(?:\.0+)?\s*\))|opacity\s*:\s*0(?:\.0+)?\b|"
    r"visibility\s*:\s*hidden)[^>]*)>(.*?)</\1\s*>")
_QR_CSS_NAMES = {"black": 0, "white": 255, "transparent": 255, "red": 76, "blue": 29,
                 "navy": 15, "green": 75, "gray": 128, "grey": 128, "silver": 192,
                 "maroon": 38, "purple": 52}


def _qr_art_lines(text: str) -> list[list[str]]:
    """Find runs of >= 10 lines that look like block-character or '#' art."""
    grids: list[list[str]] = []
    run: list[str] = []
    for line in text.splitlines()[:20000] + [""]:
        ln = line.rstrip()
        core = ln.strip()
        dark = sum(1 for ch in core if ch in _QR_ART_QUADS)
        other = sum(1 for ch in core if ch not in _QR_ART_QUADS and ch not in _QR_ART_LIGHT)
        if len(core) >= 10 and dark >= 5 and other <= len(core) * 0.05:
            run.append(ln)
            continue
        if len(run) >= 10:
            grids.append(run[:400])
        run = []
        if len(grids) >= 20:
            break
    out = []
    for g in grids:
        indent = min(len(ln) - len(ln.lstrip()) for ln in g)
        rows = [ln[indent:indent + 400] for ln in g]
        width = max(len(r) for r in rows)
        out.append([r.ljust(width) for r in rows])
    return out


def _qr_rasterise(cells: list[list[tuple[int, int, int, int]]], cw: int, ch: int) -> Any:
    """Paint quadrant cells (cw x ch px each) on white with a 4-module quiet zone."""
    np = optional_import("numpy")
    rows, cols = len(cells), max(len(r) for r in cells)
    pad = 4 * max(cw, ch)
    img = np.full((rows * ch + 2 * pad, cols * cw + 2 * pad), 255, dtype=np.uint8)
    hw, hh = cw // 2, ch // 2
    for r, row in enumerate(cells):
        y = pad + r * ch
        for c, q in enumerate(row):
            if not any(q):
                continue
            x = pad + c * cw
            for k, (dx, dy, w, h) in enumerate(((0, 0, hw, hh), (hw, 0, cw - hw, hh),
                                                (0, hh, hw, ch - hh), (hw, hh, cw - hw, ch - hh))):
                if q[k]:
                    img[y + dy:y + dy + h, x + dx:x + dx + w] = 0
    return img


def _qr_decode_grid(cells: list[list[tuple[int, int, int, int]]], ratios: Iterable[float]
                    ) -> tuple[list[dict], Any]:
    """Try character aspect ratios (height/width): 2 = half-blocks, 1, 0.5 = '██' per module."""
    for ratio in ratios:
        cw, ch = (6, int(6 * ratio)) if ratio >= 1 else (int(6 / ratio) // 2 or 3, 6)
        if ratio < 1:
            cw, ch = 3, 6
        img = _qr_rasterise(cells, cw, ch)
        if img.shape[0] * img.shape[1] > _QR_MAX_IMAGE_PIXELS:
            continue
        try:
            hits = decode_barcodes(img, thorough=False, nested=False)
        except Exception:  # noqa: BLE001
            hits = []
        if hits:
            return hits, img
    return [], None


def _qr_css_luma(value: str) -> int | None:
    v = value.strip().strip("\"'").lower()
    if v in _QR_CSS_NAMES:
        return _QR_CSS_NAMES[v]
    m = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", v)
    if m:
        hx = m.group(1)
        if len(hx) == 3:
            hx = "".join(c * 2 for c in hx)
        r, g, b = (int(hx[i:i + 2], 16) for i in (0, 2, 4))
        return int(0.299 * r + 0.587 * g + 0.114 * b)
    m = re.match(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)", v)
    if m:
        r, g, b = (int(x) for x in m.groups())
        return int(0.299 * r + 0.587 * g + 0.114 * b)
    return None


def _qr_html_tables(htm: str) -> list[list[list[tuple[int, int, int, int]]]]:
    """HTML tables whose cell background colours draw a QR code (1 cell = 1 module)."""
    grids = []
    for tm in re.finditer(r"(?is)<table\b.*?</table\s*>", htm[: LIMITS["max_regex_input"]]):
        rows = []
        for row in re.findall(r"(?is)<tr\b[^>]*>(.*?)(?=<tr\b|</table)", tm.group(0))[:400]:
            cells: list[tuple[int, int, int, int]] = []
            for attrs in re.findall(r"(?is)<t[dh]\b([^>]*)>", row)[:400]:
                cm = re.search(r"(?i)bgcolor\s*=\s*[\"']?([#\w]+)|background(?:-color)?\s*:\s*"
                               r"([^;\"'>]+)", attrs)
                luma = _qr_css_luma(cm.group(1) or cm.group(2)) if cm else None
                dark = luma is not None and luma < 128
                span = re.search(r"(?i)colspan\s*=\s*[\"']?(\d+)", attrs)
                cells.extend([(1, 1, 1, 1) if dark else (0, 0, 0, 0)]
                             * min(int(span.group(1)) if span else 1, 400))
            if cells:
                rows.append(cells)
        if len(rows) >= 21 and min(len(r) for r in rows) >= 21:
            width = max(len(r) for r in rows)
            grids.append([r + [(0, 0, 0, 0)] * (width - len(r)) for r in rows])
    return grids


def _qr_html_to_text(htm: str) -> str:
    """HTML -> text for block-art detection; white/transparent styled blocks become spaces."""
    h = htm[: LIMITS["max_regex_input"]]
    h = re.sub(r"(?is)<(script|style|head)\b.*?</\1\s*>", " ", h)

    def blank(m: re.Match) -> str:
        inner = html.unescape(re.sub(r"<[^>]+>", "", m.group(3)))
        return "".join(" " if ch in _QR_ART_QUADS else ch for ch in inner)
    for _ in range(3):
        h2 = _QR_WHITE_SPAN_RE.sub(blank, h)
        if h2 == h:
            break
        h = h2
    h = re.sub(r"(?i)<br\s*/?>|</(?:p|div|tr|li|pre|h\d|table)\s*>", "\n", h)
    h = re.sub(r"<[^>]+>", "", h)
    return html.unescape(h)


@provide("decode_text_qr")
def decode_text_qr(text: str) -> list[dict]:
    """Decode QR codes drawn with text: Unicode block art, '#' art, HTML-styled blocks
    and HTML table cells.  Returns decode_barcodes-style hits plus ``"art"`` (kind)
    and ``"png"`` (the rasterised image).  Source: Barracuda, 9 Oct 2024.
    """
    if not text:
        return []
    text = text[: LIMITS["max_regex_input"]]
    is_html = bool(re.search(r"(?i)<(?:html|body|table|span|div|br|td)\b", text))
    candidates: list[tuple[str, list[list[tuple[int, int, int, int]]], tuple]] = []
    if is_html and re.search(r"(?i)<td\b", text):
        for g in _qr_html_tables(text):
            candidates.append(("html-table", g, (1.0,)))
    sources = [text]
    if is_html or "&#" in text:
        sources.insert(0, _qr_html_to_text(text) if is_html else html.unescape(text))
    seen_grids: set[int] = set()
    for src in sources:
        if not (_QR_ART_BLOCK_RE.search(src) or _QR_HASH_GRID_RE.search(src)):
            continue
        for lines in _qr_art_lines(src):
            key = hash("\n".join(lines))
            if key in seen_grids:
                continue
            seen_grids.add(key)
            cells = [[_QR_ART_QUADS.get(ch, (0, 0, 0, 0)) for ch in ln] for ln in lines]
            candidates.append(("text-block", cells, (2.0, 1.0, 0.5)))
    out: list[dict] = []
    seen: set[str] = set()
    for kind, cells, ratios in candidates[:30]:
        hits, img = _qr_decode_grid(cells, ratios)
        for h in hits:
            if h["value"] in seen:
                continue
            seen.add(h["value"])
            png = b""
            with contextlib.suppress(Exception):
                png = _qr_png_from_pil(_qr_pil().fromarray(img))
            out.append({**h, "art": kind, "png": png, "rows": len(cells)})
    return out


def _qr_record_text_hits(ctx: Any, hits: list[dict], image_prefix: str, source: str,
                         label: str) -> None:
    for i, h in enumerate(hits):
        image_id = f"{image_prefix}-art{i}"
        if h.get("png"):
            with contextlib.suppress(Exception):
                im = _qr_open_image(h["png"])
                _qr_add_image(ctx, image_id, f"{label} ({h['art']} rasterised)", h["png"],
                              im.size[0], im.size[1])
        _qr_record(ctx, h, image_id, source)
    if hits:
        ctx.add_finding("qr_text_art", "QR code drawn with text characters (scanner evasion)",
                        "medium", 20, f"{len(hits)} code(s) built from {hits[0]['art']} in {label}",
                        ["T1566.001", "T1027"], source, "phishing")


def _qr_layer_texts(layer: Any) -> list[str]:
    """Text bodies of a layer worth scanning for text-art QR codes."""
    if layer.size > 8 * 1024 * 1024:
        return []
    if layer.kind in ("eml",):
        texts = []
        with contextlib.suppress(Exception):
            msg = _qr_email.message_from_bytes(layer.data, policy=_qr_email_policy.default)
            for part in msg.walk():
                if part.get_content_type() in ("text/html", "text/plain"):
                    with contextlib.suppress(Exception):
                        texts.append(str(part.get_content())[: LIMITS["max_regex_input"]])
        return texts
    if layer.kind == "script" or printable_ratio(layer.data[:65536]) > 0.6:
        return [layer.text]
    return []


@ioc_extractor("text-art-qr", priority=70)
def qr_text_art_scan(ctx: Any, layer: Any) -> None:
    """Find QR codes drawn as text/HTML art in any text layer, HTML or email body."""
    for text in _qr_layer_texts(layer):
        if not (_QR_ART_BLOCK_RE.search(text) or "&#95" in text or "&#x25" in text.lower()
                or _QR_HASH_GRID_RE.search(text) or re.search(r"(?i)<td\b[^>]*bgcolor", text)):
            continue
        try:
            hits = decode_text_qr(text)
        except Exception as exc:  # noqa: BLE001
            ctx.audit_event("qr", "text-art decode failed", f"{type(exc).__name__}: {exc}")
            continue
        _qr_record_text_hits(ctx, hits, f"L{layer.id}", f"QR text art in {layer.label()}",
                             layer.label())


def _qr_area_findings(ctx: Any, hits: list[dict], source: str) -> None:
    """Several different values from one area: split/nested-code ambiguity (Tycoon 2FA)."""
    values = {h["value"] for h in hits}
    if len(values) < 2:
        return
    nested = [h for h in hits if h.get("nested_in")]
    ctx.add_finding("qr_multiple_values", "One image holds several different QR values"
                    + (" (nested code)" if nested else ""), "high" if nested else "medium",
                    25 if nested else 12, "; ".join(defang(v, "url")[:80] for v in sorted(values))
                    [:400], ["T1566.001"], source, "phishing")


def _qr_undecodable(ctx: Any, img: Any, source: str) -> bool:
    """QR finder patterns but no decodable payload: weak lure evidence only."""
    if not qr_finder_detected(img):
        return False
    lures = ctx.document.setdefault("lures", [])
    if not any(lu.get("type") == "qr_undecodable" and lu.get("source") == source for lu in lures):
        lures.append({"type": "qr_undecodable", "detail": "QR finder patterns present but no "
                      "decoder could read the code", "source": source})
    ctx.add_finding("qr_undecodable", "QR-like code that no decoder could read", "low", 5,
                    "finder patterns detected without a decodable payload (weak signal)",
                    ["T1566.001"], source, "phishing")
    return True


def qr_stitch_groups(boxes: list[dict], gap: float = 3.0) -> list[dict]:
    """Group image placements on a page whose boxes touch or nearly touch.

    ``boxes``: ``[{"page", "bbox": [x0, y0, x1, y1]}]`` (page points).  Returns
    ``[{"page", "bbox", "members"}]`` for groups of 2+ images (Gabagool split QR,
    Barracuda Aug 2025).
    """
    out = []
    by_page: dict[int, list[list[float]]] = {}
    for b in boxes[:2000]:
        with contextlib.suppress(Exception):
            by_page.setdefault(int(b["page"]), []).append([float(v) for v in b["bbox"]][:4])
    for page, rects in by_page.items():
        parent = list(range(len(rects)))

        def find(i: int, parent: list[int] = parent) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def touch(a: list[float], b: list[float]) -> bool:
            dx = max(a[0], b[0]) - min(a[2], b[2])
            dy = max(a[1], b[1]) - min(a[3], b[3])
            return dx <= gap and dy <= gap
        for i in range(len(rects)):
            for j in range(i + 1, len(rects)):
                if touch(rects[i], rects[j]):
                    parent[find(i)] = find(j)
        groups: dict[int, list[int]] = {}
        for i in range(len(rects)):
            groups.setdefault(find(i), []).append(i)
        for members in groups.values():
            if len(members) < 2:
                continue
            rs = [rects[i] for i in members]
            out.append({"page": page, "members": len(members),
                        "bbox": [min(r[0] for r in rs), min(r[1] for r in rs),
                                 max(r[2] for r in rs), max(r[3] for r in rs)]})
    return out


def _qr_decode_stitched(ctx: Any, layer: Any, res: dict, by_page: dict[int, list[dict]]) -> int:
    """Decode the union area of touching image XObjects from the best page render."""
    found = 0
    for g in qr_stitch_groups(res.get("image_boxes") or []):
        renders = by_page.get(g["page"]) or []
        if not renders:
            continue
        r = max(renders, key=lambda x: x["dpi"])
        try:
            page_img = _qr_open_image(base64.b64decode(r["png_b64"]))
        except Exception:  # noqa: BLE001
            continue
        f = r["dpi"] / 72.0
        x0, y0, x1, y1 = (int(v * f) for v in g["bbox"])
        pad = 12
        crop = page_img.crop((max(0, x0 - pad), max(0, y0 - pad),
                              min(page_img.size[0], x1 + pad), min(page_img.size[1], y1 + pad)))
        try:
            hits = decode_barcodes(crop, thorough=True)
        except Exception:  # noqa: BLE001
            continue
        for h in hits:
            h["stitched"] = g["members"]
            _qr_record(ctx, h, f"L{layer.id}-p{g['page']}-stitch",
                       f"QR on page {g['page']} (stitched from {g['members']} images)")
            found += 1
    return found


# --- extractors -----------------------------------------------------------------------------

@extractor("image-qr", kinds=("image",), priority=50)
def qr_image_extract(ctx: Any, layer: Any) -> list[Child] | None:
    """Decode barcodes in an image layer; thumbnail it; optional OCR for lures."""
    name = layer.name or f"image layer {layer.id}"
    source = f"QR in {name}"
    image_id = f"L{layer.id}-img"
    t0 = time.time()
    try:
        im = _qr_open_image(layer.data)
        w, h = im.size
    except Exception as exc:  # noqa: BLE001
        ctx.audit_event("qr", "image unreadable", f"{name}: {type(exc).__name__}: {exc}")
        return None
    _qr_add_image(ctx, image_id, name, layer.data, w, h)
    try:
        hits = decode_barcodes(im, thorough=True)
    except Exception as exc:  # noqa: BLE001
        ctx.audit_event("qr", "decode failed", f"{name}: {type(exc).__name__}: {exc}")
        hits = []
    for hit in hits:
        _qr_record(ctx, hit, image_id, source)
    _qr_area_findings(ctx, hits, source)
    if not hits:
        _qr_undecodable(ctx, im, source)
    _qr_ocr(ctx, layer.data, name)
    lures = {lu["type"] for lu in ctx.document.get("lures", []) if name in lu.get("source", "")}
    _qr_lure_findings(ctx, lures, name)
    ctx.audit_event("qr", "image scanned", f"{name}: {len(hits)} code(s)",
                    int((time.time() - t0) * 1000))
    return None


def _qr_pdf_image_ok(obj: Any) -> bool:
    """Size guards for an image XObject before letting pikepdf/Pillow decode it."""
    try:
        w = int(obj.stream_dict.get("/Width") or 0)
        h = int(obj.stream_dict.get("/Height") or 0)
    except Exception:  # noqa: BLE001
        return False
    if w <= 0 or h <= 0 or w * h > _QR_MAX_IMAGE_PIXELS:
        return False
    if w < 21 or h < 10:
        return False   # too small to hold any 2D code
    expected = w * h * 4 + 65536
    decoder = globals().get("pdf_decode_filters")
    filters_fn = globals().get("_pdf_filters")
    if callable(decoder) and callable(filters_fn):
        try:
            decoder(bytes(obj.read_raw_bytes()), filters_fn(obj), expected)
        except LimitExceeded:
            return False
        except Exception:  # noqa: BLE001
            return True
    return True


def _qr_pdf_images(pdf_bytes: bytes, password: str | None) -> list[tuple[int | None, int, Any]]:
    """Return [(page_no or None, object number, PIL image)] for image XObjects (pikepdf only)."""
    pk = optional_import("pikepdf")
    if pk is None:
        return []
    out: list[tuple[int | None, int, Any]] = []
    try:
        pdf = pk.open(io.BytesIO(pdf_bytes), password=password or "", suppress_warnings=True)
    except Exception:  # noqa: BLE001
        return []
    seen: set[tuple[int, int]] = set()
    smasks: set[tuple[int, int]] = set()

    def take(obj: Any, page_no: int | None) -> None:
        if len(out) >= _QR_MAX_PDF_IMAGES:
            return
        try:
            og = obj.objgen
            if og in seen or og in smasks:
                return
            seen.add(og)
            sm = obj.stream_dict.get("/SMask")
            if sm is not None and sm.is_indirect:
                smasks.add(sm.objgen)
            if not _qr_pdf_image_ok(obj):
                return
            pil = pk.PdfImage(obj).as_pil_image()
            out.append((page_no, og[0], pil))
        except Exception:  # noqa: BLE001
            return

    try:
        for idx, page in enumerate(list(pdf.pages)[:200]):
            with contextlib.suppress(Exception):
                imgs = page.get_images() if hasattr(page, "get_images") else page.images
                for _name, obj in imgs.items():
                    take(obj, idx + 1)
        for obj in list(pdf.objects)[:200_000]:
            if len(out) >= _QR_MAX_PDF_IMAGES:
                break
            with contextlib.suppress(Exception):
                if isinstance(obj, pk.Stream) and str(obj.stream_dict.get("/Subtype")) == "/Image":
                    take(obj, None)
    finally:
        with contextlib.suppress(Exception):
            pdf.close()
    return out


@extractor("pdf-qr", kinds=("pdf",), priority=60)
def qr_pdf_extract(ctx: Any, layer: Any) -> list[Child] | None:
    """PDF quishing: decode image XObjects and pages rendered (isolated) at two resolutions."""
    t0 = time.time()
    enc = ctx.document.get("encryption") or {}
    password = enc.get("password_used") or None
    lure_types: set[str] = set()
    n_codes_before = len(ctx.document.get("qr", []))
    # 1) embedded image XObjects (parsed with pikepdf, in-process, never rendered here)
    for page_no, objnum, pil in _qr_pdf_images(layer.data, password):
        image_id = f"L{layer.id}-x{objnum}"
        where = f"page {page_no}" if page_no else f"PDF image object {objnum}"
        src_label = f"PDF image object {objnum}" + (f" on page {page_no}" if page_no else "")
        try:
            png = _qr_png_from_pil(pil)
            _qr_add_image(ctx, image_id, src_label, png, pil.size[0], pil.size[1])
            hits = decode_barcodes(pil, thorough=True)
        except Exception as exc:  # noqa: BLE001
            ctx.audit_event("qr", "image decode failed", f"{src_label}: {exc}")
            continue
        for hit in hits:
            _qr_record(ctx, hit, image_id, f"QR on {where}" if page_no else f"QR in {where}")
        _qr_area_findings(ctx, hits, f"QR on {where}" if page_no else f"QR in {where}")
    # 2) pages rendered in the isolated child (vector-drawn and split QR codes)
    res = _pdfqr_child_result(ctx, layer, password=password)
    if res.get("error"):
        ctx.document.setdefault("pdf", {}).setdefault("anomalies", []).append(
            {"type": "render", "detail": f"page rendering: {res['error']}", "severity": "info"})
    by_page: dict[int, list[dict]] = {}
    for p in res.get("pages", []):
        by_page.setdefault(int(p["page"]), []).append(p)
    for page_no, renders in sorted(by_page.items()):
        renders.sort(key=lambda r: r.get("requested_dpi", r["dpi"]))
        page_hits: list[dict] = []
        for r in renders:
            try:
                png = base64.b64decode(r["png_b64"])
            except (binascii.Error, ValueError, KeyError):
                continue
            image_id = f"L{layer.id}-p{page_no}-{r['dpi']}"
            if r is renders[0]:
                _qr_add_image(ctx, image_id, f"PDF page {page_no} (rendered {r['dpi']} dpi)", png,
                              r["width"], r["height"])
            else:
                image_id = f"L{layer.id}-p{page_no}-{renders[0]['dpi']}"
            try:
                hits = decode_barcodes(png, thorough=False)
            except Exception as exc:  # noqa: BLE001
                ctx.audit_event("qr", "page decode failed", f"page {page_no}: {exc}")
                hits = []
            for hit in hits:
                if r is not renders[0] and renders[0]["dpi"]:
                    f = renders[0]["dpi"] / max(1, r["dpi"])
                    hit["bbox"] = [int(v * f) for v in hit["bbox"]]
                _qr_record(ctx, hit, image_id, f"QR on page {page_no}")
            page_hits.extend(hits)
            if r is renders[-1]:
                _qr_ocr(ctx, png, f"PDF page {page_no}")
                if not page_hits:
                    _qr_undecodable(ctx, png, f"PDF page {page_no}")
        _qr_area_findings(ctx, list({h["value"]: h for h in page_hits}.values()),
                          f"QR on page {page_no}")
    # touching image XObjects decoded as one canvas (split QR codes)
    _qr_decode_stitched(ctx, layer, res, by_page)
    # QR codes drawn with block characters in the page text layer
    for t in res.get("text", []) or []:
        txt = t.get("text", "")
        if _QR_ART_BLOCK_RE.search(txt) or _QR_HASH_GRID_RE.search(txt):
            with contextlib.suppress(Exception):
                _qr_record_text_hits(ctx, decode_text_qr(txt), f"L{layer.id}-p{t.get('page')}",
                                     f"QR text art on page {t.get('page')}",
                                     f"PDF page {t.get('page')} text")
    for t in res.get("text", []) or []:
        lure_types.update(_qr_scan_lures(ctx, t.get("text", ""), f"PDF page {t.get('page')} text"))
    lure_types.update(lu["type"] for lu in ctx.document.get("lures", [])
                      if lu.get("source", "").startswith("OCR of PDF page"))
    _qr_lure_findings(ctx, lure_types, layer.label())
    ctx.audit_event("qr", "pdf scanned",
                    f"{len(ctx.document.get('qr', [])) - n_codes_before} new code(s), "
                    f"{len(res.get('pages', []))} rendered page image(s)",
                    int((time.time() - t0) * 1000))
    return None


# --- selftests ---------------------------------------------------------------------------

_QR_TEST_URL = "https://login.example.test/verify"


def _qr_test_png(value: str = _QR_TEST_URL, box: int = 8, border: int = 4) -> bytes:
    qrcode = optional_import("qrcode")
    assert qrcode is not None, "qrcode package missing"
    q = qrcode.QRCode(box_size=box, border=border)
    q.add_data(value)
    q.make(fit=True)
    im = q.make_image().get_image().convert("L")
    return _qr_png_from_pil(im)


def _qr_test_ctx(data: bytes, name: str, kind: str) -> tuple[Any, Any]:
    ctx = AnalysisContext(data, name)
    layer = ctx.add_layer(data)
    layer.kind = kind
    return ctx, layer


@selftest("qr: classify_qr_value traits", "qr")
def _st_qr_classify() -> None:
    c = classify_qr_value(_QR_TEST_URL)
    assert c["class"] == "url" and "credential_path" in c["traits"] and c["phishing"], c
    assert c["value_defanged"] == "hxxps://login[.]example[.]test/verify"
    assert "url_shortener" in classify_qr_value("https://bit.ly/3abcDEF")["traits"]
    ip = classify_qr_value("http://192.0.2.10/office/index.html")
    assert "ip_literal_host" in ip["traits"] and ip.get("ip") == "192.0.2.10", ip
    assert "brand_in_subdomain_or_path" in ip["traits"]
    assert "ip_literal_host" in classify_qr_value("http://3221225994/x")["traits"]
    pc = classify_qr_value("https://xn--mcrosoft-n2a.example.test/")
    assert "punycode_domain" in pc["traits"], pc
    mix = classify_qr_value("https://p\u0430ypal.example.test/")    # Cyrillic a
    assert "homoglyph_mixed_script" in mix["traits"], mix
    rd = classify_qr_value("https://example.test/out?url=https%3A%2F%2Fevil.example.test%2F")
    assert "open_redirect_param" in rd["traits"], rd
    b64 = base64.b64encode(b"victim@example.test").decode()
    em = classify_qr_value(f"https://docs.example.test/#/{b64}")
    assert "victim_email_base64" in em["traits"] and "victim@example.test" in em["emails"], em
    assert "victim_email_base64" in classify_qr_value(
        f"https://example.test/a?u={b64}")["traits"]
    assert "victim_email_in_url" in classify_qr_value(
        "https://example.test/p?e=victim%40example.test")["traits"]
    assert "random_looking_domain" in classify_qr_value("https://xkqzjvwpt.test/")["traits"]
    assert "random_looking_domain" not in classify_qr_value("https://example.test/")["traits"]
    assert "abused_legit_host" in classify_qr_value("https://ipfs.io/ipfs/bafyabc/index.html")["traits"]
    assert "abused_legit_host" in classify_qr_value("https://forms.gle/abc123")["traits"]
    assert classify_qr_value("https://www.microsoft.com/")["phishing"] is False
    w = classify_qr_value("WIFI:T:WPA;S:TestNet;P:secret;;")
    assert w["class"] == "wifi" and w["details"]["ssid"] == "TestNet" and "secret" not in \
        w["value_defanged"]
    assert classify_qr_value("mailto:a@example.test")["class"] == "mailto"
    assert classify_qr_value("tel:+15550100")["class"] == "tel"
    assert classify_qr_value("SMSTO:+15550100:hi")["class"] == "sms"
    assert classify_qr_value("geo:1.0,2.0")["class"] == "geo"
    t = classify_qr_value("hello world")
    assert t["class"] == "text" and not t["phishing"]


@selftest("qr: decode_barcodes variants, multi-code, rotation, other formats", "qr")
def _st_qr_decode() -> None:
    Image = _qr_pil()
    a = _qr_open_image(_qr_test_png("https://example.test/one"))
    b = _qr_open_image(_qr_test_png("https://example.test/two"))
    canvas = Image.new("L", (a.size[0] + b.size[0] + 40, max(a.size[1], b.size[1])), 255)
    canvas.paste(a, (0, 0))
    canvas.paste(b, (a.size[0] + 40, 0))
    vals = {h["value"] for h in decode_barcodes(_qr_png_from_pil(canvas))}
    assert vals == {"https://example.test/one", "https://example.test/two"}, vals
    rot = decode_barcodes(_qr_png_from_pil(a.rotate(90, expand=True)))
    assert rot and rot[0]["value"] == "https://example.test/one"
    inv = decode_barcodes(_qr_png_from_pil(Image.eval(a, lambda p: 255 - p)))
    assert inv and inv[0]["value"] == "https://example.test/one", inv
    hit = decode_barcodes(_qr_png_from_pil(a))[0]
    x, y, w, h = hit["bbox"]
    assert 20 <= x <= 40 and 20 <= y <= 40 and w > 100 and h > 100, hit["bbox"]
    zx = optional_import("zxingcpp")
    if zx is not None and hasattr(zx, "create_barcode"):
        for fmt in ("DataMatrix", "Aztec", "PDF417"):
            bc = zx.create_barcode("hello", getattr(zx.BarcodeFormat, fmt))
            arr = optional_import("numpy").array(bc.to_image(scale=4))
            res = decode_barcodes(arr)
            assert res and res[0]["value"] == "hello" and fmt.lower() in res[0]["format"].lower(), \
                (fmt, res)
    png = reencode_png(_qr_test_png(), 64)
    re_im = _qr_open_image(png)
    assert png.startswith(b"\x89PNG") and max(re_im.size) <= 64 and not re_im.info.get("exif")


@selftest("qr: PNG QR given directly as an image layer", "qr")
def _st_qr_image_layer() -> None:
    ctx, layer = _qr_test_ctx(_qr_test_png(), "qr.png", "image")
    try:
        qr_image_extract(ctx, layer)
        q = ctx.document["qr"]
        assert len(q) == 1 and q[0]["value"] == _QR_TEST_URL, q
        assert q[0]["class"] == "url" and "credential_path" in q[0]["traits"]
        assert q[0]["source"] == "QR in qr.png"
        assert ("url", _QR_TEST_URL) in ctx.iocs
        assert "QR in qr.png" in ctx.iocs[("url", _QR_TEST_URL)].sources
        assert ("domain", "login.example.test") in ctx.iocs
        f = ctx.findings["qr_phishing_url"]
        assert f.severity == "high" and {"T1566.001", "T1566.002"} <= set(f.attack)
        img = ctx.document["images"][0]
        assert base64.b64decode(img["png_b64"]).startswith(b"\x89PNG")
        assert ctx.document["ocr"]["status"] in ("available", "unavailable")
    finally:
        ctx.cleanup()


def _qr_fitz() -> Any:
    fitz = optional_import("pymupdf")
    assert fitz is not None, "PyMuPDF missing"
    return fitz


@selftest("qr: PDF with an embedded QR image XObject", "qr")
def _st_qr_pdf_image() -> None:
    fitz = _qr_fitz()
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Scan the QR code to verify your account", fontsize=12)
    page.insert_image(fitz.Rect(72, 100, 272, 300), stream=_qr_test_png())
    data = doc.tobytes()
    doc.close()
    ctx, layer = _qr_test_ctx(data, "qr.pdf", "pdf")
    try:
        imgs = _qr_pdf_images(data, None)
        assert imgs and decode_barcodes(imgs[0][2])[0]["value"] == _QR_TEST_URL
        qr_pdf_extract(ctx, layer)
        q = [e for e in ctx.document["qr"] if e["value"] == _QR_TEST_URL]
        assert q and "credential_path" in q[0]["traits"], ctx.document["qr"]
        assert q[0]["source"] == "QR on page 1"
        assert "qr_phishing_url" in ctx.findings
        assert any(lu["type"] == "scan_to_verify" for lu in ctx.document["lures"])
        assert "qr_lure_text" in ctx.findings
    finally:
        ctx.cleanup()


def _qr_vector_pdf(value: str = _QR_TEST_URL, module: float = 5.0) -> bytes:
    qrcode = optional_import("qrcode")
    fitz = _qr_fitz()
    q = qrcode.QRCode(border=4)
    q.add_data(value)
    q.make(fit=True)
    matrix = q.get_matrix()
    doc = fitz.open()
    page = doc.new_page()
    x0, y0 = 72.0, 120.0
    for r, row in enumerate(matrix):
        for c, dark in enumerate(row):
            if dark:
                page.draw_rect(fitz.Rect(x0 + c * module, y0 + r * module,
                                         x0 + (c + 1) * module, y0 + (r + 1) * module),
                               color=None, fill=(0, 0, 0), width=0)
    data = doc.tobytes()
    doc.close()
    return data


@selftest("qr: vector-drawn QR found only via isolated page rendering", "qr")
def _st_qr_vector() -> None:
    data = _qr_vector_pdf()
    assert not _qr_pdf_images(data, None), "vector PDF must not contain image XObjects"
    res = pdf_render_isolated(data, dpis=(110, 220), max_pages=2)
    assert res.get("ok"), res.get("error")
    assert res["isolated"] is True and res["pid"] != os.getpid(), "render did not run in a child"
    assert {p["requested_dpi"] for p in res["pages"]} == {110, 220}
    pages = render_pages(data)
    assert pages and pages[0]["png"].startswith(b"\x89PNG")
    ctx, layer = _qr_test_ctx(data, "vector.pdf", "pdf")
    try:
        qr_pdf_extract(ctx, layer)
        q = ctx.document["qr"]
        assert len(q) == 1 and q[0]["value"] == _QR_TEST_URL, q
        assert q[0]["source"] == "QR on page 1" and q[0]["image_id"].startswith(f"L{layer.id}-p1")
        assert "credential_path" in q[0]["traits"]
        assert any(i["id"] == q[0]["image_id"] for i in ctx.document["images"])
        assert ctx._pdfqr_cache[layer.sha256]["pid"] != os.getpid()
        assert any(a.get("engine") == "pdf-render" for a in ctx.audit)
    finally:
        ctx.cleanup()


@selftest("qr: QR split into two image pieces found via page rendering", "qr")
def _st_qr_split() -> None:
    fitz = _qr_fitz()
    full = _qr_open_image(_qr_test_png(box=6))
    w, h = full.size
    left = _qr_png_from_pil(full.crop((0, 0, w // 2, h)))
    right = _qr_png_from_pil(full.crop((w // 2, 0, w, h)))
    doc = fitz.open()
    page = doc.new_page()
    scale = 200.0 / w
    page.insert_image(fitz.Rect(72, 100, 72 + (w // 2) * scale, 100 + h * scale), stream=left)
    page.insert_image(fitz.Rect(72 + (w // 2) * scale, 100, 72 + w * scale, 100 + h * scale),
                      stream=right)
    data = doc.tobytes()
    doc.close()
    pieces = _qr_pdf_images(data, None)
    assert len(pieces) == 2 and not any(decode_barcodes(p[2]) for p in pieces)
    ctx, layer = _qr_test_ctx(data, "split.pdf", "pdf")
    try:
        qr_pdf_extract(ctx, layer)
        q = ctx.document["qr"]
        assert len(q) == 1 and q[0]["value"] == _QR_TEST_URL and q[0]["source"] == "QR on page 1", q
    finally:
        ctx.cleanup()


@selftest("qr: render child timeout path", "qr")
def _st_qr_timeout() -> None:
    data = _qr_vector_pdf()
    res = pdf_render_isolated(data, timeout_s=0.01)
    assert res["error"] == "timeout" and res["returncode"] == -9 and not res["pages"], res
    assert render_pages(data, timeout_s=0.01) == []


@selftest("pdf: link text/target mismatch via isolated textbox", "pdf")
def _st_pdf_link_mismatch() -> None:
    fitz = _qr_fitz()
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 100), "https://example.test", fontsize=12)
    page.insert_link({"kind": fitz.LINK_URI, "from": fitz.Rect(70, 88, 220, 104),
                      "uri": "http://login.example.test/verify"})
    page.insert_text((72, 160), "Company homepage", fontsize=12)
    page.insert_link({"kind": fitz.LINK_URI, "from": fitz.Rect(70, 148, 220, 164),
                      "uri": "https://example.test/home"})
    data = doc.tobytes()
    doc.close()
    ctx, layer = _qr_test_ctx(data, "link.pdf", "pdf")
    try:
        pdf_extract(ctx, layer)
        links = {lk["target"]: lk for lk in ctx.document["links"]}
        bad = links["http://login.example.test/verify"]
        assert bad["display"] == "https://example.test" and bad["mismatch"] is True, bad
        assert bad["type"] == "uri" and bad["location"].endswith("page 1")
        good = links["https://example.test/home"]
        assert good["mismatch"] is False and good["display"] == "Company homepage", good
        assert "pdf_link_mismatch" in ctx.findings
        assert ("url", "http://login.example.test/verify") in ctx.iocs
        assert "pdf_phishing_link" in ctx.findings
    finally:
        ctx.cleanup()


# --- research selftests (RESEARCH.md #29-31) -------------------------------------------------

def _qr_test_matrix(value: str = _QR_TEST_URL, border: int = 2) -> list[list[bool]]:
    qrcode = optional_import("qrcode")
    q = qrcode.QRCode(border=border)
    q.add_data(value)
    q.make(fit=True)
    return q.get_matrix()


def _qr_decode_zxing_first(arr: Any) -> list[tuple[str, str, list, bytes]]:
    """Test decoder that reports only one code per call (forces the masking pass)."""
    return _qr_decode_zxing(arr)[:1]


@selftest("qr: nested and multiple codes, mask-and-rescan (research #29c)", "qr")
def _st_qr_nested() -> None:
    qrcode = optional_import("qrcode")
    q = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_H, box_size=10, border=4)
    q.add_data(_QR_TEST_URL)
    q.make(fit=True)
    outer = q.make_image().get_image().convert("L")
    qi = qrcode.QRCode(box_size=2, border=1)
    qi.add_data("https://www.example.test/")
    qi.make(fit=True)
    inner = qi.make_image().get_image().convert("L")
    w = outer.size[0]
    outer.paste(inner, ((w - inner.size[0]) // 2, (w - inner.size[1]) // 2))
    png = _qr_png_from_pil(outer)
    hits = {h["value"]: h for h in decode_barcodes(png)}
    assert set(hits) == {_QR_TEST_URL, "https://www.example.test/"}, hits
    assert hits["https://www.example.test/"]["nested_in"] == _QR_TEST_URL
    # A decoder that reports one code at a time: the masked re-scan finds the other.
    global _QR_DECODERS
    saved = _QR_DECODERS
    _QR_DECODERS = (("zxing-first", "_qr_decode_zxing_first"),)
    try:
        hits2 = decode_barcodes(png)
    finally:
        _QR_DECODERS = saved
    assert len({h["value"] for h in hits2}) == 2, hits2
    assert any(h["pass"].startswith(("masked", "inner")) for h in hits2), hits2
    ctx, layer = _qr_test_ctx(png, "nested.png", "image")
    try:
        qr_image_extract(ctx, layer)
        f = ctx.findings["qr_multiple_values"]
        assert f.severity == "high" and "nested" in f.title
        assert any(e["nested_in"] == _QR_TEST_URL for e in ctx.document["qr"])
    finally:
        ctx.cleanup()


@selftest("qr: stitch touching image pieces (research #29b)", "qr")
def _st_qr_stitch() -> None:
    groups = qr_stitch_groups([{"page": 1, "bbox": [72, 100, 172, 300]},
                               {"page": 1, "bbox": [172.5, 100, 272, 300]},
                               {"page": 1, "bbox": [400, 400, 450, 450]},
                               {"page": 2, "bbox": [0, 0, 10, 10]}])
    assert len(groups) == 1 and groups[0]["members"] == 2, groups
    assert groups[0]["bbox"] == [72.0, 100.0, 272.0, 300.0]
    fitz = _qr_fitz()
    full = _qr_open_image(_qr_test_png(box=6))
    w, h = full.size
    doc = fitz.open()
    page = doc.new_page()
    sc = 200.0 / w
    for i, (a, b) in enumerate(((0, w // 2), (w // 2, w))):
        page.insert_image(fitz.Rect(72 + a * sc, 100, 72 + b * sc, 100 + h * sc),
                          stream=_qr_png_from_pil(full.crop((a, 0, b, h))))
        assert i < 2
    data = doc.tobytes()
    doc.close()
    ctx, layer = _qr_test_ctx(data, "split.pdf", "pdf")
    try:
        qr_pdf_extract(ctx, layer)
        res = ctx._pdfqr_cache[layer.sha256]
        assert len(res["image_boxes"]) == 2, res["image_boxes"]
        q = ctx.document["qr"]
        assert len(q) == 1 and any("stitched from 2 images" in s for s in q[0]["sources"]), q
    finally:
        ctx.cleanup()


def _qr_half_block(mat: list[list[bool]]) -> str:
    rows = mat + ([[False] * len(mat[0])] if len(mat) % 2 else [])
    out = []
    for r in range(0, len(rows), 2):
        out.append("".join("\u2588" if a and b else "\u2580" if a else "\u2584" if b else " "
                           for a, b in zip(rows[r], rows[r + 1], strict=True)))
    return "\n".join(out)


@selftest("qr: ASCII / Unicode block-art QR codes in text, HTML and email (research #30)", "qr")
def _st_qr_text_art() -> None:
    mat = _qr_test_matrix()
    half = _qr_half_block(mat)
    full2 = "\n".join("".join("\u2588\u2588" if v else "  " for v in row) for row in mat)
    hashes = "\n".join("".join("#" if v else " " for v in row) for row in mat)
    for name, art in (("half-block", half), ("double-width", full2), ("hash", hashes)):
        hits = decode_text_qr(f"Scan to verify your mailbox:\n\n{art}\n\nThanks")
        assert hits and hits[0]["value"] == _QR_TEST_URL, name
        assert hits[0]["png"].startswith(b"\x89PNG")
    # HTML: every module is a full block; light ones are transparent spans.
    cells = "<br>".join("".join("\u2588" if v else "<span style=\"color:transparent\">&#9608;"
                                "</span>" for v in row) for row in mat)
    hits = decode_text_qr(f"<html><body><div style='line-height:1'>{cells}</div></body></html>")
    assert hits and hits[0]["value"] == _QR_TEST_URL, "html spans"
    # HTML table with cell background colours (as in email bodies).
    table = "<table>" + "".join("<tr>" + "".join(
        f"<td bgcolor=\"{'#000000' if v else '#ffffff'}\"></td>" for v in row) + "</tr>"
        for row in mat) + "</table>"
    hits = decode_text_qr(f"<html><body>{table}</body></html>")
    assert hits and hits[0]["value"] == _QR_TEST_URL and hits[0]["art"] == "html-table"
    # End to end: an email whose quoted-printable HTML body draws the code.
    import quopri
    body = quopri.encodestring(f"<html><body><p>Scan:</p>{table}</body></html>".encode())
    eml = (b"From: a@example.test\r\nTo: victim@example.test\r\nSubject: MFA\r\n"
           b"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n"
           b"Content-Transfer-Encoding: quoted-printable\r\n\r\n" + body)
    ctx, layer = _qr_test_ctx(eml, "mail.eml", "eml")
    try:
        qr_text_art_scan(ctx, layer)
        q = ctx.document["qr"]
        assert q and q[0]["value"] == _QR_TEST_URL and q[0]["art"] == "html-table", q
        assert q[0]["source"].startswith("QR text art in") and "qr_text_art" in ctx.findings
        assert "qr_phishing_url" in ctx.findings
    finally:
        ctx.cleanup()
    ctx, layer = _qr_test_ctx(half.encode("utf-8"), "note.txt", "script")
    layer.lang = "text"
    try:
        qr_text_art_scan(ctx, layer)
        assert ctx.document["qr"] and ctx.document["qr"][0]["value"] == _QR_TEST_URL
    finally:
        ctx.cleanup()
    assert decode_text_qr("# comment\n" * 30) == []


@selftest("qr: undecodable QR-like code and blob: URI trait (research #31)", "qr")
def _st_qr_undecodable() -> None:
    mat = _qr_test_matrix("https://example.test/zzz", border=4)
    n = len(mat)
    rnd = random.Random(3)
    for y in range(n):
        for x in range(n):
            if 12 <= x < n - 12 or 12 <= y < n - 12:     # keep the three finder patterns
                mat[y][x] = rnd.random() < 0.5
    cells = [[(1, 1, 1, 1) if v else (0, 0, 0, 0) for v in row] for row in mat]
    png = _qr_png_from_pil(_qr_pil().fromarray(_qr_rasterise(cells, 8, 8)))
    assert decode_barcodes(png) == [] and qr_finder_detected(png)
    ctx, layer = _qr_test_ctx(png, "broken.png", "image")
    try:
        qr_image_extract(ctx, layer)
        assert ctx.findings["qr_undecodable"].severity == "low"
        assert any(lu["type"] == "qr_undecodable" for lu in ctx.document["lures"])
    finally:
        ctx.cleanup()
    ctx, layer = _qr_test_ctx(_qr_test_png(), "ok.png", "image")
    try:
        qr_image_extract(ctx, layer)
        assert "qr_undecodable" not in ctx.findings
    finally:
        ctx.cleanup()
    b = classify_qr_value("blob:https://login.example.test/3f2a-11")
    assert b["class"] == "url" and "blob_uri" in b["traits"] and b["phishing"], b
    assert b["host"] == "login.example.test"
    assert "data_uri" in classify_qr_value("data:text/html;base64,PGgxPmhpPC9oMT4=")["traits"]
