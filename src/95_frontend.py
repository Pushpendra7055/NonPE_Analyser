# =============================================================================
# FRONTEND  (single-page app served from Python strings; no inline script/style)
# =============================================================================
#
# The page is built exclusively with createElement/createElementNS + textContent
# (tiny h() helper).  Sample-derived data is never parsed as HTML.  The code
# viewer, diff, layer graph and QR overlay are our own code (no vendored libs).

APP_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="14" fill="#3b6cf6"/>'
    '<text x="32" y="42" font-family="Segoe UI,Arial,sans-serif" font-size="28" '
    'font-weight="700" text-anchor="middle" fill="#ffffff">NP</text></svg>')

APP_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>NonPE Analyser</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/app.css">
</head>
<body>
<div id="app"><noscript>NonPE Analyser needs JavaScript enabled (all code is served locally).</noscript></div>
<script src="/app.js"></script>
</body>
</html>
"""

APP_CSS = r"""
:root, [data-theme="dark"] {
  --bg: #0e1116; --panel: #161a22; --panel2: #1c212b; --panel3: #232937; --border: #2a303d;
  --text: #e5e8ef; --muted: #98a2b3; --faint: #6b7486; --accent: #5b8cff; --accent2: #3b6cf6;
  --accent-bg: rgba(91,140,255,.14); --ok: #2fbf71; --ok-bg: rgba(47,191,113,.15);
  --warn: #f0a020; --warn-bg: rgba(240,160,32,.15); --bad: #ef4d5a; --bad-bg: rgba(239,77,90,.15);
  --info: #4fb3d9; --info-bg: rgba(79,179,217,.14); --shadow: 0 8px 30px rgba(0,0,0,.45);
  --tk-kw: #c792ea; --tk-str: #a5d6a7; --tk-com: #6b7486; --tk-num: #f78c6c; --tk-var: #82aaff;
  --tk-fn: #ffcb6b; --tk-op: #89ddff; --tk-type: #4fd1c5; --tk-hex: #f78c6c; --tk-re: #f07178; --tk-lbl: #ffcb6b;
  --add-bg: rgba(47,191,113,.14); --del-bg: rgba(239,77,90,.14);
  color-scheme: dark;
}
[data-theme="light"] {
  --bg: #f4f6f9; --panel: #ffffff; --panel2: #f3f5f8; --panel3: #e9edf3; --border: #dbe0e8;
  --text: #1a1f29; --muted: #5b6475; --faint: #8a93a3; --accent: #2f6bff; --accent2: #2457d6;
  --accent-bg: rgba(47,107,255,.10); --ok: #15924f; --ok-bg: rgba(21,146,79,.12);
  --warn: #b86e00; --warn-bg: rgba(184,110,0,.12); --bad: #d02b39; --bad-bg: rgba(208,43,57,.10);
  --info: #1d7fa6; --info-bg: rgba(29,127,166,.10); --shadow: 0 8px 30px rgba(20,30,50,.15);
  --tk-kw: #8a3fd1; --tk-str: #2e7d32; --tk-com: #8a93a3; --tk-num: #c2410c; --tk-var: #1d4ed8;
  --tk-fn: #a16207; --tk-op: #0e7490; --tk-type: #0f766e; --tk-hex: #c2410c; --tk-re: #be123c; --tk-lbl: #a16207;
  --add-bg: rgba(21,146,79,.12); --del-bg: rgba(208,43,57,.10);
  color-scheme: light;
}
*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg); color: var(--text);
  font: 14px/1.5 "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif;
  overflow-wrap: break-word;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
h1, h2, h3, h4 { margin: 0 0 .5em; line-height: 1.25; font-weight: 600; }
h1 { font-size: 20px; } h2 { font-size: 17px; } h3 { font-size: 15px; } h4 { font-size: 13.5px; }
p { margin: 0 0 .75em; }
code, .mono, pre, textarea.mono { font-family: "Cascadia Mono", Consolas, "SFMono-Regular", Menlo, monospace; font-size: 12.5px; }
.muted { color: var(--muted); } .faint { color: var(--faint); }
.offscreen { position: absolute !important; left: -9999px; top: 0; width: 1px; height: 1px; overflow: hidden; opacity: 0; }
.hidden { display: none !important; }
.ico { width: 16px; height: 16px; flex: 0 0 auto; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; vertical-align: -3px; }
.ico.big { width: 40px; height: 40px; stroke-width: 1.5; }

/* --- top bar --- */
.topbar {
  position: sticky; top: 0; z-index: 20; display: flex; flex-wrap: wrap; align-items: center; gap: 8px 18px;
  padding: 10px 20px; background: var(--panel); border-bottom: 1px solid var(--border);
}
.brand { display: flex; align-items: center; gap: 10px; color: var(--text); min-width: 0; }
.brand:hover { text-decoration: none; }
.logo {
  display: inline-flex; align-items: center; justify-content: center; width: 34px; height: 34px; border-radius: 9px;
  background: linear-gradient(135deg, var(--accent), var(--accent2)); color: #fff; font-weight: 700; font-size: 14px; letter-spacing: .5px; flex: 0 0 auto;
}
.brand-text { display: flex; flex-direction: column; min-width: 0; }
.brand-name { font-weight: 650; font-size: 15.5px; }
.brand-sub { font-size: 11.5px; color: var(--muted); }
.nav { display: flex; flex-wrap: wrap; gap: 2px; margin-left: auto; min-width: 0; }
.nav a { padding: 7px 12px; border-radius: 8px; color: var(--muted); font-weight: 500; }
.nav a:hover { background: var(--panel2); color: var(--text); text-decoration: none; }
.nav a.active { background: var(--accent-bg); color: var(--accent); }
.main { max-width: 1440px; margin: 0 auto; padding: 20px; min-width: 0; }

/* --- layout --- */
.row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; min-width: 0; }
.row.between { justify-content: space-between; }
.row.end { justify-content: flex-end; }
.spacer { flex: 1 1 auto; }
.stack > * + * { margin-top: 14px; }
.grid2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; }
.grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.grid-auto { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }
.split { display: grid; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); gap: 14px; }
@media (max-width: 1000px) { .grid2, .grid3, .split { grid-template-columns: minmax(0, 1fr); } }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; min-width: 0; }
.card.flat { background: var(--panel2); }
.card-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; min-width: 0; }
.card-head h2, .card-head h3 { margin: 0; }
.section-title { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 0 0 8px; font-weight: 600; }
.page-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 16px; }
.page-head h1 { margin: 0; }
.empty { padding: 26px; text-align: center; color: var(--muted); border: 1px dashed var(--border); border-radius: 10px; }
.loading { display: flex; align-items: center; gap: 10px; color: var(--muted); padding: 30px; }

/* --- controls --- */
.btn {
  display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px; border-radius: 8px; border: 1px solid var(--border);
  background: var(--panel2); color: var(--text); font: inherit; font-weight: 500; cursor: pointer; white-space: nowrap; max-width: 100%;
}
.btn:hover:not(:disabled) { border-color: var(--accent); text-decoration: none; }
.btn:disabled { opacity: .5; cursor: not-allowed; }
.btn-primary { background: var(--accent2); border-color: var(--accent2); color: #fff; }
.btn-primary:hover:not(:disabled) { background: var(--accent); }
.btn-danger { color: var(--bad); border-color: var(--bad); background: transparent; }
.btn-danger:hover:not(:disabled) { background: var(--bad-bg); border-color: var(--bad); }
.btn-lg { padding: 11px 26px; font-size: 15.5px; font-weight: 600; border-radius: 10px; }
.btn-sm { padding: 4px 9px; font-size: 12.5px; }
.btn-icon { display: inline-flex; align-items: center; justify-content: center; padding: 3px; border: 0; border-radius: 6px; background: transparent; color: var(--muted); cursor: pointer; flex: 0 0 auto; }
.btn-icon:hover { color: var(--accent); background: var(--accent-bg); }
.btn-sep { width: 1px; align-self: stretch; background: var(--border); margin: 0 4px; }
input[type=text], input[type=password], input[type=number], input[type=search], select, textarea {
  font: inherit; color: var(--text); background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; max-width: 100%; min-width: 0;
}
input:focus, select:focus, textarea:focus, .btn:focus-visible, .dropzone:focus-visible, .tab:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
textarea { width: 100%; resize: vertical; }
label.field { display: flex; flex-direction: column; gap: 4px; font-size: 12.5px; color: var(--muted); min-width: 0; }
label.field > input, label.field > select { color: var(--text); }
.check { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; }
input[type=range] { width: 220px; max-width: 100%; accent-color: var(--accent); }
.switch { appearance: none; -webkit-appearance: none; width: 38px; height: 22px; border-radius: 11px; background: var(--panel3); border: 1px solid var(--border); position: relative; cursor: pointer; flex: 0 0 auto; margin: 0; transition: background .15s; }
.switch::after { content: ""; position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: var(--muted); transition: left .15s, background .15s; }
.switch:checked { background: var(--accent2); border-color: var(--accent2); }
.switch:checked::after { left: 18px; background: #fff; }
.switch:disabled { opacity: .45; cursor: not-allowed; }
.seg { display: inline-flex; border: 1px solid var(--border); border-radius: 9px; overflow: hidden; flex-wrap: wrap; max-width: 100%; }
.seg button { border: 0; background: transparent; color: var(--muted); padding: 6px 12px; font: inherit; cursor: pointer; }
.seg button.active { background: var(--accent-bg); color: var(--accent); font-weight: 600; }

/* --- badges --- */
.badge { display: inline-flex; align-items: center; gap: 4px; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; background: var(--panel3); color: var(--muted); max-width: 100%; overflow: hidden; text-overflow: ellipsis; }
.v-bad, .sev-critical, .sev-high, .st-bad { background: var(--bad-bg); color: var(--bad); }
.v-warn, .sev-medium, .st-warn { background: var(--warn-bg); color: var(--warn); }
.v-ok, .st-ok { background: var(--ok-bg); color: var(--ok); }
.sev-low, .st-info { background: var(--info-bg); color: var(--info); }
.v-muted, .sev-info, .st-muted { background: var(--panel3); color: var(--muted); }
.mode-local { background: var(--panel3); color: var(--text); }
.mode-ai { background: var(--accent-bg); color: var(--accent); }
.badge.big { font-size: 15px; padding: 5px 14px; }
.chip { display: inline-block; padding: 1px 8px; margin: 2px 4px 2px 0; border-radius: 6px; background: var(--panel3); font-size: 12px; overflow-wrap: anywhere; }
.chips { display: flex; flex-wrap: wrap; gap: 2px; min-width: 0; }
.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; flex: 0 0 auto; background: var(--faint); }
.dot.ok { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-bg); }
.dot.warn { background: var(--warn); box-shadow: 0 0 0 3px var(--warn-bg); }
.dot.off { background: var(--faint); }

/* --- hashes --- */
.hashwrap { display: inline-flex; align-items: center; gap: 3px; min-width: 0; max-width: 100%; vertical-align: bottom; }
.hash { display: inline-block; min-width: 0; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: "Cascadia Mono", Consolas, monospace; font-size: 12.5px; }

/* --- tables --- */
.tbl-wrap { width: 100%; overflow-x: auto; }
table.tbl { width: 100%; border-collapse: collapse; table-layout: fixed; }
.tbl th, .tbl td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; overflow-wrap: anywhere; word-break: break-word; min-width: 0; }
.tbl th { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); font-weight: 600; background: var(--panel2); position: relative; }
.tbl th.sortable { cursor: pointer; user-select: none; }
.tbl th.sortable:hover { color: var(--text); }
.tbl tr.click { cursor: pointer; }
.tbl tr.click:hover td { background: var(--panel2); }
.tbl td .hashwrap { width: 100%; }
.kv { display: grid; grid-template-columns: minmax(90px, max-content) minmax(0, 1fr); gap: 6px 14px; margin: 0; }
.kv dt { color: var(--muted); font-size: 12.5px; }
.kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }

/* --- alerts / toasts / spinner --- */
.alert { padding: 10px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--panel2); overflow-wrap: anywhere; }
.alert-bad { border-color: var(--bad); background: var(--bad-bg); color: var(--text); }
.alert-warn { border-color: var(--warn); background: var(--warn-bg); }
.alert-info { border-color: var(--info); background: var(--info-bg); }
.alert-ok { border-color: var(--ok); background: var(--ok-bg); }
.toasts { position: fixed; right: 16px; bottom: 16px; z-index: 100; display: flex; flex-direction: column; gap: 8px; max-width: min(380px, calc(100vw - 32px)); }
.toast { padding: 10px 14px; border-radius: 10px; background: var(--panel3); border: 1px solid var(--border); box-shadow: var(--shadow); overflow-wrap: anywhere; }
.toast.ok { border-color: var(--ok); } .toast.bad { border-color: var(--bad); }
.spinner { width: 16px; height: 16px; border: 2px solid var(--panel3); border-top-color: var(--accent); border-radius: 50%; display: inline-block; animation: spin .8s linear infinite; flex: 0 0 auto; }
.spinner.big { width: 34px; height: 34px; border-width: 3px; }
@keyframes spin { to { transform: rotate(360deg); } }

/* --- modal --- */
.overlay { position: fixed; inset: 0; z-index: 50; background: rgba(0,0,0,.55); display: flex; align-items: center; justify-content: center; padding: 16px; }
.modal { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; box-shadow: var(--shadow); width: min(560px, 100%); max-height: calc(100vh - 32px); display: flex; flex-direction: column; min-width: 0; }
.modal.wide { width: min(900px, 100%); }
.modal-head { display: flex; align-items: center; gap: 10px; padding: 14px 16px; border-bottom: 1px solid var(--border); }
.modal-head h3 { margin: 0; flex: 1 1 auto; min-width: 0; }
.modal-body { padding: 16px; overflow: auto; min-width: 0; }
.modal-foot { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; padding: 12px 16px; border-top: 1px solid var(--border); }
.modal-foot:empty { display: none; }
.login-state { display: flex; flex-direction: column; align-items: center; gap: 12px; text-align: center; padding: 8px 0; }
.login-link { display: flex; gap: 6px; width: 100%; }
.login-link input { flex: 1 1 auto; font-family: "Cascadia Mono", Consolas, monospace; font-size: 12px; }

/* --- analyze page --- */
.tabs-mini { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 14px; flex-wrap: wrap; }
.tabs-mini button { border: 0; background: transparent; color: var(--muted); font: inherit; font-weight: 600; padding: 8px 14px; border-bottom: 2px solid transparent; cursor: pointer; }
.tabs-mini button.active { color: var(--accent); border-bottom-color: var(--accent); }
.dropzone { border: 2px dashed var(--border); border-radius: 14px; padding: 38px 20px; text-align: center; cursor: pointer; background: var(--panel2); transition: border-color .15s, background .15s; display: flex; flex-direction: column; align-items: center; gap: 8px; color: var(--muted); }
.dropzone:hover, .dropzone.over { border-color: var(--accent); background: var(--accent-bg); color: var(--text); }
.dz-title { font-size: 16px; font-weight: 600; color: var(--text); }
.fileinfo { display: flex; gap: 14px; align-items: center; margin-top: 14px; padding: 12px; border: 1px solid var(--border); border-radius: 12px; background: var(--panel2); min-width: 0; }
.fileinfo .meta { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.fileinfo .fname { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.typeicon { width: 46px; height: 54px; border-radius: 8px; background: var(--accent-bg); color: var(--accent); display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 12px; flex: 0 0 auto; border: 1px solid var(--border); }
.typeicon.t-doc { background: rgba(43,87,154,.2); color: #5b8fd9; } .typeicon.t-pdf { background: var(--bad-bg); color: var(--bad); }
.typeicon.t-zip { background: var(--warn-bg); color: var(--warn); } .typeicon.t-script { background: var(--ok-bg); color: var(--ok); }
.typeicon.t-pe { background: var(--bad-bg); color: var(--bad); }
.options { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; margin-top: 16px; }
.opt { display: flex; gap: 12px; align-items: flex-start; padding: 12px; border: 1px solid var(--border); border-radius: 12px; min-width: 0; }
.opt .opt-main { flex: 1 1 auto; min-width: 0; }
.opt .opt-title { font-weight: 600; }
.opt-desc { font-size: 13px; color: var(--muted); }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
.stat { padding: 12px 14px; border-radius: 12px; background: var(--panel2); border: 1px solid var(--border); }
.stat .n { font-size: 22px; font-weight: 650; } .stat .l { font-size: 12px; color: var(--muted); }

/* --- stepper --- */
.stepper { list-style: none; margin: 0; padding: 0; }
.step { display: flex; gap: 12px; position: relative; padding: 0 0 18px 0; min-width: 0; }
.step::before { content: ""; position: absolute; left: 11px; top: 26px; bottom: 2px; width: 2px; background: var(--border); }
.step:last-child::before { display: none; }
.step-dot { width: 24px; height: 24px; border-radius: 50%; border: 2px solid var(--border); background: var(--panel); flex: 0 0 auto; display: flex; align-items: center; justify-content: center; color: #fff; }
.step[data-state=running] .step-dot { border-color: var(--accent); }
.step[data-state=done] .step-dot { background: var(--ok); border-color: var(--ok); }
.step[data-state=warn] .step-dot { background: var(--warn); border-color: var(--warn); }
.step[data-state=error] .step-dot { background: var(--bad); border-color: var(--bad); }
.step-body { flex: 1 1 auto; min-width: 0; }
.step-title { font-weight: 600; display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.step-detail { font-size: 12.5px; color: var(--muted); overflow-wrap: anywhere; }
.step-ms { font-size: 12px; color: var(--faint); margin-left: auto; }

/* --- report --- */
.rep-head { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-start; margin-bottom: 14px; }
.rep-title { flex: 1 1 420px; min-width: 0; display: flex; flex-direction: column; gap: 6px; }
.rep-line1 { display: flex; align-items: center; gap: 10px; min-width: 0; }
.rep-line1 .badge { flex: 0 0 auto; }
.rep-line1 h1 { margin: 0; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rep-line2 { display: flex; flex-wrap: wrap; gap: 4px 16px; color: var(--muted); font-size: 13px; align-items: center; min-width: 0; }
.rep-line2 b { color: var(--text); font-weight: 600; }
.rep-actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; justify-content: flex-end; }
.tabbar { display: flex; flex-wrap: wrap; gap: 2px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
.tab { display: inline-flex; align-items: center; gap: 6px; padding: 8px 12px; color: var(--muted); border-bottom: 2px solid transparent; font-weight: 600; font-size: 13.5px; }
.tab:hover { color: var(--text); text-decoration: none; }
.tab.active { color: var(--accent); border-bottom-color: var(--accent); }
.tab .count { background: var(--panel3); color: var(--muted); border-radius: 999px; padding: 0 7px; font-size: 11.5px; }
.tab.active .count { background: var(--accent-bg); color: var(--accent); }
.scorebar { height: 8px; border-radius: 4px; background: var(--panel3); overflow: hidden; width: 100%; }
.scorebar > span { display: block; height: 100%; background: var(--accent); }
.scorebar.bad > span { background: var(--bad); } .scorebar.warn > span { background: var(--warn); } .scorebar.ok > span { background: var(--ok); }
.justification { font-size: 15px; line-height: 1.6; overflow-wrap: anywhere; }
.finding { display: flex; gap: 10px; padding: 9px 0; border-bottom: 1px solid var(--border); min-width: 0; }
.finding:last-child { border-bottom: 0; }
.finding .fb { flex: 1 1 auto; min-width: 0; }
.unknown-banner { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; min-width: 0; }
.toolbar input[type=search], .toolbar input[type=text] { flex: 1 1 220px; }

/* --- code viewer / diff --- */
.code { border: 1px solid var(--border); border-radius: 10px; background: var(--panel2); min-width: 0; max-width: 100%; overflow: hidden; }
.code-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 6px 10px; border-bottom: 1px solid var(--border); font-size: 12px; color: var(--muted); }
.code-scroll { overflow: auto; max-height: 560px; min-width: 0; }
.code-scroll.tall { max-height: 72vh; }
.code-lines { width: max-content; min-width: 100%; padding: 6px 0; font-family: "Cascadia Mono", Consolas, monospace; font-size: 12.5px; line-height: 1.55; }
.ln-row { display: flex; min-height: 1.55em; }
.ln { flex: 0 0 auto; width: var(--lnw, 4ch); padding: 0 10px 0 8px; text-align: right; color: var(--faint); user-select: none; border-right: 1px solid var(--border); margin-right: 10px; box-sizing: content-box; }
.lc { white-space: pre; padding-right: 14px; }
.code.wrap .code-lines { width: auto; }
.code.wrap .lc { white-space: pre-wrap; overflow-wrap: anywhere; min-width: 0; flex: 1 1 auto; }
.tk-kw { color: var(--tk-kw); font-weight: 600; } .tk-str { color: var(--tk-str); } .tk-com { color: var(--tk-com); font-style: italic; }
.tk-num { color: var(--tk-num); } .tk-var { color: var(--tk-var); } .tk-fn { color: var(--tk-fn); } .tk-op { color: var(--tk-op); }
.tk-type { color: var(--tk-type); } .tk-hex { color: var(--tk-hex); } .tk-re { color: var(--tk-re); } .tk-lbl { color: var(--tk-lbl); font-weight: 600; }
.diff .ln-row.add { background: var(--add-bg); } .diff .ln-row.del { background: var(--del-bg); }
.diff .ln { width: 5ch; margin-right: 0; padding-right: 6px; }
.diff .sign { width: 2ch; flex: 0 0 auto; text-align: center; color: var(--muted); user-select: none; }
.diff .fold { cursor: pointer; color: var(--accent); background: var(--accent-bg); padding: 2px 12px; font-size: 12px; }
.addc { color: var(--ok); font-weight: 600; } .delc { color: var(--bad); font-weight: 600; }

/* --- layer graph --- */
.graph-wrap { overflow: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--panel2); max-height: 520px; min-width: 0; }
.graph-wrap svg { display: block; }
.gnode { cursor: pointer; }
.gnode rect { fill: var(--panel); stroke: var(--border); stroke-width: 1.5; }
.gnode:hover rect, .gnode:focus rect { stroke: var(--accent); }
.gnode.sel rect { stroke: var(--accent); stroke-width: 3; }
.gnode.st-decoded rect, .gnode.st-final rect { stroke: var(--ok); }
.gnode.st-payload rect { stroke: var(--bad); }
.gnode.st-unknown_obfuscation rect { stroke: var(--warn); stroke-dasharray: 5 3; }
.gnode.st-error rect { stroke: var(--bad); stroke-dasharray: 3 3; }
.gnode.sel.st-decoded rect, .gnode.sel.st-final rect, .gnode.sel.st-payload rect { stroke: var(--accent); }
.gnode text { fill: var(--text); font-size: 12px; font-family: "Segoe UI", system-ui, sans-serif; }
.gnode text.sub { fill: var(--muted); font-size: 11px; }
.gedge { fill: none; stroke: var(--faint); stroke-width: 1.5; }
.legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; color: var(--muted); margin-top: 8px; }
.legend i { display: inline-block; width: 12px; height: 12px; border-radius: 3px; border: 2px solid var(--border); vertical-align: -2px; margin-right: 4px; }
.legend i.ok { border-color: var(--ok); } .legend i.bad { border-color: var(--bad); } .legend i.warn { border-color: var(--warn); border-style: dashed; }

/* --- QR / images --- */
.thumb { position: relative; display: inline-block; max-width: 100%; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; background: #fff; line-height: 0; }
.thumb img { display: block; max-width: 256px; width: 100%; height: auto; }
.thumb svg { position: absolute; inset: 0; width: 100%; height: 100%; }
.thumb svg rect { fill: rgba(239,77,90,.18); stroke: #ef4d5a; stroke-width: 3; vector-effect: non-scaling-stroke; }
.thumb svg text { fill: #ef4d5a; font-weight: 700; }
.noimg { width: 200px; max-width: 100%; height: 120px; display: flex; align-items: center; justify-content: center; color: var(--muted); background: var(--panel2); border-radius: 8px; line-height: 1.4; }

/* --- tree --- */
.tree, .tree ul { list-style: none; margin: 0; padding-left: 16px; }
.tree { padding-left: 0; }
.tree li { padding: 2px 0; min-width: 0; overflow-wrap: anywhere; }
.tree summary { cursor: pointer; }

/* --- providers / settings --- */
.provider .card-head { margin-bottom: 6px; }
.provider .acct { font-size: 13px; overflow-wrap: anywhere; }
.provider details { margin-top: 10px; }
.provider details summary { cursor: pointer; color: var(--accent); font-size: 13px; }
.wizard { max-width: 760px; margin: 20px auto; }
.wizard-steps { display: flex; gap: 6px; margin-bottom: 14px; flex-wrap: wrap; }
.wizard-steps span { flex: 1 1 60px; height: 4px; border-radius: 2px; background: var(--panel3); }
.wizard-steps span.on { background: var(--accent); }
.editor { min-height: 380px; font-family: "Cascadia Mono", Consolas, monospace; font-size: 12.5px; line-height: 1.5; tab-size: 2; white-space: pre; overflow: auto; }
.quality { display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); gap: 8px; }
.qitem { padding: 8px 10px; border-radius: 8px; background: var(--panel2); border: 1px solid var(--border); min-width: 0; }
.qitem .ql { font-size: 11.5px; color: var(--muted); }
.qitem .qv { font-weight: 650; overflow-wrap: anywhere; }
.qitem.good .qv { color: var(--ok); } .qitem.badq .qv { color: var(--bad); }
@media (max-width: 720px) {
  .main { padding: 12px; }
  .topbar { padding: 8px 12px; }
  .nav { margin-left: 0; }
}
"""

_FE_JS: list[str] = []

# --- JS 1: DOM helpers, API, widgets ----------------------------------------------
_FE_JS.append(r"""'use strict';
(() => {
const D = document;
const SVGNS = 'http://www.w3.org/2000/svg';

// ---------- DOM helpers: createElement + textContent only ----------
function safeUrl(v, isImg) {
  const s = String(v == null ? '' : v);
  if (s.startsWith('/') && !s.startsWith('//')) return s;
  if (s.startsWith('#') || s.startsWith('blob:')) return s;
  if (isImg) return /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(s) ? s : null;
  if (/^https:\/\/[^\s"'<>]+$/.test(s)) return s;
  if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/[^\s"'<>]*$/.test(s)) return s;
  return null;
}
function setAttrs(el, attrs, isSvg) {
  if (!attrs) return;
  for (const k of Object.keys(attrs)) {
    const v = attrs[k];
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') { if (isSvg) el.setAttribute('class', v); else el.className = v; }
    else if (k === 'text') el.textContent = String(v);
    else if (k === 'style' && typeof v === 'object') { for (const p of Object.keys(v)) el.style.setProperty(p, v[p]); }
    else if (k.startsWith('on')) { if (typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v); }
    else if (k === 'href' || k === 'src') { const u = safeUrl(v, k === 'src'); if (u) el.setAttribute(k, u); }
    else if (!isSvg && (k === 'value')) el.value = v;
    else if (!isSvg && (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'readOnly' || k === 'open' || k === 'multiple')) el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}
function append(el, kids) {
  for (const c of kids) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(D.createTextNode(String(c)));
  }
}
function isAttrs(a) { return a && typeof a === 'object' && !(a instanceof Node) && !Array.isArray(a); }
function h(tag, attrs, ...kids) {
  const el = D.createElement(tag);
  if (!isAttrs(attrs)) { if (attrs !== null && attrs !== undefined) kids.unshift(attrs); attrs = null; }
  setAttrs(el, attrs, false); append(el, kids); return el;
}
function sv(tag, attrs, ...kids) {
  const el = D.createElementNS(SVGNS, tag);
  if (!isAttrs(attrs)) { if (attrs !== null && attrs !== undefined) kids.unshift(attrs); attrs = null; }
  setAttrs(el, attrs, true); append(el, kids); return el;
}
const ICONS = {
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1', download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13', sun: 'M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M5.6 18.4L7 17M17 7l1.4-1.4M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8z',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z', refresh: 'M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7',
  upload: 'M12 16V4M7 9l5-5 5 5M5 20h14', check: 'M5 12l5 5 9-10', x: 'M6 6l12 12M18 6 6 18',
  ext: 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6', play: 'M7 4l13 8-13 8z', search: 'M11 4a7 7 0 1 0 0 14 7 7 0 1 0 0-14zM20 20l-4-4',
  warn: 'M12 3l10 18H2zM12 10v5M12 18v.5', back: 'M15 5l-7 7 7 7',
};
function icon(name, cls) { return sv('svg', {viewBox: '0 0 24 24', class: 'ico' + (cls ? ' ' + cls : ''), 'aria-hidden': 'true'}, sv('path', {d: ICONS[name] || ''})); }
function spinner(big) { return h('span', {class: 'spinner' + (big ? ' big' : ''), role: 'status', 'aria-label': 'working'}); }

const LS = {
  get(k, d) { try { const v = window.localStorage.getItem('npa.' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { window.localStorage.setItem('npa.' + k, JSON.stringify(v)); } catch (e) { /* storage unavailable */ } },
};

// ---------- API ----------
class ApiError extends Error {
  constructor(status, data) { super((data && data.error) || ('HTTP ' + status)); this.status = status; this.data = data || {}; }
}
async function api(method, path, body, raw) {
  const opt = {method, credentials: 'same-origin', headers: {}, cache: 'no-store'};
  if (body !== undefined && body !== null) {
    if (raw) { opt.body = body; opt.headers['Content-Type'] = 'application/octet-stream'; }
    else { opt.body = JSON.stringify(body); opt.headers['Content-Type'] = 'application/json'; }
  }
  let r;
  try { r = await fetch(path, opt); } catch (e) { throw new ApiError(0, {error: 'The NonPE Analyser server is not reachable.'}); }
  let data = null;
  if ((r.headers.get('Content-Type') || '').includes('application/json')) { try { data = await r.json(); } catch (e) { data = null; } }
  if (!r.ok) throw new ApiError(r.status, data);
  return data;
}
function errText(e) {
  if (e && e.status === 503) return 'Unavailable in this build' + (e.data && e.data.service ? ' (' + e.data.service + ')' : '') + '.';
  if (e && e.status === 401) return 'Access token missing. Reopen the link printed in the console window.';
  let m = (e && e.message) || String(e);
  if (e && e.data && Array.isArray(e.data.errors) && e.data.errors.length) m += ': ' + e.data.errors.join('; ');
  return m;
}
function errorBox(e) { return h('div', {class: 'alert alert-bad', role: 'alert'}, errText(e)); }
let toastHost = null;
function toast(msg, kind) {
  if (!toastHost || !toastHost.isConnected) { toastHost = h('div', {class: 'toasts', 'aria-live': 'polite'}); D.body.appendChild(toastHost); }
  const t = h('div', {class: 'toast ' + (kind || '')}, msg);
  toastHost.appendChild(t);
  setTimeout(() => t.remove(), 4200);
}
async function act(btn, fn, okMsg) {
  if (btn) btn.disabled = true;
  try { const r = await fn(); if (okMsg) toast(okMsg, 'ok'); return r; }
  catch (e) { toast(errText(e), 'bad'); return undefined; }
  finally { if (btn) btn.disabled = false; }
}
async function copyText(t) {
  try { await navigator.clipboard.writeText(t); toast('Copied to clipboard', 'ok'); }
  catch (e) {
    const ta = h('textarea', {class: 'offscreen', readonly: true}); ta.value = t; D.body.appendChild(ta); ta.select();
    try { D.execCommand('copy'); toast('Copied to clipboard', 'ok'); } catch (e2) { toast('Copy failed', 'bad'); }
    ta.remove();
  }
}
function copyBtn(value, label) {
  return h('button', {class: 'btn-icon', type: 'button', title: label || 'Copy', 'aria-label': label || 'Copy',
    onclick: (ev) => { ev.preventDefault(); ev.stopPropagation(); copyText(String(value)); }}, icon('copy'));
}
function downloadText(name, textv) {
  const url = URL.createObjectURL(new Blob([textv], {type: 'text/plain'}));
  const a = h('a', {href: url, download: name, class: 'offscreen'});
  D.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1500);
}

// ---------- formatting ----------
function fmtBytes(n) {
  if (n === null || n === undefined || isNaN(n)) return '—';
  const u = ['B', 'KB', 'MB', 'GB']; let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : String(v)) + ' ' + u[i];
}
function fmtDate(s) { if (!s) return '—'; const d = new Date(s); return isNaN(d) ? String(s) : d.toLocaleString(); }
function fmtNum(n) { return (n === null || n === undefined || n === '') ? '—' : Number(n).toLocaleString(); }
function short(v, n) { return v ? String(v).slice(0, n || 12) : '—'; }
function plural(n, w) { return n + ' ' + w + (n === 1 ? '' : 's'); }
function hashEl(value, n) {
  if (!value) return h('span', {class: 'muted'}, '—');
  const v = String(value);
  return h('span', {class: 'hashwrap'}, h('span', {class: 'hash', title: v}, n ? short(v, n) : v), copyBtn(v, 'Copy value'));
}
function maskEmail(v) {
  if (!v || String(v).indexOf('@') < 0 || String(v).indexOf('***') >= 0) return v;
  const [u, d] = String(v).split('@'); const dot = d.lastIndexOf('.');
  return u.slice(0, 1) + '***@' + d.slice(0, 1) + '***' + (dot > 0 ? d.slice(dot) : '');
}
function defang(value, type) {
  const v = String(value == null ? '' : value);
  if (['hash', 'path', 'registry', 'mutex', 'task', 'lolbin', 'attack', 'user_agent', 'wallet', 'filename'].includes(type)) return v;
  const dot = (s) => s.replace(/(^|[^\[])\.(?!\])/g, '$1[.]');
  if (type === 'email') { const i = v.indexOf('@'); return i < 0 ? v : v.slice(0, i) + '[@]' + dot(v.slice(i + 1)); }
  const m = /^([a-z][a-z0-9+.\-]{0,15}:\/\/)?([^\/?#]*)([\s\S]*)$/i.exec(v);
  if (!m) return dot(v);
  const scheme = (m[1] || '').replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp');
  return scheme + dot(m[2]) + m[3];
}
const LANG_LABELS = {powershell: 'PowerShell', vbscript: 'VBScript', vbe: 'VBE (encoded VBScript)', jscript: 'JScript', jse: 'JSE (encoded JScript)',
  batch: 'Batch', hta: 'HTA', wsf: 'WSF', vba: 'VBA macro', xlm: 'Excel 4.0 macro', text: 'Text', yara: 'YARA', json: 'JSON'};
const KIND_LABELS = {ole: 'OLE2 document', ooxml: 'OOXML document', flatopc: 'Flat OPC XML', rtf: 'RTF document', pdf: 'PDF', onenote: 'OneNote',
  lnk: 'LNK shortcut', eml: 'Email', msg: 'Outlook MSG', iso: 'Disk image', zip: 'ZIP archive', '7z': '7z archive', rar: 'RAR archive', gzip: 'GZip',
  image: 'Image', pe: 'PE executable', dotnet: '.NET assembly', elf: 'ELF', shellcode: 'Shellcode', binary: 'Binary data', unknown: 'Unknown', script: 'Script'};
function typeLabel(kind, lang) { return (lang && LANG_LABELS[lang]) || KIND_LABELS[kind] || kind || '—'; }
const VERDICT_CLS = {Malicious: 'v-bad', Suspicious: 'v-warn', Clean: 'v-ok', Unknown: 'v-muted'};
function verdictBadge(v, big) { v = v || 'Unknown'; return h('span', {class: 'badge ' + (VERDICT_CLS[v] || 'v-muted') + (big ? ' big' : ''), 'data-verdict': v}, v); }
function modeBadge(m) { m = m || 'Local'; return h('span', {class: 'badge ' + (String(m).startsWith('AI') ? 'mode-ai' : 'mode-local')}, m); }
function sevBadge(s) { s = s || 'info'; return h('span', {class: 'badge sev-' + s}, s); }
const STATUS_CLS = {active: 'st-ok', candidate: 'st-warn', disabled: 'st-muted', ok: 'st-ok', failed: 'st-bad', weak: 'st-warn', withdrawn: 'st-bad'};
function statusBadge(s) { return h('span', {class: 'badge ' + (STATUS_CLS[s] || 'st-info')}, s || '—'); }
function pretty(k) { return String(k).replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase()); }
function kv(pairs) {
  const dl = h('dl', {class: 'kv'});
  for (const [k, v] of pairs) { if (v === undefined) continue; dl.append(h('dt', null, k), h('dd', null, (v === null || v === '') ? h('span', {class: 'muted'}, '—') : v)); }
  return dl;
}
function card(title, ...kids) { return h('section', {class: 'card'}, title ? h('div', {class: 'card-head'}, typeof title === 'string' ? h('h2', null, title) : title) : null, ...kids); }
function empty(msg) { return h('div', {class: 'empty'}, msg); }
function tableEl(cols, rows, opts) {
  opts = opts || {};
  const colgroup = h('colgroup', null, cols.map((c) => h('col', c.w ? {style: {width: c.w}} : null)));
  const thead = h('thead', null, h('tr', null, cols.map((c) => h('th', c.th || null, c.label))));
  const tbody = h('tbody', null, rows);
  return h('div', {class: 'tbl-wrap'}, h('table', {class: 'tbl' + (opts.cls ? ' ' + opts.cls : '')}, colgroup, thead, tbody));
}
// Render unknown-shaped data (results from other services) safely.
function genericView(v, depth) {
  depth = depth || 0;
  if (v === null || v === undefined || v === '') return h('span', {class: 'muted'}, '—');
  if (typeof v === 'boolean') return h('span', {class: v ? 'addc' : 'delc'}, v ? '✓ yes' : '✗ no');
  if (typeof v !== 'object') return h('span', null, String(v));
  if (depth > 4) return h('span', {class: 'mono'}, JSON.stringify(v).slice(0, 500));
  if (Array.isArray(v)) {
    if (!v.length) return h('span', {class: 'muted'}, 'none');
    if (v.every((x) => x === null || typeof x !== 'object')) return h('div', {class: 'chips'}, v.slice(0, 300).map((x) => h('span', {class: 'chip'}, String(x))));
    const keys = [];
    for (const row of v.slice(0, 200)) if (row && typeof row === 'object' && !Array.isArray(row)) for (const k of Object.keys(row)) if (!keys.includes(k) && keys.length < 8) keys.push(k);
    if (!keys.length) return h('div', null, v.slice(0, 200).map((x) => h('div', null, genericView(x, depth + 1))));
    return tableEl(keys.map((k) => ({label: pretty(k)})), v.slice(0, 500).map((row) => h('tr', null, keys.map((k) => h('td', null, genericView(row ? row[k] : null, depth + 1))))));
  }
  const keys = Object.keys(v);
  if (!keys.length) return h('span', {class: 'muted'}, 'none');
  return kv(keys.slice(0, 60).map((k) => [pretty(k), genericView(v[k], depth + 1)]));
}

// ---------- modal dialogs ----------
function modal(title, opts) {
  opts = opts || {};
  const body = h('div', {class: 'modal-body'});
  const foot = h('div', {class: 'modal-foot'});
  let closed = false;
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const box = h('div', {class: 'modal ' + (opts.cls || ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title},
    h('div', {class: 'modal-head'}, h('h3', null, title), h('button', {class: 'btn-icon modal-close', type: 'button', 'aria-label': 'Close', onclick: () => close()}, icon('x'))), body, foot);
  const ov = h('div', {class: 'overlay', onmousedown: (e) => { if (e.target === ov && !opts.sticky) close(); }}, box);
  function close() { if (closed) return; closed = true; D.removeEventListener('keydown', onKey); ov.remove(); if (opts.onClose) opts.onClose(); }
  D.addEventListener('keydown', onKey);
  D.body.appendChild(ov);
  return {box, body, foot, close, isClosed: () => closed};
}
function confirmDialog(title, msg, okLabel, danger) {
  return new Promise((res) => {
    let answered = false;
    const m = modal(title, {onClose: () => { if (!answered) res(false); }});
    m.body.appendChild(h('p', null, msg));
    m.foot.append(h('button', {class: 'btn', type: 'button', onclick: () => m.close()}, 'Cancel'),
      h('button', {class: 'btn ' + (danger ? 'btn-danger' : 'btn-primary'), type: 'button', 'data-confirm': '1', onclick: () => { answered = true; res(true); m.close(); }}, okLabel || 'OK'));
  });
}
function promptDialog(title, label, value, placeholder, help) {
  return new Promise((res) => {
    let answered = false;
    const m = modal(title, {onClose: () => { if (!answered) res(null); }});
    const inp = h('input', {type: 'text', value: value || '', placeholder: placeholder || '', 'aria-label': label});
    const ok = () => { answered = true; res(inp.value.trim() || null); m.close(); };
    inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') ok(); });
    m.body.append(h('label', {class: 'field'}, label, inp), help ? h('p', {class: 'muted'}, help) : null);
    m.foot.append(h('button', {class: 'btn', type: 'button', onclick: () => m.close()}, 'Cancel'), h('button', {class: 'btn btn-primary', type: 'button', onclick: ok}, 'OK'));
    setTimeout(() => inp.focus(), 30);
  });
}
""")

# --- JS 2: code viewer (own tokenizers), diff, layer graph, QR overlay ------------
_FE_JS.append(r"""
// ---------- syntax highlighting: small per-language tokenizers ----------
function KW(list, ci) { return new RegExp('\\b(?:' + list.split(' ').join('|') + ')\\b', ci ? 'iy' : 'y'); }
const SYN = {
  ps: [
    ['com', /<#[\s\S]*?#>/y], ['com', /#[^\n]*/y],
    ['str', /@"[\s\S]*?\n"@/y], ['str', /@'[\s\S]*?\n'@/y],
    ['str', /"(?:[^"`]|`[\s\S]|"")*"/y], ['str', /'(?:[^']|'')*'/y],
    ['var', /\$\{[^}\n]*\}|\$[\w:?^$]+/y],
    ['type', /\[[A-Za-z_][\w.]*(?:\[\])?\]/y],
    ['op', /-(?:c|i)?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|replace|split|join|f|bxor|band|bor|bnot|shl|shr|and|or|not|xor|is|isnot|as|contains|notcontains|in|notin)\b/iy],
    ['fn', /[A-Za-z]+-[A-Za-z]\w*/y],
    ['kw', KW('if elseif else foreach for while do until switch function filter param begin process end return break continue try catch finally throw trap class enum using exit', true)],
    ['num', /0x[0-9a-f]+|\d+(?:\.\d+)?/iy],
    ['', /[A-Za-z_]\w*/y],
  ],
  js: [
    ['com', /\/\/[^\n]*/y], ['com', /\/\*[\s\S]*?\*\//y],
    ['str', /"(?:[^"\\\n]|\\[\s\S])*"/y], ['str', /'(?:[^'\\\n]|\\[\s\S])*'/y], ['str', /`(?:[^`\\]|\\[\s\S])*`/y],
    ['var', /_0x[0-9a-fA-F]+/y],
    ['kw', KW('var let const function return if else for while do switch case break continue new delete typeof instanceof in of try catch finally throw this null undefined true false class extends async await yield void with default', false)],
    ['fn', KW('eval Function ActiveXObject WScript GetObject unescape escape atob btoa fromCharCode charCodeAt parseInt setTimeout', false)],
    ['num', /0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?/y],
    ['', /[A-Za-z_$][\w$]*/y],
  ],
  vbs: [
    ['com', /'[^\n]*/y], ['com', /\brem\b[^\n]*/iy],
    ['str', /"(?:[^"\n]|"")*"/y],
    ['kw', KW('dim set let if then else elseif end sub function for each next do loop while wend until select case call exit const redim preserve on error resume goto option explicit private public with new nothing empty null true false and or not xor mod is byval byref step to property get attribute', true)],
    ['fn', KW('execute executeglobal eval createobject getobject chr chrw chrb asc ascw mid midb left right replace strreverse split join len instr instrrev ucase lcase trim ltrim rtrim cstr cint clng cbyte hex oct shell run callbyname environ array ubound lbound msgbox space string autoopen document_open workbook_open auto_open', true)],
    ['num', /&h[0-9a-f]+|\d+(?:\.\d+)?/iy],
    ['', /[A-Za-z_]\w*/y],
  ],
  bat: [
    ['com', /[ \t@]*(?:rem(?=[\s.]|$)|::)[^\n]*/iy, 1],
    ['lbl', /[ \t]*:[A-Za-z_][\w.\-]*/y, 1],
    ['var', /%%~?[A-Za-z]|%~[a-z]*\d|%[^%\s]+%|![^!\s]+!/iy],
    ['str', /"[^"\n]*"/y],
    ['kw', KW('set setlocal endlocal enabledelayedexpansion enableextensions if else for in do goto call echo exit not exist defined errorlevel equ neq lss leq gtr geq start shift pause cls title cd pushd popd', true)],
    ['fn', KW('cmd powershell mshta wscript cscript certutil bitsadmin rundll32 regsvr32 reg schtasks curl', true)],
    ['op', /[|&<>^]+/y],
    ['num', /\d+/y],
    ['', /[A-Za-z_][\w.\-]*/y],
  ],
  yara: [
    ['com', /\/\/[^\n]*/y], ['com', /\/\*[\s\S]*?\*\//y],
    ['str', /"(?:[^"\\\n]|\\.)*"/y],
    ['hex', /\{[0-9A-Fa-f?\s\[\]\-|()~]*\}/y],
    ['re', /\/(?:[^\/\\\n]|\\.)+\/[is]*/y],
    ['var', /[$#@!][A-Za-z0-9_]*\*?/y],
    ['kw', KW('rule private global meta strings condition import include and or not any all of them for in at filesize entrypoint true false nocase wide ascii fullword xor base64 base64wide matches contains startswith endswith icontains iequals none defined', false)],
    ['num', /0x[0-9a-fA-F]+|\d+(?:KB|MB)?/y],
    ['', /[A-Za-z_]\w*/y],
  ],
  json: [
    ['var', /"(?:[^"\\\n]|\\.)*"(?=\s*:)/y], ['str', /"(?:[^"\\\n]|\\.)*"/y],
    ['kw', KW('true false null', false)], ['num', /-?\d+(?:\.\d+)?(?:e[+-]?\d+)?/iy],
  ],
};
const LANG_SYN = {powershell: 'ps', jscript: 'js', jse: 'js', hta: 'js', wsf: 'js', vbscript: 'vbs', vbe: 'vbs', vba: 'vbs', batch: 'bat', yara: 'yara', json: 'json', ps: 'ps', js: 'js', vbs: 'vbs', bat: 'bat'};
function tokenize(src, lang) {
  const rules = SYN[lang];
  if (!rules) return [['', src]];
  const out = []; let pos = 0; let plain = ''; const n = src.length;
  const t0 = performance.now(); let iter = 0;
  outer: while (pos < n) {
    if ((++iter & 2047) === 0 && performance.now() - t0 > 1500) { plain += src.slice(pos); break; }
    const c = src.charCodeAt(pos);
    if (c === 32 || c === 9 || c === 10) { plain += src[pos]; pos++; continue; }
    for (const r of rules) {
      if (r[2] && pos > 0 && src.charCodeAt(pos - 1) !== 10) continue;
      const rx = r[1]; rx.lastIndex = pos;
      const m = rx.exec(src);
      if (m && m[0].length) {
        if (!r[0]) { plain += m[0]; }
        else { if (plain) { out.push(['', plain]); plain = ''; } out.push([r[0], m[0]]); }
        pos += m[0].length;
        continue outer;
      }
    }
    plain += src[pos]; pos++;
  }
  if (plain) out.push(['', plain]);
  return out;
}
function toLines(tokens) {
  const lines = [[]];
  for (const [c, t] of tokens) {
    const parts = t.split('\n');
    for (let i = 0; i < parts.length; i++) { if (i > 0) lines.push([]); if (parts[i]) lines[lines.length - 1].push([c, parts[i]]); }
  }
  return lines;
}
const MAX_LINES = 20000;
const MAX_HL = 1500000;
function codeView(textv, lang, opts) {
  opts = opts || {};
  const src0 = String(textv === null || textv === undefined ? '' : textv).replace(/\r\n?/g, '\n');
  const src = src0.length > MAX_HL ? src0.slice(0, MAX_HL) : src0;
  const syn = LANG_SYN[lang] || '';
  const root = h('div', {class: 'code' + (LS.get('wrap', false) ? ' wrap' : ''), 'data-lang': lang || 'text'});
  const linesEl = h('div', {class: 'code-lines'});
  let lines = toLines(tokenize(src, syn));
  const total = lines.length;
  let trunc = src0.length > src.length;
  if (lines.length > MAX_LINES) { lines = lines.slice(0, MAX_LINES); trunc = true; }
  const frag = D.createDocumentFragment();
  lines.forEach((ln, i) => {
    const code = h('span', {class: 'lc'});
    for (const [c, t] of ln) code.appendChild(c ? h('span', {class: 'tk-' + c}, t) : D.createTextNode(t));
    frag.appendChild(h('div', {class: 'ln-row'}, h('span', {class: 'ln', 'aria-hidden': 'true'}, String(i + 1)), code));
  });
  linesEl.appendChild(frag);
  linesEl.style.setProperty('--lnw', String(String(lines.length).length) + 'ch');
  const wrapBtn = h('button', {class: 'btn btn-sm', type: 'button', onclick: () => { root.classList.toggle('wrap'); LS.set('wrap', root.classList.contains('wrap')); }}, 'Wrap');
  const bar = h('div', {class: 'code-bar'},
    h('span', null, (LANG_LABELS[lang] || lang || 'Text') + ' · ' + plural(total, 'line') + ' · ' + fmtBytes(new TextEncoder().encode(src0).length)),
    opts.label ? h('span', {class: 'badge'}, opts.label) : null,
    h('span', {class: 'spacer'}), wrapBtn, opts.noCopy ? null : h('button', {class: 'btn btn-sm', type: 'button', onclick: () => copyText(src0)}, icon('copy'), 'Copy'));
  root.append(bar, h('div', {class: 'code-scroll' + (opts.tall ? ' tall' : '')}, linesEl));
  if (trunc) root.appendChild(h('div', {class: 'code-bar'}, 'Display truncated (' + plural(MAX_LINES, 'line') + ' max). Download for the full content.'));
  return root;
}

// ---------- LCS line diff ----------
function lineDiff(A, B) {
  const ids = new Map();
  const id = (s) => { let v = ids.get(s); if (v === undefined) { v = ids.size; ids.set(s, v); } return v; };
  const a = A.map(id), b = B.map(id);
  let s = 0; while (s < a.length && s < b.length && a[s] === b[s]) s++;
  let ea = a.length, eb = b.length; while (ea > s && eb > s && a[ea - 1] === b[eb - 1]) { ea--; eb--; }
  const ops = [];
  for (let i = 0; i < s; i++) ops.push(['=', i, i]);
  const n = ea - s, m = eb - s; let approx = false;
  if (n * m <= 4e6) {
    const W = m + 1; const L = new Uint32Array((n + 1) * W);
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
      L[i * W + j] = a[s + i] === b[s + j] ? L[(i + 1) * W + j + 1] + 1 : Math.max(L[(i + 1) * W + j], L[i * W + j + 1]);
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (a[s + i] === b[s + j]) { ops.push(['=', s + i, s + j]); i++; j++; }
      else if (L[(i + 1) * W + j] >= L[i * W + j + 1]) { ops.push(['-', s + i, null]); i++; }
      else { ops.push(['+', null, s + j]); j++; }
    }
    for (; i < n; i++) ops.push(['-', s + i, null]);
    for (; j < m; j++) ops.push(['+', null, s + j]);
  } else {
    approx = true;
    for (let i = 0; i < n; i++) ops.push(['-', s + i, null]);
    for (let j = 0; j < m; j++) ops.push(['+', null, s + j]);
  }
  for (let k = 0; k < a.length - ea; k++) ops.push(['=', ea + k, eb + k]);
  return {ops, approx};
}
function diffView(oldText, newText) {
  const A = String(oldText || '').replace(/\r\n?/g, '\n').split('\n').slice(0, MAX_LINES);
  const B = String(newText || '').replace(/\r\n?/g, '\n').split('\n').slice(0, MAX_LINES);
  const {ops, approx} = lineDiff(A, B);
  const adds = ops.filter((o) => o[0] === '+').length, dels = ops.filter((o) => o[0] === '-').length;
  const linesEl = h('div', {class: 'code-lines'});
  const CTX = 3;
  const row = (o) => {
    const cls = o[0] === '+' ? 'add' : o[0] === '-' ? 'del' : '';
    const txt = o[0] === '+' ? B[o[2]] : A[o[1]];
    return h('div', {class: 'ln-row ' + cls}, h('span', {class: 'ln'}, o[1] === null ? '' : String(o[1] + 1)), h('span', {class: 'ln'}, o[2] === null ? '' : String(o[2] + 1)),
      h('span', {class: 'sign'}, o[0] === '=' ? ' ' : o[0]), h('span', {class: 'lc'}, txt));
  };
  let i = 0;
  while (i < ops.length) {
    if (ops[i][0] !== '=') { linesEl.appendChild(row(ops[i])); i++; continue; }
    let j = i; while (j < ops.length && ops[j][0] === '=') j++;
    const run = ops.slice(i, j);
    const head = i === 0 ? 0 : CTX, tail = j === ops.length ? 0 : CTX;
    if (run.length > head + tail + 2) {
      run.slice(0, head).forEach((o) => linesEl.appendChild(row(o)));
      const hidden = run.slice(head, run.length - tail);
      const fold = h('div', {class: 'fold', role: 'button', tabindex: '0'}, '… ' + plural(hidden.length, 'unchanged line') + ' (click to expand)');
      const expand = () => { const frag = D.createDocumentFragment(); hidden.forEach((o) => frag.appendChild(row(o))); fold.replaceWith(frag); };
      fold.addEventListener('click', expand); fold.addEventListener('keydown', (e) => { if (e.key === 'Enter') expand(); });
      linesEl.appendChild(fold);
      run.slice(run.length - tail).forEach((o) => linesEl.appendChild(row(o)));
    } else run.forEach((o) => linesEl.appendChild(row(o)));
    i = j;
  }
  const root = h('div', {class: 'code diff' + (LS.get('wrap', false) ? ' wrap' : '')});
  root.append(h('div', {class: 'code-bar'}, h('span', {class: 'addc'}, '+' + adds), h('span', {class: 'delc'}, '−' + dels),
    h('span', null, 'original → final'), approx ? h('span', {class: 'badge st-warn'}, 'too large for LCS: shown as replace') : null, h('span', {class: 'spacer'}),
    h('button', {class: 'btn btn-sm', type: 'button', onclick: () => { root.classList.toggle('wrap'); LS.set('wrap', root.classList.contains('wrap')); }}, 'Wrap')),
  h('div', {class: 'code-scroll tall'}, linesEl));
  return root;
}

// ---------- interactive layer graph (SVG tree) ----------
function trunc(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
function layerGraph(layers, selectedId, onSelect) {
  const byId = new Map(layers.map((l) => [l.id, l]));
  const kids = new Map();
  const roots = [];
  for (const l of layers) {
    if (l.parent === null || l.parent === undefined || !byId.has(l.parent)) roots.push(l);
    else { if (!kids.has(l.parent)) kids.set(l.parent, []); kids.get(l.parent).push(l); }
  }
  const NW = 168, NH = 52, GX = 22, GY = 40;
  const pos = new Map(); let slot = 0; let maxDepth = 0;
  const place = (l, depth, seen) => {
    if (seen.has(l.id)) return; seen.add(l.id);
    maxDepth = Math.max(maxDepth, depth);
    const ch = kids.get(l.id) || [];
    if (!ch.length) { pos.set(l.id, {x: slot++, y: depth}); return; }
    ch.forEach((c) => place(c, depth + 1, seen));
    const xs = ch.map((c) => pos.get(c.id)).filter(Boolean).map((p) => p.x);
    pos.set(l.id, {x: xs.length ? (Math.min(...xs) + Math.max(...xs)) / 2 : slot++, y: depth});
  };
  const seen = new Set(); roots.forEach((r) => place(r, 0, seen));
  const W = Math.max(1, slot) * (NW + GX) + GX, H = (maxDepth + 1) * (NH + GY) + GY;
  const px = (p) => GX + p.x * (NW + GX), py = (p) => GY / 2 + p.y * (NH + GY);
  const svg = sv('svg', {width: W, height: H, viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': 'Layer graph'});
  for (const l of layers) {
    const p = pos.get(l.id), pp = byId.has(l.parent) ? pos.get(l.parent) : null;
    if (!p || !pp) continue;
    const x1 = px(pp) + NW / 2, y1 = py(pp) + NH, x2 = px(p) + NW / 2, y2 = py(p);
    svg.appendChild(sv('path', {class: 'gedge', d: 'M' + x1 + ' ' + y1 + ' C' + x1 + ' ' + (y1 + GY / 2) + ' ' + x2 + ' ' + (y2 - GY / 2) + ' ' + x2 + ' ' + y2}));
  }
  const nodes = new Map();
  for (const l of layers) {
    const p = pos.get(l.id); if (!p) continue;
    const g = sv('g', {class: 'gnode st-' + (l.status || 'pending') + (l.id === selectedId ? ' sel' : ''), tabindex: '0', role: 'button', 'data-layer': String(l.id),
      transform: 'translate(' + px(p) + ',' + py(p) + ')', 'aria-label': 'Layer ' + l.id});
    g.append(sv('title', null, 'Layer ' + l.id + ' · ' + typeLabel(l.kind, l.lang) + (l.technique ? '\n' + l.technique : '') + (l.engine ? '\nengine: ' + l.engine : '') + '\nstatus: ' + (l.status || '') + (consistencyOf(l) ? '\nbehaviour: ' + consistencyOf(l) : '')),
      sv('rect', {width: NW, height: NH, rx: 9, ry: 9}),
      sv('text', {x: 10, y: 20}, trunc('L' + l.id + ' · ' + typeLabel(l.kind, l.lang), 24)),
      sv('text', {x: 10, y: 38, class: 'sub'}, trunc(l.id === 0 ? 'sample' : (l.technique || l.engine || l.status || ''), 26)));
    const pick = () => { nodes.forEach((n) => n.classList.remove('sel')); g.classList.add('sel'); onSelect(l); };
    g.addEventListener('click', pick);
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
    nodes.set(l.id, g);
    svg.appendChild(g);
  }
  return h('div', null, h('div', {class: 'graph-wrap'}, svg),
    h('div', {class: 'legend'}, h('span', null, h('i', {class: 'ok'}), 'decoded'), h('span', null, h('i', {class: 'bad'}), 'payload'),
      h('span', null, h('i', {class: 'warn'}), 'unknown obfuscation'), h('span', null, h('i'), 'container / other')));
}

// ---------- QR thumbnail with SVG bbox overlay ----------
function qrThumb(img, codes) {
  if (!img || !img.png_b64) return h('div', {class: 'noimg'}, 'No preview (image was not re-encoded)');
  const w = Number(img.width) || 256, hgt = Number(img.height) || 256;
  const ov = sv('svg', {viewBox: '0 0 ' + w + ' ' + hgt, preserveAspectRatio: 'none', 'aria-hidden': 'true'});
  const all = [];
  (codes || []).forEach((q) => { all.push(q); arr(q.nested).forEach((n) => all.push(n)); arr(q.parts).forEach((n) => all.push(n)); });
  all.forEach((q, i) => {
    const b = Array.isArray(q.bbox) ? q.bbox.map(Number) : null;
    if (!b || b.length !== 4 || b.some((x) => isNaN(x))) return;
    ov.append(sv('rect', {x: b[0], y: b[1], width: b[2], height: b[3]}), sv('text', {x: b[0] + 4, y: b[1] + Math.max(14, w / 18), 'font-size': Math.max(12, w / 16)}, String(i + 1)));
  });
  return h('div', {class: 'thumb'}, h('img', {src: 'data:image/png;base64,' + img.png_b64, alt: 'Image ' + (img.id || '') + ' (re-encoded PNG thumbnail)'}), ov);
}
""")

# --- JS 3: shell, router, Analyze page, live progress --------------------------------
_FE_JS.append(r"""
// ---------- app state ----------
const S = {state: null, rep: null, lastPage: ''};
async function loadState() { S.state = await api('GET', '/api/state'); return S.state; }
function connectedProviders() {
  const ai = (S.state && S.state.ai) || {};
  const provs = ai.providers || [];
  const conn = Array.isArray(ai.connected) ? ai.connected : provs.filter((p) => p.connected).map((p) => p.id);
  return conn.map((id) => provs.find((p) => p.id === id) || {id, name: id, connected: true});
}
function hasService(name) { return !!(S.state && (S.state.services || []).includes(name)); }
function applyTheme(t) { D.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark'); }

// ---------- shell ----------
const NAV = [['analyze', '#/', 'Analyze'], ['recipes', '#/recipes', 'Recipes'], ['yara', '#/yara', 'YARA Rules'], ['search', '#/search', 'Search'], ['settings', '#/settings', 'Settings']];
function shell() {
  const themeBtn = h('button', {class: 'btn-icon', id: 'theme-toggle', type: 'button', title: 'Toggle dark / light theme', 'aria-label': 'Toggle theme',
    onclick: () => {
      const t = D.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(t); LS.set('theme', t);
      themeBtn.replaceChildren(icon(t === 'light' ? 'moon' : 'sun'));
      api('POST', '/api/settings', {theme: t}).catch(() => {});
    }}, icon(D.documentElement.getAttribute('data-theme') === 'light' ? 'moon' : 'sun'));
  const header = h('header', {class: 'topbar'},
    h('a', {class: 'brand', href: '#/', 'aria-label': 'NonPE Analyser home'}, h('span', {class: 'logo', 'aria-hidden': 'true'}, 'NP'),
      h('span', {class: 'brand-text'}, h('span', {class: 'brand-name'}, 'NonPE Analyser'), h('span', {class: 'brand-sub'}, 'localhost only · samples never run on the host'))),
    h('nav', {class: 'nav', 'aria-label': 'Main'}, NAV.map(([k, href, label]) => h('a', {href, 'data-nav': k}, label))),
    themeBtn);
  D.getElementById('app').replaceChildren(header, h('main', {id: 'main', class: 'main'}));
}
function setActiveNav(key) { D.querySelectorAll('.nav a').forEach((a) => a.classList.toggle('active', a.getAttribute('data-nav') === key)); }

// ---------- router ----------
let routeSeq = 0; let cleanups = [];
function onCleanup(fn) { cleanups.push(fn); }
function parseHash() {
  const raw = (location.hash || '').replace(/^#/, '') || '/';
  const qi = raw.indexOf('?');
  const p = qi >= 0 ? raw.slice(0, qi) : raw;
  const parts = p.split('/').filter(Boolean).map((x) => { try { return decodeURIComponent(x); } catch (e) { return x; } });
  return {parts, params: new URLSearchParams(qi >= 0 ? raw.slice(qi + 1) : '')};
}
function go(hash) { if (location.hash === hash) router(); else location.hash = hash; }
async function router() {
  cleanups.forEach((f) => { try { f(); } catch (e) { /* ignore */ } }); cleanups = [];
  const seq = ++routeSeq;
  const {parts, params} = parseHash();
  const main = D.getElementById('main');
  const page = parts[0] || 'analyze';
  const pageKey = page + '/' + (parts[1] || '');
  setActiveNav({job: 'analyze', report: 'analyze', welcome: ''}[page] !== undefined ? {job: 'analyze', report: 'analyze', welcome: ''}[page] : page);
  if (pageKey !== S.lastPage) main.replaceChildren(h('div', {class: 'loading'}, spinner(), 'Loading…'));
  try {
    let view;
    switch (page) {
      case 'analyze': view = await pageAnalyze(); break;
      case 'job': view = await pageJob(parts[1]); break;
      case 'report': view = await pageReport(parts[1], parts[2] || 'summary', params); break;
      case 'recipes': view = parts[1] ? await pageRecipe(parts[1]) : await pageRecipes(params); break;
      case 'yara': view = parts[1] ? await pageYaraRule(parts[1]) : await pageYara(params); break;
      case 'search': view = await pageSearch(params); break;
      case 'settings': view = await pageSettings(); break;
      case 'welcome': view = await pageWelcome(); break;
      default: view = empty('Page not found.');
    }
    if (seq !== routeSeq) return;
    main.replaceChildren(view);
    if (pageKey !== S.lastPage) window.scrollTo(0, 0);
    S.lastPage = pageKey;
  } catch (e) {
    if (seq === routeSeq) { main.replaceChildren(errorBox(e)); S.lastPage = ''; }
  }
}

// ---------- Analyze (home) ----------
function sniffType(b, name) {
  const s = String.fromCharCode.apply(null, Array.from(b.slice(0, 16)));
  const ext = (String(name).split('.').pop() || '').toLowerCase();
  if (b[0] === 0x50 && b[1] === 0x4b) return ['docx', 'docm', 'xlsx', 'xlsm', 'xlsb', 'pptx', 'pptm', 'dotm', 'xlam', 'dotx'].includes(ext) ? ['OOXML document', 'DOC', 'doc'] : ['ZIP archive', 'ZIP', 'zip'];
  if (b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0) return ext === 'msg' ? ['Outlook MSG', 'MSG', 'doc'] : ['OLE2 document', 'OLE', 'doc'];
  if (s.startsWith('%PDF')) return ['PDF', 'PDF', 'pdf'];
  if (s.startsWith('{\\rt')) return ['RTF document', 'RTF', 'doc'];
  if (b[0] === 0x4c && b[1] === 0 && b[2] === 0 && b[3] === 0) return ['LNK shortcut', 'LNK', 'zip'];
  if (b[0] === 0xe4 && b[1] === 0x52 && b[2] === 0x5c && b[3] === 0x7b) return ['OneNote', 'ONE', 'doc'];
  if (s.startsWith('MZ')) return ['PE executable', 'PE', 'pe'];
  if (s.startsWith('7z')) return ['7z archive', '7Z', 'zip'];
  if (s.startsWith('Rar!')) return ['RAR archive', 'RAR', 'zip'];
  if (b[0] === 0x1f && b[1] === 0x8b) return ['GZip', 'GZ', 'zip'];
  if (s.startsWith('#@~^')) return ['VBE (encoded VBScript)', 'VBE', 'script'];
  if (b[0] === 0x89 && s.slice(1, 4) === 'PNG') return ['Image', 'IMG', ''];
  if (b[0] === 0xff && b[1] === 0xd8) return ['Image', 'IMG', ''];
  const byExt = {ps1: ['PowerShell', 'PS'], psm1: ['PowerShell', 'PS'], vbs: ['VBScript', 'VBS'], vbe: ['VBE', 'VBE'], js: ['JScript', 'JS'], jse: ['JSE', 'JSE'],
    wsf: ['WSF', 'WSF'], hta: ['HTA', 'HTA'], bat: ['Batch', 'BAT'], cmd: ['Batch', 'CMD'], eml: ['Email', 'EML'], iso: ['Disk image', 'ISO'], img: ['Disk image', 'IMG']};
  if (byExt[ext]) return [byExt[ext][0], byExt[ext][1], ['eml', 'iso', 'img'].includes(ext) ? 'zip' : 'script'];
  return ['Detected by magic bytes on the server', '?', ''];
}
async function sha256Hex(buf) {
  if (!(window.crypto && crypto.subtle)) return null;
  const d = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(d)).map((x) => x.toString(16).padStart(2, '0')).join('');
}
function recentTable(items) {
  if (!items.length) return empty('No analyses yet. Drop a sample above to start.');
  return tableEl([{label: 'Name', w: '26%'}, {label: 'Verdict', w: '11%'}, {label: 'Mode', w: '14%'}, {label: 'Family', w: '11%'}, {label: 'Type', w: '12%'}, {label: 'SHA256', w: '14%'}, {label: 'Date', w: '12%'}],
    items.map((r) => h('tr', {class: 'click', 'data-id': r.id, onclick: () => go('#/report/' + encodeURIComponent(r.id))},
      h('td', null, h('a', {href: '#/report/' + encodeURIComponent(r.id), title: r.filename}, r.filename || r.id)),
      h('td', null, verdictBadge(r.verdict)), h('td', null, modeBadge(r.mode)), h('td', null, r.family || h('span', {class: 'muted'}, '—')),
      h('td', null, typeLabel(r.kind, r.lang)), h('td', null, hashEl(r.sha256, 12)), h('td', {class: 'muted'}, fmtDate(r.created)))), {cls: 'recent'});
}
async function pageAnalyze() {
  const st = await loadState().catch(() => S.state || {});
  const prefs = LS.get('prefs', {}) || {};
  const conn = connectedProviders();
  const docker = !!st.docker;
  const limits = st.limits || {max_sample_bytes: 64 * 1024 * 1024, default_max_depth: 15, max_depth_cap: 40};
  let mode = prefs.tab === 'paste' ? 'paste' : 'upload';
  let file = null;

  // --- upload tab ---
  const fileInfo = h('div', {class: 'hidden', id: 'file-info'});
  const fileInput = h('input', {type: 'file', id: 'file-input', class: 'offscreen', 'aria-label': 'Choose a sample file', onchange: () => { if (fileInput.files[0]) pick(fileInput.files[0]); }});
  const dz = h('div', {class: 'dropzone', id: 'dropzone', tabindex: '0', role: 'button', 'aria-label': 'Choose a file or drop it here',
    onclick: () => fileInput.click(), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } }},
    icon('upload', 'big'), h('div', {class: 'dz-title'}, 'Drop a sample here or click to choose'),
    h('div', null, 'Scripts, Office / RTF / PDF / OneNote documents, LNK, e-mail, ISO and ZIP archives. Max ' + fmtBytes(limits.max_sample_bytes) + '.'),
    h('div', {class: 'faint'}, 'The file is uploaded to this local server only and is never executed.'));
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('over'));
  dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('over'); const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) pick(f); });
  async function pick(f) {
    if (f.size > limits.max_sample_bytes) { toast('File is larger than the ' + fmtBytes(limits.max_sample_bytes) + ' limit', 'bad'); return; }
    file = f;
    const head = new Uint8Array(await f.slice(0, 64).arrayBuffer());
    let t = sniffType(head, f.name);
    if (t[1] === '?' && f.size > 0x8006) {
      const iso = new Uint8Array(await f.slice(0x8001, 0x8006).arrayBuffer());
      if (String.fromCharCode.apply(null, Array.from(iso)) === 'CD001') t = ['Disk image', 'ISO', 'zip'];
    }
    const shaEl = h('span', {class: 'muted', id: 'file-sha'}, 'computing SHA256…');
    fileInfo.replaceChildren(h('div', {class: 'fileinfo'}, h('div', {class: 'typeicon t-' + t[2], title: t[0]}, t[1]),
      h('div', {class: 'meta'}, h('div', {class: 'fname', title: f.name, id: 'file-name'}, f.name),
        h('div', {class: 'muted'}, fmtBytes(f.size) + ' · ' + t[0]), h('div', {class: 'row'}, h('span', {class: 'faint'}, 'SHA256'), shaEl)),
      h('button', {class: 'btn btn-sm', type: 'button', onclick: () => { file = null; fileInput.value = ''; fileInfo.classList.add('hidden'); refresh(); }}, 'Clear')));
    fileInfo.classList.remove('hidden');
    refresh();
    try {
      const sha = await sha256Hex(await f.arrayBuffer());
      shaEl.replaceWith(sha ? h('span', {id: 'file-sha', class: 'hashwrap'}, h('span', {class: 'hash', title: sha}, sha), copyBtn(sha)) : h('span', {class: 'muted'}, 'unavailable'));
    } catch (e) { shaEl.textContent = 'unavailable'; }
  }
  const uploadPane = h('div', {id: 'pane-upload'}, dz, fileInput, fileInfo);

  // --- paste tab ---
  const pasteText = h('textarea', {id: 'paste-text', class: 'mono', rows: '12', spellcheck: 'false', placeholder: 'Paste a script here (PowerShell, VBScript, JScript, Batch, HTA, WSF, VBA…). It is analysed statically and never executed.', oninput: () => refresh()});
  const langSel = h('select', {id: 'paste-lang', 'aria-label': 'Script language'},
    [['txt', 'Auto-detect'], ['ps1', 'PowerShell'], ['vbs', 'VBScript'], ['js', 'JScript'], ['bat', 'Batch'], ['hta', 'HTA'], ['wsf', 'WSF'], ['bas', 'VBA']].map(([v, l]) => h('option', {value: v}, l)));
  const pasteName = h('input', {type: 'text', id: 'paste-name', value: 'pasted_script.txt', 'aria-label': 'File name'});
  langSel.addEventListener('change', () => { pasteName.value = pasteName.value.replace(/\.[A-Za-z0-9]{1,5}$/, '') + '.' + langSel.value; });
  const pasteInfo = h('span', {class: 'muted'}, '');
  const pastePane = h('div', {id: 'pane-paste'}, pasteText, h('div', {class: 'row', style: {'margin-top': '8px'}}, h('label', {class: 'field'}, 'Language', langSel), h('label', {class: 'field'}, 'File name', pasteName), h('span', {class: 'spacer'}), pasteInfo));

  // --- options ---
  const provSel = h('select', {id: 'opt-provider', 'aria-label': 'AI provider'}, conn.map((p) => h('option', {value: p.id}, p.name || p.id)));
  const wanted = conn.find((p) => p.id === prefs.provider) ? prefs.provider : (conn.find((p) => p.id === (st.ai || {}).default) ? st.ai.default : (conn[0] || {}).id);
  if (wanted) provSel.value = wanted;
  const aiChk = h('input', {type: 'checkbox', class: 'switch', id: 'opt-ai', disabled: !conn.length, 'aria-label': 'Use AI assistance'});
  aiChk.checked = !!(conn.length && prefs.ai && conn.find((p) => p.id === prefs.provider));
  const aiDesc = h('div', {class: 'opt-desc', id: 'ai-desc'});
  const aiExtra = h('div', {class: 'row', id: 'ai-extra'});
  const sbChk = h('input', {type: 'checkbox', class: 'switch', id: 'opt-sandbox', disabled: !docker, 'aria-label': 'Allow sandbox emulation'});
  sbChk.checked = docker && !!prefs.sandbox;
  const depth = h('input', {type: 'range', id: 'opt-depth', min: '1', max: String(limits.max_depth_cap || 40), value: String(prefs.depth || limits.default_max_depth || 15), 'aria-label': 'Max depth'});
  const depthOut = h('b', {id: 'opt-depth-val'}, depth.value);
  depth.addEventListener('input', () => { depthOut.textContent = depth.value; });
  const zipPw = h('input', {type: 'text', id: 'opt-zip-password', value: prefs.zipPassword || st.zip_password || 'infected', 'aria-label': 'Zip password', autocomplete: 'off'});
  const officePw = h('input', {type: 'password', id: 'opt-office-password', placeholder: 'optional (VelvetSweatshop is tried first)', 'aria-label': 'Office password', autocomplete: 'off'});
  function refreshAi() {
    aiExtra.replaceChildren();
    if (!conn.length) {
      aiDesc.replaceChildren('Off: local-only analysis. ', h('a', {href: '#/settings', id: 'connect-provider'}, 'Connect a provider'), ' to enable AI assistance.');
    } else if (aiChk.checked) {
      aiDesc.textContent = 'On: layers the local engines cannot decode are sent as a compact feature digest to the selected provider. New solutions are saved as local recipes.';
      aiExtra.append(h('label', {class: 'field'}, 'Provider', provSel));
    } else aiDesc.textContent = 'Off: local-only analysis.';
  }
  aiChk.addEventListener('change', refreshAi);
  const sbDesc = docker ? 'Runs undecodable PowerShell layers in a locked-down, network-less Docker container.' :
    'Docker not detected — static analysis and emulation only. Install Docker Desktop, then click Re-detect in Settings.';
  const options = h('div', {class: 'options'},
    h('div', {class: 'opt'}, aiChk, h('div', {class: 'opt-main'}, h('label', {class: 'opt-title', for: 'opt-ai'}, 'Use AI assistance'), aiDesc, aiExtra)),
    h('div', {class: 'opt'}, sbChk, h('div', {class: 'opt-main'}, h('label', {class: 'opt-title', for: 'opt-sandbox'}, 'Allow sandbox emulation'), h('div', {class: 'opt-desc', id: 'sandbox-desc'}, sbDesc))),
    h('div', {class: 'opt'}, h('div', {class: 'opt-main'}, h('div', {class: 'opt-title'}, 'Max depth: ', depthOut), h('div', {class: 'row'}, depth, h('span', {class: 'opt-desc'}, 'Maximum number of nested decoding layers (default 15).')))),
    h('div', {class: 'opt'}, h('div', {class: 'opt-main row'}, h('label', {class: 'field'}, 'Zip password', zipPw), h('label', {class: 'field'}, 'Office password', officePw))));
  refreshAi();

  const goBtn = h('button', {class: 'btn btn-primary btn-lg', id: 'analyze-btn', type: 'button', disabled: true}, icon('play'), 'Analyze');
  function refresh() {
    const t = pasteText.value;
    pasteInfo.textContent = t ? (t.length.toLocaleString() + ' characters') : '';
    goBtn.disabled = mode === 'upload' ? !file : !t.trim();
  }
  const tabUp = h('button', {type: 'button', id: 'tab-upload', role: 'tab'}, 'Upload file');
  const tabPaste = h('button', {type: 'button', id: 'tab-paste', role: 'tab'}, 'Paste script');
  function setMode(m) {
    mode = m;
    tabUp.classList.toggle('active', m === 'upload'); tabPaste.classList.toggle('active', m === 'paste');
    tabUp.setAttribute('aria-selected', String(m === 'upload')); tabPaste.setAttribute('aria-selected', String(m === 'paste'));
    uploadPane.classList.toggle('hidden', m !== 'upload'); pastePane.classList.toggle('hidden', m !== 'paste');
    refresh();
  }
  tabUp.addEventListener('click', () => setMode('upload')); tabPaste.addEventListener('click', () => setMode('paste'));
  setMode(mode);
  goBtn.addEventListener('click', () => act(goBtn, async () => {
    const opts = {ai: aiChk.checked && conn.length > 0, provider: aiChk.checked ? provSel.value : null, sandbox: sbChk.checked && docker,
      max_depth: Number(depth.value), zip_password: zipPw.value || 'infected', office_password: officePw.value || null};
    LS.set('prefs', {tab: mode, ai: opts.ai, provider: opts.ai ? opts.provider : (prefs.provider || null), sandbox: opts.sandbox, depth: opts.max_depth, zipPassword: zipPw.value || 'infected'});
    let res;
    if (mode === 'upload') res = await api('POST', '/api/analyze?filename=' + encodeURIComponent(file.name) + '&options=' + encodeURIComponent(JSON.stringify(opts)), file, true);
    else res = await api('POST', '/api/analyze/paste', {text: pasteText.value, filename: pasteName.value || 'pasted_script.txt', options: opts});
    go('#/job/' + encodeURIComponent(res.job_id));
  }));

  // --- recent analyses + stats ---
  const recentBox = h('div', {id: 'recent'}, h('div', {class: 'loading'}, spinner(), 'Loading analyses…'));
  let offset = 0; let allItems = [];
  const more = h('button', {class: 'btn btn-sm hidden', type: 'button'}, 'Load more');
  async function loadRecent() {
    try {
      const r = await api('GET', '/api/analyses?limit=20&offset=' + offset);
      allItems = allItems.concat(r.items || []); offset += (r.items || []).length;
      recentBox.replaceChildren(recentTable(allItems));
      more.classList.toggle('hidden', (r.items || []).length < 20);
    } catch (e) { recentBox.replaceChildren(errorBox(e)); }
  }
  more.addEventListener('click', () => act(more, loadRecent));
  loadRecent();
  const statsBox = h('div', {class: 'stats'});
  if (hasService('store_stats')) api('GET', '/api/stats').then((s) => {
    const t = (s && (s.totals || s)) || {};
    statsBox.replaceChildren(...[['analyses', 'Analyses'], ['tokens_used', 'AI tokens used'], ['tokens_saved', 'Tokens saved by local recipes']]
      .map(([k, l]) => h('div', {class: 'stat'}, h('div', {class: 'n'}, fmtNum(t[k] || 0)), h('div', {class: 'l'}, l))));
  }).catch(() => {});
  const running = (st.jobs || []).length ? card('Running analyses', tableEl([{label: 'File'}, {label: 'Status', w: '20%'}],
    st.jobs.map((j) => h('tr', {class: 'click', onclick: () => go('#/job/' + j.id)}, h('td', null, j.filename), h('td', null, statusBadge(j.status)))))) : null;
  const noPipeline = hasService('run_analysis') ? null : h('div', {class: 'alert alert-warn'}, 'The analysis pipeline is not built into this script, so analyses cannot run.');
  return h('div', {class: 'stack', id: 'page-analyze'},
    noPipeline,
    h('section', {class: 'card'}, h('div', {class: 'tabs-mini', role: 'tablist'}, tabUp, tabPaste), uploadPane, pastePane, options,
      h('div', {class: 'row end', style: {'margin-top': '16px'}}, goBtn)),
    running, statsBox,
    card(h('div', {class: 'row between', style: {width: '100%'}}, h('h2', null, 'Recent analyses'), more), recentBox));
}

// ---------- live progress (SSE stepper) ----------
async function pageJob(id) {
  const steps = h('ol', {class: 'stepper', id: 'stepper'});
  const map = new Map();
  const status = h('div', {class: 'row', id: 'job-status'}, spinner(), h('span', null, 'Queued…'));
  const findings = h('div', {id: 'live-findings'});
  const yaraHits = h('div', {id: 'live-yara'});
  const t0 = Date.now();
  const elapsed = h('span', {class: 'muted'}, '0.0 s');
  const tick = setInterval(() => { elapsed.textContent = ((Date.now() - t0) / 1000).toFixed(1) + ' s'; }, 200);
  onCleanup(() => clearInterval(tick));
  function step(key, title, before) {
    let s = map.get(key);
    if (!s) {
      const dot = h('span', {class: 'step-dot'});
      const t = h('span', null, title); const d = h('div', {class: 'step-detail'}); const ms = h('span', {class: 'step-ms'});
      const li = h('li', {class: 'step', 'data-step': key, 'data-state': 'pending'}, dot, h('div', {class: 'step-body'}, h('div', {class: 'step-title'}, t, ms), d));
      s = {li, dot, t, d, ms};
      map.set(key, s);
      const ref = before ? map.get(before) : null;
      if (ref) steps.insertBefore(li, ref.li); else steps.appendChild(li);
    }
    if (title) s.t.textContent = title;
    return s;
  }
  function setState(s, state, detail, ms) {
    s.li.setAttribute('data-state', state);
    s.dot.replaceChildren(state === 'running' ? spinner() : state === 'done' ? icon('check') : state === 'error' ? icon('x') : state === 'warn' ? icon('warn') : '');
    if (detail !== undefined && detail !== null) s.d.textContent = detail;
    if (ms !== undefined && ms !== null && ms !== '') s.ms.textContent = ms + ' ms';
  }
  setState(step('triage', 'Triage'), 'pending');
  setState(step('iocs', 'IOCs'), 'pending');
  setState(step('verdict', 'Verdict'), 'pending');
  const LST = {decoded: 'done', final: 'done', payload: 'done', container: 'done', unknown_obfuscation: 'warn', error: 'error', pending: 'running', skipped: 'done'};
  function handle(ev) {
    switch (ev.type) {
      case 'job':
        if (ev.status === 'running') { status.replaceChildren(spinner(), h('span', null, 'Analysing… '), elapsed); if (map.get('triage').li.getAttribute('data-state') === 'pending') setState(map.get('triage'), 'running'); }
        if (ev.status === 'done') {
          clearInterval(tick);
          ['triage', 'iocs', 'verdict'].forEach((k) => { const s = map.get(k); if (s.li.getAttribute('data-state') !== 'done') setState(s, 'done'); });
          map.forEach((s) => { if (s.li.getAttribute('data-state') === 'running') setState(s, 'done'); });
          S.rep = null;
          const href = '#/report/' + encodeURIComponent(ev.analysis_id);
          status.replaceChildren(icon('check'), h('span', null, 'Analysis complete '), verdictBadge(ev.verdict), h('a', {class: 'btn btn-primary', href, id: 'open-report'}, 'Open report'));
          const tm = setTimeout(() => { if (location.hash.startsWith('#/job/' + id)) go(href); }, 1200);
          onCleanup(() => clearTimeout(tm));
        }
        if (ev.status === 'error' || ev.status === 'cancelled') {
          clearInterval(tick);
          map.forEach((s) => { if (s.li.getAttribute('data-state') === 'running') setState(s, 'error'); });
          status.replaceChildren(h('div', {class: 'alert alert-bad'}, 'Analysis failed: ' + (ev.message || ev.status)));
        }
        break;
      case 'stage': {
        const n = String(ev.name || 'stage');
        let key = 'stage:' + n, title = pretty(n);
        const lm = /^layer\s+(\d+)$/i.exec(n);
        if (lm) { const ls = step('layer:' + lm[1], map.has('layer:' + lm[1]) ? null : 'Layer ' + lm[1], 'iocs'); const was = ls.li.getAttribute('data-state'); setState(ls, ev.status === 'error' ? 'error' : (was === 'warn' || was === 'error') ? was : ev.status === 'done' ? 'done' : 'running', ev.detail || undefined, ev.ms); break; }
        if (/triage/i.test(n)) { key = 'triage'; title = 'Triage'; } else if (/ioc/i.test(n)) { key = 'iocs'; title = 'IOCs'; } else if (/verdict/i.test(n)) { key = 'verdict'; title = 'Verdict'; }
        const s = step(key, title, key.startsWith('stage:') ? 'iocs' : null);
        setState(s, ev.status === 'done' ? 'done' : ev.status === 'error' ? 'error' : 'running', [ev.detail, ev.engine ? 'engine: ' + ev.engine : ''].filter(Boolean).join(' · '), ev.ms);
        break;
      }
      case 'layer': {
        const s = step('layer:' + ev.id, 'Layer ' + ev.id + ' · ' + typeLabel(ev.kind, ev.lang), 'iocs');
        setState(s, LST[ev.status] || 'running', [ev.technique, ev.engine ? 'engine: ' + ev.engine : '', ev.status === 'unknown_obfuscation' ? 'Unknown obfuscation' : ''].filter(Boolean).join(' · '));
        break;
      }
      case 'finding':
        findings.appendChild(h('div', {class: 'finding'}, sevBadge(ev.severity), h('div', {class: 'fb'}, ev.title || ev.key)));
        break;
      case 'yara_match':
        yaraHits.appendChild(h('div', {class: 'alert alert-info'}, 'Matched ' + (ev.family ? 'family ' : '') + 'rule ' + (ev.rule || '?') + (ev.version ? ' v' + ev.version : '') + (ev.tier ? ', tier ' + ev.tier : '')));
        break;
      case 'done': setState(map.get('verdict'), 'done', (ev.verdict || '') + (ev.score !== undefined ? ' · score ' + ev.score : '')); break;
      case 'error': status.appendChild(h('div', {class: 'alert alert-bad'}, ev.message || 'error')); break;
      default: break;
    }
  }
  const es = new EventSource('/api/jobs/' + encodeURIComponent(id) + '/events');
  onCleanup(() => es.close());
  es.onmessage = (m) => { let ev; try { ev = JSON.parse(m.data); } catch (e) { return; } handle(ev); };
  es.addEventListener('end', () => es.close());
  return h('div', {class: 'grid2', id: 'page-job'},
    card(h('div', {class: 'row between', style: {width: '100%'}}, h('h2', null, 'Live progress'), elapsed), status, h('div', {style: {'margin-top': '14px'}}, steps)),
    h('div', {class: 'stack'}, card('Findings so far', findings), card('YARA matches', yaraHits)));
}
""")

# --- JS 4: report page and its 13 tabs ----------------------------------------------
_FE_JS.append(r"""
// ---------- report ----------
async function getReport(id, force) {
  if (!force && S.rep && S.rep.id === id) return S.rep;
  S.rep = await api('GET', '/api/analyses/' + encodeURIComponent(id));
  return S.rep;
}
function docOf(rep) { return rep.document || {}; }
function arr(v) { return Array.isArray(v) ? v : []; }
function nonEmptyObj(o) { return o && typeof o === 'object' && Object.keys(o).length > 0; }
function rerun(rep, ai, provider, btn) {
  return act(btn, async () => {
    const r = await api('POST', '/api/analyses/' + encodeURIComponent(rep.id) + '/rerun', ai ? {ai: true, provider} : {ai: false});
    go('#/job/' + encodeURIComponent(r.job_id));
  });
}
async function chooseProvider() {
  const conn = connectedProviders();
  if (!conn.length) return null;
  if (conn.length === 1) return conn[0].id;
  return new Promise((res) => {
    let done = false;
    const m = modal('Re-run with AI', {onClose: () => { if (!done) res(null); }});
    const sel = h('select', {'aria-label': 'Provider'}, conn.map((p) => h('option', {value: p.id}, p.name || p.id)));
    const def = (S.state.ai || {}).default; if (conn.find((p) => p.id === def)) sel.value = def;
    m.body.append(h('label', {class: 'field'}, 'Provider (connected providers only)', sel), h('p', {class: 'muted'}, 'Only compact feature digests of undecodable layers are sent. The solution is saved as a candidate local recipe.'));
    m.foot.append(h('button', {class: 'btn', type: 'button', onclick: () => m.close()}, 'Cancel'), h('button', {class: 'btn btn-primary', type: 'button', onclick: () => { done = true; res(sel.value); m.close(); }}, 'Re-run with AI'));
  });
}
function aiRerunButton(rep, label, id) {
  const conn = connectedProviders();
  const btn = h('button', {class: 'btn btn-primary', type: 'button', id: id || null, disabled: !conn.length}, icon('refresh'), label || 'Re-run with AI');
  btn.addEventListener('click', async () => { const p = await chooseProvider(); if (p) rerun(rep, true, p, btn); });
  return conn.length ? btn : h('span', {class: 'row'}, btn, h('a', {href: '#/settings'}, 'Connect a provider'));
}
// ---------- provenance / consistency (research items 1, 2, 17, 21, 25) ----------
function consistencyOf(l) {
  const m = l.meta || {};
  let v = m.semantic_consistency || l.semantic_consistency || m.behaviour_consistency;
  if (!v && typeof m.behaviour_consistent === 'boolean') v = m.behaviour_consistent ? 'equal' : 'differs';
  if (!v && typeof l.behaviour_consistent === 'boolean') v = l.behaviour_consistent ? 'equal' : 'differs';
  return v ? String(v) : null;
}
function consistencyBadge(v) {
  if (!v) return null;
  const cls = {equal: 'st-ok', superset: 'st-info', differs: 'st-bad'}[v] || 'st-muted';
  const label = {equal: 'behaviour consistent', superset: 'behaviour superset', differs: 'behaviour differs'}[v] || ('behaviour: ' + v);
  return h('span', {class: 'badge ' + cls, 'data-consistency': v, title: 'Trace equivalence: the parent and this layer were emulated with identical mocks and their runs, URLs, files and objects compared.'}, label);
}
function scoreDelta(l) {
  const m = l.meta || {};
  const b = m.score_before !== undefined ? m.score_before : l.score_before;
  const a = m.score_after !== undefined ? m.score_after : l.score_after;
  if ((b === undefined || b === null) && (a === undefined || a === null)) return null;
  const f = (x) => (x === undefined || x === null) ? '?' : (typeof x === 'number' ? (Math.round(x * 100) / 100).toString() : String(x));
  const down = typeof a === 'number' && typeof b === 'number' && a < b;
  return h('span', {class: 'badge ' + (down ? 'st-ok' : 'st-warn'), 'data-score-delta': '1', title: 'Obfuscation score before → after this decoding step'}, 'obfuscation ' + f(b) + ' → ' + f(a));
}
function iocVerified(i) { return i.verified_local !== undefined ? i.verified_local : i.verified; }
function iocProv(i) {
  const v = iocVerified(i);
  if (v === true) return h('span', {class: 'badge st-ok', 'data-verified': 'true', title: 'Reproduced by the local engine'}, 'verified locally');
  if (v === false) return h('span', {class: 'badge st-warn', 'data-verified': 'false', title: 'Came from an AI-proposed layer and was not reproduced byte for byte by the local engine. Shown for context only; never used for YARA or the verdict.'}, 'AI-suggested (unverified)');
  return h('span', {class: 'muted'}, 'local');
}
function lnkInfo(d) { const l = d && d.lnk; return l && typeof l === 'object' && Object.keys(l).length ? l : null; }
function lnkView(lnk) {
  const t = lnk.targets || {};
  const pick = (...vals) => vals.find((v) => v !== undefined && v !== null && v !== '');
  const disp = pick(lnk.displayed, lnk.displayed_target, t.displayed);
  const exe = pick(lnk.executed, lnk.executed_target, t.executed);
  const differs = lnk.mismatch === true || lnk.spoofed === true || (disp !== undefined && exe !== undefined && String(disp) !== String(exe));
  const args = pick(lnk.executed_arguments, lnk.arguments, lnk.args, lnk.command_line);
  const used = new Set(['displayed', 'displayed_target', 'executed', 'executed_target', 'mismatch', 'spoofed', 'arguments', 'executed_arguments', 'args', 'command_line', 'flags', 'anomalies']);
  const rest = {};
  for (const k of Object.keys(lnk)) if (!used.has(k)) rest[k] = lnk[k];
  const col = (title, sub, v) => h('div', {class: 'card flat'}, h('div', {class: 'section-title'}, title), h('div', {class: 'faint', style: {'margin-bottom': '6px'}}, sub),
    v === undefined ? h('span', {class: 'muted'}, '—') : h('div', {class: 'mono', style: {'overflow-wrap': 'anywhere'}}, String(v)));
  const flags = arr(lnk.flags).concat(arr(lnk.anomalies));
  return h('div', {class: 'stack', id: 'lnk-view'},
    h('div', {class: 'row'}, differs ? h('span', {class: 'badge st-bad', 'data-lnk-mismatch': '1'}, 'displayed ≠ executed') : h('span', {class: 'badge st-ok'}, 'targets agree'),
      flags.map((f) => h('span', {class: 'chip delc'}, typeof f === 'object' ? (f.flag || f.type || f.name || JSON.stringify(f)) : String(f)))),
    h('div', {class: 'grid2'}, col('Displayed target', 'What Explorer shows (LinkInfo / IDList)', disp), col('Executed target', 'What actually runs', exe)),
    args !== undefined ? h('div', null, h('div', {class: 'section-title'}, 'Arguments (' + String(args).length + ' characters' + (/[\s]{50,}/.test(String(args)) ? ', whitespace-padded' : '') + ')'),
      codeView(String(args).replace(/^\s+/, (m) => '[' + m.length + ' padding characters] '), 'batch', {noCopy: false})) : null,
    Object.keys(rest).length ? genericView(rest) : null);
}
function pdfKeywordTable(pdf) {
  const kw = pdf.keywords || {}; const obf = pdf.obfuscated_keywords || {};
  const names = Array.from(new Set(Object.keys(kw).concat(Object.keys(obf))));
  if (!names.length) return null;
  const HOT = /^\/?(JS|JavaScript|OpenAction|AA|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm|URI|GoToR|AcroForm|ObjStm)$/;
  const tot = (v) => Array.isArray(v) ? v[0] : (v && typeof v === 'object') ? (v.total !== undefined ? v.total : v.count) : v;
  const ob = (n) => { const v = kw[n]; if (Array.isArray(v)) return v[1] || 0; if (v && typeof v === 'object' && v.obfuscated !== undefined) return v.obfuscated; return obf[n] || 0; };
  const rows = names.map((n) => ({n, t: Number(tot(kw[n]) || 0), o: Number(ob(n) || 0)})).sort((a, b) => (b.o - a.o) || (b.t - a.t));
  return tableEl([{label: 'Keyword', w: '40%'}, {label: 'Plain', w: '20%'}, {label: 'Obfuscated (#xx)', w: '40%'}],
    rows.map((r) => h('tr', {'data-keyword': r.n}, h('td', {class: 'mono' + (HOT.test(r.n) && r.t > 0 ? ' delc' : '')}, r.n), h('td', null, String(Math.max(0, r.t - (Array.isArray(kw[r.n]) ? r.o : 0)))),
      h('td', null, r.o > 0 ? h('span', {class: 'badge st-bad', title: 'Name written with #xx escapes to evade keyword scanners'}, String(r.o) + ' obfuscated') : h('span', {class: 'muted'}, '0')))), {cls: 'pdf-keywords'});
}
function regressionView(r) {
  if (!r || typeof r !== 'object') return genericView(r);
  const tiles = [['passed', 'Passed'], ['failed', 'Failed'], ['skipped', 'Skipped'], ['total', 'Cases'], ['recipes', 'Recipes'], ['ms', 'Time (ms)']].filter(([k]) => r[k] !== undefined);
  const res = arr(r.results);
  const by = new Map();
  for (const x of res) { const k = x.recipe || x.technique || '?'; const e = by.get(k) || {pass: 0, fail: 0, skip: 0}; e[x.status === 'pass' || x.status === 'ok' ? 'pass' : x.status === 'skip' ? 'skip' : 'fail']++; by.set(k, e); }
  const fails = res.filter((x) => !['pass', 'ok', 'skip'].includes(x.status));
  const extra = {}; for (const k of Object.keys(r)) if (!['ok', 'passed', 'failed', 'skipped', 'total', 'recipes', 'ms', 'date', 'results'].includes(k)) extra[k] = r[k];
  return h('div', {class: 'stack', id: 'regression-dashboard'},
    h('div', {class: 'row'}, r.ok === false ? h('span', {class: 'badge st-bad'}, 'regressions found') : h('span', {class: 'badge st-ok'}, 'no regressions'), r.date ? h('span', {class: 'muted'}, fmtDate(r.date)) : null),
    tiles.length ? h('div', {class: 'stats'}, tiles.map(([k, l]) => h('div', {class: 'stat'}, h('div', {class: 'n' + (k === 'failed' && r[k] > 0 ? ' delc' : '')}, fmtNum(r[k])), h('div', {class: 'l'}, l)))) : null,
    by.size ? tableEl([{label: 'Recipe / technique', w: '40%'}, {label: 'Passed', w: '13%'}, {label: 'Failed', w: '13%'}, {label: 'Skipped', w: '13%'}, {label: 'Decode rate', w: '21%'}],
      Array.from(by.entries()).sort((a, b) => b[1].fail - a[1].fail).map(([k, e]) => { const den = e.pass + e.fail; return h('tr', null, h('td', {class: 'mono'}, k), h('td', null, String(e.pass)),
        h('td', {class: e.fail ? 'delc' : ''}, String(e.fail)), h('td', null, String(e.skip)), h('td', null, den ? Math.round(100 * e.pass / den) + '%' : '—')); })) : null,
    fails.length ? h('div', null, h('div', {class: 'section-title'}, 'Failures'), genericView(fails.map((f) => ({case: f.key || f.case, detail: f.detail})))) : null,
    Object.keys(extra).length ? genericView(extra) : null);
}
function reportTabs(rep) {
  const d = docOf(rep); const y = rep.yara || {};
  const T = [];
  const add = (key, label, count, show, render) => { if (show) T.push({key, label, count, render}); };
  add('summary', 'Summary', null, true, tabSummary);
  add('iocs', 'IOCs', arr(rep.iocs).length, arr(rep.iocs).length > 0, tabIocs);
  add('layers', 'Layers', arr(rep.layers).length, arr(rep.layers).length > 0, tabLayers);
  add('final', 'Final Script', null, !!(rep.final_script && rep.final_script.text), tabFinal);
  add('payloads', 'Payloads', arr(rep.payloads).length, arr(rep.payloads).length > 0, tabPayloads);
  const docCount = arr(d.structure).length;
  add('document', 'Document', docCount || null, docCount > 0 || nonEmptyObj(d.metadata) || nonEmptyObj(d.encryption) || arr(d.lures).length > 0 || nonEmptyObj(d.pdf) || arr(d.dde).length > 0 || !!lnkInfo(d), tabDocument);
  add('macros', 'Macros', arr(d.macros).length + arr(d.xlm).length, arr(d.macros).length + arr(d.xlm).length > 0, tabMacros);
  add('links', 'Links', arr(d.links).length + (lnkInfo(d) ? 1 : 0), arr(d.links).length > 0 || !!lnkInfo(d), tabLinks);
  add('qr', 'QR / Images', arr(d.qr).length || arr(d.images).length, arr(d.qr).length + arr(d.images).length > 0, tabQr);
  add('embedded', 'Embedded Objects', arr(d.embedded).length + arr(rep.embedded_reports).length, arr(d.embedded).length + arr(rep.embedded_reports).length > 0, tabEmbedded);
  add('recipe', 'Recipe', arr(rep.recipes_used).length + (rep.recipe_created ? 1 : 0), arr(rep.recipes_used).length > 0 || !!rep.recipe_created, tabRecipe);
  const ycount = arr(y.rules).length + arr(y.matches).length;
  const vb = ((rep.verdict || {}).verdict || '');
  add('yara', 'YARA', ycount || null, ycount > 0 || ((vb === 'Malicious' || vb === 'Suspicious') && hasService('yara_build')), tabYara);
  add('audit', 'Audit', arr(rep.audit).length, arr(rep.audit).length > 0 || ((rep.ai_usage || {}).calls > 0), tabAudit);
  return T;
}
async function pageReport(id, tab, params) {
  if (!S.state) await loadState().catch(() => null);
  const rep = await getReport(id);
  const tabs = reportTabs(rep);
  const cur = tabs.find((t) => t.key === tab) || tabs[0];
  const v = rep.verdict || {}; const s = rep.sample || {};
  const conf = v.confidence === undefined || v.confidence === null ? null : Math.round(Number(v.confidence));
  const del = h('button', {class: 'btn btn-danger', type: 'button', id: 'delete-analysis'}, icon('trash'), 'Delete');
  del.addEventListener('click', async () => {
    if (!(await confirmDialog('Delete analysis', 'Delete this analysis, its stored sample, layers and payloads? This cannot be undone.', 'Delete', true))) return;
    act(del, async () => { await api('DELETE', '/api/analyses/' + encodeURIComponent(rep.id)); S.rep = null; go('#/'); }, 'Analysis deleted');
  });
  const exp = (fmt, label) => h('a', {class: 'btn', href: '/api/analyses/' + encodeURIComponent(rep.id) + '/export/' + fmt, download: '', 'data-export': fmt}, icon('download'), label);
  const head = h('div', {class: 'rep-head'},
    h('div', {class: 'rep-title'},
      h('div', {class: 'rep-line1'}, verdictBadge(v.verdict, true), h('h1', {title: s.filename}, s.filename || rep.id), modeBadge(rep.mode)),
      h('div', {class: 'rep-line2'},
        h('span', null, 'Family ', h('b', null, v.family || '—')), h('span', null, 'Confidence ', h('b', null, conf === null ? '—' : conf + '%')),
        h('span', null, 'Score ', h('b', null, (v.score === undefined ? '—' : v.score) + '/100')), h('span', null, 'Layers ', h('b', null, String(arr(rep.layers).length))),
        h('span', {class: 'row', style: {gap: '4px'}}, 'SHA256 ', hashEl(s.sha256, 16)))),
    h('div', {class: 'rep-actions'}, exp('html', 'Export HTML'), exp('md', 'MD'), exp('json', 'JSON'), h('span', {class: 'btn-sep'}), del));
  const bar = h('nav', {class: 'tabbar', role: 'tablist', 'aria-label': 'Report sections'}, tabs.map((t) =>
    h('a', {class: 'tab' + (t === cur ? ' active' : ''), role: 'tab', 'aria-selected': String(t === cur), 'data-tab': t.key, href: '#/report/' + encodeURIComponent(rep.id) + '/' + t.key},
      t.label, (t.count !== null && t.count !== undefined) ? h('span', {class: 'count'}, String(t.count)) : null)));
  let body;
  try { body = cur.render(rep, params); } catch (e) { body = errorBox(e); }
  return h('div', {id: 'page-report', 'data-report': rep.id}, head, bar, h('div', {id: 'tab-' + cur.key, class: 'tabpane'}, body));
}

function tabSummary(rep) {
  const v = rep.verdict || {}; const s = rep.sample || {}; const o = rep.options || {};
  const out = [];
  const unknown = arr(rep.layers).filter((l) => l.status === 'unknown_obfuscation');
  if (unknown.length && !o.ai) {
    out.push(h('div', {class: 'alert alert-warn unknown-banner', id: 'unknown-obfuscation'}, icon('warn'),
      h('div', {style: {flex: '1 1 300px'}}, h('b', null, 'Unknown obfuscation'), ' — ' + plural(unknown.length, 'layer') + ' could not be decoded by the local engines.'),
      aiRerunButton(rep, 'Unknown obfuscation — re-run with AI', 'rerun-unknown')));
  }
  if (rep.status === 'error' || rep.error) out.push(h('div', {class: 'alert alert-bad'}, 'The analysis ended with an error: ' + (rep.error || 'unknown')));
  const score = Number(v.score) || 0;
  const cls = VERDICT_CLS[v.verdict] ? VERDICT_CLS[v.verdict].replace('v-', '') : '';
  const bar = h('div', {class: 'scorebar ' + cls}, h('span', {style: {width: Math.max(0, Math.min(100, score)) + '%'}}));
  const matches = arr((rep.yara || {}).matches);
  const localBtn = h('button', {class: 'btn', type: 'button', id: 'rerun-local'}, icon('refresh'), 'Re-run locally');
  localBtn.addEventListener('click', () => rerun(rep, false, null, localBtn));
  out.push(h('div', {class: 'split'},
    h('div', {class: 'stack'},
      card(h('div', {class: 'row'}, h('h2', null, 'Verdict'), verdictBadge(v.verdict, true), v.family ? h('span', {class: 'badge st-info'}, v.family) : null),
        h('div', {class: 'row', style: {'margin-bottom': '10px'}}, h('span', {class: 'muted'}, 'Score ' + score + '/100'), bar),
        h('p', {class: 'justification', id: 'justification'}, rep.justification || 'No justification was generated.'),
        arr(v.attack).length ? h('div', {class: 'chips'}, arr(v.attack).map((a) => h('span', {class: 'chip mono', title: 'MITRE ATT&CK'}, String(a)))) : null),
      card('Findings', arr(rep.findings).length ? h('div', null, arr(rep.findings).map((f) => h('div', {class: 'finding'}, sevBadge(f.severity),
        h('div', {class: 'fb'}, h('div', null, h('b', null, f.title || f.key)), f.description ? h('div', {class: 'muted'}, f.description) : null,
          h('div', {class: 'chips'}, f.source ? h('span', {class: 'chip'}, f.source) : null, arr(f.attack).map((a) => h('span', {class: 'chip mono'}, a))))))) : empty('No findings.')),
      matches.length ? card('YARA matches', matches.map((m) => h('div', {class: 'alert alert-info', style: {'margin-bottom': '6px'}},
        'Matched ' + (m.family ? 'family ' : '') + 'rule ' + (m.rule || m.name || '?') + (m.version ? ' v' + m.version : '') + (m.tier ? ', tier ' + m.tier : '') + (m.layer !== undefined && m.layer !== null ? ' (layer ' + m.layer + ')' : '')))) : null),
    h('div', {class: 'stack'},
      card('Sample', kv([['File name', s.filename], ['Size', fmtBytes(s.size)], ['Type', typeLabel(s.kind, s.lang)], ['Entropy', s.entropy === undefined ? null : String(s.entropy)],
        ['MD5', hashEl(s.md5)], ['SHA1', hashEl(s.sha1)], ['SHA256', hashEl(s.sha256)], ['Analysed', fmtDate(rep.created)], ['Duration', s.duration_ms === undefined ? null : (s.duration_ms / 1000).toFixed(2) + ' s'],
        ['Options', 'AI ' + (o.ai ? 'on (' + (o.provider || '?') + ')' : 'off') + ' · sandbox ' + (o.sandbox ? 'on' : 'off') + ' · max depth ' + (o.max_depth || 15)]]),
        h('div', {class: 'row', style: {'margin-top': '12px'}},
          h('a', {class: 'btn btn-sm', href: '/api/analyses/' + encodeURIComponent(rep.id) + '/sample', download: ''}, icon('download'), 'Sample (zip, password: infected)'))),
      card('Re-run', h('div', {class: 'row'}, localBtn, aiRerunButton(rep, 'Re-run with AI', 'rerun-ai')),
        hasService('store_update_meta') ? h('div', {class: 'row', style: {'margin-top': '10px'}}, (() => {
          const b = h('button', {class: 'btn btn-sm', type: 'button'}, 'Set family label');
          b.addEventListener('click', async () => {
            const fam = await promptDialog('Family label', 'Analyst family label (clusters samples for family YARA rules)', (rep.verdict || {}).family || '');
            if (fam === null) return;
            act(b, async () => { await api('POST', '/api/analyses/' + encodeURIComponent(rep.id) + '/family', {family: fam}); S.rep = null; router(); }, 'Family label saved');
          });
          return b; })()) : null),
      card('AI usage', kv([['Mode', modeBadge(rep.mode)], ['AI calls', fmtNum((rep.ai_usage || {}).calls || 0)], ['Tokens in / out', fmtNum((rep.ai_usage || {}).tokens_in || 0) + ' / ' + fmtNum((rep.ai_usage || {}).tokens_out || 0)],
        ['Tokens saved', fmtNum((rep.ai_usage || {}).tokens_saved || 0)]])))));
  return h('div', {class: 'stack'}, out);
}

function tabIocs(rep) {
  const iocs = arr(rep.iocs);
  const types = Array.from(new Set(iocs.map((i) => i.type))).sort();
  const q = h('input', {type: 'search', placeholder: 'Filter IOCs…', 'aria-label': 'Filter IOCs', id: 'ioc-filter'});
  const tsel = h('select', {'aria-label': 'IOC type'}, h('option', {value: ''}, 'All types'), types.map((t) => h('option', {value: t}, t + ' (' + iocs.filter((i) => i.type === t).length + ')')));
  let sortKey = 'type', dir = 1;
  const box = h('div');
  const val = (i) => i.defanged || defang(i.value, i.type);
  const showProv = iocs.some((i) => iocVerified(i) !== undefined);
  const unverified = iocs.filter((i) => iocVerified(i) === false).length;
  function render() {
    const ql = q.value.toLowerCase();
    let rows = iocs.filter((i) => (!tsel.value || i.type === tsel.value) && (!ql || (val(i) + ' ' + arr(i.sources).join(' ') + ' ' + (i.context || '')).toLowerCase().includes(ql)));
    const keyf = {type: (i) => i.type + val(i), value: (i) => val(i), sources: (i) => arr(i.sources).join(', '), context: (i) => i.context || ''}[sortKey];
    rows = rows.slice().sort((a, b) => keyf(a).localeCompare(keyf(b)) * dir);
    const th = (k, label, w) => ({w, label: label + (sortKey === k ? (dir > 0 ? ' ▲' : ' ▼') : ''), th: {class: 'sortable', onclick: () => { if (sortKey === k) dir = -dir; else { sortKey = k; dir = 1; } render(); }}});
    const cols = showProv ? [th('type', 'Type', '10%'), th('value', 'Value (defanged)', '33%'), th('sources', 'Source', '20%'), th('context', 'Context', '16%'), {label: 'Provenance', w: '15%'}, {label: '', w: '6%'}]
      : [th('type', 'Type', '11%'), th('value', 'Value (defanged)', '38%'), th('sources', 'Source', '24%'), th('context', 'Context', '21%'), {label: '', w: '6%'}];
    box.replaceChildren(rows.length ? tableEl(cols, rows.map((i) => h('tr', {'data-verified': iocVerified(i) === undefined ? null : String(iocVerified(i))}, h('td', null, h('span', {class: 'badge'}, i.type)), h('td', {class: 'mono ioc-value'}, val(i)),
      h('td', null, arr(i.sources).map((s) => h('div', null, s))), h('td', {class: 'muted'}, i.context || ''), showProv ? h('td', null, iocProv(i)) : null, h('td', null, copyBtn(val(i), 'Copy defanged value')))), {cls: 'iocs'}) : empty('No IOCs match the filter.'));
  }
  q.addEventListener('input', render); tsel.addEventListener('change', render);
  render();
  const ex = (fmt, l) => h('a', {class: 'btn btn-sm', href: '/api/analyses/' + encodeURIComponent(rep.id) + '/iocs/' + fmt, download: ''}, icon('download'), l);
  return card(null, h('div', {class: 'toolbar'}, q, tsel, h('button', {class: 'btn btn-sm', type: 'button', onclick: () => copyText(iocs.map(val).join('\n'))}, icon('copy'), 'Copy all'),
    ex('csv', 'CSV'), ex('json', 'JSON'), ex('stix', 'STIX 2.1'), ex('misp', 'MISP')), h('p', {class: 'muted'}, 'IOCs are always displayed defanged. Extracted URLs are never fetched or resolved.'),
    unverified ? h('div', {class: 'alert alert-warn', style: {'margin-bottom': '10px'}}, plural(unverified, 'IOC') + ' came from AI-proposed layers and could not be reproduced locally. They are shown for context only and are never used for YARA rules or the verdict.') : null, box);
}

function layerDetail(rep, l) {
  const parent = arr(rep.layers).find((p) => p.id === l.parent);
  const outBox = h('div');
  const showOut = (txt, lang) => outBox.replaceChildren(codeView(txt, lang, {label: 'output'}));
  if (l.preview !== null && l.preview !== undefined) showOut(l.preview, l.lang);
  else outBox.replaceChildren(empty('Binary layer: use "Load full content" for a hex view.'));
  const load = h('button', {class: 'btn btn-sm', type: 'button'}, 'Load full content');
  load.addEventListener('click', () => act(load, async () => {
    const r = await api('GET', '/api/analyses/' + encodeURIComponent(rep.id) + '/layers/' + l.id);
    showOut(r.text, r.is_text ? l.lang : 'text');
  }));
  const tri = l.triage || {};
  return h('div', {class: 'stack', id: 'layer-detail', 'data-layer': String(l.id)},
    card(h('div', {class: 'row'}, h('h2', null, 'Layer ' + l.id), h('span', {class: 'badge'}, typeLabel(l.kind, l.lang)), statusBadge(l.status), consistencyBadge(consistencyOf(l)), scoreDelta(l), l.sandbox ? h('span', {class: 'badge st-warn'}, 'produced in sandbox') : null),
      kv([['Name', l.name], ['Technique', l.technique || (l.id === 0 ? 'original sample' : null)], ['Engine', l.engine], ['Recipe', l.recipe_id], ['Source', l.source], ['Size', fmtBytes(l.size)],
        ['Entropy', l.entropy === undefined ? null : String(l.entropy)], ['Duration', l.duration_ms ? l.duration_ms + ' ms' : null], ['SHA256', hashEl(l.sha256)],
        ['Obfuscation', tri.obfuscated === undefined ? null : (tri.obfuscated ? 'yes' : 'no') + (tri.obfuscation_score !== undefined ? ' (score ' + tri.obfuscation_score + ')' : '')],
        ['Encodings', arr(tri.encodings).length ? h('div', {class: 'chips'}, arr(tri.encodings).map((e) => h('span', {class: 'chip'}, e))) : null],
        ['Fingerprints', arr(tri.fingerprints).length ? h('div', {class: 'chips'}, arr(tri.fingerprints).map((f) => h('span', {class: 'chip'}, (f.name || f.id) + (f.count ? ' ×' + f.count : '')))) : null],
        ['Notes', arr(l.notes).length ? arr(l.notes).join('; ') : null]]),
      h('div', {class: 'row', style: {'margin-top': '10px'}}, load, h('a', {class: 'btn btn-sm', href: '/api/analyses/' + encodeURIComponent(rep.id) + '/layers/' + l.id + '/download', download: ''}, icon('download'), 'Download (zip, password: infected)'))),
    parent ? card('Input (layer ' + parent.id + ')', parent.preview !== null && parent.preview !== undefined ? codeView(parent.preview, parent.lang, {label: 'input'}) : empty('Binary input.')) : null,
    card('Output', outBox));
}
function tabLayers(rep, params) {
  const layers = arr(rep.layers);
  const want = Number((params && params.get('layer')) || (S.selLayer && S.selLayer.rep === rep.id ? S.selLayer.id : 0));
  const sel = layers.find((l) => l.id === want) || layers[0];
  const detail = h('div', null, layerDetail(rep, sel));
  const graph = layerGraph(layers, sel.id, (l) => { S.selLayer = {rep: rep.id, id: l.id}; detail.replaceChildren(layerDetail(rep, l)); });
  return h('div', {class: 'stack'}, card('Layer graph', h('p', {class: 'muted'}, 'Click a node to see its input/output, technique and engine or recipe.'), graph), detail);
}
function tabFinal(rep) {
  const fs = rep.final_script || {};
  const orig = fs.original !== undefined && fs.original !== null ? fs.original : ((arr(rep.layers)[0] || {}).preview || '');
  const box = h('div');
  const seg = h('div', {class: 'seg', role: 'tablist'});
  const views = [['beautified', 'Beautified'], ['diff', 'Diff vs original'], ['original', 'Original']];
  function show(k) {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.getAttribute('data-view') === k));
    box.replaceChildren(k === 'diff' ? diffView(orig, fs.text) : k === 'original' ? codeView(orig, (arr(rep.layers)[0] || {}).lang || fs.lang, {tall: true}) : codeView(fs.text, fs.lang, {tall: true}));
  }
  views.forEach(([k, l]) => seg.appendChild(h('button', {type: 'button', 'data-view': k, onclick: () => show(k)}, l)));
  show('beautified');
  return card(null, h('div', {class: 'toolbar'}, seg, h('span', {class: 'spacer'}), h('span', {class: 'muted'}, typeLabel('script', fs.lang) + (fs.layer_id !== undefined && fs.layer_id !== null ? ' · from layer ' + fs.layer_id : '')),
    h('a', {class: 'btn btn-sm', href: '/api/analyses/' + encodeURIComponent(rep.id) + '/final-script', download: ''}, icon('download'), 'Download (zip)')),
  h('p', {class: 'muted'}, 'Read-only view. The script is displayed as text and is never executed.'), box);
}
function tabPayloads(rep) {
  return h('div', {class: 'stack'}, h('div', {class: 'alert alert-info'}, 'Payloads are only downloadable as AES-encrypted zip files with the password "infected".'),
    arr(rep.payloads).map((p) => card(h('div', {class: 'row', style: {width: '100%'}}, h('h2', {title: p.name, class: 'hash'}, p.name || short(p.sha256, 16)), h('span', {class: 'badge st-bad'}, p.filetype || 'binary'),
      h('span', {class: 'muted'}, fmtBytes(p.size)), h('span', {class: 'spacer'}),
      h('a', {class: 'btn btn-primary btn-sm', href: '/api/analyses/' + encodeURIComponent(rep.id) + '/payloads/' + encodeURIComponent(p.sha256), download: '', 'data-payload': p.sha256}, icon('download'), 'Download zip (infected)')),
    kv([['MD5', hashEl(p.md5)], ['SHA1', hashEl(p.sha1)], ['SHA256', hashEl(p.sha256)], ['Imphash', p.imphash ? hashEl(p.imphash) : null], ['ssdeep', p.ssdeep ? hashEl(p.ssdeep) : null],
      ['TLSH', p.tlsh ? hashEl(p.tlsh) : null], ['Layer', p.layer_id === null || p.layer_id === undefined ? null : h('a', {href: '#/report/' + encodeURIComponent(rep.id) + '/layers?layer=' + p.layer_id}, 'Layer ' + p.layer_id)], ['Note', p.note]]))));
}
function structTree(items) {
  const root = {children: new Map()};
  for (const it of items.slice(0, 3000)) {
    const parts = String(it.path || '').split('/').filter(Boolean); let n = root;
    parts.forEach((p, i) => { if (!n.children.has(p)) n.children.set(p, {children: new Map(), item: null}); n = n.children.get(p); if (i === parts.length - 1) n.item = it; });
    if (!parts.length) root.children.set(String(it.path), {children: new Map(), item: it});
  }
  const render = (node) => h('ul', null, Array.from(node.children.entries()).map(([name, c]) => {
    const info = c.item ? [c.item.type ? h('span', {class: 'chip'}, c.item.type) : null, c.item.size !== undefined ? h('span', {class: 'faint'}, ' ' + fmtBytes(c.item.size)) : null, c.item.note ? h('span', {class: 'muted'}, ' — ' + c.item.note) : null] : null;
    return c.children.size ? h('li', null, h('details', {open: c.children.size < 30}, h('summary', null, name + '/ ', info), render(c))) : h('li', null, h('span', {class: 'mono'}, name), ' ', info);
  }));
  const t = render(root); t.className = 'tree'; return t;
}
function tabDocument(rep) {
  const d = docOf(rep); const enc = d.encryption || {}; const pdf = d.pdf || {};
  const parts = [];
  if (nonEmptyObj(enc)) parts.push(card('Encryption', kv([['Encrypted', enc.encrypted === undefined ? null : (enc.encrypted ? 'yes' : 'no')], ['Method', enc.method], ['Password used', enc.password_used]])));
  if (nonEmptyObj(d.metadata)) parts.push(card('Metadata', kv(Object.keys(d.metadata).map((k) => [pretty(k), genericView(d.metadata[k])]))));
  if (arr(d.lures).length) parts.push(card('Lure indicators', tableEl([{label: 'Type', w: '20%'}, {label: 'Detail'}, {label: 'Source', w: '25%'}], arr(d.lures).map((l) => h('tr', null, h('td', null, h('span', {class: 'badge st-warn'}, l.type)), h('td', null, l.detail), h('td', {class: 'muted'}, l.source))))));
  if (arr(d.dde).length) parts.push(card('DDE fields', tableEl([{label: 'Field'}, {label: 'Location', w: '30%'}], arr(d.dde).map((x) => h('tr', null, h('td', {class: 'mono'}, x.field), h('td', null, x.location))))));
  if (nonEmptyObj(pdf)) {
    const kw = pdf.keywords || {};
    parts.push(card('PDF', h('div', {class: 'stack'},
      (Object.keys(kw).length || nonEmptyObj(pdf.obfuscated_keywords)) ? pdfKeywordTable(pdf) : null,
      arr(pdf.anomalies).length ? h('div', null, h('h4', null, 'Anomalies'), genericView(pdf.anomalies)) : null,
      arr(pdf.actions).length ? h('div', null, h('h4', null, 'Actions'), genericView(pdf.actions)) : null,
      arr(pdf.js).length ? h('div', null, h('h4', null, 'JavaScript'), genericView(pdf.js)) : null,
      arr(pdf.attachments).length ? h('div', null, h('h4', null, 'Attachments'), genericView(pdf.attachments)) : null)));
  }
  if (lnkInfo(d)) parts.unshift(card('LNK shortcut: displayed vs executed', lnkView(lnkInfo(d))));
  if (arr(d.structure).length) parts.push(card('Structure', structTree(arr(d.structure))));
  return h('div', {class: 'grid2'}, parts.length ? parts : empty('No document information.'));
}
function tabMacros(rep) {
  const d = docOf(rep);
  const cards = arr(d.macros).map((m) => {
    const box = h('div'); const seg = h('div', {class: 'seg'});
    const views = [['source_code', 'Original'], ['deobfuscated', 'Deobfuscated'], ['pcode', 'P-code']].filter(([k]) => m[k]);
    const show = (k) => { seg.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.getAttribute('data-view') === k)); box.replaceChildren(codeView(m[k], k === 'pcode' ? 'text' : (m.type === 'xlm' ? 'xlm' : 'vba'))); };
    views.forEach(([k, l]) => seg.appendChild(h('button', {type: 'button', 'data-view': k, onclick: () => show(k)}, l)));
    if (views.length) show(views[0][0]); else box.appendChild(empty('No source available.'));
    return card(h('div', {class: 'row'}, h('h2', null, m.name || 'macro'), h('span', {class: 'badge'}, String(m.type || 'vba').toUpperCase()), m.stomped ? h('span', {class: 'badge st-bad'}, 'VBA stomping') : null,
      m.layer_id !== null && m.layer_id !== undefined ? h('a', {href: '#/report/' + encodeURIComponent(rep.id) + '/layers?layer=' + m.layer_id}, 'Layer ' + m.layer_id) : null),
    h('div', {class: 'chips', style: {'margin-bottom': '8px'}}, arr(m.triggers).map((t) => h('span', {class: 'chip delc'}, t)), arr(m.suspicious).map((t) => h('span', {class: 'chip'}, t))),
    seg, h('div', {style: {'margin-top': '8px'}}, box));
  });
  if (arr(d.xlm).length) cards.push(card('Excel 4.0 (XLM) macros', genericView(d.xlm)));
  return h('div', {class: 'stack'}, cards);
}
function tabLinks(rep) {
  const links = arr(docOf(rep).links);
  const lnk = lnkInfo(docOf(rep));
  const lnkCard = lnk ? card('LNK shortcut: displayed vs executed', lnkView(lnk)) : null;
  if (!links.length) return lnkCard;
  return h('div', {class: 'stack'}, lnkCard, card(null, h('p', {class: 'muted'}, 'Link targets are shown defanged and are never opened.'),
    tableEl([{label: 'Display text', w: '24%'}, {label: 'Target (defanged)', w: '36%'}, {label: 'Type', w: '12%'}, {label: 'Location', w: '18%'}, {label: 'Mismatch', w: '10%'}],
      links.map((l) => h('tr', null, h('td', null, l.display || h('span', {class: 'muted'}, '—')), h('td', {class: 'mono'}, defang(l.target, 'url')), h('td', null, l.type), h('td', {class: 'muted'}, l.location),
        h('td', null, l.mismatch ? h('span', {class: 'badge st-bad'}, 'mismatch') : h('span', {class: 'muted'}, '—')))))));
}
function qrRow(q) {
  return h('div', {class: 'finding'}, h('span', {class: 'badge ' + (arr(q.traits).length ? 'st-bad' : 'st-info')}, q.class || 'text'),
    h('div', {class: 'fb'}, h('div', {class: 'mono'}, q.value_defanged || defang(q.value, 'url')), h('div', {class: 'muted'}, [q.format, q.source].filter(Boolean).join(' · ')),
      h('div', {class: 'chips'}, arr(q.traits).map((t) => h('span', {class: 'chip delc'}, t)))));
}
function tabQr(rep) {
  const d = docOf(rep); const imgs = arr(d.images); const qrs = arr(d.qr);
  const ids = new Set(imgs.map((i) => i.id));
  const cards = imgs.map((img) => {
    const codes = qrs.filter((q) => q.image_id === img.id);
    return card(h('div', {class: 'row'}, h('h3', null, 'Image ' + (img.id || '')), h('span', {class: 'muted'}, (img.source || '') + (img.width ? ' · ' + img.width + '×' + img.height : ''))),
      qrThumb(img, codes), codes.length ? h('div', {style: {'margin-top': '8px'}}, codes.map(qrRow)) : h('p', {class: 'muted'}, 'No QR / barcode decoded.'));
  });
  const orphan = qrs.filter((q) => !ids.has(q.image_id));
  if (orphan.length) cards.push(card('Decoded codes', orphan.map(qrRow)));
  const ocr = arr(d.lures).filter((l) => /ocr/i.test(String(l.type || '') + String(l.source || '')));
  if (ocr.length) cards.push(card('OCR lure text', ocr.map((l) => h('div', {class: 'finding'}, h('span', {class: 'badge st-warn'}, l.type), h('div', {class: 'fb'}, l.detail, h('div', {class: 'muted'}, l.source))))));
  return h('div', {class: 'grid-auto'}, cards);
}
function childReport(r, depth) {
  const v = r.verdict || {}; const s = r.sample || {};
  return h('div', {class: 'card flat', style: {'margin-top': '8px'}}, h('div', {class: 'row'}, verdictBadge(v.verdict), h('b', null, s.filename || r.id || 'embedded object'), h('span', {class: 'muted'}, typeLabel(s.kind, s.lang)),
    h('span', {class: 'muted'}, plural(arr(r.iocs).length, 'IOC')), s.sha256 ? hashEl(s.sha256, 12) : null),
  arr(r.findings).length ? h('div', {class: 'chips', style: {'margin-top': '6px'}}, arr(r.findings).slice(0, 8).map((f) => h('span', {class: 'chip'}, f.title || f.key))) : null,
  r.justification ? h('p', {class: 'muted', style: {'margin-top': '6px'}}, r.justification) : null,
  depth < 8 ? arr(r.embedded_reports).map((c) => childReport(c, depth + 1)) : null);
}
function tabEmbedded(rep) {
  const d = docOf(rep);
  return h('div', {class: 'stack'},
    arr(d.embedded).length ? card('Embedded objects', tableEl([{label: 'Name', w: '22%'}, {label: 'Type', w: '12%'}, {label: 'Size', w: '9%'}, {label: 'SHA256', w: '22%'}, {label: 'Source', w: '25%'}, {label: 'Layer', w: '10%'}],
      arr(d.embedded).map((e) => h('tr', null, h('td', null, e.name), h('td', null, e.type), h('td', null, fmtBytes(e.size)), h('td', null, hashEl(e.sha256)), h('td', {class: 'muted'}, e.source),
        h('td', null, e.layer_id === null || e.layer_id === undefined ? '—' : h('a', {href: '#/report/' + encodeURIComponent(rep.id) + '/layers?layer=' + e.layer_id}, 'Layer ' + e.layer_id)))))) : null,
    arr(rep.embedded_reports).length ? card('Recursive reports', arr(rep.embedded_reports).map((r) => childReport(r, 0))) : null);
}
function recipeCard(rep, r, created) {
  const o = typeof r === 'string' ? {id: r} : (r || {});
  const id = o.id || o.recipe_id;
  const approve = h('button', {class: 'btn btn-primary btn-sm', type: 'button'}, icon('check'), 'Approve');
  approve.addEventListener('click', () => act(approve, async () => { await api('POST', '/api/recipes/' + encodeURIComponent(id) + '/approve'); }, 'Recipe approved'));
  const reg = h('button', {class: 'btn btn-sm', type: 'button'}, 'Run regression');
  const regOut = h('div');
  reg.addEventListener('click', () => act(reg, async () => { regOut.replaceChildren(regressionView(await api('POST', '/api/recipes/regression'))); }));
  const re = h('button', {class: 'btn btn-sm', type: 'button'}, icon('refresh'), 'Re-run');
  re.addEventListener('click', () => rerun(rep, false, null, re));
  return card(h('div', {class: 'row'}, h('h2', null, o.name || id || 'recipe'), created ? h('span', {class: 'badge st-warn'}, 'created by AI') : h('span', {class: 'badge'}, 'used'), o.status ? statusBadge(o.status) : null, o.version ? h('span', {class: 'muted'}, 'v' + o.version) : null),
    kv([['ID', id ? h('span', {class: 'mono'}, id) : null], ['Technique', o.technique], ['Confidence', o.confidence === undefined ? undefined : String(o.confidence)], ['Provider', (o.provenance || {}).provider]]),
    h('div', {class: 'row', style: {'margin-top': '10px'}}, id && (created || o.status === 'candidate') ? approve : null, id ? h('a', {class: 'btn btn-sm', href: '#/recipes/' + encodeURIComponent(id)}, 'Edit') : null, re, reg), regOut);
}
function tabRecipe(rep) {
  return h('div', {class: 'stack'}, rep.recipe_created ? recipeCard(rep, rep.recipe_created, true) : null, arr(rep.recipes_used).map((r) => recipeCard(rep, r, false)));
}
function tabAudit(rep) {
  const u = rep.ai_usage || {};
  return h('div', {class: 'stack'},
    card('AI usage', kv([['Mode', modeBadge(rep.mode)], ['Calls', fmtNum(u.calls || 0)], ['Tokens in', fmtNum(u.tokens_in || 0)], ['Tokens out', fmtNum(u.tokens_out || 0)], ['Tokens saved by recipes', fmtNum(u.tokens_saved || 0)]])),
    card('Engine calls', arr(rep.audit).length ? tableEl([{label: 't (s)', w: '8%'}, {label: 'Engine', w: '18%'}, {label: 'Action', w: '14%'}, {label: 'Detail'}, {label: 'ms', w: '8%'}],
      arr(rep.audit).map((a) => h('tr', null, h('td', {class: 'muted'}, String(a.t === undefined ? '' : a.t)), h('td', {class: 'mono'}, a.engine), h('td', null, a.action), h('td', null, a.detail), h('td', null, String(a.duration_ms || 0))))) : empty('No engine calls recorded.')));
}
""")

# --- JS 5: YARA tab/pages, Recipes, Search -------------------------------------------
_FE_JS.append(r"""
// ---------- YARA ----------
const TIER_NAMES = {1: 'Tier 1 — Obfuscation skeleton', 2: 'Tier 2 — Behaviour (decoded layers)', 3: 'Tier 3 — Payload', 4: 'Tier 4 — Document container'};
function qualityPanel(q) {
  q = q || {};
  const items = [];
  const push = (label, v, good) => items.push(h('div', {class: 'qitem' + (good === true ? ' good' : good === false ? ' badq' : '')}, h('div', {class: 'ql'}, label), h('div', {class: 'qv'}, v)));
  const used = new Set();
  const pick = (...ks) => { for (const k of ks) if (q[k] !== undefined) { used.add(k); return q[k]; } return undefined; };
  const sample = pick('sample', 'matches_sample', 'sample_match');
  if (sample !== undefined) push('Sample', sample ? '✓' : '✗', !!sample);
  const layers = pick('layers', 'matches_layers', 'layers_match');
  if (layers !== undefined) push('Layers', typeof layers === 'boolean' ? (layers ? '✓' : '✗') : String(layers), typeof layers === 'boolean' ? layers : undefined);
  let sib = pick('siblings', 'sibling_coverage');
  if (sib !== undefined) {
    if (sib && typeof sib === 'object') sib = (sib.matched !== undefined ? sib.matched : sib.n) + '/' + (sib.total !== undefined ? sib.total : sib.m);
    push('Siblings', String(sib));
  } else {
    const sh = pick('sibling_hits'), stot = pick('sibling_total');
    if (sh !== undefined) push('Siblings', sh + '/' + (stot === undefined ? '?' : stot));
  }
  const clean = pick('clean_hits');
  if (clean !== undefined) push('Clean hits', String(Array.isArray(clean) ? clean.length : clean), (Array.isArray(clean) ? clean.length : Number(clean)) === 0);
  const ms = pick('scan_ms', 'scan_time_ms', 'scan_time');
  if (ms !== undefined) push('Scan time', String(ms) + (typeof ms === 'number' ? ' ms' : ''));
  for (const k of Object.keys(q)) {
    if (used.has(k)) continue;
    const v = q[k];
    if (v === null || typeof v !== 'object') push(pretty(k), typeof v === 'boolean' ? (v ? '✓' : '✗') : String(v), typeof v === 'boolean' ? v : undefined);
  }
  return items.length ? h('div', {class: 'quality'}, items) : h('p', {class: 'muted'}, 'No quality data.');
}
function yaraRuleCard(rule, opts) {
  opts = opts || {};
  const id = rule.id;
  const conn = connectedProviders();
  const res = h('div');
  const btn = (label, fn, cls) => { const b = h('button', {class: 'btn btn-sm ' + (cls || ''), type: 'button', disabled: !id && !opts.local}, label); b.addEventListener('click', () => fn(b)); return b; };
  const fname = (rule.name || 'rule') + '.yar';
  const buttons = [
    h('button', {class: 'btn btn-sm', type: 'button', onclick: () => copyText(rule.text || '')}, icon('copy'), 'Copy'),
    h('button', {class: 'btn btn-sm', type: 'button', onclick: () => downloadText(fname, rule.text || '')}, icon('download'), 'Download .yar'),
    btn('Test against folder', async (b) => {
      const folder = await promptDialog('Test against folder', 'Folder on this computer', '', 'C:\\samples\\variants', 'Every file is scanned read-only; nothing is executed.');
      if (!folder) return;
      act(b, async () => { res.replaceChildren(card('Folder test', genericView(await api('POST', '/api/yara/' + encodeURIComponent(id) + '/test-folder', {folder})))); });
    }),
  ];
  if (conn.length) buttons.push(btn('Refine with AI', (b) => act(b, async () => { const r = await api('POST', '/api/yara/' + encodeURIComponent(id) + '/refine', {provider: (S.state.ai || {}).default || conn[0].id}); res.replaceChildren(card('Refinement result', genericView(r))); }, 'Refinement finished')));
  if (rule.status !== 'active') buttons.push(btn('Approve', (b) => act(b, async () => { const r = await api('POST', '/api/yara/' + encodeURIComponent(id) + '/approve'); if (r && r.status) rule.status = r.status; }, 'Rule approved'), 'btn-primary'));
  else buttons.push(btn('Disable', (b) => act(b, async () => { await api('POST', '/api/yara/' + encodeURIComponent(id) + '/disable'); }, 'Rule disabled')));
  buttons.push(btn('Add to family', async (b) => {
    const fam = await promptDialog('Add to family', 'Family name', rule.family || '', 'e.g. EncodedCommandDropper');
    if (!fam) return;
    act(b, async () => { res.replaceChildren(card('Family rule', genericView(await api('POST', '/api/yara/' + encodeURIComponent(id) + '/family', {family: fam})))); }, 'Added to family');
  }));
  return card(h('div', {class: 'row', style: {width: '100%'}}, h('h3', {class: 'hash', title: rule.name}, rule.name || id || 'rule'), rule.tier ? h('span', {class: 'badge st-info'}, 'tier ' + rule.tier) : null,
    rule.scope ? h('span', {class: 'badge'}, rule.scope) : null, statusBadge(rule.status), rule.version ? h('span', {class: 'muted'}, 'v' + rule.version) : null, rule.family ? h('span', {class: 'badge st-warn'}, 'family: ' + rule.family) : null),
  h('div', {class: 'toolbar'}, buttons),
  h('div', {class: 'split'}, codeView(rule.text || '', 'yara'),
    h('div', {class: 'stack'}, h('div', null, h('div', {class: 'section-title'}, 'Quality gate'), qualityPanel(rule.quality)),
      arr(rule.removed).length ? h('div', null, h('div', {class: 'section-title'}, 'Removed items'), tableEl([{label: 'Item', w: '50%'}, {label: 'Reason'}], arr(rule.removed).map((r) => h('tr', null, h('td', {class: 'mono'}, typeof r === 'object' ? r.item : String(r)), h('td', {class: 'muted'}, typeof r === 'object' ? r.reason : ''))))) : null,
      arr(rule.weaknesses).length ? h('div', null, h('div', {class: 'section-title'}, 'Weaknesses'), h('ul', null, arr(rule.weaknesses).map((w) => h('li', null, typeof w === 'object' ? JSON.stringify(w) : String(w))))) : null)),
  res);
}
function tabYara(rep) {
  const y = rep.yara || {};
  const rules = arr(y.rules);
  const parts = [];
  if (arr(y.matches).length) parts.push(card('Matches at ingest', tableEl([{label: 'Rule'}, {label: 'Tier', w: '10%'}, {label: 'Family', w: '20%'}, {label: 'Version', w: '10%'}, {label: 'Layer', w: '10%'}],
    arr(y.matches).map((m) => h('tr', null, h('td', {class: 'mono'}, m.rule || m.name), h('td', null, String(m.tier || '—')), h('td', null, m.family || '—'), h('td', null, String(m.version || '—')), h('td', null, String(m.layer === undefined || m.layer === null ? '—' : m.layer)))))));
  if (!rules.length) {
    const b = h('button', {class: 'btn btn-primary', type: 'button'}, 'Build YARA rules');
    b.addEventListener('click', () => act(b, async () => { await api('POST', '/api/analyses/' + encodeURIComponent(rep.id) + '/yara/build'); S.rep = null; router(); }, 'Rules built'));
    parts.push(card('Rule set', h('p', {class: 'muted'}, 'No rules were generated for this analysis yet.'), hasService('yara_build') ? b : null));
    return h('div', {class: 'stack'}, parts);
  }
  const tiers = Array.from(new Set(rules.map((r) => Number(r.tier) || 0))).sort();
  const seg = h('div', {class: 'seg', role: 'tablist'}); const box = h('div', {class: 'stack'});
  const show = (t) => { seg.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.getAttribute('data-tier') === String(t))); box.replaceChildren(...rules.filter((r) => (Number(r.tier) || 0) === t).map((r) => yaraRuleCard(r))); };
  tiers.forEach((t) => seg.appendChild(h('button', {type: 'button', 'data-tier': String(t), onclick: () => show(t)}, (TIER_NAMES[t] || 'Other') + ' (' + rules.filter((r) => (Number(r.tier) || 0) === t).length + ')')));
  show(tiers[0]);
  parts.push(h('div', {class: 'toolbar'}, seg, h('span', {class: 'spacer'}), h('button', {class: 'btn btn-sm', type: 'button', onclick: () => downloadText('NPA_' + rep.id + '.yar', rules.map((r) => r.text || '').join('\n\n'))}, icon('download'), 'Download all (.yar)')));
  const fam = rules.filter((r) => r.family);
  if (fam.length) parts.push(card('Family rules', fam.map((r) => h('div', {class: 'finding'}, h('span', {class: 'badge st-warn'}, r.family), h('div', {class: 'fb'}, h('b', {class: 'mono'}, r.name), ' ', statusBadge(r.status), r.version ? ' v' + r.version : '', h('div', {class: 'muted'}, r.scope || ''))))));
  parts.push(box);
  return h('div', {class: 'stack'}, parts);
}
async function pageYara(params) {
  if (!S.state) await loadState().catch(() => null);
  const q = h('input', {type: 'search', placeholder: 'Search rules…', value: params.get('q') || '', 'aria-label': 'Search rules'});
  const fam = h('input', {type: 'text', placeholder: 'Family', value: params.get('family') || '', 'aria-label': 'Family'});
  const tier = h('select', {'aria-label': 'Tier'}, h('option', {value: ''}, 'All tiers'), [1, 2, 3, 4].map((t) => h('option', {value: String(t)}, 'Tier ' + t)));
  const status = h('select', {'aria-label': 'Status'}, ['', 'active', 'candidate', 'disabled'].map((s) => h('option', {value: s}, s || 'All statuses')));
  tier.value = params.get('tier') || ''; status.value = params.get('status') || '';
  const box = h('div', null, h('div', {class: 'loading'}, spinner(), 'Loading…'));
  async function load() {
    const qs = new URLSearchParams();
    if (q.value) qs.set('q', q.value); if (fam.value) qs.set('family', fam.value); if (tier.value) qs.set('tier', tier.value); if (status.value) qs.set('status', status.value);
    try {
      const r = await api('GET', '/api/yara?' + qs.toString());
      const items = arr(r.items);
      box.replaceChildren(items.length ? tableEl([{label: 'Name', w: '30%'}, {label: 'Tier', w: '7%'}, {label: 'Scope', w: '13%'}, {label: 'Family', w: '13%'}, {label: 'Status', w: '11%'}, {label: 'Version', w: '8%'}, {label: 'Quality', w: '18%'}],
        items.map((it) => h('tr', {class: 'click', onclick: () => go('#/yara/' + encodeURIComponent(it.id))}, h('td', null, h('a', {href: '#/yara/' + encodeURIComponent(it.id), class: 'mono'}, it.name || it.id)), h('td', null, String(it.tier || '—')),
          h('td', null, it.scope || '—'), h('td', null, it.family || '—'), h('td', null, statusBadge(it.status)), h('td', null, it.version ? 'v' + it.version : '—'),
          h('td', {class: 'muted'}, (it.quality && it.quality.clean_hits !== undefined ? 'clean hits ' + (Array.isArray(it.quality.clean_hits) ? it.quality.clean_hits.length : it.quality.clean_hits) : '') + (it.weaknesses && it.weaknesses.length ? ' · ' + plural(it.weaknesses.length, 'weakness').replace('weaknesss', 'weaknesses') : ''))))) : empty('No rules match.'));
    } catch (e) { box.replaceChildren(errorBox(e)); }
  }
  [q, fam].forEach((el) => el.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); }));
  [tier, status].forEach((el) => el.addEventListener('change', load));
  load();
  const expTiers = [1, 2, 3, 4].map((t) => h('input', {type: 'checkbox', checked: true, 'aria-label': 'Tier ' + t, 'data-tier': String(t)}));
  const expStatus = h('select', {'aria-label': 'Export status'}, ['active', 'candidate', 'all'].map((s) => h('option', {value: s}, s)));
  const expLink = h('a', {class: 'btn btn-sm', download: '', href: '/api/yara/export'}, icon('download'), 'Export pack');
  const updExp = () => { const t = expTiers.filter((c) => c.checked).map((c) => c.getAttribute('data-tier')).join(','); expLink.setAttribute('href', '/api/yara/export?tiers=' + t + '&status=' + expStatus.value); };
  expTiers.forEach((c) => c.addEventListener('change', updExp)); expStatus.addEventListener('change', updExp); updExp();
  const importBtn = h('button', {class: 'btn btn-sm', type: 'button'}, icon('upload'), 'Import rule set');
  importBtn.addEventListener('click', () => {
    const m = modal('Import external YARA rules', {cls: 'wide'});
    const ta = h('textarea', {class: 'mono', rows: '12', spellcheck: 'false', placeholder: 'rule Example { strings: $a = "x" condition: $a }'});
    const file = h('input', {type: 'file', accept: '.yar,.yara,.txt', onchange: async () => { if (file.files[0]) ta.value = await file.files[0].text(); }});
    const src = h('input', {type: 'text', placeholder: 'Source (e.g. YARA-Forge core)'}); const lic = h('input', {type: 'text', placeholder: 'License (e.g. DRL-1.1)'});
    const out = h('div');
    const ok = h('button', {class: 'btn btn-primary', type: 'button'}, 'Import');
    ok.addEventListener('click', () => act(ok, async () => { out.replaceChildren(genericView(await api('POST', '/api/yara/import', {text: ta.value, source: src.value, license: lic.value}))); load(); }, 'Imported'));
    m.body.append(file, h('div', {style: {'margin-top': '8px'}}, ta), h('div', {class: 'grid2', style: {'margin-top': '8px'}}, h('label', {class: 'field'}, 'Source', src), h('label', {class: 'field'}, 'License', lic)), out);
    m.foot.append(h('button', {class: 'btn', type: 'button', onclick: () => m.close()}, 'Close'), ok);
  });
  const scanBtn = h('button', {class: 'btn btn-sm', type: 'button'}, icon('search'), 'Scan a folder with all active rules');
  const scanOut = h('div');
  scanBtn.addEventListener('click', () => {
    const m = modal('Scan a folder (read-only)');
    const folder = h('input', {type: 'text', placeholder: 'C:\\samples', 'aria-label': 'Folder'});
    const layers = h('input', {type: 'checkbox', 'aria-label': 'Also decode and scan layers'});
    const ok = h('button', {class: 'btn btn-primary', type: 'button'}, 'Scan');
    ok.addEventListener('click', () => act(ok, async () => { const r = await api('POST', '/api/yara/scan-folder', {folder: folder.value, layers: layers.checked}); m.close(); scanOut.replaceChildren(card('Folder scan result', genericView(r))); }));
    m.body.append(h('label', {class: 'field'}, 'Folder on this computer', folder), h('label', {class: 'check', style: {'margin-top': '10px'}}, layers, 'Also scan decoded layers (static decoding only)'), h('p', {class: 'muted'}, 'Files are only read; nothing is executed.'));
    m.foot.append(h('button', {class: 'btn', type: 'button', onclick: () => m.close()}, 'Cancel'), ok);
  });
  return h('div', {class: 'stack', id: 'page-yara'}, h('div', {class: 'page-head'}, h('h1', null, 'YARA Rules'), h('span', {class: 'spacer'}), importBtn, scanBtn),
    card(null, h('div', {class: 'toolbar'}, q, fam, tier, status, h('button', {class: 'btn btn-sm', type: 'button', onclick: load}, 'Filter')),
      h('div', {class: 'toolbar'}, h('span', {class: 'muted'}, 'Export:'), expTiers.map((c, i) => h('label', {class: 'check'}, c, 'T' + (i + 1))), expStatus, expLink), box), scanOut);
}
async function pageYaraRule(id) {
  if (!S.state) await loadState().catch(() => null);
  const rule = await api('GET', '/api/yara/' + encodeURIComponent(id));
  const parts = [h('div', {class: 'page-head'}, h('a', {class: 'btn btn-sm', href: '#/yara'}, icon('back'), 'All rules'), h('h1', {class: 'hash', title: rule.name}, rule.name || id)), yaraRuleCard(rule)];
  const versions = arr(rule.versions || rule.history_versions).filter((v) => v && v.text);
  if (versions.length) {
    const a = h('select', {'aria-label': 'Old version'}, versions.map((v, i) => h('option', {value: String(i)}, 'v' + (v.version || i + 1))));
    const box = h('div');
    const show = () => box.replaceChildren(diffView(versions[Number(a.value)].text, rule.text || ''));
    a.addEventListener('change', show); show();
    parts.push(card('Versions', h('div', {class: 'toolbar'}, h('span', {class: 'muted'}, 'Diff from'), a, h('span', {class: 'muted'}, 'to current')), box));
  }
  if (arr(rule.history).length) parts.push(card('Coverage and clean-test history', genericView(rule.history)));
  const meta = {};
  for (const k of ['sha256', 'analysis_id', 'recipe_ids', 'source', 'license', 'created', 'updated', 'attack', 'tags', 'description']) if (rule[k] !== undefined) meta[k] = rule[k];
  if (Object.keys(meta).length) parts.push(card('Details', genericView(meta)));
  return h('div', {class: 'stack', id: 'page-yara-rule'}, parts);
}

// ---------- Recipes ----------
function recipeTests(r) {
  const st = r.stats || {};
  if (r.test_status) return typeof r.test_status === 'object' ? (r.test_status.ok ? 'passed' : 'failed') : String(r.test_status);
  if (st.hits !== undefined) return (st.successes || 0) + '/' + (st.hits || 0) + ' ok';
  return '—';
}
async function pageRecipes(params) {
  const q = h('input', {type: 'search', placeholder: 'Search recipes…', value: params.get('q') || '', 'aria-label': 'Search recipes'});
  const status = h('select', {'aria-label': 'Status'}, ['', 'active', 'candidate', 'disabled'].map((s) => h('option', {value: s}, s || 'All statuses')));
  status.value = params.get('status') || '';
  const box = h('div', null, h('div', {class: 'loading'}, spinner(), 'Loading…'));
  async function load() {
    const qs = new URLSearchParams(); if (q.value) qs.set('q', q.value); if (status.value) qs.set('status', status.value);
    try {
      const r = await api('GET', '/api/recipes?' + qs.toString());
      const items = arr(r.items);
      box.replaceChildren(items.length ? tableEl([{label: 'Name', w: '25%'}, {label: 'Technique', w: '22%'}, {label: 'Languages', w: '13%'}, {label: 'Status', w: '10%'}, {label: 'Version', w: '8%'}, {label: 'Tests', w: '11%'}, {label: 'Confidence', w: '11%'}],
        items.map((it) => h('tr', {class: 'click', onclick: () => go('#/recipes/' + encodeURIComponent(it.id))}, h('td', null, h('a', {href: '#/recipes/' + encodeURIComponent(it.id)}, it.name || it.id), h('div', {class: 'faint mono'}, it.id)),
          h('td', null, it.technique || '—'), h('td', null, arr(it.languages).join(', ') || '—'), h('td', null, statusBadge(it.status)), h('td', null, it.version ? 'v' + it.version : '—'),
          h('td', null, recipeTests(it)), h('td', null, it.confidence === undefined ? '—' : String(it.confidence))))) : empty('No recipes match.'));
    } catch (e) { box.replaceChildren(errorBox(e)); }
  }
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); }); status.addEventListener('change', load);
  load();
  const regOut = h('div');
  const reg = h('button', {class: 'btn btn-sm', type: 'button'}, 'Run regression');
  reg.addEventListener('click', () => act(reg, async () => { regOut.replaceChildren(card('Regression dashboard', regressionView(await api('POST', '/api/recipes/regression')))); }));
  const imp = h('input', {type: 'file', accept: '.zip', class: 'offscreen', id: 'recipe-import'});
  imp.addEventListener('change', () => { if (!imp.files[0]) return; act(null, async () => { const r = await api('POST', '/api/recipes/import', imp.files[0], true); toast('Imported ' + arr(r.imported).length + ' recipe(s) as candidates', 'ok'); imp.value = ''; load(); }); });
  return h('div', {class: 'stack', id: 'page-recipes'}, h('div', {class: 'page-head'}, h('h1', null, 'Recipes'), h('span', {class: 'spacer'}), reg,
    h('button', {class: 'btn btn-sm', type: 'button', onclick: () => imp.click()}, icon('upload'), 'Import pack'), imp, h('a', {class: 'btn btn-sm', href: '/api/recipes/export', download: ''}, icon('download'), 'Export pack')),
  h('p', {class: 'muted'}, 'Recipes are local, self-learned decoders. New ones start as candidates and become active only after their own test, the full regression suite and your approval.'),
  card(null, h('div', {class: 'toolbar'}, q, status, h('button', {class: 'btn btn-sm', type: 'button', onclick: load}, 'Filter')), box), regOut);
}
async function pageRecipe(id) {
  const rec = await api('GET', '/api/recipes/' + encodeURIComponent(id));
  const ed = h('textarea', {class: 'editor', id: 'recipe-editor', spellcheck: 'false', 'aria-label': 'Recipe JSON'});
  ed.value = JSON.stringify(rec, null, 2);
  ed.addEventListener('keydown', (e) => { if (e.key === 'Tab') { e.preventDefault(); const s = ed.selectionStart; ed.value = ed.value.slice(0, s) + '  ' + ed.value.slice(ed.selectionEnd); ed.selectionStart = ed.selectionEnd = s + 2; } });
  const msg = h('div');
  const parse = () => { try { return JSON.parse(ed.value); } catch (e) { msg.replaceChildren(h('div', {class: 'alert alert-bad'}, 'Invalid JSON: ' + e.message)); return null; } };
  const validate = h('button', {class: 'btn btn-sm', type: 'button'}, 'Validate');
  validate.addEventListener('click', () => { const r = parse(); if (!r) return; act(validate, async () => { const v = await api('POST', '/api/recipes/validate', {recipe: r}); msg.replaceChildren(v.ok ? h('div', {class: 'alert alert-ok'}, 'Recipe is valid.') : h('div', {class: 'alert alert-bad'}, h('b', null, 'Errors'), h('ul', null, arr(v.errors).map((x) => h('li', null, x))))); }); });
  const save = h('button', {class: 'btn btn-sm btn-primary', type: 'button'}, 'Save');
  save.addEventListener('click', () => { const r = parse(); if (!r) return; act(save, async () => { await api('PUT', '/api/recipes/' + encodeURIComponent(id), {recipe: r}); msg.replaceChildren(h('div', {class: 'alert alert-ok'}, 'Saved. Edited recipes return to candidate status until approved.')); }); });
  const approve = h('button', {class: 'btn btn-sm', type: 'button'}, icon('check'), 'Approve');
  approve.addEventListener('click', () => act(approve, async () => { const r = await api('POST', '/api/recipes/' + encodeURIComponent(id) + '/approve'); msg.replaceChildren(card('Approval', genericView(r))); }));
  const disable = h('button', {class: 'btn btn-sm btn-danger', type: 'button'}, 'Disable');
  disable.addEventListener('click', () => act(disable, async () => { await api('POST', '/api/recipes/' + encodeURIComponent(id) + '/disable'); }, 'Recipe disabled'));
  // test against sample
  const src = h('select', {'aria-label': 'Sample'}, h('option', {value: ''}, 'Paste text below…'));
  api('GET', '/api/analyses?limit=50').then((r) => arr(r.items).forEach((a) => src.appendChild(h('option', {value: a.id}, (a.filename || a.id) + ' · ' + short(a.sha256, 8))))).catch(() => {});
  const txt = h('textarea', {class: 'mono', rows: '5', spellcheck: 'false', placeholder: 'Sample text (only used when no analysis is selected)'});
  const tout = h('div');
  const run = h('button', {class: 'btn btn-sm btn-primary', type: 'button'}, icon('play'), 'Test against sample');
  run.addEventListener('click', () => { const r = parse(); if (!r) return; act(run, async () => {
    const body = {recipe: r}; if (src.value) body.analysis_id = src.value; else body.text = txt.value;
    const res = await api('POST', '/api/recipes/' + encodeURIComponent(id) + '/test', body);
    tout.replaceChildren(res.ok ? h('div', {class: 'stack'}, h('div', {class: 'row'}, h('span', {class: 'badge st-ok'}, 'output'), h('span', {class: 'muted'}, fmtBytes(res.size) + ' · ' + res.ms + ' ms' + (res.changed ? '' : ' · unchanged')), hashEl(res.sha256, 16)),
      codeView(res.output, res.triage && res.triage.lang ? res.triage.lang : 'text')) : h('div', {class: 'alert alert-warn'}, res.note || 'No output.'));
  }); });
  const side = [];
  if (rec.provenance) side.push(card('Provenance', genericView(rec.provenance)));
  if (rec.stats) side.push(card('Stats', genericView(rec.stats)));
  if (rec.fingerprint) side.push(card('Fingerprint', genericView(rec.fingerprint)));
  const skill = rec.skill_md || rec.skill || rec.SKILL;
  if (skill) side.push(card('SKILL.md', codeView(String(skill), 'text')));
  if (arr(rec.versions).length) side.push(card('Versions', genericView(rec.versions)));
  return h('div', {class: 'stack', id: 'page-recipe'},
    h('div', {class: 'page-head'}, h('a', {class: 'btn btn-sm', href: '#/recipes'}, icon('back'), 'All recipes'), h('h1', null, rec.name || id), statusBadge(rec.status), rec.version ? h('span', {class: 'muted'}, 'v' + rec.version) : null,
      h('span', {class: 'spacer'}), rec.status !== 'active' ? approve : disable),
    h('div', {class: 'split'},
      h('div', {class: 'stack'}, card(h('div', {class: 'row', style: {width: '100%'}}, h('h2', null, 'Editor'), h('span', {class: 'spacer'}), validate, save), ed, msg),
        card('Test against sample', h('div', {class: 'toolbar'}, src, run), txt, tout)),
      h('div', {class: 'stack'}, card('Overview', kv([['ID', h('span', {class: 'mono'}, rec.id || id)], ['Technique', rec.technique], ['Languages', arr(rec.languages).join(', ') || null], ['Tags', arr(rec.tags).join(', ') || null],
        ['Confidence', rec.confidence === undefined ? null : String(rec.confidence)], ['Tests', recipeTests(rec)]])), side)));
}

// ---------- Search ----------
async function pageSearch(params) {
  const qv = params.get('q') || '';
  const q = h('input', {type: 'search', id: 'search-q', value: qv, placeholder: 'Hash, IOC (defanged or not), technique, family or YARA rule…', 'aria-label': 'Search'});
  const submit = () => go('#/search?q=' + encodeURIComponent(q.value.trim()));
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
  let res = null;
  if (qv) {
    try {
      const r = await api('GET', '/api/search?q=' + encodeURIComponent(qv));
      const items = arr(r.items);
      res = items.length ? tableEl([{label: 'Name', w: '24%'}, {label: 'Verdict', w: '11%'}, {label: 'Family', w: '12%'}, {label: 'Matched', w: '25%'}, {label: 'SHA256', w: '15%'}, {label: 'Date', w: '13%'}],
        items.map((it) => h('tr', {class: 'click', onclick: () => go('#/report/' + encodeURIComponent(it.id))}, h('td', null, h('a', {href: '#/report/' + encodeURIComponent(it.id)}, it.filename || it.id)), h('td', null, verdictBadge(it.verdict)),
          h('td', null, it.family || '—'), h('td', {class: 'muted'}, [it.match, it.field, it.reason, it.matched].filter(Boolean).map(String).join(' · ') || '—'), h('td', null, hashEl(it.sha256, 12)), h('td', {class: 'muted'}, fmtDate(it.created))))) : empty('No analyses match "' + qv + '".');
    } catch (e) { res = errorBox(e); }
  }
  return h('div', {class: 'stack', id: 'page-search'}, h('div', {class: 'page-head'}, h('h1', null, 'Search')),
    card(null, h('div', {class: 'toolbar'}, q, h('button', {class: 'btn btn-primary', type: 'button', onclick: submit}, icon('search'), 'Search')), h('p', {class: 'muted'}, 'Searches every stored analysis by hash, IOC, technique, family or YARA rule.')), res);
}
""")

# --- JS 6: Settings, login modal, first-run wizard, boot ---------------------------------
_FE_JS.append(r"""
// ---------- Settings ----------
function loginFlow(p, onDone) {
  const name = p.name || p.id;
  let flow = null; let timer = null; let state = 'starting';
  const m = modal('Sign in — ' + name, {cls: 'login-modal', onClose: () => { clearInterval(timer); if (state === 'waiting' && flow) api('POST', '/api/ai/login/' + encodeURIComponent(flow) + '/cancel').catch(() => {}); if (onDone) onDone(); }});
  m.box.classList.add('login-modal');
  const setView = (st, ...kids) => { state = st; m.box.setAttribute('data-state', st); m.body.replaceChildren(h('div', {class: 'login-state', 'data-state': st}, ...kids)); };
  const closeBtn = () => h('button', {class: 'btn', type: 'button', onclick: () => m.close()}, 'Close');
  const retry = () => h('button', {class: 'btn btn-primary', type: 'button', onclick: () => { m.foot.replaceChildren(); start(); }}, 'Try again');
  function show(res) {
    const st = res.state || 'waiting';
    if (st === 'waiting') return;
    clearInterval(timer);
    if (st === 'success') { setView('success', icon('check', 'big'), h('h3', null, 'Connected'), h('p', null, 'Connected as ' + ((res.account && LS.get('hideEmail', true)) ? maskEmail(res.account) : (res.account || name)))); m.foot.replaceChildren(closeBtn()); }
    else if (st === 'timeout') { setView('timeout', icon('warn', 'big'), h('h3', null, 'Sign-in timed out'), h('p', {class: 'muted'}, 'The browser sign-in was not completed in time.')); m.foot.replaceChildren(closeBtn(), retry()); }
    else if (st === 'cancelled') { setView('cancelled', icon('x', 'big'), h('h3', null, 'Sign-in cancelled'), h('p', {class: 'muted'}, 'No account was connected.')); m.foot.replaceChildren(closeBtn(), retry()); }
    else { setView('error', icon('warn', 'big'), h('h3', null, 'Sign-in failed'), h('p', null, res.error || res.message || st)); m.foot.replaceChildren(closeBtn(), retry()); }
  }
  async function start() {
    setView('starting', spinner(true), h('p', null, 'Starting sign-in…'));
    try {
      const r = await api('POST', '/api/ai/login/start', {provider: p.id});
      flow = r.flow_id || r.id || r.flow;
      if (r.state && r.state !== 'waiting') { show(r); return; }
      const url = r.url || r.login_url || '';
      const link = h('input', {type: 'text', readonly: true, value: url, 'aria-label': 'Sign-in link', id: 'login-link'});
      const cancel = h('button', {class: 'btn btn-danger', type: 'button', id: 'login-cancel'}, 'Cancel');
      cancel.addEventListener('click', () => act(cancel, async () => {
        clearInterval(timer);
        const c = flow ? await api('POST', '/api/ai/login/' + encodeURIComponent(flow) + '/cancel') : {};
        show(Object.assign({state: 'cancelled'}, c || {}, {state: 'cancelled'}));
      }));
      setView('waiting', spinner(true), h('h3', null, 'Waiting for you to approve in the browser…'),
        h('p', {class: 'muted'}, /^claude/.test(p.id) ? 'A Claude Code login window was opened. Finish the login there.' : 'A browser window was opened. If it did not open, copy this link into your browser:'),
        url ? h('div', {class: 'login-link'}, link, copyBtn(url, 'Copy sign-in link')) : null,
        url && safeUrl(url) ? h('a', {href: url, target: '_blank', rel: 'noopener noreferrer'}, icon('ext'), ' Open sign-in page') : null,
        p.id === 'chatgpt' ? h('p', {class: 'faint'}, 'A ChatGPT Plus or Pro plan is needed.') : null);
      m.foot.replaceChildren(cancel);
      if (flow) timer = setInterval(async () => {
        try { show(await api('GET', '/api/ai/login/' + encodeURIComponent(flow))); } catch (e) { clearInterval(timer); show({state: 'error', error: errText(e)}); }
      }, 1000);
    } catch (e) { show({state: 'error', error: errText(e)}); }
  }
  start();
  return m;
}
function providerCard(p, hide, reload) {
  const name = p.name || p.id;
  const connected = !!p.connected;
  const unavailable = p.available === false;
  const acct = p.account ? (hide ? maskEmail(p.account) : p.account) : null;
  const dot = h('span', {class: 'dot ' + (connected ? 'ok' : unavailable ? 'warn' : 'off'), title: connected ? 'connected' : unavailable ? 'unavailable' : 'not connected'});
  const btns = [];
  const mk = (label, fn, cls, idv) => { const b = h('button', {class: 'btn btn-sm ' + (cls || ''), type: 'button', 'data-action': idv}, label); b.addEventListener('click', () => fn(b)); return b; };
  const keyOnly = /key/i.test(String(p.method || '')) && !/oauth|cli|sign/i.test(String(p.method || ''));
  if (!connected && !keyOnly && !unavailable) btns.push(mk(p.id === 'chatgpt' ? 'Sign in with ChatGPT' : /^claude/.test(p.id) ? 'Log in with Claude Code' : 'Login', () => loginFlow(p, reload), 'btn-primary', 'login'));
  if (connected) {
    btns.push(mk('Test', (b) => act(b, async () => { const r = await api('POST', '/api/ai/test', {provider: p.id}); toast(r && r.ok === false ? 'Test failed: ' + (r.detail || r.error || r.message || '') : 'Test OK' + (r && r.model ? ' (' + r.model + ')' : ''), r && r.ok === false ? 'bad' : 'ok'); }), '', 'test'));
    if (!p.default) btns.push(mk('Set as default', (b) => act(b, async () => { await api('POST', '/api/ai/default', {provider: p.id}); reload(); }, 'Default provider set'), '', 'default'));
    btns.push(mk('Logout', (b) => act(b, async () => { await api('POST', '/api/ai/logout', {provider: p.id}); reload(); }, 'Logged out'), 'btn-danger', 'logout'));
  }
  let keyBox = null;
  const ALT = {chatgpt: ['openai', 'OpenAI API'], claude_code: ['anthropic', 'Anthropic API'], claude: ['anthropic', 'Anthropic API']};
  const target = ALT[p.id] ? ALT[p.id][0] : (keyOnly ? p.id : null);
  if (target) {
    const key = h('input', {type: 'password', autocomplete: 'off', placeholder: 'Paste API key', 'aria-label': name + ' API key'});
    const save = mk('Save key', (b) => act(b, async () => {
      const r = await api('POST', '/api/ai/key', {provider: target, key: key.value});
      if (r && r.ok === false) throw new Error(r.detail || 'could not save the key');
      key.value = ''; reload();
    }, 'Key saved (encrypted at rest; it is never shown again)'), '', 'savekey');
    keyBox = h('details', {open: keyOnly && !connected}, h('summary', null, 'Use API key instead' + (ALT[p.id] ? ' (' + ALT[p.id][1] + ')' : '')), h('div', {class: 'row', style: {'margin-top': '8px'}}, key, save),
      p.id === 'gemini' ? h('p', {class: 'faint'}, 'Create a key at aistudio.google.com/apikey. It is sent in a header, never in the URL.') : null);
  }
  return h('section', {class: 'card provider', 'data-provider': p.id},
    h('div', {class: 'card-head'}, dot, h('h3', null, name), p.default ? h('span', {class: 'badge st-ok'}, 'default') : null, p.needs_cli ? h('span', {class: 'badge'}, 'needs CLI') : null),
    h('div', {class: 'acct'}, connected ? ['Connected as ', h('b', {class: 'account'}, acct || '—')] : (unavailable ? 'Unavailable' : 'Not connected')),
    p.method ? h('div', {class: 'faint'}, 'Method: ' + p.method) : null,
    p.note ? h('div', {class: 'muted', style: {'margin-top': '4px'}}, p.note) : null,
    h('div', {class: 'row', style: {'margin-top': '10px'}}, btns), keyBox);
}
async function pageSettings() {
  const st = await loadState().catch(() => S.state || {});
  const settings = await api('GET', '/api/settings').catch(() => ({}));
  const hideChk = h('input', {type: 'checkbox', id: 'hide-email', checked: settings.hide_account_email !== false});
  LS.set('hideEmail', hideChk.checked);
  const provBox = h('div', {class: 'grid-auto', id: 'providers'});
  async function loadProviders() {
    try {
      const r = await api('GET', '/api/ai/providers' + (hideChk.checked ? '' : '?reveal=1'));
      const items = arr(r.items);
      provBox.replaceChildren(...(items.length ? items.map((p) => providerCard(p, hideChk.checked, () => { loadProviders(); loadState().catch(() => {}); })) : [empty('No AI providers are available in this build.')]));
    } catch (e) { provBox.replaceChildren(e.status === 503 ? empty('AI providers are not built into this script. Analysis works fully offline.') : errorBox(e)); }
  }
  hideChk.addEventListener('change', () => { LS.set('hideEmail', hideChk.checked); api('POST', '/api/settings', {hide_account_email: hideChk.checked}).catch(() => {}); loadProviders(); });
  loadProviders();
  // tools
  const toolsBox = h('div');
  const renderTools = (r) => {
    const tools = r.tools || {};
    toolsBox.replaceChildren(tableEl([{label: 'Tool', w: '16%'}, {label: 'Status', w: '13%'}, {label: 'Version / path / note', w: '46%'}, {label: 'Purpose', w: '25%'}],
      Object.keys(tools).map((k) => { const t = tools[k]; return h('tr', {'data-tool': k}, h('td', null, h('b', null, k)), h('td', null, h('span', {class: 'badge ' + (t.available ? 'st-ok' : 'st-muted')}, t.available ? 'available' : 'not found')),
        h('td', null, [t.version, t.path, t.note].filter(Boolean).join(' · ') || '—', !t.available && t.install_url ? h('div', null, h('a', {href: t.install_url, target: '_blank', rel: 'noopener noreferrer'}, 'Install ', icon('ext'))) : null),
        h('td', {class: 'muted'}, t.description || '')); })),
    arr(r.vendor).length ? h('p', {class: 'muted'}, 'Vendored assets: ' + arr(r.vendor).filter((v) => v.ok).length + '/' + arr(r.vendor).length + ' verified') : h('p', {class: 'muted'}, 'No vendored front-end libraries: the UI is fully self-contained.'));
  };
  api('GET', '/api/tools').then(renderTools).catch((e) => toolsBox.replaceChildren(errorBox(e)));
  const redetect = h('button', {class: 'btn btn-sm', type: 'button', id: 'redetect'}, icon('refresh'), 'Re-detect');
  redetect.addEventListener('click', () => act(redetect, async () => { renderTools(await api('POST', '/api/tools/redetect')); await loadState(); }, 'Optional tools re-detected'));
  // sandbox + data
  const sb = settings.sandbox || {};
  const num = (v, min, max, label) => h('input', {type: 'number', value: String(v === undefined ? '' : v), min: String(min), max: String(max), 'aria-label': label});
  const cpus = num(sb.cpus, 1, 16, 'CPUs'), mem = num(sb.memory_mb, 128, 16384, 'Memory MB'), pids = num(sb.pids, 16, 4096, 'PIDs'), tmo = num(sb.timeout_s, 5, 600, 'Timeout s');
  const sbSave = h('button', {class: 'btn btn-sm btn-primary', type: 'button'}, 'Save limits');
  sbSave.addEventListener('click', () => act(sbSave, () => api('POST', '/api/settings', {sandbox: {cpus: cpus.value, memory_mb: mem.value, pids: pids.value, timeout_s: tmo.value}}), 'Sandbox limits saved'));
  const ret = num(settings.retention_days || 0, 0, 3650, 'Retention days');
  const good = h('input', {type: 'text', value: settings.goodware_folder || '', placeholder: 'optional goodware folder for YARA clean tests', 'aria-label': 'Goodware folder'});
  const dataSave = h('button', {class: 'btn btn-sm btn-primary', type: 'button'}, 'Save');
  dataSave.addEventListener('click', () => act(dataSave, () => api('POST', '/api/settings', {retention_days: ret.value, goodware_folder: good.value}), 'Settings saved'));
  const cleanBtn = h('button', {class: 'btn btn-sm', type: 'button'}, 'Apply retention now');
  cleanBtn.addEventListener('click', () => act(cleanBtn, async () => { const r = await api('POST', '/api/maintenance/cleanup'); toast('Deleted ' + ((r && r.deleted) || 0) + ' old analyses', 'ok'); }));
  const theme = h('select', {'aria-label': 'Theme'}, h('option', {value: 'dark'}, 'Dark'), h('option', {value: 'light'}, 'Light'));
  theme.value = D.documentElement.getAttribute('data-theme') || 'dark';
  theme.addEventListener('change', () => { applyTheme(theme.value); LS.set('theme', theme.value); api('POST', '/api/settings', {theme: theme.value}).catch(() => {}); });
  const dd = st.data_dir || settings.data_dir || '';
  return h('div', {class: 'stack', id: 'page-settings'}, h('div', {class: 'page-head'}, h('h1', null, 'Settings')),
    card(h('div', {class: 'row', style: {width: '100%'}}, h('h2', null, 'AI providers'), h('span', {class: 'spacer'}), h('label', {class: 'check'}, hideChk, 'Hide account email')),
      h('p', {class: 'muted'}, 'AI is optional and off by default for every analysis. When it is off, no provider is ever contacted.'), provBox),
    card(h('div', {class: 'row', style: {width: '100%'}}, h('h2', null, 'Optional tools'), h('span', {class: 'spacer'}), redetect), toolsBox),
    h('div', {class: 'grid2'},
      card('Sandbox limits', h('p', {class: 'muted'}, st.docker ? 'Docker detected. Containers run with --network none, read-only rootfs, no capabilities and these limits.' : 'Docker not detected — static analysis and emulation only. Install Docker Desktop, then click Re-detect in Settings.'),
        h('div', {class: 'grid2'}, h('label', {class: 'field'}, 'CPUs', cpus), h('label', {class: 'field'}, 'Memory (MB)', mem), h('label', {class: 'field'}, 'Max processes', pids), h('label', {class: 'field'}, 'Timeout (s)', tmo)),
        h('div', {class: 'row end', style: {'margin-top': '10px'}}, sbSave)),
      card('Data folder & retention', kv([['Data folder', dd ? hashEl(dd) : null]]),
        h('div', {class: 'grid2', style: {'margin-top': '10px'}}, h('label', {class: 'field'}, 'Retention (days, 0 = keep forever)', ret), h('label', {class: 'field'}, 'Goodware folder', good)),
        h('div', {class: 'row end', style: {'margin-top': '10px'}}, hasService('store_cleanup') ? cleanBtn : null, dataSave))),
    h('div', {class: 'grid2'},
      card('Antivirus exclusion', h('p', null, 'Samples, layers and payloads are stored AES-zipped (password "infected"), but antivirus may still quarantine files while they are being analysed. Run NonPE Analyser inside an analysis VM and add the data folder as an exclusion:'),
        dd ? h('div', {class: 'row'}, h('code', {class: 'hash', title: dd}, dd), copyBtn(dd)) : null,
        h('p', {class: 'muted'}, 'Windows Security → Virus & threat protection → Manage settings → Exclusions → Add or remove exclusions → Add an exclusion → Folder.')),
      card('Appearance', h('label', {class: 'field'}, 'Theme', theme))));
}

// ---------- first-run wizard ----------
async function pageWelcome() {
  const st = await loadState().catch(() => S.state || {});
  const tools = await api('GET', '/api/tools').then((r) => r.tools || {}).catch(() => st.tools || {});
  const dd = st.data_dir || '';
  const steps = [
    ['Welcome to NonPE Analyser', [h('p', null, 'NonPE Analyser decodes and analyses scripts, documents, containers and QR/link phishing locally. Samples are never executed on this computer.'),
      h('p', null, 'Your analyses are stored in this data folder:'), dd ? h('div', {class: 'row'}, h('code', {class: 'hash', title: dd}, dd), copyBtn(dd)) : null]],
    ['Use an analysis VM', [h('p', null, 'Even though samples are only analysed statically or in side-effect-free emulators, handle malware inside a dedicated analysis virtual machine without access to production data.'),
      h('div', {class: 'alert alert-info'}, 'The server is reachable only from this computer (127.0.0.1) and requires the per-launch link.')]],
    ['Antivirus exclusion', [h('p', null, 'Antivirus software may delete samples while they are analysed. Add the data folder as an antivirus exclusion inside the VM.'), dd ? h('div', {class: 'row'}, h('code', {class: 'hash', title: dd}, dd), copyBtn(dd)) : null]],
    ['Optional tools', [h('p', null, 'Nothing here is required. Missing tools only disable their feature.'),
      tableEl([{label: 'Tool', w: '30%'}, {label: 'Status'}], Object.keys(tools).map((k) => h('tr', null, h('td', null, k), h('td', null, h('span', {class: 'badge ' + (tools[k].available ? 'st-ok' : 'st-muted')}, tools[k].available ? 'available' : 'not found'))))),
      h('div', {class: 'alert alert-ok', style: {'margin-top': '10px'}}, 'AI assistance stays off. You can connect a provider later in Settings; it is still opt-in per analysis.')]],
  ];
  let i = 0;
  const bar = h('div', {class: 'wizard-steps'}, steps.map(() => h('span')));
  const body = h('div');
  const back = h('button', {class: 'btn', type: 'button'}, 'Back');
  const next = h('button', {class: 'btn btn-primary', type: 'button', id: 'wizard-next'}, 'Next');
  const finish = async () => { await api('POST', '/api/first-run', {done: true}).catch(() => {}); if (S.state) S.state.first_run_done = true; go('#/'); };
  const skip = h('button', {class: 'btn', type: 'button', id: 'wizard-skip', onclick: finish}, 'Skip');
  function render() {
    bar.querySelectorAll('span').forEach((s, k) => s.classList.toggle('on', k <= i));
    body.replaceChildren(h('h2', null, steps[i][0]), ...steps[i][1]);
    back.disabled = i === 0; next.textContent = i === steps.length - 1 ? 'Finish' : 'Next';
  }
  back.addEventListener('click', () => { if (i > 0) { i--; render(); } });
  next.addEventListener('click', () => { if (i < steps.length - 1) { i++; render(); } else finish(); });
  render();
  return h('div', {class: 'wizard', id: 'page-welcome'}, card(null, bar, body, h('div', {class: 'row', style: {'margin-top': '16px'}}, skip, h('span', {class: 'spacer'}), back, next)));
}

// ---------- boot ----------
async function boot() {
  applyTheme(LS.get('theme', null) || 'dark');
  shell();
  try {
    await loadState();
    if (!LS.get('theme', null) && S.state.theme) { applyTheme(S.state.theme); shell(); }
    if (!S.state.first_run_done && (!location.hash || location.hash === '#' || location.hash === '#/')) { location.replace('#/welcome'); }
  } catch (e) { /* router shows the error */ }
  window.addEventListener('hashchange', router);
  router();
}
boot();
})();
""")

APP_JS = "\n".join(_FE_JS)

#: Strings that must never appear in the frontend (sample data is never parsed as HTML).
_FE_FORBIDDEN = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                 "new Function", "setAttribute('style'", 'setAttribute("style"', "srcdoc")


@selftest("web: frontend never parses data as HTML", "web")
def _st_fe_no_html_sinks() -> None:
    for s in _FE_FORBIDDEN:
        assert s not in APP_JS, f"forbidden sink {s!r} in APP_JS"
    assert "<script>" not in APP_HTML and "style=" not in APP_HTML, "inline script/style in APP_HTML"
    assert '<script src="/app.js">' in APP_HTML and 'href="/app.css"' in APP_HTML
    assert "localhost only · samples never run on the host" in APP_JS
    assert "Off: local-only analysis." in APP_JS
    assert ("Docker not detected — static analysis and emulation only. Install Docker Desktop, "
            "then click Re-detect in Settings.") in APP_JS


@selftest("web: frontend covers every SPEC section 12 page and tab", "web")
def _st_fe_pages() -> None:
    for page in ("pageAnalyze", "pageJob", "pageReport", "pageRecipes", "pageRecipe", "pageYara",
                 "pageYaraRule", "pageSearch", "pageSettings", "pageWelcome"):
        assert f"async function {page}(" in APP_JS, page
    for tab in ("tabSummary", "tabIocs", "tabLayers", "tabFinal", "tabPayloads", "tabDocument",
                "tabMacros", "tabLinks", "tabQr", "tabEmbedded", "tabRecipe", "tabYara", "tabAudit"):
        assert f"function {tab}(" in APP_JS, tab
    assert APP_JS.count("(() => {") >= 1 and APP_JS.rstrip().endswith("})();")
