# Manual test checklist: clean Windows Sandbox

Use this checklist to confirm a fresh install works on a clean Windows machine with
no admin rights. Windows Sandbox comes with Windows 10/11 Pro and Enterprise: turn on
*Windows Sandbox* under "Turn Windows features on or off".

## 1. Prepare the copy
- [ ] On the host, copy the repository folder **without** `.venv\`, `build\`,
      `tests\_out\` or any data folder. A fresh `git clone` or the release source zip
      works too.
- [ ] Start Windows Sandbox and copy the folder in, for example to
      `C:\Users\WDAGUtilityAccount\Desktop\NonPE Analyser Test\`. Use a path **with a
      space**. Optionally rename it to include non-English characters, e.g. `Tëst`.
- [ ] Install Python 3.12 (or 3.11/3.13) from python.org inside the sandbox. Tick
      *Add python.exe to PATH*; the default per-user install needs no admin rights.

## 2. Install
- [ ] Double-click `install.bat`.
- [ ] It finds Python, creates `.venv`, installs `requirements.txt` with no compiler
      errors and runs `--setup`.
- [ ] The setup output shows all core packages as `ok` and lists the Binary Refinery
      units, including `dps1`, `djs` and `carve`.
- [ ] The optional tools table appears (Docker etc. show "not found", which is
      expected), and the window stays open at the end (`pause`).

## 3. Start
- [ ] Double-click `start.bat`. The browser opens `http://127.0.0.1:8765/`.
- [ ] The header shows **NonPE Analyser**, the NP logo and
      "localhost only · samples never run on the host".
- [ ] The first-run wizard appears: data folder, VM recommendation, AV exclusion,
      optional tools. AI stays **off**.
- [ ] Analyze page: *Use AI assistance* is **off** and disabled with "Connect a
      provider". The sandbox toggle shows the "Docker not detected" sentence.
- [ ] No horizontal scrollbar at 1366×768 (resize the browser window).

## 4. Analyze a synthetic sample with AI off
- [ ] Paste script tab, paste:
      `powershell -nop -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAaABlAGwAbABvACIA`
      (this is `Write-Host "hello"` encoded).
- [ ] Click **Analyze**. The live stepper runs Triage → Layer 1 → … → Verdict.
- [ ] The report shows a verdict, a justification of 3–5 sentences, layers and a
      **Final Script** tab containing `Write-Host "hello"`. The mode badge says **Local**.
- [ ] Audit tab: no AI calls; AI tokens used = 0.
- [ ] Export HTML / MD / JSON download and open. The HTML contains no scripts.
- [ ] Delete asks for confirmation and removes the analysis.

## 5. Selftest
- [ ] Open a terminal in the folder and run:
      `.venv\Scripts\python.exe NonPE_Analyser.py selftest`
- [ ] It ends with `N passed, 0 failed`.

## 6. Clean up
- [ ] Close Windows Sandbox. Everything is discarded.
