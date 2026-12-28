@echo off
setlocal EnableExtensions
rem NonPE Analyser - start the local web UI (http://127.0.0.1:8765, localhost only).
chcp 65001 >nul
set "PYTHONUTF8=1"
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo The tool is not installed yet. Double-click install.bat first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" NonPE_Analyser.py %*
if errorlevel 1 pause
