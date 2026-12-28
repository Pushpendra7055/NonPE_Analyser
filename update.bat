@echo off
setlocal EnableExtensions
rem NonPE Analyser - refresh dependencies after pulling a new version.
chcp 65001 >nul
set "PYTHONUTF8=1"
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Not installed yet - running install.bat instead.
  call install.bat
  exit /b %errorlevel%
)
where git >nul 2>&1 && if exist ".git" (
  echo Pulling latest changes ...
  git pull --ff-only
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements-optional.txt
".venv\Scripts\python.exe" NonPE_Analyser.py --setup
pause
