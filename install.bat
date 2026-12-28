@echo off
setlocal EnableExtensions
rem NonPE Analyser - Windows installer (no admin rights needed).
rem Usage: install.bat            (interactive, pauses at the end)
rem        install.bat /ci        (non-interactive, for CI)
chcp 65001 >nul
set "PYTHONUTF8=1"
set "NPA_ROOT=%~dp0"
cd /d "%NPA_ROOT%"
set "NPA_NOPAUSE="
if /i "%~1"=="/ci" set "NPA_NOPAUSE=1"
if defined CI set "NPA_NOPAUSE=1"

echo ============================================================
echo  NonPE Analyser - install
echo ============================================================

set "PYEXE="
where py >nul 2>&1 && (
  py -3 -c "import sys; sys.exit(0 if (3,11) <= sys.version_info[:2] <= (3,13) else 1)" >nul 2>&1 && set "PYEXE=py -3"
)
if not defined PYEXE (
  for %%V in (3.13 3.12 3.11) do (
    if not defined PYEXE (
      py -%%V -c "import sys" >nul 2>&1 && set "PYEXE=py -%%V"
    )
  )
)
if not defined PYEXE (
  where python >nul 2>&1 && (
    python -c "import sys; sys.exit(0 if (3,11) <= sys.version_info[:2] <= (3,13) else 1)" >nul 2>&1 && set "PYEXE=python"
  )
)
if not defined PYEXE (
  echo.
  echo [ERROR] Python 3.11, 3.12 or 3.13 was not found.
  echo         Install it from https://www.python.org/downloads/windows/
  echo         ^(tick "Add python.exe to PATH"^), then run install.bat again.
  goto :fail
)
echo Using Python: %PYEXE%

if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment in .venv ...
  %PYEXE% -m venv ".venv" || goto :fail
)
set "VPY=%NPA_ROOT%.venv\Scripts\python.exe"

echo Upgrading pip ...
"%VPY%" -m pip install --disable-pip-version-check -q --upgrade pip || goto :fail
echo Installing core requirements (this can take a few minutes) ...
"%VPY%" -m pip install --disable-pip-version-check -r requirements.txt || goto :fail
echo Installing optional extras (failures here are not fatal) ...
"%VPY%" -m pip install --disable-pip-version-check -r requirements-optional.txt || echo [warn] some optional extras could not be installed

echo.
echo Running setup checks ...
"%VPY%" NonPE_Analyser.py --setup
if errorlevel 1 (
  echo [warn] setup reported problems - see above.
)
echo.
echo Done. Start the tool with start.bat
if not defined NPA_NOPAUSE pause
exit /b 0

:fail
echo.
echo [ERROR] Installation failed - see the messages above.
if not defined NPA_NOPAUSE pause
exit /b 1
