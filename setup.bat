@echo off
title Jarvis setup
cd /d "%~dp0"
echo [Jarvis] Setting up... (details are saved in setup.log)
echo === Jarvis setup %date% %time% === > setup.log

rem --- Find a real Python 3 (the "py" launcher first, then "python") ---
set "PY="
rem Prefer Python 3.14 (all Jarvis packages support it), then any Python 3
py -3.14 --version >> setup.log 2>&1
if not errorlevel 1 set "PY=py -3.14"
if not defined PY (
  py -3 --version >> setup.log 2>&1
  if not errorlevel 1 set "PY=py -3"
)
if not defined PY (
  python --version >> setup.log 2>&1
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo.
  echo [Jarvis] Python 3 was not found on this laptop.
  echo Install it from https://www.python.org/downloads/
  echo IMPORTANT: tick "Add python.exe to PATH" in the installer, then run setup.bat again.
  echo PYTHON NOT FOUND >> setup.log
  pause
  exit /b 1
)
echo [Jarvis] Using: %PY%
%PY% --version

rem --- Create the virtual environment ---
if not exist ".venv\Scripts\python.exe" (
  echo [Jarvis] Creating virtual environment...
  %PY% -m venv .venv >> setup.log 2>&1
)
if not exist ".venv\Scripts\python.exe" (
  echo [Jarvis] Could not create the virtual environment. See setup.log
  pause
  exit /b 1
)

rem --- Install packages ---
echo [Jarvis] Installing packages (about 1-2 minutes)...
".venv\Scripts\python.exe" -m pip install --upgrade pip >> setup.log 2>&1
".venv\Scripts\python.exe" -m pip install -r requirements.txt >> setup.log 2>&1
if errorlevel 1 (
  echo [Jarvis] Installing packages failed. Check your internet connection. Details in setup.log
  pause
  exit /b 1
)

rem --- Optional: neural voice engine (Piper). Jarvis falls back to the Windows voice without it ---
echo [Jarvis] Installing the neural voice engine (optional)...
".venv\Scripts\python.exe" -m pip install piper-tts >> setup.log 2>&1
if errorlevel 1 (
  echo [Jarvis] Neural voice could not be installed - Jarvis will use the Windows voice.
) else (
  echo [Jarvis] Neural voice engine installed.
)

rem --- Self-tests ---
echo [Jarvis] Running self-tests...
".venv\Scripts\python.exe" -m unittest discover tests >> setup.log 2>&1
if errorlevel 1 (
  echo [Jarvis] Some self-tests failed. Details in setup.log
) else (
  echo [Jarvis] Self-tests passed.
)
echo.
echo [Jarvis] Setup complete. Double-click Jarvis.bat to start Jarvis.
echo SETUP COMPLETE >> setup.log
pause
