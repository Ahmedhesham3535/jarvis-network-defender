@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\pythonw.exe" (
  echo Run setup.bat first.
  pause
  exit /b 1
)
rem The new SOC command-center HUD. The old window is "Jarvis Classic.bat".
start "" ".venv\Scripts\pythonw.exe" hud.py
