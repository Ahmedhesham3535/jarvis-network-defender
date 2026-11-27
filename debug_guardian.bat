@echo off
title Jarvis - Guardian diagnostic
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run setup.bat first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" tools\sniff_debug.py 60
pause
