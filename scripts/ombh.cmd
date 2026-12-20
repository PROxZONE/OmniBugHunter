@echo off
rem Windows cmd launcher for OmniBugHunter. Works from any directory.
setlocal
set "ROOT=%~dp0.."
set "PY="
if exist "%ROOT%\.venv\Scripts\python.exe" set "PY=%ROOT%\.venv\Scripts\python.exe"
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo ombh: Python 3.10+ not found 1>&2
  exit /b 127
)
set "PYTHONPATH=%ROOT%;%PYTHONPATH%"
"%PY%" -m ombh %*
exit /b %ERRORLEVEL%
