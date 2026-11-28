@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title THREATINTEL - opening in VS Code

set "CODE_CMD="
where code >nul 2>&1 && set "CODE_CMD=code"
if not defined CODE_CMD if exist "%LocalAppData%\Programs\Microsoft VS Code\bin\code.cmd" set "CODE_CMD=%LocalAppData%\Programs\Microsoft VS Code\bin\code.cmd"
if not defined CODE_CMD if exist "%ProgramFiles%\Microsoft VS Code\bin\code.cmd" set "CODE_CMD=%ProgramFiles%\Microsoft VS Code\bin\code.cmd"
if not defined CODE_CMD if exist "%ProgramFiles(x86)%\Microsoft VS Code\bin\code.cmd" set "CODE_CMD=%ProgramFiles(x86)%\Microsoft VS Code\bin\code.cmd"

set "PY="
where py >nul 2>&1 && set "PY=py -3"
if not defined PY (where python >nul 2>&1 && set "PY=python")
if not defined PY (
  echo.
  echo   Python 3.10 or newer was not found.
  echo   Install it from https://www.python.org/downloads/  ^(tick "Add python.exe to PATH"^), then double-click this file again.
  echo.
  start "" "https://www.python.org/downloads/"
  pause
  exit /b 1
)

if defined CODE_CMD (
  echo.
  echo   Opening THREATINTEL in VS Code. The website starts and appears inside VS Code by itself.
  echo   First run installs the libraries and can take a minute or two.
  echo.
  call "%CODE_CMD%" --extensionDevelopmentPath="%~dp0vscode-autopreview" "%~dp0."
  exit /b 0
)

echo.
echo   VS Code was not found, so the website will open in your normal browser instead.
echo   Get VS Code at https://code.visualstudio.com/ to see it inside the editor next time.
echo.
%PY% run.py
pause
