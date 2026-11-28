#!/bin/bash
# Double-click on macOS (or run ./OPEN_IN_VSCODE.command on Linux). Opens THREATINTEL inside VS Code.
cd "$(dirname "$0")" || exit 1
HERE="$(pwd)"

CODE_BIN="$(command -v code || true)"
for candidate in "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" "/usr/share/code/bin/code" "/snap/bin/code"; do
  if [ -z "$CODE_BIN" ] && [ -x "$candidate" ]; then CODE_BIN="$candidate"; fi
done

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ and run this again."
  read -r -p "Press Enter to close..." _
  exit 1
fi

if [ -n "$CODE_BIN" ]; then
  echo "Opening THREATINTEL in VS Code. The website starts and appears inside VS Code by itself."
  echo "First run installs the libraries and can take a minute or two."
  "$CODE_BIN" --extensionDevelopmentPath="$HERE/vscode-autopreview" "$HERE"
  exit 0
fi

echo "VS Code was not found, so the website will open in your normal browser instead."
echo "Get VS Code at https://code.visualstudio.com/ to see it inside the editor next time."
"$PY" run.py
