#!/bin/sh
# Double-click to open the SiftFetch settings window from this checkout.
# It takes no arguments and passes none on. It uses this checkout's .venv,
# else a python3 or python on PATH that has SiftFetch installed, and runs the
# window in the background so this terminal can close.
here=$(cd "$(dirname "$0")" && pwd -P) || exit 1

for py in "$here/.venv/bin/python" python3 python; do
  if command -v "$py" >/dev/null 2>&1 && "$py" -I -c 'import siftfetch.settings_ui' >/dev/null 2>&1; then
    nohup "$py" -I -m siftfetch.settings_ui >/dev/null 2>&1 &
    exit 0
  fi
done

echo 'SiftFetch Settings could not start.'
echo 'No Python with SiftFetch installed was found.'
echo
echo 'Install Python 3.11 or newer from python.org, then install SiftFetch'
echo 'in this folder once, as SETUP.md and docs/setup/install.md describe.'
echo 'After that, double-click this file again.'
echo
printf 'Press Return to close this window. '
read -r answer
exit 1
