@echo off
rem Double-click to open the SiftFetch settings window from this checkout.
rem It takes no arguments and passes none on. It uses this checkout's .venv,
rem else a python on PATH that has SiftFetch installed, and runs the windowless
rem pythonw so no console stays open.
setlocal
set "HERE=%~dp0"

"%HERE%.venv\Scripts\python.exe" -I -c "import siftfetch.settings_ui" >nul 2>&1
if not errorlevel 1 if exist "%HERE%.venv\Scripts\pythonw.exe" (
  start "" "%HERE%.venv\Scripts\pythonw.exe" -I -m siftfetch.settings_ui
  exit /b 0
)

for /f "delims=" %%P in ('where python 2^>nul') do (
  if exist "%%~dpPpythonw.exe" (
    "%%~dpPpython.exe" -I -c "import siftfetch.settings_ui" >nul 2>&1
    if not errorlevel 1 (
      start "" "%%~dpPpythonw.exe" -I -m siftfetch.settings_ui
      exit /b 0
    )
  )
)

echo SiftFetch Settings could not start.
echo No Python with SiftFetch installed was found.
echo.
echo Install Python 3.11 or newer from python.org, then install SiftFetch
echo in this folder once, as SETUP.md and docs\setup\install.md describe.
echo After that, double-click this file again.
echo.
pause
exit /b 1
