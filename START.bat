@echo off
setlocal
cd /d "%~dp0"
title PhishTrap AI
echo ==== PhishTrap AI launcher ====
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY where python >nul 2>nul && set PY=python
if not defined PY goto nopython
%PY% -c "import sys; sys.exit(0 if sys.version_info[:2] >= (3,10) else 1)"
if errorlevel 1 goto oldpython
if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment, first run only...
  %PY% -m venv .venv
  if errorlevel 1 goto fail
)
call .venv\Scripts\activate.bat
python -c "import flask, reportlab" >nul 2>nul
if errorlevel 1 (
  echo Installing dependencies, needs internet, first run only...
  python -m pip install --disable-pip-version-check -r requirements.txt
  if errorlevel 1 goto fail
)
echo Starting server. Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.
start "" http://127.0.0.1:5000
python app.py
pause
exit /b 0
:nopython
echo ERROR: Python was not found. Install Python 3.10 or newer from https://www.python.org/downloads/
echo and tick "Add python.exe to PATH" during setup. Then run START.bat again.
pause
exit /b 1
:oldpython
echo ERROR: Python 3.10 or newer is required. Please upgrade Python.
pause
exit /b 1
:fail
echo ERROR: Setup failed. Check your internet connection and the messages above.
pause
exit /b 1
