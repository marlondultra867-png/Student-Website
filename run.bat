@echo off
setlocal
cd /d "%~dp0"
set "PYTHON_LAUNCHER=%LOCALAPPDATA%\Programs\Python\Launcher\py.exe"
if exist "%PYTHON_LAUNCHER%" (
  "%PYTHON_LAUNCHER%" -3 server.py
) else (
  python server.py
)
if errorlevel 1 (
  echo.
  echo The grade management server stopped unexpectedly.
  pause
)