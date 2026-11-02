@echo off
setlocal
title Aegis Swarm
cd /d "%~dp0"

set "API_PY=%~dp0backend\.venv\Scripts\python.exe"

rem ---- first-run setup (skipped once everything is installed) ----
if not exist "%API_PY%" (
  echo [setup] Creating the backend virtual environment, first run only...
  python -m venv backend\.venv || exit /b 1
  "%API_PY%" -m pip install --quiet -r backend\requirements.txt || exit /b 1
)
if not exist "frontend\node_modules" (
  echo [setup] Installing frontend dependencies, first run only...
  pushd frontend
  call npm install || exit /b 1
  popd
)

rem ---- backend: runs in its own minimised window ----
netstat -ano | findstr /R /C:":8000 .*LISTENING" >nul
if %errorlevel%==0 (
  echo [api]  Port 8000 is already in use, assuming the backend is already running.
) else (
  echo [api]  Starting the backend on http://127.0.0.1:8000
  start "Aegis Swarm API" /min /d "%~dp0backend" "%API_PY%" -W ignore main.py
)

rem ---- frontend: runs here, press Ctrl+C to stop it ----
netstat -ano | findstr /R /C:":3000 .*LISTENING" >nul
if %errorlevel%==0 (
  echo [web]  Port 3000 is already in use, assuming the frontend is already running.
  echo.
  echo Aegis Swarm is running: open http://localhost:3000
  exit /b 0
)

echo [web]  Starting the frontend on http://localhost:3000
echo.
cd frontend
call npm run dev

rem ---- the frontend has stopped: stop the backend window as well ----
taskkill /FI "WINDOWTITLE eq Aegis Swarm API" /T /F >nul 2>&1
echo Aegis Swarm stopped.
