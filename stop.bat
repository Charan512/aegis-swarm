@echo off
rem Stops whatever is listening on the Aegis Swarm ports (backend 8000, frontend 3000).
for %%P in (8000 3000) do (
  for /f "tokens=5" %%I in ('netstat -ano ^| findstr /R /C:":%%P .*LISTENING"') do taskkill /PID %%I /T /F >nul 2>&1
)
echo Aegis Swarm stopped.
