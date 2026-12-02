@echo off
title BADER Store
cd /d "%~dp0"
echo ==========================================
echo   BADER Store - one site, all devices
echo ==========================================
echo.
where node >nul 2>nul
if %errorlevel% neq 0 (
  echo [ERROR] Node.js not installed.
  echo Download it from https://nodejs.org then run this file again.
  pause
  exit /b 1
)
echo Starting server... keep this window open.
echo Close this window = stop the site.
echo.
node bader-server.js
pause
