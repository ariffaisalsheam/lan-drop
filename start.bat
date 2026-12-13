@echo off
title LAN DROP - Local File Share (Up to 1 GB)
cd /d "%~dp0"

where node >nul 2>nul
if %errorlevel% neq 0 (
  echo Node.js was not found in PATH. Please install Node.js 18+ from https://nodejs.org/
  pause
  exit /b 1
)

echo Starting LAN DROP server...
start "" /b cmd /c "timeout /t 1 /nobreak >nul & start http://localhost:3000"
node server.js %*
pause
