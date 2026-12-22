@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
rem AI Skills Supply-Chain Security Scanner v1.0.1 (LeaderboardCoup / skills.sh Guard)
rem Pure ASCII + CRLF. Double-click to scan your PC (read-only, zero secrets read, zero network).

where node >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js is required to run this scanner. Install Node.js 18+ from https://nodejs.org/
  pause
  exit /b 1
)

node "%~dp0scan-ai-skills.mjs"
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
  echo [OK] Scan completed with no critical/high threats found.
) else if "%RC%"=="2" (
  echo [PARTIAL/UNKNOWN] Scan could not complete all checks (exit code 2). Review warnings above!
) else (
  echo [ALERT] Potential security findings detected (exit code %RC%). Review messages above!
)
pause
exit /b %RC%
