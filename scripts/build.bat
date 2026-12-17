@echo off
rem Build, lint and test tor-control-panel-rs with live output (see build.ps1).
rem   target\build-summary.txt   step results and times
rem   target\build-deny.log / build-clippy.log / build-test.log / build-release.log
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1"
set RC=%ERRORLEVEL%
echo.
if "%RC%"=="0" (echo All steps passed.) else (echo %RC% step^(s^) failed. See target\build-*.log)
timeout /t 15 >nul
exit /b %RC%
