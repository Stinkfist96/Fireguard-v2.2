@echo off
setlocal enabledelayedexpansion
title FireGuard
cd /d "%~dp0"

:: 1. Enforce Administrator Privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting Administrator privileges for WireGuard and routing operations...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b
)

:: 2. Find Python in standard PATH or common installation locations
set "PY_BIN="
where python >nul 2>&1 && set "PY_BIN=python"
if not defined PY_BIN (
    where py >nul 2>&1 && set "PY_BIN=py"
)
if not defined PY_BIN (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%~D\python.exe" set "PY_BIN=%%~D\python.exe"
    )
)
if not defined PY_BIN (
    for /d %%D in ("%ProgramFiles%\Python3*") do (
        if exist "%%~D\python.exe" set "PY_BIN=%%~D\python.exe"
    )
)

if not defined PY_BIN (
    echo [ERROR] Python was not found on your system!
    echo Please install Python 3.10+ from https://www.python.org/ or the Microsoft Store.
    echo Ensure "Add Python to PATH" is checked during installation.
    pause
    exit /b 1
)

:: 3. Launch FireGuard
"%PY_BIN%" main.py %*

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] FireGuard exited with code: %errorlevel%
    echo If missing dependencies, run: pip install -r requirements.txt
    pause
)
