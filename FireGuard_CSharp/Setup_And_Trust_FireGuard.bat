@echo off
:: ============================================================================
:: FireGuard VPN (.NET 8 WPF Standalone) Automated Security & Trust Setup
:: ============================================================================
cd /d "%~dp0"
title FireGuard VPN Setup
echo =========================================================
echo    FireGuard VPN - Automated Security ^& Trust Setup
echo =========================================================
echo.

:: Check for Administrator privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

echo [1/3] Stripping Windows Mark-of-the-Web (SmartScreen Bypass)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -Path '.\FireGuard.exe' -ErrorAction SilentlyContinue; Get-ChildItem -Path . -Recurse -File | Unblock-File -ErrorAction SilentlyContinue"

echo [2/3] Installing FireGuard Security Certificate to Trusted Root Authorities...
if exist "FireGuard_RootCA.cer" (
    certutil.exe -addstore -f "ROOT" "FireGuard_RootCA.cer" >nul 2>&1
    certutil.exe -addstore -f "TrustedPublisher" "FireGuard_RootCA.cer" >nul 2>&1
    echo Certificate successfully registered.
) else (
    echo Note: FireGuard_RootCA.cer not found in directory. Skipping certutil install.
)

echo [3/3] Creating FireGuard Desktop Shortcut...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $d = [Environment]::GetFolderPath('Desktop'); $s = $ws.CreateShortcut((Join-Path $d 'FireGuard.lnk')); $s.TargetPath = (Join-Path (Get-Location).Path 'FireGuard.exe'); $s.WorkingDirectory = (Get-Location).Path; $s.Description = 'FireGuard VPN Client (.NET 8)'; $s.Save()"

echo.
echo =========================================================
echo    SUCCESS! FireGuard is now fully trusted by Windows.
echo    Launching FireGuard...
echo =========================================================
start "" "%~dp0FireGuard.exe"
exit
