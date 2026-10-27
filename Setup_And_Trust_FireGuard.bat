@echo off
:: Batch script to trust certificate, unblock Mark-of-the-Web, and run FireGuard
cd /d "%~dp0"
title FireGuard VPN Setup
echo =========================================================
echo    FireGuard VPN - Automated Security & Trust Setup
echo =========================================================
echo.

:: Check for Administrator privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

echo [1/3] Stripping Windows Mark-of-the-Web (Bypassing SmartScreen)...
powershell -NoProfile -Command "Unblock-File -Path '.\FireGuard.exe' -ErrorAction SilentlyContinue; Get-ChildItem -Recurse | Unblock-File -ErrorAction SilentlyContinue"

echo [2/3] Installing FireGuard Security Certificate to Trusted Root Authorities...
certutil.exe -addstore -f "ROOT" "FireGuard_RootCA.cer" >nul 2>&1
certutil.exe -addstore -f "TrustedPublisher" "FireGuard_RootCA.cer" >nul 2>&1

echo [3/3] Creating FireGuard Desktop Shortcut...
powershell -NoProfile -Command "$Wsh = New-Object -ComObject WScript.Shell; $d = [Environment]::GetFolderPath('Desktop'); $s = $Wsh.CreateShortcut(\"$d\FireGuard.lnk\"); $s.TargetPath = '%~dp0FireGuard.exe'; $s.WorkingDirectory = '%~dp0'; $s.Description = 'FireGuard VPN Client'; $s.Save()"

echo.
echo =========================================================
echo    SUCCESS! FireGuard is now fully trusted by Windows.
echo    Launching FireGuard...
echo =========================================================
start "" "%~dp0FireGuard.exe"
exit
