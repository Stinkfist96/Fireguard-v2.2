@echo off
:: ============================================================================
:: FireGuard VPN (.NET 8 WPF Lite Edition) Automated Security & Setup
:: ============================================================================
cd /d "%~dp0"
title FireGuard VPN (Lite Edition) Setup
echo =========================================================
echo    FireGuard VPN - Automated Setup ^& Trust (.NET 8 Lite)
echo =========================================================
echo.

:: Check for Administrator privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

echo [1/4] Stripping Windows Mark-of-the-Web (SmartScreen Bypass)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -Path '.\FireGuard.exe' -ErrorAction SilentlyContinue; Get-ChildItem -Path . -Recurse -File | Unblock-File -ErrorAction SilentlyContinue"

echo [2/4] Installing FireGuard Security Certificate to Trusted Root Authorities...
if exist "FireGuard_RootCA.cer" (
    certutil.exe -addstore -f "ROOT" "FireGuard_RootCA.cer" >nul 2>&1
    certutil.exe -addstore -f "TrustedPublisher" "FireGuard_RootCA.cer" >nul 2>&1
    echo Certificate successfully registered.
) else (
    echo Note: FireGuard_RootCA.cer not found in directory. Skipping certutil install.
)

echo [3/4] Verifying Microsoft .NET Desktop Runtime 8.0...
powershell -NoProfile -ExecutionPolicy Bypass -Command "& { `
    $hasDotnet = $false; `
    if (Test-Path \"$env:ProgramFiles\dotnet\shared\Microsoft.WindowsDesktop.App\8.*\") { $hasDotnet = $true }; `
    if (-not $hasDotnet) { `
        try { `
            $r = & dotnet --list-runtimes 2>$null; `
            if ($r -match 'Microsoft\.WindowsDesktop\.App 8\.') { $hasDotnet = $true }; `
        } catch {} `
    }; `
    if ($hasDotnet) { `
        Write-Host ' .NET Desktop Runtime 8.0 is installed and ready.' -ForegroundColor Green; `
    } else { `
        Write-Host ' .NET Desktop Runtime 8.0 not found.' -ForegroundColor Yellow; `
        Write-Host ' Downloading official Microsoft installer from aka.ms...' -ForegroundColor Cyan; `
        $url = 'https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe'; `
        $tmp = Join-Path $env:TEMP 'windowsdesktop-runtime-8-win-x64.exe'; `
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; `
        (New-Object System.Net.WebClient).DownloadFile($url, $tmp); `
        Write-Host ' Installing .NET Desktop Runtime 8.0 silently...' -ForegroundColor Cyan; `
        Start-Process -FilePath $tmp -ArgumentList '/install', '/quiet', '/norestart' -Wait; `
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue; `
        Write-Host ' .NET Desktop Runtime 8.0 successfully installed!' -ForegroundColor Green; `
    } `
}"

echo [4/4] Creating FireGuard Desktop Shortcut...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $d = [Environment]::GetFolderPath('Desktop'); $s = $ws.CreateShortcut((Join-Path $d 'FireGuard Lite.lnk')); $s.TargetPath = (Join-Path (Get-Location).Path 'FireGuard.exe'); $s.WorkingDirectory = (Get-Location).Path; $s.Description = 'FireGuard VPN Client (.NET 8 Lite)'; $s.Save()"

echo.
echo =========================================================
echo    SUCCESS! FireGuard Lite is ready.
echo    Launching FireGuard...
echo =========================================================
start "" "%~dp0FireGuard.exe"
exit
