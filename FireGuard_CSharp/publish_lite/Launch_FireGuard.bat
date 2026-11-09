@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "& { `
    $hasDotnet = $false; `
    if (Test-Path \"$env:ProgramFiles\dotnet\shared\Microsoft.WindowsDesktop.App\8.*\") { $hasDotnet = $true }; `
    if (-not $hasDotnet) { `
        try { `
            $r = & dotnet --list-runtimes 2>$null; `
            if ($r -match 'Microsoft\.WindowsDesktop\.App 8\.') { $hasDotnet = $true }; `
        } catch {} `
    }; `
    if (-not $hasDotnet) { `
        Write-Host 'Microsoft .NET Desktop Runtime 8.0 is required.' -ForegroundColor Yellow; `
        Write-Host 'Downloading installer from Microsoft...' -ForegroundColor Cyan; `
        $url = 'https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe'; `
        $tmp = Join-Path $env:TEMP 'windowsdesktop-runtime-8-win-x64.exe'; `
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; `
        (New-Object System.Net.WebClient).DownloadFile($url, $tmp); `
        Write-Host 'Installing runtime (Administrator confirmation may be requested)...' -ForegroundColor Cyan; `
        Start-Process -FilePath $tmp -ArgumentList '/install', '/passive', '/norestart' -Wait; `
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue; `
    } `
}"
start "" "%~dp0FireGuard.exe"
exit
