@echo off
setlocal EnableExtensions
title FireGuard Lite 2.2 Setup

set "FG_SCRIPT=%~f0"
set "FG_SRC=%~dp0"
if "%FG_SRC:~-1%"=="\" set "FG_SRC=%FG_SRC:~0,-1%"
cd /d "%~dp0"

if not exist "%FG_SRC%\FireGuard.exe" (
    echo ERROR: FireGuard.exe was not found next to this setup script.
    echo Please extract the zip archive to a folder first, then run Setup_FireGuard.bat again.
    echo.
    pause
    exit /b 1
)

:: Request Administrator privileges if not already elevated
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath $env:FG_SCRIPT -Verb RunAs"
    exit /b %errorlevel%
)

setlocal EnableDelayedExpansion

echo =========================================================
echo    FireGuard Lite 2.2 - Install / Update
echo =========================================================
echo.

:: ------------------------------------------------------------------
:: [1/4] Check Microsoft .NET Desktop Runtime 8.0 or newer (x64)
:: ------------------------------------------------------------------
echo [1/4] Checking Microsoft .NET Desktop Runtime 8.0 or newer ^(x64^)...
set "DOTNET_VER="
call :FindDotNetRuntime

if defined DOTNET_VER (
    echo   Found compatible .NET Desktop Runtime !DOTNET_VER! ^(x64^).
) else (
    echo   Compatible .NET Desktop Runtime ^(8.0+ x64^) was not found.
    where winget >nul 2>&1
    if !errorlevel! equ 0 (
        echo   Installing Microsoft .NET 8 Desktop Runtime ^(x64^) via winget...
        winget install --id Microsoft.DotNet.DesktopRuntime.8 --exact --source winget --accept-package-agreements --accept-source-agreements
        call :FindDotNetRuntime
    )
    if defined DOTNET_VER (
        echo   .NET Desktop Runtime !DOTNET_VER! ^(x64^) installed successfully.
    ) else (
        echo   Automatic .NET runtime install did not complete.
        echo   Opening the official Microsoft .NET 8 download page...
        echo   Please install "Windows Desktop Runtime 8.x (x64)" to run FireGuard.
        start "" "https://dotnet.microsoft.com/en-us/download/dotnet/8.0"
    )
)
echo.

:: ------------------------------------------------------------------
:: [2/4] Detect existing FireGuard installation
:: ------------------------------------------------------------------
echo [2/4] Checking for existing FireGuard installation...
set "USER_DESKTOP="
set "PUBLIC_DESKTOP="
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "[Environment]::GetFolderPath('Desktop')" 2^>nul`) do set "USER_DESKTOP=%%P"
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "[Environment]::GetFolderPath('CommonDesktopDirectory')" 2^>nul`) do set "PUBLIC_DESKTOP=%%P"
if not defined USER_DESKTOP set "USER_DESKTOP=%USERPROFILE%\Desktop"

set "TEMP_DIR=%TEMP%"
if "!TEMP_DIR:~-1!"=="\" set "TEMP_DIR=!TEMP_DIR:~0,-1!"

set "EXISTING_EXE="

:: 1. Running FireGuard process
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "$p = Get-Process -Name FireGuard -ErrorAction SilentlyContinue | Select-Object -First 1; if ($p) { try { $p.MainModule.FileName } catch {} }" 2^>nul`) do (
    if not defined EXISTING_EXE call :TryCandidate "%%P"
)

:: 2. Existing FireGuardAutoStart scheduled task
if not defined EXISTING_EXE (
    for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "try { $x = [xml](schtasks /Query /TN 'FireGuardAutoStart' /XML 2>$null); $c = $x.Task.Actions.Exec.Command; if ($c) { $c.Trim().Trim([char]34) } } catch {}" 2^>nul`) do (
        if not defined EXISTING_EXE call :TryCandidate "%%P"
    )
)

:: 3. Existing Desktop shortcuts (FireGuard.lnk or legacy FireGuard Lite.lnk)
if not defined EXISTING_EXE call :CheckDesktopShortcuts "!USER_DESKTOP!"
if not defined EXISTING_EXE if defined PUBLIC_DESKTOP call :CheckDesktopShortcuts "!PUBLIC_DESKTOP!"

:: 4. Standard install directories
if not defined EXISTING_EXE if defined ProgramFiles call :TryCandidate "!ProgramFiles!\FireGuard\FireGuard.exe"
if not defined EXISTING_EXE if defined LOCALAPPDATA call :TryCandidate "!LOCALAPPDATA!\FireGuard\FireGuard.exe"

set "IS_UPDATE=0"
if defined EXISTING_EXE (
    set "IS_UPDATE=1"
    for %%F in ("!EXISTING_EXE!") do set "TARGET_DIR=%%~dpF"
    if "!TARGET_DIR:~-1!"=="\" set "TARGET_DIR=!TARGET_DIR:~0,-1!"
    echo   Found existing FireGuard at: !TARGET_DIR!
) else (
    echo "!FG_SRC!"| findstr /I /C:"!TEMP_DIR!\" >nul
    if !errorlevel! equ 0 (
        set "TARGET_DIR=%LOCALAPPDATA%\FireGuard"
    ) else (
        set "TARGET_DIR=!FG_SRC!"
    )
    echo   Fresh installation target: !TARGET_DIR!
)
echo.

:: ------------------------------------------------------------------
:: [3/4] Update / place FireGuard.exe (preserving active VPN tunnels)
:: ------------------------------------------------------------------
echo [3/4] Preparing FireGuard binary...

tasklist /FI "IMAGENAME eq FireGuard.exe" 2>nul | find /I "FireGuard.exe" >nul
if !errorlevel! equ 0 (
    echo   Closing running FireGuard app for update ^(active VPN tunnels stay connected^)...
    taskkill /F /IM FireGuard.exe >nul 2>&1
    for /L %%I in (1,1,15) do (
        tasklist /FI "IMAGENAME eq FireGuard.exe" 2>nul | find /I "FireGuard.exe" >nul
        if !errorlevel! neq 0 goto :AppStopped
        timeout /t 1 /nobreak >nul
    )
)
:AppStopped

set "TARGET_EXE=!TARGET_DIR!\FireGuard.exe"

if /I not "!FG_SRC!"=="!TARGET_DIR!" (
    if not exist "!TARGET_DIR!" mkdir "!TARGET_DIR!"

    :: Remove existing binary first so NTFS always uses exact "FireGuard.exe" casing
    set "COPIED=0"
    for /L %%A in (1,1,6) do (
        if !COPIED! equ 0 (
            if exist "!TARGET_EXE!" del /F /Q "!TARGET_EXE!" >nul 2>&1
            copy /Y "!FG_SRC!\FireGuard.exe" "!TARGET_EXE!" >nul 2>&1
            if !errorlevel! equ 0 (
                call :CompareSize "!FG_SRC!\FireGuard.exe" "!TARGET_EXE!"
                if !SIZE_MATCH! equ 1 set "COPIED=1"
            )
            if !COPIED! equ 0 timeout /t 1 /nobreak >nul
        )
    )

    if !COPIED! neq 1 (
        echo   ERROR: Could not copy FireGuard.exe to !TARGET_DIR!
        echo   Make sure FireGuard is closed and try again.
        echo.
        pause
        exit /b 1
    )

    :: Clean any stale loose .NET runtime/host files so single-file exe resolves shared runtime cleanly
    for %%S in (hostfxr.dll hostpolicy.dll coreclr.dll FireGuard.runtimeconfig.json FireGuard.deps.json) do (
        if exist "!TARGET_DIR!\%%S" del /F /Q "!TARGET_DIR!\%%S" >nul 2>&1
    )

    echo   Updated FireGuard.exe in: !TARGET_DIR!
) else (
    :: Normalize filename casing if previously lowercase (e.g. fireguard.exe)
    ren "!TARGET_EXE!" "FireGuard.exe" >nul 2>&1
    echo   FireGuard.exe is already in target folder: !TARGET_DIR!
)
echo.

:: ------------------------------------------------------------------
:: [4/4] Create/Update Desktop Shortcut (always named "FireGuard")
:: ------------------------------------------------------------------
echo [4/4] Updating FireGuard Desktop Shortcut...

:: Remove legacy "FireGuard Lite.lnk" and any existing "FireGuard.lnk" (fixes NTFS lowercase casing)
if exist "!USER_DESKTOP!\FireGuard Lite.lnk" del /F /Q "!USER_DESKTOP!\FireGuard Lite.lnk" >nul 2>&1
if exist "!USER_DESKTOP!\FireGuard.lnk" del /F /Q "!USER_DESKTOP!\FireGuard.lnk" >nul 2>&1
if defined PUBLIC_DESKTOP (
    if exist "!PUBLIC_DESKTOP!\FireGuard Lite.lnk" del /F /Q "!PUBLIC_DESKTOP!\FireGuard Lite.lnk" >nul 2>&1
)

set "FG_LNK=!USER_DESKTOP!\FireGuard.lnk"
set "FG_TARGET_EXE=!TARGET_EXE!"
set "FG_TARGET_DIR=!TARGET_DIR!"
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut($env:FG_LNK); $sc.TargetPath = $env:FG_TARGET_EXE; $sc.WorkingDirectory = $env:FG_TARGET_DIR; $sc.Description = 'FireGuard VPN Client 2.2'; $sc.Save()"

echo.
echo =========================================================
if "!IS_UPDATE!"=="1" (
    echo    SUCCESS! FireGuard Lite 2.2 has been updated in-place.
) else (
    echo    SUCCESS! FireGuard Lite 2.2 is installed and ready.
)
if defined DOTNET_VER (
    echo    Launching FireGuard...
    echo =========================================================
    start "" /D "!TARGET_DIR!" "!TARGET_EXE!"
) else (
    echo    Install .NET 8 Desktop Runtime ^(x64^), then launch FireGuard
    echo    from the Desktop shortcut.
    echo =========================================================
    echo.
    pause
)
exit /b 0

:: ==================================================================
:: Subroutines
:: ==================================================================

:FindDotNetRuntime
if defined DOTNET_ROOT call :CheckDotNetRoot "!DOTNET_ROOT!"
if not defined DOTNET_VER if defined ProgramFiles call :CheckDotNetRoot "!ProgramFiles!\dotnet"
if not defined DOTNET_VER call :CheckDotNetRoot "C:\Program Files\dotnet"
if not defined DOTNET_VER call :CheckDotNetCli
exit /b 0

:CheckDotNetRoot
set "_SHARED=%~1\shared\Microsoft.WindowsDesktop.App"
if not exist "!_SHARED!" exit /b 0
for /f "delims=" %%D in ('dir /b /ad "!_SHARED!" 2^>nul') do (
    for /f "tokens=1 delims=." %%M in ("%%D") do (
        set "_MAJ=%%M"
        set "_NONNUM="
        for /f "delims=0123456789" %%X in ("!_MAJ!") do set "_NONNUM=1"
        if not defined _NONNUM (
            if !_MAJ! GEQ 8 set "DOTNET_VER=%%D"
        )
    )
)
exit /b 0

:CheckDotNetCli
where dotnet >nul 2>&1
if errorlevel 1 exit /b 0
for /f "tokens=1,2" %%A in ('dotnet --list-runtimes 2^>nul') do (
    if /I "%%A"=="Microsoft.WindowsDesktop.App" (
        for /f "tokens=1 delims=." %%M in ("%%B") do (
            set "_MAJ=%%M"
            set "_NONNUM="
            for /f "delims=0123456789" %%X in ("!_MAJ!") do set "_NONNUM=1"
            if not defined _NONNUM (
                if !_MAJ! GEQ 8 set "DOTNET_VER=%%B"
            )
        )
    )
)
exit /b 0

:CheckDesktopShortcuts
set "_DSK=%~1"
if not defined _DSK exit /b 0
for %%N in ("FireGuard.lnk" "FireGuard Lite.lnk") do (
    if not defined EXISTING_EXE (
        if exist "!_DSK!\%%~N" (
            set "FG_CHK_LNK=!_DSK!\%%~N"
            for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "try { (New-Object -ComObject WScript.Shell).CreateShortcut($env:FG_CHK_LNK).TargetPath } catch {}" 2^>nul`) do (
                if not defined EXISTING_EXE call :TryCandidate "%%T"
            )
        )
    )
)
exit /b 0

:TryCandidate
set "_CAND=%~1"
if not defined _CAND exit /b 0
for %%F in ("!_CAND!") do (
    set "_LEAF=%%~nxF"
    set "_FULL=%%~fF"
)
if /I not "!_LEAF!"=="FireGuard.exe" exit /b 0
if not exist "!_FULL!" exit /b 0
echo "!_FULL!"| findstr /I /C:"!TEMP_DIR!\" >nul
if !errorlevel! equ 0 exit /b 0
echo "!_FULL!"| findstr /I /R "\\bin\\Debug\\ \\bin\\Release\\ \\obj\\" >nul
if !errorlevel! equ 0 exit /b 0
set "EXISTING_EXE=!_FULL!"
exit /b 0

:CompareSize
set "SIZE_MATCH=0"
set "_S1="
set "_S2="
for %%A in ("%~1") do set "_S1=%%~zA"
for %%B in ("%~2") do set "_S2=%%~zB"
if defined _S1 if "!_S1!"=="!_S2!" set "SIZE_MATCH=1"
exit /b 0
