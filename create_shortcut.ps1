$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
if (-not $AppDir) { $AppDir = Get-Location }

$WshShell = New-Object -ComObject WScript.Shell
$DesktopPath = [System.Environment]::GetFolderPath('Desktop')
$ShortcutPath = Join-Path $DesktopPath "FireGuard.lnk"

# Remove existing shortcut first to clear any cached handles
if (Test-Path $ShortcutPath) {
    Remove-Item -Path $ShortcutPath -Force -ErrorAction SilentlyContinue
}

$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = Join-Path $AppDir "run.bat"
$Shortcut.WorkingDirectory = $AppDir
$Shortcut.Description = "FireGuard VPN Client"

$IcoPath = Join-Path $AppDir "ui\assets\fireguard_v2.ico"
if (Test-Path $IcoPath) {
    $Shortcut.IconLocation = "$IcoPath,0"
}

$Shortcut.Save()
Write-Output "Created desktop shortcut: $ShortcutPath"

# Trigger Windows Shell icon refresh (SHCNE_ASSOCCHANGED = 0x08000000, SHCNF_IDLIST = 0)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class ShellHelper {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int wEventId, int uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@
[ShellHelper]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
Write-Output "Windows shell icon cache refresh signaled."
