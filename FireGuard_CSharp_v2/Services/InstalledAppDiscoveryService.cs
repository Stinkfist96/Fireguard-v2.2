using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using FireGuard.Models;
using Microsoft.Win32;

namespace FireGuard.Services;

/// <summary>
/// Discovers installed Windows applications and currently running user processes for the App Bypass picker.
/// </summary>
public interface IInstalledAppDiscoveryService
{
    List<BypassAppEntry> DiscoverApps(IEnumerable<string> currentlyBypassedPaths);
    ImageSource? TryExtractIcon(string exePath);
}

/// <summary>
/// Default Windows implementation scanning HKLM/HKCU Uninstall hives, App Paths, and active user processes.
/// </summary>
public sealed class InstalledAppDiscoveryService : IInstalledAppDiscoveryService
{
    private static readonly string[] IgnoredExeNames =
    {
        "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe",
        "taskhostw.exe", "conhost.exe", "dllhost.exe", "runtimebroker.exe",
        "searchindexer.exe", "audiodg.exe", "spoolsv.exe", "ctfmon.exe",
        "unins000.exe", "unins001.exe", "uninstall.exe", "setup.exe", "msiexec.exe",
        "fireguard.exe", "wireguard.exe", "wg.exe"
    };

    private static readonly HashSet<string> IgnoredExeSet = new(IgnoredExeNames, StringComparer.OrdinalIgnoreCase);

    public List<BypassAppEntry> DiscoverApps(IEnumerable<string> currentlyBypassedPaths)
    {
        var bypassedSet = new HashSet<string>(
            currentlyBypassedPaths.Select(BypassAppEntry.NormalizeExePath).Where(p => !string.IsNullOrEmpty(p)),
            StringComparer.OrdinalIgnoreCase);

        // Keyed by normalized ExePath
        var map = new Dictionary<string, BypassAppEntry>(StringComparer.OrdinalIgnoreCase);

        if (OperatingSystem.IsWindows())
        {
            // 1. Scan installed apps from Uninstall + App Paths registry hives
            ScanUninstallKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", map);
            ScanUninstallKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", map);
            ScanUninstallKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", map);
            ScanAppPathsKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", map);
            ScanAppPathsKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", map);

            // 2. Scan currently running user processes (merges IsRunning=true onto installed entries)
            ScanRunningProcesses(map);
        }

        // 3. Ensure every previously saved bypassed path appears even if not discovered above (Custom)
        foreach (var savedPath in bypassedSet)
        {
            if (map.TryGetValue(savedPath, out var existing))
            {
                existing.IsBypassed = true;
            }
            else
            {
                map[savedPath] = new BypassAppEntry
                {
                    DisplayName = GetFriendlyDisplayName(savedPath, null),
                    ExePath = savedPath,
                    Source = AppDiscoverySource.Custom,
                    IsBypassed = true,
                    IsRunning = false
                };
            }
        }

        foreach (var entry in map.Values)
        {
            if (bypassedSet.Contains(entry.ExePath))
                entry.IsBypassed = true;
        }

        return map.Values
            .OrderByDescending(e => e.IsBypassed)
            .ThenByDescending(e => e.IsRunning)
            .ThenBy(e => e.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static void ScanUninstallKey(RegistryKey root, string subKeyPath, Dictionary<string, BypassAppEntry> map)
    {
        try
        {
            using var key = root.OpenSubKey(subKeyPath);
            if (key == null) return;

            foreach (var subName in key.GetSubKeyNames())
            {
                try
                {
                    using var appKey = key.OpenSubKey(subName);
                    if (appKey == null) continue;

                    var sysComp = appKey.GetValue("SystemComponent");
                    if (sysComp is int sc && sc == 1)
                        continue;

                    var displayName = appKey.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(displayName))
                        continue;

                    var exePath = ExtractExeFromDisplayIcon(appKey.GetValue("DisplayIcon") as string)
                                  ?? FindPrimaryExeInDirectory(appKey.GetValue("InstallLocation") as string, displayName);

                    if (string.IsNullOrEmpty(exePath))
                        continue;

                    var normalized = BypassAppEntry.NormalizeExePath(exePath);
                    if (!IsEligibleAppExe(normalized))
                        continue;

                    if (!map.ContainsKey(normalized))
                    {
                        map[normalized] = new BypassAppEntry
                        {
                            DisplayName = displayName.Trim(),
                            ExePath = normalized,
                            Source = AppDiscoverySource.Installed
                        };
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static void ScanAppPathsKey(RegistryKey root, string subKeyPath, Dictionary<string, BypassAppEntry> map)
    {
        try
        {
            using var key = root.OpenSubKey(subKeyPath);
            if (key == null) return;

            foreach (var subName in key.GetSubKeyNames())
            {
                try
                {
                    using var appKey = key.OpenSubKey(subName);
                    var raw = appKey?.GetValue(null) as string;
                    if (string.IsNullOrWhiteSpace(raw))
                        continue;

                    var normalized = BypassAppEntry.NormalizeExePath(raw);
                    if (!IsEligibleAppExe(normalized))
                        continue;

                    if (!map.ContainsKey(normalized))
                    {
                        map[normalized] = new BypassAppEntry
                        {
                            DisplayName = GetFriendlyDisplayName(normalized, null),
                            ExePath = normalized,
                            Source = AppDiscoverySource.Installed
                        };
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static void ScanRunningProcesses(Dictionary<string, BypassAppEntry> map)
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    uint pid = (uint)proc.Id;
                    var path = ProcessPathHelper.TryGetProcessImagePath(pid, nativeNtFormat: false);
                    if (string.IsNullOrWhiteSpace(path))
                        continue;

                    var normalized = BypassAppEntry.NormalizeExePath(path);
                    if (!IsEligibleAppExe(normalized))
                        continue;

                    // Filter out core C:\Windows\System32 utilities unless already registered
                    if (!string.IsNullOrEmpty(winDir) &&
                        normalized.StartsWith(Path.Combine(winDir, "System32"), StringComparison.OrdinalIgnoreCase) &&
                        !map.ContainsKey(normalized))
                    {
                        continue;
                    }

                    if (map.TryGetValue(normalized, out var existing))
                    {
                        existing.IsRunning = true;
                    }
                    else
                    {
                        map[normalized] = new BypassAppEntry
                        {
                            DisplayName = GetFriendlyDisplayName(normalized, proc.ProcessName),
                            ExePath = normalized,
                            Source = AppDiscoverySource.Running,
                            IsRunning = true
                        };
                    }
                }
                catch { }
                finally
                {
                    try { proc.Dispose(); } catch { }
                }
            }
        }
        catch { }
    }

    internal static string? ExtractExeFromDisplayIcon(string? displayIcon)
    {
        if (string.IsNullOrWhiteSpace(displayIcon))
            return null;

        var raw = displayIcon.Trim();
        // Strip trailing ",0" / ",-101" icon resource index
        int commaIdx = raw.LastIndexOf(',');
        if (commaIdx > 0 && int.TryParse(raw[(commaIdx + 1)..].Trim(), out _))
        {
            raw = raw[..commaIdx].Trim();
        }

        raw = raw.Trim('"');
        if (!raw.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return null;

        return File.Exists(raw) ? raw : null;
    }

    private static string? FindPrimaryExeInDirectory(string? installDir, string displayName)
    {
        if (string.IsNullOrWhiteSpace(installDir))
            return null;

        var cleanDir = installDir.Trim().Trim('"');
        if (!Directory.Exists(cleanDir))
            return null;

        try
        {
            var exes = Directory.GetFiles(cleanDir, "*.exe", SearchOption.TopDirectoryOnly)
                .Where(f => IsEligibleAppExe(f, checkExists: false))
                .ToList();

            if (exes.Count == 0)
                return null;

            // Prefer exe whose name matches part of displayName
            var tokens = displayName.Split(new[] { ' ', '-', '_' }, StringSplitOptions.RemoveEmptyEntries);
            var matched = exes.FirstOrDefault(e =>
            {
                var name = Path.GetFileNameWithoutExtension(e);
                return tokens.Any(t => t.Length >= 3 && name.Contains(t, StringComparison.OrdinalIgnoreCase));
            });

            return matched ?? (exes.Count == 1 ? exes[0] : null);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsEligibleAppExe(string path, bool checkExists = true)
    {
        if (string.IsNullOrWhiteSpace(path) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return false;

        var fn = Path.GetFileName(path);
        if (string.IsNullOrEmpty(fn) || IgnoredExeSet.Contains(fn))
            return false;

        if (fn.Contains("unins", StringComparison.OrdinalIgnoreCase) ||
            fn.StartsWith("crashpad", StringComparison.OrdinalIgnoreCase) ||
            fn.EndsWith("installer.exe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return !checkExists || File.Exists(path);
    }

    private static string GetFriendlyDisplayName(string exePath, string? fallbackProcessName)
    {
        try
        {
            if (File.Exists(exePath))
            {
                var vi = FileVersionInfo.GetVersionInfo(exePath);
                if (!string.IsNullOrWhiteSpace(vi.ProductName) && vi.ProductName.Length <= 64)
                    return vi.ProductName.Trim();
                if (!string.IsNullOrWhiteSpace(vi.FileDescription) && vi.FileDescription.Length <= 64)
                    return vi.FileDescription.Trim();
            }
        }
        catch { }

        return !string.IsNullOrWhiteSpace(fallbackProcessName)
            ? fallbackProcessName
            : Path.GetFileNameWithoutExtension(exePath);
    }

    public ImageSource? TryExtractIcon(string exePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        try
        {
            using var icon = Icon.ExtractAssociatedIcon(exePath);
            if (icon == null)
                return null;

            var bmp = Imaging.CreateBitmapSourceFromHIcon(
                icon.Handle,
                Int32Rect.Empty,
                BitmapSizeOptions.FromWidthAndHeight(20, 20));
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }
}
