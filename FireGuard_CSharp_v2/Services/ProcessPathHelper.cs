using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace FireGuard.Services;

/// <summary>
/// Record representing a running process snapshot for kernel split-tunnel driver registration.
/// </summary>
public sealed record ProcessSnapshotEntry(
    uint ProcessId,
    uint ParentProcessId,
    string NtDevicePath
);

/// <summary>
/// Helpers for translating Win32 executable paths to kernel NT device paths (\Device\HarddiskVolumeX\...),
/// expanding auto-updating Squirrel/WindowsApps paths (BP-12), and capturing system process trees.
/// </summary>
public static class ProcessPathHelper
{
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint FILE_SHARE_DELETE = 0x00000004;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint VOLUME_NAME_NT = 0x2;

    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint PROCESS_NAME_NATIVE = 0x00000001;

    private static readonly Regex SquirrelVersionRegex = new(
        @"^(?<root>.+\\)app-\d+\.\d+(?:\.\d+)*(?:-[^\\]+)?\\(?<exe>[^\\]+\.exe)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex WindowsAppsVersionRegex = new(
        @"^(?<root>.+\\WindowsApps\\)(?<pkgPrefix>[^_\\]+)_\d+\.\d+\.\d+\.\d+_(?<arch>[^_\\]+)_[^\\]+\\(?<relPath>.+\.exe)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        StringBuilder lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDeviceW(
        string lpDeviceName,
        StringBuilder lpTargetPath,
        uint ucchMax);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        StringBuilder lpExeName,
        ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    /// <summary>
    /// Converts a Win32 path (e.g. C:\Program Files\App\app.exe) into a kernel NT device path
    /// (e.g. \Device\HarddiskVolume3\Program Files\App\app.exe).
    /// Resolves symlinks, junctions, and MSIX AppExecutionAlias reparse points when the file exists on disk.
    /// </summary>
    public static string? ToNtDevicePath(string? win32Path)
    {
        if (string.IsNullOrWhiteSpace(win32Path))
            return null;

        var trimmed = win32Path.Trim().Trim('"');
        if (trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            return trimmed;

        if (!OperatingSystem.IsWindows())
            return null;

        string normalized;
        try
        {
            normalized = Path.GetFullPath(Environment.ExpandEnvironmentVariables(trimmed));
        }
        catch
        {
            normalized = trimmed;
        }

        // 1. Prefer GetFinalPathNameByHandleW(VOLUME_NAME_NT) — unwraps symlinks, junctions, and AppExecutionAliases
        if (File.Exists(normalized))
        {
            try
            {
                using var handle = CreateFileW(
                    normalized,
                    0, // metadata-only open; succeeds even on locked/protected binaries
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    IntPtr.Zero);

                if (!handle.IsInvalid)
                {
                    var sb = new StringBuilder(1024);
                    uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, VOLUME_NAME_NT);
                    if (len > 0 && len < sb.Capacity)
                    {
                        var result = sb.ToString();
                        if (result.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                            return result;
                    }
                }
            }
            catch
            {
                // Fall back to QueryDosDeviceW mapping
            }
        }

        // 2. Fallback: map drive letter (e.g. "C:") via QueryDosDeviceW
        return ConvertDriveLetterPathToNtDevicePath(normalized, QueryDosDeviceTarget);
    }

    /// <summary>
    /// Pure helper allowing unit tests to validate Win32 drive-letter to NT device path translation.
    /// </summary>
    internal static string? ConvertDriveLetterPathToNtDevicePath(string win32Path, Func<string, string?> dosDeviceResolver)
    {
        if (string.IsNullOrWhiteSpace(win32Path))
            return null;

        var clean = win32Path.Trim().Trim('"');
        if (clean.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            return clean;

        if (clean.Length >= 3 && char.IsLetter(clean[0]) && clean[1] == ':' && (clean[2] == '\\' || clean[2] == '/'))
        {
            var drive = clean[..2];
            var ntRoot = dosDeviceResolver(drive);
            if (!string.IsNullOrWhiteSpace(ntRoot))
            {
                var rest = clean[2..].Replace('/', '\\');
                return ntRoot.TrimEnd('\\') + rest;
            }
        }

        return null;
    }

    private static string? QueryDosDeviceTarget(string driveLetter)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            var sb = new StringBuilder(512);
            uint ret = QueryDosDeviceW(driveLetter, sb, (uint)sb.Capacity);
            if (ret > 0)
            {
                // QueryDosDevice returns a multi-string; first null-terminated entry is the primary NT device path
                var raw = sb.ToString();
                var nulIdx = raw.IndexOf('\0');
                return nulIdx >= 0 ? raw[..nulIdx] : raw;
            }
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Expands a user-selected Win32 executable path into all matching current executable paths on disk,
    /// handling auto-updating Squirrel/Velopack apps (e.g. Discord\app-1.0.xxxx\Discord.exe + Update.exe)
    /// and versioned Microsoft Store WindowsApps folders (BP-12).
    /// </summary>
    public static List<string> ExpandAutoUpdatingPaths(string win32Path)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(win32Path))
            return results;

        string normalized;
        try
        {
            normalized = Path.GetFullPath(Environment.ExpandEnvironmentVariables(win32Path.Trim().Trim('"')));
        }
        catch
        {
            normalized = win32Path.Trim().Trim('"');
        }

        void AddUnique(string candidate)
        {
            if (!string.IsNullOrWhiteSpace(candidate) &&
                !results.Contains(candidate, StringComparer.OrdinalIgnoreCase))
            {
                results.Add(candidate);
            }
        }

        AddUnique(normalized);

        // 1. Squirrel / Velopack pattern: %LOCALAPPDATA%\Discord\app-1.0.9175\Discord.exe
        var sqMatch = SquirrelVersionRegex.Match(normalized);
        if (sqMatch.Success)
        {
            var rootDir = sqMatch.Groups["root"].Value;
            var exeName = sqMatch.Groups["exe"].Value;
            try
            {
                if (Directory.Exists(rootDir))
                {
                    var updater = Path.Combine(rootDir, "Update.exe");
                    if (File.Exists(updater))
                        AddUnique(updater);

                    foreach (var appDir in Directory.GetDirectories(rootDir, "app-*"))
                    {
                        var candidate = Path.Combine(appDir, exeName);
                        if (File.Exists(candidate))
                            AddUnique(candidate);
                    }
                }
            }
            catch { }
        }

        // 2. Microsoft Store WindowsApps versioned package pattern
        var waMatch = WindowsAppsVersionRegex.Match(normalized);
        if (waMatch.Success)
        {
            var waRoot = waMatch.Groups["root"].Value;
            var pkgPrefix = waMatch.Groups["pkgPrefix"].Value;
            var relPath = waMatch.Groups["relPath"].Value;
            try
            {
                if (Directory.Exists(waRoot))
                {
                    foreach (var pkgDir in Directory.GetDirectories(waRoot, $"{pkgPrefix}_*"))
                    {
                        var candidate = Path.Combine(pkgDir, relPath);
                        if (File.Exists(candidate))
                            AddUnique(candidate);
                    }
                }
            }
            catch { }
        }

        return results;
    }

    /// <summary>
    /// Resolves a list of Win32 executable paths into deduplicated NT device paths ready for kernel registration.
    /// </summary>
    public static List<string> ResolveToNtDevicePaths(IEnumerable<string> win32Paths, Func<string, string?>? customNtConverter = null)
    {
        var converter = customNtConverter ?? ToNtDevicePath;
        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawPath in win32Paths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
                continue;

            var expanded = customNtConverter == null
                ? ExpandAutoUpdatingPaths(rawPath)
                : new List<string> { rawPath };

            foreach (var p in expanded)
            {
                var ntPath = converter(p);
                if (!string.IsNullOrWhiteSpace(ntPath) && seen.Add(ntPath))
                {
                    results.Add(ntPath);
                }
            }
        }

        return results;
    }

    /// <summary>
    /// Queries a running process's image path (either Win32 or kernel NT device format).
    /// </summary>
    public static string? TryGetProcessImagePath(uint pid, bool nativeNtFormat = false)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
            return null;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
            return null;

        try
        {
            var sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            uint flags = nativeNtFormat ? PROCESS_NAME_NATIVE : 0u;
            return QueryFullProcessImageNameW(hProc, flags, sb, ref size) && size > 0
                ? sb.ToString()
                : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    /// <summary>
    /// Builds a mapping from kernel NT volume device prefixes (e.g. \Device\HarddiskVolume3)
    /// to Win32 drive letters (e.g. C:) using QueryDosDeviceW.
    /// </summary>
    public static Dictionary<string, string> BuildNtPrefixToDriveMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows())
            return map;

        for (char letter = 'A'; letter <= 'Z'; letter++)
        {
            var drive = $"{letter}:";
            var ntRoot = QueryDosDeviceTarget(drive);
            if (!string.IsNullOrWhiteSpace(ntRoot))
            {
                var normalized = ntRoot.TrimEnd('\\');
                if (!map.ContainsKey(normalized))
                {
                    map[normalized] = drive;
                }
            }
        }

        return map;
    }

    /// <summary>
    /// Converts a kernel NT device path (e.g. \Device\HarddiskVolume3\Games\game.exe) back into a Win32 path
    /// (e.g. C:\Games\game.exe) using the supplied (or queried) NT-prefix-to-drive map.
    /// </summary>
    public static string? TryConvertNtDevicePathToWin32Path(
        string? ntDevicePath,
        IReadOnlyDictionary<string, string>? ntPrefixToDriveMap = null)
    {
        if (string.IsNullOrWhiteSpace(ntDevicePath))
            return null;

        var clean = ntDevicePath.Trim().Trim('"');
        if (clean.Length >= 3 && char.IsLetter(clean[0]) && clean[1] == ':' && (clean[2] == '\\' || clean[2] == '/'))
            return clean.Replace('/', '\\');

        if (!clean.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            return null;

        var map = ntPrefixToDriveMap ?? BuildNtPrefixToDriveMap();
        if (map.Count == 0)
            return null;

        // Match longest prefix first to avoid partial prefix ambiguity (e.g. HarddiskVolume1 vs HarddiskVolume10)
        foreach (var kvp in map.OrderByDescending(k => k.Key.Length))
        {
            var prefix = kvp.Key.TrimEnd('\\');
            if (clean.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                (clean.Length == prefix.Length || clean[prefix.Length] == '\\'))
            {
                return kvp.Value + clean[prefix.Length..];
            }
        }

        return null;
    }

    /// <summary>
    /// Expands configured BypassApps Win32 paths by combining auto-updater expansion (Squirrel/WindowsApps)
    /// with live process-tree descendant discovery so child executables launched by bypassed launchers
    /// (e.g. Steam -> game.exe, Discord -> Update.exe) are also permitted by WFP leak guards.
    /// </summary>
    public static List<string> ExpandBypassProcessTreePaths(
        IEnumerable<string> configuredWin32Paths,
        Func<string, List<string>>? autoUpdateExpander = null,
        Func<string, string?>? ntPathConverter = null,
        Func<IReadOnlyList<ProcessSnapshotEntry>>? processSnapshotProvider = null,
        Func<string, string?>? ntToWin32Converter = null)
    {
        var results = new List<string>();
        var seenWin32 = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (configuredWin32Paths == null)
            return results;

        var expander = autoUpdateExpander ?? ExpandAutoUpdatingPaths;
        var toNt = ntPathConverter ?? ToNtDevicePath;

        void AddWin32(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return;
            var clean = path.Trim().Trim('"');
            if (!string.IsNullOrEmpty(clean) && seenWin32.Add(clean))
            {
                results.Add(clean);
            }
        }

        foreach (var raw in configuredWin32Paths)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            foreach (var expanded in expander(raw))
            {
                AddWin32(expanded);
            }
        }

        if (results.Count == 0)
            return results;

        // Build set of root NT device paths matching configured/expanded bypassed apps
        var rootNtPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var win32 in results)
        {
            var nt = toNt(win32);
            if (!string.IsNullOrWhiteSpace(nt))
            {
                rootNtPaths.Add(nt);
            }
        }

        if (rootNtPaths.Count == 0)
            return results;

        IReadOnlyList<ProcessSnapshotEntry> snapshot;
        try
        {
            snapshot = (processSnapshotProvider ?? CaptureProcessTreeSnapshot)();
        }
        catch
        {
            return results;
        }

        if (snapshot == null || snapshot.Count == 0)
            return results;

        // Build parent -> children adjacency table and seed BFS from every running bypassed process
        var childrenByParent = new Dictionary<uint, List<ProcessSnapshotEntry>>();
        var queue = new Queue<uint>();
        var visitedPids = new HashSet<uint>();

        foreach (var proc in snapshot)
        {
            if (proc.ProcessId == 0)
                continue;

            if (proc.ParentProcessId != 0)
            {
                if (!childrenByParent.TryGetValue(proc.ParentProcessId, out var list))
                {
                    list = new List<ProcessSnapshotEntry>();
                    childrenByParent[proc.ParentProcessId] = list;
                }
                list.Add(proc);
            }

            if (!string.IsNullOrWhiteSpace(proc.NtDevicePath) &&
                rootNtPaths.Contains(proc.NtDevicePath) &&
                visitedPids.Add(proc.ProcessId))
            {
                queue.Enqueue(proc.ProcessId);
            }
        }

        if (queue.Count == 0)
            return results;

        Dictionary<string, string>? driveMap = null;
        Func<string, string?> resolveWin32 = ntToWin32Converter ?? (nt =>
        {
            driveMap ??= BuildNtPrefixToDriveMap();
            return TryConvertNtDevicePathToWin32Path(nt, driveMap);
        });

        while (queue.Count > 0)
        {
            uint currentPid = queue.Dequeue();
            if (!childrenByParent.TryGetValue(currentPid, out var children))
                continue;

            foreach (var child in children)
            {
                if (!visitedPids.Add(child.ProcessId))
                    continue;

                queue.Enqueue(child.ProcessId);

                if (string.IsNullOrWhiteSpace(child.NtDevicePath) || rootNtPaths.Contains(child.NtDevicePath))
                    continue;

                var childWin32 = resolveWin32(child.NtDevicePath);
                if (string.IsNullOrWhiteSpace(childWin32) && ntToWin32Converter == null)
                {
                    childWin32 = TryGetProcessImagePath(child.ProcessId, nativeNtFormat: false);
                }

                AddWin32(childWin32);
            }
        }

        return results;
    }

    /// <summary>
    /// Captures a snapshot of all currently running processes with their ParentProcessId and NT device path
    /// for IOCTL_ST_REGISTER_PROCESSES.
    /// </summary>
    public static List<ProcessSnapshotEntry> CaptureProcessTreeSnapshot()
    {
        var list = new List<ProcessSnapshotEntry>();
        if (!OperatingSystem.IsWindows())
            return list;

        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return list;

        try
        {
            var pe = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(snap, ref pe))
                return list;

            do
            {
                if (pe.th32ProcessID == 0)
                    continue;

                var ntPath = TryGetProcessImagePath(pe.th32ProcessID, nativeNtFormat: true) ?? string.Empty;
                list.Add(new ProcessSnapshotEntry(pe.th32ProcessID, pe.th32ParentProcessID, ntPath));
            }
            while (Process32NextW(snap, ref pe));
        }
        finally
        {
            CloseHandle(snap);
        }

        return list;
    }
}
