using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using FireGuard.Models;

namespace FireGuard.Services;

/// <summary>
/// Result of an executed external process.
/// </summary>
public record ProcessResult(int ExitCode, string StandardOutput, string StandardError);

/// <summary>
/// Interface for external process execution to enable isolated unit testing.
/// </summary>
public interface IProcessRunner
{
    ProcessResult Run(string fileName, string arguments, string? stdinInput = null, int timeoutMs = 5000);
    Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdinInput = null, int timeoutMs = 5000, CancellationToken ct = default);
}

/// <summary>
/// Default process runner utilizing System.Diagnostics.Process with hidden windows.
/// </summary>
public class DefaultProcessRunner : IProcessRunner
{
    public ProcessResult Run(string fileName, string arguments, string? stdinInput = null, int timeoutMs = 5000)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdinInput != null
        };

        try
        {
            using var proc = new Process { StartInfo = psi };
            proc.Start();

            // Start reading stdout/stderr BEFORE writing stdin to prevent OS pipe deadlocks (>4KB buffer)
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();

            if (stdinInput != null)
            {
                using (var sw = proc.StandardInput)
                {
                    sw.Write(stdinInput);
                    sw.Flush();
                }
            }

            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(true); } catch { }
                return new ProcessResult(-1, string.Empty, "Process timed out and was killed.");
            }

            Task.WaitAll(stdoutTask, stderrTask);
            return new ProcessResult(proc.ExitCode, stdoutTask.Result, stderrTask.Result);
        }
        catch (Exception ex)
        {
            return new ProcessResult(-1, string.Empty, ex.Message);
        }
    }

    public async Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdinInput = null, int timeoutMs = 5000, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdinInput != null
        };

        try
        {
            using var proc = new Process { StartInfo = psi };
            proc.Start();

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            // Start reading stdout/stderr BEFORE writing stdin to prevent OS pipe deadlocks
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);

            if (stdinInput != null)
            {
                await using (var sw = proc.StandardInput)
                {
                    await sw.WriteAsync(stdinInput.AsMemory(), ct).ConfigureAwait(false);
                    await sw.FlushAsync(ct).ConfigureAwait(false);
                }
            }

            try
            {
                await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(true); } catch { }
                return new ProcessResult(-1, string.Empty, "Process timed out and was killed.");
            }

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            return new ProcessResult(proc.ExitCode, stdout, stderr);
        }
        catch (Exception ex)
        {
            return new ProcessResult(-1, string.Empty, ex.Message);
        }
    }
}

/// <summary>
/// Interface for flushing Windows resolver cache.
/// </summary>
public interface IDnsCacheFlusher
{
    bool FlushDns();
}

/// <summary>
/// Flushes DNS cache using dnsapi.dll DnsFlushResolverCache P/Invoke with fallback to ipconfig /flushdns.
/// </summary>
public class NativeDnsCacheFlusher : IDnsCacheFlusher
{
    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache", SetLastError = true)]
    private static extern int DnsFlushResolverCache();

    private readonly IProcessRunner _runner;

    public NativeDnsCacheFlusher(IProcessRunner? runner = null)
    {
        _runner = runner ?? new DefaultProcessRunner();
    }

    public bool FlushDns()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                int ret = DnsFlushResolverCache();
                if (ret != 0)
                    return true;
            }
            catch
            {
                // Fall back to ipconfig /flushdns
            }
        }

        try
        {
            var res = _runner.Run("ipconfig", "/flushdns", timeoutMs: 3000);
            return res.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// WireGuard Service Manager for Windows.
/// Interacts with official WireGuard Windows binaries (wireguard.exe and wg.exe)
/// to install, start, monitor, and uninstall tunnel services.
/// </summary>
public class WireGuardService
{
    private readonly IProcessRunner _runner;
    private readonly IDnsCacheFlusher _flusher;
    private readonly string _tunnelsDir;
    private string? _wireguardExe;
    private string? _wgExe;

    public string? WireGuardExePath => _wireguardExe;
    public string? WgExePath => _wgExe;
    public string? ActiveTunnelName { get; internal set; }
    public string? TempConfigPath { get; internal set; }
    public string TunnelsDirectory => _tunnelsDir;

    public int DefaultPollIntervalMs { get; set; } = 500;
    public int DefaultMaxPollAttempts { get; set; } = 24;

    public bool IsInstalled => !string.IsNullOrEmpty(_wireguardExe) && File.Exists(_wireguardExe);

    public WireGuardService(
        string? wireguardExe = null,
        string? wgExe = null,
        IProcessRunner? runner = null,
        IDnsCacheFlusher? flusher = null,
        string? customTunnelsDir = null)
    {
        _runner = runner ?? new DefaultProcessRunner();
        _flusher = flusher ?? new NativeDnsCacheFlusher(_runner);

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (string.IsNullOrEmpty(appData))
        {
            appData = AppContext.BaseDirectory;
        }

        _tunnelsDir = customTunnelsDir ?? Path.Combine(appData, "WireGuardSplitTunnel", "tunnels");

        _wireguardExe = wireguardExe ?? FindOrExtractBinary("wireguard.exe");
        _wgExe = wgExe ?? FindOrExtractBinary("wg.exe");
    }

    /// <summary>
    /// Searches for wireguard binaries in PATH, Program Files, bundled directories,
    /// and extracts to AppData if necessary.
    /// </summary>
    public static string? FindOrExtractBinary(string name)
    {
        // 1. Check existing installations via PATH
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrEmpty(pathEnv))
        {
            foreach (var p in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                try
                {
                    var full = Path.Combine(p, name);
                    if (File.Exists(full))
                        return full;
                }
                catch { }
            }
        }

        // 2. Check standard Program Files and persistent AppData directories
        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var candidates = new List<string>();

        if (!string.IsNullOrEmpty(progFiles))
            candidates.Add(Path.Combine(progFiles, "WireGuard", name));

        if (!string.IsNullOrEmpty(progFilesX86))
            candidates.Add(Path.Combine(progFilesX86, "WireGuard", name));

        candidates.Add(Path.Combine(@"C:\Program Files\WireGuard", name));

        if (!string.IsNullOrEmpty(appData))
            candidates.Add(Path.Combine(appData, "WireGuardSplitTunnel", "bin", name));

        foreach (var path in candidates)
        {
            if (File.Exists(path) && new FileInfo(path).Length > 0)
                return path;
        }

        // 3. Check bundled candidates in output directory, process executable directory, and AppContext.BaseDirectory
        string? exeDir = null;
        try
        {
            var mainModule = Process.GetCurrentProcess().MainModule?.FileName;
            if (!string.IsNullOrEmpty(mainModule))
            {
                exeDir = Path.GetDirectoryName(mainModule);
            }
        }
        catch { }

        if (string.IsNullOrEmpty(exeDir))
        {
            try
            {
                var procPath = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(procPath))
                {
                    exeDir = Path.GetDirectoryName(procPath);
                }
            }
            catch { }
        }

        var bundledCandidates = new List<string>();
        if (!string.IsNullOrEmpty(exeDir))
        {
            bundledCandidates.Add(Path.Combine(exeDir, "bin", name));
            bundledCandidates.Add(Path.Combine(exeDir, name));
            bundledCandidates.Add(Path.Combine(exeDir, "..", "..", "..", "bin", name));
        }

        bundledCandidates.Add(Path.Combine(AppContext.BaseDirectory, "bin", name));
        bundledCandidates.Add(Path.Combine(AppContext.BaseDirectory, name));
        bundledCandidates.Add(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "bin", name));
        bundledCandidates.Add(Path.Combine(Directory.GetCurrentDirectory(), "bin", name));
        bundledCandidates.Add(Path.Combine(Directory.GetCurrentDirectory(), name));

        string? srcBinary = null;
        foreach (var bPath in bundledCandidates)
        {
            try
            {
                if (File.Exists(bPath) && new FileInfo(bPath).Length > 0)
                {
                    srcBinary = bPath;
                    break;
                }
            }
            catch { }
        }

        // 4. Try extracting from found disk binary
        if (srcBinary != null)
        {
            var srcLen = new FileInfo(srcBinary).Length;

            // Try extracting to Program Files if elevated
            if (!string.IsNullOrEmpty(progFiles))
            {
                var targetDir = Path.Combine(progFiles, "WireGuard");
                try
                {
                    Directory.CreateDirectory(targetDir);
                    var targetPath = Path.Combine(targetDir, name);
                    if (!File.Exists(targetPath) || new FileInfo(targetPath).Length != srcLen)
                    {
                        File.Copy(srcBinary, targetPath, overwrite: true);
                    }
                    if (File.Exists(targetPath) && new FileInfo(targetPath).Length == srcLen)
                    {
                        return targetPath;
                    }
                }
                catch
                {
                    // Non-admin or locked, fall through to AppData fallback
                }
            }

            // Fallback: Extract to persistent APPDATA directory
            if (string.IsNullOrEmpty(appData))
            {
                appData = Path.GetTempPath();
            }
            var fallbackDir = Path.Combine(appData, "WireGuardSplitTunnel", "bin");
            try
            {
                Directory.CreateDirectory(fallbackDir);
                var fallbackPath = Path.Combine(fallbackDir, name);
                if (!File.Exists(fallbackPath) || new FileInfo(fallbackPath).Length != srcLen)
                {
                    File.Copy(srcBinary, fallbackPath, overwrite: true);
                }
                if (File.Exists(fallbackPath) && new FileInfo(fallbackPath).Length == srcLen)
                {
                    return fallbackPath;
                }
            }
            catch
            {
                // Fall through
            }

            return srcBinary;
        }

        // 5. If not found on disk, extract from embedded assembly manifest resource
        return ExtractEmbeddedBinary(name, progFiles, appData);
    }

    internal static string? ExtractEmbeddedBinary(string name, string? progFiles = null, string? appData = null)
    {
        try
        {
            progFiles ??= Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            appData ??= Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            var asm = typeof(WireGuardService).Assembly;
            var resourceName = "FireGuard.bin." + name;
            using var stream = asm.GetManifestResourceStream(resourceName)
                             ?? asm.GetManifestResourceNames()
                                   .Where(n => n.EndsWith(name, StringComparison.OrdinalIgnoreCase))
                                   .Select(n => asm.GetManifestResourceStream(n))
                                   .FirstOrDefault(s => s != null);

            if (stream == null)
                return null;

            var streamLen = stream.Length;

            // 1. Try Program Files
            if (!string.IsNullOrEmpty(progFiles))
            {
                try
                {
                    var targetDir = Path.Combine(progFiles, "WireGuard");
                    Directory.CreateDirectory(targetDir);
                    var targetPath = Path.Combine(targetDir, name);
                    if (!File.Exists(targetPath) || new FileInfo(targetPath).Length != streamLen)
                    {
                        if (stream.CanSeek)
                            stream.Position = 0;
                        using var fs = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None);
                        stream.CopyTo(fs);
                    }
                    if (File.Exists(targetPath) && new FileInfo(targetPath).Length == streamLen)
                    {
                        return targetPath;
                    }
                }
                catch
                {
                    // Fall through to AppData
                }
            }

            // 2. Fallback to AppData
            if (string.IsNullOrEmpty(appData))
            {
                appData = Path.GetTempPath();
            }
            var fallbackDir = Path.Combine(appData, "WireGuardSplitTunnel", "bin");
            try
            {
                Directory.CreateDirectory(fallbackDir);
                var fallbackPath = Path.Combine(fallbackDir, name);
                if (!File.Exists(fallbackPath) || new FileInfo(fallbackPath).Length != streamLen)
                {
                    if (stream.CanSeek)
                        stream.Position = 0;
                    using (var fs = new FileStream(fallbackPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        stream.CopyTo(fs);
                    }
                }
                if (File.Exists(fallbackPath) && new FileInfo(fallbackPath).Length == streamLen)
                {
                    return fallbackPath;
                }
            }
            catch { }
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Sanitizes profile name to valid Windows service/file name characters [a-zA-Z0-9_.-].
    /// Spaces are converted to underscores.
    /// </summary>
    public static string SanitizeTunnelName(string tunnelName)
    {
        if (string.IsNullOrWhiteSpace(tunnelName))
            return "wg_splittunnel";

        var replaced = tunnelName.Trim().Replace(' ', '_');
        var safe = Regex.Replace(replaced, @"[^a-zA-Z0-9_.-]", "");
        return string.IsNullOrEmpty(safe) ? "wg_splittunnel" : safe;
    }

    /// <summary>
    /// Installs and starts the WireGuard Windows tunnel service.
    /// Stops ONLY this specific tunnel name if already running (never stops other running tunnels!).
    /// Rewrites config with local DNS (127.0.0.1) and /1 split subnets if default gateway.
    /// Waits up to 8s for the service to enter Running state.
    /// Flushes DNS cache on success.
    /// </summary>
    public (bool Success, string Message) StartTunnel(
        string profileName,
        string configText,
        bool useSplitDns = true,
        int? pollIntervalMs = null,
        int? maxPollAttempts = null)
    {
        if (!IsInstalled)
            return (false, "WireGuard executable not found on system.");

        if (string.IsNullOrWhiteSpace(configText))
            return (false, "WireGuard configuration text cannot be empty.");

        int interval = pollIntervalMs ?? DefaultPollIntervalMs;
        int attempts = maxPollAttempts ?? DefaultMaxPollAttempts;

        var safeTunnelName = SanitizeTunnelName(profileName);

        // Stop ONLY this specific tunnel if already running so it re-installs cleanly (Preserves other active tunnels!)
        StopTunnel(safeTunnelName);

        bool isDefaultGw = WireGuardConfig.IsDefaultGatewayConfig(configText);
        string finalConfig = useSplitDns
            ? WireGuardConfig.PrepareConfigWithLocalDns(configText, "127.0.0.1", 1280, isDefaultGw)
            : configText;

        try
        {
            Directory.CreateDirectory(_tunnelsDir);
            var confPath = Path.Combine(_tunnelsDir, $"{safeTunnelName}.conf");
            File.WriteAllText(confPath, finalConfig, new UTF8Encoding(false));

            TempConfigPath = confPath;
            ActiveTunnelName = safeTunnelName;

            var res = _runner.Run(_wireguardExe!, $"/installtunnelservice \"{confPath}\"", timeoutMs: 20000);
            if (res.ExitCode != 0 && IsTransientServiceBusyError(res))
            {
                Thread.Sleep(800);
                res = _runner.Run(_wireguardExe!, $"/installtunnelservice \"{confPath}\"", timeoutMs: 20000);
            }
            if (res.ExitCode != 0)
            {
                var errMsg = !string.IsNullOrWhiteSpace(res.StandardError)
                    ? res.StandardError.Trim()
                    : (!string.IsNullOrWhiteSpace(res.StandardOutput) ? res.StandardOutput.Trim() : $"Process exited with code {res.ExitCode}");
                return (false, $"Failed starting tunnel: {errMsg}");
            }

            // Wait for tunnel service to start
            bool isRunning = false;
            for (int i = 0; i < attempts; i++)
            {
                var status = GetTunnelStatus(safeTunnelName);
                if (status.IsRunning)
                {
                    isRunning = true;
                    break;
                }
                if (i < attempts - 1 && interval > 0)
                {
                    Thread.Sleep(interval);
                }
            }

            if (isRunning)
            {
                FlushDns();
                return (true, "Connected successfully");
            }
            else
            {
                var errMsg = !string.IsNullOrWhiteSpace(res.StandardError)
                    ? res.StandardError.Trim()
                    : (!string.IsNullOrWhiteSpace(res.StandardOutput) ? res.StandardOutput.Trim() : "Service failed to start");
                return (false, $"Failed starting tunnel: {errMsg}");
            }
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>
    /// Asynchronous tunnel startup with non-blocking polling.
    /// </summary>
    public async Task<(bool Success, string Message)> StartTunnelAsync(
        string profileName,
        string configText,
        bool useSplitDns = true,
        int? pollIntervalMs = null,
        int? maxPollAttempts = null,
        CancellationToken ct = default)
    {
        if (!IsInstalled)
            return (false, "WireGuard executable not found on system.");

        if (string.IsNullOrWhiteSpace(configText))
            return (false, "WireGuard configuration text cannot be empty.");

        int interval = pollIntervalMs ?? DefaultPollIntervalMs;
        int attempts = maxPollAttempts ?? DefaultMaxPollAttempts;

        var safeTunnelName = SanitizeTunnelName(profileName);

        await StopTunnelAsync(safeTunnelName, ct).ConfigureAwait(false);

        bool isDefaultGw = WireGuardConfig.IsDefaultGatewayConfig(configText);
        string finalConfig = useSplitDns
            ? WireGuardConfig.PrepareConfigWithLocalDns(configText, "127.0.0.1", 1280, isDefaultGw)
            : configText;

        try
        {
            Directory.CreateDirectory(_tunnelsDir);
            var confPath = Path.Combine(_tunnelsDir, $"{safeTunnelName}.conf");
            await File.WriteAllTextAsync(confPath, finalConfig, new UTF8Encoding(false), ct).ConfigureAwait(false);

            TempConfigPath = confPath;
            ActiveTunnelName = safeTunnelName;

            var res = await _runner.RunAsync(_wireguardExe!, $"/installtunnelservice \"{confPath}\"", timeoutMs: 20000, ct: ct).ConfigureAwait(false);
            if (res.ExitCode != 0 && IsTransientServiceBusyError(res))
            {
                await Task.Delay(800, ct).ConfigureAwait(false);
                res = await _runner.RunAsync(_wireguardExe!, $"/installtunnelservice \"{confPath}\"", timeoutMs: 20000, ct: ct).ConfigureAwait(false);
            }
            if (res.ExitCode != 0)
            {
                var errMsg = !string.IsNullOrWhiteSpace(res.StandardError)
                    ? res.StandardError.Trim()
                    : (!string.IsNullOrWhiteSpace(res.StandardOutput) ? res.StandardOutput.Trim() : $"Process exited with code {res.ExitCode}");
                return (false, $"Failed starting tunnel: {errMsg}");
            }

            bool isRunning = false;
            for (int i = 0; i < attempts; i++)
            {
                var status = GetTunnelStatus(safeTunnelName);
                if (status.IsRunning)
                {
                    isRunning = true;
                    break;
                }
                if (i < attempts - 1 && interval > 0)
                {
                    await Task.Delay(interval, ct).ConfigureAwait(false);
                }
            }

            if (isRunning)
            {
                FlushDns();
                return (true, "Connected successfully");
            }
            else
            {
                var errMsg = !string.IsNullOrWhiteSpace(res.StandardError)
                    ? res.StandardError.Trim()
                    : (!string.IsNullOrWhiteSpace(res.StandardOutput) ? res.StandardOutput.Trim() : "Service failed to start");
                return (false, $"Failed starting tunnel: {errMsg}");
            }
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static bool IsTransientServiceBusyError(ProcessResult res)
    {
        var combined = $"{res.StandardError} {res.StandardOutput}";
        return combined.Contains("already exists", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("marked for deletion", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("1072", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("1073", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Uninstalls the specific WireGuard tunnel service.
    /// </summary>
    public bool StopTunnel(string? tunnelName = null)
    {
        var target = SanitizeTunnelName(tunnelName ?? ActiveTunnelName ?? "wg_splittunnel");
        if (!IsInstalled)
            return false;

        try
        {
            _runner.Run(_wireguardExe!, $"/uninstalltunnelservice \"{target}\"", timeoutMs: 12000);
            Thread.Sleep(300);

            if (string.Equals(target, ActiveTunnelName, StringComparison.OrdinalIgnoreCase))
            {
                ActiveTunnelName = null;
            }

            FlushDns();
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Asynchronous tunnel stop.
    /// </summary>
    public async Task<bool> StopTunnelAsync(string? tunnelName = null, CancellationToken ct = default)
    {
        var target = SanitizeTunnelName(tunnelName ?? ActiveTunnelName ?? "wg_splittunnel");
        if (!IsInstalled)
            return false;

        try
        {
            await _runner.RunAsync(_wireguardExe!, $"/uninstalltunnelservice \"{target}\"", timeoutMs: 12000, ct: ct).ConfigureAwait(false);
            await Task.Delay(300, ct).ConfigureAwait(false);

            if (string.Equals(target, ActiveTunnelName, StringComparison.OrdinalIgnoreCase))
            {
                ActiveTunnelName = null;
            }

            FlushDns();
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Queries Windows SCM and stops all running WireGuardTunnel$ services.
    /// </summary>
    public void StopAllTunnels()
    {
        if (!IsInstalled)
            return;

        try
        {
            var res = _runner.Run("sc.exe", "query type= service state= all", timeoutMs: 8000);
            if (res.ExitCode == 0 && !string.IsNullOrEmpty(res.StandardOutput))
            {
                var lines = res.StandardOutput.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
                foreach (var rawLine in lines)
                {
                    var line = rawLine.Trim();
                    var match = Regex.Match(line, @"^SERVICE_NAME:\s*WireGuardTunnel\$(.+)$", RegexOptions.IgnoreCase);
                    if (match.Success)
                    {
                        var tName = match.Groups[1].Value.Trim();
                        if (!string.IsNullOrEmpty(tName))
                        {
                            StopTunnel(tName);
                        }
                    }
                }
            }
        }
        catch
        {
        }
    }

    /// <summary>
    /// Authoritative union of:
    /// 1. wg.exe show interfaces
    /// 2. Windows SCM services matching WireGuardTunnel$(.+) in state Running.
    /// Also reports whether at least one underlying query succeeded, so callers can
    /// distinguish "0 tunnels running" from "both queries timed out/failed under heavy load".
    /// </summary>
    public (HashSet<string> Interfaces, bool QuerySucceeded) QueryActiveInterfaces(int timeoutMs = 5000)
    {
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool anyQuerySucceeded = false;

        // 1. Query wg.exe show interfaces
        if (!string.IsNullOrEmpty(_wgExe) && File.Exists(_wgExe))
        {
            try
            {
                var res = _runner.Run(_wgExe, "show interfaces", timeoutMs: timeoutMs);
                if (res.ExitCode == 0)
                {
                    anyQuerySucceeded = true;
                    if (!string.IsNullOrWhiteSpace(res.StandardOutput))
                    {
                        var items = res.StandardOutput.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        foreach (var item in items)
                        {
                            var clean = item.Trim();
                            if (!string.IsNullOrEmpty(clean))
                            {
                                active.Add(clean);
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // 2. Query Windows Service Control Manager (sc.exe)
        try
        {
            var scRes = _runner.Run("sc.exe", "query type= service", timeoutMs: timeoutMs);
            if (scRes.ExitCode == 0)
            {
                anyQuerySucceeded = true;
                if (!string.IsNullOrEmpty(scRes.StandardOutput))
                {
                    string? currentSvc = null;
                    var lines = scRes.StandardOutput.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);

                    foreach (var rawLine in lines)
                    {
                        var line = rawLine.Trim();
                        var matchSvc = Regex.Match(line, @"^SERVICE_NAME:\s*WireGuardTunnel\$(.+)$", RegexOptions.IgnoreCase);
                        if (matchSvc.Success)
                        {
                            currentSvc = matchSvc.Groups[1].Value.Trim();
                            continue;
                        }

                        if (!string.IsNullOrEmpty(currentSvc) && line.StartsWith("STATE", StringComparison.OrdinalIgnoreCase))
                        {
                            if (line.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) || line.Contains(" 4 ", StringComparison.OrdinalIgnoreCase))
                            {
                                active.Add(currentSvc);
                            }
                            currentSvc = null;
                            continue;
                        }

                        if (line.StartsWith("SERVICE_NAME:", StringComparison.OrdinalIgnoreCase))
                        {
                            currentSvc = null;
                        }
                    }
                }
            }
        }
        catch { }

        return (active, anyQuerySucceeded);
    }

    /// <summary>
    /// Authoritative union of:
    /// 1. wg.exe show interfaces
    /// 2. Windows SCM services matching WireGuardTunnel$(.+) in state Running.
    /// </summary>
    public HashSet<string> GetActiveInterfaces()
    {
        return QueryActiveInterfaces().Interfaces;
    }

    /// <summary>
    /// Checks if a specific tunnel interface is currently active.
    /// </summary>
    public bool IsTunnelActive(string tunnelName)
    {
        if (string.IsNullOrWhiteSpace(tunnelName))
            return false;

        var safeName = SanitizeTunnelName(tunnelName);
        return GetActiveInterfaces().Contains(safeName);
    }

    /// <summary>
    /// Queries wg.exe and Windows SCM to get live tunnel metrics and running status.
    /// Queries wg.exe first (single process for both running state and metrics), falling back
    /// to sc.exe query when wg.exe does not confirm running status.
    /// </summary>
    public TunnelLiveStatus GetTunnelStatus(string? tunnelName = null)
    {
        var target = SanitizeTunnelName(tunnelName ?? ActiveTunnelName ?? "wg_splittunnel");
        var status = new TunnelLiveStatus(target);

        // 1. Query wg.exe show <target> for running confirmation and live metrics (single execution)
        if (!string.IsNullOrEmpty(_wgExe) && File.Exists(_wgExe))
        {
            try
            {
                var wgShow = _runner.Run(_wgExe, $"show \"{target}\"", timeoutMs: 4000);
                if (wgShow.ExitCode == 0 && !string.IsNullOrWhiteSpace(wgShow.StandardOutput))
                {
                    status.IsRunning = true;
                    ParseWgShowMetrics(wgShow.StandardOutput, status);
                }
            }
            catch { }
        }

        // 2. Fallback to Windows SCM via sc.exe query WireGuardTunnel$<target> if wg.exe didn't confirm
        if (!status.IsRunning)
        {
            var serviceName = $"WireGuardTunnel${target}";
            try
            {
                var scRes = _runner.Run("sc.exe", $"query \"{serviceName}\"", timeoutMs: 4000);
                if (scRes.ExitCode == 0 &&
                    scRes.StandardOutput.Contains("STATE", StringComparison.OrdinalIgnoreCase) &&
                    (scRes.StandardOutput.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) || scRes.StandardOutput.Contains(" 4 ", StringComparison.OrdinalIgnoreCase)))
                {
                    status.IsRunning = true;
                }
            }
            catch { }
        }

        return status;
    }

    /// <summary>
    /// Parses output lines from wg.exe show into TunnelLiveStatus fields.
    /// Preserves values from first active peer.
    /// </summary>
    public static void ParseWgShowMetrics(string output, TunnelLiveStatus status)
    {
        if (string.IsNullOrWhiteSpace(output) || status == null)
            return;

        var lines = output.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith("listening port:", StringComparison.OrdinalIgnoreCase))
            {
                status.ListenPort = line["listening port:".Length..].Trim();
            }
            else if (line.StartsWith("endpoint:", StringComparison.OrdinalIgnoreCase))
            {
                if (status.Endpoint == "None" || string.IsNullOrEmpty(status.Endpoint))
                {
                    status.Endpoint = line["endpoint:".Length..].Trim();
                }
            }
            else if (line.StartsWith("allowed ips:", StringComparison.OrdinalIgnoreCase))
            {
                if (status.AllowedIps == "None" || string.IsNullOrEmpty(status.AllowedIps))
                {
                    status.AllowedIps = line["allowed ips:".Length..].Trim();
                }
            }
            else if (line.StartsWith("latest handshake:", StringComparison.OrdinalIgnoreCase))
            {
                var handshake = line["latest handshake:".Length..].Trim();
                if (status.LatestHandshake == "None" || !handshake.Equals("None", StringComparison.OrdinalIgnoreCase))
                {
                    status.LatestHandshake = handshake;
                }
            }
            else if (line.StartsWith("transfer:", StringComparison.OrdinalIgnoreCase))
            {
                var transferText = line["transfer:".Length..].Trim();
                var parts = Regex.Split(transferText, @"received\s*,", RegexOptions.IgnoreCase);
                string newRx = "0 B";
                string newTx = "0 B";

                if (parts.Length >= 2)
                {
                    newRx = parts[0].Trim();
                    newTx = Regex.Replace(parts[1], @"sent", "", RegexOptions.IgnoreCase).Trim();
                }
                else
                {
                    var commaParts = transferText.Split(',');
                    if (commaParts.Length >= 2)
                    {
                        newRx = commaParts[0].Trim();
                        newTx = commaParts[1].Trim();
                    }
                    else
                    {
                        newRx = transferText;
                    }
                }

                if (status.TransferRx == "0 B" || status.TransferRx == "0")
                {
                    status.TransferRx = newRx;
                    status.TransferTx = newTx;
                }
            }
        }
    }

    /// <summary>
    /// Returns active listening port from wg.exe show <name> listen-port.
    /// </summary>
    public string? GetListenPort(string tunnelName)
    {
        if (string.IsNullOrWhiteSpace(tunnelName) || string.IsNullOrEmpty(_wgExe) || !File.Exists(_wgExe))
            return null;

        var safe = SanitizeTunnelName(tunnelName);
        try
        {
            var res = _runner.Run(_wgExe, $"show \"{safe}\" listen-port", timeoutMs: 2000);
            if (res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StandardOutput))
            {
                return res.StandardOutput.Trim();
            }
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Queries live peer endpoints from wg.exe show <name> endpoints and returns all resolved IPv4 addresses.
    /// Captures the exact IP(s) WireGuard NT resolved (critical for round-robin hostname endpoints and peer roaming).
    /// </summary>
    public List<string> GetActivePeerEndpointIpv4s(string tunnelName)
    {
        if (string.IsNullOrWhiteSpace(tunnelName) || string.IsNullOrEmpty(_wgExe) || !File.Exists(_wgExe))
            return new List<string>();

        var safe = SanitizeTunnelName(tunnelName);
        try
        {
            var res = _runner.Run(_wgExe, $"show \"{safe}\" endpoints", timeoutMs: 2000);
            if (res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StandardOutput))
            {
                return ParseWgShowEndpointsIpv4s(res.StandardOutput);
            }
        }
        catch { }

        return new List<string>();
    }

    /// <summary>
    /// Parses output from `wg.exe show <name> endpoints` (`<pubkey>\t<ip>:<port>`) and extracts unique IPv4 addresses.
    /// </summary>
    public static List<string> ParseWgShowEndpointsIpv4s(string output)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(output))
            return result;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lines = output.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines)
        {
            var parts = rawLine.Trim().Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
                continue;

            if (TryExtractEndpointIpv4(parts[1], out var ipv4) && seen.Add(ipv4))
            {
                result.Add(ipv4);
            }
        }

        return result;
    }

    /// <summary>
    /// Extracts a valid non-loopback IPv4 address from a WireGuard endpoint string (e.g. "162.159.192.1:2408").
    /// </summary>
    public static bool TryExtractEndpointIpv4(string? endpointText, out string ipv4)
    {
        ipv4 = string.Empty;
        if (string.IsNullOrWhiteSpace(endpointText))
            return false;

        var trimmed = endpointText.Trim();
        if (trimmed.Equals("None", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("(none)", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var host = WireGuardConfig.ExtractHostOrIpFromEndpoint(trimmed).Trim();
        if (IPAddress.TryParse(host, out var parsed) &&
            parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
            !parsed.Equals(IPAddress.Any) &&
            !IPAddress.IsLoopback(parsed))
        {
            ipv4 = parsed.ToString();
            return true;
        }

        return false;
    }

    /// <summary>
    /// Derives public key from private key using wg.exe pubkey.
    /// </summary>
    public string GetPublicKey(string privateKey)
    {
        if (string.IsNullOrWhiteSpace(privateKey) || string.IsNullOrEmpty(_wgExe) || !File.Exists(_wgExe))
            return string.Empty;

        try
        {
            var res = _runner.Run(_wgExe, "pubkey", stdinInput: privateKey.Trim(), timeoutMs: 2000);
            if (res.ExitCode == 0)
            {
                return res.StandardOutput.Trim();
            }
        }
        catch { }

        return string.Empty;
    }

    /// <summary>
    /// Flushes Windows DNS client resolver cache.
    /// </summary>
    public void FlushDns()
    {
        _flusher.FlushDns();
    }
}
