using System.Diagnostics;
using WireGuardSplitTunnel.Models;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Manages the WireGuard tunnel lifecycle using the wireguard.exe CLI.
/// Handles installing/uninstalling the tunnel service and monitoring its status.
/// </summary>
public class WireGuardService
{
    /// <summary>Raised for diagnostic log messages.</summary>
    public event EventHandler<string>? LogMessage;

    /// <summary>Raised when the tunnel status changes.</summary>
    public event EventHandler<TunnelStatus>? StatusChanged;

    private string _wireGuardExePath;
    private string? _activeTunnelName;
    private string? _tempConfigPath;
    private TunnelStatus _status = TunnelStatus.Disconnected;

    public TunnelStatus Status
    {
        get => _status;
        private set
        {
            if (_status != value)
            {
                _status = value;
                StatusChanged?.Invoke(this, value);
            }
        }
    }

    public string? ActiveTunnelName => _activeTunnelName;

    public WireGuardService(string wireGuardExePath)
    {
        _wireGuardExePath = wireGuardExePath;
    }

    /// <summary>Updates the WireGuard executable path.</summary>
    public void SetExePath(string path) => _wireGuardExePath = path;

    /// <summary>Checks if wireguard.exe exists at the configured path.</summary>
    public bool IsWireGuardInstalled()
    {
        return File.Exists(_wireGuardExePath);
    }

    /// <summary>
    /// Connects a WireGuard tunnel by installing it as a Windows service.
    /// Optionally overrides the DNS setting for split tunnel support.
    /// </summary>
    public async Task<bool> ConnectAsync(WireGuardConfig config, string? dnsOverride = null)
    {
        try
        {
            if (!IsWireGuardInstalled())
            {
                Log($"ERROR: WireGuard not found at: {_wireGuardExePath}");
                Status = TunnelStatus.Error;
                return false;
            }

            Status = TunnelStatus.Connecting;
            _activeTunnelName = "wg_splittunnel";

            // Write config to temp file
            var tempDir = Path.Combine(Path.GetTempPath(), "WireGuardSplitTunnel");
            Directory.CreateDirectory(tempDir);
            _tempConfigPath = Path.Combine(tempDir, $"{_activeTunnelName}.conf");

            var configContent = dnsOverride != null
                ? config.ToConfigString(dnsOverride)
                : config.ToConfigString();

            await File.WriteAllTextAsync(_tempConfigPath, configContent);
            Log($"Config written to: {_tempConfigPath}");

            // Uninstall any existing tunnel with the same name first
            await RunWireGuardAsync($"/uninstalltunnelservice {_activeTunnelName}");
            await Task.Delay(1000);

            // Install and start the tunnel service
            Log($"Installing tunnel service: {_activeTunnelName}...");
            var (exitCode, output) = await RunWireGuardAsync($"/installtunnelservice \"{_tempConfigPath}\"");

            if (exitCode != 0)
            {
                Log($"WARNING: wireguard.exe returned exit code {exitCode}: {output}");
                // Don't fail immediately — sometimes wireguard returns non-zero but still works
            }

            // Wait for the service to start
            await Task.Delay(2000);

            // Verify the tunnel is active
            if (await IsTunnelActiveAsync())
            {
                Status = TunnelStatus.Connected;
                Log($"Tunnel '{_activeTunnelName}' connected successfully");
                return true;
            }
            else
            {
                // Try waiting a bit more
                await Task.Delay(3000);
                if (await IsTunnelActiveAsync())
                {
                    Status = TunnelStatus.Connected;
                    Log($"Tunnel '{_activeTunnelName}' connected successfully (delayed start)");
                    return true;
                }

                Log("ERROR: Tunnel service did not start — check WireGuard logs");
                Status = TunnelStatus.Error;
                return false;
            }
        }
        catch (Exception ex)
        {
            Log($"ERROR: Connection failed: {ex.Message}");
            Status = TunnelStatus.Error;
            return false;
        }
    }

    /// <summary>
    /// Disconnects the WireGuard tunnel by uninstalling the service.
    /// </summary>
    public async Task DisconnectAsync()
    {
        try
        {
            if (_activeTunnelName == null)
            {
                Status = TunnelStatus.Disconnected;
                return;
            }

            Status = TunnelStatus.Disconnecting;
            Log($"Disconnecting tunnel: {_activeTunnelName}...");

            await RunWireGuardAsync($"/uninstalltunnelservice {_activeTunnelName}");
            await Task.Delay(2000);

            // Clean up temp config
            if (_tempConfigPath != null && File.Exists(_tempConfigPath))
            {
                try { File.Delete(_tempConfigPath); }
                catch { /* ignore cleanup errors */ }
            }

            _activeTunnelName = null;
            _tempConfigPath = null;
            Status = TunnelStatus.Disconnected;
            Log("Tunnel disconnected");
        }
        catch (Exception ex)
        {
            Log($"ERROR: Disconnect failed: {ex.Message}");
            Status = TunnelStatus.Error;
        }
    }

    /// <summary>
    /// Checks if the WireGuard tunnel Windows service is currently running.
    /// </summary>
    public async Task<bool> IsTunnelActiveAsync()
    {
        if (_activeTunnelName == null) return false;

        try
        {
            var serviceName = $"WireGuardTunnel${_activeTunnelName}";
            var (exitCode, output) = await RunCommandAsync("sc", $"query \"{serviceName}\"");

            return output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private async Task<(int exitCode, string output)> RunWireGuardAsync(string arguments)
    {
        return await RunCommandAsync(_wireGuardExePath, arguments);
    }

    private static async Task<(int exitCode, string output)> RunCommandAsync(string command, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = command,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using var process = Process.Start(psi);
            if (process == null) return (-1, "Failed to start process");

            var stdout = await process.StandardOutput.ReadToEndAsync();
            var stderr = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            return (process.ExitCode, stdout + stderr);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private void Log(string message)
    {
        LogMessage?.Invoke(this, message);
    }
}
