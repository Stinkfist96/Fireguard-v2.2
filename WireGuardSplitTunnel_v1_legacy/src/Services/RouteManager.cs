using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Manages the Windows routing table to add/remove bypass routes.
/// Bypass routes direct specific IPs through the original default gateway,
/// bypassing the WireGuard tunnel.
/// </summary>
public class RouteManager
{
    /// <summary>Raised for diagnostic log messages.</summary>
    public event EventHandler<string>? LogMessage;

    private readonly ConcurrentDictionary<string, string> _addedRoutes = new(); // ip → gateway
    private string? _originalGateway;
    private string? _originalInterfaceIp;

    /// <summary>The original default gateway captured before WireGuard connected.</summary>
    public string? OriginalGateway => _originalGateway;

    /// <summary>Currently active bypass routes (IP → gateway).</summary>
    public IReadOnlyDictionary<string, string> ActiveRoutes => _addedRoutes;

    /// <summary>Number of active bypass routes.</summary>
    public int ActiveRouteCount => _addedRoutes.Count;

    /// <summary>
    /// Captures the current default gateway before WireGuard modifies the routing table.
    /// Must be called BEFORE the WireGuard tunnel starts.
    /// </summary>
    public bool CaptureDefaultGateway()
    {
        try
        {
            var output = RunCommand("route", "print 0.0.0.0");
            if (string.IsNullOrEmpty(output))
            {
                Log("ERROR: Failed to read routing table");
                return false;
            }

            // Parse IPv4 route table — looking for default route 0.0.0.0
            // Format: Network Destination  Netmask  Gateway  Interface  Metric
            var lines = output.Split('\n');
            string? bestGateway = null;
            string? bestInterface = null;
            int bestMetric = int.MaxValue;

            foreach (var rawLine in lines)
            {
                var line = rawLine.Trim();
                // Match lines starting with 0.0.0.0 (default route)
                if (!line.StartsWith("0.0.0.0")) continue;

                var parts = Regex.Split(line, @"\s+");
                if (parts.Length >= 5)
                {
                    // parts: [0]=destination, [1]=netmask, [2]=gateway, [3]=interface, [4]=metric
                    var gateway = parts[2];
                    var iface = parts[3];

                    // Skip loopback and link-local
                    if (gateway == "0.0.0.0" || gateway.StartsWith("127.")) continue;

                    if (int.TryParse(parts[4], out var metric) && metric < bestMetric)
                    {
                        bestMetric = metric;
                        bestGateway = gateway;
                        bestInterface = iface;
                    }
                    else if (bestGateway == null)
                    {
                        bestGateway = gateway;
                        bestInterface = iface;
                    }
                }
            }

            if (bestGateway != null)
            {
                _originalGateway = bestGateway;
                _originalInterfaceIp = bestInterface;
                Log($"Captured default gateway: {_originalGateway} (interface: {_originalInterfaceIp})");
                return true;
            }

            Log("ERROR: Could not find default gateway in routing table");
            return false;
        }
        catch (Exception ex)
        {
            Log($"ERROR: Failed to capture default gateway: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Adds a bypass route for a specific IP address through the original gateway.
    /// The /32 route is more specific than the WireGuard tunnel route and takes precedence.
    /// </summary>
    public bool AddBypassRoute(string destinationIp)
    {
        if (string.IsNullOrEmpty(_originalGateway))
        {
            Log("ERROR: No original gateway captured — cannot add bypass route");
            return false;
        }

        if (_addedRoutes.ContainsKey(destinationIp))
            return true; // Already bypassed

        return AddRoute(destinationIp, "255.255.255.255", _originalGateway);
    }

    /// <summary>
    /// Removes a specific bypass route.
    /// </summary>
    public bool RemoveBypassRoute(string destinationIp)
    {
        var result = DeleteRoute(destinationIp, "255.255.255.255");
        _addedRoutes.TryRemove(destinationIp, out _);
        return result;
    }

    /// <summary>
    /// Removes all bypass routes (used during disconnect cleanup).
    /// </summary>
    public void RemoveAllBypassRoutes()
    {
        Log($"Removing {_addedRoutes.Count} bypass routes...");
        foreach (var ip in _addedRoutes.Keys.ToArray())
        {
            RemoveBypassRoute(ip);
        }
        _addedRoutes.Clear();
        Log("All bypass routes removed");
    }

    /// <summary>
    /// Adds a route to the Windows routing table.
    /// </summary>
    public bool AddRoute(string destination, string mask, string gateway)
    {
        var args = $"add {destination} mask {mask} {gateway} metric 1";
        var output = RunCommand("route", args);
        var success = output != null && !output.Contains("failed", StringComparison.OrdinalIgnoreCase);

        if (success)
        {
            _addedRoutes[destination] = gateway;
            Log($"Route added: {destination} → {gateway}");
        }
        else
        {
            Log($"Route add failed: {destination} → {gateway} | {output?.Trim()}");
        }

        return success;
    }

    /// <summary>
    /// Deletes a route from the Windows routing table.
    /// </summary>
    public bool DeleteRoute(string destination, string mask)
    {
        var output = RunCommand("route", $"delete {destination}");
        var success = output != null;
        if (success)
            Log($"Route deleted: {destination}");
        return success;
    }

    /// <summary>
    /// Runs a command and returns its standard output.
    /// </summary>
    private static string? RunCommand(string command, string arguments)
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
            if (process == null) return null;

            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit(10000);

            return stdout + stderr;
        }
        catch
        {
            return null;
        }
    }

    private void Log(string message)
    {
        LogMessage?.Invoke(this, message);
    }
}
