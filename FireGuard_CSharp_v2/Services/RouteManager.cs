using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FireGuard.Services;

/// <summary>
/// Active route record for JSON state persistence and crash recovery.
/// </summary>
public class ActiveRouteEntry
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "host";

    [JsonPropertyName("domain")]
    public string Domain { get; set; } = string.Empty;

    [JsonPropertyName("added_at")]
    public double AddedAt { get; set; }

    [JsonPropertyName("gateway")]
    public string Gateway { get; set; } = string.Empty;

    [JsonPropertyName("interface_index")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? InterfaceIndex { get; set; }
}

/// <summary>
/// Display item representation for UI route tables.
/// </summary>
public record RouteDisplayItem(
    string Target,
    string Domain,
    string Gateway,
    string AddedAt,
    string Type
);

/// <summary>
/// Pluggable interface for route modification operations, allowing unit testing without OS side effects.
/// </summary>
public interface IRouteBackend
{
    bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric);
    bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex);

    /// <summary>
    /// Optional live kernel route check. Returns true if the route is present in the OS routing table,
    /// false if missing (e.g. purged by Windows after Wi-Fi flap/sleep), or null if the backend does not support live queries.
    /// </summary>
    bool? RouteExistsInKernel(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex) => null;

    /// <summary>
    /// Optional bulk snapshot of live kernel routes for a given address family (AF_INET or AF_INET6).
    /// Allows O(1) reconciliation across hundreds of CIDR routes without repeated table allocations.
    /// </summary>
    IReadOnlyList<NativeRouteHelper.KernelRouteInfo>? GetKernelRouteSnapshot(ushort family) => null;
}

/// <summary>
/// Default route backend delegating to NativeRouteHelper (Win32 P/Invoke with route.exe fallback).
/// </summary>
public class NativeRouteBackend : IRouteBackend
{
    public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric)
    {
        return NativeRouteHelper.AddRoute(destination, prefixLength, gateway, interfaceIndex, metric);
    }

    public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
    {
        return NativeRouteHelper.DeleteRoute(destination, prefixLength, gateway, interfaceIndex);
    }

    public bool? RouteExistsInKernel(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
    {
        return NativeRouteHelper.HasExactKernelRoute(destination, prefixLength, gateway, interfaceIndex);
    }

    public IReadOnlyList<NativeRouteHelper.KernelRouteInfo>? GetKernelRouteSnapshot(ushort family)
    {
        return NativeRouteHelper.GetKernelRoutes(family);
    }
}

/// <summary>
/// Interface for physical gateway detection strategy.
/// </summary>
public interface IPhysicalGatewayDetector
{
    (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway();
}

/// <summary>
/// Multi-tier physical gateway detector:
/// 0. Native Win32 GetIpForwardTable2 + GetBestRoute2 (sub-millisecond, respects true Windows route metrics)
/// 1. System.Net.NetworkInformation (sub-millisecond managed interface query)
/// 2. PowerShell Get-NetRoute (filtering out virtual adapters)
/// 3. route.exe print 0.0.0.0 parsing
/// </summary>
public class PhysicalGatewayDetector : IPhysicalGatewayDetector
{
    private static readonly string[] VirtualAdapterKeywords = new[]
    {
        "wireguard",
        "wintun",
        "tap",
        "openvpn",
        "tailscale",
        "zerotier",
        "nordlynx",
        "cloudflare",
        "warp",
        "anyconnect",
        "fortinet",
        "hyper-v",
        "vethernet",
        "virtual",
        "vmware",
        "virtualbox",
        "loopback",
        "pseudo",
        "bluetooth",
        "sing-box",
        "clash",
        "v2ray",
        "outline",
        "radmin",
        "hamachi",
        "docker",
        "wsl",
        "npcap",
        "km-test"
    };

    public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway()
    {
        // Tier 0: Native Win32 kernel routing table (respects true Windows route metrics)
        try
        {
            var candidate = DetectViaKernelRoutingTable();
            if (candidate.gatewayIp != null)
            {
                return candidate;
            }
        }
        catch
        {
            // Fall through to Tier 1
        }

        // Tier 1: System.Net.NetworkInformation
        try
        {
            var candidate = DetectViaNetworkInterfaces();
            if (candidate.gatewayIp != null)
            {
                return candidate;
            }
        }
        catch
        {
            // Fall through to Tier 2
        }

        // Tier 2: PowerShell Get-NetRoute
        try
        {
            var candidate = DetectViaPowerShell();
            if (candidate.gatewayIp != null)
            {
                return candidate;
            }
        }
        catch
        {
            // Fall through to Tier 3
        }

        // Tier 3: route.exe print 0.0.0.0
        try
        {
            var candidate = DetectViaRoutePrint();
            if (candidate.gatewayIp != null)
            {
                return candidate;
            }
        }
        catch
        {
            // Failed
        }

        return (null, null, null);
    }

    public static bool IsVirtualAdapter(string name, string description)
    {
        var combined = $"{name} {description}";
        return VirtualAdapterKeywords.Any(k => combined.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Tier 0 detector: queries Windows kernel routing table directly via GetIpForwardTable2 / GetBestRoute2.
    /// Respects actual Windows route metrics so active Wi-Fi is never beaten by a disconnected/LAN-only Ethernet
    /// or unrecognized virtual adapter.
    /// </summary>
    public static (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectViaKernelRoutingTable()
    {
        if (!OperatingSystem.IsWindows())
            return (null, null, null);

        // Map Up, non-virtual IPv4 physical interfaces by interface index
        var physicalNics = new Dictionary<uint, (string Name, int TypePriority)>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                continue;
            if (IsVirtualAdapter(nic.Name, nic.Description))
                continue;
            if (!nic.Supports(NetworkInterfaceComponent.IPv4))
                continue;

            try
            {
                var ipProps = nic.GetIPProperties();
                var v4Props = ipProps.GetIPv4Properties();
                if (v4Props == null || v4Props.Index <= 0)
                    continue;

                // Require at least one valid non-loopback, non-APIPA IPv4 unicast address
                bool hasValidUnicast = ipProps.UnicastAddresses.Any(u =>
                    u.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(u.Address) &&
                    !u.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal));
                if (!hasValidUnicast)
                    continue;

                var typePriority = nic.NetworkInterfaceType switch
                {
                    NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet => 1,
                    NetworkInterfaceType.Wireless80211 => 2,
                    _ => 3
                };

                physicalNics[(uint)v4Props.Index] = (nic.Name, typePriority);
            }
            catch
            {
                // Skip uninitialized adapters
            }
        }

        if (physicalNics.Count == 0)
            return (null, null, null);

        // If no VPN is currently overriding 1.1.1.1, GetBestRoute2 tells us the exact physical default interface Windows prefers!
        uint preferredIfIndex = 0;
        if (NativeRouteHelper.TryGetBestRoute(IPAddress.Parse("1.1.1.1"), out var probeRoute) &&
            probeRoute != null &&
            physicalNics.ContainsKey(probeRoute.InterfaceIndex) &&
            !probeRoute.NextHop.Equals(IPAddress.Any) &&
            !IPAddress.IsLoopback(probeRoute.NextHop))
        {
            preferredIfIndex = probeRoute.InterfaceIndex;
        }

        var routes = NativeRouteHelper.GetKernelRoutes(NativeRouteHelper.AF_INET);
        var ifMetricCache = new Dictionary<uint, uint>();
        var candidates = new List<(string GatewayIp, int IfIndex, string Alias, int BestMatchRank, ulong EffectiveMetric, int TypePriority)>();

        foreach (var r in routes)
        {
            if (r.PrefixLength != 0 || !r.Destination.Equals(IPAddress.Any))
                continue;

            if (!physicalNics.TryGetValue(r.InterfaceIndex, out var nicInfo))
                continue;

            var gwStr = r.NextHop.ToString();
            if (gwStr == "0.0.0.0" || IPAddress.IsLoopback(r.NextHop) || gwStr.StartsWith("169.254.", StringComparison.Ordinal))
                continue;

            if (!ifMetricCache.TryGetValue(r.InterfaceIndex, out var ifMetric))
            {
                ifMetric = NativeRouteHelper.TryGetInterfaceMetric(r.InterfaceIndex, out var queriedMetric, NativeRouteHelper.AF_INET)
                    ? queriedMetric
                    : 0u;
                ifMetricCache[r.InterfaceIndex] = ifMetric;
            }

            // Windows total effective metric = InterfaceMetric + RouteMetric offset
            ulong effectiveMetric = (ulong)ifMetric + r.Metric;
            int bestRank = (preferredIfIndex != 0 && r.InterfaceIndex == preferredIfIndex) ? 0 : 1;
            candidates.Add((gwStr, (int)r.InterfaceIndex, nicInfo.Name, bestRank, effectiveMetric, nicInfo.TypePriority));
        }

        if (candidates.Count > 0)
        {
            var best = candidates
                .OrderBy(c => c.BestMatchRank)
                .ThenBy(c => c.EffectiveMetric)
                .ThenBy(c => c.TypePriority)
                .First();
            return (best.GatewayIp, best.IfIndex, best.Alias);
        }

        return (null, null, null);
    }

    public static (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectViaNetworkInterfaces()
    {
        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.OperationalStatus == OperationalStatus.Up)
            .Where(nic => nic.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                          nic.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .Where(nic => !IsVirtualAdapter(nic.Name, nic.Description))
            .ToList();

        var ranked = new List<(string gatewayIp, int ifIndex, string alias, int priority)>();

        foreach (var nic in interfaces)
        {
            if (!nic.Supports(NetworkInterfaceComponent.IPv4))
                continue;

            var ipProps = nic.GetIPProperties();
            bool hasValidUnicast = ipProps.UnicastAddresses.Any(u =>
                u.Address.AddressFamily == AddressFamily.InterNetwork &&
                !IPAddress.IsLoopback(u.Address) &&
                !u.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal));
            if (!hasValidUnicast)
                continue;
            int ifIndex = -1;
            try
            {
                var ipv4Props = ipProps.GetIPv4Properties();
                ifIndex = ipv4Props?.Index ?? -1;
            }
            catch
            {
                // Non-IPv4 or uninitialized adapter
            }

            // Priority: Ethernet (1), Wireless (2), Other (3)
            var priority = nic.NetworkInterfaceType switch
            {
                NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet => 1,
                NetworkInterfaceType.Wireless80211 => 2,
                _ => 3
            };

            foreach (var gw in ipProps.GatewayAddresses)
            {
                if (gw.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(gw.Address) &&
                    gw.Address.ToString() != "0.0.0.0" &&
                    !gw.Address.ToString().StartsWith("169.254."))
                {
                    ranked.Add((gw.Address.ToString(), ifIndex, nic.Name, priority));
                    break;
                }
            }
        }

        if (ranked.Count > 0)
        {
            var best = ranked.OrderBy(r => r.priority).First();
            return (best.gatewayIp, best.ifIndex > 0 ? best.ifIndex : null, best.alias);
        }

        return (null, null, null);
    }

    public static (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectViaPowerShell()
    {
        var psScript =
            "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | " +
            "Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -notmatch 'WireGuard|TAP|OpenVPN|Tailscale|Wintun|Hyper-V|vEthernet|ZeroTier|NordLynx|Cloudflare|WARP' } | " +
            "Sort-Object RouteMetric | " +
            "Select-Object -First 1 InterfaceIndex, InterfaceAlias, NextHop | " +
            "ConvertTo-Json -Compress";

        var base64Command = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(psScript));

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {base64Command}",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        try
        {
            using var proc = Process.Start(psi);
            if (proc == null) return (null, null, null);

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(4000))
            {
                try { proc.Kill(); } catch { }
                return (null, null, null);
            }

            Task.WaitAll(stdoutTask, stderrTask);
            var output = stdoutTask.Result;

            if (proc.ExitCode == 0 && !string.IsNullOrWhiteSpace(output))
            {
                using var doc = JsonDocument.Parse(output);
                var root = doc.RootElement;
                if (root.TryGetProperty("NextHop", out var nextHopProp) &&
                    root.TryGetProperty("InterfaceIndex", out var ifIndexProp))
                {
                    var nextHop = nextHopProp.GetString();
                    var ifIndex = ifIndexProp.GetInt32();
                    var alias = root.TryGetProperty("InterfaceAlias", out var aliasProp) ? aliasProp.GetString() : "Physical Adapter";

                    if (!string.IsNullOrEmpty(nextHop))
                    {
                        return (nextHop, ifIndex, alias);
                    }
                }
            }
        }
        catch
        {
            // Suppress PowerShell execution failures
        }

        return (null, null, null);
    }

    public static (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectViaRoutePrint()
    {
        var psi = new ProcessStartInfo
        {
            FileName = "route.exe",
            Arguments = "print 0.0.0.0",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        try
        {
            using var proc = Process.Start(psi);
            if (proc == null) return (null, null, null);

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(3000))
            {
                try { proc.Kill(); } catch { }
                return (null, null, null);
            }

            Task.WaitAll(stdoutTask, stderrTask);
            var output = stdoutTask.Result;

            var lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var line in lines)
            {
                var parts = line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 5 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0")
                {
                    var gw = parts[2];
                    if (!gw.Equals("On-link", StringComparison.OrdinalIgnoreCase) &&
                        !gw.StartsWith("127.") &&
                        !gw.StartsWith("169.254"))
                    {
                        int? resolvedIfIndex = null;
                        string? resolvedAlias = null;
                        try
                        {
                            if (IPAddress.TryParse(parts[3], out var localIfIp))
                            {
                                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                                {
                                    var props = nic.GetIPProperties();
                                    if (props.UnicastAddresses.Any(u => u.Address.Equals(localIfIp)))
                                    {
                                        try
                                        {
                                            resolvedIfIndex = props.GetIPv4Properties()?.Index;
                                            resolvedAlias = nic.Name;
                                        }
                                        catch { }
                                        break;
                                    }
                                }
                            }
                        }
                        catch { }

                        return (gw, resolvedIfIndex, resolvedAlias ?? "Default Physical Gateway");
                    }
                }
            }
        }
        catch { }

        return (null, null, null);
    }
}

/// <summary>
/// Route Manager for FireGuard Split Tunneling.
/// Detects physical gateway, manages /32 host and CIDR subnet routes, persists state,
/// and recovers/cleans up orphaned routes after crashes or unexpected terminations.
/// </summary>
public class RouteManager
{
    private readonly object _lock = new();
    private readonly object _fileLock = new();
    private readonly IRouteBackend _backend;
    private readonly IPhysicalGatewayDetector _detector;
    private readonly Dictionary<string, ActiveRouteEntry> _activeRoutes = new(StringComparer.OrdinalIgnoreCase);

    public string? PhysicalGateway { get; private set; }
    public int? InterfaceIndex { get; private set; }
    public string? InterfaceAlias { get; private set; }
    public string? PhysicalLocalIpv4 { get; private set; }
    public string StateFilePath { get; }

    public IReadOnlyDictionary<string, ActiveRouteEntry> ActiveRoutes
    {
        get
        {
            lock (_lock)
            {
                return new Dictionary<string, ActiveRouteEntry>(_activeRoutes, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// Fired synchronously OUTSIDE RouteManager._lock whenever new IPv4 bypass host/CIDR routes are committed.
    /// Allows WFP physical-interface leak guard to add Weight-12 permits before DnsProxy replies to clients.
    /// </summary>
    public event Action<IReadOnlyList<string>>? Ipv4RoutesAdded;

    /// <summary>
    /// Fired synchronously OUTSIDE RouteManager._lock whenever IPv4 bypass host/CIDR routes are removed
    /// (and no other tracked route entry shares the same normalized IPv4 network/prefix).
    /// </summary>
    public event Action<IReadOnlyList<string>>? Ipv4RoutesRemoved;

    /// <summary>
    /// Fired synchronously OUTSIDE RouteManager._lock when CleanupAllRoutes clears all tracked routes.
    /// </summary>
    public event Action? RoutesCleared;

    /// <summary>
    /// Returns a thread-safe snapshot of all active IPv4 bypass destinations normalized to canonical "ip/prefix".
    /// </summary>
    public List<string> GetActiveIpv4BypassTargets()
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        lock (_lock)
        {
            foreach (var key in _activeRoutes.Keys)
            {
                if (WfpIpv4Cidr.TryParse(key, out var cidr))
                {
                    results.Add(cidr.Canonical);
                }
            }
        }
        return results.ToList();
    }

    private bool HasAnotherEntryForSameIpv4TargetLocked(string removedKey, IPAddress netAddr, int prefixLen)
    {
        var canonical = $"{netAddr}/{prefixLen}";
        var hostStr = prefixLen == 32 ? netAddr.ToString() : null;
        foreach (var k in _activeRoutes.Keys)
        {
            if (k.Equals(removedKey, StringComparison.OrdinalIgnoreCase))
                continue;

            if (k.Equals(canonical, StringComparison.OrdinalIgnoreCase) ||
                (hostStr != null && k.Equals(hostStr, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }
        return false;
    }

    private void NotifyIpv4RoutesAdded(IReadOnlyList<string> targets)
    {
        if (targets.Count == 0)
            return;
        try { Ipv4RoutesAdded?.Invoke(targets); } catch { }
    }

    private void NotifyIpv4RoutesRemoved(IReadOnlyList<string> targets)
    {
        if (targets.Count == 0)
            return;
        try { Ipv4RoutesRemoved?.Invoke(targets); } catch { }
    }

    private void NotifyRoutesCleared()
    {
        try { RoutesCleared?.Invoke(); } catch { }
    }

    public RouteManager(
        string? stateFilePath = null,
        IRouteBackend? routeBackend = null,
        IPhysicalGatewayDetector? gatewayDetector = null,
        bool autoCleanupOrphaned = true)
    {
        _backend = routeBackend ?? new NativeRouteBackend();
        _detector = gatewayDetector ?? new PhysicalGatewayDetector();

        if (!string.IsNullOrEmpty(stateFilePath))
        {
            StateFilePath = stateFilePath;
        }
        else
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localAppData))
            {
                localAppData = AppContext.BaseDirectory;
            }
            var dir = Path.Combine(localAppData, "WireGuardSplitTunnel");
            try { Directory.CreateDirectory(dir); } catch { }
            StateFilePath = Path.Combine(dir, "active_routes.json");
        }

        if (autoCleanupOrphaned)
        {
            RecoverAndCleanupOrphanedRoutes();
        }
    }

    /// <summary>
    /// Detects physical network interface and default gateway, filtering out virtual and VPN adapters.
    /// </summary>
    public (string? gateway, int? ifIndex, string? alias) DetectPhysicalGateway()
    {
        lock (_lock)
        {
            var (gw, ifIndex, alias) = _detector.DetectGateway();
            if (gw != null)
            {
                PhysicalGateway = gw;
                InterfaceIndex = ifIndex;
                InterfaceAlias = alias ?? "Physical Adapter";
                PhysicalLocalIpv4 = ResolvePhysicalLocalIpv4(ifIndex, gw);
            }
            else
            {
                PhysicalLocalIpv4 = null;
            }
            return (PhysicalGateway, InterfaceIndex, InterfaceAlias);
        }
    }

    /// <summary>
    /// Refreshes and returns the current local unicast IPv4 address of the active physical adapter (BP-10).
    /// Handles same-gateway DHCP local IP renewals where PhysicalGateway and InterfaceIndex remain unchanged.
    /// </summary>
    public IPAddress? RefreshPhysicalLocalIpv4()
    {
        lock (_lock)
        {
            var ipStr = ResolvePhysicalLocalIpv4(InterfaceIndex, PhysicalGateway);
            PhysicalLocalIpv4 = ipStr;
            return !string.IsNullOrEmpty(ipStr) && IPAddress.TryParse(ipStr, out var parsed) ? parsed : null;
        }
    }

    /// <summary>
    /// Resolves the active physical NIC's primary IPv4 unicast address matching the detected interface index or gateway.
    /// </summary>
    public static string? ResolvePhysicalLocalIpv4(int? interfaceIndex, string? gatewayIp)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                    continue;
                if (PhysicalGatewayDetector.IsVirtualAdapter(nic.Name, nic.Description))
                    continue;
                if (!nic.Supports(NetworkInterfaceComponent.IPv4))
                    continue;

                var props = nic.GetIPProperties();
                int? nicIndex = null;
                try { nicIndex = props.GetIPv4Properties()?.Index; } catch { }

                bool indexMatches = interfaceIndex.HasValue && interfaceIndex.Value > 0 && nicIndex == interfaceIndex.Value;
                bool gwMatches = !string.IsNullOrEmpty(gatewayIp) &&
                    props.GatewayAddresses.Any(g => string.Equals(g.Address.ToString(), gatewayIp, StringComparison.OrdinalIgnoreCase));

                if (indexMatches || gwMatches)
                {
                    var unicast = props.UnicastAddresses.FirstOrDefault(u =>
                        u.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !IPAddress.IsLoopback(u.Address) &&
                        !u.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal));
                    if (unicast != null)
                        return unicast.Address.ToString();
                }
            }
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Manually sets the physical gateway and optional interface index/alias.
    /// </summary>
    public void SetManualGateway(string gateway, int? ifIndex = null, string? alias = null)
    {
        lock (_lock)
        {
            PhysicalGateway = gateway;
            InterfaceIndex = ifIndex;
            InterfaceAlias = alias ?? "Manual Adapter";
        }
    }

    /// <summary>
    /// Concurrently adds /32 host routes pointing to the physical gateway.
    /// Filters loopback, invalid, and optionally private IPs.
    /// Returns only the list of newly and successfully added IP routes.
    /// </summary>
    public List<string> AddBypassHosts(IEnumerable<string> ips, string domain = "", bool allowPrivate = false)
    {
        return AddOrEnsureBypassHostsInternal(ips, domain, allowPrivate, verifyExistingInKernel: false);
    }

    /// <summary>
    /// Ensures /32 host routes for <paramref name="ips"/> exist BOTH in memory AND in the live Windows
    /// kernel routing table. If Windows silently purged a route (e.g., after a Wi-Fi flap or sleep/wake),
    /// it is re-injected immediately before returning.
    /// Returns the list of newly injected or healed IP routes.
    /// </summary>
    public List<string> EnsureBypassHostsInKernel(IEnumerable<string> ips, string domain = "", bool allowPrivate = false)
    {
        return AddOrEnsureBypassHostsInternal(ips, domain, allowPrivate, verifyExistingInKernel: true);
    }

    private List<string> AddOrEnsureBypassHostsInternal(
        IEnumerable<string> ips,
        string domain,
        bool allowPrivate,
        bool verifyExistingInKernel)
    {
        var inputList = ips?.ToList() ?? new List<string>();
        if (inputList.Count == 0)
            return new List<string>();

        List<string> successfullyAdded;
        List<string>? evictedNormalized = null;
        bool stateChanged = false;

        lock (_lock)
        {
            if (string.IsNullOrEmpty(PhysicalGateway))
            {
                DetectPhysicalGateway();
            }

            if (string.IsNullOrEmpty(PhysicalGateway) || !IPAddress.TryParse(PhysicalGateway, out var gatewayIp))
            {
                return new List<string>();
            }

            // Filter and validate IPs
            var validIps = new List<string>();
            foreach (var raw in inputList)
            {
                var clean = raw?.Trim() ?? string.Empty;
                if (string.IsNullOrEmpty(clean) || clean == "0.0.0.0" || clean.StartsWith("127."))
                    continue;

                if (!IPAddress.TryParse(clean, out var parsedIp) ||
                    parsedIp.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }

                if (!allowPrivate && clean != PhysicalGateway && NativeRouteHelper.IsPrivateOrLoopback(parsedIp))
                {
                    continue;
                }

                if (!validIps.Contains(clean, StringComparer.OrdinalIgnoreCase))
                {
                    validIps.Add(clean);
                }
            }

            if (validIps.Count == 0)
                return new List<string>();

            var ifIndex = InterfaceIndex.HasValue && InterfaceIndex.Value > 0 ? (uint?)InterfaceIndex.Value : null;
            var neededIps = new List<string>();
            var purgedInKernel = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var ip in validIps)
            {
                if (!_activeRoutes.TryGetValue(ip, out var existingEntry))
                {
                    neededIps.Add(ip);
                    continue;
                }

                if (verifyExistingInKernel && IPAddress.TryParse(ip, out var destIp))
                {
                    var expectedGw = !string.IsNullOrEmpty(existingEntry.Gateway) && IPAddress.TryParse(existingEntry.Gateway, out var egw)
                        ? egw
                        : gatewayIp;
                    uint? expectedIf = existingEntry.InterfaceIndex.HasValue && existingEntry.InterfaceIndex.Value > 0
                        ? (uint?)existingEntry.InterfaceIndex.Value
                        : ifIndex;

                    if (_backend.RouteExistsInKernel(destIp, 32, expectedGw, expectedIf) == false)
                    {
                        neededIps.Add(ip);
                        purgedInKernel.Add(ip);
                    }
                }
            }

            if (neededIps.Count == 0)
                return new List<string>();

            successfullyAdded = new List<string>();

            if (neededIps.Count == 1)
            {
                var targetIp = neededIps[0];
                if (IPAddress.TryParse(targetIp, out var destIp))
                {
                    if (_backend.AddRoute(destIp, 32, gatewayIp, ifIndex, 1))
                    {
                        successfullyAdded.Add(targetIp);
                    }
                }
            }
            else
            {
                var addedBag = new ConcurrentBag<string>();
                Parallel.ForEach(neededIps, new ParallelOptions { MaxDegreeOfParallelism = 4 }, targetIp =>
                {
                    if (IPAddress.TryParse(targetIp, out var destIp))
                    {
                        if (_backend.AddRoute(destIp, 32, gatewayIp, ifIndex, 1))
                        {
                            addedBag.Add(targetIp);
                        }
                    }
                });
                successfullyAdded.AddRange(addedBag);
            }

            if (successfullyAdded.Count > 0)
            {
                var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
                foreach (var ip in successfullyAdded)
                {
                    _activeRoutes[ip] = new ActiveRouteEntry
                    {
                        Type = "host",
                        Domain = domain,
                        AddedAt = now,
                        Gateway = PhysicalGateway,
                        InterfaceIndex = InterfaceIndex
                    };
                }
                stateChanged = true;
            }

            // If a route was confirmed purged from the Windows kernel AND re-injection failed,
            // evict the dead entry from _activeRoutes so UI and DnsProxy never report a phantom route!
            evictedNormalized = null;
            if (purgedInKernel.Count > 0)
            {
                var addedSet = new HashSet<string>(successfullyAdded, StringComparer.OrdinalIgnoreCase);
                foreach (var purgedIp in purgedInKernel)
                {
                    if (!addedSet.Contains(purgedIp) && _activeRoutes.Remove(purgedIp))
                    {
                        stateChanged = true;
                        if (WfpIpv4Cidr.TryParse(purgedIp, out var evictedCidr) &&
                            IPAddress.TryParse(purgedIp, out var evictedIp) &&
                            !HasAnotherEntryForSameIpv4TargetLocked(purgedIp, evictedIp, 32))
                        {
                            evictedNormalized ??= new List<string>();
                            evictedNormalized.Add(evictedCidr.Canonical);
                        }
                    }
                }
            }
        }

        if (stateChanged)
        {
            SaveLatestState();
        }

        // Fire synchronous WFP notifications strictly OUTSIDE RouteManager._lock (no AB-BA deadlock)
        if (successfullyAdded.Count > 0)
        {
            var addedNormalized = new List<string>(successfullyAdded.Count);
            foreach (var ip in successfullyAdded)
            {
                if (WfpIpv4Cidr.TryParse(ip, out var cidr))
                    addedNormalized.Add(cidr.Canonical);
            }
            NotifyIpv4RoutesAdded(addedNormalized);
        }

        if (evictedNormalized is { Count: > 0 })
        {
            NotifyIpv4RoutesRemoved(evictedNormalized);
        }

        return successfullyAdded;
    }

    /// <summary>
    /// Adds a /32 host route pointing to the physical gateway.
    /// </summary>
    public bool AddBypassHost(string ip, string domain = "", bool allowPrivate = false)
    {
        var clean = ip?.Trim() ?? string.Empty;
        lock (_lock)
        {
            if (_activeRoutes.ContainsKey(clean))
                return true;
        }

        AddBypassHosts(new[] { clean }, domain, allowPrivate);
        lock (_lock)
        {
            return _activeRoutes.ContainsKey(clean);
        }
    }

    public const string Ipv6LeakProtectionCidr = "2000::/3";

    /// <summary>
    /// Injects an IPv6 blackhole / null route (2000::/3 pointing to Loopback) to prevent
    /// direct IPv6 leaks to dual-stack web services and WebRTC STUN.
    /// </summary>
    public bool AddIpv6LeakProtection()
    {
        bool added = false;
        lock (_lock)
        {
            if (_activeRoutes.ContainsKey(Ipv6LeakProtectionCidr))
                return true;

            var dest = IPAddress.Parse("2000::");
            var gw = IPAddress.IPv6Loopback;
            uint loopbackIfIndex = NativeRouteHelper.GetLoopbackInterfaceIndex();

            if (_backend.AddRoute(dest, 3, gw, loopbackIfIndex, 1))
            {
                _activeRoutes[Ipv6LeakProtectionCidr] = new ActiveRouteEntry
                {
                    Type = "ipv6_blackhole",
                    Domain = "IPv6 Leak Protection (Anti-Fingerprint Shield)",
                    AddedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0,
                    Gateway = "::1",
                    InterfaceIndex = (int)loopbackIfIndex
                };
                added = true;
            }
        }

        if (added)
        {
            SaveLatestState();
            return true;
        }

        return false;
    }

    /// <summary>
    /// Removes the IPv6 blackhole route.
    /// </summary>
    public bool RemoveIpv6LeakProtection()
    {
        bool deleted;
        bool stateChanged = false;
        lock (_lock)
        {
            if (!_activeRoutes.ContainsKey(Ipv6LeakProtectionCidr))
                return true;

            var dest = IPAddress.Parse("2000::");
            var gw = IPAddress.IPv6Loopback;
            uint loopbackIfIndex = NativeRouteHelper.GetLoopbackInterfaceIndex();

            deleted = _backend.DeleteRoute(dest, 3, gw, loopbackIfIndex);
            _activeRoutes.Remove(Ipv6LeakProtectionCidr);
            stateChanged = true;
        }

        if (stateChanged)
        {
            SaveLatestState();
        }
        return deleted;
    }

    /// <summary>
    /// Returns true if IPv6 leak protection route is active.
    /// </summary>
    public bool IsIpv6LeakProtectionActive
    {
        get
        {
            lock (_lock)
            {
                return _activeRoutes.ContainsKey(Ipv6LeakProtectionCidr);
            }
        }
    }

    /// <summary>
    /// Adds a subnet CIDR route (e.g. '192.168.1.0/24' or '10.0.0.0/8') pointing to the physical gateway.
    /// </summary>
    public bool AddBypassCidr(string cidr, string domain = "CIDR Bypass")
    {
        IPAddress? networkAddress = null;
        int prefixLength = 32;
        bool isIpv6 = false;

        if (NativeRouteHelper.TryParseCidr(cidr, out var v4Net, out var v4Prefix, out _))
        {
            networkAddress = v4Net;
            prefixLength = v4Prefix;
        }
        else if (NativeRouteHelper.TryParseIpv6Cidr(cidr, out var v6Net, out var v6Prefix))
        {
            networkAddress = v6Net;
            prefixLength = v6Prefix;
            isIpv6 = true;
        }
        else
        {
            return false;
        }

        var normalizedCidr = $"{networkAddress}/{prefixLength}";
        bool added = false;

        lock (_lock)
        {
            if (_activeRoutes.ContainsKey(normalizedCidr))
                return true;

            if (isIpv6)
            {
                var gw = IPAddress.IPv6Loopback;
                uint loopbackIfIndex = NativeRouteHelper.GetLoopbackInterfaceIndex();

                if (_backend.AddRoute(networkAddress, prefixLength, gw, loopbackIfIndex, 1))
                {
                    _activeRoutes[normalizedCidr] = new ActiveRouteEntry
                    {
                        Type = "cidr",
                        Domain = domain,
                        AddedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0,
                        Gateway = "::1",
                        InterfaceIndex = (int)loopbackIfIndex
                    };
                    added = true;
                }
            }
            else
            {
                if (string.IsNullOrEmpty(PhysicalGateway))
                {
                    DetectPhysicalGateway();
                }

                if (string.IsNullOrEmpty(PhysicalGateway) || !IPAddress.TryParse(PhysicalGateway, out var gatewayIp))
                {
                    return false;
                }

                var ifIndex = InterfaceIndex.HasValue && InterfaceIndex.Value > 0 ? (uint?)InterfaceIndex.Value : null;
                if (_backend.AddRoute(networkAddress, prefixLength, gatewayIp, ifIndex, 1))
                {
                    _activeRoutes[normalizedCidr] = new ActiveRouteEntry
                    {
                        Type = "cidr",
                        Domain = domain,
                        AddedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0,
                        Gateway = PhysicalGateway,
                        InterfaceIndex = InterfaceIndex
                    };
                    added = true;
                }
            }
        }

        if (added)
        {
            SaveLatestState();
            if (!isIpv6)
            {
                NotifyIpv4RoutesAdded(new[] { normalizedCidr });
            }
            return true;
        }

        return false;
    }

    /// <summary>
    /// Batch-injects multiple CIDR subnet routes (e.g. 249 Iranian GeoIP subnets) and persists state ONCE
    /// instead of rewriting active_routes.json on every single subnet.
    /// </summary>
    public int AddBypassCidrs(IEnumerable<string> cidrs, string domain = "CIDR Bypass")
    {
        var inputList = cidrs?.ToList() ?? new List<string>();
        if (inputList.Count == 0)
            return 0;

        var parsedV4 = new List<(string Key, IPAddress Net, int Prefix)>();
        var parsedV6 = new List<(string Key, IPAddress Net, int Prefix)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in inputList)
        {
            if (NativeRouteHelper.TryParseCidr(raw, out var v4Net, out var v4Prefix, out _))
            {
                var key = $"{v4Net}/{v4Prefix}";
                if (seen.Add(key))
                    parsedV4.Add((key, v4Net, v4Prefix));
            }
            else if (NativeRouteHelper.TryParseIpv6Cidr(raw, out var v6Net, out var v6Prefix))
            {
                var key = $"{v6Net}/{v6Prefix}";
                if (seen.Add(key))
                    parsedV6.Add((key, v6Net, v6Prefix));
            }
        }

        if (parsedV4.Count == 0 && parsedV6.Count == 0)
            return 0;

        int injectedCount = 0;
        bool stateChanged = false;
        var newlyAddedV4Cidrs = new List<string>();

        lock (_lock)
        {
            // Ensure gateway for IPv4 batch
            IPAddress? gatewayIp = null;
            uint? ifIndex = null;
            if (parsedV4.Count > 0)
            {
                if (string.IsNullOrEmpty(PhysicalGateway))
                {
                    DetectPhysicalGateway();
                }

                if (!string.IsNullOrEmpty(PhysicalGateway) && IPAddress.TryParse(PhysicalGateway, out var parsedGw))
                {
                    gatewayIp = parsedGw;
                    ifIndex = InterfaceIndex.HasValue && InterfaceIndex.Value > 0 ? (uint?)InterfaceIndex.Value : null;
                }
            }

            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

            if (gatewayIp != null && parsedV4.Count > 0)
            {
                var neededV4 = parsedV4.Where(x => !_activeRoutes.ContainsKey(x.Key)).ToList();
                injectedCount += parsedV4.Count - neededV4.Count;

                if (neededV4.Count > 0)
                {
                    foreach (var item in neededV4)
                    {
                        if (_backend.AddRoute(item.Net, item.Prefix, gatewayIp, ifIndex, 1))
                        {
                            _activeRoutes[item.Key] = new ActiveRouteEntry
                            {
                                Type = "cidr",
                                Domain = domain,
                                AddedAt = now,
                                Gateway = PhysicalGateway!,
                                InterfaceIndex = InterfaceIndex
                            };
                            injectedCount++;
                            newlyAddedV4Cidrs.Add(item.Key);
                            stateChanged = true;
                        }
                    }
                }
            }

            if (parsedV6.Count > 0)
            {
                var gw6 = IPAddress.IPv6Loopback;
                uint loopbackIf = NativeRouteHelper.GetLoopbackInterfaceIndex();
                foreach (var item in parsedV6)
                {
                    if (_activeRoutes.ContainsKey(item.Key))
                    {
                        injectedCount++;
                        continue;
                    }
                    if (_backend.AddRoute(item.Net, item.Prefix, gw6, loopbackIf, 1))
                    {
                        _activeRoutes[item.Key] = new ActiveRouteEntry
                        {
                            Type = "cidr",
                            Domain = domain,
                            AddedAt = now,
                            Gateway = "::1",
                            InterfaceIndex = (int)loopbackIf
                        };
                        injectedCount++;
                        stateChanged = true;
                    }
                }
            }
        }

        if (stateChanged)
        {
            SaveLatestState();
        }

        if (newlyAddedV4Cidrs.Count > 0)
        {
            NotifyIpv4RoutesAdded(newlyAddedV4Cidrs);
        }

        return injectedCount;
    }

    /// <summary>
    /// Re-detects the physical gateway and reconciles all tracked routes against the Windows kernel
    /// routing table after a network change, Wi-Fi flap, or wake-from-sleep.
    /// - If the gateway or interface changed, deletes stale routes on the old gateway and re-injects on the new one.
    /// - If the gateway stayed the same, re-injects any routes Windows silently purged from the kernel.
    /// </summary>
    public (bool GatewayChanged, int ReconciledCount, int FailedCount) ReconcileRoutesAfterNetworkChange(bool forceReinjectIfUnknown = true)
    {
        bool gatewayChanged = false;
        int reconciled = 0;
        int failed = 0;
        bool stateChanged = false;
        List<string>? removedDuringReconcile = null;

        lock (_lock)
        {
            var prevGw = PhysicalGateway;
            var prevIfIndex = InterfaceIndex;

            var (newGw, newIfIndex, newAlias) = _detector.DetectGateway();
            if (string.IsNullOrEmpty(newGw) || !IPAddress.TryParse(newGw, out var newGatewayIp))
            {
                return (false, 0, 0);
            }

            gatewayChanged = !string.Equals(prevGw, newGw, StringComparison.OrdinalIgnoreCase) ||
                             prevIfIndex != newIfIndex;

            PhysicalGateway = newGw;
            InterfaceIndex = newIfIndex;
            InterfaceAlias = newAlias ?? "Physical Adapter";

            uint? targetIfIndex = newIfIndex.HasValue && newIfIndex.Value > 0 ? (uint?)newIfIndex.Value : null;
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
            var entriesSnapshot = _activeRoutes.ToList();

            // Bulk-fetch kernel routing table ONCE (O(1) lookup per route) instead of per-CIDR table dumps
            var v4Snapshot = _backend.GetKernelRouteSnapshot(NativeRouteHelper.AF_INET);
            HashSet<(string Dest, int Prefix, string NextHop, uint IfIdx)>? v4ExactSet = null;
            HashSet<(string Dest, int Prefix, string NextHop)>? v4AnyIfSet = null;
            if (v4Snapshot != null)
            {
                v4ExactSet = new HashSet<(string, int, string, uint)>();
                v4AnyIfSet = new HashSet<(string, int, string)>();
                foreach (var r in v4Snapshot)
                {
                    var d = r.Destination.ToString();
                    var nh = r.NextHop.ToString();
                    v4ExactSet.Add((d, r.PrefixLength, nh, r.InterfaceIndex));
                    v4AnyIfSet.Add((d, r.PrefixLength, nh));
                }
            }

            HashSet<(string Dest, int Prefix, string NextHop, uint IfIdx)>? v6ExactSet = null;
            if (entriesSnapshot.Any(kvp => kvp.Key.Contains(':')))
            {
                var v6Snapshot = _backend.GetKernelRouteSnapshot(NativeRouteHelper.AF_INET6);
                if (v6Snapshot != null)
                {
                    v6ExactSet = new HashSet<(string, int, string, uint)>();
                    foreach (var r in v6Snapshot)
                    {
                        v6ExactSet.Add((r.Destination.ToString(), r.PrefixLength, r.NextHop.ToString(), r.InterfaceIndex));
                    }
                }
            }

            foreach (var (target, entry) in entriesSnapshot)
            {
                if (NativeRouteHelper.TryParseIpv6Cidr(target, out var ipv6Addr, out var ipv6Prefix))
                {
                    var gw6 = IPAddress.IPv6Loopback;
                    uint loopbackIf = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                        ? (uint)entry.InterfaceIndex.Value
                        : NativeRouteHelper.GetLoopbackInterfaceIndex();

                    bool? exists = v6ExactSet != null
                        ? v6ExactSet.Contains((ipv6Addr.ToString(), ipv6Prefix, gw6.ToString(), loopbackIf))
                        : _backend.RouteExistsInKernel(ipv6Addr, ipv6Prefix, gw6, loopbackIf);

                    if (exists == false || (exists == null && forceReinjectIfUnknown))
                    {
                        if (_backend.AddRoute(ipv6Addr, ipv6Prefix, gw6, loopbackIf, 1))
                            reconciled++;
                        else
                            failed++;
                    }
                    continue;
                }

                if (!NativeRouteHelper.TryParseCidr(target, out var netAddr, out var prefixLen, out _))
                    continue;

                IPAddress? oldGwIp = !string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var parsedOldGw)
                    ? parsedOldGw
                    : null;
                uint? oldIfIdx = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                    ? (uint?)entry.InterfaceIndex.Value
                    : null;

                // Do not migrate the old network's router IP onto the new network!
                if (gatewayChanged &&
                    !string.IsNullOrEmpty(prevGw) &&
                    target.Equals(prevGw, StringComparison.OrdinalIgnoreCase) &&
                    entry.Domain.Equals("Domestic DNS Resolver", StringComparison.OrdinalIgnoreCase))
                {
                    if (oldGwIp != null)
                    {
                        try { _backend.DeleteRoute(netAddr, prefixLen, oldGwIp, oldIfIdx); } catch { }
                    }
                    _activeRoutes.Remove(target);
                    stateChanged = true;
                    if (!HasAnotherEntryForSameIpv4TargetLocked(target, netAddr, prefixLen))
                    {
                        removedDuringReconcile ??= new List<string>();
                        removedDuringReconcile.Add($"{netAddr}/{prefixLen}");
                    }
                    continue;
                }

                bool entryNeedsMigration = gatewayChanged ||
                                           !string.Equals(entry.Gateway, newGw, StringComparison.OrdinalIgnoreCase) ||
                                           entry.InterfaceIndex != newIfIndex;

                if (entryNeedsMigration)
                {
                    // Clean up stale route on old gateway/interface before migrating
                    if (oldGwIp != null)
                    {
                        try { _backend.DeleteRoute(netAddr, prefixLen, oldGwIp, oldIfIdx); } catch { }
                    }

                    if (_backend.AddRoute(netAddr, prefixLen, newGatewayIp, targetIfIndex, 1))
                    {
                        entry.Gateway = newGw;
                        entry.InterfaceIndex = newIfIndex;
                        entry.AddedAt = now;
                        reconciled++;
                        stateChanged = true;
                    }
                    else
                    {
                        failed++;
                    }
                }
                else
                {
                    bool? exists;
                    if (v4ExactSet != null && v4AnyIfSet != null)
                    {
                        exists = targetIfIndex.HasValue && targetIfIndex.Value > 0
                            ? v4ExactSet.Contains((netAddr.ToString(), prefixLen, newGatewayIp.ToString(), targetIfIndex.Value))
                            : v4AnyIfSet.Contains((netAddr.ToString(), prefixLen, newGatewayIp.ToString()));
                    }
                    else
                    {
                        exists = _backend.RouteExistsInKernel(netAddr, prefixLen, newGatewayIp, targetIfIndex);
                    }

                    if (exists == false || (exists == null && forceReinjectIfUnknown))
                    {
                        if (_backend.AddRoute(netAddr, prefixLen, newGatewayIp, targetIfIndex, 1))
                            reconciled++;
                        else
                            failed++;
                    }
                }
            }
        }

        if (stateChanged)
        {
            SaveLatestState();
        }

        if (removedDuringReconcile is { Count: > 0 })
        {
            NotifyIpv4RoutesRemoved(removedDuringReconcile);
        }

        return (gatewayChanged, reconciled, failed);
    }

    /// <summary>
    /// Removes an injected bypass route by destination IP or CIDR.
    /// </summary>
    public bool RemoveBypassRoute(string ipOrCidr)
    {
        if (string.IsNullOrWhiteSpace(ipOrCidr))
            return false;

        var target = ipOrCidr.Trim();
        bool isIpv4 = NativeRouteHelper.TryParseCidr(target, out var netAddr, out var prefixLen, out _);
        bool isIpv6 = false;
        if (!isIpv4)
        {
            isIpv6 = NativeRouteHelper.TryParseIpv6Cidr(target, out netAddr, out prefixLen);
        }

        if (!isIpv4 && !isIpv6)
        {
            return false;
        }

        string? removedV4ForNotify = null;
        lock (_lock)
        {
            // Prefer exact key match first so "5.160.1.2/32" and "5.160.1.2" don't collide
            string? keyToRemove = _activeRoutes.ContainsKey(target)
                ? target
                : _activeRoutes.Keys.FirstOrDefault(k =>
                    k.Equals($"{netAddr}/{prefixLen}", StringComparison.OrdinalIgnoreCase) ||
                    (!isIpv6 && prefixLen == 32 && k.Equals(netAddr.ToString(), StringComparison.OrdinalIgnoreCase)) ||
                    (isIpv6 && prefixLen == 128 && k.Equals(netAddr.ToString(), StringComparison.OrdinalIgnoreCase)));

            IPAddress? gw = null;
            uint? ifIndex = null;

            if (keyToRemove != null && _activeRoutes.TryGetValue(keyToRemove, out var entry))
            {
                if (!string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var entryGw))
                {
                    gw = entryGw;
                }
                if (entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0)
                {
                    ifIndex = (uint)entry.InterfaceIndex.Value;
                }
            }

            if (isIpv6)
            {
                gw ??= IPAddress.IPv6Loopback;
                ifIndex ??= NativeRouteHelper.GetLoopbackInterfaceIndex();
            }
            else
            {
                if (gw == null && !string.IsNullOrEmpty(PhysicalGateway) && IPAddress.TryParse(PhysicalGateway, out var parsedGw))
                {
                    gw = parsedGw;
                }
                if (!ifIndex.HasValue && InterfaceIndex.HasValue && InterfaceIndex.Value > 0)
                {
                    ifIndex = (uint)InterfaceIndex.Value;
                }
            }

            // If another tracked entry still owns the exact same kernel destination/prefix
            // (e.g., "ip" owned by Tunnel Endpoint while removing "ip/32" Static Bypass Rule),
            // untrack only keyToRemove and keep the shared kernel route alive!
            bool sharedWithAnotherEntry = keyToRemove != null && _activeRoutes.Keys.Any(k =>
                !k.Equals(keyToRemove, StringComparison.OrdinalIgnoreCase) &&
                (k.Equals($"{netAddr}/{prefixLen}", StringComparison.OrdinalIgnoreCase) ||
                 (!isIpv6 && prefixLen == 32 && k.Equals(netAddr.ToString(), StringComparison.OrdinalIgnoreCase)) ||
                 (isIpv6 && prefixLen == 128 && k.Equals(netAddr.ToString(), StringComparison.OrdinalIgnoreCase))));

            bool deleted = sharedWithAnotherEntry || _backend.DeleteRoute(netAddr, prefixLen, gw, ifIndex);

            bool stateChanged = false;
            if (keyToRemove != null)
            {
                _activeRoutes.Remove(keyToRemove);
                stateChanged = true;
                if (isIpv4 && !sharedWithAnotherEntry)
                {
                    removedV4ForNotify = $"{netAddr}/{prefixLen}";
                }
            }

            if (!stateChanged)
            {
                return deleted;
            }
        }

        SaveLatestState();
        if (removedV4ForNotify != null)
        {
            NotifyIpv4RoutesRemoved(new[] { removedV4ForNotify });
        }
        return true;
    }

    /// <summary>
    /// Batch-removes all tracked routes whose Domain equals <paramref name="domain"/>
    /// (e.g. removing all 249 "Iran GeoIP Subnet" routes in one lock + single disk write).
    /// </summary>
    public int RemoveRoutesByDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return 0;

        int removed = 0;
        var removedV4ForNotify = new List<string>();
        lock (_lock)
        {
            var targets = _activeRoutes
                .Where(kvp => kvp.Value.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (targets.Count == 0)
                return 0;

            IPAddress? defaultGw = !string.IsNullOrEmpty(PhysicalGateway) && IPAddress.TryParse(PhysicalGateway, out var parsedGw)
                ? parsedGw
                : null;
            uint? defaultIfIndex = InterfaceIndex.HasValue && InterfaceIndex.Value > 0
                ? (uint?)InterfaceIndex.Value
                : null;

            foreach (var (key, entry) in targets)
            {
                bool isIpv4 = NativeRouteHelper.TryParseCidr(key, out var netAddr, out var prefixLen, out _);
                bool isIpv6 = !isIpv4 && NativeRouteHelper.TryParseIpv6Cidr(key, out netAddr, out prefixLen);
                if (!isIpv4 && !isIpv6)
                {
                    _activeRoutes.Remove(key);
                    removed++;
                    continue;
                }

                IPAddress? gw = !string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var entryGw)
                    ? entryGw
                    : (isIpv6 ? IPAddress.IPv6Loopback : defaultGw);
                uint? ifIndex = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                    ? (uint?)entry.InterfaceIndex.Value
                    : (isIpv6 ? NativeRouteHelper.GetLoopbackInterfaceIndex() : defaultIfIndex);

                bool sharedWithAnother = _activeRoutes.Keys.Any(k =>
                    !k.Equals(key, StringComparison.OrdinalIgnoreCase) &&
                    (k.Equals($"{netAddr}/{prefixLen}", StringComparison.OrdinalIgnoreCase) ||
                     (!isIpv6 && prefixLen == 32 && k.Equals(netAddr.ToString(), StringComparison.OrdinalIgnoreCase)) ||
                     (isIpv6 && prefixLen == 128 && k.Equals(netAddr.ToString(), StringComparison.OrdinalIgnoreCase))));

                if (!sharedWithAnother)
                {
                    _backend.DeleteRoute(netAddr, prefixLen, gw, ifIndex);
                    if (isIpv4)
                    {
                        removedV4ForNotify.Add($"{netAddr}/{prefixLen}");
                    }
                }

                _activeRoutes.Remove(key);
                removed++;
            }
        }

        if (removed > 0)
        {
            SaveLatestState();
        }

        if (removedV4ForNotify.Count > 0)
        {
            NotifyIpv4RoutesRemoved(removedV4ForNotify);
        }

        return removed;
    }

    /// <summary>
    /// Cleans up all active bypass routes from the OS routing table and resets state.
    /// </summary>
    public int CleanupAllRoutes()
    {
        int count;
        lock (_lock)
        {
            count = 0;
            IPAddress? gw = null;
            if (!string.IsNullOrEmpty(PhysicalGateway) && IPAddress.TryParse(PhysicalGateway, out var parsedGw))
            {
                gw = parsedGw;
            }

            var ifIndex = InterfaceIndex.HasValue && InterfaceIndex.Value > 0 ? (uint?)InterfaceIndex.Value : null;

            foreach (var (target, entry) in _activeRoutes.ToList())
            {
                if (NativeRouteHelper.TryParseCidr(target, out var netAddr, out var prefixLen, out _))
                {
                    var routeGw = gw;
                    if (!string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var entryGw))
                    {
                        routeGw = entryGw;
                    }
                    var routeIfIndex = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                        ? (uint?)entry.InterfaceIndex.Value
                        : ifIndex;

                    _backend.DeleteRoute(netAddr, prefixLen, routeGw, routeIfIndex);
                    count++;
                }
                else if (NativeRouteHelper.TryParseIpv6Cidr(target, out var ipv6Addr, out var ipv6PrefixLen))
                {
                    IPAddress routeGw = IPAddress.IPv6Loopback;
                    if (!string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var entryGw))
                    {
                        routeGw = entryGw;
                    }
                    var routeIfIndex = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                        ? (uint?)entry.InterfaceIndex.Value
                        : NativeRouteHelper.GetLoopbackInterfaceIndex();

                    _backend.DeleteRoute(ipv6Addr, ipv6PrefixLen, routeGw, routeIfIndex);
                    count++;
                }
            }

            _activeRoutes.Clear();
        }

        SaveLatestState();
        NotifyRoutesCleared();
        return count;
    }

    /// <summary>
    /// Returns a list of active routes formatted for UI tables, ordered by most recently added.
    /// </summary>
    public List<RouteDisplayItem> GetActiveRoutesList()
    {
        lock (_lock)
        {
            var list = new List<RouteDisplayItem>();
            foreach (var (target, entry) in _activeRoutes.OrderByDescending(r => r.Value.AddedAt))
            {
                var timeStr = "";
                try
                {
                    timeStr = DateTimeOffset.FromUnixTimeMilliseconds((long)(entry.AddedAt * 1000)).ToLocalTime().ToString("HH:mm:ss");
                }
                catch
                {
                    timeStr = DateTime.Now.ToString("HH:mm:ss");
                }

                list.Add(new RouteDisplayItem(
                    Target: target,
                    Domain: entry.Domain,
                    Gateway: string.IsNullOrEmpty(entry.Gateway) ? (PhysicalGateway ?? "N/A") : entry.Gateway,
                    AddedAt: timeStr,
                    Type: entry.Type
                ));
            }

            return list;
        }
    }

    /// <summary>
    /// Adopts persisted routes from active_routes.json into in-memory tracking WITHOUT deleting them
    /// from the Windows kernel. Used at startup when WireGuard tunnels are already running so active
    /// endpoint and IPv6 shield routes are preserved seamlessly instead of torn down and re-injected.
    /// </summary>
    public int AdoptPersistedRoutes()
    {
        lock (_lock)
        {
            if (!File.Exists(StateFilePath))
                return 0;

            int adopted = 0;
            try
            {
                var json = File.ReadAllText(StateFilePath);
                var entries = JsonSerializer.Deserialize<Dictionary<string, ActiveRouteEntry>>(json, JsonOptions);
                if (entries != null)
                {
                    foreach (var (target, entry) in entries)
                    {
                        if (!string.IsNullOrWhiteSpace(target) && entry != null && !_activeRoutes.ContainsKey(target))
                        {
                            _activeRoutes[target] = entry;
                            adopted++;
                        }
                    }
                }
            }
            catch
            {
                // Ignore malformed state file
            }

            return adopted;
        }
    }

    /// <summary>
    /// Crash recovery: inspects state file for leftover orphaned routes from previous crashed sessions,
    /// deletes them from the OS routing table, and clears the file.
    /// Guarantees state file reset even on malformed or corrupted JSON.
    /// </summary>
    public int RecoverAndCleanupOrphanedRoutes()
    {
        lock (_lock)
        {
            if (!File.Exists(StateFilePath))
                return 0;

            var cleanedCount = 0;
            try
            {
                var json = File.ReadAllText(StateFilePath);
                var entries = JsonSerializer.Deserialize<Dictionary<string, ActiveRouteEntry>>(json, JsonOptions);
                if (entries != null && entries.Count > 0)
                {
                    foreach (var (target, entry) in entries)
                    {
                        if (NativeRouteHelper.TryParseCidr(target, out var netAddr, out var prefixLen, out _))
                        {
                            IPAddress? gw = null;
                            if (!string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var parsedGw))
                            {
                                gw = parsedGw;
                            }

                            uint? ifIndex = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                                ? (uint)entry.InterfaceIndex.Value
                                : null;

                            _backend.DeleteRoute(netAddr, prefixLen, gw, ifIndex);
                            cleanedCount++;
                        }
                        else if (NativeRouteHelper.TryParseIpv6Cidr(target, out var ipv6Addr, out var ipv6PrefixLen))
                        {
                            IPAddress routeGw = IPAddress.IPv6Loopback;
                            if (!string.IsNullOrEmpty(entry.Gateway) && IPAddress.TryParse(entry.Gateway, out var parsedGw))
                            {
                                routeGw = parsedGw;
                            }
                            uint? ifIndex = entry.InterfaceIndex.HasValue && entry.InterfaceIndex.Value > 0
                                ? (uint)entry.InterfaceIndex.Value
                                : NativeRouteHelper.GetLoopbackInterfaceIndex();

                            _backend.DeleteRoute(ipv6Addr, ipv6PrefixLen, routeGw, ifIndex);
                            cleanedCount++;
                        }
                    }
                }
            }
            catch
            {
                // Suppress parse/recovery exceptions on malformed files
            }
            finally
            {
                try
                {
                    File.WriteAllText(StateFilePath, "{}");
                }
                catch { }
            }

            return cleanedCount;
        }
    }

    private void SaveLatestState()
    {
        lock (_fileLock)
        {
            Dictionary<string, ActiveRouteEntry> snapshot;
            lock (_lock)
            {
                snapshot = new Dictionary<string, ActiveRouteEntry>(_activeRoutes, StringComparer.OrdinalIgnoreCase);
            }

            try
            {
                var dir = Path.GetDirectoryName(StateFilePath);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                var json = JsonSerializer.Serialize(snapshot, JsonOptions);
                var tempPath = StateFilePath + ".tmp";
                File.WriteAllText(tempPath, json);
                File.Move(tempPath, StateFilePath, overwrite: true);
            }
            catch
            {
                // Fallback direct write
                try
                {
                    var json = JsonSerializer.Serialize(snapshot, JsonOptions);
                    File.WriteAllText(StateFilePath, json);
                }
                catch
                {
                    // Suppress persistence write failures during high-speed routing
                }
            }
        }
    }
}
