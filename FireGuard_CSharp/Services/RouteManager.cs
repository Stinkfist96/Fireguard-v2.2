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
}

/// <summary>
/// Interface for physical gateway detection strategy.
/// </summary>
public interface IPhysicalGatewayDetector
{
    (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway();
}

/// <summary>
/// Default 3-tier physical gateway detector:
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
        "bluetooth"
    };

    public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway()
    {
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
    private readonly IRouteBackend _backend;
    private readonly IPhysicalGatewayDetector _detector;
    private readonly Dictionary<string, ActiveRouteEntry> _activeRoutes = new(StringComparer.OrdinalIgnoreCase);

    public string? PhysicalGateway { get; private set; }
    public int? InterfaceIndex { get; private set; }
    public string? InterfaceAlias { get; private set; }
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
            }
            return (PhysicalGateway, InterfaceIndex, InterfaceAlias);
        }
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
        var inputList = ips?.ToList() ?? new List<string>();
        if (inputList.Count == 0)
            return new List<string>();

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
            var neededIps = validIps.Where(ip => !_activeRoutes.ContainsKey(ip)).ToList();

            if (neededIps.Count == 0)
                return new List<string>();

            var successfullyAdded = new List<string>();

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
                SaveState();
            }

            return successfullyAdded;
        }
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

        var added = AddBypassHosts(new[] { clean }, domain, allowPrivate);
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
                SaveState();
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Removes the IPv6 blackhole route.
    /// </summary>
    public bool RemoveIpv6LeakProtection()
    {
        lock (_lock)
        {
            if (!_activeRoutes.ContainsKey(Ipv6LeakProtectionCidr))
                return true;

            var dest = IPAddress.Parse("2000::");
            var gw = IPAddress.IPv6Loopback;
            uint loopbackIfIndex = NativeRouteHelper.GetLoopbackInterfaceIndex();

            var deleted = _backend.DeleteRoute(dest, 3, gw, loopbackIfIndex);
            _activeRoutes.Remove(Ipv6LeakProtectionCidr);
            SaveState();
            return deleted;
        }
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
                    SaveState();
                    return true;
                }
                return false;
            }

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
                SaveState();
                return true;
            }

            return false;
        }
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

        lock (_lock)
        {
            // Locate key in _activeRoutes
            var keyToRemove = _activeRoutes.Keys.FirstOrDefault(k =>
                k.Equals(target, StringComparison.OrdinalIgnoreCase) ||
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

            var deleted = _backend.DeleteRoute(netAddr, prefixLen, gw, ifIndex);

            if (keyToRemove != null)
            {
                _activeRoutes.Remove(keyToRemove);
                SaveState();
            }

            return deleted || keyToRemove != null;
        }
    }

    /// <summary>
    /// Cleans up all active bypass routes from the OS routing table and resets state.
    /// </summary>
    public int CleanupAllRoutes()
    {
        lock (_lock)
        {
            var count = 0;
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
            SaveState();
            return count;
        }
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

    private void SaveState()
    {
        try
        {
            var dir = Path.GetDirectoryName(StateFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(_activeRoutes, JsonOptions);
            var tempPath = StateFilePath + ".tmp";
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, StateFilePath, overwrite: true);
        }
        catch
        {
            // Fallback direct write
            try
            {
                var json = JsonSerializer.Serialize(_activeRoutes, JsonOptions);
                File.WriteAllText(StateFilePath, json);
            }
            catch
            {
                // Suppress persistence write failures during high-speed routing
            }
        }
    }
}
