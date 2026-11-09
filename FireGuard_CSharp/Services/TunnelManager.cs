using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using FireGuard.Models;

namespace FireGuard.Services;

/// <summary>
/// Multi-Tunnel Coordinator managing WireGuard services, endpoint bypass locking,
/// local DNS proxying, corporate DNS scoping, background metrics polling, and seamless running tunnel attachment.
/// </summary>
public class TunnelManager : IDisposable
{
    private readonly object _stateLock = new();
    private readonly HashSet<string> _activeTunnels = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _transitioningTunnels = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _tunnelEndpointRoutes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (List<string> Servers, List<string> Domains)> _tunnelCorpDns = new(StringComparer.OrdinalIgnoreCase);

    private DnsProxy? _dnsProxy;
    private CancellationTokenSource? _pollerCts;
    private Task? _pollerTask;
    private bool _isPollerRunning;
    private int _currentPollerIntervalMs = 2000;
    private bool _disposed;

    public WireGuardService WireGuardService { get; }
    public RouteManager RouteManager { get; }
    public AppSettings AppSettings { get; }
    public WildcardMatcher WildcardMatcher { get; }
    public DnsProxy? DnsProxy => _dnsProxy;

    /// <summary>
    /// Pluggable asynchronous endpoint IP resolver (delegates to Dns.GetHostAddressesAsync by default).
    /// </summary>
    public Func<string, Task<List<string>>>? EndpointResolver { get; set; }

    /// <summary>
    /// Pluggable GeoIP CIDR loader for testing.
    /// </summary>
    public Func<Task<List<string>>>? GeoIpCidrLoader { get; set; }

    public IReadOnlySet<string> ActiveTunnels
    {
        get
        {
            lock (_stateLock)
            {
                return new HashSet<string>(_activeTunnels, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    public IReadOnlyDictionary<string, List<string>> TunnelEndpointRoutes
    {
        get
        {
            lock (_stateLock)
            {
                return new Dictionary<string, List<string>>(_tunnelEndpointRoutes, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    public IReadOnlyDictionary<string, (List<string> Servers, List<string> Domains)> TunnelCorpDns
    {
        get
        {
            lock (_stateLock)
            {
                return new Dictionary<string, (List<string> Servers, List<string> Domains)>(_tunnelCorpDns, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    public bool IsPollerRunning
    {
        get
        {
            lock (_stateLock)
            {
                return _isPollerRunning;
            }
        }
    }

    public event Action<string, TunnelLiveStatus>? TunnelStatusUpdated;
    public event Action<IReadOnlySet<string>>? ActiveTunnelsChanged;
    public event Action<string, string>? LogMessage;
    public event Action<DnsQueryLogEntry>? DnsEventReceived;

    public TunnelManager(
        WireGuardService wireGuardService,
        RouteManager routeManager,
        AppSettings appSettings,
        WildcardMatcher wildcardMatcher,
        DnsProxy? existingDnsProxy = null)
    {
        WireGuardService = wireGuardService ?? throw new ArgumentNullException(nameof(wireGuardService));
        RouteManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        AppSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        WildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));
        _dnsProxy = existingDnsProxy;
    }

    /// <summary>
    /// Helper to emit log messages to subscribers.
    /// </summary>
    private void Log(string source, string message)
    {
        LogMessage?.Invoke(source, message);
    }

    /// <summary>
    /// Resolves an endpoint string (domain or IP address) to a list of IPv4 address strings.
    /// </summary>
    public async Task<List<string>> ResolveEndpointIpsAsync(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            return new List<string>();

        var rawClean = endpoint.Trim();
        var clean = WireGuardConfig.ExtractHostOrIpFromEndpoint(rawClean).Trim();
        if (string.IsNullOrEmpty(clean))
            return new List<string>();

        if (EndpointResolver != null)
        {
            try
            {
                return await EndpointResolver(clean).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log("EndpointResolution", $"Custom resolver error for '{clean}': {ex.Message}");
                return new List<string>();
            }
        }

        // Check if direct IP address
        if (IPAddress.TryParse(clean, out var parsedIp))
        {
            if (parsedIp.AddressFamily == AddressFamily.InterNetwork)
            {
                return new List<string> { parsedIp.ToString() };
            }
            return new List<string>();
        }

        // Hostname resolution
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(clean).ConfigureAwait(false);
            var ips = addresses
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => a.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            return ips;
        }
        catch (Exception ex)
        {
            Log("EndpointResolution", $"Could not resolve endpoint host '{clean}': {ex.Message}");
            return new List<string>();
        }
    }

    /// <summary>
    /// Synchronous wrapper for ConnectTunnelAsync.
    /// </summary>
    public (bool Success, string Message) ConnectTunnel(string profileName, string configText)
    {
        return ConnectTunnelAsync(profileName, configText).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Connects a WireGuard tunnel profile with endpoint locking, split DNS proxying,
    /// corporate DNS registration, and GeoIP routing.
    /// </summary>
    public async Task<(bool Success, string Message)> ConnectTunnelAsync(
        string profileName,
        string configText,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(configText))
            return (false, "WireGuard configuration text cannot be empty.");

        var tunnelName = WireGuardService.SanitizeTunnelName(profileName);

        lock (_stateLock)
        {
            _transitioningTunnels.Add(tunnelName);
        }

        try
        {
            // 1. Detect physical gateway
            var (gw, ifIndex, alias) = RouteManager.DetectPhysicalGateway();
            if (string.IsNullOrEmpty(gw))
            {
                Log("Error", "Failed to detect physical gateway before connecting!");
                return (false, "Could not detect physical network gateway.");
            }

            Log("Connect", $"Using physical gateway: {gw} ({alias})");

            bool splitEnabled = AppSettings.SplitTunnelEnabled;
            bool isDefaultGw = WireGuardConfig.IsDefaultGatewayConfig(configText);

            // If tunnel is ALREADY active on system, attach seamlessly without dropping connection!
            if (WireGuardService.IsTunnelActive(tunnelName))
            {
                Log("Connect", $"Tunnel '{tunnelName}' is already active on system. Attaching services...");
                await AttachRunningTunnelAsync(tunnelName, configText, ct).ConfigureAwait(false);

                lock (_stateLock)
                {
                    AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
                    AppSettings.Save();
                }

                return (true, "Connected (Attached)");
            }

            // 2. Endpoint Route Locking:
            // Inject /32 bypass routes for this tunnel's peer endpoints directly to the physical gateway.
            // Prevents handshakes from looping or routing through other active tunnels!
            var endpoints = WireGuardConfig.ParseConfigEndpoints(configText);
            var injectedEps = new List<string>();

            foreach (var ep in endpoints)
            {
                var resolvedIps = await ResolveEndpointIpsAsync(ep).ConfigureAwait(false);
                foreach (var ip in resolvedIps)
                {
                    if (RouteManager.AddBypassHost(ip, $"Tunnel Endpoint: {tunnelName}", allowPrivate: true))
                    {
                        if (!injectedEps.Contains(ip, StringComparer.OrdinalIgnoreCase))
                        {
                            injectedEps.Add(ip);
                        }
                    }
                }
            }

            lock (_stateLock)
            {
                _tunnelEndpointRoutes[tunnelName] = injectedEps;
            }

            // 3. Corporate DNS Registration (Intranet/subnet profiles)
            if (!isDefaultGw)
            {
                var (corpServers, corpDomains) = WireGuardConfig.ParseConfigDnsAndDomains(configText);
                lock (_stateLock)
                {
                    _tunnelCorpDns[tunnelName] = (corpServers, corpDomains);
                }

                UpdateCorporateDns();

                var domsStr = corpDomains.Count > 0 ? string.Join(", ", corpDomains) : "default (mmid.ir)";
                Log("CorporateTunnel", $"Intranet tunnel '{tunnelName}' registered DNS: {string.Join(", ", corpServers)} for domains: {domsStr}");
            }

            // 4. Split Tunneling & DNS Proxy setup
            if (splitEnabled && _dnsProxy == null)
            {
                WildcardMatcher.SetRules(AppSettings.BypassRules);
                var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
                Log("SplitTunnel", $"Tunnel upstream DNS list: {string.Join(", ", tunnelDnsList)}");

                var domesticDnsList = new List<string>(DnsProxy.DefaultDomesticDns);
                if (!string.IsNullOrEmpty(gw) && !domesticDnsList.Contains(gw, StringComparer.OrdinalIgnoreCase))
                {
                    domesticDnsList.Add(gw);
                }

                foreach (var dDns in domesticDnsList)
                {
                    RouteManager.AddBypassHost(dDns, "Domestic DNS Resolver");
                }

                try
                {
                    _dnsProxy = new DnsProxy(
                        WildcardMatcher,
                        RouteManager,
                        listenHost: "127.0.0.1",
                        listenPort: 53,
                        domesticDnsList: domesticDnsList,
                        tunnelDnsList: tunnelDnsList,
                        eventCallback: OnDnsEvent
                    );

                    UpdateCorporateDns();
                    _dnsProxy.BlockIpv6Leak = AppSettings.BlockIpv6Leak;
                    _dnsProxy.Start();
                    Log("DNSProxy", "Split Tunneling DNS proxy active on 127.0.0.1:53");
                }
                catch (Exception ex)
                {
                    Log("Error", $"Failed starting DNS proxy on port 53: {ex.Message}");
                    RollbackFailedConnect(tunnelName);
                    return (false, $"Could not bind local DNS proxy on port 53:\n{ex.Message}");
                }
            }
            else if (splitEnabled && _dnsProxy != null && isDefaultGw)
            {
                var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
                _dnsProxy.SetTunnelDnsList(tunnelDnsList);
            }

            // 5. Start WireGuard tunnel service
            Log("WireGuard", $"Starting tunnel service '{tunnelName}'...");
            var (success, msg) = await WireGuardService.StartTunnelAsync(tunnelName, configText, useSplitDns: splitEnabled, ct: ct).ConfigureAwait(false);

            if (!success)
            {
                Log("WireGuard", $"Start failed: {msg}");
                RollbackFailedConnect(tunnelName);
                return (false, msg);
            }

            lock (_stateLock)
            {
                _activeTunnels.Add(tunnelName);
                AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
                AppSettings.Save();
            }

            ActiveTunnelsChanged?.Invoke(ActiveTunnels);
            Log("WireGuard", $"Tunnel '{tunnelName}' connected and operational!");

            // 6. Inject Iranian national CIDRs if enabled on default gateway tunnel
            if (splitEnabled && isDefaultGw && AppSettings.BypassIranCidrs)
            {
                _ = Task.Run(() => InjectGeoIpCidrsAsync(), CancellationToken.None);
            }

            // 7. Apply IPv6 leak protection (Anti-Fingerprint Shield) if enabled
            if (AppSettings.BlockIpv6Leak)
            {
                ApplyIpv6LeakProtection();
            }

            // 8. Start status poller
            StartStatusPoller();

            return (true, "Connected");
        }
        finally
        {
            lock (_stateLock)
            {
                _transitioningTunnels.Remove(tunnelName);
            }
        }
    }

    private void RollbackFailedConnect(string tunnelName)
    {
        lock (_stateLock)
        {
            if (_tunnelEndpointRoutes.Remove(tunnelName, out var eps))
            {
                foreach (var epIp in eps)
                {
                    bool stillUsed = _tunnelEndpointRoutes.Values.Any(list => list.Contains(epIp, StringComparer.OrdinalIgnoreCase));
                    if (!stillUsed)
                    {
                        RouteManager.RemoveBypassRoute(epIp);
                    }
                }
            }

            _tunnelCorpDns.Remove(tunnelName);

            if (_activeTunnels.Count == 0)
            {
                if (_dnsProxy != null)
                {
                    try { _dnsProxy.Stop(); } catch { }
                    try { _dnsProxy.Dispose(); } catch { }
                    _dnsProxy = null;
                }

                if (RouteManager.IsIpv6LeakProtectionActive)
                {
                    RouteManager.RemoveIpv6LeakProtection();
                }
            }
        }
    }

    /// <summary>
    /// Attaches DNS proxy, endpoint bypass routes, and UI state to an already-running WireGuard tunnel.
    /// Does NOT restart or drop the active connection!
    /// </summary>
    public void AttachRunningTunnel(string profileName, string configText)
    {
        AttachRunningTunnelAsync(profileName, configText).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Asynchronously attaches running tunnel.
    /// </summary>
    public async Task AttachRunningTunnelAsync(string profileName, string configText, CancellationToken ct = default)
    {
        var tunnelName = WireGuardService.SanitizeTunnelName(profileName);
        bool splitEnabled = AppSettings.SplitTunnelEnabled;
        bool isDefaultGw = WireGuardConfig.IsDefaultGatewayConfig(configText);

        var (gw, _, _) = RouteManager.DetectPhysicalGateway();
        if (string.IsNullOrEmpty(gw))
        {
            Log("Error", $"Could not detect physical network gateway when attaching '{tunnelName}'.");
            return;
        }

        // 1. Injected endpoint bypass routes directly to physical gateway
        var endpoints = WireGuardConfig.ParseConfigEndpoints(configText);
        var injectedEps = new List<string>();

        foreach (var ep in endpoints)
        {
            var resolvedIps = await ResolveEndpointIpsAsync(ep).ConfigureAwait(false);
            foreach (var ip in resolvedIps)
            {
                if (RouteManager.AddBypassHost(ip, $"Tunnel Endpoint: {tunnelName}", allowPrivate: true))
                {
                    if (!injectedEps.Contains(ip, StringComparer.OrdinalIgnoreCase))
                    {
                        injectedEps.Add(ip);
                    }
                }
            }
        }

        lock (_stateLock)
        {
            _tunnelEndpointRoutes[tunnelName] = injectedEps;
        }

        // 2. Corporate DNS registration
        if (!isDefaultGw)
        {
            var (corpServers, corpDomains) = WireGuardConfig.ParseConfigDnsAndDomains(configText);
            lock (_stateLock)
            {
                _tunnelCorpDns[tunnelName] = (corpServers, corpDomains);
            }
            UpdateCorporateDns();

            var domsStr = corpDomains.Count > 0 ? string.Join(", ", corpDomains) : "default (mmid.ir)";
            Log("CorporateTunnel", $"Intranet tunnel '{tunnelName}' registered DNS: {string.Join(", ", corpServers)} for domains: {domsStr}");
        }

        // 3. Start or update DNS proxy
        if (splitEnabled && _dnsProxy == null)
        {
            WildcardMatcher.SetRules(AppSettings.BypassRules);
            var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);

            var domesticDnsList = new List<string>(DnsProxy.DefaultDomesticDns);
            if (!string.IsNullOrEmpty(gw) && !domesticDnsList.Contains(gw, StringComparer.OrdinalIgnoreCase))
            {
                domesticDnsList.Add(gw);
            }

            foreach (var dDns in domesticDnsList)
            {
                RouteManager.AddBypassHost(dDns, "Domestic DNS Resolver");
            }

            try
            {
                _dnsProxy = new DnsProxy(
                    WildcardMatcher,
                    RouteManager,
                    listenHost: "127.0.0.1",
                    listenPort: 53,
                    domesticDnsList: domesticDnsList,
                    tunnelDnsList: tunnelDnsList,
                    eventCallback: OnDnsEvent
                );

                UpdateCorporateDns();
                _dnsProxy.BlockIpv6Leak = AppSettings.BlockIpv6Leak;
                _dnsProxy.Start();
                Log("DNSProxy", "Split Tunneling DNS proxy attached on 127.0.0.1:53");
            }
            catch (Exception ex)
            {
                Log("Error", $"Failed starting DNS proxy on port 53: {ex.Message}");
            }
        }
        else if (splitEnabled && _dnsProxy != null && isDefaultGw)
        {
            var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
            _dnsProxy.SetTunnelDnsList(tunnelDnsList);
        }

        lock (_stateLock)
        {
            _activeTunnels.Add(tunnelName);
            AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
            AppSettings.Save();
        }

        if (AppSettings.BlockIpv6Leak)
        {
            ApplyIpv6LeakProtection();
        }

        StartStatusPoller();
        ActiveTunnelsChanged?.Invoke(ActiveTunnels);
    }

    /// <summary>
    /// Disconnects a specific tunnel service synchronously.
    /// </summary>
    public bool DisconnectTunnel(string profileName)
    {
        return DisconnectTunnelAsync(profileName).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Asynchronously disconnects a specific tunnel service, cleans its routes and corporate DNS,
    /// and tears down DNS proxy only if ALL tunnels are disconnected.
    /// </summary>
    public async Task<bool> DisconnectTunnelAsync(string profileName, CancellationToken ct = default)
    {
        var target = WireGuardService.SanitizeTunnelName(profileName);
        Log("Disconnect", $"Disconnecting WireGuard tunnel '{target}'...");

        lock (_stateLock)
        {
            _transitioningTunnels.Add(target);
        }

        try
        {
            // Stop ONLY this specific WireGuard tunnel service asynchronously
            await WireGuardService.StopTunnelAsync(target, ct).ConfigureAwait(false);

            lock (_stateLock)
            {
                _activeTunnels.Remove(target);

                // Remove peer endpoint bypass routes
                if (_tunnelEndpointRoutes.Remove(target, out var eps))
                {
                    foreach (var epIp in eps)
                    {
                        bool stillUsed = _tunnelEndpointRoutes.Values.Any(list => list.Contains(epIp, StringComparer.OrdinalIgnoreCase));
                        if (!stillUsed)
                        {
                            RouteManager.RemoveBypassRoute(epIp);
                        }
                    }
                }

                // Clear corporate DNS for this tunnel
                _tunnelCorpDns.Remove(target);
            }

            UpdateCorporateDns();

            // Refresh active set from system
            var activeInterfaces = WireGuardService.GetActiveInterfaces();
            int countRemoved = 0;
            bool shouldCleanupAll = false;

            lock (_stateLock)
            {
                _activeTunnels.IntersectWith(activeInterfaces);

                AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
                AppSettings.Save();

                // Only stop DNS proxy and clean up routes if ALL tunnels are now disconnected
                if (_activeTunnels.Count == 0)
                {
                    shouldCleanupAll = true;
                    if (_dnsProxy != null)
                    {
                        try { _dnsProxy.Stop(); } catch { }
                        try { _dnsProxy.Dispose(); } catch { }
                        _dnsProxy = null;
                    }
                }
            }

            if (shouldCleanupAll)
            {
                bool hadIpv6Shield = RouteManager.IsIpv6LeakProtectionActive;
                countRemoved = RouteManager.CleanupAllRoutes();
                Log("RouteManager", $"Removed {countRemoved} bypass routes from routing table");
                if (hadIpv6Shield)
                {
                    Log("IPv6Shield", "IPv6 Leak Protection deactivated: normal IPv6 routing restored.");
                }
            }

            ActiveTunnelsChanged?.Invoke(ActiveTunnels);
            Log("Disconnect", $"WireGuard tunnel '{target}' stopped.");

            return true;
        }
        finally
        {
            lock (_stateLock)
            {
                _transitioningTunnels.Remove(target);
            }
        }
    }

    /// <summary>
    /// Disconnects all active tunnels and stops all WireGuard services synchronously.
    /// </summary>
    public void DisconnectAll()
    {
        DisconnectAllAsync().GetAwaiter().GetResult();
    }

    /// <summary>
    /// Disconnects all active tunnels and stops all WireGuard services asynchronously.
    /// </summary>
    public async Task DisconnectAllAsync(CancellationToken ct = default)
    {
        List<string> toDisconnect;
        lock (_stateLock)
        {
            toDisconnect = _activeTunnels.ToList();
        }

        foreach (var t in toDisconnect)
        {
            await DisconnectTunnelAsync(t, ct).ConfigureAwait(false);
        }

        WireGuardService.StopAllTunnels();

        lock (_stateLock)
        {
            _activeTunnels.Clear();
            _tunnelEndpointRoutes.Clear();
            _tunnelCorpDns.Clear();

            if (_dnsProxy != null)
            {
                try { _dnsProxy.Stop(); } catch { }
                try { _dnsProxy.Dispose(); } catch { }
                _dnsProxy = null;
            }

            AppSettings.LastActiveProfiles.Clear();
            AppSettings.Save();
        }

        bool hadIpv6Shield = RouteManager.IsIpv6LeakProtectionActive;
        int count = RouteManager.CleanupAllRoutes();
        Log("RouteManager", $"Removed {count} bypass routes from routing table");
        if (hadIpv6Shield)
        {
            Log("IPv6Shield", "IPv6 Leak Protection deactivated: normal IPv6 routing restored.");
        }
        ActiveTunnelsChanged?.Invoke(ActiveTunnels);
    }

    private void UpdateCorporateDns()
    {
        if (_dnsProxy == null)
            return;

        var allServers = new List<string>();
        var allDomains = new List<string>();

        lock (_stateLock)
        {
            foreach (var (servers, domains) in _tunnelCorpDns.Values)
            {
                foreach (var s in servers)
                {
                    if (!allServers.Contains(s, StringComparer.OrdinalIgnoreCase))
                        allServers.Add(s);
                }
                foreach (var d in domains)
                {
                    if (!allDomains.Contains(d, StringComparer.OrdinalIgnoreCase))
                        allDomains.Add(d);
                }
            }
        }

        if (allServers.Count > 0)
        {
            _dnsProxy.SetCorporateDns(allServers, allDomains);
        }
        else
        {
            _dnsProxy.ClearCorporateDns();
        }
    }

    private void OnDnsEvent(DnsQueryLogEntry entry)
    {
        DnsEventReceived?.Invoke(entry);

        if (entry.IsBypass)
        {
            var ipsStr = entry.ResolvedIps.Count > 0 ? string.Join(", ", entry.ResolvedIps) : "None";
            var msg = $"[BYPASS MATCH] '{entry.MatchedRule ?? "*"}' for '{entry.Domain}' -> Injected Host Route for {ipsStr} via {RouteManager.PhysicalGateway ?? "Gateway"}";
            Log("DNS", msg);
        }
        else
        {
            Log("DNS", $"[TUNNEL] '{entry.Domain}' -> WireGuard tunnel");
        }
    }

    /// <summary>
    /// Starts the background resilient status poller.
    /// Updates active interface union, queries tunnel metrics, and auto-attaches active tunnels.
    /// </summary>
    public void StartStatusPoller(int intervalMs = 2000)
    {
        lock (_stateLock)
        {
            if (_isPollerRunning)
            {
                if (intervalMs < _currentPollerIntervalMs)
                {
                    StopStatusPollerLocked();
                }
                else
                {
                    return;
                }
            }

            _currentPollerIntervalMs = intervalMs;
            _isPollerRunning = true;
            _pollerCts = new CancellationTokenSource();
            _pollerTask = Task.Run(() => StatusPollerLoopAsync(intervalMs, _pollerCts.Token));
        }
    }

    private void StopStatusPollerLocked()
    {
        if (!_isPollerRunning)
            return;

        _isPollerRunning = false;
        _pollerCts?.Cancel();
        var taskToWait = _pollerTask;
        _pollerTask = null;

        try
        {
            taskToWait?.Wait(500);
        }
        catch { }
    }

    /// <summary>
    /// Stops the background status poller.
    /// </summary>
    public void StopStatusPoller()
    {
        lock (_stateLock)
        {
            StopStatusPollerLocked();
        }
    }

    private async Task StatusPollerLoopAsync(int intervalMs, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var activeSet = WireGuardService.GetActiveInterfaces();
                    HashSet<string> prevActive;
                    lock (_stateLock)
                    {
                        prevActive = new HashSet<string>(_activeTunnels, StringComparer.OrdinalIgnoreCase);
                    }

                    // 1. Detect tunnels stopped externally: clean up their routes and corporate DNS
                    foreach (var oldTunnel in prevActive)
                    {
                        bool isTransitioning;
                        lock (_stateLock)
                        {
                            isTransitioning = _transitioningTunnels.Contains(oldTunnel);
                        }
                        if (isTransitioning)
                            continue;

                        if (!activeSet.Contains(oldTunnel))
                        {
                            lock (_stateLock)
                            {
                                if (_tunnelEndpointRoutes.Remove(oldTunnel, out var eps))
                                {
                                    foreach (var epIp in eps)
                                    {
                                        bool stillUsed = _tunnelEndpointRoutes.Values.Any(list => list.Contains(epIp, StringComparer.OrdinalIgnoreCase));
                                        if (!stillUsed)
                                        {
                                            RouteManager.RemoveBypassRoute(epIp);
                                        }
                                    }
                                }
                                _tunnelCorpDns.Remove(oldTunnel);
                            }
                            UpdateCorporateDns();
                        }
                    }

                    // 2. Auto-attach newly detected running tunnels if profile exists in config
                    foreach (var t in activeSet)
                    {
                        bool needAttach;
                        lock (_stateLock)
                        {
                            bool isTransitioning = _transitioningTunnels.Contains(t);
                            needAttach = !isTransitioning && !prevActive.Contains(t) && !_tunnelEndpointRoutes.ContainsKey(t);
                        }

                        if (needAttach)
                        {
                            var cfg = AppSettings.GetProfileContent(t);
                            if (!string.IsNullOrWhiteSpace(cfg))
                            {
                                Log("AutoAttach", $"Auto-attaching newly discovered active tunnel: {t}");
                                await AttachRunningTunnelAsync(t, cfg, ct).ConfigureAwait(false);
                            }
                        }
                    }

                    bool setChanged = false;
                    lock (_stateLock)
                    {
                        var targetSet = new HashSet<string>(activeSet, StringComparer.OrdinalIgnoreCase);
                        foreach (var trans in _transitioningTunnels)
                        {
                            if (_activeTunnels.Contains(trans))
                            {
                                targetSet.Add(trans);
                            }
                        }

                        if (!_activeTunnels.SetEquals(targetSet))
                        {
                            _activeTunnels.Clear();
                            _activeTunnels.UnionWith(targetSet);
                            setChanged = true;
                        }

                        // If all tunnels are now disconnected, stop DNS proxy and clean all routes
                        if (_activeTunnels.Count == 0 && prevActive.Count > 0 && _transitioningTunnels.Count == 0)
                        {
                            if (_dnsProxy != null)
                            {
                                try { _dnsProxy.Stop(); } catch { }
                                try { _dnsProxy.Dispose(); } catch { }
                                _dnsProxy = null;
                            }
                            RouteManager.CleanupAllRoutes();
                        }
                    }

                    if (setChanged)
                    {
                        lock (_stateLock)
                        {
                            AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(x => x).ToList();
                            AppSettings.Save();
                        }
                        ActiveTunnelsChanged?.Invoke(ActiveTunnels);
                    }

                    // Query live metrics for active tunnels
                    foreach (var t in activeSet)
                    {
                        var status = WireGuardService.GetTunnelStatus(t);
                        TunnelStatusUpdated?.Invoke(t, status);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Log("StatusPoller", $"Poller warning: {ex.Message}");
                }

                try
                {
                    await Task.Delay(intervalMs, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            lock (_stateLock)
            {
                if (_pollerTask == null || _pollerTask.IsCompleted)
                {
                    _isPollerRunning = false;
                }
            }
        }
    }

    /// <summary>
    /// Injects Iranian national CIDR ranges from data/iran_cidrs.json into routing table.
    /// </summary>
    public async Task<int> InjectGeoIpCidrsAsync()
    {
        List<string>? cidrs = null;

        if (GeoIpCidrLoader != null)
        {
            try
            {
                cidrs = await GeoIpCidrLoader().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log("GeoIP", $"Custom CIDR loader error: {ex.Message}");
            }
        }
        else
        {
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

            var candidates = new List<string>();
            if (!string.IsNullOrEmpty(exeDir))
            {
                candidates.Add(Path.Combine(exeDir, "data", "iran_cidrs.json"));
                candidates.Add(Path.Combine(exeDir, "iran_cidrs.json"));
                candidates.Add(Path.Combine(exeDir, "..", "..", "..", "data", "iran_cidrs.json"));
            }

            candidates.Add(Path.Combine(AppContext.BaseDirectory, "data", "iran_cidrs.json"));
            candidates.Add(Path.Combine(AppContext.BaseDirectory, "iran_cidrs.json"));
            candidates.Add(Path.Combine(AppSettings.DefaultConfigDirectory, "iran_cidrs.json"));
            candidates.Add(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "data", "iran_cidrs.json"));
            candidates.Add(Path.Combine(Directory.GetCurrentDirectory(), "data", "iran_cidrs.json"));

            var cidrFile = candidates.FirstOrDefault(File.Exists);
            if (cidrFile != null)
            {
                try
                {
                    var json = await File.ReadAllTextAsync(cidrFile).ConfigureAwait(false);
                    cidrs = JsonSerializer.Deserialize<List<string>>(json);
                }
                catch (Exception ex)
                {
                    Log("GeoIP", $"Failed reading '{cidrFile}': {ex.Message}");
                }
            }

            // Fallback: Load from embedded assembly manifest resource
            if (cidrs == null || cidrs.Count == 0)
            {
                cidrs = await LoadEmbeddedIranCidrsAsync().ConfigureAwait(false);
                if (cidrs != null && cidrs.Count > 0)
                {
                    Log("GeoIP", $"Loaded {cidrs.Count} CIDR subnets from embedded resource.");
                }
            }
        }

        if (cidrs == null || cidrs.Count == 0)
        {
            return 0;
        }

        Log("GeoIP", $"Injecting {cidrs.Count} Iranian national subnet routes...");
        int injected = 0;

        foreach (var cidr in cidrs)
        {
            if (RouteManager.AddBypassCidr(cidr, "Iran GeoIP Subnet"))
            {
                injected++;
            }
        }

        Log("GeoIP", $"Injected {injected} Iran national subnet bypass routes.");
        return injected;
    }

    /// <summary>
    /// Loads Iranian national CIDR subnets directly from embedded assembly manifest resource.
    /// </summary>
    public static async Task<List<string>?> LoadEmbeddedIranCidrsAsync()
    {
        try
        {
            var asm = typeof(TunnelManager).Assembly;
            using var resStream = asm.GetManifestResourceStream("FireGuard.data.iran_cidrs.json")
                               ?? asm.GetManifestResourceNames()
                                     .Where(n => n.EndsWith("iran_cidrs.json", StringComparison.OrdinalIgnoreCase))
                                     .Select(n => asm.GetManifestResourceStream(n))
                                     .FirstOrDefault(s => s != null);
            if (resStream != null)
            {
                return await JsonSerializer.DeserializeAsync<List<string>>(resStream).ConfigureAwait(false);
            }
        }
        catch
        {
            // Ignore failure
        }
        return null;
    }

    /// <summary>
    /// Applies IPv6 leak protection by blackholing 2000::/3 to Loopback and enabling AAAA DNS suppression.
    /// </summary>
    public void ApplyIpv6LeakProtection()
    {
        if (_dnsProxy != null)
        {
            _dnsProxy.BlockIpv6Leak = true;
        }

        if (RouteManager.AddIpv6LeakProtection())
        {
            Log("IPv6Shield", "IPv6 Leak Protection (Anti-Fingerprint Shield) ACTIVE: 2000::/3 blackholed via loopback.");
        }
    }

    /// <summary>
    /// Asynchronously applies IPv6 leak protection.
    /// </summary>
    public async Task ApplyIpv6LeakProtectionAsync()
    {
        await Task.Run(() => ApplyIpv6LeakProtection()).ConfigureAwait(false);
    }

    /// <summary>
    /// Removes IPv6 leak protection blackhole route and allows AAAA DNS resolution.
    /// </summary>
    public void RemoveIpv6LeakProtection()
    {
        if (_dnsProxy != null)
        {
            _dnsProxy.BlockIpv6Leak = false;
        }

        if (RouteManager.RemoveIpv6LeakProtection())
        {
            Log("IPv6Shield", "IPv6 Leak Protection removed: direct IPv6 routes restored.");
        }
    }

    /// <summary>
    /// Asynchronously removes IPv6 leak protection.
    /// </summary>
    public async Task RemoveIpv6LeakProtectionAsync()
    {
        await Task.Run(() => RemoveIpv6LeakProtection()).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        StopStatusPoller();

        try
        {
            _pollerCts?.Dispose();
            _pollerCts = null;
        }
        catch { }

        if (_dnsProxy != null)
        {
            try { _dnsProxy.Stop(); } catch { }
            try { _dnsProxy.Dispose(); } catch { }
            _dnsProxy = null;
        }
    }
}
