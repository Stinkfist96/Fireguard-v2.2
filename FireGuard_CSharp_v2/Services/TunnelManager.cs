using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using FireGuard.Models;
using Microsoft.Win32;

namespace FireGuard.Services;

/// <summary>
/// Multi-Tunnel Coordinator managing WireGuard services, endpoint bypass locking,
/// local DNS proxying, corporate DNS scoping, background metrics polling, and seamless running tunnel attachment.
/// </summary>
public class TunnelManager : IDisposable
{
    public const string StaticBypassRuleDomain = "Static Bypass Rule";

    private readonly object _stateLock = new();
    private readonly SemaphoreSlim _lifecycleSemaphore = new(1, 1);
    private readonly HashSet<string> _activeTunnels = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _transitioningTunnels = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _tunnelEndpointRoutes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (List<string> Servers, List<string> Domains)> _tunnelCorpDns = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<IpCidrNetwork>> _tunnelReservedSubnets = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IPAddress> _defaultGwTunnelIpv4s = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _defaultGwTunnels = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _consecutiveMissCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastFailedAttachUtc = new(StringComparer.OrdinalIgnoreCase);

    private readonly AppBypassCoordinator? _appBypassCoordinator;
    private readonly IDnsAppAttributionProvider? _dnsAttributionProvider;
    private readonly WfpDnsLeakGuardCoordinator? _dnsLeakGuardCoordinator;
    private readonly WfpPhysicalLeakGuardCoordinator? _physicalLeakGuardCoordinator;
    private IPAddress? _lastSyncedPhysicalLocalIpv4;

    private DnsProxy? _dnsProxy;
    private CancellationTokenSource? _pollerCts;
    private Task? _pollerTask;
    private bool _isPollerRunning;
    private int _currentPollerIntervalMs = 2000;
    private DateTime _lastPollerWarnUtc = DateTime.MinValue;
    private DateTime _lastAttachWarnUtc = DateTime.MinValue;
    private readonly object _recoveryLock = new();
    private CancellationTokenSource? _networkRecoveryCts;
    private bool _systemEventsRegistered;
    private bool _disposed;

    /// <summary>
    /// Number of consecutive confirmed polls where a tunnel must be absent before treating
    /// it as externally disconnected and tearing down DnsProxy/routes.
    /// Prevents transient system load or brief SCM glitches from wiping bypass routes.
    /// </summary>
    public int ExternalDisconnectMissThreshold { get; set; } = 2;

    /// <summary>
    /// Minimum cooldown between failed background auto-attach retries per tunnel.
    /// Prevents repeated gateway detection (PowerShell/route.exe) and log spam when Wi-Fi is disconnected.
    /// </summary>
    public TimeSpan AttachRetryCooldown { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Local UDP port for the embedded split-tunnel DNS proxy (default 53; tests may use 0 for an ephemeral port).
    /// </summary>
    public int DnsListenPort { get; set; } = 53;

    public WireGuardService WireGuardService { get; }
    public RouteManager RouteManager { get; }
    public AppSettings AppSettings { get; }
    public WildcardMatcher WildcardMatcher { get; }
    public DnsProxy? DnsProxy => _dnsProxy;
    public AppBypassCoordinator? AppBypassCoordinator => _appBypassCoordinator;
    public IDnsAppAttributionProvider? DnsAttributionProvider => _dnsAttributionProvider;
    public WfpDnsLeakGuardCoordinator? DnsLeakGuardCoordinator => _dnsLeakGuardCoordinator;
    public WfpPhysicalLeakGuardCoordinator? PhysicalLeakGuardCoordinator => _physicalLeakGuardCoordinator;

    /// <summary>
    /// Pluggable bypass-app process-tree expander (defaults to ProcessPathHelper.ExpandBypassProcessTreePaths).
    /// Allows unit tests to inject synthetic launcher -> child process trees deterministically.
    /// </summary>
    public Func<IReadOnlyList<string>, List<string>>? BypassAppTreeExpander { get; set; }

    public event Action<AppBypassStatus>? AppBypassStatusChanged;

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

    public bool HasActiveDefaultGatewayTunnel
    {
        get
        {
            lock (_stateLock)
            {
                return _defaultGwTunnels.Count > 0;
            }
        }
    }

    public IReadOnlySet<string> ActiveDefaultGatewayTunnels
    {
        get
        {
            lock (_stateLock)
            {
                return new HashSet<string>(_defaultGwTunnels, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    /// <summary>
    /// Returns true if <paramref name="ip"/> falls inside any active tunnel's reserved subnet
    /// (corporate AllowedIPs, WireGuard interface address/subnet, or explicit private tunnel DNS).
    /// </summary>
    public bool IsReservedByActiveTunnel(IPAddress? ip)
    {
        if (ip == null)
            return false;

        lock (_stateLock)
        {
            foreach (var list in _tunnelReservedSubnets.Values)
            {
                foreach (var net in list)
                {
                    if (net.Contains(ip))
                        return true;
                }
            }
        }

        return false;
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
        DnsProxy? existingDnsProxy = null,
        AppBypassCoordinator? appBypassCoordinator = null,
        IDnsAppAttributionProvider? dnsAttributionProvider = null,
        WfpDnsLeakGuardCoordinator? dnsLeakGuardCoordinator = null,
        WfpPhysicalLeakGuardCoordinator? physicalLeakGuardCoordinator = null)
    {
        WireGuardService = wireGuardService ?? throw new ArgumentNullException(nameof(wireGuardService));
        RouteManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        AppSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        WildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));
        _dnsProxy = existingDnsProxy;
        _appBypassCoordinator = appBypassCoordinator;
        _dnsAttributionProvider = dnsAttributionProvider;
        _dnsLeakGuardCoordinator = dnsLeakGuardCoordinator;
        _physicalLeakGuardCoordinator = physicalLeakGuardCoordinator;

        if (_physicalLeakGuardCoordinator != null)
        {
            RouteManager.Ipv4RoutesAdded += OnRouteManagerIpv4RoutesAdded;
            RouteManager.Ipv4RoutesRemoved += OnRouteManagerIpv4RoutesRemoved;
            RouteManager.RoutesCleared += OnRouteManagerRoutesCleared;
        }

        if (_appBypassCoordinator != null)
        {
            _appBypassCoordinator.StatusChanged += status => AppBypassStatusChanged?.Invoke(status);
        }

        if (_dnsProxy != null && _dnsAttributionProvider != null)
        {
            _dnsProxy.AppAttributionProvider = _dnsAttributionProvider;
        }

        RegisterSystemEventListeners();
    }

    private void OnRouteManagerIpv4RoutesAdded(IReadOnlyList<string> normalizedIpv4Targets)
    {
        if (!_disposed)
        {
            _physicalLeakGuardCoordinator?.OnRoutesAdded(normalizedIpv4Targets);
        }
    }

    private void OnRouteManagerIpv4RoutesRemoved(IReadOnlyList<string> normalizedIpv4Targets)
    {
        if (!_disposed)
        {
            _physicalLeakGuardCoordinator?.OnRoutesRemoved(normalizedIpv4Targets);
        }
    }

    private void OnRouteManagerRoutesCleared()
    {
        if (!_disposed)
        {
            _physicalLeakGuardCoordinator?.OnRoutesCleared();
        }
    }

    private void RegisterSystemEventListeners()
    {
        if (_systemEventsRegistered)
            return;

        try
        {
            NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
            NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
            if (OperatingSystem.IsWindows())
            {
                SystemEvents.PowerModeChanged += OnPowerModeChanged;
            }
            _systemEventsRegistered = true;
        }
        catch
        {
            // Non-fatal in headless/restricted environments
        }
    }

    private void UnregisterSystemEventListeners()
    {
        if (!_systemEventsRegistered)
            return;

        _systemEventsRegistered = false;
        try { NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged; } catch { }
        try { NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged; } catch { }
        if (OperatingSystem.IsWindows())
        {
            try { SystemEvents.PowerModeChanged -= OnPowerModeChanged; } catch { }
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        // Fast adapter-up guard: immediately protect newly Up physical interfaces without waiting for the 1.5s DHCP route debounce
        if (!_disposed && HasActiveDefaultGatewayTunnel)
        {
            _ = Task.Run(() =>
            {
                if (_disposed || !HasActiveDefaultGatewayTunnel)
                    return;
                try
                {
                    SyncDnsLeakGuardState();
                    SyncPhysicalLeakGuardState();
                }
                catch { }
            }, CancellationToken.None);
        }

        ScheduleNetworkRecovery("Network address change");
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable)
        {
            ScheduleNetworkRecovery("Network became available");
        }
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Resume)
        {
            ScheduleNetworkRecovery("System wake from sleep");
        }
    }

    private void ScheduleNetworkRecovery(string reason)
    {
        if (_disposed)
            return;

        bool hasActive;
        lock (_stateLock)
        {
            hasActive = _activeTunnels.Count > 0;
        }
        if (!hasActive)
            return;

        CancellationToken token;
        lock (_recoveryLock)
        {
            try { _networkRecoveryCts?.Cancel(); } catch { }
            try { _networkRecoveryCts?.Dispose(); } catch { }
            _networkRecoveryCts = new CancellationTokenSource();
            token = _networkRecoveryCts.Token;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                // Debounce bursts of OS network events and let DHCP/Wi-Fi settle
                await Task.Delay(1500, token).ConfigureAwait(false);
                if (!token.IsCancellationRequested && !_disposed)
                {
                    await ReconcileAfterNetworkChangeAsync(reason, token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                Log("NetworkRecovery", $"Route recovery warning ({reason}): {ex.Message}");
            }
        }, CancellationToken.None);
    }

    /// <summary>
    /// Re-detects the physical gateway and repairs any kernel routes lost after Wi-Fi drops,
    /// network switches, or waking from sleep. Also ensures domestic DNS host routes stay bypassed
    /// and clears stale DNS caches when routes are repaired or migrated.
    /// </summary>
    public async Task<(bool GatewayChanged, int ReconciledCount, int FailedCount)> ReconcileAfterNetworkChangeAsync(
        string reason = "Network change",
        CancellationToken ct = default)
    {
        if (_disposed || ct.IsCancellationRequested)
            return (false, 0, 0);

        bool hasActive;
        lock (_stateLock)
        {
            hasActive = _activeTunnels.Count > 0;
        }
        if (!hasActive)
            return (false, 0, 0);

        bool semaphoreAcquired = false;
        try
        {
            try
            {
                await _lifecycleSemaphore.WaitAsync(ct).ConfigureAwait(false);
                semaphoreAcquired = true;
            }
            catch (ObjectDisposedException)
            {
                return (false, 0, 0);
            }

            if (_disposed || ct.IsCancellationRequested)
                return (false, 0, 0);

            var result = RouteManager.ReconcileRoutesAfterNetworkChange(forceReinjectIfUnknown: true);

            if (result.GatewayChanged || result.ReconciledCount > 0)
            {
                // Ensure domestic DNS servers and the new physical gateway have active bypass routes
                var gw = RouteManager.PhysicalGateway;
                var domesticTargets = new List<string>(DnsProxy.DefaultDomesticDns);
                if (!string.IsNullOrEmpty(gw) && !domesticTargets.Contains(gw, StringComparer.OrdinalIgnoreCase))
                {
                    domesticTargets.Add(gw);
                }
                RouteManager.EnsureBypassHostsInKernel(domesticTargets, "Domestic DNS Resolver");

                _dnsProxy?.ClearCache();
                WireGuardService.FlushDns();

                var gwNote = result.GatewayChanged
                    ? $"Physical gateway switched to {RouteManager.PhysicalGateway} ({RouteManager.InterfaceAlias}). "
                    : string.Empty;
                Log("NetworkRecovery", $"{reason}: {gwNote}Reconciled {result.ReconciledCount} kernel route(s) (failed: {result.FailedCount}).");
            }
            else if (result.FailedCount > 0)
            {
                Log("NetworkRecovery", $"{reason}: Failed to reconcile {result.FailedCount} route(s).");
            }

            // BP-10: Check physical local unicast IPv4 UNCONDITIONALLY (even when GatewayChanged == false,
            // e.g. same-router DHCP renewal 192.168.1.17 -> 192.168.1.45) so WFP driver never binds to a dead IP!
            var currentLocalIpv4 = RouteManager.RefreshPhysicalLocalIpv4();
            bool localIpChanged = !Equals(currentLocalIpv4, _lastSyncedPhysicalLocalIpv4);
            if (result.GatewayChanged || localIpChanged)
            {
                SyncAppBypassState(currentLocalIpv4);
            }
            else
            {
                // Always refresh physical interface set for WFP leak guards (e.g. secondary Ethernet plugged in)
                SyncDnsLeakGuardState(currentLocalIpv4);
                SyncPhysicalLeakGuardState(currentLocalIpv4);
            }

            return result;
        }
        finally
        {
            if (semaphoreAcquired)
            {
                ReleaseLifecycleSemaphoreSafe();
            }
        }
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

        bool semaphoreAcquired = false;
        try
        {
            try
            {
                await _lifecycleSemaphore.WaitAsync(ct).ConfigureAwait(false);
                semaphoreAcquired = true;
            }
            catch (ObjectDisposedException)
            {
                return (false, "Tunnel manager has been disposed.");
            }

            if (_disposed || ct.IsCancellationRequested)
                return (false, "Operation cancelled.");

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
                await AttachRunningTunnelCoreAsync(tunnelName, configText, verifyStillActive: false, ct).ConfigureAwait(false);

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

            var reservedSubnets = ExtractReservedTunnelSubnets(configText, isDefaultGw);
            lock (_stateLock)
            {
                _tunnelEndpointRoutes[tunnelName] = injectedEps;
                _tunnelReservedSubnets[tunnelName] = reservedSubnets;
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
            if (splitEnabled && (_dnsProxy == null || !_dnsProxy.IsRunning))
            {
                if (_dnsProxy != null)
                {
                    try { _dnsProxy.Stop(); } catch { }
                    try { _dnsProxy.Dispose(); } catch { }
                    _dnsProxy = null;
                }

                WildcardMatcher.SetRules(AppSettings.BypassRules);
                var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
                Log("SplitTunnel", $"Tunnel upstream DNS list: {string.Join(", ", tunnelDnsList)}");

                var domesticDnsList = new List<string>(DnsProxy.DefaultDomesticDns);

                try
                {
                    // Do NOT bake the initial gateway permanently into domesticDnsList;
                    // DnsProxy appends RouteManager.PhysicalGateway dynamically on every query,
                    // so network switches never leave a stale old router IP in domestic DNS.
                    var newProxy = new DnsProxy(
                        WildcardMatcher,
                        RouteManager,
                        listenHost: "127.0.0.1",
                        listenPort: DnsListenPort,
                        domesticDnsList: domesticDnsList,
                        tunnelDnsList: tunnelDnsList,
                        eventCallback: OnDnsEvent
                    );

                    newProxy.BlockIpv6Leak = AppSettings.BlockIpv6Leak;
                    newProxy.BypassEnabled = AppSettings.SplitTunnelEnabled && AppSettings.AddressBypassEnabled;
                    newProxy.AppDnsBypassEnabled = AppSettings.SplitTunnelEnabled && AppSettings.AppBypassEnabled;
                    newProxy.AppAttributionProvider = _dnsAttributionProvider;
                    newProxy.Start();
                    _dnsProxy = newProxy;

                    // Inject Domestic DNS bypass routes ONLY after exclusive port bind succeeds
                    foreach (var dDns in domesticDnsList)
                    {
                        RouteManager.AddBypassHost(dDns, "Domestic DNS Resolver");
                    }
                    if (!string.IsNullOrEmpty(gw))
                    {
                        RouteManager.AddBypassHost(gw, "Domestic DNS Resolver");
                    }

                    UpdateCorporateDns();
                    UpdateProxyReservedSubnets();
                    Log("DNSProxy", $"Split Tunneling DNS proxy active on 127.0.0.1:{newProxy.BoundPort}");
                }
                catch (Exception ex)
                {
                    _dnsProxy = null;
                    Log("Error", $"Failed starting DNS proxy on port {DnsListenPort}: {ex.Message}");
                    RollbackFailedConnect(tunnelName);
                    return (false, $"Could not bind local DNS proxy on port {DnsListenPort}:\n{ex.Message}");
                }
            }
            else if (splitEnabled && _dnsProxy != null)
            {
                if (isDefaultGw)
                {
                    var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
                    _dnsProxy.SetTunnelDnsList(tunnelDnsList);
                }
                UpdateProxyReservedSubnets();
            }

            // 5. Start WireGuard tunnel service
            Log("WireGuard", $"Starting tunnel service '{tunnelName}'...");
            var (success, msg) = await WireGuardService.StartTunnelAsync(tunnelName, configText, useSplitDns: splitEnabled, ct: ct).ConfigureAwait(false);
            bool attachedFallback = false;

            if (!success)
            {
                // On slower machines, a tunnel may actually have started or already been active
                // even if StartTunnelAsync's poll timed out or saw a transient service error.
                // Check live status before rolling back so we never kill DnsProxy under a running VPN!
                if (WireGuardService.IsTunnelActive(tunnelName))
                {
                    Log("WireGuard", $"Tunnel '{tunnelName}' is active despite start warning ({msg}). Finalizing attach...");
                    WireGuardService.FlushDns();
                    attachedFallback = true;
                }
                else
                {
                    Log("WireGuard", $"Start failed: {msg}");
                    RollbackFailedConnect(tunnelName);
                    return (false, msg);
                }
            }

            var tunnelIpv4 = isDefaultGw ? ExtractTunnelInterfaceIpv4(configText) : null;
            lock (_stateLock)
            {
                _consecutiveMissCounts[tunnelName] = 0;
                _lastFailedAttachUtc.Remove(tunnelName);
                _activeTunnels.Add(tunnelName);
                if (isDefaultGw)
                {
                    _defaultGwTunnels.Add(tunnelName);
                    if (tunnelIpv4 != null)
                    {
                        _defaultGwTunnelIpv4s[tunnelName] = tunnelIpv4;
                    }
                }
                AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
                AppSettings.Save();
            }

            // Capture exact peer endpoint IPv4(s) resolved by WireGuard NT (critical for round-robin hostname endpoints)
            SyncLiveWireGuardEndpointsForTunnel(tunnelName);

            ActiveTunnelsChanged?.Invoke(ActiveTunnels);
            Log("WireGuard", $"Tunnel '{tunnelName}' connected and operational!");

            // 6. Synchronize static IP/CIDR bypass rules (protects corporate/WG subnets from overlap)
            SyncStaticBypassCidrRules();

            // 7. Inject Iranian national CIDRs if enabled on default gateway tunnel
            if (splitEnabled && AppSettings.AddressBypassEnabled && isDefaultGw && AppSettings.BypassIranCidrs)
            {
                _ = Task.Run(() => InjectGeoIpCidrsAsync(), CancellationToken.None);
            }

            // 7b. Apply IPv6 leak protection (Anti-Fingerprint Shield) if enabled
            if (AppSettings.BlockIpv6Leak)
            {
                ApplyIpv6LeakProtection();
            }

            // 7c. Synchronize Kernel WFP Application Bypass & Smart App DNS (Strategy 2 + Option 1A)
            SyncAppBypassState();

            // 8. Start status poller
            StartStatusPoller();

            return (true, attachedFallback ? "Connected (Attached)" : "Connected");
        }
        finally
        {
            if (semaphoreAcquired)
            {
                ReleaseLifecycleSemaphoreSafe();
            }
            lock (_stateLock)
            {
                _transitioningTunnels.Remove(tunnelName);
            }
        }
    }

    private void RollbackFailedConnect(string tunnelName)
    {
        bool shouldCleanupAll = false;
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
            _tunnelReservedSubnets.Remove(tunnelName);
            _defaultGwTunnels.Remove(tunnelName);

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
            // Clean up all routes injected during the failed connect attempt (endpoints, Domestic DNS, IPv6 shield)
            RouteManager.CleanupAllRoutes();
            _dnsLeakGuardCoordinator?.Reset();
            _physicalLeakGuardCoordinator?.Reset();
        }
        else
        {
            UpdateCorporateDns();
            UpdateProxyReservedSubnets();
            SyncDnsLeakGuardState();
            SyncPhysicalLeakGuardState();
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

    private void ReleaseLifecycleSemaphoreSafe()
    {
        try
        {
            _lifecycleSemaphore.Release();
        }
        catch (ObjectDisposedException)
        {
            // Disposed during application shutdown while background task was finishing
        }
        catch (SemaphoreFullException)
        {
        }
    }

    /// <summary>
    /// Asynchronously attaches running tunnel.
    /// Serialized via lifecycle semaphore so concurrent callers (startup discovery + status poller + UI connect/disconnect)
    /// can never race to create duplicate DnsProxy listeners or resurrect a just-disconnected tunnel.
    /// </summary>
    public async Task AttachRunningTunnelAsync(string profileName, string configText, CancellationToken ct = default)
    {
        await AttachRunningTunnelInternalAsync(profileName, configText, verifyStillActive: false, ct).ConfigureAwait(false);
    }

    private async Task AttachRunningTunnelInternalAsync(
        string profileName,
        string configText,
        bool verifyStillActive,
        CancellationToken ct)
    {
        var tunnelName = WireGuardService.SanitizeTunnelName(profileName);

        bool semaphoreAcquired = false;
        try
        {
            try
            {
                await _lifecycleSemaphore.WaitAsync(ct).ConfigureAwait(false);
                semaphoreAcquired = true;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            if (_disposed || ct.IsCancellationRequested)
                return;

            await AttachRunningTunnelCoreAsync(tunnelName, configText, verifyStillActive, ct).ConfigureAwait(false);
        }
        finally
        {
            if (semaphoreAcquired)
            {
                ReleaseLifecycleSemaphoreSafe();
            }
        }
    }

    /// <summary>
    /// Core attach implementation. Caller MUST already hold _lifecycleSemaphore.
    /// </summary>
    private async Task AttachRunningTunnelCoreAsync(
        string tunnelName,
        string configText,
        bool verifyStillActive,
        CancellationToken ct)
    {
        bool splitEnabled = AppSettings.SplitTunnelEnabled;
        bool isDefaultGw = WireGuardConfig.IsDefaultGatewayConfig(configText);

        if (_disposed || ct.IsCancellationRequested)
            return;

        // If invoked by background poller, verify the tunnel wasn't just disconnected while waiting for semaphore
        if (verifyStillActive)
        {
            lock (_stateLock)
            {
                if (_transitioningTunnels.Contains(tunnelName))
                    return;
            }

            if (!WireGuardService.IsTunnelActive(tunnelName))
                return;
        }

        // Check if this tunnel is already fully attached (endpoints locked AND DnsProxy running when needed)
        bool alreadyAttached;
        lock (_stateLock)
        {
            bool hasEndpoints = _tunnelEndpointRoutes.ContainsKey(tunnelName);
            bool dnsOk = !splitEnabled || (_dnsProxy != null && _dnsProxy.IsRunning);
            alreadyAttached = hasEndpoints && dnsOk;
        }

        if (alreadyAttached)
        {
            bool setChanged = false;
            lock (_stateLock)
            {
                _consecutiveMissCounts[tunnelName] = 0;
                _lastFailedAttachUtc.Remove(tunnelName);
                if (_activeTunnels.Add(tunnelName))
                {
                    AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
                    AppSettings.Save();
                    setChanged = true;
                }
            }

            if (splitEnabled && _dnsProxy != null && isDefaultGw)
            {
                var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
                _dnsProxy.SetTunnelDnsList(tunnelDnsList);
            }

            SyncLiveWireGuardEndpointsForTunnel(tunnelName);
            SyncDnsLeakGuardState();
            SyncPhysicalLeakGuardState();

            if (setChanged)
            {
                ActiveTunnelsChanged?.Invoke(ActiveTunnels);
            }
            return;
        }

        var (gw, _, _) = RouteManager.DetectPhysicalGateway();
        if (string.IsNullOrEmpty(gw))
        {
            lock (_stateLock)
            {
                _lastFailedAttachUtc[tunnelName] = DateTime.UtcNow;
            }
            var now = DateTime.UtcNow;
            if ((now - _lastAttachWarnUtc).TotalSeconds >= 10)
            {
                _lastAttachWarnUtc = now;
                Log("Error", $"Could not detect physical network gateway when attaching '{tunnelName}'. Will retry automatically.");
            }
            return;
        }

        // 1. Inject endpoint bypass routes directly to physical gateway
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

        var reservedSubnets = ExtractReservedTunnelSubnets(configText, isDefaultGw);

        // 2. Start or update DNS proxy (before committing Domestic DNS / corporate state so port-53 failures stay clean)
        bool startedNewDnsProxy = false;
        if (splitEnabled && (_dnsProxy == null || !_dnsProxy.IsRunning))
        {
            if (_dnsProxy != null)
            {
                try { _dnsProxy.Stop(); } catch { }
                try { _dnsProxy.Dispose(); } catch { }
                _dnsProxy = null;
            }

            WildcardMatcher.SetRules(AppSettings.BypassRules);
            var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
            var domesticDnsList = new List<string>(DnsProxy.DefaultDomesticDns);

            try
            {
                // Do NOT bake the initial gateway permanently into domesticDnsList;
                // DnsProxy appends RouteManager.PhysicalGateway dynamically on every query.
                var newProxy = new DnsProxy(
                    WildcardMatcher,
                    RouteManager,
                    listenHost: "127.0.0.1",
                    listenPort: DnsListenPort,
                    domesticDnsList: domesticDnsList,
                    tunnelDnsList: tunnelDnsList,
                    eventCallback: OnDnsEvent
                );

                newProxy.BlockIpv6Leak = AppSettings.BlockIpv6Leak;
                newProxy.BypassEnabled = AppSettings.SplitTunnelEnabled && AppSettings.AddressBypassEnabled;
                newProxy.AppDnsBypassEnabled = AppSettings.SplitTunnelEnabled && AppSettings.AppBypassEnabled;
                newProxy.AppAttributionProvider = _dnsAttributionProvider;
                newProxy.Start();
                _dnsProxy = newProxy;

                foreach (var dDns in domesticDnsList)
                {
                    RouteManager.AddBypassHost(dDns, "Domestic DNS Resolver");
                }
                if (!string.IsNullOrEmpty(gw))
                {
                    RouteManager.AddBypassHost(gw, "Domestic DNS Resolver");
                }

                startedNewDnsProxy = true;
                Log("DNSProxy", $"Split Tunneling DNS proxy attached on 127.0.0.1:{newProxy.BoundPort}");
            }
            catch (Exception ex)
            {
                _dnsProxy = null;
                lock (_stateLock)
                {
                    _lastFailedAttachUtc[tunnelName] = DateTime.UtcNow;
                }
                var now = DateTime.UtcNow;
                if ((now - _lastAttachWarnUtc).TotalSeconds >= 10)
                {
                    _lastAttachWarnUtc = now;
                    Log("Error", $"Failed starting DNS proxy on port {DnsListenPort} while attaching '{tunnelName}': {ex.Message}. Will retry automatically.");
                }
                // Do NOT mark tunnel as attached so the poller retries after cooldown
                return;
            }
        }
        else if (splitEnabled && _dnsProxy != null && isDefaultGw)
        {
            var tunnelDnsList = WireGuardConfig.ParseConfigDnsList(configText);
            _dnsProxy.SetTunnelDnsList(tunnelDnsList);
        }

        // 3. Corporate DNS registration & state commit
        if (!isDefaultGw)
        {
            var (corpServers, corpDomains) = WireGuardConfig.ParseConfigDnsAndDomains(configText);
            lock (_stateLock)
            {
                _tunnelCorpDns[tunnelName] = (corpServers, corpDomains);
            }

            var domsStr = corpDomains.Count > 0 ? string.Join(", ", corpDomains) : "default (mmid.ir)";
            Log("CorporateTunnel", $"Intranet tunnel '{tunnelName}' registered DNS: {string.Join(", ", corpServers)} for domains: {domsStr}");
        }

        var attachedTunnelIpv4 = isDefaultGw ? ExtractTunnelInterfaceIpv4(configText) : null;
        lock (_stateLock)
        {
            _tunnelEndpointRoutes[tunnelName] = injectedEps;
            _tunnelReservedSubnets[tunnelName] = reservedSubnets;
            if (isDefaultGw)
            {
                _defaultGwTunnels.Add(tunnelName);
                if (attachedTunnelIpv4 != null)
                {
                    _defaultGwTunnelIpv4s[tunnelName] = attachedTunnelIpv4;
                }
            }
            _consecutiveMissCounts[tunnelName] = 0;
            _lastFailedAttachUtc.Remove(tunnelName);
            _activeTunnels.Add(tunnelName);
            AppSettings.LastActiveProfiles = _activeTunnels.OrderBy(t => t).ToList();
            AppSettings.Save();
        }

        SyncLiveWireGuardEndpointsForTunnel(tunnelName);
        UpdateCorporateDns();
        UpdateProxyReservedSubnets();

        // Flush Windows DNS cache so domains cached before FireGuard attached are re-resolved
        // through 127.0.0.1:53 and get their /32 bypass host routes injected immediately.
        if (startedNewDnsProxy)
        {
            WireGuardService.FlushDns();
        }

        // Synchronize static IP/CIDR bypass rules (protects corporate/WG subnets from overlap)
        SyncStaticBypassCidrRules();

        // Re-inject Iranian national CIDRs if enabled on default gateway tunnel
        if (splitEnabled && AppSettings.AddressBypassEnabled && isDefaultGw && AppSettings.BypassIranCidrs)
        {
            _ = Task.Run(() => InjectGeoIpCidrsAsync(), CancellationToken.None);
        }

        if (AppSettings.BlockIpv6Leak)
        {
            ApplyIpv6LeakProtection();
        }

        SyncAppBypassState();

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

        bool semaphoreAcquired = false;
        try
        {
            try
            {
                await _lifecycleSemaphore.WaitAsync(ct).ConfigureAwait(false);
                semaphoreAcquired = true;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }

            // Stop ONLY this specific WireGuard tunnel service asynchronously
            await WireGuardService.StopTunnelAsync(target, ct).ConfigureAwait(false);

            lock (_stateLock)
            {
                _activeTunnels.Remove(target);
                _consecutiveMissCounts.Remove(target);
                _lastFailedAttachUtc.Remove(target);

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

                // Clear corporate DNS and reserved subnets for this tunnel
                _tunnelCorpDns.Remove(target);
                _tunnelReservedSubnets.Remove(target);
                _defaultGwTunnels.Remove(target);
                _defaultGwTunnelIpv4s.Remove(target);
            }

            UpdateCorporateDns();
            UpdateProxyReservedSubnets();

            // Refresh active set from system (only intersect if query actually succeeded)
            var (activeInterfaces, querySucceeded) = WireGuardService.QueryActiveInterfaces();
            int countRemoved = 0;
            bool shouldCleanupAll = false;

            lock (_stateLock)
            {
                if (querySucceeded)
                {
                    _activeTunnels.IntersectWith(activeInterfaces);
                    _defaultGwTunnels.IntersectWith(_activeTunnels);
                    foreach (var staleKey in _defaultGwTunnelIpv4s.Keys.Where(k => !_defaultGwTunnels.Contains(k)).ToList())
                    {
                        _defaultGwTunnelIpv4s.Remove(staleKey);
                    }
                    foreach (var staleKey in _tunnelReservedSubnets.Keys.Where(k => !_activeTunnels.Contains(k)).ToList())
                    {
                        _tunnelReservedSubnets.Remove(staleKey);
                    }
                }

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
                _dnsAttributionProvider?.Stop();
                _appBypassCoordinator?.ResetAndDisconnect();
                _dnsLeakGuardCoordinator?.Reset();
                _physicalLeakGuardCoordinator?.Reset();
                _lastSyncedPhysicalLocalIpv4 = null;
            }
            else
            {
                UpdateProxyReservedSubnets();
                SyncStaticBypassCidrRules();
                SyncAppBypassState();
            }

            ActiveTunnelsChanged?.Invoke(ActiveTunnels);
            Log("Disconnect", $"WireGuard tunnel '{target}' stopped.");

            return true;
        }
        finally
        {
            if (semaphoreAcquired)
            {
                ReleaseLifecycleSemaphoreSafe();
            }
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

        bool semaphoreAcquired = false;
        try
        {
            try
            {
                await _lifecycleSemaphore.WaitAsync(ct).ConfigureAwait(false);
                semaphoreAcquired = true;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            WireGuardService.StopAllTunnels();

            lock (_stateLock)
            {
                _activeTunnels.Clear();
                _tunnelEndpointRoutes.Clear();
                _tunnelCorpDns.Clear();
                _tunnelReservedSubnets.Clear();
                _defaultGwTunnels.Clear();
                _defaultGwTunnelIpv4s.Clear();
                _consecutiveMissCounts.Clear();
                _lastFailedAttachUtc.Clear();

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
            _dnsAttributionProvider?.Stop();
            _appBypassCoordinator?.ResetAndDisconnect();
            _dnsLeakGuardCoordinator?.Reset();
            _physicalLeakGuardCoordinator?.Reset();
            _lastSyncedPhysicalLocalIpv4 = null;
            ActiveTunnelsChanged?.Invoke(ActiveTunnels);
        }
        finally
        {
            if (semaphoreAcquired)
            {
                ReleaseLifecycleSemaphoreSafe();
            }
        }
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

    private void UpdateProxyReservedSubnets()
    {
        var proxy = _dnsProxy;
        if (proxy == null)
            return;

        var allReserved = new List<IpCidrNetwork>();
        lock (_stateLock)
        {
            foreach (var list in _tunnelReservedSubnets.Values)
            {
                allReserved.AddRange(list);
            }
        }

        proxy.SetReservedTunnelSubnets(allReserved);
    }

    private void OnDnsEvent(DnsQueryLogEntry entry)
    {
        DnsEventReceived?.Invoke(entry);

        if (entry.IsBypass)
        {
            var ipsStr = entry.ResolvedIps.Count > 0 ? string.Join(", ", entry.ResolvedIps) : "None";
            var msg = entry.RouteInjectionFailed
                ? $"[BYPASS ROUTE FAILED] '{entry.MatchedRule ?? "*"}' for '{entry.Domain}' -> Could not inject kernel route for {ipsStr} via {RouteManager.PhysicalGateway ?? "Unknown Gateway"}"
                : $"[BYPASS MATCH] '{entry.MatchedRule ?? "*"}' for '{entry.Domain}' -> Injected Host Route for {ipsStr} via {RouteManager.PhysicalGateway ?? "Gateway"}";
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
                    var (activeSet, querySucceeded) = WireGuardService.QueryActiveInterfaces();
                    if (!querySucceeded)
                    {
                        // Both wg.exe and sc.exe timed out or failed (e.g., transient CPU/disk spike on older hardware).
                        // NEVER wipe DnsProxy or bypass routes on a failed query!
                        var now = DateTime.UtcNow;
                        if ((now - _lastPollerWarnUtc).TotalSeconds >= 10)
                        {
                            _lastPollerWarnUtc = now;
                            Log("StatusPoller", "Active interface query timed out/failed; preserving current tunnel and bypass state.");
                        }
                    }
                    else
                    {
                        HashSet<string> prevActive;
                        lock (_stateLock)
                        {
                            prevActive = new HashSet<string>(_activeTunnels, StringComparer.OrdinalIgnoreCase);
                            foreach (var present in activeSet)
                            {
                                _consecutiveMissCounts[present] = 0;
                            }
                        }

                        var missThreshold = Math.Max(1, ExternalDisconnectMissThreshold);
                        var preservedPendingMiss = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        bool removedAnyTunnel = false;

                        // 1. Detect tunnels stopped externally using hysteresis (require consecutive confirmed misses)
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
                                int misses;
                                lock (_stateLock)
                                {
                                    _consecutiveMissCounts.TryGetValue(oldTunnel, out misses);
                                    misses++;
                                    _consecutiveMissCounts[oldTunnel] = misses;
                                }

                                if (misses < missThreshold)
                                {
                                    // Wait for consecutive confirmed misses before tearing down routes/DnsProxy
                                    preservedPendingMiss.Add(oldTunnel);
                                    continue;
                                }

                                removedAnyTunnel = true;
                                lock (_stateLock)
                                {
                                    _consecutiveMissCounts.Remove(oldTunnel);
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
                                    _tunnelReservedSubnets.Remove(oldTunnel);
                                    _defaultGwTunnels.Remove(oldTunnel);
                                }
                                UpdateCorporateDns();
                                UpdateProxyReservedSubnets();
                            }
                        }

                        // 2. Auto-attach newly detected running tunnels (or retry attach after cooldown if DnsProxy/gateway failed earlier)
                        foreach (var t in activeSet)
                        {
                            bool needAttach;
                            lock (_stateLock)
                            {
                                bool isTransitioning = _transitioningTunnels.Contains(t);
                                bool missingEndpoints = !_tunnelEndpointRoutes.ContainsKey(t);
                                bool missingDnsProxy = AppSettings.SplitTunnelEnabled && (_dnsProxy == null || !_dnsProxy.IsRunning);
                                bool inCooldown = _lastFailedAttachUtc.TryGetValue(t, out var lastFailUtc) &&
                                                  (DateTime.UtcNow - lastFailUtc) < AttachRetryCooldown;
                                needAttach = !isTransitioning && !inCooldown && (missingEndpoints || missingDnsProxy);
                            }

                            if (needAttach)
                            {
                                var cfg = AppSettings.GetProfileContent(t);
                                if (!string.IsNullOrWhiteSpace(cfg))
                                {
                                    Log("AutoAttach", $"Auto-attaching active tunnel: {t}");
                                    await AttachRunningTunnelInternalAsync(t, cfg, verifyStillActive: true, ct).ConfigureAwait(false);
                                }
                            }
                        }

                        bool setChanged = false;
                        bool shouldCleanupAll = false;
                        lock (_stateLock)
                        {
                            var targetSet = new HashSet<string>(activeSet, StringComparer.OrdinalIgnoreCase);
                            targetSet.UnionWith(preservedPendingMiss);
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

                            // If all tunnels are confirmed disconnected, stop DNS proxy and clean all routes
                            if (_activeTunnels.Count == 0 && prevActive.Count > 0 && _transitioningTunnels.Count == 0)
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
                            RouteManager.CleanupAllRoutes();
                            _dnsAttributionProvider?.Stop();
                            _appBypassCoordinator?.ResetAndDisconnect();
                            _dnsLeakGuardCoordinator?.Reset();
                            _physicalLeakGuardCoordinator?.Reset();
                            _lastSyncedPhysicalLocalIpv4 = null;
                        }
                        else if (removedAnyTunnel)
                        {
                            SyncStaticBypassCidrRules();
                            SyncAppBypassState();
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

                        // Query live metrics for active tunnels and detect any live endpoint DNS/roaming drift
                        bool endpointDrifted = false;
                        foreach (var t in activeSet)
                        {
                            var status = WireGuardService.GetTunnelStatus(t);
                            TunnelStatusUpdated?.Invoke(t, status);

                            if (WireGuardService.TryExtractEndpointIpv4(status.Endpoint, out var liveEpIp) &&
                                EnsureLiveEndpointTracked(t, liveEpIp))
                            {
                                endpointDrifted = true;
                            }
                        }

                        if (endpointDrifted)
                        {
                            SyncPhysicalLeakGuardState();
                        }
                        else if (HasActiveDefaultGatewayTunnel &&
                                 AppSettings.SplitTunnelEnabled &&
                                 AppSettings.AppBypassEnabled &&
                                 AppSettings.BypassApps.Count > 0)
                        {
                            // Refresh child-process tree permits (idempotent no-op unless a new descendant exe appeared)
                            SyncBypassAppDescendantPermits();
                        }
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

    private static List<IpCidrNetwork> ExtractReservedTunnelSubnets(string configText, bool isDefaultGw)
    {
        var reserved = new List<IpCidrNetwork>();

        // Always protect [Interface] IPv4 addresses so a broad RFC1918 bypass rule (e.g. 10.0.0.0/8)
        // never overrides the VPN's own internal address/subnet or WireGuard server peer.
        foreach (var addr in WireGuardConfig.ParseConfigInterfaceAddresses(configText))
        {
            if (IpCidrNetwork.TryParse(addr, out var net) &&
                net != null &&
                net.AddressFamily == AddressFamily.InterNetwork &&
                net.PrefixLength > 0)
            {
                reserved.Add(net);
            }
        }

        // Always protect explicit private DNS servers configured on the tunnel (e.g. 10.66.66.1, 172.17.0.10)
        foreach (var dns in WireGuardConfig.ParseExactConfigDns(configText))
        {
            if (IPAddress.TryParse(dns, out var ip) &&
                ip.AddressFamily == AddressFamily.InterNetwork &&
                NativeRouteHelper.IsPrivateOrLoopback(ip) &&
                !IPAddress.IsLoopback(ip) &&
                IpCidrNetwork.TryParse($"{ip}/32", out var dnsNet) &&
                dnsNet != null)
            {
                reserved.Add(dnsNet);
            }
        }

        // For non-default-gateway (corporate/intranet) tunnels, protect every IPv4 AllowedIPs subnet
        if (!isDefaultGw)
        {
            foreach (var allowed in WireGuardConfig.ParseConfigAllowedIps(configText))
            {
                if (IpCidrNetwork.TryParse(allowed, out var net) &&
                    net != null &&
                    net.AddressFamily == AddressFamily.InterNetwork &&
                    net.PrefixLength > 0)
                {
                    reserved.Add(net);
                }
            }
        }

        return reserved;
    }

    private static bool IsInjectableStaticBypassCidr(IpCidrNetwork net)
    {
        if (net.AddressFamily != AddressFamily.InterNetwork)
            return false;

        // Never override default route (0.0.0.0/0) or /1 split routes
        if (net.PrefixLength <= 1 || net.PrefixLength > 32)
            return false;

        var bytes = net.NetworkAddress.GetAddressBytes();
        byte first = bytes[0];
        byte second = bytes[1];

        // Skip unspecified (0.0.0.0/8), loopback (127.0.0.0/8), link-local (169.254.0.0/16), multicast/reserved (>=224)
        if (first == 0 || first == 127 || (first == 169 && second == 254) || first >= 224)
            return false;

        return true;
    }

    private HashSet<string> BuildProtectedHostIpsLocked()
    {
        var protectedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var eps in _tunnelEndpointRoutes.Values)
        {
            foreach (var ep in eps)
            {
                protectedIps.Add(ep);
            }
        }
        foreach (var dDns in DnsProxy.DefaultDomesticDns)
        {
            protectedIps.Add(dDns);
        }
        var gw = RouteManager.PhysicalGateway;
        if (!string.IsNullOrEmpty(gw))
        {
            protectedIps.Add(gw);
        }
        return protectedIps;
    }

    private HashSet<string> ComputeDesiredStaticBypassCidrsLocked()
    {
        var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!AppSettings.SplitTunnelEnabled || !AppSettings.AddressBypassEnabled || _defaultGwTunnels.Count == 0)
            return desired;

        var reserved = new List<IpCidrNetwork>();
        foreach (var list in _tunnelReservedSubnets.Values)
        {
            reserved.AddRange(list);
        }

        var protectedHostIps = BuildProtectedHostIpsLocked();

        foreach (var rawRule in AppSettings.BypassRules)
        {
            if (string.IsNullOrWhiteSpace(rawRule))
                continue;

            var trimmed = rawRule.Trim();
            if (trimmed.StartsWith('#'))
                continue;

            if (!IpCidrNetwork.TryParse(trimmed, out var net) || net == null)
                continue;

            if (!IsInjectableStaticBypassCidr(net))
                continue;

            // Do not shadow active Tunnel Endpoint, Domestic DNS, or Physical Gateway /32 host routes
            if (net.PrefixLength == 32 && protectedHostIps.Contains(net.NetworkAddress.ToString()))
            {
                continue;
            }

            bool conflictsWithTunnel = false;
            foreach (var res in reserved)
            {
                if (net.Overlaps(res))
                {
                    conflictsWithTunnel = true;
                    break;
                }
            }

            if (conflictsWithTunnel)
                continue;

            var cidrText = $"{net.NetworkAddress}/{net.PrefixLength}";
            if (NativeRouteHelper.TryParseCidr(cidrText, out var maskedNet, out var prefix, out _))
            {
                desired.Add($"{maskedNet}/{prefix}");
            }
        }

        return desired;
    }

    /// <summary>
    /// Removes dynamic DNS-injected /32 host routes whose domain and IP no longer match
    /// any active bypass rule (while never touching Tunnel Endpoint or Domestic DNS routes).
    /// </summary>
    private int RemoveObsoleteDynamicHostRoutes()
    {
        HashSet<string> protectedHostIps;
        List<IpCidrNetwork> reserved;
        bool addressBypassActive = AppSettings.SplitTunnelEnabled && AppSettings.AddressBypassEnabled;

        lock (_stateLock)
        {
            protectedHostIps = BuildProtectedHostIpsLocked();
            reserved = new List<IpCidrNetwork>();
            foreach (var list in _tunnelReservedSubnets.Values)
            {
                reserved.AddRange(list);
            }
        }

        var activeRoutes = RouteManager.ActiveRoutes;
        int removed = 0;

        foreach (var (key, entry) in activeRoutes)
        {
            if (!entry.Type.Equals("host", StringComparison.OrdinalIgnoreCase))
                continue;

            if (string.IsNullOrWhiteSpace(entry.Domain) ||
                entry.Domain.StartsWith("Tunnel Endpoint:", StringComparison.OrdinalIgnoreCase) ||
                entry.Domain.Equals("Domestic DNS Resolver", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (protectedHostIps.Contains(key))
                continue;

            bool stillBypassed = false;
            if (addressBypassActive)
            {
                if (WildcardMatcher.MatchesDomain(entry.Domain).IsMatch)
                {
                    stillBypassed = true;
                }
                else if (IPAddress.TryParse(key, out var parsedIp) &&
                         parsedIp.AddressFamily == AddressFamily.InterNetwork &&
                         !NativeRouteHelper.IsPrivateOrLoopback(parsedIp) &&
                         !reserved.Any(r => r.Contains(parsedIp)) &&
                         WildcardMatcher.MatchesIp(parsedIp).IsMatch)
                {
                    stillBypassed = true;
                }
            }

            if (!stillBypassed && RouteManager.RemoveBypassRoute(key))
            {
                removed++;
            }
        }

        return removed;
    }

    /// <summary>
    /// Reconciles static IPv4 IP/CIDR bypass rules from AppSettings.BypassRules with the kernel routing table:
    /// removes stale or conflicting "Static Bypass Rule" routes and batch-injects newly desired ones.
    /// Never removes Tunnel Endpoint, Domestic DNS Resolver, or Iran GeoIP routes.
    /// </summary>
    public int SyncStaticBypassCidrRules()
    {
        HashSet<string> desired;
        lock (_stateLock)
        {
            desired = ComputeDesiredStaticBypassCidrsLocked();
        }

        var activeRoutes = RouteManager.ActiveRoutes;
        int removed = 0;

        foreach (var (key, entry) in activeRoutes)
        {
            if (entry.Domain.Equals(StaticBypassRuleDomain, StringComparison.OrdinalIgnoreCase) &&
                !desired.Contains(key))
            {
                if (RouteManager.RemoveBypassRoute(key))
                {
                    removed++;
                }
            }
        }

        var toAdd = desired.Where(k => !activeRoutes.ContainsKey(k)).ToList();
        int injected = toAdd.Count > 0 ? RouteManager.AddBypassCidrs(toAdd, StaticBypassRuleDomain) : 0;

        if (injected > 0 || removed > 0)
        {
            Log("BypassRules", $"Static IP/CIDR bypass routes synced: +{injected} added, -{removed} removed.");
        }

        return injected;
    }

    /// <summary>
    /// Injects safe static IPv4 IP/CIDR rules from AppSettings.BypassRules into the routing table.
    /// </summary>
    public int InjectStaticBypassCidrRules() => SyncStaticBypassCidrRules();

    /// <summary>
    /// Applies bypass rule changes live without requiring a tunnel reconnect:
    /// updates WildcardMatcher, clears DnsProxy cache, flushes Windows DNS resolver cache (when connected),
    /// and synchronizes static IP/CIDR bypass routes in the kernel routing table.
    /// </summary>
    public void OnBypassRulesUpdated(string? addedRule = null, string? removedRule = null)
    {
        WildcardMatcher.SetRules(AppSettings.BypassRules);
        _dnsProxy?.ClearCache();

        bool hasActive;
        lock (_stateLock)
        {
            hasActive = _activeTunnels.Count > 0;
        }

        if (!hasActive)
            return;

        WireGuardService.FlushDns();
        SyncStaticBypassCidrRules();
        int removedDynamic = RemoveObsoleteDynamicHostRoutes();
        SyncPhysicalLeakGuardState();

        var dynamicSuffix = removedDynamic > 0 ? $", removed {removedDynamic} stale host route(s)" : string.Empty;
        if (!string.IsNullOrWhiteSpace(addedRule))
        {
            Log("BypassRules", $"Applied new bypass rule '{addedRule}' live (DNS cache cleared & flushed{dynamicSuffix}).");
        }
        else if (!string.IsNullOrWhiteSpace(removedRule))
        {
            Log("BypassRules", $"Removed bypass rule '{removedRule}' live (DNS cache cleared & flushed{dynamicSuffix}).");
        }
        else
        {
            Log("BypassRules", $"Bypass rules updated live (DNS cache cleared & flushed{dynamicSuffix}).");
        }
    }

    /// <summary>
    /// Clears dynamically injected DNS host routes safely without breaking active VPN tunnels.
    /// When no tunnels are active, cleans up all tracked routes; when tunnels are active, preserves
    /// Tunnel Endpoints, Domestic DNS, IPv6 Shield, Static Bypass CIDRs, and Iran GeoIP Subnets.
    /// </summary>
    public int ClearDynamicBypassRoutes()
    {
        bool hasActive;
        HashSet<string> protectedHostIps;
        lock (_stateLock)
        {
            hasActive = _activeTunnels.Count > 0;
            protectedHostIps = BuildProtectedHostIpsLocked();
        }

        _dnsProxy?.ClearCache();

        if (!hasActive)
        {
            int cleaned = RouteManager.CleanupAllRoutes();
            if (cleaned > 0)
            {
                Log("RouteManager", $"Cleared {cleaned} route(s).");
            }
            return cleaned;
        }

        var activeRoutes = RouteManager.ActiveRoutes;
        int removed = 0;

        foreach (var (key, entry) in activeRoutes)
        {
            if (!entry.Type.Equals("host", StringComparison.OrdinalIgnoreCase))
                continue;

            if (string.IsNullOrWhiteSpace(entry.Domain) ||
                entry.Domain.StartsWith("Tunnel Endpoint:", StringComparison.OrdinalIgnoreCase) ||
                entry.Domain.Equals("Domestic DNS Resolver", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (protectedHostIps.Contains(key))
                continue;

            if (RouteManager.RemoveBypassRoute(key))
            {
                removed++;
            }
        }

        WireGuardService.FlushDns();
        Log("RouteManager", $"Cleared {removed} dynamic bypass host route(s) (active tunnel endpoints, DNS & shield preserved).");
        return removed;
    }

    /// <summary>
    /// Removes all injected Iranian national GeoIP subnet routes in one batch.
    /// </summary>
    public int RemoveGeoIpCidrs()
    {
        int removed = RouteManager.RemoveRoutesByDomain("Iran GeoIP Subnet");
        if (removed > 0)
        {
            _dnsProxy?.ClearCache();
            if (ActiveTunnels.Count > 0)
            {
                WireGuardService.FlushDns();
            }
            Log("GeoIP", $"Removed {removed} Iran national subnet bypass routes.");
        }
        return removed;
    }

    /// <summary>
    /// Applies Split Tunneling toggle changes live without dropping active VPN tunnels.
    /// When turned OFF, keeps DnsProxy listening on 127.0.0.1:53 (forwarding all queries via Tunnel DNS)
    /// and purges static, GeoIP, and dynamic bypass routes immediately.
    /// </summary>
    public void OnSplitTunnelToggled(bool enabled)
    {
        bool addressActive = enabled && AppSettings.AddressBypassEnabled;
        bool appActive = enabled && AppSettings.AppBypassEnabled;

        if (_dnsProxy != null)
        {
            _dnsProxy.BypassEnabled = addressActive;
            _dnsProxy.AppDnsBypassEnabled = appActive;
            _dnsProxy.ClearCache();
        }

        bool hasActive;
        bool hasDefaultGw;
        lock (_stateLock)
        {
            hasActive = _activeTunnels.Count > 0;
            hasDefaultGw = _defaultGwTunnels.Count > 0;
        }

        if (!hasActive)
            return;

        WireGuardService.FlushDns();
        SyncStaticBypassCidrRules();
        RemoveObsoleteDynamicHostRoutes();

        if (!enabled)
        {
            RemoveGeoIpCidrs();
            SyncAppBypassState();
            Log("SplitTunnel", "Split Tunneling DISABLED live: all address and app bypasses disabled; DNS proxy forwarding via Tunnel DNS.");
        }
        else
        {
            if (addressActive && hasDefaultGw && AppSettings.BypassIranCidrs)
            {
                _ = Task.Run(() => InjectGeoIpCidrsAsync(), CancellationToken.None);
            }
            else if (!addressActive)
            {
                RemoveGeoIpCidrs();
            }

            SyncAppBypassState();

            if (_dnsProxy == null || !_dnsProxy.IsRunning)
            {
                Log("SplitTunnel", "Split Tunneling ENABLED: reconnect the active tunnel to activate local Split DNS (127.0.0.1:53).");
            }
            else
            {
                Log("SplitTunnel", "Split Tunneling ENABLED live: bypass rules and routes re-activated.");
            }
        }
    }

    /// <summary>
    /// Applies Address Bypass toggle changes live independently of App Bypass.
    /// </summary>
    public void OnAddressBypassToggled(bool enabled)
    {
        bool addressActive = AppSettings.SplitTunnelEnabled && enabled;

        if (_dnsProxy != null)
        {
            _dnsProxy.BypassEnabled = addressActive;
            _dnsProxy.ClearCache();
        }

        bool hasActive;
        bool hasDefaultGw;
        lock (_stateLock)
        {
            hasActive = _activeTunnels.Count > 0;
            hasDefaultGw = _defaultGwTunnels.Count > 0;
        }

        if (!hasActive)
            return;

        WireGuardService.FlushDns();
        SyncStaticBypassCidrRules();
        RemoveObsoleteDynamicHostRoutes();

        if (!addressActive)
        {
            RemoveGeoIpCidrs();
            SyncPhysicalLeakGuardState();
            Log("AddressBypass", "Address Bypass DISABLED live: domain/CIDR routes removed (App Bypass unaffected).");
        }
        else
        {
            if (hasDefaultGw && AppSettings.BypassIranCidrs)
            {
                _ = Task.Run(() => InjectGeoIpCidrsAsync(), CancellationToken.None);
            }
            SyncPhysicalLeakGuardState();
            Log("AddressBypass", "Address Bypass ENABLED live: domain/CIDR bypass rules re-activated.");
        }
    }

    /// <summary>
    /// Extracts the first IPv4 unicast address from WireGuard [Interface] Address (e.g. "10.66.66.2/32, fd42::2/128").
    /// </summary>
    public static IPAddress? ExtractTunnelInterfaceIpv4(string configText)
    {
        var addrs = WireGuardConfig.ParseConfigInterfaceAddresses(configText);
        foreach (var raw in addrs)
        {
            var ipPart = raw.Split('/')[0].Trim();
            if (IPAddress.TryParse(ipPart, out var parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
            {
                return parsed;
            }
        }
        return null;
    }

    /// <summary>
    /// Synchronizes Strategy 2 Kernel WFP Application Bypass and Option 1A Smart App DNS
    /// against current AppSettings, active Default-Gateway tunnels (BP-11), and physical adapter IPv4 (BP-10).
    /// </summary>
    public bool SyncAppBypassState(IPAddress? overridePhysicalLocalIpv4 = null)
    {
        if (_disposed)
            return false;

        IPAddress? defaultGwTunnelIpv4 = null;
        bool hasDefaultGw;
        lock (_stateLock)
        {
            hasDefaultGw = _defaultGwTunnels.Count > 0;
            foreach (var t in _defaultGwTunnels)
            {
                if (_defaultGwTunnelIpv4s.TryGetValue(t, out var ip))
                {
                    defaultGwTunnelIpv4 = ip;
                    break;
                }
            }
        }

        var appsSnapshot = AppSettings.BypassApps.ToList();
        bool shouldEngage = AppSettings.SplitTunnelEnabled && AppSettings.AppBypassEnabled && appsSnapshot.Count > 0 && hasDefaultGw && defaultGwTunnelIpv4 != null;
        var expandedBypassPaths = (AppSettings.SplitTunnelEnabled && AppSettings.AppBypassEnabled && appsSnapshot.Count > 0)
            ? ExpandBypassAppPathsWithDescendants(appsSnapshot)
            : new List<string>();
        var physicalLocalIpv4 = overridePhysicalLocalIpv4 ?? RouteManager.RefreshPhysicalLocalIpv4();
        _lastSyncedPhysicalLocalIpv4 = physicalLocalIpv4;

        // Option 1A: Smart App DNS ETW attribution + BP-7 host-only physical-IP DNS listener
        if (_dnsAttributionProvider != null)
        {
            _dnsAttributionProvider.SetBypassedApps(expandedBypassPaths.Count > 0 ? expandedBypassPaths : appsSnapshot);
            if (shouldEngage)
            {
                _dnsAttributionProvider.Start();
            }
            else
            {
                _dnsAttributionProvider.Stop();
            }
        }

        if (_dnsProxy != null)
        {
            _dnsProxy.AppDnsBypassEnabled = shouldEngage;
            _dnsProxy.AppAttributionProvider = _dnsAttributionProvider;
            _dnsProxy.UpdatePhysicalLocalDnsListener(shouldEngage ? physicalLocalIpv4 : null);
        }

        SyncDnsLeakGuardState(physicalLocalIpv4, expandedBypassPaths);
        SyncPhysicalLeakGuardState(physicalLocalIpv4, expandedBypassPaths);

        if (_appBypassCoordinator == null)
            return true;

        return _appBypassCoordinator.Synchronize(
            appBypassEnabled: AppSettings.AppBypassEnabled,
            splitTunnelEnabled: AppSettings.SplitTunnelEnabled,
            bypassAppWin32Paths: appsSnapshot,
            defaultGwTunnelIpv4: defaultGwTunnelIpv4,
            physicalLocalIpv4: physicalLocalIpv4,
            blockIpv6Leak: AppSettings.BlockIpv6Leak);
    }

    /// <summary>
    /// Expands configured BypassApps paths with auto-updater and running child/descendant executable paths.
    /// </summary>
    private List<string> ExpandBypassAppPathsWithDescendants(IReadOnlyList<string> configuredApps)
    {
        if (configuredApps == null || configuredApps.Count == 0)
            return new List<string>();

        if (BypassAppTreeExpander != null)
            return BypassAppTreeExpander(configuredApps);

        return ProcessPathHelper.ExpandBypassProcessTreePaths(configuredApps);
    }

    /// <summary>
    /// Queries live WireGuard peer endpoint IPv4s via `wg show <tunnel> endpoints` and ensures each has
    /// a /32 physical bypass route and is tracked in _tunnelEndpointRoutes (handles round-robin DNS endpoints).
    /// </summary>
    private void SyncLiveWireGuardEndpointsForTunnel(string tunnelName)
    {
        var liveIps = WireGuardService.GetActivePeerEndpointIpv4s(tunnelName);
        foreach (var liveIp in liveIps)
        {
            EnsureLiveEndpointTracked(tunnelName, liveIp);
        }
    }

    private bool EnsureLiveEndpointTracked(string tunnelName, string liveEpIp)
    {
        if (string.IsNullOrWhiteSpace(liveEpIp))
            return false;

        lock (_stateLock)
        {
            if (_tunnelEndpointRoutes.TryGetValue(tunnelName, out var existing) &&
                existing.Contains(liveEpIp, StringComparer.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        // Inject /32 route OUTSIDE _stateLock (preserving lock order)
        RouteManager.AddBypassHost(liveEpIp, $"Tunnel Endpoint: {tunnelName}", allowPrivate: true);

        lock (_stateLock)
        {
            if (!_tunnelEndpointRoutes.TryGetValue(tunnelName, out var list))
            {
                list = new List<string>();
                _tunnelEndpointRoutes[tunnelName] = list;
            }
            if (!list.Contains(liveEpIp, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(liveEpIp);
                Log("EndpointSync", $"Tracked live WireGuard peer endpoint {liveEpIp} for tunnel '{tunnelName}'.");
                return true;
            }
        }

        return false;
    }

    private void SyncBypassAppDescendantPermits()
    {
        if (_disposed)
            return;

        var appsSnapshot = AppSettings.BypassApps.ToList();
        if (appsSnapshot.Count == 0)
            return;

        var expanded = ExpandBypassAppPathsWithDescendants(appsSnapshot);
        _dnsAttributionProvider?.SetBypassedApps(expanded);
        SyncDnsLeakGuardState(_lastSyncedPhysicalLocalIpv4, expanded);
        SyncPhysicalLeakGuardState(_lastSyncedPhysicalLocalIpv4, expanded);
    }

    /// <summary>
    /// Synchronizes the dynamic WFP physical-interface DNS leak guard (Item 1) against active
    /// default-gateway tunnels, physical adapter indices, and BypassApps (+ descendants).
    /// </summary>
    public bool SyncDnsLeakGuardState(IPAddress? overridePhysicalLocalIpv4 = null, IReadOnlyList<string>? preExpandedBypassApps = null)
    {
        if (_disposed || _dnsLeakGuardCoordinator == null)
            return true;

        bool hasDefaultGw;
        lock (_stateLock)
        {
            hasDefaultGw = _defaultGwTunnels.Count > 0;
        }

        bool isSplitDnsReady = !AppSettings.SplitTunnelEnabled || (_dnsProxy != null && _dnsProxy.IsRunning);
        int rawPort = _dnsProxy is { IsRunning: true, BoundPort: > 0 and <= ushort.MaxValue }
            ? _dnsProxy.BoundPort
            : (DnsListenPort is > 0 and <= ushort.MaxValue ? DnsListenPort : 53);

        var appsSnapshot = AppSettings.BypassApps.ToList();
        bool includeBypassApps = AppSettings.SplitTunnelEnabled && AppSettings.AppBypassEnabled && appsSnapshot.Count > 0;
        var bypassPaths = includeBypassApps
            ? (preExpandedBypassApps ?? ExpandBypassAppPathsWithDescendants(appsSnapshot))
            : null;
        var physicalLocalIpv4 = overridePhysicalLocalIpv4 ?? _lastSyncedPhysicalLocalIpv4 ?? RouteManager.RefreshPhysicalLocalIpv4();

        return _dnsLeakGuardCoordinator.Synchronize(
            blockDnsLeak: AppSettings.BlockDnsLeak,
            hasDefaultGwTunnel: hasDefaultGw,
            isSplitDnsReady: isSplitDnsReady,
            physicalGatewayInterfaceIndex: RouteManager.InterfaceIndex,
            physicalLocalIpv4: includeBypassApps ? physicalLocalIpv4 : null,
            includeBypassApps: includeBypassApps,
            bypassAppWin32Paths: bypassPaths,
            dnsPort: (ushort)rawPort);
    }

    /// <summary>
    /// Synchronizes the dynamic WFP physical-interface WebRTC/IP leak guard against active default-gateway tunnels,
    /// physical adapters, BypassApps (+ descendants), and a full snapshot of active IPv4 bypass routes and endpoints.
    /// Snapshots all state BEFORE entering WfpPhysicalLeakGuardCoordinator to preserve the leaf-lock invariant.
    /// </summary>
    public bool SyncPhysicalLeakGuardState(IPAddress? overridePhysicalLocalIpv4 = null, IReadOnlyList<string>? preExpandedBypassApps = null)
    {
        if (_disposed || _physicalLeakGuardCoordinator == null)
            return true;

        bool hasDefaultGw;
        var endpointIpv4s = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        lock (_stateLock)
        {
            hasDefaultGw = _defaultGwTunnels.Count > 0;
            foreach (var list in _tunnelEndpointRoutes.Values)
            {
                foreach (var ep in list)
                {
                    if (!string.IsNullOrWhiteSpace(ep))
                        endpointIpv4s.Add(ep);
                }
            }
        }

        int rawPort = _dnsProxy is { IsRunning: true, BoundPort: > 0 and <= ushort.MaxValue }
            ? _dnsProxy.BoundPort
            : (DnsListenPort is > 0 and <= ushort.MaxValue ? DnsListenPort : 53);

        var appsSnapshot = AppSettings.BypassApps.ToList();
        bool includeBypassApps = AppSettings.SplitTunnelEnabled && AppSettings.AppBypassEnabled && appsSnapshot.Count > 0;
        var expandedBypassPaths = includeBypassApps
            ? (preExpandedBypassApps ?? ExpandBypassAppPathsWithDescendants(appsSnapshot))
            : null;

        var physicalLocalIpv4 = overridePhysicalLocalIpv4 ?? _lastSyncedPhysicalLocalIpv4 ?? RouteManager.RefreshPhysicalLocalIpv4();
        IPAddress? physicalGatewayIpv4 = !string.IsNullOrEmpty(RouteManager.PhysicalGateway) &&
                                         IPAddress.TryParse(RouteManager.PhysicalGateway, out var parsedGw) &&
                                         parsedGw.AddressFamily == AddressFamily.InterNetwork
            ? parsedGw
            : null;

        // Snapshot all active IPv4 bypass targets BEFORE entering WfpPhysicalLeakGuardCoordinator._lock
        var activeBypassTargets = RouteManager.GetActiveIpv4BypassTargets();

        return _physicalLeakGuardCoordinator.Synchronize(
            blockWebRtcLeak: AppSettings.BlockWebRtcLeak,
            hasDefaultGwTunnel: hasDefaultGw,
            blockIpv6Leak: AppSettings.BlockIpv6Leak,
            physicalGatewayInterfaceIndex: RouteManager.InterfaceIndex,
            physicalGatewayIpv4: physicalGatewayIpv4,
            physicalLocalIpv4: includeBypassApps ? physicalLocalIpv4 : null,
            includeBypassApps: includeBypassApps,
            expandedBypassExePaths: expandedBypassPaths,
            activeTunnelEndpointIpv4s: endpointIpv4s,
            activeBypassIpv4Targets: activeBypassTargets,
            dnsPort: (ushort)rawPort);
    }

    /// <summary>
    /// Applies Block WebRTC / IP Leak toggle changes live without dropping active VPN tunnels.
    /// </summary>
    public void OnBlockWebRtcLeakToggled(bool enabled)
    {
        if (_disposed)
            return;

        SyncPhysicalLeakGuardState();
    }

    /// <summary>
    /// Applies Block DNS Leak toggle changes live and flushes Windows DNS cache when tunnels are active.
    /// </summary>
    public void OnBlockDnsLeakToggled(bool enabled)
    {
        if (_disposed)
            return;

        SyncDnsLeakGuardState();
        if (ActiveTunnels.Count > 0)
        {
            WireGuardService.FlushDns();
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
        int injected = RouteManager.AddBypassCidrs(cidrs, "Iran GeoIP Subnet");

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

        SyncAppBypassState();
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

        SyncAppBypassState();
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
        UnregisterSystemEventListeners();
        lock (_recoveryLock)
        {
            try { _networkRecoveryCts?.Cancel(); } catch { }
            try { _networkRecoveryCts?.Dispose(); } catch { }
            _networkRecoveryCts = null;
        }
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

        if (_physicalLeakGuardCoordinator != null)
        {
            RouteManager.Ipv4RoutesAdded -= OnRouteManagerIpv4RoutesAdded;
            RouteManager.Ipv4RoutesRemoved -= OnRouteManagerIpv4RoutesRemoved;
            RouteManager.RoutesCleared -= OnRouteManagerRoutesCleared;
        }

        try { _dnsAttributionProvider?.Dispose(); } catch { }
        try { _appBypassCoordinator?.Dispose(); } catch { }
        try { _dnsLeakGuardCoordinator?.Dispose(); } catch { }
        try { _physicalLeakGuardCoordinator?.Dispose(); } catch { }

        try
        {
            _lifecycleSemaphore.Dispose();
        }
        catch { }
    }
}
