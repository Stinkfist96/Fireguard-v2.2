using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Net;
using System.Windows;
using WireGuardSplitTunnel.Models;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Orchestrates split tunneling by tying together the WireGuard service,
/// DNS interceptor, and route manager. This is the central coordinator that:
/// 1. Starts a local DNS proxy to intercept all DNS queries
/// 2. Monitors DNS responses for domains matching bypass rules
/// 3. Dynamically adds bypass routes for matched domain IPs
/// 4. Manages the WireGuard tunnel lifecycle
/// </summary>
public class SplitTunnelManager : IDisposable
{
    /// <summary>Raised for diagnostic log messages from all subsystems.</summary>
    public event EventHandler<string>? LogMessage;

    /// <summary>Raised when the tunnel connection status changes.</summary>
    public event EventHandler<TunnelStatus>? StatusChanged;

    private readonly WireGuardService _wireGuardService;
    private readonly DnsInterceptor _dnsInterceptor;
    private readonly RouteManager _routeManager;
    private readonly AppSettings _settings;

    private WireGuardConfig? _activeConfig;
    private readonly ObservableCollection<BypassRule> _bypassRules = new();
    private readonly ConcurrentDictionary<string, HashSet<string>> _domainIpCache = new();
    private bool _disposed;

    /// <summary>The collection of bypass rules (bindable from UI).</summary>
    public ObservableCollection<BypassRule> BypassRules => _bypassRules;

    /// <summary>Current tunnel connection status.</summary>
    public TunnelStatus Status => _wireGuardService.Status;

    /// <summary>The route manager (for UI access to active routes).</summary>
    public RouteManager RouteManager => _routeManager;

    /// <summary>Cache of domain → IP mappings for bypassed domains.</summary>
    public IReadOnlyDictionary<string, HashSet<string>> DomainIpCache => _domainIpCache;

    public SplitTunnelManager(AppSettings settings)
    {
        _settings = settings;
        _wireGuardService = new WireGuardService(settings.WireGuardExePath);
        _dnsInterceptor = new DnsInterceptor();
        _routeManager = new RouteManager();

        // Wire up events
        _dnsInterceptor.DomainResolved += OnDomainResolved;

        _wireGuardService.StatusChanged += (s, status) => StatusChanged?.Invoke(this, status);
        _wireGuardService.LogMessage += (s, msg) => Log($"[WireGuard] {msg}");
        _dnsInterceptor.LogMessage += (s, msg) => Log($"[DNS] {msg}");
        _routeManager.LogMessage += (s, msg) => Log($"[Route] {msg}");
    }

    /// <summary>
    /// Connects the WireGuard tunnel with split tunneling enabled.
    /// </summary>
    public async Task<bool> ConnectAsync(WireGuardConfig config)
    {
        try
        {
            _activeConfig = config;
            Log("Starting split tunnel connection...");

            // Step 1: Capture default gateway BEFORE WireGuard modifies routes
            if (!_routeManager.CaptureDefaultGateway())
            {
                Log("ERROR: Failed to capture default gateway — aborting");
                return false;
            }

            // Step 2: Determine upstream DNS
            var upstreamDns = !string.IsNullOrEmpty(config.Interface.DNS)
                ? config.Interface.DNS.Split(',')[0].Trim()
                : _settings.UpstreamDns;

            // Clean the upstream DNS (remove port if present)
            if (upstreamDns.Contains(':') && !upstreamDns.Contains("::"))
            {
                // It's likely ip:port format, not IPv6
                upstreamDns = upstreamDns.Split(':')[0];
            }

            Log($"Using upstream DNS: {upstreamDns}");

            // Step 3: Start DNS interceptor
            try
            {
                _dnsInterceptor.Start(upstreamDns, _settings.DnsProxyPort);
            }
            catch (Exception ex)
            {
                Log($"ERROR: DNS interceptor failed to start: {ex.Message}");
                return false;
            }

            // Step 4: Connect WireGuard with DNS override to our local proxy
            _wireGuardService.SetExePath(_settings.WireGuardExePath);
            var connected = await _wireGuardService.ConnectAsync(config, "127.0.0.1");

            if (!connected)
            {
                Log("ERROR: WireGuard connection failed — stopping DNS interceptor");
                _dnsInterceptor.Stop();
                return false;
            }

            // Step 5: Add route for upstream DNS through original gateway
            // This ensures our DNS proxy can reach the upstream DNS server
            if (IPAddress.TryParse(upstreamDns, out _))
            {
                _routeManager.AddBypassRoute(upstreamDns);
                Log($"Added bypass route for upstream DNS: {upstreamDns}");
            }

            // Step 6: Add route for WireGuard endpoint through original gateway
            var endpointIp = ExtractEndpointIp(config.Peer.Endpoint);
            if (endpointIp != null)
            {
                _routeManager.AddBypassRoute(endpointIp);
                Log($"Added bypass route for WireGuard endpoint: {endpointIp}");
            }

            // Step 7: Process IP-based bypass rules immediately
            foreach (var rule in _bypassRules.Where(r => r.IsEnabled))
            {
                if (rule.Type == BypassRuleType.IpAddress)
                {
                    _routeManager.AddBypassRoute(rule.Pattern.Trim());
                    DispatchToUi(() => rule.ResolvedIps.Add(rule.Pattern.Trim()));
                    Log($"Added immediate bypass for IP: {rule.Pattern}");
                }
                else if (rule.Type == BypassRuleType.Cidr)
                {
                    // For CIDR, add the network route
                    var parts = rule.Pattern.Split('/');
                    if (parts.Length == 2)
                    {
                        var mask = CidrToMask(int.Parse(parts[1]));
                        _routeManager.AddRoute(parts[0], mask, _routeManager.OriginalGateway!);
                        Log($"Added immediate bypass for CIDR: {rule.Pattern}");
                    }
                }
            }

            Log("Split tunnel connection established successfully");
            return true;
        }
        catch (Exception ex)
        {
            Log($"ERROR: Connection failed: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Disconnects the tunnel and cleans up all bypass routes.
    /// </summary>
    public async Task DisconnectAsync()
    {
        try
        {
            Log("Disconnecting split tunnel...");

            await _wireGuardService.DisconnectAsync();
            _dnsInterceptor.Stop();
            _routeManager.RemoveAllBypassRoutes();
            _domainIpCache.Clear();

            // Clear resolved IPs from all rules
            DispatchToUi(() =>
            {
                foreach (var rule in _bypassRules)
                    rule.ResolvedIps.Clear();
            });

            _activeConfig = null;
            Log("Split tunnel disconnected");
        }
        catch (Exception ex)
        {
            Log($"ERROR: Disconnect failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Adds a new bypass rule from a pattern string.
    /// </summary>
    public BypassRule AddBypassRule(string pattern)
    {
        var rule = new BypassRule(pattern);
        DispatchToUi(() => _bypassRules.Add(rule));
        SaveRules();
        Log($"Added bypass rule: {rule}");

        // If currently connected and it's an IP rule, apply immediately
        if (Status == TunnelStatus.Connected)
        {
            if (rule.Type == BypassRuleType.IpAddress && rule.IsEnabled)
            {
                _routeManager.AddBypassRoute(rule.Pattern.Trim());
                DispatchToUi(() => rule.ResolvedIps.Add(rule.Pattern.Trim()));
            }
        }

        return rule;
    }

    /// <summary>
    /// Removes a bypass rule and cleans up its associated routes.
    /// </summary>
    public void RemoveBypassRule(BypassRule rule)
    {
        // Clean up routes for this rule
        foreach (var ip in rule.ResolvedIps.ToList())
        {
            _routeManager.RemoveBypassRoute(ip);
        }

        DispatchToUi(() => _bypassRules.Remove(rule));
        SaveRules();
        Log($"Removed bypass rule: {rule}");
    }

    /// <summary>
    /// Loads bypass rules from saved settings.
    /// </summary>
    public void LoadRules()
    {
        _bypassRules.Clear();
        foreach (var pattern in _settings.BypassPatterns)
        {
            _bypassRules.Add(new BypassRule(pattern));
        }
        Log($"Loaded {_bypassRules.Count} bypass rule(s)");
    }

    /// <summary>
    /// Saves current bypass rules to settings.
    /// </summary>
    public void SaveRules()
    {
        _settings.BypassPatterns = _bypassRules.Select(r => r.Pattern).ToList();
        _settings.Save();
    }

    /// <summary>
    /// Handles DNS resolution events from the DNS interceptor.
    /// Checks if the resolved domain matches any bypass rule and adds routes if so.
    /// </summary>
    private void OnDomainResolved(object? sender, DnsResolutionEventArgs e)
    {
        try
        {
            // Check if this domain matches any bypass rule
            if (!WildcardMatcher.MatchesAnyRule(e.Domain, _bypassRules))
                return;

            Log($"Bypass match: {e.Domain} → [{string.Join(", ", e.IpAddresses)}]");

            // Update cache
            var ipSet = _domainIpCache.GetOrAdd(e.Domain, _ => new HashSet<string>());

            foreach (var ip in e.IpAddresses)
            {
                if (ipSet.Add(ip))
                {
                    // New IP — add bypass route
                    _routeManager.AddBypassRoute(ip);
                }
            }

            // Update matching rules' ResolvedIps for UI display
            var matchingRules = WildcardMatcher.FindMatchingRules(e.Domain, _bypassRules);
            DispatchToUi(() =>
            {
                foreach (var rule in matchingRules)
                {
                    rule.LastResolved = DateTime.Now;
                    foreach (var ip in e.IpAddresses)
                    {
                        if (!rule.ResolvedIps.Contains(ip))
                            rule.ResolvedIps.Add(ip);
                    }
                }
            });
        }
        catch (Exception ex)
        {
            Log($"ERROR in DNS resolution handler: {ex.Message}");
        }
    }

    /// <summary>
    /// Extracts the IP address from a WireGuard endpoint string (ip:port or hostname:port).
    /// </summary>
    private static string? ExtractEndpointIp(string endpoint)
    {
        if (string.IsNullOrEmpty(endpoint)) return null;

        // Handle [ipv6]:port format
        if (endpoint.StartsWith('['))
        {
            var closeBracket = endpoint.IndexOf(']');
            if (closeBracket > 0)
            {
                var ip = endpoint[1..closeBracket];
                return IPAddress.TryParse(ip, out _) ? ip : null;
            }
        }

        // Handle ip:port format
        var lastColon = endpoint.LastIndexOf(':');
        if (lastColon > 0)
        {
            var host = endpoint[..lastColon];
            if (IPAddress.TryParse(host, out _))
                return host;
        }

        return null;
    }

    /// <summary>
    /// Converts a CIDR prefix length to a dotted-decimal subnet mask.
    /// </summary>
    private static string CidrToMask(int prefixLength)
    {
        if (prefixLength < 0 || prefixLength > 32) prefixLength = 32;
        uint mask = prefixLength == 0 ? 0 : 0xFFFFFFFF << (32 - prefixLength);
        return $"{(mask >> 24) & 0xFF}.{(mask >> 16) & 0xFF}.{(mask >> 8) & 0xFF}.{mask & 0xFF}";
    }

    /// <summary>
    /// Safely dispatches an action to the WPF UI thread.
    /// </summary>
    private static void DispatchToUi(Action action)
    {
        if (Application.Current?.Dispatcher != null)
        {
            if (Application.Current.Dispatcher.CheckAccess())
                action();
            else
                Application.Current.Dispatcher.BeginInvoke(action);
        }
        else
        {
            action();
        }
    }

    private void Log(string message)
    {
        LogMessage?.Invoke(this, message);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _dnsInterceptor.DomainResolved -= OnDomainResolved;
        _dnsInterceptor.Dispose();
        GC.SuppressFinalize(this);
    }
}
