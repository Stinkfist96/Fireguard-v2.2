using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace FireGuard.Services;

/// <summary>
/// Diagnostic query log entry for UI feeds and split-tunnel audit logs.
/// </summary>
public record DnsQueryLogEntry(
    DateTime Timestamp,
    string Domain,
    string RecordType,
    bool IsBypass,
    string? MatchedRule,
    IReadOnlyList<string> ResolvedIps,
    string UpstreamServer,
    bool RouteInjectionFailed = false
);

/// <summary>
/// Internal cache entry storing raw wire response bytes, expiration time, resolved IPv4s, and bypass status.
/// </summary>
internal sealed class DnsCacheEntry
{
    public byte[] RawResponse { get; }
    public DateTime ExpiresAt { get; }
    public List<string> ResolvedIps { get; }
    public bool IsBypass { get; }
    public bool IsAppBypass { get; }

    public DnsCacheEntry(byte[] rawResponse, DateTime expiresAt, List<string> resolvedIps, bool isBypass, bool isAppBypass = false)
    {
        RawResponse = rawResponse;
        ExpiresAt = expiresAt;
        ResolvedIps = resolvedIps;
        IsBypass = isBypass;
        IsAppBypass = isAppBypass;
    }
}

/// <summary>
/// Split-tunneling DNS proxy listening on UDP port 53.
/// Intercepts DNS queries from Windows, evaluates against wildcard bypass rules,
/// dynamically injects kernel host routes BEFORE returning DNS responses,
/// and provides multi-tiered resolution: Canary NXDOMAIN, AAAA suppression, Static hosts,
/// Corporate DNS scoping, Domestic vs Tunnel routing, and Direct IP DoH fallback over port 443.
/// </summary>
public class DnsProxy : IDisposable
{
    public static readonly string[] DefaultDomesticDns = new[]
    {
        "178.22.122.100", // Shecan primary
        "185.51.200.2"    // Shecan secondary
    };

    public static readonly string[] DefaultTunnelDns = new[]
    {
        "1.1.1.1", // Cloudflare
        "8.8.8.8"  // Google
    };

    public static readonly HashSet<string> CanaryDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "use-application-dns.net",         // Firefox DoH Canary
        "resolver-identity.cloudfront.net" // CloudFront Canary
    };

    public static readonly Dictionary<string, string> StaticHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["localhost"] = "127.0.0.1",
        ["dns.google"] = "8.8.8.8",
        ["one.one.one.one"] = "1.1.1.1",
        ["cloudflare-dns.com"] = "1.1.1.1"
    };

    public static readonly string[] LocalLanSuffixes = new[]
    {
        "lan",
        "home.arpa",
        "local",
        "localdomain",
        "internal"
    };

    /// <summary>
    /// Returns true for unqualified single-label hostnames (e.g. "router", "nas") and private LAN suffixes
    /// (*.lan, *.home.arpa, *.local, *.localdomain, *.internal) that should resolve via the local router
    /// instead of leaking to public DNS/DoH while physical port-53 is guarded.
    /// </summary>
    public static bool IsLocalLanHostname(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return false;

        var clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(clean))
            return false;

        if (!clean.Contains('.'))
            return true;

        foreach (var suffix in LocalLanSuffixes)
        {
            if (clean.Equals(suffix, StringComparison.OrdinalIgnoreCase) ||
                clean.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly string[] DohEndpoints = new[]
    {
        "https://8.8.8.8/dns-query",
        "https://1.1.1.1/dns-query",
        "https://1.0.0.1/dns-query"
    };

    private const int SIO_UDP_CONNRESET = unchecked((int)0x9800000C);

    private readonly WildcardMatcher _matcher;
    private readonly RouteManager _routeManager;
    private readonly string _listenHost;
    private readonly int _listenPort;
    private readonly List<string> _domesticDnsList;
    private readonly List<string> _tunnelDnsList;
    private readonly Action<DnsQueryLogEntry>? _eventCallback;

    private readonly object _corpLock = new();
    private readonly List<string> _corporateDnsList = new();
    private readonly HashSet<string> _corporateDomains = new(StringComparer.OrdinalIgnoreCase) { "mmid.ir" };

    private readonly object _reservedLock = new();
    private List<IpCidrNetwork> _reservedTunnelSubnets = new();

    private readonly ConcurrentDictionary<(string Domain, ushort QType, bool IsAppBypassed), DnsCacheEntry> _cache = new();
    private readonly HttpClient _dohClient;

    private Socket? _socket;
    private Socket? _localAppBypassSocket;
    private IPAddress? _localAppBypassBoundIp;
    private Task? _localAppBypassListenTask;
    private CancellationTokenSource? _localAppBypassCts;
    private CancellationTokenSource? _cts;
    private Task? _listenTask;
    private bool _disposed;

    /// <summary>
    /// Optional real-time ETW DNS-Client attribution provider (Option 1A — Smart App DNS, BP-8).
    /// When set, DNS queries originating from bypassed applications are resolved via Domestic DNS
    /// without injecting global /32 host routes.
    /// </summary>
    public IDnsAppAttributionProvider? AppAttributionProvider { get; set; }

    // Statistics
    private long _queriesTotal;
    private long _queriesBypassed;
    private long _queriesTunneled;
    private long _routesInjected;

    public long QueriesTotal => Interlocked.Read(ref _queriesTotal);
    public long QueriesBypassed => Interlocked.Read(ref _queriesBypassed);
    public long QueriesTunneled => Interlocked.Read(ref _queriesTunneled);
    public long RoutesInjected => Interlocked.Read(ref _routesInjected);
    public bool IsRunning => _socket != null && _cts != null && !_cts.IsCancellationRequested;
    public int BoundPort => (_socket?.LocalEndPoint as IPEndPoint)?.Port ?? _listenPort;
    public bool BlockIpv6Leak { get; set; } = true;

    /// <summary>
    /// Controls whether domain/CIDR address bypass rules are actively evaluated for non-corporate queries.
    /// When set to false while a tunnel with DNS=127.0.0.1 is running, the proxy stays alive
    /// (preventing DNS outages) and forwards non-bypassed queries through Tunnel DNS.
    /// </summary>
    public bool BypassEnabled { get; set; } = true;

    /// <summary>
    /// Controls whether Option 1A Smart App DNS attribution is active (independent of domain/CIDR Address Bypass).
    /// </summary>
    public bool AppDnsBypassEnabled { get; set; } = true;

    /// <summary>
    /// Suppresses HTTPS (Type 65) and SVCB (Type 64) records with empty NOERROR responses.
    /// Prevents browsers (Chrome/Edge/Firefox) from using ipv4hint/ipv6hint to start QUIC/HTTP3
    /// connections before A-record /32 bypass routes are injected or bypassing AAAA IPv6 blocking.
    /// </summary>
    public bool SuppressHttpsSvcbRecords { get; set; } = true;

    public IReadOnlyList<string> CorporateDnsList
    {
        get
        {
            lock (_corpLock)
            {
                return _corporateDnsList.ToArray();
            }
        }
    }

    public IReadOnlyList<string> CorporateDomains
    {
        get
        {
            lock (_corpLock)
            {
                return _corporateDomains.ToArray();
            }
        }
    }

    public DnsProxy(
        WildcardMatcher matcher,
        RouteManager routeManager,
        string listenHost = "127.0.0.1",
        int listenPort = 53,
        IEnumerable<string>? domesticDnsList = null,
        IEnumerable<string>? tunnelDnsList = null,
        Action<DnsQueryLogEntry>? eventCallback = null)
    {
        _matcher = matcher ?? throw new ArgumentNullException(nameof(matcher));
        _routeManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        _listenHost = string.IsNullOrWhiteSpace(listenHost) ? "127.0.0.1" : listenHost;
        _listenPort = listenPort;
        _eventCallback = eventCallback;

        _domesticDnsList = domesticDnsList?.Where(s => !string.IsNullOrWhiteSpace(s)).ToList() ??
                           new List<string>(DefaultDomesticDns);
        _tunnelDnsList = tunnelDnsList?.Where(s => !string.IsNullOrWhiteSpace(s)).ToList() ??
                         new List<string>(DefaultTunnelDns);

        // Persistent DoH HTTP Client configured with SocketsHttpHandler
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            MaxConnectionsPerServer = 16,
            ConnectTimeout = TimeSpan.FromMilliseconds(1500),
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                // Direct IP addresses (8.8.8.8, 1.1.1.1) prevent recursive DNS deadlocks.
                // Remote certificate validation callback ensures direct-IP HTTPS connection succeeds.
                RemoteCertificateValidationCallback = (sender, cert, chain, sslPolicyErrors) => true
            }
        };

        _dohClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(2500)
        };
        _dohClient.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
    }

    /// <summary>
    /// Registers corporate DNS servers (e.g. 172.17.0.10) for internal company resolution.
    /// Non-corporate domains (like YouTube) will NEVER be forwarded to corporate DNS.
    /// </summary>
    public void SetCorporateDns(IEnumerable<string> servers, IEnumerable<string>? domains = null)
    {
        ArgumentNullException.ThrowIfNull(servers);

        lock (_corpLock)
        {
            _corporateDnsList.Clear();
            foreach (var s in servers)
            {
                var clean = s.Trim();
                if (string.IsNullOrEmpty(clean))
                    continue;

                if (IPAddress.TryParse(clean, out _))
                {
                    if (!_corporateDnsList.Contains(clean, StringComparer.OrdinalIgnoreCase))
                    {
                        _corporateDnsList.Add(clean);
                    }
                }
                else
                {
                    // If a domain was passed in servers by mistake, register as corporate domain
                    var domClean = clean.TrimStart('*').TrimStart('.').ToLowerInvariant();
                    if (!string.IsNullOrEmpty(domClean) && !_corporateDomains.Contains(domClean))
                    {
                        _corporateDomains.Add(domClean);
                    }
                }
            }

            if (domains != null)
            {
                _corporateDomains.Clear();
                _corporateDomains.Add("mmid.ir");
                foreach (var d in domains)
                {
                    var clean = d.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                    if (!string.IsNullOrEmpty(clean) && !_corporateDomains.Contains(clean))
                    {
                        _corporateDomains.Add(clean);
                    }
                }
            }
        }
    }

    /// <summary>
    /// Clears corporate DNS servers on tunnel disconnect.
    /// </summary>
    public void ClearCorporateDns()
    {
        lock (_corpLock)
        {
            _corporateDnsList.Clear();
            _corporateDomains.Clear();
            _corporateDomains.Add("mmid.ir");
        }
    }

    /// <summary>
    /// Gets a thread-safe snapshot of configured domestic DNS servers.
    /// </summary>
    public IReadOnlyList<string> DomesticDnsList
    {
        get
        {
            lock (_domesticDnsList)
            {
                return _domesticDnsList.ToArray();
            }
        }
    }

    /// <summary>
    /// Gets a thread-safe snapshot of configured tunnel DNS servers.
    /// </summary>
    public IReadOnlyList<string> TunnelDnsList
    {
        get
        {
            lock (_tunnelDnsList)
            {
                return _tunnelDnsList.ToArray();
            }
        }
    }

    /// <summary>
    /// Dynamically updates the upstream tunnel DNS server list (e.g. when a default gateway tunnel connects).
    /// </summary>
    public void SetTunnelDnsList(IEnumerable<string> servers)
    {
        ArgumentNullException.ThrowIfNull(servers);
        lock (_tunnelDnsList)
        {
            _tunnelDnsList.Clear();
            foreach (var s in servers)
            {
                var clean = s.Trim();
                if (!string.IsNullOrEmpty(clean) && !_tunnelDnsList.Contains(clean, StringComparer.OrdinalIgnoreCase))
                {
                    _tunnelDnsList.Add(clean);
                }
            }
            if (_tunnelDnsList.Count == 0)
            {
                _tunnelDnsList.AddRange(DefaultTunnelDns);
            }
        }
    }

    /// <summary>
    /// Registers active tunnel subnets (corporate AllowedIPs, WireGuard interface/DNS subnets)
    /// that must never be overridden by resolved-IP CIDR bypass matching.
    /// </summary>
    public void SetReservedTunnelSubnets(IEnumerable<IpCidrNetwork>? subnets)
    {
        var copy = subnets?.Where(s => s != null).ToList() ?? new List<IpCidrNetwork>();
        lock (_reservedLock)
        {
            _reservedTunnelSubnets = copy;
        }
    }

    private bool IsReservedTunnelIp(IPAddress ip)
    {
        lock (_reservedLock)
        {
            foreach (var net in _reservedTunnelSubnets)
            {
                if (net.Contains(ip))
                    return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Clears in-memory DNS cache to apply routing rule updates immediately.
    /// </summary>
    public void ClearCache()
    {
        _cache.Clear();
    }

    /// <summary>
    /// Starts the DNS proxy UDP listener.
    /// </summary>
    public void Start()
    {
        if (_socket != null)
            return;

        _cts = new CancellationTokenSource();

        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            // Enforce exclusive bind on Windows instead of SO_REUSEADDR so another service
            // already holding 127.0.0.1:53 cannot silently steal DNS packets without error.
            if (OperatingSystem.IsWindows())
            {
                socket.ExclusiveAddressUse = true;
            }

            // Windows UDP Winsock fix: disable WSAECONNRESET (10054) on ICMP Port Unreachable
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    socket.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, new byte[] { 0, 0, 0, 0 });
                }
                catch
                {
                    // Non-critical if OS doesn't allow IOControl
                }
            }

            var endpoint = new IPEndPoint(IPAddress.Parse(_listenHost), _listenPort);
            socket.Bind(endpoint);
            _socket = socket;

            _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token), _cts.Token);
        }
        catch
        {
            socket.Dispose();
            _socket = null;
            _cts?.Dispose();
            _cts = null;
            throw;
        }
    }

    /// <summary>
    /// Binds or updates a host-only secondary UDP DNS listener on the physical adapter's local IPv4 (BP-7).
    /// Strictly accepts only packets originating from the local machine itself (never exposed to LAN peers),
    /// enabling bypassed apps whose unbound UDP sockets are redirected to physicalLocalIpv4 to resolve DNS locally.
    /// </summary>
    public void UpdatePhysicalLocalDnsListener(IPAddress? physicalLocalIpv4)
    {
        if (!IsRunning || _listenPort == 0)
            return;

        if (physicalLocalIpv4 != null &&
            _localAppBypassBoundIp != null &&
            physicalLocalIpv4.Equals(_localAppBypassBoundIp) &&
            _localAppBypassSocket != null)
        {
            return;
        }

        StopPhysicalLocalDnsListener();

        if (physicalLocalIpv4 == null ||
            physicalLocalIpv4.AddressFamily != AddressFamily.InterNetwork ||
            IPAddress.IsLoopback(physicalLocalIpv4))
        {
            return;
        }

        Socket? sock = null;
        try
        {
            sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
            if (OperatingSystem.IsWindows())
            {
                try { sock.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null); } catch { }
            }

            sock.Bind(new IPEndPoint(physicalLocalIpv4, BoundPort));
            var cts = new CancellationTokenSource();
            _localAppBypassSocket = sock;
            _localAppBypassBoundIp = physicalLocalIpv4;
            _localAppBypassCts = cts;
            _localAppBypassListenTask = Task.Run(() => ListenLoopOnSocketAsync(sock, physicalLocalIpv4, forceAppBypass: true, cts.Token), cts.Token);
        }
        catch
        {
            try { sock?.Dispose(); } catch { }
        }
    }

    private void StopPhysicalLocalDnsListener()
    {
        try { _localAppBypassCts?.Cancel(); } catch { }
        if (_localAppBypassSocket != null)
        {
            try { _localAppBypassSocket.Close(); } catch { }
            try { _localAppBypassSocket.Dispose(); } catch { }
            _localAppBypassSocket = null;
        }
        try { _localAppBypassListenTask?.Wait(TimeSpan.FromMilliseconds(300)); } catch { }
        try { _localAppBypassCts?.Dispose(); } catch { }
        _localAppBypassCts = null;
        _localAppBypassListenTask = null;
        _localAppBypassBoundIp = null;
    }

    /// <summary>
    /// Stops the DNS proxy and shuts down the UDP listener.
    /// </summary>
    public void Stop()
    {
        StopPhysicalLocalDnsListener();

        if (_cts != null)
        {
            _cts.Cancel();
        }

        if (_socket != null)
        {
            try { _socket.Close(); } catch { }
            try { _socket.Dispose(); } catch { }
            _socket = null;
        }

        try
        {
            _listenTask?.Wait(TimeSpan.FromMilliseconds(500));
        }
        catch { }

        _cts?.Dispose();
        _cts = null;
        _listenTask = null;
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        var buffer = new byte[4096];
        EndPoint remoteEndPoint = new IPEndPoint(IPAddress.Any, 0);

        while (!ct.IsCancellationRequested && _socket != null)
        {
            try
            {
                var result = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, remoteEndPoint);
                if (result.ReceivedBytes <= 0)
                    continue;

                var queryBytes = new byte[result.ReceivedBytes];
                Array.Copy(buffer, 0, queryBytes, 0, result.ReceivedBytes);

                // Dispatch query handling asynchronously without blocking the listener loop
                _ = Task.Run(() => HandleQueryAsync(queryBytes, result.RemoteEndPoint, ct), ct);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
            {
                // WSAECONNRESET 10054: Client closed ephemeral port, keep listening!
                continue;
            }
            catch (SocketException) when (ct.IsCancellationRequested || _socket == null)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                if (ct.IsCancellationRequested)
                    break;
            }
        }
    }

    private async Task ListenLoopOnSocketAsync(Socket sock, IPAddress allowedLocalPeerIp, bool forceAppBypass, CancellationToken ct)
    {
        var buffer = new byte[4096];
        EndPoint remoteEndPoint = new IPEndPoint(IPAddress.Any, 0);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await sock.ReceiveFromAsync(buffer, SocketFlags.None, remoteEndPoint);
                if (result.ReceivedBytes <= 0)
                    continue;

                // Security invariant: only answer queries originating from this local machine!
                if (result.RemoteEndPoint is IPEndPoint srcEp &&
                    !IPAddress.IsLoopback(srcEp.Address) &&
                    !srcEp.Address.Equals(allowedLocalPeerIp))
                {
                    continue;
                }

                var queryBytes = new byte[result.ReceivedBytes];
                Array.Copy(buffer, 0, queryBytes, 0, result.ReceivedBytes);

                _ = Task.Run(() => HandleQueryAsync(queryBytes, result.RemoteEndPoint, ct, forceAppBypass, sock), ct);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
            {
                continue;
            }
            catch (SocketException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                if (ct.IsCancellationRequested)
                    break;
            }
        }
    }

    /// <summary>
    /// Core DNS query processing pipeline implementing Steps 1 to 8 plus Smart App DNS (Option 1A).
    /// </summary>
    public Task HandleQueryAsync(byte[] queryWire, EndPoint clientEndPoint, CancellationToken ct = default)
        => HandleQueryAsync(queryWire, clientEndPoint, ct, forceAppBypass: false, responseSocket: null);

    internal async Task HandleQueryAsync(byte[] queryWire, EndPoint clientEndPoint, CancellationToken ct, bool forceAppBypass, Socket? responseSocket)
    {
        if (queryWire == null || queryWire.Length < 12)
            return;

        if (!DnsPacketParser.TryParse(queryWire, out var queryMsg) || queryMsg == null)
            return;

        if (queryMsg.Questions.Count == 0)
            return;

        try
        {
            Interlocked.Increment(ref _queriesTotal);

            var question = queryMsg.Questions[0];
            string rawQName = question.Name.TrimEnd('.').ToLowerInvariant();
            string cleanQName = WildcardMatcher.NormalizePatternOrDomain(rawQName);
            if (string.IsNullOrEmpty(cleanQName))
                cleanQName = rawQName;

            ushort qtypeNum = question.RawType;
            var qtype = question.Type;

            // 1. Canary domain check -> Instant NXDOMAIN
            if (CanaryDomains.Contains(cleanQName))
            {
                var nxResponse = DnsPacketParser.BuildNxDomainResponse(queryWire);
                await SendResponseOnSocketAsync(nxResponse, clientEndPoint, responseSocket);
                return;
            }

            // 2. AAAA (IPv6) check -> Instant empty NOERROR if BlockIpv6Leak is enabled
            // The WireGuard interface only has an IPv4 address. Returning IPv6 addresses
            // forces browsers (Chrome/Firefox/Edge) to attempt IPv6 connections that hang
            // or leak the user's real ISP IPv6 address.
            if (qtype == DnsRecordType.AAAA && BlockIpv6Leak)
            {
                var aaaaResponse = DnsPacketParser.BuildEmptyNoErrorResponse(queryWire);
                await SendResponseOnSocketAsync(aaaaResponse, clientEndPoint, responseSocket);
                return;
            }

            // 2b. HTTPS (Type 65) / SVCB (Type 64) check -> Instant empty NOERROR when enabled
            // Prevents Chrome/Edge/Firefox from racing QUIC/HTTP3 connections via ipv4hint/ipv6hint
            // ahead of A-record /32 bypass route injection or leaking IPv6 hints.
            if (SuppressHttpsSvcbRecords && (qtypeNum == 65 || qtypeNum == 64))
            {
                var httpsResponse = DnsPacketParser.BuildEmptyNoErrorResponse(queryWire);
                await SendResponseOnSocketAsync(httpsResponse, clientEndPoint, responseSocket);
                return;
            }

            // 3. Static hosts check -> Instant A record response
            if (qtype == DnsRecordType.A && StaticHosts.TryGetValue(cleanQName, out var staticIpStr))
            {
                if (IPAddress.TryParse(staticIpStr, out var staticIp))
                {
                    var staticResponse = DnsPacketParser.BuildARecordResponse(queryWire, staticIp);
                    await SendResponseOnSocketAsync(staticResponse, clientEndPoint, responseSocket);
                    return;
                }
            }

            // 4. In-memory cache check (3-tuple isolates Smart App DNS answers from Tunneled DNS answers, Option 1A)
            bool isAppBypassed = AppDnsBypassEnabled &&
                (forceAppBypass || (AppAttributionProvider != null && AppAttributionProvider.IsDomainQueriedByBypassedApp(cleanQName)));

            var cacheKey = (cleanQName, qtypeNum, isAppBypassed);
            if (_cache.TryGetValue(cacheKey, out var cacheEntry))
            {
                if (DateTime.UtcNow < cacheEntry.ExpiresAt)
                {
                    // CRITICAL REQUIREMENT: If hit for a route-level bypass domain, MUST verify BOTH in-memory state
                    // AND live Windows kernel routing table so routes silently purged by Wi-Fi flaps/sleep are healed!
                    // Note: App-only bypasses (IsAppBypass && !IsBypass) do NOT inject global /32 routes.
                    bool cacheRouteFailed = false;
                    if (cacheEntry.IsBypass && cacheEntry.ResolvedIps.Count > 0)
                    {
                        var reInjected = _routeManager.EnsureBypassHostsInKernel(cacheEntry.ResolvedIps, cleanQName);
                        if (reInjected.Count > 0)
                        {
                            Interlocked.Add(ref _routesInjected, reInjected.Count);
                        }

                        var activeRoutes = _routeManager.ActiveRoutes;
                        var gw = _routeManager.PhysicalGateway;
                        foreach (var ip in cacheEntry.ResolvedIps)
                        {
                            if (IPAddress.TryParse(ip, out var parsed) &&
                                parsed.AddressFamily == AddressFamily.InterNetwork &&
                                (!NativeRouteHelper.IsPrivateOrLoopback(parsed) || string.Equals(ip, gw, StringComparison.OrdinalIgnoreCase)) &&
                                !activeRoutes.ContainsKey(ip))
                            {
                                cacheRouteFailed = true;
                                break;
                            }
                        }

                        if (cacheRouteFailed)
                        {
                            _cache.TryRemove(cacheKey, out _);
                        }
                    }

                    bool effectiveBypass = cacheEntry.IsBypass || cacheEntry.IsAppBypass;
                    if (effectiveBypass)
                    {
                        Interlocked.Increment(ref _queriesBypassed);
                    }
                    else
                    {
                        Interlocked.Increment(ref _queriesTunneled);
                    }

                    // Rewrite transaction ID and dispatch cached response
                    var cachedBytes = (byte[])cacheEntry.RawResponse.Clone();
                    DnsPacketParser.SetTransactionId(cachedBytes, queryMsg.Id);
                    await SendResponseOnSocketAsync(cachedBytes, clientEndPoint, responseSocket);

                    _eventCallback?.Invoke(new DnsQueryLogEntry(
                        DateTime.Now,
                        cleanQName,
                        qtype.ToString(),
                        effectiveBypass,
                        cacheEntry.IsBypass ? "Cached Rule" : (cacheEntry.IsAppBypass ? "App Bypass DNS (Cached)" : null),
                        cacheEntry.ResolvedIps,
                        "In-Memory Cache",
                        cacheRouteFailed
                    ));
                    return;
                }
                else
                {
                    _cache.TryRemove(cacheKey, out _);
                }
            }

            // 5. Corporate DNS scoping:
            // If domain matches registered corporate domains (e.g. *.mmid.ir), forward ONLY to corporate DNS servers.
            // Corporate DNS must NEVER receive queries for YouTube or general internet domains.
            bool isCorporate = false;
            List<string> corporateServersCopy;
            lock (_corpLock)
            {
                corporateServersCopy = new List<string>(_corporateDnsList);
                if (corporateServersCopy.Count > 0)
                {
                    foreach (var cDomain in _corporateDomains)
                    {
                        if (cleanQName == cDomain || cleanQName.EndsWith("." + cDomain, StringComparison.OrdinalIgnoreCase))
                        {
                            isCorporate = true;
                            break;
                        }
                    }
                }
            }

            byte[]? responseWire = null;
            string upstreamUsed = "Tunnel DNS";
            bool isBypass = false;
            bool isAppOnlyBypass = false;
            string? matchedRule = null;

            if (isCorporate)
            {
                // Corporate internal resolution ONLY
                upstreamUsed = $"Corporate DNS ({corporateServersCopy[0]})";
                responseWire = await ResolveUdpAsync(queryWire, corporateServersCopy, timeoutMs: 1000, ct);

                // Corporate domain failed or unavailable -> NEVER leak to public DNS or DoH!
                if (responseWire == null)
                {
                    var fail = DnsPacketParser.BuildServFailResponse(queryWire);
                    await SendResponseOnSocketAsync(fail, clientEndPoint, responseSocket);
                    return;
                }
            }
            else if (IsLocalLanHostname(cleanQName))
            {
                // 5b. Local LAN / Router hostname resolution (*.lan, *.home.arpa, *.local, single-word names):
                // Query the local physical gateway (and corporate DNS if single-label while intranet is active)
                // directly through FireGuard's permitted process socket, NEVER leaking LAN names to public DoH!
                var lanTargets = new List<string>();
                if (!cleanQName.Contains('.') && corporateServersCopy.Count > 0)
                {
                    lanTargets.AddRange(corporateServersCopy);
                }

                var gw = _routeManager.PhysicalGateway;
                if (!string.IsNullOrEmpty(gw) && IPAddress.TryParse(gw, out _) && !lanTargets.Contains(gw, StringComparer.OrdinalIgnoreCase))
                {
                    lanTargets.Add(gw);
                }

                if (lanTargets.Count == 0)
                {
                    var fail = DnsPacketParser.BuildServFailResponse(queryWire);
                    await SendResponseOnSocketAsync(fail, clientEndPoint, responseSocket);
                    return;
                }

                isBypass = true;
                matchedRule = "Local LAN Hostname";
                upstreamUsed = $"Local Router DNS ({lanTargets[0]})";
                responseWire = await ResolveUdpAsync(queryWire, lanTargets, timeoutMs: 800, ct);

                if (responseWire == null)
                {
                    var fail = DnsPacketParser.BuildServFailResponse(queryWire);
                    await SendResponseOnSocketAsync(fail, clientEndPoint, responseSocket);
                    return;
                }
            }
            else
            {
                // 6. Bypass vs Tunnel forwarding
                if (BypassEnabled)
                {
                    (isBypass, matchedRule) = _matcher.MatchesDomain(cleanQName);
                }

                // Option 1A (Smart App DNS): if the query originated from a bypassed app and did not
                // match a global domain rule, resolve via Domestic DNS WITHOUT injecting a global /32 route!
                if (!isBypass && isAppBypassed)
                {
                    isAppOnlyBypass = true;
                    matchedRule = "App Bypass DNS";
                }

                if (isBypass || isAppOnlyBypass)
                {
                    List<string> domesticTargets;
                    lock (_domesticDnsList)
                    {
                        domesticTargets = new List<string>(_domesticDnsList);
                    }

                    // Include physical gateway if available
                    var gw = _routeManager.PhysicalGateway;
                    if (!string.IsNullOrEmpty(gw) && IPAddress.TryParse(gw, out _) && !domesticTargets.Contains(gw))
                    {
                        domesticTargets.Add(gw);
                    }

                    upstreamUsed = isAppOnlyBypass
                        ? $"Domestic DNS (App Bypass: {domesticTargets[0]})"
                        : $"Domestic DNS ({domesticTargets[0]})";
                    responseWire = await ResolveUdpAsync(queryWire, domesticTargets, timeoutMs: 800, ct);
                }
                else
                {
                    List<string> tunnelTargets;
                    lock (_tunnelDnsList)
                    {
                        tunnelTargets = new List<string>(_tunnelDnsList);
                    }

                    upstreamUsed = $"Tunnel DNS ({tunnelTargets[0]})";
                    responseWire = await ResolveUdpAsync(queryWire, tunnelTargets, timeoutMs: 800, ct);
                }

                // 7. Direct IP DoH Fallback (Google/Cloudflare port 443)
                // Triggered if UDP upstream timed out (>800ms) or returned a server error (SERVFAIL, REFUSED, FORMERR, NOTIMP)
                if (responseWire == null || IsUpstreamErrorRcode(responseWire))
                {
                    var dohResp = await ResolveViaDohAsync(queryWire, ct);
                    if (dohResp != null)
                    {
                        responseWire = dohResp;
                        upstreamUsed = "DoH (Port 443 Direct IP)";
                    }
                }
            }

            if (responseWire == null)
            {
                var servFail = DnsPacketParser.BuildServFailResponse(queryWire);
                await SendResponseAsync(servFail, clientEndPoint);
                return;
            }

            // Set matching transaction ID
            DnsPacketParser.SetTransactionId(responseWire, queryMsg.Id);

            // Parse response to extract resolved IPs and TTL
            var resolvedIps = new List<string>();
            uint ttlSeconds = 60;

            if (DnsPacketParser.TryParse(responseWire, out var parsedResponse) && parsedResponse != null)
            {
                resolvedIps = DnsPacketParser.ExtractIPv4Addresses(parsedResponse);
                if (parsedResponse.Answers.Count > 0)
                {
                    ttlSeconds = Math.Clamp(parsedResponse.Answers[0].Ttl, 30u, 300u);
                }
            }

            // 8. STRICT TIMING INVARIANT:
            // For bypass domains (or tunnel domains whose resolved public IP matches a CIDR/IP bypass rule
            // without overlapping any active corporate/VPN tunnel subnet),
            // commit /32 routes to the kernel (verifying live kernel presence if supported),
            // and ONLY AFTER routes are committed, dispatch the DNS response wire bytes to the client!
            var ipsToInject = resolvedIps;
            if (BypassEnabled && !isBypass && !isCorporate && resolvedIps.Count > 0)
            {
                var ipMatchedList = new List<string>();
                string? firstIpRule = null;
                foreach (var ip in resolvedIps)
                {
                    // Skip private/loopback IPs (handled at subnet level by TunnelManager with tunnel-overlap protection)
                    // and skip any IP owned by an active corporate/VPN tunnel subnet.
                    if (!IPAddress.TryParse(ip, out var parsedIp) ||
                        parsedIp.AddressFamily != AddressFamily.InterNetwork ||
                        NativeRouteHelper.IsPrivateOrLoopback(parsedIp) ||
                        IsReservedTunnelIp(parsedIp))
                    {
                        continue;
                    }

                    var (ipMatch, ipRule) = _matcher.MatchesIp(parsedIp);
                    if (ipMatch)
                    {
                        ipMatchedList.Add(ip);
                        firstIpRule ??= ipRule;
                    }
                }

                if (ipMatchedList.Count > 0)
                {
                    isBypass = true;
                    matchedRule = firstIpRule;
                    ipsToInject = ipMatchedList;
                }
            }

            bool routeInjectionFailed = false;
            if (isBypass)
            {
                if (ipsToInject.Count > 0)
                {
                    var newlyAdded = _routeManager.EnsureBypassHostsInKernel(ipsToInject, cleanQName);
                    if (newlyAdded.Count > 0)
                    {
                        Interlocked.Add(ref _routesInjected, newlyAdded.Count);
                    }

                    var activeRoutes = _routeManager.ActiveRoutes;
                    var gw = _routeManager.PhysicalGateway;
                    foreach (var ip in ipsToInject)
                    {
                        if (IPAddress.TryParse(ip, out var parsed) &&
                            parsed.AddressFamily == AddressFamily.InterNetwork &&
                            (!NativeRouteHelper.IsPrivateOrLoopback(parsed) || string.Equals(ip, gw, StringComparison.OrdinalIgnoreCase)) &&
                            !activeRoutes.ContainsKey(ip))
                        {
                            routeInjectionFailed = true;
                            break;
                        }
                    }
                }
                Interlocked.Increment(ref _queriesBypassed);
            }
            else if (isAppOnlyBypass)
            {
                // Option 1A: WFP kernel driver already routes this app via physical NIC — do NOT inject global /32 routes!
                Interlocked.Increment(ref _queriesBypassed);
            }
            else if (!isCorporate)
            {
                Interlocked.Increment(ref _queriesTunneled);
            }

            // Cache the response only if it is an authoritative DNS reply (NOERROR/NXDOMAIN)
            // and bypass route injection did not fail (never cache SERVFAIL/REFUSED/FORMERR/NOTIMP)
            if (!IsUpstreamErrorRcode(responseWire) && !routeInjectionFailed)
            {
                if (_cache.Count > 5000)
                {
                    var now = DateTime.UtcNow;
                    foreach (var kvp in _cache)
                    {
                        if (kvp.Value.ExpiresAt <= now)
                        {
                            _cache.TryRemove(kvp.Key, out _);
                        }
                    }
                    if (_cache.Count > 10000)
                    {
                        _cache.Clear();
                    }
                }

                var cacheVal = new DnsCacheEntry(
                    responseWire,
                    DateTime.UtcNow.AddSeconds(ttlSeconds),
                    ipsToInject,
                    isBypass,
                    isAppOnlyBypass
                );
                _cache[cacheKey] = cacheVal;
            }

            // Dispatch DNS response to client ONLY AFTER kernel routes are committed!
            await SendResponseOnSocketAsync(responseWire, clientEndPoint, responseSocket);

            // Invoke audit/event callback
            _eventCallback?.Invoke(new DnsQueryLogEntry(
                DateTime.Now,
                cleanQName,
                qtype.ToString(),
                isBypass || isAppOnlyBypass,
                matchedRule,
                resolvedIps,
                upstreamUsed,
                routeInjectionFailed
            ));
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[DnsProxy] Error in HandleQueryAsync: {ex.Message}");
            try
            {
                var servFail = DnsPacketParser.BuildServFailResponse(queryWire);
                if (servFail.Length > 0)
                {
                    await SendResponseAsync(servFail, clientEndPoint);
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// Returns true if the DNS response indicates an upstream server error
    /// (anything other than NOERROR = 0 or NXDOMAIN = 3, such as FORMERR, SERVFAIL, NOTIMP, REFUSED).
    /// </summary>
    private static bool IsUpstreamErrorRcode(byte[] wire)
    {
        if (wire == null || wire.Length < 4)
            return true;
        int rcode = wire[3] & 0x0F;
        return rcode != 0 && rcode != 3;
    }

    private async Task SendResponseOnSocketAsync(byte[] responseWire, EndPoint clientEndPoint, Socket? responseSocket)
    {
        if (responseSocket == null)
        {
            await SendResponseAsync(responseWire, clientEndPoint);
            return;
        }

        if (responseWire == null || responseWire.Length == 0)
            return;

        try
        {
            await responseSocket.SendToAsync(responseWire, SocketFlags.None, clientEndPoint);
        }
        catch { }
    }

    protected virtual async Task SendResponseAsync(byte[] responseWire, EndPoint clientEndPoint)
    {
        if (_socket == null || responseWire == null || responseWire.Length == 0)
            return;

        try
        {
            await _socket.SendToAsync(responseWire, SocketFlags.None, clientEndPoint);
        }
        catch
        {
            // Client closed socket or port unreachable
        }
    }

    /// <summary>
    /// Concurrently resolves UDP query across multiple upstream servers, returning the fastest valid answer.
    /// </summary>
    public virtual async Task<byte[]?> ResolveUdpAsync(
        byte[] queryWire,
        IEnumerable<string> servers,
        int timeoutMs = 800,
        CancellationToken ct = default)
    {
        var validServers = servers.Where(s => IPAddress.TryParse(s, out _)).Distinct().ToList();
        if (validServers.Count == 0)
            return null;

        if (validServers.Count == 1)
        {
            return await QuerySingleUdpAsync(queryWire, validServers[0], timeoutMs, ct);
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(timeoutMs);

        var tasks = validServers.Select(s => QuerySingleUdpAsync(queryWire, s, timeoutMs, linkedCts.Token)).ToList();

        byte[]? fallbackResponse = null;

        while (tasks.Count > 0)
        {
            var completedTask = await Task.WhenAny(tasks);
            tasks.Remove(completedTask);

            try
            {
                var result = await completedTask;
                if (result != null && result.Length >= 12)
                {
                    ushort anCount = (ushort)((result[6] << 8) | result[7]);
                    if (anCount > 0 && !IsUpstreamErrorRcode(result))
                    {
                        linkedCts.Cancel(); // Cancel remaining requests
                        return result;
                    }
                    if (fallbackResponse == null || (IsUpstreamErrorRcode(fallbackResponse) && !IsUpstreamErrorRcode(result)))
                    {
                        fallbackResponse = result;
                    }
                }
            }
            catch
            {
                // Individual server failure, proceed to others
            }
        }

        return fallbackResponse;
    }

    protected virtual async Task<byte[]?> QuerySingleUdpAsync(
        byte[] queryWire,
        string serverIp,
        int timeoutMs,
        CancellationToken ct)
    {
        if (!IPAddress.TryParse(serverIp, out var targetIp))
            return null;

        using var client = new Socket(targetIp.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    client.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, new byte[] { 0, 0, 0, 0 });
                }
                catch { }
            }

            var targetEndpoint = new IPEndPoint(targetIp, 53);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            await client.ConnectAsync(targetEndpoint, timeoutCts.Token);
            await client.SendAsync(queryWire, SocketFlags.None, timeoutCts.Token);

            var buffer = new byte[4096];
            int bytesReceived = await client.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, timeoutCts.Token);
            if (bytesReceived >= 12)
            {
                var result = new byte[bytesReceived];
                Array.Copy(buffer, 0, result, 0, bytesReceived);
                return result;
            }
        }
        catch
        {
            // Timeout or unreachable
        }

        return null;
    }

    /// <summary>
    /// Direct IP DoH resolution (https://8.8.8.8/dns-query, https://1.1.1.1/dns-query) over port 443.
    /// Guarantees resolution even when UDP port 53 is poisoned or completely blocked.
    /// Uses concurrent multi-endpoint querying for sub-100ms response times.
    /// </summary>
    public virtual async Task<byte[]?> ResolveViaDohAsync(byte[] queryWire, CancellationToken ct = default)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(1800);

        var tasks = DohEndpoints.Select(endpoint => QuerySingleDohAsync(endpoint, queryWire, linkedCts.Token)).ToList();

        while (tasks.Count > 0)
        {
            var completedTask = await Task.WhenAny(tasks);
            tasks.Remove(completedTask);

            try
            {
                var result = await completedTask;
                if (result != null && result.Length >= 12 && !IsUpstreamErrorRcode(result))
                {
                    linkedCts.Cancel();
                    return result;
                }
            }
            catch
            {
                // Continue with remaining endpoints
            }
        }

        return null;
    }

    private async Task<byte[]?> QuerySingleDohAsync(string endpoint, byte[] queryWire, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
            request.Headers.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");

            var content = new ByteArrayContent(queryWire);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            request.Content = content;

            var response = await _dohClient.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadAsByteArrayAsync(ct);
                if (data.Length >= 12)
                {
                    return data;
                }
            }
        }
        catch
        {
            // Endpoint unreachable or timed out
        }

        return null;
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (_disposed)
            return;

        if (disposing)
        {
            Stop();
            _dohClient.Dispose();
        }

        _disposed = true;
    }
}

/// <summary>
/// Alias class for DnsProxy for dependency injection and service registration compatibility.
/// </summary>
public class DnsProxyService : DnsProxy
{
    public DnsProxyService(
        WildcardMatcher matcher,
        RouteManager routeManager,
        string listenHost = "127.0.0.1",
        int listenPort = 53,
        IEnumerable<string>? domesticDnsList = null,
        IEnumerable<string>? tunnelDnsList = null,
        Action<DnsQueryLogEntry>? eventCallback = null)
        : base(matcher, routeManager, listenHost, listenPort, domesticDnsList, tunnelDnsList, eventCallback)
    {
    }
}
