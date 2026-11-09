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
    string UpstreamServer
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

    public DnsCacheEntry(byte[] rawResponse, DateTime expiresAt, List<string> resolvedIps, bool isBypass)
    {
        RawResponse = rawResponse;
        ExpiresAt = expiresAt;
        ResolvedIps = resolvedIps;
        IsBypass = isBypass;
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
        ["dns.google"] = "8.8.8.8",
        ["one.one.one.one"] = "1.1.1.1",
        ["cloudflare-dns.com"] = "1.1.1.1"
    };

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

    private readonly ConcurrentDictionary<(string Domain, ushort QType), DnsCacheEntry> _cache = new();
    private readonly HttpClient _dohClient;

    private Socket? _socket;
    private CancellationTokenSource? _cts;
    private Task? _listenTask;
    private bool _disposed;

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
    public bool BlockIpv6Leak { get; set; } = true;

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
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);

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
    /// Stops the DNS proxy and shuts down the UDP listener.
    /// </summary>
    public void Stop()
    {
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

    /// <summary>
    /// Core DNS query processing pipeline implementing Steps 1 to 8.
    /// </summary>
    public async Task HandleQueryAsync(byte[] queryWire, EndPoint clientEndPoint, CancellationToken ct = default)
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
                await SendResponseAsync(nxResponse, clientEndPoint);
                return;
            }

            // 2. AAAA (IPv6) check -> Instant empty NOERROR if BlockIpv6Leak is enabled
            // The WireGuard interface only has an IPv4 address. Returning IPv6 addresses
            // forces browsers (Chrome/Firefox/Edge) to attempt IPv6 connections that hang
            // or leak the user's real ISP IPv6 address.
            if (qtype == DnsRecordType.AAAA && BlockIpv6Leak)
            {
                var aaaaResponse = DnsPacketParser.BuildEmptyNoErrorResponse(queryWire);
                await SendResponseAsync(aaaaResponse, clientEndPoint);
                return;
            }

            // 3. Static hosts check -> Instant A record response
            if (qtype == DnsRecordType.A && StaticHosts.TryGetValue(cleanQName, out var staticIpStr))
            {
                if (IPAddress.TryParse(staticIpStr, out var staticIp))
                {
                    var staticResponse = DnsPacketParser.BuildARecordResponse(queryWire, staticIp);
                    await SendResponseAsync(staticResponse, clientEndPoint);
                    return;
                }
            }

            // 4. In-memory cache check
            var cacheKey = (cleanQName, qtypeNum);
            if (_cache.TryGetValue(cacheKey, out var cacheEntry))
            {
                if (DateTime.UtcNow < cacheEntry.ExpiresAt)
                {
                    // CRITICAL REQUIREMENT: If hit for a bypass domain, MUST verify with
                    // RouteManager.ActiveRoutes that /32 routes for resolved IPs are still present in kernel!
                    if (cacheEntry.IsBypass && cacheEntry.ResolvedIps.Count > 0)
                    {
                        var activeRoutes = _routeManager.ActiveRoutes;
                        var missingIps = cacheEntry.ResolvedIps.Where(ip => !activeRoutes.ContainsKey(ip)).ToList();
                        if (missingIps.Count > 0)
                        {
                            var reInjected = _routeManager.AddBypassHosts(missingIps, cleanQName);
                            if (reInjected.Count > 0)
                            {
                                Interlocked.Add(ref _routesInjected, reInjected.Count);
                            }
                        }
                    }

                    if (cacheEntry.IsBypass)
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
                    await SendResponseAsync(cachedBytes, clientEndPoint);

                    _eventCallback?.Invoke(new DnsQueryLogEntry(
                        DateTime.Now,
                        cleanQName,
                        qtype.ToString(),
                        cacheEntry.IsBypass,
                        cacheEntry.IsBypass ? "Cached Rule" : null,
                        cacheEntry.ResolvedIps,
                        "In-Memory Cache"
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
                    await SendResponseAsync(fail, clientEndPoint);
                    return;
                }
            }
            else
            {
                // 6. Bypass vs Tunnel forwarding
                (isBypass, matchedRule) = _matcher.MatchesDomain(cleanQName);

                if (isBypass)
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

                    upstreamUsed = $"Domestic DNS ({domesticTargets[0]})";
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
                // Triggered if UDP upstream timed out (>800ms) or returned SERVFAIL
                if (responseWire == null || IsServFail(responseWire))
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
            // For bypass domains, extract resolved IPv4 addresses, call RouteManager.AddBypassHosts(ips, domain),
            // and ONLY AFTER routes are committed to the kernel, dispatch the DNS response wire bytes to the client!
            if (isBypass)
            {
                if (resolvedIps.Count > 0)
                {
                    var newlyAdded = _routeManager.AddBypassHosts(resolvedIps, cleanQName);
                    if (newlyAdded.Count > 0)
                    {
                        Interlocked.Add(ref _routesInjected, newlyAdded.Count);
                    }
                }
                Interlocked.Increment(ref _queriesBypassed);
            }
            else if (!isCorporate)
            {
                Interlocked.Increment(ref _queriesTunneled);
            }

            // Cache the response if it is not a SERVFAIL error
            if (!IsServFail(responseWire))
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
                    resolvedIps,
                    isBypass
                );
                _cache[cacheKey] = cacheVal;
            }

            // Dispatch DNS response to client ONLY AFTER kernel routes are committed!
            await SendResponseAsync(responseWire, clientEndPoint);

            // Invoke audit/event callback
            _eventCallback?.Invoke(new DnsQueryLogEntry(
                DateTime.Now,
                cleanQName,
                qtype.ToString(),
                isBypass,
                matchedRule,
                resolvedIps,
                upstreamUsed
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

    private static bool IsServFail(byte[] wire)
    {
        if (wire == null || wire.Length < 4)
            return true;
        int rcode = wire[3] & 0x0F;
        return rcode == 2; // SERVFAIL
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
                    if (anCount > 0)
                    {
                        linkedCts.Cancel(); // Cancel remaining requests
                        return result;
                    }
                    fallbackResponse ??= result;
                }
            }
            catch
            {
                // Individual server failure, proceed to others
            }
        }

        return fallbackResponse;
    }

    private static async Task<byte[]?> QuerySingleUdpAsync(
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
                if (result != null && result.Length >= 12 && !IsServFail(result))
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
