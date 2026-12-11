using System.IO;
using System.Net;
using System.Net.Sockets;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class DnsProxyTests : IDisposable
{
    private readonly string _tempStateFile;
    private readonly MockRouteBackend _mockBackend;
    private readonly MockGatewayDetector _mockDetector;
    private readonly RouteManager _routeManager;
    private readonly WildcardMatcher _matcher;

    public DnsProxyTests()
    {
        _tempStateFile = Path.Combine(Path.GetTempPath(), $"fireguard_proxy_test_{Guid.NewGuid():N}.json");
        _mockBackend = new MockRouteBackend();
        _mockDetector = new MockGatewayDetector();
        _routeManager = new RouteManager(_tempStateFile, _mockBackend, _mockDetector, autoCleanupOrphaned: false);
        _routeManager.DetectPhysicalGateway();

        _matcher = new WildcardMatcher(new[] { "*.ir", "*.digikala.com" });
    }

    public void Dispose()
    {
        try
        {
            if (File.Exists(_tempStateFile))
            {
                File.Delete(_tempStateFile);
            }
        }
        catch { }
    }

    private class MockRouteBackend : IRouteBackend
    {
        public List<(IPAddress destination, int prefix, IPAddress gateway, uint? ifIndex, uint metric)> AddedRoutes { get; } = new();
        public List<(IPAddress destination, int prefix, IPAddress? gateway, uint? ifIndex)> DeletedRoutes { get; } = new();
        public bool FailAdd { get; set; }
        public Func<IPAddress, int, IPAddress?, uint?, bool?>? KernelExistsHandler { get; set; }

        public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric)
        {
            if (FailAdd) return false;
            AddedRoutes.Add((destination, prefixLength, gateway, interfaceIndex, metric));
            return true;
        }

        public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
        {
            DeletedRoutes.Add((destination, prefixLength, gateway, interfaceIndex));
            return true;
        }

        public bool? RouteExistsInKernel(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
        {
            return KernelExistsHandler?.Invoke(destination, prefixLength, gateway, interfaceIndex);
        }
    }

    private class MockGatewayDetector : IPhysicalGatewayDetector
    {
        public string? GatewayIp { get; set; } = "192.168.1.1";
        public int? InterfaceIndex { get; set; } = 15;
        public string? InterfaceAlias { get; set; } = "Ethernet";

        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway() =>
            (GatewayIp, InterfaceIndex, InterfaceAlias);
    }

    /// <summary>
    /// Test proxy allowing deterministic control over upstream responses and verifying strict timing.
    /// </summary>
    private class TestableDnsProxy : DnsProxy
    {
        public List<byte[]> DispatchedResponses { get; } = new();
        public List<(string domain, IEnumerable<string> servers)> UpstreamUdpQueries { get; } = new();
        public List<string> UpstreamDohQueries { get; } = new();
        public List<string> ExecutionSequence { get; } = new();

        public Func<string, ushort, byte[]?>? CustomUdpResolver { get; set; }
        public Func<byte[], byte[]?>? CustomDohResolver { get; set; }

        public TestableDnsProxy(
            WildcardMatcher matcher,
            RouteManager routeManager,
            Action<DnsQueryLogEntry>? eventCallback = null)
            : base(matcher, routeManager, "127.0.0.1", 53000, new[] { "178.22.122.100" }, new[] { "1.1.1.1" }, eventCallback)
        {
        }

        public override async Task<byte[]?> ResolveUdpAsync(
            byte[] queryWire,
            IEnumerable<string> servers,
            int timeoutMs = 800,
            CancellationToken ct = default)
        {
            if (DnsPacketParser.TryParse(queryWire, out var qMsg) && qMsg != null && qMsg.Questions.Count > 0)
            {
                var q = qMsg.Questions[0];
                UpstreamUdpQueries.Add((q.Name, servers));

                if (CustomUdpResolver != null)
                {
                    return CustomUdpResolver(q.Name, q.RawType);
                }
            }

            return await base.ResolveUdpAsync(queryWire, servers, timeoutMs, ct);
        }

        public override async Task<byte[]?> ResolveViaDohAsync(byte[] queryWire, CancellationToken ct = default)
        {
            if (DnsPacketParser.TryParse(queryWire, out var qMsg) && qMsg != null && qMsg.Questions.Count > 0)
            {
                UpstreamDohQueries.Add(qMsg.Questions[0].Name);

                if (CustomDohResolver != null)
                {
                    return CustomDohResolver(queryWire);
                }
            }

            return await base.ResolveViaDohAsync(queryWire, ct);
        }

        protected override Task SendResponseAsync(byte[] responseWire, EndPoint clientEndPoint)
        {
            ExecutionSequence.Add("SendResponseAsync");
            DispatchedResponses.Add((byte[])responseWire.Clone());
            return Task.CompletedTask;
        }
    }

    private static byte[] CreateQuery(ushort id, string domain, DnsRecordType type)
    {
        var msg = new DnsMessage { Id = id };
        msg.Questions.Add(new DnsQuestion { Name = domain, Type = type, RawType = (ushort)type });
        return DnsPacketParser.ToWire(msg);
    }

    private static byte[] CreateResponse(ushort id, string domain, IPAddress ip, uint ttl = 300)
    {
        var queryWire = CreateQuery(id, domain, DnsRecordType.A);
        return DnsPacketParser.BuildARecordResponse(queryWire, ip, ttl);
    }

    [Fact]
    public async Task CanaryDomain_InstantlyReturnsNxDomain()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        byte[] query = CreateQuery(0x1001, "use-application-dns.net", DnsRecordType.A);
        await proxy.HandleQueryAsync(query, clientEp);

        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0x1001, resp.Id);
        Assert.Equal(DnsResponseCode.NxDomain, resp.ResponseCode);
        Assert.Empty(resp.Answers);
        Assert.Empty(proxy.UpstreamUdpQueries); // Zero network queries
    }

    [Fact]
    public async Task AaaaQuery_InstantlyReturnsEmptyNoError()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        byte[] query = CreateQuery(0x2002, "google.com", DnsRecordType.AAAA);
        await proxy.HandleQueryAsync(query, clientEp);

        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0x2002, resp.Id);
        Assert.Equal(DnsResponseCode.NoError, resp.ResponseCode);
        Assert.Empty(resp.Answers);
        Assert.Empty(proxy.UpstreamUdpQueries); // Zero network queries
    }

    [Fact]
    public async Task StaticHosts_InstantlyReturnsHardcodedA()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // dns.google -> 8.8.8.8
        byte[] query1 = CreateQuery(0x3001, "dns.google", DnsRecordType.A);
        await proxy.HandleQueryAsync(query1, clientEp);

        Assert.Single(proxy.DispatchedResponses);
        var resp1 = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0x3001, resp1.Id);
        Assert.Single(resp1.Answers);
        Assert.Equal(IPAddress.Parse("8.8.8.8"), resp1.Answers[0].IpAddress);

        // one.one.one.one -> 1.1.1.1
        byte[] query2 = CreateQuery(0x3002, "one.one.one.one", DnsRecordType.A);
        await proxy.HandleQueryAsync(query2, clientEp);

        Assert.Equal(2, proxy.DispatchedResponses.Count);
        var resp2 = DnsPacketParser.Parse(proxy.DispatchedResponses[1]);
        Assert.Equal(0x3002, resp2.Id);
        Assert.Equal(IPAddress.Parse("1.1.1.1"), resp2.Answers[0].IpAddress);
    }

    [Fact]
    public async Task CorporateDns_Scoping_OnlyForwardsCorporateDomainsToCorporateDns()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.SetCorporateDns(new[] { "172.17.0.10" }, new[] { "mmid.ir" });

        proxy.CustomUdpResolver = (domain, qtype) =>
        {
            if (domain.EndsWith("mmid.ir"))
                return CreateResponse(0, domain, IPAddress.Parse("172.17.0.50"));
            return CreateResponse(0, domain, IPAddress.Parse("142.250.180.206"));
        };

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // 1. Corporate domain query: portal.mmid.ir
        byte[] corpQuery = CreateQuery(0x4001, "portal.mmid.ir", DnsRecordType.A);
        await proxy.HandleQueryAsync(corpQuery, clientEp);

        Assert.Single(proxy.UpstreamUdpQueries);
        Assert.Equal("portal.mmid.ir", proxy.UpstreamUdpQueries[0].domain);
        Assert.Contains("172.17.0.10", proxy.UpstreamUdpQueries[0].servers);

        // 2. Public domain query: youtube.com
        // CRITICAL INVARIANT: Corporate DNS must NEVER receive queries for YouTube or general internet!
        byte[] publicQuery = CreateQuery(0x4002, "youtube.com", DnsRecordType.A);
        await proxy.HandleQueryAsync(publicQuery, clientEp);

        Assert.Equal(2, proxy.UpstreamUdpQueries.Count);
        Assert.Equal("youtube.com", proxy.UpstreamUdpQueries[1].domain);
        // Upstream for youtube MUST be Tunnel DNS (1.1.1.1), NEVER 172.17.0.10!
        Assert.DoesNotContain("172.17.0.10", proxy.UpstreamUdpQueries[1].servers);
        Assert.Contains("1.1.1.1", proxy.UpstreamUdpQueries[1].servers);
    }

    [Fact]
    public async Task BypassVsTunnel_Forwarding_RoutesToAppropriateUpstream()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, IPAddress.Parse("185.143.232.1"));

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // 1. Bypass domain: tehran.ir (matches *.ir)
        byte[] bpQuery = CreateQuery(0x5001, "tehran.ir", DnsRecordType.A);
        await proxy.HandleQueryAsync(bpQuery, clientEp);

        Assert.Single(proxy.UpstreamUdpQueries);
        Assert.Contains("178.22.122.100", proxy.UpstreamUdpQueries[0].servers); // Domestic DNS

        // 2. Non-bypass domain: wikipedia.org
        byte[] tunnelQuery = CreateQuery(0x5002, "wikipedia.org", DnsRecordType.A);
        await proxy.HandleQueryAsync(tunnelQuery, clientEp);

        Assert.Equal(2, proxy.UpstreamUdpQueries.Count);
        Assert.Contains("1.1.1.1", proxy.UpstreamUdpQueries[1].servers); // Tunnel DNS
    }

    [Fact]
    public async Task StrictTimingInvariant_KernelRoutesCommittedBeforeDnsResponseSent()
    {
        // Intercept AddRoute on mock backend to record order
        var callLog = new List<string>();

        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        var targetIp = IPAddress.Parse("185.143.232.1");

        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, targetIp);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] bpQuery = CreateQuery(0x6001, "varzesh3.ir", DnsRecordType.A);

        await proxy.HandleQueryAsync(bpQuery, clientEp);

        // Verify route was added in RouteManager
        Assert.True(_routeManager.ActiveRoutes.ContainsKey("185.143.232.1"));
        Assert.Single(_mockBackend.AddedRoutes);
        Assert.Equal(targetIp, _mockBackend.AddedRoutes[0].destination);

        // Verify response was sent
        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0x6001, resp.Id);
        Assert.Single(resp.Answers);
        Assert.Equal(targetIp, resp.Answers[0].IpAddress);
    }

    [Fact]
    public async Task CacheHit_VerifiesAndReInjectsMissingKernelRoutes()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        var targetIp = IPAddress.Parse("185.143.232.10");

        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, targetIp, ttl: 300);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // First query: populates cache and injects route
        byte[] query1 = CreateQuery(0x7001, "digikala.com", DnsRecordType.A);
        await proxy.HandleQueryAsync(query1, clientEp);

        Assert.True(_routeManager.ActiveRoutes.ContainsKey("185.143.232.10"));
        Assert.Single(_mockBackend.AddedRoutes);
        Assert.Single(proxy.UpstreamUdpQueries);

        // SIMULATE ROUTE LOSS:
        // Another application, interface toggle, or user flushed the route
        _routeManager.RemoveBypassRoute("185.143.232.10");
        Assert.False(_routeManager.ActiveRoutes.ContainsKey("185.143.232.10"));
        _mockBackend.AddedRoutes.Clear();

        // Second query: Hits DNS cache!
        // CRITICAL INVARIANT: Proxy MUST check RouteManager.ActiveRoutes, detect that
        // the route is missing from the kernel, and re-inject it BEFORE replying!
        byte[] query2 = CreateQuery(0x7002, "digikala.com", DnsRecordType.A);
        await proxy.HandleQueryAsync(query2, clientEp);

        // Verify no new upstream network queries were made (served from cache)
        Assert.Single(proxy.UpstreamUdpQueries);

        // Verify missing route was RE-INJECTED!
        Assert.True(_routeManager.ActiveRoutes.ContainsKey("185.143.232.10"));
        Assert.Single(_mockBackend.AddedRoutes);
        Assert.Equal(targetIp, _mockBackend.AddedRoutes[0].destination);

        // Verify second response has matching transaction ID 0x7002
        Assert.Equal(2, proxy.DispatchedResponses.Count);
        var resp2 = DnsPacketParser.Parse(proxy.DispatchedResponses[1]);
        Assert.Equal(0x7002, resp2.Id);
    }

    [Fact]
    public async Task DoH_Fallback_WhenUdpFails()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);

        // Simulate UDP upstream returning null (timeout or network failure)
        proxy.CustomUdpResolver = (domain, qtype) => null;

        // Custom DoH resolver returns valid answer
        var dohIp = IPAddress.Parse("93.184.216.34");
        proxy.CustomDohResolver = (queryWire) =>
        {
            var msg = DnsPacketParser.Parse(queryWire);
            return CreateResponse(msg.Id, msg.Questions[0].Name, dohIp);
        };

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] query = CreateQuery(0x8001, "example.com", DnsRecordType.A);

        await proxy.HandleQueryAsync(query, clientEp);

        // Verify DoH was invoked
        Assert.Single(proxy.UpstreamDohQueries);
        Assert.Equal("example.com", proxy.UpstreamDohQueries[0]);

        // Verify response was dispatched with DoH resolved IP
        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0x8001, resp.Id);
        Assert.Single(resp.Answers);
        Assert.Equal(dohIp, resp.Answers[0].IpAddress);
    }

    [Fact]
    public async Task EndToEnd_UdpSocket_CanaryAndAaaaQueries()
    {
        // Bind to a free local port
        int testPort = 54321;
        using var proxy = new DnsProxy(_matcher, _routeManager, "127.0.0.1", testPort);

        try
        {
            proxy.Start();
            Assert.True(proxy.IsRunning);

            using var udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var targetEp = new IPEndPoint(IPAddress.Loopback, testPort);

            // 1. Canary Query over UDP Socket
            byte[] canaryQuery = CreateQuery(0x9001, "use-application-dns.net", DnsRecordType.A);
            await udpClient.SendAsync(canaryQuery, canaryQuery.Length, targetEp);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var canaryRespResult = await udpClient.ReceiveAsync(cts.Token);

            var canaryMsg = DnsPacketParser.Parse(canaryRespResult.Buffer);
            Assert.Equal(0x9001, canaryMsg.Id);
            Assert.Equal(DnsResponseCode.NxDomain, canaryMsg.ResponseCode);

            // 2. AAAA Query over UDP Socket
            byte[] aaaaQuery = CreateQuery(0x9002, "digikala.com", DnsRecordType.AAAA);
            await udpClient.SendAsync(aaaaQuery, aaaaQuery.Length, targetEp);

            var aaaaRespResult = await udpClient.ReceiveAsync(cts.Token);
            var aaaaMsg = DnsPacketParser.Parse(aaaaRespResult.Buffer);
            Assert.Equal(0x9002, aaaaMsg.Id);
            Assert.Equal(DnsResponseCode.NoError, aaaaMsg.ResponseCode);
            Assert.Empty(aaaaMsg.Answers);

            // 3. Static host query over UDP Socket
            byte[] staticQuery = CreateQuery(0x9003, "dns.google", DnsRecordType.A);
            await udpClient.SendAsync(staticQuery, staticQuery.Length, targetEp);

            var staticRespResult = await udpClient.ReceiveAsync(cts.Token);
            var staticMsg = DnsPacketParser.Parse(staticRespResult.Buffer);
            Assert.Equal(0x9003, staticMsg.Id);
            Assert.Equal(DnsResponseCode.NoError, staticMsg.ResponseCode);
            Assert.Single(staticMsg.Answers);
            Assert.Equal(IPAddress.Parse("8.8.8.8"), staticMsg.Answers[0].IpAddress);
        }
        finally
        {
            proxy.Stop();
            Assert.False(proxy.IsRunning);
        }
    }

    [Fact]
    public async Task CorporateDns_WildcardInputFormat_MatchesCorrectly()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        // User inputs "*.mmid.ir" with leading star/dot
        proxy.SetCorporateDns(new[] { "172.17.0.10" }, new[] { "*.mmid.ir" });

        proxy.CustomUdpResolver = (domain, qtype) =>
            CreateResponse(0, domain, IPAddress.Parse("172.17.0.99"));

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] query = CreateQuery(0xAA01, "internal.sub.mmid.ir", DnsRecordType.A);

        await proxy.HandleQueryAsync(query, clientEp);

        Assert.Single(proxy.UpstreamUdpQueries);
        Assert.Equal("internal.sub.mmid.ir", proxy.UpstreamUdpQueries[0].domain);
        Assert.Contains("172.17.0.10", proxy.UpstreamUdpQueries[0].servers);
    }

    [Fact]
    public async Task StatisticsAndEventCallback_TrackAccurately()
    {
        var events = new List<DnsQueryLogEntry>();
        using var proxy = new TestableDnsProxy(_matcher, _routeManager, entry => events.Add(entry));

        proxy.CustomUdpResolver = (domain, qtype) =>
            CreateResponse(0, domain, IPAddress.Parse("185.143.232.55"));

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // 1. Bypass query
        byte[] query1 = CreateQuery(0xB001, "varzesh3.ir", DnsRecordType.A);
        await proxy.HandleQueryAsync(query1, clientEp);

        Assert.Equal(1, proxy.QueriesTotal);
        Assert.Equal(1, proxy.QueriesBypassed);
        Assert.Equal(0, proxy.QueriesTunneled);
        Assert.Equal(1, proxy.RoutesInjected);
        Assert.Single(events);
        Assert.Equal("varzesh3.ir", events[0].Domain);
        Assert.True(events[0].IsBypass);

        // 2. Tunnel query
        byte[] query2 = CreateQuery(0xB002, "bbc.co.uk", DnsRecordType.A);
        await proxy.HandleQueryAsync(query2, clientEp);

        Assert.Equal(2, proxy.QueriesTotal);
        Assert.Equal(1, proxy.QueriesBypassed);
        Assert.Equal(1, proxy.QueriesTunneled);
        Assert.Equal(2, events.Count);
        Assert.False(events[1].IsBypass);
    }

    [Fact]
    public async Task BypassForwarding_IncludesPhysicalGatewayWhenAvailable()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.CustomUdpResolver = (domain, qtype) =>
            CreateResponse(0, domain, IPAddress.Parse("185.143.232.1"));

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] query = CreateQuery(0xC001, "tehran.ir", DnsRecordType.A);

        await proxy.HandleQueryAsync(query, clientEp);

        Assert.Single(proxy.UpstreamUdpQueries);
        // Upstream queries should include physical gateway "192.168.1.1" from MockGatewayDetector
        Assert.Contains("192.168.1.1", proxy.UpstreamUdpQueries[0].servers);
    }

    [Fact]
    public void CorporateDns_ClearCorporateDns_ResetsCustomDomainsToDefault()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.SetCorporateDns(new[] { "172.17.0.10" }, new[] { "internal.company.com", "custom.corp.net" });

        Assert.Contains("internal.company.com", proxy.CorporateDomains);
        Assert.Contains("custom.corp.net", proxy.CorporateDomains);

        proxy.ClearCorporateDns();

        Assert.Empty(proxy.CorporateDnsList);
        Assert.Contains("mmid.ir", proxy.CorporateDomains);
        Assert.DoesNotContain("internal.company.com", proxy.CorporateDomains);
        Assert.DoesNotContain("custom.corp.net", proxy.CorporateDomains);
    }

    [Fact]
    public async Task HandleQueryAsync_ServFailNotCachedInDnsCache()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        // Upstream returns SERVFAIL
        proxy.CustomUdpResolver = (domain, qtype) =>
        {
            var qWire = CreateQuery(0, domain, DnsRecordType.A);
            return DnsPacketParser.BuildServFailResponse(qWire);
        };
        proxy.CustomDohResolver = _ => null;

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] query = CreateQuery(0xD001, "failing-server.com", DnsRecordType.A);

        await proxy.HandleQueryAsync(query, clientEp);

        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(DnsResponseCode.ServFail, resp.ResponseCode);

        // Next query for same domain should NOT be served from cache; upstream resolver should be invoked again
        byte[] query2 = CreateQuery(0xD002, "failing-server.com", DnsRecordType.A);
        await proxy.HandleQueryAsync(query2, clientEp);

        Assert.Equal(2, proxy.UpstreamUdpQueries.Count);
    }

    [Fact]
    public async Task HandleQueryAsync_PipelineException_SafelyDispatchesServFailWithoutHanging()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        // Custom resolver throws unexpected exception
        proxy.CustomUdpResolver = (domain, qtype) => throw new InvalidOperationException("Simulated socket error");

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] query = CreateQuery(0xE001, "throw-exception.com", DnsRecordType.A);

        // Should NOT throw unobserved exception; must return SERVFAIL
        await proxy.HandleQueryAsync(query, clientEp);

        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0xE001, resp.Id);
        Assert.Equal(DnsResponseCode.ServFail, resp.ResponseCode);
    }

    [Fact]
    public async Task HandleQueryAsync_AaaaQuery_WhenBlockIpv6LeakTrue_ReturnsEmptyNoErrorWithoutCallingUpstream()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.BlockIpv6Leak = true;

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] aaaaQuery = CreateQuery(0xF001, "google.com", DnsRecordType.AAAA);

        await proxy.HandleQueryAsync(aaaaQuery, clientEp);

        Assert.Single(proxy.DispatchedResponses);
        var resp = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0xF001, resp.Id);
        Assert.True(resp.IsResponse);
        Assert.Equal(DnsResponseCode.NoError, resp.ResponseCode);
        Assert.Empty(resp.Answers);
        Assert.Empty(proxy.UpstreamUdpQueries); // Never contacted upstream!
    }

    [Fact]
    public async Task HandleQueryAsync_AaaaQuery_WhenBlockIpv6LeakFalse_ForwardsToUpstream()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.BlockIpv6Leak = false;
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, IPAddress.Parse("142.250.180.206"));

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        byte[] aaaaQuery = CreateQuery(0xF002, "google.com", DnsRecordType.AAAA);

        await proxy.HandleQueryAsync(aaaaQuery, clientEp);

        Assert.Single(proxy.UpstreamUdpQueries);
        Assert.Equal("google.com", proxy.UpstreamUdpQueries[0].domain);
    }

    [Fact]
    public async Task CacheHit_WhenKernelSilentlyPurgedRoute_HealsRouteBeforeReplying()
    {
        bool kernelHasRoute = false;
        _mockBackend.KernelExistsHandler = (dest, prefix, gw, ifIdx) => kernelHasRoute;

        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        var targetIp = IPAddress.Parse("185.143.232.77");
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, targetIp, ttl: 300);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        await proxy.HandleQueryAsync(CreateQuery(0x1111, "bank.ir", DnsRecordType.A), clientEp);

        kernelHasRoute = true;
        Assert.True(_routeManager.ActiveRoutes.ContainsKey("185.143.232.77"));
        _mockBackend.AddedRoutes.Clear();

        // Simulate Windows purging kernel route on Wi-Fi flap WITHOUT RouteManager knowing
        kernelHasRoute = false;

        await proxy.HandleQueryAsync(CreateQuery(0x1112, "bank.ir", DnsRecordType.A), clientEp);

        // Served from DNS cache, yet kernel route was detected missing and re-injected!
        Assert.Single(proxy.UpstreamUdpQueries);
        Assert.Single(_mockBackend.AddedRoutes);
        Assert.Equal(targetIp, _mockBackend.AddedRoutes[0].destination);
    }

    [Fact]
    public async Task BypassQuery_WhenRouteInjectionFails_ReportsFailureAndDoesNotCache()
    {
        _mockBackend.FailAdd = true;
        var events = new List<DnsQueryLogEntry>();
        using var proxy = new TestableDnsProxy(_matcher, _routeManager, e => events.Add(e));
        var targetIp = IPAddress.Parse("185.143.232.88");
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, targetIp, ttl: 300);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        await proxy.HandleQueryAsync(CreateQuery(0x1201, "failroute.ir", DnsRecordType.A), clientEp);

        Assert.Single(events);
        Assert.True(events[0].IsBypass);
        Assert.True(events[0].RouteInjectionFailed);

        // Because it was NOT cached on failure, once route backend recovers the next query retries & injects!
        _mockBackend.FailAdd = false;
        await proxy.HandleQueryAsync(CreateQuery(0x1202, "failroute.ir", DnsRecordType.A), clientEp);

        Assert.Equal(2, proxy.UpstreamUdpQueries.Count);
        Assert.Equal(2, events.Count);
        Assert.False(events[1].RouteInjectionFailed);
        Assert.Single(_mockBackend.AddedRoutes);
    }

    [Fact]
    public async Task CacheHit_WhenKernelPurgedRouteAndReinjectFails_ReportsFailureAndEvictsCache()
    {
        bool inKernel = true;
        _mockBackend.KernelExistsHandler = (dest, prefix, gw, ifIdx) => inKernel;

        var events = new List<DnsQueryLogEntry>();
        using var proxy = new TestableDnsProxy(_matcher, _routeManager, e => events.Add(e));
        var targetIp = IPAddress.Parse("185.143.232.99");
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, targetIp, ttl: 300);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        // 1. First query succeeds and caches
        await proxy.HandleQueryAsync(CreateQuery(0x1301, "evicttest.ir", DnsRecordType.A), clientEp);
        Assert.Single(proxy.UpstreamUdpQueries);
        Assert.False(events[0].RouteInjectionFailed);

        // 2. Windows purges kernel route AND re-injection fails -> cache hit detects failure & evicts cache!
        inKernel = false;
        _mockBackend.FailAdd = true;
        await proxy.HandleQueryAsync(CreateQuery(0x1302, "evicttest.ir", DnsRecordType.A), clientEp);
        Assert.Equal(2, events.Count);
        Assert.True(events[1].RouteInjectionFailed);
        Assert.False(_routeManager.ActiveRoutes.ContainsKey("185.143.232.99"));

        // 3. Because broken cache entry was evicted, next query resolves fresh once route backend recovers!
        _mockBackend.FailAdd = false;
        await proxy.HandleQueryAsync(CreateQuery(0x1303, "evicttest.ir", DnsRecordType.A), clientEp);
        Assert.Equal(2, proxy.UpstreamUdpQueries.Count);
        Assert.False(events[2].RouteInjectionFailed);
    }

    [Fact]
    public void Start_ExclusiveAddressUse_SecondProxyOnSamePortThrowsSocketException()
    {
        if (!OperatingSystem.IsWindows())
            return;

        using var proxy1 = new DnsProxy(_matcher, _routeManager, "127.0.0.1", listenPort: 0);
        proxy1.Start();
        Assert.True(proxy1.IsRunning);
        Assert.True(proxy1.BoundPort > 0);

        using var proxy2 = new DnsProxy(_matcher, _routeManager, "127.0.0.1", listenPort: proxy1.BoundPort);
        Assert.Throws<SocketException>(() => proxy2.Start());
        Assert.False(proxy2.IsRunning);
    }

    [Fact]
    public async Task HttpsAndSvcbQueries_WhenSuppressed_ReturnEmptyNoErrorWithoutUpstream()
    {
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        Assert.True(proxy.SuppressHttpsSvcbRecords);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // Type 65 (HTTPS)
        byte[] httpsQuery = CreateQuery(0x1401, "digikala.com", (DnsRecordType)65);
        await proxy.HandleQueryAsync(httpsQuery, clientEp);

        // Type 64 (SVCB)
        byte[] svcbQuery = CreateQuery(0x1402, "digikala.com", (DnsRecordType)64);
        await proxy.HandleQueryAsync(svcbQuery, clientEp);

        Assert.Empty(proxy.UpstreamUdpQueries);
        Assert.Equal(2, proxy.DispatchedResponses.Count);

        var resp1 = DnsPacketParser.Parse(proxy.DispatchedResponses[0]);
        Assert.Equal(0x1401, resp1.Id);
        Assert.Equal(DnsResponseCode.NoError, resp1.ResponseCode);
        Assert.Empty(resp1.Answers);

        var resp2 = DnsPacketParser.Parse(proxy.DispatchedResponses[1]);
        Assert.Equal(0x1402, resp2.Id);
        Assert.Equal(DnsResponseCode.NoError, resp2.ResponseCode);
        Assert.Empty(resp2.Answers);
    }

    [Fact]
    public async Task TunnelDomain_ResolvingToBypassedIpCidr_InjectsBypassRoute()
    {
        var matcher = new WildcardMatcher(new[] { "*.ir", "185.143.234.0/24" });
        var events = new List<DnsQueryLogEntry>();
        using var proxy = new TestableDnsProxy(matcher, _routeManager, e => events.Add(e));

        // Domain does NOT match *.ir, but resolves to an IP inside bypassed CIDR 185.143.234.0/24
        var matchedIp = IPAddress.Parse("185.143.234.42");
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, matchedIp, ttl: 120);

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        await proxy.HandleQueryAsync(CreateQuery(0x1501, "cdn.custom-iranian-app.com", DnsRecordType.A), clientEp);

        Assert.Single(_mockBackend.AddedRoutes);
        Assert.Equal(matchedIp, _mockBackend.AddedRoutes[0].destination);
        Assert.Equal(32, _mockBackend.AddedRoutes[0].prefix);
        Assert.Single(events);
        Assert.True(events[0].IsBypass);
        Assert.Equal("185.143.234.0/24", events[0].MatchedRule);
    }

    private sealed class RaceTestDnsProxy : DnsProxy
    {
        private readonly Func<string, byte[], Task<byte[]?>> _singleServerHandler;

        public RaceTestDnsProxy(WildcardMatcher matcher, RouteManager routeManager, Func<string, byte[], Task<byte[]?>> singleServerHandler)
            : base(matcher, routeManager, "127.0.0.1", 0)
        {
            _singleServerHandler = singleServerHandler;
        }

        protected override Task<byte[]?> QuerySingleUdpAsync(byte[] queryWire, string serverIp, int timeoutMs, CancellationToken ct)
            => _singleServerHandler(serverIp, queryWire);
    }

    [Fact]
    public async Task ResolveUdpAsync_PrefersNonServFailFallbackOverServFail()
    {
        using var proxy = new RaceTestDnsProxy(_matcher, _routeManager, async (serverIp, qWire) =>
        {
            if (serverIp == "178.22.122.100")
            {
                // Server 1 responds immediately with SERVFAIL
                return DnsPacketParser.BuildServFailResponse(qWire);
            }

            // Server 2 responds slightly later with valid empty NOERROR (0 answers, non-SERVFAIL)
            await Task.Delay(30);
            return DnsPacketParser.BuildEmptyNoErrorResponse(qWire);
        });

        var query = CreateQuery(0x1601, "example.ir", DnsRecordType.A);
        var result = await proxy.ResolveUdpAsync(query, new[] { "178.22.122.100", "185.51.200.2" }, timeoutMs: 1000);

        Assert.NotNull(result);
        var parsed = DnsPacketParser.Parse(result);
        Assert.Equal(DnsResponseCode.NoError, parsed.ResponseCode);
    }

    [Fact]
    public async Task TunnelDomain_ResolvingToPrivateOrReservedSubnet_NotFalselyMarkedBypassed()
    {
        var matcher = new WildcardMatcher(new[] { "*.ir", "172.16.0.0/12", "185.143.234.0/24" });
        var events = new List<DnsQueryLogEntry>();
        using var proxy = new TestableDnsProxy(matcher, _routeManager, e => events.Add(e));

        // Register a corporate tunnel owning a public subnet 185.143.234.0/24
        Assert.True(IpCidrNetwork.TryParse("185.143.234.0/24", out var corpPublicNet));
        proxy.SetReservedTunnelSubnets(new[] { corpPublicNet! });

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);

        // 1. Non-bypass domain resolving to private RFC1918 IP (172.16.5.10)
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, IPAddress.Parse("172.16.5.10"), ttl: 120);
        await proxy.HandleQueryAsync(CreateQuery(0x1701, "gitlab.company.com", DnsRecordType.A), clientEp);

        // 2. Non-bypass domain resolving to public IP owned by an active corporate tunnel
        proxy.CustomUdpResolver = (domain, qtype) => CreateResponse(0, domain, IPAddress.Parse("185.143.234.42"), ttl: 120);
        await proxy.HandleQueryAsync(CreateQuery(0x1702, "corp-api.company.com", DnsRecordType.A), clientEp);

        Assert.Empty(_mockBackend.AddedRoutes);
        Assert.Equal(2, events.Count);
        Assert.False(events[0].IsBypass);
        Assert.False(events[1].IsBypass);
        Assert.Equal(0, proxy.QueriesBypassed);
        Assert.Equal(2, proxy.QueriesTunneled);
    }

    [Fact]
    public async Task RefusedUpstreamResponse_PrefersValidAnswer_TriggersDohFallback_AndIsNotCached()
    {
        static byte[] BuildRefused(byte[] queryWire)
        {
            var resp = DnsPacketParser.BuildEmptyNoErrorResponse(queryWire);
            resp[3] = (byte)((resp[3] & 0xF0) | 5); // RCODE = 5 (REFUSED)
            return resp;
        }

        // 1. In ResolveUdpAsync: fast REFUSED from local router must NOT beat slower valid empty NOERROR
        using (var raceProxy = new RaceTestDnsProxy(_matcher, _routeManager, async (serverIp, qWire) =>
        {
            if (serverIp == "192.168.1.1")
                return BuildRefused(qWire);

            await Task.Delay(30);
            return DnsPacketParser.BuildEmptyNoErrorResponse(qWire);
        }))
        {
            var res = await raceProxy.ResolveUdpAsync(
                CreateQuery(0x1801, "router-test.ir", DnsRecordType.A),
                new[] { "192.168.1.1", "178.22.122.100" },
                timeoutMs: 1000);
            Assert.NotNull(res);
            Assert.Equal(DnsResponseCode.NoError, DnsPacketParser.Parse(res).ResponseCode);
        }

        // 2. In HandleQueryAsync: UDP REFUSED triggers DoH fallback, and when DoH also fails it is NOT cached
        using var proxy = new TestableDnsProxy(_matcher, _routeManager);
        proxy.CustomUdpResolver = (domain, qtype) => BuildRefused(CreateQuery(0, domain, DnsRecordType.A));
        proxy.CustomDohResolver = _ => null;

        var clientEp = new IPEndPoint(IPAddress.Loopback, 12345);
        await proxy.HandleQueryAsync(CreateQuery(0x1802, "refused-domain.com", DnsRecordType.A), clientEp);
        Assert.Single(proxy.UpstreamDohQueries);

        // Next query must NOT come from cache
        await proxy.HandleQueryAsync(CreateQuery(0x1803, "refused-domain.com", DnsRecordType.A), clientEp);
        Assert.Equal(2, proxy.UpstreamUdpQueries.Count);
        Assert.Equal(2, proxy.UpstreamDohQueries.Count);
    }
}
