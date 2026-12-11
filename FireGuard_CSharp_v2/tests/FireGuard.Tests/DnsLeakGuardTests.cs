using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class DnsLeakGuardTests : IDisposable
{
    private readonly string _tempDir;

    public DnsLeakGuardTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"fg_dnsguard_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    private sealed class MockDnsLeakGuardBackend : IWfpDnsLeakGuardBackend
    {
        public bool IsActive { get; private set; }
        public int ApplyCount { get; private set; }
        public int ClearCount { get; private set; }
        public bool Disposed { get; private set; }
        public bool FailApply { get; set; }
        public WfpDnsLeakGuardSpec? CurrentSpec { get; private set; }

        public bool ApplyRules(WfpDnsLeakGuardSpec spec, out string? errorMessage)
        {
            ApplyCount++;
            if (FailApply)
            {
                errorMessage = "Simulated BFE transaction failure";
                return false;
            }

            errorMessage = null;
            CurrentSpec = spec;
            IsActive = true;
            return true;
        }

        public void ClearRules()
        {
            ClearCount++;
            IsActive = false;
            CurrentSpec = null;
        }

        public void Dispose()
        {
            Disposed = true;
            ClearRules();
        }
    }

    private sealed class MockRouteBackend : IRouteBackend
    {
        public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric) => true;
        public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex) => true;
    }

    private sealed class MockGatewayDetector : IPhysicalGatewayDetector
    {
        public string? GatewayIp { get; set; } = "192.168.1.1";
        public int? InterfaceIndex { get; set; } = 27;
        public string? InterfaceAlias { get; set; } = "Wi-Fi 2";

        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway() =>
            (GatewayIp, InterfaceIndex, InterfaceAlias);
    }

    private sealed class CapturingDnsProxy : DnsProxy
    {
        public List<(string Domain, List<string> Servers)> UdpCalls { get; } = new();
        public List<string> DohCalls { get; } = new();
        public List<byte[]> Responses { get; } = new();
        public Func<string, List<string>, byte[]?>? UdpHandler { get; set; }

        public CapturingDnsProxy(WildcardMatcher matcher, RouteManager routeManager)
            : base(matcher, routeManager, "127.0.0.1", 0, new[] { "178.22.122.100" }, new[] { "1.1.1.1" })
        {
        }

        public override Task<byte[]?> ResolveUdpAsync(byte[] queryWire, IEnumerable<string> servers, int timeoutMs = 800, CancellationToken ct = default)
        {
            var srvList = servers.ToList();
            if (DnsPacketParser.TryParse(queryWire, out var msg) && msg != null && msg.Questions.Count > 0)
            {
                var dom = msg.Questions[0].Name;
                UdpCalls.Add((dom, srvList));
                if (UdpHandler != null)
                {
                    return Task.FromResult(UdpHandler(dom, srvList));
                }
            }
            return Task.FromResult<byte[]?>(null);
        }

        public override Task<byte[]?> ResolveViaDohAsync(byte[] queryWire, CancellationToken ct = default)
        {
            if (DnsPacketParser.TryParse(queryWire, out var msg) && msg != null && msg.Questions.Count > 0)
            {
                DohCalls.Add(msg.Questions[0].Name);
            }
            return Task.FromResult<byte[]?>(null);
        }

        protected override Task SendResponseAsync(byte[] responseWire, EndPoint clientEndPoint)
        {
            Responses.Add((byte[])responseWire.Clone());
            return Task.CompletedTask;
        }
    }

    [Fact]
    public void NativeWfpDnsLeakGuardBackend_StructSizesAndConstants_MatchWindowsSdkX64()
    {
        Assert.Equal(72, NativeWfpDnsLeakGuardBackend.SessionStructSize);
        Assert.Equal(16, NativeWfpDnsLeakGuardBackend.ValueStructSize);
        Assert.Equal(40, NativeWfpDnsLeakGuardBackend.ConditionStructSize);
        Assert.Equal(200, NativeWfpDnsLeakGuardBackend.FilterStructSize);

        Assert.Equal(0x7F000001u, WfpDnsLeakGuardProtocol.ToHostOrderIpv4(IPAddress.Loopback));
        Assert.Equal(0xC0A80111u, WfpDnsLeakGuardProtocol.ToHostOrderIpv4(IPAddress.Parse("192.168.1.17")));

        // Sublayer GUID must never collide with Mullvad/FireGuard split-tunnel sublayers
        Assert.NotEqual(WfpSplitTunnelProtocol.FireGuardBaselineSublayerGuid, WfpDnsLeakGuardProtocol.FireGuardDnsLeakGuardSublayerGuid);
        Assert.NotEqual(WfpSplitTunnelProtocol.FireGuardDnsSublayerGuid, WfpDnsLeakGuardProtocol.FireGuardDnsLeakGuardSublayerGuid);
    }

    [Fact]
    public void Coordinator_EngagesIdempotently_UpdatesOnInterfaceOrAppChange_AndFailsClosedWithoutSelfPath()
    {
        var backend = new MockDnsLeakGuardBackend();
        List<uint> physIndices = new() { 27 };
        string? selfExe = @"C:\Program Files\FireGuard\FireGuard.exe";

        using var coord = new WfpDnsLeakGuardCoordinator(
            backend,
            physicalInterfacesProvider: _ => physIndices,
            selfExePathProvider: () => selfExe,
            pathExpander: p => new List<string> { p });

        // 1. Intranet-only tunnel (hasDefaultGwTunnel: false) -> must NOT engage
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: false, isSplitDnsReady: true, 27, null, false));
        Assert.False(coord.IsActive);
        Assert.Equal(0, backend.ApplyCount);

        // 2. Default-GW tunnel connected -> engages
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: true, isSplitDnsReady: true, 27, null, false));
        Assert.True(coord.IsActive);
        Assert.Equal(1, backend.ApplyCount);
        Assert.Equal(new uint[] { 27 }, backend.CurrentSpec!.PhysicalInterfaceIndices);

        // 3. Repeated sync with identical state -> idempotent (zero duplicate BFE transactions)
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: true, isSplitDnsReady: true, 27, null, false));
        Assert.Equal(1, backend.ApplyCount);

        // 4. Secondary physical Ethernet (ifIndex 4) plugged in + BypassApp added -> updates atomically
        physIndices = new List<uint> { 27, 4 };
        var localIp = IPAddress.Parse("192.168.1.17");
        Assert.True(coord.Synchronize(
            true,
            hasDefaultGwTunnel: true,
            isSplitDnsReady: true,
            27,
            localIp,
            includeBypassApps: true,
            bypassAppWin32Paths: new[] { @"C:\Games\Game.exe" }));
        Assert.Equal(2, backend.ApplyCount);
        Assert.Equal(new uint[] { 4, 27 }, backend.CurrentSpec!.PhysicalInterfaceIndices);
        Assert.Contains(@"C:\Games\Game.exe", backend.CurrentSpec.PermittedBypassExePaths);
        Assert.Equal(localIp, backend.CurrentSpec.PhysicalLocalIpv4);

        // 5. Disabling toggle disengages cleanly
        Assert.True(coord.Synchronize(false, hasDefaultGwTunnel: true, isSplitDnsReady: true, 27, localIp, true));
        Assert.False(coord.IsActive);

        // 6. Missing self executable path refuses to install block rules (prevents FireGuard self-block)
        selfExe = null;
        Assert.False(coord.Synchronize(true, hasDefaultGwTunnel: true, isSplitDnsReady: true, 27, null, false));
        Assert.False(coord.IsActive);
    }

    [Fact]
    public async Task TunnelManager_EngagesDnsGuardOnlyForDefaultGatewayTunnel_AndClearsWhenDefaultGatewayDisconnects()
    {
        var runner = new WireGuardServiceTests.MockProcessRunner();
        var flusher = new WireGuardServiceTests.MockDnsCacheFlusher();
        var activeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        runner.ResponseHandler = (_, args, _) =>
        {
            if (args.Contains("query type= service", StringComparison.OrdinalIgnoreCase))
            {
                var sb = new StringBuilder();
                foreach (var iface in activeSet)
                {
                    sb.AppendLine($"SERVICE_NAME: WireGuardTunnel${iface}");
                    sb.AppendLine("        STATE              : 4  RUNNING");
                }
                return new ProcessResult(0, sb.ToString(), string.Empty);
            }
            if (args.StartsWith("query \"WireGuardTunnel$", StringComparison.OrdinalIgnoreCase))
            {
                var m = Regex.Match(args, @"WireGuardTunnel\$([^""]+)");
                return m.Success && activeSet.Contains(m.Groups[1].Value)
                    ? new ProcessResult(0, "STATE : 4 RUNNING", string.Empty)
                    : new ProcessResult(0, "STATE : 1 STOPPED", string.Empty);
            }
            if (args.StartsWith("/installtunnelservice", StringComparison.OrdinalIgnoreCase))
            {
                var m = Regex.Match(args, @"([a-zA-Z0-9_.-]+)\.conf");
                if (m.Success) activeSet.Add(m.Groups[1].Value);
                return new ProcessResult(0, string.Empty, string.Empty);
            }
            if (args.StartsWith("/uninstalltunnelservice", StringComparison.OrdinalIgnoreCase))
            {
                var m = Regex.Match(args, @"/uninstalltunnelservice\s+""?([a-zA-Z0-9_.-]+)""?");
                if (m.Success) activeSet.Remove(m.Groups[1].Value);
                return new ProcessResult(0, string.Empty, string.Empty);
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var wgExe = Path.Combine(_tempDir, "wireguard.exe");
        var wgCli = Path.Combine(_tempDir, "wg.exe");
        File.WriteAllText(wgExe, "dummy");
        File.WriteAllText(wgCli, "dummy");

        var settings = new AppSettings(Path.Combine(_tempDir, "cfg"));
        settings.AddBypassApp(@"C:\Apps\BypassedApp.exe");

        var wg = new WireGuardService(wgExe, wgCli, runner, flusher, Path.Combine(_tempDir, "tunnels"))
        {
            DefaultPollIntervalMs = 5,
            DefaultMaxPollAttempts = 3
        };
        var gwDetector = new MockGatewayDetector();
        var rm = new RouteManager(Path.Combine(_tempDir, "routes.json"), new MockRouteBackend(), gwDetector, autoCleanupOrphaned: false);
        var matcher = new WildcardMatcher(settings.BypassRules);

        var guardBackend = new MockDnsLeakGuardBackend();
        List<uint> physIndices = new() { 27 };
        var guardCoord = new WfpDnsLeakGuardCoordinator(
            guardBackend,
            physicalInterfacesProvider: _ => physIndices,
            selfExePathProvider: () => @"C:\Program Files\FireGuard\FireGuard.exe",
            pathExpander: p => new List<string> { p });

        using var tm = new TunnelManager(wg, rm, settings, matcher, dnsLeakGuardCoordinator: guardCoord)
        {
            DnsListenPort = 0
        };

        const string corpCfg = "[Interface]\nPrivateKey=a\nAddress=192.168.2.25/16\nDNS=172.17.0.10\n[Peer]\nPublicKey=b\nEndpoint=87.107.13.158:33489\nAllowedIPs=172.16.0.0/12\n";
        const string vpnCfg = "[Interface]\nPrivateKey=a\nAddress=192.168.69.109/24\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=2.188.241.187:48069\nAllowedIPs=0.0.0.0/0\n";

        // 1. Connect corporate intranet tunnel only -> guard must remain OFF so domestic internet DNS works
        Assert.True((await tm.ConnectTunnelAsync("mborhani-office", corpCfg)).Success);
        Assert.False(guardCoord.IsActive);

        // 2. Connect default-gateway VPN tunnel -> guard engages and permits BypassedApp.exe
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", vpnCfg)).Success);
        Assert.True(guardCoord.IsActive);
        Assert.Equal(new uint[] { 27 }, guardBackend.CurrentSpec!.PhysicalInterfaceIndices);
        Assert.Contains(@"C:\Apps\BypassedApp.exe", guardBackend.CurrentSpec.PermittedBypassExePaths);

        // 3. Network change where secondary physical adapter (ifIndex 8) comes up without gateway IP changing
        physIndices = new List<uint> { 27, 8 };
        await tm.ReconcileAfterNetworkChangeAsync("Ethernet plugged in");
        Assert.Equal(new uint[] { 8, 27 }, guardBackend.CurrentSpec!.PhysicalInterfaceIndices);

        // 4. Live UI toggle off -> disengages; toggle back on -> re-engages
        settings.BlockDnsLeak = false;
        tm.OnBlockDnsLeakToggled(false);
        Assert.False(guardCoord.IsActive);

        settings.BlockDnsLeak = true;
        tm.OnBlockDnsLeakToggled(true);
        Assert.True(guardCoord.IsActive);

        // 5. Disconnect default-gateway VPN while corporate tunnel stays connected -> guard MUST disengage!
        Assert.True(await tm.DisconnectTunnelAsync("Laptops109"));
        Assert.False(guardCoord.IsActive);
        Assert.Contains("mborhani-office", tm.ActiveTunnels);

        await tm.DisconnectAllAsync();
    }

    [Fact]
    public async Task DnsProxy_LocalLanAndSingleWordHostnames_RouteToPhysicalGatewayWithoutLeakingToPublicDoh()
    {
        var gwDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 27 };
        var rm = new RouteManager(Path.Combine(_tempDir, "lan_routes.json"), new MockRouteBackend(), gwDetector, autoCleanupOrphaned: false);
        rm.DetectPhysicalGateway();
        var matcher = new WildcardMatcher(new[] { "*.ir" });

        using var proxy = new CapturingDnsProxy(matcher, rm);
        var clientEp = new IPEndPoint(IPAddress.Loopback, 51234);

        static byte[] MakeQuery(ushort id, string name)
        {
            var m = new DnsMessage { Id = id };
            m.Questions.Add(new DnsQuestion { Name = name, Type = DnsRecordType.A, RawType = 1 });
            return DnsPacketParser.ToWire(m);
        }

        // 1. "localhost" -> instant 127.0.0.1 static A record, zero upstream queries
        await proxy.HandleQueryAsync(MakeQuery(0x101, "localhost"), clientEp);
        Assert.Empty(proxy.UdpCalls);
        Assert.Single(proxy.Responses);
        Assert.Equal(IPAddress.Loopback, DnsPacketParser.Parse(proxy.Responses[0]).Answers[0].IpAddress);

        // 2. "router.lan", "nas.home.arpa", and single-label "router" -> sent ONLY to 192.168.1.1 (never Shecan/1.1.1.1/DoH)
        proxy.UdpHandler = (dom, _) => DnsPacketParser.BuildARecordResponse(MakeQuery(0, dom), IPAddress.Parse("192.168.1.1"), 60);

        foreach (var (id, host) in new[] { ((ushort)0x102, "router.lan"), ((ushort)0x103, "nas.home.arpa"), ((ushort)0x104, "router") })
        {
            await proxy.HandleQueryAsync(MakeQuery(id, host), clientEp);
        }

        Assert.Equal(3, proxy.UdpCalls.Count);
        Assert.All(proxy.UdpCalls, call => Assert.Equal(new[] { "192.168.1.1" }, call.Servers));
        Assert.Empty(proxy.DohCalls);

        // 3. Even if router times out on private LAN name, MUST NOT leak query to public Google/Cloudflare DoH!
        proxy.UdpHandler = (_, _) => null;
        await proxy.HandleQueryAsync(MakeQuery(0x105, "secret-box.lan"), clientEp);
        Assert.Empty(proxy.DohCalls);
        Assert.Equal(DnsResponseCode.ServFail, DnsPacketParser.Parse(proxy.Responses.Last()).ResponseCode);

        // 4. Single-label corporate hostname while intranet DNS is registered queries corporate DNS + router
        proxy.SetCorporateDns(new[] { "172.17.0.10" }, new[] { "mmid.ir" });
        proxy.UdpHandler = (dom, _) => DnsPacketParser.BuildARecordResponse(MakeQuery(0, dom), IPAddress.Parse("172.17.0.50"), 60);
        await proxy.HandleQueryAsync(MakeQuery(0x106, "fileserver"), clientEp);
        Assert.Equal(new[] { "172.17.0.10", "192.168.1.1" }, proxy.UdpCalls.Last().Servers);
    }

    [Fact]
    public void BrowserDohDetector_AutomaticModeWithPhysicalAutoUpgradeDns_FlagsBypassSkipWithoutCallingItALeak()
    {
        // Without secondary adapter DoH IPs: automatic is compatible
        var cleanAuto = BrowserDohDetector.ParseChromiumLocalStateJson(
            "Brave",
            @"{""dns_over_https"":{""mode"":""automatic""}}",
            Array.Empty<string>());
        Assert.NotNull(cleanAuto);
        Assert.False(cleanAuto!.WillBypassLocalDns);

        // With 1.1.1.1 on Wi-Fi 2: flags bypass-rule skip with accurate non-leak explanation
        var upgradedAuto = BrowserDohDetector.ParseChromiumLocalStateJson(
            "Brave",
            @"{""dns_over_https"":{""mode"":""automatic""}}",
            new[] { "1.1.1.1 on Wi-Fi 2" });
        Assert.NotNull(upgradedAuto);
        Assert.True(upgradedAuto!.WillBypassLocalDns);
        Assert.Equal("automatic-upgraded", upgradedAuto.Mode);
        Assert.Contains("1.1.1.1 on Wi-Fi 2", upgradedAuto.Detail);
        Assert.Contains("not a VPN leak", upgradedAuto.Detail);
        Assert.Contains("*.ir bypass rules", upgradedAuto.Detail);
    }
}
