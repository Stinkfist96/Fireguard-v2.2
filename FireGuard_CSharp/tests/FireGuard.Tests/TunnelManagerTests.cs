using System.IO;
using System.Net;
using FireGuard.Models;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class TunnelManagerTests : IDisposable
{
    private readonly string _testDir;
    private readonly string _configDir;
    private readonly string _profilesDir;
    private readonly string _routesStateFile;
    private readonly string _dummyWireGuardExe;
    private readonly string _dummyWgExe;

    public TunnelManagerTests()
    {
        _testDir = Path.Combine(Path.GetTempPath(), $"tunnel_mgr_test_{Guid.NewGuid():N}");
        _configDir = Path.Combine(_testDir, "config");
        _profilesDir = Path.Combine(_configDir, "profiles");
        _routesStateFile = Path.Combine(_testDir, "routes.json");

        Directory.CreateDirectory(_profilesDir);

        _dummyWireGuardExe = Path.Combine(_testDir, "wireguard.exe");
        File.WriteAllText(_dummyWireGuardExe, "dummy");

        _dummyWgExe = Path.Combine(_testDir, "wg.exe");
        File.WriteAllText(_dummyWgExe, "dummy");
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_testDir))
            {
                Directory.Delete(_testDir, recursive: true);
            }
        }
        catch { }
    }

    private class MockRouteBackend : IRouteBackend
    {
        public List<(IPAddress destination, int prefix, IPAddress gateway, uint? ifIndex, uint metric)> AddedRoutes { get; } = new();
        public List<(IPAddress destination, int prefix, IPAddress? gateway, uint? ifIndex)> DeletedRoutes { get; } = new();

        public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric)
        {
            AddedRoutes.Add((destination, prefixLength, gateway, interfaceIndex, metric));
            return true;
        }

        public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
        {
            DeletedRoutes.Add((destination, prefixLength, gateway, interfaceIndex));
            return true;
        }
    }

    private class MockGatewayDetector : IPhysicalGatewayDetector
    {
        public string? GatewayIp { get; set; } = "192.168.1.1";
        public int? InterfaceIndex { get; set; } = 15;
        public string? InterfaceAlias { get; set; } = "Ethernet";

        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway()
        {
            return (GatewayIp, InterfaceIndex, InterfaceAlias);
        }
    }

    private (TunnelManager manager, MockRouteBackend routeBackend, WireGuardServiceTests.MockProcessRunner runner, WireGuardService wgService, RouteManager rm, AppSettings settings)
        CreateTestManager(HashSet<string>? initialActiveInterfaces = null)
    {
        var runner = new WireGuardServiceTests.MockProcessRunner();
        var flusher = new WireGuardServiceTests.MockDnsCacheFlusher();
        var activeSet = initialActiveInterfaces ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("query type= service", StringComparison.OrdinalIgnoreCase))
            {
                var sb = new System.Text.StringBuilder();
                foreach (var iface in activeSet)
                {
                    sb.AppendLine($"SERVICE_NAME: WireGuardTunnel${iface}");
                    sb.AppendLine("        STATE              : 4  RUNNING");
                }
                return new ProcessResult(0, sb.ToString(), string.Empty);
            }

            if (args.StartsWith("query \"WireGuardTunnel$", StringComparison.OrdinalIgnoreCase))
            {
                var match = System.Text.RegularExpressions.Regex.Match(args, @"WireGuardTunnel\$([^""]+)");
                if (match.Success && activeSet.Contains(match.Groups[1].Value))
                {
                    return new ProcessResult(0, "STATE : 4 RUNNING", string.Empty);
                }
                return new ProcessResult(0, "STATE : 1 STOPPED", string.Empty);
            }

            if (args.StartsWith("/installtunnelservice", StringComparison.OrdinalIgnoreCase))
            {
                var match = System.Text.RegularExpressions.Regex.Match(args, @"([a-zA-Z0-9_.-]+)\.conf");
                if (match.Success)
                {
                    activeSet.Add(match.Groups[1].Value);
                }
                return new ProcessResult(0, string.Empty, string.Empty);
            }

            if (args.StartsWith("/uninstalltunnelservice", StringComparison.OrdinalIgnoreCase))
            {
                var match = System.Text.RegularExpressions.Regex.Match(args, @"/uninstalltunnelservice\s+""?([a-zA-Z0-9_.-]+)""?");
                if (match.Success)
                {
                    activeSet.Remove(match.Groups[1].Value);
                }
                return new ProcessResult(0, string.Empty, string.Empty);
            }

            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var routeBackend = new MockRouteBackend();
        var gatewayDetector = new MockGatewayDetector();
        var routeManager = new RouteManager(_routesStateFile, routeBackend, gatewayDetector, autoCleanupOrphaned: false);
        routeManager.DetectPhysicalGateway();

        var settings = new AppSettings(_configDir);
        settings.SplitTunnelEnabled = true;

        var matcher = new WildcardMatcher();
        matcher.SetRules(settings.BypassRules);

        var wgService = new WireGuardService(
            _dummyWireGuardExe,
            _dummyWgExe,
            runner,
            flusher,
            Path.Combine(_testDir, "tunnels")
        )
        {
            DefaultPollIntervalMs = 10,
            DefaultMaxPollAttempts = 3
        };

        var manager = new TunnelManager(wgService, routeManager, settings, matcher)
        {
            EndpointResolver = (ep) =>
            {
                if (ep.Equals("vpn.example.com", StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult(new List<string> { "198.51.100.25" });
                }
                if (IPAddress.TryParse(ep, out _))
                {
                    return Task.FromResult(new List<string> { ep });
                }
                return Task.FromResult(new List<string>());
            }
        };

        return (manager, routeBackend, runner, wgService, routeManager, settings);
    }

    [Fact]
    public async Task ConnectTunnelAsync_DefaultGateway_LocksEndpointsAndStartsTunnel()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager();

        var configText =
            "[Interface]\n" +
            "PrivateKey = priv_key_1\n" +
            "Address = 10.0.0.2/24\n" +
            "DNS = 1.1.1.1\n" +
            "[Peer]\n" +
            "PublicKey = pub_key_1\n" +
            "Endpoint = 203.0.113.5:51820\n" +
            "AllowedIPs = 0.0.0.0/0\n" +
            "\n" +
            "[Peer]\n" +
            "PublicKey = pub_key_2\n" +
            "Endpoint = vpn.example.com:51820\n" +
            "AllowedIPs = 10.0.0.0/8\n";

        var (success, msg) = await manager.ConnectTunnelAsync("my_gw_tunnel", configText);

        Assert.True(success);
        Assert.Equal("Connected", msg);

        // 1. Verify Endpoint Route Locking: /32 bypass host routes injected before tunnel
        Assert.True(manager.TunnelEndpointRoutes.ContainsKey("my_gw_tunnel"));
        var injectedEps = manager.TunnelEndpointRoutes["my_gw_tunnel"];
        Assert.Contains("203.0.113.5", injectedEps);
        Assert.Contains("198.51.100.25", injectedEps);

        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.ToString() == "203.0.113.5" && r.prefix == 32);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.ToString() == "198.51.100.25" && r.prefix == 32);

        // 2. Verify Active Tunnels
        Assert.Contains("my_gw_tunnel", manager.ActiveTunnels);
        Assert.Contains("my_gw_tunnel", settings.LastActiveProfiles);

        // 3. Verify DNS Proxy initialized
        Assert.NotNull(manager.DnsProxy);
        Assert.True(manager.DnsProxy.IsRunning);

        manager.Dispose();
    }

    [Fact]
    public async Task ConnectTunnelAsync_IntranetConfig_RegistersCorporateDns()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager();

        var configText =
            "[Interface]\n" +
            "PrivateKey = priv_corp\n" +
            "Address = 172.16.0.2/24\n" +
            "DNS = 172.17.0.10, mmid.ir, intranet.local\n" +
            "[Peer]\n" +
            "PublicKey = pub_corp\n" +
            "Endpoint = 198.51.100.99:51820\n" +
            "AllowedIPs = 172.16.0.0/12\n";

        var (success, msg) = await manager.ConnectTunnelAsync("corp_tunnel", configText);

        Assert.True(success);
        Assert.Contains("corp_tunnel", manager.ActiveTunnels);

        // Corporate DNS registered in DnsProxy
        Assert.NotNull(manager.DnsProxy);
        Assert.Contains("172.17.0.10", manager.DnsProxy.CorporateDnsList);
        Assert.Contains("mmid.ir", manager.DnsProxy.CorporateDomains);
        Assert.Contains("intranet.local", manager.DnsProxy.CorporateDomains);

        manager.Dispose();
    }

    [Fact]
    public async Task ConnectTunnelAsync_AlreadyActiveOnSystem_AttachesSeamlessly()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) =
            CreateTestManager(initialActiveInterfaces: new HashSet<string> { "already_running" });

        var configText =
            "[Interface]\n" +
            "PrivateKey = aaaa\n" +
            "Address = 10.0.0.5/24\n" +
            "[Peer]\n" +
            "PublicKey = bbbb\n" +
            "Endpoint = 198.51.100.77:51820\n" +
            "AllowedIPs = 0.0.0.0/0\n";

        var (success, msg) = await manager.ConnectTunnelAsync("already_running", configText);

        Assert.True(success);
        Assert.Equal("Connected (Attached)", msg);

        // Does NOT execute /installtunnelservice
        Assert.DoesNotContain(runner.ExecutedCommands, c => c.Arguments.Contains("/installtunnelservice"));

        // But attaches endpoint bypass routes and DNS
        Assert.Contains("already_running", manager.ActiveTunnels);
        Assert.Contains("198.51.100.77", manager.TunnelEndpointRoutes["already_running"]);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.ToString() == "198.51.100.77" && r.prefix == 32);

        manager.Dispose();
    }

    [Fact]
    public async Task DisconnectTunnel_MultipleTunnels_PreservesRemainingTunnelAndDnsProxy()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager();

        var corpConfig =
            "[Interface]\n" +
            "PrivateKey = corp\n" +
            "DNS = 172.17.0.10, mmid.ir\n" +
            "[Peer]\n" +
            "PublicKey = p1\n" +
            "Endpoint = 198.51.100.10:51820\n" +
            "AllowedIPs = 172.16.0.0/12\n";

        var gwConfig =
            "[Interface]\n" +
            "PrivateKey = gw\n" +
            "DNS = 1.1.1.1\n" +
            "[Peer]\n" +
            "PublicKey = p2\n" +
            "Endpoint = 203.0.113.10:51820\n" +
            "AllowedIPs = 0.0.0.0/0\n";

        await manager.ConnectTunnelAsync("corp", corpConfig);
        await manager.ConnectTunnelAsync("gw", gwConfig);

        Assert.Equal(2, manager.ActiveTunnels.Count);
        Assert.Contains("corp", manager.ActiveTunnels);
        Assert.Contains("gw", manager.ActiveTunnels);
        Assert.NotNull(manager.DnsProxy);

        // Disconnect gw tunnel ONLY
        var disconnected = manager.DisconnectTunnel("gw");
        Assert.True(disconnected);

        // Verify gw tunnel was stopped and removed, but corp tunnel is STILL active!
        Assert.DoesNotContain("gw", manager.ActiveTunnels);
        Assert.Contains("corp", manager.ActiveTunnels);

        // gw endpoint route was removed
        Assert.Contains(routeBackend.DeletedRoutes, r => r.destination.ToString() == "203.0.113.10");

        // DnsProxy is STILL running because corp tunnel is still active!
        Assert.NotNull(manager.DnsProxy);
        Assert.True(manager.DnsProxy.IsRunning);
        Assert.Contains("172.17.0.10", manager.DnsProxy.CorporateDnsList);

        // Now disconnect corp tunnel as well (last tunnel)
        manager.DisconnectTunnel("corp");

        Assert.Empty(manager.ActiveTunnels);
        // All tunnels disconnected -> DnsProxy stopped and set to null!
        Assert.Null(manager.DnsProxy);

        manager.Dispose();
    }

    [Fact]
    public async Task DisconnectTunnel_SharedEndpointRoute_DoesNotDeleteIfStillUsed()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager();

        // Both tunnels point to same server endpoint IP 198.51.100.50
        var config1 =
            "[Interface]\nPrivateKey=a\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.50:51820\nAllowedIPs=10.0.0.0/24\n";
        var config2 =
            "[Interface]\nPrivateKey=c\n[Peer]\nPublicKey=d\nEndpoint=198.51.100.50:51820\nAllowedIPs=10.1.0.0/24\n";

        await manager.ConnectTunnelAsync("tun1", config1);
        await manager.ConnectTunnelAsync("tun2", config2);

        // Disconnect tun1
        manager.DisconnectTunnel("tun1");

        // The shared route 198.51.100.50 should NOT have been deleted yet because tun2 still uses it!
        Assert.DoesNotContain(routeBackend.DeletedRoutes, r => r.destination.ToString() == "198.51.100.50");

        // Now disconnect tun2
        manager.DisconnectTunnel("tun2");

        // Now it should be deleted
        Assert.Contains(routeBackend.DeletedRoutes, r => r.destination.ToString() == "198.51.100.50");

        manager.Dispose();
    }

    [Fact]
    public async Task ConnectTunnelAsync_ServiceFails_RollsBackEndpointRoutesAndDns()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager();

        // Make StartTunnel fail
        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("/installtunnelservice"))
            {
                return new ProcessResult(1, string.Empty, "Installation failed");
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var configText =
            "[Interface]\nPrivateKey=a\nDNS=172.17.0.1\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.33:51820\nAllowedIPs=172.16.0.0/16\n";

        var (success, msg) = await manager.ConnectTunnelAsync("failing_tunnel", configText);

        Assert.False(success);
        Assert.Contains("Installation failed", msg);

        // Injected endpoint route was rolled back / deleted
        Assert.Contains(routeBackend.DeletedRoutes, r => r.destination.ToString() == "198.51.100.33");
        Assert.DoesNotContain("failing_tunnel", manager.ActiveTunnels);
        Assert.Null(manager.DnsProxy);

        manager.Dispose();
    }

    [Fact]
    public async Task GeoIpCidrs_InjectsNationalCidrsWhenEnabled()
    {
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager();

        settings.BypassIranCidrs = true;
        manager.GeoIpCidrLoader = () => Task.FromResult(new List<string>
        {
            "2.144.0.0/14",
            "5.56.0.0/14"
        });

        int injected = await manager.InjectGeoIpCidrsAsync();

        Assert.Equal(2, injected);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.ToString() == "2.144.0.0" && r.prefix == 14);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.ToString() == "5.56.0.0" && r.prefix == 14);

        manager.Dispose();
    }

    [Fact]
    public async Task StatusPoller_ExternalDisconnect_CleansUpRoutesAndDns()
    {
        var activeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ext_tun" };
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager(activeSet);

        var configText =
            "[Interface]\nPrivateKey=a\nDNS=172.17.0.1\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.44:51820\nAllowedIPs=172.16.0.0/16\n";

        // Connect tunnel
        await manager.ConnectTunnelAsync("ext_tun", configText);
        Assert.Contains("ext_tun", manager.ActiveTunnels);
        Assert.NotNull(manager.DnsProxy);

        // Start poller with fast 20ms interval
        manager.StartStatusPoller(intervalMs: 20);

        // Simulate external tunnel shutdown by removing from activeSet
        activeSet.Remove("ext_tun");

        // Wait a short moment for poller tick to run
        await Task.Delay(100);
        manager.StopStatusPoller();

        // Verifies tunnel removed from ActiveTunnels
        Assert.DoesNotContain("ext_tun", manager.ActiveTunnels);
        // Endpoint route removed
        Assert.Contains(routeBackend.DeletedRoutes, r => r.destination.ToString() == "198.51.100.44");
        // DnsProxy stopped
        Assert.Null(manager.DnsProxy);

        manager.Dispose();
    }

    [Fact]
    public async Task StatusPoller_AutoAttachesRunningTunnelsWithProfiles()
    {
        var activeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "discovered_tun" };
        var (manager, routeBackend, runner, wgService, routeManager, settings) = CreateTestManager(activeSet);

        // Save a profile in settings matching discovered_tun
        var profileConfig =
            "[Interface]\nPrivateKey=disc\nAddress=10.0.0.9/24\n[Peer]\nPublicKey=disc_peer\nEndpoint=198.51.100.88:51820\nAllowedIPs=0.0.0.0/0\n";
        settings.SaveProfile("discovered_tun", profileConfig);

        var statusUpdatedTunnels = new List<string>();
        manager.TunnelStatusUpdated += (name, status) =>
        {
            statusUpdatedTunnels.Add(name);
        };

        // Start poller
        manager.StartStatusPoller(intervalMs: 20);

        // Wait for poller to auto-attach
        await Task.Delay(120);
        manager.StopStatusPoller();

        // Verifies auto-attached
        Assert.Contains("discovered_tun", manager.ActiveTunnels);
        Assert.True(manager.TunnelEndpointRoutes.ContainsKey("discovered_tun"));
        Assert.Contains("198.51.100.88", manager.TunnelEndpointRoutes["discovered_tun"]);
        Assert.Contains(statusUpdatedTunnels, t => t == "discovered_tun");

        manager.Dispose();
    }

    [Fact]
    public async Task ResolveEndpointIpsAsync_WithPort_StripsPortAndResolves()
    {
        var (manager, _, _, _, _, _) = CreateTestManager();

        // 1. Direct IPv4 with port
        var direct = await manager.ResolveEndpointIpsAsync("198.51.100.99:51820");
        Assert.Single(direct);
        Assert.Equal("198.51.100.99", direct[0]);

        // 2. Hostname with port
        var domain = await manager.ResolveEndpointIpsAsync("vpn.example.com:51820");
        Assert.Single(domain);
        Assert.Equal("198.51.100.25", domain[0]);

        manager.Dispose();
    }

    [Fact]
    public async Task ConnectTunnelAsync_PrivateEndpoint_InjectsBypassRouteWithAllowPrivate()
    {
        var (manager, routeBackend, _, _, _, _) = CreateTestManager();

        // Private IP endpoint (e.g. corporate lab WireGuard peer at 10.200.0.5)
        var configText =
            "[Interface]\nPrivateKey=priv\nDNS=10.200.0.1\n[Peer]\nPublicKey=pub\nEndpoint=10.200.0.5:51820\nAllowedIPs=10.200.0.0/16\n";

        var (success, _) = await manager.ConnectTunnelAsync("private_lab", configText);

        Assert.True(success);
        Assert.Contains("private_lab", manager.ActiveTunnels);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.ToString() == "10.200.0.5" && r.prefix == 32);

        manager.Dispose();
    }

    [Fact]
    public async Task DisconnectTunnelAsync_AsynchronouslyDisconnectsTargetTunnel()
    {
        var (manager, routeBackend, runner, _, _, settings) = CreateTestManager();

        var config1 = "[Interface]\nPrivateKey=a\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.11:51820\nAllowedIPs=10.0.0.0/24\n";
        var config2 = "[Interface]\nPrivateKey=c\n[Peer]\nPublicKey=d\nEndpoint=198.51.100.22:51820\nAllowedIPs=10.1.0.0/24\n";

        await manager.ConnectTunnelAsync("t1", config1);
        await manager.ConnectTunnelAsync("t2", config2);

        var ok = await manager.DisconnectTunnelAsync("t1");

        Assert.True(ok);
        Assert.DoesNotContain("t1", manager.ActiveTunnels);
        Assert.Contains("t2", manager.ActiveTunnels);
        Assert.Contains(routeBackend.DeletedRoutes, r => r.destination.ToString() == "198.51.100.11");

        manager.Dispose();
    }

    [Fact]
    public async Task DisconnectAllAsync_DisconnectsAllTunnelsAndCleansRoutes()
    {
        var (manager, routeBackend, _, _, _, settings) = CreateTestManager();

        var config1 = "[Interface]\nPrivateKey=a\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.11:51820\nAllowedIPs=10.0.0.0/24\n";
        var config2 = "[Interface]\nPrivateKey=c\n[Peer]\nPublicKey=d\nEndpoint=198.51.100.22:51820\nAllowedIPs=10.1.0.0/24\n";

        await manager.ConnectTunnelAsync("t1", config1);
        await manager.ConnectTunnelAsync("t2", config2);

        await manager.DisconnectAllAsync();

        Assert.Empty(manager.ActiveTunnels);
        Assert.Null(manager.DnsProxy);
        Assert.Empty(settings.LastActiveProfiles);

        manager.Dispose();
    }

    [Fact]
    public void AppSettings_GetProfileContent_SupportsSanitizedNames()
    {
        var settings = new AppSettings(_configDir);
        settings.SaveProfile("my home vpn", "[Interface]\nPrivateKey=test\n");

        // Disk has my_home_vpn.conf, but querying with original name "my home vpn" works
        var content = settings.GetProfileContent("my home vpn");
        Assert.Contains("PrivateKey=test", content);

        var deleted = settings.DeleteProfile("my home vpn");
        Assert.True(deleted);

        var afterDelete = settings.GetProfileContent("my home vpn");
        Assert.Empty(afterDelete);
    }

    [Fact]
    public async Task InjectGeoIpCidrsAsync_LoadsFromEmbeddedResource_WhenNoDiskFile()
    {
        var (manager, routeBackend, _, _, _, _) = CreateTestManager();

        var count = await manager.InjectGeoIpCidrsAsync();
        Assert.True(count > 0, "Expected Iranian national CIDR routes to be loaded and injected");
        Assert.True(routeBackend.AddedRoutes.Count >= count);

        manager.Dispose();
    }

    [Fact]
    public async Task LoadEmbeddedIranCidrsAsync_ReturnsSubnetsFromAssemblyManifest()
    {
        var cidrs = await TunnelManager.LoadEmbeddedIranCidrsAsync();
        Assert.NotNull(cidrs);
        Assert.Equal(249, cidrs.Count);
        Assert.Contains(cidrs, c => c.StartsWith("2.144."));
        Assert.Contains(cidrs, c => c.StartsWith("5.200."));
    }

    [Fact]
    public async Task ConnectTunnel_WhenBlockIpv6LeakTrue_AppliesLeakProtection()
    {
        var (manager, routeBackend, _, _, _, settings) = CreateTestManager();
        settings.BlockIpv6Leak = true;

        var cfg = "[Interface]\nPrivateKey = aaaa\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = bbbb\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n";
        var (success, _) = await manager.ConnectTunnelAsync("leak-test", cfg);

        Assert.True(success);
        Assert.True(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.Equals(IPAddress.Parse("2000::")) && r.prefix == 3);
        Assert.NotNull(manager.DnsProxy);
        Assert.True(manager.DnsProxy.BlockIpv6Leak);

        manager.Dispose();
    }

    [Fact]
    public async Task ApplyIpv6LeakProtection_And_RemoveIpv6LeakProtection_TogglesRoutesAndProxy()
    {
        var (manager, routeBackend, _, _, _, settings) = CreateTestManager();
        settings.BlockIpv6Leak = true;

        var cfg = "[Interface]\nPrivateKey = aaaa\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = bbbb\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n";
        await manager.ConnectTunnelAsync("toggle-test", cfg);

        Assert.True(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.True(manager.DnsProxy!.BlockIpv6Leak);

        // Remove
        manager.RemoveIpv6LeakProtection();
        Assert.False(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.False(manager.DnsProxy.BlockIpv6Leak);
        Assert.Contains(routeBackend.DeletedRoutes, r => r.destination.Equals(IPAddress.Parse("2000::")) && r.prefix == 3);

        // Re-apply
        manager.ApplyIpv6LeakProtection();
        Assert.True(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.True(manager.DnsProxy.BlockIpv6Leak);

        manager.Dispose();
    }

    [Fact]
    public async Task AttachRunningTunnel_WhenBlockIpv6LeakTrue_AppliesLeakProtection()
    {
        var activeSet = new HashSet<string> { "attached-test" };
        var (manager, routeBackend, _, _, _, settings) = CreateTestManager(activeSet);
        settings.BlockIpv6Leak = true;

        var cfg = "[Interface]\nPrivateKey = aaaa\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = bbbb\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n";
        await manager.AttachRunningTunnelAsync("attached-test", cfg);

        Assert.True(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.Contains(routeBackend.AddedRoutes, r => r.destination.Equals(IPAddress.Parse("2000::")) && r.prefix == 3);
        Assert.NotNull(manager.DnsProxy);
        Assert.True(manager.DnsProxy.BlockIpv6Leak);

        manager.Dispose();
    }

    [Fact]
    public async Task DisconnectTunnel_WhenLastTunnelStops_DeactivatesIpv6ShieldAndLogs()
    {
        var (manager, routeBackend, _, _, _, settings) = CreateTestManager();
        settings.BlockIpv6Leak = true;

        var logs = new List<string>();
        manager.LogMessage += (src, msg) => logs.Add($"[{src}] {msg}");

        var cfg = "[Interface]\nPrivateKey = aaaa\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = bbbb\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n";
        await manager.ConnectTunnelAsync("dc-test", cfg);

        Assert.True(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.Contains(logs, l => l.Contains("IPv6 Leak Protection (Anti-Fingerprint Shield) ACTIVE"));

        await manager.DisconnectTunnelAsync("dc-test");

        Assert.False(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.Contains(logs, l => l.Contains("IPv6 Leak Protection deactivated"));

        manager.Dispose();
    }

    [Fact]
    public async Task DisconnectAll_DeactivatesIpv6ShieldAndLogs()
    {
        var (manager, routeBackend, _, _, _, settings) = CreateTestManager();
        settings.BlockIpv6Leak = true;

        var logs = new List<string>();
        manager.LogMessage += (src, msg) => logs.Add($"[{src}] {msg}");

        var cfg = "[Interface]\nPrivateKey = aaaa\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = bbbb\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n";
        await manager.ConnectTunnelAsync("dc-all-test", cfg);

        Assert.True(manager.RouteManager.IsIpv6LeakProtectionActive);

        await manager.DisconnectAllAsync();

        Assert.False(manager.RouteManager.IsIpv6LeakProtectionActive);
        Assert.Contains(logs, l => l.Contains("IPv6 Leak Protection deactivated"));

        manager.Dispose();
    }
}
