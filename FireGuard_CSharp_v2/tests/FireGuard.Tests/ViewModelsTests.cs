using System.IO;
using System.Net;
using FireGuard.Models;
using FireGuard.Services;
using FireGuard.ViewModels;
using Xunit;

namespace FireGuard.Tests;

public class ViewModelsTests : IDisposable
{
    private readonly string _testDir;
    private readonly AppSettings _settings;
    private readonly WireGuardService _wgService;
    private readonly RouteManager _routeManager;
    private readonly WildcardMatcher _matcher;
    private readonly TunnelManager _tunnelManager;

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
        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway()
            => ("192.168.1.1", 15, "Ethernet");
    }

    public ViewModelsTests()
    {
        _testDir = Path.Combine(Path.GetTempPath(), "FireGuard_VMTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_testDir);

        _settings = new AppSettings(_testDir);
        _wgService = new WireGuardService();
        _routeManager = new RouteManager(Path.Combine(_testDir, "routes.json"), new MockRouteBackend(), new MockGatewayDetector(), autoCleanupOrphaned: false);
        _matcher = new WildcardMatcher();
        _matcher.SetRules(_settings.BypassRules);

        _tunnelManager = new TunnelManager(
            _wgService,
            _routeManager,
            _settings,
            _matcher)
        {
            DnsListenPort = 0
        };
    }

    public void Dispose()
    {
        try
        {
            _tunnelManager.Dispose();
            if (Directory.Exists(_testDir))
            {
                Directory.Delete(_testDir, true);
            }
        }
        catch
        {
        }
    }

    #region RelayCommand Tests

    [Fact]
    public void RelayCommand_ExecutesAction()
    {
        var executed = false;
        var cmd = new RelayCommand(() => executed = true);

        Assert.True(cmd.CanExecute(null));
        cmd.Execute(null);
        Assert.True(executed);
    }

    [Fact]
    public void RelayCommandGeneric_ExecutesWithParameter()
    {
        string? result = null;
        var cmd = new RelayCommand<string>(param => result = param);

        cmd.Execute("hello");
        Assert.Equal("hello", result);
    }

    [Fact]
    public async Task AsyncRelayCommand_TracksExecution()
    {
        var tcs = new TaskCompletionSource<bool>();
        var cmd = new AsyncRelayCommand(async () =>
        {
            await tcs.Task;
        });

        Assert.True(cmd.CanExecute(null));
        cmd.Execute(null);

        Assert.True(cmd.IsExecuting);
        Assert.False(cmd.CanExecute(null)); // Reentrancy prevented

        tcs.SetResult(true);
        await Task.Delay(50);

        Assert.False(cmd.IsExecuting);
        Assert.True(cmd.CanExecute(null));
    }

    #endregion

    #region TunnelItemViewModel Tests

    [Fact]
    public void TunnelItemViewModel_ParsesConfigProperly()
    {
        var config = @"[Interface]
PrivateKey = aaaaaaaa=
Address = 10.0.0.2/32, fd00::2/128
DNS = 1.1.1.1, 8.8.8.8
ListenPort = 51820

[Peer]
PublicKey = bbbbbbbb=
PresharedKey = cccccccc=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 1.2.3.4:51820
PersistentKeepalive = 25
";
        var vm = new TunnelItemViewModel("test-tunnel", config);

        Assert.Equal("test-tunnel", vm.Name);
        Assert.Equal("10.0.0.2/32, fd00::2/128", vm.Addresses);
        Assert.Equal("1.1.1.1, 8.8.8.8", vm.DnsServers);
        Assert.Equal("51820", vm.ListenPort);
        Assert.Equal("bbbbbbbb=", vm.PeerPublicKey);
        Assert.Equal("(hidden)", vm.PresharedKey);
        Assert.Equal("0.0.0.0/0, ::/0", vm.AllowedIps);
        Assert.Equal("1.2.3.4:51820", vm.Endpoint);
        Assert.Equal("every 25 s", vm.PersistentKeepalive);
        Assert.False(vm.IsActive);
        Assert.Equal("Inactive", vm.StatusText);
        Assert.Contains("dot_inactive.png", vm.StatusBadgeUri);

        vm.IsActive = true;
        Assert.True(vm.IsActive);
        Assert.Equal("Active", vm.StatusText);
        Assert.Contains("dot_active.png", vm.StatusBadgeUri);
    }

    [Fact]
    public void TunnelItemViewModel_UpdateLiveMetrics_UpdatesValues()
    {
        var vm = new TunnelItemViewModel("test-tunnel");
        var status = new TunnelLiveStatus
        {
            ListenPort = "51820",
            LatestHandshake = "5 seconds ago",
            TransferRx = "1.2 MiB",
            TransferTx = "3.4 MiB",
            Endpoint = "93.184.216.34:51820"
        };

        vm.UpdateLiveMetrics(status);

        Assert.Equal("51820", vm.ListenPort);
        Assert.Equal("5 seconds ago", vm.LatestHandshake);
        Assert.Contains("1.2 MiB received", vm.Transfer);
        Assert.Contains("3.4 MiB sent", vm.Transfer);
        Assert.Equal("93.184.216.34:51820", vm.Endpoint);
    }

    [Fact]
    public void TunnelItemViewModel_FormatBytes_CalculatesCorrectUnits()
    {
        Assert.Equal("500 B", TunnelItemViewModel.FormatBytes(500));
        Assert.Equal("1.00 KiB", TunnelItemViewModel.FormatBytes(1024));
        Assert.Equal("1.50 MiB", TunnelItemViewModel.FormatBytes((long)(1.5 * 1024 * 1024)));
        Assert.Equal("2.00 GiB", TunnelItemViewModel.FormatBytes(2L * 1024 * 1024 * 1024));
    }

    #endregion

    #region BypassViewModel Tests

    [Fact]
    public void BypassViewModel_AddAndRemoveRules_UpdatesSettingsAndMatcher()
    {
        var vm = new BypassViewModel(_settings, _matcher, _tunnelManager);

        Assert.True(vm.RuleCount > 0);

        vm.NewRuleText = "test-bank.ir";
        vm.AddRuleCommand.Execute(null);

        Assert.Contains("test-bank.ir", vm.Rules);
        Assert.Contains("test-bank.ir", _settings.BypassRules);
        Assert.True(_matcher.IsBypassed("test-bank.ir").IsMatch);

        // Delete rule
        vm.DeleteRuleCommand.Execute("test-bank.ir");
        Assert.DoesNotContain("test-bank.ir", vm.Rules);
        Assert.DoesNotContain("test-bank.ir", _settings.BypassRules);

        // Reset to defaults
        vm.ResetToDefaultsCommand.Execute(null);
        Assert.Equal(AppSettings.DefaultBypassRules.Length, vm.Rules.Count);
    }

    [Fact]
    public void BypassViewModel_Toggles_PersistCorrectly()
    {
        var vm = new BypassViewModel(_settings, _matcher, _tunnelManager);

        vm.SplitTunnelEnabled = false;
        Assert.False(_settings.SplitTunnelEnabled);

        vm.SplitTunnelEnabled = true;
        Assert.True(_settings.SplitTunnelEnabled);

        vm.BypassIranCidrs = true;
        Assert.True(_settings.BypassIranCidrs);

        Assert.True(vm.BlockIpv6Leak);
        var propChanged = false;
        vm.PropertyChanged += (s, e) =>
        {
            if (e.PropertyName == nameof(vm.BlockIpv6Leak))
                propChanged = true;
        };

        vm.BlockIpv6Leak = false;
        Assert.True(propChanged);
        Assert.False(vm.BlockIpv6Leak);
        Assert.False(_settings.BlockIpv6Leak);

        vm.BlockIpv6Leak = true;
        Assert.True(vm.BlockIpv6Leak);
        Assert.True(_settings.BlockIpv6Leak);
    }

    [Fact]
    public async Task BypassViewModel_BlockIpv6Leak_WhenToggledFalseWithZeroTunnels_CleansUpResidualRoute()
    {
        var vm = new BypassViewModel(_settings, _matcher, _tunnelManager);
        _routeManager.AddIpv6LeakProtection();
        Assert.True(_routeManager.IsIpv6LeakProtectionActive);

        vm.BlockIpv6Leak = false;

        // Wait for background Task.Run to complete with timeout
        for (int i = 0; i < 50 && _routeManager.IsIpv6LeakProtectionActive; i++)
        {
            await Task.Delay(20);
        }

        Assert.False(_routeManager.IsIpv6LeakProtectionActive);
    }

    #endregion

    #region ActiveRoutesViewModel Tests

    [Fact]
    public void ActiveRoutesViewModel_RefreshAndClear_OperatesNormally()
    {
        var vm = new ActiveRoutesViewModel(_routeManager);
        Assert.NotNull(vm.Routes);

        vm.RefreshCommand.Execute(null);
        vm.ClearAllRoutesCommand.Execute(null);

        Assert.Equal(0, vm.RouteCount);
    }

    #endregion

    #region SimulatorViewModel Tests

    [Fact]
    public async Task SimulatorViewModel_TestsDomainMatching()
    {
        var vm = new SimulatorViewModel(_matcher, _routeManager);

        vm.TargetInput = "varzesh3.ir";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✔ BYPASS MODE]", vm.ResultsText);
        Assert.Contains("*.ir", vm.ResultsText);

        vm.TargetInput = "unmatched-foreign-site.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✈ TUNNELED MODE]", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_TestsIpv6Target_ShieldsAndBlocks()
    {
        var vm = new SimulatorViewModel(_matcher, _routeManager, _settings);

        vm.TargetInput = "2001:4860:4860::8888";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [🛡 BLOCKED / SHIELDED]", vm.ResultsText);
        Assert.Contains("IPv6 Leak Protection (Anti-Fingerprint Shield) is ACTIVE!", vm.ResultsText);
        Assert.Contains("2000::/3", vm.ResultsText);
        Assert.Contains("[ENABLED] Real IP shielded", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_TestsIpv6Target_WhenDisabled_ShowsWarning()
    {
        _settings.BlockIpv6Leak = false;
        var vm = new SimulatorViewModel(_matcher, _routeManager, _settings);

        vm.TargetInput = "2001:4860:4860::8888";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [⚠ DIRECT PHYSICAL - LEAK WARNING]", vm.ResultsText);
        Assert.Contains("IPv6 Leak Protection is DISABLED", vm.ResultsText);
        Assert.Contains("[DISABLED] Non-tunnel IPv6 traffic permitted", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_TestsIpv6CidrTarget_ShieldsAndBlocks()
    {
        var vm = new SimulatorViewModel(_matcher, _routeManager, _settings);

        vm.TargetInput = "2001:db8::/32";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [🛡 BLOCKED / SHIELDED]", vm.ResultsText);
        Assert.Contains("2000::/3", vm.ResultsText);
        Assert.Contains("[ENABLED] Real IP shielded", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_TestsDualStackTarget_WhenShieldActive_ShieldsIpv6()
    {
        _settings.BlockIpv6Leak = true;
        var vm = new SimulatorViewModel(_matcher, _routeManager, _settings)
        {
            HostResolver = host => Task.FromResult(new[]
            {
                System.Net.IPAddress.Parse("142.250.190.46"),
                System.Net.IPAddress.Parse("2a00:1450:4001:828::200e")
            })
        };

        vm.TargetInput = "google.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✈ TUNNELED MODE]", vm.ResultsText);
        Assert.Contains("SHIELDED - AAAA Suppressed / 2000::/3 Blackhole", vm.ResultsText);
        Assert.Contains("[ENABLED] Real IP shielded", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_TestsDualStackTarget_WhenShieldDisabled_WarnsLeak()
    {
        _settings.BlockIpv6Leak = false;
        var vm = new SimulatorViewModel(_matcher, _routeManager, _settings)
        {
            HostResolver = host => Task.FromResult(new[]
            {
                System.Net.IPAddress.Parse("142.250.190.46"),
                System.Net.IPAddress.Parse("2a00:1450:4001:828::200e")
            })
        };

        vm.TargetInput = "google.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✈ TUNNELED MODE]", vm.ResultsText);
        Assert.Contains("WARNING : ⚠ Dual-stack site! IPv6 will leak directly via physical adapter!", vm.ResultsText);
        Assert.Contains("ACTIVE - Direct Physical Route", vm.ResultsText);
        Assert.Contains("[DISABLED] Non-tunnel IPv6 traffic permitted", vm.ResultsText);
    }

    private TunnelManager CreateConnectedTestTunnelManager(out RouteManager rm, out AppSettings settings, out WildcardMatcher matcher, bool splitTunnelEnabled = true)
    {
        var dir = Path.Combine(_testDir, "sim_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var runner = new WireGuardServiceTests.MockProcessRunner();
        var flusher = new WireGuardServiceTests.MockDnsCacheFlusher();
        var activeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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
                var m = System.Text.RegularExpressions.Regex.Match(args, @"WireGuardTunnel\$([^""]+)");
                return m.Success && activeSet.Contains(m.Groups[1].Value)
                    ? new ProcessResult(0, "STATE : 4 RUNNING", string.Empty)
                    : new ProcessResult(0, "STATE : 1 STOPPED", string.Empty);
            }
            if (args.StartsWith("/installtunnelservice", StringComparison.OrdinalIgnoreCase))
            {
                var m = System.Text.RegularExpressions.Regex.Match(args, @"([a-zA-Z0-9_.-]+)\.conf");
                if (m.Success) activeSet.Add(m.Groups[1].Value);
                return new ProcessResult(0, string.Empty, string.Empty);
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var dummyWg = Path.Combine(dir, "wireguard.exe");
        var dummyWgCli = Path.Combine(dir, "wg.exe");
        File.WriteAllText(dummyWg, "dummy");
        File.WriteAllText(dummyWgCli, "dummy");

        rm = new RouteManager(Path.Combine(dir, "routes.json"), new MockRouteBackend(), new MockGatewayDetector(), autoCleanupOrphaned: false);
        rm.DetectPhysicalGateway();
        settings = new AppSettings(dir) { SplitTunnelEnabled = splitTunnelEnabled };
        matcher = new WildcardMatcher(settings.BypassRules);
        var wg = new WireGuardService(dummyWg, dummyWgCli, runner, flusher, Path.Combine(dir, "tunnels"))
        {
            DefaultPollIntervalMs = 10,
            DefaultMaxPollAttempts = 3
        };

        return new TunnelManager(wg, rm, settings, matcher) { DnsListenPort = 0 };
    }

    [Fact]
    public async Task SimulatorViewModel_LiveConnected_WhenKernelRoutesBypassedDomainIntoVpn_ReportsBypassFailed()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("185.143.233.5") }),
            // Simulate Windows kernel routing 185.143.233.5 into WireGuard adapter (ifIndex 42) via 128.0.0.0/1
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("128.0.0.0"), 1, IPAddress.Any, 42, 0),
            InterfaceInfoResolver = idx => idx == 42
                ? ("Laptops109", "WireGuard Tunnel")
                : ("Ethernet", "Realtek PCIe")
        };

        vm.TargetInput = "digikala.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [⚠ BYPASS FAILED - CURRENTLY ROUTED THROUGH VPN]", vm.ResultsText);
        Assert.Contains("TUNNELED via WireGuard (Laptops109", vm.ResultsText);
        Assert.Contains("Alive — FireGuard canary confirmed", vm.ResultsText);
        Assert.Contains("Use secure DNS", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_LiveConnected_WhenKernelConfirmsPhysicalRouteAndDnsProxyAlive_ReportsVerifiedBypass()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);
        rm.AddBypassHost("185.143.233.5", "varzesh3.ir");

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("185.143.233.5") }),
            // Kernel confirms /32 bypass route via physical adapter (ifIndex 15, gw 192.168.1.1)
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("185.143.233.5"), 32, IPAddress.Parse("192.168.1.1"), 15, 1),
            InterfaceInfoResolver = idx => idx == 15
                ? ("Ethernet", "Realtek PCIe")
                : ("Laptops109", "WireGuard Tunnel")
        };

        vm.TargetInput = "varzesh3.ir";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✔ BYPASS MODE]", vm.ResultsText);
        Assert.Contains("CONFIRMED in live Windows kernel routing table", vm.ResultsText);
        Assert.Contains("BYPASSED via Physical (Ethernet, next-hop 192.168.1.1, matched 185.143.233.5/32)", vm.ResultsText);
        Assert.Contains("Alive — FireGuard canary confirmed", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_LiveConnected_WhenSplitTunnelDisabled_ReportsBypassNotActive()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher, splitTunnelEnabled: false);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("185.143.233.5") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("128.0.0.0"), 1, IPAddress.Any, 42, 0),
            InterfaceInfoResolver = _ => ("Laptops109", "WireGuard Tunnel")
        };

        vm.TargetInput = "varzesh3.ir";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [⚠ BYPASS NOT ACTIVE - SPLIT TUNNELING DISABLED]", vm.ResultsText);
        Assert.Contains("Split Tunneling  : DISABLED", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_LiveConnected_WhenDnsProxyStopped_ReportsBypassBroken()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        // Simulate DnsProxy stopping unexpectedly while tunnel remains active
        tm.DnsProxy!.Stop();

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(Array.Empty<IPAddress>()),
            BestRouteResolver = _ => null
        };

        vm.TargetInput = "varzesh3.ir";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [⚠ BYPASS BROKEN - DNS PROXY NOT RESPONDING]", vm.ResultsText);
        Assert.Contains("STOPPED", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_LiveConnected_WhenIranGeoIpCidrCoversNonRuleDomain_ReportsKernelSubnetBypass()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);
        rm.AddBypassCidr("5.200.0.0/16", "Iran GeoIP Subnet");

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("5.200.10.20") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("5.200.0.0"), 16, IPAddress.Parse("192.168.1.1"), 15, 1),
            InterfaceInfoResolver = _ => ("Ethernet", "Realtek PCIe")
        };

        vm.TargetInput = "some-iranian-app.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✔ BYPASS MODE] (Matched Active Kernel Subnet Route)", vm.ResultsText);
        Assert.Contains("5.200.0.0/16", vm.ResultsText);
        Assert.Contains("Iran GeoIP Subnet", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_LiveConnected_WhenForeignDomainConfirmedInVpn_ReportsVerifiedTunneled()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("142.250.190.46") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("128.0.0.0"), 1, IPAddress.Any, 42, 0),
            InterfaceInfoResolver = _ => ("Laptops109", "WireGuard Tunnel")
        };

        vm.TargetInput = "google.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [✈ TUNNELED MODE]", vm.ResultsText);
        Assert.Contains("CONFIRMED in live Windows kernel routing table", vm.ResultsText);
        Assert.Contains("TUNNELED via WireGuard (Laptops109", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_IntranetOnlyTunnel_InternetTargetReportsDirectNotMismatch()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var corpCfg = "[Interface]\nPrivateKey=a\nAddress=172.16.0.2/24\nDNS=172.17.0.10, mmid.ir\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.99:51820\nAllowedIPs=172.16.0.0/12\n";
        Assert.True((await tm.ConnectTunnelAsync("mborhani-office", corpCfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("142.250.190.46") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Any, 0, IPAddress.Parse("192.168.1.1"), 15, 25),
            InterfaceInfoResolver = _ => ("Ethernet", "Realtek PCIe"),
            TunnelDnsConfigResolver = _ => new Dictionary<string, List<string>>()
        };

        vm.TargetInput = "google.com";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [🌐 DIRECT PHYSICAL] (Only Intranet Tunnel Active — No Default-Gateway VPN)", vm.ResultsText);
        Assert.DoesNotContain("TUNNEL MISMATCH", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_CorporateReservedIp_ReportsCorporateSubnetNotBypassFailed()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var corpCfg = "[Interface]\nPrivateKey=a\nAddress=172.16.0.2/24\nDNS=172.17.0.10, mmid.ir\n[Peer]\nPublicKey=b\nEndpoint=198.51.100.99:51820\nAllowedIPs=172.16.0.0/12\n";
        Assert.True((await tm.ConnectTunnelAsync("mborhani-office", corpCfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("172.16.0.0"), 12, IPAddress.Any, 44, 0),
            InterfaceInfoResolver = _ => ("mborhani-office", "WireGuard Tunnel"),
            TunnelDnsConfigResolver = _ => new Dictionary<string, List<string>>()
        };

        vm.TargetInput = "172.16.5.10";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [🏢 CORPORATE / TUNNEL SUBNET]", vm.ResultsText);
        Assert.Contains("CONFIRMED in live Windows kernel routing table", vm.ResultsText);
        Assert.DoesNotContain("BYPASS FAILED", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_ThirdPartyVpnAdapter_ReportsRoutedViaOtherInterface()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("185.143.233.5") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("185.143.233.0"), 24, IPAddress.Parse("100.64.0.1"), 77, 5),
            InterfaceInfoResolver = _ => ("Tailscale", "Tailscale Tunnel"),
            TunnelDnsConfigResolver = _ => new Dictionary<string, List<string>> { ["Laptops109"] = new() { "127.0.0.1" } }
        };

        vm.TargetInput = "varzesh3.ir";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [⚠ BYPASS OVERRIDDEN - ROUTED VIA OTHER INTERFACE]", vm.ResultsText);
        Assert.Contains("Tailscale", vm.ResultsText);
        Assert.DoesNotContain("DECISION: [✔ BYPASS MODE]", vm.ResultsText);
    }

    [Fact]
    public async Task SimulatorViewModel_TunnelAdapterDnsNotLocalhost_SurfacesExactRootCause()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        var vm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("185.143.233.5") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("128.0.0.0"), 1, IPAddress.Any, 42, 0),
            InterfaceInfoResolver = _ => ("Laptops109", "WireGuard Tunnel"),
            TunnelDnsConfigResolver = _ => new Dictionary<string, List<string>> { ["Laptops109"] = new() { "1.1.1.1" } }
        };

        vm.TargetInput = "varzesh3.ir";
        await vm.RunTestAsync();

        Assert.Contains("DECISION: [⚠ BYPASS FAILED - CURRENTLY ROUTED THROUGH VPN]", vm.ResultsText);
        Assert.Contains("Tunnel DNS is NOT set to 127.0.0.1", vm.ResultsText);
        Assert.Contains("Laptops109 uses [1.1.1.1] instead of 127.0.0.1", vm.ResultsText);
        Assert.Contains("Tunnel DNS Config: ⚠ MISMATCH", vm.ResultsText);
    }

    [Fact]
    public async Task ActiveRoutesViewModel_ClearAllRoutes_WhenConnected_PreservesEndpointsDnsShieldAndSubnets()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        settings.BlockIpv6Leak = true;
        settings.AddBypassRule("185.143.234.0/24");

        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        // Add a dynamic DNS host route and an Iran GeoIP subnet
        rm.AddBypassHost("185.143.233.5", "www.digikala.com");
        rm.AddBypassCidr("5.200.0.0/16", "Iran GeoIP Subnet");

        var routesVm = new ActiveRoutesViewModel(rm, tm);
        routesVm.ClearAllRoutesCommand.Execute(null);

        // Dynamic DNS host route MUST be cleared
        Assert.False(rm.ActiveRoutes.ContainsKey("185.143.233.5"));

        // Critical active tunnel infrastructure MUST be preserved!
        Assert.True(rm.ActiveRoutes.ContainsKey("203.0.113.5"));         // Tunnel Endpoint
        Assert.True(rm.ActiveRoutes.ContainsKey("178.22.122.100"));      // Domestic DNS
        Assert.True(rm.IsIpv6LeakProtectionActive);                       // 2000::/3 Shield
        Assert.True(rm.ActiveRoutes.ContainsKey("185.143.234.0/24"));    // Static Bypass Rule
        Assert.True(rm.ActiveRoutes.ContainsKey("5.200.0.0/16"));        // Iran GeoIP Subnet
    }

    [Fact]
    public async Task BypassViewModel_SplitTunnelAndIranCidrsOff_AppliesAndRemovesRoutesLive()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        settings.AddBypassRule("185.143.234.0/24");

        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);
        rm.AddBypassHost("185.143.233.5", "www.digikala.com");
        rm.AddBypassCidr("5.200.0.0/16", "Iran GeoIP Subnet");

        var bypassVm = new BypassViewModel(settings, matcher, tm);
        settings.BypassIranCidrs = true;

        // 1. Toggle BypassIranCidrs OFF -> removes Iran GeoIP subnets in background
        bypassVm.BypassIranCidrs = false;
        for (int i = 0; i < 50 && rm.ActiveRoutes.ContainsKey("5.200.0.0/16"); i++)
        {
            await Task.Delay(20);
        }
        Assert.False(rm.ActiveRoutes.ContainsKey("5.200.0.0/16"));
        Assert.True(rm.ActiveRoutes.ContainsKey("185.143.234.0/24")); // static rule still active

        // 2. Toggle SplitTunnelEnabled OFF -> disables DnsProxy bypass AND removes static + dynamic bypass routes live
        bypassVm.SplitTunnelEnabled = false;
        Assert.NotNull(tm.DnsProxy);
        Assert.True(tm.DnsProxy!.IsRunning); // stays alive on 127.0.0.1:53 so DNS doesn't break!
        Assert.False(tm.DnsProxy.BypassEnabled);
        Assert.False(rm.ActiveRoutes.ContainsKey("185.143.234.0/24"));
        Assert.False(rm.ActiveRoutes.ContainsKey("185.143.233.5"));
        Assert.True(rm.ActiveRoutes.ContainsKey("203.0.113.5")); // endpoint preserved

        // 3. Toggle SplitTunnelEnabled back ON -> re-enables DnsProxy bypass & re-injects static rule
        bypassVm.SplitTunnelEnabled = true;
        Assert.True(tm.DnsProxy.BypassEnabled);
        Assert.True(rm.ActiveRoutes.ContainsKey("185.143.234.0/24"));
    }

    [Fact]
    public async Task BrowserDohDetector_ParsesChromiumAndFirefox_AndSimulatorReportsDetectedBrowser()
    {
        var chromeSecure = BrowserDohDetector.ParseChromiumLocalStateJson(
            "Google Chrome",
            @"{""dns_over_https"":{""mode"":""secure"",""templates"":""https://cloudflare-dns.com/dns-query""}}");
        Assert.NotNull(chromeSecure);
        Assert.True(chromeSecure!.WillBypassLocalDns);
        Assert.Contains("cloudflare-dns.com", chromeSecure.Detail);

        var edgeAuto = BrowserDohDetector.ParseChromiumLocalStateJson(
            "Microsoft Edge",
            @"{""dns_over_https"":{""mode"":""automatic""}}");
        Assert.NotNull(edgeAuto);
        Assert.False(edgeAuto!.WillBypassLocalDns);

        var ffStrict = BrowserDohDetector.ParseFirefoxPrefsJs(
            "user_pref(\"network.trr.mode\", 3);\nuser_pref(\"network.trr.uri\", \"https://mozilla.cloudflare-dns.com/dns-query\");");
        Assert.NotNull(ffStrict);
        Assert.True(ffStrict!.WillBypassLocalDns);

        var ffMode2 = BrowserDohDetector.ParseFirefoxPrefsJs("user_pref(\"network.trr.mode\", 2);");
        Assert.NotNull(ffMode2);
        Assert.False(ffMode2!.WillBypassLocalDns);

        // Verify Simulator surfaces the detected browser DoH conflict
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", cfg)).Success);

        var simVm = new SimulatorViewModel(matcher, rm, settings, tm)
        {
            HostResolver = _ => Task.FromResult(new[] { IPAddress.Parse("185.143.233.5") }),
            BestRouteResolver = _ => new NativeRouteHelper.KernelRouteInfo(
                IPAddress.Parse("185.143.233.5"), 32, IPAddress.Parse("192.168.1.1"), 15, 1),
            InterfaceInfoResolver = _ => ("Ethernet", "Realtek PCIe"),
            TunnelDnsConfigResolver = _ => new Dictionary<string, List<string>> { ["Laptops109"] = new() { "127.0.0.1" } },
            BrowserDohProbe = () => new List<BrowserDohStatus> { chromeSecure }
        };

        simVm.TargetInput = "varzesh3.ir";
        await simVm.RunTestAsync();

        Assert.Contains("Browser DoH      : ⚠ Google Chrome", simVm.ResultsText);
        Assert.Contains("bypasses 127.0.0.1:53", simVm.ResultsText);
    }

    [Fact]
    public void RouteManager_AdoptPersistedRoutes_LoadsEntriesWithoutDeletingFromKernel()
    {
        var stateFile = Path.Combine(_testDir, "adopt_routes.json");
        var backend1 = new MockRouteBackend();
        var rm1 = new RouteManager(stateFile, backend1, new MockGatewayDetector(), autoCleanupOrphaned: false);
        rm1.DetectPhysicalGateway();
        rm1.AddBypassHost("203.0.113.5", "Tunnel Endpoint: Laptops109", allowPrivate: true);
        rm1.AddIpv6LeakProtection();

        // Simulate FireGuard restarting while Laptops109 is already active
        var backend2 = new MockRouteBackend();
        var rm2 = new RouteManager(stateFile, backend2, new MockGatewayDetector(), autoCleanupOrphaned: false);
        int adopted = rm2.AdoptPersistedRoutes();

        Assert.Equal(2, adopted);
        Assert.Empty(backend2.DeletedRoutes); // MUST NOT delete active kernel routes!
        Assert.True(rm2.ActiveRoutes.ContainsKey("203.0.113.5"));
        Assert.True(rm2.IsIpv6LeakProtectionActive);
    }

    [Fact]
    public async Task MainViewModel_SaveEditConfig_OnActiveTunnel_PromptsUserAndReconnectsIfAccepted()
    {
        using var tm = CreateConnectedTestTunnelManager(out var rm, out var settings, out var matcher);
        var cfg = "[Interface]\nPrivateKey=a\nAddress=10.66.66.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=203.0.113.5:51820\nAllowedIPs=0.0.0.0/0\n";
        settings.SaveProfile("edit_active", cfg);

        var mainVm = new MainViewModel(tm, settings, tm.WireGuardService, rm, matcher);
        Assert.True((await tm.ConnectTunnelAsync("edit_active", cfg)).Success);

        var item = mainVm.Tunnels.First(t => t.Name == "edit_active");
        item.IsActive = true;
        mainVm.SelectedTunnel = item;
        mainVm.ConfigEditText = cfg.Replace("203.0.113.5", "203.0.113.99");

        bool prompted = false;
        mainVm.ConfirmPrompt = (msg, title) =>
        {
            prompted = true;
            return System.Windows.MessageBoxResult.No;
        };

        mainVm.SaveEditCommand.Execute(null);

        Assert.True(prompted);
        Assert.Contains("203.0.113.99", item.Endpoint);
    }

    #endregion

    #region LogViewModel Tests

    [Fact]
    public void LogViewModel_AddLogAndClear_WorksProperly()
    {
        var vm = new LogViewModel();

        vm.AddLog("Config", "Test message 1");
        vm.AddLog("VPN", "Test message 2");

        Assert.NotNull(vm.DisplayText);

        vm.ClearLogsCommand.Execute(null);
        Assert.Equal(string.Empty, vm.DisplayText);
    }

    #endregion

    #region MainViewModel Tests

    [Fact]
    public void MainViewModel_InitializesAndManagesProfiles()
    {
        // Create sample profiles in profiles dir
        var profilesDir = _settings.ProfilesDirectory;
        Directory.CreateDirectory(profilesDir);

        File.WriteAllText(Path.Combine(profilesDir, "alpha.conf"), "[Interface]\nAddress = 10.0.0.2/32\n");
        File.WriteAllText(Path.Combine(profilesDir, "beta.conf"), "[Interface]\nAddress = 10.0.0.3/32\n");

        var vm = new MainViewModel(_tunnelManager, _settings, _wgService, _routeManager, _matcher);

        Assert.Equal(2, vm.Tunnels.Count);
        Assert.NotNull(vm.SelectedTunnel);

        // Theme toggle
        var initialDark = vm.IsDarkMode;
        vm.ToggleThemeCommand.Execute(null);
        Assert.NotEqual(initialDark, vm.IsDarkMode);

        // Reorder
        vm.SelectedTunnel = vm.Tunnels[0];
        Assert.True(vm.MoveDownCommand.CanExecute(null));
        vm.MoveDownCommand.Execute(null);
        Assert.Equal("beta", vm.Tunnels[0].Name);
        Assert.Equal("alpha", vm.Tunnels[1].Name);

        // Edit mode
        vm.ToggleEditCommand.Execute(null);
        Assert.True(vm.IsEditingConfig);
        Assert.Contains("Address = 10.0.0.2/32", vm.ConfigEditText);

        vm.ConfigEditText = "[Interface]\nAddress = 10.0.0.99/32\n";
        vm.SaveEditCommand.Execute(null);
        Assert.False(vm.IsEditingConfig);
        Assert.Equal("10.0.0.99/32", vm.SelectedTunnel.Addresses);
    }

    [Fact]
    public void MainViewModel_ImportConfigurations_HandlesDuplicateNamesWithoutOverwriting()
    {
        var profilesDir = _settings.ProfilesDirectory;
        Directory.CreateDirectory(profilesDir);

        var existingFile = Path.Combine(profilesDir, "sample.conf");
        File.WriteAllText(existingFile, "[Interface]\nAddress = 10.0.0.1/32\n");

        var vm = new MainViewModel(_tunnelManager, _settings, _wgService, _routeManager, _matcher);
        Assert.Single(vm.Tunnels);

        // Create a different file named sample.conf elsewhere
        var externalDir = Path.Combine(Path.GetTempPath(), "FG_Ext_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(externalDir);
        var externalFile = Path.Combine(externalDir, "sample.conf");
        File.WriteAllText(externalFile, "[Interface]\nAddress = 10.0.0.2/32\n");

        try
        {
            vm.ImportConfigurations(new[] { externalFile });

            // Original file should remain untouched
            Assert.Contains("10.0.0.1/32", File.ReadAllText(existingFile));

            // A new unique file sample_2.conf should have been created
            var newFile = Path.Combine(profilesDir, "sample_2.conf");
            Assert.True(File.Exists(newFile));
            Assert.Contains("10.0.0.2/32", File.ReadAllText(newFile));

            Assert.Equal(2, vm.Tunnels.Count);
            Assert.Contains(vm.Tunnels, t => t.Name == "sample");
            Assert.Contains(vm.Tunnels, t => t.Name == "sample_2");
        }
        finally
        {
            if (Directory.Exists(externalDir))
                Directory.Delete(externalDir, true);
        }
    }

    [Fact]
    public void MainViewModel_ReorderTunnel_DragsAndSwapsCorrectly()
    {
        var profilesDir = _settings.ProfilesDirectory;
        Directory.CreateDirectory(profilesDir);

        File.WriteAllText(Path.Combine(profilesDir, "t1.conf"), "[Interface]\nAddress = 10.0.0.1/32\n");
        File.WriteAllText(Path.Combine(profilesDir, "t2.conf"), "[Interface]\nAddress = 10.0.0.2/32\n");

        var vm = new MainViewModel(_tunnelManager, _settings, _wgService, _routeManager, _matcher);
        Assert.Equal("t1", vm.Tunnels[0].Name);
        Assert.Equal("t2", vm.Tunnels[1].Name);

        vm.ReorderTunnel(vm.Tunnels[0], vm.Tunnels[1]);

        Assert.Equal("t2", vm.Tunnels[0].Name);
        Assert.Equal("t1", vm.Tunnels[1].Name);
        Assert.Equal(new[] { "t2", "t1" }, _settings.ProfileOrder);
    }

    [Fact]
    public void MainViewModel_AddNewEmptyTunnel_GeneratesTemplateAndEnablesEdit()
    {
        var vm = new MainViewModel(_tunnelManager, _settings, _wgService, _routeManager, _matcher);
        var initialCount = vm.Tunnels.Count;

        vm.AddEmptyTunnelCommand.Execute(null);

        Assert.Equal(initialCount + 1, vm.Tunnels.Count);
        Assert.NotNull(vm.SelectedTunnel);
        Assert.StartsWith("Tunnel", vm.SelectedTunnel.Name);
        Assert.True(vm.IsEditingConfig);
        Assert.Contains("[Interface]", vm.ConfigEditText);
    }

    [Fact]
    public void LogViewModel_DisplayText_TrimsExcessiveLines()
    {
        var vm = new LogViewModel();

        // Simulate 5000 log events
        for (int i = 0; i < 3000; i++)
        {
            vm.AddLog("DNS", $"Query test-domain-{i}.com A IN from 127.0.0.1:53069");
        }

        // Verify that the string does not exceed 300,000 chars
        Assert.True(vm.DisplayText.Length <= 300_000);
    }

    #endregion
}
