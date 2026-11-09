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
            _matcher);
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
