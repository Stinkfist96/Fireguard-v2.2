using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Media;
using FireGuard.Models;
using FireGuard.Services;
using FireGuard.ViewModels;
using Xunit;

namespace FireGuard.Tests;

public class AppBypassTests
{
    #region Mock Helpers

    private sealed class MockWfpDriverBackend : IAppBypassDriverBackend
    {
        public SplitTunnelDriverState State { get; set; } = SplitTunnelDriverState.Started;
        public bool DriverAvailable { get; set; } = true;
        public string? ExternalConflict { get; set; }
        public bool FailRegisterProcesses { get; set; }
        public bool Connected { get; private set; }

        public List<string> Calls { get; } = new();
        public List<string> LastConfiguredPaths { get; private set; } = new();
        public SplitTunnelIpConfig? LastIpConfig { get; private set; }

        public bool EnsureDriverAvailable(out string? driverPath, out string? errorMessage)
        {
            driverPath = DriverAvailable ? @"C:\Program Files\FireGuard\driver\mullvad-split-tunnel.sys" : null;
            errorMessage = DriverAvailable ? null : "Driver missing";
            return DriverAvailable;
        }

        public string? DetectExternalConflict() => ExternalConflict;

        public bool Connect(out string? errorMessage)
        {
            Calls.Add("Connect");
            if (ExternalConflict != null)
            {
                errorMessage = ExternalConflict;
                return false;
            }
            Connected = true;
            errorMessage = null;
            return true;
        }

        public SplitTunnelDriverState GetState() => State;

        public bool Initialize(Guid baselineSublayerGuid, Guid dnsSublayerGuid, out string? errorMessage)
        {
            Calls.Add("Initialize");
            if (State != SplitTunnelDriverState.Started)
            {
                errorMessage = "Invalid state";
                return false;
            }
            State = SplitTunnelDriverState.Initialized;
            errorMessage = null;
            return true;
        }

        public bool RegisterProcesses(IReadOnlyList<ProcessSnapshotEntry> processes, out string? errorMessage)
        {
            Calls.Add("RegisterProcesses");
            if (FailRegisterProcesses)
            {
                errorMessage = "Simulated process registration failure";
                return false;
            }
            State = SplitTunnelDriverState.Ready;
            errorMessage = null;
            return true;
        }

        public bool RegisterIpAddresses(SplitTunnelIpConfig ipConfig, out string? errorMessage)
        {
            Calls.Add("RegisterIpAddresses");
            LastIpConfig = ipConfig;
            bool vpnActive = ipConfig.TunnelIpv4 != null || ipConfig.TunnelIpv6 != null;
            if (vpnActive && LastConfiguredPaths.Count > 0)
                State = SplitTunnelDriverState.Engaged;
            else if (!vpnActive && State == SplitTunnelDriverState.Engaged)
                State = SplitTunnelDriverState.Ready;
            errorMessage = null;
            return true;
        }

        public bool SetConfiguration(IReadOnlyList<string> ntDevicePaths, out string? errorMessage)
        {
            Calls.Add("SetConfiguration");
            if (ntDevicePaths.Count == 0)
            {
                errorMessage = "STATUS_INVALID_PARAMETER (NumEntries == 0)";
                return false;
            }
            LastConfiguredPaths = ntDevicePaths.ToList();
            if (LastIpConfig != null && (LastIpConfig.TunnelIpv4 != null || LastIpConfig.TunnelIpv6 != null))
                State = SplitTunnelDriverState.Engaged;
            errorMessage = null;
            return true;
        }

        public bool ClearConfiguration(out string? errorMessage)
        {
            Calls.Add("ClearConfiguration");
            LastConfiguredPaths.Clear();
            if (State == SplitTunnelDriverState.Engaged)
                State = SplitTunnelDriverState.Ready;
            errorMessage = null;
            return true;
        }

        public bool Reset(out string? errorMessage)
        {
            Calls.Add("Reset");
            LastConfiguredPaths.Clear();
            LastIpConfig = null;
            State = SplitTunnelDriverState.Started;
            errorMessage = null;
            return true;
        }

        public void Disconnect()
        {
            Calls.Add("Disconnect");
            Connected = false;
        }

        public void Dispose() => Disconnect();
    }

    private sealed class MockAppDiscovery : IInstalledAppDiscoveryService
    {
        public List<BypassAppEntry> Items { get; set; } = new();

        public List<BypassAppEntry> DiscoverApps(IEnumerable<string> currentlyBypassedPaths)
        {
            var set = new HashSet<string>(currentlyBypassedPaths, StringComparer.OrdinalIgnoreCase);
            return Items.Select(i => new BypassAppEntry
            {
                DisplayName = i.DisplayName,
                ExePath = i.ExePath,
                Source = i.Source,
                IsRunning = i.IsRunning,
                IsBypassed = set.Contains(i.ExePath)
            }).ToList();
        }

        public ImageSource? TryExtractIcon(string exePath) => null;
    }

    private sealed class MockRouteBackend : IRouteBackend
    {
        public List<string> AddedRoutes { get; } = new();
        public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric)
        {
            AddedRoutes.Add($"{destination}/{prefixLength}");
            return true;
        }
        public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex) => true;
    }

    private sealed class MockGatewayDetector : IPhysicalGatewayDetector
    {
        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway()
            => ("192.168.1.1", 12, "Wi-Fi");
    }

    private sealed class TestSmartAppDnsProxy : DnsProxy
    {
        public List<(string Server, string Domain)> UpstreamQueries { get; } = new();
        public List<byte[]> SentResponses { get; } = new();

        public TestSmartAppDnsProxy(WildcardMatcher matcher, RouteManager rm)
            : base(matcher, rm, "127.0.0.1", 0, new[] { "178.22.122.100" }, new[] { "1.1.1.1" })
        {
        }

        public override Task<byte[]?> ResolveUdpAsync(byte[] queryWire, IEnumerable<string> servers, int timeoutMs = 800, CancellationToken ct = default)
        {
            var firstServer = servers.First();
            DnsPacketParser.TryParse(queryWire, out var parsed);
            var qName = parsed?.Questions.FirstOrDefault()?.Name ?? "";
            UpstreamQueries.Add((firstServer, qName));

            // Return distinct IPs for Domestic vs Tunnel DNS so tests can verify cache isolation!
            var ip = firstServer == "178.22.122.100" ? IPAddress.Parse("185.51.200.55") : IPAddress.Parse("104.16.132.229");
            return Task.FromResult<byte[]?>(DnsPacketParser.BuildARecordResponse(queryWire, ip, 120));
        }

        protected override Task SendResponseAsync(byte[] responseWire, EndPoint clientEndPoint)
        {
            SentResponses.Add(responseWire);
            return Task.CompletedTask;
        }
    }

    #endregion

    [Fact]
    public void Protocol_BuildBuffers_MatchExactX64KernelLayouts()
    {
        // ST_SUBLAYER_GUIDS = 32 bytes
        var initBuf = WfpSplitTunnelProtocol.BuildInitializeBuffer(
            WfpSplitTunnelProtocol.FireGuardBaselineSublayerGuid,
            WfpSplitTunnelProtocol.FireGuardDnsSublayerGuid);
        Assert.Equal(32, initBuf.Length);
        Assert.Equal(WfpSplitTunnelProtocol.FireGuardBaselineSublayerGuid, new Guid(initBuf.AsSpan(0, 16)));
        Assert.Equal(WfpSplitTunnelProtocol.FireGuardDnsSublayerGuid, new Guid(initBuf.AsSpan(16, 16)));

        // ST_IP_ADDRESSES = 40 bytes
        var ipBuf = WfpSplitTunnelProtocol.BuildIpAddressesBuffer(new SplitTunnelIpConfig(
            IPAddress.Parse("10.66.66.2"),
            IPAddress.Parse("192.168.1.17")));
        Assert.Equal(40, ipBuf.Length);
        Assert.Equal(new byte[] { 10, 66, 66, 2 }, ipBuf[0..4]);
        Assert.Equal(new byte[] { 192, 168, 1, 17 }, ipBuf[4..8]);
        Assert.All(ipBuf[8..40], b => Assert.Equal(0, b));

        // ST_CONFIGURATION_HEADER (16) + 2 entries (2 * 16 = 32) + UTF-16LE strings
        var p1 = @"\Device\HarddiskVolume3\Program Files\Steam\steam.exe";
        var p2 = @"\Device\HarddiskVolume3\Users\Test\app.exe";
        var cfgBuf = WfpSplitTunnelProtocol.BuildConfigurationBuffer(new[] { p1, p2, p1.ToUpperInvariant() });

        ulong numEntries = BinaryPrimitives.ReadUInt64LittleEndian(cfgBuf.AsSpan(0, 8));
        ulong totalLen = BinaryPrimitives.ReadUInt64LittleEndian(cfgBuf.AsSpan(8, 8));
        Assert.Equal(2UL, numEntries); // Deduplicated case-insensitively
        Assert.Equal((ulong)cfgBuf.Length, totalLen);

        int expectedLen = 16 + (2 * 16) + Encoding.Unicode.GetByteCount(p1) + Encoding.Unicode.GetByteCount(p2);
        Assert.Equal(expectedLen, cfgBuf.Length);

        // Empty list must throw (BP-6)
        Assert.Throws<ArgumentException>(() => WfpSplitTunnelProtocol.BuildConfigurationBuffer(Array.Empty<string>()));

        // ST_PROCESS_DISCOVERY_HEADER (16) + 1 entry (32) + string
        var procBuf = WfpSplitTunnelProtocol.BuildProcessRegistrationBuffer(new[]
        {
            new ProcessSnapshotEntry(1234, 500, p1)
        });
        Assert.Equal(1UL, BinaryPrimitives.ReadUInt64LittleEndian(procBuf.AsSpan(0, 8)));
        Assert.Equal((ulong)procBuf.Length, BinaryPrimitives.ReadUInt64LittleEndian(procBuf.AsSpan(8, 8)));
        Assert.Equal(1234UL, BinaryPrimitives.ReadUInt64LittleEndian(procBuf.AsSpan(16, 8)));
        Assert.Equal(500UL, BinaryPrimitives.ReadUInt64LittleEndian(procBuf.AsSpan(24, 8)));
    }

    [Fact]
    public void Protocol_SanitizeIpConfig_HandlesWifiDropAndIpv6Shield_BP9()
    {
        // BP-9a: Wi-Fi drops while WireGuard stays up -> (i4=0, t4=1, i6=0, t6=0) is NOT in mode.cpp;
        // must disengage cleanly with Empty instead of causing STATUS_INVALID_DISPOSITION.
        var wifiDropped = WfpSplitTunnelProtocol.SanitizeIpConfigForDriver(
            tunnelIpv4: IPAddress.Parse("10.66.66.2"),
            internetIpv4: null,
            tunnelIpv6: null,
            internetIpv6: null,
            blockIpv6Leak: true);
        Assert.Null(wifiDropped.TunnelIpv4);
        Assert.Null(wifiDropped.InternetIpv4);

        // BP-9b: BlockIpv6Leak=true must zero both IPv6 addresses to force IPv4-only MODE_2 (prevents 2000::/3 stalls)
        var shielded = WfpSplitTunnelProtocol.SanitizeIpConfigForDriver(
            tunnelIpv4: IPAddress.Parse("10.66.66.2"),
            internetIpv4: IPAddress.Parse("192.168.1.17"),
            tunnelIpv6: IPAddress.Parse("fd42::2"),
            internetIpv6: IPAddress.Parse("2001:db8::10"),
            blockIpv6Leak: true);
        Assert.Equal(IPAddress.Parse("10.66.66.2"), shielded.TunnelIpv4);
        Assert.Equal(IPAddress.Parse("192.168.1.17"), shielded.InternetIpv4);
        Assert.Null(shielded.TunnelIpv6);
        Assert.Null(shielded.InternetIpv6);
    }

    [Fact]
    public void Coordinator_EnforcesLazyInit_AtomicRollback_And_EmptyClear_BP1_BP5_BP6()
    {
        var mock = new MockWfpDriverBackend();
        using var coord = new AppBypassCoordinator(
            backend: mock,
            processSnapshotProvider: () => new List<ProcessSnapshotEntry> { new(100, 4, @"\Device\HarddiskVolume3\app.exe") },
            ntPathConverter: p => @"\Device\HarddiskVolume3\" + Path.GetFileName(p));

        // BP-1: When disabled or empty, driver is NEVER connected or initialized!
        Assert.True(coord.Synchronize(false, true, new[] { @"C:\Steam\steam.exe" }, IPAddress.Parse("10.0.0.2"), IPAddress.Parse("192.168.1.17"), true));
        Assert.Empty(mock.Calls);

        // BP-1: If RegisterProcesses fails after Initialize, MUST immediately Reset to prevent SPTU paged-pool leak!
        mock.FailRegisterProcesses = true;
        Assert.False(coord.Synchronize(true, true, new[] { @"C:\Steam\steam.exe" }, IPAddress.Parse("10.0.0.2"), IPAddress.Parse("192.168.1.17"), true));
        Assert.Contains("Initialize", mock.Calls);
        Assert.Contains("RegisterProcesses", mock.Calls);
        Assert.Contains("Reset", mock.Calls);
        Assert.Equal(SplitTunnelDriverState.Started, mock.State);

        // Succeeds cleanly when RegisterProcesses works -> transitions to ENGAGED
        mock.FailRegisterProcesses = false;
        mock.Calls.Clear();
        Assert.True(coord.Synchronize(true, true, new[] { @"C:\Steam\steam.exe" }, IPAddress.Parse("10.0.0.2"), IPAddress.Parse("192.168.1.17"), true));
        Assert.Equal(SplitTunnelDriverState.Engaged, mock.State);
        Assert.Single(mock.LastConfiguredPaths);

        // BP-6: Removing the last app calls ClearConfiguration + Reset (NEVER 0-entry SetConfiguration!)
        mock.Calls.Clear();
        Assert.True(coord.Synchronize(true, true, Array.Empty<string>(), IPAddress.Parse("10.0.0.2"), IPAddress.Parse("192.168.1.17"), true));
        Assert.Contains("ClearConfiguration", mock.Calls);
        Assert.Contains("Reset", mock.Calls);
        Assert.DoesNotContain("SetConfiguration", mock.Calls);
        Assert.Equal(SplitTunnelDriverState.Started, mock.State);
    }

    [Fact]
    public void Coordinator_RecoversOrphanedCrashState_And_ReportsExternalConflicts_BP4_BP5()
    {
        // BP-5: Simulated orphaned ENGAGED state after crash
        var mock = new MockWfpDriverBackend { State = SplitTunnelDriverState.Engaged };
        using var coord = new AppBypassCoordinator(mock);
        Assert.True(coord.RecoverOrphanedDriverStateIfNeeded());
        Assert.Equal(SplitTunnelDriverState.Started, mock.State);

        // BP-4: Conflicting Mullvad/Amnezia service reported gracefully
        mock.ExternalConflict = "Conflicting service 'AmneziaVPNSplitTunnel' is currently running.";
        Assert.False(coord.Synchronize(true, true, new[] { @"C:\app.exe" }, IPAddress.Parse("10.0.0.2"), IPAddress.Parse("192.168.1.17"), true));
        Assert.Contains("AmneziaVPNSplitTunnel", coord.GetCurrentStatus().ConflictReason);
    }

    [Fact]
    public void ProcessPathHelper_ConvertsDrivePaths_And_ExpandsSquirrelUpdates_BP12()
    {
        var nt = ProcessPathHelper.ConvertDriveLetterPathToNtDevicePath(
            @"C:\Program Files\Steam\steam.exe",
            drive => drive.Equals("C:", StringComparison.OrdinalIgnoreCase) ? @"\Device\HarddiskVolume3" : null);
        Assert.Equal(@"\Device\HarddiskVolume3\Program Files\Steam\steam.exe", nt);

        // Test Squirrel auto-update directory expansion (Discord\app-1.0.9175\Discord.exe -> also finds Update.exe & app-1.0.9200\Discord.exe)
        var tempRoot = Path.Combine(Path.GetTempPath(), "FG_SquirrelTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var oldDir = Path.Combine(tempRoot, "app-1.0.9175");
            var newDir = Path.Combine(tempRoot, "app-1.0.9200");
            Directory.CreateDirectory(oldDir);
            Directory.CreateDirectory(newDir);
            var oldExe = Path.Combine(oldDir, "Discord.exe");
            var newExe = Path.Combine(newDir, "Discord.exe");
            var updater = Path.Combine(tempRoot, "Update.exe");
            File.WriteAllText(oldExe, "stub");
            File.WriteAllText(newExe, "stub");
            File.WriteAllText(updater, "stub");

            var expanded = ProcessPathHelper.ExpandAutoUpdatingPaths(oldExe);
            Assert.Contains(oldExe, expanded, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(newExe, expanded, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(updater, expanded, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public async Task SmartAppDns_Option1A_ResolvesViaDomesticWithoutGlobalRouteAndIsolatesCache()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FG_SmartDns_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var routeBackend = new MockRouteBackend();
            var rm = new RouteManager(Path.Combine(tempDir, "routes.json"), routeBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);
            rm.DetectPhysicalGateway();

            var matcher = new WildcardMatcher();
            matcher.SetRules(new[] { "*.ir" }); // steampowered.com is NOT a domain rule

            using var etw = new DnsClientEtwMonitor(pid => pid == 4242 ? @"C:\Program Files (x86)\Steam\steam.exe" : @"C:\Program Files\Chrome\chrome.exe");
            etw.SetBypassedApps(new[] { @"C:\Program Files (x86)\Steam\steam.exe" });

            using var proxy = new TestSmartAppDnsProxy(matcher, rm)
            {
                BypassEnabled = true,
                AppAttributionProvider = etw
            };

            var clientEp = new IPEndPoint(IPAddress.Loopback, 55555);
            var query = BuildTestDnsQuery("store.steampowered.com", 0x1111);

            // 1. Non-bypassed app (Chrome PID 9999) queries store.steampowered.com -> must use Tunnel DNS (1.1.1.1)
            etw.OnDnsQueryEvent(9999, "store.steampowered.com");
            await proxy.HandleQueryAsync(query, clientEp);

            Assert.Single(proxy.UpstreamQueries);
            Assert.Equal("1.1.1.1", proxy.UpstreamQueries[0].Server);
            Assert.Empty(routeBackend.AddedRoutes);

            // 2. Bypassed app (Steam PID 4242) queries the EXACT SAME domain -> must NOT get Chrome's cached Tunnel IP!
            //    Must resolve via Domestic DNS (178.22.122.100) AND must NOT inject a global /32 host route!
            etw.OnDnsQueryEvent(4242, "store.steampowered.com");
            await proxy.HandleQueryAsync(query, clientEp);

            Assert.Equal(2, proxy.UpstreamQueries.Count);
            Assert.Equal("178.22.122.100", proxy.UpstreamQueries[1].Server);
            Assert.Empty(routeBackend.AddedRoutes); // Zero collateral leakage to non-bypassed apps!
            Assert.Equal(1, proxy.QueriesBypassed);
            Assert.Equal(1, proxy.QueriesTunneled);
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void EtwNativeStructs_MatchExactWindowsSdkX64SizesAndOffsets()
    {
        if (!Environment.Is64BitProcess)
            return;

        // Exact sizes verified against Windows SDK evntrace.h / evntcons.h (prevents 0xc0000409 stack overrun)
        Assert.Equal(48, Marshal.SizeOf<DnsClientEtwMonitor.WNODE_HEADER>());
        Assert.Equal(120, Marshal.SizeOf<DnsClientEtwMonitor.EVENT_TRACE_PROPERTIES>());
        Assert.Equal(80, Marshal.SizeOf<DnsClientEtwMonitor.EVENT_HEADER>());
        Assert.Equal(112, Marshal.SizeOf<DnsClientEtwMonitor.EVENT_RECORD>());
        Assert.Equal(448, Marshal.SizeOf<DnsClientEtwMonitor.EVENT_TRACE_LOGFILEW_X64>());
        Assert.Equal(424, Marshal.OffsetOf<DnsClientEtwMonitor.EVENT_TRACE_LOGFILEW_X64>(nameof(DnsClientEtwMonitor.EVENT_TRACE_LOGFILEW_X64.EventRecordCallback)).ToInt32());
        Assert.Equal(440, Marshal.OffsetOf<DnsClientEtwMonitor.EVENT_TRACE_LOGFILEW_X64>(nameof(DnsClientEtwMonitor.EVENT_TRACE_LOGFILEW_X64.Context)).ToInt32());
    }

    [Fact]
    public async Task BypassViewModel_SearchBar_AndToggleFilterUnions_WorkAsSpecified()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FG_AppPickerTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var settings = new AppSettings(tempDir);
            var wg = new WireGuardService();
            var rm = new RouteManager(Path.Combine(tempDir, "routes.json"), new MockRouteBackend(), new MockGatewayDetector(), autoCleanupOrphaned: false);
            var wm = new WildcardMatcher();
            using var tm = new TunnelManager(wg, rm, settings, wm);

            var discovery = new MockAppDiscovery
            {
                Items = new List<BypassAppEntry>
                {
                    new() { DisplayName = "Steam", ExePath = @"C:\Program Files (x86)\Steam\steam.exe", Source = AppDiscoverySource.Installed, IsRunning = true },
                    new() { DisplayName = "Google Chrome", ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", Source = AppDiscoverySource.Installed, IsRunning = false },
                    new() { DisplayName = "qBittorrent", ExePath = @"C:\Program Files\qBittorrent\qbittorrent.exe", Source = AppDiscoverySource.Running, IsRunning = true },
                    new() { DisplayName = "CustomTool", ExePath = @"D:\Tools\custom.exe", Source = AppDiscoverySource.Custom, IsRunning = false }
                }
            };

            var vm = new BypassViewModel(settings, wm, tm, discovery);
            await vm.RefreshAppsAsync();

            // 0 toggles active -> shows ALL 4 apps
            Assert.Equal(4, vm.FilteredApps.Count);

            // Live Search Bar filtering by display name & filename
            vm.AppSearchText = "steam";
            Assert.Single(vm.FilteredApps);
            Assert.Equal("Steam", vm.FilteredApps[0].DisplayName);

            vm.AppSearchText = "chrome.exe";
            Assert.Single(vm.FilteredApps);
            Assert.Equal("Google Chrome", vm.FilteredApps[0].DisplayName);
            vm.AppSearchText = "";

            // Check CustomTool as Bypassed -> persists into AppSettings.BypassApps
            var custom = vm.FilteredApps.First(a => a.DisplayName == "CustomTool");
            custom.IsBypassed = true;
            Assert.Equal(1, vm.BypassedAppCount);
            Assert.Contains(custom.ExePath, settings.BypassApps, StringComparer.OrdinalIgnoreCase);

            // 1 toggle active: Bypassed only -> CustomTool (1)
            vm.FilterBypassed = true;
            Assert.Single(vm.FilteredApps);
            Assert.Equal("CustomTool", vm.FilteredApps[0].DisplayName);

            // 2 toggles active: Bypassed + Running -> CustomTool + Steam + qBittorrent (3)
            vm.FilterRunning = true;
            Assert.Equal(3, vm.FilteredApps.Count);
            Assert.DoesNotContain(vm.FilteredApps, a => a.DisplayName == "Google Chrome");

            // All 3 toggles active -> displays ALL 4 apps
            vm.FilterInstalled = true;
            Assert.Equal(4, vm.FilteredApps.Count);

            // 2 toggles active: Running + Installed (Bypassed off) -> Steam, Chrome, qBittorrent (3; excludes non-running CustomTool)
            vm.FilterBypassed = false;
            Assert.Equal(3, vm.FilteredApps.Count);
            Assert.DoesNotContain(vm.FilteredApps, a => a.DisplayName == "CustomTool");

            // All toggles off again -> displays ALL 4 apps
            vm.FilterRunning = false;
            vm.FilterInstalled = false;
            Assert.Equal(4, vm.FilteredApps.Count);

            // Independent AddressBypassEnabled persistence
            vm.AddressBypassEnabled = false;
            var reloaded = AppSettings.Load(settings.ConfigFilePath);
            Assert.False(reloaded.AddressBypassEnabled);
            Assert.True(reloaded.AppBypassEnabled);
            Assert.Contains(custom.ExePath, reloaded.BypassApps, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void EmbeddedWhqlDriver_ExistsAndMatchesVerifiedSha256_BP13()
    {
        var asm = typeof(NativeWfpSplitTunnelBackend).Assembly;
        using var stream = asm.GetManifestResourceStream("FireGuard.bin.mullvad-split-tunnel.sys");
        Assert.NotNull(stream);
        Assert.Equal(98400, stream!.Length);

        var hash = Convert.ToHexString(SHA256.HashData(stream));
        Assert.Equal(WfpSplitTunnelProtocol.ExpectedDriverSha256, hash);
    }

    private static byte[] BuildTestDnsQuery(string domain, ushort txId)
    {
        var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0x00);
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // QTYPE=A, QCLASS=IN
        return ms.ToArray();
    }
}
