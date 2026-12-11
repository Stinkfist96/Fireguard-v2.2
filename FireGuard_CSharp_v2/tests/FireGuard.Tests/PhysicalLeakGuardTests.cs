using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class PhysicalLeakGuardTests : IDisposable
{
    private readonly string _tempDir;

    public PhysicalLeakGuardTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"fg_physguard_test_{Guid.NewGuid():N}");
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

    private sealed class MockPhysicalLeakGuardBackend : IWfpPhysicalLeakGuardBackend
    {
        private readonly object _sync = new();
        private readonly HashSet<WfpIpv4Cidr> _cidrs = new();

        public bool IsActive { get; private set; }
        public int ApplyBaselineCount { get; private set; }
        public int ReconcileCidrCount { get; private set; }
        public int AddCidrCalls { get; private set; }
        public int RemoveCidrCalls { get; private set; }
        public int ClearCount { get; private set; }
        public bool FailApply { get; set; }
        public WfpPhysicalLeakGuardSpec? CurrentSpec { get; private set; }

        public HashSet<WfpIpv4Cidr> GetInstalledCidrsSnapshot()
        {
            lock (_sync)
            {
                return new HashSet<WfpIpv4Cidr>(_cidrs);
            }
        }

        public bool ApplyBaselineAndReconcileCidrs(
            WfpPhysicalLeakGuardSpec spec,
            IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs,
            out string? errorMessage)
        {
            lock (_sync)
            {
                ApplyBaselineCount++;
                if (FailApply)
                {
                    errorMessage = "Simulated BFE baseline failure";
                    return false;
                }

                errorMessage = null;
                CurrentSpec = spec;
                _cidrs.Clear();
                foreach (var c in desiredCidrs)
                    _cidrs.Add(c);
                IsActive = true;
                return true;
            }
        }

        public bool ReconcileCidrs(IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs, out string? errorMessage)
        {
            lock (_sync)
            {
                ReconcileCidrCount++;
                errorMessage = null;
                _cidrs.Clear();
                foreach (var c in desiredCidrs)
                    _cidrs.Add(c);
                return true;
            }
        }

        public bool AddPermittedCidrs(IReadOnlyCollection<WfpIpv4Cidr> cidrs, out string? errorMessage)
        {
            lock (_sync)
            {
                AddCidrCalls++;
                errorMessage = null;
                foreach (var c in cidrs)
                    _cidrs.Add(c);
                return true;
            }
        }

        public bool RemovePermittedCidrs(IReadOnlyCollection<WfpIpv4Cidr> cidrs, out string? errorMessage)
        {
            lock (_sync)
            {
                RemoveCidrCalls++;
                errorMessage = null;
                foreach (var c in cidrs)
                    _cidrs.Remove(c);
                return true;
            }
        }

        public void ClearRules()
        {
            lock (_sync)
            {
                ClearCount++;
                IsActive = false;
                CurrentSpec = null;
                _cidrs.Clear();
            }
        }

        public void Dispose() => ClearRules();
    }

    private sealed class MockRouteBackend : IRouteBackend
    {
        public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric) => true;
        public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex) => true;
    }

    private sealed class MockGatewayDetector : IPhysicalGatewayDetector
    {
        public string? GatewayIp { get; set; } = "192.168.1.1";
        public int? InterfaceIndex { get; set; } = 26;
        public string? InterfaceAlias { get; set; } = "Wi-Fi 2";

        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway() =>
            (GatewayIp, InterfaceIndex, InterfaceAlias);
    }

    [Fact]
    public void NativeWfpPhysicalLeakGuardBackend_StructSizesConstantsAndCidrMath_MatchWindowsSdkX64()
    {
        Assert.Equal(8, NativeWfpPhysicalLeakGuardBackend.V4AddrMaskStructSize);
        Assert.Equal(17, NativeWfpPhysicalLeakGuardBackend.V6AddrMaskStructSize);
        Assert.Equal(0x100u, WfpPhysicalLeakGuardProtocol.FWP_V4_ADDR_MASK);
        Assert.Equal(0x101u, WfpPhysicalLeakGuardProtocol.FWP_V6_ADDR_MASK);

        // Sublayer GUID must never collide with Mullvad split-tunnel or Physical DNS guard sublayers
        Assert.NotEqual(WfpSplitTunnelProtocol.FireGuardBaselineSublayerGuid, WfpPhysicalLeakGuardProtocol.FireGuardPhysicalLeakGuardSublayerGuid);
        Assert.NotEqual(WfpSplitTunnelProtocol.FireGuardDnsSublayerGuid, WfpPhysicalLeakGuardProtocol.FireGuardPhysicalLeakGuardSublayerGuid);
        Assert.NotEqual(WfpDnsLeakGuardProtocol.FireGuardDnsLeakGuardSublayerGuid, WfpPhysicalLeakGuardProtocol.FireGuardPhysicalLeakGuardSublayerGuid);

        // CIDR parsing & host-order masking
        Assert.True(WfpIpv4Cidr.TryParse("192.168.1.17/24", out var net24));
        Assert.Equal("192.168.1.0/24", net24.Canonical);
        Assert.Equal(0xC0A80100u, net24.NetworkHostOrder);
        Assert.Equal(0xFFFFFF00u, net24.MaskHostOrder);

        Assert.True(WfpIpv4Cidr.TryParse("8.8.8.8", out var host32));
        Assert.Equal("8.8.8.8/32", host32.Canonical);
        Assert.Equal(0x08080808u, host32.NetworkHostOrder);
        Assert.Equal(0xFFFFFFFFu, host32.MaskHostOrder);

        // Safety invariant: /0 wildcard must be rejected
        Assert.False(WfpIpv4Cidr.TryParse("0.0.0.0/0", out _));
        Assert.False(WfpIpv4Cidr.TryParse("2000::/3", out _));
        Assert.False(WfpIpv4Cidr.TryParse("1.2.3.4/33", out _));
    }

    [Fact]
    public void Coordinator_EnforcesFailSafeInvariants_Idempotency_AndConditionalIpv6Gating()
    {
        var backend = new MockPhysicalLeakGuardBackend();
        List<uint> physIndices = new() { 26 };
        List<WfpIpv4Cidr> onLink = new() { WfpIpv4Cidr.TryParse("100.64.5.0/24", out var c) ? c : default };
        string? selfExe = @"C:\Program Files\FireGuard\FireGuard.exe";

        using var coord = new WfpPhysicalLeakGuardCoordinator(
            backend,
            physicalInterfacesProvider: _ => physIndices,
            onLinkSubnetsProvider: () => onLink,
            selfExePathProvider: () => selfExe);

        var gwIp = IPAddress.Parse("192.168.1.1");
        var localIp = IPAddress.Parse("192.168.1.17");

        // 1. Intranet-only tunnel (hasDefaultGwTunnel: false) -> must stay OFF
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: false, blockIpv6Leak: true, 26, gwIp, localIp, false, null, new[] { "87.107.13.158" }, new[] { "87.107.13.158/32" }));
        Assert.False(coord.IsActive);

        // 2. Missing active tunnel endpoint IPv4 -> refuses to engage (never locks out VPN handshake!)
        Assert.False(coord.Synchronize(true, hasDefaultGwTunnel: true, blockIpv6Leak: true, 26, gwIp, localIp, false, null, Array.Empty<string>(), Array.Empty<string>()));
        Assert.False(coord.IsActive);

        // 3. Valid default-GW tunnel -> engages with V6 block ON, on-link subnet, and endpoint CIDR
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: true, blockIpv6Leak: true, 26, gwIp, localIp, false, null, new[] { "2.188.241.187" }, new[] { "2.188.241.187/32", "178.22.122.100/32" }));
        Assert.True(coord.IsActive);
        Assert.Equal(1, backend.ApplyBaselineCount);
        Assert.True(backend.CurrentSpec!.BlockIpv6);
        Assert.Contains(onLink[0], backend.CurrentSpec.PhysicalOnLinkSubnets);
        Assert.Contains(WfpIpv4Cidr.TryParse("2.188.241.187/32", out var epCidr) ? epCidr : default, backend.GetInstalledCidrsSnapshot());

        // 4. Identical sync -> zero extra BFE calls
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: true, blockIpv6Leak: true, 26, gwIp, localIp, false, null, new[] { "2.188.241.187" }, new[] { "2.188.241.187/32", "178.22.122.100/32" }));
        Assert.Equal(1, backend.ApplyBaselineCount);
        Assert.Equal(0, backend.ReconcileCidrCount);

        // 5. CIDR-only change -> O(delta) ReconcileCidrs without rebuilding baseline
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: true, blockIpv6Leak: true, 26, gwIp, localIp, false, null, new[] { "2.188.241.187" }, new[] { "2.188.241.187/32", "178.22.122.100/32", "5.22.0.0/16" }));
        Assert.Equal(1, backend.ApplyBaselineCount);
        Assert.Equal(1, backend.ReconcileCidrCount);

        // 6. Fast-path incremental add & remove (never strips protected tunnel endpoint!)
        Assert.True(coord.OnRoutesAdded(new[] { "185.143.233.120/32" }));
        Assert.Equal(1, backend.AddCidrCalls);
        Assert.Contains(WfpIpv4Cidr.TryParse("185.143.233.120/32", out var dgCidr) ? dgCidr : default, backend.GetInstalledCidrsSnapshot());

        Assert.True(coord.OnRoutesRemoved(new[] { "2.188.241.187/32", "185.143.233.120/32" }));
        var installedAfterRemove = backend.GetInstalledCidrsSnapshot();
        Assert.Contains(epCidr, installedAfterRemove);   // Protected endpoint MUST survive!
        Assert.DoesNotContain(dgCidr, installedAfterRemove);

        // 7. Turning BlockIpv6Leak OFF updates Tier-1 spec so V6 is not blocked (avoids Happy-Eyeballs stalls)
        Assert.True(coord.Synchronize(true, hasDefaultGwTunnel: true, blockIpv6Leak: false, 26, gwIp, localIp, false, null, new[] { "2.188.241.187" }, new[] { "2.188.241.187/32", "178.22.122.100/32" }));
        Assert.Equal(2, backend.ApplyBaselineCount);
        Assert.False(backend.CurrentSpec!.BlockIpv6);

        // 8. Disabling WebRTC leak toggle disengages cleanly
        Assert.True(coord.Synchronize(false, hasDefaultGwTunnel: true, blockIpv6Leak: false, 26, gwIp, localIp, false, null, new[] { "2.188.241.187" }, new[] { "2.188.241.187/32" }));
        Assert.False(coord.IsActive);

        // 9. Missing self executable refuses to engage
        selfExe = null;
        Assert.False(coord.Synchronize(true, hasDefaultGwTunnel: true, blockIpv6Leak: true, 26, gwIp, localIp, false, null, new[] { "2.188.241.187" }, new[] { "2.188.241.187/32" }));
        Assert.False(coord.IsActive);
    }

    [Fact]
    public void ProcessPathHelper_ExpandBypassProcessTreePaths_IncludesLauncherDescendantsAndHandlesCycles()
    {
        var driveMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"\Device\HarddiskVolume3"] = "C:",
            [@"\Device\HarddiskVolume10"] = "D:"
        };

        var snapshot = new List<ProcessSnapshotEntry>
        {
            new(100, 1, @"\Device\HarddiskVolume3\Program Files\Steam\Steam.exe"),
            new(200, 100, @"\Device\HarddiskVolume3\Program Files\Steam\bin\GameLauncher.exe"),
            new(300, 200, @"\Device\HarddiskVolume10\SteamLibrary\cs2.exe"),
            new(400, 1, @"\Device\HarddiskVolume3\Program Files\Google\Chrome\chrome.exe"),
            // Synthetic PID cycle to verify BFS terminates safely
            new(500, 501, @"\Device\HarddiskVolume3\LoopA.exe"),
            new(501, 500, @"\Device\HarddiskVolume3\LoopB.exe")
        };

        var expanded = ProcessPathHelper.ExpandBypassProcessTreePaths(
            new[] { @"C:\Program Files\Steam\Steam.exe" },
            autoUpdateExpander: p => new List<string> { p },
            ntPathConverter: win32 => win32.Replace("C:", @"\Device\HarddiskVolume3", StringComparison.OrdinalIgnoreCase),
            processSnapshotProvider: () => snapshot,
            ntToWin32Converter: nt => ProcessPathHelper.TryConvertNtDevicePathToWin32Path(nt, driveMap));

        Assert.Contains(@"C:\Program Files\Steam\Steam.exe", expanded);
        Assert.Contains(@"C:\Program Files\Steam\bin\GameLauncher.exe", expanded);
        Assert.Contains(@"D:\SteamLibrary\cs2.exe", expanded);
        Assert.DoesNotContain(@"C:\Program Files\Google\Chrome\chrome.exe", expanded);
    }

    [Fact]
    public void WireGuardService_ParseWgShowEndpointsIpv4s_ExtractsAllPeersAndIgnoresIpv6OrNone()
    {
        const string wgOutput =
            "peerKey1=\t162.159.193.5:2408\n" +
            "peerKey2=\t(none)\n" +
            "peerKey3=\t[2606:4700:d0::a29f:c001]:2408\n" +
            "peerKey4=\t87.107.13.158:33489\n" +
            "peerKey5=\t162.159.193.5:4500\n";

        var ips = WireGuardService.ParseWgShowEndpointsIpv4s(wgOutput);
        Assert.Equal(2, ips.Count);
        Assert.Contains("162.159.193.5", ips);
        Assert.Contains("87.107.13.158", ips);
    }

    [Fact]
    public void RouteManager_SharedEndpointAndStaticCidr_DoesNotEmitRemovalWhileShared()
    {
        var rm = new RouteManager(Path.Combine(_tempDir, "routes.json"), new MockRouteBackend(), new MockGatewayDetector(), autoCleanupOrphaned: false);
        rm.DetectPhysicalGateway();

        var addedLog = new List<string>();
        var removedLog = new List<string>();
        rm.Ipv4RoutesAdded += list => addedLog.AddRange(list);
        rm.Ipv4RoutesRemoved += list => removedLog.AddRange(list);

        Assert.True(rm.AddBypassHost("2.188.241.187", "Tunnel Endpoint: Laptops109", allowPrivate: true));
        Assert.True(rm.AddBypassCidr("2.188.241.187/32", TunnelManager.StaticBypassRuleDomain));
        Assert.True(rm.AddBypassHost("185.143.233.120", "digikala.com"));

        Assert.Contains("2.188.241.187/32", addedLog);
        Assert.Contains("185.143.233.120/32", addedLog);

        // Removing the overlapping static "/32" must NOT emit removal while "2.188.241.187" endpoint route still exists
        Assert.True(rm.RemoveBypassRoute("2.188.241.187/32"));
        Assert.DoesNotContain("2.188.241.187/32", removedLog);

        // Removing the non-shared host route MUST emit removal
        Assert.True(rm.RemoveBypassRoute("185.143.233.120"));
        Assert.Contains("185.143.233.120/32", removedLog);

        // Removing the final endpoint route now emits removal
        Assert.True(rm.RemoveBypassRoute("2.188.241.187"));
        Assert.Contains("2.188.241.187/32", removedLog);
    }

    [Fact]
    public async Task ConcurrencyStressTest_RouteManagerAndPhysicalGuard_NeverDeadlock()
    {
        var rm = new RouteManager(Path.Combine(_tempDir, "routes_stress.json"), new MockRouteBackend(), new MockGatewayDetector(), autoCleanupOrphaned: false);
        rm.DetectPhysicalGateway();

        var backend = new MockPhysicalLeakGuardBackend();
        using var coord = new WfpPhysicalLeakGuardCoordinator(
            backend,
            physicalInterfacesProvider: _ => new uint[] { 26 },
            onLinkSubnetsProvider: () => Array.Empty<WfpIpv4Cidr>(),
            selfExePathProvider: () => @"C:\Program Files\FireGuard\FireGuard.exe");

        rm.Ipv4RoutesAdded += targets => coord.OnRoutesAdded(targets);
        rm.Ipv4RoutesRemoved += targets => coord.OnRoutesRemoved(targets);
        rm.RoutesCleared += () => coord.OnRoutesCleared();

        Assert.True(rm.AddBypassHost("2.188.241.187", "Tunnel Endpoint: Laptops109", allowPrivate: true));
        Assert.True(coord.Synchronize(true, true, true, 26, IPAddress.Parse("192.168.1.1"), IPAddress.Parse("192.168.1.17"), false, null, new[] { "2.188.241.187" }, rm.GetActiveIpv4BypassTargets()));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var writerTask = Task.Run(() =>
        {
            for (int i = 1; i <= 150 && !cts.IsCancellationRequested; i++)
            {
                var ip = $"185.143.{(i / 200) + 1}.{(i % 200) + 1}";
                rm.EnsureBypassHostsInKernel(new[] { ip }, $"site{i}.ir");
                if (i % 3 == 0)
                    rm.RemoveBypassRoute(ip);
            }
        }, cts.Token);

        var syncTask = Task.Run(() =>
        {
            for (int i = 0; i < 150 && !cts.IsCancellationRequested; i++)
            {
                // Snapshot OUTSIDE coordinator lock — exact pattern TunnelManager uses
                var targets = rm.GetActiveIpv4BypassTargets();
                coord.Synchronize(true, true, i % 2 == 0, 26, IPAddress.Parse("192.168.1.1"), IPAddress.Parse("192.168.1.17"), false, null, new[] { "2.188.241.187" }, targets);
            }
        }, cts.Token);

        await Task.WhenAll(writerTask, syncTask);
        Assert.False(cts.IsCancellationRequested);
        Assert.True(coord.IsActive);
    }

    [Fact]
    public async Task TunnelManager_MultiTunnelLifecycle_LiveEndpointDrift_DnsFastPath_AndLauncherDescendants()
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
            if (args.Contains("endpoints", StringComparison.OrdinalIgnoreCase))
            {
                if (args.Contains("Laptops109", StringComparison.OrdinalIgnoreCase))
                {
                    // Simulate WireGuard resolving a second round-robin endpoint IP distinct from initial config DNS!
                    return new ProcessResult(0, "pubKeyLaptop=\t162.159.193.5:2408\n", string.Empty);
                }
                if (args.Contains("mborhani-office", StringComparison.OrdinalIgnoreCase))
                {
                    return new ProcessResult(0, "pubKeyOffice=\t87.107.13.158:33489\n", string.Empty);
                }
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var wgExe = Path.Combine(_tempDir, "wireguard.exe");
        var wgCli = Path.Combine(_tempDir, "wg.exe");
        File.WriteAllText(wgExe, "dummy");
        File.WriteAllText(wgCli, "dummy");

        var settings = new AppSettings(Path.Combine(_tempDir, "cfg"));
        Assert.True(settings.BlockWebRtcLeak); // Default ON
        settings.AddBypassApp(@"C:\Games\Launcher.exe");

        var wg = new WireGuardService(wgExe, wgCli, runner, flusher, Path.Combine(_tempDir, "tunnels"))
        {
            DefaultPollIntervalMs = 5,
            DefaultMaxPollAttempts = 3
        };
        var rm = new RouteManager(Path.Combine(_tempDir, "routes.json"), new MockRouteBackend(), new MockGatewayDetector(), autoCleanupOrphaned: false);
        var matcher = new WildcardMatcher(settings.BypassRules);

        var physBackend = new MockPhysicalLeakGuardBackend();
        using var physCoord = new WfpPhysicalLeakGuardCoordinator(
            physBackend,
            physicalInterfacesProvider: _ => new uint[] { 26 },
            onLinkSubnetsProvider: () => Array.Empty<WfpIpv4Cidr>(),
            selfExePathProvider: () => @"C:\Program Files\FireGuard\FireGuard.exe");

        using var tm = new TunnelManager(wg, rm, settings, matcher, physicalLeakGuardCoordinator: physCoord)
        {
            DnsListenPort = 0,
            BypassAppTreeExpander = apps => apps.Concat(new[] { @"C:\Games\Sub\Game.exe" }).ToList()
        };

        const string corpCfg = "[Interface]\nPrivateKey=a\nAddress=192.168.2.25/16\nDNS=172.17.0.10\n[Peer]\nPublicKey=b\nEndpoint=87.107.13.158:33489\nAllowedIPs=172.16.0.0/12\n";
        const string vpnCfg = "[Interface]\nPrivateKey=a\nAddress=192.168.69.109/24\nDNS=1.1.1.1\n[Peer]\nPublicKey=b\nEndpoint=2.188.241.187:48069\nAllowedIPs=0.0.0.0/0\n";

        // 1. Corporate intranet tunnel alone -> physical leak guard stays OFF
        Assert.True((await tm.ConnectTunnelAsync("mborhani-office", corpCfg)).Success);
        Assert.False(physCoord.IsActive);

        // 2. Default-GW VPN tunnel connects -> guard engages, permits BOTH config & wg-show live endpoint + launcher child!
        Assert.True((await tm.ConnectTunnelAsync("Laptops109", vpnCfg)).Success);
        Assert.True(physCoord.IsActive);

        var installed = physBackend.GetInstalledCidrsSnapshot();
        Assert.Contains(WfpIpv4Cidr.TryParse("2.188.241.187/32", out var cfgEp) ? cfgEp : default, installed);
        Assert.Contains(WfpIpv4Cidr.TryParse("162.159.193.5/32", out var liveEp) ? liveEp : default, installed);
        Assert.Contains(WfpIpv4Cidr.TryParse("87.107.13.158/32", out var corpEp) ? corpEp : default, installed);
        Assert.Contains(@"C:\Games\Launcher.exe", physBackend.CurrentSpec!.PermittedBypassExePaths);
        Assert.Contains(@"C:\Games\Sub\Game.exe", physBackend.CurrentSpec.PermittedBypassExePaths);

        // 3. Fast-path DNS bypass route injection immediately permits the resolved IPv4 in WFP
        rm.EnsureBypassHostsInKernel(new[] { "185.143.233.120" }, "digikala.com");
        Assert.Contains(WfpIpv4Cidr.TryParse("185.143.233.120/32", out var digiCidr) ? digiCidr : default, physBackend.GetInstalledCidrsSnapshot());

        // 4. Live UI toggle off -> disengages; toggle back on -> re-engages
        settings.BlockWebRtcLeak = false;
        tm.OnBlockWebRtcLeakToggled(false);
        Assert.False(physCoord.IsActive);

        settings.BlockWebRtcLeak = true;
        tm.OnBlockWebRtcLeakToggled(true);
        Assert.True(physCoord.IsActive);

        // 5. Disconnect VPN while corporate tunnel stays connected -> guard MUST disengage!
        Assert.True(await tm.DisconnectTunnelAsync("Laptops109"));
        Assert.False(physCoord.IsActive);
        Assert.Contains("mborhani-office", tm.ActiveTunnels);

        await tm.DisconnectAllAsync();
    }
}
