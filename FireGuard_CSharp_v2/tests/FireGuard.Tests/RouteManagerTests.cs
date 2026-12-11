using System.IO;
using System.Net;
using System.Text.Json;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class RouteManagerTests : IDisposable
{
    private readonly string _tempStateFile;

    public RouteManagerTests()
    {
        _tempStateFile = Path.Combine(Path.GetTempPath(), $"fireguard_test_routes_{Guid.NewGuid():N}.json");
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
        catch
        {
            // Ignore cleanup errors
        }
    }

    private class MockRouteBackend : IRouteBackend
    {
        public List<(IPAddress destination, int prefix, IPAddress gateway, uint? ifIndex, uint metric)> AddedRoutes { get; } = new();
        public List<(IPAddress destination, int prefix, IPAddress? gateway, uint? ifIndex)> DeletedRoutes { get; } = new();
        public bool FailAdd { get; set; }
        public bool FailDelete { get; set; }
        public Func<IPAddress, int, IPAddress?, uint?, bool?>? KernelExistsHandler { get; set; }
        public Func<ushort, IReadOnlyList<NativeRouteHelper.KernelRouteInfo>?>? KernelSnapshotHandler { get; set; }

        public bool AddRoute(IPAddress destination, int prefixLength, IPAddress gateway, uint? interfaceIndex, uint metric)
        {
            if (FailAdd) return false;
            AddedRoutes.Add((destination, prefixLength, gateway, interfaceIndex, metric));
            return true;
        }

        public bool DeleteRoute(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
        {
            if (FailDelete) return false;
            DeletedRoutes.Add((destination, prefixLength, gateway, interfaceIndex));
            return true;
        }

        public bool? RouteExistsInKernel(IPAddress destination, int prefixLength, IPAddress? gateway, uint? interfaceIndex)
        {
            return KernelExistsHandler?.Invoke(destination, prefixLength, gateway, interfaceIndex);
        }

        public IReadOnlyList<NativeRouteHelper.KernelRouteInfo>? GetKernelRouteSnapshot(ushort family)
        {
            return KernelSnapshotHandler?.Invoke(family);
        }
    }

    private class MockGatewayDetector : IPhysicalGatewayDetector
    {
        public string? GatewayIp { get; set; } = "192.168.1.1";
        public int? InterfaceIndex { get; set; } = 25;
        public string? InterfaceAlias { get; set; } = "Wi-Fi";

        public (string? gatewayIp, int? interfaceIndex, string? interfaceAlias) DetectGateway()
        {
            return (GatewayIp, InterfaceIndex, InterfaceAlias);
        }
    }

    [Fact]
    public void DetectPhysicalGateway_WithMockDetector_SetsPropertiesCorrectly()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector
        {
            GatewayIp = "10.0.0.1",
            InterfaceIndex = 42,
            InterfaceAlias = "Ethernet 1"
        };

        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);
        var (gw, ifIndex, alias) = manager.DetectPhysicalGateway();

        Assert.Equal("10.0.0.1", gw);
        Assert.Equal(42, ifIndex);
        Assert.Equal("Ethernet 1", alias);
        Assert.Equal("10.0.0.1", manager.PhysicalGateway);
        Assert.Equal(42, manager.InterfaceIndex);
        Assert.Equal("Ethernet 1", manager.InterfaceAlias);
    }

    [Fact]
    public void SetManualGateway_OverridesGatewayAndInterface()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.SetManualGateway("172.20.10.1", 12, "Cellular");

        Assert.Equal("172.20.10.1", manager.PhysicalGateway);
        Assert.Equal(12, manager.InterfaceIndex);
        Assert.Equal("Cellular", manager.InterfaceAlias);
    }

    [Fact]
    public void AddBypassHost_ValidPublicIp_InjectsRouteAndPersistsState()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 10 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        var result = manager.AddBypassHost("1.1.1.1", "cloudflare-dns.com");

        Assert.True(result);
        Assert.Single(mockBackend.AddedRoutes);
        Assert.Equal("1.1.1.1", mockBackend.AddedRoutes[0].destination.ToString());
        Assert.Equal(32, mockBackend.AddedRoutes[0].prefix);
        Assert.Equal("192.168.1.1", mockBackend.AddedRoutes[0].gateway.ToString());
        Assert.Equal(10u, mockBackend.AddedRoutes[0].ifIndex);

        // Verify active routes dictionary
        Assert.True(manager.ActiveRoutes.ContainsKey("1.1.1.1"));
        var entry = manager.ActiveRoutes["1.1.1.1"];
        Assert.Equal("host", entry.Type);
        Assert.Equal("cloudflare-dns.com", entry.Domain);
        Assert.Equal("192.168.1.1", entry.Gateway);
        Assert.Equal(10, entry.InterfaceIndex);

        // Verify persistence to JSON file
        Assert.True(File.Exists(_tempStateFile));
        var json = File.ReadAllText(_tempStateFile);
        Assert.Contains("1.1.1.1", json);
        Assert.Contains("cloudflare-dns.com", json);
    }

    [Fact]
    public void AddBypassHosts_MultipleIps_FiltersLoopbackAndPrivateByDefault()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 15 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        var ips = new[]
        {
            "8.8.8.8",
            "127.0.0.1",       // Loopback -> filtered
            "0.0.0.0",         // Zero -> filtered
            "10.0.0.5",        // Private RFC1918 -> filtered
            "192.168.1.50",    // Private RFC1918 -> filtered
            "1.0.0.1",
            "invalid-ip"       // Invalid -> filtered
        };

        var added = manager.AddBypassHosts(ips, "dns", allowPrivate: false);

        Assert.Equal(2, added.Count);
        Assert.Contains("8.8.8.8", added);
        Assert.Contains("1.0.0.1", added);
        Assert.DoesNotContain("127.0.0.1", added);
        Assert.DoesNotContain("10.0.0.5", added);
        Assert.Equal(2, mockBackend.AddedRoutes.Count);
    }

    [Fact]
    public void AddBypassHosts_WhenAllowPrivateIsTrue_IncludesPrivateIps()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 15 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        var ips = new[] { "10.0.0.5", "192.168.1.50" };
        var added = manager.AddBypassHosts(ips, "internal", allowPrivate: true);

        Assert.Equal(2, added.Count);
        Assert.Contains("10.0.0.5", added);
        Assert.Contains("192.168.1.50", added);
    }

    [Fact]
    public void AddBypassCidr_ValidCidr_ComputesNetworkAndMaskCorrectly()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 7 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        var result = manager.AddBypassCidr("192.168.1.120/24", "LAN Subnet");

        Assert.True(result);
        Assert.Single(mockBackend.AddedRoutes);
        Assert.Equal("192.168.1.0", mockBackend.AddedRoutes[0].destination.ToString());
        Assert.Equal(24, mockBackend.AddedRoutes[0].prefix);
        Assert.Equal("192.168.1.1", mockBackend.AddedRoutes[0].gateway.ToString());

        Assert.True(manager.ActiveRoutes.ContainsKey("192.168.1.0/24"));
        var entry = manager.ActiveRoutes["192.168.1.0/24"];
        Assert.Equal("cidr", entry.Type);
        Assert.Equal("LAN Subnet", entry.Domain);
    }

    [Fact]
    public void AddBypassCidr_InvalidCidr_ReturnsFalse()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        Assert.False(manager.AddBypassCidr(""));
        Assert.False(manager.AddBypassCidr("999.999.999.999/24"));
        Assert.False(manager.AddBypassCidr("192.168.1.1/35"));
        Assert.Empty(mockBackend.AddedRoutes);
    }

    [Fact]
    public void RemoveBypassRoute_ExistingHost_DeletesRouteAndUpdatesState()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.AddBypassHost("9.9.9.9", "quad9");
        Assert.Single(manager.ActiveRoutes);

        var deleted = manager.RemoveBypassRoute("9.9.9.9");

        Assert.True(deleted);
        Assert.Empty(manager.ActiveRoutes);
        Assert.Single(mockBackend.DeletedRoutes);
        Assert.Equal("9.9.9.9", mockBackend.DeletedRoutes[0].destination.ToString());
        Assert.Equal(32, mockBackend.DeletedRoutes[0].prefix);

        // Verify JSON file is updated
        var json = File.ReadAllText(_tempStateFile);
        Assert.DoesNotContain("9.9.9.9", json);
    }

    [Fact]
    public void CleanupAllRoutes_MultipleRoutes_DeletesAllAndEmptiesState()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.AddBypassHost("1.1.1.1", "cf");
        manager.AddBypassHost("8.8.8.8", "google");
        manager.AddBypassCidr("10.0.0.0/8", "corp");

        Assert.Equal(3, manager.ActiveRoutes.Count);

        var cleanedCount = manager.CleanupAllRoutes();

        Assert.Equal(3, cleanedCount);
        Assert.Empty(manager.ActiveRoutes);
        Assert.Equal(3, mockBackend.DeletedRoutes.Count);

        var json = File.ReadAllText(_tempStateFile);
        var entries = JsonSerializer.Deserialize<Dictionary<string, ActiveRouteEntry>>(json);
        Assert.NotNull(entries);
        Assert.Empty(entries);
    }

    [Fact]
    public void RecoverAndCleanupOrphanedRoutes_OnStartup_DeletesLeftoverRoutesAndResetsFile()
    {
        // Pre-populate state file simulating a crashed previous run
        var orphanData = new Dictionary<string, ActiveRouteEntry>
        {
            ["1.2.3.4"] = new()
            {
                Type = "host",
                Domain = "crashed-host.com",
                AddedAt = 1000,
                Gateway = "192.168.1.1",
                InterfaceIndex = 5
            },
            ["172.16.0.0/16"] = new()
            {
                Type = "cidr",
                Domain = "crashed-cidr",
                AddedAt = 1000,
                Gateway = "192.168.1.1",
                InterfaceIndex = 5
            }
        };

        File.WriteAllText(_tempStateFile, JsonSerializer.Serialize(orphanData));

        var mockBackend = new MockRouteBackend();
        // RouteManager initialized with autoCleanupOrphaned = true
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: true);

        // Verify the orphaned routes were deleted via backend
        Assert.Equal(2, mockBackend.DeletedRoutes.Count);
        var dests = mockBackend.DeletedRoutes.Select(r => r.destination.ToString()).ToList();
        Assert.Contains("1.2.3.4", dests);
        Assert.Contains("172.16.0.0", dests);

        // Verify state is clean
        Assert.Empty(manager.ActiveRoutes);
        var fileContent = File.ReadAllText(_tempStateFile);
        Assert.Equal("{}", fileContent.Trim());
    }

    [Fact]
    public void GetActiveRoutesList_FormatsForDisplayProperly()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.AddBypassHost("4.2.2.2", "level3");
        var displayList = manager.GetActiveRoutesList();

        Assert.Single(displayList);
        var item = displayList[0];
        Assert.Equal("4.2.2.2", item.Target);
        Assert.Equal("level3", item.Domain);
        Assert.Equal("192.168.1.1", item.Gateway);
        Assert.Equal("host", item.Type);
        Assert.Matches(@"^\d{2}:\d{2}:\d{2}$", item.AddedAt);
    }

    [Theory]
    [InlineData("WireGuard Tunnel", "WireGuard Adapter", true)]
    [InlineData("Wintun Userspace Tunnel", "Wintun", true)]
    [InlineData("TAP-Windows Adapter V9", "TAP Network Adapter", true)]
    [InlineData("OpenVPN TAP", "TAP-Win32", true)]
    [InlineData("Tailscale", "Tailscale Tunnel", true)]
    [InlineData("ZeroTier One", "ZeroTier Virtual Port", true)]
    [InlineData("NordLynx", "NordLynx Tunnel", true)]
    [InlineData("Cloudflare WARP", "CloudflareWARP Adapter", true)]
    [InlineData("Cisco AnyConnect", "AnyConnect Virtual Adapter", true)]
    [InlineData("FortiClient", "Fortinet SSL VPN", true)]
    [InlineData("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet", true)]
    [InlineData("Ethernet", "Realtek PCIe GbE Family Controller", false)]
    [InlineData("Wi-Fi 2", "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card", false)]
    [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6 AX200 160MHz", false)]
    public void PhysicalGatewayDetector_IsVirtualAdapter_DetectsVirtualAdaptersCorrectly(string name, string desc, bool expectedVirtual)
    {
        var isVirtual = PhysicalGatewayDetector.IsVirtualAdapter(name, desc);
        Assert.Equal(expectedVirtual, isVirtual);
    }

    [Fact]
    public void AddBypassHosts_WhenAllAlreadyActive_ReturnsEmptyList()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        var firstAdd = manager.AddBypassHosts(new[] { "1.1.1.1", "8.8.8.8" });
        Assert.Equal(2, firstAdd.Count);

        // Calling again with the same IPs should return 0 newly added routes
        var secondAdd = manager.AddBypassHosts(new[] { "1.1.1.1", "8.8.8.8" });
        Assert.Empty(secondAdd);
    }

    [Fact]
    public void AddBypassHosts_GatewayIpPreserved_EvenWhenPrivate()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 12 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        // 192.168.1.1 is private RFC1918, but is also the physical gateway
        // With allowPrivate: false, 192.168.1.1 should still be allowed, while 192.168.1.50 is filtered
        var added = manager.AddBypassHosts(new[] { "192.168.1.1", "192.168.1.50" }, allowPrivate: false);

        Assert.Single(added);
        Assert.Equal("192.168.1.1", added[0]);
    }

    [Fact]
    public void RemoveBypassRoute_UsesStoredGatewayAndInterfaceIndex()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.SetManualGateway("10.50.0.1", 88, "VPN-Adjacent");
        manager.AddBypassHost("1.2.3.4");

        // Now change active gateway on the manager
        manager.SetManualGateway("192.168.1.1", 10, "Wi-Fi");

        // When removing 1.2.3.4, it should delete using the recorded 10.50.0.1 and index 88
        var removed = manager.RemoveBypassRoute("1.2.3.4");
        Assert.True(removed);
        Assert.Single(mockBackend.DeletedRoutes);
        Assert.Equal("10.50.0.1", mockBackend.DeletedRoutes[0].gateway?.ToString());
        Assert.Equal(88u, mockBackend.DeletedRoutes[0].ifIndex);
    }

    [Fact]
    public void RecoverAndCleanupOrphanedRoutes_CorruptedJsonFile_ResetsFileToEmptyObjectWithoutCrashing()
    {
        // Write corrupted non-JSON content
        File.WriteAllText(_tempStateFile, "{ invalid json content ... truncated");

        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        var cleaned = manager.RecoverAndCleanupOrphanedRoutes();

        Assert.Equal(0, cleaned);
        Assert.Empty(manager.ActiveRoutes);
        Assert.True(File.Exists(_tempStateFile));
        Assert.Equal("{}", File.ReadAllText(_tempStateFile).Trim());
    }

    [Fact]
    public void GetActiveRoutesList_OrderedByAddedAtDescending()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.AddBypassHost("1.1.1.1", "first");
        Thread.Sleep(20);
        manager.AddBypassHost("2.2.2.2", "second");

        var list = manager.GetActiveRoutesList();
        Assert.Equal(2, list.Count);
        Assert.Equal("2.2.2.2", list[0].Target);
        Assert.Equal("1.1.1.1", list[1].Target);
    }

    [Fact]
    public void RealSystem_DetectPhysicalGateway_SuccessfullyFindsPhysicalGatewayOrCompletesGracefully()
    {
        var detector = new PhysicalGatewayDetector();
        var (gw, ifIndex, alias) = detector.DetectGateway();

        // On the real host running this test, an active physical connection exists
        if (gw != null)
        {
            Assert.True(IPAddress.TryParse(gw, out _));
            Assert.False(gw.StartsWith("127."));
            Assert.False(gw == "0.0.0.0");
        }
    }

    [Fact]
    public void AddIpv6LeakProtection_AddsBlackholeRouteToBackendAndState()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        Assert.False(manager.IsIpv6LeakProtectionActive);
        var success = manager.AddIpv6LeakProtection();

        Assert.True(success);
        Assert.True(manager.IsIpv6LeakProtectionActive);
        Assert.Single(mockBackend.AddedRoutes);

        var added = mockBackend.AddedRoutes[0];
        Assert.Equal(IPAddress.Parse("2000::"), added.destination);
        Assert.Equal(3, added.prefix);
        Assert.Equal(IPAddress.IPv6Loopback, added.gateway);
        Assert.Equal(1u, added.ifIndex);

        // Calling again is idempotent
        Assert.True(manager.AddIpv6LeakProtection());
        Assert.Single(mockBackend.AddedRoutes);
    }

    [Fact]
    public void RemoveIpv6LeakProtection_DeletesRouteAndClearsState()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.AddIpv6LeakProtection();
        Assert.True(manager.IsIpv6LeakProtectionActive);

        var removed = manager.RemoveIpv6LeakProtection();
        Assert.True(removed);
        Assert.False(manager.IsIpv6LeakProtectionActive);
        Assert.Single(mockBackend.DeletedRoutes);

        var deleted = mockBackend.DeletedRoutes[0];
        Assert.Equal(IPAddress.Parse("2000::"), deleted.destination);
        Assert.Equal(3, deleted.prefix);
    }

    [Fact]
    public void AddBypassCidr_Ipv6Cidr_AddsToBackendAndState()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        var added = manager.AddBypassCidr("2001:db8::/32", "IPv6 Test Subnet");
        Assert.True(added);
        Assert.True(manager.ActiveRoutes.ContainsKey("2001:db8::/32"));
        Assert.Single(mockBackend.AddedRoutes);

        var r = mockBackend.AddedRoutes[0];
        Assert.Equal(IPAddress.Parse("2001:db8::"), r.destination);
        Assert.Equal(32, r.prefix);
        Assert.Equal(IPAddress.IPv6Loopback, r.gateway);
        Assert.Equal(1u, r.ifIndex);
    }

    [Fact]
    public void CleanupAllRoutes_RemovesIpv6Routes()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        manager.AddBypassHost("1.1.1.1", "bypass-test");
        manager.AddIpv6LeakProtection();

        Assert.Equal(2, manager.ActiveRoutes.Count);

        var cleanedCount = manager.CleanupAllRoutes();
        Assert.Equal(2, cleanedCount);
        Assert.Empty(manager.ActiveRoutes);
        Assert.Equal(2, mockBackend.DeletedRoutes.Count);
        Assert.Contains(mockBackend.DeletedRoutes, r => r.destination.Equals(IPAddress.Parse("2000::")) && r.prefix == 3);
        Assert.Contains(mockBackend.DeletedRoutes, r => r.destination.Equals(IPAddress.Parse("1.1.1.1")) && r.prefix == 32);
    }

    [Fact]
    public void RecoverAndCleanupOrphanedRoutes_CleansUpOrphanedIpv6Routes()
    {
        var entries = new Dictionary<string, ActiveRouteEntry>
        {
            ["1.1.1.1"] = new ActiveRouteEntry
            {
                Type = "host",
                Domain = "test.ir",
                Gateway = "192.168.1.1",
                InterfaceIndex = 15,
                AddedAt = 12345
            },
            ["2000::/3"] = new ActiveRouteEntry
            {
                Type = "ipv6_blackhole",
                Domain = "IPv6 Shield",
                Gateway = "::1",
                InterfaceIndex = 1,
                AddedAt = 12345
            }
        };

        File.WriteAllText(_tempStateFile, JsonSerializer.Serialize(entries));

        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        var cleaned = manager.RecoverAndCleanupOrphanedRoutes();
        Assert.Equal(2, cleaned);
        Assert.Contains(mockBackend.DeletedRoutes, r => r.destination.Equals(IPAddress.Parse("2000::")) && r.prefix == 3);
        Assert.Contains(mockBackend.DeletedRoutes, r => r.destination.Equals(IPAddress.Parse("1.1.1.1")) && r.prefix == 32);
    }

    [Theory]
    [InlineData("2000::/3", "2000::", 3)]
    [InlineData("2001:db8::1/64", "2001:db8::", 64)]
    [InlineData("::1/128", "::1", 128)]
    [InlineData("::1", "::1", 128)]
    public void TryParseIpv6Cidr_ValidInputs_ParsesProperly(string cidr, string expectedNet, int expectedPrefix)
    {
        var success = NativeRouteHelper.TryParseIpv6Cidr(cidr, out var net, out var prefix);
        Assert.True(success);
        Assert.Equal(IPAddress.Parse(expectedNet), net);
        Assert.Equal(expectedPrefix, prefix);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("192.168.1.1")]
    [InlineData("192.168.1.0/24")]
    [InlineData("2001:db8::/129")]
    [InlineData("2001:db8::-1")]
    [InlineData("invalid_ipv6")]
    public void TryParseIpv6Cidr_InvalidInputs_ReturnsFalse(string invalidCidr)
    {
        var success = NativeRouteHelper.TryParseIpv6Cidr(invalidCidr, out _, out _);
        Assert.False(success);
    }

    [Fact]
    public void EnsureBypassHostsInKernel_WhenWindowsPurgedRoute_ReinjectsEvenWhenTrackedInMemory()
    {
        var kernelPresent = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var mockBackend = new MockRouteBackend
        {
            KernelExistsHandler = (dest, prefix, gw, ifIdx) => kernelPresent.Contains(dest.ToString())
        };
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        // Initial add
        Assert.True(manager.AddBypassHost("185.143.232.1", "site.ir"));
        kernelPresent.Add("185.143.232.1");
        mockBackend.AddedRoutes.Clear();

        // While present in kernel, EnsureBypassHostsInKernel is a fast no-op
        var noop = manager.EnsureBypassHostsInKernel(new[] { "185.143.232.1" }, "site.ir");
        Assert.Empty(noop);
        Assert.Empty(mockBackend.AddedRoutes);

        // Simulate Windows silently purging route on Wi-Fi drop (RouteManager memory STILL tracks it!)
        kernelPresent.Clear();
        Assert.True(manager.ActiveRoutes.ContainsKey("185.143.232.1"));

        var healed = manager.EnsureBypassHostsInKernel(new[] { "185.143.232.1" }, "site.ir");
        Assert.Single(healed);
        Assert.Equal("185.143.232.1", healed[0]);
        Assert.Single(mockBackend.AddedRoutes);
        Assert.Equal("185.143.232.1", mockBackend.AddedRoutes[0].destination.ToString());
    }

    [Fact]
    public void ReconcileRoutesAfterNetworkChange_GatewayChanged_MigratesAllRoutesToNewGateway()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 10, InterfaceAlias = "Home Wi-Fi" };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        manager.AddBypassHost("185.143.232.5", "bank.ir");
        manager.AddBypassCidr("5.56.0.0/14", "Iran GeoIP Subnet");
        mockBackend.AddedRoutes.Clear();
        mockBackend.DeletedRoutes.Clear();

        // User switches from Home Wi-Fi to Mobile Hotspot
        mockDetector.GatewayIp = "192.168.43.1";
        mockDetector.InterfaceIndex = 22;
        mockDetector.InterfaceAlias = "Hotspot Wi-Fi";

        var (gwChanged, reconciled, failed) = manager.ReconcileRoutesAfterNetworkChange();

        Assert.True(gwChanged);
        Assert.Equal(2, reconciled);
        Assert.Equal(0, failed);
        Assert.Equal("192.168.43.1", manager.PhysicalGateway);
        Assert.Equal(22, manager.InterfaceIndex);
        Assert.Equal(2, mockBackend.DeletedRoutes.Count);
        Assert.All(mockBackend.DeletedRoutes, d => Assert.Equal("192.168.1.1", d.gateway?.ToString()));
        Assert.Equal(2, mockBackend.AddedRoutes.Count);
        Assert.All(mockBackend.AddedRoutes, a =>
        {
            Assert.Equal("192.168.43.1", a.gateway.ToString());
            Assert.Equal(22u, a.ifIndex);
        });
        Assert.Equal("192.168.43.1", manager.ActiveRoutes["185.143.232.5"].Gateway);
    }

    [Fact]
    public void ReconcileRoutesAfterNetworkChange_SameGatewayWithPurgedRoute_HealsOnlyMissingRoute()
    {
        var kernelRoutes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "1.1.1.1", "8.8.8.8" };
        var mockBackend = new MockRouteBackend
        {
            KernelExistsHandler = (dest, prefix, gw, ifIdx) => kernelRoutes.Contains(dest.ToString())
        };
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 10 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        manager.AddBypassHosts(new[] { "1.1.1.1", "8.8.8.8" }, "dns");
        mockBackend.AddedRoutes.Clear();

        // Simulate only 8.8.8.8 being lost from kernel
        kernelRoutes.Remove("8.8.8.8");

        var (gwChanged, reconciled, failed) = manager.ReconcileRoutesAfterNetworkChange();

        Assert.False(gwChanged);
        Assert.Equal(1, reconciled);
        Assert.Equal(0, failed);
        Assert.Single(mockBackend.AddedRoutes);
        Assert.Equal("8.8.8.8", mockBackend.AddedRoutes[0].destination.ToString());
    }

    [Fact]
    public void AddBypassCidrs_BatchInjectsAndPersistsAllValidSubnets()
    {
        var mockBackend = new MockRouteBackend();
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        var count = manager.AddBypassCidrs(new[] { "2.144.0.0/14", "5.56.0.0/14", "invalid", "2.144.0.0/14" }, "GeoIP");

        Assert.Equal(2, count);
        Assert.Equal(2, mockBackend.AddedRoutes.Count);
        Assert.True(manager.ActiveRoutes.ContainsKey("2.144.0.0/14"));
        Assert.True(manager.ActiveRoutes.ContainsKey("5.56.0.0/14"));
        var json = File.ReadAllText(_tempStateFile);
        Assert.Contains("2.144.0.0/14", json);
        Assert.Contains("5.56.0.0/14", json);
    }

    [Fact]
    public void EnsureBypassHostsInKernel_WhenPurgedAndReinjectFails_EvictsStaleRoute()
    {
        bool inKernel = true;
        var mockBackend = new MockRouteBackend
        {
            KernelExistsHandler = (dest, prefix, gw, ifIdx) => inKernel
        };
        var manager = new RouteManager(_tempStateFile, mockBackend, new MockGatewayDetector(), autoCleanupOrphaned: false);

        Assert.True(manager.AddBypassHost("185.143.232.9", "stale.ir"));
        Assert.True(manager.ActiveRoutes.ContainsKey("185.143.232.9"));

        // Windows purges route AND re-injection fails
        inKernel = false;
        mockBackend.FailAdd = true;

        var healed = manager.EnsureBypassHostsInKernel(new[] { "185.143.232.9" }, "stale.ir");
        Assert.Empty(healed);
        Assert.False(manager.ActiveRoutes.ContainsKey("185.143.232.9"));
    }

    [Fact]
    public void ReconcileRoutesAfterNetworkChange_UsesBulkSnapshotOnceAcrossManyCidrs()
    {
        int snapshotCalls = 0;
        int perRouteExistsCalls = 0;
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 10 };
        var mockBackend = new MockRouteBackend
        {
            KernelExistsHandler = (d, p, g, i) => { perRouteExistsCalls++; return true; },
            KernelSnapshotHandler = family =>
            {
                snapshotCalls++;
                // Only 2.144.0.0/14 is still present; 5.56.0.0/14 was purged
                return new List<NativeRouteHelper.KernelRouteInfo>
                {
                    new(IPAddress.Parse("2.144.0.0"), 14, IPAddress.Parse("192.168.1.1"), 10u, 1u)
                };
            }
        };

        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);
        manager.AddBypassCidrs(new[] { "2.144.0.0/14", "5.56.0.0/14", "5.200.0.0/16" }, "GeoIP");
        mockBackend.AddedRoutes.Clear();

        var (_, reconciled, failed) = manager.ReconcileRoutesAfterNetworkChange();

        Assert.Equal(1, snapshotCalls);
        Assert.Equal(0, perRouteExistsCalls);
        Assert.Equal(2, reconciled);
        Assert.Equal(0, failed);
    }

    [Fact]
    public void ReconcileRoutesAfterNetworkChange_GatewayChanged_RemovesOldRouterDomesticDnsRoute()
    {
        var mockBackend = new MockRouteBackend();
        var mockDetector = new MockGatewayDetector { GatewayIp = "192.168.1.1", InterfaceIndex = 10 };
        var manager = new RouteManager(_tempStateFile, mockBackend, mockDetector, autoCleanupOrphaned: false);

        manager.AddBypassHost("192.168.1.1", "Domestic DNS Resolver");
        manager.AddBypassHost("178.22.122.100", "Domestic DNS Resolver");
        mockBackend.AddedRoutes.Clear();
        mockBackend.DeletedRoutes.Clear();

        mockDetector.GatewayIp = "192.168.43.1";
        mockDetector.InterfaceIndex = 22;

        var (gwChanged, reconciled, failed) = manager.ReconcileRoutesAfterNetworkChange();

        Assert.True(gwChanged);
        Assert.Equal(1, reconciled); // Only 178.22.122.100 migrated
        Assert.Equal(0, failed);
        Assert.False(manager.ActiveRoutes.ContainsKey("192.168.1.1")); // Old router removed, NOT migrated!
        Assert.True(manager.ActiveRoutes.ContainsKey("178.22.122.100"));
        Assert.Equal("192.168.43.1", manager.ActiveRoutes["178.22.122.100"].Gateway);
        Assert.DoesNotContain(mockBackend.AddedRoutes, r => r.destination.ToString() == "192.168.1.1");
    }
}
