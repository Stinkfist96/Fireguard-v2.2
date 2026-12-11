using System.Net;
using System.Runtime.InteropServices;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class NativeRouteHelperTests
{
    [Fact]
    public void MibIpForwardRow2_StructSizeAndLayout_MatchesWin32Expectations()
    {
        var size = Marshal.SizeOf<NativeRouteHelper.MIB_IPFORWARD_ROW2>();
        Assert.Equal(104, size);

        NativeRouteHelper.InitializeIpForwardEntry(out var row);

        Assert.Equal(0xFFFFFFFFu, row.ValidLifetime);
        Assert.Equal(0xFFFFFFFFu, row.PreferredLifetime);
        Assert.Equal(0xFFFFFFFFu, row.Metric);
        Assert.Equal(0xFFFFFFFFu, row.Protocol);
        Assert.Equal(255, row.SitePrefixLength);
        Assert.True(row.Loopback);
        Assert.True(row.AutoconfigureAddress);
        Assert.True(row.Publish);
        Assert.True(row.Immortal);
        Assert.Equal(0u, row.Age);
        Assert.Equal(0u, row.Origin);
    }

    [Theory]
    [InlineData(0, "0.0.0.0")]
    [InlineData(8, "255.0.0.0")]
    [InlineData(16, "255.255.0.0")]
    [InlineData(24, "255.255.255.0")]
    [InlineData(32, "255.255.255.255")]
    [InlineData(22, "255.255.252.0")]
    public void PrefixLengthToSubnetMask_ReturnsCorrectMask(int prefixLength, string expectedMask)
    {
        var mask = NativeRouteHelper.PrefixLengthToSubnetMask(prefixLength);
        Assert.Equal(expectedMask, mask.ToString());
    }

    [Theory]
    [InlineData("255.0.0.0", 8)]
    [InlineData("255.255.0.0", 16)]
    [InlineData("255.255.255.0", 24)]
    [InlineData("255.255.255.255", 32)]
    [InlineData("255.255.252.0", 22)]
    public void SubnetMaskToPrefixLength_ReturnsCorrectPrefix(string maskStr, int expectedPrefix)
    {
        var mask = IPAddress.Parse(maskStr);
        var prefix = NativeRouteHelper.SubnetMaskToPrefixLength(mask);
        Assert.Equal(expectedPrefix, prefix);
    }

    [Theory]
    [InlineData("192.168.1.100/24", "192.168.1.0", 24, "255.255.255.0")]
    [InlineData("10.5.20.1/8", "10.0.0.0", 8, "255.0.0.0")]
    [InlineData("1.1.1.1", "1.1.1.1", 32, "255.255.255.255")]
    [InlineData("185.143.233.55/22", "185.143.232.0", 22, "255.255.252.0")]
    public void TryParseCidr_ValidInputs_ParsesProperly(string cidr, string expectedNet, int expectedPrefix, string expectedMask)
    {
        var success = NativeRouteHelper.TryParseCidr(cidr, out var net, out var prefix, out var mask);
        Assert.True(success);
        Assert.Equal(expectedNet, net.ToString());
        Assert.Equal(expectedPrefix, prefix);
        Assert.Equal(expectedMask, mask.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("invalid")]
    [InlineData("999.999.999.999/24")]
    [InlineData("192.168.1.1/33")]
    [InlineData("192.168.1.1/-1")]
    [InlineData("2001:db8::/32")]
    public void TryParseCidr_InvalidInputs_ReturnsFalse(string invalidCidr)
    {
        var success = NativeRouteHelper.TryParseCidr(invalidCidr, out _, out _, out _);
        Assert.False(success);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.255.255", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("10.254.1.1", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("172.32.0.1", false)] // Outside 172.16.0.0/12
    [InlineData("192.168.1.1", true)]
    [InlineData("169.254.10.20", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("224.0.0.1", true)] // Multicast
    [InlineData("239.255.255.250", true)] // SSDP Multicast
    [InlineData("255.255.255.255", true)] // Broadcast
    [InlineData("8.8.8.8", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("185.143.232.1", false)]
    public void IsPrivateOrLoopback_ClassifiesCorrectly(string ipStr, bool expected)
    {
        var ip = IPAddress.Parse(ipStr);
        var actual = NativeRouteHelper.IsPrivateOrLoopback(ip);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void InAddr_FromAndToIPAddress_RoundtripsSuccessfully()
    {
        var original = IPAddress.Parse("192.168.4.55");
        var inAddr = NativeRouteHelper.IN_ADDR.FromIPAddress(original);

        Assert.Equal(192, inAddr.Byte1);
        Assert.Equal(168, inAddr.Byte2);
        Assert.Equal(4, inAddr.Byte3);
        Assert.Equal(55, inAddr.Byte4);

        var restored = inAddr.ToIPAddress();
        Assert.Equal(original, restored);
    }

    [Fact]
    public void InAddr_NonIPv4_ThrowsArgumentException()
    {
        var ipv6 = IPAddress.Parse("2001:db8::1");
        Assert.Throws<ArgumentException>(() => NativeRouteHelper.IN_ADDR.FromIPAddress(ipv6));
    }

    [Fact]
    public void SubnetMaskToPrefixLength_NonContiguousMask_ThrowsArgumentException()
    {
        var invalidMask = IPAddress.Parse("255.0.255.0");
        Assert.Throws<ArgumentException>(() => NativeRouteHelper.SubnetMaskToPrefixLength(invalidMask));
    }

    [Fact]
    public void StructSizes_MatchWin32ExactSizes()
    {
        Assert.Equal(4, Marshal.SizeOf<NativeRouteHelper.IN_ADDR>());
        Assert.Equal(28, Marshal.SizeOf<NativeRouteHelper.SOCKADDR_INET>());
        Assert.Equal(32, Marshal.SizeOf<NativeRouteHelper.IP_ADDRESS_PREFIX>());
        Assert.Equal(104, Marshal.SizeOf<NativeRouteHelper.MIB_IPFORWARD_ROW2>());
    }

    [Fact]
    public void GetLoopbackInterfaceIndex_ReturnsValidLoopbackIndex()
    {
        var ifIndex = NativeRouteHelper.GetLoopbackInterfaceIndex();
        Assert.True(ifIndex >= 1u);
    }

    [Fact]
    public void GetKernelRoutes_LiveWindowsTable_ReturnsValidIpv4Routes()
    {
        var routes = NativeRouteHelper.GetKernelRoutes(NativeRouteHelper.AF_INET);
        Assert.NotEmpty(routes);
        Assert.All(routes, r =>
        {
            Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, r.Destination.AddressFamily);
            Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, r.NextHop.AddressFamily);
            Assert.InRange(r.PrefixLength, 0, 32);
        });
    }

    [Fact]
    public void TryGetBestRoute_LiveWindowsKernel_FindsLoopbackRoute()
    {
        var ok = NativeRouteHelper.TryGetBestRoute(IPAddress.Loopback, out var route);
        Assert.True(ok);
        Assert.NotNull(route);
        Assert.True(route.InterfaceIndex >= 1u);
        Assert.InRange(route.PrefixLength, 0, 32);
    }

    [Fact]
    public void TryGetInterfaceMetric_LiveWindowsKernel_ReadsLoopbackInterfaceMetric()
    {
        Assert.Equal(168, Marshal.SizeOf<NativeRouteHelper.MIB_IPINTERFACE_ROW>());
        var ok = NativeRouteHelper.TryGetInterfaceMetric(1u, out var metric, NativeRouteHelper.AF_INET);
        Assert.True(ok);
        Assert.InRange(metric, 1u, 10000u);
    }
}
