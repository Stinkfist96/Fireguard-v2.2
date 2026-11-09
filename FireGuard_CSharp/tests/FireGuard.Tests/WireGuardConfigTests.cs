using FireGuard.Models;

namespace FireGuard.Tests;

public class WireGuardConfigTests
{
    private const string SampleMultiPeerConfig = @"
[Interface]
PrivateKey = aaaaaa111111=
Address = 10.200.200.2/24, fd00::2/64
DNS = 1.1.1.1, corp.local, 8.8.8.8
ListenPort = 51820
MTU = 1420
CustomKey = CustomValue

[Peer]
PublicKey = peer1pubkey=
PresharedKey = psk1=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.1:51820
PersistentKeepalive = 25
PeerTag = Primary

[Peer]
PublicKey = peer2pubkey=
AllowedIPs = 10.0.0.0/8, 172.16.0.0/12
Endpoint = vpn.company.net:443
PersistentKeepalive = 30

[Peer]
PublicKey = peer3pubkey=
AllowedIPs = 192.168.10.0/24
Endpoint = [2001:db8::1]:51820
";

    [Fact]
    public void ParseContent_ShouldParseMultiPeerConfigAccurately()
    {
        var config = WireGuardConfig.ParseContent(SampleMultiPeerConfig);

        Assert.Equal("aaaaaa111111=", config.Interface.PrivateKey);
        Assert.Equal("10.200.200.2/24, fd00::2/64", config.Interface.Address);
        Assert.Equal("1.1.1.1, corp.local, 8.8.8.8", config.Interface.DNS);
        Assert.Equal(51820, config.Interface.ListenPort);
        Assert.Equal(1420, config.Interface.MTU);
        Assert.Equal("CustomValue", config.Interface.Extra["CustomKey"]);

        Assert.Equal(3, config.Peers.Count);

        var peer1 = config.Peers[0];
        Assert.Equal("peer1pubkey=", peer1.PublicKey);
        Assert.Equal("psk1=", peer1.PresharedKey);
        Assert.Equal("0.0.0.0/0, ::/0", peer1.AllowedIPs);
        Assert.Equal("198.51.100.1:51820", peer1.Endpoint);
        Assert.Equal(25, peer1.PersistentKeepalive);
        Assert.Equal("Primary", peer1.Extra["PeerTag"]);

        var peer2 = config.Peers[1];
        Assert.Equal("peer2pubkey=", peer2.PublicKey);
        Assert.Equal("10.0.0.0/8, 172.16.0.0/12", peer2.AllowedIPs);
        Assert.Equal("vpn.company.net:443", peer2.Endpoint);
        Assert.Equal(30, peer2.PersistentKeepalive);

        var peer3 = config.Peers[2];
        Assert.Equal("peer3pubkey=", peer3.PublicKey);
        Assert.Equal("192.168.10.0/24", peer3.AllowedIPs);
        Assert.Equal("[2001:db8::1]:51820", peer3.Endpoint);

        Assert.NotNull(config.FirstPeer);
        Assert.Same(peer1, config.FirstPeer);
    }

    [Fact]
    public void IsDefaultGatewayConfig_ShouldDetectDefaultRoute()
    {
        var config = WireGuardConfig.ParseContent(SampleMultiPeerConfig);
        Assert.True(config.IsDefaultGatewayConfig());
        Assert.True(WireGuardConfig.IsDefaultGatewayConfig(SampleMultiPeerConfig));

        var corporateConfig = @"
[Interface]
PrivateKey = aaaaaa111111=
Address = 10.0.0.5/24

[Peer]
PublicKey = pubkey=
AllowedIPs = 10.0.0.0/8, 192.168.1.0/24
Endpoint = 1.2.3.4:51820
";
        Assert.False(WireGuardConfig.IsDefaultGatewayConfig(corporateConfig));
        var parsedCorp = WireGuardConfig.ParseContent(corporateConfig);
        Assert.False(parsedCorp.IsDefaultGatewayConfig());
    }

    [Fact]
    public void PrepareConfigWithLocalDns_DefaultGateway_ShouldSplitAndClamp()
    {
        var prepared = WireGuardConfig.PrepareConfigWithLocalDns(SampleMultiPeerConfig, "127.0.0.1", 1280);

        // DNS should be replaced with 127.0.0.1
        Assert.Contains("DNS = 127.0.0.1", prepared);
        Assert.DoesNotContain("DNS = 1.1.1.1", prepared);

        // MTU 1420 should be clamped to 1280
        Assert.Contains("MTU = 1280", prepared);
        Assert.DoesNotContain("MTU = 1420", prepared);

        // 0.0.0.0/0 should be split to 0.0.0.0/1, 128.0.0.0/1
        Assert.Contains("0.0.0.0/1, 128.0.0.0/1", prepared);
        Assert.DoesNotContain("0.0.0.0/0", prepared);

        // ::/0 must be stripped
        Assert.DoesNotContain("::/0", prepared);

        // Subnet peer allowed IPs should remain intact
        Assert.Contains("10.0.0.0/8, 172.16.0.0/12", prepared);
    }

    [Fact]
    public void PrepareConfigWithLocalDns_MissingDnsAndMtu_ShouldInjectBoth()
    {
        var minimalConfig = @"
[Interface]
PrivateKey = privkey=
Address = 10.0.0.2/32

[Peer]
PublicKey = pubkey=
AllowedIPs = 0.0.0.0/0
Endpoint = 1.2.3.4:51820
";
        var prepared = WireGuardConfig.PrepareConfigWithLocalDns(minimalConfig, "127.0.0.1", 1280);

        Assert.Contains("DNS = 127.0.0.1", prepared);
        Assert.Contains("MTU = 1280", prepared);
        Assert.Contains("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1", prepared);
    }

    [Fact]
    public void PrepareConfigWithLocalDns_CorporateSubnetOnly_ShouldKeepMtuAndAllowedIpsUntouched()
    {
        var corporateConfig = @"
[Interface]
PrivateKey = privkey=
Address = 10.0.0.2/32
DNS = 10.0.0.1
MTU = 1420

[Peer]
PublicKey = pubkey=
AllowedIPs = 10.0.0.0/8
Endpoint = 1.2.3.4:51820
";
        var prepared = WireGuardConfig.PrepareConfigWithLocalDns(corporateConfig, "127.0.0.1", 1280);

        // DNS is routed to local DNS to prevent leaks
        Assert.Contains("DNS = 127.0.0.1", prepared);
        Assert.DoesNotContain("DNS = 10.0.0.1", prepared);

        // MTU and AllowedIPs must be untouched for corporate/subnet tunnels
        Assert.Contains("MTU = 1420", prepared);
        Assert.Contains("AllowedIPs = 10.0.0.0/8", prepared);
    }

    [Fact]
    public void ParseConfigDnsAndDomains_ShouldExtractServersAndDomains()
    {
        var (servers, domains) = WireGuardConfig.ParseConfigDnsAndDomains(SampleMultiPeerConfig);

        Assert.Contains("1.1.1.1", servers);
        Assert.Contains("8.8.8.8", servers);
        Assert.Contains("corp.local", domains);
        Assert.Equal(2, servers.Count);
        Assert.Single(domains);
    }

    [Fact]
    public void ParseConfigEndpoints_ShouldExtractAllEndpointsWithoutPorts()
    {
        var endpoints = WireGuardConfig.ParseConfigEndpoints(SampleMultiPeerConfig);

        Assert.Equal(3, endpoints.Count);
        Assert.Contains("198.51.100.1", endpoints);
        Assert.Contains("vpn.company.net", endpoints);
        Assert.Contains("2001:db8::1", endpoints);
    }

    [Fact]
    public void ToConfigString_RoundTripPreservesConfiguration()
    {
        var original = WireGuardConfig.ParseContent(SampleMultiPeerConfig);
        var serialized = original.ToConfigString();
        var reloaded = WireGuardConfig.ParseContent(serialized);

        Assert.Equal(original.Interface.PrivateKey, reloaded.Interface.PrivateKey);
        Assert.Equal(original.Interface.Address, reloaded.Interface.Address);
        Assert.Equal(original.Peers.Count, reloaded.Peers.Count);
        for (int i = 0; i < original.Peers.Count; i++)
        {
            Assert.Equal(original.Peers[i].PublicKey, reloaded.Peers[i].PublicKey);
            Assert.Equal(original.Peers[i].Endpoint, reloaded.Peers[i].Endpoint);
            Assert.Equal(original.Peers[i].AllowedIPs, reloaded.Peers[i].AllowedIPs);
        }
    }

    [Fact]
    public void ParseContent_EmptyOrWhitespace_ReturnsEmptyConfig()
    {
        var config1 = WireGuardConfig.ParseContent("");
        Assert.Empty(config1.Interface.PrivateKey);
        Assert.Empty(config1.Peers);

        var config2 = WireGuardConfig.ParseContent("   \r\n \n   ");
        Assert.Empty(config2.Interface.PrivateKey);
        Assert.Empty(config2.Peers);
    }

    [Fact]
    public void PrepareConfigWithLocalDns_EdgeCases_MalformedMtuAndWhitespace()
    {
        var malformedMtu = @"
[Interface]
PrivateKey = key1=
Address = 10.0.0.1/32
MTU = notanumber
DNS = 9.9.9.9

[Peer]
PublicKey = pkey=
AllowedIPs =   0.0.0.0/0  ,  ::/0  ,  10.10.0.0/16
Endpoint = 5.6.7.8:1234
";
        var prepared = WireGuardConfig.PrepareConfigWithLocalDns(malformedMtu, "127.0.0.1", 1280);

        Assert.Contains("MTU = 1280", prepared);
        Assert.Contains("DNS = 127.0.0.1", prepared);
        Assert.Contains("0.0.0.0/1, 128.0.0.0/1, 10.10.0.0/16", prepared);
        Assert.DoesNotContain("::/0", prepared);
    }

    [Fact]
    public void ParseConfigEndpoints_DeduplicatesAndHandlesBracketedIpv6()
    {
        var multiEndpointConfig = @"
[Peer]
Endpoint = 1.1.1.1:51820

[Peer]
Endpoint = 1.1.1.1:51820

[Peer]
Endpoint = [fe80::1]:51820

[Peer]
Endpoint = simplehost
";
        var endpoints = WireGuardConfig.ParseConfigEndpoints(multiEndpointConfig);
        Assert.Equal(3, endpoints.Count);
        Assert.Contains("1.1.1.1", endpoints);
        Assert.Contains("fe80::1", endpoints);
        Assert.Contains("simplehost", endpoints);
    }

    [Fact]
    public void ParseContent_WithInlineComments_StripsCommentsFromValuesAndNumericFields()
    {
        var configWithComments = @"
[Interface]
PrivateKey = aaaaaa111111= # super secret key
Address = 10.200.200.2/24 # internal IP
DNS = 1.1.1.1 # Cloudflare, 8.8.8.8 # Google
ListenPort = 51820 # default WG port
MTU = 1420 ; custom MTU

[Peer]
PublicKey = peer1pubkey= # peer key
AllowedIPs = 0.0.0.0/0 # all internet, ::/0 # ipv6
Endpoint = vpn.company.com:51820 # main server
PersistentKeepalive = 25 # NAT keepalive
";
        var config = WireGuardConfig.ParseContent(configWithComments);

        Assert.Equal("aaaaaa111111=", config.Interface.PrivateKey);
        Assert.Equal("10.200.200.2/24", config.Interface.Address);
        Assert.Equal("1.1.1.1, 8.8.8.8", config.Interface.DNS);
        Assert.Equal(51820, config.Interface.ListenPort);
        Assert.Equal(1420, config.Interface.MTU);

        Assert.Single(config.Peers);
        var peer = config.Peers[0];
        Assert.Equal("peer1pubkey=", peer.PublicKey);
        Assert.Equal("0.0.0.0/0, ::/0", peer.AllowedIPs);
        Assert.Equal("vpn.company.com:51820", peer.Endpoint);
        Assert.Equal(25, peer.PersistentKeepalive);
    }

    [Fact]
    public void ParseConfigDnsAndDomains_WithInlineComments_ExtractsServersAndDomainsAccurately()
    {
        var configWithComments = @"
[Interface]
DNS = 1.1.1.1 # Cloudflare DNS, corp.local # company domain, 8.8.8.8 # Google

[Peer]
Endpoint = 1.2.3.4:51820
";
        var (servers, domains) = WireGuardConfig.ParseConfigDnsAndDomains(configWithComments);

        Assert.Equal(2, servers.Count);
        Assert.Contains("1.1.1.1", servers);
        Assert.Contains("8.8.8.8", servers);

        Assert.Single(domains);
        Assert.Equal("corp.local", domains[0]);
    }

    [Fact]
    public void ParseConfigEndpoints_UnbracketedIpv6_PreservesExactIpWithoutTruncation()
    {
        var config = @"
[Peer]
Endpoint = 2001:db8::1

[Peer]
Endpoint = [2001:db8::2]:51820

[Peer]
Endpoint = 192.168.1.1:51820 # router
";
        var endpoints = WireGuardConfig.ParseConfigEndpoints(config);

        Assert.Equal(3, endpoints.Count);
        Assert.Contains("2001:db8::1", endpoints);
        Assert.Contains("2001:db8::2", endpoints);
        Assert.Contains("192.168.1.1", endpoints);
    }

    [Fact]
    public void IsDefaultGatewayConfig_DetectsPreSplitGatewayRoutes()
    {
        var splitGatewayConfig = @"
[Interface]
PrivateKey = key1=

[Peer]
PublicKey = pkey=
AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, 10.0.0.0/8
";
        Assert.True(WireGuardConfig.IsDefaultGatewayConfig(splitGatewayConfig));
        var parsed = WireGuardConfig.ParseContent(splitGatewayConfig);
        Assert.True(parsed.IsDefaultGatewayConfig());
    }

    [Fact]
    public void PrepareConfigWithLocalDns_WithInlineCommentsOnAllowedIps_SplitsAndClampsProperly()
    {
        var config = @"
[Interface]
PrivateKey = key1=
Address = 10.0.0.2/24
DNS = 1.1.1.1 # Cloudflare
MTU = 1420 # high MTU

[Peer]
PublicKey = pubkey=
AllowedIPs = 0.0.0.0/0 # default route, ::/0 # dead ipv6, 10.0.0.0/8 # subnet
Endpoint = 1.2.3.4:51820
";
        var prepared = WireGuardConfig.PrepareConfigWithLocalDns(config, "127.0.0.1", 1280);

        Assert.Contains("DNS = 127.0.0.1", prepared);
        Assert.Contains("MTU = 1280", prepared);
        Assert.Contains("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, 10.0.0.0/8", prepared);
        Assert.DoesNotContain("::/0", prepared);
    }

    [Fact]
    public void ExtractHostOrIpFromEndpoint_VariousFormats_StripsPortAccurately()
    {
        Assert.Equal("198.51.100.1", WireGuardConfig.ExtractHostOrIpFromEndpoint("198.51.100.1:51820"));
        Assert.Equal("vpn.example.com", WireGuardConfig.ExtractHostOrIpFromEndpoint("vpn.example.com:51820"));
        Assert.Equal("2001:db8::1", WireGuardConfig.ExtractHostOrIpFromEndpoint("[2001:db8::1]:51820"));
        Assert.Equal("2001:db8::1", WireGuardConfig.ExtractHostOrIpFromEndpoint("[2001:db8::1]"));
        Assert.Equal("198.51.100.1", WireGuardConfig.ExtractHostOrIpFromEndpoint("198.51.100.1"));
        Assert.Equal("vpn.example.com", WireGuardConfig.ExtractHostOrIpFromEndpoint("vpn.example.com"));
        Assert.Equal("", WireGuardConfig.ExtractHostOrIpFromEndpoint(""));
    }

    [Fact]
    public void PrepareConfigWithLocalDns_MissingInterfaceHeader_PrependsInterfaceAndLocalDns()
    {
        var rawConfig = @"
[Peer]
PublicKey = pubkey=
AllowedIPs = 0.0.0.0/0
Endpoint = 1.2.3.4:51820
";
        var prepared = WireGuardConfig.PrepareConfigWithLocalDns(rawConfig, "127.0.0.1", 1280);

        Assert.Contains("[Interface]", prepared);
        Assert.Contains("DNS = 127.0.0.1", prepared);
        Assert.Contains("MTU = 1280", prepared);
        Assert.Contains("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1", prepared);
    }
}
