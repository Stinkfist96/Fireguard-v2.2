using System.Net;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class WildcardMatcherTests
{
    [Fact]
    public void NormalizePatternOrDomain_VariousInputs_NormalizesCorrectly()
    {
        // Schemes
        Assert.Equal("digikala.com", WildcardMatcher.NormalizePatternOrDomain("https://digikala.com"));
        Assert.Equal("digikala.com", WildcardMatcher.NormalizePatternOrDomain("http://digikala.com/"));
        Assert.Equal("digikala.com", WildcardMatcher.NormalizePatternOrDomain("ftp://digikala.com/sub/path?arg=1#frag"));

        // Ports
        Assert.Equal("bankmellat.ir", WildcardMatcher.NormalizePatternOrDomain("https://bankmellat.ir:443/login?q=1#top/"));
        Assert.Equal("example.com", WildcardMatcher.NormalizePatternOrDomain("example.com:8080"));

        // Trailing dots and spaces
        Assert.Equal("shaparak.ir", WildcardMatcher.NormalizePatternOrDomain("  shaparak.ir...  "));

        // Case insensitivity
        Assert.Equal("*.bankmellat.ir", WildcardMatcher.NormalizePatternOrDomain("*.BankMellat.IR"));

        // IPv4 and CIDR preservation
        Assert.Equal("192.168.1.0/24", WildcardMatcher.NormalizePatternOrDomain("192.168.1.0/24"));
        Assert.Equal("10.0.0.1", WildcardMatcher.NormalizePatternOrDomain("10.0.0.1"));
        Assert.Equal("10.0.0.1", WildcardMatcher.NormalizePatternOrDomain("https://10.0.0.1:8443/status"));

        // IPv6 bracket preservation
        Assert.Equal("2001:db8::1", WildcardMatcher.NormalizePatternOrDomain("[2001:db8::1]:8080"));
        Assert.Equal("2001:db8::1", WildcardMatcher.NormalizePatternOrDomain("https://[2001:db8::1]/index.html"));

        // Empty / Null
        Assert.Equal(string.Empty, WildcardMatcher.NormalizePatternOrDomain(null));
        Assert.Equal(string.Empty, WildcardMatcher.NormalizePatternOrDomain("   "));
    }

    [Fact]
    public void MatchesDomain_WildcardTld_MatchesCorrectly()
    {
        var matcher = new WildcardMatcher(new[] { "*.ir" });

        var (match1, rule1) = matcher.MatchesDomain("varzesh3.ir");
        Assert.True(match1);
        Assert.Equal("*.ir", rule1);

        var (match2, rule2) = matcher.MatchesDomain("sub.domain.gov.ir");
        Assert.True(match2);
        Assert.Equal("*.ir", rule2);

        var (match3, rule3) = matcher.MatchesDomain("ir");
        Assert.True(match3);
        Assert.Equal("*.ir", rule3);

        var (match4, _) = matcher.MatchesDomain("google.com");
        Assert.False(match4);

        var (match5, _) = matcher.MatchesDomain("ironman.com"); // Not an .ir domain!
        Assert.False(match5);
    }

    [Fact]
    public void MatchesDomain_ExactDomain_MatchesDomainAndSubdomains()
    {
        var matcher = new WildcardMatcher(new[] { "digikala.com" });

        var (m1, r1) = matcher.MatchesDomain("digikala.com");
        Assert.True(m1);
        Assert.Equal("digikala.com", r1);

        var (m2, r2) = matcher.MatchesDomain("api.digikala.com");
        Assert.True(m2);
        Assert.Equal("digikala.com", r2);

        var (m3, r3) = matcher.MatchesDomain("seller.marketplace.digikala.com");
        Assert.True(m3);
        Assert.Equal("digikala.com", r3);

        var (m4, _) = matcher.MatchesDomain("notdigikala.com");
        Assert.False(m4);

        var (m5, _) = matcher.MatchesDomain("digikala.com.evil.com");
        Assert.False(m5);
    }

    [Fact]
    public void MatchesDomain_SpecificityOrdering_PrefersSpecificOverBroad()
    {
        // *.bankmellat.ir should match before *.ir
        var matcher = new WildcardMatcher(new[] { "*.ir", "*.bankmellat.ir", "portal.bankmellat.ir" });

        var (m1, r1) = matcher.MatchesDomain("portal.bankmellat.ir");
        Assert.True(m1);
        Assert.Equal("portal.bankmellat.ir", r1);

        var (m2, r2) = matcher.MatchesDomain("api.bankmellat.ir");
        Assert.True(m2);
        Assert.Equal("*.bankmellat.ir", r2);

        var (m3, r3) = matcher.MatchesDomain("tehran.ir");
        Assert.True(m3);
        Assert.Equal("*.ir", r3);
    }

    [Fact]
    public void MatchesDomain_GlobPatterns_MatchesWildcardPositions()
    {
        var matcher = new WildcardMatcher(new[]
        {
            "sub.*.example.com",
            "*tehran*.ir",
            "portal-?.org"
        });

        // sub.*.example.com
        Assert.True(matcher.MatchesDomain("sub.test.example.com").IsMatch);
        Assert.True(matcher.MatchesDomain("sub.api.example.com").IsMatch);
        Assert.False(matcher.MatchesDomain("other.test.example.com").IsMatch);

        // *tehran*.ir
        Assert.True(matcher.MatchesDomain("mytehran.ir").IsMatch);
        Assert.True(matcher.MatchesDomain("tehran-traffic.ir").IsMatch);
        Assert.True(matcher.MatchesDomain("traffic.tehran.ir").IsMatch);
        Assert.False(matcher.MatchesDomain("shiraz.ir").IsMatch);

        // portal-?.org
        Assert.True(matcher.MatchesDomain("portal-1.org").IsMatch);
        Assert.True(matcher.MatchesDomain("portal-a.org").IsMatch);
        Assert.False(matcher.MatchesDomain("portal-12.org").IsMatch);
    }

    [Fact]
    public void MatchesIp_CidrSubnets_MatchesIPv4AndIPv6()
    {
        var matcher = new WildcardMatcher(new[]
        {
            "192.168.0.0/16",
            "10.50.0.0/24",
            "172.16.1.100", // Single host
            "2001:db8::/32"
        });

        // 192.168.0.0/16
        Assert.True(matcher.MatchesIp("192.168.1.1").IsMatch);
        Assert.True(matcher.MatchesIp("192.168.254.254").IsMatch);
        Assert.False(matcher.MatchesIp("192.169.1.1").IsMatch);

        // 10.50.0.0/24
        Assert.True(matcher.MatchesIp("10.50.0.1").IsMatch);
        Assert.True(matcher.MatchesIp("10.50.0.254").IsMatch);
        Assert.False(matcher.MatchesIp("10.50.1.1").IsMatch);

        // 172.16.1.100 (/32)
        Assert.True(matcher.MatchesIp("172.16.1.100").IsMatch);
        Assert.False(matcher.MatchesIp("172.16.1.101").IsMatch);

        // IPv6
        Assert.True(matcher.MatchesIp("2001:db8:85a3::8a2e:370:7334").IsMatch);
        Assert.False(matcher.MatchesIp("2001:db9::1").IsMatch);

        // Invalid IP string
        Assert.False(matcher.MatchesIp("invalid-ip").IsMatch);
    }

    [Fact]
    public void IsBypassed_AcceptsUrlsDomainsAndIps()
    {
        var matcher = new WildcardMatcher(new[]
        {
            "*.ir",
            "10.0.0.0/8"
        });

        Assert.True(matcher.IsBypassed("https://bank.shaparak.ir/pay").IsMatch);
        Assert.True(matcher.IsBypassed("http://10.20.30.40:8080/dashboard").IsMatch);
        Assert.False(matcher.IsBypassed("https://youtube.com/watch?v=123").IsMatch);
        Assert.False(matcher.IsBypassed("1.1.1.1").IsMatch);
    }

    [Fact]
    public void Caching_CachesResultsAndClearsOnSetRules()
    {
        var matcher = new WildcardMatcher(new[] { "*.ir" });

        Assert.Equal(0, matcher.CacheCount);

        var (m1, _) = matcher.MatchesDomain("digikala.ir");
        Assert.True(m1);
        Assert.Equal(1, matcher.CacheCount);

        // Second lookup should use cache
        var (m2, _) = matcher.MatchesDomain("digikala.ir");
        Assert.True(m2);
        Assert.Equal(1, matcher.CacheCount);

        // Clear cache
        matcher.ClearCache();
        Assert.Equal(0, matcher.CacheCount);

        // Setting rules clears cache
        matcher.MatchesDomain("aparat.ir");
        Assert.Equal(1, matcher.CacheCount);
        matcher.SetRules(new[] { "*.com" });
        Assert.Equal(0, matcher.CacheCount);

        // aparat.ir should no longer match
        Assert.False(matcher.MatchesDomain("aparat.ir").IsMatch);
        Assert.True(matcher.MatchesDomain("google.com").IsMatch);
    }

    [Fact]
    public void Concurrency_ThreadSafeExecution()
    {
        var matcher = new WildcardMatcher(new[] { "*.ir", "192.168.0.0/16", "*.digikala.com" });

        Parallel.For(0, 1000, i =>
        {
            if (i % 3 == 0)
            {
                var res = matcher.MatchesDomain($"test{i}.ir");
                Assert.True(res.IsMatch);
            }
            else if (i % 3 == 1)
            {
                var res = matcher.MatchesIp($"192.168.{i % 255}.1");
                Assert.True(res.IsMatch);
            }
            else
            {
                var res = matcher.MatchesDomain($"site{i}.com");
                Assert.False(res.IsMatch);
            }
        });

        Assert.True(matcher.CacheCount > 0);
    }

    [Fact]
    public void SetRules_IgnoresCommentsAndEmptyLines()
    {
        var matcher = new WildcardMatcher(new[]
        {
            "# This is a comment",
            "",
            "   ",
            "*.ir",
            "# Another comment",
            "192.168.1.1"
        });

        Assert.Equal(2, matcher.Rules.Count);
        Assert.Contains("*.ir", matcher.Rules);
        Assert.Contains("192.168.1.1", matcher.Rules);
    }

    [Fact]
    public void NormalizePatternOrDomain_ComplexIpv6AndCidrUrls_NormalizesCorrectly()
    {
        // Scheme + Bracketed IPv6 + Port + Path
        Assert.Equal("2001:db8::1", WildcardMatcher.NormalizePatternOrDomain("https://[2001:db8::1]:8080/path/to/resource"));
        // Scheme + CIDR network
        Assert.Equal("192.168.1.0/24", WildcardMatcher.NormalizePatternOrDomain("http://192.168.1.0/24"));
        // Bracketed IPv6 + CIDR
        Assert.Equal("2001:db8::/64", WildcardMatcher.NormalizePatternOrDomain("[2001:db8::]/64"));
        // IPv4 + Port
        Assert.Equal("192.168.1.100", WildcardMatcher.NormalizePatternOrDomain("192.168.1.100:8080"));
    }

    [Fact]
    public void MatchesDomain_WildcardPatternsWithSubGlobs_MatchesCorrectly()
    {
        var matcher = new WildcardMatcher(new[]
        {
            "*.bank-*.ir",
            "*.service.*.com"
        });

        // *.bank-*.ir matches subdomains and base domain
        Assert.True(matcher.MatchesDomain("sub.bank-mellat.ir").IsMatch);
        Assert.True(matcher.MatchesDomain("bank-mellat.ir").IsMatch);
        Assert.True(matcher.MatchesDomain("api.portal.bank-tejarat.ir").IsMatch);
        Assert.False(matcher.MatchesDomain("bank-mellat.com").IsMatch);

        // *.service.*.com
        Assert.True(matcher.MatchesDomain("sub.service.cloud.com").IsMatch);
        Assert.True(matcher.MatchesDomain("service.cloud.com").IsMatch);
        Assert.False(matcher.MatchesDomain("service.cloud.ir").IsMatch);
    }

    [Fact]
    public void IpCidrNetwork_Ipv4MappedIpv6_MatchesIpv4Cidr()
    {
        var matcher = new WildcardMatcher(new[] { "192.168.0.0/16" });

        var ipv4Mapped = IPAddress.Parse("192.168.1.50").MapToIPv6();
        Assert.True(ipv4Mapped.IsIPv4MappedToIPv6);

        var (isMatch, matchedRule) = matcher.MatchesIp(ipv4Mapped);
        Assert.True(isMatch);
        Assert.Equal("192.168.0.0/16", matchedRule);
    }
}
