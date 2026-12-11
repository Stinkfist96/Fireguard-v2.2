using FireGuard.Models;

namespace FireGuard.Tests;

public class BypassRuleTests
{
    [Theory]
    [InlineData("*.ir", BypassRuleType.WildcardDomain)]
    [InlineData(".ir", BypassRuleType.WildcardDomain)]
    [InlineData("*.shaparak.ir", BypassRuleType.WildcardDomain)]
    [InlineData("sub.*.domain.com", BypassRuleType.WildcardDomain)]
    [InlineData("192.168.1.0/24", BypassRuleType.Cidr)]
    [InlineData("10.0.0.0/8", BypassRuleType.Cidr)]
    [InlineData("2001:db8::/32", BypassRuleType.Cidr)]
    [InlineData("1.1.1.1", BypassRuleType.IpAddress)]
    [InlineData("127.0.0.1", BypassRuleType.IpAddress)]
    [InlineData("::1", BypassRuleType.IpAddress)]
    [InlineData("digikala.com", BypassRuleType.ExactDomain)]
    [InlineData("api.torob.com", BypassRuleType.ExactDomain)]
    [InlineData("https://example.com/api", BypassRuleType.ExactDomain)]
    [InlineData("example.com/path", BypassRuleType.ExactDomain)]
    [InlineData("https://192.168.1.100:8443/admin", BypassRuleType.IpAddress)]
    public void DetectType_ShouldClassifyPatternsCorrectly(string pattern, BypassRuleType expected)
    {
        var result = BypassRule.DetectType(pattern);
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("https://asan.shaparak.ir/", "asan.shaparak.ir")]
    [InlineData("http://digikala.com:8080/product/123?ref=ad#spec", "digikala.com")]
    [InlineData("*.IR.", "*.ir")]
    [InlineData("  192.168.1.0/24  ", "192.168.1.0/24")]
    [InlineData("10.5.100.1:443", "10.5.100.1")]
    [InlineData("ftp://files.example.ir/pub/", "files.example.ir")]
    [InlineData("[2001:db8::1]:8080", "2001:db8::1")]
    [InlineData("[2001:db8::1]", "2001:db8::1")]
    public void NormalizePattern_ShouldSanitizeInputsMatchingPythonBehavior(string raw, string expected)
    {
        var clean = BypassRule.NormalizePattern(raw);
        Assert.Equal(expected, clean);
    }

    [Fact]
    public void BypassRule_Constructor_NormalizesAndAutoDetects()
    {
        var rule = new BypassRule("https://*.digikala.com:443/cart");
        Assert.Equal("*.digikala.com", rule.Pattern);
        Assert.Equal(BypassRuleType.WildcardDomain, rule.Type);
        Assert.True(rule.IsEnabled);
    }

    [Fact]
    public void BypassRule_PropertyChanged_FiresOnPropertyUpdate()
    {
        var rule = new BypassRule("example.com");
        string? changedProperty = null;
        rule.PropertyChanged += (_, e) => changedProperty = e.PropertyName;

        rule.IsEnabled = false;
        Assert.Equal(nameof(BypassRule.IsEnabled), changedProperty);

        rule.Pattern = "*.newpattern.com";
        Assert.Equal(nameof(BypassRule.Pattern), changedProperty);
        Assert.Equal(BypassRuleType.WildcardDomain, rule.Type);
    }

    [Fact]
    public void NormalizePattern_NullOrWhitespace_ReturnsEmptyString()
    {
        Assert.Equal(string.Empty, BypassRule.NormalizePattern(null));
        Assert.Equal(string.Empty, BypassRule.NormalizePattern(""));
        Assert.Equal(string.Empty, BypassRule.NormalizePattern("   \t  "));
    }

    [Theory]
    [InlineData("0.0.0.0/0", "0.0.0.0/0")]
    [InlineData("255.255.255.255/32", "255.255.255.255/32")]
    [InlineData("::/0", "::/0")]
    public void NormalizePattern_BoundaryCidrs_PreservedAccurately(string input, string expected)
    {
        var clean = BypassRule.NormalizePattern(input);
        Assert.Equal(expected, clean);
    }
}
