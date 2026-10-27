using System.Net;
using WireGuardSplitTunnel.Models;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Provides wildcard domain matching and CIDR IP matching for bypass rules.
/// Supports patterns like *.ir (matches all .ir domains), *.google.com, exact domains, IPs, and CIDR notation.
/// </summary>
public static class WildcardMatcher
{
    /// <summary>
    /// Matches a domain against a wildcard or exact pattern.
    /// "*.ir" matches "google.ir", "sub.google.ir", "test.co.ir", etc.
    /// "*.google.com" matches "maps.google.com", "mail.google.com", but NOT "google.com".
    /// "example.com" matches only "example.com" exactly.
    /// </summary>
    public static bool IsDomainMatch(string domain, string pattern)
    {
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(pattern))
            return false;

        domain = domain.Trim().TrimEnd('.').ToLowerInvariant();
        pattern = pattern.Trim().TrimEnd('.').ToLowerInvariant();

        // Wildcard pattern: *.ir, *.google.com
        if (pattern.StartsWith("*."))
        {
            // The suffix to match, e.g., ".ir" from "*.ir"
            var suffix = pattern[1..]; // ".ir"
            return domain.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
        }

        // Exact match
        return domain.Equals(pattern, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Matches an IP address against a CIDR notation pattern like "192.168.1.0/24".
    /// </summary>
    public static bool IsCidrMatch(string ipStr, string cidr)
    {
        try
        {
            var parts = cidr.Split('/');
            if (parts.Length != 2) return false;

            if (!IPAddress.TryParse(parts[0], out var networkAddr)) return false;
            if (!int.TryParse(parts[1], out var prefixLen)) return false;
            if (!IPAddress.TryParse(ipStr, out var ip)) return false;

            var networkBytes = networkAddr.GetAddressBytes();
            var ipBytes = ip.GetAddressBytes();

            if (networkBytes.Length != ipBytes.Length) return false;

            var totalBits = networkBytes.Length * 8;
            if (prefixLen < 0 || prefixLen > totalBits) return false;

            // Compare bit by bit up to prefix length
            for (int i = 0; i < prefixLen; i++)
            {
                var byteIndex = i / 8;
                var bitIndex = 7 - (i % 8);
                var mask = 1 << bitIndex;

                if ((networkBytes[byteIndex] & mask) != (ipBytes[byteIndex] & mask))
                    return false;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Checks if a domain matches any enabled bypass rule (domain-type rules only).
    /// </summary>
    public static bool MatchesAnyRule(string domain, IEnumerable<BypassRule> rules)
    {
        foreach (var rule in rules)
        {
            if (!rule.IsEnabled) continue;

            switch (rule.Type)
            {
                case BypassRuleType.WildcardDomain:
                case BypassRuleType.ExactDomain:
                    if (IsDomainMatch(domain, rule.Pattern))
                        return true;
                    break;
            }
        }
        return false;
    }

    /// <summary>
    /// Checks if an IP address matches any enabled IP or CIDR bypass rule.
    /// </summary>
    public static bool IpMatchesAnyRule(string ip, IEnumerable<BypassRule> rules)
    {
        foreach (var rule in rules)
        {
            if (!rule.IsEnabled) continue;

            switch (rule.Type)
            {
                case BypassRuleType.IpAddress:
                    if (ip.Equals(rule.Pattern.Trim(), StringComparison.OrdinalIgnoreCase))
                        return true;
                    break;
                case BypassRuleType.Cidr:
                    if (IsCidrMatch(ip, rule.Pattern))
                        return true;
                    break;
            }
        }
        return false;
    }

    /// <summary>
    /// Finds all matching rules for a domain.
    /// </summary>
    public static IEnumerable<BypassRule> FindMatchingRules(string domain, IEnumerable<BypassRule> rules)
    {
        foreach (var rule in rules)
        {
            if (!rule.IsEnabled) continue;

            if (rule.Type is BypassRuleType.WildcardDomain or BypassRuleType.ExactDomain)
            {
                if (IsDomainMatch(domain, rule.Pattern))
                    yield return rule;
            }
        }
    }
}
