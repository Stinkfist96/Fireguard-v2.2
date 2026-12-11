using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace FireGuard.Services;

/// <summary>
/// Represents an IPv4 or IPv6 CIDR subnet or single IP for ultra-fast bitwise containment checking.
/// </summary>
public sealed class IpCidrNetwork
{
    public IPAddress NetworkAddress { get; }
    public int PrefixLength { get; }
    public AddressFamily AddressFamily => NetworkAddress.AddressFamily;

    // IPv4 fast bitmask path
    private readonly uint _ipv4Network;
    private readonly uint _ipv4Mask;

    // IPv6 byte array path
    private readonly byte[]? _ipv6NetworkBytes;

    private readonly string _originalString;

    private IpCidrNetwork(IPAddress networkAddress, int prefixLength, string originalString)
    {
        NetworkAddress = networkAddress;
        PrefixLength = prefixLength;
        _originalString = originalString;

        if (networkAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = networkAddress.GetAddressBytes();
            uint ipUint = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
            _ipv4Mask = prefixLength == 0 ? 0u : (0xFFFFFFFFu << (32 - prefixLength));
            _ipv4Network = ipUint & _ipv4Mask;
        }
        else if (networkAddress.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var bytes = networkAddress.GetAddressBytes();
            _ipv6NetworkBytes = MaskIpv6(bytes, prefixLength);
        }
        else
        {
            throw new NotSupportedException($"Address family {networkAddress.AddressFamily} not supported");
        }
    }

    private static byte[] MaskIpv6(byte[] ipBytes, int prefixLength)
    {
        var result = new byte[16];
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;

        for (int i = 0; i < fullBytes && i < 16; i++)
        {
            result[i] = ipBytes[i];
        }

        if (remainingBits > 0 && fullBytes < 16)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            result[fullBytes] = (byte)(ipBytes[fullBytes] & mask);
        }

        return result;
    }

    public bool Contains(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily != AddressFamily)
            return false;

        if (AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = ip.GetAddressBytes();
            uint ipUint = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
            return (ipUint & _ipv4Mask) == _ipv4Network;
        }

        if (AddressFamily == AddressFamily.InterNetworkV6 && _ipv6NetworkBytes != null)
        {
            var bytes = ip.GetAddressBytes();
            int fullBytes = PrefixLength / 8;
            int remainingBits = PrefixLength % 8;

            for (int i = 0; i < fullBytes && i < 16; i++)
            {
                if (bytes[i] != _ipv6NetworkBytes[i])
                    return false;
            }

            if (remainingBits > 0 && fullBytes < 16)
            {
                byte mask = (byte)(0xFF << (8 - remainingBits));
                if ((bytes[fullBytes] & mask) != _ipv6NetworkBytes[fullBytes])
                    return false;
            }

            return true;
        }

        return false;
    }

    /// <summary>
    /// Returns true if this IP/CIDR range shares any addresses with <paramref name="other"/>.
    /// </summary>
    public bool Overlaps(IpCidrNetwork? other)
    {
        if (other == null || AddressFamily != other.AddressFamily)
            return false;

        if (AddressFamily == AddressFamily.InterNetwork)
        {
            uint minMask = PrefixLength <= other.PrefixLength ? _ipv4Mask : other._ipv4Mask;
            return (_ipv4Network & minMask) == (other._ipv4Network & minMask);
        }

        if (AddressFamily == AddressFamily.InterNetworkV6 &&
            _ipv6NetworkBytes != null &&
            other._ipv6NetworkBytes != null)
        {
            int minPrefix = Math.Min(PrefixLength, other.PrefixLength);
            int fullBytes = minPrefix / 8;
            int remainingBits = minPrefix % 8;

            for (int i = 0; i < fullBytes && i < 16; i++)
            {
                if (_ipv6NetworkBytes[i] != other._ipv6NetworkBytes[i])
                    return false;
            }

            if (remainingBits > 0 && fullBytes < 16)
            {
                byte mask = (byte)(0xFF << (8 - remainingBits));
                if ((_ipv6NetworkBytes[fullBytes] & mask) != (other._ipv6NetworkBytes[fullBytes] & mask))
                    return false;
            }

            return true;
        }

        return false;
    }

    public static bool TryParse(string? text, out IpCidrNetwork? network)
    {
        network = null;
        if (string.IsNullOrWhiteSpace(text))
            return false;

        var s = text.Trim();

        // Check if there is a CIDR prefix slash
        int slashIdx = s.IndexOf('/');
        if (slashIdx >= 0)
        {
            var ipPart = s[..slashIdx].Trim();
            var maskPart = s[(slashIdx + 1)..].Trim();

            if (!IPAddress.TryParse(ipPart, out var ip) || !int.TryParse(maskPart, out var prefix))
                return false;

            int maxBits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            if (prefix < 0 || prefix > maxBits)
                return false;

            network = new IpCidrNetwork(ip, prefix, $"{ip.ToString().ToLowerInvariant()}/{prefix}");
            return true;
        }

        // Single IP without slash
        if (IPAddress.TryParse(s, out var singleIp))
        {
            int prefix = singleIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            network = new IpCidrNetwork(singleIp, prefix, singleIp.ToString().ToLowerInvariant());
            return true;
        }

        return false;
    }

    public override string ToString() => _originalString;
}

/// <summary>
/// High-performance, thread-safe wildcard and pattern matcher for split-tunneling bypass domains and CIDR networks.
/// Evaluates specific subdomains before broader TLD wildcards and provides concurrent caching.
/// </summary>
public class WildcardMatcher
{
    private readonly object _ruleLock = new();
    private readonly ConcurrentDictionary<string, (bool IsMatch, string? MatchedRule)> _cache = new(StringComparer.OrdinalIgnoreCase);

    private List<string> _rules = new();
    private List<string> _domainPatterns = new();
    private List<IpCidrNetwork> _ipNetworks = new();

    public IReadOnlyList<string> Rules
    {
        get
        {
            lock (_ruleLock)
            {
                return _rules.ToArray();
            }
        }
    }

    public IReadOnlyList<string> DomainPatterns
    {
        get
        {
            lock (_ruleLock)
            {
                return _domainPatterns.ToArray();
            }
        }
    }

    public IReadOnlyList<IpCidrNetwork> IpNetworks
    {
        get
        {
            lock (_ruleLock)
            {
                return _ipNetworks.ToArray();
            }
        }
    }

    public int CacheCount => _cache.Count;

    public WildcardMatcher(IEnumerable<string>? rules = null)
    {
        if (rules != null)
        {
            SetRules(rules);
        }
    }

    /// <summary>
    /// Updates the rule set, classifies patterns into CIDRs and domains,
    /// applies specificity ordering, and clears the resolution cache.
    /// </summary>
    public void SetRules(IEnumerable<string> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        lock (_ruleLock)
        {
            var newRules = new List<string>();
            var newDomains = new List<string>();
            var newNets = new List<IpCidrNetwork>();

            foreach (var rawRule in rules)
            {
                if (string.IsNullOrWhiteSpace(rawRule))
                    continue;

                var trimmed = rawRule.Trim();
                if (trimmed.StartsWith('#'))
                    continue;

                var clean = NormalizePatternOrDomain(trimmed);
                if (string.IsNullOrEmpty(clean))
                    continue;

                newRules.Add(clean);

                if (IpCidrNetwork.TryParse(clean, out var net) && net != null)
                {
                    newNets.Add(net);
                    continue;
                }

                newDomains.Add(clean);
            }

            // Specificity ordering:
            // 1. More dots first (e.g. *.bankmellat.ir [2 dots] before *.ir [1 dot])
            // 2. Longer string length first
            // 3. Exact alphabetical order for stability
            newDomains.Sort((a, b) =>
            {
                int dotsA = a.Count(c => c == '.');
                int dotsB = b.Count(c => c == '.');
                if (dotsA != dotsB)
                    return dotsB.CompareTo(dotsA); // descending

                if (a.Length != b.Length)
                    return b.Length.CompareTo(a.Length); // descending

                return string.Compare(a, b, StringComparison.Ordinal);
            });

            _rules = newRules;
            _domainPatterns = newDomains;
            _ipNetworks = newNets;

            _cache.Clear();
        }
    }

    /// <summary>
    /// Clears the thread-safe resolution cache.
    /// </summary>
    public void ClearCache()
    {
        _cache.Clear();
    }

    /// <summary>
    /// Checks if a domain matches any configured domain pattern.
    /// Returns (true, matched_rule) or (false, null).
    /// </summary>
    public (bool IsMatch, string? MatchedRule) MatchesDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return (false, null);

        var clean = NormalizePatternOrDomain(domain);
        if (string.IsNullOrEmpty(clean))
            return (false, null);

        if (_cache.TryGetValue(clean, out var cached))
            return cached;

        lock (_ruleLock)
        {
            // Double-check cache inside lock
            if (_cache.TryGetValue(clean, out cached))
                return cached;

            if (_cache.Count > 10000)
            {
                _cache.Clear();
            }

            foreach (var pattern in _domainPatterns)
            {
                if (PatternMatchesDomain(clean, pattern))
                {
                    var result = (true, (string?)pattern);
                    _cache[clean] = result;
                    return result;
                }
            }

            var noMatch = (false, (string?)null);
            _cache[clean] = noMatch;
            return noMatch;
        }
    }

    /// <summary>
    /// Checks if an IP address (as string) belongs to any bypassed CIDR block.
    /// </summary>
    public (bool IsMatch, string? MatchedRule) MatchesIp(string ipStr)
    {
        if (string.IsNullOrWhiteSpace(ipStr))
            return (false, null);

        var clean = NormalizePatternOrDomain(ipStr);
        if (string.IsNullOrEmpty(clean))
            return (false, null);

        if (_cache.TryGetValue(clean, out var cached))
            return cached;

        if (!IPAddress.TryParse(clean, out var ip))
            return (false, null);

        return MatchesIp(ip, clean);
    }

    /// <summary>
    /// Checks if a parsed IPAddress belongs to any bypassed CIDR block.
    /// </summary>
    public (bool IsMatch, string? MatchedRule) MatchesIp(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);
        var key = ip.ToString().ToLowerInvariant();
        return MatchesIp(ip, key);
    }

    private (bool IsMatch, string? MatchedRule) MatchesIp(IPAddress ip, string cacheKey)
    {
        if (_cache.TryGetValue(cacheKey, out var cached))
            return cached;

        lock (_ruleLock)
        {
            if (_cache.TryGetValue(cacheKey, out cached))
                return cached;

            foreach (var net in _ipNetworks)
            {
                if (net.Contains(ip))
                {
                    var result = (true, (string?)net.ToString());
                    _cache[cacheKey] = result;
                    return result;
                }
            }

            var noMatch = (false, (string?)null);
            _cache[cacheKey] = noMatch;
            return noMatch;
        }
    }

    /// <summary>
    /// Checks whether an input (domain, full URL, or IP string) matches any bypass rule.
    /// </summary>
    public (bool IsMatch, string? MatchedRule) IsBypassed(string domainOrIp)
    {
        if (string.IsNullOrWhiteSpace(domainOrIp))
            return (false, null);

        var clean = NormalizePatternOrDomain(domainOrIp);
        if (string.IsNullOrEmpty(clean))
            return (false, null);

        if (_cache.TryGetValue(clean, out var cached))
            return cached;

        // Try IP match first
        if (IPAddress.TryParse(clean, out var parsedIp))
        {
            return MatchesIp(parsedIp, clean);
        }

        // Domain match
        return MatchesDomain(clean);
    }

    /// <summary>
    /// Advanced URL and domain normalization:
    /// - Preserves valid IP addresses and CIDR subnets (e.g. '192.168.0.0/16')
    /// - Strips protocols ('https://', 'http://', 'ftp://')
    /// - Strips paths, query strings, and fragments ('/.*', '?.*', '#.*')
    /// - Strips port numbers (':443', ':80') while preserving bracketed IPv6
    /// - Strips leading/trailing dots and whitespace
    /// - Normalizes to lowercase
    /// </summary>
    public static string NormalizePatternOrDomain(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return string.Empty;

        var s = text.Trim();

        // 1. Direct IP or CIDR check (preserve valid CIDR subnets like 192.168.0.0/16)
        if (IpCidrNetwork.TryParse(s, out var directNet) && directNet != null)
        {
            return directNet.ToString();
        }

        // 2. Strip scheme if present (e.g. 'https://', 'http://', 'ftp://')
        int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx >= 0)
        {
            s = s[(schemeIdx + 3)..];
        }

        // 3. Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:8080 or [2001:db8::]/64
        if (s.StartsWith('[') && s.Contains(']'))
        {
            int closeIdx = s.IndexOf(']');
            var bracketedIp = s.Substring(1, closeIdx - 1);
            if (IPAddress.TryParse(bracketedIp, out var parsedV6))
            {
                var remainder = s[(closeIdx + 1)..];
                if (remainder.StartsWith('/') && int.TryParse(remainder[1..].Split(new[] { '/', '?', '#', ':' })[0], out int prefix))
                {
                    return $"{parsedV6.ToString().ToLowerInvariant()}/{prefix}";
                }
                return parsedV6.ToString().ToLowerInvariant();
            }
        }

        // 4. If post-scheme string is directly a valid CIDR network (e.g. from 'http://192.168.1.0/24'), preserve it!
        if (IpCidrNetwork.TryParse(s, out var postSchemeNet) && postSchemeNet != null)
        {
            return postSchemeNet.ToString();
        }

        // 5. Strip fragment ('#')
        int hashCut = s.IndexOf('#');
        if (hashCut >= 0)
        {
            s = s[..hashCut];
        }

        // 6. Strip path ('/', '\')
        int pathCut = s.IndexOfAny(new[] { '/', '\\' });
        if (pathCut >= 0)
        {
            s = s[..pathCut];
        }

        // 7. Strip query string if present ('?' followed by key=value or no domain dot)
        int queryCut = s.IndexOf('?');
        if (queryCut >= 0)
        {
            var remainder = s[(queryCut + 1)..];
            if (remainder.Contains('=') || !remainder.Contains('.'))
            {
                s = s[..queryCut];
            }
        }

        // 8. Strip port number (e.g. ':443') - avoid mangling IPv6 without brackets which has multiple colons
        if (s.Contains(':') && !s.StartsWith('[') && s.Count(c => c == ':') == 1)
        {
            int colonIdx = s.IndexOf(':');
            var portPart = s[(colonIdx + 1)..];
            if (int.TryParse(portPart, out int port) && port >= 0 && port <= 65535)
            {
                s = s[..colonIdx];
            }
        }

        // 9. Clean whitespace and trailing dots, lowercase
        var clean = s.Trim().TrimEnd('.').ToLowerInvariant();

        // Final check: if after stripping scheme/port/path it's a valid IP/CIDR
        if (IpCidrNetwork.TryParse(clean, out var finalNet) && finalNet != null)
        {
            return finalNet.ToString();
        }

        return clean;
    }

    private static bool PatternMatchesDomain(string domain, string pattern)
    {
        // 1. '*.domain' pattern
        if (pattern.StartsWith("*."))
        {
            var suffix = pattern[2..]; // e.g. "ir" from "*.ir"
            if (!suffix.Contains('*') && !suffix.Contains('?'))
            {
                return domain == suffix || domain.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
            }

            // Pattern has wildcards in suffix (e.g. *.bank-*.ir or *.service.*.com)
            return FastGlobMatch(domain, pattern) || FastGlobMatch(domain, suffix);
        }

        // 2. '.domain' pattern
        if (pattern.StartsWith('.'))
        {
            var suffix = pattern[1..];
            if (!suffix.Contains('*') && !suffix.Contains('?'))
            {
                return domain == suffix || domain.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
            }

            return FastGlobMatch(domain, pattern) || FastGlobMatch(domain, suffix);
        }

        // 3. Wildcard glob matching with '*' or '?'
        if (pattern.Contains('*') || pattern.Contains('?'))
        {
            return FastGlobMatch(domain, pattern);
        }

        // 4. Exact domain match or subdomains of that domain (e.g. 'digikala.com' matches 'digikala.com' and 'api.digikala.com')
        return domain == pattern || domain.EndsWith("." + pattern, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Fast allocation-free two-pointer iterative glob matcher supporting '*' and '?'.
    /// </summary>
    public static bool FastGlobMatch(string text, string pattern)
    {
        if (text == null || pattern == null)
            return false;

        int t = 0, p = 0;
        int starIdx = -1, matchIdx = 0;

        while (t < text.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || char.ToLowerInvariant(pattern[p]) == char.ToLowerInvariant(text[t])))
            {
                t++;
                p++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                starIdx = p;
                matchIdx = t;
                p++;
            }
            else if (starIdx != -1)
            {
                p = starIdx + 1;
                matchIdx++;
                t = matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }
}
