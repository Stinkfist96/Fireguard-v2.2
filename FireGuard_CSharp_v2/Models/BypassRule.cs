using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace FireGuard.Models;

/// <summary>
/// Represents a single bypass rule defining traffic that routes outside the VPN tunnel.
/// Supports wildcard domains (*.ir), exact domains, IP addresses, and CIDR ranges.
/// </summary>
public class BypassRule : INotifyPropertyChanged
{
    private string _pattern = string.Empty;
    private BypassRuleType _type;
    private bool _isEnabled = true;
    private DateTime? _lastResolved;

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Unique identifier for this rule.</summary>
    public string Id { get; set; }

    /// <summary>The rule pattern (e.g., "*.ir", "digikala.com", "192.168.0.0/16").</summary>
    public string Pattern
    {
        get => _pattern;
        set
        {
            if (_pattern != value)
            {
                _pattern = value;
                Type = DetectType(value);
                OnPropertyChanged();
            }
        }
    }

    /// <summary>Auto-detected classification of the pattern.</summary>
    public BypassRuleType Type
    {
        get => _type;
        set
        {
            if (_type != value)
            {
                _type = value;
                OnPropertyChanged();
            }
        }
    }

    /// <summary>Whether this rule is active.</summary>
    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            if (_isEnabled != value)
            {
                _isEnabled = value;
                OnPropertyChanged();
            }
        }
    }

    /// <summary>Dynamic IP addresses resolved for this rule at runtime.</summary>
    public ObservableCollection<string> ResolvedIps { get; } = new();

    /// <summary>Timestamp when this rule's target domain was last resolved.</summary>
    public DateTime? LastResolved
    {
        get => _lastResolved;
        set
        {
            if (_lastResolved != value)
            {
                _lastResolved = value;
                OnPropertyChanged();
            }
        }
    }

    public BypassRule()
    {
        Id = Guid.NewGuid().ToString("N")[..8];
    }

    public BypassRule(string pattern, bool isEnabled = true) : this()
    {
        var clean = NormalizePattern(pattern);
        Pattern = string.IsNullOrEmpty(clean) ? pattern.Trim() : clean;
        IsEnabled = isEnabled;
        Type = DetectType(Pattern);
    }

    /// <summary>
    /// Auto-detects the bypass rule type from a pattern string.
    /// Accurately differentiates CIDR networks from URLs containing slashes.
    /// </summary>
    public static BypassRuleType DetectType(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return BypassRuleType.ExactDomain;

        var trimmed = pattern.Trim();

        // Exact IP address
        if (IPAddress.TryParse(trimmed, out _))
            return BypassRuleType.IpAddress;

        // CIDR notation (must be a valid IP address + prefix length)
        if (trimmed.Contains('/') && TryParseIpOrCidr(trimmed, out _))
            return BypassRuleType.Cidr;

        // Wildcard domain (e.g., *.ir, sub.*.domain.com, .ir)
        if (trimmed.Contains('*') || trimmed.Contains('?') || trimmed.StartsWith('.'))
            return BypassRuleType.WildcardDomain;

        // If it's a URL or contains port/path (e.g. 'https://example.com/api'), check normalized pattern
        var clean = NormalizePattern(trimmed);
        if (!string.IsNullOrEmpty(clean) && clean != trimmed)
        {
            if (IPAddress.TryParse(clean, out _))
                return BypassRuleType.IpAddress;
            if (clean.Contains('/') && TryParseIpOrCidr(clean, out _))
                return BypassRuleType.Cidr;
            if (clean.Contains('*') || clean.Contains('?') || clean.StartsWith('.'))
                return BypassRuleType.WildcardDomain;
        }

        return BypassRuleType.ExactDomain;
    }

    /// <summary>
    /// Normalizes a domain, wildcard rule, or IP/CIDR input by:
    /// - Preserving valid IP addresses and CIDR subnets (e.g. '192.168.0.0/16')
    /// - Stripping schemes ('https://', 'http://', 'ftp://')
    /// - Stripping paths, query strings, and fragments ('/.*', '?.*', '#.*')
    /// - Stripping port numbers (':443', ':80') while preserving IPv6
    /// - Stripping leading/trailing dots and whitespace
    /// - Normalizing to lowercase
    /// </summary>
    public static string NormalizePattern(string? text)
    {
        return Services.WildcardMatcher.NormalizePatternOrDomain(text);
    }

    private static bool TryParseIpOrCidr(string s, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(s))
            return false;

        var trimmed = s.Trim();

        // Check single IP
        if (IPAddress.TryParse(trimmed, out var ip))
        {
            normalized = ip.ToString().ToLowerInvariant();
            return true;
        }

        // Check CIDR format IP/mask
        var slashIdx = trimmed.IndexOf('/');
        if (slashIdx > 0 && slashIdx < trimmed.Length - 1)
        {
            var ipPart = trimmed[..slashIdx].Trim();
            var maskPart = trimmed[(slashIdx + 1)..].Trim();

            if (IPAddress.TryParse(ipPart, out var netIp) && int.TryParse(maskPart, out var prefix))
            {
                int maxBits = netIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
                if (prefix >= 0 && prefix <= maxBits)
                {
                    normalized = $"{netIp.ToString().ToLowerInvariant()}/{prefix}";
                    return true;
                }
            }
        }

        return false;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }

    public override string ToString() => $"[{Type}] {Pattern} (Enabled={IsEnabled})";
}
