using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;

namespace WireGuardSplitTunnel.Models;

/// <summary>
/// Represents a single bypass rule that defines traffic which should NOT go through the VPN tunnel.
/// Supports wildcard domains (*.ir), exact domains, IP addresses, and CIDR ranges.
/// </summary>
public class BypassRule : INotifyPropertyChanged
{
    private string _pattern = "";
    private BypassRuleType _type;
    private bool _isEnabled = true;
    private DateTime _lastResolved;

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Unique identifier for this rule.</summary>
    public string Id { get; }

    /// <summary>The user-entered pattern (e.g., "*.ir", "192.168.1.0/24").</summary>
    public string Pattern
    {
        get => _pattern;
        set { _pattern = value; OnPropertyChanged(); }
    }

    /// <summary>Auto-detected type of the bypass rule.</summary>
    public BypassRuleType Type
    {
        get => _type;
        set { _type = value; OnPropertyChanged(); }
    }

    /// <summary>Whether this rule is actively being enforced.</summary>
    public bool IsEnabled
    {
        get => _isEnabled;
        set { _isEnabled = value; OnPropertyChanged(); }
    }

    /// <summary>IP addresses currently being bypassed by this rule (populated at runtime).</summary>
    public ObservableCollection<string> ResolvedIps { get; } = new();

    /// <summary>When the IPs for this rule were last resolved.</summary>
    public DateTime LastResolved
    {
        get => _lastResolved;
        set { _lastResolved = value; OnPropertyChanged(); }
    }

    public BypassRule(string pattern)
    {
        Id = Guid.NewGuid().ToString("N")[..8];
        Pattern = pattern.Trim();
        Type = DetectType(Pattern);
    }

    /// <summary>
    /// Auto-detects the bypass rule type from a pattern string.
    /// </summary>
    public static BypassRuleType DetectType(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return BypassRuleType.ExactDomain;

        pattern = pattern.Trim();

        if (pattern.StartsWith('*'))
            return BypassRuleType.WildcardDomain;

        if (pattern.Contains('/'))
            return BypassRuleType.Cidr;

        if (IPAddress.TryParse(pattern, out _))
            return BypassRuleType.IpAddress;

        return BypassRuleType.ExactDomain;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }

    public override string ToString() => $"[{Type}] {Pattern} (Enabled={IsEnabled})";
}
