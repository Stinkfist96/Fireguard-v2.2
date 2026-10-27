namespace WireGuardSplitTunnel.Models;

/// <summary>
/// Represents the current state of the WireGuard tunnel connection.
/// </summary>
public enum TunnelStatus
{
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error
}

/// <summary>
/// Classifies the type of a bypass rule pattern.
/// </summary>
public enum BypassRuleType
{
    /// <summary>Wildcard domain pattern, e.g. *.ir, *.google.com</summary>
    WildcardDomain,

    /// <summary>Exact domain match, e.g. example.com</summary>
    ExactDomain,

    /// <summary>Single IP address, e.g. 1.2.3.4</summary>
    IpAddress,

    /// <summary>CIDR range, e.g. 192.168.1.0/24</summary>
    Cidr
}
