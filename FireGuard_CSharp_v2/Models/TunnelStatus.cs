namespace FireGuard.Models;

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
    /// <summary>Wildcard domain pattern, e.g. *.ir, *.shaparak.ir</summary>
    WildcardDomain,

    /// <summary>Exact domain match, e.g. digikala.com</summary>
    ExactDomain,

    /// <summary>Single IP address, e.g. 1.2.3.4</summary>
    IpAddress,

    /// <summary>CIDR range, e.g. 192.168.0.0/16</summary>
    Cidr
}

/// <summary>
/// Live metrics and connection details queried from Windows SCM and wg.exe.
/// </summary>
public class TunnelLiveStatus
{
    public string TunnelName { get; set; } = string.Empty;
    public bool IsRunning { get; set; }
    public string? ListenPort { get; set; }
    public string Endpoint { get; set; } = "None";
    public string AllowedIps { get; set; } = "None";
    public string LatestHandshake { get; set; } = "None";
    public string TransferRx { get; set; } = "0 B";
    public string TransferTx { get; set; } = "0 B";

    public TunnelLiveStatus()
    {
    }

    public TunnelLiveStatus(string tunnelName)
    {
        TunnelName = tunnelName;
    }
}
