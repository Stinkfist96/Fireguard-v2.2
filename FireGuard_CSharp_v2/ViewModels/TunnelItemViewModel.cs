using FireGuard.Models;

namespace FireGuard.ViewModels;

/// <summary>
/// Represents a WireGuard tunnel profile item in the UI list and details pane.
/// </summary>
public class TunnelItemViewModel : ViewModelBase
{
    private string _name;
    private bool _isActive;
    private string _listenPort = string.Empty;
    private string _addresses = string.Empty;
    private string _dnsServers = string.Empty;
    private string _publicKey = string.Empty;
    private string _peerPublicKey = string.Empty;
    private string _presharedKey = string.Empty;
    private string _allowedIps = string.Empty;
    private string _endpoint = string.Empty;
    private string _persistentKeepalive = string.Empty;
    private string _latestHandshake = string.Empty;
    private string _transfer = string.Empty;
    private string _rawConfigText = string.Empty;

    public string Name
    {
        get => _name;
        set => SetProperty(ref _name, value);
    }

    public bool IsActive
    {
        get => _isActive;
        set
        {
            if (SetProperty(ref _isActive, value))
            {
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(StatusBadgeUri));
            }
        }
    }

    public string StatusText => _isActive ? "Active" : "Inactive";

    public string StatusBadgeUri => _isActive
        ? "pack://application:,,,/Assets/dot_active.png"
        : "pack://application:,,,/Assets/dot_inactive.png";

    public string ListenPort
    {
        get => _listenPort;
        set => SetProperty(ref _listenPort, value);
    }

    public string Addresses
    {
        get => _addresses;
        set => SetProperty(ref _addresses, value);
    }

    public string DnsServers
    {
        get => _dnsServers;
        set => SetProperty(ref _dnsServers, value);
    }

    public string PublicKey
    {
        get => _publicKey;
        set => SetProperty(ref _publicKey, value);
    }

    public string PeerPublicKey
    {
        get => _peerPublicKey;
        set => SetProperty(ref _peerPublicKey, value);
    }

    public string PresharedKey
    {
        get => _presharedKey;
        set => SetProperty(ref _presharedKey, value);
    }

    public string AllowedIps
    {
        get => _allowedIps;
        set => SetProperty(ref _allowedIps, value);
    }

    public string Endpoint
    {
        get => _endpoint;
        set => SetProperty(ref _endpoint, value);
    }

    public string PersistentKeepalive
    {
        get => _persistentKeepalive;
        set => SetProperty(ref _persistentKeepalive, value);
    }

    public string LatestHandshake
    {
        get => _latestHandshake;
        set => SetProperty(ref _latestHandshake, value);
    }

    public string Transfer
    {
        get => _transfer;
        set => SetProperty(ref _transfer, value);
    }

    public string RawConfigText
    {
        get => _rawConfigText;
        set => SetProperty(ref _rawConfigText, value);
    }

    public TunnelItemViewModel(string name, string rawConfig = "")
    {
        _name = name;
        _rawConfigText = rawConfig;
        ParseConfig(rawConfig);
    }

    public void ParseConfig(string rawConfig)
    {
        _rawConfigText = rawConfig;
        if (string.IsNullOrWhiteSpace(rawConfig))
            return;

        try
        {
            var config = WireGuardConfig.ParseContent(rawConfig);
            Addresses = config.Interface.Address ?? string.Empty;
            DnsServers = config.Interface.DNS ?? string.Empty;
            ListenPort = config.Interface.ListenPort.HasValue
                ? config.Interface.ListenPort.Value.ToString()
                : string.Empty;

            PublicKey = config.Interface.Extra.TryGetValue("publickey", out var pk)
                ? pk
                : string.Empty;

            if (config.Peers.Count > 0)
            {
                var peer = config.Peers[0];
                PeerPublicKey = peer.PublicKey ?? string.Empty;
                PresharedKey = !string.IsNullOrEmpty(peer.PresharedKey) ? "(hidden)" : string.Empty;
                AllowedIps = peer.AllowedIPs ?? string.Empty;
                Endpoint = peer.Endpoint ?? string.Empty;
                PersistentKeepalive = peer.PersistentKeepalive.HasValue
                    ? $"every {peer.PersistentKeepalive.Value} s"
                    : string.Empty;
            }
        }
        catch
        {
            // Ignore parse errors for partial/malformed configs
        }
    }

    public void UpdateLiveMetrics(TunnelLiveStatus status)
    {
        if (!string.IsNullOrEmpty(status.ListenPort))
        {
            ListenPort = status.ListenPort;
        }

        if (!string.IsNullOrEmpty(status.LatestHandshake))
        {
            LatestHandshake = status.LatestHandshake;
        }

        if (!string.IsNullOrEmpty(status.TransferRx) || !string.IsNullOrEmpty(status.TransferTx))
        {
            Transfer = $"{status.TransferRx} received, {status.TransferTx} sent";
        }

        if (!string.IsNullOrEmpty(status.Endpoint) && status.Endpoint != "None")
        {
            Endpoint = status.Endpoint;
        }

        if (!string.IsNullOrEmpty(status.AllowedIps) && status.AllowedIps != "None")
        {
            AllowedIps = status.AllowedIps;
        }
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
            return $"{bytes} B";
        if (bytes < 1024 * 1024)
            return $"{(bytes / 1024.0):F2} KiB";
        if (bytes < 1024 * 1024 * 1024)
            return $"{(bytes / (1024.0 * 1024.0)):F2} MiB";
        return $"{(bytes / (1024.0 * 1024.0 * 1024.0)):F2} GiB";
    }
}
