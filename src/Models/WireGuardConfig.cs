namespace WireGuardSplitTunnel.Models;

/// <summary>
/// Parses and serializes WireGuard .conf configuration files.
/// </summary>
public class WireGuardConfig
{
    public InterfaceSection Interface { get; set; } = new();
    public PeerSection Peer { get; set; } = new();
    public string OriginalFilePath { get; set; } = "";

    /// <summary>Parses a WireGuard .conf file from disk.</summary>
    public static WireGuardConfig Parse(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var config = ParseContent(content);
        config.OriginalFilePath = filePath;
        return config;
    }

    /// <summary>Parses WireGuard configuration from a string.</summary>
    public static WireGuardConfig ParseContent(string content)
    {
        var config = new WireGuardConfig();
        string currentSection = "";

        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim().TrimEnd('\r');

            // Skip empty lines and comments
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                continue;

            // Section headers
            if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "Interface";
                continue;
            }
            if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "Peer";
                continue;
            }

            // Key = Value pairs
            var eqIndex = line.IndexOf('=');
            if (eqIndex < 0) continue;

            var key = line[..eqIndex].Trim();
            var value = line[(eqIndex + 1)..].Trim();

            if (currentSection == "Interface")
            {
                switch (key.ToLowerInvariant())
                {
                    case "privatekey": config.Interface.PrivateKey = value; break;
                    case "address": config.Interface.Address = value; break;
                    case "dns": config.Interface.DNS = value; break;
                    case "listenport" when int.TryParse(value, out var port): config.Interface.ListenPort = port; break;
                    case "mtu" when int.TryParse(value, out var mtu): config.Interface.MTU = mtu; break;
                    default: config.Interface.Extra[key] = value; break;
                }
            }
            else if (currentSection == "Peer")
            {
                switch (key.ToLowerInvariant())
                {
                    case "publickey": config.Peer.PublicKey = value; break;
                    case "presharedkey": config.Peer.PresharedKey = value; break;
                    case "allowedips": config.Peer.AllowedIPs = value; break;
                    case "endpoint": config.Peer.Endpoint = value; break;
                    case "persistentkeepalive" when int.TryParse(value, out var ka): config.Peer.PersistentKeepalive = ka; break;
                    default: config.Peer.Extra[key] = value; break;
                }
            }
        }

        return config;
    }

    /// <summary>Serializes the config back to WireGuard .conf format.</summary>
    public string ToConfigString() => ToConfigString(null);

    /// <summary>Serializes the config, optionally overriding the DNS setting.</summary>
    public string ToConfigString(string? overrideDns)
    {
        var sb = new System.Text.StringBuilder();

        sb.AppendLine("[Interface]");
        sb.AppendLine($"PrivateKey = {Interface.PrivateKey}");
        sb.AppendLine($"Address = {Interface.Address}");

        var dns = overrideDns ?? Interface.DNS;
        if (!string.IsNullOrEmpty(dns))
            sb.AppendLine($"DNS = {dns}");

        if (Interface.ListenPort.HasValue)
            sb.AppendLine($"ListenPort = {Interface.ListenPort.Value}");
        if (Interface.MTU.HasValue)
            sb.AppendLine($"MTU = {Interface.MTU.Value}");

        foreach (var kvp in Interface.Extra)
            sb.AppendLine($"{kvp.Key} = {kvp.Value}");

        sb.AppendLine();
        sb.AppendLine("[Peer]");
        sb.AppendLine($"PublicKey = {Peer.PublicKey}");

        if (!string.IsNullOrEmpty(Peer.PresharedKey))
            sb.AppendLine($"PresharedKey = {Peer.PresharedKey}");

        sb.AppendLine($"AllowedIPs = {Peer.AllowedIPs}");
        sb.AppendLine($"Endpoint = {Peer.Endpoint}");

        if (Peer.PersistentKeepalive.HasValue)
            sb.AppendLine($"PersistentKeepalive = {Peer.PersistentKeepalive.Value}");

        foreach (var kvp in Peer.Extra)
            sb.AppendLine($"{kvp.Key} = {kvp.Value}");

        return sb.ToString();
    }
}

/// <summary>WireGuard [Interface] section.</summary>
public class InterfaceSection
{
    public string PrivateKey { get; set; } = "";
    public string Address { get; set; } = "";
    public string DNS { get; set; } = "";
    public int? ListenPort { get; set; }
    public int? MTU { get; set; }
    public Dictionary<string, string> Extra { get; set; } = new();
}

/// <summary>WireGuard [Peer] section.</summary>
public class PeerSection
{
    public string PublicKey { get; set; } = "";
    public string PresharedKey { get; set; } = "";
    public string AllowedIPs { get; set; } = "";
    public string Endpoint { get; set; } = "";
    public int? PersistentKeepalive { get; set; }
    public Dictionary<string, string> Extra { get; set; } = new();
}
