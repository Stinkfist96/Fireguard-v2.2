using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace FireGuard.Models;

/// <summary>
/// WireGuard [Interface] section model.
/// </summary>
public class InterfaceSection
{
    public string PrivateKey { get; set; } = string.Empty;
    public string Address { get; set; } = string.Empty;
    public string DNS { get; set; } = string.Empty;
    public int? ListenPort { get; set; }
    public int? MTU { get; set; }
    public Dictionary<string, string> Extra { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// WireGuard [Peer] section model.
/// </summary>
public class PeerSection
{
    public string PublicKey { get; set; } = string.Empty;
    public string PresharedKey { get; set; } = string.Empty;
    public string AllowedIPs { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
    public int? PersistentKeepalive { get; set; }
    public Dictionary<string, string> Extra { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// WireGuard configuration parser and serializer supporting multi-peer configurations,
/// default gateway detection, local DNS rewriting, MTU clamping, and DNS/endpoint extraction.
/// </summary>
public class WireGuardConfig
{
    public InterfaceSection Interface { get; set; } = new();
    public List<PeerSection> Peers { get; set; } = new();

    /// <summary>
    /// Returns the first peer in the configuration if any, or null.
    /// </summary>
    public PeerSection? FirstPeer => Peers.Count > 0 ? Peers[0] : null;

    /// <summary>
    /// Path to the original .conf file on disk, if loaded from file.
    /// </summary>
    public string OriginalFilePath { get; set; } = string.Empty;

    /// <summary>
    /// Parses a WireGuard configuration file from disk.
    /// </summary>
    public static WireGuardConfig Parse(string filePath)
    {
        if (!File.Exists(filePath))
            throw new FileNotFoundException($"WireGuard configuration file not found: {filePath}", filePath);

        var content = File.ReadAllText(filePath, Encoding.UTF8);
        var config = ParseContent(content);
        config.OriginalFilePath = filePath;
        return config;
    }

    /// <summary>
    /// Parses a WireGuard INI configuration string supporting [Interface] and multiple [Peer] sections.
    /// </summary>
    public static WireGuardConfig ParseContent(string content)
    {
        var config = new WireGuardConfig();
        if (string.IsNullOrWhiteSpace(content))
            return config;

        string currentSection = string.Empty;
        PeerSection? currentPeer = null;

        var lines = content.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();

            // Skip empty lines and comment lines
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#') || line.StartsWith(';'))
                continue;

            // Section headers
            if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "Interface";
                currentPeer = null;
                continue;
            }

            if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "Peer";
                currentPeer = new PeerSection();
                config.Peers.Add(currentPeer);
                continue;
            }

            // Key = Value
            var eqIndex = line.IndexOf('=');
            if (eqIndex < 0)
                continue;

            var key = line[..eqIndex].Trim();
            var rawValue = line[(eqIndex + 1)..].Trim();

            if (currentSection.Equals("Interface", StringComparison.OrdinalIgnoreCase))
            {
                switch (key.ToLowerInvariant())
                {
                    case "privatekey":
                        config.Interface.PrivateKey = StripComment(rawValue);
                        break;
                    case "address":
                        var cleanAddress = CleanCommaSeparated(rawValue);
                        config.Interface.Address = string.IsNullOrEmpty(config.Interface.Address)
                            ? cleanAddress
                            : $"{config.Interface.Address}, {cleanAddress}";
                        break;
                    case "dns":
                        var cleanDns = CleanCommaSeparated(rawValue);
                        config.Interface.DNS = string.IsNullOrEmpty(config.Interface.DNS)
                            ? cleanDns
                            : $"{config.Interface.DNS}, {cleanDns}";
                        break;
                    case "listenport":
                        if (int.TryParse(StripComment(rawValue), out var port))
                            config.Interface.ListenPort = port;
                        break;
                    case "mtu":
                        if (int.TryParse(StripComment(rawValue), out var mtu))
                            config.Interface.MTU = mtu;
                        break;
                    default:
                        config.Interface.Extra[key] = StripComment(rawValue);
                        break;
                }
            }
            else if (currentSection.Equals("Peer", StringComparison.OrdinalIgnoreCase) && currentPeer != null)
            {
                switch (key.ToLowerInvariant())
                {
                    case "publickey":
                        currentPeer.PublicKey = StripComment(rawValue);
                        break;
                    case "presharedkey":
                        currentPeer.PresharedKey = StripComment(rawValue);
                        break;
                    case "allowedips":
                        var cleanAllowed = CleanCommaSeparated(rawValue);
                        currentPeer.AllowedIPs = string.IsNullOrEmpty(currentPeer.AllowedIPs)
                            ? cleanAllowed
                            : $"{currentPeer.AllowedIPs}, {cleanAllowed}";
                        break;
                    case "endpoint":
                        currentPeer.Endpoint = StripComment(rawValue);
                        break;
                    case "persistentkeepalive":
                        if (int.TryParse(StripComment(rawValue), out var ka))
                            currentPeer.PersistentKeepalive = ka;
                        break;
                    default:
                        currentPeer.Extra[key] = StripComment(rawValue);
                        break;
                }
            }
        }

        return config;
    }

    /// <summary>
    /// Serializes configuration back to standard WireGuard .conf format.
    /// </summary>
    public string ToConfigString(string? overrideDns = null)
    {
        var sb = new StringBuilder();

        sb.AppendLine("[Interface]");
        if (!string.IsNullOrWhiteSpace(Interface.PrivateKey))
            sb.AppendLine($"PrivateKey = {Interface.PrivateKey}");
        if (!string.IsNullOrWhiteSpace(Interface.Address))
            sb.AppendLine($"Address = {Interface.Address}");

        var dns = overrideDns ?? Interface.DNS;
        if (!string.IsNullOrWhiteSpace(dns))
            sb.AppendLine($"DNS = {dns}");

        if (Interface.ListenPort.HasValue)
            sb.AppendLine($"ListenPort = {Interface.ListenPort.Value}");
        if (Interface.MTU.HasValue)
            sb.AppendLine($"MTU = {Interface.MTU.Value}");

        foreach (var kvp in Interface.Extra)
            sb.AppendLine($"{kvp.Key} = {kvp.Value}");

        foreach (var peer in Peers)
        {
            sb.AppendLine();
            sb.AppendLine("[Peer]");
            if (!string.IsNullOrWhiteSpace(peer.PublicKey))
                sb.AppendLine($"PublicKey = {peer.PublicKey}");
            if (!string.IsNullOrWhiteSpace(peer.PresharedKey))
                sb.AppendLine($"PresharedKey = {peer.PresharedKey}");
            if (!string.IsNullOrWhiteSpace(peer.AllowedIPs))
                sb.AppendLine($"AllowedIPs = {peer.AllowedIPs}");
            if (!string.IsNullOrWhiteSpace(peer.Endpoint))
                sb.AppendLine($"Endpoint = {peer.Endpoint}");
            if (peer.PersistentKeepalive.HasValue)
                sb.AppendLine($"PersistentKeepalive = {peer.PersistentKeepalive.Value}");

            foreach (var kvp in peer.Extra)
                sb.AppendLine($"{kvp.Key} = {kvp.Value}");
        }

        return sb.ToString();
    }

    /// <summary>
    /// Checks if the configuration acts as a default gateway (contains 0.0.0.0/0 or ::/0 in AllowedIPs,
    /// or both 0.0.0.0/1 and 128.0.0.0/1 representing a split default gateway).
    /// </summary>
    public bool IsDefaultGatewayConfig()
    {
        bool has0_1 = false;
        bool has128_1 = false;

        foreach (var peer in Peers)
        {
            if (string.IsNullOrWhiteSpace(peer.AllowedIPs))
                continue;

            foreach (var part in peer.AllowedIPs.Split(','))
            {
                var p = StripComment(part);
                if (p.Equals("0.0.0.0/0", StringComparison.OrdinalIgnoreCase) ||
                    p.Equals("::/0", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (p.Equals("0.0.0.0/1", StringComparison.OrdinalIgnoreCase))
                    has0_1 = true;
                if (p.Equals("128.0.0.0/1", StringComparison.OrdinalIgnoreCase))
                    has128_1 = true;
            }
        }
        return has0_1 && has128_1;
    }

    /// <summary>
    /// Static helper to check if raw configuration text routes general internet (0.0.0.0/0, ::/0, or split /1 pairs).
    /// </summary>
    public static bool IsDefaultGatewayConfig(string configText)
    {
        if (string.IsNullOrWhiteSpace(configText))
            return false;

        bool has0_1 = false;
        bool has128_1 = false;

        var lines = configText.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith('#') || line.StartsWith(';'))
                continue;

            if (Regex.IsMatch(line, @"^AllowedIPs\s*=", RegexOptions.IgnoreCase))
            {
                var eqIdx = line.IndexOf('=');
                var rawVal = line[(eqIdx + 1)..];
                foreach (var part in rawVal.Split(','))
                {
                    var p = StripComment(part);
                    if (p.Equals("0.0.0.0/0", StringComparison.OrdinalIgnoreCase) ||
                        p.Equals("::/0", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    if (p.Equals("0.0.0.0/1", StringComparison.OrdinalIgnoreCase))
                        has0_1 = true;
                    if (p.Equals("128.0.0.0/1", StringComparison.OrdinalIgnoreCase))
                        has128_1 = true;
                }
            }
        }
        return has0_1 && has128_1;
    }

    /// <summary>
    /// Rewrites configuration for split tunneling:
    /// - Replaces DNS with local DNS proxy (e.g. 127.0.0.1) to eliminate Windows Smart Multi-Homed DNS leaks.
    /// - For default gateway configs (0.0.0.0/0):
    ///     * Splits 0.0.0.0/0 into two /1 subnets (0.0.0.0/1, 128.0.0.0/1) to prevent WFP firewall kill-switch.
    ///     * Strips dead IPv6 default routes (::/0, ::/1, 8000::/1) preventing browser connection timeouts.
    ///     * Clamps MTU to targetMtu (1280) to avoid fragmentation over PPPoE/cellular backhauls.
    /// - For corporate/subnet configs: leaves AllowedIPs and MTU untouched.
    /// </summary>
    public static string PrepareConfigWithLocalDns(
        string configText,
        string localDns = "127.0.0.1",
        int targetMtu = 1280,
        bool? isDefaultGw = null)
    {
        if (string.IsNullOrWhiteSpace(configText))
            return string.Empty;

        bool isGw = isDefaultGw ?? IsDefaultGatewayConfig(configText);

        var lines = new List<string>();
        bool hasInterfaceSection = false;
        bool dnsReplaced = false;
        bool mtuHandled = false;

        var rawLines = configText.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);

        foreach (var rawLine in rawLines)
        {
            var stripped = rawLine.Trim();

            if (stripped.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                hasInterfaceSection = true;
                lines.Add(rawLine);
                continue;
            }

            if (stripped.StartsWith('[') && stripped.EndsWith(']'))
            {
                hasInterfaceSection = false;
            }

            if (hasInterfaceSection)
            {
                if (Regex.IsMatch(stripped, @"^DNS\s*=", RegexOptions.IgnoreCase))
                {
                    if (!dnsReplaced)
                    {
                        lines.Add($"DNS = {localDns}");
                        dnsReplaced = true;
                    }
                    continue;
                }
                else if (isGw && Regex.IsMatch(stripped, @"^MTU\s*=", RegexOptions.IgnoreCase))
                {
                    int clamped = targetMtu;
                    var parts = stripped.Split('=', 2);
                    if (parts.Length > 1)
                    {
                        var cleanVal = StripComment(parts[1]);
                        if (int.TryParse(cleanVal, out var parsedMtu))
                        {
                            clamped = Math.Min(parsedMtu, targetMtu);
                        }
                    }
                    lines.Add($"MTU = {clamped}");
                    mtuHandled = true;
                    continue;
                }
            }

            // Split 0.0.0.0/0 into 0.0.0.0/1, 128.0.0.0/1 and omit ::/0 for default gateway tunnels
            if (isGw && Regex.IsMatch(stripped, @"^AllowedIPs\s*=", RegexOptions.IgnoreCase))
            {
                var parts = stripped.Split('=', 2);
                var rawVal = parts.Length > 1 ? parts[1] : string.Empty;
                var rawIps = rawVal.Split(',').Select(x => StripComment(x)).Where(x => !string.IsNullOrEmpty(x));
                var newIps = new List<string>();

                foreach (var ip in rawIps)
                {
                    if (ip.Equals("0.0.0.0/0", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!newIps.Contains("0.0.0.0/1", StringComparer.OrdinalIgnoreCase))
                            newIps.Add("0.0.0.0/1");
                        if (!newIps.Contains("128.0.0.0/1", StringComparer.OrdinalIgnoreCase))
                            newIps.Add("128.0.0.0/1");
                    }
                    else if (ip.Equals("::/0", StringComparison.OrdinalIgnoreCase) ||
                             ip.Equals("::/1", StringComparison.OrdinalIgnoreCase) ||
                             ip.Equals("8000::/1", StringComparison.OrdinalIgnoreCase))
                    {
                        // Skip IPv6 default routes
                        continue;
                    }
                    else
                    {
                        if (!newIps.Contains(ip, StringComparer.OrdinalIgnoreCase))
                            newIps.Add(ip);
                    }
                }

                if (newIps.Count > 0)
                {
                    lines.Add($"AllowedIPs = {string.Join(", ", newIps)}");
                }
                continue;
            }

            lines.Add(rawLine);
        }

        // Ensure DNS and MTU exist in [Interface]
        var finalLines = new List<string>();
        foreach (var line in lines)
        {
            finalLines.Add(line);
            var stripped = line.Trim();
            if (stripped.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                if (!dnsReplaced)
                {
                    finalLines.Add($"DNS = {localDns}");
                    dnsReplaced = true;
                }
                if (isGw && !mtuHandled)
                {
                    finalLines.Add($"MTU = {targetMtu}");
                    mtuHandled = true;
                }
            }
        }

        // If config was completely missing [Interface] header, prepend it
        if (!dnsReplaced)
        {
            var prepended = new List<string> { "[Interface]", $"DNS = {localDns}" };
            if (isGw && !mtuHandled)
            {
                prepended.Add($"MTU = {targetMtu}");
            }
            finalLines.InsertRange(0, prepended);
        }

        return string.Join(Environment.NewLine, finalLines);
    }

    /// <summary>
    /// Instance method to prepare configuration with local DNS.
    /// </summary>
    public string PrepareConfigWithLocalDns(string localDns = "127.0.0.1", int targetMtu = 1280)
    {
        return PrepareConfigWithLocalDns(ToConfigString(), localDns, targetMtu, IsDefaultGatewayConfig());
    }

    /// <summary>
    /// Extracts all AllowedIPs entries declared across [Peer] sections.
    /// </summary>
    public static List<string> ParseConfigAllowedIps(string configText)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(configText))
            return result;

        var parsed = ParseContent(configText);
        foreach (var peer in parsed.Peers)
        {
            if (string.IsNullOrWhiteSpace(peer.AllowedIPs))
                continue;

            foreach (var part in peer.AllowedIPs.Split(','))
            {
                var clean = StripComment(part);
                if (!string.IsNullOrEmpty(clean) && !result.Contains(clean, StringComparer.OrdinalIgnoreCase))
                {
                    result.Add(clean);
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Extracts all interface IP/CIDR addresses declared in [Interface] Address.
    /// </summary>
    public static List<string> ParseConfigInterfaceAddresses(string configText)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(configText))
            return result;

        var parsed = ParseContent(configText);
        if (string.IsNullOrWhiteSpace(parsed.Interface.Address))
            return result;

        foreach (var part in parsed.Interface.Address.Split(','))
        {
            var clean = StripComment(part);
            if (!string.IsNullOrEmpty(clean) && !result.Contains(clean, StringComparer.OrdinalIgnoreCase))
            {
                result.Add(clean);
            }
        }

        return result;
    }

    /// <summary>
    /// Extracts explicit DNS server IPs and search domains declared in [Interface].
    /// </summary>
    public static (List<string> Servers, List<string> Domains) ParseConfigDnsAndDomains(string configText)
    {
        var servers = new List<string>();
        var domains = new List<string>();

        if (string.IsNullOrWhiteSpace(configText))
            return (servers, domains);

        bool inInterface = false;
        var lines = configText.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith('#') || line.StartsWith(';'))
                continue;

            if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                inInterface = true;
                continue;
            }
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inInterface = false;
                continue;
            }

            if (!inInterface)
                continue;

            var match = Regex.Match(line, @"^DNS\s*=\s*(.+)$", RegexOptions.IgnoreCase);
            if (!match.Success)
                continue;

            var rawValues = match.Groups[1].Value.Split(',');
            foreach (var item in rawValues)
            {
                var clean = StripComment(item);
                if (string.IsNullOrEmpty(clean))
                    continue;

                if (IPAddress.TryParse(clean, out _))
                {
                    if (!servers.Contains(clean, StringComparer.OrdinalIgnoreCase))
                        servers.Add(clean);
                }
                else
                {
                    var dClean = clean.ToLowerInvariant().TrimStart('.');
                    if (!string.IsNullOrEmpty(dClean) && !domains.Contains(dClean, StringComparer.OrdinalIgnoreCase))
                        domains.Add(dClean);
                }
            }
        }

        return (servers, domains);
    }

    /// <summary>
    /// Instance method to extract explicit DNS servers and search domains.
    /// </summary>
    public (List<string> Servers, List<string> Domains) ParseConfigDnsAndDomains()
    {
        return ParseConfigDnsAndDomains(ToConfigString());
    }

    /// <summary>
    /// Extracts all DNS server IPs from configuration with standard fast fallback servers (1.1.1.1, 8.8.8.8).
    /// </summary>
    public static List<string> ParseConfigDnsList(string configText)
    {
        var (servers, _) = ParseConfigDnsAndDomains(configText);
        var fallbacks = new[] { "1.1.1.1", "8.8.8.8" };
        foreach (var fb in fallbacks)
        {
            if (!servers.Contains(fb, StringComparer.OrdinalIgnoreCase))
                servers.Add(fb);
        }
        return servers;
    }

    /// <summary>
    /// Extracts only explicitly declared DNS server IPs without adding fallbacks.
    /// </summary>
    public static List<string> ParseExactConfigDns(string configText)
    {
        var (servers, _) = ParseConfigDnsAndDomains(configText);
        return servers;
    }

    /// <summary>
    /// Extracts endpoint hostnames or IP addresses from Peer sections across all peers (strips port numbers).
    /// </summary>
    public static List<string> ParseConfigEndpoints(string configText)
    {
        var endpoints = new List<string>();
        if (string.IsNullOrWhiteSpace(configText))
            return endpoints;

        bool inPeer = false;
        var lines = configText.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith('#') || line.StartsWith(';'))
                continue;

            if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase))
            {
                inPeer = true;
                continue;
            }
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inPeer = false;
                continue;
            }

            if (!inPeer)
                continue;

            var match = Regex.Match(line, @"^Endpoint\s*=\s*(.+)$", RegexOptions.IgnoreCase);
            if (!match.Success)
                continue;

            var rawEndpoint = StripComment(match.Groups[1].Value);
            var hostOrIp = ExtractHostOrIpFromEndpoint(rawEndpoint);

            if (!string.IsNullOrEmpty(hostOrIp) && !endpoints.Contains(hostOrIp, StringComparer.OrdinalIgnoreCase))
            {
                endpoints.Add(hostOrIp);
            }
        }

        return endpoints;
    }

    /// <summary>
    /// Instance method to extract all endpoints across peers without port numbers.
    /// </summary>
    public List<string> ParseConfigEndpoints()
    {
        var endpoints = new List<string>();
        foreach (var peer in Peers)
        {
            if (string.IsNullOrWhiteSpace(peer.Endpoint))
                continue;

            var hostOrIp = ExtractHostOrIpFromEndpoint(peer.Endpoint);
            if (!string.IsNullOrEmpty(hostOrIp) && !endpoints.Contains(hostOrIp, StringComparer.OrdinalIgnoreCase))
            {
                endpoints.Add(hostOrIp);
            }
        }
        return endpoints;
    }

    /// <summary>
    /// Strips port or bracketed enclosure from endpoint string (e.g. "1.2.3.4:51820" -> "1.2.3.4", "[2001:db8::1]:51820" -> "2001:db8::1").
    /// </summary>
    public static string ExtractHostOrIpFromEndpoint(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            return string.Empty;

        var ep = StripComment(endpoint);

        // Check bracketed IPv6: [2001:db8::1]:51820 or [2001:db8::1]
        if (ep.StartsWith('['))
        {
            var closeIdx = ep.IndexOf(']');
            if (closeIdx > 1)
            {
                return ep.Substring(1, closeIdx - 1).Trim();
            }
        }

        // Direct IPv6 address without brackets and without port (contains multiple colons)
        if (IPAddress.TryParse(ep, out var parsedIp) && parsedIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return parsedIp.ToString();
        }

        // Host:Port or IPv4:Port (has exactly one colon)
        if (ep.Count(c => c == ':') == 1)
        {
            var colonIdx = ep.IndexOf(':');
            if (colonIdx > 0)
            {
                return ep[..colonIdx].Trim();
            }
        }

        return ep;
    }

    private static string StripComment(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return string.Empty;

        var commentIdx = text.IndexOfAny(new[] { '#', ';' });
        return (commentIdx >= 0 ? text[..commentIdx] : text).Trim();
    }

    private static string CleanCommaSeparated(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return string.Empty;

        var parts = text.Split(',')
                        .Select(p => StripComment(p))
                        .Where(p => !string.IsNullOrEmpty(p));
        return string.Join(", ", parts);
    }
}
