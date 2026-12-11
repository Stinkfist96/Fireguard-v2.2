using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace FireGuard.Services;

/// <summary>
/// Read-only inspection result for a single installed browser's DNS-over-HTTPS (DoH) setting.
/// </summary>
public sealed record BrowserDohStatus(
    string BrowserName,
    string Mode,
    bool WillBypassLocalDns,
    string Detail
);

/// <summary>
/// Read-only detector for Windows browser Secure DNS (DNS-over-HTTPS) configurations that bypass
/// FireGuard's local split-tunnel DNS proxy on 127.0.0.1:53.
/// Never modifies browser files or Windows Registry keys.
/// </summary>
public static class BrowserDohDetector
{
    private static readonly (string Name, string RegistrySubKey, string RelativeLocalStatePath)[] ChromiumBrowsers =
    {
        ("Google Chrome", @"SOFTWARE\Policies\Google\Chrome", Path.Combine("Google", "Chrome", "User Data", "Local State")),
        ("Microsoft Edge", @"SOFTWARE\Policies\Microsoft\Edge", Path.Combine("Microsoft", "Edge", "User Data", "Local State")),
        ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave", Path.Combine("BraveSoftware", "Brave-Browser", "User Data", "Local State"))
    };

    /// <summary>
    /// Public DNS resolver IPs inside Chromium's built-in DoH auto-upgrade table (net/dns/public/doh_provider_entry.cc).
    /// When present on any active physical adapter (e.g. Wi-Fi 2), Chromium's "automatic" Secure DNS mode upgrades
    /// queries to DoH over the tunnel — which is not a VPN leak, but bypasses 127.0.0.1:53 and skips *.ir bypass rules.
    /// </summary>
    public static readonly HashSet<string> KnownAutoUpgradeDohIps = new(StringComparer.OrdinalIgnoreCase)
    {
        // Cloudflare
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112",
        "2606:4700:4700::1002", "2606:4700:4700::1113", "2606:4700:4700::1003",
        // Google Public DNS
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        // Quad9
        "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11",
        "2620:fe::fe", "2620:fe::9", "2620:fe::11", "2620:fe::fe:11",
        // OpenDNS
        "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
        // AdGuard / CleanBrowsing
        "94.140.14.14", "94.140.15.15", "185.228.168.9", "185.228.169.9"
    };

    /// <summary>
    /// Inspects active physical network adapters for configured DNS server IPs that trigger
    /// Chromium's "Automatic" Secure DNS upgrade (e.g. "1.1.1.1 on Wi-Fi 2").
    /// </summary>
    public static List<string> DetectPhysicalAdapterAutoUpgradeDnsServers()
    {
        var matches = new List<string>();
        if (!OperatingSystem.IsWindows())
            return matches;

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                    continue;
                if (PhysicalGatewayDetector.IsVirtualAdapter(nic.Name, nic.Description))
                    continue;

                try
                {
                    foreach (var dns in nic.GetIPProperties().DnsAddresses)
                    {
                        if (IPAddress.IsLoopback(dns))
                            continue;

                        var ipStr = dns.ToString();
                        if (KnownAutoUpgradeDohIps.Contains(ipStr))
                        {
                            var label = $"{ipStr} on {nic.Name}";
                            if (!matches.Contains(label, StringComparer.OrdinalIgnoreCase))
                            {
                                matches.Add(label);
                            }
                        }
                    }
                }
                catch
                {
                    // Skip uninitialized adapter properties
                }
            }
        }
        catch
        {
            // Ignore enumeration errors
        }

        return matches;
    }

    /// <summary>
    /// Detects Secure DNS (DoH) configuration across installed Chromium browsers and Firefox.
    /// Safe to run while browsers are open (uses FileShare.ReadWrite | FileShare.Delete).
    /// </summary>
    public static List<BrowserDohStatus> DetectAll()
    {
        var results = new List<BrowserDohStatus>();
        if (!OperatingSystem.IsWindows())
            return results;

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var physicalAutoUpgradeDns = DetectPhysicalAdapterAutoUpgradeDnsServers();

        foreach (var (name, regSubKey, relLocalState) in ChromiumBrowsers)
        {
            var policyStatus = CheckChromiumRegistryPolicy(name, regSubKey);
            if (policyStatus != null)
            {
                results.Add(policyStatus);
                continue;
            }

            if (!string.IsNullOrEmpty(localAppData))
            {
                var localStatePath = Path.Combine(localAppData, relLocalState);
                var json = ReadFileSharedSafe(localStatePath);
                if (!string.IsNullOrWhiteSpace(json))
                {
                    var parsed = ParseChromiumLocalStateJson(name, json, physicalAutoUpgradeDns);
                    if (parsed != null)
                    {
                        results.Add(parsed);
                    }
                }
            }
        }

        // Firefox (check enterprise policy first, then profile prefs.js)
        var ffPolicy = CheckFirefoxRegistryPolicy();
        if (ffPolicy != null)
        {
            results.Add(ffPolicy);
        }
        else if (!string.IsNullOrEmpty(roamingAppData))
        {
            var profilesDir = Path.Combine(roamingAppData, "Mozilla", "Firefox", "Profiles");
            if (Directory.Exists(profilesDir))
            {
                try
                {
                    BrowserDohStatus? bestFf = null;
                    foreach (var profileDir in Directory.GetDirectories(profilesDir))
                    {
                        var prefsPath = Path.Combine(profileDir, "prefs.js");
                        var content = ReadFileSharedSafe(prefsPath);
                        if (string.IsNullOrWhiteSpace(content))
                            continue;

                        var parsed = ParseFirefoxPrefsJs(content);
                        if (parsed != null)
                        {
                            if (parsed.WillBypassLocalDns)
                            {
                                bestFf = parsed;
                                break;
                            }
                            bestFf ??= parsed;
                        }
                    }

                    if (bestFf != null)
                    {
                        results.Add(bestFf);
                    }
                }
                catch
                {
                    // Ignore inaccessible profile directories
                }
            }
        }

        return results;
    }

    /// <summary>
    /// Parses a Chromium (Chrome/Edge/Brave) Local State JSON string for dns_over_https settings.
    /// - mode == "secure" forces custom DoH and bypasses 127.0.0.1:53 completely.
    /// - mode == "automatic" does not upgrade 127.0.0.1 itself, but if an active physical adapter lists a known
    ///   DoH resolver IP (e.g. 1.1.1.1 or 8.8.8.8), Chromium upgrades that server to DoH through the tunnel —
    ///   which does not leak outside the VPN, but skips FireGuard's 127.0.0.1:53 *.ir bypass rules.
    /// </summary>
    public static BrowserDohStatus? ParseChromiumLocalStateJson(
        string browserName,
        string json,
        IReadOnlyList<string>? physicalAutoUpgradeDns = null)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("dns_over_https", out var dohObj) ||
                dohObj.ValueKind != JsonValueKind.Object)
            {
                return BuildAutomaticChromiumStatus(browserName, "automatic", physicalAutoUpgradeDns, isDefaultImplicit: true);
            }

            var mode = dohObj.TryGetProperty("mode", out var modeProp) && modeProp.ValueKind == JsonValueKind.String
                ? modeProp.GetString()?.Trim().ToLowerInvariant() ?? string.Empty
                : string.Empty;

            var templates = dohObj.TryGetProperty("templates", out var tmplProp) && tmplProp.ValueKind == JsonValueKind.String
                ? tmplProp.GetString()?.Trim() ?? string.Empty
                : string.Empty;

            if (mode == "secure")
            {
                var tmplInfo = !string.IsNullOrEmpty(templates) ? $" ({Truncate(templates, 60)})" : string.Empty;
                return new BrowserDohStatus(
                    browserName,
                    "secure",
                    WillBypassLocalDns: true,
                    Detail: $"Custom Secure DNS (DoH) ENABLED{tmplInfo} — bypasses 127.0.0.1:53!");
            }

            if (mode == "off")
            {
                return new BrowserDohStatus(browserName, "off", false, "Secure DNS disabled (OK)");
            }

            return BuildAutomaticChromiumStatus(
                browserName,
                string.IsNullOrEmpty(mode) ? "automatic" : mode,
                physicalAutoUpgradeDns,
                isDefaultImplicit: false);
        }
        catch
        {
            return null;
        }
    }

    private static BrowserDohStatus BuildAutomaticChromiumStatus(
        string browserName,
        string mode,
        IReadOnlyList<string>? physicalAutoUpgradeDns,
        bool isDefaultImplicit)
    {
        if (physicalAutoUpgradeDns is { Count: > 0 })
        {
            var sample = Truncate(string.Join(", ", physicalAutoUpgradeDns), 60);
            return new BrowserDohStatus(
                browserName,
                "automatic-upgraded",
                WillBypassLocalDns: true,
                Detail: $"Automatic Secure DNS upgrades adapter DNS ({sample}) to DoH — not a VPN leak, but skips FireGuard *.ir bypass rules (turn Secure DNS Off in {browserName} to use domain bypass)");
        }

        return new BrowserDohStatus(
            browserName,
            mode,
            WillBypassLocalDns: false,
            Detail: isDefaultImplicit
                ? "Default (Automatic — compatible with 127.0.0.1)"
                : "Automatic mode (compatible with 127.0.0.1)");
    }

    /// <summary>
    /// Parses Firefox prefs.js content for network.trr.mode and network.trr.uri.
    /// Mode 3 (Max Protection / TRR-only) ignores FireGuard's use-application-dns.net canary and bypasses 127.0.0.1:53.
    /// Mode 2 (Increased Protection) respects FireGuard's canary NXDOMAIN and falls back to 127.0.0.1:53 automatically.
    /// </summary>
    public static BrowserDohStatus? ParseFirefoxPrefsJs(string prefsContent)
    {
        if (string.IsNullOrWhiteSpace(prefsContent))
            return null;

        var modeMatch = Regex.Match(
            prefsContent,
            @"user_pref\s*\(\s*""network\.trr\.mode""\s*,\s*(\d+)\s*\)",
            RegexOptions.IgnoreCase);

        if (!modeMatch.Success || !int.TryParse(modeMatch.Groups[1].Value, out int trrMode))
        {
            return new BrowserDohStatus("Firefox", "default", false, "Default DoH (disabled automatically by FireGuard canary)");
        }

        if (trrMode == 3)
        {
            var uriMatch = Regex.Match(
                prefsContent,
                @"user_pref\s*\(\s*""network\.trr\.uri""\s*,\s*""([^""]*)""\s*\)",
                RegexOptions.IgnoreCase);
            var uriNote = uriMatch.Success && !string.IsNullOrWhiteSpace(uriMatch.Groups[1].Value)
                ? $" ({Truncate(uriMatch.Groups[1].Value, 60)})"
                : string.Empty;

            return new BrowserDohStatus(
                "Firefox",
                "trr-mode-3",
                WillBypassLocalDns: true,
                Detail: $"Max Protection DoH (network.trr.mode=3){uriNote} — ignores canary and bypasses 127.0.0.1:53!");
        }

        return trrMode switch
        {
            2 => new BrowserDohStatus("Firefox", "trr-mode-2", false, "Increased Protection (mode=2 — automatically disabled by FireGuard canary)"),
            0 or 5 => new BrowserDohStatus("Firefox", $"trr-mode-{trrMode}", false, "DoH disabled (OK)"),
            _ => new BrowserDohStatus("Firefox", $"trr-mode-{trrMode}", false, $"TRR mode {trrMode}")
        };
    }

    private static BrowserDohStatus? CheckChromiumRegistryPolicy(string browserName, string subKeyPath)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
            {
                using var key = root.OpenSubKey(subKeyPath, writable: false);
                if (key == null)
                    continue;

                var mode = key.GetValue("DnsOverHttpsMode")?.ToString()?.Trim().ToLowerInvariant();
                if (string.IsNullOrEmpty(mode))
                    continue;

                var templates = key.GetValue("DnsOverHttpsTemplates")?.ToString()?.Trim() ?? string.Empty;
                if (mode == "secure")
                {
                    var tmplInfo = !string.IsNullOrEmpty(templates) ? $" ({Truncate(templates, 60)})" : string.Empty;
                    return new BrowserDohStatus(
                        browserName,
                        "policy-secure",
                        WillBypassLocalDns: true,
                        Detail: $"Windows Policy forces Secure DNS (DoH){tmplInfo} — bypasses 127.0.0.1:53!");
                }

                if (mode == "off")
                {
                    return new BrowserDohStatus(browserName, "policy-off", false, "Disabled by policy (OK)");
                }
            }
        }
        catch
        {
            // Ignore registry access errors
        }

        return null;
    }

    private static BrowserDohStatus? CheckFirefoxRegistryPolicy()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
            {
                using var key = root.OpenSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", writable: false);
                if (key == null)
                    continue;

                var enabledObj = key.GetValue("Enabled");
                var fallbackObj = key.GetValue("Fallback");
                bool enabled = enabledObj is int ei && ei != 0;
                bool fallbackDisabled = fallbackObj is int fi && fi == 0;

                if (enabled && fallbackDisabled)
                {
                    return new BrowserDohStatus(
                        "Firefox",
                        "policy-strict",
                        WillBypassLocalDns: true,
                        Detail: "Windows Policy forces strict Firefox DoH without fallback — bypasses 127.0.0.1:53!");
                }
            }
        }
        catch
        {
            // Ignore registry access errors
        }

        return null;
    }

    private static string? ReadFileSharedSafe(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs);
            return sr.ReadToEnd();
        }
        catch
        {
            return null;
        }
    }

    private static string Truncate(string text, int maxLen) =>
        text.Length <= maxLen ? text : text[..(maxLen - 3)] + "...";
}
