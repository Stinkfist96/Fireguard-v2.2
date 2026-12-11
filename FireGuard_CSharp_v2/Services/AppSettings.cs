using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using FireGuard.Models;

namespace FireGuard.Services;

/// <summary>
/// Application settings and profile manager matching the Python version 1 configuration format.
/// Serializes to %APPDATA%\WireGuardSplitTunnel\app_config.json.
/// </summary>
public class AppSettings
{
    public static readonly string[] DefaultBypassRules = new[]
    {
        "*.ir",              // Bypasses all .ir domains (banks, gov, domestic services)
        "*.shaparak.ir",     // Iranian Banking & Payment Gateways
        "*.digikala.com",    // Digikala
        "*.digikalajet.com", // Digikala Jet
        "*.aparat.com",      // Aparat
        "*.banimode.com",    // Banimode
        "*.torob.com",       // Torob
        "*.filimo.com",      // Filimo
        "192.168.0.0/16",    // Local LAN bypass
        "10.0.0.0/8",        // Private network bypass
        "172.16.0.0/12",     // Private network bypass
        "*.local"            // mDNS / local domain bypass
    };

    [JsonPropertyName("split_tunnel_enabled")]
    public bool SplitTunnelEnabled { get; set; } = true;

    [JsonPropertyName("bypass_rules")]
    public List<string> BypassRules { get; set; } = new(DefaultBypassRules);

    [JsonPropertyName("selected_profile")]
    public string SelectedProfile { get; set; } = string.Empty;

    [JsonPropertyName("upstream_dns")]
    public string UpstreamDns { get; set; } = "8.8.8.8";

    [JsonPropertyName("dark_mode")]
    public bool DarkMode { get; set; } = false;

    [JsonPropertyName("bypass_iran_cidrs")]
    public bool BypassIranCidrs { get; set; } = false;

    [JsonPropertyName("block_ipv6_leak")]
    public bool BlockIpv6Leak { get; set; } = true;

    [JsonPropertyName("block_dns_leak")]
    public bool BlockDnsLeak { get; set; } = true;

    [JsonPropertyName("block_webrtc_leak")]
    public bool BlockWebRtcLeak { get; set; } = true;

    [JsonPropertyName("address_bypass_enabled")]
    public bool AddressBypassEnabled { get; set; } = true;

    [JsonPropertyName("app_bypass_enabled")]
    public bool AppBypassEnabled { get; set; } = true;

    [JsonPropertyName("bypass_apps")]
    public List<string> BypassApps { get; set; } = new();

    [JsonPropertyName("auto_connect")]
    public bool AutoConnect { get; set; } = false;

    [JsonPropertyName("window_width")]
    public double WindowWidth { get; set; } = 760;

    [JsonPropertyName("window_height")]
    public double WindowHeight { get; set; } = 520;

    [JsonPropertyName("window_pos_x")]
    public double? WindowPosX { get; set; } = null;

    [JsonPropertyName("window_pos_y")]
    public double? WindowPosY { get; set; } = null;

    [JsonPropertyName("left_pane_width")]
    public double LeftPaneWidth { get; set; } = 210;

    [JsonPropertyName("launch_on_startup")]
    public bool LaunchOnStartup { get; set; } = true;

    [JsonPropertyName("minimize_to_tray")]
    public bool MinimizeToTray { get; set; } = true;

    [JsonPropertyName("last_active_profiles")]
    public List<string> LastActiveProfiles { get; set; } = new();

    [JsonPropertyName("profile_order")]
    public List<string> ProfileOrder { get; set; } = new();

    // Directory and file locations
    public static string DefaultConfigDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WireGuardSplitTunnel");

    public static string DefaultConfigFilePath =>
        Path.Combine(DefaultConfigDirectory, "app_config.json");

    public static string DefaultProfilesDirectory =>
        Path.Combine(DefaultConfigDirectory, "profiles");

    [JsonIgnore]
    public string ConfigFilePath { get; set; } = DefaultConfigFilePath;

    [JsonIgnore]
    public string ProfilesDirectory { get; set; } = DefaultProfilesDirectory;

    public AppSettings()
    {
    }

    public AppSettings(string configDir)
    {
        ConfigFilePath = Path.Combine(configDir, "app_config.json");
        ProfilesDirectory = Path.Combine(configDir, "profiles");
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals
    };

    /// <summary>
    /// Loads settings from disk (%APPDATA%\WireGuardSplitTunnel\app_config.json) or returns default settings.
    /// </summary>
    public static AppSettings Load(string? customFilePath = null)
    {
        var targetFile = customFilePath ?? DefaultConfigFilePath;
        var targetDir = Path.GetDirectoryName(targetFile) ?? DefaultConfigDirectory;

        AppSettings? settings = null;
        if (File.Exists(targetFile))
        {
            try
            {
                var json = File.ReadAllText(targetFile);
                settings = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
            }
            catch
            {
                // Fall back to default on parse failure
            }
        }

        settings ??= new AppSettings();
        settings.ConfigFilePath = targetFile;
        settings.ProfilesDirectory = Path.Combine(targetDir, "profiles");
        settings.SanitizeAndEnsureDefaults();
        return settings;
    }

    /// <summary>
    /// Saves current settings to disk.
    /// </summary>
    public void Save(string? customFilePath = null)
    {
        var targetFile = customFilePath ?? ConfigFilePath;
        var dir = Path.GetDirectoryName(targetFile);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(targetFile, json);
    }

    /// <summary>
    /// Sanitizes and deduplicates bypass rules and ensures non-null collections.
    /// </summary>
    public void SanitizeAndEnsureDefaults()
    {
        BypassRules ??= new List<string>();
        BypassApps ??= new List<string>();
        LastActiveProfiles ??= new List<string>();
        ProfileOrder ??= new List<string>();

        var cleanApps = new List<string>();
        foreach (var app in BypassApps)
        {
            var normalized = BypassAppEntry.NormalizeExePath(app);
            if (!string.IsNullOrEmpty(normalized) && !cleanApps.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                cleanApps.Add(normalized);
            }
        }
        BypassApps = cleanApps;

        var cleanRules = new List<string>();
        foreach (var r in BypassRules)
        {
            var clean = BypassRule.NormalizePattern(r);
            if (!string.IsNullOrEmpty(clean) && !cleanRules.Contains(clean, StringComparer.OrdinalIgnoreCase))
            {
                cleanRules.Add(clean);
            }
        }

        if (cleanRules.Count == 0)
        {
            cleanRules.AddRange(DefaultBypassRules);
        }

        BypassRules = cleanRules;
    }

    #region Bypass Rules Management

    public bool AddBypassRule(string rule)
    {
        var clean = BypassRule.NormalizePattern(rule);
        if (string.IsNullOrEmpty(clean))
            return false;

        if (!BypassRules.Contains(clean, StringComparer.OrdinalIgnoreCase))
        {
            BypassRules.Add(clean);
            Save();
            return true;
        }

        return false;
    }

    public bool RemoveBypassRule(string rule)
    {
        var clean = BypassRule.NormalizePattern(rule);
        var removed = false;

        if (!string.IsNullOrEmpty(clean))
        {
            var existing = BypassRules.FirstOrDefault(r => r.Equals(clean, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                BypassRules.Remove(existing);
                removed = true;
            }
        }

        // Also attempt raw match if normalization differs
        var raw = rule.Trim();
        var rawExisting = BypassRules.FirstOrDefault(r => r.Equals(raw, StringComparison.OrdinalIgnoreCase));
        if (rawExisting != null)
        {
            BypassRules.Remove(rawExisting);
            removed = true;
        }

        if (removed)
        {
            Save();
        }

        return removed;
    }

    public void SetBypassRules(IEnumerable<string> rules)
    {
        var cleanRules = new List<string>();
        foreach (var r in rules)
        {
            var clean = BypassRule.NormalizePattern(r);
            if (!string.IsNullOrEmpty(clean) && !cleanRules.Contains(clean, StringComparer.OrdinalIgnoreCase))
            {
                cleanRules.Add(clean);
            }
        }

        BypassRules = cleanRules;
        Save();
    }

    public bool AddBypassApp(string exePath)
    {
        var normalized = BypassAppEntry.NormalizeExePath(exePath);
        if (string.IsNullOrEmpty(normalized))
            return false;

        if (!BypassApps.Contains(normalized, StringComparer.OrdinalIgnoreCase))
        {
            BypassApps.Add(normalized);
            Save();
            return true;
        }

        return false;
    }

    public bool RemoveBypassApp(string exePath)
    {
        var normalized = BypassAppEntry.NormalizeExePath(exePath);
        var existing = BypassApps.FirstOrDefault(p =>
            p.Equals(normalized, StringComparison.OrdinalIgnoreCase) ||
            p.Equals(exePath.Trim(), StringComparison.OrdinalIgnoreCase));

        if (existing != null)
        {
            BypassApps.Remove(existing);
            Save();
            return true;
        }

        return false;
    }

    public void SetBypassApps(IEnumerable<string> exePaths)
    {
        var cleanApps = new List<string>();
        foreach (var path in exePaths)
        {
            var normalized = BypassAppEntry.NormalizeExePath(path);
            if (!string.IsNullOrEmpty(normalized) && !cleanApps.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                cleanApps.Add(normalized);
            }
        }

        BypassApps = cleanApps;
        Save();
    }

    #endregion

    #region Profile Management

    /// <summary>
    /// Returns names of all saved .conf profiles in the profiles directory, sorted by custom profile_order.
    /// </summary>
    public List<string> ListProfiles(string? customProfilesDir = null)
    {
        var dir = customProfilesDir ?? ProfilesDirectory;
        var diskProfiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (Directory.Exists(dir))
        {
            foreach (var file in Directory.GetFiles(dir, "*.conf"))
            {
                diskProfiles.Add(Path.GetFileNameWithoutExtension(file));
            }
        }

        var ordered = ProfileOrder.Where(p => diskProfiles.Contains(p)).ToList();
        var remaining = diskProfiles.Where(p => !ordered.Contains(p, StringComparer.OrdinalIgnoreCase))
                                    .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                                    .ToList();

        var result = ordered.Concat(remaining).ToList();
        if (!result.SequenceEqual(ProfileOrder, StringComparer.OrdinalIgnoreCase))
        {
            ProfileOrder = new List<string>(result);
            Save();
        }

        return result;
    }

    /// <summary>
    /// Reads content of a saved WireGuard profile.
    /// </summary>
    public string GetProfileContent(string profileName, string? customProfilesDir = null)
    {
        var dir = customProfilesDir ?? ProfilesDirectory;
        var path = Path.Combine(dir, $"{profileName}.conf");
        if (File.Exists(path))
            return File.ReadAllText(path, Encoding.UTF8);

        var safeName = SanitizeProfileName(profileName);
        var safePath = Path.Combine(dir, $"{safeName}.conf");
        if (File.Exists(safePath))
            return File.ReadAllText(safePath, Encoding.UTF8);

        // Fallback: match profiles whose filename has spaces or special characters
        // (e.g., imported "My VPN.conf" matching sanitized service name "My_VPN")
        if (Directory.Exists(dir))
        {
            var targetSanitized = WireGuardService.SanitizeTunnelName(profileName);
            foreach (var file in Directory.GetFiles(dir, "*.conf"))
            {
                var fileBaseName = Path.GetFileNameWithoutExtension(file);
                if (string.Equals(WireGuardService.SanitizeTunnelName(fileBaseName), targetSanitized, StringComparison.OrdinalIgnoreCase))
                {
                    return File.ReadAllText(file, Encoding.UTF8);
                }
            }
        }

        return string.Empty;
    }

    /// <summary>
    /// Saves a WireGuard profile to disk.
    /// </summary>
    public bool SaveProfile(string profileName, string content, string? customProfilesDir = null)
    {
        var safeName = SanitizeProfileName(profileName);
        if (string.IsNullOrEmpty(safeName))
            return false;

        var dir = customProfilesDir ?? ProfilesDirectory;
        try
        {
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, $"{safeName}.conf");
            File.WriteAllText(path, content.Trim(), Encoding.UTF8);

            if (!ProfileOrder.Contains(safeName, StringComparer.OrdinalIgnoreCase))
            {
                ProfileOrder.Add(safeName);
                Save();
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Deletes a WireGuard profile from disk.
    /// </summary>
    public bool DeleteProfile(string profileName, string? customProfilesDir = null)
    {
        var dir = customProfilesDir ?? ProfilesDirectory;
        var path = Path.Combine(dir, $"{profileName}.conf");
        var safeName = SanitizeProfileName(profileName);
        var safePath = Path.Combine(dir, $"{safeName}.conf");
        var deleted = false;

        if (File.Exists(path))
        {
            try
            {
                File.Delete(path);
                deleted = true;
            }
            catch { }
        }
        else if (File.Exists(safePath))
        {
            try
            {
                File.Delete(safePath);
                deleted = true;
            }
            catch { }
        }

        if (ProfileOrder.RemoveAll(p => p.Equals(profileName, StringComparison.OrdinalIgnoreCase) || p.Equals(safeName, StringComparison.OrdinalIgnoreCase)) > 0)
        {
            Save();
        }

        return deleted;
    }

    public void SetProfileOrder(IEnumerable<string> order)
    {
        ProfileOrder = new List<string>(order);
        Save();
    }

    private static string SanitizeProfileName(string name)
    {
        var trimmed = name.Trim().Replace(' ', '_');
        var safeChars = trimmed.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.').ToArray();
        return new string(safeChars).Trim('.');
    }

    #endregion
}
