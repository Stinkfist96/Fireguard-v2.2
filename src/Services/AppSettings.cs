using Newtonsoft.Json;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Persists application settings to a JSON file next to the executable.
/// </summary>
public class AppSettings
{
    public string WireGuardExePath { get; set; } = @"C:\Program Files\WireGuard\wireguard.exe";
    public string LastConfigPath { get; set; } = "";
    public string UpstreamDns { get; set; } = "8.8.8.8";
    public int DnsProxyPort { get; set; } = 53;
    public List<string> BypassPatterns { get; set; } = new();
    public bool AutoConnect { get; set; } = false;

    private static string SettingsPath
    {
        get
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WireGuardSplitTunnel");
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "settings.json");
        }
    }

    /// <summary>Loads settings from disk, or returns defaults if file doesn't exist.</summary>
    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                var json = File.ReadAllText(SettingsPath);
                return JsonConvert.DeserializeObject<AppSettings>(json) ?? new AppSettings();
            }
        }
        catch
        {
            // Fall through to defaults on any error
        }
        return new AppSettings();
    }

    /// <summary>Saves current settings to disk.</summary>
    public void Save()
    {
        try
        {
            var json = JsonConvert.SerializeObject(this, Formatting.Indented);
            File.WriteAllText(SettingsPath, json);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to save settings: {ex.Message}");
        }
    }
}
