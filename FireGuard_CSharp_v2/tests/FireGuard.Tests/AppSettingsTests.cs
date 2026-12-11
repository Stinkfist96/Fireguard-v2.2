using System.IO;
using System.Text.Json;
using FireGuard.Services;

namespace FireGuard.Tests;

public class AppSettingsTests
{
    [Fact]
    public void AppSettings_DefaultValuesMatchPythonVersion()
    {
        var settings = new AppSettings();

        Assert.True(settings.SplitTunnelEnabled);
        Assert.Equal("8.8.8.8", settings.UpstreamDns);
        Assert.False(settings.DarkMode);
        Assert.False(settings.BypassIranCidrs);
        Assert.True(settings.BlockIpv6Leak);
        Assert.False(settings.AutoConnect);
        Assert.Equal(760, settings.WindowWidth);
        Assert.Equal(520, settings.WindowHeight);
        Assert.Null(settings.WindowPosX);
        Assert.Null(settings.WindowPosY);
        Assert.Equal(210, settings.LeftPaneWidth);
        Assert.True(settings.LaunchOnStartup);
        Assert.True(settings.MinimizeToTray);
        Assert.Empty(settings.LastActiveProfiles);
        Assert.Empty(settings.ProfileOrder);

        Assert.Contains("*.ir", settings.BypassRules);
        Assert.Contains("*.shaparak.ir", settings.BypassRules);
        Assert.Contains("192.168.0.0/16", settings.BypassRules);
    }

    [Fact]
    public void AppSettings_SaveAndLoad_RoundTripPreservesAllFields()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"fireguard_test_config_{Guid.NewGuid():N}.json");
        try
        {
            var original = new AppSettings
            {
                SplitTunnelEnabled = false,
                SelectedProfile = "test-vpn",
                UpstreamDns = "1.1.1.1",
                DarkMode = true,
                BypassIranCidrs = true,
                BlockIpv6Leak = false,
                AutoConnect = true,
                WindowWidth = 800,
                WindowHeight = 600,
                WindowPosX = 100,
                WindowPosY = 150,
                LeftPaneWidth = 250,
                LaunchOnStartup = false,
                MinimizeToTray = false,
                LastActiveProfiles = new List<string> { "vpn1", "vpn2" },
                ProfileOrder = new List<string> { "vpn2", "vpn1" }
            };

            original.Save(tempFile);
            Assert.True(File.Exists(tempFile));

            // Verify json keys are snake_case matching Python
            var jsonText = File.ReadAllText(tempFile);
            Assert.Contains("\"split_tunnel_enabled\": false", jsonText);
            Assert.Contains("\"upstream_dns\": \"1.1.1.1\"", jsonText);
            Assert.Contains("\"dark_mode\": true", jsonText);
            Assert.Contains("\"bypass_iran_cidrs\": true", jsonText);
            Assert.Contains("\"block_ipv6_leak\": false", jsonText);
            Assert.Contains("\"auto_connect\": true", jsonText);
            Assert.Contains("\"window_pos_x\": 100", jsonText);
            Assert.Contains("\"window_pos_y\": 150", jsonText);
            Assert.Contains("\"left_pane_width\": 250", jsonText);
            Assert.Contains("\"launch_on_startup\": false", jsonText);
            Assert.Contains("\"minimize_to_tray\": false", jsonText);
            Assert.Contains("\"last_active_profiles\": [", jsonText);
            Assert.Contains("\"profile_order\": [", jsonText);

            var loaded = AppSettings.Load(tempFile);

            Assert.False(loaded.SplitTunnelEnabled);
            Assert.Equal("test-vpn", loaded.SelectedProfile);
            Assert.Equal("1.1.1.1", loaded.UpstreamDns);
            Assert.True(loaded.DarkMode);
            Assert.True(loaded.BypassIranCidrs);
            Assert.False(loaded.BlockIpv6Leak);
            Assert.True(loaded.AutoConnect);
            Assert.Equal(800, loaded.WindowWidth);
            Assert.Equal(600, loaded.WindowHeight);
            Assert.Equal(100, loaded.WindowPosX);
            Assert.Equal(150, loaded.WindowPosY);
            Assert.Equal(250, loaded.LeftPaneWidth);
            Assert.False(loaded.LaunchOnStartup);
            Assert.False(loaded.MinimizeToTray);
            Assert.Equal(new[] { "vpn1", "vpn2" }, loaded.LastActiveProfiles);
            Assert.Equal(new[] { "vpn2", "vpn1" }, loaded.ProfileOrder);
        }
        finally
        {
            if (File.Exists(tempFile))
                File.Delete(tempFile);
        }
    }

    [Fact]
    public void AppSettings_ProfileManagement_OperatesCorrectly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fireguard_profiles_{Guid.NewGuid():N}");
        try
        {
            var settings = new AppSettings(tempDir);

            // Save profiles
            Assert.True(settings.SaveProfile("Work VPN", "[Interface]\nAddress = 10.0.0.1/24"));
            Assert.True(settings.SaveProfile("Home-VPN", "[Interface]\nAddress = 192.168.1.1/24"));

            // Profile names should be sanitized (spaces to underscores)
            var profiles = settings.ListProfiles();
            Assert.Contains("Work_VPN", profiles);
            Assert.Contains("Home-VPN", profiles);

            // Read content
            var content = settings.GetProfileContent("Work_VPN");
            Assert.Contains("10.0.0.1/24", content);

            // Set custom order
            settings.SetProfileOrder(new[] { "Home-VPN", "Work_VPN" });
            var ordered = settings.ListProfiles();
            Assert.Equal("Home-VPN", ordered[0]);
            Assert.Equal("Work_VPN", ordered[1]);

            // Delete profile
            Assert.True(settings.DeleteProfile("Work_VPN"));
            var remaining = settings.ListProfiles();
            Assert.Single(remaining);
            Assert.Equal("Home-VPN", remaining[0]);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void AppSettings_CorruptJson_FallsBackToDefaultsGracefully()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"fireguard_corrupt_{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(tempFile, "{ this is not valid json! ::: ");
            var settings = AppSettings.Load(tempFile);

            Assert.NotNull(settings);
            Assert.True(settings.SplitTunnelEnabled);
            Assert.Equal("8.8.8.8", settings.UpstreamDns);
            Assert.NotEmpty(settings.BypassRules);
        }
        finally
        {
            if (File.Exists(tempFile))
                File.Delete(tempFile);
        }
    }

    [Fact]
    public void AppSettings_BypassRules_AddAndRemoveOperationsDeduplicate()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fireguard_rules_{Guid.NewGuid():N}");
        try
        {
            var settings = new AppSettings(tempDir);
            settings.Save();

            // Adding a new rule
            Assert.True(settings.AddBypassRule("https://newsite.com/test"));
            Assert.Contains("newsite.com", settings.BypassRules);

            // Verify it persisted in custom directory
            var reloaded = AppSettings.Load(settings.ConfigFilePath);
            Assert.Contains("newsite.com", reloaded.BypassRules);

            // Adding duplicate (even with different scheme or casing)
            Assert.False(settings.AddBypassRule("http://NEWSITE.COM/"));

            // Removing rule
            Assert.True(settings.RemoveBypassRule("newsite.com"));
            Assert.DoesNotContain("newsite.com", settings.BypassRules);

            // Removing non-existent rule
            Assert.False(settings.RemoveBypassRule("notfound.example.org"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void AppSettings_CustomDirectory_NeverTouchesDefaultAppData()
    {
        var realAppConfigFile = AppSettings.DefaultConfigFilePath;
        string? originalContent = File.Exists(realAppConfigFile) ? File.ReadAllText(realAppConfigFile) : null;

        var tempDir = Path.Combine(Path.GetTempPath(), $"fireguard_isolation_{Guid.NewGuid():N}");
        try
        {
            var isolated = new AppSettings(tempDir);
            isolated.SaveProfile("IsolatedProfile", "[Interface]\nAddress = 172.16.0.1/24");
            isolated.AddBypassRule("isolated-domain.com");
            isolated.SetProfileOrder(new[] { "IsolatedProfile" });

            if (originalContent != null)
            {
                var currentRealContent = File.ReadAllText(realAppConfigFile);
                Assert.Equal(originalContent, currentRealContent);
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void AppSettings_CanLoadUserActualConfig_IfPresent()
    {
        if (File.Exists(AppSettings.DefaultConfigFilePath))
        {
            var userSettings = AppSettings.Load();
            Assert.NotNull(userSettings);
            Assert.NotEmpty(userSettings.BypassRules);
            Assert.NotEmpty(userSettings.UpstreamDns);
        }
    }

    [Fact]
    public void AppSettings_BlockIpv6Leak_DefaultsTrueAndPersists()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"fireguard_ipv6_test_{Guid.NewGuid():N}.json");
        try
        {
            var settings = new AppSettings();
            Assert.True(settings.BlockIpv6Leak);

            settings.BlockIpv6Leak = false;
            settings.Save(tempFile);

            var loaded = AppSettings.Load(tempFile);
            Assert.False(loaded.BlockIpv6Leak);

            loaded.BlockIpv6Leak = true;
            loaded.Save(tempFile);

            var reloaded = AppSettings.Load(tempFile);
            Assert.True(reloaded.BlockIpv6Leak);
        }
        finally
        {
            if (File.Exists(tempFile))
                File.Delete(tempFile);
        }
    }
}
