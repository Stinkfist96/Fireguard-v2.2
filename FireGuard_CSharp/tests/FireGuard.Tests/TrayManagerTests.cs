using System.IO;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class TrayManagerTests
{
    [Fact]
    public void TrayManager_InitializeAndUpdateStatus_Succeeds()
    {
        using var tray = new TrayManager();

        // 0 active tunnels
        tray.UpdateStatus(new HashSet<string>());

        // 1 active tunnel
        tray.UpdateStatus(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "wg-test" });

        // multiple active tunnels
        tray.UpdateStatus(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "wg-test1", "wg-test2" });

        // Balloon tip
        tray.OnWindowMinimized(2);
    }

    [Fact]
    public void TrayManager_Icons_ExistInAssets()
    {
        var baseDir = AppContext.BaseDirectory;
        var trayNormal = Path.Combine(baseDir, "Assets", "tray_normal.ico");
        var trayActive = Path.Combine(baseDir, "Assets", "tray_active.ico");

        Assert.True(File.Exists(trayNormal), $"Expected {trayNormal} to exist.");
        Assert.True(File.Exists(trayActive), $"Expected {trayActive} to exist.");
    }

    [Fact]
    public void TrayManager_ContextMenu_ConstructsQuickActions()
    {
        var disconnectedToggled = false;
        var disconnectAllCalled = false;
        using var tray = new TrayManager
        {
            GetProfilesCallback = () => new List<string> { "OfficeVPN", "HomeVPN" },
            GetActiveTunnelsCallback = () => new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "OfficeVPN" },
            ToggleTunnelCallback = name => disconnectedToggled = true,
            DisconnectAllCallback = () => disconnectAllCalled = true
        };

        // Update with active tunnel
        tray.UpdateStatus(new HashSet<string> { "OfficeVPN" });

        // Trigger context menu Opening via reflection to test menu item construction
        var menuField = typeof(TrayManager).GetField("_contextMenu", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        var contextMenu = (System.Windows.Forms.ContextMenuStrip?)menuField?.GetValue(tray);
        Assert.NotNull(contextMenu);

        var rebuildMethod = typeof(TrayManager).GetMethod("RebuildContextMenu", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        rebuildMethod?.Invoke(tray, null);

        // Check for "Disconnect All"
        var items = contextMenu.Items.Cast<System.Windows.Forms.ToolStripItem>().ToList();
        var disconnectAllItem = items.FirstOrDefault(i => i.Text == "Disconnect All");
        Assert.NotNull(disconnectAllItem);

        disconnectAllItem!.PerformClick();
        Assert.True(disconnectAllCalled);

        // Now test disconnected state
        tray.GetActiveTunnelsCallback = () => new HashSet<string>();
        rebuildMethod?.Invoke(tray, null);

        items = contextMenu.Items.Cast<System.Windows.Forms.ToolStripItem>().ToList();
        var connectItem = items.FirstOrDefault(i => i.Text?.StartsWith("Connect: OfficeVPN") == true);
        Assert.NotNull(connectItem);

        connectItem!.PerformClick();
        Assert.True(disconnectedToggled);
    }

    [Fact]
    public void TrayManager_Dispose_IsIdempotent()
    {
        var tray = new TrayManager();
        tray.Dispose();
        tray.Dispose(); // second call safe
    }
}
