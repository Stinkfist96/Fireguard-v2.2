using System.Drawing;
using System.IO;
using System.Windows.Forms;
using FireGuard.Services;

namespace FireGuard.Services;

/// <summary>
/// System tray manager wrapping System.Windows.Forms.NotifyIcon.
/// Provides dynamic shield badges, context menu with tunnel quick-actions,
/// balloon notifications, and minimize-to-tray handling.
/// </summary>
public class TrayManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ContextMenuStrip _contextMenu;
    private readonly Icon? _normalIcon;
    private readonly Icon? _activeIcon;
    private bool _firstMinimizeNotified;
    private bool _disposed;

    public Func<IReadOnlyList<string>>? GetProfilesCallback { get; set; }
    public Func<IReadOnlySet<string>>? GetActiveTunnelsCallback { get; set; }
    public Action<string>? ToggleTunnelCallback { get; set; }
    public Action? ShowWindowCallback { get; set; }
    public Action? ExitApplicationCallback { get; set; }
    public Action? DisconnectAllCallback { get; set; }

    public TrayManager()
    {
        _normalIcon = LoadIcon("tray_normal.ico") ?? LoadIcon("fireguard_normal.ico") ?? LoadIcon("fireguard_v2.ico") ?? SystemIcons.Application;
        _activeIcon = LoadIcon("tray_active.ico") ?? LoadIcon("fireguard_active.ico") ?? _normalIcon;

        _contextMenu = new ContextMenuStrip();
        _contextMenu.Opening += (s, e) => RebuildContextMenu();

        _notifyIcon = new NotifyIcon
        {
            Icon = _normalIcon,
            Text = "FireGuard VPN - Inactive",
            Visible = true,
            ContextMenuStrip = _contextMenu
        };

        _notifyIcon.DoubleClick += (s, e) => ShowWindowCallback?.Invoke();
        _notifyIcon.MouseClick += (s, e) =>
        {
            if (e.Button == MouseButtons.Left)
            {
                ShowWindowCallback?.Invoke();
            }
        };
    }

    private static Icon? LoadIcon(string filename)
    {
        try
        {
            var candidates = new List<string>();
            var basePath = AppContext.BaseDirectory;
            candidates.Add(Path.Combine(basePath, "Assets", filename));
            candidates.Add(Path.Combine(basePath, filename));

            string? exeDir = null;
            try
            {
                var mainModule = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
                if (!string.IsNullOrEmpty(mainModule))
                {
                    exeDir = Path.GetDirectoryName(mainModule);
                }
            }
            catch { }

            if (string.IsNullOrEmpty(exeDir))
            {
                try
                {
                    var procPath = Environment.ProcessPath;
                    if (!string.IsNullOrEmpty(procPath))
                    {
                        exeDir = Path.GetDirectoryName(procPath);
                    }
                }
                catch { }
            }

            if (!string.IsNullOrEmpty(exeDir))
            {
                candidates.Add(Path.Combine(exeDir, "Assets", filename));
                candidates.Add(Path.Combine(exeDir, filename));
            }

            foreach (var path in candidates)
            {
                if (File.Exists(path))
                {
                    return new Icon(path);
                }
            }

            // Fall back to WPF Application resource pack://application:,,,/FireGuard;component/Assets/...
            try
            {
                var compUri = new Uri($"pack://application:,,,/FireGuard;component/Assets/{filename}", UriKind.Absolute);
                var streamInfo = System.Windows.Application.GetResourceStream(compUri)
                              ?? System.Windows.Application.GetResourceStream(new Uri($"pack://application:,,,/Assets/{filename}", UriKind.Absolute));
                if (streamInfo?.Stream != null)
                {
                    using (streamInfo.Stream)
                    {
                        return new Icon(streamInfo.Stream);
                    }
                }
            }
            catch { }
        }
        catch
        {
            // Fall back to default
        }

        return null;
    }

    /// <summary>
    /// Updates the tray icon appearance, tooltip, and context menu status.
    /// Thread-safe: dispatches to UI thread if invoked from a worker thread.
    /// </summary>
    public void UpdateStatus(IReadOnlySet<string> activeTunnels)
    {
        if (_disposed)
            return;

        if (System.Windows.Application.Current?.Dispatcher?.CheckAccess() == false)
        {
            System.Windows.Application.Current.Dispatcher.InvokeAsync(() => UpdateStatus(activeTunnels));
            return;
        }

        var count = activeTunnels.Count;
        _notifyIcon.Icon = count > 0 ? (_activeIcon ?? _normalIcon) : _normalIcon;

        if (count == 0)
        {
            _notifyIcon.Text = TruncateTooltip("FireGuard VPN - Inactive");
        }
        else if (count == 1)
        {
            var name = activeTunnels.First();
            _notifyIcon.Text = TruncateTooltip($"FireGuard VPN - Active: {name}");
        }
        else
        {
            var names = string.Join(", ", activeTunnels.OrderBy(n => n));
            _notifyIcon.Text = TruncateTooltip($"FireGuard VPN - Active ({count}): {names}");
        }
    }

    private static string TruncateTooltip(string text)
    {
        // NotifyIcon.Text max length is 127 characters
        return text.Length <= 126 ? text : text.Substring(0, 123) + "...";
    }

    /// <summary>
    /// Reconstructs the context menu dynamically before showing.
    /// </summary>
    private void RebuildContextMenu()
    {
        _contextMenu.Items.Clear();

        // 1. Open Window (Bold default action)
        var openItem = new ToolStripMenuItem("Open FireGuard", null, (s, e) => ShowWindowCallback?.Invoke())
        {
            Font = new Font(_contextMenu.Font, System.Drawing.FontStyle.Bold)
        };
        _contextMenu.Items.Add(openItem);
        _contextMenu.Items.Add(new ToolStripSeparator());

        // 2. Status item
        var active = GetActiveTunnelsCallback?.Invoke() ?? new HashSet<string>();
        var statusItem = new ToolStripMenuItem(
            active.Count > 0 ? $"● Status: Connected ({active.Count})" : "● Status: Disconnected")
        {
            Enabled = false
        };
        _contextMenu.Items.Add(statusItem);

        // 3. Quick Connect/Disconnect Actions
        var profiles = GetProfilesCallback?.Invoke();
        if (active.Count > 0)
        {
            var disconnectAllItem = new ToolStripMenuItem("Disconnect All", null, (s, e) =>
            {
                if (DisconnectAllCallback != null)
                {
                    DisconnectAllCallback.Invoke();
                }
                else
                {
                    foreach (var p in active.ToList())
                    {
                        ToggleTunnelCallback?.Invoke(p);
                    }
                }
            });
            _contextMenu.Items.Add(disconnectAllItem);
        }
        else if (profiles != null && profiles.Count > 0)
        {
            var firstProfile = profiles[0];
            var connectFirstItem = new ToolStripMenuItem($"Connect: {firstProfile}", null, (s, e) => ToggleTunnelCallback?.Invoke(firstProfile));
            _contextMenu.Items.Add(connectFirstItem);
        }

        // 4. Quick tunnel list with checkmarks
        if (profiles != null && profiles.Count > 0)
        {
            _contextMenu.Items.Add(new ToolStripSeparator());
            foreach (var profile in profiles)
            {
                var isActive = active.Contains(profile) ||
                               active.Contains(WireGuardService.SanitizeTunnelName(profile));
                var label = (isActive ? "✓ " : "   ") + profile;
                var item = new ToolStripMenuItem(label, null, (s, e) => ToggleTunnelCallback?.Invoke(profile))
                {
                    Checked = isActive
                };
                _contextMenu.Items.Add(item);
            }
        }

        // 5. Exit
        _contextMenu.Items.Add(new ToolStripSeparator());
        _contextMenu.Items.Add(new ToolStripMenuItem("Exit FireGuard", null, (s, e) => ExitApplicationCallback?.Invoke()));
    }

    /// <summary>
    /// Displays a balloon tip notification from the tray icon.
    /// </summary>
    public void ShowBalloon(string title, string message, ToolTipIcon icon = ToolTipIcon.Info, int timeoutMs = 3000)
    {
        if (_disposed)
            return;

        try
        {
            _notifyIcon.ShowBalloonTip(timeoutMs, title, message, icon);
        }
        catch
        {
            // Ignore notification failure on non-interactive desktop
        }
    }

    /// <summary>
    /// Called when the main window is minimized to the system tray.
    /// </summary>
    public void OnWindowMinimized(int activeTunnelCount)
    {
        if (!_firstMinimizeNotified)
        {
            _firstMinimizeNotified = true;
            var status = activeTunnelCount > 0 ? $"{activeTunnelCount} tunnel(s) active" : "inactive";
            ShowBalloon("FireGuard Running in Background", $"VPN is {status}. Click tray icon to restore.");
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _contextMenu.Dispose();
        if (_normalIcon != SystemIcons.Application)
            _normalIcon?.Dispose();
        if (_activeIcon != SystemIcons.Application && _activeIcon != _normalIcon)
            _activeIcon?.Dispose();
    }
}
