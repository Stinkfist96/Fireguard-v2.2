using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using FireGuard.Services;
using FireGuard.ViewModels;
using Application = System.Windows.Application;
using MouseEventArgs = System.Windows.Input.MouseEventArgs;
using Point = System.Windows.Point;

namespace FireGuard;

/// <summary>
/// Interaction logic for MainWindow.xaml
/// Features native UIPI drag-and-drop bypass across integrity levels,
/// DWM titlebar dark mode synchronization, and minimize-to-tray handling.
/// </summary>
public partial class MainWindow : Window
{
    private const uint WM_DROPFILES = 0x0233;
    private const uint WM_COPYGLOBALDATA = 0x0049;
    private const uint WM_COPYDATA = 0x004A;
    private const uint MSGFLT_ALLOW = 1;
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;

    [DllImport("ole32.dll")]
    private static extern int RevokeDragDrop(IntPtr hwnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool ChangeWindowMessageFilterEx(IntPtr hwnd, uint message, uint action, IntPtr pChangeFilterStruct);

    [DllImport("shell32.dll")]
    private static extern void DragAcceptFiles(IntPtr hwnd, bool fAccept);

    [DllImport("shell32.dll", CharSet = CharSet.Auto)]
    private static extern uint DragQueryFile(IntPtr hDrop, uint iFile, StringBuilder? lpszFile, uint cch);

    [DllImport("shell32.dll")]
    private static extern void DragFinish(IntPtr hDrop);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private readonly MainViewModel? _viewModel;
    private readonly AppSettings? _appSettings;
    private readonly TrayManager? _trayManager;
    private bool _isExplicitExit;
    private IntPtr _hwnd;

    public MainWindow()
    {
        InitializeComponent();
    }

    public MainWindow(MainViewModel viewModel, AppSettings appSettings, TrayManager trayManager)
    {
        InitializeComponent();

        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        _appSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        _trayManager = trayManager ?? throw new ArgumentNullException(nameof(trayManager));

        DataContext = _viewModel;
        Title = _viewModel.Title;

        // Restore window geometry
        if (_appSettings.WindowWidth > 200)
            Width = _appSettings.WindowWidth;
        if (_appSettings.WindowHeight > 200)
            Height = _appSettings.WindowHeight;

        if (_appSettings.WindowPosX.HasValue && _appSettings.WindowPosY.HasValue)
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = _appSettings.WindowPosX.Value;
            Top = _appSettings.WindowPosY.Value;
        }

        if (_appSettings.LeftPaneWidth >= 160 && _appSettings.LeftPaneWidth <= 400)
        {
            ColLeftPane.Width = new GridLength(_appSettings.LeftPaneWidth);
        }

        _viewModel.ThemeChanged += OnThemeChanged;
        _viewModel.LogVM.ScrollToEndRequested += () =>
        {
            Dispatcher.InvokeAsync(() => TxtLogOutput?.ScrollToEnd());
        };
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);

        _hwnd = new WindowInteropHelper(this).Handle;
        if (_hwnd != IntPtr.Zero)
        {
            // 1. Revoke default OLE Drag-and-Drop so Windows Explorer renders '+' copy cursor
            try
            {
                RevokeDragDrop(_hwnd);
            }
            catch
            {
                // Ignore OLE revoke failure
            }

            // 2. Bypass Windows User Interface Privilege Isolation (UIPI) for Drag-and-Drop
            ChangeWindowMessageFilterEx(_hwnd, WM_DROPFILES, MSGFLT_ALLOW, IntPtr.Zero);
            ChangeWindowMessageFilterEx(_hwnd, WM_COPYGLOBALDATA, MSGFLT_ALLOW, IntPtr.Zero);
            ChangeWindowMessageFilterEx(_hwnd, WM_COPYDATA, MSGFLT_ALLOW, IntPtr.Zero);

            // 3. Register window to accept Win32 shell files
            DragAcceptFiles(_hwnd, true);

            // 4. Hook Win32 window message loop
            var source = HwndSource.FromHwnd(_hwnd);
            source?.AddHook(WndProc);

            // 5. Synchronize DWM dark mode titlebar
            if (_viewModel != null)
            {
                SyncDwmTitlebar(_viewModel.IsDarkMode);
                // Populate installed & running applications for the Bypass Apps tab asynchronously
                _ = _viewModel.BypassVM.RefreshAppsAsync();
            }
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_DROPFILES)
        {
            var hDrop = wParam;
            try
            {
                var fileCount = DragQueryFile(hDrop, 0xFFFFFFFF, null, 0);
                var droppedFiles = new List<string>();

                for (uint i = 0; i < fileCount; i++)
                {
                    var sb = new StringBuilder(1024);
                    if (DragQueryFile(hDrop, i, sb, (uint)sb.Capacity) > 0)
                    {
                        var path = sb.ToString();
                        if (File.Exists(path))
                        {
                            droppedFiles.Add(path);
                        }
                    }
                }

                DragFinish(hDrop);
                handled = true;

                if (droppedFiles.Count > 0 && _viewModel != null)
                {
                    Dispatcher.InvokeAsync(() => _viewModel.ImportConfigurations(droppedFiles));
                }
            }
            catch
            {
                // Ignore drop error
            }

            return IntPtr.Zero;
        }

        return IntPtr.Zero;
    }

    private void OnThemeChanged(bool isDark)
    {
        SyncDwmTitlebar(isDark);
    }

    private void SyncDwmTitlebar(bool isDark)
    {
        if (_hwnd == IntPtr.Zero)
            return;

        try
        {
            var darkModeInt = isDark ? 1 : 0;
            var result = DwmSetWindowAttribute(_hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref darkModeInt, sizeof(int));
            if (result != 0)
            {
                // Fall back for older Windows 10 builds
                DwmSetWindowAttribute(_hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref darkModeInt, sizeof(int));
            }
        }
        catch
        {
            // DWM attribute call may fail on older Windows versions
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        // Save window geometry
        if (_appSettings != null)
        {
            if (WindowState == WindowState.Normal)
            {
                if (!double.IsNaN(ActualWidth) && !double.IsInfinity(ActualWidth) && ActualWidth > 200)
                    _appSettings.WindowWidth = ActualWidth;
                if (!double.IsNaN(ActualHeight) && !double.IsInfinity(ActualHeight) && ActualHeight > 200)
                    _appSettings.WindowHeight = ActualHeight;
                if (!double.IsNaN(Left) && !double.IsInfinity(Left))
                    _appSettings.WindowPosX = Left;
                if (!double.IsNaN(Top) && !double.IsInfinity(Top))
                    _appSettings.WindowPosY = Top;
            }
            if (ColLeftPane != null && !double.IsNaN(ColLeftPane.ActualWidth) && ColLeftPane.ActualWidth >= 160)
            {
                _appSettings.LeftPaneWidth = ColLeftPane.ActualWidth;
            }
            _appSettings.Save();
        }

        // Handle minimize to tray
        if (!_isExplicitExit && _appSettings != null && _appSettings.MinimizeToTray)
        {
            e.Cancel = true;
            Hide();
            var activeCount = _viewModel?.Tunnels.Count(t => t.IsActive) ?? 0;
            _trayManager?.OnWindowMinimized(activeCount);
            return;
        }

        base.OnClosing(e);
    }

    /// <summary>
    /// Restores the window from system tray and brings to foreground.
    /// </summary>
    public void RestoreAndShow()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        Activate();
        Focus();
    }

    /// <summary>
    /// Exits the application explicitly, bypassing minimize-to-tray.
    /// Always disconnects active tunnels and resets kernel WFP app-bypass rules before exiting.
    /// </summary>
    public async void ExitApplication()
    {
        var activeCount = _viewModel?.ActiveTunnels.Count ?? 0;
        if (activeCount > 0 && _viewModel != null)
        {
            var choice = System.Windows.MessageBox.Show(
                $"{activeCount} WireGuard tunnel(s) are currently active.\n\n" +
                "Exiting FireGuard will disconnect all active tunnels and disable split tunneling and application bypass.\n\n" +
                "Do you want to disconnect and exit?",
                "Exit FireGuard",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (choice != MessageBoxResult.Yes)
                return;

            try
            {
                await _viewModel.DisconnectAllTunnelsAsync();
            }
            catch
            {
                // Proceed with exit even if disconnect reported an error
            }
        }

        _isExplicitExit = true;
        Close();
        Application.Current?.Shutdown();
    }

    private Point _dragStartPoint;
    private TunnelItemViewModel? _draggedItem;
    private bool _isDragging;

    private void TunnelListBox_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        _dragStartPoint = e.GetPosition(TunnelListBox);
        _draggedItem = FindVisualParent<ListBoxItem>((DependencyObject)e.OriginalSource)?.DataContext as TunnelItemViewModel;
        _isDragging = false;
    }

    private void TunnelListBox_PreviewMouseMove(object sender, MouseEventArgs e)
    {
        if (e.LeftButton != MouseButtonState.Pressed || _draggedItem == null)
            return;

        var currentPoint = e.GetPosition(TunnelListBox);
        var diff = _dragStartPoint - currentPoint;

        if (!_isDragging && (Math.Abs(diff.X) > SystemParameters.MinimumHorizontalDragDistance ||
                             Math.Abs(diff.Y) > SystemParameters.MinimumVerticalDragDistance))
        {
            _isDragging = true;
        }

        if (_isDragging)
        {
            var targetItem = FindVisualParent<ListBoxItem>((DependencyObject)e.OriginalSource)?.DataContext as TunnelItemViewModel;
            if (targetItem != null && targetItem != _draggedItem && _viewModel != null)
            {
                _viewModel.ReorderTunnel(_draggedItem, targetItem);
                _dragStartPoint = currentPoint;
            }
        }
    }

    private void TunnelListBox_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        _draggedItem = null;
        _isDragging = false;
    }

    private static T? FindVisualParent<T>(DependencyObject? child) where T : DependencyObject
    {
        while (child != null)
        {
            if (child is T parent)
                return parent;
            child = VisualTreeHelper.GetParent(child);
        }
        return null;
    }

    private void AddTunnelButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.ContextMenu != null)
        {
            fe.ContextMenu.PlacementTarget = fe;
            fe.ContextMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
            fe.ContextMenu.IsOpen = true;
        }
        else
        {
            _viewModel?.AddTunnelCommand.Execute(null);
        }
    }

    private void AddTunnelButton_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        UpdateAdaptiveAddTunnelButton(e.NewSize.Width);
    }

    public void UpdateAdaptiveAddTunnelButton(double width)
    {
        if (AddTunnelTextBlock != null)
        {
            AddTunnelTextBlock.Text = width < 95 ? "Add" : "Add Tunnel";
        }
    }
}
