using System.IO;
using System.Threading;
using System.Windows;
using FireGuard.Services;
using FireGuard.ViewModels;
using Xunit;
using Application = System.Windows.Application;

namespace FireGuard.Tests;

public class MainWindowTests
{
    [Fact]
    public void MainWindow_CanBeConstructedOnStaThread()
    {
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current == null)
                {
                    var app = new App();
                    app.InitializeComponent();
                }
                else if (!Application.Current.Resources.Contains("PrimaryActionButton"))
                {
                    Application.Current.Resources.Clear();
                    var uri = new Uri("/FireGuard;component/App.xaml", UriKind.Relative);
                    Application.LoadComponent(Application.Current, uri);
                }

                var tempDir = Path.Combine(Path.GetTempPath(), "FG_MWTest_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDir);
                var settings = new AppSettings(tempDir);
                var wg = new WireGuardService();
                var rm = new RouteManager();
                var wm = new WildcardMatcher();
                var tm = new TunnelManager(wg, rm, settings, wm);
                var vm = new MainViewModel(tm, settings, wg, rm, wm);
                var tray = new TrayManager();

                var window = new MainWindow(vm, settings, tray);
                Assert.NotNull(window);
                Assert.Equal(MainViewModel.AppTitle, window.Title);
                Assert.False(window.AllowDrop);

                // Test RestoreAndShow
                window.WindowState = WindowState.Minimized;
                window.RestoreAndShow();
                Assert.Equal(WindowState.Normal, window.WindowState);

                // Test Minimize to Tray behavior on Close
                settings.MinimizeToTray = true;
                var cancelArgs = new System.ComponentModel.CancelEventArgs();
                var onClosingMethod = typeof(MainWindow).GetMethod("OnClosing", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                onClosingMethod?.Invoke(window, new object[] { cancelArgs });
                Assert.True(cancelArgs.Cancel);

                // Test explicit exit
                var exitMethod = typeof(MainWindow).GetMethod("ExitApplication", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance);
                // Set _isExplicitExit without calling Application.Shutdown
                var isExplicitExitField = typeof(MainWindow).GetField("_isExplicitExit", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                isExplicitExitField?.SetValue(window, true);

                var cancelArgs2 = new System.ComponentModel.CancelEventArgs();
                onClosingMethod?.Invoke(window, new object[] { cancelArgs2 });
                Assert.False(cancelArgs2.Cancel);

                window.Close();
                tray.Dispose();
                tm.Dispose();
                Directory.Delete(tempDir, true);
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (threadEx != null)
        {
            throw new Exception($"STA Thread failed: {threadEx.Message}\n{threadEx.StackTrace}", threadEx);
        }
    }

    [Fact]
    public void MainWindow_AdaptiveAddTunnelButton_And_ToggleSwitchStyles_Exist()
    {
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current == null)
                {
                    var app = new App();
                    app.InitializeComponent();
                }

                // Verify Resource Styles and Brushes
                Assert.True(Application.Current.Resources.Contains("ToggleSwitchStyle"), "ToggleSwitchStyle should be defined in App.xaml.");
                Assert.True(Application.Current.Resources.Contains("ToolbarIconButtonStyle"), "ToolbarIconButtonStyle should be defined in App.xaml.");
                Assert.True(Application.Current.Resources.Contains("PresetButtonStyle"), "PresetButtonStyle should be defined in App.xaml.");
                Assert.True(Application.Current.Resources.Contains("SwitchTrackOffBrush"), "SwitchTrackOffBrush should be defined.");
                Assert.True(Application.Current.Resources.Contains("SwitchTrackOnBrush"), "SwitchTrackOnBrush should be defined.");
                Assert.True(Application.Current.Resources.Contains("AlternatingRowBrush"), "AlternatingRowBrush should be defined.");

                var tempDir = Path.Combine(Path.GetTempPath(), "FG_MWTest3_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDir);
                var settings = new AppSettings(tempDir);
                var wg = new WireGuardService();
                var rm = new RouteManager();
                var wm = new WildcardMatcher();
                var tm = new TunnelManager(wg, rm, settings, wm);
                var vm = new MainViewModel(tm, settings, wg, rm, wm);
                var tray = new TrayManager();

                var window = new MainWindow(vm, settings, tray);
                window.Measure(new System.Windows.Size(800, 600));
                window.Arrange(new System.Windows.Rect(0, 0, 800, 600));
                window.UpdateLayout();

                var addBtn = (System.Windows.Controls.Button)window.FindName("AddTunnelButton");
                var addText = (System.Windows.Controls.TextBlock)window.FindName("AddTunnelTextBlock");
                Assert.NotNull(addBtn);
                Assert.NotNull(addText);

                // Test adaptive text switching via UpdateAdaptiveAddTunnelButton
                window.UpdateAdaptiveAddTunnelButton(80);
                Assert.Equal("Add", addText.Text);

                window.UpdateAdaptiveAddTunnelButton(150);
                Assert.Equal("Add Tunnel", addText.Text);

                window.Close();
                tray.Dispose();
                tm.Dispose();
                Directory.Delete(tempDir, true);
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (threadEx != null)
        {
            throw new Exception($"STA Thread failed: {threadEx.Message}\n{threadEx.StackTrace}", threadEx);
        }
    }

    [Fact]
    public void MainWindow_RenderVisualScreenshots()
    {
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current == null)
                {
                    var app = new App();
                    app.InitializeComponent();
                }

                var tempDir = Path.Combine(Path.GetTempPath(), "FG_MWTest_Screens_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDir);
                var settings = new AppSettings(tempDir) { MinimizeToTray = false };
                var wg = new WireGuardService();
                var rm = new RouteManager();
                var wm = new WildcardMatcher();
                var tm = new TunnelManager(wg, rm, settings, wm);
                var vm = new MainViewModel(tm, settings, wg, rm, wm);
                var tray = new TrayManager();

                var window = new MainWindow(vm, settings, tray);
                window.Width = 820;
                window.Height = 640;
                var rootVisual = (System.Windows.UIElement)window.Content;
                rootVisual.Measure(new System.Windows.Size(820, 640));
                rootVisual.Arrange(new System.Windows.Rect(0, 0, 820, 640));
                rootVisual.UpdateLayout();

                var artifactsDir = @"C:\Users\Asus\.gemini\antigravity\brain\d256ece6-e96a-4b84-a302-9da8c8c1c107";
                if (Directory.Exists(artifactsDir))
                {
                    void SaveVisual(System.Windows.Media.Visual visual, string filename, int w, int h)
                    {
                        var rtb = new System.Windows.Media.Imaging.RenderTargetBitmap(w, h, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
                        rtb.Render(visual);
                        var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
                        enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(rtb));
                        using var fs = File.Open(Path.Combine(artifactsDir, filename), FileMode.Create, FileAccess.Write);
                        enc.Save(fs);
                    }

                    // 1. Tunnels Tab Light
                    SaveVisual(rootVisual, "preview_tunnels_tab_light.png", 820, 640);

                    // 2. Switch to Bypass Tab Light
                    var tabControl = FindLogicalChildren<System.Windows.Controls.TabControl>(window).FirstOrDefault();
                    if (tabControl != null)
                    {
                        tabControl.SelectedIndex = 1;
                        rootVisual.UpdateLayout();
                        SaveVisual(rootVisual, "preview_bypass_tab_light.png", 820, 640);
                    }

                    // 3. Dark Mode
                    vm.IsDarkMode = true;
                    rootVisual.UpdateLayout();
                    SaveVisual(rootVisual, "preview_bypass_tab_dark.png", 820, 640);

                    if (tabControl != null)
                    {
                        tabControl.SelectedIndex = 0;
                        rootVisual.UpdateLayout();
                        SaveVisual(rootVisual, "preview_tunnels_tab_dark.png", 820, 640);

                        // 4. Narrow Left Pane with Adaptive "Add"
                        vm.IsDarkMode = false;
                        window.ColLeftPane.Width = new GridLength(130);
                        window.UpdateAdaptiveAddTunnelButton(60);
                        rootVisual.UpdateLayout();
                        SaveVisual(rootVisual, "preview_tunnels_tab_narrow.png", 820, 640);
                    }
                }

                // Explicit exit so close never cancels
                var isExplicitExitField = typeof(MainWindow).GetField("_isExplicitExit", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                isExplicitExitField?.SetValue(window, true);
                window.Close();
                tray.Dispose();
                tm.Dispose();
                Directory.Delete(tempDir, true);
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (threadEx != null)
        {
            throw new Exception($"STA Thread failed: {threadEx.Message}\n{threadEx.StackTrace}", threadEx);
        }
    }

    [Fact]
    public void MainWindow_BottomToolbar_ButtonsDoNotContainRawEmoji()
    {
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current == null)
                {
                    var app = new App();
                    app.InitializeComponent();
                }

                var tempDir = Path.Combine(Path.GetTempPath(), "FG_MWTest2_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDir);
                var settings = new AppSettings(tempDir);
                var wg = new WireGuardService();
                var rm = new RouteManager();
                var wm = new WildcardMatcher();
                var tm = new TunnelManager(wg, rm, settings, wm);
                var vm = new MainViewModel(tm, settings, wg, rm, wm);
                var tray = new TrayManager();

                var window = new MainWindow(vm, settings, tray);
                window.Measure(new System.Windows.Size(800, 600));
                window.Arrange(new System.Windows.Rect(0, 0, 800, 600));
                window.UpdateLayout();

                // Scan all buttons in the visual tree to ensure no raw emoji characters
                var buttons = FindLogicalChildren<System.Windows.Controls.Button>(window).ToList();
                Assert.True(buttons.Count >= 4, "Window should contain toolbar buttons.");

                foreach (var btn in buttons)
                {
                    if (btn.Content is string s)
                    {
                        Assert.DoesNotContain("💾", s);
                        Assert.DoesNotContain("❌", s);
                        Assert.DoesNotContain("📁", s);
                    }
                }

                window.Close();
                tray.Dispose();
                tm.Dispose();
                Directory.Delete(tempDir, true);
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (threadEx != null)
        {
            throw new Exception($"STA Thread failed: {threadEx.Message}\n{threadEx.StackTrace}", threadEx);
        }
    }

    private static System.Collections.Generic.IEnumerable<T> FindLogicalChildren<T>(DependencyObject depObj) where T : DependencyObject
    {
        if (depObj == null) yield break;
        foreach (var child in LogicalTreeHelper.GetChildren(depObj))
        {
            if (child is DependencyObject dChild)
            {
                if (dChild is T match)
                    yield return match;
                foreach (var grandChild in FindLogicalChildren<T>(dChild))
                    yield return grandChild;
            }
        }
    }
}
