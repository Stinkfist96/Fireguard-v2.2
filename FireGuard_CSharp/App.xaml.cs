using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using FireGuard.Services;
using FireGuard.ViewModels;
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;

namespace FireGuard;

/// <summary>
/// Application startup and lifetime coordinator.
/// </summary>
public partial class App : Application
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int dwProcessId);
    private const int ATTACH_PARENT_PROCESS = -1;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();

    private static bool AttachParentConsole()
    {
        try
        {
            if (AttachConsole(ATTACH_PARENT_PROCESS))
            {
                if (!Console.IsOutputRedirected)
                {
                    var stdOut = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
                    Console.SetOut(stdOut);
                }
                if (!Console.IsErrorRedirected)
                {
                    var stdErr = new StreamWriter(Console.OpenStandardError()) { AutoFlush = true };
                    Console.SetError(stdErr);
                }
                return true;
            }
        }
        catch { }
        return false;
    }

    private SingleInstanceManager? _singleInstanceManager;
    private TrayManager? _trayManager;
    private TunnelManager? _tunnelManager;
    private RouteManager? _routeManager;
    private WireGuardService? _wireGuardService;
    private AppSettings? _appSettings;
    private WildcardMatcher? _wildcardMatcher;
    private MainViewModel? _mainViewModel;
    private MainWindow? _mainWindow;

    public static string LogFilePath =>
        Path.Combine(AppSettings.DefaultConfigDirectory, "app.log");

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // 1. Setup Global Exception Logging
        SetupGlobalExceptionLogging();

        // 1b. Command-Line Help and Diagnostic Flags
        bool isVersion = e.Args.Any(a => string.Equals(a, "--version", StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(a, "-v", StringComparison.OrdinalIgnoreCase));
        bool isExtract = e.Args.Any(a => string.Equals(a, "--test-extract", StringComparison.OrdinalIgnoreCase));
        bool isHelp = e.Args.Any(a => string.Equals(a, "--help", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(a, "-h", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(a, "/help", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(a, "/?", StringComparison.OrdinalIgnoreCase));

        if (isVersion || isExtract || isHelp)
        {
            bool hasConsole = AttachParentConsole();

            if (isVersion)
            {
                var ver = "FireGuard VPN Client 2.0.0 (.NET 8.0 win-x64 Standalone)";
                if (hasConsole || Console.IsOutputRedirected)
                {
                    Console.WriteLine(ver);
                }
                else
                {
                    MessageBox.Show(ver, "FireGuard VPN Version", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                if (hasConsole) FreeConsole();
                Shutdown(0);
                return;
            }

            if (isExtract)
            {
                var wg = WireGuardService.FindOrExtractBinary("wg.exe");
                var wireguard = WireGuardService.FindOrExtractBinary("wireguard.exe");
                var msg = $"Extracted wg: {wg}{Environment.NewLine}Extracted wireguard: {wireguard}";
                if (hasConsole || Console.IsOutputRedirected)
                {
                    Console.WriteLine(msg);
                }
                else
                {
                    MessageBox.Show(msg, "FireGuard Extraction Diagnostic", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                if (hasConsole) FreeConsole();
                Shutdown(0);
                return;
            }

            if (isHelp)
            {
                var helpText =
                    "FireGuard VPN Client (.NET 8)\n\n" +
                    "Usage:\n" +
                    "  FireGuard.exe [options] [config.conf ...]\n\n" +
                    "Options:\n" +
                    "  --minimized, -m    Launch directly to the Windows system tray\n" +
                    "  --version, -v      Show version information\n" +
                    "  --help, -h, /?     Show this command-line help dialog\n";

                if (hasConsole || Console.IsOutputRedirected)
                {
                    Console.WriteLine(helpText);
                }
                else
                {
                    MessageBox.Show(helpText, "FireGuard VPN Help", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                if (hasConsole) FreeConsole();
                Shutdown(0);
                return;
            }
        }

        // 2. Single-Instance Check
        var cmdFiles = e.Args.Where(a => !a.StartsWith("-") && !a.StartsWith("/") && File.Exists(a)).Select(Path.GetFullPath).ToList();
        bool startMinimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(a, "-m", StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(a, "/minimized", StringComparison.OrdinalIgnoreCase));

        int ipcPort = SingleInstanceManager.DefaultPort;
        if (int.TryParse(Environment.GetEnvironmentVariable("FIREGUARD_PORT"), out var customPort) && customPort > 0)
        {
            ipcPort = customPort;
        }

        if (SingleInstanceManager.IsAlreadyRunning(ipcPort, cmdFiles))
        {
            LogMessage("SingleInstance", "Another instance of FireGuard is already running. Signaled existing instance.");
            Shutdown(0);
            return;
        }

        // 3. Enforce Administrator Privileges
        if (!SingleInstanceManager.IsRunAsAdmin())
        {
            if (Environment.GetEnvironmentVariable("FIREGUARD_TEST_MODE") == "1" ||
                e.Args.Any(a => string.Equals(a, "--no-elevation", StringComparison.OrdinalIgnoreCase)))
            {
                LogMessage("TestMode", "Running in test mode without Administrator elevation.");
            }
            else
            {
                LogMessage("Elevation", "Application requires Administrator privileges. Launching UAC elevation prompt...");
                if (SingleInstanceManager.RelaunchAsAdmin(e.Args))
                {
                    Shutdown(0);
                    return;
                }
                else
                {
                    MessageBox.Show(
                        "FireGuard requires Windows Administrator privileges to configure WireGuard adapters and routing table.\n\nPlease run as Administrator.",
                        "Administrator Privileges Required",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    Shutdown(1);
                    return;
                }
            }
        }

        LogMessage("Main", "Running with Administrator privileges.");

        // 4. Initialize Core Services
        try
        {
            _appSettings = AppSettings.Load();
            _wireGuardService = new WireGuardService();
            _routeManager = new RouteManager();
            _wildcardMatcher = new WildcardMatcher();
            _wildcardMatcher.SetRules(_appSettings.BypassRules);

            _tunnelManager = new TunnelManager(
                _wireGuardService,
                _routeManager,
                _appSettings,
                _wildcardMatcher);

            // 5. Initialize ViewModels
            _mainViewModel = new MainViewModel(
                _tunnelManager,
                _appSettings,
                _wireGuardService,
                _routeManager,
                _wildcardMatcher);

            // Apply theme brushes before showing window
            MainViewModel.ApplyTheme(_appSettings.DarkMode);

            // 6. Initialize System Tray Manager
            _trayManager = new TrayManager
            {
                GetProfilesCallback = () => _mainViewModel.Tunnels.Select(t => t.Name).ToList(),
                GetActiveTunnelsCallback = () => _tunnelManager.ActiveTunnels,
                ToggleTunnelCallback = profile => Dispatcher.InvokeAsync(() => _mainViewModel.ToggleProfileFromTray(profile)),
                DisconnectAllCallback = () => Dispatcher.InvokeAsync(() => _ = _tunnelManager.DisconnectAllAsync()),
                ShowWindowCallback = () => Dispatcher.InvokeAsync(() => _mainWindow?.RestoreAndShow()),
                ExitApplicationCallback = () => Dispatcher.InvokeAsync(() => _mainWindow?.ExitApplication())
            };

            // Update tray icon when active tunnels change
            _tunnelManager.ActiveTunnelsChanged += active =>
            {
                Dispatcher.InvokeAsync(() => _trayManager.UpdateStatus(active));
            };

            // 7. Initialize Single-Instance IPC Server
            _singleInstanceManager = new SingleInstanceManager(ipcPort);
            _singleInstanceManager.StartServer(
                onShowCallback: () => Dispatcher.InvokeAsync(() => _mainWindow?.RestoreAndShow()),
                onImportCallback: paths => Dispatcher.InvokeAsync(() =>
                {
                    _mainWindow?.RestoreAndShow();
                    _mainViewModel.ImportConfigurations(paths);
                }));

            // 8. Create and Show MainWindow
            _mainWindow = new MainWindow(_mainViewModel, _appSettings, _trayManager);
            MainWindow = _mainWindow;

            // Import initial files if provided via command line
            if (cmdFiles.Count > 0)
            {
                _mainViewModel.ImportConfigurations(cmdFiles);
            }

            if (startMinimized)
            {
                _mainWindow.WindowState = WindowState.Minimized;
                _mainWindow.Hide();
                var activeCount = _mainViewModel.Tunnels.Count(t => t.IsActive);
                _trayManager.OnWindowMinimized(activeCount);
                LogMessage("Init", "FireGuard running in background (minimized to tray).");
            }
            else
            {
                _mainWindow.Show();
            }

            // 9. Start Status Poller and discover running tunnels or auto-connect
            _tunnelManager.StartStatusPoller();

            Task.Run(async () =>
            {
                try
                {
                    // Check if WireGuard tunnels are already running in system
                    var runningInterfaces = _wireGuardService.GetActiveInterfaces();
                    if (runningInterfaces.Count > 0)
                    {
                        foreach (var name in runningInterfaces)
                        {
                            var item = _mainViewModel.Tunnels.FirstOrDefault(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
                            if (item != null)
                            {
                                await _tunnelManager.AttachRunningTunnelAsync(name, item.RawConfigText).ConfigureAwait(false);
                            }
                        }

                        Dispatcher.Invoke(() =>
                        {
                            foreach (var d in runningInterfaces)
                            {
                                var item = _mainViewModel.Tunnels.FirstOrDefault(t => t.Name.Equals(d, StringComparison.OrdinalIgnoreCase));
                                if (item != null)
                                {
                                    item.IsActive = true;
                                }
                            }
                        });
                    }
                    else if (_appSettings.AutoConnect && !string.IsNullOrEmpty(_appSettings.SelectedProfile))
                    {
                        Dispatcher.Invoke(() =>
                        {
                            var target = _mainViewModel.Tunnels.FirstOrDefault(t => t.Name.Equals(_appSettings.SelectedProfile, StringComparison.OrdinalIgnoreCase));
                            if (target != null)
                            {
                                _mainViewModel.SelectedTunnel = target;
                                _ = _mainViewModel.ToggleSelectedTunnelAsync();
                            }
                        });
                    }
                }
                catch (Exception ex)
                {
                    LogMessage("Startup", $"Tunnel discovery warning: {ex.Message}");
                }
            });
        }
        catch (Exception ex)
        {
            LogException("FatalStartup", ex);
            MessageBox.Show(
                $"FireGuard encountered a fatal initialization error:\n\n{ex.Message}",
                "Fatal Startup Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private void SetupGlobalExceptionLogging()
    {
        DispatcherUnhandledException += (sender, args) =>
        {
            LogException("DispatcherUnhandled", args.Exception);
            args.Handled = true;
        };

        AppDomain.CurrentDomain.UnhandledException += (sender, args) =>
        {
            if (args.ExceptionObject is Exception ex)
            {
                LogException("AppDomainUnhandled", ex);
            }
        };

        TaskScheduler.UnobservedTaskException += (sender, args) =>
        {
            LogException("UnobservedTask", args.Exception);
            args.SetObserved();
        };
    }

    public static void LogMessage(string source, string message)
    {
        try
        {
            var dir = AppSettings.DefaultConfigDirectory;
            Directory.CreateDirectory(dir);
            var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] [{source}] {message}{Environment.NewLine}";
            using (var fs = new FileStream(LogFilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
            using (var sw = new StreamWriter(fs, Encoding.UTF8))
            {
                sw.Write(line);
            }
            Debug.WriteLine(line.TrimEnd());
        }
        catch
        {
            // Ignore logging file write failure
        }
    }

    public static void LogException(string source, Exception? ex)
    {
        if (ex == null)
            return;

        try
        {
            var dir = AppSettings.DefaultConfigDirectory;
            Directory.CreateDirectory(dir);
            var text = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] [ERROR] [{source}] {ex.GetType().Name}: {ex.Message}{Environment.NewLine}{ex.StackTrace}{Environment.NewLine}";
            using (var fs = new FileStream(LogFilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
            using (var sw = new StreamWriter(fs, Encoding.UTF8))
            {
                sw.Write(text);
            }
            Debug.WriteLine(text);
        }
        catch
        {
            // Ignore logging file write failure
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            _singleInstanceManager?.Dispose();
            _trayManager?.Dispose();
            _tunnelManager?.Dispose();
        }
        catch
        {
            // Ignore disposal errors on exit
        }

        base.OnExit(e);
    }
}
