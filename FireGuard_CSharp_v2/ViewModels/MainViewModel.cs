using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using FireGuard.Models;
using FireGuard.Services;
using Microsoft.Win32;
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;
using MediaColor = System.Windows.Media.Color;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;
using SaveFileDialog = Microsoft.Win32.SaveFileDialog;

namespace FireGuard.ViewModels;

/// <summary>
/// Root ViewModel orchestrating tabs, tunnel selection, live metrics, configuration editing,
/// theme switching, and system tray integration.
/// </summary>
public class MainViewModel : ViewModelBase
{
    public const string AppTitle = "FireGuard (It's WireGuard but it's good. Brought to you by StinkfisT)";

    private readonly TunnelManager _tunnelManager;
    private readonly AppSettings _appSettings;
    private readonly WireGuardService _wireGuardService;
    private readonly RouteManager _routeManager;
    private readonly WildcardMatcher _wildcardMatcher;

    private TunnelItemViewModel? _selectedTunnel;
    private bool _isEditingConfig;
    private string _configEditText = string.Empty;
    private bool _isBusy;
    private string _actionBtnText = "Activate";
    private bool _isDarkMode;
    private double _leftPaneWidth;

    public ObservableCollection<TunnelItemViewModel> Tunnels { get; } = new();

    public BypassViewModel BypassVM { get; }
    public ActiveRoutesViewModel RoutesVM { get; }
    public SimulatorViewModel SimulatorVM { get; }
    public LogViewModel LogVM { get; }

    public event Action<bool>? ThemeChanged;

    public string Title => AppTitle;

    public TunnelItemViewModel? SelectedTunnel
    {
        get => _selectedTunnel;
        set
        {
            if (SetProperty(ref _selectedTunnel, value))
            {
                if (value != null)
                {
                    _appSettings.SelectedProfile = value.Name;
                    _appSettings.Save();
                }
                UpdateActionButtonText();
                if (IsEditingConfig && value != null)
                {
                    ConfigEditText = value.RawConfigText;
                }
            }
        }
    }

    public bool IsEditingConfig
    {
        get => _isEditingConfig;
        set => SetProperty(ref _isEditingConfig, value);
    }

    public string ConfigEditText
    {
        get => _configEditText;
        set => SetProperty(ref _configEditText, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        set
        {
            if (SetProperty(ref _isBusy, value))
            {
                UpdateActionButtonText();
            }
        }
    }

    public IReadOnlySet<string> ActiveTunnels => _tunnelManager.ActiveTunnels;

    /// <summary>
    /// Optional confirmation prompt hook for unit testing (defaults to MessageBox.Show).
    /// </summary>
    public Func<string, string, MessageBoxResult>? ConfirmPrompt { get; set; }

    public Task DisconnectAllTunnelsAsync() => _tunnelManager.DisconnectAllAsync();

    public string ActionBtnText
    {
        get => _actionBtnText;
        set => SetProperty(ref _actionBtnText, value);
    }

    public bool IsDarkMode
    {
        get => _isDarkMode;
        set
        {
            if (SetProperty(ref _isDarkMode, value))
            {
                _appSettings.DarkMode = value;
                _appSettings.Save();
                ApplyTheme(value);
                ThemeChanged?.Invoke(value);
                OnPropertyChanged(nameof(ThemeIconUri));
                OnPropertyChanged(nameof(ThemeHoverIconUri));
            }
        }
    }

    public string ThemeIconUri => IsDarkMode
        ? "pack://application:,,,/Assets/icon_sun.png"
        : "pack://application:,,,/Assets/icon_moon.png";

    public string ThemeHoverIconUri => IsDarkMode
        ? "pack://application:,,,/Assets/icon_sun_hover.png"
        : "pack://application:,,,/Assets/icon_moon_hover.png";

    public double LeftPaneWidth
    {
        get => _leftPaneWidth;
        set
        {
            if (SetProperty(ref _leftPaneWidth, value))
            {
                _appSettings.LeftPaneWidth = value;
                _appSettings.Save();
            }
        }
    }

    // Commands
    public ICommand ToggleThemeCommand { get; }
    public ICommand ToggleTunnelCommand { get; }
    public ICommand AddTunnelCommand { get; }
    public ICommand AddEmptyTunnelCommand { get; }
    public ICommand DeleteTunnelCommand { get; }
    public ICommand ExportTunnelCommand { get; }
    public ICommand OpenProfilesFolderCommand { get; }
    public ICommand MoveUpCommand { get; }
    public ICommand MoveDownCommand { get; }
    public ICommand ToggleEditCommand { get; }
    public ICommand SaveEditCommand { get; }
    public ICommand CancelEditCommand { get; }

    public MainViewModel(
        TunnelManager tunnelManager,
        AppSettings appSettings,
        WireGuardService wireGuardService,
        RouteManager routeManager,
        WildcardMatcher wildcardMatcher)
    {
        _tunnelManager = tunnelManager ?? throw new ArgumentNullException(nameof(tunnelManager));
        _appSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        _wireGuardService = wireGuardService ?? throw new ArgumentNullException(nameof(wireGuardService));
        _routeManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        _wildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));

        _isDarkMode = _appSettings.DarkMode;
        _leftPaneWidth = _appSettings.LeftPaneWidth > 140 ? _appSettings.LeftPaneWidth : 210;

        BypassVM = new BypassViewModel(_appSettings, _wildcardMatcher, _tunnelManager);
        RoutesVM = new ActiveRoutesViewModel(_routeManager, _tunnelManager);
        SimulatorVM = new SimulatorViewModel(_wildcardMatcher, _routeManager, _appSettings, _tunnelManager);
        LogVM = new LogViewModel();

        ToggleThemeCommand = new RelayCommand(() => IsDarkMode = !IsDarkMode);
        ToggleTunnelCommand = new AsyncRelayCommand(ToggleSelectedTunnelAsync, () => !IsBusy && SelectedTunnel != null);
        AddTunnelCommand = new RelayCommand(AddTunnelPrompt);
        AddEmptyTunnelCommand = new RelayCommand(AddNewEmptyTunnel);
        DeleteTunnelCommand = new RelayCommand<object>(DeleteSelectedTunnels, _ => SelectedTunnel != null || Tunnels.Count > 0);
        ExportTunnelCommand = new RelayCommand<object>(ExportTunnels, _ => SelectedTunnel != null);
        OpenProfilesFolderCommand = new RelayCommand(OpenProfilesFolder);
        MoveUpCommand = new RelayCommand(MoveSelectedUp, () => CanMoveSelectedUp());
        MoveDownCommand = new RelayCommand(MoveSelectedDown, () => CanMoveSelectedDown());
        ToggleEditCommand = new RelayCommand(ToggleEditMode, () => SelectedTunnel != null);
        SaveEditCommand = new RelayCommand(SaveEditConfig);
        CancelEditCommand = new RelayCommand(() => IsEditingConfig = false);

        // Hook TunnelManager events
        _tunnelManager.TunnelStatusUpdated += OnTunnelStatusUpdated;
        _tunnelManager.ActiveTunnelsChanged += OnActiveTunnelsChanged;
        _tunnelManager.LogMessage += OnLogMessage;
        _tunnelManager.DnsEventReceived += OnDnsEventReceived;

        LoadProfilesFromDisk();
    }

    public void LoadProfilesFromDisk()
    {
        Tunnels.Clear();
        var dir = _appSettings.ProfilesDirectory;
        if (!Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var files = Directory.GetFiles(dir, "*.conf");
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            var name = Path.GetFileNameWithoutExtension(file);
            try
            {
                var content = File.ReadAllText(file);
                dict[name] = content;
            }
            catch
            {
                dict[name] = string.Empty;
            }
        }

        // Order according to ProfileOrder in settings
        var orderedNames = new List<string>();
        foreach (var p in _appSettings.ProfileOrder)
        {
            if (dict.ContainsKey(p) && !orderedNames.Contains(p, StringComparer.OrdinalIgnoreCase))
            {
                orderedNames.Add(p);
            }
        }

        foreach (var k in dict.Keys)
        {
            if (!orderedNames.Contains(k, StringComparer.OrdinalIgnoreCase))
            {
                orderedNames.Add(k);
            }
        }

        foreach (var name in orderedNames)
        {
            var item = new TunnelItemViewModel(name, dict[name]);
            item.IsActive = IsProfileInActiveSet(name, _tunnelManager.ActiveTunnels);
            Tunnels.Add(item);
        }

        // Select previously selected profile or first one
        if (!string.IsNullOrEmpty(_appSettings.SelectedProfile))
        {
            SelectedTunnel = Tunnels.FirstOrDefault(t => t.Name.Equals(_appSettings.SelectedProfile, StringComparison.OrdinalIgnoreCase))
                             ?? Tunnels.FirstOrDefault();
        }
        else
        {
            SelectedTunnel = Tunnels.FirstOrDefault();
        }

        SaveProfileOrder();
    }

    private void SaveProfileOrder()
    {
        _appSettings.ProfileOrder = Tunnels.Select(t => t.Name).ToList();
        _appSettings.Save();
    }

    public void ImportConfigurations(IEnumerable<string> filePaths)
    {
        var importedAny = false;
        TunnelItemViewModel? firstImported = null;

        var dir = _appSettings.ProfilesDirectory;
        Directory.CreateDirectory(dir);

        foreach (var path in filePaths)
        {
            if (!File.Exists(path) || !path.EndsWith(".conf", StringComparison.OrdinalIgnoreCase))
                continue;

            try
            {
                var content = File.ReadAllText(path);
                WireGuardConfig.ParseContent(content); // Validate format

                var baseName = Path.GetFileNameWithoutExtension(path);
                var fullSource = Path.GetFullPath(path);

                // If exists, make unique name unless importing from the exact profile file itself
                var uniqueName = baseName;
                var counter = 2;
                var proposedPath = Path.Combine(dir, $"{uniqueName}.conf");
                while (File.Exists(proposedPath) &&
                       !string.Equals(fullSource, Path.GetFullPath(proposedPath), StringComparison.OrdinalIgnoreCase))
                {
                    uniqueName = $"{baseName}_{counter++}";
                    proposedPath = Path.Combine(dir, $"{uniqueName}.conf");
                }
                var targetFile = proposedPath;

                if (!string.Equals(fullSource, Path.GetFullPath(targetFile), StringComparison.OrdinalIgnoreCase))
                {
                    File.WriteAllText(targetFile, content);
                }

                var existing = Tunnels.FirstOrDefault(t => t.Name.Equals(uniqueName, StringComparison.OrdinalIgnoreCase));
                if (existing != null)
                {
                    existing.ParseConfig(content);
                }
                else
                {
                    var newItem = new TunnelItemViewModel(uniqueName, content);
                    Tunnels.Add(newItem);
                    firstImported ??= newItem;
                }

                importedAny = true;
                LogVM.AddLog("Config", $"Imported tunnel: {uniqueName}");
            }
            catch (Exception ex)
            {
                LogVM.AddLog("Config", $"Error importing {Path.GetFileName(path)}: {ex.Message}");
            }
        }

        if (importedAny)
        {
            SaveProfileOrder();
            if (firstImported != null)
            {
                SelectedTunnel = firstImported;
            }
        }
    }

    public void AddNewEmptyTunnel()
    {
        var dir = _appSettings.ProfilesDirectory;
        Directory.CreateDirectory(dir);

        var counter = 1;
        var name = $"Tunnel{counter}";
        while (File.Exists(Path.Combine(dir, $"{name}.conf")) || Tunnels.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
        {
            counter++;
            name = $"Tunnel{counter}";
        }

        var template = @"[Interface]
PrivateKey = 
Address = 10.0.0.2/24
DNS = 1.1.1.1

[Peer]
PublicKey = 
AllowedIPs = 0.0.0.0/0
Endpoint = 
";
        var path = Path.Combine(dir, $"{name}.conf");
        File.WriteAllText(path, template);

        var item = new TunnelItemViewModel(name, template);
        Tunnels.Add(item);
        SaveProfileOrder();

        SelectedTunnel = item;
        ConfigEditText = template;
        IsEditingConfig = true;
        LogVM.AddLog("Config", $"Created new tunnel template '{name}'");
    }

    public void ReorderTunnel(TunnelItemViewModel source, TunnelItemViewModel target)
    {
        if (source == null || target == null || ReferenceEquals(source, target))
            return;

        var oldIndex = Tunnels.IndexOf(source);
        var newIndex = Tunnels.IndexOf(target);
        if (oldIndex >= 0 && newIndex >= 0 && oldIndex != newIndex)
        {
            Tunnels.Move(oldIndex, newIndex);
            SaveProfileOrder();
        }
    }

    private void AddTunnelPrompt()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Import WireGuard Configuration",
            Filter = "WireGuard Tunnel (*.conf)|*.conf|All Files (*.*)|*.*",
            Multiselect = true
        };

        if (dialog.ShowDialog() == true && dialog.FileNames.Length > 0)
        {
            ImportConfigurations(dialog.FileNames);
        }
    }

    private void DeleteSelectedTunnels(object? param)
    {
        var targets = new List<TunnelItemViewModel>();
        if (param is System.Collections.IList list && list.Count > 0)
        {
            foreach (var item in list)
            {
                if (item is TunnelItemViewModel t && !targets.Contains(t))
                {
                    targets.Add(t);
                }
            }
        }
        else if (SelectedTunnel != null)
        {
            targets.Add(SelectedTunnel);
        }

        if (targets.Count == 0)
            return;

        var confirmMsg = targets.Count == 1
            ? $"Are you sure you want to delete tunnel '{targets[0].Name}'?"
            : $"Are you sure you want to delete {targets.Count} selected tunnels?";

        var result = MessageBox.Show(
            confirmMsg,
            "Confirm Delete",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (result != MessageBoxResult.Yes)
            return;

        foreach (var item in targets)
        {
            if (item.IsActive)
            {
                Task.Run(async () => await _tunnelManager.DisconnectTunnelAsync(item.Name)).Wait();
            }

            var path = Path.Combine(_appSettings.ProfilesDirectory, $"{item.Name}.conf");
            if (File.Exists(path))
            {
                try
                {
                    File.Delete(path);
                }
                catch (Exception ex)
                {
                    LogVM.AddLog("Config", $"Error deleting file {path}: {ex.Message}");
                }
            }

            Tunnels.Remove(item);
        }

        SaveProfileOrder();
        SelectedTunnel = Tunnels.FirstOrDefault();
    }

    private void ExportTunnels(object? param)
    {
        var targets = new List<TunnelItemViewModel>();
        if (param is System.Collections.IList list && list.Count > 0)
        {
            foreach (var item in list)
            {
                if (item is TunnelItemViewModel t && !targets.Contains(t))
                {
                    targets.Add(t);
                }
            }
        }
        else if (SelectedTunnel != null)
        {
            targets.Add(SelectedTunnel);
        }

        if (targets.Count == 0)
            return;

        if (targets.Count == 1)
        {
            var item = targets[0];
            var dialog = new SaveFileDialog
            {
                Title = "Export WireGuard Tunnel",
                Filter = "WireGuard Tunnel (*.conf)|*.conf|All Files (*.*)|*.*",
                FileName = $"{item.Name}.conf"
            };

            if (dialog.ShowDialog() == true)
            {
                try
                {
                    File.WriteAllText(dialog.FileName, item.RawConfigText);
                    LogVM.AddLog("Config", $"Exported {item.Name} to {dialog.FileName}");
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Export failed: {ex.Message}", "Export Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }
        else
        {
            using var folderDialog = new System.Windows.Forms.FolderBrowserDialog
            {
                Description = "Select Folder to Export WireGuard Tunnels",
                UseDescriptionForTitle = true
            };

            if (folderDialog.ShowDialog() == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(folderDialog.SelectedPath))
            {
                var exportedCount = 0;
                foreach (var item in targets)
                {
                    try
                    {
                        var outPath = Path.Combine(folderDialog.SelectedPath, $"{item.Name}.conf");
                        File.WriteAllText(outPath, item.RawConfigText);
                        exportedCount++;
                    }
                    catch (Exception ex)
                    {
                        LogVM.AddLog("Config", $"Error exporting {item.Name}: {ex.Message}");
                    }
                }
                LogVM.AddLog("Config", $"Exported {exportedCount} tunnels to {folderDialog.SelectedPath}");
            }
        }
    }

    private void OpenProfilesFolder()
    {
        var dir = _appSettings.ProfilesDirectory;
        Directory.CreateDirectory(dir);
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = dir,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            LogVM.AddLog("App", $"Could not open folder: {ex.Message}");
        }
    }

    private bool CanMoveSelectedUp() => SelectedTunnel != null && Tunnels.IndexOf(SelectedTunnel) > 0;
    private bool CanMoveSelectedDown() => SelectedTunnel != null && Tunnels.IndexOf(SelectedTunnel) < Tunnels.Count - 1;

    private void MoveSelectedUp()
    {
        if (!CanMoveSelectedUp())
            return;

        var index = Tunnels.IndexOf(SelectedTunnel!);
        Tunnels.Move(index, index - 1);
        SaveProfileOrder();
    }

    private void MoveSelectedDown()
    {
        if (!CanMoveSelectedDown())
            return;

        var index = Tunnels.IndexOf(SelectedTunnel!);
        Tunnels.Move(index, index + 1);
        SaveProfileOrder();
    }

    public async Task ToggleSelectedTunnelAsync()
    {
        if (SelectedTunnel == null || IsBusy)
            return;

        var item = SelectedTunnel;
        IsBusy = true;
        try
        {
            if (item.IsActive)
            {
                ActionBtnText = "Deactivating...";
                await _tunnelManager.DisconnectTunnelAsync(item.Name);
            }
            else
            {
                ActionBtnText = "Activating...";
                var (success, msg) = await _tunnelManager.ConnectTunnelAsync(item.Name, item.RawConfigText);
                if (!success)
                {
                    MessageBox.Show(
                        $"Failed to activate tunnel '{item.Name}':\n{msg}",
                        "Activation Error",
                        MessageBoxButton.OK,
                        MessageBoxImage.Error);
                }
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error toggling tunnel: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsBusy = false;
            UpdateActionButtonText();
        }
    }

    public void ToggleProfileFromTray(string profileName)
    {
        var target = Tunnels.FirstOrDefault(t => t.Name.Equals(profileName, StringComparison.OrdinalIgnoreCase));
        if (target == null)
            return;

        SelectedTunnel = target;
        _ = ToggleSelectedTunnelAsync();
    }

    private void UpdateActionButtonText()
    {
        if (IsBusy)
            return;

        if (SelectedTunnel == null)
        {
            ActionBtnText = "Activate";
        }
        else
        {
            ActionBtnText = SelectedTunnel.IsActive ? "Deactivate" : "Activate";
        }
    }

    private void ToggleEditMode()
    {
        if (SelectedTunnel == null)
            return;

        if (!IsEditingConfig)
        {
            ConfigEditText = SelectedTunnel.RawConfigText;
            IsEditingConfig = true;
        }
        else
        {
            IsEditingConfig = false;
        }
    }

    private void SaveEditConfig()
    {
        if (SelectedTunnel == null)
            return;

        try
        {
            // Validate config syntax
            WireGuardConfig.ParseContent(ConfigEditText);

            var editedItem = SelectedTunnel;
            var path = Path.Combine(_appSettings.ProfilesDirectory, $"{editedItem.Name}.conf");
            File.WriteAllText(path, ConfigEditText);

            editedItem.ParseConfig(ConfigEditText);
            IsEditingConfig = false;

            LogVM.AddLog("Config", $"Saved configuration changes for '{editedItem.Name}'");

            if (editedItem.IsActive)
            {
                var prompt = ConfirmPrompt ?? ((msg, title) =>
                    MessageBox.Show(msg, title, MessageBoxButton.YesNo, MessageBoxImage.Question));
                var choice = prompt(
                    $"Tunnel '{editedItem.Name}' is currently active with the previous configuration.\n\nReconnect now to apply your changes?",
                    "Reconnect Active Tunnel?");

                if (choice == MessageBoxResult.Yes)
                {
                    _ = ReconnectTunnelAsync(editedItem);
                }
                else
                {
                    LogVM.AddLog("Config", $"Active tunnel '{editedItem.Name}' kept running; new config will apply on next reconnect.");
                }
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Configuration error: {ex.Message}", "Invalid Configuration", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    public async Task ReconnectTunnelAsync(TunnelItemViewModel item)
    {
        if (item == null || IsBusy)
            return;

        IsBusy = true;
        try
        {
            ActionBtnText = "Reconnecting...";
            await _tunnelManager.DisconnectTunnelAsync(item.Name);
            var (success, msg) = await _tunnelManager.ConnectTunnelAsync(item.Name, item.RawConfigText);
            if (!success)
            {
                MessageBox.Show(
                    $"Failed to reconnect tunnel '{item.Name}':\n{msg}",
                    "Reconnection Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error reconnecting tunnel: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsBusy = false;
            UpdateActionButtonText();
        }
    }

    private static bool MatchesTunnelName(string uiProfileName, string serviceOrProfileName)
    {
        return uiProfileName.Equals(serviceOrProfileName, StringComparison.OrdinalIgnoreCase) ||
               WireGuardService.SanitizeTunnelName(uiProfileName).Equals(serviceOrProfileName, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsProfileInActiveSet(string uiProfileName, IReadOnlySet<string> activeTunnels)
    {
        return activeTunnels.Contains(uiProfileName) ||
               activeTunnels.Contains(WireGuardService.SanitizeTunnelName(uiProfileName));
    }

    private void OnTunnelStatusUpdated(string profileName, TunnelLiveStatus status)
    {
        Application.Current?.Dispatcher?.InvokeAsync(() =>
        {
            var item = Tunnels.FirstOrDefault(t => MatchesTunnelName(t.Name, profileName));
            if (item != null)
            {
                item.UpdateLiveMetrics(status);
            }
        });
    }

    private void OnActiveTunnelsChanged(IReadOnlySet<string> activeTunnels)
    {
        Application.Current?.Dispatcher?.InvokeAsync(() =>
        {
            foreach (var t in Tunnels)
            {
                t.IsActive = IsProfileInActiveSet(t.Name, activeTunnels);
            }
            UpdateActionButtonText();
        });
    }

    private void OnLogMessage(string source, string message)
    {
        LogVM.AddLog(source, message);
    }

    private void OnDnsEventReceived(DnsQueryLogEntry entry)
    {
        if (entry.IsBypass && entry.ResolvedIps.Count > 0)
        {
            Application.Current?.Dispatcher?.InvokeAsync(() =>
            {
                RoutesVM.RefreshRoutes();
            });
        }
    }

    public static void ApplyTheme(bool isDark)
    {
        var res = Application.Current?.Resources;
        if (res == null)
            return;

        // Theme palette matching official WireGuard and Theme.py
        if (isDark)
        {
            res["WindowBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x1E, 0x1E, 0x1E));
            res["PanelBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x25, 0x25, 0x26));
            res["CardBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x2D, 0x2D, 0x30));
            res["CardHeaderBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x25, 0x25, 0x26));
            res["BorderBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x3E, 0x3E, 0x42));
            res["BorderLightBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x33, 0x33, 0x37));
            res["InputBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x1E, 0x1E, 0x1E));
            res["TabBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x2D, 0x2D, 0x30));
            res["TabSelectedBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x3E, 0x3E, 0x42));
            res["BtnBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x33, 0x33, 0x37));
            res["BtnHoverBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x3E, 0x3E, 0x42));
            res["BtnBorderBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x45, 0x45, 0x48));
            res["RowBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x28, 0x28, 0x2B));
            res["TextMainBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xF0, 0xF0, 0xF0));
            res["TextMutedBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xAA, 0xAA, 0xAA));
            res["TextDimBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x77, 0x77, 0x77));
            res["TextInverseBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x1E, 0x1E, 0x1E));
            res["PrimaryBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x29, 0x97, 0xFF));
            res["PrimaryHoverBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x1A, 0x3B, 0x5C));
            res["DangerBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0x45, 0x3A));
            res["DangerHoverBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x3D, 0x14, 0x18));
            res["SelectionBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x09, 0x47, 0x71));
            res["SwitchTrackOffBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x4B, 0x55, 0x63));
            res["SwitchTrackOnBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x10, 0xB9, 0x81));
            res["SwitchBorderOffBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x6B, 0x72, 0x80));
            res["SwitchBorderOnBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x05, 0x96, 0x69));
            res["AlternatingRowBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x26, 0x26, 0x2A));
        }
        else
        {
            res["WindowBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["PanelBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["CardBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["CardHeaderBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xF8, 0xF9, 0xFA));
            res["BorderBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xD0, 0xD0, 0xD0));
            res["BorderLightBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xE5, 0xE5, 0xE5));
            res["InputBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["TabBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xF0, 0xF0, 0xF0));
            res["TabSelectedBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["BtnBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["BtnHoverBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xF0, 0xF0, 0xF0));
            res["BtnBorderBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xC0, 0xC0, 0xC0));
            res["RowBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFC, 0xFC, 0xFC));
            res["TextMainBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x00, 0x00, 0x00));
            res["TextMutedBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x55, 0x55, 0x55));
            res["TextDimBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x88, 0x88, 0x88));
            res["TextInverseBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFF, 0xFF, 0xFF));
            res["PrimaryBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x00, 0x78, 0xD4));
            res["PrimaryHoverBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xE5, 0xF1, 0xFB));
            res["DangerBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xD9, 0x53, 0x4F));
            res["DangerHoverBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xFD, 0xF2, 0xF2));
            res["SelectionBgBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xCC, 0xE8, 0xFF));
            res["SwitchTrackOffBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xD1, 0xD5, 0xDB));
            res["SwitchTrackOnBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x10, 0xB9, 0x81));
            res["SwitchBorderOffBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x9C, 0xA3, 0xAF));
            res["SwitchBorderOnBrush"] = new SolidColorBrush(MediaColor.FromRgb(0x05, 0x96, 0x69));
            res["AlternatingRowBrush"] = new SolidColorBrush(MediaColor.FromRgb(0xF6, 0xF7, 0xF9));
        }
    }
}
