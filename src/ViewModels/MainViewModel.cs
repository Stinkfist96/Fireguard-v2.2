using System.Collections.ObjectModel;
using System.Windows;
using Microsoft.Win32;
using WireGuardSplitTunnel.Models;
using WireGuardSplitTunnel.Services;

namespace WireGuardSplitTunnel.ViewModels;

/// <summary>
/// Main view model for the WireGuard Split Tunnel application.
/// Handles all UI logic including connection management, bypass rules, logs, and settings.
/// </summary>
public class MainViewModel : ViewModelBase, IDisposable
{
    private readonly AppSettings _settings;
    private readonly SplitTunnelManager _tunnelManager;

    // Connection state
    private TunnelStatus _status = TunnelStatus.Disconnected;
    private string _statusText = "Disconnected";
    private string _statusColor = "#888888";
    private WireGuardConfig? _loadedConfig;
    private string _configFilePath = "";
    private string _serverEndpoint = "";
    private string _interfaceAddress = "";

    // Bypass rules
    private string _newBypassPattern = "";

    // Settings
    private string _wireGuardPath = "";
    private string _upstreamDns = "";

    // Navigation
    private int _selectedPageIndex = 0;

    // Logs
    private const int MaxLogEntries = 1000;

    #region Properties

    public TunnelStatus Status
    {
        get => _status;
        private set
        {
            if (SetProperty(ref _status, value))
            {
                UpdateStatusDisplay();
                OnPropertyChanged(nameof(IsConnected));
                OnPropertyChanged(nameof(CanConnect));
                OnPropertyChanged(nameof(CanDisconnect));
                ConnectCommand.RaiseCanExecuteChanged();
                DisconnectCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public string StatusColor
    {
        get => _statusColor;
        private set => SetProperty(ref _statusColor, value);
    }

    public bool IsConnected => Status == TunnelStatus.Connected;
    public bool CanConnect => Status == TunnelStatus.Disconnected && _loadedConfig != null;
    public bool CanDisconnect => Status == TunnelStatus.Connected;

    public string ConfigFilePath
    {
        get => _configFilePath;
        set => SetProperty(ref _configFilePath, value);
    }

    public string ServerEndpoint
    {
        get => _serverEndpoint;
        private set => SetProperty(ref _serverEndpoint, value);
    }

    public string InterfaceAddress
    {
        get => _interfaceAddress;
        private set => SetProperty(ref _interfaceAddress, value);
    }

    public WireGuardConfig? LoadedConfig
    {
        get => _loadedConfig;
        private set
        {
            SetProperty(ref _loadedConfig, value);
            OnPropertyChanged(nameof(CanConnect));
            OnPropertyChanged(nameof(HasConfig));
            ConnectCommand.RaiseCanExecuteChanged();
        }
    }

    public bool HasConfig => _loadedConfig != null;

    public ObservableCollection<BypassRule> BypassRules => _tunnelManager.BypassRules;

    public string NewBypassPattern
    {
        get => _newBypassPattern;
        set => SetProperty(ref _newBypassPattern, value);
    }

    public ObservableCollection<string> LogEntries { get; } = new();

    public string WireGuardPath
    {
        get => _wireGuardPath;
        set => SetProperty(ref _wireGuardPath, value);
    }

    public string UpstreamDns
    {
        get => _upstreamDns;
        set => SetProperty(ref _upstreamDns, value);
    }

    public int SelectedPageIndex
    {
        get => _selectedPageIndex;
        set => SetProperty(ref _selectedPageIndex, value);
    }

    public int ActiveBypassCount => _tunnelManager.RouteManager.ActiveRouteCount;

    #endregion

    #region Commands

    public AsyncRelayCommand ConnectCommand { get; }
    public AsyncRelayCommand DisconnectCommand { get; }
    public RelayCommand ImportConfigCommand { get; }
    public RelayCommand AddBypassRuleCommand { get; }
    public RelayCommand<BypassRule> RemoveBypassRuleCommand { get; }
    public RelayCommand<BypassRule> ToggleBypassRuleCommand { get; }
    public RelayCommand ClearLogsCommand { get; }
    public RelayCommand SaveSettingsCommand { get; }
    public RelayCommand BrowseWireGuardCommand { get; }

    #endregion

    public MainViewModel()
    {
        // Load settings
        _settings = AppSettings.Load();
        _wireGuardPath = _settings.WireGuardExePath;
        _upstreamDns = _settings.UpstreamDns;

        // Create tunnel manager
        _tunnelManager = new SplitTunnelManager(_settings);
        _tunnelManager.LoadRules();

        // Wire up events
        _tunnelManager.LogMessage += OnLogMessage;
        _tunnelManager.StatusChanged += OnStatusChanged;

        // Initialize commands
        ConnectCommand = new AsyncRelayCommand(DoConnect, () => CanConnect);
        DisconnectCommand = new AsyncRelayCommand(DoDisconnect, () => CanDisconnect);
        ImportConfigCommand = new RelayCommand(DoImportConfig);
        AddBypassRuleCommand = new RelayCommand(DoAddBypassRule, () => !string.IsNullOrWhiteSpace(NewBypassPattern));
        RemoveBypassRuleCommand = new RelayCommand<BypassRule>(DoRemoveBypassRule);
        ToggleBypassRuleCommand = new RelayCommand<BypassRule>(DoToggleBypassRule);
        ClearLogsCommand = new RelayCommand(() => LogEntries.Clear());
        SaveSettingsCommand = new RelayCommand(DoSaveSettings);
        BrowseWireGuardCommand = new RelayCommand(DoBrowseWireGuard);

        // Load last config if available
        if (!string.IsNullOrEmpty(_settings.LastConfigPath) && File.Exists(_settings.LastConfigPath))
        {
            LoadConfig(_settings.LastConfigPath);
        }

        AddLog("Application started");
    }

    #region Command Implementations

    private async Task DoConnect()
    {
        if (_loadedConfig == null) return;

        AddLog("Initiating connection...");
        var success = await _tunnelManager.ConnectAsync(_loadedConfig);

        if (!success)
        {
            AddLog("Connection failed — check logs for details");
            MessageBox.Show(
                "Failed to connect. Please check:\n" +
                "• WireGuard is installed and the path is correct\n" +
                "• The configuration file is valid\n" +
                "• The app is running as Administrator\n\n" +
                "See the Logs tab for more details.",
                "Connection Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private async Task DoDisconnect()
    {
        AddLog("Disconnecting...");
        await _tunnelManager.DisconnectAsync();
    }

    private void DoImportConfig()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select WireGuard Configuration",
            Filter = "WireGuard Config (*.conf)|*.conf|All Files (*.*)|*.*",
            DefaultExt = ".conf"
        };

        if (dialog.ShowDialog() == true)
        {
            LoadConfig(dialog.FileName);
        }
    }

    private void LoadConfig(string filePath)
    {
        try
        {
            var config = WireGuardConfig.Parse(filePath);
            LoadedConfig = config;
            ConfigFilePath = filePath;
            ServerEndpoint = config.Peer.Endpoint;
            InterfaceAddress = config.Interface.Address;

            _settings.LastConfigPath = filePath;
            _settings.Save();

            AddLog($"Loaded config: {Path.GetFileName(filePath)} (Endpoint: {config.Peer.Endpoint})");
        }
        catch (Exception ex)
        {
            AddLog($"ERROR loading config: {ex.Message}");
            MessageBox.Show($"Failed to load configuration:\n{ex.Message}",
                "Config Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DoAddBypassRule()
    {
        if (string.IsNullOrWhiteSpace(NewBypassPattern)) return;

        var rule = _tunnelManager.AddBypassRule(NewBypassPattern.Trim());
        NewBypassPattern = "";
        AddLog($"Added bypass rule: {rule.Pattern} [{rule.Type}]");
        OnPropertyChanged(nameof(BypassRules));
    }

    private void DoRemoveBypassRule(BypassRule? rule)
    {
        if (rule == null) return;
        _tunnelManager.RemoveBypassRule(rule);
        AddLog($"Removed bypass rule: {rule.Pattern}");
        OnPropertyChanged(nameof(BypassRules));
    }

    private void DoToggleBypassRule(BypassRule? rule)
    {
        if (rule == null) return;
        rule.IsEnabled = !rule.IsEnabled;
        _tunnelManager.SaveRules();
        AddLog($"Bypass rule '{rule.Pattern}' {(rule.IsEnabled ? "enabled" : "disabled")}");
    }

    private void DoSaveSettings()
    {
        _settings.WireGuardExePath = WireGuardPath;
        _settings.UpstreamDns = UpstreamDns;
        _settings.Save();
        AddLog("Settings saved");

        MessageBox.Show("Settings saved successfully.", "Settings",
            MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void DoBrowseWireGuard()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Locate wireguard.exe",
            Filter = "WireGuard (wireguard.exe)|wireguard.exe|All Files (*.*)|*.*",
            FileName = "wireguard.exe"
        };

        if (dialog.ShowDialog() == true)
        {
            WireGuardPath = dialog.FileName;
        }
    }

    #endregion

    #region Event Handlers

    private void OnStatusChanged(object? sender, TunnelStatus status)
    {
        DispatchToUi(() =>
        {
            Status = status;
            OnPropertyChanged(nameof(ActiveBypassCount));
        });
    }

    private void OnLogMessage(object? sender, string message)
    {
        AddLog(message);
    }

    #endregion

    #region Helpers

    private void UpdateStatusDisplay()
    {
        StatusText = Status switch
        {
            TunnelStatus.Disconnected => "Disconnected",
            TunnelStatus.Connecting => "Connecting...",
            TunnelStatus.Connected => "Connected",
            TunnelStatus.Disconnecting => "Disconnecting...",
            TunnelStatus.Error => "Error",
            _ => "Unknown"
        };

        StatusColor = Status switch
        {
            TunnelStatus.Disconnected => "#888888",
            TunnelStatus.Connecting => "#F59E0B",
            TunnelStatus.Connected => "#10B981",
            TunnelStatus.Disconnecting => "#F59E0B",
            TunnelStatus.Error => "#EF4444",
            _ => "#888888"
        };
    }

    private void AddLog(string message)
    {
        var entry = $"[{DateTime.Now:HH:mm:ss}] {message}";
        DispatchToUi(() =>
        {
            LogEntries.Add(entry);
            while (LogEntries.Count > MaxLogEntries)
                LogEntries.RemoveAt(0);
        });
    }

    private static void DispatchToUi(Action action)
    {
        if (Application.Current?.Dispatcher != null)
        {
            if (Application.Current.Dispatcher.CheckAccess())
                action();
            else
                Application.Current.Dispatcher.BeginInvoke(action);
        }
        else
        {
            action();
        }
    }

    #endregion

    public void Dispose()
    {
        _tunnelManager.LogMessage -= OnLogMessage;
        _tunnelManager.StatusChanged -= OnStatusChanged;
        _tunnelManager.Dispose();
        GC.SuppressFinalize(this);
    }
}
