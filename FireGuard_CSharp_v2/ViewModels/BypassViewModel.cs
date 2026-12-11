using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Input;
using FireGuard.Models;
using FireGuard.Services;
using Application = System.Windows.Application;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace FireGuard.ViewModels;

/// <summary>
/// ViewModel managing split tunneling bypass rules, quick presets, Iran GeoIP CIDRs bypass,
/// and per-application kernel WFP bypass with installed-app search and running-process discovery.
/// </summary>
public class BypassViewModel : ViewModelBase
{
    private readonly AppSettings _appSettings;
    private readonly WildcardMatcher _wildcardMatcher;
    private readonly TunnelManager _tunnelManager;
    private readonly IInstalledAppDiscoveryService _appDiscovery;
    private readonly List<BypassAppEntry> _allDiscoveredApps = new();

    private string _newRuleText = string.Empty;
    private string _appSearchText = string.Empty;
    private bool _filterBypassed;
    private bool _filterRunning;
    private bool _filterInstalled;
    private bool _isLoadingApps;
    private string _appBypassStatusText = "Idle (select apps and connect a VPN tunnel)";

    public ObservableCollection<string> Rules { get; } = new();
    public ObservableCollection<BypassAppEntry> FilteredApps { get; } = new();

    public bool SplitTunnelEnabled
    {
        get => _appSettings.SplitTunnelEnabled;
        set
        {
            if (_appSettings.SplitTunnelEnabled != value)
            {
                _appSettings.SplitTunnelEnabled = value;
                _appSettings.Save();
                OnPropertyChanged();
                UpdateAppBypassStatusText();

                _tunnelManager.OnSplitTunnelToggled(value);
            }
        }
    }

    public bool AddressBypassEnabled
    {
        get => _appSettings.AddressBypassEnabled;
        set
        {
            if (_appSettings.AddressBypassEnabled != value)
            {
                _appSettings.AddressBypassEnabled = value;
                _appSettings.Save();
                OnPropertyChanged();

                _tunnelManager.OnAddressBypassToggled(value);
            }
        }
    }

    public bool BypassIranCidrs
    {
        get => _appSettings.BypassIranCidrs;
        set
        {
            if (_appSettings.BypassIranCidrs != value)
            {
                _appSettings.BypassIranCidrs = value;
                _appSettings.Save();
                OnPropertyChanged();

                if (value && _appSettings.SplitTunnelEnabled && _appSettings.AddressBypassEnabled && _tunnelManager.HasActiveDefaultGatewayTunnel)
                {
                    Task.Run(async () =>
                    {
                        try
                        {
                            await _tunnelManager.InjectGeoIpCidrsAsync().ConfigureAwait(false);
                        }
                        catch
                        {
                            // Ignore CIDR inject errors in background
                        }
                    });
                }
                else if (!value)
                {
                    Task.Run(() =>
                    {
                        try
                        {
                            _tunnelManager.RemoveGeoIpCidrs();
                        }
                        catch
                        {
                            // Ignore CIDR removal errors in background
                        }
                    });
                }
            }
        }
    }

    public bool BlockIpv6Leak
    {
        get => _appSettings.BlockIpv6Leak;
        set
        {
            if (_appSettings.BlockIpv6Leak != value)
            {
                _appSettings.BlockIpv6Leak = value;
                _appSettings.Save();
                OnPropertyChanged();

                if (_tunnelManager.DnsProxy != null)
                {
                    _tunnelManager.DnsProxy.BlockIpv6Leak = value;
                }

                if (_tunnelManager.ActiveTunnels.Count > 0)
                {
                    Task.Run(async () =>
                    {
                        try
                        {
                            if (value)
                            {
                                await _tunnelManager.ApplyIpv6LeakProtectionAsync().ConfigureAwait(false);
                            }
                            else
                            {
                                await _tunnelManager.RemoveIpv6LeakProtectionAsync().ConfigureAwait(false);
                            }
                        }
                        catch
                        {
                            // Ignore route errors in background
                        }
                    });
                }
                else if (!value && _tunnelManager.RouteManager.IsIpv6LeakProtectionActive)
                {
                    Task.Run(async () =>
                    {
                        try
                        {
                            await _tunnelManager.RemoveIpv6LeakProtectionAsync().ConfigureAwait(false);
                        }
                        catch
                        {
                            // Ignore route errors in background
                        }
                    });
                }
            }
        }
    }

    public bool BlockDnsLeak
    {
        get => _appSettings.BlockDnsLeak;
        set
        {
            if (_appSettings.BlockDnsLeak != value)
            {
                _appSettings.BlockDnsLeak = value;
                _appSettings.Save();
                OnPropertyChanged();

                Task.Run(() =>
                {
                    try
                    {
                        _tunnelManager.OnBlockDnsLeakToggled(value);
                    }
                    catch
                    {
                        // Ignore WFP errors in background
                    }
                });
            }
        }
    }

    public bool BlockWebRtcLeak
    {
        get => _appSettings.BlockWebRtcLeak;
        set
        {
            if (_appSettings.BlockWebRtcLeak != value)
            {
                _appSettings.BlockWebRtcLeak = value;
                _appSettings.Save();
                OnPropertyChanged();

                Task.Run(() =>
                {
                    try
                    {
                        _tunnelManager.OnBlockWebRtcLeakToggled(value);
                    }
                    catch
                    {
                        // Ignore WFP errors in background
                    }
                });
            }
        }
    }

    public string NewRuleText
    {
        get => _newRuleText;
        set => SetProperty(ref _newRuleText, value);
    }

    public int RuleCount => Rules.Count;

    public bool AppBypassEnabled
    {
        get => _appSettings.AppBypassEnabled;
        set
        {
            if (_appSettings.AppBypassEnabled != value)
            {
                _appSettings.AppBypassEnabled = value;
                _appSettings.Save();
                OnPropertyChanged();
                UpdateAppBypassStatusText();

                Task.Run(() =>
                {
                    try { _tunnelManager.SyncAppBypassState(); } catch { }
                });
            }
        }
    }

    public string AppSearchText
    {
        get => _appSearchText;
        set
        {
            if (SetProperty(ref _appSearchText, value ?? string.Empty))
            {
                ApplyAppFilter();
            }
        }
    }

    public bool FilterBypassed
    {
        get => _filterBypassed;
        set
        {
            if (SetProperty(ref _filterBypassed, value))
            {
                ApplyAppFilter();
            }
        }
    }

    public bool FilterRunning
    {
        get => _filterRunning;
        set
        {
            if (SetProperty(ref _filterRunning, value))
            {
                ApplyAppFilter();
            }
        }
    }

    public bool FilterInstalled
    {
        get => _filterInstalled;
        set
        {
            if (SetProperty(ref _filterInstalled, value))
            {
                ApplyAppFilter();
            }
        }
    }

    public bool IsLoadingApps
    {
        get => _isLoadingApps;
        private set => SetProperty(ref _isLoadingApps, value);
    }

    public string AppBypassStatusText
    {
        get => _appBypassStatusText;
        private set => SetProperty(ref _appBypassStatusText, value);
    }

    public int BypassedAppCount => _appSettings.BypassApps.Count;
    public int DiscoveredAppCount => _allDiscoveredApps.Count;

    public ICommand AddRuleCommand { get; }
    public ICommand DeleteRuleCommand { get; }
    public ICommand ResetToDefaultsCommand { get; }
    public ICommand AddPresetCommand { get; }

    public ICommand RefreshAppsCommand { get; }
    public ICommand BrowseAppCommand { get; }
    public ICommand ClearAppSearchCommand { get; }
    public ICommand ClearAllBypassedAppsCommand { get; }

    public BypassViewModel(
        AppSettings appSettings,
        WildcardMatcher wildcardMatcher,
        TunnelManager tunnelManager,
        IInstalledAppDiscoveryService? appDiscovery = null)
    {
        _appSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        _wildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));
        _tunnelManager = tunnelManager ?? throw new ArgumentNullException(nameof(tunnelManager));
        _appDiscovery = appDiscovery ?? new InstalledAppDiscoveryService();

        AddRuleCommand = new RelayCommand(AddRule);
        DeleteRuleCommand = new RelayCommand<string>(DeleteRule);
        ResetToDefaultsCommand = new RelayCommand(ResetToDefaults);
        AddPresetCommand = new RelayCommand<string>(AddPreset);

        RefreshAppsCommand = new AsyncRelayCommand(RefreshAppsAsync);
        BrowseAppCommand = new RelayCommand(BrowseForApplication);
        ClearAppSearchCommand = new RelayCommand(() => AppSearchText = string.Empty);
        ClearAllBypassedAppsCommand = new RelayCommand(ClearAllBypassedApps);

        _tunnelManager.AppBypassStatusChanged += OnAppBypassStatusChanged;

        LoadRules();
        LoadSavedBypassAppsSync();
        UpdateAppBypassStatusText();
    }

    private void OnAppBypassStatusChanged(AppBypassStatus status)
    {
        void Apply()
        {
            if (!string.IsNullOrWhiteSpace(status.ConflictReason))
            {
                AppBypassStatusText = $"Conflict: {status.ConflictReason}";
            }
            else if (!string.IsNullOrWhiteSpace(status.LastError))
            {
                AppBypassStatusText = $"Warning: {status.LastError}";
            }
            else if (status.IsEngaged)
            {
                AppBypassStatusText = $"Active in Kernel WFP ({status.ExcludedAppCount} executable path(s)) + Smart App DNS";
            }
            else
            {
                UpdateAppBypassStatusText();
            }
        }

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
            dispatcher.InvokeAsync(Apply);
        else
            Apply();
    }

    private void UpdateAppBypassStatusText()
    {
        if (!_appSettings.SplitTunnelEnabled)
            AppBypassStatusText = "Paused (Split Tunneling is turned off)";
        else if (!_appSettings.AppBypassEnabled)
            AppBypassStatusText = "Disabled";
        else if (_appSettings.BypassApps.Count == 0)
            AppBypassStatusText = "Idle (no applications selected)";
        else if (_tunnelManager.HasActiveDefaultGatewayTunnel)
            AppBypassStatusText = $"Active for {_appSettings.BypassApps.Count} app(s) + Smart App DNS";
        else
            AppBypassStatusText = $"Ready ({_appSettings.BypassApps.Count} app(s) will bypass on VPN connect)";
    }

    private void LoadSavedBypassAppsSync()
    {
        _allDiscoveredApps.Clear();
        foreach (var path in _appSettings.BypassApps)
        {
            var entry = new BypassAppEntry
            {
                DisplayName = Path.GetFileNameWithoutExtension(path),
                ExePath = path,
                Source = AppDiscoverySource.Custom,
                IsBypassed = true
            };
            entry.PropertyChanged += OnAppEntryPropertyChanged;
            _allDiscoveredApps.Add(entry);
        }
        ApplyAppFilter();
    }

    /// <summary>
    /// Refreshes the unified list of installed Windows applications and currently running processes.
    /// </summary>
    public async Task RefreshAppsAsync()
    {
        SetIsLoadingApps(true);
        try
        {
            var savedPaths = _appSettings.BypassApps.ToList();
            var discovered = await Task.Run(() => _appDiscovery.DiscoverApps(savedPaths)).ConfigureAwait(false);

            // Extract icons on background thread (BitmapSource is frozen so safe to pass to UI thread)
            foreach (var app in discovered)
            {
                app.Icon = _appDiscovery.TryExtractIcon(app.ExePath);
            }

            void Commit()
            {
                foreach (var old in _allDiscoveredApps)
                    old.PropertyChanged -= OnAppEntryPropertyChanged;

                _allDiscoveredApps.Clear();
                foreach (var item in discovered)
                {
                    item.PropertyChanged += OnAppEntryPropertyChanged;
                    _allDiscoveredApps.Add(item);
                }

                OnPropertyChanged(nameof(DiscoveredAppCount));
                OnPropertyChanged(nameof(BypassedAppCount));
                ApplyAppFilter();
                UpdateAppBypassStatusText();
            }

            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.HasShutdownStarted && !dispatcher.HasShutdownFinished && !dispatcher.CheckAccess())
            {
                // Avoid deadlocking in headless tests where Application.Current exists without a running message pump
                if (dispatcher.Thread.IsAlive)
                {
                    var op = dispatcher.InvokeAsync(Commit);
                    var completed = await Task.WhenAny(op.Task, Task.Delay(1500)).ConfigureAwait(false);
                    if (completed != op.Task)
                    {
                        Commit();
                    }
                }
                else
                {
                    Commit();
                }
            }
            else
            {
                Commit();
            }
        }
        catch { }
        finally
        {
            SetIsLoadingApps(false);
        }
    }

    private void SetIsLoadingApps(bool loading)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.HasShutdownStarted && !dispatcher.HasShutdownFinished &&
            dispatcher.Thread.IsAlive && !dispatcher.CheckAccess())
        {
            dispatcher.BeginInvoke(() => IsLoadingApps = loading);
        }
        else
        {
            IsLoadingApps = loading;
        }
    }

    private void OnAppEntryPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(BypassAppEntry.IsBypassed) || sender is not BypassAppEntry entry)
            return;

        if (entry.IsBypassed)
        {
            _appSettings.AddBypassApp(entry.ExePath);
        }
        else
        {
            _appSettings.RemoveBypassApp(entry.ExePath);
        }

        OnPropertyChanged(nameof(BypassedAppCount));
        UpdateAppBypassStatusText();

        Task.Run(() =>
        {
            try { _tunnelManager.SyncAppBypassState(); } catch { }
        });
    }

    /// <summary>
    /// Adds a custom executable path (e.g. from Browse .exe dialog) and immediately marks it bypassed.
    /// </summary>
    public bool AddCustomBypassApp(string exePath)
    {
        var normalized = BypassAppEntry.NormalizeExePath(exePath);
        if (string.IsNullOrWhiteSpace(normalized) || !normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return false;

        var existing = _allDiscoveredApps.FirstOrDefault(a => a.ExePath.Equals(normalized, StringComparison.OrdinalIgnoreCase));
        if (existing != null)
        {
            existing.IsBypassed = true;
            ApplyAppFilter();
            return true;
        }

        _appSettings.AddBypassApp(normalized);

        var entry = new BypassAppEntry
        {
            DisplayName = Path.GetFileNameWithoutExtension(normalized),
            ExePath = normalized,
            Source = AppDiscoverySource.Custom,
            IsBypassed = true,
            Icon = _appDiscovery.TryExtractIcon(normalized)
        };
        entry.PropertyChanged += OnAppEntryPropertyChanged;
        _allDiscoveredApps.Insert(0, entry);

        OnPropertyChanged(nameof(BypassedAppCount));
        OnPropertyChanged(nameof(DiscoveredAppCount));
        ApplyAppFilter();
        UpdateAppBypassStatusText();

        Task.Run(() =>
        {
            try { _tunnelManager.SyncAppBypassState(); } catch { }
        });

        return true;
    }

    private void BrowseForApplication()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select Application to Bypass VPN",
            Filter = "Applications (*.exe)|*.exe|All Files (*.*)|*.*",
            Multiselect = true,
            CheckFileExists = true
        };

        if (dialog.ShowDialog() == true)
        {
            foreach (var file in dialog.FileNames)
            {
                AddCustomBypassApp(file);
            }
        }
    }

    private void ClearAllBypassedApps()
    {
        _appSettings.SetBypassApps(Array.Empty<string>());
        foreach (var app in _allDiscoveredApps)
        {
            app.PropertyChanged -= OnAppEntryPropertyChanged;
            app.IsBypassed = false;
            app.PropertyChanged += OnAppEntryPropertyChanged;
        }

        OnPropertyChanged(nameof(BypassedAppCount));
        ApplyAppFilter();
        UpdateAppBypassStatusText();

        Task.Run(() =>
        {
            try { _tunnelManager.SyncAppBypassState(); } catch { }
        });
    }

    /// <summary>
    /// Filters discovered installed/running apps by the live search query and independent toggle filters.
    /// When no filter toggle is active OR all 3 toggles are active, all apps are shown;
    /// when 1 or 2 toggles are active, the combined union of the selected sets is displayed.
    /// </summary>
    public void ApplyAppFilter()
    {
        var query = _appSearchText?.Trim() ?? string.Empty;
        IEnumerable<BypassAppEntry> items = _allDiscoveredApps;

        bool anyFilter = _filterBypassed || _filterRunning || _filterInstalled;
        bool allFilters = _filterBypassed && _filterRunning && _filterInstalled;

        if (anyFilter && !allFilters)
        {
            items = items.Where(a =>
                (_filterBypassed && a.IsBypassed) ||
                (_filterRunning && a.IsRunning) ||
                (_filterInstalled && a.Source == AppDiscoverySource.Installed));
        }

        if (!string.IsNullOrEmpty(query))
        {
            items = items.Where(a =>
                a.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                a.FileName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                a.ExePath.Contains(query, StringComparison.OrdinalIgnoreCase));
        }

        var sorted = items
            .OrderByDescending(a => a.IsBypassed)
            .ThenByDescending(a => a.IsRunning)
            .ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        FilteredApps.Clear();
        foreach (var item in sorted)
        {
            FilteredApps.Add(item);
        }
    }

    public void LoadRules()
    {
        Rules.Clear();
        foreach (var rule in _appSettings.BypassRules)
        {
            Rules.Add(rule);
        }
        OnPropertyChanged(nameof(RuleCount));
    }

    private void AddRule()
    {
        var raw = NewRuleText?.Trim();
        if (string.IsNullOrWhiteSpace(raw))
            return;

        var clean = BypassRule.NormalizePattern(raw);
        if (string.IsNullOrEmpty(clean))
            return;

        if (_appSettings.AddBypassRule(clean))
        {
            Rules.Add(clean);
            _tunnelManager.OnBypassRulesUpdated(addedRule: clean);
            NewRuleText = string.Empty;
            OnPropertyChanged(nameof(RuleCount));
        }
    }

    private void AddPreset(string? preset)
    {
        if (string.IsNullOrWhiteSpace(preset))
            return;

        var clean = BypassRule.NormalizePattern(preset);
        if (_appSettings.AddBypassRule(clean))
        {
            Rules.Add(clean);
            _tunnelManager.OnBypassRulesUpdated(addedRule: clean);
            OnPropertyChanged(nameof(RuleCount));
        }
    }

    private void DeleteRule(string? rule)
    {
        if (string.IsNullOrWhiteSpace(rule))
            return;

        if (_appSettings.RemoveBypassRule(rule))
        {
            Rules.Remove(rule);
            _tunnelManager.OnBypassRulesUpdated(removedRule: rule);
            OnPropertyChanged(nameof(RuleCount));
        }
    }

    private void ResetToDefaults()
    {
        _appSettings.SetBypassRules(AppSettings.DefaultBypassRules);
        _tunnelManager.OnBypassRulesUpdated();
        LoadRules();
    }
}
