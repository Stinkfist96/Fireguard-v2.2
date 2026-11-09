using System.Collections.ObjectModel;
using System.Windows.Input;
using FireGuard.Models;
using FireGuard.Services;

namespace FireGuard.ViewModels;

/// <summary>
/// ViewModel managing split tunneling bypass rules, quick presets, and Iran GeoIP CIDRs bypass.
/// </summary>
public class BypassViewModel : ViewModelBase
{
    private readonly AppSettings _appSettings;
    private readonly WildcardMatcher _wildcardMatcher;
    private readonly TunnelManager _tunnelManager;
    private string _newRuleText = string.Empty;

    public ObservableCollection<string> Rules { get; } = new();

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

                if (value && _tunnelManager.ActiveTunnels.Count > 0)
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

    public string NewRuleText
    {
        get => _newRuleText;
        set => SetProperty(ref _newRuleText, value);
    }

    public int RuleCount => Rules.Count;

    public ICommand AddRuleCommand { get; }
    public ICommand DeleteRuleCommand { get; }
    public ICommand ResetToDefaultsCommand { get; }
    public ICommand AddPresetCommand { get; }

    public BypassViewModel(AppSettings appSettings, WildcardMatcher wildcardMatcher, TunnelManager tunnelManager)
    {
        _appSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        _wildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));
        _tunnelManager = tunnelManager ?? throw new ArgumentNullException(nameof(tunnelManager));

        AddRuleCommand = new RelayCommand(AddRule);
        DeleteRuleCommand = new RelayCommand<string>(DeleteRule);
        ResetToDefaultsCommand = new RelayCommand(ResetToDefaults);
        AddPresetCommand = new RelayCommand<string>(AddPreset);

        LoadRules();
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
            _wildcardMatcher.SetRules(_appSettings.BypassRules);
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
            _wildcardMatcher.SetRules(_appSettings.BypassRules);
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
            _wildcardMatcher.SetRules(_appSettings.BypassRules);
            OnPropertyChanged(nameof(RuleCount));
        }
    }

    private void ResetToDefaults()
    {
        _appSettings.SetBypassRules(AppSettings.DefaultBypassRules);
        _wildcardMatcher.SetRules(AppSettings.DefaultBypassRules);
        LoadRules();
    }
}
