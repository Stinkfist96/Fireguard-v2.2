using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Media;

namespace FireGuard.Models;

/// <summary>
/// Source category of a discovered application in the App Bypass picker.
/// </summary>
public enum AppDiscoverySource
{
    Running,
    Installed,
    Custom
}

/// <summary>
/// View/data model representing an application that can be bypassed from the VPN tunnel.
/// </summary>
public class BypassAppEntry : INotifyPropertyChanged
{
    private bool _isBypassed;
    private bool _isRunning;
    private ImageSource? _icon;

    public string DisplayName { get; set; } = string.Empty;
    public string ExePath { get; set; } = string.Empty;
    public string FileName => string.IsNullOrWhiteSpace(ExePath) ? string.Empty : Path.GetFileName(ExePath);
    public AppDiscoverySource Source { get; set; } = AppDiscoverySource.Installed;

    public bool IsBypassed
    {
        get => _isBypassed;
        set
        {
            if (_isBypassed != value)
            {
                _isBypassed = value;
                OnPropertyChanged();
            }
        }
    }

    public bool IsRunning
    {
        get => _isRunning;
        set
        {
            if (_isRunning != value)
            {
                _isRunning = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(SourceBadgeText));
            }
        }
    }

    public ImageSource? Icon
    {
        get => _icon;
        set
        {
            if (!ReferenceEquals(_icon, value))
            {
                _icon = value;
                OnPropertyChanged();
            }
        }
    }

    public string SourceBadgeText => IsRunning
        ? "Running"
        : Source == AppDiscoverySource.Custom ? "Custom" : "Installed";

    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }

    /// <summary>
    /// Normalizes a Windows executable path for consistent comparison and storage.
    /// </summary>
    public static string NormalizeExePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;

        var trimmed = path.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
            return string.Empty;

        try
        {
            // Expand environment variables like %LOCALAPPDATA%
            var expanded = Environment.ExpandEnvironmentVariables(trimmed);
            return Path.GetFullPath(expanded);
        }
        catch
        {
            return trimmed;
        }
    }
}
