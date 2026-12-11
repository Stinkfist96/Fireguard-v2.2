using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Input;
using Microsoft.Win32;
using Application = System.Windows.Application;
using SaveFileDialog = Microsoft.Win32.SaveFileDialog;

namespace FireGuard.ViewModels;

/// <summary>
/// ViewModel managing real-time system event logging, search filtering, and log file export.
/// </summary>
public class LogViewModel : ViewModelBase
{
    private readonly object _lock = new();
    private readonly List<string> _allLogs = new();
    private string _filterText = string.Empty;
    private bool _autoScroll = true;
    private string _displayText = string.Empty;

    public string FilterText
    {
        get => _filterText;
        set
        {
            if (SetProperty(ref _filterText, value))
            {
                ApplyFilter();
            }
        }
    }

    public bool AutoScroll
    {
        get => _autoScroll;
        set => SetProperty(ref _autoScroll, value);
    }

    public string DisplayText
    {
        get => _displayText;
        set => SetProperty(ref _displayText, value);
    }

    public ICommand ClearLogsCommand { get; }
    public ICommand ExportLogsCommand { get; }

    public event Action? ScrollToEndRequested;

    public LogViewModel()
    {
        ClearLogsCommand = new RelayCommand(ClearLogs);
        ExportLogsCommand = new RelayCommand(ExportLogs);
    }

    public void AddLog(string source, string message)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss");
        var line = $"[{timestamp}] [{source.ToUpper(),-10}] {message}";

        lock (_lock)
        {
            _allLogs.Add(line);
            if (_allLogs.Count > 5000)
            {
                _allLogs.RemoveRange(0, 1000);
            }
        }

        var filter = FilterText?.Trim();
        if (string.IsNullOrEmpty(filter) || line.Contains(filter, StringComparison.OrdinalIgnoreCase))
        {
            Application.Current?.Dispatcher?.InvokeAsync(() =>
            {
                if (string.IsNullOrEmpty(DisplayText))
                {
                    DisplayText = line;
                }
                else
                {
                    if (DisplayText.Length > 200_000)
                    {
                        var newlineIdx = DisplayText.IndexOf('\n', 50_000);
                        DisplayText = newlineIdx > 0
                            ? DisplayText.Substring(newlineIdx + 1) + Environment.NewLine + line
                            : line;
                    }
                    else
                    {
                        DisplayText += Environment.NewLine + line;
                    }
                }

                if (AutoScroll)
                {
                    ScrollToEndRequested?.Invoke();
                }
            });
        }
    }

    private void ApplyFilter()
    {
        var filter = FilterText?.Trim();
        lock (_lock)
        {
            if (string.IsNullOrEmpty(filter))
            {
                DisplayText = string.Join(Environment.NewLine, _allLogs);
            }
            else
            {
                var filtered = _allLogs.Where(l => l.Contains(filter, StringComparison.OrdinalIgnoreCase));
                DisplayText = string.Join(Environment.NewLine, filtered);
            }
        }

        if (AutoScroll)
        {
            ScrollToEndRequested?.Invoke();
        }
    }

    public void ClearLogs()
    {
        lock (_lock)
        {
            _allLogs.Clear();
        }
        DisplayText = string.Empty;
    }

    private void ExportLogs()
    {
        try
        {
            var dialog = new SaveFileDialog
            {
                Title = "Export FireGuard Log",
                Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*",
                FileName = $"fireguard_log_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
            };

            if (dialog.ShowDialog() == true)
            {
                string textToSave;
                lock (_lock)
                {
                    textToSave = string.Join(Environment.NewLine, _allLogs);
                }
                File.WriteAllText(dialog.FileName, textToSave, Encoding.UTF8);
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show($"Failed to export log: {ex.Message}", "Export Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
