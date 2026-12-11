using System.Collections.ObjectModel;
using System.Windows.Input;
using FireGuard.Services;

namespace FireGuard.ViewModels;

/// <summary>
/// ViewModel displaying dynamically injected bypass host routes and CIDRs in the Windows kernel routing table.
/// </summary>
public class ActiveRoutesViewModel : ViewModelBase
{
    private readonly RouteManager _routeManager;
    private readonly TunnelManager? _tunnelManager;

    public ObservableCollection<RouteDisplayItem> Routes { get; } = new();

    public int RouteCount => Routes.Count;

    public ICommand RefreshCommand { get; }
    public ICommand ClearAllRoutesCommand { get; }

    public ActiveRoutesViewModel(RouteManager routeManager, TunnelManager? tunnelManager = null)
    {
        _routeManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        _tunnelManager = tunnelManager;

        RefreshCommand = new RelayCommand(RefreshRoutes);
        ClearAllRoutesCommand = new RelayCommand(ClearAllRoutes);

        RefreshRoutes();
    }

    public void RefreshRoutes()
    {
        Routes.Clear();
        var list = _routeManager.GetActiveRoutesList();
        foreach (var r in list)
        {
            Routes.Add(r);
        }
        OnPropertyChanged(nameof(RouteCount));
    }

    public void ClearAllRoutes()
    {
        if (_tunnelManager != null)
        {
            _tunnelManager.ClearDynamicBypassRoutes();
        }
        else
        {
            _routeManager.CleanupAllRoutes();
        }
        RefreshRoutes();
    }
}
