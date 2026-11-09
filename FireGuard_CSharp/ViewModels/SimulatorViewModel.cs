using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Windows.Input;
using FireGuard.Models;
using FireGuard.Services;

namespace FireGuard.ViewModels;

/// <summary>
/// ViewModel for the interactive Split Tunneling & Wildcard Rule Simulator.
/// </summary>
public class SimulatorViewModel : ViewModelBase
{
    private readonly WildcardMatcher _wildcardMatcher;
    private readonly RouteManager _routeManager;
    private readonly AppSettings? _appSettings;
    private string _targetInput = "varzesh3.ir";
    private string _resultsText = string.Empty;
    private bool _isSimulating;

    public string TargetInput
    {
        get => _targetInput;
        set => SetProperty(ref _targetInput, value);
    }

    public string ResultsText
    {
        get => _resultsText;
        set => SetProperty(ref _resultsText, value);
    }

    public bool IsSimulating
    {
        get => _isSimulating;
        set => SetProperty(ref _isSimulating, value);
    }

    public ICommand RunTestCommand { get; }
    public ICommand QuickTestCommand { get; }

    /// <summary>
    /// Pluggable hostname IP resolver for unit testing and offline simulation.
    /// </summary>
    public Func<string, Task<IPAddress[]>>? HostResolver { get; set; }

    public SimulatorViewModel(WildcardMatcher wildcardMatcher, RouteManager routeManager, AppSettings? appSettings = null)
    {
        _wildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));
        _routeManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        _appSettings = appSettings;

        RunTestCommand = new AsyncRelayCommand(RunTestAsync, () => !IsSimulating);
        QuickTestCommand = new AsyncRelayCommand<string>(QuickTestAsync, s => !IsSimulating);
    }

    private async Task QuickTestAsync(string? target)
    {
        if (string.IsNullOrWhiteSpace(target))
            return;

        TargetInput = target;
        await RunTestAsync();
    }

    public async Task RunTestAsync()
    {
        var rawTarget = TargetInput?.Trim();
        if (string.IsNullOrWhiteSpace(rawTarget))
            return;

        IsSimulating = true;
        ResultsText = $"[*] Testing target: {rawTarget} ...\n\n";

        try
        {
            var cleanTarget = BypassRule.NormalizePattern(rawTarget);
            var (isBypass, matchedRule) = _wildcardMatcher.IsBypassed(cleanTarget);

            // Attempt DNS resolution
            var resolvedIps = new List<string>();
            var resolvedIpv6s = new List<string>();
            string? dnsError = null;

            bool isDirectIpv6 = false;
            if (IPAddress.TryParse(cleanTarget, out var directIp))
            {
                if (directIp.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    isDirectIpv6 = true;
                    resolvedIpv6s.Add(directIp.ToString());
                }
                else
                {
                    resolvedIps.Add(directIp.ToString());
                }
            }
            else if (NativeRouteHelper.TryParseIpv6Cidr(cleanTarget, out var cidrNet, out var cidrPrefix))
            {
                isDirectIpv6 = true;
                resolvedIpv6s.Add($"{cidrNet}/{cidrPrefix}");
            }
            else
            {
                try
                {
                    var hostIps = HostResolver != null
                        ? await HostResolver(cleanTarget).ConfigureAwait(false)
                        : await Dns.GetHostAddressesAsync(cleanTarget).ConfigureAwait(false);
                    foreach (var addr in hostIps)
                    {
                        if (addr.AddressFamily == AddressFamily.InterNetwork)
                        {
                            resolvedIps.Add(addr.ToString());
                        }
                        else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            resolvedIpv6s.Add(addr.ToString());
                        }
                    }
                }
                catch (Exception ex)
                {
                    dnsError = ex.Message;
                }
            }

            bool isIpv6ShieldActive = _appSettings?.BlockIpv6Leak ?? true;

            var sb = new StringBuilder();
            sb.AppendLine($"Target Input : {rawTarget}");
            if (!string.Equals(cleanTarget, rawTarget, StringComparison.OrdinalIgnoreCase))
            {
                sb.AppendLine($"Clean Target : {cleanTarget}");
            }
            sb.AppendLine($"Matching Rule: {(isBypass ? matchedRule : "None")}");
            sb.AppendLine(new string('-', 60));

            if (isDirectIpv6 || (resolvedIps.Count == 0 && resolvedIpv6s.Count > 0))
            {
                if (isIpv6ShieldActive)
                {
                    sb.AppendLine("DECISION: [🛡 BLOCKED / SHIELDED]");
                    sb.AppendLine("Reason  : IPv6 Leak Protection (Anti-Fingerprint Shield) is ACTIVE!");
                    sb.AppendLine("Routing : BLACKHOLED via loopback (2000::/3)");
                    sb.AppendLine("Security: Direct non-tunnel IPv6 traffic is blackholed to prevent real IP leaks.");
                }
                else
                {
                    sb.AppendLine("DECISION: [⚠ DIRECT PHYSICAL - LEAK WARNING]");
                    sb.AppendLine("Reason  : IPv6 Leak Protection is DISABLED.");
                    sb.AppendLine("Routing : Exits unencrypted via physical gateway (Real IP may be exposed!).");
                }
            }
            else if (isBypass)
            {
                sb.AppendLine("DECISION: [✔ BYPASS MODE]");
                sb.AppendLine($"Reason  : Matches wildcard pattern '{matchedRule}'!");
                var gw = _routeManager.PhysicalGateway ?? "Physical Gateway";
                sb.AppendLine($"Routing : DIRECT via physical gateway ({gw})");
                sb.AppendLine("Tunnel  : WireGuard tunnel is BYPASSED for this traffic.");
                if (!isIpv6ShieldActive && resolvedIpv6s.Count > 0)
                {
                    sb.AppendLine("Security: ⚠ Dual-stack site! Direct non-tunnel IPv6 traffic active (Shield disabled).");
                }
            }
            else
            {
                sb.AppendLine("DECISION: [✈ TUNNELED MODE]");
                if (!isIpv6ShieldActive && resolvedIpv6s.Count > 0)
                {
                    sb.AppendLine("WARNING : ⚠ Dual-stack site! IPv6 will leak directly via physical adapter!");
                }
                sb.AppendLine("Reason  : Does not match any bypass wildcard rules.");
                sb.AppendLine("Routing : Encrypted & routed through WireGuard VPN tunnel.");
            }

            sb.AppendLine(new string('-', 60));
            sb.AppendLine("DNS Resolution:");
            if (resolvedIps.Count > 0)
            {
                foreach (var ip in resolvedIps)
                {
                    var isActive = _routeManager.ActiveRoutes.ContainsKey(ip);
                    var status = isActive ? "ACTIVE in Kernel Route Table" : "Will be injected on first packet";
                    sb.AppendLine($"  • IPv4 Address: {ip,-16} [{status}]");
                }
            }

            if (resolvedIpv6s.Count > 0)
            {
                foreach (var ip6 in resolvedIpv6s)
                {
                    if (isIpv6ShieldActive)
                    {
                        sb.AppendLine($"  • IPv6 Address: {ip6,-24} [SHIELDED - AAAA Suppressed / 2000::/3 Blackhole]");
                    }
                    else
                    {
                        sb.AppendLine($"  • IPv6 Address: {ip6,-24} [ACTIVE - Direct Physical Route]");
                    }
                }
            }

            if (resolvedIps.Count == 0 && resolvedIpv6s.Count == 0)
            {
                sb.AppendLine($"  • Resolution Status: {dnsError ?? "Could not resolve IP"}");
            }

            sb.AppendLine(new string('-', 60));
            sb.AppendLine($"IPv6 Leak Protection: {(isIpv6ShieldActive ? "[ENABLED] Real IP shielded from Google, WebRTC & dual-stack sites" : "[DISABLED] Non-tunnel IPv6 traffic permitted")}");
            sb.AppendLine(new string('-', 60));
            sb.AppendLine("Simulation Complete.");

            ResultsText = sb.ToString();
        }
        catch (Exception ex)
        {
            ResultsText = $"Simulation error: {ex.Message}";
        }
        finally
        {
            IsSimulating = false;
        }
    }
}
