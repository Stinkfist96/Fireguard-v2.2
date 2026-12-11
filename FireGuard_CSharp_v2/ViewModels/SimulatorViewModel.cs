using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Windows.Input;
using FireGuard.Models;
using FireGuard.Services;

namespace FireGuard.ViewModels;

/// <summary>
/// ViewModel for the interactive Split Tunneling &amp; Live Routing Simulator.
/// Evaluates wildcard/CIDR rules AND inspects live FireGuard engine health
/// (active tunnels, local DNS proxy liveness on 127.0.0.1:53, and actual Windows kernel routing via GetBestRoute2).
/// </summary>
public class SimulatorViewModel : ViewModelBase
{
    private enum KernelRouteKind
    {
        Unknown,
        Physical,
        VpnTunnel,
        Loopback,
        Other
    }

    private sealed record KernelIpCheck(
        string Ip,
        KernelRouteKind Kind,
        string KernelSummary,
        string TrackedSummary,
        string? CoveringRouteKey,
        string? CoveringRouteDomain
    );

    private readonly WildcardMatcher _wildcardMatcher;
    private readonly RouteManager _routeManager;
    private readonly AppSettings? _appSettings;
    private readonly TunnelManager? _tunnelManager;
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

    /// <summary>
    /// Pluggable Windows kernel best-route resolver (defaults to NativeRouteHelper.TryGetBestRoute).
    /// </summary>
    public Func<IPAddress, NativeRouteHelper.KernelRouteInfo?>? BestRouteResolver { get; set; }

    /// <summary>
    /// Pluggable interface index -> (Name, Description) lookup for unit testing.
    /// </summary>
    public Func<uint, (string Name, string Description)?>? InterfaceInfoResolver { get; set; }

    /// <summary>
    /// Pluggable local DNS proxy liveness probe for unit testing.
    /// Returns (Responding, ConfirmedFireGuard, Detail).
    /// </summary>
    public Func<int, Task<(bool Responding, bool ConfirmedFireGuard, string Detail)>>? LocalDnsHealthProbe { get; set; }

    /// <summary>
    /// Pluggable resolver returning configured IPv4 DNS server addresses per active tunnel interface name.
    /// Defaults to inspecting live Windows NetworkInterface.GetIPProperties().DnsAddresses.
    /// </summary>
    public Func<IReadOnlySet<string>, Dictionary<string, List<string>>>? TunnelDnsConfigResolver { get; set; }

    /// <summary>
    /// Pluggable read-only browser Secure DNS (DoH) detector for unit testing.
    /// Defaults to BrowserDohDetector.DetectAll.
    /// </summary>
    public Func<List<BrowserDohStatus>>? BrowserDohProbe { get; set; }

    public SimulatorViewModel(
        WildcardMatcher wildcardMatcher,
        RouteManager routeManager,
        AppSettings? appSettings = null,
        TunnelManager? tunnelManager = null)
    {
        _wildcardMatcher = wildcardMatcher ?? throw new ArgumentNullException(nameof(wildcardMatcher));
        _routeManager = routeManager ?? throw new ArgumentNullException(nameof(routeManager));
        _appSettings = appSettings;
        _tunnelManager = tunnelManager;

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

            // 1. Parse IP/CIDR or resolve domain through the Windows DNS stack (same path real apps use)
            var resolvedIps = new List<string>();
            var resolvedIpv6s = new List<string>();
            string? dnsError = null;

            bool isDirectIpv6 = false;
            bool isDirectIpOrCidr = false;
            if (IPAddress.TryParse(cleanTarget, out var directIp))
            {
                isDirectIpOrCidr = true;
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
            else if (cleanTarget.Contains('/') && NativeRouteHelper.TryParseCidr(cleanTarget, out var v4CidrNet, out _, out _))
            {
                isDirectIpOrCidr = true;
                resolvedIps.Add(v4CidrNet.ToString());
            }
            else if (NativeRouteHelper.TryParseIpv6Cidr(cleanTarget, out var cidrNet, out var cidrPrefix))
            {
                isDirectIpOrCidr = true;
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
                            var s = addr.ToString();
                            if (!resolvedIps.Contains(s, StringComparer.OrdinalIgnoreCase))
                                resolvedIps.Add(s);
                        }
                        else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            var s = addr.ToString();
                            if (!resolvedIpv6s.Contains(s, StringComparer.OrdinalIgnoreCase))
                                resolvedIpv6s.Add(s);
                        }
                    }
                }
                catch (Exception ex)
                {
                    dnsError = ex.Message;
                }
            }

            // Mirror DnsProxy's resolved-IP fallback match for public IPv4s if domain itself did not match
            // (skipping private/loopback IPs and any IP owned by an active corporate/VPN tunnel subnet).
            if (!isBypass && !isDirectIpOrCidr && resolvedIps.Count > 0)
            {
                foreach (var ipStr in resolvedIps)
                {
                    if (IPAddress.TryParse(ipStr, out var parsed) &&
                        parsed.AddressFamily == AddressFamily.InterNetwork &&
                        !NativeRouteHelper.IsPrivateOrLoopback(parsed) &&
                        !(_tunnelManager?.IsReservedByActiveTunnel(parsed) ?? false))
                    {
                        var (ipMatch, ipRule) = _wildcardMatcher.MatchesIp(parsed);
                        if (ipMatch)
                        {
                            isBypass = true;
                            matchedRule = $"{ipRule} (via resolved IP {ipStr})";
                            break;
                        }
                    }
                }
            }

            bool isIpv6ShieldActive = _appSettings?.BlockIpv6Leak ?? true;
            bool splitTunnelEnabled = _appSettings?.SplitTunnelEnabled ?? true;

            // 2. Live runtime engine & Windows kernel diagnostics
            bool runLiveChecks = _tunnelManager != null || BestRouteResolver != null || LocalDnsHealthProbe != null;
            var activeTunnels = _tunnelManager?.ActiveTunnels ?? (IReadOnlySet<string>)new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool hasActiveTunnels = activeTunnels.Count > 0;
            bool hasDefaultGwTunnel = _tunnelManager?.HasActiveDefaultGatewayTunnel ?? true;
            var activeDefaultGwTunnels = _tunnelManager?.ActiveDefaultGatewayTunnels ?? (IReadOnlySet<string>)new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var dnsProxy = _tunnelManager?.DnsProxy;
            bool dnsProxyRunning = dnsProxy != null && dnsProxy.IsRunning;
            int dnsPort = dnsProxy?.BoundPort ?? _tunnelManager?.DnsListenPort ?? 53;

            // Check whether resolved IPv4 target(s) belong to an active tunnel's reserved/corporate subnet
            // (e.g., 172.16.x.x on a corporate tunnel or 10.66.x.x on WireGuard interface).
            bool isReservedTunnelTarget = false;
            if (hasActiveTunnels && _tunnelManager != null && resolvedIps.Count > 0)
            {
                bool allReserved = true;
                foreach (var ipStr in resolvedIps)
                {
                    if (!IPAddress.TryParse(ipStr, out var parsed) || !_tunnelManager.IsReservedByActiveTunnel(parsed))
                    {
                        allReserved = false;
                        break;
                    }
                }
                isReservedTunnelTarget = allReserved;
            }

            bool isCorporateDomain = false;
            IReadOnlyList<string> corpServers = Array.Empty<string>();
            if (!isDirectIpOrCidr && dnsProxy != null && dnsProxy.CorporateDnsList.Count > 0)
            {
                corpServers = dnsProxy.CorporateDnsList;
                foreach (var cDom in dnsProxy.CorporateDomains)
                {
                    if (cleanTarget.Equals(cDom, StringComparison.OrdinalIgnoreCase) ||
                        cleanTarget.EndsWith("." + cDom, StringComparison.OrdinalIgnoreCase))
                    {
                        isCorporateDomain = true;
                        break;
                    }
                }
            }

            bool dnsProbeRan = false;
            bool dnsProbeResponding = false;
            bool dnsProbeConfirmedFireGuard = false;
            string dnsProbeDetail = dnsProxyRunning ? "Not probed" : "DnsProxy is stopped";

            if (runLiveChecks && (LocalDnsHealthProbe != null || (hasActiveTunnels && splitTunnelEnabled)))
            {
                dnsProbeRan = true;
                if (LocalDnsHealthProbe != null)
                {
                    (dnsProbeResponding, dnsProbeConfirmedFireGuard, dnsProbeDetail) =
                        await LocalDnsHealthProbe(dnsPort).ConfigureAwait(false);
                }
                else if (dnsProxyRunning)
                {
                    (dnsProbeResponding, dnsProbeConfirmedFireGuard, dnsProbeDetail) =
                        await ProbeLocalDnsProxyAsync(dnsPort).ConfigureAwait(false);
                }
                else
                {
                    dnsProbeResponding = false;
                    dnsProbeConfirmedFireGuard = false;
                    dnsProbeDetail = $"DnsProxy is NOT running on 127.0.0.1:{dnsPort}";
                }
            }

            bool dnsProxyHealthy = LocalDnsHealthProbe != null
                ? (dnsProbeResponding && dnsProbeConfirmedFireGuard)
                : (dnsProxyRunning && (!dnsProbeRan || (dnsProbeResponding && dnsProbeConfirmedFireGuard)));

            // 3. Collect live Windows NIC info + tunnel adapter DNS configuration in a single scan,
            //    and query GetBestRoute2 for every resolved IPv4.
            var activeRoutes = _routeManager.ActiveRoutes;
            var kernelChecks = new List<KernelIpCheck>();

            Dictionary<uint, (string Name, string Description)>? ifaceMap = null;
            Dictionary<string, List<string>>? tunnelDnsConfigs = null;
            if (runLiveChecks)
            {
                if (InterfaceInfoResolver == null || (hasActiveTunnels && TunnelDnsConfigResolver == null))
                {
                    var (scannedMap, scannedDns) = ScanNetworkInterfaces(activeTunnels);
                    if (InterfaceInfoResolver == null)
                        ifaceMap = scannedMap;
                    if (TunnelDnsConfigResolver == null)
                        tunnelDnsConfigs = scannedDns;
                }

                if (hasActiveTunnels && TunnelDnsConfigResolver != null)
                {
                    tunnelDnsConfigs = TunnelDnsConfigResolver(activeTunnels);
                }
            }

            // Check whether active default-gateway WireGuard adapter(s) actually point Windows DNS to 127.0.0.1
            var mismatchedTunnelDns = new List<string>();
            int checkedTunnelDnsCount = 0;
            if (hasActiveTunnels && splitTunnelEnabled && tunnelDnsConfigs != null)
            {
                var tunnelsToCheck = activeDefaultGwTunnels.Count > 0 ? activeDefaultGwTunnels : activeTunnels;
                foreach (var tName in tunnelsToCheck)
                {
                    if (tunnelDnsConfigs.TryGetValue(tName, out var dnsServers))
                    {
                        checkedTunnelDnsCount++;
                        bool hasLocalhost = dnsServers.Any(d => d.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase));
                        if (!hasLocalhost)
                        {
                            var shown = dnsServers.Count > 0 ? string.Join(", ", dnsServers) : "none";
                            mismatchedTunnelDns.Add($"{tName} uses [{shown}] instead of 127.0.0.1");
                        }
                    }
                }
            }
            bool tunnelDnsNotLocalhost = mismatchedTunnelDns.Count > 0;

            if (resolvedIps.Count > 0)
            {
                foreach (var ipStr in resolvedIps)
                {
                    IPAddress.TryParse(ipStr, out var parsedIp);
                    var (covKey, covEntry) = parsedIp != null
                        ? FindCoveringActiveRoute(parsedIp, activeRoutes)
                        : (null, null);

                    string trackedSummary = covKey != null && covEntry != null
                        ? $"ACTIVE in RouteManager ({covKey} -> {covEntry.Domain})"
                        : "Not in RouteManager (injected dynamically on bypass DNS query)";

                    if (!runLiveChecks || parsedIp == null)
                    {
                        kernelChecks.Add(new KernelIpCheck(
                            ipStr,
                            KernelRouteKind.Unknown,
                            string.Empty,
                            covKey != null ? "ACTIVE in Kernel Route Table" : "Will be injected on first packet",
                            covKey,
                            covEntry?.Domain));
                        continue;
                    }

                    NativeRouteHelper.KernelRouteInfo? bestRoute = null;
                    try
                    {
                        bestRoute = BestRouteResolver != null
                            ? BestRouteResolver(parsedIp)
                            : (NativeRouteHelper.TryGetBestRoute(parsedIp, out var kr) ? kr : null);
                    }
                    catch
                    {
                        bestRoute = null;
                    }

                    var (kind, summary) = ClassifyKernelRoute(bestRoute, ifaceMap, activeTunnels, hasActiveTunnels);
                    kernelChecks.Add(new KernelIpCheck(
                        ipStr,
                        kind,
                        summary,
                        trackedSummary,
                        covKey,
                        covEntry?.Domain));
                }
            }

            int kernelCheckedCount = kernelChecks.Count(c => c.Kind != KernelRouteKind.Unknown);
            int kernelPhysicalCount = kernelChecks.Count(c => c.Kind == KernelRouteKind.Physical);
            int kernelVpnCount = kernelChecks.Count(c => c.Kind == KernelRouteKind.VpnTunnel);
            int kernelOtherCount = kernelChecks.Count(c => c.Kind == KernelRouteKind.Other);
            bool anyKernelVpn = kernelVpnCount > 0;
            bool anyKernelPhysical = kernelPhysicalCount > 0;
            bool anyKernelOther = kernelOtherCount > 0;
            bool allKernelPhysical = kernelCheckedCount > 0 && kernelPhysicalCount == kernelCheckedCount;
            bool allKernelVpn = kernelCheckedCount > 0 && kernelVpnCount == kernelCheckedCount;

            // 4. Format structured diagnostic report
            var sb = new StringBuilder();
            sb.AppendLine($"Target Input : {rawTarget}");
            if (!string.Equals(cleanTarget, rawTarget, StringComparison.OrdinalIgnoreCase))
            {
                sb.AppendLine($"Clean Target : {cleanTarget}");
            }
            var ruleLabel = isCorporateDomain
                ? $"Corporate DNS ({string.Join(", ", corpServers)})"
                : isReservedTunnelTarget
                    ? "Active Tunnel Reserved/Intranet Subnet"
                    : (isBypass ? matchedRule : "None");
            sb.AppendLine($"Matching Rule: {ruleLabel}");
            sb.AppendLine(new string('-', 60));

            if (isDirectIpv6 || (resolvedIps.Count == 0 && resolvedIpv6s.Count > 0))
            {
                if (isIpv6ShieldActive)
                {
                    sb.AppendLine("DECISION: [🛡 BLOCKED / SHIELDED]");
                    sb.AppendLine("Reason  : IPv6 Leak Protection (Anti-Fingerprint Shield) is ACTIVE!");
                    sb.AppendLine("Routing : BLACKHOLED via loopback (2000::/3)");
                    sb.AppendLine("Security: Direct non-tunnel IPv6 traffic is blackholed to prevent real IP leaks.");
                    if (hasActiveTunnels && !_routeManager.IsIpv6LeakProtectionActive)
                    {
                        sb.AppendLine("WARNING : 2000::/3 blackhole route is NOT currently active in RouteManager!");
                    }
                }
                else
                {
                    sb.AppendLine("DECISION: [⚠ DIRECT PHYSICAL - LEAK WARNING]");
                    sb.AppendLine("Reason  : IPv6 Leak Protection is DISABLED.");
                    sb.AppendLine("Routing : Exits unencrypted via physical gateway (Real IP may be exposed!).");
                }
            }
            else if (isCorporateDomain)
            {
                sb.AppendLine("DECISION: [🏢 CORPORATE INTRANET]");
                sb.AppendLine($"Reason  : Domain matches active Corporate DNS scope ({string.Join(", ", corpServers)}).");
                sb.AppendLine("Routing : Resolved via Corporate DNS and routed over intranet tunnel.");
                if (allKernelVpn)
                {
                    sb.AppendLine("Verified: CONFIRMED in live Windows kernel routing table (GetBestRoute2).");
                }
            }
            else if (isReservedTunnelTarget)
            {
                if (anyKernelPhysical)
                {
                    sb.AppendLine("DECISION: [⚠ CORPORATE / TUNNEL SUBNET MISMATCH - ROUTED DIRECTLY]");
                    sb.AppendLine("Reason  : Target belongs to an active tunnel's intranet/reserved subnet, yet Windows routes it via the physical adapter.");
                }
                else
                {
                    sb.AppendLine("DECISION: [🏢 CORPORATE / TUNNEL SUBNET]");
                    sb.AppendLine("Reason  : Target belongs to an active corporate/VPN tunnel subnet (intentionally protected from LAN bypass rules).");
                    sb.AppendLine("Routing : Encrypted & routed through the matching WireGuard tunnel.");
                    if (allKernelVpn)
                    {
                        sb.AppendLine("Verified: CONFIRMED in live Windows kernel routing table (GetBestRoute2).");
                    }
                }
            }
            else if (!runLiveChecks)
            {
                // Offline / rule-only simulation mode (no TunnelManager or live probes attached)
                if (isBypass)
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
            }
            else if (_tunnelManager != null && !hasActiveTunnels)
            {
                if (isBypass)
                {
                    sb.AppendLine("DECISION: [✔ BYPASS MODE] (No Active VPN — All Traffic Currently Direct)");
                    sb.AppendLine($"Reason  : Matches bypass rule '{matchedRule}'.");
                    sb.AppendLine("Runtime : No WireGuard tunnel is currently active.");
                }
                else
                {
                    sb.AppendLine("DECISION: [✈ TUNNELED MODE] (No Active VPN — Currently Direct Until Connected)");
                    sb.AppendLine("Reason  : Does not match any bypass rule; will tunnel once a VPN connects.");
                    sb.AppendLine("Runtime : No WireGuard tunnel is currently active.");
                }
            }
            else if (_tunnelManager != null && hasActiveTunnels && !hasDefaultGwTunnel)
            {
                // Only corporate/intranet subnet tunnel(s) are connected — no 0.0.0.0/0 default-gateway VPN!
                if (anyKernelOther)
                {
                    var other = kernelChecks.First(c => c.Kind == KernelRouteKind.Other);
                    sb.AppendLine("DECISION: [⚠ ROUTED VIA OTHER INTERFACE]");
                    sb.AppendLine($"Reason  : Only intranet tunnel(s) are active, but Windows routes this target via another adapter ({other.KernelSummary}).");
                }
                else if (isBypass)
                {
                    sb.AppendLine("DECISION: [✔ BYPASS MODE] (Only Intranet Tunnel Active — Internet Traffic Direct)");
                    sb.AppendLine($"Reason  : Matches bypass rule '{matchedRule}', and no default-gateway VPN is connected.");
                    sb.AppendLine($"Routing : DIRECT via physical gateway ({_routeManager.PhysicalGateway ?? "Physical Gateway"}).");
                }
                else
                {
                    sb.AppendLine("DECISION: [🌐 DIRECT PHYSICAL] (Only Intranet Tunnel Active — No Default-Gateway VPN)");
                    sb.AppendLine("Reason  : Only split-subnet intranet tunnel(s) are connected (no 0.0.0.0/0 VPN), so general internet traffic stays direct.");
                    sb.AppendLine($"Routing : DIRECT via physical gateway ({_routeManager.PhysicalGateway ?? "Physical Gateway"}).");
                }
            }
            else if (!splitTunnelEnabled)
            {
                if (isBypass)
                {
                    sb.AppendLine("DECISION: [⚠ BYPASS NOT ACTIVE - SPLIT TUNNELING DISABLED]");
                    sb.AppendLine($"Reason  : Matches rule '{matchedRule}', BUT Split Tunneling is turned OFF!");
                    sb.AppendLine("Routing : Traffic is currently forced through the WireGuard VPN tunnel.");
                }
                else
                {
                    sb.AppendLine("DECISION: [✈ TUNNELED MODE]");
                    sb.AppendLine("Reason  : Split Tunneling is disabled; all traffic routes through WireGuard.");
                }
            }
            else if (isBypass)
            {
                var gw = _routeManager.PhysicalGateway ?? "Unknown Gateway";
                var alias = _routeManager.InterfaceAlias ?? "Physical Adapter";

                if (anyKernelVpn)
                {
                    sb.AppendLine("DECISION: [⚠ BYPASS FAILED - CURRENTLY ROUTED THROUGH VPN]");
                    sb.AppendLine($"Reason  : Rule matched '{matchedRule}', BUT Windows kernel routes this target into the VPN!");
                    if (!dnsProxyHealthy)
                    {
                        sb.AppendLine($"Cause   : Local DNS proxy unhealthy — {dnsProbeDetail}.");
                    }
                    else if (tunnelDnsNotLocalhost)
                    {
                        sb.AppendLine($"Cause   : Tunnel DNS is NOT set to 127.0.0.1 ({string.Join("; ", mismatchedTunnelDns)}) — Windows is bypassing FireGuard's DNS proxy!");
                        sb.AppendLine("Action  : Disconnect and reconnect the tunnel from FireGuard so it configures DNS = 127.0.0.1.");
                    }
                    else
                    {
                        sb.AppendLine($"Cause   : No physical bypass route won in Windows routing table (expected via {gw}).");
                        sb.AppendLine("Action  : Flush DNS cache or reconnect the tunnel so FireGuard injects the bypass route.");
                    }
                }
                else if (anyKernelOther)
                {
                    var other = kernelChecks.First(c => c.Kind == KernelRouteKind.Other);
                    sb.AppendLine("DECISION: [⚠ BYPASS OVERRIDDEN - ROUTED VIA OTHER INTERFACE]");
                    sb.AppendLine($"Reason  : Rule matched '{matchedRule}', BUT Windows routes this target through another adapter ({other.KernelSummary}) instead of {alias}!");
                    sb.AppendLine("Action  : Check if another VPN/proxy adapter (WARP, Tailscale, OpenVPN, v2ray) or secondary NIC is overriding routes.");
                }
                else if (!dnsProxyHealthy && !allKernelPhysical)
                {
                    sb.AppendLine("DECISION: [⚠ BYPASS BROKEN - DNS PROXY NOT RESPONDING]");
                    sb.AppendLine($"Reason  : Rule matched '{matchedRule}', BUT FireGuard's DNS proxy is not healthy!");
                    sb.AppendLine($"Cause   : {dnsProbeDetail}.");
                    sb.AppendLine("Action  : Check if another app is using port 53, then reconnect the tunnel.");
                }
                else
                {
                    sb.AppendLine("DECISION: [✔ BYPASS MODE]");
                    sb.AppendLine($"Reason  : Matches wildcard/CIDR pattern '{matchedRule}'!");
                    sb.AppendLine($"Routing : DIRECT via physical gateway ({gw} / {alias})");
                    if (allKernelPhysical)
                    {
                        sb.AppendLine("Verified: CONFIRMED in live Windows kernel routing table (GetBestRoute2).");
                    }
                    if (!dnsProxyHealthy)
                    {
                        sb.AppendLine($"WARNING : Kernel route bypasses this IP, but DNS Proxy has an issue: {dnsProbeDetail}");
                    }
                    if (tunnelDnsNotLocalhost)
                    {
                        sb.AppendLine($"WARNING : Tunnel adapter DNS is not 127.0.0.1 ({string.Join("; ", mismatchedTunnelDns)}). Other bypassed domains may fail until reconnected.");
                    }
                    if (!isIpv6ShieldActive && resolvedIpv6s.Count > 0)
                    {
                        sb.AppendLine("Security: ⚠ Dual-stack site! Direct non-tunnel IPv6 traffic active (Shield disabled).");
                    }
                }
            }
            else
            {
                if (anyKernelPhysical)
                {
                    var subnetBypass = kernelChecks.FirstOrDefault(c =>
                        c.Kind == KernelRouteKind.Physical &&
                        !string.IsNullOrEmpty(c.CoveringRouteKey) &&
                        (string.Equals(c.CoveringRouteDomain, "Iran GeoIP Subnet", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(c.CoveringRouteDomain, TunnelManager.StaticBypassRuleDomain, StringComparison.OrdinalIgnoreCase)));

                    if (subnetBypass != null)
                    {
                        sb.AppendLine("DECISION: [✔ BYPASS MODE] (Matched Active Kernel Subnet Route)");
                        sb.AppendLine($"Reason  : No domain rule matched, but IP {subnetBypass.Ip} falls inside {subnetBypass.CoveringRouteKey} ({subnetBypass.CoveringRouteDomain}).");
                        sb.AppendLine($"Routing : DIRECT via physical gateway ({_routeManager.PhysicalGateway ?? "Physical Gateway"}).");
                    }
                    else
                    {
                        sb.AppendLine("DECISION: [⚠ TUNNEL MISMATCH - CURRENTLY ROUTED DIRECTLY]");
                        sb.AppendLine("Reason  : No bypass rule matched, yet Windows kernel currently routes this target via the physical adapter!");
                        sb.AppendLine("Action  : Check Active Routes for a leftover route, or verify the VPN profile has AllowedIPs = 0.0.0.0/0.");
                    }
                }
                else if (anyKernelOther)
                {
                    var other = kernelChecks.First(c => c.Kind == KernelRouteKind.Other);
                    sb.AppendLine("DECISION: [⚠ TUNNEL MISMATCH - ROUTED VIA OTHER INTERFACE]");
                    sb.AppendLine($"Reason  : Expected WireGuard tunnel, but Windows routes this target through another adapter ({other.KernelSummary}).");
                    sb.AppendLine("Action  : Check if another VPN/proxy adapter (WARP, Tailscale, OpenVPN, v2ray) or secondary NIC is overriding routes.");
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
                    if (allKernelVpn)
                    {
                        sb.AppendLine("Verified: CONFIRMED in live Windows kernel routing table (GetBestRoute2).");
                    }
                }
            }

            // Read-only Browser Secure DNS (DoH) detection
            List<BrowserDohStatus>? browserDohStatuses = null;
            List<BrowserDohStatus>? conflictingDohBrowsers = null;
            if (runLiveChecks)
            {
                try
                {
                    browserDohStatuses = BrowserDohProbe != null
                        ? BrowserDohProbe()
                        : BrowserDohDetector.DetectAll();
                    conflictingDohBrowsers = browserDohStatuses.Where(b => b.WillBypassLocalDns).ToList();
                }
                catch
                {
                    browserDohStatuses = null;
                }
            }

            if (runLiveChecks)
            {
                sb.AppendLine(new string('-', 60));
                sb.AppendLine("Live Engine Health:");
                if (_tunnelManager != null)
                {
                    var tunSummary = hasActiveTunnels
                        ? $"{string.Join(", ", activeTunnels.OrderBy(t => t))} ({activeTunnels.Count} active{(hasDefaultGwTunnel ? string.Empty : ", intranet-only")})"
                        : "None (Disconnected)";
                    sb.AppendLine($"  • Active Tunnels   : {tunSummary}");
                    sb.AppendLine($"  • Split Tunneling  : {(splitTunnelEnabled ? "ENABLED" : "DISABLED")}");
                    var proxyLine = dnsProxyRunning
                        ? $"RUNNING on 127.0.0.1:{dnsPort}"
                        : $"STOPPED (expected 127.0.0.1:{dnsPort})";
                    if (dnsProbeRan)
                    {
                        proxyLine += $" [{dnsProbeDetail}]";
                    }
                    sb.AppendLine($"  • Local DNS Proxy  : {proxyLine}");
                    if (hasActiveTunnels && splitTunnelEnabled && checkedTunnelDnsCount > 0)
                    {
                        var dnsCfgLine = tunnelDnsNotLocalhost
                            ? $"⚠ MISMATCH — {string.Join("; ", mismatchedTunnelDns)} (Reconnect tunnel from FireGuard!)"
                            : "OK — 127.0.0.1 (Split DNS active on tunnel adapter)";
                        sb.AppendLine($"  • Tunnel DNS Config: {dnsCfgLine}");
                    }

                    var dnsGuard = _tunnelManager.DnsLeakGuardCoordinator;
                    if (hasDefaultGwTunnel && dnsGuard != null)
                    {
                        var guardLine = _appSettings?.BlockDnsLeak == false
                            ? "DISABLED (Block DNS Leak toggle is off)"
                            : (dnsGuard.IsActive
                                ? "ACTIVE (blocking stray port-53 leaks on physical adapters)"
                                : $"INACTIVE ({dnsGuard.LastError ?? "pending sync"})");
                        sb.AppendLine($"  • WFP DNS Guard    : {guardLine}");
                    }
                }

                var gwDisplay = !string.IsNullOrEmpty(_routeManager.PhysicalGateway)
                    ? $"{_routeManager.PhysicalGateway} ({_routeManager.InterfaceAlias ?? "Physical Adapter"}, ifIndex {_routeManager.InterfaceIndex?.ToString() ?? "?"})"
                    : "NOT DETECTED";
                sb.AppendLine($"  • Physical Gateway : {gwDisplay}");

                if (conflictingDohBrowsers != null && conflictingDohBrowsers.Count > 0)
                {
                    foreach (var b in conflictingDohBrowsers)
                    {
                        sb.AppendLine($"  • Browser DoH      : ⚠ {b.BrowserName} — {b.Detail}");
                    }
                }
                else if (browserDohStatuses != null && browserDohStatuses.Count > 0)
                {
                    var checkedNames = string.Join(", ", browserDohStatuses.Select(b => b.BrowserName));
                    sb.AppendLine($"  • Browser DoH      : OK (checked {checkedNames} — no strict DoH overriding 127.0.0.1:53)");
                }
            }

            sb.AppendLine(new string('-', 60));
            sb.AppendLine(runLiveChecks ? "DNS & Kernel Route Verification:" : "DNS Resolution:");
            if (kernelChecks.Count > 0)
            {
                foreach (var chk in kernelChecks)
                {
                    if (!runLiveChecks)
                    {
                        sb.AppendLine($"  • IPv4 Address: {chk.Ip,-16} [{chk.TrackedSummary}]");
                    }
                    else
                    {
                        sb.AppendLine($"  • IPv4 Address: {chk.Ip}");
                        if (!string.IsNullOrEmpty(chk.KernelSummary))
                        {
                            sb.AppendLine($"      Kernel Route : {chk.KernelSummary}");
                        }
                        sb.AppendLine($"      RouteManager : {chk.TrackedSummary}");
                    }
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
            if (!isDirectIpOrCidr && (isBypass || runLiveChecks))
            {
                sb.AppendLine("Browser Tip         : If Chrome/Edge still tunnels a bypassed site, disable \"Use secure DNS\" (DoH) in browser settings so queries reach 127.0.0.1:53.");
            }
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

    private (KernelRouteKind Kind, string Summary) ClassifyKernelRoute(
        NativeRouteHelper.KernelRouteInfo? route,
        Dictionary<uint, (string Name, string Description)>? ifaceMap,
        IReadOnlySet<string> activeTunnels,
        bool hasActiveTunnels)
    {
        if (route == null)
        {
            return (KernelRouteKind.Unknown, "Unavailable (GetBestRoute2 returned no route)");
        }

        (string Name, string Description)? info = null;
        if (InterfaceInfoResolver != null)
        {
            info = InterfaceInfoResolver(route.InterfaceIndex);
        }
        else if (ifaceMap != null && ifaceMap.TryGetValue(route.InterfaceIndex, out var mapped))
        {
            info = mapped;
        }

        var ifaceName = info?.Name ?? $"ifIndex {route.InterfaceIndex}";
        var ifaceDesc = info?.Description ?? string.Empty;
        var nextHopStr = route.NextHop.Equals(IPAddress.Any) ? "On-link" : route.NextHop.ToString();
        var prefixStr = $"{route.Destination}/{route.PrefixLength}";

        if (IPAddress.IsLoopback(route.NextHop) ||
            ifaceName.Contains("Loopback", StringComparison.OrdinalIgnoreCase) ||
            ifaceDesc.Contains("Loopback", StringComparison.OrdinalIgnoreCase))
        {
            return (KernelRouteKind.Loopback, $"LOOPBACK ({ifaceName}, matched {prefixStr})");
        }

        bool isPhysical =
            (_routeManager.InterfaceIndex.HasValue && route.InterfaceIndex == (uint)_routeManager.InterfaceIndex.Value) ||
            (!string.IsNullOrEmpty(_routeManager.PhysicalGateway) &&
             route.NextHop.ToString().Equals(_routeManager.PhysicalGateway, StringComparison.OrdinalIgnoreCase));

        bool isVpn =
            activeTunnels.Contains(ifaceName) ||
            ifaceName.Contains("wireguard", StringComparison.OrdinalIgnoreCase) ||
            ifaceDesc.Contains("wireguard", StringComparison.OrdinalIgnoreCase) ||
            ifaceName.Contains("wintun", StringComparison.OrdinalIgnoreCase) ||
            ifaceDesc.Contains("wintun", StringComparison.OrdinalIgnoreCase) ||
            (hasActiveTunnels && !isPhysical && route.PrefixLength <= 1 && route.NextHop.Equals(IPAddress.Any));

        if (isVpn)
        {
            return (KernelRouteKind.VpnTunnel, $"TUNNELED via WireGuard ({ifaceName}, next-hop {nextHopStr}, matched {prefixStr})");
        }

        if (isPhysical)
        {
            return (KernelRouteKind.Physical, $"BYPASSED via Physical ({ifaceName}, next-hop {nextHopStr}, matched {prefixStr})");
        }

        return (KernelRouteKind.Other, $"OTHER ({ifaceName}, next-hop {nextHopStr}, matched {prefixStr})");
    }

    private static (string? Key, ActiveRouteEntry? Entry) FindCoveringActiveRoute(
        IPAddress ip,
        IReadOnlyDictionary<string, ActiveRouteEntry> activeRoutes)
    {
        var ipStr = ip.ToString();
        if (activeRoutes.TryGetValue(ipStr, out var exact))
            return (ipStr, exact);

        var slash32 = $"{ipStr}/32";
        if (activeRoutes.TryGetValue(slash32, out var exact32))
            return (slash32, exact32);

        string? bestKey = null;
        ActiveRouteEntry? bestEntry = null;
        int bestPrefix = -1;

        foreach (var (key, entry) in activeRoutes)
        {
            if (!key.Contains('/'))
                continue;

            if (IpCidrNetwork.TryParse(key, out var net) &&
                net != null &&
                net.AddressFamily == ip.AddressFamily &&
                net.PrefixLength > bestPrefix &&
                net.Contains(ip))
            {
                bestPrefix = net.PrefixLength;
                bestKey = key;
                bestEntry = entry;
            }
        }

        return (bestKey, bestEntry);
    }

    private static (Dictionary<uint, (string Name, string Description)> IfaceMap, Dictionary<string, List<string>> TunnelDnsConfigs)
        ScanNetworkInterfaces(IReadOnlySet<string> activeTunnels)
    {
        var map = new Dictionary<uint, (string Name, string Description)>();
        var tunnelDns = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                try
                {
                    var ipProps = nic.GetIPProperties();
                    var v4 = ipProps.GetIPv4Properties();
                    if (v4 != null && v4.Index > 0)
                    {
                        map[(uint)v4.Index] = (nic.Name, nic.Description);
                    }

                    if (activeTunnels.Contains(nic.Name))
                    {
                        var v4Dns = ipProps.DnsAddresses
                            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                            .Select(a => a.ToString())
                            .Distinct(StringComparer.OrdinalIgnoreCase)
                            .ToList();
                        tunnelDns[nic.Name] = v4Dns;
                    }
                }
                catch
                {
                    // Skip interfaces without IPv4 properties
                }
            }
        }
        catch
        {
            // Non-fatal
        }

        return (map, tunnelDns);
    }

    /// <summary>
    /// Sends a lightweight, side-effect-free canary query (use-application-dns.net) directly to 127.0.0.1:port.
    /// FireGuard's DnsProxy always answers NXDOMAIN in &lt;1ms with zero upstream traffic or route changes,
    /// proving both liveness and that FireGuard itself (not another service) owns the port.
    /// </summary>
    private static async Task<(bool Responding, bool ConfirmedFireGuard, string Detail)> ProbeLocalDnsProxyAsync(int port)
    {
        if (port <= 0 || port > 65535)
            return (false, false, $"Invalid DNS port {port}");

        ushort txId = (ushort)Random.Shared.Next(1, 65535);
        byte[] query = BuildCanaryQuery(txId, "use-application-dns.net");

        // Explicitly bind to 127.0.0.1 so the loopback canary probe succeeds even if launched under a WFP-excluded parent process (BP-7)
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        try
        {
            using var cts = new CancellationTokenSource(1000);
            var target = new IPEndPoint(IPAddress.Loopback, port);
            await client.SendAsync(query, query.Length, target).WaitAsync(cts.Token).ConfigureAwait(false);
            var recv = await client.ReceiveAsync(cts.Token).ConfigureAwait(false);

            if (DnsPacketParser.TryParse(recv.Buffer, out var msg) && msg != null && msg.Id == txId)
            {
                if (msg.ResponseCode == DnsResponseCode.NxDomain)
                {
                    return (true, true, "Alive — FireGuard canary confirmed");
                }

                return (true, false, $"Port {port} returned {msg.ResponseCode} instead of FireGuard canary NXDOMAIN (another DNS service may own port {port})");
            }

            return (false, false, $"Unexpected DNS reply on 127.0.0.1:{port}");
        }
        catch (OperationCanceledException)
        {
            return (false, false, $"No response on 127.0.0.1:{port} (timed out)");
        }
        catch (Exception ex)
        {
            return (false, false, $"Probe failed on 127.0.0.1:{port}: {ex.Message}");
        }
    }

    private static byte[] BuildCanaryQuery(ushort txId, string domain)
    {
        var bytes = new List<byte>(64)
        {
            (byte)(txId >> 8), (byte)(txId & 0xFF), // Transaction ID
            0x01, 0x00,                             // Standard query, RD=1
            0x00, 0x01,                             // QDCOUNT = 1
            0x00, 0x00,                             // ANCOUNT = 0
            0x00, 0x00,                             // NSCOUNT = 0
            0x00, 0x00                              // ARCOUNT = 0
        };

        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var labelBytes = Encoding.ASCII.GetBytes(label);
            bytes.Add((byte)labelBytes.Length);
            bytes.AddRange(labelBytes);
        }

        bytes.Add(0x00);       // Root label terminator
        bytes.Add(0x00); bytes.Add(0x01); // QTYPE = A (1)
        bytes.Add(0x00); bytes.Add(0x01); // QCLASS = IN (1)
        return bytes.ToArray();
    }
}
