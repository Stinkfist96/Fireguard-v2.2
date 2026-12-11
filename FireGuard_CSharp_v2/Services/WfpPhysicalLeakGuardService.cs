using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FireGuard.Services;

/// <summary>
/// Canonical IPv4 CIDR representation with host-order network address and mask
/// matching Windows Filtering Platform FWP_V4_ADDR_AND_MASK byte order.
/// </summary>
public readonly record struct WfpIpv4Cidr : IComparable<WfpIpv4Cidr>
{
    public uint NetworkHostOrder { get; }
    public uint MaskHostOrder { get; }
    public int PrefixLength { get; }
    public string Canonical { get; }

    public WfpIpv4Cidr(uint networkHostOrder, int prefixLength)
    {
        if (prefixLength is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "IPv4 CIDR prefix length must be between 1 and 32.");

        PrefixLength = prefixLength;
        MaskHostOrder = PrefixToHostOrderMask(prefixLength);
        NetworkHostOrder = networkHostOrder & MaskHostOrder;

        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, NetworkHostOrder);
        Canonical = $"{new IPAddress(bytes)}/{prefixLength}";
    }

    public static uint PrefixToHostOrderMask(int prefixLength)
    {
        if (prefixLength <= 0)
            return 0u;
        if (prefixLength >= 32)
            return 0xFFFFFFFFu;
        return 0xFFFFFFFFu << (32 - prefixLength);
    }

    /// <summary>
    /// Parses an IPv4 address ("1.2.3.4" -> /32) or CIDR ("1.2.3.0/24") into a canonical WfpIpv4Cidr.
    /// Rejects /0 (0.0.0.0/0) so a wildcard route can never disable physical-interface leak protection.
    /// </summary>
    public static bool TryParse(string? raw, out WfpIpv4Cidr cidr)
    {
        cidr = default;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var clean = raw.Trim();
        int slashIdx = clean.IndexOf('/');
        int prefixLength = 32;
        string ipPart = clean;

        if (slashIdx >= 0)
        {
            ipPart = clean[..slashIdx].Trim();
            var prefixPart = clean[(slashIdx + 1)..].Trim();
            if (!int.TryParse(prefixPart, out prefixLength) || prefixLength < 1 || prefixLength > 32)
                return false;
        }

        if (!IPAddress.TryParse(ipPart, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return false;

        uint hostOrder = WfpDnsLeakGuardProtocol.ToHostOrderIpv4(ip);
        cidr = new WfpIpv4Cidr(hostOrder, prefixLength);
        return true;
    }

    public static bool TryFromAddressAndMask(IPAddress address, IPAddress mask, out WfpIpv4Cidr cidr)
    {
        cidr = default;
        if (address.AddressFamily != AddressFamily.InterNetwork || mask.AddressFamily != AddressFamily.InterNetwork)
            return false;

        uint maskHost = WfpDnsLeakGuardProtocol.ToHostOrderIpv4(mask);
        int prefix = CountLeadingOnes(maskHost);
        if (prefix < 1 || prefix > 32 || PrefixToHostOrderMask(prefix) != maskHost)
            return false;

        uint addrHost = WfpDnsLeakGuardProtocol.ToHostOrderIpv4(address);
        cidr = new WfpIpv4Cidr(addrHost, prefix);
        return true;
    }

    private static int CountLeadingOnes(uint value)
    {
        int count = 0;
        for (int bit = 31; bit >= 0; bit--)
        {
            if (((value >> bit) & 1u) != 0)
                count++;
            else
                break;
        }
        return count;
    }

    public int CompareTo(WfpIpv4Cidr other)
    {
        int cmp = NetworkHostOrder.CompareTo(other.NetworkHostOrder);
        return cmp != 0 ? cmp : PrefixLength.CompareTo(other.PrefixLength);
    }

    public override string ToString() => Canonical;
}

/// <summary>
/// Immutable structural (Tier-1) specification for the WFP physical-interface leak guard.
/// Tier-2 destination CIDR permits are managed separately so incremental DNS bypass routes
/// do not force a full baseline filter rebuild.
/// </summary>
public sealed class WfpPhysicalLeakGuardSpec : IEquatable<WfpPhysicalLeakGuardSpec>
{
    public string SelfExePath { get; }
    public IReadOnlyList<uint> PhysicalInterfaceIndices { get; }
    public IReadOnlyList<WfpIpv4Cidr> PhysicalOnLinkSubnets { get; }
    public IPAddress? PhysicalGatewayIpv4 { get; }
    public IPAddress? PhysicalLocalIpv4 { get; }
    public ushort DnsPort { get; }
    public bool BlockIpv6 { get; }
    public IReadOnlyList<string> PermittedBypassExePaths { get; }

    public WfpPhysicalLeakGuardSpec(
        string selfExePath,
        IEnumerable<uint> physicalInterfaceIndices,
        IEnumerable<WfpIpv4Cidr>? physicalOnLinkSubnets = null,
        IPAddress? physicalGatewayIpv4 = null,
        IPAddress? physicalLocalIpv4 = null,
        ushort dnsPort = 53,
        bool blockIpv6 = true,
        IEnumerable<string>? permittedBypassExePaths = null)
    {
        SelfExePath = (selfExePath ?? string.Empty).Trim();

        PhysicalInterfaceIndices = (physicalInterfaceIndices ?? Array.Empty<uint>())
            .Where(idx => idx > 0)
            .Distinct()
            .OrderBy(idx => idx)
            .ToArray();

        PhysicalOnLinkSubnets = (physicalOnLinkSubnets ?? Array.Empty<WfpIpv4Cidr>())
            .Distinct()
            .OrderBy(c => c)
            .ToArray();

        PhysicalGatewayIpv4 = physicalGatewayIpv4 is { AddressFamily: AddressFamily.InterNetwork } &&
                              !IPAddress.IsLoopback(physicalGatewayIpv4) &&
                              !physicalGatewayIpv4.Equals(IPAddress.Any)
            ? physicalGatewayIpv4
            : null;

        PhysicalLocalIpv4 = physicalLocalIpv4 is { AddressFamily: AddressFamily.InterNetwork } &&
                            !IPAddress.IsLoopback(physicalLocalIpv4) &&
                            !physicalLocalIpv4.Equals(IPAddress.Any)
            ? physicalLocalIpv4
            : null;

        DnsPort = dnsPort == 0 ? (ushort)53 : dnsPort;
        BlockIpv6 = blockIpv6;

        PermittedBypassExePaths = (permittedBypassExePaths ?? Array.Empty<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Where(p => !string.Equals(p, SelfExePath, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public bool Equals(WfpPhysicalLeakGuardSpec? other)
    {
        if (other is null)
            return false;
        if (ReferenceEquals(this, other))
            return true;

        return DnsPort == other.DnsPort &&
               BlockIpv6 == other.BlockIpv6 &&
               string.Equals(SelfExePath, other.SelfExePath, StringComparison.OrdinalIgnoreCase) &&
               Equals(PhysicalGatewayIpv4, other.PhysicalGatewayIpv4) &&
               Equals(PhysicalLocalIpv4, other.PhysicalLocalIpv4) &&
               PhysicalInterfaceIndices.SequenceEqual(other.PhysicalInterfaceIndices) &&
               PhysicalOnLinkSubnets.SequenceEqual(other.PhysicalOnLinkSubnets) &&
               PermittedBypassExePaths.SequenceEqual(other.PermittedBypassExePaths, StringComparer.OrdinalIgnoreCase);
    }

    public override bool Equals(object? obj) => Equals(obj as WfpPhysicalLeakGuardSpec);

    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.Add(SelfExePath, StringComparer.OrdinalIgnoreCase);
        hc.Add(DnsPort);
        hc.Add(BlockIpv6);
        hc.Add(PhysicalGatewayIpv4);
        hc.Add(PhysicalLocalIpv4);
        foreach (var idx in PhysicalInterfaceIndices)
            hc.Add(idx);
        foreach (var net in PhysicalOnLinkSubnets)
            hc.Add(net);
        foreach (var path in PermittedBypassExePaths)
            hc.Add(path, StringComparer.OrdinalIgnoreCase);
        return hc.ToHashCode();
    }
}

/// <summary>
/// Pluggable backend interface for the dynamic WFP physical-interface leak guard,
/// supporting isolated unit testing without Administrator privileges or live BFE calls.
/// </summary>
public interface IWfpPhysicalLeakGuardBackend : IDisposable
{
    bool IsActive { get; }
    bool ApplyBaselineAndReconcileCidrs(WfpPhysicalLeakGuardSpec spec, IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs, out string? errorMessage);
    bool ReconcileCidrs(IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs, out string? errorMessage);
    bool AddPermittedCidrs(IReadOnlyCollection<WfpIpv4Cidr> cidrs, out string? errorMessage);
    bool RemovePermittedCidrs(IReadOnlyCollection<WfpIpv4Cidr> cidrs, out string? errorMessage);
    void ClearRules();
}

/// <summary>
/// Verified Windows SDK WFP GUIDs, constants, and network discovery helpers
/// for the FireGuard Physical-Interface Leak Guard (sublayer weight 0xFFFB).
/// </summary>
public static class WfpPhysicalLeakGuardProtocol
{
    /// <summary>
    /// Dedicated FireGuard WFP sublayer for physical-interface WebRTC/IP leak prevention
    /// (distinct from Baseline 0xFFFE, Split-Tunnel DNS 0xFFFD, and Physical DNS Guard 0xFFFC).
    /// </summary>
    public static readonly Guid FireGuardPhysicalLeakGuardSublayerGuid = new("D4E26147-9A5F-42B4-918D-6EBF524A3174");

    // Official Windows SDK <fwpmu.h> layer and condition GUIDs
    public static readonly Guid LayerAleAuthConnectV4    = WfpDnsLeakGuardProtocol.LayerAleAuthConnectV4;
    public static readonly Guid LayerAleAuthConnectV6    = WfpDnsLeakGuardProtocol.LayerAleAuthConnectV6;
    public static readonly Guid ConditionAleAppId        = WfpDnsLeakGuardProtocol.ConditionAleAppId;
    public static readonly Guid ConditionIpRemoteAddress = WfpDnsLeakGuardProtocol.ConditionIpRemoteAddress;
    public static readonly Guid ConditionIpLocalPort     = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid ConditionIpRemotePort    = WfpDnsLeakGuardProtocol.ConditionIpRemotePort;
    public static readonly Guid ConditionIpProtocol      = WfpDnsLeakGuardProtocol.ConditionIpProtocol;
    public static readonly Guid ConditionInterfaceIndex  = WfpDnsLeakGuardProtocol.ConditionInterfaceIndex;
    public static readonly Guid ConditionFlags           = WfpDnsLeakGuardProtocol.ConditionFlags;

    // FWP_DATA_TYPE (<fwptypes.h>): FWP_SINGLE_DATA_TYPE_MAX = 0xff
    public const uint FWP_V4_ADDR_MASK = 0x100;
    public const uint FWP_V6_ADDR_MASK = 0x101;

    // DHCP / DHCPv6 ports
    public const ushort DhcpClientPortV4 = 68;
    public const ushort DhcpServerPortV4 = 67;
    public const ushort DhcpClientPortV6 = 546;
    public const ushort DhcpServerPortV6 = 547;

    // Filter weights inside FireGuardPhysicalLeakGuardSublayer (FWP_UINT8 range 0..15; higher weight wins)
    public const byte WeightPermitSystemAndLocal = 15;
    public const byte WeightPermitBypassedApp    = 14;
    public const byte WeightPermitBypassRoute    = 12;
    public const byte WeightBlockPhysical        = 5;

    /// <summary>
    /// Standard IPv4 LAN, link-local, multicast, and broadcast prefixes always permitted on physical NICs.
    /// </summary>
    public static readonly IReadOnlyList<WfpIpv4Cidr> StaticLocalIpv4Prefixes = new[]
    {
        ParseRequired("10.0.0.0/8"),
        ParseRequired("172.16.0.0/12"),
        ParseRequired("192.168.0.0/16"),
        ParseRequired("169.254.0.0/16"),
        ParseRequired("224.0.0.0/4"),
        ParseRequired("255.255.255.255/32")
    };

    /// <summary>
    /// Standard IPv6 link-local (NDP/RA/DHCPv6), ULA LAN, and multicast prefixes permitted when V6 blocking is active.
    /// Global unicast (2000::/3) remains blocked.
    /// </summary>
    public static readonly IReadOnlyList<(string Name, byte[] Addr16, byte PrefixLength)> StaticLocalIpv6Prefixes = new[]
    {
        ("fe80::/10", IPAddress.Parse("fe80::").GetAddressBytes(), (byte)10),
        ("fc00::/7",  IPAddress.Parse("fc00::").GetAddressBytes(), (byte)7),
        ("ff00::/8",  IPAddress.Parse("ff00::").GetAddressBytes(), (byte)8)
    };

    private static WfpIpv4Cidr ParseRequired(string cidrText)
    {
        if (!WfpIpv4Cidr.TryParse(cidrText, out var parsed))
            throw new InvalidOperationException($"Invalid built-in CIDR: {cidrText}");
        return parsed;
    }

    /// <summary>
    /// Discovers the exact on-link IPv4 subnets of all currently Up, non-virtual physical network adapters
    /// (e.g. a mobile hotspot's CGNAT /24 or PPPoE local subnet) without opening all of 100.64.0.0/10.
    /// </summary>
    public static List<WfpIpv4Cidr> DiscoverPhysicalOnLinkSubnets()
    {
        var subnets = new HashSet<WfpIpv4Cidr>();
        if (!OperatingSystem.IsWindows())
            return new List<WfpIpv4Cidr>();

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                    continue;

                if (PhysicalGatewayDetector.IsVirtualAdapter(nic.Name, nic.Description))
                    continue;

                if (!nic.Supports(NetworkInterfaceComponent.IPv4))
                    continue;

                try
                {
                    var ipProps = nic.GetIPProperties();
                    foreach (var unicast in ipProps.UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily != AddressFamily.InterNetwork ||
                            IPAddress.IsLoopback(unicast.Address) ||
                            unicast.IPv4Mask == null)
                        {
                            continue;
                        }

                        // Avoid overly broad masks (< /16) on unusual PPP/ISP adapters; PPP /32 and typical /16../30 LAN/CGNAT masks are safe
                        if (WfpIpv4Cidr.TryFromAddressAndMask(unicast.Address, unicast.IPv4Mask, out var subnet) &&
                            subnet.PrefixLength >= 16)
                        {
                            subnets.Add(subnet);
                        }
                    }
                }
                catch
                {
                    // Ignore uninitialized adapters
                }
            }
        }
        catch
        {
            // Ignore enumeration failures
        }

        return subnets.OrderBy(c => c).ToList();
    }
}

/// <summary>
/// Production Windows Filtering Platform (WFP) backend using a dynamic BFE session (FWPM_SESSION_FLAG_DYNAMIC).
/// - Two-tier design inside one atomic session:
///     * Tier 1 (Structural Baseline): Loopback, LAN/DHCP/On-link, FireGuard AppId, BypassApps (+ descendants), and Weight-5 physical-NIC BLOCK.
///     * Tier 2 (Incremental Route Permits): Weight-12 FWP_V4_ADDR_MASK permits keyed by WfpIpv4Cidr for O(1) DNS bypass adds and O(delta) reconciliation.
/// - Automatically purged in kernel by BFE on FireGuard exit or crash.
/// </summary>
public sealed class NativeWfpPhysicalLeakGuardBackend : IWfpPhysicalLeakGuardBackend
{
    private const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    private const ushort PhysicalLeakGuardSublayerWeight = 0xFFFB;

    private readonly object _sync = new();
    private readonly List<ulong> _installedBaselineFilterIds = new();
    private readonly Dictionary<WfpIpv4Cidr, ulong> _installedCidrFilterIds = new();
    private IntPtr _engineHandle = IntPtr.Zero;
    private bool _sublayerAdded;
    private bool _disposed;

    public bool IsActive
    {
        get
        {
            lock (_sync)
            {
                return _engineHandle != IntPtr.Zero && _installedBaselineFilterIds.Count > 0;
            }
        }
    }

    #region Win32 WFP Structs & P/Invoke (x64 MSVC-aligned)

    [StructLayout(LayoutKind.Sequential)]
    internal struct FWP_V4_ADDR_AND_MASK
    {
        public uint addr;
        public uint mask;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct FWP_V6_ADDR_AND_MASK
    {
        public byte b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15;
        public byte prefixLength;

        public static FWP_V6_ADDR_AND_MASK Create(byte[] addr16, byte prefixLen)
        {
            if (addr16 == null || addr16.Length != 16)
                throw new ArgumentException("IPv6 address must be exactly 16 bytes.", nameof(addr16));

            return new FWP_V6_ADDR_AND_MASK
            {
                b0 = addr16[0],   b1 = addr16[1],   b2 = addr16[2],   b3 = addr16[3],
                b4 = addr16[4],   b5 = addr16[5],   b6 = addr16[6],   b7 = addr16[7],
                b8 = addr16[8],   b9 = addr16[9],   b10 = addr16[10], b11 = addr16[11],
                b12 = addr16[12], b13 = addr16[13], b14 = addr16[14], b15 = addr16[15],
                prefixLength = prefixLen
            };
        }
    }

    internal static int V4AddrMaskStructSize => Marshal.SizeOf<FWP_V4_ADDR_AND_MASK>();
    internal static int V6AddrMaskStructSize => Marshal.SizeOf<FWP_V6_ADDR_AND_MASK>();

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        ref NativeWfpDnsLeakGuardBackend.FWPM_SESSION0 session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref NativeWfpDnsLeakGuardBackend.FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        ref NativeWfpDnsLeakGuardBackend.FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(
        [MarshalAs(UnmanagedType.LPWStr)] string fileName,
        out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    #endregion

    public bool ApplyBaselineAndReconcileCidrs(
        WfpPhysicalLeakGuardSpec spec,
        IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs,
        out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(desiredCidrs);
        errorMessage = null;

        if (!OperatingSystem.IsWindows())
        {
            errorMessage = "WFP physical leak guard is only supported on Windows.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(spec.SelfExePath))
        {
            errorMessage = "Cannot engage WFP physical leak guard without FireGuard's own executable path.";
            return false;
        }

        if (spec.PhysicalInterfaceIndices.Count == 0)
        {
            errorMessage = "No active physical network interfaces detected to guard.";
            return false;
        }

        lock (_sync)
        {
            if (_disposed)
            {
                errorMessage = "WFP physical leak guard backend has been disposed.";
                return false;
            }

            IntPtr selfAppId = IntPtr.Zero;
            var bypassAppIds = new List<IntPtr>();

            try
            {
                // Safety invariant: resolve FireGuard's own AppId BEFORE opening a BFE transaction
                uint appRc = FwpmGetAppIdFromFileName0(spec.SelfExePath, out selfAppId);
                if (appRc != 0 || selfAppId == IntPtr.Zero)
                {
                    errorMessage = $"FwpmGetAppIdFromFileName0 failed for '{spec.SelfExePath}' (0x{appRc:X8}).";
                    return false;
                }

                foreach (var appPath in spec.PermittedBypassExePaths)
                {
                    if (FwpmGetAppIdFromFileName0(appPath, out IntPtr bpBlob) == 0 && bpBlob != IntPtr.Zero)
                    {
                        bypassAppIds.Add(bpBlob);
                    }
                }

                if (!EnsureEngineSessionLocked(out errorMessage))
                {
                    return false;
                }

                uint txnRc = FwpmTransactionBegin0(_engineHandle, 0);
                if (txnRc != 0)
                {
                    errorMessage = $"FwpmTransactionBegin0 failed (0x{txnRc:X8}).";
                    return false;
                }

                bool committed = false;
                try
                {
                    if (!_sublayerAdded)
                    {
                        var sublayer = new NativeWfpDnsLeakGuardBackend.FWPM_SUBLAYER0
                        {
                            subLayerKey = WfpPhysicalLeakGuardProtocol.FireGuardPhysicalLeakGuardSublayerGuid,
                            displayData = new NativeWfpDnsLeakGuardBackend.FWPM_DISPLAY_DATA0
                            {
                                name = "FireGuard Physical-Interface Leak Guard Sublayer",
                                description = "Dynamic WFP sublayer blocking non-bypassed WebRTC/IP leaks on physical adapters"
                            },
                            weight = PhysicalLeakGuardSublayerWeight
                        };

                        uint slRc = FwpmSubLayerAdd0(_engineHandle, ref sublayer, IntPtr.Zero);
                        if (slRc != 0 && slRc != FWP_E_ALREADY_EXISTS)
                        {
                            errorMessage = $"FwpmSubLayerAdd0 failed (0x{slRc:X8}).";
                            return false;
                        }
                        _sublayerAdded = true;
                    }

                    // Remove previous Tier-1 baseline filters inside this atomic transaction
                    foreach (var oldId in _installedBaselineFilterIds)
                    {
                        uint delRc = FwpmFilterDeleteById0(_engineHandle, oldId);
                        if (delRc != 0 && delRc != FWP_E_FILTER_NOT_FOUND)
                        {
                            errorMessage = $"FwpmFilterDeleteById0 (baseline) failed (0x{delRc:X8}).";
                            return false;
                        }
                    }

                    var newBaselineIds = new List<ulong>();
                    var activeLayers = spec.BlockIpv6
                        ? new[] { WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV4, WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV6 }
                        : new[] { WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV4 };

                    // 1. Permit Loopback (Weight 15)
                    foreach (var layer in activeLayers)
                    {
                        var cond = new[]
                        {
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionFlags,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_FLAGS_ALL_SET,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT32,
                                    value = WfpDnsLeakGuardProtocol.FWP_CONDITION_FLAG_IS_LOOPBACK
                                }
                            }
                        };

                        if (!AddFilterLocked(layer, "FireGuard IP Guard: Permit Loopback", WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal, cond, out ulong id, out errorMessage))
                            return false;
                        newBaselineIds.Add(id);
                    }

                    // 2. Permit BP-7 Local Physical Unicast DNS Listener (Weight 15)
                    if (spec.PhysicalLocalIpv4 != null)
                    {
                        var cond = new[]
                        {
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpRemoteAddress,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT32,
                                    value = WfpDnsLeakGuardProtocol.ToHostOrderIpv4(spec.PhysicalLocalIpv4)
                                }
                            },
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpRemotePort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = spec.DnsPort
                                }
                            }
                        };

                        if (!AddFilterLocked(WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV4,
                                "FireGuard IP Guard: Permit Local App-Bypass DNS Listener",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal,
                                cond, out ulong id, out errorMessage))
                            return false;
                        newBaselineIds.Add(id);
                    }

                    // 3. Permit DHCPv4 (UDP LocalPort 68 -> RemotePort 67, any server IP; blocks STUN abuse on port 67)
                    {
                        var dhcpV4Cond = new[]
                        {
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpProtocol,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT8,
                                    value = WfpDnsLeakGuardProtocol.IPPROTO_UDP
                                }
                            },
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpLocalPort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = WfpPhysicalLeakGuardProtocol.DhcpClientPortV4
                                }
                            },
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpRemotePort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = WfpPhysicalLeakGuardProtocol.DhcpServerPortV4
                                }
                            }
                        };

                        if (!AddFilterLocked(WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV4,
                                "FireGuard IP Guard: Permit DHCPv4",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal,
                                dhcpV4Cond, out ulong id, out errorMessage))
                            return false;
                        newBaselineIds.Add(id);
                    }

                    // 4. Permit Static Local IPv4 (RFC1918, APIPA, Multicast, Broadcast) + Physical Gateway + On-Link Subnets (Weight 15)
                    var localV4Prefixes = new HashSet<WfpIpv4Cidr>(WfpPhysicalLeakGuardProtocol.StaticLocalIpv4Prefixes);
                    foreach (var onLink in spec.PhysicalOnLinkSubnets)
                    {
                        localV4Prefixes.Add(onLink);
                    }
                    if (spec.PhysicalGatewayIpv4 != null)
                    {
                        localV4Prefixes.Add(new WfpIpv4Cidr(WfpDnsLeakGuardProtocol.ToHostOrderIpv4(spec.PhysicalGatewayIpv4), 32));
                    }

                    foreach (var localCidr in localV4Prefixes.OrderBy(c => c))
                    {
                        if (!AddV4CidrPermitFilterLocked(
                                localCidr,
                                $"FireGuard IP Guard: Permit Local {localCidr.Canonical}",
                                WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal,
                                out ulong id,
                                out errorMessage))
                            return false;
                        newBaselineIds.Add(id);
                    }

                    // 5. Permit Local IPv6 (Link-Local NDP/RA, ULA, Multicast) + DHCPv6 when BlockIpv6 is enabled (Weight 15)
                    if (spec.BlockIpv6)
                    {
                        foreach (var (name, addr16, prefixLen) in WfpPhysicalLeakGuardProtocol.StaticLocalIpv6Prefixes)
                        {
                            if (!AddV6CidrPermitFilterLocked(
                                    addr16,
                                    prefixLen,
                                    $"FireGuard IP Guard: Permit Local IPv6 {name}",
                                    WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal,
                                    out ulong id,
                                    out errorMessage))
                                return false;
                            newBaselineIds.Add(id);
                        }

                        var dhcpV6Cond = new[]
                        {
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpProtocol,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT8,
                                    value = WfpDnsLeakGuardProtocol.IPPROTO_UDP
                                }
                            },
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpLocalPort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = WfpPhysicalLeakGuardProtocol.DhcpClientPortV6
                                }
                            },
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpRemotePort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = WfpPhysicalLeakGuardProtocol.DhcpServerPortV6
                                }
                            }
                        };

                        if (!AddFilterLocked(WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV6,
                                "FireGuard IP Guard: Permit DHCPv6",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal,
                                dhcpV6Cond, out ulong dhcp6Id, out errorMessage))
                            return false;
                        newBaselineIds.Add(dhcp6Id);
                    }

                    // 6. Permit FireGuard's own executable (Weight 15)
                    foreach (var layer in activeLayers)
                    {
                        var selfCond = new[]
                        {
                            new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpPhysicalLeakGuardProtocol.ConditionAleAppId,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_BYTE_BLOB_TYPE,
                                    value = (ulong)selfAppId.ToInt64()
                                }
                            }
                        };

                        if (!AddFilterLocked(layer, "FireGuard IP Guard: Permit FireGuard Process",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpPhysicalLeakGuardProtocol.WeightPermitSystemAndLocal,
                                selfCond, out ulong id, out errorMessage))
                            return false;
                        newBaselineIds.Add(id);
                    }

                    // 7. Permit BypassApps & expanded child executables (Weight 14)
                    foreach (var bpAppBlob in bypassAppIds)
                    {
                        foreach (var layer in activeLayers)
                        {
                            var bpCond = new[]
                            {
                                new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                                {
                                    fieldKey = WfpPhysicalLeakGuardProtocol.ConditionAleAppId,
                                    matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                    conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                    {
                                        type = WfpDnsLeakGuardProtocol.FWP_BYTE_BLOB_TYPE,
                                        value = (ulong)bpAppBlob.ToInt64()
                                    }
                                }
                            };

                            if (!AddFilterLocked(layer, "FireGuard IP Guard: Permit Bypassed Application",
                                    WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                    WfpPhysicalLeakGuardProtocol.WeightPermitBypassedApp,
                                    bpCond, out ulong id, out errorMessage))
                                return false;
                            newBaselineIds.Add(id);
                        }
                    }

                    // 8. Reconcile Tier-2 Destination CIDR Permits (Weight 12) inside the SAME atomic transaction
                    // BEFORE committing Weight-5 blocks so WireGuard endpoints and bypass routes have zero drop window!
                    var updatedCidrMap = new Dictionary<WfpIpv4Cidr, ulong>(_installedCidrFilterIds);
                    if (!ApplyCidrSetDiffInOpenTransactionLocked(desiredCidrs, updatedCidrMap, out errorMessage))
                        return false;

                    // 9. Block ALL other outbound traffic ONLY on physical adapters (Weight 5)
                    foreach (var ifIndex in spec.PhysicalInterfaceIndices)
                    {
                        foreach (var layer in activeLayers)
                        {
                            var blockCond = new[]
                            {
                                new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                                {
                                    fieldKey = WfpPhysicalLeakGuardProtocol.ConditionInterfaceIndex,
                                    matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                    conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                                    {
                                        type = WfpDnsLeakGuardProtocol.FWP_UINT32,
                                        value = ifIndex
                                    }
                                }
                            };

                            if (!AddFilterLocked(layer, $"FireGuard IP Guard: Block Physical Outbound (ifIndex {ifIndex})",
                                    WfpDnsLeakGuardProtocol.FWP_ACTION_BLOCK,
                                    WfpPhysicalLeakGuardProtocol.WeightBlockPhysical,
                                    blockCond, out ulong blockId, out errorMessage))
                                return false;
                            newBaselineIds.Add(blockId);
                        }
                    }

                    uint commitRc = FwpmTransactionCommit0(_engineHandle);
                    if (commitRc != 0)
                    {
                        errorMessage = $"FwpmTransactionCommit0 failed (0x{commitRc:X8}).";
                        return false;
                    }

                    committed = true;
                    _installedBaselineFilterIds.Clear();
                    _installedBaselineFilterIds.AddRange(newBaselineIds);
                    _installedCidrFilterIds.Clear();
                    foreach (var kvp in updatedCidrMap)
                    {
                        _installedCidrFilterIds[kvp.Key] = kvp.Value;
                    }
                    return true;
                }
                finally
                {
                    if (!committed && _engineHandle != IntPtr.Zero)
                    {
                        try { FwpmTransactionAbort0(_engineHandle); } catch { }
                    }
                }
            }
            finally
            {
                if (selfAppId != IntPtr.Zero)
                {
                    try { FwpmFreeMemory0(ref selfAppId); } catch { }
                }

                for (int i = 0; i < bypassAppIds.Count; i++)
                {
                    IntPtr ptr = bypassAppIds[i];
                    if (ptr != IntPtr.Zero)
                    {
                        try { FwpmFreeMemory0(ref ptr); } catch { }
                    }
                }
            }
        }
    }

    public bool ReconcileCidrs(IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs, out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(desiredCidrs);
        errorMessage = null;

        lock (_sync)
        {
            if (_disposed || _engineHandle == IntPtr.Zero || _installedBaselineFilterIds.Count == 0)
                return true;

            var desiredSet = desiredCidrs as HashSet<WfpIpv4Cidr> ?? new HashSet<WfpIpv4Cidr>(desiredCidrs);
            bool anyChange = desiredSet.Count != _installedCidrFilterIds.Count ||
                             desiredSet.Any(c => !_installedCidrFilterIds.ContainsKey(c));
            if (!anyChange)
                return true;

            uint txnRc = FwpmTransactionBegin0(_engineHandle, 0);
            if (txnRc != 0)
            {
                errorMessage = $"FwpmTransactionBegin0 (reconcile CIDRs) failed (0x{txnRc:X8}).";
                return false;
            }

            bool committed = false;
            try
            {
                var updatedMap = new Dictionary<WfpIpv4Cidr, ulong>(_installedCidrFilterIds);
                if (!ApplyCidrSetDiffInOpenTransactionLocked(desiredSet, updatedMap, out errorMessage))
                    return false;

                uint commitRc = FwpmTransactionCommit0(_engineHandle);
                if (commitRc != 0)
                {
                    errorMessage = $"FwpmTransactionCommit0 (reconcile CIDRs) failed (0x{commitRc:X8}).";
                    return false;
                }

                committed = true;
                _installedCidrFilterIds.Clear();
                foreach (var kvp in updatedMap)
                {
                    _installedCidrFilterIds[kvp.Key] = kvp.Value;
                }
                return true;
            }
            finally
            {
                if (!committed && _engineHandle != IntPtr.Zero)
                {
                    try { FwpmTransactionAbort0(_engineHandle); } catch { }
                }
            }
        }
    }

    public bool AddPermittedCidrs(IReadOnlyCollection<WfpIpv4Cidr> cidrs, out string? errorMessage)
    {
        errorMessage = null;
        if (cidrs == null || cidrs.Count == 0)
            return true;

        lock (_sync)
        {
            if (_disposed || _engineHandle == IntPtr.Zero || _installedBaselineFilterIds.Count == 0)
                return true;

            var toAdd = new List<WfpIpv4Cidr>();
            foreach (var c in cidrs)
            {
                if (!_installedCidrFilterIds.ContainsKey(c) && !toAdd.Contains(c))
                    toAdd.Add(c);
            }

            if (toAdd.Count == 0)
                return true;

            uint txnRc = FwpmTransactionBegin0(_engineHandle, 0);
            if (txnRc != 0)
            {
                errorMessage = $"FwpmTransactionBegin0 (add CIDRs) failed (0x{txnRc:X8}).";
                return false;
            }

            bool committed = false;
            try
            {
                var addedPairs = new List<(WfpIpv4Cidr Cidr, ulong Id)>(toAdd.Count);
                foreach (var cidr in toAdd)
                {
                    if (!AddV4CidrPermitFilterLocked(
                            cidr,
                            $"FireGuard IP Guard: Permit Bypass {cidr.Canonical}",
                            WfpPhysicalLeakGuardProtocol.WeightPermitBypassRoute,
                            out ulong id,
                            out errorMessage))
                        return false;
                    addedPairs.Add((cidr, id));
                }

                uint commitRc = FwpmTransactionCommit0(_engineHandle);
                if (commitRc != 0)
                {
                    errorMessage = $"FwpmTransactionCommit0 (add CIDRs) failed (0x{commitRc:X8}).";
                    return false;
                }

                committed = true;
                foreach (var (cidr, id) in addedPairs)
                {
                    _installedCidrFilterIds[cidr] = id;
                }
                return true;
            }
            finally
            {
                if (!committed && _engineHandle != IntPtr.Zero)
                {
                    try { FwpmTransactionAbort0(_engineHandle); } catch { }
                }
            }
        }
    }

    public bool RemovePermittedCidrs(IReadOnlyCollection<WfpIpv4Cidr> cidrs, out string? errorMessage)
    {
        errorMessage = null;
        if (cidrs == null || cidrs.Count == 0)
            return true;

        lock (_sync)
        {
            if (_disposed || _engineHandle == IntPtr.Zero || _installedBaselineFilterIds.Count == 0)
                return true;

            var toRemove = new List<(WfpIpv4Cidr Cidr, ulong Id)>();
            foreach (var c in cidrs)
            {
                if (_installedCidrFilterIds.TryGetValue(c, out ulong id))
                    toRemove.Add((c, id));
            }

            if (toRemove.Count == 0)
                return true;

            uint txnRc = FwpmTransactionBegin0(_engineHandle, 0);
            if (txnRc != 0)
            {
                errorMessage = $"FwpmTransactionBegin0 (remove CIDRs) failed (0x{txnRc:X8}).";
                return false;
            }

            bool committed = false;
            try
            {
                foreach (var (_, id) in toRemove)
                {
                    uint delRc = FwpmFilterDeleteById0(_engineHandle, id);
                    if (delRc != 0 && delRc != FWP_E_FILTER_NOT_FOUND)
                    {
                        errorMessage = $"FwpmFilterDeleteById0 (CIDR) failed (0x{delRc:X8}).";
                        return false;
                    }
                }

                uint commitRc = FwpmTransactionCommit0(_engineHandle);
                if (commitRc != 0)
                {
                    errorMessage = $"FwpmTransactionCommit0 (remove CIDRs) failed (0x{commitRc:X8}).";
                    return false;
                }

                committed = true;
                foreach (var (cidr, _) in toRemove)
                {
                    _installedCidrFilterIds.Remove(cidr);
                }
                return true;
            }
            finally
            {
                if (!committed && _engineHandle != IntPtr.Zero)
                {
                    try { FwpmTransactionAbort0(_engineHandle); } catch { }
                }
            }
        }
    }

    private bool ApplyCidrSetDiffInOpenTransactionLocked(
        IReadOnlyCollection<WfpIpv4Cidr> desiredCidrs,
        Dictionary<WfpIpv4Cidr, ulong> workingMap,
        out string? errorMessage)
    {
        errorMessage = null;
        var desiredSet = desiredCidrs as HashSet<WfpIpv4Cidr> ?? new HashSet<WfpIpv4Cidr>(desiredCidrs);

        // Delete stale CIDRs
        var toDelete = workingMap.Keys.Where(k => !desiredSet.Contains(k)).ToList();
        foreach (var stale in toDelete)
        {
            ulong oldId = workingMap[stale];
            uint delRc = FwpmFilterDeleteById0(_engineHandle, oldId);
            if (delRc != 0 && delRc != FWP_E_FILTER_NOT_FOUND)
            {
                errorMessage = $"FwpmFilterDeleteById0 (stale CIDR {stale.Canonical}) failed (0x{delRc:X8}).";
                return false;
            }
            workingMap.Remove(stale);
        }

        // Add missing CIDRs
        foreach (var needed in desiredSet)
        {
            if (workingMap.ContainsKey(needed))
                continue;

            if (!AddV4CidrPermitFilterLocked(
                    needed,
                    $"FireGuard IP Guard: Permit Bypass {needed.Canonical}",
                    WfpPhysicalLeakGuardProtocol.WeightPermitBypassRoute,
                    out ulong id,
                    out errorMessage))
                return false;

            workingMap[needed] = id;
        }

        return true;
    }

    private bool EnsureEngineSessionLocked(out string? errorMessage)
    {
        errorMessage = null;
        if (_engineHandle != IntPtr.Zero)
            return true;

        var session = new NativeWfpDnsLeakGuardBackend.FWPM_SESSION0
        {
            displayData = new NativeWfpDnsLeakGuardBackend.FWPM_DISPLAY_DATA0
            {
                name = "FireGuard Dynamic Physical Leak Guard Session",
                description = "Auto-cleaned WFP session blocking non-bypassed WebRTC/IP leaks on physical interfaces"
            },
            flags = WfpDnsLeakGuardProtocol.FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec = 5000
        };

        uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_DEFAULT, IntPtr.Zero, ref session, out IntPtr handle);
        if (rc != 0 || handle == IntPtr.Zero)
        {
            errorMessage = $"FwpmEngineOpen0 (Physical Leak Guard Dynamic Session) failed (0x{rc:X8}).";
            return false;
        }

        _engineHandle = handle;
        _sublayerAdded = false;
        _installedBaselineFilterIds.Clear();
        _installedCidrFilterIds.Clear();
        return true;
    }

    private bool AddV4CidrPermitFilterLocked(
        WfpIpv4Cidr cidr,
        string name,
        byte weight,
        out ulong filterId,
        out string? errorMessage)
    {
        var addrMask = new FWP_V4_ADDR_AND_MASK
        {
            addr = cidr.NetworkHostOrder,
            mask = cidr.MaskHostOrder
        };

        var maskHandle = GCHandle.Alloc(addrMask, GCHandleType.Pinned);
        try
        {
            var cond = new[]
            {
                new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpRemoteAddress,
                    matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                    conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                    {
                        type = WfpPhysicalLeakGuardProtocol.FWP_V4_ADDR_MASK,
                        value = (ulong)maskHandle.AddrOfPinnedObject().ToInt64()
                    }
                }
            };

            return AddFilterLocked(
                WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV4,
                name,
                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                weight,
                cond,
                out filterId,
                out errorMessage);
        }
        finally
        {
            maskHandle.Free();
        }
    }

    private bool AddV6CidrPermitFilterLocked(
        byte[] addr16,
        byte prefixLength,
        string name,
        byte weight,
        out ulong filterId,
        out string? errorMessage)
    {
        var addrMask = FWP_V6_ADDR_AND_MASK.Create(addr16, prefixLength);
        var maskHandle = GCHandle.Alloc(addrMask, GCHandleType.Pinned);
        try
        {
            var cond = new[]
            {
                new NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpPhysicalLeakGuardProtocol.ConditionIpRemoteAddress,
                    matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                    conditionValue = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                    {
                        type = WfpPhysicalLeakGuardProtocol.FWP_V6_ADDR_MASK,
                        value = (ulong)maskHandle.AddrOfPinnedObject().ToInt64()
                    }
                }
            };

            return AddFilterLocked(
                WfpPhysicalLeakGuardProtocol.LayerAleAuthConnectV6,
                name,
                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                weight,
                cond,
                out filterId,
                out errorMessage);
        }
        finally
        {
            maskHandle.Free();
        }
    }

    private bool AddFilterLocked(
        Guid layerKey,
        string name,
        uint actionType,
        byte weight,
        NativeWfpDnsLeakGuardBackend.FWPM_FILTER_CONDITION0[] conditions,
        out ulong filterId,
        out string? errorMessage)
    {
        filterId = 0;
        errorMessage = null;

        var handle = GCHandle.Alloc(conditions, GCHandleType.Pinned);
        try
        {
            var filter = new NativeWfpDnsLeakGuardBackend.FWPM_FILTER0
            {
                displayData = new NativeWfpDnsLeakGuardBackend.FWPM_DISPLAY_DATA0
                {
                    name = name,
                    description = "Managed dynamically by FireGuard VPN"
                },
                layerKey = layerKey,
                subLayerKey = WfpPhysicalLeakGuardProtocol.FireGuardPhysicalLeakGuardSublayerGuid,
                weight = new NativeWfpDnsLeakGuardBackend.FWP_VALUE0
                {
                    type = WfpDnsLeakGuardProtocol.FWP_UINT8,
                    value = weight
                },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = handle.AddrOfPinnedObject(),
                action = new NativeWfpDnsLeakGuardBackend.FWPM_ACTION0
                {
                    type = actionType
                }
            };

            uint rc = FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out filterId);
            if (rc != 0)
            {
                errorMessage = $"FwpmFilterAdd0 ('{name}') failed (0x{rc:X8}).";
                return false;
            }

            return true;
        }
        finally
        {
            handle.Free();
        }
    }

    public void ClearRules()
    {
        lock (_sync)
        {
            if (_engineHandle != IntPtr.Zero)
            {
                try { FwpmEngineClose0(_engineHandle); } catch { }
                _engineHandle = IntPtr.Zero;
            }
            _installedBaselineFilterIds.Clear();
            _installedCidrFilterIds.Clear();
            _sublayerAdded = false;
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        ClearRules();
    }
}

/// <summary>
/// High-level coordinator synchronizing the dynamic WFP physical-interface WebRTC/IP leak guard.
/// Strict lock-order invariant: _lock is always a leaf lock (never calls into RouteManager or TunnelManager).
/// </summary>
public sealed class WfpPhysicalLeakGuardCoordinator : IDisposable
{
    private readonly object _lock = new();
    private readonly IWfpPhysicalLeakGuardBackend _backend;
    private readonly Func<int?, IReadOnlyList<uint>> _physicalInterfacesProvider;
    private readonly Func<IReadOnlyList<WfpIpv4Cidr>> _onLinkSubnetsProvider;
    private readonly Func<string?> _selfExePathProvider;
    private readonly Action<string, string>? _logger;

    private WfpPhysicalLeakGuardSpec? _lastAppliedSpec;
    private HashSet<WfpIpv4Cidr> _lastAppliedCidrs = new();
    private HashSet<WfpIpv4Cidr> _protectedEndpointCidrs = new();
    private string? _lastError;
    private bool _disposed;

    public bool IsActive
    {
        get
        {
            lock (_lock)
            {
                return _backend.IsActive;
            }
        }
    }

    public WfpPhysicalLeakGuardSpec? LastAppliedSpec
    {
        get
        {
            lock (_lock)
            {
                return _lastAppliedSpec;
            }
        }
    }

    public IReadOnlyCollection<WfpIpv4Cidr> LastAppliedCidrs
    {
        get
        {
            lock (_lock)
            {
                return _lastAppliedCidrs.ToArray();
            }
        }
    }

    public string? LastError
    {
        get
        {
            lock (_lock)
            {
                return _lastError;
            }
        }
    }

    public WfpPhysicalLeakGuardCoordinator(
        IWfpPhysicalLeakGuardBackend? backend = null,
        Func<int?, IReadOnlyList<uint>>? physicalInterfacesProvider = null,
        Func<IReadOnlyList<WfpIpv4Cidr>>? onLinkSubnetsProvider = null,
        Func<string?>? selfExePathProvider = null,
        Action<string, string>? logger = null)
    {
        _backend = backend ?? new NativeWfpPhysicalLeakGuardBackend();
        _physicalInterfacesProvider = physicalInterfacesProvider ?? (gwIfIdx => WfpDnsLeakGuardProtocol.DiscoverPhysicalInterfaceIndices(gwIfIdx));
        _onLinkSubnetsProvider = onLinkSubnetsProvider ?? WfpPhysicalLeakGuardProtocol.DiscoverPhysicalOnLinkSubnets;
        _selfExePathProvider = selfExePathProvider ?? WfpDnsLeakGuardProtocol.ResolveCurrentExecutablePath;
        _logger = logger;
    }

    /// <summary>
    /// Synchronizes Tier-1 baseline rules and Tier-2 destination CIDR permits from pre-snapshotted state.
    /// Caller must gather snapshots before calling this method to uphold the leaf-lock invariant.
    /// </summary>
    public bool Synchronize(
        bool blockWebRtcLeak,
        bool hasDefaultGwTunnel,
        bool blockIpv6Leak,
        int? physicalGatewayInterfaceIndex,
        IPAddress? physicalGatewayIpv4,
        IPAddress? physicalLocalIpv4,
        bool includeBypassApps,
        IReadOnlyList<string>? expandedBypassExePaths,
        IReadOnlyCollection<string>? activeTunnelEndpointIpv4s,
        IReadOnlyCollection<string>? activeBypassIpv4Targets,
        ushort dnsPort = 53)
    {
        lock (_lock)
        {
            if (_disposed)
                return false;

            bool shouldBeActive = blockWebRtcLeak && hasDefaultGwTunnel;
            if (!shouldBeActive)
            {
                if (_backend.IsActive || _lastAppliedSpec != null)
                {
                    _backend.ClearRules();
                    _lastAppliedSpec = null;
                    _lastAppliedCidrs.Clear();
                    _protectedEndpointCidrs.Clear();
                    _lastError = null;
                    _logger?.Invoke("IPGuard", "WFP physical-interface WebRTC/IP leak guard deactivated.");
                }
                return true;
            }

            var selfExe = _selfExePathProvider();
            if (string.IsNullOrWhiteSpace(selfExe))
            {
                _lastError = "Could not determine FireGuard executable path for WFP physical leak guard.";
                _logger?.Invoke("IPGuard", $"Physical leak guard skipped: {_lastError}");
                return false;
            }

            // Safety invariant: require at least one valid active WireGuard endpoint IP before installing physical block rules
            var endpointCidrs = ParseCidrs(activeTunnelEndpointIpv4s);
            if (endpointCidrs.Count == 0)
            {
                _lastError = "No active WireGuard tunnel endpoint IPv4 addresses available; refusing to engage physical block.";
                _logger?.Invoke("IPGuard", $"Physical leak guard skipped: {_lastError}");
                if (_backend.IsActive || _lastAppliedSpec != null)
                {
                    _backend.ClearRules();
                    _lastAppliedSpec = null;
                    _lastAppliedCidrs.Clear();
                    _protectedEndpointCidrs.Clear();
                }
                return false;
            }

            var physIndices = _physicalInterfacesProvider(physicalGatewayInterfaceIndex);
            if (physIndices.Count == 0)
            {
                // Physical adapters currently down; clear stale filters until network returns
                if (_backend.IsActive || _lastAppliedSpec != null)
                {
                    _backend.ClearRules();
                    _lastAppliedSpec = null;
                    _lastAppliedCidrs.Clear();
                    _protectedEndpointCidrs.Clear();
                }
                return true;
            }

            var onLinkSubnets = _onLinkSubnetsProvider() ?? Array.Empty<WfpIpv4Cidr>();
            var desiredSpec = new WfpPhysicalLeakGuardSpec(
                selfExe,
                physIndices,
                onLinkSubnets,
                physicalGatewayIpv4,
                physicalLocalIpv4,
                dnsPort,
                blockIpv6Leak,
                includeBypassApps ? expandedBypassExePaths : null);

            var desiredCidrs = ParseCidrs(activeBypassIpv4Targets);
            foreach (var ep in endpointCidrs)
            {
                desiredCidrs.Add(ep);
            }

            bool specMatches = _backend.IsActive && desiredSpec.Equals(_lastAppliedSpec);
            if (specMatches)
            {
                _protectedEndpointCidrs = endpointCidrs;

                if (desiredCidrs.SetEquals(_lastAppliedCidrs))
                {
                    return true;
                }

                if (!_backend.ReconcileCidrs(desiredCidrs, out var recErr))
                {
                    _lastError = recErr;
                    _logger?.Invoke("IPGuard", $"WFP physical leak guard CIDR reconcile warning: {recErr}");
                    return false;
                }

                _lastAppliedCidrs = desiredCidrs;
                _lastError = null;
                return true;
            }

            bool wasActive = _backend.IsActive;
            if (!_backend.ApplyBaselineAndReconcileCidrs(desiredSpec, desiredCidrs, out var err))
            {
                _lastError = err;
                _logger?.Invoke("IPGuard", $"WFP physical leak guard warning: {err}");
                return false;
            }

            _lastAppliedSpec = desiredSpec;
            _lastAppliedCidrs = desiredCidrs;
            _protectedEndpointCidrs = endpointCidrs;
            _lastError = null;

            var ifListText = string.Join(", ", desiredSpec.PhysicalInterfaceIndices);
            _logger?.Invoke(
                "IPGuard",
                wasActive
                    ? $"Updated WFP physical-interface WebRTC/IP leak guard (ifIndex: {ifListText}, V6 block: {desiredSpec.BlockIpv6}, routes: {desiredCidrs.Count}, bypass apps: {desiredSpec.PermittedBypassExePaths.Count})."
                    : $"WFP physical-interface WebRTC/IP leak guard ACTIVE on physical ifIndex [{ifListText}] (V6 block: {desiredSpec.BlockIpv6}, permitted routes: {desiredCidrs.Count}, dynamic session).");
            return true;
        }
    }

    /// <summary>
    /// Fast-path synchronous handler called by RouteManager (outside RouteManager._lock)
    /// when new IPv4 bypass host/CIDR routes are committed. Preserves the zero-race DNS timing invariant.
    /// </summary>
    public bool OnRoutesAdded(IReadOnlyList<string> normalizedIpv4Targets)
    {
        if (normalizedIpv4Targets == null || normalizedIpv4Targets.Count == 0)
            return true;

        var parsed = ParseCidrs(normalizedIpv4Targets);
        if (parsed.Count == 0)
            return true;

        lock (_lock)
        {
            if (_disposed || !_backend.IsActive)
                return true;

            var missing = parsed.Where(c => !_lastAppliedCidrs.Contains(c)).ToList();
            if (missing.Count == 0)
                return true;

            if (!_backend.AddPermittedCidrs(missing, out var err))
            {
                _lastError = err;
                _logger?.Invoke("IPGuard", $"WFP incremental route permit warning: {err}");
                return false;
            }

            foreach (var c in missing)
            {
                _lastAppliedCidrs.Add(c);
            }
            return true;
        }
    }

    /// <summary>
    /// Fast-path synchronous handler called by RouteManager (outside RouteManager._lock)
    /// when IPv4 bypass routes are removed. Never strips active protected WireGuard tunnel endpoints.
    /// </summary>
    public bool OnRoutesRemoved(IReadOnlyList<string> normalizedIpv4Targets)
    {
        if (normalizedIpv4Targets == null || normalizedIpv4Targets.Count == 0)
            return true;

        var parsed = ParseCidrs(normalizedIpv4Targets);
        if (parsed.Count == 0)
            return true;

        lock (_lock)
        {
            if (_disposed || !_backend.IsActive)
                return true;

            var removable = parsed
                .Where(c => _lastAppliedCidrs.Contains(c) && !_protectedEndpointCidrs.Contains(c))
                .ToList();

            if (removable.Count == 0)
                return true;

            if (!_backend.RemovePermittedCidrs(removable, out var err))
            {
                _lastError = err;
                _logger?.Invoke("IPGuard", $"WFP incremental route removal warning: {err}");
                return false;
            }

            foreach (var c in removable)
            {
                _lastAppliedCidrs.Remove(c);
            }
            return true;
        }
    }

    /// <summary>
    /// Fast-path synchronous handler when RouteManager clears all bypass routes; retains protected endpoints
    /// until Synchronize() or Reset() tears down the guard.
    /// </summary>
    public bool OnRoutesCleared()
    {
        lock (_lock)
        {
            if (_disposed || !_backend.IsActive)
                return true;

            var desired = new HashSet<WfpIpv4Cidr>(_protectedEndpointCidrs);
            if (desired.SetEquals(_lastAppliedCidrs))
                return true;

            if (!_backend.ReconcileCidrs(desired, out var err))
            {
                _lastError = err;
                _logger?.Invoke("IPGuard", $"WFP route-clear reconcile warning: {err}");
                return false;
            }

            _lastAppliedCidrs = desired;
            return true;
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            if (_backend.IsActive || _lastAppliedSpec != null)
            {
                _backend.ClearRules();
                _lastAppliedSpec = null;
                _lastAppliedCidrs.Clear();
                _protectedEndpointCidrs.Clear();
                _lastError = null;
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        lock (_lock)
        {
            _lastAppliedSpec = null;
            _lastAppliedCidrs.Clear();
            _protectedEndpointCidrs.Clear();
            _backend.Dispose();
        }
    }

    private static HashSet<WfpIpv4Cidr> ParseCidrs(IReadOnlyCollection<string>? rawTargets)
    {
        var set = new HashSet<WfpIpv4Cidr>();
        if (rawTargets == null)
            return set;

        foreach (var raw in rawTargets)
        {
            if (WfpIpv4Cidr.TryParse(raw, out var cidr))
            {
                set.Add(cidr);
            }
        }
        return set;
    }
}
