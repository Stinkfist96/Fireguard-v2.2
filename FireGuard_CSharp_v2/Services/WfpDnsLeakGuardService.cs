using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FireGuard.Services;

/// <summary>
/// Immutable specification for active WFP physical-interface DNS leak guard filters.
/// </summary>
public sealed class WfpDnsLeakGuardSpec : IEquatable<WfpDnsLeakGuardSpec>
{
    public string SelfExePath { get; }
    public IReadOnlyList<uint> PhysicalInterfaceIndices { get; }
    public IReadOnlyList<string> PermittedBypassExePaths { get; }
    public IPAddress? PhysicalLocalIpv4 { get; }
    public ushort DnsPort { get; }

    public WfpDnsLeakGuardSpec(
        string selfExePath,
        IEnumerable<uint> physicalInterfaceIndices,
        IEnumerable<string>? permittedBypassExePaths = null,
        IPAddress? physicalLocalIpv4 = null,
        ushort dnsPort = 53)
    {
        SelfExePath = (selfExePath ?? string.Empty).Trim();
        PhysicalInterfaceIndices = (physicalInterfaceIndices ?? Array.Empty<uint>())
            .Where(idx => idx > 0)
            .Distinct()
            .OrderBy(idx => idx)
            .ToArray();

        PermittedBypassExePaths = (permittedBypassExePaths ?? Array.Empty<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Where(p => !string.Equals(p, SelfExePath, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        PhysicalLocalIpv4 = physicalLocalIpv4 is { AddressFamily: AddressFamily.InterNetwork } &&
                            !IPAddress.IsLoopback(physicalLocalIpv4) &&
                            !physicalLocalIpv4.Equals(IPAddress.Any)
            ? physicalLocalIpv4
            : null;

        DnsPort = dnsPort == 0 ? (ushort)53 : dnsPort;
    }

    public bool Equals(WfpDnsLeakGuardSpec? other)
    {
        if (other is null)
            return false;
        if (ReferenceEquals(this, other))
            return true;

        return DnsPort == other.DnsPort &&
               string.Equals(SelfExePath, other.SelfExePath, StringComparison.OrdinalIgnoreCase) &&
               Equals(PhysicalLocalIpv4, other.PhysicalLocalIpv4) &&
               PhysicalInterfaceIndices.SequenceEqual(other.PhysicalInterfaceIndices) &&
               PermittedBypassExePaths.SequenceEqual(other.PermittedBypassExePaths, StringComparer.OrdinalIgnoreCase);
    }

    public override bool Equals(object? obj) => Equals(obj as WfpDnsLeakGuardSpec);

    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.Add(SelfExePath, StringComparer.OrdinalIgnoreCase);
        hc.Add(DnsPort);
        hc.Add(PhysicalLocalIpv4);
        foreach (var idx in PhysicalInterfaceIndices)
            hc.Add(idx);
        foreach (var path in PermittedBypassExePaths)
            hc.Add(path, StringComparer.OrdinalIgnoreCase);
        return hc.ToHashCode();
    }
}

/// <summary>
/// Pluggable backend interface for the dynamic WFP physical-interface DNS leak guard,
/// enabling isolated unit testing without requiring Administrator rights or live BFE calls.
/// </summary>
public interface IWfpDnsLeakGuardBackend : IDisposable
{
    bool IsActive { get; }
    bool ApplyRules(WfpDnsLeakGuardSpec spec, out string? errorMessage);
    void ClearRules();
}

/// <summary>
/// WFP protocol constants, verified GUIDs, and struct layout sizes for physical-interface DNS leak prevention.
/// </summary>
public static class WfpDnsLeakGuardProtocol
{
    /// <summary>
    /// Dedicated FireGuard WFP sublayer for physical-interface DNS leak prevention
    /// (distinct from Baseline 0xFFFE and Split-Tunnel DNS 0xFFFD sublayers).
    /// </summary>
    public static readonly Guid FireGuardDnsLeakGuardSublayerGuid = new("C9D15036-8F4E-41A3-B07C-5DAE413F2063");

    // Official Windows SDK <fwpmu.h> layer and condition GUIDs
    public static readonly Guid LayerAleAuthConnectV4     = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LayerAleAuthConnectV6     = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid ConditionAleAppId         = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid ConditionIpRemoteAddress  = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid ConditionIpRemotePort     = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid ConditionIpProtocol       = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid ConditionInterfaceIndex   = new("667fd755-d695-434a-8af5-d3835a1259bc");
    public static readonly Guid ConditionFlags            = new("632ce23b-5167-435c-86d7-e903684aa80c");

    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;

    public const uint FWP_ACTION_BLOCK  = 0x00001001; // 0x0001 | FWP_ACTION_FLAG_TERMINATING (0x1000)
    public const uint FWP_ACTION_PERMIT = 0x00001002; // 0x0002 | FWP_ACTION_FLAG_TERMINATING (0x1000)

    // FWP_DATA_TYPE (<fwptypes.h>)
    public const uint FWP_EMPTY          = 0;
    public const uint FWP_UINT8          = 1;
    public const uint FWP_UINT16         = 2;
    public const uint FWP_UINT32         = 3;
    public const uint FWP_UINT64         = 4;
    public const uint FWP_BYTE_BLOB_TYPE = 12;

    // FWP_MATCH_TYPE (<fwptypes.h>)
    public const uint FWP_MATCH_EQUAL         = 0;
    public const uint FWP_MATCH_FLAGS_ALL_SET = 6;

    public const byte IPPROTO_TCP = 6;
    public const byte IPPROTO_UDP = 17;

    // Filter weights inside FireGuardDnsLeakGuardSublayer (FWP_UINT8 range 0..15; higher weight wins)
    public const byte WeightPermitSelfAndLoopback = 15;
    public const byte WeightPermitBypassedApp     = 14;
    public const byte WeightBlockPhysicalDns      = 5;

    public static uint ToHostOrderIpv4(IPAddress ipv4)
    {
        ArgumentNullException.ThrowIfNull(ipv4);
        if (ipv4.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Expected an IPv4 address.", nameof(ipv4));

        Span<byte> bytes = stackalloc byte[4];
        ipv4.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    /// <summary>
    /// Discovers all currently Up, non-virtual physical network interface indices (Wi-Fi, Ethernet, WWAN/Cellular),
    /// excluding Loopback, WireGuard/Wintun, OpenVPN/TAP, WSL2/Hyper-V, VMware/VirtualBox, Docker, and Tailscale.
    /// </summary>
    public static List<uint> DiscoverPhysicalInterfaceIndices(int? fallbackGatewayInterfaceIndex = null)
    {
        var indices = new HashSet<uint>();

        if (fallbackGatewayInterfaceIndex is > 0)
        {
            indices.Add((uint)fallbackGatewayInterfaceIndex.Value);
        }

        if (!OperatingSystem.IsWindows())
            return indices.OrderBy(x => x).ToList();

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

                try
                {
                    var ipProps = nic.GetIPProperties();
                    if (nic.Supports(NetworkInterfaceComponent.IPv4))
                    {
                        var v4 = ipProps.GetIPv4Properties();
                        if (v4 is { Index: > 0 })
                        {
                            indices.Add((uint)v4.Index);
                        }
                    }

                    if (nic.Supports(NetworkInterfaceComponent.IPv6))
                    {
                        var v6 = ipProps.GetIPv6Properties();
                        if (v6 is { Index: > 0 })
                        {
                            indices.Add((uint)v6.Index);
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
            // Ignore enumeration failures in restricted environments
        }

        return indices.OrderBy(x => x).ToList();
    }

    /// <summary>
    /// Resolves FireGuard's own Win32 executable path for FWPM_CONDITION_ALE_APP_ID registration.
    /// </summary>
    public static string? ResolveCurrentExecutablePath()
    {
        try
        {
            var procPath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(procPath) && File.Exists(procPath))
                return Path.GetFullPath(procPath);
        }
        catch { }

        try
        {
            var mainMod = Process.GetCurrentProcess().MainModule?.FileName;
            if (!string.IsNullOrWhiteSpace(mainMod) && File.Exists(mainMod))
                return Path.GetFullPath(mainMod);
        }
        catch { }

        return null;
    }
}

/// <summary>
/// Production Windows Filtering Platform (WFP) backend using a dynamic BFE session (FWPM_SESSION_FLAG_DYNAMIC).
/// - Automatically removes all filters and sublayer in the Windows kernel if FireGuard exits or crashes.
/// - Updates filters atomically inside a single BFE transaction so network handoffs have zero leak gap.
/// - Never installs physical port-53 block rules unless FireGuard's own executable AppId is resolved and permitted.
/// </summary>
public sealed class NativeWfpDnsLeakGuardBackend : IWfpDnsLeakGuardBackend
{
    private const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    private const ushort DnsLeakGuardSublayerWeight = 0xFFFC;

    private readonly object _sync = new();
    private readonly List<ulong> _installedFilterIds = new();
    private IntPtr _engineHandle = IntPtr.Zero;
    private bool _sublayerAdded;
    private bool _disposed;

    public bool IsActive
    {
        get
        {
            lock (_sync)
            {
                return _engineHandle != IntPtr.Zero && _installedFilterIds.Count > 0;
            }
        }
    }

    #region Win32 WFP Structs (x64 MSVC-aligned)

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct FWPM_DISPLAY_DATA0
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? name;
        [MarshalAs(UnmanagedType.LPWStr)] public string? description;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        public int kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FWP_VALUE0
    {
        public uint type;
        public ulong value;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    internal struct FWPM_FILTER_CONTEXT_UNION
    {
        [FieldOffset(0)] public ulong rawContext;
        [FieldOffset(0)] public Guid providerContextKey;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public FWPM_FILTER_CONTEXT_UNION context;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    internal static int SessionStructSize => Marshal.SizeOf<FWPM_SESSION0>();
    internal static int ValueStructSize => Marshal.SizeOf<FWP_VALUE0>();
    internal static int ConditionStructSize => Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
    internal static int FilterStructSize => Marshal.SizeOf<FWPM_FILTER0>();

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        ref FWPM_SESSION0 session,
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
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        ref FWPM_FILTER0 filter,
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

    public bool ApplyRules(WfpDnsLeakGuardSpec spec, out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(spec);
        errorMessage = null;

        if (!OperatingSystem.IsWindows())
        {
            errorMessage = "WFP DNS leak guard is only supported on Windows.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(spec.SelfExePath))
        {
            errorMessage = "Cannot engage WFP DNS leak guard without FireGuard's own executable path.";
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
                errorMessage = "WFP DNS leak guard backend has been disposed.";
                return false;
            }

            IntPtr selfAppId = IntPtr.Zero;
            var bypassAppIds = new List<IntPtr>();

            try
            {
                // Safety invariant: resolve FireGuard's own FWP_BYTE_BLOB AppId BEFORE touching BFE filters
                // so FireGuard can NEVER accidentally block its own DnsProxy upstream UDP queries!
                uint appRc = FwpmGetAppIdFromFileName0(spec.SelfExePath, out selfAppId);
                if (appRc != 0 || selfAppId == IntPtr.Zero)
                {
                    errorMessage = $"FwpmGetAppIdFromFileName0 failed for '{spec.SelfExePath}' (0x{appRc:X8}).";
                    return false;
                }

                // Best-effort resolve excluded BypassApps so split-tunneled apps can query physical DNS if needed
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
                        var sublayer = new FWPM_SUBLAYER0
                        {
                            subLayerKey = WfpDnsLeakGuardProtocol.FireGuardDnsLeakGuardSublayerGuid,
                            displayData = new FWPM_DISPLAY_DATA0
                            {
                                name = "FireGuard Physical DNS Leak Guard Sublayer",
                                description = "Dynamic WFP sublayer blocking stray port-53 DNS leaks on physical adapters"
                            },
                            weight = DnsLeakGuardSublayerWeight
                        };

                        uint slRc = FwpmSubLayerAdd0(_engineHandle, ref sublayer, IntPtr.Zero);
                        if (slRc != 0 && slRc != FWP_E_ALREADY_EXISTS)
                        {
                            errorMessage = $"FwpmSubLayerAdd0 failed (0x{slRc:X8}).";
                            return false;
                        }
                        _sublayerAdded = true;
                    }

                    // Remove any previously installed filters inside the same atomic transaction
                    foreach (var oldId in _installedFilterIds)
                    {
                        uint delRc = FwpmFilterDeleteById0(_engineHandle, oldId);
                        if (delRc != 0 && delRc != FWP_E_FILTER_NOT_FOUND)
                        {
                            errorMessage = $"FwpmFilterDeleteById0 failed (0x{delRc:X8}).";
                            return false;
                        }
                    }

                    var newIds = new List<ulong>();
                    var layers = new[]
                    {
                        WfpDnsLeakGuardProtocol.LayerAleAuthConnectV4,
                        WfpDnsLeakGuardProtocol.LayerAleAuthConnectV6
                    };

                    // 1. Permit all loopback traffic (127.0.0.1 / ::1 / local unicast) at top weight (15)
                    foreach (var layer in layers)
                    {
                        var loopbackCond = new[]
                        {
                            new FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpDnsLeakGuardProtocol.ConditionFlags,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_FLAGS_ALL_SET,
                                conditionValue = new FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT32,
                                    value = WfpDnsLeakGuardProtocol.FWP_CONDITION_FLAG_IS_LOOPBACK
                                }
                            }
                        };

                        if (!AddFilterLocked(
                                layer,
                                "FireGuard DNS Guard: Permit Loopback",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpDnsLeakGuardProtocol.WeightPermitSelfAndLoopback,
                                loopbackCond,
                                out ulong id,
                                out errorMessage))
                        {
                            return false;
                        }
                        newIds.Add(id);
                    }

                    // 2. Permit BP-7 local physical unicast IPv4 DNS listener (when active) at top weight (15)
                    if (spec.PhysicalLocalIpv4 != null)
                    {
                        var localIpCond = new[]
                        {
                            new FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpDnsLeakGuardProtocol.ConditionIpRemoteAddress,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT32,
                                    value = WfpDnsLeakGuardProtocol.ToHostOrderIpv4(spec.PhysicalLocalIpv4)
                                }
                            },
                            new FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpDnsLeakGuardProtocol.ConditionIpRemotePort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = spec.DnsPort
                                }
                            }
                        };

                        if (!AddFilterLocked(
                                WfpDnsLeakGuardProtocol.LayerAleAuthConnectV4,
                                "FireGuard DNS Guard: Permit Local App-Bypass Listener",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpDnsLeakGuardProtocol.WeightPermitSelfAndLoopback,
                                localIpCond,
                                out ulong localListenerId,
                                out errorMessage))
                        {
                            return false;
                        }
                        newIds.Add(localListenerId);
                    }

                    // 3. Permit FireGuard's own executable (DnsProxy upstream resolution) at top weight (15)
                    foreach (var layer in layers)
                    {
                        var selfCond = new[]
                        {
                            new FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpDnsLeakGuardProtocol.ConditionAleAppId,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_BYTE_BLOB_TYPE,
                                    value = (ulong)selfAppId.ToInt64()
                                }
                            },
                            new FWPM_FILTER_CONDITION0
                            {
                                fieldKey = WfpDnsLeakGuardProtocol.ConditionIpRemotePort,
                                matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                conditionValue = new FWP_VALUE0
                                {
                                    type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                    value = spec.DnsPort
                                }
                            }
                        };

                        if (!AddFilterLocked(
                                layer,
                                "FireGuard DNS Guard: Permit FireGuard Process",
                                WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                WfpDnsLeakGuardProtocol.WeightPermitSelfAndLoopback,
                                selfCond,
                                out ulong selfId,
                                out errorMessage))
                        {
                            return false;
                        }
                        newIds.Add(selfId);
                    }

                    // 4. Permit user-configured BypassApps at weight 14 (prevents cross-sublayer veto with Mullvad WFP driver)
                    foreach (var bpAppBlob in bypassAppIds)
                    {
                        foreach (var layer in layers)
                        {
                            var bpCond = new[]
                            {
                                new FWPM_FILTER_CONDITION0
                                {
                                    fieldKey = WfpDnsLeakGuardProtocol.ConditionAleAppId,
                                    matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                    conditionValue = new FWP_VALUE0
                                    {
                                        type = WfpDnsLeakGuardProtocol.FWP_BYTE_BLOB_TYPE,
                                        value = (ulong)bpAppBlob.ToInt64()
                                    }
                                },
                                new FWPM_FILTER_CONDITION0
                                {
                                    fieldKey = WfpDnsLeakGuardProtocol.ConditionIpRemotePort,
                                    matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                    conditionValue = new FWP_VALUE0
                                    {
                                        type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                        value = spec.DnsPort
                                    }
                                }
                            };

                            if (!AddFilterLocked(
                                    layer,
                                    "FireGuard DNS Guard: Permit Bypassed Application",
                                    WfpDnsLeakGuardProtocol.FWP_ACTION_PERMIT,
                                    WfpDnsLeakGuardProtocol.WeightPermitBypassedApp,
                                    bpCond,
                                    out ulong bpId,
                                    out errorMessage))
                            {
                                return false;
                            }
                            newIds.Add(bpId);
                        }
                    }

                    // 5. Block outbound UDP & TCP port 53 ONLY on physical network adapters (weight 5)
                    var protocols = new[] { WfpDnsLeakGuardProtocol.IPPROTO_UDP, WfpDnsLeakGuardProtocol.IPPROTO_TCP };
                    foreach (var ifIndex in spec.PhysicalInterfaceIndices)
                    {
                        foreach (var proto in protocols)
                        {
                            var protoName = proto == WfpDnsLeakGuardProtocol.IPPROTO_UDP ? "UDP" : "TCP";
                            foreach (var layer in layers)
                            {
                                var blockCond = new[]
                                {
                                    new FWPM_FILTER_CONDITION0
                                    {
                                        fieldKey = WfpDnsLeakGuardProtocol.ConditionInterfaceIndex,
                                        matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                        conditionValue = new FWP_VALUE0
                                        {
                                            type = WfpDnsLeakGuardProtocol.FWP_UINT32,
                                            value = ifIndex
                                        }
                                    },
                                    new FWPM_FILTER_CONDITION0
                                    {
                                        fieldKey = WfpDnsLeakGuardProtocol.ConditionIpProtocol,
                                        matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                        conditionValue = new FWP_VALUE0
                                        {
                                            type = WfpDnsLeakGuardProtocol.FWP_UINT8,
                                            value = proto
                                        }
                                    },
                                    new FWPM_FILTER_CONDITION0
                                    {
                                        fieldKey = WfpDnsLeakGuardProtocol.ConditionIpRemotePort,
                                        matchType = WfpDnsLeakGuardProtocol.FWP_MATCH_EQUAL,
                                        conditionValue = new FWP_VALUE0
                                        {
                                            type = WfpDnsLeakGuardProtocol.FWP_UINT16,
                                            value = spec.DnsPort
                                        }
                                    }
                                };

                                if (!AddFilterLocked(
                                        layer,
                                        $"FireGuard DNS Guard: Block Physical {protoName}/{spec.DnsPort} (ifIndex {ifIndex})",
                                        WfpDnsLeakGuardProtocol.FWP_ACTION_BLOCK,
                                        WfpDnsLeakGuardProtocol.WeightBlockPhysicalDns,
                                        blockCond,
                                        out ulong blockId,
                                        out errorMessage))
                                {
                                    return false;
                                }
                                newIds.Add(blockId);
                            }
                        }
                    }

                    uint commitRc = FwpmTransactionCommit0(_engineHandle);
                    if (commitRc != 0)
                    {
                        errorMessage = $"FwpmTransactionCommit0 failed (0x{commitRc:X8}).";
                        return false;
                    }

                    committed = true;
                    _installedFilterIds.Clear();
                    _installedFilterIds.AddRange(newIds);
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

    private bool EnsureEngineSessionLocked(out string? errorMessage)
    {
        errorMessage = null;
        if (_engineHandle != IntPtr.Zero)
            return true;

        var session = new FWPM_SESSION0
        {
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = "FireGuard Dynamic DNS Leak Guard Session",
                description = "Auto-cleaned WFP session blocking non-FireGuard DNS on physical interfaces"
            },
            flags = WfpDnsLeakGuardProtocol.FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec = 5000
        };

        uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_DEFAULT, IntPtr.Zero, ref session, out IntPtr handle);
        if (rc != 0 || handle == IntPtr.Zero)
        {
            errorMessage = $"FwpmEngineOpen0 (Dynamic Session) failed (0x{rc:X8}).";
            return false;
        }

        _engineHandle = handle;
        _sublayerAdded = false;
        _installedFilterIds.Clear();
        return true;
    }

    private bool AddFilterLocked(
        Guid layerKey,
        string name,
        uint actionType,
        byte weight,
        FWPM_FILTER_CONDITION0[] conditions,
        out ulong filterId,
        out string? errorMessage)
    {
        filterId = 0;
        errorMessage = null;

        var handle = GCHandle.Alloc(conditions, GCHandleType.Pinned);
        try
        {
            var filter = new FWPM_FILTER0
            {
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = name,
                    description = "Managed dynamically by FireGuard VPN"
                },
                layerKey = layerKey,
                subLayerKey = WfpDnsLeakGuardProtocol.FireGuardDnsLeakGuardSublayerGuid,
                weight = new FWP_VALUE0
                {
                    type = WfpDnsLeakGuardProtocol.FWP_UINT8,
                    value = weight
                },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = handle.AddrOfPinnedObject(),
                action = new FWPM_ACTION0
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
            _installedFilterIds.Clear();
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
/// High-level coordinator synchronizing the dynamic WFP physical-interface DNS leak guard
/// across tunnel connect/disconnect, network switches, settings toggles, and BypassApps changes.
/// </summary>
public sealed class WfpDnsLeakGuardCoordinator : IDisposable
{
    private readonly object _lock = new();
    private readonly IWfpDnsLeakGuardBackend _backend;
    private readonly Func<int?, IReadOnlyList<uint>> _physicalInterfacesProvider;
    private readonly Func<string?> _selfExePathProvider;
    private readonly Func<string, List<string>> _pathExpander;
    private readonly Action<string, string>? _logger;

    private WfpDnsLeakGuardSpec? _lastAppliedSpec;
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

    public WfpDnsLeakGuardSpec? LastAppliedSpec
    {
        get
        {
            lock (_lock)
            {
                return _lastAppliedSpec;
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

    public WfpDnsLeakGuardCoordinator(
        IWfpDnsLeakGuardBackend? backend = null,
        Func<int?, IReadOnlyList<uint>>? physicalInterfacesProvider = null,
        Func<string?>? selfExePathProvider = null,
        Func<string, List<string>>? pathExpander = null,
        Action<string, string>? logger = null)
    {
        _backend = backend ?? new NativeWfpDnsLeakGuardBackend();
        _physicalInterfacesProvider = physicalInterfacesProvider ?? (gwIfIdx => WfpDnsLeakGuardProtocol.DiscoverPhysicalInterfaceIndices(gwIfIdx));
        _selfExePathProvider = selfExePathProvider ?? WfpDnsLeakGuardProtocol.ResolveCurrentExecutablePath;
        _pathExpander = pathExpander ?? ProcessPathHelper.ExpandAutoUpdatingPaths;
        _logger = logger;
    }

    /// <summary>
    /// Synchronizes WFP physical-interface DNS leak guard filters against live tunnel, adapter, and bypass state.
    /// </summary>
    public bool Synchronize(
        bool blockDnsLeak,
        bool hasDefaultGwTunnel,
        bool isSplitDnsReady,
        int? physicalGatewayInterfaceIndex,
        IPAddress? physicalLocalIpv4,
        bool includeBypassApps,
        IReadOnlyList<string>? bypassAppWin32Paths = null,
        ushort dnsPort = 53)
    {
        lock (_lock)
        {
            if (_disposed)
                return false;

            bool shouldBeActive = blockDnsLeak && hasDefaultGwTunnel && isSplitDnsReady;
            if (!shouldBeActive)
            {
                if (_backend.IsActive || _lastAppliedSpec != null)
                {
                    _backend.ClearRules();
                    _lastAppliedSpec = null;
                    _lastError = null;
                    _logger?.Invoke("DNSGuard", "WFP physical-interface DNS leak guard deactivated.");
                }
                return true;
            }

            var selfExe = _selfExePathProvider();
            if (string.IsNullOrWhiteSpace(selfExe))
            {
                _lastError = "Could not determine FireGuard executable path for WFP DNS leak guard.";
                _logger?.Invoke("DNSGuard", $"DNS leak guard skipped: {_lastError}");
                return false;
            }

            var physIndices = _physicalInterfacesProvider(physicalGatewayInterfaceIndex);
            if (physIndices.Count == 0)
            {
                // Wi-Fi/Ethernet currently down; clear stale interface filters until network returns
                if (_backend.IsActive || _lastAppliedSpec != null)
                {
                    _backend.ClearRules();
                    _lastAppliedSpec = null;
                }
                return true;
            }

            var expandedBypassPaths = new List<string>();
            if (includeBypassApps && bypassAppWin32Paths is { Count: > 0 })
            {
                foreach (var raw in bypassAppWin32Paths)
                {
                    if (string.IsNullOrWhiteSpace(raw))
                        continue;
                    expandedBypassPaths.AddRange(_pathExpander(raw));
                }
            }

            var desiredSpec = new WfpDnsLeakGuardSpec(
                selfExe,
                physIndices,
                expandedBypassPaths,
                physicalLocalIpv4,
                dnsPort);

            if (_backend.IsActive && desiredSpec.Equals(_lastAppliedSpec))
            {
                return true;
            }

            bool wasActive = _backend.IsActive;
            if (!_backend.ApplyRules(desiredSpec, out var err))
            {
                _lastError = err;
                _logger?.Invoke("DNSGuard", $"WFP DNS leak guard warning: {err}");
                return false;
            }

            _lastAppliedSpec = desiredSpec;
            _lastError = null;
            var ifListText = string.Join(", ", desiredSpec.PhysicalInterfaceIndices);
            _logger?.Invoke(
                "DNSGuard",
                wasActive
                    ? $"Updated WFP physical-interface DNS leak guard (ifIndex: {ifListText}, bypassed apps: {desiredSpec.PermittedBypassExePaths.Count})."
                    : $"WFP physical-interface DNS leak guard ACTIVE on physical ifIndex [{ifListText}] (dynamic session).");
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
            _backend.Dispose();
        }
    }
}
