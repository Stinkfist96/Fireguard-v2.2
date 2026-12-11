using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace FireGuard.Services;

/// <summary>
/// Win32 IP Helper API P/Invoke helper and route.exe fallback wrapper.
/// Provides kernel-level route addition and deletion with sub-millisecond latency.
/// </summary>
public static class NativeRouteHelper
{
    public const uint ERROR_SUCCESS = 0;
    public const uint ERROR_ACCESS_DENIED = 5;
    public const uint ERROR_NOT_FOUND = 1168;
    public const uint ERROR_OBJECT_ALREADY_EXISTS = 5010;

    public const ushort AF_INET = 2;
    public const ushort AF_INET6 = 23;
    public const uint MIB_IPPROTO_NETMGMT = 3;

    [StructLayout(LayoutKind.Explicit, Size = 4)]
    public struct IN_ADDR
    {
        [FieldOffset(0)] public byte Byte1;
        [FieldOffset(1)] public byte Byte2;
        [FieldOffset(2)] public byte Byte3;
        [FieldOffset(3)] public byte Byte4;
        [FieldOffset(0)] public uint S_addr;

        public static IN_ADDR FromIPAddress(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes.Length != 4)
                throw new ArgumentException("Only IPv4 addresses are supported in IN_ADDR.", nameof(ip));

            return new IN_ADDR
            {
                Byte1 = bytes[0],
                Byte2 = bytes[1],
                Byte3 = bytes[2],
                Byte4 = bytes[3]
            };
        }

        public readonly IPAddress ToIPAddress()
        {
            return new IPAddress(new[] { Byte1, Byte2, Byte3, Byte4 });
        }
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    public struct SOCKADDR_INET
    {
        [FieldOffset(0)]
        public ushort si_family;

        [FieldOffset(2)]
        public ushort sin_port;

        [FieldOffset(4)]
        public IN_ADDR Ipv4;

        [FieldOffset(8)]
        public uint sin_zero1;

        [FieldOffset(12)]
        public uint sin_zero2;

        [FieldOffset(4)]
        public uint sin6_flowinfo;

        [FieldOffset(8)]
        public byte Ipv6_0;
        [FieldOffset(9)]
        public byte Ipv6_1;
        [FieldOffset(10)]
        public byte Ipv6_2;
        [FieldOffset(11)]
        public byte Ipv6_3;
        [FieldOffset(12)]
        public byte Ipv6_4;
        [FieldOffset(13)]
        public byte Ipv6_5;
        [FieldOffset(14)]
        public byte Ipv6_6;
        [FieldOffset(15)]
        public byte Ipv6_7;
        [FieldOffset(16)]
        public byte Ipv6_8;
        [FieldOffset(17)]
        public byte Ipv6_9;
        [FieldOffset(18)]
        public byte Ipv6_10;
        [FieldOffset(19)]
        public byte Ipv6_11;
        [FieldOffset(20)]
        public byte Ipv6_12;
        [FieldOffset(21)]
        public byte Ipv6_13;
        [FieldOffset(22)]
        public byte Ipv6_14;
        [FieldOffset(23)]
        public byte Ipv6_15;

        [FieldOffset(24)]
        public uint sin6_scope_id;

        public static SOCKADDR_INET CreateIPv4(IPAddress ip)
        {
            return new SOCKADDR_INET
            {
                si_family = AF_INET,
                sin_port = 0,
                Ipv4 = IN_ADDR.FromIPAddress(ip),
                sin_zero1 = 0,
                sin_zero2 = 0
            };
        }

        public static SOCKADDR_INET CreateIPv6(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes.Length != 16)
                throw new ArgumentException("Only IPv6 addresses are supported.", nameof(ip));

            return new SOCKADDR_INET
            {
                si_family = AF_INET6,
                sin_port = 0,
                sin6_flowinfo = 0,
                Ipv6_0 = bytes[0],
                Ipv6_1 = bytes[1],
                Ipv6_2 = bytes[2],
                Ipv6_3 = bytes[3],
                Ipv6_4 = bytes[4],
                Ipv6_5 = bytes[5],
                Ipv6_6 = bytes[6],
                Ipv6_7 = bytes[7],
                Ipv6_8 = bytes[8],
                Ipv6_9 = bytes[9],
                Ipv6_10 = bytes[10],
                Ipv6_11 = bytes[11],
                Ipv6_12 = bytes[12],
                Ipv6_13 = bytes[13],
                Ipv6_14 = bytes[14],
                Ipv6_15 = bytes[15],
                sin6_scope_id = (uint)(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal ? ip.ScopeId : 0)
            };
        }

        public static SOCKADDR_INET Create(IPAddress ip)
        {
            return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? CreateIPv6(ip)
                : CreateIPv4(ip);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IP_ADDRESS_PREFIX
    {
        public SOCKADDR_INET Prefix;
        public byte PrefixLength;
        private readonly byte _pad1;
        private readonly byte _pad2;
        private readonly byte _pad3;

        public IP_ADDRESS_PREFIX(IPAddress ip, byte prefixLength)
        {
            Prefix = SOCKADDR_INET.Create(ip);
            PrefixLength = prefixLength;
            _pad1 = _pad2 = _pad3 = 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_IPFORWARD_ROW2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public IP_ADDRESS_PREFIX DestinationPrefix;
        public SOCKADDR_INET NextHop;
        public byte SitePrefixLength;
        private readonly byte _pad1;
        private readonly byte _pad2;
        private readonly byte _pad3;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public uint Protocol;
        [MarshalAs(UnmanagedType.I1)]
        public bool Loopback;
        [MarshalAs(UnmanagedType.I1)]
        public bool AutoconfigureAddress;
        [MarshalAs(UnmanagedType.I1)]
        public bool Publish;
        [MarshalAs(UnmanagedType.I1)]
        public bool Immortal;
        public uint Age;
        public uint Origin;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern void InitializeIpForwardEntry(out MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint CreateIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint DeleteIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint GetBestRoute2(
        IntPtr interfaceLuid,
        uint interfaceIndex,
        IntPtr sourceAddress,
        ref SOCKADDR_INET destinationAddress,
        uint addressSortOptions,
        out MIB_IPFORWARD_ROW2 bestRoute,
        out SOCKADDR_INET bestSourceAddress);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern void FreeMibTable(IntPtr memory);

    /// <summary>
    /// Explicit-layout Win32 MIB_IPINTERFACE_ROW (168 bytes on Windows x64/x86)
    /// exposing the fields needed to read true Windows InterfaceMetric via GetIpInterfaceEntry.
    /// </summary>
    [StructLayout(LayoutKind.Explicit, Size = 168)]
    public struct MIB_IPINTERFACE_ROW
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong InterfaceLuid;
        [FieldOffset(16)] public uint InterfaceIndex;
        [FieldOffset(148)] public uint Metric;
        [FieldOffset(152)] public uint NlMtu;
        [FieldOffset(156)] [MarshalAs(UnmanagedType.I1)] public bool Connected;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern void InitializeIpInterfaceEntry(out MIB_IPINTERFACE_ROW row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint GetIpInterfaceEntry(ref MIB_IPINTERFACE_ROW row);

    /// <summary>
    /// Queries Windows' true interface metric (MIB_IPINTERFACE_ROW.Metric) for a given interface index.
    /// Windows computes total effective route metric as InterfaceMetric + RouteMetric.
    /// </summary>
    public static bool TryGetInterfaceMetric(uint interfaceIndex, out uint metric, ushort family = AF_INET)
    {
        metric = 0;
        if (!OperatingSystem.IsWindows() || interfaceIndex == 0)
            return false;

        try
        {
            InitializeIpInterfaceEntry(out var row);
            row.Family = family;
            row.InterfaceIndex = interfaceIndex;
            if (GetIpInterfaceEntry(ref row) == ERROR_SUCCESS)
            {
                metric = row.Metric;
                return true;
            }
        }
        catch
        {
            // Fall back cleanly if OS call fails
        }

        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_IPFORWARD_TABLE2_HEADER
    {
        public uint NumEntries;
        public MIB_IPFORWARD_ROW2 FirstRow;
    }

    /// <summary>
    /// Managed snapshot of a live Windows kernel routing table entry returned by iphlpapi.dll.
    /// </summary>
    public sealed record KernelRouteInfo(
        IPAddress Destination,
        int PrefixLength,
        IPAddress NextHop,
        uint InterfaceIndex,
        uint Metric,
        IPAddress? BestSourceAddress = null
    );

    /// <summary>
    /// Converts a SOCKADDR_INET union back to a managed IPAddress (IPv4 or IPv6).
    /// </summary>
    public static IPAddress? SockAddrToIPAddress(SOCKADDR_INET addr)
    {
        if (addr.si_family == AF_INET)
        {
            return addr.Ipv4.ToIPAddress();
        }
        if (addr.si_family == AF_INET6)
        {
            var bytes = new byte[]
            {
                addr.Ipv6_0, addr.Ipv6_1, addr.Ipv6_2, addr.Ipv6_3,
                addr.Ipv6_4, addr.Ipv6_5, addr.Ipv6_6, addr.Ipv6_7,
                addr.Ipv6_8, addr.Ipv6_9, addr.Ipv6_10, addr.Ipv6_11,
                addr.Ipv6_12, addr.Ipv6_13, addr.Ipv6_14, addr.Ipv6_15
            };
            return new IPAddress(bytes);
        }
        return null;
    }

    /// <summary>
    /// Queries the Windows kernel via GetBestRoute2 for the exact route that packets to
    /// <paramref name="destination"/> will take right now.
    /// </summary>
    public static bool TryGetBestRoute(IPAddress destination, out KernelRouteInfo? route)
    {
        route = null;
        if (!OperatingSystem.IsWindows() || destination == null)
            return false;

        try
        {
            var destSock = SOCKADDR_INET.Create(destination);
            var status = GetBestRoute2(
                IntPtr.Zero,
                0,
                IntPtr.Zero,
                ref destSock,
                0,
                out var bestRow,
                out var bestSrc);

            if (status != ERROR_SUCCESS)
                return false;

            var destIp = SockAddrToIPAddress(bestRow.DestinationPrefix.Prefix) ??
                         (destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
            var nextHop = SockAddrToIPAddress(bestRow.NextHop) ??
                          (destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
            var srcIp = SockAddrToIPAddress(bestSrc);

            route = new KernelRouteInfo(
                destIp,
                bestRow.DestinationPrefix.PrefixLength,
                nextHop,
                bestRow.InterfaceIndex,
                bestRow.Metric,
                srcIp);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Enumerates live Windows kernel routes for the requested address family (AF_INET or AF_INET6)
    /// via GetIpForwardTable2. Sub-millisecond with zero external processes.
    /// </summary>
    public static List<KernelRouteInfo> GetKernelRoutes(ushort family = AF_INET)
    {
        var results = new List<KernelRouteInfo>();
        if (!OperatingSystem.IsWindows())
            return results;

        IntPtr tablePtr = IntPtr.Zero;
        try
        {
            var status = GetIpForwardTable2(family, out tablePtr);
            if (status != ERROR_SUCCESS || tablePtr == IntPtr.Zero)
                return results;

            uint count = (uint)Marshal.ReadInt32(tablePtr);
            int rowOffset = Marshal.OffsetOf<MIB_IPFORWARD_TABLE2_HEADER>(nameof(MIB_IPFORWARD_TABLE2_HEADER.FirstRow)).ToInt32();
            int rowSize = Marshal.SizeOf<MIB_IPFORWARD_ROW2>();

            for (uint i = 0; i < count; i++)
            {
                IntPtr rowPtr = IntPtr.Add(tablePtr, rowOffset + (int)(i * rowSize));
                var row = Marshal.PtrToStructure<MIB_IPFORWARD_ROW2>(rowPtr);

                var destIp = SockAddrToIPAddress(row.DestinationPrefix.Prefix);
                var nextHop = SockAddrToIPAddress(row.NextHop);
                if (destIp == null || nextHop == null)
                    continue;

                results.Add(new KernelRouteInfo(
                    destIp,
                    row.DestinationPrefix.PrefixLength,
                    nextHop,
                    row.InterfaceIndex,
                    row.Metric));
            }
        }
        catch
        {
            // Return whatever was collected safely
        }
        finally
        {
            if (tablePtr != IntPtr.Zero)
            {
                try { FreeMibTable(tablePtr); } catch { }
            }
        }

        return results;
    }

    /// <summary>
    /// Checks whether a specific destination/prefix route (and optionally gateway/interface)
    /// actually exists in the live Windows kernel routing table.
    /// </summary>
    public static bool HasExactKernelRoute(
        IPAddress destination,
        int prefixLength,
        IPAddress? expectedGateway = null,
        uint? expectedInterfaceIndex = null)
    {
        if (!OperatingSystem.IsWindows() || destination == null)
            return false;

        // Fast path for /32 IPv4 host routes: GetBestRoute2 is O(1) in kernel
        if (destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && prefixLength == 32)
        {
            if (TryGetBestRoute(destination, out var best) && best != null)
            {
                if (best.PrefixLength == 32 &&
                    best.Destination.Equals(destination) &&
                    (expectedGateway == null || best.NextHop.Equals(expectedGateway)) &&
                    (!expectedInterfaceIndex.HasValue || expectedInterfaceIndex.Value == 0 || best.InterfaceIndex == expectedInterfaceIndex.Value))
                {
                    return true;
                }
            }
            return false;
        }

        var family = destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? AF_INET6 : AF_INET;
        var table = GetKernelRoutes(family);
        foreach (var row in table)
        {
            if (row.PrefixLength == prefixLength &&
                row.Destination.Equals(destination) &&
                (expectedGateway == null || row.NextHop.Equals(expectedGateway)) &&
                (!expectedInterfaceIndex.HasValue || expectedInterfaceIndex.Value == 0 || row.InterfaceIndex == expectedInterfaceIndex.Value))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Adds or updates a route using Win32 CreateIpForwardEntry2, returning the Win32 error code.
    /// Code 0 (NO_ERROR) and 5010 (ERROR_OBJECT_ALREADY_EXISTS) are considered successful.
    /// </summary>
    public static uint CreateIpForwardEntryNative(
        IPAddress destination,
        int prefixLength,
        IPAddress gateway,
        uint interfaceIndex,
        uint metric = 1)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = interfaceIndex;
        row.DestinationPrefix = new IP_ADDRESS_PREFIX(destination, (byte)prefixLength);
        row.NextHop = SOCKADDR_INET.Create(gateway);
        row.Metric = metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.SitePrefixLength = 0;

        return CreateIpForwardEntry2(ref row);
    }

    /// <summary>
    /// Deletes a route using Win32 DeleteIpForwardEntry2, returning the Win32 error code.
    /// Code 0 (NO_ERROR) and 1168 (ERROR_NOT_FOUND) are considered successful.
    /// </summary>
    public static uint DeleteIpForwardEntryNative(
        IPAddress destination,
        int prefixLength,
        IPAddress gateway,
        uint interfaceIndex)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = interfaceIndex;
        row.DestinationPrefix = new IP_ADDRESS_PREFIX(destination, (byte)prefixLength);
        row.NextHop = SOCKADDR_INET.Create(gateway);
        row.SitePrefixLength = 0;

        return DeleteIpForwardEntry2(ref row);
    }

    /// <summary>
    /// Resilient route addition: attempts high-performance P/Invoke first,
    /// falling back to route.exe ADD (IPv4) or netsh (IPv6) if unexpected errors occur.
    /// </summary>
    public static bool AddRoute(
        IPAddress destination,
        int prefixLength,
        IPAddress gateway,
        uint? interfaceIndex = null,
        uint metric = 1)
    {
        if (destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var ifIdx = interfaceIndex.HasValue && interfaceIndex.Value > 0 ? interfaceIndex.Value : GetLoopbackInterfaceIndex();
            try
            {
                var status = CreateIpForwardEntryNative(destination, prefixLength, gateway, ifIdx, metric);
                if (status == ERROR_SUCCESS || status == ERROR_OBJECT_ALREADY_EXISTS)
                {
                    return true;
                }
            }
            catch
            {
                // Fall through to netsh
            }

            return AddRouteViaNetshIpv6(destination, prefixLength, gateway, ifIdx, metric);
        }

        if (interfaceIndex.HasValue && interfaceIndex.Value > 0)
        {
            try
            {
                var status = CreateIpForwardEntryNative(destination, prefixLength, gateway, interfaceIndex.Value, metric);
                if (status == ERROR_SUCCESS || status == ERROR_OBJECT_ALREADY_EXISTS)
                {
                    return true;
                }
            }
            catch
            {
                // Fall through to route.exe fallback
            }
        }

        // Resilient fallback to route.exe ADD
        var netmask = PrefixLengthToSubnetMask(prefixLength);
        return AddRouteViaRouteExe(destination, netmask, gateway, interfaceIndex, metric);
    }

    /// <summary>
    /// Resilient route deletion: attempts P/Invoke first, falling back to route.exe DELETE (IPv4) or netsh (IPv6).
    /// </summary>
    public static bool DeleteRoute(
        IPAddress destination,
        int prefixLength,
        IPAddress? gateway = null,
        uint? interfaceIndex = null)
    {
        if (destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var ifIdx = interfaceIndex.HasValue && interfaceIndex.Value > 0 ? interfaceIndex.Value : GetLoopbackInterfaceIndex();
            var gw = gateway ?? IPAddress.IPv6Loopback;
            try
            {
                var status = DeleteIpForwardEntryNative(destination, prefixLength, gw, ifIdx);
                if (status == ERROR_SUCCESS || status == ERROR_NOT_FOUND)
                {
                    return true;
                }
            }
            catch
            {
                // Fall through to netsh
            }

            return DeleteRouteViaNetshIpv6(destination, prefixLength, gw, ifIdx);
        }

        if (interfaceIndex.HasValue && interfaceIndex.Value > 0 && gateway != null)
        {
            try
            {
                var status = DeleteIpForwardEntryNative(destination, prefixLength, gateway, interfaceIndex.Value);
                if (status == ERROR_SUCCESS || status == ERROR_NOT_FOUND)
                {
                    return true;
                }
            }
            catch
            {
                // Fall through to route.exe fallback
            }
        }

        var netmask = prefixLength >= 0 && prefixLength <= 32 ? PrefixLengthToSubnetMask(prefixLength) : null;
        return DeleteRouteViaRouteExe(destination, netmask, gateway, interfaceIndex);
    }

    /// <summary>
    /// Executes 'route.exe ADD [dest] MASK [mask] [gw] METRIC [metric] IF [ifIndex]'
    /// with hidden console window.
    /// </summary>
    public static bool AddRouteViaRouteExe(
        IPAddress destination,
        IPAddress netmask,
        IPAddress gateway,
        uint? interfaceIndex = null,
        uint metric = 1,
        int timeoutMs = 3000)
    {
        var args = $"ADD {destination} MASK {netmask} {gateway} METRIC {metric}";
        if (interfaceIndex.HasValue && interfaceIndex.Value > 0)
        {
            args += $" IF {interfaceIndex.Value}";
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "route.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return false;

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return false;
            }

            Task.WaitAll(stdoutTask, stderrTask);
            var stdout = stdoutTask.Result;
            var stderr = stderrTask.Result;

            var combined = (stdout + " " + stderr).ToLowerInvariant();
            return proc.ExitCode == 0 || combined.Contains("already exists") || combined.Contains("ok");
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Executes 'route.exe DELETE [dest] MASK [mask] [gw] IF [ifIndex]' with hidden console window.
    /// Supports subnet routes, specific gateways, and interfaces.
    /// </summary>
    public static bool DeleteRouteViaRouteExe(
        IPAddress destination,
        IPAddress? netmask = null,
        IPAddress? gateway = null,
        uint? interfaceIndex = null,
        int timeoutMs = 3000)
    {
        var args = $"DELETE {destination}";
        if (netmask != null)
        {
            args += $" MASK {netmask}";
        }
        if (gateway != null)
        {
            args += $" {gateway}";
        }
        if (interfaceIndex.HasValue && interfaceIndex.Value > 0)
        {
            args += $" IF {interfaceIndex.Value}";
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "route.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return false;

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return false;
            }

            Task.WaitAll(stdoutTask, stderrTask);
            var stdout = stdoutTask.Result;
            var stderr = stderrTask.Result;

            var combined = (stdout + " " + stderr).ToLowerInvariant();
            return proc.ExitCode == 0 || combined.Contains("not found") || combined.Contains("ok");
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Executes 'netsh.exe interface ipv6 add route prefix=[dest]/[prefixLen] interface=[ifIndex] metric=[metric] store=active'
    /// with hidden console window.
    /// </summary>
    public static bool AddRouteViaNetshIpv6(
        IPAddress destination,
        int prefixLength,
        IPAddress gateway,
        uint? interfaceIndex = null,
        uint metric = 1,
        int timeoutMs = 3000)
    {
        var ifIdx = interfaceIndex.HasValue && interfaceIndex.Value > 0 ? interfaceIndex.Value : GetLoopbackInterfaceIndex();
        var args = $"interface ipv6 add route prefix={destination}/{prefixLength} interface={ifIdx} metric={metric} store=active";

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return false;

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return false;
            }

            Task.WaitAll(stdoutTask, stderrTask);
            var stdout = stdoutTask.Result;
            var stderr = stderrTask.Result;

            var combined = (stdout + " " + stderr).ToLowerInvariant();
            return proc.ExitCode == 0 || combined.Contains("already exists") || combined.Contains("ok");
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Executes 'netsh.exe interface ipv6 delete route prefix=[dest]/[prefixLen] interface=[ifIndex] store=active'
    /// with hidden console window.
    /// </summary>
    public static bool DeleteRouteViaNetshIpv6(
        IPAddress destination,
        int prefixLength,
        IPAddress? gateway = null,
        uint? interfaceIndex = null,
        int timeoutMs = 3000)
    {
        var ifIdx = interfaceIndex.HasValue && interfaceIndex.Value > 0 ? interfaceIndex.Value : GetLoopbackInterfaceIndex();
        var args = $"interface ipv6 delete route prefix={destination}/{prefixLength} interface={ifIdx} store=active";

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return false;

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return false;
            }

            Task.WaitAll(stdoutTask, stderrTask);
            var stdout = stdoutTask.Result;
            var stderr = stderrTask.Result;

            var combined = (stdout + " " + stderr).ToLowerInvariant();
            return proc.ExitCode == 0 || combined.Contains("not found") || combined.Contains("cannot find") || combined.Contains("ok");
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Converts a CIDR prefix length (0..32) to an IPv4 subnet mask.
    /// </summary>
    public static IPAddress PrefixLengthToSubnetMask(int prefixLength)
    {
        if (prefixLength < 0 || prefixLength > 32)
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "Prefix length must be between 0 and 32.");

        if (prefixLength == 0)
            return IPAddress.Any;

        var maskVal = 0xFFFFFFFFu << (32 - prefixLength);
        var bytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder((int)maskVal));
        return new IPAddress(bytes);
    }

    /// <summary>
    /// Converts an IPv4 subnet mask to CIDR prefix length.
    /// </summary>
    public static int SubnetMaskToPrefixLength(IPAddress mask)
    {
        var bytes = mask.GetAddressBytes();
        if (bytes.Length != 4)
            throw new ArgumentException("Only IPv4 netmasks are supported.", nameof(mask));

        var uintVal = (uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(bytes, 0));
        var bits = 0;
        while ((uintVal & 0x80000000u) != 0)
        {
            bits++;
            uintVal <<= 1;
        }

        if (uintVal != 0)
            throw new ArgumentException($"Invalid non-contiguous subnet mask: {mask}", nameof(mask));

        return bits;
    }

    /// <summary>
    /// Parses a CIDR string (e.g. "192.168.1.0/24" or "10.0.0.1") into network address, prefix length, and netmask.
    /// </summary>
    public static bool TryParseCidr(
        string cidr,
        out IPAddress networkAddress,
        out int prefixLength,
        out IPAddress netmask)
    {
        networkAddress = IPAddress.None;
        prefixLength = 32;
        netmask = IPAddress.Broadcast;

        if (string.IsNullOrWhiteSpace(cidr))
            return false;

        var parts = cidr.Trim().Split('/');
        if (!IPAddress.TryParse(parts[0].Trim(), out var parsedIp) ||
            parsedIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        if (parts.Length == 1)
        {
            prefixLength = 32;
        }
        else if (parts.Length == 2)
        {
            if (!int.TryParse(parts[1].Trim(), out prefixLength) || prefixLength < 0 || prefixLength > 32)
            {
                return false;
            }
        }
        else
        {
            return false;
        }

        netmask = PrefixLengthToSubnetMask(prefixLength);

        // Compute base network address: ip & mask
        var ipBytes = parsedIp.GetAddressBytes();
        var maskBytes = netmask.GetAddressBytes();
        var netBytes = new byte[4];
        for (var i = 0; i < 4; i++)
        {
            netBytes[i] = (byte)(ipBytes[i] & maskBytes[i]);
        }

        networkAddress = new IPAddress(netBytes);
        return true;
    }

    /// <summary>
    /// Parses an IPv6 CIDR string (e.g. "2000::/3" or "2001:db8::1/64" or "::1") into network address and prefix length.
    /// </summary>
    public static bool TryParseIpv6Cidr(
        string cidr,
        out IPAddress networkAddress,
        out int prefixLength)
    {
        networkAddress = IPAddress.IPv6None;
        prefixLength = 128;

        if (string.IsNullOrWhiteSpace(cidr))
            return false;

        var parts = cidr.Trim().Split('/');
        if (!IPAddress.TryParse(parts[0].Trim(), out var parsedIp) ||
            parsedIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return false;
        }

        if (parts.Length == 1)
        {
            prefixLength = 128;
        }
        else if (parts.Length == 2)
        {
            if (!int.TryParse(parts[1].Trim(), out prefixLength) || prefixLength < 0 || prefixLength > 128)
            {
                return false;
            }
        }
        else
        {
            return false;
        }

        var ipBytes = parsedIp.GetAddressBytes();
        var fullBytes = prefixLength / 8;
        var remBits = prefixLength % 8;
        var netBytes = new byte[16];

        for (var i = 0; i < fullBytes && i < 16; i++)
        {
            netBytes[i] = ipBytes[i];
        }

        if (remBits > 0 && fullBytes < 16)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            netBytes[fullBytes] = (byte)(ipBytes[fullBytes] & mask);
        }

        networkAddress = new IPAddress(netBytes);
        return true;
    }

    /// <summary>
    /// Checks if an IPv4 address is in private ranges (RFC 1918), loopback, link-local, multicast, or broadcast.
    /// </summary>
    public static bool IsPrivateOrLoopback(IPAddress ip)
    {
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return false;

        var bytes = ip.GetAddressBytes();
        // 127.0.0.0/8 (Loopback)
        if (bytes[0] == 127) return true;

        // 10.0.0.0/8 (RFC 1918)
        if (bytes[0] == 10) return true;

        // 172.16.0.0/12 (RFC 1918)
        if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;

        // 192.168.0.0/16 (RFC 1918)
        if (bytes[0] == 192 && bytes[1] == 168) return true;

        // 169.254.0.0/16 (Link-local)
        if (bytes[0] == 169 && bytes[1] == 254) return true;

        // 0.0.0.0/8 (Current network)
        if (bytes[0] == 0) return true;

        // 224.0.0.0/4 (Multicast 224.0.0.0 - 239.255.255.255) and 240.0.0.0/4 (Reserved / Broadcast)
        if (bytes[0] >= 224) return true;

        return false;
    }

    /// <summary>
    /// Detects the interface index of the local IPv6 loopback adapter.
    /// Falls back to 1u if not detected.
    /// </summary>
    public static uint GetLoopbackInterfaceIndex()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    var ipProps = nic.GetIPProperties();
                    var v6Props = ipProps.GetIPv6Properties();
                    if (v6Props != null && v6Props.Index > 0)
                    {
                        return (uint)v6Props.Index;
                    }
                }
            }
        }
        catch
        {
            // Fall back to standard Windows loopback pseudo-interface index
        }

        return 1u;
    }
}
