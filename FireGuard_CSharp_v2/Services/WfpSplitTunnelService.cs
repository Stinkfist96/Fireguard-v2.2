using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace FireGuard.Services;

/// <summary>
/// Pure binary wire protocol matching mullvad/win-split-tunnel (x64, v1.3.0.0).
/// Exact struct alignment and IOCTL codes verified against src/defs/{ioctl,config,process,sublayer,state}.h.
/// </summary>
public static class WfpSplitTunnelProtocol
{
    public const string DeviceSymbolicPath = @"\\.\MULLVADSPLITTUNNEL";
    public const string DriverFileName = "mullvad-split-tunnel.sys";
    public const string FireGuardServiceName = "FireGuardSplitTunnel";

    /// <summary>
    /// Verified SHA-256 of the official WHQL-signed mullvad-split-tunnel.sys (v1.3.0.0, 98,400 bytes).
    /// </summary>
    public const string ExpectedDriverSha256 = "10CF25BBCFE51FD663A1FEC88A98E9B858F3A579589BB2EC496B66E4FDD1B201";

    /// <summary>
    /// FireGuard-exclusive WFP sublayer GUIDs (distinct from Mullvad and AmneziaVPN to prevent 0x80320009 collisions, BP-3).
    /// </summary>
    public static readonly Guid FireGuardBaselineSublayerGuid = new("A7B93E14-6D2C-4F81-9E5A-3B8C2F1D0E41");
    public static readonly Guid FireGuardDnsSublayerGuid      = new("B8C04F25-7E3D-4092-AF6B-4C9D302E1F52");

    private const uint ST_DEVICE_TYPE = 0x8000;
    private const uint METHOD_BUFFERED = 0;
    private const uint METHOD_NEITHER = 3;
    private const uint FILE_ANY_ACCESS = 0;

    private static uint CtlCode(uint deviceType, uint function, uint method, uint access) =>
        (deviceType << 16) | (access << 14) | (function << 2) | method;

    public static readonly uint IOCTL_ST_INITIALIZE          = CtlCode(ST_DEVICE_TYPE, 1,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_DEQUEUE_EVENT       = CtlCode(ST_DEVICE_TYPE, 2,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_REGISTER_PROCESSES  = CtlCode(ST_DEVICE_TYPE, 3,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_REGISTER_IP_ADDRESSES = CtlCode(ST_DEVICE_TYPE, 4, METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_GET_IP_ADDRESSES    = CtlCode(ST_DEVICE_TYPE, 5,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_SET_CONFIGURATION   = CtlCode(ST_DEVICE_TYPE, 6,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_GET_CONFIGURATION   = CtlCode(ST_DEVICE_TYPE, 7,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_CLEAR_CONFIGURATION = CtlCode(ST_DEVICE_TYPE, 8,  METHOD_NEITHER,  FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_GET_STATE           = CtlCode(ST_DEVICE_TYPE, 9,  METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_QUERY_PROCESS       = CtlCode(ST_DEVICE_TYPE, 10, METHOD_BUFFERED, FILE_ANY_ACCESS);
    public static readonly uint IOCTL_ST_RESET               = CtlCode(ST_DEVICE_TYPE, 11, METHOD_NEITHER,  FILE_ANY_ACCESS);

    // x64 struct sizes verified against MSVC C++ layout
    public const int ConfigHeaderSize = 16;   // SIZE_T NumEntries (8) + SIZE_T TotalLength (8)
    public const int ConfigEntrySize = 16;    // SIZE_T ImageNameOffset (8) + USHORT ImageNameLength (2) + 6 pad
    public const int ProcessHeaderSize = 16;  // SIZE_T NumEntries (8) + SIZE_T TotalLength (8)
    public const int ProcessEntrySize = 32;   // HANDLE Pid (8) + HANDLE ParentPid (8) + SIZE_T Offset (8) + USHORT Len (2) + 6 pad
    public const int IpAddressesSize = 40;    // IN_ADDR TunnelV4 (4) + IN_ADDR InternetV4 (4) + IN6_ADDR TunnelV6 (16) + IN6_ADDR InternetV6 (16)
    public const int SublayerGuidsSize = 32;  // GUID Baseline (16) + GUID Dns (16)

    /// <summary>
    /// Serializes ST_SUBLAYER_GUIDS (32 bytes) for IOCTL_ST_INITIALIZE.
    /// </summary>
    public static byte[] BuildInitializeBuffer(Guid baselineSublayer, Guid dnsSublayer)
    {
        var buf = new byte[SublayerGuidsSize];
        baselineSublayer.TryWriteBytes(buf.AsSpan(0, 16));
        dnsSublayer.TryWriteBytes(buf.AsSpan(16, 16));
        return buf;
    }

    /// <summary>
    /// Serializes ST_IP_ADDRESSES (40 bytes) for IOCTL_ST_REGISTER_IP_ADDRESSES.
    /// Null addresses are encoded as all zeros (INADDR_ANY / in6addr_any).
    /// </summary>
    public static byte[] BuildIpAddressesBuffer(SplitTunnelIpConfig config)
    {
        var buf = new byte[IpAddressesSize];

        if (config.TunnelIpv4 != null && config.TunnelIpv4.AddressFamily == AddressFamily.InterNetwork)
        {
            config.TunnelIpv4.GetAddressBytes().CopyTo(buf, 0);
        }

        if (config.InternetIpv4 != null && config.InternetIpv4.AddressFamily == AddressFamily.InterNetwork)
        {
            config.InternetIpv4.GetAddressBytes().CopyTo(buf, 4);
        }

        if (config.TunnelIpv6 != null && config.TunnelIpv6.AddressFamily == AddressFamily.InterNetworkV6)
        {
            config.TunnelIpv6.GetAddressBytes().CopyTo(buf, 8);
        }

        if (config.InternetIpv6 != null && config.InternetIpv6.AddressFamily == AddressFamily.InterNetworkV6)
        {
            config.InternetIpv6.GetAddressBytes().CopyTo(buf, 24);
        }

        return buf;
    }

    /// <summary>
    /// Serializes ST_CONFIGURATION_HEADER + ST_CONFIGURATION_ENTRY[] + UTF-16LE non-null-terminated NT device paths.
    /// Throws if list is empty (kernel ValidateUserBufferConfiguration & SetConfigurationPrepare reject NumEntries == 0, BP-6).
    /// </summary>
    public static byte[] BuildConfigurationBuffer(IReadOnlyList<string> ntDevicePaths)
    {
        ArgumentNullException.ThrowIfNull(ntDevicePaths);
        var clean = ntDevicePaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (clean.Count == 0)
            throw new ArgumentException("Configuration requires at least one NT device path; use IOCTL_ST_CLEAR_CONFIGURATION for empty sets.", nameof(ntDevicePaths));

        var encodedStrings = new List<byte[]>(clean.Count);
        long totalStringBytes = 0;
        foreach (var path in clean)
        {
            var bytes = Encoding.Unicode.GetBytes(path);
            if (bytes.Length > ushort.MaxValue)
                throw new ArgumentException($"NT device path exceeds USHORT length limit: {path}");
            encodedStrings.Add(bytes);
            totalStringBytes += bytes.Length;
        }

        long entriesBytes = (long)clean.Count * ConfigEntrySize;
        long totalLength = ConfigHeaderSize + entriesBytes + totalStringBytes;
        var buf = new byte[totalLength];

        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0, 8), (ulong)clean.Count);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8, 8), (ulong)totalLength);

        int entryOffset = ConfigHeaderSize;
        int stringBaseOffset = ConfigHeaderSize + (int)entriesBytes;
        ulong relStringOffset = 0;

        for (int i = 0; i < clean.Count; i++)
        {
            var strBytes = encodedStrings[i];
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(entryOffset, 8), relStringOffset);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(entryOffset + 8, 2), (ushort)strBytes.Length);
            // Remaining 6 bytes stay zero-initialized (x64 struct padding)

            Buffer.BlockCopy(strBytes, 0, buf, stringBaseOffset + (int)relStringOffset, strBytes.Length);

            entryOffset += ConfigEntrySize;
            relStringOffset += (ulong)strBytes.Length;
        }

        return buf;
    }

    /// <summary>
    /// Serializes ST_PROCESS_DISCOVERY_HEADER + ST_PROCESS_DISCOVERY_ENTRY[] + UTF-16LE NT device paths
    /// for IOCTL_ST_REGISTER_PROCESSES.
    /// Satisfies kernel ValidateUserBufferProcesses (buffer must contain at least 1 byte of string data).
    /// </summary>
    public static byte[] BuildProcessRegistrationBuffer(IReadOnlyList<ProcessSnapshotEntry> processes)
    {
        ArgumentNullException.ThrowIfNull(processes);

        var filtered = new List<(uint Pid, uint ParentPid, byte[] NameBytes)>(processes.Count);
        long totalStringBytes = 0;

        foreach (var p in processes)
        {
            if (p.ProcessId == 0)
                continue;

            var nameBytes = string.IsNullOrEmpty(p.NtDevicePath)
                ? Array.Empty<byte>()
                : Encoding.Unicode.GetBytes(p.NtDevicePath);

            if (nameBytes.Length > ushort.MaxValue)
                continue;

            filtered.Add((p.ProcessId, p.ParentProcessId, nameBytes));
            totalStringBytes += nameBytes.Length;
        }

        // Kernel ValidateUserBufferProcesses checks `stringBuffer >= bufferEnd`, requiring >= 1 byte in string section
        if (totalStringBytes == 0)
        {
            totalStringBytes = 2;
        }

        long entriesBytes = (long)filtered.Count * ProcessEntrySize;
        long totalLength = ProcessHeaderSize + entriesBytes + totalStringBytes;
        var buf = new byte[totalLength];

        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0, 8), (ulong)filtered.Count);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8, 8), (ulong)totalLength);

        int entryOffset = ProcessHeaderSize;
        int stringBaseOffset = ProcessHeaderSize + (int)entriesBytes;
        ulong relStringOffset = 0;

        foreach (var (pid, parentPid, nameBytes) in filtered)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(entryOffset, 8), pid);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(entryOffset + 8, 8), parentPid);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(entryOffset + 16, 8), nameBytes.Length > 0 ? relStringOffset : 0UL);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(entryOffset + 24, 2), (ushort)nameBytes.Length);

            if (nameBytes.Length > 0)
            {
                Buffer.BlockCopy(nameBytes, 0, buf, stringBaseOffset + (int)relStringOffset, nameBytes.Length);
                relStringOffset += (ulong)nameBytes.Length;
            }

            entryOffset += ProcessEntrySize;
        }

        return buf;
    }

    /// <summary>
    /// Computes the sanitized IP config safe for mullvad-split-tunnel's DetermineSplittingMode() (BP-9).
    /// - If BlockIpv6Leak is true, zeroes both IPv6 addresses to force clean IPv4-only MODE_2 (avoids 2000::/3 stalls).
    /// - If TunnelIpv4 is present but InternetIpv4 is absent (e.g. Wi-Fi drop), returns Empty (all zeros)
    ///   so the driver cleanly transitions ENGAGED -> READY instead of failing with STATUS_INVALID_DISPOSITION.
    /// </summary>
    public static SplitTunnelIpConfig SanitizeIpConfigForDriver(
        IPAddress? tunnelIpv4,
        IPAddress? internetIpv4,
        IPAddress? tunnelIpv6,
        IPAddress? internetIpv6,
        bool blockIpv6Leak)
    {
        var t4 = tunnelIpv4?.AddressFamily == AddressFamily.InterNetwork && !tunnelIpv4.Equals(IPAddress.Any) ? tunnelIpv4 : null;
        var i4 = internetIpv4?.AddressFamily == AddressFamily.InterNetwork && !internetIpv4.Equals(IPAddress.Any) ? internetIpv4 : null;

        IPAddress? t6 = null;
        IPAddress? i6 = null;
        if (!blockIpv6Leak)
        {
            t6 = tunnelIpv6?.AddressFamily == AddressFamily.InterNetworkV6 && !tunnelIpv6.Equals(IPAddress.IPv6Any) ? tunnelIpv6 : null;
            i6 = internetIpv6?.AddressFamily == AddressFamily.InterNetworkV6 && !internetIpv6.Equals(IPAddress.IPv6Any) ? internetIpv6 : null;
        }

        // BP-9: mode.cpp has no mode for (i4=0, t4=1, i6=0, t6=0) -> disengage cleanly with Empty
        if (t4 != null && i4 == null && t6 == null && i6 == null)
        {
            return SplitTunnelIpConfig.Empty;
        }

        // No tunnel IP at all -> driver should be disengaged (READY)
        if (t4 == null && t6 == null)
        {
            return SplitTunnelIpConfig.Empty;
        }

        return new SplitTunnelIpConfig(t4, i4, t6, i6);
    }
}

/// <summary>
/// Production Windows kernel driver backend using overlapped IOCTLs (BP-4),
/// FireGuard-owned persistent WFP sublayers (BP-3), secure Program Files extraction + SHA-256 verification (BP-13),
/// and safe state-checked teardown without risky driver unload BSODs (BP-2).
/// </summary>
public sealed class NativeWfpSplitTunnelBackend : IAppBypassDriverBackend
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    private const int ERROR_IO_PENDING = 997;
    private const int ERROR_ACCESS_DENIED = 5;

    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_ALL_ACCESS = 0xF01FF;
    private const uint SERVICE_RUNNING = 0x00000004;
    private const uint SERVICE_START_PENDING = 0x00000002;
    private const uint SERVICE_KERNEL_DRIVER = 0x00000001;
    private const uint SERVICE_DEMAND_START = 0x00000003;
    private const uint SERVICE_ERROR_NORMAL = 0x00000001;
    private const int ERROR_SERVICE_ALREADY_RUNNING = 1056;
    private const int ERROR_SERVICE_EXISTS = 1073;

    private const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;

    private static readonly string[] KnownConflictingServices =
    {
        "mullvad-split-tunnel",
        "MullvadVPN",
        "AmneziaVPNSplitTunnel"
    };

    private SafeFileHandle? _deviceHandle;
    private Guid? _registeredBaselineSublayer;
    private Guid? _registeredDnsSublayer;
    private bool _disposed;

    #region Win32 P/Invoke

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        byte[]? lpInBuffer,
        uint nInBufferSize,
        byte[]? lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        ref NativeOverlapped lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetOverlappedResult(
        SafeFileHandle hFile,
        ref NativeOverlapped lpOverlapped,
        out uint lpNumberOfBytesTransferred,
        bool bWait);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateServiceW(
        IntPtr hSCManager,
        string lpServiceName,
        string lpDisplayName,
        uint dwDesiredAccess,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string lpBinaryPathName,
        string? lpLoadOrderGroup,
        IntPtr lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ChangeServiceConfigW(
        IntPtr hService,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string lpBinaryPathName,
        string? lpLoadOrderGroup,
        IntPtr lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword,
        string? lpDisplayName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool StartServiceW(IntPtr hService, uint dwNumServiceArgs, IntPtr lpServiceArgVectors);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FWPM_DISPLAY_DATA0
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string name;
        [MarshalAs(UnmanagedType.LPWStr)] public string description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    #endregion

    /// <summary>
    /// BP-13: Extracts embedded WHQL-signed mullvad-split-tunnel.sys EXCLUSIVELY into
    /// %ProgramFiles%\FireGuard\driver\ (Admin/SYSTEM-only ACL; never %APPDATA% or %TEMP%)
    /// and verifies SHA-256 integrity before loading.
    /// </summary>
    public bool EnsureDriverAvailable(out string? driverPath, out string? errorMessage)
    {
        driverPath = null;
        errorMessage = null;

        if (!OperatingSystem.IsWindows())
        {
            errorMessage = "Kernel WFP split tunneling is only supported on Windows.";
            return false;
        }

        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(progFiles))
        {
            errorMessage = "Could not locate Program Files directory for secure driver installation.";
            return false;
        }

        var secureDir = Path.Combine(progFiles, "FireGuard", "driver");
        var targetPath = Path.Combine(secureDir, WfpSplitTunnelProtocol.DriverFileName);

        try
        {
            Directory.CreateDirectory(secureDir);

            // If already extracted and matches expected SHA-256, reuse it (avoids overwriting locked live .sys)
            if (File.Exists(targetPath) && VerifySha256(targetPath, WfpSplitTunnelProtocol.ExpectedDriverSha256))
            {
                driverPath = targetPath;
                return true;
            }

            // Locate source binary (next to exe or embedded manifest resource)
            byte[]? driverBytes = LoadBundledDriverBytes();
            if (driverBytes == null || driverBytes.Length == 0)
            {
                errorMessage = $"Bundled kernel driver '{WfpSplitTunnelProtocol.DriverFileName}' was not found.";
                return false;
            }

            var actualHash = Convert.ToHexString(SHA256.HashData(driverBytes));
            if (!string.Equals(actualHash, WfpSplitTunnelProtocol.ExpectedDriverSha256, StringComparison.OrdinalIgnoreCase))
            {
                errorMessage = $"Driver integrity check failed (unexpected SHA-256: {actualHash}). Refusing to load.";
                return false;
            }

            File.WriteAllBytes(targetPath, driverBytes);
            driverPath = targetPath;
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Failed to stage kernel driver in Program Files: {ex.Message}";
            return false;
        }
    }

    private static byte[]? LoadBundledDriverBytes()
    {
        // 1. Check disk candidates near the executable
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "bin", WfpSplitTunnelProtocol.DriverFileName),
            Path.Combine(AppContext.BaseDirectory, WfpSplitTunnelProtocol.DriverFileName),
            Path.Combine(Directory.GetCurrentDirectory(), "bin", WfpSplitTunnelProtocol.DriverFileName)
        };

        foreach (var path in candidates)
        {
            try
            {
                if (File.Exists(path) && new FileInfo(path).Length > 0)
                    return File.ReadAllBytes(path);
            }
            catch { }
        }

        // 2. Fallback: embedded resource inside single-file FireGuard.exe
        try
        {
            var asm = typeof(NativeWfpSplitTunnelBackend).Assembly;
            using var stream = asm.GetManifestResourceStream("FireGuard.bin." + WfpSplitTunnelProtocol.DriverFileName)
                               ?? asm.GetManifestResourceNames()
                                     .Where(n => n.EndsWith(WfpSplitTunnelProtocol.DriverFileName, StringComparison.OrdinalIgnoreCase))
                                     .Select(n => asm.GetManifestResourceStream(n))
                                     .FirstOrDefault(s => s != null);
            if (stream != null)
            {
                using var ms = new MemoryStream();
                stream.CopyTo(ms);
                return ms.ToArray();
            }
        }
        catch { }

        return null;
    }

    private static bool VerifySha256(string filePath, string expectedHex)
    {
        try
        {
            using var fs = File.OpenRead(filePath);
            var hash = Convert.ToHexString(SHA256.HashData(fs));
            return string.Equals(hash, expectedHex, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// BP-4: Detects running Mullvad VPN or AmneziaVPN services that exclusively claim \Device\MULLVADSPLITTUNNEL.
    /// </summary>
    public string? DetectExternalConflict()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
            return null;

        try
        {
            foreach (var svcName in KnownConflictingServices)
            {
                IntPtr svc = OpenServiceW(scm, svcName, SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero)
                    continue;

                try
                {
                    if (QueryServiceStatus(svc, out var status) &&
                        (status.dwCurrentState == SERVICE_RUNNING || status.dwCurrentState == SERVICE_START_PENDING))
                    {
                        return $"Conflicting service '{svcName}' is currently running and owns the Windows split-tunnel device.";
                    }
                }
                finally
                {
                    CloseServiceHandle(svc);
                }
            }
        }
        catch { }
        finally
        {
            CloseServiceHandle(scm);
        }

        return null;
    }

    public bool Connect(out string? errorMessage)
    {
        errorMessage = null;
        if (_deviceHandle != null && !_deviceHandle.IsInvalid && !_deviceHandle.IsClosed)
            return true;

        var conflict = DetectExternalConflict();
        if (conflict != null)
        {
            errorMessage = conflict;
            return false;
        }

        if (!EnsureDriverAvailable(out var driverPath, out var driverErr) || string.IsNullOrEmpty(driverPath))
        {
            errorMessage = driverErr ?? "Split-tunnel driver unavailable.";
            return false;
        }

        if (!EnsureDriverServiceRunning(driverPath, out var svcErr))
        {
            errorMessage = svcErr ?? "Failed to start split-tunnel kernel driver service.";
            return false;
        }

        // BP-4: MUST open with FILE_FLAG_OVERLAPPED so asynchronous/concurrent IOCTLs never deadlock the exclusive handle
        var handle = CreateFileW(
            WfpSplitTunnelProtocol.DeviceSymbolicPath,
            GENERIC_READ | GENERIC_WRITE,
            0,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            IntPtr.Zero);

        if (handle.IsInvalid)
        {
            int err = Marshal.GetLastWin32Error();
            handle.Dispose();
            errorMessage = err == ERROR_ACCESS_DENIED
                ? "Split-tunnel driver handle is exclusively held by another process (e.g. Mullvad or AmneziaVPN) or requires Administrator privileges."
                : $"Failed to open {WfpSplitTunnelProtocol.DeviceSymbolicPath} (Win32 error {err}).";
            return false;
        }

        _deviceHandle = handle;
        return true;
    }

    private static bool EnsureDriverServiceRunning(string driverBinaryPath, out string? errorMessage)
    {
        errorMessage = null;
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero)
        {
            errorMessage = $"OpenSCManager failed (Win32 error {Marshal.GetLastWin32Error()}).";
            return false;
        }

        IntPtr svc = IntPtr.Zero;
        try
        {
            svc = OpenServiceW(scm, WfpSplitTunnelProtocol.FireGuardServiceName, SERVICE_ALL_ACCESS);
            if (svc == IntPtr.Zero)
            {
                svc = CreateServiceW(
                    scm,
                    WfpSplitTunnelProtocol.FireGuardServiceName,
                    "FireGuard Split Tunnel Driver",
                    SERVICE_ALL_ACCESS,
                    SERVICE_KERNEL_DRIVER,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    driverBinaryPath,
                    null,
                    IntPtr.Zero,
                    "BFE\0\0",
                    null,
                    null);

                if (svc == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_SERVICE_EXISTS)
                    {
                        svc = OpenServiceW(scm, WfpSplitTunnelProtocol.FireGuardServiceName, SERVICE_ALL_ACCESS);
                    }
                    else
                    {
                        errorMessage = $"CreateServiceW failed (Win32 error {err}).";
                        return false;
                    }
                }
            }
            else
            {
                // Keep service binary path synchronized with secure Program Files path
                ChangeServiceConfigW(
                    svc,
                    SERVICE_KERNEL_DRIVER,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    driverBinaryPath,
                    null,
                    IntPtr.Zero,
                    "BFE\0\0",
                    null,
                    null,
                    "FireGuard Split Tunnel Driver");
            }

            if (svc == IntPtr.Zero)
            {
                errorMessage = "Could not open or create FireGuardSplitTunnel kernel service.";
                return false;
            }

            if (!StartServiceW(svc, 0, IntPtr.Zero))
            {
                int err = Marshal.GetLastWin32Error();
                if (err != ERROR_SERVICE_ALREADY_RUNNING)
                {
                    errorMessage = $"StartServiceW failed (Win32 error {err}). Another split-tunnel driver may already be loaded.";
                    return false;
                }
            }

            return true;
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public SplitTunnelDriverState GetState()
    {
        var outBuf = new byte[8];
        if (!SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_GET_STATE, null, outBuf, out uint returned, out _) || returned < 8)
            return SplitTunnelDriverState.None;

        ulong val = BinaryPrimitives.ReadUInt64LittleEndian(outBuf);
        return Enum.IsDefined(typeof(SplitTunnelDriverState), val)
            ? (SplitTunnelDriverState)val
            : SplitTunnelDriverState.None;
    }

    public bool Initialize(Guid baselineSublayerGuid, Guid dnsSublayerGuid, out string? errorMessage)
    {
        // BP-3: Ensure FireGuard-owned WFP sublayers exist in BFE BEFORE IOCTL_ST_INITIALIZE
        if (!EnsureWfpSublayers(baselineSublayerGuid, dnsSublayerGuid, out errorMessage))
            return false;

        var payload = WfpSplitTunnelProtocol.BuildInitializeBuffer(baselineSublayerGuid, dnsSublayerGuid);
        if (!SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_INITIALIZE, payload, null, out _, out errorMessage))
            return false;

        _registeredBaselineSublayer = baselineSublayerGuid;
        _registeredDnsSublayer = dnsSublayerGuid;
        return true;
    }

    public bool RegisterProcesses(IReadOnlyList<ProcessSnapshotEntry> processes, out string? errorMessage)
    {
        var payload = WfpSplitTunnelProtocol.BuildProcessRegistrationBuffer(processes);
        return SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_REGISTER_PROCESSES, payload, null, out _, out errorMessage);
    }

    public bool RegisterIpAddresses(SplitTunnelIpConfig ipConfig, out string? errorMessage)
    {
        var payload = WfpSplitTunnelProtocol.BuildIpAddressesBuffer(ipConfig);
        return SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_REGISTER_IP_ADDRESSES, payload, null, out _, out errorMessage);
    }

    public bool SetConfiguration(IReadOnlyList<string> ntDevicePaths, out string? errorMessage)
    {
        var payload = WfpSplitTunnelProtocol.BuildConfigurationBuffer(ntDevicePaths);
        return SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_SET_CONFIGURATION, payload, null, out _, out errorMessage);
    }

    public bool ClearConfiguration(out string? errorMessage)
    {
        return SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_CLEAR_CONFIGURATION, null, null, out _, out errorMessage);
    }

    public bool Reset(out string? errorMessage)
    {
        bool ok = SendOverlappedIoctl(WfpSplitTunnelProtocol.IOCTL_ST_RESET, null, null, out _, out errorMessage);

        // BP-2: Never attempt to unload/stop the kernel service here (driver safely idles in ST_DRIVER_STATE_STARTED).
        // Remove FireGuard's WFP sublayers only after driver filters referencing them have been torn down.
        if (ok)
        {
            CleanupWfpSublayers();
        }
        return ok;
    }

    public void Disconnect()
    {
        try { _deviceHandle?.Dispose(); } catch { }
        _deviceHandle = null;
    }

    private bool SendOverlappedIoctl(uint ioctlCode, byte[]? inBuf, byte[]? outBuf, out uint bytesReturned, out string? errorMessage)
    {
        bytesReturned = 0;
        errorMessage = null;

        if (_deviceHandle == null || _deviceHandle.IsInvalid || _deviceHandle.IsClosed)
        {
            errorMessage = "Split-tunnel driver handle is not connected.";
            return false;
        }

        using var evt = new ManualResetEvent(false);
        var overlapped = new NativeOverlapped
        {
            EventHandle = evt.SafeWaitHandle.DangerousGetHandle()
        };

        bool immediate = DeviceIoControl(
            _deviceHandle,
            ioctlCode,
            inBuf,
            (uint)(inBuf?.Length ?? 0),
            outBuf,
            (uint)(outBuf?.Length ?? 0),
            out bytesReturned,
            ref overlapped);

        if (immediate)
            return true;

        int err = Marshal.GetLastWin32Error();
        if (err != ERROR_IO_PENDING)
        {
            errorMessage = $"IOCTL 0x{ioctlCode:X8} failed (Win32 error {err}).";
            return false;
        }

        if (!GetOverlappedResult(_deviceHandle, ref overlapped, out bytesReturned, bWait: true))
        {
            errorMessage = $"IOCTL 0x{ioctlCode:X8} overlapped completion failed (Win32 error {Marshal.GetLastWin32Error()}).";
            return false;
        }

        return true;
    }

    private static bool EnsureWfpSublayers(Guid baselineGuid, Guid dnsGuid, out string? errorMessage)
    {
        errorMessage = null;
        uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_DEFAULT, IntPtr.Zero, IntPtr.Zero, out IntPtr engine);
        if (rc != 0 || engine == IntPtr.Zero)
        {
            errorMessage = $"FwpmEngineOpen0 failed (0x{rc:X8}).";
            return false;
        }

        try
        {
            var baseline = new FWPM_SUBLAYER0
            {
                subLayerKey = baselineGuid,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = "FireGuard Split Tunnel Baseline Sublayer",
                    description = "WFP baseline sublayer for FireGuard per-application split tunneling"
                },
                weight = 0xFFFE
            };

            rc = FwpmSubLayerAdd0(engine, ref baseline, IntPtr.Zero);
            if (rc != 0 && rc != FWP_E_ALREADY_EXISTS)
            {
                errorMessage = $"FwpmSubLayerAdd0 (Baseline) failed (0x{rc:X8}).";
                return false;
            }

            var dns = new FWPM_SUBLAYER0
            {
                subLayerKey = dnsGuid,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = "FireGuard Split Tunnel DNS Sublayer",
                    description = "WFP DNS sublayer for FireGuard per-application split tunneling"
                },
                weight = 0xFFFD
            };

            rc = FwpmSubLayerAdd0(engine, ref dns, IntPtr.Zero);
            if (rc != 0 && rc != FWP_E_ALREADY_EXISTS)
            {
                errorMessage = $"FwpmSubLayerAdd0 (DNS) failed (0x{rc:X8}).";
                return false;
            }

            return true;
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    private void CleanupWfpSublayers()
    {
        var b = _registeredBaselineSublayer ?? WfpSplitTunnelProtocol.FireGuardBaselineSublayerGuid;
        var d = _registeredDnsSublayer ?? WfpSplitTunnelProtocol.FireGuardDnsSublayerGuid;

        if (FwpmEngineOpen0(null, RPC_C_AUTHN_DEFAULT, IntPtr.Zero, IntPtr.Zero, out IntPtr engine) != 0 || engine == IntPtr.Zero)
            return;

        try
        {
            uint r1 = FwpmSubLayerDeleteByKey0(engine, ref b);
            uint r2 = FwpmSubLayerDeleteByKey0(engine, ref d);
            _ = (r1 == FWP_E_SUBLAYER_NOT_FOUND || r2 == FWP_E_SUBLAYER_NOT_FOUND);
        }
        finally
        {
            FwpmEngineClose0(engine);
            _registeredBaselineSublayer = null;
            _registeredDnsSublayer = null;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Disconnect();
    }
}

/// <summary>
/// High-level coordinator enforcing all 13 Strategy 2 kernel safety invariants (BP-1 through BP-13)
/// between TunnelManager and IAppBypassDriverBackend.
/// </summary>
public sealed class AppBypassCoordinator : IDisposable
{
    private readonly object _lock = new();
    private readonly IAppBypassDriverBackend _backend;
    private readonly Func<List<ProcessSnapshotEntry>> _processSnapshotProvider;
    private readonly Func<string, string?> _ntPathConverter;
    private readonly Action<string, string>? _logger;

    private bool _isConnected;
    private bool _disposed;
    private SplitTunnelIpConfig _lastRegisteredIps = SplitTunnelIpConfig.Empty;
    private List<string> _lastNtPaths = new();
    private string? _lastError;
    private string? _conflictReason;

    public event Action<AppBypassStatus>? StatusChanged;

    public AppBypassCoordinator(
        IAppBypassDriverBackend? backend = null,
        Func<List<ProcessSnapshotEntry>>? processSnapshotProvider = null,
        Func<string, string?>? ntPathConverter = null,
        Action<string, string>? logger = null)
    {
        _backend = backend ?? new NativeWfpSplitTunnelBackend();
        _processSnapshotProvider = processSnapshotProvider ?? ProcessPathHelper.CaptureProcessTreeSnapshot;
        _ntPathConverter = ntPathConverter ?? ProcessPathHelper.ToNtDevicePath;
        _logger = logger;
    }

    public AppBypassStatus GetCurrentStatus()
    {
        lock (_lock)
        {
            var state = _isConnected ? _backend.GetState() : SplitTunnelDriverState.None;
            bool available = _backend.EnsureDriverAvailable(out _, out _);
            return new AppBypassStatus(
                IsDriverAvailable: available,
                DriverState: state,
                IsEngaged: state == SplitTunnelDriverState.Engaged,
                ExcludedAppCount: _lastNtPaths.Count,
                ConflictReason: _conflictReason,
                LastError: _lastError);
        }
    }

    /// <summary>
    /// BP-5: Cleans up any orphaned ENGAGED/READY/INITIALIZED state left behind by a prior crash
    /// when no WireGuard tunnels are running at startup.
    /// </summary>
    public bool RecoverOrphanedDriverStateIfNeeded()
    {
        lock (_lock)
        {
            if (_disposed) return false;

            // Only touch the driver if no conflicting VPN owns it and it's already reachable
            var conflict = _backend.DetectExternalConflict();
            if (conflict != null)
            {
                _conflictReason = conflict;
                return false;
            }

            if (!_backend.Connect(out _))
                return false;

            _isConnected = true;
            var state = _backend.GetState();
            if (state == SplitTunnelDriverState.Initialized ||
                state == SplitTunnelDriverState.Ready ||
                state == SplitTunnelDriverState.Engaged)
            {
                if (_backend.Reset(out var resetErr))
                {
                    _lastRegisteredIps = SplitTunnelIpConfig.Empty;
                    _lastNtPaths.Clear();
                    _logger?.Invoke("AppBypass", $"Recovered orphaned split-tunnel driver state ({state} -> STARTED).");
                    EmitStatusLocked();
                    return true;
                }
                else
                {
                    _lastError = resetErr;
                    _logger?.Invoke("AppBypass", $"Orphaned driver state recovery warning: {resetErr}");
                }
            }

            _backend.Disconnect();
            _isConnected = false;
            return false;
        }
    }

    /// <summary>
    /// Synchronizes desired App Bypass state (enabled flag, app exe paths, default-GW tunnel IP, physical NIC IP, IPv6 shield).
    /// Enforces:
    /// - BP-1: Lazy init + atomic INITIALIZE -> REGISTER_PROCESSES (rolls back with RESET on failure).
    /// - BP-6: Uses IOCTL_ST_CLEAR_CONFIGURATION whenever app list is empty or disabled.
    /// - BP-9: Uses SanitizeIpConfigForDriver (disengages on Wi-Fi loss; zeroes IPv6 when shield is active).
    /// - BP-10/BP-11: Updates IPs whenever local physical IPv4 changes; only accepts Default-GW tunnel IPs.
    /// </summary>
    public bool Synchronize(
        bool appBypassEnabled,
        bool splitTunnelEnabled,
        IReadOnlyList<string> bypassAppWin32Paths,
        IPAddress? defaultGwTunnelIpv4,
        IPAddress? physicalLocalIpv4,
        bool blockIpv6Leak,
        IPAddress? defaultGwTunnelIpv6 = null,
        IPAddress? physicalLocalIpv6 = null)
    {
        lock (_lock)
        {
            if (_disposed)
                return false;

            bool shouldBeActive = appBypassEnabled && splitTunnelEnabled && bypassAppWin32Paths.Count > 0;

            // BP-1 & BP-6: If disabled or no apps selected, cleanly reset driver to STARTED (0 WFP callouts, 0 procmon overhead!)
            if (!shouldBeActive)
            {
                if (_isConnected)
                {
                    var state = _backend.GetState();
                    if (state == SplitTunnelDriverState.Engaged)
                    {
                        _backend.ClearConfiguration(out _);
                    }
                    if (state != SplitTunnelDriverState.Started && state != SplitTunnelDriverState.None && state != SplitTunnelDriverState.Zombie)
                    {
                        _backend.Reset(out _);
                    }
                    _backend.Disconnect();
                    _isConnected = false;
                }

                _lastRegisteredIps = SplitTunnelIpConfig.Empty;
                _lastNtPaths.Clear();
                _lastError = null;
                EmitStatusLocked();
                return true;
            }

            // Translate Win32 paths -> NT device paths (BP-12)
            var ntPaths = ProcessPathHelper.ResolveToNtDevicePaths(bypassAppWin32Paths, _ntPathConverter);
            if (ntPaths.Count == 0)
            {
                _lastError = "None of the selected bypass applications could be resolved to valid NT device paths.";
                EmitStatusLocked();
                return false;
            }

            // Sanitize IP configuration (BP-9 & BP-11)
            var sanitizedIps = WfpSplitTunnelProtocol.SanitizeIpConfigForDriver(
                defaultGwTunnelIpv4,
                physicalLocalIpv4,
                defaultGwTunnelIpv6,
                physicalLocalIpv6,
                blockIpv6Leak);

            // If no default-GW tunnel is active right now, don't spin up the kernel driver yet (BP-1)
            if (sanitizedIps.TunnelIpv4 == null && sanitizedIps.TunnelIpv6 == null)
            {
                if (_isConnected)
                {
                    var st = _backend.GetState();
                    if (st == SplitTunnelDriverState.Engaged)
                    {
                        _backend.RegisterIpAddresses(SplitTunnelIpConfig.Empty, out _);
                        _backend.ClearConfiguration(out _);
                    }
                    if (st != SplitTunnelDriverState.Started && st != SplitTunnelDriverState.None && st != SplitTunnelDriverState.Zombie)
                    {
                        _backend.Reset(out _);
                    }
                    _backend.Disconnect();
                    _isConnected = false;
                }

                _lastRegisteredIps = SplitTunnelIpConfig.Empty;
                _lastNtPaths = ntPaths;
                EmitStatusLocked();
                return true;
            }

            // Ensure driver connection (graceful conflict check, BP-4)
            _conflictReason = _backend.DetectExternalConflict();
            if (_conflictReason != null)
            {
                _lastError = _conflictReason;
                _logger?.Invoke("AppBypass", _conflictReason);
                EmitStatusLocked();
                return false;
            }

            if (!_isConnected)
            {
                if (!_backend.Connect(out var connectErr))
                {
                    _lastError = connectErr;
                    if (connectErr != null && connectErr.Contains("exclusively held", StringComparison.OrdinalIgnoreCase))
                        _conflictReason = connectErr;
                    _logger?.Invoke("AppBypass", $"Driver connection failed: {connectErr}");
                    EmitStatusLocked();
                    return false;
                }
                _isConnected = true;
            }

            var currentState = _backend.GetState();
            if (currentState == SplitTunnelDriverState.Zombie)
            {
                _lastError = "Split-tunnel kernel driver is in ZOMBIE state. A Windows reboot is required to recover.";
                _logger?.Invoke("AppBypass", _lastError);
                EmitStatusLocked();
                return false;
            }

            // BP-1: Atomic STARTED -> INITIALIZED -> READY (immediate RESET rollback on failure to prevent SPTU pool leak!)
            if (currentState == SplitTunnelDriverState.Started)
            {
                if (!_backend.Initialize(
                        WfpSplitTunnelProtocol.FireGuardBaselineSublayerGuid,
                        WfpSplitTunnelProtocol.FireGuardDnsSublayerGuid,
                        out var initErr))
                {
                    _lastError = initErr;
                    _logger?.Invoke("AppBypass", $"Driver initialize failed: {initErr}");
                    EmitStatusLocked();
                    return false;
                }

                var snapshot = _processSnapshotProvider();
                if (!_backend.RegisterProcesses(snapshot, out var regErr))
                {
                    _lastError = regErr;
                    _logger?.Invoke("AppBypass", $"Process registration failed ({regErr}); rolling back driver with IOCTL_ST_RESET.");
                    _backend.Reset(out _);
                    EmitStatusLocked();
                    return false;
                }

                currentState = _backend.GetState();
            }
            else if (currentState == SplitTunnelDriverState.Initialized)
            {
                // Recover stalled INITIALIZED state immediately
                var snapshot = _processSnapshotProvider();
                if (!_backend.RegisterProcesses(snapshot, out var regErr))
                {
                    _lastError = regErr;
                    _backend.Reset(out _);
                    EmitStatusLocked();
                    return false;
                }
            }

            // Push excluded apps configuration
            if (!_backend.SetConfiguration(ntPaths, out var cfgErr))
            {
                _lastError = cfgErr;
                _logger?.Invoke("AppBypass", $"SetConfiguration failed: {cfgErr}");
                EmitStatusLocked();
                return false;
            }

            // Push Tunnel + Physical Internet IPs (BP-9 & BP-10)
            if (!_backend.RegisterIpAddresses(sanitizedIps, out var ipErr))
            {
                _lastError = ipErr;
                _logger?.Invoke("AppBypass", $"RegisterIpAddresses failed: {ipErr}");
                EmitStatusLocked();
                return false;
            }

            _lastNtPaths = ntPaths;
            _lastRegisteredIps = sanitizedIps;
            _lastError = null;
            _logger?.Invoke("AppBypass", $"Kernel WFP App Bypass ENGAGED for {ntPaths.Count} executable path(s) (Tunnel={sanitizedIps.TunnelIpv4}, Physical={sanitizedIps.InternetIpv4}).");
            EmitStatusLocked();
            return true;
        }
    }

    /// <summary>
    /// Cleanly disengages and resets the kernel driver back to ST_DRIVER_STATE_STARTED (called on DisconnectAll / Exit).
    /// </summary>
    public void ResetAndDisconnect()
    {
        lock (_lock)
        {
            if (_isConnected)
            {
                var st = _backend.GetState();
                if (st == SplitTunnelDriverState.Engaged)
                {
                    _backend.ClearConfiguration(out _);
                }
                if (st != SplitTunnelDriverState.Started && st != SplitTunnelDriverState.None && st != SplitTunnelDriverState.Zombie)
                {
                    _backend.Reset(out _);
                }
                _backend.Disconnect();
                _isConnected = false;
            }

            _lastRegisteredIps = SplitTunnelIpConfig.Empty;
            _lastNtPaths.Clear();
            EmitStatusLocked();
        }
    }

    private void EmitStatusLocked()
    {
        var handler = StatusChanged;
        if (handler == null) return;

        var state = _isConnected ? _backend.GetState() : SplitTunnelDriverState.None;
        bool avail = _backend.EnsureDriverAvailable(out _, out _);
        handler(new AppBypassStatus(avail, state, state == SplitTunnelDriverState.Engaged, _lastNtPaths.Count, _conflictReason, _lastError));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        ResetAndDisconnect();
        _backend.Dispose();
    }
}
