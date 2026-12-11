using System.Net;

namespace FireGuard.Services;

/// <summary>
/// Mirrors ST_DRIVER_STATE from mullvad/win-split-tunnel src/defs/state.h.
/// </summary>
public enum SplitTunnelDriverState : ulong
{
    None = 0,
    Started = 1,
    Initialized = 2,
    Ready = 3,
    Engaged = 4,
    Zombie = 5
}

/// <summary>
/// IP configuration registered with the kernel split-tunnel driver via IOCTL_ST_REGISTER_IP_ADDRESSES.
/// </summary>
public sealed record SplitTunnelIpConfig(
    IPAddress? TunnelIpv4,
    IPAddress? InternetIpv4,
    IPAddress? TunnelIpv6 = null,
    IPAddress? InternetIpv6 = null)
{
    public static readonly SplitTunnelIpConfig Empty = new(null, null, null, null);
}

/// <summary>
/// Live status snapshot of the kernel WFP Application Bypass subsystem for UI diagnostics and logging.
/// </summary>
public sealed record AppBypassStatus(
    bool IsDriverAvailable,
    SplitTunnelDriverState DriverState,
    bool IsEngaged,
    int ExcludedAppCount,
    string? ConflictReason = null,
    string? LastError = null);

/// <summary>
/// Pluggable low-level backend interface for the WFP split-tunnel kernel driver,
/// enabling isolated unit testing without requiring kernel driver installation or Administrator rights.
/// </summary>
public interface IAppBypassDriverBackend : IDisposable
{
    /// <summary>
    /// Ensures the signed kernel driver binary is available in a secure directory (Program Files)
    /// and verifies its cryptographic SHA-256 hash before loading.
    /// </summary>
    bool EnsureDriverAvailable(out string? driverPath, out string? errorMessage);

    /// <summary>
    /// Checks whether a conflicting VPN split-tunnel service (e.g. Mullvad or AmneziaVPN)
    /// already owns \Device\MULLVADSPLITTUNNEL.
    /// </summary>
    string? DetectExternalConflict();

    /// <summary>
    /// Ensures the kernel driver service is started and opens an overlapped handle to \\.\MULLVADSPLITTUNNEL.
    /// </summary>
    bool Connect(out string? errorMessage);

    /// <summary>
    /// Queries IOCTL_ST_GET_STATE.
    /// </summary>
    SplitTunnelDriverState GetState();

    /// <summary>
    /// Ensures FireGuard-owned WFP Baseline and DNS sublayers exist in Windows BFE (BP-3)
    /// and invokes IOCTL_ST_INITIALIZE.
    /// </summary>
    bool Initialize(Guid baselineSublayerGuid, Guid dnsSublayerGuid, out string? errorMessage);

    /// <summary>
    /// Sends the live OS process tree snapshot via IOCTL_ST_REGISTER_PROCESSES (INITIALIZED -> READY).
    /// </summary>
    bool RegisterProcesses(IReadOnlyList<ProcessSnapshotEntry> processes, out string? errorMessage);

    /// <summary>
    /// Sends active Tunnel + Physical Internet IP addresses via IOCTL_ST_REGISTER_IP_ADDRESSES.
    /// </summary>
    bool RegisterIpAddresses(SplitTunnelIpConfig ipConfig, out string? errorMessage);

    /// <summary>
    /// Sends non-empty NT device image paths via IOCTL_ST_SET_CONFIGURATION.
    /// </summary>
    bool SetConfiguration(IReadOnlyList<string> ntDevicePaths, out string? errorMessage);

    /// <summary>
    /// Clears excluded image paths via IOCTL_ST_CLEAR_CONFIGURATION (ENGAGED -> READY).
    /// </summary>
    bool ClearConfiguration(out string? errorMessage);

    /// <summary>
    /// Resets all kernel subsystems via IOCTL_ST_RESET (returning driver to ST_DRIVER_STATE_STARTED)
    /// and removes FireGuard's WFP sublayers.
    /// </summary>
    bool Reset(out string? errorMessage);

    /// <summary>
    /// Closes the device handle without unloading the driver.
    /// </summary>
    void Disconnect();
}
