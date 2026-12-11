using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace FireGuard.Services;

/// <summary>
/// Provides real-time attribution of whether a DNS query arriving at DnsProxy originated
/// from a bypassed application (Option 1A — Smart App DNS, BP-8).
/// </summary>
public interface IDnsAppAttributionProvider : IDisposable
{
    /// <summary>
    /// Updates the set of bypassed Win32 executable paths monitored for DNS attribution.
    /// </summary>
    void SetBypassedApps(IEnumerable<string> win32ExePaths);

    /// <summary>
    /// Returns true if <paramref name="domain"/> was very recently queried by a bypassed application.
    /// </summary>
    bool IsDomainQueriedByBypassedApp(string domain);

    /// <summary>
    /// Starts background monitoring (no-op if already running or unavailable).
    /// </summary>
    void Start();

    /// <summary>
    /// Stops background monitoring.
    /// </summary>
    void Stop();
}

/// <summary>
/// Lightweight native Win32 ETW consumer subscribing to Microsoft-Windows-DNS-Client (Event ID 3006)
/// to correlate Windows Dnscache queries back to their originating application ProcessId (BP-8).
/// Zero external NuGet dependencies; exact x64 struct layouts verified against Windows SDK evntrace.h / evntcons.h.
/// </summary>
public sealed class DnsClientEtwMonitor : IDnsAppAttributionProvider
{
    // Microsoft-Windows-DNS-Client ETW Provider GUID
    private static readonly Guid DnsClientProviderGuid = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
    private const ushort EventIdDnsQueryInitiated = 3006;
    private const string SessionName = "FireGuardDnsAppAttribution";

    private const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
    private const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
    private const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
    private const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
    private const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
    private const uint EVENT_TRACE_CONTROL_STOP = 1;
    private const byte TRACE_LEVEL_INFORMATION = 4;
    private const ulong INVALID_PROCESSTRACE_HANDLE = ulong.MaxValue;

    private readonly object _lock = new();
    private readonly Func<uint, string?> _pidToPathResolver;
    private readonly TimeSpan _attributionTtl;

    private HashSet<string> _bypassedExePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<uint, (string? Path, DateTime CachedAtUtc)> _pidCache = new();
    private readonly ConcurrentDictionary<string, DateTime> _recentBypassedDomains = new(StringComparer.OrdinalIgnoreCase);

    private ulong _sessionHandle;
    private ulong _traceHandle = INVALID_PROCESSTRACE_HANDLE;
    private IntPtr _unmanagedLogfilePtr = IntPtr.Zero;
    private IntPtr _unmanagedLoggerNamePtr = IntPtr.Zero;
    private Thread? _consumerThread;
    private EventRecordCallback? _pinnedCallback;
    private volatile bool _running;
    private bool _disposed;

    #region Native ETW P/Invoke (Exact x64 Windows SDK evntrace.h / evntcons.h Layouts)

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void EventRecordCallback(IntPtr eventRecordPtr);

    [StructLayout(LayoutKind.Sequential)]
    internal struct WNODE_HEADER
    {
        public uint BufferSize;        // 0
        public uint ProviderId;        // 4
        public ulong HistoricalContext;// 8
        public long TimeStamp;         // 16
        public Guid Guid;              // 24..39
        public uint ClientContext;     // 40
        public uint Flags;             // 44
        // Total = 48 bytes
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_TRACE_PROPERTIES
    {
        public WNODE_HEADER Wnode;     // 0..47
        public uint BufferSize;        // 48
        public uint MinimumBuffers;    // 52
        public uint MaximumBuffers;    // 56
        public uint MaximumFileSize;   // 60
        public uint LogFileMode;       // 64
        public uint FlushTimer;        // 68
        public uint EnableFlags;       // 72
        public int AgeLimit;           // 76
        public uint NumberOfBuffers;   // 80
        public uint FreeBuffers;       // 84
        public uint EventsLost;        // 88
        public uint BuffersWritten;    // 92
        public uint LogBuffersLost;    // 96
        public uint RealTimeBuffersLost; // 100
        public IntPtr LoggerThreadId;  // 104..111 (x64)
        public uint LogFileNameOffset; // 112
        public uint LoggerNameOffset;  // 116
        // Total = 120 bytes on x64
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_DESCRIPTOR
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
        // Total = 16 bytes
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_HEADER
    {
        public ushort Size;                   // 0
        public ushort HeaderType;             // 2
        public ushort Flags;                  // 4
        public ushort EventProperty;          // 6
        public uint ThreadId;                 // 8
        public uint ProcessId;                // 12
        public long TimeStamp;                // 16
        public Guid ProviderId;               // 24..39
        public EVENT_DESCRIPTOR EventDescriptor; // 40..55
        public ulong ProcessorTime;           // 56..63
        public Guid ActivityId;               // 64..79
        // Total = 80 bytes
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ETW_BUFFER_CONTEXT
    {
        public ushort ProcessorIndex;
        public ushort LoggerId;
        // Total = 4 bytes
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_RECORD
    {
        public EVENT_HEADER EventHeader;      // 0..79
        public ETW_BUFFER_CONTEXT BufferContext; // 80..83
        public ushort ExtendedDataCount;      // 84..85
        public ushort UserDataLength;         // 86..87
        public IntPtr ExtendedData;           // 88..95
        public IntPtr UserData;               // 96..103
        public IntPtr UserContext;            // 104..111
        // Total = 112 bytes on x64
    }

    /// <summary>
    /// Exact x64 layout of EVENT_TRACE_LOGFILEW verified against Windows SDK evntrace.h:
    /// - CurrentEvent (EVENT_TRACE): offset 32, size 88 bytes (32..119)
    /// - LogfileHeader (TRACE_LOGFILE_HEADER): offset 120, size 280 bytes (120..399)
    /// - BufferCallback: offset 400
    /// - BufferSize (408), Filled (412), EventsLost (416), [4-byte align pad 420..423]
    /// - EventRecordCallback: offset 424
    /// - IsKernelTrace: offset 432, [4-byte align pad 436..439]
    /// - Context: offset 440
    /// Total size = 448 bytes on x64.
    /// </summary>
    [StructLayout(LayoutKind.Explicit, Size = 448)]
    internal struct EVENT_TRACE_LOGFILEW_X64
    {
        [FieldOffset(0)]   public IntPtr LogFileName;
        [FieldOffset(8)]   public IntPtr LoggerName;
        [FieldOffset(16)]  public long CurrentTime;
        [FieldOffset(24)]  public uint BuffersRead;
        [FieldOffset(28)]  public uint ProcessTraceMode;
        // [32..119]  EVENT_TRACE CurrentEvent (88 bytes)
        // [120..399] TRACE_LOGFILE_HEADER LogfileHeader (280 bytes)
        [FieldOffset(400)] public IntPtr BufferCallback;
        [FieldOffset(408)] public uint BufferSize;
        [FieldOffset(412)] public uint Filled;
        [FieldOffset(416)] public uint EventsLost;
        [FieldOffset(424)] public IntPtr EventRecordCallback;
        [FieldOffset(432)] public uint IsKernelTrace;
        [FieldOffset(440)] public IntPtr Context;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint StartTraceW(out ulong traceHandle, string instanceName, IntPtr properties);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ControlTraceW(ulong traceHandle, string instanceName, IntPtr properties, uint controlCode);

    [DllImport("advapi32.dll")]
    private static extern uint EnableTraceEx2(
        ulong traceHandle,
        ref Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        IntPtr enableParameters);

    [DllImport("advapi32.dll", EntryPoint = "OpenTraceW")]
    private static extern ulong OpenTraceW(IntPtr logfile);

    [DllImport("advapi32.dll")]
    private static extern uint ProcessTrace(
        [In] ulong[] handleArray,
        uint handleCount,
        IntPtr startTime,
        IntPtr endTime);

    [DllImport("advapi32.dll")]
    private static extern uint CloseTrace(ulong traceHandle);

    #endregion

    public DnsClientEtwMonitor(
        Func<uint, string?>? pidToPathResolver = null,
        TimeSpan? attributionTtl = null)
    {
        _pidToPathResolver = pidToPathResolver ?? (pid => ProcessPathHelper.TryGetProcessImagePath(pid, nativeNtFormat: false));
        _attributionTtl = attributionTtl ?? TimeSpan.FromSeconds(3);
    }

    public void SetBypassedApps(IEnumerable<string> win32ExePaths)
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in win32ExePaths)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var expanded = ProcessPathHelper.ExpandAutoUpdatingPaths(raw);
            foreach (var p in expanded)
            {
                paths.Add(p);
            }
        }

        lock (_lock)
        {
            _bypassedExePaths = paths;
        }
    }

    /// <summary>
    /// Internal test/event hook: processes a DNS query event (ProcessId, QueryName).
    /// </summary>
    internal void OnDnsQueryEvent(uint processId, string? queryName)
    {
        if (string.IsNullOrWhiteSpace(queryName) || processId <= 4)
            return;

        if (!IsProcessBypassed(processId))
            return;

        var cleanDomain = queryName.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(cleanDomain))
            return;

        var now = DateTime.UtcNow;
        _recentBypassedDomains[cleanDomain] = now;

        if (_recentBypassedDomains.Count > 256)
        {
            var cutoff = now - _attributionTtl;
            foreach (var kv in _recentBypassedDomains)
            {
                if (kv.Value < cutoff)
                    _recentBypassedDomains.TryRemove(kv.Key, out _);
            }
        }
    }

    public bool IsDomainQueriedByBypassedApp(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return false;

        var clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (_recentBypassedDomains.TryGetValue(clean, out var ts))
        {
            if (DateTime.UtcNow - ts <= _attributionTtl)
                return true;

            _recentBypassedDomains.TryRemove(clean, out _);
        }

        return false;
    }

    private bool IsProcessBypassed(uint pid)
    {
        HashSet<string> paths;
        lock (_lock)
        {
            if (_bypassedExePaths.Count == 0)
                return false;
            paths = _bypassedExePaths;
        }

        var now = DateTime.UtcNow;
        string? procPath;
        if (_pidCache.TryGetValue(pid, out var cached) && (now - cached.CachedAtUtc).TotalSeconds < 30)
        {
            procPath = cached.Path;
        }
        else
        {
            procPath = _pidToPathResolver(pid);
            _pidCache[pid] = (procPath, now);
            if (_pidCache.Count > 512)
                _pidCache.Clear();
        }

        if (string.IsNullOrEmpty(procPath))
            return false;

        return paths.Contains(procPath);
    }

    public void Start()
    {
        // Only run native x64 ETW struct layout on 64-bit Windows
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess || _disposed)
            return;

        lock (_lock)
        {
            if (_running)
                return;

            try
            {
                StopExistingSession();

                int propsSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>() + (SessionName.Length + 2) * 2;
                IntPtr propsPtr = Marshal.AllocHGlobal(propsSize);
                try
                {
                    ZeroMemory(propsPtr, propsSize);

                    var props = new EVENT_TRACE_PROPERTIES
                    {
                        Wnode = new WNODE_HEADER
                        {
                            BufferSize = (uint)propsSize,
                            Flags = WNODE_FLAG_TRACED_GUID,
                            ClientContext = 1
                        },
                        BufferSize = 64,
                        MinimumBuffers = 2,
                        MaximumBuffers = 8,
                        LogFileMode = EVENT_TRACE_REAL_TIME_MODE,
                        FlushTimer = 1,
                        LoggerNameOffset = (uint)Marshal.SizeOf<EVENT_TRACE_PROPERTIES>()
                    };

                    Marshal.StructureToPtr(props, propsPtr, false);

                    uint rc = StartTraceW(out _sessionHandle, SessionName, propsPtr);
                    if (rc != 0)
                        return;

                    Guid provider = DnsClientProviderGuid;
                    rc = EnableTraceEx2(
                        _sessionHandle,
                        ref provider,
                        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        TRACE_LEVEL_INFORMATION,
                        ulong.MaxValue,
                        0,
                        0,
                        IntPtr.Zero);

                    if (rc != 0)
                    {
                        StopExistingSession();
                        return;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(propsPtr);
                }

                // Heap-allocate unmanaged EVENT_TRACE_LOGFILEW_X64 (448 bytes) + pinned LoggerName string
                // so OpenTraceW/ProcessTrace hold stable native memory for the entire lifetime of the consumer thread.
                _pinnedCallback = OnEtwEventRecord;
                _unmanagedLoggerNamePtr = Marshal.StringToHGlobalUni(SessionName);
                int logfileSize = Marshal.SizeOf<EVENT_TRACE_LOGFILEW_X64>();
                _unmanagedLogfilePtr = Marshal.AllocHGlobal(logfileSize);
                ZeroMemory(_unmanagedLogfilePtr, logfileSize);

                var logfile = new EVENT_TRACE_LOGFILEW_X64
                {
                    LoggerName = _unmanagedLoggerNamePtr,
                    ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
                    EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_pinnedCallback)
                };
                Marshal.StructureToPtr(logfile, _unmanagedLogfilePtr, false);

                _traceHandle = OpenTraceW(_unmanagedLogfilePtr);
                if (_traceHandle == INVALID_PROCESSTRACE_HANDLE || _traceHandle == 0)
                {
                    FreeUnmanagedTraceMemory();
                    StopExistingSession();
                    return;
                }

                _running = true;
                var traceHandleCopy = _traceHandle;
                _consumerThread = new Thread(() => ConsumeLoop(traceHandleCopy))
                {
                    IsBackground = true,
                    Name = "FireGuard-DnsEtwMonitor"
                };
                _consumerThread.Start();
            }
            catch
            {
                Stop();
            }
        }
    }

    private void ConsumeLoop(ulong traceHandle)
    {
        try
        {
            var handles = new[] { traceHandle };
            ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
        }
        catch { }
    }

    private void OnEtwEventRecord(IntPtr eventRecordPtr)
    {
        if (!_running || eventRecordPtr == IntPtr.Zero)
            return;

        try
        {
            var record = Marshal.PtrToStructure<EVENT_RECORD>(eventRecordPtr);
            if (record.EventHeader.EventDescriptor.Id != EventIdDnsQueryInitiated)
                return;

            if (record.UserData == IntPtr.Zero || record.UserDataLength < 4)
                return;

            // For Microsoft-Windows-DNS-Client Event ID 3006, UserData starts with a null-terminated UTF-16LE QueryName
            int maxChars = Math.Min(record.UserDataLength / 2, 260);
            var queryName = Marshal.PtrToStringUni(record.UserData, maxChars);
            if (!string.IsNullOrEmpty(queryName))
            {
                int nulIdx = queryName.IndexOf('\0');
                if (nulIdx > 0)
                    queryName = queryName[..nulIdx];

                OnDnsQueryEvent(record.EventHeader.ProcessId, queryName);
            }
        }
        catch { }
    }

    public void Stop()
    {
        Thread? threadToJoin = null;

        lock (_lock)
        {
            _running = false;
            if (_traceHandle != INVALID_PROCESSTRACE_HANDLE && _traceHandle != 0)
            {
                try { CloseTrace(_traceHandle); } catch { }
                _traceHandle = INVALID_PROCESSTRACE_HANDLE;
            }

            StopExistingSession();
            _sessionHandle = 0;
            threadToJoin = _consumerThread;
            _consumerThread = null;
            _recentBypassedDomains.Clear();
        }

        // Wait briefly for ProcessTrace to exit before freeing unmanaged logfile memory
        if (threadToJoin != null && threadToJoin.IsAlive && threadToJoin != Thread.CurrentThread)
        {
            try { threadToJoin.Join(TimeSpan.FromSeconds(2)); } catch { }
        }

        lock (_lock)
        {
            if (!_running)
            {
                FreeUnmanagedTraceMemory();
            }
        }
    }

    private void FreeUnmanagedTraceMemory()
    {
        if (_unmanagedLogfilePtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_unmanagedLogfilePtr);
            _unmanagedLogfilePtr = IntPtr.Zero;
        }
        if (_unmanagedLoggerNamePtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_unmanagedLoggerNamePtr);
            _unmanagedLoggerNamePtr = IntPtr.Zero;
        }
    }

    private static void ZeroMemory(IntPtr ptr, int length)
    {
        for (int i = 0; i < length; i++)
            Marshal.WriteByte(ptr, i, 0);
    }

    private static void StopExistingSession()
    {
        if (!OperatingSystem.IsWindows())
            return;

        int propsSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>() + (SessionName.Length + 2) * 2;
        IntPtr propsPtr = Marshal.AllocHGlobal(propsSize);
        try
        {
            ZeroMemory(propsPtr, propsSize);

            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER
                {
                    BufferSize = (uint)propsSize,
                    Flags = WNODE_FLAG_TRACED_GUID
                },
                LoggerNameOffset = (uint)Marshal.SizeOf<EVENT_TRACE_PROPERTIES>()
            };
            Marshal.StructureToPtr(props, propsPtr, false);
            ControlTraceW(0, SessionName, propsPtr, EVENT_TRACE_CONTROL_STOP);
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(propsPtr);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }
}
