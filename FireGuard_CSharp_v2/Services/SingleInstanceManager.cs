using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;

namespace FireGuard.Services;

/// <summary>
/// Enforces single-instance execution via TCP IPC on 127.0.0.1:53069.
/// Allows secondary launches (e.g. from desktop shortcut or file associations)
/// to signal the primary instance without triggering a secondary UAC prompt.
/// </summary>
public class SingleInstanceManager : IDisposable
{
    public const int DefaultPort = 53069;
    private readonly int _port;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _listenerTask;
    private bool _disposed;

    public int Port => _port;
    public bool IsRunning => _listener != null && _cts != null && !_cts.IsCancellationRequested;

    public SingleInstanceManager(int port = DefaultPort)
    {
        _port = port;
    }

    /// <summary>
    /// Checks if another instance is already running by connecting to the local IPC port.
    /// If running, sends either SHOW or IMPORT [files] and waits for ACK.
    /// <summary>
    /// Checks if another instance is already running by connecting to the local IPC port.
    /// If running, sends either SHOW or IMPORT [files] and waits for ACK.
    /// </summary>
    public static bool IsAlreadyRunning(int port = DefaultPort, IEnumerable<string>? files = null, int timeoutMs = 1500)
    {
        return IsAlreadyRunningAsync(port, files, timeoutMs).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Asynchronously checks if another instance is already running by connecting to the local IPC port.
    /// </summary>
    public static async Task<bool> IsAlreadyRunningAsync(int port = DefaultPort, IEnumerable<string>? files = null, int timeoutMs = 1500)
    {
        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(timeoutMs);
            await client.ConnectAsync(IPAddress.Loopback, port, cts.Token).ConfigureAwait(false);

            using var stream = client.GetStream();
            stream.ReadTimeout = timeoutMs;
            stream.WriteTimeout = timeoutMs;

            string message;
            var fileList = files?.Where(f => !string.IsNullOrWhiteSpace(f) && File.Exists(f)).ToList();
            if (fileList != null && fileList.Count > 0)
            {
                message = "IMPORT " + string.Join("\n", fileList) + "\n";
            }
            else
            {
                message = "SHOW\n";
            }

            var bytes = Encoding.UTF8.GetBytes(message);
            await stream.WriteAsync(bytes, 0, bytes.Length, cts.Token).ConfigureAwait(false);
            await stream.FlushAsync(cts.Token).ConfigureAwait(false);

            var buffer = new byte[32];
            var bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cts.Token).ConfigureAwait(false);
            var response = Encoding.UTF8.GetString(buffer, 0, bytesRead);

            return response.Contains("ACK", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Starts the background IPC listener server.
    /// </summary>
    public void StartServer(Action onShowCallback, Action<IReadOnlyList<string>>? onImportCallback = null)
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(SingleInstanceManager));

        if (IsRunning)
            return;

        try
        {
            _cts = new CancellationTokenSource();
            _listener = new TcpListener(IPAddress.Loopback, _port);
            _listener.ExclusiveAddressUse = true;
            _listener.Start();

            _listenerTask = Task.Run(() => ListenLoopAsync(onShowCallback, onImportCallback, _cts.Token));
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[SingleInstanceManager] Could not bind port {_port}: {ex.Message}");
        }
    }

    private async Task ListenLoopAsync(Action onShow, Action<IReadOnlyList<string>>? onImport, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            try
            {
                var client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleClientAsync(client, onShow, onImport), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[SingleInstanceManager] Accept error: {ex.Message}");
                if (ct.IsCancellationRequested)
                    break;
            }
        }
    }

    private static async Task HandleClientAsync(TcpClient client, Action onShow, Action<IReadOnlyList<string>>? onImport)
    {
        using (client)
        {
            try
            {
                using var stream = client.GetStream();
                stream.ReadTimeout = 2000;
                stream.WriteTimeout = 2000;

                var buffer = new byte[65536];
                var bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                if (bytesRead > 0)
                {
                    var text = Encoding.UTF8.GetString(buffer, 0, bytesRead).Trim();
                    var ack = Encoding.UTF8.GetBytes("ACK\n");
                    await stream.WriteAsync(ack, 0, ack.Length).ConfigureAwait(false);
                    await stream.FlushAsync().ConfigureAwait(false);

                    if (text.StartsWith("IMPORT ", StringComparison.OrdinalIgnoreCase))
                    {
                        var payload = text.Substring(7).Trim();
                        var paths = payload
                            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                            .Where(File.Exists)
                            .ToList();

                        if (paths.Count > 0 && onImport != null)
                        {
                            onImport(paths);
                        }
                        else
                        {
                            onShow();
                        }
                    }
                    else if (text.Contains("SHOW", StringComparison.OrdinalIgnoreCase))
                    {
                        onShow();
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[SingleInstanceManager] Client handle error: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Checks whether current process is executing with Windows Administrator privileges.
    /// </summary>
    public static bool IsRunAsAdmin()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Relaunches the current executable with elevated administrator privileges (UAC prompt).
    /// </summary>
    public static bool RelaunchAsAdmin(string[]? args = null)
    {
        try
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath))
            {
                using var proc = Process.GetCurrentProcess();
                exePath = proc.MainModule?.FileName;
            }

            if (string.IsNullOrEmpty(exePath))
                return false;

            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            if (args != null && args.Length > 0)
            {
                startInfo.Arguments = string.Join(" ", args.Select(a => $"\"{a}\""));
            }

            Process.Start(startInfo);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Stop()
    {
        try
        {
            _cts?.Cancel();
            _listener?.Stop();
        }
        catch
        {
            // Ignore socket shutdown errors
        }
        finally
        {
            _listener = null;
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        Stop();
        _cts?.Dispose();
    }
}
