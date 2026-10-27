using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Event args raised when a DNS domain is resolved to one or more IP addresses.
/// </summary>
public class DnsResolutionEventArgs : EventArgs
{
    public string Domain { get; set; } = "";
    public List<string> IpAddresses { get; set; } = new();
    public uint MinTtl { get; set; }
}

/// <summary>
/// A local DNS proxy that intercepts DNS queries on localhost, forwards them to an upstream
/// DNS server, and raises events when domains are resolved. This enables the split tunnel
/// manager to dynamically add bypass routes for matched domains.
/// </summary>
public class DnsInterceptor : IDisposable
{
    /// <summary>Raised when a DNS response containing A/AAAA records is received.</summary>
    public event EventHandler<DnsResolutionEventArgs>? DomainResolved;

    /// <summary>Raised for diagnostic log messages.</summary>
    public event EventHandler<string>? LogMessage;

    private UdpClient? _listener;
    private UdpClient? _upstreamClient;
    private readonly ConcurrentDictionary<ushort, IPEndPoint> _pendingQueries = new();
    private CancellationTokenSource? _cts;
    private string _upstreamDns = "8.8.8.8";
    private int _upstreamPort = 53;
    private int _listenPort = 53;
    private bool _isRunning;
    private bool _disposed;

    public bool IsRunning => _isRunning;

    /// <summary>
    /// Starts the DNS interceptor proxy on localhost.
    /// </summary>
    /// <param name="upstreamDns">Upstream DNS server to forward queries to.</param>
    /// <param name="listenPort">Local port to listen on (default: 53).</param>
    public void Start(string upstreamDns, int listenPort = 53)
    {
        if (_isRunning) return;

        _upstreamDns = upstreamDns;
        _listenPort = listenPort;
        _cts = new CancellationTokenSource();

        try
        {
            // Listener on localhost for client DNS queries
            _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, _listenPort));

            // Dedicated client for upstream DNS communication
            _upstreamClient = new UdpClient();
            _upstreamClient.Connect(IPAddress.Parse(_upstreamDns), _upstreamPort);

            _isRunning = true;
            Log($"DNS interceptor started on 127.0.0.1:{_listenPort} → upstream {_upstreamDns}:{_upstreamPort}");

            // Start the receive loops
            _ = Task.Run(() => ClientReceiveLoop(_cts.Token));
            _ = Task.Run(() => UpstreamReceiveLoop(_cts.Token));
        }
        catch (SocketException ex)
        {
            Log($"ERROR: Failed to start DNS interceptor on port {_listenPort}: {ex.Message}");
            Log("Hint: Another process may be using this port. Try stopping any DNS services.");
            _isRunning = false;
            _listener?.Dispose();
            _upstreamClient?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Stops the DNS interceptor and cleans up resources.
    /// </summary>
    public void Stop()
    {
        if (!_isRunning) return;

        _isRunning = false;
        _cts?.Cancel();

        try { _listener?.Close(); } catch { }
        try { _upstreamClient?.Close(); } catch { }

        _listener?.Dispose();
        _upstreamClient?.Dispose();
        _listener = null;
        _upstreamClient = null;
        _pendingQueries.Clear();

        Log("DNS interceptor stopped");
    }

    /// <summary>
    /// Receives DNS queries from local clients and forwards them upstream.
    /// </summary>
    private async Task ClientReceiveLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            try
            {
                var result = await _listener.ReceiveAsync(ct);
                var data = result.Buffer;
                var clientEndpoint = result.RemoteEndPoint;

                if (data.Length < 12) continue; // Minimum DNS header

                // Extract DNS transaction ID for tracking
                ushort txId = (ushort)((data[0] << 8) | data[1]);
                _pendingQueries[txId] = clientEndpoint;

                // Forward to upstream DNS
                if (_upstreamClient != null)
                {
                    await _upstreamClient.SendAsync(data, data.Length);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested)
                    Log($"Client receive error: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Receives DNS responses from the upstream server and forwards them back to clients.
    /// Also parses responses and raises DomainResolved events.
    /// </summary>
    private async Task UpstreamReceiveLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _upstreamClient != null)
        {
            try
            {
                var result = await _upstreamClient.ReceiveAsync(ct);
                var data = result.Buffer;

                if (data.Length < 12) continue;

                // Extract transaction ID
                ushort txId = (ushort)((data[0] << 8) | data[1]);

                // Forward response back to the original client
                if (_pendingQueries.TryRemove(txId, out var clientEndpoint) && _listener != null)
                {
                    try
                    {
                        await _listener.SendAsync(data, data.Length, clientEndpoint);
                    }
                    catch (ObjectDisposedException) { break; }
                }

                // Parse the response to extract domain → IP mappings
                var response = DnsPacketParser.TryParse(data, data.Length);
                if (response is { IsResponse: true, Answers.Count: > 0 })
                {
                    var ips = response.Answers
                        .Where(a => a.Type is 1 or 28) // A or AAAA records
                        .Select(a => a.Data)
                        .Where(ip => !string.IsNullOrEmpty(ip))
                        .Distinct()
                        .ToList();

                    if (ips.Count > 0 && !string.IsNullOrEmpty(response.QueryDomain))
                    {
                        var minTtl = response.Answers
                            .Where(a => a.Type is 1 or 28)
                            .Select(a => a.TTL)
                            .DefaultIfEmpty(300)
                            .Min();

                        DomainResolved?.Invoke(this, new DnsResolutionEventArgs
                        {
                            Domain = response.QueryDomain,
                            IpAddresses = ips,
                            MinTtl = minTtl
                        });
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested)
                    Log($"Upstream receive error: {ex.Message}");
            }
        }
    }

    private void Log(string message)
    {
        LogMessage?.Invoke(this, message);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
        _cts?.Dispose();
        GC.SuppressFinalize(this);
    }
}
