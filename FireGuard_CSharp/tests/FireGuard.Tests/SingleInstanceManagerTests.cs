using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class SingleInstanceManagerTests
{
    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    [Fact]
    public async Task IsAlreadyRunningAsync_WhenNoServer_ReturnsFalse()
    {
        var port = GetFreePort();
        var result = await SingleInstanceManager.IsAlreadyRunningAsync(port, timeoutMs: 300);
        Assert.False(result);
    }

    [Fact]
    public async Task StartServer_ReceivesShowCommand_TriggersCallbackAndSendsAck()
    {
        var port = GetFreePort();
        using var manager = new SingleInstanceManager(port);

        var showTriggered = new TaskCompletionSource<bool>();
        manager.StartServer(
            onShowCallback: () => showTriggered.TrySetResult(true),
            onImportCallback: null);

        // Give server thread a moment to bind and listen
        await Task.Delay(50);

        Assert.True(manager.IsRunning);

        var running = await SingleInstanceManager.IsAlreadyRunningAsync(port, files: null, timeoutMs: 1500);
        Assert.True(running);

        var triggered = await Task.WhenAny(showTriggered.Task, Task.Delay(2000));
        Assert.Same(showTriggered.Task, triggered);
        Assert.True(await showTriggered.Task);
    }

    [Fact]
    public async Task StartServer_ReceivesImportCommand_TriggersImportCallback()
    {
        var port = GetFreePort();
        using var manager = new SingleInstanceManager(port);

        var tempFile = Path.GetTempFileName();
        try
        {
            var importTriggered = new TaskCompletionSource<IReadOnlyList<string>>();
            manager.StartServer(
                onShowCallback: () => { },
                onImportCallback: files => importTriggered.TrySetResult(files));

            await Task.Delay(50);

            var running = await SingleInstanceManager.IsAlreadyRunningAsync(port, files: new[] { tempFile }, timeoutMs: 1500);
            Assert.True(running);

            var triggered = await Task.WhenAny(importTriggered.Task, Task.Delay(2000));
            Assert.Same(importTriggered.Task, triggered);

            var receivedFiles = await importTriggered.Task;
            Assert.Single(receivedFiles);
            Assert.Equal(tempFile, receivedFiles[0], ignoreCase: true);
        }
        finally
        {
            if (File.Exists(tempFile))
                File.Delete(tempFile);
        }
    }

    [Fact]
    public void IsRunAsAdmin_DoesNotThrow()
    {
        var isAdmin = SingleInstanceManager.IsRunAsAdmin();
        // Should evaluate to true or false without exception
        Assert.True(isAdmin || !isAdmin);
    }

    [Fact]
    public void Dispose_IsIdempotent()
    {
        var port = GetFreePort();
        var manager = new SingleInstanceManager(port);
        manager.StartServer(() => { });
        manager.Dispose();
        manager.Dispose(); // second call should not throw
        Assert.False(manager.IsRunning);
    }
}
