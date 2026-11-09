using System.IO;
using FireGuard.Models;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class WireGuardServiceTests : IDisposable
{
    private readonly string _testTunnelsDir;
    private readonly string _dummyWireGuardExe;
    private readonly string _dummyWgExe;

    public WireGuardServiceTests()
    {
        _testTunnelsDir = Path.Combine(Path.GetTempPath(), $"wireguard_test_tunnels_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_testTunnelsDir);

        _dummyWireGuardExe = Path.Combine(_testTunnelsDir, "wireguard.exe");
        File.WriteAllText(_dummyWireGuardExe, "dummy");

        _dummyWgExe = Path.Combine(_testTunnelsDir, "wg.exe");
        File.WriteAllText(_dummyWgExe, "dummy");
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_testTunnelsDir))
            {
                Directory.Delete(_testTunnelsDir, recursive: true);
            }
        }
        catch { }
    }

    public class MockProcessRunner : IProcessRunner
    {
        public List<(string FileName, string Arguments, string? Stdin)> ExecutedCommands { get; } = new();
        public Dictionary<string, ProcessResult> CommandResponses { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Func<string, string, string?, ProcessResult>? ResponseHandler { get; set; }

        public ProcessResult Run(string fileName, string arguments, string? stdinInput = null, int timeoutMs = 5000)
        {
            ExecutedCommands.Add((fileName, arguments, stdinInput));

            if (ResponseHandler != null)
            {
                return ResponseHandler(fileName, arguments, stdinInput);
            }

            var fullKey = $"{fileName} {arguments}".Trim();
            if (CommandResponses.TryGetValue(fullKey, out var directMatch))
            {
                return directMatch;
            }

            foreach (var kvp in CommandResponses)
            {
                if (fullKey.Contains(kvp.Key, StringComparison.OrdinalIgnoreCase) || arguments.Contains(kvp.Key, StringComparison.OrdinalIgnoreCase))
                {
                    return kvp.Value;
                }
            }

            return new ProcessResult(0, string.Empty, string.Empty);
        }

        public Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdinInput = null, int timeoutMs = 5000, CancellationToken ct = default)
        {
            return Task.FromResult(Run(fileName, arguments, stdinInput, timeoutMs));
        }
    }

    public class MockDnsCacheFlusher : IDnsCacheFlusher
    {
        public int FlushCount { get; private set; }
        public bool FlushDns()
        {
            FlushCount++;
            return true;
        }
    }

    [Fact]
    public void SanitizeTunnelName_ValidAndInvalidCharacters_SanitizesCorrectly()
    {
        Assert.Equal("office_vpn", WireGuardService.SanitizeTunnelName("office_vpn"));
        Assert.Equal("work-tunnel.1", WireGuardService.SanitizeTunnelName("work-tunnel.1"));
        Assert.Equal("my_tunnel", WireGuardService.SanitizeTunnelName("my tunnel"));
        Assert.Equal("vpntest", WireGuardService.SanitizeTunnelName("vpn@test#$!"));
        Assert.Equal("wg_splittunnel", WireGuardService.SanitizeTunnelName("   "));
        Assert.Equal("wg_splittunnel", WireGuardService.SanitizeTunnelName("!@#$%^&*()"));
    }

    [Fact]
    public void IsInstalled_ReflectsFileExistence()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        var svcInstalled = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);
        Assert.True(svcInstalled.IsInstalled);

        var svcNotInstalled = new WireGuardService(@"C:\non_existent_dir_12345\wireguard.exe", null, runner, flusher, _testTunnelsDir);
        Assert.False(svcNotInstalled.IsInstalled);
    }

    [Fact]
    public void GetActiveInterfaces_CombinesWgShowAndScQuery()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        // 1. wg.exe show interfaces returns two tunnels
        runner.CommandResponses["show interfaces"] = new ProcessResult(0, "interface_wg1 interface_wg2\n", string.Empty);

        // 2. sc.exe query type= service returns interface_wg2 and interface_wg3 in RUNNING state,
        // and stopped_tunnel in STOPPED state, plus unrelated DHCP service
        var scOutput =
            "SERVICE_NAME: Dhcp\n" +
            "DISPLAY_NAME: DHCP Client\n" +
            "        STATE              : 4  RUNNING\n" +
            "\n" +
            "SERVICE_NAME: WireGuardTunnel$interface_wg2\n" +
            "DISPLAY_NAME: WireGuard Tunnel: interface_wg2\n" +
            "        STATE              : 4  RUNNING\n" +
            "\n" +
            "SERVICE_NAME: WireGuardTunnel$interface_wg3\n" +
            "DISPLAY_NAME: WireGuard Tunnel: interface_wg3\n" +
            "        STATE              : 4  RUNNING\n" +
            "\n" +
            "SERVICE_NAME: WireGuardTunnel$stopped_tunnel\n" +
            "DISPLAY_NAME: WireGuard Tunnel: stopped_tunnel\n" +
            "        STATE              : 1  STOPPED\n";

        runner.CommandResponses["query type= service"] = new ProcessResult(0, scOutput, string.Empty);

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);
        var active = service.GetActiveInterfaces();

        Assert.Equal(3, active.Count);
        Assert.Contains("interface_wg1", active);
        Assert.Contains("interface_wg2", active);
        Assert.Contains("interface_wg3", active);
        Assert.DoesNotContain("stopped_tunnel", active);
        Assert.DoesNotContain("Dhcp", active);
    }

    [Fact]
    public void GetTunnelStatus_ParsesScmAndWgMetrics()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        // sc.exe query WireGuardTunnel$my_vpn
        runner.CommandResponses["query \"WireGuardTunnel$my_vpn\""] = new ProcessResult(0, "STATE : 4 RUNNING", string.Empty);

        // wg.exe show "my_vpn"
        var wgShowOutput =
            "interface: my_vpn\n" +
            "  public key: pub_key_123=\n" +
            "  private key: (hidden)\n" +
            "  listening port: 51820\n" +
            "\n" +
            "peer: peer_pub_key_abc=\n" +
            "  endpoint: 198.51.100.10:51820\n" +
            "  allowed ips: 0.0.0.0/0\n" +
            "  latest handshake: 1 minute, 15 seconds ago\n" +
            "  transfer: 4.82 MiB received, 12.30 MiB sent\n" +
            "  persistent keepalive: every 25 seconds\n";

        runner.CommandResponses["show \"my_vpn\""] = new ProcessResult(0, wgShowOutput, string.Empty);

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);
        var status = service.GetTunnelStatus("my_vpn");

        Assert.True(status.IsRunning);
        Assert.Equal("my_vpn", status.TunnelName);
        Assert.Equal("51820", status.ListenPort);
        Assert.Equal("198.51.100.10:51820", status.Endpoint);
        Assert.Equal("0.0.0.0/0", status.AllowedIps);
        Assert.Equal("1 minute, 15 seconds ago", status.LatestHandshake);
        Assert.Equal("4.82 MiB", status.TransferRx);
        Assert.Equal("12.30 MiB", status.TransferTx);
    }

    [Fact]
    public void ParseWgShowMetrics_MultiPeer_PreservesFirstPeerDetails()
    {
        var output =
            "interface: office\n" +
            "  listening port: 54321\n" +
            "\n" +
            "peer: peer1\n" +
            "  endpoint: 10.0.0.1:51820\n" +
            "  allowed ips: 10.0.0.0/24\n" +
            "  latest handshake: 5 seconds ago\n" +
            "  transfer: 100 KiB received, 200 KiB sent\n" +
            "\n" +
            "peer: peer2\n" +
            "  endpoint: 10.0.0.2:51820\n" +
            "  allowed ips: 10.0.1.0/24\n" +
            "  latest handshake: None\n" +
            "  transfer: 0 B received, 0 B sent\n";

        var status = new TunnelLiveStatus("office");
        WireGuardService.ParseWgShowMetrics(output, status);

        Assert.Equal("54321", status.ListenPort);
        Assert.Equal("10.0.0.1:51820", status.Endpoint);
        Assert.Equal("10.0.0.0/24", status.AllowedIps);
        Assert.Equal("5 seconds ago", status.LatestHandshake);
        Assert.Equal("100 KiB", status.TransferRx);
        Assert.Equal("200 KiB", status.TransferTx);
    }

    [Fact]
    public void StartTunnel_DefaultGatewayConfig_RewritesConfigAndFlushesDns()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        // Return RUNNING when sc.exe queries WireGuardTunnel$my_tunnel
        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("query \"WireGuardTunnel$my_tunnel\"", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(0, "STATE : 4 RUNNING", string.Empty);
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);

        var rawConfig =
            "[Interface]\n" +
            "PrivateKey = aaaa\n" +
            "Address = 10.8.0.2/24\n" +
            "DNS = 1.1.1.1\n" +
            "MTU = 1420\n" +
            "[Peer]\n" +
            "PublicKey = bbbb\n" +
            "Endpoint = 203.0.113.1:51820\n" +
            "AllowedIPs = 0.0.0.0/0, ::/0\n";

        var (success, msg) = service.StartTunnel(
            "my_tunnel",
            rawConfig,
            useSplitDns: true,
            pollIntervalMs: 10,
            maxPollAttempts: 3
        );

        Assert.True(success);
        Assert.Equal("Connected successfully", msg);
        Assert.Equal("my_tunnel", service.ActiveTunnelName);
        Assert.NotNull(service.TempConfigPath);
        Assert.True(File.Exists(service.TempConfigPath));

        // Verify config rewriting on disk
        var writtenConfig = File.ReadAllText(service.TempConfigPath);
        Assert.Contains("DNS = 127.0.0.1", writtenConfig);
        Assert.Contains("MTU = 1280", writtenConfig);
        Assert.Contains("0.0.0.0/1, 128.0.0.0/1", writtenConfig);
        Assert.DoesNotContain("::/0", writtenConfig);

        // Verify command execution
        Assert.Contains(runner.ExecutedCommands, c => c.Arguments.Contains("/installtunnelservice"));
        Assert.True(flusher.FlushCount >= 1);
    }

    [Fact]
    public void StartTunnel_IntranetConfig_PreservesAllowedIps()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("query \"WireGuardTunnel$company_vpn\"", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(0, "STATE : 4 RUNNING", string.Empty);
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);

        var rawConfig =
            "[Interface]\n" +
            "PrivateKey = aaaa\n" +
            "Address = 172.16.0.2/24\n" +
            "DNS = 172.17.0.10, mmid.ir\n" +
            "MTU = 1400\n" +
            "[Peer]\n" +
            "PublicKey = bbbb\n" +
            "Endpoint = 198.51.100.5:51820\n" +
            "AllowedIPs = 172.16.0.0/12, 10.0.0.0/8\n";

        var (success, _) = service.StartTunnel(
            "company_vpn",
            rawConfig,
            useSplitDns: true,
            pollIntervalMs: 10,
            maxPollAttempts: 3
        );

        Assert.True(success);
        var written = File.ReadAllText(service.TempConfigPath!);
        Assert.Contains("DNS = 127.0.0.1", written);
        Assert.Contains("MTU = 1400", written); // MTU not clamped on intranet
        Assert.Contains("172.16.0.0/12, 10.0.0.0/8", written); // AllowedIPs preserved
    }

    [Fact]
    public void StartTunnel_ServiceFailsToStart_ReturnsError()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        // Never returns RUNNING
        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("query \"WireGuardTunnel$fail_tunnel\"", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(0, "STATE : 1 STOPPED", string.Empty);
            }
            if (args.Contains("/installtunnelservice"))
            {
                return new ProcessResult(1, string.Empty, "Error creating adapter");
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);

        var (success, msg) = service.StartTunnel(
            "fail_tunnel",
            "[Interface]\nPrivateKey=a\n[Peer]\nPublicKey=b\nAllowedIPs=0.0.0.0/0\n",
            useSplitDns: true,
            pollIntervalMs: 10,
            maxPollAttempts: 2
        );

        Assert.False(success);
        Assert.Contains("Error creating adapter", msg);
    }

    [Fact]
    public void StopTunnel_UninstallsServiceAndClearsActiveTunnel()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir)
        {
            ActiveTunnelName = "target_tunnel"
        };

        var stopped = service.StopTunnel("target_tunnel");

        Assert.True(stopped);
        Assert.Null(service.ActiveTunnelName);
        Assert.Contains(runner.ExecutedCommands, c => c.Arguments.Contains("/uninstalltunnelservice \"target_tunnel\""));
        Assert.True(flusher.FlushCount >= 1);
    }

    [Fact]
    public void StopAllTunnels_DiscoversAndStopsAllServices()
    {
        var runner = new MockProcessRunner();
        var flusher = new MockDnsCacheFlusher();

        var scOutput =
            "SERVICE_NAME: WireGuardTunnel$t1\n" +
            "        STATE              : 4  RUNNING\n" +
            "SERVICE_NAME: WireGuardTunnel$t2\n" +
            "        STATE              : 4  RUNNING\n";

        runner.CommandResponses["query type= service state= all"] = new ProcessResult(0, scOutput, string.Empty);

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, flusher, _testTunnelsDir);
        service.StopAllTunnels();

        Assert.Contains(runner.ExecutedCommands, c => c.Arguments.Contains("/uninstalltunnelservice \"t1\""));
        Assert.Contains(runner.ExecutedCommands, c => c.Arguments.Contains("/uninstalltunnelservice \"t2\""));
    }

    [Fact]
    public void GetPublicKey_SendsPrivateKeyViaStdin()
    {
        var runner = new MockProcessRunner();
        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args == "pubkey" && stdin == "private_key_abc")
            {
                return new ProcessResult(0, "public_key_xyz\n", string.Empty);
            }
            return new ProcessResult(-1, string.Empty, "error");
        };

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, null, _testTunnelsDir);
        var pub = service.GetPublicKey("private_key_abc");

        Assert.Equal("public_key_xyz", pub);
    }

    [Fact]
    public void GetListenPort_ReturnsCleanPort()
    {
        var runner = new MockProcessRunner();
        runner.CommandResponses["show \"my_tun\" listen-port"] = new ProcessResult(0, "51820\n", string.Empty);

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, null, _testTunnelsDir);
        var port = service.GetListenPort("my_tun");

        Assert.Equal("51820", port);
    }

    [Fact]
    public void StartTunnel_FailsFastWithoutPollingOnNonZeroExitCode()
    {
        var runner = new MockProcessRunner();
        int pollQueries = 0;

        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("/installtunnelservice"))
            {
                return new ProcessResult(1, string.Empty, "Access is denied (must run as administrator)");
            }
            if (args.Contains("query \"WireGuardTunnel$"))
            {
                pollQueries++;
                return new ProcessResult(0, "STATE : 1 STOPPED", string.Empty);
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var service = new WireGuardService(_dummyWireGuardExe, _dummyWgExe, runner, null, _testTunnelsDir);
        var (success, msg) = service.StartTunnel(
            "fast_fail",
            "[Interface]\nPrivateKey=a\n[Peer]\nPublicKey=b\nAllowedIPs=0.0.0.0/0\n",
            useSplitDns: true,
            pollIntervalMs: 50,
            maxPollAttempts: 10
        );

        Assert.False(success);
        Assert.Contains("Access is denied", msg);
        // Fast-fail: Should not have polled SCM for 10 attempts!
        Assert.Equal(0, pollQueries);
    }

    [Fact]
    public void ParseWgShowMetrics_MultiPeer_DoesNotStompNonZeroTraffic()
    {
        var output =
            "interface: dual_peer\n" +
            "  listening port: 51820\n" +
            "\n" +
            "peer: peer_primary\n" +
            "  endpoint: 198.51.100.1:51820\n" +
            "  allowed ips: 10.0.0.0/24\n" +
            "  latest handshake: 10 seconds ago\n" +
            "  transfer: 5.2 MiB received, 18.7 MiB sent\n" +
            "\n" +
            "peer: peer_secondary\n" +
            "  endpoint: 198.51.100.2:51820\n" +
            "  allowed ips: 10.0.1.0/24\n" +
            "  latest handshake: 2 hours ago\n" +
            "  transfer: 12 KiB received, 4 KiB sent\n";

        var status = new TunnelLiveStatus("dual_peer");
        WireGuardService.ParseWgShowMetrics(output, status);

        // Should preserve primary active peer's metrics and not let secondary peer overwrite
        Assert.Equal("198.51.100.1:51820", status.Endpoint);
        Assert.Equal("10.0.0.0/24", status.AllowedIps);
        Assert.Equal("5.2 MiB", status.TransferRx);
        Assert.Equal("18.7 MiB", status.TransferTx);
    }

    [Fact]
    public void FindOrExtractBinary_FindsOrExtracts_WgExeSuccessfully()
    {
        var path = WireGuardService.FindOrExtractBinary("wg.exe");
        Assert.NotNull(path);
        Assert.True(File.Exists(path));
        Assert.True(new FileInfo(path).Length > 0);
    }

    [Fact]
    public void FindOrExtractBinary_FindsOrExtracts_WireGuardExeSuccessfully()
    {
        var path = WireGuardService.FindOrExtractBinary("wireguard.exe");
        Assert.NotNull(path);
        Assert.True(File.Exists(path));
        Assert.True(new FileInfo(path).Length > 0);
    }

    [Fact]
    public void ExtractEmbeddedBinary_WgExe_ExtractsToCustomDirectory()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FireGuard_Test_Extract_" + Guid.NewGuid().ToString("N"));
        try
        {
            var extracted = WireGuardService.ExtractEmbeddedBinary("wg.exe", tempDir, tempDir);
            Assert.NotNull(extracted);
            Assert.True(File.Exists(extracted));
            var len = new FileInfo(extracted).Length;
            Assert.True(len > 10000, $"Expected wg.exe length > 10KB, got {len}");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void ExtractEmbeddedBinary_WireGuardExe_ExtractsToCustomDirectory()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FireGuard_Test_Extract_" + Guid.NewGuid().ToString("N"));
        try
        {
            var extracted = WireGuardService.ExtractEmbeddedBinary("wireguard.exe", tempDir, tempDir);
            Assert.NotNull(extracted);
            Assert.True(File.Exists(extracted));
            var len = new FileInfo(extracted).Length;
            Assert.True(len > 1000000, $"Expected wireguard.exe length > 1MB, got {len}");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void ExtractEmbeddedBinary_RepairsTruncatedCorruptFile()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FireGuard_Test_Repair_" + Guid.NewGuid().ToString("N"));
        try
        {
            var targetDir = Path.Combine(tempDir, "WireGuard");
            Directory.CreateDirectory(targetDir);
            var corruptPath = Path.Combine(targetDir, "wg.exe");
            File.WriteAllBytes(corruptPath, new byte[] { 0x01, 0x02, 0x03, 0x04 }); // 4-byte corrupt dummy

            var extracted = WireGuardService.ExtractEmbeddedBinary("wg.exe", tempDir, tempDir);
            Assert.NotNull(extracted);
            Assert.Equal(corruptPath, extracted);
            var repairedLen = new FileInfo(extracted).Length;
            Assert.True(repairedLen > 10000, $"Expected repaired wg.exe length > 10KB, got {repairedLen}");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
