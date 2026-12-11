using System.IO;
using System.Xml.Linq;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class AutoStartManagerTests
{
    [Fact]
    public void BuildTaskXml_DisablesBatteryRestrictionsAndTimeLimit()
    {
        var xml = AutoStartManager.BuildTaskXml(@"C:\Tools\My & Apps\FireGuard.exe", "--minimized", @"DESKTOP\Alice");

        Assert.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml);
        Assert.Contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", xml);
        Assert.Contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml);
        Assert.Contains("<RunLevel>HighestAvailable</RunLevel>", xml);
        Assert.Contains("<Command>&quot;C:\\Tools\\My &amp; Apps\\FireGuard.exe&quot;</Command>", xml);
        Assert.Contains("<Arguments>--minimized</Arguments>", xml);
        Assert.Contains("<WorkingDirectory>C:\\Tools\\My &amp; Apps</WorkingDirectory>", xml);
        Assert.Contains("<UserId>DESKTOP\\Alice</UserId>", xml);
    }

    [Fact]
    public void NeedsRegistrationOrRepair_DetectsBatteryTrapInLegacyTaskXml()
    {
        var legacyXml = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Principals>
                <Principal id="Author">
                  <RunLevel>HighestAvailable</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>"C:\Users\Asus\Desktop\FireGuard.exe"</Command>
                  <Arguments>--minimized</Arguments>
                </Exec>
              </Actions>
            </Task>
            """;

        Assert.True(AutoStartManager.NeedsRegistrationOrRepair(legacyXml, @"C:\Users\Asus\Desktop\FireGuard.exe"));
    }

    [Fact]
    public void NeedsRegistrationOrRepair_ReturnsFalseWhenTaskAlreadyHealthy()
    {
        var healthyXml = AutoStartManager.BuildTaskXml(@"C:\Program Files\FireGuard\FireGuard.exe", "--minimized", @"PC\User");

        Assert.False(AutoStartManager.NeedsRegistrationOrRepair(healthyXml, @"C:\Program Files\FireGuard\FireGuard.exe"));
        // Different path still triggers update
        Assert.True(AutoStartManager.NeedsRegistrationOrRepair(healthyXml, @"D:\Portable\FireGuard.exe"));
    }

    [Fact]
    public void EnsureAutoStart_RepairsLegacyTaskWithBatterySafeXml()
    {
        var runner = new WireGuardServiceTests.MockProcessRunner();
        string? capturedXml = null;

        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("/Query", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(0,
                    "<Task><Settings><DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>true</StopIfGoingOnBatteries></Settings></Task>",
                    string.Empty);
            }

            if (args.Contains("/Create", StringComparison.OrdinalIgnoreCase))
            {
                var match = System.Text.RegularExpressions.Regex.Match(args, @"/XML\s+""([^""]+)""");
                Assert.True(match.Success);
                var xmlFile = match.Groups[1].Value;
                Assert.True(File.Exists(xmlFile));
                capturedXml = File.ReadAllText(xmlFile);
                return new ProcessResult(0, "SUCCESS", string.Empty);
            }

            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var mgr = new AutoStartManager(runner);
        var ok = mgr.EnsureAutoStart(@"C:\Apps\FireGuard.exe", "--minimized", @"PC\User");

        Assert.True(ok);
        Assert.NotNull(capturedXml);
        Assert.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", capturedXml);
        Assert.Contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", capturedXml);
        Assert.Contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", capturedXml);
    }

    [Fact]
    public void EnsureAutoStart_SkipsCreateWhenExistingTaskAlreadyHealthy()
    {
        var runner = new WireGuardServiceTests.MockProcessRunner();
        var healthyXml = AutoStartManager.BuildTaskXml(@"C:\Apps\FireGuard.exe", "--minimized", @"PC\User");

        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("/Query", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(0, healthyXml, string.Empty);
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var mgr = new AutoStartManager(runner);
        var ok = mgr.EnsureAutoStart(@"C:\Apps\FireGuard.exe", "--minimized", @"PC\User");

        Assert.True(ok);
        Assert.Single(runner.ExecutedCommands);
        Assert.Contains("/Query", runner.ExecutedCommands[0].Arguments);
    }

    [Fact]
    public void EnsureAutoStart_IgnoresNonFireGuardExecutables()
    {
        var runner = new WireGuardServiceTests.MockProcessRunner();
        var mgr = new AutoStartManager(runner);

        Assert.False(mgr.EnsureAutoStart(@"C:\Program Files\dotnet\dotnet.exe"));
        Assert.Empty(runner.ExecutedCommands);
        Assert.NotNull(mgr.LastError);
    }

    [Fact]
    public void EnsureAutoStart_WhenSchtasksFails_PopulatesLastErrorWithDetails()
    {
        var runner = new WireGuardServiceTests.MockProcessRunner();
        runner.ResponseHandler = (fileName, args, stdin) =>
        {
            if (args.Contains("/Query", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(1, string.Empty, "ERROR: The system cannot find the file specified.");
            }
            if (args.Contains("/Create", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessResult(1, string.Empty, "ERROR: Access is denied.");
            }
            return new ProcessResult(0, string.Empty, string.Empty);
        };

        var mgr = new AutoStartManager(runner);
        var ok = mgr.EnsureAutoStart(@"C:\Apps\FireGuard.exe", "--minimized", "S-1-5-21-1234-5678-1001");

        Assert.False(ok);
        Assert.NotNull(mgr.LastError);
        Assert.Contains("Access is denied", mgr.LastError);
    }

    [Fact]
    public void BuildTaskXml_ProducesWellFormedXmlWithSid()
    {
        var xml = AutoStartManager.BuildTaskXml(@"C:\Tools\FireGuard.exe", "--minimized", "S-1-5-21-100-200-1001");
        var doc = XDocument.Parse(xml);

        Assert.NotNull(doc.Root);
        Assert.Contains("<UserId>S-1-5-21-100-200-1001</UserId>", xml);
    }
}
