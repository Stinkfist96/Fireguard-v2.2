using System.Diagnostics;
using System.IO;
using System.Security;
using System.Security.Principal;
using System.Text;

namespace FireGuard.Services;

/// <summary>
/// Manages elevated Windows Task Scheduler auto-start registration for FireGuard.
/// Ensures the logon task is configured to run on battery power (DisallowStartIfOnBatteries=false,
/// StopIfGoingOnBatteries=false) and never auto-terminates after 72 hours (ExecutionTimeLimit=PT0S).
/// </summary>
public class AutoStartManager
{
    public const string TaskName = "FireGuardAutoStart";
    public const string DefaultArguments = "--minimized";

    private readonly IProcessRunner _runner;

    /// <summary>
    /// Diagnostic error message from the most recent failed operation, if any.
    /// </summary>
    public string? LastError { get; private set; }

    public AutoStartManager(IProcessRunner? runner = null)
    {
        _runner = runner ?? new DefaultProcessRunner();
    }

    /// <summary>
    /// Builds a Windows Task Scheduler v1.2 XML definition for FireGuard logon startup
    /// that runs elevated, works on battery power, and never stops when switching to battery or after 72h.
    /// </summary>
    public static string BuildTaskXml(string exePath, string arguments = DefaultArguments, string? userId = null)
    {
        if (string.IsNullOrWhiteSpace(exePath))
            throw new ArgumentException("Executable path cannot be empty.", nameof(exePath));

        var cleanExe = exePath.Trim().Trim('"');
        var workingDir = Path.GetDirectoryName(cleanExe) ?? string.Empty;

        var escapedCommand = SecurityElement.Escape($"\"{cleanExe}\"");
        var escapedArgs = SecurityElement.Escape(arguments ?? string.Empty);
        var escapedWorkDir = SecurityElement.Escape(workingDir);
        var escapedUserId = !string.IsNullOrWhiteSpace(userId) ? SecurityElement.Escape(userId.Trim()) : null;

        var sb = new StringBuilder();
        sb.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
        sb.AppendLine("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">");
        sb.AppendLine("  <RegistrationInfo>");
        sb.AppendLine("    <Description>Launches FireGuard VPN minimized to system tray at user logon with highest privileges.</Description>");
        sb.AppendLine("  </RegistrationInfo>");
        sb.AppendLine("  <Triggers>");
        sb.AppendLine("    <LogonTrigger>");
        sb.AppendLine("      <Enabled>true</Enabled>");
        if (!string.IsNullOrEmpty(escapedUserId))
        {
            sb.AppendLine($"      <UserId>{escapedUserId}</UserId>");
        }
        sb.AppendLine("    </LogonTrigger>");
        sb.AppendLine("  </Triggers>");
        sb.AppendLine("  <Principals>");
        sb.AppendLine("    <Principal id=\"Author\">");
        if (!string.IsNullOrEmpty(escapedUserId))
        {
            sb.AppendLine($"      <UserId>{escapedUserId}</UserId>");
        }
        sb.AppendLine("      <LogonType>InteractiveToken</LogonType>");
        sb.AppendLine("      <RunLevel>HighestAvailable</RunLevel>");
        sb.AppendLine("    </Principal>");
        sb.AppendLine("  </Principals>");
        sb.AppendLine("  <Settings>");
        sb.AppendLine("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
        sb.AppendLine("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
        sb.AppendLine("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
        sb.AppendLine("    <AllowHardTerminate>false</AllowHardTerminate>");
        sb.AppendLine("    <StartWhenAvailable>true</StartWhenAvailable>");
        sb.AppendLine("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>");
        sb.AppendLine("    <IdleSettings>");
        sb.AppendLine("      <StopOnIdleEnd>false</StopOnIdleEnd>");
        sb.AppendLine("      <RestartOnIdle>false</RestartOnIdle>");
        sb.AppendLine("    </IdleSettings>");
        sb.AppendLine("    <AllowStartOnDemand>true</AllowStartOnDemand>");
        sb.AppendLine("    <Enabled>true</Enabled>");
        sb.AppendLine("    <Hidden>false</Hidden>");
        sb.AppendLine("    <RunOnlyIfIdle>false</RunOnlyIfIdle>");
        sb.AppendLine("    <WakeToRun>false</WakeToRun>");
        sb.AppendLine("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
        sb.AppendLine("    <Priority>7</Priority>");
        sb.AppendLine("  </Settings>");
        sb.AppendLine("  <Actions Context=\"Author\">");
        sb.AppendLine("    <Exec>");
        sb.AppendLine($"      <Command>{escapedCommand}</Command>");
        if (!string.IsNullOrEmpty(escapedArgs))
        {
            sb.AppendLine($"      <Arguments>{escapedArgs}</Arguments>");
        }
        if (!string.IsNullOrEmpty(escapedWorkDir))
        {
            sb.AppendLine($"      <WorkingDirectory>{escapedWorkDir}</WorkingDirectory>");
        }
        sb.AppendLine("    </Exec>");
        sb.AppendLine("  </Actions>");
        sb.AppendLine("</Task>");
        return sb.ToString();
    }

    /// <summary>
    /// Determines whether an existing Task Scheduler XML definition needs to be created or repaired
    /// (for example, if battery restrictions are enabled, ExecutionTimeLimit is not PT0S, or the path changed).
    /// </summary>
    public static bool NeedsRegistrationOrRepair(string? existingXml, string expectedExePath)
    {
        if (string.IsNullOrWhiteSpace(existingXml))
            return true;

        var cleanExpected = expectedExePath.Trim().Trim('"');
        var escapedExpected = SecurityElement.Escape(cleanExpected);

        bool hasBatteryStartOk = existingXml.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", StringComparison.OrdinalIgnoreCase);
        bool hasBatteryStopOk = existingXml.Contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", StringComparison.OrdinalIgnoreCase);
        bool hasUnlimitedRuntime = existingXml.Contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", StringComparison.OrdinalIgnoreCase);
        bool hasHighestRunLevel = existingXml.Contains("<RunLevel>HighestAvailable</RunLevel>", StringComparison.OrdinalIgnoreCase);
        bool hasExpectedPath = existingXml.Contains(cleanExpected, StringComparison.OrdinalIgnoreCase) ||
                               (!string.IsNullOrEmpty(escapedExpected) && existingXml.Contains(escapedExpected, StringComparison.OrdinalIgnoreCase));

        return !(hasBatteryStartOk && hasBatteryStopOk && hasUnlimitedRuntime && hasHighestRunLevel && hasExpectedPath);
    }

    /// <summary>
    /// Ensures the elevated FireGuardAutoStart scheduled task exists and is configured properly
    /// for laptops (runs on battery, never killed when unplugged, no 72h execution limit).
    /// </summary>
    public bool EnsureAutoStart(string? exePath = null, string arguments = DefaultArguments, string? userId = null)
    {
        LastError = null;
        var resolvedExe = ResolveExePath(exePath);
        if (string.IsNullOrEmpty(resolvedExe))
        {
            LastError = "Could not resolve executable path.";
            return false;
        }

        // Avoid registering dotnet.exe or test runners as autostart
        var fileName = Path.GetFileName(resolvedExe);
        if (!fileName.Equals("FireGuard.exe", StringComparison.OrdinalIgnoreCase))
        {
            LastError = $"Skipped non-FireGuard host executable: {fileName}";
            return false;
        }

        // 1. Check existing task XML first so we skip writes when already healthy
        try
        {
            var queryRes = _runner.Run("schtasks.exe", $"/Query /TN \"{TaskName}\" /XML", timeoutMs: 5000);
            if (queryRes.ExitCode == 0 && !NeedsRegistrationOrRepair(queryRes.StandardOutput, resolvedExe))
            {
                return true;
            }
        }
        catch
        {
            // Proceed to create/repair
        }

        // 2. Create or repair task using battery-safe XML (preferring Windows SID over DOMAIN\Name)
        var resolvedUser = userId ?? GetCurrentWindowsUserSidOrName();
        var xml = BuildTaskXml(resolvedExe, arguments, resolvedUser);
        var tempXmlPath = Path.Combine(Path.GetTempPath(), $"fireguard_autostart_{Guid.NewGuid():N}.xml");

        try
        {
            File.WriteAllText(tempXmlPath, xml, Encoding.Unicode);
            var createRes = _runner.Run("schtasks.exe", $"/Create /TN \"{TaskName}\" /XML \"{tempXmlPath}\" /F", timeoutMs: 8000);
            if (createRes.ExitCode == 0)
            {
                return true;
            }

            var detail = !string.IsNullOrWhiteSpace(createRes.StandardError)
                ? createRes.StandardError.Trim()
                : createRes.StandardOutput.Trim();
            LastError = $"schtasks /Create failed (exit {createRes.ExitCode}): {detail}";
            return false;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            return false;
        }
        finally
        {
            try
            {
                if (File.Exists(tempXmlPath))
                {
                    File.Delete(tempXmlPath);
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// Removes the FireGuardAutoStart scheduled task if present.
    /// </summary>
    public bool DisableAutoStart()
    {
        try
        {
            var res = _runner.Run("schtasks.exe", $"/Delete /TN \"{TaskName}\" /F", timeoutMs: 5000);
            return res.ExitCode == 0 ||
                   res.StandardError.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
                   res.StandardError.Contains("does not exist", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static string? ResolveExePath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
            return explicitPath.Trim().Trim('"');

        try
        {
            var procPath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(procPath))
                return procPath;
        }
        catch { }

        try
        {
            return Process.GetCurrentProcess().MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }

    private static string? GetCurrentWindowsUserSidOrName()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            // Prefer the Windows SID (e.g. S-1-5-21-...) because Task Scheduler XML
            // accepts SIDs reliably across local, Microsoft, AzureAD, and renamed accounts.
            return identity.User?.Value ?? identity.Name;
        }
        catch
        {
            return null;
        }
    }
}
