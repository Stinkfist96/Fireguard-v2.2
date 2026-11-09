# FireGuard VPN Client (.NET 8 WPF Lite Edition)

FireGuard Lite is the ultra-compact, high-performance edition of FireGuard. By relying on the shared Windows .NET 8 Desktop Runtime instead of bundling a duplicate 60MB CLR engine inside every file, **FireGuard.exe is reduced from ~80 MB down to only ~21 MB** — while retaining 100% of the exact same features, security, routing engine, and performance.

---

## What is in this Package?

- **`FireGuard.exe`** (~21 MB): The high-performance, Authenticode-signed single-file VPN client.
- **`Setup_And_Trust_FireGuard_Lite.bat`**: Automated one-click installer. Installs the security certificate, checks whether `.NET Desktop Runtime 8.0` is installed on Windows, automatically downloads and installs it from Microsoft if missing, creates a desktop shortcut, and launches FireGuard.
- **`Launch_FireGuard.bat`**: Quick launcher that ensures the .NET 8 Desktop Runtime is installed before starting.
- **`FireGuard_RootCA.cer`**: Cryptographic Root CA certificate for Windows SmartScreen trust.

---

## Quick Start / First-Time Setup

### Method 1: Automated Trusted Setup (Recommended)
1. Extract `FireGuard_CSharp_Lite_Package.zip` to any folder.
2. Right-click **`Setup_And_Trust_FireGuard_Lite.bat`** and select **Run as Administrator**.
3. The script will automatically:
   - Strip Windows Mark-of-the-Web (bypassing SmartScreen alerts).
   - Register `FireGuard_RootCA.cer` into Windows Trusted Root store.
   - Detect if **Microsoft .NET Desktop Runtime 8.0** is installed; if not, it automatically downloads and installs it silently from Microsoft's official servers.
   - Create a Desktop shortcut (`FireGuard Lite.lnk`).
   - Launch `FireGuard.exe`.

### Method 2: Direct Execution
- If your system already has .NET 8 Desktop Runtime installed (common on modern Windows 10/11), simply double-click **`FireGuard.exe`** directly!
- If the runtime is missing, Windows will display a prompt with a direct link to install it from Microsoft in one click.

---

## Technical Specifications (Lite Edition)

- **Target Architecture**: Windows x64 (Windows 10 / Windows 11)
- **Deployment Mode**: Framework-Dependent Single-File Binary
- **Executable Size**: ~21 MB (includes embedded official `wireguard.exe`, `wg.exe`, and GeoIP databases)
- **Prerequisite**: Microsoft .NET Desktop Runtime 8.0 (auto-installed via `Setup_And_Trust_FireGuard_Lite.bat`)
- **Digital Signature**: Authenticode SHA-256 (Thumbprint: `78AB35C85E9834FD4DDA2F97D0A8E1DF18819472`)
- **Profile Storage**: `%APPDATA%\WireGuardSplitTunnel\profiles\`
- **Application Config**: `%APPDATA%\WireGuardSplitTunnel\app_config.json`
