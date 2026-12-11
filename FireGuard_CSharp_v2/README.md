# FireGuard VPN Client (.NET 8 WPF Standalone Edition)

FireGuard is a high-performance, enterprise-grade WireGuard client for Windows featuring automatic split-tunneling, Iranian national CIDR routing bypass, wildcard domain DNS interception, and seamless system tray operation.

---

## Key Features

1. **Standalone Single-File Executable**:
   - Built on .NET 8 (win-x64), self-contained, compressed single-file binary.
   - Requires **no external .NET runtimes or prerequisites** to be installed.
   - Official `wireguard.exe`, `wg.exe`, and `iran_cidrs.json` are embedded directly into the binary with automatic self-extraction.

2. **Smart Split-Tunnel Routing**:
   - Detects the physical network default gateway automatically, ignoring virtual, TAP, and VPN interfaces.
   - Injects Iranian national IP subnets (`data/iran_cidrs.json`) directly into the Windows routing table via physical gateway.
   - Built-in lightweight DNS proxy parses domain queries and dynamically adds route bypasses for wildcard rules (e.g., `*.ir`, `*.shaparak.ir`, `*.digikala.com`).

3. **IPv6 Leak Protection (Anti-Fingerprint Shield)**:
   - Injects an IPv6 blackhole / null route (`2000::/3` via loopback) to prevent direct ISP IPv6 traffic and WebRTC leaks.
   - Suppresses AAAA DNS queries in the split DNS proxy, eliminating dual-stack connection delays and fingerprinting.
   - Fully toggleable in the Bypass tab, integrated with crash recovery, and remembered in application settings.

4. **Multi-Tunnel & Service Integration**:
   - Manages official Windows WireGuard NT kernel services directly via Windows Service Control Manager (SCM).
   - Real-time interface polling, transfer throughput calculation (Rx/Tx), and live connection handshakes.
   - Detects already running WireGuard tunnels and seamlessly attaches to them.

5. **Security & Authenticode Code-Signing**:
   - Cryptographically signed with SHA-256 Authenticode certificate (`CN=FireGuard Security Technologies, O=FireGuard VPN, C=US`).
   - Trusted Root Certificate installer script included for seamless Windows SmartScreen bypass.

6. **Desktop & System Tray UX**:
   - Per-monitor DPI V2 aware WPF interface with instant dark/light theme switching.
   - System tray notifications, context menu with tunnel quick-toggle actions, and close/minimize-to-tray support.
   - Single-instance IPC server over loopback TCP with file import forwarding.

7. **Per-Application Bypass (Kernel WFP + Smart App DNS)**:
   - Uses the official WHQL-signed open-source `mullvad-split-tunnel.sys` (v1.3.0.0, dual-licensed MPL-2.0 / GPLv3, [mullvad/win-split-tunnel](https://github.com/mullvad/win-split-tunnel)) for atomic kernel-level per-process bypass with automatic child-process inheritance.
   - **Smart App DNS (Option 1A)**: Correlates Windows DNS Client queries via ETW (`Microsoft-Windows-DNS-Client`) so bypassed apps resolve domains using Domestic / ISP DNS without leaking global `/32` routes to non-bypassed apps.
   - Searchable **Bypass Apps** picker combining installed Windows applications, running processes, and manual `.exe` browsing.
   - Clean disconnect-on-exit lifecycle that always disconnects tunnels and resets kernel WFP filters before closing.

---

## Third-Party Licenses & Attribution

- **Mullvad Windows Split Tunnel Driver (`mullvad-split-tunnel.sys`)**: Copyright (C) Mullvad VPN AB, used under the **Mozilla Public License, Version 2.0 (MPL-2.0)**. Source code available at https://github.com/mullvad/win-split-tunnel.
- **WireGuard (`wireguard.exe`, `wg.exe`)**: Copyright (C) Jason A. Donenfeld / WireGuard LLC.

---

## Installation & First-Time Setup

### Option A: Automated Trusted Setup (Recommended)
1. Extract `FireGuard_CSharp_Package.zip` to a folder of your choice (e.g. `C:\Program Files\FireGuard\` or desktop).
2. Right-click `Setup_And_Trust_FireGuard.bat` and select **Run as Administrator**.
3. The script will:
   - Remove Windows Mark-of-the-Web (preventing SmartScreen warnings).
   - Install `FireGuard_RootCA.cer` into Windows Trusted Root and Trusted Publisher stores.
   - Create a Desktop shortcut (`FireGuard.lnk`).
   - Launch `FireGuard.exe`.

### Option B: Direct Execution
1. Double-click `FireGuard.exe`.
2. Accept the Windows UAC Administrator prompt (required to manage WireGuard network adapters and routing tables).

---

## Command-Line Usage

```bash
# Launch directly minimized to the Windows system tray (ideal for Windows startup / Task Scheduler)
FireGuard.exe --minimized

# Import one or more WireGuard .conf files directly into FireGuard
FireGuard.exe "C:\path\to\my_vpn.conf"

# Display CLI help
FireGuard.exe --help
```

---

## Technical Specifications

- **Target Architecture**: Windows x64 (Windows 10 / Windows 11)
- **Framework**: .NET 8.0 (Self-Contained Single-File)
- **UI Framework**: Windows Presentation Foundation (WPF) with PerMonitorV2 High-DPI
- **Signing**: Authenticode SHA-256 (Thumbprint: `78AB35C85E9834FD4DDA2F97D0A8E1DF18819472`)
- **Default Profile Storage**: `%APPDATA%\WireGuardSplitTunnel\profiles\`
- **Application Configuration**: `%APPDATA%\WireGuardSplitTunnel\app_config.json`
- **Application Logs**: `%APPDATA%\WireGuardSplitTunnel\app.log`
