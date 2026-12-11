# FireGuard Lite 2.2

**FireGuard Lite 2.2** distributes the Windows WireGuard client — including **Split-Tunnel-Aware WFP Physical-Interface Leak Guard (`Block WebRTC / IP Leak`)**, **Dynamic WFP DNS Leak Guard**, **Browser Secure DNS (DoH) Diagnostics**, **Kernel WFP Per-Application Bypass**, **Smart App DNS**, unified **Address & App Split Tunneling**, and **IPv6 Leak Protection** — in a single-file binary using the shared Windows `.NET Desktop Runtime 8.0+` (8.0, 9.0, 10.0, or newer).

---

## What's New in 2.2

- **Split-Tunnel-Aware WFP Physical-Interface Leak Guard (`Block WebRTC / IP Leak`)**: Blocks non-bypassed outbound traffic on physical adapters (WebRTC STUN probes, interface-bound sockets, and reconnect leaks) using an auto-cleaned dynamic Windows Filtering Platform (WFP) session, while preserving WireGuard handshakes, corporate split tunnels, domestic domain/CIDR routes, LAN/DHCP, and bypassed applications.
- **Live WireGuard Endpoint Drift Sync**: Automatically tracks live peer endpoint IPs reported by `wg show` (supporting round-robin hostname endpoints and roaming peers without handshake drops).
- **Bypassed Launcher Child-Process Expansion**: Automatically permits running child/descendant executables spawned by bypassed apps (such as game launchers and auto-updaters) across WFP leak guards and Smart App DNS.

## Earlier in 2.1

- **Dynamic WFP DNS Leak Guard (`Block DNS Leak`)**: Blocks stray port-53 DNS fallback on physical adapters (Wi-Fi/Ethernet) using an auto-cleaned dynamic Windows Filtering Platform (WFP) session, while permitting FireGuard's split DNS proxy and explicitly bypassed apps.
- **Browser Secure DNS (DoH) Detection**: Read-only diagnostics for Chromium and Firefox Secure DNS settings and physical-adapter DNS servers that trigger automatic DoH upgrades bypassing local split-tunnel DNS.

---

## What is in this Package?

- **`FireGuard.exe`**: Single-file FireGuard 2.2 VPN client (with major-version roll-forward enabled for `.NET 8 / 9 / 10+`). Embeds official `wireguard.exe`, `wg.exe`, WHQL-signed `mullvad-split-tunnel.sys` (v1.3.0.0), UI icons, and the Iran GeoIP CIDR database.
- **`Setup_FireGuard.bat`**: One-click installer and in-place updater:
  - Checks whether **Microsoft .NET Desktop Runtime 8.0 or newer (x64)** is installed; if missing, installs `.NET 8` via Windows `winget` (or opens Microsoft's official download page).
  - Detects an existing FireGuard installation and updates `FireGuard.exe` in place (keeping active VPN tunnels connected).
  - Creates/updates the **`FireGuard`** Desktop shortcut and launches **FireGuard**.

---

## Quick Start

### Recommended (Fresh Install OR Update)
1. Extract `FireGuard_Lite_2.2.zip` to any folder.
2. Double-click **`Setup_FireGuard.bat`** (accept the Administrator UAC prompt).

### Direct Execution
- If the PC already has `.NET Desktop Runtime 8.0+ (x64)` installed, you can double-click **`FireGuard.exe`** directly. (If `.NET 8+` is missing, Windows will display Microsoft's built-in prompt to download it.)

---

## Technical Specifications & Attribution

- **Version**: 2.2.0 (FireGuard Lite 2.2)
- **Target Architecture**: Windows x64 (Windows 10 / Windows 11)
- **Deployment Mode**: Framework-Dependent Single-File Binary (`RollForward = Major`)
- **Prerequisite**: Microsoft .NET Desktop Runtime 8.0 or newer (x64)
- **Profile Storage**: `%APPDATA%\WireGuardSplitTunnel\profiles\`
- **Application Config**: `%APPDATA%\WireGuardSplitTunnel\app_config.json`
- **Split-Tunnel Kernel Driver**: `mullvad-split-tunnel.sys` (v1.3.0.0, WHQL-signed), Copyright (C) Mullvad VPN AB, used under the **Mozilla Public License, Version 2.0 (MPL-2.0)** — source at https://github.com/mullvad/win-split-tunnel.
