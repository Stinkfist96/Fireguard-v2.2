# AntiGravity Developer Guide for FireGuard

Welcome! This guide is written for **AntiGravity** and human developers working on **FireGuard**.

---

## 🛡️ Project Overview

**FireGuard** is an advanced Windows client for **WireGuard** featuring **dynamic split-tunneling (bypass mode)** with full **wildcard domain matching** (e.g. `*.ir`, `*.bankmellat.ir`), national GeoIP CIDR routing, and multi-tunnel support.

- **GUI Framework**: [CustomTkinter](https://customtkinter.tomschimansky.com/) (modern Windows 11 Fluent dark/light design).
- **Core Networking**: Embedded local DNS proxy (`127.0.0.1:53`) + dynamic `/32` Windows kernel host route injection (longest prefix match).
- **Service Management**: Dual-source monitoring via Windows Service Control Manager (`sc.exe`) and WireGuard tools (`wg.exe`, `wireguard.exe`).
- **Binary Distribution**: Standalone single-file executable built with PyInstaller with embedded `requireAdministrator` manifest.

---

## 📂 Codebase Architecture

```
FireGuard/
├── main.py                     # Entry point, single-instance verification, UAC relaunch
├── requirements.txt            # Python dependencies (customtkinter, pillow, pystray, dnspython)
├── run.bat                     # Auto-elevating launcher script
├── FireGuard.spec              # PyInstaller single-file build specification
├── version_info.txt            # Windows executable metadata and version resource
├── README.md                   # User documentation and architectural overview
│
├── core/                       # Core networking and system logic
│   ├── wireguard_service.py    # WireGuard adapter/service manager (dual sc.exe + wg.exe detection)
│   ├── dns_proxy.py            # Async DNS proxy on 127.0.0.1:53 with corporate & domestic routing
│   ├── route_manager.py        # Windows Kernel route table manager (route ADD / DELETE /32)
│   ├── wildcard_matcher.py     # Wildcard pattern evaluator (*.ir, subdomains, CIDRs)
│   ├── config_manager.py       # Configuration persister (%APPDATA%\WireGuardSplitTunnel\app_config.json)
│   ├── elevation.py            # Windows UAC token verification and elevation relauncher
│   ├── single_instance.py      # TCP IPC listener on 127.0.0.1:53069 (brings existing instance to front)
│   └── autostart.py            # Windows Task Scheduler elevated startup registration
│
├── ui/                         # User Interface (CustomTkinter)
│   ├── app.py                  # Main application window, status poller, multi-tunnel coordinator
│   ├── theme.py                # Color palette and theme definitions (light / dark)
│   ├── tray_manager.py         # System tray icon with live connection badge and context menu
│   ├── assets/                 # Icons (ICO and PNGs for tray, taskbar, sun/moon toggles)
│   └── tabs/                   # Tab views
│       ├── tunnel_tab.py       # Tunnel selection, metrics (RX/TX, handshake, listen port), activate
│       ├── split_tunnel_tab.py # Bypass rules manager (wildcard domains & CIDRs)
│       ├── routes_tab.py       # Active injected Windows kernel routes viewer & flush
│       ├── test_tab.py         # Rule simulator (test domains and routing before connecting)
│       └── logs_tab.py         # Real-time event log viewer
│
├── data/
│   └── iran_cidrs.json         # Optional national CIDR subnets for direct IP bypass
│
├── bin/                        # Bundled official WireGuard Windows binaries
│   ├── wireguard.exe           # Official WireGuard tunnel service manager
│   └── wg.exe                  # Official WireGuard interface control tool
│
├── src/
│   └── app.manifest            # Windows application manifest (requireAdministrator)
│
└── tests/
    ├── test_dns_proxy.py       # Unit tests for DNS proxy resolution and split routing
    └── test_wildcard.py        # Unit tests for domain and wildcard matching
```

---

## 🚀 Development Quick Start

### 1. Requirements
- Windows 10/11 (64-bit)
- Python 3.10+ (64-bit)
- Official WireGuard installed or use bundled binaries in `bin/`

### 2. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 3. Run in Development
FireGuard requires Administrator privileges to install WireGuard tunnel services and modify Windows routing tables.

Double-click `run.bat` or run in an elevated PowerShell:
```powershell
python main.py
```

---

## 🔨 Building the Standalone Executable

To compile into a single-file executable `dist\FireGuard.exe`:

```powershell
pip install pyinstaller
pyinstaller FireGuard.spec --noconfirm
```

Output binary: `dist\FireGuard.exe` (includes all assets, binaries, and Administrator manifest).

---

## ⚠️ Important Architectural Invariants

When editing FireGuard, always preserve these core design principles:

1. **Dual Ground Truth for Tunnel Status**:
   - `core/wireguard_service.py:get_active_interfaces()` must check BOTH `wg.exe show interfaces` AND Windows SCM (`sc.exe query type= service`).
   - WireGuard tunnels are registered as Windows Services: `WireGuardTunnel$<name>`. SCM `STATE: 4 RUNNING` is the authoritative ground truth on Windows.
2. **Persistent Poller**:
   - In `ui/app.py`, `_start_status_poller()` must run continuously as a daemon thread and never die from transient empty results or timeouts.
3. **No Accidental Teardown**:
   - Never call `stop_tunnel` or `stop_all_tunnels` when querying status or checking connectivity. Users may rely on active tunnels for remote management.
   - If a tunnel is already running in Windows, `connect_tunnel` must attach to it gracefully via `_attach_running_tunnel` rather than stopping and restarting it.
4. **Longest Prefix Route Matching**:
   - Default WireGuard route covers `0.0.0.0/0`. Injected bypass routes must use `/32` (`255.255.255.255`) pointing to the physical gateway IP, ensuring Windows routing table prioritization without routing loops.
5. **Title Bar Tagline**:
   - Maintain the title: `FireGuard (It's WireGuard but it's good. Brought to you by StinkfisT)`.
