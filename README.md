# FireGuard - WireGuard Windows Client with Split Tunneling (*.ir Wildcard Bypass)

A modern, high-performance Windows client for **WireGuard** featuring **Split Tunneling (Bypass Mode)** with full **Wildcard Domain Support** (e.g. `*.ir`, `*.bankmellat.ir`, `*.local`) and IP CIDR routing.

---

## 🌟 Key Features

1. **Wildcard Domain Bypass (`*.ir`)**:
   - Add `*.ir` to bypass **ALL** Iranian domains (`varzesh3.ir`, `tehran.ir`, `ebanking.bankmellat.ir`, `gov.ir`, etc.) from the VPN.
   - Traffic to matched domains routes directly through your local physical network gateway (Wi-Fi or Ethernet), while all international traffic remains fully encrypted and tunneled through WireGuard.
2. **Dynamic Route Injection (Longest Prefix Match)**:
   - When a domain matching `*.ir` is resolved, the embedded DNS Proxy dynamically extracts the resolved IPv4/IPv6 addresses and injects `/32` host routes pointing to your physical gateway.
   - In IP routing, a `/32` host route has maximum priority over the default WireGuard route (`0.0.0.0/0`), guaranteeing 100% bypass without DNS leaks.
3. **Modern Windows 11 GUI (CustomTkinter)**:
   - Sleek Dark / Light theme.
   - One-click Connect / Disconnect button.
   - Real-time data transfer metrics (↓ received / ↑ sent) and handshake monitor.
   - WireGuard `.conf` file importer and built-in configuration editor.
4. **Interactive Rule Simulator (Test Tab)**:
   - Test any domain (e.g., `varzesh3.ir`, `google.com`, `tehran.ir`) before or during connection.
   - Instantly shows whether it matches `*.ir`, which gateway it routes through, and its resolved IP status.
5. **Active Bypass Routes Viewer**:
   - Inspect all active `/32` routes currently injected into the Windows Kernel routing table.
   - 1-click "Clear All Routes" button.
6. **Automatic Crash Cleanup & UAC Elevation**:
   - Windows routes are automatically tracked and flushed when disconnecting or exiting.
   - Built-in UAC elevation prompts for Administrator privileges required by Windows routing and WireGuard services.
7. **Optional National GeoIP CIDR Pre-loading**:
   - Pre-loads ~150 core Iranian ASN subnets for direct IP bypass (useful for apps connecting by IP without DNS).

---

## 🚀 How to Run

### Method 1: Double-Click Launcher (Recommended)
Simply double-click:
```
run.bat
```

### Method 2: Command Line (PowerShell / Command Prompt)
Run with Python:
```powershell
pip install -r requirements.txt
python main.py
```

> **Note**: Windows requires Administrator privileges to modify routing tables and manage the WireGuard tunnel service. When you launch the app, Windows will display the standard UAC prompt ("Allow this app to make changes to your device"). Click **Yes**.

---

## 🛠️ How Wildcard Split Tunneling Works Under the Hood

```
┌────────────────────────────────────────────────────────────────────────┐
│                              Your Windows PC                           │
│                                                                        │
│   Web Browser / App (e.g. visiting 'varzesh3.ir' or 'google.com')      │
│                                │                                       │
│                                ▼                                       │
│                 DNS Query on 127.0.0.1:53                              │
│                                │                                       │
│               ┌────────────────┴────────────────┐                      │
│               │  Embedded Split Tunnel DNS Proxy│                      │
│               └────────────────┬────────────────┘                      │
│                                │                                       │
│                Matches '*.ir' wildcard pattern?                        │
│                     /                     \                            │
│           YES (e.g. varzesh3.ir)         NO (e.g. google.com)          │
│                   │                                 │                  │
│     1. Resolves IP: 185.143.234.238                 │                  │
│     2. Injects /32 Host Route:                      │                  │
│        'route ADD 185.143.234.238                   │                  │
│         MASK 255.255.255.255 192.168.1.1'           │                  │
│                   │                                 │                  │
│                   ▼                                 ▼                  │
│       ┌───────────────────────┐         ┌───────────────────────┐      │
│       │   Physical Gateway    │         │   WireGuard Tunnel    │      │
│       │ (Wi-Fi 2 / Ethernet)  │         │ (Encrypted VPN Pipe)  │      │
│       └───────────┬───────────┘         └───────────┬───────────┘      │
│                   │                                 │                  │
└───────────────────┼─────────────────────────────────┼──────────────────┘
                    ▼                                 ▼
             Domestic Iran ISP               International Internet
```

1. **DNS Interception**: When connected, WireGuard's interface DNS is pointed to `127.0.0.1:53` where the app's DNS proxy listens.
2. **Wildcard Evaluation**: Incoming domain queries are matched against `WildcardMatcher` (`*.ir`, `*.domain`, exact domains, etc.).
3. **Route Injection**: If matched, resolved IPs are immediately injected as `/32` host routes pointing to your physical gateway (`192.168.1.1`).
4. **Longest Prefix Routing**: In the Windows TCP/IP stack, `/32` (host mask `255.255.255.255`) strictly takes precedence over WireGuard's default `0.0.0.0/0` route. Traffic to that IP flows directly out your physical network interface!
5. **Clean Dismantle**: When you disconnect, all added routes are automatically deleted, restoring your network to its original state.

---

## 📁 Project Structure

```
WireGuardSplitTunnel/
├── core/
│   ├── wildcard_matcher.py   # Pattern matcher for *.ir, wildcards, CIDRs
│   ├── route_manager.py      # Physical gateway detector & /32 route injector
│   ├── dns_proxy.py          # Local UDP port 53 DNS proxy & resolver
│   ├── wireguard_service.py  # Wrapper around wireguard.exe & wg.exe
│   ├── config_manager.py     # JSON configuration and profiles persistence
│   └── elevation.py          # Windows UAC elevation utility
├── ui/
│   ├── app.py                # Main window layout & tab management
│   ├── theme.py              # Visual styles and colors
│   └── tabs/
│       ├── tunnel_tab.py     # Connect/Disconnect, metrics, profile editor
│       ├── split_tunnel_tab.py # Bypass list (*.ir), presets, GeoIP
│       ├── routes_tab.py     # Live table of injected bypass routes
│       ├── test_tab.py       # Rule Simulator & DNS resolver tester
│       └── logs_tab.py       # Real-time event log with filter & export
├── data/
│   └── iran_cidrs.json       # Preloaded Iranian national IP subnets
├── tests/
│   ├── test_wildcard.py      # Unit tests for *.ir wildcard matching
│   └── test_dns_proxy.py     # Unit tests for DNS proxy & route injection
├── main.py                   # App entry point
├── run.bat                   # Double-click launcher
└── README.md                 # Documentation
```

---

## 🧪 Unit Tests

Run the included automated tests anytime:
```powershell
py tests/test_wildcard.py
py tests/test_dns_proxy.py
```
Both test suites verify pattern matching and DNS route injection independently.
