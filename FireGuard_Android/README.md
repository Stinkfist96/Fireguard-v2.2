# FireGuard Android - WireGuard & AmneziaWG Client with *.ir Wildcard Bypass

A modern, high-performance Android client for **WireGuard** and **AmneziaWG (AWG)** powered by the open-source **sing-box** engine (libbox + gVisor netstack) via Android `VpnService`. Features dynamic split-tunneling with **Iranian wildcard domain bypass (`*.ir`)**, domestic Iranian CIDR routing, and Per-App split tunneling.

---

## 🌟 Key Architectural Features

1. **Core Engine**:
   - Open-source userspace **sing-box** engine (`io.nekohasekai.libbox` + gVisor userspace netstack).
   - Single active connection model with clean, seamless tunnel transitions.
2. **Supported Protocols**:
   - Vanilla WireGuard (`wireguard`).
   - **AmneziaWG (AWG)** obfuscation to bypass Iranian carrier Deep Packet Inspection (DPI):
     - Configurable Junk packets (`Jc`, `Jmin`, `Jmax`).
     - Init/response packet junk (`S1`, `S2`).
     - Custom magic headers (`H1`, `H2`, `H3`, `H4`).
3. **Advanced Network Protections**:
   - **Android 9+ Private DNS (DoT Port 853) Blocked**: Enforces fail-closed blocking of DNS-over-TLS to prevent DNS leaks past the tunnel.
   - **IPv6 Leak Protection**: Enforces `strategy: ipv4_only` and drops IPv6 leaks.
   - **Path MTU Clamped**: Automatically clamps interface MTU to 1280 to eliminate fragmentation across mobile carrier DPI boxes.
   - **Kill Switch**: In-app fail-closed toggle plus direct shortcut to Android system *"Block connections without VPN"*.
4. **User Interface (Jetpack Compose)**:
   - Minimalist style with modest FireGuard red accents.
   - Theme options: **Light Mode / Dark Mode / System Default** (launches in **Light Mode on first launch**).
   - Language: **English only**.
   - Modern Bottom Navigation with 4 tabs:
     1. **Home**: Shield connect button, active profile switcher, live ping, and connection status.
     2. **Bypass & Apps**: Domestic wildcard domains (`*.ir`), 249 national Iranian CIDRs, and Per-App Split Tunneling with app icons and checkboxes.
     3. **Live Traffic**: Real-time socket flow tracker (Direct vs Tunnel outbound metrics).
     4. **Settings & Tools**: Rule Simulator, in-app *"Update Domestic Rules"* button, real-time system logs, Kill Switch toggle, boot auto-resume toggle, and theme picker.
5. **Full Profile Import Suite**:
   - Import from `.conf` file via Android system file picker.
   - Paste from clipboard with automatic `.conf` / `awg://` URI parsing.
   - In-app visual editor for both WireGuard and AmneziaWG fields + raw `.conf` tab.
   - Camera QR-code scanner with CameraX and ZXing barcode analyzer.
6. **Background & System Resiliency**:
   - Simple ongoing notification: *"FireGuard is active"* with tap-to-open (no live speed tickers).
   - **Smart Auto-Resume**: Automatically reconnects on device reboot (`BOOT_COMPLETED`) if active before reboot.
   - **Auto-Healing**: `NetworkCallback` auto-heals and refreshes tunnel across Wi-Fi and Cellular (LTE/5G) network handovers.
7. **Domestic Rules**:
   - Pre-packaged offline rules (`iran_cidrs.json`) inside APK assets with in-app one-tap update button in Settings.

---

## 📁 Project Structure

```
FireGuard_Android/
├── app/
│   ├── build.gradle.kts
│   ├── proguard-rules.pro
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml
│       │   ├── assets/
│       │   │   └── iran_cidrs.json        # 249 pre-packaged Iranian national CIDRs
│       │   ├── res/                       # Colors, themes, vector drawables (ic_shield, etc.)
│       │   └── java/com/fireguard/android/
│       │       ├── FireGuardApp.kt
│       │       ├── MainActivity.kt
│       │       ├── core/
│       │       │   ├── engine/            # SingBoxService, SingBoxConfigGenerator, LibboxBridge, TunnelManager
│       │       │   ├── model/             # WgProfile, TunnelState, AppInfo, ConnectionLog, AppSettings
│       │       │   ├── parser/            # WgQuickParser (WireGuard & AmneziaWG conf, QR & URI parser)
│       │       │   ├── routing/           # WildcardMatcher, CidrMatcher, DomesticRulesRepository, RuleSimulator
│       │       │   ├── network/           # PingManager, NetworkWatcher, TrafficStatsTracker
│       │       │   ├── receiver/          # BootReceiver (Smart auto-resume)
│       │       │   ├── notification/      # TunnelNotificationManager ("FireGuard is active")
│       │       │   └── data/              # ProfileRepository, SettingsRepository, InstalledAppsRepository, LogRepository
│       │       └── ui/
│       │           ├── theme/             # Light default theme, FireGuard red accents, typography
│       │           ├── navigation/        # 4-tab modern bottom navigation
│       │           ├── components/        # ShieldButton, ConnectionStatusBadge
│       │           └── screens/           # Home, Bypass, LiveTraffic, Settings, ImportProfile
│       └── test/java/com/fireguard/android/ # Unit test suites (Parser, Wildcard, CIDR, Config, Simulator)
├── verify_android_engine.py               # Standalone test runner verifying engine & asset integrity
└── test_edge_cases.py                     # Stress test runner testing boundaries, hex headers, and CIDRs
```

---

## 🛠️ Building & Running

### Option 0: Automated Cloud Build via GitHub Actions (Recommended — Zero Local Setup)
No Android Studio or local Android SDK needed! GitHub's cloud servers compile and package the app automatically:
1. Push any commit to `main` (or go to **Actions** → **Build FireGuard Android APK** → **Run workflow**).
2. Wait ~2 minutes for the workflow to complete.
3. Under the workflow run summary, download the **`FireGuard-Android-APK`** zip artifact.
4. Extract and send **`FireGuard.apk`** straight to your phone, colleagues, or friends — it is pre-signed and ready to install immediately!
5. On release tags (`v*`), APKs are automatically published to the GitHub Releases page.

### Option 1: Android Studio
1. Open Android Studio.
2. Select **Open an Existing Project** and navigate to `FireGuard_Android`.
3. Allow Gradle to sync dependencies.
4. Run on an Android emulator or connected device (Android 8.0+ / API 26+).

### Option 2: Command Line (Gradle Wrapper)
```bash
# Linux / macOS
./gradlew assembleDebug

# Windows
.\gradlew.bat assembleDebug
```
The APK will be generated at `app/build/outputs/apk/debug/app-debug.apk`.

### Option 3: Running Unit Tests
```bash
./gradlew testDebugUnitTest
```
Or run the python verification test suites:
```powershell
python verify_android_engine.py
python test_edge_cases.py
```
