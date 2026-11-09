# 🔥 FireGuard - WireGuard & AmneziaWG Client with Wildcard Bypass

A modern, high-performance suite of **WireGuard** and **AmneziaWG (AWG)** clients featuring **Split Tunneling (Bypass Mode)** with full **Wildcard Domain Support** (e.g. `*.ir`, `*.bankmellat.ir`, `*.local`), IP CIDR routing, and anti-censorship DPI obfuscation.

FireGuard is available in three production-grade editions:
- 📱 **Android Edition** (`FireGuard_Android`): Jetpack Compose + sing-box (`libbox` + gVisor) with AmneziaWG, per-app split tunneling & automated GitHub Actions cloud builds.
- 💻 **C# .NET 8 Windows Edition** (`FireGuard_CSharp`): Self-contained single-file WPF desktop client, Authenticode signed, system tray integration, and embedded WireGuard NT service manager.
- 🐍 **Python Windows Edition** (Repository Root): CustomTkinter GUI with dynamic DNS proxy and `/32` Windows kernel route injection.

---

## 🚀 Quick Start: Android APK Download (Zero Local Setup)

No Android Studio or Android SDK is needed on your PC! GitHub Actions cloud runners automatically build and package the APK on every push or manual run.

### How to Get the Ready-to-Install APK:
1. Go to the [Actions tab](https://github.com/Stinkfist96/fireguard/actions) of this repository.
2. Select the latest run of **Build FireGuard Android APK**.
3. Scroll down to the **Artifacts** section at the bottom of the page.
4. Click **`FireGuard-Android-APK`** to download the zip file.
5. Extract the zip to find:
   - **`FireGuard.apk`**: Pre-signed, ready-to-install debug package. Send this directly to your phone, colleagues, or friends!
   - **`FireGuard-Android-Release-Unsigned.apk`**: Production release build, ready for custom release signing.
   - **`SHA256SUMS.txt`**: SHA-256 cryptographic checksums for release verification.
6. Transfer `FireGuard.apk` to your Android device, tap to install (enable "Install Unknown Apps" if prompted), and enjoy!

### How to Trigger a Cloud Build Manually:
1. In your GitHub repository, navigate to **Actions** → **Build FireGuard Android APK**.
2. Click the **Run workflow** dropdown button on the right.
3. Select your desired variant (`both`, `debug`, or `release`) and click **Run workflow**.
4. The build completes in ~2 minutes and your APK will be available in the run summary!

---

## 🌟 The Three FireGuard Editions

| Feature | 📱 Android Edition (`FireGuard_Android`) | 💻 C# Windows Edition (`FireGuard_CSharp`) | 🐍 Python Windows Edition (Root) |
| :--- | :--- | :--- | :--- |
| **Platform** | Android 8.0+ (API 26 - 34) | Windows 10 / 11 (x64) | Windows 10 / 11 (x64) |
| **Technology** | Kotlin, Jetpack Compose | C# .NET 8 WPF (Self-Contained) | Python 3.10+, CustomTkinter |
| **Core VPN Engine** | Open-Source `sing-box` (gVisor TUN) | Official WireGuard NT Service | Official WireGuard NT Service |
| **AmneziaWG (AWG) DPI Bypass** | ✅ Full (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1-H4`) | Planned / Protocol Passthrough | Config Editor Support |
| **Wildcard Domain Bypass** | ✅ Native routing rules (`.ir`) | ✅ Dynamic Split DNS Proxy | ✅ Dynamic Split DNS Proxy |
| **Per-App Split Tunneling** | ✅ Visual Package Selector | N/A (OS-level route table) | N/A (OS-level route table) |
| **IPv6 Leak Protection** | ✅ `strategy: ipv4_only` | ✅ IPv6 Blackhole (`2000::/3`) | ✅ IPv6 Filter |
| **Private DNS Leak Guard** | ✅ Blocks Port 853 (DoT) | ✅ Local DNS Bind | ✅ Local DNS Bind |
| **Distribution** | APK via GitHub Actions Cloud CI | Single `.exe` + Zip Package | Python Scripts / `run.bat` |
| **Tests** | Kotlin Unit Tests + Python Engine Suites | 267 Passing xUnit Automated Tests | Python unittest / pytest |

---

## 📁 Repository Organization

```
FireGuard/
├── .github/
│   └── workflows/
│       ├── build-apk.yml          # GitHub Actions: Automated Android APK Cloud Build & Release
│       ├── csharp-windows.yml     # GitHub Actions: CI build & tests for C# .NET 8 edition
│       └── python.yml             # GitHub Actions: CI tests for Python edition
│
├── FireGuard_Android/             # 📱 Android Edition
│   ├── app/
│   │   ├── build.gradle.kts       # Android app module config (SDK 34, Compose, CameraX)
│   │   ├── proguard-rules.pro     # Proguard obfuscation & optimization rules
│   │   └── src/
│   │       ├── main/              # Kotlin source, AndroidManifest, assets (iran_cidrs.json)
│   │       └── test/              # Unit tests (Parser, Wildcard, CIDR, ConfigGenerator)
│   ├── gradle/
│   │   ├── libs.versions.toml     # Gradle Version Catalog
│   │   └── wrapper/               # Gradle 8.6 wrapper properties & jar
│   ├── gradlew                    # Unix/Linux/macOS Gradle wrapper script (LF line endings)
│   ├── gradlew.bat                # Windows Gradle wrapper batch script
│   ├── build.gradle.kts           # Root Gradle build script
│   ├── settings.gradle.kts        # Root Gradle settings & repositories
│   ├── verify_android_engine.py   # Standalone Android engine verification runner
│   ├── test_edge_cases.py         # Android stress test & edge cases suite
│   └── README.md                  # Comprehensive Android documentation
│
├── FireGuard_CSharp/              # 💻 C# .NET 8 Native Windows Edition
│   ├── App.xaml / MainWindow.xaml # WPF Modern UI with instant Light/Dark mode
│   ├── FireGuard.csproj           # Self-contained single-file publish configuration
│   ├── FireGuard.sln              # Visual Studio solution file
│   ├── Services/                  # WireGuard NT manager, RouteManager, Split DNS proxy
│   ├── ViewModels/ / Models/      # MVVM architecture & reactive models
│   ├── tests/FireGuard.Tests/     # 267 comprehensive automated xUnit tests
│   ├── Setup_And_Trust_FireGuard.bat # Code-signing cert installer & SmartScreen bypass
│   └── README.md                  # Comprehensive C# edition documentation
│
├── core/                          # 🐍 Python Edition Core Logic
│   ├── wildcard_matcher.py        # Wildcard domain & CIDR evaluator
│   ├── route_manager.py           # Physical gateway detector & /32 route injector
│   ├── dns_proxy.py               # Local port 53 split DNS proxy
│   ├── wireguard_service.py       # WireGuard process wrapper
│   └── config_manager.py          # Profile management & JSON storage
├── ui/                            # 🐍 Python CustomTkinter GUI
│   ├── app.py                     # Main application window
│   └── tabs/                      # Tunnel, Split Tunnel, Routes, Test, and Logs tabs
├── data/
│   └── iran_cidrs.json            # Preloaded Iranian national IP subnets
├── tests/                         # 🐍 Python Unit Tests
│   ├── test_wildcard.py           # Wildcard matching test suite
│   └── test_dns_proxy.py          # DNS proxy test suite
├── main.py                        # Python application entry point
├── run.bat                        # Double-click Windows launcher for Python edition
├── requirements.txt               # Python package dependencies
├── pytest.ini                     # Pytest configuration
└── README.md                      # Unified repository guide
```

---

## 🛠️ How Wildcard Split Tunneling Works

```
┌────────────────────────────────────────────────────────────────────────┐
│                              Your Device                               │
│                                                                        │
│   Web Browser / App (e.g. visiting 'varzesh3.ir' or 'google.com')      │
│                                │                                       │
│                                ▼                                       │
│                 DNS Query on Split DNS Engine                          │
│                                │                                       │
│               ┌────────────────┴────────────────┐                      │
│               │   FireGuard Route Evaluator     │                      │
│               └────────────────┬────────────────┘                      │
│                                │                                       │
│                Matches '*.ir' wildcard pattern?                        │
│                     /                     \                            │
│           YES (e.g. varzesh3.ir)         NO (e.g. google.com)          │
│                   │                                 │                  │
│     1. Resolves IP: 185.143.234.238                 │                  │
│     2. Direct Routing (Bypass):                     │                  │
│        - Windows: /32 host route via Gateway        │                  │
│        - Android: sing-box 'direct' outbound        │                  │
│                   │                                 │                  │
│                   ▼                                 ▼                  │
│       ┌───────────────────────┐         ┌───────────────────────┐      │
│       │   Physical Gateway    │         │   WireGuard / AWG     │      │
│       │ (Wi-Fi 2 / Cellular)  │         │ (Encrypted VPN Pipe)  │      │
│       └───────────┬───────────┘         └───────────┬───────────┘      │
│                   │                                 │                  │
└───────────────────┼─────────────────────────────────┼──────────────────┘
                    ▼                                 ▼
             Domestic Iran ISP               International Internet
```

---

## 🧪 Running the Test Suites

FireGuard includes automated test suites across all three implementations:

### 1. C# Windows Edition (267 Tests):
```powershell
dotnet test FireGuard_CSharp/tests/FireGuard.Tests/FireGuard.Tests.csproj
```
*(All 267 unit and integration tests verify route management, DNS parsing, config serialization, and UI state).*

### 2. Android Edition Verification:
```powershell
# Python standalone engine verification
python FireGuard_Android/verify_android_engine.py
python FireGuard_Android/test_edge_cases.py

# Gradle Android unit tests (via Gradle Wrapper)
cd FireGuard_Android
./gradlew testDebugUnitTest
```

### 3. Python Edition Tests:
```powershell
python -m unittest tests/test_wildcard.py
```

---

## 📄 License & Credits

FireGuard is developed for privacy, digital freedom, and seamless access to domestic infrastructure while staying protected by international encrypted tunnels.
- WireGuard is a registered trademark of Jason A. Donenfeld.
- sing-box is an open-source project by SagerNet / Nekohasekai.
