package com.fireguard.android.core.engine

import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import com.fireguard.android.core.data.SettingsRepository
import com.fireguard.android.core.model.AppSettings
import com.fireguard.android.core.model.TunnelState
import com.fireguard.android.core.model.WgProfile
import com.fireguard.android.core.notification.TunnelNotificationManager
import com.fireguard.android.core.network.NetworkWatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * SingBoxService: Core Android VpnService implementation wrapping open-source
 * userspace sing-box engine (libbox + gVisor netstack).
 * 
 * Enforces:
 * - Single active connection
 * - Clamped MTU <= 1280
 * - IPv6 leak protection (ipv4_only)
 * - DoT Port 853 blocking
 * - Per-App split tunneling via VpnService.Builder.addDisallowedApplication
 * - Fail-closed Kill Switch handling
 */
class SingBoxService : VpnService() {

    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(Dispatchers.Main + serviceJob)

    private var tunInterface: ParcelFileDescriptor? = null
    private var libboxBridge: LibboxBridge? = null
    private lateinit var notificationManager: TunnelNotificationManager
    private var networkWatcher: NetworkWatcher? = null

    private var currentProfile: WgProfile? = null
    private var currentSettings: AppSettings? = null
    private var currentCidrs: List<String> = emptyList()
    private var isKillSwitchHolding: Boolean = false

    private val binder = LocalBinder()

    inner class LocalBinder : Binder() {
        fun getService(): SingBoxService = this@SingBoxService
    }

    override fun onCreate() {
        super.onCreate()
        notificationManager = TunnelNotificationManager(this)
        libboxBridge = LibboxBridge.create(this)
        Log.i(TAG, "SingBoxService created")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_CONNECT
        when (action) {
            ACTION_CONNECT -> {
                val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
                val settingsJson = intent?.getStringExtra(EXTRA_SETTINGS_JSON)
                val cidrsJson = intent?.getStringExtra(EXTRA_CIDRS_JSON)

                if (profileJson != null) {
                    val profile = try {
                        Json.decodeFromString<WgProfile>(profileJson)
                    } catch (e: Exception) {
                        null
                    }
                    val settings = try {
                        settingsJson?.let { Json.decodeFromString<AppSettings>(it) } ?: AppSettings()
                    } catch (e: Exception) {
                        AppSettings()
                    }
                    val cidrs = try {
                        cidrsJson?.let { Json.decodeFromString<List<String>>(it) } ?: emptyList()
                    } catch (e: Exception) {
                        emptyList()
                    }

                    if (profile != null) {
                        startTunnel(profile, settings, cidrs)
                    } else {
                        stopTunnel(isExplicitUserDisconnect = true, errorMessage = "Invalid profile data")
                    }
                }
            }
            ACTION_DISCONNECT -> {
                stopTunnel(isExplicitUserDisconnect = true, errorMessage = null)
            }
        }
        return START_NOT_STICKY
    }

    private fun startTunnel(profile: WgProfile, settings: AppSettings, cidrs: List<String>) {
        currentProfile = profile
        currentSettings = settings
        currentCidrs = cidrs

        serviceScope.launch(Dispatchers.IO) {
            try {
                SingBoxTunnelManager.updateState(TunnelState.Connecting)

                // 1. Start foreground service immediately with ongoing notification
                val notification = notificationManager.buildNotification(
                    title = "FireGuard is connecting…",
                    subtitle = profile.name,
                    isOngoing = true
                )
                startForeground(NOTIFICATION_ID, notification)

                // 2. Tear down any previous TUN interface cleanly (single active connection)
                tunInterface?.close()
                tunInterface = null
                libboxBridge?.stopBox()

                // 3. Configure Android VpnService TUN interface
                val builder = Builder()
                    .setSession("FireGuard - ${profile.name}")
                    .setMtu(minOf(profile.mtu, 1280)) // Path MTU clamped to 1280

                // Local IPv4 address configuration
                val localIpv4 = profile.address.split(",")
                    .map { it.trim() }
                    .firstOrNull { !it.contains(":") && it.contains("/") }
                    ?: "172.19.0.1/30"
                
                val ipParts = localIpv4.split("/")
                val ipStr = ipParts[0]
                val prefix = ipParts.getOrNull(1)?.toIntOrNull() ?: 30
                builder.addAddress(ipStr, prefix)

                // Default Route IPv4 (0.0.0.0/0). Note: IPv6 is intentionally omitted for IPv4-only leak protection
                builder.addRoute("0.0.0.0", 0)

                // Configure DNS servers
                profile.dns.split(",").forEach { dns ->
                    val cleanDns = dns.trim()
                    if (cleanDns.isNotBlank() && !cleanDns.contains(":")) {
                        try {
                            builder.addDnsServer(cleanDns)
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to add DNS: $cleanDns", e)
                        }
                    }
                }

                // Per-App Split Tunneling: Disallow selected packages from entering VPN tunnel
                settings.bypassedPackages.forEach { pkgName ->
                    try {
                        builder.addDisallowedApplication(pkgName)
                    } catch (e: Exception) {
                        Log.w(TAG, "Cannot bypass package $pkgName: ${e.message}")
                    }
                }

                builder.setBlocking(true)

                // Establish TUN interface
                val pfd = builder.establish()
                if (pfd == null) {
                    throw IllegalStateException("Failed to establish VpnService TUN interface")
                }
                tunInterface = pfd

                // 4. Generate sing-box config JSON
                val configJsonObject = SingBoxConfigGenerator.generate(profile, cidrs, settings)
                val configJsonStr = configJsonObject.toString()

                // 5. Start userspace sing-box engine via bridge
                val started = libboxBridge?.startBox(configJsonStr, pfd.fd) ?: false
                if (!started) {
                    throw IllegalStateException("sing-box core engine failed to start")
                }

                // 6. Setup NetworkWatcher for Wi-Fi / LTE auto-healing in background
                if (networkWatcher == null) {
                    networkWatcher = NetworkWatcher(this@SingBoxService, serviceScope) {
                        Log.i(TAG, "Network interface change detected. Auto-healing tunnel...")
                        val p = currentProfile
                        val s = currentSettings
                        val c = currentCidrs
                        if (p != null && s != null) {
                            startTunnel(p, s, c)
                        }
                    }
                    networkWatcher?.start()
                }

                // 7. Update notification to connected state ("FireGuard is active", tap-to-open, no speed tickers)
                val activeNotification = notificationManager.buildNotification(
                    title = "FireGuard is active",
                    subtitle = profile.name,
                    isOngoing = true
                )
                notificationManager.notify(NOTIFICATION_ID, activeNotification)

                isKillSwitchHolding = false
                SingBoxTunnelManager.updateActiveProfile(profile)
                SingBoxTunnelManager.updateState(TunnelState.Connected(profile.name))

                // Persist connection state for smart reboot auto-resume
                SettingsRepository(applicationContext).setWasConnected(true)
                Log.i(TAG, "FireGuard tunnel established successfully with ${profile.name}")

            } catch (e: Exception) {
                Log.e(TAG, "Failed to start FireGuard tunnel", e)
                if (settings.killSwitchEnabled && tunInterface != null) {
                    // In-app fail-closed kill switch: keep TUN interface open so traffic is trapped and does not leak
                    isKillSwitchHolding = true
                    libboxBridge?.stopBox()
                    val errorMsg = "Kill Switch Active: Unencrypted traffic blocked. Reconnecting…"
                    SingBoxTunnelManager.updateState(TunnelState.Error(errorMsg))
                    val ksNotification = notificationManager.buildNotification(
                        title = "FireGuard Kill Switch Active",
                        subtitle = "Traffic blocked to prevent leaks",
                        isOngoing = true
                    )
                    notificationManager.notify(NOTIFICATION_ID, ksNotification)
                } else {
                    SingBoxTunnelManager.updateState(TunnelState.Error(e.message ?: "Connection failed"))
                    stopTunnel(isExplicitUserDisconnect = false, errorMessage = e.message)
                }
            }
        }
    }

    private fun stopTunnel(isExplicitUserDisconnect: Boolean = true, errorMessage: String? = null) {
        serviceScope.launch(Dispatchers.IO) {
            SingBoxTunnelManager.updateState(TunnelState.Disconnecting)
            try {
                networkWatcher?.stop()
                networkWatcher = null
                libboxBridge?.stopBox()
                tunInterface?.close()
                tunInterface = null
                isKillSwitchHolding = false

                if (isExplicitUserDisconnect) {
                    SettingsRepository(applicationContext).setWasConnected(false)
                }
                Unit
            } catch (e: Exception) {
                Log.w(TAG, "Error closing tunnel interface", e)
                Unit
            } finally {
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
                if (errorMessage != null) {
                    SingBoxTunnelManager.updateState(TunnelState.Error(errorMessage))
                } else {
                    SingBoxTunnelManager.updateState(TunnelState.Disconnected)
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
        networkWatcher?.stop()
        networkWatcher = null
        libboxBridge?.stopBox()
        tunInterface?.close()
        tunInterface = null
        Log.i(TAG, "SingBoxService destroyed")
    }

    override fun onBind(intent: Intent?): IBinder = binder

    companion object {
        private const val TAG = "SingBoxService"
        const val NOTIFICATION_ID = 1001

        const val ACTION_CONNECT = "com.fireguard.android.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.fireguard.android.ACTION_DISCONNECT"

        const val EXTRA_PROFILE_JSON = "EXTRA_PROFILE_JSON"
        const val EXTRA_SETTINGS_JSON = "EXTRA_SETTINGS_JSON"
        const val EXTRA_CIDRS_JSON = "EXTRA_CIDRS_JSON"

        fun start(context: Context, profile: WgProfile, settings: AppSettings, cidrs: List<String>) {
            val intent = Intent(context, SingBoxService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_PROFILE_JSON, Json.encodeToString(profile))
                putExtra(EXTRA_SETTINGS_JSON, Json.encodeToString(settings))
                putExtra(EXTRA_CIDRS_JSON, Json.encodeToString(cidrs))
            }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, SingBoxService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }
    }
}
