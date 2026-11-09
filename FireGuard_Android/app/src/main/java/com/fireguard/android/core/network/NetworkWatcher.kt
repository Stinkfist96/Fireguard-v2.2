package com.fireguard.android.core.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import com.fireguard.android.core.engine.SingBoxTunnelManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * NetworkWatcher monitors Wi-Fi and Cellular connectivity transitions.
 * Ensures the tunnel auto-heals without user intervention when switching
 * between Wi-Fi and mobile networks.
 */
class NetworkWatcher(
    private val context: Context,
    private val scope: CoroutineScope,
    private val onNetworkChanged: () -> Unit
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private var lastNetwork: Network? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = connectivityManager.getNetworkCapabilities(network) ?: return
            val isInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            val isNotVpn = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

            if (isInternet && isNotVpn) {
                if (lastNetwork != null && lastNetwork != network) {
                    Log.i(TAG, "Network switched (e.g. Wi-Fi <-> Cellular). Auto-healing tunnel...")
                    scope.launch(Dispatchers.Default) {
                        delay(600) // Brief delay to stabilize new interface
                        if (SingBoxTunnelManager.isConnected) {
                            onNetworkChanged()
                        }
                    }
                }
                lastNetwork = network
            }
        }

        override fun onLost(network: Network) {
            if (lastNetwork == network) {
                lastNetwork = null
            }
        }
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivityManager.registerNetworkCallback(request, callback)
    }

    fun stop() {
        try {
            connectivityManager.unregisterNetworkCallback(callback)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to unregister network callback", e)
        }
    }

    companion object {
        private const val TAG = "NetworkWatcher"
    }
}
