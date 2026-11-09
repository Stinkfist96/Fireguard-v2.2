package com.fireguard.android.core.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/**
 * PingManager: Measures network latency to the VPN endpoint or target host
 * via TCP connect handshake.
 */
object PingManager {

    suspend fun measurePing(host: String, port: Int = 53, timeoutMs: Int = 2500): Int? =
        withContext(Dispatchers.IO) {
            if (host.isBlank()) return@withContext null
            try {
                val startTime = System.currentTimeMillis()
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(host, port), timeoutMs)
                }
                val latency = (System.currentTimeMillis() - startTime).toInt()
                latency
            } catch (e: Exception) {
                // If TCP port is filtered or refused, try DNS resolution ping
                try {
                    val start = System.currentTimeMillis()
                    java.net.InetAddress.getByName(host)
                    (System.currentTimeMillis() - start).toInt()
                } catch (e2: Exception) {
                    null
                }
            }
        }
}
