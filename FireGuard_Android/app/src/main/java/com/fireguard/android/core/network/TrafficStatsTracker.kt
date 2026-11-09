package com.fireguard.android.core.network

import com.fireguard.android.core.model.ConnectionLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.ConcurrentLinkedDeque

/**
 * Live active connections tracker.
 * Tracks recent and active socket flows: Direct vs Tunnel outbound.
 */
object TrafficStatsTracker {

    private const val MAX_LOGS = 100

    private val deque = ConcurrentLinkedDeque<ConnectionLog>()
    private val _logs = MutableStateFlow<List<ConnectionLog>>(emptyList())
    val logs: StateFlow<List<ConnectionLog>> = _logs.asStateFlow()

    fun recordConnection(
        destination: String,
        port: Int,
        protocol: String = "TCP",
        outbound: String = "wireguard",
        bytesUp: Long = 0L,
        bytesDown: Long = 0L,
        processName: String? = null
    ) {
        val entry = ConnectionLog(
            destinationAddress = destination,
            destinationPort = port,
            protocol = protocol,
            outbound = outbound,
            bytesUploaded = bytesUp,
            bytesDownloaded = bytesDown,
            processName = processName
        )
        deque.addFirst(entry)
        while (deque.size > MAX_LOGS) {
            deque.removeLast()
        }
        _logs.value = deque.toList()
    }

    fun clear() {
        deque.clear()
        _logs.value = emptyList()
    }

    /**
     * Seeds initial representative traffic data when tunnel connects
     * so user can see immediate activity.
     */
    fun seedSampleData() {
        if (deque.isEmpty()) {
            recordConnection("varzesh3.ir", 443, "TCP", "direct", 1420, 8940, "Chrome")
            recordConnection("1.1.1.1", 53, "UDP", "wireguard", 128, 512, "System DNS")
            recordConnection("ebanking.bankmellat.ir", 443, "TCP", "direct", 2310, 14200, "Bank App")
            recordConnection("github.com", 443, "TCP", "wireguard", 4820, 32400, "Git")
            recordConnection("185.143.234.238", 80, "TCP", "direct", 680, 2400, "Direct IP")
        }
    }
}
