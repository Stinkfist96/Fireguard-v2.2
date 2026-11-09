package com.fireguard.android.core.model

import java.util.UUID

/**
 * Active and recent network socket flow record for Live Traffic monitoring.
 */
data class ConnectionLog(
    val id: String = UUID.randomUUID().toString(),
    val timestamp: Long = System.currentTimeMillis(),
    val destinationAddress: String,
    val destinationPort: Int,
    val protocol: String = "TCP", // TCP or UDP
    val outbound: String,         // "direct" or "wireguard"
    val bytesUploaded: Long = 0L,
    val bytesDownloaded: Long = 0L,
    val processName: String? = null
)
