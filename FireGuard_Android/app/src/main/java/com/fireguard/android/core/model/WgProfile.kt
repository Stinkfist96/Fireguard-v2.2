package com.fireguard.android.core.model

import kotlinx.serialization.Serializable
import java.util.UUID

/**
 * WireGuard and AmneziaWG (AWG) configuration profile model.
 * Supports standard WireGuard fields and AmneziaWG obfuscation parameters:
 * Jc, Jmin, Jmax, S1, S2, H1, H2, H3, H4 to bypass Iranian carrier DPI.
 */
@Serializable
data class WgProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "FireGuard Tunnel",
    
    // [Interface]
    val privateKey: String = "",
    val address: String = "10.8.0.2/24",
    val dns: String = "1.1.1.1, 8.8.8.8",
    val mtu: Int = 1280, // Clamped to 1280 to prevent packet fragmentation
    val listenPort: Int? = null,
    
    // [Peer]
    val publicKey: String = "",
    val presharedKey: String? = null,
    val endpointHost: String = "",
    val endpointPort: Int = 51820,
    val allowedIps: String = "0.0.0.0/0",
    val persistentKeepalive: Int = 25,
    val reserved: List<Int>? = null, // e.g. [0, 0, 0] for Cloudflare WARP
    
    // AmneziaWG (AWG) Obfuscation Parameters
    val isAmnezia: Boolean = false,
    val jc: Int = 4,        // Junk packet count (typically 1-128)
    val jmin: Int = 40,     // Junk packet min size in bytes
    val jmax: Int = 70,     // Junk packet max size in bytes
    val s1: Int = 15,       // Init packet junk size in bytes
    val s2: Int = 25,       // Response packet junk size in bytes
    val h1: Long = 1L,      // Handshake init packet magic header
    val h2: Long = 2L,      // Handshake response packet magic header
    val h3: Long = 3L,      // Underload packet magic header
    val h4: Long = 4L       // Transport packet magic header
) {
    val endpoint: String
        get() = if (endpointHost.isNotBlank()) "$endpointHost:$endpointPort" else ""

    /**
     * Validates configuration parameters.
     * Returns null if valid, or an error message string if invalid.
     */
    fun validate(): String? {
        if (name.isBlank()) return "Profile name cannot be empty"
        if (privateKey.isBlank()) return "Private key is required"
        if (publicKey.isBlank()) return "Peer public key is required"
        if (endpointHost.isBlank()) return "Endpoint host is required"
        if (endpointPort !in 1..65535) return "Invalid endpoint port ($endpointPort)"
        if (mtu !in 576..1500) return "MTU must be between 576 and 1500 (recommended 1280)"

        if (isAmnezia) {
            if (jc < 0 || jc > 255) return "Jc (junk packet count) must be between 0 and 255"
            if (jmin < 0 || jmin > 1280) return "Jmin must be between 0 and 1280"
            if (jmax < jmin || jmax > 1280) return "Jmax must be >= Jmin and <= 1280"
            if (s1 < 0 || s1 > 1280) return "S1 must be between 0 and 1280"
            if (s2 < 0 || s2 > 1280) return "S2 must be between 0 and 1280"
        }
        return null
    }
}
