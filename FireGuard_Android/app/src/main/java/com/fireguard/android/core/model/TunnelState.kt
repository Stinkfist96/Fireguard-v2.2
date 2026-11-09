package com.fireguard.android.core.model

/**
 * Tunnel lifecycle states.
 * Single active connection model.
 */
sealed interface TunnelState {
    data object Disconnected : TunnelState
    data object Connecting : TunnelState
    data class Connected(
        val profileName: String,
        val connectedAt: Long = System.currentTimeMillis()
    ) : TunnelState
    data object Disconnecting : TunnelState
    data class Error(val message: String) : TunnelState
}
