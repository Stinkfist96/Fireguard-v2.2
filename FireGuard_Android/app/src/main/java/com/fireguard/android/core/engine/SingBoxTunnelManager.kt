package com.fireguard.android.core.engine

import android.content.Context
import com.fireguard.android.core.model.AppSettings
import com.fireguard.android.core.model.TunnelState
import com.fireguard.android.core.model.WgProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * SingBoxTunnelManager: Application-wide singleton coordinator for VPN tunnel lifecycle,
 * state reporting, and single active connection enforcement.
 */
object SingBoxTunnelManager {

    private val _state = MutableStateFlow<TunnelState>(TunnelState.Disconnected)
    val state: StateFlow<TunnelState> = _state.asStateFlow()

    private val _activeProfile = MutableStateFlow<WgProfile?>(null)
    val activeProfile: StateFlow<WgProfile?> = _activeProfile.asStateFlow()

    private val _pingMs = MutableStateFlow<Int?>(null)
    val pingMs: StateFlow<Int?> = _pingMs.asStateFlow()

    fun updateState(newState: TunnelState) {
        _state.value = newState
        if (newState is TunnelState.Disconnected || newState is TunnelState.Error) {
            _pingMs.value = null
        }
    }

    fun updateActiveProfile(profile: WgProfile?) {
        _activeProfile.value = profile
    }

    fun updatePing(ms: Int?) {
        _pingMs.value = ms
    }

    fun connect(context: Context, profile: WgProfile, settings: AppSettings, cidrs: List<String>) {
        SingBoxService.start(context, profile, settings, cidrs)
    }

    fun disconnect(context: Context) {
        SingBoxService.stop(context)
    }

    val isConnected: Boolean
        get() = _state.value is TunnelState.Connected
}
