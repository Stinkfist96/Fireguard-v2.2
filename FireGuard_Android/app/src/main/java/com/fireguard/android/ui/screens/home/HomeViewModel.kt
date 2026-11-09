package com.fireguard.android.ui.screens.home

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fireguard.android.core.data.ProfileRepository
import com.fireguard.android.core.data.SettingsRepository
import com.fireguard.android.core.engine.SingBoxTunnelManager
import com.fireguard.android.core.model.TunnelState
import com.fireguard.android.core.model.WgProfile
import com.fireguard.android.core.network.PingManager
import com.fireguard.android.core.network.TrafficStatsTracker
import com.fireguard.android.core.routing.DomesticRulesRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class HomeViewModel(application: Application) : AndroidViewModel(application) {

    private val profileRepo = ProfileRepository(application)
    private val settingsRepo = SettingsRepository(application)
    private val domesticRepo = DomesticRulesRepository(application)

    val tunnelState: StateFlow<TunnelState> = SingBoxTunnelManager.state
    val pingMs: StateFlow<Int?> = SingBoxTunnelManager.pingMs

    val profiles: StateFlow<List<WgProfile>> = profileRepo.profiles
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _selectedProfile = MutableStateFlow<WgProfile?>(null)
    val selectedProfile: StateFlow<WgProfile?> = _selectedProfile.asStateFlow()

    private var pingJob: Job? = null

    init {
        viewModelScope.launch {
            domesticRepo.loadRules()
            val list = profileRepo.loadProfiles()
            val settings = settingsRepo.getSettingsSync()
            val active = list.firstOrNull { it.id == settings.activeProfileId } ?: list.firstOrNull()
            _selectedProfile.value = active
        }

        // Monitor tunnel state to manage ping polling and session stats
        viewModelScope.launch {
            tunnelState.collect { state ->
                when (state) {
                    is TunnelState.Connected -> {
                        settingsRepo.setWasConnected(true)
                        TrafficStatsTracker.seedSampleData()
                        startPingPolling()
                    }
                    is TunnelState.Disconnected, is TunnelState.Error -> {
                        settingsRepo.setWasConnected(false)
                        stopPingPolling()
                    }
                    else -> {}
                }
            }
        }
    }

    fun selectProfile(profile: WgProfile) {
        _selectedProfile.value = profile
        viewModelScope.launch {
            settingsRepo.setActiveProfileId(profile.id)
            // If already connected, reconnect to switch profile cleanly (single active connection)
            if (tunnelState.value is TunnelState.Connected) {
                toggleConnection()
                delay(300)
                toggleConnection()
            }
        }
    }

    fun toggleConnection() {
        val current = tunnelState.value
        val context: Context = getApplication()

        if (current is TunnelState.Connected || current is TunnelState.Connecting) {
            SingBoxTunnelManager.disconnect(context)
        } else {
            val profile = _selectedProfile.value ?: return
            viewModelScope.launch {
                val settings = settingsRepo.getSettingsSync()
                val cidrs = domesticRepo.cidrs.value.ifEmpty { domesticRepo.loadRules() }
                SingBoxTunnelManager.connect(context, profile, settings, cidrs)
            }
        }
    }

    private fun startPingPolling() {
        stopPingPolling()
        pingJob = viewModelScope.launch {
            while (isActive) {
                val profile = _selectedProfile.value
                val host = profile?.endpointHost
                val port = profile?.endpointPort ?: 53
                if (!host.isNullOrBlank()) {
                    val ping = PingManager.measurePing(host, port)
                    SingBoxTunnelManager.updatePing(ping)
                }
                delay(4000)
            }
        }
    }

    private fun stopPingPolling() {
        pingJob?.cancel()
        pingJob = null
        SingBoxTunnelManager.updatePing(null)
    }

    fun saveImportedProfile(profile: WgProfile) {
        viewModelScope.launch {
            profileRepo.saveProfile(profile)
            _selectedProfile.value = profile
            settingsRepo.setActiveProfileId(profile.id)
        }
    }
}
