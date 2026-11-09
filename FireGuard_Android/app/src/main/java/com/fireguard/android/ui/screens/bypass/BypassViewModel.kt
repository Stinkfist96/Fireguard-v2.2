package com.fireguard.android.ui.screens.bypass

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fireguard.android.core.data.InstalledAppsRepository
import com.fireguard.android.core.data.SettingsRepository
import com.fireguard.android.core.model.AppInfo
import com.fireguard.android.core.routing.DomesticRulesRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class BypassViewModel(application: Application) : AndroidViewModel(application) {

    private val settingsRepo = SettingsRepository(application)
    private val domesticRepo = DomesticRulesRepository(application)
    private val appsRepo = InstalledAppsRepository(application)

    val wildcardDomains: StateFlow<List<String>> = settingsRepo.settings
        .combine(MutableStateFlow(Unit)) { s, _ -> s.customWildcardDomains }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), listOf("*.ir"))

    val domesticCidrs: StateFlow<List<String>> = domesticRepo.cidrs
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _installedApps = MutableStateFlow<List<AppInfo>>(emptyList())
    val installedApps: StateFlow<List<AppInfo>> = _installedApps.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _isLoadingApps = MutableStateFlow(false)
    val isLoadingApps: StateFlow<Boolean> = _isLoadingApps.asStateFlow()

    init {
        viewModelScope.launch {
            domesticRepo.loadRules()
            loadApps()
        }
    }

    fun loadApps() {
        viewModelScope.launch {
            _isLoadingApps.value = true
            val settings = settingsRepo.getSettingsSync()
            val apps = appsRepo.getInstalledApps(settings.bypassedPackages)
            _installedApps.value = apps
            _isLoadingApps.value = false
        }
    }

    fun updateSearchQuery(query: String) {
        _searchQuery.value = query
    }

    fun addWildcardDomain(pattern: String) {
        val trimmed = pattern.trim().lowercase()
        if (trimmed.isBlank()) return
        viewModelScope.launch {
            val current = wildcardDomains.value.toMutableList()
            if (!current.contains(trimmed)) {
                current.add(trimmed)
                settingsRepo.updateWildcards(current)
            }
        }
    }

    fun removeWildcardDomain(pattern: String) {
        viewModelScope.launch {
            val current = wildcardDomains.value.filter { it != pattern }
            settingsRepo.updateWildcards(current)
        }
    }

    fun toggleAppBypass(app: AppInfo, bypass: Boolean) {
        viewModelScope.launch {
            settingsRepo.toggleAppBypass(app.packageName, bypass)
            _installedApps.value = _installedApps.value.map {
                if (it.packageName == app.packageName) it.copy(isBypassed = bypass) else it
            }
        }
    }
}
