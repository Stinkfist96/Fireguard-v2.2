package com.fireguard.android.ui.screens.settings

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fireguard.android.core.data.LogEntry
import com.fireguard.android.core.data.LogRepository
import com.fireguard.android.core.data.SettingsRepository
import com.fireguard.android.core.model.AppSettings
import com.fireguard.android.core.model.AppTheme
import com.fireguard.android.core.model.RuleSimulationResult
import com.fireguard.android.core.routing.DomesticRulesRepository
import com.fireguard.android.core.routing.RuleSimulator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class SettingsViewModel(application: Application) : AndroidViewModel(application) {

    private val settingsRepo = SettingsRepository(application)
    private val domesticRepo = DomesticRulesRepository(application)

    val settings: StateFlow<AppSettings> = settingsRepo.settings
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AppSettings())

    val logs: StateFlow<List<LogEntry>> = LogRepository.logs
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _isUpdatingRules = MutableStateFlow(false)
    val isUpdatingRules: StateFlow<Boolean> = _isUpdatingRules.asStateFlow()

    private val _rulesUpdateStatus = MutableStateFlow<String?>(null)
    val rulesUpdateStatus: StateFlow<String?> = _rulesUpdateStatus.asStateFlow()

    private val _simulationResult = MutableStateFlow<RuleSimulationResult?>(null)
    val simulationResult: StateFlow<RuleSimulationResult?> = _simulationResult.asStateFlow()

    init {
        viewModelScope.launch {
            domesticRepo.loadRules()
        }
    }

    fun setTheme(theme: AppTheme) {
        viewModelScope.launch {
            settingsRepo.updateTheme(theme)
            LogRepository.info("Settings", "Theme set to: ${theme.name}")
        }
    }

    fun setKillSwitch(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.updateKillSwitch(enabled)
            LogRepository.info("Settings", "Kill Switch set to: $enabled")
        }
    }

    fun setBootAutoResume(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.updateBootAutoResume(enabled)
            LogRepository.info("Settings", "Boot Auto-Resume set to: $enabled")
        }
    }

    fun updateDomesticRules() {
        viewModelScope.launch {
            _isUpdatingRules.value = true
            _rulesUpdateStatus.value = "Updating domestic CIDR rules…"
            val result = domesticRepo.updateDomesticRules()
            result.onSuccess { count ->
                val now = System.currentTimeMillis()
                settingsRepo.setDomesticRulesUpdated(now)
                _rulesUpdateStatus.value = "Updated $count Iranian CIDR rules successfully"
                LogRepository.info("DomesticRules", "Updated $count domestic CIDRs")
            }.onFailure { e ->
                _rulesUpdateStatus.value = "Update failed: ${e.message}"
                LogRepository.error("DomesticRules", "Failed updating rules: ${e.message}")
            }
            _isUpdatingRules.value = false
        }
    }

    fun simulateRule(target: String) {
        if (target.isBlank()) {
            _simulationResult.value = null
            return
        }
        val currentSettings = settings.value
        val simulator = RuleSimulator(
            domesticCidrMatcher = domesticRepo.getMatcher(),
            wildcardDomains = currentSettings.customWildcardDomains,
            bypassedPackages = currentSettings.bypassedPackages
        )
        val result = simulator.simulate(target)
        _simulationResult.value = result
        LogRepository.info("RuleSimulator", "Simulated '$target' -> ${result.action.name} (${result.matchedRule})")
    }

    fun copyLogsToClipboard() {
        val clipboard = getApplication<Application>()
            .getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("FireGuard System Logs", LogRepository.getExportText())
        clipboard.setPrimaryClip(clip)
    }

    fun clearLogs() {
        LogRepository.clear()
    }
}
