package com.fireguard.android.core.data

import android.content.Context
import android.content.SharedPreferences
import com.fireguard.android.core.model.AppSettings
import com.fireguard.android.core.model.AppTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * SettingsRepository manages persistent user preferences.
 * 
 * Key requirement:
 * - App MUST launch in Light Mode on first launch (default: AppTheme.LIGHT).
 * - Kill Switch toggle.
 * - Boot Auto-Resume toggle.
 * - Wildcard domains & bypassed packages.
 */
class SettingsRepository(private val context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("fireguard_preferences", Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(loadSettingsSync())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private fun loadSettingsSync(): AppSettings {
        val themeStr = prefs.getString(KEY_THEME, AppTheme.LIGHT.name) ?: AppTheme.LIGHT.name
        val theme = try {
            AppTheme.valueOf(themeStr)
        } catch (e: Exception) {
            AppTheme.LIGHT // Default to Light Mode on first launch
        }

        val killSwitch = prefs.getBoolean(KEY_KILL_SWITCH, false)
        val bootAutoResume = prefs.getBoolean(KEY_BOOT_AUTO_RESUME, false)
        val wasConnected = prefs.getBoolean(KEY_WAS_CONNECTED, false)
        val activeProfileId = prefs.getString(KEY_ACTIVE_PROFILE_ID, null)
        val domesticRulesUpdated = prefs.getLong(KEY_DOMESTIC_RULES_UPDATED, 0L)

        val wildcardsJson = prefs.getString(KEY_WILDCARDS, null)
        val wildcards = if (wildcardsJson != null) {
            try {
                Json.decodeFromString<List<String>>(wildcardsJson)
            } catch (e: Exception) {
                listOf("*.ir")
            }
        } else {
            listOf("*.ir")
        }

        val bypassedSet = prefs.getStringSet(KEY_BYPASSED_APPS, emptySet()) ?: emptySet()

        return AppSettings(
            theme = theme,
            killSwitchEnabled = killSwitch,
            bootAutoResume = bootAutoResume,
            wasConnectedBeforeReboot = wasConnected,
            activeProfileId = activeProfileId,
            domesticRulesLastUpdated = domesticRulesUpdated,
            customWildcardDomains = wildcards,
            bypassedPackages = bypassedSet
        )
    }

    fun getSettingsSync(): AppSettings = loadSettingsSync()

    suspend fun updateTheme(theme: AppTheme) = withContext(Dispatchers.IO) {
        prefs.edit().putString(KEY_THEME, theme.name).apply()
        _settings.value = _settings.value.copy(theme = theme)
    }

    suspend fun updateKillSwitch(enabled: Boolean) = withContext(Dispatchers.IO) {
        prefs.edit().putBoolean(KEY_KILL_SWITCH, enabled).apply()
        _settings.value = _settings.value.copy(killSwitchEnabled = enabled)
    }

    suspend fun updateBootAutoResume(enabled: Boolean) = withContext(Dispatchers.IO) {
        prefs.edit().putBoolean(KEY_BOOT_AUTO_RESUME, enabled).apply()
        _settings.value = _settings.value.copy(bootAutoResume = enabled)
    }

    suspend fun setWasConnected(connected: Boolean) = withContext(Dispatchers.IO) {
        prefs.edit().putBoolean(KEY_WAS_CONNECTED, connected).apply()
        _settings.value = _settings.value.copy(wasConnectedBeforeReboot = connected)
    }

    suspend fun setActiveProfileId(id: String?) = withContext(Dispatchers.IO) {
        prefs.edit().putString(KEY_ACTIVE_PROFILE_ID, id).apply()
        _settings.value = _settings.value.copy(activeProfileId = id)
    }

    suspend fun setDomesticRulesUpdated(timestamp: Long) = withContext(Dispatchers.IO) {
        prefs.edit().putLong(KEY_DOMESTIC_RULES_UPDATED, timestamp).apply()
        _settings.value = _settings.value.copy(domesticRulesLastUpdated = timestamp)
    }

    suspend fun updateWildcards(domains: List<String>) = withContext(Dispatchers.IO) {
        val jsonStr = Json.encodeToString(domains)
        prefs.edit().putString(KEY_WILDCARDS, jsonStr).apply()
        _settings.value = _settings.value.copy(customWildcardDomains = domains)
    }

    suspend fun toggleAppBypass(packageName: String, bypass: Boolean) = withContext(Dispatchers.IO) {
        val current = _settings.value.bypassedPackages.toMutableSet()
        if (bypass) {
            current.add(packageName)
        } else {
            current.remove(packageName)
        }
        prefs.edit().putStringSet(KEY_BYPASSED_APPS, current).apply()
        _settings.value = _settings.value.copy(bypassedPackages = current)
    }

    companion object {
        private const val KEY_THEME = "key_app_theme"
        private const val KEY_KILL_SWITCH = "key_kill_switch"
        private const val KEY_BOOT_AUTO_RESUME = "key_boot_auto_resume"
        private const val KEY_WAS_CONNECTED = "key_was_connected"
        private const val KEY_ACTIVE_PROFILE_ID = "key_active_profile_id"
        private const val KEY_DOMESTIC_RULES_UPDATED = "key_domestic_rules_updated"
        private const val KEY_WILDCARDS = "key_wildcards"
        private const val KEY_BYPASSED_APPS = "key_bypassed_apps"
    }
}
