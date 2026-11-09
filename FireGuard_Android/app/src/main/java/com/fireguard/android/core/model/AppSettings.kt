package com.fireguard.android.core.model

import kotlinx.serialization.Serializable

enum class AppTheme {
    LIGHT,
    DARK,
    SYSTEM
}

/**
 * FireGuard Application Settings.
 * Requirement: App must launch in Light Mode on first launch (default theme is LIGHT).
 */
@Serializable
data class AppSettings(
    val theme: AppTheme = AppTheme.LIGHT,
    val killSwitchEnabled: Boolean = false,
    val bootAutoResume: Boolean = false,
    val wasConnectedBeforeReboot: Boolean = false,
    val activeProfileId: String? = null,
    val domesticRulesLastUpdated: Long = 0L,
    val customWildcardDomains: List<String> = listOf("*.ir"),
    val bypassedPackages: Set<String> = emptySet(),
    val dropIpv6: Boolean = true,
    val blockPrivateDns: Boolean = true,
    val clampMtu1280: Boolean = true
)
