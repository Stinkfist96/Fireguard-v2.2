package com.fireguard.android.ui.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AltRoute
import androidx.compose.material.icons.outlined.Analytics
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.ui.graphics.vector.ImageVector

/**
 * Modern Bottom Navigation items (4 tabs):
 * 1. Home: Connect button with shield, active profile switcher, ping, connection status.
 * 2. Bypass & Apps: List of wildcard domains (*.ir) and Iranian CIDRs, plus Per-App Split Tunneling.
 * 3. Live Traffic: Active connections tracker (direct vs tunnel).
 * 4. Settings & Tools: Rule Simulator, in-app "Update Domestic Rules" button, system logs, Kill Switch toggle, boot auto-resume toggle, theme picker.
 */
sealed class NavItem(
    val route: String,
    val title: String,
    val icon: ImageVector
) {
    data object Home : NavItem("home", "Home", Icons.Outlined.Security)
    data object Bypass : NavItem("bypass", "Bypass & Apps", Icons.Outlined.AltRoute)
    data object Traffic : NavItem("traffic", "Live Traffic", Icons.Outlined.Analytics)
    data object Settings : NavItem("settings", "Settings & Tools", Icons.Outlined.Settings)

    companion object {
        val items = listOf(Home, Bypass, Traffic, Settings)
    }
}
