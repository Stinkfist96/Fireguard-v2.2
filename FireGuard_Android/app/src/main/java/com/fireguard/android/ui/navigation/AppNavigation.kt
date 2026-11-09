package com.fireguard.android.ui.navigation

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.fireguard.android.ui.screens.bypass.BypassScreen
import com.fireguard.android.ui.screens.bypass.BypassViewModel
import com.fireguard.android.ui.screens.home.HomeScreen
import com.fireguard.android.ui.screens.home.HomeViewModel
import com.fireguard.android.ui.screens.settings.SettingsScreen
import com.fireguard.android.ui.screens.settings.SettingsViewModel
import com.fireguard.android.ui.screens.traffic.LiveTrafficScreen
import com.fireguard.android.ui.screens.traffic.LiveTrafficViewModel
import com.fireguard.android.ui.theme.FireGuardRed

@Composable
fun AppNavigation(
    homeViewModel: HomeViewModel = viewModel(),
    bypassViewModel: BypassViewModel = viewModel(),
    liveTrafficViewModel: LiveTrafficViewModel = viewModel(),
    settingsViewModel: SettingsViewModel = viewModel(),
    modifier: Modifier = Modifier
) {
    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route

    Scaffold(
        modifier = modifier.fillMaxSize(),
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.onSurface
            ) {
                NavItem.items.forEach { item ->
                    val selected = currentRoute == item.route
                    NavigationBarItem(
                        selected = selected,
                        onClick = {
                            if (currentRoute != item.route) {
                                navController.navigate(item.route) {
                                    popUpTo(navController.graph.findStartDestination().id) {
                                        saveState = true
                                    }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            }
                        },
                        icon = {
                            Icon(imageVector = item.icon, contentDescription = item.title)
                        },
                        label = {
                            Text(text = item.title, style = MaterialTheme.typography.labelSmall)
                        },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = FireGuardRed,
                            selectedTextColor = FireGuardRed,
                            indicatorColor = FireGuardRed.copy(alpha = 0.12f)
                        )
                    )
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = NavItem.Home.route,
            modifier = Modifier.padding(innerPadding)
        ) {
            composable(NavItem.Home.route) {
                HomeScreen(viewModel = homeViewModel)
            }
            composable(NavItem.Bypass.route) {
                BypassScreen(viewModel = bypassViewModel)
            }
            composable(NavItem.Traffic.route) {
                LiveTrafficScreen(viewModel = liveTrafficViewModel)
            }
            composable(NavItem.Settings.route) {
                SettingsScreen(viewModel = settingsViewModel)
            }
        }
    }
}
