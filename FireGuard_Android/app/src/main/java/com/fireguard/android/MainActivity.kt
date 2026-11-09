package com.fireguard.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import com.fireguard.android.core.data.SettingsRepository
import com.fireguard.android.ui.navigation.AppNavigation
import com.fireguard.android.ui.theme.FireGuardTheme

class MainActivity : ComponentActivity() {

    private lateinit var settingsRepository: SettingsRepository

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        settingsRepository = SettingsRepository(this)

        setContent {
            val settings by settingsRepository.settings.collectAsState()

            // App must launch in Light Mode on first launch (persisted default is AppTheme.LIGHT)
            FireGuardTheme(appTheme = settings.theme) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    AppNavigation()
                }
            }
        }
    }
}
