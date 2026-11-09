package com.fireguard.android

import android.app.Application
import com.fireguard.android.core.data.LogRepository

class FireGuardApp : Application() {

    override fun onCreate() {
        super.onCreate()
        LogRepository.info("Application", "FireGuard Android started")
    }
}
