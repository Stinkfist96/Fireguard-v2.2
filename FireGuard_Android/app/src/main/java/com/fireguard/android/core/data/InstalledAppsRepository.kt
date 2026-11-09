package com.fireguard.android.core.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.fireguard.android.core.model.AppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * InstalledAppsRepository queries the device's PackageManager to retrieve
 * installed applications for Per-App Split Tunneling.
 */
class InstalledAppsRepository(private val context: Context) {

    suspend fun getInstalledApps(bypassedPackages: Set<String>): List<AppInfo> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val installedApps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            val myPackage = context.packageName

            installedApps
                .filter { it.packageName != myPackage }
                .map { appInfo ->
                    val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val label = try {
                        pm.getApplicationLabel(appInfo).toString()
                    } catch (e: Exception) {
                        appInfo.packageName
                    }
                    val icon = try {
                        pm.getApplicationIcon(appInfo)
                    } catch (e: Exception) {
                        null
                    }

                    AppInfo(
                        packageName = appInfo.packageName,
                        appName = label,
                        isBypassed = bypassedPackages.contains(appInfo.packageName),
                        isSystemApp = isSystem,
                        icon = icon
                    )
                }
                .sortedWith(
                    compareByDescending<AppInfo> { it.isBypassed }
                        .thenBy { it.appName.lowercase() }
                )
        }
}
