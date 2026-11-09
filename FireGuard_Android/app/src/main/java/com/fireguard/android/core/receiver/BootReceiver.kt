package com.fireguard.android.core.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.fireguard.android.core.data.ProfileRepository
import com.fireguard.android.core.data.SettingsRepository
import com.fireguard.android.core.engine.SingBoxService
import com.fireguard.android.core.routing.DomesticRulesRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * BootReceiver: Handles device reboot (BOOT_COMPLETED) and app update (MY_PACKAGE_REPLACED).
 * Automatically resumes the VPN tunnel if it was active prior to reboot and auto-resume is enabled.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            Log.i(TAG, "Received broadcast: $action. Evaluating auto-resume conditions...")
            
            val pendingResult = goAsync()
            CoroutineScope(Dispatchers.IO).launch {
                try {
                    val settingsRepo = SettingsRepository(context)
                    val settings = settingsRepo.getSettingsSync()

                    if (settings.bootAutoResume && settings.wasConnectedBeforeReboot) {
                        val profileRepo = ProfileRepository(context)
                        val activeProfileId = settings.activeProfileId
                        val profile = profileRepo.getProfileById(activeProfileId)
                            ?: profileRepo.getDefaultProfile()

                        if (profile != null) {
                            Log.i(TAG, "Auto-resuming tunnel for profile: ${profile.name}")
                            val domesticRepo = DomesticRulesRepository(context)
                            val cidrs = domesticRepo.loadRules()
                            SingBoxService.start(context, profile, settings, cidrs)
                        } else {
                            Log.w(TAG, "No profile available to auto-resume")
                        }
                    } else {
                        Log.i(TAG, "Auto-resume not triggered (enabled=${settings.bootAutoResume}, wasActive=${settings.wasConnectedBeforeReboot})")
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "Error during boot auto-resume", e)
                } finally {
                    pendingResult.finish()
                }
            }
        }
    }

    companion object {
        private const val TAG = "BootReceiver"
    }
}
