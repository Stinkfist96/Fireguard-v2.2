package com.fireguard.android.core.data

import android.content.Context
import com.fireguard.android.core.model.WgProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * ProfileRepository handles persistence, import, export, and editing of
 * WireGuard and AmneziaWG (AWG) profiles.
 */
class ProfileRepository(private val context: Context) {

    private val profilesFile = File(context.filesDir, "profiles.json")
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = true }

    private val _profiles = MutableStateFlow<List<WgProfile>>(emptyList())
    val profiles: StateFlow<List<WgProfile>> = _profiles.asStateFlow()

    suspend fun loadProfiles(): List<WgProfile> = withContext(Dispatchers.IO) {
        val list = if (profilesFile.exists()) {
            try {
                val text = profilesFile.readText()
                json.decodeFromString<List<WgProfile>>(text)
            } catch (e: Exception) {
                createDefaultProfiles()
            }
        } else {
            createDefaultProfiles()
        }
        _profiles.value = list
        list
    }

    private fun createDefaultProfiles(): List<WgProfile> {
        val sampleVanilla = WgProfile(
            id = "profile_vanilla_wg",
            name = "Vanilla WireGuard (DE)",
            privateKey = "aGVsbG93b3JsZGZpcmVndWFyZHByaXZhdGVrZXkxMjM0NTY=",
            publicKey = "YmFzZTY0cHVibGlja2V5Zm9ydGVzdGluZzEyMzQ1Njc4OTA=",
            endpointHost = "198.51.100.1",
            endpointPort = 51820,
            address = "10.8.0.2/24",
            dns = "1.1.1.1, 8.8.8.8",
            mtu = 1280,
            isAmnezia = false
        )

        val sampleAwg = WgProfile(
            id = "profile_amnezia_wg",
            name = "AmneziaWG Obfuscated (DPI Bypass)",
            privateKey = "YW1uZXppYXByaXZhdGVrZXkxMjM0NTY3ODkwMTIzNDU2Nw==",
            publicKey = "YW1uZXppYXB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3OA==",
            endpointHost = "198.51.100.2",
            endpointPort = 51820,
            address = "10.8.0.3/24",
            dns = "1.1.1.1, 8.8.8.8",
            mtu = 1280,
            isAmnezia = true,
            jc = 5,
            jmin = 50,
            jmax = 80,
            s1 = 20,
            s2 = 30,
            h1 = 1L,
            h2 = 2L,
            h3 = 3L,
            h4 = 4L
        )

        val initial = listOf(sampleVanilla, sampleAwg)
        saveProfilesSync(initial)
        return initial
    }

    suspend fun saveProfile(profile: WgProfile) = withContext(Dispatchers.IO) {
        val current = _profiles.value.toMutableList()
        val existingIndex = current.indexOfFirst { it.id == profile.id }
        if (existingIndex >= 0) {
            current[existingIndex] = profile
        } else {
            current.add(profile)
        }
        saveProfilesSync(current)
        _profiles.value = current
    }

    suspend fun deleteProfile(profileId: String) = withContext(Dispatchers.IO) {
        val current = _profiles.value.filter { it.id != profileId }
        saveProfilesSync(current)
        _profiles.value = current
    }

    fun getProfileById(id: String?): WgProfile? {
        if (id == null) return null
        return _profiles.value.firstOrNull { it.id == id }
    }

    fun getDefaultProfile(): WgProfile? {
        return _profiles.value.firstOrNull()
    }

    private fun saveProfilesSync(list: List<WgProfile>) {
        try {
            val text = json.encodeToString(list)
            profilesFile.writeText(text)
        } catch (e: Exception) {
            e.printStackTrace()
        }
    }
}
