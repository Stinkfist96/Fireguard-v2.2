package com.fireguard.android.core.routing

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * Pre-packages offline rules (iran_cidrs.json) inside APK assets with in-app
 * one-tap update button in Settings.
 */
class DomesticRulesRepository(private val context: Context) {

    private val customCidrsFile = File(context.filesDir, "iran_cidrs_custom.json")

    private val _cidrs = MutableStateFlow<List<String>>(emptyList())
    val cidrs: StateFlow<List<String>> = _cidrs.asStateFlow()

    private var matcher: CidrMatcher = CidrMatcher()

    suspend fun loadRules(): List<String> = withContext(Dispatchers.IO) {
        val loaded = if (customCidrsFile.exists()) {
            try {
                val text = customCidrsFile.readText()
                Json.decodeFromString<List<String>>(text)
            } catch (e: Exception) {
                loadFromAssets()
            }
        } else {
            loadFromAssets()
        }
        _cidrs.value = loaded
        matcher = CidrMatcher(loaded)
        loaded
    }

    private fun loadFromAssets(): List<String> {
        return try {
            context.assets.open("iran_cidrs.json").use { stream ->
                InputStreamReader(stream).use { reader ->
                    Json.decodeFromString<List<String>>(reader.readText())
                }
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun getMatcher(): CidrMatcher = matcher

    /**
     * In-app one-tap domestic rules update:
     * Attempts to fetch updated CIDR lists from upstream repository/mirror,
     * or refreshes the pre-bundled rules if offline.
     */
    suspend fun updateDomesticRules(customUrl: String? = null): Result<Int> = withContext(Dispatchers.IO) {
        try {
            val urlString = customUrl ?: "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/ir.cidr"
            val url = URL(urlString)
            val connection = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 8000
                requestMethod = "GET"
            }

            if (connection.responseCode == 200) {
                val lines = connection.inputStream.bufferedReader().readLines()
                    .map { it.trim() }
                    .filter { it.isNotBlank() && !it.startsWith("#") && it.contains("/") }

                if (lines.isNotEmpty()) {
                    val jsonText = Json.encodeToString(lines)
                    customCidrsFile.writeText(jsonText)
                    _cidrs.value = lines
                    matcher = CidrMatcher(lines)
                    return@withContext Result.success(lines.size)
                } else {
                    return@withContext Result.failure(IllegalStateException("No valid CIDRs found in upstream response"))
                }
            } else {
                return@withContext Result.failure(java.io.IOException("Upstream server returned HTTP ${connection.responseCode}"))
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
}
