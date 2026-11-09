package com.fireguard.android.core.parser

import com.fireguard.android.core.model.WgProfile
import java.io.BufferedReader
import java.io.StringReader
import java.net.URI
import java.net.URLDecoder
import java.util.Locale

/**
 * Robust parser and serializer for WireGuard and AmneziaWG (AWG) configurations.
 * Handles standard WireGuard .conf files and AmneziaWG obfuscation headers:
 * Jc, Jmin, Jmax, S1, S2, H1, H2, H3, H4.
 */
object WgQuickParser {

    /**
     * Parses standard wg-quick / AWG .conf text into a [WgProfile].
     */
    fun parseConf(confText: String, profileName: String = "FireGuard Tunnel"): Result<WgProfile> {
        return try {
            var currentSection: String? = null
            
            var privateKey = ""
            var address = "10.8.0.2/24"
            var dns = "1.1.1.1, 8.8.8.8"
            var mtu = 1280
            var listenPort: Int? = null

            var publicKey = ""
            var presharedKey: String? = null
            var endpointHost = ""
            var endpointPort = 51820
            var allowedIps = "0.0.0.0/0"
            var persistentKeepalive = 25
            var reserved: List<Int>? = null

            var isAmnezia = false
            var jc = 4
            var jmin = 40
            var jmax = 70
            var s1 = 15
            var s2 = 25
            var h1 = 1L
            var h2 = 2L
            var h3 = 3L
            var h4 = 4L

            val reader = BufferedReader(StringReader(confText))
            var line: String?

            while (reader.readLine().also { line = it } != null) {
                var l = line?.trim() ?: continue
                if (l.isEmpty() || l.startsWith("#") || l.startsWith(";")) continue

                // Section header
                if (l.startsWith("[") && l.endsWith("]")) {
                    currentSection = l.substring(1, l.length - 1).trim().lowercase(Locale.ROOT)
                    continue
                }

                val equalsIdx = l.indexOf('=')
                if (equalsIdx == -1) continue

                val key = l.substring(0, equalsIdx).trim().lowercase(Locale.ROOT)
                var value = l.substring(equalsIdx + 1).trim()
                val commentIdx = value.indexOfAny(charArrayOf('#', ';'))
                if (commentIdx != -1) {
                    value = value.substring(0, commentIdx).trim()
                }

                when (currentSection) {
                    "interface" -> {
                        when (key) {
                            "privatekey" -> privateKey = value
                            "address" -> address = value
                            "dns" -> dns = value
                            "mtu" -> {
                                val parsedMtu = value.toIntOrNull() ?: 1280
                                // Clamped to 1280 to prevent packet fragmentation
                                mtu = minOf(parsedMtu, 1280)
                            }
                            "listenport" -> listenPort = value.toIntOrNull()
                            
                            // AWG parameters in [Interface]
                            "jc" -> { jc = value.toIntOrNull() ?: 4; isAmnezia = true }
                            "jmin" -> { jmin = value.toIntOrNull() ?: 40; isAmnezia = true }
                            "jmax" -> { jmax = value.toIntOrNull() ?: 70; isAmnezia = true }
                            "s1" -> { s1 = value.toIntOrNull() ?: 15; isAmnezia = true }
                            "s2" -> { s2 = value.toIntOrNull() ?: 25; isAmnezia = true }
                            "h1" -> { h1 = parseHeader(value); isAmnezia = true }
                            "h2" -> { h2 = parseHeader(value); isAmnezia = true }
                            "h3" -> { h3 = parseHeader(value); isAmnezia = true }
                            "h4" -> { h4 = parseHeader(value); isAmnezia = true }
                        }
                    }
                    "peer" -> {
                        when (key) {
                            "publickey" -> publicKey = value
                            "presharedkey" -> presharedKey = value
                            "allowedips" -> allowedIps = value
                            "persistentkeepalive" -> persistentKeepalive = value.toIntOrNull() ?: 25
                            "endpoint" -> {
                                val split = splitHostPort(value)
                                endpointHost = split.first
                                endpointPort = split.second
                            }
                            "reserved" -> {
                                reserved = value.split(",", " ")
                                    .mapNotNull { it.trim().toIntOrNull() }
                                    .takeIf { it.isNotEmpty() }
                            }

                            // AWG parameters in [Peer] (some implementations place them here)
                            "jc" -> { jc = value.toIntOrNull() ?: 4; isAmnezia = true }
                            "jmin" -> { jmin = value.toIntOrNull() ?: 40; isAmnezia = true }
                            "jmax" -> { jmax = value.toIntOrNull() ?: 70; isAmnezia = true }
                            "s1" -> { s1 = value.toIntOrNull() ?: 15; isAmnezia = true }
                            "s2" -> { s2 = value.toIntOrNull() ?: 25; isAmnezia = true }
                            "h1" -> { h1 = parseHeader(value); isAmnezia = true }
                            "h2" -> { h2 = parseHeader(value); isAmnezia = true }
                            "h3" -> { h3 = parseHeader(value); isAmnezia = true }
                            "h4" -> { h4 = parseHeader(value); isAmnezia = true }
                        }
                    }
                }
            }

            val profile = WgProfile(
                name = profileName,
                privateKey = privateKey,
                address = address,
                dns = dns,
                mtu = minOf(mtu, 1280),
                listenPort = listenPort,
                publicKey = publicKey,
                presharedKey = presharedKey,
                endpointHost = endpointHost,
                endpointPort = endpointPort,
                allowedIps = allowedIps,
                persistentKeepalive = persistentKeepalive,
                reserved = reserved,
                isAmnezia = isAmnezia,
                jc = jc,
                jmin = jmin,
                jmax = jmax,
                s1 = s1,
                s2 = s2,
                h1 = h1,
                h2 = h2,
                h3 = h3,
                h4 = h4
            )

            val validationErr = profile.validate()
            if (validationErr != null) {
                Result.failure(IllegalArgumentException(validationErr))
            } else {
                Result.success(profile)
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Serializes a [WgProfile] to standard .conf text.
     */
    fun toConf(profile: WgProfile): String = buildString {
        appendLine("[Interface]")
        appendLine("PrivateKey = ${profile.privateKey}")
        appendLine("Address = ${profile.address}")
        if (profile.dns.isNotBlank()) appendLine("DNS = ${profile.dns}")
        appendLine("MTU = ${minOf(profile.mtu, 1280)}")
        if (profile.listenPort != null) appendLine("ListenPort = ${profile.listenPort}")

        if (profile.isAmnezia) {
            appendLine("Jc = ${profile.jc}")
            appendLine("Jmin = ${profile.jmin}")
            appendLine("Jmax = ${profile.jmax}")
            appendLine("S1 = ${profile.s1}")
            appendLine("S2 = ${profile.s2}")
            appendLine("H1 = ${profile.h1}")
            appendLine("H2 = ${profile.h2}")
            appendLine("H3 = ${profile.h3}")
            appendLine("H4 = ${profile.h4}")
        }

        appendLine()
        appendLine("[Peer]")
        appendLine("PublicKey = ${profile.publicKey}")
        if (!profile.presharedKey.isNullOrBlank()) appendLine("PresharedKey = ${profile.presharedKey}")
        appendLine("Endpoint = ${profile.endpoint}")
        appendLine("AllowedIPs = ${profile.allowedIps}")
        if (profile.persistentKeepalive > 0) appendLine("PersistentKeepalive = ${profile.persistentKeepalive}")
        if (!profile.reserved.isNullOrEmpty()) {
            appendLine("Reserved = ${profile.reserved.joinToString(", ")}")
        }
    }

    /**
     * Parses QR code content which may be:
     * 1. Raw .conf text
     * 2. `awg://` or `wireguard://` URI scheme
     */
    fun parseQrOrUri(rawContent: String, defaultName: String = "Imported Profile"): Result<WgProfile> {
        val trimmed = rawContent.trim()
        if (trimmed.startsWith("awg://") || trimmed.startsWith("wireguard://")) {
            return parseUri(trimmed, defaultName)
        }
        return parseConf(trimmed, defaultName)
    }

    private fun parseUri(uriStr: String, defaultName: String): Result<WgProfile> {
        return try {
            val schemeEnd = uriStr.indexOf("://")
            if (schemeEnd == -1) return Result.failure(IllegalArgumentException("Invalid URI scheme"))
            val scheme = uriStr.substring(0, schemeEnd).lowercase(Locale.ROOT)
            val isAwg = scheme == "awg"

            var remainder = uriStr.substring(schemeEnd + 3)

            // Extract fragment (#...)
            var profileName = defaultName
            val hashIdx = remainder.indexOf('#')
            if (hashIdx != -1) {
                profileName = try {
                    URLDecoder.decode(remainder.substring(hashIdx + 1), "UTF-8")
                } catch (e: Exception) {
                    remainder.substring(hashIdx + 1)
                }
                remainder = remainder.substring(0, hashIdx)
            }

            // Extract query (?...)
            val queryParams = mutableMapOf<String, String>()
            val queryIdx = remainder.indexOf('?')
            if (queryIdx != -1) {
                val queryStr = remainder.substring(queryIdx + 1)
                remainder = remainder.substring(0, queryIdx)
                queryStr.split('&').forEach { param ->
                    val eq = param.indexOf('=')
                    if (eq != -1) {
                        val k = try {
                            URLDecoder.decode(param.substring(0, eq), "UTF-8").lowercase(Locale.ROOT)
                        } catch (e: Exception) {
                            param.substring(0, eq).lowercase(Locale.ROOT)
                        }
                        val rawVal = param.substring(eq + 1)
                        val v = decodeUriValue(rawVal)
                        queryParams[k] = v
                    }
                }
            }

            // Remainder is authority: [userInfo@]host[:port]
            var privateKey = queryParams["privatekey"] ?: ""
            val atIdx = remainder.lastIndexOf('@')
            val hostPortPart = if (atIdx != -1) {
                if (privateKey.isBlank()) {
                    val rawUser = remainder.substring(0, atIdx)
                    privateKey = decodeUriValue(rawUser)
                }
                remainder.substring(atIdx + 1)
            } else {
                remainder
            }

            val split = splitHostPort(hostPortPart, 51820)
            val host = split.first
            val port = split.second

            val profile = WgProfile(
                name = profileName,
                privateKey = privateKey,
                publicKey = queryParams["publickey"] ?: queryParams["pub"] ?: "",
                presharedKey = queryParams["presharedkey"] ?: queryParams["psk"],
                endpointHost = host,
                endpointPort = port,
                address = queryParams["address"] ?: queryParams["ip"] ?: "10.8.0.2/24",
                dns = queryParams["dns"] ?: "1.1.1.1, 8.8.8.8",
                mtu = minOf(queryParams["mtu"]?.toIntOrNull() ?: 1280, 1280),
                allowedIps = queryParams["allowedips"] ?: "0.0.0.0/0",
                persistentKeepalive = queryParams["persistentkeepalive"]?.toIntOrNull() ?: 25,
                isAmnezia = isAwg || queryParams.containsKey("jc"),
                jc = queryParams["jc"]?.toIntOrNull() ?: 4,
                jmin = queryParams["jmin"]?.toIntOrNull() ?: 40,
                jmax = queryParams["jmax"]?.toIntOrNull() ?: 70,
                s1 = queryParams["s1"]?.toIntOrNull() ?: 15,
                s2 = queryParams["s2"]?.toIntOrNull() ?: 25,
                h1 = queryParams["h1"]?.let { parseHeader(it) } ?: 1L,
                h2 = queryParams["h2"]?.let { parseHeader(it) } ?: 2L,
                h3 = queryParams["h3"]?.let { parseHeader(it) } ?: 3L,
                h4 = queryParams["h4"]?.let { parseHeader(it) } ?: 4L
            )

            val err = profile.validate()
            if (err != null) Result.failure(IllegalArgumentException(err)) else Result.success(profile)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun parseHeader(headerStr: String): Long {
        val trimmed = headerStr.trim()
        val commentIdx = trimmed.indexOfAny(charArrayOf('#', ';'))
        val clean = if (commentIdx != -1) trimmed.substring(0, commentIdx).trim() else trimmed
        return if (clean.startsWith("0x", ignoreCase = true)) {
            try {
                clean.substring(2).toLong(16)
            } catch (e: Exception) {
                1L
            }
        } else {
            clean.toLongOrNull() ?: 1L
        }
    }

    fun splitHostPort(endpoint: String, defaultPort: Int = 51820): Pair<String, Int> {
        val trimmed = endpoint.trim()
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket != -1) {
                val host = trimmed.substring(1, closeBracket).trim()
                val after = trimmed.substring(closeBracket + 1).trim()
                val port = if (after.startsWith(":")) {
                    after.substring(1).toIntOrNull() ?: defaultPort
                } else {
                    defaultPort
                }
                return host to port
            }
        }
        val lastColon = trimmed.lastIndexOf(':')
        val firstColon = trimmed.indexOf(':')
        return if (lastColon != -1 && lastColon == firstColon) {
            val host = trimmed.substring(0, lastColon).trim()
            val port = trimmed.substring(lastColon + 1).trim().toIntOrNull() ?: defaultPort
            host to port
        } else {
            trimmed to defaultPort
        }
    }

    private fun decodeUriValue(raw: String): String {
        return try {
            // Replace literal '+' with '%2B' before URLDecoder.decode so base64 '+' characters are not turned into spaces
            URLDecoder.decode(raw.replace("+", "%2B"), "UTF-8")
        } catch (e: Exception) {
            raw
        }
    }
}
