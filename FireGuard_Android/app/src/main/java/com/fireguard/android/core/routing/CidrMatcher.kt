package com.fireguard.android.core.routing

/**
 * High-performance IPv4 CIDR matching utility.
 * Parses and matches IPv4 addresses against CIDR prefixes (e.g. 5.56.0.0/14).
 */
class CidrMatcher(cidrs: Collection<String> = emptyList()) {

    data class CidrRange(
        val original: String,
        val network: Long,
        val mask: Long
    )

    private val ranges: List<CidrRange> = cidrs.mapNotNull { parseCidr(it) }

    fun contains(ipString: String): Boolean {
        val ip = parseIp(ipString) ?: return false
        return ranges.any { range -> (ip and range.mask) == range.network }
    }

    fun findMatchingCidr(ipString: String): String? {
        val ip = parseIp(ipString) ?: return false
        return ranges.firstOrNull { range -> (ip and range.mask) == range.network }?.original
    }

    val count: Int
        get() = ranges.size

    companion object {
        fun parseIp(ipStr: String): Long? {
            val parts = ipStr.trim().split('.')
            if (parts.size != 4) return null
            var result = 0L
            for (part in parts) {
                val octet = part.toIntOrNull() ?: return null
                if (octet !in 0..255) return null
                result = (result shl 8) or octet.toLong()
            }
            return result
        }

        fun parseCidr(cidrStr: String): CidrRange? {
            val trimmed = cidrStr.trim()
            val slashIdx = trimmed.indexOf('/')
            val (ipPart, prefixLength) = if (slashIdx != -1) {
                val ip = trimmed.substring(0, slashIdx)
                val prefix = trimmed.substring(slashIdx + 1).toIntOrNull() ?: return null
                ip to prefix
            } else {
                trimmed to 32
            }

            if (prefixLength !in 0..32) return null
            val ipLong = parseIp(ipPart) ?: return null

            val mask = if (prefixLength == 0) 0L else {
                (0xFFFFFFFFL shl (32 - prefixLength)) and 0xFFFFFFFFL
            }
            val network = ipLong and mask

            return CidrRange(
                original = trimmed,
                network = network,
                mask = mask
            )
        }
    }
}
