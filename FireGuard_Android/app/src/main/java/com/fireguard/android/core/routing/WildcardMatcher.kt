package com.fireguard.android.core.routing

import java.util.Locale

/**
 * Wildcard domain evaluator supporting patterns like:
 * - `*.ir` (matches `varzesh3.ir`, `ebanking.bankmellat.ir`, `sub.domain.ir`, `ir`)
 * - `*.bankmellat.ir` (matches `ebanking.bankmellat.ir`, `bankmellat.ir`)
 * - `google.com` (exact match)
 */
object WildcardMatcher {

    /**
     * Checks if a given hostname matches any rule in [patterns].
     */
    fun matchesAny(hostname: String, patterns: Collection<String>): Boolean {
        if (hostname.isBlank() || patterns.isEmpty()) return false
        val cleanHost = hostname.trim().lowercase(Locale.ROOT).trimEnd('.')
        return patterns.any { pattern -> matches(cleanHost, pattern) }
    }

    /**
     * Checks if a single [hostname] matches a single [pattern].
     */
    fun matches(hostname: String, pattern: String): Boolean {
        if (hostname.isBlank() || pattern.isBlank()) return false
        val host = hostname.trim().lowercase(Locale.ROOT).trimEnd('.')
        val pat = pattern.trim().lowercase(Locale.ROOT).trimEnd('.')

        if (pat.startsWith("*.")) {
            val suffix = pat.substring(2) // e.g. "ir" or "bankmellat.ir"
            // Matches exact suffix (e.g. "ir") or any subdomain ending with ".suffix"
            return host == suffix || host.endsWith(".$suffix")
        }

        if (pat.startsWith(".")) {
            val suffix = pat.substring(1)
            return host == suffix || host.endsWith(".$suffix")
        }

        // Exact match
        return host == pat
    }
}
