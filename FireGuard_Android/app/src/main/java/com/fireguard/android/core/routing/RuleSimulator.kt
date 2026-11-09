package com.fireguard.android.core.routing

import com.fireguard.android.core.model.RuleSimulationResult
import com.fireguard.android.core.model.RuleSimulationResult.Action

/**
 * Interactive Rule Simulator.
 * Simulates route evaluation against:
 * 1. Android 9+ Private DNS DoT Port 853 leak protection (BLOCK)
 * 2. Wildcard domains (*.ir, user domains) (DIRECT)
 * 3. Domestic Iranian CIDRs (DIRECT)
 * 4. Per-App Split Tunneling (DIRECT)
 * 5. Default outbound (TUNNEL via WireGuard / AmneziaWG)
 */
class RuleSimulator(
    private val domesticCidrMatcher: CidrMatcher,
    private val wildcardDomains: List<String> = listOf("*.ir"),
    private val bypassedPackages: Set<String> = emptySet()
) {

    fun simulate(target: String, port: Int? = null, packageName: String? = null): RuleSimulationResult {
        val trimmed = target.trim()

        // 1. Check Package Bypass (Per-App Split Tunneling)
        if (!packageName.isNullOrBlank() && bypassedPackages.contains(packageName)) {
            return RuleSimulationResult(
                target = target,
                action = Action.DIRECT,
                matchedRule = "Package Bypass ($packageName)",
                explanation = "Application $packageName is selected for split-tunneling direct route."
            )
        }

        val (hostOnly, extractedPort) = extractHostPort(trimmed)

        // 2. Check Android 9+ Private DNS (DoT Port 853)
        val targetPort = port ?: extractedPort
        if (targetPort == 853) {
            return RuleSimulationResult(
                target = target,
                action = Action.BLOCK,
                matchedRule = "Private DNS Protection (Port 853)",
                explanation = "Android 9+ Private DNS (DoT Port 853) blocked to prevent DNS leaks."
            )
        }

        // 3. Check Wildcard Domain Matching (*.ir)
        for (pattern in wildcardDomains) {
            if (WildcardMatcher.matches(hostOnly, pattern)) {
                return RuleSimulationResult(
                    target = target,
                    action = Action.DIRECT,
                    matchedRule = "Wildcard Domain ($pattern)",
                    explanation = "Domain '$hostOnly' matched domestic pattern '$pattern'. Routed DIRECT (bypasses VPN)."
                )
            }
        }

        // 4. Check Iranian CIDR Matching
        val matchedCidr = domesticCidrMatcher.findMatchingCidr(hostOnly)
        if (matchedCidr != null) {
            return RuleSimulationResult(
                target = target,
                action = Action.DIRECT,
                matchedRule = "Iranian CIDR ($matchedCidr)",
                explanation = "Destination IP '$hostOnly' falls within domestic range $matchedCidr. Routed DIRECT (bypasses VPN)."
            )
        }

        // 5. Default Route
        return RuleSimulationResult(
            target = target,
            action = Action.TUNNEL,
            matchedRule = "Default Outbound (0.0.0.0/0)",
            explanation = "International traffic routed through encrypted WireGuard / AmneziaWG tunnel."
        )
    }

    private fun extractHostPort(target: String): Pair<String, Int?> {
        val trimmed = target.trim()
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket != -1) {
                val host = trimmed.substring(1, closeBracket).trim()
                val after = trimmed.substring(closeBracket + 1).trim()
                val port = if (after.startsWith(":")) after.substring(1).toIntOrNull() else null
                return host to port
            }
        }
        val lastColon = trimmed.lastIndexOf(':')
        val firstColon = trimmed.indexOf(':')
        return if (lastColon != -1 && lastColon == firstColon) {
            val host = trimmed.substring(0, lastColon).trim()
            val port = trimmed.substring(lastColon + 1).trim().toIntOrNull()
            host to port
        } else {
            trimmed to null
        }
    }
}
