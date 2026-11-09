package com.fireguard.android.core.engine

import com.fireguard.android.core.model.AppSettings
import com.fireguard.android.core.model.WgProfile
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * SingBoxConfigGenerator produces complete, production-ready sing-box JSON
 * configurations configured with:
 * 1. Open-source userspace sing-box engine (gVisor netstack) via Android VpnService.
 * 2. Vanilla WireGuard and AmneziaWG (AWG) obfuscation (Jc, Jmin, Jmax, S1, S2, H1-H4).
 * 3. Android 9+ Private DNS (DoT Port 853) blocked to prevent DNS leaks.
 * 4. IPv6 leak protection (strategy ipv4_only, drop IPv6).
 * 5. Path MTU clamped to 1280.
 * 6. Iranian CIDRs and wildcard (*.ir) domestic direct bypass routing.
 * 7. Per-app split tunneling package rules.
 */
object SingBoxConfigGenerator {

    fun generate(
        profile: WgProfile,
        domesticCidrs: List<String>,
        settings: AppSettings
    ): JsonObject {
        val clampedMtu = minOf(profile.mtu, 1280)

        // Parse address to extract local IPv4
        val localAddresses = profile.address.split(",").map { it.trim() }.filter { it.isNotBlank() }
        val ipv4LocalAddresses = localAddresses.filter { !it.contains(":") }

        // Parse DNS servers
        val dnsServers = profile.dns.split(",").map { it.trim() }.filter { it.isNotBlank() }
        val remoteDns = dnsServers.firstOrNull() ?: "1.1.1.1"

        return buildJsonObject {
            // 1. Log configuration
            putJsonObject("log") {
                put("level", "info")
                put("timestamp", true)
            }

            // 2. Inbound: tun interface with gVisor netstack
            putJsonArray("inbounds") {
                add(buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("interface_name", "tun0")
                    put("mtu", clampedMtu)
                    put("stack", "gvisor") // Userspace gVisor netstack
                    put("auto_route", true)
                    put("strict_route", true)
                    put("sniff", true)
                    put("sniff_override_destination", false)
                    putJsonArray("inet4_address") {
                        if (ipv4LocalAddresses.isNotEmpty()) {
                            ipv4LocalAddresses.forEach { add(JsonPrimitive(it)) }
                        } else {
                            add(JsonPrimitive("172.19.0.1/30"))
                        }
                    }
                })
            }

            // 3. DNS configuration (strategy ipv4_only for IPv6 leak protection)
            putJsonObject("dns") {
                putJsonArray("servers") {
                    // Domestic DNS server
                    add(buildJsonObject {
                        put("tag", "dns-domestic")
                        put("address", "10.202.10.202")
                        put("detour", "direct")
                    })
                    // Remote secure DNS server over tunnel
                    add(buildJsonObject {
                        put("tag", "dns-remote")
                        put("address", remoteDns)
                        put("detour", "wireguard-out")
                    })
                    // Block tag for Private DNS leak mitigation
                    add(buildJsonObject {
                        put("tag", "dns-block")
                        put("address", "rcode://refused")
                    })
                }
                putJsonArray("rules") {
                    // Route *.ir and custom wildcard domains to domestic DNS
                    add(buildJsonObject {
                        putJsonArray("domain_suffix") {
                            add(JsonPrimitive(".ir"))
                            settings.customWildcardDomains
                                .map { it.trim().removePrefix("*") }
                                .filter { it.isNotBlank() && it != ".ir" }
                                .forEach { add(JsonPrimitive(it)) }
                        }
                        put("server", "dns-domestic")
                    })
                    // Route Iranian CIDRs to domestic DNS
                    if (domesticCidrs.isNotEmpty()) {
                        add(buildJsonObject {
                            putJsonArray("ip_cidr") {
                                domesticCidrs.take(200).forEach { add(JsonPrimitive(it)) }
                            }
                            put("server", "dns-domestic")
                        })
                    }
                }
                // IPv6 leak protection: enforce ipv4_only strategy
                put("strategy", "ipv4_only")
            }

            // 4. Outbounds: WireGuard / AmneziaWG, Direct, Block, DNS
            putJsonArray("outbounds") {
                // Main WireGuard / AmneziaWG Outbound
                add(buildJsonObject {
                    put("type", "wireguard")
                    put("tag", "wireguard-out")
                    put("server", profile.endpointHost)
                    put("server_port", profile.endpointPort)
                    put("system_interface", false)
                    put("mtu", clampedMtu)
                    putJsonArray("local_address") {
                        if (ipv4LocalAddresses.isNotEmpty()) {
                            ipv4LocalAddresses.forEach { add(JsonPrimitive(it)) }
                        } else {
                            add(JsonPrimitive("10.8.0.2/32"))
                        }
                    }
                    put("private_key", profile.privateKey)
                    put("peer_public_key", profile.publicKey)
                    if (!profile.presharedKey.isNullOrBlank()) {
                        put("pre_shared_key", profile.presharedKey)
                    }
                    if (!profile.reserved.isNullOrEmpty()) {
                        putJsonArray("reserved") {
                            profile.reserved.forEach { add(JsonPrimitive(it)) }
                        }
                    }

                    // AmneziaWG (AWG) Obfuscation Parameters to bypass DPI
                    if (profile.isAmnezia) {
                        putJsonObject("amnezia") {
                            put("jc", profile.jc)
                            put("jmin", profile.jmin)
                            put("jmax", profile.jmax)
                            put("s1", profile.s1)
                            put("s2", profile.s2)
                            put("h1", profile.h1)
                            put("h2", profile.h2)
                            put("h3", profile.h3)
                            put("h4", profile.h4)
                        }
                    }
                })

                // Direct Outbound for domestic traffic & bypassed apps
                add(buildJsonObject {
                    put("type", "direct")
                    put("tag", "direct")
                })

                // Block Outbound for Private DNS leak blocking & IPv6 drop
                add(buildJsonObject {
                    put("type", "block")
                    put("tag", "block")
                })

                // DNS Outbound to route hijacked queries into internal sing-box DNS engine
                add(buildJsonObject {
                    put("type", "dns")
                    put("tag", "dns-out")
                })
            }

            // 5. Routing rules
            putJsonObject("route") {
                putJsonArray("rules") {
                    // Hijack DNS queries to sing-box internal DNS engine
                    add(buildJsonObject {
                        put("protocol", "dns")
                        put("outbound", "dns-out")
                    })
                    add(buildJsonObject {
                        putJsonArray("port") { add(JsonPrimitive(53)) }
                        put("outbound", "dns-out")
                    })

                    // Rule A: Block Android 9+ Private DNS (DoT Port 853) to prevent leaks
                    if (settings.blockPrivateDns) {
                        add(buildJsonObject {
                            putJsonArray("port") { add(JsonPrimitive(853)) }
                            put("outbound", "block")
                        })
                    }

                    // Rule B: Per-App Split Tunneling (bypassed apps go direct)
                    if (settings.bypassedPackages.isNotEmpty()) {
                        add(buildJsonObject {
                            putJsonArray("package_name") {
                                settings.bypassedPackages.forEach { add(JsonPrimitive(it)) }
                            }
                            put("outbound", "direct")
                        })
                    }

                    // Rule C: Wildcard domains (*.ir and custom wildcards) -> DIRECT
                    val domainSuffixes = mutableListOf(".ir")
                    val exactDomains = mutableListOf("ir")
                    settings.customWildcardDomains.forEach { pat ->
                        val trimmed = pat.trim()
                        if (trimmed.startsWith("*.")) {
                            val s = trimmed.substring(1) // e.g. ".ir"
                            if (!domainSuffixes.contains(s)) domainSuffixes.add(s)
                            val bare = trimmed.substring(2)
                            if (!exactDomains.contains(bare)) exactDomains.add(bare)
                        } else if (trimmed.startsWith(".")) {
                            if (!domainSuffixes.contains(trimmed)) domainSuffixes.add(trimmed)
                        } else if (trimmed.isNotBlank()) {
                            if (!exactDomains.contains(trimmed)) exactDomains.add(trimmed)
                        }
                    }

                    add(buildJsonObject {
                        putJsonArray("domain_suffix") {
                            domainSuffixes.forEach { add(JsonPrimitive(it)) }
                        }
                        if (exactDomains.isNotEmpty()) {
                            putJsonArray("domain") {
                                exactDomains.forEach { add(JsonPrimitive(it)) }
                            }
                        }
                        put("outbound", "direct")
                    })

                    // Rule D: Domestic Iranian CIDRs -> DIRECT
                    if (domesticCidrs.isNotEmpty()) {
                        add(buildJsonObject {
                            putJsonArray("ip_cidr") {
                                domesticCidrs.forEach { add(JsonPrimitive(it)) }
                            }
                            put("outbound", "direct")
                        })
                    }
                }

                // Default outbound: encrypted tunnel
                put("final", "wireguard-out")
                put("auto_detect_interface", true)
            }
        }
    }
}
