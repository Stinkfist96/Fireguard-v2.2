package com.fireguard.android

import com.fireguard.android.core.engine.SingBoxConfigGenerator
import com.fireguard.android.core.model.AppSettings
import com.fireguard.android.core.model.WgProfile
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxConfigGeneratorTest {

    @Test
    fun testSingBoxConfigSpecificationEnforcement() {
        val awgProfile = WgProfile(
            name = "Test Tunnel",
            privateKey = "aGVsbG93b3JsZGZpcmVndWFyZHByaXZhdGVrZXkxMjM0NTY=",
            publicKey = "YmFzZTY0cHVibGlja2V5Zm9ydGVzdGluZzEyMzQ1Njc4OTA=",
            endpointHost = "198.51.100.1",
            endpointPort = 51820,
            address = "10.8.0.2/24",
            dns = "1.1.1.1, 8.8.8.8",
            mtu = 1420, // should be clamped to 1280
            isAmnezia = true,
            jc = 5,
            jmin = 50,
            jmax = 80,
            s1 = 20,
            s2 = 30,
            h1 = 11L,
            h2 = 22L,
            h3 = 33L,
            h4 = 44L
        )

        val settings = AppSettings(
            blockPrivateDns = true,
            dropIpv6 = true,
            clampMtu1280 = true,
            customWildcardDomains = listOf("*.ir", "*.bankmellat.ir"),
            bypassedPackages = setOf("com.snapp.taxi", "com.digikala")
        )

        val domesticCidrs = listOf("5.56.0.0/14", "185.143.232.0/22")

        val json = SingBoxConfigGenerator.generate(awgProfile, domesticCidrs, settings)

        // 1. Verify TUN Inbound (gVisor stack & MTU clamped to 1280)
        val inbounds = json["inbounds"]?.jsonArray
        assertNotNull(inbounds)
        val tunInbound = inbounds!![0].jsonObject
        assertEquals("tun", tunInbound["type"]?.jsonPrimitive?.content)
        assertEquals("gvisor", tunInbound["stack"]?.jsonPrimitive?.content)
        assertEquals(1280, tunInbound["mtu"]?.jsonPrimitive?.content?.toInt())

        // 2. Verify DNS Strategy (ipv4_only for IPv6 leak protection)
        val dns = json["dns"]?.jsonObject
        assertNotNull(dns)
        assertEquals("ipv4_only", dns!!["strategy"]?.jsonPrimitive?.content)

        // 3. Verify Outbounds (WireGuard with AWG obfuscation parameters)
        val outbounds = json["outbounds"]?.jsonArray
        assertNotNull(outbounds)
        val wgOutbound = outbounds!!.first { it.jsonObject["type"]?.jsonPrimitive?.content == "wireguard" }.jsonObject
        assertEquals("198.51.100.1", wgOutbound["server"]?.jsonPrimitive?.content)
        assertEquals(51820, wgOutbound["server_port"]?.jsonPrimitive?.content?.toInt())
        assertEquals(1280, wgOutbound["mtu"]?.jsonPrimitive?.content?.toInt())

        val amneziaObj = wgOutbound["amnezia"]?.jsonObject
        assertNotNull(amneziaObj)
        assertEquals(5, amneziaObj!!["jc"]?.jsonPrimitive?.content?.toInt())
        assertEquals(50, amneziaObj["jmin"]?.jsonPrimitive?.content?.toInt())
        assertEquals(80, amneziaObj["jmax"]?.jsonPrimitive?.content?.toInt())
        assertEquals(20, amneziaObj["s1"]?.jsonPrimitive?.content?.toInt())
        assertEquals(30, amneziaObj["s2"]?.jsonPrimitive?.content?.toInt())
        assertEquals(11L, amneziaObj["h1"]?.jsonPrimitive?.content?.toLong())
        // Verify DNS Outbound exists
        val dnsOutbound = outbounds.firstOrNull { it.jsonObject["type"]?.jsonPrimitive?.content == "dns" }
        assertNotNull("dns-out outbound must exist", dnsOutbound)
        assertEquals("dns-out", dnsOutbound!!.jsonObject["tag"]?.jsonPrimitive?.content)

        // 4. Verify Route Rules (DNS hijack, Port 853 Private DNS blocked, *.ir direct, CIDRs direct, package bypass)
        val route = json["route"]?.jsonObject
        assertNotNull(route)
        val rules = route!!["rules"]?.jsonArray
        assertNotNull(rules)

        // Rule for DNS hijack
        val dnsRule = rules!!.firstOrNull { r ->
            r.jsonObject["outbound"]?.jsonPrimitive?.content == "dns-out"
        }
        assertNotNull("DNS hijack rule must exist", dnsRule)

        // Rule for Port 853 Block
        val port853Rule = rules.firstOrNull { r ->
            r.jsonObject["port"]?.jsonArray?.any { it.jsonPrimitive.content == "853" } == true
        }
        assertNotNull("Port 853 blocking rule must exist", port853Rule)
        assertEquals("block", port853Rule!!.jsonObject["outbound"]?.jsonPrimitive?.content)

        // Rule for Package Name Bypass (Per-App Split Tunneling)
        val packageRule = rules.firstOrNull { r ->
            r.jsonObject["package_name"]?.jsonArray?.any { it.jsonPrimitive.content == "com.snapp.taxi" } == true
        }
        assertNotNull("Per-app split tunneling package rule must exist", packageRule)
        assertEquals("direct", packageRule!!.jsonObject["outbound"]?.jsonPrimitive?.content)

        // Rule for Wildcard Domains (*.ir)
        val domainRule = rules.firstOrNull { r ->
            r.jsonObject["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == ".ir" } == true
        }
        assertNotNull("Domain suffix .ir rule must exist", domainRule)
        assertEquals("direct", domainRule!!.jsonObject["outbound"]?.jsonPrimitive?.content)
    }
}
