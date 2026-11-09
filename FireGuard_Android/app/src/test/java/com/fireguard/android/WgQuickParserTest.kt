package com.fireguard.android

import com.fireguard.android.core.parser.WgQuickParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WgQuickParserTest {

    @Test
    fun testParseVanillaWireGuard() {
        val conf = """
            [Interface]
            PrivateKey = aGVsbG93b3JsZGZpcmVndWFyZHByaXZhdGVrZXkxMjM0NTY=
            Address = 10.8.0.2/24
            DNS = 1.1.1.1, 8.8.8.8
            MTU = 1420

            [Peer]
            PublicKey = YmFzZTY0cHVibGlja2V5Zm9ydGVzdGluZzEyMzQ1Njc4OTA=
            Endpoint = 198.51.100.1:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
        """.trimIndent()

        val result = WgQuickParser.parseConf(conf, "Vanilla Test")
        assertTrue(result.isSuccess)
        val profile = result.getOrNull()
        assertNotNull(profile)
        assertEquals("Vanilla Test", profile!!.name)
        assertEquals("10.8.0.2/24", profile.address)
        assertEquals("198.51.100.1", profile.endpointHost)
        assertEquals(51820, profile.endpointPort)
        // Path MTU clamped to 1280
        assertEquals(1280, profile.mtu)
        assertFalse(profile.isAmnezia)
    }

    @Test
    fun testParseAmneziaWgParameters() {
        val conf = """
            [Interface]
            PrivateKey = YW1uZXppYXByaXZhdGVrZXkxMjM0NTY3ODkwMTIzNDU2Nw==
            Address = 10.8.0.5/24
            DNS = 1.1.1.1
            MTU = 1250
            Jc = 7
            Jmin = 45
            Jmax = 75
            S1 = 18
            S2 = 28
            H1 = 100
            H2 = 200
            H3 = 300
            H4 = 400

            [Peer]
            PublicKey = YW1uZXppYXB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3OA==
            Endpoint = awg.server.net:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()

        val result = WgQuickParser.parseConf(conf, "AWG Test")
        assertTrue(result.isSuccess)
        val profile = result.getOrNull()
        assertNotNull(profile)
        assertTrue(profile!!.isAmnezia)
        assertEquals(7, profile.jc)
        assertEquals(45, profile.jmin)
        assertEquals(75, profile.jmax)
        assertEquals(18, profile.s1)
        assertEquals(28, profile.s2)
        assertEquals(100L, profile.h1)
        assertEquals(200L, profile.h2)
        assertEquals(300L, profile.h3)
        assertEquals(400L, profile.h4)
        assertEquals(1250, profile.mtu) // preserved since < 1280
    }

    @Test
    fun testRoundTripConfSerialization() {
        val originalConf = """
            [Interface]
            PrivateKey = YW1uZXppYXByaXZhdGVrZXkxMjM0NTY3ODkwMTIzNDU2Nw==
            Address = 10.8.0.5/24
            DNS = 1.1.1.1
            MTU = 1280
            Jc = 4
            Jmin = 40
            Jmax = 70
            S1 = 15
            S2 = 25
            H1 = 1
            H2 = 2
            H3 = 3
            H4 = 4

            [Peer]
            PublicKey = YW1uZXppYXB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3OA==
            Endpoint = 198.51.100.1:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
        """.trimIndent()

        val profile = WgQuickParser.parseConf(originalConf).getOrThrow()
        val serialized = WgQuickParser.toConf(profile)
        val profileRoundTrip = WgQuickParser.parseConf(serialized).getOrThrow()

        assertEquals(profile.privateKey, profileRoundTrip.privateKey)
        assertEquals(profile.publicKey, profileRoundTrip.publicKey)
        assertEquals(profile.endpoint, profileRoundTrip.endpoint)
        assertEquals(profile.jc, profileRoundTrip.jc)
        assertEquals(profile.h4, profileRoundTrip.h4)
    }

    @Test
    fun testValidationRejectsInvalidEndpointOrKeys() {
        val invalidConf = """
            [Interface]
            PrivateKey = 
            Address = 10.8.0.2/24

            [Peer]
            PublicKey = 
            Endpoint = 
        """.trimIndent()

        val result = WgQuickParser.parseConf(invalidConf)
        assertTrue(result.isFailure)
    }

    @Test
    fun testParseUriWithBase64SlashesAndAwgParams() {
        val uri = "awg://aBc+De/Fg=123@198.51.100.1:51820?publickey=YmFzZTY0cHVibGlj&jc=8&jmin=30&jmax=60&s1=10&s2=20&h1=0x10#TestTunnel"
        val result = WgQuickParser.parseQrOrUri(uri)
        assertTrue(result.isSuccess)
        val profile = result.getOrThrow()
        assertEquals("TestTunnel", profile.name)
        assertEquals("aBc+De/Fg=123", profile.privateKey)
        assertEquals("198.51.100.1", profile.endpointHost)
        assertEquals(51820, profile.endpointPort)
        assertTrue(profile.isAmnezia)
        assertEquals(8, profile.jc)
        assertEquals(16L, profile.h1) // 0x10 == 16
    }

    @Test
    fun testParseConfWithInlineCommentsAndIpv6() {
        val conf = """
            [Interface]
            PrivateKey = aGVsbG93b3JsZGZpcmVndWFyZHByaXZhdGVrZXkxMjM0NTY= # private key
            Address = 10.8.0.2/24 ; internal IP
            MTU = 1500 # max mtu
            Jc = 6 # junk packets
            H1 = 0xFF ; header 1

            [Peer]
            PublicKey = YmFzZTY0cHVibGlja2V5Zm9ydGVzdGluZzEyMzQ1Njc4OTA=
            Endpoint = [2001:db8::1]:51820 # IPv6 endpoint
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()

        val result = WgQuickParser.parseConf(conf, "IPv6 Test")
        assertTrue(result.isSuccess)
        val profile = result.getOrThrow()
        assertEquals(1280, profile.mtu) // clamped
        assertEquals(6, profile.jc)
        assertEquals(255L, profile.h1) // 0xFF == 255
        assertEquals("2001:db8::1", profile.endpointHost)
        assertEquals(51820, profile.endpointPort)
    }
}
