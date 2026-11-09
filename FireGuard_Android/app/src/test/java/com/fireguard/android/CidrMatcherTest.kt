package com.fireguard.android

import com.fireguard.android.core.routing.CidrMatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CidrMatcherTest {

    @Test
    fun testIpParsing() {
        val ipLong = CidrMatcher.parseIp("192.168.1.1")
        assertNotNull(ipLong)
        assertEquals(3232235777L, ipLong)

        assertNull(CidrMatcher.parseIp("999.1.1.1"))
        assertNull(CidrMatcher.parseIp("invalid"))
        assertNull(CidrMatcher.parseIp("192.168.1"))
    }

    @Test
    fun testCidrMatching() {
        val subnets = listOf(
            "2.144.0.0/14",
            "5.56.0.0/14",
            "185.143.232.0/22"
        )
        val matcher = CidrMatcher(subnets)
        assertEquals(3, matcher.count)

        // Inside 5.56.0.0/14 (covers 5.56.0.0 to 5.59.255.255)
        assertTrue(matcher.contains("5.56.12.1"))
        assertTrue(matcher.contains("5.59.255.254"))
        assertEquals("5.56.0.0/14", matcher.findMatchingCidr("5.56.12.1"))

        // Inside 185.143.232.0/22 (covers 185.143.232.0 to 185.143.235.255)
        assertTrue(matcher.contains("185.143.234.238"))

        // Outside subnets
        assertFalse(matcher.contains("5.60.0.1"))
        assertFalse(matcher.contains("8.8.8.8"))
        assertFalse(matcher.contains("1.1.1.1"))
    }

    @Test
    fun testEdgeCidrs() {
        // /32 single host
        val hostMatcher = CidrMatcher(listOf("10.0.0.1/32"))
        assertTrue(hostMatcher.contains("10.0.0.1"))
        assertFalse(hostMatcher.contains("10.0.0.2"))

        // Invalid CIDR string handling
        val badMatcher = CidrMatcher(listOf("invalid/99", "abc"))
        assertEquals(0, badMatcher.count)
        assertFalse(badMatcher.contains("10.0.0.1"))
    }
}
