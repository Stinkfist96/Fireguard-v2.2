package com.fireguard.android

import com.fireguard.android.core.routing.WildcardMatcher
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WildcardMatcherTest {

    @Test
    fun testIrWildcardMatchesDomesticDomains() {
        val pattern = "*.ir"
        assertTrue(WildcardMatcher.matches("varzesh3.ir", pattern))
        assertTrue(WildcardMatcher.matches("ebanking.bankmellat.ir", pattern))
        assertTrue(WildcardMatcher.matches("sub.level.domain.ir", pattern))
        assertTrue(WildcardMatcher.matches("ir", pattern))
        assertTrue(WildcardMatcher.matches("TEHRAN.IR", pattern)) // Case insensitivity
    }

    @Test
    fun testIrWildcardRejectsInternationalDomains() {
        val pattern = "*.ir"
        assertFalse(WildcardMatcher.matches("google.com", pattern))
        assertFalse(WildcardMatcher.matches("iran.com", pattern))
        assertFalse(WildcardMatcher.matches("github.io", pattern))
        assertFalse(WildcardMatcher.matches("ir.uk", pattern))
    }

    @Test
    fun testSubdomainWildcard() {
        val pattern = "*.bankmellat.ir"
        assertTrue(WildcardMatcher.matches("ebanking.bankmellat.ir", pattern))
        assertTrue(WildcardMatcher.matches("bankmellat.ir", pattern))
        assertFalse(WildcardMatcher.matches("otherbank.ir", pattern))
    }

    @Test
    fun testEdgeCases() {
        assertFalse(WildcardMatcher.matches("", "*.ir"))
        assertFalse(WildcardMatcher.matches("varzesh3.ir", ""))
        assertFalse(WildcardMatcher.matchesAny("", listOf("*.ir")))
        assertTrue(WildcardMatcher.matchesAny("varzesh3.ir", listOf("*.com", "*.ir")))
    }
}
