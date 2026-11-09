package com.fireguard.android

import com.fireguard.android.core.model.RuleSimulationResult.Action
import com.fireguard.android.core.routing.CidrMatcher
import com.fireguard.android.core.routing.RuleSimulator
import org.junit.Assert.assertEquals
import org.junit.Test

class RuleSimulatorTest {

    private val domesticCidrs = listOf("5.56.0.0/14", "185.143.232.0/22")
    private val matcher = CidrMatcher(domesticCidrs)
    private val wildcards = listOf("*.ir", "*.bankmellat.ir")
    private val bypassedPackages = setOf("com.snapp.taxi", "com.digikala")

    private val simulator = RuleSimulator(
        domesticCidrMatcher = matcher,
        wildcardDomains = wildcards,
        bypassedPackages = bypassedPackages
    )

    @Test
    fun testPrivateDnsBlocked() {
        val result1 = simulator.simulate("dns.google:853")
        assertEquals(Action.BLOCK, result1.action)

        val result2 = simulator.simulate("1.1.1.1", port = 853)
        assertEquals(Action.BLOCK, result2.action)

        val result3 = simulator.simulate("[2606:4700:4700::1111]:853")
        assertEquals(Action.BLOCK, result3.action)
    }

    @Test
    fun testWildcardDomainsDirect() {
        val result1 = simulator.simulate("varzesh3.ir")
        assertEquals(Action.DIRECT, result1.action)

        val result2 = simulator.simulate("ebanking.bankmellat.ir")
        assertEquals(Action.DIRECT, result2.action)
    }

    @Test
    fun testDomesticCidrsDirect() {
        val result1 = simulator.simulate("5.56.12.1")
        assertEquals(Action.DIRECT, result1.action)

        val result2 = simulator.simulate("185.143.234.238")
        assertEquals(Action.DIRECT, result2.action)
    }

    @Test
    fun testBypassedPackagesDirect() {
        val result = simulator.simulate("any.endpoint.com", packageName = "com.snapp.taxi")
        assertEquals(Action.DIRECT, result.action)
    }

    @Test
    fun testInternationalTrafficTunneled() {
        val result1 = simulator.simulate("google.com")
        assertEquals(Action.TUNNEL, result1.action)

        val result2 = simulator.simulate("1.1.1.1:443")
        assertEquals(Action.TUNNEL, result2.action)
    }
}
