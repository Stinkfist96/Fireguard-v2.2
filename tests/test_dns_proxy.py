import unittest
import sys
import os
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.wildcard_matcher import WildcardMatcher
from core.route_manager import RouteManager
from core.dns_proxy import DNSProxy
import dns.message
import dns.query

class TestDNSProxy(unittest.TestCase):
    def setUp(self):
        self.matcher = WildcardMatcher(["*.ir", "*.speedtest.net"])
        self.rm = RouteManager()
        # Mock add_bypass_host so we don't actually modify Windows routes during unit tests
        self.injected = []
        def mock_add_hosts(ips, domain=""):
            for ip in ips:
                self.injected.append((ip, domain))
            return ips
        self.rm.add_bypass_hosts = mock_add_hosts
        self.rm.add_bypass_host = lambda ip, domain="": (self.injected.append((ip, domain)) or True)

        self.events = []
        def on_event(ev):
            self.events.append(ev)

        self.proxy = DNSProxy(
            matcher=self.matcher,
            route_manager=self.rm,
            listen_host="127.0.0.1",
            listen_port=53535,
            domestic_dns_list=["178.22.122.100", "8.8.8.8"],
            tunnel_dns_list=["1.1.1.1", "8.8.8.8"],
            event_callback=on_event
        )

        def mock_resolve_udp(query_msg, servers, timeout=0.6):
            qname = str(query_msg.question[0].name).rstrip('.').lower()
            resp = dns.message.make_response(query_msg)
            if "irnic.ir" in qname:
                rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "194.225.70.16")
                rrset = dns.rrset.from_rdata(query_msg.question[0].name, 300, rdata)
                resp.answer.append(rrset)
            elif "google.com" in qname:
                rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "142.250.190.46")
                rrset = dns.rrset.from_rdata(query_msg.question[0].name, 300, rdata)
                resp.answer.append(rrset)
            return resp

        self.proxy._resolve_via_udp_fallback = mock_resolve_udp
        self.proxy.start()
        time.sleep(0.1)

    def tearDown(self):
        self.proxy.stop()

    def test_bypass_domain_resolution(self):
        # Query a .ir domain
        q = dns.message.make_query("irnic.ir", "A")
        r = dns.query.udp(q, "127.0.0.1", port=53535, timeout=3.0)
        self.assertIsNotNone(r)
        self.assertTrue(len(r.answer) > 0)

        # Check that events recorded this as bypass
        time.sleep(0.2)
        matching_events = [e for e in self.events if "irnic.ir" in e["domain"]]
        self.assertTrue(len(matching_events) > 0)
        self.assertTrue(matching_events[0]["is_bypass"])
        self.assertEqual(matching_events[0]["matched_rule"], "*.ir")

        # Check route injection mock
        self.assertTrue(len(self.injected) > 0)
        self.assertTrue(any("194.225.70.16" in ip for ip, dom in self.injected))

    def test_tunnel_domain_resolution(self):
        self.events.clear()
        self.injected.clear()

        # Query a non-bypass domain
        q = dns.message.make_query("google.com", "A")
        r = dns.query.udp(q, "127.0.0.1", port=53535, timeout=3.0)
        self.assertIsNotNone(r)
        time.sleep(0.2)

        matching_events = [e for e in self.events if "google.com" in e["domain"]]
        self.assertTrue(len(matching_events) > 0)
        self.assertFalse(matching_events[0]["is_bypass"])
        # No route should have been injected
        self.assertEqual(len(self.injected), 0)

if __name__ == "__main__":
    unittest.main()
