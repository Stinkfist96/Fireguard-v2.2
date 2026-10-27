import unittest
import sys
import os

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.wildcard_matcher import WildcardMatcher

class TestWildcardMatcher(unittest.TestCase):
    def setUp(self):
        self.matcher = WildcardMatcher([
            "*.ir",
            "*.speedtest.net",
            "digikala.com",
            "192.168.1.0/24",
            "10.0.0.0/8"
        ])

    def test_ir_wildcards(self):
        # Must match all .ir domains
        self.assertTrue(self.matcher.matches_domain("varzesh3.ir")[0])
        self.assertTrue(self.matcher.matches_domain("tehran.ir")[0])
        self.assertTrue(self.matcher.matches_domain("bankmellat.ir")[0])
        self.assertTrue(self.matcher.matches_domain("ebanking.bankmellat.ir")[0])
        self.assertTrue(self.matcher.matches_domain("gov.ir")[0])
        self.assertTrue(self.matcher.matches_domain("portal.gov.ir")[0])
        self.assertTrue(self.matcher.matches_domain("test.co.ir")[0])
        self.assertTrue(self.matcher.matches_domain("IR")[0])  # Case insensitive
        self.assertTrue(self.matcher.matches_domain("my-site.ir.")[0])  # Trailing dot

    def test_non_ir_domains(self):
        # Must NOT match non-ir domains unless explicitly listed
        self.assertFalse(self.matcher.matches_domain("google.com")[0])
        self.assertFalse(self.matcher.matches_domain("youtube.com")[0])
        self.assertFalse(self.matcher.matches_domain("cloudflare.com")[0])
        self.assertFalse(self.matcher.matches_domain("iran.com")[0])  # 'iran.com' does not end with .ir
        self.assertFalse(self.matcher.matches_domain("first.irkutsk.ru")[0])

    def test_other_rules(self):
        # Match *.speedtest.net
        self.assertTrue(self.matcher.matches_domain("speedtest.net")[0])
        self.assertTrue(self.matcher.matches_domain("c.speedtest.net")[0])
        # Match exact digikala.com and subdomains
        self.assertTrue(self.matcher.matches_domain("digikala.com")[0])
        self.assertTrue(self.matcher.matches_domain("api.digikala.com")[0])

    def test_ip_matching(self):
        self.assertTrue(self.matcher.matches_ip("192.168.1.50")[0])
        self.assertTrue(self.matcher.matches_ip("192.168.1.1")[0])
        self.assertFalse(self.matcher.matches_ip("192.168.2.1")[0])
        self.assertTrue(self.matcher.matches_ip("10.5.100.1")[0])
        self.assertFalse(self.matcher.matches_ip("8.8.8.8")[0])

if __name__ == "__main__":
    unittest.main()
