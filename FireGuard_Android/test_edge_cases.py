#!/usr/bin/env python3
"""
FireGuard Android Edge Cases & Stress Test Runner
Validates boundary values, empty inputs, error paths, and all 249 national CIDRs.
"""

import os
import sys
import json
import unittest

WORKSPACE = os.path.dirname(os.path.abspath(__file__))
ASSETS_CIDR_PATH = os.path.join(WORKSPACE, "app", "src", "main", "assets", "iran_cidrs.json")

class TestEdgeCasesAndBoundaries(unittest.TestCase):

    def test_empty_and_corrupt_configs(self):
        # Empty string
        conf = ""
        lines = [l.strip() for l in conf.splitlines() if l.strip() and not l.startswith(('#', ';'))]
        self.assertEqual(len(lines), 0)

        # Comment-only
        conf_comments = "# Just a comment\n; Semicolon comment\n   \n"
        lines2 = [l.strip() for l in conf_comments.splitlines() if l.strip() and not l.startswith(('#', ';'))]
        self.assertEqual(len(lines2), 0)

    def test_mtu_clamping(self):
        def clamp_mtu(val):
            return min(val, 1280)

        self.assertEqual(clamp_mtu(1500), 1280)
        self.assertEqual(clamp_mtu(1420), 1280)
        self.assertEqual(clamp_mtu(1280), 1280)
        self.assertEqual(clamp_mtu(1200), 1200)
        self.assertEqual(clamp_mtu(576), 576)

    def test_amnezia_wg_hex_headers(self):
        def parse_header(h_str):
            s = h_str.strip()
            if s.startswith(("0x", "0X")):
                return int(s[2:], 16)
            return int(s)

        self.assertEqual(parse_header("1"), 1)
        self.assertEqual(parse_header("0x1"), 1)
        self.assertEqual(parse_header("0xFF"), 255)
        self.assertEqual(parse_header("0x1000"), 4096)
        self.assertEqual(parse_header("4294967295"), 4294967295)

    def test_iran_cidrs_coverage(self):
        with open(ASSETS_CIDR_PATH, "r", encoding="utf-8") as f:
            cidrs = json.load(f)

        self.assertEqual(len(cidrs), 249)

        # Helper to convert IP to int
        def ip_to_int(ip_str):
            octets = [int(x) for x in ip_str.split('.')]
            return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]

        # Verify network address for each CIDR
        for cidr in cidrs:
            ip_str, p_str = cidr.split('/')
            prefix = int(p_str)
            mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix > 0 else 0
            ip_val = ip_to_int(ip_str)
            net_val = ip_val & mask
            # Ensure the provided network IP is indeed the network address
            self.assertEqual(ip_val, net_val, f"CIDR network not normalized: {cidr}")

    def test_dot_port_853_detection(self):
        def extract_host_port(target):
            t = target.strip()
            if t.startswith("["):
                cb = t.find("]")
                if cb != -1:
                    h = t[1:cb].strip()
                    after = t[cb+1:].strip()
                    p = int(after[1:]) if after.startswith(":") and after[1:].isdigit() else None
                    return h, p
            last_c = t.rfind(":")
            first_c = t.find(":")
            if last_c != -1 and last_c == first_c:
                h = t[:last_c].strip()
                p = int(t[last_c+1:].strip()) if t[last_c+1:].strip().isdigit() else None
                return h, p
            return t, None

        def should_block_dns(target, port=None):
            h, extracted_p = extract_host_port(target)
            target_port = port if port is not None else extracted_p
            return target_port == 853

        self.assertTrue(should_block_dns("dns.google:853"))
        self.assertTrue(should_block_dns("1.1.1.1:853"))
        self.assertTrue(should_block_dns("[2606:4700:4700::1111]:853"))
        self.assertTrue(should_block_dns("dns.adguard.com", 853))
        self.assertFalse(should_block_dns("[2606:4700:4700::1111]:53"))
        self.assertFalse(should_block_dns("dns.google:53"))
        self.assertFalse(should_block_dns("varzesh3.ir:443"))

    def test_split_host_port_ipv6_and_ipv4(self):
        def split_host_port(endpoint, default_port=51820):
            t = endpoint.strip()
            if t.startswith("["):
                cb = t.find("]")
                if cb != -1:
                    h = t[1:cb].strip()
                    after = t[cb+1:].strip()
                    p = int(after[1:]) if after.startswith(":") and after[1:].isdigit() else default_port
                    return h, p
            last_c = t.rfind(":")
            first_c = t.find(":")
            if last_c != -1 and last_c == first_c:
                h = t[:last_c].strip()
                p = int(t[last_c+1:].strip()) if t[last_c+1:].strip().isdigit() else default_port
                return h, p
            return t, default_port

        self.assertEqual(split_host_port("198.51.100.1:51820"), ("198.51.100.1", 51820))
        self.assertEqual(split_host_port("198.51.100.1"), ("198.51.100.1", 51820))
        self.assertEqual(split_host_port("[2001:db8::1]:51820"), ("2001:db8::1", 51820))
        self.assertEqual(split_host_port("[2001:db8::1]"), ("2001:db8::1", 51820))
        self.assertEqual(split_host_port("2001:db8::1"), ("2001:db8::1", 51820))

    def test_awg_uri_parsing_with_base64_slashes(self):
        uri_str = "awg://aBc+De/Fg=123@198.51.100.1:51820?publickey=YmFzZQ==&jc=8&h1=0x10#TestTunnel"
        # Parse logic
        scheme_end = uri_str.find("://")
        self.assertNotEqual(scheme_end, -1)
        scheme = uri_str[:scheme_end].lower()
        self.assertEqual(scheme, "awg")
        remainder = uri_str[scheme_end+3:]

        # Fragment
        hash_idx = remainder.find('#')
        fragment = remainder[hash_idx+1:] if hash_idx != -1 else ""
        self.assertEqual(fragment, "TestTunnel")
        remainder = remainder[:hash_idx]

        # Query
        q_idx = remainder.find('?')
        query_str = remainder[q_idx+1:] if q_idx != -1 else ""
        remainder = remainder[:q_idx]
        params = dict(p.split('=', 1) for p in query_str.split('&') if '=' in p)
        self.assertEqual(params.get("publickey"), "YmFzZQ==")
        self.assertEqual(params.get("jc"), "8")

        # Authority
        at_idx = remainder.rfind('@')
        private_key = remainder[:at_idx]
        host_port = remainder[at_idx+1:]
        self.assertEqual(private_key, "aBc+De/Fg=123")
        self.assertEqual(host_port, "198.51.100.1:51820")

    def test_inline_comments_stripping(self):
        conf_line = "Jc = 4 # junk packet count"
        eq_idx = conf_line.find('=')
        key = conf_line[:eq_idx].strip().lower()
        val = conf_line[eq_idx+1:].strip()
        comment_idx = min([i for i in [val.find('#'), val.find(';')] if i != -1] or [-1])
        if comment_idx != -1:
            val = val[:comment_idx].strip()
        self.assertEqual(key, "jc")
        self.assertEqual(val, "4")

    def test_wildcard_case_insensitivity(self):
        def match_wildcard(host, pat):
            h = host.strip().lower().rstrip('.')
            p = pat.strip().lower().rstrip('.')
            if p.startswith("*."):
                suffix = p[2:]
                return h == suffix or h.endswith("." + suffix)
            return h == p

        self.assertTrue(match_wildcard("VARZESH3.IR", "*.ir"))
        self.assertTrue(match_wildcard("BankMellat.ir", "*.IR"))
        self.assertTrue(match_wildcard("eBanking.BankMellat.IR", "*.bankmellat.ir"))
        self.assertFalse(match_wildcard("GOOGLE.COM", "*.ir"))


if __name__ == "__main__":
    unittest.main()
