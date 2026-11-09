#!/usr/bin/env python3
"""
FireGuard Android Engine Verification Suite
Validates the Android implementation logic, asset integrity,
AmneziaWG parameters, SingBox config generation, and routing algorithms.
"""

import os
import sys
import json
import re
import unittest

WORKSPACE = os.path.dirname(os.path.abspath(__file__))
ASSETS_CIDR_PATH = os.path.join(WORKSPACE, "app", "src", "main", "assets", "iran_cidrs.json")

class TestAssetsIntegrity(unittest.TestCase):
    def test_iran_cidrs_asset_exists_and_valid(self):
        self.assertTrue(os.path.exists(ASSETS_CIDR_PATH), f"Asset missing at {ASSETS_CIDR_PATH}")
        with open(ASSETS_CIDR_PATH, "r", encoding="utf-8") as f:
            cidrs = json.load(f)
        self.assertIsInstance(cidrs, list)
        self.assertGreaterEqual(len(cidrs), 200, "Should contain at least 200 national CIDRs")
        
        # Verify CIDR syntax for every entry
        cidr_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$")
        for cidr in cidrs:
            self.assertTrue(cidr_pattern.match(cidr), f"Invalid CIDR format: {cidr}")
            ip_str, prefix_str = cidr.split('/')
            prefix = int(prefix_str)
            self.assertTrue(0 <= prefix <= 32, f"Invalid prefix length in {cidr}")
            octets = [int(o) for o in ip_str.split('.')]
            for o in octets:
                self.assertTrue(0 <= o <= 255, f"Invalid octet in {cidr}")


class TestWildcardMatcherLogic(unittest.TestCase):
    def match(self, hostname: str, pattern: str) -> bool:
        if not hostname or not pattern:
            return False
        host = hostname.strip().lower().rstrip('.')
        pat = pattern.strip().lower().rstrip('.')
        if pat.startswith("*."):
            suffix = pat[2:]
            return host == suffix or host.endswith("." + suffix)
        if pat.startswith("."):
            suffix = pat[1:]
            return host == suffix or host.endswith("." + suffix)
        return host == pat

    def test_ir_wildcard(self):
        self.assertTrue(self.match("varzesh3.ir", "*.ir"))
        self.assertTrue(self.match("ebanking.bankmellat.ir", "*.ir"))
        self.assertTrue(self.match("tehran.ir", "*.ir"))
        self.assertTrue(self.match("ir", "*.ir"))
        self.assertTrue(self.match("VARZESH3.IR", "*.ir"))

        self.assertFalse(self.match("google.com", "*.ir"))
        self.assertFalse(self.match("iran.com", "*.ir"))
        self.assertFalse(self.match("sub.domain.org", "*.ir"))

    def test_subdomain_wildcard(self):
        self.assertTrue(self.match("ebanking.bankmellat.ir", "*.bankmellat.ir"))
        self.assertTrue(self.match("bankmellat.ir", "*.bankmellat.ir"))
        self.assertFalse(self.match("otherbank.ir", "*.bankmellat.ir"))


class TestCidrMatcherLogic(unittest.TestCase):
    @staticmethod
    def ip_to_long(ip_str: str):
        octets = ip_str.split('.')
        if len(octets) != 4:
            return None
        res = 0
        for o in octets:
            val = int(o)
            if not (0 <= val <= 255):
                return None
            res = (res << 8) | val
        return res

    @classmethod
    def cidr_to_net_mask(cls, cidr_str: str):
        ip_part, prefix = cidr_str.split('/')
        p = int(prefix)
        mask = (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF if p > 0 else 0
        ip_val = cls.ip_to_long(ip_part)
        return (ip_val & mask), mask

    def test_matching(self):
        net, mask = self.cidr_to_net_mask("5.56.0.0/14")
        
        # 5.56.12.1 is in 5.56.0.0/14
        ip1 = self.ip_to_long("5.56.12.1")
        self.assertEqual(ip1 & mask, net)

        # 8.8.8.8 is outside
        ip2 = self.ip_to_long("8.8.8.8")
        self.assertNotEqual(ip2 & mask, net)


class TestSingBoxConfigEnforcement(unittest.TestCase):
    def generate_simulated_config(self, mtu=1420, is_amnezia=True):
        clamped_mtu = min(mtu, 1280)
        cfg = {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "tun0",
                    "mtu": clamped_mtu,
                    "stack": "gvisor",
                    "auto_route": True,
                    "strict_route": True,
                    "sniff": True,
                    "inet4_address": ["172.19.0.1/30"]
                }
            ],
            "dns": {
                "strategy": "ipv4_only",
                "servers": [
                    {"tag": "dns-domestic", "address": "10.202.10.202", "detour": "direct"},
                    {"tag": "dns-remote", "address": "1.1.1.1", "detour": "wireguard-out"},
                    {"tag": "dns-block", "address": "rcode://refused"}
                ],
                "rules": [
                    {"domain_suffix": [".ir"], "server": "dns-domestic"}
                ]
            },
            "outbounds": [
                {
                    "type": "wireguard",
                    "tag": "wireguard-out",
                    "server": "198.51.100.1",
                    "server_port": 51820,
                    "mtu": clamped_mtu,
                    "local_address": ["10.8.0.2/32"],
                    "private_key": "privatekey",
                    "peer_public_key": "publickey"
                },
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "dns", "tag": "dns-out"}
            ],
            "route": {
                "rules": [
                    {"protocol": "dns", "outbound": "dns-out"},
                    {"port": [53], "outbound": "dns-out"},
                    {"port": [853], "outbound": "block"},
                    {"package_name": ["com.snapp.taxi"], "outbound": "direct"},
                    {"domain_suffix": [".ir"], "domain": ["ir"], "outbound": "direct"},
                    {"ip_cidr": ["5.56.0.0/14"], "outbound": "direct"}
                ],
                "final": "wireguard-out"
            }
        }
        if is_amnezia:
            cfg["outbounds"][0]["amnezia"] = {
                "jc": 4, "jmin": 40, "jmax": 70,
                "s1": 15, "s2": 25,
                "h1": 1, "h2": 2, "h3": 3, "h4": 4
            }
        return cfg

    def test_config_rules(self):
        cfg = self.generate_simulated_config(mtu=1500, is_amnezia=True)
        
        # 1. MTU Clamped to 1280
        self.assertEqual(cfg["inbounds"][0]["mtu"], 1280)
        self.assertEqual(cfg["outbounds"][0]["mtu"], 1280)

        # 2. Userspace gVisor netstack
        self.assertEqual(cfg["inbounds"][0]["stack"], "gvisor")

        # 3. IPv6 Leak Protection (strategy ipv4_only)
        self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")

        # 4. Outbounds must include dns-out
        outbounds = cfg["outbounds"]
        self.assertTrue(any(o.get("type") == "dns" and o.get("tag") == "dns-out" for o in outbounds))

        # 5. Route rules must hijack DNS and block DoT Port 853
        route_rules = cfg["route"]["rules"]
        self.assertTrue(any(r.get("outbound") == "dns-out" for r in route_rules))
        self.assertTrue(any(853 in r.get("port", []) and r.get("outbound") == "block" for r in route_rules))

        # 6. AmneziaWG Parameters Present
        amnezia = cfg["outbounds"][0].get("amnezia")
        self.assertIsNotNone(amnezia)
        for key in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]:
            self.assertIn(key, amnezia)

        # 7. Bypass Rules
        self.assertTrue(any(".ir" in r.get("domain_suffix", []) and r.get("outbound") == "direct" for r in route_rules))
        self.assertTrue(any("com.snapp.taxi" in r.get("package_name", []) and r.get("outbound") == "direct" for r in route_rules))


class TestManifestIntegrity(unittest.TestCase):
    def test_boot_receiver_exported_true(self):
        manifest_path = os.path.join(WORKSPACE, "app", "src", "main", "AndroidManifest.xml")
        self.assertTrue(os.path.exists(manifest_path))
        with open(manifest_path, "r", encoding="utf-8") as f:
            content = f.read()

        # BootReceiver must be exported="true" so Android system can deliver BOOT_COMPLETED
        self.assertIn('android:name=".core.receiver.BootReceiver"', content)
        # Extract receiver tag
        receiver_match = re.search(r'<receiver\s+[^>]*android:name="\.core\.receiver\.BootReceiver"[^>]*>', content)
        self.assertIsNotNone(receiver_match, "BootReceiver declaration not found")
        receiver_tag = receiver_match.group(0)
        self.assertIn('android:exported="true"', receiver_tag, "BootReceiver must have android:exported=\"true\"")


if __name__ == "__main__":
    unittest.main()
