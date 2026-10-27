"""
Wildcard and Pattern Matcher for Split Tunneling (Bypass Mode)
Supports:
  - Wildcard domains: e.g. '*.ir', '*.local', '*.bankmellat.ir', 'sub.*.com'
  - Exact domain matches: e.g. 'digikala.com'
  - IP addresses and CIDR subnets: e.g. '192.168.1.0/24', '10.0.0.0/8'
"""

import fnmatch
import ipaddress
import re
import threading
from typing import List, Tuple, Optional


def normalize_pattern_or_domain(text: str) -> str:
    """
    Normalizes a domain, wildcard rule, or IP/CIDR input by:
    - Preserving valid IP addresses and CIDR subnets (e.g. '192.168.0.0/16')
    - Stripping protocols ('https://', 'http://', 'ftp://')
    - Stripping paths, query strings, and fragments ('/.*', '?.*', '#.*')
    - Stripping port numbers (':443', ':80')
    - Stripping leading/trailing dots and whitespace
    - Normalizing to lowercase
    """
    if not text:
        return ""
    s = text.strip()

    # Check if input is a valid IP address or CIDR network (e.g. 192.168.1.0/24)
    try:
        ipaddress.ip_network(s, strict=False)
        return s.lower()
    except ValueError:
        pass

    # Strip scheme if present (e.g. 'https://', 'http://')
    if "://" in s:
        s = s.split("://", 1)[1]

    # Strip path, query string, or fragment (e.g. '/path', '?q=1', '#hash')
    for sep in ("/", "\\", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]

    # Strip port number (e.g. ':443') - avoid mangling IPv6 (which has multiple colons)
    if ":" in s and not s.startswith("[") and s.count(":") == 1:
        s = s.split(":", 1)[0]

    # Clean whitespace and trailing dots
    clean = s.strip().rstrip(".").lower()
    return clean


class WildcardMatcher:
    def __init__(self, rules: Optional[List[str]] = None):
        """
        Initialize the matcher with an optional list of string rules.
        Rules can be:
          - Domain patterns (e.g. '*.ir', 'digikala.com', '*.gov.ir')
          - IP / CIDR blocks (e.g. '192.168.0.0/16', '10.10.1.5')
        """
        self.rules: List[str] = []
        self.domain_patterns: List[str] = []
        self.ip_networks: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.cache: dict[str, Tuple[bool, Optional[str]]] = {}
        self.lock = threading.Lock()

        if rules:
            self.set_rules(rules)

    def set_rules(self, rules: List[str]):
        """Update and compile the rule set."""
        with self.lock:
            self.rules = []
            self.domain_patterns = []
            self.ip_networks = []
            self.cache.clear()

            for raw_rule in rules:
                rule = raw_rule.strip()
                if not rule or rule.startswith('#'):
                    continue

                clean_rule = normalize_pattern_or_domain(rule)
                if not clean_rule:
                    continue
                self.rules.append(clean_rule)

                # Check if this rule is an IP or CIDR network
                try:
                    net = ipaddress.ip_network(clean_rule, strict=False)
                    self.ip_networks.append(net)
                    continue
                except ValueError:
                    pass

                self.domain_patterns.append(clean_rule)

            # Sort domain patterns so specific subdomains (e.g. *.shaparak.ir) are matched before generic TLDs (*.ir)
            self.domain_patterns.sort(key=lambda x: (x.count('.'), len(x)), reverse=True)

    def matches_domain(self, domain: str) -> Tuple[bool, Optional[str]]:
        """
        Check if a domain matches any wildcard or exact rule in the bypass list.
        Returns (True, matched_rule) or (False, None).
        Handles full URLs ('https://asan.shaparak.ir/'), trailing slashes, and ports seamlessly.
        """
        if not domain:
            return False, None

        domain_clean = normalize_pattern_or_domain(domain)
        if not domain_clean:
            return False, None

        with self.lock:
            # Check cache for fast lookup
            if domain_clean in self.cache:
                return self.cache[domain_clean]

            for pattern in self.domain_patterns:
                # Handle '*.domain' pattern
                if pattern.startswith('*.'):
                    suffix = pattern[2:]  # e.g., 'ir' from '*.ir'
                    # Matches exact TLD/domain ('ir') or any subdomain ending in '.ir'
                    if domain_clean == suffix or domain_clean.endswith('.' + suffix):
                        self.cache[domain_clean] = (True, pattern)
                        return True, pattern
                elif pattern.startswith('.'):
                    suffix = pattern[1:]
                    if domain_clean == suffix or domain_clean.endswith('.' + suffix):
                        self.cache[domain_clean] = (True, pattern)
                        return True, pattern
                elif '*' in pattern or '?' in pattern:
                    # General fnmatch pattern (e.g. '*tehran*.ir' or 'portal-*.org')
                    if fnmatch.fnmatch(domain_clean, pattern):
                        self.cache[domain_clean] = (True, pattern)
                        return True, pattern
                else:
                    # Exact domain match or subdomains of that domain
                    if domain_clean == pattern or domain_clean.endswith('.' + pattern):
                        self.cache[domain_clean] = (True, pattern)
                        return True, pattern

            self.cache[domain_clean] = (False, None)
            return False, None

    def matches_ip(self, ip_str: str) -> Tuple[bool, Optional[str]]:
        """
        Check if an IP address belongs to any bypassed IP CIDR block.
        Returns (True, matched_network_str) or (False, None).
        """
        clean_ip = normalize_pattern_or_domain(ip_str)
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            with self.lock:
                for net in self.ip_networks:
                    if ip_obj in net:
                        return True, str(net)
        except ValueError:
            pass
        return False, None

    def is_bypassed(self, domain_or_ip: str) -> Tuple[bool, Optional[str]]:
        """
        Check whether an input (domain, URL, or IP string) matches any bypass rule.
        """
        clean_target = normalize_pattern_or_domain(domain_or_ip)
        if not clean_target:
            return False, None

        # Try IP check first
        try:
            ipaddress.ip_address(clean_target)
            return self.matches_ip(clean_target)
        except ValueError:
            pass

        # Check domain
        return self.matches_domain(clean_target)

