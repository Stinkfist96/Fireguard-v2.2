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
from typing import List, Tuple, Optional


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
        self.cache: dict[str, Tuple[bool, str]] = {}

        if rules:
            self.set_rules(rules)

    def set_rules(self, rules: List[str]):
        """Update and compile the rule set."""
        self.rules = []
        self.domain_patterns = []
        self.ip_networks = []
        self.cache.clear()

        for raw_rule in rules:
            rule = raw_rule.strip()
            if not rule or rule.startswith('#'):
                continue
            self.rules.append(rule)

            # Check if this rule is an IP or CIDR network
            try:
                # Add strict=False so '192.168.1.1/24' works without error
                net = ipaddress.ip_network(rule, strict=False)
                self.ip_networks.append(net)
                continue
            except ValueError:
                pass

            # Otherwise, treat as domain / wildcard rule
            clean_rule = rule.lower().rstrip('.')
            self.domain_patterns.append(clean_rule)

    def matches_domain(self, domain: str) -> Tuple[bool, Optional[str]]:
        """
        Check if a domain matches any wildcard or exact rule in the bypass list.
        Returns (True, matched_rule) or (False, None).
        
        Examples:
          - domain 'varzesh3.ir' matches pattern '*.ir'
          - domain 'sub.bankmellat.ir' matches pattern '*.ir'
          - domain 'ir' matches pattern '*.ir'
          - domain 'bank.ir' matches pattern '*.ir'
        """
        if not domain:
            return False, None

        domain_clean = domain.lower().strip().rstrip('.')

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
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
            for net in self.ip_networks:
                if ip_obj in net:
                    return True, str(net)
        except ValueError:
            pass
        return False, None

    def is_bypassed(self, domain_or_ip: str) -> Tuple[bool, Optional[str]]:
        """
        Check whether an input (domain or IP string) matches any bypass rule.
        """
        # Try IP check first
        try:
            ipaddress.ip_address(domain_or_ip.strip())
            return self.matches_ip(domain_or_ip)
        except ValueError:
            pass

        # Check domain
        return self.matches_domain(domain_or_ip)
