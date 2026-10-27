"""
Configuration and Profiles Manager for WireGuard Split Tunnel App
Stores WireGuard configurations, bypass lists, and app preferences.
"""

import json
import os
from typing import Dict, List, Optional

from core.wildcard_matcher import normalize_pattern_or_domain


DEFAULT_BYPASS_RULES = [
    "*.ir",              # Bypasses all .ir domains (banks, gov, domestic services)
    "*.shaparak.ir",     # Iranian Banking & Payment Gateways
    "*.digikala.com",    # Digikala
    "*.digikalajet.com", # Digikala Jet
    "*.aparat.com",      # Aparat
    "*.banimode.com",    # Banimode
    "*.torob.com",       # Torob
    "*.filimo.com",      # Filimo
    "192.168.0.0/16",    # Local LAN bypass
    "10.0.0.0/8",        # Private network bypass
    "172.16.0.0/12",     # Private network bypass
    "*.local",           # mDNS / local domain bypass
]


class ConfigManager:
    def __init__(self, config_dir: Optional[str] = None):
        if config_dir:
            self.config_dir = config_dir
        else:
            app_data = os.getenv("APPDATA", os.path.expanduser("~"))
            self.config_dir = os.path.join(app_data, "WireGuardSplitTunnel")

        os.makedirs(self.config_dir, exist_ok=True)
        self.config_file = os.path.join(self.config_dir, "app_config.json")
        self.profiles_dir = os.path.join(self.config_dir, "profiles")
        os.makedirs(self.profiles_dir, exist_ok=True)

        self.data: dict = {
            "split_tunnel_enabled": True,
            "bypass_rules": list(DEFAULT_BYPASS_RULES),
            "selected_profile": "",
            "upstream_dns": "8.8.8.8",
            "dark_mode": False,
            "bypass_iran_cidrs": False,
            "auto_connect": False,
            "window_width": 760,
            "window_height": 520,
            "window_pos_x": None,
            "window_pos_y": None,
            "left_pane_width": 210,
            "launch_on_startup": True,
            "minimize_to_tray": True,
            "last_active_profiles": [],
            "profile_order": []
        }
        self.load()

    def load(self):
        """Load configuration from JSON file."""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                    if isinstance(saved, dict):
                        self.data.update(saved)
            except Exception:
                pass

        if "launch_on_startup" not in self.data:
            self.data["launch_on_startup"] = True
        if "minimize_to_tray" not in self.data:
            self.data["minimize_to_tray"] = True
        if "last_active_profiles" not in self.data:
            self.data["last_active_profiles"] = []
        if "profile_order" not in self.data:
            self.data["profile_order"] = []

        # Sanitize and deduplicate loaded bypass rules (e.g. cleans 'https://asan.shaparak.ir/' -> 'asan.shaparak.ir')
        raw_rules = self.data.get("bypass_rules", [])
        clean_rules = []
        for r in raw_rules:
            c = normalize_pattern_or_domain(r)
            if c and c not in clean_rules:
                clean_rules.append(c)

        if not clean_rules:
            clean_rules = list(DEFAULT_BYPASS_RULES)
        self.data["bypass_rules"] = clean_rules

    def save(self):
        """Save configuration to JSON file."""
        try:
            with open(self.config_file, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)
        except Exception:
            pass

    # Bypass Rules Management
    def get_bypass_rules(self) -> List[str]:
        return self.data.get("bypass_rules", [])

    def add_bypass_rule(self, rule: str) -> bool:
        clean_rule = normalize_pattern_or_domain(rule)
        if not clean_rule:
            return False
        rules = self.data.get("bypass_rules", [])
        if clean_rule not in rules:
            rules.append(clean_rule)
            self.data["bypass_rules"] = rules
            self.save()
            return True
        return False

    def remove_bypass_rule(self, rule: str) -> bool:
        clean_rule = normalize_pattern_or_domain(rule)
        rules = self.data.get("bypass_rules", [])
        if clean_rule in rules:
            rules.remove(clean_rule)
            self.data["bypass_rules"] = rules
            self.save()
            return True
        # Also attempt raw removal if un-normalized variant existed
        raw_rule = rule.strip()
        if raw_rule in rules:
            rules.remove(raw_rule)
            self.data["bypass_rules"] = rules
            self.save()
            return True
        return False

    def set_bypass_rules(self, rules: List[str]):
        clean_rules = []
        for r in rules:
            c = normalize_pattern_or_domain(r)
            if c and c not in clean_rules:
                clean_rules.append(c)
        self.data["bypass_rules"] = clean_rules
        self.save()

    # Profiles Management
    def list_profiles(self) -> List[str]:
        """Returns names of all saved .conf profiles, ordered by custom profile_order."""
        disk_profiles = set()
        if os.path.exists(self.profiles_dir):
            for file in os.listdir(self.profiles_dir):
                if file.endswith(".conf"):
                    disk_profiles.add(os.path.splitext(file)[0])

        order = self.data.get("profile_order", [])
        ordered = [p for p in order if p in disk_profiles]
        remaining = sorted([p for p in disk_profiles if p not in ordered])
        result = ordered + remaining
        if result != order:
            self.data["profile_order"] = list(result)
            self.save()
        return result

    def set_profile_order(self, order: List[str]):
        """Persist custom profile ordering."""
        self.data["profile_order"] = list(order)
        self.save()

    def get_profile_content(self, profile_name: str) -> str:
        """Read content of a WireGuard profile."""
        path = os.path.join(self.profiles_dir, f"{profile_name}.conf")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
        return ""

    def save_profile(self, profile_name: str, content: str) -> bool:
        """Save a WireGuard profile to disk."""
        safe_name = "".join(c for c in profile_name.strip().replace(" ", "_") if c.isalnum() or c in ("-", "_", ".")).strip(".")
        if not safe_name:
            return False
        path = os.path.join(self.profiles_dir, f"{safe_name}.conf")
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content.strip())
            order = self.data.get("profile_order", [])
            if safe_name not in order:
                order.append(safe_name)
                self.data["profile_order"] = order
                self.save()
            return True
        except Exception:
            return False

    def delete_profile(self, profile_name: str) -> bool:
        path = os.path.join(self.profiles_dir, f"{profile_name}.conf")
        deleted = False
        if os.path.exists(path):
            try:
                os.remove(path)
                deleted = True
            except Exception:
                pass
        order = self.data.get("profile_order", [])
        if profile_name in order:
            self.data["profile_order"] = [p for p in order if p != profile_name]
            self.save()
        return deleted
