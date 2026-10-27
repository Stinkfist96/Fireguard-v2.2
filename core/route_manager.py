"""
Windows Route Manager for Split Tunneling (Bypass Mode)
Handles:
  - Detecting physical default gateway and network adapter index
  - Injecting /32 host routes and CIDR subnet routes pointing to the physical gateway
  - Tracking and cleaning up routes on disconnect or application exit
"""

import concurrent.futures
import ipaddress
import json
import logging
import os
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("RouteManager")


class RouteManager:
    def __init__(self, state_file: Optional[str] = None):
        self.lock = threading.Lock()
        self.physical_gateway: Optional[str] = None
        self.interface_index: Optional[int] = None
        self.interface_alias: Optional[str] = None

        # Tracks actively injected routes: ip_or_cidr -> { 'type': 'host'|'cidr', 'domain': str, 'added_at': float }
        self.active_routes: Dict[str, dict] = {}

        if state_file:
            self.state_file = state_file
        else:
            app_data = os.getenv("LOCALAPPDATA", os.path.expanduser("~"))
            app_dir = os.path.join(app_data, "WireGuardSplitTunnel")
            os.makedirs(app_dir, exist_ok=True)
            self.state_file = os.path.join(app_dir, "active_routes.json")

        # Startup check: Clean up any orphaned routes from previous crashed sessions
        self._recover_and_cleanup_orphaned_routes()

    def _get_startup_info(self) -> subprocess.STARTUPINFO:
        """Create a STARTUPINFO that hides console windows."""
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = 0  # SW_HIDE
        return info

    def detect_physical_gateway(self) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        """
        Detects the real physical network interface and gateway (e.g. Wi-Fi, Ethernet).
        Ignores virtual adapters, VPNs, loopbacks.
        """
        with self.lock:
            # 1. Try PowerShell Get-NetRoute
            try:
                ps_script = (
                    "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                    "Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -notmatch 'WireGuard|TAP|OpenVPN|Tailscale|Wintun' } | "
                    "Sort-Object RouteMetric | "
                    "Select-Object -First 1 InterfaceIndex, InterfaceAlias, NextHop | "
                    "ConvertTo-Json"
                )
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                    capture_output=True,
                    text=True,
                    startupinfo=self._get_startup_info(),
                    timeout=5
                )
                if res.returncode == 0 and res.stdout.strip():
                    data = json.loads(res.stdout)
                    if isinstance(data, dict) and data.get("NextHop"):
                        self.physical_gateway = str(data["NextHop"])
                        self.interface_index = int(data["InterfaceIndex"])
                        self.interface_alias = str(data.get("InterfaceAlias", "Physical Adapter"))
                        logger.info(f"Detected physical gateway: {self.physical_gateway} on {self.interface_alias} (index {self.interface_index})")
                        return self.physical_gateway, self.interface_index, self.interface_alias
            except Exception as e:
                logger.warning(f"PowerShell gateway detection failed: {e}")

            # 2. Fallback to route print
            try:
                res = subprocess.run(
                    ["route", "print", "0.0.0.0"],
                    capture_output=True,
                    text=True,
                    startupinfo=self._get_startup_info(),
                    timeout=5
                )
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                        gw = parts[2]
                        if gw != "On-link" and not gw.startswith("127.") and not gw.startswith("10.") and not gw.startswith("169.254"):
                            self.physical_gateway = gw
                            self.interface_alias = "Default Physical Gateway"
                            logger.info(f"Detected gateway via route print: {self.physical_gateway}")
                            return self.physical_gateway, self.interface_index, self.interface_alias
            except Exception as e:
                logger.error(f"Fallback route print detection failed: {e}")

            return self.physical_gateway, self.interface_index, self.interface_alias

    def set_manual_gateway(self, gateway: str, if_index: Optional[int] = None, alias: Optional[str] = None):
        """Allow manually specifying physical gateway and interface."""
        with self.lock:
            self.physical_gateway = gateway
            self.interface_index = if_index
            self.interface_alias = alias or "Manual Adapter"

    def add_bypass_hosts(self, ips: List[str], domain: str = "") -> List[str]:
        """
        Dynamically add /32 host routes pointing to the physical gateway for multiple IPs.
        Executes concurrently when multiple IPs need to be added so kernel routes are
        active in minimum time (<30ms) before returning.
        """
        if not ips:
            return []

        # Validate and filter IPs
        valid_ips = []
        for ip in ips:
            clean_ip = ip.strip()
            if not clean_ip or clean_ip.startswith("127.") or clean_ip == "0.0.0.0":
                continue
            try:
                ip_obj = ipaddress.ip_address(clean_ip)
                if ip_obj.is_private and clean_ip != self.physical_gateway:
                    continue
            except Exception:
                continue
            if clean_ip not in valid_ips:
                valid_ips.append(clean_ip)

        if not valid_ips:
            return []

        with self.lock:
            if not self.physical_gateway:
                self.detect_physical_gateway()
            gateway = self.physical_gateway
            if_index = self.interface_index

            needed_ips = [ip for ip in valid_ips if ip not in self.active_routes]

        if not gateway:
            logger.error("Cannot inject routes: Physical gateway is unknown")
            return []

        if not needed_ips:
            return []

        startupinfo = self._get_startup_info()

        def _inject_one(target_ip: str) -> Optional[str]:
            cmd = ["route", "ADD", target_ip, "MASK", "255.255.255.255", gateway, "METRIC", "1"]
            if if_index is not None:
                cmd.extend(["IF", str(if_index)])
            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    startupinfo=startupinfo,
                    timeout=3
                )
                if res.returncode == 0 or "already exists" in res.stderr.lower() or "OK" in res.stdout:
                    return target_ip
                else:
                    logger.warning(f"route add failed for {target_ip}: {res.stderr.strip() or res.stdout.strip()}")
            except Exception as e:
                logger.error(f"Exception adding route for {target_ip}: {e}")
            return None

        successfully_added = []
        if len(needed_ips) == 1:
            res = _inject_one(needed_ips[0])
            if res:
                successfully_added.append(res)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(needed_ips), 4)) as executor:
                results = executor.map(_inject_one, needed_ips)
                for res in results:
                    if res:
                        successfully_added.append(res)

        if successfully_added:
            with self.lock:
                now = time.time()
                for ip in successfully_added:
                    self.active_routes[ip] = {
                        "type": "host",
                        "domain": domain,
                        "added_at": now,
                        "gateway": gateway
                    }
                    logger.info(f"[BYPASS ROUTE ADDED] {ip} ({domain}) -> {gateway}")
                self._save_state()

        return successfully_added

    def add_bypass_host(self, ip: str, domain: str = "") -> bool:
        """
        Dynamically add a /32 host route pointing to the physical gateway.
        This forces traffic to this IP to bypass the WireGuard tunnel.
        """
        clean_ip = ip.strip()
        with self.lock:
            if clean_ip in self.active_routes:
                return True
        self.add_bypass_hosts([clean_ip], domain=domain)
        with self.lock:
            return clean_ip in self.active_routes

    def add_bypass_cidr(self, cidr: str, domain: str = "CIDR Bypass") -> bool:
        """
        Add a subnet CIDR route (e.g. '192.168.1.0/24' or '10.0.0.0/8') to bypass gateway.
        """
        try:
            net = ipaddress.IPv4Network(cidr.strip(), strict=False)
        except Exception:
            return False

        network_addr = str(net.network_address)
        netmask = str(net.netmask)

        with self.lock:
            cidr_str = str(net)
            if cidr_str in self.active_routes:
                return True

            if not self.physical_gateway:
                self.detect_physical_gateway()

            if not self.physical_gateway:
                return False

            cmd = ["route", "ADD", network_addr, "MASK", netmask, self.physical_gateway, "METRIC", "1"]
            if self.interface_index is not None:
                cmd.extend(["IF", str(self.interface_index)])

            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    startupinfo=self._get_startup_info(),
                    timeout=3
                )
                if res.returncode == 0 or "already exists" in res.stderr.lower() or "OK" in res.stdout:
                    self.active_routes[cidr_str] = {
                        "type": "cidr",
                        "domain": domain,
                        "added_at": time.time(),
                        "gateway": self.physical_gateway
                    }
                    self._save_state()
                    logger.info(f"[BYPASS CIDR ADDED] {cidr_str} -> {self.physical_gateway}")
                    return True
            except Exception as e:
                logger.error(f"Exception adding CIDR route {cidr}: {e}")

            return False

    def remove_bypass_route(self, ip_or_cidr: str) -> bool:
        """Delete an injected route."""
        clean_target = ip_or_cidr.strip()
        with self.lock:
            # Parse network address if it's a CIDR
            dest = clean_target
            if "/" in clean_target:
                try:
                    net = ipaddress.IPv4Network(clean_target, strict=False)
                    dest = str(net.network_address)
                except Exception:
                    pass

            cmd = ["route", "DELETE", dest]
            try:
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    startupinfo=self._get_startup_info(),
                    timeout=3
                )
                if clean_target in self.active_routes:
                    del self.active_routes[clean_target]
                    self._save_state()
                return True
            except Exception as e:
                logger.error(f"Exception deleting route {clean_target}: {e}")
                return False

    def cleanup_all_routes(self) -> int:
        """Remove all injected routes and clean up state."""
        with self.lock:
            count = 0
            for target in list(self.active_routes.keys()):
                dest = target
                if "/" in target:
                    try:
                        net = ipaddress.IPv4Network(target, strict=False)
                        dest = str(net.network_address)
                    except Exception:
                        pass
                try:
                    subprocess.run(
                        ["route", "DELETE", dest],
                        capture_output=True,
                        startupinfo=self._get_startup_info(),
                        timeout=2
                    )
                    count += 1
                except Exception:
                    pass

            self.active_routes.clear()
            self._save_state()
            logger.info(f"Cleaned up {count} bypass routes")
            return count

    def get_active_routes_list(self) -> List[dict]:
        """Returns list of active routes for the UI table."""
        with self.lock:
            result = []
            for target, info in self.active_routes.items():
                result.append({
                    "target": target,
                    "domain": info.get("domain", ""),
                    "gateway": info.get("gateway", self.physical_gateway or "N/A"),
                    "added_at": time.strftime("%H:%M:%S", time.localtime(info.get("added_at", time.time()))),
                    "type": info.get("type", "host")
                })
            return result

    def _save_state(self):
        """Persist active routes to disk."""
        try:
            with open(self.state_file, "w", encoding="utf-8") as f:
                json.dump(self.active_routes, f, indent=2)
        except Exception:
            pass

    def _recover_and_cleanup_orphaned_routes(self):
        """Recover from previous crash and delete leftover routes."""
        if not os.path.exists(self.state_file):
            return
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                for target in saved.keys():
                    dest = target
                    if "/" in target:
                        try:
                            net = ipaddress.IPv4Network(target, strict=False)
                            dest = str(net.network_address)
                        except Exception:
                            pass
                    try:
                        subprocess.run(
                            ["route", "DELETE", dest],
                            capture_output=True,
                            startupinfo=self._get_startup_info(),
                            timeout=1
                        )
                    except Exception:
                        pass
            # Clear file
            with open(self.state_file, "w", encoding="utf-8") as f:
                json.dump({}, f)
        except Exception:
            pass
