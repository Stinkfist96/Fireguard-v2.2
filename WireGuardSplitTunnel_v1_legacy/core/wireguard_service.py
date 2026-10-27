"""
WireGuard Service Manager for Windows
Interacts with the official WireGuard Windows binary (wireguard.exe and wg.exe)
to install, start, monitor, and uninstall tunnel services.
"""

import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Dict, Optional, Tuple

logger = logging.getLogger("WireGuardService")


class WireGuardService:
    def __init__(self, wireguard_exe: Optional[str] = None, wg_exe: Optional[str] = None):
        self.wireguard_exe = wireguard_exe or self._find_binary("wireguard.exe")
        self.wg_exe = wg_exe or self._find_binary("wg.exe")
        self.active_tunnel_name: Optional[str] = None
        self.temp_config_path: Optional[str] = None

    def _find_binary(self, name: str) -> Optional[str]:
        # Check PATH
        which_path = shutil.which(name)
        if which_path and os.path.exists(which_path):
            return which_path

        # Standard installation directories
        candidates = [
            os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "WireGuard", name),
            os.path.join(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"), "WireGuard", name),
            f"C:\\Program Files\\WireGuard\\{name}",
        ]
        for path in candidates:
            if os.path.exists(path):
                return path
        return None

    def is_installed(self) -> bool:
        return bool(self.wireguard_exe and os.path.exists(self.wireguard_exe))

    def get_public_key(self, private_key: str) -> str:
        """Derives WireGuard public key from private key."""
        if not self.wg_exe or not private_key:
            return ""
        try:
            res = subprocess.run(
                [self.wg_exe, "pubkey"],
                input=private_key.strip().encode("ascii"),
                capture_output=True,
                startupinfo=self._get_startup_info(),
                timeout=2
            )
            if res.returncode == 0:
                return res.stdout.decode("ascii").strip()
        except Exception:
            pass
        return ""

    def parse_config_sections(self, config_text: str) -> dict:
        """Parses a WireGuard .conf into [Interface] and [Peer] dictionaries."""
        data = {"interface": {}, "peer": {}}
        current_section = None
        for line in config_text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                sec_name = line[1:-1].strip().lower()
                current_section = sec_name if sec_name in data else None
                continue
            if current_section and "=" in line:
                key, val = line.split("=", 1)
                data[current_section][key.strip()] = val.strip()
        return data

    def _get_startup_info(self) -> subprocess.STARTUPINFO:
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = 0
        return info

    def parse_config_dns_list(self, config_text: str) -> list[str]:
        """Extract all DNS servers from a WireGuard configuration string."""
        servers = []
        for line in config_text.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            match = re.match(r"^DNS\s*=\s*(.+)$", line, re.IGNORECASE)
            if match:
                for s in match.group(1).split(","):
                    clean = s.strip()
                    if clean and clean not in servers:
                        servers.append(clean)

        # Also detect server gateway IP from Address (e.g. 192.168.69.109/24 -> 192.168.69.1)
        for line in config_text.splitlines():
            line = line.strip()
            addr_match = re.match(r"^Address\s*=\s*([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+", line, re.IGNORECASE)
            if addr_match:
                gw = f"{addr_match.group(1)}.1"
                if gw not in servers:
                    servers.append(gw)
                break

        # Always add standard fallbacks
        for fallback in ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]:
            if fallback not in servers:
                servers.append(fallback)

        return servers

    def parse_exact_config_dns(self, config_text: str) -> list[str]:
        """Extract only explicitly declared DNS servers from [Interface] without fallbacks."""
        servers = []
        for line in config_text.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            match = re.match(r"^DNS\s*=\s*(.+)$", line, re.IGNORECASE)
            if match:
                for s in match.group(1).split(","):
                    clean = s.strip()
                    if clean and clean not in servers:
                        servers.append(clean)
        return servers

    def is_default_gateway_config(self, config_text: str) -> bool:
        """
        Returns True if the config has 0.0.0.0/0 or ::/0 in AllowedIPs (i.e. routes general internet).
        Returns False for subnet/intranet-only profiles (e.g. corporate VPNs).
        """
        for line in config_text.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            if re.match(r"^AllowedIPs\s*=", line, re.IGNORECASE):
                val = line.split("=", 1)[1]
                for part in val.split(","):
                    p = part.strip()
                    if p in ("0.0.0.0/0", "::/0"):
                        return True
        return False

    def parse_config_endpoints(self, config_text: str) -> list[str]:
        """
        Extracts endpoint hostnames/IPs from Peer sections.
        """
        endpoints = []
        for line in config_text.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            match = re.match(r"^Endpoint\s*=\s*([^:]+)", line, re.IGNORECASE)
            if match:
                ep = match.group(1).strip()
                if ep and ep not in endpoints:
                    endpoints.append(ep)
        return endpoints

    def parse_config_dns(self, config_text: str) -> str:
        """Extract primary DNS server from a WireGuard configuration string."""
        servers = self.parse_config_dns_list(config_text)
        return servers[0] if servers else "1.1.1.1"

    def prepare_config_with_local_dns(self, config_text: str, local_dns: str = "127.0.0.1", target_mtu: int = 1280) -> str:
        """
        Rewrites the WireGuard configuration so that DNS queries route to 127.0.0.1
        and clamps MTU to 1280 to prevent packet loss on large payload uploads (e.g. AI prompts, large POSTs).
        """
        lines = []
        has_interface_section = False
        dns_replaced = False
        mtu_handled = False

        for line in config_text.splitlines():
            stripped = line.strip()
            if stripped.lower() == "[interface]":
                has_interface_section = True
                lines.append(line)
                continue

            if has_interface_section:
                if re.match(r"^DNS\s*=", stripped, re.IGNORECASE):
                    lines.append(f"DNS = {local_dns}")
                    dns_replaced = True
                    continue
                elif re.match(r"^MTU\s*=", stripped, re.IGNORECASE):
                    # Clamp MTU to at most target_mtu (1280)
                    try:
                        val = int(stripped.split("=")[1].strip())
                        clamped = min(val, target_mtu)
                    except Exception:
                        clamped = target_mtu
                    lines.append(f"MTU = {clamped}")
                    mtu_handled = True
                    continue

            # Split 0.0.0.0/0 in AllowedIPs into /1 subnets.
            # This covers 100% of IPv4 traffic but prevents WireGuard Windows
            # from engaging its restrictive WFP kill-switch firewall that drops untunneled /32 bypass routes!
            # Omit ::/0 to prevent dead IPv6 routes that cause 5-second browser connection blackholes.
            if re.match(r"^AllowedIPs\s*=", stripped, re.IGNORECASE):
                val = stripped.split("=", 1)[1].strip()
                ips = [x.strip() for x in val.split(",")]
                new_ips = []
                for ip in ips:
                    if ip == "0.0.0.0/0":
                        new_ips.extend(["0.0.0.0/1", "128.0.0.0/1"])
                    elif ip in ("::/0", "::/1", "8000::/1"):
                        continue
                    else:
                        new_ips.append(ip)
                lines.append(f"AllowedIPs = {', '.join(new_ips)}")
                continue

            lines.append(line)

        # Ensure DNS and MTU are in [Interface]
        final_lines = []
        for line in lines:
            final_lines.append(line)
            if line.strip().lower() == "[interface]":
                if not dns_replaced:
                    final_lines.append(f"DNS = {local_dns}")
                    dns_replaced = True
                if not mtu_handled:
                    final_lines.append(f"MTU = {target_mtu}")
                    mtu_handled = True

        return "\n".join(final_lines)

    def start_tunnel(
        self,
        config_text: str,
        tunnel_name: str = "wg_bypass",
        use_split_tunnel_dns: bool = True
    ) -> Tuple[bool, str]:
        """
        Installs and starts the WireGuard Windows tunnel service.
        """
        if not self.is_installed():
            return False, "WireGuard executable not found on system."

        # Make sure tunnel name has no spaces or invalid chars
        safe_tunnel_name = re.sub(r"[^a-zA-Z0-9_.-]", "", tunnel_name) or "wg_splittunnel"

        # Stop ONLY this specific tunnel if already running so it re-installs cleanly
        # (Preserves other active tunnels such as company VPNs!)
        self.stop_tunnel(safe_tunnel_name)

        # Prepare config:
        # Full internet tunnels (AllowedIPs contains 0.0.0.0/0) use local DNS proxy (127.0.0.1)
        # Corporate / Subnet-only tunnels (AllowedIPs has only private subnets) MUST retain their
        # own internal DNS (e.g. 172.17.0.10) and original AllowedIPs/MTU untouched.
        is_default_gw = self.is_default_gateway_config(config_text)
        if use_split_tunnel_dns and is_default_gw:
            final_config = self.prepare_config_with_local_dns(config_text, "127.0.0.1")
        else:
            final_config = config_text

        # Write to temporary conf file named <safe_tunnel_name>.conf
        temp_dir = os.path.join(tempfile.gettempdir(), "wg_split_tunnel")
        os.makedirs(temp_dir, exist_ok=True)
        conf_path = os.path.join(temp_dir, f"{safe_tunnel_name}.conf")

        with open(conf_path, "w", encoding="utf-8") as f:
            f.write(final_config)

        self.temp_config_path = conf_path
        self.active_tunnel_name = safe_tunnel_name

        # Invoke wireguard.exe /installtunnelservice <conf_path>
        cmd = [self.wireguard_exe, "/installtunnelservice", conf_path]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                startupinfo=self._get_startup_info(),
                timeout=10
            )

            # Wait up to 6 seconds for tunnel service to start
            is_running = False
            for _ in range(12):
                time.sleep(0.5)
                status = self.get_tunnel_status(safe_tunnel_name)
                if status.get("is_running"):
                    is_running = True
                    break

            if is_running:
                # Flush DNS cache so old domains aren't cached
                self.flush_dns()
                logger.info(f"WireGuard tunnel '{safe_tunnel_name}' started successfully")
                return True, "Connected successfully"
            else:
                err_msg = res.stderr.strip() or res.stdout.strip() or "Service failed to start"
                return False, f"Failed starting tunnel: {err_msg}"
        except Exception as e:
            logger.error(f"Error executing wireguard.exe: {e}")
            return False, str(e)

    def get_active_interfaces(self) -> set[str]:
        """Returns set of all currently active WireGuard tunnel interface names."""
        if not self.is_installed() or not self.wg_exe:
            return set()
        active = set()
        try:
            res = subprocess.run(
                [self.wg_exe, "show", "interfaces"],
                capture_output=True,
                text=True,
                startupinfo=self._get_startup_info(),
                timeout=2
            )
            if res.returncode == 0:
                for name in res.stdout.split():
                    clean = name.strip()
                    if clean:
                        active.add(clean)
        except Exception:
            pass
        return active

    def is_tunnel_active(self, tunnel_name: str) -> bool:
        """Checks if a specific tunnel interface is currently active."""
        if not tunnel_name:
            return False
        safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "", tunnel_name)
        return safe_name in self.get_active_interfaces()

    def stop_all_tunnels(self):
        """Stops any existing WireGuard tunnel services to avoid IP/port conflicts."""
        if not self.is_installed():
            return
        try:
            res = subprocess.run(
                ["sc.exe", "query", "type=", "service", "state=", "all"],
                capture_output=True,
                text=True,
                startupinfo=self._get_startup_info(),
                timeout=5
            )
            for line in res.stdout.splitlines():
                if "SERVICE_NAME: WireGuardTunnel$" in line:
                    t_name = line.split("SERVICE_NAME: WireGuardTunnel$")[1].strip()
                    if t_name:
                        self.stop_tunnel(t_name)
        except Exception as e:
            logger.warning(f"Error checking existing WireGuard tunnels: {e}")

    def stop_tunnel(self, tunnel_name: Optional[str] = None) -> bool:
        """Uninstalls the WireGuard tunnel service."""
        target = tunnel_name or self.active_tunnel_name or "wg_splittunnel"
        if not self.is_installed():
            return False

        cmd = [self.wireguard_exe, "/uninstalltunnelservice", target]
        try:
            subprocess.run(
                cmd,
                capture_output=True,
                startupinfo=self._get_startup_info(),
                timeout=8
            )
            time.sleep(0.3)
            if target == self.active_tunnel_name:
                self.active_tunnel_name = None
            self.flush_dns()
            return True
        except Exception as e:
            logger.error(f"Error stopping tunnel: {e}")
            return False

    def get_tunnel_status(self, tunnel_name: Optional[str] = None) -> Dict[str, any]:
        """
        Queries Windows Service and wg.exe to get live tunnel metrics.
        Fast and non-blocking using sc.exe and wg.exe directly.
        """
        target = tunnel_name or self.active_tunnel_name or "wg_splittunnel"
        status = {
            "tunnel_name": target,
            "is_running": False,
            "handshake": "None",
            "transfer_rx": "0 B",
            "transfer_tx": "0 B",
            "endpoint": "None",
            "allowed_ips": "None"
        }

        # Check Windows Service WireGuardTunnel$<target> via sc.exe
        service_name = f"WireGuardTunnel${target}"
        try:
            res = subprocess.run(
                ["sc.exe", "query", service_name],
                capture_output=True,
                text=True,
                startupinfo=self._get_startup_info(),
                timeout=2
            )
            if "RUNNING" in res.stdout:
                status["is_running"] = True
        except Exception:
            pass

        # If sc.exe didn't report RUNNING, check wg.exe directly
        if not status["is_running"] and self.wg_exe:
            try:
                res = subprocess.run(
                    [self.wg_exe, "show", target],
                    capture_output=True,
                    text=True,
                    startupinfo=self._get_startup_info(),
                    timeout=2
                )
                if res.returncode == 0:
                    status["is_running"] = True
            except Exception:
                pass

        # If tunnel is running, parse live metrics from wg.exe show
        if status["is_running"] and self.wg_exe:
            try:
                res = subprocess.run(
                    [self.wg_exe, "show", target],
                    capture_output=True,
                    text=True,
                    startupinfo=self._get_startup_info(),
                    timeout=2
                )
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        line = line.strip()
                        if line.startswith("listening port:"):
                            status["listen_port"] = line.replace("listening port:", "").strip()
                        elif line.startswith("endpoint:"):
                            status["endpoint"] = line.replace("endpoint:", "").strip()
                        elif line.startswith("allowed ips:"):
                            status["allowed_ips"] = line.replace("allowed ips:", "").strip()
                        elif line.startswith("latest handshake:"):
                            status["handshake"] = line.replace("latest handshake:", "").strip()
                        elif line.startswith("transfer:"):
                            parts = line.replace("transfer:", "").strip().split("received,")
                            if len(parts) >= 2:
                                status["transfer_rx"] = parts[0].strip()
                                status["transfer_tx"] = parts[1].replace("sent", "").strip()
            except Exception:
                pass

        return status

    def get_listen_port(self, tunnel_name: str) -> Optional[str]:
        """Returns the active WireGuard listening port for a tunnel."""
        if not self.is_installed() or not self.wg_exe:
            return None
        try:
            res = subprocess.run(
                [self.wg_exe, "show", tunnel_name, "listen-port"],
                capture_output=True,
                text=True,
                startupinfo=self._get_startup_info(),
                timeout=2
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except Exception:
            pass
        return None

    def flush_dns(self):
        """Flush Windows DNS client cache."""
        try:
            subprocess.run(
                ["ipconfig", "/flushdns"],
                capture_output=True,
                startupinfo=self._get_startup_info(),
                timeout=3
            )
        except Exception:
            pass
