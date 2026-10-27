"""
Local Split Tunneling DNS Proxy (UDP Port 53)
Intercepts DNS queries from Windows, evaluates against wildcard bypass rules (*.ir, etc.),
dynamically injects host bypass routes for matching domains, and resolves queries
using persistent DNS-over-HTTPS (DoH on Port 443) to guarantee 100% bypass of port 53 blocks.
"""

import concurrent.futures
import http.client
import ipaddress
import logging
import queue
import socket
import ssl
import threading
import time
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from core.route_manager import RouteManager
from core.wildcard_matcher import WildcardMatcher, normalize_pattern_or_domain

logger = logging.getLogger("DNSProxy")

CANARY_DOMAINS = {
    "use-application-dns.net",           # Firefox DoH canary
    "resolver-identity.cloudfront.net"   # Cloudfront canary
}

STATIC_HOSTS = {
    "dns.google": "8.8.8.8",
    "one.one.one.one": "1.1.1.1",
    "cloudflare-dns.com": "1.1.1.1",
}


class DoHConnectionPool:
    """Maintains persistent HTTP/1.1 connections for sub-50ms DoH lookups via direct IP."""
    def __init__(self, host: str = "8.8.8.8", port: int = 443, max_connections: int = 8):
        self.host = host
        self.port = port
        self.max_connections = max_connections
        self.pool = queue.Queue(maxsize=max_connections)
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def _create_connection(self) -> http.client.HTTPSConnection:
        conn = http.client.HTTPSConnection(
            self.host,
            self.port,
            context=self.ssl_ctx,
            timeout=2.0
        )
        return conn

    def query(self, wire_data: bytes) -> Optional[bytes]:
        conn = None
        try:
            conn = self.pool.get_nowait()
        except queue.Empty:
            conn = self._create_connection()

        for attempt in range(2):
            try:
                conn.request(
                    "POST",
                    "/dns-query",
                    body=wire_data,
                    headers={
                        "Host": self.host,
                        "Content-Type": "application/dns-message",
                        "Accept": "application/dns-message",
                        "User-Agent": "Mozilla/5.0"
                    }
                )
                resp = conn.getresponse()
                if resp.status == 200:
                    data = resp.read()
                    # Return connection to pool
                    try:
                        self.pool.put_nowait(conn)
                    except queue.Full:
                        conn.close()
                    return data
                else:
                    conn.close()
                    conn = self._create_connection()
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = self._create_connection()

        if conn:
            try:
                conn.close()
            except Exception:
                pass
        return None


class DNSProxy:
    def __init__(
        self,
        matcher: WildcardMatcher,
        route_manager: RouteManager,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        domestic_dns_list: Optional[List[str]] = None,
        tunnel_dns_list: Optional[List[str]] = None,
        event_callback: Optional[Callable[[dict], None]] = None
    ):
        self.matcher = matcher
        self.route_manager = route_manager
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.domestic_dns_list = domestic_dns_list or ["178.22.122.100", "8.8.8.8"]
        self.tunnel_dns_list = tunnel_dns_list or ["1.1.1.1", "8.8.8.8"]
        self.event_callback = event_callback

        self.corporate_dns_list: List[str] = []
        self.corporate_domains: List[str] = ["mmid.ir"]

        # Fast DoH Connection Pools - Using Direct Public IPs to Prevent DNS Deadlock
        self.google_doh = DoHConnectionPool(host="8.8.8.8", port=443)
        self.cf_doh = DoHConnectionPool(host="1.1.1.1", port=443)
        self.cf2_doh = DoHConnectionPool(host="1.0.0.1", port=443)

        # In-Memory DNS Cache: (domain, qtype) -> (expiry_time, dns.message.Message)
        self._cache: Dict[Tuple[str, int], Tuple[float, dns.message.Message]] = {}
        self._cache_lock = threading.Lock()

        self._running = False
        self._socket: Optional[socket.socket] = None
        self._server_thread: Optional[threading.Thread] = None
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=30)
        self._upstream_pool = concurrent.futures.ThreadPoolExecutor(max_workers=30)
        self.stats = {
            "queries_total": 0,
            "queries_bypassed": 0,
            "queries_tunneled": 0,
            "routes_injected": 0
        }
        self.stats_lock = threading.Lock()

    def set_corporate_dns(self, servers: List[str], domains: Optional[List[str]] = None):
        """Register corporate DNS servers (e.g. 172.17.0.10) for internal company resolution."""
        valid_servers = []
        for s in servers:
            s_clean = s.strip()
            if not s_clean:
                continue
            try:
                ipaddress.ip_address(s_clean)
                if s_clean not in valid_servers:
                    valid_servers.append(s_clean)
            except ValueError:
                # If a domain was passed in servers by mistake, register as corporate domain
                d_clean = s_clean.lower().lstrip(".")
                if d_clean and d_clean not in self.corporate_domains:
                    self.corporate_domains.append(d_clean)
        self.corporate_dns_list = valid_servers
        if domains:
            for d in domains:
                clean = d.lower().strip().lstrip(".")
                if clean and clean not in self.corporate_domains:
                    self.corporate_domains.append(clean)
        logger.info(f"Registered corporate DNS servers: {self.corporate_dns_list} for domains: {self.corporate_domains}")

    def clear_corporate_dns(self):
        """Clear registered corporate DNS servers on tunnel disconnect."""
        self.corporate_dns_list = []
        logger.info("Cleared corporate DNS servers.")

    def clear_cache(self):
        """Clear in-memory DNS cache to apply rule updates immediately."""
        with self._cache_lock:
            self._cache.clear()
        logger.info("DNS Proxy in-memory cache cleared.")

    def start(self):
        """Start the DNS proxy listener thread."""
        if self._running:
            return

        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except Exception:
            pass
        # Windows UDP Winsock fix: disable WSAECONNRESET on ICMP Port Unreachable
        SIO_UDP_CONNRESET = 0x9800000C
        try:
            self._socket.ioctl(SIO_UDP_CONNRESET, False)
        except Exception:
            pass

        try:
            self._socket.bind((self.listen_host, self.listen_port))
        except Exception as e:
            logger.error(f"Failed to bind to {self.listen_host}:{self.listen_port}: {e}")
            raise e

        self._running = True
        self._server_thread = threading.Thread(target=self._listen_loop, daemon=True, name="DNSProxyThread")
        self._server_thread.start()
        logger.info(f"DNS Proxy listening on {self.listen_host}:{self.listen_port}")

    def stop(self):
        """Stop the DNS proxy server."""
        self._running = False
        if self._socket:
            try:
                self._socket.close()
            except Exception:
                pass
            self._socket = None

        if self._server_thread and self._server_thread.is_alive():
            self._server_thread.join(timeout=1.0)
        self._pool.shutdown(wait=False)
        self._upstream_pool.shutdown(wait=False)
        logger.info("DNS Proxy stopped")

    def _listen_loop(self):
        while self._running:
            try:
                data, addr = self._socket.recvfrom(4096)
                if not data:
                    continue
                # Dispatch query to thread pool for non-blocking concurrency
                self._pool.submit(self._handle_query, data, addr)
            except ConnectionResetError:
                # Windows WSAECONNRESET 10054: Client closed ephemeral port, keep listening!
                continue
            except (OSError, socket.error):
                if not self._running:
                    break
                continue
            except Exception as e:
                if self._running:
                    logger.debug(f"Error in recvfrom: {e}")

    def _resolve_via_doh(self, wire_data: bytes) -> Optional[dns.message.Message]:
        """Resolves wire DNS query using DoH over port 443 via direct IPs."""
        for pool in (self.google_doh, self.cf_doh, self.cf2_doh):
            raw_ans = pool.query(wire_data)
            if raw_ans:
                try:
                    return dns.message.from_wire(raw_ans)
                except Exception:
                    pass
        return None

    def _resolve_single_udp(self, query_msg: dns.message.Message, server: str, timeout: float = 0.6) -> Optional[dns.message.Message]:
        try:
            resp = dns.query.udp(query_msg, server, timeout=timeout)
            if resp and (len(resp.answer) > 0 or resp.rcode() == dns.rcode.NOERROR):
                return resp
        except Exception:
            pass
        return None

    def _resolve_via_udp_fallback(self, query_msg: dns.message.Message, servers: List[str], timeout: float = 0.6) -> Optional[dns.message.Message]:
        """Fast concurrent UDP resolution across multiple fallback servers without blocking on slow servers."""
        if not servers:
            return None
        valid_servers = []
        for s in servers:
            s_clean = s.strip()
            try:
                ipaddress.ip_address(s_clean)
                valid_servers.append(s_clean)
            except ValueError:
                pass
        if not valid_servers:
            return None
        if len(valid_servers) == 1:
            return self._resolve_single_udp(query_msg, valid_servers[0], timeout)

        # Submit queries concurrently to persistent upstream worker pool
        futures = {self._upstream_pool.submit(self._resolve_single_udp, query_msg, s, timeout): s for s in valid_servers}
        first_valid = None

        # Return as soon as ANY server responds with a valid answer!
        done, not_done = concurrent.futures.wait(futures.keys(), timeout=timeout, return_when=concurrent.futures.FIRST_COMPLETED)
        for f in done:
            try:
                res = f.result()
                if res and len(res.answer) > 0:
                    return res
                if res and res.rcode() == dns.rcode.NOERROR and not first_valid:
                    first_valid = res
            except Exception:
                pass

        # If fastest server had empty answers, check others as they complete without waiting for timeouts
        for f in concurrent.futures.as_completed(futures.keys(), timeout=max(0.1, timeout - 0.2)):
            try:
                res = f.result()
                if res and len(res.answer) > 0:
                    return res
                if res and res.rcode() == dns.rcode.NOERROR and not first_valid:
                    first_valid = res
            except Exception:
                pass

        return first_valid

    def _handle_query(self, data: bytes, client_addr: Tuple[str, int]):
        try:
            query_msg = dns.message.from_wire(data)
        except Exception as e:
            logger.debug(f"Could not parse DNS wire message: {e}")
            return

        if not query_msg.question:
            return

        qname_obj = query_msg.question[0].name
        raw_qname = str(qname_obj).lower().rstrip('.')
        clean_qname = normalize_pattern_or_domain(raw_qname) or raw_qname
        qtype_num = query_msg.question[0].rdtype
        qtype_str = dns.rdatatype.to_text(qtype_num)

        with self.stats_lock:
            self.stats["queries_total"] += 1

        # 0. Check static hosts for instant resolution (zero network queries)
        if clean_qname in STATIC_HOSTS and qtype_num == dns.rdatatype.A:
            resp = dns.message.make_response(query_msg)
            rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, STATIC_HOSTS[clean_qname])
            rrset = dns.rrset.from_rdata(qname_obj, 3600, rdata)
            resp.answer.append(rrset)
            self._send_response(resp, client_addr)
            return

        # Check DoH Canary domain (forces Firefox/Chromium to use system DNS)
        if clean_qname in CANARY_DOMAINS:
            response = dns.message.make_response(query_msg)
            response.set_rcode(dns.rcode.NXDOMAIN)
            self._send_response(response, client_addr)
            return

        # Check in-memory cache for instant response (0.001 ms)
        cache_key = (clean_qname, qtype_num)
        with self._cache_lock:
            if cache_key in self._cache:
                exp, cached_resp = self._cache[cache_key]
                if time.time() < exp:
                    cached_resp.id = query_msg.id
                    # Maintain bypass host routes in Windows routing table BEFORE returning cached response
                    is_bp, _ = self.matcher.matches_domain(clean_qname)
                    if is_bp:
                        needed_ips = []
                        for rrset in cached_resp.answer:
                            if rrset.rdtype == dns.rdatatype.A:
                                for item in rrset:
                                    if item.address not in self.route_manager.active_routes:
                                        needed_ips.append(item.address)
                        if needed_ips:
                            self.route_manager.add_bypass_hosts(needed_ips, domain=clean_qname)
                    self._send_response(cached_resp, client_addr)
                    return
                else:
                    del self._cache[cache_key]

        # Answer empty NOERROR to ALL AAAA (IPv6) queries!
        # The WireGuard interface only has an IPv4 address. Returning IPv6 addresses
        # forces browsers (Chrome/Firefox/Edge) to attempt IPv6 connections that hang
        # for a 3-5 second TCP timeout before falling back to IPv4 (Happy Eyeballs RFC 6555)!
        if qtype_num == dns.rdatatype.AAAA:
            resp = dns.message.make_response(query_msg)
            resp.set_rcode(dns.rcode.NOERROR)
            self._send_response(resp, client_addr)
            return

        # Check if domain is a corporate intranet domain (e.g. *.mmid.ir)
        is_corporate_domain = False
        if self.corporate_dns_list:
            for c_dom in self.corporate_domains:
                if clean_qname == c_dom or clean_qname.endswith("." + c_dom):
                    is_corporate_domain = True
                    break

        upstream_used = "Tunnel DNS"
        if is_corporate_domain:
            # Query corporate internal DNS directly (e.g. 172.17.0.10)
            response_msg = self._resolve_via_udp_fallback(query_msg, self.corporate_dns_list, timeout=1.0)
            is_bypass = False
            matched_rule = None
            upstream_used = f"Corporate DNS ({self.corporate_dns_list[0]})"
        else:
            # Check wildcard matching for bypass mode (*.ir, *.digikala.com, etc.)
            is_bypass, matched_rule = self.matcher.matches_domain(clean_qname)

            if is_bypass:
                # Query domestic DNS directly via physical gateway (5-15ms)
                response_msg = self._resolve_via_udp_fallback(query_msg, self.domestic_dns_list, timeout=0.8)
                upstream_used = f"Domestic DNS ({self.domestic_dns_list[0]})"
            else:
                # Query tunnel DNS directly through WireGuard (150-180ms)
                response_msg = self._resolve_via_udp_fallback(query_msg, self.tunnel_dns_list, timeout=1.0)
                upstream_used = f"Tunnel DNS ({self.tunnel_dns_list[0]})"

            # Fallback: If UDP failed or returned SERVFAIL, try DoH over port 443
            # NEVER fallback to corporate DNS here because corporate DNS intentionally poisons YouTube and blocked domains!
            if not response_msg or response_msg.rcode() == dns.rcode.SERVFAIL:
                doh_resp = self._resolve_via_doh(data)
                if doh_resp:
                    response_msg = doh_resp
                    upstream_used = "DoH (Port 443)"

        if response_msg:
            response_msg.id = query_msg.id

            # Save in cache (min 30s, max 300s TTL)
            ttl = 60
            for rrset in response_msg.answer:
                if rrset.ttl:
                    ttl = max(30, min(rrset.ttl, 300))
                    break
            with self._cache_lock:
                self._cache[cache_key] = (time.time() + ttl, response_msg)

            # If this is a bypass domain, extract all IPv4 addresses and inject host routes FIRST!
            # CRITICAL: We must inject the kernel routes BEFORE returning the DNS response to the browser.
            # Otherwise, the browser immediately sends TCP SYN within 0.1ms, racing ahead of route addition
            # and leaking the initial connection to the VPN tunnel (causing connection failures on first load).
            resolved_ips = []
            if is_bypass:
                for rrset in response_msg.answer:
                    if rrset.rdtype == dns.rdatatype.A:
                        for item in rrset:
                            resolved_ips.append(item.address)

                if resolved_ips:
                    newly_added = self.route_manager.add_bypass_hosts(resolved_ips, domain=clean_qname)
                    if newly_added:
                        with self.stats_lock:
                            self.stats["routes_injected"] += len(newly_added)

                with self.stats_lock:
                    self.stats["queries_bypassed"] += 1
            else:
                with self.stats_lock:
                    self.stats["queries_tunneled"] += 1

            # Send DNS response to browser ONLY AFTER routes are active in kernel!
            self._send_response(response_msg, client_addr)

            # Log event
            if self.event_callback:
                self.event_callback({
                    "timestamp": time.strftime("%H:%M:%S"),
                    "domain": clean_qname,
                    "type": qtype_str,
                    "is_bypass": is_bypass,
                    "matched_rule": matched_rule if is_bypass else None,
                    "ips": resolved_ips,
                    "upstream": upstream_used
                })
        else:
            logger.warning(f"Could not resolve {clean_qname} ({qtype_str})")

            fail_msg = dns.message.make_response(query_msg)
            fail_msg.set_rcode(dns.rcode.SERVFAIL)
            self._send_response(fail_msg, client_addr)

    def _send_response(self, response_msg: dns.message.Message, client_addr: Tuple[str, int]):
        if self._socket and self._running:
            try:
                wire = response_msg.to_wire()
                self._socket.sendto(wire, client_addr)
            except Exception as e:
                logger.debug(f"Failed sending DNS response: {e}")
