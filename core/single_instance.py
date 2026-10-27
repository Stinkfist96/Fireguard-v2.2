"""
Single-Instance Application Enforcer for FireGuard VPN.
Ensures only one instance of FireGuard runs at a time. If a secondary instance
is launched (e.g. from the desktop shortcut while FireGuard is running in the tray),
it signals the primary instance to restore and show its window, then exits immediately.
"""

import logging
import socket
import threading

logger = logging.getLogger("SingleInstance")
IPC_PORT = 53069


class SingleInstanceManager:
    def __init__(self, port: int = IPC_PORT):
        self.port = port
        self.server_sock = None
        self._running = False

    def is_already_running(self, files: list = None) -> bool:
        """Attempts to contact an existing instance. If files provided, sends IMPORT request, else SHOW. Returns True if found."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect(("127.0.0.1", self.port))
            if files:
                msg = "IMPORT " + "\n".join(str(f) for f in files) + "\n"
                s.sendall(msg.encode("utf-8"))
            else:
                s.sendall(b"SHOW\n")
            try:
                ack = s.recv(16)
            except Exception:
                ack = b""
            s.close()
            return b"ACK" in ack
        except Exception:
            return False

    def start_server(self, on_show_callback, on_import_callback=None):
        """Binds the IPC port and listens for 'SHOW' and 'IMPORT' signals from secondary launches."""
        try:
            self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_sock.bind(("127.0.0.1", self.port))
            self.server_sock.listen(5)
            self._running = True

            def listen_loop():
                while self._running:
                    try:
                        conn, _ = self.server_sock.accept()
                        data = conn.recv(65536)
                        if data:
                            text = data.decode("utf-8", errors="replace").strip()
                            if text.startswith("IMPORT "):
                                payload = text[7:].strip()
                                paths = [p for p in payload.split("\n") if p.strip()]
                                logger.info(f"Received IMPORT request with {len(paths)} file(s).")
                                try:
                                    conn.sendall(b"ACK\n")
                                except Exception:
                                    pass
                                if on_import_callback and paths:
                                    on_import_callback(paths)
                                else:
                                    on_show_callback()
                            elif "SHOW" in text:
                                logger.info("Received SHOW request from secondary launch.")
                                try:
                                    conn.sendall(b"ACK\n")
                                except Exception:
                                    pass
                                on_show_callback()
                        conn.close()
                    except Exception:
                        break

            threading.Thread(target=listen_loop, daemon=True).start()
            logger.info(f"Single-instance IPC server listening on 127.0.0.1:{self.port}")
        except Exception as e:
            logger.warning(f"Could not bind single-instance IPC port {self.port}: {e}")

    def stop(self):
        self._running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
