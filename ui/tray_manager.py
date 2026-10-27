"""
System Tray Manager for FireGuard VPN
Provides seamless background operation, minimizing to tray on close,
dynamic tunnel toggling from the tray menu, instant window restore,
and dynamic active shield badge on tray icon when tunnels are active.
"""

import logging
import os
import sys
import threading
from typing import TYPE_CHECKING, List
from PIL import Image
import pystray

if TYPE_CHECKING:
    from ui.app import WireGuardApp

logger = logging.getLogger("TrayManager")


class TrayManager:
    def __init__(self, app: "WireGuardApp"):
        self.app = app
        self.icon: pystray.Icon = None
        self._is_running = False
        self._first_minimize_notified = False

        self._load_icon_images()

    def _load_icon_images(self):
        if hasattr(sys, "_MEIPASS"):
            assets_dir = os.path.join(sys._MEIPASS, "ui", "assets")
        else:
            assets_dir = os.path.join(os.path.dirname(__file__), "assets")
        normal_path = os.path.join(assets_dir, "tray_normal.png")
        active_path = os.path.join(assets_dir, "tray_active.png")

        try:
            self.img_normal = Image.open(normal_path).convert("RGBA")
        except Exception as e:
            logger.error(f"Failed to load normal tray icon: {e}")
            self.img_normal = Image.new("RGBA", (64, 64), color=(180, 20, 20, 255))

        try:
            self.img_active = Image.open(active_path).convert("RGBA")
        except Exception as e:
            logger.error(f"Failed to load active tray icon: {e}")
            self.img_active = self.img_normal

    def start(self):
        """Starts the detached system tray icon thread."""
        if self._is_running:
            return

        menu = pystray.Menu(lambda: self._build_menu_items())
        tooltip = self._get_tooltip_text()
        initial_img = self.img_active if len(self.app.active_tunnels) > 0 else self.img_normal

        self.icon = pystray.Icon(
            name="FireGuard",
            icon=initial_img,
            title=tooltip,
            menu=menu
        )

        try:
            self.icon.run_detached()
            self._is_running = True
            logger.info("System tray icon started.")
        except Exception as e:
            logger.error(f"Failed to start system tray icon: {e}", exc_info=True)

    def stop(self):
        """Stops the system tray icon."""
        if self.icon and self._is_running:
            try:
                self.icon.stop()
            except Exception:
                pass
            self._is_running = False

    def update(self):
        """Refreshes the tray icon image badge, tooltip, and menu status."""
        if self.icon and self._is_running:
            try:
                target_img = self.img_active if len(self.app.active_tunnels) > 0 else self.img_normal
                if self.icon.icon != target_img:
                    self.icon.icon = target_img
                self.icon.title = self._get_tooltip_text()
                self.icon.update_menu()
            except Exception:
                pass

    def notify(self, title: str, message: str):
        """Shows a Windows notification balloon from the tray icon."""
        if self.icon and self._is_running:
            try:
                self.icon.notify(message, title)
            except Exception:
                pass

    def on_window_minimized_to_tray(self):
        """Called when user clicks X (minimize to tray)."""
        if not self._first_minimize_notified:
            self._first_minimize_notified = True
            active_count = len(self.app.active_tunnels)
            status = f"{active_count} tunnel(s) active" if active_count > 0 else "inactive"
            self.notify("FireGuard Running in Background", f"VPN is {status}. Click the tray icon to restore window.")

    def _get_tooltip_text(self) -> str:
        count = len(self.app.active_tunnels)
        if count == 0:
            return "FireGuard VPN - Inactive"
        elif count == 1:
            t = list(self.app.active_tunnels)[0]
            return f"FireGuard VPN - Active: {t}"
        else:
            t_str = ", ".join(sorted(self.app.active_tunnels))
            return f"FireGuard VPN - Active ({count}): {t_str}"

    def _build_menu_items(self) -> List[pystray.MenuItem]:
        items = []

        # 1. Primary Action: Open FireGuard (bold / default double-click)
        items.append(pystray.MenuItem("Open FireGuard", self._on_open_clicked, default=True))
        items.append(pystray.Menu.SEPARATOR)

        # 2. Status Indicator Header
        count = len(self.app.active_tunnels)
        if count == 0:
            status_text = "● Status: Disconnected"
        else:
            status_text = f"● Status: Connected ({count})"
        items.append(pystray.MenuItem(status_text, None, enabled=False))

        # 3. Quick Tunnels List
        profiles = self.app.config_mgr.list_profiles()
        if profiles:
            items.append(pystray.Menu.SEPARATOR)
            for p in profiles:
                is_active = p in self.app.active_tunnels
                prefix = "✓ " if is_active else "   "
                label = f"{prefix}{p}"

                def make_handler(target_p=p, currently_active=is_active):
                    def handler(icon, item):
                        self.app.after(0, lambda: self._toggle_profile_from_tray(target_p, currently_active))
                    return handler

                items.append(pystray.MenuItem(label, make_handler(p, is_active)))

        # 4. Exit FireGuard
        items.append(pystray.Menu.SEPARATOR)
        items.append(pystray.MenuItem("Exit FireGuard", self._on_exit_clicked))

        return items

    def _on_open_clicked(self, icon=None, item=None):
        self.app.after(0, self.app.show_window)

    def _on_exit_clicked(self, icon=None, item=None):
        self.app.after(0, self.app.exit_app)

    def _toggle_profile_from_tray(self, profile_name: str, currently_active: bool):
        if currently_active:
            self.app.disconnect_tunnel(profile_name)
        else:
            config_text = self.app.config_mgr.get_profile_content(profile_name)
            if config_text:
                def worker():
                    self.app.connect_tunnel(profile_name, config_text)
                    self.app.after(0, self.update)
                threading.Thread(target=worker, daemon=True).start()
        self.update()
