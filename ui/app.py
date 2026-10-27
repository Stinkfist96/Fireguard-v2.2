"""
Main Application Window: WireGuard Windows Split Tunnel
Provides sleek modern interface for WireGuard tunnel management with wildcard domain bypass (*.ir).
"""

import collections
import json
import logging
import os
import ctypes
from ctypes import wintypes
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox
from typing import Dict, List, Optional, Set, Tuple
import customtkinter as ctk
from PIL import Image, ImageTk

from core.elevation import is_admin, relaunch_as_admin
from core.config_manager import ConfigManager
from core.dns_proxy import DNSProxy
from core.route_manager import RouteManager
from core.wildcard_matcher import WildcardMatcher
from core.wireguard_service import WireGuardService
from core.autostart import enable_autostart, is_autostart_enabled
from core.single_instance import SingleInstanceManager
from ui.tabs.logs_tab import LogsTab
from ui.tabs.routes_tab import RoutesTab
from ui.tabs.split_tunnel_tab import SplitTunnelTab
from ui.tabs.test_tab import TestTab
from ui.tabs.tunnel_tab import TunnelTab
from ui.theme import Theme
from ui.tray_manager import TrayManager

logger = logging.getLogger("App")


class ThemeToggleButton(ctk.CTkButton):
    """Minimal theme toggle button without background hover shadow/circle.
    Smoothly transitions icon to orange on hover."""

    def __init__(self, master, normal_image: Optional[ctk.CTkImage], hover_image: Optional[ctk.CTkImage], **kwargs):
        self._normal_image = normal_image
        self._hover_image = hover_image
        super().__init__(
            master,
            image=normal_image,
            text="",
            hover=False,
            fg_color="transparent",
            hover_color=None,
            border_width=0,
            cursor="hand2",
            **kwargs
        )

    def _on_enter(self, event=None):
        super()._on_enter(event)
        if self._hover_image:
            self.configure(image=self._hover_image)

    def _on_leave(self, event=None):
        super()._on_leave(event)
        if self._normal_image:
            self.configure(image=self._normal_image)

    def _on_release(self, event=None):
        if self._mouse_inside and self._state != "disabled":
            if self._command is not None:
                self._command()


class DropManager:
    """Robust Windows Drag-and-Drop handler using native Win32 WM_DROPFILES with UIPI bypass.
    Handles User Interface Privilege Isolation (UIPI) when running elevated:
    1. Revokes OLE drop targets via ole32.RevokeDragDrop so Windows Explorer renders the '+' copy cursor.
    2. Calls ChangeWindowMessageFilter process-wide for WM_DROPFILES, WM_COPYGLOBALDATA, WM_COPYDATA.
    3. Calls ChangeWindowMessageFilterEx per-HWND on all top-level and child windows.
    4. Recursively hooks every descendant Win32 HWND via user32.EnumChildWindows and Tk widget tree.
    5. Dispatches drops through a thread-safe deque to prevent GIL/Tkinter conflicts.
    """

    def __init__(self, app_window, on_files_dropped):
        self.app = app_window
        self.on_files_dropped = on_files_dropped
        self.hooks = {}  # hwnd -> (old_wndproc, cb)
        self._wndproc_cbs = []  # Keep references to ctypes callbacks to prevent GC
        self._pending_drops = collections.deque()
        self._last_drop_time = 0.0
        self._last_drop_files: List[str] = []
        self._hook_scheduled = False

        if not sys.platform.startswith("win"):
            return

        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            shell32 = ctypes.windll.shell32
            ole32 = ctypes.windll.ole32

            self.user32 = user32
            self.shell32 = shell32
            self.ole32 = ole32

            self.WM_DROPFILES = 0x0233
            self.WM_COPYGLOBALDATA = 0x0049
            self.WM_COPYDATA = 0x004A
            self.GWLP_WNDPROC = -4
            self.MSGFLT_ADD = 1
            self.MSGFLT_ALLOW = 1
            self.LRESULT = ctypes.c_int64
            self.WNDPROC = ctypes.WINFUNCTYPE(self.LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
            self.WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

            # Define exact argument and return types for 64-bit Windows compatibility
            user32.ChangeWindowMessageFilter.argtypes = [wintypes.UINT, wintypes.DWORD]
            user32.ChangeWindowMessageFilter.restype = wintypes.BOOL

            user32.ChangeWindowMessageFilterEx.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.DWORD, ctypes.c_void_p]
            user32.ChangeWindowMessageFilterEx.restype = wintypes.BOOL

            user32.GetWindowLongPtrW.restype = ctypes.c_void_p
            user32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]

            user32.SetWindowLongPtrW.restype = ctypes.c_void_p
            user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, self.WNDPROC]

            user32.CallWindowProcW.restype = self.LRESULT
            user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

            user32.EnumChildWindows.argtypes = [wintypes.HWND, self.WNDENUMPROC, wintypes.LPARAM]
            user32.EnumChildWindows.restype = wintypes.BOOL

            ole32.RevokeDragDrop.argtypes = [wintypes.HWND]
            ole32.RevokeDragDrop.restype = ctypes.c_long

            shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
            shell32.DragAcceptFiles.restype = None

            shell32.DragQueryFileW.restype = wintypes.UINT
            shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]

            shell32.DragQueryPoint.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.POINT)]
            shell32.DragFinish.argtypes = [ctypes.c_void_p]

            # 1. Process-wide UIPI bypass filters for drag and drop
            for msg_id in (self.WM_DROPFILES, self.WM_COPYGLOBALDATA, self.WM_COPYDATA):
                try:
                    user32.ChangeWindowMessageFilter(msg_id, self.MSGFLT_ADD)
                except Exception as ex:
                    logger.debug(f"ChangeWindowMessageFilter({hex(msg_id)}) error: {ex}")

            # 2. Start safe queue polling on Tkinter thread
            self._poll_queue()

        except Exception as e:
            logger.error(f"DropManager initialization error: {e}", exc_info=True)

    def _poll_queue(self):
        while self._pending_drops:
            files, x, y = self._pending_drops.popleft()
            self._dispatch_drop(files, x, y)
        try:
            self.app.after(50, self._poll_queue)
        except Exception:
            pass

    def _dispatch_drop(self, files: List[str], x: int, y: int):
        now = time.time()
        # Debounce: avoid double-triggering within 0.5s for same files
        if files == self._last_drop_files and (now - self._last_drop_time) < 0.5:
            return
        self._last_drop_files = list(files)
        self._last_drop_time = now
        logger.info(f"DropManager received {len(files)} file(s): {files}")
        try:
            self.on_files_dropped(files, x, y)
        except Exception as e:
            logger.error(f"Error handling dropped files: {e}", exc_info=True)

    def hook_hwnd(self, hwnd: int):
        if not hwnd or hwnd in self.hooks:
            return
        try:
            import ctypes
            from ctypes import wintypes
            user32 = self.user32
            shell32 = self.shell32
            ole32 = self.ole32

            # Revoke any OLE drop target so Windows falls back to standard WM_DROPFILES shell drops
            # This prevents UIPI RPC_E_ACCESS_DENIED blocking and restores the '+' copy cursor
            try:
                ole32.RevokeDragDrop(hwnd)
            except Exception:
                pass

            # Register HWND to accept dropped files from Windows Explorer
            shell32.DragAcceptFiles(hwnd, True)

            # Bypass Windows UIPI message blocking when running as Administrator
            for msg_id in (self.WM_DROPFILES, self.WM_COPYGLOBALDATA, self.WM_COPYDATA):
                try:
                    user32.ChangeWindowMessageFilterEx(hwnd, msg_id, self.MSGFLT_ALLOW, None)
                except Exception:
                    pass

            old_proc = user32.GetWindowLongPtrW(hwnd, self.GWLP_WNDPROC)
            if not old_proc:
                return

            def _wndproc_handler(h, msg, wparam, lparam):
                if msg == self.WM_DROPFILES:
                    hdrop = wparam
                    try:
                        pt = wintypes.POINT()
                        shell32.DragQueryPoint(hdrop, ctypes.byref(pt))
                        count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                        files = []
                        for i in range(count):
                            length = shell32.DragQueryFileW(hdrop, i, None, 0)
                            buf = ctypes.create_unicode_buffer(length + 1)
                            shell32.DragQueryFileW(hdrop, i, buf, length + 1)
                            if buf.value:
                                files.append(buf.value)
                        shell32.DragFinish(hdrop)
                        if files:
                            # Safely enqueue without calling Tkinter C APIs directly from wndproc
                            self._pending_drops.append((files, pt.x, pt.y))
                    except Exception as e:
                        logger.debug(f"WM_DROPFILES error: {e}")
                    return 0

                return user32.CallWindowProcW(old_proc, h, msg, wparam, lparam)

            cb = self.WNDPROC(_wndproc_handler)
            self._wndproc_cbs.append(cb)
            user32.SetWindowLongPtrW(hwnd, self.GWLP_WNDPROC, cb)
            self.hooks[hwnd] = (old_proc, cb)
        except Exception as e:
            logger.debug(f"Could not hook HWND {hwnd}: {e}")

    def hook_widget_tree(self, widget):
        if not widget:
            return
        # Hook any internal CustomTkinter subwidgets (canvases, frames, scrollbars)
        for attr in ("_parent_frame", "_parent_canvas", "_canvas"):
            sub = getattr(widget, attr, None)
            if sub is not None:
                try:
                    self.hook_hwnd(sub.winfo_id())
                except Exception:
                    pass
        try:
            self.hook_hwnd(widget.winfo_id())
        except Exception:
            pass
        try:
            for child in widget.winfo_children():
                self.hook_widget_tree(child)
        except Exception:
            pass

    def hook_all(self):
        """Debounced: schedules hook traversal at most once to prevent UI stutter."""
        if not sys.platform.startswith("win"):
            return
        if getattr(self, "_hook_scheduled", False):
            return
        self._hook_scheduled = True
        try:
            self.app.after(100, self._do_hook_all)
        except Exception:
            self._hook_scheduled = False

    def _do_hook_all(self):
        self._hook_scheduled = False
        try:
            top_hwnds = []
            try:
                hwnd_str = self.app.wm_frame()
                if hwnd_str:
                    top_hwnds.append(int(hwnd_str, 16))
            except Exception:
                pass
            try:
                top_hwnds.append(self.app.winfo_id())
            except Exception:
                pass

            for th in top_hwnds:
                self.hook_hwnd(th)

                def _enum_child(child_hwnd, lparam):
                    self.hook_hwnd(child_hwnd)
                    return True

                ecb = self.WNDENUMPROC(_enum_child)
                self.user32.EnumChildWindows(th, ecb, 0)

            self.hook_widget_tree(self.app)
        except Exception as e:
            logger.debug(f"hook_all error: {e}")

    def hook_tree(self, widget):
        """Backwards-compatible alias for hook_widget_tree."""
        self.hook_widget_tree(widget)

    def cleanup(self):
        try:
            import ctypes
            from ctypes import wintypes
            user32 = self.user32
            user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            for hwnd, (old_proc, _) in list(self.hooks.items()):
                try:
                    user32.SetWindowLongPtrW(hwnd, self.GWLP_WNDPROC, old_proc)
                except Exception:
                    pass
            self.hooks.clear()
            self._wndproc_cbs.clear()
        except Exception:
            pass


class WireGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self._is_exiting = False

        # Initialize Config Manager first to load persisted geometry and settings
        self.config_mgr = ConfigManager()

        # Window Configuration
        self.title("FireGuard (It's WireGuard but it's good. Brought to you by StinkfisT)")

        # Restore saved window size & position
        w = self.config_mgr.data.get("window_width", 760)
        h = self.config_mgr.data.get("window_height", 520)
        try:
            w = int(w)
        except Exception:
            w = 760
        try:
            h = int(h)
        except Exception:
            h = 520
        # Prevent runaway DPI inflation by enforcing sane logical bounds
        w = max(450, min(w, 1200))
        h = max(350, min(h, 850))
        pos_x = self.config_mgr.data.get("window_pos_x")
        pos_y = self.config_mgr.data.get("window_pos_y")

        if pos_x is not None and pos_y is not None:
            try:
                pos_x = int(pos_x)
                pos_y = int(pos_y)
                screen_w = self.winfo_screenwidth()
                screen_h = self.winfo_screenheight()
                if 0 <= pos_x < screen_w - 100 and 0 <= pos_y < screen_h - 100:
                    self.geometry(f"{w}x{h}+{pos_x}+{pos_y}")
                else:
                    self.geometry(f"{w}x{h}")
            except Exception:
                self.geometry(f"{w}x{h}")
        else:
            self.geometry(f"{w}x{h}")

        self.minsize(450, 350)

        # Set appearance mode according to saved dark_mode setting
        is_dark = bool(self.config_mgr.data.get("dark_mode", False))
        ctk.set_appearance_mode("Dark" if is_dark else "Light")
        ctk.set_default_color_theme("blue")

        # Load minimal sun/moon icons for top-right theme toggle
        self._init_theme_icons()

        # Setup multi-resolution crisp FireGuard icons for window and taskbar
        self._init_app_icons()
        self._update_app_icon()

        # Configure root window background
        self.configure(fg_color=Theme.WINDOW_BG)

        # Debounced geometry save timer
        self._save_timer = None
        self.bind("<Configure>", self._on_configure_debounce)

        # Initialize Core Services
        self.matcher = WildcardMatcher(self.config_mgr.get_bypass_rules())
        self.route_manager = RouteManager()
        self.wg_service = WireGuardService()
        self.dns_proxy: DNSProxy = None

        # Multi-tunnel management: tracks all currently active tunnel interfaces
        self.active_tunnels: set[str] = self.wg_service.get_active_interfaces()
        self.tunnel_endpoint_routes: Dict[str, List[str]] = {}
        self.tunnel_corp_dns: Dict[str, List[str]] = {}
        self._poll_running = False

        # Build UI layout (tabs right under title bar, exactly like WireGuard)
        self._build_tab_view()

        # Handle close button: minimize to tray instead of exiting (matching WireGuard)
        self.protocol("WM_DELETE_WINDOW", self._on_window_close_clicked)

        # Initialize and start System Tray icon
        self.tray_manager = TrayManager(self)
        self.tray_manager.start()

        # Single instance IPC: listen for signals from secondary launches to restore window or import files
        self.single_instance = SingleInstanceManager()
        self.single_instance.start_server(
            on_show_callback=lambda: self.after(0, self.show_window),
            on_import_callback=lambda paths: self.after(0, lambda: self._on_files_dropped(paths, 0, 0))
        )

        # Enable native Win32 Drag-and-Drop for adding .conf profiles
        self.drop_manager = DropManager(self, self._on_files_dropped)
        self.after(100, self.drop_manager.hook_all)
        self.after(500, self.drop_manager.hook_all)
        self.after(1500, self.drop_manager.hook_all)
        def _on_root_map(e):
            if e.widget == self:
                self.drop_manager.hook_all()
        self.bind("<Map>", _on_root_map, add=True)
        self.bind("<FocusIn>", lambda e: self.sync_active_tunnels() if e.widget == self else None, add=True)

        # Log system info
        self.log_event("Init", "FireGuard Split Tunnel Client started.")
        if self.wg_service.is_installed():
            self.log_event("Init", f"WireGuard binary ready: {self.wg_service.wireguard_exe}")

        # Enforce Launch on Startup if configured
        if self.config_mgr.data.get("launch_on_startup", True):
            try:
                enable_autostart()
            except Exception as e:
                logger.debug(f"Could not register startup: {e}")

        # Start persistent background status poller unconditionally
        self._start_status_poller()

        # Initial background gateway detection
        threading.Thread(target=self._initial_detect, daemon=True).start()

        # Reconnect saved profiles from previous session
        self.after(500, self._auto_reconnect_last_active)

        # If launched with --minimized flag (e.g. from startup), hide to tray immediately
        if "--minimized" in sys.argv:
            self.withdraw()
            self.log_event("Init", "FireGuard running in background (minimized to tray).")

    @property
    def is_connected(self) -> bool:
        return len(self.active_tunnels) > 0

    @is_connected.setter
    def is_connected(self, val: bool):
        pass

    def _initial_detect(self):
        gw, if_index, alias = self.route_manager.detect_physical_gateway()
        if gw:
            self.log_event("Network", f"Physical Gateway detected: {gw} on {alias} (ifIndex {if_index})")

    def _init_theme_icons(self):
        if hasattr(sys, "_MEIPASS"):
            assets_dir = os.path.join(sys._MEIPASS, "ui", "assets")
        else:
            assets_dir = os.path.join(os.path.dirname(__file__), "assets")
        sun_path = os.path.join(assets_dir, "icon_sun.png")
        sun_hover_path = os.path.join(assets_dir, "icon_sun_hover.png")
        moon_path = os.path.join(assets_dir, "icon_moon.png")
        moon_hover_path = os.path.join(assets_dir, "icon_moon_hover.png")
        try:
            img_sun = Image.open(sun_path)
            img_sun_hover = Image.open(sun_hover_path)
            img_moon = Image.open(moon_path)
            img_moon_hover = Image.open(moon_hover_path)
            # CTkImage automatically displays light_image in Light Mode and dark_image in Dark Mode
            self.theme_icon_normal = ctk.CTkImage(light_image=img_sun, dark_image=img_moon, size=(20, 20))
            self.theme_icon_hover = ctk.CTkImage(light_image=img_sun_hover, dark_image=img_moon_hover, size=(20, 20))
            self.theme_toggle_icon = self.theme_icon_normal
        except Exception as e:
            logger.debug(f"Could not prepare theme toggle icons: {e}")
            self.theme_icon_normal = None
            self.theme_icon_hover = None
            self.theme_toggle_icon = None

    def _init_app_icons(self):
        if hasattr(sys, "_MEIPASS"):
            assets_dir = os.path.join(sys._MEIPASS, "ui", "assets")
        else:
            assets_dir = os.path.join(os.path.dirname(__file__), "assets")
        self._ico_normal_path = os.path.join(assets_dir, "fireguard_normal.ico")
        self._ico_active_path = os.path.join(assets_dir, "fireguard_active.ico")

        try:
            png_normal_path = os.path.join(assets_dir, "fireguard_v2.png")
            png_active_path = os.path.join(assets_dir, "fireguard_active.png")

            img_n = Image.open(png_normal_path).convert("RGBA")
            img_a = Image.open(png_active_path).convert("RGBA")

            sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
            self._photos_normal = [ImageTk.PhotoImage(img_n.resize((s, s), Image.Resampling.LANCZOS)) for s in sizes]
            self._photos_active = [ImageTk.PhotoImage(img_a.resize((s, s), Image.Resampling.LANCZOS)) for s in sizes]
        except Exception as e:
            logger.debug(f"Could not prepare multi-resolution icons: {e}")
            self._photos_normal = []
            self._photos_active = []

    def _apply_native_window_icons(self, ico_path: str):
        """Applies high-DPI native icons directly to the top-level window HWND via Win32 API.
        This completely eliminates taskbar icon blurriness on 125%, 150%, and high-DPI displays."""
        if not os.path.exists(ico_path):
            return
        try:
            import ctypes
            user32 = ctypes.windll.user32

            # Retrieve exact system metric icon sizes for current DPI scale
            cx_icon = user32.GetSystemMetrics(11)    # SM_CXICON (e.g. 40 at 125% DPI, 48 at 150%)
            cy_icon = user32.GetSystemMetrics(12)    # SM_CYICON
            cx_smicon = user32.GetSystemMetrics(49)  # SM_CXSMICON (e.g. 20 at 125% DPI, 24 at 150%)
            cy_smicon = user32.GetSystemMetrics(50)  # SM_CYSMICON

            LR_LOADFROMFILE = 0x0010
            IMAGE_ICON = 1
            WM_SETICON = 0x0080
            ICON_SMALL = 0
            ICON_BIG = 1

            h_big = user32.LoadImageW(None, ico_path, IMAGE_ICON, cx_icon, cy_icon, LR_LOADFROMFILE)
            h_small = user32.LoadImageW(None, ico_path, IMAGE_ICON, cx_smicon, cy_smicon, LR_LOADFROMFILE)

            # Find the top-level OS window handle (wm_frame)
            hwnd_str = self.wm_frame()
            hwnd = int(hwnd_str, 16) if hwnd_str else self.winfo_id()

            if h_big:
                user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, h_big)
                try:
                    user32.SetClassLongPtrW(hwnd, -14, h_big) # GCLP_HICON
                except Exception:
                    pass
            if h_small:
                user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, h_small)
                try:
                    user32.SetClassLongPtrW(hwnd, -34, h_small) # GCLP_HICONSM
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"Failed setting Win32 native window icons: {e}")

    def _update_app_icon(self):
        """Updates window titlebar and taskbar icon between normal and active badged icon."""
        try:
            is_active = len(self.active_tunnels) > 0
            ico_target = self._ico_active_path if is_active else self._ico_normal_path
            photos_target = self._photos_active if is_active else self._photos_normal

            if os.path.exists(ico_target):
                self.iconbitmap(ico_target)
            if photos_target:
                self.iconphoto(True, *photos_target)

            self._apply_native_window_icons(ico_target)
        except Exception as e:
            logger.debug(f"Could not update app icon: {e}")

    def _windows_set_titlebar_color(self, color_mode: str):
        """Overrides CustomTkinter's default titlebar color setter to eliminate full-window withdraw/deiconify blink."""
        if getattr(self, "_suppress_titlebar_update", False):
            return
        if sys.platform.startswith("win"):
            val = 1 if color_mode.lower() == "dark" else 0
            try:
                import ctypes
                hwnd_str = self.wm_frame()
                hwnd = int(hwnd_str, 16) if hwnd_str else ctypes.windll.user32.GetParent(self.winfo_id())
                if not hwnd:
                    hwnd = self.winfo_id()
                DWMWA_USE_IMMERSIVE_DARK_MODE = 20
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19
                res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    ctypes.byref(ctypes.c_int(val)),
                    ctypes.sizeof(ctypes.c_int(val))
                )
                if res != 0:
                    ctypes.windll.dwmapi.DwmSetWindowAttribute(
                        hwnd,
                        DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                        ctypes.byref(ctypes.c_int(val)),
                        ctypes.sizeof(ctypes.c_int(val))
                    )
                SWP_NOMOVE = 0x0002
                SWP_NOSIZE = 0x0001
                SWP_NOZORDER = 0x0004
                SWP_FRAMECHANGED = 0x0020
                ctypes.windll.user32.SetWindowPos(
                    hwnd, 0, 0, 0, 0, 0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED
                )
            except Exception as e:
                logger.debug(f"Titlebar color update error: {e}")

    def _build_tab_view(self):
        self.tabview = ctk.CTkTabview(
            self,
            anchor="w",
            fg_color=Theme.WINDOW_BG,
            segmented_button_fg_color=Theme.TAB_BG,
            segmented_button_selected_color=Theme.TAB_SELECTED,
            segmented_button_selected_hover_color=Theme.TAB_SELECTED,
            segmented_button_unselected_color=Theme.TAB_BG,
            segmented_button_unselected_hover_color=Theme.TAB_HOVER,
            text_color=Theme.TEXT_MAIN,
            corner_radius=0,
            command=self._on_tab_changed
        )
        self.tabview.pack(fill="both", expand=True, padx=6, pady=2)

        # Minimal Dark Mode / Light Mode toggle in top right corner (aligned with tab headers)
        self.btn_theme_toggle = ThemeToggleButton(
            self.tabview,
            normal_image=self.theme_icon_normal,
            hover_image=self.theme_icon_hover,
            command=self.toggle_dark_mode,
            width=28,
            height=28
        )
        self.btn_theme_toggle.place(relx=1.0, x=-10, y=26, anchor="e")

        # Tabs matching official WireGuard with split tunneling tabs
        self.tab_tunnel = self.tabview.add("Tunnels")
        self.tab_split = self.tabview.add("Bypass")
        self.tab_routes = self.tabview.add("Active Routes")
        self.tab_test = self.tabview.add("Simulator")
        self.tab_logs = self.tabview.add("Log")

        # Tab contents
        self.tunnel_view = TunnelTab(self.tab_tunnel, self)
        self.tunnel_view.pack(fill="both", expand=True)

        self.split_view = SplitTunnelTab(self.tab_split, self)
        self.split_view.pack(fill="both", expand=True)

        self.routes_view = RoutesTab(self.tab_routes, self)
        self.routes_view.pack(fill="both", expand=True)

        self.test_view = TestTab(self.tab_test, self)
        self.test_view.pack(fill="both", expand=True)

        self.logs_view = LogsTab(self.tab_logs, self)
        self.logs_view.pack(fill="both", expand=True)

    def _on_tab_changed(self):
        try:
            curr = self.tabview.get()
            if curr == "Tunnels":
                self.sync_active_tunnels()
            elif curr == "Active Routes":
                self.routes_view.refresh_table()
        except Exception:
            pass

    def _capture_window_surface(self) -> Optional[Tuple[Image.Image, int, int, int, int]]:
        """Captures the visible client area of the window directly from memory using Win32 GDI.
        Restricted strictly to the client area to completely eliminate external frame / drop-shadow borders."""
        try:
            width = self.winfo_width()
            height = self.winfo_height()
            hwnd = self.winfo_id()
            if width <= 0 or height <= 0:
                return None

            user32 = ctypes.windll.user32
            gdi32 = ctypes.windll.gdi32

            hdc_src = user32.GetDC(hwnd)
            hdc_mem = gdi32.CreateCompatibleDC(hdc_src)
            hbm = gdi32.CreateCompatibleBitmap(hdc_src, width, height)
            old_bm = gdi32.SelectObject(hdc_mem, hbm)

            # PW_RENDERFULLCONTENT = 2: renders the window and all child controls into memory
            user32.PrintWindow(hwnd, hdc_mem, 2)

            class BITMAPINFOHEADER(ctypes.Structure):
                _fields_ = [
                    ('biSize', wintypes.DWORD),
                    ('biWidth', wintypes.LONG),
                    ('biHeight', wintypes.LONG),
                    ('biPlanes', wintypes.WORD),
                    ('biBitCount', wintypes.WORD),
                    ('biCompression', wintypes.DWORD),
                    ('biSizeImage', wintypes.DWORD),
                    ('biXPelsPerMeter', wintypes.LONG),
                    ('biYPelsPerMeter', wintypes.LONG),
                    ('biClrUsed', wintypes.DWORD),
                    ('biClrImportant', wintypes.DWORD)
                ]

            bmi = BITMAPINFOHEADER()
            bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            bmi.biWidth = width
            bmi.biHeight = -height  # top-down DIB
            bmi.biPlanes = 1
            bmi.biBitCount = 32
            bmi.biCompression = 0

            buf = ctypes.create_string_buffer(width * height * 4)
            gdi32.GetDIBits(hdc_mem, hbm, 0, height, buf, ctypes.byref(bmi), 0)

            img = Image.frombuffer('RGBA', (width, height), buf.raw, 'raw', 'BGRA', 0, 1)

            gdi32.SelectObject(hdc_mem, old_bm)
            gdi32.DeleteObject(hbm)
            gdi32.DeleteDC(hdc_mem)
            user32.ReleaseDC(hwnd, hdc_src)
            return img, self.winfo_rootx(), self.winfo_rooty(), width, height
        except Exception as e:
            logger.debug(f"Failed capturing window surface: {e}")
            return None

    def toggle_dark_mode(self):
        """Toggles between Dark Mode and Light Mode with a professional snapshot cross-fade transition.
        Confined strictly to the client area with zero external frame borders,
        and smoothly synchronizes titlebar color switching at the transition midpoint."""
        curr = bool(self.config_mgr.data.get("dark_mode", False))
        target_dark = not curr

        # If window is not mapped or too small, apply theme directly
        if not self.winfo_ismapped() or self.winfo_width() < 100 or self.winfo_height() < 100:
            self.apply_theme(target_dark)
            return

        # Prevent double-triggering while transition is running
        if getattr(self, "_transition_in_progress", False):
            return
        self._transition_in_progress = True

        overlay = None
        try:
            # 1. Capture snapshot strictly of the client area (no outer frame / shadow borders)
            capture_res = self._capture_window_surface()
            if capture_res:
                snapshot, rx, ry, rw, rh = capture_res
                photo = ImageTk.PhotoImage(snapshot)

                # 2. Display the snapshot on a borderless overlay matching the exact client coordinates
                overlay = tk.Toplevel(self)
                overlay.overrideredirect(True)
                overlay.geometry(f"{rw}x{rh}{rx:+d}{ry:+d}")
                overlay.attributes("-alpha", 1.0)

                lbl_snap = tk.Label(overlay, image=photo, bd=0, highlightthickness=0)
                lbl_snap.image = photo
                lbl_snap.pack(fill="both", expand=True)
                overlay.update()
        except Exception as e:
            logger.debug(f"Could not create transition overlay: {e}")
            overlay = None

        # 3. Behind the overlay, apply the new theme to all widgets.
        # Hold titlebar in current theme to prevent it from snapping ahead of the visual dissolve.
        self._suppress_titlebar_update = True
        try:
            self.apply_theme(target_dark)
            self.update()
        except Exception as e:
            logger.error(f"Error applying theme: {e}", exc_info=True)

        # 4. Smoothly fade out the overlay over ~130ms.
        # Switch the titlebar color at the midpoint when the new theme is visually dominant.
        if overlay is not None:
            steps = [0.85, 0.70, 0.50, 0.30, 0.15, 0.0]
            def _fade(step_idx=0):
                if step_idx < len(steps):
                    # Synchronize titlebar at midpoint (step 2, ~40ms in)
                    if step_idx == 2:
                        self._suppress_titlebar_update = False
                        self._windows_set_titlebar_color("Dark" if target_dark else "Light")

                    try:
                        overlay.attributes("-alpha", steps[step_idx])
                        self.after(20, lambda: _fade(step_idx + 1))
                    except Exception:
                        self._finish_transition(overlay, target_dark)
                else:
                    self._finish_transition(overlay, target_dark)

            self.after(20, lambda: _fade(0))
        else:
            self._finish_transition(overlay, target_dark)

    def _finish_transition(self, overlay, target_dark: bool):
        self._suppress_titlebar_update = False
        self._windows_set_titlebar_color("Dark" if target_dark else "Light")
        try:
            if overlay:
                overlay.destroy()
        except Exception:
            pass
        self._transition_in_progress = False

    def apply_theme(self, is_dark: bool):
        self.config_mgr.data["dark_mode"] = is_dark
        mode = "Dark" if is_dark else "Light"
        # Suppress CustomTkinter's internal update_idletasks calls during appearance mode change.
        orig_idletasks = tk.Misc.update_idletasks
        tk.Misc.update_idletasks = lambda self: None
        try:
            ctk.set_appearance_mode(mode)
            if hasattr(self, "tunnel_view") and self.tunnel_view:
                self.tunnel_view.apply_theme(is_dark)
            if hasattr(self, "split_view") and self.split_view:
                self.split_view.apply_theme(is_dark)
        finally:
            tk.Misc.update_idletasks = orig_idletasks

        self.update_idletasks()
        self.after(200, self.config_mgr.save)


    def _on_files_dropped(self, files: List[str], x: int, y: int):
        """Called when files are dragged and dropped from Windows Explorer into the application."""
        if not files:
            return

        clean_files = []
        for item in files:
            if isinstance(item, bytes):
                try:
                    item = item.decode("utf-8")
                except Exception:
                    item = item.decode("mbcs", errors="replace")
            elif not isinstance(item, str):
                item = str(item)
            clean_files.append(os.path.normpath(item))

        valid_files = [
            f for f in clean_files
            if os.path.isdir(f) or f.lower().endswith((".conf", ".zip"))
        ]

        if not valid_files:
            return

        logger.info(f"Accepted dropped tunnel configuration files: {valid_files}")

        # Ensure window is visible and brought to front
        self.show_window()

        # Switch to Tunnels tab if not already active
        if hasattr(self, "tabview") and self.tabview.get() != "Tunnels":
            self.tabview.set("Tunnels")

        # Import dropped configuration files into tunnels list
        if hasattr(self, "tunnel_view") and self.tunnel_view:
            self.tunnel_view.import_tunnel_files(valid_files)

    def update_matcher_rules(self):
        rules = self.config_mgr.get_bypass_rules()
        self.matcher.set_rules(rules)
        if self.dns_proxy:
            self.dns_proxy.clear_cache()

    def log_event(self, source: str, message: str):
        timestamp = time.strftime("%H:%M:%S")
        try:
            self.after(0, lambda: self.logs_view.append_log(timestamp, source, message))
        except Exception:
            pass

    def _on_dns_event(self, event_data: dict):
        domain = event_data.get("domain", "")
        is_bypass = event_data.get("is_bypass", False)
        matched_rule = event_data.get("matched_rule", "")
        ips = event_data.get("ips", [])

        if is_bypass:
            ips_str = ", ".join(ips) if ips else "None"
            msg = f"[BYPASS MATCH] '{matched_rule}' for '{domain}' -> Injected Host Route for {ips_str} via {self.route_manager.physical_gateway}"
            self.log_event("DNS", msg)
            # Trigger table update on routes tab
            self.after(0, self.routes_view.refresh_table)
        else:
            self.log_event("DNS", f"[TUNNEL] '{domain}' -> WireGuard tunnel")

    def connect_tunnel(self, profile_name: str, config_text: str) -> tuple[bool, str]:
        # Check administrator privileges before connecting
        if not is_admin():
            if messagebox.askyesno(
                "Administrator Rights Required",
                "WireGuard and Split Tunneling require Administrator rights to install the tunnel service and manage Windows Kernel routes.\n\n"
                "Would you like to restart the application as Administrator now?"
            ):
                relaunch_as_admin()
                return False, "Restarting as Administrator..."
            else:
                return False, "Cancelled: Administrator privileges are required to connect."

        split_enabled = self.config_mgr.data.get("split_tunnel_enabled", True)

        # 1. Detect physical gateway
        gw, if_index, alias = self.route_manager.detect_physical_gateway()
        if not gw:
            self.log_event("Error", "Failed to detect physical gateway before connecting!")
            return False, "Could not detect physical network gateway."

        self.log_event("Connect", f"Using physical gateway: {gw} ({alias})")

        tunnel_name = profile_name if profile_name else "wg_splittunnel"
        is_default_gw = self.wg_service.is_default_gateway_config(config_text)

        # If tunnel service is ALREADY running on Windows, do not stop/reinstall it!
        # Seamlessly attach DNS proxy, routes, and UI state without dropping user's connection.
        if self.wg_service.is_tunnel_active(tunnel_name):
            self.log_event("Connect", f"Tunnel '{tunnel_name}' is already active on system. Attaching services...")
            self._attach_running_tunnel(tunnel_name, config_text)
            if not getattr(self, "_is_exiting", False):
                self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))
                self.config_mgr.save()
            return True, "Connected (Attached)"

        # 2. Add /32 bypass routes for this tunnel's peer endpoints directly to the physical gateway.
        # This prevents tunnels from trying to route WireGuard handshakes through another active VPN tunnel!
        endpoints = self.wg_service.parse_config_endpoints(config_text)
        injected_eps = []
        for ep in endpoints:
            ep_ip = None
            try:
                ep_ip = socket.gethostbyname(ep)
            except Exception:
                ep_ip = ep
            if ep_ip and self.route_manager.add_bypass_host(ep_ip, domain=f"Tunnel Endpoint: {tunnel_name}"):
                injected_eps.append(ep_ip)
        self.tunnel_endpoint_routes[tunnel_name] = injected_eps

        # 3. Extract corporate DNS server IPs and domains if this is a subnet/intranet tunnel
        if not is_default_gw:
            corp_servers, corp_domains = self.wg_service.parse_config_dns_and_domains(config_text)
            self.tunnel_corp_dns[tunnel_name] = (corp_servers, corp_domains)
            if self.dns_proxy:
                self.dns_proxy.set_corporate_dns(corp_servers, corp_domains)
            self.log_event("CorporateTunnel", f"Intranet tunnel '{tunnel_name}' registered DNS: {', '.join(corp_servers)} for domains: {', '.join(corp_domains) if corp_domains else 'default'}")

        # 4. If split tunneling is enabled, ensure DNS proxy is started
        if split_enabled and not self.dns_proxy:
            self.update_matcher_rules()
            tunnel_dns_list = self.wg_service.parse_config_dns_list(config_text)
            self.log_event("SplitTunnel", f"Tunnel upstream DNS list: {', '.join(tunnel_dns_list)}")

            # Add /32 host routes for active domestic DNS servers (5-10ms response time)
            domestic_dns_list = ["178.22.122.100", "185.51.200.2"]
            if gw and gw not in domestic_dns_list:
                domestic_dns_list.append(gw)

            for d_dns in domestic_dns_list:
                self.route_manager.add_bypass_host(d_dns, domain="Domestic DNS Resolver")

            try:
                self.dns_proxy = DNSProxy(
                    matcher=self.matcher,
                    route_manager=self.route_manager,
                    listen_host="127.0.0.1",
                    listen_port=53,
                    domestic_dns_list=domestic_dns_list,
                    tunnel_dns_list=tunnel_dns_list,
                    event_callback=self._on_dns_event
                )
                # Register any already-known corporate DNS servers and domains
                for c_servers, c_domains in self.tunnel_corp_dns.values():
                    self.dns_proxy.set_corporate_dns(c_servers, c_domains)

                self.dns_proxy.start()
                self.log_event("DNSProxy", "Split Tunneling DNS proxy active on 127.0.0.1:53")
            except Exception as e:
                self.log_event("Error", f"Failed starting DNS proxy on port 53: {e}")
                return False, f"Could not bind local DNS proxy on port 53:\n{e}"
        elif split_enabled and self.dns_proxy and is_default_gw:
            # If default gateway tunnel connected second, update tunnel DNS list in running proxy
            tunnel_dns_list = self.wg_service.parse_config_dns_list(config_text)
            self.dns_proxy.tunnel_dns_list = tunnel_dns_list

        # 5. Start WireGuard Tunnel for this specific profile
        self.log_event("WireGuard", f"Starting tunnel service '{tunnel_name}'...")
        success, msg = self.wg_service.start_tunnel(
            config_text=config_text,
            tunnel_name=tunnel_name,
            use_split_tunnel_dns=split_enabled
        )

        if not success:
            self.log_event("WireGuard", f"Start failed: {msg}")
            for ep_ip in self.tunnel_endpoint_routes.pop(tunnel_name, []):
                self.route_manager.remove_bypass_route(ep_ip)
            self.tunnel_corp_dns.pop(tunnel_name, None)
            if len(self.active_tunnels) == 0 and self.dns_proxy:
                self.dns_proxy.stop()
                self.dns_proxy = None
            return False, msg

        self.active_tunnels.add(tunnel_name)
        self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))
        self.config_mgr.save()
        if hasattr(self, "tray_manager") and self.tray_manager:
            self.tray_manager.update()
        self._update_app_icon()
        self.log_event("WireGuard", f"Tunnel '{tunnel_name}' connected and operational!")

        # 6. If GeoIP Iran CIDRs is enabled, inject pre-loaded subnet routes
        if split_enabled and is_default_gw and self.config_mgr.data.get("bypass_iran_cidrs", False):
            threading.Thread(target=self._inject_geoip_cidrs, daemon=True).start()

        # 7. Start background poller for live metrics
        self._start_status_poller()
        return True, "Connected"

    def _inject_geoip_cidrs(self):
        candidates = []
        if hasattr(sys, "_MEIPASS"):
            candidates.append(os.path.join(sys._MEIPASS, "data", "iran_cidrs.json"))
        candidates.append(os.path.join(os.path.dirname(__file__), "..", "data", "iran_cidrs.json"))
        candidates.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "iran_cidrs.json"))
        cidr_path = next((p for p in candidates if os.path.exists(p)), None)
        if not cidr_path:
            return
        try:
            with open(cidr_path, "r", encoding="utf-8") as f:
                cidrs = json.load(f)
            self.log_event("GeoIP", f"Injecting {len(cidrs)} Iranian national subnet routes...")
            injected = 0
            for cidr in cidrs:
                if self.route_manager.add_bypass_cidr(cidr, domain="Iran GeoIP Subnet"):
                    injected += 1
            self.log_event("GeoIP", f"Injected {injected} Iran national subnet bypass routes.")
            self.after(0, self.routes_view.refresh_table)
        except Exception as e:
            self.log_event("GeoIP", f"Error injecting GeoIP CIDRs: {e}")

    def disconnect_tunnel(self, profile_name: Optional[str] = None):
        target = profile_name or self.tunnel_view.selected_profile_name
        self.log_event("Disconnect", f"Disconnecting WireGuard tunnel '{target}'...")

        # Stop ONLY this specific WireGuard tunnel service
        self.wg_service.stop_tunnel(target)
        self.active_tunnels.discard(target)

        # Remove peer endpoint bypass routes
        for ep_ip in self.tunnel_endpoint_routes.pop(target, []):
            self.route_manager.remove_bypass_route(ep_ip)

        # Clear corporate DNS for this tunnel
        self.tunnel_corp_dns.pop(target, None)
        if self.dns_proxy:
            remaining_corp_servers = []
            remaining_corp_domains = []
            for s_list, d_list in self.tunnel_corp_dns.values():
                remaining_corp_servers.extend(s_list)
                remaining_corp_domains.extend(d_list)
            self.dns_proxy.set_corporate_dns(remaining_corp_servers, remaining_corp_domains)

        # Refresh active set from system
        self.active_tunnels = self.wg_service.get_active_interfaces()
        if not getattr(self, "_is_exiting", False):
            self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))
            self.config_mgr.save()
            if hasattr(self, "tray_manager") and self.tray_manager:
                self.tray_manager.update()
            self._update_app_icon()

        # Only stop DNS proxy and clean up routes if ALL tunnels are now disconnected
        if len(self.active_tunnels) == 0:
            if self.dns_proxy:
                self.dns_proxy.stop()
                self.dns_proxy = None
            count = self.route_manager.cleanup_all_routes()
            self.log_event("RouteManager", f"Removed {count} bypass routes from routing table")

        is_sel_active = self.tunnel_view.selected_profile_name in self.active_tunnels
        status = self.wg_service.get_tunnel_status(self.tunnel_view.selected_profile_name) if is_sel_active else {}
        self.tunnel_view.update_ui_status(is_sel_active, status)
        self.tunnel_view._update_tunnel_dots()
        self.routes_view.refresh_table()
        self.log_event("Disconnect", f"WireGuard tunnel '{target}' stopped.")

    def _start_status_poller(self):
        if getattr(self, "_poll_running", False):
            return
        self._poll_running = True

        def poll_loop():
            while self._poll_running and not getattr(self, "_is_exiting", False):
                try:
                    active_set = self.wg_service.get_active_interfaces()
                    prev_active = set(self.active_tunnels)
                    self.active_tunnels = active_set

                    # Auto-attach newly detected running tunnels if profile exists in config
                    for t in active_set:
                        if t not in prev_active and t not in self.tunnel_endpoint_routes:
                            cfg = self.config_mgr.get_profile_content(t)
                            if cfg:
                                logger.info(f"Auto-attaching newly discovered active tunnel: {t}")
                                self._attach_running_tunnel(t, cfg)

                    if active_set != prev_active:
                        if not getattr(self, "_is_exiting", False):
                            self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))
                            self.config_mgr.save()
                        if hasattr(self, "tray_manager") and self.tray_manager:
                            self.tray_manager.update()
                        self._update_app_icon()

                    selected = self.tunnel_view.selected_profile_name
                    is_sel_active = selected in self.active_tunnels
                    status = self.wg_service.get_tunnel_status(selected) if is_sel_active else {}
                    try:
                        self.after(0, lambda s=status, a=is_sel_active: self._update_poller_ui(s, a))
                    except Exception:
                        pass
                except Exception as e:
                    logger.debug(f"Status poller error: {e}")

                time.sleep(2.0)
            self._poll_running = False

        threading.Thread(target=poll_loop, daemon=True).start()

    def _update_poller_ui(self, status: dict, is_sel_active: bool):
        self.tunnel_view.update_ui_status(is_sel_active, status)
        self.tunnel_view._update_tunnel_dots()

    def _on_configure_debounce(self, event):
        # Debounce saving window size and position when window is moved or resized
        if event.widget == self:
            if self._save_timer is not None:
                self.after_cancel(self._save_timer)
            self._save_timer = self.after(500, self._save_ui_state)

    def _save_ui_state(self):
        try:
            state = self.state()
            if state == "normal":
                scaling = self._get_window_scaling() if hasattr(self, "_get_window_scaling") else 1.0
                if not scaling or scaling <= 0:
                    scaling = 1.0
                # CustomTkinter geometry takes logical units, but winfo_width returns physical pixels.
                # Divide by scaling to prevent 125% DPI feedback loop!
                w = int(round(self.winfo_width() / scaling))
                h = int(round(self.winfo_height() / scaling))
                x = self.winfo_x()
                y = self.winfo_y()
                if w > 200 and h > 200:
                    w = max(450, min(w, 1200))
                    h = max(350, min(h, 850))
                    self.config_mgr.data["window_width"] = w
                    self.config_mgr.data["window_height"] = h
                    self.config_mgr.data["window_pos_x"] = x
                    self.config_mgr.data["window_pos_y"] = y

            if hasattr(self, "tunnel_view") and hasattr(self.tunnel_view, "paned"):
                try:
                    coord = self.tunnel_view.paned.sash_coord(0)
                    if coord and len(coord) >= 1:
                        pw = coord[0]
                        if 100 <= pw <= 450:
                            self.config_mgr.data["left_pane_width"] = pw
                except Exception:
                    pass

            if not getattr(self, "_is_exiting", False):
                self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))

            self.config_mgr.save()
        except Exception as e:
            logger.debug(f"Error saving UI state: {e}")

    def _on_window_close_clicked(self):
        """Called when user clicks X on the main window titlebar."""
        if self.config_mgr.data.get("minimize_to_tray", True):
            self.minimize_to_tray()
        else:
            self.exit_app()

    def minimize_to_tray(self):
        """Hides the window to the system tray while keeping VPN running."""
        self._save_ui_state()
        self.withdraw()
        if hasattr(self, "tray_manager") and self.tray_manager:
            self.tray_manager.on_window_minimized_to_tray()

    def show_window(self):
        """Restores and focuses the application window from the system tray."""
        try:
            self.state("normal")
            self.deiconify()
        except Exception:
            pass

        try:
            import ctypes
            user32 = ctypes.windll.user32
            hwnd_str = self.wm_frame()
            hwnd = int(hwnd_str, 16) if hwnd_str else self.winfo_id()
            if hwnd:
                user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
                user32.SwitchToThisWindow(hwnd, True)
        except Exception:
            pass

        try:
            self.lift()
            self.focus_force()
            self.attributes("-topmost", True)
            self.after(60, lambda: self.attributes("-topmost", False))
            self._update_app_icon()
        except Exception:
            pass

        # Immediately synchronize active tunnels and status from Windows
        self.sync_active_tunnels()

    def sync_active_tunnels(self):
        """Authoritatively synchronizes active tunnel state with Windows system services and updates UI."""
        def _do_sync():
            try:
                active_set = self.wg_service.get_active_interfaces()
                self.active_tunnels = active_set
                if not getattr(self, "_is_exiting", False):
                    self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))

                selected = self.tunnel_view.selected_profile_name
                is_sel_active = selected in self.active_tunnels
                status = self.wg_service.get_tunnel_status(selected) if is_sel_active else {}
                self.tunnel_view.update_ui_status(is_sel_active, status)
                self.tunnel_view._update_tunnel_dots()
                self._update_app_icon()
                if hasattr(self, "tray_manager") and self.tray_manager:
                    self.tray_manager.update()
                self._start_status_poller()
            except Exception as e:
                logger.debug(f"Error in sync_active_tunnels: {e}")

        try:
            self.after(0, _do_sync)
        except Exception:
            _do_sync()

    def exit_app(self):
        """Cleanly disconnects tunnels (if confirmed) and completely exits the application."""
        if not messagebox.askyesno("Exit FireGuard", "Exit FireGuard?"):
            self._is_exiting = False
            return

        # 1. Capture and save currently active profiles so they auto-reconnect on next launch!
        active_to_remember = sorted(list(self.active_tunnels))
        self.config_mgr.data["last_active_profiles"] = active_to_remember
        self.config_mgr.save()

        # 2. Mark exiting to prevent any event or teardown from erasing last_active_profiles
        self._is_exiting = True
        self._poll_running = False
        self._save_ui_state()

        if len(self.active_tunnels) > 0:
            for t in list(self.active_tunnels):
                self.wg_service.stop_tunnel(t)
            self.active_tunnels.clear()

            if self.dns_proxy:
                self.dns_proxy.stop()
                self.dns_proxy = None

        self.route_manager.cleanup_all_routes()

        # Re-persist the remembered profiles explicitly
        self.config_mgr.data["last_active_profiles"] = active_to_remember
        self.config_mgr.save()

        if hasattr(self, "drop_manager") and self.drop_manager:
            self.drop_manager.cleanup()
        if hasattr(self, "single_instance") and self.single_instance:
            self.single_instance.stop()
        if hasattr(self, "tray_manager") and self.tray_manager:
            self.tray_manager.stop()
        self.destroy()

    def _auto_reconnect_last_active(self):
        """Automatically connects profiles that were active before app exit or system shutdown,
        and attaches to any WireGuard tunnels already running on the operating system."""
        saved_active = set(self.config_mgr.data.get("last_active_profiles", []))
        currently_running = self.wg_service.get_active_interfaces()
        all_targets = sorted(list(saved_active | currently_running))
        if not all_targets:
            self.log_event("AutoConnect", "No previously active or running tunnels found.")
            return

        self.log_event("AutoConnect", f"Restoring/attaching tunnels: {', '.join(all_targets)}")

        def worker():
            # Allow network gateway to settle on startup
            for _ in range(6):
                if self.route_manager.physical_gateway:
                    break
                time.sleep(0.5)

            for p_name in list(all_targets):
                config_text = self.config_mgr.get_profile_content(p_name)
                if not config_text:
                    self.log_event("AutoConnect", f"Profile '{p_name}' not found on disk, skipping.")
                    continue

                if p_name in self.active_tunnels or self.wg_service.is_tunnel_active(p_name):
                    # Tunnel adapter is already up on Windows (e.g. from service auto-start or ungraceful exit)
                    # Attach DNS proxy, endpoint bypass routes, and UI state without dropping user's connection!
                    self.log_event("AutoConnect", f"Tunnel '{p_name}' already active on system. Attaching services...")
                    self._attach_running_tunnel(p_name, config_text)
                    try:
                        self.after(0, self._on_reconnect_complete)
                    except Exception:
                        pass
                else:
                    self.log_event("AutoConnect", f"Restoring active tunnel: '{p_name}'...")
                    success, msg = self.connect_tunnel(p_name, config_text)
                    if success:
                        self.log_event("AutoConnect", f"Tunnel '{p_name}' restored successfully.")
                        try:
                            self.after(0, self._on_reconnect_complete)
                        except Exception:
                            pass
                    else:
                        self.log_event("AutoConnect", f"Failed restoring tunnel '{p_name}': {msg}")
                time.sleep(0.5)

            # Preserve all active tunnels in config
            self.config_mgr.data["last_active_profiles"] = sorted(list(self.active_tunnels))
            self.config_mgr.save()
            self.after(0, self._on_reconnect_complete)

        threading.Thread(target=worker, daemon=True).start()

    def _on_reconnect_complete(self):
        selected = self.tunnel_view.selected_profile_name
        is_sel_active = selected in self.active_tunnels
        status = self.wg_service.get_tunnel_status(selected) if is_sel_active else {}
        self.tunnel_view.update_ui_status(is_sel_active, status)
        self.tunnel_view._update_tunnel_dots()
        self.routes_view.refresh_table()
        if hasattr(self, "tray_manager") and self.tray_manager:
            self.tray_manager.update()
        self._update_app_icon()

    def _attach_running_tunnel(self, profile_name: str, config_text: str):
        """Attaches DNS proxy, endpoint bypass routes, and UI state to an already-running WireGuard tunnel."""
        tunnel_name = profile_name if profile_name else "wg_splittunnel"
        split_enabled = self.config_mgr.data.get("split_tunnel_enabled", True)
        is_default_gw = self.wg_service.is_default_gateway_config(config_text)
        gw, if_index, alias = self.route_manager.detect_physical_gateway()

        # Add endpoint bypass routes directly to physical gateway
        endpoints = self.wg_service.parse_config_endpoints(config_text)
        injected_eps = []
        for ep in endpoints:
            ep_ip = None
            try:
                ep_ip = socket.gethostbyname(ep)
            except Exception:
                ep_ip = ep
            if ep_ip and self.route_manager.add_bypass_host(ep_ip, domain=f"Tunnel Endpoint: {tunnel_name}"):
                injected_eps.append(ep_ip)
        self.tunnel_endpoint_routes[tunnel_name] = injected_eps

        # Corporate DNS registration
        if not is_default_gw:
            corp_servers, corp_domains = self.wg_service.parse_config_dns_and_domains(config_text)
            self.tunnel_corp_dns[tunnel_name] = (corp_servers, corp_domains)
            if self.dns_proxy:
                self.dns_proxy.set_corporate_dns(corp_servers, corp_domains)
            self.log_event("CorporateTunnel", f"Intranet tunnel '{tunnel_name}' registered DNS: {', '.join(corp_servers)} for domains: {', '.join(corp_domains) if corp_domains else 'default'}")

        # Start DNS proxy if needed
        if split_enabled and not self.dns_proxy:
            self.update_matcher_rules()
            tunnel_dns_list = self.wg_service.parse_config_dns_list(config_text)
            domestic_dns_list = ["178.22.122.100", "185.51.200.2"]
            if gw and gw not in domestic_dns_list:
                domestic_dns_list.append(gw)
            for d_dns in domestic_dns_list:
                self.route_manager.add_bypass_host(d_dns, domain="Domestic DNS Resolver")

            try:
                self.dns_proxy = DNSProxy(
                    matcher=self.matcher,
                    route_manager=self.route_manager,
                    listen_host="127.0.0.1",
                    listen_port=53,
                    domestic_dns_list=domestic_dns_list,
                    tunnel_dns_list=tunnel_dns_list,
                    event_callback=self._on_dns_event
                )
                for c_servers, c_domains in self.tunnel_corp_dns.values():
                    self.dns_proxy.set_corporate_dns(c_servers, c_domains)
                self.dns_proxy.start()
                self.log_event("DNSProxy", "Split Tunneling DNS proxy attached on 127.0.0.1:53")
            except Exception as e:
                self.log_event("Error", f"Failed starting DNS proxy on port 53: {e}")
        elif split_enabled and self.dns_proxy and is_default_gw:
            tunnel_dns_list = self.wg_service.parse_config_dns_list(config_text)
            self.dns_proxy.tunnel_dns_list = tunnel_dns_list

        self.active_tunnels.add(tunnel_name)
        self._start_status_poller()
        if hasattr(self, "tray_manager") and self.tray_manager:
            self.tray_manager.update()
        self._update_app_icon()

