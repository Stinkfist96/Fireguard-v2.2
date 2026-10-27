"""
Tunnel Tab: Modeled identically after the official WireGuard Windows Client.
Features left tunnels list with active shield and inactive circle indicators,
inset margin around profiles list, Interface (with Listen port) and Peer groupboxes,
Activate/Deactivate button, and Edit configuration toggle.
"""

import logging
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
import zipfile
import customtkinter as ctk
from PIL import Image, ImageTk

from ui.theme import Theme

logger = logging.getLogger("TunnelTab")


class TunnelTab(ctk.CTkFrame):
    def __init__(self, master, app_controller):
        super().__init__(master, fg_color="transparent")
        self.app = app_controller

        self.selected_profile_name = ""
        self.is_editing_config = False
        self.tunnel_rows = {}
        self.profile_order = []
        self.selected_profiles = set()
        self.anchor_profile = ""
        self._drag_start_y = 0
        self._drag_profile = None
        self._is_dragging = False

        # Load official active (green shield with tick) and inactive (gray circle) badge icons
        if hasattr(sys, "_MEIPASS"):
            assets_dir = os.path.join(sys._MEIPASS, "ui", "assets")
        else:
            assets_dir = os.path.join(os.path.dirname(__file__), "..", "assets")
        self.assets_dir = assets_dir
        active_path = os.path.join(assets_dir, "dot_active.png")
        inactive_path = os.path.join(assets_dir, "dot_inactive.png")

        try:
            pil_a = Image.open(active_path).convert("RGBA")
            self.img_dot_active = ctk.CTkImage(light_image=pil_a, dark_image=pil_a, size=(16, 16))
            self.photo_dot_active = ImageTk.PhotoImage(pil_a.resize((16, 16), Image.Resampling.LANCZOS))
        except Exception as e:
            logger.warning(f"Failed loading dot_active.png: {e}")
            self.img_dot_active = None
            self.photo_dot_active = None

        try:
            pil_i = Image.open(inactive_path).convert("RGBA")
            self.img_dot_inactive = ctk.CTkImage(light_image=pil_i, dark_image=pil_i, size=(16, 16))
            self.photo_dot_inactive = ImageTk.PhotoImage(pil_i.resize((16, 16), Image.Resampling.LANCZOS))
        except Exception as e:
            logger.warning(f"Failed loading dot_inactive.png: {e}")
            self.img_dot_inactive = None
            self.photo_dot_inactive = None

        self._create_widgets()
        self._refresh_tunnels_list()

    @staticmethod
    def _enable_auto_scrollbar(scrollable_frame: ctk.CTkScrollableFrame):
        """Automatically hides the scrollbar when all content fits without scrolling."""
        def auto_set(first, last):
            try:
                f, l = float(first), float(last)
                needs_scroll = not (f <= 0.001 and l >= 0.999)
                is_mapped = bool(scrollable_frame._scrollbar.winfo_ismapped())
                if needs_scroll and not is_mapped:
                    scrollable_frame._scrollbar.grid()
                elif not needs_scroll and is_mapped:
                    scrollable_frame._scrollbar.grid_remove()
                scrollable_frame._scrollbar.set(first, last)
            except Exception:
                pass
        scrollable_frame._parent_canvas.configure(yscrollcommand=auto_set)

    def _create_widgets(self):
        # Resizable PanedWindow layout: allows narrowing or widening the left tunnels list
        is_dark = bool(hasattr(self.app, "config_mgr") and self.app.config_mgr and self.app.config_mgr.data.get("dark_mode", False))
        paned_bg = "#2d2d30" if is_dark else "#e5e5e5"
        self.paned = tk.PanedWindow(
            self,
            orient="horizontal",
            sashwidth=3,
            bg=paned_bg,
            bd=0,
            sashrelief="flat",
            opaqueresize=True
        )
        self.paned.pack(fill="both", expand=True, padx=6, pady=6)

        # ------------------- LEFT PANEL: TUNNELS LIST -------------------
        self.left_panel = ctk.CTkFrame(
            self.paned,
            fg_color=Theme.WINDOW_BG,
            corner_radius=0
        )
        self.left_panel.rowconfigure(0, weight=1)
        self.left_panel.columnconfigure(0, weight=1)

        # Inset bordered frame with clean margin around the profiles list matching OG WireGuard
        self.list_box = ctk.CTkFrame(
            self.left_panel,
            fg_color=Theme.PANEL_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.list_box.grid(row=0, column=0, sticky="nsew", padx=(10, 8), pady=(10, 8))
        self.list_box.rowconfigure(0, weight=1)
        self.list_box.columnconfigure(0, weight=1)

        # Scrollable list of tunnel items
        self.scroll_tunnels = ctk.CTkScrollableFrame(
            self.list_box,
            fg_color=Theme.PANEL_BG,
            corner_radius=0
        )
        self.scroll_tunnels.grid(row=0, column=0, sticky="nsew", padx=1, pady=1)
        self._enable_auto_scrollbar(self.scroll_tunnels)

        # Bind keyboard shortcuts for deletion and select all
        for w in (self, self.left_panel, self.list_box, self.scroll_tunnels):
            w.bind("<Delete>", self._on_key_delete)
            w.bind("<Control-a>", self._select_all_tunnels)
            w.bind("<Control-A>", self._select_all_tunnels)


        # Bottom Toolbar under list (Add Tunnel, Delete, Export)
        toolbar = ctk.CTkFrame(
            self.left_panel,
            fg_color="transparent",
            height=32
        )
        toolbar.grid(row=1, column=0, sticky="ew", padx=(10, 8), pady=(0, 10))

        self.btn_add = ctk.CTkButton(
            toolbar,
            text="Add Tunnel  ▾",
            command=self._on_add_tunnel_clicked,
            font=Theme.FONT_BODY,
            text_color=Theme.TEXT_MAIN,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.BTN_HOVER,
            border_color=Theme.BTN_BORDER,
            border_width=1,
            corner_radius=2,
            height=26,
            width=88
        )
        self.btn_add.pack(side="left", padx=(0, 4), pady=0, fill="x", expand=True)

        self.btn_del = ctk.CTkButton(
            toolbar,
            text="❌",
            command=self._delete_selected_tunnel,
            font=("Segoe UI", 9),
            text_color=Theme.DANGER,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.DANGER_HOVER,
            border_color=Theme.BTN_BORDER,
            border_width=1,
            corner_radius=2,
            height=26,
            width=28
        )
        self.btn_del.pack(side="left", padx=(0, 4), pady=0)

        # Folder button with yellow folder icon matching OG WireGuard
        folder_icon_path = os.path.join(self.assets_dir, "folder_yellow.png")
        if os.path.exists(folder_icon_path):
            folder_pil = Image.open(folder_icon_path)
            self.img_folder = ctk.CTkImage(light_image=folder_pil, dark_image=folder_pil, size=(16, 13))
            self.btn_folder = ctk.CTkButton(
                toolbar,
                text="",
                image=self.img_folder,
                command=self._open_profiles_folder,
                fg_color=Theme.BTN_BG,
                hover_color=Theme.BTN_HOVER,
                border_color=Theme.BTN_BORDER,
                border_width=1,
                corner_radius=2,
                height=26,
                width=28
            )
        else:
            self.btn_folder = ctk.CTkButton(
                toolbar,
                text="📁",
                command=self._open_profiles_folder,
                font=("Segoe UI", 10),
                fg_color=Theme.BTN_BG,
                hover_color=Theme.BTN_HOVER,
                border_color=Theme.BTN_BORDER,
                border_width=1,
                corner_radius=2,
                height=26,
                width=28
            )
        self.btn_folder.pack(side="left", pady=0)

        # ------------------- RIGHT PANEL: DETAILS & EDIT -------------------
        self.right_container = ctk.CTkFrame(self.paned, fg_color=Theme.WINDOW_BG, corner_radius=0)
        self.right_container.rowconfigure(0, weight=1)
        self.right_container.columnconfigure(0, weight=1)

        saved_pane_w = 210
        if hasattr(self.app, "config_mgr") and self.app.config_mgr:
            saved_pane_w = self.app.config_mgr.data.get("left_pane_width", 210)
        pane_w = max(180, min(saved_pane_w, 450))

        # Add both panels to PanedWindow with minsize
        self.paned.add(self.left_panel, minsize=140, width=pane_w)
        self.paned.add(self.right_container, minsize=200)

        # Bind sash movement / release to persist left_pane_width
        self.paned.bind("<ButtonRelease-1>", self._on_sash_released)

        # VIEW 1: Formal WireGuard Details View (Groupboxes)
        # Unified scrollable container: Interface, Peer, and Edit button scroll together
        self.details_frame = ctk.CTkScrollableFrame(self.right_container, fg_color=Theme.WINDOW_BG, corner_radius=0)
        self.details_frame.grid(row=0, column=0, sticky="nsew", padx=(4, 10), pady=(10, 10))
        self._enable_auto_scrollbar(self.details_frame)

        # Groupbox 1: Interface Details
        self.grp_interface = ctk.CTkFrame(
            self.details_frame,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.grp_interface.pack(fill="x", pady=(0, 10))

        # Title row inside Interface groupbox
        self.lbl_grp_interface_title = ctk.CTkLabel(
            self.grp_interface,
            text="Interface: None",
            font=Theme.FONT_BODY_BOLD,
            text_color=Theme.TEXT_MAIN,
            anchor="w"
        )
        self.lbl_grp_interface_title.pack(fill="x", padx=12, pady=(8, 4))

        # Fields inside Interface
        intf_content = ctk.CTkFrame(self.grp_interface, fg_color="transparent")
        intf_content.pack(fill="x", padx=15, pady=(2, 10))
        intf_content.columnconfigure(0, weight=0, minsize=110)
        intf_content.columnconfigure(1, weight=1)

        # Status row with shield/circle badge indicator
        lbl_st_title = ctk.CTkLabel(intf_content, text="Status:", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN, anchor="e")
        lbl_st_title.grid(row=0, column=0, sticky="e", padx=(0, 12), pady=3)

        status_box = ctk.CTkFrame(intf_content, fg_color="transparent")
        status_box.grid(row=0, column=1, sticky="w", pady=3)

        self.lbl_status_dot = ctk.CTkLabel(status_box, image=self.img_dot_inactive, text="", width=20)
        self.lbl_status_dot.pack(side="left", padx=(0, 6))

        self.lbl_status_text = ctk.CTkLabel(status_box, text="Inactive", font=Theme.FONT_BODY, text_color=Theme.TEXT_MUTED)
        self.lbl_status_text.pack(side="left")

        # Public key row
        self.lbl_pubkey_val = self._create_detail_row(intf_content, 1, "Public key:", "")
        # Listen port row (matching OG WireGuard)
        self.lbl_listenport_val = self._create_detail_row(intf_content, 2, "Listen port:", "")
        # Addresses row
        self.lbl_addresses_val = self._create_detail_row(intf_content, 3, "Addresses:", "")
        # DNS servers row
        self.lbl_dns_val = self._create_detail_row(intf_content, 4, "DNS servers:", "")

        # Action Button: Activate / Deactivate (exact WireGuard style)
        btn_action_box = ctk.CTkFrame(self.grp_interface, fg_color="transparent")
        btn_action_box.pack(fill="x", padx=15, pady=(0, 12))

        self.btn_activate = ctk.CTkButton(
            btn_action_box,
            text="Activate",
            command=self._toggle_tunnel,
            font=Theme.FONT_BODY_BOLD,
            text_color=Theme.PRIMARY_TEXT,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.PRIMARY_HOVER,
            border_color=Theme.PRIMARY,
            border_width=1,
            corner_radius=3,
            height=30,
            width=130
        )
        self.btn_activate.pack(anchor="center")

        # Groupbox 2: Peer Details
        self.grp_peer = ctk.CTkFrame(
            self.details_frame,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.grp_peer.pack(fill="x", pady=(0, 10))

        lbl_peer_title = ctk.CTkLabel(
            self.grp_peer,
            text="Peer",
            font=Theme.FONT_BODY_BOLD,
            text_color=Theme.TEXT_MAIN,
            anchor="w"
        )
        lbl_peer_title.pack(fill="x", padx=12, pady=(8, 4))

        peer_content = ctk.CTkFrame(self.grp_peer, fg_color="transparent")
        peer_content.pack(fill="x", padx=15, pady=(2, 10))
        peer_content.columnconfigure(0, weight=0, minsize=110)
        peer_content.columnconfigure(1, weight=1)

        self.lbl_peer_pubkey = self._create_detail_row(peer_content, 0, "Public key:", "")
        self.lbl_peer_psk = self._create_detail_row(peer_content, 1, "Preshared key:", "")
        self.lbl_peer_allowedips = self._create_detail_row(peer_content, 2, "Allowed IPs:", "")
        self.lbl_peer_endpoint = self._create_detail_row(peer_content, 3, "Endpoint:", "")
        self.lbl_peer_keepalive = self._create_detail_row(peer_content, 4, "Persistent keepalive:", "")
        self.lbl_peer_handshake = self._create_detail_row(peer_content, 5, "Latest handshake:", "")
        self.lbl_peer_transfer = self._create_detail_row(peer_content, 6, "Transfer:", "")

        # Bottom Bar: Edit Button (exact bottom-right placement as WireGuard)
        bottom_bar = ctk.CTkFrame(self.details_frame, fg_color="transparent")
        bottom_bar.pack(fill="x", pady=(0, 10))

        self.btn_edit = ctk.CTkButton(
            bottom_bar,
            text="Edit",
            command=self._toggle_edit_mode,
            font=Theme.FONT_BODY,
            text_color=Theme.TEXT_MAIN,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.BTN_HOVER,
            border_color=Theme.BTN_BORDER,
            border_width=1,
            corner_radius=2,
            height=28,
            width=90
        )
        self.btn_edit.pack(side="right")

        # VIEW 2: Raw Config Editor (shown when clicking 'Edit')
        self.editor_frame = ctk.CTkFrame(self.right_container, fg_color="transparent")

        self.editor_box = ctk.CTkFrame(
            self.editor_frame,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.editor_box.pack(fill="both", expand=True, pady=(0, 10))

        lbl_edit_title = ctk.CTkLabel(
            self.editor_box,
            text="Configuration Editor",
            font=Theme.FONT_BODY_BOLD,
            text_color=Theme.TEXT_MAIN
        )
        lbl_edit_title.pack(anchor="w", padx=12, pady=(8, 4))

        self.txt_config = ctk.CTkTextbox(
            self.editor_box,
            font=Theme.FONT_MONO,
            wrap="none",
            fg_color=Theme.INPUT_BG,
            text_color=Theme.TEXT_MAIN,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=0
        )
        self.txt_config.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        editor_bottom = ctk.CTkFrame(self.editor_frame, fg_color="transparent")
        editor_bottom.pack(fill="x")

        btn_save = ctk.CTkButton(
            editor_bottom,
            text="Save",
            command=self._save_editor_config,
            font=Theme.FONT_BODY_BOLD,
            fg_color=Theme.PRIMARY,
            hover_color=Theme.PRIMARY_HOVER,
            corner_radius=2,
            height=28,
            width=80
        )
        btn_save.pack(side="right", padx=(6, 0))

        btn_cancel = ctk.CTkButton(
            editor_bottom,
            text="Cancel",
            command=self._toggle_edit_mode,
            font=Theme.FONT_BODY,
            fg_color=Theme.BTN_BG,
            text_color=Theme.TEXT_MAIN,
            hover_color=Theme.BTN_HOVER,
            border_color=Theme.BTN_BORDER,
            border_width=1,
            corner_radius=2,
            height=28,
            width=80
        )
        btn_cancel.pack(side="right")

    def _create_detail_row(self, parent, row_idx: int, label_text: str, default_val: str = "") -> ctk.CTkLabel:
        lbl_title = ctk.CTkLabel(
            parent,
            text=label_text,
            font=Theme.FONT_BODY_BOLD,
            text_color=Theme.TEXT_MAIN,
            anchor="e"
        )
        lbl_title.grid(row=row_idx, column=0, sticky="e", padx=(0, 12), pady=3)

        lbl_val = ctk.CTkLabel(
            parent,
            text=default_val,
            font=Theme.FONT_BODY,
            text_color=Theme.TEXT_MUTED,
            anchor="w"
        )
        lbl_val.grid(row=row_idx, column=1, sticky="w", pady=3)
        return lbl_val
        return lbl_val

    def _on_key_delete(self, event=None):
        try:
            focused = self.focus_get()
            if isinstance(focused, (tk.Entry, tk.Text)) or hasattr(focused, "_entry") or hasattr(focused, "_textbox"):
                return
        except Exception:
            pass
        self._delete_selected_tunnel()

    def _select_all_tunnels(self, event=None):
        try:
            focused = self.focus_get()
            if isinstance(focused, (tk.Entry, tk.Text)) or hasattr(focused, "_entry") or hasattr(focused, "_textbox"):
                return
        except Exception:
            pass
        if self.profile_order:
            self.selected_profiles = set(self.profile_order)
            self._update_selection_highlights()

    def _refresh_tunnels_list(self):
        for widget in self.scroll_tunnels.winfo_children():
            widget.destroy()

        self.tunnel_rows = {}
        profiles = self.app.config_mgr.list_profiles()
        self.profile_order = list(profiles)
        if not profiles:
            self.selected_profile_name = ""
            self.selected_profiles.clear()
            self.anchor_profile = ""
            self._load_selected_tunnel_details()
            self.update_ui_status(False, {})
            return

        selected = self.app.config_mgr.data.get("selected_profile")
        if not selected or selected not in profiles:
            selected = profiles[0]

        self.selected_profile_name = selected
        self.app.config_mgr.data["selected_profile"] = selected

        # Keep existing valid selection or default to selected
        self.selected_profiles = {p for p in self.selected_profiles if p in profiles}
        if not self.selected_profiles:
            self.selected_profiles = {selected}
        if not self.anchor_profile or self.anchor_profile not in profiles:
            self.anchor_profile = selected

        for p_name in self.profile_order:
            is_active = (p_name in self.app.active_tunnels)
            is_focus = (p_name == self.selected_profile_name)

            row = tk.Frame(self.scroll_tunnels, height=26)
            row.pack(fill="x", pady=1, padx=1)
            row.pack_propagate(False)

            # Active = green shield with checkmark, Inactive = gray circle
            img = self.photo_dot_active if is_active else self.photo_dot_inactive
            if img:
                lbl_dot = tk.Label(row, image=img, bd=0, highlightthickness=0, width=20)
                lbl_dot.image = img
            else:
                is_dark = bool(self.app.config_mgr.data.get("dark_mode", False))
                dot_color = Theme.ACTIVE_GREEN[1 if is_dark else 0] if is_active else Theme.INACTIVE_GRAY[1 if is_dark else 0]
                lbl_dot = tk.Label(row, text="●", font=("Segoe UI", 12), fg=dot_color, bd=0, highlightthickness=0, width=2)
            lbl_dot.pack(side="left", padx=(6, 4))

            lbl_name = tk.Label(
                row,
                text=p_name,
                font=Theme.FONT_BODY_BOLD if is_focus else Theme.FONT_BODY,
                anchor="w",
                bd=0,
                highlightthickness=0
            )
            lbl_name.pack(side="left", fill="x", expand=True)

            self.tunnel_rows[p_name] = {
                "frame": row,
                "dot": lbl_dot,
                "name": lbl_name
            }

            # Drag, multi-select, and keyboard bindings on row and all child widgets
            for widget in (row, lbl_dot, lbl_name):
                widget.bind("<Button-1>", lambda e, n=p_name: self._on_tunnel_press(e, n))
                widget.bind("<B1-Motion>", lambda e, n=p_name: self._on_tunnel_motion(e, n))
                widget.bind("<ButtonRelease-1>", lambda e, n=p_name: self._on_tunnel_release(e, n))
                widget.bind("<Delete>", self._on_key_delete)
                widget.bind("<Control-a>", self._select_all_tunnels)
                widget.bind("<Control-A>", self._select_all_tunnels)

        self._update_selection_highlights()
        self._load_selected_tunnel_details()
        self._update_active_status_for_selected()
        self._update_tunnel_dots()



    def _on_tunnel_press(self, event, profile_name: str):
        self._drag_start_y = event.y_root
        self._drag_profile = profile_name
        self._is_dragging = False

        shift = bool(event.state & 0x0001)
        ctrl = bool(event.state & 0x0004)

        # Immediate single-selection on click if not holding modifiers and not already selected
        if not shift and not ctrl:
            if profile_name not in self.selected_profiles:
                self.selected_profiles = {profile_name}
                self.anchor_profile = profile_name
                self.selected_profile_name = profile_name
                self.app.config_mgr.data["selected_profile"] = profile_name
                self.app.config_mgr.save()
                self._update_selection_highlights()
                self._load_selected_tunnel_details()
                self._update_active_status_for_selected()

    def _on_tunnel_motion(self, event, profile_name: str):
        if not self._drag_profile or self._drag_profile != profile_name:
            return

        # Start dragging after moving > 5 pixels
        if not self._is_dragging:
            if abs(event.y_root - self._drag_start_y) > 5:
                self._is_dragging = True
                try:
                    self.winfo_toplevel().configure(cursor="size_ns")
                except Exception:
                    pass
                if self._drag_profile in self.tunnel_rows:
                    self.tunnel_rows[self._drag_profile]["frame"].configure(
                        highlightbackground="#0078d4",
                        highlightcolor="#0078d4",
                        highlightthickness=1
                    )

        if not self._is_dragging:
            return

        # Auto-scroll if dragging near top or bottom edges
        try:
            canvas = self.scroll_tunnels._parent_canvas
            c_y = event.y_root - canvas.winfo_rooty()
            c_h = canvas.winfo_height()
            if c_y < 12:
                canvas.yview_scroll(-1, "units")
            elif c_y > c_h - 12:
                canvas.yview_scroll(1, "units")
        except Exception:
            pass

        # Check which row the pointer is currently hovering over
        for tgt_name in list(self.profile_order):
            if tgt_name == self._drag_profile:
                continue
            if tgt_name not in self.tunnel_rows:
                continue
            tgt_row = self.tunnel_rows[tgt_name]["frame"]
            try:
                ry = tgt_row.winfo_rooty()
                rh = tgt_row.winfo_height()
            except Exception:
                continue

            src_idx = self.profile_order.index(self._drag_profile)
            tgt_idx = self.profile_order.index(tgt_name)

            if not (ry <= event.y_root <= ry + rh):
                continue

            should_swap = False
            if tgt_idx > src_idx and event.y_root >= ry + rh * 0.35:
                should_swap = True
            elif tgt_idx < src_idx and event.y_root <= ry + rh * 0.65:
                should_swap = True

            if should_swap:
                self.profile_order.remove(self._drag_profile)
                self.profile_order.insert(tgt_idx, self._drag_profile)

                dragged_row = self.tunnel_rows[self._drag_profile]["frame"]
                if tgt_idx < src_idx:
                    dragged_row.pack(before=tgt_row, fill="x", pady=1, padx=1)
                else:
                    dragged_row.pack(after=tgt_row, fill="x", pady=1, padx=1)
                self.scroll_tunnels.update_idletasks()
                break

    def _on_tunnel_release(self, event, profile_name: str):
        try:
            self.winfo_toplevel().configure(cursor="")
        except Exception:
            pass

        if self._is_dragging:
            self._is_dragging = False
            self._drag_profile = None
            self.app.config_mgr.set_profile_order(self.profile_order)
            self._update_selection_highlights()
            return

        self._drag_profile = None

        shift = bool(event.state & 0x0001)
        ctrl = bool(event.state & 0x0004)

        if shift:
            # Shift + Click: contiguous range selection from anchor
            if not self.anchor_profile or self.anchor_profile not in self.profile_order:
                self.anchor_profile = profile_name

            idx1 = self.profile_order.index(self.anchor_profile)
            idx2 = self.profile_order.index(profile_name)
            low, high = min(idx1, idx2), max(idx1, idx2)
            self.selected_profiles = set(self.profile_order[low : high + 1])
            self.selected_profile_name = profile_name
        elif ctrl:
            # Ctrl + Click: toggle item selection
            if profile_name in self.selected_profiles:
                if len(self.selected_profiles) > 1:
                    self.selected_profiles.remove(profile_name)
                    if self.selected_profile_name == profile_name:
                        self.selected_profile_name = next(iter(self.selected_profiles))
            else:
                self.selected_profiles.add(profile_name)
                self.selected_profile_name = profile_name
                self.anchor_profile = profile_name
        else:
            # Plain click: single item selection
            self.selected_profiles = {profile_name}
            self.anchor_profile = profile_name
            self.selected_profile_name = profile_name

        self.app.config_mgr.data["selected_profile"] = self.selected_profile_name
        self.app.config_mgr.save()
        self._update_selection_highlights()
        self._load_selected_tunnel_details()
        self._update_active_status_for_selected()

    def _select_tunnel(self, profile_name: str):
        if not profile_name or profile_name not in self.profile_order:
            return
        self.selected_profiles = {profile_name}
        self.anchor_profile = profile_name
        self.selected_profile_name = profile_name
        self.app.config_mgr.data["selected_profile"] = profile_name
        self.app.config_mgr.save()

        self._update_selection_highlights()
        self._load_selected_tunnel_details()
        self._update_active_status_for_selected()

    def _update_selection_highlights(self, is_dark: bool = None):
        if is_dark is None:
            is_dark = bool(self.app.config_mgr.data.get("dark_mode", False))

        theme_idx = 1 if is_dark else 0
        sel_bg = Theme.SELECTION_BG[theme_idx]
        sel_border = Theme.SELECTION_BORDER[theme_idx]
        panel_bg = Theme.PANEL_BG[theme_idx]
        text_fg = Theme.TEXT_MAIN[theme_idx]

        for p_name, widgets in getattr(self, "tunnel_rows", {}).items():
            is_sel = (p_name in self.selected_profiles)
            is_focus = (p_name == self.selected_profile_name)

            row_bg = sel_bg if is_sel else panel_bg
            border_color = sel_border if is_sel else panel_bg

            try:
                widgets["frame"].configure(
                    bg=row_bg,
                    highlightbackground=border_color,
                    highlightcolor=border_color,
                    highlightthickness=1
                )
                widgets["dot"].configure(bg=row_bg)
                widgets["name"].configure(
                    bg=row_bg,
                    fg=text_fg,
                    font=Theme.FONT_BODY_BOLD if is_focus else Theme.FONT_BODY
                )
            except Exception:
                pass

    def apply_theme(self, is_dark: bool):
        paned_bg = "#2d2d30" if is_dark else "#e5e5e5"
        try:
            self.paned.configure(bg=paned_bg)
        except Exception:
            pass
        self._update_selection_highlights(is_dark)
        self._update_tunnel_dots()

    def _update_active_status_for_selected(self):
        if not self.selected_profile_name:
            self.update_ui_status(False, {})
            return
        is_active = (self.selected_profile_name in self.app.active_tunnels)
        if not is_active:
            status = self.app.wg_service.get_tunnel_status(self.selected_profile_name)
            if status.get("is_running"):
                is_active = True
                self.app.active_tunnels.add(self.selected_profile_name)
                self.app._start_status_poller()
        else:
            status = self.app.wg_service.get_tunnel_status(self.selected_profile_name)
        self.update_ui_status(is_active, status)

    def _update_tunnel_dots(self):
        """Refreshes the shield/circle icons of all profiles according to active_tunnels."""
        is_dark = bool(self.app.config_mgr.data.get("dark_mode", False))
        for p_name, widgets in getattr(self, "tunnel_rows", {}).items():
            is_active = p_name in self.app.active_tunnels
            img = self.photo_dot_active if is_active else self.photo_dot_inactive
            try:
                if img:
                    widgets["dot"].configure(image=img)
                    widgets["dot"].image = img
                else:
                    dot_color = Theme.ACTIVE_GREEN[1 if is_dark else 0] if is_active else Theme.INACTIVE_GRAY[1 if is_dark else 0]
                    widgets["dot"].configure(fg=dot_color)
            except Exception:
                pass

    def _load_selected_tunnel_details(self):
        profile_name = self.selected_profile_name
        if not profile_name:
            self.lbl_grp_interface_title.configure(text="Interface: None")
            self.lbl_pubkey_val.configure(text="")
            self.lbl_listenport_val.configure(text="")
            self.lbl_addresses_val.configure(text="")
            self.lbl_dns_val.configure(text="")
            self.lbl_peer_pubkey.configure(text="")
            self.lbl_peer_psk.configure(text="")
            self.lbl_peer_allowedips.configure(text="")
            self.lbl_peer_endpoint.configure(text="")
            self.lbl_peer_keepalive.configure(text="")
            self.txt_config.delete("1.0", "end")
            return

        content = self.app.config_mgr.get_profile_content(profile_name)
        parsed = self.app.wg_service.parse_config_sections(content)
        intf = parsed.get("interface", {})
        peer = parsed.get("peer", {})

        # Interface groupbox
        self.lbl_grp_interface_title.configure(text=f"Interface: {profile_name}")
        priv_key = intf.get("PrivateKey", "")
        pub_key = self.app.wg_service.get_public_key(priv_key)
        self.lbl_pubkey_val.configure(text=pub_key or "(derived from key)")

        # Listen port: check active runtime port or declared config port
        cfg_port = intf.get("ListenPort", "")
        if profile_name in self.app.active_tunnels:
            active_port = self.app.wg_service.get_listen_port(profile_name)
            self.lbl_listenport_val.configure(text=active_port or cfg_port or "None")
        else:
            self.lbl_listenport_val.configure(text=cfg_port or "None")

        self.lbl_addresses_val.configure(text=intf.get("Address", "None"))
        self.lbl_dns_val.configure(text=intf.get("DNS", "None"))

        # Peer groupbox
        self.lbl_peer_pubkey.configure(text=peer.get("PublicKey", "None"))
        psk_val = "enabled" if peer.get("PresharedKey") else "none"
        self.lbl_peer_psk.configure(text=psk_val)
        self.lbl_peer_allowedips.configure(text=peer.get("AllowedIPs", "0.0.0.0/0, ::/0"))
        self.lbl_peer_endpoint.configure(text=peer.get("Endpoint", "None"))
        self.lbl_peer_keepalive.configure(text=peer.get("PersistentKeepalive", "None"))

        # Update Config Editor text
        self.txt_config.delete("1.0", "end")
        self.txt_config.insert("1.0", content)

    def _toggle_edit_mode(self):
        if self.is_editing_config:
            # Switch back to details view
            self.editor_frame.grid_forget()
            self.details_frame.grid(row=0, column=0, sticky="nsew", padx=(4, 10), pady=(10, 10))
            self.is_editing_config = False
        else:
            # Switch to editor view
            self.details_frame.grid_forget()
            self.editor_frame.grid(row=0, column=0, sticky="nsew", padx=(4, 10), pady=(10, 10))
            self.is_editing_config = True

    def _save_editor_config(self):
        if not self.selected_profile_name:
            return
        content = self.txt_config.get("1.0", "end").strip()
        self.app.config_mgr.save_profile(self.selected_profile_name, content)
        self._toggle_edit_mode()
        self._load_selected_tunnel_details()
        messagebox.showinfo("Saved", f"Configuration for '{self.selected_profile_name}' saved successfully!")

    def _on_add_tunnel_clicked(self):
        file_paths = filedialog.askopenfilenames(
            title="Import WireGuard Tunnel Configuration(s)",
            filetypes=[
                ("WireGuard Configs (*.conf, *.zip)", "*.conf;*.zip"),
                ("WireGuard Config (*.conf)", "*.conf"),
                ("Zip Archives (*.zip)", "*.zip"),
                ("All files (*.*)", "*.*")
            ]
        )
        if not file_paths:
            return
        self.import_tunnel_files(file_paths)

    def import_tunnel_files(self, file_paths: list) -> list:
        """Imports .conf files or .zip archives (or directory contents) into FireGuard profiles."""
        if not file_paths:
            return []

        imported_names = []
        errors = []

        for f_path in file_paths:
            if os.path.isdir(f_path):
                for root, _, files in os.walk(f_path):
                    for fn in files:
                        if fn.lower().endswith((".conf", ".zip")):
                            full_p = os.path.join(root, fn)
                            imported_names.extend(self.import_tunnel_files([full_p]))
                continue

            if f_path.lower().endswith(".zip"):
                try:
                    with zipfile.ZipFile(f_path, "r") as zf:
                        for member in zf.infolist():
                            if member.filename.lower().endswith(".conf") and not member.is_dir():
                                base_name = os.path.splitext(os.path.basename(member.filename))[0]
                                if not base_name:
                                    continue
                                try:
                                    content = zf.read(member).decode("utf-8", errors="replace")
                                    self.app.config_mgr.save_profile(base_name, content)
                                    imported_names.append(base_name)
                                except Exception as ex:
                                    errors.append(f"{member.filename}: {ex}")
                except Exception as ex:
                    errors.append(f"{os.path.basename(f_path)}: {ex}")
            elif f_path.lower().endswith(".conf"):
                try:
                    with open(f_path, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read()
                    base_name = os.path.splitext(os.path.basename(f_path))[0]
                    self.app.config_mgr.save_profile(base_name, content)
                    imported_names.append(base_name)
                except Exception as ex:
                    errors.append(f"{os.path.basename(f_path)}: {ex}")

        if imported_names:
            self._refresh_tunnels_list()
            # Select the last imported tunnel
            last_p = imported_names[-1]
            self._select_tunnel(last_p)
            if len(imported_names) > 1:
                self.selected_profiles = set(imported_names)
                self._update_selection_highlights()
            self.app.log_event("Tunnel", f"Imported {len(imported_names)} profile(s): {', '.join(imported_names)}")

        if errors:
            messagebox.showwarning("Import Warning", f"Some configurations could not be imported:\n" + "\n".join(errors[:5]))

        return imported_names

    def _delete_selected_tunnel(self):
        targets = [p for p in self.profile_order if p in self.selected_profiles]
        if not targets:
            if self.selected_profile_name:
                targets = [self.selected_profile_name]
            else:
                return

        if len(targets) == 1:
            title = "Delete Tunnel"
            msg = f"Are you sure you want to delete tunnel '{targets[0]}'?"
        else:
            title = "Delete Tunnels"
            t_list = "\n".join(f"  • {t}" for t in targets[:8])
            if len(targets) > 8:
                t_list += f"\n  ...and {len(targets) - 8} more"
            msg = f"Are you sure you want to delete these {len(targets)} tunnels?\n\n{t_list}"

        if messagebox.askyesno(title, msg):
            for t in targets:
                if t in self.app.active_tunnels:
                    try:
                        self.app.disconnect_tunnel(t)
                    except Exception as e:
                        logger.error(f"Error disconnecting tunnel '{t}' during deletion: {e}")
                self.app.config_mgr.delete_profile(t)

            self.selected_profiles.clear()
            remaining = self.app.config_mgr.list_profiles()
            if remaining:
                self.selected_profile_name = remaining[0]
                self.selected_profiles = {remaining[0]}
                self.anchor_profile = remaining[0]
            else:
                self.selected_profile_name = ""
                self.anchor_profile = ""
            self._refresh_tunnels_list()

    def _open_profiles_folder(self):
        try:
            os.startfile(self.app.config_mgr.profiles_dir)
        except Exception:
            pass

    def _on_sash_released(self, event=None):
        try:
            coord = self.paned.sash_coord(0)
            if coord and len(coord) >= 1:
                w = coord[0]
                if w > 50 and hasattr(self.app, "config_mgr") and self.app.config_mgr:
                    self.app.config_mgr.data["left_pane_width"] = w
                    self.app.config_mgr.save()
        except Exception:
            pass

    def _toggle_tunnel(self):
        if not self.selected_profile_name:
            messagebox.showwarning("No Tunnel", "Please select a tunnel first.")
            return

        is_active = self.selected_profile_name in self.app.active_tunnels
        if not is_active:
            st = self.app.wg_service.get_tunnel_status(self.selected_profile_name)
            if st.get("is_running"):
                is_active = True
                self.app.active_tunnels.add(self.selected_profile_name)
        if is_active:
            # Deactivate ONLY this selected profile
            self.app.disconnect_tunnel(self.selected_profile_name)
        else:
            # Activate ONLY this selected profile
            config_text = self.app.config_mgr.get_profile_content(self.selected_profile_name)
            self.btn_activate.configure(state="disabled", text="Activating...")
            threading.Thread(
                target=self._async_activate,
                args=(self.selected_profile_name, config_text),
                daemon=True
            ).start()

    def _async_activate(self, p_name: str, config_text: str):
        try:
            success, msg = self.app.connect_tunnel(p_name, config_text)
        except Exception as e:
            logger.error(f"Error activating tunnel {p_name}: {e}", exc_info=True)
            success = False
            msg = f"Activation failed with error:\n{e}"
        self.after(0, lambda: self._activate_callback(success, msg, p_name))

    def _activate_callback(self, success: bool, msg: str, p_name: str):
        self.btn_activate.configure(state="normal")
        if not success:
            if p_name == self.selected_profile_name:
                self.update_ui_status(False, {})
            messagebox.showerror("Activation Failed", msg)
        else:
            if p_name == self.selected_profile_name:
                status = self.app.wg_service.get_tunnel_status(p_name)
                self.update_ui_status(True, status)
        self._update_tunnel_dots()

    def update_ui_status(self, is_connected: bool, status_data: dict):
        content = self.app.config_mgr.get_profile_content(self.selected_profile_name) if self.selected_profile_name else ""
        parsed = self.app.wg_service.parse_config_sections(content) if content else {}
        cfg_port = parsed.get("interface", {}).get("ListenPort", "")

        if is_connected:
            if self.img_dot_active:
                self.lbl_status_dot.configure(image=self.img_dot_active, text="")
            else:
                self.lbl_status_dot.configure(text="●", text_color=Theme.ACTIVE_GREEN)
            self.lbl_status_text.configure(text="Active", text_color=Theme.TEXT_MAIN)
            self.btn_activate.configure(
                text="Deactivate",
                text_color=Theme.DANGER,
                border_color=Theme.DANGER,
                hover_color=Theme.DANGER_HOVER
            )

            # Live listen port: check status_data, get_listen_port, or config
            port = status_data.get("listen_port")
            if not port and self.selected_profile_name:
                port = self.app.wg_service.get_listen_port(self.selected_profile_name)
            self.lbl_listenport_val.configure(text=port or cfg_port or "None")

            # Live peer metrics
            handshake = status_data.get("handshake", "None")
            self.lbl_peer_handshake.configure(text=handshake)
            rx = status_data.get("transfer_rx", "0 B")
            tx = status_data.get("transfer_tx", "0 B")
            self.lbl_peer_transfer.configure(text=f"{rx} received, {tx} sent")
        else:
            if self.img_dot_inactive:
                self.lbl_status_dot.configure(image=self.img_dot_inactive, text="")
            else:
                self.lbl_status_dot.configure(text="●", text_color=Theme.INACTIVE_GRAY)
            self.lbl_status_text.configure(text="Inactive", text_color=Theme.TEXT_MUTED)
            self.btn_activate.configure(
                text="Activate",
                text_color=Theme.PRIMARY_TEXT,
                border_color=Theme.PRIMARY,
                hover_color=Theme.PRIMARY_HOVER
            )
            self.lbl_listenport_val.configure(text=cfg_port or "None")
            self.lbl_peer_handshake.configure(text="")
            self.lbl_peer_transfer.configure(text="")
