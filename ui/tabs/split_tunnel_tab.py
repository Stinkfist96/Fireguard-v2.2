"""
Split Tunneling (Bypass Mode) Configuration Tab
Allows configuring wildcard domain patterns (*.ir, *.domain), exact domains, and IP CIDRs.
Styled to match the clean WireGuard Windows client.
"""

import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk

from ui.theme import Theme


class SplitTunnelTab(ctk.CTkFrame):
    def __init__(self, master, app_controller):
        super().__init__(master, fg_color="transparent")
        self.app = app_controller

        self._create_widgets()
        self._refresh_rules_list()

    def _create_widgets(self):
        # Top Box: Enable switch & Explanation
        top_card = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        top_card.pack(fill="x", padx=10, pady=(10, 5))

        top_row = ctk.CTkFrame(top_card, fg_color="transparent")
        top_row.pack(fill="x", padx=15, pady=8)

        self.sw_split_tunnel = ctk.CTkSwitch(
            top_row,
            text="Enable Split Tunneling (Bypass Mode)",
            font=Theme.FONT_SUBTITLE,
            text_color=Theme.TEXT_MAIN,
            progress_color=Theme.PRIMARY,
            command=self._on_toggle_split_tunnel
        )
        self.sw_split_tunnel.pack(side="left")
        if self.app.config_mgr.data.get("split_tunnel_enabled", True):
            self.sw_split_tunnel.select()
        else:
            self.sw_split_tunnel.deselect()

        lbl_desc = ctk.CTkLabel(
            top_card,
            text=(
                "When enabled, all traffic matching your wildcard rules (e.g. '*.ir') or IP subnets bypasses the WireGuard "
                "tunnel and exits directly via your physical network adapter (Wi-Fi / Ethernet)."
            ),
            font=Theme.FONT_SMALL,
            text_color=Theme.TEXT_MUTED,
            justify="left",
            wraplength=380
        )
        lbl_desc.pack(fill="x", padx=15, pady=(0, 8))

        # Add Rule Row
        add_frame = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        add_frame.pack(fill="x", padx=10, pady=5)

        lbl_add = ctk.CTkLabel(add_frame, text="Add Bypass Rule:", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN)
        lbl_add.pack(side="left", padx=(15, 10), pady=10)

        self.entry_rule = ctk.CTkEntry(
            add_frame,
            placeholder_text="e.g.  *.ir  |  *.bankmellat.ir  |  digikala.com  |  192.168.1.0/24",
            width=200,
            font=Theme.FONT_BODY,
            fg_color=Theme.INPUT_BG,
            text_color=Theme.TEXT_MAIN,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.entry_rule.pack(side="left", fill="x", expand=True, padx=5, pady=10)
        self.entry_rule.bind("<Return>", lambda e: self._add_rule())

        btn_add = ctk.CTkButton(
            add_frame,
            text="Add Rule",
            command=self._add_rule,
            font=Theme.FONT_BODY_BOLD,
            width=90,
            height=28,
            text_color=Theme.TEXT_INVERSE,
            fg_color=Theme.PRIMARY,
            hover_color=Theme.PRIMARY_HOVER,
            corner_radius=2
        )
        btn_add.pack(side="left", padx=10, pady=10)

        # Preset Quick Buttons Row
        preset_frame = ctk.CTkFrame(self, fg_color="transparent")
        preset_frame.pack(fill="x", padx=10, pady=2)

        ctk.CTkLabel(preset_frame, text="Quick Presets:", font=Theme.FONT_SMALL, text_color=Theme.TEXT_MUTED).pack(side="left", padx=(5, 8))

        presets = [
            ("*.ir (All .ir domains)", "*.ir"),
            ("Iranian Banking (*.shaparak.ir)", "*.shaparak.ir"),
            ("Aparat & Filimo", "*.aparat.com"),
            ("Local LAN (192.168.0.0/16)", "192.168.0.0/16"),
            ("Speedtest (*.speedtest.net)", "*.speedtest.net")
        ]
        for title, val in presets:
            btn = ctk.CTkButton(
                preset_frame,
                text=title,
                command=lambda v=val: self._add_preset_rule(v),
                height=24,
                font=Theme.FONT_SMALL,
                text_color=Theme.TEXT_MAIN,
                fg_color=Theme.BTN_BG,
                hover_color=Theme.BTN_HOVER,
                border_color=Theme.BTN_BORDER,
                border_width=1,
                corner_radius=2
            )
            btn.pack(side="left", padx=2)

        # Rules List View Container
        list_container = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        list_container.pack(fill="both", expand=True, padx=10, pady=5)

        list_header = ctk.CTkFrame(list_container, fg_color="transparent")
        list_header.pack(fill="x", padx=12, pady=(8, 4))

        self.lbl_rule_count = ctk.CTkLabel(list_header, text="Active Bypass Rules (0)", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN)
        self.lbl_rule_count.pack(side="left")

        btn_reset = ctk.CTkButton(
            list_header,
            text="Reset to Defaults",
            command=self._reset_defaults,
            width=110,
            height=24,
            font=Theme.FONT_SMALL,
            text_color=Theme.TEXT_MAIN,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.BTN_HOVER,
            border_color=Theme.BTN_BORDER,
            border_width=1,
            corner_radius=2
        )
        btn_reset.pack(side="right")

        # Scrollable Frame for Rule Items
        self.scroll_rules = ctk.CTkScrollableFrame(list_container, fg_color=Theme.PANEL_BG, corner_radius=0)
        self.scroll_rules.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _on_toggle_split_tunnel(self):
        val = bool(self.sw_split_tunnel.get())
        self.app.config_mgr.data["split_tunnel_enabled"] = val
        self.app.config_mgr.save()
        self.app.log_event("Config", f"Split Tunneling set to: {'Enabled' if val else 'Disabled'}")

    def _add_rule(self):
        val = self.entry_rule.get().strip()
        if not val:
            return
        from core.wildcard_matcher import normalize_pattern_or_domain
        clean_val = normalize_pattern_or_domain(val)
        if not clean_val:
            return
        if self.app.config_mgr.add_bypass_rule(clean_val):
            self.entry_rule.delete(0, "end")
            self._refresh_rules_list()
            self.app.update_matcher_rules()
            self.app.log_event("SplitTunnel", f"Added bypass rule: {clean_val}")
        else:
            messagebox.showinfo("Rule Exists", f"Rule '{clean_val}' is already in the list.")

    def _add_preset_rule(self, rule: str):
        if self.app.config_mgr.add_bypass_rule(rule):
            self._refresh_rules_list()
            self.app.update_matcher_rules()
            self.app.log_event("SplitTunnel", f"Added preset rule: {rule}")

    def _delete_rule(self, rule: str):
        if self.app.config_mgr.remove_bypass_rule(rule):
            self._refresh_rules_list()
            self.app.update_matcher_rules()
            self.app.log_event("SplitTunnel", f"Removed bypass rule: {rule}")

    def _reset_defaults(self):
        if messagebox.askyesno("Confirm Reset", "Reset bypass rules to default (*.ir, LAN subnets)?"):
            from core.config_manager import DEFAULT_BYPASS_RULES
            self.app.config_mgr.set_bypass_rules(list(DEFAULT_BYPASS_RULES))
            self._refresh_rules_list()
            self.app.update_matcher_rules()
            self.app.log_event("SplitTunnel", "Reset bypass rules to defaults")

    def apply_theme(self, is_dark: bool):
        self._refresh_rules_list(is_dark)

    def _refresh_rules_list(self, is_dark: bool = None):
        for widget in self.scroll_rules.winfo_children():
            widget.destroy()

        rules = self.app.config_mgr.get_bypass_rules()
        self.lbl_rule_count.configure(text=f"Active Bypass Rules ({len(rules)})")

        if is_dark is None:
            is_dark = bool(hasattr(self.app, "config_mgr") and self.app.config_mgr and self.app.config_mgr.data.get("dark_mode", False))
        row_bg_even = Theme.ROW_BG[1 if is_dark else 0]
        row_bg_odd = Theme.CARD_BG[1 if is_dark else 0]
        text_fg = Theme.TEXT_MAIN[1 if is_dark else 0]

        for idx, rule in enumerate(rules):
            row_bg = row_bg_even if idx % 2 == 0 else row_bg_odd
            row = tk.Frame(self.scroll_rules, bg=row_bg, height=26)
            row.pack(fill="x", pady=1, padx=2)
            row.pack_propagate(False)

            # Badge
            if rule == "*.ir":
                badge_text = "WILDCARD TLD"
                badge_bg = "#0078d4"
            elif rule.startswith("*."):
                badge_text = "WILDCARD"
                badge_bg = "#5c6bc0"
            elif "/" in rule:
                badge_text = "IP CIDR"
                badge_bg = "#26a69a"
            else:
                badge_text = "DOMAIN"
                badge_bg = "#78909c"

            badge = tk.Label(
                row,
                text=badge_text,
                font=("Segoe UI", 8, "bold"),
                fg="#ffffff",
                bg=badge_bg,
                width=13,
                bd=0,
                highlightthickness=0
            )
            badge.pack(side="left", padx=(8, 4), pady=3)

            lbl_text = tk.Label(
                row,
                text=rule,
                font=Theme.FONT_BODY_BOLD,
                fg=text_fg,
                bg=row_bg,
                anchor="w",
                bd=0,
                highlightthickness=0
            )
            lbl_text.pack(side="left", padx=8, fill="x", expand=True)

            btn_del = tk.Label(
                row,
                text="❌",
                font=("Segoe UI", 9),
                fg="#d9534f",
                bg=row_bg,
                cursor="hand2",
                bd=0,
                highlightthickness=0,
                padx=6
            )
            btn_del.pack(side="right", padx=6)
            btn_del.bind("<Button-1>", lambda e, r=rule: self._delete_rule(r))
            hover_bg = "#fdf2f2" if not is_dark else "#3d2222"
            btn_del.bind("<Enter>", lambda e, b=btn_del, h=hover_bg: b.configure(bg=h))
            btn_del.bind("<Leave>", lambda e, b=btn_del, orig=row_bg: b.configure(bg=orig))
