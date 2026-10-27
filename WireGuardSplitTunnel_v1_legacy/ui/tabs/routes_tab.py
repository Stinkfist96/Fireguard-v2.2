"""
Active Bypass Routes Tab: Displays live dynamically injected host routes
and subnet routes bypassing the WireGuard tunnel.
Styled matching official WireGuard client.
"""

from tkinter import messagebox
import customtkinter as ctk

from ui.theme import Theme


class RoutesTab(ctk.CTkFrame):
    def __init__(self, master, app_controller):
        super().__init__(master, fg_color="transparent")
        self.app = app_controller

        self._create_widgets()

    def _create_widgets(self):
        # Header Box
        header_card = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        header_card.pack(fill="x", padx=10, pady=(10, 5))

        top_row = ctk.CTkFrame(header_card, fg_color="transparent")
        top_row.pack(fill="x", padx=12, pady=8)

        self.lbl_title = ctk.CTkLabel(
            top_row,
            text="Active Bypass Host Routes (0)",
            font=Theme.FONT_SUBTITLE,
            text_color=Theme.TEXT_MAIN
        )
        self.lbl_title.pack(side="left")

        btn_flush = ctk.CTkButton(
            top_row,
            text="Clear All Routes",
            command=self._flush_routes,
            width=110,
            height=26,
            font=Theme.FONT_SMALL,
            text_color=Theme.DANGER,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.DANGER_HOVER,
            border_color=Theme.DANGER,
            border_width=1,
            corner_radius=2
        )
        btn_flush.pack(side="right", padx=(5, 0))

        btn_refresh = ctk.CTkButton(
            top_row,
            text="Refresh",
            command=self.refresh_table,
            width=80,
            height=26,
            font=Theme.FONT_SMALL,
            text_color=Theme.TEXT_MAIN,
            fg_color=Theme.BTN_BG,
            hover_color=Theme.BTN_HOVER,
            border_color=Theme.BTN_BORDER,
            border_width=1,
            corner_radius=2
        )
        btn_refresh.pack(side="right", padx=5)

        lbl_info = ctk.CTkLabel(
            header_card,
            text=(
                "These /32 host routes are dynamically injected into Windows routing table. Because /32 has highest prefix "
                "priority, packets to these IPs exit directly via your physical gateway without entering WireGuard."
            ),
            font=Theme.FONT_SMALL,
            text_color=Theme.TEXT_MUTED,
            justify="left",
            wraplength=380
        )
        lbl_info.pack(fill="x", padx=12, pady=(0, 8))

        # Table Header
        tbl_header = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_HEADER,
            border_color=Theme.BORDER,
            border_width=1,
            height=28,
            corner_radius=2
        )
        tbl_header.pack(fill="x", padx=10, pady=(5, 2))

        ctk.CTkLabel(tbl_header, text="Target IP / CIDR", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN, width=130, anchor="w").pack(side="left", padx=(10, 5))
        ctk.CTkLabel(tbl_header, text="Source Domain / Rule", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN, width=140, anchor="w").pack(side="left", padx=5)
        ctk.CTkLabel(tbl_header, text="Physical Gateway", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN, width=110, anchor="w").pack(side="left", padx=5)
        ctk.CTkLabel(tbl_header, text="Injected At", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN, width=80, anchor="w").pack(side="left", padx=5)

        # Scrollable Table Body
        self.scroll_table = ctk.CTkScrollableFrame(
            self,
            fg_color=Theme.PANEL_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.scroll_table.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def refresh_table(self):
        for widget in self.scroll_table.winfo_children():
            widget.destroy()

        routes = self.app.route_manager.get_active_routes_list()
        self.lbl_title.configure(text=f"Active Bypass Host Routes ({len(routes)})")

        if not routes:
            empty_lbl = ctk.CTkLabel(
                self.scroll_table,
                text="No active bypass routes injected yet.\nStart the tunnel and browse any *.ir website to see dynamic routes appear here!",
                font=Theme.FONT_BODY,
                text_color=Theme.TEXT_DIM,
                justify="center"
            )
            empty_lbl.pack(pady=40)
            return

        for idx, item in enumerate(routes):
            row = ctk.CTkFrame(
                self.scroll_table,
                fg_color=Theme.ROW_BG if idx % 2 == 0 else Theme.CARD_BG,
                border_color=Theme.BORDER_LIGHT,
                border_width=1,
                corner_radius=2
            )
            row.pack(fill="x", pady=1, padx=2)

            ctk.CTkLabel(row, text=item["target"], font=Theme.FONT_MONO, text_color=Theme.TEXT_MAIN, width=130, anchor="w").pack(side="left", padx=(10, 5), pady=3)
            ctk.CTkLabel(row, text=item.get("domain", "N/A"), font=Theme.FONT_BODY, text_color=Theme.TEXT_MUTED, width=140, anchor="w").pack(side="left", padx=5, pady=3)
            ctk.CTkLabel(row, text=item.get("gateway", "N/A"), font=Theme.FONT_MONO, text_color=Theme.TEXT_MUTED, width=110, anchor="w").pack(side="left", padx=5, pady=3)
            ctk.CTkLabel(row, text=item.get("added_at", ""), font=Theme.FONT_SMALL, text_color=Theme.TEXT_DIM, width=80, anchor="w").pack(side="left", padx=5, pady=3)

    def _flush_routes(self):
        if messagebox.askyesno("Confirm Flush", "Remove all dynamically injected bypass routes from Windows routing table?"):
            count = self.app.route_manager.cleanup_all_routes()
            self.refresh_table()
            self.app.log_event("RouteManager", f"Manually flushed {count} bypass routes")
