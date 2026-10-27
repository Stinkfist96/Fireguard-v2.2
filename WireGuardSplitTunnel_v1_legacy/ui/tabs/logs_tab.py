"""
Logs Tab: Matches the official WireGuard Log view.
Features monospace system log, auto-scroll toggle, search filter, and export.
"""

from tkinter import filedialog
import customtkinter as ctk

from ui.theme import Theme


class LogsTab(ctk.CTkFrame):
    def __init__(self, master, app_controller):
        super().__init__(master, fg_color="transparent")
        self.app = app_controller

        self._create_widgets()

    def _create_widgets(self):
        # Header controls
        header = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        header.pack(fill="x", padx=10, pady=(10, 5))

        top_row = ctk.CTkFrame(header, fg_color="transparent")
        top_row.pack(fill="x", padx=12, pady=6)

        self.lbl_title = ctk.CTkLabel(top_row, text="Event Log", font=Theme.FONT_SUBTITLE, text_color=Theme.TEXT_MAIN)
        self.lbl_title.pack(side="left")

        btn_clear = ctk.CTkButton(
            top_row,
            text="Clear Log",
            command=self.clear_logs,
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
        btn_clear.pack(side="right", padx=(5, 0))

        btn_export = ctk.CTkButton(
            top_row,
            text="Export...",
            command=self._export_logs,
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
        btn_export.pack(side="right", padx=5)

        self.sw_autoscroll = ctk.CTkSwitch(
            top_row,
            text="Auto-scroll",
            font=Theme.FONT_SMALL,
            text_color=Theme.TEXT_MAIN,
            progress_color=Theme.PRIMARY,
            width=80
        )
        self.sw_autoscroll.pack(side="right", padx=10)
        self.sw_autoscroll.select()

        # Search Bar
        search_frame = ctk.CTkFrame(self, fg_color="transparent")
        search_frame.pack(fill="x", padx=10, pady=(0, 4))

        ctk.CTkLabel(search_frame, text="Filter:", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN).pack(side="left", padx=(5, 5))
        self.entry_filter = ctk.CTkEntry(
            search_frame,
            placeholder_text="Filter log entries...",
            font=Theme.FONT_BODY,
            fg_color=Theme.INPUT_BG,
            text_color=Theme.TEXT_MAIN,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.entry_filter.pack(side="left", fill="x", expand=True, padx=5)
        self.entry_filter.bind("<KeyRelease>", lambda e: self._apply_filter())

        # Log Text Box
        self.txt_logs = ctk.CTkTextbox(
            self,
            font=Theme.FONT_MONO,
            wrap="none",
            fg_color=Theme.INPUT_BG,
            text_color=Theme.TEXT_MAIN,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.txt_logs.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self.all_logs = []

    def append_log(self, timestamp: str, source: str, message: str):
        line = f"[{timestamp}] [{source.upper():<10}] {message}\n"
        self.all_logs.append(line)

        filter_text = self.entry_filter.get().strip().lower()
        if not filter_text or filter_text in line.lower():
            self.txt_logs.insert("end", line)
            if self.sw_autoscroll.get():
                self.txt_logs.see("end")

    def _apply_filter(self):
        filter_text = self.entry_filter.get().strip().lower()
        self.txt_logs.delete("1.0", "end")
        for line in self.all_logs:
            if not filter_text or filter_text in line.lower():
                self.txt_logs.insert("end", line)
        if self.sw_autoscroll.get():
            self.txt_logs.see("end")

    def clear_logs(self):
        self.all_logs.clear()
        self.txt_logs.delete("1.0", "end")

    def _export_logs(self):
        path = filedialog.asksaveasfilename(
            title="Save Logs",
            defaultextension=".txt",
            filetypes=[("Text file", "*.txt"), ("All files", "*.*")]
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(self.all_logs)
