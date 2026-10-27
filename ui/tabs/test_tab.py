"""
Test Tab: Interactive Split Tunneling Simulator
Styled matching official WireGuard client.
"""

import threading
import dns.resolver
import customtkinter as ctk

from ui.theme import Theme
from core.wildcard_matcher import normalize_pattern_or_domain


class TestTab(ctk.CTkFrame):
    def __init__(self, master, app_controller):
        super().__init__(master, fg_color="transparent")
        self.app = app_controller

        self._create_widgets()

    def _create_widgets(self):
        # Input Card
        input_card = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        input_card.pack(fill="x", padx=10, pady=(10, 5))

        lbl_header = ctk.CTkLabel(
            input_card,
            text="Split Tunneling & Wildcard Rule Simulator",
            font=Theme.FONT_SUBTITLE,
            text_color=Theme.TEXT_MAIN
        )
        lbl_header.pack(anchor="w", padx=12, pady=(10, 2))

        lbl_sub = ctk.CTkLabel(
            input_card,
            text="Enter any domain or IP to verify whether it will be bypassed via *.ir or routed through WireGuard.",
            font=Theme.FONT_SMALL,
            text_color=Theme.TEXT_MUTED
        )
        lbl_sub.pack(anchor="w", padx=12, pady=(0, 8))

        # Test Input Row
        test_row = ctk.CTkFrame(input_card, fg_color="transparent")
        test_row.pack(fill="x", padx=12, pady=(0, 10))

        self.entry_domain = ctk.CTkEntry(
            test_row,
            placeholder_text="Enter domain, e.g. 'varzesh3.ir', 'ebanking.bankmellat.ir', 'google.com'",
            width=200,
            font=Theme.FONT_BODY,
            fg_color=Theme.INPUT_BG,
            text_color=Theme.TEXT_MAIN,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        self.entry_domain.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.entry_domain.insert(0, "varzesh3.ir")
        self.entry_domain.bind("<Return>", lambda e: self._run_test())

        self.btn_run = ctk.CTkButton(
            test_row,
            text="Test Rule",
            command=self._run_test,
            width=100,
            height=28,
            font=Theme.FONT_BODY_BOLD,
            text_color=Theme.TEXT_INVERSE,
            fg_color=Theme.PRIMARY,
            hover_color=Theme.PRIMARY_HOVER,
            corner_radius=2
        )
        self.btn_run.pack(side="left")

        # Quick Test Buttons
        quick_frame = ctk.CTkFrame(self, fg_color="transparent")
        quick_frame.pack(fill="x", padx=10, pady=2)

        ctk.CTkLabel(quick_frame, text="Quick Tests:", font=Theme.FONT_SMALL, text_color=Theme.TEXT_MUTED).pack(side="left", padx=(5, 8))

        quick_samples = [
            ("varzesh3.ir", "varzesh3.ir"),
            ("ebanking.bankmellat.ir", "ebanking.bankmellat.ir"),
            ("tehran.ir", "tehran.ir"),
            ("google.com", "google.com"),
            ("speedtest.net", "speedtest.net")
        ]
        for title, val in quick_samples:
            btn = ctk.CTkButton(
                quick_frame,
                text=title,
                command=lambda v=val: self._set_and_test(v),
                height=22,
                font=Theme.FONT_SMALL,
                text_color=Theme.TEXT_MAIN,
                fg_color=Theme.BTN_BG,
                hover_color=Theme.BTN_HOVER,
                border_color=Theme.BTN_BORDER,
                border_width=1,
                corner_radius=2
            )
            btn.pack(side="left", padx=2)

        # Results Box
        results_card = ctk.CTkFrame(
            self,
            fg_color=Theme.CARD_BG,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=2
        )
        results_card.pack(fill="both", expand=True, padx=10, pady=5)

        lbl_res_title = ctk.CTkLabel(results_card, text="Simulation Results", font=Theme.FONT_BODY_BOLD, text_color=Theme.TEXT_MAIN)
        lbl_res_title.pack(anchor="w", padx=12, pady=(8, 4))

        self.txt_results = ctk.CTkTextbox(
            results_card,
            font=Theme.FONT_MONO,
            wrap="word",
            fg_color=Theme.INPUT_BG,
            text_color=Theme.TEXT_MAIN,
            border_color=Theme.BORDER,
            border_width=1,
            corner_radius=0
        )
        self.txt_results.pack(fill="both", expand=True, padx=12, pady=(0, 10))

    def _set_and_test(self, domain: str):
        self.entry_domain.delete(0, "end")
        self.entry_domain.insert(0, domain)
        self._run_test()

    def _run_test(self):
        target = self.entry_domain.get().strip()
        if not target:
            return

        self.btn_run.configure(state="disabled", text="Testing...")
        self.txt_results.delete("1.0", "end")
        self.txt_results.insert("end", f"[*] Testing target: {target} ...\n\n")

        threading.Thread(target=self._async_test, args=(target,), daemon=True).start()

    def _async_test(self, target: str):
        clean_target = normalize_pattern_or_domain(target)
        matcher = self.app.matcher
        is_bypass, matched_rule = matcher.is_bypassed(clean_target)

        # Resolve via DoH
        resolved_ips = []
        dns_error = None
        try:
            import urllib.request, ssl, dns.message
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            q = dns.message.make_query(clean_target, "A")
            req = urllib.request.Request("https://dns.google/dns-query", data=q.to_wire(), headers={"Content-Type": "application/dns-message", "User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, context=ctx, timeout=3.0) as resp:
                r = dns.message.from_wire(resp.read())
                for rr in r.answer:
                    if rr.rdtype == dns.rdatatype.A:
                        for item in rr:
                            resolved_ips.append(item.address)
        except Exception as e:
            dns_error = str(e)

        lines = []
        lines.append(f"Target Input : {target}")
        if clean_target != target:
            lines.append(f"Clean Target : {clean_target}")
        lines.append(f"Matching Rule: {matched_rule if is_bypass else 'None'}")
        lines.append("-" * 60)

        if is_bypass:
            lines.append(f"DECISION: [✔ BYPASS MODE]")
            lines.append(f"Reason  : Matches wildcard pattern '{matched_rule}'!")
            lines.append(f"Routing : DIRECT via physical gateway ({self.app.route_manager.physical_gateway or 'Physical Gateway'})")
            lines.append(f"Tunnel  : WireGuard tunnel is BYPASSED for this traffic.")
        else:
            lines.append(f"DECISION: [✈ TUNNELED MODE]")
            lines.append(f"Reason  : Does not match any bypass wildcard rules.")
            lines.append(f"Routing : Encrypted & routed through WireGuard VPN tunnel.")

        lines.append("-" * 60)
        lines.append(f"DNS Resolution:")
        if resolved_ips:
            for ip in resolved_ips:
                is_active = ip in self.app.route_manager.active_routes
                route_status = "ACTIVE in Kernel Route Table" if is_active else "Will be injected on first packet"
                lines.append(f"  • IPv4 Address: {ip:<16} [{route_status}]")
        else:
            lines.append(f"  • Resolution Status: {dns_error or 'Could not resolve IP'}")

        lines.append("-" * 60)
        lines.append("Simulation Complete.")

        result_text = "\n".join(lines)
        self.after(0, lambda: self._finish_test(result_text))

    def _finish_test(self, result_text: str):
        self.txt_results.delete("1.0", "end")
        self.txt_results.insert("end", result_text)
        self.btn_run.configure(state="normal", text="Test Rule")
