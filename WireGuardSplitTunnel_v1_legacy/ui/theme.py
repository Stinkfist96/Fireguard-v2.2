"""
UI Theme and Color Constants matching official WireGuard Windows Client,
with full Light Mode and Dark Mode support.
"""


class Theme:
    # WireGuard Brand & Accent Colors
    PRIMARY = ("#0078d4", "#2997ff")           # WireGuard Windows Blue
    PRIMARY_HOVER = ("#e5f1fb", "#1a3b5c")     # Blue hover
    PRIMARY_TEXT = ("#0078d4", "#2997ff")

    # Status Colors
    ACTIVE_GREEN = ("#28a745", "#30d158")      # Green dot for active tunnel
    INACTIVE_GRAY = ("#b0b0b0", "#737373")     # Gray dot for inactive tunnel
    DANGER = ("#d9534f", "#ff453a")            # Red for disconnect / delete
    DANGER_HOVER = ("#fdf2f2", "#3d1418")

    # Window & Card Backgrounds
    WINDOW_BG = ("#ffffff", "#1e1e1e")         # Outer window & tabview container
    PANEL_BG = ("#ffffff", "#252526")          # Inner panels, scroll frames, list backgrounds
    CARD_BG = ("#ffffff", "#2d2d30")           # Groupboxes & cards
    CARD_HEADER = ("#f8f9fa", "#252526")       # Card headers
    BORDER = ("#d0d0d0", "#3e3e42")            # Border gray
    BORDER_LIGHT = ("#e5e5e5", "#333337")      # Inner light divider borders
    INPUT_BG = ("#ffffff", "#1e1e1e")          # Entry & text input fields

    # Tabs styling
    TAB_BG = ("#f0f0f0", "#2d2d30")
    TAB_SELECTED = ("#ffffff", "#3e3e42")
    TAB_HOVER = ("#e5e5e5", "#38383b")

    # Buttons
    BTN_BG = ("#ffffff", "#333337")
    BTN_HOVER = ("#f0f0f0", "#3e3e42")
    BTN_BORDER = ("#c0c0c0", "#454548")

    # Row Backgrounds & Item Selection
    ROW_BG = ("#fcfcfc", "#28282b")
    SELECTION_BG = ("#cce8ff", "#094771")      # Windows item selection
    SELECTION_BORDER = ("#99d1ff", "#1177bb")

    # Text Colors
    TEXT_MAIN = ("#000000", "#f0f0f0")
    TEXT_MUTED = ("#555555", "#aaaaaa")
    TEXT_DIM = ("#888888", "#777777")
    TEXT_INVERSE = ("#ffffff", "#1e1e1e")

    # Font definitions (Windows Segoe UI & Consolas)
    FONT_FAMILY = "Segoe UI"
    FONT_TITLE = ("Segoe UI", 16, "bold")
    FONT_SUBTITLE = ("Segoe UI", 13, "bold")
    FONT_BODY = ("Segoe UI", 11)
    FONT_BODY_BOLD = ("Segoe UI", 11, "bold")
    FONT_SMALL = ("Segoe UI", 9)
    FONT_MONO = ("Consolas", 10)
