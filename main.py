"""
WireGuard Windows Split Tunnel Application Entry Point
Supports wildcard domain bypass (*.ir), IP CIDR bypass, and WireGuard graphical UI.
Always runs with Administrator privileges.
"""

import logging
import os
import sys

# Ensure root directory is on sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.elevation import is_admin, relaunch_as_admin


def setup_logging():
    if getattr(sys, "frozen", False):
        app_data = os.getenv("APPDATA", os.path.expanduser("~"))
        log_dir = os.path.join(app_data, "WireGuardSplitTunnel")
        os.makedirs(log_dir, exist_ok=True)
        log_file = os.path.join(log_dir, "app.log")
    else:
        log_file = os.path.join(BASE_DIR, "app.log")

    handlers = [logging.FileHandler(log_file, encoding="utf-8")]
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
        datefmt="%H:%M:%S",
        handlers=handlers
    )


def main():
    setup_logging()
    logger = logging.getLogger("Main")

    try:
        # 1. Check if an instance of FireGuard is already running (e.g. minimized in tray)
        from core.single_instance import SingleInstanceManager
        si = SingleInstanceManager()
        cmd_files = [arg for arg in sys.argv[1:] if not arg.startswith("-") and os.path.exists(arg)]
        if si.is_already_running(cmd_files):
            logger.info("Another instance of FireGuard is already running. Signaled existing instance.")
            sys.exit(0)

        # 2. Enforce: Always run as administrator
        if not is_admin():
            logger.info("Application requires Administrator privileges. Launching UAC elevation prompt...")
            relaunch_as_admin()
            sys.exit(0)

        logger.info("Running with Administrator privileges.")

        # Explicit AppUserModelID ensures Windows taskbar displays the Fireguard icon instead of python.exe
        try:
            import ctypes
            app_id = "fireguard.windows.vpn.app"
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
        except Exception:
            pass

        from ui.app import WireGuardApp
        app = WireGuardApp()
        app.mainloop()
    except Exception as e:
        import traceback
        err_msg = traceback.format_exc()
        logger.critical(f"Unhandled exception in main:\n{err_msg}")
        try:
            import tkinter.messagebox as mb
            mb.showerror("Application Error", f"FireGuard encountered an error:\n\n{e}\n\nSee app.log for details.")
        except Exception:
            pass


if __name__ == "__main__":
    main()
