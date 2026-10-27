"""
Windows Startup Manager for FireGuard VPN
Configures startup execution via Windows Task Scheduler (elevated, no UAC prompt)
and the Windows Startup folder as fallback.
"""

import logging
import os
import subprocess
import sys

logger = logging.getLogger("AutoStart")

TASK_NAME = "FireGuardAutoStart"


def get_paths():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    py_dir = os.path.dirname(sys.executable)
    pyw_bin = os.path.join(py_dir, "pythonw.exe")
    if not os.path.exists(pyw_bin):
        pyw_bin = sys.executable

    main_py = os.path.join(base_dir, "main.py")
    vbs_path = os.path.join(base_dir, "autostart.vbs")
    return base_dir, pyw_bin, main_py, vbs_path


def create_vbs_launcher(base_dir: str, pyw_bin: str, main_py: str, vbs_path: str):
    """Creates a silent VBS launcher that runs main.py with --minimized."""
    vbs_content = (
        'Set WshShell = CreateObject("WScript.Shell")\r\n'
        f'WshShell.CurrentDirectory = "{base_dir}"\r\n'
        f'WshShell.Run """{pyw_bin}"" ""{main_py}"" --minimized", 0, False\r\n'
    )
    with open(vbs_path, "w", encoding="utf-8") as f:
        f.write(vbs_content)
    logger.info(f"Created silent launcher: {vbs_path}")


def enable_autostart() -> bool:
    """Enables Launch on Startup with highest privileges (no UAC prompt on boot)."""
    is_frozen = getattr(sys, "frozen", False)
    if is_frozen:
        exe_path = sys.executable
        base_dir = os.path.dirname(exe_path)
        tr_arg = f'"{exe_path}" --minimized'
    else:
        base_dir, pyw_bin, main_py, vbs_path = get_paths()
        create_vbs_launcher(base_dir, pyw_bin, main_py, vbs_path)
        tr_arg = f'wscript.exe "{vbs_path}"'

    success = False

    # 1. Register Task Scheduler task running at user logon with highest privileges
    try:
        cmd = [
            "schtasks", "/create",
            "/tn", TASK_NAME,
            "/tr", tr_arg,
            "/sc", "onlogon",
            "/rl", "highest",
            "/f"
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0:
            logger.info("Task Scheduler auto-start registered successfully.")
            success = True
        else:
            logger.warning(f"schtasks returned {res.returncode}: {res.stderr.strip()}")
    except Exception as e:
        logger.error(f"Error registering schtasks: {e}")

    # 2. Add fallback shortcut to Windows Startup folder
    try:
        startup_dir = os.path.join(
            os.getenv("APPDATA", ""),
            r"Microsoft\Windows\Start Menu\Programs\Startup"
        )
        if os.path.exists(startup_dir):
            shortcut_path = os.path.join(startup_dir, "FireGuard.lnk")
            if is_frozen:
                ps_cmd = (
                    f"$Wsh = New-Object -ComObject WScript.Shell; "
                    f"$s = $Wsh.CreateShortcut('{shortcut_path}'); "
                    f"$s.TargetPath = '{exe_path}'; "
                    f"$s.Arguments = '--minimized'; "
                    f"$s.WorkingDirectory = '{base_dir}'; "
                    f"$s.Description = 'FireGuard VPN AutoStart'; "
                    f"$s.IconLocation = '{exe_path},0'; "
                    f"$s.Save()"
                )
            else:
                ico_path = os.path.join(base_dir, "ui", "assets", "fireguard_v2.ico")
                ps_cmd = (
                    f"$Wsh = New-Object -ComObject WScript.Shell; "
                    f"$s = $Wsh.CreateShortcut('{shortcut_path}'); "
                    f"$s.TargetPath = 'wscript.exe'; "
                    f"$s.Arguments = '`\"{vbs_path}`\"'; "
                    f"$s.WorkingDirectory = '{base_dir}'; "
                    f"$s.Description = 'FireGuard VPN AutoStart'; "
                )
                if os.path.exists(ico_path):
                    ps_cmd += f"$s.IconLocation = '{ico_path},0'; "
                ps_cmd += "$s.Save()"
            subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True)
            logger.info(f"Startup folder shortcut registered: {shortcut_path}")
            success = True
    except Exception as e:
        logger.error(f"Error creating startup shortcut: {e}")

    return success


def disable_autostart() -> bool:
    """Disables Launch on Startup."""
    try:
        subprocess.run(["schtasks", "/delete", "/tn", TASK_NAME, "/f"], capture_output=True)
    except Exception:
        pass

    try:
        startup_dir = os.path.join(
            os.getenv("APPDATA", ""),
            r"Microsoft\Windows\Start Menu\Programs\Startup"
        )
        shortcut_path = os.path.join(startup_dir, "FireGuard.lnk")
        if os.path.exists(shortcut_path):
            os.remove(shortcut_path)
    except Exception:
        pass

    return True


def is_autostart_enabled() -> bool:
    """Checks if autostart task or shortcut is registered."""
    try:
        res = subprocess.run(["schtasks", "/query", "/tn", TASK_NAME], capture_output=True, text=True)
        if res.returncode == 0:
            return True
    except Exception:
        pass

    startup_dir = os.path.join(
        os.getenv("APPDATA", ""),
        r"Microsoft\Windows\Start Menu\Programs\Startup"
    )
    shortcut_path = os.path.join(startup_dir, "FireGuard.lnk")
    return os.path.exists(shortcut_path)
