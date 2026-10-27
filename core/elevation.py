"""
Windows Administrator Privileges Utility
"""

import ctypes
import os
import subprocess
import sys


def is_admin() -> bool:
    """Check if the current process is running with Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """
    Relaunches the application with Administrator privileges via Windows native ShellExecuteW 'runas'.
    Preserves script path, working directory, and arguments.
    """
    if is_admin():
        return True

    is_frozen = getattr(sys, "frozen", False)
    if is_frozen:
        exe = sys.executable
        cwd = os.path.dirname(exe)
        parameters = " ".join([f'"{arg}"' for arg in sys.argv[1:]])
    else:
        script = os.path.abspath(sys.argv[0])
        cwd = os.path.dirname(script)
        exe = sys.executable
        extra_args = " ".join([f'"{arg}"' for arg in sys.argv[1:]])
        parameters = f'"{script}" {extra_args}'.strip()

    try:
        # 1. Native Windows ShellExecuteW with 'runas' verb
        ret = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            exe,
            parameters,
            cwd,
            1  # SW_SHOWNORMAL
        )
        if ret > 32:
            sys.exit(0)
    except Exception as e:
        print(f"ShellExecuteW elevation error: {e}")

    # 2. Robust fallback via PowerShell without broken quote nesting
    try:
        ps_cmd = f"Start-Process '{exe}' -ArgumentList '{parameters}' -WorkingDirectory '{cwd}' -Verb RunAs"
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            timeout=5
        )
        if res.returncode == 0:
            sys.exit(0)
    except Exception as e:
        print(f"Failed to elevate: {e}")

    return False
