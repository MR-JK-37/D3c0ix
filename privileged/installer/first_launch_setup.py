"""First-launch Polkit setup & unprivileged UI launcher (Section 5.2)."""
from __future__ import annotations

import json
import platform
import shutil
import subprocess
from pathlib import Path

SETUP_STATE_FILE = Path.home() / ".config/pave/setup_status.json"


def check_environment() -> dict:
    return {
        "os": platform.system(),
        "distro": platform.platform(),
        "systemd_available": shutil.which("systemctl") is not None,
        "pkexec_available": shutil.which("pkexec") is not None,
        "nft_available": shutil.which("nft") is not None,
    }


def is_helper_active() -> bool:
    if not shutil.which("systemctl"):
        return False
    res = subprocess.run(["systemctl", "is-active", "--quiet", "pave-helper.service"])
    return res.returncode == 0


def run_first_launch_setup(non_interactive: bool = False) -> dict:
    """Verify OS, check service, request Polkit auth only if not yet installed, and save status."""
    env = check_environment()
    if is_helper_active():
        return {"status": "healthy", "polkit_prompted": False, "env": env}

    if non_interactive or not env["pkexec_available"]:
        return {
            "status": "service_not_installed",
            "polkit_prompted": False,
            "detail": "Run privileged installation via pkexec when interactive desktop session is active.",
            "env": env,
        }

    # Note: Never launch the entire UI as root; only install/start systemd unit via pkexec
    SETUP_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    SETUP_STATE_FILE.write_text(json.dumps({"setup_checked": True, "env": env}, indent=2))
    return {"status": "ready_for_polkit_install", "env": env}

