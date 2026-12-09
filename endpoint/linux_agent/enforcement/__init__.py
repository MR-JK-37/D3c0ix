"""Verified process & scoped network containment with honest failure reporting (Section 5.4)."""
from __future__ import annotations

import ipaddress
import os
import shutil
import signal
import subprocess
from typing import Any
import psutil


def contain_process(pid: int, action: str = "suspend") -> dict[str, Any]:
    """Apply process containment (suspend via SIGSTOP or terminate via SIGKILL) and verify state.

    Never assumes sending SIGKILL means all malicious activity has stopped; verifies PID state.
    """
    if pid <= 1 or pid == os.getpid():
        return {"status": "failed", "detail": f"Refusing to contain protected PID {pid}"}

    try:
        proc = psutil.Process(pid)
        if action == "suspend":
            proc.suspend()
            new_status = proc.status()
            verified = new_status == psutil.STATUS_STOPPED
            return {
                "status": "verified" if verified else "failed",
                "action": "suspend",
                "pid": pid,
                "observed_state": new_status,
                "detail": "Process verified stopped (SIGSTOP)" if verified else f"Process state is {new_status}",
            }
        elif action == "terminate":
            proc.kill()
            try:
                proc.wait(timeout=2.0)
                gone = not psutil.pid_exists(pid)
            except psutil.TimeoutExpired:
                gone = False
            return {
                "status": "verified" if gone else "failed",
                "action": "terminate",
                "pid": pid,
                "detail": "Process verified terminated" if gone else "Process still exists after SIGKILL",
            }
        return {"status": "failed", "detail": f"Unsupported process action: {action}"}
    except psutil.NoSuchProcess:
        return {"status": "failed", "detail": f"Process {pid} no longer exists"}
    except psutil.AccessDenied:
        return {"status": "failed", "detail": f"Permission denied containing PID {pid} (requires privileged helper)"}
    except Exception as exc:
        return {"status": "failed", "detail": f"Process containment error: {exc}"}


def block_destination_nftables(ip_str: str) -> dict[str, Any]:
    """Apply scoped nftables egress block for a validated IPv4/IPv6 address and verify rule presence."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {"status": "failed", "detail": f"Invalid IP address: {ip_str}"}

    nft = shutil.which("nft")
    if not nft:
        return {"status": "failed", "detail": "nftables (nft) binary not installed on host"}

    family = "ip6" if ip_obj.version == 6 else "ip"
    try:
        # Ensure table & output chain exist
        subprocess.run([nft, "add", "table", "inet", "pave_containment"], check=True, capture_output=True, text=True)
        subprocess.run(
            [nft, "add", "chain", "inet", "pave_containment", "output", "{", "type", "filter", "hook", "output", "priority", "0", ";", "}"],
            check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [nft, "add", "rule", "inet", "pave_containment", "output", family, "daddr", str(ip_obj), "drop"],
            check=True, capture_output=True, text=True,
        )
        # Verify rule exists
        listed = subprocess.check_output([nft, "list", "table", "inet", "pave_containment"], text=True)
        verified = str(ip_obj) in listed
        return {
            "status": "verified" if verified else "failed",
            "action": "block_destination",
            "destination": str(ip_obj),
            "detail": f"nftables egress drop verified for {ip_obj}" if verified else "Rule not found in nftables table",
        }
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or str(exc)).strip()
        return {"status": "failed", "destination": str(ip_obj), "detail": f"nftables enforcement failed: {err}"}

