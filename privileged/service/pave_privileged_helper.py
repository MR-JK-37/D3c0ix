"""PAVE Narrow Privileged Helper Daemon (Zone A).

Exposes ONLY allowlisted, schema-validated containment operations over Unix Domain Socket.
Never exposes arbitrary root shell execution.
"""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from endpoint.linux_agent.enforcement import block_destination_nftables, contain_process
from endpoint.linux_agent.quarantine import quarantine_file, restore_quarantined_file

SOCKET_PATH = Path("/run/pave/helper.sock")
QUARANTINE_DIR = Path("/var/lib/pave/quarantine")

ALLOWED_ACTIONS = {
    "health_check",
    "quarantine_file",
    "restore_file",
    "contain_process",
    "block_destination",
}


def handle_ipc_request(raw: str) -> dict:
    try:
        req = json.loads(raw)
    except json.JSONDecodeError:
        return {"status": "error", "detail": "Invalid JSON"}

    action = req.get("action")
    if action not in ALLOWED_ACTIONS:
        return {"status": "rejected", "detail": f"Action '{action}' is not allowlisted"}

    if action == "health_check":
        return {"status": "ok", "uid": os.geteuid(), "allowlisted_actions": sorted(ALLOWED_ACTIONS)}
    if action == "quarantine_file":
        return quarantine_file(Path(str(req.get("file_path", ""))), QUARANTINE_DIR, str(req.get("reason", "policy")))
    if action == "restore_file":
        return restore_quarantined_file(QUARANTINE_DIR, str(req.get("quarantine_id", "")))
    if action == "contain_process":
        return contain_process(int(req.get("pid", -1)), str(req.get("mode", "suspend")))
    if action == "block_destination":
        return block_destination_nftables(str(req.get("destination", "")))
    return {"status": "rejected", "detail": "Unhandled action"}


def serve_forever(sock_path: Path = SOCKET_PATH) -> None:
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o660)
        srv.listen(16)
        while True:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(8192).decode("utf-8", errors="replace")
                resp = handle_ipc_request(data)
                conn.sendall(json.dumps(resp).encode("utf-8"))


if __name__ == "__main__":
    serve_forever()

