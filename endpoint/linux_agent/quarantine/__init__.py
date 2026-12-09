"""Verified file quarantine with chain-of-custody manifest and safe restoration (Section 5.4 & 7)."""
from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from shared.cryptography import sha256_file


def quarantine_file(file_path: Path, quarantine_dir: Path, reason: str) -> dict[str, Any]:
    """Move a confirmed malicious file to quarantine (chmod 0000) and record chain of custody."""
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    if not file_path.exists() or not file_path.is_file():
        return {"status": "failed", "detail": f"Target file does not exist: {file_path}"}

    try:
        digest = sha256_file(file_path)
        qid = f"q-{uuid.uuid4().hex[:12]}"
        q_blob = quarantine_dir / f"{qid}.quar"
        q_meta = quarantine_dir / f"{qid}.json"

        shutil.move(str(file_path), str(q_blob))
        os.chmod(q_blob, 0o000)

        manifest = {
            "quarantine_id": qid,
            "original_path": str(file_path),
            "quarantined_path": str(q_blob),
            "sha256": digest,
            "reason": reason,
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
            "original_removed": not file_path.exists(),
            "quarantine_exists": q_blob.exists(),
        }
        q_meta.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        verified = (not file_path.exists()) and q_blob.exists()
        return {
            "status": "verified" if verified else "failed",
            "detail": "File moved to quarantine with 0000 permissions" if verified else "Post-quarantine verification failed",
            "manifest": manifest,
        }
    except Exception as exc:
        return {"status": "failed", "detail": f"Quarantine error: {exc}"}


def restore_quarantined_file(quarantine_dir: Path, quarantine_id: str) -> dict[str, Any]:
    """Restore a quarantined file to its original path after verifying SHA-256."""
    q_meta = quarantine_dir / f"{quarantine_id}.json"
    q_blob = quarantine_dir / f"{quarantine_id}.quar"
    if not q_meta.exists() or not q_blob.exists():
        return {"status": "failed", "detail": f"Quarantine record {quarantine_id} not found"}

    try:
        manifest = json.loads(q_meta.read_text(encoding="utf-8"))
        os.chmod(q_blob, 0o600)
        actual_sha = sha256_file(q_blob)
        if actual_sha != manifest["sha256"]:
            os.chmod(q_blob, 0o000)
            return {"status": "failed", "detail": "Chain-of-custody SHA-256 mismatch on restore"}
        orig = Path(manifest["original_path"])
        orig.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(q_blob), str(orig))
        q_meta.unlink(missing_ok=True)
        return {"status": "restored", "restored_path": str(orig), "sha256": actual_sha}
    except Exception as exc:
        return {"status": "failed", "detail": f"Restore error: {exc}"}

