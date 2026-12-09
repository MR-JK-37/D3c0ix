"""Deterministic local detection & offline policy cache for Linux endpoint (Section 5.3 & 15)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from shared.cryptography import sha256_file

SUSPICIOUS_CMD_PATTERNS = [
    ("RULE-REV-SHELL", re.compile(r"(bash\s+-i\s+>&\s*/dev/tcp/|nc\s+-e\s+/bin/(ba)?sh|python3?\s+-c\s+.*socket)", re.I), 0.92),
    ("RULE-PIPE-EXEC", re.compile(r"(curl|wget)\s+https?://[^\s]+\s*\|\s*(sh|bash)", re.I), 0.88),
    ("RULE-TMP-EXEC", re.compile(r"^(/tmp/|/dev/shm/|/var/tmp/)", re.I), 0.72),
    ("RULE-PERSIST-CRON", re.compile(r"(crontab\s+-|/etc/cron\.|systemctl\s+enable)", re.I), 0.75),
]


@dataclass
class OfflinePolicyCache:
    malicious_hashes: set[str] = field(default_factory=set)
    blocked_destinations: set[str] = field(default_factory=set)
    auto_quarantine_confidence: float = 0.85

    @classmethod
    def load(cls, path: Path) -> "OfflinePolicyCache":
        if not path.exists():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return cls(
                malicious_hashes=set(data.get("malicious_hashes", [])),
                blocked_destinations=set(data.get("blocked_destinations", [])),
                auto_quarantine_confidence=float(data.get("auto_quarantine_confidence", 0.85)),
            )
        except Exception:
            return cls()

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({
                "malicious_hashes": sorted(self.malicious_hashes),
                "blocked_destinations": sorted(self.blocked_destinations),
                "auto_quarantine_confidence": self.auto_quarantine_confidence,
            }, indent=2),
            encoding="utf-8",
        )


def evaluate_process_event(pid: int, name: str, cmdline: str, exe_path: str | None, policy: OfflinePolicyCache) -> dict[str, Any] | None:
    """Evaluate a process creation/execution event offline using deterministic rules + hash reputation."""
    if exe_path:
        p = Path(exe_path)
        if p.exists() and p.is_file():
            try:
                digest = sha256_file(p)
                if digest in policy.malicious_hashes:
                    return {
                        "rule_id": "RULE-HASH-MATCH",
                        "confidence": 0.99,
                        "pid": pid,
                        "process_name": name,
                        "executable_path": exe_path,
                        "file_sha256": digest,
                        "detail": "Executable SHA-256 matches offline malicious hash cache",
                    }
            except PermissionError:
                pass

    target = f"{exe_path or ''} {cmdline}".strip()
    for rule_id, pattern, conf in SUSPICIOUS_CMD_PATTERNS:
        if pattern.search(target):
            return {
                "rule_id": rule_id,
                "confidence": conf,
                "pid": pid,
                "process_name": name,
                "executable_path": exe_path,
                "cmdline": cmdline[:256],
                "detail": f"Matched deterministic rule {rule_id}",
            }
    return None


def evaluate_file_event(file_path: Path, policy: OfflinePolicyCache) -> dict[str, Any] | None:
    """Evaluate a file against offline malicious hash cache."""
    if not file_path.exists() or not file_path.is_file():
        return None
    digest = sha256_file(file_path)
    if digest in policy.malicious_hashes:
        return {
            "rule_id": "RULE-FILE-HASH",
            "confidence": 0.98,
            "file_path": str(file_path),
            "file_sha256": digest,
            "detail": "File SHA-256 matches offline malicious hash cache",
        }
    return None

