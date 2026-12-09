"""Lightweight Linux Agent Core: bounded offline queue, telemetry, containment, and consent upload."""
from __future__ import annotations

import platform
import socket
import uuid
from collections import deque
from pathlib import Path
from typing import Any
import httpx
import psutil

from endpoint.linux_agent.detection import OfflinePolicyCache, evaluate_file_event, evaluate_process_event
from endpoint.linux_agent.enforcement import block_destination_nftables, contain_process
from endpoint.linux_agent.quarantine import quarantine_file
from shared.cryptography import sha256_file
from shared.schemas import ContainmentStatus, EndpointDetectionReport


class LinuxEndpointAgent:
    """Lightweight Linux endpoint agent (~50-75 MB RSS target, bounded queue, offline-capable)."""

    def __init__(
        self,
        device_id: str | None = None,
        cloud_url: str = "http://127.0.0.1:8000",
        data_dir: Path = Path("./data/agent"),
        queue_max: int = 1000,
    ) -> None:
        self.device_id = device_id or f"linux-{socket.gethostname()}-{uuid.getnode():x}"
        self.hostname = socket.gethostname()
        self.cloud_url = cloud_url.rstrip("/")
        self.data_dir = data_dir
        self.quarantine_dir = data_dir / "quarantine"
        self.policy_path = data_dir / "policy_cache.json"
        self.policy = OfflinePolicyCache.load(self.policy_path)
        self.offline_queue: deque[dict[str, Any]] = deque(maxlen=queue_max)

    def health_metrics(self) -> dict[str, Any]:
        proc = psutil.Process()
        mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        cpu_pct = proc.cpu_percent(interval=0.05)
        return {
            "device_id": self.device_id,
            "hostname": self.hostname,
            "platform": platform.system().lower(),
            "rss_mb": mem_mb,
            "cpu_percent": cpu_pct,
            "offline_queue_depth": len(self.offline_queue),
            "cached_malicious_hashes": len(self.policy.malicious_hashes),
        }

    def scan_process_snapshot(self) -> list[dict[str, Any]]:
        """Lightweight single-pass /proc snapshot (no continuous disk scan)."""
        findings: list[dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
            try:
                info = proc.info
                cmd = " ".join(info.get("cmdline") or [])
                hit = evaluate_process_event(
                    pid=info["pid"],
                    name=info.get("name") or "",
                    cmdline=cmd,
                    exe_path=info.get("exe"),
                    policy=self.policy,
                )
                if hit:
                    findings.append(hit)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return findings

    def detect_and_contain_file(self, file_path: Path, auto_quarantine: bool = True) -> EndpointDetectionReport | None:
        hit = evaluate_file_event(file_path, self.policy)
        if not hit:
            return None

        c_status = ContainmentStatus.PENDING
        c_detail = "Detection recorded; quarantine not requested"
        c_action = None
        evidence: dict[str, Any] = {"detection": hit}

        if auto_quarantine and hit["confidence"] >= self.policy.auto_quarantine_confidence:
            c_action = "quarantine_file"
            q_res = quarantine_file(file_path, self.quarantine_dir, hit["detail"])
            c_status = ContainmentStatus.VERIFIED if q_res["status"] == "verified" else ContainmentStatus.FAILED
            c_detail = q_res["detail"]
            if "manifest" in q_res:
                evidence["chain_of_custody"] = q_res["manifest"]

        report = EndpointDetectionReport(
            device_id=self.device_id,
            hostname=self.hostname,
            platform="linux",
            file_path=str(file_path),
            file_sha256=hit["file_sha256"],
            rule_id=hit["rule_id"],
            confidence=hit["confidence"],
            evidence=evidence,
            containment_action=c_action,
            containment_status=c_status,
            containment_detail=c_detail,
        )
        self.offline_queue.append(report.model_dump(mode="json"))
        return report

    def upload_quarantined_sample(self, quarantined_path: Path, consent_granted: bool) -> dict[str, Any]:
        """Consent-gated upload to Zone D/C cloud intake; never deletes local original on success."""
        if not consent_granted:
            return {"status": "blocked", "detail": "User consent not granted for cloud upload"}
        if not quarantined_path.exists():
            return {"status": "failed", "detail": "Quarantined file not found"}
        digest = sha256_file(quarantined_path)
        with quarantined_path.open("rb") as fh:
            resp = httpx.post(
                f"{self.cloud_url}/api/malware/upload",
                data={
                    "consent_granted": "true",
                    "expected_sha256": digest,
                    "device_id": self.device_id,
                },
                files={"file": (quarantined_path.name, fh, "application/octet-stream")},
                timeout=15.0,
            )
        resp.raise_for_status()
        return resp.json()

    def flush_queue_to_cloud(self) -> int:
        sent = 0
        while self.offline_queue:
            item = self.offline_queue[0]
            try:
                r = httpx.post(f"{self.cloud_url}/api/endpoints/report", json=item, timeout=5.0)
                if r.status_code < 300:
                    self.offline_queue.popleft()
                    sent += 1
                else:
                    break
            except Exception:
                break
        return sent

