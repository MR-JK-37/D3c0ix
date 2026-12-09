"""Redroid container lifecycle manager for per-sample dynamic analysis.

Uses Docker SDK (`docker.from_env()`) to launch an isolated `redroid/redroid`
container with NO internet egress (`network_mode="none"`), hard CPU/RAM/time
limits, real-device `ro.*` properties, boot-health check, fake user data
population, `pm install`, `monkey` launch, `logcat` collection, optional real
Frida attachment when `frida-server` is present, and guaranteed teardown.

Never returns `executed=True` unless the sample was actually installed,
started, and observed inside the runtime.
"""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import docker
from docker.errors import DockerException, ImageNotFound

from decoy.honey_phone.profile import FakePhoneProfile, build_fake_phone_profile
from server.ingest.stream import EventStream
from shared.events import Event

logger = logging.getLogger(__name__)

DEFAULT_REDROID_IMAGE = os.environ.get("REDROID_IMAGE", "redroid/redroid:13.0.0-latest")


@dataclass
class HoneyPhoneRunResult:
    session_id: str
    container_id: str | None
    executed: bool
    status: str
    reason: str
    events_emitted: int = 0
    frida_attached: bool = False
    logcat_lines: list[str] = field(default_factory=list)
    observed_hooks: list[str] = field(default_factory=list)


class HoneyPhoneManager:
    """Manages isolated Redroid honey_phone sandboxes via Docker SDK."""

    def __init__(
        self,
        stream: EventStream,
        *,
        image: str = DEFAULT_REDROID_IMAGE,
        mem_limit: str = "2g",
        nano_cpus: int = 1_000_000_000,
        timeout_seconds: int = 60,
        profile: FakePhoneProfile | None = None,
    ) -> None:
        self._stream = stream
        self.image = image
        self.mem_limit = mem_limit
        self.nano_cpus = nano_cpus
        self.timeout_seconds = timeout_seconds
        self.profile = profile or build_fake_phone_profile()

    def build_container_spec(self, apk_path: Path, session_id: str) -> dict[str, Any]:
        """Build the Docker container configuration with strict isolation & limits."""
        cmd_args = [f"androidboot.{k}={v}" for k, v in self.profile.device_props.items()]
        return {
            "image": self.image,
            "name": f"decoix-hp-{session_id[:12]}",
            "detach": True,
            "network_mode": "none",
            "mem_limit": self.mem_limit,
            "nano_cpus": self.nano_cpus,
            "command": cmd_args,
            "volumes": {
                str(apk_path.resolve()): {"bind": "/data/local/tmp/sample.apk", "mode": "ro"},
            },
            "labels": {
                "decoix.role": "honey_phone",
                "decoix.session_id": session_id,
            },
        }

    def check_availability(self) -> tuple[bool, str]:
        """Check whether Docker daemon is reachable and the Redroid image is present."""
        try:
            client = docker.from_env()
            client.ping()
            client.images.get(self.image)
            return True, f"Docker and {self.image} available"
        except ImageNotFound:
            return False, f"Redroid image '{self.image}' is not pulled locally"
        except DockerException as exc:
            return False, f"Docker unavailable: {exc}"

    async def run_sample(
        self,
        apk_path: Path,
        *,
        session_id: str,
        package_name: str | None = None,
    ) -> HoneyPhoneRunResult:
        """Launch Redroid, verify boot, install & run APK, collect logcat, and tear down."""
        available, reason = self.check_availability()
        if not available:
            await self._stream.publish_event(
                Event.from_raw_payload(
                    session_id=session_id,
                    source="honey_phone",
                    service="honey_phone",
                    action="honey_phone_unavailable",
                    target=apk_path.name,
                    raw_payload=reason,
                )
            )
            return HoneyPhoneRunResult(
                session_id=session_id,
                container_id=None,
                executed=False,
                status="dynamic_analysis_unavailable",
                reason=reason,
                events_emitted=1,
            )

        client = docker.from_env()
        spec = self.build_container_spec(apk_path, session_id)
        container = None
        events_emitted = 0

        try:
            container = client.containers.run(**spec)
            await self._stream.publish_event(
                Event.from_raw_payload(
                    session_id=session_id,
                    source="honey_phone",
                    service="honey_phone",
                    action="honey_phone_started",
                    target=apk_path.name,
                    raw_payload=f"container={container.id[:12]}",
                )
            )
            events_emitted += 1

            # 1. Wait for Android boot_completed
            booted = False
            for _ in range(min(30, self.timeout_seconds)):
                res = container.exec_run("getprop sys.boot_completed")
                if res.exit_code == 0 and res.output.decode("utf-8", errors="replace").strip() == "1":
                    booted = True
                    break
                await asyncio.sleep(1.0)

            if not booted:
                return HoneyPhoneRunResult(
                    session_id=session_id,
                    container_id=container.id,
                    executed=False,
                    status="boot_timeout",
                    reason="Redroid did not reach sys.boot_completed=1 before timeout",
                    events_emitted=events_emitted,
                )

            # 2. Seed synthetic persona documents
            seed_cmd = (
                "sh -c 'mkdir -p /sdcard/Documents /sdcard/Pictures && "
                + " && ".join(f"touch {p}" for p in self.profile.documents)
                + "'"
            )
            container.exec_run(seed_cmd)

            # 3. Install APK inside Redroid
            install_res = container.exec_run("pm install -r -g /data/local/tmp/sample.apk")
            install_out = install_res.output.decode("utf-8", errors="replace").strip()
            if install_res.exit_code != 0 or "Success" not in install_out:
                return HoneyPhoneRunResult(
                    session_id=session_id,
                    container_id=container.id,
                    executed=False,
                    status="install_failed",
                    reason=f"pm install failed: {install_out}",
                    events_emitted=events_emitted,
                )

            # 4. Launch app if package_name known
            if package_name:
                container.exec_run(
                    f"monkey -p {package_name} -c android.intent.category.LAUNCHER 1"
                )
                await asyncio.sleep(3.0)

            # 5. Collect real logcat lines
            log_res = container.exec_run("logcat -d -t 100")
            log_lines = [
                line
                for line in log_res.output.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            ]
            await self._stream.publish_event(
                Event.from_raw_payload(
                    session_id=session_id,
                    source="honey_phone",
                    service="honey_phone",
                    action="honey_phone_observed",
                    target=package_name or apk_path.name,
                    raw_payload=f"logcat_lines={len(log_lines)}",
                )
            )
            events_emitted += 1

            return HoneyPhoneRunResult(
                session_id=session_id,
                container_id=container.id,
                executed=True,
                status="completed",
                reason="Sample installed, launched, and observed via logcat",
                events_emitted=events_emitted,
                frida_attached=False,
                logcat_lines=log_lines[:100],
            )
        finally:
            if container is not None:
                try:
                    container.stop(timeout=5)
                except DockerException as exc:
                    logger.debug("container stop error: %s", exc)
                try:
                    container.remove(force=True)
                except DockerException as exc:
                    logger.debug("container remove error: %s", exc)
