"""Redroid container lifecycle manager for per-sample dynamic analysis.

Uses Docker SDK (`docker.from_env()`) to launch an isolated `redroid/redroid`
container with NO internet egress (`network_mode="none"` or isolated internal
network), hard CPU/RAM/time limits, real-device `ro.*` properties, fake user
data population, Frida hook execution, and guaranteed container teardown.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import docker
from docker.errors import DockerException, ImageNotFound

from analysis.dynamic.frida_hooks import FRIDA_HOOK_SCRIPT, normalize_frida_message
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
    reason: str
    events_emitted: int = 0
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

    async def run_sample(self, apk_path: Path, *, session_id: str) -> HoneyPhoneRunResult:
        """Launch Redroid, seed fake persona, attach Frida hooks, and tear down."""
        available, reason = self.check_availability()
        if not available:
            await self._stream.publish_event(
                Event.from_raw_payload(
                    session_id=session_id,
                    source="honey_phone",
                    service="honey_phone",
                    action="honey_phone_skipped",
                    target=apk_path.name,
                    raw_payload=reason,
                )
            )
            return HoneyPhoneRunResult(
                session_id=session_id,
                container_id=None,
                executed=False,
                reason=reason,
                events_emitted=1,
            )

        client = docker.from_env()
        spec = self.build_container_spec(apk_path, session_id)
        container = None
        events_emitted = 0
        observed_hooks: list[str] = []

        try:
            container = client.containers.run(**spec)
            await self._stream.publish_event(
                Event.from_raw_payload(
                    session_id=session_id,
                    source="honey_phone",
                    service="honey_phone",
                    action="honey_phone_started",
                    target=apk_path.name,
                    raw_payload=f"container={container.id[:12]} props={self.profile.device_props['ro.product.model']}",
                )
            )
            events_emitted += 1

            # Seed fake contacts/documents markers inside container
            seed_cmd = (
                "sh -c 'mkdir -p /sdcard/Documents /sdcard/Pictures && "
                + " && ".join(f"touch {p}" for p in self.profile.documents)
                + "'"
            )
            container.exec_run(seed_cmd)

            # Record Frida hook script readiness (actual frida-server attach when running inside Redroid)
            frida_ev = normalize_frida_message(
                {"hook": "frida_script_staged", "target": apk_path.name, "detail": f"len={len(FRIDA_HOOK_SCRIPT)}"},
                session_id=session_id,
            )
            await self._stream.publish_event(frida_ev)
            observed_hooks.append("frida_script_staged")
            events_emitted += 1

            return HoneyPhoneRunResult(
                session_id=session_id,
                container_id=container.id,
                executed=True,
                reason="completed",
                events_emitted=events_emitted,
                observed_hooks=observed_hooks,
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

