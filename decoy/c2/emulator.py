"""Profile-driven C2 emulator state machine (benign operator-style elicitation).

Plays the operator inside the isolated sandbox: answers implant beacons
and issues benign elicitation commands (e.g. list_contacts, get_location,
take_screenshot, list_sms) to observe sample capabilities. Every beacon
and response is emitted as a structured Event.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from analysis.static.apk_analyzer import StaticApkReport
from decoy.framework.service import DecoyService
from server.ingest.stream import EventStream
from shared.events import Event


@dataclass
class C2Profile:
    """Elicitation command sequence tailored to a sample's static/dynamic profile."""

    profile_name: str
    commands: list[dict[str, str]] = field(
        default_factory=lambda: [
            {"cmd": "get_device_info", "arg": ""},
            {"cmd": "list_contacts", "arg": "limit=10"},
            {"cmd": "get_location", "arg": "coarse"},
            {"cmd": "list_sms", "arg": "inbox"},
            {"cmd": "take_screenshot", "arg": "lowres"},
        ]
    )


def profile_from_static_report(report: StaticApkReport) -> C2Profile:
    """Generate a tailored C2 elicitation profile from static APK findings."""
    cmds: list[dict[str, str]] = [{"cmd": "get_device_info", "arg": ""}]
    perms = set(report.permissions)
    if "android.permission.READ_CONTACTS" in perms:
        cmds.append({"cmd": "list_contacts", "arg": "limit=20"})
    if "android.permission.ACCESS_FINE_LOCATION" in perms:
        cmds.append({"cmd": "get_location", "arg": "fine"})
    if report.sms_api or "android.permission.READ_SMS" in perms:
        cmds.append({"cmd": "list_sms", "arg": "inbox"})
    if report.accessibility_abuse or "android.permission.CAMERA" in perms:
        cmds.append({"cmd": "take_screenshot", "arg": "lowres"})
    return C2Profile(profile_name=report.package_name or report.sha256[:12], commands=cmds)


class C2EmulatorService(DecoyService):
    """HTTP/JSON C2 state machine decoy."""

    def __init__(
        self,
        stream: EventStream,
        *,
        host: str = "127.0.0.1",
        port: int = 18095,
        profile: C2Profile | None = None,
        max_connections: int = 32,
        max_session_seconds: float = 30.0,
    ) -> None:
        super().__init__(
            "c2",
            max_connections=max_connections,
            max_session_seconds=max_session_seconds,
            stream=stream,
        )
        self.host = host
        self.port = port
        self.profile = profile or C2Profile(profile_name="default-rat-profile")
        self._implant_cursors: dict[str, int] = {}
        self._server: uvicorn.Server | None = None
        self._serve_task: asyncio.Task[None] | None = None
        self.app = self._build_app()

    def next_command_for(self, implant_id: str) -> tuple[str, dict[str, str]]:
        """Advance state machine for `implant_id` and return (state, command)."""
        idx = self._implant_cursors.get(implant_id, 0)
        if idx >= len(self.profile.commands):
            return ("completed", {"cmd": "noop", "arg": ""})
        cmd = self.profile.commands[idx]
        self._implant_cursors[implant_id] = idx + 1
        state = "registered" if idx == 0 else "tasked"
        return (state, cmd)

    def _build_app(self) -> FastAPI:
        app = FastAPI(title="decoy-c2", docs_url=None, redoc_url=None, openapi_url=None)

        @app.post("/beacon")
        async def beacon(request: Request) -> JSONResponse:
            if not self.connection_admitted():
                return JSONResponse({"error": "at capacity"}, status_code=503)
            try:
                body = await request.json()
                implant_id = str(body.get("implant_id", "unknown-implant"))
                source = request.client.host if request.client else "unknown"
                state, cmd = self.next_command_for(implant_id)
                await self.emit(
                    Event.from_raw_payload(
                        session_id=f"c2:{implant_id}",
                        source=source,
                        service="c2",
                        action="c2_beacon",
                        target="/beacon",
                        raw_payload=json.dumps(body),
                        labels={"c2_state": state, "issued_cmd": cmd["cmd"]},
                    )
                )
                return JSONResponse({"state": state, "command": cmd})
            finally:
                self.connection_released()

        @app.post("/result")
        async def result(request: Request) -> JSONResponse:
            if not self.connection_admitted():
                return JSONResponse({"error": "at capacity"}, status_code=503)
            try:
                body = await request.json()
                implant_id = str(body.get("implant_id", "unknown-implant"))
                cmd_name = str(body.get("cmd", "unknown"))
                source = request.client.host if request.client else "unknown"
                await self.emit(
                    Event.from_raw_payload(
                        session_id=f"c2:{implant_id}",
                        source=source,
                        service="c2",
                        action="c2_command_result",
                        target=cmd_name,
                        raw_payload=json.dumps(body),
                        labels={"c2_state": "exfil_observed", "cmd": cmd_name},
                    )
                )
                return JSONResponse({"ack": True})
            finally:
                self.connection_released()

        return app

    async def start(self) -> None:
        if self._running:
            return
        config = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="error",
        )
        self._server = uvicorn.Server(config)
        self._serve_task = asyncio.create_task(self._server.serve())
        while not self._server.started:
            await asyncio.sleep(0.05)
        self._running = True

    async def stop(self) -> None:
        self._running = False
        if self._server is not None:
            self._server.should_exit = True
        if self._serve_task is not None:
            await self._serve_task
            self._serve_task = None
        self._server = None


def main() -> None:
    host = os.environ.get("C2_HOST", "0.0.0.0")
    port = int(os.environ.get("C2_PORT", "18095"))
    stream = EventStream()
    svc = C2EmulatorService(stream, host=host, port=port)

    async def _runner() -> None:
        await svc.start()
        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            await svc.stop()

    asyncio.run(_runner())


if __name__ == "__main__":
    main()

