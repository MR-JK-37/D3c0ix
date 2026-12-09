"""Decoy Service Manager: independent lifecycle, isolation, port allocation, and health checks."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable
from fastapi import FastAPI
import uvicorn

from backend.config import settings
from backend.database import AsyncSessionLocal
from backend.models import DecoyService, utcnow
from honeypot.decoys import create_decoy_api_app, create_decoy_web_app


@dataclass
class ManagedDecoy:
    service_id: str
    name: str
    service_type: str
    personality: str
    host: str
    port: int
    app_factory: Callable[[], FastAPI]
    server: uvicorn.Server | None = None
    task: asyncio.Task | None = None
    status: str = "stopped"
    last_error: str | None = None


class DecoyServiceManager:
    """Manages independent decoy service instances; failure in one does not crash others."""

    def __init__(self) -> None:
        self.services: dict[str, ManagedDecoy] = {}

    def register_defaults(self) -> None:
        self.register(
            ManagedDecoy(
                service_id="decoy-web-portal",
                name="Meridian Enterprise Login Portal",
                service_type="web_login",
                personality="ubuntu-enterprise-web",
                host=settings.honeypot_host,
                port=settings.decoy_web_port,
                app_factory=lambda: create_decoy_web_app("ubuntu-enterprise-web", settings.decoy_web_port),
            )
        )
        self.register(
            ManagedDecoy(
                service_id="decoy-rest-api",
                name="CoreGateway REST & DB Decoy API",
                service_type="rest_api",
                personality="centos-legacy-api",
                host=settings.honeypot_host,
                port=settings.decoy_api_port,
                app_factory=lambda: create_decoy_api_app("centos-legacy-api", settings.decoy_api_port),
            )
        )

    def register(self, decoy: ManagedDecoy) -> None:
        self.services[decoy.service_id] = decoy

    async def start_all(self) -> None:
        for sid in list(self.services):
            await self.start_service(sid)

    async def start_service(self, service_id: str) -> None:
        decoy = self.services.get(service_id)
        if not decoy or decoy.status == "running":
            return
        try:
            cfg = uvicorn.Config(
                decoy.app_factory(),
                host=decoy.host,
                port=decoy.port,
                log_level="warning",
                access_log=False,
            )
            server = uvicorn.Server(cfg)
            decoy.server = server
            decoy.status = "running"
            decoy.task = asyncio.create_task(self._run_isolated(decoy))
            await self._sync_db(decoy, "healthy")
        except Exception as exc:
            decoy.status = "error"
            decoy.last_error = str(exc)
            await self._sync_db(decoy, "degraded")

    async def _run_isolated(self, decoy: ManagedDecoy) -> None:
        try:
            assert decoy.server is not None
            await decoy.server.serve()
        except Exception as exc:
            decoy.status = "error"
            decoy.last_error = str(exc)
            await self._sync_db(decoy, "failed")

    async def stop_service(self, service_id: str) -> None:
        decoy = self.services.get(service_id)
        if not decoy:
            return
        if decoy.server:
            decoy.server.should_exit = True
        if decoy.task:
            decoy.task.cancel()
        decoy.status = "stopped"
        await self._sync_db(decoy, "stopped")

    async def stop_all(self) -> None:
        for sid in list(self.services):
            await self.stop_service(sid)

    async def _sync_db(self, decoy: ManagedDecoy, health: str) -> None:
        async with AsyncSessionLocal() as db:
            existing = await db.get(DecoyService, decoy.service_id)
            if existing:
                existing.status = decoy.status
                existing.health_status = health
                existing.last_checked = utcnow()
            else:
                db.add(DecoyService(
                    id=decoy.service_id,
                    name=decoy.name,
                    service_type=decoy.service_type,
                    personality=decoy.personality,
                    host=decoy.host,
                    port=decoy.port,
                    status=decoy.status,
                    health_status=health,
                ))
            await db.commit()


service_manager = DecoyServiceManager()

