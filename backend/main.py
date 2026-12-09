"""Main FastAPI entrypoint for PAVE — MR!JK! Adaptive Cyber Defense."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import router as api_router
from backend.database import init_db
from honeypot.service_manager import service_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    if os.getenv("PAVE_START_DECOYS", "1") == "1":
        service_manager.register_defaults()
        await service_manager.start_all()
    yield
    await service_manager.stop_all()


app = FastAPI(
    title="PAVE — MR!JK! Adaptive Cyber Defense",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)

