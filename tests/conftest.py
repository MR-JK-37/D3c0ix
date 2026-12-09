"""Shared fixtures for integration tests.

These tests run against REAL infrastructure: a Redis/Valkey instance on
127.0.0.1:6379 and a PostgreSQL instance on 127.0.0.1:5432 (database
`decoix`), both started as plain Docker containers for this test run
(see docs/PROGRESS.md for the exact commands). testcontainers is
installed as a dev dependency but is not used for this run: the
containers were already started manually per the task instructions, and
reusing them avoids double-provisioning Postgres/Redis on the same ports.
"""

from __future__ import annotations

import os

import pytest
import pytest_asyncio
import redis.asyncio as redis_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+asyncpg://postgres:decoix@127.0.0.1:5432/decoix"
)
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL", "redis://127.0.0.1:6379/0")


@pytest_asyncio.fixture
async def db_session_factory():
    engine = create_async_engine(TEST_DATABASE_URL, future=True)
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    # Start each test from a clean slate.
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE events, sessions RESTART IDENTITY CASCADE"))

    yield factory

    await engine.dispose()


@pytest_asyncio.fixture
async def redis_client():
    client = redis_asyncio.from_url(TEST_REDIS_URL)

    # Clean slate: remove the streams used by these tests.
    await client.delete("decoix:events", "decoix:events:deadletter")

    yield client

    await client.delete("decoix:events", "decoix:events:deadletter")
    await client.aclose()
