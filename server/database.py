"""Async SQLAlchemy 2.x engine/session setup for PostgreSQL (asyncpg driver)."""

from __future__ import annotations

import os

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase


def get_database_url() -> str:
    """Resolve the DATABASE_URL from the environment, falling back to a
    sane local-development Postgres URL using the asyncpg driver."""
    return os.environ.get(
        "DATABASE_URL",
        "postgresql+asyncpg://postgres:decoix@127.0.0.1:5432/decoix",
    )


class Base(DeclarativeBase):
    """Declarative base for all D3c0ix ORM models."""


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine(database_url: str | None = None) -> AsyncEngine:
    """Return a process-wide async engine, creating it on first use."""
    global _engine
    if _engine is None:
        _engine = create_async_engine(database_url or get_database_url(), future=True)
    return _engine


def get_session_factory(database_url: str | None = None) -> async_sessionmaker[AsyncSession]:
    """Return a process-wide async session factory, creating it on first use."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(database_url), expire_on_commit=False
        )
    return _session_factory


def reset_engine_state() -> None:
    """Reset module-level engine/session-factory singletons.

    Primarily intended for tests that need to rebind to a freshly started
    database container with a different connection URL.
    """
    global _engine, _session_factory
    _engine = None
    _session_factory = None
