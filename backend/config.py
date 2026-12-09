"""Centralized configuration for PAVE Control Plane, Honeypot, and Lab."""
from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PAVE_", env_file=".env", extra="ignore")

    env: str = "development"
    secret_key: str = "pave-dev-secret-key-change-in-production-32bytes"
    evidence_encryption_key: str = "pave-dev-evidence-key-change-in-production"
    redaction_salt: str = "pave-hmac-redaction-salt-v1"

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    database_url: str = "sqlite+aiosqlite:///./data/pave.db"
    evidence_dir: Path = Path("./data/evidence_store")

    honeypot_host: str = "127.0.0.1"
    decoy_web_port: int = 8081
    decoy_api_port: int = 8082
    cowrie_json_log: Path = Path("./data/cowrie/var/log/cowrie/cowrie.json")
    opencanary_log: Path = Path("./data/opencanary/opencanary.log")
    dionaea_log: Path = Path("./data/dionaea/dionaea.json")

    agent_offline_queue_max: int = 1000


settings = Settings()
settings.evidence_dir.mkdir(parents=True, exist_ok=True)
Path("./data").mkdir(parents=True, exist_ok=True)

