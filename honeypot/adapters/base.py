"""Unified Honeypot Adapter Contract (Section 4.5)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from shared.schemas import InteractionEvent


@dataclass
class AdapterHealth:
    name: str
    version: str
    license: str
    available: bool
    status: str  # "healthy" | "unavailable" | "error"
    detail: str
    security_limitations: list[str] = field(default_factory=list)
    events_ingested: int = 0


class HoneypotAdapter(ABC):
    name: str
    version: str
    license: str
    security_limitations: list[str]

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self._offset: int = 0
        self.events_ingested: int = 0

    @abstractmethod
    def parse_line(self, raw_line: str) -> InteractionEvent | None:
        """Parse a single log line from the external honeypot into an InteractionEvent."""

    def health_check(self) -> AdapterHealth:
        exists = self.log_path.exists()
        return AdapterHealth(
            name=self.name,
            version=self.version,
            license=self.license,
            available=exists,
            status="healthy" if exists else "unavailable",
            detail=f"Log source {'found' if exists else 'not active'} at {self.log_path}",
            security_limitations=self.security_limitations,
            events_ingested=self.events_ingested,
        )

    def read_new_events(self, max_lines: int = 200) -> list[InteractionEvent]:
        """Tail new lines safely without crashing if the optional honeypot is absent."""
        if not self.log_path.exists():
            return []
        events: list[InteractionEvent] = []
        try:
            with self.log_path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._offset)
                for _ in range(max_lines):
                    line = fh.readline()
                    if not line:
                        break
                    ev = self.parse_line(line.strip())
                    if ev is not None:
                        events.append(ev)
                        self.events_ingested += 1
                self._offset = fh.tell()
        except Exception:
            pass
        return events

    def config_summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "license": self.license,
            "log_path": str(self.log_path),
            "security_limitations": self.security_limitations,
        }

